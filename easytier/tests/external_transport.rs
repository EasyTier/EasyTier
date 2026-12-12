//! Two native instances peer over an external transport plugged in from
//! outside the crate, with an admission policy that admits only that transport.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use easytier::{
    instance::{
        external_transport::{NativeAcceptedTransport, NativeExternalTransport},
        factory::{NativeCoreInstance, NativeInstanceFactory},
    },
    proto::common::TunnelInfo,
};
use easytier_core::{
    config::toml::{ConfigLoader as _, NetworkIdentity, TomlConfig},
    connectivity::manual::{ExternalTunnelConnector, ManualConnectorStatus},
    instance::manager::InstanceFactory as _,
    listener::{ExternalListenerFactory, ExternalListenerRequest},
    peers::tunnel_admission::{TunnelAdmissionPolicy, TunnelDirection},
    process_runtime::CoreProcessRuntime,
    socket::SocketListener,
    tunnel::{SplitTunnel, Tunnel, ring::create_ring_tunnel_pair},
};
use tokio::sync::mpsc;
use url::Url;

const SCHEME: &str = "memext";

/// An in-memory network: listeners by host name.
#[derive(Default)]
struct MemNet {
    listeners: Mutex<HashMap<String, mpsc::UnboundedSender<Box<dyn Tunnel>>>>,
    dials: AtomicUsize,
}

/// A ring tunnel that reports transport info, as a real transport does.
struct MemTunnel {
    inner: Box<dyn Tunnel>,
    info: TunnelInfo,
}

impl MemTunnel {
    fn boxed(inner: Box<dyn Tunnel>, remote: &Url) -> Box<dyn Tunnel> {
        Box::new(Self {
            inner,
            info: TunnelInfo {
                tunnel_type: SCHEME.to_owned(),
                remote_addr: Some(remote.clone().into()),
                ..Default::default()
            },
        })
    }
}

impl Tunnel for MemTunnel {
    fn split(&self) -> SplitTunnel {
        self.inner.split()
    }

    fn info(&self) -> Option<TunnelInfo> {
        Some(self.info.clone())
    }
}

#[derive(Debug)]
struct MemListener {
    net: Arc<MemNet>,
    url: Url,
    incoming: Option<mpsc::UnboundedReceiver<Box<dyn Tunnel>>>,
}

impl std::fmt::Debug for MemNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemNet")
    }
}

#[async_trait]
impl SocketListener for MemListener {
    type Accepted = NativeAcceptedTransport;

    async fn listen(&mut self) -> anyhow::Result<()> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let host = self.url.host_str().unwrap_or_default().to_owned();
        self.net.listeners.lock().unwrap().insert(host, sender);
        self.incoming = Some(receiver);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let incoming = self.incoming.as_mut().expect("listen before accept");
        let tunnel = incoming
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("memext network closed"))?;
        Ok(NativeAcceptedTransport::Tunnel {
            tunnel,
            local_url: self.url.clone(),
        })
    }

    fn local_url(&self) -> Url {
        self.url.clone()
    }
}

struct MemListenerFactory(Arc<MemNet>);

impl ExternalListenerFactory<NativeAcceptedTransport> for MemListenerFactory {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == SCHEME
    }

    fn create(
        &self,
        request: ExternalListenerRequest,
    ) -> Box<dyn SocketListener<Accepted = NativeAcceptedTransport>> {
        Box::new(MemListener {
            net: self.0.clone(),
            url: request.url,
            incoming: None,
        })
    }
}

struct MemConnector(Arc<MemNet>);

#[async_trait]
impl ExternalTunnelConnector for MemConnector {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == SCHEME
    }

    async fn connect(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>> {
        self.0.dials.fetch_add(1, Ordering::SeqCst);
        let host = url.host_str().unwrap_or_default();
        let listener = self
            .0
            .listeners
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no memext listener at {url}"))?;
        let (client, server) = create_ring_tunnel_pair();
        listener
            .send(MemTunnel::boxed(server, url))
            .map_err(|_| anyhow::anyhow!("memext listener at {url} is gone"))?;
        Ok(MemTunnel::boxed(client, url))
    }
}

/// Admits only `memext` and records what it was asked.
#[derive(Default)]
struct RecordingPolicy {
    seen: Mutex<Vec<(String, TunnelDirection)>>,
}

impl RecordingPolicy {
    fn saw(&self, direction: TunnelDirection) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|(tunnel_type, seen)| tunnel_type == SCHEME && *seen == direction)
    }
}

impl TunnelAdmissionPolicy for RecordingPolicy {
    fn admit(&self, info: Option<&TunnelInfo>, direction: TunnelDirection) -> anyhow::Result<()> {
        let tunnel_type = info
            .map(|info| info.tunnel_type.clone())
            .unwrap_or_default();
        self.seen
            .lock()
            .unwrap()
            .push((tunnel_type.clone(), direction));
        anyhow::ensure!(tunnel_type == SCHEME, "{tunnel_type:?} is not admitted");
        Ok(())
    }
}

fn instance(
    name: &str,
    ipv4: &str,
    listeners: Vec<Url>,
    net: &Arc<MemNet>,
    policy: &Arc<RecordingPolicy>,
) -> Arc<NativeCoreInstance> {
    let config = TomlConfig::default();
    config.set_inst_name(name.to_owned());
    config.set_ipv4(Some(ipv4.parse().unwrap()));
    config.set_listeners(listeners);
    config.set_stun_servers(Some(Vec::new()));
    config.set_stun_servers_v6(Some(Vec::new()));
    config.set_network_identity(NetworkIdentity::new(
        "external-transport".to_owned(),
        "external-transport-secret".to_owned(),
    ));
    let mut flags = config.get_flags();
    flags.no_tun = true;
    config.set_flags(flags);

    NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(NativeExternalTransport {
            listener_factory: Arc::new(MemListenerFactory(net.clone())),
            connector: Arc::new(MemConnector(net.clone())),
            admission: Some(policy.clone()),
        })
        .create(config, ())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn instances_peer_over_an_injected_external_transport() {
    let net = Arc::new(MemNet::default());
    let policy_a = Arc::new(RecordingPolicy::default());
    let policy_b = Arc::new(RecordingPolicy::default());
    let listen_url: Url = "memext://node-a".parse().unwrap();
    let node_a = instance(
        "node-a",
        "10.77.0.1/24",
        vec![listen_url.clone()],
        &net,
        &policy_a,
    );
    let node_b = instance("node-b", "10.77.0.2/24", Vec::new(), &net, &policy_b);
    node_a.start().await.unwrap();
    node_b.start().await.unwrap();
    assert!(node_a.running_listeners().contains(&listen_url));

    node_b.add_connector(listen_url.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let connected = node_b.list_connectors().iter().any(|connector| {
                connector.url == listen_url && connector.status == ManualConnectorStatus::Connected
            });
            if connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node-b's memext connector never reported Connected");

    assert!(
        policy_a.saw(TunnelDirection::Inbound),
        "A admitted inbound memext"
    );
    assert!(
        policy_b.saw(TunnelDirection::Outbound),
        "B admitted outbound memext"
    );

    // The connector reports the dialled URL as remote_addr, so the manager
    // sees it alive and does not redial (its reconnect tick is 1 s).
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(net.dials.load(Ordering::SeqCst), 1);

    node_b.stop().await;
    node_a.stop().await;
}

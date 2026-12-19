//! Native WireGuard Adapter for the VPN portal.
//!
//! One UDP socket and one shared MAC/cookie limiter demultiplex all configured
//! public keys. Per-client slots keep rekeys and endpoint roaming within one
//! authenticated generation; Core receives a new session only after the prior
//! generation has expired and been detached atomically.

mod engine;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex as StdMutex, RwLock, Weak},
};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use easytier_core::{
    config::toml::VpnPortalConfig,
    gateway::vpn_portal::{
        PortalClientConfig, PortalClientConfigPlan, PortalHost, PortalListener, PortalSession,
    },
    socket::{
        ListenerConnectionCounter, NetNamespace, SocketContext, SocketListener,
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::{sync::mpsc, task::JoinSet};

use crate::{
    common::global_ctx::ArcGlobalCtx, host_runtime::native_host_runtime,
    socket::udp::RuntimeUdpSocket,
};

use self::engine::{DerivedClient, PortalEngine};

// Endpoints retain this family-specific slot, not a socket generation. Holding
// the read guard during send lets the reader release the old binding on failure.
struct PortalSocket {
    socket: tokio::sync::RwLock<Option<Arc<RuntimeUdpSocket>>>,
    options: UdpBindOptions,
}

impl PortalSocket {
    async fn send_to(&self, data: &[u8], remote: SocketAddr) -> io::Result<usize> {
        let socket = self.socket.read().await;
        match socket.as_ref() {
            Some(socket) => socket.send_to(data, remote).await,
            None => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "portal socket is rebinding",
            )),
        }
    }

    async fn rebind(&self) {
        self.socket.write().await.take();
        loop {
            easytier_core::socket::retry::wait().await;
            match native_host_runtime().bind_udp(self.options.clone()).await {
                Ok(socket) => {
                    *self.socket.write().await = Some(socket);
                    return;
                }
                Err(error) => {
                    tracing::warn!(target: "CORE", %error, address = ?self.options.local_addr, "WireGuard portal UDP bind failed; retrying")
                }
            }
        }
    }
}

struct WireGuardPortalListener {
    url: url::Url,
    sockets: Vec<Arc<PortalSocket>>,
    receiver: mpsc::UnboundedReceiver<PortalSession>,
    engine: Arc<PortalEngine>,
    tasks: JoinSet<anyhow::Result<()>>,
    listened: bool,
}

impl fmt::Debug for WireGuardPortalListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardPortalListener")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl SocketListener for WireGuardPortalListener {
    type Accepted = PortalSession;

    async fn listen(&mut self) -> anyhow::Result<()> {
        if self.listened {
            return Ok(());
        }
        self.listened = true;
        for socket in self.sockets.drain(..) {
            let engine = self.engine.clone();
            self.tasks.spawn(async move {
                loop {
                    let datagram = {
                        // Do not hold a read lock while waiting for traffic, or
                        // retain this generation while trying to rebind its port.
                        let current = socket.socket.read().await.as_ref().unwrap().clone();
                        current.recv_session_datagram().await
                    };
                    let datagram = match datagram {
                        Ok(datagram) => datagram,
                        Err(error) => {
                            tracing::warn!(target: "CORE", %error, address = ?socket.options.local_addr, "WireGuard portal UDP socket failed; rebinding");
                            socket.rebind().await;
                            continue;
                        }
                    };
                    engine
                        .handle_datagram(socket.clone(), datagram.remote_addr, &datagram.payload)
                        .await;
                }
            });
        }
        let engine = self.engine.clone();
        self.tasks.spawn(async move {
            engine.run_timers().await;
            Ok(())
        });
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let tasks_active = !self.tasks.is_empty();
        tokio::select! {
            biased;
            task = self.tasks.join_next(), if tasks_active => {
                let error = match task {
                    Some(Ok(Err(error))) => {
                        anyhow::anyhow!("WireGuard portal reader stopped: {error:#}")
                    }
                    Some(Ok(Ok(()))) => {
                        anyhow::anyhow!("WireGuard portal task stopped unexpectedly")
                    }
                    Some(Err(error)) => {
                        anyhow::anyhow!("WireGuard portal task failed: {error}")
                    }
                    None => anyhow::anyhow!("WireGuard portal listener stopped"),
                };
                self.engine.cancel();
                self.tasks.abort_all();
                Err(error)
            }
            session = self.receiver.recv() => {
                session.ok_or_else(|| anyhow::anyhow!("WireGuard portal listener stopped"))
            }
        }
    }

    fn local_url(&self) -> url::Url {
        self.url.clone()
    }

    fn connection_counter(&self) -> Arc<dyn ListenerConnectionCounter> {
        Arc::new(PortalConnectionCounter(self.engine.clone()))
    }
}

impl Drop for WireGuardPortalListener {
    fn drop(&mut self) {
        self.engine.cancel();
        self.tasks.abort_all();
    }
}

struct PortalConnectionCounter(Arc<PortalEngine>);

impl fmt::Debug for PortalConnectionCounter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("PortalConnectionCounter").finish()
    }
}

impl ListenerConnectionCounter for PortalConnectionCounter {
    fn get(&self) -> Option<u32> {
        Some(self.0.connection_count())
    }
}

pub struct WireGuardPortalHost {
    global_ctx: ArcGlobalCtx,
    config: VpnPortalConfig,
    setup: Result<WireGuardPortalSetup, String>,
    engine: StdMutex<Option<Weak<PortalEngine>>>,
}

struct WireGuardPortalSetup {
    server_private: [u8; 32],
    server_public: PublicKey,
    clients: RwLock<BTreeMap<String, DerivedClient>>,
}

impl WireGuardPortalHost {
    pub fn new(global_ctx: ArcGlobalCtx, config: VpnPortalConfig) -> Arc<Self> {
        let setup = (|| -> anyhow::Result<_> {
            // The derivation master equals the server private key.
            let (_, server_private) = portal_master_and_server_key(&config)?;
            let server_public = PublicKey::from(&StaticSecret::from(server_private));
            let mut clients = BTreeMap::new();
            for client in &config.clients {
                let client = PortalClientConfig {
                    name: client.name.clone(),
                    virtual_ip: client.virtual_ip,
                    groups: client.groups.clone(),
                    public_key: client.public_key.clone(),
                    preshared_key: client.preshared_key.clone(),
                    full_tunnel: client.full_tunnel,
                    mtu: client.mtu,
                };
                clients.insert(client.name.clone(), derive_client(server_private, &client)?);
            }
            Ok(WireGuardPortalSetup {
                server_private,
                server_public,
                clients: RwLock::new(clients),
            })
        })()
        .map_err(|error| error.to_string());
        Arc::new(Self {
            global_ctx,
            config,
            setup,
            engine: StdMutex::new(None),
        })
    }

    async fn bind_socket(
        &self,
        address: SocketAddr,
        only_v6: bool,
    ) -> anyhow::Result<Arc<PortalSocket>> {
        let context = SocketContext::default()
            .with_socket_mark(self.global_ctx.get_flags().socket_mark)
            .with_netns(self.global_ctx.net_ns.name().map(NetNamespace::new));
        let mut options = UdpBindOptions::port_bound_listener(address)
            .with_context(context)
            .with_only_v6(only_v6);
        let socket = native_host_runtime().bind_udp(options.clone()).await?;
        options.local_addr = Some(socket.local_addr()?);
        Ok(Arc::new(PortalSocket {
            socket: tokio::sync::RwLock::new(Some(socket)),
            options,
        }))
    }

    async fn apply_client_updates(&self, clients: &[PortalClientConfig]) -> anyhow::Result<()> {
        let setup = self
            .setup
            .as_ref()
            .map_err(|error| anyhow::anyhow!(error.clone()))?;
        let engine = self
            .engine
            .lock()
            .unwrap()
            .clone()
            .and_then(|engine| engine.upgrade())
            .ok_or_else(|| anyhow::anyhow!("WireGuard VPN portal is not running"))?;

        let desired: BTreeSet<&str> = clients.iter().map(|client| client.name.as_str()).collect();
        let stale: Vec<String> = setup
            .clients
            .read()
            .unwrap()
            .keys()
            .filter(|name| !desired.contains(name.as_str()))
            .cloned()
            .collect();
        for name in &stale {
            engine.remove_client(name).await;
            setup.clients.write().unwrap().remove(name);
        }
        for client in clients {
            if setup
                .clients
                .read()
                .unwrap()
                .get(&client.name)
                .is_some_and(|existing| existing.config == *client)
            {
                continue;
            }
            // A changed client keeps its WireGuard identity (keys derive from
            // the name), but its attached peer must be rebuilt with the new
            // virtual IP or groups. Expiring the session makes the client
            // re-handshake into a fresh Core generation.
            engine.remove_client(&client.name).await;
            let derived = derive_client(setup.server_private, client)?;
            engine.add_client(derived.clone())?;
            setup
                .clients
                .write()
                .unwrap()
                .insert(client.name.clone(), derived);
        }
        Ok(())
    }
}

fn decode_key_32(encoded: &str, label: &str) -> anyhow::Result<[u8; 32]> {
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .with_context(|| format!("invalid base64 {label}"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be 32 bytes"))
}

fn derive_client(master: [u8; 32], client: &PortalClientConfig) -> anyhow::Result<DerivedClient> {
    let (wireguard_private, wireguard_public) =
        match client.public_key.as_deref().filter(|key| !key.is_empty()) {
            Some(encoded_public) => {
                let public_bytes = decode_key_32(encoded_public, "WireGuard client public_key")?;
                (None, PublicKey::from(public_bytes))
            }
            None => {
                let private_bytes = derive_named_key(&master, b"wireguard-client", &client.name)?;
                let public = PublicKey::from(&StaticSecret::from(private_bytes));
                (Some(private_bytes), public)
            }
        };
    let preshared_key = match client
        .preshared_key
        .as_deref()
        .filter(|key| !key.is_empty())
    {
        Some(encoded_psk) => Some(decode_key_32(
            encoded_psk,
            "WireGuard client preshared_key",
        )?),
        None => None,
    };
    Ok(DerivedClient {
        config: client.clone(),
        wireguard_private,
        wireguard_public,
        preshared_key,
    })
}
fn secondary_ipv6_bind_address(address: SocketAddr, primary_port: u16) -> Option<SocketAddr> {
    let SocketAddr::V4(address) = address else {
        return None;
    };
    address
        .ip()
        .is_unspecified()
        .then(|| SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, primary_port, 0, 0)))
}

#[async_trait::async_trait]
impl PortalHost for WireGuardPortalHost {
    async fn start_listeners(&self) -> anyhow::Result<Vec<PortalListener>> {
        let setup = self
            .setup
            .as_ref()
            .map_err(|error| anyhow::anyhow!(error.clone()))?;
        let primary = self
            .bind_socket(self.config.wireguard_listen, false)
            .await
            .context("failed to bind WireGuard VPN portal")?;
        let local = primary.options.local_addr.unwrap();
        let mut sockets = vec![primary];
        if let Some(v6_address) =
            secondary_ipv6_bind_address(self.config.wireguard_listen, local.port())
            && let Ok(v6) = self.bind_socket(v6_address, true).await
        {
            sockets.push(v6);
        }
        let url = url::Url::parse(&format!("wg://{local}"))?;
        let (accepted, receiver) = mpsc::unbounded_channel();
        let engine = PortalEngine::new(
            setup.server_private,
            setup.clients.read().unwrap().values().cloned().collect(),
            accepted,
        );
        *self.engine.lock().unwrap() = Some(Arc::downgrade(&engine));
        Ok(vec![Box::new(WireGuardPortalListener {
            url,
            sockets,
            receiver,
            engine,
            tasks: JoinSet::new(),
            listened: false,
        })])
    }

    fn name(&self) -> String {
        "wireguard".to_owned()
    }

    async fn update_clients(&self, clients: &[PortalClientConfig]) -> anyhow::Result<()> {
        self.apply_client_updates(clients).await
    }

    fn render_client_config(&self, plan: &PortalClientConfigPlan) -> String {
        self.render_config(plan, false)
    }

    fn render_client_config_with_secrets(&self, plan: &PortalClientConfigPlan) -> String {
        self.render_config(plan, true)
    }
}

impl WireGuardPortalHost {
    fn render_config(&self, plan: &PortalClientConfigPlan, include_secrets: bool) -> String {
        let setup = self
            .setup
            .as_ref()
            .expect("client config is rendered only after successful startup");
        let clients = setup.clients.read().unwrap();
        let Some(client) = clients.get(&plan.name) else {
            return String::new();
        };
        let endpoint = &plan.listener_url[url::Position::BeforeHost..url::Position::AfterPort];
        let private_key_value = match client.wireguard_private {
            None => "<YOUR_CLIENT_PRIVATE_KEY>".to_owned(),
            Some(key) if include_secrets => BASE64_STANDARD.encode(key),
            Some(_) => "<REDACTED>".to_owned(),
        };
        let mut allowed_ips = plan.allowed_ips.clone();
        if (plan.full_tunnel || client.config.full_tunnel)
            && !allowed_ips.iter().any(|cidr| cidr == "0.0.0.0/0")
        {
            allowed_ips.push("0.0.0.0/0".to_owned());
        }
        let mtu = client.config.mtu.unwrap_or(plan.mtu);
        let mut out = format!(
            "[Interface]\nPrivateKey = {private_key_value}\nAddress = {}/32\n",
            plan.address,
        );
        if let Some(dns) = plan.dns {
            out.push_str(&format!("DNS = {dns}\n"));
        }
        out.push_str(&format!("MTU = {mtu}\n\n[Peer]\n"));
        out.push_str(&format!(
            "PublicKey = {}\n",
            BASE64_STANDARD.encode(setup.server_public.as_bytes()),
        ));
        if let Some(psk) = client.preshared_key {
            let psk_value = if include_secrets {
                BASE64_STANDARD.encode(psk)
            } else {
                "<REDACTED>".to_owned()
            };
            out.push_str(&format!("PresharedKey = {psk_value}\n"));
        }
        out.push_str(&format!(
            "AllowedIPs = {}\nEndpoint = {} # replace wildcard with the public address\nPersistentKeepalive = 25\n",
            allowed_ips.join(", "),
            endpoint,
        ));
        out
    }
}

fn portal_master_and_server_key(config: &VpnPortalConfig) -> anyhow::Result<([u8; 32], [u8; 32])> {
    let encoded = config
        .wireguard_private_key
        .as_deref()
        .filter(|key| !key.is_empty())
        .ok_or_else(|| anyhow::anyhow!("WireGuard portal requires a dedicated private key"))?;
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .context("invalid base64 WireGuard portal private key")?;
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard portal private key must be 32 bytes"))?;
    Ok((key, key))
}

fn derive_named_key(master: &[u8; 32], domain: &[u8], name: &str) -> anyhow::Result<[u8; 32]> {
    let mut context = Vec::new();
    append_label(&mut context, domain);
    append_label(&mut context, name.as_bytes());
    let hkdf = Hkdf::<Sha256>::new(Some(b"easytier/wireguard-portal/v1"), master);
    let mut output = [0u8; 32];
    hkdf.expand(&context, &mut output)
        .map_err(|_| anyhow::anyhow!("failed to derive portal client key"))?;
    Ok(output)
}

fn append_label(output: &mut Vec<u8>, label: &[u8]) {
    output.extend_from_slice(&(label.len() as u32).to_be_bytes());
    output.extend_from_slice(label);
}

#[cfg(test)]
pub(crate) fn test_wireguard_keys(
    config: &VpnPortalConfig,
    client_name: &str,
) -> anyhow::Result<([u8; 32], [u8; 32])> {
    let (master, server_private) = portal_master_and_server_key(config)?;
    let client_private = derive_named_key(&master, b"wireguard-client", client_name)?;
    let server_public = *PublicKey::from(&StaticSecret::from(server_private)).as_bytes();
    Ok((server_public, client_private))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn portal_socket_rebinds_while_endpoints_keep_their_reference() {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut options = UdpBindOptions::port_bound_listener("127.0.0.1:0".parse().unwrap())
            .with_need_protect(false);
        let initial = native_host_runtime()
            .bind_udp(options.clone())
            .await
            .unwrap();
        let local = initial.local_addr().unwrap();
        options.local_addr = Some(local);
        let old_socket = Arc::downgrade(&initial);
        let socket = Arc::new(PortalSocket {
            socket: tokio::sync::RwLock::new(Some(initial)),
            options,
        });
        let endpoint = socket.clone();
        let mut rebind = Box::pin(socket.rebind());
        assert!(futures::poll!(&mut rebind).is_pending());
        assert!(old_socket.upgrade().is_none());
        assert_eq!(
            endpoint
                .send_to(b"during-rebind", client.local_addr().unwrap())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), rebind)
                .await
                .is_err()
        );
        assert!(socket.socket.read().await.is_none());
        socket.rebind().await;

        endpoint
            .send_to(b"after-rebind", client.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 32];
        let (len, source) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buffer[..len], b"after-rebind");
        assert_eq!(source, local);
    }

    #[test]
    fn named_wireguard_keys_are_stable_and_client_scoped() {
        let master = [7; 32];
        let client = derive_named_key(&master, b"wireguard-client", "laptop").unwrap();
        // Pin the derived key across crypto dependency upgrades/downgrades.
        // Independently calculated with RFC 5869 HKDF-SHA256.
        assert_eq!(
            client,
            [
                5, 98, 244, 32, 245, 111, 41, 24, 163, 149, 201, 218, 22, 228, 8, 224, 134, 16,
                173, 29, 62, 138, 202, 41, 172, 230, 189, 237, 207, 100, 51, 236,
            ]
        );
        assert_eq!(
            client,
            derive_named_key(&master, b"wireguard-client", "laptop").unwrap()
        );
        assert_ne!(
            client,
            derive_named_key(&master, b"wireguard-client", "phone").unwrap()
        );
    }

    #[test]
    fn explicit_server_key_is_the_derivation_master() {
        let key = [9; 32];
        let config = VpnPortalConfig {
            enabled: None,
            wireguard_listen: "127.0.0.1:51820".parse().unwrap(),
            wireguard_private_key: Some(BASE64_STANDARD.encode(key)),
            clients: Vec::new(),
        };
        assert_eq!(portal_master_and_server_key(&config).unwrap(), (key, key));
    }

    #[test]
    fn portal_key_has_no_network_secret_fallback() {
        let config = VpnPortalConfig {
            enabled: None,
            wireguard_listen: "127.0.0.1:51820".parse().unwrap(),
            wireguard_private_key: None,
            clients: Vec::new(),
        };
        assert!(
            portal_master_and_server_key(&config)
                .unwrap_err()
                .to_string()
                .contains("dedicated private key")
        );
    }

    #[test]
    fn ipv6_wildcard_reuses_primary_ephemeral_port() {
        assert_eq!(
            secondary_ipv6_bind_address("0.0.0.0:0".parse().unwrap(), 43123),
            Some("[::]:43123".parse().unwrap())
        );
        assert_eq!(
            secondary_ipv6_bind_address("127.0.0.1:0".parse().unwrap(), 43123),
            None
        );
    }

    #[tokio::test]
    async fn reader_failure_terminates_listener_accept() {
        let (accepted, receiver) = mpsc::unbounded_channel();
        let engine = PortalEngine::new([11; 32], Vec::new(), accepted);
        let mut tasks: JoinSet<anyhow::Result<()>> = JoinSet::new();
        tasks.spawn(async { anyhow::bail!("UDP receive failed") });
        let mut listener = WireGuardPortalListener {
            url: "wg://127.0.0.1:51820".parse().unwrap(),
            sockets: Vec::new(),
            receiver,
            engine,
            tasks,
            listened: true,
        };

        let error = tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept())
            .await
            .expect("listener accept ignored reader failure")
            .unwrap_err();

        assert!(error.to_string().contains("UDP receive failed"));
    }

    fn test_host_with_clients(
        server_key: [u8; 32],
        clients: Vec<easytier_core::config::toml::VpnPortalClientConfig>,
    ) -> Arc<WireGuardPortalHost> {
        let global_ctx = Arc::new(crate::common::global_ctx::GlobalCtx::new(
            crate::common::config::TomlConfigLoader::default(),
        ));
        WireGuardPortalHost::new(
            global_ctx,
            VpnPortalConfig {
                enabled: Some(true),
                wireguard_listen: "0.0.0.0:51820".parse().unwrap(),
                wireguard_private_key: Some(BASE64_STANDARD.encode(server_key)),
                clients,
            },
        )
    }

    #[test]
    fn byok_public_key_mode_never_derives_private_key_and_renders_placeholder() {
        let client_secret = StaticSecret::from([33u8; 32]);
        let client_public = PublicKey::from(&client_secret);
        let client_public_b64 = BASE64_STANDARD.encode(client_public.as_bytes());
        let host = test_host_with_clients(
            [9u8; 32],
            vec![easytier_core::config::toml::VpnPortalClientConfig {
                name: "byok-laptop".to_owned(),
                virtual_ip: "10.144.144.10/24".parse().unwrap(),
                groups: Vec::new(),
                public_key: Some(client_public_b64),
                preshared_key: None,
                full_tunnel: false,
                mtu: None,
            }],
        );
        let setup = host.setup.as_ref().unwrap();
        let derived = setup
            .clients
            .read()
            .unwrap()
            .get("byok-laptop")
            .unwrap()
            .clone();
        assert!(derived.wireguard_private.is_none());
        assert_eq!(
            derived.wireguard_public.as_bytes(),
            client_public.as_bytes()
        );

        let plan = PortalClientConfigPlan {
            name: "byok-laptop".to_owned(),
            address: "10.144.144.10".parse().unwrap(),
            allowed_ips: vec!["10.144.144.0/24".to_owned()],
            listener_url: "wg://0.0.0.0:51820".parse().unwrap(),
            dns: Some("100.100.100.101".parse().unwrap()),
            mtu: 1320,
            full_tunnel: false,
        };
        let redacted = host.render_client_config(&plan);
        let exported = host.render_client_config_with_secrets(&plan);
        assert!(redacted.contains("PrivateKey = <YOUR_CLIENT_PRIVATE_KEY>"));
        assert!(exported.contains("PrivateKey = <YOUR_CLIENT_PRIVATE_KEY>"));
        assert!(!exported.contains(&BASE64_STANDARD.encode(client_secret.to_bytes())));
    }

    #[test]
    fn read_only_config_redacts_secrets_while_privileged_export_includes_them() {
        let psk = [55u8; 32];
        let psk_b64 = BASE64_STANDARD.encode(psk);
        let server_key = [12u8; 32];
        let host = test_host_with_clients(
            server_key,
            vec![easytier_core::config::toml::VpnPortalClientConfig {
                name: "phone".to_owned(),
                virtual_ip: "10.144.144.11/24".parse().unwrap(),
                groups: Vec::new(),
                public_key: None,
                preshared_key: Some(psk_b64.clone()),
                full_tunnel: true,
                mtu: None,
            }],
        );
        let plan = PortalClientConfigPlan {
            name: "phone".to_owned(),
            address: "10.144.144.11".parse().unwrap(),
            allowed_ips: vec!["10.144.144.0/24".to_owned()],
            listener_url: "wg://0.0.0.0:51820".parse().unwrap(),
            dns: Some("100.100.100.101".parse().unwrap()),
            mtu: 1320,
            full_tunnel: true,
        };

        let read_only = host.render_client_config(&plan);
        assert!(read_only.contains("PrivateKey = <REDACTED>"));
        assert!(read_only.contains("PresharedKey = <REDACTED>"));
        assert!(!read_only.contains(&psk_b64));
        assert!(read_only.contains("DNS = 100.100.100.101"));
        assert!(read_only.contains("MTU = 1320"));
        assert!(read_only.contains("0.0.0.0/0"));

        let privileged = host.render_client_config_with_secrets(&plan);
        let expected_client_priv =
            derive_named_key(&server_key, b"wireguard-client", "phone").unwrap();
        assert!(privileged.contains(&format!(
            "PrivateKey = {}",
            BASE64_STANDARD.encode(expected_client_priv)
        )));
        assert!(privileged.contains(&format!("PresharedKey = {psk_b64}")));
        assert!(!privileged.contains("<REDACTED>"));
    }

    #[test]
    fn preshared_key_is_enforced_by_wireguard_tunn() {
        let server_secret = StaticSecret::from([21u8; 32]);
        let server_public = PublicKey::from(&server_secret);
        let client_secret = StaticSecret::from([22u8; 32]);
        let client_public = PublicKey::from(&client_secret);
        let psk = [0xABu8; 32];

        let cfg = PortalClientConfig {
            name: "pq-client".to_owned(),
            virtual_ip: "10.144.144.12/24".parse().unwrap(),
            groups: Vec::new(),
            public_key: Some(BASE64_STANDARD.encode(client_public.as_bytes())),
            preshared_key: Some(BASE64_STANDARD.encode(psk)),
            full_tunnel: false,
            mtu: Some(1280),
        };
        let derived = derive_client(server_secret.to_bytes(), &cfg).unwrap();
        assert_eq!(derived.preshared_key, Some(psk));

        let mut server_tunn = boringtun::noise::Tunn::new(
            server_secret.clone(),
            derived.wireguard_public,
            derived.preshared_key,
            None,
            1,
            None,
        );
        let mut client_matching = boringtun::noise::Tunn::new(
            client_secret.clone(),
            server_public,
            Some(psk),
            None,
            2,
            None,
        );
        let mut client_no_psk =
            boringtun::noise::Tunn::new(client_secret, server_public, None, None, 3, None);

        // Handshake with matching PSK completes.
        let mut init_buf = [0u8; 256];
        let boringtun::noise::TunnResult::WriteToNetwork(init_pkt) =
            client_matching.format_handshake_initiation(&mut init_buf, false)
        else {
            panic!("expected handshake initiation");
        };
        let mut resp_buf = [0u8; 256];
        let boringtun::noise::TunnResult::WriteToNetwork(resp_pkt) =
            server_tunn.decapsulate(None, init_pkt, &mut resp_buf)
        else {
            panic!("expected handshake response");
        };
        let mut done_buf = [0u8; 256];
        assert!(matches!(
            client_matching.decapsulate(None, resp_pkt, &mut done_buf),
            boringtun::noise::TunnResult::WriteToNetwork(_) | boringtun::noise::TunnResult::Done
        ));

        // Handshake without PSK fails to verify the response from server with PSK.
        let mut bad_init = [0u8; 256];
        let boringtun::noise::TunnResult::WriteToNetwork(bad_init_pkt) =
            client_no_psk.format_handshake_initiation(&mut bad_init, false)
        else {
            panic!("expected handshake initiation");
        };
        let mut bad_resp = [0u8; 256];
        let boringtun::noise::TunnResult::WriteToNetwork(bad_resp_pkt) =
            server_tunn.decapsulate(None, bad_init_pkt, &mut bad_resp)
        else {
            panic!("expected handshake response");
        };
        let mut verify_buf = [0u8; 256];
        assert!(matches!(
            client_no_psk.decapsulate(None, bad_resp_pkt, &mut verify_buf),
            boringtun::noise::TunnResult::Err(_)
        ));
    }
}

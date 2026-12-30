use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    str::FromStr,
};

use anyhow::Context as _;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    connectivity::{
        protocol::{ProtocolTransport, ServerProtocolUpgrader, protocol_transport},
        transport::UdpSessionMode,
    },
    socket::{
        SocketContext,
        tcp::{TcpBindOptions, TcpListenOptions},
        udp::{UdpBindOptions, UdpSessionAcceptKind, UdpSessionListenRequest},
    },
};

use super::{ExternalListenerFactory, transport::TransportListenerConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenerKind {
    Ring,
    TcpStream,
    UdpSession,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ListenerPlanSource {
    Ring,
    Configured,
    Ipv6Shadow { original: Url },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedListener {
    pub url: Url,
    pub kind: ListenerKind,
    pub must_succeed: bool,
    pub source: ListenerPlanSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListenerPlanFailure {
    pub url: Url,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListenerPlan {
    pub listeners: Vec<PlannedListener>,
    pub failures: Vec<ListenerPlanFailure>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListenerSchemeRegistry {
    schemes: BTreeMap<String, ListenerKind>,
    no_ipv6_shadow: BTreeSet<String>,
}

impl ListenerSchemeRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn support(mut self, scheme: impl Into<String>, kind: ListenerKind) -> Self {
        self.schemes.insert(normalize_scheme(scheme), kind);
        self
    }

    pub(crate) fn disable_ipv6_shadow(mut self, scheme: impl Into<String>) -> Self {
        self.no_ipv6_shadow.insert(normalize_scheme(scheme));
        self
    }

    pub(crate) fn classify(&self, url: &Url) -> Option<ListenerKind> {
        self.schemes.get(url.scheme()).copied()
    }

    fn allows_ipv6_shadow(&self, url: &Url) -> bool {
        !self.no_ipv6_shadow.contains(url.scheme())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListenerPlanRequest {
    pub self_id: uuid::Uuid,
    pub listeners: Vec<Url>,
    pub enable_ipv6: bool,
}

/// Normalized listener inputs owned and planned by one core instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerRuntimeConfig {
    pub urls: Vec<Url>,
    pub enable_ipv6: bool,
    pub socket_context: SocketContext,
    /// Default for eligible listeners. None means the host does not support UDP address reuse.
    #[serde(default)]
    pub udp_reuse_addr: Option<bool>,
}

impl ListenerRuntimeConfig {
    pub fn new(urls: Vec<Url>, enable_ipv6: bool, socket_context: SocketContext) -> Self {
        Self {
            urls,
            enable_ipv6,
            socket_context,
            udp_reuse_addr: None,
        }
    }

    pub(crate) fn request(&self, self_id: uuid::Uuid) -> ListenerPlanRequest {
        ListenerPlanRequest::new(self_id, self.urls.clone(), self.enable_ipv6)
    }
}

pub(crate) struct PreparedListenerPlan {
    pub transports: Vec<TransportListenerConfig>,
    pub external: Vec<(PlannedListener, SocketContext)>,
    pub failures: Vec<ListenerPlanFailure>,
}

pub(crate) fn prepare_listener_plan<Accepted, TcpSocket: 'static>(
    config: Option<&ListenerRuntimeConfig>,
    self_id: uuid::Uuid,
    server_protocol: Option<&dyn ServerProtocolUpgrader<TcpSocket>>,
    external_factory: Option<&dyn ExternalListenerFactory<Accepted>>,
) -> anyhow::Result<PreparedListenerPlan>
where
    Accepted: Send + 'static,
{
    let Some(config) = config else {
        return Ok(PreparedListenerPlan {
            transports: Vec::new(),
            external: Vec::new(),
            failures: Vec::new(),
        });
    };
    let mut schemes = ListenerSchemeRegistry::new()
        .support("tcp", ListenerKind::TcpStream)
        .support("udp", ListenerKind::UdpSession);
    for (scheme, kind) in [
        ("ws", ListenerKind::TcpStream),
        ("wss", ListenerKind::TcpStream),
        ("wg", ListenerKind::UdpSession),
        ("quic", ListenerKind::UdpSession),
    ] {
        if server_protocol.is_some_and(|protocol| protocol.supports_scheme(scheme)) {
            schemes = schemes.support(scheme, kind);
        }
    }
    if server_protocol.is_some_and(|protocol| protocol.supports_scheme("faketcp"))
        && external_factory.is_some_and(|factory| factory.supports_scheme("faketcp"))
    {
        schemes = schemes.support("faketcp", ListenerKind::External);
    }
    if external_factory.is_some_and(|factory| factory.supports_scheme("unix")) {
        schemes = schemes.support("unix", ListenerKind::External);
    }
    schemes = schemes.disable_ipv6_shadow("faketcp");

    let mut plan = plan_listeners(config.request(self_id), &schemes);
    for failure in &mut plan.failures {
        if let Some(reason) =
            external_factory.and_then(|factory| factory.unavailable_reason(failure.url.scheme()))
        {
            failure.message = reason;
        }
    }
    let mut transports = Vec::new();
    let mut external = Vec::new();
    for listener in plan.listeners {
        let must_succeed = listener.must_succeed;
        match listener.kind {
            ListenerKind::Ring => transports.push(TransportListenerConfig::Ring {
                url: listener.url,
                must_succeed,
            }),
            ListenerKind::TcpStream => {
                let max_pending_upgrades = server_protocol
                    .and_then(|protocol| protocol.max_pending_tcp_upgrades(listener.url.scheme()));
                transports.push(TransportListenerConfig::Tcp {
                    url: listener.url,
                    options: unresolved_tcp_listener_options(config.socket_context.clone()),
                    max_pending_upgrades,
                    must_succeed,
                });
            }
            ListenerKind::UdpSession => {
                let accept_kind = match protocol_transport(listener.url.scheme()) {
                    Some(ProtocolTransport::Udp(UdpSessionMode::EasyTierMux)) => {
                        UdpSessionAcceptKind::EasyTierMux
                    }
                    Some(ProtocolTransport::Udp(UdpSessionMode::Classified(protocol))) => {
                        UdpSessionAcceptKind::Classified(protocol)
                    }
                    _ => anyhow::bail!(
                        "listener scheme {} cannot produce a core UDP session",
                        listener.url.scheme()
                    ),
                };
                let mut url = listener.url;
                let mut request =
                    unresolved_udp_session_listen_request(&url, config.socket_context.clone());
                if url.scheme() == "udp" {
                    let reuse = take_udp_reuse_addr(&mut url)?;
                    request.bind.reuse_addr = config
                        .udp_reuse_addr
                        .is_some_and(|default| reuse.unwrap_or(default))
                        && listener.source == ListenerPlanSource::Configured
                        && url.port().is_some_and(|port| port != 0)
                        && url
                            .host_str()
                            .is_some_and(|host| host.parse::<Ipv4Addr>().is_ok());
                }
                transports.push(TransportListenerConfig::Udp {
                    url,
                    request,
                    accept_kind,
                    must_succeed,
                });
            }
            ListenerKind::External => external.push((listener, config.socket_context.clone())),
        }
    }
    validate_listener_protocols(&transports, server_protocol.is_some())?;

    Ok(PreparedListenerPlan {
        transports,
        external,
        failures: plan.failures,
    })
}

// A bind option is local to the listener. Strip it from both the configured URL
// and its IPv6 shadow before either can be advertised to peers.
fn take_udp_reuse_addr(url: &mut Url) -> anyhow::Result<Option<bool>> {
    let Some(query) = url.query() else {
        return Ok(None);
    };
    let mut reuse = None;
    let mut remaining = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "reuse_addr" {
            anyhow::ensure!(reuse.is_none(), "duplicate UDP listener reuse_addr option");
            reuse = Some(
                value
                    .parse()
                    .context("UDP listener reuse_addr must be true or false")?,
            );
        } else {
            remaining.push(pair);
        }
    }
    if reuse.is_some() {
        let query = remaining.join("&");
        url.set_query((!query.is_empty()).then_some(&query));
    }
    Ok(reuse)
}

fn validate_listener_protocols(
    listeners: &[TransportListenerConfig],
    has_server_protocol: bool,
) -> anyhow::Result<()> {
    if has_server_protocol {
        return Ok(());
    }
    if let Some(listener) = listeners
        .iter()
        .find(|listener| !listener.supports_raw_handler())
    {
        anyhow::bail!(
            "listener {} requires a server protocol upgrader",
            listener.url()
        );
    }
    Ok(())
}

impl ListenerPlanRequest {
    pub(crate) fn new(self_id: uuid::Uuid, listeners: Vec<Url>, enable_ipv6: bool) -> Self {
        Self {
            self_id,
            listeners,
            enable_ipv6,
        }
    }
}

pub(crate) fn plan_listeners(
    request: ListenerPlanRequest,
    registry: &ListenerSchemeRegistry,
) -> ListenerPlan {
    let mut plan = ListenerPlan::default();
    plan.listeners.push(PlannedListener {
        url: ring_listener_url(request.self_id),
        kind: ListenerKind::Ring,
        must_succeed: true,
        source: ListenerPlanSource::Ring,
    });

    let explicit_listeners = request.listeners.clone();
    for url in request.listeners {
        let Some(kind) = registry.classify(&url) else {
            plan.failures.push(unsupported_listener(&url));
            continue;
        };

        plan.listeners.push(PlannedListener {
            url: url.clone(),
            kind,
            must_succeed: true,
            source: ListenerPlanSource::Configured,
        });

        if should_add_ipv6_shadow_listener(&url, request.enable_ipv6, registry, &explicit_listeners)
        {
            match ipv6_shadow_listener(&url) {
                Ok(ipv6_url) => plan.listeners.push(PlannedListener {
                    url: ipv6_url,
                    kind,
                    must_succeed: false,
                    source: ListenerPlanSource::Ipv6Shadow { original: url },
                }),
                Err(message) => plan.failures.push(ListenerPlanFailure { url, message }),
            }
        }
    }

    plan
}

pub(crate) fn ring_listener_url(self_id: uuid::Uuid) -> Url {
    format!("ring://{self_id}")
        .parse()
        .expect("ring listener url should be valid")
}

pub(crate) fn listener_default_port(scheme: &str) -> Option<u16> {
    crate::connectivity::protocol::protocol_default_port(scheme)
}

pub(crate) fn listener_url_bind_device(url: &Url) -> Option<String> {
    url.path().strip_prefix('/').and_then(|path| {
        if path.is_empty() {
            None
        } else {
            Some(String::from_utf8(percent_decode_str(path).collect()).unwrap())
        }
    })
}

pub(crate) fn unresolved_udp_session_listen_request(
    url: &Url,
    context: SocketContext,
) -> UdpSessionListenRequest {
    UdpSessionListenRequest::new(
        UdpBindOptions::port_bound_listener("0.0.0.0:0".parse().unwrap())
            .with_local_addr(None)
            .with_context(context)
            .with_bind_device(listener_url_bind_device(url)),
    )
}

pub(crate) fn unresolved_tcp_listener_options(context: SocketContext) -> TcpListenOptions {
    TcpListenOptions::direct_connect("0.0.0.0:0".parse().unwrap())
        .with_bind(TcpBindOptions::default().with_context(context))
}

pub(crate) fn is_url_host_ipv6(url: &Url) -> bool {
    url.host_str().is_some_and(|h| h.contains(':'))
}

pub(crate) fn is_url_host_unspecified(url: &Url) -> bool {
    if let Ok(ip) = IpAddr::from_str(url.host_str().unwrap_or_default()) {
        ip.is_unspecified()
    } else {
        false
    }
}

fn should_add_ipv6_shadow_listener(
    url: &Url,
    enable_ipv6: bool,
    registry: &ListenerSchemeRegistry,
    listeners: &[Url],
) -> bool {
    enable_ipv6
        && registry.allows_ipv6_shadow(url)
        && !is_url_host_ipv6(url)
        && is_url_host_unspecified(url)
        && (url.scheme() != "quic" || !has_explicit_ipv6_listener(listeners, url))
}

fn ipv6_shadow_listener(url: &Url) -> Result<Url, String> {
    let mut ipv6_url = url.clone();
    ipv6_url
        .set_host(Some("[::]"))
        .map_err(|_| format!("failed to set ipv6 host for listener: {url}"))?;
    Ok(ipv6_url)
}

fn has_explicit_ipv6_listener(listeners: &[Url], original: &Url) -> bool {
    let port = original
        .port()
        .or_else(|| listener_default_port(original.scheme()));
    port.is_some_and(|port| port != 0)
        && listeners.iter().any(|url| {
            url.scheme() == original.scheme()
                && url.host_str() == Some("[::]")
                && url.port().or_else(|| listener_default_port(url.scheme())) == port
                && listener_url_bind_device(url) == listener_url_bind_device(original)
        })
}

fn unsupported_listener(url: &Url) -> ListenerPlanFailure {
    ListenerPlanFailure {
        url: url.clone(),
        message: format!("failed to get listener by url: {url}, maybe not supported"),
    }
}

fn normalize_scheme(scheme: impl Into<String>) -> String {
    scheme.into().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_reuse_addr_rejects_ambiguous_listener_options() {
        for query in [
            "reuse_addr",
            "reuse_addr=1",
            "reuse_addr=true&reuse_addr=false",
        ] {
            let mut url = Url::parse(&format!("udp://0.0.0.0:11010?{query}")).unwrap();
            assert!(take_udp_reuse_addr(&mut url).is_err(), "{query}");
        }
    }

    fn registry() -> ListenerSchemeRegistry {
        ListenerSchemeRegistry::new()
            .support("tcp", ListenerKind::TcpStream)
            .support("udp", ListenerKind::UdpSession)
            .support("quic", ListenerKind::UdpSession)
            .support("faketcp", ListenerKind::External)
            .disable_ipv6_shadow("faketcp")
    }

    #[test]
    fn listener_plan_adds_ring_and_configured_listener() {
        let self_id = uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let plan = plan_listeners(
            ListenerPlanRequest::new(
                self_id,
                vec!["udp://127.0.0.1:11010".parse().unwrap()],
                false,
            ),
            &registry(),
        );

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(
            plan.listeners
                .iter()
                .map(|entry| (&entry.url, entry.kind, entry.must_succeed))
                .collect::<Vec<_>>(),
            vec![
                (
                    &"ring://00000000-0000-0000-0000-000000000001"
                        .parse()
                        .unwrap(),
                    ListenerKind::Ring,
                    true
                ),
                (
                    &"udp://127.0.0.1:11010".parse().unwrap(),
                    ListenerKind::UdpSession,
                    true
                ),
            ]
        );
    }

    #[test]
    fn listener_plan_adds_ipv6_shadow_for_unspecified_ip_listener() {
        let plan = plan_listeners(
            ListenerPlanRequest::new(
                uuid::Uuid::new_v4(),
                vec!["tcp://0.0.0.0:11010".parse().unwrap()],
                true,
            ),
            &registry(),
        );

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(plan.listeners.len(), 3);
        assert_eq!(plan.listeners[2].url, "tcp://[::]:11010".parse().unwrap());
        assert!(!plan.listeners[2].must_succeed);
        assert!(matches!(
            plan.listeners[2].source,
            ListenerPlanSource::Ipv6Shadow { .. }
        ));
    }

    #[test]
    fn listener_plan_adds_ipv6_shadow_for_quic() {
        let original: Url = "quic://0.0.0.0:11012".parse().unwrap();
        let plan = plan_listeners(
            ListenerPlanRequest::new(uuid::Uuid::new_v4(), vec![original.clone()], true),
            &registry(),
        );

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(plan.listeners.len(), 3);
        assert_eq!(plan.listeners[1].url, original);
        assert_eq!(plan.listeners[1].kind, ListenerKind::UdpSession);
        assert!(plan.listeners[1].must_succeed);
        assert_eq!(plan.listeners[1].source, ListenerPlanSource::Configured);
        assert_eq!(plan.listeners[2].url, "quic://[::]:11012".parse().unwrap());
        assert_eq!(plan.listeners[2].kind, ListenerKind::UdpSession);
        assert!(!plan.listeners[2].must_succeed);
        assert_eq!(
            plan.listeners[2].source,
            ListenerPlanSource::Ipv6Shadow { original }
        );
    }

    #[test]
    fn listener_plan_skips_quic_ipv6_shadow_when_ipv6_disabled() {
        let original: Url = "quic://0.0.0.0:11012".parse().unwrap();
        let plan = plan_listeners(
            ListenerPlanRequest::new(uuid::Uuid::new_v4(), vec![original.clone()], false),
            &registry(),
        );

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(plan.listeners.len(), 2);
        assert_eq!(plan.listeners[1].url, original);
    }

    #[test]
    fn listener_plan_skips_quic_ipv6_shadow_for_specific_addresses() {
        for url in [
            "quic://127.0.0.1:11012",
            "quic://192.168.1.10:11012",
            "quic://[::]:11012",
            "quic://[::1]:11012",
            "quic://localhost:11012",
        ] {
            let original: Url = url.parse().unwrap();
            let plan = plan_listeners(
                ListenerPlanRequest::new(uuid::Uuid::new_v4(), vec![original.clone()], true),
                &registry(),
            );

            assert_eq!(plan.failures, Vec::new());
            assert_eq!(plan.listeners.len(), 2);
            assert_eq!(plan.listeners[1].url, original);
        }
    }

    #[test]
    fn listener_plan_skips_quic_ipv6_shadow_for_explicit_listener() {
        for (urls, expected) in [
            (["quic://0.0.0.0:11012", "quic://[::]:11012"], 3),
            (["quic://[::]:11012", "quic://0.0.0.0:11012"], 3),
            (["quic://0.0.0.0", "quic://[::]"], 3),
            (["quic://0.0.0.0:11012/eth0", "quic://[::]:11012/eth1"], 4),
            (["quic://0.0.0.0:0", "quic://[::]:0"], 4),
        ] {
            let urls = urls.map(|url| url.parse().unwrap()).to_vec();
            let plan = plan_listeners(
                ListenerPlanRequest::new(uuid::Uuid::new_v4(), urls, true),
                &registry(),
            );

            assert_eq!(plan.failures, Vec::new());
            assert_eq!(plan.listeners.len(), expected, "{plan:?}");
            if expected == 3 {
                assert!(plan.listeners.iter().all(|entry| entry.must_succeed));
            }
        }
    }

    struct QuicServerProtocol;

    #[async_trait::async_trait]
    impl ServerProtocolUpgrader<()> for QuicServerProtocol {
        fn supports_scheme(&self, scheme: &str) -> bool {
            matches!(scheme, "quic" | "faketcp")
        }

        async fn upgrade_tcp(
            &self,
            _socket: (),
            _local_url: Url,
        ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
            unreachable!()
        }

        async fn upgrade_udp(
            &self,
            _session: crate::socket::udp::UdpSession,
            _local_url: Url,
            _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
        ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
            unreachable!()
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: (),
            _local_url: Url,
            _remote_url: Option<Url>,
        ) -> anyhow::Result<crate::connectivity::protocol::ServerProtocolUpgrade> {
            unreachable!()
        }
    }

    #[test]
    fn prepare_listener_plan_adds_ipv6_shadow_for_quic() {
        let original: Url = "quic://0.0.0.0:11012".parse().unwrap();
        let config =
            ListenerRuntimeConfig::new(vec![original.clone()], true, SocketContext::default());

        let plan = prepare_listener_plan::<(), ()>(
            Some(&config),
            uuid::Uuid::new_v4(),
            Some(&QuicServerProtocol),
            None,
        )
        .unwrap();

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(plan.transports.len(), 3);
        assert_eq!(plan.transports[1].url(), &original);
        assert!(plan.transports[1].must_succeed());
        assert!(matches!(
            &plan.transports[1],
            TransportListenerConfig::Udp {
                accept_kind: UdpSessionAcceptKind::Classified(
                    crate::socket::udp::UdpSessionProtocol::Quic
                ),
                ..
            }
        ));
        assert_eq!(
            plan.transports[2].url(),
            &"quic://[::]:11012".parse().unwrap()
        );
        assert!(!plan.transports[2].must_succeed());
        assert!(matches!(
            &plan.transports[2],
            TransportListenerConfig::Udp {
                accept_kind: UdpSessionAcceptKind::Classified(
                    crate::socket::udp::UdpSessionProtocol::Quic
                ),
                ..
            }
        ));
    }

    #[test]
    fn listener_plan_skips_ipv6_shadow_for_excluded_schemes() {
        let plan = plan_listeners(
            ListenerPlanRequest::new(
                uuid::Uuid::new_v4(),
                vec!["faketcp://0.0.0.0:11013".parse().unwrap()],
                true,
            ),
            &registry(),
        );

        assert_eq!(plan.failures, Vec::new());
        assert_eq!(plan.listeners.len(), 2);
    }

    #[test]
    fn listener_plan_reports_unsupported_scheme() {
        let url = "http://0.0.0.0:8080".parse().unwrap();
        let plan = plan_listeners(
            ListenerPlanRequest::new(uuid::Uuid::new_v4(), vec![url], true),
            &registry(),
        );

        assert_eq!(plan.listeners.len(), 1);
        assert_eq!(plan.failures.len(), 1);
        assert_eq!(
            plan.failures[0].message,
            "failed to get listener by url: http://0.0.0.0:8080/, maybe not supported"
        );
    }

    #[test]
    fn listener_url_bind_device_decodes_url_path() {
        let url = "udp://0.0.0.0:11010/eth%2Btest".parse().unwrap();

        assert_eq!(listener_url_bind_device(&url), Some("eth+test".to_owned()));
    }
}

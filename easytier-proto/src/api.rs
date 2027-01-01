pub mod config {
    include!(concat!(env!("OUT_DIR"), "/api.config.rs"));
    #[cfg(feature = "json-rpc")]
    include!(concat!(env!("OUT_DIR"), "/api.config.serde.rs"));

    pub struct Patchable<T> {
        pub action: Option<ConfigPatchAction>,
        pub value: Option<T>,
    }

    impl TryFrom<RoutePatch> for Patchable<cidr::Ipv4Cidr> {
        type Error = anyhow::Error;

        fn try_from(value: RoutePatch) -> Result<Self, Self::Error> {
            Ok(Patchable {
                action: ConfigPatchAction::try_from(value.action).ok(),
                value: value.cidr.map(TryInto::try_into).transpose()?,
            })
        }
    }

    impl From<ExitNodePatch> for Patchable<std::net::IpAddr> {
        fn from(value: ExitNodePatch) -> Self {
            Patchable {
                action: ConfigPatchAction::try_from(value.action).ok(),
                value: value.node.map(Into::into),
            }
        }
    }

    impl From<StringPatch> for Patchable<String> {
        fn from(value: StringPatch) -> Self {
            Patchable {
                action: ConfigPatchAction::try_from(value.action).ok(),
                value: Some(value.value),
            }
        }
    }

    impl From<UrlPatch> for Patchable<url::Url> {
        fn from(value: UrlPatch) -> Self {
            Patchable {
                action: ConfigPatchAction::try_from(value.action).ok(),
                value: value.url.map(Into::into),
            }
        }
    }

    pub fn patch_vec<T>(v: &mut Vec<T>, patches: Vec<Patchable<T>>)
    where
        T: PartialEq,
    {
        patch_vec_by(v, patches, T::eq)
    }

    pub fn patch_vec_by<T>(
        v: &mut Vec<T>,
        patches: Vec<Patchable<T>>,
        matches: impl Fn(&T, &T) -> bool,
    ) {
        for patch in patches {
            match patch.action {
                Some(ConfigPatchAction::Add) => {
                    if let Some(value) = patch.value {
                        v.push(value);
                    }
                }
                Some(ConfigPatchAction::Remove) => {
                    if let Some(value) = patch.value {
                        v.retain(|x| !matches(x, &value));
                    }
                }
                Some(ConfigPatchAction::Clear) => {
                    v.clear();
                }
                None => {}
            }
        }
    }
}

pub mod instance {
    use std::fmt::{Display, Formatter};

    include!(concat!(env!("OUT_DIR"), "/api.instance.rs"));
    #[cfg(feature = "json-rpc")]
    include!(concat!(env!("OUT_DIR"), "/api.instance.serde.rs"));

    impl From<crate::core_peer::peer::PeerConnStats> for PeerConnStats {
        fn from(value: crate::core_peer::peer::PeerConnStats) -> Self {
            Self {
                rx_bytes: value.rx_bytes,
                tx_bytes: value.tx_bytes,
                rx_packets: value.rx_packets,
                tx_packets: value.tx_packets,
                latency_us: value.latency_us,
            }
        }
    }

    impl From<crate::core_peer::peer::PeerConnFecStats> for PeerConnFecStats {
        fn from(value: crate::core_peer::peer::PeerConnFecStats) -> Self {
            Self {
                active: value.active,
                tx_sources: value.tx_sources,
                tx_repairs: value.tx_repairs,
                tx_source_bytes: value.tx_source_bytes,
                tx_repair_bytes: value.tx_repair_bytes,
                rx_sources: value.rx_sources,
                rx_repairs: value.rx_repairs,
                recovered: value.recovered,
                duplicates: value.duplicates,
                invalid_packets: value.invalid_packets,
            }
        }
    }

    impl From<crate::core_peer::peer::PeerConnInfo> for PeerConnInfo {
        fn from(value: crate::core_peer::peer::PeerConnInfo) -> Self {
            Self {
                conn_id: value.conn_id,
                my_peer_id: value.my_peer_id,
                peer_id: value.peer_id,
                features: value.features,
                tunnel: value.tunnel,
                stats: value.stats.map(Into::into),
                fec: value.fec.map(Into::into),
                loss_rate: value.loss_rate,
                is_client: value.is_client,
                network_name: value.network_name,
                is_closed: value.is_closed,
                noise_local_static_pubkey: value.noise_local_static_pubkey,
                noise_remote_static_pubkey: value.noise_remote_static_pubkey,
                secure_auth_level: value.secure_auth_level,
                peer_identity_type: value.peer_identity_type,
            }
        }
    }

    impl From<crate::core_peer::peer::PeerInfo> for PeerInfo {
        fn from(value: crate::core_peer::peer::PeerInfo) -> Self {
            Self {
                peer_id: value.peer_id,
                conns: value.conns.into_iter().map(Into::into).collect(),
                default_conn_id: value.default_conn_id,
                directly_connected_conns: value.directly_connected_conns,
            }
        }
    }

    impl From<crate::core_peer::peer::Route> for Route {
        fn from(value: crate::core_peer::peer::Route) -> Self {
            Self {
                peer_id: value.peer_id,
                ipv4_addr: value.ipv4_addr,
                next_hop_peer_id: value.next_hop_peer_id,
                cost: value.cost,
                path_latency: value.path_latency,
                proxy_cidrs: value.proxy_cidrs,
                hostname: value.hostname,
                stun_info: value.stun_info,
                inst_id: value.inst_id,
                version: value.version,
                feature_flag: value.feature_flag,
                next_hop_peer_id_latency_first: value.next_hop_peer_id_latency_first,
                cost_latency_first: value.cost_latency_first,
                path_latency_latency_first: value.path_latency_latency_first,
                ipv6_addr: value.ipv6_addr,
                public_ipv6_addr: value.public_ipv6_addr,
                ipv6_public_addr_prefix: value.ipv6_public_addr_prefix,
            }
        }
    }

    impl From<crate::core_peer::peer::PublicIpv6LeaseInfo> for PublicIpv6LeaseInfo {
        fn from(value: crate::core_peer::peer::PublicIpv6LeaseInfo) -> Self {
            Self {
                peer_id: value.peer_id,
                inst_id: value.inst_id,
                leased_addr: value.leased_addr,
                valid_until_unix_seconds: value.valid_until_unix_seconds,
                reused: value.reused,
            }
        }
    }

    impl From<crate::core_peer::peer::ListPublicIpv6InfoResponse> for ListPublicIpv6InfoResponse {
        fn from(value: crate::core_peer::peer::ListPublicIpv6InfoResponse) -> Self {
            Self {
                provider_prefix: value.provider_prefix,
                provider_leases: value.provider_leases.into_iter().map(Into::into).collect(),
            }
        }
    }

    impl Display for PeerConnInfo {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PeerConnInfo")
                .field("my_peer_id", &self.my_peer_id)
                .field("dst_peer_id", &self.peer_id)
                .field("tunnel_info", &self.tunnel)
                .finish()
        }
    }

    impl PeerRoutePair {
        pub fn get_latency_ms(&self) -> Option<f64> {
            let mut ret = u64::MAX;
            let p = self.peer.as_ref()?;
            let default_conn_id = p.default_conn_id.map(|id| id.to_string());
            for conn in p.conns.iter() {
                let Some(stats) = &conn.stats else {
                    continue;
                };
                if default_conn_id == Some(conn.conn_id.to_string()) {
                    return Some(f64::from(stats.latency_us as u32) / 1000.0);
                }
                ret = ret.min(stats.latency_us);
            }

            if ret == u64::MAX {
                None
            } else {
                Some(f64::from(ret as u32) / 1000.0)
            }
        }

        pub fn get_rx_bytes(&self) -> Option<u64> {
            let mut ret = 0;
            let p = self.peer.as_ref()?;
            for conn in p.conns.iter() {
                let Some(stats) = &conn.stats else {
                    continue;
                };
                ret += stats.rx_bytes;
            }

            if ret == 0 { None } else { Some(ret) }
        }

        pub fn get_tx_bytes(&self) -> Option<u64> {
            let mut ret = 0;
            let p = self.peer.as_ref()?;
            for conn in p.conns.iter() {
                let Some(stats) = &conn.stats else {
                    continue;
                };
                ret += stats.tx_bytes;
            }

            if ret == 0 { None } else { Some(ret) }
        }

        pub fn get_loss_rate(&self) -> Option<f64> {
            let p = self.peer.as_ref()?;
            let default_conn_id = p.default_conn_id.map(|id| id.to_string());
            let mut ret = None;
            for conn in p.conns.iter() {
                if default_conn_id == Some(conn.conn_id.to_string()) {
                    return Some(conn.loss_rate as f64);
                }

                ret.get_or_insert(conn.loss_rate as f64);
            }

            ret
        }

        fn get_tunnel_proto_str(tunnel_info: &super::super::common::TunnelInfo) -> String {
            tunnel_info.display_tunnel_type()
        }

        pub fn get_conn_protos(&self) -> Option<Vec<String>> {
            let mut ret = vec![];
            let p = self.peer.as_ref()?;
            for conn in p.conns.iter() {
                let Some(tunnel_info) = &conn.tunnel else {
                    continue;
                };
                // insert if not exists
                let tunnel_type = Self::get_tunnel_proto_str(tunnel_info);
                if !ret.contains(&tunnel_type) {
                    ret.push(tunnel_type);
                }
            }

            if ret.is_empty() { None } else { Some(ret) }
        }

        pub fn get_udp_nat_type(&self) -> String {
            use crate::proto::common::NatType;
            let mut ret = NatType::Unknown;
            if let Some(r) = &self.route.clone().unwrap_or_default().stun_info {
                ret = NatType::try_from(r.udp_nat_type).unwrap();
            }
            format!("{:?}", ret)
        }

        /// Returns the resolved (actual) remote socket address for the default
        /// connection, e.g. `quic://203.0.113.5:443`.
        ///
        /// When no tunnel info is present (local/self row) returns `None`.
        /// Falls back to `remote_addr` when `resolved_remote_addr` is not set.
        pub fn get_remote_addr(&self) -> Option<String> {
            let p = self.peer.as_ref()?;
            for conn in &p.conns {
                let Some(tunnel) = conn.tunnel.as_ref() else {
                    continue;
                };
                if let Some(addr) = tunnel.display_remote_addr() {
                    return Some(addr);
                }
            }
            None
        }

        /// Returns the local bound address for the default connection, e.g.
        /// `quic://192.168.1.2:54321`.
        pub fn get_local_addr(&self) -> Option<String> {
            let p = self.peer.as_ref()?;
            for conn in &p.conns {
                let Some(tunnel) = conn.tunnel.as_ref() else {
                    continue;
                };
                if let Some(addr) = tunnel.display_local_addr() {
                    return Some(addr);
                }
            }
            None
        }
    }

    pub fn list_peer_route_pair(peers: Vec<PeerInfo>, routes: Vec<Route>) -> Vec<PeerRoutePair> {
        let mut pairs: Vec<PeerRoutePair> = vec![];

        for route in routes.iter() {
            let peer = peers.iter().find(|peer| peer.peer_id == route.peer_id);
            let pair = PeerRoutePair {
                route: Some(route.clone()),
                peer: peer.cloned(),
            };

            pairs.push(pair);
        }

        pairs.sort_by(|a, b| {
            let a_is_public_server = a
                .route
                .as_ref()
                .and_then(|r| r.feature_flag.as_ref())
                .is_some_and(|f| f.is_public_server);

            let b_is_public_server = b
                .route
                .as_ref()
                .and_then(|r| r.feature_flag.as_ref())
                .is_some_and(|f| f.is_public_server);

            if a_is_public_server != b_is_public_server {
                return if a_is_public_server {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Greater
                };
            }

            let a_ip = a
                .route
                .as_ref()
                .and_then(|r| r.ipv4_addr.as_ref())
                .and_then(|ipv4| ipv4.address.as_ref())
                .map_or(0, |addr| addr.addr);

            let b_ip = b
                .route
                .as_ref()
                .and_then(|r| r.ipv4_addr.as_ref())
                .and_then(|ipv4| ipv4.address.as_ref())
                .map_or(0, |addr| addr.addr);

            a_ip.cmp(&b_ip)
        });

        pairs
    }
}

pub mod logger {
    include!(concat!(env!("OUT_DIR"), "/api.logger.rs"));
    #[cfg(feature = "json-rpc")]
    include!(concat!(env!("OUT_DIR"), "/api.logger.serde.rs"));
}

pub mod manage {
    use std::net::SocketAddr;

    include!(concat!(env!("OUT_DIR"), "/api.manage.rs"));
    #[cfg(feature = "json-rpc")]
    include!(concat!(env!("OUT_DIR"), "/api.manage.serde.rs"));

    impl PortForwardConfig {
        pub fn socket_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
            fn endpoint(ip: &str, port: u32) -> Option<SocketAddr> {
                if ip.starts_with('[') {
                    return format!("{ip}:{port}").parse().ok();
                }
                Some(SocketAddr::new(ip.parse().ok()?, port.try_into().ok()?))
            }

            Some((
                endpoint(&self.bind_ip, self.bind_port)?,
                endpoint(&self.dst_ip, self.dst_port)?,
            ))
        }
    }

    impl std::fmt::Debug for ManagedCredentialConfig {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("ManagedCredentialConfig")
                .field("credential_id", &self.credential_id)
                .field("credential_secret", &"<redacted>")
                .field("groups", &self.groups)
                .field("allow_relay", &self.allow_relay)
                .field("allowed_proxy_cidrs", &self.allowed_proxy_cidrs)
                .field("expiry_unix", &self.expiry_unix)
                .field("reusable", &self.reusable)
                .finish()
        }
    }

    impl std::fmt::Debug for VpnPortalConfig {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("VpnPortalConfig")
                .field("wireguard_listen", &self.wireguard_listen)
                .field(
                    "wireguard_private_key",
                    &self.wireguard_private_key.as_ref().map(|_| "<redacted>"),
                )
                .field("clients", &self.clients)
                .finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use prost::Message;

    use super::instance::{PeerConnInfo, PeerInfo, PeerRoutePair};
    use super::manage::{
        ListNetworkInstanceRequest, ListNetworkInstanceResponse, WebClientService,
        WebClientServiceClient, WebClientServiceDescriptor, WebClientServiceMethodDescriptor,
    };
    use crate::proto::common::Uuid;
    use crate::proto::rpc_types::controller::BaseController;
    use crate::proto::rpc_types::descriptor::ServiceDescriptor;
    use crate::proto::rpc_types::error::Error;
    use crate::proto::rpc_types::handler::Handler;

    #[test]
    fn vpn_portal_debug_redacts_private_key() {
        let config = super::manage::VpnPortalConfig {
            enabled: None,
            wireguard_listen: "0.0.0.0:51820".to_owned(),
            wireguard_private_key: Some("private-key-material".to_owned()),
            clients: Vec::new(),
        };

        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("private-key-material"));
    }

    #[test]
    fn managed_credential_debug_redacts_secret() {
        let credential = super::manage::ManagedCredentialConfig {
            credential_id: "managed".to_owned(),
            credential_secret: "private-key-material".to_owned(),
            ..Default::default()
        };

        let debug = format!("{credential:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("private-key-material"));
    }

    #[derive(Clone, Default)]
    struct WebClientServiceJsonCallHandler;

    #[async_trait::async_trait]
    impl Handler for WebClientServiceJsonCallHandler {
        type Descriptor = WebClientServiceDescriptor;
        type Controller = BaseController;

        async fn call(
            &self,
            _ctrl: Self::Controller,
            method: <Self::Descriptor as ServiceDescriptor>::Method,
            input: Bytes,
        ) -> crate::proto::rpc_types::error::Result<Bytes> {
            match method {
                WebClientServiceMethodDescriptor::ListNetworkInstance => {
                    let _req = ListNetworkInstanceRequest::decode(input.as_ref()).unwrap();
                    let resp = ListNetworkInstanceResponse {
                        inst_ids: vec![Uuid {
                            part1: 1,
                            part2: 2,
                            part3: 3,
                            part4: 4,
                        }],
                    };
                    Ok(Bytes::from(resp.encode_to_vec()))
                }
                _ => Err(Error::ExecutionError(anyhow::anyhow!(
                    "unsupported method in test handler"
                ))),
            }
        }
    }

    #[tokio::test]
    async fn web_client_service_call_json_method_supports_snake_and_proto_method_name() {
        let client = WebClientServiceClient::new(WebClientServiceJsonCallHandler);

        let snake_result = client
            .json_call_method(
                BaseController::default(),
                "list_network_instance",
                serde_json::json!({}),
            )
            .await
            .unwrap();
        assert_eq!(
            snake_result["inst_ids"][0],
            serde_json::json!({
                "part1": 1,
                "part2": 2,
                "part3": 3,
                "part4": 4
            })
        );

        let proto_result = client
            .json_call_method(
                BaseController::default(),
                "ListNetworkInstance",
                serde_json::json!({}),
            )
            .await
            .unwrap();
        assert_eq!(proto_result["inst_ids"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn web_client_service_call_json_method_rejects_unknown_method() {
        let client = WebClientServiceClient::new(WebClientServiceJsonCallHandler);
        let ret = client
            .json_call_method(
                BaseController::default(),
                "not_exist_method",
                serde_json::json!({}),
            )
            .await;
        assert!(ret.is_err());
    }

    #[test]
    fn peer_route_pair_loss_rate_uses_default_conn() {
        let default_conn_id = uuid::Uuid::new_v4();
        let pair = PeerRoutePair {
            peer: Some(PeerInfo {
                default_conn_id: Some(default_conn_id.into()),
                conns: vec![
                    PeerConnInfo {
                        conn_id: uuid::Uuid::new_v4().to_string(),
                        loss_rate: 0.8,
                        ..Default::default()
                    },
                    PeerConnInfo {
                        conn_id: default_conn_id.to_string(),
                        loss_rate: 0.4,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        assert!(
            pair.get_loss_rate()
                .is_some_and(|loss_rate| (loss_rate - 0.4).abs() < 1e-6)
        );
    }

    #[test]
    fn peer_route_pair_loss_rate_falls_back_to_first_conn() {
        let pair = PeerRoutePair {
            peer: Some(PeerInfo {
                conns: vec![
                    PeerConnInfo {
                        conn_id: uuid::Uuid::new_v4().to_string(),
                        loss_rate: 0.0,
                        ..Default::default()
                    },
                    PeerConnInfo {
                        conn_id: uuid::Uuid::new_v4().to_string(),
                        loss_rate: 0.7,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        assert_eq!(pair.get_loss_rate(), Some(0.0));
    }

    #[cfg(feature = "json-rpc")]
    #[test]
    fn peer_route_pair_json_omits_zero_loss_rate_and_preserves_nonzero_loss_rate() {
        let pair = PeerRoutePair {
            peer: Some(PeerInfo {
                conns: vec![
                    PeerConnInfo {
                        conn_id: "zero-loss".to_owned(),
                        loss_rate: 0.0,
                        ..Default::default()
                    },
                    PeerConnInfo {
                        conn_id: "nonzero-loss".to_owned(),
                        loss_rate: 0.25,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        let json = serde_json::to_value(pair).unwrap();
        let conns = json["peer"]["conns"].as_array().unwrap();
        assert!(!conns[0].as_object().unwrap().contains_key("loss_rate"));
        assert_eq!(conns[1]["loss_rate"], serde_json::json!(0.25));
    }

    #[cfg(feature = "json-rpc")]
    #[test]
    fn peer_route_pair_json_stun_info_uses_enum_names_and_omits_unknown_nat() {
        use super::instance::Route;
        use crate::proto::common::{NatType, StunInfo};

        let known = PeerRoutePair {
            route: Some(Route {
                stun_info: Some(StunInfo {
                    udp_nat_type: NatType::FullCone as i32,
                    tcp_nat_type: NatType::NoPat as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let unknown = PeerRoutePair {
            route: Some(Route {
                stun_info: Some(StunInfo::default()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let known_json = serde_json::to_value(known).unwrap();
        assert_eq!(
            known_json["route"]["stun_info"]["udp_nat_type"],
            serde_json::json!("FullCone")
        );
        assert_eq!(
            known_json["route"]["stun_info"]["tcp_nat_type"],
            serde_json::json!("NoPAT")
        );

        let unknown_json = serde_json::to_value(unknown).unwrap();
        assert_eq!(unknown_json["route"]["stun_info"], serde_json::json!({}));
    }

    #[test]
    fn peer_route_pair_get_remote_addr_returns_resolved() {
        use super::instance::{PeerConnInfo, PeerInfo, Route};
        use crate::proto::common::{TunnelInfo, Url};

        let pair = PeerRoutePair {
            route: Some(Route { peer_id: 1, ..Default::default() }),
            peer: Some(PeerInfo {
                peer_id: 1,
                conns: vec![PeerConnInfo {
                    conn_id: "c1".to_string(),
                    tunnel: Some(TunnelInfo {
                        tunnel_type: "quic".to_string(),
                        local_addr: Some(Url {
                            url: "quic://192.168.1.2:54321".to_string(),
                        }),
                        remote_addr: Some(Url {
                            url: "quic://relay.example.com:443".to_string(),
                        }),
                        resolved_remote_addr: Some(Url {
                            url: "quic://203.0.113.5:443".to_string(),
                        }),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        assert_eq!(
            pair.get_remote_addr(),
            Some("quic://203.0.113.5:443".to_string())
        );
    }

    #[test]
    fn peer_route_pair_get_remote_addr_fallback_to_remote() {
        use super::instance::{PeerConnInfo, PeerInfo, Route};
        use crate::proto::common::{TunnelInfo, Url};

        let pair = PeerRoutePair {
            route: Some(Route { peer_id: 1, ..Default::default() }),
            peer: Some(PeerInfo {
                peer_id: 1,
                conns: vec![PeerConnInfo {
                    conn_id: "c1".to_string(),
                    tunnel: Some(TunnelInfo {
                        tunnel_type: "tcp".to_string(),
                        local_addr: None,
                        remote_addr: Some(Url {
                            url: "tcp://1.2.3.4:11010".to_string(),
                        }),
                        resolved_remote_addr: None,
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        assert_eq!(
            pair.get_remote_addr(),
            Some("tcp://1.2.3.4:11010".to_string())
        );
    }

    #[test]
    fn peer_route_pair_get_local_addr() {
        use super::instance::{PeerConnInfo, PeerInfo, Route};
        use crate::proto::common::{TunnelInfo, Url};

        let pair = PeerRoutePair {
            route: Some(Route { peer_id: 1, ..Default::default() }),
            peer: Some(PeerInfo {
                peer_id: 1,
                conns: vec![PeerConnInfo {
                    conn_id: "c1".to_string(),
                    tunnel: Some(TunnelInfo {
                        tunnel_type: "quic".to_string(),
                        local_addr: Some(Url {
                            url: "quic://192.168.1.2:54321".to_string(),
                        }),
                        remote_addr: None,
                        resolved_remote_addr: None,
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        assert_eq!(
            pair.get_local_addr(),
            Some("quic://192.168.1.2:54321".to_string())
        );
    }

    #[test]
    fn peer_route_pair_get_remote_addr_returns_none_when_no_tunnel() {
        use super::instance::{PeerConnInfo, PeerInfo, Route};

        let pair = PeerRoutePair {
            route: Some(Route { peer_id: 1, ..Default::default() }),
            peer: Some(PeerInfo {
                peer_id: 1,
                conns: vec![PeerConnInfo {
                    conn_id: "c1".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        };
        assert!(pair.get_remote_addr().is_none());
        assert!(pair.get_local_addr().is_none());
    }

    #[test]
    fn peer_route_pair_skips_connection_without_tunnel() {
        use super::instance::{PeerConnInfo, PeerInfo, Route};
        use crate::proto::common::{TunnelInfo, Url};

        let pair = PeerRoutePair {
            route: Some(Route { peer_id: 1, ..Default::default() }),
            peer: Some(PeerInfo {
                conns: vec![
                    PeerConnInfo::default(),
                    PeerConnInfo {
                        tunnel: Some(TunnelInfo {
                            local_addr: Some(Url { url: "tcp://local:1".to_string() }),
                            remote_addr: Some(Url { url: "tcp://remote:2".to_string() }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
        };
        assert_eq!(pair.get_local_addr().as_deref(), Some("tcp://local:1"));
        assert_eq!(pair.get_remote_addr().as_deref(), Some("tcp://remote:2"));
    }
}

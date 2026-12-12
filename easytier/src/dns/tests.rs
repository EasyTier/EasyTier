use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use easytier_core::config::PeerId;
use easytier_core::config::toml::{ConfigLoader as _, TomlConfig};
use easytier_core::process_runtime::CoreProcessRuntime;
use hickory_net::client::{Client, ClientHandle};
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::udp::UdpClientStream;
use hickory_net::xfer::Protocol;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use hickory_server::server::Request;

use crate::dns::peer_mgr::DnsPeerMgr;
use crate::instance::test_instance::TestInstance;

fn find_free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("failed to bind temp udp socket")
        .local_addr()
        .expect("failed to get local addr")
        .port()
}

pub(crate) fn new_request(name: &str, rtype: RecordType) -> anyhow::Result<Request> {
    let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::new(Name::from_ascii(name)?, rtype));

    let mut bytes = Vec::new();
    msg.emit(&mut BinEncoder::new(&mut bytes))?;

    Ok(Request::from_bytes(
        bytes,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        Protocol::Udp,
    )?)
}

pub(crate) fn has_a_answer(message: &Message, expected: Ipv4Addr) -> bool {
    message
        .answers
        .iter()
        .any(|record| matches!(record.data, RData::A(addr) if *addr == expected))
}

pub(crate) fn has_exported_zone(
    snapshot: &crate::proto::dns::DnsSnapshot,
    origin_prefix: &str,
) -> bool {
    snapshot
        .zones
        .iter()
        .flat_map(|zones| &zones.items)
        .any(|zone| {
            zone.origin
                .as_deref()
                .is_some_and(|origin| origin.starts_with(origin_prefix))
        })
}

fn cfg_with_listener(name: &str, ipv4: &str, domain: &str, listener_port: u16) -> String {
    format!(
        r#"
instance_name = "dns-int-{name}"
ipv4 = "{ipv4}"
listeners = []

[flags]
no_tun = true

[dns]
name = "{name}"
domain = "{domain}"
addresses = []
listeners = ["udp://127.0.0.1:{listener_port}"]
"#
    )
}

pub(crate) async fn start_test_instance(
    config_str: &str,
    process: Arc<CoreProcessRuntime>,
) -> TestInstance {
    let config = TomlConfig::new_from_str(config_str).expect("invalid test config");
    let mut inst = TestInstance::new_with_process_runtime(config, process);
    inst.run().await.expect("test instance should start");
    inst
}

fn ring_url(inst: &TestInstance) -> url::Url {
    inst.get_core_instance()
        .running_listeners()
        .into_iter()
        .find(|u| u.scheme() == "ring")
        .expect("test instance should have a running ring listener")
}

pub(crate) fn connect_instances(a: &TestInstance, b: &TestInstance) {
    a.get_core_instance()
        .add_connector(ring_url(b))
        .expect("failed to add ring connector");
}

async fn disconnect_instances(a: &TestInstance, b: &TestInstance) {
    let _ = a.get_core_instance().remove_connector(&ring_url(b));
    let _ = b.get_core_instance().remove_connector(&ring_url(a));

    let peer_a = a.get_core_instance().peer_id();
    let peer_b = b.get_core_instance().peer_id();

    if let Some(conns) = a
        .get_core_instance()
        .peer_manager()
        .get_peer_map()
        .list_peer_conns(peer_b)
        .await
    {
        for conn in conns {
            if let Ok(conn_id) = conn.conn_id.parse() {
                let _ = a
                    .get_core_instance()
                    .close_peer_conn(peer_b, &conn_id)
                    .await;
            }
        }
    }
    if let Some(conns) = b
        .get_core_instance()
        .peer_manager()
        .get_peer_map()
        .list_peer_conns(peer_a)
        .await
    {
        for conn in conns {
            if let Ok(conn_id) = conn.conn_id.parse() {
                let _ = b
                    .get_core_instance()
                    .close_peer_conn(peer_a, &conn_id)
                    .await;
            }
        }
    }
}

pub(crate) async fn wait_route_appear(a: &TestInstance, target_peer_id: PeerId) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if a.get_core_instance()
            .route_snapshots()
            .await
            .iter()
            .any(|r| r.peer_id == target_peer_id)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "route to peer {target_peer_id} did not appear in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_route_disappear(a: &TestInstance, target_peer_id: PeerId) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if !a
            .get_core_instance()
            .route_snapshots()
            .await
            .iter()
            .any(|r| r.peer_id == target_peer_id)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "route to peer {target_peer_id} did not disappear in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn check_dns_record_at(server_addr: SocketAddr, domain: &str, expected_ip: &str) {
    let expected = expected_ip.parse::<Ipv4Addr>().unwrap();
    let name = Name::from_str(domain).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);

    loop {
        let stream = UdpClientStream::builder(server_addr, TokioRuntimeProvider::default()).build();
        let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(stream);
        let background_task = tokio::spawn(background);

        let query_result = tokio::time::timeout(
            Duration::from_secs(2),
            client.query(name.clone(), DNSClass::IN, RecordType::A),
        )
        .await;

        background_task.abort();
        let _ = background_task.await;

        let attempt_err = match query_result {
            Ok(Ok(response)) => {
                if response.answers.len() == 1
                    && let Some(resp) = response.answers.first()
                    && matches!(resp.data, RData::A(a) if a.0 == expected)
                {
                    return;
                }
                format!("unexpected response: {:?}", response.answers)
            }
            Ok(Err(e)) => format!("DNS query failed for domain '{domain}': {e}"),
            Err(_) => format!("DNS query timed out for domain '{domain}'"),
        };

        if Instant::now() >= deadline {
            panic!(
                "DNS query failed unexpectedly for domain '{domain}' after retries: {attempt_err}"
            );
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn check_dns_record_missing_at(server_addr: SocketAddr, domain: &str) {
    let name = Name::from_str(domain).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);

    loop {
        let stream = UdpClientStream::builder(server_addr, TokioRuntimeProvider::default()).build();
        let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(stream);
        let background_task = tokio::spawn(background);

        let query_result = tokio::time::timeout(
            Duration::from_secs(2),
            client.query(name.clone(), DNSClass::IN, RecordType::A),
        )
        .await;

        background_task.abort();
        let _ = background_task.await;

        let attempt_err = match query_result {
            Ok(Ok(response)) => {
                if response.answers.is_empty() {
                    return;
                }
                format!("unexpected non-empty response: {:?}", response.answers)
            }
            Ok(Err(e)) => format!("DNS query for missing record failed for domain '{domain}': {e}"),
            Err(_) => format!("DNS query for missing record timed out for domain '{domain}'"),
        };

        if Instant::now() >= deadline {
            panic!(
                "missing-record query failed unexpectedly for domain '{domain}' after retries: {attempt_err}"
            );
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn check_dns_unavailable_at(server_addr: SocketAddr, domain: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let name = Name::from_str(domain).unwrap();

    loop {
        let stream = UdpClientStream::builder(server_addr, TokioRuntimeProvider::default()).build();
        let (mut client, background) = Client::<TokioRuntimeProvider>::from_sender(stream);
        let background_task = tokio::spawn(background);

        let query_result = tokio::time::timeout(
            Duration::from_secs(1),
            client.query(name.clone(), DNSClass::IN, RecordType::A),
        )
        .await;

        background_task.abort();
        let _ = background_task.await;

        match query_result {
            Ok(Ok(response)) if !response.answers.is_empty() => {
                if Instant::now() >= deadline {
                    panic!(
                        "DNS endpoint {server_addr} still answered for '{domain}': {:?}",
                        response.answers
                    );
                }
            }
            _ => return,
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_peer_zone_visibility(
    inst: &TestInstance,
    target_peer_id: PeerId,
    zone_origin_substr: &str,
    expected_visible: bool,
) {
    let dns = DnsPeerMgr::new(
        inst.get_core_instance().packet_plane(),
        inst.get_global_ctx(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);

    loop {
        let _ = dns
            .refresh(target_peer_id, 1, Duration::from_millis(100))
            .await;

        let snapshot = dns.snapshot();
        let visible = has_exported_zone(&snapshot, zone_origin_substr);

        if visible == expected_visible {
            return;
        }

        assert!(
            Instant::now() < deadline,
            "zone visibility mismatch for '{zone_origin_substr}': expected {expected_visible}, got {visible}",
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_single_node_resolves_self_and_custom_zone() {
    let process = CoreProcessRuntime::new();
    let listener_port = find_free_udp_port();
    let config = format!(
        r#"
{}

[[dns.zone]]
origin = "services.alpha.et-test"
export = true
records = [{{ name = "api", type = "A", value = "10.77.0.7" }}]
"#,
        cfg_with_listener("alpha", "10.144.144.11/24", "et-test", listener_port)
    );

    let mut inst = start_test_instance(&config, process).await;
    let server_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_port);
    check_dns_record_at(server_addr, "alpha.et-test.", "10.144.144.11").await;
    check_dns_record_at(server_addr, "api.services.alpha.et-test.", "10.77.0.7").await;
    inst.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_two_nodes_sync_self_zone_and_exported_zone() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();

    let config_a = format!(
        r#"
{}

[[dns.zone]]
origin = "shared.mesh-test"
export = true
records = [{{ name = "app", type = "A", value = "10.66.0.8" }}]
"#,
        cfg_with_listener("node-a", "10.144.144.21/24", "mesh-test", listener_a)
    );
    let config_b = cfg_with_listener("node-b", "10.144.144.22/24", "mesh-test", listener_b);

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process).await;
    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_a, inst_b.get_core_instance().peer_id()).await;

    let addr_a = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_a);
    let addr_b = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_b);

    check_dns_record_at(addr_a, "node-b.mesh-test.", "10.144.144.22").await;
    check_dns_record_at(addr_b, "node-b.mesh-test.", "10.144.144.22").await;
    check_dns_record_at(addr_a, "app.shared.mesh-test.", "10.66.0.8").await;
    check_dns_record_at(addr_b, "app.shared.mesh-test.", "10.66.0.8").await;

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_zone_without_export_section_is_not_synced() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();

    let config_a = format!(
        r#"
{}

[[dns.zone]]
origin = "private.mesh-test"
records = [{{ name = "secret", type = "A", value = "10.99.0.9" }}]
"#,
        cfg_with_listener("local-a", "10.144.144.31/24", "mesh-test", listener_a)
    );
    let config_b = cfg_with_listener("local-b", "10.144.144.32/24", "mesh-test", listener_b);

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process).await;
    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_b, inst_a.get_core_instance().peer_id()).await;

    let dns_b = DnsPeerMgr::new(
        inst_b.get_core_instance().packet_plane(),
        inst_b.get_global_ctx(),
    );
    dns_b
        .refresh(
            inst_a.get_core_instance().peer_id(),
            3,
            Duration::from_millis(200),
        )
        .await
        .unwrap();

    let snapshot = dns_b.snapshot();
    assert!(
        !has_exported_zone(&snapshot, "private.mesh-test"),
        "zone without [dns.zone.export] should not be exported to peer snapshot"
    );

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_export_section_disabled_is_not_synced() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();

    let config_a = format!(
        r#"
{}

[[dns.zone]]
origin = "disabled.mesh-test"
export = false
records = [{{ name = "secret", type = "A", value = "10.99.1.9" }}]
"#,
        cfg_with_listener("local-da", "10.144.144.41/24", "mesh-test", listener_a)
    );
    let config_b = cfg_with_listener("local-db", "10.144.144.42/24", "mesh-test", listener_b);

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process).await;
    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_b, inst_a.get_core_instance().peer_id()).await;

    let dns_b = DnsPeerMgr::new(
        inst_b.get_core_instance().packet_plane(),
        inst_b.get_global_ctx(),
    );
    dns_b
        .refresh(
            inst_a.get_core_instance().peer_id(),
            3,
            Duration::from_millis(200),
        )
        .await
        .unwrap();

    let snapshot = dns_b.snapshot();
    assert!(
        !has_exported_zone(&snapshot, "disabled.mesh-test"),
        "zone with [dns.zone.export] disabled=true should not be exported"
    );

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
}

#[cfg(feature = "management")]
#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_patch_updates_zone_record_visible_on_query() {
    let process = CoreProcessRuntime::new();
    let listener = find_free_udp_port();
    let config = format!(
        r#"
{}

[[dns.zone]]
origin = "patch.mesh-test"
export = true
records = [{{ name = "api", type = "A", value = "10.80.0.1" }}]
"#,
        cfg_with_listener("patch-node", "10.144.149.11/24", "mesh-test", listener)
    );

    let mut inst = start_test_instance(&config, process).await;
    let server_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener);
    check_dns_record_at(server_addr, "api.patch.mesh-test.", "10.80.0.1").await;

    let mut dns = inst
        .get_global_ctx()
        .config
        .get_dns()
        .unwrap_or_default()
        .into_raw();
    let mut zones = dns.zone.unwrap();
    let zone_idx = zones
        .items
        .iter()
        .position(|z| {
            z.origin
                .as_deref()
                .is_some_and(|origin| origin.contains("patch.mesh-test"))
        })
        .expect("patch zone should exist");
    zones.items[zone_idx].records = Some(
        vec![easytier_proto::core_config::DnsRecordRaw {
            name: "api".to_string(),
            r#type: easytier_proto::core_config::DnsRecordType::A as i32,
            ttl: None,
            value: Some("10.80.0.2".to_string()),
        }]
        .into(),
    );
    dns.zone = Some(zones);
    inst.get_global_ctx().config.set_dns(Some(
        dns.try_into().expect("patched dns config should be valid"),
    ));
    inst.get_global_ctx()
        .issue_event(crate::common::global_ctx::GlobalCtxEvent::ConfigPatched(
            crate::proto::api::config::InstanceConfigPatch::default(),
        ));

    check_dns_record_at(server_addr, "api.patch.mesh-test.", "10.80.0.2").await;
    inst.clear_resources().await;
}

#[cfg(feature = "management")]
#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_patch_reloads_listener_binding() {
    let process = CoreProcessRuntime::new();
    let listener_old = find_free_udp_port();
    let listener_new = find_free_udp_port();
    let config = cfg_with_listener(
        "listener-patch",
        "10.144.150.11/24",
        "mesh-test",
        listener_old,
    );

    let mut inst = start_test_instance(&config, process).await;
    let old_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_old);
    let new_addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_new);
    check_dns_record_at(old_addr, "listener-patch.mesh-test.", "10.144.150.11").await;

    let mut dns = inst
        .get_global_ctx()
        .config
        .get_dns()
        .unwrap_or_default()
        .into_raw();
    dns.listeners = Some(easytier_proto::common::RepeatedString {
        items: vec![format!("udp://127.0.0.1:{listener_new}")],
    });
    inst.get_global_ctx().config.set_dns(Some(
        dns.try_into().expect("patched dns config should be valid"),
    ));
    inst.get_global_ctx()
        .issue_event(crate::common::global_ctx::GlobalCtxEvent::ConfigPatched(
            crate::proto::api::config::InstanceConfigPatch::default(),
        ));

    check_dns_record_at(new_addr, "listener-patch.mesh-test.", "10.144.150.11").await;
    check_dns_unavailable_at(old_addr, "listener-patch.mesh-test.").await;
    inst.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_three_nodes_partition_and_recover_dns_propagation() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();
    let listener_c = find_free_udp_port();

    let config_a = cfg_with_listener("node-a7", "10.144.151.11/24", "mesh7-test", listener_a);
    let config_b = cfg_with_listener("node-b7", "10.144.151.12/24", "mesh7-test", listener_b);
    let config_c = format!(
        r#"
{}

[[dns.zone]]
origin = "shared-c7.mesh7-test"
export = true
records = [{{ name = "svc", type = "A", value = "10.77.7.7" }}]
"#,
        cfg_with_listener("node-c7", "10.144.151.13/24", "mesh7-test", listener_c)
    );

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process.clone()).await;
    let mut inst_c = start_test_instance(&config_c, process).await;

    connect_instances(&inst_a, &inst_b);
    connect_instances(&inst_b, &inst_c);
    wait_route_appear(&inst_a, inst_c.get_core_instance().peer_id()).await;

    let addr_a = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_a);
    check_dns_record_at(addr_a, "node-c7.mesh7-test.", "10.144.151.13").await;
    check_dns_record_at(addr_a, "svc.shared-c7.mesh7-test.", "10.77.7.7").await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "node-c7.mesh7-test",
        true,
    )
    .await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "shared-c7.mesh7-test",
        true,
    )
    .await;

    disconnect_instances(&inst_b, &inst_c).await;
    wait_route_disappear(&inst_a, inst_c.get_core_instance().peer_id()).await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "node-c7.mesh7-test",
        false,
    )
    .await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "shared-c7.mesh7-test",
        false,
    )
    .await;

    connect_instances(&inst_b, &inst_c);
    wait_route_appear(&inst_a, inst_c.get_core_instance().peer_id()).await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "node-c7.mesh7-test",
        true,
    )
    .await;
    wait_peer_zone_visibility(
        &inst_a,
        inst_c.get_core_instance().peer_id(),
        "shared-c7.mesh7-test",
        true,
    )
    .await;

    check_dns_record_at(addr_a, "node-c7.mesh7-test.", "10.144.151.13").await;
    check_dns_record_at(addr_a, "svc.shared-c7.mesh7-test.", "10.77.7.7").await;

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
    inst_c.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_three_nodes_chain_sync_self_and_exported_zone() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();
    let listener_c = find_free_udp_port();

    let config_a = cfg_with_listener("node-a3", "10.144.145.11/24", "mesh3-test", listener_a);
    let config_b = cfg_with_listener("node-b3", "10.144.145.12/24", "mesh3-test", listener_b);
    let config_c = format!(
        r#"
{}

[[dns.zone]]
origin = "shared-c.mesh3-test"
export = true
records = [{{ name = "api", type = "A", value = "10.66.1.8" }}]
"#,
        cfg_with_listener("node-c3", "10.144.145.13/24", "mesh3-test", listener_c)
    );

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process.clone()).await;
    let mut inst_c = start_test_instance(&config_c, process).await;

    connect_instances(&inst_a, &inst_b);
    connect_instances(&inst_b, &inst_c);
    wait_route_appear(&inst_a, inst_b.get_core_instance().peer_id()).await;
    wait_route_appear(&inst_b, inst_c.get_core_instance().peer_id()).await;
    wait_route_appear(&inst_a, inst_c.get_core_instance().peer_id()).await;

    let addr_a = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_a);
    let addr_b = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_b);
    let addr_c = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_c);

    check_dns_record_at(addr_a, "node-c3.mesh3-test.", "10.144.145.13").await;
    check_dns_record_at(addr_b, "node-c3.mesh3-test.", "10.144.145.13").await;
    check_dns_record_at(addr_c, "node-a3.mesh3-test.", "10.144.145.11").await;
    check_dns_record_at(addr_a, "api.shared-c.mesh3-test.", "10.66.1.8").await;
    check_dns_record_at(addr_c, "api.shared-c.mesh3-test.", "10.66.1.8").await;

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
    inst_c.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_three_nodes_late_join_propagates_dns() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();
    let listener_c = find_free_udp_port();

    let config_a = cfg_with_listener("node-a4", "10.144.146.11/24", "mesh4-test", listener_a);
    let config_b = cfg_with_listener("node-b4", "10.144.146.12/24", "mesh4-test", listener_b);
    let config_c = format!(
        r#"
{}

[[dns.zone]]
origin = "joined.mesh4-test"
export = true
records = [{{ name = "svc", type = "A", value = "10.66.2.8" }}]
"#,
        cfg_with_listener("node-c4", "10.144.146.13/24", "mesh4-test", listener_c)
    );

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process.clone()).await;
    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_a, inst_b.get_core_instance().peer_id()).await;

    let addr_a = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_a);
    check_dns_record_missing_at(addr_a, "node-c4.mesh4-test.").await;

    let mut inst_c = start_test_instance(&config_c, process).await;
    connect_instances(&inst_b, &inst_c);
    wait_route_appear(&inst_b, inst_c.get_core_instance().peer_id()).await;
    wait_route_appear(&inst_a, inst_c.get_core_instance().peer_id()).await;

    check_dns_record_at(addr_a, "node-c4.mesh4-test.", "10.144.146.13").await;
    check_dns_record_at(addr_a, "svc.joined.mesh4-test.", "10.66.2.8").await;

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
    inst_c.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_three_nodes_non_exported_zone_not_leaked_over_multihop() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();
    let listener_c = find_free_udp_port();

    let config_a = cfg_with_listener("node-a5", "10.144.147.11/24", "mesh5-test", listener_a);
    let config_b = cfg_with_listener("node-b5", "10.144.147.12/24", "mesh5-test", listener_b);
    let config_c = format!(
        r#"
{}

[[dns.zone]]
origin = "private-c.mesh5-test"
records = [{{ name = "secret", type = "A", value = "10.66.3.8" }}]
"#,
        cfg_with_listener("node-c5", "10.144.147.13/24", "mesh5-test", listener_c)
    );

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process.clone()).await;
    let mut inst_c = start_test_instance(&config_c, process).await;

    connect_instances(&inst_a, &inst_b);
    connect_instances(&inst_b, &inst_c);
    wait_route_appear(&inst_a, inst_c.get_core_instance().peer_id()).await;

    let dns_a = DnsPeerMgr::new(
        inst_a.get_core_instance().packet_plane(),
        inst_a.get_global_ctx(),
    );
    dns_a
        .refresh(
            inst_c.get_core_instance().peer_id(),
            3,
            Duration::from_millis(200),
        )
        .await
        .unwrap();

    let snapshot = dns_a.snapshot();
    assert!(
        !has_exported_zone(&snapshot, "private-c.mesh5-test"),
        "zone without [dns.zone.export] should not sync over multi-hop"
    );

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
    inst_c.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn config_string_two_nodes_peer_dns_offline_then_rejoin() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();

    let config_a = cfg_with_listener("node-a6", "10.144.148.11/24", "mesh6-test", listener_a);
    let config_b = cfg_with_listener("node-b6", "10.144.148.12/24", "mesh6-test", listener_b);

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let mut inst_b = start_test_instance(&config_b, process).await;
    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_a, inst_b.get_core_instance().peer_id()).await;

    let peer_b_id = inst_b.get_core_instance().peer_id();
    wait_peer_zone_visibility(&inst_a, peer_b_id, "node-b6.mesh6-test", true).await;

    disconnect_instances(&inst_a, &inst_b).await;
    wait_route_disappear(&inst_a, peer_b_id).await;
    wait_route_disappear(&inst_b, inst_a.get_core_instance().peer_id()).await;

    tokio::time::sleep(Duration::from_secs(4)).await;
    let dns_a_offline = DnsPeerMgr::new(
        inst_a.get_core_instance().packet_plane(),
        inst_a.get_global_ctx(),
    );
    assert!(
        !has_exported_zone(&dns_a_offline.snapshot(), "node-b6.mesh6-test"),
        "peer B self zone should disappear after route withdrawal and cache expiry"
    );

    connect_instances(&inst_a, &inst_b);
    wait_route_appear(&inst_a, peer_b_id).await;
    wait_peer_zone_visibility(&inst_a, peer_b_id, "node-b6.mesh6-test", true).await;

    inst_a.clear_resources().await;
    inst_b.clear_resources().await;
}

#[tokio::test]
#[serial_test::serial(dns_integration_rpc)]
async fn local_multi_instance_election_aggregates_zones_and_fails_over() {
    let process = CoreProcessRuntime::new();
    let listener_a = find_free_udp_port();
    let listener_b = find_free_udp_port();

    let config_a = format!(
        r#"
instance_name = "dns-failover-a"
ipv4 = "10.144.152.1/24"
listeners = []

[network_identity]
network_name = "dns-net-a"
network_secret = "secret-a"

[flags]
no_tun = true

[dns]
name = "alpha"
domain = "net-a.et-test"
addresses = []
listeners = ["udp://127.0.0.1:{listener_a}"]
"#
    );
    let config_b = format!(
        r#"
instance_name = "dns-failover-b"
ipv4 = "10.144.153.2/24"
listeners = []

[network_identity]
network_name = "dns-net-b"
network_secret = "secret-b"

[flags]
no_tun = true

[dns]
name = "beta"
domain = "net-b.et-test"
addresses = []
listeners = ["udp://127.0.0.1:{listener_b}"]
"#
    );

    let mut inst_a = start_test_instance(&config_a, process.clone()).await;
    let addr_a = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_a);
    check_dns_record_at(addr_a, "alpha.net-a.et-test.", "10.144.152.1").await;

    // Start second local instance in the same host namespace; elected DnsServer aggregates both.
    let mut inst_b = start_test_instance(&config_b, process).await;
    let addr_b = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), listener_b);
    check_dns_record_at(addr_a, "beta.net-b.et-test.", "10.144.153.2").await;
    check_dns_record_at(addr_b, "alpha.net-a.et-test.", "10.144.152.1").await;

    // Stop the leader instance and verify inst_b wins election and continues serving its zone.
    inst_a.clear_resources().await;
    check_dns_record_at(addr_b, "beta.net-b.et-test.", "10.144.153.2").await;
    check_dns_unavailable_at(addr_a, "alpha.net-a.et-test.").await;

    inst_b.clear_resources().await;
}

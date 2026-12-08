use std::{sync::Arc, time::Duration};

use easytier_core::{listener::plan::ListenerRuntimeConfig, process_runtime::CoreProcessRuntime};
use easytier_proto::{
    peer_rpc::{DirectConnectorRpc, DirectConnectorRpcClientFactory, GetIpListRequest},
    rpc_types::controller::BaseController,
};

use crate::{
    common::{config::NetworkIdentity, global_ctx::tests::get_mock_global_ctx_with_network},
    instance::{
        composition::{NativeCoreInstance, runtime_core_host_adapters},
        config::test_core_instance_config,
    },
    tunnel::common::tests::wait_for_condition,
};

/// A loopback node that meshes only through manual peers and the direct connector.
async fn node(zones: &str) -> Arc<NativeCoreInstance> {
    let identity = NetworkIdentity::new("p2p-zones".into(), "secret".into());
    let ctx = get_mock_global_ctx_with_network(Some(identity));
    let mut flags = ctx.get_flags();
    flags.p2p_zones = zones.into();
    flags.disable_udp_hole_punching = true;
    flags.disable_tcp_hole_punching = true;
    flags.disable_upnp = true;
    ctx.set_flags(flags);
    let mut cfg = test_core_instance_config(&ctx);
    let tcp = vec!["tcp://127.0.0.1:0".parse().unwrap()];
    let bind = cfg.connectivity.direct.tcp_bind.context.clone();
    cfg.connectivity.listeners = Some(ListenerRuntimeConfig::new(tcp, false, bind));
    cfg.connectivity.stun = Default::default();
    cfg.connectivity.direct.testing = true;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    std::mem::forget(rx);
    let adapters = runtime_core_host_adapters(ctx, CoreProcessRuntime::new(), Arc::new(tx));
    let node = NativeCoreInstance::new(cfg, adapters).unwrap();
    node.start().await.unwrap();
    node
}

#[tokio::test]
async fn p2p_zones_scope_automatic_p2p() {
    // a1 and a2 share zone cn, b shares none with them, and r bridges both zones.
    let (a1, a2, r, b) = tokio::join!(node("cn"), node("cn"), node("cn,us"), node("us"));
    let listeners = r.running_listeners();
    let url = listeners.iter().find(|u| u.scheme() == "tcp").unwrap();
    for n in [&a1, &a2, &b] {
        n.add_connector(url.clone()).unwrap();
    }
    let route = async |peer, cost| {
        let routes = a1.route_snapshots().await;
        routes.iter().any(|r| (r.peer_id, r.cost) == (peer, cost))
    };
    let wait = Duration::from_secs(20);
    wait_for_condition(|| route(a2.peer_id(), 1), wait).await;
    wait_for_condition(|| route(b.peer_id(), 2), wait).await;
    // One direct connector round later, a1 still reaches b only through r.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(route(b.peer_id(), 2).await);

    let rpc_mgr = a1.peer_manager().get_peer_rpc_mgr();
    let get_ip_list = async |dst| {
        type Factory = DirectConnectorRpcClientFactory<BaseController>;
        let client =
            rpc_mgr
                .rpc_client()
                .scoped_client::<Factory>(a1.peer_id(), dst, "p2p-zones".into());
        let ctrl = BaseController::default();
        client.get_ip_list(ctrl, GetIpListRequest {}).await
    };
    assert!(get_ip_list(r.peer_id()).await.is_ok());
    assert!(get_ip_list(b.peer_id()).await.is_err());
    for n in [a1, a2, r, b] {
        n.stop().await;
    }
}

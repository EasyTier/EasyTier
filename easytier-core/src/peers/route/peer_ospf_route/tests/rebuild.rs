use std::sync::{Barrier, atomic::AtomicBool};

use super::*;

const PREFIX: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);

// Stops the first rebuild after it has captured its snapshot.
struct PausingCostCalculator {
    armed: AtomicBool,
    gate: Arc<Barrier>,
}

impl RouteCostCalculatorInterface for PausingCostCalculator {
    fn calculate_cost(&self, _src: PeerId, _dst: PeerId) -> i32 {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.gate.wait();
            self.gate.wait();
        }
        1
    }
}

fn set_peer_3_prefixes(service: &PeerRouteServiceImpl, proxy_cidrs: Vec<String>) {
    let mut peer_infos = service.synced_route_info.peer_infos.write();
    let info = peer_infos.get_mut(&3).unwrap();
    info.proxy_cidrs = proxy_cidrs;
    info.version += 1;
}

// A chain 1 - 2 - 3 where peer 3 announces a proxy prefix.
fn chain() -> (PeerRouteServiceImpl, Arc<Barrier>) {
    let service = test_service_impl(1);
    for peer_id in 1..=3 {
        install_peer_info(&service, peer_id, Vec::new(), false);
    }
    set_peer_3_prefixes(&service, vec!["10.1.0.0/24".to_string()]);
    install_conn_row(&service, 1, [2]);
    install_conn_row(&service, 2, [1, 3]);
    install_conn_row(&service, 3, [2]);
    let gate = Arc::new(Barrier::new(2));
    *service.cost_calculator.write().unwrap() = Some(Box::new(PausingCostCalculator {
        armed: AtomicBool::new(true),
        gate: gate.clone(),
    }));
    (service, gate)
}

// Peer 3 withdraws its prefix and drops off the network.
fn withdraw(service: &PeerRouteServiceImpl) {
    set_peer_3_prefixes(service, Vec::new());
    install_conn_row(service, 2, [1]);
    install_conn_row(service, 3, []);
}

fn outputs(service: &PeerRouteServiceImpl) -> impl PartialEq + std::fmt::Debug {
    let table = &service.route_table;
    let next_hops: Vec<_> = (1..=3)
        .flat_map(|peer_id| {
            [NextHopPolicy::LeastHop, NextHopPolicy::LeastCost].map(|policy| {
                let hop = table.get_next_hop_with_policy(peer_id, policy);
                hop.map(|hop| (hop.next_hop_peer_id, hop.path_len, hop.path_latency))
            })
        })
        .collect();
    let proxy = table.get_peer_id_for_proxy(&IpAddr::V4(PREFIX));
    (proxy, next_hops, service.build_conn_bitmap())
}

fn assert_matches_fresh_build_and_is_reused(service: &PeerRouteServiceImpl) {
    service.update_route_table_and_cached_local_conn_bitmap();
    let (fresh, _) = chain();
    *fresh.cost_calculator.write().unwrap() = Some(Box::new(DefaultRouteCostCalculator));
    withdraw(&fresh);
    fresh.update_route_table_and_cached_local_conn_bitmap();
    assert_eq!(outputs(service), outputs(&fresh));

    // A rebuild would bring the entry back.
    service.route_table.next_hop_map.remove(&2);
    service.update_route_table_and_cached_local_conn_bitmap();
    assert!(!service.route_table.topology_peer_reachable(2));
}

// Peer 3 withdraws while a rebuild is paused, alone and with a second rebuild waiting.
#[test]
fn rebuilds_across_a_change_do_not_publish_stale_routes() {
    for overlap in [false, true] {
        let (service, gate) = chain();
        std::thread::scope(|scope| {
            scope.spawn(|| service.update_route_table_and_cached_local_conn_bitmap());
            gate.wait();
            withdraw(&service);
            if overlap {
                assert!(service.applied_route_version.try_lock().is_err());
                scope.spawn(|| service.update_route_table_and_cached_local_conn_bitmap());
            }
            gate.wait();
        });
        assert_matches_fresh_build_and_is_reused(&service);
    }
}

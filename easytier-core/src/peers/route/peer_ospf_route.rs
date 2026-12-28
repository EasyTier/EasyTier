use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, SystemTime},
};

use arc_swap::ArcSwap;
use atomic_shim::AtomicU64;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr, Ipv6Inet};
use crossbeam_utils::atomic::AtomicCell;
use dashmap::DashMap;
use ordered_hash_map::OrderedHashMap;
use parking_lot::{RwLock, lock_api::RwLockUpgradableReadGuard};
use petgraph::{
    Directed,
    algo::dijkstra,
    graph::{Graph, NodeIndex},
    visit::{EdgeRef, IntoNodeReferences, VisitMap, Visitable},
};
use prefix_trie::PrefixMap;
use prost::Message;
use quanta::Instant;
use tokio::{
    select,
    sync::{Mutex, RwLock as AsyncRwLock},
    task::{JoinHandle, JoinSet},
};

use crate::{
    config::PeerId,
    config::peers::PeerGroupIdentity,
    foundation::small_map_shard_amount,
    peers::{
        PeerPacketFilter,
        context::{
            ArcPeerContext, NetworkIdentity as CoreNetworkIdentity, PeerContext, PeerContextEvent,
            TrustedKeyMetadata, TrustedKeySource,
        },
        peer_rpc::{PeerRpcManager, ensure_caller},
        public_ipv6::{
            PublicIpv6PeerRouteInfo, PublicIpv6RouteControl, PublicIpv6Runtime, PublicIpv6Service,
            PublicIpv6SyncTrigger,
        },
        util::shrink_dashmap,
    },
    proto::{
        common::{NatType, PeerFeatureFlag, RuntimeTimestamp as Timestamp, TimestampExt},
        core_peer::peer::{
            ListPublicIpv6InfoResponse as CoreListPublicIpv6InfoResponse,
            PublicIpv6LeaseInfo as CorePublicIpv6LeaseInfo, Route as CoreRouteInfo,
        },
        peer_rpc::{
            ForeignNetworkRouteInfoEntry, ForeignNetworkRouteInfoKey, OspfRouteRpc,
            OspfRouteRpcClientFactory, OspfRouteRpcServer, PeerGroupInfo, PeerIdVersion,
            PeerIdentityType, PublicIpv6AddrRpcServer, RouteForeignNetworkInfos,
            RouteForeignNetworkSummary, RoutePeerInfo, RoutePeerInfos, SyncRouteInfoError,
            SyncRouteInfoRequest, SyncRouteInfoResponse, TrustedCredentialPubkey,
            TrustedCredentialPubkeyProof, route_foreign_network_infos,
            route_foreign_network_summary, sync_route_info_request::ConnInfo,
        },
        rpc_types::{
            self,
            controller::{BaseController, Controller},
        },
    },
};

use super::{
    DefaultRouteCostCalculator, ForeignNetworkRouteInfoMap, NextHopPolicy, Route,
    RouteCostCalculator, RouteCostCalculatorInterface, RouteInterfaceBox, RoutePeerIdentity,
    graph_algo::dijkstra_with_first_hop,
    route_peer_wire::{
        self, RawRoutePeerInfo, extract_route_peer_infos, patch_credential_route_peer_info,
        raw_credential_bytes, raw_route_peer_info,
    },
};

pub type Version = u32;

// the cost (latency between two peers) is i32, i32::MAX is large enough.
// Accumulating two penalized edges can exceed u32::MAX.
const AVOID_RELAY_COST: u64 = i32::MAX as u64;
const DISABLED_RELAY_COST: u64 = 8 * AVOID_RELAY_COST;

/// Check if `child` CIDR is a subset of `parent` CIDR.
/// Returns true if `child` is contained within `parent`, or if they are equal.
pub fn cidr_is_subset(child: &IpCidr, parent: &IpCidr) -> bool {
    match (child, parent) {
        (IpCidr::V4(c), IpCidr::V4(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        (IpCidr::V6(c), IpCidr::V6(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        _ => false, // mixed v4/v6
    }
}

/// Check if `child` CIDR is a subset of `parent` CIDR (both as string representations).
pub fn cidr_is_subset_str(child: &str, parent: &str) -> bool {
    let Ok(child_cidr) = child.parse::<IpCidr>() else {
        return false;
    };
    let Ok(parent_cidr) = parent.parse::<IpCidr>() else {
        return false;
    };
    cidr_is_subset(&child_cidr, &parent_cidr)
}

#[derive(Debug, Clone)]
pub struct AtomicVersion(Arc<AtomicU32>);

impl AtomicVersion {
    pub fn new() -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(0)))
    }

    pub fn get(&self) -> Version {
        self.0.load(Ordering::Relaxed)
    }

    pub fn inc(&self) -> Version {
        self.0.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn set_if_larger(&self, version: Version) -> bool {
        // return true if the version is set.
        self.0.fetch_max(version, Ordering::Relaxed) < version
    }
}

impl From<Version> for AtomicVersion {
    fn from(version: Version) -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(version)))
    }
}

#[derive(Debug, Clone)]
pub struct OspfPeerInfo {
    pub peer_id: PeerId,
    pub info: RoutePeerInfo,
}

#[derive(Debug, Clone)]
pub struct OspfPeerConnInfo {
    pub peer_id: PeerId,
    pub connected_peers: BTreeSet<PeerId>,
}

#[derive(Debug, Clone)]
pub struct OspfRouteSnapshot {
    pub peer_infos: Vec<OspfPeerInfo>,
    pub conn_map: Vec<OspfPeerConnInfo>,
    pub suppressed_peer_ids: BTreeSet<PeerId>,
    /// Nodes that have proven that they have the network secret.
    pub proven_peer_ids: BTreeSet<PeerId>,
    pub version: Version,
}

impl OspfRouteSnapshot {
    fn lookup(&self) -> OspfRouteSnapshotLookup<'_> {
        OspfRouteSnapshotLookup {
            peer_infos: self
                .peer_infos
                .iter()
                .map(|entry| (entry.peer_id, &entry.info))
                .collect(),
            conn_map: self
                .conn_map
                .iter()
                .map(|entry| (entry.peer_id, entry))
                .collect(),
            proven_peer_ids: &self.proven_peer_ids,
        }
    }
}

struct OspfRouteSnapshotLookup<'a> {
    peer_infos: HashMap<PeerId, &'a RoutePeerInfo>,
    conn_map: HashMap<PeerId, &'a OspfPeerConnInfo>,
    proven_peer_ids: &'a BTreeSet<PeerId>,
}

impl OspfRouteSnapshotLookup<'_> {
    fn peer_info(&self, peer_id: PeerId) -> Option<&RoutePeerInfo> {
        self.peer_infos.get(&peer_id).copied()
    }

    fn feature_flags(&self, peer_id: PeerId) -> PeerFeatureFlag {
        self.peer_info(peer_id)
            .and_then(|info| info.feature_flag)
            .unwrap_or_default()
    }

    /// Which of two nodes with the same address or network is the right one, because only
    /// one of them has proven that it has the network secret. Credential peers have rules
    /// of their own.
    fn proven_peer(&self, a: PeerId, b: PeerId) -> Option<PeerId> {
        let has_rules = |peer_id| self.feature_flags(peer_id).is_credential_peer;
        if has_rules(a) || has_rules(b) {
            return None;
        }
        match [a, b].map(|peer_id| self.proven_peer_ids.contains(&peer_id)) {
            [true, false] => Some(a),
            [false, true] => Some(b),
            _ => None,
        }
    }
}

/// Whether two peer ids belong to one node, which has got a new peer id by restarting.
///
/// Many nodes can share a credential, so the same key isn't enough. Without an instance id,
/// we can't tell and treat them as different nodes: the address stays with its owner until
/// that is unreachable. A route id doesn't help, because every start has a new one.
fn is_same_instance(a: &RoutePeerInfo, b: &RoutePeerInfo) -> bool {
    let instance_id = |info| route_peer_inst_id(info).filter(|id| !id.is_nil());
    !a.noise_static_pubkey.is_empty()
        && a.noise_static_pubkey == b.noise_static_pubkey
        && instance_id(a).is_some()
        && instance_id(a) == instance_id(b)
}

fn is_same_node(a: &RoutePeerInfo, b: &RoutePeerInfo) -> bool {
    a.noise_static_pubkey == b.noise_static_pubkey
        && a.peer_route_id == b.peer_route_id
        && a.inst_id == b.inst_id
}

fn is_newer_info(new: &RoutePeerInfo, old: &RoutePeerInfo) -> bool {
    let received_at = |info: &RoutePeerInfo| info.last_update.map(|t| (t.seconds, t.nanos));
    received_at(new) > received_at(old)
}

type PeerGraph = Graph<PeerId, u64, Directed>;
type PeerIdToNodeIdxMap = HashMap<PeerId, NodeIndex>;

#[derive(Debug, Clone, Copy)]
pub struct OspfNextHopInfo {
    pub next_hop_peer_id: PeerId,
    pub path_latency: i32,
    pub path_len: usize, // path includes src and dst.
    pub version: Version,
}

type NextHopMap = DashMap<PeerId, OspfNextHopInfo>;

// computed with SyncedRouteInfo snapshot. used to get next hop.
#[derive(Debug)]
pub struct OspfRouteTable {
    peer_infos: DashMap<PeerId, RoutePeerInfo>,
    next_hop_map: NextHopMap,
    // Both policies use the same topology and peer metadata. Only the
    // selected next hops and path metrics differ.
    least_cost_next_hops: NextHopMap,
    suppressed_peer_ids: DashMap<PeerId, ()>,
    proven_peer_ids: DashMap<PeerId, ()>,
    ipv4_peer_id_map: DashMap<Ipv4Addr, PeerIdVersion>,
    ipv6_peer_id_map: DashMap<Ipv6Addr, PeerIdVersion>,
    cidr_peer_id_map: ArcSwap<PrefixMap<Ipv4Cidr, PeerIdVersion>>,
    cidr_v6_peer_id_map: ArcSwap<PrefixMap<Ipv6Cidr, PeerIdVersion>>,
    next_hop_map_version: AtomicVersion,
}

impl OspfRouteTable {
    pub fn new() -> Self {
        OspfRouteTable {
            peer_infos: DashMap::with_shard_amount(small_map_shard_amount()),
            next_hop_map: DashMap::with_shard_amount(small_map_shard_amount()),
            least_cost_next_hops: DashMap::with_shard_amount(small_map_shard_amount()),
            suppressed_peer_ids: DashMap::with_shard_amount(small_map_shard_amount()),
            proven_peer_ids: DashMap::with_shard_amount(small_map_shard_amount()),
            ipv4_peer_id_map: DashMap::with_shard_amount(small_map_shard_amount()),
            ipv6_peer_id_map: DashMap::with_shard_amount(small_map_shard_amount()),
            cidr_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            cidr_v6_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            next_hop_map_version: AtomicVersion::new(),
        }
    }

    pub fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        self.get_next_hop_with_policy(dst_peer_id, NextHopPolicy::LeastHop)
    }

    fn get_next_hop_with_policy(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<OspfNextHopInfo> {
        if self.suppressed_peer_ids.contains_key(&dst_peer_id) {
            return None;
        }
        let hops = match policy {
            NextHopPolicy::LeastHop => &self.next_hop_map,
            NextHopPolicy::LeastCost => &self.least_cost_next_hops,
        };
        self.current_next_hop(hops, dst_peer_id)
    }

    pub fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        self.current_next_hop(&self.next_hop_map, dst_peer_id)
    }

    fn current_next_hop(&self, hops: &NextHopMap, dst_peer_id: PeerId) -> Option<OspfNextHopInfo> {
        let cur_version = self.next_hop_map_version.get();
        hops.get(&dst_peer_id).and_then(|x| {
            if x.version >= cur_version {
                Some(*x)
            } else {
                None
            }
        })
    }

    pub fn peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_next_hop(peer_id).is_some()
    }

    pub fn topology_peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_topology_next_hop(peer_id).is_some()
    }

    pub fn get_udp_nat_type(&self, peer_id: PeerId) -> Option<NatType> {
        self.peer_infos
            .get(&peer_id)
            .map(|x| NatType::try_from(x.udp_nat_type).unwrap_or_default())
    }

    pub fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.peer_infos.get(&peer_id).map(|x| x.clone())
    }

    fn get_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
        self.peer_infos
            .get(&peer_id)
            .map(|info| RoutePeerIdentity::from(info.value()))
    }

    pub fn get_peer_id_by_ipv4(&self, ipv4_addr: &Ipv4Addr) -> Option<PeerId> {
        self.ipv4_peer_id_map.get(ipv4_addr).map(|p| p.peer_id)
    }

    pub fn get_peer_id_by_ipv6(&self, ipv6_addr: &Ipv6Addr) -> Option<PeerId> {
        self.ipv6_peer_id_map.get(ipv6_addr).map(|p| p.peer_id)
    }

    fn sync_suppressed_peer_ids(&self, snapshot: &OspfRouteSnapshot) {
        self.suppressed_peer_ids
            .retain(|peer_id, _| snapshot.suppressed_peer_ids.contains(peer_id));
        for peer_id in &snapshot.suppressed_peer_ids {
            self.suppressed_peer_ids.insert(*peer_id, ());
        }
    }

    fn sync_proven_peer_ids(&self, snapshot: &OspfRouteSnapshot) {
        self.proven_peer_ids
            .retain(|peer_id, _| snapshot.proven_peer_ids.contains(peer_id));
        for peer_id in &snapshot.proven_peer_ids {
            self.proven_peer_ids.insert(*peer_id, ());
        }
    }

    // return graph and start node index (node of my peer id).
    fn build_peer_graph_from_snapshot<T: RouteCostCalculatorInterface>(
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        lookup: &OspfRouteSnapshotLookup<'_>,
        cost_calc: &T,
    ) -> (PeerGraph, NodeIndex) {
        let mut graph = PeerGraph::with_capacity(snapshot.peer_infos.len(), 0);
        let mut peer_id_to_node_index =
            PeerIdToNodeIdxMap::with_capacity(snapshot.peer_infos.len());
        for entry in &snapshot.peer_infos {
            if entry.info.version != 0 {
                peer_id_to_node_index.insert(entry.peer_id, graph.add_node(entry.peer_id));
            }
        }

        let Some(&start_node_idx) = peer_id_to_node_index.get(&my_peer_id) else {
            return (graph, NodeIndex::end());
        };

        let mut discovered = graph.visit_map();
        discovered.visit(start_node_idx);
        let mut pending = vec![start_node_idx];
        let mut has_overlay = false;
        let mut pending_penalties = Vec::new();
        while let Some(src) = pending.pop() {
            let src_peer_id = graph[src];
            let flags = lookup.feature_flags(src_peer_id);
            has_overlay |= flags.overlay_owner_peer_id.is_some();
            if src_peer_id != my_peer_id && snapshot.suppressed_peer_ids.contains(&src_peer_id) {
                continue;
            }
            let Some(connections) = lookup.conn_map.get(&src_peer_id) else {
                continue;
            };

            // Each outgoing edge from an avoiding peer or a normal overlay adds AVOID_RELAY_COST,
            // so crossing two overlays adds it twice. With overlays, a disabled relay costs eight
            // times as much instead. An owner's restriction allows its own traffic and delivery
            // back to the owner, so neither use of its overlay incurs the higher penalty.
            let restricted_owner = flags.overlay_owner_peer_id.filter(|owner| {
                *owner != my_peer_id && lookup.feature_flags(*owner).disable_relay_data
            });
            let penalty = if flags.avoid_relay_data {
                AVOID_RELAY_COST
            } else {
                0
            };
            for &dst_peer_id in &connections.connected_peers {
                let Some(&dst) = peer_id_to_node_index.get(&dst_peer_id) else {
                    continue;
                };
                if discovered.visit(dst) {
                    pending.push(dst);
                }

                let cost = cost_calc.calculate_cost(src_peer_id, dst_peer_id) as u64;
                let disabled = flags.disable_relay_data
                    || restricted_owner.is_some_and(|owner| owner != dst_peer_id);
                if disabled && has_overlay {
                    graph.add_edge(src, dst, cost + DISABLED_RELAY_COST);
                } else {
                    let edge = graph.add_edge(src, dst, cost + penalty);
                    if disabled {
                        pending_penalties.push((edge, DISABLED_RELAY_COST - penalty));
                    }
                }
            }
        }

        // Without a reachable overlay, match older peers' avoid-only weights to prevent routing loops.
        if has_overlay {
            for (edge, extra) in pending_penalties {
                graph[edge] += extra;
            }
        }

        (graph, start_node_idx)
    }

    pub fn clean_expired_route_info(&self) {
        let cur_version = self.next_hop_map_version.get();
        for hops in [&self.next_hop_map, &self.least_cost_next_hops] {
            hops.retain(|_, v| v.version >= cur_version);
            shrink_dashmap(hops, None);
        }
        self.peer_infos.retain(|k, _| {
            // remove peer info for peers we cannot forward to.
            self.peer_reachable(*k)
        });
        self.ipv4_peer_id_map.retain(|_, v| {
            // remove ipv4 map for peers we cannot forward to.
            self.peer_reachable(v.peer_id)
        });
        self.ipv6_peer_id_map.retain(|_, v| {
            // remove ipv6 map for peers we cannot forward to.
            self.peer_reachable(v.peer_id)
        });

        shrink_dashmap(&self.peer_infos, None);
        shrink_dashmap(&self.suppressed_peer_ids, None);
        shrink_dashmap(&self.ipv4_peer_id_map, None);
        shrink_dashmap(&self.ipv6_peer_id_map, None);
    }

    fn gen_next_hop_map_with_least_hop(
        &self,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-hop route rebuild"
            );
            return;
        }
        let normalize_edge_cost = |e: petgraph::graph::EdgeReference<u64>| {
            *e.weight() / AVOID_RELAY_COST * AVOID_RELAY_COST + 1
        };
        // Step 1: first Dijkstra, compute shortest hop count.
        let path_len_map = dijkstra(graph, *start_node, None, normalize_edge_cost);

        // Step 2: build subgraph containing only shortest-hop and AVOID RELAY edges.
        let mut subgraph: PeerGraph = PeerGraph::new();
        let mut start_node_idx = None;
        for (node_idx, peer_id) in graph.node_references() {
            let new_node_idx = subgraph.add_node(*peer_id);
            if node_idx == *start_node {
                start_node_idx = Some(new_node_idx);
            }
        }

        for edge in graph.edge_references() {
            let (src, tgt) = graph.edge_endpoints(edge.id()).unwrap();
            let Some(src_path_len) = path_len_map.get(&src) else {
                continue;
            };
            let Some(tgt_path_len) = path_len_map.get(&tgt) else {
                continue;
            };
            if *src_path_len + normalize_edge_cost(edge) == *tgt_path_len {
                subgraph.add_edge(src, tgt, *edge.weight());
            }
        }

        // Step 3: second Dijkstra on subgraph, choose least-cost among shortest-hop paths.
        Self::gen_next_hop_map_with_least_cost(
            &self.next_hop_map,
            &subgraph,
            &start_node_idx.unwrap(),
            version,
        );
    }

    fn gen_next_hop_map_with_least_cost(
        hops: &NextHopMap,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-cost route rebuild"
            );
            return;
        }
        let (costs, next_hops) = dijkstra_with_first_hop(graph, *start_node, |e| *e.weight());

        for (dst, (next_hop, path_len)) in next_hops.iter() {
            let info = OspfNextHopInfo {
                next_hop_peer_id: *graph.node_weight(*next_hop).unwrap(),
                path_latency: (*costs.get(dst).unwrap() % AVOID_RELAY_COST) as i32,
                path_len: *path_len,
                version,
            };
            let dst_peer_id = *graph.node_weight(*dst).unwrap();
            hops.entry(dst_peer_id)
                .and_modify(|x| {
                    if x.version < version {
                        *x = info;
                    }
                })
                .or_insert(info);
        }
    }

    pub fn build_from_snapshot<T: RouteCostCalculatorInterface>(
        &self,
        my_peer_id: PeerId,
        snapshot: &OspfRouteSnapshot,
        cost_calc: &T,
    ) {
        let version = snapshot.version;
        self.sync_suppressed_peer_ids(snapshot);
        self.sync_proven_peer_ids(snapshot);
        let lookup = snapshot.lookup();

        let local_proxy_cidrs = lookup
            .peer_info(my_peer_id)
            .into_iter()
            .flat_map(|info| &info.proxy_cidrs)
            .filter_map(|cidr| cidr.parse::<IpCidr>().ok())
            .collect::<Vec<_>>();

        // build next hop map
        let (graph, start_node) =
            Self::build_peer_graph_from_snapshot(my_peer_id, snapshot, &lookup, cost_calc);

        if graph.node_count() == 0 {
            tracing::warn!("no peer in graph, cannot build next hop map");
            self.next_hop_map_version.set_if_larger(version);
            self.clean_expired_route_info();
            return;
        }
        if start_node == NodeIndex::end() {
            tracing::warn!(
                ?my_peer_id,
                version,
                "my peer id is missing in graph, skip next-hop rebuild this round"
            );
            self.next_hop_map_version.set_if_larger(version);
            self.clean_expired_route_info();
            return;
        }

        self.gen_next_hop_map_with_least_hop(&graph, &start_node, version);

        for entry in &snapshot.peer_infos {
            if self
                .get_next_hop(entry.peer_id)
                .is_some_and(|hop| hop.version >= version)
            {
                self.peer_infos.insert(entry.peer_id, entry.info.clone());
            }
        }

        Self::gen_next_hop_map_with_least_cost(
            &self.least_cost_next_hops,
            &graph,
            &start_node,
            version,
        );
        self.next_hop_map_version.set_if_larger(version);

        let mut new_cidr_prefix_trie = PrefixMap::new();
        let mut new_cidr_v6_prefix_trie = PrefixMap::new();

        // build IP and CIDR indexes
        // only set map for peers we can reach.
        for item in self.next_hop_map.iter() {
            if item.version < version {
                // skip if the next hop entry is outdated. (peer is unreachable)
                continue;
            }

            let peer_id = item.key();
            if !self.peer_reachable(*peer_id) {
                continue;
            }

            let Some(info) = lookup.peer_info(*peer_id) else {
                continue;
            };

            let peer_id_and_version = PeerIdVersion {
                peer_id: *peer_id,
                version,
            };

            let is_credential = |peer_id: PeerId| lookup.feature_flags(peer_id).is_credential_peer;
            let is_new_peer_better = |old_peer: &PeerIdVersion| -> bool {
                if peer_id_and_version.version > old_peer.version {
                    return true;
                }
                if peer_id_and_version.peer_id == old_peer.peer_id {
                    return false;
                }
                let old_next_hop = self.get_next_hop(old_peer.peer_id);
                let new_next_hop = item.value();
                old_next_hop.is_none() || new_next_hop.path_len < old_next_hop.unwrap().path_len
            };

            // A credential peer chooses its address itself, so it can't take over one that
            // is in use. The entry of the last build tells who had the address first. If
            // both are the same instance, it has restarted, and its old peer id only looks
            // reachable until the connection times out. Follow the newer one.
            let can_take_address =
                |old_peer: &PeerIdVersion, uses_address: &dyn Fn(&RoutePeerInfo) -> bool| -> bool {
                    let old_peer_id = old_peer.peer_id;
                    let old_user = lookup
                        .peer_info(old_peer_id)
                        .filter(|_| old_peer_id != *peer_id && self.peer_reachable(old_peer_id))
                        .filter(|old_info| uses_address(old_info));
                    if is_credential(*peer_id)
                        && let Some(old_info) = old_user
                    {
                        // The receive times say nothing about our own entry.
                        return is_same_instance(info, old_info)
                            && old_peer_id != my_peer_id
                            && (*peer_id == my_peer_id || is_newer_info(info, old_info));
                    }
                    if !is_credential(*peer_id) && is_credential(old_peer_id) {
                        return true;
                    }
                    if old_user.is_some()
                        && let Some(proven) = lookup.proven_peer(*peer_id, old_peer_id)
                    {
                        return proven == *peer_id;
                    }
                    is_new_peer_better(old_peer)
                };
            let can_take_network = |old_peer: &PeerIdVersion| -> bool {
                // if ourself has same cidr, ensure here put my peer id, so we can know deadloop may happen.
                *peer_id == my_peer_id
                    || match lookup.proven_peer(*peer_id, old_peer.peer_id) {
                        Some(proven) => proven == *peer_id,
                        None => is_new_peer_better(old_peer),
                    }
            };

            if let Some(ipv4_addr) = info.ipv4_addr {
                self.ipv4_peer_id_map
                    .entry(ipv4_addr.into())
                    .and_modify(|v| {
                        if can_take_address(v, &|info| info.ipv4_addr == Some(ipv4_addr)) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            let ipv6_addrs = |info: &RoutePeerInfo| {
                [info.ipv6_addr, info.ipv6_public_addr_lease]
                    .into_iter()
                    .filter_map(|inet| inet?.address)
            };
            for ipv6_addr in ipv6_addrs(info) {
                self.ipv6_peer_id_map
                    .entry(ipv6_addr.into())
                    .and_modify(|v| {
                        if can_take_address(v, &|info| ipv6_addrs(info).any(|x| x == ipv6_addr)) {
                            *v = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            for cidr in info.proxy_cidrs.iter() {
                let Ok(cidr) = cidr.parse::<IpCidr>() else {
                    tracing::warn!("invalid proxy cidr: {:?}, from peer: {:?}", cidr, peer_id);
                    continue;
                };

                if *peer_id != my_peer_id
                    && local_proxy_cidrs
                        .iter()
                        .any(|local_cidr| cidr_is_subset(&cidr, local_cidr))
                {
                    tracing::debug!(
                        ?peer_id,
                        ?my_peer_id,
                        ?local_proxy_cidrs,
                        ?cidr,
                        "skip remote proxy cidr covered by local announced proxy cidr while building route table"
                    );
                    continue;
                }
                match cidr {
                    IpCidr::V4(cidr) => {
                        new_cidr_prefix_trie
                            .entry(cidr)
                            .and_modify(|e| {
                                if can_take_network(e) {
                                    *e = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }

                    IpCidr::V6(cidr) => {
                        new_cidr_v6_prefix_trie
                            .entry(cidr)
                            .and_modify(|e| {
                                if can_take_network(e) {
                                    *e = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                }
                tracing::debug!(
                    "add cidr: {:?} to peer: {:?}, my peer id: {:?}",
                    cidr,
                    peer_id,
                    my_peer_id
                );
            }
        }

        self.cidr_peer_id_map.store(Arc::new(new_cidr_prefix_trie));
        self.cidr_v6_peer_id_map
            .store(Arc::new(new_cidr_v6_prefix_trie));
        tracing::trace!(
            my_peer_id = my_peer_id,
            cidrs = ?self.cidr_peer_id_map.load(),
            cidrs_v6 = ?self.cidr_v6_peer_id_map.load(),
            "update peer cidr map"
        );
        self.clean_expired_route_info();
    }

    pub fn get_peer_id_for_proxy(&self, ip: &IpAddr) -> Option<PeerId> {
        match ip {
            IpAddr::V4(ipv4) => self
                .cidr_peer_id_map
                .load()
                .get_lpm(&Ipv4Cidr::new(*ipv4, 32).unwrap())
                .map(|x| x.1.peer_id),
            IpAddr::V6(ipv6) => self
                .cidr_v6_peer_id_map
                .load()
                .get_lpm(&Ipv6Cidr::new(*ipv6, 128).unwrap())
                .map(|x| x.1.peer_id),
        }
    }

    pub fn list_routes(&self, my_peer_id: PeerId) -> Vec<CoreRouteInfo> {
        let mut routes = Vec::new();
        for item in self.peer_infos.iter() {
            if *item.key() == my_peer_id {
                continue;
            }
            let Some(next_hop_peer) = self.get_next_hop(*item.key()) else {
                continue;
            };
            let next_hop_peer_latency_first =
                self.get_next_hop_with_policy(*item.key(), NextHopPolicy::LeastCost);
            let mut route: CoreRouteInfo = item.value().clone().into();
            route.next_hop_peer_id = next_hop_peer.next_hop_peer_id;
            route.cost = next_hop_peer.path_len as i32;
            route.path_latency = next_hop_peer.path_latency;

            route.next_hop_peer_id_latency_first =
                next_hop_peer_latency_first.map(|x| x.next_hop_peer_id);
            route.cost_latency_first = next_hop_peer_latency_first.map(|x| x.path_len as i32);
            route.path_latency_latency_first = next_hop_peer_latency_first.map(|x| x.path_latency);

            route.feature_flag = item.feature_flag;

            // Credential peers and shared nodes don't have the network secret.
            let flags = item.feature_flag.unwrap_or_default();
            if !flags.is_credential_peer && !flags.is_public_server {
                route.has_secret_proof = Some(self.proven_peer_ids.contains_key(item.key()));
            }

            routes.push(route);
        }
        routes
    }

    pub fn list_proxy_cidrs_excluding(&self, peer_id: PeerId) -> BTreeSet<Ipv4Cidr> {
        self.cidr_peer_id_map
            .load()
            .iter()
            .filter(|(_, pv)| pv.peer_id != peer_id)
            .map(|(cidr, _)| cidr)
            .collect()
    }

    pub fn list_proxy_cidrs_v6_excluding(&self, peer_id: PeerId) -> BTreeSet<Ipv6Cidr> {
        self.cidr_v6_peer_id_map
            .load()
            .iter()
            .filter(|(_, pv)| pv.peer_id != peer_id)
            .map(|(cidr, _)| cidr)
            .collect()
    }
}

static UPDATE_PEER_INFO_PERIOD: Duration = Duration::from_secs(3600);
static REMOVE_DEAD_PEER_INFO_AFTER: Duration = Duration::from_secs(3660);
static FORCE_USE_CONN_LIST: AtomicBool = AtomicBool::new(false);

// If other nodes have a newer version of our own info, we publish ours with a higher one.
// Don't follow versions that would leave no room for later updates.
const MAX_FOLLOWED_VERSION: Version = Version::MAX / 2;

// if a peer is unreachable for `REMOVE_UNREACHABLE_PEER_INFO_AFTER` time, we can remove it because
// 1. all the ospf sessions between two zone are already destroy, new created session will resend the peer info.
// 2. all the dst_saved_peer_info_version in all sessions already remove the peer info, the peer info will be propagated
//    in another zone when two zone restore the conneciton.
static REMOVE_UNREACHABLE_PEER_INFO_AFTER: Duration = Duration::from_secs(90);

fn route_peer_inst_id(info: &RoutePeerInfo) -> Option<uuid::Uuid> {
    info.inst_id.map(Into::into)
}

fn is_foreign_network_info_newer(
    next: &ForeignNetworkRouteInfoEntry,
    prev: &ForeignNetworkRouteInfoEntry,
) -> Option<bool> {
    Some(
        SystemTime::try_from(next.last_update?).ok()?
            > SystemTime::try_from(prev.last_update?).ok()?,
    )
}

#[allow(deprecated)]
fn new_route_peer_info_with_version(easytier_version: String) -> RoutePeerInfo {
    RoutePeerInfo {
        peer_id: 0,
        inst_id: Some(uuid::Uuid::nil().into()),
        cost: 0,
        ipv4_addr: None,
        proxy_cidrs: Vec::new(),
        hostname: None,
        udp_nat_type: 0,
        tcp_nat_type: 0,
        // ensure this is updated when the peer_infos/conn_info/foreign_network lock is acquired.
        // else we may assign a older timestamp than iterate time.
        last_update: None,
        version: 0,
        easytier_version,
        feature_flag: None,
        peer_route_id: 0,
        network_length: 24,
        ipv6_addr: None,
        groups: Vec::new(),

        quic_port: None,
        noise_static_pubkey: Vec::new(),
        trusted_credential_pubkeys: Vec::new(),
        ipv6_public_addr_prefix: None,
        ipv6_public_addr_lease: None,
        secret_proof: Vec::new(),
    }
}

/// Creates a new `RoutePeerInfo` instance with updated information from the given context.
pub fn new_updated_self_route_peer_info(
    my_peer_id: PeerId,
    peer_route_id: u64,
    context: &dyn PeerContext,
    public_ipv6_addr_lease: Option<Ipv6Inet>,
) -> RoutePeerInfo {
    let stun_info = context.stun_info();
    let network_identity = context.network_identity();
    let ipv4 = context.ipv4();
    let noise_static_pubkey = context
        .secure_mode()
        .and_then(|cfg| cfg.public_key().ok())
        .map(|pk| pk.as_bytes().to_vec())
        .unwrap_or_default();
    RoutePeerInfo {
        peer_id: my_peer_id,
        inst_id: Some(context.instance_id().into()),
        cost: 0,
        ipv4_addr: ipv4.as_ref().map(|x| x.address().into()),
        proxy_cidrs: context
            .proxy_cidrs()
            .into_iter()
            .map(|x| x.to_string())
            .collect(),
        hostname: Some(context.hostname()),
        udp_nat_type: stun_info.udp_nat_type,
        tcp_nat_type: stun_info.tcp_nat_type,

        // these two fields should not participate in comparison.
        last_update: None,
        version: 0,

        easytier_version: context.easytier_version(),
        feature_flag: Some(context.feature_flags()),
        peer_route_id,
        network_length: ipv4
            .as_ref()
            .map(|x| x.network_length() as u32)
            .unwrap_or(24),

        ipv6_addr: context.ipv6().map(|x| x.into()),
        ipv6_public_addr_prefix: context.advertised_ipv6_public_addr_prefix().map(|prefix| {
            Ipv6Inet::new(prefix.first_address(), prefix.network_length())
                .unwrap()
                .into()
        }),
        ipv6_public_addr_lease: public_ipv6_addr_lease.map(Into::into),

        groups: context.peer_groups(my_peer_id),

        noise_static_pubkey,

        // Only admin nodes (holding network_secret) publish trusted credential pubkeys
        trusted_credential_pubkeys: if let Some(network_secret) =
            network_identity.network_secret.as_deref()
        {
            context.trusted_credential_pubkeys(network_secret)
        } else {
            Vec::new()
        },

        ..Default::default()
    }
}

type RouteConnBitmap = crate::proto::peer_rpc::RouteConnBitmap;
type RouteConnPeerList = crate::proto::peer_rpc::RouteConnPeerList;
type PeerConnInfo = crate::proto::peer_rpc::route_conn_peer_list::PeerConnInfo;

/// Attempts to update the `new` RoutePeerInfo based on the `old` RoutePeerInfo.
fn try_update_new_peer_info(old: &RoutePeerInfo, new: &mut RoutePeerInfo) -> bool {
    let need_update_periodically = if let Ok(Ok(d)) =
        SystemTime::try_from(old.last_update.unwrap_or_default()).map(|x| x.elapsed())
    {
        d > UPDATE_PEER_INFO_PERIOD
    } else {
        true
    };

    // these fields should not participate in comparison.
    new.version = old.version;
    new.last_update = old.last_update;
    new.secret_proof = old.secret_proof.clone();

    if *new != *old || need_update_periodically {
        new.version = new.version.saturating_add(1);
        true
    } else {
        false
    }
}

type Error = SyncRouteInfoError;

#[derive(Debug, Clone)]
struct RouteConnInfo {
    connected_peers: BTreeSet<PeerId>,
    version: AtomicVersion,
    last_update: SystemTime,
}

impl Default for RouteConnInfo {
    fn default() -> Self {
        Self {
            connected_peers: BTreeSet::new(),
            version: AtomicVersion::new(),
            last_update: SystemTime::now(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct InterfacePeerSnapshot {
    generation: u64,
    peers: BTreeSet<PeerId>,
    identity_types: BTreeMap<PeerId, Option<PeerIdentityType>>,
    public_keys: BTreeMap<PeerId, Option<Vec<u8>>>,
}

struct NeighborIdentity {
    identity_type: PeerIdentityType,
    public_key: Vec<u8>,
}

// constructed with all infos synced from all peers.
struct SyncedRouteInfo {
    default_easytier_version: String,
    peer_infos: RwLock<OrderedHashMap<PeerId, RoutePeerInfo>>,
    // Keep the original protobuf bytes so unknown fields survive multi-hop propagation.
    raw_peer_infos: DashMap<PeerId, RawRoutePeerInfo>,
    // Keys of the admin nodes that we have been connected to. They are proven together with
    // the network secret, so route info with another key is wrong.
    proven_keys: DashMap<PeerId, Vec<u8>>,
    // Peers whose current info has a valid proof of the network secret.
    peers_with_proof: DashMap<PeerId, ()>,
    conn_map: RwLock<OrderedHashMap<PeerId, RouteConnInfo>>,
    foreign_network: DashMap<ForeignNetworkRouteInfoKey, ForeignNetworkRouteInfoEntry>,
    group_trust_map: DashMap<PeerId, HashMap<String, Vec<u8>>>,
    group_trust_map_cache: DashMap<PeerId, Arc<Vec<String>>>, // cache for group trust map, should sync with group_trust_map
    // Serializes every read-modify-write of the derived group maps. Both
    // proof verification and credential grants update these maps.
    group_trust_update_lock: parking_lot::Mutex<()>,

    // Aggregated trusted credential pubkeys from all admin nodes
    // Maps pubkey bytes -> TrustedCredentialPubkey
    trusted_credential_pubkeys: RwLock<HashMap<Vec<u8>, TrustedCredentialPubkey>>,
    // Tracks the currently accepted peer for non-reusable credentials.
    // Maps credential pubkey bytes -> peer_id.
    non_reusable_credential_owners: DashMap<Vec<u8>, PeerId>,
    // Duplicate non-reusable credential peers are kept for OSPF sync and topology
    // reachability, but excluded from forwarding until owner election selects them.
    suppressed_non_reusable_credential_peers: DashMap<PeerId, ()>,

    // The highest version of our own peer info that another node has claimed to know.
    claimed_own_info_version: AtomicVersion,

    version: AtomicVersion,
}

impl Debug for SyncedRouteInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedRouteInfo")
            .field("default_easytier_version", &self.default_easytier_version)
            .field("peer_infos", &self.peer_infos)
            .field("conn_map", &self.conn_map)
            .field("foreign_network", &self.foreign_network)
            .field("group_trust_map", &self.group_trust_map)
            .field("version", &self.version.get())
            .finish()
    }
}

#[allow(dead_code)]
impl SyncedRouteInfo {
    // Must be called with group_trust_update_lock held.
    fn set_peer_groups_locked(&self, peer_id: PeerId, groups: HashMap<String, Vec<u8>>) {
        if groups.is_empty() {
            self.group_trust_map.remove(&peer_id);
            self.group_trust_map_cache.remove(&peer_id);
            return;
        }

        let group_names = groups.keys().cloned().collect();
        self.group_trust_map.insert(peer_id, groups);
        self.group_trust_map_cache
            .insert(peer_id, Arc::new(group_names));
    }

    // Must be called with group_trust_update_lock held.
    fn get_proof_groups_locked(&self, peer_id: PeerId) -> HashMap<String, Vec<u8>> {
        self.group_trust_map
            .get(&peer_id)
            .map(|groups| {
                groups
                    .iter()
                    .filter(|(_, proof)| !proof.is_empty())
                    .map(|(group, proof)| (group.clone(), proof.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn mark_credential_peer(info: &mut RoutePeerInfo, is_credential_peer: bool) {
        let mut feature_flag = info.feature_flag.unwrap_or_default();
        feature_flag.is_credential_peer = is_credential_peer;
        info.feature_flag = Some(feature_flag);
    }

    fn is_credential_peer_info(info: &RoutePeerInfo) -> bool {
        info.feature_flag
            .as_ref()
            .map(|x| x.is_credential_peer)
            .unwrap_or(false)
    }

    fn credential_is_reusable(info: &TrustedCredentialPubkey) -> bool {
        info.reusable.unwrap_or(true)
    }

    fn credential_proof_is_valid(
        &self,
        raw_route_info: Option<&RawRoutePeerInfo>,
        proof_idx: usize,
        proof: &TrustedCredentialPubkeyProof,
        network_secret: Option<&str>,
    ) -> bool {
        network_secret
            .map(|secret| {
                let Some(raw_route_info) = raw_route_info else {
                    return proof.verify_credential_hmac(secret);
                };
                match raw_credential_bytes(raw_route_info, proof_idx) {
                    Ok(Some(raw_credential_bytes)) => {
                        proof.verify_credential_hmac_with_bytes(&raw_credential_bytes, secret)
                    }
                    Ok(None) | Err(_) => false,
                }
            })
            .unwrap_or(true)
    }

    fn collect_trusted_credentials(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        network_secret: Option<&str>,
        now: i64,
    ) -> (
        HashMap<Vec<u8>, TrustedCredentialPubkey>,
        HashMap<Vec<u8>, TrustedKeyMetadata>,
    ) {
        let mut all_trusted = HashMap::new();
        let mut global_trusted_keys = HashMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if !self.is_admin_peer(info) {
                continue;
            }

            if !info.noise_static_pubkey.is_empty() {
                global_trusted_keys.insert(
                    info.noise_static_pubkey.clone(),
                    TrustedKeyMetadata {
                        source: TrustedKeySource::OspfNode,
                        expiry_unix: None,
                    },
                );
            }

            let raw_route_info = self.raw_peer_infos.get(peer_id);
            let raw_route_info = raw_route_info.as_deref();

            for (proof_idx, proof) in info.trusted_credential_pubkeys.iter().enumerate() {
                if !self.credential_proof_is_valid(raw_route_info, proof_idx, proof, network_secret)
                {
                    continue;
                }

                let Some(credential) = proof.credential.as_ref() else {
                    continue;
                };
                if credential.expiry_unix <= now {
                    continue;
                }

                all_trusted
                    .entry(credential.pubkey.clone())
                    .or_insert_with(|| credential.clone());
                global_trusted_keys.insert(
                    credential.pubkey.clone(),
                    TrustedKeyMetadata {
                        source: TrustedKeySource::OspfCredential,
                        expiry_unix: Some(credential.expiry_unix),
                    },
                );
            }
        }

        (all_trusted, global_trusted_keys)
    }

    fn replace_trusted_credential_pubkeys(
        &self,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> HashSet<Vec<u8>> {
        let mut trusted = self.trusted_credential_pubkeys.write();
        let prev_trusted = trusted.keys().cloned().collect();
        *trusted = all_trusted.clone();

        prev_trusted
    }

    fn collect_non_reusable_credential_owners<F>(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
        mut is_peer_active: F,
    ) -> (HashMap<Vec<u8>, PeerId>, BTreeSet<PeerId>)
    where
        F: FnMut(PeerId) -> bool,
    {
        let mut candidates: BTreeMap<Vec<u8>, BTreeSet<PeerId>> = BTreeMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            if Self::credential_is_reusable(credential) {
                continue;
            }
            if !is_peer_active(*peer_id) {
                continue;
            }

            candidates
                .entry(info.noise_static_pubkey.clone())
                .or_default()
                .insert(*peer_id);
        }

        let mut active_owners = HashMap::new();
        let mut duplicate_untrusted_peers = BTreeSet::new();

        for (pubkey, candidate_peer_ids) in candidates {
            let Some(owner_peer_id) = candidate_peer_ids.iter().next().copied() else {
                continue;
            };
            active_owners.insert(pubkey, owner_peer_id);

            duplicate_untrusted_peers.extend(
                candidate_peer_ids
                    .into_iter()
                    .filter(|peer_id| *peer_id != owner_peer_id),
            );
        }

        (active_owners, duplicate_untrusted_peers)
    }

    fn replace_non_reusable_credential_owners(&self, active_owners: HashMap<Vec<u8>, PeerId>) {
        self.non_reusable_credential_owners
            .retain(|pubkey, _| active_owners.contains_key(pubkey));

        for (pubkey, peer_id) in active_owners {
            self.non_reusable_credential_owners.insert(pubkey, peer_id);
        }
    }

    fn replace_suppressed_non_reusable_credential_peers(
        &self,
        suppressed_peers: BTreeSet<PeerId>,
    ) -> bool {
        let current: BTreeSet<_> = self
            .suppressed_non_reusable_credential_peers
            .iter()
            .map(|entry| *entry.key())
            .collect();
        if current == suppressed_peers {
            return false;
        }

        self.suppressed_non_reusable_credential_peers
            .retain(|peer_id, _| suppressed_peers.contains(peer_id));

        for peer_id in suppressed_peers {
            self.suppressed_non_reusable_credential_peers
                .insert(peer_id, ());
        }

        self.version.inc();
        true
    }

    fn update_credential_groups(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        for (_, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            let mut group_map = self.get_proof_groups_locked(info.peer_id);
            for group in &credential.groups {
                group_map.entry(group.clone()).or_default();
            }
            self.set_peer_groups_locked(info.peer_id, group_map);
        }
    }

    fn collect_revoked_credential_peers(
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        prev_trusted: &HashSet<Vec<u8>>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> BTreeSet<PeerId> {
        let mut untrusted_peers = BTreeSet::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() || info.version == 0 {
                continue;
            }

            if prev_trusted.contains(&info.noise_static_pubkey)
                && !all_trusted.contains_key(&info.noise_static_pubkey)
            {
                untrusted_peers.insert(*peer_id);
            }
        }

        untrusted_peers
    }

    fn get_connected_peers<T: FromIterator<PeerId>>(&self, peer_id: PeerId) -> Option<T> {
        self.conn_map
            .read()
            .get(&peer_id)
            .map(|x| x.connected_peers.iter().copied().collect())
    }

    fn route_snapshot(&self) -> OspfRouteSnapshot {
        let version = self.version.get();
        let peer_infos = self.peer_infos.read();
        OspfRouteSnapshot {
            peer_infos: peer_infos
                .iter()
                .map(|(peer_id, info)| OspfPeerInfo {
                    peer_id: *peer_id,
                    info: info.clone(),
                })
                .collect(),
            conn_map: self
                .conn_map
                .read()
                .iter()
                .map(|(peer_id, info)| OspfPeerConnInfo {
                    peer_id: *peer_id,
                    connected_peers: info.connected_peers.clone(),
                })
                .collect(),
            suppressed_peer_ids: self
                .suppressed_non_reusable_credential_peers
                .iter()
                .map(|entry| *entry.key())
                .collect(),
            proven_peer_ids: peer_infos
                .iter()
                .filter(|(peer_id, info)| {
                    self.peers_with_proof.contains_key(peer_id)
                        || self
                            .proven_keys
                            .get(peer_id)
                            .is_some_and(|key| *key == info.noise_static_pubkey)
                })
                .map(|(peer_id, _)| *peer_id)
                .collect(),
            version,
        }
    }

    fn remove_peer(&self, peer_id: PeerId) {
        self.remove_peers([peer_id]);
    }

    fn remove_peers<I>(&self, peer_ids: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        let peer_ids: HashSet<_> = peer_ids.into_iter().collect();
        if peer_ids.is_empty() {
            return;
        }

        for peer_id in &peer_ids {
            tracing::warn!(?peer_id, "remove_peer from synced_route_info");
        }

        {
            let mut peer_infos = self.peer_infos.write();
            let mut conn_map = self.conn_map.write();
            for peer_id in &peer_ids {
                peer_infos.remove(peer_id);
                self.peers_with_proof.remove(peer_id);
                conn_map.remove(peer_id);
            }
        }

        {
            let _group_trust_lock = self.group_trust_update_lock.lock();
            for peer_id in &peer_ids {
                self.group_trust_map.remove(peer_id);
                self.group_trust_map_cache.remove(peer_id);
            }
            shrink_dashmap(&self.group_trust_map, None);
            shrink_dashmap(&self.group_trust_map_cache, None);
        }
        for peer_id in &peer_ids {
            self.raw_peer_infos.remove(peer_id);
        }
        self.foreign_network
            .retain(|k, _| !peer_ids.contains(&k.peer_id));

        shrink_dashmap(&self.raw_peer_infos, None);
        shrink_dashmap(&self.foreign_network, None);
        self.version.inc();
    }

    fn fill_empty_peer_info(&self, peer_ids: &BTreeSet<PeerId>) {
        let mut need_inc_version = false;
        for peer_id in peer_ids {
            let guard = self.peer_infos.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut peer_info =
                    new_route_peer_info_with_version(self.default_easytier_version.clone());
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                peer_info.last_update = Some(Timestamp::now());
                guard.insert(*peer_id, peer_info);
                need_inc_version = true;
            } else {
                drop(guard);
            }

            let guard = self.conn_map.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                guard.insert(*peer_id, RouteConnInfo::default());
                need_inc_version = true;
            } else {
                drop(guard);
            }
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    fn get_avoid_relay_data(&self, peer_id: PeerId) -> bool {
        // if avoid relay, just set all outgoing edges to a large value: AVOID_RELAY_COST.
        self.peer_infos
            .read()
            .get(&peer_id)
            .and_then(|x| x.feature_flag)
            .map(|x| x.avoid_relay_data)
            .unwrap_or_default()
    }

    /// Decides whether the info that a neighbor has sent replaces what we know of a peer.
    ///
    /// A peer id belongs to one running node, so its key, route id and instance id never
    /// change. Most rows are relayed by other nodes, which is fine as long as they describe
    /// the same node. Only the node itself can replace the info of another one.
    ///
    /// Info with a proof of the network secret comes from the node itself, whoever relays
    /// it. The nodes that don't send a proof have to keep working without one.
    fn accepts_peer_info(
        &self,
        from_peer_id: PeerId,
        neighbor: &NeighborIdentity,
        old: Option<&RoutePeerInfo>,
        new: &RoutePeerInfo,
        has_proof: bool,
    ) -> bool {
        let key = &new.noise_static_pubkey;
        if self
            .proven_keys
            .get(&new.peer_id)
            .is_some_and(|proven| *proven != *key)
        {
            return false;
        }

        let is_from_itself = new.peer_id == from_peer_id;
        let connection_key = &neighbor.public_key;
        if is_from_itself && !connection_key.is_empty() && !key.is_empty() && connection_key != key
        {
            return false;
        }

        let Some(old) = old.filter(|old| old.version != 0) else {
            return true;
        };
        let had_proof = self.peers_with_proof.contains_key(&new.peer_id);
        if has_proof != had_proof {
            return has_proof;
        }
        if has_proof || is_same_node(old, new) {
            return new.version > old.version;
        }
        // Nothing proves which peer id belongs to a shared node, only its key.
        is_from_itself
            && (neighbor.identity_type != PeerIdentityType::SharedNode
                || old.noise_static_pubkey == *key)
    }

    /// Remembers the key that a peer has proven on a direct connection together with the
    /// network secret. Returns whether we had the info of another node for this peer id.
    fn set_proven_key(&self, peer_id: PeerId, key: Vec<u8>) -> bool {
        let mut peer_infos = self.peer_infos.write();
        let is_wrong_node = peer_infos
            .get(&peer_id)
            .is_some_and(|info| info.version != 0 && info.noise_static_pubkey != key);
        if is_wrong_node {
            tracing::warn!(peer_id, "forget peer info that belongs to another node");
            let mut unknown =
                new_route_peer_info_with_version(self.default_easytier_version.clone());
            unknown.last_update = Some(Timestamp::now());
            let _group_trust_lock = self.group_trust_update_lock.lock();
            self.set_peer_groups_locked(peer_id, HashMap::new());
            peer_infos.insert(peer_id, unknown);
            self.raw_peer_infos.remove(&peer_id);
            self.peers_with_proof.remove(&peer_id);
            self.version.inc();
        }
        self.proven_keys.insert(peer_id, key);
        is_wrong_node
    }

    /// We are the only source of our own info, so never take it from another node.
    ///
    /// Usually it isn't sent back to us. If a node knows a newer version than ours, others
    /// may have it too, and would ignore our updates. `update_my_peer_info` publishes our
    /// info with a higher version then.
    fn ignore_own_peer_info(&self, from_peer_id: PeerId, info: &RoutePeerInfo) {
        tracing::warn!(
            ?from_peer_id,
            version = info.version,
            peer_route_id = info.peer_route_id,
            "ignore info about ourselves from another node"
        );
        if info.version <= MAX_FOLLOWED_VERSION {
            self.claimed_own_info_version.set_if_larger(info.version);
        }
    }

    fn update_conn_info_one_peer(
        &self,
        my_peer_id: PeerId,
        peer_id_version: &PeerIdVersion,
        connected_peers: BTreeSet<PeerId>,
    ) -> bool {
        let mut guard = self.conn_map.write();
        if peer_id_version.peer_id == my_peer_id {
            // The same as for our own peer info: keep our connections, and publish them
            // again if another node knows a newer version.
            let claimed_version = peer_id_version.version;
            let Some(own) = guard.get(&my_peer_id).filter(|own| {
                own.version.get() != 0
                    && claimed_version > own.version.get()
                    && claimed_version <= MAX_FOLLOWED_VERSION
            }) else {
                return false;
            };

            // Sessions stop at the first row that is older than their last sync, so a
            // changed row has to move to the end.
            let own = RouteConnInfo {
                connected_peers: own.connected_peers.clone(),
                version: (claimed_version + 1).into(),
                last_update: SystemTime::now(),
            };
            guard.insert(my_peer_id, own);
            return true;
        }

        if guard
            .get_mut(&peer_id_version.peer_id)
            .is_none_or(|old| peer_id_version.version > old.version.get())
        {
            guard.insert(
                peer_id_version.peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: peer_id_version.version.into(),
                    last_update: SystemTime::now(),
                },
            );
            return true;
        }

        false
    }

    fn update_conn_info_with_bitmap(&self, my_peer_id: PeerId, conn_bitmap: &RouteConnBitmap) {
        self.fill_empty_peer_info(&conn_bitmap.peer_ids.iter().map(|x| x.peer_id).collect());

        let mut need_inc_version = false;

        for (peer_idx, peer_id_version) in conn_bitmap.peer_ids.iter().enumerate() {
            let connceted_peers = conn_bitmap.get_connected_peers(peer_idx);
            self.fill_empty_peer_info(&connceted_peers);
            need_inc_version |=
                self.update_conn_info_one_peer(my_peer_id, peer_id_version, connceted_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    fn update_conn_info_with_list(&self, my_peer_id: PeerId, conn_peer_list: &RouteConnPeerList) {
        let mut need_inc_version = false;

        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            let connected_peers: BTreeSet<PeerId> =
                peer_conn_info.connected_peer_ids.iter().copied().collect();

            self.fill_empty_peer_info(&connected_peers);
            need_inc_version |=
                self.update_conn_info_one_peer(my_peer_id, &peer_id_version, connected_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    fn update_conn_info(&self, my_peer_id: PeerId, conn_info: &ConnInfo) {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_conn_info_with_bitmap(my_peer_id, conn_bitmap);
            }
            ConnInfo::ConnPeerList(conn_peer_list) => {
                self.update_conn_info_with_list(my_peer_id, conn_peer_list);
            }
        }
    }

    fn update_foreign_network(
        &self,
        my_peer_id: PeerId,
        foreign_network: &RouteForeignNetworkInfos,
    ) -> bool {
        let mut changed = false;
        for item in foreign_network.infos.iter().map(Clone::clone) {
            // We know our own foreign networks best, and nobody sends them back to us.
            let Some(key) = item.key.filter(|key| key.peer_id != my_peer_id) else {
                continue;
            };
            let Some(mut entry) = item.value else {
                continue;
            };

            entry.last_update = Some(Timestamp::now());

            self.foreign_network
                .entry(key.clone())
                .and_modify(|old_entry| {
                    if entry.version > old_entry.version {
                        *old_entry = entry.clone();
                        changed = true;
                    }
                })
                .or_insert_with(|| {
                    changed = true;
                    entry.clone()
                });
        }
        changed
    }

    fn update_my_peer_info(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        context: &dyn PeerContext,
        public_ipv6_addr_lease: Option<Ipv6Inet>,
    ) -> bool {
        let mut new = new_updated_self_route_peer_info(
            my_peer_id,
            my_peer_route_id,
            context,
            public_ipv6_addr_lease,
        );
        let mut guard = self.peer_infos.upgradable_read();
        let old = guard.get(&my_peer_id);
        let old_version = old.map(|x| x.version).unwrap_or(0);
        let claimed_version = self.claimed_own_info_version.get();
        let new_version = old_version.max(claimed_version).saturating_add(1);
        let need_insert_new = if let Some(old) = old {
            try_update_new_peer_info(old, &mut new) || claimed_version > old_version
        } else {
            true
        };

        if need_insert_new {
            let acl_groups = if old.map(|x| x.groups != new.groups).unwrap_or(true) {
                Some(new.groups.clone())
            } else {
                None
            };

            new.version = new_version;
            let network = context.network_identity();
            match network.network_secret.as_deref() {
                Some(secret) if !secret.is_empty() => {
                    new.set_secret_proof(&network.network_name, secret);
                }
                _ => new.secret_proof.clear(),
            }
            guard.with_upgraded(|peer_infos| {
                new.last_update = Some(Timestamp::now());
                peer_infos.insert(my_peer_id, new)
            });
            drop(guard);

            if let Some(acl_groups) = acl_groups {
                self.update_my_group_trusts(my_peer_id, &acl_groups);
            }

            self.version.inc();
            true
        } else {
            false
        }
    }

    fn update_my_conn_info(&self, my_peer_id: PeerId, connected_peers: BTreeSet<PeerId>) -> bool {
        self.fill_empty_peer_info(&connected_peers);

        let guard = self.conn_map.upgradable_read();
        let my_conn_info = guard.get(&my_peer_id);
        let new_version = my_conn_info
            .map(|x| x.version.get())
            .unwrap_or(0)
            .saturating_add(1);

        if my_conn_info.is_none_or(|old| old.connected_peers != connected_peers) {
            let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
            guard.insert(
                my_peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: new_version.into(),
                    last_update: SystemTime::now(),
                },
            );
            self.version.inc();
            true
        } else {
            false
        }
    }

    fn update_my_foreign_network(
        &self,
        my_peer_id: PeerId,
        foreign_networks: ForeignNetworkRouteInfoMap,
    ) -> bool {
        let now = SystemTime::now();
        let now_version = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as Version;
        let mut updated = false;
        for mut item in self
            .foreign_network
            .iter_mut()
            .filter(|x| x.key().peer_id == my_peer_id)
        {
            let (key, entry) = item.pair_mut();
            if let Some(mut new_entry) = foreign_networks.get_mut(key) {
                assert!(!new_entry.foreign_peer_ids.is_empty());
                if let Some(is_newer) = is_foreign_network_info_newer(&new_entry, entry) {
                    let need_renew = is_newer
                        || now
                            .duration_since(entry.last_update.unwrap().try_into().unwrap())
                            .unwrap_or(Duration::from_secs(0))
                            > UPDATE_PEER_INFO_PERIOD;
                    if need_renew {
                        new_entry.version = new_entry.version.saturating_add(1).max(now_version);
                        *entry = new_entry.clone();
                        updated = true;
                    }
                }
                drop(new_entry);
                foreign_networks.remove(key).unwrap();
            } else if !item.foreign_peer_ids.is_empty() {
                item.foreign_peer_ids.clear();
                item.last_update = Some(Timestamp::now());
                item.version = item.version.saturating_add(1).max(now_version);
                updated = true;
            }
        }

        for item in foreign_networks.iter() {
            assert!(!item.value().foreign_peer_ids.is_empty());
            self.foreign_network
                .entry(item.key().clone())
                .and_modify(|old_entry| {
                    if item.value().version > old_entry.version {
                        *old_entry = item.value().clone();
                    }
                })
                .or_insert_with(|| {
                    let mut v = item.value().clone();
                    v.version = now_version;
                    v
                });
            updated = true;
        }

        if updated {
            self.version.inc();
        }

        updated
    }

    fn get_next_last_sync_succ_timestamp(&self) -> SystemTime {
        let _peer_info_lock = self.peer_infos.read();
        let _conn_info_lock = self.conn_map.read();
        // TODO: add conn and foreign network lock

        SystemTime::now()
    }

    fn verify_and_update_group_trusts(
        &self,
        peer_infos: &[RoutePeerInfo],
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        let local_group_declarations = local_group_declarations
            .iter()
            .map(|g| (g.group_name.as_str(), g.group_secret.as_str()))
            .collect::<std::collections::HashMap<&str, &str>>();

        let verify_groups = |info: &RoutePeerInfo| -> HashMap<String, Vec<u8>> {
            let mut trusted_groups_for_peer: HashMap<String, Vec<u8>> = HashMap::new();

            for group_proof in &info.groups {
                let name = &group_proof.group_name;
                let proof_bytes = group_proof.group_proof.clone();

                if let Some(&local_secret) =
                    local_group_declarations.get(group_proof.group_name.as_str())
                {
                    if group_proof.verify(local_secret, info.peer_id) {
                        trusted_groups_for_peer.insert(name.clone(), proof_bytes);
                    } else {
                        tracing::warn!(
                            peer_id = info.peer_id,
                            group = %group_proof.group_name,
                            "Group proof verification failed"
                        );
                    }
                }
            }

            if trust_admin_groups_without_proof && self.is_admin_peer(info) {
                for group_proof in &info.groups {
                    trusted_groups_for_peer
                        .entry(group_proof.group_name.clone())
                        .or_default();
                }
            }

            trusted_groups_for_peer
        };

        for info in peer_infos {
            match self.group_trust_map.entry(info.peer_id) {
                dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                    let trusted_groups_for_peer = verify_groups(info);

                    if trusted_groups_for_peer.is_empty() {
                        entry.remove();
                        self.group_trust_map_cache.remove(&info.peer_id);
                    } else {
                        let group_names = trusted_groups_for_peer.keys().cloned().collect();
                        self.group_trust_map_cache
                            .insert(info.peer_id, Arc::new(group_names));
                        *entry.get_mut() = trusted_groups_for_peer;
                    }
                }
                dashmap::mapref::entry::Entry::Vacant(entry) => {
                    let trusted_groups_for_peer = verify_groups(info);

                    if !trusted_groups_for_peer.is_empty() {
                        let group_names = trusted_groups_for_peer.keys().cloned().collect();
                        self.group_trust_map_cache
                            .insert(info.peer_id, Arc::new(group_names));
                        entry.insert(trusted_groups_for_peer);
                    }
                }
            }
        }
    }

    fn verify_and_update_current_group_trusts(
        &self,
        received_peer_infos: &[RoutePeerInfo],
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let peer_ids: HashSet<_> = received_peer_infos
            .iter()
            .map(|info| info.peer_id)
            .collect();
        let peer_infos_guard = self.peer_infos.read();
        let current_peer_infos: Vec<_> = peer_ids
            .iter()
            .filter_map(|peer_id| peer_infos_guard.get(peer_id).cloned())
            .collect();
        self.verify_and_update_group_trusts(
            &current_peer_infos,
            local_group_declarations,
            trust_admin_groups_without_proof,
        );
        // Keep the authoritative peer-info snapshot locked until its derived
        // ACL cache has been updated, so another sync cannot interleave a
        // newer peer version and then be overwritten by this one.
        drop(peer_infos_guard);
    }

    fn verify_and_update_all_current_group_trusts(
        &self,
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let peer_infos_guard = self.peer_infos.read();
        let current_peer_infos: Vec<_> = peer_infos_guard
            .iter()
            .map(|(_, info)| info.clone())
            .collect();
        self.verify_and_update_group_trusts(
            &current_peer_infos,
            local_group_declarations,
            trust_admin_groups_without_proof,
        );
        drop(peer_infos_guard);
    }

    fn update_my_group_trusts(&self, my_peer_id: PeerId, groups: &[PeerGroupInfo]) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        let mut my_group_map = HashMap::new();

        for group in groups.iter() {
            my_group_map.insert(group.group_name.clone(), group.group_proof.clone());
        }

        self.set_peer_groups_locked(my_peer_id, my_group_map);
    }

    /// Collect trusted credential pubkeys from admin nodes (network_secret holders)
    /// and verify credential peers. Returns set of peer_ids that should be removed.
    /// Also returns trusted-key metadata for the core trust-state update.
    fn verify_and_update_credential_trusts(
        &self,
        network_secret: Option<&str>,
    ) -> (Vec<PeerId>, HashMap<Vec<u8>, TrustedKeyMetadata>) {
        self.verify_and_update_credential_trusts_with_active_peers(network_secret, |_| true)
    }

    fn verify_and_update_credential_trusts_with_active_peers<F>(
        &self,
        network_secret: Option<&str>,
        is_peer_active: F,
    ) -> (Vec<PeerId>, HashMap<Vec<u8>, TrustedKeyMetadata>)
    where
        F: FnMut(PeerId) -> bool,
    {
        let (untrusted_peers, global_trusted_keys, _) = self
            .verify_and_update_credential_trusts_with_active_peers_protecting(
                network_secret,
                is_peer_active,
                None,
            );
        (untrusted_peers, global_trusted_keys)
    }

    fn verify_and_update_credential_trusts_with_active_peers_protecting<F>(
        &self,
        network_secret: Option<&str>,
        is_peer_active: F,
        protected_peer_id: Option<PeerId>,
    ) -> (Vec<PeerId>, HashMap<Vec<u8>, TrustedKeyMetadata>, bool)
    where
        F: FnMut(PeerId) -> bool,
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let peer_infos = self.peer_infos.read();
        let (all_trusted, global_trusted_keys) =
            self.collect_trusted_credentials(&peer_infos, network_secret, now);
        let prev_trusted = self.replace_trusted_credential_pubkeys(&all_trusted);
        let (active_non_reusable_owners, mut duplicate_untrusted_peers) =
            self.collect_non_reusable_credential_owners(&peer_infos, &all_trusted, is_peer_active);
        if let Some(protected_peer_id) = protected_peer_id {
            duplicate_untrusted_peers.remove(&protected_peer_id);
        }
        self.replace_non_reusable_credential_owners(active_non_reusable_owners);
        let suppressed_changed =
            self.replace_suppressed_non_reusable_credential_peers(duplicate_untrusted_peers);
        self.update_credential_groups(&peer_infos, &all_trusted);

        let mut untrusted_peers =
            Self::collect_revoked_credential_peers(&peer_infos, &prev_trusted, &all_trusted);
        if let Some(protected_peer_id) = protected_peer_id {
            untrusted_peers.remove(&protected_peer_id);
        }

        // Remove untrusted peers from peer_infos so they won't appear in route graph
        if !untrusted_peers.is_empty() {
            drop(peer_infos); // release read lock before writing
            for peer_id in &untrusted_peers {
                tracing::warn!(?peer_id, "removing untrusted peer from route info");
            }
            self.remove_peers(untrusted_peers.iter().copied());
        }

        (
            untrusted_peers.into_iter().collect(),
            global_trusted_keys,
            suppressed_changed,
        )
    }

    fn is_admin_peer(&self, info: &RoutePeerInfo) -> bool {
        if info.version == 0 {
            return false;
        }
        !Self::is_credential_peer_info(info)
    }

    fn is_credential_peer(&self, peer_id: PeerId) -> bool {
        let peer_infos = self.peer_infos.read();
        peer_infos
            .get(&peer_id)
            .map(Self::is_credential_peer_info)
            .unwrap_or(false)
    }

    fn get_credential_info_by_pubkey(&self, peer_pubkey: &[u8]) -> Option<TrustedCredentialPubkey> {
        if peer_pubkey.is_empty() {
            return None;
        }
        self.trusted_credential_pubkeys
            .read()
            .get(peer_pubkey)
            .cloned()
    }
}

type SessionId = u64;

type AtomicSessionId = atomic_shim::AtomicU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SyncRequestSnapshot {
    my_session_id: SessionId,
    state_revision: u64,
    is_initiator: bool,
}

struct SessionTask {
    my_peer_id: PeerId,
    task: Arc<std::sync::Mutex<Option<JoinHandle<()>>>>,
}

impl SessionTask {
    fn new(my_peer_id: PeerId) -> Self {
        SessionTask {
            my_peer_id,
            task: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn set_task(&self, task: JoinHandle<()>) {
        if let Some(old) = self.task.lock().unwrap().replace(task) {
            old.abort();
        }
    }

    fn is_running(&self) -> bool {
        if let Some(task) = self.task.lock().unwrap().as_ref() {
            !task.is_finished()
        } else {
            false
        }
    }

    async fn stop(&self) {
        let task = self.task.lock().unwrap().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for SessionTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
        tracing::debug!(my_peer_id = self.my_peer_id, "drop SessionTask");
    }
}

impl Debug for SessionTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTask")
            .field("is_running", &self.is_running())
            .finish()
    }
}

#[derive(Debug)]
struct VersionAndTouchTime {
    version: AtomicVersion,
    touch_time: AtomicCell<Instant>,
}

impl Default for VersionAndTouchTime {
    fn default() -> Self {
        VersionAndTouchTime {
            version: AtomicVersion::new(),
            touch_time: AtomicCell::new(Instant::now()),
        }
    }
}

impl VersionAndTouchTime {
    fn touch(&self) {
        self.touch_time.store(Instant::now());
    }

    fn get(&self) -> Version {
        self.version.get()
    }

    fn set_if_larger(&self, version: Version) {
        self.version.set_if_larger(version);
    }

    fn is_expired(&self) -> bool {
        self.touch_time.load().elapsed() > Duration::from_secs(60)
    }
}

// A responder session sends no keepalives when there is no new route data,
// so the only sign that the initiator still owns the session is its
// periodic inbound syncs (forced at least every ~10s by session_task).
// Treat a longer silence as the initiator having lost this session (e.g.
// restarted) without telling us.
const INITIATOR_SESSION_LIVENESS_TIMEOUT: Duration = Duration::from_secs(45);

// if we need to sync route info with one peer, we create a SyncRouteSession with that peer.
#[derive(Debug)]
#[allow(dead_code)]
struct SyncRouteSession {
    my_peer_id: PeerId,
    dst_peer_id: PeerId,
    dst_saved_peer_info_versions: DashMap<PeerId, VersionAndTouchTime>,
    dst_saved_conn_info_version: DashMap<PeerId, VersionAndTouchTime>,
    dst_saved_foreign_network_versions: DashMap<ForeignNetworkRouteInfoKey, VersionAndTouchTime>,

    // we don't want to send unreachable peer infos / conn infos to peer, so we keep track of them.
    // A corrected row can have a lower version. Retry the current row by id.
    unreachable_peers_for_peer_info: parking_lot::Mutex<BTreeSet<PeerId>>,
    unreachable_peers_for_conn_info: parking_lot::Mutex<BTreeMap<PeerId, Version>>,

    // Keep requests until the data arrives, including when an RPC response is lost.
    missing_peer_ids: parking_lot::Mutex<BTreeSet<PeerId>>,

    last_sync_succ_timestamp: AtomicCell<Option<SystemTime>>,

    // Last time any sync interaction (inbound request or successful
    // response) confirmed the peer still holds this session. Drives the
    // responder liveness timeout; initialized at session creation.
    last_contact_instant: AtomicCell<Instant>,

    my_session_id: AtomicSessionId,
    dst_session_id: AtomicSessionId,

    // every node should have exactly one initator session to one other non-initiator peer.
    we_are_initiator: AtomicBool,
    dst_is_initiator: AtomicBool,

    // Serializes the compound session state observed by an outbound RPC.
    // A response may only commit while this revision still matches the
    // request snapshot captured before the await.
    state_revision: AtomicU64,

    need_sync_initiator_info: AtomicBool,

    rpc_tx_count: AtomicU32,
    rpc_rx_count: AtomicU32,

    task: SessionTask,

    lock: parking_lot::Mutex<()>,
}

impl SyncRouteSession {
    fn new(my_peer_id: PeerId, dst_peer_id: PeerId) -> Self {
        SyncRouteSession {
            my_peer_id,
            dst_peer_id,
            dst_saved_peer_info_versions: DashMap::with_shard_amount(small_map_shard_amount()),
            dst_saved_conn_info_version: DashMap::with_shard_amount(small_map_shard_amount()),
            dst_saved_foreign_network_versions: DashMap::with_shard_amount(small_map_shard_amount()),

            unreachable_peers_for_peer_info: parking_lot::Mutex::new(BTreeSet::new()),
            unreachable_peers_for_conn_info: parking_lot::Mutex::new(BTreeMap::new()),

            missing_peer_ids: parking_lot::Mutex::new(BTreeSet::new()),

            last_sync_succ_timestamp: AtomicCell::new(None),

            last_contact_instant: AtomicCell::new(Instant::now()),

            my_session_id: AtomicSessionId::new(rand::random()),
            dst_session_id: AtomicSessionId::new(0),

            we_are_initiator: AtomicBool::new(false),
            dst_is_initiator: AtomicBool::new(false),
            state_revision: AtomicU64::new(0),

            need_sync_initiator_info: AtomicBool::new(false),

            rpc_tx_count: AtomicU32::new(0),
            rpc_rx_count: AtomicU32::new(0),

            task: SessionTask::new(my_peer_id),

            lock: parking_lot::Mutex::new(()),
        }
    }

    fn check_saved_peer_info_update_to_date(&self, peer_id: PeerId, version: Version) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // never send version 0 peer info to dst peer.
            return true;
        }
        self.dst_saved_peer_info_versions
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    /// Sends an info to the neighbor again, even if it has confirmed the version.
    fn resend_peer_info(&self, peer_id: PeerId) {
        // Invalidate only this peer's acknowledgement. The existing pending
        // paths bypass the time cursor and retry until a sync succeeds.
        self.dst_saved_peer_info_versions.remove(&peer_id);
        self.unreachable_peers_for_peer_info.lock().insert(peer_id);
    }

    fn check_saved_conn_version_update_to_date(&self, peer_id: PeerId, version: Version) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // never send version 0 conn bitmap to dst peer.
            return true;
        }
        self.dst_saved_conn_info_version
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    fn check_saved_foreign_network_version_update_to_date(
        &self,
        foreign_network_key: &ForeignNetworkRouteInfoKey,
        version: Version,
    ) -> bool {
        if version == 0 || foreign_network_key.peer_id == self.dst_peer_id {
            // never send version 0 foreign network to dst peer.
            return true;
        }

        self.dst_saved_foreign_network_versions
            .get(foreign_network_key)
            .map(|x| {
                x.touch();
                x.get() >= version
            })
            .unwrap_or(false)
    }

    fn update_dst_saved_peer_info_version<'a>(
        &self,
        infos: impl IntoIterator<Item = &'a RoutePeerInfo>,
        dst_peer_id: PeerId,
    ) {
        for info in infos {
            if info.peer_id == dst_peer_id {
                // we never send dst peer info to dst peer, so no need to store it.
                continue;
            }

            self.dst_saved_peer_info_versions
                .entry(info.peer_id)
                .or_default()
                .set_if_larger(info.version);
        }
    }

    fn update_dst_saved_conn_bitmap_version(
        &self,
        conn_bitmap: &RouteConnBitmap,
        dst_peer_id: PeerId,
    ) {
        for peer_id_version in conn_bitmap.peer_ids.iter() {
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    fn update_dst_saved_conn_peer_list_version(
        &self,
        conn_peer_list: &RouteConnPeerList,
        dst_peer_id: PeerId,
    ) {
        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    fn update_dst_saved_conn_info_version(&self, conn_info: &ConnInfo, dst_peer_id: PeerId) {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_dst_saved_conn_bitmap_version(conn_bitmap, dst_peer_id);
            }
            ConnInfo::ConnPeerList(peer_list) => {
                self.update_dst_saved_conn_peer_list_version(peer_list, dst_peer_id);
            }
        }
    }

    fn update_dst_saved_foreign_network_version(
        &self,
        foreign_network: &RouteForeignNetworkInfos,
        dst_peer_id: PeerId,
    ) {
        for item in foreign_network.infos.iter() {
            if item.key.as_ref().unwrap().peer_id == dst_peer_id {
                continue;
            }
            self.dst_saved_foreign_network_versions
                .entry(item.key.clone().unwrap())
                .or_default()
                .set_if_larger(item.value.as_ref().unwrap().version);
        }
    }

    fn update_initiator_flag(&self, is_initiator: bool) {
        let _session_lock = self.lock.lock();
        if self.we_are_initiator.load(Ordering::Relaxed) != is_initiator {
            self.we_are_initiator.store(is_initiator, Ordering::Relaxed);
            self.state_revision.fetch_add(1, Ordering::Relaxed);
        }
        self.need_sync_initiator_info.store(true, Ordering::Relaxed);
    }

    // Must be called with the session lock held.
    fn update_remote_state_locked(&self, session_id: SessionId, is_initiator: bool) {
        let session_id_changed = session_id != self.dst_session_id.load(Ordering::Relaxed);
        let initiator_changed = is_initiator != self.dst_is_initiator.load(Ordering::Relaxed);

        if session_id_changed {
            tracing::warn!(?self, ?session_id, "session id mismatch, clear saved info.");
            self.dst_session_id.store(session_id, Ordering::Relaxed);
            self.dst_saved_conn_info_version.clear();
            self.dst_saved_peer_info_versions.clear();
            self.dst_saved_foreign_network_versions.clear();

            self.last_sync_succ_timestamp.store(None);
            self.unreachable_peers_for_peer_info.lock().clear();
            self.unreachable_peers_for_conn_info.lock().clear();
            self.missing_peer_ids.lock().clear();
        }

        if initiator_changed {
            self.dst_is_initiator.store(is_initiator, Ordering::Relaxed);
        }

        if session_id_changed || initiator_changed {
            self.state_revision.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Must be called with the session lock held. A different generation may
    // only take over through an initiator request after the previous remote
    // initiator role has been relinquished or expired.
    fn admit_inbound_locked(&self, session_id: SessionId, is_initiator: bool) -> bool {
        let current_session_id = self.dst_session_id.load(Ordering::Relaxed);
        if session_id == current_session_id {
            self.update_remote_state_locked(session_id, is_initiator);
            return true;
        }

        if current_session_id == 0 && !is_initiator && self.we_are_initiator.load(Ordering::Relaxed)
        {
            // The responder can send its first reverse sync before our
            // initiating RPC response arrives and teaches us its session ID.
            self.update_remote_state_locked(session_id, false);
            return true;
        }

        if !is_initiator || self.dst_is_initiator.load(Ordering::Relaxed) {
            return false;
        }

        self.update_remote_state_locked(session_id, true);
        true
    }

    // Must be called with the session lock held.
    fn request_snapshot_locked(&self) -> SyncRequestSnapshot {
        SyncRequestSnapshot {
            my_session_id: self.my_session_id.load(Ordering::Relaxed),
            state_revision: self.state_revision.load(Ordering::Relaxed),
            is_initiator: self.we_are_initiator.load(Ordering::Relaxed),
        }
    }

    // Must be called with the session lock held.
    fn request_is_current_locked(&self, snapshot: SyncRequestSnapshot) -> bool {
        snapshot.my_session_id == self.my_session_id.load(Ordering::Relaxed)
            && snapshot.state_revision == self.state_revision.load(Ordering::Relaxed)
            && snapshot.is_initiator == self.we_are_initiator.load(Ordering::Relaxed)
    }

    // Must be called with the session lock held.
    fn clear_dst_initiator_if_session_unchanged_locked(
        &self,
        expected_dst_session_id: SessionId,
    ) -> bool {
        if self.dst_session_id.load(Ordering::Relaxed) != expected_dst_session_id {
            return false;
        }

        self.update_remote_state_locked(expected_dst_session_id, false);
        true
    }

    // Responder sessions have no outbound keepalive, so the only sign that
    // the initiator still owns the session is its periodic inbound syncs.
    // If no sync interaction arrived within INITIATOR_SESSION_LIVENESS_TIMEOUT,
    // assume the initiator lost this session without telling us and clear the
    // stale role so the election loop can re-establish the edge. Only the
    // flag is cleared; the election loop takes over from there. Returns true
    // if the initiator role was cleared.
    fn clear_stale_dst_initiator(&self) -> bool {
        let _session_lock = self.lock.lock();
        if !self.dst_is_initiator.load(Ordering::Relaxed)
            || self.we_are_initiator.load(Ordering::Relaxed)
        {
            return false;
        }

        if self.last_contact_instant.load().elapsed() < INITIATOR_SESSION_LIVENESS_TIMEOUT {
            return false;
        }

        let session_id = self.dst_session_id.load(Ordering::Relaxed);
        self.update_remote_state_locked(session_id, false);
        true
    }

    fn clean_dst_saved_map(&self) {
        self.dst_saved_peer_info_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_peer_info_versions.shrink_to_fit();

        self.dst_saved_conn_info_version
            .retain(|_, v| !v.is_expired());
        self.dst_saved_conn_info_version.shrink_to_fit();

        self.dst_saved_foreign_network_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_foreign_network_versions.shrink_to_fit();
    }

    fn update_last_sync_succ_timestamp(&self, next_last_sync_succ_timestamp: SystemTime) {
        let _ = self.last_sync_succ_timestamp.fetch_update(|x| {
            if x.is_none_or(|old| old < next_last_sync_succ_timestamp) {
                Some(Some(next_last_sync_succ_timestamp))
            } else {
                None
            }
        });
    }

    fn short_debug_string(&self) -> String {
        format!(
            "session_dst_peer: {:?}, my_session_id: {:?}, dst_session_id: {:?}, we_are_initiator: {:?}, dst_is_initiator: {:?}, rpc_tx_count: {:?}, rpc_rx_count: {:?}, task: {:?}",
            self.dst_peer_id,
            self.my_session_id,
            self.dst_session_id,
            self.we_are_initiator,
            self.dst_is_initiator,
            self.rpc_tx_count,
            self.rpc_rx_count,
            self.task
        )
    }
}

impl Drop for SyncRouteSession {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop SyncRouteSession");
    }
}

enum SyncOutcome {
    Idle,
    Synced,
    Stale,
    Failed,
}

struct PeerRouteServiceImpl {
    my_peer_id: PeerId,
    my_peer_route_id: u64,
    context: ArcPeerContext,
    sessions: DashMap<PeerId, Arc<SyncRouteSession>>,
    stopped: AtomicBool,
    session_operation: AsyncRwLock<()>,

    interface: Mutex<Option<RouteInterfaceBox>>,

    cost_calculator: std::sync::RwLock<Option<RouteCostCalculator>>,
    route_table: OspfRouteTable,
    foreign_network_owner_map: DashMap<CoreNetworkIdentity, Vec<PeerId>>,
    foreign_network_my_peer_id_map: DashMap<(String, PeerId), PeerId>,
    synced_route_info: SyncedRouteInfo,
    public_ipv6_service: std::sync::Mutex<Weak<PublicIpv6Service>>,
    self_public_ipv6_addr_lease: std::sync::Mutex<Option<Ipv6Inet>>,
    cached_local_conn_map: std::sync::Mutex<RouteConnBitmap>,
    cached_local_conn_map_version: AtomicVersion,
    cached_interface_peer_snapshot: std::sync::Mutex<Arc<InterfacePeerSnapshot>>,
    interface_peers_generation: AtomicU64,
    applied_interface_peers_generation: AtomicU64,
    applied_interface_peers: std::sync::Mutex<BTreeSet<PeerId>>,
    self_conn_info_withdrawn: AtomicBool,

    last_update_my_foreign_network: AtomicCell<Option<Instant>>,

    peer_info_last_update: AtomicCell<Instant>,
}

impl Debug for PeerRouteServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRouteServiceImpl")
            .field("my_peer_id", &self.my_peer_id)
            .field("my_peer_route_id", &self.my_peer_route_id)
            .field("network", &self.context.network_identity())
            .field("sessions", &self.sessions)
            .field("route_table", &self.route_table)
            .field("synced_route_info", &self.synced_route_info)
            .field("foreign_network_owner_map", &self.foreign_network_owner_map)
            .field(
                "foreign_network_my_peer_id_map",
                &self.foreign_network_my_peer_id_map,
            )
            .field(
                "cached_local_conn_map",
                &self.cached_local_conn_map.lock().unwrap(),
            )
            .finish()
    }
}

#[allow(dead_code)]
impl PeerRouteServiceImpl {
    fn new(my_peer_id: PeerId, context: ArcPeerContext) -> Self {
        PeerRouteServiceImpl {
            my_peer_id,
            my_peer_route_id: rand::random(),
            context: context.clone(),
            sessions: DashMap::with_shard_amount(small_map_shard_amount()),
            stopped: AtomicBool::new(false),
            session_operation: AsyncRwLock::new(()),

            interface: Mutex::new(None),

            cost_calculator: std::sync::RwLock::new(Some(Box::new(DefaultRouteCostCalculator))),

            route_table: OspfRouteTable::new(),
            foreign_network_owner_map: DashMap::with_shard_amount(small_map_shard_amount()),
            foreign_network_my_peer_id_map: DashMap::with_shard_amount(small_map_shard_amount()),

            synced_route_info: SyncedRouteInfo {
                default_easytier_version: context.easytier_version(),
                peer_infos: RwLock::new(OrderedHashMap::new()),
                raw_peer_infos: DashMap::with_shard_amount(small_map_shard_amount()),
                proven_keys: DashMap::with_shard_amount(small_map_shard_amount()),
                peers_with_proof: DashMap::with_shard_amount(small_map_shard_amount()),
                conn_map: RwLock::new(OrderedHashMap::new()),
                foreign_network: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_map: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_map_cache: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_update_lock: parking_lot::Mutex::new(()),
                trusted_credential_pubkeys: RwLock::new(HashMap::new()),
                non_reusable_credential_owners: DashMap::with_shard_amount(small_map_shard_amount()),
                suppressed_non_reusable_credential_peers: DashMap::with_shard_amount(
                    small_map_shard_amount(),
                ),
                claimed_own_info_version: AtomicVersion::new(),
                version: AtomicVersion::new(),
            },
            public_ipv6_service: std::sync::Mutex::new(Weak::new()),
            self_public_ipv6_addr_lease: std::sync::Mutex::new(None),
            cached_local_conn_map: std::sync::Mutex::new(RouteConnBitmap::default()),
            cached_local_conn_map_version: AtomicVersion::new(),
            cached_interface_peer_snapshot: std::sync::Mutex::new(Arc::new(
                InterfacePeerSnapshot::default(),
            )),
            interface_peers_generation: AtomicU64::new(1),
            applied_interface_peers_generation: AtomicU64::new(0),
            applied_interface_peers: std::sync::Mutex::new(BTreeSet::new()),
            self_conn_info_withdrawn: AtomicBool::new(false),

            last_update_my_foreign_network: AtomicCell::new(None),

            peer_info_last_update: AtomicCell::new(Instant::now()),
        }
    }

    fn is_credential_node(&self) -> bool {
        self.context.network_identity().network_secret.is_none()
            && self
                .context
                .secure_mode()
                .map(|c| c.enabled)
                .unwrap_or(false)
    }

    fn peer_relay_projection_enabled(&self) -> bool {
        self.context.flags().prefer_peer_relay && !self.is_credential_node()
    }

    fn set_public_ipv6_service(&self, service: Weak<PublicIpv6Service>) {
        *self.public_ipv6_service.lock().unwrap() = service;
    }

    fn public_ipv6_service(&self) -> Option<Arc<PublicIpv6Service>> {
        self.public_ipv6_service.lock().unwrap().upgrade()
    }

    fn notify_public_ipv6_route_change(&self) -> bool {
        self.public_ipv6_service()
            .map(|service| service.handle_route_change())
            .unwrap_or(false)
    }

    fn get_or_create_session(&self, dst_peer_id: PeerId) -> Arc<SyncRouteSession> {
        self.sessions
            .entry(dst_peer_id)
            .or_insert_with(|| Arc::new(SyncRouteSession::new(self.my_peer_id, dst_peer_id)))
            .value()
            .clone()
    }

    fn get_session(&self, dst_peer_id: PeerId) -> Option<Arc<SyncRouteSession>> {
        self.sessions.get(&dst_peer_id).map(|x| x.value().clone())
    }

    fn is_current_session(&self, dst_peer_id: PeerId, expected: &Arc<SyncRouteSession>) -> bool {
        self.sessions
            .get(&dst_peer_id)
            .is_some_and(|current| Arc::ptr_eq(current.value(), expected))
    }

    // Must be called with the expected session lock held. remove_session
    // takes the same lock before changing the map, so this check remains
    // valid until the caller finishes committing the RPC result.
    fn sync_request_is_current_locked(
        &self,
        dst_peer_id: PeerId,
        expected: &Arc<SyncRouteSession>,
        snapshot: SyncRequestSnapshot,
    ) -> bool {
        self.is_current_session(dst_peer_id, expected)
            && expected.request_is_current_locked(snapshot)
    }

    fn remove_session(&self, dst_peer_id: PeerId) {
        let Some(session) = self.get_session(dst_peer_id) else {
            return;
        };
        let _session_lock = session.lock.lock();
        self.sessions
            .remove_if(&dst_peer_id, |_, current| Arc::ptr_eq(current, &session));
        shrink_dashmap(&self.sessions, None);
    }

    fn list_session_peers(&self) -> Vec<PeerId> {
        self.sessions.iter().map(|x| *x.key()).collect()
    }

    pub fn mark_interface_peers_dirty(&self) {
        self.interface_peers_generation
            .fetch_add(1, Ordering::Relaxed);
    }

    async fn interface_peer_snapshot_uncached(&self) -> InterfacePeerSnapshot {
        let interface = self.interface.lock().await;
        let interface = interface.as_ref().unwrap();

        let peers: BTreeSet<_> = interface.list_peers().await.into_iter().collect();
        let mut identity_types = BTreeMap::new();
        let mut public_keys = BTreeMap::new();
        let has_network_secret = self.network_secret().is_some();
        for peer_id in peers.iter().copied() {
            let identity_type = interface.get_peer_identity_type(peer_id).await;
            // Without the network secret, we can't tell whether an admin node has it.
            let has_proven_key =
                has_network_secret && identity_type == Some(PeerIdentityType::Admin);
            identity_types.insert(peer_id, identity_type);

            if self.peer_relay_projection_enabled() || has_proven_key {
                let public_key = interface.get_peer_public_key(peer_id).await;
                if has_proven_key && let Some(key) = public_key.as_ref().filter(|k| !k.is_empty()) {
                    self.set_proven_key(peer_id, key);
                }
                public_keys.insert(peer_id, public_key);
            }
        }

        InterfacePeerSnapshot {
            generation: 0,
            peers,
            identity_types,
            public_keys,
        }
    }

    async fn interface_peer_snapshot(&self) -> Arc<InterfacePeerSnapshot> {
        loop {
            let start_generation = self.interface_peers_generation.load(Ordering::Acquire);
            {
                let cached = self.cached_interface_peer_snapshot.lock().unwrap();
                if cached.generation == start_generation {
                    return cached.clone();
                }
            }

            let mut snapshot = self.interface_peer_snapshot_uncached().await;
            let end_generation = self.interface_peers_generation.load(Ordering::Acquire);
            if start_generation == end_generation {
                snapshot.generation = end_generation;
                let snapshot = Arc::new(snapshot);
                *self.cached_interface_peer_snapshot.lock().unwrap() = snapshot.clone();
                return snapshot;
            }
        }
    }

    /// The network secret, if there is one that isn't publicly known.
    fn network_secret(&self) -> Option<String> {
        self.context
            .network_identity()
            .network_secret
            .filter(|secret| !secret.is_empty())
    }

    /// Applies the infos that a neighbor has sent, and records which ones it has. Returns
    /// the peers whose info was refused because it belongs to another node than the one that
    /// we know by this peer id, or because it doesn't have a proof although the info that we
    /// know has one. The neighbor still needs our info of them.
    fn update_peer_infos(
        &self,
        session: &SyncRouteSession,
        neighbor: &NeighborIdentity,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[RawRoutePeerInfo],
    ) -> Vec<PeerId> {
        let from_peer_id = session.dst_peer_id;
        let synced = &self.synced_route_info;
        let network_secret = self.network_secret();
        let mut refused = Vec::new();
        let mut need_inc_version = false;
        for (idx, route_info) in peer_infos.iter().enumerate() {
            let peer_id = route_info.peer_id;
            if peer_id == self.my_peer_id {
                synced.ignore_own_peer_info(from_peer_id, route_info);
                continue;
            }

            let mut route_info = route_info.clone();
            let raw_route_info = &raw_peer_infos[idx];
            let has_proof = network_secret
                .as_deref()
                .is_some_and(|secret| self.has_secret_proof(&route_info, secret));

            let mut guard = synced.peer_infos.write();
            // time between peers may not be synchronized, so update last_update to local now.
            // note only last_update with larger version will be updated to local saved peer info.
            route_info.last_update = Some(Timestamp::now());
            let old = guard.get(&peer_id);
            let old_version = old.map(|old| old.version).unwrap_or_default();
            let is_known_node = old.is_some_and(|old| is_same_node(old, &route_info));
            let lacks_proof = !has_proof && synced.peers_with_proof.contains_key(&peer_id);
            if synced.accepts_peer_info(from_peer_id, neighbor, old, &route_info, has_proof) {
                if route_info.version <= old_version {
                    // The other neighbors may have got the wrong info from us.
                    for session in self.sessions.iter() {
                        session.dst_saved_peer_info_versions.remove(&peer_id);
                    }
                }
                if has_proof {
                    synced.peers_with_proof.insert(peer_id, ());
                }
                synced
                    .raw_peer_infos
                    .insert(peer_id, raw_route_info.clone());
                guard.insert(peer_id, route_info);
                need_inc_version = true;
            } else if lacks_proof || !is_known_node || route_info.version > old_version {
                // Either it belongs to another node, or the proof is missing. Every version
                // since 2.2.0 relays the proof, so don't use the info without it.
                tracing::warn!(
                    peer_id,
                    ?from_peer_id,
                    version = route_info.version,
                    is_known_node,
                    "refuse peer info"
                );
                refused.push(peer_id);
                if lacks_proof {
                    // The neighbor doesn't have our info, or not anymore. Ours has a proof
                    // and replaces the other one, even if both have the same version.
                    session.resend_peer_info(peer_id);
                }
                continue;
            }
            // Other neighbors can replace the info as soon as the lock is released.
            session.update_dst_saved_peer_info_version([&peer_infos[idx]], from_peer_id);
        }
        if need_inc_version {
            synced.version.inc();
        }
        refused
    }

    /// Checks the proof of the network secret in the info of another node. Info with a wrong
    /// proof isn't better than info without one, which older versions send.
    fn has_secret_proof(&self, info: &RoutePeerInfo, network_secret: &str) -> bool {
        // Nodes with the secret are neither credential peers nor shared nodes. The proof
        // doesn't cover the flags, so check that nobody has changed them.
        let flags = info.feature_flag.unwrap_or_default();
        let network_name = self.context.network_name();
        let is_valid = !flags.is_credential_peer
            && !flags.is_public_server
            && info.has_valid_secret_proof(&network_name, network_secret);
        if !is_valid && !info.secret_proof.is_empty() {
            tracing::warn!(
                peer_id = info.peer_id,
                "peer info with a wrong proof of the network secret"
            );
        }
        is_valid
    }

    fn set_proven_key(&self, peer_id: PeerId, key: &[u8]) {
        if self.synced_route_info.set_proven_key(peer_id, key.to_vec()) {
            // Our neighbors believe that we have the right info already, and we may have
            // sent them the wrong one.
            for session in self.sessions.iter() {
                session.missing_peer_ids.lock().insert(peer_id);
                session.dst_saved_peer_info_versions.remove(&peer_id);
            }
        }
    }

    /// Returns the identity that the current connections of a neighbor have proven.
    ///
    /// Route sync is authorized by it. Ask the interface directly, because the cached
    /// snapshot is only refreshed some time after a connection has changed.
    async fn get_neighbor_identity(&self, peer_id: PeerId) -> Option<NeighborIdentity> {
        let interface = self.interface.lock().await;
        let interface = interface.as_ref()?;
        Some(NeighborIdentity {
            identity_type: interface.get_peer_identity_type(peer_id).await?,
            public_key: interface
                .get_peer_public_key(peer_id)
                .await
                .unwrap_or_default(),
        })
    }

    fn derive_advertised_connected_peers(
        &self,
        snapshot: &InterfacePeerSnapshot,
    ) -> BTreeSet<PeerId> {
        if self.self_conn_info_withdrawn.load(Ordering::Acquire) {
            return BTreeSet::new();
        }

        if !self.peer_relay_projection_enabled() {
            return snapshot.peers.clone();
        }

        let is_credential_peer = |peer_id: PeerId| {
            matches!(
                snapshot.identity_types.get(&peer_id),
                Some(Some(PeerIdentityType::Credential))
            )
        };

        let eligible_relays: BTreeSet<_> = {
            let peer_infos = self.synced_route_info.peer_infos.read();
            snapshot
                .peers
                .iter()
                .copied()
                .filter(|peer_id| is_credential_peer(*peer_id))
                .filter(|peer_id| {
                    !self
                        .synced_route_info
                        .suppressed_non_reusable_credential_peers
                        .contains_key(peer_id)
                })
                .filter(|peer_id| {
                    let Some(Some(public_key)) = snapshot.public_keys.get(peer_id) else {
                        return false;
                    };
                    if peer_infos
                        .get(peer_id)
                        .and_then(|info| info.feature_flag)
                        .is_some_and(|flags| flags.avoid_relay_data)
                    {
                        return false;
                    }

                    self.synced_route_info
                        .get_credential_info_by_pubkey(public_key)
                        .is_some_and(|credential| credential.allow_relay)
                })
                .collect()
        };

        if eligible_relays.is_empty() {
            return snapshot.peers.clone();
        }

        let conn_map = self.synced_route_info.conn_map.read();
        let mut covered_targets = BTreeSet::new();
        for relay_peer_id in &eligible_relays {
            let Some(relay_conn_info) = conn_map.get(relay_peer_id) else {
                continue;
            };
            for target_peer_id in &relay_conn_info.connected_peers {
                if snapshot.peers.contains(target_peer_id)
                    && is_credential_peer(*target_peer_id)
                    && !eligible_relays.contains(target_peer_id)
                    && !self
                        .synced_route_info
                        .suppressed_non_reusable_credential_peers
                        .contains_key(target_peer_id)
                {
                    covered_targets.insert(*target_peer_id);
                }
            }
        }

        snapshot
            .peers
            .difference(&covered_targets)
            .copied()
            .collect()
    }

    fn reconcile_my_conn_info(
        &self,
        snapshot: &InterfacePeerSnapshot,
        interface_snapshot_changed: bool,
    ) -> bool {
        let advertised_peers = self.derive_advertised_connected_peers(snapshot);
        if self
            .synced_route_info
            .update_my_conn_info(self.my_peer_id, advertised_peers)
        {
            return true;
        }

        if interface_snapshot_changed && self.peer_relay_projection_enabled() {
            self.synced_route_info.version.inc();
            return true;
        }

        false
    }

    fn update_my_peer_info(&self) -> bool {
        self.synced_route_info.update_my_peer_info(
            self.my_peer_id,
            self.my_peer_route_id,
            self.context.as_ref(),
            *self.self_public_ipv6_addr_lease.lock().unwrap(),
        )
    }

    async fn update_my_conn_info(&self) -> bool {
        let current_generation = self.interface_peers_generation.load(Ordering::Acquire);
        let generation_applied = self
            .applied_interface_peers_generation
            .load(Ordering::Acquire)
            == current_generation;
        if generation_applied {
            let need_periodic_requery = self
                .interface
                .lock()
                .await
                .as_ref()
                .map(|x| x.need_periodic_requery_peers())
                .unwrap_or(false);
            let snapshot = self.cached_interface_peer_snapshot.lock().unwrap().clone();
            let need_peer_relay_metadata = self.peer_relay_projection_enabled()
                && snapshot.public_keys.len() != snapshot.peers.len();
            if !need_periodic_requery && !need_peer_relay_metadata {
                return self.reconcile_my_conn_info(&snapshot, false);
            }

            self.mark_interface_peers_dirty();
        }

        let snapshot = self.interface_peer_snapshot().await;
        let generation = snapshot.generation;
        let interface_snapshot_changed = {
            let mut applied_peers = self.applied_interface_peers.lock().unwrap();
            if *applied_peers == snapshot.peers {
                false
            } else {
                *applied_peers = snapshot.peers.clone();
                true
            }
        };
        let updated = self.reconcile_my_conn_info(&snapshot, interface_snapshot_changed);
        self.applied_interface_peers_generation
            .store(generation, Ordering::Release);
        updated
    }

    async fn update_my_foreign_network(&self) -> bool {
        let last_time = self.last_update_my_foreign_network.load();
        if last_time.is_some()
            && last_time.unwrap().elapsed().as_secs()
                < self.context.ospf_update_my_foreign_network_interval_sec()
        {
            return false;
        }

        self.last_update_my_foreign_network
            .store(Some(Instant::now()));

        let foreign_networks = self
            .interface
            .lock()
            .await
            .as_ref()
            .unwrap()
            .list_foreign_networks()
            .await;

        // do not need update owner map because we always filter out my peer id.

        self.synced_route_info
            .update_my_foreign_network(self.my_peer_id, foreign_networks)
    }

    fn local_route_snapshot(&self) -> OspfRouteSnapshot {
        let mut snapshot = self.synced_route_info.route_snapshot();
        if self.network_secret().is_some() {
            snapshot.proven_peer_ids.insert(self.my_peer_id);
        }
        if !self.peer_relay_projection_enabled()
            && !self.self_conn_info_withdrawn.load(Ordering::Acquire)
        {
            return snapshot;
        }

        let local_connected_peers = self
            .cached_interface_peer_snapshot
            .lock()
            .unwrap()
            .peers
            .clone();
        if let Some(self_row) = snapshot
            .conn_map
            .iter_mut()
            .find(|row| row.peer_id == self.my_peer_id)
        {
            self_row.connected_peers = local_connected_peers;
        }
        snapshot
    }

    fn update_route_table(&self) {
        self.cost_calculator
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .begin_update();

        let calc_locked = self.cost_calculator.read().unwrap();
        let route_snapshot = self.local_route_snapshot();

        self.route_table.build_from_snapshot(
            self.my_peer_id,
            &route_snapshot,
            calc_locked.as_ref().unwrap(),
        );

        drop(calc_locked);

        self.cost_calculator
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .end_update();
    }

    fn update_foreign_network_owner_map(&self) {
        self.foreign_network_my_peer_id_map.clear();
        self.foreign_network_owner_map.clear();
        for item in self.synced_route_info.foreign_network.iter() {
            let key = item.key();
            let entry = item.value();
            if key.peer_id == self.my_peer_id
                || !self.route_table.peer_reachable(key.peer_id)
                || entry.foreign_peer_ids.is_empty()
            {
                continue;
            }
            let network_identity = CoreNetworkIdentity {
                network_name: key.network_name.clone(),
                network_secret: None,
                network_secret_digest: Some(
                    entry
                        .network_secret_digest
                        .clone()
                        .try_into()
                        .unwrap_or_default(),
                ),
            };
            self.foreign_network_owner_map
                .entry(network_identity)
                .or_default()
                .push(entry.my_peer_id_for_this_network);

            self.foreign_network_my_peer_id_map.insert(
                (key.network_name.clone(), entry.my_peer_id_for_this_network),
                key.peer_id,
            );
        }
    }

    fn cost_calculator_need_update(&self) -> bool {
        self.cost_calculator
            .read()
            .unwrap()
            .as_ref()
            .map(|x| x.need_update())
            .unwrap_or(false)
    }

    fn handle_peer_context_event(&self, _event: &PeerContextEvent) {
        self.mark_interface_peers_dirty();
    }

    fn update_route_table_and_cached_local_conn_bitmap(&self) {
        self.update_peer_info_last_update();

        // update route table first because we want to filter out unreachable peers.
        self.update_route_table();

        let synced_version = self.synced_route_info.version.get();

        // the conn_bitmap should contain complete list of directly connected peers.
        // use union of dst peers can preserve this property.
        let mut all_peer_ids: BTreeMap<PeerId, Version> = BTreeMap::new();
        let mut add_to_all_peer_ids = |peer_id: PeerId, version: Version| {
            all_peer_ids
                .entry(peer_id)
                .and_modify(|x| {
                    if *x < version {
                        *x = version;
                    }
                })
                .or_insert(version);
        };
        for item in self.synced_route_info.conn_map.read().iter() {
            let src_peer_id = *item.0;
            if !self.route_table.topology_peer_reachable(src_peer_id) {
                continue;
            }
            add_to_all_peer_ids(src_peer_id, item.1.version.get());
            for dst_peer_id in item.1.connected_peers.iter() {
                add_to_all_peer_ids(*dst_peer_id, 0);
            }
        }

        let mut conn_bitmap = RouteConnBitmap {
            bitmap: vec![0; (all_peer_ids.len() * all_peer_ids.len()).div_ceil(8)],
            peer_ids: all_peer_ids
                .iter()
                .map(|x| PeerIdVersion {
                    peer_id: *x.0,
                    version: *x.1,
                })
                .collect(),
        };

        let locked_conn_map = self.synced_route_info.conn_map.read();
        let all_peer_ids = &conn_bitmap.peer_ids;
        for (peer_idx, peer_id_version) in all_peer_ids.iter().enumerate() {
            let Some(connected) = locked_conn_map.get(&peer_id_version.peer_id) else {
                continue;
            };

            for (idx, other_peer_id_version) in all_peer_ids.iter().enumerate() {
                if connected
                    .connected_peers
                    .contains(&other_peer_id_version.peer_id)
                {
                    let bit_idx = peer_idx * all_peer_ids.len() + idx;
                    conn_bitmap.bitmap[bit_idx / 8] |= 1 << (bit_idx % 8);
                }
            }
        }
        drop(locked_conn_map);

        let mut locked = self.cached_local_conn_map.lock().unwrap();
        if self
            .cached_local_conn_map_version
            .set_if_larger(synced_version)
        {
            *locked = conn_bitmap;
        }
    }

    fn collect_missing_peer_ids(
        &self,
        session: &SyncRouteSession,
        conn_info: Option<&ConnInfo>,
        from_is_credential: bool,
        unwanted_peers: &[PeerId],
    ) -> (Vec<PeerId>, Vec<PeerId>) {
        let mut missing = session.missing_peer_ids.lock();
        match conn_info {
            Some(ConnInfo::ConnBitmap(bitmap)) => {
                missing.extend(bitmap.peer_ids.iter().map(|p| p.peer_id));
            }
            Some(ConnInfo::ConnPeerList(list)) => {
                for row in &list.peer_conn_infos {
                    if let Some(peer) = row.peer_id {
                        missing.insert(peer.peer_id);
                        missing.extend(row.connected_peer_ids.iter().copied());
                    }
                }
            }
            None => {}
        }
        if missing.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let mut missing_peer_ids = Vec::new();
        let mut missing_conn_peer_ids = Vec::new();
        let peer_infos = self.synced_route_info.peer_infos.read();
        let conn_map = self.synced_route_info.conn_map.read();
        missing.retain(|peer_id| {
            if *peer_id == self.my_peer_id
                || (from_is_credential && *peer_id != session.dst_peer_id)
                || unwanted_peers.contains(peer_id)
            {
                return false;
            }
            let info = peer_infos.get(peer_id);
            let conn = conn_map.get(peer_id);
            // GC and trust rejection remove both records. Do not resurrect them
            // unless a later accepted topology update references this peer again.
            if info.is_none() && conn.is_none() {
                return false;
            }
            let missing_info = info.is_none_or(|p| p.version == 0);
            // Non-relaying credential nodes do not advertise connection rows.
            let needs_conn = info.is_none_or(|p| {
                !SyncedRouteInfo::is_credential_peer_info(p)
                    || self
                        .synced_route_info
                        .get_credential_info_by_pubkey(&p.noise_static_pubkey)
                        .is_some_and(|credential| credential.allow_relay)
            });
            let missing_conn = needs_conn && conn.is_none_or(|c| c.version.get() == 0);
            if missing_info {
                missing_peer_ids.push(*peer_id);
            }
            if missing_conn {
                missing_conn_peer_ids.push(*peer_id);
            }
            missing_info || missing_conn
        });
        (missing_peer_ids, missing_conn_peer_ids)
    }

    // Called with the session lock held, after acknowledging the outgoing data.
    fn request_missing_peer_infos(
        &self,
        session: &SyncRouteSession,
        response: &SyncRouteInfoResponse,
    ) {
        if response.missing_peer_ids.is_empty() && response.missing_conn_peer_ids.is_empty() {
            return;
        }
        let peer_infos = self.synced_route_info.peer_infos.read();
        let conn_map = self.synced_route_info.conn_map.read();
        let mut pending_conn = session.unreachable_peers_for_conn_info.lock();
        for peer_id in &response.missing_peer_ids {
            if *peer_id == session.dst_peer_id {
                continue;
            }
            if peer_infos
                .get(peer_id)
                .is_some_and(|info| info.version != 0)
            {
                session.resend_peer_info(*peer_id);
            }
        }
        for peer_id in &response.missing_conn_peer_ids {
            if *peer_id == session.dst_peer_id {
                continue;
            }
            if let Some(conn) = conn_map.get(peer_id).filter(|c| c.version.get() != 0) {
                session.dst_saved_conn_info_version.remove(peer_id);
                pending_conn.insert(*peer_id, conn.version.get());
            }
        }
    }

    fn build_route_info(&self, session: &SyncRouteSession) -> Option<Vec<RoutePeerInfo>> {
        let mut route_infos = Vec::new();
        let mut included_peer_ids = HashSet::new();
        let peer_infos = self.synced_route_info.peer_infos.read();
        let mut unreachable_peers_for_peer_info = session.unreachable_peers_for_peer_info.lock();
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        for (peer_id, peer_info) in peer_infos.iter().rev() {
            // stop iter if last_update of peer info is older than session.last_sync_succ_timestamp
            if let Some(last_update) = peer_info.last_update {
                let last_update = SystemTime::try_from(last_update).unwrap();
                if last_sync_succ_timestamp.is_some_and(|t| last_update < t) {
                    break;
                }
            }

            if session.check_saved_peer_info_update_to_date(peer_info.peer_id, peer_info.version) {
                continue;
            }

            // do not send unreachable peer info to dst peer.
            if !self.route_table.topology_peer_reachable(*peer_id) {
                unreachable_peers_for_peer_info.insert(*peer_id);
                continue;
            }

            // Each map has unique keys. Only the overlap with retries needs deduplication.
            if unreachable_peers_for_peer_info.contains(peer_id) {
                included_peer_ids.insert(*peer_id);
            }
            route_infos.push(peer_info.clone());
        }

        unreachable_peers_for_peer_info.retain(|peer_id| {
            let Some(peer_info) = peer_infos.get(peer_id) else {
                return false;
            };
            if session.check_saved_peer_info_update_to_date(*peer_id, peer_info.version) {
                return false;
            }

            if !included_peer_ids.contains(peer_id)
                && self.route_table.topology_peer_reachable(*peer_id)
            {
                route_infos.push(peer_info.clone());
            }

            // this round rpc may fail, so keep it and remove the id only when it's in dst_saved_map
            true
        });

        if route_infos.is_empty() {
            None
        } else {
            Some(route_infos)
        }
    }

    fn build_conn_peer_list(
        &self,
        session: &SyncRouteSession,
        estimated_size: &mut usize,
    ) -> Option<RouteConnPeerList> {
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        let mut peer_conn_infos = Vec::new();
        let mut included_peer_ids = HashSet::new();
        *estimated_size = 0;

        let conn_map = self.synced_route_info.conn_map.read();
        let mut unreachable_peers_for_conn_info = session.unreachable_peers_for_conn_info.lock();

        let mut add_to_conn_peer_list = |peer_id: PeerId, conn_info: &RouteConnInfo| {
            peer_conn_infos.push(PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id,
                    version: conn_info.version.get(),
                }),
                connected_peer_ids: conn_info.connected_peers.iter().copied().collect(),
            });
            *estimated_size += std::mem::size_of::<PeerIdVersion>()
                + conn_info.connected_peers.len() * std::mem::size_of::<PeerId>();
        };

        for (peer_id, conn_info) in conn_map.iter().rev() {
            // stop iter if last_update of conn info is older than session.last_sync_succ_timestamp
            let last_update = TryInto::<SystemTime>::try_into(conn_info.last_update).unwrap();
            if last_sync_succ_timestamp.is_some_and(|t| last_update < t) {
                break;
            }

            if session.check_saved_conn_version_update_to_date(*peer_id, conn_info.version.get()) {
                continue;
            }

            if !self.route_table.topology_peer_reachable(*peer_id) {
                unreachable_peers_for_conn_info.insert(*peer_id, conn_info.version.get());
                continue;
            }

            if unreachable_peers_for_conn_info.contains_key(peer_id) {
                included_peer_ids.insert(*peer_id);
            }
            add_to_conn_peer_list(*peer_id, conn_info);
        }

        unreachable_peers_for_conn_info.retain(|peer_id, version| {
            if session.check_saved_conn_version_update_to_date(*peer_id, *version) {
                // if saved conn info is up-to-date, forget this peer id.
                return false;
            }
            let Some(conn_info) = conn_map.get(peer_id) else {
                // if not found in peer info map, forget this peer id.
                return false;
            };

            if !included_peer_ids.contains(peer_id)
                && self.route_table.topology_peer_reachable(*peer_id)
            {
                add_to_conn_peer_list(*peer_id, conn_info);
            }

            // this round rpc may fail, so keep it and remove the id only when it's in dst_saved_map
            true
        });

        if peer_conn_infos.is_empty() {
            return None;
        }

        Some(RouteConnPeerList { peer_conn_infos })
    }

    fn build_conn_bitmap(&self) -> RouteConnBitmap {
        self.cached_local_conn_map.lock().unwrap().clone()
    }

    fn estimate_conn_bitmap_size(&self) -> usize {
        let cached_conn_map = self.cached_local_conn_map.lock().unwrap();
        cached_conn_map.bitmap.len()
            + (cached_conn_map.peer_ids.len() * std::mem::size_of::<PeerIdVersion>())
    }

    fn build_foreign_network_info(
        &self,
        session: &SyncRouteSession,
    ) -> Option<RouteForeignNetworkInfos> {
        if self.synced_route_info.foreign_network.is_empty() {
            return None;
        }
        let mut foreign_networks = RouteForeignNetworkInfos::default();
        for item in self.synced_route_info.foreign_network.iter() {
            if session.check_saved_foreign_network_version_update_to_date(
                item.key(),
                item.value().version,
            ) {
                continue;
            }

            foreign_networks
                .infos
                .push(route_foreign_network_infos::Info {
                    key: Some(item.key().clone()),
                    value: Some(item.value().clone()),
                });
        }

        if foreign_networks.infos.is_empty() {
            None
        } else {
            Some(foreign_networks)
        }
    }

    async fn update_my_infos(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let my_conn_info_updated = self.update_my_conn_info().await;
        let my_foreign_network_updated = self.update_my_foreign_network().await;
        let mut untrusted_changed = false;
        if my_peer_info_updated || my_conn_info_updated {
            untrusted_changed = self.refresh_credential_trusts_and_disconnect().await;
        }

        let mut public_ipv6_state_updated = false;
        if my_peer_info_updated || my_conn_info_updated || untrusted_changed {
            self.update_route_table_and_cached_local_conn_bitmap();
            self.update_foreign_network_owner_map();
            public_ipv6_state_updated = self.notify_public_ipv6_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }
        my_peer_info_updated
            || my_conn_info_updated
            || my_foreign_network_updated
            || public_ipv6_state_updated
    }

    async fn refresh_acl_groups(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let trust_admin_groups_without_proof =
            self.context.network_identity().network_secret.is_none();

        self.synced_route_info
            .verify_and_update_all_current_group_trusts(
                &self.context.acl_group_declarations(),
                trust_admin_groups_without_proof,
            );

        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;

        let mut public_ipv6_state_updated = false;
        if my_peer_info_updated || !untrusted.is_empty() {
            self.update_route_table_and_cached_local_conn_bitmap();
            self.update_foreign_network_owner_map();
            public_ipv6_state_updated = self.notify_public_ipv6_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }

        my_peer_info_updated || !untrusted.is_empty() || public_ipv6_state_updated
    }

    fn refresh_credential_trusts(&self) -> Vec<PeerId> {
        let network_identity = self.context.network_identity();
        let (untrusted, global_trusted_keys, _) = self
            .synced_route_info
            .verify_and_update_credential_trusts_with_active_peers_protecting(
                network_identity.network_secret.as_deref(),
                |_| true,
                Some(self.my_peer_id),
            );
        PeerContext::update_trusted_keys(
            self.context.as_ref(),
            global_trusted_keys,
            &network_identity.network_name,
        );

        untrusted
    }

    fn refresh_credential_trusts_with_current_topology(&self) -> Vec<PeerId> {
        let network_identity = self.context.network_identity();

        // Non-reusable credential owner election depends on reachability, so rebuild the
        // route table from the latest synced peer/conn state before checking active peers.
        self.update_route_table_and_cached_local_conn_bitmap();

        let (untrusted, global_trusted_keys, suppressed_changed) = self
            .synced_route_info
            .verify_and_update_credential_trusts_with_active_peers_protecting(
                network_identity.network_secret.as_deref(),
                |peer_id| {
                    peer_id == self.my_peer_id || self.route_table.topology_peer_reachable(peer_id)
                },
                Some(self.my_peer_id),
            );
        PeerContext::update_trusted_keys(
            self.context.as_ref(),
            global_trusted_keys,
            &network_identity.network_name,
        );

        if !untrusted.is_empty() || suppressed_changed {
            self.update_route_table_and_cached_local_conn_bitmap();
        }
        untrusted
    }

    async fn refresh_credential_trusts_and_disconnect(&self) -> bool {
        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;
        !untrusted.is_empty()
    }

    async fn disconnect_untrusted_peers(&self, untrusted_peers: &[PeerId]) {
        if untrusted_peers.is_empty() {
            return;
        }

        let interface = self.interface.lock().await;
        let Some(interface) = interface.as_ref() else {
            return;
        };

        for peer_id in untrusted_peers {
            tracing::warn!(?peer_id, "disconnecting untrusted peer");
            interface.close_peer(*peer_id).await;
        }
    }

    fn build_sync_request(
        &self,
        session: &SyncRouteSession,
        dst_peer_id: PeerId,
    ) -> (
        Option<Vec<RoutePeerInfo>>,
        Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        Option<RouteForeignNetworkInfos>,
    ) {
        let route_infos = self.build_route_info(session);
        let conn_info = self.build_conn_info(session, dst_peer_id);
        let foreign_network = self.build_foreign_network_info(session);

        (route_infos, conn_info, foreign_network)
    }

    fn build_conn_info(
        &self,
        session: &SyncRouteSession,
        dst_peer_id: PeerId,
    ) -> Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo> {
        let mut conn_list_estimated_size = 0;
        let peer_list = self.build_conn_peer_list(session, &mut conn_list_estimated_size)?;

        // Only check the destination's capabilities when there are rows to send.
        let dst_supports_peer_list = self
            .synced_route_info
            .peer_infos
            .read()
            .get(&dst_peer_id)
            .and_then(|p| p.feature_flag)
            .map(|x| x.support_conn_list_sync)
            .unwrap_or(false)
            || FORCE_USE_CONN_LIST.load(Ordering::Relaxed);

        if dst_supports_peer_list && conn_list_estimated_size < self.estimate_conn_bitmap_size() {
            Some(peer_list.into())
        } else {
            Some(self.build_conn_bitmap().into())
        }
    }

    async fn clear_expired_peer(&self) {
        let now = SystemTime::now();
        let mut to_remove = Vec::new();
        for (peer_id, peer_info) in self.synced_route_info.peer_infos.read().iter() {
            if let Ok(d) = now.duration_since(peer_info.last_update.unwrap().try_into().unwrap())
                && (d > REMOVE_DEAD_PEER_INFO_AFTER
                    || (d > REMOVE_UNREACHABLE_PEER_INFO_AFTER
                        && !self.route_table.topology_peer_reachable(*peer_id)))
            {
                to_remove.push(*peer_id);
            }
        }

        self.synced_route_info
            .remove_peers(to_remove.iter().copied());
        {
            let peer_infos = self.synced_route_info.peer_infos.read();
            self.synced_route_info
                .proven_keys
                .retain(|peer_id, _| peer_infos.contains_key(peer_id));
        }

        // clear expired foreign network info
        let mut to_remove = Vec::new();
        for item in self.synced_route_info.foreign_network.iter() {
            let Some(since_last_update) = item
                .value()
                .last_update
                .and_then(|x| SystemTime::try_from(x).ok())
                .and_then(|x| now.duration_since(x).ok())
            else {
                to_remove.push(item.key().clone());
                continue;
            };

            if since_last_update > REMOVE_DEAD_PEER_INFO_AFTER {
                to_remove.push(item.key().clone());
            }
        }

        for p in to_remove.iter() {
            self.synced_route_info.foreign_network.remove(p);
        }

        self.refresh_credential_trusts_and_disconnect().await;
        self.route_table.clean_expired_route_info();
    }

    fn build_sync_route_raw_req(
        req: &SyncRouteInfoRequest,
        raw_peer_infos: &DashMap<PeerId, RawRoutePeerInfo>,
    ) -> Result<Vec<u8>, route_peer_wire::WireError> {
        let infos = req
            .peer_infos
            .as_ref()
            .map(|peer_infos| {
                peer_infos
                    .items
                    .iter()
                    .map(|peer_info| {
                        raw_peer_infos
                            .get(&peer_info.peer_id)
                            .map(|raw| raw.clone())
                            .unwrap_or_else(|| raw_route_peer_info(peer_info))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        route_peer_wire::encode_sync_route_request(req, &infos)
    }

    async fn sync_route_with_peer(
        &self,
        dst_peer_id: PeerId,
        peer_rpc: Arc<PeerRpcManager>,
        sync_as_initiator: bool,
    ) -> SyncOutcome {
        let Some(session) = self.get_session(dst_peer_id) else {
            return SyncOutcome::Idle;
        };
        // A session can outlive the last direct connection to its neighbor.
        let Some(neighbor) = self.get_neighbor_identity(dst_peer_id).await else {
            return SyncOutcome::Idle;
        };
        let dst_is_credential = neighbor.identity_type == PeerIdentityType::Credential;

        let _session_lock = session.lock.lock();

        let my_peer_id = self.my_peer_id;

        let next_last_sync_succ_timestamp =
            self.synced_route_info.get_next_last_sync_succ_timestamp();
        let request_snapshot = session.request_snapshot_locked();
        let expected_dst_session_id = session.dst_session_id.load(Ordering::Relaxed);
        let (peer_infos, conn_info, foreign_network) =
            self.build_sync_request(&session, dst_peer_id);
        // The infos contain the secret digest of each network. A credential peer has no use
        // for them, because it can't relay these networks together with us.
        let foreign_network = foreign_network.filter(|_| !dst_is_credential);
        if peer_infos.is_none()
            && conn_info.is_none()
            && foreign_network.is_none()
            && !session.need_sync_initiator_info.load(Ordering::Relaxed)
            && !(sync_as_initiator && session.we_are_initiator.load(Ordering::Relaxed))
        {
            return SyncOutcome::Idle;
        }

        tracing::debug!(
            ?foreign_network,
            "sync_route request need send to peer. my_id {:?}, dst_peer_id: {:?}, peer_infos: {:?}, conn_info: {:?}, synced_route_info: {:?} session: {:?}",
            my_peer_id,
            dst_peer_id,
            peer_infos,
            conn_info,
            self.synced_route_info,
            session
        );

        session
            .need_sync_initiator_info
            .store(false, Ordering::Relaxed);

        let rpc_stub = peer_rpc
            .rpc_client()
            .scoped_client::<OspfRouteRpcClientFactory<BaseController>>(
                self.my_peer_id,
                dst_peer_id,
                self.context.network_name(),
            );

        let sync_route_info_req = SyncRouteInfoRequest {
            my_peer_id,
            my_session_id: request_snapshot.my_session_id,
            is_initiator: request_snapshot.is_initiator,
            peer_infos: peer_infos.clone().map(|x| RoutePeerInfos { items: x }),
            conn_info: conn_info.clone(),
            foreign_network_infos: foreign_network.clone(),
        };

        let mut ctrl = BaseController::default();
        ctrl.set_timeout_ms(3000);
        let raw_request = match Self::build_sync_route_raw_req(
            &sync_route_info_req,
            &self.synced_route_info.raw_peer_infos,
        ) {
            Ok(raw_request) => raw_request,
            Err(error) => {
                tracing::error!(?error, "failed to encode raw OSPF route request");
                return SyncOutcome::Failed;
            }
        };
        ctrl.set_raw_input(raw_request.into());

        drop(_session_lock);
        let ret = rpc_stub
            .sync_route_info(ctrl, SyncRouteInfoRequest::default())
            .await;
        let _session_lock = session.lock.lock();

        tracing::debug!(
            "sync_route_info resp: {:?}, req: {:?}, session: {:?}, my_info: {:?}, next_last_sync_succ_timestamp: {:?}",
            ret,
            sync_route_info_req,
            session,
            self.context.network_identity(),
            next_last_sync_succ_timestamp
        );

        if !self.sync_request_is_current_locked(dst_peer_id, &session, request_snapshot) {
            tracing::debug!(
                ?my_peer_id,
                ?dst_peer_id,
                ?request_snapshot,
                "discard stale route sync response"
            );
            // A session change must not mask an RPC failure or timeout.
            return match ret {
                Ok(resp) if resp.error.is_none() => SyncOutcome::Stale,
                _ => SyncOutcome::Failed,
            };
        }

        match ret.as_ref() {
            Err(e) => {
                tracing::error!(
                    ?ret,
                    ?my_peer_id,
                    ?dst_peer_id,
                    ?e,
                    "sync_route_info failed"
                );
                session
                    .need_sync_initiator_info
                    .store(true, Ordering::Relaxed);
            }
            Ok(resp) => {
                if let Some(err) = resp.error {
                    if err == Error::Stopped as i32 && !sync_route_info_req.is_initiator {
                        let cleared = session.clear_dst_initiator_if_session_unchanged_locked(
                            expected_dst_session_id,
                        );
                        tracing::debug!(
                            ?my_peer_id,
                            ?dst_peer_id,
                            ?cleared,
                            "stale non-initiator route sync rejected"
                        );
                    } else {
                        // DuplicatePeerId is handled here too: the code comes from the remote
                        // peer, so report it and retry instead of exiting.
                        tracing::error!(?ret, ?my_peer_id, ?dst_peer_id, "sync_route_info failed");
                        session
                            .need_sync_initiator_info
                            .store(true, Ordering::Relaxed);
                    }
                } else {
                    session.rpc_tx_count.fetch_add(1, Ordering::Relaxed);
                    session.last_contact_instant.store(Instant::now());

                    session.update_remote_state_locked(resp.session_id, resp.is_initiator);

                    if let Some(peer_infos) = &peer_infos {
                        // An info that was replaced while it was on its way has to be sent
                        // again. A newer version is sent anyway. The same version doesn't
                        // tell, because info with a proof replaces info without one.
                        let known_infos = self.synced_route_info.peer_infos.read();
                        let current_infos = peer_infos.iter().filter(|sent| {
                            known_infos
                                .get(&sent.peer_id)
                                .is_some_and(|known| known.version > sent.version || known == *sent)
                        });
                        session.update_dst_saved_peer_info_version(current_infos, dst_peer_id);
                    }

                    if let Some(conn_info) = &conn_info {
                        session.update_dst_saved_conn_info_version(conn_info, dst_peer_id);
                    }

                    if let Some(foreign_network) = &foreign_network {
                        session
                            .update_dst_saved_foreign_network_version(foreign_network, dst_peer_id);
                    }
                    session.update_last_sync_succ_timestamp(next_last_sync_succ_timestamp);
                    self.request_missing_peer_infos(&session, resp);
                    return SyncOutcome::Synced;
                }
            }
        }
        SyncOutcome::Failed
    }

    fn update_peer_info_last_update(&self) {
        tracing::debug!(
            "update_peer_info_last_update, my_peer_id: {:?}, prev: {:?}, new: {:?}",
            self.my_peer_id,
            self.peer_info_last_update.load(),
            Instant::now()
        );
        self.peer_info_last_update.store(Instant::now());
    }

    fn get_peer_info_last_update(&self) -> Instant {
        self.peer_info_last_update.load()
    }

    fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>> {
        self.synced_route_info
            .group_trust_map_cache
            .get(&peer_id)
            .map(|groups| groups.value().clone())
            .unwrap_or_default()
    }

    fn clean_dst_saved_map(&self, dst_peer_id: PeerId) {
        let Some(session) = self.get_session(dst_peer_id) else {
            return;
        };

        session.clean_dst_saved_map();
    }
}

impl Drop for PeerRouteServiceImpl {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop PeerRouteServiceImpl");
    }
}

#[derive(Clone)]
struct RouteSessionManager {
    service_impl: Weak<PeerRouteServiceImpl>,
    peer_rpc: Weak<PeerRpcManager>,

    sync_now_broadcast: tokio::sync::broadcast::Sender<()>,
}

impl Debug for RouteSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteSessionManager")
            .field("dump_sessions", &self.dump_sessions())
            .finish()
    }
}

/// Extracts the row that a peer sends about its own connections.
fn own_conn_info(conn_info: &ConnInfo, peer_id: PeerId) -> Option<ConnInfo> {
    let own_row = match conn_info {
        ConnInfo::ConnBitmap(conn_bitmap) => {
            let idx = conn_bitmap
                .peer_ids
                .iter()
                .position(|row| row.peer_id == peer_id)?;
            PeerConnInfo {
                peer_id: Some(conn_bitmap.peer_ids[idx]),
                connected_peer_ids: conn_bitmap.get_connected_peers(idx).into_iter().collect(),
            }
        }
        ConnInfo::ConnPeerList(conn_peer_list) => conn_peer_list
            .peer_conn_infos
            .iter()
            .find(|row| row.peer_id.is_some_and(|row| row.peer_id == peer_id))?
            .clone(),
    };
    Some(
        RouteConnPeerList {
            peer_conn_infos: vec![own_row],
        }
        .into(),
    )
}

/// Refuses a route message whose fields don't fit together, before any of it is applied.
fn check_sync_route_info_request(
    request: &SyncRouteInfoRequest,
) -> Result<(), rpc_types::error::Error> {
    if let Some(ConnInfo::ConnBitmap(conn_bitmap)) = &request.conn_info {
        let peer_count = conn_bitmap.peer_ids.len() as u64;
        let required_len = peer_count.saturating_mul(peer_count).div_ceil(8);
        if (conn_bitmap.bitmap.len() as u64) < required_len {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "OSPF connection bitmap is too short for its peers".to_owned(),
            ));
        }
    }

    if let Some(foreign_network) = &request.foreign_network_infos
        && foreign_network
            .infos
            .iter()
            .any(|info| info.key.is_none() || info.value.is_none())
    {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "OSPF foreign network info is missing its key or value".to_owned(),
        ));
    }

    Ok(())
}

#[async_trait::async_trait]
impl OspfRouteRpc for RouteSessionManager {
    type Controller = BaseController;
    async fn sync_route_info(
        &self,
        ctrl: BaseController,
        request: SyncRouteInfoRequest,
    ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
        ensure_caller(&ctrl, request.my_peer_id)?;
        check_sync_route_info_request(&request)?;

        let from_peer_id = request.my_peer_id;
        let from_session_id = request.my_session_id;
        let is_initiator = request.is_initiator;
        let peer_infos = request.peer_infos.map(|x| x.items);
        let conn_info = request.conn_info;
        let foreign_network = request.foreign_network_infos;
        let raw_peer_infos = if let Some(peer_infos_ref) = &peer_infos {
            let raw_input = ctrl.get_raw_input().ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "OSPF route request is missing raw protobuf input".to_owned(),
                )
            })?;
            let r = extract_route_peer_infos(&raw_input).map_err(anyhow::Error::new)?;
            let raw_matches_decoded = r.len() == peer_infos_ref.len()
                && r.iter().zip(peer_infos_ref).all(|(raw, decoded)| {
                    RoutePeerInfo::decode(raw.clone())
                        .map(|raw_decoded| raw_decoded.peer_id == decoded.peer_id)
                        .unwrap_or(false)
                });
            if !raw_matches_decoded {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "raw and decoded OSPF RoutePeerInfo values do not match".to_owned(),
                ));
            }
            Some(r)
        } else {
            None
        };

        let ret = self
            .do_sync_route_info(
                from_peer_id,
                from_session_id,
                is_initiator,
                peer_infos,
                raw_peer_infos,
                conn_info,
                foreign_network,
            )
            .await;

        Ok(match ret {
            Ok(v) => v,
            Err(e) => SyncRouteInfoResponse {
                error: Some(e as i32),
                ..Default::default()
            },
        })
    }
}

#[allow(dead_code)]
impl RouteSessionManager {
    fn new(service_impl: Arc<PeerRouteServiceImpl>, peer_rpc: Arc<PeerRpcManager>) -> Self {
        RouteSessionManager {
            service_impl: Arc::downgrade(&service_impl),
            peer_rpc: Arc::downgrade(&peer_rpc),

            sync_now_broadcast: tokio::sync::broadcast::channel(100).0,
        }
    }

    async fn session_task(
        peer_rpc: Weak<PeerRpcManager>,
        service_impl: Weak<PeerRouteServiceImpl>,
        dst_peer_id: PeerId,
        mut sync_now: tokio::sync::broadcast::Receiver<()>,
    ) {
        const RETRY_BASE_MS: u64 = 50;
        const RETRY_MAX_MS: u64 = 5000;

        let mut last_sync = Instant::now();
        let mut last_clean_dst_saved_map = Instant::now();
        // Keep retry_delay_ms across outer iterations so that rapid
        // connect/disconnect flaps don't fully reset the backoff.
        let mut retry_delay_ms = RETRY_BASE_MS;
        loop {
            loop {
                let Some(service_impl) = service_impl.clone().upgrade() else {
                    return;
                };

                let Some(peer_rpc) = peer_rpc.clone().upgrade() else {
                    return;
                };

                // if we are initiator, we should ensure the dst has the session.
                let sync_as_initiator = if last_sync.elapsed().as_secs() > 10 {
                    last_sync = Instant::now();
                    true
                } else {
                    false
                };

                let outcome = service_impl
                    .sync_route_with_peer(dst_peer_id, peer_rpc.clone(), sync_as_initiator)
                    .await;
                let delay_ms = match outcome {
                    SyncOutcome::Idle => {
                        if last_clean_dst_saved_map.elapsed().as_secs() > 60 {
                            last_clean_dst_saved_map = Instant::now();
                            service_impl.clean_dst_saved_map(dst_peer_id);
                        }
                        retry_delay_ms = (retry_delay_ms / 2).max(RETRY_BASE_MS);
                        break;
                    }
                    SyncOutcome::Synced => {
                        // Recheck for updates queued while the RPC was in flight.
                        retry_delay_ms = RETRY_BASE_MS;
                        RETRY_BASE_MS
                    }
                    SyncOutcome::Stale => retry_delay_ms,
                    SyncOutcome::Failed => {
                        let delay = retry_delay_ms;
                        retry_delay_ms = (delay * 2).min(RETRY_MAX_MS);
                        delay
                    }
                };

                drop(service_impl);
                drop(peer_rpc);

                crate::foundation::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            sync_now = sync_now.resubscribe();

            select! {
                _ = crate::foundation::time::sleep(Duration::from_secs(1)) => {}
                ret = sync_now.recv() => if let Err(e) = ret {
                    tracing::debug!(?e, "session_task sync_now recv failed, ospf route may exit");
                    break;
                }
            }
        }
    }

    fn stop_session(&self, peer_id: PeerId) -> Result<(), Error> {
        tracing::warn!(?peer_id, "stop ospf sync session");
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        service_impl.remove_session(peer_id);
        Ok(())
    }

    fn start_session_task(&self, session: &SyncRouteSession) {
        if !session.task.is_running() {
            session.task.set_task(tokio::spawn(Self::session_task(
                self.peer_rpc.clone(),
                self.service_impl.clone(),
                session.dst_peer_id,
                self.sync_now_broadcast.subscribe(),
            )));
        }
    }

    fn get_or_start_session(&self, peer_id: PeerId) -> Result<Arc<SyncRouteSession>, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        if service_impl.stopped.load(Ordering::Acquire) {
            return Err(Error::Stopped);
        }

        tracing::info!(?service_impl.my_peer_id, ?peer_id, "start ospf sync session");

        let session = service_impl.get_or_create_session(peer_id);
        self.start_session_task(&session);
        Ok(session)
    }

    async fn maintain_sessions(&self, service_impl: Arc<PeerRouteServiceImpl>) -> bool {
        let mut cur_dst_peer_id_to_initiate = None;
        let mut next_sleep_ms = 0;
        let mut session_peers = Vec::new();
        loop {
            let mut recv = self.sync_now_broadcast.subscribe();
            select! {
                _ = crate::foundation::time::sleep(Duration::from_millis(next_sleep_ms)) => {}
                _ = recv.recv() => {}
            }

            let interface_snapshot = service_impl.interface_peer_snapshot().await;
            let peers = &interface_snapshot.peers;
            // DashMap keys are unique. Preserve the old sorted traversal without
            // holding shard locks while stopping sessions or checking liveness.
            session_peers.clear();
            session_peers.extend(service_impl.sessions.iter().map(|entry| *entry.key()));
            session_peers.sort_unstable();
            for peer_id in session_peers.iter() {
                if !peers.contains(peer_id) {
                    if Some(*peer_id) == cur_dst_peer_id_to_initiate {
                        cur_dst_peer_id_to_initiate = None;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            // Detect responder sessions whose initiator silently lost the
            // session (e.g. restarted and elected someone else). Without
            // this, a responder with no new route data could wait forever
            // for an initiator that no longer syncs with us. Clearing the
            // stale role makes the peer an initiator candidate again below.
            for peer_id in session_peers.iter() {
                if let Some(session) = service_impl.get_session(*peer_id)
                    && session.clear_stale_dst_initiator()
                {
                    tracing::warn!(
                        ?peer_id,
                        my_peer_id = ?service_impl.my_peer_id,
                        "initiator route sync liveness timeout, clearing stale initiator role"
                    );
                }
            }

            // find peer_ids that are not initiators.
            let mut initiator_candidates = Vec::new();
            for peer_id in peers.iter().copied() {
                // Step 9a: Filter OSPF session candidates based on direct auth level.
                // - Credential nodes only initiate sessions to admin nodes (not other credential nodes)
                // - Admin nodes don't initiate sessions to credential nodes
                let identity_type = interface_snapshot
                    .identity_types
                    .get(&peer_id)
                    .copied()
                    .flatten()
                    .unwrap_or(PeerIdentityType::Admin);
                if matches!(identity_type, PeerIdentityType::Credential) {
                    continue;
                }

                let Some(session) = service_impl.get_session(peer_id) else {
                    initiator_candidates.push(peer_id);
                    continue;
                };

                if !session.dst_is_initiator.load(Ordering::Relaxed) {
                    initiator_candidates.push(peer_id);
                }
            }

            if initiator_candidates.is_empty() {
                next_sleep_ms = 1000;
                continue;
            }

            let mut new_initiator_dst = None;
            // if any peer has NoPAT or OpenInternet stun type, we should use it.
            for peer_id in initiator_candidates.iter() {
                let Some(nat_type) = service_impl.route_table.get_udp_nat_type(*peer_id) else {
                    continue;
                };
                if nat_type == NatType::NoPat || nat_type == NatType::OpenInternet {
                    new_initiator_dst = Some(*peer_id);
                    break;
                }
            }
            if new_initiator_dst.is_none() {
                new_initiator_dst = Some(*initiator_candidates.first().unwrap());
            }

            if new_initiator_dst != cur_dst_peer_id_to_initiate {
                tracing::warn!(
                    "new_initiator: {:?}, prev: {:?}, my_id: {:?}",
                    new_initiator_dst,
                    cur_dst_peer_id_to_initiate,
                    service_impl.my_peer_id
                );
                // update initiator flag for previous session
                if let Some(cur_peer_id_to_initiate) = cur_dst_peer_id_to_initiate
                    && let Some(session) = service_impl.get_session(cur_peer_id_to_initiate)
                {
                    session.update_initiator_flag(false);
                }

                cur_dst_peer_id_to_initiate = new_initiator_dst;
                // update initiator flag for new session
                let Ok(session) = self.get_or_start_session(new_initiator_dst.unwrap()) else {
                    tracing::warn!("get_or_start_session failed");
                    continue;
                };
                session.update_initiator_flag(true);
                self.sync_now("update_initiator_flag");
            }

            // clear sessions that are neither dst_initiator or we_are_initiator.
            for peer_id in session_peers.iter() {
                if let Some(session) = service_impl.get_session(*peer_id) {
                    if (session.dst_is_initiator.load(Ordering::Relaxed)
                        || session.we_are_initiator.load(Ordering::Relaxed)
                        || session.need_sync_initiator_info.load(Ordering::Relaxed))
                        && session.task.is_running()
                    {
                        continue;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            next_sleep_ms = 1000;
        }
    }

    fn list_session_peers(&self) -> Vec<PeerId> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return vec![];
        };

        service_impl.list_session_peers()
    }

    fn dump_sessions(&self) -> Result<String, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };

        let mut ret = format!("my_peer_id: {:?}\n", service_impl.my_peer_id);
        for item in service_impl.sessions.iter() {
            ret += format!(
                "    session: {}, {}\n",
                item.key(),
                item.value().short_debug_string()
            )
            .as_str();
        }

        Ok(ret.to_string())
    }

    fn sync_now(&self, reason: &str) {
        let ret = self.sync_now_broadcast.send(());
        tracing::debug!(?ret, ?reason, "sync_now_broadcast.send");
    }

    fn extract_credential_peer_info(
        &self,
        from_peer_id: PeerId,
        public_key: &[u8],
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[RawRoutePeerInfo],
        credential: &TrustedCredentialPubkey,
    ) -> Option<(RoutePeerInfo, RawRoutePeerInfo)> {
        let info_idx = peer_infos.iter().position(|p| p.peer_id == from_peer_id)?;
        // Groups and relay sessions are derived from the key in the route info. Other
        // nodes can't compare it with the connection, so do it for them.
        if peer_infos[info_idx].noise_static_pubkey != public_key {
            tracing::warn!(
                ?from_peer_id,
                "credential peer advertises another public key"
            );
            return None;
        }
        let service_impl = self.service_impl.upgrade()?;
        let synced = &service_impl.synced_route_info;
        if synced
            .peer_infos
            .read()
            .get(&from_peer_id)
            .is_some_and(|known| {
                !known.noise_static_pubkey.is_empty() && known.noise_static_pubkey != public_key
            })
        {
            tracing::warn!(
                ?from_peer_id,
                "credential peer uses the peer id of another node"
            );
            return None;
        }
        let mut info = peer_infos[info_idx].clone();
        let raw_info = raw_peer_infos[info_idx].clone();
        let allowed_cidrs = &credential.allowed_proxy_cidrs;
        // Filter proxy_cidrs to only those allowed by credential
        if !allowed_cidrs.is_empty() {
            info.proxy_cidrs.retain(|cidr| {
                allowed_cidrs
                    .iter()
                    .any(|allowed| cidr_is_subset_str(cidr, allowed))
            });
        } else {
            // No allowed_proxy_cidrs → no proxy_cidrs allowed
            info.proxy_cidrs.clear();
        }
        SyncedRouteInfo::mark_credential_peer(&mut info, true);
        let raw_info = patch_credential_route_peer_info(&raw_info, &info.proxy_cidrs).ok()?;
        Some((info, raw_info))
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_sync_route_info(
        &self,
        from_peer_id: PeerId,
        from_session_id: SessionId,
        is_initiator: bool,
        peer_infos: Option<Vec<RoutePeerInfo>>,
        raw_peer_infos: Option<Vec<RawRoutePeerInfo>>,
        conn_info: Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        foreign_network: Option<RouteForeignNetworkInfos>,
    ) -> Result<SyncRouteInfoResponse, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        let _session_operation = service_impl.session_operation.read().await;
        if service_impl.stopped.load(Ordering::Acquire) {
            return Err(Error::Stopped);
        }

        // Routes are only exchanged between neighbors. What a peer may tell us depends on
        // the identity of its connection, so there is no default for an unknown one.
        let Some(neighbor) = service_impl.get_neighbor_identity(from_peer_id).await else {
            tracing::warn!(
                ?from_peer_id,
                "refuse route sync from a peer that isn't a neighbor"
            );
            return Err(Error::Stopped);
        };

        let my_peer_id = service_impl.my_peer_id;
        let session = if let Some(session) = service_impl.get_session(from_peer_id) {
            session
        } else if is_initiator {
            self.get_or_start_session(from_peer_id)?
        } else {
            tracing::debug!(
                ?from_peer_id,
                "ignore stale route sync from non-initiator without a session"
            );
            return Err(Error::Stopped);
        };

        let from_is_credential = matches!(neighbor.identity_type, PeerIdentityType::Credential);
        let credential_info = if from_is_credential {
            service_impl
                .synced_route_info
                .get_credential_info_by_pubkey(&neighbor.public_key)
        } else {
            None
        };
        if from_is_credential && credential_info.is_none() {
            // no credential found
            return Err(Error::Stopped);
        }

        let _session_lock = session.lock.lock();

        if !service_impl.is_current_session(from_peer_id, &session)
            || !session.admit_inbound_locked(from_session_id, is_initiator)
        {
            tracing::debug!(
                ?from_peer_id,
                ?from_session_id,
                ?is_initiator,
                "ignore route sync from a stale session generation"
            );
            return Err(Error::Stopped);
        }

        session.rpc_rx_count.fetch_add(1, Ordering::Relaxed);
        session.last_contact_instant.store(Instant::now());

        let mut need_update_route_table = false;
        let mut untrusted_peers = Vec::new();
        let mut refused_peers = Vec::new();
        let mut accepted_conn_info = None;

        if let Some(peer_infos) = &peer_infos {
            // Step 9b: credential peers can only propagate their own route info
            let (pi, rpi) = if from_is_credential {
                if let Some(ret) = self.extract_credential_peer_info(
                    from_peer_id,
                    &neighbor.public_key,
                    peer_infos,
                    raw_peer_infos.as_deref().unwrap(),
                    credential_info.as_ref().unwrap(),
                ) {
                    (&vec![ret.0], &vec![ret.1])
                } else {
                    (&vec![], &vec![])
                }
            } else {
                (peer_infos, raw_peer_infos.as_ref().unwrap())
            };
            if !pi.is_empty() {
                let trust_admin_groups_without_proof = service_impl
                    .context
                    .network_identity()
                    .network_secret
                    .is_none();
                refused_peers = service_impl.update_peer_infos(&session, &neighbor, pi, rpi);
                service_impl
                    .synced_route_info
                    .verify_and_update_current_group_trusts(
                        pi,
                        &service_impl.context.acl_group_declarations(),
                        trust_admin_groups_without_proof,
                    );
                need_update_route_table = true;
            }
        }

        // Step 9b: credential peers' conn_info depends on allow_relay flag. They only know
        // their own connections, the rows of other peers come from those peers.
        let conn_info = if from_is_credential {
            conn_info.and_then(|conn_info| own_conn_info(&conn_info, from_peer_id))
        } else {
            conn_info
        };
        if let Some(conn_info) = &conn_info {
            let accept_conn_info =
                !from_is_credential || credential_info.map(|tc| tc.allow_relay).unwrap_or(false);
            if accept_conn_info {
                service_impl
                    .synced_route_info
                    .update_conn_info(my_peer_id, conn_info);
                session.update_dst_saved_conn_info_version(conn_info, from_peer_id);
                accepted_conn_info = Some(conn_info);
                need_update_route_table = true;
            }
        }

        if need_update_route_table {
            untrusted_peers = service_impl.refresh_credential_trusts_with_current_topology();
        }

        let mut foreign_network_changed = false;
        if let Some(foreign_network) = &foreign_network {
            // Step 9b: credential peers' foreign_network_infos are always ignored
            if !from_is_credential {
                foreign_network_changed = service_impl
                    .synced_route_info
                    .update_foreign_network(my_peer_id, foreign_network);
                session.update_dst_saved_foreign_network_version(foreign_network, from_peer_id);
            }
        }

        if need_update_route_table || foreign_network_changed {
            service_impl.update_route_table_and_cached_local_conn_bitmap();
            service_impl.update_foreign_network_owner_map();
            if need_update_route_table
                && let Some(public_ipv6_service) = service_impl.public_ipv6_service()
            {
                public_ipv6_service.handle_route_change();
            }
        }

        tracing::debug!(
            "handling sync_route_info rpc: from_peer_id: {:?}, is_initiator: {:?}, peer_infos: {:?}, conn_info: {:?}, synced_route_info: {:?} session: {:?}, new_route_table: {:?}",
            from_peer_id,
            is_initiator,
            peer_infos,
            conn_info,
            service_impl.synced_route_info,
            session,
            service_impl.route_table
        );

        let is_initiator = session.we_are_initiator.load(Ordering::Relaxed);
        let session_id = session.my_session_id.load(Ordering::Relaxed);
        // Don't ask for a refused info again, the answer would be the same.
        let unwanted_peers = [untrusted_peers.as_slice(), &refused_peers].concat();
        let (missing_peer_ids, missing_conn_peer_ids) = service_impl.collect_missing_peer_ids(
            &session,
            accepted_conn_info,
            from_is_credential,
            &unwanted_peers,
        );

        drop(_session_lock);
        service_impl
            .disconnect_untrusted_peers(&untrusted_peers)
            .await;

        // Only trigger reverse sync when we actually received new data that
        // needs to be propagated to other peers.  Previously this was
        // unconditional, which created an A→B→A→B ping-pong storm even when
        // there was nothing new to propagate.
        if need_update_route_table || foreign_network_changed {
            self.sync_now("sync_route_info");
        }

        Ok(SyncRouteInfoResponse {
            is_initiator,
            session_id,
            error: None,
            missing_peer_ids,
            missing_conn_peer_ids,
        })
    }
}

struct OspfPublicIpv6RouteHandle {
    service_impl: Weak<PeerRouteServiceImpl>,
}

impl PublicIpv6RouteControl for OspfPublicIpv6RouteHandle {
    fn my_peer_id(&self) -> PeerId {
        self.service_impl
            .upgrade()
            .map(|service_impl| service_impl.my_peer_id)
            .unwrap_or_default()
    }

    fn peer_route_snapshot(&self) -> Vec<PublicIpv6PeerRouteInfo> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Vec::new();
        };

        service_impl
            .synced_route_info
            .peer_infos
            .read()
            .iter()
            .map(|(peer_id, info)| PublicIpv6PeerRouteInfo {
                peer_id: *peer_id,
                inst_id: route_peer_inst_id(info),
                is_provider: info
                    .feature_flag
                    .as_ref()
                    .map(|flags| flags.ipv6_public_addr_provider)
                    .unwrap_or(false),
                prefix: info
                    .ipv6_public_addr_prefix
                    .and_then(|prefix| Ipv6Inet::try_from(prefix).ok())
                    .map(|prefix| prefix.network()),
                lease: info
                    .ipv6_public_addr_lease
                    .and_then(|lease| lease.try_into().ok()),
                reachable: *peer_id == service_impl.my_peer_id
                    || service_impl.route_table.peer_reachable(*peer_id),
            })
            .collect()
    }

    fn publish_self_public_ipv6_lease(&self, lease: Option<Ipv6Inet>) -> bool {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return false;
        };

        let mut current = service_impl.self_public_ipv6_addr_lease.lock().unwrap();
        if *current == lease {
            return false;
        }
        *current = lease;
        drop(current);

        let changed = service_impl.update_my_peer_info();
        if changed {
            service_impl.update_route_table_and_cached_local_conn_bitmap();
            service_impl.update_foreign_network_owner_map();
        }
        changed
    }
}

#[derive(Clone)]
struct OspfPublicIpv6SyncTrigger {
    session_mgr: RouteSessionManager,
}

impl PublicIpv6SyncTrigger for OspfPublicIpv6SyncTrigger {
    fn sync_now(&self, reason: &str) {
        self.session_mgr.sync_now(reason);
    }
}

pub struct PeerRoute {
    my_peer_id: PeerId,
    context: ArcPeerContext,
    peer_rpc: Weak<PeerRpcManager>,

    service_impl: Arc<PeerRouteServiceImpl>,
    public_ipv6_service: Arc<PublicIpv6Service>,
    session_mgr: RouteSessionManager,

    tasks: std::sync::Mutex<JoinSet<()>>,
}

impl Debug for PeerRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRoute")
            .field("my_peer_id", &self.my_peer_id)
            .field("service_impl", &self.service_impl)
            .field("session_mgr", &self.session_mgr)
            .finish()
    }
}

impl PeerRoute {
    #[cfg(test)]
    pub(crate) fn forget_secret_proof(&self, peer_id: PeerId) {
        let synced = &self.service_impl.synced_route_info;
        synced.peers_with_proof.remove(&peer_id);
    }

    /// Whether the peer id appears anywhere in the route info.
    #[cfg(test)]
    pub(crate) fn knows_peer_id(&self, peer_id: PeerId) -> bool {
        let synced = &self.service_impl.synced_route_info;
        let conn_map = synced.conn_map.read();
        synced.peer_infos.read().contains_key(&peer_id)
            || conn_map.contains_key(&peer_id)
            || conn_map
                .iter()
                .any(|(_, info)| info.connected_peers.contains(&peer_id))
    }

    pub(crate) async fn withdraw_self_conn_info(&self) -> bool {
        if self.service_impl.stopped.load(Ordering::Acquire) {
            return true;
        }
        if self.service_impl.interface.lock().await.is_none() {
            return true;
        }

        self.service_impl
            .self_conn_info_withdrawn
            .store(true, Ordering::Release);
        self.service_impl.mark_interface_peers_dirty();
        let direct_peers = self.service_impl.interface_peer_snapshot().await;
        self.service_impl.update_my_infos().await;

        let Some(conn_info_version) = self
            .service_impl
            .synced_route_info
            .conn_map
            .read()
            .get(&self.my_peer_id)
            .map(|info| info.version.get())
        else {
            return false;
        };
        let sessions = direct_peers
            .peers
            .iter()
            .filter_map(|peer_id| {
                self.service_impl
                    .get_session(*peer_id)
                    .map(|session| (*peer_id, session))
            })
            .collect::<Vec<_>>();
        if sessions.is_empty() {
            return true;
        }

        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return false;
        };
        let synchronized = crate::foundation::time::timeout(Duration::from_secs(1), async {
            futures::future::join_all(sessions.iter().map(|(peer_id, _)| {
                self.service_impl
                    .sync_route_with_peer(*peer_id, peer_rpc.clone(), false)
            }))
            .await;

            sessions.iter().all(|(_, session)| {
                session.check_saved_conn_version_update_to_date(self.my_peer_id, conn_info_version)
            })
        })
        .await;

        matches!(synchronized, Ok(true))
    }

    pub fn new(
        my_peer_id: PeerId,
        context: ArcPeerContext,
        public_ipv6_runtime: Arc<dyn PublicIpv6Runtime>,
        peer_rpc: Arc<PeerRpcManager>,
    ) -> Arc<Self> {
        let service_impl = Arc::new(PeerRouteServiceImpl::new(my_peer_id, context.clone()));
        let session_mgr = RouteSessionManager::new(service_impl.clone(), peer_rpc.clone());
        let public_ipv6_service = Arc::new(PublicIpv6Service::new(
            public_ipv6_runtime,
            Arc::downgrade(&peer_rpc),
            Arc::new(OspfPublicIpv6RouteHandle {
                service_impl: Arc::downgrade(&service_impl),
            }),
            Arc::new(OspfPublicIpv6SyncTrigger {
                session_mgr: session_mgr.clone(),
            }),
        ));
        service_impl.set_public_ipv6_service(Arc::downgrade(&public_ipv6_service));

        Arc::new(PeerRoute {
            my_peer_id,
            context,
            peer_rpc: Arc::downgrade(&peer_rpc),

            service_impl,
            public_ipv6_service,
            session_mgr,

            tasks: std::sync::Mutex::new(JoinSet::new()),
        })
    }

    async fn clear_expired_peer(service_impl: Arc<PeerRouteServiceImpl>) {
        loop {
            crate::foundation::time::sleep(Duration::from_secs(60)).await;
            service_impl.clear_expired_peer().await;
            // TODO: use debug log level for this.
            tracing::debug!(?service_impl, "clear_expired_peer");
        }
    }

    async fn maintain_session_tasks(
        session_mgr: RouteSessionManager,
        service_impl: Arc<PeerRouteServiceImpl>,
    ) {
        session_mgr.maintain_sessions(service_impl).await;
    }

    async fn update_my_peer_info_routine(
        service_impl: Arc<PeerRouteServiceImpl>,
        session_mgr: RouteSessionManager,
    ) {
        let mut peer_event_receiver = service_impl.context.subscribe_peer_events();
        let mut runtime_change_receiver = service_impl.context.subscribe_runtime_changes();
        service_impl.mark_interface_peers_dirty();
        loop {
            if service_impl.update_my_infos().await {
                session_mgr.sync_now("update_my_infos");
            }

            if service_impl.cost_calculator_need_update() {
                tracing::debug!("cost_calculator_need_update");
                service_impl.synced_route_info.version.inc();
                service_impl.update_route_table();
                if let Some(public_ipv6_service) = service_impl.public_ipv6_service() {
                    public_ipv6_service.handle_route_change();
                }
            }

            let peer_event = async {
                match peer_event_receiver.as_mut() {
                    Some(receiver) => Some(receiver.recv().await),
                    None => std::future::pending().await,
                }
            };
            let runtime_change = async {
                match runtime_change_receiver.as_mut() {
                    Some(receiver) => Some(receiver.changed().await),
                    None => std::future::pending().await,
                }
            };

            select! {
                Some(ev) = peer_event => {
                    if let Ok(ev_ref) = &ev {
                        service_impl.handle_peer_context_event(ev_ref);
                    } else {
                        service_impl.mark_interface_peers_dirty();
                        peer_event_receiver = service_impl.context.subscribe_peer_events();
                    }
                    tracing::info!(
                        ?ev,
                        "peer context event received in update_my_peer_info_routine"
                    );
                }
                Some(change) = runtime_change => {
                    if change.is_err() {
                        runtime_change_receiver =
                            service_impl.context.subscribe_runtime_changes();
                    }
                }
                _ = crate::foundation::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    async fn start(&self) {
        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return;
        };

        // make sure my_peer_id is in the peer_infos.
        self.service_impl.update_my_infos().await;
        self.public_ipv6_service.handle_route_change();

        peer_rpc.rpc_server().registry().register(
            OspfRouteRpcServer::new(self.session_mgr.clone()),
            &self.context.network_name(),
        );
        peer_rpc.rpc_server().registry().register(
            PublicIpv6AddrRpcServer::new(self.public_ipv6_service.rpc_server()),
            &self.context.network_name(),
        );

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::update_my_peer_info_routine(
                self.service_impl.clone(),
                self.session_mgr.clone(),
            ));

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::maintain_session_tasks(
                self.session_mgr.clone(),
                self.service_impl.clone(),
            ));

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::clear_expired_peer(self.service_impl.clone()));

        self.tasks
            .lock()
            .unwrap()
            .spawn(self.public_ipv6_service.clone().provider_gc_routine());

        self.tasks
            .lock()
            .unwrap()
            .spawn(self.public_ipv6_service.clone().client_routine());
    }

    fn unregister_rpc_services(&self) {
        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return;
        };

        peer_rpc.rpc_server().registry().unregister(
            OspfRouteRpcServer::new(self.session_mgr.clone()),
            &self.context.network_name(),
        );
        peer_rpc.rpc_server().registry().unregister(
            PublicIpv6AddrRpcServer::new(self.public_ipv6_service.rpc_server()),
            &self.context.network_name(),
        );
    }

    async fn stop(&self) {
        self.service_impl.stopped.store(true, Ordering::Release);
        self.unregister_rpc_services();

        let mut tasks = {
            let mut tasks = self.tasks.lock().unwrap();
            std::mem::replace(&mut *tasks, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}

        let _session_operation = self.service_impl.session_operation.write().await;
        let sessions = self
            .service_impl
            .sessions
            .iter()
            .map(|session| session.value().clone())
            .collect::<Vec<_>>();
        self.service_impl.sessions.clear();
        self.service_impl.sessions.shrink_to_fit();
        for session in sessions {
            session.task.stop().await;
        }

        *self.service_impl.interface.lock().await = None;
    }
}

impl Drop for PeerRoute {
    fn drop(&mut self) {
        tracing::debug!(
            self.my_peer_id,
            network = ?self.context.network_identity(),
            service = ?self.service_impl,
            "PeerRoute drop"
        );

        self.unregister_rpc_services();
    }
}

#[async_trait::async_trait]
impl Route for PeerRoute {
    async fn open(&self, interface: RouteInterfaceBox) -> Result<u8, ()> {
        *self.service_impl.interface.lock().await = Some(interface);
        self.start().await;
        Ok(1)
    }

    async fn close(&self) {
        self.stop().await;
    }

    async fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<PeerId> {
        let route_table = &self.service_impl.route_table;
        route_table
            .get_next_hop(dst_peer_id)
            .map(|x| x.next_hop_peer_id)
    }

    async fn get_next_hop_with_policy(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<PeerId> {
        self.service_impl
            .route_table
            .get_next_hop_with_policy(dst_peer_id, policy)
            .map(|x| x.next_hop_peer_id)
    }

    async fn list_routes(&self) -> Vec<CoreRouteInfo> {
        let mut routes = self.service_impl.route_table.list_routes(self.my_peer_id);
        if self.service_impl.network_secret().is_none() {
            // We can't check any proof.
            for route in &mut routes {
                route.has_secret_proof = None;
            }
        }
        routes
    }

    async fn list_proxy_cidrs(&self) -> BTreeSet<Ipv4Cidr> {
        self.service_impl
            .route_table
            .list_proxy_cidrs_excluding(self.my_peer_id)
    }

    async fn list_proxy_cidrs_v6(&self) -> BTreeSet<Ipv6Cidr> {
        self.service_impl
            .route_table
            .list_proxy_cidrs_v6_excluding(self.my_peer_id)
    }

    async fn list_public_ipv6_routes(&self) -> BTreeSet<Ipv6Inet> {
        self.public_ipv6_service.list_routes()
    }

    async fn get_my_public_ipv6_addr(&self) -> Option<Ipv6Inet> {
        self.public_ipv6_service.my_addr()
    }

    async fn get_public_ipv6_gateway_peer_id(&self) -> Option<PeerId> {
        self.public_ipv6_service.provider_peer_id_for_client()
    }

    async fn get_local_public_ipv6_info(&self) -> CoreListPublicIpv6InfoResponse {
        let Some((provider, leases)) = self.public_ipv6_service.local_provider_state() else {
            return CoreListPublicIpv6InfoResponse::default();
        };

        CoreListPublicIpv6InfoResponse {
            provider_prefix: Some(
                Ipv6Inet::new(
                    provider.prefix.first_address(),
                    provider.prefix.network_length(),
                )
                .unwrap()
                .into(),
            ),
            provider_leases: leases
                .into_iter()
                .map(|lease| CorePublicIpv6LeaseInfo {
                    peer_id: lease.peer_id,
                    inst_id: lease.inst_id.to_string(),
                    leased_addr: Some(lease.addr.into()),
                    valid_until_unix_seconds: lease
                        .valid_until
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64,
                    reused: lease.reused,
                })
                .collect(),
        }
    }

    async fn get_peer_id_by_ipv4(&self, ipv4_addr: &Ipv4Addr) -> Option<PeerId> {
        let route_table = &self.service_impl.route_table;
        if let Some(peer_id) = route_table.get_peer_id_by_ipv4(ipv4_addr) {
            return Some(peer_id);
        }

        // only get peer id for proxy when the dst ipv4 is not in same network with us
        if PeerContext::is_ip_in_same_network(self.context.as_ref(), &IpAddr::V4(*ipv4_addr)) {
            tracing::trace!(?ipv4_addr, "ipv4 addr is in same network with us");
            return None;
        }

        if let Some(peer_id) = route_table.get_peer_id_for_proxy(&IpAddr::V4(*ipv4_addr)) {
            return Some(peer_id);
        }

        tracing::debug!(?ipv4_addr, "no peer id for ipv4");
        None
    }

    async fn get_peer_id_by_ipv6(&self, ipv6_addr: &Ipv6Addr) -> Option<PeerId> {
        let route_table = &self.service_impl.route_table;
        if let Some(peer_id) = route_table.get_peer_id_by_ipv6(ipv6_addr) {
            return Some(peer_id);
        }

        // only get peer id for proxy when the dst ipv4 is not in same network with us
        if PeerContext::is_ip_in_same_network(self.context.as_ref(), &IpAddr::V6(*ipv6_addr)) {
            tracing::trace!(?ipv6_addr, "ipv6 addr is in same network with us");
            return None;
        }

        if let Some(peer_id) = route_table.get_peer_id_for_proxy(&IpAddr::V6(*ipv6_addr)) {
            return Some(peer_id);
        }

        tracing::debug!(?ipv6_addr, "no peer id for ipv6");
        None
    }

    async fn set_route_cost_fn(&self, _cost_fn: RouteCostCalculator) {
        *self.service_impl.cost_calculator.write().unwrap() = Some(_cost_fn);
        self.service_impl.synced_route_info.version.inc();
        self.service_impl.update_route_table();
    }

    async fn dump(&self) -> String {
        format!("{:#?}", self)
    }

    async fn list_foreign_network_info(&self) -> RouteForeignNetworkInfos {
        let route_table = &self.service_impl.route_table;
        let mut foreign_networks = RouteForeignNetworkInfos::default();
        for item in self
            .service_impl
            .synced_route_info
            .foreign_network
            .iter()
            .filter(|x| !x.value().foreign_peer_ids.is_empty())
            .filter(|x| route_table.peer_reachable(x.key().peer_id))
        {
            foreign_networks
                .infos
                .push(route_foreign_network_infos::Info {
                    key: Some(item.key().clone()),
                    value: Some(item.value().clone()),
                });
        }
        foreign_networks
    }

    async fn get_foreign_network_summary(&self) -> RouteForeignNetworkSummary {
        let mut info_map: BTreeMap<PeerId, route_foreign_network_summary::Info> = BTreeMap::new();
        for item in self.service_impl.synced_route_info.foreign_network.iter() {
            let entry = info_map.entry(item.key().peer_id).or_default();
            entry.network_count += 1;
            entry.peer_count += item.value().foreign_peer_ids.len() as u32;
        }
        RouteForeignNetworkSummary { info_map }
    }

    async fn list_peers_own_foreign_network(
        &self,
        network_identity: &CoreNetworkIdentity,
    ) -> Vec<PeerId> {
        self.service_impl
            .foreign_network_owner_map
            .get(network_identity)
            .map(|x| x.clone())
            .unwrap_or_default()
    }

    async fn get_origin_my_peer_id(
        &self,
        network_name: &str,
        foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        self.service_impl
            .foreign_network_my_peer_id_map
            .get(&(network_name.to_string(), foreign_my_peer_id))
            .map(|x| *x)
    }

    async fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.service_impl.route_table.get_peer_info(peer_id)
    }

    async fn get_peer_identity(&self, peer_id: PeerId) -> Option<RoutePeerIdentity> {
        self.service_impl.route_table.get_peer_identity(peer_id)
    }

    async fn get_peer_info_last_update_time(&self) -> Instant {
        self.service_impl.get_peer_info_last_update()
    }

    fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>> {
        self.service_impl.get_peer_groups(peer_id)
    }

    fn has_secret_proof(&self, peer_id: PeerId) -> bool {
        self.service_impl
            .synced_route_info
            .peers_with_proof
            .contains_key(&peer_id)
    }

    fn is_mismatched_source(&self, peer_id: PeerId, src: &IpAddr) -> bool {
        let route_table = &self.service_impl.route_table;
        let owner = match src {
            IpAddr::V4(ip) => route_table.get_peer_id_by_ipv4(ip),
            IpAddr::V6(ip) => route_table.get_peer_id_by_ipv6(ip),
        };
        let Some(owner) = owner.filter(|owner| *owner != peer_id) else {
            return false;
        };
        let Some(info) = route_table.get_peer_info(peer_id) else {
            return false;
        };
        SyncedRouteInfo::is_credential_peer_info(&info)
            && !route_table
                .get_peer_info(owner)
                .is_some_and(|owner| is_same_instance(&info, &owner))
    }

    async fn refresh_acl_groups(&self) {
        if self.service_impl.refresh_acl_groups().await {
            self.session_mgr.sync_now("refresh_acl_groups");
        }
    }
}

impl PeerPacketFilter for PeerRoute {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::ZCPacket;
    use crate::peers::peer_rpc::PeerRpcManagerTransport;
    use crate::peers::route::{DefaultRouteCostCalculator, RouteInterface};
    use crate::peers::test_support::NoopPeerContext;
    use parking_lot::Mutex;
    use tokio::sync::Notify;

    impl PeerRouteServiceImpl {
        pub(crate) async fn list_peers_from_interface<T: FromIterator<PeerId>>(&self) -> T {
            self.interface_peer_snapshot()
                .await
                .peers
                .iter()
                .copied()
                .collect()
        }
    }

    impl PeerRoute {
        pub(crate) fn task_count(&self) -> usize {
            let route_tasks = self.tasks.lock().unwrap().len();
            let session_tasks = self
                .service_impl
                .sessions
                .iter()
                .filter(|session| session.task.is_running())
                .count();
            route_tasks + session_tasks
        }
    }

    struct CountingInterface {
        my_peer_id: PeerId,
        peers: Arc<Mutex<Vec<PeerId>>>,
        peer_identity_types: Arc<Mutex<HashMap<PeerId, Option<PeerIdentityType>>>>,
        list_peers_calls: Arc<AtomicU32>,
        get_peer_identity_type_calls: Arc<AtomicU32>,
    }

    impl CountingInterface {
        fn with_admin_peer(my_peer_id: PeerId, peer_id: PeerId) -> Self {
            Self {
                my_peer_id,
                peers: Arc::new(Mutex::new(vec![peer_id])),
                peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                    peer_id,
                    Some(PeerIdentityType::Admin),
                )]))),
                list_peers_calls: Default::default(),
                get_peer_identity_type_calls: Default::default(),
            }
        }
    }

    struct PeriodicRequeryInterface {
        peers: Vec<PeerId>,
        list_peers_calls: Arc<AtomicU32>,
    }

    struct BlockingInterface {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[derive(Default)]
    struct TogglePeerRelayContext {
        enabled: AtomicBool,
    }

    impl PeerContext for TogglePeerRelayContext {
        fn network_identity(&self) -> CoreNetworkIdentity {
            CoreNetworkIdentity::default()
        }

        fn flags(&self) -> crate::proto::common::Flags {
            crate::proto::common::Flags {
                prefer_peer_relay: self.enabled.load(Ordering::Relaxed),
                ..Default::default()
            }
        }
    }

    #[async_trait::async_trait]
    impl RouteInterface for BlockingInterface {
        async fn list_peers(&self) -> Vec<PeerId> {
            vec![2]
        }

        async fn get_peer_identity_type(&self, _peer_id: PeerId) -> Option<PeerIdentityType> {
            self.entered.notify_one();
            self.release.notified().await;
            Some(PeerIdentityType::Admin)
        }

        fn my_peer_id(&self) -> PeerId {
            1
        }
    }

    struct TestPeerRpcTransport;

    #[async_trait::async_trait]
    impl PeerRpcManagerTransport for TestPeerRpcTransport {
        fn my_peer_id(&self) -> PeerId {
            1
        }

        async fn send(&self, _msg: ZCPacket, _dst_peer_id: PeerId) -> anyhow::Result<()> {
            Ok(())
        }

        async fn recv(&self) -> anyhow::Result<ZCPacket> {
            std::future::pending().await
        }
    }

    struct SyncLoopback {
        tx: tokio::sync::mpsc::UnboundedSender<ZCPacket>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<ZCPacket>>,
        requests: Arc<Mutex<Vec<tokio::time::Instant>>>,
        session: Arc<SyncRouteSession>,
    }

    #[async_trait::async_trait]
    impl PeerRpcManagerTransport for SyncLoopback {
        fn my_peer_id(&self) -> PeerId {
            1
        }

        async fn send(&self, msg: ZCPacket, dst: PeerId) -> anyhow::Result<()> {
            let mut requests = self.requests.lock();
            if dst == 2 {
                requests.push(tokio::time::Instant::now());
            } else {
                let attempt = requests.len();
                if attempt == 1 || attempt == 3 {
                    // Invalidate the snapshot while the request is in flight.
                    self.session.update_initiator_flag(false);
                }
                if attempt < 7 {
                    // Queue another update without waking the session task.
                    self.session.update_initiator_flag(true);
                }
                if attempt <= 2 {
                    return Ok(()); // Lose the first two replies.
                }
            }
            self.tx.send(msg).unwrap();
            Ok(())
        }

        async fn recv(&self) -> anyhow::Result<ZCPacket> {
            Ok(self.rx.lock().await.recv().await.unwrap())
        }
    }

    async fn register_sync_receiver(
        rpc: &Arc<PeerRpcManager>,
    ) -> (Arc<PeerRouteServiceImpl>, Arc<SyncRouteSession>) {
        let remote = Arc::new(test_service_impl(2));
        *remote.interface.lock().await = Some(Box::new(CountingInterface::with_admin_peer(2, 1)));
        let receiver = remote.get_or_create_session(1);
        let responder = RouteSessionManager::new(remote.clone(), rpc.clone());
        rpc.rpc_server().registry().register(
            OspfRouteRpcServer::new(Arc::new(responder)),
            &remote.context.network_name(),
        );
        (remote, receiver)
    }

    #[tokio::test(start_paused = true)]
    async fn only_failed_route_syncs_increase_backoff() {
        let service = Arc::new(test_service_impl(1));
        *service.interface.lock().await = Some(Box::new(CountingInterface::with_admin_peer(1, 2)));
        let session = service.get_or_create_session(2);
        session.update_initiator_flag(true);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let rpc = Arc::new(PeerRpcManager::new(SyncLoopback {
            tx,
            rx: tokio::sync::Mutex::new(rx),
            requests: requests.clone(),
            session: session.clone(),
        }));
        let (_remote, receiver) = register_sync_receiver(&rpc).await;
        rpc.run();
        let manager = RouteSessionManager::new(service.clone(), rpc.clone());
        manager.start_session_task(&session);
        tokio::time::sleep(Duration::from_secs(10)).await;
        rpc.stop().await;
        let gaps: Vec<_> = requests
            .lock()
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_millis())
            .collect();
        // Two timeouts, a stale reply, then successful follow-ups.
        assert_eq!(gaps, [3050, 3100, 200, 50, 50, 50]);
        assert_eq!(receiver.rpc_rx_count.load(Ordering::Relaxed), 7);
        assert_eq!(session.rpc_tx_count.load(Ordering::Relaxed), 4);
    }

    struct TestPublicIpv6Runtime;

    #[async_trait::async_trait]
    impl PublicIpv6Runtime for TestPublicIpv6Runtime {
        fn ipv6_public_addr_auto(&self) -> bool {
            false
        }

        fn ipv6_public_addr_provider(&self) -> bool {
            false
        }

        fn instance_id(&self) -> uuid::Uuid {
            uuid::Uuid::nil()
        }

        fn network_name(&self) -> String {
            "default".to_owned()
        }

        async fn collect_reserved_public_ipv6_addrs(&self, _prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
            HashSet::new()
        }

        fn public_ipv6_lease_changed(&self, _old: Option<Ipv6Inet>, _new: Option<Ipv6Inet>) {}

        fn public_ipv6_routes_changed(&self, _added: Vec<Ipv6Inet>, _removed: Vec<Ipv6Inet>) {}
    }

    #[async_trait::async_trait]
    impl RouteInterface for CountingInterface {
        async fn list_peers(&self) -> Vec<PeerId> {
            self.list_peers_calls.fetch_add(1, Ordering::Relaxed);
            self.peers.lock().clone()
        }

        async fn get_peer_identity_type(&self, peer_id: PeerId) -> Option<PeerIdentityType> {
            self.get_peer_identity_type_calls
                .fetch_add(1, Ordering::Relaxed);
            self.peer_identity_types
                .lock()
                .get(&peer_id)
                .copied()
                .flatten()
        }

        async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
            Some(vec![peer_id as u8; 32])
        }

        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id
        }
    }

    #[async_trait::async_trait]
    impl RouteInterface for PeriodicRequeryInterface {
        async fn list_peers(&self) -> Vec<PeerId> {
            self.list_peers_calls.fetch_add(1, Ordering::Relaxed);
            self.peers.clone()
        }

        fn my_peer_id(&self) -> PeerId {
            1
        }

        fn need_periodic_requery_peers(&self) -> bool {
            true
        }

        async fn get_peer_identity_type(&self, _peer_id: PeerId) -> Option<PeerIdentityType> {
            Some(PeerIdentityType::Admin)
        }

        async fn get_peer_public_key(&self, peer_id: PeerId) -> Option<Vec<u8>> {
            Some(vec![peer_id as u8; 32])
        }
    }

    fn test_service_impl(my_peer_id: PeerId) -> PeerRouteServiceImpl {
        PeerRouteServiceImpl::new(my_peer_id, Arc::new(NoopPeerContext::default()))
    }

    fn test_peer_relay_service_impl(my_peer_id: PeerId) -> PeerRouteServiceImpl {
        let flags = crate::proto::common::Flags {
            prefer_peer_relay: true,
            ..Default::default()
        };
        PeerRouteServiceImpl::new(
            my_peer_id,
            Arc::new(NoopPeerContext::default().with_flags(flags)),
        )
    }

    fn interface_peer_snapshot(
        peers: impl IntoIterator<Item = (PeerId, PeerIdentityType, Option<Vec<u8>>)>,
    ) -> InterfacePeerSnapshot {
        let peers: Vec<_> = peers.into_iter().collect();
        InterfacePeerSnapshot {
            generation: 1,
            peers: peers.iter().map(|(peer_id, _, _)| *peer_id).collect(),
            identity_types: peers
                .iter()
                .map(|(peer_id, identity, _)| (*peer_id, Some(*identity)))
                .collect(),
            public_keys: peers
                .into_iter()
                .map(|(peer_id, _, public_key)| (peer_id, public_key))
                .collect(),
        }
    }

    fn install_peer_info(
        service_impl: &PeerRouteServiceImpl,
        peer_id: PeerId,
        advertised_public_key: Vec<u8>,
        avoid_relay_data: bool,
    ) {
        let feature_flag = crate::proto::common::PeerFeatureFlag {
            avoid_relay_data,
            ..Default::default()
        };
        service_impl.synced_route_info.peer_infos.write().insert(
            peer_id,
            RoutePeerInfo {
                peer_id,
                version: 1,
                feature_flag: Some(feature_flag),
                noise_static_pubkey: advertised_public_key,
                ..Default::default()
            },
        );
    }

    fn install_credential_grant(
        service_impl: &PeerRouteServiceImpl,
        public_key: Vec<u8>,
        allow_relay: bool,
    ) {
        service_impl
            .synced_route_info
            .trusted_credential_pubkeys
            .write()
            .insert(
                public_key,
                TrustedCredentialPubkey {
                    allow_relay,
                    ..Default::default()
                },
            );
    }

    fn install_conn_row(
        service_impl: &PeerRouteServiceImpl,
        peer_id: PeerId,
        connected_peers: impl IntoIterator<Item = PeerId>,
    ) {
        service_impl.synced_route_info.conn_map.write().insert(
            peer_id,
            RouteConnInfo {
                connected_peers: connected_peers.into_iter().collect(),
                version: 1.into(),
                last_update: SystemTime::now(),
            },
        );
    }

    async fn test_route_with_admin_peer(
        context: ArcPeerContext,
    ) -> (Arc<PeerRoute>, Arc<PeerRpcManager>) {
        let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
        let route = PeerRoute::new(
            1,
            context,
            Arc::new(TestPublicIpv6Runtime),
            peer_rpc.clone(),
        );
        *route.service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(vec![2])),
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        (route, peer_rpc)
    }

    fn peer(peer_id: PeerId) -> OspfPeerInfo {
        OspfPeerInfo {
            peer_id,
            info: RoutePeerInfo {
                peer_id,
                version: 1,
                ..Default::default()
            },
        }
    }

    fn connected(
        peer_id: PeerId,
        connected_peers: impl IntoIterator<Item = PeerId>,
    ) -> OspfPeerConnInfo {
        OspfPeerConnInfo {
            peer_id,
            connected_peers: connected_peers.into_iter().collect(),
        }
    }

    #[test]
    fn trusted_credential_replacement_is_atomic_for_readers() {
        const CREDENTIAL_COUNT: u32 = 16_384;
        const REPLACEMENT_COUNT: usize = 16;

        let service_impl = test_service_impl(1);
        let credentials: HashMap<_, _> = (0..CREDENTIAL_COUNT)
            .map(|id| {
                (
                    id.to_le_bytes().to_vec(),
                    TrustedCredentialPubkey {
                        allow_relay: true,
                        ..Default::default()
                    },
                )
            })
            .collect();
        service_impl
            .synced_route_info
            .replace_trusted_credential_pubkeys(&credentials);

        let keys: Vec<_> = credentials.keys().cloned().collect();
        let start = std::sync::Barrier::new(2);

        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start.wait();
                for _ in 0..REPLACEMENT_COUNT {
                    service_impl
                        .synced_route_info
                        .replace_trusted_credential_pubkeys(&credentials);
                }
            });

            start.wait();
            let mut snapshots_read = 0;
            while !writer.is_finished() {
                assert!(keys.iter().all(|key| {
                    service_impl
                        .synced_route_info
                        .get_credential_info_by_pubkey(key)
                        .is_some()
                }));
                snapshots_read += 1;
            }
            writer.join().unwrap();
            assert!(snapshots_read > 0);
        });
    }

    #[test]
    fn peer_relay_projection_suppresses_only_covered_credential_leaves() {
        let service_impl = test_peer_relay_service_impl(1);
        let relay_key = vec![2; 32];
        let leaf_a_key = vec![3; 32];
        let leaf_b_key = vec![4; 32];
        let snapshot = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(relay_key.clone())),
            (3, PeerIdentityType::Credential, Some(leaf_a_key.clone())),
            (4, PeerIdentityType::Credential, Some(leaf_b_key.clone())),
            (5, PeerIdentityType::Admin, None),
        ]);

        for peer_id in 1..=5 {
            install_peer_info(&service_impl, peer_id, vec![peer_id as u8; 32], false);
        }
        install_credential_grant(&service_impl, relay_key, true);
        install_credential_grant(&service_impl, leaf_a_key, false);
        install_credential_grant(&service_impl, leaf_b_key, false);
        install_conn_row(&service_impl, 2, [3, 4]);

        assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2, 5]))
        );

        *service_impl.cached_interface_peer_snapshot.lock().unwrap() = Arc::new(snapshot.clone());
        let local_snapshot = service_impl.local_route_snapshot();
        assert_eq!(
            local_snapshot
                .conn_map
                .iter()
                .find(|row| row.peer_id == 1)
                .unwrap()
                .connected_peers,
            snapshot.peers
        );

        service_impl.update_route_table();
        assert_eq!(
            service_impl
                .route_table
                .get_next_hop(3)
                .unwrap()
                .next_hop_peer_id,
            3
        );
    }

    #[test]
    fn peer_relay_projection_uses_authenticated_public_key() {
        let service_impl = test_peer_relay_service_impl(1);
        let authenticated_key = vec![2; 32];
        let forged_relay_key = vec![9; 32];
        let snapshot = interface_peer_snapshot([
            (
                2,
                PeerIdentityType::Credential,
                Some(authenticated_key.clone()),
            ),
            (4, PeerIdentityType::Credential, Some(vec![4; 32])),
        ]);
        install_peer_info(&service_impl, 2, forged_relay_key.clone(), false);
        install_credential_grant(&service_impl, authenticated_key, false);
        install_credential_grant(&service_impl, forged_relay_key, true);
        install_conn_row(&service_impl, 2, [4]);

        assert_eq!(
            service_impl.derive_advertised_connected_peers(&snapshot),
            snapshot.peers
        );
    }

    #[test]
    fn peer_relay_projection_is_disabled_by_default() {
        let service_impl = test_service_impl(1);
        let snapshot = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(vec![2; 32])),
            (4, PeerIdentityType::Credential, Some(vec![4; 32])),
        ]);
        install_peer_info(&service_impl, 2, vec![2; 32], false);
        install_credential_grant(&service_impl, vec![2; 32], true);
        install_conn_row(&service_impl, 2, [4]);

        assert_eq!(
            service_impl.derive_advertised_connected_peers(&snapshot),
            snapshot.peers
        );
    }

    #[test]
    fn peer_relay_projection_restores_edges_after_last_coverage_disappears() {
        let service_impl = test_peer_relay_service_impl(1);
        let snapshot = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(vec![2; 32])),
            (3, PeerIdentityType::Credential, Some(vec![3; 32])),
            (4, PeerIdentityType::Credential, Some(vec![4; 32])),
            (5, PeerIdentityType::Credential, Some(vec![5; 32])),
        ]);
        for relay_peer_id in [2, 3] {
            install_peer_info(
                &service_impl,
                relay_peer_id,
                vec![relay_peer_id as u8; 32],
                false,
            );
            install_credential_grant(&service_impl, vec![relay_peer_id as u8; 32], true);
        }
        install_conn_row(&service_impl, 2, [4]);
        install_conn_row(&service_impl, 3, [4, 5]);

        assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
        let first_version = service_impl
            .synced_route_info
            .conn_map
            .read()
            .get(&1)
            .unwrap()
            .version
            .get();
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2, 3]))
        );

        service_impl.synced_route_info.conn_map.write().remove(&2);
        assert!(!service_impl.reconcile_my_conn_info(&snapshot, false));

        service_impl.synced_route_info.conn_map.write().remove(&3);
        assert!(service_impl.reconcile_my_conn_info(&snapshot, false));
        let self_row = service_impl.synced_route_info.conn_map.read();
        let self_row = self_row.get(&1).unwrap();
        assert_eq!(self_row.connected_peers, snapshot.peers);
        assert_eq!(self_row.version.get(), first_version + 1);
    }

    #[test]
    fn peer_relay_projection_ignores_ineligible_relays() {
        let service_impl = test_peer_relay_service_impl(1);
        let snapshot = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(vec![2; 32])),
            (3, PeerIdentityType::Credential, Some(vec![3; 32])),
            (4, PeerIdentityType::Admin, Some(vec![4; 32])),
            (5, PeerIdentityType::Credential, Some(vec![5; 32])),
            (6, PeerIdentityType::Credential, Some(vec![6; 32])),
        ]);
        install_peer_info(&service_impl, 2, vec![2; 32], false);
        install_peer_info(&service_impl, 3, vec![3; 32], true);
        install_peer_info(&service_impl, 4, vec![4; 32], false);
        install_peer_info(&service_impl, 5, vec![5; 32], false);
        for peer_id in [2, 3, 4, 5] {
            install_credential_grant(&service_impl, vec![peer_id as u8; 32], peer_id != 2);
            install_conn_row(&service_impl, peer_id, [6]);
        }
        service_impl
            .synced_route_info
            .suppressed_non_reusable_credential_peers
            .insert(5, ());

        assert_eq!(
            service_impl.derive_advertised_connected_peers(&snapshot),
            snapshot.peers
        );
    }

    #[test]
    fn peer_relay_projection_refreshes_local_topology_when_advertisement_is_unchanged() {
        let service_impl = test_peer_relay_service_impl(1);
        install_peer_info(&service_impl, 2, vec![2; 32], false);
        install_credential_grant(&service_impl, vec![2; 32], true);
        install_conn_row(&service_impl, 2, [3, 4]);
        let first = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(vec![2; 32])),
            (3, PeerIdentityType::Credential, Some(vec![3; 32])),
        ]);
        assert!(service_impl.reconcile_my_conn_info(&first, false));
        let self_version = service_impl
            .synced_route_info
            .conn_map
            .read()
            .get(&1)
            .unwrap()
            .version
            .get();
        let route_version = service_impl.synced_route_info.version.get();

        let second = interface_peer_snapshot([
            (2, PeerIdentityType::Credential, Some(vec![2; 32])),
            (4, PeerIdentityType::Credential, Some(vec![4; 32])),
        ]);
        assert!(service_impl.reconcile_my_conn_info(&second, true));
        assert_eq!(
            service_impl
                .synced_route_info
                .conn_map
                .read()
                .get(&1)
                .unwrap()
                .version
                .get(),
            self_version
        );
        assert_eq!(
            service_impl.synced_route_info.version.get(),
            route_version + 1
        );
    }

    #[tokio::test]
    async fn peer_relay_projection_reconciles_forwarded_row_without_interface_change() {
        let service_impl = test_peer_relay_service_impl(1);
        let peers = Arc::new(Mutex::new(vec![2, 4]));
        let list_peers_calls = Arc::new(AtomicU32::new(0));
        *service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([
                (2, Some(PeerIdentityType::Credential)),
                (4, Some(PeerIdentityType::Credential)),
            ]))),
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        install_peer_info(&service_impl, 2, vec![2; 32], false);
        install_credential_grant(&service_impl, vec![2; 32], true);

        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2, 4]))
        );

        install_conn_row(&service_impl, 2, [4]);
        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2]))
        );
    }

    #[tokio::test]
    async fn interface_peer_cache_refreshes_only_when_marked_dirty() {
        let service_impl = test_service_impl(1);
        let peers = Arc::new(Mutex::new(vec![2, 3]));
        let peer_identity_types = Arc::new(Mutex::new(HashMap::new()));
        let list_peers_calls = Arc::new(AtomicU32::new(0));
        let get_peer_identity_type_calls = Arc::new(AtomicU32::new(0));
        *service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: peers.clone(),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls,
        }));

        let first: BTreeSet<_> = service_impl.list_peers_from_interface().await;
        let second: BTreeSet<_> = service_impl.list_peers_from_interface().await;

        assert_eq!(first, BTreeSet::from([2, 3]));
        assert_eq!(second, BTreeSet::from([2, 3]));
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);

        *peers.lock() = vec![2, 4];
        service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnAdded);

        let third: BTreeSet<_> = service_impl.list_peers_from_interface().await;
        assert_eq!(third, BTreeSet::from([2, 4]));
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn update_my_conn_info_skips_interface_scan_when_topology_is_unchanged() {
        let service_impl = test_service_impl(1);
        let peers = Arc::new(Mutex::new(vec![2, 3]));
        let peer_identity_types = Arc::new(Mutex::new(HashMap::new()));
        let list_peers_calls = Arc::new(AtomicU32::new(0));
        let get_peer_identity_type_calls = Arc::new(AtomicU32::new(0));
        *service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: peers.clone(),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: get_peer_identity_type_calls.clone(),
        }));

        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
        assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

        assert!(!service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
        assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 2);

        *peers.lock() = vec![2, 4];
        service_impl.handle_peer_context_event(&PeerContextEvent::PeerConnRemoved);

        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
        assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);

        assert!(!service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
        assert_eq!(get_peer_identity_type_calls.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn shutdown_withdrawal_preserves_local_physical_routes() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;

        assert!(route.service_impl.update_my_infos().await);
        assert_eq!(
            route
                .service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2]))
        );
        let previous_version = route
            .service_impl
            .synced_route_info
            .conn_map
            .read()
            .get(&1)
            .unwrap()
            .version
            .get();

        assert!(route.withdraw_self_conn_info().await);
        {
            let conn_map = route.service_impl.synced_route_info.conn_map.read();
            let withdrawn = conn_map.get(&1).unwrap();
            assert!(withdrawn.connected_peers.is_empty());
            assert!(withdrawn.version.get() > previous_version);
        }

        let local_snapshot = route.service_impl.local_route_snapshot();
        assert_eq!(
            local_snapshot
                .conn_map
                .iter()
                .find(|row| row.peer_id == 1)
                .unwrap()
                .connected_peers,
            BTreeSet::from([2])
        );

        route.service_impl.mark_interface_peers_dirty();
        assert!(!route.service_impl.update_my_conn_info().await);
        assert!(
            route
                .service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn empty_self_conn_info_round_trips_through_list_and_bitmap() {
        let source = test_service_impl(1);
        *source.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(vec![2])),
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        assert!(source.update_my_infos().await);
        source
            .self_conn_info_withdrawn
            .store(true, Ordering::Release);
        source.mark_interface_peers_dirty();
        assert!(source.update_my_infos().await);

        let session = SyncRouteSession::new(1, 2);
        let mut estimated_size = 0;
        let peer_list = source
            .build_conn_peer_list(&session, &mut estimated_size)
            .expect("withdrawn row should remain in the peer list");
        let listed = peer_list
            .peer_conn_infos
            .iter()
            .find(|info| info.peer_id.is_some_and(|id| id.peer_id == 1))
            .expect("peer list should carry the withdrawn self row");
        assert!(listed.connected_peer_ids.is_empty());

        let list_receiver = test_service_impl(2);
        install_conn_row(&list_receiver, 1, [2]);
        list_receiver
            .synced_route_info
            .update_conn_info_with_list(2, &peer_list);
        assert!(
            list_receiver
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1)
                .unwrap()
                .is_empty()
        );

        let bitmap = source.build_conn_bitmap();
        let self_index = bitmap
            .peer_ids
            .iter()
            .position(|id| id.peer_id == 1)
            .expect("bitmap should carry the withdrawn self row");
        assert!(bitmap.get_connected_peers(self_index).is_empty());

        let bitmap_receiver = test_service_impl(2);
        install_conn_row(&bitmap_receiver, 1, [2]);
        bitmap_receiver
            .synced_route_info
            .update_conn_info_with_bitmap(2, &bitmap);
        assert!(
            bitmap_receiver
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn periodic_requery_without_peer_change_keeps_route_version_stable() {
        let service_impl = test_peer_relay_service_impl(1);
        let list_peers_calls = Arc::new(AtomicU32::new(0));
        *service_impl.interface.lock().await = Some(Box::new(PeriodicRequeryInterface {
            peers: vec![2],
            list_peers_calls: list_peers_calls.clone(),
        }));

        assert!(service_impl.update_my_conn_info().await);
        let route_version = service_impl.synced_route_info.version.get();

        assert!(!service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
        assert_eq!(service_impl.synced_route_info.version.get(), route_version);
    }

    #[tokio::test]
    async fn enabling_peer_relay_refreshes_authenticated_interface_metadata() {
        let context = Arc::new(TogglePeerRelayContext::default());
        let service_impl = PeerRouteServiceImpl::new(1, context.clone());
        let peer_identity_types = Arc::new(Mutex::new(HashMap::from([
            (2, Some(PeerIdentityType::Credential)),
            (3, Some(PeerIdentityType::Credential)),
        ])));
        let list_peers_calls = Arc::new(AtomicU32::new(0));
        *service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(vec![2, 3])),
            peer_identity_types,
            list_peers_calls: list_peers_calls.clone(),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        install_peer_info(&service_impl, 2, vec![2; 32], false);
        install_credential_grant(&service_impl, vec![2; 32], true);
        install_conn_row(&service_impl, 2, [3]);

        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2, 3]))
        );

        context.enabled.store(true, Ordering::Relaxed);

        assert!(service_impl.update_my_conn_info().await);
        assert_eq!(list_peers_calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            service_impl
                .synced_route_info
                .get_connected_peers::<BTreeSet<_>>(1),
            Some(BTreeSet::from([2]))
        );
    }

    #[tokio::test]
    async fn neighbor_identity_does_not_wait_for_the_interface_snapshot() {
        let service_impl = test_service_impl(1);
        let peer_identity_types = Arc::new(Mutex::new(HashMap::from([(
            2,
            Some(PeerIdentityType::Admin),
        )])));
        *service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(vec![2])),
            peer_identity_types: peer_identity_types.clone(),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        let identity_type = async || {
            let identity = service_impl.get_neighbor_identity(2).await;
            identity.map(|identity| identity.identity_type)
        };

        service_impl.interface_peer_snapshot().await;
        assert_eq!(identity_type().await, Some(PeerIdentityType::Admin));
        // Another node connects with the same peer id before the snapshot is refreshed.
        peer_identity_types
            .lock()
            .insert(2, Some(PeerIdentityType::Credential));
        assert_eq!(identity_type().await, Some(PeerIdentityType::Credential));
        peer_identity_types.lock().clear();
        assert_eq!(identity_type().await, None);
    }

    #[test]
    fn foreign_network_sync_picks_up_first_entry_and_retries_until_ack() {
        let sender = test_service_impl(1);
        let session = SyncRouteSession::new(1, 2);
        assert!(sender.build_foreign_network_info(&session).is_none());
        sender.synced_route_info.foreign_network.insert(
            ForeignNetworkRouteInfoKey {
                peer_id: 1,
                ..Default::default()
            },
            ForeignNetworkRouteInfoEntry {
                version: 1,
                ..Default::default()
            },
        );
        let update = sender.build_foreign_network_info(&session).unwrap();
        assert_eq!(update.infos.len(), 1);
        assert_eq!(sender.build_foreign_network_info(&session).unwrap(), update);
        session.update_dst_saved_foreign_network_version(&update, 2);
        assert!(sender.build_foreign_network_info(&session).is_none());
    }

    #[tokio::test]
    async fn missing_peer_resync_recovers_expired_multihop_route() {
        for use_bitmap in [false, true] {
            // B(1) -- C(2) -- A(3) -- D(4). Only B expires A's old metadata.
            let (receiver, _peer_rpc) =
                test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
            let service = &receiver.service_impl;
            service.update_my_infos().await;
            service.get_or_create_session(2);
            let sender = test_service_impl(2);
            let old = SystemTime::now() - Duration::from_secs(120);
            for peer_id in 1..=4 {
                install_peer_info(&sender, peer_id, Vec::new(), false);
                if peer_id != 1 {
                    install_peer_info(service, peer_id, Vec::new(), false);
                }
            }
            for (_, info) in sender.synced_route_info.peer_infos.write().iter_mut() {
                info.last_update = Some(old.into());
                info.feature_flag.as_mut().unwrap().support_conn_list_sync = true;
            }
            for (peer_id, info) in service.synced_route_info.peer_infos.write().iter_mut() {
                info.last_update = Some(
                    if *peer_id == 3 {
                        old
                    } else {
                        SystemTime::now()
                    }
                    .into(),
                );
            }
            for (peer_id, neighbors) in
                [(1, vec![2]), (2, vec![1, 3]), (3, vec![2, 4]), (4, vec![3])]
            {
                install_conn_row(&sender, peer_id, neighbors.clone());
                install_conn_row(service, peer_id, neighbors);
            }
            install_conn_row(service, 2, [1]);
            sender
                .synced_route_info
                .conn_map
                .read()
                .get(&2)
                .unwrap()
                .version
                .set_if_larger(2);
            service.update_route_table_and_cached_local_conn_bitmap();
            assert!(!service.route_table.topology_peer_reachable(3));
            service.clear_expired_peer().await;
            assert!(!service.synced_route_info.peer_infos.read().contains_key(&3));

            sender.synced_route_info.version.inc();
            sender.update_route_table_and_cached_local_conn_bitmap();
            let session = sender.get_or_create_session(1);
            let infos: Vec<_> = sender
                .synced_route_info
                .peer_infos
                .read()
                .values()
                .cloned()
                .collect();
            session.update_dst_saved_peer_info_version(&infos, 1);
            session.update_dst_saved_conn_info_version(&sender.build_conn_bitmap().into(), 1);
            let cursor = SystemTime::now();
            session.update_last_sync_succ_timestamp(cursor);
            assert!(sender.build_route_info(&session).is_none());

            let conn_info = if use_bitmap {
                sender.build_conn_bitmap().into()
            } else {
                RouteConnPeerList {
                    peer_conn_infos: vec![PeerConnInfo {
                        peer_id: Some(PeerIdVersion {
                            peer_id: 2,
                            version: 2,
                        }),
                        connected_peer_ids: vec![1, 3],
                    }],
                }
                .into()
            };
            let response = receiver
                .session_mgr
                .do_sync_route_info(2, 10, true, None, None, Some(conn_info), None)
                .await
                .unwrap();
            assert_eq!(response.missing_peer_ids, vec![3]);
            assert!(!service.route_table.topology_peer_reachable(4));

            // Lose the first response. A retry/keepalive without topology still
            // reports the missing peer; no periodic full topology scan is needed.
            let response = receiver
                .session_mgr
                .do_sync_route_info(2, 10, true, None, None, None, None)
                .await
                .unwrap();
            assert_eq!(response.missing_peer_ids, vec![3]);
            sender.request_missing_peer_infos(&session, &response);
            assert_eq!(session.last_sync_succ_timestamp.load(), Some(cursor));
            assert!(session.check_saved_peer_info_update_to_date(4, 1));

            let (infos, conn_info, foreign) = sender.build_sync_request(&session, 1);
            let infos = infos.unwrap();
            assert_eq!(infos.iter().map(|p| p.peer_id).collect::<Vec<_>>(), vec![3]);
            assert!(foreign.is_none());
            if use_bitmap {
                assert!(conn_info.is_none());
            } else {
                let Some(ConnInfo::ConnPeerList(list)) = &conn_info else {
                    panic!("a single missing row should use the smaller incremental list");
                };
                assert_eq!(list.peer_conn_infos.len(), 1);
                assert_eq!(list.peer_conn_infos[0].peer_id.unwrap().peer_id, 3);
                assert_eq!(list.peer_conn_infos[0].connected_peer_ids, vec![2, 4]);
            }

            // A failed supplement must remain eligible despite the old timestamp.
            assert_eq!(sender.build_route_info(&session).unwrap(), infos);
            assert_eq!(sender.build_conn_info(&session, 1), conn_info);

            // Metadata alone is insufficient when the connection row was also lost.
            let response = receiver
                .session_mgr
                .do_sync_route_info(
                    2,
                    10,
                    true,
                    Some(infos.clone()),
                    Some(infos.iter().map(raw_route_peer_info).collect()),
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(response.missing_peer_ids.is_empty());
            assert_eq!(
                response.missing_conn_peer_ids,
                if use_bitmap { vec![] } else { vec![3] }
            );
            session.update_dst_saved_peer_info_version(&infos, 1);
            sender.request_missing_peer_infos(&session, &response);
            assert!(sender.build_route_info(&session).is_none());
            if !use_bitmap {
                assert!(!service.route_table.topology_peer_reachable(4));
            }
            let response = receiver
                .session_mgr
                .do_sync_route_info(2, 10, true, None, None, conn_info.clone(), None)
                .await
                .unwrap();
            assert!(response.missing_peer_ids.is_empty());
            assert!(response.missing_conn_peer_ids.is_empty());
            assert!(service.route_table.topology_peer_reachable(4));
            assert_eq!(service.synced_route_info.peer_infos.read()[&3].version, 1);

            session.update_dst_saved_peer_info_version(&infos, 1);
            if let Some(conn_info) = &conn_info {
                session.update_dst_saved_conn_info_version(conn_info, 1);
            }
            sender.request_missing_peer_infos(&session, &response);
            assert!(sender.build_route_info(&session).is_none());
            assert!(sender.build_conn_info(&session, 1).is_none());
            receiver.stop().await;
        }
    }

    #[test]
    fn missing_peer_resync_discards_collected_and_rejected_peers() {
        let service = test_service_impl(1);
        let session = SyncRouteSession::new(1, 2);
        let conn_info: ConnInfo = RouteConnPeerList {
            peer_conn_infos: vec![PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id: 2,
                    version: 1,
                }),
                connected_peer_ids: vec![1, 3, 4],
            }],
        }
        .into();
        service.synced_route_info.update_conn_info(1, &conn_info);
        assert_eq!(
            service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[4]),
            (vec![2, 3], vec![3])
        );
        service.synced_route_info.remove_peer(3);
        assert_eq!(
            service.collect_missing_peer_ids(&session, None, false, &[]),
            (vec![2], vec![])
        );
        // A credential peer cannot supply metadata for other nodes.
        assert_eq!(
            service.collect_missing_peer_ids(&session, Some(&conn_info), true, &[]),
            (vec![2], vec![])
        );
        session.update_remote_state_locked(123, true);
        assert!(session.missing_peer_ids.lock().is_empty());
    }

    #[test]
    fn missing_peer_resync_does_not_repeat_metadata_for_absent_connection_rows() {
        let service = test_service_impl(1);
        for peer_id in 1..=3 {
            install_peer_info(&service, peer_id, Vec::new(), false);
        }
        install_conn_row(&service, 1, [2]);
        let conn_info: ConnInfo = RouteConnPeerList {
            peer_conn_infos: vec![PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id: 2,
                    version: 1,
                }),
                connected_peer_ids: vec![1, 3],
            }],
        }
        .into();
        service.synced_route_info.update_conn_info(1, &conn_info);
        service.update_route_table();
        let session = SyncRouteSession::new(1, 2);
        let (missing_peer_ids, missing_conn_peer_ids) =
            service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[]);
        assert!(missing_peer_ids.is_empty());
        assert_eq!(missing_conn_peer_ids, vec![3]);

        let sender_session = SyncRouteSession::new(1, 2);
        let infos = service.build_route_info(&sender_session).unwrap();
        sender_session.update_dst_saved_peer_info_version(&infos, 2);
        service.request_missing_peer_infos(
            &sender_session,
            &SyncRouteInfoResponse {
                missing_peer_ids,
                missing_conn_peer_ids,
                ..Default::default()
            },
        );
        assert!(service.build_route_info(&sender_session).is_none());
        assert!(
            sender_session
                .unreachable_peers_for_conn_info
                .lock()
                .is_empty()
        );

        // Credential endpoints without relay permission never publish a row.
        service
            .synced_route_info
            .peer_infos
            .write()
            .get_mut(&3)
            .unwrap()
            .feature_flag
            .as_mut()
            .unwrap()
            .is_credential_peer = true;
        assert_eq!(
            service.collect_missing_peer_ids(&session, None, false, &[]),
            (vec![], vec![])
        );
        // A credential allowed to relay still needs its outgoing connections.
        service
            .synced_route_info
            .peer_infos
            .write()
            .get_mut(&3)
            .unwrap()
            .noise_static_pubkey = vec![3; 32];
        install_credential_grant(&service, vec![3; 32], true);
        assert_eq!(
            service.collect_missing_peer_ids(&session, Some(&conn_info), false, &[]),
            (vec![], vec![3])
        );
    }

    #[test]
    fn missing_peer_resync_deduplicates_new_versions_and_waits_for_reachability() {
        let service = test_service_impl(1);
        for peer_id in 1..=3 {
            install_peer_info(&service, peer_id, Vec::new(), false);
        }
        install_conn_row(&service, 1, [2]);
        install_conn_row(&service, 2, [1]);
        install_conn_row(&service, 3, [2]);
        service.update_route_table_and_cached_local_conn_bitmap();
        let session = SyncRouteSession::new(1, 2);
        service.request_missing_peer_infos(
            &session,
            &SyncRouteInfoResponse {
                missing_peer_ids: vec![3, 3, 99, 2],
                missing_conn_peer_ids: vec![3, 3, 99, 2],
                ..Default::default()
            },
        );
        assert_eq!(session.unreachable_peers_for_peer_info.lock().len(), 1);
        assert!(
            !service
                .build_route_info(&session)
                .unwrap()
                .iter()
                .any(|p| p.peer_id == 3)
        );
        install_conn_row(&service, 2, [1, 3]);
        service.update_route_table_and_cached_local_conn_bitmap();
        let infos = service.build_route_info(&session).unwrap();
        assert_eq!(infos.iter().filter(|p| p.peer_id == 3).count(), 1);
        let list = service.build_conn_peer_list(&session, &mut 0).unwrap();
        assert_eq!(
            list.peer_conn_infos
                .iter()
                .filter(|p| p.peer_id.unwrap().peer_id == 3)
                .count(),
            1
        );
    }

    #[test]
    fn stopped_sync_clears_matching_remote_initiator() {
        let session = SyncRouteSession::new(1, 2);
        let _session_lock = session.lock.lock();
        session.update_remote_state_locked(10, true);

        assert!(session.clear_dst_initiator_if_session_unchanged_locked(10));
        assert!(!session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[test]
    fn stopped_sync_preserves_newer_remote_initiator() {
        let session = SyncRouteSession::new(1, 2);
        let _session_lock = session.lock.lock();
        session.update_remote_state_locked(10, true);

        session.update_remote_state_locked(11, true);

        assert!(!session.clear_dst_initiator_if_session_unchanged_locked(10));
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[test]
    fn remote_state_change_invalidates_outbound_snapshot() {
        let service_impl = Arc::new(test_service_impl(1));
        let session = service_impl.get_or_create_session(2);
        let _session_lock = session.lock.lock();
        session.update_remote_state_locked(10, false);
        let snapshot = session.request_snapshot_locked();

        assert!(session.admit_inbound_locked(20, true));
        assert!(!service_impl.sync_request_is_current_locked(2, &session, snapshot));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 20);
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
        assert_eq!(session.rpc_tx_count.load(Ordering::Relaxed), 0);
        assert!(session.dst_saved_peer_info_versions.is_empty());
    }

    #[test]
    fn replaced_session_invalidates_outbound_snapshot() {
        let service_impl = Arc::new(test_service_impl(1));
        let old_session = service_impl.get_or_create_session(2);
        let snapshot = {
            let _session_lock = old_session.lock.lock();
            old_session.request_snapshot_locked()
        };

        service_impl.remove_session(2);
        let new_session = service_impl.get_or_create_session(2);
        let _old_session_lock = old_session.lock.lock();

        assert!(!Arc::ptr_eq(&old_session, &new_session));
        assert!(!service_impl.sync_request_is_current_locked(2, &old_session, snapshot));
    }

    #[test]
    fn active_remote_initiator_rejects_different_generation() {
        let session = SyncRouteSession::new(1, 2);
        {
            let _session_lock = session.lock.lock();
            assert!(session.admit_inbound_locked(20, true));
            assert!(!session.admit_inbound_locked(10, true));
            assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 20);
        }

        session
            .last_contact_instant
            .store(Instant::now() - INITIATOR_SESSION_LIVENESS_TIMEOUT - Duration::from_secs(1));
        assert!(session.clear_stale_dst_initiator());

        let _session_lock = session.lock.lock();
        assert!(session.admit_inbound_locked(10, true));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn local_initiator_accepts_initial_responder_generation() {
        let session = SyncRouteSession::new(1, 2);
        session.update_initiator_flag(true);

        let _session_lock = session.lock.lock();
        assert!(session.admit_inbound_locked(20, false));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 20);
        assert!(!session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[test]
    fn stale_responder_session_clears_initiator_after_liveness_timeout() {
        let session = SyncRouteSession::new(1, 2);
        {
            let _session_lock = session.lock.lock();
            session.update_remote_state_locked(10, true);
        }
        session
            .last_contact_instant
            .store(Instant::now() - INITIATOR_SESSION_LIVENESS_TIMEOUT - Duration::from_secs(1));

        assert!(session.clear_stale_dst_initiator());
        assert!(!session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[test]
    fn healthy_responder_session_keeps_initiator() {
        let session = SyncRouteSession::new(1, 2);
        {
            let _session_lock = session.lock.lock();
            session.update_remote_state_locked(10, true);
        }

        assert!(!session.clear_stale_dst_initiator());
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[test]
    fn initiator_session_ignores_liveness_timeout() {
        let session = SyncRouteSession::new(1, 2);
        session.update_initiator_flag(true);
        {
            let _session_lock = session.lock.lock();
            session.update_remote_state_locked(10, true);
        }
        session
            .last_contact_instant
            .store(Instant::now() - INITIATOR_SESSION_LIVENESS_TIMEOUT - Duration::from_secs(1));

        assert!(!session.clear_stale_dst_initiator());
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn initiator_sync_creates_session_and_marks_contact() {
        let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
        let route = PeerRoute::new(
            1,
            Arc::new(NoopPeerContext::default()),
            Arc::new(TestPublicIpv6Runtime),
            peer_rpc,
        );
        let peers = Arc::new(Mutex::new(vec![2]));
        *route.service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));

        route
            .session_mgr
            .do_sync_route_info(2, 1, true, None, None, None, None)
            .await
            .expect("initiator sync should succeed");

        let session = route
            .service_impl
            .get_session(2)
            .expect("initiator sync should create the session");
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
        assert!(
            session.last_contact_instant.load().elapsed() < Duration::from_secs(5),
            "inbound sync should refresh the liveness timestamp"
        );

        route.stop().await;
        assert!(route.service_impl.sessions.is_empty());
        assert_eq!(route.task_count(), 0);
    }

    #[tokio::test]
    async fn stale_non_initiator_sync_does_not_create_session() {
        let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
        let route = PeerRoute::new(
            1,
            Arc::new(NoopPeerContext::default()),
            Arc::new(TestPublicIpv6Runtime),
            peer_rpc,
        );
        let peers = Arc::new(Mutex::new(vec![2]));
        *route.service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers,
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([(
                2,
                Some(PeerIdentityType::Admin),
            )]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));

        let result = route
            .session_mgr
            .do_sync_route_info(2, 1, false, None, None, None, None)
            .await;

        assert!(matches!(result, Err(Error::Stopped)));
        assert!(route.service_impl.sessions.is_empty());
        assert_eq!(route.task_count(), 0);
    }

    #[tokio::test]
    async fn stale_non_initiator_sync_preserves_newer_session_generation() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let session = route.service_impl.get_or_create_session(2);

        route
            .session_mgr
            .do_sync_route_info(2, 22, true, None, None, None, None)
            .await
            .expect("new initiator generation should be accepted");
        let contact = session.last_contact_instant.load();
        let rx_count = session.rpc_rx_count.load(Ordering::Relaxed);

        let stale_peer_info = RoutePeerInfo {
            peer_id: 3,
            version: 1,
            ..Default::default()
        };
        let result = route
            .session_mgr
            .do_sync_route_info(
                2,
                11,
                false,
                Some(vec![stale_peer_info.clone()]),
                Some(vec![raw_route_peer_info(&stale_peer_info)]),
                None,
                None,
            )
            .await;

        assert!(matches!(result, Err(Error::Stopped)));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 22);
        assert!(session.dst_is_initiator.load(Ordering::Relaxed));
        assert_eq!(session.last_contact_instant.load(), contact);
        assert_eq!(session.rpc_rx_count.load(Ordering::Relaxed), rx_count);
        assert!(
            !route
                .service_impl
                .synced_route_info
                .peer_infos
                .read()
                .contains_key(&3)
        );

        route.stop().await;
    }

    async fn sync_from_peer(
        route: &PeerRoute,
        request: SyncRouteInfoRequest,
    ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
        sync_from(route, 2, request).await
    }

    async fn sync_from(
        route: &PeerRoute,
        peer_id: PeerId,
        request: SyncRouteInfoRequest,
    ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
        let request = SyncRouteInfoRequest {
            my_peer_id: peer_id,
            my_session_id: 22,
            is_initiator: true,
            ..request
        };
        let mut ctrl = BaseController::default();
        ctrl.set_raw_input(request.encode_to_vec().into());
        ctrl.set_caller_peer_id(Some(peer_id));
        route.session_mgr.sync_route_info(ctrl, request).await
    }

    fn peer_infos_request(items: Vec<RoutePeerInfo>) -> SyncRouteInfoRequest {
        SyncRouteInfoRequest {
            peer_infos: Some(RoutePeerInfos { items }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn inconsistent_route_messages_are_refused() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let bitmap = |bitmap: &[u8]| SyncRouteInfoRequest {
            conn_info: Some(ConnInfo::ConnBitmap(RouteConnBitmap {
                peer_ids: [2, 3, 4]
                    .map(|peer_id| PeerIdVersion {
                        peer_id,
                        version: 1,
                    })
                    .to_vec(),
                bitmap: bitmap.to_vec(),
            })),
            ..Default::default()
        };
        let foreign = |key, value| SyncRouteInfoRequest {
            foreign_network_infos: Some(RouteForeignNetworkInfos {
                infos: vec![route_foreign_network_infos::Info { key, value }],
            }),
            ..Default::default()
        };
        let key = || {
            Some(ForeignNetworkRouteInfoKey {
                peer_id: 3,
                network_name: "net".to_owned(),
            })
        };
        let value = || Some(ForeignNetworkRouteInfoEntry::default());

        for request in [
            bitmap(&[]),
            bitmap(&[0]),
            foreign(None, value()),
            foreign(key(), None),
            foreign(None, None),
        ] {
            let ret = sync_from_peer(&route, request).await;
            assert!(ret.is_err(), "{ret:?}");
        }
        let synced = &route.service_impl.synced_route_info;
        assert!(synced.conn_map.read().is_empty());
        assert!(synced.foreign_network.is_empty());

        // Nine bits for three peers.
        for request in [bitmap(&[0, 0]), foreign(key(), value())] {
            let ret = sync_from_peer(&route, request).await.unwrap();
            assert_eq!(ret.error, None);
        }
        assert!(synced.conn_map.read().contains_key(&3));
        assert_eq!(synced.foreign_network.len(), 1);
        route.stop().await;
    }

    #[tokio::test]
    async fn info_about_ourselves_is_not_taken_from_peers() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let service = &route.service_impl;
        let synced = &service.synced_route_info;
        let my_route_id = service.my_peer_route_id;
        let own_info = || synced.peer_infos.read().get(&1).unwrap().clone();
        let own_conns = || {
            let conn_map = synced.conn_map.read();
            let own = conn_map.get(&1).unwrap();
            (own.version.get(), own.connected_peers.clone())
        };
        assert!(service.update_my_peer_info());
        synced.update_my_conn_info(1, BTreeSet::from([2]));
        let published = own_info();
        assert_eq!((published.version, own_conns().0), (1, 1));

        let row = |peer_id, peer_route_id, version| RoutePeerInfo {
            peer_id,
            version,
            peer_route_id,
            ipv4_addr: Some(Ipv4Addr::new(10, 0, 0, 9).into()),
            ..Default::default()
        };
        let conn_row = |version| {
            Some(ConnInfo::ConnPeerList(RouteConnPeerList {
                peer_conn_infos: vec![PeerConnInfo {
                    peer_id: Some(PeerIdVersion {
                        peer_id: 1,
                        version,
                    }),
                    connected_peer_ids: vec![7],
                }],
            }))
        };
        // (claimed version, version that we publish next). Our own version never wraps,
        // because version 0 would remove us from the route table.
        let mut other_peer_id = 100;
        for (claimed, next) in [
            (1, 1),
            (1000, 1001),
            (Version::MAX, 1001),
            (Version::MAX - 1, 1001),
            (MAX_FOLLOWED_VERSION, MAX_FOLLOWED_VERSION + 1),
        ] {
            for peer_route_id in [my_route_id, my_route_id.wrapping_add(1)] {
                other_peer_id += 1;
                let request = SyncRouteInfoRequest {
                    conn_info: conn_row(claimed),
                    ..peer_infos_request(vec![
                        row(1, peer_route_id, claimed),
                        row(other_peer_id, 5, 1),
                    ])
                };
                let ret = sync_from_peer(&route, request).await.unwrap();
                assert_eq!(ret.error, None);
                // The other rows of the message are fine.
                assert!(synced.peer_infos.read().contains_key(&other_peer_id));

                service.update_my_peer_info();
                let own = own_info();
                assert_eq!(own.version, next, "claimed {claimed}");
                assert_eq!(own.peer_route_id, my_route_id);
                assert_eq!(own.ipv4_addr, published.ipv4_addr);
                assert_eq!(own_conns(), (next, BTreeSet::from([2])));
            }
        }
        route.stop().await;
    }

    #[tokio::test]
    async fn own_connections_are_sent_again_after_a_conflict() {
        let service = test_service_impl(1);
        service.update_my_peer_info();
        let synced = &service.synced_route_info;
        synced.update_my_conn_info(1, BTreeSet::from([2, 3]));
        // The rows of the neighbors are newer than ours.
        for peer_id in [2, 3] {
            install_peer_info(&service, peer_id, vec![], false);
            install_conn_row(&service, peer_id, [1]);
        }
        service.update_route_table_and_cached_local_conn_bitmap();
        let sessions = [2, 3].map(|peer_id| (peer_id, SyncRouteSession::new(1, peer_id)));
        for (peer_id, session) in &sessions {
            let rows = service.build_conn_info(session, *peer_id).unwrap();
            session.update_dst_saved_conn_info_version(&rows, *peer_id);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        for (peer_id, session) in &sessions {
            session
                .last_sync_succ_timestamp
                .store(Some(SystemTime::now()));
            assert!(service.build_conn_info(session, *peer_id).is_none());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Neighbor 2 claims to know a newer row about us.
        let claimed: ConnInfo = RouteConnPeerList {
            peer_conn_infos: vec![PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id: 1,
                    version: 1000,
                }),
                connected_peer_ids: vec![7],
            }],
        }
        .into();
        synced.update_conn_info(1, &claimed);
        sessions[0]
            .1
            .update_dst_saved_conn_info_version(&claimed, 2);
        service.update_route_table_and_cached_local_conn_bitmap();

        // Both neighbors get the right one.
        for (peer_id, session) in &sessions {
            let sent = service.build_conn_info(session, *peer_id);
            let sent = sent.unwrap_or_else(|| panic!("neighbor {peer_id} must get our row"));
            let neighbor = test_service_impl(*peer_id);
            neighbor.synced_route_info.update_conn_info(*peer_id, &sent);
            let conn_map = neighbor.synced_route_info.conn_map.read();
            let row = conn_map.get(&1).unwrap();
            assert_eq!(row.version.get(), 1001);
            assert_eq!(row.connected_peers, BTreeSet::from([2, 3]));
        }
    }

    #[test]
    fn own_foreign_networks_are_not_taken_from_peers() {
        let service = test_service_impl(1);
        let info = |peer_id| route_foreign_network_infos::Info {
            key: Some(ForeignNetworkRouteInfoKey {
                peer_id,
                network_name: "net".to_owned(),
            }),
            value: Some(ForeignNetworkRouteInfoEntry {
                foreign_peer_ids: vec![9],
                version: Version::MAX,
                ..Default::default()
            }),
        };
        let synced = &service.synced_route_info;
        assert!(synced.update_foreign_network(
            1,
            &RouteForeignNetworkInfos {
                infos: vec![info(1), info(2)],
            }
        ));
        let peer_ids: Vec<_> = synced
            .foreign_network
            .iter()
            .map(|item| item.key().peer_id)
            .collect();
        assert_eq!(peer_ids, [2]);
    }

    fn node_row(peer_id: PeerId, key: u8, version: Version) -> RoutePeerInfo {
        RoutePeerInfo {
            peer_id,
            version,
            noise_static_pubkey: vec![key; 32],
            peer_route_id: key as u64,
            inst_id: Some(uuid::Uuid::from_bytes([key; 16]).into()),
            ..Default::default()
        }
    }

    async fn install_neighbors(
        route: &PeerRoute,
        neighbors: impl IntoIterator<Item = (PeerId, PeerIdentityType)>,
    ) {
        let neighbors: Vec<_> = neighbors.into_iter().collect();
        *route.service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(neighbors.iter().map(|x| x.0).collect())),
            peer_identity_types: Arc::new(Mutex::new(
                neighbors.into_iter().map(|x| (x.0, Some(x.1))).collect(),
            )),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        route.service_impl.mark_interface_peers_dirty();
    }

    #[tokio::test]
    async fn relayed_info_cannot_replace_another_node() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let service = &route.service_impl;
        let sync = async |rows: Vec<RoutePeerInfo>| {
            let request = SyncRouteInfoRequest {
                conn_info: Some(
                    RouteConnPeerList {
                        peer_conn_infos: vec![PeerConnInfo {
                            peer_id: Some(PeerIdVersion {
                                peer_id: 2,
                                version: 1,
                            }),
                            connected_peer_ids: vec![5, 6],
                        }],
                    }
                    .into(),
                ),
                ..peer_infos_request(rows)
            };
            let ret = sync_from_peer(&route, request).await.unwrap();
            assert_eq!(ret.error, None);
            ret
        };
        let known = |peer_id| {
            let peer_infos = service.synced_route_info.peer_infos.read();
            let info = peer_infos.get(&peer_id).unwrap();
            (info.noise_static_pubkey.clone(), info.version)
        };

        // The neighbor relays the info of the nodes behind it, and their updates.
        sync(vec![node_row(2, 2, 1), node_row(5, 5, 1)]).await;
        sync(vec![node_row(5, 5, 7)]).await;
        assert_eq!(known(5), (vec![5; 32], 7));

        let mut other_route_id = node_row(5, 5, Version::MAX);
        other_route_id.peer_route_id = 9;
        let mut other_instance = node_row(5, 5, Version::MAX);
        other_instance.inst_id = Some(uuid::Uuid::from_bytes([9; 16]).into());
        for (peer_id, wrong_row) in
            (20..).zip([node_row(5, 9, Version::MAX), other_route_id, other_instance])
        {
            let ret = sync(vec![wrong_row, node_row(peer_id, 3, 1)]).await;
            assert_eq!(known(5), (vec![5; 32], 7));
            // The other rows are applied, and nobody has to send the refused one again.
            assert_eq!(known(peer_id).1, 1);
            assert!(!ret.missing_peer_ids.contains(&5));
            // The neighbor gets the info that we have.
            let session = service.get_session(2).unwrap();
            assert!(session.check_saved_peer_info_update_to_date(5, 7));
            assert!(!session.check_saved_peer_info_update_to_date(5, 8));
        }

        // A node that restarts has a new peer id. It may keep its key and instance id.
        let mut restarted = node_row(6, 5, 1);
        restarted.peer_route_id = 6;
        sync(vec![restarted]).await;
        assert_eq!(known(6), (vec![5; 32], 1));
        route.stop().await;
    }

    #[tokio::test]
    async fn neighbor_replaces_wrong_info_about_itself() {
        for (identity_type, is_replaced) in [
            (PeerIdentityType::Admin, true),
            (PeerIdentityType::SharedNode, false),
        ] {
            let (route, _peer_rpc) =
                test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
            install_neighbors(&route, [(2, identity_type)]).await;
            let service = &route.service_impl;
            let store = |row: RoutePeerInfo| {
                let mut peer_infos = service.synced_route_info.peer_infos.write();
                peer_infos.insert(row.peer_id, row);
            };
            let sync = async |row| {
                let ret = sync_from_peer(&route, peer_infos_request(vec![row])).await;
                assert_eq!(ret.unwrap().error, None);
                let peer_infos = service.synced_route_info.peer_infos.read();
                let info = peer_infos.get(&2).unwrap();
                (info.noise_static_pubkey[0], info.version)
            };

            // The connection of peer 2 has the key 2.
            store(node_row(2, 9, 100));
            assert_eq!(sync(node_row(2, 8, 200)).await, (9, 100));
            let expected = if is_replaced { (2, 1) } else { (9, 100) };
            assert_eq!(sync(node_row(2, 2, 1)).await, expected);

            // The same node with another route id.
            let mut old_route = node_row(2, 2, 100);
            old_route.peer_route_id = 77;
            store(old_route);
            assert_eq!(sync(node_row(2, 2, 3)).await, (2, 3));
            route.stop().await;
        }
    }

    #[tokio::test]
    async fn proven_key_outlives_the_connection() {
        let identity = CoreNetworkIdentity::new("default".to_owned(), "secret".to_owned());
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::new(identity))).await;
        let service = &route.service_impl;
        install_neighbors(
            &route,
            [
                (2, PeerIdentityType::SharedNode),
                (3, PeerIdentityType::SharedNode),
            ],
        )
        .await;
        let sync = async |row| {
            let ret = sync_from_peer(&route, peer_infos_request(vec![row])).await;
            ret.unwrap().missing_peer_ids
        };
        let known = |peer_id| {
            let peer_infos = service.synced_route_info.peer_infos.read();
            let info = peer_infos.get(&peer_id).unwrap();
            (info.noise_static_pubkey.first().copied(), info.version)
        };

        // Without a connection, the first info that arrives is all we know.
        sync(node_row(3, 9, 100)).await;
        service.interface_peer_snapshot().await;
        assert_eq!(known(3), (Some(9), 100));

        let synced = &service.synced_route_info;
        {
            let _group_trust_lock = synced.group_trust_update_lock.lock();
            synced.set_peer_groups_locked(3, HashMap::from([("old".to_owned(), vec![1])]));
        }
        assert_eq!(service.get_peer_groups(3).as_ref(), &["old"]);

        // Peer 3 connects and has another key than the shared node has told us.
        install_neighbors(
            &route,
            [
                (2, PeerIdentityType::SharedNode),
                (3, PeerIdentityType::Admin),
            ],
        )
        .await;
        service.interface_peer_snapshot().await;
        assert!(service.get_peer_groups(3).is_empty());
        assert!(!synced.group_trust_map.contains_key(&3));
        assert_eq!(known(3), (None, 0));
        // The neighbor may have got the wrong info from us, so send it the right one.
        let session = service.get_session(2).unwrap();
        assert!(!session.check_saved_peer_info_update_to_date(3, 1));
        // Ask for the right info, but don't take the wrong one again.
        assert!(sync(node_row(2, 2, 1)).await.contains(&3));
        let mut without_identity = node_row(3, 0, 200);
        without_identity.noise_static_pubkey.clear();
        without_identity.inst_id = None;
        for wrong in [node_row(3, 9, 200), without_identity.clone()] {
            assert!(!sync(wrong).await.contains(&3));
            assert_eq!(known(3), (None, 0));
        }
        sync(node_row(3, 3, 1)).await;
        assert_eq!(known(3), (Some(3), 1));
        sync(without_identity).await;
        assert_eq!(known(3), (Some(3), 1));

        // The connection is gone, and the route goes through the shared node again.
        install_neighbors(&route, [(2, PeerIdentityType::SharedNode)]).await;
        service.interface_peer_snapshot().await;
        sync(node_row(3, 9, 300)).await;
        assert_eq!(known(3), (Some(3), 1));
        sync(node_row(3, 3, 2)).await;
        assert_eq!(known(3), (Some(3), 2));
        route.stop().await;
    }

    /// Two neighbors, 2 and 3, relay info to a node that has the network secret.
    async fn route_with_network_secret() -> (Arc<PeerRoute>, Arc<PeerRpcManager>) {
        let identity = CoreNetworkIdentity::new("default".to_owned(), "secret".to_owned());
        let (route, peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::new(identity))).await;
        install_neighbors(
            &route,
            [
                (2, PeerIdentityType::SharedNode),
                (3, PeerIdentityType::SharedNode),
            ],
        )
        .await;
        (route, peer_rpc)
    }

    fn row_with_proof(row: RoutePeerInfo) -> RoutePeerInfo {
        let mut row = row;
        row.set_secret_proof("default", "secret");
        row
    }

    #[tokio::test]
    async fn own_info_has_a_proof_of_the_network_secret() {
        for (secret, has_proof) in [("secret", true), ("", false)] {
            let identity = CoreNetworkIdentity::new("default".to_owned(), secret.to_owned());
            let service = PeerRouteServiceImpl::new(1, Arc::new(NoopPeerContext::new(identity)));
            let own_info = || service.synced_route_info.peer_infos.read()[&1].clone();
            assert!(service.update_my_peer_info());
            assert_eq!(
                own_info().has_valid_secret_proof("default", secret),
                has_proof
            );
            assert_eq!(own_info().secret_proof.is_empty(), !has_proof);
            // The proof alone isn't a reason to publish the info again.
            assert!(!service.update_my_peer_info());

            // It is made again for every version.
            service
                .synced_route_info
                .claimed_own_info_version
                .set_if_larger(50);
            assert!(service.update_my_peer_info());
            assert_eq!(own_info().version, 51);
            assert_eq!(
                own_info().has_valid_secret_proof("default", secret),
                has_proof
            );
        }

        let service = PeerRouteServiceImpl::new(
            1,
            Arc::new(NoopPeerContext::new(CoreNetworkIdentity::new_credential(
                "default".to_owned(),
            ))),
        );
        service.update_my_peer_info();
        assert!(
            service.synced_route_info.peer_infos.read()[&1]
                .secret_proof
                .is_empty()
        );
    }

    #[tokio::test]
    async fn info_without_a_proof_cannot_replace_one_with_a_proof() {
        let (route, _peer_rpc) = route_with_network_secret().await;
        let service = &route.service_impl;
        let sync = async |row: &RoutePeerInfo| {
            let ret = sync_from_peer(&route, peer_infos_request(vec![row.clone()])).await;
            assert_eq!(ret.unwrap().error, None);
        };
        let known = |peer_id| {
            let peer_infos = service.synced_route_info.peer_infos.read();
            peer_infos.get(&peer_id).unwrap().clone()
        };
        let address = |last| Some(Ipv4Addr::new(10, 0, 0, last).into());
        // Peer 6 doesn't use secure mode, so its info has no key.
        for (peer_id, key) in [(5, vec![5; 32]), (6, Vec::new())] {
            let mut row = node_row(peer_id, 5, 10);
            row.noise_static_pubkey = key.clone();
            row.ipv4_addr = address(5);
            let row = row_with_proof(row);
            sync(&row).await;
            assert_eq!(known(peer_id).version, 10);

            // None of these comes from the node itself.
            let mut newer = row.clone();
            newer.version = 11;
            let mut without_proof = newer.clone();
            without_proof.secret_proof.clear();
            without_proof.ipv4_addr = address(9);
            let mut newest_without_proof = without_proof.clone();
            newest_without_proof.version = Version::MAX;
            let mut other_address = row.clone();
            other_address.ipv4_addr = address(9);
            let mut other_key = row.clone();
            other_key.noise_static_pubkey = vec![9; 32];
            other_key.version = Version::MAX;
            let mut wrong_secret = newer.clone();
            wrong_secret.set_secret_proof("default", "other");
            let as_credential = {
                let mut row = row.clone();
                row.version = 11;
                let mut row = row_with_proof(row);
                SyncedRouteInfo::mark_credential_peer(&mut row, true);
                row
            };
            for wrong in [
                newer,
                without_proof,
                newest_without_proof,
                other_address,
                other_key,
                wrong_secret,
                as_credential,
            ] {
                sync(&wrong).await;
                let info = known(peer_id);
                assert_eq!((info.version, info.ipv4_addr), (10, address(5)));
                assert_eq!(info.noise_static_pubkey, key);
                assert!(!SyncedRouteInfo::is_credential_peer_info(&info));
                assert!(
                    service
                        .synced_route_info
                        .peers_with_proof
                        .contains_key(&peer_id)
                );
                // The neighbor gets the info that we have.
                let session = service.get_session(2).unwrap();
                assert!(!session.check_saved_peer_info_update_to_date(peer_id, 11));
            }

            let mut update = row.clone();
            update.version = 12;
            update.ipv4_addr = address(6);
            sync(&row_with_proof(update)).await;
            let info = known(peer_id);
            assert_eq!((info.version, info.ipv4_addr), (12, address(6)));
        }
        route.stop().await;
    }

    #[tokio::test]
    async fn neighbor_with_info_without_a_proof_gets_ours() {
        let address = |last| Some(Ipv4Addr::new(10, 0, 0, last).into());
        let mut ours = node_row(5, 5, 10);
        ours.ipv4_addr = address(5);
        let ours = row_with_proof(ours);
        // All of them have the same version as our info.
        let mut other_address = ours.clone();
        other_address.ipv4_addr = address(9);
        let mut without_proof = other_address.clone();
        without_proof.secret_proof.clear();
        let mut only_proof_missing = ours.clone();
        only_proof_missing.secret_proof.clear();

        for theirs in [other_address, without_proof, only_proof_missing] {
            for has_confirmed in [false, true] {
                let (route, _peer_rpc) = route_with_network_secret().await;
                let service = &route.service_impl;
                for peer_id in [1, 2, 3] {
                    install_peer_info(service, peer_id, vec![peer_id as u8; 32], false);
                }
                install_conn_row(service, 1, [2, 3]);
                install_conn_row(service, 2, [1]);
                install_conn_row(service, 3, [1, 5]);
                install_conn_row(service, 5, [3]);
                sync_from(&route, 3, peer_infos_request(vec![ours.clone()]))
                    .await
                    .unwrap();
                // The first message of a neighbor resets its session.
                sync_from_peer(&route, Default::default()).await.unwrap();
                let session = service.get_session(2).unwrap();
                let sent_info = || {
                    let infos = service.build_route_info(&session).unwrap_or_default();
                    infos.into_iter().find(|info| info.peer_id == 5)
                };
                if has_confirmed {
                    // An earlier sync has moved the time cursor past our info.
                    session.update_dst_saved_peer_info_version([&ours], 2);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    session.update_last_sync_succ_timestamp(SystemTime::now());
                    assert!(sent_info().is_none());
                }

                let ret = sync_from_peer(&route, peer_infos_request(vec![theirs.clone()])).await;
                assert!(!ret.unwrap().missing_peer_ids.contains(&5));
                let known = service.synced_route_info.peer_infos.read()[&5].clone();
                assert_eq!(known.ipv4_addr, ours.ipv4_addr);
                assert!(!session.check_saved_peer_info_update_to_date(5, 10));
                let sent = sent_info().expect("the neighbor must get our info");
                assert_eq!(
                    (sent.version, sent.ipv4_addr, &sent.secret_proof),
                    (10, ours.ipv4_addr, &ours.secret_proof)
                );

                // It is only sent until the neighbor confirms it.
                session.update_dst_saved_peer_info_version([&sent], 2);
                assert!(sent_info().is_none());
                route.stop().await;
            }
        }
    }

    #[tokio::test]
    async fn neighbor_is_up_to_date_only_until_its_info_is_replaced() {
        let (route, _peer_rpc) = route_with_network_secret().await;
        let service = &route.service_impl;
        let [second, third] = [2, 3].map(|peer_id| service.get_or_create_session(peer_id));
        let update = |session: &SyncRouteSession, row: RoutePeerInfo| {
            let neighbor = NeighborIdentity {
                identity_type: PeerIdentityType::SharedNode,
                public_key: vec![session.dst_peer_id as u8; 32],
            };
            let raw_row = raw_route_peer_info(&row);
            service.update_peer_infos(session, &neighbor, &[row], &[raw_row])
        };
        let is_up_to_date =
            || [&second, &third].map(|x| x.check_saved_peer_info_update_to_date(5, 10));

        // Both neighbors send an info at the same time, in either order.
        assert!(update(&second, node_row(5, 9, 10)).is_empty());
        assert_eq!(is_up_to_date(), [true, false]);
        let right = row_with_proof(node_row(5, 5, 10));
        assert!(update(&third, right).is_empty());
        assert_eq!(is_up_to_date(), [false, true]);
        assert_eq!(update(&second, node_row(5, 9, 10)), [5]);
        assert_eq!(is_up_to_date(), [false, true]);
        route.stop().await;
    }

    #[tokio::test]
    async fn info_without_a_proof_works_as_before() {
        let (route, _peer_rpc) = route_with_network_secret().await;
        let service = &route.service_impl;
        let sync = async |row: &RoutePeerInfo| {
            let ret = sync_from_peer(&route, peer_infos_request(vec![row.clone()])).await;
            assert_eq!(ret.unwrap().error, None);
        };
        let version = |peer_id| service.synced_route_info.peer_infos.read()[&peer_id].version;

        // An older version, and one whose proof was damaged on the way.
        sync(&node_row(5, 5, 1)).await;
        let mut damaged = row_with_proof(node_row(6, 6, 1));
        damaged.secret_proof[0] ^= 1;
        sync(&damaged).await;
        assert_eq!((version(5), version(6)), (1, 1));
        sync(&node_row(5, 5, 2)).await;
        damaged.version = 2;
        sync(&damaged).await;
        assert_eq!((version(5), version(6)), (2, 2));
        route.stop().await;
    }

    #[tokio::test]
    async fn info_with_a_proof_replaces_wrong_info_everywhere() {
        let (route, _peer_rpc) = route_with_network_secret().await;
        let service = &route.service_impl;
        sync_from_peer(&route, peer_infos_request(vec![node_row(5, 9, 100)]))
            .await
            .unwrap();
        // Neighbor 3 has got it from us.
        let session = route.session_mgr.get_or_start_session(3).unwrap();
        session.update_dst_saved_peer_info_version(&[node_row(5, 9, 100)], 3);

        let right = row_with_proof(node_row(5, 5, 1));
        sync_from_peer(&route, peer_infos_request(vec![right]))
            .await
            .unwrap();
        let info = service.synced_route_info.peer_infos.read()[&5].clone();
        assert_eq!((info.noise_static_pubkey[0], info.version), (5, 1));
        assert!(!session.check_saved_peer_info_update_to_date(5, 1));
        route.stop().await;
    }

    #[test]
    fn node_with_a_proof_wins_address_conflicts() {
        let address = Ipv4Addr::new(10, 0, 0, 9);
        let network = "10.9.0.0/24";
        let row = |peer_id| {
            let mut info = node_row(peer_id, peer_id as u8, 1);
            info.ipv4_addr = Some(address.into());
            info.proxy_cidrs = vec![network.to_owned()];
            OspfPeerInfo { peer_id, info }
        };
        // Peer 2 is a neighbor, peer 4 is behind peer 3.
        let mut snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), row(2), peer(3), row(4)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [1]),
                connected(3, [1, 4]),
                connected(4, [3]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        let table = OspfRouteTable::new();
        let mut version = 0;
        let mut owners = |snapshot: &mut OspfRouteSnapshot| {
            let mut ret = BTreeSet::new();
            for _ in 0..10 {
                version += 1;
                snapshot.version = version;
                table.build_from_snapshot(1, snapshot, &DefaultRouteCostCalculator);
                ret.insert((
                    table.get_peer_id_by_ipv4(&address),
                    table.get_peer_id_for_proxy(&"10.9.0.1".parse().unwrap()),
                ));
            }
            ret
        };

        // The nearer node wins as long as both are equal.
        for proven in [vec![], vec![2, 4], vec![3]] {
            snapshot.proven_peer_ids = proven.into_iter().collect();
            let networks: BTreeSet<_> = owners(&mut snapshot).into_iter().map(|x| x.1).collect();
            assert_eq!(networks, BTreeSet::from([Some(2)]));
        }
        for proven in [4, 2, 4] {
            snapshot.proven_peer_ids = BTreeSet::from([proven]);
            assert_eq!(
                owners(&mut snapshot),
                BTreeSet::from([(Some(proven), Some(proven))])
            );
            for route in table.list_routes(1) {
                let has_proof = route.peer_id == proven;
                assert_eq!(route.has_secret_proof, Some(has_proof));
            }
        }

        // It has to be reachable, though.
        snapshot.conn_map.retain(|row| row.peer_id != 3);
        assert_eq!(owners(&mut snapshot), BTreeSet::from([(Some(2), Some(2))]));
    }

    #[test]
    fn peer_info_of_the_receiver_is_never_sent() {
        let service = test_service_impl(1);
        let session = SyncRouteSession::new(1, 2);
        assert!(session.check_saved_peer_info_update_to_date(2, 1000));
        assert!(!session.check_saved_peer_info_update_to_date(3, 1000));

        service
            .synced_route_info
            .fill_empty_peer_info(&BTreeSet::from([2]));
        for info in service.synced_route_info.peer_infos.write().values_mut() {
            info.version = 1000;
        }
        assert!(service.build_route_info(&session).is_none());
    }

    #[tokio::test]
    async fn out_of_range_public_ipv6_prefixes_are_ignored() {
        let (route, _peer_rpc) =
            test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let row = |peer_id, network_length| {
            let inet = crate::proto::common::Ipv6Inet {
                address: Some("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().into()),
                network_length,
            };
            RoutePeerInfo {
                peer_id,
                version: 1,
                ipv6_public_addr_prefix: Some(inet),
                ipv6_public_addr_lease: Some(inet),
                ..Default::default()
            }
        };

        let ret = sync_from_peer(&route, peer_infos_request(vec![row(2, 200), row(3, 64)]))
            .await
            .unwrap();
        assert_eq!(ret.error, None);

        let snapshot = OspfPublicIpv6RouteHandle {
            service_impl: Arc::downgrade(&route.service_impl),
        }
        .peer_route_snapshot();
        let peer = |peer_id| snapshot.iter().find(|p| p.peer_id == peer_id).unwrap();
        assert_eq!((peer(2).prefix, peer(2).lease), (None, None));
        assert_eq!(peer(3).prefix, Some("2001:db8::/64".parse().unwrap()));
        assert_eq!(peer(3).lease, Some("2001:db8::1/64".parse().unwrap()));
        route.stop().await;
    }

    /// Node 1 of a network with a secret. Its neighbors are the credential peer 2, whose
    /// key is `[2; 32]`, and the admin node 3. The admin node 5 is behind node 3. It has
    /// issued one credential for peer 2 and another one for the key `[9; 32]`.
    async fn route_with_credential_peer(
        allow_relay: bool,
    ) -> (Arc<PeerRoute>, Arc<PeerRpcManager>) {
        let context = NoopPeerContext::new(CoreNetworkIdentity::new(
            "default".to_owned(),
            "secret".to_owned(),
        ));
        let (route, peer_rpc) = test_route_with_admin_peer(Arc::new(context)).await;
        *route.service_impl.interface.lock().await = Some(Box::new(CountingInterface {
            my_peer_id: 1,
            peers: Arc::new(Mutex::new(vec![2, 3])),
            peer_identity_types: Arc::new(Mutex::new(HashMap::from([
                (2, Some(PeerIdentityType::Credential)),
                (3, Some(PeerIdentityType::Admin)),
            ]))),
            list_peers_calls: Arc::new(AtomicU32::new(0)),
            get_peer_identity_type_calls: Arc::new(AtomicU32::new(0)),
        }));
        let service = &route.service_impl;
        for peer_id in [1, 3, 5] {
            install_peer_info(service, peer_id, vec![peer_id as u8; 32], false);
        }
        let grant = |key: u8, group: &str| {
            TrustedCredentialPubkeyProof::new_signed(
                TrustedCredentialPubkey {
                    pubkey: vec![key; 32],
                    groups: vec![group.to_owned()],
                    allow_relay,
                    expiry_unix: i64::MAX,
                    ..Default::default()
                },
                "secret",
            )
        };
        if let Some(info) = service.synced_route_info.peer_infos.write().get_mut(&5) {
            info.trusted_credential_pubkeys = vec![grant(2, "guest"), grant(9, "ops")];
            info.ipv4_addr = Some(Ipv4Addr::new(10, 0, 0, 5).into());
        }
        install_conn_row(service, 1, [2, 3]);
        install_conn_row(service, 2, [1]);
        install_conn_row(service, 3, [1, 5]);
        install_conn_row(service, 5, [3]);
        service.synced_route_info.version.inc();
        service.refresh_credential_trusts_with_current_topology();
        service.update_route_table();
        (route, peer_rpc)
    }

    fn credential_row(peer_id: PeerId, key: u8, version: Version) -> RoutePeerInfo {
        RoutePeerInfo {
            peer_id,
            version,
            noise_static_pubkey: vec![key; 32],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn route_sync_needs_the_identity_of_the_sender() {
        let (route, _peer_rpc) = route_with_credential_peer(false).await;
        let stored = |peer_id| {
            let peer_infos = route.service_impl.synced_route_info.peer_infos.read();
            peer_infos.contains_key(&peer_id)
        };
        let request = |my_peer_id, row: &RoutePeerInfo| SyncRouteInfoRequest {
            my_peer_id,
            my_session_id: 22,
            is_initiator: true,
            peer_infos: Some(RoutePeerInfos {
                items: vec![row.clone()],
            }),
            ..Default::default()
        };
        let sync = async |caller: Option<PeerId>, request: SyncRouteInfoRequest| {
            let mut ctrl = BaseController::default();
            ctrl.set_raw_input(request.encode_to_vec().into());
            ctrl.set_caller_peer_id(caller);
            route.session_mgr.sync_route_info(ctrl, request).await
        };

        // Peer 2 can't speak for the admin node 3 or for an id that nobody knows.
        let row = credential_row(777, 7, 1);
        for my_peer_id in [3, 4242] {
            for caller in [Some(2), None] {
                assert!(sync(caller, request(my_peer_id, &row)).await.is_err());
            }
        }
        // A caller without a connection isn't an admin by default.
        let response = sync(Some(4242), request(4242, &row)).await.unwrap();
        assert_eq!(response.error, Some(Error::Stopped as i32));
        assert!(route.service_impl.get_session(4242).is_none());
        // A credential peer can't tell us about other nodes, an admin node can.
        let response = sync(Some(2), request(2, &row)).await.unwrap();
        assert_eq!(response.error, None);
        assert!(!stored(777));
        let response = sync(Some(3), request(3, &row)).await.unwrap();
        assert_eq!(response.error, None);
        assert!(stored(777));
        route.stop().await;
    }

    #[tokio::test]
    async fn credential_route_info_is_bound_to_the_connection_key() {
        let (route, _peer_rpc) = route_with_credential_peer(false).await;
        let service = &route.service_impl;
        let sync = async |row: RoutePeerInfo| {
            let ret = sync_from_peer(&route, peer_infos_request(vec![row])).await;
            assert_eq!(ret.unwrap().error, None);
        };

        // The key of the other credential would grant its groups to this peer.
        sync(credential_row(2, 9, 10)).await;
        assert!(service.get_peer_groups(2).is_empty());
        sync(credential_row(2, 2, 11)).await;
        assert_eq!(*service.get_peer_groups(2), ["guest"]);
        sync(credential_row(2, 9, 12)).await;
        assert_eq!(*service.get_peer_groups(2), ["guest"]);

        // Another node announces this peer id with its own key.
        install_peer_info(service, 2, vec![8; 32], false);
        sync(credential_row(2, 2, 13)).await;
        let known_key = service.synced_route_info.peer_infos.read()[&2]
            .noise_static_pubkey
            .clone();
        assert_eq!(known_key, [8; 32]);
        route.stop().await;
    }

    #[tokio::test]
    async fn relay_credential_only_updates_its_own_connections() {
        for use_bitmap in [false, true] {
            let (route, _peer_rpc) = route_with_credential_peer(true).await;
            let service = &route.service_impl;
            sync_from_peer(&route, peer_infos_request(vec![credential_row(2, 2, 1)]))
                .await
                .unwrap();
            assert!(service.route_table.topology_peer_reachable(5));

            // Its own row is fine. The other one would cut off the admin node 5.
            let version = |peer_id| PeerIdVersion {
                peer_id,
                version: 100,
            };
            let conn_info: ConnInfo = if use_bitmap {
                // Rows and columns are the peers 1, 2 and 3.
                RouteConnBitmap {
                    peer_ids: vec![version(1), version(2), version(3)],
                    bitmap: vec![0b0110_1000, 0],
                }
                .into()
            } else {
                RouteConnPeerList {
                    peer_conn_infos: vec![
                        PeerConnInfo {
                            peer_id: Some(version(3)),
                            connected_peer_ids: vec![1],
                        },
                        PeerConnInfo {
                            peer_id: Some(version(2)),
                            connected_peer_ids: vec![1, 3],
                        },
                    ],
                }
                .into()
            };
            let request = SyncRouteInfoRequest {
                conn_info: Some(conn_info),
                ..Default::default()
            };
            sync_from_peer(&route, request).await.unwrap();

            let connected = |peer_id| {
                service
                    .synced_route_info
                    .get_connected_peers::<BTreeSet<_>>(peer_id)
                    .unwrap()
            };
            assert_eq!(connected(2), BTreeSet::from([1, 3]));
            assert_eq!(connected(3), BTreeSet::from([1, 5]));
            assert!(service.route_table.topology_peer_reachable(5));
            route.stop().await;
        }
    }

    #[tokio::test]
    async fn credential_peer_cannot_take_an_address_in_use() {
        let (route, _peer_rpc) = route_with_credential_peer(false).await;
        let service = &route.service_impl;
        let owner = |ip| service.route_table.get_peer_id_by_ipv4(&ip);
        let ipv6 = "fd00::5/64".parse::<Ipv6Inet>().unwrap();
        let lease = "2001:db8::5/128".parse::<Ipv6Inet>().unwrap();
        {
            let mut infos = service.synced_route_info.peer_infos.write();
            let admin = infos.get_mut(&5).unwrap();
            admin.ipv6_addr = Some(ipv6.into());
            admin.ipv6_public_addr_lease = Some(lease.into());
        }
        let instance = |id: u8| Some(uuid::Uuid::from_bytes([id; 16]).into());
        let sync = async |peer_ip: Ipv4Addr, version| {
            let mut row = credential_row(2, 2, version);
            row.ipv4_addr = Some(peer_ip.into());
            row.ipv6_addr = Some(ipv6.into());
            row.ipv6_public_addr_lease = Some(lease.into());
            row.inst_id = instance(2);
            sync_from_peer(&route, peer_infos_request(vec![row]))
                .await
                .unwrap();
        };
        let (admin_ip, free_ip) = (Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 2));

        sync(admin_ip, 10).await;
        assert_eq!(owner(admin_ip), Some(5));
        for addr in [ipv6.address(), lease.address()] {
            assert_eq!(service.route_table.get_peer_id_by_ipv6(&addr), Some(5));
            assert!(route.is_mismatched_source(2, &addr.into()));
        }
        sync(free_ip, 11).await;
        assert_eq!(owner(admin_ip), Some(5));
        assert_eq!(owner(free_ip), Some(2));

        // An admin node takes the address back.
        let set_ip = |peer_id, ip: Ipv4Addr| {
            let mut peer_infos = service.synced_route_info.peer_infos.write();
            peer_infos.get_mut(&peer_id).unwrap().ipv4_addr = Some(ip.into());
            service.synced_route_info.version.inc();
        };
        set_ip(3, free_ip);
        service.update_route_table();
        assert_eq!(owner(free_ip), Some(3));

        // Between credential peers, the first one keeps the address.
        set_ip(3, Ipv4Addr::new(10, 0, 0, 3));
        service.update_route_table();
        assert_eq!(owner(free_ip), Some(2));
        let mut other = credential_row(6, 6, 1);
        other.ipv4_addr = Some(free_ip.into());
        SyncedRouteInfo::mark_credential_peer(&mut other, true);
        service
            .synced_route_info
            .peer_infos
            .write()
            .insert(6, other);
        install_conn_row(service, 1, [2, 3, 6]);
        for _ in 0..10 {
            service.synced_route_info.version.inc();
            service.update_route_table();
            assert_eq!(owner(free_ip), Some(2));
        }

        // Another node uses the same credential, and its info is newer. It may not tell its
        // instance id.
        let install_with_same_key = |peer_id, inst_id| {
            let mut info = credential_row(peer_id, 2, 1);
            info.ipv4_addr = Some(free_ip.into());
            info.inst_id = inst_id;
            info.last_update = Some(Timestamp::now());
            SyncedRouteInfo::mark_credential_peer(&mut info, true);
            let mut peer_infos = service.synced_route_info.peer_infos.write();
            peer_infos.insert(peer_id, info);
        };
        install_conn_row(service, 1, [2, 3, 6, 8]);
        for inst_id in [instance(8), None, Some(uuid::Uuid::nil().into())] {
            install_with_same_key(8, inst_id);
            for _ in 0..10 {
                service.synced_route_info.version.inc();
                service.update_route_table();
                assert_eq!(owner(free_ip), Some(2));
                assert!(route.is_mismatched_source(8, &free_ip.into()));
                assert!(!route.is_mismatched_source(2, &free_ip.into()));
            }
        }

        // The owner has restarted with a new peer id. Its old one is still there.
        install_with_same_key(7, instance(2));
        install_conn_row(service, 1, [2, 3, 6, 7]);
        for _ in 0..10 {
            service.synced_route_info.version.inc();
            service.update_route_table();
            assert_eq!(owner(free_ip), Some(7));
            assert!(!route.is_mismatched_source(2, &free_ip.into()));
            assert!(route.is_mismatched_source(6, &free_ip.into()));
        }

        // The address is free again as soon as its owner is gone.
        install_conn_row(service, 1, [3, 6]);
        service.synced_route_info.version.inc();
        service.update_route_table();
        assert_eq!(owner(free_ip), Some(6));
        route.stop().await;
    }

    #[test]
    fn restarted_credential_peer_keeps_its_own_address() {
        let address = Ipv4Addr::new(10, 0, 0, 2);
        let row = |peer_id, received_at| {
            let mut info = credential_row(peer_id, 2, 1);
            info.ipv4_addr = Some(address.into());
            info.inst_id = Some(uuid::Uuid::from_bytes([2; 16]).into());
            info.last_update = Some(Timestamp {
                seconds: received_at,
                nanos: 0,
            });
            SyncedRouteInfo::mark_credential_peer(&mut info, true);
            OspfPeerInfo { peer_id, info }
        };
        let conns = |peer_id, connected_peers: &[PeerId]| OspfPeerConnInfo {
            peer_id,
            connected_peers: connected_peers.iter().copied().collect(),
        };
        // We are peer 7. The admin node 3 still holds the connection of our old peer id,
        // whose route info we have received after our own was created.
        let mut snapshot = OspfRouteSnapshot {
            peer_infos: vec![
                row(7, 1),
                row(2, 2),
                OspfPeerInfo {
                    peer_id: 3,
                    info: credential_row(3, 3, 1),
                },
            ],
            conn_map: vec![conns(7, &[3]), conns(3, &[2, 7]), conns(2, &[3])],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        let table = OspfRouteTable::new();
        for version in 1..20 {
            snapshot.version = version;
            table.build_from_snapshot(7, &snapshot, &DefaultRouteCostCalculator);
            assert!(table.peer_reachable(2));
            assert_eq!(table.get_peer_id_by_ipv4(&address), Some(7));
        }
    }

    #[tokio::test]
    async fn credential_peer_cannot_use_the_address_of_another_node() {
        let (route, _peer_rpc) = route_with_credential_peer(false).await;
        let mut row = credential_row(2, 2, 1);
        row.ipv4_addr = Some(Ipv4Addr::new(10, 0, 0, 2).into());
        sync_from_peer(&route, peer_infos_request(vec![row]))
            .await
            .unwrap();
        for (peer_id, src, is_mismatched) in [
            (2, "10.0.0.2", false),
            (2, "10.0.0.5", true),
            // For example a host in a network that the peer proxies.
            (2, "192.168.1.1", false),
            (5, "10.0.0.5", false),
            (5, "10.0.0.2", false),
        ] {
            let ret = route.is_mismatched_source(peer_id, &src.parse().unwrap());
            assert_eq!(ret, is_mismatched, "{peer_id} {src}");
        }
        route.stop().await;
    }

    struct PairedPeerRpcTransport {
        my_peer_id: PeerId,
        tx: tokio::sync::mpsc::UnboundedSender<ZCPacket>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<ZCPacket>>,
    }

    #[async_trait::async_trait]
    impl PeerRpcManagerTransport for PairedPeerRpcTransport {
        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id
        }

        async fn send(&self, msg: ZCPacket, _dst_peer_id: PeerId) -> anyhow::Result<()> {
            Ok(self.tx.send(msg)?)
        }

        async fn recv(&self) -> anyhow::Result<ZCPacket> {
            let packet = self.rx.lock().await.recv().await;
            packet.ok_or_else(|| anyhow::anyhow!("transport closed"))
        }
    }

    /// Two rpc managers that are connected to each other.
    fn paired_peer_rpc(a: PeerId, b: PeerId) -> [Arc<PeerRpcManager>; 2] {
        let (a_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        [(a, a_tx, a_rx), (b, b_tx, b_rx)].map(|(my_peer_id, tx, rx)| {
            let rpc = Arc::new(PeerRpcManager::new(PairedPeerRpcTransport {
                my_peer_id,
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }));
            rpc.run();
            rpc
        })
    }

    #[derive(Clone, Default)]
    struct RecordingResponder(Arc<Mutex<Vec<SyncRouteInfoRequest>>>);

    #[async_trait::async_trait]
    impl OspfRouteRpc for RecordingResponder {
        type Controller = BaseController;

        async fn sync_route_info(
            &self,
            _: BaseController,
            request: SyncRouteInfoRequest,
        ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
            self.0.lock().push(request);
            Ok(SyncRouteInfoResponse::default())
        }
    }

    #[tokio::test]
    async fn foreign_networks_are_only_sent_to_neighbors_that_can_relay_them() {
        for (identity_type, is_sent) in [
            (PeerIdentityType::Admin, true),
            (PeerIdentityType::SharedNode, true),
            (PeerIdentityType::Credential, false),
        ] {
            let [client, server] = paired_peer_rpc(1, 2);
            let service = test_service_impl(1);
            let responder = RecordingResponder::default();
            server.rpc_server().registry().register(
                OspfRouteRpcServer::new(responder.clone()),
                &service.context.network_name(),
            );
            let identity_types = Arc::new(Mutex::new(HashMap::from([(2, Some(identity_type))])));
            *service.interface.lock().await = Some(Box::new(CountingInterface {
                my_peer_id: 1,
                peers: Arc::new(Mutex::new(vec![2])),
                peer_identity_types: identity_types.clone(),
                list_peers_calls: Default::default(),
                get_peer_identity_type_calls: Default::default(),
            }));
            service.synced_route_info.foreign_network.insert(
                ForeignNetworkRouteInfoKey {
                    peer_id: 1,
                    network_name: "net".to_owned(),
                },
                ForeignNetworkRouteInfoEntry {
                    foreign_peer_ids: vec![9],
                    version: 1,
                    network_secret_digest: vec![7; 32],
                    ..Default::default()
                },
            );
            let session = service.get_or_create_session(2);
            let has_foreign_network = async || {
                session
                    .need_sync_initiator_info
                    .store(true, Ordering::Relaxed);
                let outcome = service.sync_route_with_peer(2, client.clone(), true).await;
                assert!(matches!(outcome, SyncOutcome::Synced));
                let request = responder.0.lock().pop().unwrap();
                request.foreign_network_infos.is_some()
            };

            assert_eq!(has_foreign_network().await, is_sent, "{identity_type:?}");
            // The infos aren't lost for a neighbor that has connected again.
            identity_types
                .lock()
                .insert(2, Some(PeerIdentityType::Admin));
            assert_eq!(has_foreign_network().await, !is_sent, "{identity_type:?}");
        }
    }

    #[derive(Clone)]
    struct DuplicatePeerIdResponder;

    #[async_trait::async_trait]
    impl OspfRouteRpc for DuplicatePeerIdResponder {
        type Controller = BaseController;

        async fn sync_route_info(
            &self,
            _: BaseController,
            _: SyncRouteInfoRequest,
        ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
            Ok(SyncRouteInfoResponse {
                error: Some(Error::DuplicatePeerId as i32),
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn route_sync_waits_for_neighbor_identity_to_return() {
        let [client, server] = paired_peer_rpc(1, 2);
        let service = test_service_impl(1);
        let interface = CountingInterface::with_admin_peer(1, 2);
        let identities = interface.peer_identity_types.clone();
        *service.interface.lock().await = Some(Box::new(interface));
        let (remote, receiver) = register_sync_receiver(&server).await;

        let session = service.get_or_create_session(2);
        session.update_initiator_flag(true);
        let sync = async || service.sync_route_with_peer(2, client.clone(), false).await;
        assert!(matches!(sync().await, SyncOutcome::Synced));

        service.update_my_infos().await;
        // The last connection is gone, but the session and the RPC path still exist.
        identities.lock().clear();
        let key = ForeignNetworkRouteInfoKey {
            peer_id: 1,
            network_name: "foreign".to_owned(),
        };
        service.synced_route_info.foreign_network.insert(
            key.clone(),
            ForeignNetworkRouteInfoEntry {
                version: 1,
                ..Default::default()
            },
        );
        assert!(matches!(sync().await, SyncOutcome::Idle));
        assert_eq!(receiver.rpc_rx_count.load(Ordering::Relaxed), 1);

        identities.lock().insert(2, Some(PeerIdentityType::Admin));
        assert!(matches!(sync().await, SyncOutcome::Synced));
        assert_eq!(receiver.rpc_rx_count.load(Ordering::Relaxed), 2);
        assert!(remote.synced_route_info.foreign_network.contains_key(&key));
    }

    #[tokio::test]
    async fn duplicate_peer_id_response_is_retried_like_other_errors() {
        let [client, server] = paired_peer_rpc(1, 2);
        let service = test_service_impl(1);
        *service.interface.lock().await = Some(Box::new(CountingInterface::with_admin_peer(1, 2)));
        server.rpc_server().registry().register(
            OspfRouteRpcServer::new(DuplicatePeerIdResponder),
            &service.context.network_name(),
        );
        let session = service.get_or_create_session(2);
        session
            .need_sync_initiator_info
            .store(true, Ordering::Relaxed);

        let outcome = service.sync_route_with_peer(2, client, true).await;
        assert!(matches!(outcome, SyncOutcome::Failed));
        assert!(session.need_sync_initiator_info.load(Ordering::Relaxed));
        assert_eq!(session.rpc_tx_count.load(Ordering::Relaxed), 0);
    }

    /// Replaces the info of a peer while the receiver still handles the old one.
    #[derive(Clone)]
    struct InfoReplacingResponder {
        service: Arc<PeerRouteServiceImpl>,
        replacement: Arc<Mutex<Option<RoutePeerInfo>>>,
        received: Arc<Mutex<Vec<RoutePeerInfo>>>,
    }

    #[async_trait::async_trait]
    impl OspfRouteRpc for InfoReplacingResponder {
        type Controller = BaseController;

        async fn sync_route_info(
            &self,
            _: BaseController,
            request: SyncRouteInfoRequest,
        ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
            *self.received.lock() = request.peer_infos.unwrap_or_default().items;
            if let Some(info) = self.replacement.lock().take() {
                let raw_info = raw_route_peer_info(&info);
                let neighbor = NeighborIdentity {
                    identity_type: PeerIdentityType::Admin,
                    public_key: vec![4; 32],
                };
                let session = self.service.get_or_create_session(4);
                let refused =
                    self.service
                        .update_peer_infos(&session, &neighbor, &[info], &[raw_info]);
                assert!(refused.is_empty());
            }
            Ok(SyncRouteInfoResponse::default())
        }
    }

    #[tokio::test]
    async fn info_replaced_during_a_sync_is_sent_again() {
        // The right info has a proof. Its version is lower than that of the wrong info, or
        // the same if only the address was wrong.
        let mut other_address = node_row(3, 9, 100);
        other_address.ipv4_addr = Some(Ipv4Addr::new(10, 0, 0, 3).into());
        for right in [node_row(3, 3, 1), node_row(3, 9, 100), other_address] {
            let right = row_with_proof(right);
            let [client, server] = paired_peer_rpc(1, 2);
            let identity = CoreNetworkIdentity::new("default".to_owned(), "secret".to_owned());
            let service = Arc::new(PeerRouteServiceImpl::new(
                1,
                Arc::new(NoopPeerContext::new(identity)),
            ));
            *service.interface.lock().await =
                Some(Box::new(CountingInterface::with_admin_peer(1, 2)));
            for mut row in [node_row(1, 1, 1), node_row(3, 9, 100), node_row(4, 4, 7)] {
                row.last_update = Some(Timestamp::now());
                let mut peer_infos = service.synced_route_info.peer_infos.write();
                peer_infos.insert(row.peer_id, row);
            }
            install_conn_row(&service, 1, [2, 3, 4]);
            service.update_route_table_and_cached_local_conn_bitmap();
            let responder = InfoReplacingResponder {
                service: service.clone(),
                replacement: Arc::new(Mutex::new(Some(right.clone()))),
                received: Default::default(),
            };
            server.rpc_server().registry().register(
                OspfRouteRpcServer::new(responder.clone()),
                &service.context.network_name(),
            );
            let session = service.get_or_create_session(2);

            // The old version is pending because the neighbor requested it again.
            session.resend_peer_info(3);
            // The answer to the old info arrives after the replacement.
            service.sync_route_with_peer(2, client.clone(), true).await;
            assert!(session.check_saved_peer_info_update_to_date(4, 7));
            assert!(!session.check_saved_peer_info_update_to_date(3, right.version));

            // Only the right info is sent again, and only once.
            service.sync_route_with_peer(2, client, true).await;
            let received = responder.received.lock().clone();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].peer_id, 3);
            assert_eq!(received[0].version, right.version);
            assert_eq!(received[0].ipv4_addr, right.ipv4_addr);
            assert_eq!(received[0].secret_proof, right.secret_proof);
            assert!(session.check_saved_peer_info_update_to_date(3, right.version));
            assert!(service.build_route_info(&session).is_none());
        }
    }

    #[tokio::test]
    async fn stale_peer_info_does_not_restore_removed_acl_group() {
        let context = Arc::new(NoopPeerContext::new(CoreNetworkIdentity::new_credential(
            "default".to_owned(),
        )));
        let (route, _peer_rpc) = test_route_with_admin_peer(context).await;
        route.service_impl.get_or_create_session(2);

        let peer_info = |version, groups| RoutePeerInfo {
            peer_id: 3,
            peer_route_id: 30,
            version,
            groups,
            ..Default::default()
        };
        let sync_peer_info = |info: RoutePeerInfo| {
            let raw = raw_route_peer_info(&info);
            (Some(vec![info]), Some(vec![raw]))
        };

        let v1 = peer_info(
            1,
            vec![PeerGroupInfo {
                group_name: "legacy".to_owned(),
                group_proof: Vec::new(),
            }],
        );
        let (peer_infos, raw_peer_infos) = sync_peer_info(v1.clone());
        route
            .session_mgr
            .do_sync_route_info(2, 22, true, peer_infos, raw_peer_infos, None, None)
            .await
            .expect("v1 peer info should be accepted");
        assert_eq!(route.service_impl.get_peer_groups(3).as_ref(), &["legacy"]);

        let v2 = peer_info(2, Vec::new());
        let (peer_infos, raw_peer_infos) = sync_peer_info(v2);
        route
            .session_mgr
            .do_sync_route_info(2, 22, true, peer_infos, raw_peer_infos, None, None)
            .await
            .expect("v2 peer info should be accepted");
        assert!(route.service_impl.get_peer_groups(3).is_empty());

        let (peer_infos, raw_peer_infos) = sync_peer_info(v1);
        route
            .session_mgr
            .do_sync_route_info(2, 22, true, peer_infos, raw_peer_infos, None, None)
            .await
            .expect("stale peer info should be ignored");

        assert_eq!(
            route
                .service_impl
                .synced_route_info
                .peer_infos
                .read()
                .get(&3)
                .expect("peer info should remain present")
                .version,
            2
        );
        assert!(route.service_impl.get_peer_groups(3).is_empty());

        route.stop().await;
    }

    #[test]
    fn credential_group_refresh_does_not_restore_removed_proof_group() {
        let service_impl = Arc::new(test_service_impl(1));
        let mut peer_infos = OrderedHashMap::new();
        peer_infos.insert(
            3,
            RoutePeerInfo {
                peer_id: 3,
                version: 3,
                noise_static_pubkey: vec![3; 32],
                ..Default::default()
            },
        );
        let all_trusted = HashMap::from([(
            vec![3; 32],
            TrustedCredentialPubkey {
                groups: vec!["credential".to_owned()],
                ..Default::default()
            },
        )]);

        let group_trust_lock = service_impl
            .synced_route_info
            .group_trust_update_lock
            .lock();
        service_impl
            .synced_route_info
            .set_peer_groups_locked(3, HashMap::from([("legacy".to_owned(), vec![1])]));

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let credential_refresh = std::thread::spawn({
            let service_impl = service_impl.clone();
            move || {
                started_tx.send(()).unwrap();
                service_impl
                    .synced_route_info
                    .update_credential_groups(&peer_infos, &all_trusted);
            }
        });
        started_rx.recv().unwrap();

        service_impl
            .synced_route_info
            .set_peer_groups_locked(3, HashMap::new());
        drop(group_trust_lock);
        credential_refresh.join().unwrap();

        assert_eq!(
            service_impl
                .synced_route_info
                .group_trust_map
                .get(&3)
                .as_deref(),
            Some(&HashMap::from([("credential".to_owned(), Vec::new())]))
        );
    }

    #[tokio::test]
    async fn stop_waits_for_in_flight_route_sync_before_draining_sessions() {
        let peer_rpc = Arc::new(PeerRpcManager::new(TestPeerRpcTransport));
        let route = PeerRoute::new(
            1,
            Arc::new(NoopPeerContext::default()),
            Arc::new(TestPublicIpv6Runtime),
            peer_rpc,
        );
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *route.service_impl.interface.lock().await = Some(Box::new(BlockingInterface {
            entered: entered.clone(),
            release: release.clone(),
        }));

        let sync_task = tokio::spawn({
            let session_mgr = route.session_mgr.clone();
            async move {
                session_mgr
                    .do_sync_route_info(2, 1, true, None, None, None, None)
                    .await
            }
        });
        crate::foundation::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("route sync did not enter the interface call");

        let stop_task = tokio::spawn({
            let route = route.clone();
            async move { route.stop().await }
        });
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while !route.service_impl.stopped.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("route did not enter the stopped state");

        assert!(!stop_task.is_finished());
        assert!(matches!(
            route.session_mgr.get_or_start_session(3),
            Err(Error::Stopped)
        ));

        release.notify_one();
        let sync_result = sync_task.await.expect("route sync task panicked");
        assert!(matches!(sync_result, Err(Error::Stopped)));
        crate::foundation::time::timeout(Duration::from_secs(1), stop_task)
            .await
            .expect("route stop did not finish")
            .expect("route stop task panicked");

        assert!(route.service_impl.sessions.is_empty());
        assert_eq!(route.task_count(), 0);
    }

    #[test]
    fn disabled_overlay_transit_does_not_cut_off_its_owner() {
        let mut owner = peer(2);
        owner
            .info
            .feature_flag
            .get_or_insert_default()
            .disable_relay_data = true;
        let overlay = |id, owner| {
            let mut node = peer(id);
            let flags = node.info.feature_flag.get_or_insert_default();
            flags.overlay_owner_peer_id = Some(owner);
            flags.avoid_relay_data = true;
            node
        };
        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![
                peer(1),
                owner,
                peer(3),
                overlay(11, 1),
                overlay(12, 2),
                overlay(13, 3),
                overlay(14, 4),
                overlay(15, 5),
            ],
            conn_map: vec![
                connected(1, [11]),
                connected(2, [12]),
                connected(3, [13]),
                connected(11, [1, 12, 14]),
                connected(12, [2, 11, 13]),
                connected(13, [3, 12, 15]),
                connected(14, [11, 15]),
                connected(15, [13, 14]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        let table = OspfRouteTable::new();
        table.build_from_snapshot(11, &snapshot, &DefaultRouteCostCalculator);
        for policy in [NextHopPolicy::LeastCost, NextHopPolicy::LeastHop] {
            let hop = |dst| table.get_next_hop_with_policy(dst, policy.clone()).unwrap();
            assert_eq!(hop(2).next_hop_peer_id, 12);
            let detour = hop(3);
            assert_eq!((detour.next_hop_peer_id, detour.path_latency), (14, 4));
        }
    }

    #[tokio::test]
    async fn foreign_network_owners_follow_route_reachability() {
        let (route, _rpc) = test_route_with_admin_peer(Arc::new(NoopPeerContext::default())).await;
        let service = &route.service_impl;
        let table = &service.route_table;
        let network = CoreNetworkIdentity::default();
        service.synced_route_info.foreign_network.insert(
            ForeignNetworkRouteInfoKey {
                peer_id: 4,
                network_name: network.network_name.clone(),
            },
            ForeignNetworkRouteInfoEntry {
                foreign_peer_ids: vec![42],
                my_peer_id_for_this_network: 41,
                network_secret_digest: network.secret_digest().unwrap().to_vec(),
                ..Default::default()
            },
        );
        let owner = async || {
            service.update_foreign_network_owner_map();
            let peers = route.list_peers_own_foreign_network(&network).await;
            let origin = route.get_origin_my_peer_id(&network.network_name, 41).await;
            (peers, origin)
        };

        let mut snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), peer(4)],
            conn_map: vec![connected(1, [2]), connected(2, [4])],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        table.build_from_snapshot(1, &snapshot, &DefaultRouteCostCalculator);
        assert_eq!(owner().await, (vec![41], Some(4)));

        snapshot.conn_map.pop();
        snapshot.version += 1;
        table.build_from_snapshot(1, &snapshot, &DefaultRouteCostCalculator);
        assert_eq!(owner().await, (vec![], None));

        snapshot.conn_map.push(connected(2, [4]));
        snapshot.version += 1;
        table.build_from_snapshot(1, &snapshot, &DefaultRouteCostCalculator);
        assert_eq!(owner().await, (vec![41], Some(4)));
    }

    #[test]
    fn only_reachable_overlays_raise_disabled_relay_costs() {
        let mut disabled = peer(2);
        let flags = disabled.info.feature_flag.get_or_insert_default();
        flags.avoid_relay_data = true;
        flags.disable_relay_data = true;
        let mut avoiding = peer(3);
        avoiding
            .info
            .feature_flag
            .get_or_insert_default()
            .avoid_relay_data = true;
        let mut overlay = peer(6);
        overlay
            .info
            .feature_flag
            .get_or_insert_default()
            .overlay_owner_peer_id = Some(2);
        let mut snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), disabled, avoiding, peer(4), peer(5), overlay],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [5]),
                connected(3, [4]),
                connected(4, [5]),
                connected(6, [2]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        let table = OspfRouteTable::new();
        let check_route = |snapshot: &OspfRouteSnapshot, expected| {
            table.build_from_snapshot(1, snapshot, &DefaultRouteCostCalculator);
            for policy in [NextHopPolicy::LeastCost, NextHopPolicy::LeastHop] {
                let hop = table.get_next_hop_with_policy(5, policy).unwrap();
                assert_eq!((hop.next_hop_peer_id, hop.path_latency), expected);
            }
        };
        check_route(&snapshot, (2, 2));
        snapshot.version += 1;
        snapshot.conn_map.push(connected(5, [6]));
        check_route(&snapshot, (3, 3));
    }

    #[test]
    fn repeated_avoid_relay_penalties_preserve_routes_and_latency() {
        let mut source = peer(1);
        let mut non_relay = peer(2);
        for peer in [&mut source, &mut non_relay] {
            peer.info
                .feature_flag
                .get_or_insert_default()
                .avoid_relay_data = true;
        }
        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![source, non_relay, peer(3), peer(4), peer(5)],
            conn_map: vec![
                connected(1, [2, 3]),
                connected(2, [4, 5]),
                connected(3, [4]),
            ],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };

        let table = OspfRouteTable::new();
        table.build_from_snapshot(1, &snapshot, &DefaultRouteCostCalculator);
        for policy in [NextHopPolicy::LeastCost, NextHopPolicy::LeastHop] {
            let hop = |dst| table.get_next_hop_with_policy(dst, policy.clone()).unwrap();
            assert_eq!(hop(2).next_hop_peer_id, 2);
            assert_eq!(hop(4).next_hop_peer_id, 3);
            // Peer 5 is reachable only through peer 2; neither penalty is latency.
            let forced = hop(5);
            assert_eq!((forced.next_hop_peer_id, forced.path_latency), (2, 2));
        }
    }

    #[test]
    fn both_policies_track_suppression_and_topology_changes() {
        struct ExpensiveDirectLink;
        impl RouteCostCalculatorInterface for ExpensiveDirectLink {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if (src, dst) == (1, 3) { 10 } else { 1 }
            }
        }

        let table = OspfRouteTable::new();
        let mut snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), peer(3)],
            conn_map: vec![connected(1, [2, 3]), connected(2, [3])],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };
        let least_cost = || table.get_next_hop_with_policy(3, NextHopPolicy::LeastCost);
        table.build_from_snapshot(1, &snapshot, &ExpensiveDirectLink);
        let route = table
            .list_routes(1)
            .into_iter()
            .find(|r| r.peer_id == 3)
            .unwrap();
        assert_eq!((route.next_hop_peer_id, route.path_latency), (3, 10));
        assert_eq!(route.next_hop_peer_id_latency_first, Some(2));
        assert_eq!(route.path_latency_latency_first, Some(2));

        snapshot.version += 1;
        snapshot.suppressed_peer_ids.insert(3);
        table.build_from_snapshot(1, &snapshot, &ExpensiveDirectLink);
        assert!(table.topology_peer_reachable(3));
        assert!(table.get_next_hop(3).is_none());
        assert!(least_cost().is_none());

        snapshot.version += 1;
        snapshot.suppressed_peer_ids.clear();
        snapshot.conn_map.clear();
        table.build_from_snapshot(1, &snapshot, &ExpensiveDirectLink);
        assert!(!table.topology_peer_reachable(3));
        assert!(least_cost().is_none());

        snapshot.version += 1;
        snapshot.conn_map.push(connected(1, [3]));
        table.build_from_snapshot(1, &snapshot, &ExpensiveDirectLink);
        assert_eq!(table.get_next_hop(3).unwrap().next_hop_peer_id, 3);
        assert_eq!(least_cost().unwrap().next_hop_peer_id, 3);
    }

    #[test]
    fn builds_next_hop_and_proxy_lookup_from_snapshot() {
        let mut remote_proxy_peer = peer(3);
        remote_proxy_peer
            .info
            .proxy_cidrs
            .push("10.10.0.0/16".into());

        let snapshot = OspfRouteSnapshot {
            peer_infos: vec![peer(1), peer(2), remote_proxy_peer],
            conn_map: vec![connected(1, [2]), connected(2, [1, 3]), connected(3, [2])],
            suppressed_peer_ids: BTreeSet::new(),
            proven_peer_ids: BTreeSet::new(),
            version: 1,
        };

        let table = OspfRouteTable::new();
        table.build_from_snapshot(1, &snapshot, &DefaultRouteCostCalculator);

        let next_hop = table.get_next_hop(3).unwrap();
        assert_eq!(next_hop.next_hop_peer_id, 2);
        assert_eq!(next_hop.path_len, 2);
        assert_eq!(
            table.get_peer_id_for_proxy(&"10.10.1.1".parse::<IpAddr>().unwrap()),
            Some(3)
        );
    }
}

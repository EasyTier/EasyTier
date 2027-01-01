use crate::tunnel::{Tunnel, mpsc::MpscTunnel};

pub type RpcController = crate::proto::rpc_types::controller::BaseController;

pub mod bidirect;
pub mod client;
pub(crate) mod dispatch;
#[cfg(all(feature = "management-rpc", any(test, target_os = "wasi")))]
pub(crate) mod operation;
pub mod packet;
pub mod server;
pub mod service_registry;
pub mod standalone;

pub type Transport = MpscTunnel<Box<dyn Tunnel>>;
pub type RpcTransactId = i64;

fn create_rpc_tunnel_pair() -> (Box<dyn Tunnel>, Box<dyn Tunnel>) {
    // Each peer RPC manager preallocates three duplex rings. Bound the idle
    // cost per foreign network; writers await capacity when a ring fills.
    const RPC_RING_CAPACITY: usize = 32;
    crate::tunnel::ring::create_ring_tunnel_pair_with_capacity(RPC_RING_CAPACITY)
}

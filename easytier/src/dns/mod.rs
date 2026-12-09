use std::sync::LazyLock;
use std::time::Duration;

use url::Url;

pub mod node;
pub mod node_mgr;
pub mod peer_mgr;
pub mod server;
#[cfg(any(mobile, test))]
pub mod smoltcp;
#[cfg(all(feature = "tun", not(mobile)))]
pub mod system;
pub mod zone;
pub mod zone_handler;

#[cfg(test)]
mod tests;

pub static DNS_SERVER_RPC_ADDR: LazyLock<Url> =
    LazyLock::new(|| Url::parse("tcp://127.0.0.1:49813").unwrap());

pub const DNS_NODE_TTI: Duration = Duration::from_secs(5);

pub const DNS_NODE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
pub const DNS_NODE_RECONCILE_INTERVAL: Duration = Duration::from_secs(10);
pub const DNS_SERVER_ELECTION_INTERVAL: Duration = Duration::from_secs(5);
pub const DNS_PEER_TTI: Duration = Duration::from_secs(3);
pub const DNS_PEER_REFRESH_ATTEMPTS: usize = 3;
pub const DNS_PEER_REFRESH_BACKOFF: Duration = Duration::from_secs(1);

use std::sync::Arc;

use futures::StreamExt;

use crate::{
    packet::ZCPacket,
    proto::common::TunnelInfo,
    socket::ring::RingSocket,
    tunnel::{SplitTunnel, Tunnel, TunnelError, mpsc::MpscTunnel, ring::RingSink},
};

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

// Each peer RPC manager preallocates three duplex rings. Pay for a full
// packet only while it is queued, keeping the same backpressure threshold.
const RPC_RING_CAPACITY: usize = 32;
struct RpcRing(Arc<RingSocket<Box<ZCPacket>>>);

impl Tunnel for RpcRing {
    fn split(&self) -> SplitTunnel {
        let (rx, tx) = self.0.split();
        let stream = rx.map(|item| {
            item.map(|packet| *packet)
                .map_err(|_| TunnelError::Shutdown)
        });
        let sink = RingSink::new(tx, self.0.id());
        (Box::pin(stream), Box::pin(sink))
    }

    fn info(&self) -> Option<TunnelInfo> {
        None
    }
}

fn create_rpc_tunnel_pair() -> (Box<dyn Tunnel>, Box<dyn Tunnel>) {
    let (a, b) = RingSocket::pair(RPC_RING_CAPACITY);
    (Box::new(RpcRing(a)), Box::new(RpcRing(b)))
}

#[cfg(test)]
mod tests {
    use futures::{FutureExt, SinkExt};

    use super::*;

    #[tokio::test]
    async fn rpc_ring_backpressures_then_drains_in_order() {
        let (a, b) = create_rpc_tunnel_pair();
        let (_, mut tx) = a.split();
        let (mut rx, _) = b.split();
        for i in 0..RPC_RING_CAPACITY {
            tx.feed(ZCPacket::new_with_payload(&[i as u8]))
                .await
                .unwrap();
        }
        let send = tx.send(ZCPacket::new_with_payload(b"last"));
        tokio::pin!(send);
        assert!(send.as_mut().now_or_never().is_none());
        assert_eq!(rx.next().await.unwrap().unwrap().payload(), &[0]);
        send.await.unwrap();
        drop(tx);
        for i in 1..RPC_RING_CAPACITY {
            assert_eq!(rx.next().await.unwrap().unwrap().payload(), &[i as u8]);
        }
        assert_eq!(rx.next().await.unwrap().unwrap().payload(), b"last");
        assert!(rx.next().await.is_none());
    }
}

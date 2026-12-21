//! In-process client/server endpoints. Each direction queues whole batches
//! directly instead of copying them through a writer task into another ring.

use std::{
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll, Waker},
};

use futures::Stream;
use parking_lot::Mutex;
use tokio::sync::mpsc::Receiver;

use crate::{
    packet::ZCPacket,
    tunnel::{StreamItem, ZCPacketStream, mpsc::MpscTunnelSender},
};

// Match the old backpressure boundary: 32 writer slots, one batch in
// flight in the writer and 32 ring slots. Independent of the outer tunnel.
const CAPACITY: usize = 32 + 1 + 32;

struct Inbox {
    rx: Receiver<Box<ZCPacket>>,
    waiter: Option<Waker>,
}

// Only the stream owns the receiver. Dropping it must unblock all senders
// even when the endpoint that created them is still alive.
struct Incoming(Arc<Mutex<Inbox>>);

impl Stream for Incoming {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut inbox = self.0.lock();
        match inbox.rx.poll_recv(cx) {
            Poll::Ready(packet) => {
                inbox.waiter = None;
                Poll::Ready(packet.map(|packet| Ok(*packet)))
            }
            Poll::Pending => {
                // Receiver::close wakes senders, but a pending reader can
                // otherwise wait forever when a cloned sender outlives us.
                inbox.waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

pub(super) struct Endpoint {
    sender: Option<MpscTunnelSender>,
    outgoing: Weak<Mutex<Inbox>>,
    incoming: Option<Incoming>,
}

impl Endpoint {
    pub(super) fn pair() -> (Self, Self) {
        fn channel() -> (MpscTunnelSender, Incoming) {
            let (tx, rx) = MpscTunnelSender::control_channel(CAPACITY);
            (
                tx,
                Incoming(Arc::new(Mutex::new(Inbox { rx, waiter: None }))),
            )
        }
        let (a, to_b) = channel();
        let (b, to_a) = channel();
        let outgoing_a = Arc::downgrade(&to_b.0);
        let outgoing_b = Arc::downgrade(&to_a.0);
        (
            Self {
                sender: Some(a),
                outgoing: outgoing_a,
                incoming: Some(to_a),
            },
            Self {
                sender: Some(b),
                outgoing: outgoing_b,
                incoming: Some(to_b),
            },
        )
    }

    pub(super) fn get_sink(&self) -> MpscTunnelSender {
        self.sender.as_ref().expect("RPC endpoint closed").clone()
    }

    pub(super) fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        Box::pin(self.incoming.take().expect("RPC stream already taken"))
    }

    pub(super) fn close(&mut self) {
        if self.sender.take().is_some()
            && let Some(outgoing) = self.outgoing.upgrade()
        {
            let mut inbox = outgoing.lock();
            inbox.rx.close();
            let waiter = inbox.waiter.take();
            drop(inbox);
            if let Some(waker) = waiter {
                waker.wake();
            }
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::TunnelError;
    use futures::{FutureExt, StreamExt};
    use std::time::Duration;

    #[tokio::test]
    async fn close_rejects_blocked_senders_and_drains_accepted_batches() {
        let (mut a, mut b) = Endpoint::pair();
        let tx = a.get_sink();
        let mut rx = b.get_stream();
        for i in 0..65 {
            tx.try_send(ZCPacket::batch(vec![
                ZCPacket::new_with_payload(&[i]),
                ZCPacket::new_with_payload(&[i, 1]),
            ]))
            .unwrap();
        }
        let send = tx.send(ZCPacket::new_with_payload(b"blocked"));
        tokio::pin!(send);
        assert!(send.as_mut().now_or_never().is_none());
        a.close();
        assert!(matches!(
            send.now_or_never(),
            Some(Err(TunnelError::Shutdown))
        ));
        assert!(matches!(
            tx.try_send(ZCPacket::new_with_payload(b"late")),
            Err(TunnelError::Shutdown)
        ));
        for i in 0..65 {
            let mut batch = rx.next().await.unwrap().unwrap().into_batch();
            assert_eq!(batch.next().unwrap().payload(), &[i]);
            assert_eq!(batch.next().unwrap().payload(), &[i, 1]);
            assert!(batch.next().is_none());
        }
        assert!(rx.next().await.is_none());
    }

    #[tokio::test]
    async fn dropping_stream_closes_only_its_direction() {
        let (mut a, mut b) = Endpoint::pair();
        let tx = a.get_sink();
        drop(b.get_stream());
        assert!(matches!(
            tx.send(ZCPacket::new_with_payload(b"late")).await,
            Err(TunnelError::Shutdown)
        ));
        b.get_sink()
            .send(ZCPacket::new_with_payload(b"reply"))
            .await
            .unwrap();
        assert_eq!(
            a.get_stream().next().await.unwrap().unwrap().payload(),
            b"reply"
        );
    }

    #[tokio::test]
    async fn dropping_endpoint_wakes_reader_with_live_sender_clone() {
        let (a, mut b) = Endpoint::pair();
        let tx = a.get_sink();
        let mut rx = b.get_stream();
        let reader = tokio::spawn(async move { rx.next().await });
        tokio::task::yield_now().await;
        drop(a);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), reader)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            tx.try_send(ZCPacket::new_with_payload(b"late")),
            Err(TunnelError::Shutdown)
        ));
    }
}

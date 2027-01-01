//! Socket-scoped native routing capability used by opt-in direct fallback.
use std::{
    future::Future,
    net::Ipv4Addr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures::{Sink, Stream};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::{
    socket::SocketContext,
    tunnel::{SinkItem, SplitTunnel, StreamItem, Tunnel, TunnelError},
};

pub mod policy;

/// A native route lease. Dropping its last owner must queue native cleanup even
/// when the dial future has been cancelled. Only marked fallback sockets use it.
pub struct GatewayRoute {
    source: Ipv4Addr,
    context: SocketContext,
    invalidated: CancellationToken,
    _guard: Box<dyn Send + Sync>,
}

impl GatewayRoute {
    pub fn new(
        source: Ipv4Addr,
        context: SocketContext,
        invalidated: CancellationToken,
        guard: Box<dyn Send + Sync>,
    ) -> Self {
        Self {
            source,
            context,
            invalidated,
            _guard: guard,
        }
    }

    pub fn source(&self) -> Ipv4Addr {
        self.source
    }
    pub fn context(&self) -> &SocketContext {
        &self.context
    }
    pub fn invalidated(&self) -> CancellationToken {
        self.invalidated.clone()
    }
}

// Keep all transport owners in one revocable slot. A cancelled half clears the
// entire slot, so an idle opposite half cannot keep the socket or route alive.
// Drop transports before releasing the route that makes their socket usable.
struct RouteResources {
    reader: Option<Pin<Box<dyn crate::tunnel::ZCPacketStream>>>,
    writer: Option<Pin<Box<dyn crate::tunnel::ZCPacketSink>>>,
    _tunnel: Box<dyn Tunnel>,
    _route: GatewayRoute,
}

type SharedRoute = Arc<Mutex<Option<RouteResources>>>;

struct RouteIo {
    owner: SharedRoute,
    invalidated: CancellationToken,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl RouteIo {
    fn new(owner: SharedRoute, invalidated: CancellationToken) -> Self {
        Self {
            owner,
            cancelled: Box::pin(invalidated.clone().cancelled_owned()),
            invalidated,
        }
    }

    fn invalidate(&self) {
        let resources = self.owner.lock().unwrap().take();
        drop(resources);
    }

    fn poll_invalidated(&mut self, cx: &mut Context<'_>) -> bool {
        // Each half has its own persistent future: replacing it every poll, or
        // sharing a single waiter, would lose one of the two registered wakers.
        if self.invalidated.is_cancelled() || self.cancelled.as_mut().poll(cx).is_ready() {
            self.invalidate();
            true
        } else {
            false
        }
    }
}

struct RouteReader(RouteIo);

impl Stream for RouteReader {
    type Item = StreamItem;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.0.poll_invalidated(cx) {
            return Poll::Ready(None);
        }
        let mut owner = self.0.owner.lock().unwrap();
        match owner
            .as_mut()
            .and_then(|resources| resources.reader.as_mut())
        {
            Some(reader) => reader.as_mut().poll_next(cx),
            None => Poll::Ready(None),
        }
    }
}

impl Drop for RouteReader {
    fn drop(&mut self) {
        if let Some(resources) = self.0.owner.lock().unwrap().as_mut() {
            resources.reader.take();
        }
    }
}

struct RouteWriter(RouteIo);

impl Sink<SinkItem> for RouteWriter {
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.0.poll_invalidated(cx) {
            return Poll::Ready(Err(TunnelError::Shutdown));
        }
        let mut owner = self.0.owner.lock().unwrap();
        match owner
            .as_mut()
            .and_then(|resources| resources.writer.as_mut())
        {
            Some(writer) => writer.as_mut().poll_ready(cx),
            None => Poll::Ready(Err(TunnelError::Shutdown)),
        }
    }

    fn start_send(self: Pin<&mut Self>, packet: SinkItem) -> Result<(), Self::Error> {
        // Sink callers can retain readiness while the native network changes.
        // Recheck here too, before handing even one more packet to the socket.
        if self.0.invalidated.is_cancelled() {
            self.0.invalidate();
            return Err(TunnelError::Shutdown);
        }
        let mut owner = self.0.owner.lock().unwrap();
        match owner
            .as_mut()
            .and_then(|resources| resources.writer.as_mut())
        {
            Some(writer) => writer.as_mut().start_send(packet),
            None => Err(TunnelError::Shutdown),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.0.poll_invalidated(cx) {
            return Poll::Ready(Err(TunnelError::Shutdown));
        }
        let mut owner = self.0.owner.lock().unwrap();
        match owner
            .as_mut()
            .and_then(|resources| resources.writer.as_mut())
        {
            Some(writer) => writer.as_mut().poll_flush(cx),
            None => Poll::Ready(Err(TunnelError::Shutdown)),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.0.poll_invalidated(cx) {
            return Poll::Ready(Err(TunnelError::Shutdown));
        }
        let mut owner = self.0.owner.lock().unwrap();
        match owner
            .as_mut()
            .and_then(|resources| resources.writer.as_mut())
        {
            Some(writer) => writer.as_mut().poll_close(cx),
            None => Poll::Ready(Err(TunnelError::Shutdown)),
        }
    }
}

impl Drop for RouteWriter {
    fn drop(&mut self) {
        if let Some(resources) = self.0.owner.lock().unwrap().as_mut() {
            resources.writer.take();
        }
    }
}

pub(crate) fn wrap_tunnel(tunnel: Box<dyn Tunnel>, route: GatewayRoute) -> Box<dyn Tunnel> {
    let info = tunnel.info();
    let (reader, writer): SplitTunnel = tunnel.split();
    let invalidated = route.invalidated();
    let owner = Arc::new(Mutex::new(Some(RouteResources {
        reader: Some(reader),
        writer: Some(writer),
        _tunnel: tunnel,
        _route: route,
    })));
    let reader = RouteReader(RouteIo::new(owner.clone(), invalidated.clone()));
    let writer = RouteWriter(RouteIo::new(owner, invalidated));
    Box::new(crate::tunnel::wrapper::TunnelWrapper::new(
        reader, writer, info,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::ring::create_ring_tunnel_pair;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Released(Arc<AtomicUsize>);
    impl Drop for Released {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl futures::task::ArcWake for WakeCount {
        fn wake_by_ref(counter: &Arc<Self>) {
            counter.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn invalidation_wakes_pending_reader_and_backpressured_writer() {
        use crate::{
            packet::ZCPacket,
            tunnel::{TunnelError, ring::create_ring_tunnel_pair_with_capacity},
        };
        use std::task::{Context, Poll};

        let dropped = Arc::new(AtomicUsize::new(0));
        let invalidated = CancellationToken::new();
        let route = GatewayRoute::new(
            Ipv4Addr::new(192, 168, 20, 2),
            SocketContext::default().with_socket_mark(Some(1234)),
            invalidated.clone(),
            Box::new(Released(dropped.clone())),
        );
        let (client, _server) = create_ring_tunnel_pair_with_capacity(8);
        let tunnel = wrap_tunnel(client, route);
        let (mut reader, mut writer) = tunnel.split();
        drop(tunnel);

        let reader_wakes = Arc::new(WakeCount::default());
        let reader_waker = futures::task::waker(reader_wakes.clone());
        let mut reader_cx = Context::from_waker(&reader_waker);
        let writer_wakes = Arc::new(WakeCount::default());
        let writer_waker = futures::task::waker(writer_wakes.clone());
        let mut writer_cx = Context::from_waker(&writer_waker);
        assert!(reader.as_mut().poll_next(&mut reader_cx).is_pending());
        let mut backpressured = false;
        for _ in 0..16 {
            match writer.as_mut().poll_ready(&mut writer_cx) {
                Poll::Ready(Ok(())) => writer
                    .as_mut()
                    .start_send(ZCPacket::new_with_payload(b"queued"))
                    .unwrap(),
                Poll::Pending => {
                    backpressured = true;
                    break;
                }
                Poll::Ready(Err(error)) => panic!("live ring writer failed: {error}"),
            }
        }
        assert!(
            backpressured,
            "real ring transport must be full before invalidation"
        );
        let reader_before = reader_wakes.0.load(Ordering::SeqCst);
        let writer_before = writer_wakes.0.load(Ordering::SeqCst);
        invalidated.cancel();
        assert!(
            reader_wakes.0.load(Ordering::SeqCst) > reader_before,
            "invalidation did not wake the pending reader"
        );
        assert!(
            writer_wakes.0.load(Ordering::SeqCst) > writer_before,
            "invalidation did not wake the backpressured writer"
        );
        assert!(matches!(
            reader.as_mut().poll_next(&mut reader_cx),
            Poll::Ready(None)
        ));
        assert!(matches!(
            writer.as_mut().poll_ready(&mut writer_cx),
            Poll::Ready(Err(TunnelError::Shutdown))
        ));
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "held halves must not retain an invalid route"
        );
    }

    #[test]
    fn invalidation_between_ready_and_send_rejects_the_packet() {
        use crate::{packet::ZCPacket, tunnel::TunnelError};

        let dropped = Arc::new(AtomicUsize::new(0));
        let invalidated = CancellationToken::new();
        let route = GatewayRoute::new(
            Ipv4Addr::new(192, 168, 20, 2),
            SocketContext::default().with_socket_mark(Some(1234)),
            invalidated.clone(),
            Box::new(Released(dropped.clone())),
        );
        let (client, server) = create_ring_tunnel_pair();
        let tunnel = wrap_tunnel(client, route);
        let (reader, mut writer) = tunnel.split();
        let (mut server_reader, _server_writer) = server.split();
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        assert!(matches!(
            writer.as_mut().poll_ready(&mut cx),
            Poll::Ready(Ok(()))
        ));
        invalidated.cancel();
        assert!(
            matches!(
                writer
                    .as_mut()
                    .start_send(ZCPacket::new_with_payload(b"too late")),
                Err(TunnelError::Shutdown)
            ),
            "start_send accepted a packet after its route was invalidated"
        );
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "start_send must release the invalid route despite held owners"
        );
        assert!(
            matches!(server_reader.as_mut().poll_next(&mut cx), Poll::Ready(None)),
            "invalidated writer delivered a late packet or retained its transport"
        );
        drop((reader, writer, tunnel));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn invalidation_reclaims_both_native_halves_from_either_side() {
        use crate::{
            packet::ZCPacket,
            tunnel::ring::{RingTunnel, create_ring_socket_pair},
        };

        for observer in ["reader", "ready", "flush", "close"] {
            let dropped = Arc::new(AtomicUsize::new(0));
            let invalidated = CancellationToken::new();
            let route = GatewayRoute::new(
                Ipv4Addr::new(192, 168, 20, 2),
                SocketContext::default().with_socket_mark(Some(1234)),
                invalidated.clone(),
                Box::new(Released(dropped.clone())),
            );
            let (client_socket, server_socket) = create_ring_socket_pair(8);
            let transport = Arc::downgrade(&client_socket);
            let tunnel = wrap_tunnel(Box::new(RingTunnel::new(client_socket, None)), route);
            let (mut reader, mut writer) = tunnel.split();
            let server = RingTunnel::new(server_socket, None);
            let (mut server_reader, mut server_writer) = server.split();
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            assert!(matches!(
                server_writer.as_mut().poll_ready(&mut cx),
                Poll::Ready(Ok(()))
            ));
            server_writer
                .as_mut()
                .start_send(ZCPacket::new_with_payload(b"buffered before cancellation"))
                .unwrap();
            invalidated.cancel();
            let observed = match observer {
                "reader" => matches!(reader.as_mut().poll_next(&mut cx), Poll::Ready(None)),
                "ready" => matches!(
                    writer.as_mut().poll_ready(&mut cx),
                    Poll::Ready(Err(TunnelError::Shutdown))
                ),
                "flush" => matches!(
                    writer.as_mut().poll_flush(&mut cx),
                    Poll::Ready(Err(TunnelError::Shutdown))
                ),
                "close" => matches!(
                    writer.as_mut().poll_close(&mut cx),
                    Poll::Ready(Err(TunnelError::Shutdown))
                ),
                _ => unreachable!(),
            };
            assert!(observed, "{observer} allowed IO after invalidation");
            assert_eq!(
                dropped.load(Ordering::SeqCst),
                1,
                "{observer} retained the invalid route while the opposite half was idle"
            );
            assert!(
                transport.upgrade().is_none(),
                "{observer} retained the original native tunnel while both half objects and wrapper were held"
            );
            assert!(
                matches!(server_reader.as_mut().poll_next(&mut cx), Poll::Ready(None)),
                "{observer} did not drop the native send half"
            );
            assert!(
                matches!(
                    server_writer
                        .as_mut()
                        .start_send(ZCPacket::new_with_payload(b"after")),
                    Err(TunnelError::Shutdown)
                ),
                "{observer} did not drop the native receive half"
            );
            assert!(matches!(
                reader.as_mut().poll_next(&mut cx),
                Poll::Ready(None)
            ));
            assert!(matches!(
                reader.as_mut().poll_next(&mut cx),
                Poll::Ready(None)
            ));
            assert!(matches!(
                writer.as_mut().poll_ready(&mut cx),
                Poll::Ready(Err(TunnelError::Shutdown))
            ));
            assert!(matches!(
                writer.as_mut().poll_flush(&mut cx),
                Poll::Ready(Err(TunnelError::Shutdown))
            ));
            assert!(matches!(
                writer.as_mut().poll_close(&mut cx),
                Poll::Ready(Err(TunnelError::Shutdown))
            ));
            assert!(matches!(
                writer
                    .as_mut()
                    .start_send(ZCPacket::new_with_payload(b"after")),
                Err(TunnelError::Shutdown)
            ));
            drop((tunnel, reader, writer));
            assert_eq!(
                dropped.load(Ordering::SeqCst),
                1,
                "invalid route released more than once"
            );
        }
    }

    #[tokio::test]
    async fn wrapped_ring_preserves_packets_metadata_and_transport_owner() {
        use crate::{
            packet::ZCPacket,
            proto::common::TunnelInfo,
            tunnel::ring::{RingTunnel, create_ring_socket_pair},
        };
        use futures::{SinkExt, StreamExt};
        use tokio::time::{Duration, timeout};

        let dropped = Arc::new(AtomicUsize::new(0));
        let route = GatewayRoute::new(
            Ipv4Addr::new(192, 168, 20, 2),
            SocketContext::default().with_socket_mark(Some(1234)),
            CancellationToken::new(),
            Box::new(Released(dropped.clone())),
        );
        let (client_socket, server_socket) = create_ring_socket_pair(8);
        let transport = Arc::downgrade(&client_socket);
        let info = TunnelInfo {
            tunnel_type: "ring".to_owned(),
            ..Default::default()
        };
        let tunnel = wrap_tunnel(
            Box::new(RingTunnel::new(client_socket, Some(info.clone()))),
            route,
        );
        assert_eq!(tunnel.info(), Some(info.clone()));
        let (mut reader, mut writer) = tunnel.split();
        assert_eq!(tunnel.info(), Some(info));
        let server = RingTunnel::new(server_socket, None);
        let (mut server_reader, mut server_writer) = server.split();
        drop(tunnel);
        assert!(
            transport.upgrade().is_some(),
            "split halves lost the original native tunnel owner"
        );
        timeout(Duration::from_secs(1), async {
            writer
                .send(ZCPacket::new_with_payload(b"outbound\0bytes"))
                .await
                .unwrap();
            assert_eq!(
                server_reader.next().await.unwrap().unwrap().payload(),
                b"outbound\0bytes"
            );
            server_writer
                .send(ZCPacket::new_with_payload(b"inbound\xffbytes"))
                .await
                .unwrap();
            assert_eq!(
                reader.next().await.unwrap().unwrap().payload(),
                b"inbound\xffbytes"
            );
        })
        .await
        .expect("wrapped native ring traffic stalled");
        drop(writer);
        assert!(
            transport.upgrade().is_some(),
            "reader must retain the original transport"
        );
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            0,
            "reader still owns the route"
        );
        drop(reader);
        assert!(
            transport.upgrade().is_none(),
            "last half leaked the original transport"
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn wrapper_container_does_not_outlive_or_leak_its_stream_owners() {
        for split in [false, true] {
            let dropped = Arc::new(AtomicUsize::new(0));
            let route = GatewayRoute::new(
                Ipv4Addr::new(192, 168, 20, 2),
                SocketContext::default().with_socket_mark(Some(1234)),
                CancellationToken::new(),
                Box::new(Released(dropped.clone())),
            );
            let (client, _server) = create_ring_tunnel_pair();
            let tunnel = wrap_tunnel(client, route);
            if split {
                let (reader, writer) = tunnel.split();
                drop(reader);
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                drop(writer);
                assert_eq!(
                    dropped.load(Ordering::SeqCst),
                    1,
                    "empty wrapper retained a released route"
                );
            }
            drop(tunnel);
            assert_eq!(
                dropped.load(Ordering::SeqCst),
                1,
                "unsplit wrapper leaked or released twice"
            );
        }
    }

    #[test]
    fn gateway_route_is_retained_by_both_stream_halves() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let route = GatewayRoute::new(
            Ipv4Addr::new(192, 168, 20, 2),
            SocketContext::default().with_socket_mark(Some(1234)),
            CancellationToken::new(),
            Box::new(Released(dropped.clone())),
        );
        let (client, _server) = create_ring_tunnel_pair();
        let tunnel = wrap_tunnel(client, route);
        let (reader, writer) = tunnel.split();
        drop(tunnel);
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            0,
            "a live stream lost its native route"
        );
        drop(reader);
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            0,
            "writer still owns the route"
        );
        drop(writer);
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "last stream must release exactly once"
        );
    }
}

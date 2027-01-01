//! Byte relay between an accepted source stream and a dialed destination.
//!
//! One `tokio::io::copy_bidirectional` future moves both directions. The
//! policy chosen by the caller decides what a failed response write means and
//! which deadline bounds a relay that stopped making progress. This module
//! records the events of the copy and enforces the deadlines.

use std::{
    future::poll_fn,
    io,
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};

use atomic_shim::AtomicU64;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tracing::debug;

use crate::foundation::time::{Duration, Instant, sleep_until};

/// Bounds the remaining request relay after the source dropped the response.
/// Counted from the drop, so it is an absolute limit, unlike the half-close
/// idle limit of the same length.
pub(crate) const RESPONSE_DROPPED_LIMIT: Duration = Duration::from_secs(60);

/// How long the destination may still take the rest of the request after it
/// has been shut down, while its response is discarded.
pub(crate) const REQUEST_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// After either side sends EOF, a policy with this idle limit ends the relay
/// once neither direction makes progress for this long. A fully open relay
/// has no idle limit.
pub(crate) const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Ends a relay whose request was shut down on the destination and whose
/// response direction makes no progress for this long. It only bounds that
/// state: a request still on its way is not limited by it.
pub(crate) const REQUEST_SHUTDOWN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// What a failed write of the response to the source means.
#[derive(Clone, Copy, Default)]
pub(crate) enum ResponseWriteFailure {
    /// End the relay with the error.
    #[default]
    Abort,
    /// Discard the response and keep relaying the request when the predicate
    /// accepts the error.
    FinishRequestIf(fn(&io::Error) -> bool),
}

/// Deadlines and error handling of one relay.
#[derive(Clone, Copy, Default)]
pub(crate) struct RelayPolicy {
    /// Ends a half-closed relay that makes no progress for this long.
    pub half_close_idle: Option<Duration>,
    /// Ends a relay whose request was shut down on the destination and whose
    /// response direction makes no progress for this long.
    pub request_shutdown_idle: Option<Duration>,
    pub response_write_failure: ResponseWriteFailure,
}

/// Why the relay stopped copying.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RelayEnd {
    /// Both directions reached EOF.
    Eof {
        request_bytes: u64,
        response_bytes: u64,
    },
    /// Neither direction made progress for an idle limit of the policy.
    HalfCloseIdle,
    /// The source dropped the response and the request relay reached its
    /// deadline.
    ResponseDrainExpired { request_shutdown: bool },
}

/// Marks an event that has not happened yet.
const UNSET: u64 = u64::MAX;

/// Events of one relay. They are only recorded while the copy future is
/// polled in this task; atomics keep the relay future `Send`.
struct RelayState {
    policy: RelayPolicy,
    started: Instant,
    half_closed: AtomicBool,
    progressed: AtomicBool,
    /// Elapsed nanoseconds since `started`, or `UNSET`.
    response_dropped: AtomicU64,
    /// Elapsed nanoseconds since `started`, or `UNSET`.
    request_shutdown: AtomicU64,
    /// Response bytes accepted only to keep the copy going.
    discarded_response_bytes: AtomicU64,
}

impl RelayState {
    fn new(policy: RelayPolicy) -> Self {
        Self {
            policy,
            started: Instant::now(),
            half_closed: AtomicBool::new(false),
            progressed: AtomicBool::new(false),
            response_dropped: AtomicU64::new(UNSET),
            request_shutdown: AtomicU64::new(UNSET),
            discarded_response_bytes: AtomicU64::new(0),
        }
    }

    fn record_progress(&self) {
        self.progressed.store(true, Ordering::Relaxed);
    }

    fn record_eof(&self) {
        self.half_closed.store(true, Ordering::Relaxed);
        self.record_progress();
    }

    /// Returns whether any progress was recorded since the last call.
    fn take_progress(&self) -> bool {
        self.progressed.swap(false, Ordering::Relaxed)
    }

    fn mark(&self, event: &AtomicU64) {
        let elapsed = Instant::now().saturating_duration_since(self.started);
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(UNSET - 1);
        let _ = event.compare_exchange(UNSET, nanos, Ordering::Relaxed, Ordering::Relaxed);
    }

    fn instant(&self, event: &AtomicU64) -> Option<Instant> {
        let nanos = event.load(Ordering::Relaxed);
        (nanos != UNSET).then(|| self.started + Duration::from_nanos(nanos))
    }

    fn response_dropped(&self) -> Option<Instant> {
        self.instant(&self.response_dropped)
    }

    fn drop_response(&self) {
        self.mark(&self.response_dropped);
        debug!("source dropped the response, finishing the request");
    }

    fn request_shutdown(&self) -> Option<Instant> {
        self.instant(&self.request_shutdown)
    }

    fn accepts_response_write_failure(&self, err: &io::Error) -> bool {
        match self.policy.response_write_failure {
            ResponseWriteFailure::Abort => false,
            ResponseWriteFailure::FinishRequestIf(accepts) => accepts(err),
        }
    }

    /// Reports the bytes of a response the source no longer reads.
    fn discard_response(&self, len: usize) -> Poll<io::Result<usize>> {
        self.discarded_response_bytes
            .fetch_add(len as u64, Ordering::Relaxed);
        Poll::Ready(Ok(len))
    }

    /// The deadline that currently bounds the relay, if any.
    ///
    /// A dropped response is bounded from the drop: at the latest
    /// `RESPONSE_DROPPED_LIMIT` after it, or `REQUEST_SHUTDOWN_GRACE` after
    /// both the drop and the request shutdown. Otherwise one idle limit
    /// follows the latest progress: from the first EOF, or from the request
    /// shutdown when the policy only sets that one.
    fn deadline(&self, now: Instant, idle_deadline: &mut Option<Instant>) -> Option<Instant> {
        if let Some(dropped) = self.response_dropped() {
            let limit = dropped + RESPONSE_DROPPED_LIMIT;
            return Some(match self.request_shutdown() {
                Some(shutdown) => limit.min(shutdown.max(dropped) + REQUEST_SHUTDOWN_GRACE),
                None => limit,
            });
        }

        let idle = match self.policy.half_close_idle {
            Some(idle) if self.half_closed.load(Ordering::Relaxed) => Some(idle),
            _ => self
                .policy
                .request_shutdown_idle
                .filter(|_| self.request_shutdown().is_some()),
        }?;
        // Progress is only recorded while polling the copy, so the deadline
        // always follows the latest read, write or EOF.
        let progressed = self.take_progress();
        if progressed || idle_deadline.is_none() {
            *idle_deadline = Some(now + idle);
        }
        *idle_deadline
    }
}

/// The peer a stream of a relay is connected to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Source,
    Destination,
}

/// One side of a relay, reporting its reads, writes and EOF.
struct RelayStream<'a, S: ?Sized> {
    inner: &'a mut S,
    state: &'a RelayState,
    side: Side,
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for RelayStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let has_room = buf.remaining() > 0;
        let ret = Pin::new(&mut *this.inner).poll_read(cx, buf);

        if let Poll::Ready(Ok(())) = ret {
            if buf.filled().len() > filled {
                this.state.record_progress();
            } else if has_room {
                this.state.record_eof();
            }
        }
        ret
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for RelayStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.side == Side::Source && this.state.response_dropped().is_some() {
            return this.state.discard_response(buf.len());
        }
        let ret = Pin::new(&mut *this.inner).poll_write(cx, buf);

        // A source that sent its request and closed may still have the rest
        // of it queued. Ending the copy on a failed response write would
        // truncate the request, so the response is discarded and the copy
        // goes on.
        match &ret {
            Poll::Ready(Ok(written)) if *written > 0 => this.state.record_progress(),
            // Tokio turns an accepted zero-length write of a non-empty buffer
            // into a `WriteZero` error outside this stream, so it is
            // classified like one.
            Poll::Ready(Ok(_))
                if this.side == Side::Source
                    && !buf.is_empty()
                    && this.state.accepts_response_write_failure(&io::Error::from(
                        io::ErrorKind::WriteZero,
                    )) =>
            {
                this.state.drop_response();
                return this.state.discard_response(buf.len());
            }
            Poll::Ready(Err(err))
                if this.side == Side::Source && this.state.accepts_response_write_failure(err) =>
            {
                this.state.drop_response();
                return this.state.discard_response(buf.len());
            }
            _ => {}
        }
        ret
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.side == Side::Source && this.state.response_dropped().is_some() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.side == Side::Source && this.state.response_dropped().is_some() {
            return Poll::Ready(Ok(()));
        }
        let ret = Pin::new(&mut *this.inner).poll_shutdown(cx);

        if let Poll::Ready(Ok(())) = ret
            && this.side == Side::Destination
        {
            this.state.mark(&this.state.request_shutdown);
        }
        ret
    }
}

/// Relays bytes between `source` and `destination` until both directions
/// reach EOF, an I/O error ends the copy, or a deadline of `policy` expires.
///
/// After the source dropped the response, only the response is discarded: the
/// request is still relayed and shut down on `destination`.
pub(crate) async fn relay_tcp<S, D>(
    source: &mut S,
    destination: &mut D,
    policy: RelayPolicy,
) -> io::Result<RelayEnd>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    D: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let state = RelayState::new(policy);
    let mut source = RelayStream {
        inner: source,
        state: &state,
        side: Side::Source,
    };
    let mut destination = RelayStream {
        inner: destination,
        state: &state,
        side: Side::Destination,
    };
    let mut copy = pin!(copy_bidirectional(&mut source, &mut destination));
    let mut idle_deadline = None;
    let mut timer = None;
    let mut timer_deadline = None;

    poll_fn(|cx| {
        if let Poll::Ready(ret) = copy.as_mut().poll(cx) {
            return Poll::Ready(ret.map(|(request_bytes, response_bytes)| {
                let discarded = state.discarded_response_bytes.load(Ordering::Relaxed);
                RelayEnd::Eof {
                    request_bytes,
                    response_bytes: response_bytes - discarded,
                }
            }));
        }

        // The copy registered its waker above. The timer only bounds how long
        // it may stay pending, and only one deadline is armed at a time.
        let now = Instant::now();
        let Some(deadline) = state.deadline(now, &mut idle_deadline) else {
            return Poll::Pending;
        };
        let timer = timer.get_or_insert_with(|| Box::pin(sleep_until(deadline)));
        if timer_deadline != Some(deadline) {
            timer.as_mut().reset(deadline);
            timer_deadline = Some(deadline);
        }
        if now < deadline && timer.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }

        Poll::Ready(Ok(match state.response_dropped() {
            Some(dropped) => {
                let request_shutdown = state.request_shutdown().is_some();
                debug!(
                    request_shutdown,
                    elapsed = ?dropped.elapsed(),
                    "closing destination after the response was dropped"
                );
                RelayEnd::ResponseDrainExpired { request_shutdown }
            }
            None => RelayEnd::HalfCloseIdle,
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
        task::JoinHandle,
        time::{sleep, timeout},
    };

    use super::*;

    /// Ends the relay on the first I/O error.
    fn abort_on_error() -> RelayPolicy {
        RelayPolicy::default()
    }

    /// Discards the response after any failed response write.
    fn finish_request() -> RelayPolicy {
        RelayPolicy {
            response_write_failure: ResponseWriteFailure::FinishRequestIf(|_| true),
            ..Default::default()
        }
    }

    /// The policy of the KCP destination.
    fn kcp_policy() -> RelayPolicy {
        RelayPolicy {
            request_shutdown_idle: Some(REQUEST_SHUTDOWN_IDLE_TIMEOUT),
            ..finish_request()
        }
    }

    /// Discards the response only after a `BrokenPipe`.
    fn finish_request_on_broken_pipe() -> RelayPolicy {
        RelayPolicy {
            response_write_failure: ResponseWriteFailure::FinishRequestIf(|err| {
                err.kind() == io::ErrorKind::BrokenPipe
            }),
            ..Default::default()
        }
    }

    /// Runs the relay and reports when it ends.
    fn spawn_relay(
        source: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        dst: DuplexStream,
        policy: RelayPolicy,
    ) -> JoinHandle<Instant> {
        tokio::spawn(async move {
            let (mut source, mut dst) = (source, dst);
            relay_tcp(&mut source, &mut dst, policy).await.unwrap();
            Instant::now()
        })
    }

    /// Runs the relay and reports why it ended.
    fn spawn_relay_end(
        source: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        dst: DuplexStream,
        policy: RelayPolicy,
    ) -> JoinHandle<RelayEnd> {
        tokio::spawn(async move {
            let (mut source, mut dst) = (source, dst);
            relay_tcp(&mut source, &mut dst, policy).await.unwrap()
        })
    }

    /// The write side of a source that no longer reads its response.
    fn dropped_response() -> DuplexStream {
        tokio::io::duplex(64).0
    }

    /// A source that sends `request` and no longer reads its response.
    fn dropped_response_source(
        request: impl AsRef<[u8]> + Send + 'static,
    ) -> impl AsyncRead + AsyncWrite + Unpin + Send + 'static {
        tokio::io::join(Cursor::new(request.as_ref().to_vec()), dropped_response())
    }

    fn request_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Writes a response until the relay closes the destination.
    fn spawn_endless_response(mut writer: WriteHalf<DuplexStream>) {
        tokio::spawn(async move {
            while writer.write_all(&[0x5a; 1024]).await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
        });
    }

    async fn read_request(mut reader: ReadHalf<DuplexStream>) -> Vec<u8> {
        let mut received = Vec::new();
        reader.read_to_end(&mut received).await.unwrap();
        received
    }

    fn assert_ended_at(ended: Instant, expected: Instant) {
        // The drop is noticed on the next response write, at most one write later.
        assert!(
            ended >= expected && ended - expected <= Duration::from_millis(20),
            "relay ended {:?} after the expected time",
            ended.checked_duration_since(expected)
        );
    }

    /// The operation a faulty stream fails.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Read,
        Write,
        ZeroWrite,
        Flush,
        Shutdown,
    }

    /// A duplex stream whose `fault` always fails.
    struct Faulty {
        inner: DuplexStream,
        fault: Fault,
    }

    impl Faulty {
        fn new(inner: DuplexStream, fault: Fault) -> Self {
            Self { inner, fault }
        }

        fn fail(&self) -> io::Error {
            io::Error::other("injected fault")
        }
    }

    impl AsyncRead for Faulty {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.fault == Fault::Read {
                return Poll::Ready(Err(this.fail()));
            }
            Pin::new(&mut this.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Faulty {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.fault == Fault::Write {
                return Poll::Ready(Err(this.fail()));
            }
            if this.fault == Fault::ZeroWrite {
                return Poll::Ready(Ok(0));
            }
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.fault == Fault::Flush {
                return Poll::Ready(Err(this.fail()));
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.fault == Fault::Shutdown {
                return Poll::Ready(Err(this.fail()));
            }
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn half_close_preserves_the_response() {
        let (mut client, mut src) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let request = vec![0x35; 32 * 1024];
        let response = vec![0xa7; 64 * 1024];
        let requester = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let responder = async {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            let (relay, _, _) = tokio::join!(
                relay_tcp(&mut src, &mut dst, finish_request()),
                requester,
                responder
            );
            relay.unwrap();
        })
        .await
        .expect("half-closed relay did not finish");
    }

    #[tokio::test(start_paused = true)]
    async fn default_policy_has_no_deadline_after_a_half_close() {
        let (src_writer, mut source) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let src = tokio::io::join(Cursor::new(b"request".to_vec()), src_writer);
        let relay = spawn_relay(src, dst, abort_on_error());
        assert_eq!(read_request(server_reader).await, b"request");

        sleep(RESPONSE_DROPPED_LIMIT * 10).await;
        assert!(!relay.is_finished());

        server_writer.write_all(b"late response").await.unwrap();
        server_writer.shutdown().await.unwrap();
        let mut response = Vec::new();
        source.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"late response");
        relay.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_idle_ends_the_relay() {
        let (mut client, src) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, _server_writer) = tokio::io::split(server);
        let policy = RelayPolicy {
            half_close_idle: Some(HALF_CLOSE_IDLE_TIMEOUT),
            ..Default::default()
        };
        let relay = spawn_relay_end(src, dst, policy);

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(read_request(server_reader).await, b"request");

        sleep(HALF_CLOSE_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!relay.is_finished());
        assert_eq!(relay.await.unwrap(), RelayEnd::HalfCloseIdle);
    }

    #[tokio::test(start_paused = true)]
    async fn request_shutdown_idle_ends_a_silent_response() {
        let (mut client, src) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, _server_writer) = tokio::io::split(server);
        let relay = spawn_relay_end(src, dst, kcp_policy());

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(read_request(server_reader).await, b"request");

        sleep(REQUEST_SHUTDOWN_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!relay.is_finished());
        assert_eq!(relay.await.unwrap(), RelayEnd::HalfCloseIdle);
    }

    #[tokio::test(start_paused = true)]
    async fn request_shutdown_idle_follows_response_progress() {
        let (mut client, src) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay_end(src, dst, kcp_policy());

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(read_request(server_reader).await, b"request");

        // Each gap stays below the limit while the response spans five limits.
        let gap = REQUEST_SHUTDOWN_IDLE_TIMEOUT - Duration::from_secs(1);
        for chunk in 0..5u8 {
            sleep(gap).await;
            server_writer.write_all(&[chunk; 256]).await.unwrap();
            let mut received = [0; 256];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, [chunk; 256]);
        }

        sleep(REQUEST_SHUTDOWN_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!relay.is_finished());
        assert_eq!(relay.await.unwrap(), RelayEnd::HalfCloseIdle);
    }

    #[tokio::test(start_paused = true)]
    async fn request_shutdown_idle_waits_for_the_request_shutdown() {
        let (mut client, src) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay_end(src, dst, kcp_policy());
        let target = tokio::spawn(read_request(server_reader));

        // The destination closes its side while the request is still on its way.
        client.write_all(b"request").await.unwrap();
        server_writer.shutdown().await.unwrap();
        sleep(REQUEST_SHUTDOWN_IDLE_TIMEOUT * 10).await;
        assert!(!relay.is_finished());

        client.shutdown().await.unwrap();
        assert_eq!(target.await.unwrap(), b"request");
        assert_eq!(
            relay.await.unwrap(),
            RelayEnd::Eof {
                request_bytes: b"request".len() as u64,
                response_bytes: 0,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_response_delivers_the_request_to_a_blocked_writer() {
        // The destination answers before it reads, and keeps its side open.
        let request = request_bytes(256 * 1024);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay(dropped_response_source(request.clone()), dst, kcp_policy());
        server_writer.write_all(&[0; 64 * 1024]).await.unwrap();
        let received = read_request(server_reader).await;
        let request_shutdown = Instant::now();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );

        assert_ended_at(
            relay.await.unwrap(),
            request_shutdown + REQUEST_SHUTDOWN_GRACE,
        );
        drop(server_writer);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_response_finishes_with_an_endless_response() {
        let request = request_bytes(256 * 1024);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, server_writer) = tokio::io::split(server);
        let started = Instant::now();
        let relay = spawn_relay(
            dropped_response_source(request.clone()),
            dst,
            finish_request(),
        );
        spawn_endless_response(server_writer);
        let received = read_request(server_reader).await;
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );

        let ended = relay.await.unwrap();
        assert_ended_at(ended, started + REQUEST_SHUTDOWN_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn continuously_readable_response_cannot_starve_the_deadline() {
        for (request_shutdown, limit) in [
            (true, REQUEST_SHUTDOWN_GRACE),
            (false, RESPONSE_DROPPED_LIMIT),
        ] {
            let (mut client, request) = tokio::io::duplex(64);
            if request_shutdown {
                client.shutdown().await.unwrap();
            }
            let mut source = tokio::io::join(request, dropped_response());
            let mut dst = tokio::io::join(tokio::io::repeat(0x5a), tokio::io::sink());
            let mut relay = pin!(relay_tcp(&mut source, &mut dst, finish_request()));
            tokio::task::yield_now().await;
            assert!(futures::poll!(&mut relay).is_pending());
            tokio::time::advance(limit).await;
            assert!(matches!(
                futures::poll!(&mut relay),
                Poll::Ready(Ok(RelayEnd::ResponseDrainExpired { request_shutdown: ended }))
                    if ended == request_shutdown
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn response_dropped_after_request_shutdown_gets_the_grace() {
        let (src_writer, mut source) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, server_writer) = tokio::io::split(server);
        let src = tokio::io::join(Cursor::new(b"request".to_vec()), src_writer);
        let relay = spawn_relay(src, dst, finish_request());
        assert_eq!(read_request(server_reader).await, b"request");
        spawn_endless_response(server_writer);

        // A long download: the source reads the response for a while, then drops it.
        let reading = Instant::now() + Duration::from_secs(30);
        let mut buf = [0; 1024];
        while Instant::now() < reading {
            assert_ne!(source.read(&mut buf).await.unwrap(), 0);
        }
        drop(source);
        let dropped = Instant::now();

        assert_ended_at(relay.await.unwrap(), dropped + REQUEST_SHUTDOWN_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn late_request_shutdown_is_capped_by_the_limit() {
        let request = request_bytes(64 * 1024);
        let (mut client, src_reader) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, server_writer) = tokio::io::split(server);
        let started = Instant::now();
        let src = tokio::io::join(src_reader, dropped_response());
        let relay = spawn_relay(src, dst, finish_request());
        spawn_endless_response(server_writer);
        let target = tokio::spawn(read_request(server_reader));

        client.write_all(&request[..1024]).await.unwrap();
        sleep(RESPONSE_DROPPED_LIMIT - Duration::from_secs(2)).await;
        client.write_all(&request[1024..]).await.unwrap();
        client.shutdown().await.unwrap();

        // The grace would end at 63 s; the limit counted from the drop wins.
        assert_ended_at(relay.await.unwrap(), started + RESPONSE_DROPPED_LIMIT);
        let received = target.await.unwrap();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_request_is_capped_by_the_limit() {
        // The destination keeps answering but never reads the request.
        let (dst, server) = tokio::io::duplex(64);
        let (_server_reader, server_writer) = tokio::io::split(server);
        let started = Instant::now();
        let relay = spawn_relay(
            dropped_response_source(request_bytes(1024 * 1024)),
            dst,
            finish_request(),
        );
        spawn_endless_response(server_writer);

        sleep(RESPONSE_DROPPED_LIMIT - Duration::from_millis(1)).await;
        assert!(!relay.is_finished());
        assert_ended_at(relay.await.unwrap(), started + RESPONSE_DROPPED_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn destination_close_ends_the_relay_before_the_grace() {
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay(dropped_response_source(b"request"), dst, finish_request());
        server_writer.write_all(b"response").await.unwrap();
        assert_eq!(read_request(server_reader).await, b"request");

        sleep(Duration::from_secs(1)).await;
        server_writer.shutdown().await.unwrap();
        let closed = Instant::now();
        assert_eq!(relay.await.unwrap(), closed);
    }

    #[tokio::test(start_paused = true)]
    async fn destination_close_still_receives_the_rest_of_the_request() {
        let request = request_bytes(64 * 1024);
        let (mut client, src_reader) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let src = tokio::io::join(src_reader, dropped_response());
        let relay = spawn_relay(src, dst, finish_request());
        let target = tokio::spawn(read_request(server_reader));

        // The destination answers and closes its side before the request ends.
        server_writer.write_all(b"response").await.unwrap();
        server_writer.shutdown().await.unwrap();
        client.write_all(&request[..1024]).await.unwrap();
        sleep(Duration::from_secs(10)).await;
        client.write_all(&request[1024..]).await.unwrap();
        client.shutdown().await.unwrap();

        relay.await.unwrap();
        let received = target.await.unwrap();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );
    }

    #[tokio::test]
    async fn response_bytes_exclude_the_discarded_response() {
        let request = request_bytes(4 * 1024);
        let delivered = vec![0x11; 4 * 1024];
        let discarded = vec![0x22; 4 * 1024];
        let (mut client, src_writer) = tokio::io::duplex(64);
        let (dst, mut server) = tokio::io::duplex(64);
        let src = tokio::io::join(Cursor::new(request.clone()), src_writer);
        let relay = spawn_relay_end(src, dst, finish_request_on_broken_pipe());

        server.write_all(&delivered).await.unwrap();
        let mut received = vec![0; delivered.len()];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(received, delivered);

        // The source stops reading, so the rest of the response is absorbed.
        drop(client);
        server.write_all(&discarded).await.unwrap();
        let mut forwarded = Vec::new();
        server.read_to_end(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, request);
        server.shutdown().await.unwrap();

        assert_eq!(
            relay.await.unwrap(),
            RelayEnd::Eof {
                request_bytes: request.len() as u64,
                response_bytes: delivered.len() as u64,
            }
        );
    }

    #[tokio::test]
    async fn default_policy_aborts_on_a_failed_response_write() {
        let (mut dst, mut server) = tokio::io::duplex(64);
        let mut src = dropped_response_source(b"request");
        let relay =
            tokio::spawn(async move { relay_tcp(&mut src, &mut dst, abort_on_error()).await });

        server.write_all(b"response").await.unwrap();
        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_zero_length_response_write_follows_the_policy() {
        let request = request_bytes(64 * 1024);
        let (_source, src_writer) = tokio::io::duplex(64);
        let (dst, mut server) = tokio::io::duplex(64);
        let src = tokio::io::join(
            Cursor::new(request.clone()),
            Faulty::new(src_writer, Fault::ZeroWrite),
        );
        let relay = spawn_relay_end(src, dst, finish_request());

        // The destination answers before it reads the request.
        server.write_all(b"response").await.unwrap();
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );
        server.shutdown().await.unwrap();
        assert_eq!(
            relay.await.unwrap(),
            RelayEnd::Eof {
                request_bytes: request.len() as u64,
                response_bytes: 0,
            }
        );
    }

    #[tokio::test]
    async fn a_zero_length_response_write_aborts_unless_the_policy_accepts_it() {
        for policy in [abort_on_error(), finish_request_on_broken_pipe()] {
            let (_source, src_writer) = tokio::io::duplex(64);
            let (mut dst, mut server) = tokio::io::duplex(64);
            let mut src = tokio::io::join(
                Cursor::new(b"request".to_vec()),
                Faulty::new(src_writer, Fault::ZeroWrite),
            );
            let relay = tokio::spawn(async move { relay_tcp(&mut src, &mut dst, policy).await });

            server.write_all(b"response").await.unwrap();
            let err = relay.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        }
    }

    #[tokio::test]
    async fn a_rejected_response_write_error_aborts() {
        let (_source, src_writer) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let mut src = tokio::io::join(
            Cursor::new(b"request".to_vec()),
            Faulty::new(src_writer, Fault::Write),
        );
        let relay = tokio::spawn(async move {
            relay_tcp(&mut src, &mut dst, finish_request_on_broken_pipe()).await
        });

        server.write_all(b"response").await.unwrap();
        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn request_read_error_ends_the_relay() {
        let (_client, source) = tokio::io::duplex(64);
        let (dst, _server) = tokio::io::duplex(64);
        let (mut src, mut dst) = (Faulty::new(source, Fault::Read), dst);

        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn response_read_error_ends_the_relay() {
        let (_client, source) = tokio::io::duplex(64);
        let (dst, _server) = tokio::io::duplex(64);
        let (mut src, mut dst) = (source, Faulty::new(dst, Fault::Read));

        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn request_write_error_ends_the_relay() {
        let (mut client, mut source) = tokio::io::duplex(64);
        let (dst, _server) = tokio::io::duplex(64);
        let mut dst = Faulty::new(dst, Fault::Write);
        let relay =
            tokio::spawn(async move { relay_tcp(&mut source, &mut dst, finish_request()).await });

        client.write_all(b"request").await.unwrap();
        let err = relay.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn request_flush_error_ends_the_relay() {
        let (_source, src_writer) = tokio::io::duplex(64);
        let (dst, _server) = tokio::io::duplex(64);
        let mut src = tokio::io::join(Cursor::new(b"request".to_vec()), src_writer);
        let mut dst = Faulty::new(dst, Fault::Flush);

        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn request_shutdown_error_ends_the_relay() {
        let (_source, src_writer) = tokio::io::duplex(64);
        let (dst, _server) = tokio::io::duplex(64);
        let mut src = tokio::io::join(Cursor::new(b"request".to_vec()), src_writer);
        let mut dst = Faulty::new(dst, Fault::Shutdown);

        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn response_flush_error_ends_the_relay() {
        let (_client, source) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let mut src = Faulty::new(source, Fault::Flush);

        server.shutdown().await.unwrap();
        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn response_shutdown_error_ends_the_relay() {
        let (_client, source) = tokio::io::duplex(64);
        let (mut dst, mut server) = tokio::io::duplex(64);
        let mut src = Faulty::new(source, Fault::Shutdown);

        server.shutdown().await.unwrap();
        let err = relay_tcp(&mut src, &mut dst, finish_request())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }
}

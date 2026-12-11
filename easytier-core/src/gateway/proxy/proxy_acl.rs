use std::{sync::Arc, time::Duration};

use easytier_proto::acl::{Action, ChainType};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    time::Instant,
};
use tokio_util::io::InspectReader;

use crate::peers::acl::{filter::AclFilter, processor::PacketInfo};

#[derive(Clone)]
pub struct ProxyAclHandler {
    pub acl_filter: Arc<AclFilter>,
    pub packet_info: PacketInfo,
    pub chain_type: ChainType,
}

impl ProxyAclHandler {
    pub fn handle_packet(&self, buf: &[u8]) -> anyhow::Result<()> {
        self.handle_packet_size(buf.len())
    }

    pub fn handle_packet_size(&self, packet_size: usize) -> anyhow::Result<()> {
        let mut packet_info = self.packet_info.clone();
        packet_info.packet_size = packet_size;
        let processor = self.acl_filter.get_processor();
        let ret = processor.process_packet(&packet_info, self.chain_type);
        self.acl_filter
            .handle_acl_result(&ret, &packet_info, self.chain_type, &processor);
        if !matches!(ret.action, Action::Allow) {
            anyhow::bail!("acl denied");
        }

        Ok(())
    }

    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
    ) -> anyhow::Result<()> {
        let (src_reader, src_writer) = tokio::io::split(src);
        let src_reader = InspectReader::new(src_reader, |buf| {
            let _ = self.handle_packet(buf);
        });
        let mut src = tokio::io::join(src_reader, src_writer);

        copy_bidirectional(&mut src, &mut dst).await?;
        Ok(())
    }

    /// Like `copy_bidirection_with_acl`, but keeps forwarding the request to
    /// `dst` after `src` stops accepting the response.
    pub async fn copy_bidirection_with_acl_finishing_request(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        dst: impl AsyncRead + AsyncWrite + Unpin,
    ) -> anyhow::Result<()> {
        let (src_reader, src_writer) = tokio::io::split(src);
        let src_reader = InspectReader::new(src_reader, |buf| {
            let _ = self.handle_packet(buf);
        });

        copy_finishing_request(src_reader, src_writer, dst).await?;
        Ok(())
    }
}

/// Bounds the remaining request relay after the source dropped the response.
/// Counted from the drop, so it is an absolute limit, unlike the SOCKS5
/// half-close idle limit of the same length.
pub(crate) const RESPONSE_DROPPED_LIMIT: Duration = Duration::from_secs(60);

/// How long the destination may still take the rest of the request after it
/// has been shut down, while its response is discarded.
pub(crate) const REQUEST_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Relays the source halves and `dst` like `copy_bidirectional`. If writing
/// the response to the source fails, the response is discarded while the
/// request is still relayed and shut down on `dst`. The relay then ends when
/// `dst` closes its side, or at the latest `REQUEST_SHUTDOWN_GRACE` after both
/// the drop and the request shutdown, and never after `RESPONSE_DROPPED_LIMIT`.
async fn copy_finishing_request(
    mut src_reader: impl AsyncRead + Unpin,
    mut src_writer: impl AsyncWrite + Unpin,
    dst: impl AsyncRead + AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let (mut dst_reader, mut dst_writer) = tokio::io::split(dst);
    let request = async {
        tokio::io::copy(&mut src_reader, &mut dst_writer).await?;
        dst_writer.shutdown().await?;
        Ok::<_, std::io::Error>(Instant::now())
    };
    tokio::pin!(request);
    let mut request_shutdown = None;

    // Normal relay. Only a failed response write leaves it early; read and
    // request errors still end the whole relay.
    let response_dropped = {
        let response = async {
            let mut buf = vec![0; 8 * 1024];
            loop {
                let len = dst_reader.read(&mut buf).await?;
                if len == 0 {
                    src_writer.shutdown().await?;
                    return Ok::<_, std::io::Error>(false);
                }
                if src_writer.write_all(&buf[..len]).await.is_err() {
                    return Ok(true);
                }
            }
        };
        tokio::pin!(response);
        loop {
            tokio::select! {
                ret = &mut request, if request_shutdown.is_none() => {
                    request_shutdown = Some(ret?);
                }
                ret = &mut response => break ret?,
            }
        }
    };
    if !response_dropped {
        if request_shutdown.is_none() {
            (&mut request).await?;
        }
        return Ok(());
    }

    // Keep reading so a destination that answers before reading the rest of
    // the request is not blocked by its own response.
    let dropped_at = Instant::now();
    let limit = dropped_at + RESPONSE_DROPPED_LIMIT;
    let deadline = |shutdown: Instant| limit.min(shutdown.max(dropped_at) + REQUEST_SHUTDOWN_GRACE);
    let expiry = tokio::time::sleep_until(request_shutdown.map_or(limit, deadline));
    tokio::pin!(expiry);
    let mut buf = vec![0; 8 * 1024];
    let mut response_eof = false;
    loop {
        tokio::select! {
            ret = &mut request, if request_shutdown.is_none() => {
                let shutdown = ret?;
                request_shutdown = Some(shutdown);
                if response_eof {
                    return Ok(());
                }
                expiry.as_mut().reset(deadline(shutdown));
            }
            ret = dst_reader.read(&mut buf), if !response_eof => {
                if ret? == 0 {
                    response_eof = true;
                    if request_shutdown.is_some() {
                        return Ok(());
                    }
                }
            }
            _ = &mut expiry => {
                tracing::debug!(
                    request_shutdown = request_shutdown.is_some(),
                    elapsed = ?dropped_at.elapsed(),
                    "closing destination after the response was dropped"
                );
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tokio::{
        io::{DuplexStream, ReadHalf, WriteHalf},
        task::JoinHandle,
        time::{sleep, timeout},
    };

    use super::*;

    /// Runs the relay and reports when it ends.
    fn spawn_relay(
        src_reader: impl AsyncRead + Unpin + Send + 'static,
        src_writer: impl AsyncWrite + Unpin + Send + 'static,
        dst: DuplexStream,
    ) -> JoinHandle<Instant> {
        tokio::spawn(async move {
            copy_finishing_request(src_reader, src_writer, dst)
                .await
                .unwrap();
            Instant::now()
        })
    }

    /// A source that no longer reads its response.
    fn dropped_response() -> DuplexStream {
        tokio::io::duplex(64).0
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

    #[tokio::test]
    async fn half_close_preserves_the_response() {
        let (mut client, src) = tokio::io::duplex(64);
        let (dst, mut server) = tokio::io::duplex(64);
        let (src_reader, src_writer) = tokio::io::split(src);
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
                copy_finishing_request(src_reader, src_writer, dst),
                requester,
                responder
            );
            relay.unwrap();
        })
        .await
        .expect("half-closed relay did not finish");
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_without_a_dropped_response_has_no_deadline() {
        let (src_writer, mut source) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay(Cursor::new(b"request".to_vec()), src_writer, dst);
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
    async fn dropped_response_delivers_the_request_to_a_blocked_writer() {
        // The destination answers before it reads, and keeps its side open.
        let request = request_bytes(256 * 1024);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, mut server_writer) = tokio::io::split(server);
        let relay = spawn_relay(Cursor::new(request.clone()), dropped_response(), dst);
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
        let relay = spawn_relay(Cursor::new(request.clone()), dropped_response(), dst);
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
    async fn response_dropped_after_request_shutdown_gets_the_grace() {
        let (src_writer, mut source) = tokio::io::duplex(64);
        let (dst, server) = tokio::io::duplex(64);
        let (server_reader, server_writer) = tokio::io::split(server);
        let relay = spawn_relay(Cursor::new(b"request".to_vec()), src_writer, dst);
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
        let relay = spawn_relay(src_reader, dropped_response(), dst);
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
            Cursor::new(request_bytes(1024 * 1024)),
            dropped_response(),
            dst,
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
        let relay = spawn_relay(Cursor::new(b"request".to_vec()), dropped_response(), dst);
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
        let relay = spawn_relay(src_reader, dropped_response(), dst);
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
}

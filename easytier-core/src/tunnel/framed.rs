use std::{
    any::Any,
    collections::VecDeque,
    io::IoSlice,
    pin::Pin,
    task::{Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{Sink, Stream};
use pin_project_lite::pin_project;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::{poll_read_buf, poll_write_buf};
use zerocopy::FromBytes as _;

use crate::{
    packet::{
        PEER_MANAGER_HEADER_SIZE, TCP_TUNNEL_HEADER_SIZE, TCPTunnelHeader, ZCPacket, ZCPacketType,
    },
    tunnel::{SinkError, SinkItem, StreamItem, TunnelError},
};

pub const TCP_MTU_BYTES: usize = 2000;
const SMALL_READ_SIZE: usize = 512;

pub fn reserve_buf(buf: &mut BytesMut, min_size: usize, max_size: usize) {
    if buf.capacity() < min_size {
        buf.reserve(max_size);
    }
}

pin_project! {
    pub struct FramedReader<R> {
        #[pin]
        reader: R,
        buf: BytesMut,
        max_packet_size: usize,
        _associate_data: Option<Box<dyn Any + Send + 'static>>,
        error: Option<TunnelError>,
    }
}

impl<R> FramedReader<R> {
    pub fn new(reader: R, max_packet_size: usize) -> Self {
        Self::new_with_associate_data(reader, max_packet_size, None)
    }

    pub fn new_with_associate_data(
        reader: R,
        max_packet_size: usize,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            reader,
            buf: BytesMut::new(),
            max_packet_size,
            _associate_data: associate_data,
            error: None,
        }
    }

    pub fn extract_one_packet(
        buf: &mut BytesMut,
        max_packet_size: usize,
    ) -> Option<Result<ZCPacket, TunnelError>> {
        if buf.len() < TCP_TUNNEL_HEADER_SIZE {
            return None;
        }

        let header = TCPTunnelHeader::ref_from_prefix(&buf[..]).unwrap();
        let body_len = header.len.get() as usize;
        if body_len > max_packet_size {
            return Some(Err(TunnelError::InvalidPacket("body too long".to_owned())));
        }

        if body_len < PEER_MANAGER_HEADER_SIZE {
            return Some(Err(TunnelError::InvalidPacket("body too short".to_owned())));
        }

        if buf.len() < TCP_TUNNEL_HEADER_SIZE + body_len {
            return None;
        }

        let packet_buf = buf.split_to(TCP_TUNNEL_HEADER_SIZE + body_len);
        // Keep read-ahead space across brief gaps until a small frame drains the buffer.
        if packet_buf.len() <= SMALL_READ_SIZE && buf.is_empty() && buf.capacity() > SMALL_READ_SIZE
        {
            *buf = BytesMut::new();
        }
        Some(Ok(ZCPacket::new_from_buf(packet_buf, ZCPacketType::TCP)))
    }
}

impl<R> Stream for FramedReader<R>
where
    R: AsyncRead + Send + 'static + Unpin,
{
    type Item = StreamItem;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let mut this = self.project();

        loop {
            if let Some(error) = this.error.as_ref() {
                tracing::warn!("poll_next on a failed FramedReader, {:?}", error);
                return Poll::Ready(None);
            }

            if let Some(packet) = Self::extract_one_packet(this.buf, *this.max_packet_size) {
                if let Err(TunnelError::InvalidPacket(msg)) = packet.as_ref() {
                    this.error.replace(TunnelError::InvalidPacket(msg.clone()));
                }
                return Poll::Ready(Some(packet));
            }

            // A complete header here has already passed extract_one_packet's
            // length checks. Leave room for read-ahead on busy connections.
            let needed = TCPTunnelHeader::ref_from_prefix(this.buf.as_ref())
                .map_or(SMALL_READ_SIZE, |header| {
                    TCP_TUNNEL_HEADER_SIZE + header.len.get() as usize
                });
            if this.buf.capacity() < needed {
                let target = if needed > SMALL_READ_SIZE {
                    needed.saturating_mul(2)
                } else {
                    SMALL_READ_SIZE
                };
                this.buf.reserve(target - this.buf.len());
            }

            match poll_read_buf(this.reader.as_mut(), cx, this.buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => return Poll::Ready(None),
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Some(Err(TunnelError::IOError(error))));
                }
            }
        }
    }
}

pub trait ZCPacketToBytes {
    fn zcpacket_into_bytes(&self, zc_packet: ZCPacket) -> Result<Bytes, TunnelError>;
}

pub struct TcpZCPacketToBytes;

impl ZCPacketToBytes for TcpZCPacketToBytes {
    fn zcpacket_into_bytes(&self, item: ZCPacket) -> Result<Bytes, TunnelError> {
        let mut item = item.convert_type(ZCPacketType::TCP);

        let tcp_len = PEER_MANAGER_HEADER_SIZE + item.payload_len();
        let Some(header) = item.mut_tcp_tunnel_header() else {
            return Err(TunnelError::InvalidPacket("packet too short".to_owned()));
        };
        header.len.set(tcp_len.try_into().unwrap());

        Ok(item.into_bytes())
    }
}

struct SendBufs {
    bufs: VecDeque<Bytes>,
}

impl SendBufs {
    fn new() -> Self {
        Self {
            bufs: VecDeque::new(),
        }
    }

    fn len(&self) -> usize {
        self.bufs.len()
    }

    fn push(&mut self, buf: Bytes) {
        debug_assert!(buf.has_remaining());
        self.bufs.push_back(buf);
    }
}

impl Buf for SendBufs {
    fn remaining(&self) -> usize {
        self.bufs.iter().map(Buf::remaining).sum()
    }

    fn chunk(&self) -> &[u8] {
        self.bufs.front().map(Buf::chunk).unwrap_or_default()
    }

    fn advance(&mut self, mut cnt: usize) {
        while cnt > 0 {
            let Some(front) = self.bufs.front_mut() else {
                return;
            };
            let rem = front.remaining();
            if rem > cnt {
                front.advance(cnt);
                return;
            }
            front.advance(rem);
            cnt -= rem;
            self.bufs.pop_front();
        }
    }

    fn chunks_vectored<'a>(&'a self, dst: &mut [IoSlice<'a>]) -> usize {
        if dst.is_empty() {
            return 0;
        }

        let mut count = 0;
        for buf in &self.bufs {
            count += buf.chunks_vectored(&mut dst[count..]);
            if count == dst.len() {
                break;
            }
        }
        count
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        match self.bufs.front_mut() {
            Some(front) if front.remaining() == len => {
                let bytes = front.copy_to_bytes(len);
                self.bufs.pop_front();
                bytes
            }
            Some(front) if front.remaining() > len => front.copy_to_bytes(len),
            _ => {
                assert!(len <= self.remaining(), "len greater than remaining");
                let mut bytes = BytesMut::with_capacity(len);
                bytes.put(self.take(len));
                bytes.freeze()
            }
        }
    }
}

pin_project! {
    pub struct FramedWriter<W, C> {
        #[pin]
        writer: W,
        sending_bufs: SendBufs,
        _associate_data: Option<Box<dyn Any + Send + 'static>>,
        converter: C,
    }
}

impl<W, C> FramedWriter<W, C> {
    fn max_buffer_count(&self) -> usize {
        64
    }
}

impl<W> FramedWriter<W, TcpZCPacketToBytes> {
    pub fn new(writer: W) -> Self {
        Self::new_with_associate_data(writer, None)
    }

    pub fn new_with_associate_data(
        writer: W,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            writer,
            sending_bufs: SendBufs::new(),
            _associate_data: associate_data,
            converter: TcpZCPacketToBytes,
        }
    }
}

impl<W, C: ZCPacketToBytes + Send + 'static> FramedWriter<W, C> {
    pub fn new_with_converter(writer: W, converter: C) -> Self {
        Self::new_with_converter_and_associate_data(writer, converter, None)
    }

    pub fn new_with_converter_and_associate_data(
        writer: W,
        converter: C,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            writer,
            sending_bufs: SendBufs::new(),
            _associate_data: associate_data,
            converter,
        }
    }
}

impl<W, C> Sink<SinkItem> for FramedWriter<W, C>
where
    W: AsyncWrite + Send + 'static,
    C: ZCPacketToBytes + Send + 'static,
{
    type Error = SinkError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let max_buffer_count = self.max_buffer_count();
        if self.sending_bufs.len() >= max_buffer_count {
            self.as_mut().poll_flush(cx)
        } else {
            tracing::trace!(bufs_cnt = self.sending_bufs.len(), "ready to send");
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(self: Pin<&mut Self>, item: SinkItem) -> Result<(), Self::Error> {
        let this = self.project();
        this.sending_bufs
            .push(this.converter.zcpacket_into_bytes(item)?);
        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let mut this = self.project();
        let mut remaining = this.sending_bufs.remaining();
        while remaining != 0 {
            let n = ready!(poll_write_buf(this.writer.as_mut(), cx, this.sending_bufs))?;
            if n == 0 {
                return Poll::Ready(Err(TunnelError::IOError(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write frame to transport",
                ))));
            }
            remaining -= n;
        }

        tracing::trace!(?remaining, "flushed");
        ready!(this.writer.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.project().writer.poll_shutdown(cx))?;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use futures::{FutureExt, StreamExt};
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn fragmented_max_frame_followed_by_small_frame() {
        let (mut tx, rx) = tokio::io::duplex(8192);
        let mut reader = FramedReader::new(rx, TCP_MTU_BYTES);
        let header = (TCP_MTU_BYTES as u32).to_le_bytes();
        tx.write_all(&header[..2]).await.unwrap();
        assert!(reader.next().now_or_never().is_none());
        assert!(reader.buf.capacity() <= SMALL_READ_SIZE);
        tx.write_all(&header[2..]).await.unwrap();
        tx.write_all(&[0; TCP_MTU_BYTES - 1]).await.unwrap();
        assert!(reader.next().now_or_never().is_none());
        tx.write_all(&[42]).await.unwrap();
        tx.write_u32_le(PEER_MANAGER_HEADER_SIZE as u32)
            .await
            .unwrap();
        tx.write_all(&[0; PEER_MANAGER_HEADER_SIZE]).await.unwrap();
        let first = reader.next().await.unwrap().unwrap();
        assert!(reader.next().await.unwrap().unwrap().payload().is_empty());
        assert!(reader.next().now_or_never().is_none());
        assert!(reader.buf.capacity() <= SMALL_READ_SIZE);
        assert_eq!(first.payload().last(), Some(&42));
    }

    #[tokio::test]
    async fn large_tail_survives_pending_until_small_frame_drains_buffer() {
        let (mut tx, rx) = tokio::io::duplex(4096);
        let mut reader = FramedReader::new(rx, TCP_MTU_BYTES);
        tx.write_u32_le(1500).await.unwrap();
        tx.write_all(&[0; 1500]).await.unwrap();
        reader.next().await.unwrap().unwrap();
        assert!(reader.next().now_or_never().is_none());
        assert!(reader.buf.capacity() > SMALL_READ_SIZE);

        const BODY_SIZE: usize = SMALL_READ_SIZE - TCP_TUNNEL_HEADER_SIZE;
        tx.write_u32_le(BODY_SIZE as u32).await.unwrap();
        tx.write_all(&[0; BODY_SIZE]).await.unwrap();
        reader.next().await.unwrap().unwrap();
        assert!(reader.buf.capacity() <= SMALL_READ_SIZE);
    }

    #[tokio::test]
    async fn oversized_frame_fails_before_growing_buffer() {
        let mut reader = FramedReader::new(&b"\xff\xff\xff\xff"[..], TCP_MTU_BYTES);
        assert!(matches!(
            reader.next().await,
            Some(Err(TunnelError::InvalidPacket(_)))
        ));
        assert!(reader.buf.capacity() <= SMALL_READ_SIZE);
        assert!(reader.next().await.is_none());
    }

    #[test]
    fn framed_reader_rejects_short_peer_manager_body() {
        let mut buf = BytesMut::new();
        buf.put_u32_le((PEER_MANAGER_HEADER_SIZE - 1) as u32);
        buf.resize(TCP_TUNNEL_HEADER_SIZE + PEER_MANAGER_HEADER_SIZE - 1, 0);

        let ret = FramedReader::<tokio::io::Empty>::extract_one_packet(&mut buf, 2000);

        assert!(matches!(
            ret,
            Some(Err(TunnelError::InvalidPacket(msg))) if msg == "body too short"
        ));
    }

    #[test]
    fn send_bufs_exposes_all_queued_buffers_for_vectored_write() {
        let mut bufs = SendBufs::new();
        bufs.push(Bytes::from_static(b"abc"));
        bufs.push(Bytes::from_static(b"defg"));

        let mut slices = [IoSlice::new(&[]); 4];
        let count = bufs.chunks_vectored(&mut slices);

        assert_eq!(count, 2);
        assert_eq!(&*slices[0], b"abc");
        assert_eq!(&*slices[1], b"defg");
    }
}

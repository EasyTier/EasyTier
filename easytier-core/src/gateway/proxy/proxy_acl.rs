use std::sync::Arc;

use easytier_proto::acl::{Action, ChainType};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::InspectReader;

use crate::{
    gateway::relay::{RelayPolicy, relay_tcp},
    peers::acl::{filter::AclFilter, processor::PacketInfo},
};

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

    /// Relays the request and the response between `src` and `dst`. The
    /// request read side is inspected by the ACL; `policy` decides when the
    /// relay ends.
    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
        policy: RelayPolicy,
    ) -> anyhow::Result<()> {
        let (src_reader, src_writer) = tokio::io::split(src);
        let src_reader = InspectReader::new(src_reader, |buf| {
            let _ = self.handle_packet(buf);
        });
        let mut src = tokio::io::join(src_reader, src_writer);

        relay_tcp(&mut src, &mut dst, policy).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use easytier_proto::acl::Protocol;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::gateway::relay::{REQUEST_SHUTDOWN_IDLE_TIMEOUT, ResponseWriteFailure};

    fn handler() -> ProxyAclHandler {
        ProxyAclHandler {
            acl_filter: Arc::new(AclFilter::new()),
            packet_info: PacketInfo {
                src_ip: "10.0.0.1".parse().unwrap(),
                dst_ip: "10.0.0.2".parse().unwrap(),
                src_port: Some(1234),
                dst_port: Some(80),
                protocol: Protocol::Tcp,
                packet_size: 0,
                src_groups: Arc::new(Vec::new()),
                dst_groups: Arc::new(Vec::new()),
            },
            chain_type: ChainType::Forward,
        }
    }

    /// The policy of the KCP destination.
    fn kcp_policy() -> RelayPolicy {
        RelayPolicy {
            request_shutdown_idle: Some(REQUEST_SHUTDOWN_IDLE_TIMEOUT),
            response_write_failure: ResponseWriteFailure::FinishRequestIf(|_| true),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn kcp_policy_delivers_the_request_after_a_failed_response_write() {
        let request = vec![0x5c; 64 * 1024];
        let closed_source = tokio::io::duplex(64).0;
        let source = tokio::io::join(Cursor::new(request.clone()), closed_source);
        let (destination, mut server) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            handler()
                .copy_bidirection_with_acl(source, destination, kcp_policy())
                .await
        });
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
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn default_policy_ends_the_relay_on_a_failed_response_write() {
        let closed_source = tokio::io::duplex(64).0;
        let source = tokio::io::join(Cursor::new(b"request".to_vec()), closed_source);
        let (destination, mut server) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            handler()
                .copy_bidirection_with_acl(source, destination, RelayPolicy::default())
                .await
        });
        server.write_all(b"response").await.unwrap();
        let err = relay.await.unwrap().unwrap_err();
        assert!(
            err.downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
        );
    }
}

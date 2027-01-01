//! Normal-first, socket-scoped recovery for a locally authorized physical peer.
use super::*;
use crate::connectivity::gateway_fallback::wrap_tunnel;

impl<H: DirectConnectorHost> DirectConnectorData<H> {
    pub(super) async fn connect_resolved_with_gateway(
        &self,
        dst_peer_id: PeerId,
        transport: DirectTransport,
        remote_addr: SocketAddr,
        bind_addrs: Vec<SocketAddr>,
        url: Url,
    ) -> anyhow::Result<(PeerId, PeerConnId)> {
        let mut dial = ClientDial::new(self.host.clone(), self.protocol.as_ref());
        let ordinary = crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
            let transport = match transport {
                DirectTransport::Tcp(purpose) => IpTransport::Tcp(purpose, &self.options.tcp_bind),
                DirectTransport::Udp(mode) => IpTransport::Udp(mode, &self.options.udp_bind),
            };
            let tunnel = dial
                .connect(transport, remote_addr, bind_addrs, url.clone())
                .await?;
            self.admit(tunnel, dst_peer_id).await
        })
        .await;
        let ordinary = match ordinary {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        if ordinary.is_ok()
            || !dial.transport_connect_pending
            || !matches!(url.scheme(), "tcp" | "udp")
        {
            return ordinary;
        }
        let SocketAddr::V4(target) = remote_addr else {
            return ordinary;
        };
        if !self
            .peer_manager
            .gateway_fallback_authorized(dst_peer_id, *target.ip(), &url)
            .await
        {
            return ordinary;
        }
        let context = self.options.socket_context(transport, IpVersion::V4);
        // An explicit mark, including zero, is a caller-owned routing policy.
        // Do not replace it or request native routing on its behalf.
        if context.socket_mark.is_some() {
            return ordinary;
        }
        let route = match crate::foundation::time::timeout(
            DIRECT_CONNECT_TIMEOUT,
            self.host.acquire_gateway_route(*target.ip(), context),
        )
        .await
        {
            Ok(Ok(Some(route))) => route,
            Ok(Ok(None)) => return ordinary,
            Ok(Err(error)) => {
                tracing::debug!(?error, %remote_addr, "gateway fallback unavailable");
                return ordinary;
            }
            Err(_) => return ordinary,
        };
        let invalidated = route.invalidated();
        let source_bind = SocketAddr::new(route.source().into(), 0);
        let mut fixed_url = url.clone();
        fixed_url
            .set_ip_host(remote_addr.ip())
            .map_err(|_| anyhow::anyhow!("invalid gateway retry address"))?;
        let tcp = self
            .options
            .tcp_bind
            .clone()
            .with_context(route.context().clone())
            .with_local_addr(Some(SocketAddr::new(route.source().into(), 0)))
            .with_bind_device(None);
        let udp = self
            .options
            .udp_bind
            .clone()
            .with_context(route.context().clone())
            .with_local_addr(Some(SocketAddr::new(route.source().into(), 0)));
        // Route acquisition can outlive its caller; recheck local authorization
        // before exposing a marked socket, and once more before retaining it.
        if !self
            .peer_manager
            .gateway_fallback_authorized(dst_peer_id, *target.ip(), &url)
            .await
        {
            return ordinary;
        }
        let recovered = tokio::select! {
            biased;
            _ = invalidated.cancelled() => anyhow::bail!("gateway fallback invalidated"),
            result = crate::foundation::time::timeout(DIRECT_CONNECT_TIMEOUT, async {
                let transport = match transport {
                    DirectTransport::Tcp(purpose) => IpTransport::Tcp(purpose, &tcp),
                    DirectTransport::Udp(mode) => IpTransport::Udp(mode, &udp),
                };
                let tunnel = ClientDial::new(self.host.clone(), self.protocol.as_ref())
                    .connect(transport, remote_addr, vec![source_bind], fixed_url).await?;
                self.admit(wrap_tunnel(tunnel, route), dst_peer_id).await
            }) => result?,
        }?;
        if recovered.0 != dst_peer_id
            || !self
                .peer_manager
                .gateway_fallback_authorized(dst_peer_id, *target.ip(), &url)
                .await
        {
            self.peer_manager
                .close_peer_conn(recovered.0, &recovered.1)
                .await?;
            anyhow::bail!("gateway fallback peer authorization changed");
        }
        tracing::debug!(%remote_addr, peer_id = dst_peer_id, "authenticated gateway fallback connected");
        Ok(recovered)
    }
}

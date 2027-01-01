//! Interface selection for resolved client connections.

#[cfg(test)]
#[path = "dial_tests.rs"]
mod tests;

use std::{net::SocketAddr, sync::Arc};

use futures::stream::FuturesUnordered;
use url::Url;

use super::{
    protocol::{ClientProtocolUpgrader, UdpInterfaceSelection},
    transport::{self, ConnectedTransport, UdpSessionMode},
};
use crate::{
    socket::{
        tcp::{TcpBindOptions, TcpSocketPurpose, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, VirtualUdpSocketFactory},
    },
    tunnel::Tunnel,
};

pub(super) enum IpTransport<'a> {
    Tcp(TcpSocketPurpose, &'a TcpBindOptions),
    Udp(UdpSessionMode, &'a UdpBindOptions),
}

pub(super) struct ClientDial<'a, H: VirtualTcpSocketFactory> {
    host: Arc<H>,
    protocol: &'a dyn ClientProtocolUpgrader<H::Socket>,
    // Manual reconnect uses this to distinguish an interface timeout from
    // a later protocol or peer admission timeout.
    pub interface_connect_pending: bool,
    // Remains true after a transport failure, false once protocol upgrading
    // starts. Direct recovery must never retry protocol/admission failures.
    pub transport_connect_pending: bool,
}

impl<'a, H: VirtualTcpSocketFactory + VirtualUdpSocketFactory> ClientDial<'a, H> {
    pub fn new(
        host: Arc<H>,
        protocol: &'a dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>,
    ) -> Self {
        Self {
            host,
            protocol,
            interface_connect_pending: false,
            transport_connect_pending: false,
        }
    }

    pub async fn connect(
        &mut self,
        transport: IpTransport<'_>,
        remote_addr: SocketAddr,
        bind_addrs: Vec<SocketAddr>,
        url: Url,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        self.interface_connect_pending = !bind_addrs.is_empty();
        self.transport_connect_pending = true;
        let connected = match transport {
            IpTransport::Tcp(purpose, bind) => transport::connect_tcp(
                self.host.clone(),
                remote_addr,
                bind_addrs,
                bind.clone(),
                purpose,
            )
            .await
            .map(ConnectedTransport::Tcp),
            IpTransport::Udp(mode, bind)
                if self.protocol.udp_interface_selection(url.scheme())
                    == UdpInterfaceSelection::Tunnel =>
            {
                // Tunnel selection interleaves transport and protocol attempts;
                // its failure cannot safely authorize a routing retry.
                self.transport_connect_pending = false;
                let candidates = transport::udp_candidates(
                    self.host.clone(),
                    remote_addr,
                    bind_addrs,
                    bind.clone(),
                    mode,
                );
                let attempts = candidates.map(|session| async {
                    self.protocol
                        .upgrade_client(ConnectedTransport::Udp(session.await?), url.clone())
                        .await
                });
                let result =
                    transport::first_success(attempts.collect::<FuturesUnordered<_>>()).await;
                self.interface_connect_pending = false;
                return result;
            }
            IpTransport::Udp(mode, bind) => transport::connect_udp(
                self.host.clone(),
                remote_addr,
                bind_addrs,
                bind.clone(),
                mode,
            )
            .await
            .map(ConnectedTransport::Udp),
        };
        self.interface_connect_pending = false;
        let connected = connected?;
        self.transport_connect_pending = false;
        self.protocol.upgrade_client(connected, url).await
    }
}

//! Per-instance STUN state and background detection lifecycle.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use rand::seq::IteratorRandom as _;
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinSet};

use crate::{
    config::{
        DEFAULT_TCP_STUN_SERVERS, DEFAULT_TCP_V6_STUN_SERVERS, DEFAULT_UDP_STUN_SERVERS,
        DEFAULT_UDP_V6_STUN_SERVERS, default_stun_servers,
    },
    proto::common::{NatType, StunInfo},
    socket::{
        IpVersion, SocketContext,
        udp::{VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};

use super::client::{
    HostResolverIter, StunDnsRuntime, StunNatTypeDetectResult, StunSocketRuntime,
    TcpNatTypeDetector, UdpNatTypeDetector, stun_udp_bind_options, tcp_bind_request,
    udp_bind_request,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunServerConfig {
    pub udp_servers: Vec<String>,
    pub tcp_servers: Vec<String>,
    pub udp_v6_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_v6_servers: Vec<String>,
}

impl Default for StunServerConfig {
    fn default() -> Self {
        Self {
            udp_servers: default_stun_servers(DEFAULT_UDP_STUN_SERVERS),
            tcp_servers: default_stun_servers(DEFAULT_TCP_STUN_SERVERS),
            udp_v6_servers: default_stun_servers(DEFAULT_UDP_V6_STUN_SERVERS),
            tcp_v6_servers: default_stun_servers(DEFAULT_TCP_V6_STUN_SERVERS),
        }
    }
}

#[async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait StunInfoProvider: Send + Sync {
    fn get_stun_info(&self) -> StunInfo;

    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr>;

    async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr>;

    fn update_stun_info(&self);
}

#[async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait StunSocketMapper<S>: StunInfoProvider + Send + Sync
where
    S: VirtualUdpSocket,
{
    async fn get_udp_port_mapping_with_socket(&self, socket: Arc<S>) -> anyhow::Result<SocketAddr>;
}

pub struct StunInfoCollector<R, D: ?Sized>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime,
{
    runtime: Arc<R>,
    dns: Arc<D>,
    udp_socket_context: SocketContext,
    tcp_socket_context: SocketContext,
    stun_servers: Arc<RwLock<Vec<String>>>,
    tcp_stun_servers: Arc<RwLock<Vec<String>>>,
    stun_servers_v6: Arc<RwLock<Vec<String>>>,
    tcp_stun_servers_v6: Vec<String>,
    udp_nat_test_result: Arc<RwLock<Option<StunNatTypeDetectResult>>>,
    tcp_nat_test_result: Arc<RwLock<Option<StunNatTypeDetectResult>>>,
    public_ipv6: Arc<RwLock<Option<Ipv6Addr>>>,
    nat_test_result_time: Arc<RwLock<i64>>,
    redetect_generation: watch::Sender<u64>,
    tasks: Mutex<JoinSet<()>>,
    started: AtomicBool,
}

impl<R, D> StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    pub fn new(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        udp_stun_servers: Vec<String>,
        tcp_stun_servers: Vec<String>,
        stun_servers_v6: Vec<String>,
    ) -> Self {
        Self::new_with_socket_contexts(
            runtime,
            dns,
            socket_context.clone(),
            socket_context,
            udp_stun_servers,
            tcp_stun_servers,
            stun_servers_v6,
        )
    }

    pub fn new_with_socket_contexts(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
        udp_stun_servers: Vec<String>,
        tcp_stun_servers: Vec<String>,
        stun_servers_v6: Vec<String>,
    ) -> Self {
        Self::new_with_server_config(
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            StunServerConfig {
                udp_servers: udp_stun_servers,
                tcp_servers: tcp_stun_servers,
                udp_v6_servers: stun_servers_v6,
                tcp_v6_servers: Vec::new(),
            },
        )
    }

    pub fn new_with_server_config(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
        servers: StunServerConfig,
    ) -> Self {
        Self {
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            stun_servers: Arc::new(RwLock::new(servers.udp_servers)),
            tcp_stun_servers: Arc::new(RwLock::new(servers.tcp_servers)),
            stun_servers_v6: Arc::new(RwLock::new(servers.udp_v6_servers)),
            tcp_stun_servers_v6: servers.tcp_v6_servers,
            udp_nat_test_result: Arc::new(RwLock::new(None)),
            tcp_nat_test_result: Arc::new(RwLock::new(None)),
            public_ipv6: Arc::new(RwLock::new(None)),
            nat_test_result_time: Arc::new(RwLock::new(unix_timestamp())),
            redetect_generation: watch::channel(0).0,
            tasks: Mutex::new(JoinSet::new()),
            started: AtomicBool::new(false),
        }
    }

    pub fn new_with_default_servers(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
    ) -> Self {
        Self::new_with_default_servers_and_socket_contexts(
            runtime,
            dns,
            socket_context.clone(),
            socket_context,
        )
    }

    pub fn new_with_default_servers_and_socket_contexts(
        runtime: Arc<R>,
        dns: Arc<D>,
        udp_socket_context: SocketContext,
        tcp_socket_context: SocketContext,
    ) -> Self {
        Self::new_with_server_config(
            runtime,
            dns,
            udp_socket_context,
            tcp_socket_context,
            StunServerConfig::default(),
        )
    }

    pub fn set_stun_servers(&self, stun_servers: Vec<String>) {
        *self.stun_servers.write().unwrap() = stun_servers;
    }

    pub fn set_stun_servers_v6(&self, stun_servers_v6: Vec<String>) {
        *self.stun_servers_v6.write().unwrap() = stun_servers_v6;
    }

    pub fn set_tcp_stun_servers(&self, stun_servers: Vec<String>) {
        *self.tcp_stun_servers.write().unwrap() = stun_servers;
    }

    pub fn get_default_servers() -> Vec<String> {
        StunServerConfig::default().udp_servers
    }

    pub fn get_default_tcp_servers() -> Vec<String> {
        StunServerConfig::default().tcp_servers
    }

    pub fn get_default_servers_v6() -> Vec<String> {
        StunServerConfig::default().udp_v6_servers
    }

    async fn get_public_ipv6(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        servers: &[String],
    ) -> Option<Ipv6Addr> {
        let mut resolver = HostResolverIter::new(
            dns,
            socket_context.clone().with_ip_version(IpVersion::V6),
            servers.to_vec(),
            10,
            true,
        );
        while let Some(server) = resolver.next().await {
            let socket = runtime
                .bind_udp(stun_udp_bind_options(
                    socket_context.clone(),
                    IpVersion::V6,
                    SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
                ))
                .await
                .ok()?;
            let response = udp_bind_request(socket, server).await;
            tracing::debug!(?response, "finish ipv6 udp nat type detect");
            if let Ok(Some(IpAddr::V6(ip))) =
                response.map(|response| response.mapped_socket_addr.map(|addr| addr.ip()))
            {
                return Some(ip);
            }
        }
        None
    }

    async fn get_tcp_public_ipv6(
        runtime: Arc<R>,
        dns: Arc<D>,
        socket_context: SocketContext,
        servers: &[String],
    ) -> Option<Ipv6Addr> {
        let mut resolver = HostResolverIter::new(
            dns,
            socket_context.clone().with_ip_version(IpVersion::V6),
            servers.to_vec(),
            1,
            true,
        );
        while let Some(server) = resolver.next().await {
            let response =
                tcp_bind_request(runtime.clone(), socket_context.clone(), server, 0).await;
            tracing::debug!(?response, "finish ipv6 tcp stun probe");
            if let Ok(Some(SocketAddr::V6(addr))) =
                response.map(|response| response.mapped_socket_addr)
            {
                return Some(*addr.ip());
            }
        }
        None
    }

    fn start_stun_routine(&self) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let socket_context = self.udp_socket_context.clone();
        let stun_servers = self.stun_servers.clone();
        let udp_nat_test_result = self.udp_nat_test_result.clone();
        let nat_test_time = self.nat_test_result_time.clone();
        let mut redetect = self.redetect_generation.subscribe();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                let generation = *redetect.borrow_and_update();
                let servers = sampled_servers(&stun_servers.read().unwrap());
                let detector = UdpNatTypeDetector::new(
                    runtime.clone(),
                    dns.clone(),
                    socket_context.clone(),
                    servers,
                    1,
                );
                let mut result = detector.detect_nat_type(0).await;
                tracing::debug!(?result, "finish udp nat type detect");

                let nat_type = result
                    .as_ref()
                    .map(StunNatTypeDetectResult::nat_type)
                    .unwrap_or(NatType::Unknown);
                if nat_type == NatType::Symmetric {
                    let old_result = result.as_mut().unwrap();
                    tracing::debug!(?old_result, "start get extra bind result");
                    for server in old_result.collect_available_stun_server() {
                        let extra = detector.get_extra_bind_result(0, server).await;
                        tracing::debug!(?extra, "finish udp nat type detect with another port");
                        if let Ok(response) = extra {
                            old_result.extra_bind_test = Some(response);
                            break;
                        }
                    }
                }

                let sleep_sec = {
                    // Serialize publication with update_stun_info. The watch
                    // read guard is dropped before the next await.
                    let current = redetect.borrow();
                    if *current != generation {
                        continue;
                    }
                    let mut sleep_sec = 10;
                    if let Ok(result) = result {
                        *nat_test_time.write().unwrap() = unix_timestamp();
                        let completed_extra_test = result.extra_bind_test.is_some();
                        *udp_nat_test_result.write().unwrap() = Some(result);
                        if nat_type != NatType::Unknown
                            && (nat_type != NatType::Symmetric || completed_extra_test)
                        {
                            sleep_sec = 600;
                        }
                    }
                    sleep_sec
                };

                tokio::select! {
                    changed = redetect.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let socket_context = self.tcp_socket_context.clone();
        let tcp_stun_servers = self.tcp_stun_servers.clone();
        let tcp_nat_test_result = self.tcp_nat_test_result.clone();
        let nat_test_time = self.nat_test_result_time.clone();
        let mut redetect = self.redetect_generation.subscribe();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                let generation = *redetect.borrow_and_update();
                let servers = sampled_servers(&tcp_stun_servers.read().unwrap());
                let detector = TcpNatTypeDetector::new(
                    runtime.clone(),
                    dns.clone(),
                    socket_context.clone(),
                    servers,
                    1,
                );
                let result = detector.detect_nat_type(0).await;
                tracing::debug!(?result, "finish tcp nat type detect");

                let sleep_sec = {
                    let current = redetect.borrow();
                    if *current != generation {
                        continue;
                    }
                    let mut sleep_sec = 10;
                    if let Ok(result) = result {
                        *nat_test_time.write().unwrap() = unix_timestamp();
                        let nat_type = result.nat_type();
                        *tcp_nat_test_result.write().unwrap() = Some(result);
                        if nat_type != NatType::Unknown {
                            sleep_sec = 600;
                        }
                    }
                    sleep_sec
                };

                tokio::select! {
                    changed = redetect.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });

        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        let udp_socket_context = self.udp_socket_context.clone();
        let tcp_socket_context = self.tcp_socket_context.clone();
        let stun_servers_v6 = self.stun_servers_v6.clone();
        let tcp_stun_servers_v6 = self.tcp_stun_servers_v6.clone();
        let public_ipv6 = self.public_ipv6.clone();
        let mut redetect = self.redetect_generation.subscribe();
        self.tasks.lock().unwrap().spawn(async move {
            loop {
                let generation = *redetect.borrow_and_update();
                let servers = stun_servers_v6.read().unwrap().clone();
                let mut ip = Self::get_public_ipv6(
                    runtime.clone(),
                    dns.clone(),
                    udp_socket_context.clone(),
                    &servers,
                )
                .await;
                if ip.is_none() && !tcp_stun_servers_v6.is_empty() {
                    ip = Self::get_tcp_public_ipv6(
                        runtime.clone(),
                        dns.clone(),
                        tcp_socket_context.clone(),
                        &tcp_stun_servers_v6,
                    )
                    .await;
                }
                let sleep_sec = {
                    let current = redetect.borrow();
                    if *current != generation {
                        continue;
                    }
                    if let Some(ip) = ip {
                        *public_ipv6.write().unwrap() = Some(ip);
                    }
                    if public_ipv6.read().unwrap().is_none() {
                        60
                    } else {
                        360
                    }
                };
                tokio::select! {
                    changed = redetect.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = crate::foundation::time::sleep(Duration::from_secs(sleep_sec)) => {}
                }
            }
        });
    }
}

#[async_trait]
impl<R, D> StunInfoProvider for StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    fn get_stun_info(&self) -> StunInfo {
        self.start_stun_routine();
        let udp_result = self.udp_nat_test_result.read().unwrap().clone();
        let tcp_result = self.tcp_nat_test_result.read().unwrap().clone();
        let public_ipv6 = *self.public_ipv6.read().unwrap();
        if udp_result.is_none() && tcp_result.is_none() && public_ipv6.is_none() {
            return StunInfo::default();
        }

        let mut public_ip = BTreeSet::<String>::new();
        if let Some(result) = &udp_result {
            public_ip.extend(result.public_ips().into_iter().map(|ip| ip.to_string()));
        }
        if let Some(result) = &tcp_result {
            public_ip.extend(result.public_ips().into_iter().map(|ip| ip.to_string()));
        }
        if let Some(ip) = public_ipv6 {
            public_ip.insert(ip.to_string());
        }

        StunInfo {
            udp_nat_type: udp_result
                .as_ref()
                .map(|result| result.nat_type() as i32)
                .unwrap_or(NatType::Unknown as i32),
            tcp_nat_type: tcp_result
                .as_ref()
                .map(|result| result.nat_type() as i32)
                .unwrap_or(NatType::Unknown as i32),
            last_update_time: *self.nat_test_result_time.read().unwrap(),
            public_ip: public_ip.into_iter().collect(),
            min_port: udp_result
                .as_ref()
                .map(|result| result.min_port() as u32)
                .or_else(|| tcp_result.as_ref().map(|result| result.min_port() as u32))
                .unwrap_or(0),
            max_port: udp_result
                .as_ref()
                .map(|result| result.max_port() as u32)
                .or_else(|| tcp_result.as_ref().map(|result| result.max_port() as u32))
                .unwrap_or(0),
        }
    }

    async fn get_udp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        let socket = self
            .runtime
            .bind_udp(stun_udp_bind_options(
                self.udp_socket_context.clone(),
                IpVersion::V4,
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), local_port),
            ))
            .await?;
        StunSocketMapper::get_udp_port_mapping_with_socket(self, socket).await
    }

    async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
        self.start_stun_routine();
        let mut servers = self
            .tcp_nat_test_result
            .read()
            .unwrap()
            .clone()
            .map(|result| result.collect_available_stun_server())
            .unwrap_or_default();
        if servers.is_empty() {
            let mut resolver = HostResolverIter::new(
                self.dns.clone(),
                self.tcp_socket_context
                    .clone()
                    .with_ip_version(IpVersion::V4),
                self.tcp_stun_servers.read().unwrap().clone(),
                2,
                false,
            );
            while let Some(addr) = resolver.next().await {
                servers.push(addr);
                if servers.len() >= 2 {
                    break;
                }
            }
        }

        for server in servers {
            match tcp_bind_request(
                self.runtime.clone(),
                self.tcp_socket_context.clone(),
                server,
                local_port,
            )
            .await
            {
                Ok(response) => {
                    if let Some(mapped_addr) = response.mapped_socket_addr {
                        return Ok(mapped_addr);
                    }
                }
                Err(error) => tracing::warn!(?server, ?error, "tcp stun bind request failed"),
            }
        }
        anyhow::bail!("no TCP STUN mapping found")
    }

    fn update_stun_info(&self) {
        // Keep a pending revision for every worker, even during a probe or
        // between publishing its result and starting to wait.
        self.redetect_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
}

#[async_trait]
impl<R, D> StunSocketMapper<<R as VirtualUdpSocketFactory>::Socket> for StunInfoCollector<R, D>
where
    R: StunSocketRuntime,
    D: StunDnsRuntime + ?Sized,
{
    async fn get_udp_port_mapping_with_socket(
        &self,
        socket: Arc<<R as VirtualUdpSocketFactory>::Socket>,
    ) -> anyhow::Result<SocketAddr> {
        self.start_stun_routine();
        let mut servers = self
            .udp_nat_test_result
            .read()
            .unwrap()
            .clone()
            .map(|result| result.collect_available_stun_server())
            .unwrap_or_default();
        if servers.is_empty() {
            let mut resolver = HostResolverIter::new(
                self.dns.clone(),
                self.udp_socket_context
                    .clone()
                    .with_ip_version(IpVersion::V4),
                self.stun_servers.read().unwrap().clone(),
                2,
                false,
            );
            while let Some(addr) = resolver.next().await {
                servers.push(addr);
                if servers.len() >= 2 {
                    break;
                }
            }
        }

        for server in servers {
            match udp_bind_request(socket.clone(), server).await {
                Ok(response) => {
                    if let Some(mapped_addr) = response.mapped_socket_addr {
                        return Ok(mapped_addr);
                    }
                }
                Err(error) => tracing::warn!(?server, ?error, "stun bind request failed"),
            }
        }
        anyhow::bail!("no UDP STUN mapping found")
    }
}

fn sampled_servers(servers: &[String]) -> Vec<String> {
    servers
        .iter()
        .take(2)
        .chain(servers.iter().skip(2).choose(&mut rand::thread_rng()))
        .cloned()
        .collect()
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use bytecodec::{DecodeExt as _, EncodeExt as _};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};
    use crate::socket::{
        NetNamespace,
        tcp::{TcpConnectOptions, VirtualTcpSocket, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, UdpSocketPurpose},
    };

    use crate::packet::stun::Attribute;
    use stun_codec::rfc5389::{attributes::XorMappedAddress, methods::BINDING};
    use stun_codec::{Message, MessageClass, MessageDecoder, MessageEncoder};

    use super::*;

    struct MockUdpSocket {
        local_addr: SocketAddr,
        mapped_addr: SocketAddr,
        responses: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        response_ready: tokio::sync::Notify,
    }

    #[async_trait]
    impl VirtualUdpSocket for MockUdpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local_addr)
        }

        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
            let request = MessageDecoder::<Attribute>::new()
                .decode_from_bytes(data)
                .map_err(|error| io::Error::other(format!("{error:?}")))?
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            let mut response = Message::<Attribute>::new(
                MessageClass::SuccessResponse,
                BINDING,
                request.transaction_id(),
            );
            response.add_attribute(Attribute::XorMappedAddress(XorMappedAddress::new(
                self.mapped_addr,
            )));
            let bytes = MessageEncoder::new()
                .encode_into_bytes(response)
                .map_err(io::Error::other)?;
            self.responses.lock().unwrap().push_back((bytes, addr));
            self.response_ready.notify_one();
            Ok(data.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            loop {
                if let Some((bytes, addr)) = self.responses.lock().unwrap().pop_front() {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    return Ok((bytes.len(), addr));
                }
                self.response_ready.notified().await;
            }
        }
    }

    struct MockTcpSocket(tokio::io::DuplexStream);

    impl AsyncRead for MockTcpSocket {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockTcpSocket {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl VirtualTcpSocket for MockTcpSocket {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:3478".parse().unwrap())
        }
    }

    #[derive(Default)]
    struct MockRuntime {
        udp_binds: Mutex<Vec<UdpBindOptions>>,
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for MockRuntime {
        type Socket = MockUdpSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            self.udp_binds.lock().unwrap().push(options);
            Ok(Arc::new(MockUdpSocket {
                local_addr: "0.0.0.0:40000".parse().unwrap(),
                mapped_addr: "198.51.100.10:40123".parse().unwrap(),
                responses: Mutex::new(VecDeque::new()),
                response_ready: tokio::sync::Notify::new(),
            }))
        }
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for MockRuntime {
        type Socket = MockTcpSocket;

        async fn connect_tcp(&self, _options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            anyhow::bail!("TCP is not used by this test")
        }
    }

    struct MockDns;

    #[async_trait]
    impl DnsResolver for MockDns {
        async fn resolve(&self, _query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            Ok(vec!["192.0.2.1".parse().unwrap()])
        }
    }

    #[async_trait]
    impl DnsRecordResolver for MockDns {
        async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
            Ok(String::new())
        }

        async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
            Ok(Vec::new())
        }
    }

    // Gate each worker at its virtual socket boundary. No OS sockets or actual
    // timers are needed to hold an old-generation probe in flight.
    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    enum ProbeKind {
        UdpV4,
        TcpV4,
        UdpV6,
    }

    type ProbeRequest = (ProbeKind, tokio::sync::oneshot::Sender<Option<SocketAddr>>);

    struct GatedRuntime {
        requests: tokio::sync::mpsc::UnboundedSender<ProbeRequest>,
    }

    impl GatedRuntime {
        async fn response(&self, kind: ProbeKind) -> anyhow::Result<SocketAddr> {
            let (send, receive) = tokio::sync::oneshot::channel();
            self.requests
                .send((kind, send))
                .map_err(|_| anyhow::anyhow!("probe receiver dropped"))?;
            receive
                .await?
                .ok_or_else(|| anyhow::anyhow!("injected probe failure"))
        }
    }

    #[async_trait]
    impl VirtualUdpSocketFactory for GatedRuntime {
        type Socket = MockUdpSocket;

        async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
            let (kind, local_addr) = if options.context.ip_version == IpVersion::V6 {
                (ProbeKind::UdpV6, "[::1]:40000")
            } else {
                (ProbeKind::UdpV4, "127.0.0.1:40000")
            };
            let mapped_addr = self.response(kind).await?;
            Ok(Arc::new(MockUdpSocket {
                local_addr: local_addr.parse().unwrap(),
                mapped_addr,
                responses: Mutex::new(VecDeque::new()),
                response_ready: tokio::sync::Notify::new(),
            }))
        }
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for GatedRuntime {
        type Socket = MockTcpSocket;

        async fn connect_tcp(&self, _options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

            let mapped_addr = self.response(ProbeKind::TcpV4).await?;
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                // TcpStunClient sends a header-only Binding Request.
                let mut bytes = [0; 20];
                server.read_exact(&mut bytes).await.unwrap();
                let request = MessageDecoder::<Attribute>::new()
                    .decode_from_bytes(&bytes)
                    .unwrap()
                    .unwrap();
                let mut response = Message::<Attribute>::new(
                    MessageClass::SuccessResponse,
                    BINDING,
                    request.transaction_id(),
                );
                response.add_attribute(Attribute::XorMappedAddress(XorMappedAddress::new(
                    mapped_addr,
                )));
                let bytes = MessageEncoder::new().encode_into_bytes(response).unwrap();
                server.write_all(&bytes).await.unwrap();
            });
            Ok(MockTcpSocket(client))
        }
    }

    type GatedCollector = StunInfoCollector<GatedRuntime, MockDns>;

    fn gated_collector() -> (
        GatedCollector,
        tokio::sync::mpsc::UnboundedReceiver<ProbeRequest>,
    ) {
        let (requests, receiver) = tokio::sync::mpsc::unbounded_channel();
        let collector = StunInfoCollector::new(
            Arc::new(GatedRuntime { requests }),
            Arc::new(MockDns),
            SocketContext::default(),
            vec!["192.0.2.1:3478".into(), "192.0.2.2:3478".into()],
            vec!["192.0.2.3:3478".into()],
            vec!["[2001:db8::1]:3478".into()],
        );
        (collector, receiver)
    }

    async fn next_probe_round(
        receiver: &mut tokio::sync::mpsc::UnboundedReceiver<ProbeRequest>,
    ) -> std::collections::BTreeMap<ProbeKind, tokio::sync::oneshot::Sender<Option<SocketAddr>>>
    {
        let mut round = std::collections::BTreeMap::new();
        for _ in 0..3 {
            let (kind, reply) = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .expect("every STUN worker must promptly start a new round")
                .unwrap();
            assert!(
                round.insert(kind, reply).is_none(),
                "duplicate probe worker"
            );
        }
        round
    }

    fn finish_probe_round(
        round: std::collections::BTreeMap<
            ProbeKind,
            tokio::sync::oneshot::Sender<Option<SocketAddr>>,
        >,
        addresses: Option<[&str; 3]>,
    ) {
        for (kind, reply) in round {
            let mapped = addresses.map(|a| {
                a[match kind {
                    ProbeKind::UdpV4 => 0,
                    ProbeKind::TcpV4 => 1,
                    ProbeKind::UdpV6 => 2,
                }]
                .parse()
                .unwrap()
            });
            reply.send(mapped).unwrap();
        }
    }

    async fn wait_for_addresses(collector: &GatedCollector, expected: &[&str]) {
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let info = collector.get_stun_info();
                if info.public_ip == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn redetect_during_probe_discards_obsolete_results_for_all_workers() {
        let (collector, mut requests) = gated_collector();
        let (other, mut other_requests) = gated_collector();

        assert_eq!(collector.get_stun_info(), StunInfo::default());
        assert_eq!(other.get_stun_info(), StunInfo::default());
        let old = next_probe_round(&mut requests).await;
        let other_initial = next_probe_round(&mut other_requests).await;
        finish_probe_round(
            other_initial,
            Some([
                "198.51.100.30:40001",
                "198.51.100.31:40001",
                "[2001:db8::30]:40001",
            ]),
        );
        let other_ips = ["198.51.100.30", "198.51.100.31", "2001:db8::30"];
        wait_for_addresses(&other, &other_ips).await;

        // Each worker has already started but none can complete yet.
        // Two notifications must coalesce into one replacement round.
        *collector.nat_test_result_time.write().unwrap() = 123;
        collector.update_stun_info();
        collector.update_stun_info();
        finish_probe_round(
            old,
            Some([
                "198.51.100.10:40001",
                "198.51.100.11:40001",
                "[2001:db8::10]:40001",
            ]),
        );

        // The replacement remains blocked, making obsolete publication
        // observable even if a later successful round could otherwise hide it.
        let replacement = next_probe_round(&mut requests).await;
        assert_eq!(collector.get_stun_info(), StunInfo::default());
        assert_eq!(*collector.nat_test_result_time.read().unwrap(), 123);
        finish_probe_round(
            replacement,
            Some([
                "198.51.100.20:40001",
                "198.51.100.21:40001",
                "[2001:db8::20]:40001",
            ]),
        );
        let replacement_ips = ["198.51.100.20", "198.51.100.21", "2001:db8::20"];
        wait_for_addresses(&collector, &replacement_ips).await;
        assert_ne!(*collector.nat_test_result_time.read().unwrap(), 123);

        // No third round merely because the two notifications were coalesced,
        // and no automatic notification on another instance.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), requests.recv())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(1), other_requests.recv())
                .await
                .is_err()
        );
        assert_eq!(other.get_stun_info().public_ip, other_ips);

        // Current-generation failures retain the last successful observations
        // and must not advance the success timestamp.
        *collector.nat_test_result_time.write().unwrap() = 321;
        collector.update_stun_info();
        let failed = next_probe_round(&mut requests).await;
        finish_probe_round(failed, None);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), requests.recv())
                .await
                .is_err()
        );
        assert_eq!(collector.get_stun_info().public_ip, replacement_ips);
        assert_eq!(*collector.nat_test_result_time.read().unwrap(), 321);
    }

    #[test]
    fn sampled_servers_keep_first_two_and_at_most_one_extra() {
        let servers = ["a", "b", "c", "d"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let sampled = sampled_servers(&servers);
        assert_eq!(&sampled[..2], &["a", "b"]);
        assert_eq!(sampled.len(), 3);
        assert!(matches!(sampled[2].as_str(), "c" | "d"));
    }

    #[test]
    fn default_tcp_servers_are_separate_by_address_family() {
        let defaults = StunServerConfig::default();
        assert_eq!(defaults.tcp_servers[0], "txt:stun-tcp.easytier.cn");
        assert_eq!(defaults.tcp_v6_servers, ["txt:stun-tcp-v6.easytier.cn"]);
        assert!(!defaults.tcp_servers.contains(&defaults.tcp_v6_servers[0]));
    }

    #[test]
    fn collector_keeps_udp_and_tcp_socket_contexts_separate() {
        let udp_context = SocketContext::default()
            .with_socket_mark(Some(11))
            .with_netns(Some(NetNamespace::new("udp-instance")));
        let tcp_context = SocketContext::default()
            .with_socket_mark(Some(22))
            .with_netns(Some(NetNamespace::new("tcp-instance")));
        let collector = StunInfoCollector::new_with_socket_contexts(
            Arc::new(MockRuntime::default()),
            Arc::new(MockDns),
            udp_context.clone(),
            tcp_context.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(collector.udp_socket_context, udp_context);
        assert_eq!(collector.tcp_socket_context, tcp_context);
    }

    #[tokio::test]
    async fn udp_mapping_uses_portable_runtime_and_instance_context() {
        let runtime = Arc::new(MockRuntime::default());
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(NetNamespace::new("instance-a")));
        let collector = StunInfoCollector::new(
            runtime.clone(),
            Arc::new(MockDns),
            context,
            vec!["stun.example".to_owned()],
            Vec::new(),
            Vec::new(),
        );

        let mapped = collector.get_udp_port_mapping(0).await.unwrap();

        assert_eq!(mapped, "198.51.100.10:40123".parse().unwrap());
        let binds = runtime.udp_binds.lock().unwrap();
        assert!(!binds.is_empty());
        assert_eq!(binds[0].purpose, UdpSocketPurpose::StunProbe);
        assert_eq!(binds[0].local_addr, Some("0.0.0.0:0".parse().unwrap()));
        assert_eq!(binds[0].context.ip_version, IpVersion::V4);
        assert_eq!(binds[0].context.socket_mark, Some(0));
        assert_eq!(
            binds[0].context.netns.as_ref().map(|netns| netns.token()),
            Some("instance-a")
        );
    }
}

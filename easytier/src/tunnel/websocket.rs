use super::FromUrl;
use crate::tunnel::common::bind;
use crate::{proto::common::TunnelInfo, socket::tcp::RuntimeTcpSocket};
use anyhow::Context as _;
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use cidr::IpCidr;
use easytier_core::{
    packet::{ZCPacket, ZCPacketType},
    socket::tcp::VirtualTcpSocket,
    tunnel::{IpVersion, Tunnel, TunnelError, wrapper::TunnelWrapper},
};
use forwarded_header_value::ForwardedHeaderValue;
use futures::{Sink, StreamExt};
use http_body_util::Empty;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Version, body::Body as _, header};
use hyper_util::rt::TokioIo;
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex as StdMutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{either::Either, task::AbortOnDropHandle};
use tokio_websockets::{ClientBuilder, Message, ServerBuilder};
use zerocopy::AsBytes as _;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const WS_HANDSHAKE_MAX_HEADERS: usize = 128;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static TRUSTED_PROXIES: LazyLock<Vec<IpCidr>> = LazyLock::new(|| {
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    ]
    .into_iter()
    .map(|cidr| cidr.parse().unwrap())
    .collect()
});

fn trusted_proxy_contains(ip: IpAddr) -> bool {
    TRUSTED_PROXIES.iter().any(|cidr| match (cidr, ip) {
        (IpCidr::V4(cidr), IpAddr::V4(ip)) => cidr.contains(&ip),
        (IpCidr::V6(cidr), IpAddr::V6(ip)) => cidr.contains(&ip),
        _ => false,
    })
}

fn websocket_error(error: impl std::fmt::Display) -> TunnelError {
    TunnelError::ProtocolError(format!("websocket error: {error}"))
}

fn compute_websocket_accept(key: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key);
    ctx.update(WS_GUID);
    base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref())
}

fn header_contains_token(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(expected))
}

fn join_header_values(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut joined = String::new();
    for value in headers.get_all(name) {
        let value = value.to_str().ok()?;
        if !joined.is_empty() {
            joined.push_str(", ");
        }
        joined.push_str(value);
    }
    (!joined.is_empty()).then_some(joined)
}

fn extract_forwarded_ip(headers: &HeaderMap, peer_ip: IpAddr) -> Option<IpAddr> {
    if !trusted_proxy_contains(peer_ip) {
        return None;
    }
    join_header_values(headers, "Forwarded")
        .and_then(|value| ForwardedHeaderValue::from_forwarded(&value).ok())
        .or_else(|| {
            join_header_values(headers, "X-Forwarded-For")
                .and_then(|value| ForwardedHeaderValue::from_x_forwarded_for(&value).ok())
        })
        .and_then(|forwarded| forwarded.remotest_forwarded_for_ip())
}

fn validate_server_upgrade_request(
    req: &Request<hyper::body::Incoming>,
) -> Result<String, &'static str> {
    if req.method() != Method::GET {
        return Err("upgrade request method must be GET");
    }
    if req.version() != Version::HTTP_11 {
        return Err("upgrade request must use HTTP/1.1");
    }
    if !req.body().is_end_stream() {
        return Err("upgrade request must not have a body");
    }
    if !header_contains_token(req.headers(), header::UPGRADE, "websocket") {
        return Err("missing or invalid Upgrade header");
    }
    if !header_contains_token(req.headers(), header::CONNECTION, "upgrade")
        || header_contains_token(req.headers(), header::CONNECTION, "close")
    {
        return Err("missing or invalid Connection header");
    }
    let version_ok = req
        .headers()
        .get(header::SEC_WEBSOCKET_VERSION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == "13");
    if !version_ok {
        return Err("unsupported Sec-WebSocket-Version");
    }
    let key = req
        .headers()
        .get(header::SEC_WEBSOCKET_KEY)
        .map(|value| value.as_bytes().trim_ascii())
        .filter(|key| !key.is_empty())
        .ok_or("missing Sec-WebSocket-Key header")?;
    Ok(compute_websocket_accept(key))
}

enum ServerUpgradeOutcome {
    Upgraded {
        forwarded_ip: Option<IpAddr>,
        on_upgrade: hyper::upgrade::OnUpgrade,
    },
    Rejected(&'static str),
}

async fn accept_websocket_upgrade<S>(
    stream: S,
    peer_ip: IpAddr,
) -> Result<(Option<IpAddr>, TokioIo<hyper::upgrade::Upgraded>), TunnelError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let outcome: Arc<StdMutex<Option<ServerUpgradeOutcome>>> = Arc::new(StdMutex::new(None));
    let service_outcome = outcome.clone();

    let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let service_outcome = service_outcome.clone();
        async move {
            let response = match validate_server_upgrade_request(&req) {
                Ok(accept_key) => {
                    let forwarded_ip = extract_forwarded_ip(req.headers(), peer_ip);
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    *service_outcome.lock().unwrap() = Some(ServerUpgradeOutcome::Upgraded {
                        forwarded_ip,
                        on_upgrade,
                    });
                    Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header(header::UPGRADE, "websocket")
                        .header(header::CONNECTION, "Upgrade")
                        .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
                        .body(Empty::<Bytes>::new())
                        .expect("101 upgrade response should be valid")
                }
                Err(reason) => {
                    *service_outcome.lock().unwrap() = Some(ServerUpgradeOutcome::Rejected(reason));
                    Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .header(header::CONNECTION, "close")
                        .body(Empty::<Bytes>::new())
                        .expect("400 response should be valid")
                }
            };
            Ok::<_, std::convert::Infallible>(response)
        }
    });

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.max_headers(WS_HANDSHAKE_MAX_HEADERS);

    builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
        .map_err(websocket_error)?;

    let outcome = outcome.lock().unwrap().take();
    match outcome {
        Some(ServerUpgradeOutcome::Upgraded {
            forwarded_ip,
            on_upgrade,
        }) => {
            let upgraded = on_upgrade.await.map_err(websocket_error)?;
            Ok((forwarded_ip, TokioIo::new(upgraded)))
        }
        Some(ServerUpgradeOutcome::Rejected(reason)) => Err(websocket_error(reason)),
        None => Err(websocket_error("connection closed before upgrade request")),
    }
}

async fn connect_websocket_upgrade<S>(
    stream: S,
    remote_url: &url::Url,
) -> Result<TokioIo<hyper::upgrade::Upgraded>, TunnelError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request_target = match remote_url.query() {
        Some(query) => format!("{}?{query}", remote_url.path()),
        None => remote_url.path().to_owned(),
    };
    let host_header = &remote_url[url::Position::BeforeHost..url::Position::AfterPort];
    if host_header.is_empty() {
        return Err(websocket_error("missing host in remote url"));
    }

    let key_bytes: [u8; 16] = rand::random();
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let expected_accept = compute_websocket_accept(key.as_bytes());

    let request = Request::builder()
        .method(Method::GET)
        .uri(request_target)
        .header(header::HOST, host_header)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_KEY, key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(Empty::<Bytes>::new())
        .map_err(websocket_error)?;

    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_headers(WS_HANDSHAKE_MAX_HEADERS);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(websocket_error)?;
    let connection_task = AbortOnDropHandle::new(tokio::spawn(connection.with_upgrades()));

    let response = sender
        .send_request(request)
        .await
        .map_err(websocket_error)?;
    drop(sender);
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(websocket_error(format!(
            "unexpected upgrade status: {}",
            response.status()
        )));
    }
    if !header_contains_token(response.headers(), header::UPGRADE, "websocket") {
        return Err(websocket_error(
            "missing or invalid Upgrade response header",
        ));
    }
    if !header_contains_token(response.headers(), header::CONNECTION, "upgrade") {
        return Err(websocket_error(
            "missing or invalid Connection response header",
        ));
    }

    let accept_valid = response
        .headers()
        .get(header::SEC_WEBSOCKET_ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == expected_accept);
    if !accept_valid {
        return Err(websocket_error("invalid Sec-WebSocket-Accept header"));
    }

    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(websocket_error)?;
    connection_task
        .await
        .map_err(websocket_error)?
        .map_err(websocket_error)?;

    Ok(TokioIo::new(upgraded))
}

fn is_wss(url: &url::Url) -> Result<bool, TunnelError> {
    match url.scheme() {
        "ws" => Ok(false),
        "wss" => Ok(true),
        scheme => Err(TunnelError::InvalidProtocol(scheme.to_owned())),
    }
}

struct WebSocketPacketSink<S> {
    inner: S,
}

impl<S> WebSocketPacketSink<S> {
    fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S, E> Sink<ZCPacket> for WebSocketPacketSink<S>
where
    S: Sink<Message, Error = E> + Unpin,
    E: std::fmt::Display,
{
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_ready(cx)
            .map(|result| result.map_err(websocket_error))
    }

    fn start_send(mut self: Pin<&mut Self>, packet: ZCPacket) -> Result<(), Self::Error> {
        Pin::new(&mut self.inner)
            .start_send(Message::binary(packet.tunnel_payload_bytes().freeze()))
            .map_err(websocket_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map(|result| result.map_err(websocket_error))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map(|result| result.map_err(websocket_error))
    }
}

async fn map_from_ws_message(
    message: Result<Message, tokio_websockets::Error>,
) -> Option<Result<ZCPacket, TunnelError>> {
    let message = match message {
        Ok(message) => message,
        Err(error) => {
            tracing::error!(?error, "recv from websocket error");
            return Some(Err(websocket_error(error)));
        }
    };
    if message.is_close() {
        tracing::warn!("recv close message from websocket");
        return None;
    }
    if !message.is_binary() {
        let message = format!("{message:?}");
        tracing::error!(?message, "Invalid packet");
        return Some(Err(TunnelError::InvalidPacket(message)));
    }
    Some(Ok(ZCPacket::new_from_buf(
        BytesMut::from(message.into_payload().as_bytes()),
        ZCPacketType::DummyTunnel,
    )))
}

#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

impl SkipServerVerification {
    fn new(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<Self> {
        Arc::new(Self(provider))
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn get_insecure_tls_client_config() -> rustls::ClientConfig {
    // Library callers may not have initialized a process-wide provider.
    // Use the same explicit backend for TLS and signature verification.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new(provider))
        .with_no_client_auth();
    config.enable_sni = true;
    config.enable_early_data = false;
    config
}

fn get_insecure_tls_cert<'a>() -> (
    Vec<rustls::pki_types::CertificateDer<'a>>,
    rustls::pki_types::PrivateKeyDer<'a>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let private_key = cert.signing_key.serialize_der();
    let private_key = rustls::pki_types::PrivatePkcs8KeyDer::from(private_key);
    (vec![cert_der], private_key.into())
}

pub(crate) async fn upgrade_accepted<S>(
    stream: S,
    local_url: url::Url,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let peer_addr = stream.peer_addr()?;
    let mut remote_url = socket_url(local_url.scheme(), peer_addr);
    let stream = if is_wss(&local_url)? {
        let (certificates, private_key) = get_insecure_tls_cert();
        // Do not rely on another tunnel initializing the global provider.
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .with_context(|| "Failed to select TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .with_context(|| "Failed to create server config")?;
        Either::Left(TlsAcceptor::from(Arc::new(config)).accept(stream).await?)
    } else {
        Either::Right(stream)
    };

    let (forwarded_ip, upgraded) = accept_websocket_upgrade(stream, peer_addr.ip()).await?;
    let stream = ServerBuilder::new().serve(upgraded);

    if let Some(ip) = forwarded_ip {
        remote_url
            .set_ip_host(ip)
            .map_err(|_| TunnelError::InvalidAddr(format!("invalid forwarded ip {ip}")))?;
        remote_url
            .query_pairs_mut()
            .append_pair("proxy", &peer_addr.to_string());
    }

    let (write, read) = stream.split();
    let remote_url: crate::proto::common::Url = remote_url.into();
    let info = TunnelInfo {
        tunnel_type: local_url.scheme().to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.clone()),
        resolved_remote_addr: Some(remote_url),
    };
    Ok(Box::new(TunnelWrapper::new(
        read.filter_map(map_from_ws_message),
        WebSocketPacketSink::new(write),
        Some(info),
    )))
}

fn socket_url(scheme: &str, addr: SocketAddr) -> url::Url {
    let mut url = url::Url::parse(&format!("{scheme}://0.0.0.0"))
        .expect("WebSocket transport scheme should be a valid URL scheme");
    url.set_ip_host(addr.ip()).unwrap();
    url.set_port(Some(addr.port())).unwrap();
    url
}

#[derive(Debug)]
pub struct WsTunnelListener {
    addr: url::Url,
    listener: Option<TcpListener>,
    socket_mark: Option<u32>,
}

impl WsTunnelListener {
    pub fn new(addr: url::Url) -> Self {
        WsTunnelListener {
            addr,
            listener: None,
            socket_mark: None,
        }
    }

    pub fn set_socket_mark(&mut self, socket_mark: Option<u32>) {
        self.socket_mark = socket_mark;
    }

    async fn listen_tunnel(&mut self) -> Result<(), TunnelError> {
        self.listener = None;

        let addr = SocketAddr::from_url(self.addr.clone(), IpVersion::Both).await?;
        let listener = bind::<TcpListener>()
            .addr(addr)
            .only_v6(true)
            .maybe_socket_mark(self.socket_mark)
            .call()
            .await?;

        self.addr
            .set_port(Some(listener.local_addr()?.port()))
            .unwrap();
        self.listener = Some(listener);

        Ok(())
    }

    async fn accept_tunnel(&mut self) -> Result<Box<dyn Tunnel>, TunnelError> {
        loop {
            let listener = self.listener.as_ref().unwrap();
            // only fail on tcp accept error
            let (stream, _) = listener.accept().await?;
            stream.set_nodelay(true).unwrap();
            match timeout(
                SERVER_HANDSHAKE_TIMEOUT,
                upgrade_accepted(RuntimeTcpSocket::new(stream), self.addr.clone()),
            )
            .await
            {
                Ok(Ok(tunnel)) => return Ok(tunnel),
                e => {
                    tracing::error!(?e, ?self, "Failed to accept ws/wss tunnel");
                    continue;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl easytier_core::socket::SocketListener for WsTunnelListener {
    type Accepted = Box<dyn Tunnel>;

    async fn listen(&mut self) -> anyhow::Result<()> {
        Ok(self.listen_tunnel().await?)
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        Ok(self.accept_tunnel().await?)
    }

    fn local_url(&self) -> url::Url {
        self.addr.clone()
    }
}

pub(crate) async fn upgrade_connected<S>(
    stream: S,
    remote_url: url::Url,
) -> Result<Box<dyn Tunnel>, TunnelError>
where
    S: VirtualTcpSocket,
{
    let is_wss = is_wss(&remote_url)?;
    let local_addr = stream.local_addr()?;
    let resolved_remote_addr = stream.peer_addr()?;
    let info = TunnelInfo {
        tunnel_type: remote_url.scheme().to_owned(),
        local_addr: Some(
            super::build_url_from_socket_addr(&local_addr.to_string(), remote_url.scheme()).into(),
        ),
        remote_addr: Some(remote_url.clone().into()),
        resolved_remote_addr: Some(
            super::build_url_from_socket_addr(
                &resolved_remote_addr.to_string(),
                remote_url.scheme(),
            )
            .into(),
        ),
    };

    let stream = if is_wss {
        let tls = tokio_rustls::TlsConnector::from(Arc::new(get_insecure_tls_client_config()));
        let sni = remote_url.domain().unwrap_or("localhost").to_owned();
        let server_name = rustls::pki_types::ServerName::try_from(sni)
            .map_err(|_| TunnelError::InvalidProtocol("Invalid SNI".to_owned()))?;
        Either::Left(tls.connect(server_name, stream).await?)
    } else {
        Either::Right(stream)
    };

    let upgraded = connect_websocket_upgrade(stream, &remote_url).await?;
    let client = ClientBuilder::new().take_over(upgraded);
    let (write, read) = client.split();
    Ok(Box::new(TunnelWrapper::new(
        read.filter_map(map_from_ws_message),
        WebSocketPacketSink::new(write),
        Some(info),
    )))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use easytier_core::socket::SocketListener;
    use futures::SinkExt;
    use std::io;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpSocket,
    };

    struct FailingWebSocketSink {
        close_called: bool,
    }

    impl Sink<Message> for FailingWebSocketSink {
        type Error = io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "send failed",
            )))
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.close_called = true;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "close failed",
            )))
        }
    }

    #[tokio::test]
    async fn packet_sink_maps_send_and_close_errors_independently() {
        let mut sink = WebSocketPacketSink::new(FailingWebSocketSink {
            close_called: false,
        });

        sink.send(ZCPacket::new_with_payload(b"packet"))
            .await
            .expect_err("send should fail");
        sink.close().await.expect_err("close should fail");
        assert!(sink.inner.close_called);
    }

    #[rstest::rstest]
    #[case::xff_ipv4("X-Forwarded-For: 203.0.113.5, 192.168.1.1", "203.0.113.5")]
    #[case::xff_ipv6("X-Forwarded-For: 2409:8a21:0:1::e87b", "2409:8a21:0:1::e87b")]
    #[case::xff_ipv6_private("X-Forwarded-For: fd00::1", "fd00::1")]
    #[case::xff_ipv6_loopback("X-Forwarded-For: ::1", "::1")]
    #[case::forwarded_ipv4("Forwarded: for=203.0.113.5", "203.0.113.5")]
    #[case::forwarded_ipv6(
        "Forwarded: for=\"[2409:8a21:0:1::e87b]\";proto=https",
        "2409:8a21:0:1::e87b"
    )]
    #[case::forwarded_ipv6_loopback("Forwarded: for=\"[::1]\"", "::1")]
    #[case::forwarded_preferred(
        "Forwarded: for=\"[2409:8a21:0:1::e87b]\"\r\nX-Forwarded-For: 203.0.113.5",
        "2409:8a21:0:1::e87b"
    )]
    #[case::forwarded_unknown_then_ip_single_line(
        "Forwarded: for=unknown, for=203.0.113.5",
        "203.0.113.5"
    )]
    #[case::forwarded_unknown_then_ip_multi_line(
        "Forwarded: for=unknown\r\nForwarded: for=203.0.113.5",
        "203.0.113.5"
    )]
    #[case::invalid_forwarded_falls_back(
        "Forwarded: for=invalid\r\nX-Forwarded-For: 2409:8a21:0:1::e87b",
        "2409:8a21:0:1::e87b"
    )]
    #[tokio::test]
    async fn ws_forwarded(#[case] forwarded_headers: &str, #[case] expected_ip: &str) {
        let mut listener = WsTunnelListener::new("ws://127.0.0.1:0".parse().unwrap());
        listener.listen().await.unwrap();
        let listener_addr =
            SocketAddr::from(([127, 0, 0, 1], listener.local_url().port().unwrap()));
        let server_task = tokio::spawn(async move { listener.accept().await.unwrap() });

        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut stream = socket.connect(listener_addr).await.unwrap();
        let peer_addr = stream.local_addr().unwrap();

        let handshake = format!(
            "GET / HTTP/1.1\r\n\
                         Host: {listener_addr}\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                         Sec-WebSocket-Version: 13\r\n\
                         {forwarded_headers}\r\n\
                         \r\n"
        );

        stream.write_all(handshake.as_bytes()).await.unwrap();

        let mut buf = [0u8; 1024];
        let bytes_read = stream.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..bytes_read]);

        assert!(response.contains("101 Switching Protocols"));

        let tunnel = timeout(Duration::from_secs(3), server_task)
            .await
            .expect("forwarded WebSocket connection should be accepted")
            .unwrap();
        let info = tunnel.info().unwrap();
        assert_eq!(info.remote_addr, info.resolved_remote_addr);
        let remote_addr: url::Url = info.remote_addr.unwrap().into();
        let expected_host = match expected_ip.parse::<IpAddr>().unwrap() {
            IpAddr::V4(ip) => url::Host::Ipv4(ip),
            IpAddr::V6(ip) => url::Host::Ipv6(ip),
        };
        assert_eq!(remote_addr.host(), Some(expected_host));
        assert_eq!(remote_addr.port(), Some(peer_addr.port()));
        let proxy_addr = remote_addr
            .query_pairs()
            .find(|(k, _)| k == "proxy")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        assert_eq!(proxy_addr, peer_addr.to_string());
    }

    #[test]
    fn rfc6455_accept_key_matches_test_vector() {
        assert_eq!(
            compute_websocket_accept(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[rstest::rstest]
    #[case::angle_bracket_path("GET /<script> HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")]
    #[case::quote_in_query("GET /?a=\"test\" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")]
    #[case::plain_http_without_upgrade("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")]
    #[case::connection_close_upgrade(
        "GET / HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: close, Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    )]
    #[case::upgrade_with_body(
        "GET / HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Content-Length: 5\r\n\
         \r\n\
         hello"
    )]
    #[tokio::test]
    async fn ws_server_rejects_invalid_requests_without_panicking(#[case] raw_request: &str) {
        let mut listener = WsTunnelListener::new("ws://127.0.0.1:0".parse().unwrap());
        listener.listen().await.unwrap();
        let listener_addr =
            SocketAddr::from(([127, 0, 0, 1], listener.local_url().port().unwrap()));
        let server_task = tokio::spawn(async move { listener.accept().await.unwrap() });

        let mut bad_stream = tokio::net::TcpStream::connect(listener_addr).await.unwrap();
        bad_stream.write_all(raw_request.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = timeout(Duration::from_secs(1), bad_stream.read(&mut buf))
            .await
            .expect("server should reply 400 promptly without keep-alive stall")
            .unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "unexpected response: {response:?}"
        );
        drop(bad_stream);

        let remote_url: url::Url = format!("ws://{listener_addr}/").parse().unwrap();
        let client_socket = tokio::net::TcpStream::connect(listener_addr).await.unwrap();
        let client_tunnel = timeout(
            Duration::from_secs(3),
            upgrade_connected(RuntimeTcpSocket::new(client_socket), remote_url),
        )
        .await
        .expect("valid client should still connect after rejected request")
        .unwrap();
        let server_tunnel = timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server should remain alive and accept subsequent client")
            .unwrap();

        let (mut server_rx, _) = server_tunnel.split();
        let (_, mut client_tx) = client_tunnel.split();
        client_tx
            .send(ZCPacket::new_with_payload(b"still-alive"))
            .await
            .unwrap();
        let received = timeout(Duration::from_secs(3), server_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.payload(), b"still-alive");
    }

    #[tokio::test]
    async fn ws_server_handshake_respects_max_headers_limit() {
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let local_url: url::Url = format!("ws://{addr}/").parse().unwrap();

        // 100 custom headers + 5 standard WS headers = 105 (above 64, within 128)
        let extra_ok: String = (0..100).map(|i| format!("X-Test-{i}: v\r\n")).collect();
        let ok_request = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             {extra_ok}\r\n"
        );

        let local_url_clone = local_url.clone();
        let server_ok = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.unwrap();
            let tunnel = upgrade_accepted(RuntimeTcpSocket::new(stream), local_url_clone)
                .await
                .unwrap();
            (tcp_listener, tunnel)
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(ok_request.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        let response = String::from_utf8_lossy(&buf[..n]);
        let response_lower = response.to_ascii_lowercase();
        assert!(response.contains("101 Switching Protocols"));
        assert!(
            response_lower.contains("upgrade: websocket\r\n"),
            "missing Upgrade header in response: {response:?}"
        );
        assert!(
            response_lower.contains("connection: upgrade\r\n"),
            "missing Connection: Upgrade header in response: {response:?}"
        );
        assert!(
            !response_lower.contains("connection: close"),
            "101 response must not send Connection: close: {response:?}"
        );
        let (tcp_listener, _tunnel) = server_ok.await.unwrap();

        // 130 custom headers > 128 -> rejected without panic
        let extra_too_many: String = (0..130).map(|i| format!("X-Test-{i}: v\r\n")).collect();
        let bad_request = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             {extra_too_many}\r\n"
        );
        let server_bad = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.unwrap();
            upgrade_accepted(RuntimeTcpSocket::new(stream), local_url).await
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(bad_request.as_bytes()).await.unwrap();
        assert!(server_bad.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn ws_client_handshake_respects_max_headers_and_rejects_non_101_promptly() {
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let remote_url: url::Url = format!("ws://{addr}/relay?k=1").parse().unwrap();

        // 1) Server returns 101 with 100 extra headers (> 25 upstream default, <= 128)
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("GET /relay?k=1 HTTP/1.1\r\n"));
            let key = req_text
                .lines()
                .find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| val.trim().to_owned())
                })
                .expect("client must send Sec-WebSocket-Key");
            let accept = compute_websocket_accept(key.as_bytes());
            let extra_headers: String = (0..100).map(|i| format!("X-Resp-{i}: v\r\n")).collect();
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 {extra_headers}\r\n"
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            (tcp_listener, stream)
        });

        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _tunnel = timeout(
            Duration::from_secs(3),
            upgrade_connected(RuntimeTcpSocket::new(socket), remote_url.clone()),
        )
        .await
        .unwrap()
        .expect("client should accept 101 response with >64 and <=128 headers");
        let (tcp_listener, _server_stream) = server_task.await.unwrap();

        // 2) Server returns non-101 with keep-alive + body and holds socket open
        let server_reject = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let _ = stream.read(&mut req_buf).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\n\
                      Connection: keep-alive\r\n\
                      Content-Length: 5\r\n\
                      \r\n\
                      hello",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let err = timeout(
            Duration::from_secs(1),
            upgrade_connected(RuntimeTcpSocket::new(socket), remote_url),
        )
        .await
        .expect("client should fail promptly on non-101 without waiting for keep-alive");
        assert!(err.is_err());
        server_reject.abort();
    }

    #[tokio::test]
    async fn ws_upgrade_preserves_pipelined_first_frame() {
        // Server side: client sends HTTP upgrade + masked binary frame in a single write
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let local_url: url::Url = format!("ws://{addr}/").parse().unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.unwrap();
            upgrade_accepted(RuntimeTcpSocket::new(stream), local_url)
                .await
                .unwrap()
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut combined = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             \r\n"
        )
        .into_bytes();
        let wire_ping = ZCPacket::new_with_payload(b"ping").tunnel_payload_bytes();
        // FIN=1, opcode=binary(2), MASK=1, len=wire_ping.len(), mask=[0,0,0,0]
        combined.extend_from_slice(&[0x82, 0x80 | (wire_ping.len() as u8), 0, 0, 0, 0]);
        combined.extend_from_slice(&wire_ping);
        client.write_all(&combined).await.unwrap();

        let tunnel = timeout(Duration::from_secs(3), server_task)
            .await
            .unwrap()
            .unwrap();
        let (mut rx, _) = tunnel.split();
        let packet = timeout(Duration::from_secs(3), rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(packet.payload(), b"ping");

        // Client side: server sends 101 + unmasked binary frame in a single write
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let remote_url: url::Url = format!("ws://{addr}/").parse().unwrap();

        let mock_server = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let n = stream.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let key = req_text
                .lines()
                .find_map(|line| {
                    let (name, val) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| val.trim().to_owned())
                })
                .unwrap();
            let accept = compute_websocket_accept(key.as_bytes());
            let mut combined = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 \r\n"
            )
            .into_bytes();
            let wire_pong = ZCPacket::new_with_payload(b"pong").tunnel_payload_bytes();
            // FIN=1, opcode=binary(2), MASK=0, len=wire_pong.len()
            combined.extend_from_slice(&[0x82, wire_pong.len() as u8]);
            combined.extend_from_slice(&wire_pong);
            stream.write_all(&combined).await.unwrap();
            stream
        });

        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tunnel = timeout(
            Duration::from_secs(3),
            upgrade_connected(RuntimeTcpSocket::new(socket), remote_url),
        )
        .await
        .unwrap()
        .unwrap();
        let (mut rx, _) = tunnel.split();
        let packet = timeout(Duration::from_secs(3), rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(packet.payload(), b"pong");
        let _keep_alive = mock_server.await.unwrap();
    }

    #[rstest::rstest]
    #[case::ws_v4("ws", "127.0.0.1", "/tunnel/path?token=1")]
    #[case::wss_v4("wss", "127.0.0.1", "/tunnel/path?token=1")]
    #[case::ws_v6("ws", "[::1]", "/ws")]
    #[tokio::test]
    async fn ws_and_wss_roundtrip(#[case] scheme: &str, #[case] host: &str, #[case] path: &str) {
        let bind_addr = if host == "[::1]" {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let tcp_listener = TcpListener::bind(bind_addr).await.unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let url: url::Url = format!("{scheme}://{host}:{port}{path}").parse().unwrap();

        let server_url = url.clone();
        let server_task = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.unwrap();
            upgrade_accepted(RuntimeTcpSocket::new(stream), server_url)
                .await
                .unwrap()
        });

        let socket = tokio::net::TcpStream::connect(tcp_listener_addr(host, port))
            .await
            .unwrap();
        let client_tunnel = timeout(
            Duration::from_secs(5),
            upgrade_connected(RuntimeTcpSocket::new(socket), url),
        )
        .await
        .unwrap()
        .unwrap();
        let server_tunnel = timeout(Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();

        let (mut server_rx, mut server_tx) = server_tunnel.split();
        let (mut client_rx, mut client_tx) = client_tunnel.split();

        client_tx
            .send(ZCPacket::new_with_payload(b"hello-server"))
            .await
            .unwrap();
        let from_client = timeout(Duration::from_secs(3), server_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(from_client.payload(), b"hello-server");

        server_tx
            .send(ZCPacket::new_with_payload(b"hello-client"))
            .await
            .unwrap();
        let from_server = timeout(Duration::from_secs(3), client_rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(from_server.payload(), b"hello-client");
    }

    fn tcp_listener_addr(host: &str, port: u16) -> SocketAddr {
        let ip: IpAddr = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .unwrap();
        SocketAddr::new(ip, port)
    }

    #[tokio::test]
    async fn oversized_messages_and_urls_are_errors() {
        let tcp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let local_url: url::Url = format!("ws://{addr}/").parse().unwrap();

        for announced_len in [64 * 1024 * 1024 + 1, u64::MAX] {
            let (client, accepted) =
                tokio::join!(tokio::net::TcpStream::connect(addr), tcp_listener.accept());
            let client = RuntimeTcpSocket::new(client.unwrap());
            let server = RuntimeTcpSocket::new(accepted.unwrap().0);
            let (client, server) = tokio::join!(
                connect_websocket_upgrade(client, &local_url),
                upgrade_accepted(server, local_url.clone())
            );
            // A final binary frame with a 64-bit length and an all-zero mask.
            let mut frame = vec![0x82, 0xff];
            frame.extend_from_slice(&announced_len.to_be_bytes());
            frame.extend_from_slice(&[0; 4]);
            let mut client = client.unwrap();
            client.write_all(&frame).await.unwrap();

            let (mut packets, _sink) = server.unwrap().split();
            let packet = timeout(Duration::from_secs(3), packets.next())
                .await
                .expect("the length should be refused at once");
            assert!(matches!(packet, Some(Err(_))), "{packet:?}");
        }

        // An http::Uri is limited to 65,534 bytes, a url::Url is not.
        let remote_url = format!("ws://{addr}/{}", "p".repeat(65_535));
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ret =
            upgrade_connected(RuntimeTcpSocket::new(client), remote_url.parse().unwrap()).await;
        assert!(ret.is_err());
    }
}

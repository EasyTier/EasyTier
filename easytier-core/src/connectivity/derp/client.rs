use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, OsRng},
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
use url::Url;

use super::Key;
use crate::{
    connectivity::{
        manual::{discovery::connect_tls, resolve_url_addrs},
        transport::connect_tcp,
    },
    foundation::time::{Duration, timeout},
    host::dns::DnsResolver,
    socket::tcp::{TcpBindOptions, TcpSocketPurpose, VirtualTcpSocketFactory},
};

pub(super) const MAX_PACKET: usize = 64 << 10;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_KEY: u8 = 1;
const CLIENT_INFO: u8 = 2;
const SERVER_INFO: u8 = 3;
const SEND_PACKET: u8 = 4;
const RECV_PACKET: u8 = 5;
const PING: u8 = 0x12;
const PONG: u8 = 0x13;
const HEALTH: u8 = 0x14;
const RESTARTING: u8 = 0x15;

pub struct Dialer<H> {
    pub(super) host: Arc<H>,
    pub(super) dns: Arc<dyn DnsResolver>,
    pub(super) bind: TcpBindOptions,
}

#[async_trait::async_trait]
pub(super) trait RelayConnector: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;
    async fn fetch_map(&self, url: &Url) -> Result<Bytes>;
    async fn connect(&self, url: &Url, key: &SecretKey) -> Result<Self::Stream>;
}

impl<H: VirtualTcpSocketFactory> Dialer<H> {
    async fn request(
        &self,
        url: &Url,
        upgrade: bool,
    ) -> Result<(
        hyper::Response<hyper::body::Incoming>,
        AbortOnDropHandle<hyper::Result<()>>,
    )> {
        ensure!(url.scheme() == "https", "DERP requires HTTPS");
        let addresses =
            resolve_url_addrs(url, 443, self.bind.context.clone(), self.dns.as_ref()).await?;
        let mut connected = None;
        for address in addresses.into_iter().take(8) {
            let dial = connect_tcp(
                self.host.clone(),
                address,
                Vec::new(),
                self.bind.clone(),
                TcpSocketPurpose::ManualConnect,
            );
            if let Ok(Ok(socket)) = timeout(Duration::from_secs(3), dial).await {
                connected = Some(socket);
                break;
            }
        }
        let tls = connect_tls(url, connected.context("cannot connect to DERP host")?).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        let task = AbortOnDropHandle::new(tokio::spawn(connection.with_upgrades()));
        let mut request = Request::get(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                header::HOST,
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            );
        if upgrade {
            request = request
                .header(header::CONNECTION, "Upgrade")
                .header(header::UPGRADE, "DERP");
        }
        Ok((
            sender
                .send_request(request.body(Empty::<Bytes>::new())?)
                .await?,
            task,
        ))
    }
}

#[async_trait::async_trait]
impl<H: VirtualTcpSocketFactory> RelayConnector for Dialer<H> {
    type Stream = TokioIo<hyper::upgrade::Upgraded>;

    async fn fetch_map(&self, url: &Url) -> Result<Bytes> {
        timeout(IO_TIMEOUT, async {
            let (response, _task) = self.request(url, false).await?;
            ensure!(
                response.status() == StatusCode::OK,
                "DERP map HTTP {}",
                response.status()
            );
            let body = Limited::new(response.into_body(), 256 * 1024)
                .collect()
                .await
                .map_err(anyhow::Error::from_boxed)?;
            Ok(body.to_bytes())
        })
        .await?
    }

    async fn connect(&self, url: &Url, key: &SecretKey) -> Result<Self::Stream> {
        timeout(IO_TIMEOUT, async {
            let (response, _task) = self.request(url, true).await?;
            ensure!(
                response.status() == StatusCode::SWITCHING_PROTOCOLS
                    && response
                        .headers()
                        .get(header::UPGRADE)
                        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"derp")),
                "DERP upgrade rejected"
            );
            let mut stream = TokioIo::new(hyper::upgrade::on(response).await?);
            handshake(&mut stream, key).await?;
            Ok(stream)
        })
        .await?
    }
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<(u8, Vec<u8>)> {
    let kind = reader.read_u8().await?;
    let len = reader.read_u32().await? as usize;
    ensure!(len <= MAX_PACKET + 32, "oversized DERP frame");
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok((kind, body))
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), kind: u8, body: &[u8]) -> Result<()> {
    ensure!(body.len() <= MAX_PACKET + 32, "oversized DERP frame");
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(kind);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn handshake(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    key: &SecretKey,
) -> Result<()> {
    let (kind, body) = read_frame(stream).await?;
    ensure!(
        kind == SERVER_KEY && body.starts_with("DERP🔑".as_bytes()) && body.len() >= 40,
        "invalid DERP server key"
    );
    let server = PublicKey::from_slice(&body[8..40])?;
    let cipher = SalsaBox::new(&server, key);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let sealed = cipher
        .encrypt(&nonce, br#"{"version":2,"CanAckPings":true}"#.as_slice())
        .ok()
        .context("cannot seal DERP client info")?;
    let mut info = key.public_key().as_bytes().to_vec();
    info.extend_from_slice(&nonce);
    info.extend_from_slice(&sealed);
    write_frame(stream, CLIENT_INFO, &info).await?;
    let (kind, body) = read_frame(stream).await?;
    ensure!(
        kind == SERVER_INFO && body.len() >= 40,
        "invalid DERP server info"
    );
    let info = cipher
        .decrypt((&body[..24]).into(), &body[24..])
        .ok()
        .context("DERP server authentication failed")?;
    ensure!(
        serde_json::from_slice::<serde_json::Value>(&info)?["version"] == 2,
        "unsupported DERP protocol"
    );
    Ok(())
}

pub(super) type Packet = (Key, Vec<u8>);

pub(super) async fn drive(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    incoming: mpsc::Sender<Packet>,
    mut outgoing: mpsc::Receiver<Packet>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (pongs, mut pong_rx) = mpsc::channel(4);
    let read = async {
        loop {
            let (kind, mut body) =
                timeout(Duration::from_secs(125), read_frame(&mut reader)).await??;
            match kind {
                RECV_PACKET if body.len() > 32 => {
                    let payload = body.split_off(32);
                    let _ = incoming.try_send((body[..].try_into()?, payload));
                }
                PING if body.len() == 8 => {
                    let _ = pongs.try_send(body);
                }
                HEALTH if !body.is_empty() => {
                    anyhow::bail!("DERP connection unhealthy or duplicate key")
                }
                RESTARTING => anyhow::bail!("DERP server restarting"),
                _ => {}
            }
        }
    };
    let write = async {
        loop {
            let (kind, body) = tokio::select! {
                Some(pong) = pong_rx.recv() => (PONG, pong),
                packet = outgoing.recv() => {
                    let Some((destination, payload)) = packet else { return Ok(()) };
                    let mut body = destination.to_vec();
                    body.extend_from_slice(&payload);
                    (SEND_PACKET, body)
                }
            };
            timeout(IO_TIMEOUT, write_frame(&mut writer, kind, &body)).await??;
        }
    };
    tokio::select! { result = read => result, result = write => result }
}

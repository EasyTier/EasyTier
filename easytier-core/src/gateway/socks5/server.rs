use super::codec::{
    AuthenticationMethod, ReplyError, Result, Socks5Command, SocksError, TargetAddr, consts,
    read_address,
};
use crate::foundation::time::{Duration, Instant, sleep_until};
use crate::gateway::proxy::proxy_acl::{REQUEST_SHUTDOWN_GRACE, RESPONSE_DROPPED_LIMIT};
use anyhow::Context;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::{debug, error, info, trace};

#[derive(Clone)]
pub(crate) struct Config<A: Authentication = DenyAuthentication> {
    /// Timeout of the command request
    request_timeout: u64,
    /// Avoid useless roundtrips if we don't need the Authentication layer
    skip_auth: bool,
    /// Enable dns-resolving
    dns_resolve: bool,
    /// Enable command execution
    execute_command: bool,
    /// Enable UDP support
    allow_udp: bool,
    /// For some complex scenarios, we may want to either accept Username/Password configuration
    /// or IP Whitelisting, in case the client send only 1-2 auth methods (no auth) rather than 3 (with auth)
    allow_no_auth: bool,
    /// Contains the authentication trait to use the user against with
    auth: Option<Arc<A>>,
}

impl<A: Authentication> Default for Config<A> {
    fn default() -> Self {
        Config {
            request_timeout: 10,
            skip_auth: false,
            dns_resolve: true,
            execute_command: true,
            allow_udp: false,
            allow_no_auth: false,
            auth: None,
        }
    }
}

/// Use this trait to handle a custom authentication on your end.
#[async_trait::async_trait]
pub(crate) trait Authentication: Send + Sync {
    type Item;

    async fn authenticate(&self, credentials: Option<(String, String)>) -> Option<Self::Item>;
}

/// This will simply return Option::None, which denies the authentication
#[derive(Copy, Clone, Default)]
pub(crate) struct DenyAuthentication {}

#[async_trait::async_trait]
impl Authentication for DenyAuthentication {
    type Item = ();

    async fn authenticate(&self, _credentials: Option<(String, String)>) -> Option<Self::Item> {
        None
    }
}

/// While this one will always allow the user in.
#[derive(Copy, Clone, Default)]
pub(crate) struct AcceptAuthentication {}

#[async_trait::async_trait]
impl Authentication for AcceptAuthentication {
    type Item = ();

    async fn authenticate(&self, _credentials: Option<(String, String)>) -> Option<Self::Item> {
        Some(())
    }
}

impl<A: Authentication> Config<A> {
    /// How much time it should wait until the request timeout.
    pub fn set_request_timeout(&mut self, n: u64) -> &mut Self {
        self.request_timeout = n;
        self
    }

    /// Skip the entire auth/handshake part, which means the server will directly wait for
    /// the command request.
    pub fn set_skip_auth(&mut self, value: bool) -> &mut Self {
        self.skip_auth = value;
        self.auth = None;
        self
    }

    /// For some complex scenarios, we may want to either accept Username/Password configuration
    /// or IP Whitelisting, in case the client send only 2 auth methods rather than 3 (with auth)
    pub fn set_allow_no_auth(&mut self, value: bool) -> &mut Self {
        self.allow_no_auth = value;
        self
    }
}

#[async_trait::async_trait]
pub(crate) trait AsyncTcpConnector {
    type S: AsyncRead + AsyncWrite + Unpin + Send;

    async fn tcp_connect(&self, addr: SocketAddr, timeout_s: u64) -> Result<Self::S>;
}

#[async_trait::async_trait]
pub(crate) trait Socks5UdpAssociation: Send {
    fn local_addr(&self) -> io::Result<SocketAddr>;

    async fn transfer(self: Box<Self>) -> Result<()>;
}

#[async_trait::async_trait]
pub(crate) trait Socks5ServerRuntime: Send + Sync {
    async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr>;

    async fn bind_udp_association(&self) -> Result<Box<dyn Socks5UdpAssociation>>;
}

/// Wrap TcpStream and contains Socks5 protocol implementation.
pub(crate) struct Socks5Socket<
    T: AsyncRead + AsyncWrite + Unpin,
    A: Authentication,
    C: AsyncTcpConnector,
> {
    inner: T,
    config: Arc<Config<A>>,
    target_addr: Option<TargetAddr>,
    cmd: Option<Socks5Command>,
    /// Socket address which will be used in the reply message.
    reply_ip: Option<IpAddr>,
    tcp_connector: C,
    runtime: Arc<dyn Socks5ServerRuntime>,
}

impl<T: AsyncRead + AsyncWrite + Unpin, A: Authentication, C: AsyncTcpConnector>
    Socks5Socket<T, A, C>
{
    pub fn new(
        socket: T,
        config: Arc<Config<A>>,
        tcp_connector: C,
        runtime: Arc<dyn Socks5ServerRuntime>,
    ) -> Self {
        Socks5Socket {
            inner: socket,
            config,
            target_addr: None,
            cmd: None,
            reply_ip: None,
            tcp_connector,
            runtime,
        }
    }

    /// Process clients SOCKS requests
    /// This is the entry point where a whole request is processed.
    pub async fn upgrade_to_socks5(mut self) -> Result<Socks5Socket<T, A, C>> {
        trace!("upgrading to socks5...");

        // Handshake
        if !self.config.skip_auth {
            let methods = self.get_methods().await?;

            let auth_method = self.can_accept_method(methods).await?;

            if self.config.auth.is_some() {
                self.authenticate(auth_method).await?;
            }
        } else {
            debug!("skipping auth");
        }

        match self.request().await {
            Ok(_) => {}
            Err(SocksError::ReplyError(e)) => {
                // If a reply error has been returned, we send it to the client
                self.reply_error(&e).await?;
                return Err(e.into()); // propagate the error to end this connection's task
            }
            // if any other errors has been detected, we simply end connection's task
            Err(d) => return Err(d),
        };

        Ok(self)
    }

    /// Read the authentication method provided by the client.
    /// A client send a list of methods that he supports, he could send
    ///
    ///   - 0: Non auth
    ///   - 2: Auth with username/password
    ///
    /// Altogether, then the server choose to use of of these,
    /// or deny the handshake (thus the connection).
    ///
    /// # Examples
    /// ```text
    ///                    {SOCKS Version, methods-length}
    ///     eg. (non-auth) {5, 2}
    ///     eg. (auth)     {5, 3}
    /// ```
    ///
    async fn get_methods(&mut self) -> Result<Vec<u8>> {
        trace!("Socks5Socket: get_methods()");
        // read the first 2 bytes which contains the SOCKS version and the methods len()
        let mut header = [0u8; 2];
        self.inner
            .read_exact(&mut header)
            .await
            .context("Can't read methods")?;
        let [version, methods_len] = header;
        debug!(
            "Handshake headers: [version: {version}, methods len: {len}]",
            version = version,
            len = methods_len,
        );

        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }

        // {METHODS available from the client}
        // eg. (non-auth) {0, 1}
        // eg. (auth)     {0, 1, 2}
        let mut methods = vec![0u8; methods_len as usize];
        self.inner
            .read_exact(&mut methods)
            .await
            .context("Can't get methods.")?;
        debug!("methods supported sent by the client: {:?}", &methods);

        // Return methods available
        Ok(methods)
    }

    /// Decide to whether or not, accept the authentication method.
    /// Don't forget that the methods list sent by the client, contains one or more methods.
    ///
    /// # Request
    ///
    ///  Client send an array of 3 entries: [0, 1, 2]
    /// ```text
    ///                          {SOCKS Version,  Authentication chosen}
    ///     eg. (non-auth)       {5, 0}
    ///     eg. (GSSAPI)         {5, 1}
    ///     eg. (auth)           {5, 2}
    /// ```
    ///
    /// # Response
    /// ```text
    ///     eg. (accept non-auth) {5, 0x00}
    ///     eg. (non-acceptable)  {5, 0xff}
    /// ```
    ///
    async fn can_accept_method(&mut self, client_methods: Vec<u8>) -> Result<u8> {
        let method_supported;

        if let Some(_auth) = self.config.auth.as_ref() {
            if client_methods.contains(&consts::SOCKS5_AUTH_METHOD_PASSWORD) {
                // can auth with password
                method_supported = consts::SOCKS5_AUTH_METHOD_PASSWORD;
            } else {
                // client hasn't provided a password
                if self.config.allow_no_auth {
                    // but we allow no auth, for ip whitelisting
                    method_supported = consts::SOCKS5_AUTH_METHOD_NONE;
                } else {
                    // we don't allow no auth, so we deny the entry
                    debug!("Don't support this auth method, reply with (0xff)");
                    self.inner
                        .write_all(&[
                            consts::SOCKS5_VERSION,
                            consts::SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE,
                        ])
                        .await
                        .context("Can't reply with method not acceptable.")?;

                    return Err(SocksError::AuthMethodUnacceptable(client_methods));
                }
            }
        } else {
            method_supported = consts::SOCKS5_AUTH_METHOD_NONE;
        }

        debug!(
            "Reply with method {} ({})",
            AuthenticationMethod::from_u8(method_supported).context("Method not supported")?,
            method_supported
        );
        self.inner
            .write(&[consts::SOCKS5_VERSION, method_supported])
            .await
            .context("Can't reply with method auth-none")?;
        Ok(method_supported)
    }

    async fn read_username_password(socket: &mut T) -> Result<(String, String)> {
        trace!("Socks5Socket: authenticate()");
        let mut header = [0u8; 2];
        socket
            .read_exact(&mut header)
            .await
            .context("Can't read user len")?;
        let [version, user_len] = header;
        debug!(
            "Auth: [version: {version}, user len: {len}]",
            version = version,
            len = user_len,
        );

        if user_len < 1 {
            return Err(SocksError::AuthenticationFailed(format!(
                "Username malformed ({} chars)",
                user_len
            )));
        }

        let mut username = vec![0u8; user_len as usize];
        socket
            .read_exact(&mut username)
            .await
            .context("Can't get username.")?;
        debug!("username bytes: {:?}", &username);

        let mut pass_len = [0u8; 1];
        socket
            .read_exact(&mut pass_len)
            .await
            .context("Can't read pass len")?;
        let [pass_len] = pass_len;
        debug!("Auth: [pass len: {len}]", len = pass_len,);

        if pass_len < 1 {
            return Err(SocksError::AuthenticationFailed(format!(
                "Password malformed ({} chars)",
                pass_len
            )));
        }

        let mut password = vec![0u8; pass_len as usize];
        socket
            .read_exact(&mut password)
            .await
            .context("Can't get password.")?;
        debug!("password bytes: {:?}", &password);

        let username = String::from_utf8(username).context("Failed to convert username")?;
        let password = String::from_utf8(password).context("Failed to convert password")?;

        Ok((username, password))
    }

    /// Only called if
    ///  - this server has `Authentication` trait implemented.
    ///  - and the client supports authentication via username/password
    ///  - or the client doesn't send authentication, but we let the trait decides if the `allow_no_auth()` set as `true`
    async fn authenticate(&mut self, auth_method: u8) -> Result<A::Item> {
        let credentials = if auth_method == consts::SOCKS5_AUTH_METHOD_PASSWORD {
            let credentials = Self::read_username_password(&mut self.inner).await?;
            Some(credentials)
        } else {
            // the client hasn't provided any credentials, the function auth.authenticate()
            // will then check None, according to other parameters provided by the trait
            // such as IP, etc.
            None
        };

        let auth = self.config.auth.as_ref().context("No auth module")?;

        if let Some(credentials) = auth.authenticate(credentials).await {
            if auth_method == consts::SOCKS5_AUTH_METHOD_PASSWORD {
                // only the password way expect to write a response at this moment
                self.inner
                    .write_all(&[1, consts::SOCKS5_REPLY_SUCCEEDED])
                    .await
                    .context("Can't reply auth success")?;
            }

            info!("User logged successfully.");

            Ok(credentials)
        } else {
            self.inner
                .write_all(&[1, consts::SOCKS5_AUTH_METHOD_NOT_ACCEPTABLE])
                .await
                .context("Can't reply with auth method not acceptable.")?;

            Err(SocksError::AuthenticationRejected(
                "Authentication, rejected.".to_string(),
            ))
        }
    }

    /// Wrapper to principally cover ReplyError types for both functions read & execute request.
    async fn request(&mut self) -> Result<()> {
        self.read_command().await?;

        if self.config.dns_resolve {
            self.resolve_dns().await?;
        } else {
            debug!("Domain won't be resolved because `dns_resolve`'s config has been turned off.")
        }

        if self.config.execute_command {
            self.execute_command().await?;
        }

        Ok(())
    }

    /// Reply error to the client with the reply code according to the RFC.
    async fn reply_error(&mut self, error: &ReplyError) -> Result<()> {
        let reply = new_reply(error, "0.0.0.0:0".parse().unwrap());
        debug!("reply error to be written: {:?}", &reply);

        self.inner
            .write(&reply)
            .await
            .context("Can't write the reply!")?;

        self.inner.flush().await.context("Can't flush the reply!")?;

        Ok(())
    }

    /// Decide to whether or not, accept the authentication method.
    /// Don't forget that the methods list sent by the client, contains one or more methods.
    ///
    /// # Request
    /// ```text
    ///          +----+-----+-------+------+----------+----------+
    ///          |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
    ///          +----+-----+-------+------+----------+----------+
    ///          | 1  |  1  |   1   |  1   | Variable |    2     |
    ///          +----+-----+-------+------+----------+----------+
    /// ```
    ///
    /// It the request is correct, it should returns a ['SocketAddr'].
    ///
    async fn read_command(&mut self) -> Result<()> {
        let mut header = [0u8; 4];
        self.inner
            .read_exact(&mut header)
            .await
            .context("Malformed request")?;
        let [version, cmd, rsv, address_type] = header;
        debug!(
            "Request: [version: {version}, command: {cmd}, rev: {rsv}, address_type: {address_type}]",
            version = version,
            cmd = cmd,
            rsv = rsv,
            address_type = address_type,
        );

        if version != consts::SOCKS5_VERSION {
            return Err(SocksError::UnsupportedSocksVersion(version));
        }

        match Socks5Command::from_u8(cmd) {
            None => return Err(ReplyError::CommandNotSupported.into()),
            Some(cmd) => match cmd {
                Socks5Command::TCPConnect => {
                    self.cmd = Some(cmd);
                }
                Socks5Command::UDPAssociate => {
                    if !self.config.allow_udp {
                        return Err(ReplyError::CommandNotSupported.into());
                    }
                    self.cmd = Some(cmd);
                }
                Socks5Command::TCPBind => return Err(ReplyError::CommandNotSupported.into()),
            },
        }

        // Guess address type
        let target_addr = read_address(&mut self.inner, address_type)
            .await
            .map_err(|e| {
                // print explicit error
                error!("{:#}", e);
                // then convert it to a reply
                ReplyError::AddressTypeNotSupported
            })?;

        self.target_addr = Some(target_addr);

        debug!("Request target is {}", self.target_addr.as_ref().unwrap());

        Ok(())
    }

    /// This function is public, it can be call manually on your own-willing
    /// if config flag has been turned off: `Config::dns_resolve == false`.
    pub async fn resolve_dns(&mut self) -> Result<()> {
        trace!("resolving dns");
        if let Some(target_addr) = self.target_addr.take() {
            // decide whether we have to resolve DNS or not
            self.target_addr = match target_addr {
                TargetAddr::Domain(_, _) => Some(self.runtime.resolve_dns(target_addr).await?),
                TargetAddr::Ip(_) => Some(target_addr),
            };
        }

        Ok(())
    }

    /// Execute the socks5 command that the client wants.
    async fn execute_command(&mut self) -> Result<()> {
        match &self.cmd {
            None => Err(ReplyError::CommandNotSupported.into()),
            Some(cmd) => match cmd {
                Socks5Command::TCPBind => Err(ReplyError::CommandNotSupported.into()),
                Socks5Command::TCPConnect => return self.execute_command_connect().await,
                Socks5Command::UDPAssociate => {
                    if self.config.allow_udp {
                        return self.execute_command_udp_assoc().await;
                    } else {
                        Err(ReplyError::CommandNotSupported.into())
                    }
                }
            },
        }
    }

    /// Connect to the target address that the client wants,
    /// then forward the data between them (client <=> target address).
    async fn execute_command_connect(&mut self) -> Result<()> {
        let addr = match self.target_addr.as_ref().context("target_addr empty")? {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain(_, _) => {
                return Err(io::Error::other(
                    "domain must be resolved when SOCKS DNS resolution is enabled",
                )
                .into());
            }
        };

        // TCP connect with timeout, to avoid memory leak for connection that takes forever
        let outbound = self
            .tcp_connector
            .tcp_connect(addr, self.config.request_timeout)
            .await?;

        debug!("Connected to remote destination");

        self.inner
            .write(&new_reply(
                &ReplyError::Succeeded,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            ))
            .await
            .context("Can't write successful reply")?;

        self.inner.flush().await.context("Can't flush the reply!")?;

        debug!("Wrote success");

        transfer(&mut self.inner, outbound).await
    }

    /// Bind to a random UDP port, wait for the traffic from
    /// the client, and then forward the data to the remote addr.
    async fn execute_command_udp_assoc(&mut self) -> Result<()> {
        // The DST.ADDR and DST.PORT fields contain the address and port that
        // the client expects to use to send UDP datagrams on for the
        // association. The server MAY use this information to limit access
        // to the association.
        // @see Page 6, https://datatracker.ietf.org/doc/html/rfc1928.
        //
        // We do NOT limit the access from the client currently in this implementation.
        let _not_used = self.target_addr.as_ref();

        // Listen with UDP6 socket, so the client can connect to it with either
        // IPv4 or IPv6.
        let association = self.runtime.bind_udp_association().await?;

        // Respect the pre-populated reply IP address.
        self.inner
            .write(&new_reply(
                &ReplyError::Succeeded,
                SocketAddr::new(
                    self.reply_ip.context("invalid reply ip")?,
                    association.local_addr()?.port(),
                ),
            ))
            .await
            .context("Can't write successful reply")?;

        debug!("Wrote success");

        association.transfer().await?;

        Ok(())
    }
}

/// After either side sends EOF, the transfer is closed once neither direction
/// makes progress for this long. A fully open transfer has no idle limit.
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Copy data between two peers
/// Using 2 different generators, because they could be different structs with same traits.
async fn transfer<I, O>(inbound: I, outbound: O) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin,
    O: AsyncRead + AsyncWrite + Unpin,
{
    let progress = TransferProgress::default();
    let mut inbound = ProgressStream {
        inner: inbound,
        progress: &progress,
        peer: Peer::Client,
    };
    let mut outbound = ProgressStream {
        inner: outbound,
        progress: &progress,
        peer: Peer::Destination,
    };
    let mut copy = pin!(tokio::io::copy_bidirectional(&mut inbound, &mut outbound));
    let mut idle_deadline = Instant::now();
    let mut idle_timer = None;
    let mut dropped_timer = None;

    // The copy forwards EOF and waits for the other peer to finish. A peer that
    // never answers the EOF would otherwise hold both sockets forever.
    let copied = poll_fn(|cx| {
        if let Poll::Ready(ret) = copy.as_mut().poll(cx) {
            return Poll::Ready(Some(ret));
        }

        // After the client dropped the response, the same copy only finishes
        // the request, bounded from the drop instead of by idle time.
        if let Some(deadline) = progress.response_dropped_deadline() {
            let (timer, timer_deadline) =
                dropped_timer.get_or_insert_with(|| (Box::pin(sleep_until(deadline)), deadline));
            // The request shutdown moves the deadline earlier.
            if *timer_deadline != deadline {
                timer.as_mut().reset(deadline);
                *timer_deadline = deadline;
            }
            return timer.as_mut().poll(cx).map(|()| None);
        }

        if !progress.half_closed() {
            return Poll::Pending;
        }

        // Progress is only recorded while polling the copy above, so the
        // deadline always follows the latest read, write or EOF.
        if progress.take() {
            idle_deadline = Instant::now() + HALF_CLOSE_IDLE_TIMEOUT;
        }
        let timer = idle_timer.get_or_insert_with(|| Box::pin(sleep_until(idle_deadline)));
        // Progress only moves the deadline; the timer catches up when it fires.
        while timer.as_mut().poll(cx).is_ready() {
            if Instant::now() >= idle_deadline {
                return Poll::Ready(None);
            }
            timer.as_mut().reset(idle_deadline);
        }
        Poll::Pending
    })
    .await;

    match copied {
        Some(Ok(res)) => info!("transfer closed ({}, {})", res.0, res.1),
        Some(Err(err)) => error!("transfer error: {:?}", err),
        None if progress.response_dropped_deadline().is_some() => info!(
            "transfer closed while finishing the request after the client dropped the response"
        ),
        None => info!(
            "transfer closed after half-close idle for {:?}",
            HALF_CLOSE_IDLE_TIMEOUT
        ),
    };

    Ok(())
}

/// Shared by both streams of one transfer.
#[derive(Default)]
struct TransferProgress {
    half_closed: AtomicBool,
    progressed: AtomicBool,
    /// When writing the response to the client first failed.
    response_dropped: OnceLock<Instant>,
    /// When the request was shut down on the destination.
    request_shutdown: OnceLock<Instant>,
}

impl TransferProgress {
    fn drop_response(&self) {
        if self.response_dropped.set(Instant::now()).is_ok() {
            debug!("client dropped the response, finishing the request");
        }
    }

    fn record_request_shutdown(&self) {
        let _ = self.request_shutdown.set(Instant::now());
    }

    /// Once the client dropped the response, the transfer ends at the latest
    /// `RESPONSE_DROPPED_LIMIT` after the drop, or `REQUEST_SHUTDOWN_GRACE`
    /// after both the drop and the request shutdown.
    fn response_dropped_deadline(&self) -> Option<Instant> {
        let dropped = *self.response_dropped.get()?;
        let limit = dropped + RESPONSE_DROPPED_LIMIT;
        Some(match self.request_shutdown.get() {
            Some(&shutdown) => limit.min(shutdown.max(dropped) + REQUEST_SHUTDOWN_GRACE),
            None => limit,
        })
    }

    fn record(&self) {
        self.progressed.store(true, Ordering::Relaxed);
    }

    fn record_eof(&self) {
        self.half_closed.store(true, Ordering::Relaxed);
        self.record();
    }

    fn half_closed(&self) -> bool {
        self.half_closed.load(Ordering::Relaxed)
    }

    /// Returns whether any progress was recorded since the last call.
    fn take(&self) -> bool {
        self.progressed.swap(false, Ordering::Relaxed)
    }
}

/// The peer a stream of a transfer is connected to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Client,
    Destination,
}

/// Reports reads, writes and EOF of one side of a transfer.
struct ProgressStream<'a, S> {
    inner: S,
    progress: &'a TransferProgress,
    peer: Peer,
}

impl<S> ProgressStream<'_, S> {
    /// Writes to a client that dropped the response are discarded.
    fn discards_writes(&self) -> bool {
        self.peer == Peer::Client && self.progress.response_dropped.get().is_some()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ProgressStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        let has_room = buf.remaining() > 0;
        let ret = Pin::new(&mut this.inner).poll_read(cx, buf);

        if let Poll::Ready(Ok(())) = ret {
            if buf.filled().len() > filled {
                this.progress.record();
            } else if has_room {
                this.progress.record_eof();
            }
        }
        ret
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.discards_writes() {
            return Poll::Ready(Ok(buf.len()));
        }
        let ret = Pin::new(&mut this.inner).poll_write(cx, buf);

        if let Poll::Ready(Ok(written)) = ret
            && written > 0
        {
            this.progress.record();
        } else if let Poll::Ready(Err(err)) = &ret
            && this.peer == Peer::Client
            && err.kind() == io::ErrorKind::BrokenPipe
        {
            // A client that sent its request and closed resets the socket
            // when the response arrives, while the rest of the request may
            // still be queued on it. Ending the copy here would truncate the
            // request, so the response is discarded and the copy goes on.
            this.progress.drop_response();
            return Poll::Ready(Ok(buf.len()));
        }
        ret
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.discards_writes() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.discards_writes() {
            return Poll::Ready(Ok(()));
        }
        let ret = Pin::new(&mut this.inner).poll_shutdown(cx);

        if let Poll::Ready(Ok(())) = ret
            && this.peer == Peer::Destination
        {
            this.progress.record_request_shutdown();
        }
        ret
    }
}

// Fixes the issue "cannot borrow data in dereference of `Pin<&mut >` as mutable"
//
// cf. https://users.rust-lang.org/t/take-in-impl-future-cannot-borrow-data-in-a-dereference-of-pin/52042
impl<T, A: Authentication, S: AsyncTcpConnector> Unpin for Socks5Socket<T, A, S> where
    T: AsyncRead + AsyncWrite + Unpin
{
}

/// Allow us to read directly from the struct
impl<T, A: Authentication, S: AsyncTcpConnector> AsyncRead for Socks5Socket<T, A, S>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buf)
    }
}

/// Allow us to write directly into the struct
impl<T, A: Authentication, S: AsyncTcpConnector> AsyncWrite for Socks5Socket<T, A, S>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// Generate reply code according to the RFC.
fn new_reply(error: &ReplyError, sock_addr: SocketAddr) -> Vec<u8> {
    let (addr_type, mut ip_oct, mut port) = match sock_addr {
        SocketAddr::V4(sock) => (
            consts::SOCKS5_ADDR_TYPE_IPV4,
            sock.ip().octets().to_vec(),
            sock.port().to_be_bytes().to_vec(),
        ),
        SocketAddr::V6(sock) => (
            consts::SOCKS5_ADDR_TYPE_IPV6,
            sock.ip().octets().to_vec(),
            sock.port().to_be_bytes().to_vec(),
        ),
    };

    let mut reply = vec![
        consts::SOCKS5_VERSION,
        error.as_u8(), // transform the error into byte code
        0x00,          // reserved
        addr_type,     // address type (ipv4, v6, domain)
    ];
    reply.append(&mut ip_oct);
    reply.append(&mut port);

    reply
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    struct SimpleUserPassword {
        username: String,
        password: String,
    }

    #[async_trait::async_trait]
    impl Authentication for SimpleUserPassword {
        type Item = ();

        async fn authenticate(&self, credentials: Option<(String, String)>) -> Option<Self::Item> {
            credentials
                .filter(|(username, password)| {
                    username == &self.username && password == &self.password
                })
                .map(|_| ())
        }
    }

    impl<A: Authentication> Config<A> {
        fn with_authentication<T: Authentication + 'static>(self, authentication: T) -> Config<T> {
            Config {
                request_timeout: self.request_timeout,
                skip_auth: self.skip_auth,
                dns_resolve: self.dns_resolve,
                execute_command: self.execute_command,
                allow_udp: self.allow_udp,
                allow_no_auth: self.allow_no_auth,
                auth: Some(Arc::new(authentication)),
            }
        }
    }

    struct TestConnector {
        outbound: Mutex<Option<DuplexStream>>,
    }

    #[async_trait::async_trait]
    impl AsyncTcpConnector for TestConnector {
        type S = DuplexStream;

        async fn tcp_connect(&self, _addr: SocketAddr, _timeout_s: u64) -> Result<Self::S> {
            self.outbound
                .lock()
                .unwrap()
                .take()
                .context("test outbound already taken")
                .map_err(Into::into)
        }
    }

    struct TestRuntime;

    #[async_trait::async_trait]
    impl Socks5ServerRuntime for TestRuntime {
        async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr> {
            Ok(target_addr)
        }

        async fn bind_udp_association(&self) -> Result<Box<dyn Socks5UdpAssociation>> {
            Err(SocksError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP is not used by this test runtime",
            )))
        }
    }

    fn connector(outbound: DuplexStream) -> TestConnector {
        TestConnector {
            outbound: Mutex::new(Some(outbound)),
        }
    }

    #[tokio::test]
    async fn no_auth_connect_handshake_transfers_bidirectionally() {
        let (server_stream, mut client_stream) = tokio::io::duplex(1024);
        let (outbound, mut destination_stream) = tokio::io::duplex(1024);
        let mut config = Config::<AcceptAuthentication>::default();
        config.set_allow_no_auth(true);
        let socket = Socks5Socket::new(
            server_stream,
            Arc::new(config),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        let task = tokio::spawn(socket.upgrade_to_socks5());

        client_stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client_stream.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [5, 0]);

        client_stream
            .write_all(&[5, 1, 0, 1, 10, 42, 0, 7, 0, 80])
            .await
            .unwrap();
        let mut connect_reply = [0u8; 10];
        client_stream.read_exact(&mut connect_reply).await.unwrap();
        assert_eq!(connect_reply[0..2], [5, 0]);

        client_stream.write_all(b"request").await.unwrap();
        let mut request = [0u8; 7];
        destination_stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");

        destination_stream.write_all(b"response").await.unwrap();
        let mut response = [0u8; 8];
        client_stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");

        drop(client_stream);
        drop(destination_stream);
        assert!(task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn unresolved_domain_keeps_dns_disabled_failure_semantics() {
        let (server_stream, _client_stream) = tokio::io::duplex(128);
        let (outbound, _destination_stream) = tokio::io::duplex(128);
        let mut socket = Socks5Socket::new(
            server_stream,
            Arc::new(Config::<AcceptAuthentication>::default()),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        socket.target_addr = Some(TargetAddr::Domain("peer.example".into(), 443));

        let error = socket.execute_command_connect().await.unwrap_err();

        assert!(matches!(error, SocksError::Io(_)));
    }

    #[tokio::test]
    async fn password_authentication_rejection_preserves_wire_reply() {
        let (server_stream, mut client_stream) = tokio::io::duplex(128);
        let (outbound, _destination_stream) = tokio::io::duplex(128);
        let config =
            Config::<DenyAuthentication>::default().with_authentication(SimpleUserPassword {
                username: "user".to_string(),
                password: "correct".to_string(),
            });
        let socket = Socks5Socket::new(
            server_stream,
            Arc::new(config),
            connector(outbound),
            Arc::new(TestRuntime),
        );
        let task = tokio::spawn(socket.upgrade_to_socks5());

        client_stream.write_all(&[5, 1, 2]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client_stream.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [5, 2]);

        client_stream
            .write_all(&[
                1, 4, b'u', b's', b'e', b'r', 5, b'w', b'r', b'o', b'n', b'g',
            ])
            .await
            .unwrap();
        let mut auth_reply = [0u8; 2];
        client_stream.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [1, 0xff]);

        let err = task
            .await
            .unwrap()
            .err()
            .expect("wrong password must reject authentication");
        assert!(matches!(err, SocksError::AuthenticationRejected(_)));
    }

    /// Relays between two in-memory peers and reports when the relay ends.
    fn spawn_transfer() -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<Instant>) {
        let (inbound, client) = tokio::io::duplex(64);
        let (outbound, destination) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            transfer(inbound, outbound).await.unwrap();
            Instant::now()
        });
        (client, destination, task)
    }

    async fn wait_released(task: tokio::task::JoinHandle<Instant>) -> Instant {
        tokio::time::timeout(HALF_CLOSE_IDLE_TIMEOUT * 3, task)
            .await
            .expect("half-closed transfer must be released")
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn fully_open_idle_transfer_stays_open() {
        let (mut client, mut destination, task) = spawn_transfer();

        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT * 10).await;
        assert!(!task.is_finished());

        client.write_all(b"ping").await.unwrap();
        let mut request = [0u8; 4];
        destination.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");

        drop(client);
        drop(destination);
        task.await.unwrap();
    }

    async fn half_close_deadline_follows_last_progress(client_closes_first: bool) {
        let (mut client, mut destination, task) = spawn_transfer();
        let (closing, remaining) = if client_closes_first {
            (&mut client, &mut destination)
        } else {
            (&mut destination, &mut client)
        };

        // The idle limit only starts with the half-close.
        tokio::time::sleep(Duration::from_secs(17)).await;
        closing.shutdown().await.unwrap();
        let mut forwarded = Vec::new();
        remaining.read_to_end(&mut forwarded).await.unwrap();
        assert!(forwarded.is_empty());

        // Data on the remaining direction restarts the limit.
        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT - Duration::from_secs(1)).await;
        remaining.write_all(b"late").await.unwrap();
        let mut late = [0u8; 4];
        closing.read_exact(&mut late).await.unwrap();
        assert_eq!(&late, b"late");
        let last_progress = Instant::now();

        tokio::time::sleep(HALF_CLOSE_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert!(!task.is_finished());
        let finished = wait_released(task).await;
        assert_eq!(finished - last_progress, HALF_CLOSE_IDLE_TIMEOUT);

        // Dropping both relay ends delivers EOF to the side still reading.
        let mut rest = Vec::new();
        closing.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn client_half_close_releases_silent_destination() {
        half_close_deadline_follows_last_progress(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn destination_half_close_releases_silent_client() {
        half_close_deadline_follows_last_progress(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_transfer_relays_paced_response() {
        let (mut client, mut destination, task) = spawn_transfer();

        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        destination.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");

        // Each gap stays below the limit while the response spans five limits.
        let gap = HALF_CLOSE_IDLE_TIMEOUT - Duration::from_secs(1);
        let responder = async {
            for chunk in 0..5u8 {
                tokio::time::sleep(gap).await;
                destination.write_all(&[chunk; 256]).await.unwrap();
            }
            destination.shutdown().await.unwrap();
        };
        let reader = async {
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        };
        let ((), response) = tokio::join!(responder, reader);

        let expected: Vec<u8> = (0..5u8).flat_map(|chunk| [chunk; 256]).collect();
        assert_eq!(response, expected);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_transfer_releases_blocked_writer() {
        let (mut client, mut destination, task) = spawn_transfer();
        let start = Instant::now();

        client.shutdown().await.unwrap();
        // The client never reads, so the relay cannot deliver the response.
        let writer = tokio::spawn(async move { destination.write_all(&[7u8; 64 * 1024]).await });

        let finished = wait_released(task).await;
        assert_eq!(finished - start, HALF_CLOSE_IDLE_TIMEOUT);
        assert!(writer.await.unwrap().is_err());
        drop(client);
    }

    /// Relays the request of a client that sent it and closed: the rest of
    /// the request is still readable, but writing the response fails.
    fn spawn_dropped_client_transfer(
        request: Vec<u8>,
    ) -> (DuplexStream, tokio::task::JoinHandle<Instant>) {
        let closed_client = tokio::io::duplex(64).0;
        let inbound = tokio::io::join(std::io::Cursor::new(request), closed_client);
        let (outbound, destination) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            transfer(inbound, outbound).await.unwrap();
            Instant::now()
        });
        (destination, task)
    }

    fn request_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_response_still_relays_the_request() {
        let request = request_bytes(256 * 1024);
        let (destination, task) = spawn_dropped_client_transfer(request.clone());
        let (mut reader, mut writer) = tokio::io::split(destination);

        // The destination answers before it reads the request and keeps its
        // side open.
        writer.write_all(b"response").await.unwrap();
        let mut received = Vec::new();
        reader.read_to_end(&mut received).await.unwrap();
        let request_shutdown = Instant::now();
        assert!(
            received == request,
            "request truncated: {} bytes",
            received.len()
        );

        let finished = task.await.unwrap();
        assert_eq!(finished - request_shutdown, REQUEST_SHUTDOWN_GRACE);
        drop(writer);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_response_with_stalled_request_is_capped_by_the_limit() {
        let (destination, task) = spawn_dropped_client_transfer(request_bytes(256 * 1024));
        let (_reader, mut writer) = tokio::io::split(destination);

        // The destination answers but never reads the request.
        writer.write_all(b"response").await.unwrap();
        let dropped = Instant::now();

        let finished = task.await.unwrap();
        assert_eq!(finished - dropped, RESPONSE_DROPPED_LIMIT);
    }
}

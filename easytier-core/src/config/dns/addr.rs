use anyhow::{anyhow, bail, ensure};
use easytier_proto::common::Url as ProtoUrl;
use easytier_proto::utils::RepeatedMessageModel;
use hickory_net::xfer::Protocol;
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use url::Url;

/// The protocols a nameserver may speak. An entry that leaves the protocol out
/// covers every one of them, the same way an EasyTier listener does.
const SUPPORTED_PROTOCOLS: &[Protocol] = &[Protocol::Udp, Protocol::Tcp];

/// One configured nameserver entry: a protocol, an address and a port, each of
/// which may be left to the defaults.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct NameServerAddr {
    protocol: Option<Protocol>,
    ip: IpAddr,
    port: Option<u16>,
}

impl NameServerAddr {
    /// A fully resolved endpoint.
    pub const fn new(protocol: Protocol, addr: SocketAddr) -> Self {
        Self {
            protocol: Some(protocol),
            ip: addr.ip(),
            port: Some(addr.port()),
        }
    }

    /// The endpoints this entry covers, with protocol and port resolved.
    pub fn endpoints(&self) -> impl Iterator<Item = NameServerAddr> + use<> {
        let (chosen, ip, port) = (self.protocol, self.ip, self.port);
        SUPPORTED_PROTOCOLS
            .iter()
            .copied()
            .filter(move |protocol| chosen.is_none_or(|chosen| chosen == *protocol))
            .map(move |protocol| NameServerAddr {
                protocol: Some(protocol),
                ip,
                port: Some(port.unwrap_or_else(|| protocol.default_port())),
            })
    }

    pub fn protocol(&self) -> Option<Protocol> {
        self.protocol
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.ip, self.port?))
    }
}

impl TryFrom<String> for NameServerAddr {
    type Error = <Self as FromStr>::Err;

    fn try_from(entry: String) -> Result<Self, Self::Error> {
        entry.parse()
    }
}

/// Parses one entry. Accepts what an EasyTier listener accepts: `5353`,
/// `1.1.1.1`, `1.1.1.1:53`, `udp`, `udp:5353` and `udp://1.1.1.1:53`.
impl FromStr for NameServerAddr {
    type Err = anyhow::Error;

    fn from_str(entry: &str) -> Result<Self, Self::Err> {
        let entry = entry.trim();
        ensure!(
            !entry.is_empty(),
            "DNS nameserver address must not be empty"
        );

        if let Some(protocol) = protocol_from_str(entry) {
            return Ok(NameServerAddr {
                protocol: Some(protocol),
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: None,
            });
        }
        if let Ok(port) = entry.parse::<u16>() {
            return Ok(port.into());
        }
        if let Ok(ip) = entry.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(ip.into());
        }
        if let Ok(addr) = entry.parse::<SocketAddr>() {
            return Ok(addr.into());
        }

        let Some((scheme, rest)) = entry.split_once(':') else {
            bail!("invalid DNS nameserver address {entry:?}");
        };
        let protocol = protocol_from_str(scheme)
            .ok_or_else(|| anyhow!("unsupported DNS protocol {scheme:?}"))?;
        let rest = rest.trim_start_matches("//");

        let (ip, port) = if rest.is_empty() {
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), None)
        } else if let Ok(port) = rest.parse::<u16>() {
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(port))
        } else if let Ok(addr) = rest.parse::<SocketAddr>() {
            (addr.ip(), Some(addr.port()))
        } else {
            (
                rest.trim_matches(['[', ']'])
                    .parse()
                    .map_err(|_| anyhow!("invalid DNS nameserver address {rest:?}"))?,
                None,
            )
        };

        Ok(NameServerAddr {
            protocol: Some(protocol),
            ip,
            port,
        })
    }
}

impl Display for NameServerAddr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match (self.protocol, self.ip.is_unspecified(), self.port) {
            (Some(protocol), true, None) => write!(f, "{protocol}"),
            (Some(protocol), true, Some(port)) => write!(f, "{protocol}:{port}"),
            (Some(protocol), false, None) => write!(f, "{protocol}://{}", self.ip),
            (Some(protocol), false, Some(port)) => {
                write!(f, "{protocol}://{}", SocketAddr::new(self.ip, port))
            }
            (None, true, Some(port)) => write!(f, "{port}"),
            (None, false, Some(port)) => write!(f, "{}", SocketAddr::new(self.ip, port)),
            (None, _, None) => write!(f, "{}", self.ip),
        }
    }
}

impl From<NameServerAddr> for String {
    fn from(value: NameServerAddr) -> Self {
        value.to_string()
    }
}

impl From<IpAddr> for NameServerAddr {
    fn from(ip: IpAddr) -> Self {
        Self {
            protocol: None,
            ip,
            port: None,
        }
    }
}

impl From<u16> for NameServerAddr {
    fn from(port: u16) -> Self {
        Self {
            protocol: None,
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port: Some(port),
        }
    }
}

impl From<SocketAddr> for NameServerAddr {
    fn from(addr: SocketAddr) -> Self {
        Self {
            protocol: None,
            ip: addr.ip(),
            port: Some(addr.port()),
        }
    }
}

impl TryFrom<&Url> for NameServerAddr {
    type Error = anyhow::Error;

    fn try_from(url: &Url) -> Result<Self, Self::Error> {
        let protocol = protocol_from_str(url.scheme())
            .ok_or_else(|| anyhow!("unsupported DNS protocol {:?}", url.scheme()))?;
        let ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
            Some(url::Host::Domain(domain)) => domain
                .parse()
                .map_err(|_| anyhow!("invalid DNS nameserver address {domain:?}"))?,
            None => bail!("DNS nameserver address has no host"),
        };
        Ok(Self {
            protocol: Some(protocol),
            ip,
            port: Some(url.port().unwrap_or_else(|| protocol.default_port())),
        })
    }
}

impl TryFrom<&ProtoUrl> for NameServerAddr {
    type Error = anyhow::Error;

    fn try_from(value: &ProtoUrl) -> Result<Self, Self::Error> {
        (&Url::try_from(value)?).try_into()
    }
}

impl From<&NameServerAddr> for ProtoUrl {
    fn from(value: &NameServerAddr) -> Self {
        Url::parse(&value.to_string())
            .expect("a nameserver address is always a valid url")
            .into()
    }
}

impl From<NameServerAddr> for ProtoUrl {
    fn from(value: NameServerAddr) -> Self {
        (&value).into()
    }
}

/// The nameserver entries a configuration states.
pub type NameServerAddrGroup = RepeatedMessageModel<NameServerAddr>;

fn protocol_from_str(scheme: &str) -> Option<Protocol> {
    SUPPORTED_PROTOCOLS
        .iter()
        .copied()
        .find(|protocol| protocol.as_str().eq_ignore_ascii_case(scheme))
}

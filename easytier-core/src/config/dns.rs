//! Structured DNS configuration, zone validation, and export helpers.

pub mod addr;
pub mod zone;

use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use crate::config::ConfigBase;
use anyhow::{Context as _, ensure};
use easytier_proto::common::RepeatedString;
use easytier_proto::core_config::{DnsConfigRaw, RepeatedDnsZoneConfigRaw};
use easytier_proto::dns::GetExportConfigResponse;
use hickory_proto::rr::{LowerName, Name};
use idna::AsciiDenyList;

pub use addr::{NameServerAddr, NameServerAddrGroup};
use optionize::Upgrade;
pub use zone::{
    DnsRecord, FallthroughGroup, RecordGroup, ZoneConfig, ZoneConfigGroup, ZoneConfigParsed,
};

/// The address a node's own magic DNS answers on when the configuration does
/// not name another one.
pub const DNS_DEFAULT_SERVER_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 101);

pub static DNS_DEFAULT_DOMAIN: LazyLock<LowerName> =
    LazyLock::new(|| LowerName::from_str("et.net.").unwrap());

pub static DNS_DEFAULT_ADDRESSES: LazyLock<NameServerAddrGroup> = LazyLock::new(|| {
    [NameServerAddr::from(IpAddr::V4(DNS_DEFAULT_SERVER_IP))]
        .into_iter()
        .collect()
});

/// Maps an OS hostname onto a DNS label: IDNA where possible, then ASCII
/// alphanumerics, with labels trimmed and truncated. System hostnames may hold
/// characters DNS does not allow (container names use `_`, for instance), and
/// the node's own zone name is derived from one, so this path leniently repairs
/// it instead of dropping the zone.
fn sanitize(name: impl AsRef<str>) -> String {
    let name = name.as_ref();
    let dot = name.ends_with('.');
    let mut name = idna::domain_to_ascii_cow(name.as_bytes(), AsciiDenyList::EMPTY)
        .unwrap_or_default()
        .into_owned()
        .to_lowercase()
        .split('.')
        .map(|label| {
            label
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .take(63)
                .collect::<String>()
                .trim_matches('-')
                .to_string()
        })
        .filter(|label| !label.is_empty())
        .collect::<Vec<_>>()
        .join(".");
    name.truncate(253);
    if dot {
        name.push('.');
    }
    name
}

/// The node label derived from the hostname when `dns.name` is not set.
fn parse_hostname(name: impl AsRef<str>) -> LowerName {
    let name = name.as_ref();
    if let Ok(name) = name.parse() {
        name
    } else {
        let sanitized = sanitize(name);
        tracing::debug!("invalid name: {}, sanitized to: {}", name, sanitized);
        sanitized.parse().unwrap_or_default()
    }
}

/// Parses a configured DNS name, normalizing it to FQDN. `allow_root` admits
/// the root zone, which only a zone origin may be.
pub fn parse_name(name: impl AsRef<str>, allow_root: bool) -> anyhow::Result<LowerName> {
    let trimmed = name.as_ref().trim();
    ensure!(!trimmed.is_empty(), "DNS name must not be empty");
    let mut name: Name = trimmed.parse().context("invalid DNS name")?;
    ensure!(allow_root || !name.is_root(), "DNS name must not be root");
    name.set_fqdn(true);
    Ok(LowerName::new(&name))
}

#[optionize::optionized]
#[optionize(object = DnsConfigRaw)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfigParsed {
    #[optionize(name = "zone", as = RepeatedDnsZoneConfigRaw, with(try_from), default = |_| ZoneConfigGroup::default())]
    pub zones: ZoneConfigGroup,
    #[optionize(as = String, with(try_from = |domain| parse_name(&domain, false), into = |domain| domain.to_string()), default = |_| DNS_DEFAULT_DOMAIN.clone())]
    pub domain: LowerName,
    #[optionize(default = |_| false)]
    pub disabled: bool,
    /// The node label, or `None` to derive it from the hostname. The raw form
    /// cannot tell an absent field from an empty one, so it spells `None` as "".
    #[optionize(
        as = String,
        with(try_from = |name| {
            if name.trim().is_empty() {
                Ok(None)
            } else {
                parse_name(&name, false).map(Some)
            }
        }, into = |name| name.map(|name| name.to_string()).unwrap_or_default()),
        default = |_| None
    )]
    pub name: Option<LowerName>,
    #[optionize(as = RepeatedString, with(try_from), default = |_| DNS_DEFAULT_ADDRESSES.clone())]
    pub addresses: NameServerAddrGroup,
    #[optionize(as = RepeatedString, with(try_from), default = |_| NameServerAddrGroup::default())]
    pub listeners: NameServerAddrGroup,
}

pub type DnsConfig = ConfigBase<DnsConfigRaw, DnsConfigParsed>;

impl TryFrom<DnsConfigRaw> for DnsConfig {
    type Error = anyhow::Error;

    fn try_from(raw: DnsConfigRaw) -> Result<Self, Self::Error> {
        let parsed: DnsConfigParsed = raw
            .clone()
            .upgrade()
            .map_err(|errors| anyhow::anyhow!("{errors}"))?;
        Ok(Self::new(parsed, raw))
    }
}

pub type DnsExportConfig = GetExportConfigResponse;

impl DnsConfig {
    fn self_zone(&self, hostname: &str, ipv4: Option<Ipv4Addr>, ipv6: Vec<Ipv6Addr>) -> ZoneConfig {
        let name: Name = self
            .name
            .clone()
            .unwrap_or_else(|| parse_hostname(hostname))
            .into();
        let domain: Name = self.domain.clone().into();
        let fqdn: LowerName = name.append_domain(&domain).unwrap_or_default().into();
        ZoneConfig::self_zone(fqdn, ipv4, ipv6)
    }

    /// The domain resolvers complete bare names with, unless it is the root.
    pub fn search_domain(&self) -> Option<&LowerName> {
        (!self.domain.is_root()).then_some(&self.domain)
    }

    /// The domains this node answers for: the search domain, then every zone
    /// origin other than the root.
    pub fn match_domains(&self) -> impl Iterator<Item = &LowerName> {
        self.search_domain().into_iter().chain(
            self.zones
                .iter()
                .map(|zone| &zone.origin)
                .filter(|origin| !origin.is_root()),
        )
    }

    pub fn iter_zones<'a>(
        &'a self,
        hostname: &str,
        ipv4: Option<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
    ) -> impl Iterator<Item = ZoneConfig> + 'a {
        iter::once(self.self_zone(hostname, ipv4, ipv6)).chain(self.zones.iter().cloned())
    }

    pub fn export_config(
        &self,
        hostname: &str,
        ipv4: Option<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
    ) -> DnsExportConfig {
        if self.disabled {
            return DnsExportConfig::default();
        }
        let zones = self
            .iter_zones(hostname, ipv4, ipv6)
            .filter(|zone| zone.export)
            .map(ZoneConfig::into_raw)
            .collect::<Vec<_>>();

        DnsExportConfig {
            zones: Some(zones.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[test]
    fn parse_matrix_cases() {
        let cases = [
            ["Example.COM.", "example.com."],
            ["a_b!.et.net.", "a-b.et.net."],
            ["foo..bar.com.", "foo.bar.com."],
            [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com.",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com.",
            ],
            ["___", "___"],
            ["!", ""],
            ["", ""],
        ];

        for [input, expected] in cases {
            let parsed = parse_hostname(input);
            let expected: LowerName = expected.parse().unwrap();
            assert_eq!(
                parsed, expected,
                "parse_hostname({input:?}) should equal {expected:?}, got {parsed:?}"
            );
        }
    }

    #[test]
    fn toml_and_json_roundtrip_structured_dns_schema() {
        #[derive(Debug, Deserialize, Serialize)]
        struct Doc {
            dns: DnsConfig,
        }

        let input = r#"
[dns]
disabled = false
name = "edge-node"
domain = "mesh.test"
addresses = ["100.100.100.101", "udp://100.100.100.102:53"]
listeners = ["5353", "127.0.0.1:5354", "tcp://127.0.0.1:5355"]

[[dns.zone]]
origin = "svc.mesh.test"
ttl = 60
export = true
records = [
    { name = "@", type = "A", value = "10.20.30.40" },
    { name = "www", type = "CNAME", value = "svc.mesh.test." },
]
forwarders = ["1.1.1.1", "tcp://8.8.8.8:53"]
fallthrough = ["NXDomain", "ServFail"]
"#;

        let doc: Doc = toml::from_str(input).unwrap();
        assert!(!doc.dns.disabled);
        assert_eq!(doc.dns.domain, "mesh.test.".parse().unwrap());
        assert_eq!(doc.dns.addresses.len(), 2);
        assert_eq!(doc.dns.listeners.len(), 3);
        // A bare address covers every supported protocol when it is bound.
        assert_eq!(doc.dns.addresses[0].endpoints().count(), 2);
        assert_eq!(doc.dns.zones.len(), 1);
        assert!(doc.dns.zones[0].export);
        assert_eq!(doc.dns.zones[0].fallthrough.len(), 2);

        let dumped_toml = toml::to_string(&doc).unwrap();
        let reparsed_toml: Doc = toml::from_str(&dumped_toml).unwrap();
        assert_eq!(reparsed_toml.dns, doc.dns);
        assert_eq!(reparsed_toml.dns.raw(), doc.dns.raw());

        let json = serde_json::to_string(&doc).unwrap();
        let reparsed_json: Doc = serde_json::from_str(&json).unwrap();
        assert_eq!(reparsed_json.dns, doc.dns);
        assert_eq!(reparsed_json.dns.raw(), doc.dns.raw());
    }
}

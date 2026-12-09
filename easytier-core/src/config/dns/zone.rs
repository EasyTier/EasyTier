use super::addr::NameServerAddrGroup;
use super::parse_name;
use crate::config::ConfigBase;
use anyhow::{anyhow, ensure};
use easytier_proto::common::RepeatedString;
use easytier_proto::core_config::{
    DnsRecordRaw, DnsRecordType, DnsResponseCode, DnsZoneConfigRaw, RepeatedDnsRecordRaw,
    RepeatedDnsResponseCode,
};
use easytier_proto::utils::RepeatedMessageModel;
use hickory_proto::rr::LowerName;
use hickory_proto::serialize::txt::Parser;
use optionize::{Downgrade, Upgrade};
use std::fmt::{Display, Formatter};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The response codes a zone falls through on. An absent list falls through on
/// any response, while an explicitly empty list never falls through.
pub type FallthroughGroup = RepeatedMessageModel<DnsResponseCode>;

/// One validated DNS resource record, rendered as an RR line for zone data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: DnsRecordType,
    pub ttl: Option<u32>,
    pub value: String,
}

impl TryFrom<DnsRecordRaw> for DnsRecord {
    type Error = anyhow::Error;

    fn try_from(raw: DnsRecordRaw) -> Result<Self, Self::Error> {
        ensure!(
            !raw.name.is_empty(),
            "name: DNS record name must not be empty"
        );
        ensure!(
            !raw.name.starts_with('$')
                && !raw
                    .name
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '(' | ')')),
            "name: invalid DNS record name {:?}",
            raw.name
        );

        let rtype = DnsRecordType::try_from(raw.r#type)
            .map_err(|_| anyhow!("type: unsupported DNS record type {}", raw.r#type))?;
        ensure!(
            rtype != DnsRecordType::Unspecified,
            "type: DNS record type is required"
        );

        let value = raw
            .value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("value: DNS record value (RDATA) is required"))?;
        ensure!(
            !value
                .chars()
                .any(|c| matches!(c, '\r' | '\n') || c.is_control()),
            "value: DNS record value must not contain newlines or control characters"
        );

        Ok(Self {
            name: raw.name,
            rtype,
            ttl: raw.ttl,
            value: value.to_owned(),
        })
    }
}

impl From<DnsRecord> for DnsRecordRaw {
    fn from(value: DnsRecord) -> Self {
        Self {
            name: value.name,
            r#type: value.rtype as i32,
            ttl: value.ttl,
            value: Some(value.value),
        }
    }
}

impl Display for DnsRecord {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.ttl {
            Some(ttl) => write!(
                f,
                "{} {} IN {} {}",
                self.name,
                ttl,
                self.rtype.as_str_name(),
                self.value
            ),
            None => write!(
                f,
                "{} IN {} {}",
                self.name,
                self.rtype.as_str_name(),
                self.value
            ),
        }
    }
}

/// The validated records of a zone.
pub type RecordGroup = RepeatedMessageModel<DnsRecord>;

/// A parsed zone configuration.
#[optionize::optionized]
#[optionize(object = DnsZoneConfigRaw)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneConfigParsed {
    #[optionize(as = String, with(try_from = |origin| parse_name(&origin, true), into = |origin| origin.to_string()))]
    pub origin: LowerName,
    #[optionize(default = |_| 0)]
    pub ttl: u32,
    #[optionize(as = RepeatedDnsRecordRaw, with(try_from), default = |_| RecordGroup::default())]
    pub records: RecordGroup,
    #[optionize(as = RepeatedString, with(try_from), default = |_| NameServerAddrGroup::default())]
    pub forwarders: NameServerAddrGroup,
    /// The response codes that fall through to the forwarders. An absent list
    /// falls through on any response; an explicitly empty list never does.
    #[optionize(as = RepeatedDnsResponseCode, with(try_from), default = |_| [DnsResponseCode::Any].into_iter().collect())]
    pub fallthrough: FallthroughGroup,
    #[optionize(default = |_| false)]
    pub export: bool,
}

/// Renders the validated zone as zone-file text, which hickory parses into the
/// runtime record sets.
impl Display for ZoneConfigParsed {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "$ORIGIN {}", self.origin)?;
        writeln!(f, "$TTL {}", self.ttl)?;
        for record in self.records.iter() {
            writeln!(f, "{record}")?;
        }
        Ok(())
    }
}

pub type ZoneConfig = ConfigBase<DnsZoneConfigRaw, ZoneConfigParsed>;

/// The zones configured for this node, in declaration order.
pub type ZoneConfigGroup = RepeatedMessageModel<ZoneConfig>;

impl From<ZoneConfig> for DnsZoneConfigRaw {
    fn from(value: ZoneConfig) -> Self {
        value.into_raw()
    }
}

impl TryFrom<DnsZoneConfigRaw> for ZoneConfig {
    type Error = anyhow::Error;

    fn try_from(raw: DnsZoneConfigRaw) -> Result<Self, Self::Error> {
        let parsed: ZoneConfigParsed = raw
            .clone()
            .upgrade()
            .map_err(|errors| anyhow!("{errors}"))?;

        // Let hickory validate the record data: the rendered zone is exactly
        // what the runtime parses, so no presentation-format rules are
        // duplicated here.
        Parser::new(&parsed.to_string(), None, None)
            .parse()
            .map_err(|error| anyhow!("records: failed to parse zone data: {error}"))?;

        Ok(Self::new(parsed, raw))
    }
}

impl ZoneConfig {
    pub fn self_zone(origin: LowerName, ipv4: Option<Ipv4Addr>, ipv6: Vec<Ipv6Addr>) -> Self {
        let mut records = Vec::new();

        if let Some(ipv4) = ipv4 {
            records.push(DnsRecord {
                name: "@".to_owned(),
                rtype: DnsRecordType::A,
                ttl: None,
                value: ipv4.to_string(),
            });
        }
        for ipv6 in ipv6 {
            records.push(DnsRecord {
                name: "@".to_owned(),
                rtype: DnsRecordType::Aaaa,
                ttl: None,
                value: ipv6.to_string(),
            });
        }

        let parsed = ZoneConfigParsed {
            origin,
            ttl: 0,
            records: records.into(),
            forwarders: NameServerAddrGroup::default(),
            fallthrough: [DnsResponseCode::Any].into_iter().collect(),
            export: true,
        };
        let raw = parsed.clone().downgrade();

        Self::new(parsed, raw)
    }
}

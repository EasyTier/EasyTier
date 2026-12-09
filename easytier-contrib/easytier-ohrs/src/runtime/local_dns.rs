use super::{ASYNC_RUNTIME, INSTANCE_MANAGER};
use easytier::common::config::ConfigLoader;
use easytier_core::config::dns::{DnsConfig, parse_name};
use easytier_core::config::toml::DEFAULT_ET_DNS_ZONE;
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{LowerName, Name, RData, Record, RecordSet, RecordType, RrKey};
use hickory_proto::serialize::txt::Parser;
use once_cell::sync::Lazy;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

pub const MAGIC_DNS_FAKE_IP: Ipv4Addr = easytier_core::config::dns::DNS_DEFAULT_SERVER_IP;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDnsState {
    pub running: bool,
    pub server_ip: String,
    pub zones: Vec<String>,
    pub record_count: usize,
    pub query_count: u64,
    pub hit_count: u64,
}

#[derive(Clone, Debug)]
struct ZoneData {
    origin: LowerName,
    records: BTreeMap<RrKey, RecordSet>,
    owner_names: BTreeSet<LowerName>,
    soa: Record,
}

#[derive(Clone, Debug, Default)]
struct DnsCatalog {
    zones: BTreeMap<LowerName, ZoneData>,
    zone_strings: Vec<String>,
    record_count: usize,
}

static DNS_CATALOG: Lazy<RwLock<Arc<DnsCatalog>>> =
    Lazy::new(|| RwLock::new(Arc::new(DnsCatalog::default())));
static QUERY_COUNT: AtomicU64 = AtomicU64::new(0);
static HIT_COUNT: AtomicU64 = AtomicU64::new(0);
static CUSTOM_UPSTREAM_SERVERS: Lazy<RwLock<Vec<SocketAddr>>> =
    Lazy::new(|| RwLock::new(Vec::new()));
static PACKET_REGISTRATIONS: Lazy<Mutex<HashSet<Uuid>>> = Lazy::new(|| Mutex::new(HashSet::new()));
static REFRESH_LOCK: Lazy<tokio::sync::Mutex<()>> = Lazy::new(|| tokio::sync::Mutex::new(()));

#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsZone {
    origin: LowerName,
    records: BTreeMap<RrKey, RecordSet>,
}

fn parse_zone(content: &str) -> anyhow::Result<(LowerName, BTreeMap<RrKey, RecordSet>)> {
    let (origin, records) = Parser::new(content, None, None)
        .parse()
        .map_err(|error| anyhow::anyhow!("failed to parse zone data: {error}"))?;
    Ok((LowerName::from(origin), records))
}

fn compile_configured_zones(dns: &DnsConfig) -> BTreeMap<LowerName, DnsZone> {
    let mut out = BTreeMap::new();
    for zone in &dns.zones {
        if let Ok((origin, records)) = parse_zone(&zone.to_string()) {
            out.entry(origin.clone())
                .and_modify(|existing: &mut DnsZone| existing.records.extend(records.clone()))
                .or_insert(DnsZone { origin, records });
        }
    }
    out
}

#[allow(deprecated)]
fn dns_domain(config: &impl ConfigLoader) -> anyhow::Result<LowerName> {
    let dns = config.get_dns().map(DnsConfig::into_raw);
    if let Some(domain) = dns.as_ref().and_then(|dns| dns.domain.as_deref()) {
        return parse_name(domain, false);
    }
    if let Some(legacy) = config.get_flags_patch().tld_dns_zone.as_deref()
        && !legacy.is_empty()
    {
        return parse_name(legacy, false);
    }
    parse_name(DEFAULT_ET_DNS_ZONE, false)
}

fn parse_dns_server_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

pub fn set_custom_dns_servers(servers: Vec<String>) {
    let parsed: Vec<SocketAddr> = servers
        .iter()
        .filter_map(|s| parse_dns_server_addr(s))
        .collect();
    if let Ok(mut guard) = CUSTOM_UPSTREAM_SERVERS.write() {
        *guard = parsed;
    }
}

pub fn local_dns_state() -> LocalDnsState {
    let catalog = DNS_CATALOG.read().map(|g| g.clone()).unwrap_or_default();
    let has_registrations = PACKET_REGISTRATIONS
        .lock()
        .ok()
        .is_some_and(|g| !g.is_empty());
    LocalDnsState {
        running: has_registrations && !catalog.zones.is_empty(),
        server_ip: MAGIC_DNS_FAKE_IP.to_string(),
        zones: catalog.zone_strings.clone(),
        record_count: catalog.record_count,
        query_count: QUERY_COUNT.load(Ordering::Relaxed),
        hit_count: HIT_COUNT.load(Ordering::Relaxed),
    }
}

fn default_soa_record(origin: &LowerName) -> Record {
    let origin_name = Name::from(origin);
    let mname = Name::from_str(&format!("ns.{origin}")).unwrap_or_else(|_| origin_name.clone());
    let rname =
        Name::from_str(&format!("hostmaster.{origin}")).unwrap_or_else(|_| origin_name.clone());
    let soa = SOA::new(mname, rname, 2023101001, 7200, 3600, 1209600, 60);
    Record::from_rdata(origin_name, 60, RData::SOA(soa))
}

fn sanitize_hostname_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c| c == '-' || c == '.');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn build_auto_host_name(hostname: &str, origin: &LowerName) -> Option<Name> {
    let raw_fqdn = format!("{hostname}.{origin}");
    if let Ok(mut name) = Name::from_str(&raw_fqdn) {
        name.set_fqdn(true);
        let lower = name.to_lowercase();
        if Name::from(origin).zone_of(&lower) {
            return Some(lower);
        }
    }
    let sanitized = sanitize_hostname_label(hostname)?;
    let fallback_fqdn = format!("{sanitized}.{origin}");
    let mut name = Name::from_str(&fallback_fqdn).ok()?;
    name.set_fqdn(true);
    let lower = name.to_lowercase();
    Name::from(origin).zone_of(&lower).then_some(lower)
}

#[derive(Default)]
struct ZoneContribution {
    auto_domain: Option<LowerName>,
    auto_hosts: Vec<(String, Ipv4Addr)>,
    configured_zones: BTreeMap<LowerName, DnsZone>,
}

fn build_catalog_from_contributions(contributions: Vec<ZoneContribution>) -> DnsCatalog {
    let mut origins: BTreeSet<LowerName> = BTreeSet::new();
    let mut configured_merged: BTreeMap<LowerName, BTreeMap<RrKey, RecordSet>> = BTreeMap::new();
    let mut auto_by_origin: BTreeMap<LowerName, Vec<(String, Ipv4Addr)>> = BTreeMap::new();

    for contrib in contributions {
        if let Some(domain) = contrib.auto_domain {
            origins.insert(domain.clone());
            auto_by_origin
                .entry(domain)
                .or_default()
                .extend(contrib.auto_hosts);
        }
        for (origin, zone) in contrib.configured_zones {
            origins.insert(origin.clone());
            let target = configured_merged.entry(origin).or_default();
            for (key, incoming) in zone.records {
                let cname_conflict = if key.record_type == RecordType::CNAME {
                    target.keys().any(|existing| {
                        existing.name == key.name && existing.record_type != RecordType::CNAME
                    })
                } else {
                    target.contains_key(&RrKey::new(key.name.clone(), RecordType::CNAME))
                };
                if cname_conflict {
                    continue;
                }
                match target.get_mut(&key) {
                    None => {
                        target.insert(key, incoming);
                    }
                    Some(current) => {
                        if matches!(
                            key.record_type,
                            RecordType::CNAME | RecordType::ANAME | RecordType::SOA
                        ) {
                            continue;
                        }
                        for rec in incoming.records_without_rrsigs() {
                            current.insert(rec.clone(), 0);
                        }
                    }
                }
            }
        }
    }

    let mut zones: BTreeMap<LowerName, ZoneData> = BTreeMap::new();
    let mut total_records = 0usize;

    for origin in origins {
        let mut records: BTreeMap<RrKey, RecordSet> =
            configured_merged.remove(&origin).unwrap_or_default();

        // Merge automatic MagicDNS A records (respecting configured CNAME & A TTLs).
        if let Some(hosts) = auto_by_origin.remove(&origin) {
            for (hostname, ipv4) in hosts {
                let Some(fqdn) = build_auto_host_name(&hostname, &origin) else {
                    continue;
                };
                let owner = LowerName::new(&fqdn);
                if records.contains_key(&RrKey::new(owner.clone(), RecordType::CNAME)) {
                    continue;
                }
                let key = RrKey::new(owner, RecordType::A);
                let ttl = records.get(&key).map(|set| set.ttl()).unwrap_or(1);
                let rec = Record::from_rdata(fqdn.clone(), ttl, RData::A(A(ipv4)));
                let set = records
                    .entry(key)
                    .or_insert_with(|| RecordSet::new(fqdn, RecordType::A, 0));
                set.insert(rec, 0);
            }
        }

        // Ensure SOA exists for authoritative NXDOMAIN / NODATA responses.
        let soa_key = RrKey::new(origin.clone(), RecordType::SOA);
        let soa = if let Some(existing_soa) = records
            .get(&soa_key)
            .and_then(|set| set.records_without_rrsigs().next())
            .cloned()
        {
            existing_soa
        } else {
            let synthesized = default_soa_record(&origin);
            let mut set = RecordSet::new(Name::from(&origin), RecordType::SOA, 0);
            set.insert(synthesized.clone(), 0);
            records.insert(soa_key, set);
            synthesized
        };

        let mut owner_names = BTreeSet::new();
        for (key, set) in &records {
            owner_names.insert(key.name.clone());
            total_records += set.records_without_rrsigs().count();
        }

        zones.insert(
            origin.clone(),
            ZoneData {
                origin,
                records,
                owner_names,
                soa,
            },
        );
    }

    let zone_strings = zones
        .keys()
        .map(|origin| origin.to_string().trim_end_matches('.').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    DnsCatalog {
        zones,
        zone_strings,
        record_count: total_records,
    }
}

pub fn unregister_instance_packet_dns(instance_id: Uuid) {
    if let Ok(mut guard) = PACKET_REGISTRATIONS.lock() {
        guard.remove(&instance_id);
    }
}

pub fn clear_all_packet_dns() {
    if let Ok(mut guard) = PACKET_REGISTRATIONS.lock() {
        guard.clear();
    }
}

/// Rebuilds the in-memory authoritative DNS catalog from all running EasyTier instances
/// and keeps the packet-plane resolver (`100.100.100.101`) synchronized.
/// Returns `true` if the set of authoritative zone origins changed.
pub async fn refresh_all_async() -> bool {
    let _guard = REFRESH_LOCK.lock().await;
    let instance_ids = INSTANCE_MANAGER.instance_ids();

    let mut contributions = Vec::new();
    let mut active_dns_instances: Vec<Uuid> = Vec::new();

    for id in instance_ids {
        let Some(cfg) = INSTANCE_MANAGER.config(id) else {
            continue;
        };
        #[allow(deprecated)]
        let magic_dns_on = cfg.get_flags().accept_dns;
        let dns_cfg = cfg.get_dns().unwrap_or_default();
        let configured_zones = compile_configured_zones(&dns_cfg);
        let has_custom_zones = !configured_zones.is_empty();

        if !magic_dns_on && !has_custom_zones {
            continue;
        }
        active_dns_instances.push(id);

        let mut contrib = ZoneContribution {
            auto_domain: None,
            auto_hosts: Vec::new(),
            configured_zones,
        };

        if magic_dns_on
            && let Ok(domain) = dns_domain(&cfg).or_else(|_| parse_name("et.net", false))
        {
            if let Some(instance) = INSTANCE_MANAGER.instance(id) {
                for route in instance.list_routes().await {
                    if route.hostname.trim().is_empty() {
                        continue;
                    }
                    if let Ok(ip) = route
                        .ipv4_addr
                        .and_then(|inet| inet.address)
                        .ok_or(())
                        .map(Ipv4Addr::from)
                    {
                        contrib.auto_hosts.push((route.hostname, ip));
                    }
                }
            }
            contrib.auto_domain = Some(domain);
        }
        contributions.push(contrib);
    }

    let active_dns_id_set: HashSet<Uuid> = active_dns_instances.iter().copied().collect();
    let stale_ids: Vec<Uuid> = PACKET_REGISTRATIONS
        .lock()
        .ok()
        .map(|guard| {
            guard
                .keys()
                .filter(|id| !active_dns_id_set.contains(id))
                .copied()
                .collect()
        })
        .unwrap_or_default();
    for id in stale_ids {
        unregister_instance_packet_dns(id);
    }

    let new_catalog = Arc::new(build_catalog_from_contributions(contributions));
    let old_zones = DNS_CATALOG
        .read()
        .map(|g| g.zone_strings.clone())
        .unwrap_or_default();

    if let Ok(mut guard) = DNS_CATALOG.write() {
        *guard = new_catalog.clone();
    }

    if new_catalog.zones.is_empty() {
        clear_all_packet_dns();
    } else {
        for id in active_dns_instances {
            if let Ok(mut guard) = PACKET_REGISTRATIONS.lock() {
                guard.insert(id);
            }
        }
    }

    old_zones != new_catalog.zone_strings
}

pub fn refresh_all_sync() -> bool {
    ASYNC_RUNTIME.block_on(refresh_all_async())
}

pub fn stop_all_sync() {
    ASYNC_RUNTIME.block_on(async {
        let _guard = REFRESH_LOCK.lock().await;
        clear_all_packet_dns();
        if let Ok(mut guard) = DNS_CATALOG.write() {
            *guard = Arc::new(DnsCatalog::default());
        }
    });
}

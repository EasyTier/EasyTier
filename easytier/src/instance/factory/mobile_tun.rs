#[cfg(any(mobile, test))]
use std::{collections::BTreeSet, net::IpAddr};

#[cfg(mobile)]
use super::{NativeInstanceManager, NativeInstanceRuntimeHost};
#[cfg(any(mobile, test))]
use crate::instance::shared_virtual_nic::{
    SharedIfConfig, SharedIfConfigClaims, SharedIfConfigConflict,
};
#[cfg(any(mobile, test))]
use easytier_core::config::dns::{DnsConfig, NameServerAddr};
#[cfg(mobile)]
use easytier_core::instance::CoreInstanceState;

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct MobileTunConfig {
    pub instance_ids: Vec<uuid::Uuid>,
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub dns: Option<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    pub match_domains: Vec<String>,
    pub rejected: Vec<MobileTunMemberError>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct MobileTunMemberError {
    pub instance_id: uuid::Uuid,
    pub error: String,
}

#[cfg(any(mobile, test))]
struct MobileTunMember {
    instance_id: uuid::Uuid,
    claims: SharedIfConfigClaims,
    current_claims: Option<SharedIfConfigClaims>,
    /// The member's DNS config, unless its DNS is disabled.
    dns: Option<DnsConfig>,
}

#[cfg(any(mobile, test))]
impl MobileTunMember {
    /// The addresses the member's DNS config serves on.
    fn dns_endpoints(&self) -> impl Iterator<Item = NameServerAddr> + '_ {
        self.dns
            .iter()
            .flat_map(|dns| dns.addresses.iter())
            .flat_map(NameServerAddr::endpoints)
            .filter(|endpoint| !endpoint.ip().is_unspecified())
    }

    fn dns_ips(&self) -> BTreeSet<IpAddr> {
        self.dns_endpoints().map(|endpoint| endpoint.ip()).collect()
    }
}

// VPN profiles take domains without the root label.
#[cfg(any(mobile, test))]
fn domain_name(name: &impl std::fmt::Display) -> String {
    name.to_string().trim_end_matches('.').to_owned()
}

#[cfg(any(mobile, test))]
fn select_members(
    mut members: Vec<MobileTunMember>,
    mut rejected: Vec<MobileTunMemberError>,
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    // Keep unchanged attached members ahead of new or reconfigured members.
    // Routes a member adds at runtime do not make it reconfigured.
    members.sort_by_key(|member| {
        !member
            .current_claims
            .as_ref()
            .is_some_and(|current| current.is_superset(&member.claims))
    });
    let mut ifcfg = SharedIfConfig::default();
    let mut accepted = Vec::new();
    // Members may share DNS addresses, but no member may claim one: the TUN
    // routes them to the elected DNS server.
    let mut dns_ips = BTreeSet::new();
    for member in members {
        let member_dns_ips = member.dns_ips();
        let conflict = if let Err(error) = ifcfg.ensure_disjoint(member.instance_id, &member.claims)
        {
            Some(error.to_string())
        } else if let Some(ip) = dns_ips.iter().find(|&&ip| member.claims.contains(ip)) {
            Some(format!("destination overlaps DNS address {ip}"))
        } else {
            member_dns_ips.iter().find_map(|&ip| {
                ifcfg
                    .owner(ip)
                    .map(|owner| format!("DNS address {ip} overlaps member {owner}"))
            })
        };
        if let Some(error) = conflict {
            rejected.push(MobileTunMemberError {
                instance_id: member.instance_id,
                error,
            });
            continue;
        }
        ifcfg.apply_member_claims(member.instance_id, member.claims.clone());
        dns_ips.extend(member_dns_ips);
        accepted.push(member);
    }
    (accepted, rejected)
}

#[cfg(any(mobile, test))]
fn config_for_members(
    members: &[MobileTunMember],
    rejected: Vec<MobileTunMemberError>,
) -> MobileTunConfig {
    let mut config = MobileTunConfig {
        rejected,
        ..Default::default()
    };
    let mut addresses = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let has_ipv4 = members
        .iter()
        .any(|member| !member.claims.ipv4_addresses.is_empty());
    let has_ipv6 = members
        .iter()
        .any(|member| !member.claims.ipv6_addresses.is_empty());
    let mut dns_servers = Vec::new();
    let mut search_domains = Vec::new();
    let mut match_domains = Vec::new();
    for member in members {
        config.instance_ids.push(member.instance_id);
        for address in &member.claims.ipv4_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for address in &member.claims.ipv6_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for route in &member.claims.ipv4_routes {
            if let Ok(route) = cidr::Ipv4Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        for route in &member.claims.ipv6_routes {
            if let Ok(route) = cidr::Ipv6Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        let mut member_has_dns = false;
        for ip in member.dns_ips() {
            match ip {
                IpAddr::V4(v4) if has_ipv4 => {
                    routes.insert(format!("{v4}/32"));
                    member_has_dns = true;
                }
                IpAddr::V6(v6) if has_ipv6 => {
                    routes.insert(format!("{v6}/128"));
                    member_has_dns = true;
                }
                _ => {}
            }
        }
        for endpoint in member.dns_endpoints() {
            let ip = endpoint.ip();
            let routable = endpoint.port() == Some(53)
                && match ip {
                    IpAddr::V4(_) => has_ipv4,
                    IpAddr::V6(_) => has_ipv6,
                };
            if routable {
                let server = ip.to_string();
                if !dns_servers.contains(&server) {
                    dns_servers.push(server);
                }
                member_has_dns = true;
            }
        }
        if member_has_dns && let Some(dns) = &member.dns {
            if let Some(domain) = dns.search_domain().map(domain_name)
                && !search_domains.contains(&domain)
            {
                search_domains.push(domain);
            }
            for domain in dns.match_domains().map(domain_name) {
                if !match_domains.contains(&domain) {
                    match_domains.push(domain);
                }
            }
        }
    }
    config.instance_ids.sort();
    config.addresses = addresses.into_iter().collect();
    config.routes = routes.into_iter().collect();
    config.dns = dns_servers.first().cloned();
    config.dns_servers = dns_servers;
    config.search_domains = search_domains;
    config.match_domains = match_domains;
    config
}

#[cfg(mobile)]
async fn collect_members(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    let mut members = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = BTreeSet::new();
    for &instance_id in instance_ids {
        if !seen.insert(instance_id) {
            continue;
        }
        let instance = manager.instance(instance_id);
        let runtime = instance
            .as_ref()
            .filter(|instance| instance.state() == CoreInstanceState::Running)
            .and_then(|instance| instance.runtime_host::<NativeInstanceRuntimeHost>())
            .filter(|runtime| runtime.tun_enabled());
        let Some(runtime) = runtime else {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is not running".to_owned(),
            });
            continue;
        };
        let (claims, current_claims, dns) = runtime
            .mobile_tun_claims(&instance.as_ref().unwrap().packet_plane())
            .await;
        members.push(MobileTunMember {
            instance_id,
            claims,
            current_claims,
            dns,
        });
    }
    (members, rejected)
}

#[cfg(mobile)]
pub async fn get_mobile_tun_config(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
) -> MobileTunConfig {
    let (members, rejected) = collect_members(manager, instance_ids).await;
    let (members, rejected) = select_members(members, rejected);
    config_for_members(&members, rejected)
}

#[cfg(any(mobile, test))]
fn is_claim_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|error| error.is::<SharedIfConfigConflict>())
}

#[cfg(mobile)]
pub async fn attach_mobile_tun_fd(
    manager: &NativeInstanceManager,
    fd: i32,
    instance_ids: Option<&[uuid::Uuid]>,
) -> anyhow::Result<MobileTunConfig> {
    let all_ids = manager
        .instances()
        .into_iter()
        .filter(|instance| {
            instance.state() == CoreInstanceState::Running
                && instance
                    .runtime_host::<NativeInstanceRuntimeHost>()
                    .is_some_and(NativeInstanceRuntimeHost::tun_enabled)
        })
        .map(|instance| instance.instance_id())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if fd <= 0 {
        let mut errors = Vec::new();
        for id in all_ids {
            if let Err(error) = attach_member(manager, id, 0, false, None).await {
                errors.push(error.to_string());
            }
        }
        anyhow::ensure!(
            errors.is_empty(),
            "failed to detach mobile TUN fd: {}",
            errors.join("; ")
        );
        return Ok(MobileTunConfig::default());
    }
    let (members, rejected) = collect_members(manager, instance_ids.unwrap_or(&all_ids)).await;
    let (members, mut rejected) = select_members(members, rejected);
    let mut attached = Vec::new();
    // Open once; a rejected member never replaces or tears down this shared fd.
    for member in members {
        match attach_member(
            manager,
            member.instance_id,
            fd,
            attached.is_empty(),
            Some(member.claims.clone()),
        )
        .await
        {
            Ok(()) => attached.push(member),
            Err(error) if is_claim_conflict(&error) => {
                attach_member(manager, member.instance_id, 0, false, None).await?;
                rejected.push(MobileTunMemberError {
                    instance_id: member.instance_id,
                    error: error.to_string(),
                });
            }
            Err(error) => {
                for id in &all_ids {
                    let _ = attach_member(manager, *id, 0, false, None).await;
                }
                return Err(error.context("failed to attach mobile TUN fd"));
            }
        }
    }
    Ok(config_for_members(&attached, rejected))
}

#[cfg(mobile)]
async fn attach_member(
    manager: &NativeInstanceManager,
    instance_id: uuid::Uuid,
    fd: i32,
    replace_tun_fd: bool,
    claims: Option<SharedIfConfigClaims>,
) -> anyhow::Result<()> {
    let instance = manager
        .instance(instance_id)
        .ok_or_else(|| anyhow::anyhow!("instance {instance_id} is unavailable"))?;
    let runtime = instance
        .runtime_host::<NativeInstanceRuntimeHost>()
        .ok_or_else(|| anyhow::anyhow!("native runtime host is unavailable"))?;
    runtime
        .attach_mobile_tun_fd(fd, replace_tun_fd, claims)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::shared_virtual_nic::{SharedIpv4Route, SharedIpv6Route};

    fn dns_config(addresses: &[&str], domain: &str) -> Option<DnsConfig> {
        Some(
            DnsConfig::try_from(easytier_proto::core_config::DnsConfigRaw {
                domain: Some(domain.to_owned()),
                addresses: Some(easytier_proto::common::RepeatedString {
                    items: addresses.iter().map(|addr| (*addr).to_owned()).collect(),
                }),
                ..Default::default()
            })
            .unwrap(),
        )
    }

    fn member(id: u128, address: &str) -> MobileTunMember {
        MobileTunMember {
            instance_id: uuid::Uuid::from_u128(id),
            claims: SharedIfConfigClaims {
                ipv4_addresses: BTreeSet::from([address.parse().unwrap()]),
                ..Default::default()
            },
            current_claims: None,
            dns: None,
        }
    }

    #[test]
    fn routes_every_dns_address_but_serves_only_port_53() {
        let mut member = member(1, "10.0.1.1/24");
        member.dns = Some(
            DnsConfig::try_from(easytier_proto::core_config::DnsConfigRaw {
                domain: Some("et.net".to_owned()),
                addresses: Some(easytier_proto::common::RepeatedString {
                    items: vec![
                        "udp://100.100.100.101:53".to_owned(),
                        "udp://100.100.100.102:5353".to_owned(),
                        "udp://0.0.0.0:53".to_owned(),
                    ],
                }),
                zone: Some(easytier_proto::core_config::RepeatedDnsZoneConfigRaw {
                    items: vec![easytier_proto::core_config::DnsZoneConfigRaw {
                        origin: Some("lab.internal".to_owned()),
                        ..Default::default()
                    }],
                }),
                ..Default::default()
            })
            .unwrap(),
        );
        let config = config_for_members(&[member], Vec::new());
        assert!(config.routes.contains(&"100.100.100.101/32".to_owned()));
        assert!(config.routes.contains(&"100.100.100.102/32".to_owned()));
        assert!(
            !config
                .routes
                .iter()
                .any(|route| route.starts_with("0.0.0.0"))
        );
        assert_eq!(config.dns_servers, vec!["100.100.100.101".to_owned()]);
        assert_eq!(config.search_domains, vec!["et.net".to_owned()]);
        assert_eq!(
            config.match_domains,
            vec!["et.net".to_owned(), "lab.internal".to_owned()]
        );
    }

    #[test]
    fn keeps_attached_member_when_bootstrap_subnets_overlap() {
        let mut existing = member(2, "10.126.126.2/24");
        existing.current_claims = Some(existing.claims.clone());
        let (members, rejected) =
            select_members(vec![member(1, "10.126.126.1/24"), existing], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.addresses, vec!["10.126.126.2/24"]);
        assert_eq!(config.routes, vec!["10.126.126.0/24"]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn runtime_routes_do_not_displace_attached_member() {
        let mut attached = member(2, "10.126.126.2/24");
        let mut current = attached.claims.clone();
        current.ipv4_routes.insert(SharedIpv4Route::new(
            "100.100.100.101".parse().unwrap(),
            32,
            None,
        ));
        attached.current_claims = Some(current);
        let (members, rejected) =
            select_members(vec![member(1, "10.126.126.1/24"), attached], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn reconfigured_member_does_not_displace_unchanged_member() {
        let mut changed = member(1, "10.0.2.1/24");
        changed.current_claims = Some(member(1, "10.0.1.1/24").claims);
        let mut unchanged = member(2, "10.0.2.2/24");
        unchanged.current_claims = Some(unchanged.claims.clone());
        unchanged.current_claims.as_mut().unwrap().mtu = Some(1300);
        let (members, rejected) = select_members(vec![changed, unchanged], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn projects_ipv6_and_shared_dns_and_rejects_overlapping_proxy_routes() {
        let mut first = member(1, "10.0.1.1/24");
        first.dns = dns_config(&["100.100.100.101", "fd00::53"], "et.net");
        first
            .claims
            .ipv4_addresses
            .insert("10.0.4.1/32".parse().unwrap());
        first
            .claims
            .ipv6_addresses
            .insert("2001:db8::1/128".parse().unwrap());
        first
            .claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("::".parse().unwrap(), 0, Some(5)));
        let mut second = member(2, "10.0.2.1/24");
        second.dns = dns_config(&["100.100.100.101"], "et.net");
        let (members, rejected) = select_members(
            vec![first, second, member(3, "100.100.100.101/32")],
            Vec::new(),
        );
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 2);
        assert!(config.addresses.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.routes.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.addresses.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"::/0".to_owned()));
        assert!(config.routes.contains(&"fd00::53/128".to_owned()));
        assert_eq!(
            config
                .routes
                .iter()
                .filter(|route| *route == "100.100.100.101/32")
                .count(),
            1
        );
        assert_eq!(config.dns.as_deref(), Some("100.100.100.101"));
        assert_eq!(
            config.dns_servers,
            vec!["100.100.100.101".to_owned(), "fd00::53".to_owned()]
        );
        assert_eq!(config.search_domains, vec!["et.net".to_owned()]);
        assert_eq!(config.match_domains, vec!["et.net".to_owned()]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(3));

        // An IPv6-only VPN must not project IPv4 DNS servers/routes without an IPv4 interface address.
        let v6_only = MobileTunMember {
            instance_id: uuid::Uuid::from_u128(10),
            claims: SharedIfConfigClaims {
                ipv6_addresses: BTreeSet::from(["fd12::7/64".parse().unwrap()]),
                ..Default::default()
            },
            current_claims: None,
            dns: dns_config(&["100.100.100.101", "fd00::53"], "et.net"),
        };
        let (members, rejected) = select_members(vec![v6_only], Vec::new());
        let config = config_for_members(&members, rejected);
        assert!(!config.routes.contains(&"100.100.100.101/32".to_owned()));
        assert!(config.routes.contains(&"fd00::53/128".to_owned()));
        assert_eq!(config.dns.as_deref(), Some("fd00::53"));
        assert_eq!(config.dns_servers, vec!["fd00::53".to_owned()]);

        let mut route_owner = member(2, "10.0.2.1/24");
        route_owner.claims.ipv4_routes.insert(SharedIpv4Route::new(
            "10.0.1.0".parse().unwrap(),
            24,
            None,
        ));
        let (members, rejected) =
            select_members(vec![member(1, "10.0.1.1/24"), route_owner], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 1);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(2));
    }

    #[test]
    fn distinguishes_claim_conflicts_from_device_failures_through_context() {
        let mut claims = SharedIfConfig::default();
        claims.apply_member_claims(uuid::Uuid::from_u128(1), member(1, "10.0.1.1/24").claims);
        let conflict = claims
            .ensure_disjoint(uuid::Uuid::from_u128(2), &member(2, "10.0.1.2/24").claims)
            .unwrap_err();
        let error = anyhow::Error::new(crate::common::error::Error::from(conflict))
            .context("attach mobile TUN failed");
        assert!(is_claim_conflict(&error));
        assert!(!is_claim_conflict(&anyhow::Error::new(
            std::io::Error::from_raw_os_error(19)
        )));
    }
}

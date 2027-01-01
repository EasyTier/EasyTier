use serde_json::Value;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Selection {
    pub source: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub device: String,
    pub fingerprint: Value,
}

pub(super) fn table(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|n| n.try_into().ok())
        .or_else(|| match value.as_str()? {
            "main" => Some(254),
            "local" => Some(255),
            "default" => Some(253),
            s => s.parse().ok(),
        })
}

pub(super) fn route_table(route: &Value) -> Option<u32> {
    if route.get("table").is_none() {
        Some(254)
    } else {
        table(&route["table"])
    }
}

pub(super) fn host_route(route: &Value, target: Ipv4Addr) -> bool {
    route["dst"]
        .as_str()
        .is_some_and(|s| s == target.to_string() || s == format!("{target}/32"))
}

fn one<'a>(mut values: impl Iterator<Item = &'a Value>) -> Option<&'a Value> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn standard_rule(rule: &Value) -> bool {
    let Some(object) = rule.as_object() else {
        return false;
    };
    object.keys().all(|k| {
        matches!(
            k.as_str(),
            "priority" | "src" | "dst" | "table" | "protocol" | "action"
        )
    }) && rule["src"] == "all"
        && rule.get("dst").is_none_or(|v| v == "all")
        && rule.get("action").is_none_or(|v| v == "to_tbl")
        && matches!(
            (rule["priority"].as_u64(), table(&rule["table"])),
            (Some(0), Some(255)) | (Some(32766), Some(254)) | (Some(32767), Some(253))
        )
}

pub(super) fn select(target: Ipv4Addr, snapshot: &Value) -> Option<Selection> {
    if !target.is_private() {
        return None;
    }
    let rules = snapshot["rules"].as_array()?;
    if rules.len() != 3
        || !rules.iter().all(standard_rule)
        || [0, 32766, 32767]
            .iter()
            .any(|p| rules.iter().filter(|r| r["priority"] == *p).count() != 1)
    {
        return None;
    }
    let routes = snapshot["routes"].as_array()?;
    if routes.iter().any(|r| host_route(r, target)) {
        return None;
    }
    let main: Vec<_> = routes
        .iter()
        .filter(|r| route_table(r) == Some(254))
        .collect();
    let default = one(main.iter().copied().filter(|r| r["dst"] == "default"))?;
    if default.get("nexthops").is_some()
        || default.get("multipath").is_some()
        || default
            .get("type")
            .is_some_and(|v| v != "unicast" && v != "1")
        || default
            .get("flags")
            .is_some_and(|v| v.as_array().is_none_or(|a| a.iter().any(|f| f != "onlink")))
    {
        return None;
    }
    let gateway: Ipv4Addr = default["gateway"].as_str()?.parse().ok()?;
    if !gateway.is_private() || target == gateway {
        return None;
    }
    let device = default["dev"].as_str()?;
    if device.is_empty()
        || device.len() > 15
        || !device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return None;
    }
    let link = one(snapshot["links"]
        .as_array()?
        .iter()
        .filter(|l| l["ifname"] == device))?;
    let flags = link["flags"].as_array()?;
    if (link["link_type"] != "ether" && link["link_type"] != "[1]")
        || link["operstate"] != "UP"
        || !["UP", "LOWER_UP", "BROADCAST"]
            .iter()
            .all(|f| flags.iter().any(|v| v == f))
        || flags.iter().any(|v| v == "LOOPBACK" || v == "POINTOPOINT")
        || link.get("master").is_some()
        || link["linkinfo"]
            .get("info_kind")
            .is_some_and(|v| v != "veth")
    {
        return None;
    }
    let mac: Vec<_> = link["address"]
        .as_str()?
        .split(':')
        .map(|x| u8::from_str_radix(x, 16).ok())
        .collect::<Option<_>>()?;
    if mac.len() != 6 || mac.iter().all(|b| *b == 0) || mac[0] & 1 != 0 {
        return None;
    }
    let mut candidates = Vec::new();
    for interface in snapshot["addresses"].as_array()? {
        for address in interface["addr_info"].as_array()? {
            if address["family"] != "inet" {
                continue;
            }
            let source: Ipv4Addr = address["local"].as_str()?.parse().ok()?;
            if source == target {
                return None;
            }
            let prefix: u32 = address["prefixlen"].as_u64()?.try_into().ok()?;
            if !(1..=30).contains(&prefix) {
                continue;
            }
            let mask = u32::MAX << (32 - prefix);
            let network = u32::from(source) & mask;
            if u32::from(target) & mask != network {
                continue;
            }
            if interface["ifname"] != device
                || interface["ifindex"] != link["ifindex"]
                || !source.is_private()
                || source == gateway
                || (address["scope"] != "global" && address["scope"] != "0")
                || address.get("peer").is_some()
                || address
                    .get("flags")
                    .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
                || u32::from(gateway) & mask != network
                || [u32::from(target), u32::from(gateway), u32::from(source)]
                    .iter()
                    .any(|n| *n == network || *n == network | !mask)
            {
                return None;
            }
            let cidr = format!("{}/{prefix}", Ipv4Addr::from(network));
            let connected = one(main.iter().copied().filter(|r| {
                r["dst"] == cidr
                    && r["dev"] == device
                    && (r["scope"] == "link" || r["scope"] == "253")
                    && r.get("gateway").is_none()
            }))?;
            if connected
                .get("prefsrc")
                .is_some_and(|v| v.as_str() != Some(source.to_string().as_str()))
                || connected
                    .get("type")
                    .is_some_and(|v| v != "unicast" && v != "1")
                || !matches!(connected["protocol"].as_str(), Some("kernel" | "2"))
                    && connected["protocol"] != 2
                || connected
                    .get("flags")
                    .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
            {
                return None;
            }
            candidates.push((source, prefix));
        }
    }
    if candidates.len() != 1 {
        return None;
    }
    // Ignore DHCP lifetime countdowns, but pin every source/prefix and selected link identity.
    let addresses: Vec<_> = snapshot["addresses"]
        .as_array()?
        .iter()
        .flat_map(|i| {
            i["addr_info"]
                .as_array()
                .into_iter()
                .flatten()
                .map(move |a| {
                    serde_json::json!([
                        i["ifindex"],
                        i["ifname"],
                        a["local"],
                        a["prefixlen"],
                        a["scope"],
                        a["flags"]
                    ])
                })
        })
        .collect();
    Some(Selection {
        source: candidates[0].0,
        gateway,
        device: device.to_owned(),
        fingerprint: serde_json::json!([link, addresses, main, rules]),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn fixture() -> Value {
        json!({
            "namespace": [1, 42],
            "links": [{"ifindex": 7, "ifname": "eth0", "link_type": "ether", "address": "02:00:00:00:00:07", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"], "operstate": "UP", "linkinfo": {}}],
            "addresses": [{"ifindex": 7, "ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.50.2", "prefixlen": 24, "scope": "global"}]}],
            "routes": [{"dst": "default", "gateway": "192.168.50.1", "dev": "eth0", "table": 254, "protocol": 3, "flags": []}, {"dst": "192.168.50.0/24", "dev": "eth0", "table": 254, "scope": "link", "type": "unicast", "protocol": 2, "prefsrc": "192.168.50.2", "flags": []}],
            "rules": [{"priority": 0, "src": "all", "table": 255}, {"priority": 32766, "src": "all", "table": 254}, {"priority": 32767, "src": "all", "table": 253}]
        })
    }

    #[test]
    fn rejects_unsafe_destination_classes_and_local_addresses() {
        for target in [
            "127.0.0.1",
            "8.8.8.8",
            "100.64.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "192.168.51.9",
            "192.168.50.2",
            "192.168.50.1",
            "192.168.50.0",
            "192.168.50.255",
        ] {
            assert!(
                select(target.parse().unwrap(), &fixture()).is_none(),
                "accepted {target}"
            );
        }
        let mut wide = fixture();
        wide["addresses"][0]["addr_info"][0]["prefixlen"] = json!(1);
        wide["routes"][1]["dst"] = json!("128.0.0.0/1");
        assert!(select("203.0.113.9".parse().unwrap(), &wide).is_none());
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_live_topologies() {
        let target = "192.168.50.9".parse().unwrap();
        for (pointer, value) in [
            ("/links/0/link_type", json!("none")),
            ("/links/0/linkinfo", json!({"info_kind": "tun"})),
            ("/links/0/linkinfo", json!({"info_kind": "wireguard"})),
            ("/links/0/linkinfo", json!({"info_kind": "bridge"})),
            ("/links/0/flags", json!(["UP"])),
            ("/links/0/operstate", json!("DOWN")),
            ("/routes/0/gateway", json!("192.168.51.1")),
            ("/routes/1/scope", json!("global")),
            ("/routes/1/type", json!("blackhole")),
            ("/routes/1/protocol", json!(99)),
            ("/routes/1/flags", json!(["linkdown"])),
            ("/addresses/0/addr_info/0/prefixlen", json!(32)),
        ] {
            let mut s = fixture();
            *s.pointer_mut(pointer)
                .unwrap_or_else(|| panic!("bad fixture {pointer}")) = value;
            assert!(select(target, &s).is_none(), "accepted {pointer}: {s}");
        }
        for field in ["routes", "addresses", "links"] {
            let mut s = fixture();
            let duplicate = s[field][0].clone();
            s[field].as_array_mut().unwrap().push(duplicate);
            assert!(select(target, &s).is_none(), "accepted duplicate {field}");
        }
    }

    #[test]
    fn rejects_custom_policy_rules_or_foreign_host_routes() {
        let target = "192.168.50.9".parse().unwrap();
        let mut s = fixture();
        s["rules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"priority": 100, "src": "all", "table": 100}));
        assert!(select(target, &s).is_none());
        let mut s = fixture();
        s["rules"][1]["suppress_prefixlength"] = json!(0);
        assert!(select(target, &s).is_none());
        let mut s = fixture();
        s["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"table": 123, "dst": "192.168.50.9/32", "dev": "eth0"}));
        assert!(select(target, &s).is_none());
    }

    #[test]
    fn accepts_numeric_iproute2_json_observed_on_dell128() {
        let mut s = fixture();
        s["links"][0]["link_type"] = json!("[1]");
        s["addresses"][0]["addr_info"][0]["scope"] = json!("0");
        for r in s["routes"].as_array_mut().unwrap() {
            r["table"] = json!("254");
            r["type"] = json!("1");
        }
        s["routes"][0]["scope"] = json!("0");
        s["routes"][0]["flags"] = json!(["onlink"]);
        s["routes"][1]["scope"] = json!("253");
        assert!(select("192.168.50.9".parse().unwrap(), &s).is_some());
    }

    #[test]
    fn selects_one_live_ethernet_source_and_onlink_main_gateway() {
        assert_eq!(
            select("192.168.50.9".parse().unwrap(), &fixture()).map(|s| s.source),
            Some("192.168.50.2".parse().unwrap())
        );
    }
}

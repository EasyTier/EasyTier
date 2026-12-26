use std::{net::SocketAddr, sync::LazyLock};

use anyhow::{Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net};
use rust_i18n::t;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value, value};
use url::Url;
use uuid::Uuid;

use crate::ui::{confirm, info, warn};

const TEMPLATE: &str = include_str!("default.toml");

#[derive(Default, Clone, PartialEq)]
pub struct Form {
    pub name: String,
    pub secret: String,
    pub ipv4: Option<String>,
    pub peers: Vec<String>,
    pub listeners: Option<Vec<String>>,
    pub routes: Vec<String>,
}

#[derive(Clone)]
pub struct Network {
    pub file: String,
    pub enabled: bool,
    pub text: String,
    doc: DocumentMut,
    // EasyTier accepts u64 byte limits, but toml_edit uses i64. Preserve the
    // exact unquoted tokens at parser-reported spans, never inside user strings.
    unsigned: Vec<(String, String)>,
}

// Send only the authoritative source, never parser internals or unsigned
// placeholders, across the executor boundary.
impl Serialize for Network {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (&self.file, self.enabled, &self.text).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (file, enabled, text) = Deserialize::deserialize(deserializer)?;
        Self::parse(file, enabled, text).map_err(serde::de::Error::custom)
    }
}

static DEFAULTS: LazyLock<Network> = LazyLock::new(|| {
    Network::parse("default.toml".into(), true, TEMPLATE.into()).expect("invalid built-in template")
});

pub struct DefaultChange {
    pub key: String,
    pub before: String,
    pub after: String,
}

pub fn display_endpoint(input: &str) -> String {
    Url::parse(input)
        .ok()
        .filter(Url::has_host)
        .map(|url| {
            format!(
                "{}://{}",
                url.scheme(),
                &url[url::Position::BeforeHost..url::Position::AfterPort]
            )
        })
        .unwrap_or_else(|| "***".into())
}

impl Network {
    pub fn parse(file: String, enabled: bool, text: String) -> Result<Self> {
        let mut editable = text.clone();
        let mut unsigned = Vec::new();
        let doc = loop {
            match editable.parse::<DocumentMut>() {
                Ok(doc) => break doc,
                Err(e) => {
                    // Never include TOML parser excerpts, which may expose secrets.
                    let span = e.span().unwrap_or_default();
                    let raw = editable.get(span.clone()).unwrap_or_default();
                    if !raw
                        .replace('_', "")
                        .parse::<u64>()
                        .is_ok_and(|n| n > i64::MAX as u64)
                    {
                        bail!("{}", t!("net_parse", file = file));
                    }
                    let token = format!("'{}'", Uuid::new_v4());
                    unsigned.push((token.clone(), raw.to_owned()));
                    editable.replace_range(span, &token);
                }
            }
        };
        ensure!(
            doc.get("network_identity").is_none_or(Item::is_table_like),
            "{}",
            t!("net_parse", file = file)
        );
        Ok(Self {
            file,
            enabled,
            text,
            doc,
            unsigned,
        })
    }

    fn render(&mut self) {
        self.text = self.doc.to_string();
        for (token, raw) in &self.unsigned {
            self.text = self.text.replace(token, raw);
        }
    }

    pub fn new(mut form: Form) -> Result<Self> {
        for peer in &form.peers {
            if peer.parse::<SocketAddr>().is_ok() {
                info(&t!("net_auto_tcp", address = peer));
            }
        }
        if form.routes.iter().any(|route| route.contains(':')) {
            warn(&t!("net_route_v6"));
        }
        validate_name(&form.name)?;
        if let Some(ip) = &form.ipv4 {
            validate_ip(ip)?;
        }
        form.peers = endpoints(form.peers, true)?;
        if let Some(listeners) = form.listeners {
            form.listeners = Some(endpoints(listeners, false)?);
        }
        validate_routes(&form.routes)?;
        Ok(Self::create(form))
    }

    pub fn default_listeners() -> Vec<String> {
        DEFAULTS.listeners().map(str::to_owned).collect()
    }

    pub fn create(form: Form) -> Self {
        let id = Uuid::new_v4();
        let mut net = DEFAULTS.clone();
        net.file = format!("{id}.toml");
        net.doc["instance_id"] = value(id.to_string());
        net.edit(form);
        net
    }

    pub fn legacy(text: &str) -> Result<Self> {
        let mut net = Self::parse("*.conf".into(), true, text.to_owned())?;
        let id = match net.doc.get("instance_id") {
            Some(item) => item
                .as_str()
                .and_then(|v| v.parse::<Uuid>().ok())
                .ok_or_else(|| anyhow::anyhow!("{}", t!("net_id")))?,
            None => Uuid::new_v4(),
        };
        net.file = format!("{id}.toml");
        net.doc["instance_id"] = value(id.to_string());
        if let Some(flags) = net.doc.get_mut("flags").and_then(Item::as_table_like_mut)
            && let Some(old) = flags.remove("foreign_network_whitelist")
            && !flags.contains_key("relay_network_whitelist")
        {
            flags.insert("relay_network_whitelist", old);
        }
        net.render();
        Ok(net)
    }

    fn identity(&self, key: &str) -> Option<&str> {
        self.doc.get("network_identity")?.get(key)?.as_str()
    }

    pub fn name(&self) -> String {
        self.identity("network_name")
            .or_else(|| self.doc.get("instance_name").and_then(Item::as_str))
            .unwrap_or(&self.file)
            .to_owned()
    }

    pub fn instance_id(&self) -> Option<&str> {
        self.doc.get("instance_id")?.as_str()
    }

    pub fn listeners(&self) -> impl Iterator<Item = &str> {
        self.doc
            .get("listeners")
            .and_then(Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    }

    pub fn summary(&self) -> String {
        let secret = self.identity("network_secret").unwrap_or_default();
        let mask = if secret.chars().count() < 4 {
            "***".into()
        } else {
            format!("{}***", secret.chars().take(2).collect::<String>())
        };
        let peers = entries(&self.doc, "peer", "uri")
            .iter()
            .map(|s| display_endpoint(s))
            .collect();
        let list = |items: Vec<String>| {
            if items.is_empty() {
                t!("net_unset").into_owned()
            } else {
                items.join(" ")
            }
        };
        let ip = match self.doc.get("dhcp") {
            Some(dhcp) if dhcp.as_bool() == Some(true) || dhcp.is_str() => {
                t!("net_dhcp").into_owned()
            }
            _ => self
                .doc
                .get("ipv4")
                .and_then(Item::as_str)
                .unwrap_or("-")
                .to_owned(),
        };
        t!(
            "net_summary",
            name = self.name(),
            id = self
                .doc
                .get("instance_id")
                .and_then(Item::as_str)
                .unwrap_or("-"),
            ip = ip,
            mask = mask,
            peers = list(peers),
            n = self
                .doc
                .get("listeners")
                .and_then(Item::as_array)
                .map_or(0, Array::len),
            routes = list(entries(&self.doc, "proxy_network", "cidr"))
        )
        .into_owned()
    }

    pub fn settings(&self) -> Form {
        let dynamic = self
            .doc
            .get("dhcp")
            .is_some_and(|dhcp| dhcp.as_bool() == Some(true) || dhcp.is_str());
        Form {
            name: self.name(),
            secret: self.identity("network_secret").unwrap_or_default().into(),
            ipv4: if dynamic {
                None
            } else {
                self.doc
                    .get("ipv4")
                    .and_then(Item::as_str)
                    .map(str::to_owned)
            },
            peers: entries(&self.doc, "peer", "uri"),
            listeners: self
                .doc
                .get("listeners")
                .map(|_| self.listeners().map(str::to_owned).collect()),
            routes: entries(&self.doc, "proxy_network", "cidr"),
        }
    }

    pub fn details(&self) -> Vec<String> {
        let form = self.settings();
        let mut rows = vec![
            format!("{}  {}", self.instance_id().unwrap_or("-"), self.file),
            format!(
                "IPv4  {}    {} {}    {} {}    {} {}",
                form.ipv4.as_deref().unwrap_or("DHCP"),
                t!("form_peers"),
                form.peers.len(),
                t!("form_listen"),
                self.listeners().count(),
                t!("form_routes"),
                form.routes.len()
            ),
        ];
        for (label, values) in [
            ("form_peers", form.peers),
            ("form_listen", form.listeners.unwrap_or_default()),
        ] {
            rows.extend(
                values
                    .iter()
                    .map(|url| format!("{}  {}", t!(label), display_endpoint(url))),
            );
        }
        rows.extend(
            form.routes
                .iter()
                .map(|cidr| format!("{}  {}", t!("form_routes"), cidr)),
        );
        rows
    }

    // Apply only fields changed through the editor. In particular, absent
    // keys, a custom DHCP subnet and a separate instance_name must survive.
    pub fn edit(&mut self, form: Form) {
        let before = self.settings();
        let doc = &mut self.doc;
        if form.name != before.name {
            put(&mut doc["instance_name"], form.name.clone());
        }
        if form.name != before.name || form.secret != before.secret {
            let identity = doc
                .entry("network_identity")
                .or_insert(Item::Table(Table::new()));
            if form.name != before.name {
                put(&mut identity["network_name"], form.name);
            }
            if form.secret != before.secret {
                put(&mut identity["network_secret"], form.secret);
            }
        }
        if form.ipv4 != before.ipv4 {
            put(&mut doc["dhcp"], form.ipv4.is_none());
            if let Some(ip) = form.ipv4 {
                put(&mut doc["ipv4"], ip);
            } else {
                doc.remove("ipv4");
            }
        }
        if form.listeners != before.listeners
            && let Some(listeners) = form.listeners
        {
            put(
                &mut doc["listeners"],
                listeners.into_iter().collect::<Array>(),
            );
        }
        set_entries(doc, "peer", "uri", form.peers);
        set_entries(doc, "proxy_network", "cidr", form.routes);
        self.render();
    }

    // Only an explicit, unchanged installer default is eligible for adoption.
    pub fn default_changes(&self) -> Vec<DefaultChange> {
        let Some(flags) = self.doc.get("flags").and_then(Item::as_table_like) else {
            return vec![];
        };
        let mut changes = vec![];
        for (key, new) in DEFAULTS.doc["flags"].as_table().unwrap() {
            let Some(old) = flags.get(key).and_then(Item::as_value) else {
                continue;
            };
            let current = old.clone().decorated("", "").to_string();
            let current = self
                .unsigned
                .iter()
                .find(|(token, _)| *token == current)
                .map_or(current.as_str(), |(_, raw)| raw.as_str());
            let Some(baseline) = original_default(old) else {
                continue;
            };
            let Some(target) = original_default(new.as_value().unwrap()) else {
                continue;
            };
            if current == baseline && current != target {
                changes.push(DefaultChange {
                    key: key.into(),
                    before: current.into(),
                    after: target.into(),
                });
            }
        }
        changes
    }

    pub fn apply_default(&mut self, key: &str) {
        let old = &mut self.doc["flags"][key];
        let mut new = DEFAULTS.doc["flags"][key].clone();
        if let Some(prefix) = old.as_value().and_then(|v| v.decor().prefix()) {
            new.as_value_mut()
                .unwrap()
                .decor_mut()
                .set_prefix(prefix.clone());
        }
        *old = new;
        self.unsigned.extend(DEFAULTS.unsigned.iter().cloned());
        self.render();
    }

    pub fn adopt_defaults(&mut self, interactive: bool) -> Result<bool> {
        let mut changed = false;
        for change in self.default_changes() {
            if !interactive
                || confirm(
                    &t!(
                        "net_adopt",
                        name = self.name(),
                        key = change.key,
                        old = change.before,
                        new = change.after
                    ),
                    false,
                )?
            {
                self.apply_default(&change.key);
                changed = true;
            }
        }
        Ok(changed)
    }
}

fn original_default(value: &Value) -> Option<&str> {
    value
        .decor()
        .suffix()?
        .as_str()?
        .trim()
        .strip_prefix("# default: ")?
        .split_once(" | ")
        .map(|(default, _)| default)
}

fn put(item: &mut Item, data: impl Into<Value>) {
    let mut next = data.into();
    if let Some(prev) = item.as_value() {
        *next.decor_mut() = prev.decor().clone();
    }
    *item = Item::Value(next);
}

fn entries(doc: &DocumentMut, key: &str, field: &str) -> Vec<String> {
    let Some(items) = doc.get(key) else {
        return Vec::new();
    };
    (0..)
        .map_while(|i| items.get(i))
        .filter_map(|row| row.get(field)?.as_str().map(str::to_owned))
        .collect()
}

fn set_entries(doc: &mut DocumentMut, key: &str, field: &str, items: Vec<String>) {
    if items == entries(doc, key, field) {
        return;
    }
    let mut existing = doc
        .remove(key)
        .and_then(|item| item.into_array_of_tables().ok())
        .unwrap_or_default();
    let mut tables = ArrayOfTables::new();
    for text in items {
        // Keep metadata such as peer_public_key, mapped_cidr and allow on retained entries.
        let position = existing
            .iter()
            .position(|t| t.get(field).and_then(Item::as_str) == Some(&text));
        let mut table = position.map(|i| existing.remove(i)).unwrap_or_else(|| {
            let mut t = Table::new();
            t[field] = value(text);
            t
        });
        table.set_position(None);
        tables.push(table);
    }
    if !tables.is_empty() {
        doc[key] = Item::ArrayOfTables(tables);
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && !name.chars().any(char::is_control),
        "{}",
        t!("net_invalid_name")
    );
    Ok(())
}

pub fn validate_ip(ip: &str) -> Result<()> {
    ensure!(ip.parse::<Ipv4Net>().is_ok(), "{}", t!("net_bad_ipv4"));
    Ok(())
}

pub fn validate_routes(routes: &[String]) -> Result<()> {
    for route in routes {
        let Ok(net) = route.parse::<IpNet>() else {
            bail!("{}", t!("net_bad_route", cidr = route))
        };
        ensure!(net == net.trunc(), "{}", t!("net_bad_route", cidr = route));
    }
    Ok(())
}

pub fn endpoints(mut items: Vec<String>, peers: bool) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    for (i, item) in items.iter_mut().enumerate() {
        if peers && item.parse::<SocketAddr>().is_ok() {
            item.insert_str(0, "tcp://");
        }
        if !item.chars().any(char::is_whitespace)
            && let Ok(url) = Url::parse(item)
            && url.has_host()
            && matches!(
                url.scheme(),
                "tcp" | "udp" | "wg" | "ws" | "wss" | "quic" | "faketcp"
            )
            && url.port_or_known_default() != Some(0)
            && (peers || url.port_or_known_default().is_some())
        {
            continue;
        }
        errors.push(t!("net_bad_endpoint", index = i + 1).into_owned());
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_template_has_uuid_and_no_active_peer() -> Result<()> {
        let net = Network::new(Form {
            name: "home".into(),
            secret: "秘钥abc".into(),
            ..Form::default()
        })?;
        let id = net.doc["instance_id"].as_str().unwrap().parse::<Uuid>()?;
        assert_eq!(net.file, format!("{id}.toml"));
        assert_eq!(net.doc["instance_name"].as_str(), Some("home"));
        assert_eq!(net.name(), "home");
        assert_eq!(net.doc["dhcp"].as_bool(), Some(true));
        assert!(net.text.contains("# ipv4 = "));
        for field in ["ipv4", "peer", "proxy_network"] {
            assert!(!net.doc.contains_key(field));
        }
        assert_eq!(net.doc["listeners"].as_array().unwrap().len(), 6);
        assert_eq!(net.text.matches("= 18446744073709551615").count(), 2);
        assert!(net.summary().contains("秘钥***"));
        assert!(!net.summary().contains("秘钥abc"));
        Ok(())
    }

    #[test]
    fn basic_edit_preserves_handwritten_settings_and_peers() -> Result<()> {
        let net = Network::new(Form {
            name: "office".into(),
            ipv4: Some("10.144.144.2/24".into()),
            peers: vec!["192.0.2.1:11010".into(), "udp://192.0.2.2:11010".into()],
            listeners: Some(vec!["tcp://0.0.0.0:13000".into()]),
            routes: vec!["192.168.10.0/24".into()],
            ..Form::default()
        })?;
        assert_eq!(net.doc["dhcp"].as_bool(), Some(false));
        let source = net.text.replace("mtu = 1380", "mtu = 1412").replace(
            "[flags]",
            "[flags]\n# handwritten\nextra_key = \"18446744073709551615\"",
        );
        let mut edited = Network::parse("custom.toml".into(), false, source)?;
        let original = edited.doc.clone();
        edited.edit(Form {
            name: "new".into(),
            secret: "a\"b".into(),
            ipv4: None,
            ..edited.settings()
        });
        let parsed = Network::parse(edited.file, edited.enabled, edited.text)?;
        assert_eq!(parsed.file, "custom.toml");
        assert!(!parsed.enabled);
        assert_eq!(
            parsed.doc["instance_id"].as_str(),
            net.doc["instance_id"].as_str()
        );
        assert_eq!(parsed.name(), "new");
        assert_eq!(parsed.identity("network_secret"), Some("a\"b"));
        assert_eq!(
            entries(&parsed.doc, "peer", "uri"),
            ["tcp://192.0.2.1:11010", "udp://192.0.2.2:11010"]
        );
        assert!(
            parsed
                .text
                .contains("# handwritten\nextra_key = \"18446744073709551615\"")
        );
        assert!(parsed.text.contains("mtu = 1412"));
        for key in ["listeners", "proxy_network"] {
            assert_eq!(parsed.doc[key].to_string(), original[key].to_string());
        }
        Ok(())
    }

    #[test]
    fn executor_round_trip_preserves_the_handwritten_source() -> Result<()> {
        let n = Network::parse(
            "lab.toml".into(),
            false,
            "network_identity = { network_name = 'office', network_secret = 'one' }
[flags]
instance_recv_bps_limit = 18_446_744_073_709_551_615 # limit
"
            .into(),
        )?;
        let mut copy: Network = serde_json::from_slice(&serde_json::to_vec(&n)?)?;
        assert_eq!(copy.text, n.text);
        assert_eq!(copy.file, n.file);
        assert!(!copy.enabled);
        copy.edit(Form {
            secret: "two".into(),
            ..copy.settings()
        });
        assert_eq!(copy.text, n.text.replace("'one'", "\"two\""));
        Ok(())
    }

    #[test]
    fn migration_renames_only_the_legacy_key() -> Result<()> {
        let net = Network::legacy("[flags]\nforeign_network_whitelist = 'office' # private\n")?;
        assert!(
            net.text
                .contains("relay_network_whitelist = 'office' # private")
        );
        assert!(!net.text.contains("foreign_network_whitelist"));
        assert_eq!(
            net.file,
            format!("{}.toml", net.doc["instance_id"].as_str().unwrap())
        );
        Ok(())
    }

    #[test]
    fn adoption_requires_a_matching_prior_default() -> Result<()> {
        let old = TEMPLATE
            .replace("mtu = 1380 # default: 1380", "mtu = 1400 # default: 1400")
            .replace("no_tun = false", "no_tun = true")
            .replace(
                "bind_device = true # default: true",
                "bind_device = false # custom",
            );
        let mut net = Network::parse("old.toml".into(), true, old)?;
        assert!(net.adopt_defaults(false)?);
        assert!(net.text.contains("mtu = 1380 # default: 1380"));
        assert!(net.text.contains("no_tun = true"));
        assert!(net.text.contains("bind_device = false"));
        assert!(!net.adopt_defaults(false)?);
        Ok(())
    }

    #[test]
    fn address_validation_distinguishes_host_and_subnet_cidrs() {
        assert!(validate_ip("10.0.0.1/24").is_ok());
        assert!(validate_ip("10.0.0.1").is_err());
        assert!(validate_routes(&["10.0.0.1/24".into()]).is_err());
        assert!(validate_routes(&["fd00::/64".into()]).is_ok());
        assert!(endpoints(vec!["tcp://missing:65536".into()], true).is_err());
        assert!(endpoints(vec!["invalid://host:12000".into()], true).is_err());
        assert!(endpoints(vec!["tcp://0.0.0.0".into()], false).is_err());
    }
}

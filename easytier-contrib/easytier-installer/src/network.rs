use std::net::SocketAddr;

use anyhow::{Result, bail, ensure};
use dialoguer::Password;
use ipnet::{IpNet, Ipv4Net};
use rust_i18n::t;
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, Value, value};
use url::Url;
use uuid::Uuid;

use crate::ui::{confirm, dialoguer_theme, info, input, select, warn};

const TEMPLATE: &str = include_str!("default.toml");

#[derive(Default, Clone)]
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

    pub fn new(form: Form) -> Result<Self> {
        validate_name(&form.name)?;
        if let Some(ip) = &form.ipv4 {
            validate_ip(ip)?;
        }
        let id = Uuid::new_v4();
        let mut net = Self::parse(format!("{id}.toml"), true, TEMPLATE.into())?;
        net.doc["instance_id"] = value(id.to_string());
        net.basic(
            form.name,
            Some(form.secret),
            form.ipv4,
            Some(endpoints(form.peers, true)?),
        );
        if let Some(listeners) = form.listeners {
            net.doc["listeners"] =
                value(endpoints(listeners, false)?.into_iter().collect::<Array>());
        }
        validate_routes(&form.routes)?;
        set_entries(&mut net.doc, "proxy_network", "cidr", form.routes);
        net.render();
        Ok(net)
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
        let mut peers = entries(&self.doc, "peer", "uri");
        for peer in &mut peers {
            if let Ok(url) = Url::parse(peer) {
                *peer = format!(
                    "{}://{}",
                    url.scheme(),
                    &url[url::Position::BeforeHost..url::Position::AfterPort]
                );
            }
        }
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

    fn basic(
        &mut self,
        name: String,
        secret: Option<String>,
        ipv4: Option<String>,
        peers: Option<Vec<String>>,
    ) {
        let doc = &mut self.doc;
        put(&mut doc["instance_name"], name.clone());
        let identity = doc
            .entry("network_identity")
            .or_insert(Item::Table(Table::new()));
        put(&mut identity["network_name"], name);
        if let Some(secret) = secret {
            put(&mut identity["network_secret"], secret);
        }
        if let Some(ip) = ipv4 {
            put(&mut doc["dhcp"], false);
            put(&mut doc["ipv4"], ip);
        } else {
            // A string-valued DHCP setting carries a custom subnet.
            if !doc.get("dhcp").is_some_and(Item::is_str) {
                put(&mut doc["dhcp"], true);
            }
            doc.remove("ipv4");
        }
        if let Some(peers) = peers {
            set_entries(doc, "peer", "uri", peers);
        }
    }

    pub fn edit(&mut self, others: &[String]) -> Result<()> {
        info(&self.summary());
        match select(
            &t!("net_edit"),
            &[&t!("net_basic"), &t!("net_advanced"), &t!("net_done")],
            0,
        )? {
            0 => {
                let ip = self
                    .doc
                    .get("ipv4")
                    .and_then(Item::as_str)
                    .unwrap_or_default();
                let ipv4 = ask_ip(ip)?;
                let name = ask_name(&self.name(), others)?;
                let secret = ask_secret(true)?;
                let peers = ask_endpoints(true, true)?;
                self.basic(name, secret, ipv4, peers);
            }
            1 => return advanced(self, true),
            _ => return Ok(()),
        }
        self.render();
        Ok(())
    }

    // Only an explicit, unchanged installer default is eligible for adoption.
    // Handwritten files and fields with missing baseline comments are skipped.
    pub fn adopt_defaults(&mut self, interactive: bool) -> Result<bool> {
        let template = Self::parse("default.toml".into(), true, TEMPLATE.into())?;
        let name = self.name();
        let Some(flags) = self.doc.get_mut("flags").and_then(Item::as_table_like_mut) else {
            return Ok(false);
        };
        let mut changed = false;
        for (key, new) in template.doc["flags"].as_table().unwrap() {
            let Some(old) = flags.get_mut(key).and_then(Item::as_value_mut) else {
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
            let next = new.as_value().unwrap();
            let Some(target) = original_default(next) else {
                continue;
            };
            if current != baseline || current == target {
                continue;
            }
            if !interactive
                || confirm(
                    &t!(
                        "net_adopt",
                        name = name,
                        key = key,
                        old = current,
                        new = target
                    ),
                    false,
                )?
            {
                *old = next.clone();
                changed = true;
            }
        }
        if changed {
            self.unsigned.extend(template.unsigned);
            self.render();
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

fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && !name.chars().any(char::is_control),
        "{}",
        t!("net_invalid_name")
    );
    Ok(())
}

fn validate_ip(ip: &str) -> Result<()> {
    ensure!(ip.parse::<Ipv4Net>().is_ok(), "{}", t!("net_bad_ipv4"));
    Ok(())
}

fn validate_routes(routes: &[String]) -> Result<()> {
    for route in routes {
        let Ok(net) = route.parse::<IpNet>() else {
            bail!("{}", t!("net_bad_route", cidr = route))
        };
        ensure!(net == net.trunc(), "{}", t!("net_bad_route", cidr = route));
        if matches!(net, IpNet::V6(_)) {
            warn(&t!("net_route_v6"));
        }
    }
    Ok(())
}

fn endpoints(mut items: Vec<String>, peers: bool) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    for (i, item) in items.iter_mut().enumerate() {
        if peers && item.parse::<SocketAddr>().is_ok() {
            info(&t!("net_auto_tcp", address = item));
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

fn ask_ip(current: &str) -> Result<Option<String>> {
    if select(
        &t!("net_mode"),
        &[&t!("net_dhcp"), &t!("net_static")],
        usize::from(!current.is_empty()),
    )? == 0
    {
        return Ok(None);
    }
    loop {
        let ip = input(&t!("net_ipv4"), current)?;
        if let Err(e) = validate_ip(&ip) {
            warn(&e.to_string());
        } else {
            return Ok(Some(ip));
        }
    }
}

fn ask_name(current: &str, others: &[String]) -> Result<String> {
    loop {
        let name = input(&t!("net_name"), current)?;
        if let Err(e) = validate_name(&name) {
            warn(&e.to_string());
        } else if !others.contains(&name) || confirm(&t!("net_duplicate"), false)? {
            return Ok(name);
        }
    }
}

fn ask_secret(edit: bool) -> Result<Option<String>> {
    loop {
        let secret = Password::with_theme(&dialoguer_theme())
            .with_prompt(if edit {
                t!("net_secret_edit")
            } else {
                t!("net_secret")
            })
            .allow_empty_password(true)
            .with_confirmation(t!("net_confirm"), t!("net_mismatch"))
            .interact()?;
        if edit && secret.is_empty() {
            return Ok(None);
        }
        if !secret.is_empty() || confirm(&t!("net_empty_secret"), false)? {
            return Ok(Some(secret));
        }
    }
}

fn ask_endpoints(peers: bool, edit: bool) -> Result<Option<Vec<String>>> {
    let prompt = if !peers {
        t!("net_listener_urls")
    } else if edit {
        t!("net_peer_edit")
    } else {
        t!("net_peer")
    };
    loop {
        let text = input(&prompt, "")?;
        if edit && text.trim().is_empty() {
            return Ok(None);
        }
        if edit && text.trim() == "-" {
            return Ok(Some(Vec::new()));
        }
        if !peers && text.trim().is_empty() {
            continue;
        }
        match endpoints(text.split_whitespace().map(str::to_owned).collect(), peers) {
            Ok(values) => return Ok(Some(values)),
            Err(e) => warn(&e.to_string()),
        }
    }
}

fn advanced(net: &mut Network, edit: bool) -> Result<()> {
    let items = [
        t!("net_default"),
        t!("net_custom"),
        t!("net_none"),
        t!("net_keep"),
    ];
    let options: Vec<&str> = items
        .iter()
        .take(if edit { 4 } else { 3 })
        .map(|s| s.as_ref())
        .collect();
    let listeners = match select(&t!("net_listen"), &options, if edit { 3 } else { 0 })? {
        0 if edit => Some(
            Network::parse("default.toml".into(), true, TEMPLATE.into())?.doc["listeners"].clone(),
        ),
        1 => Some(value(
            ask_endpoints(false, false)?
                .unwrap_or_default()
                .into_iter()
                .collect::<Array>(),
        )),
        2 => Some(value(Array::new())),
        _ => None,
    };
    let prompt = if edit {
        t!("net_route_edit")
    } else {
        t!("net_route")
    };
    loop {
        let text = input(&prompt, "")?;
        if edit && text.trim().is_empty() {
            break;
        }
        let routes = if edit && text.trim() == "-" {
            Vec::new()
        } else {
            text.split_whitespace().map(str::to_owned).collect()
        };
        if let Err(e) = validate_routes(&routes) {
            warn(&e.to_string());
            continue;
        }
        set_entries(&mut net.doc, "proxy_network", "cidr", routes);
        break;
    }
    if let Some(listeners) = listeners {
        net.doc["listeners"] = listeners;
    }
    net.render();
    Ok(())
}

pub fn add(others: &[String]) -> Result<Network> {
    let mut net = Network::new(Form {
        ipv4: ask_ip("")?,
        name: ask_name("", others)?,
        secret: ask_secret(false)?.unwrap_or_default(),
        peers: ask_endpoints(true, false)?.unwrap_or_default(),
        ..Form::default()
    })?;
    if select(
        &t!("net_advanced"),
        &[&t!("net_skip"), &t!("net_advanced")],
        0,
    )? == 1
    {
        advanced(&mut net, false)?;
    }
    Ok(net)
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
        edited.basic("new".into(), Some("a\"b".into()), None, None);
        edited.render();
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

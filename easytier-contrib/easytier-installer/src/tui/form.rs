//! Field navigation belongs to the form. The terminal owns the text buffer,
//! confirmation dialog and focus while accepting a particular field.
use crate::network::{self, Network};
use anyhow::{Result, ensure};
use crossterm::event::KeyCode;
use rust_i18n::t;
use std::net::SocketAddr;

pub enum Action {
    Stay,
    Cancel,
    Input(String, String, bool),
    ConfirmEmpty,
    Stage(Box<Network>),
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Mode,
    Address,
    Name,
    Secret,
    Peers,
    Advanced,
    Listeners,
    Routes,
    Stage,
}

#[derive(Clone, Copy, PartialEq)]
enum Choice {
    Keep,
    Set,
    Clear,
    Default,
}

impl Choice {
    fn cycle(&mut self, options: &[Choice], right: bool) {
        let at = options.iter().position(|o| o == self).unwrap();
        *self = options[(at + if right { 1 } else { options.len() - 1 }) % options.len()];
    }

    fn label(self) -> String {
        t!(match self {
            Self::Keep => "form_keep",
            Self::Set => "form_set",
            Self::Clear => "form_clear",
            Self::Default => "form_default",
        })
        .into_owned()
    }
}

pub struct Editor {
    original: Option<Network>,
    field: Field,
    advanced: bool,
    name: String,
    dhcp: bool,
    address: String,
    secret: Choice,
    first: Option<String>,
    confirmed: Option<String>,
    peers: Choice,
    peer_values: Vec<String>,
    auto_tcp: bool,
    listeners: Choice,
    listener_values: Vec<String>,
    routes: Choice,
    route_values: Vec<String>,
}

impl Editor {
    pub fn new(net: Option<&Network>) -> Self {
        let settings = net.map(Network::settings).unwrap_or_default();
        let choice = if net.is_some() {
            Choice::Keep
        } else {
            Choice::Set
        };
        Self {
            original: net.cloned(),
            field: Field::Mode,
            advanced: false,
            name: settings.name,
            dhcp: settings.ipv4.is_none(),
            address: settings.ipv4.unwrap_or_default(),
            secret: choice,
            first: None,
            confirmed: None,
            peers: choice,
            peer_values: vec![],
            auto_tcp: false,
            listeners: if net.is_some() {
                Choice::Keep
            } else {
                Choice::Default
            },
            listener_values: vec![],
            routes: choice,
            route_values: vec![],
        }
    }

    pub fn dirty(&self) -> bool {
        let base = self
            .original
            .as_ref()
            .map(Network::settings)
            .unwrap_or_default();
        let edit = self.original.is_some();
        self.name != base.name
            || self.dhcp != base.ipv4.is_none()
            || self.address != base.ipv4.unwrap_or_default()
            || self.first.is_some()
            || self.confirmed.is_some()
            || !self.peer_values.is_empty()
            || !self.listener_values.is_empty()
            || !self.route_values.is_empty()
            || if edit {
                [self.secret, self.peers, self.listeners, self.routes]
                    .iter()
                    .any(|c| *c != Choice::Keep)
            } else {
                self.listeners != Choice::Default
            }
    }

    fn fields(&self) -> Vec<Field> {
        use Field::*;
        let mut fields = vec![Mode];
        if !self.dhcp {
            fields.push(Address);
        }
        fields.extend([Name, Secret, Peers, Advanced]);
        if self.advanced {
            fields.extend([Listeners, Routes]);
        }
        fields.push(Stage);
        fields
    }

    pub fn selected(&self) -> usize {
        self.fields().iter().position(|f| *f == self.field).unwrap()
    }

    pub fn rows(&self) -> Vec<String> {
        use Field::*;
        let values = |choice: Choice, count: usize| {
            if choice == Choice::Set {
                format!("[ {count} ]")
            } else {
                choice.label()
            }
        };
        self.fields()
            .into_iter()
            .map(|field| match field {
                Mode => format!(
                    "{}   ({}) DHCP   ({}) {}",
                    t!("form_ip"),
                    if self.dhcp { "*" } else { " " },
                    if self.dhcp { " " } else { "*" },
                    t!("form_static")
                ),
                Address => format!("CIDR    [ {} ]", self.address),
                Name => format!("{}    [ {} ]", t!("form_name"), self.name),
                Secret => format!(
                    "{}    [ {} ]",
                    t!("form_secret"),
                    if self.secret == Choice::Keep {
                        t!("form_keep")
                    } else if self.confirmed.is_some() {
                        t!("form_confirmed")
                    } else {
                        t!("form_hidden")
                    }
                ),
                Peers => format!(
                    "{}    {}",
                    t!("form_peers"),
                    values(self.peers, self.peer_values.len())
                ),
                Advanced if self.advanced => format!("[-] {}", t!("form_advanced")),
                Advanced => format!(
                    "[+] {}    {}    {} {}",
                    t!("form_advanced"),
                    match self.listeners {
                        Choice::Set => t!("form_custom").into_owned(),
                        Choice::Clear => t!("form_none").into_owned(),
                        c => c.label(),
                    },
                    t!("form_routes"),
                    values(self.routes, self.route_values.len())
                ),
                Listeners => format!(
                    "{}    {}",
                    t!("form_listen"),
                    match self.listeners {
                        Choice::Set =>
                            format!("{} ({})", t!("form_custom"), self.listener_values.len()),
                        Choice::Clear => t!("form_none").into_owned(),
                        c => c.label(),
                    }
                ),
                Routes => format!(
                    "{}    {}",
                    t!("form_routes"),
                    values(self.routes, self.route_values.len())
                ),
                Stage => format!("[ {} ]", t!("form_stage")),
            })
            .collect()
    }

    pub fn hint(&self) -> String {
        match self.field {
            Field::Stage
                if self.routes == Choice::Set
                    && self.route_values.iter().any(|r| r.contains(':')) =>
            {
                t!("net_route_v6")
            }
            Field::Stage if self.auto_tcp && self.peers == Choice::Set => t!("form_tcp"),
            Field::Stage | Field::Advanced | Field::Listeners if cfg!(target_os = "freebsd") => {
                t!("form_freebsd")
            }
            Field::Peers if self.original.is_none() => t!("form_peer_hint"),
            Field::Advanced => t!("net_advanced"),
            Field::Listeners if self.listeners == Choice::Default => t!("net_default"),
            Field::Mode | Field::Listeners => t!("form_move"),
            Field::Address => t!("net_ipv4"),
            Field::Peers | Field::Secret | Field::Routes if self.original.is_some() => {
                t!("form_move")
            }
            _ => t!("form_stage_hint"),
        }
        .into_owned()
    }

    pub fn key(&mut self, k: KeyCode) -> Result<Action> {
        use KeyCode::*;
        match k {
            Esc => return Ok(Action::Cancel),
            Up | Down | Tab | BackTab | Char('j' | 'k') => {
                let fields = self.fields();
                let backwards = matches!(k, Up | BackTab | Char('k'));
                let next = self.selected() + if backwards { fields.len() - 1 } else { 1 };
                self.field = fields[next % fields.len()];
            }
            Left | Right => self.switch(k == Right),
            Enter => return self.enter(),
            _ => {}
        }
        Ok(Action::Stay)
    }

    fn switch(&mut self, right: bool) {
        use Choice::*;
        let editing = self.original.is_some();
        match self.field {
            Field::Mode => self.dhcp = !self.dhcp,
            Field::Advanced => self.advanced = right,
            Field::Secret if editing => self.secret.cycle(&[Keep, Set], right),
            Field::Peers if editing => self.peers.cycle(&[Keep, Set, Clear], right),
            Field::Routes if editing => self.routes.cycle(&[Keep, Set, Clear], right),
            Field::Listeners => self.listeners.cycle(
                if editing {
                    &[Keep, Default, Set, Clear]
                } else {
                    &[Default, Set, Clear]
                },
                right,
            ),
            _ => {}
        }
    }

    fn enter(&mut self) -> Result<Action> {
        use Field::*;
        match self.field {
            Mode => self.field = if self.dhcp { Name } else { Address },
            Address => {
                return Ok(Action::Input(
                    t!("net_ipv4").into_owned(),
                    self.address.clone(),
                    false,
                ));
            }
            Name => {
                return Ok(Action::Input(
                    t!("form_name").into_owned(),
                    self.name.clone(),
                    false,
                ));
            }
            Secret if self.secret == Choice::Set => {
                return Ok(Action::Input(
                    t!("net_secret").into_owned(),
                    String::new(),
                    true,
                ));
            }
            Secret => self.field = Peers,
            Peers if self.peers == Choice::Set => {
                return Ok(Action::Input(
                    if self.original.is_some() {
                        t!("form_peers")
                    } else {
                        t!("net_peer")
                    }
                    .into_owned(),
                    String::new(),
                    true,
                ));
            }
            Peers => self.field = Stage,
            Advanced => {
                self.advanced = !self.advanced;
                if self.advanced {
                    self.field = Listeners;
                }
            }
            Listeners if self.listeners == Choice::Set => {
                return Ok(Action::Input(
                    t!("net_listener_urls").into_owned(),
                    String::new(),
                    true,
                ));
            }
            Listeners => self.field = Routes,
            Routes if self.routes == Choice::Set => {
                return Ok(Action::Input(
                    if self.original.is_some() {
                        t!("form_routes")
                    } else {
                        t!("net_route")
                    }
                    .into_owned(),
                    self.route_values.join(" "),
                    false,
                ));
            }
            Routes => self.field = Stage,
            Stage => return self.stage(),
        }
        Ok(Action::Stay)
    }

    pub fn input(&mut self, value: String) -> Result<Action> {
        use Field::*;
        let values = || {
            value
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        match self.field {
            Address => {
                network::validate_ip(&value)?;
                self.address = value;
                self.field = Name;
            }
            Name => {
                network::validate_name(&value)?;
                self.name = value;
                self.field = Secret;
            }
            Secret => {
                if let Some(first) = &self.first {
                    ensure!(first == &value, t!("net_mismatch"));
                    self.first = None;
                    if value.is_empty() {
                        return Ok(Action::ConfirmEmpty);
                    }
                    self.confirmed = Some(value);
                    self.field = Peers;
                } else {
                    self.first = Some(value);
                    return Ok(Action::Input(
                        t!("net_confirm").into_owned(),
                        String::new(),
                        true,
                    ));
                }
            }
            Peers | Listeners | Routes => {
                let items = values();
                ensure!(
                    !items.is_empty() || self.original.is_none() && self.field != Listeners,
                    t!("form_values")
                );
                if self.field == Peers {
                    self.peer_values = network::endpoints(items, true)?;
                    self.auto_tcp = value
                        .split_whitespace()
                        .any(|item| item.parse::<SocketAddr>().is_ok());
                    self.field = Stage;
                } else if self.field == Listeners {
                    self.listener_values = network::endpoints(items, false)?;
                    self.field = Routes;
                } else {
                    network::validate_routes(&items)?;
                    self.route_values = items;
                    self.field = Stage;
                }
            }
            _ => unreachable!("no text input for this field"),
        }
        Ok(Action::Stay)
    }

    pub fn cancel_input(&mut self) {
        self.first = None;
    }

    pub fn accept_empty(&mut self) {
        self.confirmed = Some(String::new());
        self.field = Field::Peers;
    }

    fn stage(&mut self) -> Result<Action> {
        let mut form = self
            .original
            .as_ref()
            .map(Network::settings)
            .unwrap_or_default();
        if !self.dhcp && form.ipv4.as_ref() != Some(&self.address) {
            self.field = Field::Address;
            network::validate_ip(&self.address)?;
        }
        form.ipv4 = (!self.dhcp).then(|| self.address.clone());
        if form.name != self.name || self.original.is_none() {
            self.field = Field::Name;
            network::validate_name(&self.name)?;
            form.name = self.name.clone();
        }
        if self.secret == Choice::Set {
            self.field = Field::Secret;
            form.secret = self
                .confirmed
                .clone()
                .ok_or_else(|| anyhow::anyhow!(t!("form_required")))?;
        }
        for (field, mode, values) in [
            (Field::Peers, self.peers, &self.peer_values),
            (Field::Listeners, self.listeners, &self.listener_values),
            (Field::Routes, self.routes, &self.route_values),
        ] {
            if mode == Choice::Set
                && values.is_empty()
                && (self.original.is_some() || field == Field::Listeners)
            {
                if field != Field::Peers {
                    self.advanced = true;
                }
                self.field = field;
                anyhow::bail!(t!("form_values"));
            }
        }
        for (mode, values, dest) in [
            (self.peers, &self.peer_values, &mut form.peers),
            (self.routes, &self.route_values, &mut form.routes),
        ] {
            match mode {
                Choice::Set => dest.clone_from(values),
                Choice::Clear => dest.clear(),
                _ => {}
            }
        }
        form.listeners = match self.listeners {
            Choice::Keep => form.listeners,
            Choice::Default => self.original.as_ref().map(|_| Network::default_listeners()),
            Choice::Clear => Some(vec![]),
            Choice::Set => Some(self.listener_values.clone()),
        };
        self.field = Field::Stage;
        let net = if let Some(net) = &self.original {
            let mut next = net.clone();
            if form != net.settings() {
                next.edit(form);
            }
            next
        } else {
            Network::create(form)
        };
        Ok(Action::Stage(Box::new(net)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KeyCode::*;

    #[test]
    fn empty_secret_requires_confirmation_and_empty_peers_are_allowed() -> Result<()> {
        let mut e = Editor::new(None);
        e.key(Enter)?;
        assert!(matches!(e.key(Enter)?, Action::Input(_, _, false)));
        assert!(e.input("q 网络".into()).is_ok());
        assert!(matches!(e.key(Enter)?, Action::Input(_, _, true)));
        assert!(matches!(e.input("".into())?, Action::Input(_, _, true)));
        assert!(matches!(e.input("".into())?, Action::ConfirmEmpty));
        e.accept_empty();
        e.input(String::new())?;
        let Action::Stage(n) = e.key(Enter)? else {
            panic!()
        };
        assert!(!n.text.contains("\n[[peer]]"));
        assert_eq!(n.listeners().count(), 6);
        assert_eq!(n.name(), "q 网络");
        Ok(())
    }

    #[test]
    fn invalid_fields_do_not_advance_or_disclose_secrets() -> Result<()> {
        let mut e = Editor::new(None);
        e.key(Right)?;
        e.key(Enter)?;
        assert!(e.input("10.0.0.2".into()).is_err());
        e.input("10.0.0.2/24".into())?;
        assert!(e.input("".into()).is_err());
        e.input("lab".into())?;
        e.input("private-secret".into())?;
        assert!(e.input("mismatch".into()).is_err());
        e.input("private-secret".into())?;
        assert!(e.input("broken broken".into()).is_err());
        e.input("198.51.100.22:11010 tcp://user:hidden@host:1111/path?sig=hidden".into())?;
        let Action::Stage(n) = e.key(Enter)? else {
            panic!()
        };
        let visible = format!("{:?}{:?}", e.rows(), n.details());
        assert!(!visible.contains("private-secret"));
        assert!(!visible.contains("hidden@host") && !visible.contains("sig="));
        assert_eq!(n.settings().peers.len(), 2);
        assert_eq!(n.settings().peers[0], "tcp://198.51.100.22:11010");
        Ok(())
    }

    #[test]
    fn explicit_defaults_add_listeners_to_a_handwritten_file() -> Result<()> {
        let net = Network::parse(
            "custom.toml".into(),
            true,
            "instance_name = 'custom'
# private
other = 1
"
            .into(),
        )?;
        let mut e = Editor::new(Some(&net));
        for key in [Up, Up, Enter, Right, Enter, Enter] {
            e.key(key)?;
        }
        let Action::Stage(next) = e.key(Enter)? else {
            panic!()
        };
        assert_eq!(next.listeners().count(), 6);
        assert!(next.text.contains(
            "# private
other = 1"
        ));
        Ok(())
    }

    #[test]
    fn replacing_only_the_secret_preserves_nonstandard_settings() -> Result<()> {
        let n=Network::parse("my.toml".into(),false,
            "instance_name='custom'\ndhcp='10.0.0.0/8'\n[network_identity]\nnetwork_name='home'\nnetwork_secret='existing' # comment\n".into())?;
        let mut e = Editor::new(Some(&n));
        e.key(Down)?;
        e.key(Down)?;
        e.key(Right)?;
        e.input("updated".into())?;
        e.input("updated".into())?;
        e.key(Enter)?;
        let Action::Stage(next) = e.key(Enter)? else {
            panic!()
        };
        assert_eq!(next.file, n.file);
        assert!(!next.enabled);
        assert_eq!(next.text, n.text.replace("'existing'", "\"updated\""));
        Ok(())
    }
}

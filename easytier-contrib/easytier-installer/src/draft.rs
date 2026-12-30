//! Session-only changes, keyed by the original file, never by display name.
//! The plan shown in the table includes tombstones so deleting and restoring
//! a network doesn't lose earlier edits or move the selection.
use std::collections::BTreeMap;

use crate::{
    install::Plan,
    network::{DefaultChange, Form, Network, display_endpoint},
    package::Package,
    service,
};
use rust_i18n::t;

pub struct Draft {
    pub plan: Plan,
    pub package: Option<Package>,
    original: BTreeMap<String, Network>,
    server: Option<String>,
    removed: BTreeMap<String, bool>,
    defaults: Vec<Adoption>,
}

struct Adoption {
    file: String,
    change: DefaultChange,
    selected: bool,
}

pub struct Change {
    pub title: String,
    pub lines: Vec<String>,
    pub net: Option<usize>,
    target: Target,
}

enum Target {
    Program,
    Network(String),
    Server,
    Stop,
}

impl Draft {
    pub fn new(plan: Plan) -> Self {
        let defaults = plan
            .nets
            .iter()
            .flat_map(|net| {
                net.default_changes().into_iter().map(|change| Adoption {
                    file: net.file.clone(),
                    change,
                    selected: false,
                })
            })
            .collect();
        Self {
            original: plan
                .nets
                .iter()
                .map(|n| (n.file.clone(), n.clone()))
                .collect(),
            server: plan.server.clone(),
            plan,
            package: None,
            removed: BTreeMap::new(),
            defaults,
        }
    }

    pub fn original(&self, file: &str) -> Option<&Network> {
        self.original.get(file)
    }

    pub fn deleted(&self, i: usize) -> bool {
        self.removed.contains_key(&self.plan.nets[i].file)
    }

    pub fn delete(&mut self, i: usize, purge: bool) {
        let file = &self.plan.nets[i].file;
        if self.original.contains_key(file) {
            self.removed.insert(file.clone(), purge);
        } else {
            self.plan.nets.remove(i);
        }
    }

    pub fn restore(&mut self, i: usize) {
        self.removed.remove(&self.plan.nets[i].file);
    }

    pub fn defaults(&self) -> Vec<String> {
        self.defaults
            .iter()
            .filter(|a| !self.removed.contains_key(&a.file))
            .map(|a| {
                let mark = if a.selected { "*" } else { " " };
                format!(
                    "({mark}) {}   {}   {}",
                    self.original[&a.file].name(),
                    a.change.label(),
                    a.file
                )
            })
            .collect()
    }

    pub fn toggle_default(&mut self, i: usize) {
        if let Some(a) = self
            .defaults
            .iter_mut()
            .filter(|a| !self.removed.contains_key(&a.file))
            .nth(i)
        {
            a.selected = !a.selected;
        }
    }

    fn adopted(&self, file: &str) -> impl Iterator<Item = &DefaultChange> {
        self.defaults
            .iter()
            .filter(move |a| self.package.is_some() && a.selected && a.file == file)
            .map(|a| &a.change)
    }

    fn stop(&self) -> bool {
        self.plan.stop
            && self.plan.server.is_none()
            && !self
                .plan
                .nets
                .iter()
                .enumerate()
                .any(|(i, n)| n.enabled && !self.deleted(i))
    }

    pub fn materialize(&self) -> Plan {
        let mut plan = Plan {
            server: self.plan.server.clone(),
            stop: self.stop(),
            ..Plan::default()
        };
        for net in &self.plan.nets {
            if let Some(purge) = self.removed.get(&net.file) {
                if !purge {
                    plan.archive.push(net.file.clone());
                }
                continue;
            }
            // Replay the final fields against the baseline only once. Even
            // if a user clears and re-adds a peer, retain its public key,
            // comments and exact formatting from the original document.
            let mut next = if let Some(base) = self.original.get(&net.file) {
                let mut next = base.clone();
                if base.text != net.text && base.settings() != net.settings() {
                    next.edit(net.settings());
                }
                next.enabled = net.enabled;
                next
            } else {
                net.clone()
            };
            for change in self.adopted(&net.file) {
                next.apply_default(&change.key);
            }
            plan.nets.push(next);
        }
        plan
    }

    pub fn changes(&self) -> Vec<Change> {
        let mut changes = vec![];
        if let Some(pkg) = &self.package {
            let mut lines = vec![pkg.asset.clone()];
            if let Some(hash) = &pkg.sha256 {
                lines.push(format!("SHA256  {hash}"));
            }
            if pkg.channel == "file" || pkg.sha256.is_none() {
                lines.push(t!("draft_unverified").into_owned());
            }
            changes.push(Change {
                title: format!(
                    "~ {}  {}  {}",
                    t!("draft_program"),
                    pkg.channel,
                    pkg.version
                ),
                lines,
                net: None,
                target: Target::Program,
            });
        }
        for (i, net) in self.plan.nets.iter().enumerate() {
            if let Some((title, lines)) = self.network_diff(net) {
                changes.push(Change {
                    title,
                    lines,
                    net: Some(i),
                    target: Target::Network(net.file.clone()),
                });
            }
        }
        if self.plan.server != self.server {
            changes.push(Change {
                title: format!("~ {}", t!("draft_server")),
                lines: vec![
                    format!("- {}", service::masked(self.server.as_deref())),
                    format!("+ {}", service::masked(self.plan.server.as_deref())),
                ],
                net: None,
                target: Target::Server,
            });
        }
        if self.stop() {
            changes.push(Change {
                title: format!("~ {}", t!("draft_stop")),
                lines: vec![],
                net: None,
                target: Target::Stop,
            });
        }
        changes
    }

    fn network_diff(&self, net: &Network) -> Option<(String, Vec<String>)> {
        let Some(base) = self.original.get(&net.file) else {
            let mut lines = vec![format!("+ {}", path(net))];
            lines.extend(net.details().into_iter().skip(1));
            lines.push(
                if net.settings().secret.is_empty() {
                    t!("draft_secret_empty")
                } else {
                    t!("draft_secret_set")
                }
                .into_owned(),
            );
            return Some((format!("+ {}  {}", t!("draft_added"), net.name()), lines));
        };
        if let Some(purge) = self.removed.get(&net.file) {
            let mut lines = vec![format!("- {}", path(base))];
            if !purge {
                lines.push(format!("+ backup/config-removed-…/{}", base.file));
            }
            let action = if *purge {
                t!("draft_purge")
            } else {
                t!("draft_archive")
            };
            return Some((format!("- {action}  {}", base.name()), lines));
        }

        let mut lines = vec![];
        if base.text != net.text {
            diff_fields(&mut lines, &base.settings(), &net.settings());
        }
        lines.extend(self.adopted(&net.file).map(DefaultChange::label));
        let mut actions = vec![];
        if !lines.is_empty() {
            actions.push(t!("draft_modified"));
        }
        if base.enabled != net.enabled {
            actions.push(if net.enabled {
                t!("draft_enabled")
            } else {
                t!("draft_disabled")
            });
            if lines.is_empty() {
                lines.push(t!("draft_unchanged").into_owned());
            }
            lines.splice(
                ..0,
                [format!("- {}", path(base)), format!("+ {}", path(net))],
            );
        } else if !lines.is_empty() {
            lines.insert(0, path(net));
        }
        (!lines.is_empty()).then(|| (format!("~ {}  {}", actions.join(" + "), net.name()), lines))
    }

    pub fn undo(&mut self, change: &Change) {
        match &change.target {
            Target::Program => {
                self.package = None;
                for a in &mut self.defaults {
                    a.selected = false;
                }
            }
            Target::Server => self.plan.server = self.server.clone(),
            Target::Stop => self.plan.stop = false,
            Target::Network(file) => {
                if self.removed.remove(file).is_some() {
                    return;
                }
                if let Some(index) = self.plan.nets.iter().position(|n| &n.file == file) {
                    if let Some(base) = self.original.get(file) {
                        self.plan.nets[index] = base.clone();
                        for a in &mut self.defaults {
                            if &a.file == file {
                                a.selected = false;
                            }
                        }
                    } else {
                        self.plan.nets.remove(index);
                    }
                }
            }
        }
    }
}

impl DefaultChange {
    fn label(&self) -> String {
        format!("[flags].{}  {} -> {}", self.key, self.before, self.after)
    }
}

fn path(net: &Network) -> String {
    format!(
        "{}/{}",
        if net.enabled {
            "config"
        } else {
            "config-disabled"
        },
        net.file
    )
}

fn diff_fields(lines: &mut Vec<String>, old: &Form, new: &Form) {
    if old.name != new.name {
        lines.push(format!("{}  {} -> {}", t!("form_name"), old.name, new.name));
    }
    if old.ipv4 != new.ipv4 {
        lines.push(format!(
            "IPv4  {} -> {}",
            old.ipv4.as_deref().unwrap_or("DHCP"),
            new.ipv4.as_deref().unwrap_or("DHCP")
        ));
    }
    if old.secret != new.secret {
        lines.push(
            if new.secret.is_empty() {
                t!("draft_secret_empty")
            } else {
                t!("draft_secret_changed")
            }
            .into_owned(),
        );
    }
    for (label, before, after) in [
        ("form_peers", Some(&old.peers), Some(&new.peers)),
        (
            "form_listen",
            old.listeners.as_ref(),
            new.listeners.as_ref(),
        ),
        ("form_routes", Some(&old.routes), Some(&new.routes)),
    ] {
        if before != after {
            let format_values = |values: Option<&Vec<String>>| {
                let Some(values) = values else {
                    return "-".into();
                };
                if values.is_empty() {
                    return t!("net_unset").into_owned();
                }
                if label == "form_routes" {
                    values.join(" ")
                } else {
                    values
                        .iter()
                        .map(|v| display_endpoint(v))
                        .collect::<Vec<_>>()
                        .join(" ")
                }
            };
            lines.push(format!(
                "{}  {} -> {}",
                t!(label),
                format_values(before),
                format_values(after)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::{Source, lookup};
    use anyhow::Result;

    fn draft() -> Result<Draft> {
        let net = Network::parse(
            "custom.toml".into(),
            true,
            r#"instance_name = 'separate'
dhcp = '10.50.0.0/24'
[network_identity]
network_name = 'home'
network_secret = 'private-original'
[[peer]]
uri = 'tcp://example.com:11010'
peer_public_key = "keep" # metadata
[flags]
mtu = 1400 # default: 1400 | old
"#
            .into(),
        )?;
        Ok(Draft::new(Plan {
            nets: vec![net],
            ..Plan::default()
        }))
    }

    #[test]
    fn edit_move_delete_and_undo_use_the_original_file() -> Result<()> {
        let mut d = draft()?;
        let n = &mut d.plan.nets[0];
        let old = n.text.clone();
        n.edit(Form {
            name: "new".into(),
            secret: "private-new".into(),
            ..n.settings()
        });
        n.enabled = false;
        let changes = d.changes();
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].lines.join(" ").contains("private-"));
        d.delete(0, false);
        assert!(d.materialize().nets.is_empty());
        assert_eq!(d.materialize().archive, ["custom.toml"]);
        d.undo(&d.changes()[0]);
        let plan = d.materialize();
        assert_eq!(plan.nets[0].name(), "new");
        assert!(!plan.nets[0].enabled);
        assert!(
            plan.nets[0]
                .text
                .contains("peer_public_key = \"keep\" # metadata")
        );
        d.undo(&d.changes()[0]);
        assert!(d.changes().is_empty());
        assert_eq!(d.plan.nets[0].text, old);
        Ok(())
    }

    #[test]
    fn reverse_actions_and_discarding_a_new_row_leave_no_residue() -> Result<()> {
        let mut d = draft()?;
        let n = &mut d.plan.nets[0];
        let before = n.settings();
        let old = n.text.clone();
        n.edit(Form {
            name: "other".into(),
            peers: vec![],
            ..before.clone()
        });
        n.enabled = false;
        n.edit(before);
        n.enabled = true;
        d.plan.nets.push(Network::new(Form {
            name: "home".into(),
            ..Form::default()
        })?);
        d.delete(1, true);
        assert!(d.changes().is_empty());
        assert_eq!(d.materialize().nets[0].text, old);
        Ok(())
    }

    #[test]
    fn undo_upgrade_drops_default_selection_but_keeps_independent_edits() -> Result<()> {
        let mut d = draft()?;
        let pkg = tempfile::NamedTempFile::new()?;
        d.package = Some(lookup(&Source::File(pkg.path().into()), "test", "", None)?);
        assert_eq!(d.defaults().len(), 1);
        d.toggle_default(0);
        let n = &mut d.plan.nets[0];
        n.edit(Form {
            secret: "changed".into(),
            ..n.settings()
        });
        assert!(d.materialize().nets[0].text.contains("mtu = 1380"));
        d.undo(&d.changes()[0]);
        let next = &d.materialize().nets[0];
        assert!(next.text.contains("mtu = 1400"));
        assert!(next.text.contains("instance_name = 'separate'"));
        assert!(next.text.contains("dhcp = '10.50.0.0/24'"));
        assert_eq!(next.settings().secret, "changed");
        Ok(())
    }
}

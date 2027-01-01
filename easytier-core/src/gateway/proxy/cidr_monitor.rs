use std::{collections::BTreeSet, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use cidr::Ipv4Cidr;

#[cfg(feature = "proxy-cidr-monitor")]
use tokio::sync::Mutex;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    events::{CoreEvent, CoreEventSink},
    peers::peer_manager::PeerManagerCore,
};

#[derive(Default)]
pub(crate) struct PublishedProxyCidrs {
    pub(crate) routes: ArcSwap<BTreeSet<Ipv4Cidr>>,
    #[cfg(feature = "test-utils")]
    pub(crate) sample_gate: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProxyCidrConfigSnapshot {
    pub manual_routes: Option<BTreeSet<Ipv4Cidr>>,
}

impl From<&CoreInstanceRuntimeConfig> for ProxyCidrConfigSnapshot {
    fn from(config: &CoreInstanceRuntimeConfig) -> Self {
        Self {
            manual_routes: config.services.manual_routes.clone(),
        }
    }
}

#[cfg(feature = "proxy-cidr-monitor")]
pub(crate) struct ProxyCidrMonitorRuntime {
    pub(crate) published: Option<Arc<PublishedProxyCidrs>>,
    events: Arc<dyn CoreEventSink>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

#[cfg(feature = "proxy-cidr-monitor")]
impl ProxyCidrMonitorRuntime {
    pub(crate) fn new(enabled: bool, events: Arc<dyn CoreEventSink>) -> Self {
        Self {
            published: enabled.then(Default::default),
            events,
            task: Mutex::new(None),
        }
    }

    pub(crate) fn prepare(&self, config: &CoreInstanceRuntimeConfig) {
        if let Some(published) = &self.published {
            published.routes.store(Arc::new(
                config.services.manual_routes.clone().unwrap_or_default(),
            ));
        }
    }

    pub(crate) async fn start(
        &self,
        peer_manager: &Arc<PeerManagerCore>,
        runtime_config: CoreRuntimeConfigStore,
    ) {
        let Some(published) = &self.published else {
            return;
        };
        let mut task = self.task.lock().await;
        if task.is_none() {
            task.replace(
                ProxyCidrMonitor::new(peer_manager, runtime_config, self.events.clone())
                    .start(published.clone()),
            );
        }
    }

    pub(crate) async fn stop(&self) {
        self.task.lock().await.take();
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyCidrDiff {
    pub current: BTreeSet<Ipv4Cidr>,
    pub added: Vec<Ipv4Cidr>,
    pub removed: Vec<Ipv4Cidr>,
}

pub(crate) fn resolve_proxy_cidrs(
    peer_routes: BTreeSet<Ipv4Cidr>,
    config: ProxyCidrConfigSnapshot,
) -> BTreeSet<Ipv4Cidr> {
    if let Some(manual_routes) = config.manual_routes {
        return manual_routes;
    }
    peer_routes
}

pub(crate) fn diff_proxy_cidrs(
    previous: &BTreeSet<Ipv4Cidr>,
    current: BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    let added = current.difference(previous).copied().collect();
    let removed = previous.difference(&current).copied().collect();
    ProxyCidrDiff {
        current,
        added,
        removed,
    }
}

pub(crate) async fn collect_proxy_cidrs(
    peer_manager: &PeerManagerCore,
    config: &CoreInstanceRuntimeConfig,
) -> BTreeSet<Ipv4Cidr> {
    let peer_routes = peer_manager.get_route().list_proxy_cidrs().await;
    resolve_proxy_cidrs_from_runtime(peer_routes, config)
}

fn resolve_proxy_cidrs_from_runtime(
    peer_routes: BTreeSet<Ipv4Cidr>,
    config: &CoreInstanceRuntimeConfig,
) -> BTreeSet<Ipv4Cidr> {
    resolve_proxy_cidrs(peer_routes, config.into())
}

pub(crate) async fn collect_proxy_cidr_diff(
    peer_manager: &PeerManagerCore,
    runtime_config: &CoreRuntimeConfigStore,
    previous: &BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    let config = runtime_config.snapshot();
    collect_proxy_cidr_diff_from_snapshot(peer_manager, config.as_ref(), previous).await
}

async fn collect_proxy_cidr_diff_from_snapshot(
    peer_manager: &PeerManagerCore,
    config: &CoreInstanceRuntimeConfig,
    previous: &BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    let current = collect_proxy_cidrs(peer_manager, config).await;
    diff_proxy_cidrs(previous, current)
}

#[cfg_attr(not(feature = "proxy-cidr-monitor"), allow(dead_code))]
pub(crate) struct ProxyCidrMonitor {
    peer_manager: std::sync::Weak<PeerManagerCore>,
    runtime_config: CoreRuntimeConfigStore,
    events: Arc<dyn CoreEventSink>,
}

#[cfg_attr(not(feature = "proxy-cidr-monitor"), allow(dead_code))]
impl ProxyCidrMonitor {
    pub(crate) fn new(
        peer_manager: &Arc<PeerManagerCore>,
        runtime_config: CoreRuntimeConfigStore,
        events: Arc<dyn CoreEventSink>,
    ) -> Self {
        Self {
            peer_manager: Arc::downgrade(peer_manager),
            runtime_config,
            events,
        }
    }

    pub(crate) fn start(self, published: Arc<PublishedProxyCidrs>) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(tokio::spawn(async move {
            let mut current = Arc::new(BTreeSet::new());
            let mut last_revision = None;
            let mut last_runtime_config: Option<Arc<CoreInstanceRuntimeConfig>> = None;

            loop {
                crate::foundation::time::sleep(Duration::from_secs(1)).await;
                #[cfg(feature = "test-utils")]
                let _sample = published.sample_gate.lock().await;
                let Some(peer_manager) = self.peer_manager.upgrade() else {
                    break;
                };
                // Read the revision before the index. A concurrent publication
                // then either reaches this sample or forces another one.
                let revision = peer_manager.proxy_cidr_revision();
                let runtime_config = self.runtime_config.snapshot();
                let runtime_config_changed = last_runtime_config
                    .as_ref()
                    .map(|previous| !Arc::ptr_eq(previous, &runtime_config))
                    .unwrap_or(true);
                if revision.is_some() && last_revision == revision && !runtime_config_changed {
                    continue;
                }
                // Preserve the initial add notification. A change to empty
                // before the first sample must also clear the bootstrap set.
                let first = last_runtime_config.is_none();
                last_revision = revision;
                last_runtime_config = Some(runtime_config.clone());

                let diff = collect_proxy_cidr_diff_from_snapshot(
                    peer_manager.as_ref(),
                    runtime_config.as_ref(),
                    &current,
                )
                .await;
                if !diff.added.is_empty()
                    || !diff.removed.is_empty()
                    || (first && !published.routes.load().is_empty())
                {
                    // Publish before notifying. Even lagged consumers can recover
                    // the exact set against which the next delta will be computed.
                    current = Arc::new(diff.current);
                    published.routes.store(current.clone());
                    self.events.emit(CoreEvent::ProxyCidrsUpdated {
                        added: diff.added,
                        removed: diff.removed,
                    });
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::peers::PeerRuntimeSnapshot,
        config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig},
    };

    fn cidrs(values: &[&str]) -> BTreeSet<Ipv4Cidr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn manual_routes_override_peer_routes() {
        let resolved = resolve_proxy_cidrs(
            cidrs(&["10.0.0.0/8"]),
            ProxyCidrConfigSnapshot {
                manual_routes: Some(cidrs(&["192.0.2.0/24"])),
            },
        );
        assert_eq!(resolved, cidrs(&["192.0.2.0/24"]));
    }

    #[test]
    fn dynamic_routes_report_ordered_diff() {
        let current = resolve_proxy_cidrs(
            cidrs(&["10.0.0.0/8"]),
            ProxyCidrConfigSnapshot {
                manual_routes: None,
            },
        );
        let diff = diff_proxy_cidrs(&cidrs(&["10.0.0.0/8", "172.16.0.0/12"]), current);

        assert_eq!(diff.current, cidrs(&["10.0.0.0/8"]));
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, vec!["172.16.0.0/12".parse().unwrap()]);
    }

    #[test]
    fn runtime_store_update_changes_the_monitor_config_snapshot() {
        let initial_peer = PeerRuntimeSnapshot::default();
        let store = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig {
                manual_routes: Some(cidrs(&["192.0.2.0/24"])),
                ..Default::default()
            },
            Arc::new(initial_peer),
        );
        let initial = store.snapshot();

        let updated_peer = PeerRuntimeSnapshot::default();
        store.replace(CoreInstanceRuntimeConfig {
            services: CoreRuntimeConfig::default(),
            peer: Arc::new(updated_peer),
        });
        let updated = store.snapshot();

        assert_eq!(
            resolve_proxy_cidrs_from_runtime(cidrs(&["10.0.0.0/8"]), initial.as_ref()),
            cidrs(&["192.0.2.0/24"])
        );
        assert_eq!(
            resolve_proxy_cidrs_from_runtime(cidrs(&["10.0.0.0/8"]), updated.as_ref()),
            cidrs(&["10.0.0.0/8"])
        );
    }
}

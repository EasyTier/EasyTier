use std::sync::Arc;

use anyhow::Context as _;
use tokio::sync::Mutex;

use super::{OSConfig, SystemConfig};

/// The platform DNS settings this process currently owns.
pub(crate) struct SystemDnsState {
    ifname: String,
    configurator: Arc<dyn SystemConfig>,
    applied: Option<OSConfig>,
}

pub(crate) type SystemDnsSlot = Arc<Mutex<Option<SystemDnsState>>>;

impl SystemDnsState {
    pub(crate) fn slot() -> SystemDnsSlot {
        Arc::new(Mutex::new(None))
    }

    pub(crate) async fn close(slot: &SystemDnsSlot) {
        let guard = slot.clone().lock_owned().await;
        let _ = tokio::task::spawn_blocking(move || {
            let mut guard = guard;
            if let Some(active) = guard.take()
                && let Err(error) = active.configurator.close()
            {
                tracing::warn!(ifname = %active.ifname, ?error, "failed to close system DNS configurator");
            }
        })
        .await;
    }

    pub(crate) async fn refresh(slot: &SystemDnsSlot) {
        let guard = slot.clone().lock_owned().await;
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(active) = guard.as_ref()
                && active.applied.is_some()
                && let Err(error) = active.configurator.refresh()
            {
                tracing::warn!(ifname = %active.ifname, ?error, "failed to refresh system DNS settings");
            }
        })
        .await;
    }

    pub(crate) async fn apply(
        slot: &SystemDnsSlot,
        ifname: String,
        desired: OSConfig,
    ) -> anyhow::Result<()> {
        let guard = slot.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let mut guard = guard;
            if let Some(active) = guard.as_ref()
                && active.ifname != ifname
                && let Some(old) = guard.take()
            {
                let _ = old.configurator.close();
            }

            if guard.is_none() {
                let Some(configurator) = super::get(&ifname).with_context(|| {
                    format!("failed to create system DNS configurator for {ifname}")
                })?
                else {
                    return Ok(());
                };
                let configurator: Arc<dyn SystemConfig> = Arc::from(configurator);
                configurator.prepare().with_context(|| {
                    format!("failed to prepare system DNS configurator for {ifname}")
                })?;
                *guard = Some(Self {
                    ifname: ifname.clone(),
                    configurator,
                    applied: None,
                });
            }

            let active = guard.as_mut().expect("system configurator initialized");
            if active.applied.as_ref() == Some(&desired) {
                return Ok(());
            }

            active
                .configurator
                .set_dns(&desired)
                .with_context(|| format!("failed to apply system DNS settings on {ifname}"))?;
            active.applied = Some(desired);
            Ok(())
        })
        .await
        .context("system DNS blocking task panicked")?
    }
}

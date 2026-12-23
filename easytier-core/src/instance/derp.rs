use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use parking_lot::Mutex;
use tokio::{runtime::Handle, task::JoinHandle};
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

use super::{CoreInstance, CoreInstanceHost};
use crate::{
    config::peers::PeerRuntimeSnapshot,
    connectivity::derp::{DerpAdapter, DerpPeer},
    host::dns::DnsResolver,
    socket::tcp::TcpBindOptions,
};

pub(super) struct DerpRuntime<H: CoreInstanceHost> {
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    bind: TcpBindOptions,
    initial: Arc<PeerRuntimeSnapshot>,
    active: Mutex<Option<Running<H>>>,
    peers: TaskTracker,
}

struct Running<H: CoreInstanceHost> {
    entries: Vec<url::Url>,
    peer: Option<DerpPeer<H>>,
    handle: Handle,
    lifetime: TaskTrackerToken,
}

impl<H: CoreInstanceHost> Running<H> {
    fn shutdown(&mut self) -> Option<JoinHandle<()>> {
        self.peer.take().map(|peer| {
            self.lifetime
                .task_tracker()
                .spawn_on(peer.stop(), &self.handle)
        })
    }
}

impl<H: CoreInstanceHost> Drop for Running<H> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(super) struct Change<'a, H: CoreInstanceHost> {
    runtime: &'a DerpRuntime<H>,
    next: Option<Running<H>>,
}

impl<H: CoreInstanceHost> Change<'_, H> {
    pub(super) fn commit(mut self) -> Option<JoinHandle<()>> {
        if let Some(next) = &mut self.next
            && let Some(peer) = &mut next.peer
        {
            peer.activate(&next.handle);
        }
        std::mem::replace(&mut *self.runtime.active.lock(), self.next)
            .and_then(|mut old| old.shutdown())
    }
}

impl<H: CoreInstanceHost> DerpRuntime<H> {
    pub(super) fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        bind: TcpBindOptions,
        initial: Arc<PeerRuntimeSnapshot>,
    ) -> Self {
        Self {
            host,
            dns,
            bind,
            initial,
            active: Mutex::new(None),
            peers: TaskTracker::new(),
        }
    }

    pub(super) fn validate(&self, next: &PeerRuntimeSnapshot) -> Result<()> {
        let previous = &self.initial;
        let identity = &previous.runtime.network_identity;
        let candidate = &next.runtime.network_identity;
        ensure!(
            identity == candidate
                && identity.network_secret == candidate.network_secret
                && previous.runtime.secure_mode == next.runtime.secure_mode
                && previous.flags.enable_encryption == next.flags.enable_encryption
                && previous.flags.encryption_algorithm == next.flags.encryption_algorithm,
            "changing network identity, secure mode or encryption with DERP requires an instance restart"
        );
        Ok(())
    }

    pub(super) async fn stop(&self) {
        drop(self.active.lock().take());
        self.peers.close();
        self.peers.wait().await;
    }
}

impl<H: CoreInstanceHost> CoreInstance<H> {
    pub(super) async fn prepare_derp(
        &self,
        config: &PeerRuntimeSnapshot,
    ) -> Result<Option<Change<'_, H>>> {
        let Some(runtime) = &self.derp else {
            return Ok(None);
        };
        let entries = config
            .pinned_peers
            .iter()
            .map(|(url, _)| url)
            .filter(|url| url.scheme() == "derp")
            .cloned()
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return Ok(runtime.active.lock().is_some().then_some(Change {
                runtime,
                next: None,
            }));
        }
        runtime.validate(config)?;
        runtime.validate(&self.runtime_config.snapshot().peer)?;
        let unchanged = runtime
            .active
            .lock()
            .as_ref()
            .is_some_and(|old| old.entries == entries);
        if unchanged {
            return Ok(None);
        }
        let identity = &config.runtime.network_identity;
        let adapter = DerpAdapter::new(
            runtime.host.clone(),
            runtime.dns.clone(),
            runtime.bind.clone(),
            entries.clone(),
            identity.network_name.clone(),
            identity
                .network_secret
                .clone()
                .context("missing DERP network secret")?,
        )
        .await?;
        let owner = self.peer_manager.clone();
        let costs = self.peer_center.get_cost_calculator();
        let handle = self.runtime_handle().unwrap_or_else(Handle::current);
        let lifetime = runtime.peers.token();
        let next = handle
            .spawn(async move {
                let peer = Box::pin(DerpPeer::prepare(owner, costs, adapter)).await?;
                Ok::<_, anyhow::Error>(Running {
                    entries,
                    peer: Some(peer),
                    handle: Handle::current(),
                    lifetime,
                })
            })
            .await?
            .context("failed to start DERP overlay")?;
        Ok(Some(Change {
            runtime,
            next: Some(next),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::tests::portable_runtime::{build_instance, derp_config};

    #[tokio::test]
    async fn shutdown_joins_a_retired_peer_after_the_update_waiter_is_cancelled() {
        let instance = build_instance(derp_config()).unwrap();
        instance.start().await.unwrap();
        let runtime = instance.derp.as_ref().unwrap();
        let cleanup = Change {
            runtime,
            next: None,
        }
        .commit()
        .unwrap();
        drop(cleanup);
        assert!(!runtime.peers.is_empty());
        instance.stop().await;
        assert!(runtime.peers.is_empty());
    }
}

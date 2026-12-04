use std::{net::IpAddr, sync::Arc};

use easytier_core::{
    connectivity::composite::{ConnectorEnvironment, ConnectorHostAdapter},
    socket::{NetNamespace, SocketContext},
};

use crate::{
    common::global_ctx::ArcGlobalCtx,
    host_runtime::{NativeHostRuntime, native_host_runtime},
};

pub type NativeInstanceHost = ConnectorHostAdapter<NativeHostRuntime, NativeInstanceEnvironment>;

/// Instance facts queried by portable connector policy.
///
/// This Adapter never creates or operates sockets. Mechanical network I/O is
/// owned by the process-wide [`NativeHostRuntime`] composed beside it.
pub struct NativeInstanceEnvironment {
    global_ctx: ArcGlobalCtx,
    runtime: Arc<NativeHostRuntime>,
    socket_context: SocketContext,
}

impl NativeInstanceEnvironment {
    fn new(global_ctx: ArcGlobalCtx, runtime: Arc<NativeHostRuntime>) -> Self {
        let socket_context = SocketContext::default()
            .with_socket_mark(global_ctx.get_flags().socket_mark)
            .with_netns(global_ctx.net_ns.name().map(NetNamespace::new));
        Self {
            global_ctx,
            runtime,
            socket_context,
        }
    }
}

pub(crate) fn native_instance_host(global_ctx: ArcGlobalCtx) -> Arc<NativeInstanceHost> {
    let runtime = native_host_runtime();
    Arc::new(ConnectorHostAdapter::new(
        runtime.clone(),
        Arc::new(NativeInstanceEnvironment::new(global_ctx, runtime)),
    ))
}

/// Like [`native_instance_host`], plus an instance-scoped transport that owns
/// its sockets (for example iroh).
pub(crate) fn native_instance_host_with_external_connector(
    global_ctx: ArcGlobalCtx,
    connector: Arc<dyn easytier_core::connectivity::manual::ExternalTunnelConnector>,
) -> Arc<NativeInstanceHost> {
    let runtime = native_host_runtime();
    Arc::new(
        ConnectorHostAdapter::new(
            runtime.clone(),
            Arc::new(NativeInstanceEnvironment::new(global_ctx, runtime)),
        )
        .with_external_tunnel_connector(connector),
    )
}

impl ConnectorEnvironment for NativeInstanceEnvironment {
    fn socket_context(&self) -> SocketContext {
        self.socket_context.clone()
    }

    fn mapped_listeners(&self) -> Vec<url::Url> {
        self.global_ctx.runtime_mapped_listeners()
    }

    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        self.global_ctx.is_ip_local_virtual_ip(ip)
            || self.runtime.is_local_ip(ip, &self.socket_context)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use easytier_core::{
        connectivity::manual::{ExternalTunnelConnector, ManualConnectorHost},
        tunnel::Tunnel,
    };

    use super::*;
    use crate::common::global_ctx::tests::get_mock_global_ctx;

    struct MemExtConnector;

    #[async_trait]
    impl ExternalTunnelConnector for MemExtConnector {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "memext"
        }

        async fn connect(&self, url: &url::Url) -> anyhow::Result<Box<dyn Tunnel>> {
            anyhow::bail!("memext connect reached for {url}")
        }
    }

    #[tokio::test]
    async fn instance_host_routes_external_scheme_to_its_connector() {
        let host = native_instance_host_with_external_connector(
            get_mock_global_ctx(),
            Arc::new(MemExtConnector),
        );

        assert!(host.supports_external_tunnel("memext"));
        assert!(!host.supports_external_tunnel("iroh"));
        let error = match host
            .connect_external_tunnel(&"memext://peer".parse().unwrap())
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("memext connector should have been called and failed"),
        };
        assert!(error.to_string().contains("memext connect reached"));
    }

    #[tokio::test]
    async fn plain_instance_host_has_no_external_schemes() {
        let host = native_instance_host(get_mock_global_ctx());
        assert!(!host.supports_external_tunnel("memext"));
        assert!(
            host.connect_external_tunnel(&"memext://peer".parse().unwrap())
                .await
                .unwrap()
                .is_none()
        );
    }
}

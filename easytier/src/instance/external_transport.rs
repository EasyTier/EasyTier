//! A transport that owns its sockets (for example a QUIC-based peer transport),
//! plugged into native instances from outside this crate.
//!
//! Hand one to [`NativeInstanceFactory::with_external_transport`]. Every
//! instance the factory creates then listens on and dials the transport's
//! schemes, and admits only the tunnels its policy allows.
//!
//! [`NativeInstanceFactory::with_external_transport`]:
//!     crate::instance::factory::NativeInstanceFactory::with_external_transport

use std::{fmt, sync::Arc};

use easytier_core::{
    connectivity::manual::ExternalTunnelConnector,
    listener::{ExternalListenerFactory, transport::AcceptedTransport},
    peers::tunnel_admission::TunnelAdmissionPolicy,
};

use crate::socket::tcp::RuntimeTcpSocket;

/// What a native external listener yields. An external transport yields
/// [`AcceptedTransport::Tunnel`].
pub type NativeAcceptedTransport = AcceptedTransport<RuntimeTcpSocket>;

/// The parts of one external transport.
#[derive(Clone)]
pub struct NativeExternalTransport {
    /// Creates listeners for the transport's schemes.
    pub listener_factory: Arc<dyn ExternalListenerFactory<NativeAcceptedTransport>>,
    /// Dials the transport's schemes. A tunnel it returns must report the
    /// dialled URL as `remote_addr`: the connector manager uses that field to
    /// see that a connector is still connected.
    pub connector: Arc<dyn ExternalTunnelConnector>,
    /// Checked before every peer handshake, inbound and outbound. `None`
    /// admits every tunnel, as upstream does.
    pub admission: Option<Arc<dyn TunnelAdmissionPolicy>>,
}

impl fmt::Debug for NativeExternalTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeExternalTransport")
            .field("has_admission", &self.admission.is_some())
            .finish_non_exhaustive()
    }
}

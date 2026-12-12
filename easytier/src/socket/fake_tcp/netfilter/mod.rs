#[cfg(target_os = "linux")]
pub mod linux_bpf;
#[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
pub mod macos_bpf;
pub mod pnet;
#[cfg(any(test, all(windows, any(target_arch = "x86_64", target_arch = "x86"))))]
pub mod windivert;

use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "x86")))]
pub type PureAckDropGuard = windivert::PureAckDropGuard;
#[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "x86"))))]
pub type PureAckDropGuard = ();

pub async fn drop_kernel_pure_acks(stream: &TcpStream) -> io::Result<PureAckDropGuard> {
    cfg_select! {
        target_os = "linux" => linux_bpf::drop_kernel_pure_acks(stream),
        all(windows, any(target_arch = "x86_64", target_arch = "x86")) => {
            windivert::drop_kernel_pure_acks(stream).await
        }
        _ => {
            let _ = stream;
            Ok(())
        }
    }
}

pub fn create_tun(
    interface_name: &str,
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Arc<dyn super::stack::Tun>> {
    let native: Option<(&str, io::Result<Arc<dyn super::stack::Tun>>)> = cfg_select! {
        target_os = "linux" => Some((
            "LinuxBpfTun",
            linux_bpf::LinuxBpfTun::new(interface_name, src_addr, dst_addr)
                .map(|tun| Arc::new(tun) as _),
        )),
        all(target_os = "macos", not(feature = "macos-ne")) => Some((
            "MacosBpfTun",
            macos_bpf::MacosBpfTun::new(interface_name, src_addr, dst_addr)
                .map(|tun| Arc::new(tun) as _),
        )),
        all(windows, any(target_arch = "x86_64", target_arch = "x86")) => Some((
            "WinDivertTun",
            windivert::WinDivertTun::new(src_addr, dst_addr).map(|tun| Arc::new(tun) as _),
        )),
        _ => None,
    };
    if let Some((name, result)) = native {
        match result {
            Ok(tun) => return Ok(tun),
            Err(e) => tracing::warn!(
                ?e,
                interface_name,
                ?dst_addr,
                "{name} init failed, falling back to PnetTun"
            ),
        }
    }
    Ok(Arc::new(pnet::PnetTun::new(
        interface_name,
        pnet::create_packet_filter(src_addr, dst_addr),
    )?))
}

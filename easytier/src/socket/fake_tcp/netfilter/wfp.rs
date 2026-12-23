//! Hides tunnel segments from the kernel with the Windows Filtering Platform.

use std::{io, net::SocketAddrV4};

use windows::{
    Win32::{
        Foundation::{HANDLE, NO_ERROR, WIN32_ERROR},
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE,
            FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWPM_ACTION0,
            FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
            FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
            FWPM_FILTER0, FWPM_LAYER_INBOUND_TRANSPORT_V4, FWPM_SESSION_FLAG_DYNAMIC,
            FWPM_SESSION0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, PCWSTR, PWSTR, w},
};

const IPPROTO_TCP: u8 = 6;

fn check(result: u32) -> io::Result<()> {
    if WIN32_ERROR(result) != NO_ERROR {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    Ok(())
}

/// Drops inbound segments of one TCP connection before the kernel handles
/// them, until this value is dropped.
///
/// Npcap captures below this layer and still sees them. The filter belongs to
/// a dynamic session, so Windows also removes it when the process dies.
pub struct InboundBlock {
    engine: HANDLE,
}

// The engine handle is an RPC binding, which is not tied to a thread.
unsafe impl Send for InboundBlock {}
unsafe impl Sync for InboundBlock {}

impl InboundBlock {
    pub fn new(local_addr: SocketAddrV4, remote_addr: SocketAddrV4) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        check(unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        })?;
        let block = Self { engine };

        let port = |port| (FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port });
        let address = |address| {
            let uint32 = u32::from(address);
            (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32 })
        };
        let protocol = FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP };
        let mut conditions = [
            (FWPM_CONDITION_IP_PROTOCOL, (FWP_UINT8, protocol)),
            (FWPM_CONDITION_IP_LOCAL_ADDRESS, address(*local_addr.ip())),
            (FWPM_CONDITION_IP_LOCAL_PORT, port(local_addr.port())),
            (FWPM_CONDITION_IP_REMOTE_ADDRESS, address(*remote_addr.ip())),
            (FWPM_CONDITION_IP_REMOTE_PORT, port(remote_addr.port())),
        ]
        .map(
            |(field, (r#type, value)): (GUID, (FWP_DATA_TYPE, FWP_CONDITION_VALUE0_0))| {
                FWPM_FILTER_CONDITION0 {
                    fieldKey: field,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type,
                        Anonymous: value,
                    },
                }
            },
        );

        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(w!("EasyTier FakeTCP").as_ptr().cast_mut()),
                ..Default::default()
            },
            layerKey: FWPM_LAYER_INBOUND_TRANSPORT_V4,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(block.engine, &filter, None, None) })?;

        Ok(block)
    }
}

impl Drop for InboundBlock {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

//! FakeTCP packet I/O through the Npcap driver installed by the user.
//!
//! Windows does not let applications send TCP segments through raw sockets, so
//! FakeTCP needs a packet driver. Npcap's license does not allow EasyTier to
//! ship it. Its `Packet.dll` is therefore loaded at run time: an import would
//! keep EasyTier from starting on systems without Npcap.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    io,
    net::{IpAddr, SocketAddr},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    sync::OnceLock,
};

use bytes::{Bytes, BytesMut};
use tokio::sync::{Mutex, mpsc};
use windows::{
    Win32::{
        Foundation::{HMODULE, NO_ERROR, WIN32_ERROR},
        NetworkManagement::{
            IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid},
            Ndis::{NET_LUID_LH, OID_GEN_MAXIMUM_TOTAL_SIZE},
        },
        System::{
            LibraryLoader::{GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW},
            SystemInformation::GetSystemDirectoryW,
        },
    },
    core::{GUID, HSTRING, PCSTR},
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::socket::fake_tcp::stack;

/// Holds bursts that arrive while the reader thread is not scheduled.
const KERNEL_BUFFER_SIZE: c_int = 4 * 1024 * 1024;
/// Fits several segments per read, and any single coalesced one.
const READ_BUFFER_SIZE: usize = 256 * 1024;
/// How long the reader takes to notice that its connection is gone.
const READ_TIMEOUT_MS: c_int = 500;
const RECV_QUEUE_LEN: usize = 1024;
const SEND_QUEUE_LEN: usize = 1024;
/// Npcap waits for the adapter to complete each write, so segments queued in
/// the meantime are handed over together.
const SEND_BATCH_SIZE: usize = 64 * 1024;

const NDIS_PACKET_TYPE_DIRECTED: u32 = 0x0001;
const NDIS_MEDIUM_802_3: u32 = 0;

const ETHERNET_HEADER_LEN: u32 = 14;
const ETHERTYPE_IPV4: u32 = 0x0800;
const ETHERTYPE_IPV6: u32 = 0x86dd;
const IPPROTO_TCP: u32 = 6;

type RawAdapter = *mut c_void;

/// `PACKET` from `Packet32.h`.
#[repr(C)]
struct RawPacket {
    event: *mut c_void,
    overlapped: windows::Win32::System::IO::OVERLAPPED,
    buffer: *mut c_void,
    length: u32,
    bytes_received: u32,
    io_complete: u8,
}

/// `NetType` from `Packet32.h`.
#[repr(C)]
#[derive(Default)]
struct RawNetType {
    link_type: u32,
    link_speed: u64,
}

/// PACKET_OID_DATA for a ULONG, including Packet.dll's legacy buffer padding.
#[repr(C)]
struct RawOidU32 {
    oid: u32,
    length: u32,
    value: u32,
    padding: [u8; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BpfInstruction {
    code: u16,
    jump_true: u8,
    jump_false: u8,
    k: u32,
}

#[repr(C)]
struct BpfProgram {
    len: u32,
    instructions: *const BpfInstruction,
}

macro_rules! packet_library {
    ($($name:ident: $symbol:literal => fn($($arg:ty),*) $(-> $ret:ty)?;)+) => {
        /// The functions EasyTier uses from Npcap's `Packet.dll`.
        struct PacketLibrary {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)+
        }

        impl PacketLibrary {
            /// # Safety
            ///
            /// `module` must be Npcap's `Packet.dll` and stay loaded.
            unsafe fn resolve(module: HMODULE) -> io::Result<Self> {
                Ok(Self {
                    $($name: unsafe {
                        std::mem::transmute::<Symbol, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(
                            find_symbol(module, $symbol)?,
                        )
                    },)+
                })
            }
        }
    };
}

packet_library! {
    open_adapter: c"PacketOpenAdapter" => fn(*const c_char) -> RawAdapter;
    close_adapter: c"PacketCloseAdapter" => fn(RawAdapter);
    get_net_type: c"PacketGetNetType" => fn(RawAdapter, *mut RawNetType) -> u8;
    request: c"PacketRequest" => fn(RawAdapter, u8, *mut RawOidU32) -> u8;
    set_hw_filter: c"PacketSetHwFilter" => fn(RawAdapter, u32) -> u8;
    set_bpf: c"PacketSetBpf" => fn(RawAdapter, *const BpfProgram) -> u8;
    set_buff: c"PacketSetBuff" => fn(RawAdapter, c_int) -> u8;
    set_min_to_copy: c"PacketSetMinToCopy" => fn(RawAdapter, c_int) -> u8;
    set_read_timeout: c"PacketSetReadTimeout" => fn(RawAdapter, c_int) -> u8;
    receive_packet: c"PacketReceivePacket" => fn(RawAdapter, *mut RawPacket, u8) -> u8;
    send_packets: c"PacketSendPackets" => fn(RawAdapter, *const c_void, u32, u8) -> c_int;
}

type Symbol = unsafe extern "system" fn() -> isize;

fn find_symbol(module: HMODULE, name: &CStr) -> io::Result<Symbol> {
    unsafe { GetProcAddress(module, PCSTR(name.as_ptr().cast())) }
        .ok_or_else(io::Error::last_os_error)
}

impl PacketLibrary {
    /// Loads the library once Npcap is installed, and keeps it loaded.
    fn get() -> io::Result<&'static Self> {
        static LIBRARY: OnceLock<PacketLibrary> = OnceLock::new();

        if let Some(library) = LIBRARY.get() {
            return Ok(library);
        }
        let library = Self::load()?;
        Ok(LIBRARY.get_or_init(|| library))
    }

    fn load() -> io::Result<Self> {
        // Unless it runs in WinPcap compatible mode, Npcap keeps the library
        // out of the default search path. The full path also avoids picking
        // up the outdated copy that EasyTier used to ship.
        let path = system_directory()?.join("Npcap").join("Packet.dll");
        let module = unsafe {
            LoadLibraryExW(
                &HSTRING::from(path.as_path()),
                None,
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        }?;
        unsafe { Self::resolve(module) }
    }
}

fn system_directory() -> io::Result<PathBuf> {
    let mut buf = [0; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    match buf.get(..len) {
        Some(path) if !path.is_empty() => Ok(std::ffi::OsString::from_wide(path).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn is_driver_running() -> bool {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service("npcap", ServiceAccess::QUERY_STATUS))
        .and_then(|service| service.query_status())
        .is_ok_and(|status| status.current_state == ServiceState::Running)
}

pub(crate) fn is_available() -> bool {
    PacketLibrary::get().is_ok() && is_driver_running()
}

fn device_name(interface_name: &str) -> io::Result<CString> {
    let check = |result: WIN32_ERROR| match result {
        NO_ERROR => Ok(()),
        error => Err(io::Error::from_raw_os_error(error.0 as i32)),
    };

    let mut luid = NET_LUID_LH::default();
    let mut guid = GUID::zeroed();
    unsafe {
        check(ConvertInterfaceAliasToLuid(
            &HSTRING::from(interface_name),
            &mut luid,
        ))?;
        check(ConvertInterfaceLuidToGuid(&luid, &mut guid))?;
    }

    Ok(CString::new(format!(r"\Device\NPF_{{{guid:?}}}"))?)
}

/// Accepts TCP segments to `dst_addr`, and only those from `src_addr` if set.
///
/// The offsets assume an Ethernet header.
fn build_filter(
    src_addr: Option<SocketAddr>,
    dst_addr: SocketAddr,
) -> io::Result<Vec<BpfInstruction>> {
    const LOAD_WORD: u16 = 0x20;
    const LOAD_HALF: u16 = 0x28;
    const LOAD_BYTE: u16 = 0x30;
    const LOAD_HALF_INDEXED: u16 = 0x48;
    const LOAD_INDEX_IPV4_HEADER_LEN: u16 = 0xb1;
    const JUMP_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;

    const IP: u32 = ETHERNET_HEADER_LEN;

    if src_addr.is_some_and(|src_addr| src_addr.is_ipv4() != dst_addr.is_ipv4()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "src/dst addr family mismatch",
        ));
    }

    let instruction = |code, k| BpfInstruction {
        code,
        jump_true: 0,
        jump_false: 0,
        k,
    };
    let mut filter = Vec::new();
    // Every value has to match; the jump to the final reject is patched below.
    let mut expect = |code, offset, value| {
        filter.push(instruction(code, offset));
        filter.push(instruction(JUMP_EQUAL, value));
    };

    let (ethertype, protocol_offset, src_offset, dst_offset) = match dst_addr {
        SocketAddr::V4(_) => (ETHERTYPE_IPV4, IP + 9, IP + 12, IP + 16),
        SocketAddr::V6(_) => (ETHERTYPE_IPV6, IP + 6, IP + 8, IP + 24),
    };
    expect(LOAD_HALF, 12, ethertype);
    expect(LOAD_BYTE, protocol_offset, IPPROTO_TCP);

    let addresses = [(Some(dst_addr), dst_offset), (src_addr, src_offset)];
    for (addr, offset) in addresses {
        let octets = match addr.map(|addr| addr.ip()) {
            Some(IpAddr::V4(ip)) => ip.octets().to_vec(),
            Some(IpAddr::V6(ip)) => ip.octets().to_vec(),
            None => continue,
        };
        for (offset, word) in (offset..).step_by(4).zip(octets.as_chunks::<4>().0) {
            expect(LOAD_WORD, offset, u32::from_be_bytes(*word));
        }
    }

    let load_port = match dst_addr {
        SocketAddr::V4(_) => {
            filter.push(instruction(LOAD_INDEX_IPV4_HEADER_LEN, IP));
            |offset| (LOAD_HALF_INDEXED, IP + offset)
        }
        SocketAddr::V6(_) => |offset| (LOAD_HALF, IP + 40 + offset),
    };
    for (addr, offset) in [(Some(dst_addr), 2), (src_addr, 0)] {
        if let Some(addr) = addr {
            let (code, offset) = load_port(offset);
            filter.push(instruction(code, offset));
            filter.push(instruction(JUMP_EQUAL, u32::from(addr.port())));
        }
    }

    filter.push(instruction(RETURN, u32::MAX));
    let reject = filter.len();
    filter.push(instruction(RETURN, 0));

    for (index, instruction) in filter.iter_mut().enumerate() {
        if instruction.code == JUMP_EQUAL {
            instruction.jump_false = (reject - index - 1) as u8;
        }
    }
    Ok(filter)
}

struct Adapter {
    library: &'static PacketLibrary,
    raw: RawAdapter,
}

// The handle is not tied to the thread that opened it.
unsafe impl Send for Adapter {}

impl Adapter {
    fn open(device_name: &CStr) -> io::Result<Self> {
        // The library keeps per-adapter state in a map without a lock.
        static OPEN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        let library = PacketLibrary::get()?;
        let raw = {
            let _guard = OPEN_LOCK.lock().unwrap();
            unsafe { (library.open_adapter)(device_name.as_ptr()) }
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { library, raw })
    }

    fn check(result: u8) -> io::Result<()> {
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn capture(&self, filter: &[BpfInstruction]) -> io::Result<()> {
        let mut net_type = RawNetType::default();
        let program = BpfProgram {
            len: filter.len() as u32,
            instructions: filter.as_ptr(),
        };

        unsafe {
            Self::check((self.library.get_net_type)(self.raw, &mut net_type))?;
            if net_type.link_type != NDIS_MEDIUM_802_3 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "FakeTCP needs an Ethernet or Wi-Fi adapter",
                ));
            }

            Self::check((self.library.set_bpf)(self.raw, &program))?;
            Self::check((self.library.set_buff)(self.raw, KERNEL_BUFFER_SIZE))?;
            Self::check((self.library.set_min_to_copy)(self.raw, 1))?;
            Self::check((self.library.set_read_timeout)(self.raw, READ_TIMEOUT_MS))?;
            // Starts the capture, so it comes last.
            Self::check((self.library.set_hw_filter)(
                self.raw,
                NDIS_PACKET_TYPE_DIRECTED,
            ))
        }
    }

    /// Returns the captured records, or an empty slice after a timeout.
    fn read<'a>(&self, buf: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let mut packet = RawPacket {
            event: std::ptr::null_mut(),
            overlapped: Default::default(),
            buffer: buf.as_mut_ptr().cast(),
            length: buf.len() as u32,
            bytes_received: 0,
            io_complete: 0,
        };
        Self::check(unsafe { (self.library.receive_packet)(self.raw, &mut packet, 1) })?;
        Ok(&buf[..packet.bytes_received as usize])
    }

    fn max_frame_size(&self) -> Option<usize> {
        let mut data = RawOidU32 {
            oid: OID_GEN_MAXIMUM_TOTAL_SIZE,
            length: size_of::<u32>() as u32,
            value: 0,
            padding: [0; 3],
        };
        let ok = unsafe { (self.library.request)(self.raw, 0, &mut data) };
        // Ignore implausible limits outside the range of Ethernet frames
        // (without FCS) carrying an IP packet with a 16-bit length.
        let limits = 60..=ETHERNET_HEADER_LEN + u16::MAX as u32;
        (ok != 0 && data.length == size_of::<u32>() as u32 && limits.contains(&data.value))
            .then_some(data.value as usize)
    }

    /// Sends the records appended by [`push_send_record`].
    fn write(&self, records: &[u8]) -> io::Result<()> {
        let sent = unsafe {
            (self.library.send_packets)(
                self.raw,
                records.as_ptr().cast(),
                records.len() as u32,
                0, // Do not reproduce the timing of the records.
            )
        };
        if sent as usize != records.len() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe { (self.library.close_adapter)(self.raw) };
    }
}

/// Appends a frame with the `dump_bpf_hdr` that `PacketSendPackets` expects.
fn push_send_record(records: &mut Vec<u8>, frame: &[u8]) {
    let len = (frame.len() as u32).to_ne_bytes();
    records.extend_from_slice(&[0; 8]); // timestamp
    records.extend_from_slice(&len); // captured length
    records.extend_from_slice(&len); // original length
    records.extend_from_slice(frame);
}

/// Splits the first frame off a buffer of `bpf_hdr` records.
fn next_captured_frame<'a>(records: &mut &'a [u8]) -> Option<&'a [u8]> {
    let captured_len = u32::from_ne_bytes(records.get(8..12)?.try_into().ok()?) as usize;
    let header_len = u16::from_ne_bytes(records.get(16..18)?.try_into().ok()?) as usize;
    let end = header_len.checked_add(captured_len)?;
    let frame = records.get(header_len..end)?;

    let next = end.next_multiple_of(size_of::<c_int>());
    *records = records.get(next..).unwrap_or_default();
    Some(frame)
}

fn read_segments(adapter: Adapter, segments: mpsc::Sender<Vec<u8>>) {
    let mut buf = vec![0; READ_BUFFER_SIZE];

    while !segments.is_closed() {
        let mut records = match adapter.read(&mut buf) {
            Ok(records) => records,
            Err(error) => {
                tracing::error!(?error, "Npcap receive failed");
                return;
            }
        };
        while let Some(frame) = next_captured_frame(&mut records) {
            if segments.blocking_send(frame.to_vec()).is_err() {
                return;
            }
        }
    }
}

fn write_segments(
    segments: flume::Receiver<Bytes>,
    max_frame_size: Option<usize>,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) {
    let mut records = Vec::with_capacity(2 * SEND_BATCH_SIZE);

    while let Ok(segment) = segments.recv() {
        records.clear();
        // Npcap stops at the first oversized frame. Without a known limit,
        // submit one frame per write so a failure cannot discard the rest.
        for segment in std::iter::once(segment).chain(segments.try_iter()) {
            if max_frame_size.is_some_and(|limit| segment.len() > limit) {
                continue;
            }
            push_send_record(&mut records, &segment);
            if max_frame_size.is_none() || records.len() >= SEND_BATCH_SIZE {
                break;
            }
        }

        if !records.is_empty()
            && let Err(error) = write(&records)
        {
            tracing::debug!(?error, "Npcap send failed");
        }
    }
}

pub struct NpcapTun {
    captured: Mutex<mpsc::Receiver<Vec<u8>>>,
    outgoing: flume::Sender<Bytes>,
}

impl NpcapTun {
    pub fn new(
        interface_name: &str,
        src_addr: Option<SocketAddr>,
        dst_addr: SocketAddr,
    ) -> io::Result<Self> {
        let device_name = device_name(interface_name)?;
        tracing::debug!(interface_name, ?device_name, "opening Npcap adapter");

        // Windows serializes I/O on one handle, so a read that waits for the
        // peer would hold back the segment the peer is waiting for.
        let writer = Adapter::open(&device_name)?;
        let reader = Adapter::open(&device_name)?;
        reader.capture(&build_filter(src_addr, dst_addr)?)?;

        let (captured_tx, captured) = mpsc::channel(RECV_QUEUE_LEN);
        let (outgoing, outgoing_rx) = flume::bounded(SEND_QUEUE_LEN);

        // Both threads end on their own once this value is dropped. The writer
        // first sends what is still queued, which includes the closing RST.
        std::thread::Builder::new()
            .name("faketcp-npcap-rx".to_owned())
            .spawn(move || read_segments(reader, captured_tx))?;
        std::thread::Builder::new()
            .name("faketcp-npcap-tx".to_owned())
            .spawn(move || {
                write_segments(outgoing_rx, writer.max_frame_size(), |buf| {
                    writer.write(buf)
                })
            })?;

        Ok(Self {
            captured: Mutex::new(captured),
            outgoing,
        })
    }
}

#[async_trait::async_trait]
impl stack::Tun for NpcapTun {
    async fn recv(&self, packet: &mut BytesMut) -> io::Result<usize> {
        let mut captured = self.captured.lock().await;
        let segment = captured.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Npcap capture has stopped")
        })?;
        packet.extend_from_slice(&segment);
        Ok(segment.len())
    }

    fn try_send(&self, packet: &Bytes) -> io::Result<()> {
        self.outgoing
            .try_send(packet.clone())
            .map_err(|error| match error {
                flume::TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "Npcap send queue is full")
                }
                flume::TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "Npcap sender has stopped")
                }
            })
    }

    fn driver_type(&self) -> &'static str {
        "npcap"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_only_oversized_frames() {
        let (tx, rx) = flume::unbounded();
        let mut expected = Vec::new();
        for len in [1574, 54, 1574, 74, 1514] {
            let frame = Bytes::from(vec![1; len]);
            if len <= 1514 {
                push_send_record(&mut expected, &frame);
            }
            tx.send(frame).unwrap();
        }
        drop(tx);

        let mut writes = Vec::new();
        write_segments(rx, Some(1514), |records| {
            writes.push(records.to_vec());
            Ok(())
        });
        assert_eq!(writes, [expected]);
    }

    #[test]
    fn skips_empty_batches() {
        let (tx, rx) = flume::unbounded();
        tx.send(Bytes::from(vec![1; 1515])).unwrap();
        drop(tx);
        write_segments(rx, Some(1514), |_| panic!("empty batch"));
    }

    #[test]
    fn unknown_frame_limit_isolates_failed_writes() {
        let (tx, rx) = flume::unbounded();
        for len in [54, 1574, 74] {
            tx.send(Bytes::from(vec![1; len])).unwrap();
        }
        drop(tx);

        let mut lengths = Vec::new();
        write_segments(rx, None, |records| {
            let len = records.len() - 16; // dump_bpf_hdr
            lengths.push(len);
            if len > 1514 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(())
        });
        assert_eq!(lengths, [54, 1574, 74]);
    }
}

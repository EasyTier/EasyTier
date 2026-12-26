use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use bytes::BytesMut;
use tokio::net::UdpSocket;
#[cfg(any(target_os = "linux", target_os = "android"))]
use {
    bytes::Bytes,
    easytier_core::socket::udp::{MAX_UDP_DATAGRAM_SIZE, UdpSocketDatagram, UdpSocketRecvMeta},
    easytier_core::tunnel::framed::reserve_buf,
};

pub(crate) fn enable_recv_pktinfo(socket: &UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    use nix::libc;

    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
        #[cfg(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "macos",
            target_os = "ios"
        ))]
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVDSTADDR,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn enable_recv_pktinfo(_socket: &UdpSocket) -> io::Result<()> {
    Ok(())
}

pub(crate) async fn recv_from_with_dst_ip(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            loop {
                match recv_from_with_dst_ip_once(socket, buf) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    ret => break ret,
                }
            }
        })
        .await
}

pub(crate) async fn recv_datagram_with_dst_ip(
    socket: &UdpSocket,
    buffer: &parking_lot::Mutex<BytesMut>,
    capacity: usize,
) -> io::Result<(BytesMut, SocketAddr, Option<IpAddr>)> {
    use easytier_core::{socket::udp::MAX_UDP_SESSION_DATAGRAM_SIZE, tunnel::framed::reserve_buf};

    socket
        .async_io(tokio::io::Interest::READABLE, || {
            loop {
                // Only borrow the unused tail around the nonblocking syscall.
                // Previously returned packets own disjoint prefixes.
                let mut payload = buffer.lock();
                reserve_buf(
                    &mut payload,
                    capacity,
                    capacity.max(MAX_UDP_SESSION_DATAGRAM_SIZE * 2),
                );
                // The syscall must see the protocol limit even if more space
                // remains in the allocation, so MSG_TRUNC still rejects oversize frames.
                let spare = &mut payload.spare_capacity_mut()[..capacity];
                let ret = unsafe {
                    recv_from_with_dst_ip_raw(socket, spare.as_mut_ptr().cast(), spare.len())
                };
                match ret {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(received) if received.truncated => {
                        drop(payload);
                        tracing::debug!(capacity, "dropping oversized udp session datagram");
                    }
                    Ok(received) => {
                        // recvmsg initialized exactly len bytes in the empty tail.
                        unsafe { payload.set_len(received.len) };
                        break Ok((payload.split(), received.remote_addr, received.dst_ip));
                    }
                    Err(err) => break Err(err),
                }
            }
        })
        .await
}

/// Receives session datagrams, letting the kernel coalesce them (UDP GRO) once
/// the socket is busy. Idle sockets keep the small receive buffer.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Default)]
pub(crate) struct CoalescingReceiver(parking_lot::Mutex<CoalescingState>);

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Default)]
struct CoalescingState {
    pending: std::collections::VecDeque<UdpSocketDatagram>,
    received: u32,
    coalescing: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl CoalescingReceiver {
    /// Datagrams received before asking the kernel to coalesce them.
    pub(crate) const ENABLE_AFTER: u32 = 256;

    /// Datagrams larger than `max_datagram_size` are dropped.
    pub(crate) async fn recv(
        &self,
        socket: &UdpSocket,
        buffer: &parking_lot::Mutex<BytesMut>,
        max_datagram_size: usize,
    ) -> io::Result<UdpSocketDatagram> {
        let has_pending = !self.0.lock().pending.is_empty();
        if has_pending {
            // Datagrams that need no syscall must still let their consumers run, or
            // a coalesced burst overflows the session queues.
            tokio::task::consume_budget().await;
            if let Some(datagram) = self.0.lock().pending.pop_front() {
                return Ok(datagram);
            }
        }
        socket
            .async_io(tokio::io::Interest::READABLE, || {
                let mut state = self.0.lock();
                loop {
                    if let Some(datagram) = state.pending.pop_front() {
                        return Ok(datagram);
                    }
                    state.receive_once(socket, &mut buffer.lock(), max_datagram_size)?;
                }
            })
            .await
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl CoalescingState {
    fn receive_once(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut BytesMut,
        max_datagram_size: usize,
    ) -> io::Result<()> {
        self.received = self.received.saturating_add(1);
        if self.received == CoalescingReceiver::ENABLE_AFTER {
            // Kernels older than 5.0 refuse this and keep delivering single datagrams.
            self.coalescing = enable_gro(socket).is_ok();
        }

        // Truncation would lose every coalesced datagram, so leave room for the
        // largest possible message.
        let capacity = if self.coalescing {
            max_datagram_size.max(MAX_UDP_DATAGRAM_SIZE)
        } else {
            max_datagram_size
        };
        reserve_buf(buffer, capacity, capacity * 2);
        // The syscall must see the limit even if more space remains in the
        // allocation, so MSG_TRUNC still rejects oversize datagrams.
        let spare = &mut buffer.spare_capacity_mut()[..capacity];
        let received = loop {
            match unsafe {
                recv_from_with_dst_ip_raw(socket, spare.as_mut_ptr().cast(), spare.len())
            } {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                ret => break ret?,
            }
        };
        let segment_size = received.segment_size.unwrap_or(received.len);
        if received.truncated || segment_size > max_datagram_size {
            tracing::debug!(max_datagram_size, "dropping oversized udp session datagram");
            return Ok(());
        }

        // recvmsg initialized exactly len bytes in the empty tail.
        unsafe { buffer.set_len(received.len) };
        let mut payload = buffer.split();
        loop {
            let rest = payload.split_off(segment_size.min(payload.len()));
            self.pending.push_back(UdpSocketDatagram {
                payload,
                remote_addr: received.remote_addr,
                meta: UdpSocketRecvMeta {
                    dst_ip: received.dst_ip,
                },
            });
            if rest.is_empty() {
                return Ok(());
            }
            payload = rest;
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn enable_gro(socket: &UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    use nix::libc;

    let enabled: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sends equally sized datagrams (the last may be shorter) with UDP GSO.
///
/// Fails with [`io::ErrorKind::Unsupported`] if the kernel, the device or the
/// route cannot segment them. Nothing is sent in that case.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn send_segments(
    socket: &UdpSocket,
    datagrams: &[Bytes],
    dst_addr: SocketAddr,
    src_ip: Option<IpAddr>,
) -> io::Result<()> {
    use nix::libc;

    let ret = socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            loop {
                match send_segments_raw(socket, datagrams, dst_addr, src_ip) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    ret => break ret,
                }
            }
        })
        .await;
    ret.map_err(|err| match err.raw_os_error() {
        // EINVAL: old kernel, or a segment exceeds the route MTU.
        // EIO: the device cannot checksum the segments.
        Some(libc::EINVAL | libc::EIO | libc::EMSGSIZE | libc::ENOPROTOOPT | libc::EOPNOTSUPP) => {
            io::Error::new(io::ErrorKind::Unsupported, err)
        }
        _ => err,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_segments_raw(
    socket: &UdpSocket,
    datagrams: &[Bytes],
    dst_addr: SocketAddr,
    src_ip: Option<IpAddr>,
) -> io::Result<()> {
    use std::{mem, os::fd::AsRawFd, ptr};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 128]);

    unsafe fn put_cmsg<T>(
        cmsg: *mut libc::cmsghdr,
        level: libc::c_int,
        cmsg_type: libc::c_int,
        value: T,
    ) -> usize {
        unsafe {
            (*cmsg).cmsg_level = level;
            (*cmsg).cmsg_type = cmsg_type;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<T>() as libc::c_uint) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut T, value);
            libc::CMSG_SPACE(mem::size_of::<T>() as libc::c_uint) as usize
        }
    }

    let segment_size = datagrams
        .first()
        .and_then(|datagram| u16::try_from(datagram.len()).ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    // Same address handling as for single datagrams with a selected source.
    let dst_addr = match (src_ip, dst_addr) {
        (Some(IpAddr::V4(_)), SocketAddr::V6(dst)) => match dst.ip().to_ipv4_mapped() {
            Some(mapped) => SocketAddr::V4(SocketAddrV4::new(mapped, dst.port())),
            None => return Err(io::ErrorKind::Unsupported.into()),
        },
        (Some(IpAddr::V6(_)), SocketAddr::V4(_)) => {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // OHOS cannot select an IPv6 source.
        #[cfg(target_env = "ohos")]
        (Some(IpAddr::V6(_)), _) => return Err(io::ErrorKind::Unsupported.into()),
        _ => dst_addr,
    };
    let dst_addr = socket2::SockAddr::from(dst_addr);

    let mut iov: Vec<libc::iovec> = datagrams
        .iter()
        .map(|datagram| libc::iovec {
            iov_base: datagram.as_ptr() as *mut libc::c_void,
            iov_len: datagram.len(),
        })
        .collect();
    let mut control = ControlBuffer([0u8; 128]);
    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len() as _;
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iov.len() as _;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.0.len() as _;

    // The buffer holds the largest pair of messages: in6_pktinfo and the segment size.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        let mut control_len = put_cmsg(cmsg, libc::SOL_UDP, libc::UDP_SEGMENT, segment_size);
        if let Some(src_ip) = src_ip {
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            control_len += match src_ip {
                IpAddr::V4(src_ip) => put_cmsg(
                    cmsg,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from(src_ip).to_be(),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    },
                ),
                IpAddr::V6(src_ip) => put_cmsg(
                    cmsg,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr {
                            s6_addr: src_ip.octets(),
                        },
                        ipi6_ifindex: 0,
                    },
                ),
            };
        }
        msg.msg_controllen = control_len as _;

        if libc::sendmsg(socket.as_raw_fd(), &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) async fn recv_from_with_dst_ip(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let (len, addr) = socket.recv_from(buf).await?;
    Ok((len, addr, None))
}

fn recv_from_with_dst_ip_once(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    unsafe { recv_from_with_dst_ip_raw(socket, buf.as_mut_ptr(), buf.len()) }
        .map(|received| (received.len, received.remote_addr, received.dst_ip))
}

struct RawReceived {
    len: usize,
    remote_addr: SocketAddr,
    dst_ip: Option<IpAddr>,
    truncated: bool,
    /// Size of each datagram but the last, when the kernel coalesced several.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    segment_size: Option<usize>,
}

unsafe fn recv_from_with_dst_ip_raw(
    socket: &UdpSocket,
    buf_ptr: *mut u8,
    buf_len: usize,
) -> io::Result<RawReceived> {
    use std::{mem, os::fd::AsRawFd};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 256]);

    fn sockaddr_to_socket_addr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv4 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in6>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv6 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    addr.sin6_flowinfo,
                    addr.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported UDP sockaddr family",
            )),
        }
    }

    let mut iov = libc::iovec {
        iov_base: buf_ptr as *mut libc::c_void,
        iov_len: buf_len,
    };
    let mut name = unsafe { mem::zeroed::<libc::sockaddr_storage>() };
    let mut control = ControlBuffer([0u8; 256]);
    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
    msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.0.len() as _;

    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }

    let remote_addr = sockaddr_to_socket_addr(&name, msg.msg_namelen)?;
    let mut dst_ip = None;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let mut segment_size = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                    let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo);
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        pktinfo.ipi_addr.s_addr,
                    ))));
                }
                if (*cmsg).cmsg_level == libc::SOL_UDP && (*cmsg).cmsg_type == libc::UDP_GRO {
                    let size =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::c_int);
                    segment_size = usize::try_from(size).ok().filter(|size| *size > 0);
                }
            }
            #[cfg(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "macos",
                target_os = "ios"
            ))]
            {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP
                    && (*cmsg).cmsg_type == libc::IP_RECVDSTADDR
                {
                    let addr = &*(libc::CMSG_DATA(cmsg) as *const libc::in_addr);
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.s_addr))));
                }
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6 && (*cmsg).cmsg_type == libc::IPV6_PKTINFO {
                let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo);
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok(RawReceived {
        len: len as usize,
        remote_addr,
        dst_ip,
        truncated: msg.msg_flags & libc::MSG_TRUNC != 0,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        segment_size,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn send_to_with_src_ip(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            send_to_with_src_ip_raw(socket, src_ip, dst_addr, buf)
        })
        .await
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) async fn send_to_with_src_ip(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match (src_ip, dst_addr) {
        (IpAddr::V4(src), SocketAddr::V4(dst)) => {
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv4_to_addr(socket, src, SocketAddr::V4(dst), buf)
                })
                .await
        }
        (IpAddr::V4(src), SocketAddr::V6(dst)) => {
            if dst.ip().to_ipv4_mapped().is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src} does not match destination {dst} family"),
                ));
            }
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv4_to_addr(socket, src, SocketAddr::V6(dst), buf)
                })
                .await
        }
        (IpAddr::V6(src), SocketAddr::V6(dst)) => {
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv6(socket, src, 0, dst, buf)
                })
                .await
        }
        (src, dst) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source address {src} does not match destination {dst} family"),
        )),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send_to_with_src_ipv4_to_addr(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match dst_addr {
        SocketAddr::V4(dst) => send_to_with_src_ipv4(socket, src_ip, dst, buf),
        SocketAddr::V6(dst) => {
            let Some(mapped_dst) = dst.ip().to_ipv4_mapped() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src_ip} does not match destination {dst} family"),
                ));
            };
            send_to_with_src_ipv4_mapped_v6(socket, src_ip, dst, mapped_dst, buf)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn send_to_with_src_ipv4_mapped_v6(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV6,
    mapped_dst: Ipv4Addr,
    buf: &[u8],
) -> io::Result<usize> {
    send_to_with_src_ipv4(
        socket,
        src_ip,
        SocketAddrV4::new(mapped_dst, dst_addr.port()),
        buf,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_to_with_src_ip_raw(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match (src_ip, dst_addr) {
        (IpAddr::V4(src), SocketAddr::V4(dst)) => send_to_with_src_ipv4(socket, src, dst, buf),
        (IpAddr::V4(src), SocketAddr::V6(dst)) => {
            let Some(mapped_dst) = dst.ip().to_ipv4_mapped() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src} does not match destination {dst} family"),
                ));
            };
            send_to_with_src_ipv4(socket, src, SocketAddrV4::new(mapped_dst, dst.port()), buf)
        }
        (IpAddr::V6(src), SocketAddr::V6(dst)) => send_to_with_src_ipv6(socket, src, 0, dst, buf),
        (src, dst) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source address {src} does not match destination {dst} family"),
        )),
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 128]);

    // On older XNU, IP_PKTINFO resets an explicit IPv4 bind to INADDR_ANY after sendmsg.
    #[cfg(target_vendor = "apple")]
    if let SocketAddr::V4(local_addr) = socket.local_addr()?
        && !local_addr.ip().is_unspecified()
    {
        return socket2::SockRef::from(socket).send_to(buf, &SocketAddr::V4(dst_addr).into());
    }

    let pktinfo = libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from(src_ip).to_be(),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let dst_addr = socket2::SockAddr::from(std::net::SocketAddr::V4(dst_addr));
    let control_len =
        unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in_pktinfo>() as libc::c_uint) as usize };
    let mut control = ControlBuffer([0u8; 128]);
    if control_len > control.0.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 packet info control buffer is too small",
        ));
    }

    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_len as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 packet info control buffer is invalid",
            ));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as libc::c_uint) as _;
        ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo, pktinfo);

        let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 128]);

    if let Ok(SocketAddr::V4(local_addr)) = socket.local_addr() {
        if !local_addr.ip().is_unspecified() {
            return socket.try_send_to(buf, SocketAddr::V4(dst_addr));
        }
    }

    let src_addr = libc::in_addr {
        s_addr: u32::from(src_ip).to_be(),
    };
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let dst_addr = socket2::SockAddr::from(std::net::SocketAddr::V4(dst_addr));
    let control_len =
        unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in_addr>() as libc::c_uint) as usize };
    let mut control = ControlBuffer([0u8; 128]);
    if control_len > control.0.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 source address control buffer is too small",
        ));
    }

    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_len as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 source address control buffer is invalid",
            ));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_RECVDSTADDR;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::in_addr>() as libc::c_uint) as _;
        ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in_addr, src_addr);

        let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    _src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    socket.try_send_to(buf, SocketAddr::V4(dst_addr))
}

pub(crate) fn send_to_with_src_ipv6(
    socket: &UdpSocket,
    src_ip: Ipv6Addr,
    src_ifindex: u32,
    dst_addr: SocketAddrV6,
    buf: &[u8],
) -> io::Result<usize> {
    #[cfg(target_env = "ohos")]
    {
        let _ = (socket, src_ip, src_ifindex, dst_addr, buf);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sending UDP with a selected IPv6 source is not supported on OHOS",
        ));
    }

    #[cfg(not(target_env = "ohos"))]
    {
        use std::{mem, os::fd::AsRawFd, ptr};

        use nix::libc;

        #[repr(align(8))]
        struct ControlBuffer([u8; 128]);

        #[cfg(target_os = "android")]
        let ipi6_ifindex: libc::c_int = i32::try_from(src_ifindex).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 source interface index is out of range",
            )
        })?;
        #[cfg(not(target_os = "android"))]
        let ipi6_ifindex: libc::c_uint = src_ifindex;

        let pktinfo = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: src_ip.octets(),
            },
            ipi6_ifindex,
        };
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let dst_addr = socket2::SockAddr::from(std::net::SocketAddr::V6(dst_addr));
        let control_len = unsafe {
            libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as usize
        };
        let mut control = ControlBuffer([0u8; 128]);
        if control_len > control.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 packet info control buffer is too small",
            ));
        }

        let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
        msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = dst_addr.len() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control_len as _;
        msg.msg_flags = 0;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 packet info control buffer is invalid",
                ));
            }
            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as _;
            ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in6_pktinfo, pktinfo);

            let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn send_to_with_src_ipv6(
    _socket: &UdpSocket,
    _src_ip: Ipv6Addr,
    _src_ifindex: u32,
    _dst_addr: SocketAddrV6,
    _buf: &[u8],
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sending UDP with a selected IPv6 source is not supported on this platform",
    ))
}

#[cfg(all(test, target_vendor = "apple"))]
#[tokio::test]
async fn ipv4_source_selection_preserves_explicit_bind() {
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bound = sender.local_addr().unwrap();

    send_to_with_src_ip(
        &sender,
        bound.ip(),
        receiver.local_addr().unwrap(),
        b"reply",
    )
    .await
    .unwrap();

    assert_eq!(sender.local_addr().unwrap(), bound);
    let mut buf = [0; 16];
    let (len, source) = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        receiver.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(source, bound);
    assert_eq!(&buf[..len], b"reply");
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const MAX_SIZE: usize = 2000;

    async fn receive(
        receiver: &CoalescingReceiver,
        socket: &UdpSocket,
        buffer: &parking_lot::Mutex<BytesMut>,
    ) -> UdpSocketDatagram {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            receiver.recv(socket, buffer, MAX_SIZE),
        )
        .await
        .unwrap()
        .unwrap()
    }

    async fn segmented_datagrams_roundtrip(bind_addr: &str, src_ip: Option<IpAddr>) {
        let sender = UdpSocket::bind(bind_addr).await.unwrap();
        let socket = UdpSocket::bind(bind_addr).await.unwrap();
        enable_recv_pktinfo(&socket).unwrap();
        let addr = socket.local_addr().unwrap();
        let receiver = CoalescingReceiver::default();
        let buffer = Default::default();

        // Long enough to receive both before and after coalescing starts.
        let rounds = CoalescingReceiver::ENABLE_AFTER as usize / 4;
        for round in 0..rounds {
            let mut datagrams: Vec<Bytes> = (0..8)
                .map(|idx| vec![(round + idx) as u8; 1000].into())
                .collect();
            datagrams.push(vec![round as u8; 10].into());
            send_segments(&sender, &datagrams, addr, src_ip)
                .await
                .unwrap();
            for expected in datagrams {
                let datagram = receive(&receiver, &socket, &buffer).await;
                assert_eq!(datagram.payload, expected);
                assert_eq!(datagram.remote_addr, sender.local_addr().unwrap());
                assert_eq!(datagram.meta.dst_ip, Some(addr.ip()));
            }
        }
        assert!(receiver.0.lock().coalescing);

        // The size limit also holds with the larger receive buffer.
        sender.send_to(&[1; MAX_SIZE + 1], addr).await.unwrap();
        sender.send_to(&[2; MAX_SIZE], addr).await.unwrap();
        sender.send_to(&[], addr).await.unwrap();
        assert_eq!(
            receive(&receiver, &socket, &buffer).await.payload,
            [2; MAX_SIZE].as_slice()
        );
        assert!(
            receive(&receiver, &socket, &buffer)
                .await
                .payload
                .is_empty()
        );
    }

    #[tokio::test]
    async fn segmented_datagrams_roundtrip_v4() {
        segmented_datagrams_roundtrip("127.0.0.1:0", None).await;
        segmented_datagrams_roundtrip("127.0.0.1:0", Some("127.0.0.1".parse().unwrap())).await;
    }

    #[tokio::test]
    async fn segmented_datagrams_roundtrip_v6() {
        segmented_datagrams_roundtrip("[::1]:0", None).await;
        segmented_datagrams_roundtrip("[::1]:0", Some("::1".parse().unwrap())).await;
    }

    #[tokio::test]
    async fn rejected_segments_are_reported_as_unsupported() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // More segments than any kernel accepts.
        let datagrams = vec![Bytes::from_static(&[0; 10]); 1000];
        let err = send_segments(&sender, &datagrams, sender.local_addr().unwrap(), None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}

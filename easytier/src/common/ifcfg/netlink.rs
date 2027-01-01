#![cfg_attr(
    not(any(feature = "public-ipv6-provider", feature = "tun")),
    allow(dead_code)
)]

use std::{
    collections::BTreeSet,
    ffi::CString,
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd,
};

use super::{
    Error, IfConfiguerTrait,
    netlink_wire::{
        AddressMessage, MessageBuilder, MessageIter, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
        NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NeighborMessage,
        NetlinkDecode, NetlinkEncode, RTM_DELADDR, RTM_DELNEIGH, RTM_DELROUTE, RTM_GETNEIGH,
        RTM_GETROUTE, RTM_NEWADDR, RTM_NEWNEIGH, RTM_NEWROUTE, RouteMessage, RouteMessageBuilder,
        RouteType, netlink_error_code,
    },
};
use crate::common::network::ip_mask_to_prefix;
use anyhow::Context;
use async_trait::async_trait;
use cidr::{IpInet, Ipv4Inet, Ipv6Inet};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
#[cfg(test)]
use nix::libc::SIOCGIFMTU;
use nix::{
    ifaddrs::getifaddrs,
    libc::{self, Ioctl, SIOCGIFFLAGS, SIOCSIFFLAGS, SIOCSIFMTU, ifreq, ioctl},
    net::if_::InterfaceFlags,
    sys::socket::SockaddrLike as _,
};

pub(crate) fn dummy_socket() -> Result<std::net::UdpSocket, Error> {
    Ok(std::net::UdpSocket::bind("0:0")?)
}

fn build_ifreq(name: &str) -> ifreq {
    let c_str = CString::new(name).unwrap();
    let mut ifr: ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = c_str.as_bytes_with_nul();
    for (i, &b) in name_bytes.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    ifr
}

fn send_netlink_req(builder: MessageBuilder) -> Result<Socket, Error> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;

    let buf = builder.finish()?;
    tracing::debug!(request_len = buf.len(), "sending netlink request");
    socket.send(&buf, 0)?;

    Ok(socket)
}

fn send_netlink_req_and_wait_ack(builder: MessageBuilder) -> Result<(), Error> {
    let socket = send_netlink_req(builder)?;
    loop {
        let (response, _) = socket.recv_from_full()?;
        for frame in MessageIter::new(&response) {
            let (header, payload) = frame?;
            if header.message_type == NLMSG_ERROR {
                return match netlink_error_code(payload)? {
                    0 => Ok(()),
                    errno => Err(std::io::Error::from_raw_os_error(errno.abs()).into()),
                };
            }
            if header.message_type == NLMSG_DONE {
                return Ok(());
            }
        }
    }
}

fn message_request<T: NetlinkEncode>(
    message_type: u16,
    flags: u16,
    message: &T,
) -> Result<MessageBuilder, Error> {
    let mut builder = MessageBuilder::new(message_type, flags);
    let mut message_bytes = Vec::new();
    message.write_to(&mut message_bytes)?;
    builder.append_bytes(&message_bytes);
    Ok(builder)
}

fn receive_netlink_dump<T: NetlinkDecode>(builder: MessageBuilder) -> Result<Vec<T>, Error> {
    let socket = send_netlink_req(builder)?;
    let mut messages = Vec::new();

    loop {
        let (response, _) = socket.recv_from_full()?;
        for frame in MessageIter::new(&response) {
            let (header, payload) = frame?;
            if header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "netlink dump was interrupted",
                )
                .into());
            }
            if header.message_type == NLMSG_DONE {
                return Ok(messages);
            }
            if header.message_type == NLMSG_ERROR {
                let error = netlink_error_code(payload)?;
                if error == 0 {
                    continue;
                }
                return Err(std::io::Error::from_raw_os_error(error.abs()).into());
            }
            if header.message_type == T::MESSAGE_TYPE {
                messages.push(T::from_bytes(payload)?);
            }
        }
    }
}

fn dump_netlink_messages<T: NetlinkDecode>(
    message_type: u16,
    dump_header: &[u8],
) -> Result<Vec<T>, Error> {
    let mut builder = MessageBuilder::new(message_type, NLM_F_REQUEST | NLM_F_DUMP);
    builder.append_bytes(dump_header);
    receive_netlink_dump(builder)
}

#[derive(Default)]
pub struct NetlinkIfConfiger {}

#[cfg(feature = "tun")]
pub(crate) struct TunMonitor {
    socket: tokio::io::unix::AsyncFd<Socket>,
    index: u32,
}

#[cfg(feature = "tun")]
impl TunMonitor {
    pub(crate) async fn next_recovery_event(&self) -> std::io::Result<u32> {
        loop {
            let received = self
                .socket
                .async_io(tokio::io::Interest::READABLE, Socket::recv_from_full)
                .await;
            // If the queue overflowed, try an exclusive replay rather than
            // leaving the routes stale until the next link cycle.
            let (bytes, sender) = match received {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => return Ok(self.index),
                other => other?,
            };
            if sender.port_number() != 0 {
                continue;
            }
            for frame in MessageIter::new(&bytes) {
                let (header, payload) = frame?;
                if super::netlink_wire::is_route_recovery_event(
                    header.message_type,
                    payload,
                    self.index,
                )? {
                    return Ok(self.index);
                }
            }
        }
    }
}

impl NetlinkIfConfiger {
    #[cfg(feature = "tun")]
    pub(crate) fn watch_tun(name: &str) -> Result<TunMonitor, Error> {
        let index = Self::get_interface_index(name)?;
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        // A shared route's preferred source may be missing at link-up.
        // Retry when IPv4 comes back, even if a different member restored it.
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR;
        socket.bind(&SocketAddr::new(0, groups as u32))?;
        socket.set_non_blocking(true)?;
        Ok(TunMonitor {
            socket: tokio::io::unix::AsyncFd::new(socket)?,
            index,
        })
    }

    pub(crate) fn get_interface_index(name: &str) -> Result<u32, Error> {
        let name = CString::new(name).with_context(|| "failed to convert interface name")?;
        match unsafe { libc::if_nametoindex(name.as_ptr()) } {
            0 => Err(std::io::Error::last_os_error().into()),
            n => Ok(n),
        }
    }

    fn get_prefix_len(name: &str, ip: Ipv4Addr) -> Result<u8, Error> {
        let addrs = Self::list_addresses(name)?;
        for addr in addrs {
            if addr.address() == IpAddr::V4(ip) {
                return Ok(addr.network_length());
            }
        }
        Err(Error::NotFound)
    }

    pub(crate) fn restore_missing_ipv4(
        name: &str,
        index: u32,
        ip: Ipv4Inet,
    ) -> Result<bool, Error> {
        if Self::list_addresses(name)?.contains(&ip.into()) {
            return Ok(false);
        }
        // Use the original ifindex: a replacement interface may reuse the name.
        Self::add_ipv4_at_index(index, ip.address(), ip.network_length())?;
        Ok(true)
    }

    fn add_ipv4_at_index(index: u32, address: Ipv4Addr, cidr_prefix: u8) -> Result<(), Error> {
        let broadcast = if cidr_prefix == 32 {
            address
        } else {
            let ip_addr = u32::from(address);
            Ipv4Addr::from((0xffff_ffff_u32) >> u32::from(cidr_prefix) | ip_addr)
        };
        let message =
            AddressMessage::new(libc::AF_INET as u8, index, cidr_prefix, IpAddr::V4(address))
                .local(IpAddr::V4(address))
                .broadcast(broadcast);
        let request = message_request(
            RTM_NEWADDR,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_REQUEST,
            &message,
        )?;
        send_netlink_req_and_wait_ack(request)
    }

    fn remove_one_ip(name: &str, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        let message = AddressMessage::new(
            libc::AF_INET as u8,
            Self::get_interface_index(name)?,
            prefix_len,
            IpAddr::V4(ip),
        );
        let request = message_request(RTM_DELADDR, NLM_F_ACK | NLM_F_REQUEST, &message)?;
        send_netlink_req_and_wait_ack(request)
    }

    fn get_prefix_len_ipv6(name: &str, ip: Ipv6Addr) -> Result<u8, Error> {
        let addrs = Self::list_addresses(name)?;
        for addr in addrs {
            if addr.address() == IpAddr::V6(ip) {
                return Ok(addr.network_length());
            }
        }
        Err(Error::NotFound)
    }

    fn remove_one_ipv6(name: &str, ip: Ipv6Addr, prefix_len: u8) -> Result<(), Error> {
        let message = AddressMessage::new(
            libc::AF_INET6 as u8,
            Self::get_interface_index(name)?,
            prefix_len,
            IpAddr::V6(ip),
        );
        let request = message_request(RTM_DELADDR, NLM_F_ACK | NLM_F_REQUEST, &message)?;
        send_netlink_req_and_wait_ack(request)
    }

    pub(crate) fn mtu_op<T: TryInto<Ioctl>>(
        name: &str,
        op: T,
        value: libc::c_int,
    ) -> Result<u32, Error>
    where
        <T as TryInto<Ioctl>>::Error: Debug,
    {
        let dummy_socket = dummy_socket()?;

        let mut ifr: ifreq = build_ifreq(name);

        unsafe {
            ifr.ifr_ifru.ifru_mtu = value;

            // 使用ioctl获取MTU
            if ioctl(dummy_socket.as_raw_fd(), op.try_into().unwrap(), &ifr) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }

        Ok(unsafe { ifr.ifr_ifru.ifru_mtu as u32 })
    }

    #[cfg(test)]
    fn mtu(name: &str) -> Result<u32, Error> {
        Self::mtu_op(name, SIOCGIFMTU, 0)
    }

    pub fn list_addresses(name: &str) -> Result<Vec<IpInet>, Error> {
        let mut result = vec![];

        for interface in getifaddrs()
            .with_context(|| "failed to call getifaddrs")?
            .filter(|x| x.interface_name == name)
        {
            let (Some(address), Some(netmask)) = (interface.address, interface.netmask) else {
                continue;
            };

            use nix::sys::socket::AddressFamily::{Inet, Inet6};

            let (address, netmask) = match (address.family(), netmask.family()) {
                (Some(Inet), Some(Inet)) => (
                    IpAddr::V4(address.as_sockaddr_in().unwrap().ip()),
                    IpAddr::V4(netmask.as_sockaddr_in().unwrap().ip()),
                ),
                (Some(Inet6), Some(Inet6)) => (
                    IpAddr::V6(address.as_sockaddr_in6().unwrap().ip()),
                    IpAddr::V6(netmask.as_sockaddr_in6().unwrap().ip()),
                ),
                (_, _) => continue,
            };

            let prefix = ip_mask_to_prefix(netmask).unwrap();

            result.push(IpInet::new(address, prefix).unwrap());
        }
        Ok(result)
    }

    pub(crate) fn set_flags_op<T: TryInto<Ioctl>>(
        name: &str,
        op: T,
        flags: InterfaceFlags,
    ) -> Result<InterfaceFlags, Error>
    where
        <T as TryInto<Ioctl>>::Error: Debug,
    {
        let mut req = build_ifreq(name);
        req.ifr_ifru.ifru_flags = flags.bits() as _;

        let socket = dummy_socket()?;

        unsafe {
            if ioctl(socket.as_raw_fd(), op.try_into().unwrap(), &req) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(InterfaceFlags::from_bits_truncate(
                req.ifr_ifru.ifru_flags as _,
            ))
        }
    }

    pub(crate) fn set_flags(name: &str, flags: InterfaceFlags) -> Result<InterfaceFlags, Error> {
        Self::set_flags_op(name, SIOCSIFFLAGS, flags)
    }

    pub(crate) fn get_flags(name: &str) -> Result<InterfaceFlags, Error> {
        Self::set_flags_op(name, SIOCGIFFLAGS, InterfaceFlags::empty())
    }

    fn list_route_messages(address_family: u8) -> Result<Vec<RouteMessage>, Error> {
        Ok(
            dump_netlink_messages::<RouteMessage>(RTM_GETROUTE, &RouteMessage::dump_header())?
                .into_iter()
                .filter(|message| message.family() == address_family)
                .collect(),
        )
    }

    fn list_routes() -> Result<Vec<RouteMessage>, Error> {
        Self::list_route_messages(libc::AF_INET as u8)
    }

    pub(crate) fn list_ipv6_route_messages() -> Result<Vec<RouteMessage>, Error> {
        Self::list_route_messages(libc::AF_INET6 as u8)
    }

    fn ipv6_ndp_proxy_message(name: &str, address: Ipv6Addr) -> Result<NeighborMessage, Error> {
        Ok(NeighborMessage::proxy(
            Self::get_interface_index(name)?,
            address,
        ))
    }

    pub(crate) fn add_ipv6_ndp_proxy(name: &str, address: Ipv6Addr) -> Result<(), Error> {
        let message = Self::ipv6_ndp_proxy_message(name, address)?;
        let request = message_request(
            RTM_NEWNEIGH,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_REQUEST,
            &message,
        )?;
        send_netlink_req_and_wait_ack(request)
    }

    pub(crate) fn remove_ipv6_ndp_proxy(name: &str, address: Ipv6Addr) -> Result<(), Error> {
        let message = Self::ipv6_ndp_proxy_message(name, address)?;
        let request = message_request(RTM_DELNEIGH, NLM_F_ACK | NLM_F_REQUEST, &message)?;
        send_netlink_req_and_wait_ack(request)
    }

    fn list_neighbour_messages(address_family: u8) -> Result<Vec<NeighborMessage>, Error> {
        let mut builder = MessageBuilder::new(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);
        builder.append_bytes(&NeighborMessage::proxy_dump_header(address_family));
        receive_netlink_dump(builder)
    }

    pub(crate) fn list_ipv6_ndp_proxy(name: &str) -> Result<BTreeSet<Ipv6Addr>, Error> {
        let ifindex = Self::get_interface_index(name)?;
        Ok(Self::list_neighbour_messages(libc::AF_INET6 as u8)?
            .into_iter()
            .filter(|message| message.ifindex() == ifindex && message.is_proxy())
            .filter_map(|message| match message.destination() {
                Some(IpAddr::V6(address)) => Some(*address),
                _ => None,
            })
            .collect())
    }

    pub(crate) fn add_ipv4_route_at_index(
        index: u32,
        address: Ipv4Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
        source_hint: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        let message =
            NetlinkIfConfiger::ipv4_route_message(index, address, cidr_prefix, cost, source_hint);
        let request = message_request(
            RTM_NEWROUTE,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_REQUEST,
            &message,
        )?;
        send_netlink_req_and_wait_ack(request)
    }

    fn ipv4_route_message(
        ifindex: u32,
        address: Ipv4Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
        source_hint: Option<Ipv4Addr>,
    ) -> RouteMessage {
        let mut builder = RouteMessageBuilder::new(libc::AF_INET as u8)
            .destination(IpAddr::V4(address), cidr_prefix)
            .oif(ifindex)
            .priority(cost.unwrap_or(65535) as u32)
            .table(libc::RT_TABLE_MAIN.into())
            .static_protocol()
            .universe_scope()
            .route_type(RouteType::Unicast);
        if let Some(source_hint) = source_hint {
            builder = builder.preferred_source(IpAddr::V4(source_hint));
        }
        builder.build()
    }
}

#[async_trait]
impl IfConfiguerTrait for NetlinkIfConfiger {
    async fn add_ipv4_route(
        &self,
        name: &str,
        address: Ipv4Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
    ) -> Result<(), Error> {
        self.add_ipv4_route_with_source_hint(name, address, cidr_prefix, cost, None)
            .await
    }

    async fn add_ipv4_route_with_source_hint(
        &self,
        name: &str,
        address: Ipv4Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
        source_hint: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        Self::add_ipv4_route_at_index(
            Self::get_interface_index(name)?,
            address,
            cidr_prefix,
            cost,
            source_hint,
        )
    }

    async fn remove_ipv4_route(
        &self,
        name: &str,
        address: Ipv4Addr,
        cidr_prefix: u8,
    ) -> Result<(), Error> {
        let routes = Self::list_routes()?;
        let ifidx = NetlinkIfConfiger::get_interface_index(name)?;

        for msg in routes {
            let destination = msg
                .destination()
                .copied()
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            if destination == IpAddr::V4(address)
                && msg.dst_len() == cidr_prefix
                && msg.oif() == Some(ifidx)
                && msg.protocol() == libc::RTPROT_STATIC
                && msg.table_id()? == u32::from(libc::RT_TABLE_MAIN)
            {
                let request = message_request(RTM_DELROUTE, NLM_F_ACK | NLM_F_REQUEST, &msg)?;
                send_netlink_req_and_wait_ack(request)?;
                return Ok(());
            }
        }

        Ok(())
    }

    async fn remove_ipv4_route_with_cost_and_source_hint(
        &self,
        name: &str,
        address: Ipv4Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
        source_hint: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        let message = Self::ipv4_route_message(
            Self::get_interface_index(name)?,
            address,
            cidr_prefix,
            cost,
            source_hint,
        );
        let request = message_request(RTM_DELROUTE, NLM_F_ACK | NLM_F_REQUEST, &message)?;
        match send_netlink_req_and_wait_ack(request) {
            Err(Error::IOError(err)) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            result => result,
        }
    }

    async fn add_ipv4_ip(
        &self,
        name: &str,
        address: Ipv4Addr,
        cidr_prefix: u8,
    ) -> Result<(), Error> {
        Self::add_ipv4_at_index(Self::get_interface_index(name)?, address, cidr_prefix)
    }

    async fn set_link_status(&self, name: &str, up: bool) -> Result<(), Error> {
        let mut flags = Self::get_flags(name)?;
        flags.set(InterfaceFlags::IFF_UP, up);
        Self::set_flags(name, flags)?;
        Ok(())
    }

    async fn remove_ip(&self, name: &str, ip: Option<Ipv4Inet>) -> Result<(), Error> {
        if let Some(ip) = ip {
            let prefix_len = Self::get_prefix_len(name, ip.address())?;
            Self::remove_one_ip(name, ip.address(), prefix_len)?;
        } else {
            let addrs = Self::list_addresses(name)?;
            for addr in addrs {
                if let IpAddr::V4(ipv4) = addr.address() {
                    Self::remove_one_ip(name, ipv4, addr.network_length())?;
                }
            }
        }

        Ok(())
    }

    async fn set_mtu(&self, name: &str, mtu: u32) -> Result<(), Error> {
        Self::mtu_op(name, SIOCSIFMTU, mtu as libc::c_int)?;

        Ok(())
    }

    async fn add_ipv6_ip(
        &self,
        name: &str,
        address: std::net::Ipv6Addr,
        cidr_prefix: u8,
    ) -> Result<(), Error> {
        let message = AddressMessage::new(
            libc::AF_INET6 as u8,
            Self::get_interface_index(name)?,
            cidr_prefix,
            IpAddr::V6(address),
        );
        let request = message_request(
            RTM_NEWADDR,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_REQUEST,
            &message,
        )?;
        send_netlink_req_and_wait_ack(request)
    }

    async fn remove_ipv6(&self, name: &str, ip: Option<Ipv6Inet>) -> Result<(), Error> {
        if let Some(ipv6) = ip {
            let prefix_len = Self::get_prefix_len_ipv6(name, ipv6.address())?;
            Self::remove_one_ipv6(name, ipv6.address(), prefix_len)?;
        } else {
            let addrs = Self::list_addresses(name)?;
            for addr in addrs {
                if let IpAddr::V6(ipv6) = addr.address() {
                    let prefix_len = addr.network_length();
                    Self::remove_one_ipv6(name, ipv6, prefix_len)?;
                }
            }
        }

        Ok(())
    }

    async fn add_ipv6_route(
        &self,
        name: &str,
        address: std::net::Ipv6Addr,
        cidr_prefix: u8,
        cost: Option<i32>,
    ) -> Result<(), Error> {
        let mut builder = RouteMessageBuilder::new(libc::AF_INET6 as u8)
            .oif(Self::get_interface_index(name)?)
            .priority(cost.unwrap_or(65535) as u32)
            .table(libc::RT_TABLE_MAIN.into())
            .static_protocol()
            .universe_scope()
            .route_type(RouteType::Unicast);
        if cidr_prefix != 0 {
            builder = builder.destination(IpAddr::V6(address), cidr_prefix);
        }
        let message = builder.build();
        let request = message_request(
            RTM_NEWROUTE,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_REQUEST,
            &message,
        )?;
        send_netlink_req_and_wait_ack(request)
    }

    async fn remove_ipv6_route(
        &self,
        name: &str,
        address: std::net::Ipv6Addr,
        cidr_prefix: u8,
    ) -> Result<(), Error> {
        let routes = Self::list_route_messages(libc::AF_INET6 as u8)?;
        let ifidx = NetlinkIfConfiger::get_interface_index(name)?;

        for msg in routes {
            let destination = msg
                .destination()
                .copied()
                .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            if destination == IpAddr::V6(address)
                && msg.dst_len() == cidr_prefix
                && msg.oif() == Some(ifidx)
                && msg.protocol() == libc::RTPROT_STATIC
                && msg.table_id()? == u32::from(libc::RT_TABLE_MAIN)
            {
                let request = message_request(RTM_DELROUTE, NLM_F_ACK | NLM_F_REQUEST, &msg)?;
                send_netlink_req_and_wait_ack(request)?;
                return Ok(());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const DUMMY_IFACE_NAME: &str = "dummy";

    fn run_cmd(cmd: &str) -> String {
        let output = Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .output()
            .expect("failed to execute process");
        assert!(
            output.status.success(),
            "command failed: {cmd}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn run_ip(args: &[&str]) {
        let output = Command::new("ip")
            .args(args)
            .output()
            .expect("failed to execute ip process");
        assert!(
            output.status.success(),
            "ip command failed: {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn test_iface_name(tag: &str) -> String {
        format!("et{}{:x}", tag, std::process::id() & 0xffff)
    }

    struct ScopedDummyLink {
        name: String,
    }

    impl ScopedDummyLink {
        fn new(name: &str) -> Self {
            let _ = Command::new("ip").args(["link", "del", name]).output();
            run_ip(&["link", "add", name, "type", "dummy"]);
            run_ip(&["link", "set", name, "up"]);
            Self {
                name: name.to_string(),
            }
        }
    }

    impl Drop for ScopedDummyLink {
        fn drop(&mut self) {
            let _ = Command::new("ip")
                .args(["link", "del", &self.name])
                .output();
        }
    }

    struct PrepareEnv {}
    impl PrepareEnv {
        fn new() -> Self {
            let _ = Command::new("ip")
                .args(["link", "del", DUMMY_IFACE_NAME])
                .output();
            let _ = run_cmd(&format!("ip link add {} type dummy", DUMMY_IFACE_NAME));
            PrepareEnv {}
        }
    }

    impl Drop for PrepareEnv {
        fn drop(&mut self) {
            let _ = Command::new("ip")
                .args(["link", "del", DUMMY_IFACE_NAME])
                .output();
        }
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn addr_test() {
        let _prepare_env = PrepareEnv::new();
        let ifcfg = NetlinkIfConfiger {};
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        ifcfg
            .add_ipv4_ip(DUMMY_IFACE_NAME, "10.44.44.4".parse().unwrap(), 24)
            .await
            .unwrap();

        let addrs = NetlinkIfConfiger::list_addresses(DUMMY_IFACE_NAME).unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0].address(),
            IpAddr::V4("10.44.44.4".parse().unwrap())
        );
        assert_eq!(addrs[0].network_length(), 24);

        NetlinkIfConfiger::remove_one_ip(DUMMY_IFACE_NAME, "10.44.44.4".parse().unwrap(), 24)
            .unwrap();

        let addrs = NetlinkIfConfiger::list_addresses(DUMMY_IFACE_NAME).unwrap();
        assert_eq!(addrs.len(), 0);

        let old_mtu = NetlinkIfConfiger::mtu(DUMMY_IFACE_NAME).unwrap();
        assert_ne!(old_mtu, 0);

        let new_mtu = old_mtu + 1;
        ifcfg.set_mtu(DUMMY_IFACE_NAME, new_mtu).await.unwrap();

        let mtu = NetlinkIfConfiger::mtu(DUMMY_IFACE_NAME).unwrap();
        assert_eq!(mtu, new_mtu);

        ifcfg
            .set_link_status(DUMMY_IFACE_NAME, false)
            .await
            .unwrap();
        ifcfg.set_link_status(DUMMY_IFACE_NAME, true).await.unwrap();
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn route_test() {
        let _prepare_env = PrepareEnv::new();
        let ret = NetlinkIfConfiger::list_routes().unwrap();

        let ifcfg = NetlinkIfConfiger {};
        println!("{:?}", ret);

        ifcfg.set_link_status(DUMMY_IFACE_NAME, true).await.unwrap();

        ifcfg
            .add_ipv4_route(DUMMY_IFACE_NAME, "10.5.5.0".parse().unwrap(), 24, None)
            .await
            .unwrap();

        let routes = NetlinkIfConfiger::list_routes()
            .unwrap()
            .into_iter()
            .filter_map(|route| route.destination().copied())
            .collect::<Vec<_>>();
        assert!(routes.contains(&IpAddr::V4("10.5.5.0".parse().unwrap())));

        ifcfg
            .remove_ipv4_route(DUMMY_IFACE_NAME, "10.5.5.0".parse().unwrap(), 24)
            .await
            .unwrap();
        let routes = NetlinkIfConfiger::list_routes()
            .unwrap()
            .into_iter()
            .filter_map(|route| route.destination().copied())
            .collect::<Vec<_>>();
        assert!(!routes.contains(&IpAddr::V4("10.5.5.0".parse().unwrap())));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn remove_ipv4_route_with_source_hint_keeps_other_metric() {
        let iface = test_iface_name("rm");
        let _link = ScopedDummyLink::new(&iface);
        let ifcfg = NetlinkIfConfiger {};
        let address = "10.231.1.1".parse().unwrap();
        let destination = "10.99.0.0".parse().unwrap();

        ifcfg.add_ipv4_ip(&iface, address, 24).await.unwrap();
        for cost in [123, 124] {
            ifcfg
                .add_ipv4_route_with_source_hint(&iface, destination, 24, Some(cost), Some(address))
                .await
                .unwrap();
        }

        ifcfg
            .remove_ipv4_route_with_cost_and_source_hint(
                &iface,
                destination,
                24,
                Some(123),
                Some(address),
            )
            .await
            .unwrap();
        let routes = run_cmd(&format!("ip -4 route show 10.99.0.0/24 dev {iface}"));
        assert!(!routes.contains("metric 123"));
        assert!(routes.contains("metric 124"));

        ifcfg
            .remove_ipv4_route_with_cost_and_source_hint(
                &iface,
                destination,
                24,
                Some(123),
                Some(address),
            )
            .await
            .unwrap();
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn remove_route_keeps_policy_table_routes() {
        let iface = test_iface_name("pt");
        let _link = ScopedDummyLink::new(&iface);
        let ifcfg = NetlinkIfConfiger {};
        let v4 = "192.0.2.241".parse().unwrap();
        let v6 = "2001:db8:2416::1".parse().unwrap();
        let prefixes = [("-4", "192.0.2.241/32"), ("-6", "2001:db8:2416::1/128")];
        let tables = [("100", "static"), ("101", "boot"), ("1000", "static")];

        ifcfg.add_ipv4_route(&iface, v4, 32, None).await.unwrap();
        ifcfg.add_ipv6_route(&iface, v6, 128, None).await.unwrap();
        for (family, prefix) in prefixes {
            for (table, proto) in tables {
                run_cmd(&format!(
                    "ip {family} route add {prefix} dev {iface} metric 65535 proto {proto} table {table}"
                ));
            }
        }

        // Retry after removal to cover either kernel dump order.
        for _ in 0..2 {
            ifcfg.remove_ipv4_route(&iface, v4, 32).await.unwrap();
            ifcfg.remove_ipv6_route(&iface, v6, 128).await.unwrap();
            for (family, prefix) in prefixes {
                let show = |table| {
                    run_cmd(&format!(
                        "ip {family} route show table {table} dev {iface} exact {prefix}"
                    ))
                };
                assert!(show("main").is_empty(), "{prefix} left in main");
                for (table, _) in tables {
                    assert!(!show(table).is_empty(), "{prefix} missing from {table}");
                }
            }
        }
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn remove_route_keeps_kernel_connected_route() {
        let iface = test_iface_name("kr");
        let _link = ScopedDummyLink::new(&iface);
        let ifcfg = NetlinkIfConfiger {};
        run_cmd(&format!("ip addr add 10.144.144.1/24 dev {iface}"));
        run_cmd(&format!("ip -6 addr add fd00:2621::1/64 dev {iface} nodad"));

        // A peer advertises the local subnet: the route is added next to the kernel's one.
        let v4 = "10.144.144.0".parse().unwrap();
        let v6 = "fd00:2621::".parse().unwrap();
        ifcfg.add_ipv4_route(&iface, v4, 24, None).await.unwrap();
        ifcfg.add_ipv6_route(&iface, v6, 64, None).await.unwrap();

        ifcfg.remove_ipv4_route(&iface, v4, 24).await.unwrap();
        ifcfg.remove_ipv6_route(&iface, v6, 64).await.unwrap();

        let v4_routes = run_cmd(&format!("ip -4 route show 10.144.144.0/24 dev {iface}"));
        let v6_routes = run_cmd(&format!("ip -6 route show fd00:2621::/64 dev {iface}"));
        for routes in [&v4_routes, &v6_routes] {
            assert!(
                routes.contains("proto kernel") && !routes.contains("metric 65535"),
                "IPv4:\n{v4_routes}IPv6:\n{v6_routes}"
            );
        }
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn ipv6_addr_readback_test() {
        let iface = test_iface_name("a");
        let _link = ScopedDummyLink::new(&iface);
        run_ip(&["-6", "addr", "add", "2001:db8:1234::2/64", "dev", &iface]);

        let addrs = NetlinkIfConfiger::list_addresses(&iface).unwrap();
        assert!(addrs.iter().any(|addr| {
            addr.address() == IpAddr::V6("2001:db8:1234::2".parse().unwrap())
                && addr.network_length() == 64
        }));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn ipv6_route_readback_test() {
        let wan_if = test_iface_name("rw");
        let lan_if = test_iface_name("rl");
        let _wan = ScopedDummyLink::new(&wan_if);
        let _lan = ScopedDummyLink::new(&lan_if);
        run_ip(&[
            "-6",
            "addr",
            "add",
            "2001:db8:100:ffff::2/64",
            "dev",
            &wan_if,
        ]);
        run_ip(&[
            "-6",
            "route",
            "add",
            "default",
            "from",
            "2001:db8:100::/56",
            "dev",
            &wan_if,
        ]);
        run_ip(&["-6", "route", "add", "2001:db8:100::/56", "dev", &lan_if]);

        let wan_ifindex = NetlinkIfConfiger::get_interface_index(&wan_if).unwrap();
        let lan_ifindex = NetlinkIfConfiger::get_interface_index(&lan_if).unwrap();
        let routes = NetlinkIfConfiger::list_ipv6_route_messages().unwrap();

        assert!(routes.iter().any(|route| {
            route.route_type() == RouteType::Unicast
                && route.src_len() == 56
                && route.source()
                    == Some(&IpAddr::V6(
                        "2001:db8:100::".parse::<std::net::Ipv6Addr>().unwrap(),
                    ))
                && route.oif() == Some(wan_ifindex)
                && route.destination().is_none()
        }));

        assert!(routes.iter().any(|route| {
            route.route_type() == RouteType::Unicast
                && route.dst_len() == 56
                && route.destination()
                    == Some(&IpAddr::V6(
                        "2001:db8:100::".parse::<std::net::Ipv6Addr>().unwrap(),
                    ))
                && route.oif() == Some(lan_ifindex)
        }));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn ipv6_route_remove_test() {
        let iface = test_iface_name("rr");
        let _link = ScopedDummyLink::new(&iface);
        let ifcfg = NetlinkIfConfiger {};
        let route_addr = "2001:db8:200::".parse::<std::net::Ipv6Addr>().unwrap();

        ifcfg
            .add_ipv6_route(&iface, route_addr, 56, None)
            .await
            .unwrap();

        let ifindex = NetlinkIfConfiger::get_interface_index(&iface).unwrap();
        let has_route = |routes: &[RouteMessage]| {
            routes.iter().any(|route| {
                route.dst_len() == 56
                    && route.destination() == Some(&IpAddr::V6(route_addr))
                    && route.oif() == Some(ifindex)
            })
        };

        let routes = NetlinkIfConfiger::list_ipv6_route_messages().unwrap();
        assert!(has_route(&routes));

        ifcfg
            .remove_ipv6_route(&iface, route_addr, 56)
            .await
            .unwrap();

        let routes = NetlinkIfConfiger::list_ipv6_route_messages().unwrap();
        assert!(!has_route(&routes));
    }
}

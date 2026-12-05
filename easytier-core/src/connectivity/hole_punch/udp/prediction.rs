use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
};

const WINDOW_SIZE: u16 = 16;
const MAX_PORT_GAP: u16 = 32;
const MAX_WINDOWS: usize = 7;

// Each result is (public IP, highest sampled port in the group, number of ports to probe after it).
pub(super) fn forward_windows(
    mappings: impl IntoIterator<Item = SocketAddr>,
) -> Vec<(Ipv4Addr, u16, u16)> {
    let mut ports_by_ip = BTreeMap::<Ipv4Addr, BTreeSet<u16>>::new();
    for addr in mappings {
        if let SocketAddr::V4(v4) = addr
            && v4.port() >= 1024
        {
            ports_by_ip.entry(*v4.ip()).or_default().insert(v4.port());
        }
    }
    let mut ranked_windows = Vec::new();
    for (ip, ports) in ports_by_ip {
        let ports: Vec<u16> = ports.into_iter().collect();
        let mut pools: Vec<_> = ports
            .chunk_by(|a, b| *b - *a <= MAX_PORT_GAP)
            .filter(|pool| pool.len() >= 2)
            .filter_map(|pool| {
                let base = *pool.last()?;
                let count = WINDOW_SIZE.min(u16::MAX - base);
                (count > 0).then_some((pool.len(), base, count))
            })
            .collect();
        pools.sort_by_key(|&(size, base, _)| (Reverse(size), base));
        ranked_windows.extend(
            pools
                .into_iter()
                .enumerate()
                .map(|(rank, (_, base, count))| (rank, ip, base, count)),
        );
    }
    // Give each egress one window before spending more on secondary port pools.
    ranked_windows.sort_unstable();
    ranked_windows
        .into_iter()
        .take(MAX_WINDOWS)
        .map(|(_, ip, base, count)| (ip, base, count))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_egresses_and_require_distinct_nearby_ports() {
        let addr = |ip, port| SocketAddr::from(([192, 0, 2, ip], port));
        let observations = [
            addr(1, 3000),
            addr(2, 3001),
            addr(1, 3000),
            addr(2, 3003),
            addr(1, 65533),
            addr(1, 65534),
            addr(2, 5100),
            addr(2, 5101),
        ];
        let windows = forward_windows(observations);
        assert_eq!(
            windows,
            vec![
                (Ipv4Addr::new(192, 0, 2, 1), 65534, 1),
                (Ipv4Addr::new(192, 0, 2, 2), 3003, 16),
                (Ipv4Addr::new(192, 0, 2, 2), 5101, 16),
            ]
        );
    }

    #[test]
    fn window_limit_keeps_one_window_per_egress_first() {
        let primary = Ipv4Addr::new(192, 0, 2, 1);
        let secondary = Ipv4Addr::new(192, 0, 2, 2);
        let observations = (2000..2800).step_by(100).flat_map(|port| {
            [
                SocketAddr::from((primary, port)),
                SocketAddr::from((primary, port + 1)),
            ]
        });
        let windows = forward_windows(observations.chain([
            SocketAddr::from((secondary, 3000)),
            SocketAddr::from((secondary, 3001)),
        ]));

        assert_eq!(windows.len(), MAX_WINDOWS);
        assert_eq!(windows[0], (primary, 2001, WINDOW_SIZE));
        assert_eq!(windows[1], (secondary, 3001, WINDOW_SIZE));
        assert_eq!(windows[6], (primary, 2501, WINDOW_SIZE));
    }
}

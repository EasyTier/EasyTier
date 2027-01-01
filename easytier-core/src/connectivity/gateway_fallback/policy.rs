//! Local authorization for native same-subnet fallback. Remote candidates never
//! expand this exact-address/key allowlist.
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

pub const MAX_GATEWAY_FALLBACK_TARGETS: usize = 64;
pub const MAX_GATEWAY_FALLBACK_TARGET_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFallbackTarget {
    pub ip: Ipv4Addr,
    pub public_key: [u8; 32],
}

pub fn parse_targets(value: &str) -> anyhow::Result<Vec<GatewayFallbackTarget>> {
    use anyhow::Context as _;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    anyhow::ensure!(
        value.len() <= MAX_GATEWAY_FALLBACK_TARGET_BYTES,
        "gateway fallback targets exceed the input byte limit",
    );
    let mut targets = Vec::new();
    for entry in value
        .split(|c: char| matches!(c, ',' | ' ' | '\u{0009}'..='\u{000d}'))
        .filter(|s| !s.is_empty())
    {
        anyhow::ensure!(
            targets.len() < MAX_GATEWAY_FALLBACK_TARGETS,
            "too many gateway fallback targets"
        );
        let (ip, key) = entry
            .split_once('=')
            .context("gateway fallback expects IPv4=PUBLIC_KEY")?;
        let public_key: [u8; 32] = STANDARD
            .decode(key)
            .context("invalid gateway fallback public key")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("gateway fallback public key must be 32 bytes"))?;
        anyhow::ensure!(
            public_key != [0; 32],
            "gateway fallback public key must be nonzero"
        );
        let ip: Ipv4Addr = ip
            .parse()
            .context("gateway fallback target must be an exact IPv4 address")?;
        anyhow::ensure!(
            ip.is_private(),
            "gateway fallback target must be RFC1918 IPv4"
        );
        anyhow::ensure!(
            !targets
                .iter()
                .any(|target: &GatewayFallbackTarget| target.ip == ip),
            "duplicate or conflicting gateway fallback target",
        );
        targets.push(GatewayFallbackTarget { ip, public_key });
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn empty_or_separator_only_targets_disable_fallback() {
        for value in ["", " ", "\t\r\n\u{000b}\u{000c}", ", ,\t,,\r\n"] {
            assert_eq!(parse_targets(value).unwrap(), Vec::new(), "{value:?}");
        }
    }

    #[test]
    fn only_exact_rfc1918_ipv4_addresses_are_authorized() {
        let key = STANDARD.encode([7u8; 32]);
        for ip in [
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
        ] {
            let targets = parse_targets(&format!("{ip}={key}")).unwrap();
            assert_eq!(targets[0].ip, ip.parse::<Ipv4Addr>().unwrap());
        }
        for ip in [
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.2",
            "100.64.1.2",
            "192.0.2.1",
            "198.18.0.1",
            "8.8.8.8",
            "224.0.0.1",
            "255.255.255.255",
            "localhost",
            "192.168.1.0/24",
            "192.168.1.1:11010",
            "::ffff:192.168.1.1",
            "fd00::1",
            "010.0.0.1",
            "192.168.001.1",
            "0xc0a80101",
            "3232235777",
        ] {
            assert!(
                parse_targets(&format!("{ip}={key}")).is_err(),
                "accepted {ip}"
            );
        }
    }

    #[test]
    fn comma_and_ascii_whitespace_separate_targets_without_expanding_authority() {
        let first = STANDARD.encode([7u8; 32]);
        let second = STANDARD.encode([8u8; 32]);
        for separator in [",", " ", "\t", "\r", "\n", "\u{000b}", "\u{000c}", ", \t,,"] {
            assert_eq!(
                parse_targets(&format!(
                    ", 10.0.0.1={first}{separator}172.16.0.1={second},"
                ))
                .unwrap(),
                vec![
                    GatewayFallbackTarget {
                        ip: Ipv4Addr::new(10, 0, 0, 1),
                        public_key: [7u8; 32]
                    },
                    GatewayFallbackTarget {
                        ip: Ipv4Addr::new(172, 16, 0, 1),
                        public_key: [8u8; 32]
                    },
                ],
            );
        }
        for separator in ["\u{00a0}", "\u{2003}", "\u{2028}", "\u{3000}"] {
            assert!(
                parse_targets(&format!("10.0.0.1={first}{separator}172.16.0.1={second}")).is_err()
            );
        }
    }

    #[test]
    fn duplicate_or_conflicting_ip_targets_are_rejected() {
        let first = STANDARD.encode([7u8; 32]);
        for key in [first.clone(), STANDARD.encode([8u8; 32])] {
            assert!(parse_targets(&format!("10.0.0.1={first},10.0.0.1={key}")).is_err());
        }
        // One identity may legitimately have several separately authorized addresses.
        assert_eq!(
            parse_targets(&format!("10.0.0.1={first},10.0.0.2={first}"))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn public_keys_are_canonical_32_byte_nonzero_standard_base64() {
        // Nonzero bytes are retained exactly, including zero bytes within a key.
        let mut nonzero = [0u8; 32];
        nonzero[31] = 1;
        let key = STANDARD.encode(nonzero);
        assert_eq!(
            parse_targets(&format!("10.0.0.1={key}")).unwrap()[0].public_key,
            nonzero
        );
        for key in [
            STANDARD.encode([0u8; 32]),
            STANDARD.encode([7u8; 31]),
            STANDARD.encode([7u8; 33]),
            key.trim_end_matches('=').to_owned(),
            format!("{key}="),
            // Same decoded bytes, but nonzero unused pad bits are not canonical.
            format!("{}F=", &key[..42]),
            base64::engine::general_purpose::URL_SAFE.encode([255u8; 32]),
            "!!!!".to_owned(),
            String::new(),
        ] {
            assert!(
                parse_targets(&format!("10.0.0.1={key}")).is_err(),
                "accepted key {key:?}"
            );
        }
        for entry in ["10.0.0.1", "=", "10.0.0.1=", "10.0.0.1=="] {
            assert!(parse_targets(entry).is_err(), "accepted {entry:?}");
        }
    }

    #[test]
    fn target_count_is_bounded_to_64() {
        let key = STANDARD.encode([7u8; 32]);
        let entries = (1..=64)
            .map(|last| format!("10.0.0.{last}={key}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_targets(&entries).unwrap().len(), 64);
        assert!(parse_targets(&format!("{entries},10.0.0.65={key}")).is_err());
    }

    #[test]
    fn target_input_is_bounded_to_8192_bytes_before_parsing() {
        let entry = format!("10.0.0.1={}", STANDARD.encode([7u8; 32]));
        let at_limit = format!("{entry}{}", " ".repeat(8192 - entry.len()));
        assert_eq!(parse_targets(&at_limit).unwrap().len(), 1);
        assert!(parse_targets(&format!("{at_limit} ")).is_err());
        assert!(parse_targets(&" ".repeat(8193)).is_err());
    }

    #[test]
    fn exact_ipv4_key_authorization_round_trips() {
        let key = [7u8; 32];
        let targets = parse_targets(&format!("192.168.20.3={}", STANDARD.encode(key))).unwrap();
        assert_eq!(
            targets,
            vec![GatewayFallbackTarget {
                ip: Ipv4Addr::new(192, 168, 20, 3),
                public_key: key,
            }]
        );
    }
}

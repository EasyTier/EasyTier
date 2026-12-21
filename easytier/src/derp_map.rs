use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use url::Url;

#[derive(Deserialize)]
struct Map {
    #[serde(rename = "Regions")]
    regions: BTreeMap<u32, Region>,
}

#[derive(Deserialize)]
struct Region {
    #[serde(rename = "RegionID")]
    id: u32,
    #[serde(rename = "Nodes")]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "RegionID")]
    id: u32,
    #[serde(rename = "HostName")]
    host: String,
    #[serde(rename = "DERPPort", default)]
    port: u16,
    #[serde(rename = "STUNOnly", default)]
    stun_only: bool,
    #[serde(rename = "InsecureForTests", default)]
    insecure: bool,
}

pub(crate) async fn load(source: &str) -> Result<Vec<Url>> {
    let source_url = if is_windows_absolute_path(source) {
        local_file_url(source)?
    } else if let Ok(url) = source.parse::<Url>() {
        ensure!(
            matches!(url.scheme(), "http" | "https" | "file"),
            "--derp-map must be an HTTP(S) URL or a local file"
        );
        ensure!(
            url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
            "--derp-map URL must not contain credentials or a fragment"
        );
        url
    } else {
        local_file_url(source)?
    };

    let input = if source_url.scheme() == "file" {
        tokio::fs::read(
            source_url
                .to_file_path()
                .map_err(|_| anyhow::anyhow!("DERP map file URL is invalid: {source_url}"))?,
        )
        .await?
    } else {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        client
            .get(source_url)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?
            .to_vec()
    };

    let peers = parse(&input)?;
    ensure!(!peers.is_empty(), "no usable DERP nodes");
    Ok(peers)
}

const MAX_MAP_BYTES: usize = 1024 * 1024;

#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportError {
    InvalidSource,
    FetchFailed,
    Timeout,
    TooLarge,
    InvalidMap,
    NoNodes,
}

/// Import untrusted GUI and Web input without granting access to local files.
pub async fn import(source: &str) -> Result<Vec<String>, ImportError> {
    let source = source.trim();
    if source.len() > MAX_MAP_BYTES {
        return Err(ImportError::TooLarge);
    }
    let downloaded;
    let input = if source.starts_with('{') {
        source.as_bytes()
    } else {
        downloaded = tokio::time::timeout(Duration::from_secs(10), fetch(source))
            .await
            .map_err(|_| ImportError::Timeout)??;
        &downloaded
    };
    let peers = parse(input).map_err(|_| ImportError::InvalidMap)?;
    if peers.is_empty() {
        return Err(ImportError::NoNodes);
    }
    Ok(peers.into_iter().map(String::from).collect())
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    ip.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        // Global unicast only. Exclude transition and special-purpose ranges.
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, ..]
                )
        }
    }
}

async fn fetch(source: &str) -> Result<Vec<u8>, ImportError> {
    let url = Url::parse(source).map_err(|_| ImportError::InvalidSource)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err(ImportError::InvalidSource);
    }

    // Resolve once and pin the checked addresses. Redirects and proxies could
    // otherwise send the request to a different destination.
    let host = url.host().ok_or(ImportError::InvalidSource)?;
    let addresses = match host {
        url::Host::Domain(name) => tokio::net::lookup_host((name, url.port().unwrap_or(443)))
            .await
            .map_err(|_| ImportError::FetchFailed)?
            .collect::<Vec<_>>(),
        _ => url
            .socket_addrs(|| None)
            .map_err(|_| ImportError::InvalidSource)?,
    };
    if addresses.is_empty() || addresses.iter().any(|addr| !public_address(addr.ip())) {
        return Err(ImportError::InvalidSource);
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&host.to_string(), &addresses)
        .build()
        .map_err(|_| ImportError::FetchFailed)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| ImportError::FetchFailed)?;
    read_response(response).await
}

async fn read_response(mut response: reqwest::Response) -> Result<Vec<u8>, ImportError> {
    if !response.status().is_success() {
        return Err(ImportError::FetchFailed);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ImportError::FetchFailed)?
    {
        if bytes.len() + chunk.len() > MAX_MAP_BYTES {
            return Err(ImportError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn parse(input: &[u8]) -> Result<Vec<Url>> {
    let map: Map = serde_json::from_slice(input).context("invalid DERP map JSON")?;
    ensure!(map.regions.len() <= 256, "too many DERP regions");
    let mut peers = Vec::new();
    for (id, region) in map.regions {
        ensure!(
            id != 0 && id == region.id && region.nodes.len() <= 32,
            "invalid DERP region"
        );
        for node in region.nodes {
            if node.stun_only {
                continue;
            }
            ensure!(node.id == id && !node.insecure, "invalid DERP node");
            ensure!(
                node.host.len() <= 253
                    && node.host.split('.').all(|part| {
                        !part.is_empty()
                            && part.len() <= 63
                            && !part.starts_with('-')
                            && !part.ends_with('-')
                            && part
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    }),
                "invalid DERP host"
            );
            let port = if node.port == 0 { 443 } else { node.port };
            peers.push(Url::parse(&format!("derp://{}:{port}", node.host))?);
        }
    }
    Ok(peers)
}

fn is_windows_absolute_path(source: &str) -> bool {
    let bytes = source.as_bytes();
    bytes.len() >= 3 && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/')
}

fn local_file_url(source: &str) -> Result<Url> {
    let path = PathBuf::from(source);
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    Url::from_file_path(path)
        .map_err(|_| anyhow::anyhow!("--derp-map is not a valid URL or local file: {source}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn imports_inline_maps_with_cli_rules() {
        let input = r#"{"Regions":{"1":{"RegionID":1,"Nodes":[
            {"RegionID":1,"HostName":"skip.example","STUNOnly":true},
            {"RegionID":1,"HostName":"one.example","DERPPort":0},
            {"RegionID":1,"HostName":"two.example","DERPPort":8443}
        ]}}}"#;
        assert_eq!(
            import(input).await.unwrap(),
            ["derp://one.example:443", "derp://two.example:8443"]
        );
        assert_eq!(
            import(&input.replace("one.example", "bad/host")).await,
            Err(ImportError::InvalidMap)
        );
        assert_eq!(import(r#"{"Regions":{}}"#).await, Err(ImportError::NoNodes));
        assert_eq!(import("{}").await, Err(ImportError::InvalidMap));
    }

    #[tokio::test]
    async fn import_rejects_local_or_unsafe_sources() {
        for source in [
            "map.json",
            "file:///map.json",
            "http://example.org",
            "https://user@example.org",
            "https://example.org/#fragment",
            "https://127.0.0.1",
            "https://[::1]",
            "https://[::ffff:127.0.0.1]",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://[fc00::1]",
        ] {
            assert_eq!(
                import(source).await,
                Err(ImportError::InvalidSource),
                "{source}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_redirects_errors_and_oversized_responses() {
        for status in [302, 404, 500] {
            let response = http::Response::builder()
                .status(status)
                .body("error")
                .unwrap();
            assert_eq!(
                read_response(response.into()).await,
                Err(ImportError::FetchFailed)
            );
        }
        let response = http::Response::new(vec![0u8; MAX_MAP_BYTES + 1]);
        assert_eq!(
            read_response(response.into()).await,
            Err(ImportError::TooLarge)
        );
        let response = http::Response::new("map");
        assert_eq!(read_response(response.into()).await.unwrap(), b"map");
    }

    #[test]
    fn expands_all_usable_nodes_in_region_order() {
        let input = br#"
            {"Regions": {
                "3": {"RegionID": 3, "NoMeasureNoHome": true, "Nodes": [
                    {"RegionID": 3, "HostName": "no-home.example"}
                ]},
                "2": {"RegionID": 2, "Avoid": true, "Nodes": [
                    {"RegionID": 2, "HostName": "second.example", "DERPPort": 8443},
                    {"RegionID": 2, "HostName": "third.example"}
                ]},
                "1": {"RegionID": 1, "Nodes": [
                    {"RegionID": 1, "HostName": "first.example"}
                ]}
            }}
        "#;
        assert_eq!(
            parse(input).unwrap(),
            vec![
                Url::parse("derp://first.example:443").unwrap(),
                Url::parse("derp://second.example:8443").unwrap(),
                Url::parse("derp://third.example:443").unwrap(),
                Url::parse("derp://no-home.example:443").unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn loads_relative_local_map_path() {
        let file = tempfile::NamedTempFile::new_in(".").unwrap();
        std::fs::write(
            file.path(),
            br#"{"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"relay.example"}]}}}"#,
        )
        .unwrap();
        let relative = file.path().file_name().unwrap().to_str().unwrap();
        let peers = load(relative).await.unwrap();
        assert_eq!(peers, vec![Url::parse("derp://relay.example:443").unwrap()]);
    }
}

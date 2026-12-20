use std::collections::BTreeMap;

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
    #[serde(rename = "NoMeasureNoHome", default)]
    no_home: bool,
    #[serde(rename = "Avoid", default)]
    avoid: bool,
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
    let source_url = if let Ok(url) = source.parse::<Url>() {
        ensure!(
            matches!(url.scheme(), "http" | "https" | "file")
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "--derp-map must be an HTTP(S) URL or a local file without credentials or a fragment"
        );
        url
    } else {
        Url::from_file_path(source)
            .map_err(|_| anyhow::anyhow!("--derp-map is not a valid URL or local file: {source}"))?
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

    parse(&input)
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
        if region.no_home || region.avoid {
            continue;
        }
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
    ensure!(!peers.is_empty(), "no usable DERP nodes");
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_all_usable_nodes_in_region_order() {
        let input = br#"
            {"Regions": {
                "2": {"RegionID": 2, "Nodes": [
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
            ]
        );
    }
}

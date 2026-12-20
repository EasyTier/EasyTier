use std::collections::BTreeMap;
use std::path::PathBuf;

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

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use serde::Deserialize;
use url::Url;

use super::crypto::Keys;

pub(super) const DEFAULT_URL: &str = "https://tailcat.dev/derpmap.json";
pub(super) const BUILTIN: &[u8] = include_bytes!("tailcat.json");

#[derive(Deserialize)]
struct Map {
    #[serde(rename = "Regions")]
    regions: BTreeMap<u32, MapRegion>,
}

#[derive(Deserialize)]
struct MapRegion {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Region {
    pub id: u32,
    pub nodes: Vec<Url>,
}

pub(super) fn parse(input: &[u8], keys: &Keys) -> Result<Vec<Region>> {
    let map: Map = serde_json::from_slice(input)?;
    ensure!(map.regions.len() <= 256, "too many DERP regions");
    let mut regions = Vec::new();
    for (id, region) in map.regions {
        ensure!(
            id != 0 && id == region.id && region.nodes.len() <= 32,
            "invalid DERP region"
        );
        if region.no_home || region.avoid {
            continue;
        }
        let mut nodes = Vec::new();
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
            let url = Url::parse(&format!("https://{}:{port}/derp", node.host))?;
            ensure!(
                url.host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case(&node.host)),
                "noncanonical DERP host"
            );
            nodes.push(url);
        }
        if !nodes.is_empty() {
            regions.push(Region { id, nodes });
        }
    }
    ensure!(!regions.is_empty(), "no usable DERP regions");
    regions.sort_by_cached_key(|region| keys.region_rank(region.id));
    Ok(regions)
}

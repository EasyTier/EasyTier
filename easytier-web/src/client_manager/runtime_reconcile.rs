use anyhow::Context as _;
use easytier::{
    common::config::{
        ConfigLoader, EncryptionAlgorithm, NetworkConfigExt,
        PortForwardConfig as RuntimePortForwardConfig,
        VpnPortalClientConfig as RuntimeVpnPortalClientConfig,
        VpnPortalConfig as RuntimeVpnPortalConfig,
    },
    proto::{
        acl::Acl,
        api::{
            config::{
                AclPatch, ConfigPatchAction, GetConfigRequest, InstanceConfigPatch,
                PatchConfigRequest, PortForwardPatch, ProxyNetworkPatch, RoutePatch,
                VpnPortalClientPatch,
            },
            instance::{InstanceIdentifier, ShowNodeInfoRequest, instance_identifier},
            manage::{
                ConfigSource as RpcConfigSource, ManagedCredentialConfig, ManagedCredentialSet,
                NetworkConfig, RunNetworkInstanceRequest,
            },
        },
        common::{CompressionAlgoPb, FlagsPatch, Ipv4Inet as RpcIpv4Inet},
        rpc_types::controller::BaseController,
        web::HeartbeatRequest,
    },
};
use optionize::Retain;

use super::session::{SessionConfigClient, SessionPeerClient, SessionRpcClient};

pub(super) enum RuntimeReconcileAction {
    Unchanged(Box<NetworkConfig>),
    Run {
        config: Box<NetworkConfig>,
        overwrite: bool,
    },
    Patch(Box<InstanceConfigPatch>),
}

#[derive(Clone, PartialEq)]
struct RuntimeProxyNetwork {
    cidr: String,
    mapped_cidr: Option<String>,
}

fn instance_identifier(inst_id: &str) -> anyhow::Result<InstanceIdentifier> {
    let inst_id = uuid::Uuid::parse_str(inst_id)
        .with_context(|| format!("invalid runtime instance id: {inst_id}"))?;
    Ok(InstanceIdentifier {
        selector: Some(instance_identifier::Selector::Id(inst_id.into())),
    })
}

fn hot_patch_base(config: &NetworkConfig) -> anyhow::Result<NetworkConfig> {
    let data_compress_algo = normalized_data_compress_algo(config.data_compress_algo);
    let encryption_algorithm = normalized_encryption_algorithm(config.encryption_algorithm.clone());
    let config = config.gen_config()?;
    // Runtime comparison intentionally resolves defaults. Configuration exports
    // otherwise preserve whether each flag was supplied by the user.
    config.set_flags(config.get_flags());
    let mut config = NetworkConfig::new_from_config(config)?;
    let is_credential_mode = config.network_secret.is_none()
        && config
            .secure_mode
            .as_ref()
            .and_then(|mode| mode.local_private_key.as_deref())
            .is_some_and(|key| !key.is_empty());
    config.dns = None;
    config.acl = None;
    config.port_forwards.clear();
    config.proxy_cidrs.clear();
    config.disable_relay_data = None;
    config.prefer_peer_relay = None;
    config.enable_derp = None;
    config.derp_map_url = None;
    // VPN portal clients are diffed separately; the listener identity
    // (address and private key) decides between patch and recreate.
    config.vpn_portal_config = None;
    config.managed_credentials.clear();
    if config.dhcp.unwrap_or_default() {
        config.virtual_ipv4 = None;
        config.network_length = None;
    }
    if let Some(secure_mode) = config.secure_mode.as_mut() {
        if !is_credential_mode {
            secure_mode.local_private_key = None;
        }
        secure_mode.local_public_key = None;
    }
    config.data_compress_algo = data_compress_algo;
    config.encryption_algorithm = encryption_algorithm;
    Ok(config)
}

#[allow(deprecated)]
fn full_dns_patch(
    config: &NetworkConfig,
) -> anyhow::Result<easytier::proto::core_config::DnsConfigRaw> {
    use easytier_core::config::toml::DEFAULT_ET_DNS_ZONE;

    let config = config.gen_config()?;
    let mut dns = config.get_dns().unwrap_or_default();
    let legacy_domain = config.get_flags_patch().tld_dns_zone;
    dns.domain = Some(dns.domain.unwrap_or_else(|| {
        legacy_domain
            .filter(|domain| !domain.is_empty())
            .unwrap_or_else(|| DEFAULT_ET_DNS_ZONE.to_owned())
    }));
    dns.zone = Some(dns.zone.unwrap_or_default());
    Ok(dns)
}

fn normalized_data_compress_algo(algo: Option<i32>) -> Option<i32> {
    let default = CompressionAlgoPb::None as i32;
    let effective = algo.map(|algo| if algo < default { default } else { algo });
    effective.filter(|algo| *algo != default)
}

fn normalized_encryption_algorithm(algo: Option<String>) -> Option<String> {
    let default = EncryptionAlgorithm::default().to_string();
    algo.filter(|algo| algo != &default)
}

fn diff_port_forwards(
    current: &[RuntimePortForwardConfig],
    desired: &[RuntimePortForwardConfig],
) -> Vec<PortForwardPatch> {
    let mut patches = Vec::new();
    for cfg in unique_port_forwards(current, desired) {
        let current_rules = current.iter().filter(|item| item.rule == cfg.rule);
        let desired_rules = desired.iter().filter(|item| item.rule == cfg.rule);
        if current_rules.clone().eq(desired_rules.clone()) {
            continue;
        }
        let current_count = current_rules.count();
        // Removing and appending an edited entry would move it to the end. Apply
        // the ordered list in one patch; the gateway still sees the same rules.
        if current_count == desired_rules.clone().count() {
            patches.clear();
            patches.push(PortForwardPatch {
                action: ConfigPatchAction::Clear as i32,
                cfg: None,
            });
            patches.extend(desired.iter().map(|cfg| PortForwardPatch {
                action: ConfigPatchAction::Add as i32,
                cfg: Some(cfg.clone().into()),
            }));
            return patches;
        }
        if current_count > 0 {
            patches.push(PortForwardPatch {
                action: ConfigPatchAction::Remove as i32,
                cfg: Some(cfg.clone().into()),
            });
        }
        patches.extend(desired_rules.map(|rule| PortForwardPatch {
            action: ConfigPatchAction::Add as i32,
            cfg: Some(rule.clone().into()),
        }));
    }
    patches
}

fn unique_port_forwards(
    current: &[RuntimePortForwardConfig],
    desired: &[RuntimePortForwardConfig],
) -> Vec<RuntimePortForwardConfig> {
    let mut unique: Vec<RuntimePortForwardConfig> = Vec::new();
    for cfg in current.iter().chain(desired.iter()) {
        if !unique.iter().any(|item| cfg.rule == item.rule) {
            unique.push(cfg.clone());
        }
    }
    unique
}

fn parse_rpc_ipv4_inet(value: &str) -> anyhow::Result<RpcIpv4Inet> {
    value
        .parse::<RpcIpv4Inet>()
        .with_context(|| format!("failed to parse runtime ipv4 cidr: {value}"))
}

fn diff_proxy_networks(
    current: &[RuntimeProxyNetwork],
    desired: &[RuntimeProxyNetwork],
) -> anyhow::Result<Vec<ProxyNetworkPatch>> {
    if current == desired {
        return Ok(Vec::new());
    }

    let mut patches = vec![ProxyNetworkPatch {
        action: ConfigPatchAction::Clear as i32,
        cidr: Some(clear_proxy_network_cidr(current, desired)?),
        ..Default::default()
    }];
    for proxy_network in desired {
        patches.push(ProxyNetworkPatch {
            action: ConfigPatchAction::Add as i32,
            cidr: Some(parse_rpc_ipv4_inet(&proxy_network.cidr)?),
            mapped_cidr: proxy_network
                .mapped_cidr
                .as_deref()
                .map(parse_rpc_ipv4_inet)
                .transpose()?,
        });
    }
    Ok(patches)
}

fn clear_proxy_network_cidr(
    current: &[RuntimeProxyNetwork],
    desired: &[RuntimeProxyNetwork],
) -> anyhow::Result<RpcIpv4Inet> {
    let cidr = desired
        .first()
        .or_else(|| current.first())
        .map(|proxy_network| proxy_network.cidr.as_str())
        .unwrap_or("0.0.0.0/0");
    parse_rpc_ipv4_inet(cidr)
}

fn normalized_acl(acl: &Option<Acl>) -> Option<Acl> {
    let acl = acl.clone().unwrap_or_default();
    (acl != Acl::default()).then_some(acl)
}

fn normalized_port_forwards(
    config: &NetworkConfig,
) -> anyhow::Result<Vec<RuntimePortForwardConfig>> {
    Ok(config
        .gen_config()?
        .get_port_forwards()
        .into_iter()
        .map(|cfg| {
            RuntimePortForwardConfig::from(easytier::proto::common::PortForwardConfigPb::from(cfg))
        })
        .collect())
}

fn normalized_proxy_networks(config: &NetworkConfig) -> anyhow::Result<Vec<RuntimeProxyNetwork>> {
    Ok(config
        .gen_config()?
        .get_proxy_cidrs()
        .into_iter()
        .map(|proxy_network| RuntimeProxyNetwork {
            cidr: proxy_network.cidr.to_string(),
            mapped_cidr: proxy_network.mapped_cidr.map(|cidr| cidr.to_string()),
        })
        .collect())
}

fn normalized_vpn_portal(config: &NetworkConfig) -> anyhow::Result<Option<RuntimeVpnPortalConfig>> {
    Ok(config.gen_config()?.get_vpn_portal_config())
}

fn diff_vpn_portal_clients(
    current: &[RuntimeVpnPortalClientConfig],
    desired: &[RuntimeVpnPortalClientConfig],
) -> Vec<VpnPortalClientPatch> {
    let mut patches = Vec::new();
    // Removals first so a virtual IP moved between clients never exists
    // twice inside one patch request.
    for client in current {
        match desired.iter().find(|desired| desired.name == client.name) {
            Some(matching) if matching == client => {}
            _ => patches.push(VpnPortalClientPatch {
                action: ConfigPatchAction::Remove as i32,
                client: Some(client_name_only(&client.name)),
            }),
        }
    }
    for client in desired {
        if current
            .iter()
            .find(|existing| existing.name == client.name)
            .is_none_or(|existing| existing != client)
        {
            patches.push(VpnPortalClientPatch {
                action: ConfigPatchAction::Add as i32,
                client: Some(easytier::proto::api::manage::VpnPortalClientConfig {
                    name: client.name.clone(),
                    virtual_ip: client.virtual_ip.to_string(),
                    groups: client.groups.clone(),
                }),
            });
        }
    }
    patches
}

fn client_name_only(name: &str) -> easytier::proto::api::manage::VpnPortalClientConfig {
    easytier::proto::api::manage::VpnPortalClientConfig {
        name: name.to_owned(),
        virtual_ip: String::new(),
        groups: Vec::new(),
    }
}

fn normalized_managed_credentials(
    config: &NetworkConfig,
) -> anyhow::Result<Vec<ManagedCredentialConfig>> {
    Ok(NetworkConfig::new_from_config(config.gen_config()?)?.managed_credentials)
}

fn is_automatic_windows_dev_name(dev_name: &str) -> bool {
    let Some((interface_count, suffix)) = dev_name
        .strip_prefix("et_")
        .and_then(|value| value.split_once('_'))
    else {
        return false;
    };
    !interface_count.is_empty()
        && interface_count.bytes().all(|byte| byte.is_ascii_digit())
        && suffix.len() == 4
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn web_source_runtime_patch(
    current: &NetworkConfig,
    desired: &NetworkConfig,
    support_manual_routes_patch: bool,
    support_dns_config_patch: bool,
) -> anyhow::Result<Option<InstanceConfigPatch>> {
    let mut current_base = hot_patch_base(current)?;
    let mut desired_base = hot_patch_base(desired)?;
    if desired.dev_name.is_none()
        || (desired.dev_name.as_deref() == Some("")
            && current
                .dev_name
                .as_deref()
                .is_some_and(is_automatic_windows_dev_name))
    {
        current_base.dev_name = None;
        desired_base.dev_name = None;
    }
    let current_hostname = current_base.hostname.take().unwrap_or_default();
    let desired_hostname = desired_base.hostname.take().unwrap_or_default();
    let mut patch = InstanceConfigPatch::default();
    if support_manual_routes_patch {
        let current_mode = current_base.enable_manual_routes.take().unwrap_or_default();
        let desired_mode = desired_base.enable_manual_routes.take().unwrap_or_default();
        let current_routes = std::mem::take(&mut current_base.routes);
        let desired_routes = std::mem::take(&mut desired_base.routes);
        if current_mode != desired_mode || current_routes != desired_routes {
            patch.enable_manual_routes = Some(desired_mode);
            patch.routes.push(RoutePatch {
                action: ConfigPatchAction::Clear as i32,
                ..Default::default()
            });
            for route in desired_routes {
                patch.routes.push(RoutePatch {
                    action: ConfigPatchAction::Add as i32,
                    cidr: Some(parse_rpc_ipv4_inet(&route)?),
                });
            }
        }
    }
    if current_base != desired_base {
        return Ok(None);
    }

    if support_dns_config_patch {
        let current_dns = full_dns_patch(current)?;
        let desired_dns = full_dns_patch(desired)?;
        if current_dns != desired_dns {
            patch.dns = Some(desired_dns);
        }
    }

    if desired.hostname.is_some() && current_hostname != desired_hostname {
        patch.hostname = Some(desired_hostname);
    }
    let current_acl = normalized_acl(&current.acl);
    let desired_acl = normalized_acl(&desired.acl);
    if current_acl != desired_acl {
        patch.acl = Some(AclPatch {
            acl: Some(desired_acl.unwrap_or_default()),
            ..Default::default()
        });
    }

    let current_port_forwards = normalized_port_forwards(current)?;
    let desired_port_forwards = normalized_port_forwards(desired)?;
    if current_port_forwards != desired_port_forwards {
        patch.port_forwards = diff_port_forwards(&current_port_forwards, &desired_port_forwards);
    }

    let current_proxy_networks = normalized_proxy_networks(current)?;
    let desired_proxy_networks = normalized_proxy_networks(desired)?;
    if current_proxy_networks != desired_proxy_networks {
        if current_proxy_networks.is_empty() {
            return Ok(None);
        }
        patch.proxy_networks =
            diff_proxy_networks(&current_proxy_networks, &desired_proxy_networks)?;
    }

    let current_flags = current.gen_config()?.get_flags();
    let desired_flags = desired.gen_config()?.get_flags();
    let mut flags = FlagsPatch {
        disable_relay_data: Some(desired_flags.disable_relay_data),
        prefer_peer_relay: Some(desired_flags.prefer_peer_relay),
        enable_derp: Some(desired_flags.enable_derp),
        derp_map_url: Some(desired_flags.derp_map_url),
        ..Default::default()
    };
    flags.retain(&current_flags);
    patch.disable_relay_data = flags.disable_relay_data;
    patch.prefer_peer_relay = flags.prefer_peer_relay;
    patch.enable_derp = flags.enable_derp;
    patch.derp_map_url = flags.derp_map_url;

    match (
        normalized_vpn_portal(current)?,
        normalized_vpn_portal(desired)?,
    ) {
        (Some(current_portal), Some(desired_portal)) => {
            if current_portal.enabled.unwrap_or(true) != desired_portal.enabled.unwrap_or(true)
                || current_portal.wireguard_listen != desired_portal.wireguard_listen
                || current_portal.wireguard_private_key != desired_portal.wireguard_private_key
            {
                // The listener identity changed; the portal must be rebuilt.
                return Ok(None);
            }
            if current_portal.clients != desired_portal.clients {
                if desired_portal.enabled == Some(false) {
                    return Ok(None);
                }
                patch.vpn_portal_clients =
                    diff_vpn_portal_clients(&current_portal.clients, &desired_portal.clients);
            }
        }
        // Enabling or disabling the portal changes the listener lifecycle.
        (Some(_), None) | (None, Some(_)) => return Ok(None),
        (None, None) => {}
    }
    let current_managed_credentials = normalized_managed_credentials(current)?;
    let desired_managed_credentials = normalized_managed_credentials(desired)?;
    if current_managed_credentials != desired_managed_credentials {
        patch.managed_credentials = Some(ManagedCredentialSet {
            entries: desired_managed_credentials,
        });
    }

    Ok(Some(patch))
}

// Release 2.6.4 omits a configured hostname that matches the device
// hostname from config readback. After a successful hostname mutation the
// desired value must be restored into the observed config, otherwise every
// later plan re-sends the same hostname patch.
pub(super) fn restore_omitted_hostname(
    current: &mut NetworkConfig,
    desired: &NetworkConfig,
    hostname_applied: bool,
) {
    if hostname_applied && current.hostname.is_none() && desired.hostname.is_some() {
        current.hostname = desired.hostname.clone();
    }
}

pub(super) fn ensure_runtime_config_converged(
    current: &NetworkConfig,
    desired: &NetworkConfig,
    hostname_applied: bool,
    support_dns_config_patch: bool,
) -> anyhow::Result<()> {
    // DNS readback verifies saved configuration on supporting cores. On older
    // cores, only the other fields can converge through a configuration patch.
    let patch = web_source_runtime_patch(current, desired, true, support_dns_config_patch)?;
    match patch {
        Some(mut patch) => {
            // Release 2.6.4 omits a configured hostname when it equals
            // the device hostname. The successful mutation is therefore
            // authoritative for hostname, while every other field remains
            // verified from the runtime readback.
            if hostname_applied && current.hostname.is_none() {
                patch.hostname = None;
            }
            if patch == InstanceConfigPatch::default() {
                Ok(())
            } else {
                anyhow::bail!("runtime config still needs patch after reconcile")
            }
        }
        None => anyhow::bail!("runtime config still needs full overwrite after reconcile"),
    }
}

async fn run_web_source_instance(
    rpc_client: &mut SessionRpcClient,
    inst_id: &str,
    config: NetworkConfig,
    overwrite: bool,
) -> anyhow::Result<()> {
    rpc_client
        .run_network_instance(
            BaseController::default(),
            RunNetworkInstanceRequest {
                inst_id: Some(inst_id.to_string().into()),
                config: Some(config),
                overwrite,
                source: RpcConfigSource::Web as i32,
            },
        )
        .await?;
    Ok(())
}

pub(super) async fn get_runtime_config(
    config_client: &mut SessionConfigClient,
    peer_client: &mut SessionPeerClient,
    inst_id: &str,
    support_manual_routes_patch: bool,
) -> anyhow::Result<NetworkConfig> {
    let response = config_client
        .get_config(
            BaseController::default(),
            GetConfigRequest {
                instance: Some(instance_identifier(inst_id)?),
            },
        )
        .await?;
    let mut config = response
        .config
        .ok_or_else(|| anyhow::anyhow!("runtime returned empty config for {inst_id}"))?;
    if response.toml_config.contains('%')
        && config.port_forwards.iter().any(|rule| {
            rule.bind_ip.parse::<std::net::Ipv6Addr>().is_ok()
                || rule.dst_ip.parse::<std::net::Ipv6Addr>().is_ok()
        })
    {
        #[derive(serde::Deserialize)]
        struct Forwards {
            instance_id: uuid::Uuid,
            port_forward: Vec<RuntimePortForwardConfig>,
        }
        let raw: Forwards = toml::from_str(&response.toml_config)
            .map_err(|_| anyhow::anyhow!("invalid port-forward TOML for {inst_id}"))?;
        anyhow::ensure!(
            raw.instance_id == inst_id.parse::<uuid::Uuid>()?,
            "runtime returned port-forward TOML for a different instance"
        );
        config.port_forwards = raw.port_forward.into_iter().map(Into::into).collect();
    }
    if !support_manual_routes_patch && config.routes.is_empty() {
        // Released 2.6.4 omits the manual-mode bit for routes=[]. Its
        // instance-scoped ShowNodeInfo retains the original TOML. Clients
        // with GetConfig.toml_config need no Peer RPC; supporting clients
        // above already preserve the mode in the typed configuration.
        let raw = if response.toml_config.is_empty() {
            peer_client
                .show_node_info(
                    BaseController::default(),
                    ShowNodeInfoRequest {
                        instance: Some(instance_identifier(inst_id)?),
                    },
                )
                .await?
                .node_info
                .ok_or_else(|| anyhow::anyhow!("runtime returned no node info for {inst_id}"))?
                .config
        } else {
            response.toml_config
        };
        restore_manual_routes_from_toml(&mut config, inst_id, &raw)?;
    }
    Ok(config)
}

fn restore_manual_routes_from_toml(
    config: &mut NetworkConfig,
    inst_id: &str,
    raw: &str,
) -> anyhow::Result<()> {
    // Read only this compatibility field. Parsing a released client's entire
    // TOML with the current schema would reject unrelated historical fields.
    #[derive(serde::Deserialize)]
    struct Routes {
        instance_id: uuid::Uuid,
        routes: Option<Vec<cidr::Ipv4Cidr>>,
    }
    // Parser diagnostics can include credential-bearing TOML source lines.
    let observed: Routes = toml::from_str(raw)
        .map_err(|_| anyhow::anyhow!("runtime returned invalid route TOML for {inst_id}"))?;
    anyhow::ensure!(
        observed.instance_id == inst_id.parse::<uuid::Uuid>()?,
        "runtime returned route TOML for a different instance"
    );
    config.enable_manual_routes = observed.routes.as_ref().map(|_| true);
    config.routes = observed
        .routes
        .unwrap_or_default()
        .into_iter()
        .map(|route| route.to_string())
        .collect();
    Ok(())
}

pub(super) async fn prepare_web_source_runtime_reconcile(
    config_client: &mut SessionConfigClient,
    peer_client: &mut SessionPeerClient,
    inst_id: &str,
    desired_config: NetworkConfig,
    is_running: bool,
    support_manual_routes_patch: bool,
    support_dns_config_patch: bool,
) -> anyhow::Result<RuntimeReconcileAction> {
    if !is_running {
        return Ok(RuntimeReconcileAction::Run {
            config: Box::new(desired_config),
            overwrite: false,
        });
    }

    let current_config = get_runtime_config(
        config_client,
        peer_client,
        inst_id,
        support_manual_routes_patch,
    )
    .await?;

    prepare_web_source_runtime_reconcile_from_current(
        &current_config,
        desired_config,
        support_manual_routes_patch,
        support_dns_config_patch,
    )
}

pub(super) fn prepare_web_source_runtime_reconcile_from_current(
    current_config: &NetworkConfig,
    desired_config: NetworkConfig,
    support_manual_routes_patch: bool,
    support_dns_config_patch: bool,
) -> anyhow::Result<RuntimeReconcileAction> {
    let Some(patch) = web_source_runtime_patch(
        current_config,
        &desired_config,
        support_manual_routes_patch,
        support_dns_config_patch,
    )?
    else {
        let mut run_config = desired_config;
        if run_config.hostname.is_none() {
            run_config.hostname = current_config.hostname.clone();
        }
        return Ok(RuntimeReconcileAction::Run {
            config: Box::new(run_config),
            overwrite: true,
        });
    };
    if patch == InstanceConfigPatch::default() {
        return Ok(RuntimeReconcileAction::Unchanged(Box::new(
            current_config.clone(),
        )));
    }

    Ok(RuntimeReconcileAction::Patch(Box::new(patch)))
}

pub(super) async fn apply_web_source_runtime_reconcile(
    rpc_client: &mut SessionRpcClient,
    config_client: &mut SessionConfigClient,
    peer_client: &mut SessionPeerClient,
    inst_id: &str,
    desired_config: NetworkConfig,
    action: RuntimeReconcileAction,
    heartbeat: &HeartbeatRequest,
) -> anyhow::Result<NetworkConfig> {
    match action {
        RuntimeReconcileAction::Unchanged(current_config) => Ok(*current_config),
        RuntimeReconcileAction::Run { config, overwrite } => {
            let hostname_applied = config.hostname.is_some();
            run_web_source_instance(rpc_client, inst_id, *config, overwrite).await?;
            let mut current_config = get_runtime_config(
                config_client,
                peer_client,
                inst_id,
                heartbeat.support_manual_routes_patch,
            )
            .await?;
            ensure_runtime_config_converged(
                &current_config,
                &desired_config,
                hostname_applied,
                heartbeat.support_dns_config_patch == Some(true),
            )?;
            restore_omitted_hostname(&mut current_config, &desired_config, hostname_applied);
            Ok(current_config)
        }
        RuntimeReconcileAction::Patch(patch) => {
            let hostname_applied = patch.hostname.is_some();
            config_client
                .patch_config(
                    BaseController::default(),
                    PatchConfigRequest {
                        instance: Some(instance_identifier(inst_id)?),
                        patch: Some(*patch),
                    },
                )
                .await?;
            let mut current_config = get_runtime_config(
                config_client,
                peer_client,
                inst_id,
                heartbeat.support_manual_routes_patch,
            )
            .await?;
            ensure_runtime_config_converged(
                &current_config,
                &desired_config,
                hostname_applied,
                heartbeat.support_dns_config_patch == Some(true),
            )?;
            restore_omitted_hostname(&mut current_config, &desired_config, hostname_applied);
            Ok(current_config)
        }
    }
}

#[cfg(test)]
mod tests {
    use easytier::proto::{
        api::{
            config::ConfigPatchAction,
            manage::{NetworkingMethod, PortForwardConfig},
        },
        common::{CompressionAlgoPb, SocketType},
    };

    use super::*;

    fn config_with_port_forwards(port_forwards: Vec<PortForwardConfig>) -> NetworkConfig {
        NetworkConfig {
            instance_id: Some("11111111-1111-1111-1111-111111111111".to_string()),
            dhcp: Some(true),
            network_name: Some("managed".to_string()),
            network_secret: Some("secret".to_string()),
            networking_method: Some(NetworkingMethod::Manual as i32),
            port_forwards,
            ..Default::default()
        }
    }

    #[test]
    fn dns_patch_replaces_saved_config_and_checks_readback() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.dns = Some(
            toml::from_str(
                "domain = 'mesh.test'\n[[zone]]\norigin = 'Records.Test'\nrecords = [{name = 'info', type = 'TXT', value = '\"first\" \"second\"'}]",
            )
            .unwrap(),
        );
        let patch = web_source_runtime_patch(&current, &desired, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(patch.dns, desired.dns);
        assert!(ensure_runtime_config_converged(&current, &desired, false, true).is_err());
        ensure_runtime_config_converged(&desired, &desired, false, true).unwrap();

        let clear = web_source_runtime_patch(&desired, &current, true, true)
            .unwrap()
            .unwrap()
            .dns
            .unwrap();
        assert_eq!(clear.domain.as_deref(), Some("et.net."));
        assert!(clear.zone.unwrap().items.is_empty());
    }

    #[test]
    #[allow(deprecated)]
    fn dns_patch_defaults_preserve_legacy_domain_and_omitted_members() {
        let mut current = config_with_port_forwards(Vec::new());
        current.tld_dns_zone = Some("legacy.test".to_owned());
        let mut desired = current.clone();
        desired.dns = Some(easytier::proto::core_config::DnsConfigRaw {
            domain: Some("legacy.test".to_owned()),
            zone: Some(Default::default()),
        });
        assert_eq!(
            web_source_runtime_patch(&current, &desired, true, true)
                .unwrap()
                .unwrap(),
            InstanceConfigPatch::default()
        );
        assert_eq!(full_dns_patch(&current).unwrap(), desired.dns.unwrap());
    }

    #[test]
    fn unsupported_dns_patch_preserves_other_changes_and_full_startup_config() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.dns = Some(easytier::proto::core_config::DnsConfigRaw {
            domain: Some("pending.test".to_owned()),
            ..Default::default()
        });
        ensure_runtime_config_converged(&current, &desired, false, false).unwrap();
        desired.hostname = Some("new-hostname".to_owned());
        let patch = web_source_runtime_patch(&current, &desired, true, false)
            .unwrap()
            .unwrap();
        assert!(patch.dns.is_none());
        assert_eq!(patch.hostname.as_deref(), Some("new-hostname"));
        assert!(ensure_runtime_config_converged(&current, &desired, false, false).is_err());

        desired.network_name = Some("requires-restart".to_owned());
        let RuntimeReconcileAction::Run { config, overwrite } =
            prepare_web_source_runtime_reconcile_from_current(
                &current,
                desired.clone(),
                true,
                false,
            )
            .unwrap()
        else {
            panic!("a non-patchable change must restart with the complete configuration");
        };
        assert!(overwrite);
        assert_eq!(*config, desired);
    }

    fn port_forward(bind_port: u32, dst_port: u32) -> PortForwardConfig {
        PortForwardConfig {
            comment: None,
            bind_ip: "127.0.0.1".to_string(),
            bind_port,
            dst_ip: "10.144.0.1".to_string(),
            dst_port,
            proto: "tcp".to_string(),
        }
    }

    fn patch_port(patch: &PortForwardPatch) -> (i32, u32, u32, i32) {
        let cfg = patch.cfg.as_ref().expect("port forward patch cfg");
        (
            patch.action,
            cfg.bind_addr.as_ref().expect("bind addr").port,
            cfg.dst_addr.as_ref().expect("dst addr").port,
            cfg.socket_type,
        )
    }

    fn patch_proxy_network(patch: &ProxyNetworkPatch) -> (i32, String, Option<String>) {
        (
            patch.action,
            patch.cidr.map(|cidr| cidr.to_string()).unwrap_or_default(),
            patch.mapped_cidr.map(|cidr| cidr.to_string()),
        )
    }

    fn portal_client(name: &str, ip: &str) -> easytier::proto::api::manage::VpnPortalClientConfig {
        easytier::proto::api::manage::VpnPortalClientConfig {
            name: name.to_owned(),
            virtual_ip: ip.to_owned(),
            groups: Vec::new(),
        }
    }

    fn config_with_vpn_portal(
        clients: Vec<easytier::proto::api::manage::VpnPortalClientConfig>,
        listen: &str,
    ) -> NetworkConfig {
        let mut config = config_with_port_forwards(Vec::new());
        config.dhcp = Some(false);
        config.virtual_ipv4 = Some("10.144.0.1".to_string());
        config.network_length = Some(24);
        config.vpn_portal_config = Some(easytier::proto::api::manage::VpnPortalConfig {
            enabled: None,
            wireguard_listen: listen.to_owned(),
            wireguard_private_key: Some("dGVzdC1rZXk=".to_owned()),
            clients,
        });
        config
    }

    fn patch_vpn_portal_actions(patch: &InstanceConfigPatch) -> Vec<(i32, String)> {
        patch
            .vpn_portal_clients
            .iter()
            .map(|client_patch| {
                (
                    client_patch.action,
                    client_patch
                        .client
                        .as_ref()
                        .map(|client| client.name.clone())
                        .unwrap_or_default(),
                )
            })
            .collect()
    }

    #[test]
    fn vpn_portal_client_changes_produce_hot_patches() {
        let current = config_with_vpn_portal(
            vec![
                portal_client("alice", "10.144.144.4/24"),
                portal_client("carol", "10.144.144.6/24"),
            ],
            "0.0.0.0:22121",
        );
        let desired = config_with_vpn_portal(
            vec![
                portal_client("bob", "10.144.144.5/24"),
                portal_client("carol", "10.144.144.7/24"),
            ],
            "0.0.0.0:22121",
        );

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .unwrap()
            .expect("client-only changes must be hot-patchable");

        assert_eq!(
            patch_vpn_portal_actions(&patch),
            vec![
                (ConfigPatchAction::Remove as i32, "alice".to_owned()),
                (ConfigPatchAction::Remove as i32, "carol".to_owned()),
                (ConfigPatchAction::Add as i32, "bob".to_owned()),
                (ConfigPatchAction::Add as i32, "carol".to_owned()),
            ],
            "removals must precede additions; changed clients are remove+add"
        );
        let added = patch
            .vpn_portal_clients
            .iter()
            .filter(|item| item.action == ConfigPatchAction::Add as i32)
            .filter_map(|item| item.client.as_ref())
            .map(|client| client.virtual_ip.as_str())
            .collect::<Vec<_>>();
        assert_eq!(added, ["10.144.144.5/24", "10.144.144.7/24"]);
    }

    #[test]
    fn vpn_portal_client_no_op_produces_empty_patch_section() {
        let current = config_with_vpn_portal(
            vec![portal_client("alice", "10.144.144.4/24")],
            "0.0.0.0:22121",
        );
        let desired = config_with_vpn_portal(
            vec![portal_client("alice", "10.144.144.4/24")],
            "0.0.0.0:22121",
        );

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .unwrap()
            .unwrap();
        assert!(patch.vpn_portal_clients.is_empty());
    }

    #[test]
    fn vpn_portal_listener_identity_change_requires_recreate() {
        let current = config_with_vpn_portal(
            vec![portal_client("alice", "10.144.144.4/24")],
            "0.0.0.0:22121",
        );
        let desired = config_with_vpn_portal(
            vec![portal_client("alice", "10.144.144.4/24")],
            "0.0.0.0:22122",
        );
        assert!(
            web_source_runtime_patch(&current, &desired, false, true)
                .unwrap()
                .is_none()
        );

        let mut different_key = desired.clone();
        different_key
            .vpn_portal_config
            .as_mut()
            .unwrap()
            .wireguard_listen = "0.0.0.0:22121".to_owned();
        different_key
            .vpn_portal_config
            .as_mut()
            .unwrap()
            .wireguard_private_key = Some("bm90LXRoZS1zYW1lLWtleQ==".to_owned());
        assert!(
            web_source_runtime_patch(&current, &different_key, false, true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn vpn_portal_enable_or_disable_requires_recreate() {
        let without_portal = config_with_port_forwards(Vec::new());
        let with_portal = config_with_vpn_portal(
            vec![portal_client("alice", "10.144.144.4/24")],
            "0.0.0.0:22121",
        );

        assert!(
            web_source_runtime_patch(&without_portal, &with_portal, false, true)
                .unwrap()
                .is_none()
        );
        assert!(
            web_source_runtime_patch(&with_portal, &without_portal, false, true)
                .unwrap()
                .is_none()
        );

        let mut disabled = with_portal.clone();
        disabled.vpn_portal_config.as_mut().unwrap().enabled = Some(false);
        assert!(
            web_source_runtime_patch(&with_portal, &disabled, false, true)
                .unwrap()
                .is_none()
        );
        assert!(
            web_source_runtime_patch(&disabled, &with_portal, false, true)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            web_source_runtime_patch(&disabled, &disabled, false, true).unwrap(),
            Some(InstanceConfigPatch::default())
        );
        let mut edited = disabled.clone();
        edited.vpn_portal_config.as_mut().unwrap().clients.clear();
        assert!(
            web_source_runtime_patch(&disabled, &edited, false, true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn runtime_patch_ignores_runtime_defaults_and_adds_port_forward() {
        let mut current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        current.virtual_ipv4 = Some("10.144.0.2".to_string());
        current.network_length = Some(16);
        current.bind_device = Some(true);
        current.dev_name = Some(String::new());
        current.disable_ipv6 = Some(false);
        current.mtu = Some(1380);
        current.multi_thread = Some(true);

        let desired =
            config_with_port_forwards(vec![port_forward(23000, 5174), port_forward(23007, 3389)]);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.port_forwards.len(), 1);
        assert_eq!(
            patch_port(&patch.port_forwards[0]),
            (
                ConfigPatchAction::Add as i32,
                23007,
                3389,
                SocketType::Tcp as i32
            )
        );
    }

    #[test]
    fn runtime_patch_removes_deleted_port_forward_without_clear() {
        let current =
            config_with_port_forwards(vec![port_forward(23000, 5174), port_forward(23007, 3389)]);
        let desired = config_with_port_forwards(vec![port_forward(23000, 5174)]);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.port_forwards.len(), 1);
        assert_eq!(
            patch_port(&patch.port_forwards[0]),
            (
                ConfigPatchAction::Remove as i32,
                23007,
                3389,
                SocketType::Tcp as i32
            )
        );
    }

    #[test]
    fn editing_a_port_forward_comment_preserves_list_order() {
        let original = easytier::common::config::TomlConfigLoader::new_from_str(
            r#"
            [[port_forward]]
            proto = "tcp"
            bind_addr = "127.0.0.1:8000"
            dst_addr = "10.144.0.1:80"

            [[port_forward]]
            proto = "udp"
            bind_addr = "[::1]:8002"
            dst_addr = "[2001:db8::2]:82"
            comment = "IPv6"

            [[port_forward]]
            proto = "tcp"
            bind_addr = "[fe80::1%2]:8003"
            dst_addr = "[fe80::2%3]:83"
            "#,
        )
        .unwrap();
        let current = NetworkConfig::new_from_config(&original).unwrap();
        let mut desired = current.clone();
        desired.port_forwards[0].comment = Some("Admin".into());
        let mut expected = original.get_port_forwards();
        expected[0].comment = Some("Admin".into());
        for append_rule in [false, true] {
            if append_rule {
                desired.port_forwards.push(port_forward(8004, 84));
                expected.push(
                    easytier::common::config::PortForwardRule {
                        proto: "tcp".into(),
                        bind_addr: "127.0.0.1:8004".parse().unwrap(),
                        dst_addr: "10.144.0.1:84".parse().unwrap(),
                    }
                    .into(),
                );
            }
            let patch = web_source_runtime_patch(&current, &desired, false, true)
                .unwrap()
                .unwrap();
            let mut rules = original.get_port_forwards();
            easytier::proto::api::config::patch_vec(
                &mut rules,
                patch
                    .port_forwards
                    .into_iter()
                    .map(|patch| easytier::proto::api::config::Patchable {
                        action: ConfigPatchAction::try_from(patch.action).ok(),
                        value: patch.cfg.map(Into::into),
                    })
                    .collect(),
            );
            assert_eq!(rules, expected);
        }
    }

    #[test]
    fn runtime_patch_reconciles_duplicate_port_forward_count() {
        let rule = port_forward(23000, 5174);
        let mut annotated = rule.clone();
        annotated.comment = Some("Admin".into());
        let current = config_with_port_forwards(vec![rule, annotated.clone()]);
        let desired = config_with_port_forwards(vec![annotated]);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.port_forwards.len(), 2);
        assert_eq!(
            patch.port_forwards[1]
                .cfg
                .as_ref()
                .unwrap()
                .comment
                .as_deref(),
            Some("Admin")
        );
        assert_eq!(
            patch_port(&patch.port_forwards[0]),
            (
                ConfigPatchAction::Remove as i32,
                23000,
                5174,
                SocketType::Tcp as i32
            )
        );
        assert_eq!(
            patch_port(&patch.port_forwards[1]),
            (
                ConfigPatchAction::Add as i32,
                23000,
                5174,
                SocketType::Tcp as i32
            )
        );
    }

    #[test]
    fn runtime_reconcile_ignores_automatic_device_name_when_unmanaged() {
        let mut current = config_with_port_forwards(Vec::new());
        current.dev_name = Some("et_3_abcd".to_string());
        let desired = config_with_port_forwards(Vec::new());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");

        assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
    }

    #[test]
    fn runtime_reconcile_ignores_automatic_device_name_for_empty_desired_name() {
        let mut current = config_with_port_forwards(Vec::new());
        current.dev_name = Some("et_3_abcd".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.dev_name = Some(String::new());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");

        assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
    }

    #[test]
    fn runtime_reconcile_clears_explicit_device_name() {
        let mut current = config_with_port_forwards(Vec::new());
        current.dev_name = Some("managed-device".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.dev_name = Some(String::new());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");
        let RuntimeReconcileAction::Run { overwrite, .. } = action else {
            panic!("clearing an explicit device name should require a full overwrite");
        };

        assert!(overwrite);
    }

    #[test]
    fn runtime_reconcile_applies_explicit_device_name() {
        let mut current = config_with_port_forwards(Vec::new());
        current.dev_name = Some("et_3_abcd".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.dev_name = Some("managed-device".to_string());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");
        let RuntimeReconcileAction::Run { overwrite, .. } = action else {
            panic!("explicit device name should require a full overwrite");
        };

        assert!(overwrite);
    }

    #[test]
    fn runtime_convergence_rejects_stale_extra_port_forward() {
        let current = config_with_port_forwards(vec![
            port_forward(23000, 5174),
            port_forward(23007, 3389),
            port_forward(23100, 8080),
        ]);
        let desired =
            config_with_port_forwards(vec![port_forward(23000, 5174), port_forward(23007, 3389)]);

        let err = ensure_runtime_config_converged(&current, &desired, false, true)
            .expect_err("extra runtime port forward should not converge");

        assert!(
            err.to_string()
                .contains("runtime config still needs patch after reconcile"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn runtime_patch_canonicalizes_port_forward_protocol() {
        let current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        let mut desired_port_forward = port_forward(23000, 5174);
        desired_port_forward.proto = "TCP".to_string();
        let desired = config_with_port_forwards(vec![desired_port_forward]);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch, InstanceConfigPatch::default());
        ensure_runtime_config_converged(&current, &desired, false, true)
            .expect("runtime converged");
    }

    #[test]
    fn runtime_patch_rejects_non_hot_config_change() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();

        desired.network_secret = Some("new-secret".to_string());

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn full_overwrite_preserves_unmanaged_hostname_for_later_explicit_clear() {
        let mut current = config_with_port_forwards(Vec::new());
        current.hostname = Some("runtime-host".to_string());
        let mut unmanaged_desired = current.clone();
        unmanaged_desired.hostname = None;
        unmanaged_desired.network_secret = Some("new-secret".to_string());

        let action = prepare_web_source_runtime_reconcile_from_current(
            &current,
            unmanaged_desired.clone(),
            false,
            true,
        )
        .expect("prepare full overwrite");
        let RuntimeReconcileAction::Run { config, overwrite } = action else {
            panic!("non-hot change should require a full overwrite");
        };
        assert!(overwrite);
        assert_eq!(config.hostname.as_deref(), Some("runtime-host"));

        let observed_after_run = *config;
        let mut explicit_clear = unmanaged_desired;
        explicit_clear.hostname = Some(String::new());
        let action = prepare_web_source_runtime_reconcile_from_current(
            &observed_after_run,
            explicit_clear,
            false,
            true,
        )
        .expect("prepare explicit clear");
        let RuntimeReconcileAction::Patch(patch) = action else {
            panic!("explicit clear should patch the preserved runtime hostname");
        };

        assert_eq!(patch.hostname.as_deref(), Some(""));
    }

    #[test]
    fn runtime_patch_replaces_managed_credentials_without_full_run() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.managed_credentials = vec![ManagedCredentialConfig {
            credential_id: "managed".to_owned(),
            credential_secret: "credential-secret".to_owned(),
            expiry_unix: 2_000_000_000,
            ..Default::default()
        }];

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");
        let RuntimeReconcileAction::Patch(patch) = action else {
            panic!("managed credential change must use a hot patch");
        };
        let managed = patch.managed_credentials.expect("managed credential patch");
        assert_eq!(managed.entries.len(), 1);
        assert_eq!(managed.entries[0].credential_id, "managed");
    }

    #[test]
    fn empty_manual_routes_require_overwrite_when_switching_modes() {
        let automatic = config_with_port_forwards(Vec::new());
        let mut empty_manual = automatic.clone();
        empty_manual.enable_manual_routes = Some(true);
        assert!(empty_manual.routes.is_empty());

        for (current, desired) in [(&automatic, &empty_manual), (&empty_manual, &automatic)] {
            let action = prepare_web_source_runtime_reconcile_from_current(
                current,
                desired.clone(),
                false,
                true,
            )
            .expect("prepare mode change");
            assert!(matches!(
                action,
                RuntimeReconcileAction::Run {
                    overwrite: true,
                    ..
                }
            ));
        }
        let action = prepare_web_source_runtime_reconcile_from_current(
            &empty_manual,
            empty_manual.clone(),
            false,
            true,
        )
        .expect("prepare unchanged empty manual routes");
        assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
    }

    #[test]
    fn manual_route_modes_and_lists_patch_when_supported() {
        let automatic = config_with_port_forwards(Vec::new());
        let mut empty = automatic.clone();
        empty.enable_manual_routes = Some(true);
        let mut nonempty = empty.clone();
        nonempty.routes = vec!["10.20.0.0/24".to_owned()];
        for current in [&automatic, &empty, &nonempty] {
            for desired in [&automatic, &empty, &nonempty] {
                let action = prepare_web_source_runtime_reconcile_from_current(
                    current,
                    desired.clone(),
                    true,
                    true,
                )
                .unwrap();
                if current == desired {
                    assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
                    continue;
                }
                let RuntimeReconcileAction::Patch(patch) = action else {
                    panic!("route-only changes must not restart a supporting Core");
                };
                assert_eq!(
                    patch.enable_manual_routes,
                    Some(desired.enable_manual_routes.unwrap_or_default())
                );
                assert_eq!(patch.routes[0].action, ConfigPatchAction::Clear as i32);
                assert_eq!(patch.routes.len(), desired.routes.len() + 1);
                for (entry, cidr) in patch.routes.iter().skip(1).zip(&desired.routes) {
                    assert_eq!(entry.action, ConfigPatchAction::Add as i32);
                    assert_eq!(
                        entry.cidr.as_ref(),
                        Some(&parse_rpc_ipv4_inet(cidr).unwrap())
                    );
                }
                assert!(ensure_runtime_config_converged(current, desired, false, true).is_err());
            }
        }
    }

    #[test]
    fn raw_route_readback_distinguishes_empty_and_automatic_without_guessing() {
        let id = "11111111-1111-1111-1111-111111111111";
        let mut config = config_with_port_forwards(Vec::new());
        for (routes, expected) in [("routes=[]\n", Some(true)), ("", None)] {
            let raw = format!("instance_id='{id}'\n{routes}[historical_field]\nunknown=true");
            restore_manual_routes_from_toml(&mut config, id, &raw).unwrap();
            assert_eq!(config.enable_manual_routes, expected);
            assert!(config.routes.is_empty());
        }
        for raw in [
            String::new(),
            format!("instance_id='{id}'\nroutes='credential-secret-do-not-log'"),
            "instance_id='22222222-2222-2222-2222-222222222222'\nroutes=[]".to_owned(),
        ] {
            let error = restore_manual_routes_from_toml(&mut config, id, &raw).unwrap_err();
            assert!(!error.to_string().contains("credential-secret"));
        }
    }

    #[tokio::test]
    async fn runtime_route_readback_uses_current_rpc_or_released_node_info() {
        use easytier::proto::api::{
            config::{ConfigRpc, GetConfigResponse, PatchConfigResponse},
            instance::*,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct ConfigReader(GetConfigResponse);
        #[async_trait::async_trait]
        impl ConfigRpc for ConfigReader {
            type Controller = BaseController;
            async fn get_config(
                &self,
                _: BaseController,
                _: GetConfigRequest,
            ) -> easytier::proto::rpc_types::error::Result<GetConfigResponse> {
                Ok(self.0.clone())
            }
            async fn patch_config(
                &self,
                _: BaseController,
                _: PatchConfigRequest,
            ) -> easytier::proto::rpc_types::error::Result<PatchConfigResponse> {
                unreachable!("readback must not patch configuration")
            }
        }
        struct PeerReader {
            raw: Option<String>,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl PeerManageRpc for PeerReader {
            type Controller = BaseController;
            async fn list_peer(
                &self,
                _: BaseController,
                _: ListPeerRequest,
            ) -> easytier::proto::rpc_types::error::Result<ListPeerResponse> {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn list_public_ipv6_info(
                &self,
                _: BaseController,
                _: ListPublicIpv6InfoRequest,
            ) -> easytier::proto::rpc_types::error::Result<ListPublicIpv6InfoResponse> {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn list_route(
                &self,
                _: BaseController,
                _: ListRouteRequest,
            ) -> easytier::proto::rpc_types::error::Result<ListRouteResponse> {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn dump_route(
                &self,
                _: BaseController,
                _: DumpRouteRequest,
            ) -> easytier::proto::rpc_types::error::Result<DumpRouteResponse> {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn list_foreign_network(
                &self,
                _: BaseController,
                _: ListForeignNetworkRequest,
            ) -> easytier::proto::rpc_types::error::Result<ListForeignNetworkResponse> {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn list_global_foreign_network(
                &self,
                _: BaseController,
                _: ListGlobalForeignNetworkRequest,
            ) -> easytier::proto::rpc_types::error::Result<ListGlobalForeignNetworkResponse>
            {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn get_foreign_network_summary(
                &self,
                _: BaseController,
                _: GetForeignNetworkSummaryRequest,
            ) -> easytier::proto::rpc_types::error::Result<GetForeignNetworkSummaryResponse>
            {
                unreachable!("route configuration readback only uses ShowNodeInfo")
            }
            async fn show_node_info(
                &self,
                _: BaseController,
                _: ShowNodeInfoRequest,
            ) -> easytier::proto::rpc_types::error::Result<ShowNodeInfoResponse> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let raw = self
                    .raw
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("Peer RPC unavailable"))?;
                Ok(ShowNodeInfoResponse {
                    node_info: Some(NodeInfo {
                        config: raw,
                        ..Default::default()
                    }),
                })
            }
        }
        let id = "11111111-1111-1111-1111-111111111111";
        for (has_raw_config, supports_patch) in [(false, false), (true, false), (false, true)] {
            for manual in [false, true] {
                let raw = format!(
                    "instance_id='{id}'\n{}",
                    if manual { "routes=[]" } else { "" }
                );
                let mut config: SessionConfigClient = Box::new(ConfigReader(GetConfigResponse {
                    config: Some(NetworkConfig {
                        enable_manual_routes: (supports_patch && manual).then_some(true),
                        ..config_with_port_forwards(Vec::new())
                    }),
                    toml_config: if has_raw_config {
                        raw.clone()
                    } else {
                        String::new()
                    },
                }));
                let calls = Arc::new(AtomicUsize::new(0));
                let mut peer: SessionPeerClient = Box::new(PeerReader {
                    raw: (!has_raw_config && !supports_patch).then_some(raw),
                    calls: calls.clone(),
                });
                let observed = get_runtime_config(&mut config, &mut peer, id, supports_patch)
                    .await
                    .unwrap();
                assert_eq!(observed.enable_manual_routes, manual.then_some(true));
                assert_eq!(
                    calls.load(Ordering::Relaxed),
                    usize::from(!has_raw_config && !supports_patch)
                );
            }
        }
        let mut config: SessionConfigClient = Box::new(ConfigReader(GetConfigResponse {
            config: Some(config_with_port_forwards(Vec::new())),
            ..Default::default()
        }));
        let mut peer: SessionPeerClient = Box::new(PeerReader {
            raw: None,
            calls: Arc::new(AtomicUsize::new(0)),
        });
        assert!(
            get_runtime_config(&mut config, &mut peer, id, false)
                .await
                .is_err()
        );
        let mut desired = config_with_port_forwards(vec![port_forward(8000, 80)]);
        desired.port_forwards[0].bind_ip = "[fe80::1%2]".into();
        let mut reported = desired.clone();
        reported.port_forwards[0].bind_ip = "fe80::1".into();
        let mut reader: SessionConfigClient = Box::new(ConfigReader(GetConfigResponse {
            config: Some(reported),
            toml_config: desired.gen_config().unwrap().dump(),
        }));
        let observed = get_runtime_config(&mut reader, &mut peer, id, true)
            .await
            .unwrap();
        ensure_runtime_config_converged(&observed, &desired, false, true).unwrap();
    }

    #[test]
    fn runtime_patch_rejects_routes_change() {
        let mut current = config_with_port_forwards(Vec::new());
        current.enable_manual_routes = Some(true);
        current.routes = vec!["10.1.0.0/16".to_string(), "10.2.0.0/16".to_string()];
        let mut desired = config_with_port_forwards(Vec::new());
        desired.enable_manual_routes = Some(true);
        desired.routes = vec!["10.2.0.0/16".to_string(), "10.3.0.0/16".to_string()];

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_replaces_proxy_networks() {
        let mut current = config_with_port_forwards(Vec::new());
        current.proxy_cidrs = vec![
            "10.1.0.0/16".to_string(),
            "10.2.0.0/16->10.20.0.0/16".to_string(),
        ];
        let mut desired = config_with_port_forwards(Vec::new());
        desired.proxy_cidrs = vec![
            "10.2.0.0/16->10.21.0.0/16".to_string(),
            "10.3.0.0/16".to_string(),
        ];

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.proxy_networks.len(), 3);
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[0]),
            (
                ConfigPatchAction::Clear as i32,
                "10.2.0.0/16".to_string(),
                None
            )
        );
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[1]),
            (
                ConfigPatchAction::Add as i32,
                "10.2.0.0/16".to_string(),
                Some("10.21.0.0/16".to_string())
            )
        );
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[2]),
            (
                ConfigPatchAction::Add as i32,
                "10.3.0.0/16".to_string(),
                None
            )
        );
    }

    #[test]
    fn runtime_patch_replaces_proxy_networks_with_same_source_cidr() {
        let mut current = config_with_port_forwards(Vec::new());
        current.proxy_cidrs = vec![
            "10.1.2.0/24".to_string(),
            "10.1.2.0/24->10.1.3.0/24".to_string(),
        ];
        let mut desired = config_with_port_forwards(Vec::new());
        desired.proxy_cidrs = vec!["10.1.2.0/24->10.1.3.0/24".to_string()];

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.proxy_networks.len(), 2);
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[0]),
            (
                ConfigPatchAction::Clear as i32,
                "10.1.2.0/24".to_string(),
                None
            )
        );
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[1]),
            (
                ConfigPatchAction::Add as i32,
                "10.1.2.0/24".to_string(),
                Some("10.1.3.0/24".to_string())
            )
        );
    }

    #[test]
    fn runtime_patch_rejects_proxy_network_empty_to_nonempty() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.proxy_cidrs = vec!["10.1.2.0/24".to_string()];

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_clears_proxy_networks_with_legacy_compatible_cidr() {
        let mut current = config_with_port_forwards(Vec::new());
        current.proxy_cidrs = vec!["10.1.2.0/24".to_string()];
        let desired = config_with_port_forwards(Vec::new());

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.proxy_networks.len(), 1);
        assert_eq!(
            patch_proxy_network(&patch.proxy_networks[0]),
            (
                ConfigPatchAction::Clear as i32,
                "10.1.2.0/24".to_string(),
                None
            )
        );
    }

    #[test]
    fn secure_instances_patch_derp_without_replacing_the_owner() {
        let mut plain = config_with_port_forwards(Vec::new());
        plain.network_secret = Some("web shared secret 12345678".into());
        let mut current = plain.clone();
        current.secure_mode = Some(easytier::proto::common::SecureModeConfig {
            enabled: true,
            ..Default::default()
        });
        let mut desired = current.clone();
        desired.enable_derp = Some(true);
        desired.derp_map_url = Some("https://example.org/map".into());
        assert!(
            web_source_runtime_patch(&plain, &desired, true, true)
                .unwrap()
                .is_none()
        );
        let patch = web_source_runtime_patch(&current, &desired, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(patch.enable_derp, Some(true));
        assert_eq!(patch.derp_map_url, desired.derp_map_url);
        let clear = web_source_runtime_patch(&desired, &current, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(clear.enable_derp, Some(false));
        assert_eq!(clear.derp_map_url.as_deref(), Some(""));
        ensure_runtime_config_converged(&desired, &desired, false, true).unwrap();
    }

    #[test]
    fn runtime_patch_updates_disable_relay_data() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.disable_relay_data = Some(true);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.disable_relay_data, Some(true));
    }

    #[test]
    fn runtime_patch_updates_peer_relay_preference_independently() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.prefer_peer_relay = Some(true);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.prefer_peer_relay, Some(true));
        assert_eq!(patch.disable_relay_data, None);
    }

    #[test]
    fn runtime_patch_still_rejects_unsupported_flag_change() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = current.clone();
        desired.no_tun = Some(true);

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_rejects_encryption_algorithm_change() {
        let current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        let mut desired = current.clone();
        desired.encryption_algorithm = Some("managed-test-algo".to_string());

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_rejects_data_compress_algo_change() {
        let current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        let mut desired = current.clone();
        desired.data_compress_algo = Some(CompressionAlgoPb::Zstd as i32);

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_rejects_credential_private_key_change() {
        let mut current = config_with_port_forwards(Vec::new());
        current.network_secret = None;
        current.secure_mode = Some(easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some("mUuD5fsIm/ftvgS4WBAYFMNLqWX3qT9rnm4PrnOqb9s=".to_string()),
            local_public_key: None,
        });
        let mut desired = current.clone();
        desired.secure_mode = Some(easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some("aEpz80FuYbaY4QLJizAIuIcK4TYsoSA9jHHCXCOQJoc=".to_string()),
            local_public_key: None,
        });

        let patch = web_source_runtime_patch(&current, &desired, false, true).expect("build patch");

        assert!(patch.is_none());
    }

    #[test]
    fn runtime_patch_ignores_generated_secure_key_when_network_secret_exists() {
        let mut current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        current.secure_mode = Some(easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: Some("mUuD5fsIm/ftvgS4WBAYFMNLqWX3qT9rnm4PrnOqb9s=".to_string()),
            local_public_key: Some("4x6L5dZjB8hsPO4f96Hyhi4xFealBu6i3BxRVBYR1Fc=".to_string()),
        });
        let mut desired =
            config_with_port_forwards(vec![port_forward(23000, 5174), port_forward(23007, 3389)]);
        desired.secure_mode = Some(easytier::proto::common::SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
        });

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.port_forwards.len(), 1);
        assert_eq!(
            patch_port(&patch.port_forwards[0]),
            (
                ConfigPatchAction::Add as i32,
                23007,
                3389,
                SocketType::Tcp as i32
            )
        );
    }

    #[test]
    fn runtime_patch_ignores_runtime_hostname_when_desired_omits_hostname() {
        let mut current = config_with_port_forwards(vec![port_forward(23000, 5174)]);
        current.hostname = Some("runtime-host".to_string());
        let desired =
            config_with_port_forwards(vec![port_forward(23000, 5174), port_forward(23007, 3389)]);

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.port_forwards.len(), 1);
        assert_eq!(
            patch_port(&patch.port_forwards[0]),
            (
                ConfigPatchAction::Add as i32,
                23007,
                3389,
                SocketType::Tcp as i32
            )
        );
    }

    #[test]
    fn runtime_reconcile_hot_patches_explicit_desired_hostname_change() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("desired-host".to_string());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");
        let RuntimeReconcileAction::Patch(patch) = action else {
            panic!("hostname-only change should use a hot patch");
        };

        assert_eq!(patch.hostname.as_deref(), Some("desired-host"));
    }

    #[test]
    fn runtime_convergence_accepts_hostname_only_readback_difference() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("device-host".to_string());

        ensure_runtime_config_converged(&current, &desired, true, true)
            .expect("hostname-only readback difference should be converged");
    }

    #[test]
    fn runtime_convergence_rejects_omitted_hostname_before_apply() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("device-host".to_string());

        let err = ensure_runtime_config_converged(&current, &desired, false, true)
            .expect_err("omitted hostname before apply should not converge");

        assert!(
            err.to_string()
                .contains("runtime config still needs patch after reconcile")
        );
    }

    #[test]
    fn runtime_convergence_rejects_explicit_wrong_hostname_after_apply() {
        let mut current = config_with_port_forwards(Vec::new());
        current.hostname = Some("wrong-host".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("device-host".to_string());

        let err = ensure_runtime_config_converged(&current, &desired, true, true)
            .expect_err("explicit wrong hostname should not converge");

        assert!(
            err.to_string()
                .contains("runtime config still needs patch after reconcile")
        );
    }

    #[test]
    fn runtime_patch_clears_explicit_desired_hostname() {
        let mut current = config_with_port_forwards(Vec::new());
        current.hostname = Some("runtime-host".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some(String::new());

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.hostname.as_deref(), Some(""));
    }

    #[test]
    fn runtime_patch_normalizes_missing_runtime_hostname_for_explicit_clear() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some(String::new());

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");

        assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
    }

    #[test]
    fn runtime_patch_skips_matching_explicit_hostname() {
        let mut current = config_with_port_forwards(Vec::new());
        current.hostname = Some("desired-host".to_string());
        let desired = current.clone();

        let action =
            prepare_web_source_runtime_reconcile_from_current(&current, desired, false, true)
                .expect("prepare reconcile");

        assert!(matches!(action, RuntimeReconcileAction::Unchanged(_)));
    }

    #[test]
    fn runtime_patch_uses_core_normalized_hostname() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("a".repeat(33));

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.hostname.as_deref(), Some("a".repeat(32).as_str()));
    }

    #[test]
    fn runtime_patch_removes_hostname_control_characters() {
        let current = config_with_port_forwards(Vec::new());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("node\u{7}-name".to_string());

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.hostname.as_deref(), Some("node-name"));
    }

    #[test]
    fn runtime_patch_normalizes_control_only_hostname_to_clear() {
        let mut current = config_with_port_forwards(Vec::new());
        current.hostname = Some("runtime-host".to_string());
        let mut desired = config_with_port_forwards(Vec::new());
        desired.hostname = Some("\u{7}\n".to_string());

        let patch = web_source_runtime_patch(&current, &desired, false, true)
            .expect("build patch")
            .expect("hot patch");

        assert_eq!(patch.hostname.as_deref(), Some(""));
    }
}

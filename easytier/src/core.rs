use crate::{
    ShellType,
    common::{
        config::{
            ConfigFileControl, ConfigLoader, ConsoleLoggerConfig, FileLoggerConfig,
            LoggingConfigLoader, NetworkIdentity, PeerConfig, PortForwardRule, TomlConfigLoader,
            VpnPortalClientConfig, VpnPortalConfig, add_proxy_network_to_config,
            load_config_from_file, load_toml_config_from_path,
            load_toml_config_from_str_with_source, parse_mapped_listener_urls,
        },
        constants::EASYTIER_VERSION,
        log,
    },
    instance::factory::{NativeInstanceManager, native_cli_instance_manager},
    proto::common::{CompressionAlgoPb, Flags, FlagsPatch, SecureModeConfig},
    remote_update::{PendingRestart, RemoteUpdateMode, RemoteUpdateOptions, RemoteUpdater},
    rpc_service::ApiRpcServer,
    utils::panic::setup_panic_handler,
    web_client,
};
use anyhow::Context;
use cidr::IpCidr;
use clap::{
    Arg, ArgMatches, CommandFactory, FromArgMatches, Parser, builder::TypedValueParser as _,
};
use easytier_core::config::{
    DhcpConfig, EncryptionAlgorithm, normalize_secure_mode_config, validate_derp_config,
};
use guarden::defer;
use prost_types::field_descriptor_proto::Type;
use rust_i18n::t;
use serde_json::{Value, json};
use std::str::FromStr;
use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, atomic::AtomicBool},
};
use strum::VariantArray;
use tokio::io::AsyncReadExt;

use crate::tunnel::IpScheme;
#[cfg(feature = "jemalloc-prof")]
use jemalloc_ctl::{Access as _, AsName as _, epoch, stats};
use serde::Serialize;

#[cfg(target_os = "windows")]
windows_service::define_windows_service!(ffi_service_main, win_service_main);

fn set_prof_active(_active: bool) {
    #[cfg(feature = "jemalloc-prof")]
    {
        const PROF_ACTIVE: &[u8] = b"prof.active\0";
        let name = PROF_ACTIVE.name();
        name.write(_active).expect("Should succeed to set prof");
    }
}

#[cfg(feature = "jemalloc-prof")]
fn get_dump_profile_path(cur_allocated: usize, suffix: &str) -> String {
    format!(
        "profile-{}-{}.{}",
        cur_allocated,
        chrono::Local::now().format("%Y-%m-%d-%H-%M-%S"),
        suffix
    )
}

fn dump_profile(_cur_allocated: usize) {
    #[cfg(feature = "jemalloc-prof")]
    {
        const PROF_DUMP: &[u8] = b"prof.dump\0";
        static mut PROF_DUMP_FILE_NAME: [u8; 128] = [0; 128];
        let file_name_str = get_dump_profile_path(_cur_allocated, "out");
        // copy file name to PROF_DUMP
        let file_name = file_name_str.as_bytes();
        let len = file_name.len();
        if len > 127 {
            panic!("file name too long");
        }
        unsafe {
            PROF_DUMP_FILE_NAME[..len].copy_from_slice(file_name);
            // set the last byte to 0
            PROF_DUMP_FILE_NAME[len] = 0;

            let name = PROF_DUMP.name();
            name.write(&PROF_DUMP_FILE_NAME[..len + 1])
                .expect("Should succeed to dump profile");
            println!("dump profile to: {}", file_name_str);
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "easytier-core", author, version = EASYTIER_VERSION , about, long_about = None)]
struct Cli {
    #[arg(
        short = 'w',
        long,
        env = "ET_CONFIG_SERVER",
        help = t!("core_clap.config_server").to_string()
    )]
    config_server: Option<String>,

    #[arg(
        long,
        env = "ET_MACHINE_ID",
        help = t!("core_clap.machine_id").to_string()
    )]
    machine_id: Option<String>,

    #[arg(
        long,
        env = "ET_STATE_DIR",
        help = t!("core_clap.state_dir").to_string()
    )]
    state_dir: Option<PathBuf>,

    #[arg(
        long,
        env = "ET_REMOTE_UPDATE",
        value_enum,
        default_value_t,
        help = t!("core_clap.remote_update").to_string()
    )]
    remote_update: RemoteUpdateMode,

    #[arg(
        short,
        long,
        env = "ET_CONFIG_FILE",
        value_delimiter = ',',
        help = t!("core_clap.config_file").to_string(),
        num_args = 1..,
    )]
    config_file: Option<Vec<PathBuf>>,

    #[arg(
        long,
        env = "ET_CONFIG_DIR",
        help = t!("core_clap.config_dir").to_string()
    )]
    config_dir: Option<PathBuf>,

    #[arg(
        long,
        env = "ET_SHARED_RUNTIME",
        help = t!("core_clap.shared_runtime").to_string()
    )]
    shared_runtime: bool,

    #[command(flatten)]
    network_options: NetworkOptions,

    #[command(flatten)]
    logging_options: LoggingOptions,

    #[command(flatten)]
    rpc_portal_options: RpcPortalOptions,

    #[clap(long, help = t!("core_clap.generate_completions").to_string())]
    gen_autocomplete: Option<ShellType>,

    #[clap(long, help = t!("core_clap.check_config").to_string())]
    check_config: bool,

    #[clap(long, help = t!("core_clap.daemon").to_string())]
    daemon: bool,

    #[clap(long, help = t!("core_clap.disable_env_parsing").to_string())]
    disable_env_parsing: bool,
}

#[derive(Parser, Debug, Default, PartialEq, Eq)]
struct NetworkOptions {
    /// Filled in from the flag arguments the schema implies.
    #[arg(skip)]
    flags: FlagsPatch,

    #[arg(
        long,
        env = "ET_NETWORK_NAME",
        help = t!("core_clap.network_name").to_string(),
    )]
    network_name: Option<String>,

    #[arg(
        long,
        env = "ET_NETWORK_SECRET",
        help = t!("core_clap.network_secret").to_string(),
    )]
    network_secret: Option<String>,

    #[arg(
        short,
        long,
        env = "ET_IPV4",
        help = t!("core_clap.ipv4").to_string()
    )]
    ipv4: Option<String>,

    #[arg(
        long = "derp-map",
        env = "ET_DERP_MAP",
        help = t!("core_clap.derp_map").to_string()
    )]
    derp_map: Option<String>,

    #[arg(
        long,
        env = "ET_IPV6",
        help = t!("core_clap.ipv6").to_string()
    )]
    ipv6: Option<String>,

    #[arg(
        long,
        env = "ET_IPV6_PUBLIC_ADDR_PROVIDER",
        help = t!("core_clap.ipv6_public_addr_provider").to_string(),
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    ipv6_public_addr_provider: Option<bool>,

    #[arg(
        long,
        env = "ET_IPV6_PUBLIC_ADDR_AUTO",
        help = t!("core_clap.ipv6_public_addr_auto").to_string(),
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    ipv6_public_addr_auto: Option<bool>,

    #[arg(
        long,
        env = "ET_IPV6_PUBLIC_ADDR_PREFIX",
        help = t!("core_clap.ipv6_public_addr_prefix").to_string()
    )]
    ipv6_public_addr_prefix: Option<String>,

    #[arg(
        short,
        long,
        env = "ET_DHCP",
        help = t!("core_clap.dhcp").to_string(),
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    dhcp: Option<DhcpConfig>,

    #[arg(
        long,
        env = "ET_DHCPV6",
        help = t!("core_clap.dhcpv6").to_string(),
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    dhcpv6: Option<DhcpConfig<cidr::Ipv6Cidr>>,

    #[arg(
        short,
        long,
        env = "ET_PEERS",
        value_delimiter = ',',
        help = t!("core_clap.peers").to_string(),
        num_args = 0..
    )]
    peers: Vec<String>,

    #[arg(
        short,
        long,
        env = "ET_EXTERNAL_NODE",
        help = t!("core_clap.external_node").to_string()
    )]
    external_node: Option<String>,

    #[arg(
        short = 'n',
        long,
        env = "ET_PROXY_NETWORKS",
        value_delimiter = ',',
        help = t!("core_clap.proxy_networks").to_string()
    )]
    proxy_networks: Vec<String>,

    #[arg(
        short,
        long,
        env = "ET_LISTENERS",
        value_delimiter = ',',
        help = t!("core_clap.listeners").to_string(),
        num_args = 0..
    )]
    listeners: Vec<String>,

    #[arg(
        long,
        env = "ET_MAPPED_LISTENERS",
        value_delimiter = ',',
        help = t!("core_clap.mapped_listeners").to_string(),
        num_args = 0..
    )]
    mapped_listeners: Vec<String>,

    #[arg(
        long,
        env = "ET_NO_LISTENER",
        help = t!("core_clap.no_listener").to_string(),
        default_value = "false",
    )]
    no_listener: bool,

    #[arg(
        long,
        env = "ET_HOSTNAME",
        help = t!("core_clap.hostname").to_string()
    )]
    hostname: Option<String>,

    #[arg(
        short = 'm',
        long,
        env = "ET_INSTANCE_NAME",
        help = t!("core_clap.instance_name").to_string(),
    )]
    instance_name: Option<String>,

    #[arg(
        long,
        env = "ET_VPN_PORTAL",
        help = t!("core_clap.vpn_portal").to_string()
    )]
    vpn_portal: Option<String>,

    #[arg(
        long,
        env = "ET_VPN_PORTAL_PRIVATE_KEY",
        help = t!("core_clap.vpn_portal_private_key").to_string()
    )]
    vpn_portal_private_key: Option<String>,

    #[arg(
        long = "vpn-portal-client",
        env = "ET_VPN_PORTAL_CLIENT",
        value_delimiter = ',',
        help = t!("core_clap.vpn_portal_client").to_string()
    )]
    vpn_portal_clients: Vec<String>,

    #[arg(
        long = "vpn-portal-client-group",
        env = "ET_VPN_PORTAL_CLIENT_GROUP",
        value_delimiter = ',',
        help = t!("core_clap.vpn_portal_client_group").to_string()
    )]
    vpn_portal_client_groups: Vec<String>,

    #[arg(
        long,
        env = "ET_EXIT_NODES",
        value_delimiter = ',',
        help = t!("core_clap.exit_nodes").to_string(),
        num_args = 0..
    )]
    exit_nodes: Vec<IpAddr>,

    #[arg(
        long,
        visible_alias = "routes",
        env = "ET_MANUAL_ROUTES",
        value_delimiter = ',',
        help = t!("core_clap.manual_routes").to_string(),
        num_args = 0..
    )]
    manual_routes: Option<Vec<String>>,

    #[cfg(feature = "socks5")]
    #[arg(
        long,
        env = "ET_SOCKS5",
        help = t!("core_clap.socks5").to_string()
    )]
    socks5: Option<u16>,

    #[arg(
        long,
        env = "ET_PORT_FORWARD",
        value_delimiter = ',',
        help = t!("core_clap.port_forward").to_string(),
        num_args = 1..
    )]
    port_forward: Vec<url::Url>,

    #[arg(
        long,
        value_delimiter = ',',
        help = t!("core_clap.tcp_whitelist").to_string(),
        num_args = 0..
    )]
    tcp_whitelist: Vec<String>,

    #[arg(
        long,
        value_delimiter = ',',
        help = t!("core_clap.udp_whitelist").to_string(),
        num_args = 0..
    )]
    udp_whitelist: Vec<String>,

    #[arg(
        long,
        env = "ET_STUN_SERVERS",
        value_delimiter = ',',
        help = t!("core_clap.stun_servers").to_string(),
        num_args = 0..
    )]
    stun_servers: Option<Vec<String>>,

    #[arg(
        long,
        env = "ET_STUN_SERVERS_V6",
        value_delimiter = ',',
        help = t!("core_clap.stun_servers_v6").to_string(),
        num_args = 0..
    )]
    stun_servers_v6: Option<Vec<String>>,

    #[arg(
        long,
        env = "ET_TCP_STUN_SERVERS",
        value_delimiter = ',',
        help = t!("core_clap.tcp_stun_servers").to_string(),
        num_args = 0..
    )]
    tcp_stun_servers: Option<Vec<String>>,

    #[arg(
        long,
        env = "ET_SECURE_MODE",
        help = t!("core_clap.secure_mode").to_string(),
        num_args = 0..=1,
        default_missing_value = "true"
    )]
    secure_mode: Option<bool>,

    #[arg(
        long,
        env = "ET_LOCAL_PRIVATE_KEY",
        help = t!("core_clap.local_private_key").to_string()
    )]
    local_private_key: Option<String>,

    #[arg(
        long,
        env = "ET_LOCAL_PUBLIC_KEY",
        help = t!("core_clap.local_public_key").to_string()
    )]
    local_public_key: Option<String>,

    #[arg(
        long,
        env = "ET_CREDENTIAL",
        help = t!("core_clap.credential").to_string()
    )]
    credential: Option<String>,

    #[arg(
        long,
        env = "ET_CREDENTIAL_FILE",
        help = t!("core_clap.credential_file").to_string()
    )]
    credential_file: Option<PathBuf>,

    #[arg(long, env = "ET_TLD_DNS_ZONE", hide = true)]
    tld_dns_zone: Option<String>,
}

#[derive(Parser, Debug)]
struct LoggingOptions {
    #[arg(
        long,
        env = "ET_CONSOLE_LOG_LEVEL",
        help = t!("core_clap.console_log_level").to_string()
    )]
    console_log_level: Option<String>,

    #[arg(
        long,
        env = "ET_FILE_LOG_LEVEL",
        help = t!("core_clap.file_log_level").to_string()
    )]
    file_log_level: Option<String>,

    #[arg(
        long,
        env = "ET_FILE_LOG_DIR",
        help = t!("core_clap.file_log_dir").to_string()
    )]
    file_log_dir: Option<String>,

    #[arg(
        long,
        env = "ET_FILE_LOG_SIZE",
        help = t!("core_clap.file_log_size_mb").to_string()
    )]
    file_log_size: Option<u64>,

    #[arg(
        long,
        env = "ET_FILE_LOG_COUNT",
        help = t!("core_clap.file_log_count").to_string()
    )]
    file_log_count: Option<usize>,
}

#[derive(Parser, Debug)]
struct RpcPortalOptions {
    #[arg(
        short,
        long,
        env = "ET_RPC_PORTAL",
        help = t!("core_clap.rpc_portal").to_string(),
    )]
    rpc_portal: Option<String>,

    #[arg(
        long,
        env = "ET_RPC_PORTAL_WHITELIST",
        value_delimiter = ',',
        help = t!("core_clap.rpc_portal_whitelist").to_string(),
    )]
    rpc_portal_whitelist: Option<Vec<IpCidr>>,
}

impl Cli {
    fn take_runtime_thread_count(&mut self) -> u32 {
        let count = self
            .network_options
            .flags
            .multi_thread_count
            .unwrap_or_else(|| {
                if self.shared_runtime {
                    std::thread::available_parallelism().map_or(1, |count| count.get() as u32)
                } else {
                    Flags::defaults().multi_thread_count
                }
            });
        if self.shared_runtime {
            // Process runtime options must not make instance configs read-only.
            self.network_options.flags.multi_thread = None;
            self.network_options.flags.multi_thread_count = None;
        }
        count
    }

    fn gen_listeners(addr: SocketAddr) -> anyhow::Result<Vec<String>> {
        IpScheme::VARIANTS
            .iter()
            .map(|proto| {
                let mut addr = addr;
                if addr.port() != 0 {
                    let offset = proto.port_offset();
                    let port = addr.port().checked_add(offset).with_context(|| {
                        format!("listener port overflow for {proto} at {addr} (offset {offset})")
                    })?;
                    addr.set_port(port);
                }
                Ok(format!("{}://{}", proto, addr))
            })
            .collect()
    }

    fn parse_listeners(no_listener: bool, listeners: Vec<String>) -> anyhow::Result<Vec<String>> {
        if no_listener || listeners.is_empty() {
            return Ok(vec![]);
        }

        let mut parsed = vec![];

        for l in listeners.into_iter() {
            if let Ok(port) = l.parse::<u16>() {
                parsed.extend(Self::gen_listeners(SocketAddr::new(
                    "0.0.0.0".parse()?,
                    port,
                ))?);
                continue;
            }

            if let Ok(ip) = l.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
                parsed.extend(Self::gen_listeners(SocketAddr::new(ip, 11010))?);
                continue;
            }

            if let Ok(addr) = l.parse::<SocketAddr>() {
                parsed.extend(Self::gen_listeners(addr)?);
                continue;
            }

            let (scheme, rest) = l.split_once(':').unwrap_or((&l, ""));
            let Ok(scheme) = scheme.parse::<IpScheme>() else {
                anyhow::bail!("invalid listener: {}", l);
            };

            if rest.is_empty() {
                parsed.push(format!(
                    "{}://0.0.0.0:{}",
                    scheme,
                    11010 + scheme.port_offset()
                ));
                continue;
            }

            if let Ok(port) = rest.parse::<u16>() {
                parsed.push(format!("{}://0.0.0.0:{}", scheme, port));
                continue;
            }

            if !l.parse::<url::Url>()?.has_authority() {
                anyhow::bail!("invalid listener: {}", l);
            }
            parsed.push(l);
        }

        Ok(parsed)
    }
}

impl NetworkOptions {
    async fn expand_derp_map(&mut self) -> anyhow::Result<()> {
        let Some(source) = self.derp_map.take() else {
            return Ok(());
        };
        self.peers.extend(
            crate::derp_map::load(&source)
                .await?
                .into_iter()
                .map(|peer| peer.to_string()),
        );
        Ok(())
    }

    fn parse_vpn_portal_listener(value: &str) -> anyhow::Result<SocketAddr> {
        let url: url::Url = value
            .parse()
            .with_context(|| format!("failed to parse vpn portal url: {value}"))?;
        if url.scheme() != "wg" {
            anyhow::bail!("vpn portal URL must use the wg scheme: {value}");
        }
        if !url.path().is_empty() {
            anyhow::bail!(
                "legacy VPN portal CIDR paths are no longer supported; use wg://host:port and configure --vpn-portal-client NAME=CIDR"
            );
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            anyhow::bail!("vpn portal URL must have the form wg://host:port");
        }

        let host: IpAddr = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("vpn portal url missing host"))?
            .parse()
            .with_context(|| "vpn portal listener host must be an IP address")?;
        let port = url
            .port()
            .ok_or_else(|| anyhow::anyhow!("vpn portal url missing port"))?;
        Ok(SocketAddr::new(host, port))
    }

    fn parse_vpn_portal_clients(&self) -> anyhow::Result<Vec<VpnPortalClientConfig>> {
        let mut clients = self
            .vpn_portal_clients
            .iter()
            .map(|value| {
                let (name, virtual_ip) = value.split_once('=').ok_or_else(|| {
                    anyhow::anyhow!("invalid vpn portal client {value:?}; expected NAME=CIDR")
                })?;
                if name.is_empty() {
                    anyhow::bail!("vpn portal client name cannot be empty");
                }
                if !virtual_ip.contains('/') {
                    anyhow::bail!(
                        "invalid vpn portal client {value:?}; expected NAME=CIDR, for example alice=10.144.0.5/16"
                    );
                }
                Ok(VpnPortalClientConfig {
                    name: name.to_owned(),
                    virtual_ip: virtual_ip.parse().with_context(|| {
                        format!("invalid virtual CIDR for vpn portal client {name}: {virtual_ip}")
                    })?,
                    groups: Vec::new(),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        for value in &self.vpn_portal_client_groups {
            let (name, group) = value.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("invalid vpn portal client group {value:?}; expected NAME=GROUP")
            })?;
            if name.is_empty() || group.is_empty() {
                anyhow::bail!("vpn portal client group name and group cannot be empty");
            }
            let client = clients
                .iter_mut()
                .find(|client| client.name == name)
                .ok_or_else(|| {
                    anyhow::anyhow!("vpn portal client group references unknown CLI client: {name}")
                })?;
            client.groups.push(group.to_owned());
        }

        Ok(clients)
    }

    fn can_merge(
        &self,
        cfg: &TomlConfigLoader,
        source: ConfigFileSource,
        explicit_config_file_count: usize,
        config_dir_file_count: usize,
    ) -> bool {
        if (*self) == NetworkOptions::default() {
            return false;
        }

        if source == ConfigFileSource::CliConfigFile
            && explicit_config_file_count == 1
            && config_dir_file_count == 0
        {
            return true;
        }

        let Some(network_name) = &self.network_name else {
            return false;
        };

        if source == ConfigFileSource::ConfigDir {
            return cfg.get_network_identity().network_name == *network_name;
        }

        cfg.get_network_identity().network_name == *network_name
    }

    fn merge_into(&self, cfg: &TomlConfigLoader) -> anyhow::Result<()> {
        if self.hostname.is_some() {
            cfg.set_hostname(self.hostname.clone());
        }

        let old_ns = cfg.get_network_identity();
        let network_name = self
            .network_name
            .clone()
            .unwrap_or_else(|| old_ns.network_name.clone());

        if self.credential.is_some() {
            // Credential mode: no network_secret, authenticate via credential keypair
            cfg.set_network_identity(NetworkIdentity::new_credential(network_name));
        } else if let Some(network_secret) = &self.network_secret {
            cfg.set_network_identity(NetworkIdentity::new(network_name, network_secret.clone()));
        } else if let Some(network_secret) = old_ns.network_secret {
            cfg.set_network_identity(NetworkIdentity::new(network_name, network_secret));
        } else {
            cfg.set_network_identity(NetworkIdentity::new_credential(network_name));
        }

        if let Some(dhcp) = self.dhcp {
            cfg.set_dhcp_config(dhcp);
        }
        if let Some(dhcp) = self.dhcpv6 {
            cfg.set_dhcpv6_config(dhcp);
        }

        if let Some(ipv4) = &self.ipv4 {
            cfg.set_ipv4(Some(ipv4.parse().with_context(|| {
                format!("failed to parse ipv4 address: {}", ipv4)
            })?))
        }

        if let Some(ipv6) = &self.ipv6 {
            cfg.set_ipv6(Some(ipv6.parse().with_context(|| {
                format!("failed to parse ipv6 address: {}", ipv6)
            })?))
        }

        if let Some(enabled) = self.ipv6_public_addr_provider {
            cfg.set_ipv6_public_addr_provider(enabled);
        }

        if let Some(enabled) = self.ipv6_public_addr_auto {
            cfg.set_ipv6_public_addr_auto(enabled);
        }

        if let Some(prefix) = &self.ipv6_public_addr_prefix {
            cfg.set_ipv6_public_addr_prefix(Some(prefix.parse().with_context(|| {
                format!("failed to parse ipv6 public address prefix: {}", prefix)
            })?));
        }

        if !self.peers.is_empty() {
            let mut peers = cfg.get_peers();
            peers.reserve(peers.len() + self.peers.len());
            for p in &self.peers {
                peers.push(PeerConfig {
                    uri: p
                        .parse()
                        .with_context(|| format!("failed to parse peer uri: {}", p))?,
                    peer_public_key: None,
                });
            }
            cfg.set_peers(peers);
        }

        if self.no_listener || !self.listeners.is_empty() {
            cfg.set_listeners(
                Cli::parse_listeners(self.no_listener, self.listeners.clone())
                    .with_context(|| format!("failed to parse listeners: {:?}", self.listeners))?
                    .into_iter()
                    .map(|s| s.parse().unwrap())
                    .collect(),
            );
        } else if cfg.get_listeners().is_none() {
            cfg.set_listeners(
                Cli::parse_listeners(false, vec!["11010".to_string()])?
                    .into_iter()
                    .map(|s| s.parse().unwrap())
                    .collect(),
            );
        }

        if !self.mapped_listeners.is_empty() {
            cfg.set_mapped_listeners(Some(parse_mapped_listener_urls(&self.mapped_listeners)?));
        }

        for n in self.proxy_networks.iter() {
            add_proxy_network_to_config(n, cfg)?;
        }

        if let Some(external_nodes) = self.external_node.as_ref() {
            let mut old_peers = cfg.get_peers();
            old_peers.push(PeerConfig {
                uri: external_nodes.parse().with_context(|| {
                    format!("failed to parse external node uri: {}", external_nodes)
                })?,
                peer_public_key: None,
            });
            cfg.set_peers(old_peers);
        }

        if let Some(inst_name) = &self.instance_name {
            cfg.set_inst_name(inst_name.clone());
        }

        let has_vpn_portal_overrides = self.vpn_portal.is_some()
            || self.vpn_portal_private_key.is_some()
            || !self.vpn_portal_clients.is_empty()
            || !self.vpn_portal_client_groups.is_empty();
        if has_vpn_portal_overrides {
            if self.vpn_portal_clients.is_empty() && !self.vpn_portal_client_groups.is_empty() {
                anyhow::bail!(
                    "--vpn-portal-client-group requires at least one --vpn-portal-client"
                );
            }

            let existing = cfg.get_vpn_portal_config();
            let wireguard_listen = match self.vpn_portal.as_deref() {
                Some(value) => Self::parse_vpn_portal_listener(value)?,
                None => existing
                    .as_ref()
                    .map(|portal| portal.wireguard_listen)
                    .ok_or_else(|| {
                        anyhow::anyhow!("--vpn-portal is required when no vpn_portal_config exists")
                    })?,
            };
            let wireguard_private_key = self
                .vpn_portal_private_key
                .clone()
                .or_else(|| existing.as_ref()?.wireguard_private_key.clone());
            let enabled = if self.vpn_portal.is_some() {
                Some(true)
            } else {
                existing.as_ref().and_then(|portal| portal.enabled)
            };
            let clients = if self.vpn_portal_clients.is_empty() {
                existing.map_or_else(Vec::new, |portal| portal.clients)
            } else {
                self.parse_vpn_portal_clients()?
            };

            cfg.set_vpn_portal_config(VpnPortalConfig {
                enabled,
                wireguard_listen,
                wireguard_private_key,
                clients,
            });
        }

        if let Some(manual_routes) = self.manual_routes.as_ref() {
            let mut routes = Vec::<cidr::Ipv4Cidr>::with_capacity(manual_routes.len());
            for r in manual_routes {
                routes.push(
                    r.parse()
                        .with_context(|| format!("failed to parse route: {}", r))?,
                );
            }
            cfg.set_routes(Some(routes));
        }

        #[cfg(feature = "socks5")]
        if let Some(socks5_proxy) = self.socks5 {
            cfg.set_socks5_portal(Some(
                format!("socks5://0.0.0.0:{}", socks5_proxy)
                    .parse()
                    .unwrap(),
            ));
        }

        for port_forward in self.port_forward.iter() {
            let invalid = |reason: &str| {
                anyhow::anyhow!(
                    "invalid port forward {port_forward}: {reason}, example: udp://0.0.0.0:12345/10.126.126.1:12345"
                )
            };

            let bind_addr = format!(
                "{}:{}",
                port_forward
                    .host_str()
                    .ok_or_else(|| invalid("local bind host is missing"))?,
                port_forward
                    .port()
                    .ok_or_else(|| invalid("local bind port is missing"))?
            )
            .parse()
            .map_err(|_| invalid("failed to parse local bind addr"))?;

            let dst_addr = port_forward
                .path_segments()
                .and_then(|mut segments| segments.next())
                .ok_or_else(|| invalid("remote destination addr is missing"))?
                .parse()
                .map_err(|_| invalid("failed to parse remote destination addr"))?;

            let port_forward_item = PortForwardRule {
                bind_addr,
                dst_addr,
                proto: port_forward.scheme().to_string(),
            }
            .into();

            let mut old = cfg.get_port_forwards();
            old.push(port_forward_item);
            cfg.set_port_forwards(old);
        }

        if let Some(ref credential_file) = self.credential_file {
            cfg.set_credential_file(Some(credential_file.clone()));
        }

        let mut flags = self.flags.clone();
        #[allow(deprecated)]
        if flags.tld_dns_zone.is_none() {
            flags.tld_dns_zone = self.tld_dns_zone.clone();
        }
        cfg.patch_flags(flags);
        let has_derp_peer = cfg
            .get_peers()
            .iter()
            .any(|peer| peer.uri.scheme() == "derp");
        if has_derp_peer {
            anyhow::ensure!(
                self.credential.is_none(),
                "DERP does not support --credential"
            );
            anyhow::ensure!(
                self.secure_mode != Some(false),
                "DERP cannot be used with --secure-mode=false"
            );
        }

        if let Some(ref credential_secret) = self.credential {
            // --credential implies --secure-mode and sets the credential private key
            let c = SecureModeConfig {
                enabled: true,
                local_private_key: Some(credential_secret.clone()),
                local_public_key: None,
            };
            cfg.set_secure_mode(Some(normalize_secure_mode_config(c)?));
        } else if self.secure_mode == Some(true)
            || (has_derp_peer
                && (self.local_private_key.is_some() || self.local_public_key.is_some())
                && cfg.get_secure_mode().is_none_or(|mode| mode.enabled))
        {
            // CLI key options replace the file's [secure_mode] keypair as a unit;
            // without them the keys already loaded from the config file win.
            let cli_private_key = self.local_private_key.clone().filter(|k| !k.is_empty());
            let cli_public_key = self.local_public_key.clone().filter(|k| !k.is_empty());
            let (local_private_key, local_public_key) =
                if cli_private_key.is_some() || cli_public_key.is_some() {
                    (cli_private_key, cli_public_key)
                } else {
                    cfg.get_secure_mode()
                        .map_or((None, None), |c| (c.local_private_key, c.local_public_key))
                };
            let c = SecureModeConfig {
                enabled: true,
                local_private_key,
                local_public_key,
            };
            cfg.set_secure_mode(Some(normalize_secure_mode_config(c)?));
        }

        validate_derp_config(cfg)?;
        #[cfg(not(feature = "tun"))]
        cfg.patch_flags(FlagsPatch {
            no_tun: Some(true),
            ..Default::default()
        });

        if !self.exit_nodes.is_empty() {
            cfg.set_exit_nodes(self.exit_nodes.clone());
        }

        let mut old_tcp_whitelist = cfg.get_tcp_whitelist();
        old_tcp_whitelist.extend(self.tcp_whitelist.clone());
        cfg.set_tcp_whitelist(old_tcp_whitelist);

        let mut old_udp_whitelist = cfg.get_udp_whitelist();
        old_udp_whitelist.extend(self.udp_whitelist.clone());
        cfg.set_udp_whitelist(old_udp_whitelist);

        if let Some(stun_servers) = &self.stun_servers {
            if stun_servers.is_empty() {
                cfg.set_stun_servers(Some(Vec::new()));
            } else {
                let mut old_stun_servers = cfg.get_stun_servers().unwrap_or_default();
                old_stun_servers.extend(stun_servers.iter().cloned());
                cfg.set_stun_servers(Some(old_stun_servers));
            }
        }

        if let Some(stun_servers_v6) = &self.stun_servers_v6 {
            if stun_servers_v6.is_empty() {
                cfg.set_stun_servers_v6(Some(Vec::new()));
            } else {
                let mut old_stun_servers_v6 = cfg.get_stun_servers_v6().unwrap_or_default();
                old_stun_servers_v6.extend(stun_servers_v6.iter().cloned());
                cfg.set_stun_servers_v6(Some(old_stun_servers_v6));
            }
        }

        if let Some(tcp_stun_servers) = &self.tcp_stun_servers {
            if tcp_stun_servers.is_empty() {
                cfg.set_tcp_stun_servers(Some(Vec::new()));
            } else {
                let mut old_tcp_stun_servers = cfg.get_tcp_stun_servers().unwrap_or_default();
                old_tcp_stun_servers.extend(tcp_stun_servers.iter().cloned());
                cfg.set_tcp_stun_servers(Some(old_tcp_stun_servers));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFileSource {
    CliConfigFile,
    ConfigDir,
}

impl LoggingConfigLoader for &LoggingOptions {
    fn get_console_logger_config(&self) -> ConsoleLoggerConfig {
        ConsoleLoggerConfig {
            level: self.console_log_level.clone(),
        }
    }

    fn get_file_logger_config(&self) -> FileLoggerConfig {
        FileLoggerConfig {
            level: self.file_log_level.clone(),
            dir: self.file_log_dir.clone(),
            file: None,
            size_mb: self.file_log_size,
            count: self.file_log_count,
        }
    }
}

#[cfg(target_os = "windows")]
fn win_service_set_work_dir(service_name: &std::ffi::OsString) -> anyhow::Result<()> {
    use crate::common::constants::WIN_SERVICE_WORK_DIR_REG_KEY;
    use winreg::{RegKey, enums::*};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(WIN_SERVICE_WORK_DIR_REG_KEY, KEY_READ)?;
    let dir_pat_str = key.get_value::<std::ffi::OsString, _>(service_name)?;
    let dir_path = std::fs::canonicalize(dir_pat_str)?;

    std::env::set_current_dir(dir_path)?;

    Ok(())
}

#[cfg(target_os = "windows")]
fn win_service_event_loop(
    stop_notify: std::sync::Arc<tokio::sync::Notify>,
    service_name: std::ffi::OsString,
    cli: Cli,
    status_handle: windows_service::service_control_handler::ServiceStatusHandle,
) {
    use std::time::Duration;
    use tokio::runtime::Runtime;
    use windows_service::service::*;

    let normal_status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    let error_status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::ServiceSpecific(1u32),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };

    std::thread::spawn(move || {
        let rt = Runtime::new().unwrap();
        rt.block_on(async move {
            match run_main(cli, Some(stop_notify), Some(service_name)).await {
                Ok(None) => {
                    status_handle.set_service_status(normal_status).unwrap();
                    std::process::exit(0);
                }
                Ok(Some(_)) => {
                    // The SCM starts the updated program as a failure action.
                    status_handle.set_service_status(error_status).unwrap();
                    std::process::exit(1);
                }
                Err(error) => {
                    status_handle.set_service_status(error_status).unwrap();
                    log::error!(?error);
                    // exit with non-zero code so the SCM treats this as
                    // a non-crash failure and applies the configured
                    // failure actions; staying alive would leave a
                    // zombie process until the SCM force-kills it.
                    std::process::exit(1);
                }
            }
        });
    });
}

fn flags_from(matches: &ArgMatches) -> Result<FlagsPatch, clap::Error> {
    let mut given = Flags::flags()
        .iter()
        .filter_map(|field| {
            let name = field.name();
            let value = if let Ok(Some(values)) = matches.try_get_many::<String>(name) {
                json!(values.map(|s| s.as_str()).collect::<Vec<_>>().join(" "))
            } else if let Ok(Some(value)) = matches.try_get_one::<Value>(name) {
                value.clone()
            } else {
                return None;
            };
            Some((name.to_owned(), value))
        })
        .collect::<serde_json::Map<_, _>>();
    if let Some(value) = matches.get_one::<Value>("disable_encryption") {
        given.insert("enable_encryption".to_owned(), value.clone());
    }
    serde_json::from_value(Value::Object(given)).map_err(|error| {
        clap::Error::raw(
            clap::error::ErrorKind::ValueValidation,
            format!("{error:#}"),
        )
    })
}

fn cli_command() -> clap::Command {
    fn arg(flag: &str, spelling: &str) -> Arg {
        let name = spelling.to_uppercase();
        Arg::new(flag.to_owned())
            .long(spelling.replace('_', "-"))
            .env(format!("ET_{name}"))
            .value_name(name)
            .help(t!(format!("core_clap.{spelling}")).to_string())
    }

    fn parsed<T: FromStr + Serialize>(value: &str) -> Result<Value, T::Err> {
        value.parse::<T>().map(|value| json!(value))
    }

    let parser = clap::builder::BoolishValueParser::new();
    let boolish = parser.map(|v| json!(v));
    let negated = parser.map(|v| json!(!v));

    let command = Cli::command().arg(
        arg("disable_encryption", "disable_encryption")
            .short('u')
            .conflicts_with("enable_encryption")
            .num_args(0..=1)
            .default_missing_value("true")
            .value_parser(negated.clone()),
    );
    command.args(Flags::flags().iter().map(|field| {
        let name = field.name();
        match name {
            "enable_ipv6" => arg(name, "disable_ipv6")
                .num_args(0..=1)
                .default_missing_value("true")
                .value_parser(negated.clone()),
            // The command line names the algorithm instead of spelling the field.
            // The values are the schema's own, which the patch reads.
            "data_compress_algo" => {
                arg(name, "compression").value_parser(parsed::<CompressionAlgoPb>)
            }
            "encryption_algorithm" => arg(name, name).value_parser(parsed::<EncryptionAlgorithm>),
            "mtu" => arg(name, name).value_parser(parsed::<u16>),
            "relay_network_whitelist" => arg(name, name)
                .value_delimiter(',')
                .num_args(0..)
                .action(clap::ArgAction::Append),
            _ => {
                let arg = arg(name, name);
                match field.r#type() {
                    // A boolean flag can be given bare, and bare means enabled.
                    Type::Bool => arg
                        .num_args(0..=1)
                        .default_missing_value("true")
                        .value_parser(boolish.clone()),
                    Type::Uint32 => arg.value_parser(parsed::<u32>),
                    Type::Uint64 => arg.value_parser(parsed::<u64>),
                    // An enum flag takes the name the schema spells, and the patch's
                    // own serde rejects anything the enum does not declare.
                    Type::String | Type::Enum => arg.value_parser(parsed::<String>),
                    other => panic!("{name}: no command line for {other:?}"),
                }
            }
        }
    }))
}

fn parse_cli() -> Cli {
    let matches = cli_command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    cli.network_options.flags = flags_from(&matches).unwrap_or_else(|error| error.exit());
    // for --stun-servers="", we want vec![], but clap will give vec![""], hack for that
    if let Some(stun_servers) = &mut cli.network_options.stun_servers {
        stun_servers.retain(|s| !s.trim().is_empty());
    }
    if let Some(stun_servers_v6) = &mut cli.network_options.stun_servers_v6 {
        stun_servers_v6.retain(|s| !s.trim().is_empty());
    }
    if let Some(tcp_stun_servers) = &mut cli.network_options.tcp_stun_servers {
        tcp_stun_servers.retain(|s| !s.trim().is_empty());
    }
    cli
}

#[cfg(target_os = "windows")]
fn win_service_main(arg: Vec<std::ffi::OsString>) {
    use std::{
        sync::{Arc, OnceLock},
        time::Duration,
    };
    use tokio::sync::Notify;
    use windows_service::{service::*, service_control_handler::*};

    _ = win_service_set_work_dir(&arg[0]);

    let cli = parse_cli();

    let stop_notify_send = Arc::new(Notify::new());
    let stop_notify_recv = Arc::clone(&stop_notify_send);
    let status_handle = Arc::new(OnceLock::<ServiceStatusHandle>::new());
    let stop_status_handle = Arc::clone(&status_handle);
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop => {
                // Stop accepting controls before returning: windows-service
                // releases this handler after STOP, while cleanup continues.
                stop_status_handle
                    .get()
                    .expect("service status handle not initialized")
                    .set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::StopPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::Win32(0),
                        checkpoint: 1,
                        wait_hint: Duration::from_secs(30),
                        process_id: None,
                    })
                    .expect("set service stop pending fail");
                stop_notify_send.notify_one();
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let registered = register(String::new(), event_handler).expect("register service fail");
    status_handle.set(registered).unwrap();
    let next_status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    registered
        .set_service_status(next_status)
        .expect("set service status fail");

    win_service_event_loop(stop_notify_recv, arg[0].clone(), cli, registered);
}

/// How long stopping may take before an installed update starts regardless.
const UPDATE_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs until something asks the core to stop. Returns the way to start the new
/// version if that was an update.
async fn run_main(
    mut cli: Cli,
    stop_notify: Option<Arc<tokio::sync::Notify>>,
    service_name: Option<std::ffi::OsString>,
) -> anyhow::Result<Option<PendingRestart>> {
    defer!(dump_profile(0););
    log::init_with_default_console_targets(
        &cli.logging_options,
        true,
        &["CORE", "easytier_core::instance::manager"],
    )?;

    #[cfg(target_os = "linux")]
    if let Err(error) = crate::instance::dns_server::recover_system_dns_at_startup() {
        log::warn!(category: "DNS", ?error, "Could not restore system DNS before startup");
    }

    let manager = Arc::new(
        native_cli_instance_manager(cli.shared_runtime, cli.take_runtime_thread_count())?
            .with_config_path(cli.config_dir.clone()),
    );
    let result = run_with_manager(cli, manager.clone(), stop_notify, service_name).await;
    let stop = async {
        // DNS restoration needs the instance runtime and its interface to remain
        // alive until the existing asynchronous stop path has finished.
        #[cfg(target_os = "linux")]
        let _mutation = manager.mutation_lock().lock_owned().await;
        let stopped = manager.retain_network_instances(&[]).await;
        #[cfg(target_os = "linux")]
        manager.wait().await;
        stopped
    };
    let restart = match result {
        Ok(Some(restart)) => restart,
        result => {
            let stopped = stop.await;
            result?;
            stopped?;
            return Ok(None);
        }
    };
    // Nobody may be around to help if the device stays offline now.
    match tokio::time::timeout(UPDATE_STOP_TIMEOUT, stop).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => log::warn!(?error, "failed to stop cleanly before the update restart"),
        Err(_) => log::warn!("timed out stopping before the update restart"),
    }
    Ok(Some(restart))
}

async fn run_with_manager(
    mut cli: Cli,
    manager: Arc<NativeInstanceManager>,
    stop_notify: Option<Arc<tokio::sync::Notify>>,
    service_name: Option<std::ffi::OsString>,
) -> anyhow::Result<Option<PendingRestart>> {
    cli.network_options.expand_derp_map().await?;

    let _rpc_server = ApiRpcServer::new(
        cli.rpc_portal_options.rpc_portal,
        cli.rpc_portal_options.rpc_portal_whitelist,
        manager.clone(),
    )?
    .serve()
    .await?;

    let mut update_installed = None;
    let _web_client = if let Some(config_server_url_s) = cli.config_server.as_ref() {
        let (updater, installed) = RemoteUpdater::new(RemoteUpdateOptions {
            mode: cli.remote_update,
            config_from_stdin: cli
                .config_file
                .iter()
                .flatten()
                .any(|path| path.as_os_str() == "-"),
            service_name,
        });
        update_installed = Some(installed);
        let wc = web_client::run_updatable_web_client(
            config_server_url_s,
            crate::common::MachineIdOptions {
                explicit_machine_id: cli.machine_id.clone(),
                state_dir: cli.state_dir.clone(),
            },
            cli.network_options.hostname.clone(),
            cli.network_options.secure_mode.unwrap_or(false),
            manager.clone(),
            Arc::new(updater),
        )
        .await
        .inspect(|_| {
            log::info!(
                server = config_server_url_s,
                "Web client started successfully...",
            );

            log::info!("Official config website: https://easytier.cn/web");
        })?;

        Some(wc)
    } else {
        None
    };

    let _daemon_guard = if cli.daemon {
        Some(manager.register_daemon())
    } else {
        None
    };

    let explicit_config_file_count = cli.config_file.as_ref().map_or(0, |files| files.len());
    let mut config_dir_file_count = 0;
    let mut config_files = if let Some(v) = cli.config_file {
        v.iter()
            .cloned()
            .map(|path| (path, ConfigFileSource::CliConfigFile))
            .collect()
    } else {
        vec![]
    };
    if let Some(config_dir) = cli.config_dir.as_ref() {
        if !config_dir.is_dir() {
            anyhow::bail!("config_dir {} is not a directory", config_dir.display());
        }

        for entry in std::fs::read_dir(config_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension() else {
                continue;
            };
            if ext != "toml" {
                continue;
            }
            config_dir_file_count += 1;
            config_files.push((path, ConfigFileSource::ConfigDir));
        }
    }
    let config_file_count = config_files.len();
    let mut crate_cli_network = {
        if cli.daemon {
            false
        } else if config_file_count == 0 && cli.config_server.is_none() {
            true
        } else {
            cli.network_options.network_name.is_some()
        }
    };
    for (config_file, source) in config_files {
        let (cfg, mut control) = load_config_from_file(
            &config_file,
            cli.config_dir.as_ref(),
            cli.disable_env_parsing,
        )
        .await?;

        if cli.network_options.can_merge(
            &cfg,
            source,
            explicit_config_file_count,
            config_dir_file_count,
        ) {
            cli.network_options
                .merge_into(&cfg)
                .with_context(|| format!("failed to merge config from cli: {:?}", config_file))?;
            crate_cli_network = false;
            control.set_read_only(true);
            control.set_no_delete(true);
        }

        log::info!(
            "\
            Starting easytier from config file {:?}({:?}) with config:\n\
            ############### TOML ###############\n\
            {}\n\
            -----------------------------------\n\
            ",
            config_file,
            control.permission,
            cfg.dump_redacted()
        );
        manager.run_network_instance(cfg, control)?;
    }

    if crate_cli_network {
        let cfg = TomlConfigLoader::default();
        cli.network_options
            .merge_into(&cfg)
            .with_context(|| "failed to create config from cli".to_string())?;
        log::info!(
            "\
            Starting easytier from cli with config:\n\
            ############### TOML ###############\n\
            {}\n\
            -----------------------------------\n\
            ",
            cfg.dump_redacted()
        );
        manager.run_network_instance(cfg, ConfigFileControl::STATIC_CONFIG)?;
    }

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let sigterm = sigterm.recv();
    #[cfg(not(unix))]
    let sigterm = std::future::pending::<()>();
    let service_stop = async {
        if let Some(notify) = stop_notify {
            notify.notified().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    let update_installed = async {
        match update_installed {
            Some(installed) => match installed.await {
                Ok(restart) => restart,
                Err(_) => std::future::pending().await,
            },
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = manager.wait() => {
            let infos = manager.collect_network_infos().await?;
            let mut errors = String::new();
            for (instance_id, info) in infos {
                if let Some(error) = info.error_msg {
                    if errors.is_empty() {
                        errors.push_str("some instances stopped with errors:");
                    }
                    write!(errors, "\n{instance_id}: {error}").unwrap();
                }
            }
            if !errors.is_empty() {
                return Err(anyhow::anyhow!(errors));
            }
        }
        _ = tokio::signal::ctrl_c() => {
            log::info!("ctrl-c received, exiting...");
        }

        _ = sigterm, if cfg!(unix) => {
            log::warn!("terminate signal received, exiting...");
        }

        _ = service_stop => {
            log::info!("service stop received, exiting...");
        }

        restart = update_installed => return Ok(Some(restart)),
    }
    Ok(None)
}

fn memory_monitor(_force_dump: Arc<AtomicBool>) {
    #[cfg(feature = "jemalloc-prof")]
    {
        let mut last_peak_size = 0;
        let e = epoch::mib().unwrap();
        let allocated_stats = stats::allocated::mib().unwrap();

        loop {
            e.advance().unwrap();
            let new_heap_size = allocated_stats.read().unwrap();

            log::debug!("heap size: {} bytes", new_heap_size);

            // dump every 75MB
            if (last_peak_size > 0
                && new_heap_size > last_peak_size
                && new_heap_size - last_peak_size > 10 * 1024 * 1024)
                || _force_dump.load(std::sync::atomic::Ordering::Relaxed)
            {
                log::debug!(
                    "heap size increased: {} bytes",
                    new_heap_size - last_peak_size,
                );
                dump_profile(new_heap_size);
                last_peak_size = new_heap_size;
                if _force_dump.load(std::sync::atomic::Ordering::Relaxed) {
                    // also dump whole jemalloc stats
                    use jemalloc_ctl::stats_print::stats_print;
                    let tmp_file = get_dump_profile_path(new_heap_size, "stats");
                    let mut file = std::fs::File::create(tmp_file).unwrap();
                    let _ = stats_print(&mut file, Default::default());
                    _force_dump.store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }

            if last_peak_size == 0 {
                last_peak_size = new_heap_size;
            }

            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }
}

pub async fn main() -> ExitCode {
    let locale = sys_locale::get_locale().unwrap_or_else(|| String::from("en-US"));
    rust_i18n::set_locale(&locale);
    setup_panic_handler();
    crate::utils::init_crypto_provider();

    #[cfg(target_os = "windows")]
    match windows_service::service_dispatcher::start(String::new(), ffi_service_main) {
        Ok(_) => std::thread::park(),
        Err(e) => {
            let should_panic = if let windows_service::Error::Winapi(ref io_error) = e {
                io_error.raw_os_error() != Some(0x427) // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
            } else {
                true
            };

            if should_panic {
                panic!("SCM start an error: {}", e);
            }
        }
    };

    set_prof_active(true);
    // register a signal handler to set force dump when signal usr1 is received
    let force_dump = Arc::new(AtomicBool::new(false));
    #[cfg(all(feature = "jemalloc-prof", not(target_os = "windows")))]
    {
        let force_dump_clone = force_dump.clone();
        let mut sigusr1 =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()).unwrap();
        tokio::task::spawn(async move {
            while sigusr1.recv().await.is_some() {
                force_dump_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });
    }
    let _monitor = std::thread::spawn(move || memory_monitor(force_dump));

    let cli = parse_cli();

    if let Some(shell) = cli.gen_autocomplete {
        let mut cmd = cli_command();
        if let Some(shell) = shell.to_shell() {
            crate::print_completions(shell, &mut cmd, "easytier-core");
        } else {
            // Handle Nushell
            crate::print_nushell_completions(&mut cmd, "easytier-core");
        }
        return ExitCode::SUCCESS;
    }

    // Verify configurations
    if cli.check_config {
        if let Err(error) = log::init_console() {
            eprintln!("Failed to initialize logging: {error}");
            return ExitCode::FAILURE;
        }
        if let Err(error) = validate_config(&cli).await {
            log::error!(%error, "Config validation failed");
            return ExitCode::FAILURE;
        } else {
            return ExitCode::SUCCESS;
        }
    }

    let mut ret_code = 0;

    match run_main(cli, None, None).await {
        Ok(None) => {}
        Ok(Some(restart)) => return restart.run().await,
        Err(error) => {
            log::error!(error = %format_args!("{error:#}"));
            ret_code = 1;
        }
    }

    log::info!("Stopping easytier...");
    set_prof_active(false);

    ExitCode::from(ret_code)
}

async fn validate_config(cli: &Cli) -> anyhow::Result<()> {
    // Check if a config file is provided
    let config_files = cli
        .config_file
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--config-file is required when using --check-config"))?;

    for config_file in config_files {
        if config_file == &PathBuf::from("-") {
            let mut stdin = String::new();
            _ = tokio::io::stdin()
                .read_to_string(&mut stdin)
                .await
                .context("failed to read config from stdin")?;
            load_toml_config_from_str_with_source("stdin", stdin.as_str())?;
        } else {
            load_toml_config_from_path(config_file)?;
        };
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::CompressionAlgoPb;

    /// Parses the flags the way the binary does.
    fn parse_flags(argv: &[&str]) -> Result<FlagsPatch, clap::Error> {
        flags_from(&cli_command().try_get_matches_from(argv)?)
    }

    #[test]
    fn cli_encryption_spellings_preserve_polarity_and_conflict() {
        for (arg, expected) in [
            ("--enable-encryption", true),
            ("--enable-encryption=false", false),
            ("--disable-encryption", false),
            ("-u", false),
        ] {
            assert_eq!(
                parse_flags(&["easytier", arg]).unwrap().enable_encryption,
                Some(expected)
            );
        }
        for args in [
            ["--enable-encryption=false", "--disable-encryption"],
            ["-u", "--enable-encryption"],
        ] {
            let err = parse_flags(&["easytier", args[0], args[1]]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn cli_routes_spellings_set_the_same_manual_routes() {
        for arg in ["--routes", "--manual-routes"] {
            let cli = Cli::try_parse_from(["easytier", arg, "10.1.0.0/16,10.2.0.0/16"]).unwrap();
            let config = TomlConfigLoader::default();
            cli.network_options.merge_into(&config).unwrap();
            assert_eq!(
                config.get_routes().unwrap(),
                vec![
                    "10.1.0.0/16".parse().unwrap(),
                    "10.2.0.0/16".parse().unwrap()
                ]
            );
        }
    }

    #[test]
    fn shared_runtime_is_process_only_and_reuses_thread_count() {
        let cpus = std::thread::available_parallelism().map_or(1, |count| count.get() as u32);
        for (args, shared, expected_count) in [
            (vec![], false, Flags::defaults().multi_thread_count),
            (vec!["--shared-runtime"], true, cpus),
            (vec!["--multi-thread-count", "4"], false, 4),
            (
                vec![
                    "--shared-runtime",
                    "--multi-thread-count",
                    "1",
                    "--multi-thread",
                    "false",
                ],
                true,
                1,
            ),
            (
                vec![
                    "--shared-runtime",
                    "--multi-thread-count",
                    "4",
                    "-c",
                    "a.toml",
                    "b.toml",
                ],
                true,
                4,
            ),
        ] {
            let matches = cli_command()
                .try_get_matches_from(std::iter::once("easytier-core").chain(args))
                .unwrap();
            let mut cli = Cli::from_arg_matches(&matches).unwrap();
            cli.network_options.flags = flags_from(&matches).unwrap();
            assert_eq!(cli.shared_runtime, shared);
            assert_eq!(cli.take_runtime_thread_count(), expected_count);

            let config = TomlConfigLoader::default();
            if shared {
                assert_eq!(cli.network_options.flags.multi_thread, None);
                assert_eq!(cli.network_options.flags.multi_thread_count, None);
                assert!(!cli.network_options.can_merge(
                    &config,
                    ConfigFileSource::CliConfigFile,
                    1,
                    0,
                ));
            }
            cli.network_options.merge_into(&config).unwrap();
            assert!(!config.dump().contains("shared_runtime"));
            if cli.network_options.flags.multi_thread_count.is_none() {
                assert_eq!(config.get_flags_patch().multi_thread_count, None);
            }
        }
    }

    #[test]
    fn test_parse_listeners() {
        type IpSchemeMap = fn(&IpScheme) -> String;

        let cases: [(&str, IpSchemeMap); _] = [
            ("0", |s| format!("{}://0.0.0.0:0", s)),
            ("11010", |s| {
                format!("{}://0.0.0.0:{}", s, 11010 + s.port_offset())
            }),
            ("1.1.1.1", |s| {
                format!("{}://1.1.1.1:{}", s, 11010 + s.port_offset())
            }),
            ("1.1.1.1:50000", |s| {
                format!("{}://1.1.1.1:{}", s, 50000 + s.port_offset())
            }),
            ("[::1]", |s| {
                format!("{}://[::1]:{}", s, 11010 + s.port_offset())
            }),
            ("[::1]:50000", |s| {
                format!("{}://[::1]:{}", s, 50000 + s.port_offset())
            }),
        ];

        for (input, output) in cases {
            assert_eq!(
                Cli::parse_listeners(false, vec![input.to_string()]).unwrap(),
                IpScheme::VARIANTS.iter().map(output).collect::<Vec<_>>()
            );
        }

        let input = cases.iter().map(|(i, _)| i.to_string()).collect::<Vec<_>>();
        let output = cases
            .iter()
            .flat_map(|(_, o)| IpScheme::VARIANTS.iter().map(o))
            .collect::<Vec<_>>();
        assert_eq!(Cli::parse_listeners(false, input).unwrap(), output);

        let cases: [(IpSchemeMap, IpSchemeMap); _] = [
            (
                |s| format!("{}", s),
                |s| format!("{}://0.0.0.0:{}", s, 11010 + s.port_offset()),
            ),
            (
                |s| format!("{}:50000", s),
                |s| format!("{}://0.0.0.0:50000", s),
            ),
            (
                |s| format!("{}://1.1.1.1:50000", s),
                |s| format!("{}://1.1.1.1:50000", s),
            ),
        ];

        for (input, output) in cases {
            assert_eq!(
                Cli::parse_listeners(
                    false,
                    IpScheme::VARIANTS.iter().map(input).collect::<Vec<_>>(),
                )
                .unwrap(),
                IpScheme::VARIANTS.iter().map(output).collect::<Vec<_>>()
            );
        }

        let input = cases
            .iter()
            .flat_map(|(i, _)| IpScheme::VARIANTS.iter().map(i))
            .collect::<Vec<_>>();
        let output = cases
            .iter()
            .flat_map(|(_, o)| IpScheme::VARIANTS.iter().map(o))
            .collect::<Vec<_>>();
        assert_eq!(Cli::parse_listeners(false, input).unwrap(), output);

        let cases = ["tcp://[::1", "xxx", "tcp:/abc", "tcp:abc"];
        for input in cases {
            assert!(
                Cli::parse_listeners(false, vec![input.to_string()]).is_err(),
                "input: {}",
                input
            );
        }
    }

    #[test]
    #[cfg(feature = "websocket")]
    fn listener_shorthand_rejects_port_offset_overflow() {
        for input in ["65535", "127.0.0.1:65535", "[::1]:65535"] {
            assert!(
                Cli::parse_listeners(false, vec![input.to_string()]).is_err(),
                "input: {input}"
            );
        }
    }

    #[test]
    fn dhcp_cli_accepts_optional_bool_or_cidr_and_overrides_config() {
        for (args, expected) in [
            (vec![], DhcpConfig::Cidr("10.20.0.0/16".parse().unwrap())),
            (vec!["--dhcp"], DhcpConfig::Enabled(true)),
            (vec!["-d"], DhcpConfig::Enabled(true)),
            (vec!["--dhcp", "true"], DhcpConfig::Enabled(true)),
            (vec!["--dhcp=false"], DhcpConfig::Enabled(false)),
            (vec!["--dhcp", "false"], DhcpConfig::Enabled(false)),
            (
                vec!["--dhcp", "192.168.100.0/24"],
                DhcpConfig::Cidr("192.168.100.0/24".parse().unwrap()),
            ),
            (
                vec!["-d", "192.168.100.0/30"],
                DhcpConfig::Cidr("192.168.100.0/30".parse().unwrap()),
            ),
            (
                vec!["--dhcp=192.168.100.0/24"],
                DhcpConfig::Cidr("192.168.100.0/24".parse().unwrap()),
            ),
            (
                vec!["--dhcp", "--hostname", "dhcp-node"],
                DhcpConfig::Enabled(true),
            ),
        ] {
            let config = TomlConfigLoader::new_from_str("dhcp = '10.20.0.0/16'").unwrap();
            let cli = Cli::try_parse_from(std::iter::once("easytier-core").chain(args)).unwrap();
            cli.network_options.merge_into(&config).unwrap();
            assert_eq!(config.get_dhcp_config(), expected);
            let normalized =
                easytier_core::instance::CoreInstanceConfig::from_toml(&config).unwrap();
            assert_eq!(
                normalized.connectivity.runtime.dhcp_ipv4,
                expected.enabled()
            );
            assert_eq!(
                normalized.connectivity.runtime.dhcp_ipv4_cidr,
                expected.cidr()
            );
        }
    }

    #[test]
    fn dhcpv6_cli_accepts_optional_bool_or_cidr() {
        for (args, expected) in [
            (vec!["--dhcpv6"], DhcpConfig::Enabled(true)),
            (vec!["--dhcpv6=false"], DhcpConfig::Enabled(false)),
            (
                vec!["--dhcpv6", "fd12::/64"],
                DhcpConfig::Cidr("fd12::/64".parse().unwrap()),
            ),
        ] {
            let config = TomlConfigLoader::new_from_str("dhcp = true").unwrap();
            let cli = Cli::try_parse_from(std::iter::once("easytier-core").chain(args)).unwrap();
            cli.network_options.merge_into(&config).unwrap();
            assert_eq!(config.get_dhcpv6_config(), expected);
            assert!(config.get_dhcp());
            let normalized =
                easytier_core::instance::CoreInstanceConfig::from_toml(&config).unwrap();
            assert_eq!(
                normalized.connectivity.runtime.dhcp_ipv6,
                expected.enabled()
            );
            assert_eq!(
                normalized.connectivity.runtime.dhcp_ipv6_cidr,
                expected.cidr()
            );
        }
        for value in [
            "yes",
            "10.0.0.0/24",
            "fd12::1/64",
            "fe80::/64",
            "fd12::/127",
        ] {
            assert!(Cli::try_parse_from(["easytier-core", "--dhcpv6", value]).is_err());
        }
    }

    #[test]
    fn dhcp_cli_rejects_invalid_or_unusable_subnets() {
        for value in [
            "yes",
            "::/64",
            "192.168.100.0/31",
            "192.168.100.1/32",
            "192.168.100.0/33",
            "192.168.100.1/24",
        ] {
            assert!(
                Cli::try_parse_from(["easytier-core", "--dhcp", value]).is_err(),
                "accepted {value}"
            );
        }
    }

    #[test]
    fn invalid_port_forward_is_an_error() {
        for value in [
            "tcp://0.0.0.0/10.0.0.1:80",
            "tcp://localhost:12345/10.0.0.1:80",
            "tcp://0.0.0.0:12345",
            "tcp://0.0.0.0:12345/10.0.0.1",
        ] {
            let options = NetworkOptions {
                port_forward: vec![value.parse().unwrap()],
                ..Default::default()
            };

            let error = options
                .merge_into(&TomlConfigLoader::default())
                .unwrap_err();
            assert!(error.to_string().contains(value), "{error}");
        }
    }

    #[test]
    fn test_network_options_merge_preserves_credential_identity() {
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[network_identity]
network_name = "credential-network"
network_secret = ""

[secure_mode]
enabled = true
"#,
        )
        .unwrap();
        assert_eq!(cfg.get_network_identity().network_secret, None);

        NetworkOptions {
            hostname: Some("override-host".to_string()),
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        let identity = cfg.get_network_identity();
        assert_eq!(identity.network_name, "credential-network");
        assert_eq!(identity.network_secret, None);
        assert_eq!(identity.network_secret_digest, None);
        assert_eq!(cfg.get_hostname(), "override-host");
    }

    #[test]
    fn test_cli_flags_from_schema_preserves_presence() {
        assert_eq!(parse_flags(&["easytier"]).unwrap(), FlagsPatch::default());
        let patch = parse_flags(&[
            "easytier",
            "--disable-encryption",
            "false",
            "--latency-first",
            "false",
            "--mtu",
            "0",
            "--compression",
            "Zstd",
            "--socket-mark",
            "42",
            "--disable-relay-data",
            "--enable-udp-fec",
            "--enable-udp-fec-kcp",
            "--enable-udp-fec-quic",
        ])
        .unwrap();
        assert_eq!(patch.enable_encryption, Some(true));
        assert_eq!(patch.latency_first, Some(false));
        assert_eq!(patch.mtu, Some(0));
        assert_eq!(
            patch.data_compress_algo,
            Some(CompressionAlgoPb::Zstd as i32)
        );
        assert_eq!(patch.socket_mark, Some(42));
        assert_eq!(patch.disable_relay_data, Some(true));
        assert_eq!(patch.enable_udp_fec, Some(true));
        assert_eq!(patch.enable_udp_fec_kcp, Some(true));
        assert_eq!(patch.enable_udp_fec_quic, Some(true));
        assert_eq!(patch.enable_ipv6, None);

        let patch = parse_flags(&[
            "easytier",
            "--enable-udp-fec",
            "false",
            "--enable-udp-fec-kcp",
            "false",
            "--enable-udp-fec-quic",
            "false",
        ])
        .unwrap();
        assert_eq!(patch.enable_udp_fec, Some(false));
        assert_eq!(patch.enable_udp_fec_kcp, Some(false));
        assert_eq!(patch.enable_udp_fec_quic, Some(false));

        // A negated flag can be given bare, and bare means the value it states.
        let patch = parse_flags(&["easytier", "--disable-ipv6"]).unwrap();
        assert_eq!(patch.enable_ipv6, Some(false));

        // Boolish tests: accepts 1/0, yes/no, on/off, true/false
        assert_eq!(
            parse_flags(&["easytier", "--latency-first", "1"])
                .unwrap()
                .latency_first,
            Some(true)
        );
        assert_eq!(
            parse_flags(&["easytier", "--latency-first", "0"])
                .unwrap()
                .latency_first,
            Some(false)
        );
        assert_eq!(
            parse_flags(&["easytier", "--latency-first", "yes"])
                .unwrap()
                .latency_first,
            Some(true)
        );
        assert_eq!(
            parse_flags(&["easytier", "--latency-first", "no"])
                .unwrap()
                .latency_first,
            Some(false)
        );
        assert_eq!(
            parse_flags(&["easytier", "--disable-encryption", "1"])
                .unwrap()
                .enable_encryption,
            Some(false)
        );
        assert_eq!(
            parse_flags(&["easytier", "--disable-encryption", "0"])
                .unwrap()
                .enable_encryption,
            Some(true)
        );

        // Compression tests: case-insensitive, accepts None/none/zstd/Zstd/ZSTD, rejects invalid
        let patch = parse_flags(&["easytier", "--compression", "none"]).unwrap();
        assert_eq!(
            patch.data_compress_algo,
            Some(CompressionAlgoPb::None as i32)
        );
        let patch = parse_flags(&["easytier", "--compression", "zstd"]).unwrap();
        assert_eq!(
            patch.data_compress_algo,
            Some(CompressionAlgoPb::Zstd as i32)
        );
        let patch = parse_flags(&["easytier", "--compression", "ZSTD"]).unwrap();
        assert_eq!(
            patch.data_compress_algo,
            Some(CompressionAlgoPb::Zstd as i32)
        );
        assert!(parse_flags(&["easytier", "--compression", "invalid"]).is_err());
        assert!(parse_flags(&["easytier", "--compression", "lz4"]).is_err());

        // Encryption algorithm tests: case-insensitive, aliases, rejects invalid
        let patch = parse_flags(&["easytier", "--encryption-algorithm", "aes-gcm"]).unwrap();
        assert_eq!(patch.encryption_algorithm, Some("aes-gcm".to_string()));
        let patch = parse_flags(&["easytier", "--encryption-algorithm", "AES-GCM"]).unwrap();
        assert_eq!(patch.encryption_algorithm, Some("aes-gcm".to_string()));
        let patch =
            parse_flags(&["easytier", "--encryption-algorithm", "openssl-aes-gcm"]).unwrap();
        assert_eq!(patch.encryption_algorithm, Some("aes-gcm".to_string()));
        let patch =
            parse_flags(&["easytier", "--encryption-algorithm", "chacha20-poly1305"]).unwrap();
        assert_eq!(patch.encryption_algorithm, Some("chacha20".to_string()));
        let patch = parse_flags(&["easytier", "--encryption-algorithm", "xor"]).unwrap();
        assert_eq!(patch.encryption_algorithm, Some("xor".to_string()));
        assert!(parse_flags(&["easytier", "--encryption-algorithm", "rot13"]).is_err());
        assert!(parse_flags(&["easytier", "--encryption-algorithm", "des"]).is_err());

        // Deprecated flag is not accepted.
        assert!(parse_flags(&["easytier", "--quic-listen-port", "1234"]).is_err());
        assert!(
            !cli_command()
                .render_help()
                .to_string()
                .contains("tld-dns-zone")
        );
        assert!(
            !cli_command()
                .render_long_help()
                .to_string()
                .contains("tld-dns-zone")
        );
        let legacy_cli =
            Cli::try_parse_from(["easytier-core", "--tld-dns-zone", "custom.local."]).unwrap();
        let cfg = TomlConfigLoader::default();
        legacy_cli.network_options.merge_into(&cfg).unwrap();
        #[allow(deprecated)]
        {
            assert_eq!(cfg.get_flags().tld_dns_zone, "custom.local.");
        }

        // MTU tests: u16 range validation
        let patch = parse_flags(&["easytier", "--mtu", "1400"]).unwrap();
        assert_eq!(patch.mtu, Some(1400));
        let patch = parse_flags(&["easytier", "--mtu", "65535"]).unwrap();
        assert_eq!(patch.mtu, Some(65535));
        assert!(parse_flags(&["easytier", "--mtu", "65536"]).is_err());
        assert!(parse_flags(&["easytier", "--mtu", "70000"]).is_err());

        // Relay network whitelist tests: comma, multiple values, bare clearing
        let patch = parse_flags(&["easytier", "--relay-network-whitelist", "net1,net2"]).unwrap();
        assert_eq!(patch.relay_network_whitelist, Some("net1 net2".to_string()));
        let patch =
            parse_flags(&["easytier", "--relay-network-whitelist", "net1", "net2"]).unwrap();
        assert_eq!(patch.relay_network_whitelist, Some("net1 net2".to_string()));
        let patch = parse_flags(&[
            "easytier",
            "--relay-network-whitelist",
            "net1",
            "--relay-network-whitelist",
            "net2",
        ])
        .unwrap();
        assert_eq!(patch.relay_network_whitelist, Some("net1 net2".to_string()));
        let patch = parse_flags(&["easytier", "--relay-network-whitelist"]).unwrap();
        assert_eq!(patch.relay_network_whitelist, Some("".to_string()));
    }

    #[test]
    fn test_network_options_patch_preserves_omitted_flags_and_applies_zero_values() {
        let cfg = TomlConfigLoader::new_from_str(
            r#"[flags]
default_protocol = "udp"
latency_first = true
mtu = 1400
socket_mark = 42
"#,
        )
        .unwrap();

        NetworkOptions::default().merge_into(&cfg).unwrap();
        assert_eq!(cfg.get_flags().socket_mark, Some(42));
        assert_eq!(cfg.get_flags_patch().enable_encryption, None);
        assert_eq!(cfg.get_flags_patch().multi_thread, None);

        NetworkOptions {
            flags: FlagsPatch {
                latency_first: Some(false),
                mtu: Some(0),
                relay_network_whitelist: Some(String::new()),
                enable_encryption: Some(false),
                data_compress_algo: Some(CompressionAlgoPb::Zstd.into()),
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                socket_mark: Some(0),
                ..Default::default()
            },
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        let flags = cfg.get_flags();
        assert_eq!(flags.default_protocol, "udp");
        assert!(!flags.latency_first);
        assert_eq!(flags.mtu, 0);
        assert_eq!(flags.relay_network_whitelist, "");
        assert!(!flags.enable_encryption);
        assert_eq!(flags.data_compress_algo, CompressionAlgoPb::Zstd as i32);
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        assert_eq!(flags.socket_mark, Some(0));
        #[cfg(not(feature = "tun"))]
        assert!(flags.no_tun);
    }

    #[test]
    fn derp_cli_accepts_peer_and_rejects_old_flags() {
        let matches = cli_command()
            .try_get_matches_from([
                "easytier",
                "--peers=derp://example.org",
                "--network-name=private-mesh",
                "--network-secret=MeshSecret123456",
            ])
            .unwrap();
        let mut options = Cli::from_arg_matches(&matches).unwrap().network_options;
        options.flags = flags_from(&matches).unwrap();
        let config = TomlConfigLoader::default();
        options.merge_into(&config).unwrap();
        assert_eq!(config.get_peers().len(), 1);
        assert_eq!(
            config.get_peers()[0].uri,
            "derp://example.org".parse().unwrap()
        );
        let keys = config.get_secure_mode().unwrap();
        assert!(keys.enabled);

        assert!(
            cli_command()
                .try_get_matches_from(["easytier", "--enable-derp"])
                .is_err()
        );
    }

    #[test]
    fn secure_mode_cli_flag_preserves_config_file_keypair() {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        let private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let cfg = TomlConfigLoader::new_from_str(&format!(
            r#"
[secure_mode]
enabled = true
local_private_key = "{}"
"#,
            BASE64_STANDARD.encode(private.as_bytes())
        ))
        .unwrap();
        let file_keypair = cfg.get_secure_mode().unwrap();

        NetworkOptions {
            secure_mode: Some(true),
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        let merged = cfg.get_secure_mode().unwrap();
        assert!(merged.enabled);
        assert_eq!(merged.local_private_key, file_keypair.local_private_key);
        assert_eq!(merged.local_public_key, file_keypair.local_public_key);
        assert_eq!(merged.private_key().unwrap().as_bytes(), private.as_bytes());
    }

    #[test]
    fn secure_mode_cli_key_replaces_config_file_keypair() {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[secure_mode]
enabled = true
"#,
        )
        .unwrap();
        let cli_private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);

        NetworkOptions {
            secure_mode: Some(true),
            local_private_key: Some(BASE64_STANDARD.encode(cli_private.as_bytes())),
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        let merged = cfg.get_secure_mode().unwrap();
        assert_eq!(
            merged.private_key().unwrap().as_bytes(),
            cli_private.as_bytes()
        );
        assert_eq!(
            merged.public_key().unwrap().as_bytes(),
            x25519_dalek::PublicKey::from(&cli_private).as_bytes()
        );
    }

    #[test]
    fn empty_stun_server_options_clear_existing_config() {
        let cfg = TomlConfigLoader::new_from_str(
            r#"
stun_servers = ["udp.example.com:3478"]
stun_servers_v6 = ["v6.example.com:3478"]
tcp_stun_servers = ["tcp.example.com:3478"]
"#,
        )
        .unwrap();

        NetworkOptions {
            stun_servers: Some(Vec::new()),
            stun_servers_v6: Some(Vec::new()),
            tcp_stun_servers: Some(Vec::new()),
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        assert_eq!(cfg.get_stun_servers(), Some(Vec::new()));
        assert_eq!(cfg.get_stun_servers_v6(), Some(Vec::new()));
        assert_eq!(cfg.get_tcp_stun_servers(), Some(Vec::new()));
    }

    #[test]
    fn vpn_portal_cli_uses_named_clients_and_preserves_unset_fields() {
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[vpn_portal_config]
wireguard_listen = "127.0.0.1:51820"
wireguard_private_key = "existing-key"

[[vpn_portal_config.clients]]
name = "existing"
virtual_ip = "10.144.144.9/24"
"#,
        )
        .unwrap();

        NetworkOptions {
            vpn_portal: Some("wg://0.0.0.0:51821".to_owned()),
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();
        let preserved = cfg.get_vpn_portal_config().unwrap();
        assert_eq!(preserved.wireguard_listen, "0.0.0.0:51821".parse().unwrap());
        assert_eq!(
            preserved.wireguard_private_key.as_deref(),
            Some("existing-key")
        );
        assert_eq!(preserved.clients[0].name, "existing");

        NetworkOptions {
            vpn_portal_private_key: Some("replacement-key".to_owned()),
            vpn_portal_clients: vec![
                "alice=10.144.144.10/24".to_owned(),
                "bob=10.144.144.11/24".to_owned(),
            ],
            vpn_portal_client_groups: vec!["alice=staff".to_owned(), "alice=dev".to_owned()],
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap();

        let replaced = cfg.get_vpn_portal_config().unwrap();
        assert_eq!(replaced.wireguard_listen, "0.0.0.0:51821".parse().unwrap());
        assert_eq!(
            replaced.wireguard_private_key.as_deref(),
            Some("replacement-key")
        );
        assert_eq!(
            replaced
                .clients
                .iter()
                .map(|client| client.name.as_str())
                .collect::<Vec<_>>(),
            vec!["alice", "bob"]
        );
        assert_eq!(
            replaced.clients[0].groups,
            vec!["staff".to_owned(), "dev".to_owned()]
        );
        assert!(replaced.clients[1].groups.is_empty());
    }

    #[test]
    fn vpn_portal_cli_rejects_legacy_path_and_invalid_group_mapping() {
        let error = NetworkOptions::parse_vpn_portal_listener("wg://0.0.0.0:51820/10.14.14.0/24")
            .unwrap_err()
            .to_string();
        assert!(error.contains("legacy VPN portal CIDR"), "{error}");

        let cfg = TomlConfigLoader::default();
        let missing_clients = NetworkOptions {
            vpn_portal: Some("wg://0.0.0.0:51820".to_owned()),
            vpn_portal_client_groups: vec!["alice=staff".to_owned()],
            ..Default::default()
        }
        .merge_into(&cfg)
        .unwrap_err()
        .to_string();
        assert!(
            missing_clients.contains("requires at least one --vpn-portal-client"),
            "{missing_clients}"
        );

        let unknown_client = NetworkOptions {
            vpn_portal: Some("wg://0.0.0.0:51820".to_owned()),
            vpn_portal_clients: vec!["alice=10.144.144.10/24".to_owned()],
            vpn_portal_client_groups: vec!["bob=staff".to_owned()],
            ..Default::default()
        }
        .merge_into(&TomlConfigLoader::default())
        .unwrap_err()
        .to_string();
        assert!(
            unknown_client.contains("unknown CLI client: bob"),
            "{unknown_client}"
        );

        let bare_ip = NetworkOptions {
            vpn_portal_clients: vec!["alice=10.144.144.10".to_owned()],
            ..Default::default()
        }
        .parse_vpn_portal_clients()
        .unwrap_err()
        .to_string();
        assert!(bare_ip.contains("expected NAME=CIDR"), "{bare_ip}");
    }

    #[test]
    fn vpn_portal_cli_repeat_flags_use_singular_names() {
        let cli = Cli::try_parse_from([
            "easytier-core",
            "--vpn-portal",
            "wg://0.0.0.0:51820",
            "--vpn-portal-private-key",
            "private-key",
            "--vpn-portal-client",
            "alice=10.144.144.10",
            "--vpn-portal-client",
            "bob=10.144.144.11",
            "--vpn-portal-client-group",
            "alice=staff",
        ])
        .unwrap();

        assert_eq!(
            cli.network_options.vpn_portal_clients,
            vec![
                "alice=10.144.144.10".to_owned(),
                "bob=10.144.144.11".to_owned()
            ]
        );
        assert_eq!(
            cli.network_options.vpn_portal_client_groups,
            vec!["alice=staff".to_owned()]
        );
        assert_eq!(
            cli.network_options.vpn_portal_private_key.as_deref(),
            Some("private-key")
        );
    }
}

#![cfg(feature = "cli")]

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    str::FromStr,
    sync::Arc,
    time::Duration,
    vec,
};

use anyhow::Context;
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use cidr::Ipv4Inet;
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand, builder::BoolishValueParser};
use dashmap::DashMap;
use easytier::ShellType;
use easytier_core::connectivity::stun::StunInfoProvider as _;
use humansize::format_size;
use rust_i18n::t;
use service_manager::*;
use sha2::{Digest as _, Sha256};
use tabled::settings::{Modify, Remove, Style, Width, location::ByColumnName, object::Columns};
use terminal_size::{Width as TerminalWidth, terminal_size};
use unicode_width::UnicodeWidthStr;

use easytier::service_manager::{Service, ServiceInstallOptions};
use tokio::time::timeout;

use easytier::{
    common::{constants::EASYTIER_VERSION, stun::runtime_stun_info_collector},
    proto::{
        acl::{Acl, AclStats},
        api::{
            config::{
                AclPatch, ConfigPatchAction, ConfigRpc, ConfigRpcClientFactory, GetConfigRequest,
                InstanceConfigPatch, PatchConfigRequest, PortForwardPatch, StringPatch, UrlPatch,
                VpnPortalClientPatch,
            },
            instance::{
                AclManageRpc, AclManageRpcClientFactory, BanForeignNetworkRequest, Connector,
                ConnectorManageRpc, ConnectorManageRpcClientFactory, CredentialInfo,
                CredentialManageRpc, CredentialManageRpcClientFactory, DumpRouteRequest,
                ForeignNetworkEntryPb, ForeignNetworkTrafficRpc,
                ForeignNetworkTrafficRpcClientFactory, GenerateCredentialRequest,
                GetAclStatsRequest, GetPrometheusStatsRequest, GetStatsRequest,
                GetVpnPortalInfoRequest, GetWhitelistRequest, GetWhitelistResponse,
                InstanceIdentifier, ListConnectorRequest, ListCredentialsRequest,
                ListCredentialsResponse, ListForeignNetworkRequest,
                ListForeignNetworkTrafficRequest, ListForeignNetworkTrafficResponse,
                ListGlobalForeignNetworkRequest, ListMappedListenerRequest, ListPeerRequest,
                ListPeerResponse, ListPortForwardRequest, ListPortForwardResponse,
                ListPublicIpv6InfoRequest, ListPublicIpv6InfoResponse, ListRouteRequest,
                ListRouteResponse, MappedListener, MappedListenerManageRpc,
                MappedListenerManageRpcClientFactory, MetricSnapshot, NodeInfo, PeerInfo,
                PeerManageRpc, PeerManageRpcClientFactory, PortForwardManageRpc,
                PortForwardManageRpcClientFactory, ResetForeignNetworkTrafficRequest,
                RevokeCredentialRequest, Route as ApiRoute, SetForeignNetworkRateLimitRequest,
                SetForeignRelayTotalLimitRequest, ShowNodeInfoRequest, StatsRpc,
                StatsRpcClientFactory, TcpProxyEntryState, TcpProxyEntryTransportType, TcpProxyRpc,
                TcpProxyRpcClientFactory, TrustedKeySourcePb, UnbanForeignNetworkRequest,
                VpnPortalInfo, VpnPortalRpc, VpnPortalRpcClientFactory,
                instance_identifier::{InstanceSelector, Selector},
                list_global_foreign_network_response, list_peer_route_pair,
            },
            logger::{
                GetLoggerConfigRequest, LogLevel, LoggerRpc, LoggerRpcClientFactory,
                SetLoggerConfigRequest,
            },
            manage::{
                ListNetworkInstanceMetaRequest, ListNetworkInstanceRequest,
                VpnPortalClientConfig as ManageVpnPortalClientConfig, WebClientService,
                WebClientServiceClientFactory,
            },
        },
        common::{NatType, PortForwardConfigPb, SocketType},
        peer_rpc::{
            GetGlobalPeerMapRequest, PeerCenterRpc, PeerCenterRpcClientFactory, PeerIdentityType,
            SecureAuthLevel,
        },
        rpc::standalone::{RuntimeRpcClient, runtime_rpc_client},
        rpc_types::{controller::BaseController, error::Error as RpcError},
    },
    tunnel::TunnelScheme,
    utils::{PeerRoutePair, string::cost_to_str},
};

rust_i18n::i18n!("locales", fallback = "en");

#[derive(Parser, Debug)]
#[command(name = "easytier-cli", author, version = EASYTIER_VERSION, about, long_about = None)]
struct Cli {
    #[arg(
        short = 'p',
        long,
        default_value = "127.0.0.1:15888",
        help = "easytier-core rpc portal address"
    )]
    rpc_portal: SocketAddr,

    #[arg(short, long, default_value = "false", help = "verbose output")]
    verbose: bool,

    #[arg(
        short = 'o',
        long = "output",
        value_enum,
        default_value = "table",
        help = "output format"
    )]
    output_format: OutputFormat,

    #[arg(
        long = "no-trunc",
        default_value = "false",
        help = "disable column truncation"
    )]
    no_trunc: bool,

    #[command(flatten)]
    instance_select: InstanceSelectArgs,

    #[command(subcommand)]
    sub_command: SubCommand,
}

#[derive(Subcommand, Debug)]
enum SubCommand {
    #[command(about = "show peers info")]
    Peer(PeerArgs),
    #[command(about = "manage connectors")]
    Connector(ConnectorArgs),
    #[command(about = "manage mapped listeners")]
    MappedListener(MappedListenerArgs),
    #[command(about = "do stun test")]
    Stun,
    #[command(about = "show route info")]
    Route(RouteArgs),
    #[command(about = "show global peers info")]
    PeerCenter,
    #[command(about = "manage vpn portal (wireguard) clients")]
    VpnPortal(VpnPortalArgs),
    #[command(about = "inspect self easytier-core status")]
    Node(NodeArgs),
    #[command(about = "inspect and update saved DNS configuration")]
    Dns(DnsArgs),
    #[command(about = "manage easytier-core as a system service")]
    Service(ServiceArgs),
    #[command(about = "show tcp/kcp proxy status")]
    Proxy,
    #[command(about = "show ACL rules statistics")]
    Acl(AclArgs),
    #[command(about = "manage port forwarding")]
    PortForward(PortForwardArgs),
    #[command(about = "manage TCP/UDP whitelist")]
    Whitelist(WhitelistArgs),
    #[command(about = "show statistics information")]
    Stats(StatsArgs),
    #[command(about = "manage logger configuration")]
    Logger(LoggerArgs),
    #[command(about = "manage temporary credentials")]
    Credential(CredentialArgs),
    #[command(
        about = "show and limit relay traffic of foreign networks (shared node)",
        visible_alias = "relay"
    )]
    RelayTraffic(RelayTrafficArgs),
    #[command(about = t!("core_clap.generate_completions").to_string())]
    GenAutocomplete { shell: ShellType },
}

#[derive(clap::ValueEnum, Debug, Clone, PartialEq)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Parser, Debug)]
struct InstanceSelectArgs {
    #[arg(
        short = 'i',
        long = "instance-id",
        conflicts_with = "name",
        help = "the instance id"
    )]
    id: Option<uuid::Uuid>,

    #[arg(short = 'n', long = "instance-name", help = "the instance name")]
    name: Option<String>,
}

impl From<&InstanceSelectArgs> for InstanceIdentifier {
    fn from(args: &InstanceSelectArgs) -> Self {
        InstanceIdentifier {
            selector: match args.id {
                Some(id) => Some(Selector::Id(id.into())),
                None => Some(Selector::InstanceSelector(InstanceSelector {
                    name: args.name.clone(),
                })),
            },
        }
    }
}

#[derive(Args, Debug)]
struct PeerArgs {
    #[command(subcommand)]
    sub_command: Option<PeerSubCommand>,
}

#[derive(Subcommand, Debug)]
enum PeerSubCommand {
    /// List connected peers
    List,
    /// Show public IPv6 address information
    Ipv6,
    /// List foreign networks discovered by this instance
    ListForeign {
        #[arg(
            long,
            default_value = "false",
            help = "include trusted keys for each foreign network"
        )]
        trusted_keys: bool,
    },
    /// List global foreign networks from the peer center
    ListGlobalForeign,
}

#[derive(Args, Debug)]
struct RouteArgs {
    #[command(subcommand)]
    sub_command: Option<RouteSubCommand>,
}

#[derive(Subcommand, Debug)]
enum RouteSubCommand {
    /// List routes propagated by peers
    List,
    /// Dump routes in CIDR format
    Dump,
}

#[derive(Args, Debug)]
struct ConnectorArgs {
    #[arg(short, long, help = "filter connectors by virtual IPv4 address")]
    ipv4: Option<String>,

    #[arg(short, long, help = "filter connectors by peer URL")]
    peers: Vec<String>,

    #[command(subcommand)]
    sub_command: Option<ConnectorSubCommand>,
}

#[derive(Subcommand, Debug)]
enum ConnectorSubCommand {
    /// Add a connector
    Add {
        #[arg(help = "connector url, e.g., tcp://1.2.3.4:11010")]
        url: String,
    },
    /// Remove a connector
    Remove {
        #[arg(help = "connector url, e.g., tcp://1.2.3.4:11010")]
        url: String,
    },
    /// List connectors
    List,
}

#[derive(Args, Debug)]
struct MappedListenerArgs {
    #[command(subcommand)]
    sub_command: Option<MappedListenerSubCommand>,
}

#[derive(Subcommand, Debug)]
enum MappedListenerSubCommand {
    /// Add Mapped Listerner
    Add { url: String },
    /// Remove Mapped Listener
    Remove { url: String },
    /// List Existing Mapped Listener
    List,
}

#[derive(Args, Debug)]
struct VpnPortalArgs {
    #[command(subcommand)]
    sub_command: Option<VpnPortalSubCommand>,
}

#[derive(Subcommand, Debug)]
enum VpnPortalSubCommand {
    /// Add a WireGuard portal client
    AddClient {
        #[arg(help = "client name")]
        name: String,
        #[arg(long, help = "client virtual IPv4 CIDR inside the mesh network")]
        virtual_ip: String,
        #[arg(long, help = "ACL groups assigned to the client")]
        groups: Vec<String>,
    },
    /// Remove a WireGuard portal client
    RemoveClient {
        #[arg(help = "client name")]
        name: String,
    },
    /// Remove all WireGuard portal clients
    ClearClients,
}

#[derive(Subcommand, Debug)]
enum NodeSubCommand {
    #[command(about = "show node info")]
    Info,
    #[command(about = "show node config")]
    Config,
}

#[derive(Args, Debug)]
struct DnsArgs {
    #[command(subcommand)]
    sub_command: DnsSubCommand,
}

#[derive(Subcommand, Debug)]
enum DnsSubCommand {
    /// Show this instance's saved DNS configuration.
    Show,
    /// Patch DNS from a file containing only [dns] and [[dns.zone]].
    Set {
        #[arg(long)]
        file: PathBuf,
    },
    /// Clear this instance's static records, preserving its default domain.
    Clear,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsFile {
    dns: easytier_proto::core_config::DnsConfigRaw,
}

fn parse_dns_file(contents: &str) -> Result<easytier_proto::core_config::DnsConfigRaw, Error> {
    let file: DnsFile = toml::from_str(contents)
        .context("expected a DNS-only TOML file containing [dns] and/or [[dns.zone]]")?;
    Ok(file.dns)
}

#[derive(Args, Debug)]
struct NodeArgs {
    #[command(subcommand)]
    sub_command: Option<NodeSubCommand>,
}

#[derive(Args, Debug)]
struct AclArgs {
    #[command(subcommand)]
    sub_command: Option<AclSubCommand>,
}

#[derive(Args, Debug)]
struct AclSetArgs {
    /// Full ACL as a TOML string, or a path to a TOML file prefixed by '@'.
    ///
    /// The TOML uses the same shape as the `[acl]` section of an easytier
    /// configuration file, for example:
    ///
    /// [acl.acl_v1]
    /// [[acl.acl_v1.chains]]
    /// name = "Inbound"
    /// chain_type = 1
    /// enabled = true
    /// default_action = 2
    /// [[acl.acl_v1.chains.rules]]
    /// protocol = 3
    /// action = 1
    ///
    /// Using `@/path/to/acl.toml` makes it easy to manage and debug the full
    /// ACL offline. The whole ACL is replaced at runtime without restarting
    /// easytier-core.
    #[arg(
        verbatim_doc_comment,
        help = "full ACL TOML string or '@path/to/acl.toml'"
    )]
    acl: String,
}

#[derive(Subcommand, Debug)]
enum AclSubCommand {
    /// Show ACL rule hit statistics
    Stats,
    /// Replace the whole ACL at runtime without restarting easytier-core
    Set(AclSetArgs),
}

fn parse_acl(text: &str) -> Result<Acl, Error> {
    #[derive(serde::Deserialize)]
    struct PatchRequestJson {
        patch: InstanceConfigPatch,
    }

    #[derive(serde::Deserialize)]
    struct AclWrapper {
        acl: Acl,
    }

    let acl = if let Ok(req) = serde_json::from_str::<PatchRequestJson>(text) {
        req.patch.acl.and_then(|a| a.acl).unwrap_or_default()
    } else if let Ok(wrapper) = serde_json::from_str::<AclWrapper>(text) {
        wrapper.acl
    } else if let Ok(acl) = serde_json::from_str::<Acl>(text) {
        acl
    } else {
        #[derive(serde::Deserialize)]
        struct AclToml {
            acl: Option<Acl>,
        }
        let wrapper: AclToml = toml::from_str(text).context(
            "failed to parse ACL as either JSON or TOML (expected `[acl.acl_v1]` structure)",
        )?;
        wrapper.acl.unwrap_or_default()
    };
    if acl.is_empty() {
        anyhow::bail!(
            "parsed ACL is empty; provide at least one chain or a non-empty group under `[acl.acl_v1]`"
        );
    }
    Ok(acl)
}

#[derive(Args, Debug)]
struct PortForwardArgs {
    #[command(subcommand)]
    sub_command: Option<PortForwardSubCommand>,
}

#[derive(Subcommand, Debug)]
enum PortForwardSubCommand {
    /// Add port forward rule
    Add {
        #[arg(help = "Protocol (tcp/udp)")]
        protocol: String,
        #[arg(help = "Local bind address (e.g., 0.0.0.0:8080)")]
        bind_addr: String,
        #[arg(help = "Destination address (e.g., 10.1.1.1:80)")]
        dst_addr: String,
        #[arg(long, help = "Comment for this rule")]
        comment: Option<String>,
    },
    /// Remove port forward rule
    Remove {
        #[arg(help = "Protocol (tcp/udp)")]
        protocol: String,
        #[arg(help = "Local bind address (e.g., 0.0.0.0:8080)")]
        bind_addr: String,
        #[arg(help = "Optional Destination address (e.g., 10.1.1.1:80)")]
        dst_addr: Option<String>,
    },
    /// List port forward rules
    List,
}

#[derive(Args, Debug)]
struct WhitelistArgs {
    #[command(subcommand)]
    sub_command: Option<WhitelistSubCommand>,
}

#[derive(Subcommand, Debug)]
enum WhitelistSubCommand {
    /// Set TCP port whitelist
    SetTcp {
        #[arg(help = "TCP ports (e.g., 80,443,8000-9000)")]
        ports: String,
    },
    /// Set UDP port whitelist
    SetUdp {
        #[arg(help = "UDP ports (e.g., 53,5000-6000)")]
        ports: String,
    },
    /// Clear TCP whitelist
    ClearTcp,
    /// Clear UDP whitelist
    ClearUdp,
    /// Show current whitelist configuration
    Show,
}

#[derive(Args, Debug)]
struct StatsArgs {
    #[command(subcommand)]
    sub_command: Option<StatsSubCommand>,
}

#[derive(Subcommand, Debug)]
enum StatsSubCommand {
    /// Show general statistics
    Show,
    /// Show statistics in Prometheus format
    Prometheus,
}

#[derive(Args, Debug)]
struct LoggerArgs {
    #[command(subcommand)]
    sub_command: Option<LoggerSubCommand>,
}

#[derive(Subcommand, Debug)]
enum LoggerSubCommand {
    /// Get current logger configuration
    Get,
    /// Set logger level
    Set {
        #[arg(help = "Log level (disabled, error, warning, info, debug, trace)")]
        level: String,
    },
}

#[derive(Args, Debug)]
struct CredentialArgs {
    #[command(subcommand)]
    sub_command: CredentialSubCommand,
}

#[derive(Subcommand, Debug)]
enum CredentialSubCommand {
    /// Generate a new temporary credential
    Generate {
        #[arg(long, help = "TTL in seconds (required)")]
        ttl: i64,
        #[arg(
            long,
            help = "custom credential ID, return existing credential if already generated"
        )]
        credential_id: Option<String>,
        #[arg(long, value_delimiter = ',', help = "ACL groups (comma-separated)")]
        groups: Option<Vec<String>>,
        #[arg(
            long,
            default_value = "false",
            help = "allow relay through this credential node"
        )]
        allow_relay: bool,
        #[arg(
            long,
            value_delimiter = ',',
            help = "allowed proxy CIDRs (comma-separated)"
        )]
        allowed_proxy_cidrs: Option<Vec<String>>,
        #[arg(
            long,
            action = ArgAction::Set,
            default_value = "true",
            value_parser = BoolishValueParser::new(),
            help = "whether this credential may be reused by multiple peers concurrently"
        )]
        reusable: bool,
    },
    /// Revoke a credential by its ID
    Revoke {
        #[arg(help = "credential ID (UUID)")]
        credential_id: String,
    },
    /// List all active credentials
    List,
    /// Show credentials and their currently authenticated direct peers
    ///
    /// Run on a node storing the credentials. Relayed users are not included;
    /// an empty peer list does not mean the credential is unused elsewhere.
    Peers,
}

#[derive(Args, Debug)]
struct RelayTrafficArgs {
    #[command(subcommand)]
    sub_command: Option<RelayTrafficSubCommand>,
}

#[derive(Subcommand, Debug)]
enum RelayTrafficSubCommand {
    /// List relay traffic of every foreign network served by this node
    List {
        #[arg(long, help = "also show networks that are offline")]
        all: bool,
    },
    /// Limit the relay rate of a foreign network, e.g. `limit my-net 2M`
    Limit {
        #[arg(help = "foreign network name")]
        network: String,
        #[arg(
            help = "bytes per second, suffixes K/M/G (1024 based) allowed; 0 removes the limit",
            value_parser = parse_byte_size
        )]
        rate: u64,
    },
    /// Remove the manual rate limit of a foreign network
    Unlimit {
        #[arg(help = "foreign network name")]
        network: String,
    },
    /// Disconnect a foreign network and reject its connections
    Ban {
        #[arg(help = "foreign network name")]
        network: String,
        #[arg(
            short,
            long,
            help = "ban duration, e.g. 30m, 12h, 7d or seconds; omit to ban until unbanned",
            value_parser = parse_duration_secs
        )]
        duration: Option<u64>,
        #[arg(short, long, help = "reason shown in the list")]
        reason: Option<String>,
    },
    /// Lift the ban of a foreign network
    Unban {
        #[arg(help = "foreign network name")]
        network: String,
    },
    /// Reset traffic counters (and quota restrictions) of one or all networks
    Reset {
        #[arg(help = "foreign network name; omit to reset all networks")]
        network: Option<String>,
    },
    /// Limit the relay rate of all foreign networks together, e.g. `total-limit 6M`
    TotalLimit {
        #[arg(
            help = "bytes per second, suffixes K/M/G (1024 based) allowed; 0 removes the limit; \
                    `config` goes back to --foreign-relay-total-bps-limit",
            value_parser = parse_total_limit
        )]
        rate: TotalLimitArg,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TotalLimitArg {
    /// Follow `foreign_relay_total_bps_limit` from the config.
    Config,
    /// Bytes per second; 0 removes the limit.
    Bps(u64),
}

fn parse_total_limit(value: &str) -> Result<TotalLimitArg, String> {
    if value.trim().eq_ignore_ascii_case("config") {
        Ok(TotalLimitArg::Config)
    } else {
        parse_byte_size(value).map(TotalLimitArg::Bps)
    }
}

fn parse_byte_size(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let upper = value.to_ascii_uppercase();
    let upper = upper
        .strip_suffix("IB")
        .or_else(|| upper.strip_suffix('B'))
        .unwrap_or(&upper);
    let (number, multiplier) = match upper.chars().last() {
        Some('K') => (&upper[..upper.len() - 1], 1024u64),
        Some('M') => (&upper[..upper.len() - 1], 1024 * 1024),
        Some('G') => (&upper[..upper.len() - 1], 1024 * 1024 * 1024),
        _ => (upper, 1),
    };
    let number: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid size `{value}`, expected e.g. 512K, 2M, 1G"))?;
    if !number.is_finite() || number < 0.0 {
        return Err(format!("invalid size `{value}`"));
    }
    Ok((number * multiplier as f64) as u64)
}

fn parse_duration_secs(value: &str) -> Result<u64, String> {
    let value = value.trim().to_ascii_lowercase();
    let (number, multiplier) = match value.chars().last() {
        Some('s') => (&value[..value.len() - 1], 1u64),
        Some('m') => (&value[..value.len() - 1], 60),
        Some('h') => (&value[..value.len() - 1], 3600),
        Some('d') => (&value[..value.len() - 1], 86_400),
        _ => (value.as_str(), 1),
    };
    number
        .trim()
        .parse::<u64>()
        .map(|n| n.saturating_mul(multiplier))
        .map_err(|_| format!("invalid duration `{value}`, expected e.g. 30m, 12h, 7d"))
}

fn format_unix_time(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| unix.to_string())
}

#[derive(Args, Debug)]
struct ServiceArgs {
    #[arg(short, long, default_value = env!("CARGO_PKG_NAME"), help = "service name")]
    name: String,

    #[command(subcommand)]
    sub_command: ServiceSubCommand,
}

#[derive(Subcommand, Debug)]
enum ServiceSubCommand {
    #[command(about = "register easytier-core as a system service")]
    Install(InstallArgs),
    #[command(about = "unregister easytier-core system service")]
    Uninstall,
    #[command(about = "check easytier-core system service status")]
    Status,
    #[command(about = "start easytier-core system service")]
    Start,
    #[command(about = "stop easytier-core system service")]
    Stop,
}

#[derive(Args, Debug)]
struct InstallArgs {
    #[arg(long, default_value = env!("CARGO_PKG_DESCRIPTION"), help = "service description")]
    description: String,

    #[arg(long, help = "display name shown by the service manager")]
    display_name: Option<String>,

    #[arg(
        long,
        help = "whether to disable starting the service automatically on boot (true/false)"
    )]
    disable_autostart: Option<bool>,

    #[arg(
        long,
        help = "whether to disable automatic restart when the service fails (true/false)"
    )]
    disable_restart_on_failure: Option<bool>,

    #[arg(long, help = "path to easytier-core binary")]
    core_path: Option<PathBuf>,

    #[arg(long, help = "working directory for the easytier-core service")]
    service_work_dir: Option<PathBuf>,

    #[arg(
        long,
        num_args = 1..,
        allow_hyphen_values = true,
        help = "args to pass to easytier-core, must be the last option of install"
    )]
    core_args: Option<Vec<OsString>>,
}

type Error = anyhow::Error;

#[derive(Clone, Debug)]
struct InstanceTarget {
    identifier: InstanceIdentifier,
    instance_id: String,
    instance_name: String,
}

struct InstanceResult<T> {
    target: Option<InstanceTarget>,
    value: T,
}

impl InstanceTarget {
    fn label(&self) -> String {
        match (self.instance_name.is_empty(), self.instance_id.is_empty()) {
            (false, false) => format!("{} ({})", self.instance_name, self.instance_id),
            (false, true) => self.instance_name.clone(),
            (true, false) => self.instance_id.clone(),
            (true, true) => "selected instance".to_string(),
        }
    }
}

impl<T> InstanceResult<T> {
    fn new(target: Option<InstanceTarget>, value: T) -> Self {
        Self { target, value }
    }

    fn map<U>(self, f: impl FnOnce(T) -> U) -> InstanceResult<U> {
        InstanceResult {
            target: self.target,
            value: f(self.value),
        }
    }
}

struct CommandHandler<'a> {
    client: Arc<tokio::sync::Mutex<RpcClient>>,
    verbose: bool,
    output_format: &'a OutputFormat,
    no_trunc: bool,
    instance_select: &'a InstanceSelectArgs,
    instance_selector: InstanceIdentifier,
    resolved_target: Option<InstanceTarget>,
}

type RpcClient = RuntimeRpcClient;
type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + 'a>>;
type ForeignNetworkMap = BTreeMap<String, ForeignNetworkEntryPb>;
type GlobalForeignNetworkMap = BTreeMap<u32, list_global_foreign_network_response::ForeignNetworks>;

const ROUTE_OPTIONAL_COLUMNS: &[&str] = &["hostname"];
const ROUTE_DROP_COLUMNS: &[&str] = &[
    "version",
    "next_hop_hostname_lat_first",
    "next_hop_ipv4_lat_first",
    "path_len_lat_first",
    "path_latency_lat_first",
    "next_hop_hostname",
    "next_hop_lat",
];

fn is_missing_web_client_service(error: &RpcError) -> bool {
    matches!(
        error,
        RpcError::InvalidServiceKey(service_name, _)
            if service_name.trim_matches('"') == "WebClientService"
    )
}

fn parse_vpn_portal_client_cidr(value: &str) -> anyhow::Result<cidr::Ipv4Inet> {
    let value = value.trim();
    if !value.contains('/') {
        anyhow::bail!("client virtual IPv4 must include its network prefix");
    }
    value
        .parse::<cidr::Ipv4Inet>()
        .map_err(|error| anyhow::anyhow!("invalid client virtual IPv4 CIDR ({value}): {error}"))
}

#[derive(Debug, serde::Serialize)]
struct CredentialPeersData {
    credentials: Vec<CredentialPeersEntry>,
}

#[derive(Debug, serde::Serialize)]
struct CredentialPeersEntry {
    credential_id: String,
    peers: Vec<CredentialPeerNode>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct CredentialPeerNode {
    peer_id: u32,
    ipv4: Option<String>,
    ipv6: Option<String>,
    hostname: String,
}

fn build_credential_peers(
    credentials: Vec<CredentialInfo>,
    peers: Vec<PeerInfo>,
    routes: Vec<ApiRoute>,
) -> CredentialPeersData {
    let routes = routes
        .into_iter()
        .map(|route| (route.peer_id, route))
        .collect::<HashMap<_, _>>();
    let mut peers_by_fingerprint = HashMap::<String, BTreeMap<u32, CredentialPeerNode>>::new();
    for peer in peers {
        for conn in &peer.conns {
            if conn.is_closed
                || conn.peer_identity_type != PeerIdentityType::Credential as i32
                || !matches!(
                    SecureAuthLevel::try_from(conn.secure_auth_level),
                    Ok(SecureAuthLevel::PeerVerified | SecureAuthLevel::NetworkSecretConfirmed)
                )
                || conn.noise_remote_static_pubkey.len() != 32
            {
                continue;
            }
            // Match the SHA-256 fingerprint returned by ListCredentials. Only
            // authenticated remote connection keys identify credential users;
            // route advertisements alone do not establish this association.
            let fingerprint = Sha256::digest(&conn.noise_remote_static_pubkey)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let route = routes.get(&peer.peer_id);
            peers_by_fingerprint
                .entry(fingerprint)
                .or_default()
                .entry(peer.peer_id)
                .or_insert_with(|| CredentialPeerNode {
                    peer_id: peer.peer_id,
                    ipv4: route
                        .and_then(|route| route.ipv4_addr)
                        .and_then(|inet| inet.address)
                        .map(|address| address.to_string()),
                    ipv6: route
                        .and_then(|route| route.ipv6_addr)
                        .and_then(|inet| inet.address)
                        .map(|address| address.to_string()),
                    hostname: route
                        .map(|route| route.hostname.clone())
                        .unwrap_or_default(),
                });
        }
    }
    let mut credentials = credentials
        .into_iter()
        .map(|credential| CredentialPeersEntry {
            peers: peers_by_fingerprint
                .get(&credential.public_key_fingerprint)
                .map(|peers| peers.values().cloned().collect())
                .unwrap_or_default(),
            credential_id: credential.credential_id,
        })
        .collect::<Vec<_>>();
    credentials.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
    CredentialPeersData { credentials }
}

fn format_credential_peers(data: &CredentialPeersData) -> String {
    if data.credentials.is_empty() {
        return "No active credentials".to_owned();
    }
    let mut builder = tabled::builder::Builder::default();
    builder.push_record(["Credential ID", "Peer ID", "IPv4", "IPv6", "Hostname"]);
    for credential in &data.credentials {
        if credential.peers.is_empty() {
            builder.push_record([&credential.credential_id, "no direct peers", "-", "-", "-"]);
        }
        for peer in &credential.peers {
            builder.push_record([
                &credential.credential_id,
                &peer.peer_id.to_string(),
                peer.ipv4.as_deref().unwrap_or("-"),
                peer.ipv6.as_deref().unwrap_or("-"),
                &peer.hostname,
            ]);
        }
    }
    builder.build().with(Style::rounded()).to_string()
}

fn overlay_owner(route: &ApiRoute) -> Option<u32> {
    route.feature_flag.as_ref()?.overlay_owner_peer_id
}

fn route_display_name(route: &ApiRoute) -> String {
    if route.hostname.is_empty() && overlay_owner(route).is_some() {
        format!("overlay-{}", route.peer_id)
    } else {
        route.hostname.clone()
    }
}

fn peer_cost(route: &ApiRoute, local_peer_id: u32) -> String {
    if route.cost == 1 && overlay_owner(route) == Some(local_peer_id) {
        "ring".to_owned()
    } else {
        cost_to_str(route.cost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use easytier::proto::api::instance::PeerConnInfo;

    #[test]
    fn relay_traffic_parses_sizes_and_durations() {
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert_eq!(parse_byte_size("512K").unwrap(), 512 * 1024);
        assert_eq!(parse_byte_size("2M").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_byte_size("1.5MB").unwrap(), 3 * 512 * 1024);
        assert_eq!(parse_byte_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert!(parse_byte_size("abc").is_err());
        assert!(parse_byte_size("-1M").is_err());

        assert_eq!(parse_duration_secs("90").unwrap(), 90);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("12h").unwrap(), 43_200);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert!(parse_duration_secs("soon").is_err());
    }

    #[test]
    fn relay_traffic_subcommands_parse() {
        let cli =
            Cli::try_parse_from(["easytier-cli", "relay-traffic", "limit", "net-a", "2M"]).unwrap();
        assert!(matches!(
            cli.sub_command,
            SubCommand::RelayTraffic(RelayTrafficArgs {
                sub_command: Some(RelayTrafficSubCommand::Limit { rate, .. })
            }) if rate == 2 * 1024 * 1024
        ));
        let cli =
            Cli::try_parse_from(["easytier-cli", "relay", "ban", "net-a", "-d", "1h"]).unwrap();
        assert!(matches!(
            cli.sub_command,
            SubCommand::RelayTraffic(RelayTrafficArgs {
                sub_command: Some(RelayTrafficSubCommand::Ban {
                    duration: Some(3600),
                    ..
                })
            })
        ));
        for (arg, expected) in [
            ("6M", TotalLimitArg::Bps(6 * 1024 * 1024)),
            ("0", TotalLimitArg::Bps(0)),
            ("config", TotalLimitArg::Config),
            ("CONFIG", TotalLimitArg::Config),
        ] {
            let cli = Cli::try_parse_from(["easytier-cli", "relay", "total-limit", arg]).unwrap();
            assert!(matches!(
                cli.sub_command,
                SubCommand::RelayTraffic(RelayTrafficArgs {
                    sub_command: Some(RelayTrafficSubCommand::TotalLimit { rate })
                }) if rate == expected
            ));
        }
        assert!(Cli::try_parse_from(["easytier-cli", "relay", "total-limit", "lots"]).is_err());
    }

    #[cfg(feature = "websocket")]
    #[test]
    fn mapped_listener_accepts_wss_with_default_port() {
        let url = CommandHandler::mapped_listener_validate_url("wss://example.com/path").unwrap();
        assert_eq!(url.port_or_known_default(), Some(443));
        assert_eq!(url.path(), "/path");
    }

    #[test]
    fn mapped_listener_rejects_invalid_urls() {
        assert!(CommandHandler::mapped_listener_validate_url("not a URL").is_err());
        assert!(CommandHandler::mapped_listener_validate_url("ring://peer-id").is_err());
    }

    #[test]
    fn instance_id_and_name_are_mutually_exclusive() {
        let id = "12345678-1234-1234-1234-123456789abc";
        let err = Cli::try_parse_from([
            "easytier-cli",
            "--instance-id",
            id,
            "--instance-name",
            "mesh",
            "peer",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

        Cli::try_parse_from(["easytier-cli", "--instance-id", id, "peer"]).unwrap();
        Cli::try_parse_from(["easytier-cli", "--instance-name", "mesh", "peer"]).unwrap();
    }

    #[test]
    fn acl_set_parses_all_json_forms() {
        let acl = serde_json::json!({"acl_v1": {"chains": [{
            "name": "inbound", "chain_type": 1, "rules": [{"protocol": 3, "action": 1}]
        }]}});
        let expected: Acl = serde_json::from_value(acl.clone()).unwrap();
        for (form, input) in [
            ("direct", acl.clone()),
            ("wrapped", serde_json::json!({"acl": acl})),
            (
                "request",
                serde_json::json!({"patch": {"acl": {"acl": acl}}}),
            ),
        ] {
            assert_eq!(parse_acl(&input.to_string()).unwrap(), expected, "{form}");
        }
    }

    #[test]
    fn dns_commands_parse_and_files_preserve_clear_semantics() {
        let cli = Cli::try_parse_from([
            "easytier-cli",
            "--instance-name",
            "mesh",
            "dns",
            "set",
            "--file",
            "dns.toml",
        ])
        .unwrap();
        assert!(matches!(
            cli.sub_command,
            SubCommand::Dns(DnsArgs {
                sub_command: DnsSubCommand::Set { .. }
            })
        ));
        let patch = parse_dns_file("[dns]\ndomain = 'mesh.test'\n").unwrap();
        assert_eq!(patch.domain.as_deref(), Some("mesh.test"));
        assert!(patch.zone.is_none());
        let patch = parse_dns_file("[dns]\nzone = []\n").unwrap();
        assert!(patch.zone.unwrap().items.is_empty());
        let patch = parse_dns_file(
            r#"[[dns.zone]]
origin = "records.test"
records = [
    { name = "nas", type = "A", value = "192.0.2.10" },
    { name = "info", type = "TXT", value = '"literal ; \" \\" "tail"' },
]
"#,
        )
        .unwrap();
        easytier_core::config::dns::compile_dns(&patch).unwrap();
        let records = patch.zone.unwrap().items.remove(0).records.unwrap().items;
        assert_eq!(
            records[0].r#type,
            easytier_proto::core_config::DnsRecordType::A as i32
        );
        assert_eq!(
            records[1].value.as_deref(),
            Some(r#""literal ; \" \\" "tail""#)
        );
        assert!(parse_dns_file("hostname = 'unrelated'\n[dns]\nzone = []").is_err());
        assert!(parse_dns_file("").is_err());
    }

    const CREDENTIAL_FINGERPRINT: &str =
        "4bb06f8e4e3a7715d201d573d0aa423762e55dabd61a2c02278fa56cc6d294e0";

    fn credential(id: &str) -> CredentialInfo {
        CredentialInfo {
            credential_id: id.to_owned(),
            public_key_fingerprint: CREDENTIAL_FINGERPRINT.to_owned(),
            ..Default::default()
        }
    }

    fn credential_peer(peer_id: u32) -> PeerInfo {
        PeerInfo {
            peer_id,
            conns: vec![PeerConnInfo {
                peer_id,
                noise_remote_static_pubkey: vec![7; 32],
                peer_identity_type: PeerIdentityType::Credential as i32,
                secure_auth_level: SecureAuthLevel::PeerVerified as i32,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn overlay_labels_distinguish_local_ring_from_remote_routes() {
        let mut route = ApiRoute {
            peer_id: 42,
            cost: 1,
            ..Default::default()
        };
        assert_eq!(route_display_name(&route), "");
        assert_eq!(peer_cost(&route, 7), "p2p");

        route
            .feature_flag
            .get_or_insert_default()
            .overlay_owner_peer_id = Some(7);
        assert_eq!(route_display_name(&route), "overlay-42");
        assert_eq!(peer_cost(&route, 7), "ring");
        route.cost = 2;
        assert_eq!(peer_cost(&route, 8), "relay(2)");
        route.hostname = "named".into();
        assert_eq!(route_display_name(&route), "named");
    }

    fn credential_route(peer_id: u32, ipv4: &str) -> ApiRoute {
        ApiRoute {
            peer_id,
            ipv4_addr: Some(ipv4.parse().unwrap()),
            ipv6_addr: Some("fd00::2/64".parse().unwrap()),
            hostname: format!("peer-{peer_id}"),
            ..Default::default()
        }
    }

    #[test]
    fn credential_peers_command_parses_without_changing_list() {
        let cli = Cli::try_parse_from([
            "easytier-cli",
            "-n",
            "network",
            "-o",
            "json",
            "credential",
            "peers",
        ])
        .unwrap();
        assert_eq!(cli.instance_select.name.as_deref(), Some("network"));
        assert_eq!(cli.output_format, OutputFormat::Json);
        assert!(matches!(
            cli.sub_command,
            SubCommand::Credential(CredentialArgs {
                sub_command: CredentialSubCommand::Peers,
            })
        ));
        let cli = Cli::try_parse_from(["easytier-cli", "credential", "list"]).unwrap();
        assert!(matches!(
            cli.sub_command,
            SubCommand::Credential(CredentialArgs {
                sub_command: CredentialSubCommand::List,
            })
        ));
    }

    #[test]
    fn credential_peers_matches_remote_fingerprint_and_virtual_addresses() {
        let data = build_credential_peers(
            vec![credential("user")],
            vec![credential_peer(42)],
            vec![credential_route(42, "10.252.9.2/24")],
        );
        let peer = &data.credentials[0].peers[0];
        assert_eq!(peer.peer_id, 42);
        assert_eq!(peer.ipv4.as_deref(), Some("10.252.9.2"));
        assert_eq!(peer.ipv6.as_deref(), Some("fd00::2"));
        assert_eq!(peer.hostname, "peer-42");
        let json = serde_json::to_value(&data).unwrap();
        assert_eq!(json["credentials"][0]["credential_id"], "user");
        assert_eq!(json["credentials"][0]["peers"][0]["peer_id"], 42);
        assert_eq!(json["credentials"][0]["peers"][0]["ipv4"], "10.252.9.2");
        let json = json.to_string();
        assert!(!json.contains("secret"));
        assert!(!json.contains("pubkey"));
        assert!(!json.contains("fingerprint"));
        let table = format_credential_peers(&data);
        assert!(table.contains("10.252.9.2"));
        assert!(table.contains("fd00::2"));
        assert!(table.contains("peer-42"));
    }

    #[test]
    fn credential_peers_supports_reuse_and_deduplicates_connections() {
        let mut peer = credential_peer(9);
        peer.conns.push(peer.conns[0].clone());
        let data = build_credential_peers(
            vec![credential("user")],
            vec![peer, credential_peer(2)],
            vec![
                credential_route(9, "10.252.9.9/24"),
                credential_route(2, "10.252.9.2/24"),
            ],
        );
        let peers = &data.credentials[0].peers;
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].peer_id, 2);
        assert_eq!(peers[1].peer_id, 9);
    }

    #[test]
    fn credential_peers_ignores_closed_unverified_and_noncredential_connections() {
        let original = credential_peer(42);
        let mut variants = Vec::new();
        let mut closed = original.clone();
        closed.conns[0].is_closed = true;
        variants.push(closed);
        for identity in [PeerIdentityType::Admin, PeerIdentityType::SharedNode] {
            let mut peer = original.clone();
            peer.conns[0].peer_identity_type = identity as i32;
            variants.push(peer);
        }
        for auth in [
            SecureAuthLevel::None as i32,
            SecureAuthLevel::EncryptedUnauthenticated as i32,
            999,
        ] {
            let mut peer = original.clone();
            peer.conns[0].secure_auth_level = auth;
            variants.push(peer);
        }
        for key in [Vec::new(), vec![7; 31], vec![7; 33], vec![8; 32]] {
            let mut peer = original.clone();
            peer.conns[0].noise_remote_static_pubkey = key;
            // A matching local key must not associate a different remote key.
            peer.conns[0].noise_local_static_pubkey = vec![7; 32];
            variants.push(peer);
        }
        for peer in variants {
            let data = build_credential_peers(
                vec![credential("user")],
                vec![peer],
                vec![credential_route(42, "10.252.9.2/24")],
            );
            assert!(data.credentials[0].peers.is_empty());
        }
    }

    #[test]
    fn credential_peers_keeps_unmatched_credentials_without_claiming_global_offline_status() {
        let mut legacy = credential("legacy");
        legacy.public_key_fingerprint.clear();
        let data = build_credential_peers(
            vec![credential("user"), legacy],
            Vec::new(),
            // A route without an authenticated direct connection is not a match.
            vec![credential_route(42, "10.252.9.2/24")],
        );
        assert_eq!(data.credentials[0].credential_id, "legacy");
        assert_eq!(data.credentials[1].credential_id, "user");
        assert!(data.credentials.iter().all(|entry| entry.peers.is_empty()));
        assert_eq!(
            serde_json::to_value(&data).unwrap()["credentials"][0]["peers"],
            serde_json::json!([])
        );
        let table = format_credential_peers(&data);
        assert!(table.contains("no direct peers"));
        assert!(!table.contains("offline"));
    }

    #[test]
    fn credential_peers_does_not_attribute_relayed_nodes_to_the_next_hop() {
        let mut relayed = credential_route(42, "10.252.9.42/24");
        relayed.next_hop_peer_id = 7;
        let mut legacy = credential("legacy");
        legacy.public_key_fingerprint.clear();
        let data = build_credential_peers(
            vec![credential("user"), legacy],
            vec![credential_peer(7)],
            vec![credential_route(7, "10.252.9.7/24"), relayed],
        );
        assert!(data.credentials[0].peers.is_empty());
        let peers = &data.credentials[1].peers;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].peer_id, 7);
        assert_eq!(peers[0].ipv4.as_deref(), Some("10.252.9.7"));
    }

    #[test]
    fn credential_peers_keeps_connected_nodes_with_missing_route_addresses() {
        for routes in [
            Vec::new(),
            vec![ApiRoute {
                peer_id: 42,
                ipv4_addr: Some(Default::default()),
                ipv6_addr: Some(Default::default()),
                ..Default::default()
            }],
        ] {
            let data =
                build_credential_peers(vec![credential("user")], vec![credential_peer(42)], routes);
            let peer = &data.credentials[0].peers[0];
            assert_eq!(peer.peer_id, 42);
            assert!(peer.ipv4.is_none());
            assert!(peer.ipv6.is_none());
            assert_eq!(peer.hostname, "");
            assert_eq!(
                serde_json::to_value(&data).unwrap()["credentials"][0]["peers"][0]["ipv4"],
                serde_json::Value::Null
            );
        }
    }

    #[test]
    fn credential_peers_does_not_associate_another_credentials_key() {
        let mut other = credential("other");
        other.public_key_fingerprint = "0".repeat(64);
        let data = build_credential_peers(
            vec![other, credential("user")],
            vec![credential_peer(42)],
            vec![credential_route(42, "10.252.9.2/24")],
        );
        assert!(data.credentials[0].peers.is_empty());
        assert_eq!(data.credentials[1].peers.len(), 1);
    }

    #[test]
    fn credential_peers_handles_an_empty_credential_list() {
        let data = build_credential_peers(
            Vec::new(),
            vec![credential_peer(42)],
            vec![credential_route(42, "10.252.9.2/24")],
        );
        assert!(data.credentials.is_empty());
        assert_eq!(format_credential_peers(&data), "No active credentials");
    }

    #[test]
    fn missing_web_client_service_matches_raw_service_name() {
        let error = RpcError::InvalidServiceKey("WebClientService".to_string(), "".to_string());

        assert!(is_missing_web_client_service(&error));
    }

    #[test]
    fn missing_web_client_service_matches_serialized_service_name() {
        let error = RpcError::InvalidServiceKey("\"WebClientService\"".to_string(), "".to_string());

        assert!(is_missing_web_client_service(&error));
    }

    #[test]
    fn missing_web_client_service_rejects_other_services() {
        let error = RpcError::InvalidServiceKey("PeerManageRpc".to_string(), "".to_string());

        assert!(!is_missing_web_client_service(&error));
    }

    #[test]
    fn vpn_portal_client_requires_a_complete_ipv4_cidr() {
        let client = parse_vpn_portal_client_cidr("10.90.0.2/16").unwrap();
        assert_eq!(client.to_string(), "10.90.0.2/16");
        assert!(parse_vpn_portal_client_cidr("10.90.0.2").is_err());
    }

    #[test]
    fn proxy_cidrs_are_displayed_one_per_line() {
        assert_eq!(
            format_proxy_cidrs("10.0.0.0/24, 192.168.0.0/16"),
            "10.0.0.0/24\n192.168.0.0/16"
        );
        assert_eq!(format_proxy_cidrs("10.0.0.0/24"), "10.0.0.0/24");
        assert_eq!(format_proxy_cidrs(""), "");
    }

    #[test]
    fn route_column_priority_preserves_proxy_cidrs() {
        let headers = [
            "ipv4",
            "hostname",
            "proxy_cidrs",
            "next_hop_ipv4",
            "next_hop_hostname",
            "next_hop_lat",
            "path_len",
            "path_latency",
            "next_hop_ipv4_lat_first",
            "next_hop_hostname_lat_first",
            "path_len_lat_first",
            "path_latency_lat_first",
            "version",
        ]
        .map(str::to_string);
        let col_widths = headers
            .iter()
            .map(|header| text_width(header))
            .collect::<Vec<_>>();
        let drop_indices = header_indices(&headers, ROUTE_DROP_COLUMNS);

        let (active, dropped, total_width) =
            select_columns_to_drop(Some(79), &drop_indices, &col_widths);

        let proxy_index = headers
            .iter()
            .position(|header| header == "proxy_cidrs")
            .unwrap();
        assert!(active[proxy_index]);
        assert!(!dropped.contains(&proxy_index));
        assert!(total_width <= 79);
    }

    fn parse_install_core_args(argv: &[&str]) -> Vec<OsString> {
        let cli = Cli::try_parse_from(argv).expect("failed to parse cli");
        let SubCommand::Service(service_args) = cli.sub_command else {
            panic!("not a service subcommand");
        };
        let ServiceSubCommand::Install(install_args) = service_args.sub_command else {
            panic!("not an install subcommand");
        };
        install_args.core_args.expect("no core args")
    }

    #[test]
    fn install_core_args_do_not_include_the_flag_itself() {
        // trailing_var_arg used to collect the "--core-args" token itself into
        // the value, breaking the installed service's command line.
        let args = parse_install_core_args(&[
            "easytier-cli",
            "service",
            "install",
            "--core-args",
            "--daemon",
            "--config-dir",
            "/nonexistent",
        ]);
        assert_eq!(args, vec!["--daemon", "--config-dir", "/nonexistent"]);
    }

    #[test]
    fn install_core_args_support_equals_form() {
        let args = parse_install_core_args(&[
            "easytier-cli",
            "service",
            "install",
            "--core-args=--daemon",
        ]);
        assert_eq!(args, vec!["--daemon"]);
    }

    #[test]
    fn install_options_before_core_args_still_parse() {
        let cli = Cli::try_parse_from([
            "easytier-cli",
            "service",
            "install",
            "--disable-autostart",
            "true",
            "--core-args",
            "--daemon",
        ])
        .expect("failed to parse cli");
        let SubCommand::Service(service_args) = cli.sub_command else {
            panic!("not a service subcommand");
        };
        let ServiceSubCommand::Install(install_args) = service_args.sub_command else {
            panic!("not an install subcommand");
        };
        assert_eq!(install_args.disable_autostart, Some(true));
        assert_eq!(
            install_args.core_args.expect("no core args"),
            vec!["--daemon"]
        );
    }
}

fn format_proxy_cidrs(value: &str) -> String {
    value
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(serde::Serialize)]
struct PeerListData {
    node_info: NodeInfo,
    peer_routes: Vec<PeerRoutePair>,
}

#[derive(serde::Serialize)]
struct RouteListData {
    node_info: NodeInfo,
    peer_routes: Vec<PeerRoutePair>,
}

struct PeerIpv6DataRaw {
    node_info: NodeInfo,
    routes: Vec<ApiRoute>,
    provider_info: ListPublicIpv6InfoResponse,
}

#[derive(serde::Serialize)]
struct PeerCenterRowData {
    node_id: String,
    hostname: String,
    ipv4: String,
    direct_peers: Vec<PeerCenterDirectPeerData>,
}

#[derive(serde::Serialize)]
struct PeerCenterDirectPeerData {
    node_id: String,
    hostname: String,
    ipv4: String,
    latency_ms: i32,
}

impl<'a> CommandHandler<'a> {
    fn has_explicit_instance_selector(&self) -> bool {
        self.instance_select.id.is_some() || self.instance_select.name.is_some()
    }

    fn scoped_to_instance(&self, target: &InstanceTarget) -> Self {
        Self {
            client: self.client.clone(),
            verbose: self.verbose,
            output_format: self.output_format,
            no_trunc: self.no_trunc,
            instance_select: self.instance_select,
            instance_selector: target.identifier.clone(),
            resolved_target: Some(target.clone()),
        }
    }

    fn print_target_header(&self, target: &InstanceTarget) {
        println!("== {} ==", target.label());
    }

    async fn get_manage_client(
        &self,
    ) -> Result<Box<dyn WebClientService<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<WebClientServiceClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get manage client")?)
    }

    async fn fanout_targets(&self) -> Result<Option<Vec<InstanceTarget>>, Error> {
        if self.resolved_target.is_some() || self.has_explicit_instance_selector() {
            return Ok(None);
        }

        let client = self.get_manage_client().await?;
        let list_response = match client
            .list_network_instance(BaseController::default(), ListNetworkInstanceRequest {})
            .await
        {
            Ok(response) => response,
            Err(error) if is_missing_web_client_service(&error) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let inst_ids = list_response
            .inst_ids
            .into_iter()
            .map(uuid::Uuid::from)
            .collect::<Vec<_>>();

        if inst_ids.is_empty() {
            return Err(anyhow::anyhow!("no running instances found"));
        }

        let metas = client
            .list_network_instance_meta(
                BaseController::default(),
                ListNetworkInstanceMetaRequest {
                    inst_ids: inst_ids.iter().cloned().map(Into::into).collect(),
                },
            )
            .await?
            .metas;

        let mut name_map = HashMap::new();
        for meta in metas {
            if let Some(inst_id) = meta.inst_id {
                name_map.insert(
                    uuid::Uuid::from(inst_id),
                    if meta.instance_name.is_empty() {
                        meta.network_name
                    } else {
                        meta.instance_name
                    },
                );
            }
        }

        let mut targets = inst_ids
            .into_iter()
            .map(|inst_id| InstanceTarget {
                identifier: InstanceIdentifier {
                    selector: Some(Selector::Id(inst_id.into())),
                },
                instance_id: inst_id.to_string(),
                instance_name: name_map.remove(&inst_id).unwrap_or_default(),
            })
            .collect::<Vec<_>>();

        targets.sort_by_key(|a| a.label());
        Ok(Some(targets))
    }

    async fn collect_instance_results<T, F>(
        &self,
        fetch: F,
    ) -> Result<Vec<InstanceResult<T>>, Error>
    where
        F: for<'b> Fn(&'b CommandHandler<'a>) -> LocalBoxFuture<'b, T>,
    {
        if let Some(targets) = self.fanout_targets().await? {
            let mut results = Vec::with_capacity(targets.len());
            for target in targets {
                let scoped = self.scoped_to_instance(&target);
                let value = fetch(&scoped)
                    .await
                    .with_context(|| format!("instance {}", target.label()))?;
                results.push(InstanceResult::new(Some(target), value));
            }
            Ok(results)
        } else {
            Ok(vec![InstanceResult::new(None, fetch(self).await?)])
        }
    }

    async fn apply_to_instances<F>(&self, apply: F) -> Result<(), Error>
    where
        F: for<'b> Fn(&'b CommandHandler<'a>) -> LocalBoxFuture<'b, ()>,
    {
        self.collect_instance_results(apply).await?;
        Ok(())
    }

    fn print_results<T>(
        &self,
        results: &[InstanceResult<T>],
        mut render: impl FnMut(&T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let multi = results.len() > 1;
        for (idx, result) in results.iter().enumerate() {
            if multi {
                if idx > 0 {
                    println!();
                }
                if let Some(target) = result.target.as_ref() {
                    self.print_target_header(target);
                }
            }
            render(&result.value)?;
        }
        Ok(())
    }

    fn print_json_results<T: serde::Serialize>(
        &self,
        results: Vec<InstanceResult<T>>,
    ) -> Result<(), Error> {
        if results.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&results[0].value)?);
            return Ok(());
        }

        let wrapped = results
            .into_iter()
            .map(|result| {
                let target = result
                    .target
                    .ok_or_else(|| anyhow::anyhow!("missing instance target for multi-result"))?;
                Ok(serde_json::json!({
                    "instance_id": target.instance_id,
                    "instance_name": target.instance_name,
                    "result": result.value,
                }))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        println!("{}", serde_json::to_string_pretty(&wrapped)?);
        Ok(())
    }

    async fn get_peer_manager_client(
        &self,
    ) -> Result<Box<dyn PeerManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<PeerManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get peer manager client")?)
    }

    async fn get_connector_manager_client(
        &self,
    ) -> Result<Box<dyn ConnectorManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<ConnectorManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get connector manager client")?)
    }

    async fn get_mapped_listener_manager_client(
        &self,
    ) -> Result<Box<dyn MappedListenerManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<MappedListenerManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get mapped listener manager client")?)
    }

    async fn get_peer_center_client(
        &self,
    ) -> Result<Box<dyn PeerCenterRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<PeerCenterRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get peer center client")?)
    }

    async fn get_vpn_portal_client(
        &self,
    ) -> Result<Box<dyn VpnPortalRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<VpnPortalRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get vpn portal client")?)
    }

    async fn get_acl_manager_client(
        &self,
    ) -> Result<Box<dyn AclManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<AclManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get acl manager client")?)
    }

    async fn get_tcp_proxy_client(
        &self,
        transport_type: &str,
    ) -> Result<Box<dyn TcpProxyRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<TcpProxyRpcClientFactory<BaseController>>(transport_type.to_string())
            .await
            .with_context(|| "failed to get vpn portal client")?)
    }

    async fn get_port_forward_manager_client(
        &self,
    ) -> Result<Box<dyn PortForwardManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<PortForwardManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get port forward manager client")?)
    }

    async fn get_stats_client(
        &self,
    ) -> Result<Box<dyn StatsRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<StatsRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get stats client")?)
    }

    async fn get_logger_client(
        &self,
    ) -> Result<Box<dyn LoggerRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<LoggerRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get logger client")?)
    }

    async fn get_config_client(
        &self,
    ) -> Result<Box<dyn ConfigRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<ConfigRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get config client")?)
    }

    async fn get_credential_client(
        &self,
    ) -> Result<Box<dyn CredentialManageRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<CredentialManageRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get credential client")?)
    }

    async fn get_foreign_traffic_client(
        &self,
    ) -> Result<Box<dyn ForeignNetworkTrafficRpc<Controller = BaseController>>, Error> {
        Ok(self
            .client
            .lock()
            .await
            .scoped_client::<ForeignNetworkTrafficRpcClientFactory<BaseController>>("".to_string())
            .await
            .with_context(|| "failed to get foreign network traffic client")?)
    }

    async fn fetch_foreign_network_traffic(
        &self,
    ) -> Result<ListForeignNetworkTrafficResponse, Error> {
        Ok(self
            .get_foreign_traffic_client()
            .await?
            .list_foreign_network_traffic(
                BaseController::default(),
                ListForeignNetworkTrafficRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?)
    }

    async fn handle_relay_traffic_list(&self, show_all: bool) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_foreign_network_traffic()))
            .await?;
        let results = results
            .into_iter()
            .map(|result| {
                result.map(|mut response| {
                    if !show_all {
                        response.networks.retain(|n| n.online || n.banned);
                    }
                    response
                })
            })
            .collect::<Vec<_>>();

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        #[derive(tabled::Tabled, serde::Serialize)]
        struct RelayTrafficRow {
            #[tabled(rename = "network")]
            network: String,
            #[tabled(rename = "peers")]
            peers: String,
            #[tabled(rename = "rate")]
            rate: String,
            #[tabled(rename = "peak")]
            peak: String,
            #[tabled(rename = "period used")]
            period: String,
            #[tabled(rename = "total relayed")]
            total: String,
            #[tabled(rename = "dropped")]
            dropped: String,
            #[tabled(rename = "limit")]
            limit: String,
            #[tabled(rename = "status")]
            status: String,
        }

        let rate = |bps: u64| format!("{}/s", format_size(bps, humansize::BINARY));
        let size = |bytes: u64| format_size(bytes, humansize::BINARY);

        self.print_results(&results, |response| {
            if let Some(policy) = &response.policy {
                let quota = policy
                    .quota_bytes
                    .map(|q| format!("{} per {}s", size(q), policy.period_secs))
                    .unwrap_or_else(|| "unlimited".to_string());
                let exceeded = match (policy.quota_bytes, policy.exceeded_bps) {
                    (None, _) => String::new(),
                    (Some(_), Some(bps)) => format!(", then throttle to {}", rate(bps)),
                    (Some(_), None) => ", then ban until period ends".to_string(),
                };
                let global = policy
                    .global_relay_bps_limit
                    .map(|bps| format!(", global per-network limit {}", rate(bps)))
                    .unwrap_or_default();
                let blacklist = if policy.blacklist.trim().is_empty() {
                    String::new()
                } else {
                    format!(", blacklist: {}", policy.blacklist)
                };
                println!("quota: {quota}{exceeded}{global}{blacklist}");
                let total_limit = match policy.total_relay_bps_limit {
                    Some(bps) => format!(
                        "{} of {}{}",
                        rate(policy.total_current_bps),
                        rate(bps),
                        if policy.total_relay_limit_overridden {
                            " (runtime override)"
                        } else {
                            ""
                        }
                    ),
                    None => format!(
                        "{} (unlimited{})",
                        rate(policy.total_current_bps),
                        if policy.total_relay_limit_overridden {
                            ", runtime override"
                        } else {
                            ""
                        }
                    ),
                };
                println!(
                    "total relay: {total_limit}, dropped by total limit: {}",
                    size(policy.total_dropped_bytes)
                );
            }
            if response.networks.is_empty() {
                println!("No foreign network traffic yet");
                return Ok(());
            }
            let rows = response
                .networks
                .iter()
                .map(|n| {
                    let mut limits = Vec::new();
                    if let Some(bps) = n.manual_limit_bps {
                        limits.push(format!("manual {}", rate(bps)));
                    }
                    if let Some(bps) = n.quota_limit_bps {
                        limits.push(format!("quota {}", rate(bps)));
                    }
                    let status = if n.banned {
                        let until = n
                            .ban_until_unix
                            .map(|t| format!(" until {}", format_unix_time(t)))
                            .unwrap_or_default();
                        format!(
                            "BANNED{}{}{}",
                            if n.ban_by_quota { " (quota)" } else { "" },
                            until,
                            if n.ban_reason.is_empty() {
                                String::new()
                            } else {
                                format!(": {}", n.ban_reason)
                            }
                        )
                    } else if n.online {
                        "online".to_string()
                    } else {
                        format!(
                            "offline, last active {}",
                            format_unix_time(n.last_active_unix)
                        )
                    };
                    RelayTrafficRow {
                        network: n.network_name.clone(),
                        peers: n.peer_count.to_string(),
                        rate: rate(n.current_bps),
                        peak: rate(n.peak_bps),
                        period: match n.quota_bytes {
                            Some(quota) if quota > 0 => format!(
                                "{} / {} ({:.0}%)",
                                size(n.period_bytes),
                                size(quota),
                                n.period_bytes as f64 * 100.0 / quota as f64
                            ),
                            _ => size(n.period_bytes),
                        },
                        total: format!("{} ({} pkts)", size(n.relayed_bytes), n.relayed_packets),
                        dropped: size(n.dropped_bytes),
                        limit: if limits.is_empty() {
                            "-".to_string()
                        } else {
                            limits.join(", ")
                        },
                        status,
                    }
                })
                .collect::<Vec<_>>();
            print_output(
                &rows,
                self.output_format,
                &["status"],
                &["peak", "dropped", "total relayed"],
                self.no_trunc,
            )
        })
    }

    async fn handle_relay_traffic_control(
        &self,
        command: &RelayTrafficSubCommand,
    ) -> Result<(), Error> {
        let client = self.get_foreign_traffic_client().await?;
        let instance = Some(self.instance_selector.clone());
        let ctrl = BaseController::default;
        let message = match command {
            RelayTrafficSubCommand::List { .. } => unreachable!(),
            RelayTrafficSubCommand::Limit { network, rate } => {
                client
                    .set_foreign_network_rate_limit(
                        ctrl(),
                        SetForeignNetworkRateLimitRequest {
                            instance,
                            network_name: network.clone(),
                            bps_limit: *rate,
                        },
                    )
                    .await?;
                if *rate == 0 {
                    format!("removed relay rate limit of network {network}")
                } else {
                    format!(
                        "relay rate of network {network} limited to {}/s",
                        format_size(*rate, humansize::BINARY)
                    )
                }
            }
            RelayTrafficSubCommand::Unlimit { network } => {
                client
                    .set_foreign_network_rate_limit(
                        ctrl(),
                        SetForeignNetworkRateLimitRequest {
                            instance,
                            network_name: network.clone(),
                            bps_limit: 0,
                        },
                    )
                    .await?;
                format!("removed relay rate limit of network {network}")
            }
            RelayTrafficSubCommand::Ban {
                network,
                duration,
                reason,
            } => {
                let response = client
                    .ban_foreign_network(
                        ctrl(),
                        BanForeignNetworkRequest {
                            instance,
                            network_name: network.clone(),
                            duration_secs: duration.unwrap_or_default(),
                            reason: reason.clone().unwrap_or_default(),
                        },
                    )
                    .await?;
                format!(
                    "network {network} banned{}, {} peer(s) disconnected",
                    duration
                        .map(|d| format!(" for {d}s"))
                        .unwrap_or_else(|| " until unbanned".to_string()),
                    response.affected
                )
            }
            RelayTrafficSubCommand::Unban { network } => {
                let response = client
                    .unban_foreign_network(
                        ctrl(),
                        UnbanForeignNetworkRequest {
                            instance,
                            network_name: network.clone(),
                        },
                    )
                    .await?;
                if response.affected > 0 {
                    format!("network {network} unbanned")
                } else {
                    format!("network {network} was not banned")
                }
            }
            RelayTrafficSubCommand::Reset { network } => {
                let response = client
                    .reset_foreign_network_traffic(
                        ctrl(),
                        ResetForeignNetworkTrafficRequest {
                            instance,
                            network_name: network.clone().unwrap_or_default(),
                        },
                    )
                    .await?;
                format!("reset traffic counters of {} network(s)", response.affected)
            }
            RelayTrafficSubCommand::TotalLimit { rate } => {
                let (use_config, bps_limit) = match *rate {
                    TotalLimitArg::Config => (true, 0),
                    TotalLimitArg::Bps(bps) => (false, bps),
                };
                client
                    .set_foreign_relay_total_limit(
                        ctrl(),
                        SetForeignRelayTotalLimitRequest {
                            instance,
                            use_config,
                            bps_limit,
                        },
                    )
                    .await?;
                match *rate {
                    TotalLimitArg::Config => {
                        "total relay rate limit follows the config again".to_string()
                    }
                    TotalLimitArg::Bps(0) => {
                        "removed total relay rate limit (until restart)".to_string()
                    }
                    TotalLimitArg::Bps(bps) => format!(
                        "total relay rate of all foreign networks limited to {}/s (until restart)",
                        format_size(bps, humansize::BINARY)
                    ),
                }
            }
        };
        if *self.output_format == OutputFormat::Json {
            println!("{}", serde_json::json!({ "message": message }));
        } else {
            println!("{message}");
        }
        Ok(())
    }

    async fn list_peers(&self) -> Result<ListPeerResponse, Error> {
        let client = self.get_peer_manager_client().await?;
        let request = ListPeerRequest {
            instance: Some(self.instance_selector.clone()),
        };
        let response = client.list_peer(BaseController::default(), request).await?;
        Ok(response)
    }

    async fn list_routes(&self) -> Result<ListRouteResponse, Error> {
        let client = self.get_peer_manager_client().await?;
        let request = ListRouteRequest {
            instance: Some(self.instance_selector.clone()),
        };
        let response = client
            .list_route(BaseController::default(), request)
            .await?;
        Ok(response)
    }

    async fn list_peer_route_pair(&self) -> Result<Vec<PeerRoutePair>, Error> {
        let peers = self.list_peers().await?.peer_infos;
        let routes = self.list_routes().await?.routes;
        Ok(list_peer_route_pair(peers, routes))
    }

    async fn fetch_node_info(&self) -> Result<NodeInfo, Error> {
        self.get_peer_manager_client()
            .await?
            .show_node_info(
                BaseController::default(),
                ShowNodeInfoRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .node_info
            .ok_or(anyhow::anyhow!("node info not found"))
    }

    async fn fetch_peer_list_data(&self) -> Result<PeerListData, Error> {
        Ok(PeerListData {
            node_info: self.fetch_node_info().await?,
            peer_routes: self.list_peer_route_pair().await?,
        })
    }

    async fn fetch_route_dump(&self) -> Result<String, Error> {
        Ok(self
            .get_peer_manager_client()
            .await?
            .dump_route(
                BaseController::default(),
                DumpRouteRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .result)
    }

    async fn fetch_foreign_networks(
        &self,
        include_trusted_keys: bool,
    ) -> Result<ForeignNetworkMap, Error> {
        Ok(self
            .get_peer_manager_client()
            .await?
            .list_foreign_network(
                BaseController::default(),
                ListForeignNetworkRequest {
                    instance: Some(self.instance_selector.clone()),
                    include_trusted_keys,
                },
            )
            .await?
            .foreign_networks)
    }

    async fn fetch_global_foreign_networks(&self) -> Result<GlobalForeignNetworkMap, Error> {
        Ok(self
            .get_peer_manager_client()
            .await?
            .list_global_foreign_network(
                BaseController::default(),
                ListGlobalForeignNetworkRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .foreign_networks)
    }

    async fn fetch_route_list_data(&self) -> Result<RouteListData, Error> {
        Ok(RouteListData {
            node_info: self.fetch_node_info().await?,
            peer_routes: self.list_peer_route_pair().await?,
        })
    }

    async fn fetch_local_public_ipv6_info(&self) -> Result<ListPublicIpv6InfoResponse, Error> {
        Ok(self
            .get_peer_manager_client()
            .await?
            .list_public_ipv6_info(
                BaseController::default(),
                ListPublicIpv6InfoRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?)
    }

    async fn fetch_peer_ipv6_data(&self) -> Result<PeerIpv6DataRaw, Error> {
        Ok(PeerIpv6DataRaw {
            node_info: self.fetch_node_info().await?,
            routes: self.list_routes().await?.routes,
            provider_info: self.fetch_local_public_ipv6_info().await?,
        })
    }

    async fn fetch_connector_list(&self) -> Result<Vec<Connector>, Error> {
        Ok(self
            .get_connector_manager_client()
            .await?
            .list_connector(
                BaseController::default(),
                ListConnectorRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .connectors)
    }

    async fn fetch_acl_stats(&self) -> Result<Option<AclStats>, Error> {
        Ok(self
            .get_acl_manager_client()
            .await?
            .get_acl_stats(
                BaseController::default(),
                GetAclStatsRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .acl_stats)
    }

    async fn fetch_mapped_listener_list(&self) -> Result<Vec<MappedListener>, Error> {
        Ok(self
            .get_mapped_listener_manager_client()
            .await?
            .list_mapped_listener(
                BaseController::default(),
                ListMappedListenerRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .mappedlisteners)
    }

    async fn fetch_port_forward_list(&self) -> Result<ListPortForwardResponse, Error> {
        Ok(self
            .get_port_forward_manager_client()
            .await?
            .list_port_forward(
                BaseController::default(),
                ListPortForwardRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?)
    }

    async fn fetch_whitelist(&self) -> Result<GetWhitelistResponse, Error> {
        Ok(self
            .get_acl_manager_client()
            .await?
            .get_whitelist(
                BaseController::default(),
                GetWhitelistRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?)
    }

    async fn fetch_credential_list(&self) -> Result<ListCredentialsResponse, Error> {
        Ok(self
            .get_credential_client()
            .await?
            .list_credentials(
                BaseController::default(),
                ListCredentialsRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?)
    }

    async fn fetch_peer_center_rows(&self) -> Result<Vec<PeerCenterRowData>, Error> {
        struct PeerCenterNodeInfo {
            hostname: String,
            ipv4: String,
        }

        let resp = self
            .get_peer_center_client()
            .await?
            .get_global_peer_map(
                BaseController::default(),
                GetGlobalPeerMapRequest::default(),
            )
            .await?;
        let route_infos = self.list_peer_route_pair().await?;
        let node_id_to_node_info = DashMap::new();
        let node_info = self.fetch_node_info().await?;
        node_id_to_node_info.insert(
            node_info.peer_id,
            PeerCenterNodeInfo {
                hostname: node_info.hostname.clone(),
                ipv4: node_info.ipv4_addr,
            },
        );
        for route_info in route_infos {
            let Some(peer_id) = route_info.route.as_ref().map(|x| x.peer_id) else {
                continue;
            };
            node_id_to_node_info.insert(
                peer_id,
                PeerCenterNodeInfo {
                    hostname: route_info
                        .route
                        .as_ref()
                        .map(|x| x.hostname.clone())
                        .unwrap_or_default(),
                    ipv4: route_info
                        .route
                        .as_ref()
                        .and_then(|x| x.ipv4_addr)
                        .map(|x| x.to_string())
                        .unwrap_or_default(),
                },
            );
        }

        Ok(resp
            .global_peer_map
            .iter()
            .map(|(node_id, directs)| PeerCenterRowData {
                node_id: node_id.to_string(),
                hostname: node_id_to_node_info
                    .get(node_id)
                    .map(|x| x.hostname.clone())
                    .unwrap_or_default(),
                ipv4: node_id_to_node_info
                    .get(node_id)
                    .map(|x| x.ipv4.clone())
                    .unwrap_or_default(),
                direct_peers: directs
                    .direct_peers
                    .iter()
                    .map(|(k, v)| PeerCenterDirectPeerData {
                        node_id: k.to_string(),
                        hostname: node_id_to_node_info
                            .get(k)
                            .map(|x| x.hostname.clone())
                            .unwrap_or_default(),
                        ipv4: node_id_to_node_info
                            .get(k)
                            .map(|x| x.ipv4.clone())
                            .unwrap_or_default(),
                        latency_ms: v.latency_ms,
                    })
                    .collect(),
            })
            .collect())
    }

    async fn fetch_vpn_portal_info(&self) -> Result<VpnPortalInfo, Error> {
        Ok(self
            .get_vpn_portal_client()
            .await?
            .get_vpn_portal_info(
                BaseController::default(),
                GetVpnPortalInfoRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .vpn_portal_info
            .unwrap_or_default())
    }

    async fn fetch_stats(&self) -> Result<Vec<MetricSnapshot>, Error> {
        Ok(self
            .get_stats_client()
            .await?
            .get_stats(
                BaseController::default(),
                GetStatsRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .metrics)
    }

    async fn fetch_prometheus_stats(&self) -> Result<String, Error> {
        Ok(self
            .get_stats_client()
            .await?
            .get_prometheus_stats(
                BaseController::default(),
                GetPrometheusStatsRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .prometheus_text)
    }

    fn connector_validate_url(url: &str) -> Result<url::Url, Error> {
        let url = url::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid url ({url}): {e}"))?;
        TunnelScheme::try_from(&url).map_err(|_| {
            anyhow::anyhow!("unsupported scheme \"{}\" in url ({url})", url.scheme())
        })?;
        Ok(url)
    }

    async fn apply_connector_modify(
        &self,
        url: &str,
        action: ConfigPatchAction,
    ) -> Result<(), Error> {
        let url = match action {
            ConfigPatchAction::Add => Self::connector_validate_url(url)?,
            ConfigPatchAction::Remove => {
                url::Url::parse(url).map_err(|e| anyhow::anyhow!("invalid url ({url}): {e}"))?
            }
            ConfigPatchAction::Clear => {
                return Err(anyhow::anyhow!(
                    "unsupported connector patch action: {:?}",
                    action
                ));
            }
        };
        let client = self.get_config_client().await?;
        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                connectors: vec![UrlPatch {
                    action: action.into(),
                    url: Some(url.into()),
                }],
                ..Default::default()
            }),
        };
        let _response = client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_connector_modify(
        &self,
        url: &str,
        action: ConfigPatchAction,
    ) -> Result<(), Error> {
        let url = url.to_string();
        self.apply_to_instances(|handler| {
            let url = url.clone();
            Box::pin(async move { handler.apply_connector_modify(&url, action).await })
        })
        .await
    }

    async fn handle_peer_list(&self) -> Result<(), Error> {
        #[derive(tabled::Tabled, serde::Serialize)]
        struct PeerTableItem {
            #[tabled(rename = "ipv4")]
            cidr: String,
            #[tabled(skip)]
            ipv4: String,
            hostname: String,
            cost: String,
            #[tabled(rename = "lat(ms)")]
            lat_ms: String,
            #[tabled(rename = "loss")]
            loss_rate: String,
            #[tabled(rename = "rx")]
            rx_bytes: String,
            #[tabled(rename = "tx")]
            tx_bytes: String,
            #[tabled(rename = "tunnel")]
            tunnel_proto: String,
            #[tabled(rename = "NAT")]
            nat_type: String,
            #[tabled(skip)]
            id: String,
            version: String,
        }

        impl PeerTableItem {
            fn from_pair(p: &PeerRoutePair, local_peer_id: u32) -> Self {
                let route = p.route.clone().unwrap_or_default();
                let lat_ms = if route.cost == 1 {
                    p.get_latency_ms().unwrap_or(0.0)
                } else {
                    route.path_latency_latency_first() as f64
                };
                PeerTableItem {
                    cidr: route.ipv4_addr.map(|ip| ip.to_string()).unwrap_or_default(),
                    ipv4: route
                        .ipv4_addr
                        .map(|ip: easytier::proto::common::Ipv4Inet| ip.address.unwrap_or_default())
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    hostname: route_display_name(&route),
                    cost: peer_cost(&route, local_peer_id),
                    lat_ms: format!("{:.2}", lat_ms),
                    loss_rate: format!("{:.1}%", p.get_loss_rate().unwrap_or(0.0) * 100.0),
                    rx_bytes: format_size(p.get_rx_bytes().unwrap_or(0), humansize::DECIMAL),
                    tx_bytes: format_size(p.get_tx_bytes().unwrap_or(0), humansize::DECIMAL),
                    tunnel_proto: p.get_conn_protos().unwrap_or_default().join(","),
                    nat_type: p.get_udp_nat_type(),
                    id: route.peer_id.to_string(),
                    version: if route.version.is_empty() {
                        "unknown".to_string()
                    } else {
                        route.version
                    },
                }
            }
        }

        impl From<NodeInfo> for PeerTableItem {
            fn from(p: NodeInfo) -> Self {
                PeerTableItem {
                    cidr: p.ipv4_addr.clone(),
                    ipv4: Ipv4Inet::from_str(&p.ipv4_addr)
                        .map(|ip| ip.address().to_string())
                        .unwrap_or_default(),
                    hostname: p.hostname.clone(),
                    cost: "Local".to_string(),
                    lat_ms: "-".to_string(),
                    loss_rate: "-".to_string(),
                    rx_bytes: "-".to_string(),
                    tx_bytes: "-".to_string(),
                    tunnel_proto: "-".to_string(),
                    nat_type: if let Some(info) = p.stun_info {
                        info.udp_nat_type().as_str_name().to_string()
                    } else {
                        "Unknown".to_string()
                    },
                    id: p.peer_id.to_string(),
                    version: p.version,
                }
            }
        }

        let build_items = |data: &PeerListData| {
            let mut items = Vec::with_capacity(data.peer_routes.len() + 1);
            items.push(PeerTableItem::from(data.node_info.clone()));
            items.extend(
                data.peer_routes
                    .iter()
                    .map(|pair| PeerTableItem::from_pair(pair, data.node_info.peer_id)),
            );
            items.sort_by(|a, b| {
                use std::net::{IpAddr, Ipv4Addr};

                let a_is_local = a.cost == "Local";
                let b_is_local = b.cost == "Local";
                if a_is_local != b_is_local {
                    return if a_is_local {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    };
                }

                let a_is_public = a.hostname.starts_with(
                    easytier_core::peers::foreign_network::PUBLIC_SERVER_HOSTNAME_PREFIX,
                );
                let b_is_public = b.hostname.starts_with(
                    easytier_core::peers::foreign_network::PUBLIC_SERVER_HOSTNAME_PREFIX,
                );
                if a_is_public != b_is_public {
                    return if a_is_public {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    };
                }

                let a_ip = IpAddr::from_str(&a.ipv4).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                let b_ip = IpAddr::from_str(&b.ipv4).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                match a_ip.cmp(&b_ip) {
                    std::cmp::Ordering::Equal => a.hostname.cmp(&b.hostname),
                    other => other,
                }
            });
            items
        };

        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_peer_list_data()))
            .await?;

        if self.verbose {
            return self.print_json_results(
                results
                    .into_iter()
                    .map(|result| result.map(|data| data.peer_routes))
                    .collect(),
            );
        }
        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(
                results
                    .into_iter()
                    .map(|result| result.map(|data| build_items(&data)))
                    .collect(),
            );
        }

        self.print_results(&results, |data| {
            let items = build_items(data);
            print_output(
                &items,
                self.output_format,
                &["tunnel", "version"],
                &["version", "tunnel", "nat", "tx", "rx", "loss", "lat(ms)"],
                self.no_trunc,
            )
        })
    }

    async fn handle_peer_ipv6(&self) -> Result<(), Error> {
        #[derive(tabled::Tabled, serde::Serialize)]
        struct PeerIpv6NodeRow {
            peer_id: u32,
            hostname: String,
            inst_id: String,
            ipv4: String,
            public_ipv6_addr: String,
            provider_prefix: String,
        }

        #[derive(tabled::Tabled, serde::Serialize)]
        struct ProviderLeaseRow {
            peer_id: u32,
            inst_id: String,
            leased_addr: String,
            valid_until: String,
            reused: bool,
        }

        #[derive(serde::Serialize)]
        struct ProviderLeaseSection {
            provider_prefix: String,
            leases: Vec<ProviderLeaseRow>,
        }

        #[derive(serde::Serialize)]
        struct PeerIpv6View {
            nodes: Vec<PeerIpv6NodeRow>,
            local_provider: Option<ProviderLeaseSection>,
        }

        fn fmt_ipv6_inet(value: Option<easytier::proto::common::Ipv6Inet>) -> String {
            value
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_string())
        }

        fn fmt_valid_until(unix_seconds: i64) -> String {
            chrono::DateTime::<chrono::Utc>::from_timestamp(unix_seconds, 0)
                .map(|ts| {
                    ts.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string()
                })
                .unwrap_or_else(|| unix_seconds.to_string())
        }

        let build_view = |data: &PeerIpv6DataRaw| {
            let mut nodes = Vec::with_capacity(data.routes.len() + 1);
            nodes.push(PeerIpv6NodeRow {
                peer_id: data.node_info.peer_id,
                hostname: data.node_info.hostname.clone(),
                inst_id: data.node_info.inst_id.clone(),
                ipv4: data.node_info.ipv4_addr.clone(),
                public_ipv6_addr: fmt_ipv6_inet(data.node_info.public_ipv6_addr),
                provider_prefix: fmt_ipv6_inet(data.node_info.ipv6_public_addr_prefix),
            });
            nodes.extend(data.routes.iter().map(|route| {
                PeerIpv6NodeRow {
                    peer_id: route.peer_id,
                    hostname: route.hostname.clone(),
                    inst_id: route.inst_id.clone(),
                    ipv4: route
                        .ipv4_addr
                        .map(|ipv4| ipv4.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    public_ipv6_addr: fmt_ipv6_inet(route.public_ipv6_addr),
                    provider_prefix: fmt_ipv6_inet(route.ipv6_public_addr_prefix),
                }
            }));
            nodes.sort_by_key(|row| {
                (
                    row.peer_id != data.node_info.peer_id,
                    row.peer_id,
                    row.inst_id.clone(),
                )
            });

            let local_provider = data.provider_info.provider_prefix.map(|provider_prefix| {
                let mut leases = data
                    .provider_info
                    .provider_leases
                    .iter()
                    .map(|lease| ProviderLeaseRow {
                        peer_id: lease.peer_id,
                        inst_id: lease.inst_id.clone(),
                        leased_addr: fmt_ipv6_inet(lease.leased_addr),
                        valid_until: fmt_valid_until(lease.valid_until_unix_seconds),
                        reused: lease.reused,
                    })
                    .collect::<Vec<_>>();
                leases.sort_by_key(|lease| {
                    (
                        lease.peer_id,
                        lease.inst_id.clone(),
                        lease.leased_addr.clone(),
                    )
                });
                ProviderLeaseSection {
                    provider_prefix: provider_prefix.to_string(),
                    leases,
                }
            });

            PeerIpv6View {
                nodes,
                local_provider,
            }
        };

        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_peer_ipv6_data()))
            .await?;

        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(
                results
                    .into_iter()
                    .map(|result| result.map(|data| build_view(&data)))
                    .collect(),
            );
        }

        self.print_results(&results, |data| {
            let view = build_view(data);
            print_output(&view.nodes, self.output_format, &[], &[], self.no_trunc)?;

            if let Some(local_provider) = view.local_provider {
                println!();
                println!("Local provider prefix: {}", local_provider.provider_prefix);
                if local_provider.leases.is_empty() {
                    println!("No active provider leases");
                } else {
                    print_output(
                        &local_provider.leases,
                        self.output_format,
                        &[],
                        &[],
                        self.no_trunc,
                    )?;
                }
            }

            Ok(())
        })
    }

    async fn handle_route_dump(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_route_dump()))
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }
        self.print_results(&results, |result| {
            println!("response: {}", result);
            Ok(())
        })
    }

    async fn handle_foreign_network_list(&self, include_trusted_keys: bool) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| {
                Box::pin(handler.fetch_foreign_networks(include_trusted_keys))
            })
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |networks| {
            for (idx, (k, v)) in networks.iter().enumerate() {
                println!("{} Network Name: {}", idx + 1, k);
                for peer in v.peers.iter() {
                    println!(
                        "  peer_id: {}, peer_conn_count: {}, conns: [ {} ]",
                        peer.peer_id,
                        peer.conns.len(),
                        peer.conns
                            .iter()
                            .map(|conn| format!(
                                "remote_addr: {}, rx_bytes: {}, tx_bytes: {}, latency_us: {}",
                                conn.tunnel
                                    .as_ref()
                                    .and_then(|t| t.display_remote_addr())
                                    .unwrap_or_default(),
                                conn.stats.as_ref().map(|s| s.rx_bytes).unwrap_or_default(),
                                conn.stats.as_ref().map(|s| s.tx_bytes).unwrap_or_default(),
                                conn.stats
                                    .as_ref()
                                    .map(|s| s.latency_us)
                                    .unwrap_or_default(),
                            ))
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                }
                if include_trusted_keys {
                    println!("  trusted_keys:");
                    for trusted_key in &v.trusted_keys {
                        let source = TrustedKeySourcePb::try_from(trusted_key.source)
                            .map(|source| source.as_str_name())
                            .unwrap_or("TRUSTED_KEY_SOURCE_PB_UNSPECIFIED");
                        let expiry = trusted_key
                            .expiry_unix
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "    source: {}, expiry_unix: {}, pubkey: {}",
                            source,
                            expiry,
                            BASE64_STANDARD.encode(&trusted_key.pubkey),
                        );
                    }
                }
            }
            Ok(())
        })
    }

    async fn handle_global_foreign_network_list(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_global_foreign_networks()))
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |networks| {
            for (k, v) in networks.iter() {
                println!("Peer ID: {}", k);
                for n in v.foreign_networks.iter() {
                    println!(
                        "  Network Name: {}, Last Updated: {}, Version: {}, PeerIds: {:?}",
                        n.network_name, n.last_updated, n.version, n.peer_ids
                    );
                }
            }
            Ok(())
        })
    }

    async fn handle_route_list(&self) -> Result<(), Error> {
        #[derive(tabled::Tabled, serde::Serialize)]
        struct RouteTableItem {
            ipv4: String,
            hostname: String,
            #[tabled(display("format_proxy_cidrs"))]
            proxy_cidrs: String,

            next_hop_ipv4: String,
            next_hop_hostname: String,
            next_hop_lat: f64,
            path_len: i32,
            path_latency: i32,

            next_hop_ipv4_lat_first: String,
            next_hop_hostname_lat_first: String,
            path_len_lat_first: i32,
            path_latency_lat_first: i32,

            version: String,
        }

        let build_items = |data: &RouteListData| {
            let mut items = vec![RouteTableItem {
                ipv4: data.node_info.ipv4_addr.clone(),
                hostname: data.node_info.hostname.clone(),
                proxy_cidrs: data.node_info.proxy_cidrs.join(", "),
                next_hop_ipv4: "-".to_string(),
                next_hop_hostname: "Local".to_string(),
                next_hop_lat: 0.0,
                path_len: 0,
                path_latency: 0,
                next_hop_ipv4_lat_first: "-".to_string(),
                next_hop_hostname_lat_first: "Local".to_string(),
                path_len_lat_first: 0,
                path_latency_lat_first: 0,
                version: data.node_info.version.clone(),
            }];

            for p in data.peer_routes.iter() {
                let Some(next_hop_pair) = data.peer_routes.iter().find(|pair| {
                    pair.route.clone().unwrap_or_default().peer_id
                        == p.route.clone().unwrap_or_default().next_hop_peer_id
                }) else {
                    continue;
                };

                let next_hop_pair_latency_first = data.peer_routes.iter().find(|pair| {
                    pair.route.clone().unwrap_or_default().peer_id
                        == p.route
                            .clone()
                            .unwrap_or_default()
                            .next_hop_peer_id_latency_first
                            .unwrap_or_default()
                });

                let route = p.route.clone().unwrap_or_default();
                items.push(RouteTableItem {
                    ipv4: route.ipv4_addr.map(|ip| ip.to_string()).unwrap_or_default(),
                    hostname: route_display_name(&route),
                    proxy_cidrs: route.proxy_cidrs.clone().join(","),
                    next_hop_ipv4: if route.cost == 1 {
                        "DIRECT".to_string()
                    } else {
                        next_hop_pair
                            .route
                            .clone()
                            .unwrap_or_default()
                            .ipv4_addr
                            .map(|ip| ip.to_string())
                            .unwrap_or_default()
                    },
                    next_hop_hostname: if route.cost == 1 {
                        "DIRECT".to_string()
                    } else {
                        next_hop_pair
                            .route
                            .as_ref()
                            .map(route_display_name)
                            .unwrap_or_default()
                    },
                    next_hop_lat: next_hop_pair.get_latency_ms().unwrap_or(0.0),
                    path_len: route.cost,
                    path_latency: route.path_latency,
                    next_hop_ipv4_lat_first: if route.cost_latency_first.unwrap_or_default() == 1 {
                        "DIRECT".to_string()
                    } else {
                        next_hop_pair_latency_first
                            .map(|pair| pair.route.clone().unwrap_or_default().ipv4_addr)
                            .unwrap_or_default()
                            .map(|ip| ip.to_string())
                            .unwrap_or_default()
                    },
                    next_hop_hostname_lat_first: if route.cost_latency_first.unwrap_or_default()
                        == 1
                    {
                        "DIRECT".to_string()
                    } else {
                        next_hop_pair_latency_first
                            .and_then(|pair| pair.route.as_ref())
                            .map(route_display_name)
                            .unwrap_or_default()
                    },
                    path_latency_lat_first: route.path_latency_latency_first.unwrap_or_default(),
                    path_len_lat_first: route.cost_latency_first.unwrap_or_default(),
                    version: if route.version.is_empty() {
                        "unknown".to_string()
                    } else {
                        route.version
                    },
                });
            }

            items
        };

        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_route_list_data()))
            .await?;

        if self.verbose {
            return self.print_json_results(results);
        }
        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(
                results
                    .into_iter()
                    .map(|result| result.map(|data| build_items(&data)))
                    .collect(),
            );
        }

        self.print_results(&results, |data| {
            let items = build_items(data);
            print_output(
                &items,
                self.output_format,
                ROUTE_OPTIONAL_COLUMNS,
                ROUTE_DROP_COLUMNS,
                self.no_trunc,
            )
        })
    }

    async fn handle_connector_list(&self, peers: &[String]) -> Result<(), Error> {
        let mut results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_connector_list()))
            .await?;
        if !peers.is_empty() {
            for result in &mut results {
                result.value.retain(|connector| {
                    connector
                        .url
                        .as_ref()
                        .is_some_and(|url| peers.contains(&url.url))
                });
            }
        }
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }
        self.print_results(&results, |connectors| {
            println!("response: {:#?}", connectors);
            Ok(())
        })
    }

    async fn handle_acl_stats(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_acl_stats()))
            .await?;
        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |acl_stats| {
            if let Some(acl_stats) = acl_stats {
                println!("{}", acl_stats);
            } else {
                println!("No ACL statistics available");
            }
            Ok(())
        })
    }

    async fn apply_acl_set(&self, acl: Acl) -> Result<(), Error> {
        // tcp_whitelist/udp_whitelist are separate config knobs that remain in
        // effect alongside the ACL; updating them is out of scope for `acl set`.
        let client = self.get_config_client().await?;
        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                acl: Some(AclPatch {
                    acl: Some(acl),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        let _response = client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_acl_set(&self, raw: &str) -> Result<(), Error> {
        // Load the content either from a file (`@path`) or inline.
        let text = if let Some(path) = raw.strip_prefix('@') {
            tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("failed to read ACL file `{path}`"))?
        } else {
            raw.to_string()
        };

        let acl = parse_acl(&text)?;

        // Redact group secrets before any JSON echo so credentials are never
        // written to stdout or captured logs (matches core's dump redaction).
        let mut sanitized = acl.clone();
        if let Some(group) = sanitized.acl_v1.as_mut().and_then(|v| v.group.as_mut()) {
            for declaration in group.declares.iter_mut() {
                if !declaration.group_secret.is_empty() {
                    declaration.group_secret = "<redacted>".to_string();
                }
            }
        }

        let chain_count = acl
            .acl_v1
            .as_ref()
            .map(|v| v.chains.len())
            .unwrap_or_default();

        // Apply to each selected instance, collecting per-instance outcomes so
        // a failure on one instance does not leave others partially or
        // silently updated.
        let outcomes: Vec<(String, Result<(), Error>)> = match self.fanout_targets().await? {
            Some(targets) => {
                let mut list = Vec::with_capacity(targets.len());
                for target in targets {
                    let label = target.label();
                    let scoped = self.scoped_to_instance(&target);
                    list.push((label, scoped.apply_acl_set(acl.clone()).await));
                }
                list
            }
            None => vec![(
                "selected instance".to_string(),
                self.apply_acl_set(acl.clone()).await,
            )],
        };

        let mut failures: Vec<(String, Error)> = Vec::new();
        let mut ok = 0usize;
        for (label, result) in outcomes {
            match result {
                Ok(()) => {
                    ok += 1;
                    if *self.output_format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "instance": label,
                                "success": true,
                                "chains": chain_count,
                                "acl": &sanitized,
                            }))?
                        );
                    } else {
                        println!("== {} ==", label);
                        println!("ACL updated successfully ({chain_count} chain(s))");
                    }
                }
                Err(e) => {
                    if *self.output_format == OutputFormat::Json {
                        let _ = serde_json::to_writer(
                            std::io::stdout(),
                            &serde_json::json!({
                                "instance": label,
                                "success": false,
                                "error": e.to_string(),
                            }),
                        );
                    } else {
                        println!("== {} ==", label);
                        println!("ACL update failed: {e:#}");
                    }
                    failures.push((label, e));
                }
            }
        }

        if ok == 0 {
            return Err(anyhow::anyhow!(
                "ACL update failed on all {} selected instance(s)",
                failures.len()
            ));
        }
        if !failures.is_empty() {
            return Err(anyhow::anyhow!(
                "ACL update failed on {} of {} selected instance(s): {}",
                failures.len(),
                ok + failures.len(),
                failures
                    .iter()
                    .map(|(label, _)| label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(())
    }

    async fn handle_mapped_listener_list(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_mapped_listener_list()))
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }
        self.print_results(&results, |listeners| {
            println!("response: {:#?}", listeners);
            Ok(())
        })
    }

    async fn apply_mapped_listener_modify(
        &self,
        url: &str,
        action: ConfigPatchAction,
    ) -> Result<(), Error> {
        let url = Self::mapped_listener_validate_url(url)?;
        let client = self.get_config_client().await?;
        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                mapped_listeners: vec![UrlPatch {
                    action: action.into(),
                    url: Some(url.into()),
                }],
                ..Default::default()
            }),
        };
        let _response = client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_mapped_listener_modify(
        &self,
        url: &str,
        action: ConfigPatchAction,
    ) -> Result<(), Error> {
        let url = url.to_string();
        self.apply_to_instances(|handler| {
            let url = url.clone();
            Box::pin(async move { handler.apply_mapped_listener_modify(&url, action).await })
        })
        .await
    }

    fn mapped_listener_validate_url(url: &str) -> Result<url::Url, Error> {
        let url = url::Url::parse(url)?;
        easytier::common::config::mapped_listener_policy().validate(&url)?;
        Ok(url)
    }

    async fn apply_port_forward_modify(
        &self,
        action: ConfigPatchAction,
        protocol: &str,
        bind_addr: SocketAddr,
        dst_addr: Option<SocketAddr>,
        comment: Option<String>,
    ) -> Result<(), Error> {
        let socket_type = match protocol {
            "tcp" => SocketType::Tcp,
            "udp" => SocketType::Udp,
            _ => return Err(anyhow::anyhow!("Protocol must be 'tcp' or 'udp'")),
        };

        let client = self.get_config_client().await?;
        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                port_forwards: vec![PortForwardPatch {
                    action: action.into(),
                    cfg: Some(PortForwardConfigPb::new(
                        socket_type,
                        bind_addr,
                        dst_addr,
                        comment,
                    )),
                }],
                ..Default::default()
            }),
        };

        client
            .patch_config(BaseController::default(), request)
            .await?;
        println!(
            "Port forward rule {}: {} {}",
            action.as_str_name().to_lowercase(),
            protocol,
            bind_addr
        );
        Ok(())
    }

    async fn handle_port_forward_modify(
        &self,
        action: ConfigPatchAction,
        protocol: &str,
        bind_addr: &str,
        dst_addr: Option<&str>,
        comment: Option<&str>,
    ) -> Result<(), Error> {
        let protocol = protocol.to_string();
        let bind_addr = bind_addr
            .parse()
            .with_context(|| format!("Invalid bind address: {bind_addr}"))?;
        let dst_addr = dst_addr
            .map(|addr| {
                addr.parse()
                    .with_context(|| format!("Invalid destination address: {addr}"))
            })
            .transpose()?;
        let comment = comment.map(str::to_owned);
        self.apply_to_instances(|handler| {
            let protocol = protocol.clone();
            let comment = comment.clone();
            Box::pin(async move {
                handler
                    .apply_port_forward_modify(action, &protocol, bind_addr, dst_addr, comment)
                    .await
            })
        })
        .await
    }

    async fn handle_port_forward_list(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_port_forward_list()))
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        #[derive(tabled::Tabled, serde::Serialize)]
        struct PortForwardTableItem {
            protocol: String,
            bind_addr: String,
            dst_addr: String,
            comment: String,
        }

        self.print_results(&results, |response| {
            let items: Vec<PortForwardTableItem> = response
                .cfgs
                .iter()
                .cloned()
                .map(|rule| {
                    let (bind_addr, dst_addr) = rule.socket_addrs();
                    PortForwardTableItem {
                        comment: rule.comment.unwrap_or_default(),
                        protocol: format!(
                            "{:?}",
                            SocketType::try_from(rule.socket_type).unwrap_or(SocketType::Tcp)
                        ),
                        bind_addr: bind_addr.to_string(),
                        dst_addr: dst_addr.to_string(),
                    }
                })
                .collect();

            print_output(&items, self.output_format, &[], &[], self.no_trunc)
        })
    }

    async fn apply_whitelist_set(&self, ports: &str, is_tcp: bool) -> Result<(), Error> {
        let mut whitelist = Self::parse_port_list(ports)?
            .into_iter()
            .map(|p| StringPatch {
                action: ConfigPatchAction::Add.into(),
                value: p,
            })
            .collect::<Vec<_>>();
        whitelist.insert(
            0,
            StringPatch {
                action: ConfigPatchAction::Clear.into(),
                value: "".to_string(),
            },
        );
        let client = self.get_config_client().await?;

        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                acl: Some(AclPatch {
                    tcp_whitelist: if is_tcp { whitelist.clone() } else { vec![] },
                    udp_whitelist: if is_tcp { vec![] } else { whitelist },
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_whitelist_set_tcp(&self, ports: &str) -> Result<(), Error> {
        let ports = ports.to_string();
        self.apply_to_instances(|handler| {
            let ports = ports.clone();
            Box::pin(async move { handler.apply_whitelist_set(&ports, true).await })
        })
        .await?;
        println!("TCP whitelist updated: {}", ports);
        Ok(())
    }

    async fn handle_whitelist_set_udp(&self, ports: &str) -> Result<(), Error> {
        let ports = ports.to_string();
        self.apply_to_instances(|handler| {
            let ports = ports.clone();
            Box::pin(async move { handler.apply_whitelist_set(&ports, false).await })
        })
        .await?;
        println!("UDP whitelist updated: {}", ports);
        Ok(())
    }

    async fn apply_whitelist_clear(&self, is_tcp: bool) -> Result<(), Error> {
        let client = self.get_config_client().await?;

        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                acl: Some(AclPatch {
                    tcp_whitelist: if is_tcp {
                        vec![StringPatch {
                            action: ConfigPatchAction::Clear.into(),
                            value: "".to_string(),
                        }]
                    } else {
                        vec![]
                    },
                    udp_whitelist: if is_tcp {
                        vec![]
                    } else {
                        vec![StringPatch {
                            action: ConfigPatchAction::Clear.into(),
                            value: "".to_string(),
                        }]
                    },
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_whitelist_clear_tcp(&self) -> Result<(), Error> {
        self.apply_to_instances(|handler| Box::pin(handler.apply_whitelist_clear(true)))
            .await?;
        println!("TCP whitelist cleared");
        Ok(())
    }

    async fn handle_whitelist_clear_udp(&self) -> Result<(), Error> {
        self.apply_to_instances(|handler| Box::pin(handler.apply_whitelist_clear(false)))
            .await?;
        println!("UDP whitelist cleared");
        Ok(())
    }

    async fn handle_whitelist_show(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_whitelist()))
            .await?;
        if self.verbose || *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |response| {
            println!(
                "TCP Whitelist: {}",
                if response.tcp_ports.is_empty() {
                    "None".to_string()
                } else {
                    response.tcp_ports.join(", ")
                }
            );

            println!(
                "UDP Whitelist: {}",
                if response.udp_ports.is_empty() {
                    "None".to_string()
                } else {
                    response.udp_ports.join(", ")
                }
            );
            Ok(())
        })
    }

    async fn handle_logger_get(&self) -> Result<(), Error> {
        let client = self.get_logger_client().await?;
        let request = GetLoggerConfigRequest::default();
        let response = client
            .get_logger_config(BaseController::default(), request)
            .await?;

        match self.output_format {
            OutputFormat::Table => {
                let level_str = match response.level() {
                    LogLevel::Disabled => "disabled",
                    LogLevel::Error => "error",
                    LogLevel::Warning => "warning",
                    LogLevel::Info => "info",
                    LogLevel::Debug => "debug",
                    LogLevel::Trace => "trace",
                };
                println!("Current Log Level: {}", level_str);
            }
            OutputFormat::Json => {
                let json = serde_json::to_string_pretty(&response)?;
                println!("{}", json);
            }
        }

        Ok(())
    }

    async fn handle_logger_set(&self, level: &str) -> Result<(), Error> {
        let log_level = match level.to_lowercase().as_str() {
            "disabled" => LogLevel::Disabled,
            "error" => LogLevel::Error,
            "warning" => LogLevel::Warning,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            "trace" => LogLevel::Trace,
            _ => {
                return Err(anyhow::anyhow!(
                    "Invalid log level: {}. Valid levels are: disabled, error, warning, info, debug, trace",
                    level
                ));
            }
        };

        let client = self.get_logger_client().await?;
        let request = SetLoggerConfigRequest {
            level: log_level.into(),
        };
        let response = client
            .set_logger_config(BaseController::default(), request)
            .await?;

        match self.output_format {
            OutputFormat::Table => {
                println!("Log level successfully set to: {}", level);
            }
            OutputFormat::Json => {
                let json = serde_json::to_string_pretty(&response)?;
                println!("{}", json);
            }
        }

        Ok(())
    }

    async fn handle_credential_generate(
        &self,
        ttl: i64,
        credential_id: Option<String>,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
    ) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| {
                let credential_id = credential_id.clone();
                let groups = groups.clone();
                let allowed_proxy_cidrs = allowed_proxy_cidrs.clone();
                Box::pin(async move {
                    handler
                        .get_credential_client()
                        .await?
                        .generate_credential(
                            BaseController::default(),
                            GenerateCredentialRequest {
                                credential_id,
                                groups,
                                allow_relay,
                                allowed_proxy_cidrs,
                                ttl_seconds: ttl,
                                instance: Some(handler.instance_selector.clone()),
                                reusable: Some(reusable),
                            },
                        )
                        .await
                        .map_err(Into::into)
                })
            })
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |response| {
            println!("Credential generated successfully:");
            println!("  credential_id:     {}", response.credential_id);
            println!("  credential_secret: {}", response.credential_secret);
            println!();
            println!("To use this credential on a new node:");
            println!(
                "  easytier-core --network-name <name> --secure-mode --credential {} -p <node-url>",
                response.credential_secret
            );
            Ok(())
        })
    }

    async fn handle_credential_revoke(&self, credential_id: &str) -> Result<(), Error> {
        let credential_id = credential_id.to_string();
        let results = self
            .collect_instance_results(|handler| {
                let credential_id = credential_id.clone();
                Box::pin(async move {
                    handler
                        .get_credential_client()
                        .await?
                        .revoke_credential(
                            BaseController::default(),
                            RevokeCredentialRequest {
                                credential_id,
                                instance: Some(handler.instance_selector.clone()),
                            },
                        )
                        .await
                        .map_err(Into::into)
                })
            })
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |response| {
            if response.success {
                println!("Credential revoked successfully");
            } else {
                println!("Credential not found");
            }
            Ok(())
        })
    }

    async fn handle_credential_list(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_credential_list()))
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |response| {
            if response.credentials.is_empty() {
                println!("No active credentials");
            } else {
                use tabled::{builder::Builder, settings::Style};
                let mut builder = Builder::default();
                builder.push_record([
                    "ID",
                    "Groups",
                    "Relay",
                    "Reusable",
                    "Expiry",
                    "Allowed CIDRs",
                ]);
                for cred in &response.credentials {
                    let expiry = {
                        let secs = cred.expiry_unix;
                        let remaining = secs
                            - std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs() as i64;
                        if remaining > 0 {
                            format!("{}s remaining", remaining)
                        } else {
                            "expired".to_string()
                        }
                    };
                    builder.push_record([
                        &cred.credential_id[..],
                        &cred.groups.join(","),
                        if cred.allow_relay { "yes" } else { "no" },
                        if cred.reusable.unwrap_or(true) {
                            "yes"
                        } else {
                            "no"
                        },
                        &expiry,
                        &cred.allowed_proxy_cidrs.join(","),
                    ]);
                }
                let table = builder.build().with(Style::rounded()).to_string();
                println!("{}", table);
            }
            Ok(())
        })
    }

    async fn handle_credential_peers(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| {
                Box::pin(async move {
                    let credentials = handler.fetch_credential_list().await?;
                    let peers = handler.list_peers().await?;
                    let routes = handler.list_routes().await?;
                    Ok(build_credential_peers(
                        credentials.credentials,
                        peers.peer_infos,
                        routes.routes,
                    ))
                })
            })
            .await?;
        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }
        self.print_results(&results, |data| {
            println!("{}", format_credential_peers(data));
            Ok(())
        })
    }

    async fn handle_peer_center(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_peer_center_rows()))
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        #[derive(tabled::Tabled, serde::Serialize)]
        struct PeerCenterTableItem {
            node_id: String,
            hostname: String,
            ipv4: String,
            #[tabled(rename = "direct_peers")]
            direct_peers_str: String,
        }

        self.print_results(&results, |rows| {
            let table_rows = rows
                .iter()
                .map(|row| PeerCenterTableItem {
                    node_id: row.node_id.clone(),
                    hostname: row.hostname.clone(),
                    ipv4: row.ipv4.clone(),
                    direct_peers_str: row
                        .direct_peers
                        .iter()
                        .map(|x| {
                            format!(
                                "{}({}[{}]): {}ms",
                                x.node_id, x.hostname, x.ipv4, x.latency_ms,
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n"),
                })
                .collect::<Vec<_>>();
            print_output(
                &table_rows,
                self.output_format,
                &["direct_peers"],
                &["direct_peers"],
                self.no_trunc,
            )
        })
    }

    async fn apply_vpn_portal_client_patch(
        &self,
        patch: VpnPortalClientPatch,
    ) -> Result<(), Error> {
        let client = self.get_config_client().await?;
        let request = PatchConfigRequest {
            instance: Some(self.instance_selector.clone()),
            patch: Some(InstanceConfigPatch {
                vpn_portal_clients: vec![patch],
                ..Default::default()
            }),
        };
        let _response = client
            .patch_config(BaseController::default(), request)
            .await?;
        Ok(())
    }

    async fn handle_vpn_portal_add_client(
        &self,
        name: String,
        virtual_ip: String,
        groups: Vec<String>,
    ) -> Result<(), Error> {
        let virtual_ip = parse_vpn_portal_client_cidr(&virtual_ip)?.to_string();
        self.apply_to_instances(|handler| {
            let name = name.clone();
            let virtual_ip = virtual_ip.clone();
            let groups = groups.clone();
            Box::pin(async move {
                handler
                    .apply_vpn_portal_client_patch(VpnPortalClientPatch {
                        action: ConfigPatchAction::Add as i32,
                        client: Some(ManageVpnPortalClientConfig {
                            name,
                            virtual_ip,
                            groups,
                        }),
                    })
                    .await
            })
        })
        .await
    }

    async fn handle_vpn_portal_remove_client(&self, name: String) -> Result<(), Error> {
        self.apply_to_instances(|handler| {
            let name = name.clone();
            Box::pin(async move {
                handler
                    .apply_vpn_portal_client_patch(VpnPortalClientPatch {
                        action: ConfigPatchAction::Remove as i32,
                        client: Some(ManageVpnPortalClientConfig {
                            name,
                            virtual_ip: String::new(),
                            groups: Vec::new(),
                        }),
                    })
                    .await
            })
        })
        .await
    }

    async fn handle_vpn_portal_clear_clients(&self) -> Result<(), Error> {
        self.apply_to_instances(|handler| {
            Box::pin(async move {
                handler
                    .apply_vpn_portal_client_patch(VpnPortalClientPatch {
                        action: ConfigPatchAction::Clear as i32,
                        client: None,
                    })
                    .await
            })
        })
        .await
    }

    async fn handle_vpn_portal(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_vpn_portal_info()))
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        self.print_results(&results, |resp| {
            println!("portal_name: {}", resp.vpn_type);
            if let Some(listener) = &resp.listener {
                println!("listener: {listener}");
            }
            for client in &resp.clients {
                let state = easytier_proto::api::instance::VpnPortalClientState::try_from(
                    client.state,
                )
                .map_or("UNKNOWN", |state| state.as_str_name());
                println!(
                    "\nclient: {}\nvirtual_ip: {}\nstate: {}\npeer_id: {}\nendpoint: {}\ntunnel_ip: {}\ngroups: {}",
                    client.name,
                    client.virtual_ip,
                    state,
                    client
                        .peer_id
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "-".to_owned()),
                    client.endpoint.as_deref().unwrap_or("-"),
                    client.tunnel_ip.as_deref().unwrap_or("-"),
                    client.groups.join(", "),
                );
                println!(
                    "############### client_config_start ###############\n{}############### client_config_end ###############",
                    client.client_config
                );
                if let Some(error) = &client.error {
                    println!("error: {error}");
                }
            }
            Ok(())
        })
    }

    async fn fetch_dns_config(&self) -> Result<serde_json::Value, Error> {
        let response = self
            .get_config_client()
            .await?
            .get_config(
                BaseController::default(),
                GetConfigRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?;
        Ok(serde_json::json!({
            "dns": response.config.and_then(|config| config.dns),
        }))
    }

    async fn handle_dns_show(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_dns_config()))
            .await?;
        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }
        self.print_results(&results, |state| {
            println!("{}", serde_json::to_string_pretty(state)?);
            Ok(())
        })
    }

    async fn apply_dns_patch(
        &self,
        dns: easytier_proto::core_config::DnsConfigRaw,
    ) -> Result<(), Error> {
        let client = self.get_config_client().await?;
        client
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    instance: Some(self.instance_selector.clone()),
                    patch: Some(InstanceConfigPatch {
                        dns: Some(dns.clone()),
                        ..Default::default()
                    }),
                },
            )
            .await?;
        let saved = client
            .get_config(
                BaseController::default(),
                GetConfigRequest {
                    instance: Some(self.instance_selector.clone()),
                },
            )
            .await?
            .config
            .and_then(|config| config.dns)
            .unwrap_or_default();
        anyhow::ensure!(
            (dns.domain.is_none() || dns.domain == saved.domain)
                && (dns.zone.is_none() || dns.zone == saved.zone),
            "core did not retain the requested DNS patch; check its version and configuration"
        );
        Ok(())
    }

    async fn handle_dns_patch(
        &self,
        dns: easytier_proto::core_config::DnsConfigRaw,
    ) -> Result<(), Error> {
        // DNS writes require one instance to avoid a partially successful fanout.
        if let Some(targets) = self.fanout_targets().await? {
            anyhow::ensure!(
                targets.len() == 1,
                "DNS updates require one instance; specify --instance-id or --instance-name"
            );
            self.scoped_to_instance(&targets[0])
                .apply_dns_patch(dns)
                .await?;
        } else {
            self.apply_dns_patch(dns).await?;
        }
        if *self.output_format == OutputFormat::Json {
            println!(
                "{}",
                serde_json::json!({ "saved": true, "requires_restart": true })
            );
        } else {
            println!("DNS configuration saved; restart the instance to apply DNS changes.");
        }
        Ok(())
    }

    async fn handle_node(&self, sub_command: Option<&NodeSubCommand>) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_node_info()))
            .await?;

        if self.verbose || *self.output_format == OutputFormat::Json {
            return match sub_command {
                Some(NodeSubCommand::Config) => self.print_json_results(
                    results
                        .into_iter()
                        .map(|result| result.map(|node| node.config))
                        .collect(),
                ),
                _ => self.print_json_results(results),
            };
        }

        self.print_results(&results, |node_info| match sub_command {
            Some(NodeSubCommand::Config) => {
                println!("{}", node_info.config);
                Ok(())
            }
            Some(NodeSubCommand::Info) | None => {
                let stun_info = node_info.stun_info.clone().unwrap_or_default();
                let ip_list = node_info.ip_list.clone().unwrap_or_default();

                let mut builder = tabled::builder::Builder::default();
                builder.push_record(vec!["Virtual IP", node_info.ipv4_addr.as_str()]);
                builder.push_record(vec!["Hostname", node_info.hostname.as_str()]);
                builder.push_record(vec![
                    "Proxy CIDRs",
                    node_info.proxy_cidrs.join(", ").as_str(),
                ]);
                builder.push_record(vec!["Peer ID", node_info.peer_id.to_string().as_str()]);
                stun_info.public_ip.iter().for_each(|ip| {
                    let Ok(ip) = ip.parse::<IpAddr>() else {
                        return;
                    };
                    if ip.is_ipv4() {
                        builder.push_record(vec!["Public IPv4", ip.to_string().as_str()]);
                    } else {
                        builder.push_record(vec!["Public IPv6", ip.to_string().as_str()]);
                    }
                });
                builder.push_record(vec![
                    "UDP Stun Type",
                    format!("{:?}", stun_info.udp_nat_type()).as_str(),
                ]);
                ip_list.interface_ipv4s.iter().for_each(|ip| {
                    builder.push_record(vec!["Interface IPv4", ip.to_string().as_str()]);
                });
                ip_list.interface_ipv6s.iter().for_each(|ip| {
                    builder.push_record(vec!["Interface IPv6", ip.to_string().as_str()]);
                });
                for (idx, l) in node_info.listeners.iter().enumerate() {
                    if l.starts_with("ring") {
                        continue;
                    }
                    builder.push_record(vec![format!("Listener {}", idx).as_str(), l]);
                }

                println!("{}", builder.build().with(Style::markdown()));
                Ok(())
            }
        })
    }

    async fn handle_stats_show(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_stats()))
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(results);
        }

        #[derive(tabled::Tabled, serde::Serialize)]
        struct StatsTableRow {
            #[tabled(rename = "Metric Name")]
            name: String,
            #[tabled(rename = "Value")]
            value: String,
            #[tabled(rename = "Labels")]
            labels: String,
        }

        self.print_results(&results, |metrics| {
            let table_rows: Vec<StatsTableRow> = metrics
                .iter()
                .map(|metric| {
                    let labels_str = if metric.labels.is_empty() {
                        "-".to_string()
                    } else {
                        metric
                            .labels
                            .iter()
                            .map(|(k, v)| format!("{}={}", k, v))
                            .collect::<Vec<_>>()
                            .join(", ")
                    };

                    let formatted_value = if metric.name.contains("bytes") {
                        format_size(metric.value, humansize::BINARY)
                    } else if metric.name.contains("duration") {
                        format!("{} ms", metric.value)
                    } else {
                        metric.value.to_string()
                    };

                    StatsTableRow {
                        name: metric.name.clone(),
                        value: formatted_value,
                        labels: labels_str,
                    }
                })
                .collect();

            print_output(
                &table_rows,
                self.output_format,
                &["labels"],
                &["labels"],
                self.no_trunc,
            )
        })
    }

    async fn handle_stats_prometheus(&self) -> Result<(), Error> {
        let results = self
            .collect_instance_results(|handler| Box::pin(handler.fetch_prometheus_stats()))
            .await?;

        if *self.output_format == OutputFormat::Json {
            return self.print_json_results(
                results
                    .into_iter()
                    .map(|result| result.map(|text| serde_json::json!({ "prometheus_text": text })))
                    .collect(),
            );
        }

        self.print_results(&results, |text| {
            println!("{}", text);
            Ok(())
        })
    }

    fn parse_port_list(ports_str: &str) -> Result<Vec<String>, Error> {
        let mut ports = Vec::new();
        for port_spec in ports_str.split(',') {
            let port_spec = port_spec.trim();
            if port_spec.contains('-') {
                // Handle port range
                let parts: Vec<&str> = port_spec.split('-').collect();
                if parts.len() != 2 {
                    return Err(anyhow::anyhow!("Invalid port range: {}", port_spec));
                }
                let start: u16 = parts[0]
                    .parse()
                    .with_context(|| format!("Invalid start port: {}", parts[0]))?;
                let end: u16 = parts[1]
                    .parse()
                    .with_context(|| format!("Invalid end port: {}", parts[1]))?;
                if start > end {
                    return Err(anyhow::anyhow!("Invalid port range: start > end"));
                }
                ports.push(format!("{}-{}", start, end));
            } else {
                // Handle single port
                let port: u16 = port_spec
                    .parse()
                    .with_context(|| format!("Invalid port number: {}", port_spec))?;
                ports.push(port.to_string());
            }
        }
        Ok(ports)
    }
}

fn print_output<T>(
    items: &[T],
    format: &OutputFormat,
    optional_columns: &[&str],
    drop_columns: &[&str],
    no_trunc: bool,
) -> Result<(), Error>
where
    T: tabled::Tabled + serde::Serialize,
{
    match format {
        OutputFormat::Table => {
            let mut table = tabled::Table::new(items);
            table.with(Style::markdown());
            if no_trunc {
                println!("{}", table);
                return Ok(());
            }
            let headers = T::headers()
                .iter()
                .map(|header| header.as_ref().to_string())
                .collect::<Vec<_>>();
            let col_widths = compute_column_widths(items);
            let terminal_width = terminal_table_width();
            let drop_indices = header_indices(&headers, drop_columns);
            let optional_indices = header_indices(&headers, optional_columns);
            let (active, drop_indices, total_width) =
                select_columns_to_drop(terminal_width, &drop_indices, &col_widths);
            apply_column_drops(&mut table, &drop_indices);
            apply_optional_column_truncation(
                &mut table,
                terminal_width,
                &headers,
                &optional_indices,
                &col_widths,
                &active,
                total_width,
            );
            println!("{}", table);
        }
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(items)?);
        }
    }
    Ok(())
}

fn terminal_table_width() -> Option<usize> {
    let (TerminalWidth(width), _) = terminal_size()?;
    let width = width as usize;
    // Avoid wrapping at the last column which can still trigger a hard line break.
    width.checked_sub(1)
}

fn apply_optional_column_truncation(
    table: &mut tabled::Table,
    terminal_width: Option<usize>,
    headers: &[String],
    optional_indices: &[usize],
    col_widths: &[usize],
    active: &[bool],
    total_width: usize,
) {
    let Some(terminal_width) = terminal_width else {
        return;
    };
    if optional_indices.is_empty() || total_width <= terminal_width {
        return;
    }

    let targets = optional_column_targets(terminal_width, optional_indices, col_widths, active);
    for (index, width) in targets {
        if let Some(name) = headers.get(index) {
            table.with(
                Modify::new(ByColumnName::new(name)).with(Width::truncate(width).suffix("...")),
            );
        }
    }
}

fn apply_column_drops(table: &mut tabled::Table, drop_indices: &[usize]) {
    let mut indices = drop_indices.to_vec();
    indices.sort_unstable_by(|a, b| b.cmp(a));
    for index in indices {
        table.with(Remove::column(Columns::one(index)));
    }
}

fn compute_column_widths<T>(items: &[T]) -> Vec<usize>
where
    T: tabled::Tabled,
{
    let mut widths = vec![0usize; T::LENGTH];
    for (idx, header) in T::headers().iter().enumerate() {
        widths[idx] = widths[idx].max(text_width(header.as_ref()));
    }
    for item in items {
        for (idx, field) in item.fields().iter().enumerate() {
            widths[idx] = widths[idx].max(text_width(field.as_ref()));
        }
    }
    widths
}

fn text_width(text: &str) -> usize {
    text.split('\n')
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
}

fn header_indices(headers: &[String], names: &[&str]) -> Vec<usize> {
    let mut indices = Vec::new();
    for name in names {
        if let Some(index) = headers
            .iter()
            .position(|header| header.eq_ignore_ascii_case(name))
            && !indices.contains(&index)
        {
            indices.push(index);
        }
    }
    indices
}

fn select_columns_to_drop(
    terminal_width: Option<usize>,
    drop_indices: &[usize],
    col_widths: &[usize],
) -> (Vec<bool>, Vec<usize>, usize) {
    let mut active = vec![true; col_widths.len()];
    let Some(terminal_width) = terminal_width else {
        let total = table_total_width(col_widths, &active);
        return (active, vec![], total);
    };

    let mut total = table_total_width(col_widths, &active);
    if total <= terminal_width {
        return (active, vec![], total);
    }

    let mut dropped = vec![];
    for &index in drop_indices {
        if total <= terminal_width {
            break;
        }
        if active[index] {
            active[index] = false;
            dropped.push(index);
            total = table_total_width(col_widths, &active);
        }
    }

    (active, dropped, total)
}

fn table_total_width(col_widths: &[usize], active: &[bool]) -> usize {
    let col_count = active.iter().filter(|value| **value).count();
    if col_count == 0 {
        return 0;
    }
    let content_width = col_widths
        .iter()
        .zip(active.iter())
        .filter_map(|(width, keep)| keep.then_some(*width))
        .sum::<usize>();
    content_width + 3 * col_count + 1
}

fn optional_column_targets(
    terminal_width: usize,
    optional_indices: &[usize],
    col_widths: &[usize],
    active: &[bool],
) -> Vec<(usize, usize)> {
    if optional_indices.is_empty() {
        return vec![];
    }

    let mut is_optional = vec![false; col_widths.len()];
    for &index in optional_indices {
        if let Some(flag) = is_optional.get_mut(index) {
            *flag = true;
        }
    }

    let optional_indices = optional_indices
        .iter()
        .copied()
        .filter(|idx| active.get(*idx).copied().unwrap_or(false))
        .collect::<Vec<_>>();
    if optional_indices.is_empty() {
        return vec![];
    }

    let col_count = active.iter().filter(|value| **value).count();
    let overhead = 3 * col_count + 1;
    let mut required_width = overhead;
    for (idx, width) in col_widths.iter().enumerate() {
        if active.get(idx).copied().unwrap_or(false) && !is_optional[idx] {
            required_width += *width;
        }
    }

    let remaining = terminal_width.saturating_sub(required_width);
    let min_width = 6usize;
    let per_column = if remaining == 0 {
        min_width
    } else {
        (remaining / optional_indices.len()).clamp(min_width, 24)
    };

    optional_indices
        .into_iter()
        .map(|idx| (idx, col_widths[idx].min(per_column)))
        .collect()
}

#[tokio::main]
#[tracing::instrument]
async fn main() -> Result<(), Error> {
    let locale = sys_locale::get_locale().unwrap_or_else(|| String::from("en-US"));
    rust_i18n::set_locale(&locale);
    let cli = Cli::parse();

    let client = runtime_rpc_client(format!("tcp://{}", cli.rpc_portal).parse().unwrap());
    let handler = CommandHandler {
        client: Arc::new(tokio::sync::Mutex::new(client)),
        verbose: cli.verbose,
        output_format: &cli.output_format,
        no_trunc: cli.no_trunc,
        instance_select: &cli.instance_select,
        instance_selector: (&cli.instance_select).into(),
        resolved_target: None,
    };

    match cli.sub_command {
        SubCommand::Peer(peer_args) => match &peer_args.sub_command {
            Some(PeerSubCommand::List) => {
                handler.handle_peer_list().await?;
            }
            Some(PeerSubCommand::Ipv6) => {
                handler.handle_peer_ipv6().await?;
            }
            Some(PeerSubCommand::ListForeign { trusted_keys }) => {
                handler.handle_foreign_network_list(*trusted_keys).await?;
            }
            Some(PeerSubCommand::ListGlobalForeign) => {
                handler.handle_global_foreign_network_list().await?;
            }
            None => {
                handler.handle_peer_list().await?;
            }
        },
        SubCommand::Connector(conn_args) => match conn_args.sub_command {
            Some(ConnectorSubCommand::Add { url }) => {
                handler
                    .handle_connector_modify(&url, ConfigPatchAction::Add)
                    .await?;
                println!("connector add applied to selected instance(s): {url}");
            }
            Some(ConnectorSubCommand::Remove { url }) => {
                handler
                    .handle_connector_modify(&url, ConfigPatchAction::Remove)
                    .await?;
                println!("connector remove applied to selected instance(s): {url}");
            }
            Some(ConnectorSubCommand::List) | None => {
                handler.handle_connector_list(&conn_args.peers).await?;
            }
        },
        SubCommand::MappedListener(mapped_listener_args) => {
            match mapped_listener_args.sub_command {
                Some(MappedListenerSubCommand::Add { url }) => {
                    handler
                        .handle_mapped_listener_modify(&url, ConfigPatchAction::Add)
                        .await?;
                    println!("add mapped listener: {url}");
                }
                Some(MappedListenerSubCommand::Remove { url }) => {
                    handler
                        .handle_mapped_listener_modify(&url, ConfigPatchAction::Remove)
                        .await?;
                    println!("remove mapped listener: {url}");
                }
                Some(MappedListenerSubCommand::List) | None => {
                    handler.handle_mapped_listener_list().await?;
                }
            }
        }
        SubCommand::Route(route_args) => match route_args.sub_command {
            Some(RouteSubCommand::List) | None => handler.handle_route_list().await?,
            Some(RouteSubCommand::Dump) => handler.handle_route_dump().await?,
        },
        SubCommand::Stun => {
            timeout(Duration::from_secs(25), async move {
                let collector = runtime_stun_info_collector(Default::default());
                loop {
                    let ret = collector.get_stun_info();
                    if ret.udp_nat_type != NatType::Unknown as i32
                        && ret.tcp_nat_type != NatType::Unknown as i32
                    {
                        if cli.output_format == OutputFormat::Json {
                            match serde_json::to_string_pretty(&ret) {
                                Ok(json) => println!("{}", json),
                                Err(e) => eprintln!("Error serializing to JSON: {}", e),
                            }
                        } else {
                            println!("stun info: {:#?}", ret);
                        }
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            })
            .await
            .context("STUN probe timed out after 25 seconds")?;
        }
        SubCommand::PeerCenter => {
            handler.handle_peer_center().await?;
        }
        SubCommand::VpnPortal(args) => match args.sub_command {
            None => handler.handle_vpn_portal().await?,
            Some(VpnPortalSubCommand::AddClient {
                name,
                virtual_ip,
                groups,
            }) => {
                handler
                    .handle_vpn_portal_add_client(name, virtual_ip, groups)
                    .await?;
            }
            Some(VpnPortalSubCommand::RemoveClient { name }) => {
                handler.handle_vpn_portal_remove_client(name).await?;
            }
            Some(VpnPortalSubCommand::ClearClients) => {
                handler.handle_vpn_portal_clear_clients().await?;
            }
        },
        SubCommand::Node(sub_cmd) => {
            handler.handle_node(sub_cmd.sub_command.as_ref()).await?;
        }
        SubCommand::Dns(args) => match &args.sub_command {
            DnsSubCommand::Show => handler.handle_dns_show().await?,
            DnsSubCommand::Set { file } => {
                let contents = std::fs::read_to_string(file).with_context(|| {
                    format!("failed to read DNS configuration {}", file.display())
                })?;
                handler.handle_dns_patch(parse_dns_file(&contents)?).await?;
            }
            DnsSubCommand::Clear => {
                handler
                    .handle_dns_patch(easytier_proto::core_config::DnsConfigRaw {
                        zone: Some(Default::default()),
                        domain: None,
                    })
                    .await?;
            }
        },
        SubCommand::Service(service_args) => {
            let service = Service::new(service_args.name)?;
            match service_args.sub_command {
                ServiceSubCommand::Install(install_args) => {
                    let bin_path = install_args.core_path.unwrap_or_else(|| {
                        let mut ret = std::env::current_exe()
                            .unwrap()
                            .parent()
                            .unwrap()
                            .join("easytier-core");

                        if cfg!(target_os = "windows") {
                            ret.set_extension("exe");
                        }

                        ret
                    });
                    let bin_path = std::fs::canonicalize(bin_path).map_err(|e| {
                        anyhow::anyhow!("failed to get easytier core application: {}", e)
                    })?;
                    let bin_args = install_args.core_args.unwrap_or_default();
                    let work_dir = install_args.service_work_dir.unwrap_or_else(|| {
                        if cfg!(target_os = "windows") {
                            bin_path.parent().unwrap().to_path_buf()
                        } else {
                            std::env::temp_dir()
                        }
                    });

                    let work_dir = std::fs::canonicalize(&work_dir).map_err(|e| {
                        anyhow::anyhow!(
                            "failed to get service work directory[{}]: {}",
                            work_dir.display(),
                            e
                        )
                    })?;

                    if !work_dir.is_dir() {
                        return Err(anyhow::anyhow!("work directory is not a directory"));
                    }

                    let install_options = ServiceInstallOptions {
                        program: bin_path,
                        args: bin_args,
                        work_directory: work_dir,
                        environment: None,
                        disable_autostart: install_args.disable_autostart.unwrap_or(false),
                        description: Some(install_args.description),
                        display_name: install_args.display_name,
                        disable_restart_on_failure: install_args
                            .disable_restart_on_failure
                            .unwrap_or(false),
                    };
                    println!("install_options: {:#?}", install_options);
                    service.install(&install_options)?;
                }
                ServiceSubCommand::Uninstall => {
                    service.uninstall()?;
                }
                ServiceSubCommand::Status => {
                    let status = service.status()?;
                    match status {
                        ServiceStatus::Running => println!("Service is running"),
                        ServiceStatus::Stopped(_) => println!("Service is stopped"),
                        ServiceStatus::NotInstalled => println!("Service is not installed"),
                    }
                }
                ServiceSubCommand::Start => {
                    service.start()?;
                }
                ServiceSubCommand::Stop => {
                    service.stop()?;
                }
            }
        }
        SubCommand::Proxy => {
            let mut entries = vec![];

            for client_type in &["tcp", "kcp_src", "kcp_dst", "quic_src", "quic_dst"] {
                let client = handler.get_tcp_proxy_client(client_type).await?;
                let ret = client
                    .list_tcp_proxy_entry(BaseController::default(), Default::default())
                    .await;
                entries.extend(ret.unwrap_or_default().entries);
            }

            if cli.verbose {
                println!("{}", serde_json::to_string_pretty(&entries)?);
                return Ok(());
            }

            #[derive(tabled::Tabled, serde::Serialize)]
            struct TableItem {
                src: String,
                dst: String,
                start_time: String,
                state: String,
                transport_type: String,
            }

            let table_rows = entries
                .iter()
                .map(|e| TableItem {
                    src: SocketAddr::from(e.src.unwrap_or_default()).to_string(),
                    dst: SocketAddr::from(e.dst.unwrap_or_default()).to_string(),
                    start_time: chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
                        (e.start_time * 1000) as i64,
                    )
                    .unwrap()
                    .with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string(),
                    state: format!("{:?}", TcpProxyEntryState::try_from(e.state).unwrap()),
                    transport_type: format!(
                        "{:?}",
                        TcpProxyEntryTransportType::try_from(e.transport_type).unwrap()
                    ),
                })
                .collect::<Vec<_>>();

            print_output(
                &table_rows,
                &cli.output_format,
                &["start_time", "state", "transport_type"],
                &["start_time", "state", "transport_type"],
                cli.no_trunc,
            )?;
        }
        SubCommand::Acl(acl_args) => match &acl_args.sub_command {
            Some(AclSubCommand::Stats) | None => {
                handler.handle_acl_stats().await?;
            }
            Some(AclSubCommand::Set(args)) => {
                handler.handle_acl_set(&args.acl).await?;
            }
        },
        SubCommand::PortForward(port_forward_args) => match &port_forward_args.sub_command {
            Some(PortForwardSubCommand::Add {
                protocol,
                bind_addr,
                dst_addr,
                comment,
            }) => {
                handler
                    .handle_port_forward_modify(
                        ConfigPatchAction::Add,
                        protocol,
                        bind_addr,
                        Some(dst_addr),
                        comment.as_deref(),
                    )
                    .await?;
            }
            Some(PortForwardSubCommand::Remove {
                protocol,
                bind_addr,
                dst_addr,
            }) => {
                handler
                    .handle_port_forward_modify(
                        ConfigPatchAction::Remove,
                        protocol,
                        bind_addr,
                        dst_addr.as_deref(),
                        None,
                    )
                    .await?;
            }
            Some(PortForwardSubCommand::List) | None => {
                handler.handle_port_forward_list().await?;
            }
        },
        SubCommand::Whitelist(whitelist_args) => match &whitelist_args.sub_command {
            Some(WhitelistSubCommand::SetTcp { ports }) => {
                handler.handle_whitelist_set_tcp(ports).await?;
            }
            Some(WhitelistSubCommand::SetUdp { ports }) => {
                handler.handle_whitelist_set_udp(ports).await?;
            }
            Some(WhitelistSubCommand::ClearTcp) => {
                handler.handle_whitelist_clear_tcp().await?;
            }
            Some(WhitelistSubCommand::ClearUdp) => {
                handler.handle_whitelist_clear_udp().await?;
            }
            Some(WhitelistSubCommand::Show) | None => {
                handler.handle_whitelist_show().await?;
            }
        },
        SubCommand::Stats(stats_args) => match &stats_args.sub_command {
            Some(StatsSubCommand::Show) | None => {
                handler.handle_stats_show().await?;
            }
            Some(StatsSubCommand::Prometheus) => {
                handler.handle_stats_prometheus().await?;
            }
        },
        SubCommand::Logger(logger_args) => match &logger_args.sub_command {
            Some(LoggerSubCommand::Get) | None => {
                handler.handle_logger_get().await?;
            }
            Some(LoggerSubCommand::Set { level }) => {
                handler.handle_logger_set(level).await?;
            }
        },
        SubCommand::Credential(credential_args) => match &credential_args.sub_command {
            CredentialSubCommand::Generate {
                ttl,
                credential_id,
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                reusable,
            } => {
                handler
                    .handle_credential_generate(
                        *ttl,
                        credential_id.clone(),
                        groups.clone().unwrap_or_default(),
                        *allow_relay,
                        allowed_proxy_cidrs.clone().unwrap_or_default(),
                        *reusable,
                    )
                    .await?;
            }
            CredentialSubCommand::Revoke { credential_id } => {
                handler.handle_credential_revoke(credential_id).await?;
            }
            CredentialSubCommand::List => {
                handler.handle_credential_list().await?;
            }
            CredentialSubCommand::Peers => {
                handler.handle_credential_peers().await?;
            }
        },
        SubCommand::RelayTraffic(args) => match &args.sub_command {
            Some(RelayTrafficSubCommand::List { all }) => {
                handler.handle_relay_traffic_list(*all).await?;
            }
            None => handler.handle_relay_traffic_list(false).await?,
            Some(command) => handler.handle_relay_traffic_control(command).await?,
        },
        SubCommand::GenAutocomplete { shell } => {
            let mut cmd = Cli::command();
            if let Some(shell) = shell.to_shell() {
                easytier::print_completions(shell, &mut cmd, "easytier-cli");
            } else {
                // Handle Nushell
                easytier::print_nushell_completions(&mut cmd, "easytier-cli");
            }
        }
    }

    Ok(())
}

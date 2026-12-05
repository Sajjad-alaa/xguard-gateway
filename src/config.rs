use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    path::PathBuf,
    time::Duration,
};

use clap::Parser;
use serde::Deserialize;
use toml;

use crate::{VERSION, error::GatewayError};

fn default_log_level() -> String {
    String::from("info")
}

fn default_grpc_port() -> u16 {
    50066
}

fn default_stats_period() -> u64 {
    30
}

const DEFAULT_GRPC_KEEPALIVE_INTERVAL_SECS: NonZeroU64 = NonZeroU64::new(10).unwrap();
const DEFAULT_GRPC_KEEPALIVE_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(20).unwrap();

fn default_core_disconnect_grace_period() -> u64 {
    30
}

fn default_grpc_keepalive_interval() -> NonZeroU64 {
    DEFAULT_GRPC_KEEPALIVE_INTERVAL_SECS
}

fn default_grpc_keepalive_timeout() -> NonZeroU64 {
    DEFAULT_GRPC_KEEPALIVE_TIMEOUT_SECS
}

fn default_ifname() -> String {
    String::from("wg0")
}

fn default_syslog_facility() -> String {
    String::from("LOG_USER")
}

fn default_adoption_timeout() -> u64 {
    10
}

fn default_syslog_socket() -> PathBuf {
    PathBuf::from("/var/run/log")
}

fn default_true() -> bool {
    true
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("/etc/xguard/certs")
}

/// The gateway's adoption token. Never printed: `Debug` shows it as redacted.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct AdoptionToken(String);

impl AdoptionToken {
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AdoptionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::str::FromStr for AdoptionToken {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("the adoption token must not be empty".into());
        }
        // It travels as a gRPC metadata value.
        if !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("the adoption token must be printable ASCII without spaces".into());
        }
        Ok(Self(value.to_owned()))
    }
}

#[derive(Debug, Parser, Clone, Deserialize)]
#[clap(about = "XGuard VPN gateway service")]
#[command(version = VERSION)]
pub struct Config {
    #[arg(long, short = 'l', env = "XGUARD_LOG_LEVEL", default_value = "info")]
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// Gateway gRPC server port.
    #[arg(long, env = "XGUARD_GRPC_PORT", default_value = "50066")]
    #[serde(default = "default_grpc_port")]
    pub(crate) grpc_port: u16,

    /// Use userspace WireGuard implementation e.g. wireguard-go
    #[arg(long, short = 'u', env = "XGUARD_USERSPACE")]
    #[serde(default)]
    pub userspace: bool,

    /// Defines how often (in seconds) interface statistics are sent to XGuard Core.
    #[arg(long, short = 'p', env = "XGUARD_STATS_PERIOD", default_value = "30")]
    #[serde(default = "default_stats_period")]
    pub stats_period: u64,

    /// Seconds to wait after losing the XGuard Core connection before tearing down
    /// the WireGuard interface. Bridges transient Core outages (e.g. a container
    /// restart) without dropping VPN traffic; if Core reconnects within the window,
    /// the teardown is skipped. Set to 0 to tear down immediately. NOTE: during the
    /// window peers keep forwarding while Core is unreachable, so revoked or expired
    /// sessions retain access until it elapses.
    #[arg(
        long,
        env = "XGUARD_CORE_DISCONNECT_GRACE_PERIOD",
        default_value = "30"
    )]
    #[serde(default = "default_core_disconnect_grace_period")]
    pub core_disconnect_grace_period: u64,

    /// Seconds between HTTP/2 keepalive pings to XGuard Core.
    #[arg(
        long,
        env = "XGUARD_GRPC_KEEPALIVE_INTERVAL",
        default_value_t = DEFAULT_GRPC_KEEPALIVE_INTERVAL_SECS
    )]
    #[serde(default = "default_grpc_keepalive_interval")]
    pub grpc_keepalive_interval: NonZeroU64,

    /// Seconds to wait for an HTTP/2 keepalive response before closing the connection.
    #[arg(
        long,
        env = "XGUARD_GRPC_KEEPALIVE_TIMEOUT",
        default_value_t = DEFAULT_GRPC_KEEPALIVE_TIMEOUT_SECS
    )]
    #[serde(default = "default_grpc_keepalive_timeout")]
    pub grpc_keepalive_timeout: NonZeroU64,

    /// Network interface name (e.g. wg0)
    #[arg(long, short = 'i', env = "XGUARD_IFNAME", default_value = "wg0")]
    #[serde(default = "default_ifname")]
    pub ifname: String,

    /// Write process ID (PID) to this file
    #[arg(long)]
    pub pidfile: Option<PathBuf>,

    /// Log to syslog
    #[arg(long, short = 's')]
    #[serde(default)]
    pub use_syslog: bool,

    /// Syslog facility
    #[arg(long, default_value = "LOG_USER")]
    #[serde(default = "default_syslog_facility")]
    pub syslog_facility: String,

    /// Syslog socket path
    #[arg(long, default_value = "/var/run/log")]
    #[serde(default = "default_syslog_socket")]
    pub syslog_socket: PathBuf,

    /// Configuration file path
    #[arg(long = "config", short)]
    #[serde(skip)]
    config_path: Option<PathBuf>,

    /// Command to run before bringing up the interface.
    #[arg(long, env = "PRE_UP")]
    pub pre_up: Option<String>,

    /// Command to run after bringing up the interface.
    #[arg(long, env = "POST_UP")]
    pub post_up: Option<String>,

    /// Command to run before bringing down the interface.
    #[arg(long, env = "PRE_DOWN")]
    pub pre_down: Option<String>,

    /// Command to run after bringing down the interface.
    #[arg(long, env = "POST_DOWN")]
    pub post_down: Option<String>,
    /// HTTP port that will expose the REST Gateway health status endpoint.
    /// 200: Gateway is working and is connected to Core
    /// 503: Gateway is working, but is not connected to Core
    #[arg(long, env = "HEALTH_PORT")]
    pub health_port: Option<u16>,

    /// Whether the firewall should automatically apply masquerading
    #[arg(long, env = "XGUARD_MASQUERADE")]
    #[serde(default)]
    pub masquerade: bool,

    #[arg(long, env = "XGUARD_FW_PRIORITY")]
    #[serde(default)]
    pub fw_priority: Option<i32>,

    /// Whether all firewall management should be disabled
    /// Meant to be used as a workaround for incompatible hardware. The gateway then installs
    /// nothing (no filtering, masquerade or SNAT) and reports this to Core.
    #[arg(long, env = "XGUARD_DISABLE_FW_MGMT")]
    #[serde(default)]
    pub disable_firewall_management: bool,

    /// Keep peers off the interface while a firewall policy that drops unmatched traffic
    /// can't be applied, instead of letting the location run unfiltered. On by default; set to
    /// false to keep the VPN up without its firewall.
    #[arg(
        long,
        env = "XGUARD_FIREWALL_FAIL_CLOSED",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    #[serde(default = "default_true")]
    pub firewall_fail_closed: bool,

    #[arg(long, env = "XGUARD_HTTP_BIND_ADDRESS")]
    pub http_bind_address: Option<IpAddr>,

    #[arg(
        long,
        env = "XGUARD_GATEWAY_CERT_DIR",
        default_value = "/etc/xguard/certs"
    )]
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,

    /// Time limit in minutes for the auto-adoption process.
    /// After this time, gateway will reject adoption attempts until restarted.
    #[arg(
        long,
        short = 't',
        env = "XGUARD_ADOPTION_TIMEOUT",
        default_value = "10"
    )]
    #[serde(default = "default_adoption_timeout")]
    pub adoption_timeout: u64,

    /// Secret Core must present (header `x-xguard-adoption-token`) to adopt this gateway. Set
    /// the same value in Core's gateway wizard or `XGUARD_ADOPT_GATEWAY_TOKEN`. When unset, the
    /// gateway generates one at first start, stores it (mode 0600) in the certificate directory
    /// and prints it to its local log. Prefer the environment variable or the configuration
    /// file: a command-line value is visible to every local user.
    #[arg(long, env = "XGUARD_GATEWAY_ADOPTION_TOKEN", hide_env_values = true)]
    #[serde(default)]
    pub adoption_token: Option<AdoptionToken>,

    /// Address the adoption (setup) server listens on, before the gateway has certificates.
    /// Default: all addresses.
    #[arg(long, env = "XGUARD_GATEWAY_SETUP_BIND_ADDRESS")]
    #[serde(default)]
    pub setup_bind_address: Option<IpAddr>,

    /// On quit, clean the network interface and VPN configurations.
    #[arg(long, env = "XGUARD_CLEAN_ON_QUIT")]
    #[serde(default)]
    pub clean_on_quit: bool,
}

impl Config {
    #[must_use]
    pub fn stats_period(&self) -> Duration {
        Duration::from_secs(self.stats_period)
    }

    #[must_use]
    pub fn grpc_keepalive_interval(&self) -> Duration {
        Duration::from_secs(self.grpc_keepalive_interval.get())
    }

    #[must_use]
    pub fn grpc_keepalive_timeout(&self) -> Duration {
        Duration::from_secs(self.grpc_keepalive_timeout.get())
    }

    #[must_use]
    pub fn adoption_timeout(&self) -> Duration {
        Duration::from_secs(self.adoption_timeout * 60)
    }

    /// Where the adoption (setup) server listens.
    #[must_use]
    pub(crate) fn setup_socket(&self) -> SocketAddr {
        SocketAddr::new(
            self.setup_bind_address
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            self.grpc_port,
        )
    }

    /// Return [`SocketAddr`] for gRPC to listen on.
    #[must_use]
    pub(crate) fn grpc_socket(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.grpc_port)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            grpc_port: 50066,
            userspace: false,
            stats_period: 15,
            core_disconnect_grace_period: 30,
            grpc_keepalive_interval: default_grpc_keepalive_interval(),
            grpc_keepalive_timeout: default_grpc_keepalive_timeout(),
            ifname: "wg0".into(),
            pidfile: None,
            use_syslog: false,
            syslog_facility: String::new(),
            syslog_socket: PathBuf::new(),
            config_path: None,
            pre_up: None,
            post_up: None,
            pre_down: None,
            post_down: None,
            health_port: None,
            masquerade: false,
            fw_priority: None,
            disable_firewall_management: false,
            firewall_fail_closed: true,
            http_bind_address: None,
            cert_dir: PathBuf::from("/etc/xguard/certs"),
            adoption_timeout: 5,
            adoption_token: None,
            setup_bind_address: None,
            clean_on_quit: false,
        }
    }
}

pub fn get_config() -> Result<Config, GatewayError> {
    // parse CLI arguments to get config file path
    let cli_config = Config::parse();

    // load config from file if one was specified
    if let Some(config_path) = cli_config.config_path {
        let config_toml = fs::read_to_string(config_path)
            .map_err(|err| GatewayError::InvalidConfigFile(err.to_string()))?;
        let file_config: Config = toml::from_str(&config_toml)
            .map_err(|err| GatewayError::InvalidConfigFile(err.message().to_string()))?;
        validate_ifname(&file_config.ifname)?;
        if let Some(token) = &file_config.adoption_token {
            token
                .expose()
                .parse::<AdoptionToken>()
                .map_err(GatewayError::InvalidConfigFile)?;
        }
        return Ok(file_config);
    }

    validate_ifname(&cli_config.ifname)?;
    Ok(cli_config)
}

fn validate_ifname(ifname: &str) -> Result<(), GatewayError> {
    if ifname.len() > 15 {
        return Err(GatewayError::InvalidConfigFile(format!(
            "Interface name \"{ifname}\" is too long ({} chars, max 15)",
            ifname.len()
        )));
    }
    // Refuse at startup what the firewall would refuse later, so a location's firewall can
    // never fail on the interface name after the gateway is running.
    crate::firewall::check_interface(ifname)
        .map_err(|err| GatewayError::InvalidConfigFile(err.to_string()))?;
    Ok(())
}

#[test]
fn verify_cli() {
    use clap::CommandFactory;
    Config::command().debug_assert();
}

#[test]
fn test_validate_ifname() {
    assert!(validate_ifname("w").is_ok());
    assert!(validate_ifname("wg0").is_ok());
    assert!(validate_ifname("wg-xguard").is_ok());
    assert!(validate_ifname("wg-14-chars-ok").is_ok());
    assert!(validate_ifname("wg-15-chars-ok_").is_ok());
    assert!(validate_ifname("wg-16-chars-bad_").is_err());
    assert!(validate_ifname("wgMFA-looong-naame").is_err());
    // Names the firewall would refuse are refused at startup.
    for bad in ["", "wg/0", "wg 0", "wg\"0", ".."] {
        assert!(validate_ifname(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn grpc_keepalive_settings_accept_cli_and_toml_values() {
    use clap::CommandFactory;

    let defaults = Config::default();
    assert_eq!(defaults.grpc_keepalive_interval.get(), 10);
    assert_eq!(defaults.grpc_keepalive_timeout.get(), 20);

    let command = Config::command();
    let interval = command
        .get_arguments()
        .find(|arg| arg.get_id().as_str() == "grpc_keepalive_interval")
        .unwrap();
    assert_eq!(
        interval.get_env().unwrap().to_str(),
        Some("XGUARD_GRPC_KEEPALIVE_INTERVAL")
    );
    let timeout = command
        .get_arguments()
        .find(|arg| arg.get_id().as_str() == "grpc_keepalive_timeout")
        .unwrap();
    assert_eq!(
        timeout.get_env().unwrap().to_str(),
        Some("XGUARD_GRPC_KEEPALIVE_TIMEOUT")
    );

    let cli = Config::try_parse_from([
        "xguard-gateway",
        "--grpc-keepalive-interval",
        "15",
        "--grpc-keepalive-timeout",
        "25",
    ])
    .unwrap();
    assert_eq!(cli.grpc_keepalive_interval.get(), 15);
    assert_eq!(cli.grpc_keepalive_timeout.get(), 25);
    assert!(Config::try_parse_from(["xguard-gateway", "--grpc-keepalive-interval", "0"]).is_err());
    assert!(Config::try_parse_from(["xguard-gateway", "--grpc-keepalive-timeout", "0"]).is_err());

    let file: Config =
        toml::from_str("grpc_keepalive_interval = 12\ngrpc_keepalive_timeout = 24").unwrap();
    assert_eq!(file.grpc_keepalive_interval.get(), 12);
    assert_eq!(file.grpc_keepalive_timeout.get(), 24);
    assert!(toml::from_str::<Config>("grpc_keepalive_interval = 0").is_err());
    assert!(toml::from_str::<Config>("grpc_keepalive_timeout = 0").is_err());
}

#[test]
fn firewall_and_adoption_settings_parse() {
    let defaults = Config::try_parse_from(["xguard-gateway"]).unwrap();
    assert!(defaults.firewall_fail_closed);
    assert!(!defaults.disable_firewall_management);
    assert!(defaults.adoption_token.is_none());
    assert!(Config::default().firewall_fail_closed);

    let cli = Config::try_parse_from([
        "xguard-gateway",
        "--firewall-fail-closed",
        "false",
        "--disable-firewall-management",
        "--adoption-token",
        "s3cret",
    ])
    .unwrap();
    assert!(!cli.firewall_fail_closed);
    assert!(cli.disable_firewall_management);
    assert_eq!(cli.adoption_token.unwrap().expose(), "s3cret");
    assert!(Config::try_parse_from(["xguard-gateway", "--adoption-token", " "]).is_err());

    let file: Config =
        toml::from_str("disable_firewall_management = true\nadoption_token = \"t0k\"").unwrap();
    assert!(file.disable_firewall_management);
    assert!(file.firewall_fail_closed);
    assert_eq!(file.adoption_token.unwrap().expose(), "t0k");
    let file: Config = toml::from_str("firewall_fail_closed = false").unwrap();
    assert!(!file.firewall_fail_closed);

    let command = <Config as clap::CommandFactory>::command();
    let env_of = |id: &str| {
        command
            .get_arguments()
            .find(|arg| arg.get_id().as_str() == id)
            .and_then(|arg| arg.get_env())
            .and_then(|env| env.to_str())
            .map(str::to_owned)
    };
    assert_eq!(
        env_of("disable_firewall_management").as_deref(),
        Some("XGUARD_DISABLE_FW_MGMT")
    );
    assert_eq!(
        env_of("adoption_token").as_deref(),
        Some("XGUARD_GATEWAY_ADOPTION_TOKEN")
    );
    assert_eq!(
        env_of("firewall_fail_closed").as_deref(),
        Some("XGUARD_FIREWALL_FAIL_CLOSED")
    );
}

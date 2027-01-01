use hmac::{Hmac, Mac};
use schemars::{schema_for, JsonSchema};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

pub mod diff;
pub use diff::{diff_configs, ConfigDiff, DiffEntry, Subsystem};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("failed to parse TOML site config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse JSON config: {0}")]
    Json(#[from] serde_json::Error),
    #[error("validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SiteConfig {
    pub site: SiteMeta,
    #[serde(default)]
    pub networks: BTreeMap<String, NetworkDef>,
    #[serde(default)]
    pub wlans: BTreeMap<String, WlanDef>,
    #[serde(default)]
    pub devices: BTreeMap<String, SiteDeviceDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SiteMeta {
    pub name: String,
    #[serde(default = "default_roaming_domain")]
    pub roaming_domain: String,
    /// Optional 64-hex (32-byte) secret seed for deterministic 802.11r FT key derivation.
    #[serde(default)]
    pub roaming_secret_hex: Option<String>,
    #[serde(default = "default_country")]
    pub country: String,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    #[serde(default = "default_ntp_servers")]
    pub ntp_servers: Vec<String>,
    #[serde(default)]
    pub ssh_admin_keys: Vec<String>,
    #[serde(default)]
    pub ssh_operator_keys: Vec<String>,
    #[serde(default)]
    pub ssh_readonly_keys: Vec<String>,
    #[serde(default)]
    pub ssh_user_ca: Option<String>,
    #[serde(default = "default_admin_principals")]
    pub ssh_admin_principals: Vec<String>,
    #[serde(default = "default_operator_principals")]
    pub ssh_operator_principals: Vec<String>,
    #[serde(default = "default_readonly_principals")]
    pub ssh_readonly_principals: Vec<String>,
    #[serde(default)]
    pub default_policy_lock: Option<PolicyLock>,
}

fn default_roaming_domain() -> String {
    "11f1".to_string()
}

fn default_country() -> String {
    "DE".to_string()
}

fn default_timezone() -> String {
    "CET-1CEST,M3.5.0,M10.5.0/3".to_string()
}

fn default_ntp_servers() -> Vec<String> {
    vec![
        "0.pool.ntp.org".to_string(),
        "1.pool.ntp.org".to_string(),
    ]
}

fn default_admin_principals() -> Vec<String> {
    vec!["admin".to_string(), "libreufi-admin".to_string()]
}

fn default_operator_principals() -> Vec<String> {
    vec!["operator".to_string(), "libreufi-operator".to_string()]
}

fn default_readonly_principals() -> Vec<String> {
    vec!["readonly".to_string(), "libreufi-readonly".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct NetworkDef {
    pub vlan: u16,
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub dhcp: bool,
    #[serde(default)]
    pub isolate_clients: bool,
    #[serde(default)]
    pub management: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum WlanSecurity {
    Open,
    Owe,
    Wpa2Psk,
    Wpa2Wpa3Mixed,
    Wpa3Sae,
    Wpa2Enterprise,
    Wpa3Enterprise,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Band {
    #[serde(rename = "2g")]
    Band2g,
    #[serde(rename = "5g")]
    Band5g,
    #[serde(rename = "6g")]
    Band6g,
}

impl Band {
    pub fn as_str(&self) -> &'static str {
        match self {
            Band::Band2g => "2g",
            Band::Band5g => "5g",
            Band::Band6g => "6g",
        }
    }

    pub fn uci_band(&self) -> &'static str {
        match self {
            Band::Band2g => "2g",
            Band::Band5g => "5g",
            Band::Band6g => "6g",
        }
    }

    pub fn hostapd_hw_mode(&self) -> &'static str {
        match self {
            Band::Band2g => "g",
            Band::Band5g | Band::Band6g => "a",
        }
    }

    pub fn default_channel(&self) -> u16 {
        match self {
            Band::Band2g => 6,
            Band::Band5g => 36,
            Band::Band6g => 37,
        }
    }

    pub fn default_width_mhz(&self) -> u16 {
        match self {
            Band::Band2g => 20,
            Band::Band5g => 80,
            Band::Band6g => 160,
        }
    }

    pub fn radio_index(&self) -> u8 {
        match self {
            Band::Band2g => 0,
            Band::Band5g => 1,
            Band::Band6g => 2,
        }
    }
}

impl fmt::Display for Band {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PmfMode {
    Disabled,
    #[default]
    Optional,
    Required,
}

impl PmfMode {
    pub fn uci_value(&self) -> &'static str {
        match self {
            PmfMode::Disabled => "0",
            PmfMode::Optional => "1",
            PmfMode::Required => "2",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_bands() -> Vec<Band> {
    vec![Band::Band2g, Band::Band5g]
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WlanDef {
    pub ssid: String,
    pub network: String,
    pub security: WlanSecurity,
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Secret reference such as "env:CORP_PSK" or "file:/run/secrets/corp_psk".
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub radius_server: Option<String>,
    #[serde(default)]
    pub radius_port: Option<u16>,
    #[serde(default)]
    pub radius_secret: Option<String>,
    #[serde(default = "default_bands")]
    pub bands: Vec<Band>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "default_true")]
    pub fast_roaming_80211r: bool,
    #[serde(default = "default_true")]
    pub bss_transition_80211v: bool,
    #[serde(default = "default_true")]
    pub rrm_80211k: bool,
    #[serde(default)]
    pub pmf: PmfMode,
    #[serde(default = "default_true")]
    pub multicast_to_unicast: bool,
    #[serde(default)]
    pub isolate_clients: bool,
    /// Optional 802.11 DTIM period (1..=255; defaults to 3 on 5/6 GHz, 2 on 2.4 GHz).
    #[serde(default)]
    pub dtim_period: Option<u8>,
    /// Optional Wi-Fi 7 MLD group identifier for Multi-Link Operation across bands.
    #[serde(default)]
    pub mld_id: Option<u8>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DeviceRole {
    Ap,
    Switch,
    Gateway,
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceRole::Ap => f.write_str("ap"),
            DeviceRole::Switch => f.write_str("switch"),
            DeviceRole::Gateway => f.write_str("gateway"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum AuthorityMode {
    Nix,
    Cli,
    LibreController {
        #[serde(default)]
        controller_url: Option<String>,
    },
    UnifiController {
        inform_url: String,
    },
    UnifiHybrid {
        inform_url: String,
    },
}

impl Default for AuthorityMode {
    fn default() -> Self {
        AuthorityMode::Cli
    }
}

impl AuthorityMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthorityMode::Nix => "nix",
            AuthorityMode::Cli => "cli",
            AuthorityMode::LibreController { .. } => "libre-controller",
            AuthorityMode::UnifiController { .. } => "unifi-controller",
            AuthorityMode::UnifiHybrid { .. } => "unifi-hybrid",
        }
    }

    pub fn inform_url(&self) -> Option<&str> {
        match self {
            AuthorityMode::UnifiController { inform_url }
            | AuthorityMode::UnifiHybrid { inform_url } => Some(inform_url.as_str()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SiteDeviceDef {
    pub role: DeviceRole,
    pub model: String,
    #[serde(default)]
    pub mac: Option<String>,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    #[serde(default = "default_ssh_user")]
    pub ssh_user: String,
    #[serde(default)]
    pub authority: AuthorityMode,
    #[serde(default)]
    pub policy_lock: Option<PolicyLock>,
    #[serde(default)]
    pub ap: Option<ApRoleConfig>,
    #[serde(default)]
    pub switch: Option<SwitchRoleConfig>,
    #[serde(default)]
    pub gateway: Option<GatewayRoleConfig>,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "root".to_string()
}

fn default_mesh_band() -> Band {
    Band::Band5g
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MeshConfig {
    pub enabled: bool,
    pub ssid: String,
    pub passphrase: String,
    #[serde(default = "default_mesh_band")]
    pub band: Band,
    #[serde(default = "default_true")]
    pub serve_downlink: bool,
    #[serde(default = "default_true")]
    pub allow_uplink: bool,
    #[serde(default)]
    pub preferred_uplinks: Vec<String>,
    /// Optionally serve a second downlink VAP (6 GHz `vwire6ap0` alongside 5 GHz `vwireap0`).
    #[serde(default)]
    pub dual_band_downlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
pub struct ApRoleConfig {
    #[serde(default)]
    pub radios: BTreeMap<Band, RadioConfig>,
    #[serde(default)]
    pub wlan_overrides: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub led_enabled: bool,
    #[serde(default)]
    pub mesh: Option<MeshConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(untagged)]
pub enum ChannelSpec {
    Fixed(u16),
    Named(String),
}

impl Default for ChannelSpec {
    fn default() -> Self {
        ChannelSpec::Named("auto".to_string())
    }
}

impl ChannelSpec {
    pub fn as_uci(&self) -> String {
        match self {
            ChannelSpec::Fixed(ch) => ch.to_string(),
            ChannelSpec::Named(s) => s.clone(),
        }
    }

    pub fn fixed(&self) -> Option<u16> {
        match self {
            ChannelSpec::Fixed(ch) => Some(*ch),
            ChannelSpec::Named(s) if s.eq_ignore_ascii_case("auto") => None,
            ChannelSpec::Named(s) => s.parse::<u16>().ok(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RadioConfig {
    #[serde(default)]
    pub channel: ChannelSpec,
    #[serde(default = "default_width")]
    pub width_mhz: u16,
    #[serde(default)]
    pub tx_power_dbm: Option<u8>,
    #[serde(default)]
    pub disabled: bool,
    /// Optional 802.11 RTS threshold (1..=2347 bytes) to reduce hidden-node collisions on mesh links.
    #[serde(default)]
    pub rts_threshold: Option<u16>,
    /// Optional mac80211 AQL threshold in microseconds (1000..=100000; kernel default 24000).
    #[serde(default)]
    pub aql_threshold_us: Option<u32>,
    /// Optional mac80211 FQ-CoDel packet limit (128..=32768; kernel default 8192).
    #[serde(default)]
    pub txq_limit_pkts: Option<u32>,
    /// Optional mac80211 FQ-CoDel memory limit in bytes (524288..=67108864; kernel default 30408704).
    #[serde(default)]
    pub txq_memory_limit_bytes: Option<u32>,
    /// Optional IEEE 802.11ax/be BSS Color (1..=63). Derived deterministically from device name when omitted.
    #[serde(default)]
    pub bss_color: Option<u8>,
    /// Optional Wi-Fi 7 preamble puncturing bitmap (0xffff disables puncturing).
    #[serde(default)]
    pub punct_bitmap: Option<u16>,
    /// Optional 6 GHz MBSSID / Enhanced Multi-BSSID Advertisement (EMA) toggle.
    #[serde(default)]
    pub mbssid_ema: Option<bool>,
}

/// Derive a deterministic IEEE 802.11ax/be BSS color in `1..=63` from the device name unless overridden.
pub fn derive_bss_color(device_name: &str, override_color: Option<u8>) -> u8 {
    override_color
        .filter(|c| (1..=63).contains(c))
        .unwrap_or_else(|| ((crc32fast::hash(device_name.as_bytes()) % 63) as u8) + 1)
}

fn default_width() -> u16 {
    80
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SwitchPortMode {
    #[default]
    Access,
    Trunk,
    Uplink,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PoeMode {
    #[default]
    Off,
    Auto,
    Passive24v,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
pub struct SwitchPortConfig {
    #[serde(default)]
    pub mode: SwitchPortMode,
    /// Optional high-level profile such as "ap-trunk" or "uplink".
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub native_network: Option<String>,
    #[serde(default)]
    pub tagged_networks: Vec<String>,
    #[serde(default)]
    pub poe: PoeMode,
    #[serde(default)]
    pub poe_watchdog_ip: Option<String>,
    #[serde(default)]
    pub lacp_group: Option<u8>,
    #[serde(default = "default_true")]
    pub stp_edge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
pub struct SwitchRoleConfig {
    #[serde(default)]
    pub ports: BTreeMap<String, SwitchPortConfig>,
    #[serde(default = "default_true")]
    pub stp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WanConfig {
    pub interface: String,
    #[serde(default = "default_wan_proto")]
    pub proto: String,
    #[serde(default)]
    pub vlan: Option<u16>,
    #[serde(default)]
    pub pppoe_user: Option<String>,
    #[serde(default)]
    pub pppoe_secret_ref: Option<String>,
}

fn default_wan_proto() -> String {
    "dhcp".to_string()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Accept,
    Drop,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FirewallRule {
    pub name: String,
    pub from: String,
    pub to: String,
    pub action: FirewallAction,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub dst_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct WgPeerConfig {
    pub name: String,
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
pub struct GatewayRoleConfig {
    #[serde(default)]
    pub wan_interfaces: Vec<WanConfig>,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub wireguard_peers: Vec<WgPeerConfig>,
    /// Optional (download_mbps, upload_mbps) tuple for CAKE SQM shaping.
    #[serde(default)]
    pub sqm_cake_mbps: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PolicyLock {
    #[serde(default = "default_true")]
    pub lock_ssh: bool,
    #[serde(default = "default_true")]
    pub lock_management_vlan: bool,
    #[serde(default = "default_true")]
    pub forbid_vendor_upgrade: bool,
    #[serde(default = "default_true")]
    pub forbid_remote_shell: bool,
    #[serde(default)]
    pub locked_ssh_keys: Vec<String>,
    #[serde(default)]
    pub locked_user_ca: Option<String>,
    #[serde(default)]
    pub locked_mgmt_vlan: Option<u16>,
}

impl Default for PolicyLock {
    fn default() -> Self {
        Self {
            lock_ssh: true,
            lock_management_vlan: true,
            forbid_vendor_upgrade: true,
            forbid_remote_shell: true,
            locked_ssh_keys: Vec::new(),
            locked_user_ca: None,
            locked_mgmt_vlan: None,
        }
    }
}

/// Fully resolved per-device desired state consumed by `libreufid`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DeviceConfig {
    pub schema_version: u32,
    pub site_name: String,
    pub device_name: String,
    pub role: DeviceRole,
    pub model: String,
    pub mac: Option<String>,
    pub country: String,
    pub timezone: String,
    pub ntp_servers: Vec<String>,
    pub roaming_domain: String,
    pub authority: AuthorityMode,
    pub policy_lock: PolicyLock,
    pub mgmt_vlan: u16,
    pub ssh_admin_keys: Vec<String>,
    pub ssh_operator_keys: Vec<String>,
    pub ssh_readonly_keys: Vec<String>,
    pub ssh_user_ca: Option<String>,
    pub ssh_admin_principals: Vec<String>,
    pub ssh_operator_principals: Vec<String>,
    pub ssh_readonly_principals: Vec<String>,
    pub networks: Vec<ResolvedNetwork>,
    pub role_config: RoleConfig,
    /// Optional opaque version string when synchronized with a UniFi Controller.
    #[serde(default)]
    pub cfgversion: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ResolvedNetwork {
    pub name: String,
    pub vlan: u16,
    pub subnet: Option<String>,
    pub gateway: Option<String>,
    pub dhcp: bool,
    pub isolate_clients: bool,
    pub management: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum RoleConfig {
    Ap {
        radios: Vec<ResolvedRadio>,
        wlans: Vec<ResolvedWlan>,
        led_enabled: bool,
        #[serde(default)]
        mesh: Option<MeshConfig>,
    },
    Switch {
        ports: Vec<ResolvedSwitchPort>,
        stp_enabled: bool,
    },
    Gateway {
        wan_interfaces: Vec<WanConfig>,
        firewall_rules: Vec<FirewallRule>,
        wireguard_peers: Vec<WgPeerConfig>,
        sqm_cake_mbps: Option<(u32, u32)>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ResolvedRadio {
    pub band: Band,
    pub ifname: String,
    pub channel: ChannelSpec,
    pub width_mhz: u16,
    pub htmode: String,
    pub tx_power_dbm: Option<u8>,
    pub disabled: bool,
    #[serde(default)]
    pub rts_threshold: Option<u16>,
    #[serde(default)]
    pub aql_threshold_us: Option<u32>,
    #[serde(default)]
    pub txq_limit_pkts: Option<u32>,
    #[serde(default)]
    pub txq_memory_limit_bytes: Option<u32>,
    #[serde(default)]
    pub bss_color: Option<u8>,
    #[serde(default)]
    pub punct_bitmap: Option<u16>,
    #[serde(default)]
    pub mbssid_ema: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RoamingPeer {
    pub device_name: String,
    pub bssid: String,
    pub nas_id: String,
    pub r0kh_key_hex: String,
    pub r1kh_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ResolvedWlan {
    pub name: String,
    pub ssid: String,
    pub network: String,
    pub vlan: u16,
    pub band: Band,
    pub ifname: String,
    pub security: WlanSecurity,
    pub passphrase: Option<String>,
    pub radius_server: Option<String>,
    pub radius_port: Option<u16>,
    pub radius_secret: Option<String>,
    pub hidden: bool,
    pub fast_roaming_80211r: bool,
    pub bss_transition_80211v: bool,
    pub rrm_80211k: bool,
    pub pmf: PmfMode,
    pub multicast_to_unicast: bool,
    pub isolate_clients: bool,
    pub nas_identifier: String,
    pub r1_key_holder: String,
    pub roaming_peers: Vec<RoamingPeer>,
    #[serde(default)]
    pub wds: bool,
    #[serde(default)]
    pub mobility_domain_override: Option<String>,
    #[serde(default)]
    pub ft_wildcard_key_hex: Option<String>,
    #[serde(default)]
    pub dtim_period: Option<u8>,
    #[serde(default)]
    pub mld_id: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ResolvedSwitchPort {
    pub port: String,
    pub linux_ifname: String,
    pub mode: SwitchPortMode,
    pub native_vlan: Option<u16>,
    pub tagged_vlans: Vec<u16>,
    pub poe: PoeMode,
    pub poe_watchdog_ip: Option<String>,
    pub lacp_group: Option<u8>,
    pub stp_edge: bool,
}

pub fn parse_site_str(input: &str, is_json: bool) -> Result<SiteConfig, SchemaError> {
    let cfg: SiteConfig = if is_json || input.trim_start().starts_with('{') {
        serde_json::from_str(input)?
    } else {
        toml::from_str(input)?
    };
    validate_site(&cfg)?;
    Ok(cfg)
}

pub fn validate_site(cfg: &SiteConfig) -> Result<(), SchemaError> {
    if cfg.site.name.trim().is_empty() {
        return Err(SchemaError::Validation("site.name must not be empty".into()));
    }
    if cfg.site.roaming_domain.len() != 4
        || !cfg
            .site
            .roaming_domain
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err(SchemaError::Validation(format!(
            "site.roaming_domain '{}' must be exactly 4 hex digits",
            cfg.site.roaming_domain
        )));
    }
    if let Some(secret) = &cfg.site.roaming_secret_hex {
        let decoded = hex::decode(secret).map_err(|e| {
            SchemaError::Validation(format!("site.roaming_secret_hex invalid hex: {e}"))
        })?;
        if decoded.len() < 16 {
            return Err(SchemaError::Validation(
                "site.roaming_secret_hex must be at least 16 bytes (32 hex chars)".into(),
            ));
        }
    }
    if cfg.site.country.len() != 2 || !cfg.site.country.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(SchemaError::Validation(format!(
            "site.country '{}' must be a 2-letter ISO-3166 code",
            cfg.site.country
        )));
    }

    let mut seen_vlans = BTreeMap::new();
    let mut mgmt_count = 0usize;
    for (name, net) in &cfg.networks {
        if !(1..=4094).contains(&net.vlan) {
            return Err(SchemaError::Validation(format!(
                "network '{name}' vlan {} out of range 1..=4094",
                net.vlan
            )));
        }
        if let Some(prev) = seen_vlans.insert(net.vlan, name) {
            return Err(SchemaError::Validation(format!(
                "duplicate VLAN {} on networks '{prev}' and '{name}'",
                net.vlan
            )));
        }
        if net.management {
            mgmt_count += 1;
        }
    }
    if mgmt_count > 1 {
        return Err(SchemaError::Validation(
            "at most one network may set management = true".into(),
        ));
    }

    for (name, wlan) in &cfg.wlans {
        if wlan.ssid.is_empty() || wlan.ssid.len() > 32 {
            return Err(SchemaError::Validation(format!(
                "wlan '{name}' SSID length must be 1..=32 bytes"
            )));
        }
        if !cfg.networks.contains_key(&wlan.network) {
            return Err(SchemaError::Validation(format!(
                "wlan '{name}' references unknown network '{}'",
                wlan.network
            )));
        }
        if wlan.bands.is_empty() {
            return Err(SchemaError::Validation(format!(
                "wlan '{name}' must enable at least one band"
            )));
        }
        match wlan.security {
            WlanSecurity::Wpa2Psk | WlanSecurity::Wpa2Wpa3Mixed | WlanSecurity::Wpa3Sae => {
                if wlan.passphrase.is_none() && wlan.secret_ref.is_none() {
                    return Err(SchemaError::Validation(format!(
                        "wlan '{name}' requires passphrase or secret_ref for {:?}",
                        wlan.security
                    )));
                }
                if let Some(psk) = &wlan.passphrase {
                    if !(8..=63).contains(&psk.len()) {
                        return Err(SchemaError::Validation(format!(
                            "wlan '{name}' passphrase length must be 8..=63 characters"
                        )));
                    }
                }
            }
            WlanSecurity::Wpa2Enterprise | WlanSecurity::Wpa3Enterprise => {
                if wlan.radius_server.is_none() {
                    return Err(SchemaError::Validation(format!(
                        "wlan '{name}' requires radius_server for enterprise security"
                    )));
                }
            }
            WlanSecurity::Open | WlanSecurity::Owe => {}
        }
        if wlan.bands.contains(&Band::Band6g)
            && !matches!(
                wlan.security,
                WlanSecurity::Wpa3Sae | WlanSecurity::Wpa3Enterprise | WlanSecurity::Owe
            )
        {
            return Err(SchemaError::Validation(format!(
                "wlan '{name}' enables 6g, which requires wpa3-sae, wpa3-enterprise, or owe"
            )));
        }
    }

    for (dname, dev) in &cfg.devices {
        if dev.host.trim().is_empty() {
            return Err(SchemaError::Validation(format!(
                "device '{dname}' host must not be empty"
            )));
        }
        if let Some(mac) = &dev.mac {
            parse_mac(mac).map_err(|e| {
                SchemaError::Validation(format!("device '{dname}' invalid MAC '{mac}': {e}"))
            })?;
        }
        if let Some(ap) = &dev.ap {
            if let Some(overrides) = &ap.wlan_overrides {
                for w in overrides {
                    if !cfg.wlans.contains_key(w) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' wlan_overrides references unknown wlan '{w}'"
                        )));
                    }
                }
            }
            for (band, radio) in &ap.radios {
                let valid = matches!(radio.width_mhz, 20 | 40 | 80 | 160 | 320);
                if !valid {
                    return Err(SchemaError::Validation(format!(
                        "device '{dname}' radio {band} invalid width_mhz {}",
                        radio.width_mhz
                    )));
                }
                if let Some(rts) = radio.rts_threshold {
                    if !(1..=2347).contains(&rts) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' radio {band} rts_threshold {rts} out of range 1..=2347"
                        )));
                    }
                }
                if let Some(aql) = radio.aql_threshold_us {
                    if !(1_000..=100_000).contains(&aql) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' radio {band} aql_threshold_us {aql} out of range 1000..=100000"
                        )));
                    }
                }
                if let Some(limit) = radio.txq_limit_pkts {
                    if !(128..=32_768).contains(&limit) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' radio {band} txq_limit_pkts {limit} out of range 128..=32768"
                        )));
                    }
                }
                if let Some(mem) = radio.txq_memory_limit_bytes {
                    if !(524_288..=67_108_864).contains(&mem) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' radio {band} txq_memory_limit_bytes {mem} out of range 524288..=67108864"
                        )));
                    }
                }
            }
            if let Some(mesh) = &ap.mesh {
                if mesh.enabled {
                    if !(1..=32).contains(&mesh.ssid.len()) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' mesh.ssid length must be 1..=32 bytes"
                        )));
                    }
                    if !(8..=63).contains(&mesh.passphrase.len()) {
                        return Err(SchemaError::Validation(format!(
                            "device '{dname}' mesh.passphrase length must be 8..=63 characters"
                        )));
                    }
                }
            }
        }
        if let Some(sw) = &dev.switch {
            for (port, pcfg) in &sw.ports {
                if let Some(nat) = &pcfg.native_network {
                    if !cfg.networks.contains_key(nat) {
                        return Err(SchemaError::Validation(format!(
                            "switch '{dname}' port '{port}' references unknown native_network '{nat}'"
                        )));
                    }
                }
                for tag in &pcfg.tagged_networks {
                    if !cfg.networks.contains_key(tag) {
                        return Err(SchemaError::Validation(format!(
                            "switch '{dname}' port '{port}' references unknown tagged_network '{tag}'"
                        )));
                    }
                }
            }
        }
        if let Some(gw) = &dev.gateway {
            for rule in &gw.firewall_rules {
                if rule.from != "wan" && !cfg.networks.contains_key(&rule.from) {
                    return Err(SchemaError::Validation(format!(
                        "gateway '{dname}' rule '{}' references unknown source zone '{}'",
                        rule.name, rule.from
                    )));
                }
                if rule.to != "wan" && !cfg.networks.contains_key(&rule.to) {
                    return Err(SchemaError::Validation(format!(
                        "gateway '{dname}' rule '{}' references unknown dest zone '{}'",
                        rule.name, rule.to
                    )));
                }
            }
        }
    }

    Ok(())
}

pub fn parse_mac(mac: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    if parts.len() != 6 {
        return Err("expected 6 octets separated by ':' or '-'".into());
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid hex octet '{p}'"))?;
    }
    Ok(out)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Deterministic locally-administered BSSID for an AP+band+vap index when the hardware MAC is known.
pub fn derive_bssid(base_mac: Option<&str>, device_name: &str, band: Band, vap_idx: usize) -> String {
    let mut mac = if let Some(m) = base_mac.and_then(|s| parse_mac(s).ok()) {
        m
    } else {
        let mut h = <HmacSha256 as Mac>::new_from_slice(b"libreufi-bssid").expect("hmac key");
        h.update(device_name.as_bytes());
        let bytes = h.finalize().into_bytes();
        [
            (bytes[0] & 0xfe) | 0x02,
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5] & 0xf0,
        ]
    };
    let offset = (band.radio_index() as usize * 8 + vap_idx) as u8;
    if offset > 0 {
        mac[0] |= 0x02;
        mac[5] = mac[5].wrapping_add(offset);
    }
    format_mac(&mac)
}

/// Derive a deterministic 16-byte (32 hex) 802.11r FT R0KH/R1KH key for an ordered AP pair.
pub fn derive_ft_key_hex(
    roaming_secret: &[u8],
    mobility_domain: &str,
    src_nas: &str,
    dst_nas: &str,
    ssid: &str,
) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(roaming_secret).expect("hmac key");
    mac.update(b"libreufi-80211r-ft-v1:");
    mac.update(mobility_domain.as_bytes());
    mac.update(b":");
    mac.update(ssid.as_bytes());
    mac.update(b":");
    mac.update(src_nas.as_bytes());
    mac.update(b"->");
    mac.update(dst_nas.as_bytes());
    let digest = mac.finalize().into_bytes();
    hex::encode(&digest[..16])
}

/// Compute Ubiquiti Stock `ubntconf` per-SSID 4-hex `wlan_id` / default `mobility_domain`:
/// first 2 bytes of SHA-1 over the 36-byte buffer `b"salt" || strncpy(zeros[32], ssid, 32)`.
pub fn derive_unifi_wlan_id(ssid: &str) -> String {
    let mut block = [0u8; 64];
    block[..4].copy_from_slice(b"salt");
    let ssid_bytes = ssid.as_bytes();
    let copy_len = ssid_bytes.len().min(32);
    block[4..4 + copy_len].copy_from_slice(&ssid_bytes[..copy_len]);
    block[36] = 0x80;
    block[56..64].copy_from_slice(&(36u64 * 8).to_be_bytes());

    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let h0 = 0x67452301u32;
    let (mut a, mut b, mut c, mut d, mut e) = (
        h0,
        0xEFCDAB89u32,
        0x98BADCFEu32,
        0x10325476u32,
        0xC3D2E1F0u32,
    );
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
            _ => (b ^ c ^ d, 0xCA62C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    let out0 = h0.wrapping_add(a).to_be_bytes();
    format!("{:02x}{:02x}", out0[0], out0[1])
}

pub fn schema_site_json() -> String {
    let schema = schema_for!(SiteConfig);
    serde_json::to_string_pretty(&schema).expect("serialize SiteConfig schema")
}

pub fn schema_device_json() -> String {
    let schema = schema_for!(DeviceConfig);
    serde_json::to_string_pretty(&schema).expect("serialize DeviceConfig schema")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_validate_minimal_site() {
        let toml_src = r#"
[site]
name = "home"
roaming_domain = "a1b2"
country = "DE"

[networks.mgmt]
vlan = 1
subnet = "10.0.1.0/24"
management = true

[networks.corp]
vlan = 10
subnet = "10.0.10.0/24"

[wlans.Corp]
ssid = "CorpNet"
network = "corp"
security = "wpa3-sae"
passphrase = "super-secret-passphrase"
bands = ["5g", "6g"]

[devices.ap-office]
role = "ap"
model = "u7-pro-xg"
mac = "02:4c:55:00:00:10"
host = "10.0.1.11"
"#;
        let site = parse_site_str(toml_src, false).unwrap();
        assert_eq!(site.site.name, "home");
        assert_eq!(site.wlans["Corp"].bands.len(), 2);
        let schema = schema_site_json();
        assert!(schema.contains("SiteConfig"));
    }

    #[test]
    fn reject_6g_without_wpa3_or_owe() {
        let toml_src = r#"
[site]
name = "bad"
[networks.lan]
vlan = 1
[wlans.Legacy]
ssid = "Old"
network = "lan"
security = "wpa2-psk"
passphrase = "password123"
bands = ["6g"]
"#;
        assert!(parse_site_str(toml_src, false).is_err());
    }

    #[test]
    fn derives_unique_fleet_bss_colors() {
        let names = ["office", "kitchen", "roof-west", "roof-center", "roof-south", "basement"];
        let mut seen = std::collections::BTreeSet::new();
        for n in names {
            let c = derive_bss_color(n, None);
            assert!((1..=63).contains(&c), "color {c} out of range for {n}");
            assert!(seen.insert(c), "duplicate color {c} for {n}");
        }
        assert_eq!(derive_bss_color("office", Some(42)), 42);
        assert_eq!(derive_bss_color("office", Some(0)), derive_bss_color("office", None));
        assert_eq!(derive_bss_color("office", Some(64)), derive_bss_color("office", None));
    }

    #[test]
    fn derives_deterministic_unifi_wlan_id() {
        let a = derive_unifi_wlan_id("CorpNet");
        let b = derive_unifi_wlan_id("GuestNet");
        assert_eq!(a.len(), 4);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(a, derive_unifi_wlan_id("CorpNet"));
        assert_eq!(a, "39f4");
        assert_eq!(b, "3c60");
        assert_ne!(a, b);
        let long_a = derive_unifi_wlan_id("0123456789abcdef0123456789abcdefEXTRA");
        let long_b = derive_unifi_wlan_id("0123456789abcdef0123456789abcdef");
        assert_eq!(long_a, long_b);
    }
}

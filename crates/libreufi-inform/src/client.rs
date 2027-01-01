use crate::http::{post_binary, HttpError};
use crate::packet::{decode_packet, default_adopt_key, encode_packet, InformPacketError};
use libreufi_cfg::{parse_unifi_mgmt_cfg, parse_unifi_system_cfg, PolicyViolation};
use libreufi_hw::DeviceTelemetry;
use libreufi_schema::{parse_mac, DeviceConfig, RoleConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum InformError {
    #[error("packet error: {0}")]
    Packet(#[from] InformPacketError),
    #[error("HTTP error: {0}")]
    Http(#[from] HttpError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unexpected HTTP status {0}")]
    HttpStatus(u16),
    #[error("policy violation: {0}")]
    Policy(#[from] PolicyViolation),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InformSessionState {
    pub inform_url: String,
    pub authkey: [u8; 16],
    pub adopted: bool,
    pub use_aes_gcm: bool,
    pub cfgversion: String,
    pub interval_secs: u64,
    pub stun_url: Option<String>,
    pub locating: bool,
    pub blocked_actions: Vec<String>,
    #[serde(default)]
    pub compiled_by_build: Option<String>,
}

impl InformSessionState {
    pub fn new_default(inform_url: impl Into<String>) -> Self {
        Self {
            inform_url: inform_url.into(),
            authkey: default_adopt_key(),
            adopted: false,
            use_aes_gcm: true,
            cfgversion: "?".to_string(),
            interval_secs: 10,
            stun_url: None,
            locating: false,
            blocked_actions: Vec::new(),
            compiled_by_build: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InformCommandDecision {
    Allowed(String),
    Blocked { cmd: String, reason: String },
}

#[derive(Debug, Clone)]
pub enum InformAction {
    Noop { interval_secs: u64 },
    SetParam {
        new_cfg: Box<DeviceConfig>,
        cfgversion: String,
        adopted_now: bool,
    },
    Command(InformCommandDecision),
    UpgradeBlocked { reason: String },
    Unknown(String),
}

#[derive(Debug, Clone)]
pub struct InformResponse {
    pub raw: Value,
    pub action: InformAction,
}

#[derive(Debug, Clone)]
pub struct InformClient {
    pub timeout: Duration,
}

impl Default for InformClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
        }
    }
}

fn synthetic_telemetry(ip: &str, uptime_secs: u64, fw_version: &str, client_count: usize) -> DeviceTelemetry {
    let clients = (0..client_count)
        .map(|i| libreufi_hw::ClientTelemetry {
            mac: format!("02:4c:55:ff:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff),
            ssid: String::new(),
            band: "5g".to_string(),
            rssi_dbm: -60,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_rate_mbps: 0,
            tx_rate_mbps: 0,
        })
        .collect();
    DeviceTelemetry {
        ip: ip.to_string(),
        netmask: "255.255.255.0".to_string(),
        gateway_ip: String::new(),
        uptime_secs,
        fw_version: fw_version.to_string(),
        load_avg_1m: 0.08,
        load_avg_5m: 0.06,
        load_avg_15m: 0.04,
        mem_used_pct: 12.5,
        mem_total_bytes: 536_870_912,
        mem_used_bytes: 67_108_864,
        active_slot: "slot1".to_string(),
        uplink_type: "wire".to_string(),
        uplink_ifname: "eth0".to_string(),
        uplink_bssid: None,
        uplink_rssi_dbm: None,
        wired_carrier: true,
        wired_speed_mbps: 1000,
        wired_rx_bytes: 0,
        wired_tx_bytes: 0,
        radios: Vec::new(),
        vaps: Vec::new(),
        clients,
        lldp_neighbors: Vec::new(),
    }
}

pub fn build_inform_payload(
    cfg: &DeviceConfig,
    session: &InformSessionState,
    ip: &str,
    uptime_secs: u64,
    fw_version: &str,
    client_count: usize,
) -> Value {
    let tel = synthetic_telemetry(ip, uptime_secs, fw_version, client_count);
    build_inform_payload_with_telemetry(cfg, session, &tel)
}

pub fn build_inform_payload_with_telemetry(
    cfg: &DeviceConfig,
    session: &InformSessionState,
    tel: &DeviceTelemetry,
) -> Value {
    let mac = cfg
        .mac
        .clone()
        .unwrap_or_else(|| "02:4c:55:00:00:01".to_string());
    let model_lower = cfg.model.to_ascii_lowercase();
    let is_u6_pro = matches!(model_lower.as_str(), "u6-pro" | "uap6mp");
    let is_u7mp = matches!(
        model_lower.as_str(),
        "uap-ac-mesh-pro" | "u7mp" | "unifiac-mesh-pro"
    );
    let is_u7_xg = matches!(model_lower.as_str(), "u7-pro-xg" | "u7proxg" | "uapa6a9");
    let is_u7_xgs = matches!(
        model_lower.as_str(),
        "u7-pro-xgs" | "u7proxgs" | "u7proxgb" | "uapa6ae"
    );
    let model_code = match model_lower.as_str() {
        "u6-pro" | "uap6mp" => "UAP6MP".to_string(),
        "uap-ac-mesh-pro" | "u7mp" | "unifiac-mesh-pro" => "U7MP".to_string(),
        "u6-plus" | "uapl6" => "UAPL6".to_string(),
        "u6-lr-v2" | "u6-lr" | "ualr6v2" => "UALR6v2".to_string(),
        "u6-lite" | "ual6" => "UAL6".to_string(),
        "u7-pro-xg" | "u7proxg" | "uapa6a9" => "UAPA6A9".to_string(),
        "u7-pro-xgs" | "u7proxgs" | "u7proxgb" | "uapa6ae" => "UAPA6AE".to_string(),
        _ => cfg.model.to_ascii_uppercase().replace('-', ""),
    };

    let radio_table: Vec<Value> = match &cfg.role_config {
        RoleConfig::Ap { radios, .. } if !radios.is_empty() => radios
            .iter()
            .map(|r| {
                let band_code = match r.band.as_str() {
                    "2g" => "ng",
                    "5g" => "na",
                    _ => "6e",
                };
                let name = match r.band.as_str() {
                    "2g" => "wifi0",
                    "5g" => "wifi1",
                    _ => "wifi2",
                };
                if is_u6_pro && r.band.as_str() == "2g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 2,
                        "builtin_ant_gain": 4,
                        "builtin_antenna": true,
                        "has_dfs": true,
                        "has_fccdfs": true,
                        "ieee_modes": 90,
                        "is_11ac": true,
                        "is_11ax": true,
                        "max_txpower": 22,
                        "min_txpower": 6,
                        "radio_caps": 16404,
                        "radio_caps2": 31,
                    })
                } else if is_u6_pro && r.band.as_str() == "5g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 4,
                        "builtin_ant_gain": 6,
                        "builtin_antenna": true,
                        "has_dfs": true,
                        "has_fccdfs": true,
                        "has_ht160": true,
                        "ieee_modes": 85,
                        "is_11ac": true,
                        "is_11ax": true,
                        "max_txpower": 26,
                        "min_txpower": 6,
                        "radio_caps": 201474052,
                        "radio_caps2": 31,
                    })
                } else if is_u7mp && r.band.as_str() == "2g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 3,
                        "builtin_ant_gain": 8,
                        "builtin_antenna": true,
                        "is_11ac": false,
                        "is_11ax": false,
                        "max_txpower": 22,
                        "min_txpower": 6,
                        "radio_caps": 36,
                        "radio_caps2": 27,
                    })
                } else if is_u7mp && r.band.as_str() == "5g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 3,
                        "builtin_ant_gain": 8,
                        "builtin_antenna": true,
                        "has_dfs": true,
                        "has_fccdfs": true,
                        "is_11ac": true,
                        "is_11ax": false,
                        "max_txpower": 22,
                        "min_txpower": 6,
                        "radio_caps": 50_462_756,
                        "radio_caps2": 27,
                    })
                } else if (is_u7_xg || is_u7_xgs) && r.band.as_str() == "2g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 2,
                        "builtin_antenna": true,
                        "builtin_ant_gain": 4,
                        "is_11ac": true,
                        "is_11ax": true,
                        "is_11be": true,
                        "max_txpower": 23,
                        "min_txpower": 6,
                        "radio_caps": 16404,
                        "radio_caps2": 31,
                    })
                } else if (is_u7_xg || is_u7_xgs) && r.band.as_str() == "5g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 2,
                        "builtin_antenna": true,
                        "builtin_ant_gain": 5,
                        "has_dfs": true,
                        "has_fccdfs": true,
                        "has_ht160": true,
                        "is_11ac": true,
                        "is_11ax": true,
                        "is_11be": true,
                        "max_txpower": 26,
                        "min_txpower": 6,
                        "radio_caps": 134_889_492,
                        "radio_caps2": 1055,
                    })
                } else if (is_u7_xg || is_u7_xgs) && r.band.as_str() == "6g" {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 2,
                        "builtin_antenna": true,
                        "builtin_ant_gain": 6,
                        "has_ht160": true,
                        "has_ht320": true,
                        "is_11ac": true,
                        "is_11ax": true,
                        "is_11be": true,
                        "max_txpower": 26,
                        "min_txpower": 6,
                        "radio_caps": 2_282_110_996u64,
                        "radio_caps2": 1055,
                    })
                } else {
                    json!({
                        "radio": band_code,
                        "name": name,
                        "channel": r.channel.fixed().unwrap_or(0),
                        "ht": r.width_mhz.to_string(),
                        "tx_power_mode": if r.tx_power_dbm.is_some() { "custom" } else { "auto" },
                        "tx_power": r.tx_power_dbm.unwrap_or(20),
                        "nss": 2,
                        "is_11ax": r.htmode.starts_with("HE") || r.htmode.starts_with("EHT"),
                        "is_11be": r.htmode.starts_with("EHT"),
                    })
                }
            })
            .collect(),
        _ if is_u6_pro => vec![
            json!({
                "radio": "ng",
                "name": "wifi0",
                "nss": 2,
                "builtin_ant_gain": 4,
                "builtin_antenna": true,
                "has_dfs": true,
                "has_fccdfs": true,
                "ieee_modes": 90,
                "is_11ac": true,
                "is_11ax": true,
                "max_txpower": 22,
                "min_txpower": 6,
                "radio_caps": 16404,
                "radio_caps2": 31,
            }),
            json!({
                "radio": "na",
                "name": "wifi1",
                "nss": 4,
                "builtin_ant_gain": 6,
                "builtin_antenna": true,
                "has_dfs": true,
                "has_fccdfs": true,
                "has_ht160": true,
                "ieee_modes": 85,
                "is_11ac": true,
                "is_11ax": true,
                "max_txpower": 26,
                "min_txpower": 6,
                "radio_caps": 201474052,
                "radio_caps2": 31,
            }),
        ],
        _ if is_u7mp => vec![
            json!({
                "radio": "ng",
                "name": "wifi0",
                "nss": 3,
                "builtin_ant_gain": 8,
                "builtin_antenna": true,
                "is_11ac": false,
                "is_11ax": false,
                "max_txpower": 22,
                "min_txpower": 6,
                "radio_caps": 36,
                "radio_caps2": 27,
            }),
            json!({
                "radio": "na",
                "name": "wifi1",
                "nss": 3,
                "builtin_ant_gain": 8,
                "builtin_antenna": true,
                "has_dfs": true,
                "has_fccdfs": true,
                "is_11ac": true,
                "is_11ax": false,
                "max_txpower": 22,
                "min_txpower": 6,
                "radio_caps": 50_462_756,
                "radio_caps2": 27,
            }),
        ],
        _ if is_u7_xg || is_u7_xgs => vec![
            json!({
                "radio": "ng",
                "name": "wifi0",
                "nss": 2,
                "builtin_antenna": true,
                "builtin_ant_gain": 4,
                "is_11ac": true,
                "is_11ax": true,
                "is_11be": true,
                "max_txpower": 23,
                "min_txpower": 6,
                "radio_caps": 16404,
                "radio_caps2": 31,
            }),
            json!({
                "radio": "na",
                "name": "wifi1",
                "nss": 2,
                "builtin_antenna": true,
                "builtin_ant_gain": 5,
                "has_dfs": true,
                "has_fccdfs": true,
                "has_ht160": true,
                "is_11ac": true,
                "is_11ax": true,
                "is_11be": true,
                "max_txpower": 26,
                "min_txpower": 6,
                "radio_caps": 134_889_492,
                "radio_caps2": 1055,
            }),
            json!({
                "radio": "6e",
                "name": "wifi2",
                "nss": 2,
                "builtin_antenna": true,
                "builtin_ant_gain": 6,
                "has_ht160": true,
                "has_ht320": true,
                "is_11ac": true,
                "is_11ax": true,
                "is_11be": true,
                "max_txpower": 26,
                "min_txpower": 6,
                "radio_caps": 2_282_110_996u64,
                "radio_caps2": 1055,
            }),
        ],
        _ => Vec::new(),
    };

    let vap_table: Vec<Value> = if !tel.vaps.is_empty() {
        tel.vaps
            .iter()
            .map(|v| {
                let radio_code = match v.band.as_str() {
                    "2g" => "ng",
                    "5g" => "na",
                    _ => "6e",
                };
                let mut entry = json!({
                    "name": v.name,
                    "radio": radio_code,
                    "bssid": v.bssid,
                    "essid": v.ssid,
                    "usage": v.usage,
                    "up": v.up,
                    "num_sta": v.num_sta,
                    "rx_bytes": v.rx_bytes,
                    "tx_bytes": v.tx_bytes,
                });
                if v.usage == "uplink" && v.num_sta > 0 {
                    let sig = v.signal_dbm.unwrap_or(-70);
                    let rssi = (sig + 95).max(0);
                    entry["sta_table"] = json!([{
                        "mac": v.bssid,
                        "signal": sig,
                        "rssi": rssi,
                        "tx_rate": v.tx_rate_kbps.unwrap_or(0),
                        "rx_rate": v.rx_rate_kbps.unwrap_or(0),
                    }]);
                }
                entry
            })
            .collect()
    } else {
        match &cfg.role_config {
            RoleConfig::Ap { wlans, .. } => wlans
                .iter()
                .map(|w| {
                    json!({
                        "name": w.ifname,
                        "radio": match w.band.as_str() {
                            "2g" => "ng",
                            "5g" => "na",
                            _ => "6e",
                        },
                        "essid": w.ssid,
                        "bssid": w.r1_key_holder,
                        "usage": "user",
                        "up": true,
                        "num_sta": if w.band.as_str() == "5g" { tel.clients.len() } else { 0 },
                    })
                })
                .collect(),
            _ => Vec::new(),
        }
    };

    let inform_version = if tel.fw_version.starts_with("libreufi-")
        || tel.fw_version.starts_with("librefi-")
    {
        if is_u7mp {
            "6.8.2.15592".to_string()
        } else {
            "8.9.6.21891".to_string()
        }
    } else {
        tel.fw_version.clone()
    };
    let model_display = if is_u6_pro {
        "U6-Pro"
    } else if is_u7mp {
        "UAP-AC-Mesh-Pro"
    } else if is_u7_xg {
        "U7-Pro-XG"
    } else if is_u7_xgs {
        "U7-Pro-XGS"
    } else {
        &cfg.model
    };
    let mem_total = if tel.mem_total_bytes > 0 {
        tel.mem_total_bytes
    } else {
        536_870_912
    };
    let mem_used = if tel.mem_used_bytes > 0 {
        tel.mem_used_bytes
    } else {
        67_108_864
    };
    let uplink_name = if tel.uplink_type == "wireless" && !tel.uplink_ifname.is_empty() {
        tel.uplink_ifname.clone()
    } else {
        "eth0".to_string()
    };
    let bootid = if tel.active_slot.contains('1') { 1 } else { 0 };

    let mut payload = json!({
        "mac": mac,
        "ip": tel.ip,
        "netmask": if tel.netmask.is_empty() { "255.255.255.0" } else { &tel.netmask },
        "gateway_ip": tel.gateway_ip,
        "model": model_code,
        "model_display": model_display,
        "version": inform_version,
        "display_version": tel.fw_version,
        "bootrom_version": tel.fw_version,
        "cfgversion": session.cfgversion,
        "cfgversion_effective": session.cfgversion,
        "cfgversion_saved": session.cfgversion,
        "default": !session.adopted,
        "discovery_response": false,
        "inform_url": session.inform_url,
        "hostname": cfg.device_name,
        "uptime": tel.uptime_secs,
        "state": 2,
        "dualboot": true,
        "bootid": bootid,
        "uplink": uplink_name,
        "isolated": false,
        "locating": session.locating,
        "required_version": "1.0.0",
        "sys_stats": {
            "loadavg_1": format!("{:.2}", tel.load_avg_1m),
            "loadavg_5": format!("{:.2}", tel.load_avg_5m),
            "loadavg_15": format!("{:.2}", tel.load_avg_15m),
            "mem_total": mem_total,
            "mem_used": mem_used,
        },
        "system-stats": {
            "cpu": format!("{:.1}", (tel.load_avg_1m * 10.0).min(100.0)),
            "mem": format!("{:.1}", tel.mem_used_pct),
            "uptime": tel.uptime_secs.to_string(),
        },
        "if_table": [
            {
                "name": "eth0",
                "mac": mac,
                "ip": tel.ip,
                "up": tel.wired_carrier,
                "full_duplex": true,
                "speed": tel.wired_speed_mbps,
                "rx_bytes": tel.wired_rx_bytes,
                "tx_bytes": tel.wired_tx_bytes,
            }
        ],
        "radio_table": radio_table,
        "vap_table": vap_table,
    });

    if tel.uplink_type == "wireless" {
        if let Some(bssid) = &tel.uplink_bssid {
            payload["uplink_bssid"] = json!(bssid);
        }
    }
    if is_u6_pro {
        payload["sysid"] = json!(42576);
        payload["board_rev"] = json!(49);
        payload["wifi_caps"] = json!(2_709_438_173u64);
        payload["wifi_caps2"] = json!(4_206_576u64);
        payload["fw_caps"] = json!(3_892_117_055u64);
        payload["fw2_caps"] = json!(1_481_179_136u64);
        payload["fw3_caps"] = json!(206u64);
        payload["hw_caps"] = json!(2048u64);
    } else if is_u7mp {
        payload["sysid"] = json!(58727);
        payload["board_rev"] = json!(12);
        payload["wifi_caps"] = json!(559_857_373u64);
        payload["wifi_caps2"] = json!(48u64);
        payload["fw_caps"] = json!(3_892_247_871u64);
        payload["fw2_caps"] = json!(1_208_549_376u64);
        payload["fw3_caps"] = json!(0u64);
        payload["hw_caps"] = json!(2048u64);
    } else if is_u7_xg {
        payload["sysid"] = json!(42665);
        payload["board_rev"] = json!(10);
        payload["wifi_caps"] = json!(3_917_397_709u64);
        payload["wifi_caps2"] = json!(4_255_733u64);
        payload["fw_caps"] = json!(3_892_116_671u64);
        payload["fw2_caps"] = json!(407_437_312u64);
        payload["fw3_caps"] = json!(0u64);
        payload["hw_caps"] = json!(2048u64);
    } else if is_u7_xgs {
        payload["sysid"] = json!(42670);
        payload["board_rev"] = json!(10);
        payload["wifi_caps"] = json!(3_917_397_725u64);
        payload["wifi_caps2"] = json!(4_255_733u64);
        payload["fw_caps"] = json!(3_892_116_671u64);
        payload["fw2_caps"] = json!(407_437_312u64);
        payload["fw3_caps"] = json!(0u64);
        payload["hw_caps"] = json!(2048u64);
    }

    payload
}

/// Strictly firewall controller commands: block remote root shells (`utermd`/WebRTC),
/// shell execution, and unauthorized vendor upgrades.
pub fn evaluate_controller_command(cmd: &str, cfg: &DeviceConfig) -> InformCommandDecision {
    match cmd {
        "locate-ap" | "unset-locate" | "reboot" | "kick-sta" | "force-provision"
        | "spectrum-scan" => InformCommandDecision::Allowed(cmd.to_string()),
        "upgrade" | "upgrade-external" => {
            if cfg.policy_lock.forbid_vendor_upgrade {
                InformCommandDecision::Blocked {
                    cmd: cmd.to_string(),
                    reason: "policy_lock.forbid_vendor_upgrade is enabled".to_string(),
                }
            } else {
                InformCommandDecision::Allowed(cmd.to_string())
            }
        }
        "enable-utermd" | "webrtc-terminal" | "exec" | "shell" | "ssh-exec" | "debug-terminal" => {
            InformCommandDecision::Blocked {
                cmd: cmd.to_string(),
                reason: "policy_lock.forbid_remote_shell permanently blocks vendor shell/PTY commands".to_string(),
            }
        }
        other => InformCommandDecision::Blocked {
            cmd: other.to_string(),
            reason: "command not in libreUFI allowlist".to_string(),
        },
    }
}

impl InformClient {
    pub async fn send_inform(
        &self,
        cfg: &DeviceConfig,
        session: &mut InformSessionState,
        ip: &str,
        uptime_secs: u64,
        fw_version: &str,
        client_count: usize,
    ) -> Result<InformResponse, InformError> {
        let tel = synthetic_telemetry(ip, uptime_secs, fw_version, client_count);
        self.send_inform_with_telemetry(cfg, session, &tel).await
    }

    pub async fn send_inform_with_telemetry(
        &self,
        cfg: &DeviceConfig,
        session: &mut InformSessionState,
        tel: &DeviceTelemetry,
    ) -> Result<InformResponse, InformError> {
        let mac = cfg
            .mac
            .as_deref()
            .and_then(|s| parse_mac(s).ok())
            .unwrap_or([0x02, 0x4c, 0x55, 0x00, 0x00, 0x01]);
        let body = build_inform_payload_with_telemetry(cfg, session, tel);
        let plaintext = serde_json::to_vec(&body)?;
        let packet = encode_packet(
            mac,
            &session.authkey,
            &plaintext,
            session.use_aes_gcm,
            false,
            true,
        )?;
        let resp = post_binary(
            &session.inform_url,
            "application/x-binary",
            &packet,
            self.timeout,
        )
        .await?;
        if resp.status != 200 {
            return Err(InformError::HttpStatus(resp.status));
        }

        // Controller may answer with the active key or the default key during adoption race.
        let decoded = decode_packet(&resp.body, &session.authkey)
            .or_else(|_| decode_packet(&resp.body, &default_adopt_key()))?;
        let raw: Value = serde_json::from_slice(&decoded.payload)?;
        let rtype = raw.get("_type").and_then(|v| v.as_str()).unwrap_or("");

        let action = match rtype {
            "noop" => {
                let interval = raw
                    .get("interval")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(session.interval_secs);
                session.interval_secs = interval;
                InformAction::Noop {
                    interval_secs: interval,
                }
            }
            "setparam" => {
                let mgmt_str = raw.get("mgmt_cfg").and_then(|v| v.as_str());
                let sys_str = raw.get("system_cfg").and_then(|v| v.as_str()).unwrap_or("");
                let mut adopted_now = false;
                if let Some(m) = mgmt_str {
                    let parsed = parse_unifi_mgmt_cfg(m);
                    if let Some(ak_hex) = parsed.authkey_hex {
                        if let Ok(bytes) = hex::decode(&ak_hex) {
                            if bytes.len() == 16 {
                                let mut k = [0u8; 16];
                                k.copy_from_slice(&bytes);
                                if !session.adopted || session.authkey != k {
                                    session.authkey = k;
                                    session.adopted = true;
                                    adopted_now = true;
                                    info!("adopted by UniFi Controller; rotated authkey");
                                }
                            }
                        }
                    }
                    if let Some(gcm) = parsed.use_aes_gcm {
                        session.use_aes_gcm = gcm;
                    }
                    if let Some(stun) = parsed.stun_url {
                        session.stun_url = Some(stun);
                    }
                    if let Some(url) = parsed.inform_url {
                        session.inform_url = url;
                    }
                    if let Some(cv) = parsed.cfgversion {
                        session.cfgversion = cv;
                    } else if let Some(cv) = raw.get("cfgversion").and_then(|v| v.as_str()) {
                        session.cfgversion = cv.to_string();
                    }
                } else if let Some(cv) = raw.get("cfgversion").and_then(|v| v.as_str()) {
                    session.cfgversion = cv.to_string();
                }
                let mut new_cfg = parse_unifi_system_cfg(sys_str, mgmt_str, cfg)?;
                if new_cfg.cfgversion.is_none()
                    && !session.cfgversion.is_empty()
                    && session.cfgversion != "?"
                    && session.cfgversion != "0000000000000000"
                {
                    new_cfg.cfgversion = Some(session.cfgversion.clone());
                }
                let cfgversion = new_cfg
                    .cfgversion
                    .clone()
                    .unwrap_or_else(|| session.cfgversion.clone());
                session.cfgversion = cfgversion.clone();
                InformAction::SetParam {
                    new_cfg: Box::new(new_cfg),
                    cfgversion,
                    adopted_now,
                }
            }
            "cmd" => {
                let cmd = raw.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
                let decision = evaluate_controller_command(cmd, cfg);
                if let InformCommandDecision::Blocked { ref cmd, ref reason } = decision {
                    warn!(cmd = %cmd, reason = %reason, "blocked controller command");
                    session.blocked_actions.push(format!("{cmd}: {reason}"));
                } else if cmd == "locate-ap" {
                    session.locating = true;
                } else if cmd == "unset-locate" {
                    session.locating = false;
                }
                InformAction::Command(decision)
            }
            "upgrade" => {
                let reason = "vendor firmware upgrade blocked by policy_lock".to_string();
                warn!(%reason, "blocked controller upgrade");
                session.blocked_actions.push(reason.clone());
                InformAction::UpgradeBlocked { reason }
            }
            other => InformAction::Unknown(other.to_string()),
        };

        Ok(InformResponse { raw, action })
    }
}

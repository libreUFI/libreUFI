use crate::rf_diag::{
    apply_linux_radio_tuning, band_to_phy_idx, collect_native_rf_diagnostics,
    evaluate_mesh_findings, parse_iw_survey_in_use, resolve_linux_phy_idx, GatewayLatencyStats,
    RadioRfDiag, RadioTuneRequest, RfDiagnosticsReport, UplinkRfDiag,
};
use libreufi_cfg::{render_device_artifacts_with_uplink, ApplyHook, RenderedArtifacts};
use libreufi_schema::{parse_mac, DeviceConfig, RoleConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

pub fn wired_uplink_port(model: &str) -> &'static str {
    match model.to_ascii_lowercase().as_str() {
        "u6-pro" | "uap6mp" => "lan",
        _ => "eth0",
    }
}

pub fn is_swconfig_dual_port_ap(model: &str) -> bool {
    matches!(
        model.to_ascii_lowercase().as_str(),
        "uap-ac-mesh-pro" | "u7mp" | "unifiac-mesh-pro"
    )
}

pub fn parse_swconfig_port_link(text: &str) -> (bool, u32) {
    if !text.contains("link:up") {
        return (false, 0);
    }
    let speed = if text.contains("1000base") || text.contains("speed:1000") {
        1000
    } else if text.contains("100base") || text.contains("speed:100") {
        100
    } else if text.contains("10base") || text.contains("speed:10") {
        10
    } else {
        0
    };
    (true, speed)
}

fn query_swconfig_dual_port_link() -> Option<(bool, u32)> {
    if !Path::new("/sbin/swconfig").exists() {
        return None;
    }
    let mut any_ok = false;
    let mut up = false;
    let mut max_speed = 0u32;
    for port in ["2", "3"] {
        if let Ok(out) = Command::new("/sbin/swconfig")
            .args(["dev", "switch0", "port", port, "get", "link"])
            .output()
        {
            if out.status.success() {
                any_ok = true;
                let text = String::from_utf8_lossy(&out.stdout);
                let (p_up, p_speed) = parse_swconfig_port_link(&text);
                if p_up {
                    up = true;
                    max_speed = max_speed.max(p_speed);
                }
            }
        }
    }
    any_ok.then_some((up, max_speed))
}

pub fn has_wired_uplink_carrier(root_prefix: &Path, model: &str) -> bool {
    if is_swconfig_dual_port_ap(model) && root_prefix == Path::new("/") {
        if let Some((up, _)) = query_swconfig_dual_port_link() {
            return up;
        }
    }
    let port = wired_uplink_port(model);
    let path = root_prefix
        .join("sys/class/net")
        .join(port)
        .join("carrier");
    fs::read_to_string(path)
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn is_usable_hw_mac(mac: [u8; 6]) -> bool {
    mac != [0u8; 6] && mac != [0xffu8; 6] && (mac[0] & 0x01) == 0
}

fn is_synthetic_libreufi_mac(mac: [u8; 6]) -> bool {
    mac[0..3] == [0x02, 0x4c, 0x55]
}

/// Detect the device's factory hardware MAC address on Linux.
/// Tries Ubiquiti `EEPROM`/`Factory` MTD partitions first, then sysfs network interfaces.
pub fn detect_linux_hardware_mac(root_prefix: &Path) -> Option<[u8; 6]> {
    let mtd_path = root_prefix.join("proc/mtd");
    if let Ok(mtd_table) = fs::read_to_string(&mtd_path) {
        for line in mtd_table.lines().skip(1) {
            let lower = line.to_ascii_lowercase();
            if !(lower.contains("\"eeprom\"")
                || lower.contains("\"factory\"")
                || lower.contains("\"art\""))
            {
                continue;
            }
            let Some(dev_name) = line.split(':').next().map(str::trim) else {
                continue;
            };
            for candidate in [format!("{dev_name}ro"), dev_name.to_string()] {
                let dev_path = root_prefix.join("dev").join(candidate);
                let Ok(file) = fs::File::open(&dev_path) else {
                    continue;
                };
                let mut bytes = Vec::new();
                if file.take(65_536).read_to_end(&mut bytes).is_err() {
                    continue;
                }
                if let Ok(id) = crate::eeprom::parse_ubnt_eeprom(&bytes) {
                    if let Ok(mac) = parse_mac(&id.base_mac) {
                        if is_usable_hw_mac(mac) && !is_synthetic_libreufi_mac(mac) {
                            return Some(mac);
                        }
                    }
                }
            }
        }
    }

    let mut fallback: Option<[u8; 6]> = None;
    for iface in ["lan", "eth0", "wan", "br-lan"] {
        let addr_path = root_prefix
            .join("sys/class/net")
            .join(iface)
            .join("address");
        let Ok(raw) = fs::read_to_string(&addr_path) else {
            continue;
        };
        let Ok(mac) = parse_mac(raw.trim()) else {
            continue;
        };
        if !is_usable_hw_mac(mac) {
            continue;
        }
        if !is_synthetic_libreufi_mac(mac) {
            return Some(mac);
        }
        if fallback.is_none() {
            fallback = Some(mac);
        }
    }
    fallback
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioTelemetry {
    pub band: String,
    pub ifname: String,
    pub channel: u16,
    pub tx_power_dbm: i16,
    pub utilization_pct: u8,
    pub noise_dbm: i16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientTelemetry {
    pub mac: String,
    pub ssid: String,
    pub band: String,
    pub rssi_dbm: i16,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_rate_mbps: u32,
    pub tx_rate_mbps: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LldpNeighbor {
    pub local_port: String,
    pub remote_system: String,
    pub remote_port: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VapTelemetry {
    pub name: String,
    pub band: String,
    pub bssid: String,
    pub ssid: String,
    pub usage: String,
    pub up: bool,
    pub num_sta: usize,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub signal_dbm: Option<i16>,
    pub tx_rate_kbps: Option<u32>,
    pub rx_rate_kbps: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceTelemetry {
    pub ip: String,
    #[serde(default)]
    pub netmask: String,
    #[serde(default)]
    pub gateway_ip: String,
    pub uptime_secs: u64,
    pub fw_version: String,
    pub load_avg_1m: f32,
    #[serde(default)]
    pub load_avg_5m: f32,
    #[serde(default)]
    pub load_avg_15m: f32,
    pub mem_used_pct: f32,
    #[serde(default)]
    pub mem_total_bytes: u64,
    #[serde(default)]
    pub mem_used_bytes: u64,
    pub active_slot: String,
    #[serde(default)]
    pub uplink_type: String,
    #[serde(default)]
    pub uplink_ifname: String,
    #[serde(default)]
    pub uplink_bssid: Option<String>,
    #[serde(default)]
    pub uplink_rssi_dbm: Option<i16>,
    #[serde(default)]
    pub wired_carrier: bool,
    #[serde(default)]
    pub wired_speed_mbps: u32,
    #[serde(default)]
    pub wired_rx_bytes: u64,
    #[serde(default)]
    pub wired_tx_bytes: u64,
    pub radios: Vec<RadioTelemetry>,
    #[serde(default)]
    pub vaps: Vec<VapTelemetry>,
    pub clients: Vec<ClientTelemetry>,
    pub lldp_neighbors: Vec<LldpNeighbor>,
}

pub trait HardwareBackend: ApplyHook + Send + Sync {
    fn telemetry(&self, cfg: Option<&DeviceConfig>) -> DeviceTelemetry;

    fn diagnose_rf(
        &self,
        cfg: Option<&DeviceConfig>,
        sample_secs: u64,
        probe_gateway: bool,
    ) -> RfDiagnosticsReport;

    fn tune_radio(&self, req: &RadioTuneRequest) -> Result<(), String>;

    fn set_led_state(&self, _led_enabled: bool, _locate: bool) {}
}

/// Pure in-memory + staging-directory backend for tests, CI, and controller simulation on macOS/Linux.
#[derive(Clone)]
pub struct SimBackend {
    start_unix: u64,
    stage_dir: PathBuf,
    last_applied: Arc<Mutex<Option<String>>>,
}

impl SimBackend {
    pub fn new(stage_dir: impl Into<PathBuf>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            start_unix: now,
            stage_dir: stage_dir.into(),
            last_applied: Arc::new(Mutex::new(None)),
        }
    }

    pub fn last_applied_device(&self) -> Option<String> {
        self.last_applied.lock().ok().and_then(|g| g.clone())
    }
}

impl ApplyHook for SimBackend {
    fn apply(&self, cfg: &DeviceConfig, artifacts: &RenderedArtifacts) -> Result<(), String> {
        let dev_dir = self.stage_dir.join(&cfg.device_name);
        fs::create_dir_all(dev_dir.join("etc/config")).map_err(|e| e.to_string())?;
        fs::create_dir_all(dev_dir.join("etc/ssh")).map_err(|e| e.to_string())?;
        fs::write(dev_dir.join("etc/config/system"), &artifacts.uci_system)
            .map_err(|e| e.to_string())?;
        fs::write(dev_dir.join("etc/config/network"), &artifacts.uci_network)
            .map_err(|e| e.to_string())?;
        fs::write(dev_dir.join("etc/config/wireless"), &artifacts.uci_wireless)
            .map_err(|e| e.to_string())?;
        fs::write(dev_dir.join("etc/ssh/sshd_config"), &artifacts.sshd_config)
            .map_err(|e| e.to_string())?;
        fs::write(
            dev_dir.join("etc/ssh/authorized_keys"),
            &artifacts.ssh_authorized_keys,
        )
        .map_err(|e| e.to_string())?;
        for (name, body) in &artifacts.hostapd_confs {
            fs::write(dev_dir.join("etc").join(name), body).map_err(|e| e.to_string())?;
        }
        if let Ok(mut g) = self.last_applied.lock() {
            *g = Some(cfg.device_name.clone());
        }
        Ok(())
    }
}

impl HardwareBackend for SimBackend {
    fn telemetry(&self, cfg: Option<&DeviceConfig>) -> DeviceTelemetry {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(self.start_unix);
        let ssid = cfg
            .and_then(|c| match &c.role_config {
                libreufi_schema::RoleConfig::Ap { wlans, .. } => wlans.first().map(|w| w.ssid.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "libreUFI-Sim".to_string());
        DeviceTelemetry {
            ip: "127.0.0.1".to_string(),
            netmask: "255.255.255.0".to_string(),
            gateway_ip: "127.0.0.1".to_string(),
            uptime_secs: now.saturating_sub(self.start_unix) + 120,
            fw_version: "libreufi-0.1.0-sim".to_string(),
            load_avg_1m: 0.08,
            load_avg_5m: 0.06,
            load_avg_15m: 0.04,
            mem_used_pct: 12.5,
            mem_total_bytes: 536_870_912,
            mem_used_bytes: 67_108_864,
            active_slot: "kernel0".to_string(),
            uplink_type: "wire".to_string(),
            uplink_ifname: "eth0".to_string(),
            uplink_bssid: None,
            uplink_rssi_dbm: None,
            wired_carrier: true,
            wired_speed_mbps: 2500,
            wired_rx_bytes: 0,
            wired_tx_bytes: 0,
            radios: vec![
                RadioTelemetry {
                    band: "2g".into(),
                    ifname: "radio0".into(),
                    channel: 6,
                    tx_power_dbm: 14,
                    utilization_pct: 18,
                    noise_dbm: -95,
                },
                RadioTelemetry {
                    band: "5g".into(),
                    ifname: "radio1".into(),
                    channel: 36,
                    tx_power_dbm: 20,
                    utilization_pct: 12,
                    noise_dbm: -96,
                },
                RadioTelemetry {
                    band: "6g".into(),
                    ifname: "radio2".into(),
                    channel: 37,
                    tx_power_dbm: 20,
                    utilization_pct: 5,
                    noise_dbm: -98,
                },
            ],
            vaps: Vec::new(),
            clients: vec![ClientTelemetry {
                mac: "aa:bb:cc:11:22:33".into(),
                ssid,
                band: "5g".into(),
                rssi_dbm: -54,
                rx_bytes: 42_000_000,
                tx_bytes: 128_000_000,
                rx_rate_mbps: 1201,
                tx_rate_mbps: 1201,
            }],
            lldp_neighbors: vec![LldpNeighbor {
                local_port: "eth0".into(),
                remote_system: "sw-core".into(),
                remote_port: "lan2".into(),
            }],
        }
    }

    fn diagnose_rf(
        &self,
        cfg: Option<&DeviceConfig>,
        sample_secs: u64,
        probe_gateway: bool,
    ) -> RfDiagnosticsReport {
        let mut rep = RfDiagnosticsReport {
            source: "sim".to_string(),
            device_name: cfg
                .map(|c| c.device_name.clone())
                .unwrap_or_else(|| "sim-ap".to_string()),
            model: cfg
                .map(|c| c.model.clone())
                .unwrap_or_else(|| "u6-pro".to_string()),
            fw_version: "libreufi-0.1.0-sim".to_string(),
            sample_window_ms: sample_secs.clamp(1, 30) * 1000,
            uplink: UplinkRfDiag {
                uplink_type: "wire".to_string(),
                ifname: "eth0".to_string(),
                band: None,
                channel: None,
                width_mhz: None,
                bssid: None,
                ssid: None,
                signal_dbm: None,
                noise_dbm: None,
                snr_db: None,
                tx_bitrate_mbps: None,
                rx_bitrate_mbps: None,
                window_tx_mbps: 1.5,
                window_rx_mbps: 2.0,
                window_tx_retry_pct: None,
                cumulative_tx_packets: 0,
                cumulative_tx_retries: 0,
                cumulative_tx_retry_pct: 0.0,
                cumulative_rts_retries: 0,
                cumulative_rx_dropped: 0,
                cumulative_rx_errors: 0,
            },
            gateway_latency: probe_gateway.then(|| GatewayLatencyStats {
                target_ip: "127.0.0.1".to_string(),
                samples_sent: sample_secs.clamp(1, 30) as u32,
                samples_received: sample_secs.clamp(1, 30) as u32,
                loss_pct: 0.0,
                min_ms: 0.5,
                p50_ms: 0.6,
                p95_ms: 0.9,
                max_ms: 1.0,
                jitter_ms: 0.3,
            }),
            radios: vec![RadioRfDiag {
                phy_name: "phy1".to_string(),
                band: "5g".to_string(),
                channel: 36,
                width_mhz: 80,
                noise_dbm: -95,
                busy_pct: 12,
                tx_pct: 5,
                rx_pct: 4,
                interference_pct: 3,
                aql_enable: Some(true),
                aql_threshold_us: Some(24000),
                aql_pending_total_us: Some(0),
                fq_backlog_pkts: Some(0),
                fq_memory_usage_bytes: Some(0),
                fq_overlimit: Some(0),
                fq_overmemory: Some(0),
                fq_collisions: Some(0),
                fq_limit_pkts: Some(8192),
                fq_memory_limit_bytes: Some(30408704),
                rts_threshold: Some(-1),
                ani_enable: None,
                active_user_vaps: 1,
                active_user_sta_count: 1,
                user_tx_bytes: 128_000_000,
                user_rx_bytes: 42_000_000,
                has_mesh_uplink: false,
                has_mesh_downlink: false,
            }],
            vaps: Vec::new(),
            stations: Vec::new(),
            findings: Vec::new(),
        };
        evaluate_mesh_findings(&mut rep);
        rep
    }

    fn tune_radio(&self, req: &RadioTuneRequest) -> Result<(), String> {
        let _ = band_to_phy_idx(&req.band)?;
        Ok(())
    }
}

/// Real Linux / OpenWrt backend writing UCI/OpenSSH configs and querying `/proc` + `iw`.
pub struct NativeLinuxBackend {
    pub root_prefix: PathBuf,
    pub dry_run_reload: bool,
}

impl NativeLinuxBackend {
    pub fn new(root_prefix: impl Into<PathBuf>, dry_run_reload: bool) -> Self {
        Self {
            root_prefix: root_prefix.into(),
            dry_run_reload,
        }
    }
}

fn write_if_changed(path: &Path, content: &[u8]) -> Result<bool, String> {
    if let Ok(existing) = fs::read(path) {
        if existing == content {
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())?;
    Ok(true)
}

fn hostapd_supports_bss_transition(root_prefix: &Path) -> bool {
    let wpad = root_prefix.join("usr/sbin/wpad");
    let hostapd = root_prefix.join("usr/sbin/hostapd");
    let bin_path = if wpad.exists() {
        wpad
    } else if hostapd.exists() {
        hostapd
    } else {
        return true;
    };
    let Ok(bytes) = fs::read(bin_path) else {
        return true;
    };
    bytes.windows(16).any(|w| w == b"\0bss_transition\0")
}

fn prefix_to_netmask(prefix: u8) -> String {
    let bits = if prefix == 0 {
        0u32
    } else {
        (!0u32) << (32 - prefix.min(32))
    };
    Ipv4Addr::from(bits).to_string()
}

pub(crate) fn read_primary_ipv4() -> (String, String) {
    let Ok(out) = Command::new("ip").args(["-4", "addr", "show"]).output() else {
        return ("0.0.0.0".to_string(), "255.255.255.0".to_string());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_if: Option<String> = None;
    let mut found: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if line.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            let ifname = line
                .split(':')
                .nth(1)
                .map(|s| s.trim().split('@').next().unwrap_or("").to_string());
            current_if = ifname;
        } else if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(ifn) = &current_if {
                if let Some(cidr) = rest.split_whitespace().next() {
                    if let Some((ip_s, pfx_s)) = cidr.split_once('/') {
                        let pfx = pfx_s.parse::<u8>().unwrap_or(24);
                        found
                            .entry(ifn.clone())
                            .or_insert_with(|| (ip_s.to_string(), prefix_to_netmask(pfx)));
                    }
                }
            }
        }
    }
    for pref in ["br-lan", "br0", "lan", "eth0"] {
        if let Some(v) = found.get(pref) {
            return v.clone();
        }
    }
    for (k, v) in &found {
        if k.starts_with("br-lan.") {
            return v.clone();
        }
    }
    ("0.0.0.0".to_string(), "255.255.255.0".to_string())
}

fn read_default_gateway(root_prefix: &Path) -> String {
    let Ok(text) = fs::read_to_string(root_prefix.join("proc/net/route")) else {
        return String::new();
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" {
            if let Ok(gw_val) = u32::from_str_radix(cols[2], 16) {
                if gw_val != 0 {
                    return Ipv4Addr::from(gw_val.to_ne_bytes()).to_string();
                }
            }
        }
    }
    String::new()
}

fn read_meminfo(root_prefix: &Path) -> (u64, u64, f32) {
    let Ok(text) = fs::read_to_string(root_prefix.join("proc/meminfo")) else {
        return (0, 0, 0.0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = None;
    let mut free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val_s) = parts.next() else {
            continue;
        };
        let Ok(val) = val_s.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = Some(val),
            "MemFree:" => free_kb = val,
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            _ => {}
        }
    }
    let avail = avail_kb.unwrap_or_else(|| free_kb.saturating_add(buffers_kb).saturating_add(cached_kb));
    let used_kb = total_kb.saturating_sub(avail);
    let pct = if total_kb > 0 {
        (used_kb as f32 / total_kb as f32) * 100.0
    } else {
        0.0
    };
    (total_kb * 1024, used_kb * 1024, pct)
}

fn read_net_u64(root_prefix: &Path, iface: &str, rel: &str) -> u64 {
    fs::read_to_string(root_prefix.join("sys/class/net").join(iface).join(rel))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn iface_is_up(root_prefix: &Path, iface: &str) -> bool {
    if let Ok(flags_s) = fs::read_to_string(
        root_prefix
            .join("sys/class/net")
            .join(iface)
            .join("flags"),
    ) {
        if let Some(hex_s) = flags_s.trim().strip_prefix("0x") {
            if let Ok(flags) = u32::from_str_radix(hex_s, 16) {
                return (flags & 0x1) != 0;
            }
        }
    }
    fs::read_to_string(
        root_prefix
            .join("sys/class/net")
            .join(iface)
            .join("operstate"),
    )
    .map(|s| s.trim() != "down")
    .unwrap_or(false)
}

struct IwLinkInfo {
    bssid: String,
    ssid: Option<String>,
    signal_dbm: Option<i16>,
    tx_rate_kbps: Option<u32>,
    rx_rate_kbps: Option<u32>,
}

fn parse_bitrate_kbps(line: &str) -> Option<u32> {
    let val_s = line.split(':').nth(1)?.split_whitespace().next()?;
    let mbps = val_s.parse::<f32>().ok()?;
    Some((mbps * 1000.0) as u32)
}

fn query_iw_link(ifname: &str) -> Option<IwLinkInfo> {
    let out = Command::new("iw").args(["dev", ifname, "link"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?.trim();
    let bssid = first.strip_prefix("Connected to ")?.split_whitespace().next()?.to_string();
    let mut ssid = None;
    let mut signal_dbm = None;
    let mut tx_rate_kbps = None;
    let mut rx_rate_kbps = None;
    for line in text.lines().skip(1) {
        let t = line.trim();
        if let Some(s) = t.strip_prefix("SSID: ") {
            ssid = Some(s.to_string());
        } else if let Some(s) = t.strip_prefix("signal: ") {
            signal_dbm = s.split_whitespace().next().and_then(|v| v.parse::<i16>().ok());
        } else if t.starts_with("tx bitrate:") {
            tx_rate_kbps = parse_bitrate_kbps(t);
        } else if t.starts_with("rx bitrate:") {
            rx_rate_kbps = parse_bitrate_kbps(t);
        }
    }
    Some(IwLinkInfo {
        bssid,
        ssid,
        signal_dbm,
        tx_rate_kbps,
        rx_rate_kbps,
    })
}

fn query_iw_stations(ifname: &str, ssid: &str, band: &str, collect_clients: bool) -> (usize, Vec<ClientTelemetry>) {
    let Ok(out) = Command::new("iw")
        .args(["dev", ifname, "station", "dump"])
        .output()
    else {
        return (0, Vec::new());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut count = 0usize;
    let mut clients = Vec::new();
    let mut cur: Option<ClientTelemetry> = None;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Station ") {
            if let Some(c) = cur.take() {
                if collect_clients {
                    clients.push(c);
                }
            }
            count += 1;
            if let Some(mac) = rest.split_whitespace().next() {
                cur = Some(ClientTelemetry {
                    mac: mac.to_string(),
                    ssid: ssid.to_string(),
                    band: band.to_string(),
                    rssi_dbm: -95,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    rx_rate_mbps: 0,
                    tx_rate_mbps: 0,
                });
            }
        } else if let Some(c) = &mut cur {
            if let Some(s) = t.strip_prefix("signal:") {
                if let Some(v) = s.trim().split_whitespace().next().and_then(|x| x.parse::<i16>().ok()) {
                    c.rssi_dbm = v;
                }
            } else if let Some(s) = t.strip_prefix("rx bytes:") {
                c.rx_bytes = s.trim().parse::<u64>().unwrap_or(0);
            } else if let Some(s) = t.strip_prefix("tx bytes:") {
                c.tx_bytes = s.trim().parse::<u64>().unwrap_or(0);
            } else if let Some(s) = t.strip_prefix("rx bitrate:") {
                if let Some(v) = s.trim().split_whitespace().next().and_then(|x| x.parse::<f32>().ok()) {
                    c.rx_rate_mbps = v as u32;
                }
            } else if let Some(s) = t.strip_prefix("tx bitrate:") {
                if let Some(v) = s.trim().split_whitespace().next().and_then(|x| x.parse::<f32>().ok()) {
                    c.tx_rate_mbps = v as u32;
                }
            }
        }
    }
    if let Some(c) = cur {
        if collect_clients {
            clients.push(c);
        }
    }
    (count, clients)
}

#[derive(Default)]
struct IwIface {
    phy_idx: u8,
    name: String,
    bssid: String,
    ssid: String,
    if_type: String,
    channel: u16,
    freq_mhz: u16,
    tx_power_dbm: i16,
}

fn parse_iw_dev() -> Vec<IwIface> {
    let Ok(out) = Command::new("iw").arg("dev").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut ifaces = Vec::new();
    let mut cur_phy = 0u8;
    let mut cur: Option<IwIface> = None;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("phy#") {
            if let Some(i) = cur.take() {
                ifaces.push(i);
            }
            cur_phy = rest.trim().parse::<u8>().unwrap_or(0);
        } else if let Some(rest) = t.strip_prefix("Interface ") {
            if let Some(i) = cur.take() {
                ifaces.push(i);
            }
            cur = Some(IwIface {
                phy_idx: cur_phy,
                name: rest.trim().to_string(),
                ..Default::default()
            });
        } else if let Some(i) = &mut cur {
            if let Some(rest) = t.strip_prefix("addr ") {
                i.bssid = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("ssid ") {
                i.ssid = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("type ") {
                i.if_type = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("channel ") {
                i.channel = rest.split_whitespace().next().and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
                if let Some(paren) = rest.split('(').nth(1) {
                    i.freq_mhz = paren.split_whitespace().next().and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
                }
            } else if let Some(rest) = t.strip_prefix("txpower ") {
                if let Some(v) = rest.split_whitespace().next().and_then(|x| x.parse::<f32>().ok()) {
                    i.tx_power_dbm = v as i16;
                }
            }
        }
    }
    if let Some(i) = cur {
        ifaces.push(i);
    }
    ifaces
}

impl ApplyHook for NativeLinuxBackend {
    fn apply(&self, cfg: &DeviceConfig, artifacts: &RenderedArtifacts) -> Result<(), String> {
        let live_artifacts;
        let active_artifacts = if !self.dry_run_reload && self.root_prefix == Path::new("/") {
            let want_mesh_sta = !has_wired_uplink_carrier(&self.root_prefix, &cfg.model);
            live_artifacts = render_device_artifacts_with_uplink(cfg, want_mesh_sta);
            &live_artifacts
        } else {
            artifacts
        };

        let etc = self.root_prefix.join("etc");
        fs::create_dir_all(etc.join("config")).map_err(|e| e.to_string())?;
        fs::create_dir_all(etc.join("ssh/principals")).map_err(|e| e.to_string())?;
        fs::create_dir_all(etc.join("hostapd")).map_err(|e| e.to_string())?;

        let _sys_changed =
            write_if_changed(&etc.join("config/system"), active_artifacts.uci_system.as_bytes())?;
        let net_changed =
            write_if_changed(&etc.join("config/network"), active_artifacts.uci_network.as_bytes())?;
        let wireless_path = etc.join("config/wireless");
        let prev_wireless_lacks_path = fs::read_to_string(&wireless_path)
            .map(|s| !s.contains("option path"))
            .unwrap_or(true);
        let uci_wireless = if hostapd_supports_bss_transition(&self.root_prefix) {
            active_artifacts.uci_wireless.clone()
        } else {
            active_artifacts
                .uci_wireless
                .replace("\toption bss_transition '1'\n", "")
        };
        let wireless_changed = write_if_changed(&wireless_path, uci_wireless.as_bytes())?;

        let mut ssh_changed = false;
        ssh_changed |= write_if_changed(
            &etc.join("ssh/sshd_config"),
            active_artifacts.sshd_config.as_bytes(),
        )?;
        ssh_changed |= write_if_changed(
            &etc.join("ssh/authorized_keys"),
            active_artifacts.ssh_authorized_keys.as_bytes(),
        )?;
        ssh_changed |= write_if_changed(
            &etc.join("ssh/principals/root"),
            active_artifacts.ssh_authorized_principals.as_bytes(),
        )?;
        if let Some(ca) = &active_artifacts.ssh_user_ca {
            ssh_changed |= write_if_changed(
                &etc.join("ssh/libreufi_user_ca.pub"),
                format!("{ca}\n").as_bytes(),
            )?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set_mode = |p: &Path, mode: u32| -> Result<(), String> {
                fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
            };
            set_mode(&etc.join("ssh"), 0o755)?;
            set_mode(&etc.join("ssh/principals"), 0o755)?;
            set_mode(&etc.join("ssh/sshd_config"), 0o644)?;
            set_mode(&etc.join("ssh/principals/root"), 0o644)?;
            set_mode(&etc.join("ssh/authorized_keys"), 0o600)?;
        }
        for (name, body) in &active_artifacts.hostapd_confs {
            write_if_changed(&etc.join("hostapd").join(name), body.as_bytes())?;
        }

        if self.dry_run_reload {
            info!(device = %cfg.device_name, "wrote native config files (reload skipped)");
            return Ok(());
        }

        let is_qsdk = crate::qsdk::is_qsdk_platform(&self.root_prefix);
        let need_wifi = wireless_changed || prev_wireless_lacks_path;
        if is_qsdk {
            if ssh_changed && Path::new("/etc/init.d/sshd").exists() {
                if let Err(e) = Command::new("/etc/init.d/sshd").arg("reload").status() {
                    warn!(cmd = "/etc/init.d/sshd", error = %e, "reload command failed");
                }
            }
            let want_mesh_sta = !has_wired_uplink_carrier(&self.root_prefix, &cfg.model);
            crate::qsdk::apply_qsdk_ap(cfg, want_mesh_sta)?;
        } else {
            if need_wifi && Path::new("/usr/sbin/libreufi-bind-radios").exists() {
                if let Err(e) = Command::new("/usr/sbin/libreufi-bind-radios").status() {
                    warn!(error = %e, "libreufi-bind-radios failed");
                }
            }

            if net_changed && Path::new("/etc/init.d/network").exists() {
                if let Err(e) = Command::new("/etc/init.d/network").arg("reload").status() {
                    warn!(cmd = "/etc/init.d/network", error = %e, "reload command failed");
                }
            }
            if need_wifi && Path::new("/sbin/wifi").exists() {
                if let Err(e) = Command::new("/sbin/wifi").arg("reload").status() {
                    warn!(cmd = "/sbin/wifi", error = %e, "reload command failed");
                }
            }
            if ssh_changed && Path::new("/etc/init.d/sshd").exists() {
                if let Err(e) = Command::new("/etc/init.d/sshd").arg("reload").status() {
                    warn!(cmd = "/etc/init.d/sshd", error = %e, "reload command failed");
                }
            }
        }
        if let RoleConfig::Ap { radios, .. } = &cfg.role_config {
            for r in radios {
                let default_openwrt_aql = if !is_qsdk {
                    Some(r.aql_threshold_us.unwrap_or(6000))
                } else {
                    r.aql_threshold_us
                };
                if !is_qsdk
                    || r.rts_threshold.is_some()
                    || r.aql_threshold_us.is_some()
                    || r.txq_limit_pkts.is_some()
                    || r.txq_memory_limit_bytes.is_some()
                {
                    let req = RadioTuneRequest {
                        band: r.band.as_str().to_string(),
                        rts_threshold: r.rts_threshold,
                        clear_rts: false,
                        aql_threshold_us: default_openwrt_aql,
                        txq_limit_pkts: r.txq_limit_pkts,
                        txq_memory_limit_bytes: r.txq_memory_limit_bytes,
                        ani_enable: None,
                        ppe_bridge_offload: None,
                        station_airtime_weight: None,
                    };
                    let phy_idx = resolve_linux_phy_idx(&self.root_prefix, r.band.as_str())
                        .unwrap_or_else(|_| r.band.radio_index());
                    if let Err(e) = apply_linux_radio_tuning(
                        &self.root_prefix,
                        self.dry_run_reload,
                        phy_idx,
                        &req,
                    ) {
                        warn!(band = %r.band, error = %e, "failed to apply radio airtime tuning");
                    }
                }
            }
        }
        Ok(())
    }
}

impl HardwareBackend for NativeLinuxBackend {
    fn telemetry(&self, cfg: Option<&DeviceConfig>) -> DeviceTelemetry {
        let model = cfg.map(|c| c.model.as_str()).unwrap_or("");
        let port = wired_uplink_port(model);
        let (wired_carrier, wired_speed_mbps) =
            if is_swconfig_dual_port_ap(model) && self.root_prefix == Path::new("/") {
                query_swconfig_dual_port_link().unwrap_or_else(|| {
                    let carrier = has_wired_uplink_carrier(&self.root_prefix, model);
                    let speed = fs::read_to_string(
                        self.root_prefix
                            .join("sys/class/net")
                            .join(port)
                            .join("speed"),
                    )
                    .ok()
                    .and_then(|s| s.trim().parse::<i32>().ok())
                    .map(|v| v.max(0) as u32)
                    .unwrap_or(0);
                    (carrier, speed)
                })
            } else {
                let carrier = has_wired_uplink_carrier(&self.root_prefix, model);
                let speed = fs::read_to_string(
                    self.root_prefix
                        .join("sys/class/net")
                        .join(port)
                        .join("speed"),
                )
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .map(|v| v.max(0) as u32)
                .unwrap_or(0);
                (carrier, speed)
            };
        let wired_rx_bytes = read_net_u64(&self.root_prefix, port, "statistics/rx_bytes");
        let wired_tx_bytes = read_net_u64(&self.root_prefix, port, "statistics/tx_bytes");

        let (ip, netmask) = read_primary_ipv4();
        let gateway_ip = read_default_gateway(&self.root_prefix);
        let uptime_secs = fs::read_to_string(self.root_prefix.join("proc/uptime"))
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .map(|f| f as u64)
            .unwrap_or(0);
        let load_raw = fs::read_to_string(self.root_prefix.join("proc/loadavg")).unwrap_or_default();
        let mut load_parts = load_raw.split_whitespace();
        let load_avg_1m = load_parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
        let load_avg_5m = load_parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
        let load_avg_15m = load_parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
        let (mem_total_bytes, mem_used_bytes, mem_used_pct) = read_meminfo(&self.root_prefix);
        let fw_version = fs::read_to_string(self.root_prefix.join("etc/libreufi/version"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
        let cmdline = fs::read_to_string(self.root_prefix.join("proc/cmdline")).unwrap_or_default();
        let active_slot = if cmdline.contains("mmcblk0p5")
            || cmdline.contains("0:HLOS_1")
            || cmdline.contains("kernel1")
            || cmdline.contains("ubntbootid=1")
        {
            "slot1".to_string()
        } else {
            "slot0".to_string()
        };

        let mut radio_map: BTreeMap<String, RadioTelemetry> = BTreeMap::new();
        let mut vaps = Vec::new();
        let mut clients = Vec::new();
        let mut wireless_uplink: Option<(String, String, Option<i16>)> = None;

        for iface in parse_iw_dev() {
            if iface.if_type != "AP" && iface.if_type != "managed" {
                continue;
            }
            // Skip bare QSDK parent/MLD netdevs (e.g. mld-wifi0, wifi0, wifi1, wifi2).
            if iface.if_type == "AP" && iface.ssid.is_empty() {
                continue;
            }
            let band = if iface.freq_mhz >= 5925 {
                "6g"
            } else if iface.freq_mhz >= 4900 {
                "5g"
            } else if iface.freq_mhz >= 2400 {
                "2g"
            } else {
                match iface.phy_idx {
                    0 => "2g",
                    1 => "5g",
                    _ => "6g",
                }
            };
            let radio_name = match band {
                "2g" => "radio0".to_string(),
                "5g" => "radio1".to_string(),
                _ => "radio2".to_string(),
            };
            radio_map.entry(radio_name.clone()).or_insert_with(|| {
                let (util_pct, noise_dbm) = Command::new("iw")
                    .args(["dev", &iface.name, "survey", "dump"])
                    .output()
                    .ok()
                    .and_then(|out| {
                        let text = String::from_utf8_lossy(&out.stdout);
                        parse_iw_survey_in_use(&text)
                    })
                    .map(|sv| {
                        let util = if sv.active_ms > 0 {
                            ((sv.busy_ms as f64 / sv.active_ms as f64) * 100.0).min(100.0) as u8
                        } else {
                            0
                        };
                        (util, sv.noise_dbm)
                    })
                    .unwrap_or((0, -95));
                RadioTelemetry {
                    band: band.to_string(),
                    ifname: radio_name,
                    channel: iface.channel,
                    tx_power_dbm: iface.tx_power_dbm,
                    utilization_pct: util_pct,
                    noise_dbm,
                }
            });
            let usage = if iface.if_type == "managed" || iface.name.contains("-sta") {
                "uplink"
            } else if iface.name.contains("vwire") {
                "downlink"
            } else {
                "user"
            };
            let rx_bytes = read_net_u64(&self.root_prefix, &iface.name, "statistics/rx_bytes");
            let tx_bytes = read_net_u64(&self.root_prefix, &iface.name, "statistics/tx_bytes");
            let up = iface_is_up(&self.root_prefix, &iface.name);

            if iface.if_type == "managed" {
                if let Some(link) = query_iw_link(&iface.name) {
                    let ssid = link.ssid.unwrap_or(iface.ssid);
                    if !wired_carrier && wireless_uplink.is_none() {
                        wireless_uplink = Some((
                            iface.name.clone(),
                            link.bssid.clone(),
                            link.signal_dbm,
                        ));
                    }
                    vaps.push(VapTelemetry {
                        name: iface.name,
                        band: band.to_string(),
                        bssid: link.bssid,
                        ssid,
                        usage: usage.to_string(),
                        up,
                        num_sta: 1,
                        rx_bytes,
                        tx_bytes,
                        signal_dbm: link.signal_dbm,
                        tx_rate_kbps: link.tx_rate_kbps,
                        rx_rate_kbps: link.rx_rate_kbps,
                    });
                } else {
                    vaps.push(VapTelemetry {
                        name: iface.name,
                        band: band.to_string(),
                        bssid: iface.bssid,
                        ssid: iface.ssid,
                        usage: usage.to_string(),
                        up,
                        num_sta: 0,
                        rx_bytes,
                        tx_bytes,
                        signal_dbm: None,
                        tx_rate_kbps: None,
                        rx_rate_kbps: None,
                    });
                }
            } else {
                let (num_sta, mut sta_clients) =
                    query_iw_stations(&iface.name, &iface.ssid, band, usage == "user");
                clients.append(&mut sta_clients);
                vaps.push(VapTelemetry {
                    name: iface.name,
                    band: band.to_string(),
                    bssid: iface.bssid,
                    ssid: iface.ssid,
                    usage: usage.to_string(),
                    up,
                    num_sta,
                    rx_bytes,
                    tx_bytes,
                    signal_dbm: None,
                    tx_rate_kbps: None,
                    rx_rate_kbps: None,
                });
            }
        }

        let (uplink_type, uplink_ifname, uplink_bssid, uplink_rssi_dbm) =
            if let Some((ifn, bssid, rssi)) = wireless_uplink {
                ("wireless".to_string(), ifn, Some(bssid), rssi)
            } else {
                ("wire".to_string(), port.to_string(), None, None)
            };

        DeviceTelemetry {
            ip,
            netmask,
            gateway_ip,
            uptime_secs,
            fw_version,
            load_avg_1m,
            load_avg_5m,
            load_avg_15m,
            mem_used_pct,
            mem_total_bytes,
            mem_used_bytes,
            active_slot,
            uplink_type,
            uplink_ifname,
            uplink_bssid,
            uplink_rssi_dbm,
            wired_carrier,
            wired_speed_mbps,
            wired_rx_bytes,
            wired_tx_bytes,
            radios: radio_map.into_values().collect(),
            vaps,
            clients,
            lldp_neighbors: Vec::new(),
        }
    }

    fn diagnose_rf(
        &self,
        cfg: Option<&DeviceConfig>,
        sample_secs: u64,
        probe_gateway: bool,
    ) -> RfDiagnosticsReport {
        collect_native_rf_diagnostics(&self.root_prefix, cfg, sample_secs, probe_gateway)
    }

    fn tune_radio(&self, req: &RadioTuneRequest) -> Result<(), String> {
        let phy_idx = resolve_linux_phy_idx(&self.root_prefix, &req.band)?;
        apply_linux_radio_tuning(&self.root_prefix, self.dry_run_reload, phy_idx, req)
    }

    fn set_led_state(&self, led_enabled: bool, locate: bool) {
        if self.root_prefix == Path::new("/") && crate::qsdk::is_qsdk_platform(&self.root_prefix) {
            crate::qsdk::set_qsdk_led_state(led_enabled, locate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bss_transition_support_in_wpad_binary() {
        let dir = std::env::temp_dir().join(format!("libreufi-wpad-cap-test-{}", std::process::id()));
        let sbin = dir.join("usr/sbin");
        fs::create_dir_all(&sbin).unwrap();
        let wpad = sbin.join("wpad");

        // Absent binary defaults to true.
        assert!(hostapd_supports_bss_transition(&dir));

        // Substring without exact NUL-delimited option returns false.
        fs::write(&wpad, b"foo\0bss_transition_req\0bar").unwrap();
        assert!(!hostapd_supports_bss_transition(&dir));

        // Exact NUL-delimited option returns true.
        fs::write(&wpad, b"foo\0bss_transition\0bar").unwrap();
        assert!(hostapd_supports_bss_transition(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_swconfig_port_link_output() {
        assert_eq!(parse_swconfig_port_link("port:2 link:down"), (false, 0));
        assert_eq!(
            parse_swconfig_port_link("port:3 link:up speed:1000baseT full-duplex txflow rxflow auto"),
            (true, 1000)
        );
        assert_eq!(
            parse_swconfig_port_link("port:2 link:up speed:100baseT full-duplex"),
            (true, 100)
        );
        assert_eq!(
            parse_swconfig_port_link("port:2 link:up speed:10baseT half-duplex"),
            (true, 10)
        );
        assert_eq!(parse_swconfig_port_link("port:2 link:up"), (true, 0));
    }
}

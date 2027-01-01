use libreufi_schema::DeviceConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StationWeightSpec {
    pub ifname: String,
    pub mac: String,
    pub weight: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RadioTuneRequest {
    pub band: String,
    #[serde(default)]
    pub rts_threshold: Option<u16>,
    #[serde(default)]
    pub clear_rts: bool,
    #[serde(default)]
    pub aql_threshold_us: Option<u32>,
    #[serde(default)]
    pub txq_limit_pkts: Option<u32>,
    #[serde(default)]
    pub txq_memory_limit_bytes: Option<u32>,
    #[serde(default)]
    pub ani_enable: Option<bool>,
    #[serde(default)]
    pub ppe_bridge_offload: Option<bool>,
    #[serde(default)]
    pub station_airtime_weight: Option<StationWeightSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GatewayLatencyStats {
    pub target_ip: String,
    pub samples_sent: u32,
    pub samples_received: u32,
    pub loss_pct: f32,
    pub min_ms: f32,
    pub p50_ms: f32,
    pub p95_ms: f32,
    pub max_ms: f32,
    pub jitter_ms: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UplinkRfDiag {
    pub uplink_type: String,
    pub ifname: String,
    pub band: Option<String>,
    pub channel: Option<u16>,
    pub width_mhz: Option<u16>,
    pub bssid: Option<String>,
    pub ssid: Option<String>,
    pub signal_dbm: Option<i16>,
    pub noise_dbm: Option<i16>,
    pub snr_db: Option<i16>,
    pub tx_bitrate_mbps: Option<f32>,
    pub rx_bitrate_mbps: Option<f32>,
    pub window_tx_mbps: f32,
    pub window_rx_mbps: f32,
    pub window_tx_retry_pct: Option<f32>,
    pub cumulative_tx_packets: u64,
    pub cumulative_tx_retries: u64,
    pub cumulative_tx_retry_pct: f32,
    pub cumulative_rts_retries: u64,
    pub cumulative_rx_dropped: u64,
    pub cumulative_rx_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RadioRfDiag {
    pub phy_name: String,
    pub band: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub noise_dbm: i16,
    pub busy_pct: u8,
    pub tx_pct: u8,
    pub rx_pct: u8,
    pub interference_pct: u8,
    pub aql_enable: Option<bool>,
    pub aql_threshold_us: Option<u32>,
    pub aql_pending_total_us: Option<u64>,
    pub fq_backlog_pkts: Option<u64>,
    pub fq_memory_usage_bytes: Option<u64>,
    pub fq_overlimit: Option<u64>,
    pub fq_overmemory: Option<u64>,
    pub fq_collisions: Option<u64>,
    pub fq_limit_pkts: Option<u32>,
    pub fq_memory_limit_bytes: Option<u32>,
    pub rts_threshold: Option<i32>,
    #[serde(default)]
    pub ani_enable: Option<bool>,
    pub active_user_vaps: usize,
    pub active_user_sta_count: usize,
    pub user_tx_bytes: u64,
    pub user_rx_bytes: u64,
    pub has_mesh_uplink: bool,
    pub has_mesh_downlink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VapRfDiag {
    pub name: String,
    pub band: String,
    pub usage: String,
    pub ssid: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub num_sta: usize,
    pub window_tx_mbps: f32,
    pub window_rx_mbps: f32,
    pub tx_packets: u64,
    pub tx_retries: u64,
    pub tx_retry_pct: f32,
    pub rx_dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StationRfDiag {
    pub ifname: String,
    pub mac: String,
    pub band: String,
    pub usage: String,
    pub signal_dbm: i16,
    pub tx_bitrate_mbps: f32,
    pub rx_bitrate_mbps: f32,
    pub expected_throughput_mbps: Option<f32>,
    pub tx_packets: u64,
    pub tx_retries: u64,
    pub tx_retry_pct: f32,
    pub tx_failed: u64,
    pub rx_drop_misc: u64,
    pub inactive_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MeshFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub summary: String,
    pub evidence: String,
    pub recommended_action: String,
    pub suggested_patch: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RfDiagnosticsReport {
    pub source: String,
    pub device_name: String,
    pub model: String,
    pub fw_version: String,
    pub sample_window_ms: u64,
    pub uplink: UplinkRfDiag,
    pub gateway_latency: Option<GatewayLatencyStats>,
    pub radios: Vec<RadioRfDiag>,
    pub vaps: Vec<VapRfDiag>,
    pub stations: Vec<StationRfDiag>,
    pub findings: Vec<MeshFinding>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SurveyCounters {
    pub freq_mhz: u16,
    pub noise_dbm: i16,
    pub active_ms: u64,
    pub busy_ms: u64,
    pub rx_ms: u64,
    pub tx_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PhyDebugfsState {
    pub aql_enable: Option<bool>,
    pub aql_threshold_us: Option<u32>,
    pub aql_pending_total_us: Option<u64>,
    pub fq_backlog_pkts: Option<u64>,
    pub fq_memory_usage_bytes: Option<u64>,
    pub fq_overlimit: Option<u64>,
    pub fq_overmemory: Option<u64>,
    pub fq_collisions: Option<u64>,
    pub fq_limit_pkts: Option<u32>,
    pub fq_memory_limit_bytes: Option<u32>,
    pub rts_threshold: Option<i32>,
}

fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

fn pct_u64(part: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        round1((part as f64 / total as f64 * 100.0) as f32)
    }
}

fn bytes_to_mbps(bytes: u64, elapsed_ms: u64) -> f32 {
    if elapsed_ms == 0 {
        0.0
    } else {
        round2((bytes as f64 * 8.0 / (elapsed_ms as f64 * 1000.0)) as f32)
    }
}

fn parse_first_f32(s: &str) -> Option<f32> {
    s.trim()
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<f32>().ok())
}

fn parse_first_u64(s: &str) -> Option<u64> {
    s.trim()
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
}

fn parse_first_i16(s: &str) -> Option<i16> {
    s.trim()
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<i16>().ok())
}

fn percentile_sorted(sorted: &[f32], p: f32) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f32 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn parse_ping_output(target_ip: &str, text: &str) -> Option<GatewayLatencyStats> {
    let mut samples = Vec::new();
    let mut sent = 0u32;
    let mut received = 0u32;

    for line in text.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("time=") {
            let rest = &t[pos + 5..];
            if let Some(ms) = parse_first_f32(rest) {
                samples.push(ms);
            }
        }
        if t.contains("packets transmitted") {
            let mut parts = t.split(',');
            if let Some(p_sent) = parts.next() {
                sent = parse_first_u64(p_sent).unwrap_or(0) as u32;
            }
            if let Some(p_recv) = parts.next() {
                received = parse_first_u64(p_recv).unwrap_or(0) as u32;
            }
        }
    }

    if sent == 0 && samples.is_empty() {
        return None;
    }
    if sent == 0 {
        sent = samples.len() as u32;
    }
    if received == 0 && !samples.is_empty() {
        received = samples.len() as u32;
    }

    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let loss_pct = if sent > 0 {
        round1(((sent.saturating_sub(received)) as f32 / sent as f32) * 100.0)
    } else {
        0.0
    };
    let min_ms = samples.first().copied().unwrap_or(0.0);
    let max_ms = samples.last().copied().unwrap_or(0.0);
    let p50_ms = percentile_sorted(&samples, 0.50);
    let p95_ms = percentile_sorted(&samples, 0.95);
    let jitter_ms = (p95_ms - p50_ms).max(0.0);

    Some(GatewayLatencyStats {
        target_ip: target_ip.to_string(),
        samples_sent: sent,
        samples_received: received,
        loss_pct,
        min_ms: round2(min_ms),
        p50_ms: round2(p50_ms),
        p95_ms: round2(p95_ms),
        max_ms: round2(max_ms),
        jitter_ms: round2(jitter_ms),
    })
}

pub fn parse_iw_survey_in_use(text: &str) -> Option<SurveyCounters> {
    let mut in_use = false;
    let mut cur = SurveyCounters::default();
    let mut found = false;

    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Survey data from") {
            if in_use {
                return Some(cur);
            }
            cur = SurveyCounters::default();
            continue;
        }
        if let Some(rest) = t.strip_prefix("frequency:") {
            if in_use {
                return Some(cur);
            }
            in_use = rest.contains("[in use]");
            cur = SurveyCounters::default();
            if in_use {
                found = true;
                cur.freq_mhz = parse_first_u64(rest).unwrap_or(0) as u16;
            }
            continue;
        }
        if !in_use {
            continue;
        }
        if let Some(rest) = t.strip_prefix("noise:") {
            cur.noise_dbm = parse_first_i16(rest).unwrap_or(-95);
        } else if let Some(rest) = t.strip_prefix("channel active time:") {
            cur.active_ms = parse_first_u64(rest).unwrap_or(0);
        } else if let Some(rest) = t.strip_prefix("channel busy time:") {
            cur.busy_ms = parse_first_u64(rest).unwrap_or(0);
        } else if let Some(rest) = t.strip_prefix("channel receive time:") {
            cur.rx_ms = parse_first_u64(rest).unwrap_or(0);
        } else if let Some(rest) = t.strip_prefix("channel transmit time:") {
            cur.tx_ms = parse_first_u64(rest).unwrap_or(0);
        }
    }

    if found {
        Some(cur)
    } else {
        None
    }
}

pub fn parse_iw_station_dump_detailed(
    ifname: &str,
    band: &str,
    usage: &str,
    text: &str,
) -> Vec<StationRfDiag> {
    let mut out = Vec::new();
    let mut cur: Option<StationRfDiag> = None;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Station ") {
            if let Some(mut st) = cur.take() {
                st.tx_retry_pct = pct_u64(st.tx_retries, st.tx_packets);
                out.push(st);
            }
            if let Some(mac) = rest.split_whitespace().next() {
                cur = Some(StationRfDiag {
                    ifname: ifname.to_string(),
                    mac: mac.to_string(),
                    band: band.to_string(),
                    usage: usage.to_string(),
                    signal_dbm: -95,
                    tx_bitrate_mbps: 0.0,
                    rx_bitrate_mbps: 0.0,
                    expected_throughput_mbps: None,
                    tx_packets: 0,
                    tx_retries: 0,
                    tx_retry_pct: 0.0,
                    tx_failed: 0,
                    rx_drop_misc: 0,
                    inactive_ms: 0,
                });
            }
        } else if let Some(st) = &mut cur {
            if let Some(rest) = t.strip_prefix("signal:") {
                if let Some(v) = parse_first_i16(rest) {
                    st.signal_dbm = v;
                }
            } else if let Some(rest) = t.strip_prefix("tx bitrate:") {
                if let Some(v) = parse_first_f32(rest) {
                    st.tx_bitrate_mbps = round1(v);
                }
            } else if let Some(rest) = t.strip_prefix("rx bitrate:") {
                if let Some(v) = parse_first_f32(rest) {
                    st.rx_bitrate_mbps = round1(v);
                }
            } else if let Some(rest) = t.strip_prefix("expected throughput:") {
                if let Some(raw) = rest.trim().strip_suffix("Mbps") {
                    st.expected_throughput_mbps = raw.trim().parse::<f32>().ok().map(round1);
                } else {
                    st.expected_throughput_mbps = parse_first_f32(rest).map(round1);
                }
            } else if let Some(rest) = t.strip_prefix("tx packets:") {
                st.tx_packets = parse_first_u64(rest).unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("tx retries:") {
                st.tx_retries = parse_first_u64(rest).unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("tx failed:") {
                st.tx_failed = parse_first_u64(rest).unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("rx drop misc:") {
                st.rx_drop_misc = parse_first_u64(rest).unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("inactive time:") {
                st.inactive_ms = parse_first_u64(rest).unwrap_or(0);
            }
        }
    }

    if let Some(mut st) = cur {
        st.tx_retry_pct = pct_u64(st.tx_retries, st.tx_packets);
        out.push(st);
    }
    out
}

pub fn read_phy_debugfs(root_prefix: &Path, phy_idx: u8) -> PhyDebugfsState {
    let base = root_prefix
        .join("sys/kernel/debug/ieee80211")
        .join(format!("phy{phy_idx}"));
    let mut st = PhyDebugfsState::default();

    if let Ok(s) = fs::read_to_string(base.join("aql_enable")) {
        st.aql_enable = match s.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
    }
    if let Ok(s) = fs::read_to_string(base.join("aql_threshold")) {
        st.aql_threshold_us = s.trim().parse::<u32>().ok();
    }
    if let Ok(s) = fs::read_to_string(base.join("rts_threshold")) {
        st.rts_threshold = s.trim().parse::<i32>().ok();
    }
    if let Ok(s) = fs::read_to_string(base.join("aql_pending")) {
        for line in s.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("total") {
                st.aql_pending_total_us = parse_first_u64(rest);
            }
        }
    }
    if let Ok(s) = fs::read_to_string(base.join("aqm")) {
        for line in s.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 {
                match cols[1] {
                    "fq_backlog" => st.fq_backlog_pkts = cols[2].parse::<u64>().ok(),
                    "fq_memory_usage" => st.fq_memory_usage_bytes = cols[2].parse::<u64>().ok(),
                    "fq_overlimit" => st.fq_overlimit = cols[2].parse::<u64>().ok(),
                    "fq_overmemory" => st.fq_overmemory = cols[2].parse::<u64>().ok(),
                    "fq_collisions" => st.fq_collisions = cols[2].parse::<u64>().ok(),
                    "fq_limit" => st.fq_limit_pkts = cols[2].parse::<u32>().ok(),
                    "fq_memory_limit" => st.fq_memory_limit_bytes = cols[2].parse::<u32>().ok(),
                    _ => {}
                }
            }
        }
    }

    st
}

fn query_qsdk_ani_enable(root_prefix: &Path, band: &str) -> Option<bool> {
    if root_prefix != Path::new("/") {
        return None;
    }
    let wdev = match band {
        "2g" => "wifi0",
        "5g" => "wifi1",
        "6g" => "wifi2",
        _ => return None,
    };
    if !Path::new("/sys/class/net").join(wdev).exists() {
        return None;
    }
    let out = Command::new("/bin/sh")
        .args(["/usr/sbin/cfg80211tool", wdev, "get_ani_enable"])
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    if txt.contains("get_ani_enable:1") {
        Some(true)
    } else if txt.contains("get_ani_enable:0") {
        Some(false)
    } else {
        None
    }
}

pub fn band_to_phy_idx(band: &str) -> Result<u8, String> {
    match band.to_ascii_lowercase().as_str() {
        "2g" | "ng" | "radio0" | "phy0" => Ok(0),
        "5g" | "na" | "radio1" | "phy1" => Ok(1),
        "6g" | "6e" | "radio2" | "phy2" => Ok(2),
        other => Err(format!("unsupported band '{other}' (expected 2g, 5g, or 6g)")),
    }
}

pub fn resolve_linux_phy_idx(root_prefix: &Path, band: &str) -> Result<u8, String> {
    let wifi_dev = match band.to_ascii_lowercase().as_str() {
        "2g" | "ng" | "radio0" => Some("wifi0"),
        "5g" | "na" | "radio1" => Some("wifi1"),
        "6g" | "6e" | "radio2" => Some("wifi2"),
        _ => None,
    };
    if let Some(dev) = wifi_dev {
        let phy_path = root_prefix
            .join("sys/class/net")
            .join(dev)
            .join("phy80211/name");
        if let Ok(raw) = fs::read_to_string(phy_path) {
            if let Some(idx_str) = raw.trim().strip_prefix("phy") {
                if let Ok(idx) = idx_str.parse::<u8>() {
                    return Ok(idx);
                }
            }
        }
    }
    band_to_phy_idx(band)
}

pub fn apply_linux_radio_tuning(
    root_prefix: &Path,
    dry_run: bool,
    phy_idx: u8,
    req: &RadioTuneRequest,
) -> Result<(), String> {
    if let Some(aql) = req.aql_threshold_us {
        if !(1_000..=100_000).contains(&aql) {
            return Err(format!("aql_threshold_us {aql} out of range 1000..=100000"));
        }
        let aql_path = root_prefix
            .join("sys/kernel/debug/ieee80211")
            .join(format!("phy{phy_idx}"))
            .join("aql_threshold");
        if aql_path.exists() {
            fs::write(&aql_path, format!("{aql}\n"))
                .map_err(|e| format!("write {}: {e}", aql_path.display()))?;
        } else if !dry_run && root_prefix == Path::new("/") {
            return Err(format!("debugfs path not found: {}", aql_path.display()));
        }
    }

    if let Some(rts) = req.rts_threshold {
        if !(1..=2347).contains(&rts) {
            return Err(format!("rts_threshold {rts} out of range 1..=2347"));
        }
    }
    if let Some(limit) = req.txq_limit_pkts {
        if !(128..=32_768).contains(&limit) {
            return Err(format!("txq_limit_pkts {limit} out of range 128..=32768"));
        }
    }
    if let Some(mem) = req.txq_memory_limit_bytes {
        if !(524_288..=67_108_864).contains(&mem) {
            return Err(format!(
                "txq_memory_limit_bytes {mem} out of range 524288..=67108864"
            ));
        }
    }
    if let Some(sw) = &req.station_airtime_weight {
        if sw.weight == 0 {
            return Err("station_airtime_weight.weight must be >= 1".to_string());
        }
    }

    if let Some(en) = req.ppe_bridge_offload {
        let ppe_path = root_prefix.join("proc/sys/ppe/bridge_mgr/fdb_disabled");
        if ppe_path.exists() && (!dry_run || root_prefix != Path::new("/")) {
            fs::write(&ppe_path, if en { "0\n" } else { "1\n" })
                .map_err(|e| format!("write {}: {e}", ppe_path.display()))?;
        }
    }

    if dry_run || root_prefix != Path::new("/") {
        return Ok(());
    }

    let is_qsdk = crate::qsdk::is_qsdk_platform(root_prefix);
    let qsdk_radio = match req.band.to_ascii_lowercase().as_str() {
        "2g" | "ng" | "radio0" | "wifi0" => Some("wifi0"),
        "5g" | "na" | "radio1" | "wifi1" => Some("wifi1"),
        "6g" | "6e" | "radio2" | "wifi2" => Some("wifi2"),
        _ => None,
    };

    if is_qsdk {
        if let (Some(en), Some(wdev)) = (req.ani_enable, qsdk_radio) {
            let val = if en { "1" } else { "0" };
            let out = Command::new("/bin/sh")
                .args(["/usr/sbin/cfg80211tool", wdev, "ani_enable", val])
                .output()
                .map_err(|e| format!("run cfg80211tool {wdev} ani_enable {val}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "cfg80211tool {wdev} ani_enable {val} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        if req.clear_rts || req.rts_threshold.is_some() {
            if let Some(wdev) = qsdk_radio {
                let rts_arg = if req.clear_rts {
                    "off".to_string()
                } else {
                    req.rts_threshold.unwrap_or(2347).to_string()
                };
                let prefix = format!("{wdev}ap");
                if let Ok(rd) = fs::read_dir(root_prefix.join("sys/class/net")) {
                    for ent in rd.flatten() {
                        let name = ent.file_name().to_string_lossy().to_string();
                        let matches = name.starts_with(&prefix)
                            || (wdev == "wifi1"
                                && (name.starts_with("vwireap") || name.starts_with("vwiresta")));
                        if matches && !name.contains('.') {
                            let _ = Command::new("iwconfig")
                                .args([&name, "rts", &rts_arg])
                                .output();
                        }
                    }
                }
            }
        }
    }

    let phy_name = format!("phy{phy_idx}");
    let run_iw = |args: &[String]| -> Result<(), String> {
        let out = Command::new("iw")
            .args(args)
            .output()
            .map_err(|e| format!("run iw {}: {e}", args.join(" ")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("iw {} failed: {}", args.join(" "), err.trim()));
        }
        Ok(())
    };

    if !is_qsdk {
        if req.clear_rts {
            run_iw(&["phy".into(), phy_name.clone(), "set".into(), "rts".into(), "off".into()])?;
        } else if let Some(rts) = req.rts_threshold {
            run_iw(&[
                "phy".into(),
                phy_name.clone(),
                "set".into(),
                "rts".into(),
                rts.to_string(),
            ])?;
        }
    }
    if let Some(limit) = req.txq_limit_pkts {
        run_iw(&[
            "phy".into(),
            phy_name.clone(),
            "set".into(),
            "txq".into(),
            "limit".into(),
            limit.to_string(),
        ])?;
    }
    if let Some(mem) = req.txq_memory_limit_bytes {
        run_iw(&[
            "phy".into(),
            phy_name.clone(),
            "set".into(),
            "txq".into(),
            "memory_limit".into(),
            mem.to_string(),
        ])?;
    }
    if let Some(sw) = &req.station_airtime_weight {
        run_iw(&[
            "dev".into(),
            sw.ifname.clone(),
            "station".into(),
            "set".into(),
            sw.mac.clone(),
            "airtime_weight".into(),
            sw.weight.to_string(),
        ])?;
    }

    Ok(())
}

#[derive(Default)]
struct RawIwLink {
    bssid: String,
    ssid: Option<String>,
    freq_mhz: Option<u16>,
    signal_dbm: Option<i16>,
    tx_bitrate_mbps: Option<f32>,
    rx_bitrate_mbps: Option<f32>,
}

fn parse_iw_link_text(text: &str) -> Option<RawIwLink> {
    let first = text.lines().find(|l| !l.trim().is_empty())?.trim();
    let bssid = first
        .strip_prefix("Connected to ")?
        .split_whitespace()
        .next()?
        .to_string();
    let mut info = RawIwLink {
        bssid,
        ..Default::default()
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("SSID:") {
            let s = rest.trim();
            if !s.is_empty() {
                info.ssid = Some(s.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("freq:") {
            info.freq_mhz = parse_first_f32(rest).map(|f| f as u16);
        } else if let Some(rest) = t.strip_prefix("signal:") {
            info.signal_dbm = parse_first_i16(rest);
        } else if let Some(rest) = t.strip_prefix("tx bitrate:") {
            info.tx_bitrate_mbps = parse_first_f32(rest).map(round1);
        } else if let Some(rest) = t.strip_prefix("rx bitrate:") {
            info.rx_bitrate_mbps = parse_first_f32(rest).map(round1);
        }
    }
    Some(info)
}

#[derive(Clone, Default)]
struct RawIwIface {
    phy_idx: u8,
    name: String,
    ssid: String,
    if_type: String,
    channel: u16,
    freq_mhz: u16,
    width_mhz: u16,
}

fn band_from_freq_or_phy(freq_mhz: u16, phy_idx: u8) -> &'static str {
    if freq_mhz >= 5925 {
        "6g"
    } else if freq_mhz >= 4900 {
        "5g"
    } else if freq_mhz >= 2400 {
        "2g"
    } else {
        match phy_idx {
            0 => "2g",
            1 => "5g",
            _ => "6g",
        }
    }
}

fn parse_iw_dev_full() -> Vec<RawIwIface> {
    let Ok(out) = Command::new("iw").arg("dev").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut ifaces = Vec::new();
    let mut cur_phy = 0u8;
    let mut cur: Option<RawIwIface> = None;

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
            cur = Some(RawIwIface {
                phy_idx: cur_phy,
                name: rest.trim().to_string(),
                ..Default::default()
            });
        } else if let Some(i) = &mut cur {
            if let Some(rest) = t.strip_prefix("ssid ") {
                i.ssid = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("type ") {
                i.if_type = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("channel ") {
                i.channel = parse_first_u64(rest).unwrap_or(0) as u16;
                if let Some(paren) = rest.split('(').nth(1) {
                    i.freq_mhz = parse_first_u64(paren).unwrap_or(0) as u16;
                }
                if let Some(wpos) = rest.find("width:") {
                    i.width_mhz = parse_first_u64(&rest[wpos + 6..]).unwrap_or(0) as u16;
                }
            }
        }
    }
    if let Some(i) = cur {
        ifaces.push(i);
    }
    ifaces
}

fn read_net_stat(root_prefix: &Path, iface: &str, name: &str) -> u64 {
    fs::read_to_string(
        root_prefix
            .join("sys/class/net")
            .join(iface)
            .join("statistics")
            .join(name),
    )
    .ok()
    .and_then(|s| s.trim().parse::<u64>().ok())
    .unwrap_or(0)
}

fn read_default_gw(root_prefix: &Path) -> String {
    let Ok(text) = fs::read_to_string(root_prefix.join("proc/net/route")) else {
        return String::new();
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" {
            if let Ok(gw_val) = u32::from_str_radix(cols[2], 16) {
                if gw_val != 0 {
                    return std::net::Ipv4Addr::from(gw_val.to_ne_bytes()).to_string();
                }
            }
        }
    }
    String::new()
}

struct NativeSnapshot {
    ifaces: Vec<RawIwIface>,
    surveys: BTreeMap<u8, SurveyCounters>,
    debugfs: BTreeMap<u8, PhyDebugfsState>,
    tx_bytes: BTreeMap<String, u64>,
    rx_bytes: BTreeMap<String, u64>,
    rx_dropped: BTreeMap<String, u64>,
    rx_errors: BTreeMap<String, u64>,
    links: BTreeMap<String, RawIwLink>,
    stations: Vec<StationRfDiag>,
}

fn capture_native_snapshot(root_prefix: &Path) -> NativeSnapshot {
    let ifaces = parse_iw_dev_full();
    let mut surveys = BTreeMap::new();
    let mut debugfs = BTreeMap::new();
    let mut tx_bytes = BTreeMap::new();
    let mut rx_bytes = BTreeMap::new();
    let mut rx_dropped = BTreeMap::new();
    let mut rx_errors = BTreeMap::new();
    let mut links = BTreeMap::new();
    let mut stations = Vec::new();

    for iface in &ifaces {
        if iface.if_type != "AP" && iface.if_type != "managed" {
            continue;
        }
        let band = band_from_freq_or_phy(iface.freq_mhz, iface.phy_idx);
        let usage = if iface.if_type == "managed" || iface.name.contains("-sta") {
            "uplink"
        } else if iface.name.contains("vwire") {
            "downlink"
        } else {
            "user"
        };

        tx_bytes.insert(
            iface.name.clone(),
            read_net_stat(root_prefix, &iface.name, "tx_bytes"),
        );
        rx_bytes.insert(
            iface.name.clone(),
            read_net_stat(root_prefix, &iface.name, "rx_bytes"),
        );
        rx_dropped.insert(
            iface.name.clone(),
            read_net_stat(root_prefix, &iface.name, "rx_dropped"),
        );
        rx_errors.insert(
            iface.name.clone(),
            read_net_stat(root_prefix, &iface.name, "rx_errors"),
        );

        debugfs
            .entry(iface.phy_idx)
            .or_insert_with(|| read_phy_debugfs(root_prefix, iface.phy_idx));

        if !surveys.contains_key(&iface.phy_idx) {
            if let Ok(out) = Command::new("iw")
                .args(["dev", &iface.name, "survey", "dump"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(sv) = parse_iw_survey_in_use(&text) {
                    surveys.insert(iface.phy_idx, sv);
                }
            }
        }

        if iface.if_type == "managed" {
            if let Ok(out) = Command::new("iw")
                .args(["dev", &iface.name, "link"])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(lk) = parse_iw_link_text(&text) {
                    links.insert(iface.name.clone(), lk);
                }
            }
        }

        if let Ok(out) = Command::new("iw")
            .args(["dev", &iface.name, "station", "dump"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            stations.extend(parse_iw_station_dump_detailed(
                &iface.name,
                band,
                usage,
                &text,
            ));
        }
    }

    NativeSnapshot {
        ifaces,
        surveys,
        debugfs,
        tx_bytes,
        rx_bytes,
        rx_dropped,
        rx_errors,
        links,
        stations,
    }
}

pub fn collect_native_rf_diagnostics(
    root_prefix: &Path,
    cfg: Option<&DeviceConfig>,
    sample_secs: u64,
    probe_gateway: bool,
) -> RfDiagnosticsReport {
    let sample_secs = sample_secs.clamp(1, 30);
    let model = cfg.map(|c| c.model.as_str()).unwrap_or("");
    let port = crate::backend::wired_uplink_port(model);
    let wired_carrier = crate::backend::has_wired_uplink_carrier(root_prefix, model);
    let fw_version = fs::read_to_string(root_prefix.join("etc/libreufi/version"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
    let device_name = cfg
        .map(|c| c.device_name.clone())
        .unwrap_or_else(|| "libreufi-ap".to_string());

    let t0 = capture_native_snapshot(root_prefix);
    let started = Instant::now();
    let gw_ip = read_default_gw(root_prefix);
    let gateway_latency = if probe_gateway && !gw_ip.is_empty() {
        Command::new("ping")
            .args(["-c", &sample_secs.to_string(), "-W", "1", &gw_ip])
            .output()
            .ok()
            .and_then(|out| {
                let text = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                parse_ping_output(&gw_ip, &text)
            })
    } else {
        None
    };

    let target = Duration::from_secs(sample_secs);
    if let Some(rem) = target.checked_sub(started.elapsed()) {
        std::thread::sleep(rem);
    }
    let t1 = capture_native_snapshot(root_prefix);
    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;

    let mut radio_map: BTreeMap<u8, RadioRfDiag> = BTreeMap::new();
    let mut vaps = Vec::new();
    let mut uplink_iface_name: Option<String> = None;

    let sta_by_key = |snap: &NativeSnapshot| -> BTreeMap<(String, String), (u64, u64)> {
        let mut m = BTreeMap::new();
        for s in &snap.stations {
            m.insert((s.ifname.clone(), s.mac.clone()), (s.tx_packets, s.tx_retries));
        }
        m
    };
    let t0_sta_map = sta_by_key(&t0);

    for iface in &t1.ifaces {
        if iface.if_type != "AP" && iface.if_type != "managed" {
            continue;
        }
        // Skip bare QSDK parent/MLD netdevs (e.g. mld-wifi0, wifi0, wifi1, wifi2).
        if iface.if_type == "AP" && iface.ssid.is_empty() {
            continue;
        }
        let band = band_from_freq_or_phy(iface.freq_mhz, iface.phy_idx);
        let usage = if iface.if_type == "managed" || iface.name.contains("-sta") {
            "uplink"
        } else if iface.name.contains("vwire") {
            "downlink"
        } else {
            "user"
        };

        let tx0 = t0.tx_bytes.get(&iface.name).copied().unwrap_or(0);
        let rx0 = t0.rx_bytes.get(&iface.name).copied().unwrap_or(0);
        let tx1 = t1.tx_bytes.get(&iface.name).copied().unwrap_or(0);
        let rx1 = t1.rx_bytes.get(&iface.name).copied().unwrap_or(0);
        let dtx = tx1.saturating_sub(tx0);
        let drx = rx1.saturating_sub(rx0);
        let rx_drop = t1.rx_dropped.get(&iface.name).copied().unwrap_or(0);

        let if_stas: Vec<&StationRfDiag> = t1
            .stations
            .iter()
            .filter(|s| s.ifname == iface.name)
            .collect();
        let tx_pkts: u64 = if_stas.iter().map(|s| s.tx_packets).sum();
        let tx_rets: u64 = if_stas.iter().map(|s| s.tx_retries).sum();

        if usage == "uplink" && !wired_carrier && t1.links.contains_key(&iface.name) {
            uplink_iface_name = Some(iface.name.clone());
        }

        let entry = radio_map.entry(iface.phy_idx).or_insert_with(|| {
            let sv1 = t1.surveys.get(&iface.phy_idx);
            let sv0 = t0.surveys.get(&iface.phy_idx);
            let (busy_pct, tx_pct, rx_pct, interference_pct, noise_dbm) = match (sv0, sv1) {
                (Some(a), Some(b)) if b.active_ms > a.active_ms => {
                    let da = b.active_ms.saturating_sub(a.active_ms);
                    let db = b.busy_ms.saturating_sub(a.busy_ms);
                    let dt = b.tx_ms.saturating_sub(a.tx_ms);
                    let dr = b.rx_ms.saturating_sub(a.rx_ms);
                    let di = db.saturating_sub(dt).saturating_sub(dr);
                    (
                        pct_u64(db, da).min(100.0) as u8,
                        pct_u64(dt, da).min(100.0) as u8,
                        pct_u64(dr, da).min(100.0) as u8,
                        pct_u64(di, da).min(100.0) as u8,
                        b.noise_dbm,
                    )
                }
                (_, Some(b)) if b.active_ms > 0 => {
                    let da = b.active_ms;
                    let di = b.busy_ms.saturating_sub(b.tx_ms).saturating_sub(b.rx_ms);
                    (
                        pct_u64(b.busy_ms, da).min(100.0) as u8,
                        pct_u64(b.tx_ms, da).min(100.0) as u8,
                        pct_u64(b.rx_ms, da).min(100.0) as u8,
                        pct_u64(di, da).min(100.0) as u8,
                        b.noise_dbm,
                    )
                }
                _ => (0, 0, 0, 0, -95),
            };
            let dbg = t1.debugfs.get(&iface.phy_idx);
            RadioRfDiag {
                phy_name: format!("phy{}", iface.phy_idx),
                band: band.to_string(),
                channel: iface.channel,
                width_mhz: iface.width_mhz,
                noise_dbm,
                busy_pct,
                tx_pct,
                rx_pct,
                interference_pct,
                aql_enable: dbg.and_then(|d| d.aql_enable),
                aql_threshold_us: dbg.and_then(|d| d.aql_threshold_us),
                aql_pending_total_us: dbg.and_then(|d| d.aql_pending_total_us),
                fq_backlog_pkts: dbg.and_then(|d| d.fq_backlog_pkts),
                fq_memory_usage_bytes: dbg.and_then(|d| d.fq_memory_usage_bytes),
                fq_overlimit: dbg.and_then(|d| d.fq_overlimit),
                fq_overmemory: dbg.and_then(|d| d.fq_overmemory),
                fq_collisions: dbg.and_then(|d| d.fq_collisions),
                fq_limit_pkts: dbg.and_then(|d| d.fq_limit_pkts),
                fq_memory_limit_bytes: dbg.and_then(|d| d.fq_memory_limit_bytes),
                rts_threshold: dbg.and_then(|d| d.rts_threshold),
                ani_enable: query_qsdk_ani_enable(root_prefix, band),
                active_user_vaps: 0,
                active_user_sta_count: 0,
                user_tx_bytes: 0,
                user_rx_bytes: 0,
                has_mesh_uplink: false,
                has_mesh_downlink: false,
            }
        });

        match usage {
            "user" => {
                entry.active_user_vaps += 1;
                entry.active_user_sta_count += if_stas.len();
                entry.user_tx_bytes += tx1;
                entry.user_rx_bytes += rx1;
            }
            "uplink" => {
                if !wired_carrier && t1.links.contains_key(&iface.name) {
                    entry.has_mesh_uplink = true;
                }
            }
            "downlink" => {
                entry.has_mesh_downlink = true;
            }
            _ => {}
        }

        vaps.push(VapRfDiag {
            name: iface.name.clone(),
            band: band.to_string(),
            usage: usage.to_string(),
            ssid: iface.ssid.clone(),
            channel: iface.channel,
            width_mhz: iface.width_mhz,
            num_sta: if_stas.len(),
            window_tx_mbps: bytes_to_mbps(dtx, elapsed_ms),
            window_rx_mbps: bytes_to_mbps(drx, elapsed_ms),
            tx_packets: tx_pkts,
            tx_retries: tx_rets,
            tx_retry_pct: pct_u64(tx_rets, tx_pkts),
            rx_dropped: rx_drop,
        });
    }

    let uplink = if let Some(u_if) = uplink_iface_name {
        let iface = t1.ifaces.iter().find(|i| i.name == u_if);
        let phy_idx = iface.map(|i| i.phy_idx).unwrap_or(1);
        let band = iface.map(|i| band_from_freq_or_phy(i.freq_mhz, i.phy_idx).to_string());
        let lk = t1.links.get(&u_if);
        let noise_dbm = t1.surveys.get(&phy_idx).map(|s| s.noise_dbm);
        let snr_db = match (lk.and_then(|l| l.signal_dbm), noise_dbm) {
            (Some(sig), Some(n)) => Some(sig - n),
            _ => None,
        };
        let tx0 = t0.tx_bytes.get(&u_if).copied().unwrap_or(0);
        let rx0 = t0.rx_bytes.get(&u_if).copied().unwrap_or(0);
        let tx1 = t1.tx_bytes.get(&u_if).copied().unwrap_or(0);
        let rx1 = t1.rx_bytes.get(&u_if).copied().unwrap_or(0);
        let u_stas: Vec<&StationRfDiag> = t1.stations.iter().filter(|s| s.ifname == u_if).collect();
        let cum_tx_pkts: u64 = u_stas.iter().map(|s| s.tx_packets).sum();
        let cum_tx_ret: u64 = u_stas.iter().map(|s| s.tx_retries).sum();
        let mut prev_tx_pkts = 0u64;
        let mut prev_tx_ret = 0u64;
        for s in &u_stas {
            if let Some(&(p, r)) = t0_sta_map.get(&(s.ifname.clone(), s.mac.clone())) {
                prev_tx_pkts += p;
                prev_tx_ret += r;
            }
        }
        let d_pkts = cum_tx_pkts.saturating_sub(prev_tx_pkts);
        let d_ret = cum_tx_ret.saturating_sub(prev_tx_ret);
        let win_ret = if d_pkts >= 10 {
            Some(pct_u64(d_ret, d_pkts))
        } else {
            None
        };
        UplinkRfDiag {
            uplink_type: "wireless".to_string(),
            ifname: u_if.clone(),
            band,
            channel: iface.map(|i| i.channel),
            width_mhz: iface.map(|i| i.width_mhz),
            bssid: lk.map(|l| l.bssid.clone()),
            ssid: lk.and_then(|l| l.ssid.clone()),
            signal_dbm: lk.and_then(|l| l.signal_dbm),
            noise_dbm,
            snr_db,
            tx_bitrate_mbps: lk.and_then(|l| l.tx_bitrate_mbps),
            rx_bitrate_mbps: lk.and_then(|l| l.rx_bitrate_mbps),
            window_tx_mbps: bytes_to_mbps(tx1.saturating_sub(tx0), elapsed_ms),
            window_rx_mbps: bytes_to_mbps(rx1.saturating_sub(rx0), elapsed_ms),
            window_tx_retry_pct: win_ret,
            cumulative_tx_packets: cum_tx_pkts,
            cumulative_tx_retries: cum_tx_ret,
            cumulative_tx_retry_pct: pct_u64(cum_tx_ret, cum_tx_pkts),
            cumulative_rts_retries: 0,
            cumulative_rx_dropped: t1.rx_dropped.get(&u_if).copied().unwrap_or(0),
            cumulative_rx_errors: t1.rx_errors.get(&u_if).copied().unwrap_or(0),
        }
    } else {
        let tx0 = t0.tx_bytes.get(port).copied().unwrap_or_else(|| read_net_stat(root_prefix, port, "tx_bytes"));
        let rx0 = t0.rx_bytes.get(port).copied().unwrap_or_else(|| read_net_stat(root_prefix, port, "rx_bytes"));
        let tx1 = read_net_stat(root_prefix, port, "tx_bytes");
        let rx1 = read_net_stat(root_prefix, port, "rx_bytes");
        UplinkRfDiag {
            uplink_type: "wire".to_string(),
            ifname: port.to_string(),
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
            window_tx_mbps: bytes_to_mbps(tx1.saturating_sub(tx0), elapsed_ms),
            window_rx_mbps: bytes_to_mbps(rx1.saturating_sub(rx0), elapsed_ms),
            window_tx_retry_pct: None,
            cumulative_tx_packets: 0,
            cumulative_tx_retries: 0,
            cumulative_tx_retry_pct: 0.0,
            cumulative_rts_retries: 0,
            cumulative_rx_dropped: read_net_stat(root_prefix, port, "rx_dropped"),
            cumulative_rx_errors: read_net_stat(root_prefix, port, "rx_errors"),
        }
    };

    let mut report = RfDiagnosticsReport {
        source: "libreufi-rpc".to_string(),
        device_name,
        model: model.to_string(),
        fw_version,
        sample_window_ms: elapsed_ms,
        uplink,
        gateway_latency,
        radios: radio_map.into_values().collect(),
        vaps,
        stations: t1.stations,
        findings: Vec::new(),
    };
    evaluate_mesh_findings(&mut report);
    report
}

fn json_u64(v: &Value, key: &str) -> u64 {
    v.get(key)
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f.max(0.0) as u64)))
        .unwrap_or(0)
}

fn json_u8(v: &Value, key: &str) -> u8 {
    json_u64(v, key).min(100) as u8
}

fn normalize_unifi_band(radio_code: &str, radio_name: &str) -> String {
    match radio_code {
        "ng" => "2g".to_string(),
        "na" => "5g".to_string(),
        "6e" => "6g".to_string(),
        _ => match radio_name {
            "wifi0" => "2g".to_string(),
            "wifi1" => "5g".to_string(),
            "wifi2" => "6g".to_string(),
            _ => "5g".to_string(),
        },
    }
}

pub fn analyze_stock_unifi_snapshots(
    device_hint: &str,
    t0_mca_json: &str,
    t1_mca_json: &str,
    elapsed_ms: u64,
    iw_link_text: &str,
    ping_target: &str,
    ping_text: &str,
) -> Result<RfDiagnosticsReport, String> {
    let t0: Value = serde_json::from_str(t0_mca_json).map_err(|e| format!("parse t0 mca-dump: {e}"))?;
    let t1: Value = serde_json::from_str(t1_mca_json).map_err(|e| format!("parse t1 mca-dump: {e}"))?;
    let elapsed_ms = elapsed_ms.max(1);

    let model = t1
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let fw_version = t1
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let device_name = t1
        .get("hostname")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(device_hint)
        .to_string();

    let mut t0_vaps: BTreeMap<String, &Value> = BTreeMap::new();
    if let Some(arr) = t0.get("vap_table").and_then(|v| v.as_array()) {
        for v in arr {
            if let Some(name) = v.get("name").and_then(|x| x.as_str()) {
                t0_vaps.insert(name.to_string(), v);
            }
        }
    }

    let mut radio_map: BTreeMap<String, RadioRfDiag> = BTreeMap::new();
    if let Some(arr) = t1.get("radio_table_stats").and_then(|v| v.as_array()) {
        for rs in arr {
            let rname = rs.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let rcode = rs.get("radio").and_then(|v| v.as_str()).unwrap_or("");
            let band = normalize_unifi_band(rcode, rname);
            let phy_name = if rname.is_empty() { band.clone() } else { rname.to_string() };
            radio_map.insert(
                band.clone(),
                RadioRfDiag {
                    phy_name,
                    band,
                    channel: json_u64(rs, "channel") as u16,
                    width_mhz: 0,
                    noise_dbm: -95,
                    busy_pct: json_u8(rs, "cu_total"),
                    tx_pct: json_u8(rs, "cu_self_tx"),
                    rx_pct: json_u8(rs, "cu_self_rx"),
                    interference_pct: json_u8(rs, "cu_interf"),
                    aql_enable: None,
                    aql_threshold_us: None,
                    aql_pending_total_us: None,
                    fq_backlog_pkts: None,
                    fq_memory_usage_bytes: None,
                    fq_overlimit: None,
                    fq_overmemory: None,
                    fq_collisions: None,
                    fq_limit_pkts: None,
                    fq_memory_limit_bytes: None,
                    rts_threshold: None,
                    ani_enable: None,
                    active_user_vaps: 0,
                    active_user_sta_count: 0,
                    user_tx_bytes: 0,
                    user_rx_bytes: 0,
                    has_mesh_uplink: false,
                    has_mesh_downlink: false,
                },
            );
        }
    }
    if let Some(arr) = t1.get("radio_table").and_then(|v| v.as_array()) {
        for r in arr {
            let rname = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let rcode = r.get("radio").and_then(|v| v.as_str()).unwrap_or("");
            let band = normalize_unifi_band(rcode, rname);
            let stats = r.get("athstats").unwrap_or(r);
            let cu_total = json_u8(stats, "cu_total");
            let cu_tx = json_u8(stats, "cu_self_tx");
            let cu_rx = json_u8(stats, "cu_self_rx");
            let cu_interf = json_u8(stats, "cu_interf");
            let entry = radio_map.entry(band.clone()).or_insert_with(|| RadioRfDiag {
                phy_name: if rname.is_empty() { band.clone() } else { rname.to_string() },
                band,
                channel: json_u64(r, "channel") as u16,
                width_mhz: 0,
                noise_dbm: -95,
                busy_pct: cu_total,
                tx_pct: cu_tx,
                rx_pct: cu_rx,
                interference_pct: cu_interf,
                aql_enable: None,
                aql_threshold_us: None,
                aql_pending_total_us: None,
                fq_backlog_pkts: None,
                fq_memory_usage_bytes: None,
                fq_overlimit: None,
                fq_overmemory: None,
                fq_collisions: None,
                fq_limit_pkts: None,
                fq_memory_limit_bytes: None,
                rts_threshold: None,
                ani_enable: None,
                active_user_vaps: 0,
                active_user_sta_count: 0,
                user_tx_bytes: 0,
                user_rx_bytes: 0,
                has_mesh_uplink: false,
                has_mesh_downlink: false,
            });
            if entry.busy_pct == 0 && (cu_total > 0 || cu_tx > 0 || cu_rx > 0 || cu_interf > 0) {
                entry.busy_pct = cu_total;
                entry.tx_pct = cu_tx;
                entry.rx_pct = cu_rx;
                entry.interference_pct = cu_interf;
            }
        }
    }

    let mut vaps = Vec::new();
    let mut uplink_vap: Option<&Value> = None;
    let mut uplink_band: Option<String> = None;

    if let Some(arr) = t1.get("vap_table").and_then(|v| v.as_array()) {
        for v in arr {
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let rcode = v.get("radio").and_then(|x| x.as_str()).unwrap_or("");
            let rname = v.get("radio_name").and_then(|x| x.as_str()).unwrap_or("");
            let band = normalize_unifi_band(rcode, rname);
            let usage = v.get("usage").and_then(|x| x.as_str()).unwrap_or("user").to_string();
            let ssid = v.get("essid").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let channel = json_u64(v, "channel") as u16;
            let width_mhz = json_u64(v, "bw") as u16;
            let num_sta = json_u64(v, "num_sta") as usize;
            let up = v.get("up").and_then(|x| x.as_bool()).unwrap_or(false);
            let tx_bytes = json_u64(v, "tx_bytes");
            let rx_bytes = json_u64(v, "rx_bytes");
            let tx_packets = json_u64(v, "tx_packets");
            let tx_retries = json_u64(v, "tx_retries");
            let rx_dropped = json_u64(v, "rx_dropped");

            let prev = t0_vaps.get(&name).copied();
            let d_tx = tx_bytes.saturating_sub(prev.map(|p| json_u64(p, "tx_bytes")).unwrap_or(tx_bytes));
            let d_rx = rx_bytes.saturating_sub(prev.map(|p| json_u64(p, "rx_bytes")).unwrap_or(rx_bytes));

            let entry = radio_map.entry(band.clone()).or_insert_with(|| RadioRfDiag {
                phy_name: if rname.is_empty() { band.clone() } else { rname.to_string() },
                band: band.clone(),
                channel,
                width_mhz,
                noise_dbm: -95,
                busy_pct: 0,
                tx_pct: 0,
                rx_pct: 0,
                interference_pct: 0,
                aql_enable: None,
                aql_threshold_us: None,
                aql_pending_total_us: None,
                fq_backlog_pkts: None,
                fq_memory_usage_bytes: None,
                fq_overlimit: None,
                fq_overmemory: None,
                fq_collisions: None,
                fq_limit_pkts: None,
                fq_memory_limit_bytes: None,
                rts_threshold: None,
                ani_enable: None,
                active_user_vaps: 0,
                active_user_sta_count: 0,
                user_tx_bytes: 0,
                user_rx_bytes: 0,
                has_mesh_uplink: false,
                has_mesh_downlink: false,
            });
            if entry.channel == 0 && channel > 0 {
                entry.channel = channel;
            }
            if entry.width_mhz == 0 && width_mhz > 0 {
                entry.width_mhz = width_mhz;
            }

            if usage == "user" && up {
                entry.active_user_vaps += 1;
                entry.active_user_sta_count += num_sta;
                entry.user_tx_bytes += tx_bytes;
                entry.user_rx_bytes += rx_bytes;
            } else if usage == "uplink" && up {
                entry.has_mesh_uplink = true;
                if uplink_vap.is_none() || num_sta > 0 {
                    uplink_vap = Some(v);
                    uplink_band = Some(band.clone());
                }
            } else if usage == "downlink" && up {
                entry.has_mesh_downlink = true;
            }

            vaps.push(VapRfDiag {
                name,
                band,
                usage,
                ssid,
                channel,
                width_mhz,
                num_sta,
                window_tx_mbps: bytes_to_mbps(d_tx, elapsed_ms),
                window_rx_mbps: bytes_to_mbps(d_rx, elapsed_ms),
                tx_packets,
                tx_retries,
                tx_retry_pct: pct_u64(tx_retries, tx_packets),
                rx_dropped,
            });
        }
    }

    let lk = parse_iw_link_text(iw_link_text);
    let uplink = if let Some(uv) = uplink_vap {
        let name = uv.get("name").and_then(|x| x.as_str()).unwrap_or("vwiresta").to_string();
        let prev = t0_vaps.get(&name).copied();
        let tx_pkts = json_u64(uv, "tx_packets");
        let tx_ret = json_u64(uv, "tx_retries");
        let tx_rts_ret = json_u64(uv, "tx_rts_retries");
        let rx_drop = json_u64(uv, "rx_dropped");
        let rx_err = json_u64(uv, "rx_errors");
        let tx_b = json_u64(uv, "tx_bytes");
        let rx_b = json_u64(uv, "rx_bytes");
        let d_tx_b = tx_b.saturating_sub(prev.map(|p| json_u64(p, "tx_bytes")).unwrap_or(tx_b));
        let d_rx_b = rx_b.saturating_sub(prev.map(|p| json_u64(p, "rx_bytes")).unwrap_or(rx_b));
        let d_pkts = tx_pkts.saturating_sub(prev.map(|p| json_u64(p, "tx_packets")).unwrap_or(tx_pkts));
        let d_ret = tx_ret.saturating_sub(prev.map(|p| json_u64(p, "tx_retries")).unwrap_or(tx_ret));
        let win_ret = if d_pkts >= 10 {
            Some(pct_u64(d_ret, d_pkts))
        } else {
            None
        };
        let noise_dbm = uplink_band
            .as_deref()
            .and_then(|b| radio_map.get(b))
            .map(|r| r.noise_dbm);
        let sig = lk.as_ref().and_then(|l| l.signal_dbm);
        let snr_db = match (sig, noise_dbm) {
            (Some(s), Some(n)) => Some(s - n),
            _ => None,
        };
        UplinkRfDiag {
            uplink_type: "wireless".to_string(),
            ifname: name,
            band: uplink_band,
            channel: Some(json_u64(uv, "channel") as u16).filter(|&c| c > 0),
            width_mhz: Some(json_u64(uv, "bw") as u16).filter(|&w| w > 0),
            bssid: lk.as_ref().map(|l| l.bssid.clone()),
            ssid: lk.as_ref().and_then(|l| l.ssid.clone()),
            signal_dbm: sig,
            noise_dbm,
            snr_db,
            tx_bitrate_mbps: lk.as_ref().and_then(|l| l.tx_bitrate_mbps),
            rx_bitrate_mbps: lk.as_ref().and_then(|l| l.rx_bitrate_mbps),
            window_tx_mbps: bytes_to_mbps(d_tx_b, elapsed_ms),
            window_rx_mbps: bytes_to_mbps(d_rx_b, elapsed_ms),
            window_tx_retry_pct: win_ret,
            cumulative_tx_packets: tx_pkts,
            cumulative_tx_retries: tx_ret,
            cumulative_tx_retry_pct: pct_u64(tx_ret, tx_pkts),
            cumulative_rts_retries: tx_rts_ret,
            cumulative_rx_dropped: rx_drop,
            cumulative_rx_errors: rx_err,
        }
    } else {
        UplinkRfDiag {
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
            window_tx_mbps: 0.0,
            window_rx_mbps: 0.0,
            window_tx_retry_pct: None,
            cumulative_tx_packets: 0,
            cumulative_tx_retries: 0,
            cumulative_tx_retry_pct: 0.0,
            cumulative_rts_retries: 0,
            cumulative_rx_dropped: 0,
            cumulative_rx_errors: 0,
        }
    };

    let gateway_latency = if !ping_target.is_empty() && !ping_text.trim().is_empty() {
        parse_ping_output(ping_target, ping_text)
    } else {
        None
    };

    let mut report = RfDiagnosticsReport {
        source: "stock-unifi-ssh".to_string(),
        device_name,
        model,
        fw_version,
        sample_window_ms: elapsed_ms,
        uplink,
        gateway_latency,
        radios: radio_map.into_values().collect(),
        vaps,
        stations: Vec::new(),
        findings: Vec::new(),
    };
    evaluate_mesh_findings(&mut report);
    Ok(report)
}

pub fn evaluate_mesh_findings(report: &mut RfDiagnosticsReport) {
    let mut findings = Vec::new();
    let is_wireless = report.uplink.uplink_type == "wireless";
    let retry_pct = report
        .uplink
        .window_tx_retry_pct
        .unwrap_or_else(|| {
            if report.uplink.cumulative_tx_packets >= 1000 {
                report.uplink.cumulative_tx_retry_pct
            } else {
                0.0
            }
        });

    if is_wireless {
        if let Some(u_band) = report.uplink.band.as_deref() {
            if let Some(ur) = report.radios.iter().find(|r| r.band == u_band) {
                let user_bytes = ur.user_tx_bytes.saturating_add(ur.user_rx_bytes);
                if ur.active_user_sta_count > 0 || user_bytes > 10_000_000 {
                    let has_idle_6g = report
                        .radios
                        .iter()
                        .any(|r| r.band == "6g" && r.busy_pct < 25 && !r.has_mesh_uplink);
                    let severity = if retry_pct >= 12.0 {
                        FindingSeverity::Critical
                    } else {
                        FindingSeverity::Warn
                    };
                    let rec = if has_idle_6g {
                        "Move mesh backhaul to the idle 6 GHz radio (or enable MLO mesh) so client traffic on 5 GHz no longer shares airtime with the backhaul link."
                    } else {
                        "Separate heavy clients from the backhaul band or add a dedicated wired/mesh uplink hop to avoid half-duplex store-and-forward contention."
                    };
                    let patch = if has_idle_6g {
                        Some(json!({ "ap": { "mesh": { "band": "6g" } } }))
                    } else {
                        None
                    };
                    findings.push(MeshFinding {
                        code: "co_channel_mesh_client_contention".to_string(),
                        severity,
                        summary: format!(
                            "Wireless uplink shares {u_band} ch {} with active client traffic",
                            ur.channel
                        ),
                        evidence: format!(
                            "active_user_vaps={}, active_user_sta_count={}, user_bytes={}, uplink_retry_pct={:.1}%, idle_6g={}",
                            ur.active_user_vaps, ur.active_user_sta_count, user_bytes, retry_pct, has_idle_6g
                        ),
                        recommended_action: rec.to_string(),
                        suggested_patch: patch,
                    });
                }
            }
        }

        if let (Some(sig), Some(width)) = (report.uplink.signal_dbm, report.uplink.width_mhz) {
            if sig <= -74 && width >= 80 {
                let severity = if sig <= -78 {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Warn
                };
                let band_key = report.uplink.band.clone().unwrap_or_else(|| "5g".to_string());
                findings.push(MeshFinding {
                    code: "marginal_backhaul_snr_wide_channel".to_string(),
                    severity,
                    summary: format!(
                        "Weak backhaul signal ({sig} dBm) on wide {width} MHz channel"
                    ),
                    evidence: format!(
                        "signal_dbm={sig}, width_mhz={width}, snr_db={:?}, retry_pct={:.1}%",
                        report.uplink.snr_db, retry_pct
                    ),
                    recommended_action: "Narrow the backhaul radio width to 40 MHz (+3 dB SNR headroom) and set rts_threshold=512 to curb retry storms.".to_string(),
                    suggested_patch: Some(json!({
                        "ap": { "radios": { band_key: { "width_mhz": 40, "rts_threshold": 512 } } }
                    })),
                });
            }
        }

        if retry_pct >= 12.0 {
            let severity = if retry_pct >= 20.0 {
                FindingSeverity::Critical
            } else {
                FindingSeverity::Warn
            };
            let band_key = report.uplink.band.clone().unwrap_or_else(|| "5g".to_string());
            findings.push(MeshFinding {
                code: "high_backhaul_mac_retries".to_string(),
                severity,
                summary: format!("High wireless backhaul MAC TX retry rate ({retry_pct:.1}%)"),
                evidence: format!(
                    "cumulative_tx_packets={}, cumulative_tx_retries={}, cumulative_rts_retries={}, rx_dropped={}",
                    report.uplink.cumulative_tx_packets,
                    report.uplink.cumulative_tx_retries,
                    report.uplink.cumulative_rts_retries,
                    report.uplink.cumulative_rx_dropped
                ),
                recommended_action: "Set rts_threshold=512 to mitigate hidden-node collisions, narrow width if SNR is low, and move backhaul to a less congested channel or 6 GHz.".to_string(),
                suggested_patch: Some(json!({
                    "ap": { "radios": { band_key: { "rts_threshold": 512 } } }
                })),
            });
        }
    }

    for r in &report.radios {
        if r.busy_pct >= 70 || r.interference_pct >= 25 {
            let cause = if r.interference_pct >= 25 {
                "external co-channel interference"
            } else {
                "self-traffic airtime saturation"
            };
            findings.push(MeshFinding {
                code: "airtime_congestion_or_interference".to_string(),
                severity: FindingSeverity::Warn,
                summary: format!("Radio {} ({}) shows {cause}", r.phy_name, r.band),
                evidence: format!(
                    "channel={}, busy_pct={}%, tx_pct={}%, rx_pct={}%, interference_pct={}%",
                    r.channel, r.busy_pct, r.tx_pct, r.rx_pct, r.interference_pct
                ),
                recommended_action: format!(
                    "Move {} to a cleaner channel or reduce co-channel airtime load.",
                    r.band
                ),
                suggested_patch: None,
            });
        }
    }

    let lat_bad = report
        .gateway_latency
        .as_ref()
        .map(|l| l.jitter_ms >= 25.0 || l.p95_ms >= 40.0)
        .unwrap_or(false);
    let queue_bad = report.radios.iter().any(|r| {
        r.fq_overlimit.unwrap_or(0) > 0 || r.aql_pending_total_us.unwrap_or(0) >= 12_000
    });
    let default_aql_radio = if is_wireless {
        report
            .radios
            .iter()
            .find(|r| r.has_mesh_uplink && r.aql_threshold_us.unwrap_or(0) >= 20_000)
    } else {
        None
    };

    if lat_bad || queue_bad {
        let band_key = report.uplink.band.clone().unwrap_or_else(|| "5g".to_string());
        let ev = if let Some(l) = &report.gateway_latency {
            format!(
                "gateway_p50_ms={:.2}, gateway_p95_ms={:.2}, jitter_ms={:.2}, queue_pressure={queue_bad}",
                l.p50_ms, l.p95_ms, l.jitter_ms
            )
        } else {
            format!("queue_pressure={queue_bad}")
        };
        findings.push(MeshFinding {
            code: "mac80211_txq_bufferbloat".to_string(),
            severity: FindingSeverity::Warn,
            summary: "Latency jitter or mac80211 TXQ pressure indicates bufferbloat".to_string(),
            evidence: ev,
            recommended_action: "Lower aql_threshold_us to 6000 and txq_limit_pkts to 2048 on the backhaul radio to keep latency low under heavy traffic.".to_string(),
            suggested_patch: Some(json!({
                "ap": { "radios": { band_key: { "aql_threshold_us": 6000, "txq_limit_pkts": 2048 } } }
            })),
        });
    } else if let Some(r) = default_aql_radio {
        findings.push(MeshFinding {
            code: "mac80211_txq_bufferbloat".to_string(),
            severity: FindingSeverity::Info,
            summary: format!(
                "Wireless uplink radio {} still uses high default AQL threshold ({} us)",
                r.phy_name,
                r.aql_threshold_us.unwrap_or(24000)
            ),
            evidence: format!(
                "aql_threshold_us={:?}, fq_limit_pkts={:?}",
                r.aql_threshold_us, r.fq_limit_pkts
            ),
            recommended_action: "Lower aql_threshold_us to 6000 and txq_limit_pkts to 2048 proactively to prevent bufferbloat during bursts.".to_string(),
            suggested_patch: Some(json!({
                "ap": { "radios": { r.band.clone(): { "aql_threshold_us": 6000, "txq_limit_pkts": 2048 } } }
            })),
        });
    }

    // Detect ETSI UNII-1 23 dBm power cap on 5 GHz mesh backhaul radios.
    for r in &report.radios {
        if r.band == "5g" && (r.has_mesh_uplink || r.has_mesh_downlink) && (36..=48).contains(&r.channel) {
            findings.push(MeshFinding {
                code: "unii1_23dbm_backhaul_power_cap".to_string(),
                severity: FindingSeverity::Warn,
                summary: format!(
                    "5 GHz mesh radio {} operates on UNII-1 ch {} (ETSI 23 dBm cap)",
                    r.phy_name, r.channel
                ),
                evidence: format!(
                    "channel={}, width_mhz={}, has_mesh_uplink={}, has_mesh_downlink={}",
                    r.channel, r.width_mhz, r.has_mesh_uplink, r.has_mesh_downlink
                ),
                recommended_action: "Move 5 GHz mesh backhaul to UNII-2e DFS channel 100 (80 MHz) to unlock up to 30 dBm EIRP (+7 dB) legally under ETSI DE.".to_string(),
                suggested_patch: Some(json!({
                    "ap": { "radios": { "5g": { "channel": 100, "width_mhz": 80 } } }
                })),
            });
        }
        if r.ani_enable == Some(false) {
            findings.push(MeshFinding {
                code: "qsdk_ani_disabled".to_string(),
                severity: FindingSeverity::Warn,
                summary: format!("QSDK Adaptive Noise Immunity is disabled on {} ({})", r.phy_name, r.band),
                evidence: "ani_enable=false".to_string(),
                recommended_action: format!(
                    "Enable ani_enable on {} via `libreufi tune-airtime --band {} --ani-enable true` to cut multipath/noise retries.",
                    r.band, r.band
                ),
                suggested_patch: Some(json!({ "band": r.band, "ani_enable": true })),
            });
        }
    }

    // Detect 5 GHz user SSIDs missing a matching 6 GHz VAP when a 6 GHz radio is available.
    if report.radios.iter().any(|r| r.band == "6g") {
        let ssids_6g: std::collections::BTreeSet<&str> = report
            .vaps
            .iter()
            .filter(|v| v.band == "6g" && v.usage == "user" && !v.ssid.is_empty())
            .map(|v| v.ssid.as_str())
            .collect();
        let mut warned: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for v in &report.vaps {
            if v.band == "5g"
                && v.usage == "user"
                && !v.ssid.is_empty()
                && !ssids_6g.contains(v.ssid.as_str())
                && warned.insert(v.ssid.as_str())
            {
                findings.push(MeshFinding {
                    code: "wlan_missing_6ghz_offload".to_string(),
                    severity: FindingSeverity::Warn,
                    summary: format!(
                        "SSID '{}' runs on 5 GHz only while a 6 GHz radio is present",
                        v.ssid
                    ),
                    evidence: format!("vap_5g={}, ssid={}", v.name, v.ssid),
                    recommended_action: "Enable 6 GHz (WPA3-SAE H2E, 160 MHz PSC) on this SSID so clients offload from the 5 GHz mesh radio for full-duplex throughput.".to_string(),
                    suggested_patch: None,
                });
            }
        }
    }

    // Detect weak mesh downlink peers causing low-MCS airtime drag on the root AP.
    for st in &report.stations {
        let is_mesh_peer = st.usage == "downlink" || st.ifname.starts_with("vwire");
        if is_mesh_peer && st.signal_dbm <= -78 {
            findings.push(MeshFinding {
                code: "low_snr_mesh_peer_airtime_drag".to_string(),
                severity: FindingSeverity::Warn,
                summary: format!(
                    "Mesh peer on {} has weak signal ({} dBm), risking airtime drag",
                    st.ifname, st.signal_dbm
                ),
                evidence: format!(
                    "ifname={}, signal_dbm={}, tx_bitrate_mbps={:.1}, rx_bitrate_mbps={:.1}",
                    st.ifname, st.signal_dbm, st.tx_bitrate_mbps, st.rx_bitrate_mbps
                ),
                recommended_action: "Improve peer placement, move 5 GHz mesh to UNII-2e DFS (Ch 100, 30 dBm EIRP), or wire this mesh peer to free shared airtime.".to_string(),
                suggested_patch: None,
            });
        }
    }

    report.findings = findings;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_survey_and_station_dump() {
        let ping = r#"
PING 192.0.2.1 (192.0.2.1): 56 data bytes
64 bytes from 192.0.2.1: seq=0 ttl=64 time=1.200 ms
64 bytes from 192.0.2.1: seq=1 ttl=64 time=2.500 ms
64 bytes from 192.0.2.1: seq=2 ttl=64 time=50.000 ms
--- 192.0.2.1 ping statistics ---
4 packets transmitted, 3 packets received, 25% packet loss
"#;
        let lat = parse_ping_output("192.0.2.1", ping).unwrap();
        assert_eq!(lat.samples_sent, 4);
        assert_eq!(lat.samples_received, 3);
        assert_eq!(lat.loss_pct, 25.0);
        assert_eq!(lat.min_ms, 1.2);
        assert_eq!(lat.p50_ms, 2.5);
        assert_eq!(lat.p95_ms, 50.0);
        assert_eq!(lat.jitter_ms, 47.5);

        let survey = r#"
Survey data from phy1-ap0
	frequency:			5200 MHz
	noise:				-96 dBm
	channel active time:		100 ms
Survey data from phy1-ap0
	frequency:			5220 MHz [in use]
	noise:				-94 dBm
	channel active time:		1000 ms
	channel busy time:		400 ms
	channel receive time:		100 ms
	channel transmit time:		150 ms
"#;
        let sv = parse_iw_survey_in_use(survey).unwrap();
        assert_eq!(sv.freq_mhz, 5220);
        assert_eq!(sv.noise_dbm, -94);
        assert_eq!(sv.active_ms, 1000);
        assert_eq!(sv.busy_ms, 400);
        assert_eq!(sv.rx_ms, 100);
        assert_eq!(sv.tx_ms, 150);

        let dump = r#"
Station 02:4c:55:00:00:10 (on phy1-ap0)
	inactive time:	40 ms
	tx packets:	1000
	tx retries:	150
	tx failed:	5
	rx drop misc:	12
	signal:  	-76 [-78, -79] dBm
	tx bitrate:	432.4 MBit/s HE-MCS 4 HE-NSS 2
	rx bitrate:	576.5 MBit/s HE-MCS 5 HE-NSS 2
	expected throughput:	210.5Mbps
"#;
        let stas = parse_iw_station_dump_detailed("phy1-ap0", "5g", "user", dump);
        assert_eq!(stas.len(), 1);
        assert_eq!(stas[0].signal_dbm, -76);
        assert_eq!(stas[0].tx_retry_pct, 15.0);
        assert_eq!(stas[0].tx_failed, 5);
        assert_eq!(stas[0].rx_drop_misc, 12);
        assert_eq!(stas[0].expected_throughput_mbps, Some(210.5));
        assert_eq!(stas[0].inactive_ms, 40);
    }

    #[test]
    fn tunes_aql_threshold_in_temp_debugfs() {
        let dir = std::env::temp_dir().join(format!("libreufi-rf-tune-test-{}", std::process::id()));
        let phy_dir = dir.join("sys/kernel/debug/ieee80211/phy1");
        fs::create_dir_all(&phy_dir).unwrap();
        let aql_file = phy_dir.join("aql_threshold");
        fs::write(&aql_file, "24000\n").unwrap();

        let req = RadioTuneRequest {
            band: "5g".to_string(),
            aql_threshold_us: Some(6000),
            ..Default::default()
        };
        apply_linux_radio_tuning(&dir, true, 1, &req).unwrap();
        assert_eq!(fs::read_to_string(&aql_file).unwrap().trim(), "6000");

        let st = read_phy_debugfs(&dir, 1);
        assert_eq!(st.aql_threshold_us, Some(6000));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyzes_stock_unifi_mesh_bottleneck_and_recommends_6g() {
        let t0 = serde_json::json!({
            "model": "U7PROXG",
            "version": "8.9.6.21891",
            "hostname": "lab-kitchen",
            "radio_table_stats": [
                { "name": "wifi0", "radio": "ng", "channel": 11, "cu_total": 25, "cu_self_tx": 13, "cu_self_rx": 2, "cu_interf": 10 },
                { "name": "wifi1", "radio": "na", "channel": 44, "cu_total": 31, "cu_self_tx": 9, "cu_self_rx": 3, "cu_interf": 19 },
                { "name": "wifi2", "radio": "6e", "channel": 5, "cu_total": 2, "cu_self_tx": 2, "cu_self_rx": 0, "cu_interf": 0 }
            ],
            "vap_table": [
                {
                    "name": "vwiresta9", "radio": "na", "radio_name": "wifi1", "usage": "uplink",
                    "up": true, "channel": 44, "bw": 80, "num_sta": 1,
                    "rx_bytes": 5000000000u64, "tx_bytes": 1900000000u64,
                    "tx_packets": 2000000u64, "tx_retries": 430000u64, "tx_rts_retries": 40000u64,
                    "rx_dropped": 100000u64, "rx_errors": 40000u64
                },
                {
                    "name": "wifi1ap11", "radio": "na", "radio_name": "wifi1", "usage": "user",
                    "up": true, "channel": 44, "bw": 80, "num_sta": 3,
                    "rx_bytes": 1600000000u64, "tx_bytes": 4400000000u64,
                    "tx_packets": 4000000u64, "tx_retries": 20000u64, "rx_dropped": 0
                },
                {
                    "name": "vwireap8", "radio": "6e", "radio_name": "wifi2", "usage": "downlink",
                    "up": true, "channel": 5, "bw": 160, "num_sta": 0,
                    "rx_bytes": 0, "tx_bytes": 0, "tx_packets": 0, "tx_retries": 0, "rx_dropped": 0
                }
            ]
        })
        .to_string();
        let t1 = serde_json::json!({
            "model": "U7PROXG",
            "version": "8.9.6.21891",
            "hostname": "lab-kitchen",
            "radio_table_stats": [
                { "name": "wifi0", "radio": "ng", "channel": 11, "cu_total": 25, "cu_self_tx": 13, "cu_self_rx": 2, "cu_interf": 10 },
                { "name": "wifi1", "radio": "na", "channel": 44, "cu_total": 31, "cu_self_tx": 9, "cu_self_rx": 3, "cu_interf": 19 },
                { "name": "wifi2", "radio": "6e", "channel": 5, "cu_total": 2, "cu_self_tx": 2, "cu_self_rx": 0, "cu_interf": 0 }
            ],
            "vap_table": [
                {
                    "name": "vwiresta9", "radio": "na", "radio_name": "wifi1", "usage": "uplink",
                    "up": true, "channel": 44, "bw": 80, "num_sta": 1,
                    "rx_bytes": 5003000000u64, "tx_bytes": 1901000000u64,
                    "tx_packets": 2001000u64, "tx_retries": 430215u64, "tx_rts_retries": 40020u64,
                    "rx_dropped": 100010u64, "rx_errors": 40002u64
                },
                {
                    "name": "wifi1ap11", "radio": "na", "radio_name": "wifi1", "usage": "user",
                    "up": true, "channel": 44, "bw": 80, "num_sta": 3,
                    "rx_bytes": 1600500000u64, "tx_bytes": 4401000000u64,
                    "tx_packets": 4000500u64, "tx_retries": 20005u64, "rx_dropped": 0
                },
                {
                    "name": "vwireap8", "radio": "6e", "radio_name": "wifi2", "usage": "downlink",
                    "up": true, "channel": 5, "bw": 160, "num_sta": 0,
                    "rx_bytes": 0, "tx_bytes": 0, "tx_packets": 0, "tx_retries": 0, "rx_dropped": 0
                }
            ]
        })
        .to_string();

        let iw_link = r#"Connected to 02:4c:55:00:00:10 (on vwiresta9)
	SSID: vwire-lab
	freq: 5220.0
	signal: -78 dBm
	rx bitrate: 6215.6 MBit/s
	tx bitrate: 1959.2 MBit/s
"#;
        let ping = "64 bytes from 192.0.2.1: seq=0 ttl=64 time=1.7 ms\n3 packets transmitted, 3 packets received, 0% packet loss\n";
        let rep = analyze_stock_unifi_snapshots("lab-kitchen", &t0, &t1, 3000, iw_link, "192.0.2.1", ping).unwrap();

        let codes: Vec<&str> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"co_channel_mesh_client_contention"), "got {codes:?}");
        assert!(codes.contains(&"marginal_backhaul_snr_wide_channel"), "got {codes:?}");
        assert!(codes.contains(&"high_backhaul_mac_retries"), "got {codes:?}");

        let co = rep
            .findings
            .iter()
            .find(|f| f.code == "co_channel_mesh_client_contention")
            .unwrap();
        assert_eq!(
            co.suggested_patch,
            Some(json!({ "ap": { "mesh": { "band": "6g" } } }))
        );
    }

    #[test]
    fn parses_unifi_8_9_radio_table_athstats_utilization() {
        let mca = serde_json::json!({
            "model": "U7PROXG",
            "version": "8.9.6.21891",
            "hostname": "lab-athstats",
            "radio_table": [
                { "name": "wifi0", "radio": "ng", "athstats": { "cu_total": 23, "cu_self_tx": 10, "cu_self_rx": 0, "cu_interf": 13 } },
                { "name": "wifi1", "radio": "na", "athstats": { "cu_total": 15, "cu_self_tx": 3, "cu_self_rx": 0, "cu_interf": 12 } },
                { "name": "wifi2", "radio": "6e", "athstats": { "cu_total": 2, "cu_self_tx": 2, "cu_self_rx": 0, "cu_interf": 0 } }
            ],
            "vap_table": [
                { "name": "wifi1ap3", "radio": "na", "radio_name": "wifi1", "usage": "user", "up": true, "channel": 44, "bw": 80, "num_sta": 1, "rx_bytes": 1000u64, "tx_bytes": 2000u64 }
            ]
        })
        .to_string();

        let rep = analyze_stock_unifi_snapshots("lab-athstats", &mca, &mca, 3000, "", "", "").unwrap();
        let r5 = rep.radios.iter().find(|r| r.band == "5g").unwrap();
        let r6 = rep.radios.iter().find(|r| r.band == "6g").unwrap();
        assert_eq!(r5.busy_pct, 15);
        assert_eq!(r5.tx_pct, 3);
        assert_eq!(r5.interference_pct, 12);
        assert_eq!(r6.busy_pct, 2);
        assert_eq!(r6.tx_pct, 2);
    }

    #[test]
    fn resolves_qsdk_phy_idx_from_sysfs() {
        let dir = std::env::temp_dir().join(format!("libreufi-qsdk-phy-test-{}", std::process::id()));
        for (dev, phy) in [("wifi0", "phy1"), ("wifi1", "phy2"), ("wifi2", "phy3")] {
            let p = dir.join("sys/class/net").join(dev).join("phy80211");
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("name"), format!("{phy}\n")).unwrap();
        }
        assert_eq!(resolve_linux_phy_idx(&dir, "2g").unwrap(), 1);
        assert_eq!(resolve_linux_phy_idx(&dir, "5g").unwrap(), 2);
        assert_eq!(resolve_linux_phy_idx(&dir, "6g").unwrap(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluates_unii1_ani_6g_offload_and_weak_mesh_peer_findings() {
        let mut rep = RfDiagnosticsReport {
            source: "test".to_string(),
            device_name: "lab-root".to_string(),
            model: "u7-pro-xgs".to_string(),
            fw_version: "libreufi-0.1.0".to_string(),
            sample_window_ms: 2000,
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
                window_tx_mbps: 10.0,
                window_rx_mbps: 10.0,
                window_tx_retry_pct: None,
                cumulative_tx_packets: 0,
                cumulative_tx_retries: 0,
                cumulative_tx_retry_pct: 0.0,
                cumulative_rts_retries: 0,
                cumulative_rx_dropped: 0,
                cumulative_rx_errors: 0,
            },
            gateway_latency: None,
            radios: vec![
                RadioRfDiag {
                    phy_name: "phy2".to_string(),
                    band: "5g".to_string(),
                    channel: 44,
                    width_mhz: 80,
                    noise_dbm: -95,
                    busy_pct: 20,
                    tx_pct: 10,
                    rx_pct: 5,
                    interference_pct: 5,
                    aql_enable: None,
                    aql_threshold_us: None,
                    aql_pending_total_us: None,
                    fq_backlog_pkts: None,
                    fq_memory_usage_bytes: None,
                    fq_overlimit: None,
                    fq_overmemory: None,
                    fq_collisions: None,
                    fq_limit_pkts: None,
                    fq_memory_limit_bytes: None,
                    rts_threshold: None,
                    ani_enable: Some(false),
                    active_user_vaps: 1,
                    active_user_sta_count: 1,
                    user_tx_bytes: 0,
                    user_rx_bytes: 0,
                    has_mesh_uplink: false,
                    has_mesh_downlink: true,
                },
                RadioRfDiag {
                    phy_name: "phy3".to_string(),
                    band: "6g".to_string(),
                    channel: 37,
                    width_mhz: 160,
                    noise_dbm: -98,
                    busy_pct: 2,
                    tx_pct: 1,
                    rx_pct: 1,
                    interference_pct: 0,
                    aql_enable: None,
                    aql_threshold_us: None,
                    aql_pending_total_us: None,
                    fq_backlog_pkts: None,
                    fq_memory_usage_bytes: None,
                    fq_overlimit: None,
                    fq_overmemory: None,
                    fq_collisions: None,
                    fq_limit_pkts: None,
                    fq_memory_limit_bytes: None,
                    rts_threshold: None,
                    ani_enable: Some(true),
                    active_user_vaps: 0,
                    active_user_sta_count: 0,
                    user_tx_bytes: 0,
                    user_rx_bytes: 0,
                    has_mesh_uplink: false,
                    has_mesh_downlink: false,
                },
            ],
            vaps: vec![VapRfDiag {
                name: "wifi1ap0".to_string(),
                band: "5g".to_string(),
                usage: "user".to_string(),
                ssid: "CorpNet".to_string(),
                channel: 44,
                width_mhz: 80,
                num_sta: 1,
                window_tx_mbps: 1.0,
                window_rx_mbps: 1.0,
                tx_packets: 100,
                tx_retries: 2,
                tx_retry_pct: 2.0,
                rx_dropped: 0,
            }],
            stations: vec![StationRfDiag {
                ifname: "vwireap0".to_string(),
                mac: "02:4c:55:00:00:99".to_string(),
                band: "5g".to_string(),
                usage: "downlink".to_string(),
                signal_dbm: -82,
                tx_bitrate_mbps: 206.0,
                rx_bitrate_mbps: 34.0,
                expected_throughput_mbps: None,
                tx_packets: 500,
                tx_retries: 50,
                tx_retry_pct: 10.0,
                tx_failed: 0,
                rx_drop_misc: 0,
                inactive_ms: 0,
            }],
            findings: Vec::new(),
        };
        evaluate_mesh_findings(&mut rep);
        let codes: Vec<&str> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"unii1_23dbm_backhaul_power_cap"), "got {codes:?}");
        assert!(codes.contains(&"qsdk_ani_disabled"), "got {codes:?}");
        assert!(codes.contains(&"wlan_missing_6ghz_offload"), "got {codes:?}");
        assert!(codes.contains(&"low_snr_mesh_peer_airtime_drag"), "got {codes:?}");
    }
}

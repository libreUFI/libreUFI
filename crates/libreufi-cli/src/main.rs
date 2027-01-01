mod mcp;
mod rf_ops;
mod roam_ops;
mod serve;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use libreufi_cfg::{compile_all_devices, compile_site_device, render_device_artifacts};
use libreufi_hw::{
    analyze_stock_unifi_snapshots, inspect_firmware_blob, rekey_ipq53xx_uboot_filtered, BuildTrack,
    RadioTuneRequest, RfDiagnosticsReport, SupportTier, ALL_MODELS,
};
use libreufi_inform::probe_lan_devices;
use libreufi_schema::{
    parse_site_str, schema_device_json, schema_site_json, Band, SiteConfig, WlanDef, WlanSecurity,
};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Parser)]
#[command(name = "libreufi", about = "Unified CLI, GitOps engine, MCP server, and lightweight controller for libreUFI")]
struct Cli {
    /// Emit deterministic JSON output on stdout.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SchemaTarget {
    Site,
    Device,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a starter site.toml file.
    Init {
        #[arg(short, long, default_value = "site.toml")]
        output: PathBuf,
    },
    /// Print JSON Schema for SiteConfig or DeviceConfig.
    Schema {
        #[arg(long, value_enum, default_value = "site")]
        target: SchemaTarget,
    },
    /// Parse and validate a site.toml or site.json file.
    Validate {
        #[arg(short = 'f', long)]
        file: PathBuf,
    },
    /// Compile site config into per-device JSON, OpenWrt UCI, hostapd, and hardened OpenSSH artifacts.
    Compile {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long)]
        device: Option<String>,
        #[arg(short, long)]
        out_dir: Option<PathBuf>,
    },
    /// Discover UniFi and libreUFI devices on the LAN via UDP 10001.
    Discover {
        #[arg(long, default_value_t = 3)]
        timeout: u64,
        #[arg(long)]
        target: Option<SocketAddr>,
    },
    /// Query status from devices over OpenSSH RPC (`-s libreufi`).
    Status {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Query wireless clients from devices over OpenSSH RPC.
    Clients {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Diagnose RF airtime, mesh backhaul quality, bufferbloat, and latency on libreUFI or stock UniFi APs.
    Diagnose {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        host: Option<String>,
        /// Read-only SSH target for a stock UniFi AP (for example user@host).
        #[arg(long)]
        stock_ssh: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
        #[arg(long, default_value_t = 3)]
        sample_secs: u64,
        #[arg(long)]
        no_ping: bool,
    },
    /// Apply runtime mac80211 airtime/TXQ/RTS tuning to a libreUFI AP over OpenSSH RPC.
    TuneAirtime {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
        #[arg(long)]
        band: String,
        #[arg(long)]
        aql_threshold_us: Option<u32>,
        #[arg(long)]
        txq_limit_pkts: Option<u32>,
        #[arg(long)]
        txq_memory_limit_bytes: Option<u32>,
        #[arg(long)]
        rts_threshold: Option<u16>,
        #[arg(long)]
        clear_rts: bool,
        #[arg(long)]
        ani_enable: Option<bool>,
        #[arg(long)]
        ppe_bridge_offload: Option<bool>,
    },
    /// Locate which AP, VAP, band, channel, and RSSI a wireless client currently uses.
    LocateClient {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        /// Comma-separated AP hosts (alternative to --file).
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        client_mac: Option<String>,
        #[arg(long)]
        client_ip: Option<String>,
        /// Gateway SSH target for `ip neigh` MAC lookup (never prints MAC unless --show-mac).
        #[arg(long)]
        arp_ssh: Option<String>,
        #[arg(long)]
        show_mac: bool,
        /// Poll continuously every N seconds (for Phase 3 physical walk tests).
        #[arg(long)]
        watch: Option<u64>,
        #[arg(long, default_value_t = 10)]
        count: u32,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Discover active VAPs across the fleet and push zero-scan 802.11k neighbor tables.
    RoamSync {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        include_entries: bool,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Run fleet-wide Phase 1 roaming control-plane audit (NTP skew, RNR, M2U, BSS colors, 11k, FT).
    RoamAudit {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Send a soft 802.11v BSS Transition Management Request to steer a client to a target AP/band.
    SteerClient {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        client_mac: Option<String>,
        #[arg(long)]
        client_ip: Option<String>,
        #[arg(long)]
        arp_ssh: Option<String>,
        #[arg(long)]
        show_mac: bool,
        #[arg(long)]
        target_host: Option<String>,
        #[arg(long)]
        target_band: Option<String>,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Evaluate client RSSI/band and cooperatively steer via 802.11v if a better target VAP exists.
    RoamOptimize {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        client_mac: Option<String>,
        #[arg(long)]
        client_ip: Option<String>,
        #[arg(long)]
        arp_ssh: Option<String>,
        #[arg(long)]
        show_mac: bool,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Phase 2 zero-walk roam blackout benchmark using 20 ms ping + soft 802.11v BTM steering.
    RoamTest {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        client_mac: Option<String>,
        #[arg(long)]
        client_ip: Option<String>,
        #[arg(long)]
        arp_ssh: Option<String>,
        #[arg(long)]
        show_mac: bool,
        #[arg(long)]
        target_host: Option<String>,
        #[arg(long, default_value = "6g")]
        target_band: String,
        #[arg(long)]
        ping_target: Option<String>,
        #[arg(long, default_value_t = 8)]
        timeout_secs: u64,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Trigger guarded OTA upgrade, A/B slot switch, backup slot sync, or stock restore via flash-ap.sh.
    Upgrade {
        #[arg(long)]
        model: String,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "root")]
        user: String,
        #[arg(long)]
        switch_slot: Option<String>,
        #[arg(long)]
        sync_backup_slot: bool,
        #[arg(long)]
        restore_stock: Option<PathBuf>,
        #[arg(long)]
        execute: bool,
    },
    /// Run a roaming-aware LAN + Internet RF benchmark with 1 Hz throughput, CV%, retry%, and loaded ping.
    Bench {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        /// Comma-separated AP hosts to monitor for roaming and mesh link telemetry.
        #[arg(long)]
        hosts: Option<String>,
        #[arg(long)]
        client_mac: Option<String>,
        #[arg(long)]
        client_ip: Option<String>,
        #[arg(long)]
        arp_ssh: Option<String>,
        #[arg(long)]
        show_mac: bool,
        #[arg(long)]
        lan_url: Option<String>,
        #[arg(long)]
        lan_server_ssh: Option<String>,
        #[arg(long)]
        lan_bind_ip: Option<String>,
        #[arg(long, default_value_t = 18765)]
        lan_port: u16,
        #[arg(long, default_value_t = 200)]
        lan_megabytes: u64,
        #[arg(long)]
        ping_target: Option<String>,
        #[arg(long, default_value = "https://speed.cloudflare.com/__down?bytes=50000000")]
        internet_url: String,
        #[arg(long)]
        no_internet: bool,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Coordinate a self-healing 5 GHz mesh channel switch between root and child APs with auto-rollback.
    MeshSwitchChannel {
        #[arg(long)]
        root_host: String,
        #[arg(long)]
        child_host: String,
        #[arg(long)]
        channel: u16,
        #[arg(long, default_value_t = 80)]
        width: u16,
        #[arg(long)]
        gateway_ip: String,
        #[arg(long, default_value_t = 145)]
        rollback_secs: u64,
        #[arg(long, default_value_t = 22)]
        ssh_port: u16,
        #[arg(long, default_value = "root")]
        ssh_user: String,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Print fleet topology (networks, WLANs, devices, and future switch/gateway links).
    Topology {
        #[arg(short = 'f', long)]
        file: PathBuf,
    },
    /// Show structural diff between site config and live devices over OpenSSH RPC.
    Diff {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Two-phase fleet apply over OpenSSH RPC with commit-confirmed automatic rollback.
    Apply {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(long)]
        device: Option<String>,
        #[arg(long, default_value_t = 60)]
        confirm: u64,
        #[arg(long)]
        ssh_opt: Vec<String>,
    },
    /// Imperative WLAN mutations on site.toml (for non-NixOS users and agents).
    Wlan {
        #[command(subcommand)]
        action: WlanCmd,
    },
    /// Re-key an unsigned IPQ53xx U-Boot ELF with a custom RSA-2048 public key and update MBN-v6 hashes.
    UbootRekey {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        key_node: Option<String>,
    },
    /// List registered hardware profiles (APs, switches, and gateways).
    Models {
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        tier: Option<String>,
    },
    /// Rootlessly inspect a firmware image (UBNT/OPEN container, OpenWrt sysupgrade tar, FIT+SquashFS+FWx0, or standalone FIT).
    InspectFirmware {
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Run standards-compliant MCP JSON-RPC 2.0 server on stdin/stdout for AI agents.
    Mcp {
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
    },
    /// Run optional lightweight libre-controller (zero-CDN web UI, REST API, Prometheus /metrics).
    Serve {
        #[arg(long, default_value = "0.0.0.0:8480")]
        bind: String,
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum WlanCmd {
    Set {
        #[arg(short = 'f', long)]
        file: PathBuf,
        name: String,
        #[arg(long)]
        ssid: String,
        #[arg(long)]
        network: String,
        #[arg(long, default_value = "wpa3-sae")]
        security: String,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        secret_ref: Option<String>,
        #[arg(long, default_value = "5g,6g")]
        bands: String,
    },
    Rm {
        #[arg(short = 'f', long)]
        file: PathBuf,
        name: String,
    },
}

const STARTER_SITE: &str = r#"[site]
name = "home"
roaming_domain = "11f1"
country = "DE"
timezone = "CET-1CEST,M3.5.0,M10.5.0/3"
ntp_servers = ["0.pool.ntp.org", "1.pool.ntp.org"]
# ssh_admin_keys = ["ssh-ed25519 AAAA... admin@workstation"]
# ssh_user_ca = "ssh-ed25519 AAAA... libreufi-ca"

[networks.mgmt]
vlan = 1
subnet = "10.0.1.0/24"
management = true

[networks.corp]
vlan = 10
subnet = "10.0.10.0/24"

[networks.iot]
vlan = 30
subnet = "10.0.30.0/24"
isolate_clients = true

[wlans.Corp]
ssid = "CorpNet"
network = "corp"
security = "wpa3-sae"
secret_ref = "env:CORP_PSK"
bands = ["5g", "6g"]
fast_roaming_80211r = true

[wlans.IoT]
ssid = "IoT"
network = "iot"
security = "wpa2-psk"
secret_ref = "env:IOT_PSK"
bands = ["2g"]
isolate_clients = true

[devices.ap-office]
role = "ap"
model = "u7-pro-xg"
mac = "02:4c:55:00:00:10"
host = "10.0.1.11"
authority = { mode = "cli" }
"#;

pub async fn ssh_rpc_call(
    user: &str,
    host: &str,
    port: u16,
    extra_opts: &[String],
    method: &str,
    params: Value,
) -> Result<Value> {
    ssh_rpc_call_with_timeout(user, host, port, extra_opts, method, params, Duration::from_secs(15)).await
}

async fn ssh_rpc_once(
    user: &str,
    host: &str,
    port: u16,
    extra_opts: &[String],
    method: &str,
    params: &Value,
    timeout: Duration,
    remote_cmd: Option<&str>,
) -> Result<(String, std::process::ExitStatus)> {
    let mut cmd = Command::new("ssh");
    cmd.arg("-T")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg("-o")
        .arg("UserKnownHostsFile=/dev/null")
        .arg("-p")
        .arg(port.to_string());
    for opt in extra_opts {
        cmd.arg("-o").arg(opt);
    }
    cmd.arg(format!("{user}@{host}"));
    if let Some(rc) = remote_cmd {
        cmd.arg(rc);
    } else {
        cmd.arg("-s").arg("libreufi");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().with_context(|| format!("spawn ssh to {user}@{host}:{port}"))?;
    let mut stdin = child.stdin.take().context("missing ssh stdin")?;
    let stdout = child.stdout.take().context("missing ssh stdout")?;
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    stdin.write_all(&line).await?;
    stdin.flush().await?;
    drop(stdin);

    let mut reader = BufReader::new(stdout);
    let mut reply_line = String::new();
    let _ = tokio::time::timeout(timeout, reader.read_line(&mut reply_line))
        .await
        .context("ssh rpc timeout")??;
    let status = child.wait().await?;
    Ok((reply_line, status))
}

pub async fn ssh_rpc_call_with_timeout(
    user: &str,
    host: &str,
    port: u16,
    extra_opts: &[String],
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let (mut reply_line, mut status) =
        ssh_rpc_once(user, host, port, extra_opts, method, &params, timeout, None).await?;
    // Pre-rename 0.1.0 daemon RPC path fallback when OpenSSH Subsystem libreufi is not yet deployed.
    if reply_line.is_empty() {
        (reply_line, status) = ssh_rpc_once(
            user,
            host,
            port,
            extra_opts,
            method,
            &params,
            timeout,
            Some("if [ -x /usr/sbin/libreufid ]; then /usr/sbin/libreufid rpc --role admin; else /usr/sbin/librefid rpc --role admin; fi"),
        )
        .await?;
    }
    if reply_line.is_empty() {
        bail!("ssh rpc returned empty response (exit={status})");
    }
    let resp: Value = serde_json::from_str(&reply_line)
        .with_context(|| format!("invalid JSON-RPC reply: {reply_line}"))?;
    if let Some(err) = resp.get("error") {
        bail!("rpc error: {err}");
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

pub fn resolve_host_list(file: Option<&Path>, hosts_csv: Option<&str>) -> Result<Vec<String>> {
    if let Some(csv) = hosts_csv {
        let list: Vec<String> = csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            return Ok(list);
        }
    }
    if let Some(p) = file {
        let site = load_site(p)?;
        let list: Vec<String> = site.devices.values().map(|d| d.host.clone()).collect();
        if !list.is_empty() {
            return Ok(list);
        }
    }
    bail!("provide --hosts <ip1,ip2,...> or --file <site.toml>")
}

fn extract_section<'a>(text: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let Some(s) = text.find(start_marker) else {
        return "";
    };
    let after = &text[s + start_marker.len()..];
    let after = after.strip_prefix('\n').unwrap_or(after);
    if let Some(e) = after.find(end_marker) {
        after[..e].trim()
    } else {
        after.trim()
    }
}

pub async fn diagnose_stock_unifi_ssh(
    target: &str,
    port: u16,
    extra_opts: &[String],
    sample_secs: u64,
    probe_gateway: bool,
) -> Result<RfDiagnosticsReport> {
    let secs = sample_secs.clamp(1, 30);
    let probe_flag = if probe_gateway { 1 } else { 0 };
    let script = format!(
        r#"set -u
SAMPLE_SECS={secs}
PROBE_GW={probe_flag}
echo "===LF_GW==="
GW=$(ip route show default 2>/dev/null | awk '{{print $3; exit}}')
echo "$GW"
echo "===LF_T0==="
mca-dump
echo "===LF_PING==="
T0_S=$(date +%s 2>/dev/null || echo 0)
if [ "$PROBE_GW" = "1" ] && [ -n "$GW" ]; then
  ping -c "$SAMPLE_SECS" -W 1 "$GW" 2>&1 || true
fi
T1_S=$(date +%s 2>/dev/null || echo 0)
ELAPSED=$((T1_S - T0_S))
if [ "$ELAPSED" -lt "$SAMPLE_SECS" ]; then
  sleep $((SAMPLE_SECS - ELAPSED))
fi
echo "===LF_T1==="
mca-dump
echo "===LF_ELAPSED==="
T2_S=$(date +%s 2>/dev/null || echo 0)
echo "$((T2_S - T0_S))"
echo "===LF_IW_LINK==="
UPLINK_IF=$(iw dev 2>/dev/null | awk '/Interface /{{i=$2}} /type managed/{{print i; exit}}')
if [ -z "$UPLINK_IF" ]; then
  UPLINK_IF=$(grep -oE 'vwiresta[0-9]+' /proc/net/dev 2>/dev/null | head -n1 || true)
fi
if [ -n "$UPLINK_IF" ]; then
  iw dev "$UPLINK_IF" link 2>&1 || true
fi
echo "===LF_END==="
"#
    );

    let mut cmd = Command::new("ssh");
    cmd.arg("-T")
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-p")
        .arg(port.to_string());
    for opt in extra_opts {
        cmd.arg("-o").arg(opt);
    }
    cmd.arg(target)
        .arg("sh -s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn read-only stock SSH probe to {target}:{port}"))?;
    let mut stdin = child.stdin.take().context("missing ssh stdin")?;
    stdin.write_all(script.as_bytes()).await?;
    stdin.flush().await?;
    drop(stdin);

    let out = tokio::time::timeout(
        Duration::from_secs(secs + 20),
        child.wait_with_output(),
    )
    .await
    .context("stock SSH diagnose timeout")??;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("stock SSH diagnose failed ({}): {}", out.status, stderr.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let gw = extract_section(&text, "===LF_GW===", "===LF_T0===");
    let t0 = extract_section(&text, "===LF_T0===", "===LF_PING===");
    let ping = extract_section(&text, "===LF_PING===", "===LF_T1===");
    let t1 = extract_section(&text, "===LF_T1===", "===LF_ELAPSED===");
    let elapsed_s: u64 = extract_section(&text, "===LF_ELAPSED===", "===LF_IW_LINK===")
        .parse::<u64>()
        .unwrap_or(secs)
        .max(1);
    let iw_link = extract_section(&text, "===LF_IW_LINK===", "===LF_END===");
    let hint = target.split('@').next_back().unwrap_or(target);

    analyze_stock_unifi_snapshots(hint, t0, t1, elapsed_s * 1000, iw_link, gw, ping)
        .map_err(|e| anyhow::anyhow!(e))
}

fn print_rf_report_human(rep: &RfDiagnosticsReport) {
    println!(
        "{} ({}, {}, source={}, window={}ms)",
        rep.device_name, rep.model, rep.fw_version, rep.source, rep.sample_window_ms
    );
    let u = &rep.uplink;
    if u.uplink_type == "wireless" {
        println!(
            "  uplink: wireless {} band={} ch={:?} width={:?}MHz signal={:?}dBm snr={:?}dB tx={:?}Mbps rx={:?}Mbps win_tx={}Mbps win_rx={}Mbps retry_cum={:.1}% retry_win={:?}",
            u.ifname,
            u.band.as_deref().unwrap_or("?"),
            u.channel,
            u.width_mhz,
            u.signal_dbm,
            u.snr_db,
            u.tx_bitrate_mbps,
            u.rx_bitrate_mbps,
            u.window_tx_mbps,
            u.window_rx_mbps,
            u.cumulative_tx_retry_pct,
            u.window_tx_retry_pct
        );
    } else {
        println!(
            "  uplink: wire {} win_tx={}Mbps win_rx={}Mbps rx_drop={} rx_err={}",
            u.ifname, u.window_tx_mbps, u.window_rx_mbps, u.cumulative_rx_dropped, u.cumulative_rx_errors
        );
    }
    if let Some(lat) = &rep.gateway_latency {
        println!(
            "  gateway {}: loss={:.1}% min={:.2}ms p50={:.2}ms p95={:.2}ms max={:.2}ms jitter={:.2}ms",
            lat.target_ip, lat.loss_pct, lat.min_ms, lat.p50_ms, lat.p95_ms, lat.max_ms, lat.jitter_ms
        );
    }
    for r in &rep.radios {
        println!(
            "  radio {} ({}): ch={} {}MHz busy={}% tx={}% rx={}% interf={}% user_sta={} aql={:?}us aql_pending={:?}us fq_overlimit={:?}",
            r.phy_name, r.band, r.channel, r.width_mhz, r.busy_pct, r.tx_pct, r.rx_pct, r.interference_pct, r.active_user_sta_count, r.aql_threshold_us, r.aql_pending_total_us, r.fq_overlimit
        );
    }
    if rep.findings.is_empty() {
        println!("  findings: none");
    } else {
        for f in &rep.findings {
            println!("  [{:?}] {}: {}", f.severity, f.code, f.summary);
            println!("    evidence: {}", f.evidence);
            println!("    action:   {}", f.recommended_action);
        }
    }
}

pub async fn apply_site(
    site: &SiteConfig,
    device_filter: Option<&str>,
    confirm_secs: u64,
    ssh_opts: &[String],
) -> Result<Value> {
    let compiled = compile_all_devices(site, true)?;
    let mut staged = Vec::new();
    for (name, cfg) in &compiled {
        if let Some(f) = device_filter {
            if name != f {
                continue;
            }
        }
        let dev = &site.devices[name];
        let res = ssh_rpc_call(
            &dev.ssh_user,
            &dev.host,
            dev.ssh_port,
            ssh_opts,
            "apply_config",
            json!({
                "config": cfg,
                "confirm_timeout_secs": confirm_secs,
            }),
        )
        .await?;
        let tx_id = res
            .get("tx_id")
            .and_then(|v| v.as_str())
            .unwrap_or("committed")
            .to_string();
        staged.push((name.clone(), dev.clone(), tx_id, res));
    }

    let mut verified = Vec::new();
    let mut all_ok = true;
    for (name, dev, tx_id, _) in &staged {
        let ping_ok = ssh_rpc_call(
            &dev.ssh_user,
            &dev.host,
            dev.ssh_port,
            ssh_opts,
            "ping",
            json!({}),
        )
        .await
        .is_ok();
        if !ping_ok {
            all_ok = false;
        }
        verified.push((name.clone(), dev.clone(), tx_id.clone(), ping_ok));
    }

    let mut results = Vec::new();
    if all_ok && confirm_secs > 0 {
        for (name, dev, tx_id, _) in &verified {
            let conf = ssh_rpc_call(
                &dev.ssh_user,
                &dev.host,
                dev.ssh_port,
                ssh_opts,
                "confirm_commit",
                json!({ "tx_id": tx_id }),
            )
            .await;
            results.push(json!({
                "device": name,
                "tx_id": tx_id,
                "confirmed": conf.is_ok(),
            }));
        }
    } else if !all_ok {
        for (name, dev, tx_id, ping_ok) in &verified {
            let _ = ssh_rpc_call(
                &dev.ssh_user,
                &dev.host,
                dev.ssh_port,
                ssh_opts,
                "rollback_commit",
                json!({}),
            )
            .await;
            results.push(json!({
                "device": name,
                "tx_id": tx_id,
                "ping_ok": ping_ok,
                "confirmed": false,
                "rolled_back": true,
            }));
        }
        bail!(
            "fleet apply verification failed; rolled back all devices: {}",
            serde_json::to_string(&results)?
        );
    } else {
        for (name, _, tx_id, _) in &verified {
            results.push(json!({ "device": name, "tx_id": tx_id, "confirmed": true }));
        }
    }

    Ok(json!({ "ok": true, "results": results }))
}

fn load_site(path: &Path) -> Result<SiteConfig> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let is_json = path.extension().and_then(|e| e.to_str()) == Some("json");
    Ok(parse_site_str(&raw, is_json)?)
}

fn parse_security(s: &str) -> Result<WlanSecurity> {
    match s {
        "open" => Ok(WlanSecurity::Open),
        "owe" => Ok(WlanSecurity::Owe),
        "wpa2-psk" => Ok(WlanSecurity::Wpa2Psk),
        "wpa2-wpa3-mixed" => Ok(WlanSecurity::Wpa2Wpa3Mixed),
        "wpa3-sae" => Ok(WlanSecurity::Wpa3Sae),
        "wpa2-enterprise" => Ok(WlanSecurity::Wpa2Enterprise),
        "wpa3-enterprise" => Ok(WlanSecurity::Wpa3Enterprise),
        other => bail!("unsupported security '{other}'"),
    }
}

fn parse_bands(s: &str) -> Result<Vec<Band>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        match part.trim() {
            "2g" => out.push(Band::Band2g),
            "5g" => out.push(Band::Band5g),
            "6g" => out.push(Band::Band6g),
            other => bail!("unsupported band '{other}'"),
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Commands::Init { output } => {
            fs::write(&output, STARTER_SITE)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({ "written": output }))?);
            } else {
                println!("Wrote starter site config to {}", output.display());
            }
        }
        Commands::Schema { target } => {
            let s = match target {
                SchemaTarget::Site => schema_site_json(),
                SchemaTarget::Device => schema_device_json(),
            };
            println!("{s}");
        }
        Commands::Validate { file } => {
            let site = load_site(&file)?;
            let summary = json!({
                "valid": true,
                "site": site.site.name,
                "networks": site.networks.len(),
                "wlans": site.wlans.len(),
                "devices": site.devices.keys().collect::<Vec<_>>(),
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Site '{}' valid ({} networks, {} wlans, {} devices)",
                    site.site.name,
                    site.networks.len(),
                    site.wlans.len(),
                    site.devices.len()
                );
            }
        }
        Commands::Compile {
            file,
            device,
            out_dir,
        } => {
            let site = load_site(&file)?;
            let mut entries = serde_json::Map::new();
            let targets: Vec<String> = if let Some(d) = device {
                vec![d]
            } else {
                site.devices.keys().cloned().collect()
            };
            for dname in targets {
                let cfg = compile_site_device(&site, &dname, false)?;
                let art = render_device_artifacts(&cfg);
                if let Some(dir) = &out_dir {
                    let dev_dir = dir.join(&dname);
                    fs::create_dir_all(dev_dir.join("etc/config"))?;
                    fs::create_dir_all(dev_dir.join("etc/ssh/principals"))?;
                    fs::create_dir_all(dev_dir.join("etc/hostapd"))?;
                    fs::write(dev_dir.join("config.json"), serde_json::to_vec_pretty(&cfg)?)?;
                    fs::write(
                        dev_dir.join("policy.lock.json"),
                        serde_json::to_vec_pretty(&cfg.policy_lock)?,
                    )?;
                    fs::write(dev_dir.join("etc/config/system"), &art.uci_system)?;
                    fs::write(dev_dir.join("etc/config/network"), &art.uci_network)?;
                    fs::write(dev_dir.join("etc/config/wireless"), &art.uci_wireless)?;
                    fs::write(dev_dir.join("etc/ssh/sshd_config"), &art.sshd_config)?;
                    fs::write(
                        dev_dir.join("etc/ssh/authorized_keys"),
                        &art.ssh_authorized_keys,
                    )?;
                    fs::write(
                        dev_dir.join("etc/ssh/principals/root"),
                        &art.ssh_authorized_principals,
                    )?;
                    if let Some(ca) = &art.ssh_user_ca {
                        fs::write(dev_dir.join("etc/ssh/libreufi_user_ca.pub"), format!("{ca}\n"))?;
                    }
                    for (fname, content) in &art.hostapd_confs {
                        fs::write(dev_dir.join("etc/hostapd").join(fname), content)?;
                    }
                    if let Some(nft) = &art.nftables_gateway {
                        fs::create_dir_all(dev_dir.join("etc/nftables.d"))?;
                        fs::write(dev_dir.join("etc/nftables.d/libreufi-gateway.nft"), nft)?;
                    }
                }
                entries.insert(
                    dname,
                    json!({ "config": cfg, "artifacts": art }),
                );
            }
            if cli.json || out_dir.is_none() {
                println!("{}", serde_json::to_string_pretty(&Value::Object(entries))?);
            } else {
                println!(
                    "Compiled {} device(s) into {}",
                    entries.len(),
                    out_dir.unwrap().display()
                );
            }
        }
        Commands::Discover { timeout, target } => {
            let devs = probe_lan_devices(Duration::from_secs(timeout), target).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&json!({ "devices": devs }))?);
            } else if devs.is_empty() {
                println!("No UniFi or libreUFI devices responded.");
            } else {
                for d in devs {
                    println!(
                        "{}  {}  {}  libreufi={}",
                        d.mac.unwrap_or_else(|| "?".into()),
                        d.source_ip,
                        d.model.unwrap_or_else(|| "?".into()),
                        d.libreufi.is_some()
                    );
                }
            }
        }
        Commands::Status {
            file,
            host,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let mut results = Vec::new();
            if let Some(h) = host {
                let res = ssh_rpc_call(&ssh_user, &h, ssh_port, &ssh_opt, "get_status", json!({})).await?;
                results.push(json!({ "host": h, "status": res }));
            } else if let Some(p) = file {
                let site = load_site(&p)?;
                for (name, dev) in &site.devices {
                    let res = ssh_rpc_call(&dev.ssh_user, &dev.host, dev.ssh_port, &ssh_opt, "get_status", json!({})).await;
                    results.push(match res {
                        Ok(s) => json!({ "device": name, "online": true, "status": s }),
                        Err(e) => json!({ "device": name, "online": false, "error": e.to_string() }),
                    });
                }
            } else {
                bail!("provide either --file or --host");
            }
            println!("{}", serde_json::to_string_pretty(&json!({ "devices": results }))?);
        }
        Commands::Clients {
            file,
            host,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let mut results = Vec::new();
            if let Some(h) = host {
                let res = ssh_rpc_call(&ssh_user, &h, ssh_port, &ssh_opt, "get_clients", json!({})).await?;
                results.push(json!({ "host": h, "clients": res.get("clients") }));
            } else if let Some(p) = file {
                let site = load_site(&p)?;
                for (name, dev) in &site.devices {
                    let res = ssh_rpc_call(&dev.ssh_user, &dev.host, dev.ssh_port, &ssh_opt, "get_clients", json!({})).await;
                    results.push(match res {
                        Ok(s) => json!({ "device": name, "clients": s.get("clients") }),
                        Err(e) => json!({ "device": name, "error": e.to_string() }),
                    });
                }
            } else {
                bail!("provide either --file or --host");
            }
            println!("{}", serde_json::to_string_pretty(&json!({ "fleet_clients": results }))?);
        }
        Commands::Diagnose {
            file,
            device,
            host,
            stock_ssh,
            ssh_port,
            ssh_user,
            ssh_opt,
            sample_secs,
            no_ping,
        } => {
            let secs = sample_secs.clamp(1, 30);
            let probe_gateway = !no_ping;
            let rpc_timeout = Duration::from_secs(secs + 20);
            if let Some(target) = stock_ssh {
                let rep = diagnose_stock_unifi_ssh(&target, ssh_port, &ssh_opt, secs, probe_gateway).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    print_rf_report_human(&rep);
                }
            } else if let Some(h) = host {
                let res = ssh_rpc_call_with_timeout(
                    &ssh_user,
                    &h,
                    ssh_port,
                    &ssh_opt,
                    "diagnose_rf",
                    json!({ "sample_secs": secs, "probe_gateway": probe_gateway }),
                    rpc_timeout,
                )
                .await?;
                let rep: RfDiagnosticsReport = serde_json::from_value(res)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    print_rf_report_human(&rep);
                }
            } else if let Some(p) = file {
                let site = load_site(&p)?;
                let mut reports = Vec::new();
                for (name, dev) in &site.devices {
                    if let Some(f) = &device {
                        if name != f {
                            continue;
                        }
                    }
                    let res = ssh_rpc_call_with_timeout(
                        &dev.ssh_user,
                        &dev.host,
                        dev.ssh_port,
                        &ssh_opt,
                        "diagnose_rf",
                        json!({ "sample_secs": secs, "probe_gateway": probe_gateway }),
                        rpc_timeout,
                    )
                    .await;
                    match res {
                        Ok(val) => {
                            let rep: RfDiagnosticsReport = serde_json::from_value(val)?;
                            if !cli.json {
                                print_rf_report_human(&rep);
                            }
                            reports.push(json!({ "device": name, "online": true, "report": rep }));
                        }
                        Err(e) => {
                            if !cli.json {
                                println!("{name}: offline ({e})");
                            }
                            reports.push(json!({ "device": name, "online": false, "error": e.to_string() }));
                        }
                    }
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "reports": reports }))?);
                }
            } else {
                bail!("provide --host, --file, or --stock-ssh");
            }
        }
        Commands::TuneAirtime {
            host,
            ssh_port,
            ssh_user,
            ssh_opt,
            band,
            aql_threshold_us,
            txq_limit_pkts,
            txq_memory_limit_bytes,
            rts_threshold,
            clear_rts,
            ani_enable,
            ppe_bridge_offload,
        } => {
            let req = RadioTuneRequest {
                band,
                rts_threshold,
                clear_rts,
                aql_threshold_us,
                txq_limit_pkts,
                txq_memory_limit_bytes,
                ani_enable,
                ppe_bridge_offload,
                station_airtime_weight: None,
            };
            let res = ssh_rpc_call(
                &ssh_user,
                &host,
                ssh_port,
                &ssh_opt,
                "tune_radio_runtime",
                serde_json::to_value(req)?,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::LocateClient {
            file,
            hosts,
            client_mac,
            client_ip,
            arp_ssh,
            show_mac,
            watch,
            count,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            if let Some(interval_s) = watch {
                let iters = count.max(1);
                let mut reports = Vec::new();
                for idx in 0..iters {
                    let rep = rf_ops::locate_client(
                        &host_list,
                        &ssh_user,
                        ssh_port,
                        &ssh_opt,
                        client_mac.as_deref(),
                        client_ip.as_deref(),
                        arp_ssh.as_deref(),
                        show_mac,
                    )
                    .await?;
                    if !cli.json {
                        print!("[{}/{}] ", idx + 1, iters);
                        rf_ops::print_client_location_human(&rep);
                    }
                    reports.push(rep);
                    if idx + 1 < iters {
                        tokio::time::sleep(Duration::from_secs(interval_s.max(1))).await;
                    }
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&json!({ "samples": reports }))?);
                }
            } else {
                let rep = rf_ops::locate_client(
                    &host_list,
                    &ssh_user,
                    ssh_port,
                    &ssh_opt,
                    client_mac.as_deref(),
                    client_ip.as_deref(),
                    arp_ssh.as_deref(),
                    show_mac,
                )
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    rf_ops::print_client_location_human(&rep);
                }
            }
        }
        Commands::RoamSync {
            file,
            hosts,
            include_entries,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let rep = roam_ops::roam_sync(&host_list, &ssh_user, ssh_port, &ssh_opt, include_entries).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                roam_ops::print_roam_sync_human(&rep);
            }
        }
        Commands::RoamAudit {
            file,
            hosts,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let rep = roam_ops::roam_audit(&host_list, &ssh_user, ssh_port, &ssh_opt).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                roam_ops::print_roam_audit_human(&rep);
            }
        }
        Commands::SteerClient {
            file,
            hosts,
            client_mac,
            client_ip,
            arp_ssh,
            show_mac,
            target_host,
            target_band,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let rep = roam_ops::steer_client(
                &host_list,
                &ssh_user,
                ssh_port,
                &ssh_opt,
                client_mac.as_deref(),
                client_ip.as_deref(),
                arp_ssh.as_deref(),
                show_mac,
                target_host.as_deref(),
                target_band.as_deref(),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::RoamOptimize {
            file,
            hosts,
            client_mac,
            client_ip,
            arp_ssh,
            show_mac,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let rep = roam_ops::roam_optimize(
                &host_list,
                &ssh_user,
                ssh_port,
                &ssh_opt,
                client_mac.as_deref(),
                client_ip.as_deref(),
                arp_ssh.as_deref(),
                show_mac,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::RoamTest {
            file,
            hosts,
            client_mac,
            client_ip,
            arp_ssh,
            show_mac,
            target_host,
            target_band,
            ping_target,
            timeout_secs,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let rep = roam_ops::roam_test(
                &host_list,
                &ssh_user,
                ssh_port,
                &ssh_opt,
                client_mac.as_deref(),
                client_ip.as_deref(),
                arp_ssh.as_deref(),
                show_mac,
                target_host.as_deref(),
                &target_band,
                ping_target.as_deref(),
                timeout_secs,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                roam_ops::print_roam_test_human(&rep);
            }
        }
        Commands::Upgrade {
            model,
            bundle,
            host,
            user,
            switch_slot,
            sync_backup_slot,
            restore_stock,
            execute,
        } => {
            let script = Path::new("scripts/flash-ap.sh");
            if !script.exists() {
                bail!("scripts/flash-ap.sh not found in current working directory");
            }
            let mut cmd = Command::new(script);
            cmd.args(["--model", &model, "--host", &host, "--user", &user])
                .arg("--bundle")
                .arg(&bundle);
            if let Some(s) = switch_slot {
                cmd.args(["--switch-slot", &s]);
            }
            if sync_backup_slot {
                cmd.arg("--sync-backup-slot");
            }
            if let Some(rs) = restore_stock {
                cmd.arg("--restore-stock").arg(rs);
            }
            if execute {
                cmd.arg("--execute");
            }
            let status = cmd.status().await.context("run scripts/flash-ap.sh")?;
            if !status.success() {
                bail!("upgrade command failed (exit={status})");
            }
        }
        Commands::Bench {
            file,
            hosts,
            client_mac,
            client_ip,
            arp_ssh,
            show_mac,
            lan_url,
            lan_server_ssh,
            lan_bind_ip,
            lan_port,
            lan_megabytes,
            ping_target,
            internet_url,
            no_internet,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let host_list = resolve_host_list(file.as_deref(), hosts.as_deref())?;
            let inet = (!no_internet).then_some(internet_url.as_str());
            let rep = rf_ops::run_bench(
                &host_list,
                &ssh_user,
                ssh_port,
                &ssh_opt,
                client_mac.as_deref(),
                client_ip.as_deref(),
                arp_ssh.as_deref(),
                show_mac,
                lan_url.as_deref(),
                lan_server_ssh.as_deref(),
                lan_bind_ip.as_deref(),
                lan_port,
                lan_megabytes,
                ping_target.as_deref(),
                inet,
            )
            .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                rf_ops::print_bench_human(&rep);
            }
        }
        Commands::MeshSwitchChannel {
            root_host,
            child_host,
            channel,
            width,
            gateway_ip,
            rollback_secs,
            ssh_port,
            ssh_user,
            ssh_opt,
        } => {
            let rep = rf_ops::mesh_switch_channel(
                &root_host,
                &child_host,
                &ssh_user,
                ssh_port,
                &ssh_opt,
                channel,
                width,
                &gateway_ip,
                rollback_secs,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::Topology { file } => {
            let site = load_site(&file)?;
            let topo = json!({
                "site": site.site.name,
                "networks": site.networks,
                "wlans": site.wlans.keys().collect::<Vec<_>>(),
                "devices": site.devices.iter().map(|(n, d)| json!({
                    "name": n,
                    "role": d.role,
                    "model": d.model,
                    "host": d.host,
                    "authority": d.authority.as_str(),
                })).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&topo)?);
        }
        Commands::Diff {
            file,
            device,
            ssh_opt,
        } => {
            let site = load_site(&file)?;
            let compiled = compile_all_devices(&site, false)?;
            let mut diffs = Vec::new();
            for (name, cfg) in compiled {
                if let Some(f) = &device {
                    if &name != f {
                        continue;
                    }
                }
                let dev = &site.devices[&name];
                let res = ssh_rpc_call(
                    &dev.ssh_user,
                    &dev.host,
                    dev.ssh_port,
                    &ssh_opt,
                    "diff_config",
                    json!({ "config": cfg }),
                )
                .await?;
                diffs.push(json!({ "device": name, "diff": res }));
            }
            println!("{}", serde_json::to_string_pretty(&json!({ "diffs": diffs }))?);
        }
        Commands::Apply {
            file,
            device,
            confirm,
            ssh_opt,
        } => {
            let site = load_site(&file)?;
            let report = apply_site(&site, device.as_deref(), confirm, &ssh_opt).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Wlan { action } => match action {
            WlanCmd::Set {
                file,
                name,
                ssid,
                network,
                security,
                passphrase,
                secret_ref,
                bands,
            } => {
                let mut site = load_site(&file)?;
                site.wlans.insert(
                    name.clone(),
                    WlanDef {
                        ssid,
                        network,
                        security: parse_security(&security)?,
                        passphrase,
                        secret_ref,
                        radius_server: None,
                        radius_port: None,
                        radius_secret: None,
                        bands: parse_bands(&bands)?,
                        hidden: false,
                        fast_roaming_80211r: true,
                        bss_transition_80211v: true,
                        rrm_80211k: true,
                        pmf: Default::default(),
                        multicast_to_unicast: true,
                        isolate_clients: false,
                        dtim_period: None,
                        mld_id: None,
                    },
                );
                libreufi_schema::validate_site(&site)?;
                fs::write(&file, toml::to_string_pretty(&site)?)?;
                println!("{}", serde_json::to_string_pretty(&json!({ "updated_wlan": name }))?);
            }
            WlanCmd::Rm { file, name } => {
                let mut site = load_site(&file)?;
                let removed = site.wlans.remove(&name).is_some();
                fs::write(&file, toml::to_string_pretty(&site)?)?;
                println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed, "wlan": name }))?);
            }
        },
        Commands::UbootRekey {
            input,
            pubkey,
            output,
            key_node,
        } => {
            let uboot = fs::read(&input)?;
            let pk = fs::read(&pubkey)?;
            let (patched, report) =
                rekey_ipq53xx_uboot_filtered(&uboot, &pk, key_node.as_deref())?;
            fs::write(&output, patched)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Models { role, tier } => {
            let tier_label = |t: SupportTier| match t {
                SupportTier::Tier1HardwareVerified => "tier1_hardware_verified",
                SupportTier::Tier1BuildVerified => "tier1_build_verified",
                SupportTier::Tier2Candidate => "tier2_candidate",
            };
            let track_label = |t: BuildTrack| match t {
                BuildTrack::OpenwrtSysupgrade => "openwrt-sysupgrade",
                BuildTrack::VendorFitDeunified => "vendor-fit-deunified",
            };
            let filtered: Vec<_> = ALL_MODELS
                .iter()
                .filter(|m| {
                    role.as_deref()
                        .map(|r| m.role.eq_ignore_ascii_case(r))
                        .unwrap_or(true)
                })
                .filter(|m| {
                    tier.as_deref()
                        .map(|t| tier_label(m.tier).eq_ignore_ascii_case(t))
                        .unwrap_or(true)
                })
                .collect();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&filtered)?);
            } else {
                println!(
                    "{:<16} {:<8} {:<16} {:<22} {:<20} {}",
                    "SLUG", "ROLE", "SYSIDS", "SOC", "TRACK", "TIER"
                );
                for m in filtered {
                    let ids = m
                        .systemids
                        .iter()
                        .map(|id| format!("0x{id:04x}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    println!(
                        "{:<16} {:<8} {:<16} {:<22} {:<20} {}",
                        m.slug,
                        m.role,
                        ids,
                        m.soc,
                        track_label(m.build_track),
                        tier_label(m.tier)
                    );
                }
            }
        }
        Commands::InspectFirmware { input } => {
            let data =
                fs::read(&input).with_context(|| format!("read {}", input.display()))?;
            let report = inspect_firmware_blob(&data).map_err(|e| anyhow::anyhow!(e))?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Format:  {}", report.format);
                println!("Size:    {} bytes", report.size_bytes);
                println!("SHA-256: {}", report.sha256);
                if let Some(ver) = &report.version_string {
                    println!("Version: {ver}");
                }
                if let Some(unsigned) = report.uboot_unsigned_mbn_v6 {
                    println!("U-Boot MBN-v6 unsigned: {unsigned}");
                }
                if !report.chunks.is_empty() {
                    println!("Chunks:");
                    for c in &report.chunks {
                        println!(
                            "  {} {:<12} offset=0x{:x} data={} part={}",
                            c.tag, c.name, c.offset, c.data_size, c.part_size
                        );
                    }
                }
                if !report.tar_members.is_empty() {
                    println!("Tar members:");
                    for t in &report.tar_members {
                        println!("  {} ({} bytes)", t.name, t.size);
                    }
                }
                if let Some(fit) = &report.fit {
                    println!(
                        "FIT: total={} bytes arch={} images=[{}] configs=[{}]",
                        fit.total_size,
                        fit.kernel_arch.as_deref().unwrap_or("unknown"),
                        fit.images.join(", "),
                        fit.configurations.join(", ")
                    );
                    if !fit.fdt_models.is_empty() {
                        println!("FDT models:");
                        for fm in &fit.fdt_models {
                            println!(
                                "  {} ({}) -> {}",
                                fm.node,
                                fm.systemid_hex,
                                fm.matched_slug.as_deref().unwrap_or("unregistered")
                            );
                        }
                    }
                }
                if let Some(fwx) = &report.fwx0 {
                    println!(
                        "FWx0: crc_valid={} type={} size={} squashfs_offset={:?} squashfs_bytes_used={:?}",
                        fwx.crc_valid,
                        fwx.trailer_type,
                        fwx.trailer_size,
                        fwx.squashfs_offset,
                        fwx.squashfs_bytes_used
                    );
                    if let Some(meta) = &fwx.metadata_json {
                        println!("FWx0 metadata: {meta}");
                    }
                }
            }
        }
        Commands::Mcp { file } => mcp::run_mcp_stdio(file).await?,
        Commands::Serve {
            bind,
            file,
            state_dir,
        } => serve::run_serve(&bind, file, state_dir).await?,
    }
    Ok(())
}

use anyhow::{bail, Context, Result};
use libreufi_hw::qsdk::fiveg_eht_params;
use libreufi_hw::{parse_ping_output, GatewayLatencyStats};
use serde::{Deserialize, Serialize};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::task::JoinSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientLocationReport {
    pub phase: String,
    pub found: bool,
    pub client_mac: String,
    pub ap_host: Option<String>,
    pub vap: Option<String>,
    pub ssid: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u16>,
    pub width_mhz: Option<u16>,
    pub signal_dbm: Option<i16>,
    pub tx_bitrate_mbps: Option<f32>,
    pub rx_bitrate_mbps: Option<f32>,
    pub tx_packets: Option<u64>,
    pub tx_retries: Option<u64>,
    pub tx_failed: Option<u64>,
    pub phymode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThroughputStats {
    pub label: String,
    pub megabytes: f32,
    pub elapsed_secs: f32,
    pub avg_mbps: f32,
    pub p10_mbps: f32,
    pub min_mbps: f32,
    pub max_mbps: f32,
    pub cv_pct: f32,
    pub samples_mbps: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshLinkSnapshot {
    pub ap_host: String,
    pub role: String,
    pub ifname: String,
    pub channel: Option<u16>,
    pub tx_rate_mbps: Option<String>,
    pub rx_rate_mbps: Option<String>,
    pub rssi_dbm: Option<i16>,
    pub snr_db: Option<i16>,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfBenchmarkReport {
    pub client_before: ClientLocationReport,
    pub client_mid: Option<ClientLocationReport>,
    pub client_after: ClientLocationReport,
    pub roamed: bool,
    pub delta_tx_packets: Option<u64>,
    pub delta_tx_retries: Option<u64>,
    pub retry_pct: Option<f32>,
    pub delta_tx_failed: Option<u64>,
    pub lan_throughput: Option<ThroughputStats>,
    pub internet_throughput: Option<ThroughputStats>,
    pub ping_idle: Option<GatewayLatencyStats>,
    pub ping_loaded: Option<GatewayLatencyStats>,
    pub mesh_links_after: Vec<MeshLinkSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshChannelSwitchReport {
    pub success: bool,
    pub rolled_back: bool,
    pub root_host: String,
    pub child_host: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub seg0_idx: u16,
    pub elapsed_secs: u64,
    pub root_txpower_dbm: Option<String>,
    pub child_uplink_rssi_dbm: Option<i16>,
    pub child_uplink_snr_db: Option<i16>,
    pub detail: String,
}

fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

pub fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .context("LAN URL must start with http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().with_context(|| format!("invalid port in {url}"))?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), 80u16)
    };
    if host.is_empty() {
        bail!("empty host in URL {url}");
    }
    Ok((host, port, path.to_string()))
}

pub fn compute_throughput_stats(
    label: &str,
    total_bytes: u64,
    elapsed_secs: f64,
    samples: Vec<f32>,
) -> ThroughputStats {
    let avg_mbps = if elapsed_secs > 0.0 {
        (total_bytes as f64 * 8.0 / elapsed_secs / 1_000_000.0) as f32
    } else {
        0.0
    };
    let (p10, min_v, max_v, cv) = if samples.is_empty() {
        (avg_mbps, avg_mbps, avg_mbps, 0.0)
    } else {
        let mut sorted = samples.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mean = sorted.iter().copied().sum::<f32>() / sorted.len() as f32;
        let var = sorted
            .iter()
            .map(|x| {
                let d = x - mean;
                d * d
            })
            .sum::<f32>()
            / sorted.len() as f32;
        let cv = if mean > 0.0 {
            var.sqrt() / mean * 100.0
        } else {
            0.0
        };
        let p10_idx = (((sorted.len() - 1) as f32) * 0.10).round() as usize;
        (
            sorted[p10_idx.min(sorted.len() - 1)],
            sorted[0],
            sorted[sorted.len() - 1],
            cv,
        )
    };
    ThroughputStats {
        label: label.to_string(),
        megabytes: round1(total_bytes as f32 / 1_000_000.0),
        elapsed_secs: round2(elapsed_secs as f32),
        avg_mbps: round1(avg_mbps),
        p10_mbps: round1(p10),
        min_mbps: round1(min_v),
        max_mbps: round1(max_v),
        cv_pct: round1(cv),
        samples_mbps: samples.into_iter().map(round1).collect(),
    }
}

fn ssh_base_cmd(
    user: Option<&str>,
    host: &str,
    port: u16,
    extra_opts: &[String],
) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.arg("-o")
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
    let target = match user {
        Some(u) if !host.contains('@') => format!("{u}@{host}"),
        _ => host.to_string(),
    };
    cmd.arg(target);
    cmd
}

async fn detect_local_ip() -> Option<String> {
    if let Ok(out) = Command::new("ipconfig").args(["getifaddr", "en0"]).output().await {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !s.is_empty() {
            return Some(s);
        }
    }
    if let Ok(out) = Command::new("ip").args(["-4", "route", "get", "1.1.1.1"]).output().await {
        let s = String::from_utf8_lossy(&out.stdout);
        let toks: Vec<&str> = s.split_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "src" {
                return Some(w[1].to_string());
            }
        }
    }
    None
}

pub(crate) async fn resolve_client_mac(
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    extra_opts: &[String],
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
) -> Result<String> {
    if let Some(m) = client_mac {
        let norm = m.trim().to_ascii_lowercase();
        if norm.split(':').count() == 6 {
            return Ok(norm);
        }
        bail!("invalid --client-mac format");
    }
    let ip = match client_ip {
        Some(s) => s.trim().to_string(),
        None => detect_local_ip()
            .await
            .context("could not detect local IP; pass --client-ip or --client-mac")?,
    };
    if let Some(gw_ssh) = arp_ssh {
        let mut cmd = ssh_base_cmd(None, gw_ssh, 22, extra_opts);
        cmd.arg(format!("ip neigh show '{ip}' 2>/dev/null | awk '{{print tolower($5)}}' | head -n 1"));
        if let Ok(out) = tokio::time::timeout(Duration::from_secs(6), cmd.output()).await {
            if let Ok(o) = out {
                let mac = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if mac.split(':').count() == 6 {
                    return Ok(mac);
                }
            }
        }
    }
    // Fallback: query ARP tables on the APs themselves.
    for h in hosts {
        let mut cmd = ssh_base_cmd(Some(ssh_user), h, ssh_port, extra_opts);
        cmd.arg(format!(
            "awk -v ip='{ip}' '$1==ip && $4 ~ /:/ {{print tolower($4); exit}}' /proc/net/arp 2>/dev/null || true"
        ));
        if let Ok(Ok(o)) = tokio::time::timeout(Duration::from_secs(4), cmd.output()).await {
            let mac = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if mac.split(':').count() == 6 && mac != "00:00:00:00:00:00" {
                return Ok(mac);
            }
        }
    }
    bail!("could not resolve client MAC for IP {ip}; pass --arp-ssh <gateway> or --client-mac")
}

fn channel_to_band(ch: Option<u16>, freq_mhz: Option<u16>) -> Option<String> {
    if let Some(f) = freq_mhz {
        if f >= 5925 {
            return Some("6g".to_string());
        } else if f >= 4900 {
            return Some("5g".to_string());
        } else if f >= 2400 {
            return Some("2g".to_string());
        }
    }
    ch.map(|c| {
        if c <= 14 {
            "2g".to_string()
        } else {
            "5g".to_string()
        }
    })
}

fn not_found_report(phase: &str, display_mac: &str) -> ClientLocationReport {
    ClientLocationReport {
        phase: phase.to_string(),
        found: false,
        client_mac: display_mac.to_string(),
        ap_host: None,
        vap: None,
        ssid: None,
        band: None,
        channel: None,
        width_mhz: None,
        signal_dbm: None,
        tx_bitrate_mbps: None,
        rx_bitrate_mbps: None,
        tx_packets: None,
        tx_retries: None,
        tx_failed: None,
        phymode: None,
    }
}

pub(crate) async fn locate_client_by_mac(
    phase: &str,
    mac: &str,
    show_mac: bool,
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
) -> ClientLocationReport {
    let display_mac = if show_mac {
        mac.to_string()
    } else {
        "<redacted-mac>".to_string()
    };
    let script = format!(
        r#"for dev in $(ls /sys/class/net 2>/dev/null); do
  case "$dev" in wifi*ap*|phy*ap*) ;; *) continue ;; esac
  st=$(iw dev "$dev" station get '{mac}' 2>/dev/null || true)
  echo "$st" | grep -q '^Station ' || continue
  info=$(iw dev "$dev" info 2>/dev/null || true)
  ssid=$(echo "$info" | awk '/ssid/{{$1=""; sub(/^ /,""); print; exit}}')
  ch=$(echo "$info" | awk '/channel/{{print $2; exit}}')
  freq=$(echo "$info" | awk '/channel/{{gsub(/\(/,"",$3); print $3; exit}}')
  width=$(echo "$info" | awk '/width:/{{for(i=1;i<=NF;i++) if($i=="width:") print $(i+1); exit}}')
  sig=$(echo "$st" | awk '/signal:/{{print $2; exit}}')
  txr=$(echo "$st" | awk '/tx bitrate:/{{print $3; exit}}')
  rxr=$(echo "$st" | awk '/rx bitrate:/{{print $3; exit}}')
  txp=$(echo "$st" | awk '/tx packets:/{{print $3; exit}}')
  ret=$(echo "$st" | awk '/tx retries:/{{print $3; exit}}')
  fail=$(echo "$st" | awk '/tx failed:/{{print $3; exit}}')
  mode=""
  if command -v wlanconfig >/dev/null 2>&1; then
    mode=$(wlanconfig "$dev" list 2>/dev/null | awk 'tolower($1)=="{mac}"{{for(i=1;i<=NF;i++) if($i~/^IEEE80211_MODE_/) print $i; exit}}')
  fi
  echo "FOUND=1"
  echo "VAP=$dev"
  echo "SSID=$ssid"
  echo "CH=$ch"
  echo "FREQ=$freq"
  echo "WIDTH=$width"
  echo "SIG=$sig"
  echo "TXR=$txr"
  echo "RXR=$rxr"
  echo "TXP=$txp"
  echo "RET=$ret"
  echo "FAIL=$fail"
  echo "MODE=$mode"
  exit 0
done"#
    );

    let mut set = JoinSet::new();
    for h in hosts {
        let host = h.clone();
        let user = ssh_user.to_string();
        let opts = extra_opts.to_vec();
        let scr = script.clone();
        set.spawn(async move {
            let mut cmd = ssh_base_cmd(Some(&user), &host, ssh_port, &opts);
            cmd.arg(scr);
            let out = tokio::time::timeout(Duration::from_secs(6), cmd.output()).await.ok()?.ok()?;
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            if text.contains("FOUND=1") {
                Some((host, text))
            } else {
                None
            }
        });
    }

    while let Some(res) = set.join_next().await {
        if let Ok(Some((host, text))) = res {
            let mut kv = std::collections::BTreeMap::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    kv.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            let ch = kv.get("CH").and_then(|s| s.parse::<u16>().ok());
            let freq = kv.get("FREQ").and_then(|s| s.parse::<u16>().ok());
            let width = kv.get("WIDTH").and_then(|s| s.parse::<u16>().ok());
            set.abort_all();
            return ClientLocationReport {
                phase: phase.to_string(),
                found: true,
                client_mac: display_mac,
                ap_host: Some(host),
                vap: kv.get("VAP").cloned().filter(|s| !s.is_empty()),
                ssid: kv.get("SSID").cloned().filter(|s| !s.is_empty()),
                band: channel_to_band(ch, freq),
                channel: ch,
                width_mhz: width,
                signal_dbm: kv.get("SIG").and_then(|s| s.parse::<i16>().ok()),
                tx_bitrate_mbps: kv.get("TXR").and_then(|s| s.parse::<f32>().ok()),
                rx_bitrate_mbps: kv.get("RXR").and_then(|s| s.parse::<f32>().ok()),
                tx_packets: kv.get("TXP").and_then(|s| s.parse::<u64>().ok()),
                tx_retries: kv.get("RET").and_then(|s| s.parse::<u64>().ok()),
                tx_failed: kv.get("FAIL").and_then(|s| s.parse::<u64>().ok()),
                phymode: kv.get("MODE").cloned().filter(|s| !s.is_empty()),
            };
        }
    }
    not_found_report(phase, &display_mac)
}

#[allow(clippy::too_many_arguments)]
pub async fn locate_client(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    show_mac: bool,
) -> Result<ClientLocationReport> {
    let mac = resolve_client_mac(
        client_mac,
        client_ip,
        arp_ssh,
        extra_opts,
        hosts,
        ssh_user,
        ssh_port,
    )
    .await?;
    Ok(locate_client_by_mac("now", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await)
}

async fn start_ephemeral_lan_server(
    lan_ssh: &str,
    bind_ip: &str,
    port: u16,
    megabytes: u64,
    extra_opts: &[String],
) -> Result<(String, String)> {
    let bytes = megabytes.saturating_mul(1_000_000).max(1_000_000);
    let pid_file = format!("/tmp/libreufi-bench-{port}.pid");
    let py = format!(
        "import http.server, socketserver; CHUNK=b\"\\x55\"*(256*1024); SIZE={bytes}; \
         H=type(\"H\",(http.server.BaseHTTPRequestHandler,),{{\
           \"do_GET\":lambda s:(s.send_response(200),s.send_header(\"Content-Length\",str(SIZE)),s.end_headers(),\
             [(s.wfile.write(CHUNK[:min(SIZE-i,len(CHUNK))])) for i in range(0,SIZE,len(CHUNK))]) if s.path==\"/bench\" else (s.send_response(404),s.end_headers()),\
           \"log_message\":lambda *a:None\
         }}); \
         S=type(\"S\",(socketserver.ThreadingMixIn,http.server.HTTPServer),{{\"allow_reuse_address\":True,\"daemon_threads\":True}}); \
         S((\"{bind_ip}\",{port}),H).serve_forever()"
    );
    let remote_cmd = format!(
        "if [ -f {pid_file} ]; then kill $(cat {pid_file}) 2>/dev/null || true; fi; \
         nohup timeout 120 python3 -c '{py}' >/dev/null 2>&1 </dev/null & \
         echo $! > {pid_file}; sleep 0.4; cat {pid_file}"
    );
    let mut cmd = ssh_base_cmd(None, lan_ssh, 22, extra_opts);
    cmd.arg(remote_cmd);
    let out = cmd.output().await.context("start ephemeral LAN HTTP streamer")?;
    if !out.status.success() {
        bail!(
            "failed to start LAN streamer on {lan_ssh}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok((format!("http://{bind_ip}:{port}/bench"), pid_file))
}

async fn stop_ephemeral_lan_server(lan_ssh: &str, pid_file: &str, extra_opts: &[String]) {
    let mut cmd = ssh_base_cmd(None, lan_ssh, 22, extra_opts);
    cmd.arg(format!(
        "if [ -f {pid_file} ]; then kill $(cat {pid_file}) 2>/dev/null || true; pkill -P $(cat {pid_file}) 2>/dev/null || true; rm -f -- {pid_file}; fi"
    ));
    let _ = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await;
}

async fn download_http_in_memory(
    url: &str,
    label: &str,
    mid_task_trigger: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<ThroughputStats> {
    let (host, port, path) = parse_http_url(url)?;
    let mut stream = tokio::time::timeout(
        Duration::from_secs(8),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("LAN HTTP connect timeout")??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: libreUFI-cli/0.1\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let mut header_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let body_start;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("LAN HTTP closed before headers");
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&header_buf[..pos]);
            let status_line = hdr.lines().next().unwrap_or("");
            if !status_line.contains(" 200 ") {
                bail!("unexpected LAN HTTP status: {status_line}");
            }
            body_start = pos + 4;
            break;
        }
        if header_buf.len() > 16_384 {
            bail!("LAN HTTP headers too large");
        }
    }

    let t0 = Instant::now();
    let mut last_t = t0;
    let mut last_b = 0u64;
    let mut total_b = (header_buf.len() - body_start) as u64;
    let mut samples = Vec::new();
    let mut mid_tx = mid_task_trigger;
    let mut buf = vec![0u8; 262_144];

    loop {
        let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut buf))
            .await
            .context("LAN HTTP read timeout")??;
        if n == 0 {
            break;
        }
        total_b += n as u64;
        let now = Instant::now();
        if mid_tx.is_some() && now.duration_since(t0) >= Duration::from_secs(2) {
            if let Some(tx) = mid_tx.take() {
                let _ = tx.send(());
            }
        }
        let dt = now.duration_since(last_t).as_secs_f64();
        if dt >= 1.0 {
            let mbps = (total_b - last_b) as f64 * 8.0 / dt / 1_000_000.0;
            samples.push(mbps as f32);
            last_t = now;
            last_b = total_b;
        }
    }
    let elapsed = t0.elapsed().as_secs_f64();
    Ok(compute_throughput_stats(label, total_b, elapsed, samples))
}

async fn download_internet_curl_pipe(url: &str, label: &str) -> Result<ThroughputStats> {
    let mut child = Command::new("curl")
        .args(["-sS", "-L", "--max-time", "45", "-A", "curl/8.7.1", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn curl for internet throughput test")?;
    let mut stdout = child.stdout.take().context("missing curl stdout")?;
    let mut buf = vec![0u8; 262_144];
    let t0 = Instant::now();
    let mut last_t = t0;
    let mut last_b = 0u64;
    let mut total_b = 0u64;
    let mut samples = Vec::new();
    loop {
        let n = stdout.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total_b += n as u64;
        let now = Instant::now();
        let dt = now.duration_since(last_t).as_secs_f64();
        if dt >= 1.0 {
            let mbps = (total_b - last_b) as f64 * 8.0 / dt / 1_000_000.0;
            samples.push(mbps as f32);
            last_t = now;
            last_b = total_b;
        }
    }
    let status = child.wait().await?;
    if !status.success() {
        bail!("curl internet benchmark failed (exit={status})");
    }
    let elapsed = t0.elapsed().as_secs_f64();
    Ok(compute_throughput_stats(label, total_b, elapsed, samples))
}

async fn snapshot_mesh_links(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
) -> Vec<MeshLinkSnapshot> {
    let mut set = JoinSet::new();
    let script = r#"
for dev in vwiresta0 vwireap0; do
  [ -d "/sys/class/net/$dev" ] || continue
  command -v wlanconfig >/dev/null 2>&1 || continue
  wlanconfig "$dev" list 2>/dev/null | awk -v dev="$dev" '
    /^[0-9a-fA-F:]{17}/ {
      if (in_sta) { print "END" }
      in_sta=1
      role=(dev=="vwiresta0" ? "uplink" : "downlink")
      mode=""
      for (i=1;i<=NF;i++) if ($i ~ /^IEEE80211_MODE_/) mode=$i
      print "BEGIN|" role "|" dev "|" $3 "|" $4 "|" $5 "|" $6 "|" mode
    }
    /SNR[[:space:]]*:/ && in_sta {
      for (i=1;i<=NF;i++) if ($i ~ /^-?[0-9]+$/) { print "SNR|" $i; break }
    }
    END { if (in_sta) print "END" }
  '
done
"#;
    for h in hosts {
        let host = h.clone();
        let user = ssh_user.to_string();
        let opts = extra_opts.to_vec();
        set.spawn(async move {
            let mut cmd = ssh_base_cmd(Some(&user), &host, ssh_port, &opts);
            cmd.arg(script);
            let out = tokio::time::timeout(Duration::from_secs(6), cmd.output()).await.ok()?.ok()?;
            Some((host, String::from_utf8_lossy(&out.stdout).to_string()))
        });
    }
    let mut snaps = Vec::new();
    while let Some(Ok(Some((host, text)))) = set.join_next().await {
        let mut cur: Option<MeshLinkSnapshot> = None;
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("BEGIN|") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() >= 7 {
                    cur = Some(MeshLinkSnapshot {
                        ap_host: host.clone(),
                        role: parts[0].to_string(),
                        ifname: parts[1].to_string(),
                        channel: parts[2].parse::<u16>().ok(),
                        tx_rate_mbps: Some(parts[3].to_string()),
                        rx_rate_mbps: Some(parts[4].to_string()),
                        rssi_dbm: parts[5].parse::<i16>().ok(),
                        snr_db: None,
                        mode: (!parts[6].is_empty()).then(|| parts[6].to_string()),
                    });
                }
            } else if let Some(s) = t.strip_prefix("SNR|") {
                if let Some(c) = &mut cur {
                    c.snr_db = s.parse::<i16>().ok();
                }
            } else if t == "END" {
                if let Some(c) = cur.take() {
                    snaps.push(c);
                }
            }
        }
    }
    snaps.sort_by(|a, b| (a.ap_host.as_str(), a.ifname.as_str()).cmp(&(b.ap_host.as_str(), b.ifname.as_str())));
    snaps
}

#[allow(clippy::too_many_arguments)]
pub async fn run_bench(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    show_mac: bool,
    lan_url: Option<&str>,
    lan_server_ssh: Option<&str>,
    lan_bind_ip: Option<&str>,
    lan_port: u16,
    lan_megabytes: u64,
    ping_target: Option<&str>,
    internet_url: Option<&str>,
) -> Result<RfBenchmarkReport> {
    let mac = resolve_client_mac(
        client_mac,
        client_ip,
        arp_ssh,
        extra_opts,
        hosts,
        ssh_user,
        ssh_port,
    )
    .await?;

    let client_before =
        locate_client_by_mac("before", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;

    let ping_ip = ping_target
        .map(|s| s.to_string())
        .or_else(|| lan_bind_ip.map(|s| s.to_string()))
        .or_else(|| lan_url.and_then(|u| parse_http_url(u).ok().map(|(h, _, _)| h)));

    let ping_idle = if let Some(ref target) = ping_ip {
        let out = Command::new("ping")
            .args(["-c", "20", "-i", "0.2", target])
            .output()
            .await
            .ok();
        out.and_then(|o| parse_ping_output(target, &String::from_utf8_lossy(&o.stdout)))
    } else {
        None
    };

    let mut ephemeral: Option<(String, String)> = None;
    let active_lan_url = if let Some(u) = lan_url {
        Some(u.to_string())
    } else if let (Some(ssh_host), Some(bind_ip)) = (lan_server_ssh, lan_bind_ip) {
        let (u, pid_file) =
            start_ephemeral_lan_server(ssh_host, bind_ip, lan_port, lan_megabytes, extra_opts)
                .await?;
        ephemeral = Some((ssh_host.to_string(), pid_file));
        Some(u)
    } else {
        None
    };

    let mut client_mid = None;
    let mut ping_loaded = None;
    let lan_throughput = if let Some(url) = active_lan_url {
        let mut ping_child = if let Some(ref target) = ping_ip {
            Command::new("ping")
                .args(["-i", "0.2", target])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()
        } else {
            None
        };

        let (mid_tx, mid_rx) = tokio::sync::oneshot::channel::<()>();
        let mac_mid = mac.clone();
        let hosts_mid = hosts.to_vec();
        let user_mid = ssh_user.to_string();
        let opts_mid = extra_opts.to_vec();
        let mid_handle = tokio::spawn(async move {
            if mid_rx.await.is_ok() {
                Some(
                    locate_client_by_mac(
                        "mid",
                        &mac_mid,
                        show_mac,
                        &hosts_mid,
                        &user_mid,
                        ssh_port,
                        &opts_mid,
                    )
                    .await,
                )
            } else {
                None
            }
        });

        let dl_res = download_http_in_memory(&url, "LAN", Some(mid_tx)).await;

        if let Some(child) = ping_child.take() {
            if let Some(pid) = child.id() {
                let _ = Command::new("kill")
                    .args(["-INT", &pid.to_string()])
                    .status()
                    .await;
            }
            if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await {
                if let Some(ref target) = ping_ip {
                    ping_loaded = parse_ping_output(target, &String::from_utf8_lossy(&out.stdout));
                }
            }
        }
        client_mid = tokio::time::timeout(Duration::from_secs(6), mid_handle)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        Some(dl_res?)
    } else {
        None
    };

    if let Some((ssh_host, pid_file)) = ephemeral {
        stop_ephemeral_lan_server(&ssh_host, &pid_file, extra_opts).await;
    }

    let internet_throughput = match internet_url {
        Some(u) if !u.is_empty() => Some(download_internet_curl_pipe(u, "INET").await?),
        _ => None,
    };

    let client_after =
        locate_client_by_mac("after", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;

    let roamed = client_before.ap_host != client_after.ap_host
        || client_before.vap != client_after.vap
        || client_mid
            .as_ref()
            .map(|m| m.found && (m.ap_host != client_before.ap_host || m.vap != client_before.vap))
            .unwrap_or(false);

    let (delta_tx_packets, delta_tx_retries, retry_pct, delta_tx_failed) = if !roamed {
        match (
            client_before.tx_packets,
            client_after.tx_packets,
            client_before.tx_retries,
            client_after.tx_retries,
            client_before.tx_failed,
            client_after.tx_failed,
        ) {
            (Some(p0), Some(p1), Some(r0), Some(r1), f0, f1) if p1 >= p0 && r1 >= r0 => {
                let dp = p1 - p0;
                let dr = r1 - r0;
                let pct = if dp > 0 {
                    Some(round1(dr as f32 / dp as f32 * 100.0))
                } else {
                    None
                };
                let df = match (f0, f1) {
                    (Some(a), Some(b)) if b >= a => Some(b - a),
                    _ => None,
                };
                (Some(dp), Some(dr), pct, df)
            }
            _ => (None, None, None, None),
        }
    } else {
        (None, None, None, None)
    };

    let mesh_links_after = snapshot_mesh_links(hosts, ssh_user, ssh_port, extra_opts).await;

    Ok(RfBenchmarkReport {
        client_before,
        client_mid,
        client_after,
        roamed,
        delta_tx_packets,
        delta_tx_retries,
        retry_pct,
        delta_tx_failed,
        lan_throughput,
        internet_throughput,
        ping_idle,
        ping_loaded,
        mesh_links_after,
    })
}

pub fn print_client_location_human(rep: &ClientLocationReport) {
    if !rep.found {
        println!("[{}] client {} not found on queried APs", rep.phase, rep.client_mac);
        return;
    }
    println!(
        "[{}] ap={} vap={} ssid={} band={} ch={:?} width={:?}MHz rssi={:?}dBm tx={:?}Mbps rx={:?}Mbps mode={}",
        rep.phase,
        rep.ap_host.as_deref().unwrap_or("?"),
        rep.vap.as_deref().unwrap_or("?"),
        rep.ssid.as_deref().unwrap_or("?"),
        rep.band.as_deref().unwrap_or("?"),
        rep.channel,
        rep.width_mhz,
        rep.signal_dbm,
        rep.tx_bitrate_mbps,
        rep.rx_bitrate_mbps,
        rep.phymode.as_deref().unwrap_or("?")
    );
}

pub fn print_bench_human(rep: &RfBenchmarkReport) {
    print_client_location_human(&rep.client_before);
    if let Some(m) = &rep.client_mid {
        print_client_location_human(m);
    }
    print_client_location_human(&rep.client_after);
    println!(
        "roamed={} delta_tx_pkts={:?} delta_tx_retries={:?} retry_pct={:?}% delta_tx_failed={:?}",
        rep.roamed, rep.delta_tx_packets, rep.delta_tx_retries, rep.retry_pct, rep.delta_tx_failed
    );
    if let Some(t) = &rep.lan_throughput {
        println!(
            "LAN:  {:.1} MB in {:.2}s | avg={:.1} Mbps p10={:.1} min={:.1} max={:.1} CV={:.1}%",
            t.megabytes, t.elapsed_secs, t.avg_mbps, t.p10_mbps, t.min_mbps, t.max_mbps, t.cv_pct
        );
    }
    if let Some(t) = &rep.internet_throughput {
        println!(
            "INET: {:.1} MB in {:.2}s | avg={:.1} Mbps p10={:.1} min={:.1} max={:.1} CV={:.1}%",
            t.megabytes, t.elapsed_secs, t.avg_mbps, t.p10_mbps, t.min_mbps, t.max_mbps, t.cv_pct
        );
    }
    if let Some(p) = &rep.ping_idle {
        println!(
            "ping_idle ({}): n={} loss={:.1}% p50={:.2}ms p95={:.2}ms max={:.2}ms",
            p.target_ip, p.samples_received, p.loss_pct, p.p50_ms, p.p95_ms, p.max_ms
        );
    }
    if let Some(p) = &rep.ping_loaded {
        println!(
            "ping_loaded ({}): n={} loss={:.1}% p50={:.2}ms p95={:.2}ms max={:.2}ms",
            p.target_ip, p.samples_received, p.loss_pct, p.p50_ms, p.p95_ms, p.max_ms
        );
    }
    for m in &rep.mesh_links_after {
        println!(
            "mesh {} ({} {}): ch={:?} tx={:?} rx={:?} rssi={:?}dBm snr={:?}dB mode={}",
            m.ap_host,
            m.role,
            m.ifname,
            m.channel,
            m.tx_rate_mbps,
            m.rx_rate_mbps,
            m.rssi_dbm,
            m.snr_db,
            m.mode.as_deref().unwrap_or("?")
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn mesh_switch_channel(
    root_host: &str,
    child_host: &str,
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    channel: u16,
    width_mhz: u16,
    gateway_ip: &str,
    rollback_secs: u64,
) -> Result<MeshChannelSwitchReport> {
    if !(36..=177).contains(&channel) {
        bail!("invalid 5 GHz channel {channel}");
    }
    let (_cw, seg0, _) = fiveg_eht_params(channel, width_mhz);
    let freq_mhz: u16 = 5000 + channel * 5;
    let rb = rollback_secs.max(90);
    let child_wait = rb.saturating_sub(35).max(60);

    let child_script = format!(
        r#"#!/bin/sh
set -u
LOG=/tmp/libreufi-mesh-switch.log
exec > "$LOG" 2>&1
[ -d /tmp/hostapd.5g.bak ] || {{ mkdir -p /tmp/hostapd.5g.bak; cp -a /etc/hostapd/wifi1*.cfg /etc/hostapd/vwireap0.cfg /tmp/hostapd.5g.bak/; }}
PREV_CH=$(awk -F= '/^channel=/{{print $2; exit}}' /tmp/hostapd.5g.bak/vwireap0.cfg 2>/dev/null || echo 44)
PREV_SEG=$(awk -F= '/^eht_oper_centr_freq_seg0_idx=/{{print $2; exit}}' /tmp/hostapd.5g.bak/vwireap0.cfg 2>/dev/null || echo 42)
drop_vaps() {{
  for v in wifi1ap0 wifi1ap1 wifi1ap2 vwireap0; do
    hostapd_cli -p /var/run/hostapd -i global raw REMOVE "$v" >/dev/null 2>&1 || true
    ip link set "$v" down 2>/dev/null || true
  done
}}
apply_vaps() {{
  CH="$1"; SEG="$2"
  for v in wifi1ap0 wifi1ap1 wifi1ap2 vwireap0; do
    [ -f "/etc/hostapd/$v.cfg" ] || continue
    sed -i -E "s/^channel=.*/channel=$CH/; s/^eht_oper_centr_freq_seg0_idx=.*/eht_oper_centr_freq_seg0_idx=$SEG/" "/etc/hostapd/$v.cfg"
    ip link set "$v" promisc on allmulticast on up 2>/dev/null || true
    RES=$(hostapd_cli -p /var/run/hostapd -i global raw ADD bss_config=$v:/etc/hostapd/$v.cfg 2>&1 || true)
    echo "add $v ch=$CH seg0=$SEG -> $RES"
  done
}}
drop_vaps
for v in wifi1ap0 wifi1ap1 wifi1ap2 vwireap0; do
  [ -f "/etc/hostapd/$v.cfg" ] && sed -i -E "s/^channel=.*/channel={channel}/; s/^eht_oper_centr_freq_seg0_idx=.*/eht_oper_centr_freq_seg0_idx={seg0}/" "/etc/hostapd/$v.cfg"
done
sleep 6
WPA="wpa_cli -p /var/run/wpa_supplicant/wpa_supplicant-vwiresta0 -i vwiresta0"
$WPA disconnect >/dev/null 2>&1 || true
i=0; FREQ=""
while [ "$i" -lt {child_wait} ]; do
  $WPA reconnect >/dev/null 2>&1 || true
  $WPA scan >/dev/null 2>&1 || true
  LINK=$(iw dev vwiresta0 link 2>/dev/null || true)
  if echo "$LINK" | grep -q "Connected to "; then
    FREQ=$(echo "$LINK" | awk '/freq:/{{print $2; exit}}')
    [ "${{FREQ%.*}}" = "{freq_mhz}" ] && break
  fi
  i=$((i + 5)); sleep 5
done
if [ "${{FREQ%.*}}" = "{freq_mhz}" ]; then
  apply_vaps {channel} {seg0}
  sleep 8
  if ping -c 2 -W 2 {gateway_ip} >/dev/null 2>&1; then
    echo "SWITCH_OK ch={channel}"
    exit 0
  fi
fi
echo "ROLLBACK ch=$PREV_CH"
drop_vaps
cp -a /tmp/hostapd.5g.bak/. /etc/hostapd/
$WPA disconnect >/dev/null 2>&1 || true; sleep 2; $WPA reconnect >/dev/null 2>&1 || true
apply_vaps "$PREV_CH" "$PREV_SEG"
echo "ROLLBACK_DONE"
"#
    );

    let root_script = format!(
        r#"#!/bin/sh
set -u
LOG=/tmp/libreufi-mesh-switch.log
exec > "$LOG" 2>&1
[ -d /tmp/hostapd.5g.bak ] || {{ mkdir -p /tmp/hostapd.5g.bak; cp -a /etc/hostapd/wifi1*.cfg /etc/hostapd/vwireap0.cfg /tmp/hostapd.5g.bak/; }}
PREV_CH=$(awk -F= '/^channel=/{{print $2; exit}}' /tmp/hostapd.5g.bak/vwireap0.cfg 2>/dev/null || echo 44)
PREV_SEG=$(awk -F= '/^eht_oper_centr_freq_seg0_idx=/{{print $2; exit}}' /tmp/hostapd.5g.bak/vwireap0.cfg 2>/dev/null || echo 42)
drop_vaps() {{
  for v in wifi1ap0 wifi1ap1 wifi1ap2 vwireap0; do
    hostapd_cli -p /var/run/hostapd -i global raw REMOVE "$v" >/dev/null 2>&1 || true
    ip link set "$v" down 2>/dev/null || true
  done
}}
apply_vaps() {{
  CH="$1"; SEG="$2"
  for v in wifi1ap0 wifi1ap1 wifi1ap2 vwireap0; do
    [ -f "/etc/hostapd/$v.cfg" ] || continue
    sed -i -E "s/^channel=.*/channel=$CH/; s/^eht_oper_centr_freq_seg0_idx=.*/eht_oper_centr_freq_seg0_idx=$SEG/" "/etc/hostapd/$v.cfg"
    ip link set "$v" promisc on allmulticast on up 2>/dev/null || true
    RES=$(hostapd_cli -p /var/run/hostapd -i global raw ADD bss_config=$v:/etc/hostapd/$v.cfg 2>&1 || true)
    echo "add $v ch=$CH seg0=$SEG -> $RES"
  done
}}
sleep 2
drop_vaps
sleep 1
apply_vaps {channel} {seg0}
i=0
while [ "$i" -lt {rb} ]; do
  sleep 5; i=$((i + 5))
  if [ "$i" -ge 15 ] && ping -c 2 -W 2 {child_host} >/dev/null 2>&1; then
    echo "SWITCH_OK child_up=${{i}}s"
    exit 0
  fi
done
echo "ROLLBACK ch=$PREV_CH"
drop_vaps; sleep 1; cp -a /tmp/hostapd.5g.bak/. /etc/hostapd/
apply_vaps "$PREV_CH" "$PREV_SEG"
echo "ROLLBACK_DONE"
"#
    );

    let mut stage_child = ssh_base_cmd(Some(ssh_user), child_host, ssh_port, extra_opts);
    stage_child.arg(format!(
        "cat > /tmp/libreufi-mesh-switch.sh <<'EOF'\n{child_script}EOF\nchmod +x /tmp/libreufi-mesh-switch.sh && sh -n /tmp/libreufi-mesh-switch.sh"
    ));
    let sc = stage_child.output().await.context("stage child switch script")?;
    if !sc.status.success() {
        bail!("child script staging failed: {}", String::from_utf8_lossy(&sc.stderr).trim());
    }

    let mut stage_root = ssh_base_cmd(Some(ssh_user), root_host, ssh_port, extra_opts);
    stage_root.arg(format!(
        "cat > /tmp/libreufi-mesh-switch.sh <<'EOF'\n{root_script}EOF\nchmod +x /tmp/libreufi-mesh-switch.sh && sh -n /tmp/libreufi-mesh-switch.sh"
    ));
    let sr = stage_root.output().await.context("stage root switch script")?;
    if !sr.status.success() {
        bail!("root script staging failed: {}", String::from_utf8_lossy(&sr.stderr).trim());
    }

    let start = Instant::now();
    let mut run_child = ssh_base_cmd(Some(ssh_user), child_host, ssh_port, extra_opts);
    run_child.arg("nohup /tmp/libreufi-mesh-switch.sh >/dev/null 2>&1 </dev/null &");
    let _ = run_child.output().await?;

    let mut run_root = ssh_base_cmd(Some(ssh_user), root_host, ssh_port, extra_opts);
    run_root.arg("nohup /tmp/libreufi-mesh-switch.sh >/dev/null 2>&1 </dev/null &");
    let _ = run_root.output().await?;

    let mut detail = String::new();
    let mut success = false;
    let mut rolled_back = false;
    while start.elapsed() < Duration::from_secs(rb + 15) {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut poll = ssh_base_cmd(Some(ssh_user), root_host, ssh_port, extra_opts);
        poll.arg("cat /tmp/libreufi-mesh-switch.log 2>/dev/null || true");
        if let Ok(Ok(o)) = tokio::time::timeout(Duration::from_secs(5), poll.output()).await {
            let txt = String::from_utf8_lossy(&o.stdout).to_string();
            if txt.contains("SWITCH_OK") {
                success = true;
                detail = txt.trim().to_string();
                break;
            }
            if txt.contains("ROLLBACK_DONE") {
                rolled_back = true;
                detail = txt.trim().to_string();
                break;
            }
        }
    }

    let mut root_txpower_dbm = None;
    let mut txp_cmd = ssh_base_cmd(Some(ssh_user), root_host, ssh_port, extra_opts);
    txp_cmd.arg("iw dev vwireap0 info 2>/dev/null | awk '/txpower/{print $2; exit}'");
    if let Ok(Ok(o)) = tokio::time::timeout(Duration::from_secs(5), txp_cmd.output()).await {
        let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !v.is_empty() {
            root_txpower_dbm = Some(v);
        }
    }
    let snaps = snapshot_mesh_links(&[child_host.to_string()], ssh_user, ssh_port, extra_opts).await;
    let up = snaps.iter().find(|s| s.role == "uplink");

    Ok(MeshChannelSwitchReport {
        success,
        rolled_back,
        root_host: root_host.to_string(),
        child_host: child_host.to_string(),
        channel,
        width_mhz,
        seg0_idx: seg0,
        elapsed_secs: start.elapsed().as_secs(),
        root_txpower_dbm,
        child_uplink_rssi_dbm: up.and_then(|s| s.rssi_dbm),
        child_uplink_snr_db: up.and_then(|s| s.snr_db),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_url_and_computes_throughput_cv() {
        let (h, p, path) = parse_http_url("http://192.0.2.1:18765/bench").unwrap();
        assert_eq!(h, "192.0.2.1");
        assert_eq!(p, 18765);
        assert_eq!(path, "/bench");
        assert!(parse_http_url("https://example.com/a").is_err());

        let st = compute_throughput_stats("LAN", 200_000_000, 4.0, vec![380.0, 400.0, 420.0]);
        assert_eq!(st.avg_mbps, 400.0);
        assert_eq!(st.min_mbps, 380.0);
        assert_eq!(st.max_mbps, 420.0);
        assert!(st.cv_pct > 3.5 && st.cv_pct < 4.5, "got {}", st.cv_pct);
    }
}

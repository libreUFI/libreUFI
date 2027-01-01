use crate::rf_ops::{locate_client_by_mac, resolve_client_mac, ClientLocationReport};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::task::JoinSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNeighborReport {
    pub bssid: String,
    pub bssid_info: u32,
    pub op_class: u8,
    pub channel: u8,
    pub phy_type: u8,
    pub subelems_hex: String,
}

impl ParsedNeighborReport {
    pub fn to_bss_tm_nei(&self, preference: Option<u8>) -> String {
        let mut sub = self.subelems_hex.clone();
        if let Some(p) = preference {
            if !has_preference_subelem(&sub) {
                sub.push_str(&format!("0301{p:02x}"));
            }
        }
        if sub.is_empty() {
            format!(
                "{},0x{:08x},{},{},{}",
                self.bssid, self.bssid_info, self.op_class, self.channel, self.phy_type
            )
        } else {
            format!(
                "{},0x{:08x},{},{},{},{}",
                self.bssid, self.bssid_info, self.op_class, self.channel, self.phy_type, sub
            )
        }
    }
}

fn has_preference_subelem(hex_sub: &str) -> bool {
    let Ok(bytes) = hex::decode(hex_sub) else {
        return false;
    };
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let id = bytes[i];
        let len = bytes[i + 1] as usize;
        if id == 0x03 && len == 1 && i + 3 <= bytes.len() {
            return true;
        }
        if i + 2 + len > bytes.len() {
            break;
        }
        i += 2 + len;
    }
    false
}

/// Parse an IEEE 802.11k Neighbor Report hex string into its structured fields.
pub fn parse_nr_hex(nr_hex: &str) -> Option<ParsedNeighborReport> {
    let clean = nr_hex.trim();
    if clean.len() < 26 {
        return None;
    }
    let bytes = hex::decode(clean).ok()?;
    if bytes.len() < 13 {
        return None;
    }
    let bssid = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    );
    let bssid_info = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let op_class = bytes[10];
    let channel = bytes[11];
    let phy_type = bytes[12];
    let subelems_hex = hex::encode(&bytes[13..]);
    Some(ParsedNeighborReport {
        bssid,
        bssid_info,
        op_class,
        channel,
        phy_type,
        subelems_hex,
    })
}

fn ssh_cmd(user: &str, host: &str, port: u16, extra_opts: &[String]) -> Command {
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
    cmd.arg(format!("{user}@{host}"));
    cmd
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetVapNeighbor {
    pub host: String,
    pub hostname: String,
    pub platform: String,
    pub vap: String,
    pub bssid: String,
    pub ssid: String,
    pub band: String,
    pub channel: u16,
    pub width_mhz: u16,
    pub nr_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoamSyncApSummary {
    pub host: String,
    pub hostname: String,
    pub platform: String,
    pub vaps_seen: usize,
    pub vaps_updated: usize,
    pub entries_pushed: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoamSyncReport {
    pub vaps_discovered: usize,
    pub total_neighbor_entries_pushed: usize,
    pub aps: Vec<RoamSyncApSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<FleetVapNeighbor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApRoamAuditEntry {
    pub host: String,
    pub hostname: String,
    pub platform: String,
    pub version: String,
    pub build_id: String,
    pub slot: Option<String>,
    pub fallback_slot: Option<String>,
    pub boot_confirmed: bool,
    pub utc_epoch_secs: u64,
    pub rnr_2g: Option<bool>,
    pub rnr_5g: Option<bool>,
    pub mcast_to_unicast_enabled: Option<bool>,
    pub bss_color: Option<u8>,
    pub aql_threshold_us: Option<u32>,
    pub rrm_vaps_ready: usize,
    pub neighbor_entries_count: usize,
    pub ft_bad_ts_count: u64,
    pub dfs_expected_vs_active_ok: bool,
    pub online: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetRoamAuditReport {
    pub all_online: bool,
    pub max_clock_skew_secs: u64,
    pub bss_colors_unique: bool,
    pub all_rnr_ok: bool,
    pub all_neighbors_populated: bool,
    pub zero_ft_errors: bool,
    pub pass: bool,
    pub aps: Vec<ApRoamAuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteerReport {
    pub client_mac: String,
    pub source_host: String,
    pub source_vap: String,
    pub target_host: String,
    pub target_vap: String,
    pub target_band: String,
    pub target_channel: u16,
    pub target_bssid: String,
    pub method: String,
    pub response: String,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoamTestReport {
    pub before: ClientLocationReport,
    pub after: ClientLocationReport,
    pub steer: Option<SteerReport>,
    pub roamed: bool,
    pub detect_latency_ms: Option<u64>,
    pub packets_sent: u32,
    pub packets_received: u32,
    pub packets_lost: u32,
    pub estimated_blackout_ms: f32,
    pub ping_p50_ms: f32,
    pub ping_p95_ms: f32,
    pub ping_max_ms: f32,
    pub target_ft_errors: Vec<String>,
}

fn band_from_freq(freq: u16, ch: u16) -> &'static str {
    if freq >= 5925 {
        "6g"
    } else if freq >= 4900 || ch >= 36 {
        "5g"
    } else {
        "2g"
    }
}

fn band_rank(band: &str) -> u8 {
    match band {
        "6g" => 0,
        "5g" => 1,
        _ => 2,
    }
}

async fn collect_fleet_neighbors(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
) -> Result<(Vec<FleetVapNeighbor>, BTreeMap<String, (String, String)>)> {
    let script = r#"
HOST="$(cat /proc/sys/kernel/hostname 2>/dev/null || echo unknown)"
if [ -x /usr/sbin/cfg80211tool ] && [ ! -x /sbin/wifi ]; then
  PLAT="qsdk"
else
  PLAT="openwrt"
fi
echo "META|$HOST|$PLAT"
if [ "$PLAT" = "qsdk" ]; then
  for dev in $(ls /sys/class/net 2>/dev/null | sort); do
    case "$dev" in wifi*ap*) ;; *) continue ;; esac
    info="$(iw dev "$dev" info 2>/dev/null || true)"
    bssid="$(echo "$info" | awk '/addr /{print tolower($2); exit}')"
    ssid="$(echo "$info" | awk '/ssid /{ $1=""; sub(/^ /,""); print; exit }')"
    ch="$(echo "$info" | awk '/channel /{print $2; exit}')"
    freq="$(echo "$info" | awk '/channel /{gsub(/\(/,"",$3); print $3; exit}')"
    width="$(echo "$info" | awk '/width:/{for(i=1;i<=NF;i++) if($i=="width:") print $(i+1); exit}')"
    [ -n "$bssid" ] && [ -n "$ssid" ] || continue
    nr="$(hostapd_cli -p /var/run/hostapd -i "$dev" show_neighbor 2>/dev/null | awk -v b="$bssid" 'tolower($1)==b {for(i=1;i<=NF;i++) if($i ~ /^nr=/) {sub(/^nr=/,"",$i); print $i; exit}}')"
    [ -n "$nr" ] || continue
    printf 'VAP|%s|%s|%s|%s|%s|%s|%s\n' "$dev" "$bssid" "$ssid" "${ch:-0}" "${freq:-0}" "${width:-20}" "$nr"
  done
else
  for obj in $(ubus list 'hostapd.*' 2>/dev/null | sort); do
    dev="${obj#hostapd.}"
    case "$dev" in *vwire*|*sta*) continue ;; esac
    info="$(iw dev "$dev" info 2>/dev/null || true)"
    ch="$(echo "$info" | awk '/channel /{print $2; exit}')"
    freq="$(echo "$info" | awk '/channel /{gsub(/\(/,"",$3); print $3; exit}')"
    width="$(echo "$info" | awk '/width:/{for(i=1;i<=NF;i++) if($i=="width:") print $(i+1); exit}')"
    own="$(ubus call "$obj" rrm_nr_get_own 2>/dev/null || true)"
    [ -n "$own" ] || continue
    parsed="$(echo "$own" | tr '\n' ' ' | sed -n 's/.*"value"[[:space:]]*:[[:space:]]*\[[[:space:]]*"\([^"]*\)"[[:space:]]*,[[:space:]]*"\([^"]*\)"[[:space:]]*,[[:space:]]*"\([^"]*\)".*/\1|\2|\3/p')"
    [ -n "$parsed" ] || continue
    bssid="$(echo "$parsed" | cut -d'|' -f1 | tr 'A-F' 'a-f')"
    ssid="$(echo "$parsed" | cut -d'|' -f2)"
    nr="$(echo "$parsed" | cut -d'|' -f3)"
    [ -n "$bssid" ] && [ -n "$ssid" ] && [ -n "$nr" ] || continue
    printf 'VAP|%s|%s|%s|%s|%s|%s|%s\n' "$dev" "$bssid" "$ssid" "${ch:-0}" "${freq:-0}" "${width:-20}" "$nr"
  done
fi
"#;
    let mut set = JoinSet::new();
    for h in hosts {
        let host = h.clone();
        let user = ssh_user.to_string();
        let opts = extra_opts.to_vec();
        set.spawn(async move {
            let mut cmd = ssh_cmd(&user, &host, ssh_port, &opts);
            cmd.arg(script);
            let out = tokio::time::timeout(Duration::from_secs(10), cmd.output())
                .await
                .ok()?
                .ok()?;
            if !out.status.success() {
                return None;
            }
            Some((host, String::from_utf8_lossy(&out.stdout).to_string()))
        });
    }

    let mut entries = Vec::new();
    let mut meta_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some((host, text))) = res {
            let mut hostname = host.clone();
            let mut platform = "openwrt".to_string();
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("META|") {
                    let parts: Vec<&str> = rest.split('|').collect();
                    if parts.len() >= 2 {
                        hostname = parts[0].to_string();
                        platform = parts[1].to_string();
                    }
                    meta_map.insert(host.clone(), (hostname.clone(), platform.clone()));
                } else if let Some(rest) = line.strip_prefix("VAP|") {
                    let parts: Vec<&str> = rest.split('|').collect();
                    if parts.len() >= 7 {
                        let ch = parts[3].parse::<u16>().unwrap_or(0);
                        let freq = parts[4].parse::<u16>().unwrap_or(0);
                        let width = parts[5].parse::<u16>().unwrap_or(20);
                        let band = band_from_freq(freq, ch).to_string();
                        entries.push(FleetVapNeighbor {
                            host: host.clone(),
                            hostname: hostname.clone(),
                            platform: platform.clone(),
                            vap: parts[0].to_string(),
                            bssid: parts[1].to_ascii_lowercase(),
                            ssid: parts[2].to_string(),
                            band,
                            channel: ch,
                            width_mhz: width,
                            nr_hex: parts[6].trim().to_ascii_lowercase(),
                        });
                    }
                }
            }
        }
    }
    entries.sort_by(|a, b| {
        (
            a.ssid.as_str(),
            band_rank(&a.band),
            std::cmp::Reverse(a.width_mhz),
            a.host.as_str(),
            a.vap.as_str(),
        )
            .cmp(&(
                b.ssid.as_str(),
                band_rank(&b.band),
                std::cmp::Reverse(b.width_mhz),
                b.host.as_str(),
                b.vap.as_str(),
            ))
    });
    Ok((entries, meta_map))
}

fn json_escape_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

pub async fn roam_sync(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    include_entries: bool,
) -> Result<RoamSyncReport> {
    let (all_entries, meta_map) = collect_fleet_neighbors(hosts, ssh_user, ssh_port, extra_opts).await?;
    let mut by_host: BTreeMap<String, Vec<FleetVapNeighbor>> = BTreeMap::new();
    for e in &all_entries {
        by_host.entry(e.host.clone()).or_default().push(e.clone());
    }

    let mut set = JoinSet::new();
    for h in hosts {
        let host = h.clone();
        let (hostname, platform) = meta_map
            .get(h)
            .cloned()
            .unwrap_or_else(|| (h.clone(), "unknown".to_string()));
        let own_vaps = by_host.get(h).cloned().unwrap_or_default();
        if own_vaps.is_empty() {
            let summary = RoamSyncApSummary {
                host,
                hostname,
                platform,
                vaps_seen: 0,
                vaps_updated: 0,
                entries_pushed: 0,
                error: Some("no active VAP neighbor entries discovered".to_string()),
            };
            set.spawn(async move { summary });
            continue;
        }

        let mut script = String::from("UPDATED=0; PUSHED=0\n");
        let mut expected_pushed = 0usize;
        for own in &own_vaps {
            let peers: Vec<&FleetVapNeighbor> = all_entries
                .iter()
                .filter(|p| p.ssid == own.ssid && p.bssid != own.bssid)
                .collect();
            if peers.is_empty() {
                continue;
            }
            if platform == "qsdk" {
                let hex_ssid = hex::encode(own.ssid.as_bytes());
                for p in &peers {
                    script.push_str(&format!(
                        "hostapd_cli -p /var/run/hostapd -i '{}' set_neighbor '{}' 'ssid={}' 'nr={}' >/dev/null 2>&1 && PUSHED=$((PUSHED + 1))\n",
                        own.vap, p.bssid, hex_ssid, p.nr_hex
                    ));
                    expected_pushed += 1;
                }
                script.push_str("UPDATED=$((UPDATED + 1))\n");
            } else {
                let items: Vec<String> = peers
                    .iter()
                    .map(|p| {
                        format!(
                            "[{},{},{}]",
                            json_escape_str(&p.bssid),
                            json_escape_str(&p.ssid),
                            json_escape_str(&p.nr_hex)
                        )
                    })
                    .collect();
                let payload = format!("{{\"list\":[{}]}}", items.join(","));
                let escaped_payload = payload.replace('\'', "'\\''");
                script.push_str(&format!(
                    "ubus call 'hostapd.{}' rrm_nr_set '{}' >/dev/null 2>&1 && {{ UPDATED=$((UPDATED + 1)); PUSHED=$((PUSHED + {})); }}\n",
                    own.vap, escaped_payload, peers.len()
                ));
                expected_pushed += peers.len();
            }
        }
        let _ = expected_pushed;
        script.push_str("echo \"RES|$UPDATED|$PUSHED\"\n");
        let user = ssh_user.to_string();
        let opts = extra_opts.to_vec();
        let vaps_seen = own_vaps.len();
        set.spawn(async move {
            let mut cmd = ssh_cmd(&user, &host, ssh_port, &opts);
            cmd.arg(script);
            match tokio::time::timeout(Duration::from_secs(15), cmd.output()).await {
                Ok(Ok(out)) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let mut updated = 0usize;
                    let mut pushed = 0usize;
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("RES|") {
                            let parts: Vec<&str> = rest.split('|').collect();
                            if parts.len() == 2 {
                                updated = parts[0].parse::<usize>().unwrap_or(0);
                                pushed = parts[1].parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    RoamSyncApSummary {
                        host,
                        hostname,
                        platform,
                        vaps_seen,
                        vaps_updated: updated,
                        entries_pushed: pushed,
                        error: None,
                    }
                }
                Ok(Ok(out)) => RoamSyncApSummary {
                    host,
                    hostname,
                    platform,
                    vaps_seen,
                    vaps_updated: 0,
                    entries_pushed: 0,
                    error: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
                },
                Ok(Err(e)) => RoamSyncApSummary {
                    host,
                    hostname,
                    platform,
                    vaps_seen,
                    vaps_updated: 0,
                    entries_pushed: 0,
                    error: Some(e.to_string()),
                },
                Err(_) => RoamSyncApSummary {
                    host,
                    hostname,
                    platform,
                    vaps_seen,
                    vaps_updated: 0,
                    entries_pushed: 0,
                    error: Some("ssh timeout".to_string()),
                },
            }
        });
    }

    let mut aps = Vec::new();
    while let Some(Ok(s)) = set.join_next().await {
        aps.push(s);
    }
    aps.sort_by(|a, b| a.host.cmp(&b.host));
    let total_pushed = aps.iter().map(|a| a.entries_pushed).sum();
    Ok(RoamSyncReport {
        vaps_discovered: all_entries.len(),
        total_neighbor_entries_pushed: total_pushed,
        aps,
        entries: if include_entries {
            all_entries
        } else {
            Vec::new()
        },
    })
}

pub async fn roam_audit(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
) -> Result<FleetRoamAuditReport> {
    let script = r#"
HOST="$(cat /proc/sys/kernel/hostname 2>/dev/null || echo unknown)"
VER="$(cat /etc/libreufi/version 2>/dev/null || echo missing)"
BID="$(cat /etc/libreufi/build-id 2>/dev/null || echo missing)"
EPOCH="$(date -u +%s 2>/dev/null || echo 0)"
if [ -x /usr/sbin/cfg80211tool ] && [ ! -x /sbin/wifi ]; then
  PLAT="qsdk"
  SLOT="$(sed -n 's/.*ubntbootid=\([01]\).*/\1/p' /proc/cmdline 2>/dev/null || echo "")"
  FB="$(tr -d ' \r\n' < /tmp/log/.libreufi/state/fallback-slot 2>/dev/null || tr -d ' \r\n' < /tmp/log/.libreufi/state/stock-fallback-slot 2>/dev/null || echo "")"
  CONF="$(tr -d ' \r\n' < /tmp/log/.libreufi/state/boot-confirmed 2>/dev/null || echo "")"
  [ -n "$BID" ] && [ "$BID" != "missing" ] && [ "$BID" = "$CONF" ] && BC="1" || BC="0"
  RNR0="$(/usr/sbin/cfg80211tool wifi0 g_incl_6g_rnr 2>/dev/null | awk -F: '{print $2}' | tr -d ' \r\n' || echo "")"
  RNR1="$(/usr/sbin/cfg80211tool wifi1 g_incl_6g_rnr 2>/dev/null | awk -F: '{print $2}' | tr -d ' \r\n' || echo "")"
  MCAST="1"
  SEEN_VAP="0"
  RRM_OK="0"
  NEI="0"
  for v in $(ls /sys/class/net 2>/dev/null); do
    case "$v" in wifi*ap*) ;; *) continue ;; esac
    SEEN_VAP=$((SEEN_VAP + 1))
    [ -r "/sys/class/net/br0/brif/$v/multicast_to_unicast" ] && [ "$(cat "/sys/class/net/br0/brif/$v/multicast_to_unicast")" != "1" ] && MCAST="0"
    /usr/sbin/cfg80211tool "$v" get_rrm 2>/dev/null | grep -q ':1$' && RRM_OK=$((RRM_OK + 1))
    c="$(hostapd_cli -p /var/run/hostapd -i "$v" show_neighbor 2>/dev/null | grep -c 'nr=' || true)"
    [ "$c" -gt "$NEI" ] && NEI="$c"
  done
  [ "$SEEN_VAP" -eq 0 ] && MCAST=""
  COLOR="$(awk -F= '/^he_bss_color=/{print $2; exit}' /etc/hostapd/wifi1ap0.cfg 2>/dev/null || echo "")"
  AQL=""
  FTBAD="$(logread 2>/dev/null | grep -E '202[6-9].*(FT: bad ts|FT\(RRB\): Failed|peer_ap: cannot open)' | wc -l | tr -d ' ')"
  DFS_OK="1"
else
  PLAT="openwrt"
  SLOT=""
  FB=""
  BC="1"
  RNR0=""
  RNR1=""
  MCAST="1"
  SEEN_VAP="0"
  RRM_OK="0"
  NEI="0"
  for obj in $(ubus list 'hostapd.*' 2>/dev/null); do
    dev="${obj#hostapd.}"
    case "$dev" in *vwire*|*sta*) continue ;; esac
    SEEN_VAP=$((SEEN_VAP + 1))
    c="$(ubus call "$obj" rrm_nr_list 2>/dev/null | grep -oE '[0-9a-f]{2}(:[0-9a-f]{2}){5}' | wc -l | tr -d ' ')"
    [ "$c" -gt "$NEI" ] && NEI="$c"
  done
  [ "$SEEN_VAP" -eq 0 ] && MCAST=""
  RRM_OK="$(grep -c '^rrm_neighbor_report=1$' /var/run/hostapd-phy*.conf 2>/dev/null | awk -F: '{s+=$NF} END{print s+0}')"
  COLOR="$(grep -m1 '^he_bss_color=' /var/run/hostapd-phy1.conf 2>/dev/null | cut -d= -f2 || echo "")"
  AQL="$(cat /sys/kernel/debug/ieee80211/phy1/aql_threshold 2>/dev/null || cat /sys/kernel/debug/ieee80211/phy0/aql_threshold 2>/dev/null || echo "")"
  FTBAD="$(logread 2>/dev/null | grep -E 'FT: bad ts' | wc -l | tr -d ' ')"
  DFS_OK="1"
fi
printf 'AUDIT|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
  "$HOST" "$PLAT" "$VER" "$BID" "$SLOT" "$FB" "$BC" "$EPOCH" "$RNR0" "$RNR1" "$MCAST" "$COLOR" "$AQL" "$RRM_OK" "$NEI" "$FTBAD" "$DFS_OK"
"#;

    let mut set = JoinSet::new();
    for h in hosts {
        let host = h.clone();
        let user = ssh_user.to_string();
        let opts = extra_opts.to_vec();
        set.spawn(async move {
            let mut cmd = ssh_cmd(&user, &host, ssh_port, &opts);
            cmd.arg(script);
            match tokio::time::timeout(Duration::from_secs(10), cmd.output()).await {
                Ok(Ok(out)) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    if let Some(line) = text.lines().find(|l| l.starts_with("AUDIT|")) {
                        let p: Vec<&str> = line.trim_start_matches("AUDIT|").split('|').collect();
                        if p.len() >= 17 {
                            return ApRoamAuditEntry {
                                host,
                                hostname: p[0].to_string(),
                                platform: p[1].to_string(),
                                version: p[2].to_string(),
                                build_id: p[3].to_string(),
                                slot: (!p[4].is_empty()).then(|| p[4].to_string()),
                                fallback_slot: (!p[5].is_empty()).then(|| p[5].to_string()),
                                boot_confirmed: p[6] == "1",
                                utc_epoch_secs: p[7].parse::<u64>().unwrap_or(0),
                                rnr_2g: match p[8] {
                                    "1" => Some(true),
                                    "0" => Some(false),
                                    _ => None,
                                },
                                rnr_5g: match p[9] {
                                    "1" => Some(true),
                                    "0" => Some(false),
                                    _ => None,
                                },
                                mcast_to_unicast_enabled: match p[10] {
                                    "1" => Some(true),
                                    "0" => Some(false),
                                    _ => None,
                                },
                                bss_color: p[11].parse::<u8>().ok().filter(|v| (1..=63).contains(v)),
                                aql_threshold_us: p[12].parse::<u32>().ok(),
                                rrm_vaps_ready: p[13].parse::<usize>().unwrap_or(0),
                                neighbor_entries_count: p[14].parse::<usize>().unwrap_or(0),
                                ft_bad_ts_count: p[15].parse::<u64>().unwrap_or(0),
                                dfs_expected_vs_active_ok: p[16] == "1",
                                online: true,
                                error: None,
                            };
                        }
                    }
                    ApRoamAuditEntry {
                        host,
                        hostname: String::new(),
                        platform: "unknown".into(),
                        version: String::new(),
                        build_id: String::new(),
                        slot: None,
                        fallback_slot: None,
                        boot_confirmed: false,
                        utc_epoch_secs: 0,
                        rnr_2g: None,
                        rnr_5g: None,
                        mcast_to_unicast_enabled: None,
                        bss_color: None,
                        aql_threshold_us: None,
                        rrm_vaps_ready: 0,
                        neighbor_entries_count: 0,
                        ft_bad_ts_count: 0,
                        dfs_expected_vs_active_ok: false,
                        online: false,
                        error: Some("unexpected audit output".into()),
                    }
                }
                Ok(Ok(out)) => ApRoamAuditEntry {
                    host,
                    hostname: String::new(),
                    platform: "unknown".into(),
                    version: String::new(),
                    build_id: String::new(),
                    slot: None,
                    fallback_slot: None,
                    boot_confirmed: false,
                    utc_epoch_secs: 0,
                    rnr_2g: None,
                    rnr_5g: None,
                    mcast_to_unicast_enabled: None,
                    bss_color: None,
                    aql_threshold_us: None,
                    rrm_vaps_ready: 0,
                    neighbor_entries_count: 0,
                    ft_bad_ts_count: 0,
                    dfs_expected_vs_active_ok: false,
                    online: false,
                    error: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
                },
                Ok(Err(e)) => ApRoamAuditEntry {
                    host,
                    hostname: String::new(),
                    platform: "unknown".into(),
                    version: String::new(),
                    build_id: String::new(),
                    slot: None,
                    fallback_slot: None,
                    boot_confirmed: false,
                    utc_epoch_secs: 0,
                    rnr_2g: None,
                    rnr_5g: None,
                    mcast_to_unicast_enabled: None,
                    bss_color: None,
                    aql_threshold_us: None,
                    rrm_vaps_ready: 0,
                    neighbor_entries_count: 0,
                    ft_bad_ts_count: 0,
                    dfs_expected_vs_active_ok: false,
                    online: false,
                    error: Some(e.to_string()),
                },
                Err(_) => ApRoamAuditEntry {
                    host,
                    hostname: String::new(),
                    platform: "unknown".into(),
                    version: String::new(),
                    build_id: String::new(),
                    slot: None,
                    fallback_slot: None,
                    boot_confirmed: false,
                    utc_epoch_secs: 0,
                    rnr_2g: None,
                    rnr_5g: None,
                    mcast_to_unicast_enabled: None,
                    bss_color: None,
                    aql_threshold_us: None,
                    rrm_vaps_ready: 0,
                    neighbor_entries_count: 0,
                    ft_bad_ts_count: 0,
                    dfs_expected_vs_active_ok: false,
                    online: false,
                    error: Some("ssh timeout".into()),
                },
            }
        });
    }

    let mut aps = Vec::new();
    while let Some(Ok(e)) = set.join_next().await {
        aps.push(e);
    }
    aps.sort_by(|a, b| a.host.cmp(&b.host));

    let all_online = !aps.is_empty() && aps.iter().all(|a| a.online);
    let epochs: Vec<u64> = aps
        .iter()
        .filter(|a| a.online && a.utc_epoch_secs > 1_700_000_000)
        .map(|a| a.utc_epoch_secs)
        .collect();
    let max_clock_skew_secs = if epochs.len() >= 2 {
        epochs.iter().max().unwrap() - epochs.iter().min().unwrap()
    } else {
        0
    };
    let mut color_set = BTreeSet::new();
    let mut bss_colors_unique = true;
    for a in &aps {
        if let Some(c) = a.bss_color {
            if !color_set.insert(c) {
                bss_colors_unique = false;
            }
        }
    }
    let all_rnr_ok = aps
        .iter()
        .filter(|a| a.platform == "qsdk")
        .all(|a| a.rnr_2g == Some(true) && a.rnr_5g == Some(true));
    let all_neighbors_populated = aps.iter().all(|a| !a.online || a.neighbor_entries_count >= 1);
    let zero_ft_errors = aps.iter().all(|a| a.ft_bad_ts_count == 0);
    let pass = all_online
        && max_clock_skew_secs <= 2
        && bss_colors_unique
        && all_rnr_ok
        && all_neighbors_populated
        && zero_ft_errors;

    Ok(FleetRoamAuditReport {
        all_online,
        max_clock_skew_secs,
        bss_colors_unique,
        all_rnr_ok,
        all_neighbors_populated,
        zero_ft_errors,
        pass,
        aps,
    })
}

async fn send_bss_tm_req(
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    src_host: &str,
    src_vap: &str,
    client_mac: &str,
    display_mac: &str,
    target: &FleetVapNeighbor,
) -> SteerReport {
    let parsed = parse_nr_hex(&target.nr_hex);
    let nei_arg = parsed
        .as_ref()
        .map(|p| p.to_bss_tm_nei(Some(255)))
        .unwrap_or_else(|| target.bssid.clone());

    let cmd_str = format!(
        "if [ -d /var/run/hostapd ] && [ -e '/var/run/hostapd/{src_vap}' ]; then \
           echo \"METHOD=hostapd_cli\"; \
           hostapd_cli -p /var/run/hostapd -i '{src_vap}' bss_tm_req '{client_mac}' 'nei={nei_arg}' pref=1 abridged=1 disassoc_imminent=0 2>&1; \
         elif command -v hostapd_cli >/dev/null 2>&1 && [ -e '/var/run/hostapd/{src_vap}' ]; then \
           echo \"METHOD=hostapd_cli\"; \
           hostapd_cli -i '{src_vap}' bss_tm_req '{client_mac}' 'nei={nei_arg}' pref=1 abridged=1 disassoc_imminent=0 2>&1; \
         else \
           echo \"METHOD=unsupported\"; \
           echo \"hostapd_cli socket not available for {src_vap}\"; \
           exit 1; \
         fi"
    );
    let mut cmd = ssh_cmd(ssh_user, src_host, ssh_port, extra_opts);
    cmd.arg(cmd_str);
    match tokio::time::timeout(Duration::from_secs(8), cmd.output()).await {
        Ok(Ok(out)) => {
            let txt = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let method = txt
                .lines()
                .find_map(|l| l.strip_prefix("METHOD="))
                .unwrap_or("unknown")
                .to_string();
            let response = txt
                .lines()
                .filter(|l| !l.starts_with("METHOD="))
                .collect::<Vec<_>>()
                .join(" ")
                .trim()
                .to_string();
            let ok = out.status.success() && response.contains("OK");
            SteerReport {
                client_mac: display_mac.to_string(),
                source_host: src_host.to_string(),
                source_vap: src_vap.to_string(),
                target_host: target.host.clone(),
                target_vap: target.vap.clone(),
                target_band: target.band.clone(),
                target_channel: target.channel,
                target_bssid: target.bssid.clone(),
                method,
                response,
                ok,
            }
        }
        Ok(Err(e)) => SteerReport {
            client_mac: display_mac.to_string(),
            source_host: src_host.to_string(),
            source_vap: src_vap.to_string(),
            target_host: target.host.clone(),
            target_vap: target.vap.clone(),
            target_band: target.band.clone(),
            target_channel: target.channel,
            target_bssid: target.bssid.clone(),
            method: "error".into(),
            response: e.to_string(),
            ok: false,
        },
        Err(_) => SteerReport {
            client_mac: display_mac.to_string(),
            source_host: src_host.to_string(),
            source_vap: src_vap.to_string(),
            target_host: target.host.clone(),
            target_vap: target.vap.clone(),
            target_band: target.band.clone(),
            target_channel: target.channel,
            target_bssid: target.bssid.clone(),
            method: "timeout".into(),
            response: "ssh timeout".into(),
            ok: false,
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn steer_client(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    show_mac: bool,
    target_host: Option<&str>,
    target_band: Option<&str>,
) -> Result<SteerReport> {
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
    let display_mac = if show_mac {
        mac.clone()
    } else {
        "<redacted-mac>".to_string()
    };
    let loc = locate_client_by_mac("now", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;
    if !loc.found {
        bail!("client {display_mac} not found on queried APs");
    }
    let src_host = loc.ap_host.clone().context("missing AP host")?;
    let src_vap = loc.vap.clone().context("missing VAP")?;
    let ssid = loc.ssid.clone().context("missing SSID")?;
    let (entries, _) = collect_fleet_neighbors(hosts, ssh_user, ssh_port, extra_opts).await?;

    let target = entries
        .iter()
        .find(|e| {
            e.ssid == ssid
                && (e.host != src_host || e.vap != src_vap)
                && target_host.map(|th| e.host == th).unwrap_or(true)
                && target_band.map(|tb| e.band == tb).unwrap_or(true)
        })
        .cloned()
        .context("no matching target VAP found for requested host/band/SSID")?;

    Ok(send_bss_tm_req(
        ssh_user,
        ssh_port,
        extra_opts,
        &src_host,
        &src_vap,
        &mac,
        &display_mac,
        &target,
    )
    .await)
}

#[allow(clippy::too_many_arguments)]
pub async fn roam_optimize(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    show_mac: bool,
) -> Result<Value> {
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
    let display_mac = if show_mac {
        mac.clone()
    } else {
        "<redacted-mac>".to_string()
    };
    let loc = locate_client_by_mac("now", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;
    if !loc.found {
        bail!("client {display_mac} not found on queried APs");
    }
    let src_host = loc.ap_host.clone().context("missing AP host")?;
    let src_vap = loc.vap.clone().context("missing VAP")?;
    let ssid = loc.ssid.clone().context("missing SSID")?;
    let band = loc.band.clone().unwrap_or_default();
    let rssi = loc.signal_dbm.unwrap_or(-90);
    let (entries, _) = collect_fleet_neighbors(hosts, ssh_user, ssh_port, extra_opts).await?;

    let target = if band == "5g" && rssi >= -68 {
        entries
            .iter()
            .find(|e| e.ssid == ssid && e.host == src_host && e.band == "6g")
            .cloned()
    } else if rssi <= -74 {
        entries
            .iter()
            .find(|e| e.ssid == ssid && e.host != src_host && e.band == "6g")
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.ssid == ssid && e.host != src_host && e.band == "5g")
            })
            .cloned()
    } else {
        None
    };

    if let Some(t) = target {
        let rep = send_bss_tm_req(
            ssh_user,
            ssh_port,
            extra_opts,
            &src_host,
            &src_vap,
            &mac,
            &display_mac,
            &t,
        )
        .await;
        Ok(json!({ "action": "steered", "reason": format!("band={band} rssi={rssi}dBm"), "steer": rep }))
    } else {
        Ok(json!({ "action": "noop", "reason": format!("client already optimal or no better target (band={band} rssi={rssi}dBm)"), "client": loc }))
    }
}

fn parse_ping_gap_metrics(text: &str, interval_ms: f32) -> (u32, u32, u32, f32, f32, f32, f32) {
    let mut rtts = Vec::new();
    let mut seqs = Vec::new();
    let mut sent = 0u32;
    let mut recv = 0u32;
    for line in text.lines() {
        let t = line.trim();
        if let Some(sp) = t.find("icmp_seq=") {
            let rest = &t[sp + 9..];
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(seq) = tok.parse::<u32>() {
                    seqs.push(seq);
                }
            }
        }
        if let Some(tp) = t.find("time=") {
            let rest = &t[tp + 5..];
            if let Some(tok) = rest.split_whitespace().next() {
                if let Ok(ms) = tok.parse::<f32>() {
                    rtts.push(ms);
                }
            }
        }
        if t.contains("packets transmitted") {
            let mut parts = t.split(',');
            if let Some(a) = parts.next() {
                sent = a
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<u32>().ok())
                    .unwrap_or(0);
            }
            if let Some(b) = parts.next() {
                recv = b
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<u32>().ok())
                    .unwrap_or(0);
            }
        }
    }
    if sent == 0 && !seqs.is_empty() {
        sent = seqs.iter().max().unwrap_or(&0) + 1;
    }
    if recv == 0 && !rtts.is_empty() {
        recv = rtts.len() as u32;
    }
    seqs.sort_unstable();
    let mut max_seq_gap = 0u32;
    for w in seqs.windows(2) {
        if w[1] > w[0] + 1 {
            max_seq_gap = max_seq_gap.max(w[1] - w[0] - 1);
        }
    }
    let lost = sent.saturating_sub(recv);
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50 = if rtts.is_empty() {
        0.0
    } else {
        rtts[((rtts.len() - 1) as f32 * 0.50).round() as usize]
    };
    let p95 = if rtts.is_empty() {
        0.0
    } else {
        rtts[((rtts.len() - 1) as f32 * 0.95).round() as usize]
    };
    let max_rtt = rtts.last().copied().unwrap_or(0.0);
    let blackout_ms = (max_seq_gap.max(lost) as f32 * interval_ms) + (max_rtt - p50).max(0.0);
    let round2 = |v: f32| (v * 100.0).round() / 100.0;
    (
        sent,
        recv,
        lost,
        round2(blackout_ms),
        round2(p50),
        round2(p95),
        round2(max_rtt),
    )
}

async fn detect_default_gateway() -> Option<String> {
    if let Ok(out) = Command::new("route").args(["-n", "get", "default"]).output().await {
        let s = String::from_utf8_lossy(&out.stdout);
        for line in s.lines() {
            if let Some(gw) = line.trim().strip_prefix("gateway:") {
                let ip = gw.trim();
                if !ip.is_empty() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    if let Ok(out) = Command::new("ip").args(["-4", "route", "show", "default"]).output().await {
        let s = String::from_utf8_lossy(&out.stdout);
        let toks: Vec<&str> = s.split_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "via" {
                return Some(w[1].to_string());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub async fn roam_test(
    hosts: &[String],
    ssh_user: &str,
    ssh_port: u16,
    extra_opts: &[String],
    client_mac: Option<&str>,
    client_ip: Option<&str>,
    arp_ssh: Option<&str>,
    show_mac: bool,
    target_host: Option<&str>,
    target_band: &str,
    ping_target: Option<&str>,
    timeout_secs: u64,
) -> Result<RoamTestReport> {
    let ping_ip = match ping_target {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => detect_default_gateway()
            .await
            .context("could not detect default gateway; pass --ping-target <ip>")?,
    };
    let _ = roam_sync(hosts, ssh_user, ssh_port, extra_opts, false).await;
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
    let display_mac = if show_mac {
        mac.clone()
    } else {
        "<redacted-mac>".to_string()
    };
    let before = locate_client_by_mac("before", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;
    if !before.found {
        bail!("client {display_mac} not found on queried APs");
    }
    let src_host = before.ap_host.clone().context("missing source AP host")?;
    let src_vap = before.vap.clone().context("missing source VAP")?;
    let ssid = before.ssid.clone().context("missing source SSID")?;
    let (entries, _) = collect_fleet_neighbors(hosts, ssh_user, ssh_port, extra_opts).await?;
    let target = entries
        .iter()
        .find(|e| {
            e.ssid == ssid
                && (e.host != src_host || e.vap != src_vap)
                && target_host.map(|th| e.host == th).unwrap_or(true)
                && e.band == target_band
        })
        .cloned()
        .context("no matching target VAP found for roam-test")?;

    let ping_child = Command::new("ping")
        .args(["-i", "0.02", &ping_ip])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawn 20ms ping probe")?;

    tokio::time::sleep(Duration::from_millis(500)).await;
    let t_steer = Instant::now();
    let steer = send_bss_tm_req(
        ssh_user,
        ssh_port,
        extra_opts,
        &src_host,
        &src_vap,
        &mac,
        &display_mac,
        &target,
    )
    .await;

    let mut after = before.clone();
    let mut roamed = false;
    let mut detect_latency_ms = None;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(2));
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let cur = locate_client_by_mac("after", &mac, show_mac, hosts, ssh_user, ssh_port, extra_opts).await;
        if cur.found
            && (cur.ap_host.as_deref() != Some(src_host.as_str())
                || cur.vap.as_deref() != Some(src_vap.as_str()))
        {
            roamed = true;
            detect_latency_ms = Some(t_steer.elapsed().as_millis() as u64);
            after = cur;
            break;
        }
        after = cur;
    }

    tokio::time::sleep(Duration::from_millis(400)).await;
    if let Some(pid) = ping_child.id() {
        let _ = Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .await;
    }
    let ping_text = match tokio::time::timeout(Duration::from_secs(3), ping_child.wait_with_output()).await {
        Ok(Ok(o)) => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => String::new(),
    };
    let (sent, recv, lost, blackout_ms, p50, p95, max_rtt) = parse_ping_gap_metrics(&ping_text, 20.0);

    let mut ft_cmd = ssh_cmd(ssh_user, &target.host, ssh_port, extra_opts);
    ft_cmd.arg("logread 2>/dev/null | grep -iE 'FT: bad ts|FT\\(RRB\\): Failed|EAPOL.*timeout' | tail -n 10 || true");
    let target_ft_errors = match tokio::time::timeout(Duration::from_secs(5), ft_cmd.output()).await {
        Ok(Ok(o)) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string())
            .collect(),
        _ => Vec::new(),
    };

    Ok(RoamTestReport {
        before,
        after,
        steer: Some(steer),
        roamed,
        detect_latency_ms,
        packets_sent: sent,
        packets_received: recv,
        packets_lost: lost,
        estimated_blackout_ms: blackout_ms,
        ping_p50_ms: p50,
        ping_p95_ms: p95,
        ping_max_ms: max_rtt,
        target_ft_errors,
    })
}

pub fn print_roam_sync_human(rep: &RoamSyncReport) {
    println!(
        "roam-sync: discovered {} VAPs, pushed {} neighbor entries",
        rep.vaps_discovered, rep.total_neighbor_entries_pushed
    );
    for a in &rep.aps {
        println!(
            "  {} ({}, {}): vaps={}/{} pushed={} err={}",
            a.host,
            a.hostname,
            a.platform,
            a.vaps_updated,
            a.vaps_seen,
            a.entries_pushed,
            a.error.as_deref().unwrap_or("none")
        );
    }
}

pub fn print_roam_audit_human(rep: &FleetRoamAuditReport) {
    println!(
        "roam-audit: pass={} online={} max_skew={}s unique_colors={} rnr_ok={} neighbors_ok={} zero_ft_err={}",
        rep.pass,
        rep.all_online,
        rep.max_clock_skew_secs,
        rep.bss_colors_unique,
        rep.all_rnr_ok,
        rep.all_neighbors_populated,
        rep.zero_ft_errors
    );
    for a in &rep.aps {
        println!(
            "  {} ({}, {}): ver={} slot={:?} fb={:?} confirmed={} rnr={:?}/{:?} m2u={:?} color={:?} aql={:?} rrm={} nei={} ft_bad_ts={}",
            a.host,
            a.hostname,
            a.platform,
            a.version,
            a.slot,
            a.fallback_slot,
            a.boot_confirmed,
            a.rnr_2g,
            a.rnr_5g,
            a.mcast_to_unicast_enabled,
            a.bss_color,
            a.aql_threshold_us,
            a.rrm_vaps_ready,
            a.neighbor_entries_count,
            a.ft_bad_ts_count
        );
    }
}

pub fn print_roam_test_human(rep: &RoamTestReport) {
    println!(
        "roam-test: roamed={} detect_ms={:?} sent={} recv={} lost={} blackout_est={:.2}ms p50={:.2}ms p95={:.2}ms max={:.2}ms",
        rep.roamed,
        rep.detect_latency_ms,
        rep.packets_sent,
        rep.packets_received,
        rep.packets_lost,
        rep.estimated_blackout_ms,
        rep.ping_p50_ms,
        rep.ping_p95_ms,
        rep.ping_max_ms
    );
    println!(
        "  before: ap={:?} vap={:?} band={:?} ch={:?} rssi={:?}dBm",
        rep.before.ap_host, rep.before.vap, rep.before.band, rep.before.channel, rep.before.signal_dbm
    );
    println!(
        "  after:  ap={:?} vap={:?} band={:?} ch={:?} rssi={:?}dBm",
        rep.after.ap_host, rep.after.vap, rep.after.band, rep.after.channel, rep.after.signal_dbm
    );
    if let Some(s) = &rep.steer {
        println!(
            "  steer:  ok={} method={} {} ({}) -> {} ({} ch{}) resp={}",
            s.ok, s.method, s.source_host, s.source_vap, s.target_host, s.target_vap, s.target_channel, s.response
        );
    }
    if !rep.target_ft_errors.is_empty() {
        println!("  ft_errors: {}", rep.target_ft_errors.join(" | "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_qsdk_and_openwrt_neighbor_reports() {
        let q = parse_nr_hex("020000000011af5920008064090603026a00").unwrap();
        assert_eq!(q.bssid, "02:00:00:00:00:11");
        assert_eq!(q.bssid_info, 0x002059af);
        assert_eq!(q.op_class, 128);
        assert_eq!(q.channel, 100);
        assert_eq!(q.phy_type, 9);
        assert_eq!(q.subelems_hex, "0603026a00");
        assert_eq!(
            q.to_bss_tm_nei(Some(255)),
            "02:00:00:00:00:11,0x002059af,128,100,9,0603026a000301ff"
        );

        let ow = parse_nr_hex("020000000022ff5800007a840e0603018600").unwrap();
        assert_eq!(ow.bssid, "02:00:00:00:00:22");
        assert_eq!(ow.op_class, 122);
        assert_eq!(ow.channel, 132);
        assert_eq!(ow.phy_type, 14);
        assert!(parse_nr_hex("deadbeef").is_none());
    }

    #[test]
    fn computes_ping_gap_blackout_metrics() {
        let sample = "\
64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=3.0 ms
64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=3.2 ms
64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=12.0 ms
4 packets transmitted, 3 packets received, 25.0% packet loss
";
        let (sent, recv, lost, blackout, p50, _p95, max_rtt) = parse_ping_gap_metrics(sample, 20.0);
        assert_eq!(sent, 4);
        assert_eq!(recv, 3);
        assert_eq!(lost, 1);
        assert_eq!(p50, 3.2);
        assert_eq!(max_rtt, 12.0);
        assert!(blackout > 28.0 && blackout < 29.5, "got {blackout}");
    }
}

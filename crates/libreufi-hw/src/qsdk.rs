use crate::backend::{detect_linux_hardware_mac, read_primary_ipv4};
use libreufi_cfg::freq_mhz_to_channel;
use libreufi_schema::{
    derive_bss_color, derive_unifi_wlan_id, format_mac, Band, DeviceConfig, MeshConfig, PmfMode,
    ResolvedRadio, ResolvedWlan, RoleConfig, WlanSecurity,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;
use tracing::{info, warn};

const QSDK_STATE_HASH: &str = "/var/run/libreufi-qsdk.sha256";
const HOSTAPD_CTRL_DIR: &str = "/var/run/hostapd";
const WPA_GLOBAL_SOCK: &str = "/var/run/wpa_supplicant/wpa_supplicantglobal";
const WPA_STA_IFACE: &str = "vwiresta0";
const WPA_STA_CTRL_DIR: &str = "/var/run/wpa_supplicant/wpa_supplicant-vwiresta0";
const WPA_STA_CONF: &str = "/var/run/libreufi-uplink.conf";
const VWIRE_AP_IFACE: &str = "vwireap0";
const VWIRE_6G_AP_IFACE: &str = "vwire6ap0";

/// Returns true on QCA QSDK platforms (e.g. IPQ5332 + QCN9224) that use
/// `cfg80211tool` + `wlanconfig` instead of OpenWrt UCI `/sbin/wifi`.
pub fn is_qsdk_platform(root_prefix: &Path) -> bool {
    root_prefix.join("usr/sbin/cfg80211tool").exists() && !root_prefix.join("sbin/wifi").exists()
}

pub fn country_to_qsdk_id(country: &str) -> u32 {
    match country.trim().to_ascii_uppercase().as_str() {
        "DE" => 276,
        "US" => 840,
        "GB" => 826,
        "AT" => 40,
        "CH" => 756,
        "FR" => 250,
        "NL" => 528,
        "IT" => 380,
        "ES" => 724,
        "PL" => 616,
        "SE" => 752,
        "NO" => 578,
        "DK" => 208,
        "FI" => 246,
        "BE" => 56,
        "IE" => 372,
        "CA" => 124,
        "AU" => 36,
        "JP" => 392,
        _ => 276,
    }
}

pub fn qsdk_mode(band: Band, width_mhz: u16) -> &'static str {
    match (band, width_mhz) {
        (Band::Band2g, 40) => "11GEHT40",
        (Band::Band2g, _) => "11GEHT20",
        (Band::Band5g, 20) => "11AEHT20",
        (Band::Band5g, 40) => "11AEHT40",
        (Band::Band5g, 160) => "11AEHT160",
        (Band::Band5g, _) => "11AEHT80",
        (Band::Band6g, 20) => "11AEHT20",
        (Band::Band6g, 40) => "11AEHT40",
        (Band::Band6g, 80) => "11AEHT80",
        (Band::Band6g, 320) => "11AEHT320",
        (Band::Band6g, _) => "11AEHT160",
    }
}

fn ht40_capab_5g(channel: u16) -> &'static str {
    match channel {
        36 | 44 | 52 | 60 | 100 | 108 | 116 | 124 | 132 | 140 | 149 | 157 | 165 => {
            "[HT40+][SHORT-GI-40]"
        }
        40 | 48 | 56 | 64 | 104 | 112 | 120 | 128 | 136 | 144 | 153 | 161 => {
            "[HT40-][SHORT-GI-40]"
        }
        _ => "[HT20][SHORT-GI-20]",
    }
}

/// Deterministic 5 GHz EHT channel width code, center segment 0 index, and HT capability suffix.
pub fn fiveg_eht_params(channel: u16, width_mhz: u16) -> (u8, u16, &'static str) {
    if width_mhz >= 160 {
        let seg0 = if channel < 100 {
            50
        } else if channel < 149 {
            114
        } else {
            163
        };
        (2, seg0, ht40_capab_5g(channel))
    } else if width_mhz >= 80 {
        let seg0 = match channel {
            36..=48 => 42,
            52..=64 => 58,
            100..=112 => 106,
            116..=128 => 122,
            132..=144 => 138,
            149..=161 => 155,
            _ => channel,
        };
        (1, seg0, ht40_capab_5g(channel))
    } else if width_mhz >= 40 {
        let ht = ht40_capab_5g(channel);
        let seg0 = if ht.contains("HT40+") {
            channel.saturating_add(2)
        } else if ht.contains("HT40-") {
            channel.saturating_sub(2)
        } else {
            channel
        };
        (0, seg0, ht)
    } else {
        (0, channel, "[HT20][SHORT-GI-20]")
    }
}

/// Deterministic 6 GHz operating class, EHT channel width code, and center segment 0 index.
pub fn sixg_op_params(channel: u16, width_mhz: u16) -> (u16, u8, u16) {
    let ch = channel.max(1);
    match width_mhz {
        20 => (131, 0, ch),
        40 => {
            let seg0 = ((ch.saturating_sub(1)) / 8) * 8 + 3;
            (132, 0, seg0)
        }
        80 => {
            let seg0 = ((ch.saturating_sub(1)) / 16) * 16 + 7;
            (133, 1, seg0)
        }
        320 => {
            let seg0 = if ch <= 61 {
                31
            } else if ch <= 125 {
                95
            } else {
                159
            };
            (137, 9, seg0)
        }
        _ => {
            let seg0 = ((ch.saturating_sub(1)) / 32) * 32 + 15;
            (134, 2, seg0)
        }
    }
}

fn wifi_dev_for_band(band: Band) -> &'static str {
    match band {
        Band::Band2g => "wifi0",
        Band::Band5g => "wifi1",
        Band::Band6g => "wifi2",
    }
}

fn ant_gain_for_band(band: Band) -> &'static str {
    match band {
        Band::Band2g => "4",
        Band::Band5g => "5",
        Band::Band6g => "6",
    }
}

fn default_channel_for_band(band: Band) -> u16 {
    match band {
        Band::Band2g => 1,
        Band::Band5g => 44,
        Band::Band6g => 37,
    }
}

fn derive_vwire_ft_key_hex(passphrase: &str) -> String {
    let digest = Sha256::digest(format!("libreufi-vwire-ft:{passphrase}").as_bytes());
    hex::encode(digest)
}

fn encode_hex_ascii(s: &str) -> String {
    hex::encode(s.as_bytes())
}

fn effective_qsdk_dtim(w: &ResolvedWlan) -> u8 {
    w.dtim_period
        .filter(|&d| d >= 1)
        .unwrap_or(if matches!(w.band, Band::Band5g | Band::Band6g) {
            3
        } else {
            2
        })
}

fn derive_mld_mac(cfg: &DeviceConfig, mld_id: u8) -> String {
    let base = cfg.mac.as_deref().unwrap_or(&cfg.device_name);
    let digest = Sha256::digest(format!("libreufi-mld:{base}:{mld_id}").as_bytes());
    let mut b = [digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]];
    b[0] = (b[0] & 0xfe) | 0x02;
    format_mac(&b)
}

pub fn is_usable_own_ip(ip: &str) -> bool {
    !ip.is_empty() && ip != "0.0.0.0" && ip != "192.168.1.20"
}

pub fn render_qsdk_wpa_supplicant_conf(mesh: &MeshConfig) -> String {
    let psk = mesh.passphrase.replace('"', "\\\"");
    let ssid = mesh.ssid.replace('"', "\\\"");
    format!(
        "ap_scan=1\n\
         fast_reauth=1\n\
         ignore_old_scan_res=1\n\
         ctrl_interface=/var/run/wpa_supplicant\n\
         sae_pwe=2\n\n\
         network={{\n\
         \tssid=\"{ssid}\"\n\
         \tsae_password=\"{psk}\"\n\
         \tpsk=\"{psk}\"\n\
         \tproto=RSN\n\
         \tkey_mgmt=SAE FT-SAE WPA-PSK FT-PSK\n\
         \tieee80211w=1\n\
         \tpairwise=CCMP\n\
         \tscan_ssid=1\n\
         \tpriority=1\n\
         \tssid_protection=0\n\
         \tmulti_ap_backhaul_sta=0\n\
         }}\n"
    )
}

pub fn render_qsdk_hostapd_vap_conf(
    cfg: &DeviceConfig,
    vap: &str,
    w: &ResolvedWlan,
    channel: u16,
    width_mhz: u16,
    own_ip: Option<&str>,
) -> String {
    render_qsdk_hostapd_vap_conf_ext(cfg, vap, w, channel, width_mhz, own_ip, 0xffff)
}

pub fn render_qsdk_hostapd_vap_conf_ext(
    cfg: &DeviceConfig,
    vap: &str,
    w: &ResolvedWlan,
    channel: u16,
    width_mhz: u16,
    own_ip: Option<&str>,
    punct_bitmap: u16,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("interface={vap}"));
    lines.push(format!("ctrl_interface={HOSTAPD_CTRL_DIR}"));
    lines.push(format!(
        "hw_mode={}",
        if w.band == Band::Band2g { "g" } else { "a" }
    ));
    lines.push("driver=nl80211".to_string());
    lines.push(format!("nas_identifier={}", w.nas_identifier));
    lines.push(format!("ssid={}", w.ssid));
    if w.hidden {
        lines.push("ignore_broadcast_ssid=1".to_string());
    }
    if w.vlan == cfg.mgmt_vlan || w.vlan <= 1 {
        lines.push("bridge=br0".to_string());
    } else {
        lines.push("vlan_tagged_interface=eth0".to_string());
        lines.push("vlan_naming=1".to_string());
        lines.push("vlan_bridge=br0.".to_string());
        lines.push(format!("vlan_file=/etc/hostapd/{vap}.vlan"));
    }

    let wlan_id = w
        .mobility_domain_override
        .clone()
        .unwrap_or_else(|| derive_unifi_wlan_id(&w.ssid));
    lines.push(format!("wlan_id={wlan_id}"));

    let has_ft_key = w.ft_wildcard_key_hex.is_some();
    if w.fast_roaming_80211r && has_ft_key {
        let md = w
            .mobility_domain_override
            .as_deref()
            .unwrap_or(&cfg.roaming_domain);
        lines.push(format!("mobility_domain={md}"));
        lines.push("rkh_pos_timeout=86400".to_string());
        lines.push("reassociation_deadline=3000".to_string());
        lines.push("pmk_r1_push=1".to_string());
        lines.push("ft_over_ds=0".to_string());
        lines.push("ft_r0_key_lifetime=0".to_string());
        lines.push("ft_r0r1_cache_size=1024".to_string());
        if let Some(k) = &w.ft_wildcard_key_hex {
            lines.push(format!("r0kh=ff:ff:ff:ff:ff:ff * {k}"));
            lines.push(format!("r1kh=00:00:00:00:00:00 00:00:00:00:00:00 {k}"));
            lines.push(format!("iapp_key={k}"));
        }
    }

    let use_ft = w.fast_roaming_80211r && has_ft_key;
    match w.security {
        WlanSecurity::Open => {}
        WlanSecurity::Owe => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_key_mgmt=OWE".to_string());
            lines.push("rsn_pairwise=CCMP".to_string());
            lines.push("ieee80211w=2".to_string());
        }
        WlanSecurity::Wpa2Psk => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_pairwise=CCMP".to_string());
            lines.push(if use_ft {
                "wpa_key_mgmt=WPA-PSK FT-PSK".to_string()
            } else {
                "wpa_key_mgmt=WPA-PSK".to_string()
            });
            if use_ft {
                lines.push("ft_psk_generate_local=1".to_string());
            }
            if let Some(psk) = &w.passphrase {
                lines.push(format!("wpa_passphrase={psk}"));
            }
            if w.pmf == PmfMode::Required {
                lines.push("ieee80211w=2".to_string());
                lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
            } else if w.pmf == PmfMode::Optional {
                lines.push("ieee80211w=1".to_string());
                lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
            }
        }
        WlanSecurity::Wpa2Wpa3Mixed => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_pairwise=CCMP".to_string());
            if w.band == Band::Band6g {
                lines.push(if use_ft {
                    "wpa_key_mgmt=SAE FT-SAE".to_string()
                } else {
                    "wpa_key_mgmt=SAE".to_string()
                });
                lines.push("ieee80211w=2".to_string());
                lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
                lines.push("sae_pwe=1".to_string());
                lines.push("sae_anti_clogging_threshold=5".to_string());
                lines.push("sae_anti_clogging_grace_period=30".to_string());
                lines.push("sae_sync=5".to_string());
                if let Some(psk) = &w.passphrase {
                    lines.push(format!("sae_password={psk}"));
                }
            } else {
                lines.push(if use_ft {
                    "wpa_key_mgmt=SAE FT-SAE WPA-PSK FT-PSK".to_string()
                } else {
                    "wpa_key_mgmt=WPA-PSK SAE".to_string()
                });
                lines.push("ieee80211w=1".to_string());
                lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
                lines.push("sae_require_mfp=1".to_string());
                lines.push("sae_pwe=2".to_string());
                lines.push("sae_anti_clogging_threshold=5".to_string());
                lines.push("sae_anti_clogging_grace_period=30".to_string());
                lines.push("sae_sync=5".to_string());
                if let Some(psk) = &w.passphrase {
                    lines.push(format!("wpa_passphrase={psk}"));
                    lines.push(format!("sae_password={psk}"));
                }
            }
        }
        WlanSecurity::Wpa3Sae => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_pairwise=CCMP".to_string());
            lines.push(if use_ft {
                "wpa_key_mgmt=SAE FT-SAE".to_string()
            } else {
                "wpa_key_mgmt=SAE".to_string()
            });
            lines.push("ieee80211w=2".to_string());
            lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
            let sae_pwe = if w.band == Band::Band6g { 1 } else { 2 };
            lines.push(format!("sae_pwe={sae_pwe}"));
            lines.push("sae_anti_clogging_threshold=5".to_string());
            lines.push("sae_anti_clogging_grace_period=30".to_string());
            lines.push("sae_sync=5".to_string());
            if let Some(psk) = &w.passphrase {
                lines.push(format!("sae_password={psk}"));
            }
        }
        WlanSecurity::Wpa2Enterprise => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_pairwise=CCMP".to_string());
            lines.push("wpa_key_mgmt=WPA-EAP".to_string());
            if let Some(srv) = &w.radius_server {
                lines.push(format!("auth_server_addr={srv}"));
                lines.push(format!("auth_server_port={}", w.radius_port.unwrap_or(1812)));
            }
            if let Some(sec) = &w.radius_secret {
                lines.push(format!("auth_server_shared_secret={sec}"));
            }
        }
        WlanSecurity::Wpa3Enterprise => {
            lines.push("wpa=2".to_string());
            lines.push("eapol_version=2".to_string());
            lines.push("wpa_pairwise=CCMP".to_string());
            lines.push("wpa_key_mgmt=WPA-EAP-SHA256".to_string());
            lines.push("ieee80211w=2".to_string());
            lines.push("group_mgmt_cipher=AES-128-CMAC".to_string());
            if let Some(srv) = &w.radius_server {
                lines.push(format!("auth_server_addr={srv}"));
                lines.push(format!("auth_server_port={}", w.radius_port.unwrap_or(1812)));
            }
            if let Some(sec) = &w.radius_secret {
                lines.push(format!("auth_server_shared_secret={sec}"));
            }
        }
    }

    if w.rrm_80211k {
        lines.push("rrm_neighbor_report=1".to_string());
        lines.push("rrm_beacon_report=1".to_string());
    }
    if w.bss_transition_80211v {
        lines.push("bss_transition=1".to_string());
    }
    lines.push(format!("dtim_period={}", effective_qsdk_dtim(w)));
    if w.multicast_to_unicast {
        lines.push("multicast_to_unicast=1".to_string());
    }
    if let Some(mld_id) = w.mld_id {
        lines.push("mld_ap=1".to_string());
        lines.push(format!("mld_addr={}", derive_mld_mac(cfg, mld_id)));
    }
    if w.isolate_clients {
        lines.push("ap_isolate=1".to_string());
    }
    lines.push("logger_syslog=-1".to_string());
    lines.push("logger_syslog_level=2".to_string());
    lines.push("beacon_prot=0".to_string());

    if let Some(ip) = own_ip {
        if is_usable_own_ip(ip) {
            lines.push(format!("own_ip_addr={ip}"));
        }
    }

    if w.band == Band::Band2g {
        let ht = if width_mhz >= 40 {
            "[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40][HT40+][SHORT-GI-40]"
        } else {
            "[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40][HT20][SHORT-GI-20]"
        };
        lines.push("basic_rates=60 120 240".to_string());
        lines.push("supported_rates=60 90 120 180 240 360 480 540".to_string());
        lines.push(format!("ht_capab={ht}"));
        lines.push("vht_capab=[MAX-MPDU-11454][RXLDPC][TX-STBC-2BY1][RX-STBC1][SU-BEAMFORMER][SOUNDING-DIMENSION-2][SU-BEAMFORMEE][BF-ANTENNA-4][MAX-A-MPDU-LEN-EXP7][MU-BEAMFORMER][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN]".to_string());
    } else {
        if w.band == Band::Band6g {
            let (op_class, cw, seg0) = sixg_op_params(channel, width_mhz);
            lines.push(format!("op_class={op_class}"));
            lines.push(format!("eht_oper_chwidth={cw}"));
            lines.push(format!("eht_oper_centr_freq_seg0_idx={seg0}"));
            lines.push(format!("punct_bitmap=0x{punct_bitmap:04x}"));
            lines.push("ht_capab=[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40]".to_string());
        } else {
            let (cw, seg0, ht_extra) = fiveg_eht_params(channel, width_mhz);
            lines.push(format!("eht_oper_chwidth={cw}"));
            lines.push(format!("eht_oper_centr_freq_seg0_idx={seg0}"));
            lines.push(format!("punct_bitmap=0x{punct_bitmap:04x}"));
            lines.push(format!(
                "ht_capab=[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40]{ht_extra}"
            ));
        }
        lines.push("vht_capab=[MAX-MPDU-11454][VHT160][RXLDPC][SHORT-GI-80][SHORT-GI-160][TX-STBC-2BY1][RX-STBC1][SU-BEAMFORMER][SOUNDING-DIMENSION-2][SU-BEAMFORMEE][MAX-A-MPDU-LEN-EXP7][MU-BEAMFORMER][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN]".to_string());
    }
    lines.push("ieee80211n=1".to_string());
    lines.push("ieee80211ac=1".to_string());
    lines.push("ieee80211ax=1".to_string());
    lines.push("ieee80211be=1".to_string());
    lines.push(format!("channel={channel}"));
    lines.join("\n") + "\n"
}

pub fn render_qsdk_vwire_ap_conf(
    cfg: &DeviceConfig,
    mesh: &MeshConfig,
    channel: u16,
    width_mhz: u16,
    own_ip: Option<&str>,
) -> String {
    let ft_key = derive_vwire_ft_key_hex(&mesh.passphrase);
    let (cw, seg0, ht_extra) = fiveg_eht_params(channel, width_mhz);
    let mut lines = vec![
        format!("interface={VWIRE_AP_IFACE}"),
        format!("ctrl_interface={HOSTAPD_CTRL_DIR}"),
        "hw_mode=a".to_string(),
        "driver=nl80211".to_string(),
        format!("nas_identifier={}-vwire0", cfg.device_name),
        "mobility_domain=ad22".to_string(),
        "ft_over_ds=0".to_string(),
        "ft_psk_generate_local=1".to_string(),
        "pmk_r1_push=1".to_string(),
        "reassociation_deadline=3000".to_string(),
        "rkh_pos_timeout=86400".to_string(),
        "ft_r0_key_lifetime=0".to_string(),
        "ft_r0r1_cache_size=1024".to_string(),
        format!("r0kh=ff:ff:ff:ff:ff:ff * {ft_key}"),
        format!("r1kh=00:00:00:00:00:00 00:00:00:00:00:00 {ft_key}"),
        format!("ssid={}", mesh.ssid),
        "beacon_prot=0".to_string(),
        format!("wpa_passphrase={}", mesh.passphrase),
        "bridge=br0".to_string(),
        "wpa=2".to_string(),
        "eapol_version=2".to_string(),
        "wpa_pairwise=CCMP".to_string(),
        "ignore_broadcast_ssid=1".to_string(),
        "wpa_key_mgmt=WPA-PSK FT-PSK".to_string(),
        "bss_transition=1".to_string(),
        "logger_syslog=-1".to_string(),
        "logger_syslog_level=2".to_string(),
        "wlan_id=ad22".to_string(),
        "wds_sta=1".to_string(),
        "ubnt_vwire=1".to_string(),
        "wds_bridge=br0".to_string(),
        format!("eht_oper_chwidth={cw}"),
        format!("eht_oper_centr_freq_seg0_idx={seg0}"),
        "punct_bitmap=0xffff".to_string(),
        "vht_capab=[MAX-MPDU-11454][VHT160][RXLDPC][SHORT-GI-80][SHORT-GI-160][TX-STBC-2BY1][RX-STBC1][SU-BEAMFORMER][SOUNDING-DIMENSION-2][SU-BEAMFORMEE][MAX-A-MPDU-LEN-EXP7][MU-BEAMFORMER][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN]".to_string(),
        "ieee80211n=1".to_string(),
        "ieee80211ac=1".to_string(),
        "ieee80211ax=1".to_string(),
        "ieee80211be=1".to_string(),
        format!("channel={channel}"),
    ];
    if let Some(ip) = own_ip {
        if is_usable_own_ip(ip) {
            lines.push(format!("own_ip_addr={ip}"));
        }
    }
    lines.push(format!(
        "ht_capab=[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40]{ht_extra}"
    ));
    lines.join("\n") + "\n"
}

pub fn render_qsdk_vwire_6g_ap_conf(
    cfg: &DeviceConfig,
    mesh: &MeshConfig,
    channel: u16,
    width_mhz: u16,
    own_ip: Option<&str>,
    punct_bitmap: u16,
) -> String {
    let ft_key = derive_vwire_ft_key_hex(&mesh.passphrase);
    let (op_class, cw, seg0) = sixg_op_params(channel, width_mhz);
    let mut lines = vec![
        format!("interface={VWIRE_6G_AP_IFACE}"),
        format!("ctrl_interface={HOSTAPD_CTRL_DIR}"),
        "hw_mode=a".to_string(),
        "driver=nl80211".to_string(),
        format!("nas_identifier={}-vwire6", cfg.device_name),
        "mobility_domain=ad22".to_string(),
        "ft_over_ds=0".to_string(),
        "pmk_r1_push=1".to_string(),
        "reassociation_deadline=3000".to_string(),
        "rkh_pos_timeout=86400".to_string(),
        "ft_r0_key_lifetime=0".to_string(),
        "ft_r0r1_cache_size=1024".to_string(),
        format!("r0kh=ff:ff:ff:ff:ff:ff * {ft_key}"),
        format!("r1kh=00:00:00:00:00:00 00:00:00:00:00:00 {ft_key}"),
        format!("ssid={}", mesh.ssid),
        "beacon_prot=0".to_string(),
        format!("sae_password={}", mesh.passphrase),
        "bridge=br0".to_string(),
        "wpa=2".to_string(),
        "eapol_version=2".to_string(),
        "wpa_pairwise=CCMP".to_string(),
        "ignore_broadcast_ssid=1".to_string(),
        "wpa_key_mgmt=SAE FT-SAE".to_string(),
        "ieee80211w=2".to_string(),
        "group_mgmt_cipher=AES-128-CMAC".to_string(),
        "sae_pwe=1".to_string(),
        "sae_anti_clogging_threshold=5".to_string(),
        "sae_anti_clogging_grace_period=30".to_string(),
        "sae_sync=5".to_string(),
        "bss_transition=1".to_string(),
        "logger_syslog=-1".to_string(),
        "logger_syslog_level=2".to_string(),
        "wlan_id=ad22".to_string(),
        "wds_sta=1".to_string(),
        "ubnt_vwire=1".to_string(),
        "wds_bridge=br0".to_string(),
        format!("op_class={op_class}"),
        format!("eht_oper_chwidth={cw}"),
        format!("eht_oper_centr_freq_seg0_idx={seg0}"),
        format!("punct_bitmap=0x{punct_bitmap:04x}"),
        "ht_capab=[LDPC][SMPS-DYNAMIC][TX-STBC][RX-STBC-1][MAX-AMSDU-7935][DSSS_CCK-40]".to_string(),
        "vht_capab=[MAX-MPDU-11454][VHT160][RXLDPC][SHORT-GI-80][SHORT-GI-160][TX-STBC-2BY1][RX-STBC1][SU-BEAMFORMER][SOUNDING-DIMENSION-2][SU-BEAMFORMEE][MAX-A-MPDU-LEN-EXP7][MU-BEAMFORMER][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN]".to_string(),
        "ieee80211n=1".to_string(),
        "ieee80211ac=1".to_string(),
        "ieee80211ax=1".to_string(),
        "ieee80211be=1".to_string(),
        format!("channel={channel}"),
    ];
    if let Some(ip) = own_ip {
        if is_usable_own_ip(ip) {
            lines.push(format!("own_ip_addr={ip}"));
        }
    }
    lines.join("\n") + "\n"
}

fn run_cmd(prog: &str, args: &[&str]) -> bool {
    match Command::new(prog).args(args).output() {
        Ok(out) => {
            if !out.status.success() {
                warn!(
                    cmd = %prog,
                    args = ?args,
                    code = ?out.status.code(),
                    stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                    "qsdk command failed"
                );
            }
            out.status.success()
        }
        Err(e) => {
            warn!(cmd = %prog, args = ?args, error = %e, "qsdk spawn failed");
            false
        }
    }
}

fn run_cmd_quiet(prog: &str, args: &[&str]) {
    let _ = Command::new(prog).args(args).output();
}

fn iface_exists_and_up(ifname: &str) -> bool {
    let flags_p = Path::new("/sys/class/net").join(ifname).join("flags");
    if let Ok(raw) = fs::read_to_string(flags_p) {
        if let Some(hx) = raw.trim().strip_prefix("0x") {
            if let Ok(val) = u32::from_str_radix(hx, 16) {
                return (val & 0x1) != 0;
            }
        }
    }
    false
}

fn read_phy_name(wlandev: &str) -> Option<String> {
    let p = Path::new("/sys/class/net")
        .join(wlandev)
        .join("phy80211/name");
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn list_existing_qsdk_vaps() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/sys/class/net") else {
        return out;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("wifi0ap")
            || name.starts_with("wifi1ap")
            || name.starts_with("wifi2ap")
            || name.starts_with("vwireap")
            || name.starts_with("vwire6ap")
            || name.starts_with("vwiresta")
        {
            out.push(name);
        }
    }
    out.sort();
    out
}

fn write_mode_600(path: &str, content: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, content).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn ensure_bridge_and_daemons(cfg: &DeviceConfig) {
    if !Path::new("/sys/class/net/br0").exists() {
        run_cmd_quiet("brctl", &["addbr", "br0"]);
        let _ = fs::write("/sys/class/net/br0/bridge/hash_max", "2048");
        if let Some(m) = detect_linux_hardware_mac(Path::new("/")) {
            let mac = format_mac(&m);
            run_cmd_quiet("ip", &["link", "set", "dev", "br0", "address", &mac]);
        }
        run_cmd_quiet("brctl", &["setfd", "br0", "1"]);
        run_cmd_quiet("brctl", &["stp", "br0", "off"]);
        let _ = fs::write("/proc/sys/net/ipv4/conf/br0/arp_accept", "1");
    }
    if Path::new("/sys/class/net/br0/bridge/multicast_snooping").exists() {
        let _ = fs::write("/sys/class/net/br0/bridge/multicast_snooping", "0");
    }
    if Path::new("/proc/sys/ppe/bridge_mgr/fdb_disabled").exists() {
        let _ = fs::write("/proc/sys/ppe/bridge_mgr/fdb_disabled", "0\n");
    }
    run_cmd("ip", &["link", "set", "eth0", "promisc", "on", "allmulticast", "on", "up"]);
    if !Path::new("/sys/class/net/br0/brif/eth0").exists() {
        run_cmd_quiet("brctl", &["addif", "br0", "eth0"]);
    }
    if Path::new("/sys/class/net/br0/brif/eth0/uplink").exists() {
        let _ = fs::write("/sys/class/net/br0/brif/eth0/uplink", "1");
    }
    if Path::new("/sys/class/net/br0/brif/eth0/uplink_priority").exists() {
        let _ = fs::write("/sys/class/net/br0/brif/eth0/uplink_priority", "0");
    }
    if Path::new("/sys/class/net/br0/brif/eth0/multicast_router").exists() {
        let _ = fs::write("/sys/class/net/br0/brif/eth0/multicast_router", "2");
    }
    run_cmd("ip", &["link", "set", "br0", "allmulticast", "on", "up"]);

    let has_dhcp = Command::new("pidof")
        .arg("udhcpc")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_dhcp && Path::new("/sbin/udhcpc").exists() && Path::new("/etc/udhcpc/udhcpc").exists() {
        let host_opt = format!("hostname:{}", cfg.device_name);
        let _ = Command::new("/sbin/udhcpc")
            .args([
                "-i",
                "br0",
                "-b",
                "-S",
                "-p",
                "/var/run/udhcpc.br0.pid",
                "-t",
                "10",
                "-T",
                "1",
                "-A",
                "2",
                "-V",
                "ubnt",
                "-s",
                "/etc/udhcpc/udhcpc",
                "-x",
                &host_opt,
            ])
            .spawn();
    }

    let _ = fs::create_dir_all(HOSTAPD_CTRL_DIR);
    let _ = fs::create_dir_all("/var/run/wpa_supplicant");
    for p in ["/var/run/peer_aps", "/var/run/peer_aps.lock"] {
        let _ = OpenOptions::new().create(true).write(true).open(p);
    }
    if !Path::new("/var/run/hostapd/global").exists() {
        let _ = Command::new("/usr/sbin/hostapd")
            .args([
                "-s",
                "-g",
                "/var/run/hostapd/global",
                "-B",
                "-P",
                "/var/run/hostapd-global.pid",
            ])
            .status();
        for _ in 0..20 {
            if Path::new("/var/run/hostapd/global").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    if !Path::new(WPA_GLOBAL_SOCK).exists() {
        let _ = Command::new("/usr/sbin/wpa_supplicant")
            .args([
                "-s",
                "-g",
                WPA_GLOBAL_SOCK,
                "-B",
                "-P",
                "/var/run/wpa_supplicant-global.pid",
            ])
            .status();
        for _ in 0..20 {
            if Path::new(WPA_GLOBAL_SOCK).exists() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn teardown_existing_vaps() {
    run_cmd_quiet("wpa_cli", &["-g", WPA_GLOBAL_SOCK, "interface_remove", WPA_STA_IFACE]);
    for vap in list_existing_qsdk_vaps() {
        run_cmd_quiet(
            "hostapd_cli",
            &["-p", HOSTAPD_CTRL_DIR, "-i", "global", "raw", "REMOVE", &vap],
        );
        run_cmd_quiet("ip", &["link", "set", &vap, "down"]);
        run_cmd_quiet("brctl", &["delif", "br0", &vap]);
        if !run_cmd("wlanconfig", &[&vap, "destroy"]) {
            run_cmd_quiet("iw", &["dev", &vap, "del"]);
        }
    }
}

fn run_cfg80211tool(args: &[&str]) -> bool {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("/usr/sbin/cfg80211tool");
    full.extend_from_slice(args);
    run_cmd("/bin/sh", &full)
}

fn init_qsdk_radio(
    radio_dev: &str,
    band: Band,
    country_id: &str,
    bss_color: u8,
    mbssid_ema: Option<bool>,
) {
    if !Path::new("/sys/class/net").join(radio_dev).exists() {
        return;
    }
    run_cfg80211tool(&[radio_dev, "setCountryID", country_id]);
    run_cfg80211tool(&[radio_dev, "ant_gain", ant_gain_for_band(band)]);
    run_cfg80211tool(&[radio_dev, "txchainmask", "3"]);
    run_cfg80211tool(&[radio_dev, "rxchainmask", "3"]);
    run_cfg80211tool(&[radio_dev, "dcs_enable", "0"]);
    run_cfg80211tool(&[radio_dev, "ani_enable", "1"]);
    run_cfg80211tool(&[radio_dev, "enable_ol_stats", "1"]);
    run_cfg80211tool(&[radio_dev, "set_bcnburst", "1"]);
    run_cfg80211tool(&[radio_dev, "he_bsscolor", &bss_color.to_string()]);
    if band == Band::Band5g {
        run_cfg80211tool(&[radio_dev, "dfs_puncture_en", "1"]);
    }
    if band == Band::Band6g {
        if mbssid_ema == Some(true) {
            run_cfg80211tool(&[radio_dev, "mbss_auto", "1"]);
            run_cfg80211tool(&[radio_dev, "enable_ema", "1"]);
        } else {
            run_cfg80211tool(&[radio_dev, "mbss_auto", "0"]);
        }
        run_cfg80211tool(&[radio_dev, "acs_6g_only_psc", "1"]);
        run_cfg80211tool(&[radio_dev, "set_incl_5g_rnr", "1"]);
    } else if Path::new("/sys/class/net/wifi2").exists() {
        run_cfg80211tool(&[radio_dev, "set_incl_6g_rnr", "1"]);
    }
}

fn vap_ready(ifname: &str) -> bool {
    if !iface_exists_and_up(ifname) {
        return false;
    }
    if ifname == WPA_STA_IFACE {
        return true;
    }
    Path::new(HOSTAPD_CTRL_DIR).join(ifname).exists()
}

fn attach_hostapd_bss(vap: &str, conf_path: &str) -> Result<(), String> {
    let arg = format!("bss_config={vap}:{conf_path}");
    let mut last_detail = String::new();
    for attempt in 0..2 {
        match Command::new("hostapd_cli")
            .args(["-p", HOSTAPD_CTRL_DIR, "-i", "global", "raw", "ADD", &arg])
            .output()
        {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if out.status.success() && stdout == "OK" {
                    return Ok(());
                }
                last_detail = format!("status={:?} stdout={stdout:?} stderr={stderr:?}", out.status.code());
            }
            Err(e) => {
                last_detail = format!("spawn error: {e}");
            }
        }
        warn!(vap = %vap, attempt, detail = %last_detail, "hostapd_cli ADD failed");
        if attempt == 0 {
            run_cmd_quiet(
                "hostapd_cli",
                &["-p", HOSTAPD_CTRL_DIR, "-i", "global", "raw", "REMOVE", vap],
            );
            thread::sleep(Duration::from_millis(300));
        }
    }
    Err(format!("hostapd_cli ADD failed for {vap}: {last_detail}"))
}

fn create_qsdk_vap(wlandev: &str, vap: &str, wlanmode: &str, iw_type: &str) -> Result<(), String> {
    if !run_cmd(
        "wlanconfig",
        &[vap, "create", "wlandev", wlandev, "wlanmode", wlanmode, "-cfg80211"],
    ) {
        return Err(format!("wlanconfig create failed for {vap} on {wlandev}"));
    }
    if let Some(phy) = read_phy_name(wlandev) {
        run_cmd_quiet("iw", &["phy", &phy, "interface", "add", vap, "type", iw_type]);
    }
    Ok(())
}

fn compute_desired_hash(
    cfg: &DeviceConfig,
    want_mesh_sta: bool,
    radios: &[ResolvedRadio],
    wlans: &[ResolvedWlan],
    mesh: Option<&MeshConfig>,
) -> String {
    let payload = serde_json::json!({
        "device_name": cfg.device_name,
        "country": cfg.country,
        "mgmt_vlan": cfg.mgmt_vlan,
        "want_mesh_sta": want_mesh_sta,
        "radios": radios,
        "wlans": wlans,
        "mesh": mesh,
    });
    hex::encode(Sha256::digest(payload.to_string().as_bytes()))
}

fn expected_vap_names(
    wlans: &[ResolvedWlan],
    mesh: Option<&MeshConfig>,
    want_mesh_sta: bool,
) -> Vec<String> {
    let mut names = Vec::new();
    let mut counters: BTreeMap<Band, usize> = BTreeMap::new();
    if let Some(m) = mesh {
        if m.enabled && !m.ssid.is_empty() && !m.passphrase.is_empty() && want_mesh_sta {
            names.push(WPA_STA_IFACE.to_string());
        }
    }
    for w in wlans {
        if matches!(
            w.security,
            WlanSecurity::Wpa2Psk | WlanSecurity::Wpa2Wpa3Mixed | WlanSecurity::Wpa3Sae
        ) && w.passphrase.as_deref().unwrap_or("").is_empty()
        {
            continue;
        }
        let idx = *counters.get(&w.band).unwrap_or(&0);
        counters.insert(w.band, idx + 1);
        names.push(format!("{}ap{idx}", wifi_dev_for_band(w.band)));
    }
    if let Some(m) = mesh {
        if m.enabled && m.serve_downlink && !m.ssid.is_empty() && !m.passphrase.is_empty() {
            names.push(VWIRE_AP_IFACE.to_string());
            if (m.band == Band::Band6g || m.dual_band_downlink)
                && Path::new("/sys/class/net/wifi2").exists()
            {
                names.push(VWIRE_6G_AP_IFACE.to_string());
            }
        }
    }
    names
}

fn ensure_dummy_pd_vap() {
    if Path::new("/sys/class/net/wifi0").exists() && !Path::new("/sys/class/net/pd99").exists() {
        let _ = create_qsdk_vap("wifi0", "pd99", "monitor", "monitor");
    }
}

/// Apply AP LED status via QSDK `/sys/class/ui_leds` (U7 IPQ5332 `ledtrig-ui`)
/// and legacy `/proc/gpio/led_pattern` fallback.
/// `locate=true` blinks fast locate pattern (`10` at `480` BPM),
/// `led_enabled=true` sets steady blue (`1` at `120` BPM),
/// and `led_enabled=false` turns the LED off (`0` at `120` BPM).
pub fn write_qsdk_led_state_at(root: &Path, led_enabled: bool, locate: bool) {
    let (pattern, tempo) = if locate {
        ("10", "480")
    } else if led_enabled {
        ("1", "120")
    } else {
        ("0", "120")
    };

    let ui_leds_dir = root.join("sys/class/ui_leds");
    let ui_pattern_path = ui_leds_dir.join("led_pattern");
    if ui_pattern_path.exists() {
        let ui_brightness_path = ui_leds_dir.join("led_brightness");
        if (locate || led_enabled) && ui_brightness_path.exists() {
            if let Err(e) = fs::write(&ui_brightness_path, "255\n") {
                warn!(error = %e, "failed to update QSDK ui_leds brightness");
            }
        }
        if let Err(e) = fs::write(&ui_pattern_path, pattern) {
            warn!(error = %e, pattern, "failed to update QSDK ui_leds pattern");
        }
        let ui_tempo_path = ui_leds_dir.join("led_tempo");
        if ui_tempo_path.exists() {
            if let Err(e) = fs::write(&ui_tempo_path, tempo) {
                warn!(error = %e, tempo, "failed to update QSDK ui_leds tempo");
            }
        }
    }

    let gpio_pattern_path = root.join("proc/gpio/led_pattern");
    if gpio_pattern_path.exists() {
        let gpio_tempo_path = root.join("proc/gpio/led_tempo");
        if gpio_tempo_path.exists() {
            let _ = fs::write(&gpio_tempo_path, format!("{tempo}\n"));
        }
        if let Err(e) = fs::write(&gpio_pattern_path, format!("{pattern}\n")) {
            warn!(error = %e, pattern, "failed to update QSDK gpio LED pattern");
        }
    }
}

pub fn set_qsdk_led_state(led_enabled: bool, locate: bool) {
    write_qsdk_led_state_at(Path::new("/"), led_enabled, locate);
}

/// Refresh `own_ip_addr=` in `/etc/hostapd/*.cfg` and live `hostapd` instances once `br0`
/// acquires a real non-fallback IPv4 address. Returns true if any VAP config was updated.
pub fn refresh_qsdk_own_ip_if_needed() -> bool {
    if !is_qsdk_platform(Path::new("/")) {
        return false;
    }
    let (own_ip, _) = read_primary_ipv4();
    if !is_usable_own_ip(&own_ip) {
        return false;
    }
    let Ok(entries) = fs::read_dir("/etc/hostapd") else {
        return false;
    };
    let target_line = format!("own_ip_addr={own_ip}");
    let mut updated_any = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("cfg") {
            continue;
        }
        let Some(vap) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if raw.lines().any(|l| l == target_line) {
            continue;
        }
        let mut replaced = false;
        let mut lines: Vec<String> = raw
            .lines()
            .map(|l| {
                if l.starts_with("own_ip_addr=") {
                    replaced = true;
                    target_line.clone()
                } else {
                    l.to_string()
                }
            })
            .collect();
        if !replaced {
            lines.push(target_line.clone());
        }
        let body = format!("{}\n", lines.join("\n"));
        if write_mode_600(path.to_str().unwrap_or_default(), &body).is_ok() {
            run_cmd_quiet(
                "hostapd_cli",
                &[
                    "-p",
                    HOSTAPD_CTRL_DIR,
                    "-i",
                    vap,
                    "set",
                    "own_ip_addr",
                    &own_ip,
                ],
            );
            updated_any = true;
        }
    }
    updated_any
}

/// Apply AP radios, user VAPs, and 4addr wireless mesh on QCA QSDK platforms.
pub fn apply_qsdk_ap(cfg: &DeviceConfig, want_mesh_sta: bool) -> Result<(), String> {
    let RoleConfig::Ap {
        radios,
        wlans,
        led_enabled,
        mesh,
    } = &cfg.role_config
    else {
        return Ok(());
    };

    let desired_hash = compute_desired_hash(cfg, want_mesh_sta, radios, wlans, mesh.as_ref());
    let expected = expected_vap_names(wlans, mesh.as_ref(), want_mesh_sta);
    if let Ok(existing_hash) = fs::read_to_string(QSDK_STATE_HASH) {
        if existing_hash.trim() == desired_hash
            && !expected.is_empty()
            && expected.iter().all(|v| vap_ready(v))
        {
            let _ = refresh_qsdk_own_ip_if_needed();
            set_qsdk_led_state(*led_enabled, false);
            return Ok(());
        }
    }

    ensure_bridge_and_daemons(cfg);
    ensure_dummy_pd_vap();
    teardown_existing_vaps();

    let country_id = country_to_qsdk_id(&cfg.country).to_string();
    let mut band_channel: BTreeMap<Band, u16> = BTreeMap::new();
    let mut band_width: BTreeMap<Band, u16> = BTreeMap::new();
    let mut band_bss_color: BTreeMap<Band, u8> = BTreeMap::new();
    let mut band_punct: BTreeMap<Band, u16> = BTreeMap::new();
    let mut band_mbssid_ema: BTreeMap<Band, Option<bool>> = BTreeMap::new();
    for r in radios {
        let ch = r
            .channel
            .fixed()
            .filter(|&c| c > 0)
            .unwrap_or_else(|| default_channel_for_band(r.band));
        band_channel.insert(r.band, ch);
        band_width.insert(r.band, r.width_mhz);
        band_bss_color.insert(r.band, derive_bss_color(&cfg.device_name, r.bss_color));
        band_punct.insert(r.band, r.punct_bitmap.unwrap_or(0xffff));
        band_mbssid_ema.insert(r.band, r.mbssid_ema);
    }
    let default_color = derive_bss_color(&cfg.device_name, None);
    for band in [Band::Band2g, Band::Band5g, Band::Band6g] {
        band_channel
            .entry(band)
            .or_insert_with(|| default_channel_for_band(band));
        band_width.entry(band).or_insert_with(|| match band {
            Band::Band2g => 20,
            Band::Band5g => 80,
            Band::Band6g => 160,
        });
        band_bss_color.entry(band).or_insert(default_color);
        band_punct.entry(band).or_insert(0xffff);
        init_qsdk_radio(
            wifi_dev_for_band(band),
            band,
            &country_id,
            band_bss_color[&band],
            band_mbssid_ema.get(&band).copied().flatten(),
        );
    }

    let mut active_vaps: Vec<String> = Vec::new();
    let mut associated_5g_channel: Option<u16> = None;
    let mut associated_6g_channel: Option<u16> = None;

    // 1. Bring up 4addr WDS uplink STA first on wireless-only / failover APs.
    //    When mesh.band is 6 GHz, attempt 6 GHz first for 15s and fall back automatically to 5 GHz.
    if let Some(m) = mesh {
        if want_mesh_sta && m.enabled && !m.ssid.is_empty() && !m.passphrase.is_empty() {
            let candidates: Vec<(Band, &str, usize)> =
                if m.band == Band::Band6g && Path::new("/sys/class/net/wifi2").exists() {
                    vec![(Band::Band6g, "wifi2", 30), (Band::Band5g, "wifi1", 40)]
                } else {
                    vec![(Band::Band5g, "wifi1", 40)]
                };
            for (cand_idx, (try_band, try_dev, max_polls)) in candidates.iter().enumerate() {
                let try_mode = qsdk_mode(*try_band, band_width[try_band]);
                create_qsdk_vap(try_dev, WPA_STA_IFACE, "sta", "managed")?;
                run_cfg80211tool(&[WPA_STA_IFACE, "sm_gap_ps", "0"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "ant_ps_on", "0"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "mode", try_mode]);
                run_cfg80211tool(&[WPA_STA_IFACE, "no_wradar", "0"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "meshv3", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "idhcp", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "authmode", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "vport", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "athnewind", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "ft", "1"]);
                run_cfg80211tool(&[WPA_STA_IFACE, "wds", "1"]);
                run_cmd_quiet("iw", &[WPA_STA_IFACE, "set", "4addr", "on"]);
                let _ = fs::write(
                    format!("/proc/sys/net/ipv6/conf/{WPA_STA_IFACE}/disable_ipv6"),
                    "1",
                );
                run_cmd_quiet("ip", &["link", "set", try_dev, "up"]);
                run_cmd_quiet("brctl", &["addif", "br0", WPA_STA_IFACE]);
                let _ = fs::write(
                    format!("/sys/class/net/br0/brif/{WPA_STA_IFACE}/uplink"),
                    "1",
                );
                let _ = fs::write(
                    format!("/sys/class/net/br0/brif/{WPA_STA_IFACE}/uplink_priority"),
                    "1",
                );
                let _ = fs::write(
                    format!("/sys/class/net/br0/brif/{WPA_STA_IFACE}/multicast_router"),
                    "2",
                );

                let _ = fs::create_dir_all(WPA_STA_CTRL_DIR);
                write_mode_600(WPA_STA_CONF, &render_qsdk_wpa_supplicant_conf(m))?;
                run_cmd_quiet(
                    "wpa_cli",
                    &[
                        "-g",
                        WPA_GLOBAL_SOCK,
                        "interface_add",
                        WPA_STA_IFACE,
                        WPA_STA_CONF,
                        "nl80211",
                        WPA_STA_CTRL_DIR,
                        "",
                        "br0",
                    ],
                );
                run_cmd(
                    "ip",
                    &[
                        "link",
                        "set",
                        WPA_STA_IFACE,
                        "promisc",
                        "on",
                        "allmulticast",
                        "on",
                        "up",
                    ],
                );

                let mut connected_ch: Option<u16> = None;
                for _ in 0..*max_polls {
                    let mut connected = false;
                    if let Ok(out) = Command::new("iw")
                        .args(["dev", WPA_STA_IFACE, "link"])
                        .output()
                    {
                        let text = String::from_utf8_lossy(&out.stdout);
                        if text.contains("Connected to ") {
                            connected = true;
                            for line in text.lines() {
                                if let Some(f_s) = line.trim().strip_prefix("freq:") {
                                    if let Some(tok) = f_s.split_whitespace().next() {
                                        if let Ok(freq) = tok.parse::<f32>() {
                                            connected_ch = freq_mhz_to_channel(freq.round() as u32);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !connected {
                        for ctrl_dir in [WPA_STA_CTRL_DIR, "/var/run/wpa_supplicant"] {
                            if let Ok(out) = Command::new("wpa_cli")
                                .args(["-p", ctrl_dir, "-i", WPA_STA_IFACE, "status"])
                                .output()
                            {
                                let text = String::from_utf8_lossy(&out.stdout);
                                if text.contains("wpa_state=COMPLETED") {
                                    connected = true;
                                    for line in text.lines() {
                                        if let Some(f_s) = line.strip_prefix("freq=") {
                                            if let Ok(freq) = f_s.trim().parse::<u32>() {
                                                connected_ch = freq_mhz_to_channel(freq);
                                            }
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    if connected {
                        if *try_band == Band::Band6g {
                            associated_6g_channel = connected_ch;
                        } else {
                            associated_5g_channel = connected_ch;
                        }
                        info!(
                            iface = WPA_STA_IFACE,
                            band = %try_band,
                            channel = ?connected_ch,
                            "QSDK mesh uplink associated"
                        );
                        let _ = Command::new("killall").args(["-USR1", "udhcpc"]).status();
                        for _ in 0..24 {
                            let (ip, _) = read_primary_ipv4();
                            if is_usable_own_ip(&ip) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(250));
                        }
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }

                if associated_6g_channel.is_some()
                    || associated_5g_channel.is_some()
                    || cand_idx + 1 == candidates.len()
                {
                    active_vaps.push(WPA_STA_IFACE.to_string());
                    break;
                }
                warn!(
                    band = %try_band,
                    "QSDK mesh uplink did not associate in time; falling back to 5 GHz"
                );
                run_cmd_quiet(
                    "wpa_cli",
                    &["-g", WPA_GLOBAL_SOCK, "interface_remove", WPA_STA_IFACE],
                );
                run_cmd_quiet("ip", &["link", "set", WPA_STA_IFACE, "down"]);
                run_cmd_quiet("brctl", &["delif", "br0", WPA_STA_IFACE]);
                if !run_cmd("wlanconfig", &[WPA_STA_IFACE, "destroy"]) {
                    run_cmd_quiet("iw", &["dev", WPA_STA_IFACE, "del"]);
                }
            }
        }
    }

    if let Some(ch) = associated_5g_channel {
        band_channel.insert(Band::Band5g, ch);
    }
    if let Some(ch) = associated_6g_channel {
        band_channel.insert(Band::Band6g, ch);
    }

    let (own_ip, _) = read_primary_ipv4();
    let own_ip_opt = is_usable_own_ip(&own_ip).then_some(own_ip.as_str());
    let _ = fs::create_dir_all("/etc/hostapd");

    // 2. Create and attach user AP VAPs across 2.4 / 5 / 6 GHz.
    let mut counters: BTreeMap<Band, usize> = BTreeMap::new();
    for w in wlans {
        if matches!(
            w.security,
            WlanSecurity::Wpa2Psk | WlanSecurity::Wpa2Wpa3Mixed | WlanSecurity::Wpa3Sae
        ) && w.passphrase.as_deref().unwrap_or("").is_empty()
        {
            warn!(ssid = %w.ssid, band = %w.band, "skipping QSDK WLAN with empty passphrase");
            continue;
        }
        let radio_dev = wifi_dev_for_band(w.band);
        if !Path::new("/sys/class/net").join(radio_dev).exists() {
            continue;
        }
        let idx = *counters.get(&w.band).unwrap_or(&0);
        counters.insert(w.band, idx + 1);
        let vap = format!("{radio_dev}ap{idx}");
        let ch = band_channel[&w.band];
        let width = band_width[&w.band];
        let mode = qsdk_mode(w.band, width);

        create_qsdk_vap(radio_dev, &vap, "ap", "__ap")?;
        run_cfg80211tool(&[&vap, "ant_ps_on", "0"]);
        run_cfg80211tool(&[&vap, "mode", mode]);
        run_cfg80211tool(&[&vap, "authmode", "1"]);
        run_cfg80211tool(&[&vap, "countryie", "1"]);
        run_cfg80211tool(&[&vap, "en_6g_sec_comp", "0"]);
        run_cfg80211tool(&[&vap, "outdoor", "0"]);
        run_cfg80211tool(&[&vap, "shortgi", "1"]);
        run_cfg80211tool(&[&vap, "puren", "0"]);
        run_cfg80211tool(&[&vap, "ppe_vlan", "0"]);
        run_cfg80211tool(&[&vap, "vlan_id", &w.vlan.to_string(), "0"]);
        run_cfg80211tool(&[&vap, "wnm", if w.bss_transition_80211v { "1" } else { "0" }]);
        run_cfg80211tool(&[&vap, "rrm", if w.rrm_80211k { "1" } else { "0" }]);
        run_cfg80211tool(&[&vap, "mcastenhance", if w.multicast_to_unicast { "2" } else { "0" }]);
        let dtim = effective_qsdk_dtim(w);
        run_cfg80211tool(&[&vap, "dtim_period", &dtim.to_string()]);
        if w.band == Band::Band2g {
            run_cfg80211tool(&[&vap, "pureg", "1"]);
        }
        run_cmd_quiet("ip", &["link", "set", radio_dev, "up"]);
        if w.vlan == cfg.mgmt_vlan || w.vlan <= 1 {
            run_cmd_quiet("brctl", &["addif", "br0", &vap]);
        } else {
            let vlan_file = format!("/etc/hostapd/{vap}.vlan");
            let vid = w.vlan;
            write_mode_600(&vlan_file, &format!("*\t{vap}.#\n{vid}\t{vap}.{vid}\tbr0.{vid}\n"))?;
        }

        let conf_path = format!("/etc/hostapd/{vap}.cfg");
        let conf_body = render_qsdk_hostapd_vap_conf_ext(
            cfg,
            &vap,
            w,
            ch,
            width,
            own_ip_opt,
            band_punct[&w.band],
        );
        write_mode_600(&conf_path, &conf_body)?;
        run_cmd(
            "ip",
            &["link", "set", &vap, "promisc", "on", "allmulticast", "on", "up"],
        );
        attach_hostapd_bss(&vap, &conf_path)?;
        let brif_dir = format!("/sys/class/net/br0/brif/{vap}");
        if Path::new(&brif_dir).exists() {
            let _ = fs::write(format!("{brif_dir}/multicast_router"), "1");
            let _ = fs::write(
                format!("{brif_dir}/multicast_to_unicast"),
                if w.multicast_to_unicast { "1" } else { "0" },
            );
            if w.isolate_clients {
                let _ = fs::write(format!("{brif_dir}/hairpin_mode"), "0");
                let _ = fs::write(format!("{brif_dir}/isolated"), "1");
            } else if w.multicast_to_unicast {
                let _ = fs::write(format!("{brif_dir}/hairpin_mode"), "1");
            }
        }
        active_vaps.push(vap);
    }

    // 3. Create 5 GHz mesh downlink VAP (vwireap0) for UniFi/libreUFI interop.
    if let Some(m) = mesh {
        if m.enabled && m.serve_downlink && !m.ssid.is_empty() && !m.passphrase.is_empty() {
            let ch_5g = band_channel[&Band::Band5g];
            let mode_5g = qsdk_mode(Band::Band5g, band_width[&Band::Band5g]);
            create_qsdk_vap("wifi1", VWIRE_AP_IFACE, "ubnt", "__ap")?;
            run_cfg80211tool(&[VWIRE_AP_IFACE, "ant_ps_on", "0"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "mode", mode_5g]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "meshv3", "1"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "idhcp", "1"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "authmode", "1"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "en_6g_sec_comp", "0"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "hide_ssid", "1"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "vwire", "1"]);
            run_cfg80211tool(&[VWIRE_AP_IFACE, "wds", "1"]);
            run_cmd_quiet("iw", &[VWIRE_AP_IFACE, "set", "4addr", "on"]);
            let _ = fs::write(
                format!("/proc/sys/net/ipv6/conf/{VWIRE_AP_IFACE}/disable_ipv6"),
                "1",
            );
            run_cmd_quiet("ip", &["link", "set", "wifi1", "up"]);
            run_cmd_quiet("brctl", &["addif", "br0", VWIRE_AP_IFACE]);
            if Path::new("/sbin/vwirectl").exists() {
                let hex_name = encode_hex_ascii(&cfg.device_name);
                run_cmd_quiet("/sbin/vwirectl", &["-i", VWIRE_AP_IFACE, "-n", &hex_name]);
            }
            let conf_path = format!("/etc/hostapd/{VWIRE_AP_IFACE}.cfg");
            let conf_body =
                render_qsdk_vwire_ap_conf(cfg, m, ch_5g, band_width[&Band::Band5g], own_ip_opt);
            write_mode_600(&conf_path, &conf_body)?;
            run_cmd(
                "ip",
                &[
                    "link",
                    "set",
                    VWIRE_AP_IFACE,
                    "promisc",
                    "on",
                    "allmulticast",
                    "on",
                    "up",
                ],
            );
            attach_hostapd_bss(VWIRE_AP_IFACE, &conf_path)?;
            active_vaps.push(VWIRE_AP_IFACE.to_string());

            if (m.band == Band::Band6g || m.dual_band_downlink)
                && Path::new("/sys/class/net/wifi2").exists()
            {
                let ch_6g = band_channel[&Band::Band6g];
                let width_6g = band_width[&Band::Band6g];
                let mode_6g = qsdk_mode(Band::Band6g, width_6g);
                create_qsdk_vap("wifi2", VWIRE_6G_AP_IFACE, "ubnt", "__ap")?;
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "ant_ps_on", "0"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "mode", mode_6g]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "meshv3", "1"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "idhcp", "1"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "authmode", "1"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "en_6g_sec_comp", "0"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "hide_ssid", "1"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "vwire", "1"]);
                run_cfg80211tool(&[VWIRE_6G_AP_IFACE, "wds", "1"]);
                run_cmd_quiet("iw", &[VWIRE_6G_AP_IFACE, "set", "4addr", "on"]);
                let _ = fs::write(
                    format!("/proc/sys/net/ipv6/conf/{VWIRE_6G_AP_IFACE}/disable_ipv6"),
                    "1",
                );
                run_cmd_quiet("ip", &["link", "set", "wifi2", "up"]);
                run_cmd_quiet("brctl", &["addif", "br0", VWIRE_6G_AP_IFACE]);
                let conf6_path = format!("/etc/hostapd/{VWIRE_6G_AP_IFACE}.cfg");
                let conf6_body = render_qsdk_vwire_6g_ap_conf(
                    cfg,
                    m,
                    ch_6g,
                    width_6g,
                    own_ip_opt,
                    band_punct[&Band::Band6g],
                );
                write_mode_600(&conf6_path, &conf6_body)?;
                run_cmd(
                    "ip",
                    &[
                        "link",
                        "set",
                        VWIRE_6G_AP_IFACE,
                        "promisc",
                        "on",
                        "allmulticast",
                        "on",
                        "up",
                    ],
                );
                attach_hostapd_bss(VWIRE_6G_AP_IFACE, &conf6_path)?;
                active_vaps.push(VWIRE_6G_AP_IFACE.to_string());
            }
        }
    }

    if Path::new("/proc/nfbypass/netdevs").exists() && !active_vaps.is_empty() {
        let mark = format!("add,mark=eth0,{},", active_vaps.join(","));
        let _ = fs::write("/proc/nfbypass/netdevs", mark);
    }

    let _ = fs::write(QSDK_STATE_HASH, format!("{desired_hash}\n"));
    set_qsdk_led_state(*led_enabled, false);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use libreufi_schema::{AuthorityMode, DeviceRole, PolicyLock};

    #[test]
    fn computes_5ghz_and_6ghz_eht_params() {
        assert_eq!(fiveg_eht_params(44, 80), (1, 42, "[HT40+][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(40, 80), (1, 42, "[HT40-][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(36, 160), (2, 50, "[HT40+][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(100, 160), (2, 114, "[HT40+][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(149, 80), (1, 155, "[HT40+][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(44, 40), (0, 46, "[HT40+][SHORT-GI-40]"));
        assert_eq!(fiveg_eht_params(44, 20), (0, 44, "[HT20][SHORT-GI-20]"));
        assert_eq!(sixg_op_params(5, 160), (134, 2, 15));
        assert_eq!(sixg_op_params(37, 160), (134, 2, 47));
        assert_eq!(sixg_op_params(37, 80), (133, 1, 39));
        assert_eq!(sixg_op_params(5, 20), (131, 0, 5));
        assert_eq!(sixg_op_params(5, 40), (132, 0, 3));
        assert_eq!(qsdk_mode(Band::Band2g, 20), "11GEHT20");
        assert_eq!(qsdk_mode(Band::Band5g, 80), "11AEHT80");
        assert_eq!(qsdk_mode(Band::Band6g, 160), "11AEHT160");
    }

    #[test]
    fn renders_qsdk_hostapd_and_wpa_supplicant_configs() {
        let cfg = DeviceConfig {
            schema_version: 1,
            site_name: "test".into(),
            device_name: "ap-test".into(),
            role: DeviceRole::Ap,
            model: "u7-pro-xg".into(),
            mac: Some("02:4c:55:00:00:01".into()),
            country: "DE".into(),
            timezone: "UTC".into(),
            ntp_servers: vec![],
            roaming_domain: "f5ba".into(),
            authority: AuthorityMode::Cli,
            policy_lock: PolicyLock::default(),
            mgmt_vlan: 1,
            ssh_admin_keys: vec![],
            ssh_operator_keys: vec![],
            ssh_readonly_keys: vec![],
            ssh_user_ca: None,
            ssh_admin_principals: vec![],
            ssh_operator_principals: vec![],
            ssh_readonly_principals: vec![],
            networks: vec![],
            role_config: RoleConfig::Ap {
                radios: vec![],
                wlans: vec![],
                led_enabled: true,
                mesh: None,
            },
            cfgversion: None,
        };
        let w6 = ResolvedWlan {
            name: "iot6".into(),
            ssid: "Test-IoT".into(),
            network: "mgmt".into(),
            vlan: 1,
            band: Band::Band6g,
            ifname: "wifi2ap0".into(),
            security: WlanSecurity::Wpa3Sae,
            passphrase: Some("supersecretpass".into()),
            radius_server: None,
            radius_port: None,
            radius_secret: None,
            hidden: false,
            fast_roaming_80211r: true,
            bss_transition_80211v: true,
            rrm_80211k: false,
            pmf: PmfMode::Required,
            multicast_to_unicast: true,
            isolate_clients: false,
            nas_identifier: "ap-test-6g".into(),
            r1_key_holder: "02:4c:55:00:00:01".into(),
            roaming_peers: vec![],
            wds: false,
            mobility_domain_override: None,
            ft_wildcard_key_hex: Some("00112233445566778899aabbccddeeff".into()),
            dtim_period: None,
            mld_id: Some(1),
        };
        let conf = render_qsdk_hostapd_vap_conf_ext(
            &cfg,
            "wifi2ap0",
            &w6,
            5,
            160,
            Some("192.0.2.10"),
            0xffef,
        );
        assert!(conf.contains("op_class=134\n"));
        assert!(conf.contains("eht_oper_chwidth=2\n"));
        assert!(conf.contains("eht_oper_centr_freq_seg0_idx=15\n"));
        assert!(conf.contains("punct_bitmap=0xffef\n"));
        assert!(conf.contains("dtim_period=3\n"));
        assert!(conf.contains("multicast_to_unicast=1\n"));
        assert!(conf.contains("mld_ap=1\n"));
        assert!(conf.contains("mld_addr="));
        assert!(conf.contains("wpa_key_mgmt=SAE FT-SAE\n"));
        assert!(conf.contains("ieee80211w=2\n"));
        assert!(conf.contains("sae_pwe=1\n"));
        assert!(conf.contains("bridge=br0\n"));

        let mut w2 = w6.clone();
        w2.band = Band::Band2g;
        w2.ifname = "wifi0ap0".into();
        w2.mld_id = None;
        let conf2 = render_qsdk_hostapd_vap_conf(&cfg, "wifi0ap0", &w2, 1, 20, Some("192.0.2.10"));
        assert!(conf2.contains("dtim_period=2\n"));
        assert!(conf2.contains("basic_rates=60 120 240\n"));
        assert!(conf2.contains("supported_rates=60 90 120 180 240 360 480 540\n"));

        let mut w6_mixed = w6.clone();
        w6_mixed.security = WlanSecurity::Wpa2Wpa3Mixed;
        w6_mixed.pmf = PmfMode::Optional;
        let conf6m = render_qsdk_hostapd_vap_conf(&cfg, "wifi2ap1", &w6_mixed, 5, 160, Some("192.0.2.10"));
        assert!(conf6m.contains("wpa_key_mgmt=SAE FT-SAE\n"));
        assert!(!conf6m.contains("WPA-PSK"));
        assert!(!conf6m.contains("wpa_passphrase="));
        assert!(!conf6m.contains("sae_require_mfp="));
        assert!(conf6m.contains("ieee80211w=2\n"));
        assert!(conf6m.contains("sae_pwe=1\n"));
        assert!(conf6m.contains("sae_password=supersecretpass\n"));

        let mut w5 = w6.clone();
        w5.band = Band::Band5g;
        w5.ifname = "wifi1ap0".into();
        let conf5 = render_qsdk_hostapd_vap_conf(&cfg, "wifi1ap0", &w5, 44, 80, Some("192.0.2.10"));
        assert!(conf5.contains("sae_pwe=2\n"));
        assert!(conf5.contains("eht_oper_chwidth=1\n"));
        assert!(conf5.contains("eht_oper_centr_freq_seg0_idx=42\n"));
        assert!(conf5.contains("[DSSS_CCK-40][HT40+][SHORT-GI-40]\n"));

        let mut w5_mixed = w5.clone();
        w5_mixed.security = WlanSecurity::Wpa2Wpa3Mixed;
        w5_mixed.pmf = PmfMode::Optional;
        w5_mixed.rrm_80211k = true;
        let conf5m = render_qsdk_hostapd_vap_conf(&cfg, "wifi1ap1", &w5_mixed, 44, 80, Some("192.0.2.10"));
        assert!(conf5m.contains("wpa_key_mgmt=SAE FT-SAE WPA-PSK FT-PSK\n"));
        assert!(conf5m.contains("rrm_neighbor_report=1\n"));
        assert!(conf5m.contains("rrm_beacon_report=1\n"));

        let mesh = MeshConfig {
            enabled: true,
            ssid: "vwire-test".into(),
            passphrase: "mesh-password".into(),
            band: Band::Band5g,
            serve_downlink: true,
            allow_uplink: true,
            preferred_uplinks: vec![],
            dual_band_downlink: true,
        };
        let wpa = render_qsdk_wpa_supplicant_conf(&mesh);
        assert!(wpa.contains("key_mgmt=SAE FT-SAE WPA-PSK FT-PSK\n"));
        assert!(wpa.contains("ieee80211w=1\n"));
        assert!(!wpa.contains("bgscan"));
        let w2_expected_id = derive_unifi_wlan_id("Test-IoT");
        assert!(conf.contains(&format!("wlan_id={w2_expected_id}\n")));
        let mut w_other = w2.clone();
        w_other.ssid = "Test-Guest".into();
        let conf_other = render_qsdk_hostapd_vap_conf(&cfg, "wifi0ap1", &w_other, 1, 20, Some("192.168.1.20"));
        assert!(conf_other.contains(&format!("wlan_id={}\n", derive_unifi_wlan_id("Test-Guest"))));
        assert_ne!(w2_expected_id, derive_unifi_wlan_id("Test-Guest"));
        assert!(!conf_other.contains("own_ip_addr=192.168.1.20"));
        assert!(!is_usable_own_ip("192.168.1.20"));
        assert!(!is_usable_own_ip("0.0.0.0"));
        assert!(is_usable_own_ip("192.0.2.10"));
        let vap = render_qsdk_vwire_ap_conf(&cfg, &mesh, 44, 80, Some("192.0.2.10"));
        assert!(vap.contains("ubnt_vwire=1\n"));
        assert!(vap.contains("wds_sta=1\n"));
        assert!(vap.contains("wds_bridge=br0\n"));
        assert!(vap.contains("wpa_key_mgmt=WPA-PSK FT-PSK\n"));
        assert!(vap.contains("eht_oper_chwidth=1\n"));
        assert!(vap.contains("eht_oper_centr_freq_seg0_idx=42\n"));
        assert!(vap.contains("[DSSS_CCK-40][HT40+][SHORT-GI-40]\n"));
        let vap6 = render_qsdk_vwire_6g_ap_conf(&cfg, &mesh, 37, 160, Some("192.0.2.10"), 0xffff);
        assert!(vap6.contains("interface=vwire6ap0\n"));
        assert!(vap6.contains("op_class=134\n"));
        assert!(vap6.contains("wpa_key_mgmt=SAE FT-SAE\n"));
        assert!(vap6.contains("ieee80211w=2\n"));
        assert!(vap6.contains("sae_pwe=1\n"));
        assert!(vap6.contains("punct_bitmap=0xffff\n"));
    }

    #[test]
    fn writes_ui_leds_and_gpio_led_states() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("libreufi-led-test-{nanos}"));
        let ui = root.join("sys/class/ui_leds");
        let gpio = root.join("proc/gpio");
        fs::create_dir_all(&ui).unwrap();
        fs::create_dir_all(&gpio).unwrap();
        fs::write(ui.join("led_brightness"), "0\n").unwrap();
        fs::write(ui.join("led_pattern"), "20").unwrap();
        fs::write(ui.join("led_tempo"), "120").unwrap();
        fs::write(gpio.join("led_pattern"), "20\n").unwrap();
        fs::write(gpio.join("led_tempo"), "120\n").unwrap();

        write_qsdk_led_state_at(&root, true, false);
        assert_eq!(fs::read_to_string(ui.join("led_brightness")).unwrap(), "255\n");
        assert_eq!(fs::read_to_string(ui.join("led_pattern")).unwrap(), "1");
        assert_eq!(fs::read_to_string(ui.join("led_tempo")).unwrap(), "120");
        assert_eq!(fs::read_to_string(gpio.join("led_pattern")).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(gpio.join("led_tempo")).unwrap(), "120\n");

        write_qsdk_led_state_at(&root, true, true);
        assert_eq!(fs::read_to_string(ui.join("led_brightness")).unwrap(), "255\n");
        assert_eq!(fs::read_to_string(ui.join("led_pattern")).unwrap(), "10");
        assert_eq!(fs::read_to_string(ui.join("led_tempo")).unwrap(), "480");
        assert_eq!(fs::read_to_string(gpio.join("led_pattern")).unwrap(), "10\n");
        assert_eq!(fs::read_to_string(gpio.join("led_tempo")).unwrap(), "480\n");

        fs::write(ui.join("led_brightness"), "100\n").unwrap();
        write_qsdk_led_state_at(&root, false, false);
        assert_eq!(fs::read_to_string(ui.join("led_brightness")).unwrap(), "100\n");
        assert_eq!(fs::read_to_string(ui.join("led_pattern")).unwrap(), "0");
        assert_eq!(fs::read_to_string(ui.join("led_tempo")).unwrap(), "120");
        assert_eq!(fs::read_to_string(gpio.join("led_pattern")).unwrap(), "0\n");
        assert_eq!(fs::read_to_string(gpio.join("led_tempo")).unwrap(), "120\n");

        let _ = fs::remove_dir_all(&root);
    }
}

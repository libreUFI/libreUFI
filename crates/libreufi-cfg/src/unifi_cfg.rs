use libreufi_schema::{
    Band, ChannelSpec, DeviceConfig, MeshConfig, PmfMode, PolicyLock, ResolvedNetwork,
    ResolvedRadio, ResolvedWlan, RoleConfig, WlanSecurity,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyViolation {
    #[error("policy lock forbids changing SSH keys/CA")]
    SshLocked,
    #[error("policy lock forbids changing management VLAN (locked={locked}, attempted={attempted})")]
    ManagementVlanLocked { locked: u16, attempted: u16 },
    #[error("policy lock forbids vendor firmware upgrade")]
    UpgradeForbidden,
    #[error("policy lock forbids remote shell / utermd")]
    RemoteShellForbidden,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnifiMgmtCfg {
    pub authkey_hex: Option<String>,
    pub cfgversion: Option<String>,
    pub use_aes_gcm: Option<bool>,
    pub stun_url: Option<String>,
    pub inform_url: Option<String>,
    pub led_enabled: Option<bool>,
    pub utermd_requested: bool,
}

fn parse_kv_lines(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn is_enabled(val: Option<&String>) -> bool {
    matches!(
        val.map(|s| s.as_str()),
        Some("enabled" | "true" | "1" | "yes")
    )
}

pub fn parse_unifi_mgmt_cfg(mgmt_cfg: &str) -> UnifiMgmtCfg {
    let kv = parse_kv_lines(mgmt_cfg);
    UnifiMgmtCfg {
        authkey_hex: kv
            .get("authkey")
            .or_else(|| kv.get("mgmt.authkey"))
            .cloned()
            .filter(|s| s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())),
        cfgversion: kv
            .get("cfgversion")
            .or_else(|| kv.get("mgmt.cfgversion"))
            .cloned(),
        use_aes_gcm: kv
            .get("use_aes_gcm")
            .or_else(|| kv.get("mgmt.use_aes_gcm"))
            .map(|v| v == "true" || v == "1" || v == "enabled"),
        stun_url: kv
            .get("stun_url")
            .or_else(|| kv.get("mgmt.stun_url"))
            .cloned(),
        inform_url: kv
            .get("mgmt.servers.1.url")
            .or_else(|| kv.get("default_url"))
            .cloned(),
        led_enabled: kv
            .get("mgmt.led_enabled")
            .or_else(|| kv.get("led_enabled"))
            .map(|v| v == "true" || v == "1" || v == "enabled"),
        utermd_requested: is_enabled(kv.get("utermd.status"))
            || is_enabled(kv.get("sshd.password_auth")),
    }
}

pub fn freq_mhz_to_channel(freq: u32) -> Option<u16> {
    match freq {
        2412..=2472 => Some(((freq - 2407) / 5) as u16),
        2484 => Some(14),
        5180..=5885 => Some(((freq - 5000) / 5) as u16),
        5935 => Some(2),
        5955..=7115 => Some(((freq - 5950) / 5) as u16),
        _ => None,
    }
}

fn map_country_code(raw: &str) -> Option<String> {
    let code = match raw.trim() {
        "276" => "DE",
        "840" => "US",
        "826" => "GB",
        "40" | "040" => "AT",
        "756" => "CH",
        "250" => "FR",
        "528" => "NL",
        "380" => "IT",
        "724" => "ES",
        "616" => "PL",
        "752" => "SE",
        "578" => "NO",
        "208" => "DK",
        "246" => "FI",
        "56" | "056" => "BE",
        "372" => "IE",
        "124" => "CA",
        "36" | "036" => "AU",
        "392" => "JP",
        s if s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()) => {
            return Some(s.to_ascii_uppercase());
        }
        _ => return None,
    };
    Some(code.to_string())
}

fn band_from_radio_index_or_name(idx: &str, kv: &BTreeMap<String, String>) -> Band {
    let phyname = kv
        .get(&format!("radio.{idx}.phyname"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ieee_mode = kv
        .get(&format!("radio.{idx}.ieee_mode"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let devname = kv
        .get(&format!("radio.{idx}.devname"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let hwmode = kv
        .get(&format!("radio.{idx}.mode"))
        .or_else(|| kv.get(&format!("radio.{idx}.hard_band")))
        .map(|s| s.as_str())
        .unwrap_or("");
    let ch = kv
        .get(&format!("radio.{idx}.channel"))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if phyname == "wifi2" || ieee_mode.contains("6g") || hwmode.contains("6") || devname.contains("6g") || devname.starts_with("wifi2") {
        Band::Band6g
    } else if phyname == "wifi1"
        || ieee_mode.contains("11na")
        || ieee_mode.contains("11ac")
        || ieee_mode.contains("11axa")
        || hwmode == "na"
        || ch >= 36
        || devname.starts_with("wifi1")
        || idx == "2"
    {
        Band::Band5g
    } else if phyname == "wifi0"
        || ieee_mode.contains("11ng")
        || ieee_mode.contains("11axg")
        || ieee_mode.contains("11b")
    {
        Band::Band2g
    } else if idx == "3" {
        Band::Band6g
    } else {
        Band::Band2g
    }
}

fn width_from_ieee_mode(ieee_mode: &str) -> Option<u16> {
    let m = ieee_mode.to_ascii_lowercase();
    if m.contains("320") {
        Some(320)
    } else if m.contains("160") {
        Some(160)
    } else if m.contains("80") {
        Some(80)
    } else if m.contains("40") {
        Some(40)
    } else if m.contains("20") {
        Some(20)
    } else {
        None
    }
}

fn security_from_aaa(
    kv: &BTreeMap<String, String>,
    idx: &str,
    aidx: &str,
) -> (WlanSecurity, Option<String>, Option<String>, Option<u16>, Option<String>, PmfMode) {
    if kv.get(&format!("aaa.{aidx}.status")).map(|s| s.as_str()) == Some("disabled") {
        return (WlanSecurity::Open, None, None, None, None, PmfMode::Disabled);
    }
    let sec_raw = kv
        .get(&format!("wireless.{idx}.security"))
        .map(|s| s.as_str())
        .unwrap_or("none");
    let psk = kv.get(&format!("aaa.{aidx}.wpa.psk")).cloned();
    let akm = kv
        .get(&format!("aaa.{aidx}.wpa.key.1.mgmt"))
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    let wpa3_support = is_enabled(kv.get(&format!("aaa.{aidx}.wpa3.support")));
    let wpa3_transition = is_enabled(kv.get(&format!("aaa.{aidx}.wpa3.transition")));
    let radius_ip = kv.get(&format!("aaa.{aidx}.radius.auth.1.ip")).cloned();
    let radius_port = kv
        .get(&format!("aaa.{aidx}.radius.auth.1.port"))
        .and_then(|p| p.parse::<u16>().ok());
    let radius_secret = kv.get(&format!("aaa.{aidx}.radius.auth.1.secret")).cloned();
    let pmf_disabled = kv.get(&format!("aaa.{aidx}.pmf.status")).map(|s| s.as_str()) == Some("disabled");
    let mut pmf = if pmf_disabled {
        PmfMode::Disabled
    } else {
        match kv.get(&format!("aaa.{aidx}.pmf.mode")).map(|s| s.as_str()) {
            Some("2" | "required") => PmfMode::Required,
            Some("1" | "optional") => PmfMode::Optional,
            _ => PmfMode::Disabled,
        }
    };

    let sec = if wpa3_transition || (akm.contains("SAE") && akm.contains("WPA-PSK")) {
        if pmf == PmfMode::Disabled {
            pmf = PmfMode::Optional;
        }
        WlanSecurity::Wpa2Wpa3Mixed
    } else if wpa3_support || akm.contains("SAE") {
        pmf = PmfMode::Required;
        WlanSecurity::Wpa3Sae
    } else if akm.contains("WPA-EAP-SHA256") {
        WlanSecurity::Wpa3Enterprise
    } else if akm.contains("WPA-EAP") || radius_ip.is_some() {
        WlanSecurity::Wpa2Enterprise
    } else if sec_raw == "none" && psk.is_none() && radius_ip.is_none() {
        pmf = PmfMode::Disabled;
        WlanSecurity::Open
    } else {
        WlanSecurity::Wpa2Psk
    };
    (sec, psk, radius_ip, radius_port, radius_secret, pmf)
}

/// Compile a UniFi Controller `system.cfg` payload into a candidate `DeviceConfig`
/// preserving local device identity, SSH keys, and `PolicyLock`.
pub fn parse_unifi_system_cfg(
    system_cfg: &str,
    mgmt_cfg: Option<&str>,
    base: &DeviceConfig,
) -> Result<DeviceConfig, PolicyViolation> {
    let kv = parse_kv_lines(system_cfg);
    let mut candidate = base.clone();

    if let Some(m) = mgmt_cfg {
        let parsed = parse_unifi_mgmt_cfg(m);
        if parsed.utermd_requested && base.policy_lock.forbid_remote_shell {
            return Err(PolicyViolation::RemoteShellForbidden);
        }
        if let Some(cv) = parsed.cfgversion {
            candidate.cfgversion = Some(cv);
        }
        if let Some(led) = parsed.led_enabled {
            if let RoleConfig::Ap { led_enabled, .. } = &mut candidate.role_config {
                *led_enabled = led;
            }
        }
    }

    if is_enabled(kv.get("utermd.status")) && base.policy_lock.forbid_remote_shell {
        return Err(PolicyViolation::RemoteShellForbidden);
    }

    if let Some(led_s) = kv.get("mgmt.led_enabled") {
        let led = led_s == "true" || led_s == "1" || led_s == "enabled";
        if let RoleConfig::Ap { led_enabled, .. } = &mut candidate.role_config {
            *led_enabled = led;
        }
    }

    if let Some(tz) = kv.get("system.timezone") {
        candidate.timezone = tz.clone();
    }
    if let Some(cc) = kv.get("radio.countrycode").and_then(|v| map_country_code(v)) {
        candidate.country = cc;
    }
    let mut ntp = Vec::new();
    for i in 1..=4 {
        if let Some(s) = kv.get(&format!("ntpclient.{i}.server")) {
            ntp.push(s.clone());
        }
    }
    if !ntp.is_empty() {
        candidate.ntp_servers = ntp;
    }

    // Collect radio, wireless, aaa, and vlan indices.
    let mut radio_indices = BTreeSet::new();
    let mut wireless_indices = BTreeSet::new();
    let mut aaa_by_devname: BTreeMap<String, String> = BTreeMap::new();
    let mut vlan_ids = BTreeSet::new();
    vlan_ids.insert(base.mgmt_vlan);
    for (k, v) in &kv {
        if let Some(rest) = k.strip_prefix("radio.") {
            if let Some((idx, _)) = rest.split_once('.') {
                if idx.chars().all(|c| c.is_ascii_digit()) {
                    radio_indices.insert(idx.to_string());
                }
            }
        } else if let Some(rest) = k.strip_prefix("wireless.") {
            if let Some((idx, _)) = rest.split_once('.') {
                if idx.chars().all(|c| c.is_ascii_digit()) {
                    wireless_indices.insert(idx.to_string());
                }
            }
        } else if let Some(rest) = k.strip_prefix("aaa.") {
            if let Some((idx, field)) = rest.split_once('.') {
                if field == "devname" && idx.chars().all(|c| c.is_ascii_digit()) {
                    aaa_by_devname.insert(v.clone(), idx.to_string());
                }
            }
        } else if let Some(rest) = k.strip_prefix("vlan.") {
            if let Some((idx, field)) = rest.split_once('.') {
                if field == "id" {
                    if let Some(id) = kv.get(&format!("vlan.{idx}.id")).and_then(|v| v.parse::<u16>().ok()) {
                        if (1..=4094).contains(&id) {
                            vlan_ids.insert(id);
                        }
                    }
                }
            }
        }
    }

    let mut radios = Vec::new();
    let mut radio_band_by_devname: BTreeMap<String, Band> = BTreeMap::new();
    for idx in &radio_indices {
        let band = band_from_radio_index_or_name(idx, &kv);
        if let Some(phy) = kv.get(&format!("radio.{idx}.phyname")) {
            radio_band_by_devname.insert(phy.clone(), band);
        }
        let devname = kv
            .get(&format!("radio.{idx}.devname"))
            .cloned()
            .unwrap_or_else(|| format!("radio{}", band.radio_index()));
        radio_band_by_devname.insert(devname, band);

        let disabled = !is_enabled(kv.get(&format!("radio.{idx}.status")));
        let ch_raw = kv
            .get(&format!("radio.{idx}.channel"))
            .cloned()
            .unwrap_or_else(|| "auto".to_string());
        let channel = if ch_raw == "0" || ch_raw.eq_ignore_ascii_case("auto") {
            if let Some(ch) = kv
                .get(&format!("radio.{idx}.freq"))
                .and_then(|s| s.parse::<u32>().ok())
                .and_then(freq_mhz_to_channel)
            {
                ChannelSpec::Fixed(ch)
            } else {
                ChannelSpec::Named("auto".to_string())
            }
        } else if let Ok(n) = ch_raw.parse::<u16>() {
            ChannelSpec::Fixed(n)
        } else {
            ChannelSpec::Named(ch_raw)
        };
        let ieee_mode = kv
            .get(&format!("radio.{idx}.ieee_mode"))
            .map(|s| s.as_str())
            .unwrap_or("");
        let chanbw_mhz = kv
            .get(&format!("radio.{idx}.chanbw"))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|w| matches!(w, 20 | 40 | 80 | 160 | 320));
        let width_mhz = chanbw_mhz
            .or_else(|| width_from_ieee_mode(ieee_mode))
            .or_else(|| {
                kv.get(&format!("radio.{idx}.mode"))
                    .and_then(|m| width_from_ieee_mode(m))
            })
            .unwrap_or_else(|| {
                match kv.get(&format!("radio.{idx}.cwm.mode")).map(|s| s.as_str()) {
                    Some("0") => 20,
                    Some("1") => 40,
                    Some("2") => 80,
                    Some("3") => 160,
                    Some("4") => 320,
                    _ => band.default_width_mhz(),
                }
            });
        let htmode = kv
            .get(&format!("radio.{idx}.htmode"))
            .cloned()
            .unwrap_or_else(|| crate::compiler::htmode_for_model_band(band, width_mhz, &base.model));
        let tx_power_dbm = kv
            .get(&format!("radio.{idx}.txpower"))
            .and_then(|s| s.parse::<u8>().ok());
        let base_radio = match &base.role_config {
            RoleConfig::Ap { radios: br, .. } => br.iter().find(|r| r.band == band),
            _ => None,
        };
        let rts_threshold = kv
            .get(&format!("radio.{idx}.rts"))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|v| (1..=2346).contains(v))
            .or_else(|| base_radio.and_then(|r| r.rts_threshold));
        let bss_color = kv
            .get(&format!("radio.{idx}.bss_color"))
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|v| (1..=63).contains(v))
            .or_else(|| base_radio.and_then(|r| r.bss_color));
        let punct_bitmap = kv
            .get(&format!("radio.{idx}.punct_bitmap"))
            .and_then(|s| {
                if let Some(hx) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u16::from_str_radix(hx, 16).ok()
                } else {
                    s.parse::<u16>().ok()
                }
            })
            .or_else(|| base_radio.and_then(|r| r.punct_bitmap));
        let mbssid_ema = kv
            .get(&format!("radio.{idx}.mbssid"))
            .or_else(|| kv.get("radio.mbssid"))
            .map(|s| matches!(s.as_str(), "enabled" | "true" | "1" | "yes"))
            .or_else(|| base_radio.and_then(|r| r.mbssid_ema));
        radios.push(ResolvedRadio {
            band,
            ifname: format!("radio{}", band.radio_index()),
            channel,
            width_mhz,
            htmode,
            tx_power_dbm,
            disabled,
            rts_threshold,
            aql_threshold_us: base_radio.and_then(|r| r.aql_threshold_us),
            txq_limit_pkts: base_radio.and_then(|r| r.txq_limit_pkts),
            txq_memory_limit_bytes: base_radio.and_then(|r| r.txq_memory_limit_bytes),
            bss_color,
            punct_bitmap,
            mbssid_ema,
        });
    }

    let mut wlans = Vec::new();
    let mut band_vap_counter: BTreeMap<Band, usize> = BTreeMap::new();
    let mut has_vwire_downlink = false;
    let mut has_vwire_uplink = false;
    let mut fallback_mesh_ssid: Option<String> = None;
    let mut fallback_mesh_psk: Option<String> = None;
    let mut mesh_band: Option<Band> = None;

    for idx in &wireless_indices {
        if !is_enabled(kv.get(&format!("wireless.{idx}.status"))) {
            continue;
        }
        if is_enabled(kv.get(&format!("wireless.{idx}.element_adopt"))) {
            continue;
        }
        let devname = kv
            .get(&format!("wireless.{idx}.devname"))
            .cloned()
            .unwrap_or_default();
        let aidx = aaa_by_devname
            .get(&devname)
            .map(|s| s.as_str())
            .unwrap_or(idx.as_str());
        let band = kv
            .get(&format!("wireless.{idx}.parent"))
            .and_then(|p| radio_band_by_devname.get(p).copied())
            .or_else(|| radio_band_by_devname.get(&devname).copied())
            .unwrap_or_else(|| {
                if devname.contains("6") && devname.contains("wifi2") {
                    Band::Band6g
                } else if devname.starts_with("rai")
                    || devname.starts_with("ath1")
                    || devname.starts_with("wifi1")
                    || devname.starts_with("vwire")
                {
                    Band::Band5g
                } else {
                    Band::Band2g
                }
            });
        let usage = kv
            .get(&format!("wireless.{idx}.usage"))
            .map(|s| s.as_str())
            .unwrap_or("");
        let is_mesh_vap = usage == "uplink"
            || usage == "downlink"
            || is_enabled(kv.get(&format!("wireless.{idx}.vwire")))
            || is_enabled(kv.get(&format!("wireless.{idx}.vport")));
        if is_mesh_vap {
            if usage == "downlink" || is_enabled(kv.get(&format!("wireless.{idx}.vwire"))) {
                has_vwire_downlink = true;
                if fallback_mesh_ssid.is_none() {
                    fallback_mesh_ssid = kv.get(&format!("wireless.{idx}.ssid")).cloned();
                }
                if fallback_mesh_psk.is_none() {
                    fallback_mesh_psk = kv.get(&format!("aaa.{aidx}.wpa.psk")).cloned();
                }
                if mesh_band.is_none() {
                    mesh_band = Some(band);
                }
            }
            if usage == "uplink" || is_enabled(kv.get(&format!("wireless.{idx}.vport"))) {
                has_vwire_uplink = true;
                if mesh_band.is_none() {
                    mesh_band = Some(band);
                }
            }
            continue;
        }
        let Some(ssid) = kv.get(&format!("wireless.{idx}.ssid")).cloned() else {
            continue;
        };
        let vlan = kv
            .get(&format!("wireless.{idx}.vlan_id"))
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|v| (1..=4094).contains(v))
            .unwrap_or(base.mgmt_vlan);
        vlan_ids.insert(vlan);

        let (security, passphrase, radius_server, radius_port, radius_secret, pmf) =
            security_from_aaa(&kv, idx, aidx);
        let vap_i = *band_vap_counter.get(&band).unwrap_or(&0);
        band_vap_counter.insert(band, vap_i + 1);
        let net_name = if vlan == base.mgmt_vlan {
            "mgmt".to_string()
        } else {
            format!("vlan{vlan}")
        };
        let ft_wildcard_key_hex = kv
            .get(&format!("aaa.{aidx}.iapp_key"))
            .filter(|s| s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .cloned();
        let mobility_domain_override = Some(
            kv.get(&format!("aaa.{aidx}.mobility_domain"))
                .or_else(|| kv.get(&format!("wireless.{idx}.mobility_domain")))
                .map(|s| s.trim())
                .filter(|s| s.len() == 4 && s.chars().all(|c| c.is_ascii_hexdigit()))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| libreufi_schema::derive_unifi_wlan_id(&ssid)),
        );
        wlans.push(ResolvedWlan {
            name: format!("unifi-{idx}"),
            ssid,
            network: net_name,
            vlan,
            band,
            ifname: format!("phy{}-ap{}", band.radio_index(), vap_i),
            security,
            passphrase,
            radius_server,
            radius_port,
            radius_secret,
            hidden: is_enabled(kv.get(&format!("wireless.{idx}.hide_ssid"))),
            fast_roaming_80211r: is_enabled(kv.get(&format!("wireless.{idx}.fastroaming.status")))
                || is_enabled(kv.get(&format!("aaa.{aidx}.ft.status")))
                || is_enabled(kv.get(&format!("aaa.{aidx}.wpa3.ft.status"))),
            bss_transition_80211v: is_enabled(kv.get(&format!("aaa.{aidx}.bss_transition")))
                || is_enabled(kv.get(&format!("wireless.{idx}.bss_transition"))),
            rrm_80211k: kv
                .get(&format!("aaa.{aidx}.11k.status"))
                .or_else(|| kv.get(&format!("wireless.{idx}.rrm")))
                .map(|s| !matches!(s.as_str(), "disabled" | "false" | "0" | "no"))
                .unwrap_or(true),
            pmf,
            multicast_to_unicast: true,
            isolate_clients: is_enabled(kv.get(&format!("wireless.{idx}.l2_isolation"))),
            nas_identifier: format!("{}-{}-unifi{}", base.device_name, band.as_str(), idx),
            r1_key_holder: base
                .mac
                .clone()
                .unwrap_or_else(|| "02:4c:55:00:00:01".to_string()),
            roaming_peers: Vec::new(),
            wds: is_enabled(kv.get(&format!("wireless.{idx}.wds"))),
            mobility_domain_override,
            ft_wildcard_key_hex,
            dtim_period: kv
                .get(&format!("wireless.{idx}.dtim_period"))
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&d| d >= 1),
            mld_id: kv
                .get(&format!("wireless.{idx}.mld"))
                .or_else(|| kv.get(&format!("wireless.{idx}.mlo")))
                .and_then(|s| s.parse::<u8>().ok()),
        });
    }

    let mesh = if is_enabled(kv.get("mesh.status")) || has_vwire_downlink || has_vwire_uplink {
        let ssid = kv
            .get("mesh.essid")
            .cloned()
            .or(fallback_mesh_ssid)
            .unwrap_or_default();
        let passphrase = kv
            .get("mesh.psk")
            .cloned()
            .or(fallback_mesh_psk)
            .unwrap_or_default();
        if !ssid.is_empty() && !passphrase.is_empty() {
            let mut preferred_uplinks = Vec::new();
            for key in ["mesh.serial1", "mesh.serial2"] {
                if let Some(serial) = kv.get(key) {
                    if !serial.trim().is_empty() {
                        preferred_uplinks.push(serial.trim().to_string());
                    }
                }
            }
            Some(MeshConfig {
                enabled: true,
                ssid,
                passphrase,
                band: mesh_band.unwrap_or(Band::Band5g),
                serve_downlink: has_vwire_downlink
                    || (!has_vwire_uplink && is_enabled(kv.get("mesh.status"))),
                allow_uplink: has_vwire_uplink || is_enabled(kv.get("connectivity.status")),
                preferred_uplinks,
                dual_band_downlink: false,
            })
        } else {
            None
        }
    } else {
        None
    };

    if !vlan_ids.is_empty() {
        candidate.networks = vlan_ids
            .into_iter()
            .map(|vlan| {
                let is_mgmt = vlan == base.mgmt_vlan;
                ResolvedNetwork {
                    name: if is_mgmt {
                        "mgmt".to_string()
                    } else {
                        format!("vlan{vlan}")
                    },
                    vlan,
                    subnet: None,
                    gateway: None,
                    dhcp: is_mgmt,
                    isolate_clients: false,
                    management: is_mgmt,
                }
            })
            .collect();
    }

    if let RoleConfig::Ap { led_enabled, .. } = &candidate.role_config {
        if !radios.is_empty() || !wlans.is_empty() || mesh.is_some() {
            candidate.role_config = RoleConfig::Ap {
                radios,
                wlans,
                led_enabled: *led_enabled,
                mesh,
            };
        }
    }

    enforce_policy_lock(&candidate, base, &base.policy_lock)
}

/// Enforce immutable `PolicyLock` guardrails against any untrusted or controller-pushed config.
pub fn enforce_policy_lock(
    candidate: &DeviceConfig,
    current: &DeviceConfig,
    lock: &PolicyLock,
) -> Result<DeviceConfig, PolicyViolation> {
    let mut out = candidate.clone();
    out.policy_lock = lock.clone();

    if lock.lock_ssh {
        if candidate.ssh_admin_keys != current.ssh_admin_keys
            || candidate.ssh_user_ca != current.ssh_user_ca
        {
            if !lock.locked_ssh_keys.is_empty() {
                out.ssh_admin_keys = lock.locked_ssh_keys.clone();
            } else {
                out.ssh_admin_keys = current.ssh_admin_keys.clone();
            }
            if lock.locked_user_ca.is_some() {
                out.ssh_user_ca = lock.locked_user_ca.clone();
            } else {
                out.ssh_user_ca = current.ssh_user_ca.clone();
            }
        }
    }

    if lock.lock_management_vlan {
        let locked_vlan = lock.locked_mgmt_vlan.unwrap_or(current.mgmt_vlan);
        if candidate.mgmt_vlan != locked_vlan {
            return Err(PolicyViolation::ManagementVlanLocked {
                locked: locked_vlan,
                attempted: candidate.mgmt_vlan,
            });
        }
    }

    Ok(out)
}

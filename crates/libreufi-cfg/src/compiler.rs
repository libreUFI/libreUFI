use libreufi_schema::{
    derive_bssid, derive_ft_key_hex, ApRoleConfig, Band, ChannelSpec, DeviceConfig, DeviceRole,
    GatewayRoleConfig, PmfMode, PolicyLock, RadioConfig, ResolvedNetwork, ResolvedRadio,
    ResolvedSwitchPort, ResolvedWlan, RoamingPeer, RoleConfig, SiteConfig, SiteDeviceDef,
    SwitchPortMode, SwitchRoleConfig, WlanSecurity,
};
use std::collections::BTreeMap;
use std::fs;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CompileError {
    #[error("device '{0}' not found in site config")]
    DeviceNotFound(String),
    #[error("failed to resolve secret reference '{0}': {1}")]
    Secret(String, String),
    #[error("invalid network reference '{0}'")]
    UnknownNetwork(String),
}

pub fn resolve_secret(passphrase: Option<&str>, secret_ref: Option<&str>) -> Result<Option<String>, CompileError> {
    if let Some(p) = passphrase {
        return Ok(Some(p.to_string()));
    }
    let Some(sref) = secret_ref else {
        return Ok(None);
    };
    if let Some(var) = sref.strip_prefix("env:") {
        let val = std::env::var(var)
            .map_err(|_| CompileError::Secret(sref.to_string(), format!("env var {var} not set")))?;
        return Ok(Some(val));
    }
    if let Some(path) = sref.strip_prefix("file:") {
        let val = fs::read_to_string(path)
            .map_err(|e| CompileError::Secret(sref.to_string(), e.to_string()))?;
        return Ok(Some(val.trim_end_matches(&['\r', '\n'][..]).to_string()));
    }
    Err(CompileError::Secret(
        sref.to_string(),
        "unsupported secret_ref scheme (expected env: or file:)".into(),
    ))
}

pub(crate) fn is_wifi7_model(model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    m.starts_with("u7-") || m.starts_with("u7pro") || m == "u7"
}

pub(crate) fn is_wifi6_model(model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    m.starts_with("u6-") || matches!(m.as_str(), "uapl6" | "ualr6v2" | "uap6mp" | "ual6")
}

pub(crate) fn htmode_for_model_band(band: Band, width_mhz: u16, model: &str) -> String {
    if band == Band::Band6g || is_wifi7_model(model) {
        format!("EHT{width_mhz}")
    } else if is_wifi6_model(model) {
        format!("HE{width_mhz}")
    } else if band == Band::Band2g {
        if width_mhz >= 40 {
            "HT40".to_string()
        } else {
            "HT20".to_string()
        }
    } else {
        match width_mhz {
            20 => "VHT20".to_string(),
            40 => "VHT40".to_string(),
            160 => "VHT160".to_string(),
            _ => "VHT80".to_string(),
        }
    }
}

fn default_bands_for_model(model: &str) -> Vec<Band> {
    if is_wifi7_model(model) {
        vec![Band::Band2g, Band::Band5g, Band::Band6g]
    } else {
        vec![Band::Band2g, Band::Band5g]
    }
}

fn roaming_secret_bytes(site: &SiteConfig) -> Vec<u8> {
    if let Some(hex_s) = &site.site.roaming_secret_hex {
        if let Ok(bytes) = hex::decode(hex_s) {
            if bytes.len() >= 16 {
                return bytes;
            }
        }
    }
    // Deterministic fallback derived from site name + mobility domain so builds remain reproducible.
    format!("libreufi-default-ft:{}:{}", site.site.name, site.site.roaming_domain).into_bytes()
}

pub fn compile_all_devices(site: &SiteConfig, resolve_secrets: bool) -> Result<BTreeMap<String, DeviceConfig>, CompileError> {
    let mut out = BTreeMap::new();
    for name in site.devices.keys() {
        out.insert(name.clone(), compile_site_device(site, name, resolve_secrets)?);
    }
    Ok(out)
}

pub fn compile_site_device(
    site: &SiteConfig,
    device_name: &str,
    resolve_secrets: bool,
) -> Result<DeviceConfig, CompileError> {
    let dev: &SiteDeviceDef = site
        .devices
        .get(device_name)
        .ok_or_else(|| CompileError::DeviceNotFound(device_name.to_string()))?;

    let mut networks = Vec::new();
    let mut net_map = BTreeMap::new();
    let mut mgmt_vlan = 1u16;
    for (nname, ndef) in &site.networks {
        if ndef.management {
            mgmt_vlan = ndef.vlan;
        }
        let rn = ResolvedNetwork {
            name: nname.clone(),
            vlan: ndef.vlan,
            subnet: ndef.subnet.clone(),
            gateway: ndef.gateway.clone(),
            dhcp: ndef.dhcp,
            isolate_clients: ndef.isolate_clients,
            management: ndef.management,
        };
        net_map.insert(nname.clone(), rn.clone());
        networks.push(rn);
    }

    let mut policy_lock = dev
        .policy_lock
        .clone()
        .or_else(|| site.site.default_policy_lock.clone())
        .unwrap_or_else(PolicyLock::default);
    if policy_lock.locked_mgmt_vlan.is_none() && policy_lock.lock_management_vlan {
        policy_lock.locked_mgmt_vlan = Some(mgmt_vlan);
    }
    if policy_lock.locked_ssh_keys.is_empty() && policy_lock.lock_ssh {
        policy_lock.locked_ssh_keys = site.site.ssh_admin_keys.clone();
    }
    if policy_lock.locked_user_ca.is_none() && policy_lock.lock_ssh {
        policy_lock.locked_user_ca = site.site.ssh_user_ca.clone();
    }

    let role_config = match dev.role {
        DeviceRole::Ap => {
            let ap = dev.ap.clone().unwrap_or_else(ApRoleConfig::default);
            let bands = default_bands_for_model(&dev.model);
            let mut radios = Vec::new();
            for band in &bands {
                let rc = ap.radios.get(band).cloned().unwrap_or(RadioConfig {
                    channel: ChannelSpec::Named("auto".to_string()),
                    width_mhz: band.default_width_mhz(),
                    tx_power_dbm: None,
                    disabled: false,
                    rts_threshold: None,
                    aql_threshold_us: None,
                    txq_limit_pkts: None,
                    txq_memory_limit_bytes: None,
                    bss_color: None,
                    punct_bitmap: None,
                    mbssid_ema: None,
                });
                radios.push(ResolvedRadio {
                    band: *band,
                    ifname: format!("radio{}", band.radio_index()),
                    channel: rc.channel,
                    width_mhz: rc.width_mhz,
                    htmode: htmode_for_model_band(*band, rc.width_mhz, &dev.model),
                    tx_power_dbm: rc.tx_power_dbm,
                    disabled: rc.disabled,
                    rts_threshold: rc.rts_threshold,
                    aql_threshold_us: rc.aql_threshold_us,
                    txq_limit_pkts: rc.txq_limit_pkts,
                    txq_memory_limit_bytes: rc.txq_memory_limit_bytes,
                    bss_color: rc.bss_color,
                    punct_bitmap: rc.punct_bitmap,
                    mbssid_ema: rc.mbssid_ema,
                });
            }

            let ft_secret = roaming_secret_bytes(site);
            let mut wlans = Vec::new();
            let mut per_band_idx: BTreeMap<Band, usize> = BTreeMap::new();
            for (wname, wdef) in &site.wlans {
                if let Some(overrides) = &ap.wlan_overrides {
                    if !overrides.contains(wname) {
                        continue;
                    }
                }
                let net = net_map
                    .get(&wdef.network)
                    .ok_or_else(|| CompileError::UnknownNetwork(wdef.network.clone()))?;
                let passphrase = if resolve_secrets {
                    resolve_secret(wdef.passphrase.as_deref(), wdef.secret_ref.as_deref())?
                } else {
                    wdef.passphrase
                        .clone()
                        .or_else(|| wdef.secret_ref.clone())
                };
                let radius_secret = wdef.radius_secret.clone();

                for band in &wdef.bands {
                    if !bands.contains(band) {
                        continue;
                    }
                    let idx = *per_band_idx.get(band).unwrap_or(&0);
                    per_band_idx.insert(*band, idx + 1);

                    let nas_id = format!("{}-{}-{}", device_name, band.as_str(), wname);
                    let r1_kh = derive_bssid(dev.mac.as_deref(), device_name, *band, idx);
                    let pmf = if *band == Band::Band6g
                        || matches!(
                            wdef.security,
                            WlanSecurity::Wpa3Sae | WlanSecurity::Wpa3Enterprise | WlanSecurity::Owe
                        ) {
                        PmfMode::Required
                    } else if matches!(wdef.security, WlanSecurity::Wpa2Wpa3Mixed)
                        && wdef.pmf == PmfMode::Disabled
                    {
                        PmfMode::Optional
                    } else {
                        wdef.pmf
                    };

                    let mut roaming_peers = Vec::new();
                    if wdef.fast_roaming_80211r {
                        for (peer_name, peer_dev) in &site.devices {
                            if peer_name == device_name || peer_dev.role != DeviceRole::Ap {
                                continue;
                            }
                            let peer_bands = default_bands_for_model(&peer_dev.model);
                            if !peer_bands.contains(band) {
                                continue;
                            }
                            let peer_bssid = derive_bssid(peer_dev.mac.as_deref(), peer_name, *band, idx);
                            let peer_nas = format!("{}-{}-{}", peer_name, band.as_str(), wname);
                            let r0_key = derive_ft_key_hex(
                                &ft_secret,
                                &site.site.roaming_domain,
                                &peer_nas,
                                &nas_id,
                                &wdef.ssid,
                            );
                            let r1_key = derive_ft_key_hex(
                                &ft_secret,
                                &site.site.roaming_domain,
                                &nas_id,
                                &peer_nas,
                                &wdef.ssid,
                            );
                            roaming_peers.push(RoamingPeer {
                                device_name: peer_name.clone(),
                                bssid: peer_bssid,
                                nas_id: peer_nas,
                                r0kh_key_hex: r0_key,
                                r1kh_key_hex: r1_key,
                            });
                        }
                    }

                    wlans.push(ResolvedWlan {
                        name: wname.clone(),
                        ssid: wdef.ssid.clone(),
                        network: wdef.network.clone(),
                        vlan: net.vlan,
                        band: *band,
                        ifname: format!("phy{}-ap{}", band.radio_index(), idx),
                        security: wdef.security,
                        passphrase: passphrase.clone(),
                        radius_server: wdef.radius_server.clone(),
                        radius_port: wdef.radius_port.or(Some(1812)),
                        radius_secret: radius_secret.clone(),
                        hidden: wdef.hidden,
                        fast_roaming_80211r: wdef.fast_roaming_80211r,
                        bss_transition_80211v: wdef.bss_transition_80211v,
                        rrm_80211k: wdef.rrm_80211k,
                        pmf,
                        multicast_to_unicast: wdef.multicast_to_unicast,
                        isolate_clients: wdef.isolate_clients || net.isolate_clients,
                        nas_identifier: nas_id,
                        r1_key_holder: r1_kh,
                        roaming_peers,
                        wds: false,
                        mobility_domain_override: None,
                        ft_wildcard_key_hex: None,
                        dtim_period: wdef.dtim_period,
                        mld_id: wdef.mld_id,
                    });
                }
            }

            RoleConfig::Ap {
                radios,
                wlans,
                led_enabled: ap.led_enabled,
                mesh: ap.mesh.clone(),
            }
        }
        DeviceRole::Switch => {
            let sw = dev.switch.clone().unwrap_or_else(SwitchRoleConfig::default);
            let mut all_wlan_vlans: Vec<u16> = site
                .wlans
                .values()
                .filter_map(|w| net_map.get(&w.network).map(|n| n.vlan))
                .filter(|v| *v != mgmt_vlan)
                .collect();
            all_wlan_vlans.sort_unstable();
            all_wlan_vlans.dedup();

            let mut all_vlans: Vec<u16> = net_map.values().map(|n| n.vlan).collect();
            all_vlans.sort_unstable();
            all_vlans.dedup();

            let mut ports = Vec::new();
            for (pname, pcfg) in &sw.ports {
                let (mode, native_vlan, tagged_vlans) = match pcfg.profile.as_deref() {
                    Some("ap-trunk") => (
                        SwitchPortMode::Trunk,
                        Some(mgmt_vlan),
                        all_wlan_vlans.clone(),
                    ),
                    Some("uplink") => {
                        let tagged: Vec<u16> = all_vlans
                            .iter()
                            .copied()
                            .filter(|v| *v != mgmt_vlan)
                            .collect();
                        (SwitchPortMode::Uplink, Some(mgmt_vlan), tagged)
                    }
                    _ => {
                        let nat = pcfg
                            .native_network
                            .as_ref()
                            .and_then(|n| net_map.get(n))
                            .map(|n| n.vlan);
                        let mut tagged: Vec<u16> = pcfg
                            .tagged_networks
                            .iter()
                            .filter_map(|n| net_map.get(n).map(|r| r.vlan))
                            .collect();
                        tagged.sort_unstable();
                        tagged.dedup();
                        (pcfg.mode, nat, tagged)
                    }
                };
                ports.push(ResolvedSwitchPort {
                    port: pname.clone(),
                    linux_ifname: format!("lan{pname}"),
                    mode,
                    native_vlan,
                    tagged_vlans,
                    poe: pcfg.poe,
                    poe_watchdog_ip: pcfg.poe_watchdog_ip.clone(),
                    lacp_group: pcfg.lacp_group,
                    stp_edge: pcfg.stp_edge,
                });
            }
            RoleConfig::Switch {
                ports,
                stp_enabled: sw.stp_enabled,
            }
        }
        DeviceRole::Gateway => {
            let gw = dev.gateway.clone().unwrap_or_else(GatewayRoleConfig::default);
            RoleConfig::Gateway {
                wan_interfaces: gw.wan_interfaces,
                firewall_rules: gw.firewall_rules,
                wireguard_peers: gw.wireguard_peers,
                sqm_cake_mbps: gw.sqm_cake_mbps,
            }
        }
    };

    Ok(DeviceConfig {
        schema_version: 1,
        site_name: site.site.name.clone(),
        device_name: device_name.to_string(),
        role: dev.role,
        model: dev.model.clone(),
        mac: dev.mac.clone(),
        country: site.site.country.to_ascii_uppercase(),
        timezone: site.site.timezone.clone(),
        ntp_servers: site.site.ntp_servers.clone(),
        roaming_domain: site.site.roaming_domain.to_ascii_lowercase(),
        authority: dev.authority.clone(),
        policy_lock,
        mgmt_vlan,
        ssh_admin_keys: site.site.ssh_admin_keys.clone(),
        ssh_operator_keys: site.site.ssh_operator_keys.clone(),
        ssh_readonly_keys: site.site.ssh_readonly_keys.clone(),
        ssh_user_ca: site.site.ssh_user_ca.clone(),
        ssh_admin_principals: site.site.ssh_admin_principals.clone(),
        ssh_operator_principals: site.site.ssh_operator_principals.clone(),
        ssh_readonly_principals: site.site.ssh_readonly_principals.clone(),
        networks,
        role_config,
        cfgversion: None,
    })
}

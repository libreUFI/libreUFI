use libreufi_cfg::{
    compile_all_devices, compile_site_device, enforce_policy_lock, parse_unifi_system_cfg,
    render_device_artifacts, render_device_artifacts_with_uplink, CommitManager, NoopApplyHook,
    PolicyViolation,
};
use libreufi_schema::{diff_configs, parse_site_str, Band, RoleConfig, WlanSecurity};
use std::sync::Arc;
use std::time::Duration;

const TWO_AP_SITE: &str = r#"
[site]
name = "office"
roaming_domain = "a1b2"
roaming_secret_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
country = "DE"
ssh_admin_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAdmin admin@test"]
ssh_user_ca = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestCa ca@test"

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
passphrase = "corp-very-strong-password"
bands = ["5g", "6g"]
fast_roaming_80211r = true

[wlans.IoT]
ssid = "IoT"
network = "iot"
security = "wpa2-psk"
passphrase = "iot-very-strong-password"
bands = ["2g"]

[devices.ap-1]
role = "ap"
model = "u7-pro-xg"
mac = "02:4c:55:00:00:10"
host = "10.0.1.11"

[devices.ap-2]
role = "ap"
model = "u7-pro-xg"
mac = "02:4c:55:00:00:20"
host = "10.0.1.12"

[devices.sw-core]
role = "switch"
model = "usw-pro-xg"
host = "10.0.1.2"
[devices.sw-core.switch.ports.1]
profile = "uplink"
[devices.sw-core.switch.ports.2]
profile = "ap-trunk"
poe = "auto"

[devices.gw-edge]
role = "gateway"
model = "uxg-max"
host = "10.0.1.1"
[[devices.gw-edge.gateway.firewall_rules]]
name = "block-iot-to-corp"
from = "iot"
to = "corp"
action = "drop"
"#;

#[test]
fn compile_symmetric_80211r_and_roles() {
    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let all = compile_all_devices(&site, true).unwrap();
    let ap1 = &all["ap-1"];
    let ap2 = &all["ap-2"];

    let (RoleConfig::Ap { wlans: w1, .. }, RoleConfig::Ap { wlans: w2, .. }) =
        (&ap1.role_config, &ap2.role_config)
    else {
        panic!("expected AP role configs");
    };
    let c1 = w1.iter().find(|w| w.ssid == "CorpNet" && w.band.as_str() == "5g").unwrap();
    let c2 = w2.iter().find(|w| w.ssid == "CorpNet" && w.band.as_str() == "5g").unwrap();
    assert_eq!(c1.roaming_peers.len(), 1);
    assert_eq!(c2.roaming_peers.len(), 1);
    // ap-1's r0kh key for ap-2 must match ap-2's r1kh key for ap-1.
    assert_eq!(c1.roaming_peers[0].r0kh_key_hex, c2.roaming_peers[0].r1kh_key_hex);

    let art1 = render_device_artifacts(ap1);
    assert!(art1.uci_wireless.contains("ieee80211r '1'"));
    assert!(art1.sshd_config.contains("mlkem768x25519-sha256"));
    assert!(art1.sshd_config.contains("AuthorizedKeysFile /etc/ssh/authorized_keys"));
    assert!(art1.sshd_config.contains("MaxAuthTries 6"));
    assert!(art1.sshd_config.contains("PasswordAuthentication no"));
    assert!(art1.sshd_config.contains("Subsystem libreufi /usr/sbin/libreufid rpc --role admin"));
    assert!(art1.sshd_config.contains("TrustedUserCAKeys"));
    assert!(art1.uci_network.contains("vlan_filtering '1'"));
    assert!(art1.hostapd_confs.contains_key("hostapd-6g.conf"));

    // Switch ap-trunk expands to native mgmt VLAN 1 and tagged WLAN VLANs 10, 30.
    let sw = &all["sw-core"];
    if let RoleConfig::Switch { ports, .. } = &sw.role_config {
        let p2 = ports.iter().find(|p| p.port == "2").unwrap();
        assert_eq!(p2.native_vlan, Some(1));
        assert_eq!(p2.tagged_vlans, vec![10, 30]);
    } else {
        panic!("expected switch role");
    }

    // Gateway renders nftables rule.
    let gw_art = render_device_artifacts(&all["gw-edge"]);
    assert!(gw_art.nftables_gateway.unwrap().contains("block-iot-to-corp"));
}

#[test]
fn unifi_system_cfg_and_policy_lock() {
    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let base = compile_site_device(&site, "ap-1", true).unwrap();

    let sys_cfg = r#"
radio.1.status=enabled
radio.1.devname=wifi0
radio.1.channel=6
radio.1.cwm.mode=0
radio.2.status=enabled
radio.2.devname=wifi1
radio.2.channel=36
radio.2.cwm.mode=2
wireless.1.status=enabled
wireless.1.devname=ath1
wireless.1.ssid=MigratedCorp
wireless.1.vlan_id=10
wireless.1.security=wpapsk
aaa.1.wpa.key.1.mgmt=SAE
aaa.1.wpa.psk=new-controller-psk
aaa.1.pmf.mode=2
wireless.1.fastroaming.status=enabled
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, Some("cfgversion=abc123\n"), &base).unwrap();
    assert_eq!(parsed.cfgversion.as_deref(), Some("abc123"));
    assert_eq!(parsed.ssh_admin_keys, base.ssh_admin_keys);
    let diff = diff_configs(&base, &parsed);
    assert!(diff.changed);
    assert!(diff.format_human().contains("<redacted>") || diff.format_human().contains("MigratedCorp"));

    // Remote shell request must be rejected by policy_lock.
    let bad = parse_unifi_system_cfg("utermd.status=enabled\n", None, &base);
    assert!(matches!(bad, Err(PolicyViolation::RemoteShellForbidden)));

    // Management VLAN tamper must be rejected by policy_lock.
    let mut tamper = base.clone();
    tamper.mgmt_vlan = 999;
    let res = enforce_policy_lock(&tamper, &base, &base.policy_lock);
    assert!(matches!(res, Err(PolicyViolation::ManagementVlanLocked { locked: 1, attempted: 999 })));
}

#[tokio::test]
async fn commit_manager_confirm_and_auto_rollback() {
    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let cfg_a = compile_site_device(&site, "ap-1", true).unwrap();
    let mut cfg_b = cfg_a.clone();
    cfg_b.timezone = "UTC".to_string();

    let dir = std::env::temp_dir().join(format!("libreufi-commit-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mgr = CommitManager::new(&dir, Arc::new(NoopApplyHook)).unwrap();
    mgr.seed_if_empty(cfg_a.clone()).await.unwrap();

    // Case 1: unconfirmed commit rolls back automatically.
    let _tx = mgr.apply_staged(cfg_b.clone(), Duration::from_millis(200)).await.unwrap();
    assert_eq!(mgr.active_config().await.unwrap().unwrap().timezone, "UTC");
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(mgr.active_config().await.unwrap().unwrap().timezone, cfg_a.timezone);
    assert_eq!(mgr.status().await.unwrap().rollback_count, 1);

    // Case 2: confirmed commit stays active.
    let tx2 = mgr.apply_staged(cfg_b.clone(), Duration::from_millis(250)).await.unwrap();
    mgr.confirm(&tx2.tx_id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(mgr.active_config().await.unwrap().unwrap().timezone, "UTC");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn u6_pro_flat_lan_uses_lan_port_and_plain_bridge() {
    let flat_site = r#"
[site]
name = "home"
roaming_domain = "e180"
country = "DE"
ssh_admin_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAdmin admin@test"]

[networks.mgmt]
vlan = 1
subnet = "192.0.2.0/24"
gateway = "192.0.2.1"
dhcp = true
management = true

[devices.ap-flat]
role = "ap"
model = "u6-pro"
host = "192.0.2.10"
"#;
    let site = parse_site_str(flat_site, false).unwrap();
    let cfg = compile_site_device(&site, "ap-flat", true).unwrap();
    let art = render_device_artifacts(&cfg);
    assert!(art.uci_network.contains("list ports 'lan'"));
    assert!(art.uci_network.contains("option device 'br-lan'"));
    assert!(art.uci_network.contains("option proto 'dhcp'"));
    assert!(!art.uci_network.contains("eth0"));
    assert!(!art.uci_network.contains("br-lan.1"));
    assert!(!art.uci_network.contains("vlan_filtering"));
}

#[test]
fn unifi_10_6_mesh_wpa3_and_iapp_key_parsing_and_render() {
    let flat_site = r#"
[site]
name = "home"
roaming_domain = "e180"
country = "US"
ssh_admin_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAdmin admin@test"]

[networks.mgmt]
vlan = 1
subnet = "192.0.2.0/24"
gateway = "192.0.2.1"
dhcp = true
management = true

[devices.ap-mesh]
role = "ap"
model = "u6-pro"
host = "192.0.2.10"
"#;
    let site = parse_site_str(flat_site, false).unwrap();
    let base = compile_site_device(&site, "ap-mesh", true).unwrap();

    let sys_cfg = r#"
radio.countrycode=276
radio.1.status=enabled
radio.1.phyname=wifi0
radio.1.devname=wifi0ap0
radio.1.channel=6
radio.1.cwm.mode=0
radio.1.ieee_mode=11nght20
radio.2.status=enabled
radio.2.phyname=wifi1
radio.2.devname=wifi1ap3
radio.2.channel=44
radio.2.cwm.mode=0
radio.2.ieee_mode=11naht80
aaa.1.status=enabled
aaa.1.devname=wifi0ap0
aaa.1.wpa.key.1.mgmt=SAE
aaa.1.wpa.psk=test-wlan-passphrase
aaa.1.wpa3.support=enabled
aaa.1.wpa3.transition=enabled
aaa.1.pmf.mode=1
aaa.1.ft.status=enabled
aaa.1.iapp_key=0123456789abcdef0123456789abcdef
wireless.1.status=enabled
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
wireless.1.ssid=TestNet
wireless.1.security=none
wireless.1.usage=user
aaa.2.status=enabled
aaa.2.devname=wifi1ap3
aaa.2.wpa.key.1.mgmt=SAE
aaa.2.wpa.psk=test-wlan-passphrase
aaa.2.wpa3.support=enabled
aaa.2.wpa3.transition=enabled
aaa.2.pmf.mode=1
aaa.2.ft.status=enabled
aaa.2.iapp_key=fedcba9876543210fedcba9876543210
wireless.2.status=enabled
wireless.2.parent=wifi1
wireless.2.devname=wifi1ap3
wireless.2.ssid=TestNet
wireless.2.security=none
wireless.2.usage=user
wireless.3.status=enabled
wireless.3.parent=wifi0
wireless.3.devname=wifi0ap2
wireless.3.ssid=element-hidden
wireless.3.element_adopt=enabled
aaa.7.status=enabled
aaa.7.devname=vwireap6
aaa.7.wpa.psk=test-mesh-passphrase-123
wireless.7.status=enabled
wireless.7.parent=wifi1
wireless.7.devname=vwireap6
wireless.7.ssid=vwire-testmesh
wireless.7.usage=downlink
wireless.7.vwire=enabled
wireless.8.status=enabled
wireless.8.parent=wifi1
wireless.8.devname=vwiresta7
wireless.8.ssid=vwire-testmesh
wireless.8.usage=uplink
wireless.8.vport=enabled
mesh.status=enabled
mesh.essid=vwire-testmesh
mesh.psk=test-mesh-passphrase-123
mesh.serial1=02:4c:55:aa:bb:cc
connectivity.status=enabled
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, Some("cfgversion=1122334455667788\n"), &base).unwrap();
    assert_eq!(parsed.country, "DE");

    let RoleConfig::Ap { radios, wlans, mesh, .. } = &parsed.role_config else {
        panic!("expected AP role");
    };
    let r5 = radios.iter().find(|r| r.band == Band::Band5g).unwrap();
    assert_eq!(r5.width_mhz, 80);
    assert_eq!(r5.htmode, "HE80");

    assert_eq!(wlans.len(), 2);
    assert!(wlans.iter().all(|w| w.ssid == "TestNet"));
    assert!(wlans.iter().all(|w| w.security == WlanSecurity::Wpa2Wpa3Mixed));
    assert!(wlans.iter().all(|w| w.fast_roaming_80211r));
    assert!(wlans.iter().all(|w| w.ft_wildcard_key_hex.is_some()));

    let m = mesh.as_ref().expect("mesh config parsed");
    assert!(m.enabled && m.serve_downlink && m.allow_uplink);
    assert_eq!(m.band, Band::Band5g);
    assert_eq!(m.ssid, "vwire-testmesh");
    assert_eq!(m.preferred_uplinks, vec!["02:4c:55:aa:bb:cc"]);

    let wired = render_device_artifacts_with_uplink(&parsed, false);
    assert!(wired.uci_wireless.contains("option channel '44'"));
    assert!(wired.uci_wireless.contains("config wifi-iface 'mesh_downlink'"));
    assert!(wired.uci_wireless.contains("config wifi-iface 'mesh_uplink'"));
    assert!(wired.uci_wireless.contains("option disabled '1'"));
    assert!(wired.uci_wireless.contains("list r0kh 'ff:ff:ff:ff:ff:ff,*,0123456789abcdef0123456789abcdef'"));
    assert!(!wired.uci_wireless.contains("element-hidden"));

    let wireless_up = render_device_artifacts_with_uplink(&parsed, true);
    assert!(wireless_up.uci_wireless.contains("option channel 'auto'"));
    assert!(wireless_up.uci_wireless.contains("option disabled '0'"));
}

#[test]
fn radio_airtime_tuning_compiles_preserves_across_unifi_and_renders_rts() {
    let tuned_site = r#"
[site]
name = "home"
roaming_domain = "e180"
country = "DE"
ssh_admin_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAdmin admin@test"]

[networks.mgmt]
vlan = 1
subnet = "192.0.2.0/24"
management = true

[devices.ap-tuned]
role = "ap"
model = "u6-pro"
host = "192.0.2.10"

[devices.ap-tuned.ap.radios.5g]
channel = 44
width_mhz = 40
rts_threshold = 512
aql_threshold_us = 6000
txq_limit_pkts = 2048
txq_memory_limit_bytes = 8388608
"#;
    let site = parse_site_str(tuned_site, false).unwrap();
    let cfg = compile_site_device(&site, "ap-tuned", true).unwrap();

    let art = render_device_artifacts(&cfg);
    assert!(art.uci_wireless.contains("option rts '512'"));

    let sys_cfg = r#"
radio.1.status=enabled
radio.1.phyname=wifi0
radio.1.channel=6
radio.1.ieee_mode=11nght20
radio.2.status=enabled
radio.2.phyname=wifi1
radio.2.channel=44
radio.2.ieee_mode=11naht40
"#;
    let merged = parse_unifi_system_cfg(sys_cfg, Some("cfgversion=deadbeef\n"), &cfg).unwrap();
    let RoleConfig::Ap { radios, .. } = &merged.role_config else {
        panic!("expected AP role");
    };
    let r5 = radios.iter().find(|r| r.band == Band::Band5g).unwrap();
    assert_eq!(r5.rts_threshold, Some(512));
    assert_eq!(r5.aql_threshold_us, Some(6000));
    assert_eq!(r5.txq_limit_pkts, Some(2048));
    assert_eq!(r5.txq_memory_limit_bytes, Some(8388608));
}

#[test]
fn uap_ac_mesh_pro_wifi5_htmode_and_swconfig_rendering() {
    let flat_site = r#"
[site]
name = "home"
roaming_domain = "e180"
country = "DE"
ssh_admin_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAdmin admin@test"]

[networks.mgmt]
vlan = 1
subnet = "192.0.2.0/24"
management = true

[devices.u7mp-ap]
role = "ap"
model = "u7mp"
host = "192.0.2.10"

[devices.u7mp-ap.ap.radios.2g]
channel = 1
width_mhz = 20

[devices.u7mp-ap.ap.radios.5g]
channel = 140
width_mhz = 20
"#;
    let site = parse_site_str(flat_site, false).unwrap();
    let cfg = compile_site_device(&site, "u7mp-ap", true).unwrap();
    let RoleConfig::Ap { radios, .. } = &cfg.role_config else {
        panic!("expected AP role");
    };
    assert_eq!(radios.len(), 2);
    assert_eq!(radios.iter().find(|r| r.band == Band::Band2g).unwrap().htmode, "HT20");
    assert_eq!(radios.iter().find(|r| r.band == Band::Band5g).unwrap().htmode, "VHT20");

    let art = render_device_artifacts(&cfg);
    assert!(art.uci_network.contains("config switch\n"));
    assert!(art.uci_network.contains("option name 'switch0'"));
    assert!(art.uci_network.contains("option enable_vlan '1'"));
    assert!(art.uci_network.contains("option ports '0t 2 3'"));
    assert!(art.uci_network.contains("list ports 'eth0.1'"));
    assert!(!art.uci_network.contains("vlan_filtering"));
    assert!(!art.uci_wireless.contains("EHT"));
    assert!(!art.uci_wireless.contains("HE20"));

    // UniFi system.cfg parsing must produce HT20/VHT20 and keep swconfig multi-VLAN tagging.
    let sys_cfg = r#"
radio.1.status=enabled
radio.1.phyname=wifi0
radio.1.channel=1
radio.1.ieee_mode=11nght20
radio.2.status=enabled
radio.2.phyname=wifi1
radio.2.channel=140
radio.2.ieee_mode=11naht20
wireless.1.status=enabled
wireless.1.parent=wifi0
wireless.1.devname=wifi0ap0
wireless.1.ssid=GuestNet
wireless.1.vlan_id=20
wireless.1.security=wpapsk
aaa.1.status=enabled
aaa.1.devname=wifi0ap0
aaa.1.wpa.psk=test-guest-passphrase
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, Some("cfgversion=00112233\n"), &cfg).unwrap();
    let RoleConfig::Ap { radios: pr, .. } = &parsed.role_config else {
        panic!("expected AP role");
    };
    assert_eq!(pr.iter().find(|r| r.band == Band::Band2g).unwrap().htmode, "HT20");
    assert_eq!(pr.iter().find(|r| r.band == Band::Band5g).unwrap().htmode, "VHT20");

    let multi = render_device_artifacts(&parsed);
    assert!(multi.uci_network.contains("option vid '1'\n\toption ports '0t 2 3'"));
    assert!(multi.uci_network.contains("option vid '20'\n\toption ports '0t 2t 3t'"));
    assert!(multi.uci_network.contains("list ports 'eth0'\n"));
    assert!(multi.uci_network.contains("list ports 'eth0:t'\n"));
    assert!(!multi.uci_network.contains("eth0:u*"));
    let h2 = multi.hostapd_confs.get("hostapd-2g.conf").unwrap();
    assert!(!h2.contains("ieee80211ax=1"));
}

#[test]
fn parses_6ghz_radio_freq_to_channel() {
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(2412), Some(1));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(2462), Some(11));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(2484), Some(14));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(5220), Some(44));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(5935), Some(2));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(5975), Some(5));
    assert_eq!(libreufi_cfg::freq_mhz_to_channel(6135), Some(37));

    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let base = compile_site_device(&site, "ap-1", true).unwrap();
    let sys_cfg = r#"
radio.1.status=enabled
radio.1.phyname=wifi0
radio.1.channel=1
radio.1.ieee_mode=11nght20
radio.2.status=enabled
radio.2.phyname=wifi1
radio.2.channel=44
radio.2.ieee_mode=11naht80
radio.3.status=enabled
radio.3.phyname=wifi2
radio.3.freq=6135
radio.3.ieee_mode=11naht160
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, Some("cfgversion=fedcba98\n"), &base).unwrap();
    let RoleConfig::Ap { radios, .. } = &parsed.role_config else {
        panic!("expected AP role");
    };
    let r6 = radios.iter().find(|r| r.band == Band::Band6g).unwrap();
    assert_eq!(r6.channel.fixed(), Some(37));
    assert_eq!(r6.width_mhz, 160);
    assert_eq!(r6.htmode, "EHT160");

    let sys_cfg_chanbw = r#"
radio.3.status=enabled
radio.3.phyname=wifi2
radio.3.channel=37
radio.3.chanbw=160
radio.3.cwm.mode=2
"#;
    let parsed_cb = parse_unifi_system_cfg(sys_cfg_chanbw, None, &base).unwrap();
    let RoleConfig::Ap { radios: rcb, .. } = &parsed_cb.role_config else {
        panic!("expected AP role");
    };
    let r6_cb = rcb.iter().find(|r| r.band == Band::Band6g).unwrap();
    assert_eq!(r6_cb.width_mhz, 160);
    assert_eq!(r6_cb.htmode, "EHT160");
}

#[test]
fn unifi_system_cfg_defaults_rrm_80211k_true_and_respects_disabled() {
    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let base = compile_site_device(&site, "ap-1", true).unwrap();
    let sys_cfg = r#"
radio.1.status=enabled
radio.1.phyname=wifi1
radio.1.channel=44
radio.1.ieee_mode=11naht80
wireless.1.status=enabled
wireless.1.devname=wifi1ap0
wireless.1.parent=wifi1
wireless.1.ssid=Default11k
wireless.1.security=wpapsk
aaa.1.status=enabled
aaa.1.devname=wifi1ap0
aaa.1.wpa.psk=correcthorsebatterystaple
wireless.2.status=enabled
wireless.2.devname=wifi1ap1
wireless.2.parent=wifi1
wireless.2.ssid=No11k
wireless.2.security=wpapsk
aaa.2.status=enabled
aaa.2.devname=wifi1ap1
aaa.2.11k.status=disabled
aaa.2.wpa.psk=correcthorsebatterystaple
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, None, &base).unwrap();
    let RoleConfig::Ap { wlans, .. } = &parsed.role_config else {
        panic!("expected AP role");
    };
    let w_default = wlans.iter().find(|w| w.ssid == "Default11k").unwrap();
    let w_disabled = wlans.iter().find(|w| w.ssid == "No11k").unwrap();
    assert!(w_default.rrm_80211k);
    assert!(!w_disabled.rrm_80211k);
}

#[test]
fn unifi_system_cfg_derives_per_ssid_mobility_domain_and_honors_override() {
    let site = parse_site_str(TWO_AP_SITE, false).unwrap();
    let base = compile_site_device(&site, "ap-1", true).unwrap();
    let sys_cfg = r#"
radio.1.status=enabled
radio.1.phyname=wifi1
radio.1.channel=44
radio.1.ieee_mode=11naht80
wireless.1.status=enabled
wireless.1.devname=wifi1ap0
wireless.1.parent=wifi1
wireless.1.ssid=CorpNet
wireless.1.security=wpapsk
aaa.1.status=enabled
aaa.1.devname=wifi1ap0
aaa.1.ft.status=enabled
aaa.1.wpa.psk=correcthorsebatterystaple
wireless.2.status=enabled
wireless.2.devname=wifi1ap1
wireless.2.parent=wifi1
wireless.2.ssid=GuestNet
wireless.2.security=wpapsk
aaa.2.status=enabled
aaa.2.devname=wifi1ap1
aaa.2.ft.status=enabled
aaa.2.wpa.psk=correcthorsebatterystaple
wireless.3.status=enabled
wireless.3.devname=wifi1ap2
wireless.3.parent=wifi1
wireless.3.ssid=CustomMd
wireless.3.security=wpapsk
aaa.3.status=enabled
aaa.3.devname=wifi1ap2
aaa.3.ft.status=enabled
aaa.3.mobility_domain=Ab12
aaa.3.wpa.psk=correcthorsebatterystaple
"#;
    let parsed = parse_unifi_system_cfg(sys_cfg, None, &base).unwrap();
    let RoleConfig::Ap { wlans, .. } = &parsed.role_config else {
        panic!("expected AP role");
    };
    let w_corp = wlans.iter().find(|w| w.ssid == "CorpNet").unwrap();
    let w_guest = wlans.iter().find(|w| w.ssid == "GuestNet").unwrap();
    let w_custom = wlans.iter().find(|w| w.ssid == "CustomMd").unwrap();
    let corp_expected = libreufi_schema::derive_unifi_wlan_id("CorpNet");
    let guest_expected = libreufi_schema::derive_unifi_wlan_id("GuestNet");
    assert_eq!(w_corp.mobility_domain_override.as_deref(), Some(corp_expected.as_str()));
    assert_eq!(w_guest.mobility_domain_override.as_deref(), Some(guest_expected.as_str()));
    assert_ne!(w_corp.mobility_domain_override, w_guest.mobility_domain_override);
    assert_eq!(w_custom.mobility_domain_override.as_deref(), Some("ab12"));

    let art = render_device_artifacts(&parsed);
    let h5 = art.hostapd_confs.get("hostapd-5g.conf").unwrap();
    assert!(h5.contains(&format!("mobility_domain={corp_expected}\n")));
    assert!(h5.contains(&format!("mobility_domain={guest_expected}\n")));
    assert!(h5.contains("mobility_domain=ab12\n"));
}

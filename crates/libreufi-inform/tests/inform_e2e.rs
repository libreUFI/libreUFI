use libreufi_cfg::compile_site_device;
use libreufi_inform::{
    build_discovery_packet, parse_discovery_packet, InformAction, InformClient,
    InformCommandDecision, InformSessionState, MockUnifiController, StunClient,
};
use libreufi_schema::parse_site_str;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[tokio::test]
async fn e2e_mock_controller_adopt_gcm_setparam_stun_and_firewall() {
    let sys_cfg = r#"
radio.1.status=enabled
radio.1.devname=wifi0
radio.1.channel=1
wireless.1.status=enabled
wireless.1.devname=ath1
wireless.1.ssid=UniFiManaged
wireless.1.vlan_id=10
wireless.1.security=wpapsk
aaa.1.wpa.key.1.mgmt=SAE
aaa.1.wpa.psk=managed-secret-123
"#
    .to_string();
    let handle = MockUnifiController::start(Some(sys_cfg)).await.unwrap();

    let toml_src = r#"
[site]
name = "lab"
[networks.mgmt]
vlan = 1
management = true
[networks.corp]
vlan = 10
[wlans.Corp]
ssid = "Initial"
network = "corp"
security = "wpa3-sae"
passphrase = "initial-password-123"
bands = ["5g"]
[devices.ap-lab]
role = "ap"
model = "u7-pro-xg"
mac = "02:4c:55:11:22:33"
host = "127.0.0.1"
"#;
    let site = parse_site_str(toml_src, false).unwrap();
    let cfg = compile_site_device(&site, "ap-lab", true).unwrap();
    let mut sess = InformSessionState::new_default(format!("http://{}/inform", handle.http_addr));
    let client = InformClient {
        timeout: Duration::from_secs(5),
    };

    // 1. Pre-adopt inform -> adopted + authkey rotated + setparam pushed.
    let r1 = client
        .send_inform(&cfg, &mut sess, "127.0.0.1", 10, "libreufi-0.1.0", 1)
        .await
        .unwrap();
    assert!(sess.adopted);
    let new_cfg = match r1.action {
        InformAction::SetParam {
            new_cfg,
            adopted_now,
            ..
        } => {
            assert!(adopted_now);
            new_cfg
        }
        other => panic!("expected SetParam, got {other:?}"),
    };

    // 2. Subsequent inform uses rotated AES-128-GCM key -> noop.
    let r2 = client
        .send_inform(&new_cfg, &mut sess, "127.0.0.1", 20, "libreufi-0.1.0", 1)
        .await
        .unwrap();
    assert!(matches!(r2.action, InformAction::Noop { .. }));

    // 3. STUN binding handshake reaches controller.
    let stun = StunClient::bind(handle.stun_addr).await.unwrap();
    stun.send_binding_request().await.unwrap();
    assert!(stun.recv_wakeup(Duration::from_secs(2)).await.is_some());
    assert_eq!(handle.controller.stun_count().await, 1);

    // 4. Hard firewall blocks enable-utermd and vendor upgrade commands.
    handle.controller.queue_command("enable-utermd").await;
    let r3 = client
        .send_inform(&new_cfg, &mut sess, "127.0.0.1", 30, "libreufi-0.1.0", 1)
        .await
        .unwrap();
    assert!(matches!(
        r3.action,
        InformAction::Command(InformCommandDecision::Blocked { .. })
    ));

    handle.controller.queue_command("upgrade").await;
    let r4 = client
        .send_inform(&new_cfg, &mut sess, "127.0.0.1", 40, "libreufi-0.1.0", 1)
        .await
        .unwrap();
    assert!(matches!(
        r4.action,
        InformAction::Command(InformCommandDecision::Blocked { .. })
    ));
    assert_eq!(sess.blocked_actions.len(), 2);
}

#[test]
fn discovery_v2_roundtrip_with_libreufi_tlv() {
    let meta = json!({ "libreufi": true, "role": "ap", "authority": "cli", "ssh_port": 22 });
    let pkt = build_discovery_packet(
        [0x02, 0x4c, 0x55, 0x00, 0x00, 0x10],
        Ipv4Addr::new(10, 0, 1, 11),
        "ap-office",
        "U7-Pro-XG",
        "U7PROXG",
        "libreufi-0.1.0",
        300,
        false,
        Some(&meta),
    );
    let parsed = parse_discovery_packet(&pkt, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 11))).unwrap();
    assert_eq!(parsed.mac.as_deref(), Some("02:4c:55:00:00:10"));
    assert_eq!(parsed.hostname.as_deref(), Some("ap-office"));
    assert_eq!(parsed.libreufi.unwrap()["authority"], "cli");
}

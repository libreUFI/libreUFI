use libreufi_schema::format_mac;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use thiserror::Error;
use tokio::net::UdpSocket;

pub const DISCOVERY_PORT: u16 = 10001;
pub const TLV_HW_ADDR: u8 = 0x01;
pub const TLV_MAC_IP: u8 = 0x02;
pub const TLV_FW_VERSION: u8 = 0x03;
pub const TLV_UPTIME: u8 = 0x0a;
pub const TLV_HOSTNAME: u8 = 0x0b;
pub const TLV_PLATFORM: u8 = 0x0c;
pub const TLV_MODEL: u8 = 0x15;
pub const TLV_SHORT_VERSION: u8 = 0x16;
pub const TLV_DEFAULT: u8 = 0x17;
/// libreUFI capability extension TLV carrying JSON metadata (role, authority, ssh_port, version).
pub const TLV_LIBREUFI_CAP: u8 = 0x4c;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid discovery packet")]
    InvalidPacket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    pub source_ip: String,
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub model: Option<String>,
    pub platform: Option<String>,
    pub firmware: Option<String>,
    pub uptime_secs: Option<u32>,
    pub is_default: Option<bool>,
    pub libreufi: Option<serde_json::Value>,
}

fn push_tlv(buf: &mut Vec<u8>, tag: u8, val: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
}

pub fn build_discovery_packet(
    mac: [u8; 6],
    ip: Ipv4Addr,
    hostname: &str,
    model: &str,
    platform: &str,
    fw_version: &str,
    uptime_secs: u32,
    is_default: bool,
    libreufi_meta: Option<&serde_json::Value>,
) -> Vec<u8> {
    let mut tlvs = Vec::new();
    push_tlv(&mut tlvs, TLV_HW_ADDR, &mac);
    let mut mac_ip = Vec::with_capacity(10);
    mac_ip.extend_from_slice(&mac);
    mac_ip.extend_from_slice(&ip.octets());
    push_tlv(&mut tlvs, TLV_MAC_IP, &mac_ip);
    push_tlv(&mut tlvs, TLV_FW_VERSION, fw_version.as_bytes());
    push_tlv(&mut tlvs, TLV_UPTIME, &uptime_secs.to_be_bytes());
    push_tlv(&mut tlvs, TLV_HOSTNAME, hostname.as_bytes());
    push_tlv(&mut tlvs, TLV_PLATFORM, platform.as_bytes());
    push_tlv(&mut tlvs, TLV_MODEL, model.as_bytes());
    push_tlv(&mut tlvs, TLV_SHORT_VERSION, fw_version.as_bytes());
    push_tlv(&mut tlvs, TLV_DEFAULT, &[if is_default { 1 } else { 0 }]);
    if let Some(meta) = libreufi_meta {
        if let Ok(bytes) = serde_json::to_vec(meta) {
            push_tlv(&mut tlvs, TLV_LIBREUFI_CAP, &bytes);
        }
    }

    let mut pkt = Vec::with_capacity(4 + tlvs.len());
    pkt.push(0x02);
    pkt.push(0x06);
    pkt.extend_from_slice(&(tlvs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&tlvs);
    pkt
}

pub fn parse_discovery_packet(raw: &[u8], source: IpAddr) -> Result<DiscoveredDevice, DiscoveryError> {
    if raw.len() < 4 || !matches!(raw[0], 0x01 | 0x02) {
        return Err(DiscoveryError::InvalidPacket);
    }
    let payload_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if raw.len() < 4 + payload_len {
        return Err(DiscoveryError::InvalidPacket);
    }
    let mut dev = DiscoveredDevice {
        source_ip: source.to_string(),
        mac: None,
        ip: None,
        hostname: None,
        model: None,
        platform: None,
        firmware: None,
        uptime_secs: None,
        is_default: None,
        libreufi: None,
    };

    let mut pos = 4;
    let end = 4 + payload_len;
    while pos + 3 <= end {
        let tag = raw[pos];
        let len = u16::from_be_bytes([raw[pos + 1], raw[pos + 2]]) as usize;
        pos += 3;
        if pos + len > end {
            break;
        }
        let val = &raw[pos..pos + len];
        pos += len;
        match tag {
            TLV_HW_ADDR if val.len() == 6 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(val);
                dev.mac = Some(format_mac(&m));
            }
            TLV_MAC_IP if val.len() == 10 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(&val[..6]);
                dev.mac.get_or_insert_with(|| format_mac(&m));
                dev.ip = Some(Ipv4Addr::new(val[6], val[7], val[8], val[9]).to_string());
            }
            TLV_FW_VERSION => dev.firmware = Some(String::from_utf8_lossy(val).to_string()),
            TLV_UPTIME if val.len() == 4 => {
                dev.uptime_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            TLV_HOSTNAME => dev.hostname = Some(String::from_utf8_lossy(val).to_string()),
            TLV_PLATFORM => dev.platform = Some(String::from_utf8_lossy(val).to_string()),
            TLV_MODEL => dev.model = Some(String::from_utf8_lossy(val).to_string()),
            TLV_DEFAULT if !val.is_empty() => dev.is_default = Some(val[0] != 0),
            TLV_LIBREUFI_CAP => {
                dev.libreufi = serde_json::from_slice(val).ok();
            }
            _ => {}
        }
    }
    Ok(dev)
}

pub async fn probe_lan_devices(
    timeout: Duration,
    target: Option<SocketAddr>,
) -> Result<Vec<DiscoveredDevice>, DiscoveryError> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.set_broadcast(true)?;
    let probe = [0x01u8, 0x00, 0x00, 0x00];
    let dst = target.unwrap_or_else(|| SocketAddr::from(([255, 255, 255, 255], DISCOVERY_PORT)));
    let _ = sock.send_to(&probe, dst).await?;

    let mut found: BTreeMap<String, DiscoveredDevice> = BTreeMap::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, peer))) => {
                if let Ok(dev) = parse_discovery_packet(&buf[..n], peer.ip()) {
                    let key = dev.mac.clone().unwrap_or_else(|| dev.source_ip.clone());
                    found.insert(key, dev);
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    Ok(found.into_values().collect())
}

pub async fn listen_and_respond_discovery(
    sock: UdpSocket,
    packet: Vec<u8>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        if n >= 4 && matches!(buf[0], 0x01 | 0x02) && buf[1] == 0x00 {
            let _ = sock.send_to(&packet, peer).await;
        }
    }
}

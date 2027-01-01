use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

pub const STUN_PORT: u16 = 3478;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;

pub fn build_binding_request() -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    let _ = getrandom::getrandom(&mut pkt[8..20]);
    pkt
}

pub fn is_stun_message(raw: &[u8]) -> bool {
    raw.len() >= 20
        && u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) == STUN_MAGIC_COOKIE
}

pub async fn send_stun_wakeup(target: SocketAddr, txn_id: [u8; 12]) -> std::io::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&txn_id);
    sock.send_to(&pkt, target).await?;
    Ok(())
}

pub struct StunClient {
    sock: UdpSocket,
    server: SocketAddr,
}

impl StunClient {
    pub async fn bind(server: SocketAddr) -> std::io::Result<Self> {
        let sock = UdpSocket::bind("0.0.0.0:0").await?;
        Ok(Self { sock, server })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub async fn send_binding_request(&self) -> std::io::Result<[u8; 12]> {
        let req = build_binding_request();
        let mut txn = [0u8; 12];
        txn.copy_from_slice(&req[8..20]);
        self.sock.send_to(&req, self.server).await?;
        Ok(txn)
    }

    pub async fn recv_wakeup(&self, timeout: Duration) -> Option<SocketAddr> {
        let mut buf = [0u8; 512];
        match tokio::time::timeout(timeout, self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, peer))) if is_stun_message(&buf[..n]) => Some(peer),
            _ => None,
        }
    }
}

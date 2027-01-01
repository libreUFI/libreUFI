use crate::packet::{decode_packet, default_adopt_key, encode_packet};
use crate::stun::is_stun_message;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct AdoptedRecord {
    pub mac: String,
    pub authkey: [u8; 16],
    pub authkey_hex: String,
    pub cfgversion: String,
    pub inform_count: u64,
    pub last_payload: Value,
    pub system_cfg_pushed: bool,
}

#[derive(Default)]
struct ControllerState {
    devices: BTreeMap<String, AdoptedRecord>,
    pending_system_cfg: Option<String>,
    pending_cmd: Option<String>,
    stun_seen: u64,
}

#[derive(Clone)]
pub struct MockUnifiController {
    state: Arc<Mutex<ControllerState>>,
}

pub struct MockControllerHandle {
    pub http_addr: SocketAddr,
    pub stun_addr: SocketAddr,
    pub controller: MockUnifiController,
    http_task: tokio::task::JoinHandle<()>,
    stun_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockControllerHandle {
    fn drop(&mut self) {
        self.http_task.abort();
        self.stun_task.abort();
    }
}

impl MockUnifiController {
    pub async fn start(system_cfg: Option<String>) -> std::io::Result<MockControllerHandle> {
        let controller = Self {
            state: Arc::new(Mutex::new(ControllerState {
                pending_system_cfg: system_cfg,
                ..Default::default()
            })),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let http_addr = listener.local_addr()?;
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let stun_addr = stun_sock.local_addr()?;

        let c_http = controller.clone();
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let c = c_http.clone();
                let s_addr = stun_addr;
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos;
                                }
                            }
                        }
                    };
                    let hdrs = String::from_utf8_lossy(&buf[..header_end]);
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < cl {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => body.extend_from_slice(&tmp[..n]),
                        }
                    }
                    body.truncate(cl);

                    let resp_bytes = c.handle_inform(&body, http_addr, s_addr).await;
                    let (status, payload) = match resp_bytes {
                        Ok(b) => ("200 OK", b),
                        Err(e) => ("400 Bad Request", e.into_bytes()),
                    };
                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/x-binary\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                });
            }
        });

        let c_stun = controller.clone();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await else {
                    break;
                };
                if is_stun_message(&buf[..n]) {
                    c_stun.state.lock().await.stun_seen += 1;
                    let mut reply = [0u8; 20];
                    reply[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
                    reply[4..8].copy_from_slice(&0x2112_a442u32.to_be_bytes());
                    reply[8..20].copy_from_slice(&buf[8..20]);
                    let _ = stun_sock.send_to(&reply, peer).await;
                }
            }
        });

        Ok(MockControllerHandle {
            http_addr,
            stun_addr,
            controller,
            http_task,
            stun_task,
        })
    }

    pub async fn queue_command(&self, cmd: impl Into<String>) {
        self.state.lock().await.pending_cmd = Some(cmd.into());
    }

    pub async fn device_record(&self, mac: &str) -> Option<AdoptedRecord> {
        self.state.lock().await.devices.get(mac).cloned()
    }

    pub async fn stun_count(&self) -> u64 {
        self.state.lock().await.stun_seen
    }

    async fn handle_inform(
        &self,
        raw: &[u8],
        http_addr: SocketAddr,
        stun_addr: SocketAddr,
    ) -> Result<Vec<u8>, String> {
        let adopt_key = default_adopt_key();
        let mut g = self.state.lock().await;

        let mac_hint = if raw.len() >= 14 {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13]
            )
        } else {
            return Err("short packet".into());
        };

        let existing_key = g.devices.get(&mac_hint).map(|d| d.authkey);
        let (pkt, used_key) = if let Some(k) = existing_key {
            match decode_packet(raw, &k) {
                Ok(p) => (p, k),
                Err(_) => (
                    decode_packet(raw, &adopt_key).map_err(|e| e.to_string())?,
                    adopt_key,
                ),
            }
        } else {
            (
                decode_packet(raw, &adopt_key).map_err(|e| e.to_string())?,
                adopt_key,
            )
        };

        let json_in: Value = serde_json::from_slice(&pkt.payload).map_err(|e| e.to_string())?;
        let mac_str = json_in
            .get("mac")
            .and_then(|v| v.as_str())
            .unwrap_or(&mac_hint)
            .to_string();

        let pending_cfg = g.pending_system_cfg.clone();
        let pending_cmd = g.pending_cmd.take();
        let rec = g.devices.entry(mac_str.clone()).or_insert_with(|| {
            let mut key = [0u8; 16];
            let _ = getrandom::getrandom(&mut key);
            AdoptedRecord {
                mac: mac_str.clone(),
                authkey: key,
                authkey_hex: hex::encode(key),
                cfgversion: "0123456789abcdef".to_string(),
                inform_count: 0,
                last_payload: Value::Null,
                system_cfg_pushed: false,
            }
        });
        rec.inform_count += 1;
        rec.last_payload = json_in;

        let reply_json = if let Some(cmd) = pending_cmd {
            json!({
                "_type": "cmd",
                "cmd": cmd,
            })
        } else if used_key == adopt_key || !rec.system_cfg_pushed {
            rec.system_cfg_pushed = true;
            let mgmt_cfg = format!(
                "authkey={}\ncfgversion={}\nuse_aes_gcm=true\nstun_url=stun://{}/\nmgmt.servers.1.url=http://{}/inform\n",
                rec.authkey_hex, rec.cfgversion, stun_addr, http_addr
            );
            json!({
                "_type": "setparam",
                "mgmt_cfg": mgmt_cfg,
                "system_cfg": pending_cfg.unwrap_or_default(),
            })
        } else {
            json!({
                "_type": "noop",
                "interval": 10,
            })
        };

        let reply_plain = serde_json::to_vec(&reply_json).map_err(|e| e.to_string())?;
        encode_packet(pkt.mac, &used_key, &reply_plain, true, false, true)
            .map_err(|e| e.to_string())
    }
}

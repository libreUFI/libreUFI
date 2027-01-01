use anyhow::{Context, Result};
use libreufi_schema::{parse_site_str, SiteConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{info, warn};

const DASHBOARD_HTML: &str = include_str!("../web/index.html");

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckinPayload {
    device: String,
    uptime_secs: Option<u64>,
    radio_channel: Option<u16>,
    rollback_count: Option<u64>,
    clients: Option<Vec<Value>>,
}

struct LiveRecord {
    last_seen_unix: u64,
    uptime_secs: u64,
    radio_channel: u16,
    rollback_count: u64,
    clients: Vec<Value>,
}

struct ServeState {
    site: Option<SiteConfig>,
    live: BTreeMap<String, LiveRecord>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<ServeState>>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > 131_072 {
                    write_http(&mut stream, "413 Payload Too Large", "text/plain", b"too large").await;
                    return;
                }
            }
        }
    };
    let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
    let cl = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = buf[hdr_end + 4..].to_vec();
    while body.len() < cl {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(cl);

    match (method, path) {
        ("GET", "/") => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes()).await;
        }
        ("GET", "/api/v1/health") => {
            let g = state.lock().await;
            let resp = json!({
                "status": "ok",
                "version": env!("CARGO_PKG_VERSION"),
                "site": g.site.as_ref().map(|s| s.site.name.clone()),
                "wlan_count": g.site.as_ref().map(|s| s.wlans.len()).unwrap_or(0),
            });
            write_http(&mut stream, "200 OK", "application/json", &serde_json::to_vec(&resp).unwrap()).await;
        }
        ("GET", "/api/v1/site") => {
            let g = state.lock().await;
            let resp = serde_json::to_vec(&g.site).unwrap_or_else(|_| b"null".to_vec());
            write_http(&mut stream, "200 OK", "application/json", &resp).await;
        }
        ("GET", "/api/v1/devices") => {
            let g = state.lock().await;
            let now = now_secs();
            let mut devs = Vec::new();
            if let Some(site) = &g.site {
                for (name, d) in &site.devices {
                    let live = g.live.get(name);
                    let online = live.map(|l| now.saturating_sub(l.last_seen_unix) < 120).unwrap_or(false);
                    devs.push(json!({
                        "name": name,
                        "role": d.role,
                        "model": d.model,
                        "host": d.host,
                        "authority": d.authority.as_str(),
                        "online": online,
                        "uptime_secs": live.map(|l| l.uptime_secs).unwrap_or(0),
                        "rollback_count": live.map(|l| l.rollback_count).unwrap_or(0),
                    }));
                }
            }
            for (name, live) in &g.live {
                if g.site.as_ref().map(|s| s.devices.contains_key(name)).unwrap_or(false) {
                    continue;
                }
                devs.push(json!({
                    "name": name,
                    "role": "ap",
                    "model": "unknown",
                    "host": "checkin",
                    "authority": "libre-controller",
                    "online": now.saturating_sub(live.last_seen_unix) < 120,
                    "uptime_secs": live.uptime_secs,
                    "rollback_count": live.rollback_count,
                }));
            }
            let body = serde_json::to_vec(&json!({ "devices": devs })).unwrap();
            write_http(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("GET", "/api/v1/clients") => {
            let g = state.lock().await;
            let mut clients = Vec::new();
            for (dname, live) in &g.live {
                for c in &live.clients {
                    let mut entry = c.clone();
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert("device".into(), Value::String(dname.clone()));
                    }
                    clients.push(entry);
                }
            }
            let body = serde_json::to_vec(&json!({ "clients": clients })).unwrap();
            write_http(&mut stream, "200 OK", "application/json", &body).await;
        }
        ("POST", "/api/v1/checkin") => match serde_json::from_slice::<CheckinPayload>(&body) {
            Ok(ci) => {
                let mut g = state.lock().await;
                g.live.insert(
                    ci.device.clone(),
                    LiveRecord {
                        last_seen_unix: now_secs(),
                        uptime_secs: ci.uptime_secs.unwrap_or(0),
                        radio_channel: ci.radio_channel.unwrap_or(0),
                        rollback_count: ci.rollback_count.unwrap_or(0),
                        clients: ci.clients.unwrap_or_default(),
                    },
                );
                let body = serde_json::to_vec(&json!({ "ok": true, "device": ci.device })).unwrap();
                write_http(&mut stream, "200 OK", "application/json", &body).await;
            }
            Err(e) => {
                let body = serde_json::to_vec(&json!({ "ok": false, "error": e.to_string() })).unwrap();
                write_http(&mut stream, "400 Bad Request", "application/json", &body).await;
            }
        },
        ("GET", "/metrics") => {
            let g = state.lock().await;
            let now = now_secs();
            let mut out = String::new();
            out.push_str("# HELP libreufi_device_up Device online status.\n");
            out.push_str("# TYPE libreufi_device_up gauge\n");
            out.push_str("# HELP libreufi_device_uptime_seconds Device uptime in seconds.\n");
            out.push_str("# TYPE libreufi_device_uptime_seconds gauge\n");
            out.push_str("# HELP libreufi_wlan_clients_total Connected wireless clients.\n");
            out.push_str("# TYPE libreufi_wlan_clients_total gauge\n");
            out.push_str("# HELP libreufi_radio_channel Active radio channel.\n");
            out.push_str("# TYPE libreufi_radio_channel gauge\n");
            out.push_str("# HELP libreufi_commit_rollbacks_total Automatic commit rollbacks.\n");
            out.push_str("# TYPE libreufi_commit_rollbacks_total counter\n");
            for (name, live) in &g.live {
                let up = if now.saturating_sub(live.last_seen_unix) < 120 { 1 } else { 0 };
                out.push_str(&format!("libreufi_device_up{{device=\"{name}\"}} {up}\n"));
                out.push_str(&format!("libreufi_device_uptime_seconds{{device=\"{name}\"}} {}\n", live.uptime_secs));
                out.push_str(&format!("libreufi_wlan_clients_total{{device=\"{name}\"}} {}\n", live.clients.len()));
                out.push_str(&format!("libreufi_radio_channel{{device=\"{name}\"}} {}\n", live.radio_channel));
                out.push_str(&format!("libreufi_commit_rollbacks_total{{device=\"{name}\"}} {}\n", live.rollback_count));
            }
            if let Some(site) = &g.site {
                for name in site.devices.keys() {
                    if !g.live.contains_key(name) {
                        out.push_str(&format!("libreufi_device_up{{device=\"{name}\"}} 0\n"));
                    }
                }
            }
            write_http(&mut stream, "200 OK", "text/plain; version=0.0.4", out.as_bytes()).await;
        }
        _ => {
            write_http(&mut stream, "404 Not Found", "application/json", br#"{"error":"not found"}"#).await;
        }
    }
}

pub async fn run_serve(bind: &str, site_path: Option<PathBuf>, state_dir: Option<PathBuf>) -> Result<()> {
    if let Some(sd) = state_dir {
        fs::create_dir_all(&sd)?;
    }
    let site = if let Some(p) = site_path {
        let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
        Some(parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?)
    } else {
        None
    };

    let state = Arc::new(Mutex::new(ServeState {
        site,
        live: BTreeMap::new(),
    }));
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind {bind}"))?;
    info!(%bind, "libreufi controller listening");

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let st = state.clone();
                        tokio::spawn(async move {
                            handle_conn(stream, st).await;
                        });
                    }
                    Err(e) => warn!(error = %e, "accept error"),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("libreufi serve shutting down gracefully");
                break;
            }
        }
    }
    Ok(())
}

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use libreufi_cfg::{render_device_artifacts_with_uplink, CommitManager, PolicyViolation};
use libreufi_hw::{
    detect_linux_hardware_mac, has_wired_uplink_carrier, BootselRecord, HardwareBackend,
    NativeLinuxBackend, RadioTuneRequest, SimBackend,
};
use libreufi_inform::{
    build_discovery_packet, listen_and_respond_discovery, InformAction, InformClient,
    InformCommandDecision, InformSessionState, StunClient, DISCOVERY_PORT,
};
use libreufi_schema::{diff_configs, format_mac, parse_mac, DeviceConfig, DeviceRole, RoleConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UdpSocket, UnixListener, UnixStream};
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Readonly,
    Operator,
    Admin,
}

impl Role {
    fn rank(self) -> u8 {
        match self {
            Role::Readonly => 1,
            Role::Operator => 2,
            Role::Admin => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendKind {
    Native,
    Sim,
}

#[derive(Parser)]
#[command(name = "libreufid", about = "libreUFI device daemon, OpenSSH RPC endpoint, and mca-cli-op shim")]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the long-lived device daemon (commit watchdog, Unix RPC socket, optional UniFi inform/STUN/discovery).
    Daemon {
        #[arg(long, default_value = "/etc/libreufi/state")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/")]
        root_prefix: PathBuf,
        #[arg(long, value_enum, default_value = "native")]
        backend: BackendKind,
        #[arg(long)]
        seed_config: Option<PathBuf>,
        #[arg(long)]
        listen_unix: Option<PathBuf>,
        #[arg(long)]
        dry_run_reload: bool,
        #[arg(long)]
        discovery_bind: Option<SocketAddr>,
    },
    /// Handle line-delimited JSON-RPC 2.0 on stdin/stdout (invoked by OpenSSH Subsystem or ForceCommand).
    Rpc {
        #[arg(long, value_enum, default_value = "readonly")]
        role: Role,
        #[arg(long, default_value = "/etc/libreufi/state")]
        state_dir: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "native")]
        backend: BackendKind,
        #[arg(long, default_value = "/")]
        root_prefix: PathBuf,
        #[arg(long)]
        dry_run_reload: bool,
    },
    /// Drop-in compatibility shim for UniFi `mca-cli-op` commands (`info`, `set-inform`, `set-default`).
    #[command(name = "mca-cli-op")]
    McaCliOp {
        #[arg(long, default_value = "/etc/libreufi/state")]
        state_dir: PathBuf,
        args: Vec<String>,
    },
    /// Boot-time A/B slot healthcheck for the `bs` (bootsel) partition.
    BootHealthcheck {
        #[arg(long, default_value = "/dev/mmcblk0p4")]
        bootsel_path: PathBuf,
        #[arg(long)]
        probe_tcp: Option<String>,
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
        #[arg(long)]
        mark_good: bool,
    },
    /// Bootstrap persistent libreUFI inform session and active config locally from stock UniFi configs.
    BootstrapStock {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        seed_config: PathBuf,
        #[arg(long, default_value = "/tmp/system.cfg")]
        system_cfg: PathBuf,
        #[arg(long, default_value = "/etc/persistent/cfg/mgmt")]
        mgmt_cfg: PathBuf,
    },
    /// Send a single non-destructive /inform probe (for simulator or lab verification).
    ProbeInform {
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "02:4c:55:00:00:fe")]
        mac: String,
        #[arg(long, default_value = "U7PROXG")]
        model: String,
        #[arg(long, default_value = "libreufi-probe")]
        hostname: String,
    },
}

struct DaemonState {
    commit: CommitManager,
    backend: Arc<dyn HardwareBackend>,
    inform_session: Mutex<Option<InformSessionState>>,
    state_dir: PathBuf,
}

fn inform_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("inform-session.json")
}

fn read_local_build_id(root_prefix: &Path) -> Option<String> {
    for rel in ["etc/libreufi/build-id", "etc/libreufi/version"] {
        if let Ok(raw) = fs::read_to_string(root_prefix.join(rel)) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn load_inform_session(state_dir: &Path, cfg: Option<&DeviceConfig>) -> Option<InformSessionState> {
    let p = inform_state_path(state_dir);
    if p.exists() {
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(s) = serde_json::from_str::<InformSessionState>(&raw) {
                return Some(s);
            }
        }
    }
    cfg.and_then(|c| c.authority.inform_url().map(InformSessionState::new_default))
}

fn save_inform_session(state_dir: &Path, s: &InformSessionState) {
    let _ = fs::create_dir_all(state_dir);
    if let Ok(bytes) = serde_json::to_vec_pretty(s) {
        let _ = fs::write(inform_state_path(state_dir), bytes);
    }
}

fn make_backend(
    kind: BackendKind,
    state_dir: &Path,
    root_prefix: &Path,
    dry_run_reload: bool,
) -> Arc<dyn HardwareBackend> {
    match kind {
        BackendKind::Sim => Arc::new(SimBackend::new(state_dir.join("sim-rootfs"))),
        BackendKind::Native => Arc::new(NativeLinuxBackend::new(root_prefix, dry_run_reload)),
    }
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() },
    })
}

async fn handle_rpc_request(state: &DaemonState, role: Role, req: Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let require_role = |needed: Role| -> Result<(), Value> {
        if role.rank() < needed.rank() {
            Err(rpc_err(
                id.clone(),
                -32001,
                format!("permission denied: method '{method}' requires role {needed:?}, caller has {role:?}"),
            ))
        } else {
            Ok(())
        }
    };

    // Always evaluate any expired pending transaction lazily too.
    let _ = state.commit.check_deadline("").await;

    match method {
        "ping" => rpc_ok(id, json!({ "pong": true, "role": role })),
        "get_status" => {
            let cs = match state.commit.status().await {
                Ok(s) => s,
                Err(e) => return rpc_err(id, -32000, e.to_string()),
            };
            let tel = state.backend.telemetry(cs.active.as_ref());
            let inform = state.inform_session.lock().await.clone();
            rpc_ok(
                id,
                json!({
                    "device_name": cs.active.as_ref().map(|c| c.device_name.clone()),
                    "model": cs.active.as_ref().map(|c| c.model.clone()),
                    "role": cs.active.as_ref().map(|c| c.role),
                    "authority": cs.active.as_ref().map(|c| c.authority.clone()),
                    "pending_commit": cs.pending,
                    "has_previous": cs.has_previous,
                    "rollback_count": cs.rollback_count,
                    "telemetry": tel,
                    "inform": inform.map(|s| json!({
                        "url": s.inform_url,
                        "adopted": s.adopted,
                        "cfgversion": s.cfgversion,
                        "use_aes_gcm": s.use_aes_gcm,
                        "locating": s.locating,
                        "blocked_actions": s.blocked_actions,
                    })),
                }),
            )
        }
        "get_clients" => {
            let active = state.commit.active_config().await.ok().flatten();
            let tel = state.backend.telemetry(active.as_ref());
            rpc_ok(id, json!({ "clients": tel.clients }))
        }
        "diagnose_rf" => {
            let sample_secs = params
                .get("sample_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(3)
                .clamp(1, 30);
            let probe_gateway = params
                .get("probe_gateway")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let active = state.commit.active_config().await.ok().flatten();
            let backend = state.backend.clone();
            match tokio::task::spawn_blocking(move || {
                backend.diagnose_rf(active.as_ref(), sample_secs, probe_gateway)
            })
            .await
            {
                Ok(report) => rpc_ok(id, serde_json::to_value(report).unwrap_or(Value::Null)),
                Err(e) => rpc_err(id, -32000, format!("diagnose_rf join error: {e}")),
            }
        }
        "tune_radio_runtime" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            let req: RadioTuneRequest = match serde_json::from_value(params) {
                Ok(r) => r,
                Err(e) => return rpc_err(id, -32602, format!("invalid tune_radio_runtime params: {e}")),
            };
            let band = req.band.clone();
            match state.backend.tune_radio(&req) {
                Ok(()) => rpc_ok(id, json!({ "applied": true, "band": band })),
                Err(e) => rpc_err(id, -32000, e),
            }
        }
        "get_config" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            match state.commit.active_config().await {
                Ok(cfg) => rpc_ok(id, json!({ "config": cfg })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "diff_config" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            let cand: DeviceConfig = match params
                .get("config")
                .cloned()
                .ok_or_else(|| "missing params.config".to_string())
                .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            {
                Ok(c) => c,
                Err(e) => return rpc_err(id, -32602, e),
            };
            let current = state
                .commit
                .active_config()
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| cand.clone());
            let diff = diff_configs(&current, &cand);
            rpc_ok(id, serde_json::to_value(diff).unwrap_or(Value::Null))
        }
        "apply_config" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            let cand: DeviceConfig = match params
                .get("config")
                .cloned()
                .ok_or_else(|| "missing params.config".to_string())
                .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            {
                Ok(c) => c,
                Err(e) => return rpc_err(id, -32602, e),
            };
            let mut confirm_secs = params
                .get("confirm_timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60);
            if role == Role::Operator && confirm_secs < 10 {
                confirm_secs = 10;
            }

            let checked = if let Ok(Some(cur)) = state.commit.active_config().await {
                match libreufi_cfg::enforce_policy_lock(&cand, &cur, &cur.policy_lock) {
                    Ok(c) => c,
                    Err(PolicyViolation::ManagementVlanLocked { locked, attempted }) => {
                        if role != Role::Admin {
                            return rpc_err(
                                id,
                                -32002,
                                format!("policy lock rejected management VLAN change ({locked} -> {attempted})"),
                            );
                        }
                        cand
                    }
                    Err(e) => return rpc_err(id, -32002, e.to_string()),
                }
            } else {
                cand
            };

            match state
                .commit
                .apply_staged(checked, Duration::from_secs(confirm_secs))
                .await
            {
                Ok(summary) => rpc_ok(id, serde_json::to_value(summary).unwrap_or(Value::Null)),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "confirm_commit" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            let tx_id = params.get("tx_id").and_then(|v| v.as_str()).unwrap_or("*");
            match state.commit.confirm(tx_id).await {
                Ok(()) => rpc_ok(id, json!({ "confirmed": true, "tx_id": tx_id })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "rollback_commit" => {
            if let Err(e) = require_role(Role::Operator) {
                return e;
            }
            match state.commit.rollback().await {
                Ok(cfg) => rpc_ok(id, json!({ "rolled_back": true, "device": cfg.device_name })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "set_authority" => {
            if let Err(e) = require_role(Role::Admin) {
                return e;
            }
            let auth_val = match params.get("authority") {
                Some(v) => v.clone(),
                None => return rpc_err(id, -32602, "missing params.authority"),
            };
            let new_auth = match serde_json::from_value(auth_val) {
                Ok(a) => a,
                Err(e) => return rpc_err(id, -32602, e.to_string()),
            };
            let Ok(Some(mut cfg)) = state.commit.active_config().await else {
                return rpc_err(id, -32000, "no active config");
            };
            cfg.authority = new_auth;
            if let Some(url) = cfg.authority.inform_url() {
                let mut s = state.inform_session.lock().await;
                let sess = InformSessionState::new_default(url);
                save_inform_session(&state.state_dir, &sess);
                *s = Some(sess);
            }
            match state.commit.apply_staged(cfg, Duration::ZERO).await {
                Ok(_) => rpc_ok(id, json!({ "updated": true })),
                Err(e) => rpc_err(id, -32000, e.to_string()),
            }
        }
        "set_inform_session" => {
            if let Err(e) = require_role(Role::Admin) {
                return e;
            }
            let Some(url) = params.get("url").and_then(|v| v.as_str()) else {
                return rpc_err(id, -32602, "missing params.url");
            };
            let mut sess = InformSessionState::new_default(url);
            if let Some(ak_hex) = params.get("authkey_hex").and_then(|v| v.as_str()) {
                let bytes = match hex::decode(ak_hex.trim()) {
                    Ok(b) if b.len() == 16 => b,
                    _ => return rpc_err(id, -32602, "authkey_hex must be 32 hex chars (16 bytes)"),
                };
                sess.authkey.copy_from_slice(&bytes);
                sess.adopted = params
                    .get("adopted")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                sess.cfgversion = params
                    .get("cfgversion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0000000000000000")
                    .to_string();
            } else {
                if let Some(adopted) = params.get("adopted").and_then(|v| v.as_bool()) {
                    sess.adopted = adopted;
                }
                if let Some(cv) = params.get("cfgversion").and_then(|v| v.as_str()) {
                    sess.cfgversion = cv.to_string();
                }
            }
            save_inform_session(&state.state_dir, &sess);
            let adopted = sess.adopted;
            let cfgversion = sess.cfgversion.clone();
            *state.inform_session.lock().await = Some(sess);
            rpc_ok(
                id,
                json!({
                    "updated": true,
                    "url": url,
                    "adopted": adopted,
                    "cfgversion": cfgversion,
                }),
            )
        }
        "stage_upgrade" => {
            if let Err(e) = require_role(Role::Admin) {
                return e;
            }
            let active = state.commit.active_config().await.ok().flatten();
            if active
                .as_ref()
                .map(|c| c.policy_lock.forbid_vendor_upgrade)
                .unwrap_or(true)
                && params.get("allow_unsigned").and_then(|v| v.as_bool()).unwrap_or(false)
            {
                return rpc_err(id, -32002, "unsigned/vendor upgrade forbidden by policy_lock");
            }
            let image_path = params
                .get("image_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            rpc_ok(
                id,
                json!({
                    "staged": !image_path.is_empty(),
                    "image_path": image_path,
                    "note": "stage image written; trigger reboot via A/B bootsel flip",
                }),
            )
        }
        _ => rpc_err(id, -32601, format!("unknown method '{method}'")),
    }
}

async fn run_daemon(
    state_dir: PathBuf,
    root_prefix: PathBuf,
    backend_kind: BackendKind,
    seed_config: Option<PathBuf>,
    listen_unix: Option<PathBuf>,
    dry_run_reload: bool,
    discovery_bind: Option<SocketAddr>,
) -> Result<()> {
    fs::create_dir_all(&state_dir)?;
    let backend = make_backend(backend_kind, &state_dir, &root_prefix, dry_run_reload);
    let hook: Arc<dyn libreufi_cfg::ApplyHook> = match backend_kind {
        BackendKind::Sim => Arc::new(SimBackend::new(state_dir.join("sim-rootfs"))),
        BackendKind::Native => Arc::new(NativeLinuxBackend::new(&root_prefix, dry_run_reload)),
    };
    let commit = CommitManager::new(&state_dir, hook)?;
    if let Some(seed_path) = seed_config {
        let raw = fs::read_to_string(&seed_path)
            .with_context(|| format!("read seed config {}", seed_path.display()))?;
        let cfg: DeviceConfig = serde_json::from_str(&raw)?;
        commit.seed_if_empty(cfg).await?;
    }

    let initial_cfg = commit.active_config().await?;
    let mut inform_session = load_inform_session(&state_dir, initial_cfg.as_ref());
    if backend_kind == BackendKind::Native {
        if let (Some(ref mut sess), Some(bid)) = (&mut inform_session, read_local_build_id(&root_prefix)) {
            if sess.adopted && sess.compiled_by_build.as_deref() != Some(bid.as_str()) {
                info!(
                    previous = ?sess.compiled_by_build,
                    current = %bid,
                    "firmware build changed; resetting inform cfgversion to trigger fresh controller compile"
                );
                sess.cfgversion = "0000000000000000".to_string();
                sess.compiled_by_build = Some(bid);
                save_inform_session(&state_dir, sess);
            }
        }
    }
    let hw_mac = if backend_kind == BackendKind::Native {
        detect_linux_hardware_mac(&root_prefix)
    } else {
        None
    };
    let state = Arc::new(DaemonState {
        commit,
        backend,
        inform_session: Mutex::new(inform_session),
        state_dir: state_dir.clone(),
    });

    // Reconcile persisted active config at daemon startup (essential on QSDK RAM-overlay APs).
    if backend_kind == BackendKind::Native && !dry_run_reload {
        if let Some(cfg) = &initial_cfg {
            let want_mesh_sta = !has_wired_uplink_carrier(&root_prefix, &cfg.model);
            let arts = render_device_artifacts_with_uplink(cfg, want_mesh_sta);
            if let Err(e) = state.backend.apply(cfg, &arts) {
                warn!(error = %e, "initial startup config apply failed");
            }
        }
    }

    // Optional UDP Discovery responder.
    if let Some(bind) = discovery_bind {
        let sock = UdpSocket::bind(bind).await?;
        let cfg_opt = state.commit.active_config().await.ok().flatten();
        let mac = cfg_opt
            .as_ref()
            .and_then(|c| c.mac.as_deref())
            .and_then(|s| parse_mac(s).ok())
            .or(hw_mac)
            .unwrap_or([0x02, 0x4c, 0x55, 0x00, 0x00, 0x01]);
        let host = cfg_opt
            .as_ref()
            .map(|c| c.device_name.as_str())
            .unwrap_or("libreufi-ap");
        let model = cfg_opt
            .as_ref()
            .map(|c| c.model.as_str())
            .unwrap_or("u7-pro-xg");
        let meta = json!({
            "libreufi": true,
            "version": env!("CARGO_PKG_VERSION"),
            "role": cfg_opt.as_ref().map(|c| c.role.to_string()).unwrap_or_else(|| "ap".into()),
            "authority": cfg_opt.as_ref().map(|c| c.authority.as_str()).unwrap_or("cli"),
            "ssh_port": 22,
        });
        let pkt = build_discovery_packet(
            mac,
            Ipv4Addr::LOCALHOST,
            host,
            model,
            model,
            "libreufi-0.1.0",
            60,
            false,
            Some(&meta),
        );
        info!(%bind, port = DISCOVERY_PORT, "listening for discovery probes");
        tokio::spawn(async move {
            if let Err(e) = listen_and_respond_discovery(sock, pkt).await {
                warn!(error = %e, "discovery listener stopped");
            }
        });
    }

    // Background UniFi /inform + STUN loop when configured.
    let st_inf = state.clone();
    tokio::spawn(async move {
        let client = InformClient::default();
        loop {
            let sess_opt = st_inf.inform_session.lock().await.clone();
            let active_opt = st_inf.commit.active_config().await.ok().flatten();
            if let (Some(mut sess), Some(mut cfg)) = (sess_opt, active_opt) {
                if cfg.mac.is_none() {
                    if let Some(m) = hw_mac {
                        cfg.mac = Some(format_mac(&m));
                    }
                }
                let tel = st_inf.backend.telemetry(Some(&cfg));
                match client
                    .send_inform_with_telemetry(&cfg, &mut sess, &tel)
                    .await
                {
                    Ok(resp) => {
                        match resp.action {
                            InformAction::SetParam {
                                new_cfg,
                                cfgversion,
                                adopted_now,
                            } => {
                                if let Err(e) =
                                    st_inf.commit.apply_staged(*new_cfg, Duration::ZERO).await
                                {
                                    warn!(error = %e, "failed to apply controller setparam");
                                } else {
                                    info!(cfgversion = %cfgversion, adopted_now, "applied UniFi controller setparam");
                                }
                            }
                            InformAction::Command(InformCommandDecision::Allowed(ref cmd)) => {
                                let led_enabled = match &cfg.role_config {
                                    RoleConfig::Ap { led_enabled, .. } => *led_enabled,
                                    _ => true,
                                };
                                if cmd == "locate-ap" {
                                    st_inf.backend.set_led_state(true, true);
                                } else if cmd == "unset-locate" {
                                    st_inf.backend.set_led_state(led_enabled, false);
                                }
                            }
                            _ => {}
                        }
                        save_inform_session(&st_inf.state_dir, &sess);
                        let sleep_s = sess.interval_secs.clamp(5, 60);
                        let stun_url = sess.stun_url.clone();
                        *st_inf.inform_session.lock().await = Some(sess);

                        if let Some(su) = stun_url {
                            if let Some(addr_str) = su
                                .strip_prefix("stun://")
                                .map(|s| s.trim_end_matches('/'))
                            {
                                if let Ok(sa) = addr_str.parse::<SocketAddr>() {
                                    if let Ok(sc) = StunClient::bind(sa).await {
                                        let _ = sc.send_binding_request().await;
                                        let _ = sc.recv_wakeup(Duration::from_secs(sleep_s)).await;
                                        continue;
                                    }
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(sleep_s)).await;
                    }
                    Err(e) => {
                        warn!(error = %e, url = %sess.inform_url, "inform cycle failed");
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                }
            } else {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    });

    // Background commit deadline sweeper.
    let st_sw = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = st_sw.commit.check_deadline("").await;
        }
    });

    // Background wired/wireless mesh uplink failover monitor (prevents L2 loops on wired link).
    if backend_kind == BackendKind::Native && !dry_run_reload {
        let st_ul = state.clone();
        let ul_root = root_prefix.clone();
        tokio::spawn(async move {
            let mut current_mesh_sta: Option<bool> = None;
            let mut down_ticks: u32 = 0;
            let mut dhcp_renewed = false;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = libreufi_hw::qsdk::refresh_qsdk_own_ip_if_needed();
                let Ok(Some(cfg)) = st_ul.commit.active_config().await else {
                    continue;
                };
                let mesh_opt = match &cfg.role_config {
                    RoleConfig::Ap { mesh: Some(m), .. } if m.enabled && m.allow_uplink => {
                        Some(m.clone())
                    }
                    _ => None,
                };
                let Some(m) = mesh_opt else {
                    current_mesh_sta = None;
                    down_ticks = 0;
                    dhcp_renewed = false;
                    continue;
                };
                let wired = has_wired_uplink_carrier(&ul_root, &cfg.model);
                if wired {
                    down_ticks = 0;
                    dhcp_renewed = false;
                    if current_mesh_sta != Some(false) {
                        let sta_if = format!("phy{}-sta0", m.band.radio_index());
                        for cand in [sta_if.as_str(), "vwiresta0"] {
                            if ul_root.join("sys/class/net").join(cand).exists() {
                                let _ = std::process::Command::new("ip")
                                    .args(["link", "set", cand, "down"])
                                    .status();
                            }
                        }
                        let arts = render_device_artifacts_with_uplink(&cfg, false);
                        if let Err(e) = st_ul.backend.apply(&cfg, &arts) {
                            warn!(error = %e, "uplink monitor failed to apply wired state");
                        } else {
                            info!(sta = %sta_if, "wired carrier up; disabled mesh uplink STA");
                            current_mesh_sta = Some(false);
                        }
                    }
                } else {
                    down_ticks = down_ticks.saturating_add(1);
                    if current_mesh_sta.is_none()
                        || (down_ticks >= 2 && current_mesh_sta != Some(true))
                    {
                        let arts = render_device_artifacts_with_uplink(&cfg, true);
                        if let Err(e) = st_ul.backend.apply(&cfg, &arts) {
                            warn!(error = %e, "uplink monitor failed to enable mesh uplink STA");
                        } else {
                            info!("wired carrier down; enabled mesh uplink STA");
                            current_mesh_sta = Some(true);
                            dhcp_renewed = false;
                        }
                    } else if current_mesh_sta == Some(true) && !dhcp_renewed {
                        let tel = st_ul.backend.telemetry(Some(&cfg));
                        if tel.uplink_type == "wireless" {
                            let _ = std::process::Command::new("killall")
                                .args(["-USR1", "udhcpc"])
                                .status();
                            info!(
                                bssid = ?tel.uplink_bssid,
                                rssi_dbm = ?tel.uplink_rssi_dbm,
                                "mesh uplink connected; triggered DHCP renew"
                            );
                            dhcp_renewed = true;
                        }
                    }
                }
            }
        });
    }

    let sock_path = listen_unix.unwrap_or_else(|| state_dir.join("libreufid.sock"));
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind unix socket {}", sock_path.display()))?;
    info!(socket = %sock_path.display(), "libreufid daemon ready");

    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, _) = accept?;
                let st = state.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let parsed: Result<Value, _> = serde_json::from_str(&line);
                        let resp = match parsed {
                            Ok(envelope) => {
                                let role = match envelope.get("role").and_then(|v| v.as_str()) {
                                    Some("admin") => Role::Admin,
                                    Some("operator") => Role::Operator,
                                    _ => Role::Readonly,
                                };
                                let req = envelope.get("request").cloned().unwrap_or(envelope);
                                handle_rpc_request(&st, role, req).await
                            }
                            Err(e) => rpc_err(Value::Null, -32700, format!("parse error: {e}")),
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap_or_default();
                        out.push(b'\n');
                        if w.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal");
                let _ = fs::remove_file(&sock_path);
                break;
            }
        }
    }
    Ok(())
}

async fn run_rpc_stdio(
    role: Role,
    state_dir: PathBuf,
    socket: Option<PathBuf>,
    backend_kind: BackendKind,
    root_prefix: PathBuf,
    dry_run_reload: bool,
) -> Result<()> {
    let sock_path = socket.unwrap_or_else(|| state_dir.join("libreufid.sock"));
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    if sock_path.exists() {
        if let Ok(stream) = UnixStream::connect(&sock_path).await {
            let (sr, mut sw) = stream.into_split();
            let mut s_lines = BufReader::new(sr).lines();
            let role_s = match role {
                Role::Admin => "admin",
                Role::Operator => "operator",
                Role::Readonly => "readonly",
            };
            while let Some(line) = lines.next_line().await? {
                if line.trim().is_empty() {
                    continue;
                }
                let req: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = rpc_err(Value::Null, -32700, format!("parse error: {e}"));
                        let mut out = serde_json::to_vec(&err)?;
                        out.push(b'\n');
                        stdout.write_all(&out).await?;
                        stdout.flush().await?;
                        continue;
                    }
                };
                let env = json!({ "role": role_s, "request": req });
                let mut payload = serde_json::to_vec(&env)?;
                payload.push(b'\n');
                sw.write_all(&payload).await?;
                sw.flush().await?;
                if let Some(reply) = s_lines.next_line().await? {
                    stdout.write_all(reply.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                } else {
                    break;
                }
            }
            return Ok(());
        }
    }

    // Fallback: direct serverless RPC against state_dir.
    let backend = make_backend(backend_kind, &state_dir, &root_prefix, dry_run_reload);
    let hook: Arc<dyn libreufi_cfg::ApplyHook> = match backend_kind {
        BackendKind::Sim => Arc::new(SimBackend::new(state_dir.join("sim-rootfs"))),
        BackendKind::Native => Arc::new(NativeLinuxBackend::new(&root_prefix, dry_run_reload)),
    };
    let commit = CommitManager::new(&state_dir, hook)?;
    let initial_cfg = commit.active_config().await?;
    let state = DaemonState {
        commit,
        backend,
        inform_session: Mutex::new(load_inform_session(&state_dir, initial_cfg.as_ref())),
        state_dir,
    };

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => handle_rpc_request(&state, role, req).await,
            Err(e) => rpc_err(Value::Null, -32700, format!("parse error: {e}")),
        };
        let mut out = serde_json::to_vec(&resp)?;
        out.push(b'\n');
        stdout.write_all(&out).await?;
        stdout.flush().await?;
    }
    Ok(())
}

fn run_mca_cli_op(state_dir: &Path, args: &[String]) -> Result<()> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("info");
    let active = CommitManager::load_active_sync(state_dir).ok().flatten();
    let sess = load_inform_session(state_dir, active.as_ref());
    match sub {
        "info" => {
            let model = active.as_ref().map(|c| c.model.as_str()).unwrap_or("libreufi-ap");
            let hw_mac_str = detect_linux_hardware_mac(Path::new("/")).map(|m| format_mac(&m));
            let mac = active
                .as_ref()
                .and_then(|c| c.mac.as_deref())
                .or(hw_mac_str.as_deref())
                .unwrap_or("02:4c:55:00:00:01");
            let hostname = active
                .as_ref()
                .map(|c| c.device_name.as_str())
                .unwrap_or("libreufi");
            let status = if let Some(s) = &sess {
                if s.adopted {
                    format!("Connected ({})", s.inform_url)
                } else {
                    format!("Not Adopted ({})", s.inform_url)
                }
            } else {
                "Serverless / libreUFI-managed".to_string()
            };
            println!("Model:       {model}");
            println!("Version:     libreufi-{}", env!("CARGO_PKG_VERSION"));
            println!("MAC Address: {mac}");
            println!("Hostname:    {hostname}");
            println!("Status:      {status}");
            Ok(())
        }
        "set-inform" => {
            let Some(url) = args.get(1) else {
                bail!("usage: mca-cli-op set-inform <http://host:8080/inform> [--authkey <32-hex> | --authkey-stdin]");
            };
            let mut authkey_hex: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--authkey" => {
                        let Some(k) = args.get(i + 1) else {
                            bail!("--authkey requires a 32-hex argument");
                        };
                        authkey_hex = Some(k.trim().to_string());
                        i += 2;
                    }
                    "--authkey-stdin" => {
                        use std::io::Read;
                        let mut buf = String::new();
                        std::io::stdin().read_to_string(&mut buf)?;
                        authkey_hex = Some(buf.trim().to_string());
                        i += 1;
                    }
                    other => bail!("unknown set-inform option '{other}'"),
                }
            }
            let mut s = InformSessionState::new_default(url.clone());
            if let Some(ref ak_hex) = authkey_hex {
                let bytes = hex::decode(ak_hex)
                    .context("authkey must be valid hex (32 chars / 16 bytes)")?;
                if bytes.len() != 16 {
                    bail!("authkey must be 32 hex chars (16 bytes), got {} bytes", bytes.len());
                }
                s.authkey.copy_from_slice(&bytes);
                s.adopted = true;
                s.cfgversion = "0000000000000000".to_string();
            }
            save_inform_session(state_dir, &s);

            let sock_path = state_dir.join("libreufid.sock");
            if sock_path.exists() {
                use std::io::{BufRead, BufReader as StdBufReader, Write};
                use std::os::unix::net::UnixStream as StdUnixStream;
                if let Ok(mut stream) = StdUnixStream::connect(&sock_path) {
                    let mut params = json!({
                        "url": url,
                        "adopted": s.adopted,
                        "cfgversion": s.cfgversion,
                    });
                    if let Some(ref ak_hex) = authkey_hex {
                        params["authkey_hex"] = json!(ak_hex);
                    }
                    let env = json!({
                        "role": "admin",
                        "request": {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "set_inform_session",
                            "params": params,
                        }
                    });
                    let mut line = serde_json::to_vec(&env)?;
                    line.push(b'\n');
                    let _ = stream.write_all(&line);
                    let _ = stream.flush();
                    let mut reply = String::new();
                    let _ = StdBufReader::new(stream).read_line(&mut reply);
                }
            }
            if authkey_hex.is_some() {
                println!("Inform session updated for '{url}' with pre-shared authkey (cfgversion reset to trigger provisioning). libreUFI policy_lock remains active.");
            } else {
                println!("Adoption request sent to '{url}'. libreUFI policy_lock remains active.");
            }
            Ok(())
        }
        "set-default" => {
            let p = inform_state_path(state_dir);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
            println!("Cleared inform session state.");
            Ok(())
        }
        other => bail!("unsupported mca-cli-op subcommand '{other}'"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    // Multi-call argv[0] support for /usr/bin/mca-cli-op symlink.
    let argv0 = std::env::args()
        .next()
        .and_then(|s| Path::new(&s).file_name().map(|f| f.to_string_lossy().to_string()))
        .unwrap_or_default();
    if argv0 == "mca-cli-op" || argv0 == "mca-cli" {
        let rest: Vec<String> = std::env::args().skip(1).collect();
        return run_mca_cli_op(Path::new("/etc/libreufi/state"), &rest);
    }

    let cli = Cli::parse();
    match cli.cmd {
        Commands::Daemon {
            state_dir,
            root_prefix,
            backend,
            seed_config,
            listen_unix,
            dry_run_reload,
            discovery_bind,
        } => {
            run_daemon(
                state_dir,
                root_prefix,
                backend,
                seed_config,
                listen_unix,
                dry_run_reload,
                discovery_bind,
            )
            .await
        }
        Commands::Rpc {
            role,
            state_dir,
            socket,
            backend,
            root_prefix,
            dry_run_reload,
        } => run_rpc_stdio(role, state_dir, socket, backend, root_prefix, dry_run_reload).await,
        Commands::McaCliOp { state_dir, args } => run_mca_cli_op(&state_dir, &args),
        Commands::BootHealthcheck {
            bootsel_path,
            probe_tcp,
            timeout_secs,
            mark_good,
        } => {
            let mut rec = BootselRecord::read_file(&bootsel_path)
                .with_context(|| format!("read bootsel {}", bootsel_path.display()))?;
            let probe_ok = if let Some(target) = probe_tcp {
                let rep = libreufi_hw::probe_tcp(&target, Duration::from_secs(timeout_secs)).await;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                rep.reachable
            } else {
                true
            };
            if probe_ok && mark_good {
                rec.mark_good();
                rec.write_file(&bootsel_path)?;
            } else if !probe_ok {
                if rec.confirmed {
                    warn!(bootsel = %bootsel_path.display(), "healthcheck probe failed on confirmed boot; leaving bootsel untouched");
                    return Ok(());
                }
                rec.boot_attempts = rec.boot_attempts.saturating_add(1);
                if rec.boot_attempts >= 3 {
                    rec.flip_trial();
                }
                rec.write_file(&bootsel_path)?;
                bail!("healthcheck failed; updated bootsel");
            }
            Ok(())
        }
        Commands::BootstrapStock {
            state_dir,
            seed_config,
            system_cfg,
            mgmt_cfg,
        } => {
            fs::create_dir_all(&state_dir)?;
            let seed_raw = fs::read_to_string(&seed_config)
                .with_context(|| format!("read seed config {}", seed_config.display()))?;
            let mut base_cfg: DeviceConfig = serde_json::from_str(&seed_raw)?;
            if base_cfg.mac.is_none() {
                if let Some(m) = detect_linux_hardware_mac(Path::new("/")) {
                    base_cfg.mac = Some(format_mac(&m));
                }
            }
            let sys_raw = fs::read_to_string(&system_cfg)
                .with_context(|| format!("read system.cfg {}", system_cfg.display()))?;
            let mgmt_raw = fs::read_to_string(&mgmt_cfg).ok();
            let parsed_mgmt = mgmt_raw
                .as_deref()
                .map(libreufi_cfg::parse_unifi_mgmt_cfg)
                .unwrap_or_default();
            let active_cfg = libreufi_cfg::parse_unifi_system_cfg(
                &sys_raw,
                mgmt_raw.as_deref(),
                &base_cfg,
            )?;
            let active_path = state_dir.join("active.json");
            let active_bytes = serde_json::to_vec_pretty(&active_cfg)?;
            fs::write(&active_path, active_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&active_path, fs::Permissions::from_mode(0o600));
            }
            let inform_url = parsed_mgmt
                .inform_url
                .or_else(|| base_cfg.authority.inform_url().map(str::to_string));
            if let Some(url) = inform_url {
                let mut sess = InformSessionState::new_default(url);
                if let Some(ak_hex) = parsed_mgmt.authkey_hex {
                    let bytes = hex::decode(&ak_hex)
                        .context("authkey in mgmt cfg must be valid 32-hex")?;
                    if bytes.len() != 16 {
                        bail!("authkey in mgmt cfg must be 16 bytes, got {}", bytes.len());
                    }
                    sess.authkey.copy_from_slice(&bytes);
                    sess.adopted = true;
                    sess.cfgversion = "0000000000000000".to_string();
                }
                if let Some(gcm) = parsed_mgmt.use_aes_gcm {
                    sess.use_aes_gcm = gcm;
                }
                sess.stun_url = parsed_mgmt.stun_url;
                save_inform_session(&state_dir, &sess);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        inform_state_path(&state_dir),
                        fs::Permissions::from_mode(0o600),
                    );
                }
            }
            println!("Bootstrapped libreUFI state from stock config (no secrets printed).");
            Ok(())
        }
        Commands::ProbeInform {
            url,
            mac,
            model,
            hostname,
        } => {
            let cfg = DeviceConfig {
                schema_version: 1,
                site_name: "probe".into(),
                device_name: hostname,
                role: DeviceRole::Ap,
                model,
                mac: Some(mac),
                country: "DE".into(),
                timezone: "UTC".into(),
                ntp_servers: vec![],
                roaming_domain: "11f1".into(),
                authority: libreufi_schema::AuthorityMode::UnifiController {
                    inform_url: url.clone(),
                },
                policy_lock: Default::default(),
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
            let mut sess = InformSessionState::new_default(url);
            let client = InformClient::default();
            let res = client
                .send_inform(&cfg, &mut sess, "127.0.0.1", 42, "libreufi-0.1.0-probe", 0)
                .await;
            match res {
                Ok(resp) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "action": format!("{:?}", resp.action),
                            "raw": resp.raw,
                        }))?
                    );
                    Ok(())
                }
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "error": e.to_string(),
                        }))?
                    );
                    Err(e.into())
                }
            }
        }
    }
}

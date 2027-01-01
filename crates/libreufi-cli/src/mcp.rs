use anyhow::{Context, Result};
use libreufi_cfg::{compile_all_devices, render_device_artifacts};
use libreufi_hw::{inspect_firmware_blob, RadioTuneRequest, ALL_MODELS};
use libreufi_inform::probe_lan_devices;
use libreufi_schema::{parse_site_str, schema_site_json};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_schema",
            "description": "Return the canonical libreUFI SiteConfig JSON Schema.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "validate_site",
            "description": "Parse and validate a libreUFI site.toml or site.json file.",
            "inputSchema": {
                "type": "object",
                "properties": { "site_path": { "type": "string" } }
            }
        },
        {
            "name": "compile_device_configs",
            "description": "Compile a site config into resolved per-device configs, OpenWrt UCI, hostapd, and hardened OpenSSH artifacts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "device": { "type": "string" }
                }
            }
        },
        {
            "name": "discover_lan_devices",
            "description": "Broadcast UDP 10001 discovery to find UniFi and libreUFI devices on the LAN.",
            "inputSchema": {
                "type": "object",
                "properties": { "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 10 } }
            }
        },
        {
            "name": "plan_fleet_diff",
            "description": "Compare desired site config against target devices over OpenSSH RPC (or local compiled preview).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "device": { "type": "string" }
                }
            }
        },
        {
            "name": "apply_fleet_confirmed",
            "description": "Apply site config over OpenSSH RPC with mandatory commit-confirmed auto-rollback (minimum 15s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "confirm_timeout_secs": { "type": "integer", "minimum": 15, "default": 60 },
                    "device": { "type": "string" }
                }
            }
        },
        {
            "name": "get_fleet_status",
            "description": "Query live device status over OpenSSH RPC.",
            "inputSchema": {
                "type": "object",
                "properties": { "site_path": { "type": "string" } }
            }
        },
        {
            "name": "get_wireless_clients",
            "description": "Query live wireless clients across fleet devices over OpenSSH RPC.",
            "inputSchema": {
                "type": "object",
                "properties": { "site_path": { "type": "string" } }
            }
        },
        {
            "name": "list_hardware_models",
            "description": "List registered libreUFI hardware profiles with optional role filter (ap, switch, gateway).",
            "inputSchema": {
                "type": "object",
                "properties": { "role": { "type": "string" } }
            }
        },
        {
            "name": "inspect_firmware",
            "description": "Rootlessly inspect a local firmware image (UBNT/OPEN container, OpenWrt sysupgrade tar, FIT+SquashFS+FWx0, or standalone FIT).",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": { "path": { "type": "string" } }
            }
        },
        {
            "name": "diagnose_rf_and_mesh",
            "description": "Collect time-windowed RF airtime, wireless mesh backhaul retries, mac80211 AQL/FQ-CoDel pressure, gateway RTT jitter, and deterministic optimization findings from a libreUFI AP/fleet or a read-only stock UniFi AP over SSH.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "site_path": { "type": "string" },
                    "device": { "type": "string" },
                    "stock_ssh": { "type": "string" },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 },
                    "sample_secs": { "type": "integer", "minimum": 1, "maximum": 30, "default": 3 },
                    "probe_gateway": { "type": "boolean", "default": true }
                }
            }
        },
        {
            "name": "tune_mesh_airtime",
            "description": "Tune mac80211 AQL/FQ-CoDel/RTS settings live on a libreUFI AP or apply a commit-confirmed site config (mandatory >=15s rollback floor).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 },
                    "band": { "type": "string", "enum": ["2g", "5g", "6g"] },
                    "aql_threshold_us": { "type": "integer", "minimum": 1000, "maximum": 100000 },
                    "txq_limit_pkts": { "type": "integer", "minimum": 128, "maximum": 32768 },
                    "txq_memory_limit_bytes": { "type": "integer", "minimum": 524288, "maximum": 67108864 },
                    "rts_threshold": { "type": "integer", "minimum": 1, "maximum": 2347 },
                    "clear_rts": { "type": "boolean", "default": false },
                    "ani_enable": { "type": "boolean" },
                    "ppe_bridge_offload": { "type": "boolean" },
                    "site_path": { "type": "string" },
                    "device": { "type": "string" },
                    "confirm_timeout_secs": { "type": "integer", "minimum": 15, "default": 60 }
                }
            }
        },
        {
            "name": "locate_wireless_client",
            "description": "Locate which AP, VAP, band, channel, RSSI, and PHY rate a wireless client is currently using across the fleet (MAC redacted by default).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "client_mac": { "type": "string" },
                    "client_ip": { "type": "string" },
                    "arp_ssh": { "type": "string" },
                    "show_mac": { "type": "boolean", "default": false },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        },
        {
            "name": "run_rf_benchmark",
            "description": "Run a roaming-aware LAN + Internet RF benchmark with 1 Hz throughput, CV%, retry%, loaded gateway ping, and mesh backhaul snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "client_mac": { "type": "string" },
                    "client_ip": { "type": "string" },
                    "arp_ssh": { "type": "string" },
                    "lan_url": { "type": "string" },
                    "lan_server_ssh": { "type": "string" },
                    "lan_bind_ip": { "type": "string" },
                    "lan_port": { "type": "integer", "default": 18765 },
                    "lan_megabytes": { "type": "integer", "default": 200 },
                    "ping_target": { "type": "string" },
                    "internet_url": { "type": "string" },
                    "no_internet": { "type": "boolean", "default": false },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        },
        {
            "name": "sync_roaming_neighbors",
            "description": "Collect live 802.11k neighbor reports across all APs and push deterministic peer tables without off-channel scans.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "include_entries": { "type": "boolean", "default": false },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        },
        {
            "name": "audit_fleet_roaming",
            "description": "Run Phase 1 roaming control-plane audit across the fleet (NTP skew, 6 GHz RNR, multicast-to-unicast, BSS colors, 11k neighbors, FT errors).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        },
        {
            "name": "steer_wireless_client",
            "description": "Send a soft 802.11v BSS Transition Management Request (disassoc_imminent=0) to steer a client to a target AP or band.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "client_mac": { "type": "string" },
                    "client_ip": { "type": "string" },
                    "arp_ssh": { "type": "string" },
                    "target_host": { "type": "string" },
                    "target_band": { "type": "string" },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        },
        {
            "name": "run_roam_benchmark",
            "description": "Execute Phase 2 zero-walk roam blackout benchmark using 20 ms ping plus soft 802.11v steering.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "site_path": { "type": "string" },
                    "hosts": { "type": "array", "items": { "type": "string" } },
                    "client_mac": { "type": "string" },
                    "client_ip": { "type": "string" },
                    "arp_ssh": { "type": "string" },
                    "target_host": { "type": "string" },
                    "target_band": { "type": "string", "default": "6g" },
                    "ping_target": { "type": "string" },
                    "timeout_secs": { "type": "integer", "default": 8 },
                    "ssh_user": { "type": "string", "default": "root" },
                    "ssh_port": { "type": "integer", "default": 22 }
                }
            }
        }
    ])
}

async fn run_tool(name: &str, args: &Value, default_site: Option<&PathBuf>) -> Result<Value> {
    let resolve_path = || -> Result<PathBuf> {
        if let Some(p) = args.get("site_path").and_then(|v| v.as_str()) {
            Ok(PathBuf::from(p))
        } else if let Some(d) = default_site {
            Ok(d.clone())
        } else {
            anyhow::bail!("site_path is required")
        }
    };

    match name {
        "get_schema" => Ok(serde_json::from_str(&schema_site_json())?),
        "validate_site" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            Ok(json!({
                "valid": true,
                "site": site.site.name,
                "networks": site.networks.len(),
                "wlans": site.wlans.len(),
                "devices": site.devices.keys().collect::<Vec<_>>(),
            }))
        }
        "compile_device_configs" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p)?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            let devices = compile_all_devices(&site, false)?;
            let filter = args.get("device").and_then(|v| v.as_str());
            let mut out = serde_json::Map::new();
            for (dname, cfg) in devices {
                if let Some(f) = filter {
                    if dname != f {
                        continue;
                    }
                }
                let art = render_device_artifacts(&cfg);
                out.insert(
                    dname,
                    json!({
                        "config": cfg,
                        "uci_system": art.uci_system,
                        "uci_network": art.uci_network,
                        "uci_wireless": art.uci_wireless,
                        "sshd_config": art.sshd_config,
                    }),
                );
            }
            Ok(Value::Object(out))
        }
        "discover_lan_devices" => {
            let secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(2)
                .clamp(1, 10);
            let found = probe_lan_devices(Duration::from_secs(secs), None).await?;
            Ok(json!({ "devices": found }))
        }
        "get_fleet_status" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p)?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            let mut out = Vec::new();
            for (dname, dev) in &site.devices {
                let res = crate::ssh_rpc_call(
                    &dev.ssh_user,
                    &dev.host,
                    dev.ssh_port,
                    &[],
                    "get_status",
                    json!({}),
                )
                .await;
                out.push(json!({
                    "device": dname,
                    "host": dev.host,
                    "result": res.ok(),
                }));
            }
            Ok(json!({ "devices": out }))
        }
        "get_wireless_clients" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p)?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            let mut out = Vec::new();
            for (dname, dev) in &site.devices {
                if let Ok(r) = crate::ssh_rpc_call(
                    &dev.ssh_user,
                    &dev.host,
                    dev.ssh_port,
                    &[],
                    "get_clients",
                    json!({}),
                )
                .await
                {
                    out.push(json!({ "device": dname, "clients": r.get("clients") }));
                }
            }
            Ok(json!({ "fleet_clients": out }))
        }
        "plan_fleet_diff" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p)?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            let compiled = compile_all_devices(&site, false)?;
            let filter = args.get("device").and_then(|v| v.as_str());
            let mut diffs = Vec::new();
            for (dname, cfg) in compiled {
                if let Some(f) = filter {
                    if dname != f {
                        continue;
                    }
                }
                let dev = &site.devices[&dname];
                let res = crate::ssh_rpc_call(
                    &dev.ssh_user,
                    &dev.host,
                    dev.ssh_port,
                    &[],
                    "diff_config",
                    json!({ "config": cfg }),
                )
                .await;
                diffs.push(match res {
                    Ok(v) => json!({ "device": dname, "reachable": true, "diff": v }),
                    Err(e) => json!({ "device": dname, "reachable": false, "error": e.to_string() }),
                });
            }
            Ok(json!({ "diffs": diffs }))
        }
        "apply_fleet_confirmed" => {
            let p = resolve_path()?;
            let raw = fs::read_to_string(&p)?;
            let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
            // Mandatory safety floor for AI agents: confirm timeout >= 15s.
            let confirm_secs = args
                .get("confirm_timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(60)
                .max(15);
            let filter = args.get("device").and_then(|v| v.as_str());
            let report = crate::apply_site(&site, filter, confirm_secs, &[]).await?;
            Ok(report)
        }
        "list_hardware_models" => {
            let role = args.get("role").and_then(|v| v.as_str());
            let models: Vec<_> = ALL_MODELS
                .iter()
                .filter(|m| {
                    role.map(|r| m.role.eq_ignore_ascii_case(r))
                        .unwrap_or(true)
                })
                .collect();
            Ok(json!({ "models": models }))
        }
        "inspect_firmware" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .context("path is required")?;
            let data = fs::read(path).with_context(|| format!("read {path}"))?;
            let report = inspect_firmware_blob(&data).map_err(|e| anyhow::anyhow!(e))?;
            Ok(serde_json::to_value(report)?)
        }
        "diagnose_rf_and_mesh" => {
            let sample_secs = args
                .get("sample_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(3)
                .clamp(1, 30);
            let probe_gateway = args
                .get("probe_gateway")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let timeout = Duration::from_secs(sample_secs + 20);

            if let Some(target) = args.get("stock_ssh").and_then(|v| v.as_str()) {
                let rep = crate::diagnose_stock_unifi_ssh(target, ssh_port, &[], sample_secs, probe_gateway).await?;
                Ok(serde_json::to_value(rep)?)
            } else if let Some(host) = args.get("host").and_then(|v| v.as_str()) {
                crate::ssh_rpc_call_with_timeout(
                    ssh_user,
                    host,
                    ssh_port,
                    &[],
                    "diagnose_rf",
                    json!({ "sample_secs": sample_secs, "probe_gateway": probe_gateway }),
                    timeout,
                )
                .await
            } else {
                let p = resolve_path()?;
                let raw = fs::read_to_string(&p)?;
                let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
                let filter = args.get("device").and_then(|v| v.as_str());
                let mut out = Vec::new();
                for (dname, dev) in &site.devices {
                    if let Some(f) = filter {
                        if dname != f {
                            continue;
                        }
                    }
                    let res = crate::ssh_rpc_call_with_timeout(
                        &dev.ssh_user,
                        &dev.host,
                        dev.ssh_port,
                        &[],
                        "diagnose_rf",
                        json!({ "sample_secs": sample_secs, "probe_gateway": probe_gateway }),
                        timeout,
                    )
                    .await;
                    out.push(match res {
                        Ok(r) => json!({ "device": dname, "online": true, "report": r }),
                        Err(e) => json!({ "device": dname, "online": false, "error": e.to_string() }),
                    });
                }
                Ok(json!({ "reports": out }))
            }
        }
        "tune_mesh_airtime" => {
            if args.get("site_path").is_some() {
                let p = resolve_path()?;
                let raw = fs::read_to_string(&p)?;
                let site = parse_site_str(&raw, p.extension().and_then(|e| e.to_str()) == Some("json"))?;
                let confirm_secs = args
                    .get("confirm_timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(60)
                    .max(15);
                let filter = args.get("device").and_then(|v| v.as_str());
                crate::apply_site(&site, filter, confirm_secs, &[]).await
            } else if let Some(host) = args.get("host").and_then(|v| v.as_str()) {
                let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
                let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
                let band = args
                    .get("band")
                    .and_then(|v| v.as_str())
                    .context("band is required when host is provided")?
                    .to_string();
                let req = RadioTuneRequest {
                    band,
                    rts_threshold: args.get("rts_threshold").and_then(|v| v.as_u64()).map(|v| v as u16),
                    clear_rts: args.get("clear_rts").and_then(|v| v.as_bool()).unwrap_or(false),
                    aql_threshold_us: args.get("aql_threshold_us").and_then(|v| v.as_u64()).map(|v| v as u32),
                    txq_limit_pkts: args.get("txq_limit_pkts").and_then(|v| v.as_u64()).map(|v| v as u32),
                    txq_memory_limit_bytes: args
                        .get("txq_memory_limit_bytes")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                    ani_enable: args.get("ani_enable").and_then(|v| v.as_bool()),
                    ppe_bridge_offload: args.get("ppe_bridge_offload").and_then(|v| v.as_bool()),
                    station_airtime_weight: None,
                };
                crate::ssh_rpc_call(
                    ssh_user,
                    host,
                    ssh_port,
                    &[],
                    "tune_radio_runtime",
                    serde_json::to_value(req)?,
                )
                .await
            } else {
                anyhow::bail!("provide either site_path (commit-confirmed apply) or host + band (live tuning)")
            }
        }
        "locate_wireless_client" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let show_mac = args.get("show_mac").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = crate::rf_ops::locate_client(
                &hosts,
                ssh_user,
                ssh_port,
                &[],
                args.get("client_mac").and_then(|v| v.as_str()),
                args.get("client_ip").and_then(|v| v.as_str()),
                args.get("arp_ssh").and_then(|v| v.as_str()),
                show_mac,
            )
            .await?;
            Ok(serde_json::to_value(rep)?)
        }
        "run_rf_benchmark" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let no_inet = args.get("no_internet").and_then(|v| v.as_bool()).unwrap_or(false);
            let inet = if no_inet {
                None
            } else {
                Some(
                    args.get("internet_url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("https://speed.cloudflare.com/__down?bytes=50000000"),
                )
            };
            let rep = crate::rf_ops::run_bench(
                &hosts,
                ssh_user,
                ssh_port,
                &[],
                args.get("client_mac").and_then(|v| v.as_str()),
                args.get("client_ip").and_then(|v| v.as_str()),
                args.get("arp_ssh").and_then(|v| v.as_str()),
                false,
                args.get("lan_url").and_then(|v| v.as_str()),
                args.get("lan_server_ssh").and_then(|v| v.as_str()),
                args.get("lan_bind_ip").and_then(|v| v.as_str()),
                args.get("lan_port").and_then(|v| v.as_u64()).unwrap_or(18765) as u16,
                args.get("lan_megabytes").and_then(|v| v.as_u64()).unwrap_or(200),
                args.get("ping_target").and_then(|v| v.as_str()),
                inet,
            )
            .await?;
            Ok(serde_json::to_value(rep)?)
        }
        "sync_roaming_neighbors" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let include_entries = args.get("include_entries").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = crate::roam_ops::roam_sync(&hosts, ssh_user, ssh_port, &[], include_entries).await?;
            Ok(serde_json::to_value(rep)?)
        }
        "audit_fleet_roaming" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let rep = crate::roam_ops::roam_audit(&hosts, ssh_user, ssh_port, &[]).await?;
            Ok(serde_json::to_value(rep)?)
        }
        "steer_wireless_client" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let rep = crate::roam_ops::steer_client(
                &hosts,
                ssh_user,
                ssh_port,
                &[],
                args.get("client_mac").and_then(|v| v.as_str()),
                args.get("client_ip").and_then(|v| v.as_str()),
                args.get("arp_ssh").and_then(|v| v.as_str()),
                false,
                args.get("target_host").and_then(|v| v.as_str()),
                args.get("target_band").and_then(|v| v.as_str()),
            )
            .await?;
            Ok(serde_json::to_value(rep)?)
        }
        "run_roam_benchmark" => {
            let hosts: Vec<String> = if let Some(arr) = args.get("hosts").and_then(|v| v.as_array()) {
                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
            } else {
                let p = resolve_path()?;
                crate::resolve_host_list(Some(&p), None)?
            };
            let ssh_user = args.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("root");
            let ssh_port = args.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let rep = crate::roam_ops::roam_test(
                &hosts,
                ssh_user,
                ssh_port,
                &[],
                args.get("client_mac").and_then(|v| v.as_str()),
                args.get("client_ip").and_then(|v| v.as_str()),
                args.get("arp_ssh").and_then(|v| v.as_str()),
                false,
                args.get("target_host").and_then(|v| v.as_str()),
                args.get("target_band").and_then(|v| v.as_str()).unwrap_or("6g"),
                args.get("ping_target").and_then(|v| v.as_str()),
                args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(8),
            )
            .await?;
            Ok(serde_json::to_value(rep)?)
        }
        other => anyhow::bail!("unknown MCP tool '{other}'"),
    }
}

pub async fn run_mcp_stdio(default_site: Option<PathBuf>) -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                let mut b = serde_json::to_vec(&resp)?;
                b.push(b'\n');
                stdout.write_all(&b).await?;
                stdout.flush().await?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and expect no reply.
        if id.is_none() || method.starts_with("notifications/") {
            continue;
        }
        let id = id.unwrap_or(Value::Null);

        let reply = match method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26");
                let proto = if client_proto == "2024-11-05" {
                    "2024-11-05"
                } else {
                    "2025-03-26"
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "libreufi-mcp", "version": env!("CARGO_PKG_VERSION") }
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match run_tool(tool_name, &tool_args, default_site.as_ref()).await {
                    Ok(v) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v)? }],
                            "structuredContent": v,
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": e.to_string() }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method '{method}'") }
            }),
        };

        let mut b = serde_json::to_vec(&reply)?;
        b.push(b'\n');
        stdout.write_all(&b).await?;
        stdout.flush().await?;
    }
    Ok(())
}

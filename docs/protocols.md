# Protocols and Control APIs

All four control surfaces (`cli`, `nix`, `libre-controller`, and `unifi-controller` / `unifi-hybrid`) compile into the same canonical `SiteConfig -> DeviceConfig` model (`crates/libreufi-schema`).

## 1. OpenSSH `10.6p2` Subsystem RPC (`Subsystem libreufi`)

Transport: `ssh -T -p <port> <user>@<host> -s libreufi`

- Hardened OpenSSH `10.6p2` runs with 3-process privilege separation (`sshd`, `sshd-session`, `sshd-auth`), `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`, and Post-Quantum KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`).
- Authentication uses SSH public keys or an OpenSSH User CA with `AuthorizedPrincipalsFile` mapping certificates to `libreufid rpc --role <readonly|operator|admin>`.
- Wire format: newline-delimited JSON-RPC 2.0 on stdin/stdout (`get_status`, `get_clients`, `diff_config`, `apply_config`, `confirm_commit`, `rollback_commit`).

## 2. MCP Server (`libreufi mcp`)

Runs standards-compliant Model Context Protocol JSON-RPC 2.0 over stdin/stdout for AI coding and operations agents:

- `get_schema`: returns the canonical `SiteConfig` JSON Schema
- `validate_site`: validates `site.toml` or `site.json`
- `compile_device_configs`: renders resolved per-device JSON, OpenWrt UCI, and `sshd_config`
- `list_hardware_models`: lists profiles from `ALL_MODELS` with optional `role` filter
- `inspect_firmware`: runs rootless inspection on a local firmware image
- `discover_lan_devices`: broadcasts UDP 10001 discovery
- `plan_fleet_diff`: diffs desired site config against live devices over OpenSSH RPC
- `get_fleet_status` / `get_wireless_clients`: read-only fleet queries
- `apply_fleet_confirmed`: two-phase apply with mandatory `confirm_timeout_secs >= 15`
- `diagnose_rf_and_mesh`: RF airtime, retries, AQL/FQ-CoDel, gateway jitter, UNII-1 23 dBm cap, ANI state, 6 GHz offload gaps, and weak mesh peer findings
- `tune_mesh_airtime`: live AQL/FQ-CoDel/RTS, QSDK `ani_enable`, and `ppe_bridge_offload` tuning (or commit-confirmed site apply)
- `locate_wireless_client`: locate which AP, VAP, band, channel, RSSI, and PHY rate a wireless client uses (MAC redacted by default)
- `run_rf_benchmark`: roaming-aware LAN + Internet benchmark with 1 Hz throughput, `CV%`, `retry%`, loaded ping, and mesh backhaul snapshot

## 3. Lightweight Controller (`libreufi serve`)

Optional single-binary HTTP controller serving a zero-CDN web UI:

- `GET /`: embedded zero-CDN dashboard (`crates/libreufi-cli/web/index.html`)
- `GET /api/v1/health`: liveness check
- `POST /api/v1/checkin`: device telemetry check-in
- `GET /api/v1/devices`: fleet device inventory
- `GET /api/v1/clients`: associated wireless client view
- `GET /metrics`: Prometheus text exposition metrics

## 4. Clean-Room UniFi Compatibility (`crates/libreufi-inform`)

Provides optional backward compatibility with an existing UniFi Network Server behind strict local guardrails:

- **`/inform` packet framing (`TNBU` 40-byte big-endian header):**
  - Magic: `b"TNBU"` (`0x544e4255`)
  - Flags: compression (`zlib` or `snappy`), encryption (`AES-128-GCM` with 16-byte nonce, 40-byte header AAD, and 16-byte tag; or legacy `AES-128-CBC`)
- **UDP 10001 discovery:** v1/v2 TLV encoder/decoder plus optional libreUFI TLV (`0x4c`)
- **UDP 3478 STUN:** minimal RFC 5389 Binding Request/Response probe
- **Command allowlist & `PolicyLock`:** accepts only safe operational commands (`locate-ap`, `unset-locate`, `reboot`, `kick-sta`, `force-provision`, `setparam`) and enforces `PolicyLock` rules on SSH keys, User CA, management VLAN, and firmware upgrades.

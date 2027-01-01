# AGENTS.md

Instructions for AI coding agents working in **libreUFI** (reproducible Nix-built OpenWrt AP firmware with real OpenSSH `10.6p2`, Rust device daemon `libreufid`, unified CLI `libreufi`, MCP server, lightweight controller, and UniFi controller compatibility).

## Naming Convention

- Use **`libreUFI`** (lowercase `libre`, uppercase `UFI`) in documentation, UI labels, comments, and descriptions.
- Keep Rust crate names (`libreufi-*`), binaries (`libreufi`, `libreufid`), and Nix option namespaces (`services.libreufi.*`) lowercase.

## Repository Layout

- `crates/libreufi-schema/`: canonical `SiteConfig` / `DeviceConfig` schema (`ap`, `switch`, `gateway`), JSON Schema generation, deterministic diff with secret redaction, `802.11r` key derivation
- `crates/libreufi-cfg/`: compiler (`Site -> Device -> UCI / hostapd / OpenSSH / nftables`), UniFi `system.cfg` parser, `PolicyLock`, transactional `CommitManager` (auto-rollback)
- `crates/libreufi-inform/`: binary-verified `TNBU` + `AES-128-GCM` (16-byte nonce) `/inform` client, UDP 10001 discovery (+ libreUFI TLV `0x4c`), UDP 3478 STUN, `MockUnifiController`
- `crates/libreufi-hw/`: `models.rs` hardware registry and rootless firmware inspector, `eeprom.rs` parser, `ab_slot.rs` (`bootsel` `0xa34de82b`), `u7_tools.rs` (`rekey_ipq53xx_uboot`), `SimBackend`, `NativeLinuxBackend`
- `crates/libreufid/`: device daemon, OpenSSH subsystem RPC (`readonly` / `operator` / `admin`), `mca-cli-op` shim, `boot-healthcheck`, `probe-inform`
- `crates/libreufi-cli/` (`libreufi`): unified CLI with `--json`, `models`, `inspect-firmware`, `mcp` (stdio MCP server), and `serve` (`libre-controller`)
- `hw/dts/`: clean device-tree sources (for example `ipq5332-u7-pro-xg-a6a9.dts`)
- `nix/models/default.nix`: declarative OpenWrt and U7 hardware target catalog
- `nix/`: `libreufi-rust.nix`, `openssh-embedded.nix`, `mk-openwrt-ap.nix`, `mk-u7-fit.nix`, `nixos-module.nix`, `darwin-module.nix`
- `scripts/`: `flash-ap.sh` (guarded backup + trial installer over official SSH), `diff-firmware.py` (rootless firmware comparator)
- `docs/`: `install-ssh.md`, `boot-flow.md`, `protocols.md`, `hardware.md`, `nix-firmware.md`

## Standard Commands

```sh
cargo test --workspace
cargo run --bin libreufi -- models
cargo run --bin libreufi -- inspect-firmware --input <fw.bin>
cargo run --bin libreufi -- compile -f site.toml --out-dir /tmp/libreufi-compiled
nix fmt -- flake.nix nix/*.nix nix/models/*.nix
nix flake check
nix build .#packages.x86_64-linux.u6PlusFirmware
nix build .#packages.x86_64-linux.u6LrFirmware
nix build .#packages.x86_64-linux.u7ProXgFit
```

## Adding a New AP, Switch, or Gateway

Follow [`CONTRIBUTING.md`](CONTRIBUTING.md) step by step:

1. Run read-only LAN discovery (SoC, `systemid`, `/proc/cmdline`, `/proc/mtd`, GPT `PARTNAME`s, `/proc/device-tree/{model,compatible}`, radios/PHYs).
2. Inspect stock or OpenWrt firmware rootlessly via `cargo run --bin libreufi -- inspect-firmware --input <fw.bin> --json`.
3. Add or update the model profile in `crates/libreufi-hw/src/models.rs` and `nix/models/default.nix` (wire `flake.nix` if adding a new firmware output).
4. Run all offline checks (`cargo test --workspace`, `libreufi models`, `libreufi compile`, sim/serve smoke tests, `nix fmt`, `nix flake check`, firmware builds with slot-size and signature/CRC checks).
5. Run the guarded trial install and 6-stage physical bring-up only after explicit owner confirmation and off-device backup of `EEPROM`/`Factory`/`0:ART` and `0:u-boot`.
6. Run the pre-PR secret and private-data audit from `CONTRIBUTING.md`, review the complete diff, and open a clean PR.

## Hard Safety Boundaries

- **Official SSH and recovery only:** Use official UniFi Device SSH Authentication (`Settings -> System -> Advanced -> Device SSH Authentication`, or default `ubnt`/`ubnt` on factory-reset un-adopted devices) or official U-Boot TFTP recovery. Never add, require, or document root exploits or jailbreaks.
- **Never** commit vendor firmware images, `.bin`/`.fit`/`.itb`/`.squashfs`/`.ko` binaries, private keys, certificates, Wi-Fi PSKs, tokens, real MAC addresses, serials, backups, or RFC1918 LAN IPs (`firmware/`, `extracted/`, `keys/`, `backups/`, `handoff/`, and `campaign-private/` stay local and gitignored).
- **Never** write to `0:SBL1`, `0:QSEE`, `0:DEVCFG`, `0:CDT`, `0:DDRPARAMS`, `0:ART`, `EEPROM`, or `Factory`.
- **Never** overwrite the active boot slot blindly on A/B hardware; use `scripts/flash-ap.sh` (dry-run + backup first, `--execute` only after explicit owner confirmation).
- **Never** bypass `commit confirmed` rollback safeguards (minimum 15s timeout in MCP `apply_fleet_confirmed`).
- Stage specific files only (never `git add .` or `git add -A`) and keep commits focused and reversible.
- Run the pre-PR secret audit in `CONTRIBUTING.md` before committing or opening a PR.

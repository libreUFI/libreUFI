<p align="center">
  <img src="assets/banner.svg" alt="libreUFI: Reproducible Nix Firmware, Real OpenSSH 10.6p2 &amp; Rust Control Plane for UniFi Hardware" width="100%" />
</p>

<p align="center">
  <strong>Reproducible, auditable Nix-built OpenWrt and de-unified FIT firmware with real OpenSSH <code>10.6p2</code>, Rust daemon <code>libreufid</code>, unified CLI <code>libreufi</code>, MCP server, lightweight controller, and clean-room UniFi compatibility.</strong>
</p>

<p align="center">
  <a href="#supported-hardware--looking-for-contributors">Hardware Matrix</a> &bull;
  <a href="#installing-libreufi-over-ssh">Install over SSH</a> &bull;
  <a href="#i-have-a-unifi-device-thats-not-listed-as-supported-what-can-i-do">Add Your Hardware with AI</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#4-control-surfaces-1-engine">Control Surfaces</a> &bull;
  <a href="#safety--rollback">Safety</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="assets/pillars.svg" alt="Real OpenSSH 10.6p2 plus Rust, 4 modes on 1 typed engine, and dual-slot A/B failsafe" width="100%" />
</p>

---

## What is libreUFI?

**libreUFI** replaces proprietary UniFi userspace agents, Dropbear SSH, and mandatory vendor telemetry with a reproducible **Nix** firmware build, hardened **OpenSSH `10.6p2`** (3-process PrivSep, Post-Quantum KEX `mlkem768x25519-sha256`, key/CA-only auth), and a memory-safe **Rust** control plane (`libreufid` + `libreufi`).

- **Reproducible and auditable:** Nix builds the static embedded OpenSSH `10.6p2`, static `libreufid`, OpenWrt SquashFS, and RSA-2048 signed FIT images deterministically with `nuke-refs` hygiene.
- **No Dropbear:** real OpenSSH `10.6p2` replaces Dropbear with `Subsystem libreufi` and certificate-scoped RBAC (`readonly`, `operator`, `admin`).
- **Best of both worlds:** manage devices controllerless via CLI/MCP/GitOps, declaratively via NixOS/nix-darwin, through the optional zero-CDN `libreufi serve` controller, or keep backward compatibility with an existing UniFi Network Server behind a strict `PolicyLock` firewall.
- **Future-ready schema:** `SiteConfig` and `DeviceConfig` support `ap`, `switch`, and `gateway` roles from day one (`ap` fully implemented now; `switch` VLAN expansion and `gateway` `nftables` foundations included).

> [!IMPORTANT]
> **Dual-Slot A/B & minimal bricking risk on U6-Pro and U7 hardware:**
> - **Inactive slot only:** `scripts/flash-ap.sh` writes `libreUFI` to the inactive slot (`kernel0`/`kernel1` or `0:HLOS_1`), leaving your stock UniFi firmware untouched in the peer slot.
> - **1-command dual-boot switching:** on `u7-pro-xg` and `u7-pro-xgs`, switch back to untouched stock UniFi (and back to `libreUFI`) without reflashing using `--switch-slot stock` / `--switch-slot libreufi`.
> - **Official SSH only & zero exploits:** offline Rust tests, OpenSSH PQ-KEX/RBAC/rollback E2E checks, MCP/controller checks, and Nix firmware builds are verified. **`UniFi U6-Pro`, `UniFi AC Mesh Pro`, `UniFi U7-Pro-XG`, and `UniFi U7-Pro-XGS` are hardware-verified on live devices** via official UniFi Device SSH Authentication (`Settings -> System -> Advanced -> Device SSH Authentication`, or default `ubnt`/`ubnt` on factory-reset hardware) and official U-Boot TFTP recovery. `libreUFI` distributes no vendor firmware binaries, proprietary modules, keys, or credentials.

---

## How libreUFI Compares

| Capability | Stock UniFi Firmware | Vanilla OpenWrt | **libreUFI** |
| :--- | :--- | :--- | :--- |
| SSH Server | Vendor Dropbear | Dropbear (default) | **Static OpenSSH `10.6p2` (PQ KEX, CA RBAC)** |
| Control Modes | UniFi Controller only | UCI / LuCI per box | **4 modes (`cli`, `nix`, `libre-controller`, `unifi-hybrid`)** |
| Agent-Native Interface | None | Ad-hoc SSH shell | **Built-in MCP server (`libreufi mcp`) + `--json` CLI** |
| Config Safety | Controller push | Manual edit | **Transactional `commit confirmed` auto-rollback** |
| Vendor Telemetry / Upgrade Control | Vendor-controlled | N/A | **`PolicyLock` blocks `utermd`/shell & vendor upgrades** |
| Reproducible Build | Closed | Imperative ImageBuilder | **Nix Flake + pinned hashes + `fit_check_sign`** |
| UniFi `/inform` Backward Compat | Native | None | **Clean-room `TNBU` / `AES-128-GCM U16` client** |

### Optional UniFi Controller Compatibility (Without the Backdoors)

| Works in Official UniFi Controller | Permanently Enforced by `PolicyLock` |
| :--- | :--- |
| Adoption, `Connected` heartbeats, STUN, discovery (`UDP 10001`) | Remote vendor shell / `utermd` removed from rootfs |
| SSID, VLAN, security, radio channel/width provisioning | Forced vendor firmware upgrades blocked (`UpgradeBlocked`) |
| Wireless mesh uplink/downlink interop (`4addr` WDS + `vwire`) | Locked OpenSSH keys, User CA, and management VLAN protected |
| `locate-ap`, `unset-locate`, `reboot`, `kick-sta`, `force-provision` | Proprietary telemetry agents and Dropbear removed |

---

## Installing libreUFI over SSH

See [`docs/install-ssh.md`](docs/install-ssh.md) for the complete step-by-step installation, dual-boot switching, and recovery guide.

1. **Enable official Device SSH** in UniFi Network (`Settings -> System -> Advanced -> Device SSH Authentication`), or use default `ubnt`/`ubnt` on factory-reset hardware.
2. **Build your bundle** with Nix (`x86_64-linux` builder required for firmware):
   ```sh
   nix build -o ./result-u6-pro .#packages.x86_64-linux.u6ProFirmware
   # Or personalized from a local site.toml (keeps plaintext PSKs out of /nix/store):
   ./scripts/build-site-ap.sh --model u6-pro --device ap-1 --site /path/to/site.toml --out ./result-ap-1
   ```
3. **Run mandatory dry-run preflight & off-device backup** (verifies `SHA256SUMS`, `systemid`, slot limit, signatures/CRCs, and backs up calibration partitions into `./backups/`):
   ```sh
   ./scripts/flash-ap.sh --model <slug> --bundle ./result-<name> --host <AP_IP> --user <SSH_USER>
   ```
4. **Flash with `--execute`** once preflight and backup succeed:
   ```sh
   ./scripts/flash-ap.sh --model <slug> --bundle ./result-<name> --host <AP_IP> --user <SSH_USER> --execute
   ```
5. **Verify over OpenSSH `10.6p2`:**
   ```sh
   ssh root@<AP_IP> 'sshd -V 2>&1 | head -n 1; mca-cli-op info'
   libreufi status --host <AP_IP> --json
   libreufi diagnose --host <AP_IP> --sample-secs 5
   ```

---

## Supported Hardware & Looking for Contributors

`libreUFI` keeps hardware definitions in two canonical files: [`crates/libreufi-hw/src/models.rs`](crates/libreufi-hw/src/models.rs) and [`nix/models/default.nix`](nix/models/default.nix).

### Hardware-Verified (Tier 1)

| Model | System ID | SoC / Arch | Build Track | Status |
| :--- | :--- | :--- | :--- | :--- |
| **UniFi U6-Pro** | `0xa650` (`UAP6MP`) | `IPQ5018+QCN9074` (`qualcommax`, `aarch64`) | `openwrt-sysupgrade` (USTAR tar, eMMC Slot 1) | Hardware-verified (Wi-Fi 6, controller hybrid provisioning, wireless mesh failover, untouched stock Slot 0) |
| **UniFi AC Mesh Pro** | `0xe567` (`U7MP`) | `QCA9563+QCA9880+QCA8337N` (`ath79`, `mips`) | `openwrt-sysupgrade` (SPI-NOR) | Hardware-verified (Wi-Fi 5 DFS, `swconfig` dual-port bridge, controller hybrid provisioning) |
| **UniFi U7-Pro-XG** | `0xa6a9` (`U7PROXG`) | `IPQ5332+QCN9224` (`ipq53xx`, `arm`) | `vendor-fit-deunified` (`fdt-a6a9`) | Hardware-verified (Wi-Fi 7 2.4/5/6 GHz, dual-key U-Boot A/B dual-boot, 4addr wireless mesh and stock interop) |
| **UniFi U7-Pro-XGS** | `0xa6ae` (`U7PROXGS`) | `IPQ5332+QCN9224` (`ipq53xx`, `arm`) | `vendor-fit-deunified` (`fdt-a6ae`) | Hardware-verified (Wi-Fi 7 2.4/5/6 GHz, 10GbE uplink, dual-key U-Boot A/B dual-boot, wireless mesh root and stock interop) |

### Build-Verified (Tier 1: Ready for Guarded Hardware Trial)

| Model | System ID | SoC / Arch | Build Track | Status |
| :--- | :--- | :--- | :--- | :--- |
| **UniFi U6+** | `0xa642` (`UAPL6`) | `MT7981` (`filogic`, `aarch64`) | `openwrt-sysupgrade` (USTAR tar) | Build-verified (`21.69 MB` / `30.88 MiB` limit, Dropbear removed, `/dev/console` set) |
| **UniFi U6-LR v2** | `0xa620` (`UALR6v2`) | `MT7622+MT7915` (`mt7622`, `aarch64`) | `openwrt-sysupgrade` (`FIT+SquashFS+FWx0`) | Build-verified (`20.97 MB` / `30.88 MiB` limit, `FWx0` CRC32 valid) |

### Looking for Contributors & Testers (Tier 2: SoC / Schema Ready)

| Model | System ID | Role | SoC / Arch | What We Need |
| :--- | :--- | :--- | :--- | :--- |
| **UniFi U7-Pro** | `0xa682`, `0xa681` | `ap` | `IPQ5332+QCN9224` | Verify `fdt-a682` DTS, 2.5GbE PHY link, and 6 GHz `bdwlan` board ID |
| **UniFi U7-Pro-Wall** | `0xa6b0` | `ap` | `IPQ5332+QCN9224` | Extract `fdt-a6b0` DTS and verify LED/button GPIOs |
| **UniFi U6-Lite** | `0xa612` | `ap` | `MT7621+MT7603+MT7915` (`mipsel`) | Add Rust Tier-3 `-Z build-std` cross derivation for `mipsel` `libreufid` |
| **UniFi USW-Lite-8-PoE** | `0xe6a1` | `switch` | `RTL8380M` (`realtek`) | First switch bring-up: Realtek DSA port map + PoE UCI renderer |
| **UniFi UXG-Max** | `0xea15` | `gateway` | `IPQ5322` (`ipq53xx`) | First gateway bring-up: 2.5GbE WAN/LAN mapping + `nftables`/DHCP backend |

*Have another UniFi AP, switch, or gateway? Follow the AI-assisted contributor workflow below.*

---

## I have a UniFi device that's not listed as supported, what can I do?

You do not need to memorize bootloader internals to contribute a new device. If you have LAN access to your device and use an AI coding agent (Codex, Gemini, Cursor, Antigravity, etc.), clone this repository and paste this prompt:

```text
I own a UniFi <MODEL NAME> at <DEVICE_IP> on my home network.
I want to add support for it to libreUFI and prepare a clean pull request.

Please read AGENTS.md, CONTRIBUTING.md, docs/boot-flow.md, and docs/hardware.md first and follow the exact workflow step by step:
1. Run read-only discovery over official Device SSH (uname, /proc/cmdline, /proc/mtd or GPT PARTNAMEs,
   /proc/device-tree model/compatible, non-secret systemid/boardrevision, radios/PCI).
   Do NOT modify any partition, bootloader, or config, and do NOT print or save credentials,
   MAC addresses, serial numbers, or auth keys.
2. Run `cargo run --bin libreufi -- models` and check if the device is already registered.
3. Inspect the official OpenWrt or vendor firmware locally (kept gitignored under firmware/)
   with `cargo run --bin libreufi -- inspect-firmware --input firmware/<fw.bin> --json` and
   compare releases with `python3 scripts/diff-firmware.py`.
4. Add or update the profile in crates/libreufi-hw/src/models.rs and nix/models/default.nix
   (plus flake.nix if adding a new firmware output). Keep `tier = SupportTier::Tier2Candidate`
   until offline builds pass (`Tier1BuildVerified`).
5. Run all offline checks: `cargo test --workspace`, `libreufi compile`, `nix fmt`,
   `nix flake check`, and the target firmware Nix build (slot budget, /dev/console, zero
   un-nuked /nix/store/ references, and fit_check_sign or FWx0 CRC32).
6. Use `scripts/flash-ap.sh` (dry-run + mandatory off-device backup first) and walk me through
   the 6-stage bring-up checklist only after I explicitly confirm physical access.
7. Run the pre-PR secret and private-data audit from CONTRIBUTING.md, show me the full diff,
   and help me open a clean PR with the checklist filled out.
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the complete human + AI-agent engineering guide and [`AGENTS.md`](AGENTS.md) for concise agent boundaries.

---

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="libreUFI architecture: 4 control surfaces into canonical schema engine into libreUFI device stack" width="100%" />
</p>

### Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| [`crates/libreufi-schema`](crates/libreufi-schema) | Canonical `SiteConfig` / `DeviceConfig` (`ap`, `switch`, `gateway`), JSON Schema, secret-redacting diff, deterministic `802.11r` KDF |
| [`crates/libreufi-cfg`](crates/libreufi-cfg) | Compiler (`UCI`, `hostapd`, hardened `sshd_config`, `nftables` preview), UniFi `system.cfg` parser, `PolicyLock`, transactional `CommitManager` |
| [`crates/libreufi-inform`](crates/libreufi-inform) | Verified `TNBU` + `AES-128-GCM U16` / CBC / Zlib / Snappy codec, HTTP `/inform` client, UDP 10001 discovery (+ TLV `0x4c`), UDP 3478 STUN, `MockUnifiController` |
| [`crates/libreufi-hw`](crates/libreufi-hw) | `models.rs` registry & rootless `inspect_firmware_blob`, `EEPROM` parser, `bootsel` A/B slots, `rekey_ipq53xx_uboot`, QSDK mesh & LED driver, `rf_diag`, `SimBackend`, `NativeLinuxBackend` |
| [`crates/libreufid`](crates/libreufid) | Device daemon, OpenSSH subsystem RPC (`readonly` / `operator` / `admin`), `mca-cli-op` shim, `boot-healthcheck`, `probe-inform` |
| [`crates/libreufi-cli`](crates/libreufi-cli) | `libreufi` CLI (`init`, `schema`, `validate`, `compile`, `models`, `inspect-firmware`, `discover`, `status`, `clients`, `diagnose`, `tune-airtime`, `locate-client`, `bench`, `mesh-switch-channel`, `topology`, `diff`, `apply`, `wlan`, `uboot-rekey`, `mcp`, `serve`) |

---

## 4 Control Surfaces, 1 Engine

Every mode compiles into the exact same typed `SiteConfig -> DeviceConfig` schema:

1. **`cli` (serverless, no controller, no Nix):** `libreufi init`, `libreufi wlan set`, `libreufi diff`, `libreufi apply -f site.toml --confirm 60`.
2. **`nix` (declarative & reproducible):** `nixosModules.default`, `darwinModules.default`, `overlays.default`, `lib.mkOpenwrtApFirmware`, and `lib.mkU7DeunifiedFirmware`.
3. **`libre-controller` (`libreufi serve`):** optional zero-CDN web UI, REST API `/api/v1/*`, and Prometheus `/metrics`.
4. **`unifi-controller` / `unifi-hybrid`:** clean-room `/inform` compatibility with a strict `PolicyLock` firewall blocking `utermd`/remote shells and foreign vendor upgrades.

---

## Safety & Rollback

- **Transactional SSH commits:** `libreufi apply --confirm 60` stages changes and rolls back automatically if the confirmation RPC does not succeed in time. MCP enforces `confirm_timeout_secs >= 15`.
- **OpenSSH `10.6p2` hardening:** 3-process privilege separation (`sshd`, `sshd-session`, `sshd-auth`), `mlkem768x25519-sha256` PQ KEX, password auth disabled, and certificate principal RBAC (`readonly`, `operator`, `admin`).
- **A/B boot slots (`IPQ50xx` U6-Pro & `IPQ53xx` U7):** `bootsel` (`0xa34de82b` LE + CRC32) tracks `kernel0`/`kernel1` trial boots while keeping stock firmware untouched in the fallback slot.
- **Image integrity checks:** Nix checks slot size limits, `/dev/console` (`c 600 0 0 5 1`) presence, zero un-nuked `/nix/store/` references, `FWx0` CRC32 (`u6-plus`, `u6-lr-v2`, `u6-pro`), and `fit_check_sign` RSA-2048 signatures (`u7-pro-xg`, `u7-pro-xgs`).

---

## NixOS Flake Integration (`/etc/nixos`)

```nix
# /etc/nixos/flake.nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    libreufi.url = "github:libreUFI/libreUFI";
  };

  outputs = { nixpkgs, libreufi, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      modules = [
        libreufi.nixosModules.default
        {
          nixpkgs.overlays = [ libreufi.overlays.default ];
          services.libreufi = {
            enable = true;
            controller = {
              enable = true;
              bind = "0.0.0.0:8480";
            };
            siteFile = ./libreufi-site.toml;
          };
        }
      ];
    };
  };
}
```

---

## Quick Start

```sh
# 1. Run Rust tests & list registered hardware models
cargo test --workspace
cargo run --bin libreufi -- models

# 2. Rootlessly inspect a UniFi or OpenWrt firmware image
cargo run --bin libreufi -- inspect-firmware --input firmware/<fw.bin> --json

# 3. Create, validate, and compile a starter site config
cargo run --bin libreufi -- init -o /tmp/site.toml
cargo run --bin libreufi -- compile -f /tmp/site.toml --out-dir /tmp/compiled

# 4. Run the AI-agent MCP server (stdio)
libreufi mcp -f site.toml

# 5. Run the optional lightweight controller
libreufi serve --bind 0.0.0.0:8480 -f site.toml

# 6. Build Nix packages and firmware images (x86_64-linux builder required for firmware)
nix build .#libreufi .#libreufid
nix build .#packages.x86_64-linux.u6PlusFirmware
nix build .#packages.x86_64-linux.u6LrFirmware
nix build .#packages.x86_64-linux.u6ProFirmware
nix build .#packages.x86_64-linux.uapAcMeshProFirmware
nix build .#packages.x86_64-linux.u7ProXgFit
nix flake check
```

---

## Documentation

- [`docs/install-ssh.md`](docs/install-ssh.md): complete SSH installation, backup, dual-boot slot switching, and recovery guide
- [`CONTRIBUTING.md`](CONTRIBUTING.md): complete human + AI-agent guide for adding new APs, switches, and gateways
- [`AGENTS.md`](AGENTS.md): concise agent entry point, layout, commands, and hard safety boundaries
- [`docs/boot-flow.md`](docs/boot-flow.md): MediaTek OpenWrt & IPQ53xx FIT boot chains, `bootsel`, and rollback
- [`docs/protocols.md`](docs/protocols.md): OpenSSH `Subsystem libreufi`, MCP tools, `libreufi serve`, and `/inform` wire framing
- [`docs/hardware.md`](docs/hardware.md): model registry, calibration backups, `EEPROM` layout, and multi-role roadmap
- [`docs/nix-firmware.md`](docs/nix-firmware.md): static OpenSSH `10.6p2`, static musl Rust, `mk-openwrt-ap.nix`, and `mk-u7-fit.nix`
- [`scripts/build-site-ap.sh`](scripts/build-site-ap.sh): build personalized OpenWrt or de-unified U7 AP firmware from a local `site.toml`
- [`scripts/flash-ap.sh`](scripts/flash-ap.sh): guarded preflight, off-device backup, dual-boot switcher, and trial installer over official SSH
- [`scripts/diff-firmware.py`](scripts/diff-firmware.py): rootless multi-format firmware image comparator
- [`crates/libreufi-hw/src/models.rs`](crates/libreufi-hw/src/models.rs): canonical Rust hardware model registry & firmware inspector
- [`nix/models/default.nix`](nix/models/default.nix): declarative Nix target catalog for OpenWrt and U7 builds
- [`hw/dts/ipq5332-u7-pro-xg-a6a9.dts`](hw/dts/ipq5332-u7-pro-xg-a6a9.dts): reference device tree for the `U7-Pro-XG`

---

## FAQ

**Why is `U6-Lite` (`mipsel`) still Tier 2?**
`aarch64-unknown-linux-musl` (`U6+`, `U6-LR v2`, `U6-Pro`) and `arm-unknown-linux-musleabihf` (`U7-Pro-XG`, `U7-Pro-XGS` 32-bit userland) are Rust Tier-2 targets and build directly in the standard Nix flake. `mipsel` (`U6-Lite`) is Rust Tier-3 and needs a nightly `-Z build-std` cross derivation for `libreufid`.

**Why do `U7-Pro-XG` and `U7-Pro-XGS` need a one-time `u-boot` re-key?**
Binary verification of `BZ.ipq53xx_8.8.16` shows `u-boot` is an unsigned MBN-v6 ELF (`sig_size = 0`), while Ubiquiti's U-Boot verifies every `/signature/key-*` node embedded in its gzipped multi-DTB. Re-keying `0:u-boot` once via `libreufi uboot-rekey` adds a second RSA-2048 key (`udb_ipq53xx`) alongside stock `uap_ipq53xx_512m` so U-Boot verifies both your signed `libreUFI` FIT images and untouched stock firmware.

**Is libreUFI affiliated with Ubiquiti?**
No. `libreUFI` is an independent community project. UniFi and Ubiquiti are trademarks of their respective owners.

---

## License

[MIT + No Claude (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`) for `libreUFI` source code, documentation, and assets. Upstream OpenWrt and OpenSSH retain their own licenses.

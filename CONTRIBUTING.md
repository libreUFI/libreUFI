# Contributing to libreUFI (Human & AI-Agent Guide)

Thank you for helping expand **libreUFI** to more UniFi access points, switches, and gateways!

This guide documents the **exact engineering loop** used to prepare the first Tier 1 build-verified models (`u6-plus`, `u6-lr-v2`, `u6-pro`, `u7-pro-xg`), written so both humans and AI coding agents can move safely from read-only LAN discovery all the way to a clean pull request.

---

> **Official SSH & Recovery Only (Zero Exploits):** UniFi devices natively provide official administrator SSH access (enabled in UniFi Network under `Settings -> System -> Advanced -> Device SSH Authentication`, or default `ubnt`/`ubnt` on factory-reset un-adopted hardware) and official U-Boot TFTP recovery. libreUFI neither requires nor documents any root exploit or jailbreak.

## 1. Non-Negotiable Safety & Clean-Room Rules

Before touching any device or submitting code, enforce these invariants:

1. **Never commit vendor firmware, private dumps, backups, or secrets.**
   Keep `.bin`, `.fit`, `.itb`, `.squashfs`, `.ko`, `.elf`, `.key`, `.pem`, Wi-Fi PSKs, SSH private keys, controller tokens, real MAC addresses, serial numbers, and site configs containing credentials out of Git (`firmware/`, `extracted/`, `keys/`, `backups/`, `handoff/`, and `campaign-private/` are gitignored).
2. **Never write to bootloader-critical or calibration partitions.**
   Never modify `0:SBL1`, `0:QSEE`, `0:DEVCFG`, `0:CDT`, `0:DDRPARAMS`, `0:ART`, `EEPROM`, or `Factory`. Back up `EEPROM`/`Factory`/`0:ART` and `0:u-boot` off-device before any trial flash.
3. **Preserve a rollback path on every boot and config change.**
   On dual-slot hardware (`IPQ53xx` U7), trial-flash the inactive slot (`kernel1`) while keeping stock firmware intact in `kernel0`. On live SSH config changes, use `libreufi apply --confirm 60` (MCP enforces `confirm_timeout_secs >= 15`).
4. **Never bypass offline checks.**
   Every image must stay within its flash slot limit and pass signature verification (`fit_check_sign`) or `FWx0` CRC32 validation plus `/dev/console` and `nuke-refs` checks before any hardware test.
5. **Preserve unrelated files and use explicit Git staging.**
   Do not run `git add .` or `git add -A`.

---

## 2. Step 1: Read-Only Hardware Discovery on Your LAN

First discover visible devices and check whether your model is already registered:

```sh
cargo run --bin libreufi -- discover --timeout 3
cargo run --bin libreufi -- models
```

If you already have SSH access to your device on your home LAN (`<DEVICE_IP>`), collect **non-sensitive** hardware metadata only. Do **not** print `/etc/shadow`, `/cfg/mgmt`, authkeys, Wi-Fi PSKs, TLS keys, tokens, MAC addresses, or serial numbers:

```sh
ssh <USER>@<DEVICE_IP> '
  echo "=== UNAME ==="; uname -a
  echo "=== CMDLINE ==="; cat /proc/cmdline
  echo "=== MTD ==="; cat /proc/mtd 2>/dev/null || true
  echo "=== PARTITIONS ==="; grep -H . /sys/class/block/*/uevent 2>/dev/null | grep -E "PARTNAME|PARTN" || cat /proc/partitions
  echo "=== DT MODEL ==="; tr "\0" "\n" < /proc/device-tree/model 2>/dev/null || true
  echo "=== DT COMPAT ==="; tr "\0" " " < /proc/device-tree/compatible 2>/dev/null; echo
  echo "=== SYSTEMINFO (non-secret) ==="
  grep -E "^(systemid|boardrevision|model|shortname)=" /proc/ubnthal/system.info 2>/dev/null || true
  echo "=== RADIOS / PCI ==="; lspci 2>/dev/null || ls /sys/class/ieee80211 2>/dev/null || true
'
```

Note the key values for your pull request:
- Exact `systemid` (4 hex digits, for example `0xa6a9`) and `shortname`
- SoC family (`MT7981`, `MT7622`, `IPQ5018`, `IPQ5332`, `RTL8380M`, `IPQ5322`, etc.)
- Role (`ap`, `switch`, or `gateway`)
- Flash layout (single-slot OpenWrt sysupgrade vs A/B eMMC `kernel0`/`kernel1` + `bs`)

---

## 3. Step 2: Rootless Firmware Inspection & Track Selection

Download the official OpenWrt sysupgrade image or vendor firmware locally into `firmware/` (gitignored), then inspect it without root privileges:

```sh
cargo run --bin libreufi -- inspect-firmware --input firmware/<fw.bin>
cargo run --bin libreufi -- inspect-firmware --input firmware/<fw.bin> --json
python3 scripts/diff-firmware.py firmware/<old.bin> firmware/<new.bin> --format markdown
```

`inspect-firmware` detects four formats and prints SHA-256, chunk/member lists, FIT `/images/*` nodes, `kernel` arch, `fdt-<hex>` model matches against `ALL_MODELS`, `FWx0` CRC32 status, and MBN-v6 `u-boot` signature state (`uboot_unsigned_mbn_v6`). `scripts/diff-firmware.py` compares two firmware releases rootlessly and outputs a Markdown or JSON report for pull requests.

Choose the matching build track:

### Track A: `openwrt-sysupgrade` (preferred whenever OpenWrt supports the device)
- Examples: `u6-plus` (USTAR `sysupgrade` tar), `u6-lr-v2` (concatenated `FIT + SquashFS + FWx0` trailer), `u6-pro` (USTAR `sysupgrade` tar, eMMC Slot 1).
- Verify the upstream OpenWrt release URL, SHA-256, and flash slot limit (`maxSlotBytes`).
- Dropbear is stripped completely and replaced by static OpenSSH `10.6p2` and static `libreufid`.
- `nix/mk-openwrt-ap.nix` handles both USTAR tar archives and `FIT + SquashFS + FWx0` images automatically, including `/dev/console` (`c 600 0 0 5 1`) pseudo-device preservation and `FWx0` CRC32 recalculation.

### Track B: `vendor-fit-deunified` (for newer SoCs without mainline OpenWrt yet)
- Example: `u7-pro-xg` (`IPQ5332`, `ubnt-fw-container` with `PART u-boot` and `EMMC kernel0` multi-FIT).
- Check `uboot_unsigned_mbn_v6` in the JSON output:
  - If `true`, `libreufi uboot-rekey --input <u-boot.elf> --pubkey <uap.pub.pem> --output <u-boot.rekeyed.elf>` re-keys all embedded U-Boot FDTs and updates MBN-v6 `PH[0]`/`PH[2]` SHA-256 digests so U-Boot can verify your own RSA-2048 signed FIT images.
- Extract the board device tree (`fdt-<hex>`) locally and decompile it with `dtc -I dtb -O dts` into `hw/dts/<soc>-<slug>-<hex>.dts` only after confirming it contains no device-specific MACs, serials, or keys.

See [`docs/install-ssh.md`](docs/install-ssh.md), [`docs/boot-flow.md`](docs/boot-flow.md), and [`docs/nix-firmware.md`](docs/nix-firmware.md) for SSH installation and layout details.

---

## 4. Step 3: Add or Update a Hardware Profile

Every supported or candidate device is declared in two canonical files:

### A. Rust registry: `crates/libreufi-hw/src/models.rs`

Add a `HardwareModelProfile` entry to `ALL_MODELS`:

- `slug`: kebab-case identifier (for example `u7-pro`)
- `aliases`: optional legacy aliases (for example `["u6-lr"]` for `u6-lr-v2`)
- `display_name`: human-readable label (for example `UniFi U7-Pro`)
- `role`: `"ap"`, `"switch"`, or `"gateway"`
- `systemids`: exact 16-bit Ubiquiti system IDs (for example `&[0xa682, 0xa681]`)
- `shortname`: shortname from EEPROM / `/proc/ubnthal/system.info`
- `soc` and `arch`: hardware SoC and OpenWrt/kernel architecture
- `rust_target`: musl target triple (`aarch64-unknown-linux-musl`, `arm-unknown-linux-musleabihf`, etc.)
- `build_track`: `BuildTrack::OpenwrtSysupgrade` or `BuildTrack::VendorFitDeunified`
- `board_or_fdt`: OpenWrt compatible string or FIT `fdt-<hex>` node name
- `max_slot_bytes`: exact partition budget in bytes
- `tier`: keep `SupportTier::Tier2Candidate` until offline builds pass (`Tier1BuildVerified`); only promote to `SupportTier::Tier1HardwareVerified` with live boot and wireless/port evidence
- `what_we_need`: concise action list for testers

`eeprom.rs`, `libreufi models`, `libreufi inspect-firmware`, and MCP `list_hardware_models` all read directly from `ALL_MODELS`.

### B. Nix hardware catalog: `nix/models/default.nix`

- For **Track A** (`openwrtTargets`), add the OpenWrt release URL, verified SHA-256, and `maxSlotBytes`.
- For **Track B** (`u7Targets`), add `systemId`, `fdtNode`, `configNode`, `dtsFile`, and `maxSlotBytes`.
- If you want a top-level flake package output, wire it into `flake.nix` (`packages.x86_64-linux.*`).

### C. Naming conventions

- **Prose, UI, docs, and metadata:** `libreUFI` (lowercase `libre`, uppercase `UFI`).
- **Rust crates, binaries, and Nix options:** lowercase (`libreufi-*`, `libreufi`, `libreufid`, `services.libreufi.*`).

---

## 5. Step 4: Offline Verification (Always Before Hardware)

Run all offline checks before asking anyone to flash a device:

```sh
# 1. Rust workspace tests (must pass 100%, zero warnings)
cargo test --workspace

# 2. Verify model registry and firmware inspector
cargo run --bin libreufi -- models
cargo run --bin libreufi -- models --json
cargo run --bin libreufi -- inspect-firmware --input firmware/<fw.bin> --json

# 3. Validate starter site compilation
cargo run --bin libreufi -- init -o /tmp/libreufi-site.toml
cargo run --bin libreufi -- compile -f /tmp/libreufi-site.toml --out-dir /tmp/libreufi-compiled

# 4. Smoke-test optional controller against local host
cargo run --bin libreufi -- serve --bind 127.0.0.1:18480 -f /tmp/libreufi-site.toml
# In another shell: curl -sf http://127.0.0.1:18480/api/v1/health && echo
# Stop the server with Ctrl-C when done.

# 5. Nix formatting & flake check
nix fmt -- flake.nix nix/*.nix nix/models/*.nix
nix flake check

# 6. Cross-compile firmware image (requires x86_64-linux builder)
nix build --no-link --print-out-paths \
  .#packages.x86_64-linux.u6PlusFirmware \
  .#packages.x86_64-linux.u6LrFirmware \
  .#packages.x86_64-linux.u6ProFirmware \
  .#packages.x86_64-linux.u7ProXgFit
```

Optional real-binary test hooks (never hardcoded to local paths):

```sh
LIBREUFI_TEST_STOCK_FW=firmware/<u7-stock.bin> \
LIBREUFI_TEST_U7_UBOOT=extracted/u-boot.stock.elf \
  cargo test --workspace
```

Check every build output for:
- Size strictly below `maxSlotBytes`
- Zero un-nuked `/nix/store/<32-char-hash>-` references in `sshd` and `libreufid`
- `/dev/console` present inside SquashFS (`unsquashfs -ll`)
- `fit_check_sign` passing (`Signature check OK`) for Track B or valid `FWx0` CRC32 for Track A FIT+SquashFS images

---

## 6. Step 5: Guarded Trial Install & 6-Stage Physical Bring-Up

Only proceed after offline checks pass and the owner explicitly confirms physical access (and TFTP/serial recovery availability if testing Track B). Use [`scripts/flash-ap.sh`](scripts/flash-ap.sh) over official SSH:

```sh
# 1. Dry-run preflight + mandatory off-device backup (default, writes nothing to flash)
./scripts/flash-ap.sh --model <slug> --bundle ./result --host <DEVICE_IP>

# 2. Guarded flash after reviewing the backup and SHA256SUMS
./scripts/flash-ap.sh --model <slug> --bundle ./result --host <DEVICE_IP> --execute
```

Follow the 6 stages strictly in order:

1. **Stage 0 (Backup & recovery check):** Confirm `backups/<model>-<ts>/SHA256SUMS` holds non-empty backups of `EEPROM`/`Factory`/`0:ART` and `u-boot`. Verify `SHA256SUMS` of your libreUFI build output.
2. **Stage 1 (Guarded trial write):**
   - Track A (`openwrt-sysupgrade`): `scripts/flash-ap.sh --execute` verifies remote SHA-256, runs `sysupgrade -T`, and invokes `sysupgrade -n`.
   - Track B (`vendor-fit-deunified`): re-key unsigned `0:u-boot` once (only if `uboot_unsigned_mbn_v6: true` and readback SHA-256 matches), then let `scripts/flash-ap.sh --execute` write `kernel0.fit` to inactive `kernel1`, verify readback SHA-256, and arm trial boot in `bs` (`0xa34de82b`) while leaving stock `kernel0` untouched as fallback.
3. **Stage 2 (OpenSSH `10.6p2` & daemon boot):** Confirm SSH connects with Post-Quantum KEX (`mlkem768x25519-sha256`), key/CA-only auth works, Dropbear is absent, and `libreufid boot-healthcheck` reports healthy status.
4. **Stage 3 (Transactional rollback check):** Run `libreufi diff -f site.toml` and `libreufi apply -f site.toml --confirm 60`. Confirm that an unconfirmed test change rolls back automatically after the timer expires.
5. **Stage 4 (Data-plane check):** For APs, verify `2g`/`5g`/`6g` SSIDs, VLAN tagging, WPA3-SAE, and `802.11r/k/v` roaming. For switches, verify DSA VLAN trunking and PoE state. For gateways, verify WAN/LAN routing and `nftables` rules.
6. **Stage 5 (Optional `unifi-hybrid` / `libre-controller` check):** Verify `/api/v1/health` in `libreufi serve`, or verify `PolicyLock` blocks `utermd`/shell and foreign vendor upgrade commands against a lab controller.

---

## 7. Step 6: Mandatory Pre-PR Secret & Private-Data Audit

Before committing or opening a pull request, inspect every changed file and scan for leaked secrets, local paths, MACs, or private LAN IPs:

```sh
git status
git diff --cached --stat
rg -n -i "(ssh-ed25519|ssh-rsa|BEGIN .* PRIVATE KEY|password\s*[:=]|psk\s*[:=]|api[_-]?key|token\s*[:=]|secret\s*[:=]|/Users/|/private/var/|10\.[0-9]+\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+)" \
  --glob '!firmware/**' --glob '!extracted/**' --glob '!keys/**' --glob '!backups/**' --glob '!target/**' \
  crates nix hw scripts docs README.md CONTRIBUTING.md AGENTS.md || true
```

Review every match carefully. Documentation placeholders (`<DEVICE_IP>`, `192.0.2.11`) are fine; real keys, PSKs, tokens, personal workstation paths, serial numbers, MAC addresses, and private LAN IPs must be removed.

---

## 8. Pull Request Checklist

Include this summary in your PR description:

```markdown
## Hardware / Change
- Model name & system ID(s):
- Role (`ap` / `switch` / `gateway`) & SoC:
- Build track: [ ] `openwrt-sysupgrade`  [ ] `vendor-fit-deunified`
- Change type: [ ] New model profile  [ ] Nix target catalog  [ ] Firmware tool  [ ] Daemon / CLI / MCP  [ ] Docs

## Verification Performed
- [ ] `cargo test --workspace` passed (0 warnings)
- [ ] `libreufi models` and `libreufi inspect-firmware` verified
- [ ] `nix fmt` and `nix flake check` passed (if Nix changed)
- [ ] Firmware image built, within `maxSlotBytes`, `/dev/console` present, zero un-nuked `/nix/store/` refs
- [ ] `fit_check_sign` or `FWx0` CRC32 verified
- [ ] Physical bring-up stages verified (if hardware tested): Stage ___
- [ ] Pre-PR secret scan clean (no vendor binaries, keys, MACs, serials, PSKs, or private LAN IPs)

## Notes / Open Questions
-
```

Thank you for helping make network hardware auditable, local-first, and owner-controlled.

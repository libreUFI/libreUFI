# Installing libreUFI over SSH

`libreUFI` installs over **official UniFi Device SSH** with zero exploits and zero jailbreaks. Every install runs [`scripts/flash-ap.sh`](../scripts/flash-ap.sh), which verifies your build checksums, checks exact hardware identity (`systemid` and board name), enforces flash slot size limits, and creates a verified off-device backup before writing a single byte.

---

## Prerequisites

1. **Enable official Device SSH on the AP**
   - Adopted APs: open UniFi Network and enable **Settings -> System -> Advanced -> Device SSH Authentication**, then note your SSH username and password (or add your SSH public key).
   - Factory-reset / un-adopted APs: use Ubiquiti's default `ubnt` / `ubnt` credentials over Ethernet.
2. **A Nix build host on `x86_64-linux`** (local machine or remote builder) to produce deterministic firmware bundles.
3. **Physical access for first-time bring-up** in case you need the official U-Boot `urescue` TFTP recovery button (`192.168.1.20`).
4. **Backup location** (`./backups/`, gitignored) on your operator workstation.

> [!IMPORTANT]
> Never write to `0:SBL1`, `0:QSEE`, `0:DEVCFG`, `0:CDT`, `0:DDRPARAMS`, `0:ART`, `EEPROM`, or `Factory`. `scripts/flash-ap.sh` enforces these boundaries automatically and aborts if off-device backup fails.

---

## Step 1: Build a Firmware Bundle with Nix

Build a generic image or a site-personalized bundle (keeping plaintext Wi-Fi PSKs out of `/nix/store`):

```sh
# Generic build-verified OpenWrt bundles (x86_64-linux)
nix build -o ./result-u6-plus .#packages.x86_64-linux.u6PlusFirmware
nix build -o ./result-u6-lr   .#packages.x86_64-linux.u6LrFirmware
nix build -o ./result-u6-pro  .#packages.x86_64-linux.u6ProFirmware
nix build -o ./result-u7mp    .#packages.x86_64-linux.uapAcMeshProFirmware

# Personalized bundle from a local site.toml (recommended when migrating adopted APs)
./scripts/build-site-ap.sh \
  --model u6-pro \
  --device ap-example \
  --site /path/to/site.toml \
  --out ./result-ap-example

# De-unified Wi-Fi 7 FIT bundle (requires your locally downloaded official stock firmware)
./scripts/build-site-ap.sh \
  --model u7-pro-xg \
  --device ap-u7 \
  --site /path/to/site.toml \
  --stock-firmware ./firmware/BZ.ipq53xx_stock.bin \
  --out ./result-ap-u7
```

Each bundle directory contains the target image plus `SHA256SUMS`.

---

## Step 2: Dry-Run Preflight & Mandatory Off-Device Backup

Always run `scripts/flash-ap.sh` **without** `--execute` first. This performs read-only identification, verifies `SHA256SUMS`, validates `systemid`, checks FIT signatures or `FWx0` CRC32, and saves your AP's calibration/bootloader partitions into `./backups/<model>-<timestamp>/`:

```sh
./scripts/flash-ap.sh \
  --model <slug> \
  --bundle ./result-<name> \
  --host <AP_IP> \
  --user <SSH_USER>
```

Supported `<slug>` values: `u6-plus`, `u6-lr-v2`, `u6-pro`, `uap-ac-mesh-pro`, `u7-pro-xg`, `u7-pro-xgs`.

If your AP uses password SSH (for example right after enabling Device SSH Authentication), add `--interactive-ssh` so `ControlMaster` prompts only once.

Confirm the printed summary shows the expected `systemid`, image size under the slot limit, and backup `SHA256SUMS` before proceeding.

---

## Step 3: Guarded Installation (`--execute`)

Re-run the command with `--execute` for your hardware track:

### Track A: Wi-Fi 7 Dual-Slot (`u7-pro-xg`, `u7-pro-xgs`)

- Re-keys the unsigned MBN-v6 `u-boot` once with a second RSA-2048 key (`key-udb_ipq53xx`) while keeping Ubiquiti's stock `key-uap_ipq53xx_512m` intact so both stock UniFi and `libreUFI` verify cleanly.
- Flashes `kernel0.fit` into the **inactive** slot (`kernel0` or `kernel1`), leaving your running stock UniFi firmware untouched in the peer slot.
- Stores persistent state and SSH host keys under `/tmp/log/.libreufi/{state,ssh}` (a hidden dot-directory preserved across dual-boot switches with stock firmware; legacy `/tmp/log/.librefi` directories migrate automatically on boot).

```sh
./scripts/flash-ap.sh \
  --model u7-pro-xg \
  --bundle ./result-ap-u7 \
  --host <AP_IP> \
  --user <SSH_USER> \
  --execute
```

Switch between stock UniFi and `libreUFI` anytime without reflashing:

```sh
# Boot back to untouched stock UniFi firmware
./scripts/flash-ap.sh --model u7-pro-xg --bundle ./result-ap-u7 --host <AP_IP> --switch-slot stock --execute

# Return to libreUFI
./scripts/flash-ap.sh --model u7-pro-xg --bundle ./result-ap-u7 --host <AP_IP> --switch-slot libreufi --execute
```

### Track B: Wi-Fi 6 Dual-Slot (`u6-pro`)

- Leaves stock UniFi untouched in Slot 0 (`0:HLOS`) and writes `libreUFI` into inactive Slot 1 (`0:HLOS_1` + `log` SquashFS overlay).
- Stock `8.9.6+` U-Boot ignores `u-boot-env`; pass `--uboot-image <unlocked-u6pro-uboot.mbn>` when flashing from stock `8.9.6+` so U-Boot reads the `bs` (`bootsel`) partition cleanly.

```sh
./scripts/flash-ap.sh \
  --model u6-pro \
  --bundle ./result-ap-example \
  --host <AP_IP> \
  --user <SSH_USER> \
  --execute
```

To revert a `u6-pro` back to untouched stock Slot 0, restore the stock `bs` word (`0x00000000` + magic `0xa34de82b`) and reboot, or hold Reset during PoE power-on to enter default U-Boot recovery.

### Track C: Single-Slot OpenWrt Sysupgrade (`uap-ac-mesh-pro`, `u6-plus`, `u6-lr-v2`)

- Verifies `sysupgrade -T` compatibility against the board name and performs a guarded `sysupgrade -n` over SSH:

```sh
./scripts/flash-ap.sh \
  --model uap-ac-mesh-pro \
  --bundle ./result-u7mp \
  --host <AP_IP> \
  --user <SSH_USER> \
  --execute
```

- If you ever want to return to stock UniFi on a single-slot model, use official U-Boot `urescue` TFTP recovery: unplug PoE, hold the physical Reset button while reconnecting PoE until LEDs alternate blue/white (or blink 3-color on U7), and push the official Ubiquiti recovery image to `192.168.1.20` over TFTP.

---

## Step 4: Verify After First Boot

Wait ~60 seconds on OpenWrt targets (~115 seconds on IPQ53xx U7 targets) and verify:

```sh
# Confirm OpenSSH 10.6p2, libreUFI version, and controller link
ssh root@<AP_IP> 'sshd -V 2>&1 | head -n 1; mca-cli-op info'

# Query structured status via OpenSSH Subsystem RPC
libreufi status --host <AP_IP> --json

# Check RF airtime, retries, channel busy %, and gateway latency
libreufi diagnose --host <AP_IP> --sample-secs 5
```

Once online, apply ongoing configuration changes transactionally with automatic rollback if you lose connectivity:

```sh
libreufi apply -f site.toml --confirm 60
```

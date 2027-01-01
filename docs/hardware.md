# Hardware Registry and Partition Layout

libreUFI defines supported and candidate hardware in two files:

1. [`crates/libreufi-hw/src/models.rs`](../crates/libreufi-hw/src/models.rs): authoritative `ALL_MODELS` registry (`slug`, `aliases`, `systemids`, `shortname`, `soc`, `arch`, `rust_target`, `build_track`, `board_or_fdt`, `max_slot_bytes`, `tier`, `what_we_need`).
2. [`nix/models/default.nix`](../nix/models/default.nix): declarative Nix catalog (`openwrtTargets` and `u7Targets`).

## Build Tracks

| Track | Target Families | Image Format | Rust Target |
| :--- | :--- | :--- | :--- |
| `openwrt-sysupgrade` | `MT7981` (`u6-plus`), `MT7622` (`u6-lr-v2`), `IPQ5018` (`u6-pro`) | USTAR tar (+ `FWx0`) or `FIT+SquashFS+FWx0` | `aarch64-unknown-linux-musl` |
| `vendor-fit-deunified` | `IPQ5332` (`u7-pro-xg`) | External-data RSA-2048 signed FIT | `arm-unknown-linux-musleabihf` (built via cached `muslpi` ARM32 musl) |

## Calibration & Bootloader Partitions (Never Overwrite Blindly)

Always create verified off-device backups before any trial install:

- **MediaTek OpenWrt targets:** `Factory` / `EEPROM` and `u-boot` (read-only during normal sysupgrade)
- **Qualcomm IPQ50xx targets (`u6-pro`):** `0:ART`, `0:APPSBL` (`u-boot`, untouched), `0:APPSBLENV` (`u-boot-env`), and `bs`
- **Qualcomm IPQ53xx targets:** `0:SBL1`, `0:QSEE`, `0:DEVCFG`, `0:CDT`, `0:DDRPARAMS`, `0:ART`, and `0:u-boot`

## Ubiquiti `EEPROM` / `Factory` Parser

Implemented in [`crates/libreufi-hw/src/eeprom.rs`](../crates/libreufi-hw/src/eeprom.rs):

- Bytes `0x00..0x06`: `base_mac`
- Bytes `0x06..0x0c`: `radio_mac`
- Bytes `0x0c..0x0e`: 16-bit `systemid` (cross-referenced against `ALL_MODELS`)
- Offset `0x8000` (optional): `UBNT` TLV block with big-endian CRC32 length and checksum

## Multi-Role Expansion Roadmap

`crates/libreufi-schema` already models three roles:

- **`ap`** (implemented): `2g`/`5g`/`6g`, WPA2/WPA3-SAE/OWE, VLAN SSID mapping, deterministic `802.11r/k/v` roaming
- **`switch`** (foundation ready): `usw-lite-8-poe` (`RTL8380M`) registered as Tier 2 candidate; needs Realtek DSA port map and PoE UCI renderer
- **`gateway`** (foundation ready): `uxg-max` (`IPQ5322`) registered as Tier 2 candidate; `nftables` preview exists in `libreufi-cfg`, needs WAN/LAN apply backend

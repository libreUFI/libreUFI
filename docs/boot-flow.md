# Boot Flow and Rollback Architecture

libreUFI supports two firmware boot layouts depending on the SoC family. Both tracks replace Dropbear with static OpenSSH `10.6p2` and run `libreufid` as the device daemon.

## Track A: MediaTek OpenWrt (`u6-plus`, `u6-lr-v2`)

```text
BootROM -> BL2 / U-Boot -> OpenWrt Kernel FIT -> SquashFS rootfs -> procd
  -> /etc/init.d/sshd (S50, OpenSSH 10.6p2, /etc/ssh/sshd_config)
  -> /etc/init.d/libreufid (S60, daemon + discovery on UDP 10001)
```

- **`u6-plus` (`MT7981` / `filogic`)**: OpenWrt `25.12.7` POSIX USTAR `sysupgrade` tar containing `<dir>/kernel` and `<dir>/root` (SquashFS).
- **`u6-lr-v2` (`MT7622`)**: OpenWrt `25.12.7` concatenated image:
  1. 64 KiB-aligned ARM64 kernel FIT (`0x000000..0x440000`)
  2. SquashFS rootfs (`hsqs`, padded to 4 KiB)
  3. OpenWrt `pad-rootfs` `0xdeadc0de` marker padded with `0xff` to 64 KiB boundary
  4. `fwtool` JSON metadata block plus 16-byte big-endian `FWx0` trailer (`crc32 = ~zlib.crc32(image_before_trailer)`)
- `nix/mk-openwrt-ap.nix` preserves `/dev/console` (`c 600 0 0 5 1`) as a SquashFS pseudo-file and verifies the slot limit (`32,374,784` bytes).

## Track A2: Qualcomm IPQ50xx eMMC Dual-Slot (`u6-pro`)

```text
BootROM -> SBL1 / QSEE / U-Boot (untouched SPI-NOR 0:APPSBL)
  -> u-boot-env bootcmd_real reads bootsel (bs, mmcblk0p3, LBA 0x40022)
     -> 0x00000000: run bootubnt -> untouched stock Slot 0 (0:HLOS, mmcblk0p1)
     -> 0xffffffff: run boot_openwrt -> fdt rm /signature -> mmcblk0p2 (0:HLOS_1) #config@a650
  -> OpenWrt SquashFS + f2fs overlay in mmcblk0p5 (log, 2 GiB)
  -> procd -> OpenSSH 10.6p2 (S50) + libreufid (S60)
```

- **Zero `u-boot` binary modification:** SPI-NOR `0:APPSBL` stays untouched. Only `u-boot-env` (`boot_openwrt` and `bootcmd_real`) is set via `fw_setenv`.
- **Kernel and rootfs layout:** `u6-pro` (`0xa650`, `UAP6MP`) uses an OpenWrt `qualcommax/ipq50xx` POSIX USTAR sysupgrade tar (`snapshot-r39956`) containing `<dir>/kernel` (<= `64 MiB` for `0:HLOS_1`) and `<dir>/root` (SquashFS written to `log`).
- **Instant stock revert:** write `\x00\x00\x00\x00\x2b\xe8\x4d\xa3` to `/dev/mmcblk0p3` (`bs`) and reboot, or hold the physical Reset button during boot to force default U-Boot environment (`bootubnt` -> untouched `0:HLOS`).
- Subsequent updates once running libreUFI use standard `sysupgrade -T` and `sysupgrade -n`.

## Track B: Qualcomm IPQ53xx Multi-FIT (`u7-pro-xg`)

```text
BootROM -> SBL1 / QSEE / DEVCFG -> U-Boot (unsigned MBN-v6 ELF)
  -> bootsel (bs, magic 0xa34de82b + CRC32) selects kernel0 or kernel1
  -> external-data FIT (kernel + fdt-a6a9 + rootfs.squashfs, RSA-2048 signed)
  -> procd -> OpenSSH 10.6p2 (S50) + libreufid (S60)
```

- **Why `u-boot` is re-keyed once:** `BZ.ipq53xx_8.8.16` ships an unsigned MBN-v6 `u-boot` ELF (`sig_size = 0`, `cert_chain_size = 0`), while U-Boot checks every `/signature/key-*` node inside its gzipped multi-DTB.
- `libreufi uboot-rekey --input <u-boot.elf> --pubkey <uap.pub.pem> --output <u-boot.rekeyed.elf>` replaces the RSA-2048 parameters in all embedded FDTs and updates the MBN-v6 `PH[0]` and `PH[2]` SHA-256 digests in `PH[1]`.
- `nix/mk-u7-fit.nix` builds an external-data FIT (`mkimage -E -B 0x1000`), enforces the 128 MiB (`134,217,728` bytes) slot budget, and runs `fit_check_sign` against `verify.dtb`.

## Dual-Slot `bootsel` Record (`bs`)

Implemented in [`crates/libreufi-hw/src/ab_slot.rs`](../crates/libreufi-hw/src/ab_slot.rs). Bytes `0x00..0x08` match Ubiquiti's hardware `bs` partition format verbatim; bytes `0x08..0x10` store optional libreUFI trial metadata (raw 8-byte stock records and blank-padded dumps decode as `confirmed = true`).

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0x00` | 4 B | `slot_word` (LE: `0x00000000` = `kernel0` / `0:HLOS`, `0xffffffff` = `kernel1` / `0:HLOS_1`) |
| `0x04` | 4 B | `magic = 0xa34de82b` (little-endian: `2b e8 4d a3`) |
| `0x08` | 1 B | `confirmed` (`0 = trial`, `1 = confirmed`) |
| `0x09` | 1 B | `boot_attempts` |
| `0x0a` | 2 B | libreUFI tag (`"LU"`) |
| `0x0c` | 4 B | IEEE CRC32 over bytes `0x00..0x0c` (little-endian) |

When flashing via [`scripts/flash-ap.sh`](../scripts/flash-ap.sh) (see [`docs/install-ssh.md`](install-ssh.md)), `kernel0` (`0:HLOS`) stays untouched as stock fallback, the new image is written to inactive Slot 1 (`kernel1` / `0:HLOS_1`, plus `log` on `u6-pro`), and `bs` is set to trial boot (`confirmed = 0`). After boot, `libreufid boot-healthcheck` verifies reachability before marking the slot confirmed.

## Transactional Config Rollback

Independent of boot slots, live configuration updates over OpenSSH run through `CommitManager` (`libreufi apply -f site.toml --confirm 60`). If the confirmation RPC does not arrive before the deadline, `libreufid` restores the previous configuration automatically.

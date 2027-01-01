# Nix Firmware Build Architecture

libreUFI builds embedded binaries, OpenWrt sysupgrade images, and signed IPQ53xx FIT images deterministically with Nix (`flake.nix`).

## Embedded Toolchains

### Static OpenSSH `10.6p2` (`nix/openssh-embedded.nix`)
- Overrides `openssh` with `withKerberos = false`, `withLdns = false`, `withPAM = false`, `withSecurityKey = false`, `withFIDO = false`, and `etcDir = "/etc/ssh"`.
- Configures `--prefix=/usr`, `--bindir=/usr/bin`, `--sbindir=/usr/sbin`, `--libexecdir=/usr/libexec`, and `--with-privsep-path=/var/empty`.
- Links statically against `musl` + `libcrypto.a` via `pkgsCross.*.pkgsStatic` and runs `nuke-refs` in `postFixup` so zero un-nuked `/nix/store/<hash>-` references remain in the target binaries.

### Static `libreufid` (`nix/libreufi-rust.nix`)
- Uses `rustPlatform.buildRustPackage` with `CARGO_TARGET_<UPPER_TRIPLE>_RUSTFLAGS = "-C target-feature=+crt-static -C link-arg=-static"` to override nixpkgs's default dynamic musl `.cargo/config.toml` flag without recompiling `rustc` from source.
- Runs `nuke-refs` and fails the build if `readelf -l` detects any `PT_INTERP` dynamic linker header.
- Note on ARM32: `pkgsCross.muslpi` (`arm-unknown-linux-musleabihf` hard-float musl) hits cached cross toolchains in `cache.nixos.org` and produces a static ELF compatible with 32-bit `arch = "arm"` IPQ53xx userland.

## Firmware Builders

### `nix/mk-openwrt-ap.nix`
- Reads pinned URLs, SHA-256 hashes, and `maxSlotBytes` from [`nix/models/default.nix`](../nix/models/default.nix).
- Supports both OpenWrt POSIX USTAR `sysupgrade` tars (`u6-plus`) and concatenated `FIT + SquashFS + FWx0` images (`u6-lr-v2`).
- Removes Dropbear (and its dangling `ssh-keygen` symlink), installs static OpenSSH `10.6p2` + static `libreufid` + `mca-cli-op` symlink + `procd` init scripts (`S50sshd`, `S60libreufid`).
- Extracts SquashFS unprivileged with `unsquashfs -no-xattrs -no-exit-code` and recreates `/dev/console` (`c 600 0 0 5 1`) via `mksquashfs -p`.
- For `FIT + SquashFS + FWx0`, pads SquashFS to 4 KiB, appends `0xdeadc0de`, pads with `0xff` to 64 KiB, appends `0xdeadc0de` + metadata + new `FWx0` CRC32 trailer.
- `checkPhase` verifies slot budget, `/dev/console` presence, Dropbear removal, executables, and zero un-nuked `/nix/store/` references.

### `nix/mk-u7-fit.nix`
- Builds either a pure-source standalone FIT skeleton (compiling `hw/dts/ipq5332-u7-pro-xg-a6a9.dts`) or a de-unified FIT from a caller-supplied local `stockFirmware` via `lib.mkU7DeunifiedFirmware`.
- Overrides `ubootTools` to install `tools/fit_check_sign` (already built by `HOST_TOOLS_ALL=y`).
- Re-keys an unsigned `u-boot` ELF via `libreufi uboot-rekey` when present in the input container, removes vendor daemons and Dropbear, injects static OpenSSH `10.6p2` + `libreufid`, packs SquashFS with `/dev/console`, signs the external-data FIT (`RSA-2048`), and verifies it with `fit_check_sign`.

## Host Integration Modules

- `nixosModules.default` (`nix/nixos-module.nix`): manages `services.libreufi` (site compilation and optional `libreufi-controller` systemd unit).
- `darwinModules.default` (`nix/darwin-module.nix`): nix-darwin package and optional launchd integration.
- `overlays.default`: adds `pkgs.libreufi` and `pkgs.libreufid`.

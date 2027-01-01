{
  lib,
  stdenv,
  fetchurl,
  squashfsTools,
  gnutar,
  file,
  binutils,
  llvmPackages,
  python3,
  libreufiNative,
  libreufidStatic,
  opensshEmbedded,
  opensshEmbeddedBuild,
  model,
  siteJson ? null,
  deviceName ? model,
  baseImageOverride ? null,
}:

let
  targets = (import ./models/default.nix).openwrtTargets;

  spec =
    targets.${model}
      or (throw "Unsupported OpenWrt model '${model}'. Supported: ${lib.concatStringsSep ", " (lib.attrNames targets)}");

  releaseTag = spec.releaseTag or "25.12.7";

  baseImage =
    if baseImageOverride != null then
      baseImageOverride
    else
      fetchurl {
        url = spec.url;
        inherit (spec) sha256;
        curlOptsList = [ "--http1.1" ];
      };
in
stdenv.mkDerivation {
  pname = "libreufi-${model}-openwrt-${releaseTag}";
  version = "0.1.0";

  dontUnpack = true;
  nativeBuildInputs = [
    squashfsTools
    gnutar
    file
    binutils
    llvmPackages.bintools-unwrapped
    python3
    libreufiNative
  ];

  buildPhase = ''
    runHook preBuild

    mkdir -p work rootfs compiled
    cp "${baseImage}" work/base.bin

    if tar -tf work/base.bin > work/tar-list.txt 2>/dev/null; then
      echo "Detected OpenWrt sysupgrade tar archive"
      mkdir -p work/tar
      tar -xf work/base.bin -C work/tar
      topdir="$(find work/tar -mindepth 1 -maxdepth 1 -type d | head -n 1)"
      if [ -z "$topdir" ] || [ ! -f "$topdir/root" ]; then
        echo "ERROR: sysupgrade tar missing <dir>/root" >&2
        exit 1
      fi
      if [ -f "$topdir/kernel" ]; then
        kernel_bytes="$(stat -c %s "$topdir/kernel")"
        echo "Kernel member size: $kernel_bytes bytes (limit ${toString spec.maxSlotBytes})"
        if [ "$kernel_bytes" -gt "${toString spec.maxSlotBytes}" ]; then
          echo "ERROR: kernel member exceeds flash slot budget (${toString spec.maxSlotBytes} bytes)" >&2
          exit 1
        fi
      fi
      python3 - work/base.bin work/fwtool_meta.bin <<'PY'
    import struct, sys, zlib
    from pathlib import Path

    fw = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    if len(fw) >= 16 and fw[-16:-12] == b"FWx0":
        magic, crc, ttype, _, _, _, tsize = struct.unpack(">IIBBBBi", fw[-16:])
        if magic != 0x46577830 or ttype != 1 or tsize <= 16 or tsize > len(fw):
            raise SystemExit(f"ERROR: invalid FWx0 trailer in tar sysupgrade (magic={hex(magic)}, tsize={tsize})")
        calc_crc = (~zlib.crc32(fw[:-16])) & 0xffffffff
        if calc_crc != crc:
            raise SystemExit(f"ERROR: base tar FWx0 CRC mismatch ({hex(calc_crc)} != {hex(crc)})")
        out.write_bytes(fw[-tsize:-16])
    PY
      unsquashfs -no-xattrs -no-exit-code -f -d rootfs "$topdir/root"
      mkdir -p rootfs/dev
      test -d rootfs/etc && test -d rootfs/usr
      MODE="tar"
    else
      python3 - work/base.bin work <<'PY'
    import struct, sys, zlib
    from pathlib import Path

    fw = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    is_fit = fw[:4] == b"\xd0\x0d\xfe\xed"
    is_uimage = fw[:4] == b"\x27\x05\x19\x56"
    if not is_fit and not is_uimage:
        raise SystemExit("ERROR: unsupported OpenWrt sysupgrade format (neither tar, FIT+SquashFS, nor uImage+SquashFS)")

    sq_off = None
    for off in range(0x10000, len(fw) - 64, 0x10000):
        if fw[off:off+4] == b"hsqs":
            sq_off = off
            break
    if sq_off is None:
        raise SystemExit("ERROR: 64KiB-aligned hsqs SquashFS not found after kernel prefix")

    if is_uimage:
        if len(fw) < 64:
            raise SystemExit("ERROR: uImage header truncated")
        stored_hcrc, _, ih_size = struct.unpack(">III", fw[4:16])
        stored_dcrc = struct.unpack(">I", fw[24:28])[0]
        hdr = bytearray(fw[:64])
        hdr[4:8] = b"\x00\x00\x00\x00"
        calc_hcrc = zlib.crc32(hdr) & 0xffffffff
        if calc_hcrc != stored_hcrc:
            raise SystemExit(f"ERROR: uImage header CRC mismatch ({hex(calc_hcrc)} != {hex(stored_hcrc)})")
        if 64 + ih_size > sq_off:
            raise SystemExit(f"ERROR: uImage payload overlaps SquashFS ({64 + ih_size} > {sq_off})")
        calc_dcrc = zlib.crc32(fw[64:64+ih_size]) & 0xffffffff
        if calc_dcrc != stored_dcrc:
            raise SystemExit(f"ERROR: uImage data CRC mismatch ({hex(calc_dcrc)} != {hex(stored_dcrc)})")

    bytes_used = struct.unpack("<Q", fw[sq_off+40:sq_off+48])[0]
    padded_4k = (bytes_used + 4095) & ~4095

    magic, crc, ttype, _, _, _, tsize = struct.unpack(">IIBBBBi", fw[-16:])
    if magic != 0x46577830 or ttype != 1 or tsize <= 16:
        raise SystemExit(f"ERROR: missing valid FWx0 metadata trailer (magic={hex(magic)})")
    calc_crc = (~zlib.crc32(fw[:-16])) & 0xffffffff
    if calc_crc != crc:
        raise SystemExit(f"ERROR: base image FWx0 CRC mismatch ({hex(calc_crc)} != {hex(crc)})")

    (out / "fit_prefix.bin").write_bytes(fw[:sq_off])
    (out / "orig_root.squashfs").write_bytes(fw[sq_off:sq_off+padded_4k])
    (out / "fwtool_meta.bin").write_bytes(fw[-tsize:-16])
    PY
      echo "Detected OpenWrt kernel+SquashFS+FWx0 sysupgrade image"
      unsquashfs -no-xattrs -no-exit-code -f -d rootfs work/orig_root.squashfs
      mkdir -p rootfs/dev
      test -d rootfs/etc && test -d rootfs/usr
      MODE="fit-squashfs"
    fi

    # 1. Remove Dropbear completely and replace with pure-source static OpenSSH 10.6p2.
    rm -f rootfs/usr/sbin/dropbear rootfs/usr/bin/dropbearconvert rootfs/usr/bin/dropbearkey \
          rootfs/usr/bin/dbclient rootfs/usr/bin/ssh rootfs/usr/bin/scp rootfs/usr/bin/ssh-keygen \
          rootfs/usr/sbin/sshd rootfs/usr/libexec/sshd-session rootfs/usr/libexec/sshd-auth \
          rootfs/usr/libexec/sftp-server rootfs/usr/sbin/libreufid rootfs/usr/bin/mca-cli-op \
          rootfs/etc/init.d/dropbear rootfs/etc/rc.d/*dropbear* rootfs/etc/config/dropbear \
          rootfs/etc/rc.d/*dnsmasq* rootfs/etc/rc.d/*odhcpd* rootfs/etc/rc.d/*firewall* \
          rootfs/etc/uci-defaults/50-dropbear rootfs/etc/uci-defaults/15_odhcpd
    rm -rf rootfs/www rootfs/usr/lib/pppd rootfs/usr/lib/lua/luci \
           rootfs/usr/sbin/uhttpd rootfs/usr/sbin/px5g \
           rootfs/usr/sbin/dnsmasq rootfs/usr/sbin/odhcpd rootfs/usr/sbin/odhcp6c rootfs/usr/sbin/pppd \
           rootfs/usr/bin/apk rootfs/usr/bin/owut rootfs/usr/bin/luci-bwc \
           rootfs/etc/init.d/uhttpd rootfs/etc/rc.d/*uhttpd* rootfs/etc/config/uhttpd \
           rootfs/etc/init.d/dnsmasq rootfs/etc/init.d/odhcpd rootfs/etc/init.d/firewall \
           rootfs/etc/uci-defaults/*uhttpd* rootfs/etc/uci-defaults/*luci* \
           rootfs/etc/uci-defaults/*dnsmasq* rootfs/etc/uci-defaults/*attendedsysupgrade*

    mkdir -p rootfs/usr/sbin rootfs/usr/libexec rootfs/usr/bin rootfs/etc/ssh/principals rootfs/etc/libreufi/state rootfs/etc/init.d rootfs/etc/rc.d rootfs/var/empty
    cp "${opensshEmbedded}/usr/sbin/sshd" rootfs/usr/sbin/sshd
    cp "${opensshEmbedded}/usr/libexec/sshd-session" rootfs/usr/libexec/sshd-session
    cp "${opensshEmbedded}/usr/libexec/sshd-auth" rootfs/usr/libexec/sshd-auth
    ${lib.optionalString (spec.maxSlotBytes >= 20000000) ''
      cp "${opensshEmbedded}/usr/libexec/sftp-server" rootfs/usr/libexec/sftp-server
      chmod 755 rootfs/usr/libexec/sftp-server
    ''}
    cp "${opensshEmbedded}/usr/bin/ssh-keygen" rootfs/usr/bin/ssh-keygen
    cp "${libreufidStatic}/bin/libreufid" rootfs/usr/sbin/libreufid
    chmod 755 rootfs/usr/sbin/sshd rootfs/usr/sbin/libreufid rootfs/usr/libexec/sshd-session rootfs/usr/libexec/sshd-auth rootfs/usr/bin/ssh-keygen
    llvm-strip --strip-all rootfs/usr/sbin/libreufid
    chmod 755 rootfs/var/empty
    ln -sf /usr/sbin/libreufid rootfs/usr/bin/mca-cli-op

    # Ensure sshd privsep user exists.
    if ! grep -q '^sshd:' rootfs/etc/passwd; then
      echo 'sshd:x:22:22:sshd privilege separation:/var/empty:/bin/false' >> rootfs/etc/passwd
    fi
    if ! grep -q '^sshd:' rootfs/etc/group; then
      echo 'sshd:x:22:' >> rootfs/etc/group
    fi

    # 2. Apply compiled site config (or secure hardened default config).
    ${
      if siteJson != null then
        ''
          libreufi compile -f "${siteJson}" --device "${deviceName}" --out-dir compiled
          cp -r "compiled/${deviceName}/etc/." rootfs/etc/
          cp "compiled/${deviceName}/config.json" rootfs/etc/libreufi/config.json
          cp "compiled/${deviceName}/policy.lock.json" rootfs/etc/libreufi/policy.lock.json
        ''
      else
        ''
          cat > rootfs/etc/ssh/sshd_config <<'EOF'
          Port 22
          HostKey /etc/ssh/ssh_host_ed25519_key
          PasswordAuthentication no
          KbdInteractiveAuthentication no
          PermitEmptyPasswords no
          PubkeyAuthentication yes
          AuthorizedKeysFile /etc/ssh/authorized_keys
          PermitRootLogin prohibit-password
          AllowUsers root
          StrictModes yes
          MaxAuthTries 6
          KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
          Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
          MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
          Subsystem libreufi /usr/sbin/libreufid rpc --role admin
          PidFile /var/run/sshd.pid
          EOF
          cat > rootfs/etc/libreufi/config.json <<'EOF'
          {
            "schema_version": 1,
            "site_name": "libreufi",
            "device_name": "${deviceName}",
            "role": "ap",
            "model": "${model}",
            "mac": null,
            "country": "DE",
            "timezone": "CET-1CEST,M3.5.0,M10.5.0/3",
            "ntp_servers": ["0.pool.ntp.org", "1.pool.ntp.org"],
            "roaming_domain": "11f1",
            "authority": { "mode": "cli" },
            "policy_lock": {
              "lock_ssh": true,
              "lock_management_vlan": true,
              "forbid_vendor_upgrade": true,
              "forbid_remote_shell": true,
              "locked_ssh_keys": [],
              "locked_user_ca": null,
              "locked_mgmt_vlan": 1
            },
            "mgmt_vlan": 1,
            "ssh_admin_keys": [],
            "ssh_operator_keys": [],
            "ssh_readonly_keys": [],
            "ssh_user_ca": null,
            "ssh_admin_principals": ["admin", "libreufi-admin"],
            "ssh_operator_principals": ["operator", "libreufi-operator"],
            "ssh_readonly_principals": ["readonly", "libreufi-readonly"],
            "networks": [],
            "role_config": { "kind": "ap", "radios": [], "wlans": [], "led_enabled": true },
            "cfgversion": null
          }
          EOF
        ''
    }

    chmod 755 rootfs/etc rootfs/etc/ssh rootfs/etc/ssh/principals
    [ ! -f rootfs/etc/ssh/authorized_keys ] || chmod 600 rootfs/etc/ssh/authorized_keys
    echo "libreufi-0.1.0-openwrt-${releaseTag}" > rootfs/etc/libreufi/version
    basename "$out" > rootfs/etc/libreufi/build-id

    cat > rootfs/usr/sbin/libreufi-bind-radios <<'EOF'
    #!/usr/bin/env ucode
    import * as uci from 'uci';
    import { readfile } from 'fs';

    let raw_board = readfile('/etc/board.json');
    let board = raw_board ? json(raw_board) : null;
    let wlan = board ? board.wlan : null;
    if (!wlan)
      exit(0);

    let ctx = uci.cursor();
    let cfg = ctx.get_all('wireless');
    if (!cfg)
      exit(0);

    let dirty = false;
    let seen_paths = {};
    for (let sec, s in cfg) {
      if (s['.type'] == 'wifi-device' && sec != 'radio0' && sec != 'radio1' && sec != 'radio2') {
        ctx.delete('wireless', sec);
        dirty = true;
        continue;
      }
      if (s['.type'] == 'wifi-iface' && substr(sec, 0, 13) == 'default_radio') {
        ctx.delete('wireless', sec);
        dirty = true;
        continue;
      }
    }
    for (let sec in ['radio0', 'radio1', 'radio2']) {
      let s = cfg[sec];
      if (!s || s['.type'] != 'wifi-device')
        continue;
      let path = s.path;
      if (!path && s.band) {
        let want = uc(s.band);
        for (let phy_name, phy in wlan) {
          if (phy.path && phy.info && phy.info.bands && phy.info.bands[want]) {
            path = phy.path;
            ctx.set('wireless', sec, 'path', path);
            dirty = true;
            break;
          }
        }
      }
      if (!path || seen_paths[path]) {
        ctx.delete('wireless', sec);
        dirty = true;
        continue;
      }
      seen_paths[path] = true;
    }
    if (dirty)
      ctx.commit('wireless');
    EOF
    chmod 755 rootfs/usr/sbin/libreufi-bind-radios

    cat > rootfs/etc/init.d/sshd <<'EOF'
    #!/bin/sh /etc/rc.common
    START=50
    USE_PROCD=1
    start_service() {
      mkdir -p /var/empty /var/run /etc/ssh /etc/ssh/principals
      chown 0:0 /var/empty
      chmod 755 /var/empty /var/run /etc /etc/ssh /etc/ssh/principals
      [ ! -f /etc/ssh/authorized_keys ] || chmod 600 /etc/ssh/authorized_keys
      [ -f /etc/ssh/ssh_host_ed25519_key ] || /usr/bin/ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
      procd_open_instance
      procd_set_param command /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
      procd_set_param respawn
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/sshd

    cat > rootfs/usr/sbin/libreufi-trial-watchdog <<'EOF'
    #!/bin/sh
    set -eu

    BS_DEV=""
    for u in /sys/class/block/*/uevent; do
      [ -r "$u" ] || continue
      if grep -qiE '^PARTNAME=bs$' "$u"; then
        BS_DEV="/dev/$(basename "$(dirname "$u")")"
        break
      fi
    done
    [ -n "$BS_DEV" ] && [ -e "$BS_DEV" ] || exit 0

    sleep 15
    OUT="$(/usr/sbin/libreufid boot-healthcheck --bootsel-path "$BS_DEV" --probe-tcp 127.0.0.1:22 --timeout-secs 5 2>&1)" && exit 0
    case "$OUT" in
      *"updated bootsel"*)
        sleep 2
        reboot
        ;;
    esac
    exit 0
    EOF
    chmod 755 rootfs/usr/sbin/libreufi-trial-watchdog

    cat > rootfs/etc/init.d/libreufi-healthcheck <<'EOF'
    #!/bin/sh /etc/rc.common
    START=99
    USE_PROCD=1
    start_service() {
      procd_open_instance
      procd_set_param command /usr/sbin/libreufi-trial-watchdog
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufi-healthcheck

    cat > rootfs/etc/init.d/libreufid <<'EOF'
    #!/bin/sh /etc/rc.common
    START=60
    USE_PROCD=1
    start_service() {
      [ ! -x /usr/sbin/libreufi-bind-radios ] || /usr/sbin/libreufi-bind-radios || true
      procd_open_instance
      procd_set_param command /usr/sbin/libreufid daemon --state-dir /etc/libreufi/state --backend native --seed-config /etc/libreufi/config.json --discovery-bind 0.0.0.0:10001
      procd_set_param stdout 1
      procd_set_param stderr 1
      procd_set_param respawn
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufid
    ln -sf ../init.d/sshd rootfs/etc/rc.d/S50sshd
    ln -sf ../init.d/libreufid rootfs/etc/rc.d/S60libreufid
    ln -sf ../init.d/libreufi-healthcheck rootfs/etc/rc.d/S99libreufi-healthcheck

    # 3. Rebuild SquashFS and sysupgrade archive.
    if [ "$MODE" = "tar" ]; then
      mksquashfs rootfs "$topdir/root" -comp xz -b 256k -noappend -all-root -p "dev d 755 0 0" -p "dev/console c 600 0 0 5 1"
      cp "$topdir/root" work/rebuilt.squashfs
      base_name="$(basename "$topdir")"
      (cd work/tar && tar -cf "../libreufi-${model}-sysupgrade.bin" "$base_name")
      if [ -f work/fwtool_meta.bin ]; then
        python3 - "work/libreufi-${model}-sysupgrade.bin" work/fwtool_meta.bin <<'PY'
    import struct, sys, zlib
    from pathlib import Path

    img = Path(sys.argv[1])
    meta = Path(sys.argv[2]).read_bytes()
    buf = bytearray(img.read_bytes())
    buf.extend(meta)
    crc = (~zlib.crc32(buf)) & 0xffffffff
    buf.extend(struct.pack(">IIBBBBi", 0x46577830, crc, 1, 0, 0, 0, len(meta) + 16))
    img.write_bytes(buf)
    PY
      fi
    else
      mksquashfs rootfs work/rebuilt.squashfs -comp xz -b 256k -noappend -all-root -p "dev d 755 0 0" -p "dev/console c 600 0 0 5 1"
      python3 - work "work/libreufi-${model}-sysupgrade.bin" <<'PY'
    import struct, sys, zlib
    from pathlib import Path

    work = Path(sys.argv[1])
    dest = Path(sys.argv[2])
    prefix = (work / "fit_prefix.bin").read_bytes()
    sq = (work / "rebuilt.squashfs").read_bytes()
    if len(sq) % 4096 != 0:
        sq += b"\x00" * (4096 - (len(sq) % 4096))
    meta = (work / "fwtool_meta.bin").read_bytes()

    buf = bytearray(prefix)
    buf.extend(sq)
    buf.extend(b"\xde\xad\xc0\xde")
    rem = len(buf) % 0x10000
    if rem != 0:
        buf.extend(b"\xff" * (0x10000 - rem))
    buf.extend(b"\xde\xad\xc0\xde")
    buf.extend(meta)
    crc = (~zlib.crc32(buf)) & 0xffffffff
    buf.extend(struct.pack(">IIBBBBi", 0x46577830, crc, 1, 0, 0, 0, len(meta) + 16))
    dest.write_bytes(buf)
    PY
    fi

    size_bytes="$(stat -c %s work/libreufi-${model}-sysupgrade.bin)"
    echo "libreufi-${model}-sysupgrade.bin size: $size_bytes bytes (limit ${toString spec.maxSlotBytes})"
    if [ "$size_bytes" -gt "${toString spec.maxSlotBytes}" ]; then
      echo "ERROR: image exceeds flash slot budget (${toString spec.maxSlotBytes} bytes)" >&2
      exit 1
    fi

    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    test -x rootfs/usr/sbin/sshd
    test -x rootfs/usr/libexec/sshd-session
    test -x rootfs/usr/libexec/sshd-auth
    test -x rootfs/usr/sbin/libreufid
    test -x rootfs/usr/sbin/libreufi-bind-radios
    test -x rootfs/usr/sbin/libreufi-trial-watchdog
    test ! -e rootfs/etc/rc.d/S19dnsmasq
    test ! -e rootfs/etc/rc.d/S35odhcpd
    grep -q '^AuthorizedKeysFile /etc/ssh/authorized_keys$' rootfs/etc/ssh/sshd_config
    unsquashfs -ll work/rebuilt.squashfs | grep -q 'dev/console'
    test ! -e rootfs/usr/sbin/dropbear
    ! file rootfs/usr/sbin/sshd | grep -q 'not stripped'
    ! file rootfs/usr/sbin/libreufid | grep -q 'not stripped'
    ! grep -aE '/nix/store/[0-9a-df-np-sv-z]{32}-' rootfs/usr/sbin/sshd
    ! grep -aE '/nix/store/[0-9a-df-np-sv-z]{32}-' rootfs/usr/sbin/libreufid
    ! strings rootfs/usr/sbin/sshd | grep -qE 'nix/store/.*libexec'
    "${opensshEmbeddedBuild}/usr/bin/ssh-keygen" -q -t ed25519 -N "" -f work/test_host_ed25519_key
    sed \
      -e "s|/etc/ssh/ssh_host_ed25519_key|$PWD/work/test_host_ed25519_key|g" \
      -e "s|/var/run/sshd.pid|$PWD/work/sshd.pid|g" \
      rootfs/etc/ssh/sshd_config > work/test_sshd_config
    if ! "${opensshEmbeddedBuild}/usr/sbin/sshd" -t -e -f work/test_sshd_config 2> work/sshd-check.err; then
      cat work/sshd-check.err >&2
      exit 1
    fi
    if grep -qiE 'unsupported|bad|deprecated|error|invalid' work/sshd-check.err; then
      cat work/sshd-check.err >&2
      exit 1
    fi
    libreufi inspect-firmware --input "work/libreufi-${model}-sysupgrade.bin" --json > work/inspect.json
    if [ -f work/fwtool_meta.bin ]; then
      python3 - work/inspect.json <<'PY'
    import json, sys
    rep = json.load(open(sys.argv[1]))
    fwx0 = rep.get("fwx0")
    if not fwx0 or fwx0.get("crc_valid") is not True:
        raise SystemExit(f"ERROR: rebuilt image FWx0 validation failed: {fwx0}")
    PY
    fi
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp "work/libreufi-${model}-sysupgrade.bin" "$out/libreufi-${model}-sysupgrade.bin"
    sha256sum "$out/libreufi-${model}-sysupgrade.bin" > "$out/SHA256SUMS"
    runHook postInstall
  '';
}

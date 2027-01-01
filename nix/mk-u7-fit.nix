{
  lib,
  stdenv,
  dtc,
  binutils,
  llvmPackages,
  ubootTools,
  squashfsTools,
  openssl,
  lzop,
  python3,
  libreufiNative,
  libreufidStatic,
  opensshEmbedded,
  opensshEmbeddedBuild,
  model ? "u7-pro-xg",
  dtsFile ? ../hw/dts/ipq5332-u7-pro-xg-a6a9.dts,
  siteJson ? null,
  deviceName ? (if model == "u7-pro-xgs" then "ap-u7-pro-xgs" else "ap-u7-pro-xg"),
  stockFirmware ? null,
  signingKeyDir ? null,
  maxSlotBytes ? 134217728,
}:

let
  ubootToolsWithFitCheck = ubootTools.overrideAttrs (old: {
    postInstall = (old.postInstall or "") + ''
      install -m755 tools/fit_check_sign "$out/bin/fit_check_sign"
    '';
  });

  defaultConfigName = if model == "u7-pro-xgs" then "config-a6ae" else "config-a6a9";
  defaultFdtNode = if model == "u7-pro-xgs" then "fdt-a6ae" else "fdt-a6a9";

  defaultConfig = builtins.toJSON {
    schema_version = 1;
    site_name = "libreufi";
    device_name = deviceName;
    role = "ap";
    inherit model;
    mac = null;
    country = "DE";
    timezone = "CET-1CEST,M3.5.0,M10.5.0/3";
    ntp_servers = [
      "0.pool.ntp.org"
      "1.pool.ntp.org"
    ];
    roaming_domain = "11f1";
    authority = {
      mode = "cli";
    };
    policy_lock = {
      lock_ssh = true;
      lock_management_vlan = true;
      forbid_vendor_upgrade = true;
      forbid_remote_shell = true;
      locked_ssh_keys = [ ];
      locked_user_ca = null;
      locked_mgmt_vlan = 1;
    };
    mgmt_vlan = 1;
    ssh_admin_keys = [ ];
    ssh_operator_keys = [ ];
    ssh_readonly_keys = [ ];
    ssh_user_ca = null;
    ssh_admin_principals = [
      "admin"
      "libreufi-admin"
    ];
    ssh_operator_principals = [
      "operator"
      "libreufi-operator"
    ];
    ssh_readonly_principals = [
      "readonly"
      "libreufi-readonly"
    ];
    networks = [ ];
    role_config = {
      kind = "ap";
      radios = [ ];
      wlans = [ ];
      led_enabled = true;
    };
    cfgversion = null;
  };
in
stdenv.mkDerivation {
  pname =
    if stockFirmware != null then "libreufi-${model}-deunified-fit" else "libreufi-${model}-fit";
  version = "0.1.0";

  dontUnpack = true;
  nativeBuildInputs = [
    dtc
    binutils
    llvmPackages.bintools-unwrapped
    ubootToolsWithFitCheck
    squashfsTools
    openssl
    lzop
    python3
    libreufiNative
  ];

  buildPhase = ''
    runHook preBuild

    mkdir -p work keys compiled rootfs/usr/sbin rootfs/usr/libexec rootfs/usr/bin rootfs/etc/libreufi/state rootfs/etc/ssh/principals rootfs/etc/init.d rootfs/var/empty

    # 1. Generate or use caller-provided RSA-2048 FIT signing key `udb_ipq53xx`.
    #    Using `udb_ipq53xx` (unused on U7 APs) keeps stock `uap_ipq53xx` valid for dual-boot.
    ${
      if signingKeyDir != null then
        ''
          cp "${signingKeyDir}/udb_ipq53xx.key" keys/udb_ipq53xx.key
          cp "${signingKeyDir}/udb_ipq53xx.crt" keys/udb_ipq53xx.crt
        ''
      else
        ''
          openssl genrsa -out keys/udb_ipq53xx.key 2048
          openssl req -batch -new -x509 -key keys/udb_ipq53xx.key -out keys/udb_ipq53xx.crt -subj "/CN=libreufi-udb-ipq53xx/"
        ''
    }
    openssl rsa -in keys/udb_ipq53xx.key -pubout -out keys/udb_ipq53xx.pub.pem

    # 2. Prepare device config + hardened OpenSSH config.
    ${
      if siteJson != null then
        ''
          libreufi compile -f "${siteJson}" --device "${deviceName}" --out-dir compiled
          cp -r "compiled/${deviceName}/." rootfs/
          mv rootfs/config.json rootfs/etc/libreufi/config.json
          mv rootfs/policy.lock.json rootfs/etc/libreufi/policy.lock.json
        ''
      else
        ''
          cat > rootfs/etc/libreufi/config.json <<'EOF'
          ${defaultConfig}
          EOF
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
        ''
    }

    ${
      if stockFirmware != null then
        ''
          # 3a. De-unify stock BZ.8.9.6 standalone FIT or UBNT/OPEN container:
          #     extract kernel, fdt-a6a9/fdt-a6ae, and rootfs SquashFS; remove vendor userspace
          #     management/telemetry/remote-shell/Dropbear daemons while keeping ubnt_common.ko
          #     and ubnthal.ko (required symbol dependencies of qca_ssdk, qca_ol, umac, wifi_3_0).
          python3 - "${stockFirmware}" work "${defaultFdtNode}" <<'PY'
          import struct, sys
          from pathlib import Path

          fw = Path(sys.argv[1]).read_bytes()
          out = Path(sys.argv[2])
          req_fdt = sys.argv[3]

          def parse_fdt(blob):
              _, total, off_struct, off_strings, _, _, _, _, size_str, size_struct = struct.unpack(">10I", blob[:40])
              strings = blob[off_strings:off_strings+size_str]
              def gstr(o):
                  return strings[o:strings.find(b"\0", o)].decode(errors="replace")
              nodes, path, pos, end = {}, [], off_struct, off_struct + size_struct
              while pos < end:
                  tok = struct.unpack(">I", blob[pos:pos+4])[0]; pos += 4
                  if tok == 1:
                      nul = blob.find(b"\0", pos); path.append(blob[pos:nul].decode(errors="replace")); pos = (nul + 4) & ~3
                  elif tok == 2: path.pop()
                  elif tok == 3:
                      pl, no = struct.unpack(">II", blob[pos:pos+8]); pos += 8
                      nodes.setdefault("/".join(path), {})[gstr(no)] = blob[pos:pos+pl]; pos = (pos + pl + 3) & ~3
                  elif tok == 9: break
              return total, nodes

          # Extract u-boot PART if present in UBNT/OPEN container.
          ub_tag = fw.find(b"PARTu-boot\0")
          if ub_tag >= 0:
              dsz = struct.unpack(">I", fw[ub_tag+48:ub_tag+52])[0]
              (out / "u-boot.stock.elf").write_bytes(fw[ub_tag+56:ub_tag+56+dsz])

          # Locate FIT at offset 0 (standalone FIT) or inside container.
          found = None
          if fw[:4] == b"\xd0\x0d\xfe\xed":
              total, nodes = parse_fdt(fw)
              if f"/images/{req_fdt}" in nodes and "/images/kernel" in nodes and "/images/rootfs" in nodes:
                  found = (0, total, nodes)
          if found is None:
              off = 0
              while True:
                  idx = fw.find(b"\xd0\x0d\xfe\xed", off)
                  if idx < 0: break
                  off = idx + 4
                  try:
                      total, nodes = parse_fdt(fw[idx:])
                  except Exception:
                      continue
                  if f"/images/{req_fdt}" in nodes and "/images/kernel" in nodes and "/images/rootfs" in nodes:
                      found = (idx, total, nodes)
                      break
          assert found is not None, f"FIT with {req_fdt}/kernel/rootfs not found"
          fit_off, fit_total, nodes = found
          ext_base = fit_off + ((fit_total + 3) & ~3)

          targets = [("kernel", "kernel.bin"), ("rootfs", "rootfs.squashfs")]
          for fdt_name in ("fdt-a6a9", "fdt-a6ae"):
              if f"/images/{fdt_name}" in nodes:
                  targets.append((fdt_name, f"{fdt_name}.dtb"))
          for name, fname in targets:
              m = nodes[f"/images/{name}"]
              doff = struct.unpack(">I", m["data-offset"])[0]
              dsz = struct.unpack(">I", m["data-size"])[0]
              (out / fname).write_bytes(fw[ext_base+doff:ext_base+doff+dsz])
          PY

          if [ -f work/u-boot.stock.elf ]; then
            libreufi uboot-rekey --key-node key-udb_ipq53xx,key-uap_ipq53xx_512m --input work/u-boot.stock.elf --pubkey keys/udb_ipq53xx.pub.pem --output work/u-boot.rekeyed.elf > work/uboot-rekey-report.json
          fi

          rm -rf rootfs
          unsquashfs -no-xattrs -no-exit-code -f -d rootfs work/rootfs.squashfs
          mkdir -p rootfs/dev
          test -d rootfs/etc && test -d rootfs/usr
          if [ -f rootfs/usr/etc/rc.prepare_fs ]; then
            sed -i 's/(messages|/(messages|libreufi|/' rootfs/usr/etc/rc.prepare_fs
          fi
          if [ -f rootfs/usr/sbin/cfg80211tool ] && ! head -n 1 rootfs/usr/sbin/cfg80211tool | grep -q '^#!'; then
            sed -i '1i #!/bin/sh' rootfs/usr/sbin/cfg80211tool
            chmod 755 rootfs/usr/sbin/cfg80211tool
          fi

          # Remove vendor userspace management, cloud, remote-shell, telemetry, and Dropbear.
          # Keep ubnt_common.ko and ubnthal.ko (exported symbols required by qca_ssdk/qca_ol/umac/wifi_3_0).
          rm -f rootfs/usr/bin/mcad rootfs/usr/bin/udapi-bridge rootfs/usr/bin/udapi-server \
                rootfs/usr/bin/mca-cli rootfs/usr/bin/mca-cli-op rootfs/usr/bin/mca-ctrl \
                rootfs/usr/bin/mca-monitor rootfs/usr/bin/uplink-monitor rootfs/usr/bin/downlink-monitor \
                rootfs/usr/bin/element-adopt-monitor rootfs/usr/bin/mesh-monitor \
                rootfs/usr/bin/radius-da-dispatcher rootfs/usr/bin/redirector \
                rootfs/usr/bin/reset-handler rootfs/usr/bin/dbclient rootfs/usr/bin/dropbearkey \
                rootfs/usr/bin/ssh rootfs/usr/bin/scp rootfs/usr/sbin/ssh rootfs/usr/sbin/scp \
                rootfs/sbin/utermd rootfs/sbin/stahtd rootfs/sbin/wevent rootfs/sbin/wifimanserver \
                rootfs/sbin/dropbear rootfs/usr/sbin/dropbear rootfs/etc/init.d/dropbear \
                rootfs/etc/rc.d/*dropbear* \
                rootfs/etc/rc.d/S12ubnt_plugins rootfs/etc/rc.d/K10ubnt_plugins \
                rootfs/etc/rc.d/S85ubnt_cfgsave rootfs/etc/rc.d/K85ubnt_cfgsave \
                rootfs/etc/rc.d/S88udapi-server rootfs/etc/rc.d/K2udapi-server \
                rootfs/etc/rc.d/S89udapi-bridge rootfs/etc/rc.d/K1udapi-bridge \
                rootfs/lib/modules/*/telemetry_agent.ko
          for itab in rootfs/etc/inittab rootfs/usr/etc/inittab; do
            [ -f "$itab" ] && sed -i '/reset-handler/d' "$itab" || true
          done

          # Re-inject compiled libreUFI config artifacts.
          mkdir -p rootfs/usr/sbin rootfs/usr/libexec rootfs/usr/bin rootfs/etc/libreufi/state rootfs/etc/ssh/principals rootfs/etc/init.d rootfs/var/empty
          ${
            if siteJson != null then
              ''
                cp -r "compiled/${deviceName}/." rootfs/
                mv rootfs/config.json rootfs/etc/libreufi/config.json
                mv rootfs/policy.lock.json rootfs/etc/libreufi/policy.lock.json
              ''
            else
              ''
                cat > rootfs/etc/libreufi/config.json <<'EOF'
                ${defaultConfig}
                EOF
              ''
          }
          [ -f work/fdt-a6a9.dtb ] && cp work/fdt-a6a9.dtb fdt-a6a9.dtb || true
          [ -f work/fdt-a6ae.dtb ] && cp work/fdt-a6ae.dtb fdt-a6ae.dtb || true
          cp work/kernel.bin kernel.bin
        ''
      else
        ''
          # 3b. Standalone pure-source U7 FIT skeleton (compiles extracted fdt-a6a9 DTS + OpenSSH/libreufid SquashFS).
          dtc -I dts -O dtb -Wno-interrupt_map -Wno-unit_address_vs_reg -Wno-unique_unit_address -o "${defaultFdtNode}.dtb" "${dtsFile}"
          printf 'LIBREUFI-U7-KERNEL-PLACEHOLDER\n' > kernel.bin
        ''
    }

    # 4. Install stripped static OpenSSH 10.6p2 and stripped static libreufid.
    rm -f rootfs/usr/sbin/sshd rootfs/usr/libexec/sshd-session rootfs/usr/libexec/sshd-auth \
          rootfs/usr/libexec/sftp-server rootfs/usr/bin/ssh-keygen rootfs/usr/sbin/libreufid \
          rootfs/usr/bin/mca-cli-op
    cp "${opensshEmbedded}/usr/sbin/sshd" rootfs/usr/sbin/sshd
    cp "${opensshEmbedded}/usr/libexec/sshd-session" rootfs/usr/libexec/sshd-session
    cp "${opensshEmbedded}/usr/libexec/sshd-auth" rootfs/usr/libexec/sshd-auth
    cp "${opensshEmbedded}/usr/libexec/sftp-server" rootfs/usr/libexec/sftp-server
    cp "${opensshEmbedded}/usr/bin/ssh-keygen" rootfs/usr/bin/ssh-keygen
    cp "${libreufidStatic}/bin/libreufid" rootfs/usr/sbin/libreufid
    llvm-strip --strip-all rootfs/usr/sbin/sshd rootfs/usr/libexec/sshd-session rootfs/usr/libexec/sshd-auth rootfs/usr/libexec/sftp-server rootfs/usr/bin/ssh-keygen rootfs/usr/sbin/libreufid
    chmod 755 rootfs/usr/sbin/sshd rootfs/usr/sbin/libreufid rootfs/usr/libexec/sshd-session rootfs/usr/libexec/sshd-auth rootfs/usr/libexec/sftp-server rootfs/usr/bin/ssh-keygen
    chmod 755 rootfs/var/empty rootfs/etc rootfs/etc/ssh rootfs/etc/ssh/principals
    [ ! -f rootfs/etc/ssh/authorized_keys ] || chmod 600 rootfs/etc/ssh/authorized_keys
    ln -sf /usr/sbin/libreufid rootfs/usr/bin/mca-cli-op

    # Ensure root (line 1, UID 0) and sshd privsep user exist in both /etc and /usr/etc
    # because preinit 99_21_ubnt_ubntconf copies /usr/etc/{passwd,group} over /etc on every boot.
    mkdir -p rootfs/root
    chmod 700 rootfs/root
    for etcdir in rootfs/etc rootfs/usr/etc; do
      [ -d "$etcdir" ] || continue
      {
        echo 'root:x:0:0:root:/root:/bin/ash'
        if [ -f "$etcdir/passwd" ]; then
          grep -vE '^(root|sshd):' "$etcdir/passwd" || true
        fi
        echo 'sshd:x:22:22:sshd privilege separation:/var/empty:/bin/false'
      } > "$etcdir/passwd.libreufi"
      mv -f "$etcdir/passwd.libreufi" "$etcdir/passwd"
      chmod 644 "$etcdir/passwd"

      {
        if [ -f "$etcdir/group" ]; then
          cat "$etcdir/group"
        fi
      } > "$etcdir/group.libreufi"
      grep -q '^root:' "$etcdir/group.libreufi" || sed -i '1i root:x:0:' "$etcdir/group.libreufi"
      grep -q '^sshd:' "$etcdir/group.libreufi" || echo 'sshd:x:22:' >> "$etcdir/group.libreufi"
      mv -f "$etcdir/group.libreufi" "$etcdir/group"
      chmod 644 "$etcdir/group"
    done
    echo "libreufi-0.1.0" > rootfs/etc/libreufi/version
    basename "$out" > rootfs/etc/libreufi/build-id

    cat > rootfs/etc/init.d/libreufi-qsdk-init <<'EOF'
    #!/bin/sh /etc/rc.common
    START=49
    start() {
      mkdir -p /tmp/log /var/run /var/lock /var/empty /root /etc/ssh /etc/ssh/principals /etc/libreufi /etc/hostapd /var/run/hostapd /var/run/wpa_supplicant
      chmod 700 /root
      ip link set lo up 2>/dev/null || true

      if ! grep -q ' /tmp/log ' /proc/mounts; then
        [ -b /dev/mmcblk0p6 ] && mount -t ext4 /dev/mmcblk0p6 /tmp/log || true
      fi
      mkdir -p /tmp/log/.libreufi/state /tmp/log/.libreufi/ssh
      chmod 700 /tmp/log/.libreufi /tmp/log/.libreufi/state /tmp/log/.libreufi/ssh
      # Migrate legacy .librefi persistent state from pre-rename 0.1.0 builds losslessly.
      if [ -d /tmp/log/.librefi ] && [ ! -L /tmp/log/.librefi ]; then
        cp -a /tmp/log/.librefi/. /tmp/log/.libreufi/ 2>/dev/null || true
        rm -rf /tmp/log/.librefi /tmp/log/librefi
      fi
      if [ -d /tmp/log/libreufi ] && [ ! -L /tmp/log/libreufi ]; then
        cp -a /tmp/log/libreufi/. /tmp/log/.libreufi/ 2>/dev/null || true
        rm -rf /tmp/log/libreufi
      fi
      ln -sfn .libreufi /tmp/log/libreufi
      if [ -d /etc/libreufi/state ] && [ ! -L /etc/libreufi/state ]; then
        cp -a /etc/libreufi/state/. /tmp/log/.libreufi/state/ 2>/dev/null || true
        rm -rf /etc/libreufi/state
      fi
      ln -sfn /tmp/log/.libreufi/state /etc/libreufi/state

      if [ -s /tmp/log/.libreufi/ssh/ssh_host_ed25519_key ]; then
        cp -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
        [ -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key.pub ] && cp -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub || true
        chmod 600 /etc/ssh/ssh_host_ed25519_key
      else
        /usr/bin/ssh-keygen -q -t ed25519 -N "" -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key
        cp -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
        [ -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key.pub ] && cp -f /tmp/log/.libreufi/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ed25519_key.pub || true
        chmod 600 /etc/ssh/ssh_host_ed25519_key /tmp/log/.libreufi/ssh/ssh_host_ed25519_key
      fi

      # Bring up wired Ethernet, bridge, and DHCP before slow QSDK Wi-Fi module loading
      # so SSH and boot-guard confirm promptly even if Wi-Fi takes longer or errors.
      if [ -r /usr/etc/rc.d/rc.modules ] && [ -f /usr/etc/modules.d/10-ar724x-eth ]; then
        ( . /usr/etc/rc.d/rc.modules load 10-ar724x-eth ) >/dev/null 2>&1 || true
      fi

      if [ ! -d /sys/class/net/br0 ]; then
        brctl addbr br0
        echo 2048 > /sys/class/net/br0/bridge/hash_max 2>/dev/null || true
        echo 0 > /sys/class/net/br0/bridge/multicast_snooping 2>/dev/null || true
        HWMAC="$(sed -n 's/^eth0\.macaddr=//p' /proc/ubnthal/system.info 2>/dev/null | head -n 1)"
        [ -n "$HWMAC" ] && ip link set dev br0 address "$HWMAC" 2>/dev/null || true
        brctl setfd br0 1
        brctl stp br0 off
        echo 1 > /proc/sys/net/ipv4/conf/br0/arp_accept 2>/dev/null || true
      fi
      ip link set eth0 promisc on allmulticast on up 2>/dev/null || true
      [ -d /sys/class/net/br0/brif/eth0 ] || brctl addif br0 eth0 2>/dev/null || true
      [ -w /sys/class/net/br0/brif/eth0/uplink ] && echo 1 > /sys/class/net/br0/brif/eth0/uplink || true
      [ -w /sys/class/net/br0/brif/eth0/uplink_priority ] && echo 0 > /sys/class/net/br0/brif/eth0/uplink_priority || true
      ip link set br0 allmulticast on up 2>/dev/null || true

      HOSTNAME_CFG="$(sed -n 's/.*"device_name":[[:space:]]*"\([^"]*\)".*/\1/p' /etc/libreufi/config.json 2>/dev/null | head -n 1)"
      [ -n "$HOSTNAME_CFG" ] && echo "$HOSTNAME_CFG" > /proc/sys/kernel/hostname || true
      if ! pidof udhcpc >/dev/null 2>&1 && [ -x /sbin/udhcpc ] && [ -f /etc/udhcpc/udhcpc ]; then
        /sbin/udhcpc -i br0 -b -S -p /var/run/udhcpc.br0.pid -t 10 -T 1 -A 2 -V ubnt -s /etc/udhcpc/udhcpc -x "hostname:''${HOSTNAME_CFG:-libreufi}" >/dev/null 2>&1 &
      fi

      if [ -e /lib/firmware/qcn9224 ] && [ -r /usr/bin/unifi_util_funcs.sh ]; then
        INI_PATH="$( ( . /usr/bin/unifi_util_funcs.sh && get_fw_ini_cfg_path ) 2>/dev/null || true)"
        if [ -n "$INI_PATH" ] && [ -e "$INI_PATH" ]; then
          rm -rf /lib/firmware/qcn9224/fw_ini_cfg.bin
          ln -sf "$INI_PATH" /lib/firmware/qcn9224/fw_ini_cfg.bin
        fi
      fi

      if [ -r /usr/etc/rc.d/rc.modules ]; then
        for MOD in 33-qca-wifi 55-ath-11n; do
          [ -f "/usr/etc/modules.d/$MOD" ] && ( . /usr/etc/rc.d/rc.modules load "$MOD" ) >/dev/null 2>&1 || true
        done
        ( . /usr/etc/rc.d/rc.modules wifi-load ) >/dev/null 2>&1 || true
        for _i in $(seq 1 20); do
          [ -d /sys/class/net/wifi0 ] && [ -d /sys/class/net/wifi1 ] && [ -d /sys/class/net/wifi2 ] && break
          sleep 1
        done
        if [ -d /sys/class/net/wifi0 ] && [ ! -d /sys/class/net/pd99 ]; then
          wlanconfig pd99 create wlandev wifi0 wlanmode monitor -cfg80211 >/dev/null 2>&1 || true
          PHY0="$(cat /sys/class/net/wifi0/phy80211/name 2>/dev/null || true)"
          [ -n "$PHY0" ] && iw phy "$PHY0" interface add pd99 type monitor >/dev/null 2>&1 || true
        fi
        [ -f /usr/etc/rc.thermaltool ] && ( . /usr/etc/rc.thermaltool ) >/dev/null 2>&1 || true
        if [ -r /lib/update_smp_affinity.sh ]; then
          ( . /lib/update_smp_affinity.sh; for _w in wifi0 wifi1 wifi2; do [ -d "/sys/class/net/$_w" ] && enable_smp_affinity_wifi "$_w"; done ) >/dev/null 2>&1 || true
        fi
      fi

      pidof logd >/dev/null 2>&1 || /sbin/logd >/dev/null 2>&1 &
      SYSID="$(sed -n 's/^systemid=//p' /proc/ubnthal/system.info 2>/dev/null | head -n 1 | tr 'A-F' 'a-f')"
      if [ -x /usr/sbin/ubnt-fanctrl ] && [ -f "/usr/share/fanctrl/ubnt-fanctrl-$SYSID.conf" ]; then
        pidof ubnt-fanctrl >/dev/null 2>&1 || /usr/sbin/ubnt-fanctrl -c "/usr/share/fanctrl/ubnt-fanctrl-$SYSID.conf" >/dev/null 2>&1 &
      fi
      if [ -e /sys/class/ui_leds/led_pattern ]; then
        if grep -q '"led_enabled":[[:space:]]*false' /etc/libreufi/config.json 2>/dev/null; then
          printf '0' > /sys/class/ui_leds/led_pattern 2>/dev/null || true
        else
          [ -w /sys/class/ui_leds/led_brightness ] && printf '255\n' > /sys/class/ui_leds/led_brightness 2>/dev/null || true
          printf '1' > /sys/class/ui_leds/led_pattern 2>/dev/null || true
        fi
        [ -w /sys/class/ui_leds/led_tempo ] && printf '120' > /sys/class/ui_leds/led_tempo 2>/dev/null || true
      fi

      : > /var/run/peer_aps 2>/dev/null || true
      : > /var/run/peer_aps.lock 2>/dev/null || true
      if [ ! -e /var/run/hostapd/global ] && [ -x /usr/sbin/hostapd ]; then
        /usr/sbin/hostapd -s -g /var/run/hostapd/global -B -P /var/run/hostapd-global.pid >/dev/null 2>&1 || true
      fi
      if [ ! -e /var/run/wpa_supplicant/wpa_supplicantglobal ] && [ -x /usr/sbin/wpa_supplicant ]; then
        /usr/sbin/wpa_supplicant -s -g /var/run/wpa_supplicant/wpa_supplicantglobal -B -P /var/run/wpa_supplicant-global.pid >/dev/null 2>&1 || true
      fi
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufi-qsdk-init

    cat > rootfs/etc/init.d/sshd <<'EOF'
    #!/bin/sh /etc/rc.common
    START=50
    USE_PROCD=1
    start_service() {
      mkdir -p /var/empty /var/run /root /etc/ssh /etc/ssh/principals
      chown 0:0 /var/empty /root
      chmod 700 /root
      chmod 755 /var/empty /var/run /etc /etc/ssh /etc/ssh/principals
      if ! grep -q '^root:' /etc/passwd 2>/dev/null; then
        { echo 'root:x:0:0:root:/root:/bin/ash'; cat /etc/passwd 2>/dev/null || true; } > /etc/passwd.libreufi && mv -f /etc/passwd.libreufi /etc/passwd && chmod 644 /etc/passwd
      fi
      if ! grep -q '^sshd:' /etc/passwd 2>/dev/null; then
        echo 'sshd:x:22:22:sshd privilege separation:/var/empty:/bin/false' >> /etc/passwd
      fi
      if ! grep -q '^sshd:' /etc/group 2>/dev/null; then
        echo 'sshd:x:22:' >> /etc/group
      fi
      [ ! -f /etc/ssh/authorized_keys ] || chmod 600 /etc/ssh/authorized_keys
      [ -f /etc/ssh/ssh_host_ed25519_key ] || /usr/bin/ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
      procd_open_instance
      procd_set_param command /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
      procd_set_param respawn
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/sshd

    cat > rootfs/etc/init.d/libreufi-ntpd <<'EOF'
    #!/bin/sh /etc/rc.common
    START=55
    USE_PROCD=1
    start_service() {
      [ -x /usr/sbin/ntpd ] || return 0
      SERVERS="$(sed -n '/"ntp_servers"/,/]/p' /etc/libreufi/config.json 2>/dev/null | sed -n 's/^[[:space:]]*"\([^":]*\)"[,[:space:]]*$/\1/p' | grep -v 'ntp_servers' || true)"
      [ -n "$SERVERS" ] || SERVERS="0.pool.ntp.org 1.pool.ntp.org"
      GW_HEX="$(awk '$2 == "00000000" && $3 != "00000000" { print $3; exit }' /proc/net/route 2>/dev/null || true)"
      GW_IP=""
      if [ -n "$GW_HEX" ] && [ "''${#GW_HEX}" -eq 8 ]; then
        GW_IP="$(printf '%d.%d.%d.%d' "0x$(echo "$GW_HEX" | cut -c7-8)" "0x$(echo "$GW_HEX" | cut -c5-6)" "0x$(echo "$GW_HEX" | cut -c3-4)" "0x$(echo "$GW_HEX" | cut -c1-2)")"
      fi
      procd_open_instance
      procd_set_param command /usr/sbin/ntpd -n -N
      [ -n "$GW_IP" ] && procd_append_param command -p "$GW_IP"
      for srv in $SERVERS; do
        [ "$srv" = "$GW_IP" ] || procd_append_param command -p "$srv"
      done
      procd_set_param respawn
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufi-ntpd

    cat > rootfs/etc/init.d/libreufid <<'EOF'
    #!/bin/sh /etc/rc.common
    START=60
    USE_PROCD=1
    start_service() {
      procd_open_instance
      procd_set_param command /usr/sbin/libreufid daemon --state-dir /etc/libreufi/state --backend native --seed-config /etc/libreufi/config.json --discovery-bind 0.0.0.0:10001
      procd_set_param respawn
      procd_close_instance
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufid

    cat > rootfs/etc/init.d/libreufi-boot-guard <<'EOF'
    #!/bin/sh /etc/rc.common
    START=95
    start() {
      (
        BUILD_ID="$(cat /etc/libreufi/build-id 2>/dev/null || echo unknown)"
        STATE_DIR="/etc/libreufi/state"
        CONFIRMED="$STATE_DIR/boot-confirmed"
        FALLBACK_FILE="$STATE_DIR/stock-fallback-slot"
        if [ -f "$CONFIRMED" ] && [ "$(cat "$CONFIRMED" 2>/dev/null)" = "$BUILD_ID" ]; then
          exit 0
        fi
        NOW="$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)"
        DEADLINE=$(( NOW + 240 ))
        while [ "$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)" -lt "$DEADLINE" ]; do
          GW="$(awk '$2 == "00000000" && $3 != "00000000" { print $3; exit }' /proc/net/route 2>/dev/null || true)"
          if [ -n "$GW" ]; then
            O1="$(printf '%d' "0x$(echo "$GW" | cut -c7-8)")"
            O2="$(printf '%d' "0x$(echo "$GW" | cut -c5-6)")"
            O3="$(printf '%d' "0x$(echo "$GW" | cut -c3-4)")"
            O4="$(printf '%d' "0x$(echo "$GW" | cut -c1-2)")"
            IP_GW="$O1.$O2.$O3.$O4"
            if pidof sshd >/dev/null 2>&1 && ping -c 1 -W 2 "$IP_GW" >/dev/null 2>&1; then
              mkdir -p "$STATE_DIR"
              printf '%s\n' "$BUILD_ID" > "$CONFIRMED"
              sync
              exit 0
            fi
          fi
          sleep 5
        done
        SLOT="$(tr -d ' \r\n' < "$STATE_DIR/fallback-slot" 2>/dev/null || true)"
        if [ "$SLOT" != "0" ] && [ "$SLOT" != "1" ]; then
          SLOT="$(tr -d ' \r\n' < "$FALLBACK_FILE" 2>/dev/null || true)"
        fi
        if [ "$SLOT" != "0" ] && [ "$SLOT" != "1" ]; then
          case "$(cat /proc/cmdline 2>/dev/null)" in
            *ubntbootid=1*) SLOT=0 ;;
            *) SLOT=1 ;;
          esac
        fi
        mkdir -p /tmp/log/.libreufi
        echo "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo uptime) boot-guard reverting to stock slot $SLOT (build=$BUILD_ID)" >> /tmp/log/.libreufi/boot-guard-revert.log 2>/dev/null || true
        if command -v blockdev >/dev/null 2>&1; then
          for _bdev in /dev/mmcblk0 /dev/mmcblk0p4; do
            blockdev --setrw "$_bdev" 2>/dev/null || true
          done
        fi
        if [ "$SLOT" = "0" ]; then
          printf '\000\000\000\000\053\350\115\243' | dd of=/dev/mmcblk0p4 bs=8 count=1 conv=fsync
        else
          printf '\001\000\000\000\053\350\115\243' | dd of=/dev/mmcblk0p4 bs=8 count=1 conv=fsync
        fi
        sync
        reboot -f
      ) >/dev/null 2>&1 &
    }
    EOF
    chmod 755 rootfs/etc/init.d/libreufi-boot-guard

    mkdir -p rootfs/etc/rc.d
    ln -sf ../init.d/libreufi-qsdk-init rootfs/etc/rc.d/S49libreufi-qsdk-init
    ln -sf ../init.d/sshd rootfs/etc/rc.d/S50sshd
    ln -sf ../init.d/libreufi-ntpd rootfs/etc/rc.d/S55libreufi-ntpd
    ln -sf ../init.d/libreufid rootfs/etc/rc.d/S60libreufid
    ln -sf ../init.d/libreufi-boot-guard rootfs/etc/rc.d/S95libreufi-boot-guard

    # 5. Build SquashFS rootfs (xz compressed, matching IPQ53xx stock layout).
    mkdir -p rootfs/dev
    mksquashfs rootfs rootfs.squashfs -comp xz -noappend -all-root -p "dev d 755 0 0" -p "dev/console c 600 0 0 5 1"

    # 6. Build and RSA-2048 sign external-data FIT image using key-name-hint = "udb_ipq53xx".
    python3 - "${defaultConfigName}" "${model}" <<'PY'
    import sys
    from pathlib import Path

    default_cfg = sys.argv[1]
    model = sys.argv[2]
    khead = Path("kernel.bin").read_bytes()[:16]
    if khead.startswith(b"\x89LZO\x00\r\n\x1a\n"):
        kernel_comp = "lzo"
    elif khead.startswith(b"\x1f\x8b\x08"):
        kernel_comp = "gzip"
    elif khead.startswith(b"\x5d\x00\x00"):
        kernel_comp = "lzma"
    else:
        kernel_comp = "none"
    fdts = []
    for fdt_node, cfg_node, desc in [
        ("fdt-a6a9", "config-a6a9", "libreUFI U7-Pro-XG"),
        ("fdt-a6ae", "config-a6ae", "libreUFI U7-Pro-XGS"),
    ]:
        if Path(f"{fdt_node}.dtb").exists():
            fdts.append((fdt_node, cfg_node, desc))
    assert fdts, "no FDT DTBs found"

    fdt_blocks = []
    cfg_blocks = []
    for fdt_node, cfg_node, desc in fdts:
        fdt_blocks.append(f"""
        {fdt_node} {{
          description = "{desc} device tree";
          data = /incbin/("{fdt_node}.dtb");
          type = "flat_dt";
          arch = "arm";
          compression = "none";
          hash {{ algo = "sha1"; }};
          signature {{
            algo = "sha256,rsa2048";
            key-name-hint = "udb_ipq53xx";
          }};
        }};""")
        cfg_blocks.append(f"""
        {cfg_node} {{
          description = "{desc}";
          kernel = "kernel";
          fdt = "{fdt_node}";
          loadables = "rootfs";
          signature {{
            algo = "sha256,rsa2048";
            key-name-hint = "udb_ipq53xx";
            sign-images = "fdt", "kernel", "loadables";
          }};
        }};""")

    its = f"""/dts-v1/;

    / {{
      description = "libreUFI IPQ53xx {model} FIT image";
      #address-cells = <1>;

      images {{
        kernel {{
          description = "libreUFI Linux kernel";
          data = /incbin/("kernel.bin");
          type = "kernel";
          arch = "arm";
          os = "linux";
          compression = "{kernel_comp}";
          load = <0x40008000>;
          entry = <0x40008000>;
          hash {{ algo = "sha1"; }};
          signature {{
            algo = "sha256,rsa2048";
            key-name-hint = "udb_ipq53xx";
          }};
        }};
    {"".join(fdt_blocks)}
        rootfs {{
          description = "libreUFI rootfs (OpenSSH 10.6p2 + libreufid)";
          data = /incbin/("rootfs.squashfs");
          type = "filesystem";
          arch = "arm";
          compression = "none";
          hash {{ algo = "sha256"; }};
          signature {{
            algo = "sha256,rsa2048";
            key-name-hint = "udb_ipq53xx";
          }};
        }};
      }};

      configurations {{
        default = "{default_cfg}";
    {"".join(cfg_blocks)}
      }};
    }};
    """
    Path("image.its").write_text(its)
    PY

    # Minimal control DTB for mkimage public key injection and fit_check_sign verification.
    cat > verify.dts <<'EOF'
    /dts-v1/;
    / { };
    EOF
    dtc -I dts -O dtb -o verify.dtb verify.dts

    mkimage -E -B 0x1000 -f image.its -k keys -K verify.dtb -r kernel0.fit
    rm -f keys/udb_ipq53xx.key

    size_bytes="$(stat -c %s kernel0.fit)"
    echo "kernel0.fit size: $size_bytes bytes (limit ${toString maxSlotBytes})"
    if [ "$size_bytes" -gt "${toString maxSlotBytes}" ]; then
      echo "ERROR: kernel0.fit exceeds 128 MiB eMMC slot" >&2
      exit 1
    fi

    runHook postBuild
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    fit_check_sign -f kernel0.fit -k verify.dtb
    python3 - kernel0.fit kernel.bin <<'PY'
    import struct, subprocess, sys
    from pathlib import Path

    fit = Path(sys.argv[1]).read_bytes()
    kbin = Path(sys.argv[2]).read_bytes()
    assert fit[:4] == b"\xd0\x0d\xfe\xed", "missing FIT magic"
    tsize = struct.unpack(">I", fit[4:8])[0]
    ext_base = (tsize + 3) & ~3
    dts = subprocess.check_output(["dtc", "-I", "dtb", "-O", "dts", "-"], input=fit[:tsize], stderr=subprocess.DEVNULL).decode()

    if kbin.startswith(b"\x89LZO\x00\r\n\x1a\n"):
        assert 'compression = "lzo";' in dts, 'LZO kernel must declare compression = "lzo"'
        dec = subprocess.check_output(["lzop", "-dc", sys.argv[2]])
        assert len(dec) > 4 * 1024 * 1024 and not dec.startswith(b"\x89LZO"), "LZO kernel failed decompression sanity check"

    # Verify ubnt-fitsplit 512B sector alignment and do_bootubnt hsqs SquashFS check on /images/rootfs.
    _, _, off_struct, off_strings, _, _, _, _, size_str, size_struct = struct.unpack(">10I", fit[:40])
    strings = fit[off_strings:off_strings+size_str]
    def gstr(o):
        return strings[o:strings.find(b"\0", o)].decode(errors="replace")
    nodes, path, pos, end = {}, [], off_struct, off_struct + size_struct
    while pos < end:
        tok = struct.unpack(">I", fit[pos:pos+4])[0]; pos += 4
        if tok == 1:
            nul = fit.find(b"\0", pos); path.append(fit[pos:nul].decode(errors="replace")); pos = (nul + 4) & ~3
        elif tok == 2:
            path.pop()
        elif tok == 3:
            pl, no = struct.unpack(">II", fit[pos:pos+8]); pos += 8
            nodes.setdefault("/".join(path), {})[gstr(no)] = fit[pos:pos+pl]; pos = (pos + pl + 3) & ~3
        elif tok == 9:
            break
    rfs = nodes["/images/rootfs"]
    r_off = struct.unpack(">I", rfs["data-offset"])[0]
    r_sz = struct.unpack(">I", rfs["data-size"])[0]
    r_pos = ext_base + r_off
    assert r_pos % 512 == 0, f"ubnt-fitsplit requires 512B-aligned rootfs data-position (got {r_pos})"
    assert r_pos + r_sz <= len(fit), "rootfs extends past FIT end"
    assert fit[r_pos:r_pos+4] == b"hsqs", f"rootfs at {hex(r_pos)} lacks hsqs SquashFS magic"
    PY
    unsquashfs -ll rootfs.squashfs | grep -q 'dev/console'
    test -x rootfs/usr/sbin/sshd
    test -x rootfs/usr/libexec/sshd-session
    test -x rootfs/usr/libexec/sshd-auth
    test -x rootfs/usr/sbin/libreufid
    test -x rootfs/etc/init.d/libreufi-ntpd
    test -L rootfs/etc/rc.d/S55libreufi-ntpd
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
    ! grep -q 'allmulti ' rootfs/etc/init.d/libreufi-qsdk-init
    grep -q 'allmulticast on up' rootfs/etc/init.d/libreufi-qsdk-init
    head -n 1 rootfs/etc/passwd | grep -q '^root:x:0:0:'
    grep -q '^sshd:x:22:22:' rootfs/etc/passwd
    grep -q '^sshd:x:22:' rootfs/etc/group
    ${lib.optionalString (stockFirmware != null) ''
      test ! -e rootfs/usr/bin/mcad && test ! -e rootfs/sbin/utermd && test ! -e rootfs/usr/bin/udapi-bridge && test ! -e rootfs/etc/rc.d/S12ubnt_plugins
      head -n 1 rootfs/usr/etc/passwd | grep -q '^root:x:0:0:'
      grep -q '^sshd:x:22:22:' rootfs/usr/etc/passwd
      grep -q '^sshd:x:22:' rootfs/usr/etc/group
      grep -q 'messages|libreufi|' rootfs/usr/etc/rc.prepare_fs
      head -n 1 rootfs/usr/sbin/cfg80211tool | grep -q '^#!/bin/sh'
      ! grep -q 'reset-handler' rootfs/usr/etc/inittab
      test ! -L rootfs/usr/bin/reset-handler
    ''}
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out"
    cp kernel0.fit "$out/kernel0.fit"
    cp rootfs.squashfs "$out/rootfs.squashfs"
    cp verify.dtb "$out/verify.dtb"
    cp keys/udb_ipq53xx.pub.pem "$out/udb_ipq53xx.pub.pem"
    cp rootfs/usr/sbin/libreufid "$out/libreufid"
    cp rootfs/etc/libreufi/config.json "$out/config.json"
    [ -f work/u-boot.rekeyed.elf ] && cp work/u-boot.rekeyed.elf "$out/u-boot.rekeyed.elf" || true
    [ -f work/uboot-rekey-report.json ] && cp work/uboot-rekey-report.json "$out/uboot-rekey-report.json" || true
    sha256sum "$out/kernel0.fit" "$out/rootfs.squashfs" "$out/udb_ipq53xx.pub.pem" "$out/libreufid" "$out/config.json" > "$out/SHA256SUMS"
    runHook postInstall
  '';
}

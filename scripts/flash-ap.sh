#!/usr/bin/env bash
set -euo pipefail

# Guarded libreUFI installer and backup helper using official device SSH access.
# Default mode (without --execute) runs preflight verification and off-device backups only.

usage() {
  cat <<'EOF'
usage: flash-ap.sh --model <slug> --bundle <nix-result-dir> --host <device-ip> [options]

Required:
  --model <slug>        Target model slug (u6-plus, u6-lr-v2, u6-pro, uap-ac-mesh-pro, u7-pro-xg, u7-pro-xgs)
  --bundle <dir>        Nix build output directory containing SHA256SUMS and image
  --host <ip-or-host>   Device address reachable over official SSH

Options:
  --user <user>         SSH user (default: root)
  --port <port>         SSH port (default: 22)
  --backup-dir <dir>    Local directory for mandatory off-device backups (default: ./backups)
  --interactive-ssh     Allow interactive password SSH with ControlMaster multiplexing
  --uboot-image <file>  Optional unlocked U-Boot MBN ELF for u6-pro when stock 8.9.6+ U-Boot ignores u-boot-env
  --stock-slot0-image <file>  Optional 8.x U6-Pro 0:HLOS FIT or UBNT/OPEN container to update Slot 0 before flashing Slot 1
  --switch-slot <prev|0|1|stock|libreufi>  Flip dual-boot slot (u7-pro-xg / u7-pro-xgs) and reboot without reflashing
  --sync-backup-slot    Copy active confirmed libreUFI FIT into inactive slot without rebooting
  --restore-stock <file>  Flash official stock FIT/container to inactive slot (or Slot 0), verify, and reboot into stock
  --no-switch           With --restore-stock, write and verify stock FIT in inactive slot without flipping bootsel or rebooting
  --force-unconfirmed   Allow U7 A/B upgrade even if active build has not written boot-confirmed yet
  --execute             Perform the guarded flash after preflight and backup succeed
  -h, --help            Show this help message
EOF
}

MODEL=""
BUNDLE_DIR=""
HOST=""
SSH_USER="root"
SSH_PORT="22"
BACKUP_ROOT="./backups"
INTERACTIVE_SSH="false"
UBOOT_IMAGE=""
STOCK_SLOT0_IMAGE=""
SWITCH_SLOT=""
SYNC_BACKUP_SLOT="false"
RESTORE_STOCK=""
NO_SWITCH="false"
FORCE_UNCONFIRMED="false"
EXECUTE="false"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --model) MODEL="${2:-}"; shift 2 ;;
    --bundle) BUNDLE_DIR="${2:-}"; shift 2 ;;
    --host) HOST="${2:-}"; shift 2 ;;
    --user) SSH_USER="${2:-}"; shift 2 ;;
    --port) SSH_PORT="${2:-}"; shift 2 ;;
    --backup-dir) BACKUP_ROOT="${2:-}"; shift 2 ;;
    --interactive-ssh) INTERACTIVE_SSH="true"; shift ;;
    --uboot-image) UBOOT_IMAGE="${2:-}"; shift 2 ;;
    --stock-slot0-image) STOCK_SLOT0_IMAGE="${2:-}"; shift 2 ;;
    --switch-slot) SWITCH_SLOT="${2:-}"; shift 2 ;;
    --sync-backup-slot) SYNC_BACKUP_SLOT="true"; shift ;;
    --restore-stock) RESTORE_STOCK="${2:-}"; shift 2 ;;
    --no-switch) NO_SWITCH="true"; shift ;;
    --force-unconfirmed) FORCE_UNCONFIRMED="true"; shift ;;
    --execute) EXECUTE="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$MODEL" ] || [ -z "$BUNDLE_DIR" ] || [ -z "$HOST" ]; then
  echo "error: --model, --bundle, and --host are required" >&2
  usage >&2
  exit 2
fi

BUNDLE_DIR="${BUNDLE_DIR%/}"
SHA_FILE="$BUNDLE_DIR/SHA256SUMS"
if [ ! -s "$SHA_FILE" ]; then
  echo "error: missing or empty $SHA_FILE" >&2
  exit 1
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_size() {
  python3 -c 'import os, sys; print(os.path.getsize(sys.argv[1]))' "$1"
}

verify_bundle_sha() {
  local img_path="$1"
  local img_name
  img_name="$(basename "$img_path")"
  local expected
  expected="$(grep -E "[[:space:]].*${img_name}\$" "$SHA_FILE" | head -n 1 | awk '{print $1}' || true)"
  if [ -z "$expected" ]; then
    echo "error: no SHA256SUMS entry found for $img_name in $SHA_FILE" >&2
    exit 1
  fi
  local actual
  actual="$(sha256_file "$img_path")"
  if [ "$actual" != "$expected" ]; then
    echo "error: SHA-256 mismatch for $img_name (expected $expected, got $actual)" >&2
    exit 1
  fi
  printf '%s' "$actual"
}

case "$MODEL" in
  u6-plus|uapl6)
    TRACK="openwrt-sysupgrade"
    MAX_BYTES=32374784
    IMAGE_PATH="$BUNDLE_DIR/libreufi-u6-plus-sysupgrade.bin"
    EXPECT_BOARD="unifi-6-plus"
    EXPECT_SYSID="a642"
    ;;
  u6-lr-v2|u6-lr|ualr6v2)
    TRACK="openwrt-sysupgrade"
    MAX_BYTES=32374784
    IMAGE_PATH="$BUNDLE_DIR/libreufi-u6-lr-v2-sysupgrade.bin"
    EXPECT_BOARD="unifi-6-lr-v2"
    EXPECT_SYSID="a620"
    ;;
  u6-pro|uap6mp)
    TRACK="openwrt-ipq50xx-emmc"
    MAX_BYTES=67108864
    IMAGE_PATH="$BUNDLE_DIR/libreufi-u6-pro-sysupgrade.bin"
    EXPECT_BOARD="unifi-6-pro"
    EXPECT_SYSID="a650"
    ;;
  uap-ac-mesh-pro|u7mp|unifiac-mesh-pro)
    TRACK="openwrt-ath79-nor"
    MAX_BYTES=15204352
    IMAGE_PATH="$BUNDLE_DIR/libreufi-uap-ac-mesh-pro-sysupgrade.bin"
    EXPECT_BOARD="unifiac-mesh-pro"
    EXPECT_SYSID="e567"
    ;;
  u7-pro-xg|u7proxg|uapa6a9)
    TRACK="vendor-fit-deunified"
    MAX_BYTES=134217728
    IMAGE_PATH="$BUNDLE_DIR/kernel0.fit"
    EXPECT_BOARD="a6a9"
    EXPECT_SYSID="a6a9"
    ;;
  u7-pro-xgs|u7proxgs|u7proxgb|uapa6ae)
    TRACK="vendor-fit-deunified"
    MAX_BYTES=134217728
    IMAGE_PATH="$BUNDLE_DIR/kernel0.fit"
    EXPECT_BOARD="a6ae"
    EXPECT_SYSID="a6ae"
    ;;
  *)
    echo "error: unsupported model '$MODEL' (supported: u6-plus, u6-lr-v2, u6-pro, uap-ac-mesh-pro, u7-pro-xg, u7-pro-xgs)" >&2
    exit 1
    ;;
esac

if [ ! -s "$IMAGE_PATH" ]; then
  echo "error: missing or empty image $IMAGE_PATH" >&2
  exit 1
fi

IMG_SIZE="$(file_size "$IMAGE_PATH")"
if [ "$IMG_SIZE" -gt "$MAX_BYTES" ]; then
  echo "error: image size ($IMG_SIZE bytes) exceeds slot limit ($MAX_BYTES bytes)" >&2
  exit 1
fi

LOCAL_SHA="$(verify_bundle_sha "$IMAGE_PATH")"
echo "Verified local bundle: $IMAGE_PATH ($IMG_SIZE bytes, sha256=$LOCAL_SHA)"

if [ "$TRACK" = "vendor-fit-deunified" ]; then
  python3 - "$IMAGE_PATH" <<'PY'
import struct, sys
from pathlib import Path

fit = Path(sys.argv[1]).read_bytes()
if fit[:4] != b"\xd0\x0d\xfe\xed":
    raise SystemExit("error: FIT image missing d00dfeed magic")
_, tsize, off_struct, off_strings, _, _, _, _, size_str, size_struct = struct.unpack(">10I", fit[:40])
ext_base = (tsize + 3) & ~3
strings = fit[off_strings:off_strings + size_str]
def gstr(o):
    return strings[o:strings.find(b"\0", o)].decode(errors="replace")
nodes, path, pos, end = {}, [], off_struct, off_struct + size_struct
while pos < end:
    tok = struct.unpack(">I", fit[pos:pos + 4])[0]; pos += 4
    if tok == 1:
        nul = fit.find(b"\0", pos); path.append(fit[pos:nul].decode(errors="replace")); pos = (nul + 4) & ~3
    elif tok == 2:
        path.pop()
    elif tok == 3:
        pl, no = struct.unpack(">II", fit[pos:pos + 8]); pos += 8
        nodes.setdefault("/".join(path), {})[gstr(no)] = fit[pos:pos + pl]; pos = (pos + pl + 3) & ~3
    elif tok == 9:
        break

kern = nodes.get("/images/kernel")
if not kern:
    raise SystemExit("error: FIT missing /images/kernel node")
k_off = struct.unpack(">I", kern["data-offset"])[0]
k_comp = kern.get("compression", b"none\x00").decode(errors="replace").rstrip("\x00")
k_head = fit[ext_base + k_off : ext_base + k_off + 16]
if k_head.startswith(b"\x89LZO\x00\r\n\x1a\n") and k_comp != "lzo":
    raise SystemExit(f"error: FIT kernel starts with LZO magic but declares compression='{k_comp}' (expected 'lzo')")
if k_head.startswith(b"\x1f\x8b\x08") and k_comp != "gzip":
    raise SystemExit(f"error: FIT kernel starts with gzip magic but declares compression='{k_comp}' (expected 'gzip')")
if k_head.startswith(b"\x5d\x00\x00") and k_comp != "lzma":
    raise SystemExit(f"error: FIT kernel starts with LZMA magic but declares compression='{k_comp}' (expected 'lzma')")

rfs = nodes.get("/images/rootfs")
if not rfs:
    raise SystemExit("error: FIT missing /images/rootfs node")
r_off = struct.unpack(">I", rfs["data-offset"])[0]
r_sz = struct.unpack(">I", rfs["data-size"])[0]
r_pos = ext_base + r_off
if r_pos % 512 != 0:
    raise SystemExit(f"error: FIT rootfs offset {r_pos} is not 512-byte sector aligned")
if r_pos + r_sz > len(fit):
    raise SystemExit("error: FIT rootfs extends past end of image")
if fit[r_pos:r_pos + 4] != b"hsqs":
    raise SystemExit(f"error: FIT rootfs at {hex(r_pos)} lacks hsqs SquashFS magic")
print(f"Verified FIT payload headers (kernel compression={k_comp}, rootfs offset={hex(r_pos)} hsqs)")
PY
fi

UBOOT_IMG_SIZE="0"
UBOOT_IMG_SHA=""
if [ -n "$UBOOT_IMAGE" ]; then
  if [ "$TRACK" != "openwrt-ipq50xx-emmc" ]; then
    echo "error: --uboot-image is only supported for openwrt-ipq50xx-emmc targets" >&2
    exit 1
  fi
  if [ ! -s "$UBOOT_IMAGE" ]; then
    echo "error: missing or empty --uboot-image '$UBOOT_IMAGE'" >&2
    exit 1
  fi
  UBOOT_IMG_SIZE="$(file_size "$UBOOT_IMAGE")"
  if [ "$UBOOT_IMG_SIZE" -lt 262144 ] || [ "$UBOOT_IMG_SIZE" -gt 655360 ]; then
    echo "error: --uboot-image size ($UBOOT_IMG_SIZE bytes) out of expected range (262144..655360)" >&2
    exit 1
  fi
  if ! python3 -c '
import sys
d = open(sys.argv[1], "rb").read()
if d[:4] != b"\x7fELF" or b"bootcmd_real\x00" not in d or b"bootubnt\x00" not in d:
    sys.exit(1)
' "$UBOOT_IMAGE"; then
    echo "error: --uboot-image must be an ELF image containing bootcmd_real and bootubnt" >&2
    exit 1
  fi
  UBOOT_IMG_SHA="$(sha256_file "$UBOOT_IMAGE")"
  echo "Verified unlocked U-Boot image: $UBOOT_IMAGE ($UBOOT_IMG_SIZE bytes, sha256=$UBOOT_IMG_SHA)"
fi

WORK_TMP="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

STOCK_SLOT0_FIT=""
STOCK_SLOT0_SIZE="0"
STOCK_SLOT0_SHA=""
if [ -n "$STOCK_SLOT0_IMAGE" ]; then
  if [ "$TRACK" != "openwrt-ipq50xx-emmc" ]; then
    echo "error: --stock-slot0-image is only supported for openwrt-ipq50xx-emmc targets" >&2
    exit 1
  fi
  if [ ! -s "$STOCK_SLOT0_IMAGE" ]; then
    echo "error: missing or empty --stock-slot0-image '$STOCK_SLOT0_IMAGE'" >&2
    exit 1
  fi
  STOCK_SLOT0_FIT="$WORK_TMP/stock-slot0.fit"
  python3 - "$STOCK_SLOT0_IMAGE" "$STOCK_SLOT0_FIT" "$MAX_BYTES" <<'PY'
import struct, sys
from pathlib import Path

src = Path(sys.argv[1]).read_bytes()
dst = Path(sys.argv[2])
max_bytes = int(sys.argv[3])

def is_legacy_fit(blob: bytes) -> bool:
    head = blob[:65536]
    return b"Ubiquiti Linux 6." in head or b"Linux-4.4" in head

if src[:4] == b"\xd0\x0d\xfe\xed":
    fit = src
elif src.startswith(b"UBNT") or src.startswith(b"OPEN"):
    off = None
    for i in range(4, min(len(src) - 64, 4096)):
        if src[i:i+4] in (b"PART", b"EMMC"):
            name = src[i+4:i+36].split(b"\x00", 1)[0]
            if name and all(32 <= b < 127 for b in name):
                dsz = struct.unpack(">I", src[i+48:i+52])[0]
                if dsz > 0 and i + 56 + dsz <= len(src):
                    off = i
                    break
    if off is None:
        raise SystemExit("error: could not locate PART/EMMC chunks in --stock-slot0-image")
    fit = None
    while off + 56 <= len(src):
        tag = src[off:off+4]
        if tag in (b"END.", b"ENDS") or tag not in (b"PART", b"EMMC"):
            break
        name = src[off+4:off+36].split(b"\x00", 1)[0].decode("ascii", "replace")
        dsz = struct.unpack(">I", src[off+48:off+52])[0]
        payload = src[off+56:off+56+dsz]
        if name in ("kernel0", "0:HLOS"):
            fit = payload
            break
        off += 56 + dsz + 8
    if fit is None:
        raise SystemExit("error: UBNT/OPEN container lacks kernel0/0:HLOS chunk")
else:
    raise SystemExit("error: --stock-slot0-image must be a standalone FIT or UBNT/OPEN container")

if fit[:4] != b"\xd0\x0d\xfe\xed":
    raise SystemExit(f"error: extracted Slot 0 image does not start with FIT magic d00dfeed (got {fit[:4].hex()})")
if len(fit) > max_bytes:
    raise SystemExit(f"error: extracted Slot 0 image ({len(fit)} B) exceeds slot limit ({max_bytes} B)")
if is_legacy_fit(fit):
    raise SystemExit("error: refusing legacy 6.x/Linux-4.4 image as Slot 0 fallback")
dst.write_bytes(fit)
PY
  STOCK_SLOT0_SIZE="$(file_size "$STOCK_SLOT0_FIT")"
  STOCK_SLOT0_SHA="$(sha256_file "$STOCK_SLOT0_FIT")"
  echo "Verified stock Slot 0 FIT: $STOCK_SLOT0_FIT ($STOCK_SLOT0_SIZE bytes, sha256=$STOCK_SLOT0_SHA)"
fi

if [ "$INTERACTIVE_SSH" = "true" ]; then
  SSH_CTL="$WORK_TMP/ssh-ctl"
  SSH_OPTS=(-o ConnectTimeout=5 -o ControlMaster=auto -o ControlPersist=120s -o "ControlPath=$SSH_CTL" -p "$SSH_PORT")
  SCP_OPTS=(-o ConnectTimeout=5 -o ControlMaster=auto -o ControlPersist=120s -o "ControlPath=$SSH_CTL" -P "$SSH_PORT")
else
  SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -p "$SSH_PORT")
  SCP_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -P "$SSH_PORT")
fi
TARGET="${SSH_USER}@${HOST}"

# 1. Read-only target identification over official SSH.
PROBE="$(ssh "${SSH_OPTS[@]}" "$TARGET" '
  echo "CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)"
  echo "BOARD=$(cat /tmp/sysinfo/board_name 2>/dev/null || true)"
  echo "SYSID=$(grep -E "^systemid=" /proc/ubnthal/system.info 2>/dev/null | cut -d= -f2 || true)"
  echo "DT_MODEL=$(tr "\0" " " < /proc/device-tree/model 2>/dev/null || true)"
  echo "ETC_VERSION=$(cat /etc/version 2>/dev/null || true)"
  echo "UNAME_R=$(uname -r 2>/dev/null || true)"
  echo "IS_LIBREUFI=$( (test -s /etc/libreufi/version || test -s /etc/librefi/version) && echo yes || echo no)"
  echo "HAS_SYSUPGRADE=$(command -v sysupgrade >/dev/null 2>&1 && echo yes || echo no)"
')"

CMDLINE="$(printf '%s\n' "$PROBE" | sed -n 's/^CMDLINE=//p' | head -n 1)"
BOARD="$(printf '%s\n' "$PROBE" | sed -n 's/^BOARD=//p' | head -n 1)"
SYSID="$(printf '%s\n' "$PROBE" | sed -n 's/^SYSID=//p' | head -n 1 | tr 'A-F' 'a-f')"
DT_MODEL="$(printf '%s\n' "$PROBE" | sed -n 's/^DT_MODEL=//p' | head -n 1)"
ETC_VERSION="$(printf '%s\n' "$PROBE" | sed -n 's/^ETC_VERSION=//p' | head -n 1)"
UNAME_R="$(printf '%s\n' "$PROBE" | sed -n 's/^UNAME_R=//p' | head -n 1)"
IS_LIBREUFI="$(printf '%s\n' "$PROBE" | sed -n 's/^IS_LIBREUFI=//p' | head -n 1)"
HAS_SYSUPGRADE="$(printf '%s\n' "$PROBE" | sed -n 's/^HAS_SYSUPGRADE=//p' | head -n 1)"

echo "Target info: board='$BOARD' sysid='$SYSID' dt='$DT_MODEL'"

MATCHED="false"
if [ -n "$SYSID" ] && echo "$SYSID" | grep -qi "$EXPECT_SYSID"; then
  MATCHED="true"
elif [ -n "$BOARD" ] && echo "$BOARD" | grep -qi "$EXPECT_BOARD"; then
  MATCHED="true"
elif [ -n "$DT_MODEL" ] && echo "$DT_MODEL" | grep -qi "$EXPECT_BOARD"; then
  MATCHED="true"
fi

if [ "$MATCHED" != "true" ]; then
  echo "error: target device does not match model '$MODEL' (expected '$EXPECT_BOARD' or '$EXPECT_SYSID')" >&2
  exit 1
fi

# 2. Mandatory off-device backup of calibration and bootloader partitions.
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="${BACKUP_ROOT%/}/${MODEL}-${TS}"
mkdir -p "$BACKUP_DIR"

echo "Backing up calibration and bootloader partitions to $BACKUP_DIR..."
ssh "${SSH_OPTS[@]}" "$TARGET" '
  find_part() {
    for pat in "$@"; do
      if [ -r /proc/mtd ]; then
        m="$(awk -F: -v p="\"$pat\"" "tolower(\$0) ~ tolower(p) {gsub(/ /,\"\",\$1); print \"/dev/\"\$1; exit}" /proc/mtd)"
        if [ -n "$m" ] && [ -e "$m" ]; then echo "$m"; return 0; fi
      fi
      for u in /sys/class/block/*/uevent; do
        [ -r "$u" ] || continue
        if grep -qiE "^PARTNAME=${pat}\$" "$u"; then
          dev="/dev/$(basename "$(dirname "$u")")"
          if [ -e "$dev" ]; then echo "$dev"; return 0; fi
        fi
      done
      if command -v sfdisk >/dev/null 2>&1 && [ -b /dev/mmcblk0 ]; then
        dev="$(sfdisk -d /dev/mmcblk0 2>/dev/null | awk -v p="$pat" '\''
          /^\/dev\/mmcblk0p[0-9]+[[:space:]]*:/ {
            d = $1
            if (index(tolower($0), "name=\"" tolower(p) "\"") > 0) {
              print d
              exit
            }
          }
        '\'')"
        if [ -n "$dev" ] && [ -e "$dev" ]; then echo "$dev"; return 0; fi
      fi
    done
    return 1
  }
  echo "EEPROM=$(find_part EEPROM Factory art || true)"
  echo "ART=$(find_part "0:ART" ART art || true)"
  echo "UBOOT=$(find_part u-boot "0:APPSBL" uboot || true)"
  echo "UBOOT_ENV=$(find_part u-boot-env "0:APPSBLENV" || true)"
  echo "BS=$(find_part bs bootsel || true)"
' > "$BACKUP_DIR/partitions.txt"

EEPROM_DEV="$(sed -n 's/^EEPROM=//p' "$BACKUP_DIR/partitions.txt" | head -n 1)"
ART_DEV="$(sed -n 's/^ART=//p' "$BACKUP_DIR/partitions.txt" | head -n 1)"
UBOOT_DEV="$(sed -n 's/^UBOOT=//p' "$BACKUP_DIR/partitions.txt" | head -n 1)"
UBOOT_ENV_DEV="$(sed -n 's/^UBOOT_ENV=//p' "$BACKUP_DIR/partitions.txt" | head -n 1)"
BS_DEV="$(sed -n 's/^BS=//p' "$BACKUP_DIR/partitions.txt" | head -n 1)"

if [ -n "$EEPROM_DEV" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat '$EEPROM_DEV'" > "$BACKUP_DIR/eeprom.bin"
  test -s "$BACKUP_DIR/eeprom.bin"
fi
if [ -n "$ART_DEV" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat '$ART_DEV'" > "$BACKUP_DIR/art.bin"
  test -s "$BACKUP_DIR/art.bin"
fi
if [ -n "$UBOOT_DEV" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat '$UBOOT_DEV'" > "$BACKUP_DIR/uboot.bin"
  test -s "$BACKUP_DIR/uboot.bin"
fi
if [ -n "$UBOOT_ENV_DEV" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat '$UBOOT_ENV_DEV'" > "$BACKUP_DIR/uboot-env.bin"
  test -s "$BACKUP_DIR/uboot-env.bin"
fi
if [ -n "$BS_DEV" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat '$BS_DEV'" > "$BACKUP_DIR/bs.bin"
  test -s "$BACKUP_DIR/bs.bin"
fi
if ssh "${SSH_OPTS[@]}" "$TARGET" "test -s /etc/persistent/cfg/mgmt" 2>/dev/null; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat /etc/persistent/cfg/mgmt" > "$BACKUP_DIR/mgmt.cfg"
  chmod 600 "$BACKUP_DIR/mgmt.cfg"
fi
if ssh "${SSH_OPTS[@]}" "$TARGET" "test -s /tmp/log/.libreufi/state/uboot.stock.bin || test -s /tmp/log/libreufi/state/uboot.stock.bin || test -s /tmp/log/.librefi/state/uboot.stock.bin" 2>/dev/null; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "if [ -s /tmp/log/.libreufi/state/uboot.stock.bin ]; then cat /tmp/log/.libreufi/state/uboot.stock.bin; elif [ -s /tmp/log/libreufi/state/uboot.stock.bin ]; then cat /tmp/log/libreufi/state/uboot.stock.bin; else cat /tmp/log/.librefi/state/uboot.stock.bin; fi" > "$BACKUP_DIR/uboot.stock.bin"
  chmod 600 "$BACKUP_DIR/uboot.stock.bin"
fi

if [ ! -s "$BACKUP_DIR/eeprom.bin" ] && [ ! -s "$BACKUP_DIR/art.bin" ] && [ ! -s "$BACKUP_DIR/uboot.bin" ]; then
  echo "error: failed to back up calibration or u-boot partition off-device; aborting" >&2
  exit 1
fi

(
  cd "$BACKUP_DIR"
  for f in eeprom.bin art.bin uboot.bin uboot-env.bin bs.bin; do
    [ -s "$f" ] || continue
    printf '%s  %s\n' "$(sha256_file "$f")" "$f"
  done
) > "$BACKUP_DIR/SHA256SUMS"
echo "Backup verified in $BACKUP_DIR/SHA256SUMS"

if [ "$EXECUTE" != "true" ]; then
  echo "Preflight and backup complete (dry-run). Re-run with --execute to flash."
  exit 0
fi

run_openwrt_sysupgrade() {
  REMOTE_IMG="/tmp/$(basename "$IMAGE_PATH")"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_IMG'" < "$IMAGE_PATH"
  REMOTE_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_IMG' | awk '{print \$1}'")"
  if [ "$REMOTE_SHA" != "$LOCAL_SHA" ]; then
    echo "error: remote SHA-256 mismatch ($REMOTE_SHA != $LOCAL_SHA)" >&2
    exit 1
  fi
  echo "Validating image with sysupgrade -T..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "sysupgrade -T '$REMOTE_IMG'"
  if [ "$IS_LIBREUFI" = "yes" ]; then
    echo "Preparing state-preserving sysupgrade backup (/etc/libreufi/state/*.json and SSH host key)..."
    PRESERVE_ARCHIVE="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'sh -s' <<'PRESERVE_EOF'
set -eu
STAGE="/tmp/libreufi-stage"
ARCHIVE="/tmp/libreufi-preserve.tar.gz"
rm -rf "$STAGE" "$ARCHIVE"
HAS_FILES="false"
for sdir in /etc/librefi/state /etc/libreufi/state; do
  [ -d "$sdir" ] || continue
  for f in "$sdir"/*.json; do
    [ -f "$f" ] || continue
    mkdir -p "$STAGE/etc/libreufi/state"
    chmod 700 "$STAGE/etc/libreufi/state"
    cp -f "$f" "$STAGE/etc/libreufi/state/$(basename "$f")"
    chmod 600 "$STAGE/etc/libreufi/state/$(basename "$f")"
    HAS_FILES="true"
  done
done
if [ -f /etc/ssh/ssh_host_ed25519_key ]; then
  mkdir -p "$STAGE/etc/ssh"
  chmod 755 "$STAGE/etc/ssh"
  cp -f /etc/ssh/ssh_host_ed25519_key "$STAGE/etc/ssh/ssh_host_ed25519_key"
  chmod 600 "$STAGE/etc/ssh/ssh_host_ed25519_key"
  HAS_FILES="true"
fi
if [ -f /etc/ssh/ssh_host_ed25519_key.pub ]; then
  mkdir -p "$STAGE/etc/ssh"
  chmod 755 "$STAGE/etc/ssh"
  cp -f /etc/ssh/ssh_host_ed25519_key.pub "$STAGE/etc/ssh/ssh_host_ed25519_key.pub"
  chmod 644 "$STAGE/etc/ssh/ssh_host_ed25519_key.pub"
fi
if [ "$HAS_FILES" = "true" ]; then
  (cd "$STAGE" && tar -czf "$ARCHIVE" etc)
  rm -rf "$STAGE"
  echo "$ARCHIVE"
else
  rm -rf "$STAGE"
  echo "none"
fi
PRESERVE_EOF
)"
    if [ "$PRESERVE_ARCHIVE" != "none" ] && [ -n "$PRESERVE_ARCHIVE" ]; then
      echo "Launching sysupgrade -f $PRESERVE_ARCHIVE (preserving adoption state and SSH host key)..."
      set +e
      ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=3 -o ServerAliveCountMax=2 "$TARGET" "sysupgrade -f '$PRESERVE_ARCHIVE' '$REMOTE_IMG'"
      rc=$?
      set -e
    else
      echo "Launching sysupgrade -n (no prior state files found)..."
      set +e
      ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=3 -o ServerAliveCountMax=2 "$TARGET" "sysupgrade -n '$REMOTE_IMG'"
      rc=$?
      set -e
    fi
  else
    echo "Launching sysupgrade -n (fresh libreUFI config)..."
    set +e
    ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=3 -o ServerAliveCountMax=2 "$TARGET" "sysupgrade -n '$REMOTE_IMG'"
    rc=$?
    set -e
  fi
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 246 ] && [ "$rc" -ne 255 ]; then
    echo "error: sysupgrade failed with exit code $rc" >&2
    exit "$rc"
  fi
}

write_trial_bootsel() {
  local out_file="$1"
  python3 - "$out_file" <<'PY'
import struct, sys, zlib
hdr = struct.pack("<IIBB2s", 0xffffffff, 0xa34de82b, 0, 0, b"LU")
rec = hdr + struct.pack("<I", zlib.crc32(hdr) & 0xffffffff)
with open(sys.argv[1], "wb") as f:
    f.write(rec)
PY
}

# 3. Guarded flash paths.
if [ "$TRACK" = "openwrt-sysupgrade" ]; then
  if [ "$HAS_SYSUPGRADE" != "yes" ]; then
    echo "error: remote host lacks 'sysupgrade'; install OpenWrt first or use TFTP recovery" >&2
    exit 1
  fi
  run_openwrt_sysupgrade
  exit 0
fi

if [ "$TRACK" = "openwrt-ath79-nor" ]; then
  if [ -n "$RESTORE_STOCK" ]; then
    if [ "$HAS_SYSUPGRADE" != "yes" ]; then
      echo "error: remote host lacks 'sysupgrade'; cannot run ath79 --restore-stock" >&2
      exit 1
    fi
    if [ ! -s "$RESTORE_STOCK" ]; then
      echo "error: missing or empty --restore-stock file '$RESTORE_STOCK'" >&2
      exit 1
    fi
    STOCK_UIMAGE="$WORK_TMP/restore-stock-kernel0.uimage"
    BS0_IMG="$WORK_TMP/restore-stock-bs0.bin"
    python3 - "$RESTORE_STOCK" "$STOCK_UIMAGE" "$BS0_IMG" <<'ATH_RST_PY'
import struct, sys, zlib
from pathlib import Path

src = Path(sys.argv[1]).read_bytes()
dst = Path(sys.argv[2])
bs_out = Path(sys.argv[3])
slot_size = 0x790000  # 7,929,856 bytes (kernel0 limit)

if len(src) >= 64 and src[:4] == b"\x27\x05\x19\x56":
    uimg = src
elif src.startswith(b"UBNT") or src.startswith(b"OPEN"):
    off = None
    for i in range(4, min(len(src) - 64, 4096)):
        if src[i:i+4] in (b"PART", b"EMMC"):
            dsz = struct.unpack(">I", src[i+48:i+52])[0]
            if dsz > 0 and i + 56 + dsz <= len(src):
                off = i
                break
    if off is None:
        raise SystemExit("error: could not locate PART chunks in --restore-stock")
    uimg = None
    while off + 56 <= len(src):
        tag = src[off:off+4]
        if tag in (b"END.", b"ENDS") or tag not in (b"PART", b"EMMC"):
            break
        name = src[off+4:off+36].split(b"\x00", 1)[0].decode("ascii", "replace")
        dsz = struct.unpack(">I", src[off+48:off+52])[0]
        if name == "kernel0":
            uimg = src[off+56:off+56+dsz]
            break
        off += 56 + dsz + 8
    if uimg is None:
        raise SystemExit("error: UBNT/OPEN container lacks kernel0 chunk")
else:
    raise SystemExit("error: --restore-stock must be a uImage or UBNT/OPEN container")

if len(uimg) < 64 or uimg[:4] != b"\x27\x05\x19\x56":
    raise SystemExit("error: extracted kernel0 does not start with uImage magic 27051956")
stored_hcrc, _, ih_size = struct.unpack(">III", uimg[4:16])
stored_dcrc = struct.unpack(">I", uimg[24:28])[0]
hdr = bytearray(uimg[:64])
hdr[4:8] = b"\x00\x00\x00\x00"
calc_hcrc = zlib.crc32(hdr) & 0xffffffff
if calc_hcrc != stored_hcrc:
    raise SystemExit(f"error: uImage header CRC mismatch ({hex(calc_hcrc)} != {hex(stored_hcrc)})")
if len(uimg) > slot_size or 64 + ih_size > slot_size:
    raise SystemExit(f"error: kernel0 size ({len(uimg)} B, payload {64 + ih_size} B) exceeds kernel0 limit ({slot_size} B)")
if 64 + ih_size > len(uimg):
    raise SystemExit("error: truncated uImage payload")
calc_dcrc = zlib.crc32(uimg[64:64+ih_size]) & 0xffffffff
if calc_dcrc != stored_dcrc:
    raise SystemExit(f"error: uImage data CRC mismatch ({hex(calc_dcrc)} != {hex(stored_dcrc)})")

dst.write_bytes(uimg)
bs_out.write_bytes(struct.pack(">II", 0, 0xa34de82b))
ATH_RST_PY

    STOCK_SZ="$(file_size "$STOCK_UIMAGE")"
    STOCK_SHA="$(sha256_file "$STOCK_UIMAGE")"
    BS0_SHA="$(sha256_file "$BS0_IMG")"
    echo "Verified stock ath79 kernel0 uImage: $STOCK_SZ bytes, sha256=$STOCK_SHA"

    TARGET_MTD="$(ssh "${SSH_OPTS[@]}" "$TARGET" 'cat /proc/mtd')"
    if ! printf '%s\n' "$TARGET_MTD" | grep -qE '^mtd[0-9]+:[[:space:]]+00f20000[[:space:]]+[0-9a-f]+[[:space:]]+"firmware"'; then
      echo "error: target /proc/mtd lacks expected 00f20000 \"firmware\" partition; aborting" >&2
      exit 1
    fi
    BS_MTD_NAME="$(printf '%s\n' "$TARGET_MTD" | awk -F: '/"bs"$/ && $2 ~ /00020000/ {gsub(/ /,"",$1); print $1; exit}')"
    if [ -z "$BS_MTD_NAME" ]; then
      echo "error: target /proc/mtd lacks expected 00020000 \"bs\" partition; aborting" >&2
      exit 1
    fi
    CUR_BS_HEX="$(ssh "${SSH_OPTS[@]}" "$TARGET" "head -c 8 '/dev/$BS_MTD_NAME' | hexdump -v -e '1/1 \"%02x\"'")"
    if [ "$CUR_BS_HEX" != "00000000a34de82b" ]; then
      echo "Resetting /dev/$BS_MTD_NAME from '$CUR_BS_HEX' to Slot 0 (00000000a34de82b)..."
      ssh "${SSH_OPTS[@]}" "$TARGET" "cat > /tmp/libreufi-bs0.bin" < "$BS0_IMG"
      ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- "$BS_MTD_NAME" "$BS0_SHA" <<'ATH_BS_EOF'
set -eu
BSMTD="$1"; BSSHA="$2"
mtd write /tmp/libreufi-bs0.bin bs
rm -f /tmp/libreufi-bs0.bin
CHK="$(head -c 8 "/dev/$BSMTD" | sha256sum | awk '{print $1}')"
if [ "$CHK" != "$BSSHA" ]; then
  echo "error: bs readback SHA-256 mismatch on /dev/$BSMTD ($CHK != $BSSHA)" >&2
  exit 1
fi
echo "Verified bs readback ($CHK)."
ATH_BS_EOF
    else
      echo "Verified /dev/$BS_MTD_NAME already selects Slot 0 (00000000a34de82b)."
    fi

    REMOTE_STOCK="/tmp/libreufi-restore-stock.uimage"
    echo "Uploading stock kernel0 uImage ($STOCK_SZ B) to $TARGET:$REMOTE_STOCK..."
    ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_STOCK'" < "$STOCK_UIMAGE"
    REMOTE_STOCK_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_STOCK' | awk '{print \$1}'")"
    if [ "$REMOTE_STOCK_SHA" != "$STOCK_SHA" ]; then
      ssh "${SSH_OPTS[@]}" "$TARGET" "rm -f '$REMOTE_STOCK'" || true
      echo "error: remote stock uImage SHA-256 mismatch ($REMOTE_STOCK_SHA != $STOCK_SHA); aborting" >&2
      exit 1
    fi
    echo "Validating image with sysupgrade -T -F..."
    ssh "${SSH_OPTS[@]}" "$TARGET" "sysupgrade -T -F '$REMOTE_STOCK'"
    echo "Launching sysupgrade -n -F to restore stock UniFi firmware..."
    set +e
    ssh "${SSH_OPTS[@]}" -o ServerAliveInterval=3 -o ServerAliveCountMax=2 "$TARGET" "sysupgrade -n -F '$REMOTE_STOCK'"
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 246 ] && [ "$rc" -ne 255 ]; then
      echo "error: sysupgrade -n -F failed with exit code $rc" >&2
      exit "$rc"
    fi
    echo "Done. Rebooting $MODEL into stock UniFi firmware (allow ~120-160s for SPI-NOR write and boot)."
    exit 0
  fi

  if [ "$HAS_SYSUPGRADE" = "yes" ] && [ "$IS_LIBREUFI" = "yes" ]; then
    run_openwrt_sysupgrade
    exit 0
  fi

  PART0_IMG="$WORK_TMP/part0.bin"
  PART1_IMG="$WORK_TMP/part1.bin"
  BS0_IMG="$WORK_TMP/bs-slot0.bin"
  python3 - "$IMAGE_PATH" "$PART0_IMG" "$PART1_IMG" "$BS0_IMG" "$MAX_BYTES" <<'PY'
import struct, sys, zlib
from pathlib import Path

fw = Path(sys.argv[1]).read_bytes()
p0_out = Path(sys.argv[2])
p1_out = Path(sys.argv[3])
bs_out = Path(sys.argv[4])
max_bytes = int(sys.argv[5])
slot_size = 0x790000  # 7,929,856 bytes (kernel0 / kernel1)

if len(fw) < 64 or fw[:4] != b"\x27\x05\x19\x56":
    raise SystemExit("error: expected legacy uImage header (0x27051956)")
stored_hcrc, _, ih_size = struct.unpack(">III", fw[4:16])
stored_dcrc = struct.unpack(">I", fw[24:28])[0]
hdr = bytearray(fw[:64])
hdr[4:8] = b"\x00\x00\x00\x00"
calc_hcrc = zlib.crc32(hdr) & 0xffffffff
if calc_hcrc != stored_hcrc:
    raise SystemExit(f"error: uImage header CRC mismatch ({hex(calc_hcrc)} != {hex(stored_hcrc)})")
if 64 + ih_size > slot_size:
    raise SystemExit(f"error: uImage payload ({64 + ih_size} B) exceeds kernel0 ({slot_size} B)")
calc_dcrc = zlib.crc32(fw[64:64+ih_size]) & 0xffffffff
if calc_dcrc != stored_dcrc:
    raise SystemExit(f"error: uImage data CRC mismatch ({hex(calc_dcrc)} != {hex(stored_dcrc)})")

sq_off = None
for off in range(0x10000, len(fw) - 64, 0x10000):
    if fw[off:off+4] == b"hsqs":
        sq_off = off
        break
if sq_off is None or 64 + ih_size > sq_off:
    raise SystemExit("error: 64KiB-aligned hsqs SquashFS not found after uImage")

if len(fw) < 16 or fw[-16:-12] != b"FWx0":
    raise SystemExit("error: missing FWx0 metadata trailer")
magic, crc, ttype, _, _, _, tsize = struct.unpack(">IIBBBBi", fw[-16:])
if magic != 0x46577830 or ttype != 1 or tsize <= 16 or tsize > len(fw):
    raise SystemExit("error: invalid FWx0 trailer")
calc_crc = (~zlib.crc32(fw[:-16])) & 0xffffffff
if calc_crc != crc:
    raise SystemExit(f"error: FWx0 CRC mismatch ({hex(calc_crc)} != {hex(crc)})")

raw = fw[:-tsize]
if not raw.endswith(b"\xde\xad\xc0\xde"):
    raise SystemExit("error: FWx0-stripped image does not end with 0xdeadc0de JFFS2 marker")
if len(raw) > max_bytes:
    raise SystemExit(f"error: raw image size ({len(raw)} B) exceeds limit ({max_bytes} B)")

p0_out.write_bytes(raw[:slot_size])
if len(raw) > slot_size:
    p1_out.write_bytes(raw[slot_size:])
else:
    p1_out.write_bytes(b"\xde\xad\xc0\xde" + b"\xff" * (65536 - 4))
bs_out.write_bytes(struct.pack(">II", 0, 0xa34de82b))
PY

  P0_SIZE="$(file_size "$PART0_IMG")"
  P1_SIZE="$(file_size "$PART1_IMG")"
  P0_SHA="$(sha256_file "$PART0_IMG")"
  P1_SHA="$(sha256_file "$PART1_IMG")"
  BS0_SHA="$(sha256_file "$BS0_IMG")"

  TARGET_CHECK="$(ssh "${SSH_OPTS[@]}" "$TARGET" '
    cat /proc/mtd
    echo "---MOUNTS---"
    grep "/dev/mtdblock" /proc/mounts || true
  ')"
  if ! printf '%s\n' "$TARGET_CHECK" | grep -qE '^mtd2:[[:space:]]+00790000[[:space:]]+00010000[[:space:]]+"kernel0"'; then
    echo "error: unexpected mtd2 layout on target; aborting" >&2
    exit 1
  fi
  if ! printf '%s\n' "$TARGET_CHECK" | grep -qE '^mtd3:[[:space:]]+00790000[[:space:]]+00010000[[:space:]]+"kernel1"'; then
    echo "error: unexpected mtd3 layout on target; aborting" >&2
    exit 1
  fi
  if ! printf '%s\n' "$TARGET_CHECK" | grep -qE '^mtd4:[[:space:]]+00020000[[:space:]]+00010000[[:space:]]+"bs"'; then
    echo "error: unexpected mtd4 layout on target; aborting" >&2
    exit 1
  fi
  if printf '%s\n' "$TARGET_CHECK" | sed -n '/^---MOUNTS---$/,$p' | grep -q '/dev/mtdblock'; then
    echo "error: /dev/mtdblock* is mounted on target; refusing raw SPI-NOR write" >&2
    exit 1
  fi

  REMOTE_P0="/tmp/libreufi-part0.bin"
  REMOTE_P1="/tmp/libreufi-part1.bin"
  REMOTE_BS0="/tmp/libreufi-bs0.bin"
  echo "Uploading ath79 images (part0=${P0_SIZE} B, part1=${P1_SIZE} B, bs=8 B)..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_P0'" < "$PART0_IMG"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_P1'" < "$PART1_IMG"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_BS0'" < "$BS0_IMG"

  REMOTE_SUMS="$(ssh "${SSH_OPTS[@]}" "$TARGET" "
    echo \"P0=\$(sha256sum '$REMOTE_P0' | awk '{print \$1}')\"
    echo \"P1=\$(sha256sum '$REMOTE_P1' | awk '{print \$1}')\"
    echo \"BS=\$(sha256sum '$REMOTE_BS0' | awk '{print \$1}')\"
  ")"
  RP0_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^P0=//p' | head -n 1)"
  RP1_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^P1=//p' | head -n 1)"
  RBS_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^BS=//p' | head -n 1)"
  if [ "$RP0_SHA" != "$P0_SHA" ] || [ "$RP1_SHA" != "$P1_SHA" ] || [ "$RBS_SHA" != "$BS0_SHA" ]; then
    echo "error: remote upload SHA-256 verification failed; aborting before any write" >&2
    exit 1
  fi

  echo "Unlocking SPI-NOR partitions, writing kernel0+kernel1, verifying readback, and selecting Slot 0..."
  ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- \
    "$REMOTE_P0" "$REMOTE_P1" "$REMOTE_BS0" \
    "$P0_SIZE" "$P1_SIZE" \
    "$P0_SHA" "$P1_SHA" "$BS0_SHA" <<'REMOTE_ATH79_EOF'
set -eu
RP0="$1"; RP1="$2"; RBS="$3"
P0SZ="$4"; P1SZ="$5"
P0SHA="$6"; P1SHA="$7"; BSSHA="$8"

echo 5edfacbf > /proc/ubnthal/.uf
F2="$(cat /sys/class/mtd/mtd2/flags)"
F3="$(cat /sys/class/mtd/mtd3/flags)"
F4="$(cat /sys/class/mtd/mtd4/flags)"
if [ "$(( F2 & 0x400 ))" -eq 0 ] || [ "$(( F3 & 0x400 ))" -eq 0 ] || [ "$(( F4 & 0x400 ))" -eq 0 ]; then
  echo "error: SPI-NOR MTD_WRITEABLE flag (0x400) did not unlock (mtd2=$F2 mtd3=$F3 mtd4=$F4); aborting" >&2
  exit 1
fi

dd if="$RP0" of=/dev/mtdblock2 bs=65536 conv=fsync
sync
CHK0="$(head -c "$P0SZ" /dev/mtdblock2 | sha256sum | awk '{print $1}')"
if [ "$CHK0" != "$P0SHA" ]; then
  echo "error: readback SHA-256 mismatch on /dev/mtdblock2 ($CHK0 != $P0SHA); bs untouched" >&2
  exit 1
fi

dd if="$RP1" of=/dev/mtdblock3 bs=65536 conv=fsync
sync
CHK1="$(head -c "$P1SZ" /dev/mtdblock3 | sha256sum | awk '{print $1}')"
if [ "$CHK1" != "$P1SHA" ]; then
  echo "error: readback SHA-256 mismatch on /dev/mtdblock3 ($CHK1 != $P1SHA); bs untouched" >&2
  exit 1
fi

dd if="$RBS" of=/dev/mtdblock4 bs=8 count=1 conv=fsync
sync
CHKB="$(head -c 8 /dev/mtdblock4 | sha256sum | awk '{print $1}')"
if [ "$CHKB" != "$BSSHA" ]; then
  echo "error: readback SHA-256 mismatch on /dev/mtdblock4 ($CHKB != $BSSHA)" >&2
  exit 1
fi

rm -f "$RP0" "$RP1" "$RBS"
echo "Readback verified on mtdblock2, mtdblock3, and mtdblock4. Rebooting into libreUFI..."
( sleep 1; sync; reboot ) >/dev/null 2>&1 &
REMOTE_ATH79_EOF

  echo "Done. Rebooting ath79 AP into libreUFI (allow ~60-90s for first-boot JFFS2 overlay format)."
  exit 0
fi

if [ "$TRACK" = "openwrt-ipq50xx-emmc" ]; then
  if [ "$HAS_SYSUPGRADE" = "yes" ]; then
    run_openwrt_sysupgrade
    exit 0
  fi

  # Initial install from stock UniFi OS onto Slot 1 (0:HLOS_1 + log).
  # Supports running directly from either Slot 0 or Slot 1 via tmpfs RAM staging.
  # Leaves SPI-NOR u-boot binary (0:APPSBL) untouched unless --uboot-image is passed.

  TAR_EXTRACT="$WORK_TMP/tar"
  mkdir -p "$TAR_EXTRACT"
  tar -xf "$IMAGE_PATH" -C "$TAR_EXTRACT"
  TOPDIR="$(find "$TAR_EXTRACT" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  if [ -z "$TOPDIR" ] || [ ! -s "$TOPDIR/kernel" ] || [ ! -s "$TOPDIR/root" ]; then
    echo "error: sysupgrade archive missing <dir>/kernel or <dir>/root" >&2
    exit 1
  fi

  KERNEL_IMG="$TOPDIR/kernel"
  ROOT_IMG="$TOPDIR/root"
  KERNEL_SIZE="$(file_size "$KERNEL_IMG")"
  ROOT_SIZE="$(file_size "$ROOT_IMG")"
  if [ "$KERNEL_SIZE" -gt "$MAX_BYTES" ]; then
    echo "error: kernel size ($KERNEL_SIZE bytes) exceeds 0:HLOS_1 limit ($MAX_BYTES bytes)" >&2
    exit 1
  fi
  KERNEL_SHA="$(sha256_file "$KERNEL_IMG")"
  ROOT_SHA="$(sha256_file "$ROOT_IMG")"

  TARGET_PARTS="$(ssh "${SSH_OPTS[@]}" "$TARGET" '
    find_gpt() {
      target="$1"
      for u in /sys/class/block/*/uevent; do
        [ -r "$u" ] || continue
        if grep -qiE "^PARTNAME=${target}\$" "$u"; then
          echo "/dev/$(basename "$(dirname "$u")")"
          return 0
        fi
      done
      if command -v sfdisk >/dev/null 2>&1 && [ -b /dev/mmcblk0 ]; then
        dev="$(sfdisk -d /dev/mmcblk0 2>/dev/null | awk -v p="$target" '\''
          /^\/dev\/mmcblk0p[0-9]+[[:space:]]*:/ {
            d = $1
            if (index(tolower($0), "name=\"" tolower(p) "\"") > 0) {
              print d
              exit
            }
          }
        '\'')"
        if [ -n "$dev" ] && [ -e "$dev" ]; then echo "$dev"; return 0; fi
      fi
      return 1
    }
    echo "HLOS0=$(find_gpt "0:HLOS" || true)"
    echo "HLOS1=$(find_gpt "0:HLOS_1" || true)"
    echo "BS=$(find_gpt "bs" || true)"
    echo "LOG=$(find_gpt "log" || true)"
    echo "HAS_FWENV=$(command -v fw_setenv >/dev/null 2>&1 && command -v fw_printenv >/dev/null 2>&1 && echo yes || echo no)"
  ')"

  HLOS0_DEV="$(printf '%s\n' "$TARGET_PARTS" | sed -n 's/^HLOS0=//p' | head -n 1)"
  HLOS1_DEV="$(printf '%s\n' "$TARGET_PARTS" | sed -n 's/^HLOS1=//p' | head -n 1)"
  BS_DEV="$(printf '%s\n' "$TARGET_PARTS" | sed -n 's/^BS=//p' | head -n 1)"
  LOG_DEV="$(printf '%s\n' "$TARGET_PARTS" | sed -n 's/^LOG=//p' | head -n 1)"
  HAS_FWENV="$(printf '%s\n' "$TARGET_PARTS" | sed -n 's/^HAS_FWENV=//p' | head -n 1)"

  if [ -z "$HLOS0_DEV" ] || [ -z "$HLOS1_DEV" ] || [ -z "$BS_DEV" ] || [ -z "$LOG_DEV" ]; then
    echo "error: missing required eMMC partitions on target (0:HLOS='$HLOS0_DEV', 0:HLOS_1='$HLOS1_DEV', bs='$BS_DEV', log='$LOG_DEV')" >&2
    exit 1
  fi
  if [ "$HAS_FWENV" != "yes" ]; then
    echo "error: target lacks fw_setenv/fw_printenv; aborting before any write" >&2
    exit 1
  fi

  TARGET_HAS_BOOTCMD_REAL="false"
  if [ -s "$BACKUP_DIR/uboot.bin" ] && python3 -c 'import sys; sys.exit(0 if b"bootcmd_real\x00" in open(sys.argv[1], "rb").read() else 1)' "$BACKUP_DIR/uboot.bin"; then
    TARGET_HAS_BOOTCMD_REAL="true"
  fi
  if [ "$TARGET_HAS_BOOTCMD_REAL" != "true" ] && [ -z "$UBOOT_IMAGE" ]; then
    echo "error: target SPI-NOR u-boot ($UBOOT_DEV) lacks bootcmd_real support (locked 8.9.6+ bootloader ignores u-boot-env); pass --uboot-image <unlocked-u6-pro-uboot.bin>" >&2
    exit 1
  fi

  # Guard against keeping an incompatible legacy 6.x Slot 0 fallback under 8.x SPI-NOR TZ firmware.
  if [ -z "$STOCK_SLOT0_FIT" ]; then
    if echo "$ETC_VERSION $UNAME_R" | grep -qE '8\.|5\.4'; then
      SLOT0_HEAD="$WORK_TMP/slot0-head.bin"
      ssh "${SSH_OPTS[@]}" "$TARGET" "dd if='$HLOS0_DEV' bs=65536 count=1 2>/dev/null" > "$SLOT0_HEAD"
      if ! python3 -c '
import sys
d = open(sys.argv[1], "rb").read()
if d[:4] != b"\xd0\x0d\xfe\xed":
    print("error: Slot 0 does not start with FIT magic d00dfeed", file=sys.stderr)
    sys.exit(1)
if b"Ubiquiti Linux 6." in d or b"Linux-4.4" in d:
    print("error: Slot 0 holds legacy 6.x/Linux-4.4 image under 8.x/5.4 firmware; pass --stock-slot0-image <8.x-recovery.bin> to update Slot 0 first", file=sys.stderr)
    sys.exit(1)
' "$SLOT0_HEAD"; then
        exit 1
      fi
    fi
  fi

  TRIAL_BS="$BACKUP_DIR/bs-trial-kernel1.bin"
  write_trial_bootsel "$TRIAL_BS"
  BS_TRIAL_SHA="$(sha256_file "$TRIAL_BS")"

  REMOTE_KERNEL="/tmp/libreufi-u6-pro-kernel.itb"
  REMOTE_ROOT="/tmp/libreufi-u6-pro-root.squashfs"
  REMOTE_BS="/tmp/libreufi-bs-trial.bin"
  REMOTE_UBOOT=""
  REMOTE_STOCK0=""

  echo "Uploading kernel ($KERNEL_SIZE B), root ($ROOT_SIZE B), and trial bootsel (16 B)..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_KERNEL'" < "$KERNEL_IMG"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_ROOT'" < "$ROOT_IMG"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_BS'" < "$TRIAL_BS"

  REMOTE_SUMS="$(ssh "${SSH_OPTS[@]}" "$TARGET" "
    echo \"K=\$(sha256sum '$REMOTE_KERNEL' | awk '{print \$1}')\"
    echo \"R=\$(sha256sum '$REMOTE_ROOT' | awk '{print \$1}')\"
    echo \"B=\$(sha256sum '$REMOTE_BS' | awk '{print \$1}')\"
  ")"
  RK_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^K=//p' | head -n 1)"
  RR_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^R=//p' | head -n 1)"
  RB_SHA="$(printf '%s\n' "$REMOTE_SUMS" | sed -n 's/^B=//p' | head -n 1)"
  if [ "$RK_SHA" != "$KERNEL_SHA" ] || [ "$RR_SHA" != "$ROOT_SHA" ] || [ "$RB_SHA" != "$BS_TRIAL_SHA" ]; then
    echo "error: remote upload SHA-256 verification failed; aborting before any write" >&2
    exit 1
  fi

  if [ -n "$STOCK_SLOT0_FIT" ]; then
    REMOTE_STOCK0="/tmp/libreufi-stock-slot0.fit"
    echo "Uploading stock 8.x Slot 0 FIT ($STOCK_SLOT0_SIZE B)..."
    ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_STOCK0'" < "$STOCK_SLOT0_FIT"
    RS0_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_STOCK0' | awk '{print \$1}'")"
    if [ "$RS0_SHA" != "$STOCK_SLOT0_SHA" ]; then
      echo "error: remote stock Slot 0 SHA-256 mismatch ($RS0_SHA != $STOCK_SLOT0_SHA); aborting before any write" >&2
      exit 1
    fi
  fi

  if [ -n "$UBOOT_IMAGE" ]; then
    REMOTE_UBOOT="/tmp/libreufi-u6-pro-uboot.bin"
    echo "Uploading unlocked U-Boot ($UBOOT_IMG_SIZE B)..."
    ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_UBOOT'" < "$UBOOT_IMAGE"
    RU_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_UBOOT' | awk '{print \$1}'")"
    if [ "$RU_SHA" != "$UBOOT_IMG_SHA" ]; then
      echo "error: remote U-Boot upload SHA-256 mismatch ($RU_SHA != $UBOOT_IMG_SHA); aborting before any write" >&2
      exit 1
    fi
  fi

  echo "Flashing Slot 1 ($HLOS1_DEV + $LOG_DEV), updating u-boot-env, and arming trial bootsel ($BS_DEV)..."
  ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- \
    "$REMOTE_KERNEL" "$REMOTE_ROOT" "$REMOTE_BS" \
    "$HLOS0_DEV" "$HLOS1_DEV" "$LOG_DEV" "$BS_DEV" \
    "$KERNEL_SIZE" "$ROOT_SIZE" \
    "$KERNEL_SHA" "$ROOT_SHA" "$BS_TRIAL_SHA" \
    "${UBOOT_DEV:--}" "${REMOTE_UBOOT:--}" "$UBOOT_IMG_SIZE" "${UBOOT_IMG_SHA:--}" \
    "${REMOTE_STOCK0:--}" "$STOCK_SLOT0_SIZE" "${STOCK_SLOT0_SHA:--}" <<'REMOTE_EOF'
set -eu
RK="$1"; RR="$2"; RB="$3"
HLOS0="$4"; HLOS1="$5"; LOGDEV="$6"; BSDEV="$7"
KSIZE="$8"; RSIZE="$9"
KSHA="${10}"; RSHA="${11}"; BSHA="${12}"
UBOOTDEV="${13}"; RU="${14}"; USIZE="${15}"; USHA="${16}"
RS0="${17}"; S0SIZE="${18}"; S0SHA="${19}"
[ "$UBOOTDEV" = "-" ] && UBOOTDEV=""
[ "$RU" = "-" ] && RU=""
[ "$USHA" = "-" ] && USHA=""
[ "$RS0" = "-" ] && RS0=""
[ "$S0SHA" = "-" ] && S0SHA=""

P1_START="$(cat "/sys/class/block/$(basename "$HLOS0")/start")"
P2_START="$(cat "/sys/class/block/$(basename "$HLOS1")/start")"
P3_START="$(cat "/sys/class/block/$(basename "$BSDEV")/start")"
P5_START="$(cat "/sys/class/block/$(basename "$LOGDEV")/start")"
if [ "$P1_START" != "34" ] || [ "$P2_START" != "131106" ] || [ "$P3_START" != "262178" ] || [ "$P5_START" != "264228" ]; then
  echo "error: unexpected LBA start (HLOS0=$P1_START expected 34, HLOS_1=$P2_START expected 131106, bs=$P3_START expected 262178, log=$P5_START expected 264228)" >&2
  exit 1
fi

[ ! -w /proc/ubnthal/.uf ] || echo 5edfacbf > /proc/ubnthal/.uf

if command -v blockdev >/dev/null 2>&1; then
  for _bdev in /dev/mmcblk0 "$HLOS0" "$HLOS1" "$LOGDEV" "$BSDEV"; do
    blockdev --setrw "$_bdev"
  done
fi
if [ "$(cat /sys/class/block/mmcblk0/ro 2>/dev/null || echo 0)" != "0" ]; then
  echo "error: /dev/mmcblk0 is still read-only after blockdev --setrw; aborting" >&2
  exit 1
fi

if [ -n "$RS0" ]; then
  dd if="$RS0" of="$HLOS0" bs=1M conv=fsync
  sync
  CHK_S0="$(head -c "$S0SIZE" "$HLOS0" | sha256sum | awk '{print $1}')"
  if [ "$CHK_S0" != "$S0SHA" ]; then
    echo "error: readback SHA-256 mismatch on $HLOS0 ($CHK_S0 != $S0SHA); aborting" >&2
    exit 1
  fi
  rm -f "$RS0"
  echo "Readback verified on $HLOS0 ($CHK_S0)."
fi

SLOT0_MAGIC="$(hexdump -v -n 4 -e '1/1 "%02x"' "$HLOS0" 2>/dev/null || true)"
if [ "$SLOT0_MAGIC" != "d00dfeed" ]; then
  echo "error: Slot 0 ($HLOS0) does not start with FIT magic d00dfeed (got '$SLOT0_MAGIC'); aborting" >&2
  exit 1
fi

if grep -q "^$LOGDEV " /proc/mounts; then
  LOG_MNT="$(awk -v d="$LOGDEV" '$1 == d { print $2; exit }' /proc/mounts)"
  if [ -n "$LOG_MNT" ] && [ "$LOG_MNT" != "/tmp/libreufi-oldlog" ]; then
    mkdir -p /tmp/libreufi-oldlog
    if mount -o move "$LOG_MNT" /tmp/libreufi-oldlog 2>/dev/null; then
      mkdir -p "$LOG_MNT"
      LOG_MNT="/tmp/libreufi-oldlog"
    fi
  fi
  for _try in 1 2 3 4 5; do
    _sig=TERM
    [ "$_try" -ge 3 ] && _sig=KILL
    if [ -n "$LOG_MNT" ]; then
      for _p in /proc/[0-9]*; do
        _pid="${_p#/proc/}"
        [ "$_pid" != "$$" ] && [ "$_pid" != "$PPID" ] || continue
        for _fd in "$_p"/fd/* "$_p"/cwd; do
          _tgt="$(readlink "$_fd" 2>/dev/null || true)"
          case "$_tgt" in
            "$LOG_MNT"|"$LOG_MNT"/*)
              kill "-$_sig" "$_pid" 2>/dev/null || true
              break
              ;;
          esac
        done
      done
    fi
    killall "-$_sig" logread 2>/dev/null || true
    umount "$LOGDEV" 2>/dev/null && break || sleep 1
  done
  rmdir /tmp/libreufi-oldlog 2>/dev/null || true
fi
if grep -q "^$LOGDEV " /proc/mounts; then
  echo "error: failed to unmount $LOGDEV cleanly; aborting" >&2
  exit 1
fi

if [ -n "$RU" ]; then
  if [ ! -x /sbin/mtd ] || [ -z "$UBOOTDEV" ]; then
    echo "error: missing /sbin/mtd or u-boot device path; aborting" >&2
    exit 1
  fi
  cat "$UBOOTDEV" > /tmp/libreufi-orig-uboot.bin
  /sbin/mtd unlock u-boot 2>/dev/null || true
  /sbin/mtd write "$RU" u-boot
  CHK_U="$(head -c "$USIZE" "$UBOOTDEV" | sha256sum | awk '{print $1}')"
  if [ "$CHK_U" != "$USHA" ]; then
    /sbin/mtd write /tmp/libreufi-orig-uboot.bin u-boot || true
    rm -f /tmp/libreufi-orig-uboot.bin "$RU"
    echo "error: readback SHA-256 mismatch on $UBOOTDEV ($CHK_U != $USHA); original u-boot restored" >&2
    exit 1
  fi
  rm -f /tmp/libreufi-orig-uboot.bin "$RU"
  echo "Readback verified on $UBOOTDEV ($CHK_U)."
fi

# 1. Write SquashFS rootfs to log partition (mmcblk0p5) while / (fit0) is still untouched.
dd if="$RR" of="$LOGDEV" bs=1M conv=fsync
sync

CHK_R="$(head -c "$RSIZE" "$LOGDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK_R" != "$RSHA" ]; then
  echo "error: readback SHA-256 mismatch on $LOGDEV ($CHK_R != $RSHA)" >&2
  exit 1
fi

# 2. Configure and verify u-boot-env while / is untouched and bs != 0xffffffff.
fw_setenv boot_openwrt 'fdt addr ${fdtcontroladdr}; fdt rm /signature; mmc read 0x50000000 0x20022 0x20000; bootm 0x50000000#config@a650'
fw_setenv bootcmd_real 'mmc read 0x44000000 0x40022 1; if itest.l *0x44000000 == 0xffffffff; then run boot_openwrt; else bootubnt; fi'

ENV_OPENWRT="$(fw_printenv boot_openwrt)"
ENV_REAL="$(fw_printenv bootcmd_real)"
case "$ENV_OPENWRT" in
  *'bootm 0x50000000#config@a650'*) ;;
  *) echo "error: unexpected boot_openwrt value: $ENV_OPENWRT" >&2; exit 1 ;;
esac
case "$ENV_REAL" in
  *'bootubnt'*) ;;
  *) echo "error: unexpected bootcmd_real value: $ENV_REAL" >&2; exit 1 ;;
esac

# 3. Stage busybox + musl libc in RAM tmpfs before overwriting active 0:HLOS_1 (/dev/fit0 backing).
mkdir -p /tmp/rambin
cp /bin/busybox /tmp/rambin/busybox
chmod 755 /tmp/rambin/busybox
if [ -f /lib/libc.so ]; then
  cp /lib/libc.so /tmp/rambin/libc.so
  chmod 755 /tmp/rambin/libc.so
  ln -sf libc.so /tmp/rambin/ld-musl-armhf.so.1
fi
[ ! -f /lib/libgcc_s.so.1 ] || cp /lib/libgcc_s.so.1 /tmp/rambin/libgcc_s.so.1

if /tmp/rambin/libc.so --library-path /tmp/rambin /tmp/rambin/busybox true 2>/dev/null; then
  RAMRUN="/tmp/rambin/libc.so --library-path /tmp/rambin /tmp/rambin/busybox"
else
  RAMRUN="/tmp/rambin/busybox"
fi
$RAMRUN true

# 4. Run kernel write, bs arming, readback verification, and reboot entirely from RAM.
$RAMRUN sh -c '
set -eu
BB="$1"
RK="$2"
RB="$3"
HLOS1="$4"
BSDEV="$5"
KSIZE="$6"
KSHA="$7"
BSHA="$8"
RR="$9"

$BB dd if="$RK" of="$HLOS1" bs=1048576 conv=fsync
$BB sync

CHK_K="$($BB head -c "$KSIZE" "$HLOS1" | $BB sha256sum | $BB cut -d" " -f1)"
if [ "$CHK_K" != "$KSHA" ]; then
  $BB printf "\000\000\000\000\053\350\115\243" | $BB dd of="$BSDEV" bs=8 count=1 conv=fsync
  $BB sync
  echo "error: readback SHA-256 mismatch on $HLOS1 ($CHK_K != $KSHA); bs reset to Slot 0" >&2
  exit 1
fi

$BB dd if="$RB" of="$BSDEV" bs=16 count=1 conv=fsync
$BB sync
CHK_B="$($BB head -c 16 "$BSDEV" | $BB sha256sum | $BB cut -d" " -f1)"
if [ "$CHK_B" != "$BSHA" ]; then
  echo "error: readback SHA-256 mismatch on $BSDEV ($CHK_B != $BSHA)" >&2
  exit 1
fi

$BB rm -f "$RK" "$RR" "$RB"
echo "Readback verified on $HLOS1 and $BSDEV. Rebooting into libreUFI Slot 1..."
( $BB sleep 1; $BB sync; $BB reboot -f ) >/dev/null 2>&1 &
' -- "$RAMRUN" "$RK" "$RB" "$HLOS1" "$BSDEV" "$KSIZE" "$KSHA" "$BSHA" "$RR"
REMOTE_EOF

  if [ -n "$UBOOT_IMAGE" ]; then
    echo "Done. Stock firmware in 0:HLOS was left untouched; SPI-NOR u-boot was updated from $UBOOT_IMAGE."
  else
    echo "Done. Stock firmware in 0:HLOS and SPI-NOR u-boot were left untouched."
  fi
  echo "Reboot the U6-Pro to trial-boot libreUFI from Slot 1."
  echo "Instant revert to stock: printf '\\x00\\x00\\x00\\x00\\x2b\\xe8\\x4d\\xa3' | dd of=$BS_DEV bs=8 count=1 conv=fsync && reboot"
  echo "Hardware fallback: hold the Reset button during boot to force default U-Boot env (bootubnt -> 0:HLOS)."
  exit 0
fi

# Track B: IPQ53xx dual-boot FIT flash (preserves stock UniFi slot and key-uap_ipq53xx).
if [ -z "$BS_DEV" ]; then
  echo "error: could not locate bs partition on target" >&2
  exit 1
fi

write_stock_bs8() {
  local slot="$1"
  local out_file="$2"
  python3 - "$slot" "$out_file" <<'PY'
import struct, sys
slot = int(sys.argv[1])
if slot not in (0, 1):
    raise SystemExit(f"error: invalid slot {slot} (expected 0 or 1)")
with open(sys.argv[2], "wb") as f:
    f.write(struct.pack("<II", slot, 0xa34de82b))
PY
}

if [ -n "$SWITCH_SLOT" ]; then
  case "$SWITCH_SLOT" in
    prev|0|1|stock|libreufi) ;;
    *)
      echo "error: --switch-slot must be 'prev', '0', '1', 'stock', or 'libreufi'" >&2
      exit 1
      ;;
  esac
  TARGET_SLOT="$(ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- "$SWITCH_SLOT" "$CMDLINE" <<'SLOT_EOF'
set -eu
WANT="$1"
CMDLINE="$2"
if [ "$WANT" = "0" ] || [ "$WANT" = "1" ]; then
  echo "$WANT"
elif [ "$WANT" = "prev" ] && [ -s /tmp/log/.libreufi/state/fallback-slot ]; then
  cat /tmp/log/.libreufi/state/fallback-slot | tr -d ' \r\n'
elif [ "$WANT" = "stock" ] && [ -s /tmp/log/.libreufi/state/stock-fallback-slot ]; then
  cat /tmp/log/.libreufi/state/stock-fallback-slot | tr -d ' \r\n'
elif [ "$WANT" = "stock" ] && [ -s /tmp/log/libreufi/state/stock-fallback-slot ]; then
  cat /tmp/log/libreufi/state/stock-fallback-slot | tr -d ' \r\n'
elif [ "$WANT" = "stock" ] && [ -s /tmp/log/.librefi/state/stock-fallback-slot ]; then
  cat /tmp/log/.librefi/state/stock-fallback-slot | tr -d ' \r\n'
elif [ "$WANT" = "libreufi" ] && [ -s /tmp/log/.libreufi/state/libreufi-slot ]; then
  cat /tmp/log/.libreufi/state/libreufi-slot | tr -d ' \r\n'
elif [ "$WANT" = "libreufi" ] && [ -s /tmp/log/libreufi/state/libreufi-slot ]; then
  cat /tmp/log/libreufi/state/libreufi-slot | tr -d ' \r\n'
elif [ "$WANT" = "libreufi" ] && [ -s /tmp/log/.librefi/state/librefi-slot ]; then
  cat /tmp/log/.librefi/state/librefi-slot | tr -d ' \r\n'
else
  case "$CMDLINE" in
    *ubntbootid=1*) echo 0 ;;
    *ubntbootid=0*) echo 1 ;;
    *) exit 1 ;;
  esac
fi
SLOT_EOF
)"
  if [ "$TARGET_SLOT" = "0" ]; then
    TARGET_DEV="/dev/mmcblk0p1"
  elif [ "$TARGET_SLOT" = "1" ]; then
    TARGET_DEV="/dev/mmcblk0p2"
  else
    echo "error: invalid target slot '$TARGET_SLOT'" >&2
    exit 1
  fi
  TARGET_MAGIC="$(ssh "${SSH_OPTS[@]}" "$TARGET" "hexdump -v -n 4 -e '1/1 \"%02x\"' '$TARGET_DEV' 2>/dev/null || true")"
  if [ "$TARGET_MAGIC" != "d00dfeed" ]; then
    echo "error: target slot $TARGET_SLOT ($TARGET_DEV) lacks FIT magic d00dfeed (got '$TARGET_MAGIC')" >&2
    exit 1
  fi
  BS_FILE="$WORK_TMP/bs-switch.bin"
  write_stock_bs8 "$TARGET_SLOT" "$BS_FILE"
  BS_SHA="$(sha256_file "$BS_FILE")"
  echo "Switching $MODEL to $SWITCH_SLOT slot $TARGET_SLOT ($TARGET_DEV) via $BS_DEV..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > /tmp/libreufi-bs-switch.bin" < "$BS_FILE"
  ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- "$BS_DEV" "$BS_SHA" <<'SW_EOF'
set -eu
BSDEV="$1"; BSHA="$2"
if command -v blockdev >/dev/null 2>&1; then
  for _bdev in /dev/mmcblk0 "$BSDEV"; do
    blockdev --setrw "$_bdev"
  done
fi
dd if=/tmp/libreufi-bs-switch.bin of="$BSDEV" bs=8 count=1 conv=fsync
sync
CHK="$(head -c 8 "$BSDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK" != "$BSHA" ]; then
  echo "error: readback SHA-256 mismatch on $BSDEV ($CHK != $BSHA)" >&2
  exit 1
fi
rm -f /tmp/libreufi-bs-switch.bin
echo "Verified bs readback ($CHK). Rebooting into slot..."
( sleep 1; sync; reboot ) >/dev/null 2>&1 &
SW_EOF
  echo "Done. Rebooting into $SWITCH_SLOT (slot $TARGET_SLOT)."
  exit 0
fi

case "$CMDLINE" in
  *ubntbootid=1*)
    ACTIVE_SLOT=1; ACTIVE_DEV="/dev/mmcblk0p2"
    INACTIVE_SLOT=0; INACTIVE_DEV="/dev/mmcblk0p1"
    ;;
  *ubntbootid=0*)
    ACTIVE_SLOT=0; ACTIVE_DEV="/dev/mmcblk0p1"
    INACTIVE_SLOT=1; INACTIVE_DEV="/dev/mmcblk0p2"
    ;;
  *)
    echo "error: could not determine ubntbootid from /proc/cmdline ($CMDLINE)" >&2
    exit 1
    ;;
esac

if [ -n "$RESTORE_STOCK" ]; then
  if [ ! -s "$RESTORE_STOCK" ]; then
    echo "error: missing or empty --restore-stock file '$RESTORE_STOCK'" >&2
    exit 1
  fi
  STOCK_FIT="$WORK_TMP/restore-stock.fit"
  python3 - "$RESTORE_STOCK" "$STOCK_FIT" "$MAX_BYTES" <<'RST_PY'
import struct, sys
from pathlib import Path
src = Path(sys.argv[1]).read_bytes()
dst = Path(sys.argv[2])
max_b = int(sys.argv[3])
if src[:4] == b"\xd0\x0d\xfe\xed":
    fit = src
elif src.startswith(b"UBNT") or src.startswith(b"OPEN"):
    off = None
    for i in range(4, min(len(src) - 64, 4096)):
        if src[i:i+4] in (b"PART", b"EMMC"):
            dsz = struct.unpack(">I", src[i+48:i+52])[0]
            if dsz > 0 and i + 56 + dsz <= len(src):
                off = i
                break
    if off is None:
        raise SystemExit("error: could not locate PART/EMMC chunks in --restore-stock")
    fit = None
    while off + 56 <= len(src):
        tag = src[off:off+4]
        if tag in (b"END.", b"ENDS") or tag not in (b"PART", b"EMMC"):
            break
        name = src[off+4:off+36].split(b"\x00", 1)[0].decode("ascii", "replace")
        dsz = struct.unpack(">I", src[off+48:off+52])[0]
        if name in ("kernel0", "0:HLOS"):
            fit = src[off+56:off+56+dsz]
            break
        off += 56 + dsz + 8
    if fit is None:
        raise SystemExit("error: UBNT/OPEN container lacks kernel0/0:HLOS")
else:
    raise SystemExit("error: --restore-stock must be a FIT or UBNT/OPEN container")
if fit[:4] != b"\xd0\x0d\xfe\xed" or len(fit) > max_b:
    raise SystemExit("error: invalid extracted stock FIT")
dst.write_bytes(fit)
RST_PY
  STOCK_SZ="$(file_size "$STOCK_FIT")"
  STOCK_SHA="$(sha256_file "$STOCK_FIT")"
  BS_FILE="$WORK_TMP/bs-stock-restore.bin"
  write_stock_bs8 "$INACTIVE_SLOT" "$BS_FILE"
  BS_SHA="$(sha256_file "$BS_FILE")"
  echo "Uploading official stock FIT ($STOCK_SZ B) to restore into slot $INACTIVE_SLOT ($INACTIVE_DEV)..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > /tmp/libreufi-restore-stock.fit" < "$STOCK_FIT"
  if [ "$NO_SWITCH" != "true" ]; then
    ssh "${SSH_OPTS[@]}" "$TARGET" "cat > /tmp/libreufi-bs-restore.bin" < "$BS_FILE"
  fi
  ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- "$INACTIVE_DEV" "$STOCK_SZ" "$STOCK_SHA" "$BS_DEV" "$BS_SHA" "$ACTIVE_SLOT" "$INACTIVE_SLOT" "$NO_SWITCH" <<'RST_EOF'
set -eu
FITDEV="$1"; FITSZ="$2"; FITSHA="$3"; BSDEV="$4"; BSSHA="$5"; ASLOT="$6"; SSLOT="$7"; NOSWITCH="$8"
UP_SHA="$(sha256sum /tmp/libreufi-restore-stock.fit | awk '{print $1}')"
if [ "$UP_SHA" != "$FITSHA" ]; then
  rm -f /tmp/libreufi-restore-stock.fit /tmp/libreufi-bs-restore.bin
  echo "error: stock FIT upload SHA-256 mismatch ($UP_SHA != $FITSHA)" >&2
  exit 1
fi
if command -v blockdev >/dev/null 2>&1; then
  for _bdev in /dev/mmcblk0 "$FITDEV" "$BSDEV"; do
    blockdev --setrw "$_bdev"
  done
fi
dd if=/tmp/libreufi-restore-stock.fit of="$FITDEV" bs=1M conv=fsync
sync
CHK_F="$(head -c "$FITSZ" "$FITDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK_F" != "$FITSHA" ]; then
  rm -f /tmp/libreufi-restore-stock.fit /tmp/libreufi-bs-restore.bin
  echo "error: stock FIT readback SHA-256 mismatch on $FITDEV" >&2
  exit 1
fi
if ! grep -q ' /tmp/log ' /proc/mounts && [ -b /dev/mmcblk0p6 ]; then
  mkdir -p /tmp/log
  mount -t ext4 /dev/mmcblk0p6 /tmp/log
fi
if [ -d /tmp/log/.libreufi/state ]; then
  printf '%s\n' "$SSLOT" > /tmp/log/.libreufi/state/fallback-slot
  printf '%s\n' "$SSLOT" > /tmp/log/.libreufi/state/stock-fallback-slot
  printf '%s\n' "$ASLOT" > /tmp/log/.libreufi/state/libreufi-slot
  sync
fi
if [ "$NOSWITCH" = "true" ]; then
  rm -f /tmp/libreufi-restore-stock.fit
  echo "Verified stock FIT readback ($CHK_F) in slot $SSLOT ($FITDEV); active slot $ASLOT unchanged."
  exit 0
fi
dd if=/tmp/libreufi-bs-restore.bin of="$BSDEV" bs=8 count=1 conv=fsync
sync
CHK_B="$(head -c 8 "$BSDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK_B" != "$BSSHA" ]; then
  echo "error: bs readback SHA-256 mismatch on $BSDEV ($CHK_B != $BSSHA)" >&2
  exit 1
fi
rm -f /tmp/libreufi-restore-stock.fit /tmp/libreufi-bs-restore.bin
echo "Verified stock FIT and bs readback. Rebooting into stock UniFi OS..."
( sleep 1; sync; reboot ) >/dev/null 2>&1 &
RST_EOF
  if [ "$NO_SWITCH" = "true" ]; then
    echo "Done. Restored verified stock UniFi OS into inactive slot $INACTIVE_SLOT ($INACTIVE_DEV); active libreUFI slot $ACTIVE_SLOT unchanged."
  else
    echo "Done. Rebooting $MODEL into stock UniFi OS (slot $INACTIVE_SLOT)."
  fi
  exit 0
fi

ACTIVE_MAGIC="$(ssh "${SSH_OPTS[@]}" "$TARGET" "hexdump -v -n 4 -e '1/1 \"%02x\"' '$ACTIVE_DEV' 2>/dev/null || true")"
if [ "$ACTIVE_MAGIC" != "d00dfeed" ]; then
  echo "error: active slot $ACTIVE_SLOT ($ACTIVE_DEV) lacks FIT magic d00dfeed (got '$ACTIVE_MAGIC')" >&2
  exit 1
fi

if [ "$IS_LIBREUFI" = "yes" ] && [ "$FORCE_UNCONFIRMED" != "true" ]; then
  CONFIRM_OK="$(ssh "${SSH_OPTS[@]}" "$TARGET" '
    B="$(cat /etc/libreufi/build-id 2>/dev/null || true)"
    C="$(cat /tmp/log/.libreufi/state/boot-confirmed 2>/dev/null || true)"
    [ -n "$B" ] && [ "$B" = "$C" ] && echo yes || echo "no:$B:$C"
  ')"
  if [ "$CONFIRM_OK" != "yes" ]; then
    echo "error: active libreUFI build is not boot-confirmed ($CONFIRM_OK); wait for boot-guard or pass --force-unconfirmed" >&2
    exit 1
  fi
fi

if [ "$SYNC_BACKUP_SLOT" = "true" ]; then
  if [ "$IS_LIBREUFI" != "yes" ]; then
    echo "error: --sync-backup-slot requires the target to be booted in confirmed libreUFI" >&2
    exit 1
  fi
  echo "Syncing backup slot $INACTIVE_SLOT ($INACTIVE_DEV) with $IMAGE_PATH ($IMG_SIZE B) without rebooting..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > /tmp/libreufi-sync.fit" < "$IMAGE_PATH"
  ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- "$INACTIVE_DEV" "$IMG_SIZE" "$LOCAL_SHA" "$ACTIVE_SLOT" "$INACTIVE_SLOT" <<'SYNC_EOF'
set -eu
FITDEV="$1"; FITSZ="$2"; FITSHA="$3"; ASLOT="$4"; BSLOT="$5"
UP_SHA="$(sha256sum /tmp/libreufi-sync.fit | awk '{print $1}')"
if [ "$UP_SHA" != "$FITSHA" ]; then
  rm -f /tmp/libreufi-sync.fit
  echo "error: sync FIT upload SHA-256 mismatch ($UP_SHA != $FITSHA)" >&2
  exit 1
fi
if command -v blockdev >/dev/null 2>&1; then
  for _bdev in /dev/mmcblk0 "$FITDEV"; do
    blockdev --setrw "$_bdev"
  done
fi
dd if=/tmp/libreufi-sync.fit of="$FITDEV" bs=1M conv=fsync
sync
CHK_F="$(head -c "$FITSZ" "$FITDEV" | sha256sum | awk '{print $1}')"
rm -f /tmp/libreufi-sync.fit
if [ "$CHK_F" != "$FITSHA" ]; then
  echo "error: sync FIT readback SHA-256 mismatch on $FITDEV ($CHK_F != $FITSHA)" >&2
  exit 1
fi
printf '%s\n' "$BSLOT" > /tmp/log/.libreufi/state/fallback-slot
printf '%s\n' "$BSLOT" > /tmp/log/.libreufi/state/stock-fallback-slot
printf '%s\n' "$ASLOT" > /tmp/log/.libreufi/state/libreufi-slot
sync
echo "Verified backup slot $BSLOT ($FITDEV) readback ($CHK_F)."
SYNC_EOF
  echo "Done. Both slots on $MODEL hold verified libreUFI images (active=$ACTIVE_SLOT, backup=$INACTIVE_SLOT)."
  exit 0
fi

STOCK_SLOT="$ACTIVE_SLOT"
STOCK_DEV="$ACTIVE_DEV"
LIBREUFI_SLOT="$INACTIVE_SLOT"

PUBKEY_PATH="$BUNDLE_DIR/udb_ipq53xx.pub.pem"
LIBREUFID_PATH="$BUNDLE_DIR/libreufid"
SEED_CFG_PATH="$BUNDLE_DIR/config.json"
for req in "$PUBKEY_PATH" "$LIBREUFID_PATH" "$SEED_CFG_PATH"; do
  if [ ! -s "$req" ]; then
    echo "error: missing required bundle artifact $req" >&2
    exit 1
  fi
  verify_bundle_sha "$req" >/dev/null
done
if [ -z "$UBOOT_DEV" ] || [ ! -s "$BACKUP_DIR/uboot.bin" ]; then
  echo "error: missing u-boot backup or device path; aborting before any write" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REKEYED_UBOOT="$WORK_TMP/uboot.rekeyed.elf"
UBOOT_REKEY_INPUT="$BACKUP_DIR/uboot.bin"
if [ -s "$BACKUP_DIR/uboot.stock.bin" ]; then
  UBOOT_REKEY_INPUT="$BACKUP_DIR/uboot.stock.bin"
fi
echo "Dual-key re-keying $UBOOT_REKEY_INPUT (keeping key-uap_ipq53xx untouched)..."
cargo run --quiet --manifest-path "$REPO_ROOT/Cargo.toml" --bin libreufi -- \
  uboot-rekey \
  --key-node key-udb_ipq53xx,key-uap_ipq53xx_512m \
  --input "$UBOOT_REKEY_INPUT" \
  --pubkey "$PUBKEY_PATH" \
  --output "$REKEYED_UBOOT"
UBOOT_SZ="$(file_size "$REKEYED_UBOOT")"
UBOOT_SHA="$(sha256_file "$REKEYED_UBOOT")"
CUR_UBOOT_SHA="$(sha256_file "$BACKUP_DIR/uboot.bin")"
NEED_UBOOT_WRITE="yes"
if [ "$UBOOT_SHA" = "$CUR_UBOOT_SHA" ]; then
  NEED_UBOOT_WRITE="no"
  echo "Dual-key u-boot already matches bundle signing key; skipping SPI-NOR write."
fi

REMOTE_UBOOT_NEW="/tmp/libreufi-uboot.rekeyed.elf"
REMOTE_UBOOT_ORIG="/tmp/libreufi-uboot.orig.elf"
REMOTE_FIT="/tmp/libreufi-u7.fit"
REMOTE_LIBREUFID="/tmp/libreufid"
REMOTE_SEED="/tmp/libreufi-seed.json"
BS_FILE="$WORK_TMP/bs-libreufi.bin"
write_stock_bs8 "$LIBREUFI_SLOT" "$BS_FILE"
BS_SHA="$(sha256_file "$BS_FILE")"
REMOTE_BS="/tmp/libreufi-bs.bin"

if [ "$NEED_UBOOT_WRITE" = "yes" ]; then
  echo "Uploading dual-key U-Boot ($UBOOT_SZ B), FIT ($IMG_SIZE B), and bootsel..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_UBOOT_NEW'" < "$REKEYED_UBOOT"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_UBOOT_ORIG'" < "$BACKUP_DIR/uboot.bin"
  REMOTE_UBOOT_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_UBOOT_NEW' | awk '{print \$1}'")"
  if [ "$REMOTE_UBOOT_SHA" != "$UBOOT_SHA" ]; then
    echo "error: remote u-boot upload SHA-256 verification failed; aborting before any write" >&2
    exit 1
  fi
else
  echo "Uploading FIT ($IMG_SIZE B) and bootsel for 1-reboot A/B OTA..."
fi

ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_FIT'" < "$IMAGE_PATH"
ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_BS'" < "$BS_FILE"
if [ "$IS_LIBREUFI" != "yes" ]; then
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_LIBREUFID' && chmod 755 '$REMOTE_LIBREUFID'" < "$LIBREUFID_PATH"
  ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$REMOTE_SEED'" < "$SEED_CFG_PATH"
fi

REMOTE_FIT_SHA="$(ssh "${SSH_OPTS[@]}" "$TARGET" "sha256sum '$REMOTE_FIT' | awk '{print \$1}'")"
if [ "$REMOTE_FIT_SHA" != "$LOCAL_SHA" ]; then
  echo "error: remote FIT upload SHA-256 verification failed; aborting before any write" >&2
  exit 1
fi

echo "Flashing libreUFI FIT to inactive slot $LIBREUFI_SLOT ($INACTIVE_DEV; keeping active slot $ACTIVE_SLOT intact) and switching bs..."
ssh "${SSH_OPTS[@]}" "$TARGET" sh -s -- \
  "$UBOOT_DEV" "$REMOTE_UBOOT_NEW" "$REMOTE_UBOOT_ORIG" "$UBOOT_SZ" "$UBOOT_SHA" \
  "$INACTIVE_DEV" "$REMOTE_FIT" "$IMG_SIZE" "$LOCAL_SHA" \
  "$BS_DEV" "$REMOTE_BS" "$BS_SHA" \
  "$STOCK_SLOT" "$LIBREUFI_SLOT" "$REMOTE_LIBREUFID" "$REMOTE_SEED" \
  "$NEED_UBOOT_WRITE" "$IS_LIBREUFI" <<'U7_EXEC_EOF'
set -eu
UBOOTDEV="$1"; RUNEW="$2"; RUORIG="$3"; USZ="$4"; USHA="$5"
FITDEV="$6"; RFIT="$7"; FITSZ="$8"; FITSHA="$9"
BSDEV="${10}"; RBS="${11}"; BSSHA="${12}"
SSLOT="${13}"; LSLOT="${14}"; RLF="${15}"; RSEED="${16}"
NEED_UB="${17}"; IS_LU="${18}"

if [ "$NEED_UB" = "yes" ]; then
  [ -x /sbin/mtd ] || { echo "error: /sbin/mtd missing" >&2; exit 1; }
  /sbin/mtd unlock u-boot 2>/dev/null || true
  /sbin/mtd write "$RUNEW" u-boot
  CHK_U="$(head -c "$USZ" "$UBOOTDEV" | sha256sum | awk '{print $1}')"
  if [ "$CHK_U" != "$USHA" ]; then
    /sbin/mtd write "$RUORIG" u-boot || true
    rm -f "$RUNEW" "$RUORIG" "$RFIT" "$RBS" "$RLF" "$RSEED"
    echo "error: u-boot readback SHA-256 mismatch ($CHK_U != $USHA); original u-boot restored" >&2
    exit 1
  fi
  echo "Verified dual-key u-boot readback ($CHK_U)."
fi

if command -v blockdev >/dev/null 2>&1; then
  for _bdev in /dev/mmcblk0 "$FITDEV" "$BSDEV"; do
    blockdev --setrw "$_bdev"
  done
fi
dd if="$RFIT" of="$FITDEV" bs=1M conv=fsync
sync
CHK_F="$(head -c "$FITSZ" "$FITDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK_F" != "$FITSHA" ]; then
  rm -f "$RUNEW" "$RUORIG" "$RFIT" "$RBS" "$RLF" "$RSEED"
  echo "error: FIT readback SHA-256 mismatch on $FITDEV ($CHK_F != $FITSHA); bs untouched" >&2
  exit 1
fi
echo "Verified libreUFI FIT readback on $FITDEV ($CHK_F)."

if ! grep -q ' /tmp/log ' /proc/mounts; then
  mkdir -p /tmp/log
  mount -t ext4 /dev/mmcblk0p6 /tmp/log
fi
mkdir -p /tmp/log/.libreufi/state /tmp/log/.libreufi/ssh
chmod 700 /tmp/log/.libreufi /tmp/log/.libreufi/state /tmp/log/.libreufi/ssh
if [ -d /tmp/log/.librefi ] && [ ! -L /tmp/log/.librefi ]; then
  cp -a /tmp/log/.librefi/. /tmp/log/.libreufi/ 2>/dev/null || true
  rm -rf /tmp/log/.librefi /tmp/log/librefi
fi
if [ -d /tmp/log/libreufi ] && [ ! -L /tmp/log/libreufi ]; then
  cp -a /tmp/log/libreufi/. /tmp/log/.libreufi/ 2>/dev/null || true
  rm -rf /tmp/log/libreufi
fi
ln -sfn .libreufi /tmp/log/libreufi
if [ "$IS_LU" != "yes" ]; then
  if [ -s "$RUORIG" ] && [ ! -s /tmp/log/.libreufi/state/uboot.stock.bin ]; then
    cp "$RUORIG" /tmp/log/.libreufi/state/uboot.stock.bin
    chmod 600 /tmp/log/.libreufi/state/uboot.stock.bin
  fi
  "$RLF" bootstrap-stock \
    --state-dir /tmp/log/.libreufi/state \
    --seed-config "$RSEED" \
    --system-cfg /tmp/system.cfg \
    --mgmt-cfg /etc/persistent/cfg/mgmt
else
  echo "Preserving existing libreUFI state (active.json + inform-session.json) across A/B OTA."
fi
printf '%s\n' "$SSLOT" > /tmp/log/.libreufi/state/fallback-slot
printf '%s\n' "$SSLOT" > /tmp/log/.libreufi/state/stock-fallback-slot
printf '%s\n' "$LSLOT" > /tmp/log/.libreufi/state/libreufi-slot
rm -f /tmp/log/.libreufi/state/boot-confirmed /tmp/log/.libreufi/boot-guard-revert.log
sync

dd if="$RBS" of="$BSDEV" bs=8 count=1 conv=fsync
sync
CHK_B="$(head -c 8 "$BSDEV" | sha256sum | awk '{print $1}')"
if [ "$CHK_B" != "$BSSHA" ]; then
  echo "error: bs readback SHA-256 mismatch on $BSDEV ($CHK_B != $BSSHA)" >&2
  exit 1
fi
echo "Verified bs readback ($CHK_B). Rebooting into libreUFI slot $LSLOT (fallback slot $SSLOT preserved)..."
rm -f "$RUNEW" "$RUORIG" "$RFIT" "$RBS" "$RLF" "$RSEED"
( sleep 1; sync; reboot ) >/dev/null 2>&1 &
U7_EXEC_EOF
echo "Done. Rebooting $MODEL into libreUFI slot $LIBREUFI_SLOT (fallback slot $STOCK_SLOT preserved; 240s boot-guard active)."

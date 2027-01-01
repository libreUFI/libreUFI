#!/usr/bin/env bash
set -euo pipefail

# Build a personalized libreUFI OpenWrt AP firmware bundle from a local site.toml.
# Keeps site configs and build outputs outside Git; warns before baking Wi-Fi PSKs into /nix/store.

usage() {
  cat <<'EOF'
usage: build-site-ap.sh --model <slug> --device <name> --site <site.toml> [options]

Required:
  --model <slug>          AP model slug (u6-plus, u6-lr-v2, u6-pro, uap-ac-mesh-pro, u7-pro-xg, u7-pro-xgs)
  --device <name>         Device key under [devices.<name>] in site.toml
  --site <path>           Path to local site TOML file

Options:
  --stock-firmware <path> Stock UniFi FIT or UBNT/OPEN container (required for de-unified u7-pro-xg / u7-pro-xgs)
  --signing-key-dir <dir> Persistent RSA-2048 FIT signing key directory for U7 (default: ./keys/u7-signing)
  --out <path>            Output symlink path (default: ./result-<device>)
  --allow-store-secrets   Allow plaintext Wi-Fi passphrase fields to enter /nix/store
  -h, --help              Show this help message
EOF
}

MODEL=""
DEVICE=""
SITE_FILE=""
STOCK_FW=""
SIGNING_KEY_DIR=""
OUT_LINK=""
ALLOW_STORE_SECRETS="false"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --model) MODEL="${2:-}"; shift 2 ;;
    --device) DEVICE="${2:-}"; shift 2 ;;
    --site) SITE_FILE="${2:-}"; shift 2 ;;
    --stock-firmware) STOCK_FW="${2:-}"; shift 2 ;;
    --signing-key-dir) SIGNING_KEY_DIR="${2:-}"; shift 2 ;;
    --out) OUT_LINK="${2:-}"; shift 2 ;;
    --allow-store-secrets) ALLOW_STORE_SECRETS="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$MODEL" ] || [ -z "$DEVICE" ] || [ -z "$SITE_FILE" ]; then
  echo "error: --model, --device, and --site are required" >&2
  usage >&2
  exit 2
fi

if [ ! -f "$SITE_FILE" ]; then
  echo "error: site file not found: $SITE_FILE" >&2
  exit 1
fi

if [ -z "$OUT_LINK" ]; then
  OUT_LINK="./result-${DEVICE}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ABS_SITE="$(cd "$(dirname "$SITE_FILE")" && pwd)/$(basename "$SITE_FILE")"

if [ "$ALLOW_STORE_SECRETS" != "true" ] && grep -qE '^[[:space:]]*passphrase[[:space:]]*=' "$ABS_SITE"; then
  echo "error: $ABS_SITE contains plaintext 'passphrase ='." >&2
  echo "Keep Wi-Fi PSKs out of /nix/store and push WLAN secrets later via 'libreufi apply' over SSH," >&2
  echo "or re-run with --allow-store-secrets if you intentionally want them in the build store." >&2
  exit 1
fi

if command -v cargo >/dev/null 2>&1; then
  cargo run --quiet --manifest-path "$REPO_ROOT/Cargo.toml" --bin libreufi -- validate -f "$ABS_SITE"
fi

echo "Building personalized libreUFI firmware for device '$DEVICE' ($MODEL) -> $OUT_LINK"
case "$MODEL" in
  u7-pro-xg|u7-pro-xgs|u7proxg|u7proxgs|uapa6a9|uapa6ae)
    if [ -z "$STOCK_FW" ] || [ ! -f "$STOCK_FW" ]; then
      echo "error: --stock-firmware <path> is required for model '$MODEL'" >&2
      exit 1
    fi
    if [ -z "$SIGNING_KEY_DIR" ]; then
      SIGNING_KEY_DIR="$REPO_ROOT/keys/u7-signing"
    fi
    mkdir -p "$SIGNING_KEY_DIR"
    chmod 700 "$SIGNING_KEY_DIR"
    if [ ! -s "$SIGNING_KEY_DIR/udb_ipq53xx.key" ] || [ ! -s "$SIGNING_KEY_DIR/udb_ipq53xx.crt" ]; then
      echo "Generating persistent site U7 FIT signing keypair in $SIGNING_KEY_DIR..."
      openssl genrsa -out "$SIGNING_KEY_DIR/udb_ipq53xx.key" 2048 >/dev/null 2>&1
      chmod 600 "$SIGNING_KEY_DIR/udb_ipq53xx.key"
      openssl req -batch -new -x509 -days 3650 \
        -key "$SIGNING_KEY_DIR/udb_ipq53xx.key" \
        -out "$SIGNING_KEY_DIR/udb_ipq53xx.crt" \
        -subj "/CN=libreufi-site-udb-ipq53xx/" >/dev/null 2>&1
    fi
    ABS_KEY_DIR="$(cd "$SIGNING_KEY_DIR" && pwd)"
    ABS_STOCK="$(cd "$(dirname "$STOCK_FW")" && pwd)/$(basename "$STOCK_FW")"
    nix build --impure -o "$OUT_LINK" --expr "
      let
        flake = builtins.getFlake \"git+file://${REPO_ROOT}\";
        sitePath = builtins.path { path = ${ABS_SITE}; name = \"libreufi-site.toml\"; };
        stockPath = builtins.path { path = ${ABS_STOCK}; name = \"libreufi-u7-stock.fit\"; };
        keyPath = builtins.path { path = ${ABS_KEY_DIR}; name = \"libreufi-u7-signing-keys\"; };
      in flake.lib.mkU7DeunifiedFirmware {
        model = \"${MODEL}\";
        deviceName = \"${DEVICE}\";
        siteJson = sitePath;
        stockFirmware = stockPath;
        signingKeyDir = keyPath;
      }
    "
    ;;
  *)
    nix build --impure -o "$OUT_LINK" --expr "
      let
        flake = builtins.getFlake \"git+file://${REPO_ROOT}\";
        sitePath = builtins.path { path = ${ABS_SITE}; name = \"libreufi-site.toml\"; };
      in flake.lib.mkOpenwrtApFirmware {
        model = \"${MODEL}\";
        deviceName = \"${DEVICE}\";
        siteJson = sitePath;
      }
    "
    ;;
esac
echo "Done. Output bundle: $OUT_LINK"
cat "$OUT_LINK/SHA256SUMS"

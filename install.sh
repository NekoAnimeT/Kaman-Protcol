#!/usr/bin/env bash
# Kaman installer / updater.
# One-line install (downloads binary or builds from source):
#   curl -fsSL https://raw.githubusercontent.com/NekoAnimeT/Kaman-Protcol/main/install.sh | sudo bash
# From a release tarball / clone:
#   sudo ./install.sh [--port 443] [--host IP] [--user amir]
#   sudo ./install.sh --update        # replace binary, keep config/users/keys
set -euo pipefail
KAMAN_REPO="${KAMAN_REPO:-NekoAnimeT/Kaman-Protcol}"
RAW="https://raw.githubusercontent.com/$KAMAN_REPO/main"
RELEASE="https://github.com/$KAMAN_REPO/releases/latest/download"
if [ -f "$0" ]; then cd "$(dirname "$0")"; fi

PORT=""; HOST=""; USER_NAME="amir"; UPDATE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --update) UPDATE=1; shift ;;
    --port) PORT="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --user) USER_NAME="$2"; shift 2 ;;
    -h|--help) grep '^#' "$0" | head -5; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo ./install.sh" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }


# --- preflight -------------------------------------------------------------
if [ ! -e /dev/net/tun ]; then
  echo "ERROR: /dev/net/tun not found. This server/container cannot run a TUN VPN" >&2
  echo "(on OpenVZ/LXC ask the provider to enable TUN, or use a KVM VPS)." >&2
  exit 1
fi
# Install missing basics on Debian/Ubuntu.
MISSING=""
command -v ip >/dev/null || MISSING="$MISSING iproute2"
command -v iptables >/dev/null || MISSING="$MISSING iptables"
command -v curl >/dev/null || MISSING="$MISSING curl"
if [ -n "$MISSING" ] && command -v apt-get >/dev/null; then
  echo "installing dependencies:$MISSING"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $MISSING
fi
# Handshake uses timestamps; keep the clock synced.
timedatectl set-ntp true >/dev/null 2>&1 || true
if [ -f /etc/kaman/server.json ]; then
  echo "existing Kaman install found: keys, users and port will be preserved"
fi

udp_free() { ! ss -lun 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$1$"; }

# --- smart port suggestion ---------------------------------------------------
if [ -z "$PORT" ] && [ ! -f /etc/kaman/server.json ]; then
  SUGGESTED=""; REASON=""
  for cand in "443 best stealth, same port as HTTPS/QUIC" \
              "8443 HTTPS-alternate, usually open" \
              "2053 Cloudflare-friendly alternate" \
              "2083 Cloudflare-friendly alternate" \
              "51820 WireGuard-style high port"; do
    set -- $cand; p="$1"; shift
    if udp_free "$p"; then SUGGESTED="$p"; REASON="$*"; break; fi
    echo "port $p/udp is in use, skipping"
  done
  if [ -z "$SUGGESTED" ]; then
    SUGGESTED=$((20000 + RANDOM % 40000)); REASON="random high port"
  fi
  echo "Suggested port: $SUGGESTED/udp ($REASON)"
  if [ -t 0 ]; then
    printf "Press Enter to accept, or type another port: "
    read -r ANSWER || ANSWER=""
    if [ -n "$ANSWER" ]; then PORT="$ANSWER"; else PORT="$SUGGESTED"; fi
  else
    PORT="$SUGGESTED"
  fi
  case "$PORT" in *[!0-9]*|"") echo "invalid port: $PORT" >&2; exit 1;; esac
  if ! udp_free "$PORT"; then
    echo "WARNING: $PORT/udp looks in use by another service."
    if [ -t 0 ]; then
      printf "Continue anyway? [y/N] "; read -r ANSWER || ANSWER=""
      case "$ANSWER" in y|Y|yes) ;; *) echo "cancelled"; exit 1;; esac
    fi
  fi
fi
[ -n "$PORT" ] || PORT=443

# --- public host detection ---------------------------------------------------
if [ -z "$HOST" ]; then
  HOST="$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 4 https://ifconfig.me 2>/dev/null || true)"
  if [ -n "$HOST" ]; then
    echo "Detected public IP: $HOST"
    if [ -t 0 ]; then
      printf "Press Enter to use it in client links, or type a domain/IP: "
      read -r ANSWER || ANSWER=""
      [ -n "$ANSWER" ] && HOST="$ANSWER"
    fi
  fi
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

# --- acquire the kaman binary ------------------------------------------------
# Order: bundled in tarball -> GitHub Release asset -> build from local
# source -> download source from GitHub and build (Go fetched if needed).
ensure_go() {
  if command -v go >/dev/null; then command -v go; return; fi
  if [ ! -x /tmp/kaman-go/go/bin/go ]; then
    echo "downloading Go toolchain to build from source..." >&2
    mkdir -p /tmp/kaman-go
    curl -fsSL "https://go.dev/dl/go1.24.5.linux-$ARCH.tar.gz" | tar -xz -C /tmp/kaman-go
  fi
  echo /tmp/kaman-go/go/bin/go
}
build_from() { # $1 = source dir
  local go_bin; go_bin="$(ensure_go)"
  echo "building kaman from source in $1 ..." >&2
  (cd "$1" && CGO_ENABLED=0 "$go_bin" build -trimpath -ldflags='-s -w' \
     -o /tmp/kaman-build ./cmd/kaman)
  echo /tmp/kaman-build
}
BIN_SRC=""
for candidate in "bin/kaman-linux-$ARCH" "kaman-linux-$ARCH" "./kaman"; do
  if [ -f "$candidate" ]; then BIN_SRC="$candidate"; break; fi
done
if [ -z "$BIN_SRC" ]; then
  if curl -fsSL "$RELEASE/kaman-linux-$ARCH" -o /tmp/kaman-download 2>/dev/null \
     && chmod +x /tmp/kaman-download && /tmp/kaman-download version >/dev/null 2>&1; then
    echo "downloaded prebuilt binary from GitHub Release"
    BIN_SRC=/tmp/kaman-download
  elif [ -f go.mod ] && [ -d cmd/kaman ]; then
    BIN_SRC="$(build_from "$PWD")"
  else
    echo "downloading Kaman source from GitHub..."
    rm -rf /tmp/kaman-src && mkdir -p /tmp/kaman-src
    curl -fsSL "https://codeload.github.com/$KAMAN_REPO/tar.gz/refs/heads/main" \
      | tar -xz -C /tmp/kaman-src --strip-components=1
    BIN_SRC="$(build_from /tmp/kaman-src)"
  fi
fi
chmod +x "$BIN_SRC"
echo "installing $("$BIN_SRC" version) ($ARCH)"

mkdir -p /usr/local/lib/kaman /etc/kaman
chmod 700 /etc/kaman

# Backup for rollback (binary + config), kept across updates.
if [ -x /usr/local/bin/kaman ]; then
  cp -f /usr/local/bin/kaman /usr/local/lib/kaman/kaman.prev
fi
if [ -f /etc/kaman/server.json ]; then
  tar -czf "/usr/local/lib/kaman/config-backup-$(date +%Y%m%d-%H%M%S).tar.gz" -C /etc kaman 2>/dev/null || true
fi

install -m 0755 "$BIN_SRC" /usr/local/bin/kaman
# Helper scripts: local copy when present, otherwise fetch from GitHub
# (one-line curl install has no local files).
install_script() { # $1 = repo-relative path, $2 = destination
  if [ -f "$1" ]; then
    install -m 0755 "$1" "$2"
  elif [ -f "/tmp/kaman-src/$1" ]; then
    install -m 0755 "/tmp/kaman-src/$1" "$2"
  else
    curl -fsSL "$RAW/$1" -o "$2" && chmod 0755 "$2"
  fi
}
install_script scripts/kamanctl.sh /usr/local/bin/kamanctl
install_script scripts/nat.sh /usr/local/lib/kaman/nat.sh
install_script install.sh /usr/local/lib/kaman/install.sh
install_script uninstall.sh /usr/local/lib/kaman/uninstall.sh
mkdir -p /usr/local/lib/kaman/scripts
install_script scripts/kamanctl.sh /usr/local/lib/kaman/scripts/kamanctl.sh
install_script scripts/nat.sh /usr/local/lib/kaman/scripts/nat.sh

# Create config + first user if absent; never overwrite existing keys/users.
INIT_ARGS=(ctl init --port "$PORT" --user "$USER_NAME")
[ -n "$HOST" ] && INIT_ARGS+=(--host "$HOST")
/usr/local/bin/kaman "${INIT_ARGS[@]}"

cat > /etc/systemd/system/kaman.service <<'UNIT'
[Unit]
Description=Kaman stealth tunnel protocol server
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
ExecStartPre=/usr/local/lib/kaman/nat.sh up
ExecStart=/usr/local/bin/kaman server --config /etc/kaman/server.json
ExecStopPost=/usr/local/lib/kaman/nat.sh down
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-kaman.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null || true

# Open the UDP port if ufw is active.
LISTEN_PORT="$(grep -o '":[0-9]*"' /etc/kaman/server.json | head -1 | tr -d ':"' || echo "$PORT")"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "${LISTEN_PORT:-$PORT}/udp" comment "kaman" >/dev/null || true
  echo "ufw: allowed ${LISTEN_PORT:-$PORT}/udp"
fi

systemctl daemon-reload
systemctl enable kaman >/dev/null 2>&1 || true
systemctl restart kaman
sleep 1
if ! systemctl is-active --quiet kaman; then
  echo "kaman failed to start; recent logs:" >&2
  journalctl -u kaman -n 30 --no-pager >&2 || true
  if [ "$UPDATE" -eq 1 ] && [ -x /usr/local/lib/kaman/kaman.prev ]; then
    echo "rolling back to previous binary..." >&2
    install -m 0755 /usr/local/lib/kaman/kaman.prev /usr/local/bin/kaman
    systemctl restart kaman || true
  fi
  exit 1
fi

echo
echo "Kaman is running on UDP port ${LISTEN_PORT:-$PORT}."
echo "Open the panel menu any time by typing:  kaman"
echo "Or manage it directly (no web panel needed):"
echo "  kamanctl status"
echo "  kamanctl user add <name>      # create user + print kaman:// link"
echo "  kamanctl user list"
echo "  kamanctl user link <name>     # show link again"
echo "  kamanctl user remove <name>"
echo "  kamanctl logs                 # live logs"
echo "  kamanctl restart"
echo "  kamanctl update <tarball>     # update from a new release tarball"
echo "  kamanctl uninstall [--purge]  # remove (config kept unless --purge)"

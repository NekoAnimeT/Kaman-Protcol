#!/usr/bin/env bash
# kamanctl — manage Kaman on the server itself (no web panel).
set -euo pipefail
BIN=/usr/local/bin/kaman
LIB=/usr/local/lib/kaman

case "${1:-menu}" in
  menu)    exec "$BIN" menu ;;
  status)
    "$BIN" ctl status
    echo -n "service:     "
    systemctl is-active kaman 2>/dev/null || echo "not running"
    ss -lunp 2>/dev/null | grep -E 'kaman|:(443)\b' | head -3 || true
    ;;
  logs)    shift; journalctl -u kaman -f "$@" ;;
  restart) systemctl restart kaman; echo "kaman restarted" ;;
  start)   systemctl start kaman; echo "kaman started" ;;
  stop)    systemctl stop kaman; echo "kaman stopped" ;;
  user)    shift; exec "$BIN" ctl user "$@" ;;
  update)
    shift
    SRC="${1:-}"
    if [ -z "$SRC" ]; then
      echo "usage: kamanctl update <release-tarball.tar.gz | extracted-dir>" >&2
      echo "Download the new release, then run this with its path." >&2
      exit 2
    fi
    if [ -d "$SRC" ]; then
      exec "$SRC/install.sh" --update
    elif [ -f "$SRC" ]; then
      TMP="$(mktemp -d)"
      tar -xzf "$SRC" -C "$TMP"
      DIR="$(find "$TMP" -maxdepth 2 -name install.sh -printf '%h\n' | head -1)"
      [ -n "$DIR" ] || { echo "install.sh not found in tarball" >&2; exit 1; }
      "$DIR/install.sh" --update
      rm -rf "$TMP"
    else
      echo "not found: $SRC" >&2; exit 1
    fi
    ;;
  uninstall)
    shift
    exec "$LIB/uninstall.sh" "$@"
    ;;
  version) exec "$BIN" version ;;
  *)
    cat <<'EOF'
kamanctl — manage Kaman on this server
  kamanctl status
  kamanctl user add <name> [--host IP]
  kamanctl user list
  kamanctl user link <name> [--host IP]
  kamanctl user remove <name>
  kamanctl logs | restart | start | stop
  kamanctl update <tarball|dir>
  kamanctl uninstall [--purge]
EOF
    ;;
esac

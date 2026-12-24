#!/usr/bin/env bash
# Kaman uninstaller. Config and keys are kept unless --purge is given.
#   sudo ./uninstall.sh [--purge] [--yes]
set -euo pipefail
PURGE=0; YES=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --yes|-y) YES=1 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root: sudo ./uninstall.sh" >&2; exit 1; }

if [ "$YES" -ne 1 ]; then
  if [ "$PURGE" -eq 1 ]; then
    printf "Remove Kaman AND delete /etc/kaman (keys and users)? [y/N] "
  else
    printf "Remove Kaman? Config in /etc/kaman will be kept. [y/N] "
  fi
  read -r answer
  case "$answer" in y|Y|yes|YES) ;; *) echo "cancelled"; exit 0 ;; esac
fi

systemctl stop kaman 2>/dev/null || true
systemctl disable kaman 2>/dev/null || true
[ -x /usr/local/lib/kaman/nat.sh ] && /usr/local/lib/kaman/nat.sh down || true
rm -f /etc/systemd/system/kaman.service /etc/sysctl.d/99-kaman.conf
systemctl daemon-reload 2>/dev/null || true
rm -f /usr/local/bin/kaman /usr/local/bin/kamanctl
rm -rf /usr/local/lib/kaman
if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/kaman
  echo "Kaman removed, config deleted."
else
  echo "Kaman removed. Config kept in /etc/kaman (reinstalling will reuse keys and users)."
  echo "Delete it with: sudo rm -rf /etc/kaman"
fi

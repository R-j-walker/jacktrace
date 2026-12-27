#!/usr/bin/env bash
set -euo pipefail

# JackTrace (Raspberry Pi 4 Network Tester) — Phase 1 + Phase 2 Setup
# Usage on Raspberry Pi OS Lite (Bookworm / Trixie):
#   sudo bash scripts/setup_pi.sh [eth0]

IFACE="${1:-eth0}"
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo bash scripts/setup_pi.sh"
  exit 1
fi

if [[ ! "${IFACE}" =~ ^[a-zA-Z][a-zA-Z0-9_-]{1,14}$ ]]; then
  echo "ERROR: Invalid Ethernet interface name '${IFACE}'" >&2
  exit 1
fi

echo "==> [1/6] Installing Linux networking packages (lldpd, ethtool, arp-scan, ieee-data, iw, iperf3, traceroute, bluez, nmap, nftables)..."
apt-get update -qq
apt-get install -y lldpd ethtool iproute2 iputils-ping tcpdump arp-scan ieee-data iw iperf3 traceroute bluez nmap nftables python3-venv python3-pip

echo "==> [2/6] Configuring lldpd to enable LLDP, LLDP-MED, Cisco CDP, EDP, FDP & SONMP..."
cat >/etc/default/lldpd <<'EOF'
# Enable Cisco CDP (-c), Extreme EDP (-e), Foundry FDP (-f), Nortel SONMP (-s)
DAEMON_ARGS="-c -e -f -s"
EOF

mkdir -p /etc/lldpd.d
cat >/etc/lldpd.d/nettester.conf <<EOF
configure system interface pattern ${IFACE},eth*,en*,!wl*
configure med fast-start enable
configure dot3 power pd supported enabled powerpairs signal class class-4 type 2 source pse priority low requested 13000 allocated 25500
EOF

systemctl enable lldpd
systemctl restart lldpd

echo "==> [3/6] Ensuring IP forwarding is off, preventing dual-NIC ARP flux, & avoiding eth0 boot stalls..."
sysctl -w net.ipv4.ip_forward=0 >/dev/null || true
cat >/etc/sysctl.d/99-jacktrace-arp.conf <<'EOF'
# Prevent Linux ARP flux when wired and Wi-Fi interfaces share an L2 subnet & harden L3
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.default.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.default.arp_announce = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
EOF
sysctl -p /etc/sysctl.d/99-jacktrace-arp.conf >/dev/null || true
systemctl disable NetworkManager-wait-online.service 2>/dev/null || true
systemctl disable systemd-networkd-wait-online.service 2>/dev/null || true

echo "==> [4/6] Ensuring pinned tailcat v0.8.0 binary for ephemeral WireGuard/DERP tunnels..."
TAILCAT_VERSION="0.8.0"
if ! command -v tailcat >/dev/null 2>&1; then
  ARCH="$(uname -m)"
  case "${ARCH}" in
    aarch64|arm64)
      TC_ARCH="arm64"
      TC_SHA256="15146751ae42730c93fa13ebf609c462c8d167bcfda0b67f8f9c337eb4981e99"
      ;;
    armv7l)
      TC_ARCH="armv7"
      TC_SHA256="9800b51d054fca66aacf9d44ea48f42a7adb88707648fa2ace1260391f1bef26"
      ;;
    x86_64|amd64)
      TC_ARCH="amd64"
      TC_SHA256="46a243659c28249f42702ecad4af136a388d5c8f7a77a7eaaa77f98495d5ba61"
      ;;
    *)
      TC_ARCH=""
      TC_SHA256=""
      ;;
  esac
  if [[ -n "${TC_ARCH}" && -n "${TC_SHA256}" ]]; then
    TC_URL="https://github.com/tailscale/tailcat/releases/download/v${TAILCAT_VERSION}/tailcat_${TAILCAT_VERSION}_linux_${TC_ARCH}.tar.gz"
    TMP_TC="$(mktemp -d)"
    if curl -fsSL --max-time 30 "${TC_URL}" -o "${TMP_TC}/tailcat.tgz"; then
      if echo "${TC_SHA256}  ${TMP_TC}/tailcat.tgz" | sha256sum -c -; then
        tar --no-same-owner --no-same-permissions -xzf "${TMP_TC}/tailcat.tgz" -C "${TMP_TC}"
        TC_BIN="$(find "${TMP_TC}" -type f -name tailcat | head -n1 || true)"
        if [[ -n "${TC_BIN}" ]]; then
          install -m 0755 "${TC_BIN}" /usr/local/bin/tailcat
          echo "    Installed tailcat v${TAILCAT_VERSION} to /usr/local/bin/tailcat"
        fi
      else
        echo "    [warn] tailcat SHA-256 verification failed — skipping install" >&2
      fi
    else
      echo "    [warn] tailcat download failed (offline?) — skipping optional tailcat install"
    fi
    rm -rf "${TMP_TC}"
  fi
fi

echo "==> [5/6] Updating Python virtual environment in ${APP_DIR}/.venv..."
python3 -m venv "${APP_DIR}/.venv"
"${APP_DIR}/.venv/bin/pip" install --no-cache-dir -r "${APP_DIR}/requirements.txt" -q

echo "==> [6/6] Updating and restarting pi-nettester systemd service on port 8080..."
python3 - "${APP_DIR}/systemd/pi-nettester.service" "/etc/systemd/system/pi-nettester.service" "${APP_DIR}" "${IFACE}" <<'PY'
import pathlib, sys
src, dst, app_dir, iface = sys.argv[1:5]
txt = pathlib.Path(src).read_text(encoding="utf-8")
txt = txt.replace("__APP_DIR__", app_dir).replace("__IFACE__", iface)
pathlib.Path(dst).write_text(txt, encoding="utf-8")
PY

systemctl daemon-reload
systemctl enable pi-nettester.service
systemctl restart pi-nettester.service

WLAN_IP="$(ip -4 -br addr show wlan0 2>/dev/null | awk '{print $3}' | cut -d/ -f1 || true)"
ALL_IPS="$(hostname -I | xargs)"

echo ""
echo "============================================================"
echo " JackTrace (Phase 2) is LIVE!"
echo " Monitored Test Port : ${IFACE}"
if [[ -n "${WLAN_IP}" ]]; then
  echo " Bench Web UI (Wi-Fi): http://${WLAN_IP}:8080"
  echo " PDF Audit Report    : http://${WLAN_IP}:8080/api/audit/report.pdf"
  echo " 800x480 Kiosk URL   : http://${WLAN_IP}:8080/?kiosk=1"
else
  echo " Bench Web UI        : http://${ALL_IPS%% *}:8080"
fi
echo " Service Logs        : sudo journalctl -u pi-nettester -f"
echo "============================================================"

#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH}"

# JackTrace — x86_64 Linux & GPD Pocket 3 Provisioning Script
# Tested on Debian 13 (Trixie), Debian 12 (Bookworm), and Ubuntu 24.04 LTS.
#
# Usage:
#   sudo bash scripts/setup_x86.sh [--iface enp2s0] [--mode desktop|kiosk] [--profile generic|gpd-pocket3]
#
# Examples:
#   sudo bash scripts/setup_x86.sh --profile gpd-pocket3 --mode desktop
#   sudo bash scripts/setup_x86.sh --profile gpd-pocket3 --mode kiosk

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/jacktrace"
KIOSK_USER="jacktrace-kiosk"
IFACE=""
MODE="desktop"
PROFILE="generic"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface)
      IFACE="${2:-}"
      shift 2
      ;;
    --mode)
      MODE="${2:-desktop}"
      shift 2
      ;;
    --profile)
      PROFILE="${2:-generic}"
      shift 2
      ;;
    -h|--help)
      sed -n '3,14p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo bash scripts/setup_x86.sh [--profile gpd-pocket3] [--mode desktop|kiosk]"
  exit 1
fi

if [[ "${MODE}" != "desktop" && "${MODE}" != "kiosk" ]]; then
  echo "Invalid --mode '${MODE}'; expected 'desktop' or 'kiosk'"
  exit 1
fi

if [[ "${PROFILE}" != "generic" && "${PROFILE}" != "gpd-pocket3" ]]; then
  echo "Invalid --profile '${PROFILE}'; expected 'generic' or 'gpd-pocket3'"
  exit 1
fi

detect_wired_iface() {
  local p name real
  for p in /sys/class/net/*; do
    name="$(basename "${p}")"
    [[ "${name}" == "lo" ]] && continue
    [[ -e "${p}/wireless" || -e "${p}/phy80211" ]] && continue
    real="$(readlink -f "${p}" 2>/dev/null || echo "")"
    [[ "${real}" == *"/virtual/"* ]] && continue
    echo "${name}"
    return 0
  done
  echo "eth0"
}

detect_wifi_iface() {
  local p name real
  for p in /sys/class/net/*; do
    name="$(basename "${p}")"
    [[ "${name}" == "lo" ]] && continue
    if [[ -e "${p}/wireless" || -e "${p}/phy80211" ]]; then
      real="$(readlink -f "${p}" 2>/dev/null || echo "")"
      [[ "${real}" == *"/virtual/"* ]] && continue
      echo "${name}"
      return 0
    fi
  done
  echo "wlan0"
}

if [[ -z "${IFACE}" ]]; then
  IFACE="$(detect_wired_iface)"
fi
if [[ ! "${IFACE}" =~ ^[a-zA-Z][a-zA-Z0-9_-]{1,14}$ ]]; then
  echo "ERROR: Invalid Ethernet interface name '${IFACE}'" >&2
  exit 1
fi
WIFI_IFACE="$(detect_wifi_iface)"

echo "==> [1/6] Installing Linux networking packages (iface=${IFACE}, wifi=${WIFI_IFACE}, profile=${PROFILE}, mode=${MODE})..."
apt-get update -qq
apt-get install -y \
  lldpd ethtool iproute2 iputils-ping tcpdump arp-scan ieee-data iw \
  iperf3 traceroute bluez nmap nftables network-manager rsync python3-venv python3-pip curl

if apt-cache show firmware-iwlwifi >/dev/null 2>&1; then
  apt-get install -y firmware-iwlwifi || true
fi

echo "==> [2/6] Configuring lldpd for LLDP, LLDP-MED, CDP, EDP, FDP & SONMP..."
cat >/etc/default/lldpd <<'EOF'
# Enable Cisco CDP (-c), Extreme EDP (-e), Foundry FDP (-f), Nortel SONMP (-s)
DAEMON_ARGS="-c -e -f -s"
EOF

mkdir -p /etc/lldpd.d
cat >/etc/lldpd.d/nettester.conf <<EOF
configure system interface pattern ${IFACE},eth*,en*,!wl*
configure med fast-start enable
EOF

systemctl enable lldpd
systemctl restart lldpd

echo "==> [3/6] Enforcing ip_forward=0, anti-ARP-flux sysctls, nftables firewall, NetworkManager wired management & fast boot..."
sysctl -w net.ipv4.ip_forward=0 >/dev/null || true
cat >/etc/sysctl.d/99-jacktrace-arp.conf <<'EOF'
# Prevent Linux ARP flux when wired and Wi-Fi interfaces share an L2 subnet & harden L3
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.default.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.default.arp_announce = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
sysctl -p /etc/sysctl.d/99-jacktrace-arp.conf >/dev/null || true

cat >/etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f
# Default JackTrace firewall: block inbound Web UI (8080) on wired Ethernet/USB/bridge test ports.
# Users can opt in via System -> Remote UI ("Wired Web UI") or NETTESTER_ALLOW_WIRED_UI=1.
add table inet jacktrace_fw
flush table inet jacktrace_fw
table inet jacktrace_fw {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname { "eth*", "en*", "usb*", "br0" } ct state established,related accept
        iifname { "eth*", "en*", "usb*", "br0" } tcp dport 8080 drop
    }
}
EOF
systemctl enable --now nftables.service || true

mkdir -p /etc/NetworkManager/conf.d
cat >/etc/NetworkManager/conf.d/99-jacktrace-managed.conf <<'EOF'
[ifupdown]
managed=true
EOF
systemctl reload NetworkManager 2>/dev/null || systemctl restart NetworkManager 2>/dev/null || true
systemctl disable NetworkManager-wait-online.service 2>/dev/null || true
systemctl disable systemd-networkd-wait-online.service 2>/dev/null || true

echo "==> [4/6] Ensuring pinned tailcat v0.8.0 binary for ephemeral WireGuard/DERP tunnels..."
TAILCAT_VERSION="0.8.0"
if ! command -v tailcat >/dev/null 2>&1; then
  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64|amd64)
      TC_ARCH="amd64"
      TC_SHA256="46a243659c28249f42702ecad4af136a388d5c8f7a77a7eaaa77f98495d5ba61"
      ;;
    aarch64|arm64)
      TC_ARCH="arm64"
      TC_SHA256="15146751ae42730c93fa13ebf609c462c8d167bcfda0b67f8f9c337eb4981e99"
      ;;
    *)
      TC_ARCH=""
      TC_SHA256=""
      ;;
  esac
  if [[ -n "${TC_ARCH}" && -n "${TC_SHA256}" ]]; then
    TC_URL="https://github.com/tailscale/tailcat/releases/download/v${TAILCAT_VERSION}/tailcat_${TAILCAT_VERSION}_linux_${TC_ARCH}.tar.gz"
    TMP_TC="$(mktemp -d)"
    if curl -fsSL --proto '=https' --tlsv1.2 --max-time 30 "${TC_URL}" -o "${TMP_TC}/tailcat.tgz"; then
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

echo "==> [5/6] Syncing JackTrace to ${INSTALL_DIR} (root:root) & configuring pi-nettester.service..."
mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/data"
if [[ "$(realpath "${SRC_DIR}")" != "$(realpath "${INSTALL_DIR}")" ]]; then
  rsync -a --delete --no-owner --no-group \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    --exclude='.pytest_cache' \
    --exclude='data' \
    --exclude='.venv' \
    --exclude='.git' \
    --exclude='*.pcap' \
    "${SRC_DIR}/app" \
    "${SRC_DIR}/static" \
    "${SRC_DIR}/branding" \
    "${SRC_DIR}/scripts" \
    "${SRC_DIR}/systemd" \
    "${SRC_DIR}/requirements.txt" \
    "${SRC_DIR}/LICENSE" \
    "${SRC_DIR}/pyproject.toml" \
    "${INSTALL_DIR}/"
  if [[ -d "${SRC_DIR}/data" ]] && [[ -z "$(ls -A "${INSTALL_DIR}/data" 2>/dev/null || true)" ]] && [[ -n "$(ls -A "${SRC_DIR}/data" 2>/dev/null || true)" ]]; then
    cp -r --no-preserve=ownership "${SRC_DIR}/data/." "${INSTALL_DIR}/data/"
  fi
fi
chmod +x "${INSTALL_DIR}/scripts/"*.sh
chown -R root:root "${INSTALL_DIR}"
chmod 0700 "${INSTALL_DIR}/data"

python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --no-cache-dir -r "${INSTALL_DIR}/requirements.txt" -q

python3 - "${INSTALL_DIR}/systemd/pi-nettester.service" "/etc/systemd/system/pi-nettester.service" "${INSTALL_DIR}" "${IFACE}" <<'PY'
import pathlib, sys
src, dst, app_dir, iface = sys.argv[1:5]
txt = pathlib.Path(src).read_text(encoding="utf-8")
txt = txt.replace("__APP_DIR__", app_dir).replace("__IFACE__", iface)
pathlib.Path(dst).write_text(txt, encoding="utf-8")
PY

mkdir -p /etc/systemd/system/pi-nettester.service.d
cat >/etc/systemd/system/pi-nettester.service.d/x86-env.conf <<EOF
[Service]
Environment="NETTESTER_WIFI_IFACE=${WIFI_IFACE}"
EOF

systemctl daemon-reload
systemctl enable pi-nettester.service
systemctl restart pi-nettester.service

if [[ "${PROFILE}" == "gpd-pocket3" ]]; then
  echo "==> Applying GPD Pocket 3 display & touch calibration quirks..."
  mkdir -p /etc/default/grub.d
  cat >/etc/default/grub.d/90-jacktrace-gpd-pocket3.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT fbcon=rotate:1 video=DSI-1:panel_orientation=right_side_up"
EOF
  if command -v update-grub >/dev/null 2>&1; then
    update-grub || true
  fi

  mkdir -p /etc/udev/rules.d
  cat >/etc/udev/rules.d/99-gpd-pocket3-touch.rules <<'EOF'
ACTION=="add|change", SUBSYSTEM=="input", KERNEL=="event*", ATTRS{name}=="GXTP7380:00 27C6:0113*", ENV{LIBINPUT_CALIBRATION_MATRIX}="0 1 0 -1 0 1"
EOF
  udevadm control --reload-rules 2>/dev/null || true
  udevadm trigger --subsystem-match=input 2>/dev/null || true
fi

echo "==> [6/6] Configuring JackTrace UI mode '${MODE}'..."
if [[ "${MODE}" == "desktop" ]]; then
  cat >/usr/local/bin/jacktrace-app <<'EOF'
#!/usr/bin/env bash
set -e
for _ in $(seq 1 20); do
  if curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:8080/ >/dev/null 2>&1; then
    break
  fi
  sleep 0.4
done

URL="http://127.0.0.1:8080/?mode=app"
for bin in chromium chromium-browser google-chrome microsoft-edge; do
  if command -v "${bin}" >/dev/null 2>&1; then
    exec "${bin}" --app="${URL}" --no-first-run --noerrdialogs
  fi
done
exec xdg-open "${URL}"
EOF
  chmod +x /usr/local/bin/jacktrace-app

  mkdir -p /usr/share/applications
  cat >/usr/share/applications/jacktrace.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=JackTrace Network Analyzer
Comment=Field Network Analyzer & Cable/Wi-Fi Workbench
Exec=/usr/local/bin/jacktrace-app
Icon=network-wired
Terminal=false
Categories=Network;System;Utility;
StartupNotify=true
EOF
else
  if ! id -u "${KIOSK_USER}" >/dev/null 2>&1; then
    useradd -m -s /usr/sbin/nologin -G video,render,input,tty "${KIOSK_USER}"
    passwd -l "${KIOSK_USER}"
  else
    usermod -aG video,render,input,tty "${KIOSK_USER}" || true
  fi
  CHROME_PKG="chromium"
  if ! apt-cache show chromium >/dev/null 2>&1; then
    CHROME_PKG="chromium-browser"
  fi
  apt-get install -y cage wlr-randr seatd libgl1-mesa-dri fonts-dejavu-core fonts-noto-color-emoji "${CHROME_PKG}"
  CHROME_BIN="$(command -v chromium || command -v chromium-browser || true)"
  if [[ -z "${CHROME_BIN}" ]]; then
    echo "ERROR: chromium binary not found after install" >&2
    exit 1
  fi
  systemctl enable seatd || true
  systemctl start seatd || true

  mkdir -p /etc/chromium/policies/managed
  cat >/etc/chromium/policies/managed/jacktrace.json <<'EOF'
{
  "DeveloperToolsAvailability": 2,
  "DownloadRestrictions": 3,
  "URLBlocklist": ["*"],
  "URLAllowlist": ["http://127.0.0.1:8080", "http://localhost:8080", "about:blank"],
  "AllowFileSelectionDialogs": false,
  "PrintingEnabled": false,
  "ExtensionInstallBlocklist": ["*"],
  "IncognitoModeAvailability": 1
}
EOF
  chmod 0644 /etc/chromium/policies/managed/jacktrace.json
  chown root:root /etc/chromium/policies/managed/jacktrace.json

  ROTATE_CMD=""
  if [[ "${PROFILE}" == "gpd-pocket3" ]]; then
    ROTATE_CMD='(sleep 2 && wlr-randr --output DSI-1 --transform 270 --scale 1.5 2>/dev/null || true) &'
  fi

  cat >/usr/local/bin/jacktrace-kiosk-launch <<EOF
#!/usr/bin/env bash
set -e
for _ in {1..24}; do
  if curl -fsS --connect-timeout 1 --max-time 2 http://127.0.0.1:8080/ >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

${ROTATE_CMD}
PROFILE_BASE="\${XDG_RUNTIME_DIR:-/run/user/\$(id -u)}"
if [[ -d "\${PROFILE_BASE}" && -w "\${PROFILE_BASE}" ]]; then
  PROFILE_DIR="\${PROFILE_BASE}/jacktrace-chromium"
  rm -rf "\${PROFILE_DIR}"
  mkdir -p -m 0700 "\${PROFILE_DIR}"
else
  PROFILE_DIR="\$(mktemp -d)"
fi
exec "${CHROME_BIN}" \\
  --kiosk \\
  --ozone-platform=wayland \\
  --touch-events=enabled \\
  --overscroll-history-navigation=0 \\
  --noerrdialogs \\
  --disable-infobars \\
  --disable-session-crashed-bubble \\
  --no-first-run \\
  --check-for-update-interval=31536000 \\
  --user-data-dir="\${PROFILE_DIR}" \\
  "http://127.0.0.1:8080/?mode=app"
EOF
  chmod +x /usr/local/bin/jacktrace-kiosk-launch

  cat >/etc/systemd/system/jacktrace-kiosk.service <<EOF
[Unit]
Description=JackTrace Fullscreen Wayland Kiosk (Cage + Chromium)
After=systemd-user-sessions.service pi-nettester.service seatd.service jacktrace-splash-handoff.service
Wants=pi-nettester.service seatd.service jacktrace-splash-handoff.service
Conflicts=getty@tty1.service plymouth-quit.service

[Service]
User=${KIOSK_USER}
PAMName=login
TTYPath=/dev/tty1
StandardInput=tty-fail
Environment="XDG_SESSION_TYPE=wayland"
Environment="WLR_LIBINPUT_NO_DEVICES=1"
Environment="WLR_NO_HARDWARE_CURSORS=1"
ExecStart=/usr/bin/env WLR_NO_HARDWARE_CURSORS=1 /usr/bin/cage -- /usr/local/bin/jacktrace-kiosk-launch
Restart=always
RestartSec=2
NoNewPrivileges=true
CapabilityBoundingSet=
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
SystemCallArchitectures=native
LockPersonality=true
InaccessiblePaths=/opt/jacktrace/data -/home/jacktrace

[Install]
WantedBy=graphical.target multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable jacktrace-kiosk.service
fi

echo ""
echo "============================================================"
echo " JackTrace x86_64 Setup Complete!"
echo " Wired Test Port : ${IFACE}"
echo " Wi-Fi Interface : ${WIFI_IFACE}"
echo " Profile / Mode  : ${PROFILE} / ${MODE}"
echo " App UI URL      : http://127.0.0.1:8080/?mode=app"
echo " Service Logs    : sudo journalctl -u pi-nettester -f"
echo "============================================================"

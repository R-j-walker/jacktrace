#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# JackTrace OS — Reproducible Debian 13 (Trixie) amd64 Live ISO Builder
# Run inside a privileged Debian Trixie container or natively as root:
#   docker run --rm --privileged -v "$PWD:/src:ro" -v "$PWD/dist:/out" -e SRC_DIR=/src -e OUT_DIR=/out debian:trixie bash /src/os-image/build.sh

SRC_DIR="${SRC_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
OUT_DIR="${OUT_DIR:-${SRC_DIR}/dist}"
AUTO_WORK_DIR=0
if [[ -z "${WORK_DIR:-}" ]]; then
  WORK_DIR="$(mktemp -d /var/tmp/jacktrace-iso-build.XXXXXX)"
  AUTO_WORK_DIR=1
fi

cleanup() {
  if [[ "${AUTO_WORK_DIR}" -eq 1 && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (or inside a privileged Docker container)." >&2
  exit 1
fi

echo "==> [1/5] Installing Debian live-build & ISO packaging dependencies..."
apt-get update -qq
apt-get install -y \
  live-build \
  debootstrap \
  xorriso \
  squashfs-tools \
  dosfstools \
  mtools \
  grub-pc-bin \
  grub-efi-amd64-bin \
  grub-common \
  ca-certificates \
  curl \
  python3 \
  python3-pil \
  rsync

echo "==> [2/5] Preparing clean live-build workspace in ${WORK_DIR}..."
mkdir -p "${WORK_DIR}" "${OUT_DIR}"
rm -rf "${WORK_DIR}/config"
cp -r --no-preserve=ownership "${SRC_DIR}/os-image/config" "${WORK_DIR}/config"

# Guard against CRLF line endings when building locally from a Windows mount
find "${WORK_DIR}/config/hooks" "${WORK_DIR}/config/includes.chroot/etc" "${WORK_DIR}/config/includes.chroot/usr/local/bin" \
  -type f -exec sed -i 's/\r$//' {} +

mkdir -p "${WORK_DIR}/config/includes.chroot/opt/jacktrace"
rsync -a --no-owner --no-group \
  --exclude='.git' \
  --exclude='.github' \
  --exclude='.venv' \
  --exclude='.pytest_cache' \
  --exclude='__pycache__' \
  --exclude='data' \
  --exclude='dist' \
  --exclude='enclosure' \
  --exclude='os-image' \
  --exclude='*.pcap' \
  "${SRC_DIR}/app" \
  "${SRC_DIR}/static" \
  "${SRC_DIR}/branding" \
  "${SRC_DIR}/systemd" \
  "${SRC_DIR}/requirements.txt" \
  "${SRC_DIR}/LICENSE" \
  "${WORK_DIR}/config/includes.chroot/opt/jacktrace/"

chmod +x \
  "${WORK_DIR}/config/hooks/live/"*.hook.* \
  "${WORK_DIR}/config/includes.chroot/usr/local/bin/"*
chown -R root:root "${WORK_DIR}/config/includes.chroot"

echo "==> [3/5] Configuring live-build for Debian 13 (Trixie) amd64..."
cd "${WORK_DIR}"
lb config \
  --distribution trixie \
  --architectures amd64 \
  --archive-areas "main contrib non-free non-free-firmware" \
  --binary-images iso-hybrid \
  --bootloaders "grub-pc,grub-efi" \
  --debian-installer none \
  --iso-application "JackTrace OS" \
  --iso-volume "JACKTRACE_OS" \
  --linux-packages "linux-image" \
  --mirror-bootstrap "https://deb.debian.org/debian" \
  --mirror-binary "https://deb.debian.org/debian" \
  --mirror-chroot-security "https://security.debian.org/debian-security" \
  --mirror-binary-security "https://security.debian.org/debian-security" \
  --security true \
  --updates true \
  --memtest none \
  --apt-recommends false

echo "==> [4/5] Building JackTrace OS Live ISO (this takes several minutes)..."
lb build

ISO_BUILT="$(find "${WORK_DIR}" -maxdepth 1 -type f -name '*.iso' | head -n 1 || true)"
if [[ -z "${ISO_BUILT}" || ! -f "${ISO_BUILT}" ]]; then
  echo "ERROR: live-build finished without producing an .iso file in ${WORK_DIR}" >&2
  exit 1
fi

echo "==> [5/5] Exporting ISO & SHA-256 checksum to ${OUT_DIR}..."
TARGET_ISO="${OUT_DIR}/jacktrace-os-amd64.iso"
mv -f "${ISO_BUILT}" "${TARGET_ISO}"
(cd "${OUT_DIR}" && sha256sum "jacktrace-os-amd64.iso" > "jacktrace-os-amd64.iso.sha256")

ls -lh "${TARGET_ISO}" "${TARGET_ISO}.sha256"
cat "${TARGET_ISO}.sha256"

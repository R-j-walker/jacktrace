# JackTrace OS — Bootable Live ISO (`amd64`)

Builds a standalone, reproducible **Debian 13 (Trixie) `amd64` Live ISO** (`jacktrace-os-amd64.iso`) that boots directly into the Matte Graphite + Safety Amber Plymouth splash and the fullscreen JackTrace UI (`?mode=app`) on any x86_64 laptop or **GPD Pocket 3** without modifying the host SSD.

---

## 1. Build via GitHub Actions (Recommended, \$0)

1. Go to **Actions → Build JackTrace OS Live ISO → Run workflow**.
2. Keep `release_tag: os-latest` (or push a tag like `os-v2.1.0`).
3. Download **`jacktrace-os-amd64.iso`** and **`jacktrace-os-amd64.iso.sha256`** from the repository's **Releases** page.

> Publishing to GitHub Releases avoids the 500 MB Actions Artifact storage limit on private repositories while keeping builds free.

---

## 2. Build Locally with Docker

From the repository root on Linux, macOS, or Windows (Docker Desktop / WSL2):

```bash
mkdir -p dist
docker run --rm --privileged \
  -e SRC_DIR=/src \
  -e OUT_DIR=/src/dist \
  -v "$(pwd):/src" \
  debian:trixie \
  bash /src/os-image/build.sh
```

Outputs `dist/jacktrace-os-amd64.iso` and `dist/jacktrace-os-amd64.iso.sha256`.

---

## 3. Boot Modes & Optional USB Persistence

Flash the ISO to a USB-C / USB-A drive using **Rufus**, **BalenaEtcher**, `dd`, or copy it onto a **Ventoy** drive.

The GRUB menu provides:
- **JackTrace OS Live (Auto-Detect x86_64):** Standard landscape boot for ThinkPad, Dell, HP, or generic x86_64 PCs.
- **JackTrace OS Live — GPD Pocket 3:** Adds `fbcon=rotate:1 video=DSI-1:panel_orientation=right_side_up` so the console/splash rotate cleanly alongside the Pocket 3's auto-detected `DSI-1` transform & `GXTP7380` touch matrix.
- **Persistent USB Modes:** Pass `persistence` so Debian `live-boot` mounts a second ext4 partition labeled **`persistence`** containing a `persistence.conf` file, e.g.:
  ```text
  /opt/jacktrace/data union
  /etc/NetworkManager/system-connections union
  ```
  This preserves your SQLite audit jobs, `.pcap` captures, NetBox/Webhook config, and saved Wi-Fi profiles across reboots while keeping the base OS read-only.

---

## 4. Local TTY Access & Security Defaults

- Local TTY (`Ctrl+Alt+F2`) credentials: user **`jacktrace`**, password **`jacktrace`** (passwordless `sudo` enabled).
- SSH server (`openssh-server`) is **not** installed in the live image by default so plugging into untrusted field ports never exposes an unintended SSH listener.
- Interface auto-detection (`NETTESTER_IFACE` / `NETTESTER_WIFI_IFACE` unset) adapts automatically to `enp*`, `eno*`, `eth*`, `wlo*`, `wlp*`, or `wlan*` on whichever machine boots the stick.

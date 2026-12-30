# JackTrace OS — Bootable Live USB (`amd64`)

**JackTrace OS** is a ready-to-boot **Debian 13 (Trixie) `amd64` Live ISO** (`jacktrace-os-amd64.iso`) that lets you turn any x86_64 laptop, mini-PC, or **GPD Pocket 3** into a fullscreen JackTrace network tester right from a USB stick — without touching the internal SSD.

> - Looking for Raspberry Pi 4 or bare-metal Linux installation? See the **[Hardware, Enclosures & Setup Guide](../docs/hardware-and-setup.md)**.

---

## 1. Download & Flash a Live USB

1. Download **`jacktrace-os-amd64.iso`** (and optionally `jacktrace-os-amd64.iso.sha256` to verify the checksum) from the [`os-latest` GitHub Release](https://github.com/R-j-walker/jacktrace/releases/tag/os-latest).
2. Write the ISO to a USB-C or USB-A drive using **Rufus** (choose **DD Image mode**), **BalenaEtcher**, or `dd` — or simply copy the `.iso` file onto a **Ventoy** multi-boot USB drive.
3. Boot your machine from USB and choose from the GRUB menu:
   - **JackTrace OS Live (Auto-Detect x86_64):** Standard landscape boot for ThinkPad, Dell, HP, or generic x86_64 laptops and mini-PCs.
   - **JackTrace OS Live — GPD Pocket 3:** Rotates the console, boot splash, display (`DSI-1`), and Goodix touchscreen matrix automatically for upright Pocket 3 use.

---

## 2. Optional USB Persistence (Keep Audit Logs Across Reboots)

By default, the Live USB runs completely in RAM so every reboot starts fresh. If you want to preserve your SQLite audit jobs, `.pcap` captures, NetBox/Webhook settings, and saved Wi-Fi networks across reboots while keeping the base OS read-only:

1. Create a second `ext4` partition on the USB drive labeled **`persistence`**.
2. Place a file named **`persistence.conf`** at the root of that partition containing:
   ```text
   /opt/jacktrace/data union
   /etc/NetworkManager/system-connections union
   ```
3. Pick one of the **Persistent** entries in the GRUB boot menu.

---

## 3. Local Shell Access & Security Defaults

- **Local console locked by default:** The `jacktrace` troubleshooting user is locked (`passwd -l`, `/usr/sbin/nologin`) during normal boots. It is unlocked only if you explicitly select the **Debug** GRUB entry (kernel parameter `jacktrace.debug`), which activates `jacktrace-debug-unlock.service`.
- **Physical access caveat:** Anyone with physical access to the tester can reboot into the GRUB Debug entry and inspect unencrypted USB `persistence` partitions (`/opt/jacktrace/data`, saved Wi-Fi profiles, tokens, and `.pcap` captures). Use LUKS encryption if storing sensitive credentials on persistent media.
- **No SSH listener by default:** `openssh-server` is intentionally omitted from the live image so plugging into untrusted wall jacks never exposes an unintended SSH port.
- **Default wired firewall:** Inbound TCP `8080` is blocked on wired, USB, and bridge interfaces (`eth*`, `en*`, `usb*`, `br0`) via `nftables` unless explicitly enabled in **System → Remote UI**.
- **Automatic interface detection:** JackTrace automatically picks up the host's wired (`enp*`, `eno*`, `eth*`) and wireless (`wlo*`, `wlp*`, `wlan*`) adapters on whichever machine boots the USB stick.

---

## 4. Building Your Own Custom ISO

### Option 1: Build Automatically via GitHub Actions
1. Fork or open this repository on GitHub and go to **Actions → Build JackTrace OS Live ISO → Run workflow**.
2. Keep `release_tag: os-latest` (or enter any release tag name).
3. Download **`jacktrace-os-amd64.iso`** and **`jacktrace-os-amd64.iso.sha256`** from the repository's **Releases** page.

### Option 2: Build Locally with Docker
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

The build writes `dist/jacktrace-os-amd64.iso` and `dist/jacktrace-os-amd64.iso.sha256`.

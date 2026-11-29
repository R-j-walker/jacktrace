# JackTrace — Open-Source Handheld & Portable Network Analyzer

<p align="center">
  <img src="branding/logos/splash_800x480.png" alt="JackTrace Handheld Network Analyzer" width="520">
</p>

**JackTrace** is an open-source field network analyzer built to run on a **Raspberry Pi 4 Model B** (with a Waveshare 5" DSI capacitive touchscreen), **any x86_64 Linux laptop or mini-PC** (via bare-metal Debian/Ubuntu install or the zero-install **JackTrace OS Live USB ISO**), and is **ideal on a GPD Pocket 3** (`8"` `1920×1200` swivel touchscreen, native `2.5GbE`, Wi-Fi 6/6E, built-in keyboard, battery telemetry, live 180° screen flip, and modular **RS-232** switch console port).

Built to trace wall jacks to switch ports, measure Ethernet pairs down to the Broadcom PHY register level (on Raspberry Pi 4), benchmark LAN/WAN throughput and `2.4 / 5 / 6 GHz` Wi-Fi coverage, manage switches over serial console, capture Layer-2 forensics and authorized pentest audits, print Bluetooth thermal drop labels, and sync floor audits directly to NetBox or a custom Webhook.

JackTrace adapts cleanly across form factors: a zero-scroll **`800×480` Wayland kiosk UI** (`?kiosk=1`) with an embedded QWERTY + IP Numpad touch keyboard for handheld Pi builds, plus a **responsive fullscreen App Mode** (`?mode=app`) with physical keyboard & paste support, a built-in **Serial Switch Console (`CON`)**, a gated **Crimson Authorized Pentest Mode**, and zero-account **Tailcat WireGuard/DERP remote tunneling**.

---

## Supported Platforms

| Platform | Form Factor | Highlights & Hardware Notes |
| :--- | :--- | :--- |
| **GPD Pocket 3** *(Ideal x86 Field Form-Factor)* | `8"` `1920×1200` swivel UMPC (`?mode=app`) | Pocketable metal clamshell with built-in keyboard & touchscreen, native `2.5GbE` (`RTL8125`), Wi-Fi 6/6E, modular **RS-232** (`COM`) switch console port, battery telemetry (`BAT`), live 180° Wayland flip, and dual-boot Debian 13 or Live USB ISO support. *(Broadcom Pulse TDR is safely disabled on non-Broadcom PHYs.)* |
| **Raspberry Pi 4 Model B** *(Dedicated 5" Handheld)* | `800×480` Waveshare 5" DSI touchscreen (`?kiosk=1`) | Ultra-compact 3D-printable enclosures (`Minimal Field Bumper` & `Extended-Grip`), full **Broadcom `BCM54213PE` hardware Pulse TDR** (works even on dead/unpatched wall sockets) & live PHY register wiremap, and PoE HAT / USB-C power options. |
| **Any x86_64 Laptop / Mini-PC** *(Bare-Metal or Live USB)* | Responsive fullscreen (`?mode=app`) or `?kiosk=1` | Boot zero-install **JackTrace OS Live ISO** (`amd64`, UEFI/BIOS, Ventoy/Rufus/Etcher, optional USB persistence) or provision onto Debian 13 / Ubuntu via `scripts/setup_x86.sh` with automatic wired (`enp*`/`eth*`) and Wi-Fi (`wlo*`/`wlan*`) interface discovery. |

---

## Documentation Map

| Document | Scope |
| :--- | :--- |
| [**Field Features & Standard Workbench**](docs/features.md) | Live Workbench, 7-Stage AutoTest, Switch Faceplate ID & LED Blinker, Serial Console, Hardware Cable TDR & Software Wiremap/PHY, WAN Speed/Bufferbloat/`iperf3`, Subnet Scanner & WoL, Wi-Fi Survey, L2/DHCP Forensics, Audit PDF/CSV/JSON/PCAP, Webhook/NetBox Sync, Bluetooth Thermal Printer (`58 mm` ESC/POS & Orgbro X3) & `SYS` Controls |
| [**Authorized Pentest Mode & Tailcat Remote**](docs/pentest-and-remote.md) | Opt-in Crimson Workbench, Active Recon (`nmap` NSE / SMB / TLS / SNMP defaults), Passive LLMNR/NBT-NS/WPAD & Cleartext Credential Sniffer, Dual-NIC `br0` Tap & Temporary MAC Clone/Spoof, External USB Wi-Fi Rogue AP / Evil Twin Watch, and Tailcat Ephemeral Tunnels |
| [**Hardware, Enclosures, Setup & API**](docs/hardware-and-setup.md) | Hardware BOM (Pi 4 & GPD Pocket 3 / x86_64), Dual-Input PoE + USB-C Power Architecture, Provisioning Scripts, Systemd Services, Environment Variables, Module Architecture, REST/WebSocket API Reference & Test Suite |
| [**JackTrace OS Live ISO (x86_64 Bootable USB)**](os-image/README.md) | Reproducible Debian 13 (Trixie) `amd64` Live ISO (`1.2 GiB`), Ventoy/Rufus/Etcher flashing, USB persistence setup, GPD Pocket 3 boot entry, and automated GitHub Actions ISO builds |
| [**Minimal Field Bumper Enclosure**](enclosure/minimal/01_field_bumper/README.md) | Slim `137.6 × 93.0 × 38.5 mm` support-free 3D-printed Pi 4 shell with captured side bumper rails and stick-on MagSafe power bank recess (zero soldering) |
| [**Extended-Grip Enclosure & PoE Build Guide**](enclosure/BUILD_GUIDE.md) | `173.3 × 96.0 × 63.3 mm` Pi 4 work-in-progress shell with PiSugar 3 Plus UPS, Waveshare PoE HAT (C), Dual Ideal Diode OR-ing, kickstand, and room for PoE sensing hardware |

---

## At-a-Glance Capabilities

### Switch, Serial Console & Port Identification
- **Multi-Protocol Neighbor Discovery:** Passive `lldpd` (`LLDP`, `LLDP-MED`, `Cisco CDP`, `Extreme EDP`, `Foundry FDP`, `Nortel SONMP`) fused with a native `AF_PACKET` Layer-2 sniffer.
- **Interactive Switch Faceplates:** Parses port strings (e.g. `Gi1/0/24`, `Ethernet1/0/49`, `eth1/0/5`) onto 8-, 16-, 24-, or 48-port faceplate maps with PoE/PoE+ wattage TLVs, Native/Voice/Tagged VLAN badges, and 802.1X EAPOL detection.
- **Credential-Free LED Port Blinker:** Pulses link speed (`1G / 100M / Off` or `On / Off`) so you can spot the live switch port inside a crowded cabinet without switch admin credentials.
- **802.1Q VLAN Trunk Prober & SNMPv2c:** Safe non-lease `DHCPDISCOVER` probes over ephemeral `<iface>.<vid>` subinterfaces with guaranteed teardown, plus a manual-tap pure-Python BER/ASN.1 SNMPv2c reader.
- **Built-in Serial Switch Console (`CON`):** `pyserial` + WebSocket terminal for `/dev/ttyS*`, `/dev/ttyUSB*`, and `/dev/ttyACM*` (`9600`–`115200` baud, hardware `Break`, CR/CRLF toggles, quick Cisco/Aruba/Juniper command macros) — ideal with the **GPD Pocket 3 RS-232 expansion module** or any USB-RJ45 console cable.

### Physical Cable TDR & PHY Integrity
- **Broadcom `BCM54213PE` Hardware TDR (Raspberry Pi 4):** Drives Enhanced Cable Diagnostics directly over Linux MDIO ioctls to measure all 4 TIA-568B pairs (Pins `1–2`, `3–6`, `4–5`, `7–8`) as `OK`, `OPEN`, `SHORT`, or `CROSS-SHORT` in meters — even on **dead/unpatched wall sockets**. On non-Broadcom x86 NICs (such as Realtek `RTL8125`), JackTrace enforces a PHY safety guard (`NO HW TDR`, zero MDIO writes).
- **Cable Jacket NVP Calibration:** Built-in presets for `Cat5e (69%)`, `Cat6 (72%)`, `Cat6A (76%)`, or custom `55–85%` NVP scaling.
- **Software Wiremap & PHY Integrity:** Non-disruptive live register decoding across IEEE `0x0A` (`MII_STAT1000` Master/Slave, Local/Remote RX OK, 1G Idle Errors) and Broadcom `0x11`–`0x14` (`Auto-MDIX` pin role, descrambler lock, RX symbol, false carrier, RX `NOT_OK`), plus 20-packet burst stress testing.

### Throughput, Latency & Path Diagnostics
- **7-Stage Plug-In AutoTest:** Evaluates Physical Link, Switch ID, IPv4/DHCP, Default Gateway, DNS Resolver, Internet/Captive Portal, and Security/NAC using **Standard WAN** or **LAN-Only** profiles, with optional **Auto-Log** to the active audit job.
- **Live Ping, Traceroute & PMTU:** Continuous ICMP monitor with canvas sparkline, min/avg/max RTT and jitter, hop-by-hop Traceroute, and Path MTU / Jumbo Frame (`DF`) discovery.
- **Interface-Bound Cloudflare WAN Speed + Bufferbloat:** Measures download/upload Mbps and loaded vs. unloaded latency (`A+`–`F` Bufferbloat grade) with an explicit **Interface Selector** (`Auto Route` | `ETH` | `Wi-Fi`).
- **LAN `iperf3` Client & Server:** Saved LAN target chips plus a toggleable local `:5201` `iperf3` server.

### Discovery & Wireless
- **Subnet Scanner & Host Deep Dive:** Fast `/24` sweep (`arp-scan` + kernel ARP fallback) with offline MAC OUI vendor lookup, rDNS + NetBIOS (`UDP/137`) hostname resolution, and role inference. Tapping any host opens a **17-port TCP Deep Dive** modal with HTTP `<title>` scraping, mDNS hints, Ping/Trace shortcuts, and **Wake-on-LAN**.
- **Wi-Fi Site Survey & Client Manager:** `iw`-backed `2.4 GHz`, `5 GHz`, and `6 GHz` (Wi-Fi 6E on capable x86 adapters) survey, Channel Overlap Graph with best-channel recommendation, 60-sample Signal Walk Meter, and a Wi-Fi client switcher.

### Security, L2 Forensics & Authorized Pentest Mode
- **Automated `0–100` (`A`–`F`) Security Posture:** Broadcast Rogue DHCP trap (non-lease `DHCPDISCOVER`), passive ARP duplicate-IP/MITM conflict monitor, STP/RSTP Root Bridge & BPDU decoding, Broadcast/Multicast PPS storm detection, IPv6 RA Guard, and DHCP option inspection (`Opts 1, 3, 6, 15, 42, 43, 51, 66, 67, 119, 150, 252`).
- **One-Tap `.pcap` & Dual-NIC Inline Tap (`br0`):** Record `15s`, `60s`, or continuous (`100 MB` cap) Wireshark captures, or bridge two wired NICs (e.g. `eth0` + USB `2.5GbE`) into a transparent Layer-2 inline tap forwarding LLDP and 802.1X EAPOL with `net.ipv4.ip_forward=0`.
- **Gated Authorized Pentest Mode:** Explicit opt-in crimson workbench (resets to Standard Mode on reboot) adding **Active Recon** (`nmap` NSE / SMB signing / TLS cipher / SNMP defaults), **Passive Poisoning & Cleartext Sniffer** (LLMNR/NBT-NS/WPAD/mDNS + redacted HTTP Basic/FTP/Telnet/SNMP/NTLMSSP/SMBv1/Mail/MQTT/SIP), **MAC Clone/Spoof** with persistent hardware MAC recovery, and **Rogue AP / Evil Twin Watch**. See [`docs/pentest-and-remote.md`](docs/pentest-and-remote.md).

### Audit Reporting, Integrations & Ephemeral Remote Access
- **Multi-Job SQLite Audit Logger & QR Portal:** Save wall drops with quick prefixes (`W-`, `AP-`, `CAM-`, `SW-`, `DESK-`) and touch notes; export **landscape PDF** (with built-in touch viewer), **CSV**, and **JSON**; scan the on-screen QR code (over LAN or opt-in `JackTrace-AP` hotspot) to pull reports straight to a phone.
- **Webhook (JSON) & NetBox DCIM Sync:** Push drops or Tailcat sessions to any HTTP/Bearer webhook or automatically match and patch NetBox `/api/dcim/interfaces/` descriptions — backed by a persistent SQLite offline retry queue (`sync_queue`, 30s background worker) and masked server-side tokens.
- **Bluetooth Thermal Printer (`58 mm` ESC/POS & Orgbro X3):** Pairs via BlueZ (`AF_BLUETOOTH` RFCOMM) to print wall-drop labels and live port receipts with scannable QR codes (Epson `GS ( k` for 58 mm ESC/POS, `864 px` 1-bit raster for Orgbro X3) and an instant touchscreen preview. See [Compatible Bluetooth Thermal Printers](docs/hardware-and-setup.md#compatible-bluetooth-thermal-printers).
- **Tailcat Ephemeral WireGuard/DERP Tunnels:** Expose the JackTrace Web UI, live Wireshark `tcpdump` pipe, `iperf3`, or key-only SSH over zero-account `tc...` addresses with scannable QR codes and optional Webhook notification.

---

## Touchscreen & Responsive App UI

JackTrace ships with two presentation modes backed by the same Chromium + Wayland (`cage`) stack and embedded touch keyboard (`#kb-modal`):
- **Handheld Kiosk (`?kiosk=1`):** Fixed `800×480` zero-scroll layout with invisible touch cursor for the Raspberry Pi 4 + Waveshare 5" DSI display.
- **Laptop / UMPC App Mode (`?mode=app`):** Responsive fullscreen scaling (ideal for the `8"` `1920×1200` GPD Pocket 3 and standard laptops) with visible pointer cursor, full physical keyboard + clipboard paste support inside inputs, an on-screen `Hide/Show Keys` toggle, `⌘K` / `Ctrl+K` **Command Palette**, a **Docked Live Inspector + Quick Copy** sidebar on `LIVE`, and a side-by-side **AP Highlight Sidebar** on `WIFI`.

- **Top Status Bar:** Compact `JT` monogram badge + live **`● WS` / `● OFFLINE`** telemetry indicator (paired with an instant reconnect banner), `⌘K` shortcut (App Mode), Mode badge (`LIVE` / `PENTEST`), Tailcat tunnel badge (`TC`), PoE badge (`PoE+`), battery status pill (`BAT` on laptops/UMPCs), dynamic wired link/IP pill (`eth0`/`enp*`), dynamic Wi-Fi link/IP pill (`wlan0`/`wlo*`), and `SYS` temp/settings shortcut.
- **Left Instrument Rail:**
  - *Standard Mode:* **`800×480` Kiosk** groups `LIVE`, `PORT`, `TDR`, `PATH`, `WIFI`, and `LOG` on the primary rail plus a **`TOOLS` drawer** for `SCAN` (`view-scan`), `SEC` (`view-sec`), `CON` (`view-serial`), and `AUTO` (`view-autotest`) — keeping touch targets `>=48 px` tall. Tall **App Mode** (`min-height: 580 px`) expands all 9 views directly onto the rail alongside `SYS`.
  - *Authorized Pentest Mode:* `HUB` (`view-pt-hub`), `RECON` (`view-pt-recon`), `SNIFF` (`view-pt-sniff`), `NAC` (`view-pt-nac`), `WIFI+` (`view-pt-wifi`), `LOG` (`view-audit`), plus `TOOLS` and `SYS`.

### UI Screenshots (Demo Mode)

<p align="center">
  <img src="docs/screenshots/01_live_workbench.png" alt="JackTrace Live Workbench (800x480 Kiosk)" width="380">
  &nbsp;&nbsp;
  <img src="docs/screenshots/02_switch_faceplate.png" alt="JackTrace Switch Faceplate &amp; Port Intelligence Deck" width="380">
</p>
<p align="center">
  <img src="docs/screenshots/03_cable_tdr_fault.png" alt="JackTrace Broadcom Cable TDR Fault" width="380">
  &nbsp;&nbsp;
  <img src="docs/screenshots/10_app_mode_workbench.png" alt="JackTrace App Mode Split-Pane Workbench" width="380">
</p>

More screen captures (including Wiremap &amp; PHY, WAN Speed &amp; ETH/Wi-Fi Run Comparison, DPR-sharp Wi-Fi Channel Overlap, Audit Baseline Drift, and Authorized Pentest Mode) are available in [`docs/features.md`](docs/features.md) and [`docs/pentest-and-remote.md`](docs/pentest-and-remote.md).

---

## Hardware & 3D-Printable Enclosures

| Build Option | Dimensions | Power Architecture | Guide |
| :--- | :--- | :--- | :--- |
| **Minimal Field Bumper** *(Concept 1)* | `137.6 × 93.0 × 38.5 mm` (`~47.5 mm` w/ MagSafe) | Direct Pi 4B + Waveshare 5" DSI LCD powered by USB-C / MagSafe power bank (zero soldering, captured TPU/PETG bumper rails) | [`enclosure/minimal/01_field_bumper/README.md`](enclosure/minimal/01_field_bumper/README.md) |
| **Extended-Grip Enclosure** | `173.3 × 96.0 × 63.3 mm` | NOT TESTED OR COMPLETE! **PiSugar 3 Plus** (5000 mAh UPS) + **Waveshare PoE HAT (C)** (GPIO pins 2 & 4 isolated) + **Dual Ideal Diode OR-ing** for simultaneous USB-C + 802.3af/at PoE without breaking TDR | [`enclosure/BUILD_GUIDE.md`](enclosure/BUILD_GUIDE.md) |

<p align="center">
  <img src="enclosure/minimal/01_field_bumper/previews/preview_front_iso.png" alt="Minimal Field Bumper Enclosure" width="360">
  &nbsp;&nbsp;
  <img src="enclosure/previews/preview_front_iso.png" alt="Extended-Grip Option A Enclosure" width="360">
</p>

---

## Quick Start

### 1. Local Desktop Demo Mode (Windows / macOS / Linux)
On non-Linux hosts, JackTrace starts in **Demo Mode** automatically (or force it on Linux with `NETTESTER_DEMO=1`)
You can download or clone the repo and on Windows start a local demo instance with:

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Open `http://localhost:8080` to use the `800×480` simulator + desktop **Bench Bar** with 4 built-in demo scenarios (`healthy_1g`, `pair_fault_100m`, `nac_8021x_locked`, `unpatched_dead`), append `?kiosk=1` for fixed `800×480` touchscreen mode, or `?mode=app` for responsive laptop/UMPC fullscreen (e.g. GPD Pocket 3).

### 2. Bootable JackTrace OS Live USB (Any x86_64 Laptop or GPD Pocket 3)

Download the pre-built **JackTrace OS Live ISO** (`amd64`, UEFI + BIOS) from the [`os-latest` GitHub Release](https://github.com/R-j-walker/jacktrace/releases/tag/os-latest):

1. Flash `jacktrace-os-amd64.iso` with **Rufus** (DD Image mode) or **BalenaEtcher**, or copy the `.iso` directly onto a **Ventoy** USB drive.
2. Boot your x86_64 machine or **GPD Pocket 3** from USB and choose:
   - `JackTrace OS Live (Auto-Detect x86_64)` for standard laptops/mini-PCs
   - `JackTrace OS Live — GPD Pocket 3 (Rotated Console & Splash)` for upright Pocket 3 console, splash, touchscreen calibration, and `DSI-1` orientation
   - Add an optional `persistence` ext4 partition (see [`os-image/README.md`](os-image/README.md)) to save audit databases and Wi-Fi credentials across reboots.

### 3. Provision on Raspberry Pi 4 or x86_64 Linux (Bare-Metal / Dual-Boot)

On **Raspberry Pi OS Lite** (Bookworm / Trixie):

```bash
cd ~/jacktrace
sudo bash scripts/setup_pi.sh eth0        # System networking tools, lldpd, tailcat (optional), .venv, pi-nettester.service
sudo bash scripts/setup_kiosk.sh          # Waveshare 5" DSI KMS + Cage Wayland + Chromium kiosk (pass --flip for 180°)
sudo bash scripts/setup_splash.sh         # Optional 800x480 Plymouth boot/shutdown splash + seamless DRM handoff
```

On **x86_64 Debian 13 (Trixie) / Ubuntu** (including dual-boot **GPD Pocket 3**):

```bash
cd ~/jacktrace
sudo bash scripts/setup_x86.sh --profile gpd-pocket3 --mode desktop   # or --mode kiosk (use --profile generic for other x86_64 hardware)
sudo bash scripts/setup_splash_x86.sh                                 # Optional Plymouth boot splash (keeps GRUB dual-boot menu visible)
```

See [`docs/hardware-and-setup.md`](docs/hardware-and-setup.md) for x86_64 / GPD Pocket 3 setup details, or [`os-image/README.md`](os-image/README.md) to build your own **JackTrace OS Live ISO**.

### 4. Stream Updates from Windows PowerShell to Pi or Pocket 3

```powershell
cmd /c "tar --exclude=.venv --exclude=.pytest_cache --exclude=__pycache__ --exclude=data -czf - . | ssh jacktrace ""mkdir -p ~/jacktrace && tar -xzf - -C ~/jacktrace""" ; if ($LASTEXITCODE -eq 0) { ssh jacktrace "sudo systemctl restart pi-nettester.service jacktrace-kiosk.service && sleep 3 && systemctl is-active pi-nettester jacktrace-kiosk" }
```

### 5. Run the Automated Test Suite (**87 tests** across 17 test modules)

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Safety, Legal & Authorized-Use Guardrails

- **Authorized Networks Only:** Pentest Mode is intended solely for networks you own or have explicit written authorization to audit. It is **disabled by default on every boot**, gated behind an explicit confirmation modal (`authorized_ack=true`), and enforced server-side (`HTTP 403` when inactive).
- **LAN Remote PIN & Hotspot Hygiene:** Local kiosk/loopback UI access works seamlessly without prompts, while non-local LAN browsers and WebSockets are gated by a per-boot **6-digit Remote Access PIN** (`SYS → REMOTE`, cookie-authenticated + brute-force rate-limited) and QR portal tokens (`app/auth.py`). Field Hotspot (`JackTrace-AP`) generates a unique per-device `JT-XXXX-XXXX` WPA2 passphrase instead of a static default, and CSV report cells neutralize formula-injection prefixes.
- **No Unintended Routing / Bridging:** `net.ipv4.ip_forward=0` is enforced across setup, Field AP toggling, and Dual-NIC `br0` Inline Tap teardown.
- **No Orphaned State:** Ephemeral `eth0.<vid>` VLAN subinterfaces, `br0` tap bridges, temporary `wpa_supplicant` `/tmp` configs (`0600`), Tailcat `tcpdump` pipes, and spoofed MAC addresses are automatically torn down or restored on stop, mode change, or service shutdown.
- **Credential Hygiene:** Wi-Fi passphrases, 802.1X EAP passwords, Webhook Bearer tokens, and NetBox API tokens are never emitted in API/WebSocket snapshots, and passive cleartext password captures are redacted before storage.

---

## License

Released under the [MIT License](LICENSE).

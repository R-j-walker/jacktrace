# JackTrace — Open-Source Handheld & Portable Network Tester

<p align="center">
  <img src="branding/logos/splash_800x480.png" alt="JackTrace Network Analyzer" width="500">
</p>

**JackTrace** is an open-source field network tester that runs on off-the-shelf hardware — either a **Raspberry Pi 4 with a 5" touchscreen**, a **GPD Pocket 3** mini-laptop, or **any x86_64 laptop** booted from a Live USB stick.

When you plug into an unlabeled wall jack or walk into a messy comms cabinet, commercial handheld testers cost thousands of dollars. JackTrace turns affordable hardware into a touch-friendly field instrument that tells you **which switch and port you are plugged into**, **whether the cable is damaged**, **how fast and reliable the connection is**, and **what is happening on the local network** — then logs the results into a clean audit report or prints a label on the spot.

<p align="center">
  <img src="docs/screenshots/01_live_workbench.png" alt="JackTrace Live Workbench on 5-inch Touchscreen" width="380">
  &nbsp;&nbsp;
  <img src="docs/screenshots/02_switch_faceplate.png" alt="Switch Faceplate and Port Identification" width="380">
</p>
<p align="center">
  <img src="docs/screenshots/03_cable_tdr_fault.png" alt="Hardware Cable Fault Distance Measurement" width="380">
  &nbsp;&nbsp;
  <img src="docs/screenshots/10_app_mode_workbench.png" alt="Responsive Laptop and GPD Pocket 3 App Mode" width="380">
</p>

---

## What Can JackTrace Do?

- **Trace Wall Jacks to Switch Ports:** Automatically reads switch discovery protocols (LLDP, CDP, EDP, FDP, SONMP) to show the switch name, model, VLANs, PoE wattage, and exact port highlighted on a visual switch faceplate. Need to find the cable in a crowded rack? Tap **Blink LED** to flash the switch port light without needing switch admin credentials.
- **Test Cables & Physical Links:** On a Raspberry Pi 4, JackTrace drives the onboard Ethernet chip's hardware cable diagnostics (TDR) to measure cable length and pinpoint opens, shorts, or cross-shorts in meters — even on **dead, unpatched wall jacks**. On all platforms, it monitors live link speed, signal errors, and runs line stress tests.
- **Check Speed, Stability & Path Health:** Runs an automatic 7-stage plug-in checklist (Link → Switch → IP/DHCP → Gateway → DNS → Internet/Captive Portal → Security), plus live Ping with jitter graph, Traceroute / MTR, Path MTU discovery, multi-resolver DNS checks, Cloudflare WAN Speed + Bufferbloat grading (selectable between Ethernet and Wi-Fi), LAN `iperf3` testing, and long-running **Burn-In** monitoring to catch intermittent dropouts.
- **Survey Wi-Fi & Discover Devices:** Scans nearby `2.4 / 5 / 6 GHz` Wi-Fi networks with a channel overlap chart and live signal walk meter, sweeps the local subnet to list connected hosts and open services (mDNS/SSDP), inspects devices on tap, and sends Wake-on-LAN packets.
- **Manage Switches Over Serial:** Includes a built-in serial console (`RS-232` or USB-to-RJ45 console cable) with one-tap Cisco/Aruba/Juniper shortcuts — especially handy on a **GPD Pocket 3** with its modular RS-232 port.
- **Document Floor Audits & Print Labels:** Saves tested wall drops into multi-job audit logs, flags ports that deviate from your job baseline, exports **PDF / CSV / JSON** reports directly to your phone via QR code (or a mobile-friendly companion page), syncs port descriptions to **NetBox** or a custom **Webhook**, and prints QR drop labels to compatible **Bluetooth thermal printers**.
- **Optional Security Auditing & Remote Access:** Includes an opt-in, reboot-reset **Authorized Pentest Mode** (service/SMB/TLS/SNMP checks, passive cleartext & LLMNR/NBT-NS monitoring, dual-NIC inline tap, MAC spoofing, and rogue Wi-Fi detection) plus zero-account **Tailcat** remote tunnels so you can drop JackTrace at a remote site and inspect it from your laptop.

---

## Three Ways to Run JackTrace

| Option | Best For | Key Highlights |
| :--- | :--- | :--- |
| **1. Desktop Demo Mode** *(Windows / macOS / Linux)* | Trying JackTrace in 60 seconds with no extra hardware | Runs locally in your browser with 4 realistic simulated scenarios (healthy 1G link, broken cable pair, 802.1X locked port, dead wall jack). |
| **2. x86_64 Laptop or GPD Pocket 3** *(Live USB or Debian/Ubuntu)* | Fast, zero-soldering field kit with keyboard & battery | Boot the pre-built **JackTrace OS Live ISO** from a USB stick without touching your SSD, or install onto Debian/Ubuntu. On a **GPD Pocket 3**, you get an 8" swivel touchscreen, built-in keyboard, `2.5GbE`, Wi-Fi 6/6E, battery telemetry, and an optional RS-232 console module. *(Hardware cable TDR is Pi 4 only.)* |
| **3. Raspberry Pi 4 Handheld** *(5" Touchscreen + Power Bank)* | Dedicated pocket tester with hardware cable TDR | Uses a Raspberry Pi 4 Model B + Waveshare 5" DSI touchscreen in a 3D-printed shell. **Recommended power:** any standard `5 V / 3 A` USB-C or slim MagSafe power bank (zero soldering). *(An experimental, untested PoE + internal battery shell also exists for tinkerers.)* |

---

## Quick Start

### Try Demo Mode Right Now (Any Computer)

Clone the repository and start the server — on Windows and macOS it enters Demo Mode automatically (on Linux, prefix with `NETTESTER_DEMO=1`):

```bash
python3 -m venv .venv
source .venv/bin/activate        # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Open **`http://localhost:8080`** in your browser to explore the touchscreen simulator and switch between demo scenarios. Append `?mode=app` for the fullscreen laptop/UMPC layout, or visit `/mobile` for the phone companion view.

### Boot on a Laptop or GPD Pocket 3 (Live USB)

1. Download **`jacktrace-os-amd64.iso`** from the [`os-latest` GitHub Release](https://github.com/R-j-walker/jacktrace/releases/tag/os-latest).
2. Flash it to a USB drive with **Rufus** (DD Image mode) or **BalenaEtcher**, or drop the ISO onto a **Ventoy** drive.
3. Boot from USB and select **JackTrace OS Live** (or the dedicated **GPD Pocket 3** entry for upright screen & touch rotation).

### Build or Install on Hardware

See the **[Hardware, Enclosures & Setup Guide](docs/hardware-and-setup.md)** for full parts lists, power options, enclosure choices, and step-by-step installation scripts for Raspberry Pi 4 and Debian/Ubuntu x86_64 machines.

---

## Documentation

| Guide | What It Covers |
| :--- | :--- |
| [**Hardware, Enclosures & Setup Guide**](docs/hardware-and-setup.md) | Choosing between Pi 4, GPD Pocket 3, and a laptop; power bank vs. PoE options; compatible Bluetooth printers & USB adapters; step-by-step installation |
| [**User Guide: Field Diagnostics & Daily Tools**](docs/features.md) | Plain-English walkthrough of every screen, test, chart, mobile companion view, audit export, NetBox/Webhook sync, and system setting |
| [**Security Auditing (Pentest Mode) & Remote Access**](docs/pentest-and-remote.md) | How Authorized Pentest Mode works, its safety guardrails, active/passive security tools, inline tapping, and Tailcat remote tunnels |
| [**JackTrace OS Live USB Guide**](os-image/README.md) | Downloading, flashing, adding USB persistence, and building custom `amd64` Live ISOs |
| [**Minimal Field Bumper Enclosure**](enclosure/minimal/01_field_bumper/README.md) | **Recommended** compact, zero-soldering 3D-printed Pi 4 shell with optional MagSafe power bank recess |
| [**Extended-Grip Enclosure & PoE Guide**](enclosure/BUILD_GUIDE.md) | **Theoretical / untested** Pi 4 shell & circuit diagram for powering and charging directly over PoE + PiSugar 3 Plus UPS |
| [**Developer & Technical Reference**](docs/developer-guide.md) | Codebase layout, systemd services, environment variables, persistent data files, REST/WebSocket APIs, and running the test suite |

---

## Safety & Responsible Use

- **Authorized Networks Only:** Pentest Mode is designed strictly for networks you own or have written permission to test. It starts **disabled on every boot**, requires explicit confirmation before enabling, and automatically cleans up temporary bridges, captures, and spoofed MAC addresses when turned off.
- **Built-In Network Hygiene:** Local access on the device screen works immediately, while browsers connecting over the LAN must unlock using a per-boot **6-digit Remote Access PIN** (or a scanned QR portal link). The optional `JackTrace-AP` hotspot generates a unique passphrase per device, IP forwarding is disabled so the tester never accidentally routes traffic between networks, and sensitive credentials (Wi-Fi passphrases, 802.1X passwords, API tokens, and captured cleartext secrets) are masked or redacted.

---

## License

Released under the [MIT License](LICENSE).

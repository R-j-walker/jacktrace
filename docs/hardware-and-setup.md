# Hardware, Enclosures & Setup Guide

This guide helps you pick the right hardware for your JackTrace build, choose an enclosure and power option, pair optional accessories, and install the software step by step.

> - Want to see what JackTrace can do once it's running? Read the **[User Guide](features.md)**.
> - Looking for API endpoints, systemd services, or codebase details? Read the **[Developer & Technical Reference](developer-guide.md)**.

---

## 1. Choosing Your Hardware

JackTrace runs on three hardware styles — pick the one that best fits how you work:

| Feature | Raspberry Pi 4 Handheld | GPD Pocket 3 *(UMPC)* | Any x86_64 Laptop / Mini-PC |
| :--- | :---: | :---: | :---: |
| **Form Factor** | 5" touchscreen (`800×480`) in a 3D-printed shell | 8" swivel touchscreen (`1920×1200`) + built-in keyboard | Standard laptop or mini-PC |
| **Hardware Cable TDR (Dead Wall Jacks)** | **Yes** (Broadcom `BCM54213PE` PHY) | No *(safely disabled)* | No *(safely disabled)* |
| **Onboard Ethernet Speed** | `1GbE` *(2.5GbE via USB)* | Native `2.5GbE` | Depends on machine |
| **Wi-Fi Survey Bands** | `2.4 / 5 GHz` | `2.4 / 5 / 6 GHz` (Wi-Fi 6/6E) | Up to `6 GHz` (adapter dependent) |
| **Built-In Battery** | External USB-C / MagSafe power bank *(recommended)* | Built-in rechargeable battery + telemetry | Built-in battery (on laptops) |
| **Switch Serial Console** | USB-to-RJ45 console cable | Modular **RS-232** port or USB cable | USB-to-RJ45 console cable |
| **Setup Method** | Raspberry Pi OS Lite + setup scripts | Bootable Live USB or Debian/Ubuntu install | Bootable Live USB or Debian/Ubuntu install |

**Quick rule of thumb:**
- Choose a **Raspberry Pi 4** if **hardware cable TDR** (measuring distance to broken/shorted pairs on unpatched wall jacks) is a must-have, or if you want a dedicated low-cost 5" pocket instrument.
- Choose a **GPD Pocket 3** or **existing laptop + Live USB** if you want zero assembly, built-in battery and keyboard, `2.5GbE` / Wi-Fi 6E, and a switch serial console ready to go.

---

## 2. Raspberry Pi 4 Parts & Power Options

### Recommended Parts List (Zero Soldering)
- **Single-Board Computer:** **Raspberry Pi 4 Model B** *(specifically the Pi 4 — its onboard Broadcom `BCM54213PE` Ethernet chip provides the hardware cable TDR feature).*
- **Display:** **Waveshare 5" DSI Capacitive Touchscreen (`800×480`)** *(includes built-in Pi mounting standoffs and a `50 mm` DSI ribbon cable).*
- **Storage:** microSD card (`16 GB` or larger) running **Raspberry Pi OS Lite (64-bit)**.
- **Power:** Any reliable **`5 V / 3 A` USB-C power bank** — or a slim magnetic (**MagSafe**) power bank snapped onto the back of the Minimal Field Bumper shell with a short right-angle USB-C cable.

### Power Bank vs. Powering Over PoE
- **Simple USB-C / MagSafe Power Bank *(Recommended)*:** Plug-and-play, tested on real hardware, zero soldering, lighter, and keeps the Pi 4 compact.
- **Internal Battery + PoE Charging *(Theoretical / Untested)*:** If you specifically want to power and charge a Raspberry Pi 4 directly over Ethernet (PoE) without breaking hardware cable TDR, you cannot use a cheap inline PoE splitter in front of the Ethernet port — it requires a **Waveshare PoE HAT (C)** (with GPIO pins 2 & 4 isolated), a **PiSugar 3 Plus** UPS, and **two ideal diode modules** to prevent backfeed. The author chose not to build this variant, so it remains **untested**. If you want to attempt it, see the circuit diagram and notes in the **[Extended-Grip Enclosure & PoE Build Guide](../enclosure/BUILD_GUIDE.md)**.

### 3D-Printable Enclosures (Raspberry Pi 4)

Two support-free OpenSCAD enclosures are included in this repository:

| Enclosure | Status | Dimensions (`L×H×D`) | Power & Assembly | Guide & STLs |
| :--- | :--- | :--- | :--- | :--- |
| **Minimal Field Bumper** | **Recommended & Tested** | `137.6 × 93.0 × 38.5 mm` (`~47.5 mm` w/ slim MagSafe bank) | Direct Pi 4B + Waveshare 5" LCD + USB-C / MagSafe power bank. **Zero soldering**, captured side bumper rails. | [`enclosure/minimal/01_field_bumper/README.md`](../enclosure/minimal/01_field_bumper/README.md) |
| **Extended-Grip PoE Shell** | **Theoretical / Untested** | `173.3 × 96.0 × 63.3 mm` | Houses PiSugar 3 Plus UPS, Waveshare PoE HAT (C), dual ideal diode OR-ing, kickstand, and optional PoE sensing bay. | [`enclosure/BUILD_GUIDE.md`](../enclosure/BUILD_GUIDE.md) |

<p align="center">
  <img src="../enclosure/minimal/01_field_bumper/previews/preview_front_iso.png" alt="Minimal Field Bumper Enclosure (Recommended)" width="350">
  &nbsp;&nbsp;
  <img src="../enclosure/previews/preview_front_iso.png" alt="Extended-Grip PoE Enclosure (Theoretical)" width="350">
</p>

---

## 3. Optional Accessories

- **USB `2.5GbE` / Second Ethernet Adapter** *(e.g. Realtek `r8152` USB-C/USB-A)*: Plug in for `2.5GbE` throughput testing or pair with the onboard Ethernet port in `SYS → NICs & TAP` to create a transparent **Dual-NIC Inline Tap**.
- **USB-to-RJ45 Serial Console Cable** *(FTDI / CP210x / CH340)* or **GPD Pocket 3 RS-232 Module**: Automatically appears in the `CON` serial switch console view.
- **Secondary USB Wi-Fi Adapter:** Automatically detected alongside onboard Wi-Fi for Rogue AP / Evil Twin monitoring in Pentest Mode (`WIFI+`).

### Compatible Bluetooth Thermal Printers
JackTrace prints wall-drop labels and live port receipts over **Bluetooth Classic (SPP / RFCOMM)** via `LOG → BT PRINTER` and automatically selects the printer protocol from its Bluetooth name:

| Printer Family | Auto-Detection | Output Format | Notes |
| :--- | :--- | :--- | :--- |
| **58 mm ESC/POS Receipt / Label Printers** *(MTP-2, RPP02N, PT-210, POS-58, Bixolon, Epson, Star, Zebra in ESC/POS mode)* | Default (`escpos`) | 32-column text + hardware QR code | Works with standard portable 58 mm Bluetooth Classic ESC/POS printers |
| **Orgbro X3** *(300 DPI / 80 mm thermal sticker & label printer)* | Auto-detected when Bluetooth name is `X3`, starts with `X3-`/`X3_`/`X3 `, or contains `ORGBRO` | Full `864 px` monochrome raster label with text + QR code | Verified live on hardware with continuous paper and sticker rolls |

> **Not supported:** BLE-only (Bluetooth Low Energy GATT-only) mini-printers without Classic SPP, and proprietary TSPL/CPCL/Niimbot-only label makers.

---

## 4. Software Installation

### 1. Bootable Live USB (Any x86_64 Laptop or GPD Pocket 3)
The fastest way to run JackTrace on a laptop or GPD Pocket 3 without changing your existing OS:

1. Download **`jacktrace-os-amd64.iso`** from the [`os-latest` GitHub Release](https://github.com/R-j-walker/jacktrace/releases/tag/os-latest).
2. Write the ISO to a USB stick using **Rufus** (DD Image mode) or **BalenaEtcher**, or copy the `.iso` file onto a **Ventoy** USB drive.
3. Boot from USB and choose:
   - **JackTrace OS Live (Auto-Detect x86_64)** for standard laptops and mini-PCs, or
   - **JackTrace OS Live — GPD Pocket 3** for automatic upright screen, console, and touchscreen rotation.

See [`os-image/README.md`](../os-image/README.md) if you want to add USB persistence (to keep audit logs and Wi-Fi profiles across reboots) or build a custom ISO yourself.

---

### 2. Dedicated Raspberry Pi 4 Handheld

1. Flash **Raspberry Pi OS Lite (64-bit)** (Bookworm or Trixie) onto a microSD card using Raspberry Pi Imager (enable SSH and optionally pre-configure your home Wi-Fi during imaging).
2. Boot the Pi, connect over SSH, clone this repository to `~/jacktrace`, and run the setup scripts:

```bash
git clone https://github.com/R-j-walker/jacktrace.git ~/jacktrace
cd ~/jacktrace

# 1. Install networking tools, lldpd, optional tailcat, Python venv, and backend service
sudo bash scripts/setup_pi.sh eth0

# 2. Configure the Waveshare 5" DSI screen and fullscreen touchscreen kiosk
sudo bash scripts/setup_kiosk.sh            # Standard 0° orientation
# sudo bash scripts/setup_kiosk.sh --flip   # Optional: flip screen & touch 180°

# 3. Optional: add the JackTrace boot/shutdown splash screen
sudo bash scripts/setup_splash.sh
```

3. Reboot (`sudo reboot`). The Pi boots directly into the fullscreen JackTrace touchscreen interface.

---

### 3. Bare-Metal Linux Laptop or Dual-Boot GPD Pocket 3

**Debian 13 (Trixie)** (Netinst / Minimal) is recommended — it matches Raspberry Pi OS package parity with no Snap browser overhead and includes modern drivers for Intel Wi-Fi 6/6E (`iwlwifi`) and Realtek `2.5GbE` (`r8169`). Ubuntu is also supported.

```bash
git clone https://github.com/R-j-walker/jacktrace.git ~/jacktrace
cd ~/jacktrace

# For a GPD Pocket 3 (configures upright panel orientation & Goodix touch matrix):
sudo bash scripts/setup_x86.sh --profile gpd-pocket3 --mode desktop   # Desktop launcher (?mode=app)
# or:
sudo bash scripts/setup_x86.sh --profile gpd-pocket3 --mode kiosk     # Appliance kiosk on tty1

# For any other x86_64 laptop or mini-PC:
sudo bash scripts/setup_x86.sh --profile generic --mode desktop

# Optional seamless boot splash (keeps GRUB dual-boot menu visible):
sudo bash scripts/setup_splash_x86.sh --profile gpd-pocket3           # or --profile generic
```

---

### 4. Local Demo Mode (Windows / macOS / Linux)

Test the entire UI and workflow on any desktop computer without special hardware:

```bash
git clone https://github.com/R-j-walker/jacktrace.git
cd jacktrace
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8080
```

*(On Linux, run `NETTESTER_DEMO=1 uvicorn app.main:app --host 0.0.0.0 --port 8080` to force Demo Mode.)*

Open **`http://localhost:8080`** to try the 5" touchscreen simulator with 4 built-in demo scenarios, append `?mode=app` for fullscreen laptop/UMPC mode, or visit **`http://localhost:8080/mobile`** for the phone companion view.

---

## 5. First-Time Field Tips

- **Remote Access from Another Device on the LAN:** Local access on the JackTrace screen works immediately without a password. If you open `http://<jacktrace-ip>:8080` from another laptop or phone on the LAN, enter the per-boot **6-digit Remote Access PIN** shown under `SYS → REMOTE` — or simply scan the QR code on the `LOG` screen to open the Mobile Companion automatically.
- **Pulling Reports Without Site Wi-Fi:** Toggle the **`JackTrace-AP`** Field Hotspot from `LOG` to create a temporary local Wi-Fi network with a unique per-device passphrase, then scan the on-screen QR code from your phone.
- **Protecting Your Raspberry Pi microSD Card:** Once everything is configured on a Pi 4, you can toggle **Read-Only Root (`OverlayFS`)** under `SYS → DISPLAY & POWER` to minimize SD card wear during sudden power-offs.

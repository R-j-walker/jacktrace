# User Guide: Field Diagnostics & Daily Tools

This guide explains how to use JackTrace for everyday network troubleshooting, cabling verification, Wi-Fi surveys, and site audits — in plain language without needing to know how the underlying code works.

> - Looking for hardware choices, enclosures, or setup instructions? See the **[Hardware, Enclosures & Setup Guide](hardware-and-setup.md)**.
> - Looking for Authorized Pentest Mode or Tailcat remote tunnels? See **[Security Auditing & Remote Access](pentest-and-remote.md)**.
> - Looking for API endpoints, environment variables, or code architecture? See the **[Developer & Technical Reference](developer-guide.md)**.

---

## Getting Around the Interface

JackTrace runs the same live web interface across three screen layouts:

- **Handheld Touchscreen Mode (5" Raspberry Pi 4):** Fixed `800×480` layout designed so primary screens fit without scrolling, with large touch targets and a hidden mouse cursor. The left rail holds the 6 most-used views (`LIVE`, `PORT`, `TDR`, `PATH`, `WIFI`, `LOG`), a **`TOOLS`** drawer for secondary views (`SCAN`, `SEC`, `STAGE`, `CON`, `AUTO`), and **`SYS`** for settings.
- **Laptop / UMPC App Mode (`?mode=app`, e.g., GPD Pocket 3):** Scales to fill larger screens with a normal mouse cursor, physical keyboard and clipboard paste support, all main tools expanded directly onto the left rail, a `Ctrl+K` / `⌘K` **Command Palette** for quick jumping, and side-by-side detail panels on `LIVE` and `WIFI`.
- **Phone Mobile Companion (`/mobile`):** When you scan JackTrace's QR code from a smartphone (or open `/mobile` on the LAN), you get a portrait-friendly companion page to download PDF/CSV/JSON/PCAP/Burn-In exports, trigger a port LED blink, run AutoTest, save a wall drop, or add notes from your phone.

### Top Status Bar & Controls
Across the top of every screen, live status pills keep critical telemetry visible at a glance:
- **`JT` Badge:** Returns to the main `LIVE` screen.
- **Connection Indicator (`● WS` / `● OFFLINE`):** Shows whether live telemetry is streaming; automatically reconnects if the connection drops.
- **`LIVE` / `PENTEST` Pill:** Shows the active mode. Tapping it opens the confirmation gate to switch into (or exit) Authorized Pentest Mode.
- **`TC` & `PoE` Badges:** Appear automatically when a Tailcat remote tunnel is active or when the upstream switch advertises PoE / PoE+ power.
- **Wired & Wi-Fi Pills:** Show live link speed, carrier status, active IP address, and connected Wi-Fi network. Tap the wired pill to jump to Switch/Port details, or tap the Wi-Fi pill to manage Wi-Fi connections.
- **Battery Pill (`🔋`):** Shown automatically on laptops and UMPCs such as the GPD Pocket 3.
- **Sunlight Theme Toggle (`☀`):** Switches between the default dark matte-graphite theme and a high-contrast light theme for bright rooms or outdoor use.
- **`SYS` Button:** Displays CPU temperature and opens the System Settings modal.

### Built-In Touch Keyboard
On handheld touchscreen builds with no physical keyboard, tapping any text field opens a full-screen touch keyboard with a standard QWERTY layout, symbols, password masking (`Show` toggle), and an automatic **IP / Numpad** layout whenever you enter IP addresses, subnets, VLAN IDs, or port numbers. On laptops or the GPD Pocket 3, you can type directly with the physical keyboard or toggle virtual keys on and off.

---

## `LIVE` — Live Workbench & 7-Stage AutoTest

<p align="center">
  <img src="screenshots/01_live_workbench.png" alt="Live Workbench on 5-inch Touchscreen" width="370">
  &nbsp;&nbsp;
  <img src="screenshots/10_app_mode_workbench.png" alt="App Mode Split-Pane Live Workbench" width="420">
</p>

`LIVE` is your home screen as soon as you plug into a wall jack. It summarizes the health of the port in one glance:

- **Top Port Banner:** Shows the upstream switch port number (`PORT 17`), switch name and model, VLAN, IPv4 address, default gateway, a compact 7-step pass/warn/fail strip, and one-tap buttons to **Blink the switch port LED** or **Log the wall drop** to your current audit job.
- **At-a-Glance Summary Tiles:** Six live tiles show Cable/PHY pair status, Speed/Ping latency with sparkline, Wi-Fi survey summary, discovered subnet host counts, Security grade, and current Audit Job progress. Tapping any tile jumps straight into its detailed view.
- **Docked Inspector (Laptop / App Mode):** On wider screens, the full 7-step AutoTest breakdown and one-click copy buttons (IPv4, Switch/Port, MAC) appear docked on the right.

### 7-Stage Plug-In AutoTest (`AUTO`)
Every time you plug in an Ethernet cable (or tap **Run AutoTest**), JackTrace runs a 7-stage checklist:

| Stage | What It Checks |
| :--- | :--- |
| **1. Physical Link** | Link up, negotiated speed/duplex, pair downshift warnings, and cable/PHY error checks |
| **2. Switch ID** | Upstream switch name, model, and port ID discovered via LLDP, CDP, EDP, FDP, or SONMP |
| **3. IPv4 / DHCP** | Valid DHCP lease (flagging `169.254.x.x` self-assigned failures) or active static IP |
| **4. Default Gateway** | Ping reachability to the gateway and latency warning above `50 ms` |
| **5. DNS Resolver** | Confirms DNS resolution is working and measures response time |
| **6. Internet & Captive Portal** | Tests outbound reachability and detects captive-portal login redirects |
| **7. Security / NAC** | Checks overall L2 security score, Rogue DHCP alerts, ARP conflicts, and 802.1X status |

You can switch between **Standard WAN** mode (checks everything) and **LAN-Only** mode (skips Internet checks for isolated VLANs or comms cabinets), customize pass/fail expectations per audit job, and optionally turn on **Auto-Log** so every completed AutoTest is saved into your active floor audit automatically.

---

## `PORT` — Switch Identification, Port Blinking, VLANs & SNMP

<p align="center">
  <img src="screenshots/02_switch_faceplate.png" alt="Switch Faceplate and Port Intelligence" width="600">
</p>

Use `PORT` when you need to trace a cable back to a comms rack, check trunk VLANs, or pull deeper switch stats.

- **`FACEPLATE & ID`:** Listens passively for switch discovery frames (**LLDP, LLDP-MED, Cisco CDP, Extreme EDP, Foundry FDP, Nortel SONMP**) and draws an **8-, 16-, 24-, or 48-port switch faceplate** highlighting the exact port you are plugged into. Below the faceplate, cards display VLAN & 802.1X details, PoE power allocation vs. budget, and switch management IP / chassis MAC.
- **Credential-Free LED Port Blinker:** Tap **Blink LED** to pulse the Ethernet link (`1G / 100M / Off` or `On / Off`) so the physical port light flashes unmistakably on the switch — no switch login required. Automatically stops after a safety timeout (3 minutes by default).
- **`VLAN PROBE`:** Tests which tagged VLANs on a trunk port hand out DHCP leases. JackTrace creates temporary 802.1Q VLAN subinterfaces, sends a safe non-lease DHCP discovery packet to read the offered IP, DHCP server, gateway, and DNS, and tears down the temporary subinterfaces immediately afterward. You can edit and save your own preset VLAN list.
- **`SNMP v2c/v3`:** Queries the upstream switch (defaulting to the discovered management IP or gateway) on tap to fetch system description, uptime, interface error counters, IEEE PoE budget data, **live full-switch faceplate status** (`ifOperStatus`, `ifAdminStatus`, `ifHighSpeed`/`ifSpeed`, and `ifAlias` descriptions for every physical port), and **BRIDGE/Q-BRIDGE learned MAC addresses** on the connected port. Supports both SNMPv2c community strings and SNMPv3 credentials (stored server-side and masked from the UI).

---

## `TDR` — Cable Fault Distance & Live Wiremap

<p align="center">
  <img src="screenshots/03_cable_tdr_fault.png" alt="Hardware Cable TDR Broken Pair Fault" width="370">
  &nbsp;&nbsp;
  <img src="screenshots/04_wiremap_phy.png" alt="4-Pair Wiremap and PHY Signal Integrity" width="370">
</p>

- **`TDR` (Hardware Cable Diagnostics — Raspberry Pi 4 only):** Uses the Raspberry Pi 4's Broadcom Gigabit Ethernet chip to send diagnostic pulses down all 4 twisted pairs (`Pins 1–2`, `3–6`, `4–5`, `7–8`), reporting each pair as **OK**, **OPEN**, **SHORT**, or **CROSS-SHORT** along with the estimated distance to the fault in meters. Because it works at the physical chip level, it can measure broken cables even on **unpatched, dead wall sockets**.
  - **Cable Calibration (NVP):** One-tap presets for **Cat5e (69%)**, **Cat6 (72%)**, and **Cat6A (76%)**, or a custom `55–85%` NVP value under `SYS → IP & CAL`.
  - *Note on x86 laptops / GPD Pocket 3:* Non-Broadcom Ethernet chips do not support this hardware diagnostic. JackTrace detects the chip safely, disables hardware TDR writes, and shows a clear notice.
- **`WIREMAP` (Live PHY Integrity & Line Stress):** Shows a 4-pair schematic of the live link, Auto-MDIX status, 100M 2-pair downshift alerts, and live signal/CRC error counts (with automatic transient settle windows on plug-in so contact bounce doesn't cause false alarms). Includes a one-tap **Line Stress** burst test to check for packet loss, jitter, and CRC increments under load.
- **`OPTICS` (Fiber / SFP+ DOM):** Reads optical transceiver diagnostics (`ethtool -m`) when a DOM-capable SFP/SFP+ module is inserted (or via the **`Demo: 10GBASE-LR Fiber SFP+`** scenario). Displays TX/RX power (`dBm`) on an MSA alarm/warning budget bar, RX margin to warn/alarm thresholds, link attenuation (`dB`), vendor/part/serial, wavelength, connector, reach, temperature, voltage, and laser bias current (`mA`).

---

## `PATH` — Ping, Traceroute/MTR, Speed, iPerf3, Burn-In & DNS

<p align="center">
  <img src="screenshots/05_wan_speed.png" alt="WAN Speed and Bufferbloat Test" width="600">
</p>

Eight sub-tabs cover end-to-end connectivity, throughput, intermittent-fault hunting, SLA monitoring, and VoIP readiness:

1. **`LIVE PING`:** Continuous ping to `1.1.1.1`, your gateway, or any custom host with a live latency graph, packet loss percentage, min/avg/max RTT, and jitter.
2. **`TRACE/MTR`:** Run a hop-by-hop Traceroute, a continuous **MTR** monitor to spot packet loss at a specific hop over time, or **Path MTU / Jumbo Frame Discovery** to find the largest unfragmented packet size along the path.
3. **`WAN SPEED`:** Benchmarks download and upload speeds against Cloudflare Edge while measuring unloaded vs. loaded latency to calculate a **Bufferbloat grade (`A+`–`F`)**. Use the **Interface Selector (`Auto` | `ETH` | `Wi-Fi`)** to test wired and wireless side-by-side even when both are on the same subnet, and compare recent runs directly on screen.
4. **`iPERF3`:** Tests raw LAN throughput against saved target servers, auto-discovers local `_iperf3._tcp` servers on the subnet, or starts a local `:5201` `iperf3` server right on JackTrace so two testers (or a laptop) can benchmark a link end-to-end.
5. **`BURN-IN`:** Leaves JackTrace plugged into a flaky port for anywhere from **15 minutes to 24 hours** to catch intermittent faults. Continuously records link flaps, speed downshifts, NIC CRC errors, and ping loss/jitter, lets you drop timestamped **event markers** (e.g., "wiggled patch cord"), stores run history, and exports full results to CSV.
6. **`DNS`:** Tests `A`, `AAAA`, `PTR`, `SRV`, `TXT`, `CNAME`, `NS`, and `MX` lookups across multiple resolvers side-by-side (bound to the active interface) to catch split-horizon, hijacked, or slow DNS servers.
7. **`SLA` (Leave-Behind Branch Probe):** Runs continuous unattended uptime, RTT, DNS, HTTP, and HTTPS TLS certificate expiry checks on a configurable interval (`1m` / `5m` / `15m`). Persists rollups (`24h`/`7d` uptime, avg/p95 ping, outage transitions) in SQLite, exports CSV history, sends cooldown-protected transition webhooks, and offers an opt-in Prometheus **`/metrics`** scrape endpoint.
8. **`VOIP` (Real-Time Media & QoS):** Computes an ITU-T G.107 E-Model **MOS score (`1.0–4.5`)**, **R-Factor**, jitter, RTT, packet loss, and out-of-order count. Includes a toggleable **UDP `:5064` QoS Echo Responder** to detect **DSCP bleaching/remarking** (`EF`, `AF41`, `BE`) end-to-end (falling back to ICMP if no peer responder is active) plus a safe SIP `OPTIONS` probe for **SIP ALG** rewriting.

---

## `SCAN` — Subnet Hosts & Local Service Discovery

Two sub-tabs show what else is sharing the network:

- **`SUBNET HOSTS`:** Sweeps the local `/24` subnet, identifies hardware vendors from MAC addresses offline, resolves hostnames via reverse DNS and NetBIOS, and infers device roles (Gateway, Switch, Access Point, NAS, Printer, etc.).
  - **Tap any host** to open a **Deep Dive** modal that checks 17 common infrastructure ports, grabs HTTP page titles, shows service hints, and gives one-tap shortcuts to Ping, Traceroute, or send a **Wake-on-LAN** magic packet.
- **`SERVICES (mDNS/SSDP)`:** Actively browses local **mDNS / Bonjour** and **SSDP / UPnP** broadcasts to list printers, IP cameras, NAS appliances, AirPlay/Cast endpoints, and local `iperf3` servers without needing to scan ports.

---

## `WIFI` — Wireless Site Survey & Signal Walk Meter

<p align="center">
  <img src="screenshots/06_wifi_channels.png" alt="Wi-Fi Channel Overlap Graph" width="600">
</p>

- **`NETWORKS`:** Lists nearby `2.4 GHz`, `5 GHz`, and `6 GHz` (Wi-Fi 6E on supported x86 adapters) access points with SSID, BSSID, vendor, channel/width, **QBSS channel utilization & client count** (when advertised), security/Wi-Fi generation with **802.11k/v/r** roaming capability badges, signal strength (`dBm`), and a quick **Join** shortcut.
- **`CHANNEL GRAPH`:** Plots overlapping wireless channels and highlights the least congested `2.4 GHz` channel (`1`, `6`, or `11`). On wider App Mode screens, tap any AP in the right-hand list to highlight its channel footprint.
- **`WALK METER`:** Tap any access point to track its signal strength live over a rolling 60-sample graph while you walk through a room or corridor — or tap **Roam Walk** to log **BSSID handoffs, channel changes, RSSI transitions, and roam gap times** across enterprise APs. *(Unavailable while the `JackTrace-AP` hotspot is occupying the Wi-Fi radio.)*

---

## `SEC` — Security Grade, Layer-2 Forensics & Packet Capture

- **`SECURITY GRADE`:** Computes a `0–100` (`A`–`F`) network hygiene score, lets you run a safe non-lease **Rogue DHCP Trap** to detect unauthorized DHCP servers on the LAN, and watches passively for duplicate-IP / ARP spoofing conflicts.
- **`L2 / DHCP`:** Decodes **STP / RSTP Root Bridge** information, monitors **Broadcast / Multicast PPS storm** rates, tracks **IPv6 Router Advertisements**, and lists all received **DHCP options** (subnet mask, router, DNS, NTP, TFTP/PXE boot server, WPAD, lease time, and search domains).
- **`PCAP & TAP`:** Records Wireshark-compatible `.pcap` captures (`15s`, `60s`, or continuous up to a `100 MB` safety cap) directly on the active wired interface — or across both sides of a **Dual-NIC Inline Tap** bridge — ready to download straight to your phone or laptop.

---

## `LOG` — Floor Audits, Reports, NetBox Sync & Thermal Label Printing

<p align="center">
  <img src="screenshots/09_audit_log.png" alt="Wall Port Audit Log with Baseline Drift Detection" width="600">
</p>

- **`AUDIT LOG`:** Organize wall-drop tests into named floor or site jobs. Auto-increments port labels using quick prefixes (`W-`, `AP-`, `CAM-`, `SW-`, `DESK-`) and lets you attach freeform notes to any drop.
  - **Baseline & Drift Detection:** Capture a known-good port as your job baseline (or let JackTrace infer the job's dominant link speed and VLAN once 2+ drops are saved). Any drop that falls short — such as a `100M` downshift or wrong VLAN — is automatically flagged with a **`DRIFT`** badge.
  - **Exports & Phone QR Portal:** View a touch-friendly report right on screen or download **PDF**, **CSV**, and **JSON** exports. Scan the on-screen QR code from your phone (over your existing Wi-Fi or JackTrace's opt-in `JackTrace-AP` hotspot) to open the Mobile Companion and pull reports in one tap.
- **`MAP` (Interactive Floorplan & Wi-Fi Heatmap):** Upload a PNG, JPEG, or WebP site floorplan (or load the built-in **Demo Map**). Tap the map in **`📍 Pins`** mode to pin wall-drop labels color-coded by live audit verdict (`PASS`, `DRIFT`/`WARN`, `FAIL`), or switch to **`📶 Wi-Fi Heat`** mode to drop RSSI samples and render an inverse-distance-weighted (IDW) thermal signal overlay. The annotated floorplan is automatically embedded as an extra page in generated PDF reports.
- **`SYNC` (Webhook & NetBox):** Push saved drops automatically or in bulk to any **JSON Webhook** or directly to **NetBox DCIM** (matching the upstream switch and port to update its interface description). If you are in a comms room with no upstream internet, failed pushes wait in a local **offline retry queue** and sync automatically once connectivity returns. API tokens are stored server-side and never exposed in snapshots.
- **`PRINTER` (Bluetooth Thermal):** Pairs with compatible Bluetooth Classic thermal printers (**58 mm ESC/POS** receipt/label printers and the **Orgbro X3** 300 DPI sticker printer) to print wall-drop labels and live port receipts complete with scannable QR codes. See [Compatible Bluetooth Thermal Printers](hardware-and-setup.md#compatible-bluetooth-thermal-printers) before buying a printer.

---

## `STAGE` — Bench Staging & Pre-Deployment Kit

Accessible via **`TOOLS → STAGE`**, this workflow helps technicians pre-stage IP cameras, Wi-Fi APs, and VoIP phones on a workbench before shipping them to a site:

- **Wired-Only Ephemeral Bench DHCP:** Starts a temporary DHCP server bound strictly to the wired test interface (refuses wireless adapters) with configurable **Option 43** (hex or ASCII vendor-specific data), **Option 66** (TFTP server), **Option 150** (Cisco TFTP IP), and bootfile.
- **One-Tap Capture & Inventory:** Tap **`➕ Capture`** to log each device's MAC, OUI vendor, assigned IP, Option 60 vendor class, LLDP info, and PoE draw into SQLite with editable **Asset Tags** and notes.
- **CSV Export & QR Asset Labels:** Export the entire bench session as formula-safe CSV or print **QR asset stickers** directly to a paired Bluetooth thermal printer.

---

## `CON` — Serial Switch Console

Plug a USB-to-RJ45 console cable into a Raspberry Pi 4 or laptop — or use the modular **RS-232** expansion port on a **GPD Pocket 3** — to manage switches, routers, and firewalls directly from JackTrace's built-in terminal:

- Auto-detects serial ports (`ttyS*`, `ttyUSB*`, `ttyACM*`) with selectable baud rates (`9600`–`115200`) and one-tap **AUTO** baud probing.
- Supports physical keyboard typing, hardware `BREAK`, `Ctrl+C`, one-tap Cisco/Aruba/Juniper quick commands (`show ver`, `show int`, `show lldp`, `show vlan`), **user-defined custom macros** (`+ Macro`), **one-tap running-config backup** (`💾 Cfg` → downloadable `.CFG`), and `.TXT` session log downloads.

---

## `SYS` — Device & Network Settings

Tapping **`SYS`** in the bottom-left rail opens five hardware and network tabs:

1. **`DISPLAY & POWER`:** Hostname, uptime, CPU temperature, screen brightness presets, Diagnostic Bundle export (`.zip` for troubleshooting), safe Reboot/Shutdown, and — on Raspberry Pi 4 — `0°/180°` screen flip and Read-Only Root (`OverlayFS`) protection.
2. **`WI-FI`:** Connect JackTrace's Wi-Fi adapter to a site or office network (WPA2/WPA3 or hidden SSIDs), switch saved networks, or forget old credentials without affecting the wired Ethernet test port.
3. **`IP & CAL`:**
   - **Temporary Wired Static IPv4** (with one-tap **Revert to DHCP** and **Renew DHCP**; restricted to wired interfaces so you never lose Wi-Fi access).
   - **TDR Cable Jacket / NVP Calibration** (`Cat5e`, `Cat6`, `Cat6A`, or custom `55–85%`).
   - **Wired 802.1X Supplicant Tester** (`PEAP` / `TTLS`) using temporary credentials deleted immediately on stop.
4. **`NICs & TAP`:** Switch between the onboard Ethernet port and attached USB Ethernet adapters (such as a `2.5GbE` dongle), or toggle the **Dual-NIC Inline Tap** to bridge two wired ports transparently while forwarding LLDP and 802.1X traffic.
5. **`REMOTE`:** Launch zero-account **Tailcat** remote tunnels (covered in [Security Auditing & Remote Access](pentest-and-remote.md#remote-access-tailcat-tunnels)) and view the current **Remote Access PIN** required for other browsers on the LAN.

# Developer & Technical Reference

This document is for contributors, integrators, and power users who want to understand JackTrace's internal architecture, systemd services, persistent files, environment variables, REST/WebSocket APIs, and automated test suite.

> - Looking for user documentation? See the **[User Guide](features.md)** or **[Hardware, Enclosures & Setup Guide](hardware-and-setup.md)**.

---

## 1. Codebase Architecture

### Python Backend (`app/`)
| Module / Package | Responsibility |
| :--- | :--- |
| `app/main.py` | FastAPI application, `TesterRuntime` background poll/retry loops, WebSocket broadcasters (`/ws` and `/ws/mobile`), LAN auth middleware |
| `app/routers/` | Modular route definitions split by domain: `core.py` (UI, `/mobile`, snapshots, TDR, blinker), `diagnostics.py` (AutoTest, Ping, Trace/MTR, Speed, iPerf3, Burn-In, DNS, Services, Scan, Security, VLAN, SNMP), `audit.py` (jobs, reports, PCAP, hotspot, sync, BT printer), `pentest_serial.py` (Pentest Mode, Tailcat, Serial Console), `pro_features.py` (SLA Probe, `/metrics`, VoIP/QoS, Floorplan, Bench Staging), `system.py` (NICs/Tap, static IP, 802.1X, system controls, diag zip), `wifi.py` (Wi-Fi survey, walk meter, client) |
| `app/models.py`, `app/schemas.py` | Pydantic telemetry snapshots (`TesterSnapshot` and sub-models) and request/response schemas |
| `app/config.py`, `app/demo_data.py`, `app/deps.py` | `NETTESTER_*` settings, automatic wired/wireless interface discovery, 4 interactive demo scenarios, runtime dependency registry |
| `app/auth.py` | `LanAuthManager` — per-boot 6-digit Remote Access PIN, HMAC session cookie, WebSocket Origin guard, QR portal token, brute-force rate limiter |
| `app/probes.py`, `app/blinker.py`, `app/port_mapper.py` | `ethtool`/sysfs/LLDP/CDP/L3 telemetry probes, link speed-cycle/pulse LED blinker, and 8/16/24/48-port switch faceplate parser |
| `app/tdr.py` | Linux MDIO `BCM54213PE` hardware TDR (`0x0fc0..0x0fc5`), NVP calibration, IEEE `0x0A` + Broadcom `0x11`–`0x14` non-disruptive PHY wiring decoder, non-Broadcom PHY safety guard |
| `app/autotest.py`, `app/diagnostics.py`, `app/burnin.py`, `app/dns_diag.py` | 7-stage AutoTest engine, Ping, Traceroute/MTR, PMTU discovery, `SO_BINDTODEVICE`-bound Cloudflare WAN Speed + Bufferbloat, `iperf3`, long-running Burn-In monitor with SQLite history/CSV export, and pure-Python multi-resolver DNS diagnostics |
| `app/scanner.py`, `app/oui_db.py`, `app/host_inspect.py`, `app/service_discovery.py` | `/24` ARP sweep + NetBIOS (`UDP/137`), offline IEEE OUI vendor lookup, 17-port TCP Deep Dive, HTTP `<title>`, Wake-on-LAN, and pure-Python mDNS/Bonjour + SSDP browser & `_iperf3._tcp` advertiser |
| `app/sniffer.py`, `app/security.py`, `app/vlan_probe.py`, `app/snmp_client.py` | Raw `AF_PACKET` L2/STP/DHCP/EAPOL/ARP sniffer, `.pcap` capture manager, Rogue DHCP probe, `0–100` (`A`–`F`) security scorer, ephemeral 802.1Q VLAN prober, and pure-Python SNMPv2c/v3 client |
| `app/wifi_survey.py`, `app/wifi_client.py` | `iw` 2.4/5/6 GHz survey + 60-sample Signal Walk Meter, and `nmcli` Wi-Fi client manager |
| `app/audit.py`, `app/sync_client.py`, `app/printer.py`, `app/floorplan.py` | SQLite WAL wall-drop logger, baseline capture & drift checks, QR portal, formula-sanitized CSV + `fpdf2` PDF (with optional annotated floorplan page) + JSON exports, Webhook/NetBox offline retry queue, BlueZ RFCOMM thermal printer (`58 mm` ESC/POS & Orgbro X3 raster), and Pillow IDW floorplan pin-drop/heatmap manager |
| `app/sla_probe.py`, `app/voip_qos.py`, `app/staging.py` | Leave-behind SLA probe (SQLite rollups, transition webhooks, Prometheus `/metrics`), ITU-T G.107 E-Model VoIP/QoS tester + UDP `:5064` echo responder & SIP ALG check, and wired-only ephemeral Bench Staging DHCP (Options 43/66/150) inventory |
| `app/net_config.py`, `app/dot1x.py`, `app/nic_tap.py`, `app/serial_console.py`, `app/system_ctrl.py` | Non-persistent wired Static IPv4 & DHCP renew, ephemeral wired 802.1X PEAP/TTLS tester, Multi-NIC + `br0` Inline Tap, `pyserial` WebSocket Switch Console, and DSI/Wayland/OverlayFS/power/diag-zip controls |
| `app/version.py`, `app/updater.py` | Single-source `APP_VERSION`, strict SemVer parsing/comparison (filtering out `os-*` ISO tags), periodic ETag-cached GitHub Release checker, SHA-256 verification, safe tarball extraction, staged install with smoke test + automatic rollback |
| `app/pentest_mode.py`, `app/pentest_recon.py`, `app/pentest_sniffer.py`, `app/pentest_nac.py`, `app/pentest_wifi.py`, `app/tailcat_mgr.py` | Pentest Mode authorization gate, bounded `nmap`/TLS/SNMP recon, passive exposure & redacted cleartext analyzer, safe MAC clone/spoof with permanent MAC recovery, USB Wi-Fi rogue AP watch, and Tailcat tunnel manager |

### Frontend (`static/`)
- `static/index.html` & `static/style.css` — Single-page kiosk (`?kiosk=1`) and responsive App Mode (`?mode=app`) UI with Dark Matte-Graphite, Sunlight High-Contrast, and Crimson Pentest themes.
- `static/app.js` + `static/js/` (`state.js`, `keyboard.js`, `views_core.js`, `views_diag.js`, `views_audit_sys.js`, `views_pentest_serial.js`, `views_pro.js`) — Modular frontend handling WebSocket reconnection, view-gated DOM diffing, DPR-sharp canvases (Ping sparkline, Channel Overlap graph, Walk Meter, SLA chart, Floorplan heatmap), Command Palette (`Ctrl+K`), ANSI-stripped Serial Console, and touch keyboard.
- `static/mobile.html`, `static/mobile.css`, `static/mobile.js` — Lightweight portrait Mobile Companion UI served at `/mobile` backed by `/ws/mobile`.

---

## 2. Systemd Services & Provisioning Scripts

### Provisioning Scripts (`scripts/`)
- [`scripts/setup_pi.sh`](../scripts/setup_pi.sh) — Installs Linux networking utilities (`lldpd`, `ethtool`, `iproute2`, `tcpdump`, `arp-scan`, `iw`, `iperf3`, `traceroute`, `bluez`, `nmap`, etc.), configures multi-protocol `lldpd` (`LLDP/CDP/EDP/FDP/SONMP` + PoE PD TLV), enforces `net.ipv4.ip_forward=0`, disables `*-wait-online.service`, installs `tailcat` when online, builds `.venv`, and enables `pi-nettester.service`.
- [`scripts/setup_kiosk.sh`](../scripts/setup_kiosk.sh) — Configures Waveshare 5" DSI KMS (`vc4-kms-dsi-7inch`, optional `--flip`), installs `cage` + `chromium` + transparent touch cursor theme, and enables `jacktrace-kiosk.service` (`http://127.0.0.1:8080/?kiosk=1`).
- [`scripts/setup_splash.sh`](../scripts/setup_splash.sh) — Installs the `800×480` Plymouth boot/shutdown theme and seamless DRM handoff (`jacktrace-splash-handoff.service`) for Raspberry Pi 4.
- [`scripts/setup_x86.sh`](../scripts/setup_x86.sh) & [`scripts/setup_splash_x86.sh`](../scripts/setup_splash_x86.sh) — Provisions Debian/Ubuntu x86_64 hosts (`--profile generic` or `--profile gpd-pocket3`, `--mode desktop` or `--mode kiosk`) and optional Plymouth boot splash.

### Systemd Units (`systemd/`)
| Unit File | Runs As | Purpose |
| :--- | :--- | :--- |
| [`systemd/pi-nettester.service`](../systemd/pi-nettester.service) | `root` | Runs `.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8080` after `network.target` and `lldpd.service` (`NETTESTER_DEMO=0`) |
| [`systemd/jacktrace-splash-handoff.service`](../systemd/jacktrace-splash-handoff.service) | `root` | Holds Plymouth boot splash until FastAPI responds on `:8080`, then hands off cleanly to the UI |
| [`systemd/jacktrace-kiosk.service`](../systemd/jacktrace-kiosk.service) | Kiosk user | Launches Wayland `cage` + Chromium kiosk on `tty1` |

---

## 3. Persistent Runtime Data (`data/`)

Runtime configuration and logs are stored in `data/` (ignored by Git):

- `data/jacktrace_audit.db` — SQLite WAL database for audit jobs, saved `wall_ports`, `sync_queue` offline retries, Burn-In run history, SLA samples/alerts, floorplan metadata/pins/Wi-Fi points, and staged bench devices
- `data/hotspot_pass.txt` — Auto-generated per-device `JT-XXXX-XXXX` WPA2 passphrase for `JackTrace-AP` (mode `0600`)
- `data/sync_settings.json` — Webhook URL/Bearer token, NetBox URL/API token, and auto-sync preferences
- `data/printer_settings.json` — Paired Bluetooth printer MAC, name, RFCOMM channel, and protocol override (`auto` / `escpos` / `orgbro_x3`)
- `data/tdr_settings.json` — Selected cable jacket label and NVP percentage (`55.0–85.0`)
- `data/vlan_settings.json` — Custom 802.1Q VLAN Trunk Prober presets
- `data/snmp_settings.json` — Saved SNMPv2c/v3 settings (server-side only)
- `data/original_macs.json` — Permanent hardware MAC addresses stored prior to any MAC spoofing for guaranteed recovery
- `data/serial_macros.json` — User-defined serial switch console command macros (up to 12)
- `data/serial_configs/` — Timestamped switch running-config backups captured via the Serial Console (`switch_cfg_*.cfg`, keeps newest 20)
- `data/sla_settings.json` — Leave-behind SLA probe targets, interval, thresholds, webhook settings, and Prometheus `/metrics` opt-in
- `data/floorplans/` — Normalized PNG floorplan images keyed by audit job slug
- `data/update_settings.json` — OTA updater preferences (`auto_check`, `include_prereleases`, `check_interval_hours`), cached GitHub `ETag`, and last-seen release metadata
- `data/.rollback_backup/` — Previous managed application snapshot retained for one-tap manual or automatic rollback

---

## 4. Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `NETTESTER_IFACE` | Auto (`eth0` / `end0` / first wired NIC) | Primary wired Ethernet test interface |
| `NETTESTER_WIFI_IFACE` | Auto (`wlan0` or first wireless NIC) | Primary Wi-Fi interface for Survey, Client & Hotspot |
| `NETTESTER_HOST` | `0.0.0.0` | Uvicorn bind address |
| `NETTESTER_PORT` | `8080` | HTTP / WebSocket server port |
| `NETTESTER_DEMO` | `1` off-Linux, `0` on Linux | Set `1`/`true` to force Demo Mode on Linux |
| `NETTESTER_ACCESS_PIN` | Random 6-digit PIN per boot | Override the LAN Remote Access PIN required for non-local browsers |
| `NETTESTER_ALLOW_UNAUTH_LAN` | `0` (`false`) | Set `1` only in trusted lab environments to disable LAN PIN enforcement |
| `NETTESTER_AP_PASS` | Auto (`data/hotspot_pass.txt`) | Override the `JackTrace-AP` Field Hotspot WPA2 passphrase (`>= 8` chars) |
| `NETTESTER_POLL_SEC` | `2.0` | Background link/LLDP/PHY poll interval (seconds) |
| `NETTESTER_BLINK_MAX_SEC` | `180` | Auto-stop safety timeout for LED Port Blinker (seconds) |
| `NETTESTER_TDR_TICKS_PER_M` | `97.4` | Base Broadcom ECD raw ticks per meter at `69%` NVP (`Cat5e`) |
| `NETTESTER_UPDATE_REPO` | `R-j-walker/jacktrace` | Override GitHub `owner/repo` slug used by the OTA update checker |

---

## 5. REST & WebSocket API Overview

| Group | Endpoints |
| :--- | :--- |
| **UI, Mobile, Auth & Live Stream** | `GET /`, `GET /mobile`, `WS /ws`, `WS /ws/mobile`, `GET /api/snapshot`, `GET /api/mobile/summary`, `GET /api/mobile/ports`, `POST /api/mobile/blink`, `POST /api/mobile/save`, `POST /api/mobile/autotest`, `POST /api/mobile/port/{row_id}/notes`, `POST /api/rescan`, `POST /api/mode`, `GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/logout` |
| **Link, TDR & PHY** | `POST /api/tdr/run`, `POST /api/tdr/calibration`, `POST /api/stress`, `POST /api/phy/reset-counters` |
| **Switch, Blink, VLAN & SNMP** | `POST /api/blink/toggle`, `POST /api/vlan/presets`, `POST /api/vlan/probe`, `POST /api/snmp/query` |
| **Serial Switch Console** | `WS /ws/serial`, `GET /api/serial/ports`, `POST /api/serial/connect`, `POST /api/serial/disconnect`, `POST /api/serial/send`, `POST /api/serial/break`, `POST /api/serial/clear`, `POST /api/serial/autobaud`, `POST /api/serial/backup-config`, `GET /api/serial/backups/{filename}`, `POST /api/serial/macros` |
| **AutoTest, Path, Burn-In & DNS** | `POST /api/autotest/config`, `POST /api/autotest/run`, `POST /api/diag/ping/start`, `POST /api/diag/ping/stop`, `POST /api/diag/traceroute`, `POST /api/diag/mtr/start`, `POST /api/diag/mtr/stop`, `POST /api/diag/speedtest`, `POST /api/diag/mtu`, `POST /api/diag/dns`, `POST /api/diag/iperf/client`, `POST /api/diag/iperf/server`, `POST /api/diag/iperf/targets`, `POST /api/diag/iperf/discover`, `POST /api/diag/burnin/start`, `POST /api/diag/burnin/stop`, `POST /api/diag/burnin/marker`, `GET /api/diag/burnin/export.csv`, `GET /api/diag/burnin/history`, `GET /api/diag/burnin/runs/{run_id}.csv`, `DELETE /api/diag/burnin/runs/{run_id}` |
| **Subnet Scan, Services & WoL** | `POST /api/scan/start`, `POST /api/host/inspect`, `POST /api/host/wol`, `GET /api/services`, `POST /api/services/scan` |
| **Wi-Fi Survey & Client** | `POST /api/wifi/scan`, `POST /api/wifi/walk/start`, `POST /api/wifi/walk/stop`, `GET /api/wifi/client/status`, `POST /api/wifi/client/scan`, `POST /api/wifi/client/connect`, `POST /api/wifi/client/disconnect`, `POST /api/wifi/client/forget` |
| **Security & Forensics** | `POST /api/security/probe`, `POST /api/audit/pcap/start`, `POST /api/audit/pcap/stop`, `GET /api/audit/latest.pcap`, `POST /api/sniffer/clear-exposure` |
| **Audit, Baselines, Sync & BT Printer** | `GET /api/audit/ports`, `POST /api/audit/save`, `DELETE /api/audit/port/{row_id}`, `POST /api/audit/port/{row_id}/notes`, `POST /api/audit/baseline/capture`, `DELETE /api/audit/baseline`, `POST /api/audit/job`, `POST /api/audit/job/switch`, `DELETE /api/audit/job/{job_name}`, `GET /api/audit/job/profile`, `POST /api/audit/job/profile`, `POST /api/audit/prefix`, `GET /api/audit/report.pdf`, `GET /api/audit/report.csv`, `GET /api/audit/report.json`, `POST /api/audit/hotspot`, `POST /api/sync/config`, `POST /api/sync/test-netbox`, `POST /api/sync/push-job`, `POST /api/sync/flush`, `POST /api/sync/queue/clear`, `POST /api/printer/scan`, `POST /api/printer/select`, `POST /api/printer/print-live`, `POST /api/printer/print-port/{row_id}` |
| **SLA Probe & Prometheus** | `POST /api/sla/config`, `POST /api/sla/start`, `POST /api/sla/stop`, `POST /api/sla/test-webhook`, `GET /api/sla/export.csv`, `GET /metrics` |
| **VoIP / Real-Time QoS** | `POST /api/voip/run`, `POST /api/voip/responder` |
| **Floorplan & Heatmap** | `GET /api/floorplan/image`, `POST /api/floorplan/upload`, `POST /api/floorplan/demo`, `DELETE /api/floorplan`, `POST /api/floorplan/pins`, `DELETE /api/floorplan/pins/{pin_id}`, `POST /api/floorplan/wifi-points`, `DELETE /api/floorplan/wifi-points` |
| **Bench Staging Kit** | `POST /api/staging/dhcp`, `POST /api/staging/capture`, `POST /api/staging/device/{device_id}/notes`, `DELETE /api/staging/device/{device_id}`, `POST /api/staging/clear`, `GET /api/staging/export.csv`, `POST /api/staging/print/{device_id}` |
| **Network, 802.1X, Multi-NIC & System** | `POST /api/net/ipv4/static`, `POST /api/net/ipv4/dhcp`, `POST /api/net/dhcp-renew`, `POST /api/dot1x/start`, `POST /api/dot1x/stop`, `GET /api/nics/list`, `POST /api/nics/select`, `POST /api/tap/toggle`, `POST /api/system/backlight`, `POST /api/system/orientation`, `POST /api/system/overlayfs`, `POST /api/system/power`, `GET /api/system/diag.zip` |
| **OTA Software Updates** | `GET /api/update/status`, `POST /api/update/check`, `POST /api/update/config`, `POST /api/update/install`, `POST /api/update/rollback` |
| **Authorized Pentest Mode** *(requires `enable=true`)* | `GET /api/pentest/status`, `POST /api/pentest/mode`, `POST /api/pentest/preflight`, `POST /api/pentest/recon/start`, `POST /api/pentest/recon/stop`, `POST /api/pentest/recon/clear`, `POST /api/pentest/mac/spoof`, `POST /api/pentest/mac/restore`, `POST /api/pentest/wifi/watch` |
| **Tailcat Remote Access** | `GET /api/tailcat/status`, `POST /api/tailcat/start`, `POST /api/tailcat/stop`, `POST /api/tailcat/webhook` |

---

## 6. Local Development & Automated Tests

### Run the Development Server (Demo Mode)
```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8080 --reload
```

### Run the Automated Test Suite
The repository includes **206 automated tests** across 32 test modules in `tests/`:

```bash
python -m pytest -v
```

---

## 7. Publishing New Releases & OTA Updates

JackTrace devices periodically check **GitHub Releases** for newer Semantic Version (`vX.Y.Z`) application releases. Live USB ISO-only tags (`os-v*`) are automatically ignored by the in-app updater, while every `v*.*.*` release automatically builds and attaches `jacktrace-os-amd64.iso` + `.sha256` alongside the app tarball.

### Publishing a Release
1. Bump `APP_VERSION` in `app/version.py` (for example, `"2.2.0"` or `"2.2.0-rc.1"` for a beta pre-release) and commit/push to `main`.
2. Trigger `.github/workflows/release.yml` using either method:
   - **Option A — GitHub Web UI (easiest):** Open **Actions → Publish JackTrace Release → Run workflow**, enter the version (without leading `v`, e.g. `2.2.0`), optionally add custom release notes, toggle **prerelease** or **skip_iso**, then click **Run workflow**.
   - **Option B — Git Tag:**
     ```bash
     git tag -a v2.2.0 -m "JackTrace v2.2.0"
     git push origin v2.2.0
     ```
3. GitHub Actions runs chained jobs to assemble a **Draft** release containing both the app tarball and the Live ISO:
   - **`release` (~45s):** Runs `pytest`, verifies `app/version.py` matches the release version, and packages `jacktrace-v<VERSION>.tar.gz` + `.sha256`.
   - **`publish-release`:** Creates the **Draft** `v<VERSION>` GitHub Release with the tarball and `.sha256`.
   - **`build-iso` (~8–10 min, unless `skip_iso` is checked) + `publish-iso`:** Builds `jacktrace-os-amd64.iso` + `.sha256` via `os-image/build.sh` and attaches them to the draft `v<VERSION>` release.
4. Sign and publish the draft release offline using `scripts/sign_release.py` (e.g. `python scripts/sign_release.py sign v2.2.0 --bw-item jacktrace-ota-signing-key`). Once published, GitHub automatically updates `releases/latest` with both the signed app tarball and the Live ISO.

### How Devices Update Safely
- Devices poll `GET /repos/<owner>/<repo>/releases?per_page=20` every **6 hours** using `If-None-Match` ETags (`304 Not Modified` costs zero rate limit and fails quietly when offline).
- When a newer version is available, a topbar pill (`⬆ vX.Y.Z`) and badge on `SYS → UPDATE` appear with the Markdown release notes.
- During installation, the updater:
  1. Enforces an HTTPS GitHub host allowlist and a `100 MB` size cap.
  2. Verifies the downloaded archive against `.sha256` before extracting.
  3. Rejects symlinks, device nodes, absolute paths, and `..` traversal while extracting to `data/.update_staging/`.
  4. Runs `py_compile` across staged `app/*.py` and installs updated `requirements.txt` packages only if changed (before touching live files).
  5. Backs up the existing managed files to `data/.rollback_backup/` without touching `data/` or `.venv/`, installs the update, and runs an import smoke test (`import app.main, app.version`).
  6. Automatically rolls back if the smoke test fails; otherwise triggers `systemctl restart --no-block pi-nettester.service` and reloads the UI.
- **Read-Only Root (OverlayFS)** on Raspberry Pi blocks installs until disabled and rebooted; **Live USB** warns that in-app installs are RAM-only until reboot.
- Devices running versions older than `v2.1.0` need one final manual pull/SSH push to bootstrap the updater.

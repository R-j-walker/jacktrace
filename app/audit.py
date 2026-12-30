import base64
import contextlib
import csv
import functools
import io
import json
import os
import re
import secrets
import sqlite3
import string
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

import segno
from fpdf import FPDF

from .models import (
    AuditJobSummary,
    AuditPortalState,
    AutoTestJobProfile,
    BaselineDiffState,
    BaselineDriftItem,
    BurnInState,
    GoldenBaseline,
    PcapCaptureState,
    PentestState,
    SavedWallPort,
    SecurityReportState,
    SubnetScanState,
    TesterSnapshot,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_DB_PATH = DATA_DIR / "jacktrace_audit.db"
DEFAULT_HOTSPOT_PASS_PATH = DATA_DIR / "hotspot_pass.txt"
_AP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _csv_safe(val: object) -> str:
    """Neutralize spreadsheet formula-injection prefixes in CSV cells."""
    s = str(val if val is not None else "")
    if not s or s == "—":
        return s
    stripped = s.lstrip()
    if s[0] in ("=", "+", "-", "@", "\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        if s[0] == "-" and s == stripped:
            try:
                float(s)
                return s
            except ValueError:
                pass
        return "'" + s
    return s


def get_or_create_hotspot_password(path: Path = DEFAULT_HOTSPOT_PASS_PATH) -> str:
    """Return a non-default per-device WPA2 passphrase for JackTrace-AP."""
    env_pw = (os.getenv("NETTESTER_AP_PASS") or "").strip()
    if len(env_pw) >= 8:
        return env_pw
    try:
        if path.is_file():
            stored = path.read_text(encoding="utf-8").strip()
            if len(stored) >= 8 and stored.lower() != "jacktrace":
                return stored
    except OSError:
        pass

    part_a = "".join(secrets.choice(_AP_ALPHABET) for _ in range(4))
    part_b = "".join(secrets.choice(_AP_ALPHABET) for _ in range(4))
    pw = f"JT-{part_a}-{part_b}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".hotspot_", suffix=".tmp", dir=str(path.parent))
        os.close(fd)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(pw + "\n")
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except OSError:
        pass
    return pw


def _pdf_safe(text: str) -> str:
    """Sanitize Unicode punctuation to Latin-1 safe equivalents for built-in PDF fonts."""
    if not text:
        return "-"
    repl = (
        text.replace("•", "|")
        .replace("—", "-")
        .replace("–", "-")
        .replace("→", "->")
        .replace("◄", "<")
        .replace("▸", ">")
        .replace("⚠", "[!]")
        .replace("✓", "[OK]")
        .replace("Ω", "Ohm")
    )
    return repl.encode("latin-1", errors="replace").decode("latin-1")


@functools.lru_cache(maxsize=32)
def make_qr_data_uri(url: str) -> str:
    qr = segno.make(url, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=3, border=1, dark="#0f172a", light="#ffffff")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


_WLAN_PORTAL_CACHE: dict = {}


def invalidate_wlan_portal_cache() -> None:
    _WLAN_PORTAL_CACHE.clear()


def detect_wlan_portal_info(
    port: int = 8080,
    fallback_eth_ip: str = "—",
    wifi_iface: str = "wlan0",
) -> Tuple[bool, str, str, str]:
    w_if = (wifi_iface or "wlan0").strip() or "wlan0"
    cache_key = (port, fallback_eth_ip, w_if)
    now_m = time.monotonic()
    if os.name != "nt":
        cached = _WLAN_PORTAL_CACHE.get(cache_key)
        if cached and (now_m - cached[0]) < 4.0:
            return cached[1]

    wifi_ip = ""
    ap_active = False
    ssid = "Wi-Fi"

    if os.name != "nt":
        try:
            proc = subprocess.run(
                ["ip", "-j", "-4", "addr", "show", "dev", w_if],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                arr = json.loads(proc.stdout)
                for item in arr:
                    for ai in item.get("addr_info", []):
                        if ai.get("local"):
                            wifi_ip = ai["local"]
                            break
        except Exception:
            pass

        try:
            iw = subprocess.run(
                ["iw", "dev", w_if, "info"],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if iw.returncode == 0 and iw.stdout:
                for line in iw.stdout.splitlines():
                    s = line.strip()
                    if s.startswith("type "):
                        ap_active = "AP" in s.upper()
                    elif s.startswith("ssid "):
                        ssid = s[5:].strip()
        except Exception:
            pass

    host_for_url = wifi_ip
    if not host_for_url:
        if fallback_eth_ip and fallback_eth_ip != "—" and not fallback_eth_ip.startswith("169.254."):
            host_for_url = fallback_eth_ip
        else:
            host_for_url = "localhost"

    portal_url = f"http://{host_for_url}:{port}"
    res = (ap_active, ssid, (wifi_ip or "—"), portal_url)
    if os.name != "nt":
        _WLAN_PORTAL_CACHE[cache_key] = (now_m, res)
    return res


def toggle_wlan_hotspot(enable_ap: bool, wifi_iface: str = "wlan0") -> Tuple[bool, str]:
    invalidate_wlan_portal_cache()
    w_if = (wifi_iface or "wlan0").strip() or "wlan0"
    if os.name == "nt":
        return False, f"Hotspot toggle requires Linux {w_if} hardware."

    if enable_ap:
        ap_pass = get_or_create_hotspot_password()
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=0"], capture_output=True, check=False)
        res = subprocess.run(
            [
                "nmcli",
                "device",
                "wifi",
                "hotspot",
                "ifname",
                w_if,
                "con-name",
                "JackTrace-Hotspot",
                "ssid",
                "JackTrace-AP",
                "password",
                ap_pass,
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if res.returncode == 0:
            return True, f"Hotspot JackTrace-AP (pass: {ap_pass}) active"
        return False, (res.stderr.strip() or "nmcli hotspot failed")
    else:
        subprocess.run(["nmcli", "connection", "down", "JackTrace-Hotspot"], capture_output=True, timeout=6.0, check=False)
        subprocess.run(["nmcli", "connection", "delete", "JackTrace-Hotspot"], capture_output=True, timeout=6.0, check=False)
        subprocess.run(["nmcli", "device", "connect", w_if], capture_output=True, timeout=8.0, check=False)
        return True, f"Reconnected {w_if} to client Wi-Fi"


def _poe_tier(standard: str, watts: Optional[float]) -> int:
    s = (standard or "").lower()
    if "bt" in s or "poe++" in s or (watts is not None and watts >= 45.0):
        return 3
    if "at" in s or "poe+" in s or (watts is not None and watts >= 20.0):
        return 2
    if "af" in s or "poe" in s or (watts is not None and watts > 0.0):
        return 1
    return 0


def evaluate_baseline_diff(
    snap: TesterSnapshot,
    baseline: Optional[GoldenBaseline],
) -> BaselineDiffState:
    """Compare live port telemetry against a job's saved Golden Port baseline."""
    if baseline is None:
        return BaselineDiffState(active=False, baseline=None, status="NONE", drift_count=0, drifts=[])

    if not snap.link.carrier_up:
        return BaselineDiffState(
            active=True,
            baseline=baseline,
            status="NO_LINK",
            drift_count=0,
            drifts=[],
        )

    drifts: List[BaselineDriftItem] = []

    # 1. Native VLAN
    if baseline.native_vlan is not None and snap.vlan.native_vlan != baseline.native_vlan:
        act_v = f"VLAN {snap.vlan.native_vlan}" if snap.vlan.native_vlan is not None else "Untagged/None"
        drifts.append(
            BaselineDriftItem(
                field="native_vlan",
                severity="FAIL",
                expected=f"VLAN {baseline.native_vlan}",
                actual=act_v,
                message=f"Native VLAN {act_v} (expected VLAN {baseline.native_vlan})",
            )
        )

    # 2. Tagged VLANs (also flags unexpected trunk VLANs when baseline is an access port)
    exp_set = sorted(set(baseline.tagged_vlans or []))
    act_set = sorted(set(snap.vlan.tagged_vlans or []))
    if exp_set != act_set:
        missing = [v for v in exp_set if v not in act_set]
        extra = [v for v in act_set if v not in exp_set]
        detail_parts = []
        if missing:
            detail_parts.append("missing " + ",".join(str(v) for v in missing))
        if extra:
            detail_parts.append("extra " + ",".join(str(v) for v in extra))
        drifts.append(
            BaselineDriftItem(
                field="tagged_vlans",
                severity="FAIL" if missing else "WARN",
                expected=",".join(str(v) for v in exp_set) if exp_set else "None",
                actual=",".join(str(v) for v in act_set) if act_set else "None",
                message=f"Tagged VLAN drift ({'; '.join(detail_parts)})",
            )
        )

    # 3. Voice VLAN
    if baseline.voice_vlan is not None and snap.vlan.voice_vlan != baseline.voice_vlan:
        act_voip = f"VLAN {snap.vlan.voice_vlan}" if snap.vlan.voice_vlan is not None else "None"
        drifts.append(
            BaselineDriftItem(
                field="voice_vlan",
                severity="WARN",
                expected=f"VLAN {baseline.voice_vlan}",
                actual=act_voip,
                message=f"Voice VLAN {act_voip} (expected {baseline.voice_vlan})",
            )
        )

    # 4. PoE / PoE+
    if baseline.poe_enabled:
        exp_tier = _poe_tier(baseline.poe_standard, baseline.poe_min_watts)
        act_tier = _poe_tier(snap.poe.standard, snap.poe.allocated_watts) if snap.poe.enabled else 0
        exp_lbl = baseline.poe_standard or (f"PoE ({baseline.poe_min_watts}W)" if baseline.poe_min_watts else "PoE")
        if not snap.poe.enabled:
            drifts.append(
                BaselineDriftItem(
                    field="poe",
                    severity="FAIL",
                    expected=exp_lbl,
                    actual="No PoE",
                    message=f"Missing {exp_lbl}",
                )
            )
        elif exp_tier > 0 and act_tier < exp_tier:
            act_lbl = snap.poe.standard or f"{snap.poe.allocated_watts or '?'}W"
            drifts.append(
                BaselineDriftItem(
                    field="poe",
                    severity="FAIL",
                    expected=exp_lbl,
                    actual=act_lbl,
                    message=f"PoE downgraded: {act_lbl} (expected {exp_lbl})",
                )
            )

    # 5. Speed
    if baseline.speed_mbps is not None and snap.link.speed_mbps != baseline.speed_mbps:
        act_sp = snap.link.speed_mbps or 0
        sev = "FAIL" if act_sp < baseline.speed_mbps else "WARN"
        drifts.append(
            BaselineDriftItem(
                field="speed",
                severity=sev,
                expected=f"{baseline.speed_mbps} Mbps",
                actual=f"{act_sp} Mbps" if act_sp else "Unknown",
                message=f"Link speed {act_sp or '?'}M (expected {baseline.speed_mbps}M)",
            )
        )

    # 6. Switch identity
    if baseline.switch_name and baseline.switch_name not in ("—", "No Switch Detected", "UNPATCHED / UNKNOWN"):
        act_sw = snap.switch.switch_name if snap.switch.detected else "No Switch"
        if act_sw.strip().lower() != baseline.switch_name.strip().lower():
            drifts.append(
                BaselineDriftItem(
                    field="switch",
                    severity="WARN",
                    expected=baseline.switch_name,
                    actual=act_sw,
                    message=f"Different switch: {act_sw} (expected {baseline.switch_name})",
                )
            )

    # 7. Default Gateway
    if baseline.gateway_ip and baseline.gateway_ip != "—":
        act_gw = snap.l3.gateway_ip or "—"
        if act_gw != baseline.gateway_ip:
            drifts.append(
                BaselineDriftItem(
                    field="gateway",
                    severity="FAIL",
                    expected=baseline.gateway_ip,
                    actual=act_gw,
                    message=f"Gateway {act_gw} (expected {baseline.gateway_ip})",
                )
            )

    # 8. DNS Server
    if baseline.dns_server and baseline.dns_server != "—":
        act_dns = snap.l3.dns_server or "—"
        if act_dns != baseline.dns_server:
            drifts.append(
                BaselineDriftItem(
                    field="dns",
                    severity="WARN",
                    expected=baseline.dns_server,
                    actual=act_dns,
                    message=f"DNS {act_dns} (expected {baseline.dns_server})",
                )
            )

    return BaselineDiffState(
        active=True,
        baseline=baseline,
        status="DRIFT" if drifts else "MATCH",
        drift_count=len(drifts),
        drifts=drifts,
    )


def format_baseline_drift_summary(diff: BaselineDiffState) -> str:
    if not diff.active:
        return ""
    if diff.status == "MATCH":
        return "MATCH"
    if diff.status == "NO_LINK":
        return "NO_LINK"
    parts = [d.message for d in diff.drifts[:3]]
    if len(diff.drifts) > 3:
        parts.append(f"+{len(diff.drifts) - 3} more")
    return " | ".join(parts)


class _AuditReportPDF(FPDF):
    def __init__(self, job_name: str, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.job_name = job_name

    def footer(self) -> None:
        self.set_y(-11.5)
        self.set_draw_color(214, 218, 224)
        self.line(10, self.get_y(), 287, self.get_y())
        self.set_y(-10.0)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(113, 113, 122)
        self.cell(
            200,
            5,
            _pdf_safe(f"JackTrace Field Audit Report  |  {self.job_name}")[:110],
            new_x="RIGHT",
            new_y="TOP",
        )
        self.cell(77, 5, f"Page {self.page_no()}/{{nb}}", align="R")


class AuditStore:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    @staticmethod
    def _sanitize_prefix(prefix: Optional[str]) -> str:
        clean = re.sub(r"[^A-Za-z0-9]", "", (prefix or "").upper())[:6]
        return clean or "W"

    def _init_db(self) -> None:
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta_kv (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_jobs (
                    name TEXT PRIMARY KEY,
                    prefix TEXT NOT NULL DEFAULT 'W',
                    next_drop INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    profile_json TEXT NOT NULL DEFAULT '{}',
                    baseline_json TEXT NOT NULL DEFAULT ''
                )
                """
            )
            try:
                conn.execute("ALTER TABLE audit_jobs ADD COLUMN profile_json TEXT NOT NULL DEFAULT '{}'")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE audit_jobs ADD COLUMN baseline_json TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS wall_ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_name TEXT NOT NULL,
                    drop_label TEXT NOT NULL,
                    saved_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    switch_name TEXT NOT NULL,
                    switch_model TEXT NOT NULL,
                    switch_ip TEXT NOT NULL,
                    port_id TEXT NOT NULL,
                    panel_summary TEXT NOT NULL,
                    speed_summary TEXT NOT NULL,
                    poe_summary TEXT NOT NULL,
                    vlan_summary TEXT NOT NULL,
                    ip_cidr TEXT NOT NULL,
                    gateway_summary TEXT NOT NULL,
                    security_grade TEXT NOT NULL,
                    tdr_summary TEXT NOT NULL DEFAULT '—',
                    notes TEXT NOT NULL DEFAULT '',
                    baseline_drift TEXT NOT NULL DEFAULT '',
                    dns_server TEXT NOT NULL DEFAULT '',
                    throughput_summary TEXT NOT NULL DEFAULT '',
                    l3_extras TEXT NOT NULL DEFAULT ''
                )
                """
            )
            # Seamless schema upgrade from older DBs
            try:
                conn.execute("ALTER TABLE wall_ports ADD COLUMN tdr_summary TEXT NOT NULL DEFAULT '—'")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE wall_ports ADD COLUMN baseline_drift TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE wall_ports ADD COLUMN dns_server TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE wall_ports ADD COLUMN throughput_summary TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE wall_ports ADD COLUMN l3_extras TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_wall_ports_job_id ON wall_ports (job_name, id DESC)"
            )

            conn.execute("INSERT OR IGNORE INTO meta_kv (k, v) VALUES ('job_name', 'West Wing Audit')")
            conn.execute("INSERT OR IGNORE INTO meta_kv (k, v) VALUES ('next_drop', '1')")

            r_job = conn.execute("SELECT v FROM meta_kv WHERE k='job_name'").fetchone()
            r_nxt = conn.execute("SELECT v FROM meta_kv WHERE k='next_drop'").fetchone()
            active_job = r_job["v"] if r_job else "West Wing Audit"
            active_nxt = int(r_nxt["v"]) if (r_nxt and str(r_nxt["v"]).isdigit()) else 1

            conn.execute(
                "INSERT OR IGNORE INTO audit_jobs (name, prefix, next_drop, created_at) VALUES (?, 'W', ?, ?)",
                (active_job, max(1, active_nxt), now_ts),
            )
            # Register any legacy jobs found in wall_ports
            legacy_rows = conn.execute(
                "SELECT job_name, COUNT(*) AS cnt FROM wall_ports GROUP BY job_name"
            ).fetchall()
            for lr in legacy_rows:
                conn.execute(
                    "INSERT OR IGNORE INTO audit_jobs (name, prefix, next_drop, created_at) VALUES (?, 'W', ?, ?)",
                    (lr["job_name"], max(1, int(lr["cnt"]) + 1), now_ts),
                )
            conn.commit()

    def get_job_full_meta(self) -> Tuple[str, str, int]:
        with contextlib.closing(self._connect()) as conn:
            r_job = conn.execute("SELECT v FROM meta_kv WHERE k='job_name'").fetchone()
            job = r_job["v"] if r_job else "West Wing Audit"
            jr = conn.execute("SELECT prefix, next_drop FROM audit_jobs WHERE name=?", (job,)).fetchone()
            if jr:
                return job, self._sanitize_prefix(jr["prefix"]), max(1, int(jr["next_drop"]))
            r_nxt = conn.execute("SELECT v FROM meta_kv WHERE k='next_drop'").fetchone()
            nxt = int(r_nxt["v"]) if (r_nxt and str(r_nxt["v"]).isdigit()) else 1
            return job, "W", max(1, nxt)

    def get_job_meta(self) -> Tuple[str, int]:
        job, _prefix, nxt = self.get_job_full_meta()
        return job, nxt

    def set_job_meta(self, job_name: str, next_drop: Optional[int] = None, clear_ports: bool = False) -> None:
        old_job, old_prefix, old_nxt = self.get_job_full_meta()
        clean_name = (job_name or "").strip()[:48] or old_job
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with contextlib.closing(self._connect()) as conn, conn:
            if clean_name != old_job:
                existing = conn.execute("SELECT name FROM audit_jobs WHERE name=?", (clean_name,)).fetchone()
                if not existing:
                    # Rename active job + migrate its rows cleanly
                    conn.execute(
                        "UPDATE audit_jobs SET name=? WHERE name=?", (clean_name, old_job)
                    )
                    conn.execute(
                        "UPDATE wall_ports SET job_name=? WHERE job_name=?", (clean_name, old_job)
                    )
                conn.execute("INSERT OR IGNORE INTO audit_jobs (name, prefix, next_drop, created_at) VALUES (?, ?, ?, ?)", (clean_name, old_prefix, old_nxt, now_ts))
                conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('job_name', ?)", (clean_name,))

            if next_drop is not None and next_drop >= 1:
                conn.execute("UPDATE audit_jobs SET next_drop=? WHERE name=?", (int(next_drop), clean_name))
                conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('next_drop', ?)", (str(next_drop),))

            if clear_ports:
                conn.execute("DELETE FROM wall_ports WHERE job_name=?", (clean_name,))
                conn.execute("UPDATE audit_jobs SET next_drop=1 WHERE name=?", (clean_name,))
                conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('next_drop', '1')")
            conn.commit()

    def switch_or_create_job(self, job_name: str, prefix: Optional[str] = None) -> None:
        clean_name = (job_name or "").strip()[:48] or "Site Audit"
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with contextlib.closing(self._connect()) as conn, conn:
            existing = conn.execute("SELECT prefix, next_drop FROM audit_jobs WHERE name=?", (clean_name,)).fetchone()
            if not existing:
                clean_pref = self._sanitize_prefix(prefix)
                nxt = 1
                conn.execute(
                    "INSERT INTO audit_jobs (name, prefix, next_drop, created_at) VALUES (?, ?, 1, ?)",
                    (clean_name, clean_pref, now_ts),
                )
            else:
                nxt = max(1, int(existing["next_drop"]))
                if prefix:
                    conn.execute(
                        "UPDATE audit_jobs SET prefix=? WHERE name=?",
                        (self._sanitize_prefix(prefix), clean_name),
                    )
            conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('job_name', ?)", (clean_name,))
            conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('next_drop', ?)", (str(nxt),))
            conn.commit()

    def delete_job(self, job_name: str) -> None:
        clean = (job_name or "").strip()
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM wall_ports WHERE job_name=?", (clean,))
            conn.execute("DELETE FROM audit_jobs WHERE name=?", (clean,))
            remaining = conn.execute("SELECT name, next_drop FROM audit_jobs ORDER BY created_at ASC").fetchall()
            if not remaining:
                conn.execute(
                    "INSERT INTO audit_jobs (name, prefix, next_drop, created_at) VALUES ('West Wing Audit', 'W', 1, ?)",
                    (now_ts,),
                )
                nxt_job, nxt_num = "West Wing Audit", 1
            else:
                cur_meta = conn.execute("SELECT v FROM meta_kv WHERE k='job_name'").fetchone()
                cur_name = cur_meta["v"] if cur_meta else ""
                match = next((r for r in remaining if r["name"] == cur_name), remaining[0])
                nxt_job, nxt_num = match["name"], max(1, int(match["next_drop"]))
            conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('job_name', ?)", (nxt_job,))
            conn.execute("INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('next_drop', ?)", (str(nxt_num),))
            conn.commit()

    def set_prefix(self, prefix: str) -> str:
        clean_pref = self._sanitize_prefix(prefix)
        job_name, _old_p, _nxt = self.get_job_full_meta()
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("UPDATE audit_jobs SET prefix=? WHERE name=?", (clean_pref, job_name))
            conn.commit()
        return clean_pref

    def update_port_notes(self, row_id: int, notes: str, active_job_only: bool = False) -> bool:
        clean_notes = (notes or "").strip()[:160]
        with contextlib.closing(self._connect()) as conn, conn:
            if active_job_only:
                job_name, _ = self.get_job_meta()
                cur = conn.execute(
                    "UPDATE wall_ports SET notes=? WHERE id=? AND job_name=?",
                    (clean_notes, row_id, job_name),
                )
            else:
                cur = conn.execute("UPDATE wall_ports SET notes=? WHERE id=?", (clean_notes, row_id))
            conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _parse_job_profile(raw: Optional[str]) -> AutoTestJobProfile:
        try:
            if raw:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return AutoTestJobProfile(**data)
        except Exception:
            pass
        return AutoTestJobProfile()

    def get_job_profile(self, job_name: Optional[str] = None) -> AutoTestJobProfile:
        target = job_name if job_name is not None else self.get_job_full_meta()[0]
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT profile_json FROM audit_jobs WHERE name=?",
                (target,),
            ).fetchone()
            return self._parse_job_profile(row["profile_json"] if row else None)

    def set_job_profile(
        self,
        profile: AutoTestJobProfile,
        job_name: Optional[str] = None,
    ) -> AutoTestJobProfile:
        target = job_name if job_name is not None else self.get_job_full_meta()[0]
        payload = json.dumps(profile.model_dump())
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE audit_jobs SET profile_json=? WHERE name=?",
                (payload, target),
            )
            conn.commit()
        return profile

    @staticmethod
    def _parse_golden_baseline(raw: Optional[str]) -> Optional[GoldenBaseline]:
        try:
            if raw:
                data = json.loads(raw)
                if isinstance(data, dict) and data:
                    return GoldenBaseline(**data)
        except Exception:
            pass
        return None

    def get_job_baseline(self, job_name: Optional[str] = None) -> Optional[GoldenBaseline]:
        target = job_name if job_name is not None else self.get_job_full_meta()[0]
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT baseline_json FROM audit_jobs WHERE name=?",
                (target,),
            ).fetchone()
            return self._parse_golden_baseline(row["baseline_json"] if row else None)

    def set_job_baseline(
        self,
        baseline: Optional[GoldenBaseline],
        job_name: Optional[str] = None,
    ) -> Optional[GoldenBaseline]:
        target = job_name if job_name is not None else self.get_job_full_meta()[0]
        payload = json.dumps(baseline.model_dump()) if baseline is not None else ""
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE audit_jobs SET baseline_json=? WHERE name=?",
                (payload, target),
            )
            conn.commit()
        return baseline

    def capture_baseline_from_snapshot(
        self,
        snap: TesterSnapshot,
        source_label: str = "",
        job_name: Optional[str] = None,
    ) -> GoldenBaseline:
        if not snap.link.carrier_up:
            raise ValueError("Cannot save Golden Port baseline while link is down")
        lbl = (source_label or "").strip() or (
            f"{snap.switch.switch_name} {snap.switch.port_id}".strip()
            if snap.switch.detected
            else "Live Port"
        )
        base = GoldenBaseline(
            saved_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            source_label=lbl[:48],
            switch_name=snap.switch.switch_name if snap.switch.detected else "",
            switch_ip=snap.switch.mgmt_ip if snap.switch.detected and snap.switch.mgmt_ip != "—" else "",
            speed_mbps=snap.link.speed_mbps,
            duplex=snap.link.duplex,
            poe_enabled=bool(snap.poe.enabled),
            poe_standard=snap.poe.standard if snap.poe.enabled else "",
            poe_min_watts=snap.poe.allocated_watts if snap.poe.enabled else None,
            native_vlan=snap.vlan.native_vlan,
            voice_vlan=snap.vlan.voice_vlan,
            tagged_vlans=sorted(set(snap.vlan.tagged_vlans or [])),
            gateway_ip=snap.l3.gateway_ip if snap.l3.gateway_ip != "—" else "",
            dns_server=snap.l3.dns_server if snap.l3.dns_server != "—" else "",
        )
        self.set_job_baseline(base, job_name=job_name)
        return base

    def capture_baseline_from_port(
        self,
        row_id: int,
        job_name: Optional[str] = None,
    ) -> GoldenBaseline:
        rec = self.get_port_by_id(row_id)
        if (rec.speed_summary or "").strip().upper() == "NO LINK":
            raise ValueError("Cannot save Golden Port baseline from a NO LINK drop")
        spd_m = re.search(r"(\d+)\s*M", rec.speed_summary or "", re.IGNORECASE)
        speed_mbps = int(spd_m.group(1)) if spd_m else None
        duplex = "Full" if "full" in (rec.speed_summary or "").lower() else ("Half" if "half" in (rec.speed_summary or "").lower() else "")

        poe_str = (rec.poe_summary or "").strip()
        poe_enabled = bool(poe_str and poe_str.lower() not in ("none", "—", "none detected"))
        w_m = re.search(r"\((\d+(?:\.\d+)?)W\)", poe_str)
        poe_watts = float(w_m.group(1)) if w_m else None
        poe_std = re.sub(r"\s*\([^)]*\)", "", poe_str).strip() if poe_enabled else ""

        v_str = rec.vlan_summary or ""
        nv_m = re.search(r"\bV(\d+)\b", v_str)
        vv_m = re.search(r"VoIP:(\d+)", v_str)
        tv_m = re.search(r"Tag:([0-9,]+)", v_str)
        native_vlan = int(nv_m.group(1)) if nv_m else None
        voice_vlan = int(vv_m.group(1)) if vv_m else None
        tagged_vlans = sorted({int(x) for x in tv_m.group(1).split(",") if x.isdigit()}) if tv_m else []

        gw_ip = (rec.gateway_summary or "").split()[0] if rec.gateway_summary else ""
        if gw_ip == "—":
            gw_ip = ""

        dns_ip = (rec.dns_server or "").strip()
        if dns_ip == "—":
            dns_ip = ""

        sw_name = rec.switch_name if rec.switch_name not in ("—", "UNPATCHED / UNKNOWN", "No Switch Detected") else ""
        base = GoldenBaseline(
            saved_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            source_label=rec.drop_label,
            switch_name=sw_name,
            switch_ip=rec.switch_ip if rec.switch_ip != "—" else "",
            speed_mbps=speed_mbps,
            duplex=duplex,
            poe_enabled=poe_enabled,
            poe_standard=poe_std,
            poe_min_watts=poe_watts,
            native_vlan=native_vlan,
            voice_vlan=voice_vlan,
            tagged_vlans=tagged_vlans,
            gateway_ip=gw_ip,
            dns_server=dns_ip,
        )
        self.set_job_baseline(base, job_name=job_name or rec.job_name)
        return base

    def list_jobs(self) -> List[AuditJobSummary]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT j.name, j.prefix, j.next_drop, j.profile_json, j.baseline_json, COUNT(w.id) AS cnt
                FROM audit_jobs j
                LEFT JOIN wall_ports w ON w.job_name = j.name
                GROUP BY j.name
                ORDER BY j.created_at ASC, j.name ASC
                """
            ).fetchall()
            return [
                AuditJobSummary(
                    name=r["name"],
                    prefix=self._sanitize_prefix(r["prefix"]),
                    next_drop=max(1, int(r["next_drop"])),
                    count=int(r["cnt"]),
                    profile=self._parse_job_profile(r["profile_json"]),
                    has_baseline=bool(self._parse_golden_baseline(r["baseline_json"])),
                )
                for r in rows
            ]

    @staticmethod
    def _compact_tdr_summary(snap: TesterSnapshot) -> str:
        tdr = snap.tdr
        if tdr.overall_verdict == "NOT_RUN" or not tdr.pairs:
            if snap.link.speed_mbps and snap.link.speed_mbps >= 1000:
                return "4 Pairs OK (1G)"
            if snap.link.pair_downshift_suspected:
                return "2-Pair 100M!"
            return "—"
        if tdr.overall_verdict == "PASS":
            d0 = next((p.distance_m for p in tdr.pairs if p.distance_m is not None), None)
            return f"4 Pairs OK ({d0}m)" if d0 else "4 Pairs OK"
        if tdr.overall_verdict == "UNPATCHED":
            dists = [p.distance_m for p in tdr.pairs if p.distance_m is not None]
            if dists:
                avg = round(sum(dists) / len(dists), 1)
                return f"Open ~{avg}m"
            return "Open"
        bad = [
            f"{p.pair_name.replace('Pair ', 'P')}:{p.status}" + (f"@{p.distance_m}m" if p.distance_m is not None else "")
            for p in tdr.pairs
            if p.status != "OK"
        ]
        return " ".join(bad[:2]) if bad else tdr.overall_verdict

    @staticmethod
    def _fmt_mbps(val: Optional[float]) -> str:
        if val is None:
            return "—"
        return f"{val:.0f}" if val >= 100 else f"{val:.1f}".rstrip("0").rstrip(".")

    @staticmethod
    def _compact_throughput_summary(snap: TesterSnapshot) -> str:
        sp = snap.diagnostics.speedtest
        if sp.download_mbps is not None or sp.upload_mbps is not None:
            dl = AuditStore._fmt_mbps(sp.download_mbps)
            ul = AuditStore._fmt_mbps(sp.upload_mbps)
            grade = (sp.bufferbloat_grade or "").strip()
            g_sfx = f" ({grade})" if grade and grade != "—" else ""
            return f"WAN {dl}/{ul}M{g_sfx}"[:80]
        ipf = snap.diagnostics.iperf
        if ipf.tx_mbps is not None or ipf.rx_mbps is not None:
            tx = AuditStore._fmt_mbps(ipf.tx_mbps)
            rx = AuditStore._fmt_mbps(ipf.rx_mbps)
            return f"iPerf {tx}/{rx}M"[:80]
        return ""

    @staticmethod
    def _compact_l3_extras(snap: TesterSnapshot) -> str:
        parts: List[str] = []
        if snap.l3.ipv6_slaac_ok:
            parts.append("IPv6")
        if snap.l3.ntp_ok:
            if snap.l3.ntp_rtt_ms is not None:
                parts.append(f"NTP {round(snap.l3.ntp_rtt_ms)}ms")
            else:
                parts.append("NTP OK")
        if snap.l3.dhcp_dora_ms is not None:
            parts.append(f"DORA {round(snap.l3.dhcp_dora_ms)}ms")
        dom = snap.link.sfp_dom
        if dom and dom.present:
            if dom.wavelength_nm and dom.tx_power_dbm is not None and dom.rx_power_dbm is not None:
                parts.append(f"SFP {int(dom.wavelength_nm)}nm Tx{dom.tx_power_dbm}/Rx{dom.rx_power_dbm}dBm")
            elif dom.rx_power_dbm is not None:
                parts.append(f"SFP {dom.rx_power_dbm}dBm")
            else:
                parts.append(f"SFP {dom.status}")
        return " · ".join(parts)[:120]

    def save_snapshot(
        self,
        snap: TesterSnapshot,
        custom_label: Optional[str] = None,
        notes: str = "",
    ) -> SavedWallPort:
        job_name, prefix, next_num = self.get_job_full_meta()
        safe_custom = (custom_label or "").strip()[:48]
        drop_label = safe_custom or f"{prefix}-{next_num:02d}"
        notes = (notes or "").strip()[:160]
        saved_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        spd_summary = (
            f"{snap.link.speed_mbps or '?'}M {snap.link.duplex}"
            if snap.link.carrier_up
            else "NO LINK"
        )
        if snap.poe.supported:
            w = f" ({snap.poe.allocated_watts}W)" if snap.poe.allocated_watts else ""
            poe_summary = f"{snap.poe.standard}{w}"
        else:
            poe_summary = "None"

        vlan_parts: List[str] = []
        if snap.vlan.native_vlan is not None:
            vlan_parts.append(f"V{snap.vlan.native_vlan}")
        if snap.vlan.voice_vlan is not None:
            vlan_parts.append(f"VoIP:{snap.vlan.voice_vlan}")
        if snap.vlan.tagged_vlans:
            vlan_parts.append(f"Tag:{','.join(str(x) for x in snap.vlan.tagged_vlans)}")
        vlan_summary = " ".join(vlan_parts) if vlan_parts else "Untagged"

        gw_sum = (
            f"{snap.l3.gateway_ip} ({snap.l3.gateway_ping_ms}ms)"
            if (snap.l3.gateway_ip != "—" and snap.l3.gateway_ping_ms is not None)
            else snap.l3.gateway_ip
        )
        sec_grade = f"{snap.security.grade} ({snap.security.score})"
        tdr_sum = self._compact_tdr_summary(snap)
        throughput_sum = self._compact_throughput_summary(snap)
        l3_ext = self._compact_l3_extras(snap)

        sw_name = snap.switch.switch_name if snap.switch.detected else "UNPATCHED / UNKNOWN"
        sw_model = snap.switch.model if snap.switch.detected else "—"
        sw_ip = snap.switch.mgmt_ip if snap.switch.detected else "—"
        port_id = snap.switch.port_id if snap.switch.detected else "—"
        panel_sum = snap.switch.panel.summary if snap.switch.detected else snap.link.pair_diagnostic_note[:38]

        job_baseline = self.get_job_baseline(job_name=job_name)
        diff = evaluate_baseline_diff(snap, job_baseline)
        drift_summary = format_baseline_drift_summary(diff)

        with contextlib.closing(self._connect()) as conn, conn:
            cur = conn.execute(
                """
                INSERT INTO wall_ports (
                    job_name, drop_label, saved_at, verdict,
                    switch_name, switch_model, switch_ip, port_id, panel_summary,
                    speed_summary, poe_summary, vlan_summary, ip_cidr, gateway_summary,
                    security_grade, tdr_summary, notes, baseline_drift, dns_server,
                    throughput_summary, l3_extras
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_name,
                    drop_label,
                    saved_at,
                    snap.autotest_verdict,
                    sw_name,
                    sw_model,
                    sw_ip,
                    port_id,
                    panel_sum,
                    spd_summary,
                    poe_summary,
                    vlan_summary,
                    snap.l3.subnet_cidr,
                    gw_sum,
                    sec_grade,
                    tdr_sum,
                    notes,
                    drift_summary,
                    snap.l3.dns_server if snap.l3.dns_server != "—" else "",
                    throughput_sum,
                    l3_ext,
                ),
            )
            row_id = int(cur.lastrowid)
            if not custom_label:
                conn.execute(
                    "UPDATE audit_jobs SET next_drop=? WHERE name=?",
                    (next_num + 1, job_name),
                )
                conn.execute(
                    "INSERT OR REPLACE INTO meta_kv (k, v) VALUES ('next_drop', ?)",
                    (str(next_num + 1),),
                )
            conn.commit()

        return self.get_port_by_id(row_id)

    def get_port_by_id(self, row_id: int) -> SavedWallPort:
        with contextlib.closing(self._connect()) as conn:
            r = conn.execute("SELECT * FROM wall_ports WHERE id=?", (row_id,)).fetchone()
            if r is None:
                raise KeyError(f"Wall port {row_id} not found")
            return SavedWallPort(**dict(r))

    def delete_port(self, row_id: int) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM wall_ports WHERE id=?", (row_id,))
            conn.commit()

    def list_all_ports(self, job_name: Optional[str] = None) -> List[SavedWallPort]:
        target_job = job_name if job_name is not None else self.get_job_full_meta()[0]
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM wall_ports WHERE job_name=? ORDER BY id DESC",
                (target_job,),
            ).fetchall()
            return [SavedWallPort(**dict(r)) for r in rows]

    def query_ports(
        self,
        job_name: Optional[str] = None,
        search: str = "",
        limit: int = 500,
        offset: int = 0,
    ) -> Tuple[str, int, List[SavedWallPort]]:
        """Query paginated and searchable wall ports for a job without inflating WS snapshots."""
        target_job = job_name if job_name is not None else self.get_job_full_meta()[0]
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))
        q = (search or "").strip().lower()

        where_sql = "WHERE job_name=?"
        params: List[object] = [target_job]
        if q:
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pat = f"%{escaped}%"
            cols = (
                "drop_label",
                "switch_name",
                "port_id",
                "tdr_summary",
                "vlan_summary",
                "speed_summary",
                "notes",
                "baseline_drift",
                "throughput_summary",
                "l3_extras",
            )
            like_clause = " OR ".join(f"LOWER({c}) LIKE ? ESCAPE '\\'" for c in cols)
            where_sql += f" AND ({like_clause})"
            params.extend([pat] * len(cols))

        with contextlib.closing(self._connect()) as conn:
            cnt_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM wall_ports {where_sql}",
                tuple(params),
            ).fetchone()
            total_cnt = int(cnt_row["cnt"]) if cnt_row else 0
            rows = conn.execute(
                f"SELECT * FROM wall_ports {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                tuple(params + [safe_limit, safe_offset]),
            ).fetchall()
            return target_job, total_cnt, [SavedWallPort(**dict(r)) for r in rows]

    def generate_csv_text(self, job_name: Optional[str] = None) -> str:
        ports = list(reversed(self.list_all_ports(job_name=job_name)))
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Drop",
                "Job",
                "Saved At",
                "Verdict",
                "Switch",
                "Model",
                "Switch IP",
                "Port",
                "Panel Location",
                "Speed",
                "PoE",
                "VLANs",
                "TDR",
                "Client IP",
                "Gateway",
                "Security",
                "Baseline Drift",
                "Notes",
                "Throughput",
                "L3 / Optics",
            ]
        )
        for r in ports:
            writer.writerow(
                [
                    _csv_safe(r.drop_label),
                    _csv_safe(r.job_name),
                    _csv_safe(r.saved_at),
                    _csv_safe(r.verdict),
                    _csv_safe(r.switch_name),
                    _csv_safe(r.switch_model),
                    _csv_safe(r.switch_ip),
                    _csv_safe(r.port_id),
                    _csv_safe(r.panel_summary),
                    _csv_safe(r.speed_summary),
                    _csv_safe(r.poe_summary),
                    _csv_safe(r.vlan_summary),
                    _csv_safe(r.tdr_summary),
                    _csv_safe(r.ip_cidr),
                    _csv_safe(r.gateway_summary),
                    _csv_safe(r.security_grade),
                    _csv_safe(r.baseline_drift),
                    _csv_safe(r.notes),
                    _csv_safe(r.throughput_summary),
                    _csv_safe(r.l3_extras),
                ]
            )
        return buf.getvalue()

    def generate_json_dict(
        self,
        security: SecurityReportState,
        scan: SubnetScanState,
        job_name: Optional[str] = None,
    ) -> dict:
        active_job, prefix, _nxt = self.get_job_full_meta()
        target = job_name or active_job
        ports = list(reversed(self.list_all_ports(job_name=target)))
        baseline = self.get_job_baseline(job_name=target)
        return {
            "job_name": target,
            "drop_prefix": prefix,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "total_saved": len(ports),
            "baseline": baseline.model_dump() if baseline else None,
            "security": security.model_dump(),
            "scan": scan.model_dump(),
            "ports": [p.model_dump() for p in ports],
        }

    def build_portal_state(
        self,
        port: int,
        eth_ip: str,
        pcap_dict: dict,
        wifi_iface: str = "wlan0",
        portal_token: str = "",
    ) -> AuditPortalState:
        with contextlib.closing(self._connect()) as conn:
            r_job = conn.execute("SELECT v FROM meta_kv WHERE k='job_name'").fetchone()
            job_name = r_job["v"] if r_job else "West Wing Audit"
            r_nxt = conn.execute("SELECT v FROM meta_kv WHERE k='next_drop'").fetchone()
            fallback_nxt = int(r_nxt["v"]) if (r_nxt and str(r_nxt["v"]).isdigit()) else 1

            job_rows = conn.execute(
                """
                SELECT j.name, j.prefix, j.next_drop, j.profile_json, j.baseline_json, COUNT(w.id) AS cnt
                FROM audit_jobs j
                LEFT JOIN wall_ports w ON w.job_name = j.name
                GROUP BY j.name
                ORDER BY j.created_at ASC, j.name ASC
                """
            ).fetchall()

            drop_prefix = "W"
            next_num = max(1, fallback_nxt)
            active_profile = AutoTestJobProfile()
            active_baseline: Optional[GoldenBaseline] = None
            jobs: List[AuditJobSummary] = []

            for jr in job_rows:
                j_pref = self._sanitize_prefix(jr["prefix"])
                j_nxt = max(1, int(jr["next_drop"]))
                j_prof = self._parse_job_profile(jr["profile_json"])
                j_base = self._parse_golden_baseline(jr["baseline_json"])
                jobs.append(
                    AuditJobSummary(
                        name=jr["name"],
                        prefix=j_pref,
                        next_drop=j_nxt,
                        count=int(jr["cnt"]),
                        profile=j_prof,
                        has_baseline=bool(j_base),
                    )
                )
                if jr["name"] == job_name:
                    drop_prefix = j_pref
                    next_num = j_nxt
                    active_profile = j_prof
                    active_baseline = j_base

            cnt_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_cnt,
                    COALESCE(SUM(CASE WHEN verdict='PASS' THEN 1 ELSE 0 END), 0) AS pass_cnt
                FROM wall_ports
                WHERE job_name=?
                """,
                (job_name,),
            ).fetchone()
            total_saved = int(cnt_row["total_cnt"]) if cnt_row else 0
            pass_cnt = int(cnt_row["pass_cnt"]) if cnt_row else 0
            fail_cnt = max(0, total_saved - pass_cnt)
            recent_rows = conn.execute(
                "SELECT * FROM wall_ports WHERE job_name=? ORDER BY id DESC LIMIT 25",
                (job_name,),
            ).fetchall()
            recent_ports = [SavedWallPort(**dict(r)) for r in recent_rows]

        ap_active, ssid, wifi_ip, portal_url = detect_wlan_portal_info(
            port=port,
            fallback_eth_ip=eth_ip,
            wifi_iface=wifi_iface,
        )
        tok_q = f"?token={portal_token}" if portal_token else ""
        companion_url = f"{portal_url}/mobile{tok_q}"
        pdf_url = f"{portal_url}/api/audit/report.pdf{tok_q}"
        csv_url = f"{portal_url}/api/audit/report.csv{tok_q}"
        qr_uri = make_qr_data_uri(companion_url)

        pcap_state = PcapCaptureState(
            capturing=bool(pcap_dict.get("capturing", False)),
            continuous=bool(pcap_dict.get("continuous", False)),
            filename=str(pcap_dict.get("filename", "—")),
            packets_captured=int(pcap_dict.get("packets_captured", 0)),
            size_bytes=int(pcap_dict.get("size_bytes", 0)),
            completed_at=pcap_dict.get("completed_at"),
            filter_preset=str(pcap_dict.get("filter_preset", "all")),
            filter_label=str(pcap_dict.get("filter_label", "Full Capture")),
        )

        return AuditPortalState(
            job_name=job_name,
            drop_prefix=drop_prefix,
            next_drop_number=next_num,
            next_drop_label=f"{drop_prefix}-{next_num:02d}",
            total_saved=total_saved,
            pass_count=pass_cnt,
            warn_fail_count=fail_cnt,
            portal_url=portal_url,
            companion_url=companion_url,
            pdf_url=pdf_url,
            csv_url=csv_url,
            qr_svg_data_uri=qr_uri,
            wifi_ap_active=ap_active,
            wifi_ssid=ssid,
            wifi_ip=wifi_ip,
            pcap=pcap_state,
            recent_ports=recent_ports,
            jobs=jobs,
            profile=active_profile,
            baseline=active_baseline,
        )

    def generate_pdf_bytes(
        self,
        security: SecurityReportState,
        scan: SubnetScanState,
        burnin: Optional[BurnInState] = None,
        pentest: Optional[PentestState] = None,
        floorplan_png: Optional[bytes] = None,
    ) -> bytes:
        job_name, _ = self.get_job_meta()
        ports = list(reversed(self.list_all_ports()))
        pass_cnt = sum(1 for r in ports if r.verdict == "PASS")
        warn_cnt = len(ports) - pass_cnt
        generated_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        pdf = _AuditReportPDF(job_name=job_name, orientation="L", unit="mm", format="A4")
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        # Bench Instrument Header Banner (Matte Graphite + Safety Amber Accent)
        pdf.set_fill_color(17, 18, 20)
        pdf.rect(10, 10, 277, 21, style="F")
        pdf.set_fill_color(245, 158, 11)
        pdf.rect(10, 10, 3.2, 21, style="F")
        pdf.rect(10, 30.2, 277, 0.8, style="F")

        pdf.set_xy(17, 12.8)
        pdf.set_font("Helvetica", "B", 15)
        pdf.set_text_color(245, 158, 11)
        pdf.cell(36, 7, "JACKTRACE", new_x="RIGHT", new_y="TOP")
        pdf.set_text_color(244, 244, 245)
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(155, 7, "  //  FIELD PORT & NETWORK AUDIT REPORT", new_x="RIGHT", new_y="TOP")

        pdf.set_font("Courier", "B", 8.5)
        pdf.set_text_color(161, 161, 170)
        pdf.set_xy(210, 14)
        pdf.cell(72, 5, _pdf_safe(generated_ts), align="R")

        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(212, 212, 216)
        pdf.set_xy(17, 21.8)
        pdf.cell(
            265,
            5.5,
            _pdf_safe(f"Site / Job: {job_name}   |   Analyzer: JackTrace Bench Instrument"),
            new_x="LMARGIN",
            new_y="NEXT",
        )

        # Executive 4-Box Telemetry Summary Strip
        kpi_y = 35
        kpi_w = 66.25
        kpi_h = 14.5
        kpis = [
            ("AUDIT JOB / SITE", job_name[:26], (24, 26, 31)),
            ("LOGGED WALL DROPS", f"{len(ports)} Total ({pass_cnt} Pass / {warn_cnt} Warn)", (21, 128, 61) if warn_cnt == 0 else (180, 83, 9)),
            ("L2 SECURITY POSTURE", f"Grade {security.grade} ({security.score}/100)", (21, 128, 61) if security.score >= 85 else (185, 28, 28)),
            ("SUBNET DISCOVERY", f"{scan.active_count} Hosts | {scan.subnet}", (24, 26, 31)),
        ]
        for idx_k, (lbl, val, val_rgb) in enumerate(kpis):
            kx = 10 + idx_k * (kpi_w + 4.0)
            pdf.set_fill_color(246, 247, 249)
            pdf.set_draw_color(214, 218, 224)
            pdf.rect(kx, kpi_y, kpi_w, kpi_h, style="DF")
            pdf.set_fill_color(245, 158, 11)
            pdf.rect(kx, kpi_y, kpi_w, 1.0, style="F")
            pdf.set_xy(kx + 3, kpi_y + 2.3)
            pdf.set_font("Helvetica", "B", 7)
            pdf.set_text_color(113, 113, 122)
            pdf.cell(kpi_w - 6, 3.8, _pdf_safe(lbl))
            pdf.set_xy(kx + 3, kpi_y + 7.2)
            pdf.set_font("Courier", "B", 9.5)
            pdf.set_text_color(*val_rgb)
            pdf.cell(kpi_w - 6, 5.5, _pdf_safe(val)[:28])

        pdf.set_xy(10, kpi_y + kpi_h + 4.5)

        job_baseline = self.get_job_baseline(job_name=job_name)
        if job_baseline is not None:
            b_parts = [f"Source: {job_baseline.source_label or 'Golden'}"]
            if job_baseline.speed_mbps:
                b_parts.append(f"{job_baseline.speed_mbps}M")
            if job_baseline.native_vlan is not None:
                b_parts.append(f"VLAN {job_baseline.native_vlan}")
            if job_baseline.poe_enabled:
                b_parts.append(job_baseline.poe_standard or "PoE")
            if job_baseline.gateway_ip:
                b_parts.append(f"GW {job_baseline.gateway_ip}")
            if job_baseline.dns_server:
                b_parts.append(f"DNS {job_baseline.dns_server}")
            pdf.set_fill_color(254, 243, 199)
            pdf.set_draw_color(217, 119, 6)
            pdf.set_text_color(146, 64, 14)
            pdf.set_font("Helvetica", "B", 7.8)
            pdf.cell(
                277,
                6.2,
                _pdf_safe("GOLDEN PORT BASELINE:  " + "  |  ".join(b_parts)),
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.ln(1.8)

        cols = [
            ("DROP", 16),
            ("STATUS", 16),
            ("SWITCH HOST & MODEL", 52),
            ("PORT", 22),
            ("LINK", 21),
            ("CABLE / TDR", 34),
            ("PoE", 30),
            ("VLANs", 33),
            ("MGMT IP", 24),
            ("CLIENT IP", 29),
        ]
        def _draw_table_header() -> None:
            pdf.set_draw_color(205, 210, 218)
            pdf.set_fill_color(30, 32, 38)
            pdf.set_text_color(245, 158, 11)
            pdf.set_font("Helvetica", "B", 7.8)
            for cname, cw in cols:
                pdf.cell(cw, 8, cname, border=1, fill=True, align="C")
            pdf.ln()

        _draw_table_header()

        pdf.set_font("Courier", "", 7.5)
        if not ports:
            pdf.set_fill_color(249, 249, 251)
            pdf.set_text_color(100, 104, 114)
            pdf.cell(
                277,
                10,
                "No wall ports logged yet. Tap SAVE DROP on JackTrace to record sockets into this audit job.",
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
                align="C",
            )
        else:
            for idx, r in enumerate(ports):
                has_drift = bool(r.baseline_drift and r.baseline_drift not in ("MATCH", "NO_LINK"))
                metric_parts = [p for p in (r.throughput_summary, r.l3_extras) if p]
                metrics_txt = " | ".join(metric_parts)
                note_txt = (r.notes or "").strip()
                needed_h = (
                    7.0
                    + (5.2 if has_drift else 0.0)
                    + (5.0 if metrics_txt else 0.0)
                    + (5.2 if note_txt else 0.0)
                )
                if pdf.get_y() + needed_h > (pdf.h - pdf.b_margin):
                    pdf.add_page()
                    _draw_table_header()

                if idx % 2 == 0:
                    pdf.set_fill_color(252, 252, 253)
                else:
                    pdf.set_fill_color(242, 243, 246)

                pdf.set_text_color(24, 26, 31)
                pdf.set_font("Courier", "B", 7.5)
                pdf.cell(16, 7, _pdf_safe(r.drop_label)[:7], border=1, fill=True, align="C")

                if r.verdict == "PASS":
                    pdf.set_text_color(21, 128, 61)
                elif r.verdict == "WARN":
                    pdf.set_text_color(180, 83, 9)
                else:
                    pdf.set_text_color(190, 18, 60)
                pdf.cell(16, 7, _pdf_safe(r.verdict)[:7], border=1, fill=True, align="C")
                pdf.set_font("Courier", "", 7.5)
                pdf.set_text_color(24, 26, 31)

                sw_combo = f"{r.switch_name} ({r.switch_model})" if r.switch_model != "—" else r.switch_name
                pdf.cell(52, 7, _pdf_safe(sw_combo)[:31], border=1, fill=True)
                pdf.cell(22, 7, _pdf_safe(r.port_id)[:12], border=1, fill=True, align="C")
                pdf.cell(21, 7, _pdf_safe(r.speed_summary)[:11], border=1, fill=True, align="C")
                pdf.cell(34, 7, _pdf_safe(r.tdr_summary)[:19], border=1, fill=True, align="C")
                pdf.cell(30, 7, _pdf_safe(r.poe_summary)[:18], border=1, fill=True, align="C")
                pdf.cell(33, 7, _pdf_safe(r.vlan_summary)[:20], border=1, fill=True, align="C")
                pdf.cell(24, 7, _pdf_safe(r.switch_ip)[:15], border=1, fill=True, align="C")
                pdf.cell(29, 7, _pdf_safe(r.ip_cidr)[:17], border=1, fill=True, align="C")
                pdf.ln()

                if has_drift:
                    pdf.set_fill_color(254, 242, 242)
                    pdf.set_text_color(185, 28, 28)
                    pdf.set_font("Helvetica", "B", 7.2)
                    pdf.cell(
                        277,
                        5.2,
                        _pdf_safe(f"  BASELINE DRIFT ({r.drop_label}): {r.baseline_drift}")[:150],
                        border=1,
                        fill=True,
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )
                    pdf.set_font("Courier", "", 7.5)

                if metrics_txt:
                    pdf.set_fill_color(241, 245, 249)
                    pdf.set_text_color(51, 65, 85)
                    pdf.set_font("Courier", "", 7.0)
                    pdf.cell(
                        277,
                        5.0,
                        _pdf_safe(f"  Metrics ({r.drop_label}): {metrics_txt}")[:155],
                        border=1,
                        fill=True,
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )
                    pdf.set_font("Courier", "", 7.5)

                if note_txt:
                    pdf.set_fill_color(248, 250, 252)
                    pdf.set_text_color(71, 85, 105)
                    pdf.set_font("Helvetica", "I", 7.2)
                    pdf.cell(
                        277,
                        5.2,
                        _pdf_safe(f"  Note ({r.drop_label}): {note_txt}")[:155],
                        border=1,
                        fill=True,
                        new_x="LMARGIN",
                        new_y="NEXT",
                    )
                    pdf.set_font("Courier", "", 7.5)

        pdf.ln(5.5)
        sec_y = pdf.get_y()
        pdf.set_fill_color(245, 158, 11)
        pdf.rect(10, sec_y + 1, 2.0, 5.2, style="F")
        pdf.set_x(14)
        pdf.set_font("Helvetica", "B", 10.5)
        pdf.set_text_color(24, 26, 31)
        pdf.cell(
            273,
            7,
            _pdf_safe(
                f"Subnet Security Summary - Grade {security.grade} ({security.score}/100) | Active Subnet Hosts: {scan.active_count}"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(63, 66, 76)
        for f in security.findings:
            pdf.set_x(10)
            pdf.multi_cell(
                277,
                5.2,
                _pdf_safe(f"[{f.severity}] {f.title}: {f.detail}"),
                new_x="LMARGIN",
                new_y="NEXT",
            )

        if scan.hosts:
            pdf.ln(3.5)
            if pdf.get_y() + 14.0 > (pdf.h - pdf.b_margin):
                pdf.add_page()
            host_y = pdf.get_y()
            pdf.set_fill_color(245, 158, 11)
            pdf.rect(10, host_y + 0.8, 2.0, 4.8, style="F")
            pdf.set_x(14)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(24, 26, 31)
            shown_hosts = min(30, len(scan.hosts))
            pdf.cell(
                273,
                6,
                _pdf_safe(f"Discovered Subnet Hosts ({scan.subnet}) - Top {shown_hosts} of {len(scan.hosts)} Shown:"),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Courier", "", 7.8)
            pdf.set_text_color(45, 48, 56)
            for h in scan.hosts[:30]:
                if pdf.get_y() + 5.5 > (pdf.h - pdf.b_margin):
                    pdf.add_page()
                    pdf.set_font("Courier", "", 7.8)
                    pdf.set_text_color(45, 48, 56)
                ports_s = ",".join(str(p) for p in h.open_ports) if h.open_ports else "none"
                pdf.cell(
                    277,
                    4.8,
                    _pdf_safe(f"  {h.ip:<15} | {h.hostname:<24} | {h.vendor:<18} | {h.role:<20} | Ports: {ports_s}"),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
            if len(scan.hosts) > 30:
                extra = len(scan.hosts) - 30
                pdf.set_font("Helvetica", "I", 7.8)
                pdf.set_text_color(100, 104, 114)
                pdf.cell(
                    277,
                    5.0,
                    _pdf_safe(f"  ... and {extra} additional hosts (see CSV/JSON export)"),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )

        if burnin is not None and burnin.samples_total > 0:
            pdf.ln(4.0)
            if pdf.get_y() + 18.0 > (pdf.h - pdf.b_margin):
                pdf.add_page()
            bi_y = pdf.get_y()
            pdf.set_fill_color(245, 158, 11)
            pdf.rect(10, bi_y + 0.8, 2.0, 4.8, style="F")
            pdf.set_x(14)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(24, 26, 31)
            pdf.cell(
                273,
                6,
                _pdf_safe(f"Burn-In Stability Summary - Verdict: {burnin.verdict}"),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Courier", "", 7.8)
            pdf.set_text_color(45, 48, 56)
            el_m, el_s = divmod(max(0, int(burnin.elapsed_s)), 60)
            el_h, el_m = divmod(el_m, 60)
            dur_lbl = f"{el_h}h {el_m}m {el_s}s" if el_h else f"{el_m}m {el_s}s"
            rtt_avg = f"{burnin.avg_rtt_ms:.1f}ms" if burnin.avg_rtt_ms is not None else "—"
            rtt_max = f"{burnin.max_rtt_ms:.1f}ms" if burnin.max_rtt_ms is not None else "—"
            pdf.cell(
                277,
                5.0,
                _pdf_safe(
                    f"  Target: {burnin.target} | Iface: {burnin.iface} | Elapsed: {dur_lbl} | Samples: {burnin.samples_total}"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.cell(
                277,
                5.0,
                _pdf_safe(
                    f"  Link Flaps: {burnin.link_flaps} | CRC Delta: {burnin.crc_delta_total} | "
                    f"Ping Loss: {burnin.loss_percent:.1f}% | Avg/Max RTT: {rtt_avg}/{rtt_max}"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )

        recon_findings = list(pentest.recon.findings) if (pentest is not None and pentest.recon) else []
        cleartext_alerts = (
            list(security.forensics.exposure.cleartext_alerts)
            if (security.forensics and security.forensics.exposure)
            else []
        )
        if pentest is not None and (recon_findings or cleartext_alerts):
            pdf.ln(4.0)
            if pdf.get_y() + 18.0 > (pdf.h - pdf.b_margin):
                pdf.add_page()
            pt_y = pdf.get_y()
            pdf.set_fill_color(220, 38, 38)
            pdf.rect(10, pt_y + 0.8, 2.0, 4.8, style="F")
            pdf.set_x(14)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(24, 26, 31)
            pdf.cell(
                273,
                6,
                _pdf_safe(
                    f"Security / Pentest Findings Appendix ({len(recon_findings)} recon, {len(cleartext_alerts)} cleartext)"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Courier", "", 7.5)
            pdf.set_text_color(45, 48, 56)
            for rf in recon_findings[:15]:
                if pdf.get_y() + 5.5 > (pdf.h - pdf.b_margin):
                    pdf.add_page()
                    pdf.set_font("Courier", "", 7.5)
                    pdf.set_text_color(45, 48, 56)
                port_s = f":{rf.port}" if rf.port else ""
                pdf.multi_cell(
                    277,
                    4.6,
                    _pdf_safe(f"  [{rf.severity}] {rf.host_ip}{port_s} ({rf.service or rf.profile}) - {rf.title}: {rf.detail}")[:175],
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
            for ca in cleartext_alerts[:10]:
                if pdf.get_y() + 5.5 > (pdf.h - pdf.b_margin):
                    pdf.add_page()
                    pdf.set_font("Courier", "", 7.5)
                    pdf.set_text_color(45, 48, 56)
                dport_s = f":{ca.dst_port}" if ca.dst_port else ""
                pdf.multi_cell(
                    277,
                    4.6,
                    _pdf_safe(
                        f"  [{ca.severity}] {ca.protocol} {ca.src_ip} -> {ca.dst_ip}{dport_s} (x{ca.count}): {ca.detail}"
                    )[:175],
                    new_x="LMARGIN",
                    new_y="NEXT",
                )

        if floorplan_png:
            pdf.add_page()
            pdf.set_fill_color(17, 18, 20)
            pdf.rect(10, 10, 277, 14, style="F")
            pdf.set_fill_color(245, 158, 11)
            pdf.rect(10, 10, 3.0, 14, style="F")
            pdf.set_xy(16, 13.5)
            pdf.set_font("Helvetica", "B", 11.5)
            pdf.set_text_color(245, 158, 11)
            pdf.cell(265, 7, _pdf_safe(f"SITE FLOORPLAN & WI-FI COVERAGE MAP  |  {job_name}"))
            pdf.image(io.BytesIO(floorplan_png), x=14, y=28, w=269, h=156, keep_aspect_ratio=True)
            pdf.set_xy(14, 186)
            pdf.set_font("Helvetica", "", 7.5)
            pdf.set_text_color(100, 104, 114)
            pdf.cell(
                269,
                5,
                _pdf_safe("Pin Legend:  Green = PASS   |   Amber = DRIFT / WARN   |   Red = FAIL   |   Overlay = IDW Wi-Fi RSSI Heatmap"),
                align="C",
            )

        return bytes(pdf.output())

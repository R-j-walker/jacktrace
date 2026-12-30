"""Interactive Floorplan Pin-Drop & IDW Wi-Fi RSSI Heatmap Manager (Pillow + SQLite)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from PIL import Image, ImageDraw

from .audit import DATA_DIR, DEFAULT_DB_PATH
from .models import FloorplanPin, FloorplanState, FloorplanWifiPoint

DEFAULT_FLOORPLANS_DIR = DATA_DIR / "floorplans"
MAX_FLOORPLAN_BYTES = 5 * 1024 * 1024
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP", "BMP"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _job_slug(job_name: str) -> str:
    return hashlib.sha256((job_name or "default").encode("utf-8")).hexdigest()[:16]


def _rssi_to_rgb(dbm: float) -> tuple[int, int, int]:
    """Map RSSI (-90..-40 dBm) to thermal RGB (red -> amber -> green)."""
    t = max(0.0, min(1.0, (dbm + 90.0) / 50.0))
    if t < 0.5:
        k = t * 2.0
        return (239, int(68 + (158 - 68) * k), int(68 + (11 - 68) * k))
    k = (t - 0.5) * 2.0
    return (int(245 + (34 - 245) * k), int(158 + (197 - 158) * k), int(11 + (94 - 11) * k))


class FloorplanManager:
    def __init__(
        self,
        db_path: Path = DEFAULT_DB_PATH,
        floorplans_dir: Path = DEFAULT_FLOORPLANS_DIR,
        on_change: Optional[Callable[[], None]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.floorplans_dir = Path(floorplans_dir)
        self._on_change = on_change or (lambda: None)
        self._init_db()

    def set_paths(self, db_path: Path, floorplans_dir: Path) -> None:
        self.db_path = Path(db_path)
        self.floorplans_dir = Path(floorplans_dir)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS floorplans (
                    job_name TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    width INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS floorplan_pins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_name TEXT NOT NULL,
                    drop_label TEXT NOT NULL,
                    x_pct REAL NOT NULL,
                    y_pct REAL NOT NULL,
                    note TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fp_pins_job ON floorplan_pins(job_name)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS floorplan_wifi_pts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_name TEXT NOT NULL,
                    x_pct REAL NOT NULL,
                    y_pct REAL NOT NULL,
                    rssi_dbm INTEGER NOT NULL,
                    ssid TEXT NOT NULL DEFAULT '',
                    bssid TEXT NOT NULL DEFAULT '',
                    channel INTEGER
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_fp_wifi_job ON floorplan_wifi_pts(job_name)")

    def save_image_bytes(self, job_name: str, raw_bytes: bytes) -> FloorplanState:
        if not raw_bytes:
            raise ValueError("Empty image upload")
        if len(raw_bytes) > MAX_FLOORPLAN_BYTES:
            raise ValueError("Floorplan image exceeds 5 MB limit")
        head = raw_bytes[:512].lstrip().lower()
        if head.startswith((b"<svg", b"<?xml", b"<!doctype html", b"<html", b"<script")):
            raise ValueError("SVG and HTML uploads are not permitted; upload PNG, JPEG, or WebP")
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                fmt = (img.format or "").upper()
                if fmt not in ALLOWED_IMAGE_FORMATS:
                    raise ValueError(f"Unsupported image format '{fmt}'; use PNG, JPEG, or WebP")
                rgb = img.convert("RGB")
                if rgb.width > 1600 or rgb.height > 1200:
                    rgb.thumbnail((1600, 1200), Image.Resampling.LANCZOS)
                w, h = rgb.size
                self.floorplans_dir.mkdir(parents=True, exist_ok=True)
                fname = f"fp_{_job_slug(job_name)}.png"
                out_path = self.floorplans_dir / fname
                rgb.save(out_path, format="PNG", optimize=True)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Invalid floorplan image: {exc}") from exc

        ts = _now_iso()
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO floorplans (job_name, filename, width, height, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(job_name) DO UPDATE SET
                    filename=excluded.filename,
                    width=excluded.width,
                    height=excluded.height,
                    updated_at=excluded.updated_at
                """,
                (job_name, fname, w, h, ts),
            )
        self._on_change()
        return self.snapshot(job_name)

    def save_image_base64(self, job_name: str, image_b64: str) -> FloorplanState:
        raw_b64 = (image_b64 or "").strip()
        if "," in raw_b64 and raw_b64.lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1]
        try:
            raw = base64.b64decode(raw_b64, validate=True)
        except Exception as exc:
            raise ValueError("Invalid base64 image payload") from exc
        return self.save_image_bytes(job_name, raw)

    def create_demo_floorplan(self, job_name: str) -> FloorplanState:
        w, h = 960, 560
        img = Image.new("RGB", (w, h), (18, 22, 28))
        d = ImageDraw.Draw(img)

        # Architectural grid
        for x in range(0, w, 40):
            d.line([(x, 0), (x, h)], fill=(28, 34, 44), width=1)
        for y in range(0, h, 40):
            d.line([(0, y), (w, y)], fill=(28, 34, 44), width=1)

        # Outer shell & rooms
        wall = (100, 116, 139)
        d.rectangle([40, 40, 920, 520], outline=wall, width=4)
        rooms = [
            (40, 40, 320, 260, "CONFERENCE WEST"),
            (320, 40, 740, 320, "OPEN OFFICE (DESKS 1-12)"),
            (740, 40, 920, 220, "IDF CLOSET"),
            (740, 220, 920, 520, "SERVER / LAB"),
            (40, 260, 320, 520, "RECEPTION & LOBBY"),
            (320, 320, 740, 520, "COLLAB / HOT DESKS"),
        ]
        for x0, y0, x1, y1, lbl in rooms:
            d.rectangle([x0, y0, x1, y1], outline=wall, width=3)
            d.text((x0 + 14, y0 + 12), lbl, fill=(148, 163, 184))

        # Door openings
        d.line([(320, 180), (320, 220)], fill=(18, 22, 28), width=5)
        d.line([(500, 320), (560, 320)], fill=(18, 22, 28), width=5)
        d.line([(740, 140), (740, 180)], fill=(18, 22, 28), width=5)
        d.rectangle([780, 95, 880, 145], outline=(245, 158, 11), width=2)
        d.text((795, 114), "RACK A", fill=(245, 158, 11))

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        self.save_image_bytes(job_name, buf.getvalue())

        # Seed demo pins & Wi-Fi points only if job currently has none
        cur = self.snapshot(job_name)
        if not cur.pins:
            for lbl, xp, yp, note in (
                ("W-01", 18.0, 28.0, "Conf table jack"),
                ("W-02", 46.0, 32.0, "Open office pod A"),
                ("W-03", 64.0, 44.0, "Open office pod B"),
                ("W-04", 22.0, 74.0, "Reception desk"),
            ):
                self.add_pin(job_name, lbl, xp, yp, note)
        if not cur.wifi_points:
            for xp, yp, rssi, ssid, ch in (
                (20.0, 26.0, -52, "Corp-5G-Office", 60),
                (52.0, 30.0, -48, "Corp-5G-Office", 60),
                (82.0, 22.0, -61, "Corp-5G-Office", 36),
                (55.0, 74.0, -68, "Corp-5G-Office", 36),
                (18.0, 78.0, -76, "Corp-5G-Office", 6),
            ):
                self.add_wifi_point(job_name, xp, yp, rssi, ssid, "", ch)
        return self.snapshot(job_name)

    def get_image_path(self, job_name: str) -> Optional[Path]:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT filename FROM floorplans WHERE job_name=?", (job_name,)).fetchone()
        if not row:
            return None
        path = self.floorplans_dir / row["filename"]
        return path if path.is_file() else None

    def delete_floorplan(self, job_name: str) -> FloorplanState:
        p = self.get_image_path(job_name)
        if p and p.is_file():
            try:
                p.unlink()
            except OSError:
                pass
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM floorplans WHERE job_name=?", (job_name,))
            conn.execute("DELETE FROM floorplan_pins WHERE job_name=?", (job_name,))
            conn.execute("DELETE FROM floorplan_wifi_pts WHERE job_name=?", (job_name,))
        self._on_change()
        return self.snapshot(job_name)

    def add_pin(self, job_name: str, drop_label: str, x_pct: float, y_pct: float, note: str = "") -> FloorplanState:
        lbl = (drop_label or "").strip()[:48]
        if not lbl:
            raise ValueError("Drop label is required")
        xp = max(0.0, min(100.0, float(x_pct)))
        yp = max(0.0, min(100.0, float(y_pct)))
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM floorplan_pins WHERE job_name=? AND drop_label=?", (job_name, lbl))
            conn.execute(
                "INSERT INTO floorplan_pins (job_name, drop_label, x_pct, y_pct, note) VALUES (?, ?, ?, ?, ?)",
                (job_name, lbl, xp, yp, (note or "").strip()[:160]),
            )
        self._on_change()
        return self.snapshot(job_name)

    def delete_pin(self, job_name: str, pin_id: int) -> FloorplanState:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM floorplan_pins WHERE id=? AND job_name=?", (int(pin_id), job_name))
        self._on_change()
        return self.snapshot(job_name)

    def add_wifi_point(
        self,
        job_name: str,
        x_pct: float,
        y_pct: float,
        rssi_dbm: int,
        ssid: str = "",
        bssid: str = "",
        channel: Optional[int] = None,
    ) -> FloorplanState:
        xp = max(0.0, min(100.0, float(x_pct)))
        yp = max(0.0, min(100.0, float(y_pct)))
        dbm = max(-110, min(-10, int(rssi_dbm)))
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO floorplan_wifi_pts (job_name, x_pct, y_pct, rssi_dbm, ssid, bssid, channel) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (job_name, xp, yp, dbm, (ssid or "").strip()[:64], (bssid or "").strip()[:32], channel),
            )
        self._on_change()
        return self.snapshot(job_name)

    def clear_wifi_points(self, job_name: str) -> FloorplanState:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM floorplan_wifi_pts WHERE job_name=?", (job_name,))
        self._on_change()
        return self.snapshot(job_name)

    def snapshot(self, job_name: str) -> FloorplanState:
        with contextlib.closing(self._connect()) as conn:
            meta = conn.execute(
                "SELECT filename, width, height, updated_at FROM floorplans WHERE job_name=?",
                (job_name,),
            ).fetchone()
            pin_rows = conn.execute(
                "SELECT id, job_name, drop_label, x_pct, y_pct, note FROM floorplan_pins WHERE job_name=? ORDER BY id ASC",
                (job_name,),
            ).fetchall()
            wifi_rows = conn.execute(
                "SELECT id, job_name, x_pct, y_pct, rssi_dbm, ssid, bssid, channel FROM floorplan_wifi_pts WHERE job_name=? ORDER BY id ASC",
                (job_name,),
            ).fetchall()
        has_img = bool(meta and (self.floorplans_dir / meta["filename"]).is_file())
        img_url = f"/api/floorplan/image?t={hashlib.md5((meta['updated_at'] or '').encode('utf-8')).hexdigest()[:8]}" if has_img else ""
        return FloorplanState(
            job_name=job_name,
            has_image=has_img,
            image_width=int(meta["width"]) if has_img else 0,
            image_height=int(meta["height"]) if has_img else 0,
            updated_at=meta["updated_at"] if has_img else None,
            image_url=img_url,
            pins=[FloorplanPin(**dict(r)) for r in pin_rows],
            wifi_points=[FloorplanWifiPoint(**dict(r)) for r in wifi_rows],
        )

    def render_annotated_png(self, job_name: str, verdict_map: Optional[Dict[str, str]] = None) -> Optional[bytes]:
        img_path = self.get_image_path(job_name)
        if img_path is None:
            return None
        state = self.snapshot(job_name)
        vmap = verdict_map or {}

        with Image.open(img_path) as base_im:
            canvas = base_im.convert("RGBA")
        w, h = canvas.size

        # IDW Wi-Fi RSSI thermal heatmap overlay (fast low-res grid bicubic upscale)
        if state.wifi_points:
            gw, gh = 96, max(48, int(96 * h / max(1, w)))
            heat_small = Image.new("RGBA", (gw, gh), (0, 0, 0, 0))
            px = heat_small.load()
            pts = [(pt.x_pct * gw / 100.0, pt.y_pct * gh / 100.0, float(pt.rssi_dbm)) for pt in state.wifi_points]
            for gy in range(gh):
                for gx in range(gw):
                    num = 0.0
                    den = 0.0
                    min_d2 = 1e9
                    for pxx, pyy, dbm in pts:
                        dx = gx - pxx
                        dy = gy - pyy
                        d2 = dx * dx + dy * dy + 0.35
                        if d2 < min_d2:
                            min_d2 = d2
                        wt = 1.0 / d2
                        num += wt * dbm
                        den += wt
                    if den > 0 and min_d2 < (gw * 0.42) ** 2:
                        r, g, b = _rssi_to_rgb(num / den)
                        alpha = int(max(30, min(115, 125 - (min_d2 ** 0.5) * 2.2)))
                        px[gx, gy] = (r, g, b, alpha)
            heat = heat_small.resize((w, h), Image.Resampling.BICUBIC)
            canvas = Image.alpha_composite(canvas, heat)

        # Draw pin markers & labels
        draw = ImageDraw.Draw(canvas)
        for pin in state.pins:
            cx = int(pin.x_pct * w / 100.0)
            cy = int(pin.y_pct * h / 100.0)
            verdict = str(vmap.get(pin.drop_label, "PASS")).upper()
            col = (34, 197, 94, 255) if verdict == "PASS" else ((245, 158, 11, 255) if verdict in ("DRIFT", "WARN") else (239, 68, 68, 255))
            r_px = 11
            draw.ellipse([cx - r_px, cy - r_px, cx + r_px, cy + r_px], fill=col, outline=(255, 255, 255, 255), width=2)
            label = pin.drop_label[:12]
            draw.rectangle([cx + r_px + 3, cy - 9, cx + r_px + 9 + len(label) * 6, cy + 9], fill=(15, 17, 21, 215))
            draw.text((cx + r_px + 6, cy - 5), label, fill=(255, 255, 255, 255))

        out = io.BytesIO()
        canvas.convert("RGB").save(out, format="PNG")
        return out.getvalue()

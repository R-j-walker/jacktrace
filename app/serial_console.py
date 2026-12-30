import asyncio
import json
import os
import re
import stat
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional, Set, Tuple

try:
    import serial  # type: ignore
    import serial.tools.list_ports  # type: ignore
except ImportError:  # pragma: no cover - graceful fallback if pyserial missing
    serial = None  # type: ignore

from .audit import DATA_DIR
from .models import SerialConfigBackupInfo, SerialConsoleState, SerialMacro, SerialPortInfo

ALLOWED_BAUD_RATES = (9600, 19200, 38400, 57600, 115200)
AUTOBAUD_PROBE_ORDER = (9600, 115200, 38400, 57600, 19200)
MAX_MACROS = 12
MAX_CONFIG_BACKUPS = 20
MAX_BACKUP_BYTES = 2 * 1024 * 1024
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}\.cfg$")
_PROMPT_HINTS = (">", "#", "$", "login:", "username", "password", "switch", "aruba", "cisco", "juniper", "mikrotik", "press any key")
_VALID_PORT_RE = re.compile(
    r"^(/dev/tty(USB|ACM|S|AMA)[0-9]{1,3}|/dev/serial/by-id/[A-Za-z0-9_.:-]+|COM[0-9]{1,3})$"
)
_MAX_BUFFER_CHARS = 32768
_SNAPSHOT_TAIL_CHARS = 16384


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def score_autobaud_response(raw: bytes) -> int:
    """Score raw serial probe bytes to detect the matching switch console baud rate."""
    if not raw:
        return 0
    printable = sum(1 for b in raw if (32 <= b <= 126) or b in (9, 10, 13))
    ratio = printable / len(raw)
    if printable < 2 or ratio < 0.75:
        return 0
    score = int(round(ratio * 20)) + min(printable, 40)
    low = raw.decode("ascii", errors="ignore").lower()
    for hint in _PROMPT_HINTS:
        if hint in low:
            score += 25 if hint in (">", "#", "login:", "password", "switch") else 12
    return score


def validate_serial_port(port: str) -> str:
    clean = (port or "").strip()
    if not clean or not _VALID_PORT_RE.match(clean):
        raise ValueError(f"Unsupported serial device path: '{clean}'")
    if clean.startswith("/dev/serial/by-id/"):
        base = clean.rsplit("/", 1)[-1]
        if base in (".", "..") or ".." in base:
            raise ValueError(f"Unsupported serial device path: '{clean}'")
    return clean


def validate_baud_rate(baud: int) -> int:
    val = int(baud)
    if val not in ALLOWED_BAUD_RATES:
        raise ValueError(f"Unsupported baud rate {val}; expected one of {ALLOWED_BAUD_RATES}")
    return val


def list_serial_ports(demo_mode: bool = False) -> List[SerialPortInfo]:
    if demo_mode or os.name == "nt":
        return [
            SerialPortInfo(
                device="/dev/ttyS0",
                description="GPD Pocket 3 RS-232 Module (Demo)",
                hwid="PNP0501",
                is_usb=False,
            ),
            SerialPortInfo(
                device="/dev/ttyUSB0",
                description="FTDI USB-RJ45 Switch Console (Demo)",
                hwid="USB VID:PID=0403:6001",
                is_usb=True,
            ),
        ]

    if serial is None:
        return []

    ports: List[SerialPortInfo] = []
    try:
        for p in sorted(serial.tools.list_ports.comports(), key=lambda x: x.device):
            dev = str(p.device or "")
            hwid = str(p.hwid or "")
            desc = str(p.description or "")
            is_usb = ("USB" in hwid.upper()) or ("/ttyUSB" in dev) or ("/ttyACM" in dev)
            # Filter out unbacked PC dummy ttyS4..31 when hwid == n/a
            if dev.startswith("/dev/ttyS") and hwid.lower() == "n/a" and dev != "/dev/ttyS0":
                continue
            ports.append(
                SerialPortInfo(
                    device=dev,
                    description=desc if desc and desc != "n/a" else dev,
                    hwid=hwid if hwid != "n/a" else "",
                    is_usb=is_usb,
                )
            )
    except Exception:
        pass
    return ports


class SerialConsoleManager:
    """Thread-safe serial port manager with async WebSocket output fan-out and demo CLI."""

    def __init__(
        self,
        on_change: Optional[Callable[[], None]] = None,
        data_dir: Optional[Path] = None,
    ) -> None:
        self._on_change = on_change or (lambda: None)
        self._data_dir = Path(data_dir) if data_dir is not None else DATA_DIR
        self._macros_path = self._data_dir / "serial_macros.json"
        self._backups_dir = self._data_dir / "serial_configs"
        self._lock = threading.Lock()
        self._ser = None
        self._stop_event = threading.Event()
        self._reader_thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._subscribers: Set[asyncio.Queue] = set()

        self._connected = False
        self._demo_session = False
        self._port = ""
        self._baud = 9600
        self._bytes_rx = 0
        self._bytes_tx = 0
        self._status = "Disconnected"
        self._error = ""
        self._buffer = ""
        self._raw_capture_buf = ""
        self._capturing_config = False
        self._autobaud_running = False
        self._backup_running = False
        self._last_backup_file = ""
        self._demo_line = ""
        self._demo_priv = False
        self._cached_ports: List[SerialPortInfo] = []
        self._ports_ts: float = 0.0

    def set_data_dir(self, path: Path) -> None:
        self._data_dir = Path(path)
        self._macros_path = self._data_dir / "serial_macros.json"
        self._backups_dir = self._data_dir / "serial_configs"

    def set_event_loop(self, loop: Optional[asyncio.AbstractEventLoop]) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=256)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _emit_chunk(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._buffer = (self._buffer + text)[-_MAX_BUFFER_CHARS:]
            if self._capturing_config and len(self._raw_capture_buf) < MAX_BACKUP_BYTES:
                remaining = MAX_BACKUP_BYTES - len(self._raw_capture_buf)
                self._raw_capture_buf += text[:remaining]
            subs = list(self._subscribers)
            loop = self._loop

        if loop and not loop.is_closed():
            for q in subs:
                def _put(queue=q, payload=text):
                    if queue.full():
                        try:
                            queue.get_nowait()
                        except asyncio.QueueEmpty:
                            pass
                    try:
                        queue.put_nowait({"type": "rx", "data": payload})
                    except asyncio.QueueFull:
                        pass
                loop.call_soon_threadsafe(_put)

    def _append_rx(self, text: str) -> None:
        with self._lock:
            self._bytes_rx += len(text.encode("utf-8", errors="replace"))
        self._emit_chunk(text)

    def connect(self, port: str, baud: int = 9600, demo_mode: bool = False) -> SerialConsoleState:
        clean_port = validate_serial_port(port)
        clean_baud = validate_baud_rate(baud)
        self.disconnect()

        if demo_mode or os.name == "nt":
            with self._lock:
                self._connected = True
                self._demo_session = True
                self._port = clean_port
                self._baud = clean_baud
                self._bytes_rx = 0
                self._bytes_tx = 0
                self._error = ""
                self._demo_line = ""
                self._demo_priv = False
                self._status = f"Demo Console {clean_port} @ {clean_baud}"
            banner = (
                f"\r\n[JackTrace Serial Console — {clean_port} @ {clean_baud} 8N1 (Demo)]\r\n"
                "Aruba-2930F-24G-PoEP Switch# type 'help' or 'show lldp neighbors'\r\n"
                "SW-CORE-FL2> "
            )
            self._append_rx(banner)
            self._on_change()
            return self.snapshot(demo_mode=demo_mode)

        if serial is None:
            raise RuntimeError("pyserial is not installed in .venv")

        if os.name != "nt":
            try:
                real_port = os.path.realpath(clean_port)
                if not real_port.startswith("/dev/tty") or not stat.S_ISCHR(os.stat(real_port).st_mode):
                    raise ValueError(f"Serial path does not resolve to a character tty device: '{clean_port}'")
            except OSError as exc:
                raise RuntimeError(f"Cannot inspect serial device {clean_port}: {exc}") from exc

        try:
            ser = serial.Serial(
                port=clean_port,
                baudrate=clean_baud,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=0.1,
                write_timeout=1.5,
            )
        except Exception as exc:
            msg = f"Failed to open {clean_port}: {exc}"
            with self._lock:
                self._connected = False
                self._error = msg[:140]
                self._status = "Connect Failed"
            self._on_change()
            raise RuntimeError(self._error) from exc

        with self._lock:
            self._ser = ser
            self._connected = True
            self._demo_session = False
            self._port = clean_port
            self._baud = clean_baud
            self._bytes_rx = 0
            self._bytes_tx = 0
            self._error = ""
            self._status = f"Connected {clean_port} @ {clean_baud}"
            self._stop_event.clear()

        t = threading.Thread(target=self._reader_loop, name="jacktrace-serial-rx", daemon=True)
        self._reader_thread = t
        t.start()
        self._emit_chunk(f"\r\n[Opened {clean_port} @ {clean_baud} 8N1]\r\n")
        self._on_change()
        return self.snapshot(demo_mode=False)

    def _reader_loop(self) -> None:
        while not self._stop_event.is_set():
            ser = self._ser
            if ser is None:
                break
            try:
                waiting = ser.in_waiting
                chunk = ser.read(waiting if waiting > 0 else 1)
                if chunk:
                    txt = chunk.decode("utf-8", errors="replace")
                    with self._lock:
                        self._bytes_rx += len(chunk)
                    self._emit_chunk(txt)
            except Exception as exc:
                if not self._stop_event.is_set():
                    with self._lock:
                        self._error = f"Serial read error: {exc}"[:140]
                        self._connected = False
                        self._status = "Disconnected (Error)"
                    self._emit_chunk(f"\r\n[Serial disconnected: {exc}]\r\n")
                    self._on_change()
                break

    def disconnect(self) -> SerialConsoleState:
        self._stop_event.set()
        ser = None
        thread = None
        with self._lock:
            ser = self._ser
            self._ser = None
            thread = self._reader_thread
            self._reader_thread = None
            was_conn = self._connected
            self._connected = False
            self._demo_session = False
            self._buffer = ""
            self._status = "Disconnected"

        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=0.5)
        if ser is not None:
            try:
                ser.close()
            except Exception:
                pass
        if was_conn:
            self._emit_chunk("\r\n[Serial port closed]\r\n")
            self._on_change()
        return self.snapshot()

    def _handle_demo_input(self, data: str) -> None:
        for ch in data:
            if ch in ("\r", "\n"):
                cmd = self._demo_line.strip()
                self._demo_line = ""
                prompt = "SW-CORE-FL2# " if self._demo_priv else "SW-CORE-FL2> "
                out = "\r\n"
                low = cmd.lower()
                if low in ("enable", "en"):
                    self._demo_priv = True
                    prompt = "SW-CORE-FL2# "
                elif low in ("disable", "exit") and self._demo_priv:
                    self._demo_priv = False
                    prompt = "SW-CORE-FL2> "
                elif low in ("?", "help"):
                    out += (
                        "Available demo commands:\r\n"
                        "  show version         show int status\r\n"
                        "  show lldp neighbors  show vlan\r\n"
                        "  enable / exit\r\n"
                    )
                elif low.startswith("show ver"):
                    out += (
                        "ArubaOS-Switch WC.16.11.0014 | Aruba 2930F-24G-PoEP (JL255A)\r\n"
                        "Uptime: 42 days, 11 hours, 18 mins | Boot ROM: WC.16.01.0008\r\n"
                    )
                elif low.startswith("show int"):
                    out += (
                        "Port   Name               Status   Vlan  Duplex  Speed   Type\r\n"
                        "1      UPLINK-TRUNK       up       Trunk Full    1000    1000BASE-T\r\n"
                        "24     FL2-OPEN-DESK-13   up       20    Full    1000    1000BASE-T\r\n"
                    )
                elif low.startswith("show lldp"):
                    out += (
                        "LocalPort | ChassisId         | PortId   | SysName\r\n"
                        "1         | 00:1e:f7:4a:9c:01 | Gi1/0/1  | DIST-SW-01\r\n"
                        "24        | 02:00:00:00:00:10 | enp1s0   | jacktrace-deb\r\n"
                    )
                elif low.startswith("show vlan"):
                    out += (
                        "VLAN Name                             Status    Ports\r\n"
                        "1    DEFAULT_VLAN                     active    2-23\r\n"
                        "20   CORP_DATA                        active    1,24\r\n"
                        "110  VOICE_SIP                        active    1,24\r\n"
                    )
                elif low in ("terminal length 0", "no page") or low.startswith("set cli screen-length"):
                    out += ""
                elif low.startswith("show run") or low.startswith("show config"):
                    out += (
                        "! Running configuration (Demo — Synthetic)\r\n"
                        "hostname SW-CORE-FL2\r\n"
                        "vlan 20\r\n"
                        "  name CORP_DATA\r\n"
                        "vlan 110\r\n"
                        "  name VOICE_SIP\r\n"
                        "interface GigabitEthernet1/0/1\r\n"
                        "  description UPLINK-CORE-SW01\r\n"
                        "  switchport mode trunk\r\n"
                        "interface GigabitEthernet1/0/17\r\n"
                        "  description DESK-W17\r\n"
                        "  switchport access vlan 20\r\n"
                        "  switchport voice vlan 110\r\n"
                        "  spanning-tree portfast\r\n"
                        "end\r\n"
                    )
                elif cmd:
                    out += f"% Unknown command '{cmd}' (try 'show lldp neighbors')\r\n"
                self._append_rx(out + prompt)
            elif ch in ("\x08", "\x7f"):
                if self._demo_line:
                    self._demo_line = self._demo_line[:-1]
                    self._append_rx("\b \b")
            elif ch == "\x03":
                self._demo_line = ""
                prompt = "SW-CORE-FL2# " if self._demo_priv else "SW-CORE-FL2> "
                self._append_rx("^C\r\n" + prompt)
            elif ord(ch) >= 32 or ch == "\t":
                self._demo_line += ch
                self._append_rx(ch)

    def send(self, data: str, append_cr: bool = False) -> None:
        if not self._connected:
            raise RuntimeError("Serial port is not connected")
        payload = ((data or "")[:4096]) + ("\r" if append_cr else "")
        if not payload:
            return
        raw = payload.encode("utf-8", errors="replace")
        with self._lock:
            self._bytes_tx += len(raw)
            demo_sess = self._demo_session
            ser = self._ser
            if not demo_sess:
                if ser is None:
                    raise RuntimeError("Serial port closed")
                ser.write(raw)
                ser.flush()
        if demo_sess:
            self._handle_demo_input(payload)

    def send_break(self) -> None:
        if not self._connected:
            raise RuntimeError("Serial port is not connected")
        with self._lock:
            if self._demo_session:
                demo_sess = True
                ser = None
            else:
                demo_sess = False
                ser = self._ser
                if ser is not None:
                    ser.send_break(duration=0.25)
        if demo_sess:
            self._append_rx("\r\n[BREAK 250ms sent]\r\nSW-CORE-FL2> ")

    def clear_buffer(self) -> None:
        with self._lock:
            self._buffer = ""
            subs = list(self._subscribers)
            loop = self._loop
        if loop and not loop.is_closed():
            for q in subs:
                def _put_clr(queue=q):
                    if queue.full():
                        try:
                            queue.get_nowait()
                        except asyncio.QueueEmpty:
                            pass
                    try:
                        queue.put_nowait({"type": "clear"})
                    except asyncio.QueueFull:
                        pass
                loop.call_soon_threadsafe(_put_clr)
        self._on_change()

    def _validate_macro(self, label: str, command: str) -> SerialMacro:
        clean_lbl = (label or "").strip()[:24]
        clean_cmd = (command or "").strip()[:160]
        if not clean_lbl:
            raise ValueError("Macro label is required")
        if not clean_cmd:
            raise ValueError(f"Macro '{clean_lbl}' command is required")
        if any(ord(c) < 32 or ord(c) == 127 for c in clean_lbl):
            raise ValueError("Macro label contains unsupported control characters")
        if any(ord(c) < 32 or ord(c) == 127 for c in clean_cmd):
            raise ValueError("Macro command contains unsupported control characters")
        return SerialMacro(label=clean_lbl, command=clean_cmd)

    def get_macros(self) -> List[SerialMacro]:
        if not self._macros_path.is_file():
            return []
        try:
            data = json.loads(self._macros_path.read_text(encoding="utf-8"))
            if not isinstance(data, list):
                return []
            out: List[SerialMacro] = []
            for item in data[:MAX_MACROS]:
                if isinstance(item, dict):
                    try:
                        out.append(self._validate_macro(str(item.get("label", "")), str(item.get("command", ""))))
                    except ValueError:
                        continue
            return out
        except Exception:
            return []

    def save_macros(self, items: List[Tuple[str, str]]) -> List[SerialMacro]:
        if len(items) > MAX_MACROS:
            raise ValueError(f"At most {MAX_MACROS} custom macros are supported")
        validated = [self._validate_macro(lbl, cmd) for lbl, cmd in items]
        self._macros_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".sermacros_", suffix=".tmp", dir=str(self._macros_path.parent))
        os.close(fd)
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump([m.model_dump() for m in validated], fh, indent=2)
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self._macros_path)
        self._on_change()
        return validated

    def list_backups(self) -> List[SerialConfigBackupInfo]:
        if not self._backups_dir.is_dir():
            return []
        files = sorted(
            (p for p in self._backups_dir.iterdir() if p.is_file() and _BACKUP_NAME_RE.match(p.name)),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:MAX_CONFIG_BACKUPS]
        out: List[SerialConfigBackupInfo] = []
        for p in files:
            try:
                st = p.stat()
                txt = p.read_text(encoding="utf-8", errors="ignore")
                out.append(
                    SerialConfigBackupInfo(
                        filename=p.name,
                        created_at=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        size_bytes=st.st_size,
                        lines=len(txt.splitlines()),
                    )
                )
            except OSError:
                continue
        return out

    def resolve_backup_path(self, filename: str) -> Path:
        clean = (filename or "").strip()
        if not _BACKUP_NAME_RE.match(clean):
            raise ValueError("Invalid backup filename")
        base_real = os.path.realpath(str(self._backups_dir))
        cand_real = os.path.realpath(os.path.join(base_real, clean))
        if os.path.commonpath([base_real, cand_real]) != base_real or not os.path.isfile(cand_real):
            raise FileNotFoundError("Backup file not found")
        return Path(cand_real)

    def autobaud_connect(self, port: str, demo_mode: bool = False) -> SerialConsoleState:
        clean_port = validate_serial_port(port)
        self.disconnect()
        with self._lock:
            self._autobaud_running = True
            self._error = ""
            self._status = f"Probing baud rates on {clean_port}..."
        self._on_change()
        try:
            if demo_mode or os.name == "nt":
                time.sleep(0.15)
                self.connect(clean_port, 9600, demo_mode=True)
                with self._lock:
                    self._status = f"Auto-Baud Locked 9600 (Demo)"
                self._emit_chunk("[Auto-baud detected 9600 8N1]\r\n")
                self._on_change()
                return self.snapshot(demo_mode=True)

            if serial is None:
                raise RuntimeError("pyserial is not installed in .venv")
            real_port = os.path.realpath(clean_port)
            if not real_port.startswith("/dev/tty") or not stat.S_ISCHR(os.stat(real_port).st_mode):
                raise ValueError(f"Serial path does not resolve to a character tty device: '{clean_port}'")

            best_baud = 9600
            best_score = 0
            for baud in AUTOBAUD_PROBE_ORDER:
                probe_ser = None
                try:
                    probe_ser = serial.Serial(
                        port=clean_port,
                        baudrate=baud,
                        bytesize=serial.EIGHTBITS,
                        parity=serial.PARITY_NONE,
                        stopbits=serial.STOPBITS_ONE,
                        timeout=0.15,
                        write_timeout=0.5,
                    )
                    try:
                        probe_ser.reset_input_buffer()
                    except Exception:
                        pass
                    probe_ser.write(b"\r\n")
                    probe_ser.flush()
                    buf = bytearray()
                    deadline = time.monotonic() + 0.35
                    while time.monotonic() < deadline and len(buf) < 512:
                        chunk = probe_ser.read(probe_ser.in_waiting or 1)
                        if chunk:
                            buf.extend(chunk)
                    sc = score_autobaud_response(bytes(buf))
                    if sc > best_score:
                        best_score = sc
                        best_baud = baud
                except Exception:
                    continue
                finally:
                    if probe_ser is not None:
                        try:
                            probe_ser.close()
                        except Exception:
                            pass

            self.connect(clean_port, best_baud, demo_mode=False)
            with self._lock:
                self._status = (
                    f"Auto-Baud {best_baud} on {clean_port}"
                    if best_score > 0
                    else f"No prompt detected — defaulted to {best_baud} on {clean_port}"
                )
            self._on_change()
            return self.snapshot(demo_mode=False)
        finally:
            with self._lock:
                self._autobaud_running = False
            self._on_change()

    def backup_running_config(self, vendor: str = "auto", demo_mode: bool = False) -> SerialConfigBackupInfo:
        if not self._connected:
            raise RuntimeError("Serial port is not connected")
        v_key = (vendor or "auto").strip().lower()
        vendor_cmds = {
            "auto": ("terminal length 0", "show running-config"),
            "cisco": ("terminal length 0", "show running-config"),
            "aruba": ("no page", "show running-config"),
            "juniper": ("set cli screen-length 0", "show configuration | no-more"),
        }
        pager_cmd, show_cmd = vendor_cmds.get(v_key, vendor_cmds["auto"])

        with self._lock:
            self._backup_running = True
            self._capturing_config = True
            self._raw_capture_buf = ""
            is_demo = self._demo_session or demo_mode
            self._status = "Backing up running-config..."
        self._on_change()

        try:
            self.send(pager_cmd, append_cr=True)
            time.sleep(0.1 if is_demo else 0.25)
            with self._lock:
                self._raw_capture_buf = ""
            self.send(show_cmd, append_cr=True)

            idle_target = 0.25 if is_demo else 1.6
            hard_timeout = 3.0 if is_demo else 15.0
            start_m = time.monotonic()
            last_change_m = start_m
            last_len = 0
            while (time.monotonic() - start_m) < hard_timeout:
                time.sleep(0.08 if is_demo else 0.2)
                with self._lock:
                    cur_len = len(self._raw_capture_buf)
                if cur_len > last_len:
                    last_len = cur_len
                    last_change_m = time.monotonic()
                elif cur_len > 0 and (time.monotonic() - last_change_m) >= idle_target:
                    break
                if cur_len >= MAX_BACKUP_BYTES:
                    break

            with self._lock:
                captured = self._raw_capture_buf
            cleaned = _strip_ansi(captured).replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
            if len(cleaned.strip()) == 0:
                raise RuntimeError("No running-config output received from serial device")

            self._backups_dir.mkdir(parents=True, exist_ok=True)
            now_utc = datetime.now(timezone.utc)
            fname = f"switch_cfg_{now_utc.strftime('%Y%m%d_%H%M%S')}.cfg"
            out_path = self._backups_dir / fname
            if out_path.exists():
                fname = f"switch_cfg_{now_utc.strftime('%Y%m%d_%H%M%S')}_{now_utc.microsecond // 1000:03d}.cfg"
                out_path = self._backups_dir / fname

            fd, tmp_path = tempfile.mkstemp(prefix=".sercfg_", suffix=".tmp", dir=str(self._backups_dir))
            os.close(fd)
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(cleaned)
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, out_path)

            # Prune old backups
            existing = sorted(
                (p for p in self._backups_dir.iterdir() if p.is_file() and _BACKUP_NAME_RE.match(p.name)),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for old in existing[MAX_CONFIG_BACKUPS:]:
                try:
                    old.unlink()
                except OSError:
                    pass

            st = out_path.stat()
            info = SerialConfigBackupInfo(
                filename=fname,
                created_at=now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                size_bytes=st.st_size,
                lines=len(cleaned.splitlines()),
            )
            with self._lock:
                self._last_backup_file = fname
                self._status = f"Saved backup {fname}"
            return info
        finally:
            with self._lock:
                self._capturing_config = False
                self._backup_running = False
                self._raw_capture_buf = ""
            self._on_change()

    def snapshot(
        self,
        demo_mode: bool = False,
        refresh_ports: bool = False,
        include_output: bool = True,
    ) -> SerialConsoleState:
        now_m = time.monotonic()
        if refresh_ports or self._ports_ts == 0.0 or (now_m - self._ports_ts) >= 10.0:
            ports = list_serial_ports(demo_mode=demo_mode)
            self._cached_ports = ports
            self._ports_ts = now_m
        else:
            ports = list(self._cached_ports)
        backups = self.list_backups()
        macros = self.get_macros()
        with self._lock:
            if not ports and self._port:
                ports = [SerialPortInfo(device=self._port, description=self._port)]
            return SerialConsoleState(
                available=(serial is not None) or demo_mode or os.name == "nt",
                connected=self._connected,
                port=self._port,
                baud=self._baud,
                bytes_rx=self._bytes_rx,
                bytes_tx=self._bytes_tx,
                status=self._status,
                error=self._error,
                ports=ports,
                recent_output=(self._buffer[-_SNAPSHOT_TAIL_CHARS:] if include_output else ""),
                autobaud_running=self._autobaud_running,
                backup_running=self._backup_running,
                last_backup_file=self._last_backup_file,
                backups=backups,
                macros=macros,
            )

    def shutdown(self) -> None:
        self.disconnect()

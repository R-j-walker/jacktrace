import ipaddress
import os
import re
import socket
import subprocess
import time
import urllib.parse
from typing import Callable, Optional, Tuple

from .models import StaticIpState

VALID_WIRED_IFACE_RE = re.compile(r"^(eth|end|enx|enp|eno|ens|ena)[A-Za-z0-9_.-]{0,16}$")
_IPV4_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")


def is_blocked_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Block loopback, unspecified/0.0.0.0/8, multicast, and link-local/cloud-metadata addresses."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _IPV4_THIS_NETWORK:
        return True
    return bool(ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local)


def resolve_and_validate_host_ips(hostname: str, port: int, label: str = "Sync URL") -> list[str]:
    """Resolve hostname and return validated non-internal IP strings, rejecting any blocked address."""
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if is_blocked_internal_ip(ip_obj):
            raise ValueError(f"{label} cannot target loopback, link-local, or multicast address '{hostname}'")
        return [str(ip_obj)]
    except ValueError as exc:
        if "cannot target" in str(exc):
            raise

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve host '{hostname}': {exc}") from exc
    valid_ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if is_blocked_internal_ip(ip_obj):
            raise ValueError(
                f"{label} host '{hostname}' resolves to blocked internal address '{addr}'"
            )
        if addr not in valid_ips:
            valid_ips.append(addr)
    if not valid_ips:
        raise ValueError(f"Could not resolve usable address for host '{hostname}'")
    return valid_ips


def validate_non_internal_ip(ip_str: str, label: str = "Target IP") -> str:
    """Validate an IP literal and block loopback, unspecified, multicast, and link-local addresses."""
    clean = (ip_str or "").strip()
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid {label}: {ip_str!r}") from exc
    if is_blocked_internal_ip(ip_obj):
        raise ValueError(f"{label} '{clean}' is not permitted (loopback/link-local/multicast blocked)")
    return str(ip_obj)


def validate_outbound_url(url: str, label: str, resolve_dns: bool = False) -> str:
    """Validate an http(s) outbound URL, blocking loopback, link-local, metadata, and multicast hosts."""
    clean = (url or "").strip()
    if not clean:
        return ""
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} must start with http:// or https:// and include a host")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError(f"{label} must include a valid host")
    if hostname in ("localhost", "ip6-localhost", "ip6-loopback") or hostname.endswith(".localhost"):
        raise ValueError(f"{label} cannot target localhost")
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if is_blocked_internal_ip(ip_obj):
            raise ValueError(f"{label} cannot target loopback, link-local, or multicast address '{hostname}'")
        return clean
    except ValueError as exc:
        if "cannot target" in str(exc):
            raise
    if resolve_dns:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve host '{hostname}': {exc}") from exc
        for info in infos:
            addr = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(addr)
                if is_blocked_internal_ip(ip_obj):
                    raise ValueError(
                        f"{label} host '{hostname}' resolves to blocked internal address '{addr}'"
                    )
            except ValueError as inner_exc:
                if "resolves to blocked" in str(inner_exc):
                    raise
    return clean


def validate_wired_iface(iface: str) -> str:
    """Allow only wired Ethernet interfaces; never allow wlan*, lo, or br*."""
    clean = (iface or "").strip()
    if not clean or not VALID_WIRED_IFACE_RE.match(clean):
        raise ValueError(f"Static IPv4 / 802.1X is restricted to wired NICs (got '{clean}')")
    return clean


def validate_static_ipv4(
    ip_cidr: str,
    gateway: str = "",
    dns: str = "",
) -> Tuple[str, str, str]:
    """Validate manual IPv4 CIDR, optional gateway, and optional DNS address."""
    raw_cidr = (ip_cidr or "").strip()
    if "/" not in raw_cidr:
        raise ValueError("IP/CIDR must include subnet prefix length (e.g. 192.168.1.50/24)")
    try:
        iface_net = ipaddress.IPv4Interface(raw_cidr)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/CIDR '{raw_cidr}'") from exc

    if iface_net.network.prefixlen < 1 or iface_net.network.prefixlen > 32:
        raise ValueError("Subnet prefix must be /1 to /32")
    if iface_net.ip.is_loopback or iface_net.ip.is_multicast or iface_net.ip.is_unspecified:
        raise ValueError(f"Unsupported host IPv4 address: {iface_net.ip}")

    clean_gw = ""
    if (gateway or "").strip():
        try:
            gw_addr = ipaddress.IPv4Address(gateway.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid gateway IP '{gateway}'") from exc
        if gw_addr.is_loopback or gw_addr.is_multicast or gw_addr.is_unspecified:
            raise ValueError(f"Invalid gateway IP '{gateway}'")
        clean_gw = str(gw_addr)

    clean_dns = ""
    if (dns or "").strip():
        try:
            dns_addr = ipaddress.IPv4Address(dns.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid DNS IP '{dns}'") from exc
        if dns_addr.is_loopback or dns_addr.is_multicast or dns_addr.is_unspecified:
            raise ValueError(f"Invalid DNS IP '{dns}'")
        clean_dns = str(dns_addr)

    return str(iface_net), clean_gw, clean_dns


def _run_nmcli(args: list[str], timeout: float = 8.0) -> Tuple[int, str]:
    for prefix in ([], ["sudo", "-n"]):
        try:
            proc = subprocess.run(
                prefix + args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            msg = (proc.stderr or proc.stdout or "").strip()
            if proc.returncode == 0:
                return 0, msg
            if "not authorized" in msg.lower() or "permission" in msg.lower():
                continue
            return proc.returncode, msg
        except FileNotFoundError:
            return 127, "nmcli not installed"
        except subprocess.TimeoutExpired:
            return 124, "nmcli timed out"
        except OSError as exc:
            return 1, str(exc)
    return 1, "nmcli permission denied"


def _is_nm_unmanaged_error(msg: str) -> bool:
    low = (msg or "").lower()
    return any(
        tok in low
        for tok in (
            "unmanaged",
            "not managed",
            "not installed",
            "no active connection",
            "not running",
            "could not find connection",
        )
    )


def _apply_static_iproute2(
    iface: str,
    ip_cidr: str,
    gateway: str = "",
    dns: str = "",
) -> Tuple[bool, str]:
    rc, msg = _run_nmcli(["ip", "-4", "addr", "flush", "dev", iface])
    if rc != 0:
        return False, msg or f"ip addr flush failed ({rc})"
    rc, msg = _run_nmcli(["ip", "addr", "add", ip_cidr, "dev", iface])
    if rc != 0:
        return False, msg or f"ip addr add failed ({rc})"
    _run_nmcli(["ip", "link", "set", "dev", iface, "up"])
    if gateway:
        rc_gw, msg_gw = _run_nmcli(["ip", "route", "replace", "default", "via", gateway, "dev", iface])
        if rc_gw != 0:
            return False, msg_gw or f"ip route replace failed ({rc_gw})"
    if dns:
        _run_nmcli(["resolvectl", "dns", iface, dns], timeout=3.0)
    return True, f"Static {ip_cidr} (iproute2)"


def _revert_dhcp_iproute2(iface: str) -> Tuple[bool, str]:
    _run_nmcli(["ip", "-4", "addr", "flush", "dev", iface])
    _run_nmcli(["ip", "link", "set", "dev", iface, "up"])
    for cmd in (["dhclient", "-1", iface], ["dhcpcd", "-n", iface]):
        rc, msg = _run_nmcli(cmd, timeout=10.0)
        if rc == 0:
            return True, "DHCP (iproute2)"
        if rc != 127:
            return False, msg or f"{cmd[0]} failed ({rc})"
    return True, "DHCP flushed (reconnect cable or restart networking)"


class StaticIpv4Manager:
    """Manages temporary non-persistent Static IPv4 overrides on the active wired NIC."""

    def __init__(self, on_change: Optional[Callable[[], None]] = None) -> None:
        self._on_change = on_change or (lambda: None)
        self.state = StaticIpState()
        self.last_dora_ms: Optional[float] = None

    def snapshot(self) -> StaticIpState:
        return self.state.model_copy(deep=True)

    def apply_static(
        self,
        iface: str,
        ip_cidr: str,
        gateway: str = "",
        dns: str = "",
        demo_mode: bool = False,
    ) -> StaticIpState:
        clean_if = validate_wired_iface(iface)
        clean_cidr, clean_gw, clean_dns = validate_static_ipv4(ip_cidr, gateway, dns)

        if demo_mode or os.name == "nt":
            self.state = StaticIpState(
                iface=clean_if,
                mode="static",
                ip_cidr=clean_cidr,
                gateway=clean_gw,
                dns=clean_dns,
                status=f"Static {clean_cidr} (Demo)" if demo_mode else f"Static {clean_cidr}",
                error="",
            )
            self._on_change()
            return self.snapshot()

        cmd = [
            "nmcli",
            "dev",
            "modify",
            clean_if,
            "ipv4.method",
            "manual",
            "ipv4.addresses",
            clean_cidr,
            "ipv4.gateway",
            clean_gw,
            "ipv4.dns",
            clean_dns,
        ]
        rc, msg = _run_nmcli(cmd)
        status_txt = f"Static {clean_cidr}"
        if rc != 0:
            if _is_nm_unmanaged_error(msg):
                ok_fb, msg_fb = _apply_static_iproute2(clean_if, clean_cidr, clean_gw, clean_dns)
                if ok_fb:
                    status_txt = msg_fb
                else:
                    self.state = self.state.model_copy(
                        update={
                            "iface": clean_if,
                            "error": msg_fb or msg or f"Static apply failed ({rc})",
                            "status": "Static Apply Failed",
                        }
                    )
                    self._on_change()
                    raise RuntimeError(self.state.error)
            else:
                self.state = self.state.model_copy(
                    update={
                        "iface": clean_if,
                        "error": msg or f"nmcli modify failed ({rc})",
                        "status": "Static Apply Failed",
                    }
                )
                self._on_change()
                raise RuntimeError(self.state.error)

        self.state = StaticIpState(
            iface=clean_if,
            mode="static",
            ip_cidr=clean_cidr,
            gateway=clean_gw,
            dns=clean_dns,
            status=status_txt,
            error="",
        )
        self._on_change()
        return self.snapshot()

    def revert_dhcp(self, iface: str, demo_mode: bool = False) -> StaticIpState:
        clean_if = validate_wired_iface(iface)

        if demo_mode or os.name == "nt":
            self.state = StaticIpState(
                iface=clean_if,
                mode="dhcp",
                ip_cidr="",
                gateway="",
                dns="",
                status="DHCP (Auto)",
                error="",
            )
            self._on_change()
            return self.snapshot()

        rc, msg = _run_nmcli(
            [
                "nmcli",
                "dev",
                "modify",
                clean_if,
                "ipv4.method",
                "auto",
                "ipv4.addresses",
                "",
                "ipv4.gateway",
                "",
                "ipv4.dns",
                "",
            ]
        )
        if rc == 0:
            _run_nmcli(["nmcli", "dev", "reapply", clean_if], timeout=6.0)
            status_txt = "DHCP (Auto)"
        elif _is_nm_unmanaged_error(msg):
            ok_fb, msg_fb = _revert_dhcp_iproute2(clean_if)
            if not ok_fb:
                self.state = self.state.model_copy(
                    update={"iface": clean_if, "error": msg_fb or msg or f"DHCP revert failed ({rc})"}
                )
                self._on_change()
                raise RuntimeError(self.state.error)
            status_txt = msg_fb
        else:
            self.state = self.state.model_copy(
                update={"iface": clean_if, "error": msg or f"DHCP revert failed ({rc})"}
            )
            self._on_change()
            raise RuntimeError(self.state.error)

        self.state = StaticIpState(
            iface=clean_if,
            mode="dhcp",
            ip_cidr="",
            gateway="",
            dns="",
            status=status_txt,
            error="",
        )
        self._on_change()
        return self.snapshot()

    def renew_dhcp(self, iface: str, demo_mode: bool = False) -> Tuple[StaticIpState, float]:
        """Trigger a DHCP lease renewal on `iface` and measure DORA turnaround in ms."""
        clean_if = validate_wired_iface(iface)
        if demo_mode or os.name == "nt":
            dora_ms = 142.4
            self.last_dora_ms = dora_ms
            self.state = StaticIpState(
                iface=clean_if,
                mode="dhcp",
                ip_cidr="",
                gateway="",
                dns="",
                status=f"DHCP Renewed ({dora_ms} ms)",
                error="",
            )
            self._on_change()
            return self.snapshot(), dora_ms

        t0 = time.perf_counter()
        rc, msg = _run_nmcli(["nmcli", "dev", "reapply", clean_if], timeout=10.0)
        if rc != 0 and _is_nm_unmanaged_error(msg):
            ok_fb, msg_fb = _revert_dhcp_iproute2(clean_if)
            if not ok_fb:
                self.state = self.state.model_copy(
                    update={"iface": clean_if, "error": msg_fb or msg or f"DHCP renew failed ({rc})"}
                )
                self._on_change()
                raise RuntimeError(self.state.error)
        elif rc != 0:
            self.state = self.state.model_copy(
                update={"iface": clean_if, "error": msg or f"DHCP renew failed ({rc})"}
            )
            self._on_change()
            raise RuntimeError(self.state.error)

        dora_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        self.last_dora_ms = dora_ms
        self.state = StaticIpState(
            iface=clean_if,
            mode="dhcp",
            ip_cidr="",
            gateway="",
            dns="",
            status=f"DHCP Renewed ({dora_ms} ms)",
            error="",
        )
        self._on_change()
        return self.snapshot(), dora_ms

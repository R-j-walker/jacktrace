import asyncio
import json
import logging
import mimetypes
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Set
from weakref import WeakKeyDictionary

from fastapi import FastAPI, Request, WebSocket
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")

from .audit import DATA_DIR, AuditStore, evaluate_baseline_diff  # noqa: E402
from .auth import LanAuthManager, apply_security_headers, enforce_request_body_limit  # noqa: E402
from .autotest import evaluate_autotest  # noqa: E402
from .blinker import PortLedBlinker  # noqa: E402
from .burnin import BurnInMonitor  # noqa: E402
from .config import settings  # noqa: E402
from .demo_data import build_demo_snapshot, build_demo_tdr  # noqa: E402
from .deps import register_runtime  # noqa: E402
from .diagnostics import DiagnosticsManager  # noqa: E402
from .dot1x import Dot1xTestManager  # noqa: E402
from .models import (  # noqa: E402
    DhcpOfferInfo, L3Connectivity, LinkTelemetry, NetworkHardwareState,
    PassiveExposureState, PentestState, PoeTelemetry, SecurityReportState,
    SerialConsoleState, StressTestResult, SubnetScanState, SwitchNeighbor,
    SyncState, TdrReportState, TesterSnapshot, VlanAndNacTelemetry,
    WifiClientState, WifiSurveyState,
)
from .net_config import StaticIpv4Manager  # noqa: E402
from .nic_tap import NicTapManager  # noqa: E402
from .pentest_mode import PentestModeManager  # noqa: E402
from .pentest_nac import MacSpoofManager  # noqa: E402
from .floorplan import FloorplanManager  # noqa: E402
from .pentest_recon import PentestReconManager  # noqa: E402
from .pentest_wifi import WifiAuditManager  # noqa: E402
from .printer import BluetoothPrinterManager  # noqa: E402
from .probes import probe_l3_connectivity, query_switch_and_vlans, read_link_telemetry  # noqa: E402
from .routers import all_routers  # noqa: E402
from .routers.core import build_mobile_summary  # noqa: E402
from .scanner import sweep_subnet  # noqa: E402
from .schemas import *  # noqa: F403, E402
from .security import evaluate_security_posture, probe_dhcp_servers_sync  # noqa: E402
from .serial_console import SerialConsoleManager  # noqa: E402
from .service_discovery import ServiceDiscoveryManager  # noqa: E402
from .sla_probe import SlaProbeManager  # noqa: E402
from .sniffer import PassiveL2Sniffer  # noqa: E402
from .snmp_client import SnmpSwitchManager  # noqa: E402
from .staging import BenchStagingManager  # noqa: E402
from .sync_client import SyncManager  # noqa: E402
from .system_ctrl import apply_wired_ui_firewall, read_dsi_flipped, read_system_health  # noqa: E402
from .tailcat_mgr import TailcatManager  # noqa: E402
from .tdr import load_tdr_calibration, run_hardware_tdr_sync, save_tdr_calibration, synthesize_wiremap_verdict  # noqa: E402
from .updater import UpdateManager  # noqa: E402
from .version import APP_VERSION  # noqa: E402
from .vlan_probe import VlanTrunkProber  # noqa: E402
from .voip_qos import VoipQosManager  # noqa: E402
from .wifi_client import WifiClientManager  # noqa: E402
from .wifi_survey import WifiSurveyManager  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
logger = logging.getLogger("jacktrace")


class TesterRuntime:
    __test__ = False

    def __init__(self) -> None:
        self.iface: str = settings.iface
        self.wifi_iface: str = settings.wifi_iface
        self.demo_mode: bool = settings.demo_mode
        self.demo_scenario: str = "healthy_1g"
        self.port_session_id: int = 1
        self._prev_carrier: bool = False
        self._link_up_started: float = time.monotonic()
        self._autotest_duration: float = 0.0
        self._last_l3_probe_ts: float = 0.0
        self._cached_l3: L3Connectivity = L3Connectivity()

        # Phase 2 + Phase 3 state
        self.stress_state: StressTestResult = StressTestResult()
        self.tdr_cable_type, self.tdr_nvp_pct = load_tdr_calibration()
        self.tdr_state: TdrReportState = TdrReportState(
            cable_type=self.tdr_cable_type,
            nvp_pct=self.tdr_nvp_pct,
        )
        self._tdr_grace_until: float = 0.0
        self._phy_err_iface: str = self.iface
        self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
        self._phy_err_settle_until: float = time.monotonic() + 3.5
        self._phy_crc_baseline: Optional[int] = None
        self.static_ip_mgr = StaticIpv4Manager(on_change=self.trigger_push)
        self.dot1x_mgr = Dot1xTestManager(on_change=self.trigger_push)
        self.screen_flipped: bool = read_dsi_flipped() if os.name != "nt" else False
        self._orientation_reboot_required: bool = False
        self.wired_ui_allowed: bool = os.getenv("NETTESTER_ALLOW_WIRED_UI", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        self.scan_state: SubnetScanState = SubnetScanState()
        self.dhcp_offers: List[DhcpOfferInfo] = []
        self._dhcp_probing: bool = False
        self._auto_scanned_session: int = 0
        self.audit_store = AuditStore()

        # Milestone 1 state
        self.autotest_profile: str = "standard"
        self.autotest_auto_log: bool = False
        self._auto_logged_session: int = 0

        self.clients: Set[WebSocket] = set()
        self.mobile_clients: Set[WebSocket] = set()
        self._push_event = asyncio.Event()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._snapshot_locks: WeakKeyDictionary = WeakKeyDictionary()
        self.auth_mgr = LanAuthManager()
        self.diag = DiagnosticsManager(on_change=self.trigger_push)
        self.burnin = BurnInMonitor(on_change=self.trigger_push)
        self.service_mgr = ServiceDiscoveryManager(on_change=self.trigger_push)
        self.wifi_mgr = WifiSurveyManager(iface=self.wifi_iface, on_change=self.trigger_push)
        self.wifi_client = WifiClientManager(iface=self.wifi_iface, on_change=self.trigger_push)
        self._last_wcli_poll_ts: float = 0.0
        self.vlan_prober = VlanTrunkProber(on_change=self.trigger_push)
        self.snmp_mgr = SnmpSwitchManager(on_change=self.trigger_push)
        self.sync_mgr = SyncManager(on_change=self.trigger_push)
        self.printer_mgr = BluetoothPrinterManager(on_change=self.trigger_push)
        self.nic_tap = NicTapManager(on_change=self.trigger_push)
        self.pentest_mgr = PentestModeManager(on_change=self.trigger_push)
        self.tailcat_mgr = TailcatManager(web_port=settings.port, on_change=self.trigger_push)
        self.recon_mgr = PentestReconManager(on_change=self.trigger_push)
        self.mac_mgr = MacSpoofManager(on_change=self.trigger_push)
        self.wifi_audit_mgr = WifiAuditManager(on_change=self.trigger_push)
        self.serial_mgr = SerialConsoleManager(on_change=self.trigger_push)
        self.sla_mgr = SlaProbeManager(on_change=self.trigger_push)
        self.voip_mgr = VoipQosManager(on_change=self.trigger_push)
        self.floorplan_mgr = FloorplanManager(on_change=self.trigger_push)
        self.staging_mgr = BenchStagingManager(on_change=self.trigger_push)
        self.update_mgr = UpdateManager(BASE_DIR, DATA_DIR, on_change=self.trigger_push, current_version=APP_VERSION)
        self._last_nic_poll_ts: float = 0.0
        self._cached_hw_nics: NetworkHardwareState = self.nic_tap.build_state(
            self.iface, demo_mode=self.demo_mode
        )
        self._last_sync_poll_ts: float = 0.0
        self._cached_sync: SyncState = self.sync_mgr.snapshot()
        self._last_serial_poll_ts: float = 0.0
        self._cached_serial: SerialConsoleState = SerialConsoleState()
        self._last_broadcast_sig: Optional[str] = None
        self._last_broadcast_ts: float = 0.0
        self._last_broadcast_clients: frozenset = frozenset()
        self._last_mobile_sig: Optional[str] = None
        self._last_mobile_ts: float = 0.0
        self._last_mobile_clients: frozenset = frozenset()
        self._cached_snap_json_id: int = 0
        self._cached_snap_json_str: str = ""

        self.sniffer = PassiveL2Sniffer(self.iface)
        self.blinker = PortLedBlinker(iface=self.iface, default_timeout_sec=settings.blink_timeout_sec, on_change=self.trigger_push)
        audit_init = self.audit_store.build_portal_state(
            port=settings.port, eth_ip="—", pcap_dict=self.sniffer.pcap_status(),
            wifi_iface=self.wifi_iface, portal_token=self.auth_mgr.portal_token,
        )
        sys_init = read_system_health(
            self.screen_flipped, self._orientation_reboot_required,
            wifi_iface=self.wifi_iface, active_iface=self.iface, demo_mode=self.demo_mode,
        )
        sys_init.wired_ui_allowed = self.wired_ui_allowed
        if not self.demo_mode and not sys_init.capabilities.supports_tdr:
            self.tdr_state = TdrReportState(
                running=False, supported=False, method="Software Link/PHY",
                cable_type=self.tdr_cable_type, nvp_pct=self.tdr_nvp_pct, overall_verdict="NOT_RUN",
                summary=f"Hardware TDR not supported on {self.iface} — use Wiremap & 20-Pkt Stress",
            )
        self.latest_snapshot: TesterSnapshot = build_demo_snapshot(
            self.demo_scenario, self.blinker.state(), self.stress_state, audit_init, sys_init, None,
            self.port_session_id, self.autotest_profile, self.autotest_auto_log, self.diag.snapshot(),
            self.wifi_mgr.snapshot(demo_mode=self.demo_mode), self.vlan_prober.snapshot(),
            self.snmp_mgr.snapshot(), self.sync_mgr.snapshot(), self.printer_mgr.snapshot(),
            self._cached_hw_nics, self.wifi_client.snapshot(demo_mode=self.demo_mode),
            self.static_ip_mgr.snapshot(), self.dot1x_mgr.snapshot(),
        )
        self.latest_snapshot.pentest = self.build_pentest_state(
            self.latest_snapshot.link.mac_address, self.latest_snapshot.security.forensics.exposure, self.latest_snapshot.wifi,
        )
        self.latest_snapshot.tailcat = self.tailcat_mgr.snapshot(demo_mode=self.demo_mode)
        self._cached_serial = self.serial_mgr.snapshot(demo_mode=self.demo_mode, refresh_ports=True)
        self.latest_snapshot.serial = self._cached_serial
        self.latest_snapshot.burnin = self.burnin.snapshot()
        self.latest_snapshot.services = self.service_mgr.snapshot(
            demo_mode=self.demo_mode, demo_scenario=self.demo_scenario
        )
        self.latest_snapshot.diagnostics.iperf.discovered_servers = self.service_mgr.iperf_servers(
            demo_mode=self.demo_mode, demo_scenario=self.demo_scenario
        )
        self.latest_snapshot.baseline_diff = evaluate_baseline_diff(
            self.latest_snapshot, audit_init.baseline
        )
        self.latest_snapshot.update = self.update_mgr.snapshot(self.demo_mode, sys_init.overlayfs_active)
        self._attach_pro_state(self.latest_snapshot, audit_init.job_name)

    def _attach_pro_state(self, snap: TesterSnapshot, job_name: str) -> None:
        snap.sla = self.sla_mgr.snapshot()
        snap.voip = self.voip_mgr.snapshot()
        snap.floorplan = self.floorplan_mgr.snapshot(job_name)
        snap.staging = self.staging_mgr.snapshot()

    def build_pentest_state(
        self,
        link_mac: str = "—",
        exposure: Optional[PassiveExposureState] = None,
        wifi_state: Optional[WifiSurveyState] = None,
    ) -> PentestState:
        active_if = "br0" if self.nic_tap.tap.active else self.iface
        passive_hits = (
            (exposure.llmnr_count + exposure.nbns_count + exposure.wpad_count)
            if exposure is not None
            else 0
        )
        cleartext_alerts = len(exposure.cleartext_alerts) if exposure is not None else 0
        recon_st = self.recon_mgr.snapshot(demo_mode=self.demo_mode)
        mac_st = self.mac_mgr.snapshot(self.iface, link_mac or "—")
        wifi_audit_st = self.wifi_audit_mgr.evaluate(
            wifi_state if wifi_state is not None else self.wifi_mgr.snapshot(demo_mode=self.demo_mode)
        )
        eff_mac = mac_st.current_mac if mac_st.spoofed else (link_mac or "—")
        high_recon = sum(1 for f in recon_st.findings if f.severity in ("CRITICAL", "HIGH", "WARN"))
        recon_cnt = high_recon if high_recon > 0 else len(recon_st.findings)
        return self.pentest_mgr.snapshot(
            active_iface=active_if,
            active_mac=eff_mac,
            demo_mode=self.demo_mode,
            passive_hits=passive_hits,
            cleartext_alerts=cleartext_alerts,
            mac_spoofed=mac_st.spoofed,
            recon_findings=recon_cnt,
            recon=recon_st,
            mac_spoof=mac_st,
            wifi_audit=wifi_audit_st,
            primary_wifi_iface=self.wifi_iface,
        )

    def trigger_push(self) -> None:
        self._last_sync_poll_ts = 0.0
        self._last_serial_poll_ts = 0.0
        loop = self._loop
        if loop is not None and not loop.is_closed():
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is not loop:
                try:
                    loop.call_soon_threadsafe(self._push_event.set)
                    return
                except RuntimeError:
                    pass
        self._push_event.set()

    def active_tailcat_web_pid(self) -> Optional[int]:
        if self.demo_mode:
            return None
        tc_state = self.tailcat_mgr.state
        proc = self.tailcat_mgr._tailcat_proc
        if tc_state.running and tc_state.mode == "web_ui" and proc is not None and proc.returncode is None:
            return proc.pid
        return None

    def is_ws_authorized(self, ws: WebSocket, portal: bool = False) -> bool:
        tc_pid = self.active_tailcat_web_pid()
        web_port = self.tailcat_mgr.web_port
        if portal:
            return self.auth_mgr.is_portal_ws_authorized(ws, tailcat_pid=tc_pid, web_port=web_port)
        return self.auth_mgr.is_ws_authorized(ws, tailcat_pid=tc_pid, web_port=web_port)

    def reset_phy_error_counters(self) -> None:
        self._phy_err_iface = self.iface
        self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
        self._phy_crc_baseline = self.latest_snapshot.link.rx_crc_errors
        self._phy_err_settle_until = time.monotonic() + 0.5
        self._push_event.set()

    async def _get_wifi_client(self, force: bool = False) -> WifiClientState:
        if self.demo_mode:
            return self.wifi_client.snapshot(demo_mode=True)
        now_m = time.monotonic()
        if (force or (now_m - self._last_wcli_poll_ts) >= 10.0) and not self.wifi_client.state.busy:
            self._last_wcli_poll_ts = now_m
            return await self.wifi_client.refresh_status(demo_mode=False, rescan=False)
        return self.wifi_client.snapshot(demo_mode=False)

    async def _get_hw_nics(self, force: bool = False) -> NetworkHardwareState:
        now_m = time.monotonic()
        if force or self.demo_mode or (now_m - self._last_nic_poll_ts) >= 5.0:
            self._cached_hw_nics = await asyncio.to_thread(
                self.nic_tap.build_state, self.iface, self.demo_mode
            )
            self._last_nic_poll_ts = now_m
        return self._cached_hw_nics

    async def _get_sync_state(self, force: bool = False) -> SyncState:
        now_m = time.monotonic()
        if force or self.demo_mode or (now_m - self._last_sync_poll_ts) >= 5.0:
            self._cached_sync = await asyncio.to_thread(self.sync_mgr.snapshot)
            self._last_sync_poll_ts = now_m
        return self._cached_sync

    async def _get_serial_state(self, force: bool = False) -> SerialConsoleState:
        now_m = time.monotonic()
        if force or self.demo_mode or (now_m - self._last_serial_poll_ts) >= 4.0:
            self._cached_serial = await asyncio.to_thread(
                self.serial_mgr.snapshot, demo_mode=self.demo_mode, include_output=False
            )
            self._last_serial_poll_ts = now_m
        return self._cached_serial

    def _get_snapshot_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._snapshot_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._snapshot_locks[loop] = lock
        return lock

    async def collect_snapshot(
        self, force_l3: bool = False, force_nics: bool = False, force_wcli: bool = False
    ) -> TesterSnapshot:
        async with self._get_snapshot_lock():
            return await self._collect_snapshot_locked(
                force_l3=force_l3,
                force_nics=force_nics,
                force_wcli=force_wcli,
            )

    async def _collect_snapshot_locked(
        self, force_l3: bool = False, force_nics: bool = False, force_wcli: bool = False
    ) -> TesterSnapshot:
        pcap_info = self.sniffer.pcap_status()
        eth_ip_hint = self._cached_l3.ipv4_address if not self.demo_mode else "172.24.10.84"
        audit_state, sys_state, sync_state, hw_nics, wcli_state, serial_state = await asyncio.gather(
            asyncio.to_thread(
                self.audit_store.build_portal_state,
                settings.port,
                eth_ip_hint,
                pcap_info,
                self.wifi_iface,
                self.auth_mgr.portal_token,
            ),
            asyncio.to_thread(
                read_system_health,
                self.screen_flipped,
                self._orientation_reboot_required,
                self.wifi_iface,
                self.iface,
                self.demo_mode,
            ),
            self._get_sync_state(force=self.demo_mode),
            self._get_hw_nics(force=force_nics),
            self._get_wifi_client(force=force_wcli),
            self._get_serial_state(force=self.demo_mode),
        )
        sys_state.wired_ui_allowed = self.wired_ui_allowed
        if (
            not self.demo_mode
            and not sys_state.capabilities.supports_tdr
            and self.tdr_state.overall_verdict == "NOT_RUN"
            and not self.tdr_state.running
        ):
            self.tdr_state = TdrReportState(
                running=False,
                supported=False,
                method="Software Link/PHY",
                cable_type=self.tdr_cable_type,
                nvp_pct=self.tdr_nvp_pct,
                overall_verdict="NOT_RUN",
                summary=f"Hardware TDR not supported on {self.iface} — use Wiremap & 20-Pkt Stress",
            )
        wifi_state = self.wifi_mgr.snapshot(demo_mode=self.demo_mode)
        vp_state = self.vlan_prober.snapshot()
        snmp_state = self.snmp_mgr.snapshot()
        printer_state = self.printer_mgr.snapshot()
        burnin_state = self.burnin.snapshot()
        services_state = self.service_mgr.snapshot(
            demo_mode=self.demo_mode, demo_scenario=self.demo_scenario
        )
        discovered_iperf = [s for s in services_state.services if s.category == "iperf3"]

        if self.demo_mode:
            snap = build_demo_snapshot(
                self.demo_scenario, self.blinker.state(), self.stress_state, audit_state, sys_state,
                self.tdr_state if self.tdr_state.running else None, self.port_session_id,
                self.autotest_profile, self.autotest_auto_log,
                self.diag.snapshot(bind_ip=eth_ip_hint, discovered_iperf=discovered_iperf),
                wifi_state, vp_state, snmp_state, sync_state, printer_state, hw_nics, wcli_state,
                self.static_ip_mgr.snapshot(), self.dot1x_mgr.snapshot(),
            )
            snap.tdr.cable_type = self.tdr_cable_type
            snap.tdr.nvp_pct = self.tdr_nvp_pct
            if self.static_ip_mgr.last_dora_ms is not None and snap.link.carrier_up:
                snap.l3.dhcp_dora_ms = self.static_ip_mgr.last_dora_ms
            snap.diagnostics.iperf.server_bind_ip = snap.l3.ipv4_address
            snap.pentest = self.build_pentest_state(
                snap.link.mac_address,
                snap.security.forensics.exposure,
                snap.wifi,
            )
            snap.tailcat = self.tailcat_mgr.snapshot(demo_mode=True)
            snap.serial = serial_state
            snap.burnin = burnin_state
            snap.services = services_state
            snap.update = self.update_mgr.snapshot(True, sys_state.overlayfs_active)
            self._attach_pro_state(snap, audit_state.job_name)
            snap.baseline_diff = evaluate_baseline_diff(snap, audit_state.baseline)
            self.latest_snapshot = snap
            return snap

        # While actively blinking eth0 OR pulsing TDR, freeze link/L3 state churn
        if self.blinker.state().active or self.tdr_state.running:
            self._phy_err_settle_until = time.monotonic() + 4.0
            frozen = self.latest_snapshot.model_copy(
                update={
                    "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                    "blink": self.blinker.state(),
                    "stress": self.stress_state,
                    "tdr": self.tdr_state,
                    "system": sys_state,
                    "audit": audit_state,
                    "diagnostics": self.diag.snapshot(
                        bind_ip=self._cached_l3.ipv4_address,
                        discovered_iperf=discovered_iperf,
                    ),
                    "wifi": wifi_state,
                    "vlan_probe": vp_state,
                    "snmp": snmp_state,
                    "sync": sync_state,
                    "printer": printer_state,
                    "hw_nics": hw_nics,
                    "wifi_client": wcli_state,
                    "static_ip": self.static_ip_mgr.snapshot(),
                    "dot1x": self.dot1x_mgr.snapshot(),
                    "pentest": self.build_pentest_state(
                        self.latest_snapshot.link.mac_address,
                        self.latest_snapshot.security.forensics.exposure,
                        wifi_state,
                    ),
                    "tailcat": self.tailcat_mgr.snapshot(demo_mode=False),
                    "serial": serial_state,
                    "burnin": burnin_state,
                    "services": services_state,
                    "update": self.update_mgr.snapshot(False, sys_state.overlayfs_active),
                }
            )
            self._attach_pro_state(frozen, audit_state.job_name)
            frozen.baseline_diff = evaluate_baseline_diff(frozen, audit_state.baseline)
            self.latest_snapshot = frozen
            return frozen

        link: LinkTelemetry = await asyncio.to_thread(read_link_telemetry, self.iface)
        now_m = time.monotonic()
        in_tdr_grace = now_m < self._tdr_grace_until

        if self.iface != self._phy_err_iface:
            self._phy_err_iface = self.iface
            self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
            self._phy_crc_baseline = link.rx_crc_errors
            self._phy_err_settle_until = now_m + 3.5

        # Detect fresh cable plug-in (ignoring brief carrier dip caused by manual TDR pulse)
        if not in_tdr_grace:
            if link.carrier_up and not self._prev_carrier:
                self.port_session_id += 1
                self._link_up_started = now_m
                self._autotest_duration = 0.0
                self.sniffer.reset_session()
                self.stress_state = StressTestResult()
                self.tdr_state = TdrReportState(
                    cable_type=self.tdr_cable_type,
                    nvp_pct=self.tdr_nvp_pct,
                )
                self.scan_state = SubnetScanState()
                self.dhcp_offers = []
                self.diag.reset_for_link_change(self.iface)
                self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
                self._phy_crc_baseline = link.rx_crc_errors
                self._phy_err_settle_until = now_m + 3.5
                force_l3 = True
            elif not link.carrier_up and self._prev_carrier:
                self._cached_l3 = L3Connectivity(dhcp_status="Link Down")
                self._autotest_duration = 0.0
                self.diag.reset_for_link_change(self.iface)
                self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
                self._phy_crc_baseline = None

            self._prev_carrier = link.carrier_up

        # Accumulate read-to-clear PHY error registers once post-plugin settle window finishes
        in_phy_settle = in_tdr_grace or (now_m < self._phy_err_settle_until)
        if link.carrier_up:
            if in_phy_settle or self._phy_crc_baseline is None:
                # Flush startup contact-bounce / link-training transients without accumulating
                self._phy_crc_baseline = link.rx_crc_errors
            else:
                self._phy_err_totals["idle"] += link.phy_wiring.idle_errors
                self._phy_err_totals["rerr"] += link.phy_wiring.rx_symbol_errors
                self._phy_err_totals["fcs"] += link.phy_wiring.false_carrier_errors
                self._phy_err_totals["loc_nok"] += link.phy_wiring.local_rx_not_ok_count
                self._phy_err_totals["rem_nok"] += link.phy_wiring.remote_rx_not_ok_count
        link.phy_wiring.idle_errors = self._phy_err_totals["idle"]
        link.phy_wiring.rx_symbol_errors = self._phy_err_totals["rerr"]
        link.phy_wiring.false_carrier_errors = self._phy_err_totals["fcs"]
        link.phy_wiring.local_rx_not_ok_count = self._phy_err_totals["loc_nok"]
        link.phy_wiring.remote_rx_not_ok_count = self._phy_err_totals["rem_nok"]
        session_crc = (
            max(0, link.rx_crc_errors - (self._phy_crc_baseline or 0))
            if link.carrier_up
            else 0
        )
        wm_verdict, wm_summary = synthesize_wiremap_verdict(
            link, self.tdr_state, session_crc_errors=session_crc
        )
        link.phy_wiring.verdict = wm_verdict
        link.phy_wiring.summary = wm_summary

        if not link.carrier_up:
            sw_down = SwitchNeighbor()
            vlan_down = VlanAndNacTelemetry(nac_status="N/A (Link Down)")
            l3_down = L3Connectivity(dhcp_status="Link Down")
            sec_down = SecurityReportState(score=0, grade="—", summary="Link Down")
            autotest_down = evaluate_autotest(
                link,
                sw_down,
                vlan_down,
                l3_down,
                self.tdr_state,
                sec_down,
                profile=self.autotest_profile,
                auto_log=self.autotest_auto_log,
                duration_s=0.0,
                poe=PoeTelemetry(),
                job_profile=audit_state.profile,
            )
            snap = TesterSnapshot(
                timestamp=datetime.now(timezone.utc).strftime("%H:%M:%S"),
                mode="live",
                demo_scenario=self.demo_scenario,
                autotest_verdict="NO_LINK",
                autotest_duration_s=0.0,
                port_session_id=self.port_session_id,
                link=link,
                poe=PoeTelemetry(),
                switch=sw_down,
                vlan=vlan_down,
                l3=l3_down,
                blink=self.blinker.state(),
                stress=self.stress_state,
                tdr=self.tdr_state,
                system=sys_state,
                scan=self.scan_state,
                security=sec_down,
                audit=audit_state,
                autotest=autotest_down,
                diagnostics=self.diag.snapshot(bind_ip="—", discovered_iperf=discovered_iperf),
                wifi=wifi_state,
                vlan_probe=vp_state,
                snmp=snmp_state,
                sync=sync_state,
                printer=printer_state,
                hw_nics=hw_nics,
                wifi_client=wcli_state,
                static_ip=self.static_ip_mgr.snapshot(),
                dot1x=self.dot1x_mgr.snapshot(),
                pentest=self.build_pentest_state(link.mac_address, sec_down.forensics.exposure, wifi_state),
                tailcat=self.tailcat_mgr.snapshot(demo_mode=False),
                serial=serial_state,
                burnin=burnin_state,
                services=services_state,
                update=self.update_mgr.snapshot(False, sys_state.overlayfs_active),
            )
            self._attach_pro_state(snap, audit_state.job_name)
            snap.baseline_diff = evaluate_baseline_diff(snap, audit_state.baseline)
            self.latest_snapshot = snap
            return snap

        sniffer_data = self.sniffer.snapshot()
        l3_interval = 4.0 if self._cached_l3.ipv4_address in ("—", "") else 6.0
        l3_due = force_l3 or (now_m - self._last_l3_probe_ts) >= l3_interval
        if l3_due:
            (switch_nb, poe_info, vlan_info), self._cached_l3 = await asyncio.gather(
                asyncio.to_thread(query_switch_and_vlans, self.iface, sniffer_data),
                asyncio.to_thread(probe_l3_connectivity, self.iface, link.carrier_up),
            )
            self._last_l3_probe_ts = now_m
        else:
            switch_nb, poe_info, vlan_info = await asyncio.to_thread(
                query_switch_and_vlans, self.iface, sniffer_data
            )

        probed_live_vlans = [
            e.vlan_id for e in vp_state.results if e.status == "LIVE_DHCP"
        ]
        if probed_live_vlans:
            vlan_info.tagged_vlans = sorted(set(vlan_info.tagged_vlans) | set(probed_live_vlans))

        if (
            self.static_ip_mgr.state.mode == "static"
            and self.static_ip_mgr.state.iface == self.iface
            and link.carrier_up
            and self._cached_l3.ipv4_address not in ("—", "")
        ):
            self._cached_l3.dhcp_status = f"Static ({self.static_ip_mgr.state.ip_cidr})"

        if self.static_ip_mgr.last_dora_ms is not None and link.carrier_up:
            self._cached_l3.dhcp_dora_ms = self.static_ip_mgr.last_dora_ms
        elif (
            self._cached_l3.dhcp_dora_ms is None
            and link.carrier_up
            and sniffer_data.get("passive_dora_ms") is not None
        ):
            self._cached_l3.dhcp_dora_ms = sniffer_data["passive_dora_ms"]

        if (
            self._auto_scanned_session != self.port_session_id
            and self._cached_l3.ipv4_address not in ("—", "")
            and not self._cached_l3.ipv4_address.startswith("169.254.")
        ):
            self._auto_scanned_session = self.port_session_id
            asyncio.create_task(self.run_subnet_scan())
            asyncio.create_task(self.run_dhcp_security_probe())

        if self._autotest_duration == 0.0 and (
            switch_nb.detected or self._cached_l3.ipv4_address not in ("—", "")
        ):
            self._autotest_duration = round(now_m - self._link_up_started, 1)

        sec_state = evaluate_security_posture(
            self.dhcp_offers,
            sniffer_data,
            vlan_info,
            self._cached_l3,
            self.scan_state,
        )
        sec_state.probing = self._dhcp_probing

        autotest = evaluate_autotest(
            link,
            switch_nb,
            vlan_info,
            self._cached_l3,
            self.tdr_state,
            sec_state,
            profile=self.autotest_profile,
            auto_log=self.autotest_auto_log,
            duration_s=self._autotest_duration,
            poe=poe_info,
            job_profile=audit_state.profile,
        )

        snap = TesterSnapshot(
            timestamp=datetime.now(timezone.utc).strftime("%H:%M:%S"),
            mode="live",
            demo_scenario=self.demo_scenario,
            autotest_verdict=autotest.verdict,
            autotest_duration_s=self._autotest_duration,
            port_session_id=self.port_session_id,
            link=link,
            poe=poe_info,
            switch=switch_nb,
            vlan=vlan_info,
            l3=self._cached_l3,
            blink=self.blinker.state(),
            stress=self.stress_state,
            tdr=self.tdr_state,
            system=sys_state,
            scan=self.scan_state,
            security=sec_state,
            audit=audit_state,
            autotest=autotest,
            diagnostics=self.diag.snapshot(
                bind_ip=self._cached_l3.ipv4_address,
                discovered_iperf=discovered_iperf,
                iface=self.iface,
                speed_mbps=link.speed_mbps,
            ),
            wifi=wifi_state,
            vlan_probe=vp_state,
            snmp=snmp_state,
            sync=sync_state,
            printer=printer_state,
            hw_nics=hw_nics,
            wifi_client=wcli_state,
            static_ip=self.static_ip_mgr.snapshot(),
            dot1x=self.dot1x_mgr.snapshot(),
            pentest=self.build_pentest_state(link.mac_address, sec_state.forensics.exposure, wifi_state),
            tailcat=self.tailcat_mgr.snapshot(demo_mode=False),
            serial=serial_state,
            burnin=burnin_state,
            services=services_state,
            update=self.update_mgr.snapshot(False, sys_state.overlayfs_active),
        )
        self._attach_pro_state(snap, audit_state.job_name)
        snap.baseline_diff = evaluate_baseline_diff(snap, audit_state.baseline)

        if (
            self.autotest_auto_log
            and not self.demo_mode
            and self._auto_logged_session != self.port_session_id
            and link.carrier_up
            and autotest.verdict in ("PASS", "WARN")
            and (switch_nb.detected or self._cached_l3.ipv4_address not in ("—", ""))
        ):
            self._auto_logged_session = self.port_session_id
            saved_auto = await asyncio.to_thread(
                self.audit_store.save_snapshot, snap, None, "Auto-logged by AutoTest"
            )
            if self.sync_mgr.auto_sync_on_save:
                queued = await asyncio.to_thread(self.sync_mgr.enqueue_port, saved_auto)
                if queued > 0:
                    asyncio.create_task(self.sync_mgr.flush_queue(self.demo_mode))
            audit_refreshed = await asyncio.to_thread(
                self.audit_store.build_portal_state,
                settings.port,
                self._cached_l3.ipv4_address,
                pcap_info,
                self.wifi_iface,
                self.auth_mgr.portal_token,
            )
            snap.audit = audit_refreshed
            snap.sync = await asyncio.to_thread(self.sync_mgr.snapshot)

        self.latest_snapshot = snap
        return snap

    async def run_tdr_pulse(self) -> None:
        if self.tdr_state.running:
            return
        if self.blinker.state().active:
            await self.blinker.stop(demo_mode=self.demo_mode)

        prev_link_up = self.latest_snapshot.link.carrier_up
        prev_speed = self.latest_snapshot.link.speed_mbps

        self.tdr_state = self.tdr_state.model_copy(
            update={"running": True, "summary": f"Firing Cable TDR pulse on {self.iface}..."}
        )
        self._tdr_grace_until = time.monotonic() + 8.5
        self.trigger_push()

        try:
            if self.demo_mode:
                await asyncio.sleep(0.55)
                self.tdr_state = build_demo_tdr(self.demo_scenario).model_copy(
                    update={"cable_type": self.tdr_cable_type, "nvp_pct": self.tdr_nvp_pct}
                )
            else:
                res = await asyncio.to_thread(
                    run_hardware_tdr_sync,
                    self.iface,
                    None,
                    prev_link_up,
                    prev_speed,
                    self.tdr_nvp_pct,
                    self.tdr_cable_type,
                )
                self.tdr_state = res
                self._tdr_grace_until = time.monotonic() + 5.0
        finally:
            self.tdr_state.running = False
            self._phy_err_totals = {"idle": 0, "rerr": 0, "fcs": 0, "loc_nok": 0, "rem_nok": 0}
            self._phy_err_settle_until = time.monotonic() + 5.0
            self._phy_crc_baseline = None
            self.trigger_push()

    async def run_subnet_scan(self) -> None:
        if self.scan_state.scanning or self.demo_mode:
            return
        cidr = self._cached_l3.subnet_cidr
        if not cidr or "/" not in cidr:
            return
        self.scan_state = self.scan_state.model_copy(update={"scanning": True, "subnet": cidr})
        self.trigger_push()
        try:
            res = await sweep_subnet(
                iface=self.iface,
                subnet_cidr=cidr,
                local_ip=self._cached_l3.ipv4_address,
                local_mac=self.latest_snapshot.link.mac_address,
                gateway_ip=self._cached_l3.gateway_ip,
                switch_ip=self.latest_snapshot.switch.mgmt_ip,
            )
            self.scan_state = res
        finally:
            self.scan_state.scanning = False
            self.trigger_push()

    async def run_dhcp_security_probe(self) -> None:
        if self._dhcp_probing or self.demo_mode:
            return
        self._dhcp_probing = True
        self.trigger_push()
        try:
            offers = await asyncio.to_thread(
                probe_dhcp_servers_sync,
                self.iface,
                self.latest_snapshot.link.mac_address,
                self._cached_l3.gateway_ip,
                2.4,
            )
            if offers:
                self.dhcp_offers = offers
        finally:
            self._dhcp_probing = False
            self.trigger_push()

    async def _broadcast_ws_group(
        self,
        clients_set: Set[WebSocket],
        payload: str,
        last_sig: Optional[str],
        last_ts: float,
        last_clients: frozenset,
        now_m: float,
        force: bool,
    ) -> tuple[Optional[str], float, frozenset]:
        sig = re.sub(r'"timestamp":"[^"]*"', "", payload, count=1)
        snap_clients = frozenset(clients_set)
        if not force and sig == last_sig and snap_clients == last_clients and (now_m - last_ts) < 10.0:
            return last_sig, last_ts, last_clients

        async def _send(ws: WebSocket) -> Optional[WebSocket]:
            try:
                await asyncio.wait_for(ws.send_text(payload), timeout=1.5)
                return None
            except Exception:
                return ws

        res = await asyncio.gather(*(_send(ws) for ws in snap_clients))
        dead = {ws for ws in res if ws is not None}
        if dead:
            clients_set -= dead
        return sig, now_m, frozenset(clients_set)

    async def broadcast(self, snap: TesterSnapshot, force: bool = False) -> None:
        if not self.clients and not self.mobile_clients:
            return
        now_m = time.monotonic()
        if self.clients:
            snap_id = id(snap)
            if snap_id == self._cached_snap_json_id and self._cached_snap_json_str:
                payload = self._cached_snap_json_str
            else:
                payload = snap.model_dump_json()
                self._cached_snap_json_id, self._cached_snap_json_str = snap_id, payload
            self._last_broadcast_sig, self._last_broadcast_ts, self._last_broadcast_clients = (
                await self._broadcast_ws_group(
                    self.clients, payload, self._last_broadcast_sig,
                    self._last_broadcast_ts, self._last_broadcast_clients, now_m, force,
                )
            )
        if self.mobile_clients:
            m_payload = json.dumps(build_mobile_summary(snap))
            self._last_mobile_sig, self._last_mobile_ts, self._last_mobile_clients = (
                await self._broadcast_ws_group(
                    self.mobile_clients, m_payload, self._last_mobile_sig,
                    self._last_mobile_ts, self._last_mobile_clients, now_m, force,
                )
            )


runtime = TesterRuntime()
register_runtime(runtime)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    runtime._loop = asyncio.get_running_loop()
    runtime.serial_mgr.set_event_loop(runtime._loop)
    if not runtime.demo_mode:
        runtime.sniffer.start()
        if os.name != "nt":
            try:
                apply_wired_ui_firewall(runtime.iface, settings.port, runtime.wired_ui_allowed)
            except Exception:
                logger.debug("Wired UI firewall hook skipped on startup")

    stop_flag = asyncio.Event()

    async def poll_worker():
        while not stop_flag.is_set():
            try:
                runtime._push_event.clear()
                snap = await runtime.collect_snapshot()
                await runtime.broadcast(snap)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("poll_worker iteration failed")
                try:
                    await asyncio.sleep(1.0)
                except asyncio.CancelledError:
                    break
            try:
                await asyncio.wait_for(
                    runtime._push_event.wait(), timeout=settings.poll_interval_sec
                )
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break

    async def sync_retry_worker():
        while not stop_flag.is_set():
            try:
                await asyncio.sleep(30.0)
                if not runtime.demo_mode and (await asyncio.to_thread(runtime.sync_mgr.pending_count)) > 0:
                    await runtime.sync_mgr.flush_queue(demo_mode=False)
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    worker_task = asyncio.create_task(poll_worker())
    sync_task = asyncio.create_task(sync_retry_worker())
    update_task = asyncio.create_task(runtime.update_mgr.run_auto_check_loop(stop_flag))
    try:
        yield
    finally:
        stop_flag.set()
        worker_task.cancel()
        sync_task.cancel()
        update_task.cancel()
        await asyncio.gather(worker_task, sync_task, update_task, return_exceptions=True)
        await runtime.blinker.stop(demo_mode=runtime.demo_mode)
        await runtime.dot1x_mgr.stop_test()
        await runtime.recon_mgr.stop()
        await runtime.mac_mgr.restore_mac(demo_mode=runtime.demo_mode, notify=False)
        await runtime.tailcat_mgr.stop(notify=False)
        runtime.pentest_mgr.disable()
        runtime.sniffer.stop()
        runtime.burnin.shutdown()
        runtime.diag.shutdown()
        runtime.wifi_mgr.shutdown()
        runtime.nic_tap.shutdown()
        runtime.serial_mgr.shutdown()
        runtime.sla_mgr.shutdown()
        runtime.voip_mgr.shutdown()
        runtime.staging_mgr.shutdown()
        runtime._loop = None


_ENABLE_API_DOCS = os.getenv("NETTESTER_ENABLE_DOCS", "").strip().lower() in ("1", "true", "yes")
app = FastAPI(
    title="JackTrace Network Tester", version=APP_VERSION, lifespan=lifespan,
    docs_url="/docs" if _ENABLE_API_DOCS else None,
    redoc_url="/redoc" if _ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if _ENABLE_API_DOCS else None,
)


@app.middleware("http")
async def lan_auth_middleware(request: Request, call_next):
    path = request.url.path
    too_large = await enforce_request_body_limit(request)
    if too_large is not None:
        apply_security_headers(too_large, path)
        return too_large
    denied = runtime.auth_mgr.authorize_api_request(
        request, tailcat_pid=runtime.active_tailcat_web_pid(), web_port=runtime.tailcat_mgr.web_port,
    )
    if denied is not None:
        apply_security_headers(denied, path)
        return denied
    response = await call_next(request)
    apply_security_headers(response, path)
    return response


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


for _router in all_routers:
    app.include_router(_router)

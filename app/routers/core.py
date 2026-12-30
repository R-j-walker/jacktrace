import asyncio
import ipaddress
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from ..auth import PORTAL_COOKIE_NAME, SESSION_COOKIE_NAME, SESSION_TTL_SEC
from ..blinker import _exec_net_cmd
from ..deps import get_runtime, get_save_tdr_calibration, get_static_dir
from ..models import StressTestResult, TdrReportState, TesterSnapshot
from ..nic_tap import validate_eth_iface
from ..probes import run_line_stress_test
from ..schemas import (
    AuditPortNotesRequest,
    AuthLoginRequest,
    BlinkRequest,
    ModeRequest,
    PortalTokenRequest,
    SavePortRequest,
    StressRequest,
    TdrCalibrationRequest,
)
from ..sniffer import PassiveL2Sniffer
from ..system_ctrl import apply_wired_ui_firewall
from ..tdr import TDR_CABLE_PRESETS

router = APIRouter()


def _client_on_test_subnet(client_host: Optional[str], cidr: str) -> bool:
    if not client_host or client_host in ("127.0.0.1", "::1", "localhost"):
        return False
    if not cidr or "/" not in cidr:
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        ip_obj = ipaddress.ip_address(client_host)
        return ip_obj in net
    except ValueError:
        return False


@router.get("/")
async def index():
    return FileResponse(get_static_dir() / "index.html")


@router.get("/mobile")
async def mobile_companion():
    return FileResponse(get_static_dir() / "mobile.html")


def build_mobile_summary(snap: TesterSnapshot) -> dict:
    """Compact mobile companion payload authorized by either session PIN or QR portal token."""
    return {
        "timestamp": snap.timestamp,
        "mode": snap.mode,
        "autotest_verdict": snap.autotest_verdict,
        "autotest_summary": snap.autotest.summary,
        "hostname": snap.system.hostname,
        "blink": snap.blink.model_dump(),
        "link": {
            "iface": snap.link.iface,
            "carrier_up": snap.link.carrier_up,
            "speed_mbps": snap.link.speed_mbps,
            "duplex": snap.link.duplex,
            "mac_address": snap.link.mac_address,
            "pair_diagnostic_note": snap.link.pair_diagnostic_note,
        },
        "poe": snap.poe.model_dump(),
        "switch": {
            "detected": snap.switch.detected,
            "switch_name": snap.switch.switch_name,
            "model": snap.switch.model,
            "port_id": snap.switch.port_id,
            "mgmt_ip": snap.switch.mgmt_ip,
            "panel_summary": snap.switch.panel.summary,
        },
        "vlan": snap.vlan.model_dump(),
        "l3": {
            "ipv4_address": snap.l3.ipv4_address,
            "subnet_cidr": snap.l3.subnet_cidr,
            "gateway_ip": snap.l3.gateway_ip,
            "gateway_ping_ms": snap.l3.gateway_ping_ms,
            "dns_server": snap.l3.dns_server,
            "dhcp_dora_ms": snap.l3.dhcp_dora_ms,
            "internet_ok": snap.l3.internet_ok,
        },
        "security": {
            "grade": snap.security.grade,
            "score": snap.security.score,
            "summary": snap.security.summary,
            "rogue_dhcp_detected": snap.security.rogue_dhcp_detected,
        },
        "baseline_diff": snap.baseline_diff.model_dump(),
        "burnin": {
            "running": snap.burnin.running,
            "verdict": snap.burnin.verdict,
            "samples_total": snap.burnin.samples_total,
            "link_flaps": snap.burnin.link_flaps,
            "crc_delta_total": snap.burnin.crc_delta_total,
            "loss_percent": snap.burnin.loss_percent,
            "elapsed_s": snap.burnin.elapsed_s,
            "target": snap.burnin.target,
            "history_count": len(snap.burnin.history or []),
        },
        "audit": {
            "job_name": snap.audit.job_name,
            "next_drop_label": snap.audit.next_drop_label,
            "total_saved": snap.audit.total_saved,
            "pass_count": snap.audit.pass_count,
            "warn_fail_count": snap.audit.warn_fail_count,
            "pcap": snap.audit.pcap.model_dump(),
            "baseline": snap.audit.baseline.model_dump() if snap.audit.baseline else None,
            "recent_ports": [p.model_dump() for p in snap.audit.recent_ports],
        },
    }


@router.get("/api/mobile/summary")
async def api_mobile_summary(rt=Depends(get_runtime)):
    """Read-only mobile companion payload authorized by either session PIN or QR portal token."""
    snap = rt.latest_snapshot
    if not snap.timestamp:
        snap = await rt.collect_snapshot()
    return build_mobile_summary(snap)


@router.get("/api/mobile/ports")
async def api_mobile_ports(q: str = "", limit: int = 500, offset: int = 0, rt=Depends(get_runtime)):
    """Paginated wall-port history scoped strictly to the active audit job."""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    job, total, rows = await asyncio.to_thread(
        rt.audit_store.query_ports, None, q, safe_limit, safe_offset
    )
    return {
        "job_name": job,
        "total": total,
        "offset": safe_offset,
        "limit": safe_limit,
        "ports": [p.model_dump() for p in rows],
    }


@router.post("/api/mobile/blink")
async def api_mobile_blink(req: BlinkRequest, request: Request, rt=Depends(get_runtime)):
    client_ip = request.client.host if request.client else None
    same_sub = _client_on_test_subnet(client_ip, rt.latest_snapshot.l3.subnet_cidr)
    await rt.blinker.toggle(
        mode=req.mode,
        demo_mode=rt.demo_mode,
        same_subnet_client=same_sub,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return build_mobile_summary(snap)


@router.post("/api/mobile/save")
async def api_mobile_save(req: SavePortRequest, rt=Depends(get_runtime)):
    snap = await rt.collect_snapshot()
    saved = await asyncio.to_thread(
        rt.audit_store.save_snapshot, snap, req.custom_label, req.notes
    )
    if rt.sync_mgr.auto_sync_on_save:
        queued = await asyncio.to_thread(rt.sync_mgr.enqueue_port, saved)
        if queued > 0:
            asyncio.create_task(rt.sync_mgr.flush_queue(rt.demo_mode))
    updated = await rt.collect_snapshot()
    await rt.broadcast(updated)
    return {"saved": saved.model_dump(), "summary": build_mobile_summary(updated)}


@router.post("/api/mobile/autotest")
async def api_mobile_autotest(rt=Depends(get_runtime)):
    if not rt.demo_mode:
        await asyncio.to_thread(_exec_net_cmd, ["lldpcli", "update"])
        if rt._cached_l3.ipv4_address not in ("—", "") and not rt._cached_l3.ipv4_address.startswith("169.254."):
            asyncio.create_task(rt.run_dhcp_security_probe())
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return build_mobile_summary(snap)


@router.post("/api/mobile/port/{row_id}/notes")
async def api_mobile_port_notes(row_id: int, req: AuditPortNotesRequest, rt=Depends(get_runtime)):
    try:
        updated_ok = await asyncio.to_thread(
            rt.audit_store.update_port_notes, row_id, req.notes, active_job_only=True
        )
    except TypeError:
        updated_ok = await asyncio.to_thread(rt.audit_store.update_port_notes, row_id, req.notes)
    if updated_ok is False:
        raise HTTPException(status_code=404, detail="Port drop not found in active job")
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return build_mobile_summary(snap)


@router.websocket("/ws/mobile")
async def websocket_mobile_stream(ws: WebSocket, rt=Depends(get_runtime)):
    if not rt.auth_mgr.validate_ws_origin(ws) or not rt.is_ws_authorized(ws, portal=True):
        await ws.close(code=1008)
        return
    if len(rt.mobile_clients) >= 16:
        await ws.close(code=1008)
        return
    await ws.accept()
    rt.mobile_clients.add(ws)
    try:
        snap = rt.latest_snapshot
        if not snap.timestamp:
            snap = await rt.collect_snapshot()
        await ws.send_json(build_mobile_summary(snap))
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_json(build_mobile_summary(rt.latest_snapshot))
    except WebSocketDisconnect:
        pass
    finally:
        rt.mobile_clients.discard(ws)


@router.get("/api/auth/status")
async def api_auth_status(request: Request, rt=Depends(get_runtime)):
    tc_pid = rt.active_tailcat_web_pid()
    web_port = rt.tailcat_mgr.web_port
    is_local = rt.auth_mgr.is_trusted_local(request, tailcat_pid=tc_pid, web_port=web_port)
    is_auth = rt.auth_mgr.is_request_authorized(request, tailcat_pid=tc_pid, web_port=web_port)
    pin_required = (not rt.auth_mgr.allow_unauth_lan) and (not is_local)
    return {
        "authenticated": is_auth,
        "is_local": is_local,
        "pin_required": pin_required,
        "pin": rt.auth_mgr.pin if is_local else None,
    }


def _is_https_request(request: Request) -> bool:
    return (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").strip().lower() == "https"
    )


@router.post("/api/auth/login")
async def api_auth_login(req: AuthLoginRequest, request: Request, response: Response, rt=Depends(get_runtime)):
    client_host = request.client.host if request.client else "unknown"
    try:
        ok = rt.auth_mgr.verify_pin(req.pin, client_host)
    except PermissionError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid remote access PIN")
    token = rt.auth_mgr.issue_session_cookie()
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SEC,
        httponly=True,
        samesite="strict",
        secure=_is_https_request(request),
        path="/",
    )
    return {"ok": True, "authenticated": True}


@router.post("/api/auth/portal")
async def api_auth_portal(req: PortalTokenRequest, request: Request, response: Response, rt=Depends(get_runtime)):
    client_host = request.client.host if request.client else "unknown"
    try:
        ok = rt.auth_mgr.verify_portal_token(req.token, client_host)
    except PermissionError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid QR portal token")
    cookie_val = rt.auth_mgr.issue_portal_cookie()
    response.set_cookie(
        key=PORTAL_COOKIE_NAME,
        value=cookie_val,
        max_age=SESSION_TTL_SEC,
        httponly=True,
        samesite="strict",
        secure=_is_https_request(request),
        path="/",
    )
    return {"ok": True}


@router.post("/api/auth/logout")
async def api_auth_logout(request: Request, response: Response, rt=Depends(get_runtime)):
    rt.auth_mgr.revoke_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    rt.auth_mgr.revoke_portal_cookie(request.cookies.get(PORTAL_COOKIE_NAME))
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=PORTAL_COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/api/snapshot", response_model=TesterSnapshot)
async def get_snapshot(rt=Depends(get_runtime)):
    return await rt.collect_snapshot()


@router.post("/api/rescan", response_model=TesterSnapshot)
async def rescan_port(rt=Depends(get_runtime)):
    if not rt.demo_mode:
        await asyncio.to_thread(_exec_net_cmd, ["lldpcli", "update"])
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/blink/toggle", response_model=TesterSnapshot)
async def toggle_blink(req: BlinkRequest, request: Request, rt=Depends(get_runtime)):
    client_ip = request.client.host if request.client else None
    same_sub = _client_on_test_subnet(client_ip, rt.latest_snapshot.l3.subnet_cidr)
    await rt.blinker.toggle(
        mode=req.mode,
        demo_mode=rt.demo_mode,
        same_subnet_client=same_sub,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/stress", response_model=TesterSnapshot)
async def trigger_stress(req: StressRequest, rt=Depends(get_runtime)):
    if rt.stress_state.running:
        return rt.latest_snapshot

    snap_now = rt.latest_snapshot
    target = (
        snap_now.l3.gateway_ip
        if snap_now.l3.gateway_ip != "—"
        else snap_now.switch.mgmt_ip
    )
    count = max(5, min(req.count, 50))

    if rt.demo_mode:
        rt.stress_state = StressTestResult(
            running=True, target_ip=target or "172.24.10.1", packets_sent=count, verdict="Running..."
        )
        rt.trigger_push()

        async def _sim_stress():
            await asyncio.sleep(1.0)
            if rt.demo_scenario == "unpatched_dead":
                rt.stress_state = StressTestResult(
                    running=False,
                    completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    target_ip="—",
                    packets_sent=count,
                    packets_received=0,
                    loss_percent=100.0,
                    verdict="FAIL (Link Down)",
                )
            else:
                rt.stress_state = StressTestResult(
                    running=False,
                    completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    target_ip=target or "172.24.10.1",
                    packets_sent=count,
                    packets_received=count,
                    loss_percent=0.0,
                    min_ms=0.62,
                    avg_ms=0.84,
                    max_ms=1.41,
                    crc_delta=0,
                    verdict="PASS (0% Loss, 0 CRC Errors)",
                )
            rt.trigger_push()

        asyncio.create_task(_sim_stress())
        return await rt.collect_snapshot()

    if not target or target == "—":
        rt.stress_state = StressTestResult(
            running=False,
            completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            target_ip="—",
            verdict="No Gateway or Switch IP to ping",
        )
        return await rt.collect_snapshot()

    rt.stress_state = StressTestResult(
        running=True, target_ip=target, packets_sent=count, verdict="Running burst..."
    )
    rt.trigger_push()

    async def _real_stress():
        try:
            rt.stress_state = await asyncio.to_thread(run_line_stress_test, rt.iface, target, count)
        except Exception as exc:
            rt.stress_state = StressTestResult(
                running=False,
                completed_at=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                target_ip=target,
                packets_sent=count,
                verdict=f"Error: {str(exc)[:60]}",
            )
        finally:
            rt.stress_state.running = False
            rt.trigger_push()

    asyncio.create_task(_real_stress())
    return await rt.collect_snapshot()


@router.post("/api/tdr/run", response_model=TesterSnapshot)
async def api_run_tdr(rt=Depends(get_runtime)):
    await rt.run_tdr_pulse()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/tdr/calibration", response_model=TesterSnapshot)
async def api_tdr_calibration(req: TdrCalibrationRequest, rt=Depends(get_runtime)):
    preset_key = (req.preset or "").strip().lower()
    if preset_key in TDR_CABLE_PRESETS:
        label, nvp = TDR_CABLE_PRESETS[preset_key]
    elif req.nvp_pct is not None:
        nvp = float(req.nvp_pct)
        label = f"Custom ({nvp:g}%)"
    else:
        raise HTTPException(status_code=400, detail="Provide cable preset or nvp_pct (55–85)")
    save_fn = get_save_tdr_calibration()
    try:
        saved_lbl, saved_nvp = await asyncio.to_thread(save_fn, label, nvp)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    rt.tdr_cable_type = saved_lbl
    rt.tdr_nvp_pct = saved_nvp
    rt.tdr_state = rt.tdr_state.model_copy(
        update={"cable_type": saved_lbl, "nvp_pct": saved_nvp}
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/phy/reset-counters")
async def api_phy_reset_counters(rt=Depends(get_runtime)):
    rt.reset_phy_error_counters()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return {"ok": True}


@router.post("/api/mode", response_model=TesterSnapshot)
async def set_mode(req: ModeRequest, rt=Depends(get_runtime)):
    if rt.blinker.state().active:
        await rt.blinker.stop(demo_mode=rt.demo_mode)

    if rt.tailcat_mgr.state.running and rt.tailcat_mgr.state.mode == "pcap_stream":
        await rt.tailcat_mgr.stop(notify=False)

    if rt.mac_mgr.state.spoofed:
        await rt.mac_mgr.restore_mac(demo_mode=rt.demo_mode, notify=False)

    if rt.nic_tap.tap.active:
        rt.sniffer.stop()
        await rt.nic_tap.disable_tap(demo_mode=rt.demo_mode)
        rt.sniffer = PassiveL2Sniffer(rt.iface)

    if req.iface and req.iface != rt.iface:
        try:
            validate_eth_iface(req.iface, require_exists=(not req.demo_mode and os.name != "nt"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        rt.sniffer.stop()
        rt.iface = req.iface
        rt.blinker.iface = req.iface
        rt.sniffer = PassiveL2Sniffer(req.iface)

    rt.demo_mode = req.demo_mode
    rt.demo_scenario = req.demo_scenario
    rt.port_session_id += 1
    rt.stress_state = StressTestResult()
    rt.tdr_state = TdrReportState(
        cable_type=rt.tdr_cable_type,
        nvp_pct=rt.tdr_nvp_pct,
    )
    await rt.dot1x_mgr.stop_test()
    if rt.burnin.state.running:
        rt.burnin.stop(notify=False, record_stop=False)
    rt.diag.reset_for_link_change()
    rt.wifi_mgr.stop_walk(notify=False)
    rt.vlan_prober.state.results.clear()
    rt.snmp_mgr.state.error = ""
    rt.service_mgr.state.services.clear()
    rt.service_mgr.state.last_scan_at = None

    if not rt.demo_mode and os.name != "nt":
        rt.sniffer.start()
        await asyncio.to_thread(apply_wired_ui_firewall, rt.iface, rt.tailcat_mgr.web_port, rt.wired_ui_allowed)

    snap = await rt.collect_snapshot(force_l3=True, force_nics=True)
    await rt.broadcast(snap)
    return snap


@router.websocket("/ws")
async def websocket_stream(ws: WebSocket, rt=Depends(get_runtime)):
    if not rt.auth_mgr.validate_ws_origin(ws) or not rt.is_ws_authorized(ws):
        await ws.close(code=1008)
        return
    if len(rt.clients) >= 16:
        await ws.close(code=1008)
        return
    await ws.accept()
    rt.clients.add(ws)
    try:
        snap_id = id(rt.latest_snapshot)
        if getattr(rt, "_cached_snap_json_id", 0) == snap_id and getattr(rt, "_cached_snap_json_str", ""):
            payload = rt._cached_snap_json_str
        else:
            payload = rt.latest_snapshot.model_dump_json()
            rt._cached_snap_json_id, rt._cached_snap_json_str = snap_id, payload
        await ws.send_text(payload)
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                cur_id = id(rt.latest_snapshot)
                if getattr(rt, "_cached_snap_json_id", 0) == cur_id and getattr(rt, "_cached_snap_json_str", ""):
                    await ws.send_text(rt._cached_snap_json_str)
                else:
                    p = rt.latest_snapshot.model_dump_json()
                    rt._cached_snap_json_id, rt._cached_snap_json_str = cur_id, p
                    await ws.send_text(p)
    except WebSocketDisconnect:
        pass
    finally:
        rt.clients.discard(ws)

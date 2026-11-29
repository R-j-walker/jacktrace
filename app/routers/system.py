import asyncio
import os
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Response

from ..models import L3Connectivity, NetworkHardwareState, TesterSnapshot
from ..net_config import validate_wired_iface
from ..nic_tap import validate_eth_iface
from ..schemas import (
    BacklightRequest,
    Dot1xStartRequest,
    NicSelectRequest,
    OrientationRequest,
    OverlayFsRequest,
    PowerRequest,
    StaticIpRequest,
    TapToggleRequest,
)
from ..sniffer import PassiveL2Sniffer
from ..system_ctrl import (
    build_diagnostics_bundle_zip,
    detect_is_raspberry_pi,
    set_dsi_backlight,
    set_dsi_flipped,
    set_overlayfs_enabled,
    set_wayland_flip,
    trigger_power_action,
)

router = APIRouter()


@router.post("/api/system/backlight", response_model=TesterSnapshot)
async def api_set_backlight(req: BacklightRequest):
    from .. import main as _m

    rt = _m.runtime
    await asyncio.to_thread(set_dsi_backlight, req.pct)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/system/power")
async def api_system_power(req: PowerRequest):
    if req.action not in ("reboot", "shutdown"):
        raise HTTPException(status_code=400, detail="Invalid power action")
    ok = await asyncio.to_thread(trigger_power_action, req.action)
    return {"ok": ok, "action": req.action}


@router.post("/api/system/orientation", response_model=TesterSnapshot)
async def api_system_orientation(req: OrientationRequest):
    from .. import main as _m

    rt = _m.runtime
    if os.name != "nt" and not rt.demo_mode:
        if detect_is_raspberry_pi():
            ok, msg = await asyncio.to_thread(set_dsi_flipped, req.flipped)
            if not ok:
                raise HTTPException(status_code=500, detail=msg)
            rt._orientation_reboot_required = True
        else:
            ok, msg = await asyncio.to_thread(set_wayland_flip, req.flipped)
            if not ok:
                raise HTTPException(status_code=500, detail=msg)
            rt._orientation_reboot_required = False
    else:
        rt._orientation_reboot_required = True
    rt.screen_flipped = bool(req.flipped)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/system/overlayfs", response_model=TesterSnapshot)
async def api_system_overlayfs(req: OverlayFsRequest):
    from .. import main as _m

    rt = _m.runtime
    if rt.demo_mode or os.name == "nt":
        rt._orientation_reboot_required = True
    else:
        ok, msg = await asyncio.to_thread(set_overlayfs_enabled, req.enable)
        if not ok:
            raise HTTPException(status_code=500, detail=msg)
        rt._orientation_reboot_required = True
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/system/diag.zip")
async def api_system_diagnostics_zip():
    from .. import main as _m

    rt = _m.runtime
    snap = await rt.collect_snapshot()
    zip_bytes = await asyncio.to_thread(
        build_diagnostics_bundle_zip,
        snap.model_dump(),
        rt.iface,
        rt.wifi_iface,
    )
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="JackTrace_diag_{ts}.zip"'},
    )


@router.get("/api/nics/list", response_model=NetworkHardwareState)
async def api_nics_list():
    from .. import main as _m

    return await _m.runtime._get_hw_nics(force=True)


@router.post("/api/nics/select", response_model=TesterSnapshot)
async def api_nics_select(req: NicSelectRequest):
    from .. import main as _m

    rt = _m.runtime
    if rt.nic_tap.tap.active:
        raise HTTPException(status_code=409, detail="Stop Dual-NIC Inline Tap before switching test NIC")
    try:
        clean_if = validate_eth_iface(req.iface)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if rt.blinker.state().active:
        await rt.blinker.stop(demo_mode=rt.demo_mode)

    if clean_if != rt.iface:
        if rt.tailcat_mgr.state.running and rt.tailcat_mgr.state.mode == "pcap_stream":
            await rt.tailcat_mgr.stop(notify=False)
        if rt.mac_mgr.state.spoofed:
            await rt.mac_mgr.restore_mac(demo_mode=rt.demo_mode, notify=False)
        await rt.dot1x_mgr.stop_test()
        rt.sniffer.stop()
        rt.iface = clean_if
        rt.blinker.iface = clean_if
        rt.sniffer = PassiveL2Sniffer(clean_if)
        rt.port_session_id += 1
        rt._cached_l3 = L3Connectivity()
        rt._last_l3_probe_ts = 0.0
        if not rt.demo_mode and os.name != "nt":
            rt.sniffer.start()

    snap = await rt.collect_snapshot(force_l3=True, force_nics=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/tap/toggle", response_model=TesterSnapshot)
async def api_tap_toggle(req: TapToggleRequest):
    from .. import main as _m

    rt = _m.runtime
    if rt.tailcat_mgr.state.running and rt.tailcat_mgr.state.mode == "pcap_stream":
        await rt.tailcat_mgr.stop(notify=False)
    if req.enable:
        if rt.mac_mgr.state.spoofed:
            await rt.mac_mgr.restore_mac(demo_mode=rt.demo_mode, notify=False)
        if rt.blinker.state().active:
            await rt.blinker.stop(demo_mode=rt.demo_mode)
        await rt.dot1x_mgr.stop_test()
        rt.sniffer.stop()
        try:
            ok, _msg = await rt.nic_tap.enable_tap(req.nic_a, req.nic_b, demo_mode=rt.demo_mode)
        except ValueError as exc:
            if not rt.demo_mode and os.name != "nt":
                rt.sniffer = PassiveL2Sniffer(rt.iface)
                rt.sniffer.start()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if ok:
            if not rt.demo_mode and os.name != "nt":
                rt.sniffer = PassiveL2Sniffer("br0")
                rt.sniffer.start()
        elif not rt.demo_mode and os.name != "nt":
            rt.sniffer = PassiveL2Sniffer(rt.iface)
            rt.sniffer.start()
    else:
        rt.sniffer.stop()
        await rt.nic_tap.disable_tap(demo_mode=rt.demo_mode)
        rt.sniffer = PassiveL2Sniffer(rt.iface)
        if not rt.demo_mode and os.name != "nt":
            rt.sniffer.start()

    snap = await rt.collect_snapshot(force_nics=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/ipv4/static", response_model=TesterSnapshot)
async def api_net_ipv4_static(req: StaticIpRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_wired_iface(rt.iface)
        await asyncio.to_thread(
            rt.static_ip_mgr.apply_static,
            rt.iface,
            req.ip_cidr,
            req.gateway,
            req.dns,
            rt.demo_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/ipv4/dhcp", response_model=TesterSnapshot)
async def api_net_ipv4_dhcp():
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_wired_iface(rt.iface)
        await asyncio.to_thread(rt.static_ip_mgr.revert_dhcp, rt.iface, rt.demo_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/dhcp-renew", response_model=TesterSnapshot)
async def api_net_dhcp_renew():
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_wired_iface(rt.iface)
        await asyncio.to_thread(rt.static_ip_mgr.renew_dhcp, rt.iface, rt.demo_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/dot1x/start", response_model=TesterSnapshot)
async def api_dot1x_start(req: Dot1xStartRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        await rt.dot1x_mgr.start_test(
            rt.iface,
            req.identity,
            req.password,
            method=req.method,
            demo_mode=rt.demo_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/dot1x/stop", response_model=TesterSnapshot)
async def api_dot1x_stop():
    from .. import main as _m

    rt = _m.runtime
    await rt.dot1x_mgr.stop_test()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap

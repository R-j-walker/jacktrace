import asyncio
import logging
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response

from ..config import settings
from ..deps import get_runtime
from ..models import L3Connectivity, NetworkHardwareState, TesterSnapshot, UpdateState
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
    UpdateConfigRequest,
    UpdateInstallRequest,
    WiredUiRequest,
)
from ..sniffer import PassiveL2Sniffer
from ..system_ctrl import (
    apply_wired_ui_firewall,
    build_diagnostics_bundle_zip,
    detect_is_raspberry_pi,
    set_dsi_backlight,
    set_dsi_flipped,
    set_overlayfs_enabled,
    set_wayland_flip,
    trigger_power_action,
)

logger = logging.getLogger("jacktrace.system")
router = APIRouter()


@router.post("/api/system/backlight", response_model=TesterSnapshot)
async def api_set_backlight(req: BacklightRequest, rt=Depends(get_runtime)):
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
async def api_system_orientation(req: OrientationRequest, rt=Depends(get_runtime)):
    if os.name != "nt" and not rt.demo_mode:
        if detect_is_raspberry_pi():
            ok, msg = await asyncio.to_thread(set_dsi_flipped, req.flipped)
            if not ok:
                logger.error("set_dsi_flipped failed: %s", msg)
                raise HTTPException(status_code=500, detail="Failed to update display orientation")
            rt._orientation_reboot_required = True
        else:
            ok, msg = await asyncio.to_thread(set_wayland_flip, req.flipped)
            if not ok:
                logger.error("set_wayland_flip failed: %s", msg)
                raise HTTPException(status_code=500, detail="Failed to update display orientation")
            rt._orientation_reboot_required = False
    else:
        rt._orientation_reboot_required = True
    rt.screen_flipped = bool(req.flipped)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/system/overlayfs", response_model=TesterSnapshot)
async def api_system_overlayfs(req: OverlayFsRequest, rt=Depends(get_runtime)):
    if rt.demo_mode or os.name == "nt":
        rt._orientation_reboot_required = True
    else:
        ok, msg = await asyncio.to_thread(set_overlayfs_enabled, req.enable)
        if not ok:
            logger.error("set_overlayfs_enabled failed: %s", msg)
            raise HTTPException(status_code=500, detail="Failed to update OverlayFS setting")
        rt._orientation_reboot_required = True
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/system/wired-ui", response_model=TesterSnapshot)
async def api_system_wired_ui(req: WiredUiRequest, rt=Depends(get_runtime)):
    allow = bool(req.allow)
    if not rt.demo_mode and os.name != "nt":
        ok, msg = await asyncio.to_thread(apply_wired_ui_firewall, rt.iface, settings.port, allow)
        if not ok:
            logger.warning("apply_wired_ui_firewall returned warning: %s", msg)
    rt.wired_ui_allowed = allow
    snap = await rt.collect_snapshot()
    snap.system.wired_ui_allowed = allow
    await rt.broadcast(snap)
    return snap


@router.get("/api/system/diag.zip")
async def api_system_diagnostics_zip(rt=Depends(get_runtime)):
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
async def api_nics_list(rt=Depends(get_runtime)):
    return await rt._get_hw_nics(force=True)


@router.post("/api/nics/select", response_model=TesterSnapshot)
async def api_nics_select(req: NicSelectRequest, rt=Depends(get_runtime)):
    if rt.nic_tap.tap.active:
        raise HTTPException(status_code=409, detail="Stop Dual-NIC Inline Tap before switching test NIC")
    try:
        clean_if = validate_eth_iface(req.iface, require_exists=(not rt.demo_mode and os.name != "nt"))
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
        if rt.burnin.state.running:
            rt.burnin.stop(notify=False, record_stop=False)
        rt.service_mgr.state.services.clear()
        rt.service_mgr.state.last_scan_at = None
        rt.diag._iperf_mdns.update_metadata(iface=clean_if)
        rt.sniffer.stop()
        rt.iface = clean_if
        rt.blinker.iface = clean_if
        rt.sniffer = PassiveL2Sniffer(clean_if)
        rt.port_session_id += 1
        rt._cached_l3 = L3Connectivity()
        rt._last_l3_probe_ts = 0.0
        if not rt.demo_mode and os.name != "nt":
            rt.sniffer.start()
            await asyncio.to_thread(apply_wired_ui_firewall, clean_if, settings.port, rt.wired_ui_allowed)

    snap = await rt.collect_snapshot(force_l3=True, force_nics=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/tap/toggle", response_model=TesterSnapshot)
async def api_tap_toggle(req: TapToggleRequest, rt=Depends(get_runtime)):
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
                await asyncio.to_thread(apply_wired_ui_firewall, "br0", settings.port, rt.wired_ui_allowed)
        elif not rt.demo_mode and os.name != "nt":
            rt.sniffer = PassiveL2Sniffer(rt.iface)
            rt.sniffer.start()
    else:
        rt.sniffer.stop()
        await rt.nic_tap.disable_tap(demo_mode=rt.demo_mode)
        rt.sniffer = PassiveL2Sniffer(rt.iface)
        if not rt.demo_mode and os.name != "nt":
            rt.sniffer.start()
            await asyncio.to_thread(apply_wired_ui_firewall, rt.iface, settings.port, rt.wired_ui_allowed)

    snap = await rt.collect_snapshot(force_nics=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/ipv4/static", response_model=TesterSnapshot)
async def api_net_ipv4_static(req: StaticIpRequest, rt=Depends(get_runtime)):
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
        logger.exception("Static IP configuration failed")
        raise HTTPException(status_code=500, detail="Failed to apply static IPv4 settings") from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/ipv4/dhcp", response_model=TesterSnapshot)
async def api_net_ipv4_dhcp(rt=Depends(get_runtime)):
    try:
        validate_wired_iface(rt.iface)
        await asyncio.to_thread(rt.static_ip_mgr.revert_dhcp, rt.iface, rt.demo_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.exception("Revert DHCP failed")
        raise HTTPException(status_code=500, detail="Failed to revert interface to DHCP") from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/net/dhcp-renew", response_model=TesterSnapshot)
async def api_net_dhcp_renew(rt=Depends(get_runtime)):
    try:
        validate_wired_iface(rt.iface)
        await asyncio.to_thread(rt.static_ip_mgr.renew_dhcp, rt.iface, rt.demo_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        logger.exception("DHCP renew failed")
        raise HTTPException(status_code=500, detail="Failed to renew DHCP lease") from exc
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/dot1x/start", response_model=TesterSnapshot)
async def api_dot1x_start(req: Dot1xStartRequest, rt=Depends(get_runtime)):
    try:
        await rt.dot1x_mgr.start_test(
            rt.iface,
            req.identity,
            req.password,
            method=req.method,
            demo_mode=rt.demo_mode,
            ca_cert=req.ca_cert,
            domain_suffix_match=req.domain_suffix_match,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/dot1x/stop", response_model=TesterSnapshot)
async def api_dot1x_stop(rt=Depends(get_runtime)):
    await rt.dot1x_mgr.stop_test()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/update/status", response_model=UpdateState)
async def api_update_status(rt=Depends(get_runtime)):
    return rt.update_mgr.snapshot(
        demo_mode=rt.demo_mode,
        overlayfs_active=bool(rt.latest_snapshot.system.overlayfs_active),
    )


@router.post("/api/update/check", response_model=TesterSnapshot)
async def api_update_check(rt=Depends(get_runtime)):
    await rt.update_mgr.check_for_updates(force=True)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/update/config", response_model=TesterSnapshot)
async def api_update_config(req: UpdateConfigRequest, rt=Depends(get_runtime)):
    rt.update_mgr.update_config(
        auto_check=req.auto_check,
        include_prereleases=req.include_prereleases,
        check_interval_hours=req.check_interval_hours,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/update/install", response_model=TesterSnapshot)
async def api_update_install(req: UpdateInstallRequest, rt=Depends(get_runtime)):
    if rt.nic_tap.tap.active:
        raise HTTPException(status_code=409, detail="Stop Dual-NIC Inline Tap before installing an update")
    if rt.burnin.state.running:
        raise HTTPException(status_code=409, detail="Stop active Burn-In test before installing an update")
    if rt.update_mgr.is_busy:
        raise HTTPException(status_code=409, detail="An update operation is already in progress")

    overlay_active = bool(rt.latest_snapshot.system.overlayfs_active)
    cur = rt.update_mgr.snapshot(demo_mode=rt.demo_mode, overlayfs_active=overlay_active)
    if not cur.can_install:
        raise HTTPException(
            status_code=400,
            detail=cur.install_block_reason or "In-app install is not available in this environment",
        )
    if cur.install_mode == "live_usb" and not req.allow_ephemeral_live:
        raise HTTPException(
            status_code=400,
            detail="Confirm ephemeral RAM-only update on Live USB before installing",
        )
    if not cur.update_available:
        raise HTTPException(status_code=400, detail="No newer release is currently available")

    rt.update_mgr.busy = True
    asyncio.create_task(
        rt.update_mgr.install_update(
            demo_mode=rt.demo_mode,
            overlayfs_active=overlay_active,
            allow_ephemeral_live=req.allow_ephemeral_live,
        )
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/update/rollback", response_model=TesterSnapshot)
async def api_update_rollback(rt=Depends(get_runtime)):
    if rt.nic_tap.tap.active:
        raise HTTPException(status_code=409, detail="Stop Dual-NIC Inline Tap before rolling back")
    if rt.burnin.state.running:
        raise HTTPException(status_code=409, detail="Stop active Burn-In test before rolling back")
    if rt.update_mgr.is_busy:
        raise HTTPException(status_code=409, detail="An update operation is already in progress")

    overlay_active = bool(rt.latest_snapshot.system.overlayfs_active)
    cur = rt.update_mgr.snapshot(demo_mode=rt.demo_mode, overlayfs_active=overlay_active)
    if not cur.can_install:
        raise HTTPException(
            status_code=400,
            detail=cur.install_block_reason or "Rollback is not available in this environment",
        )
    if not cur.rollback_available:
        raise HTTPException(status_code=400, detail="No rollback backup available")

    rt.update_mgr.busy = True
    asyncio.create_task(
        rt.update_mgr.rollback_update(
            demo_mode=rt.demo_mode,
            overlayfs_active=overlay_active,
        )
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap

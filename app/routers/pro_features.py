"""FastAPI router for Pro use-case features: SLA Probe, Prometheus /metrics, Floorplan Heatmap, VoIP/QoS & Bench Staging."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Response

from ..deps import get_runtime
from ..models import TesterSnapshot
from ..printer import build_staging_asset_label_frames
from ..schemas import (
    FloorplanPinRequest,
    FloorplanUploadRequest,
    FloorplanWifiPointRequest,
    SlaConfigRequest,
    StagingCaptureRequest,
    StagingDeviceNotesRequest,
    StagingDhcpRequest,
    VoipResponderRequest,
    VoipRunRequest,
)
from ..sla_probe import render_prometheus_metrics

router = APIRouter()


# ==================== LEAVE-BEHIND SLA PROBE & PROMETHEUS ====================
@router.post("/api/sla/config", response_model=TesterSnapshot)
async def api_sla_config(req: SlaConfigRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(
            rt.sla_mgr.update_config,
            req.interval_sec,
            req.ping_target,
            req.dns_query,
            req.http_url,
            req.webhook_url,
            req.webhook_token,
            req.webhook_enabled,
            req.prometheus_enabled,
            req.latency_warn_ms,
            req.tls_warn_days,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sla/start", response_model=TesterSnapshot)
async def api_sla_start(rt=Depends(get_runtime)):
    await rt.sla_mgr.start(rt.iface, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sla/stop", response_model=TesterSnapshot)
async def api_sla_stop(rt=Depends(get_runtime)):
    rt.sla_mgr.stop()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sla/test-webhook", response_model=TesterSnapshot)
async def api_sla_test_webhook(rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.sla_mgr.test_webhook, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/sla/export.csv")
async def api_sla_export_csv(rt=Depends(get_runtime)):
    csv_txt = await asyncio.to_thread(rt.sla_mgr.export_csv_text)
    return Response(
        content=csv_txt,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="JackTrace_SLA.csv"'},
    )


@router.get("/metrics")
async def api_prometheus_metrics(rt=Depends(get_runtime)):
    if not rt.sla_mgr.prometheus_enabled:
        raise HTTPException(status_code=404, detail="Prometheus metrics endpoint is disabled")
    snap = rt.latest_snapshot
    if not snap.timestamp:
        snap = await rt.collect_snapshot()
    text = render_prometheus_metrics(snap)
    return Response(content=text, media_type="text/plain; version=0.0.4; charset=utf-8")


# ==================== VOIP / REAL-TIME MEDIA & QOS ====================
@router.post("/api/voip/run", response_model=TesterSnapshot)
async def api_voip_run(req: VoipRunRequest, rt=Depends(get_runtime)):
    try:
        await rt.voip_mgr.run_test(
            target=req.target,
            sip_target=req.sip_target,
            packet_count=req.packet_count,
            interval_ms=req.interval_ms,
            iface=rt.iface,
            demo_mode=rt.demo_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/voip/responder", response_model=TesterSnapshot)
async def api_voip_responder(req: VoipResponderRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(rt.voip_mgr.toggle_responder, req.enable, rt.demo_mode)
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"Failed to toggle QoS responder: {exc}") from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


# ==================== FLOORPLAN PIN-DROP & WI-FI HEATMAP ====================
@router.get("/api/floorplan/image")
async def api_floorplan_image(rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    path = await asyncio.to_thread(rt.floorplan_mgr.get_image_path, job_name)
    if path is None:
        raise HTTPException(status_code=404, detail="No floorplan image for active job")
    return Response(content=path.read_bytes(), media_type="image/png")


@router.post("/api/floorplan/upload", response_model=TesterSnapshot)
async def api_floorplan_upload(req: FloorplanUploadRequest, rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    try:
        await asyncio.to_thread(rt.floorplan_mgr.save_image_base64, job_name, req.image_b64)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/floorplan/demo", response_model=TesterSnapshot)
async def api_floorplan_demo(rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    await asyncio.to_thread(rt.floorplan_mgr.create_demo_floorplan, job_name)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/floorplan", response_model=TesterSnapshot)
async def api_floorplan_delete(rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    await asyncio.to_thread(rt.floorplan_mgr.delete_floorplan, job_name)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/floorplan/pins", response_model=TesterSnapshot)
async def api_floorplan_add_pin(req: FloorplanPinRequest, rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    try:
        await asyncio.to_thread(rt.floorplan_mgr.add_pin, job_name, req.drop_label, req.x_pct, req.y_pct, req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/floorplan/pins/{pin_id}", response_model=TesterSnapshot)
async def api_floorplan_del_pin(pin_id: int, rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    await asyncio.to_thread(rt.floorplan_mgr.delete_pin, job_name, pin_id)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/floorplan/wifi-points", response_model=TesterSnapshot)
async def api_floorplan_add_wifi_pt(req: FloorplanWifiPointRequest, rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    await asyncio.to_thread(
        rt.floorplan_mgr.add_wifi_point,
        job_name,
        req.x_pct,
        req.y_pct,
        req.rssi_dbm,
        req.ssid,
        req.bssid,
        req.channel,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/floorplan/wifi-points", response_model=TesterSnapshot)
async def api_floorplan_clear_wifi_pts(rt=Depends(get_runtime)):
    job_name = (await asyncio.to_thread(rt.audit_store.get_job_full_meta))[0]
    await asyncio.to_thread(rt.floorplan_mgr.clear_wifi_points, job_name)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


# ==================== BENCH STAGING / PRE-DEPLOYMENT KIT ====================
@router.post("/api/staging/dhcp", response_model=TesterSnapshot)
async def api_staging_dhcp(req: StagingDhcpRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(
            rt.staging_mgr.toggle_dhcp,
            req.enable,
            rt.iface,
            rt.demo_mode,
            req.pool_start,
            req.pool_end,
            req.option_43,
            req.option_66,
            req.option_150,
            req.boot_file,
            req.session_name,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/staging/capture", response_model=TesterSnapshot)
async def api_staging_capture(req: StagingCaptureRequest, rt=Depends(get_runtime)):
    cur = await rt.collect_snapshot()
    await asyncio.to_thread(
        rt.staging_mgr.capture_device,
        cur,
        req.asset_tag,
        req.notes,
        rt.demo_mode,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/staging/device/{device_id}/notes", response_model=TesterSnapshot)
async def api_staging_device_notes(device_id: int, req: StagingDeviceNotesRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.staging_mgr.update_device, device_id, req.asset_tag, req.notes)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/staging/device/{device_id}", response_model=TesterSnapshot)
async def api_staging_device_delete(device_id: int, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.staging_mgr.delete_device, device_id)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/staging/clear", response_model=TesterSnapshot)
async def api_staging_clear(rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.staging_mgr.clear_session)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/staging/export.csv")
async def api_staging_export_csv(rt=Depends(get_runtime)):
    csv_txt = await asyncio.to_thread(rt.staging_mgr.generate_csv_text)
    return Response(
        content=csv_txt,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="JackTrace_Staging.csv"'},
    )


@router.post("/api/staging/print/{device_id}", response_model=TesterSnapshot)
async def api_staging_print(device_id: int, rt=Depends(get_runtime)):
    try:
        dev = await asyncio.to_thread(rt.staging_mgr.get_device, device_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Staged device not found") from exc
    proto = rt.printer_mgr.effective_protocol()
    frames, preview = build_staging_asset_label_frames(dev, proto)
    await rt.printer_mgr.print_payload(frames, preview, demo_mode=rt.demo_mode, protocol=proto)
    await asyncio.to_thread(rt.staging_mgr.mark_printed, device_id)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap

import asyncio
import os
import struct
import time
from datetime import datetime, timezone

from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse

from ..audit import toggle_wlan_hotspot
from ..deps import get_data_dir, get_runtime
from ..models import AutoTestJobProfile, SavedWallPort, TesterSnapshot
from ..printer import build_live_receipt_frames, build_wall_drop_label_frames
from ..schemas import (
    AuditJobSwitchRequest,
    AuditPortNotesRequest,
    AuditPrefixRequest,
    GoldenBaselineCaptureRequest,
    HotspotRequest,
    JobMetaRequest,
    PcapRequest,
    PrinterSelectRequest,
    SavePortRequest,
    SyncConfigRequest,
    SyncQueueClearRequest,
)
from ..sniffer import PCAP_FILTER_PRESETS

router = APIRouter()


@router.post("/api/audit/save", response_model=SavedWallPort)
async def api_save_wall_port(req: SavePortRequest, rt=Depends(get_runtime)):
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
    return saved


@router.delete("/api/audit/port/{row_id}", response_model=TesterSnapshot)
async def api_delete_wall_port(row_id: int, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.delete_port, row_id)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/port/{row_id}/notes", response_model=TesterSnapshot)
async def api_audit_port_notes(row_id: int, req: AuditPortNotesRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.update_port_notes, row_id, req.notes)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/baseline/capture", response_model=TesterSnapshot)
async def api_audit_baseline_capture(
    req: GoldenBaselineCaptureRequest = Body(default_factory=GoldenBaselineCaptureRequest),
    rt=Depends(get_runtime),
):
    if req.port_id is not None:
        try:
            await asyncio.to_thread(rt.audit_store.capture_baseline_from_port, req.port_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Saved wall port not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        snap_now = await rt.collect_snapshot()
        try:
            await asyncio.to_thread(
                rt.audit_store.capture_baseline_from_snapshot,
                snap_now,
                req.label or "",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/audit/baseline", response_model=TesterSnapshot)
async def api_audit_baseline_clear(rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.set_job_baseline, None)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/job", response_model=TesterSnapshot)
async def api_update_job(req: JobMetaRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(
        rt.audit_store.set_job_meta, req.job_name, req.next_drop, req.clear_ports
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/prefix", response_model=TesterSnapshot)
async def api_audit_prefix(req: AuditPrefixRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.set_prefix, req.prefix)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/job/switch", response_model=TesterSnapshot)
async def api_audit_job_switch(req: AuditJobSwitchRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.switch_or_create_job, req.job_name, req.prefix)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.delete("/api/audit/job/{job_name}", response_model=TesterSnapshot)
async def api_audit_job_delete(job_name: str, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.delete_job, job_name)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/audit/job/profile", response_model=AutoTestJobProfile)
async def api_audit_job_profile_get(rt=Depends(get_runtime)):
    return await asyncio.to_thread(rt.audit_store.get_job_profile)


@router.post("/api/audit/job/profile", response_model=TesterSnapshot)
async def api_audit_job_profile_set(req: AutoTestJobProfile, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.audit_store.set_job_profile, req)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/audit/ports")
async def api_audit_ports(
    job_name: Optional[str] = None,
    q: str = "",
    limit: int = 500,
    offset: int = 0,
    rt=Depends(get_runtime),
):
    """Paginated/searchable wall-port history so Audit UI scales past the 25-row WS preview."""
    safe_limit = max(1, min(int(limit), 1000))
    safe_offset = max(0, int(offset))
    job, total, rows = await asyncio.to_thread(
        rt.audit_store.query_ports, job_name, q, safe_limit, safe_offset
    )
    return {
        "job_name": job,
        "total": total,
        "offset": safe_offset,
        "limit": safe_limit,
        "ports": [p.model_dump() for p in rows],
    }


@router.get("/api/audit/report.pdf")
async def api_download_pdf(rt=Depends(get_runtime)):
    snap = await rt.collect_snapshot()
    ports_all = await asyncio.to_thread(rt.audit_store.list_all_ports)
    verdict_map = {
        p.drop_label: (
            "DRIFT"
            if (p.verdict == "PASS" and p.baseline_drift and p.baseline_drift not in ("MATCH", "NO_LINK"))
            else p.verdict
        )
        for p in ports_all
    }
    floorplan_png = await asyncio.to_thread(
        rt.floorplan_mgr.render_annotated_png, snap.audit.job_name, verdict_map
    )
    pdf_bytes = await asyncio.to_thread(
        rt.audit_store.generate_pdf_bytes,
        snap.security,
        snap.scan,
        snap.burnin,
        snap.pentest,
        floorplan_png,
    )
    safe_job = "".join(c if c.isalnum() or c in "-_" else "_" for c in snap.audit.job_name).strip("_") or "audit"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="JackTrace_{safe_job}.pdf"'},
    )


@router.get("/api/audit/report.csv")
async def api_download_csv(rt=Depends(get_runtime)):
    snap = await rt.collect_snapshot()
    csv_text = await asyncio.to_thread(rt.audit_store.generate_csv_text)
    safe_job = "".join(c if c.isalnum() or c in "-_" else "_" for c in snap.audit.job_name).strip("_") or "audit"
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="JackTrace_{safe_job}.csv"'},
    )


@router.get("/api/audit/report.json")
async def api_download_json(rt=Depends(get_runtime)):
    snap = await rt.collect_snapshot()
    payload = await asyncio.to_thread(
        rt.audit_store.generate_json_dict, snap.security, snap.scan
    )
    safe_job = "".join(c if c.isalnum() or c in "-_" else "_" for c in snap.audit.job_name).strip("_") or "audit"
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="JackTrace_{safe_job}.json"'},
    )


@router.post("/api/audit/pcap/start", response_model=TesterSnapshot)
async def api_start_pcap(req: PcapRequest, rt=Depends(get_runtime)):
    data_dir = get_data_dir()
    continuous = req.duration_sec <= 0
    dur = 0.0 if continuous else max(3.0, min(req.duration_sec, 60.0))
    preset = req.filter_preset if req.filter_preset in PCAP_FILTER_PRESETS else "all"
    now_utc = datetime.now(timezone.utc)
    ts = now_utc.strftime("%Y%m%d_%H%M%S")
    out_file = data_dir / f"jacktrace_{ts}.pcap"
    if out_file.exists():
        out_file = data_dir / f"jacktrace_{ts}_{now_utc.microsecond // 1000:03d}.pcap"

    if rt.demo_mode:
        data_dir.mkdir(parents=True, exist_ok=True)
        demo_eth = b"\xff\xff\xff\xff\xff\xff\xdc\xa6\x32\x8f\x14\x2b\x08\x06" + b"\x00" * 28
        now_t = int(time.time())
        if continuous:
            rt.sniffer.start_pcap_capture(str(out_file), duration_sec=0.0, filter_preset=preset)
            with rt.sniffer._lock:
                if rt.sniffer._pcap_fh is not None:
                    rt.sniffer._pcap_fh.write(
                        struct.pack("<IIII", now_t, 0, len(demo_eth), len(demo_eth)) + demo_eth
                    )
                    rt.sniffer._pcap_fh.flush()
                    rt.sniffer._pcap_packets = 1
                    rt.sniffer._pcap_bytes = 24 + 16 + len(demo_eth)
        else:
            rt.sniffer.stop_pcap_capture()
            with open(out_file, "wb") as fh:
                fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                fh.write(struct.pack("<IIII", now_t, 0, len(demo_eth), len(demo_eth)) + demo_eth)
            with rt.sniffer._lock:
                rt.sniffer._pcap_path = str(out_file)
                rt.sniffer._pcap_packets = 1
                rt.sniffer._pcap_bytes = 24 + 16 + len(demo_eth)
                rt.sniffer._pcap_filter_preset = preset
                rt.sniffer._pcap_completed_at = now_utc.strftime("%H:%M:%S UTC")
    else:
        rt.sniffer.start_pcap_capture(str(out_file), duration_sec=dur, filter_preset=preset)

    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/audit/pcap/stop", response_model=TesterSnapshot)
async def api_stop_pcap(rt=Depends(get_runtime)):
    rt.sniffer.stop_pcap_capture()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sniffer/clear-exposure", response_model=TesterSnapshot)
async def api_clear_exposure(rt=Depends(get_runtime)):
    rt.sniffer.clear_exposure()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/audit/latest.pcap")
async def api_download_pcap(rt=Depends(get_runtime)):
    st = rt.sniffer.pcap_status()
    path = st.get("path")
    if not path or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="No PCAP capture recorded yet.")
    return FileResponse(
        path,
        media_type="application/vnd.tcpdump.pcap",
        filename=os.path.basename(path),
    )


@router.post("/api/audit/hotspot", response_model=TesterSnapshot)
async def api_toggle_hotspot(req: HotspotRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(toggle_wlan_hotspot, req.enable, rt.wifi_iface)
    snap = await rt.collect_snapshot(force_wcli=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/sync/config", response_model=TesterSnapshot)
async def api_sync_config(req: SyncConfigRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(
            rt.sync_mgr.update_config,
            req.webhook_url,
            req.webhook_token,
            req.webhook_enabled,
            req.netbox_url,
            req.netbox_token,
            req.netbox_enabled,
            req.auto_sync_on_save,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sync/test-netbox", response_model=TesterSnapshot)
async def api_sync_test_netbox(rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.sync_mgr.test_netbox_sync, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sync/push-job", response_model=TesterSnapshot)
async def api_sync_push_job(rt=Depends(get_runtime)):
    ports = list(reversed(await asyncio.to_thread(rt.audit_store.list_all_ports)))
    added = await asyncio.to_thread(rt.sync_mgr.enqueue_ports, ports)
    if added > 0:
        await rt.sync_mgr.flush_queue(rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sync/flush", response_model=TesterSnapshot)
async def api_sync_flush(rt=Depends(get_runtime)):
    await rt.sync_mgr.flush_queue(rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/sync/queue/clear", response_model=TesterSnapshot)
async def api_sync_queue_clear(req: SyncQueueClearRequest, rt=Depends(get_runtime)):
    await asyncio.to_thread(rt.sync_mgr.clear_queue, req.only_sent)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/printer/scan", response_model=TesterSnapshot)
async def api_printer_scan(rt=Depends(get_runtime)):
    await rt.printer_mgr.scan(demo_mode=rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/printer/select", response_model=TesterSnapshot)
async def api_printer_select(req: PrinterSelectRequest, rt=Depends(get_runtime)):
    try:
        await rt.printer_mgr.select_printer(
            req.mac, req.name, req.channel, demo_mode=rt.demo_mode, protocol=req.protocol
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/printer/print-live", response_model=TesterSnapshot)
async def api_printer_print_live(rt=Depends(get_runtime)):
    snap_now = await rt.collect_snapshot()
    proto = rt.printer_mgr.effective_protocol()
    frames, preview = build_live_receipt_frames(snap_now, proto)
    await rt.printer_mgr.print_payload(
        frames, preview, demo_mode=rt.demo_mode, protocol=proto
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/printer/print-port/{row_id}", response_model=TesterSnapshot)
async def api_printer_print_port(row_id: int, rt=Depends(get_runtime)):
    try:
        port_rec = await asyncio.to_thread(rt.audit_store.get_port_by_id, row_id)
    except (TypeError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=404, detail="Saved wall port not found") from exc
    proto = rt.printer_mgr.effective_protocol()
    frames, preview = build_wall_drop_label_frames(port_rec, proto)
    await rt.printer_mgr.print_payload(
        frames, preview, demo_mode=rt.demo_mode, protocol=proto
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap

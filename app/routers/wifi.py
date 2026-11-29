import time

from fastapi import APIRouter, HTTPException

from ..models import TesterSnapshot, WifiClientState
from ..schemas import WifiConnectRequest, WifiForgetRequest, WifiWalkRequest

router = APIRouter()


@router.post("/api/wifi/scan", response_model=TesterSnapshot)
async def api_wifi_scan():
    from .. import main as _m

    rt = _m.runtime
    await rt.wifi_mgr.scan(demo_mode=rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/wifi/walk/start", response_model=TesterSnapshot)
async def api_wifi_walk_start(req: WifiWalkRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        await rt.wifi_mgr.start_walk(req.bssid, demo_mode=rt.demo_mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/wifi/walk/stop", response_model=TesterSnapshot)
async def api_wifi_walk_stop():
    from .. import main as _m

    rt = _m.runtime
    rt.wifi_mgr.stop_walk()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/wifi/client/status", response_model=WifiClientState)
async def api_wifi_client_status():
    from .. import main as _m

    return await _m.runtime._get_wifi_client(force=True)


@router.post("/api/wifi/client/scan", response_model=TesterSnapshot)
async def api_wifi_client_scan():
    from .. import main as _m

    rt = _m.runtime
    await rt.wifi_client.refresh_status(demo_mode=rt.demo_mode, rescan=True)
    rt._last_wcli_poll_ts = time.monotonic()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/wifi/client/connect", response_model=TesterSnapshot)
async def api_wifi_client_connect(req: WifiConnectRequest):
    from .. import main as _m

    rt = _m.runtime
    rt.wifi_mgr.stop_walk(notify=False)
    try:
        await rt.wifi_client.connect(
            ssid=req.ssid,
            password=req.password,
            hidden=req.hidden,
            profile_name=req.profile_name,
            demo_mode=rt.demo_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    rt._last_wcli_poll_ts = time.monotonic()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/wifi/client/disconnect", response_model=TesterSnapshot)
async def api_wifi_client_disconnect():
    from .. import main as _m

    rt = _m.runtime
    await rt.wifi_client.disconnect(demo_mode=rt.demo_mode)
    rt._last_wcli_poll_ts = time.monotonic()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/wifi/client/forget", response_model=TesterSnapshot)
async def api_wifi_client_forget(req: WifiForgetRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        await rt.wifi_client.forget_profile(
            uuid=req.uuid, name=req.name, demo_mode=rt.demo_mode
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    rt._last_wcli_poll_ts = time.monotonic()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap

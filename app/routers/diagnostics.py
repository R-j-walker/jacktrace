import asyncio
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Body, HTTPException

from ..blinker import _exec_net_cmd
from ..diagnostics import validate_host_target
from ..host_inspect import inspect_host_deep, send_wol_packet
from ..models import HostInspectResult, TesterSnapshot
from ..schemas import (
    AutoTestConfigRequest,
    HostInspectRequest,
    HostWolRequest,
    IperfClientRequest,
    IperfServerRequest,
    IperfTargetsRequest,
    SnmpQueryRequest,
    SpeedTestRequest,
    TargetRequest,
    VlanPresetsRequest,
    VlanProbeRequest,
)

router = APIRouter()


@router.post("/api/autotest/config", response_model=TesterSnapshot)
async def api_autotest_config(req: AutoTestConfigRequest):
    from .. import main as _m

    rt = _m.runtime
    rt.autotest_profile = "lan_only" if req.profile == "lan_only" else "standard"
    rt.autotest_auto_log = bool(req.auto_log)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/autotest/run", response_model=TesterSnapshot)
async def api_autotest_run():
    from .. import main as _m

    rt = _m.runtime
    if not rt.demo_mode:
        await asyncio.to_thread(_exec_net_cmd, ["lldpcli", "update"])
        if rt._cached_l3.ipv4_address not in ("—", "") and not rt._cached_l3.ipv4_address.startswith("169.254."):
            asyncio.create_task(rt.run_dhcp_security_probe())
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/ping/start", response_model=TesterSnapshot)
async def api_diag_ping_start(req: TargetRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.start_ping(req.target, rt.iface, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/ping/stop", response_model=TesterSnapshot)
async def api_diag_ping_stop():
    from .. import main as _m

    rt = _m.runtime
    rt.diag.stop_ping()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/traceroute", response_model=TesterSnapshot)
async def api_diag_traceroute(req: TargetRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.run_traceroute(req.target, rt.iface, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/speedtest", response_model=TesterSnapshot)
async def api_diag_speedtest(req: Optional[SpeedTestRequest] = Body(default=None)):
    from .. import main as _m

    rt = _m.runtime
    iface_mode = req.iface_mode if req else "auto"
    await rt.diag.run_speedtest(
        rt.iface,
        rt.demo_mode,
        iface_mode=iface_mode,
        wifi_iface=rt.wifi_iface,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/client", response_model=TesterSnapshot)
async def api_diag_iperf_client(req: IperfClientRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.run_iperf_client(req.target, req.duration_sec, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/server", response_model=TesterSnapshot)
async def api_diag_iperf_server(req: IperfServerRequest):
    from .. import main as _m

    rt = _m.runtime
    bind_ip = rt.latest_snapshot.l3.ipv4_address
    await asyncio.to_thread(rt.diag.toggle_iperf_server, req.enable, bind_ip, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/targets", response_model=TesterSnapshot)
async def api_diag_iperf_targets(req: IperfTargetsRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        await asyncio.to_thread(rt.diag.set_iperf_targets, req.targets)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/mtu", response_model=TesterSnapshot)
async def api_diag_mtu(req: TargetRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.run_mtu_test(req.target, rt.iface, rt.demo_mode)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/scan/start", response_model=TesterSnapshot)
async def api_start_scan():
    from .. import main as _m

    rt = _m.runtime
    if not rt.demo_mode:
        asyncio.create_task(rt.run_subnet_scan())
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/security/probe", response_model=TesterSnapshot)
async def api_probe_security():
    from .. import main as _m

    rt = _m.runtime
    if not rt.demo_mode:
        asyncio.create_task(rt.run_dhcp_security_probe())
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/vlan/presets", response_model=TesterSnapshot)
async def api_vlan_presets(req: VlanPresetsRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        await asyncio.to_thread(rt.vlan_prober.set_presets, req.vlans)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/vlan/probe", response_model=TesterSnapshot)
async def api_vlan_probe(req: VlanProbeRequest):
    from .. import main as _m

    rt = _m.runtime
    cur = rt.latest_snapshot
    try:
        await rt.vlan_prober.run_probe(
            iface=rt.iface,
            local_mac=cur.link.mac_address,
            observed_vlans=cur.vlan.tagged_vlans,
            demo_mode=rt.demo_mode,
            override_presets=req.vlans,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/snmp/query", response_model=TesterSnapshot)
async def api_snmp_query(req: SnmpQueryRequest):
    from .. import main as _m

    rt = _m.runtime
    cur = rt.latest_snapshot
    raw_target = (req.target_ip or cur.switch.mgmt_ip or "").strip()
    if raw_target and raw_target != "—":
        try:
            target = validate_host_target(raw_target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        target = raw_target
    await rt.snmp_mgr.query(
        target_ip=target,
        community=req.community,
        port_id=cur.switch.port_id,
        port_number=cur.switch.panel.port_number,
        demo_mode=rt.demo_mode,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/host/inspect", response_model=HostInspectResult)
async def api_host_inspect(req: HostInspectRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        clean_ip = validate_host_target(req.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    existing = next((h for h in rt.latest_snapshot.scan.hosts if h.ip == clean_ip), None)
    return await inspect_host_deep(clean_ip, existing, rt.demo_mode)


@router.post("/api/host/wol")
async def api_host_wol(req: HostWolRequest):
    from .. import main as _m

    rt = _m.runtime
    try:
        if rt.demo_mode:
            from ..host_inspect import build_wol_magic_packet
            build_wol_magic_packet(req.mac)
            ok = True
        else:
            ok = await asyncio.to_thread(send_wol_packet, req.mac)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "ok": ok,
        "ip": req.ip,
        "mac": req.mac,
        "sent_at": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }

import asyncio
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import StreamingResponse

from ..blinker import _exec_net_cmd
from ..deps import get_runtime
from ..diagnostics import validate_host_target
from ..host_inspect import build_wol_magic_packet, inspect_host_deep, send_wol_packet
from ..models import HostInspectResult, ServiceBrowserState, TesterSnapshot
from ..schemas import (
    AutoTestConfigRequest,
    BurnInMarkerRequest,
    BurnInStartRequest,
    DnsLookupRequest,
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
async def api_autotest_config(req: AutoTestConfigRequest, rt=Depends(get_runtime)):
    rt.autotest_profile = "lan_only" if req.profile == "lan_only" else "standard"
    rt.autotest_auto_log = bool(req.auto_log)
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/autotest/run", response_model=TesterSnapshot)
async def api_autotest_run(rt=Depends(get_runtime)):
    if not rt.demo_mode:
        await asyncio.to_thread(_exec_net_cmd, ["lldpcli", "update"])
        if rt._cached_l3.ipv4_address not in ("—", "") and not rt._cached_l3.ipv4_address.startswith("169.254."):
            asyncio.create_task(rt.run_dhcp_security_probe())
    snap = await rt.collect_snapshot(force_l3=True)
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/ping/start", response_model=TesterSnapshot)
async def api_diag_ping_start(req: TargetRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.start_ping(
        req.target,
        rt.iface,
        rt.demo_mode,
        iface_mode=req.iface_mode,
        wifi_iface=rt.wifi_iface,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/ping/stop", response_model=TesterSnapshot)
async def api_diag_ping_stop(rt=Depends(get_runtime)):
    rt.diag.stop_ping()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/traceroute", response_model=TesterSnapshot)
async def api_diag_traceroute(req: TargetRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.run_traceroute(
        req.target,
        rt.iface,
        rt.demo_mode,
        iface_mode=req.iface_mode,
        wifi_iface=rt.wifi_iface,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/speedtest", response_model=TesterSnapshot)
async def api_diag_speedtest(
    req: Optional[SpeedTestRequest] = Body(default=None),
    rt=Depends(get_runtime),
):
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
async def api_diag_iperf_client(req: IperfClientRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    cur = rt.latest_snapshot
    await rt.diag.run_iperf_client(
        req.target,
        req.duration_sec,
        rt.demo_mode,
        port=req.port,
        bind_ip=cur.l3.ipv4_address,
        subnet_cidr=cur.l3.subnet_cidr,
        mode=req.mode,
        streams=req.streams,
        udp_bitrate_mbps=req.udp_bitrate_mbps,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/server", response_model=TesterSnapshot)
async def api_diag_iperf_server(req: IperfServerRequest, rt=Depends(get_runtime)):
    cur = rt.latest_snapshot
    bind_ip = cur.l3.ipv4_address
    hostname = cur.system.hostname
    speed_mbps = cur.link.speed_mbps
    await asyncio.to_thread(
        rt.diag.toggle_iperf_server,
        req.enable,
        bind_ip,
        rt.demo_mode,
        hostname,
        rt.iface,
        speed_mbps,
        req.advertise_mdns,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/targets", response_model=TesterSnapshot)
async def api_diag_iperf_targets(req: IperfTargetsRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(rt.diag.set_iperf_targets, req.targets)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/iperf/discover", response_model=TesterSnapshot)
async def api_diag_iperf_discover(rt=Depends(get_runtime)):
    cur = rt.latest_snapshot
    ex_ips = {cur.l3.ipv4_address} if rt.diag.iperf.server_running else set()
    ex_names = {rt.diag.iperf.mdns_service_name} if (rt.diag.iperf.server_running and rt.diag.iperf.mdns_service_name) else set()
    await rt.service_mgr.discover_iperf_peers(
        demo_mode=rt.demo_mode,
        demo_scenario=rt.demo_scenario,
        bind_ip=cur.l3.ipv4_address,
        exclude_ips=ex_ips,
        exclude_names=ex_names,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/mtr/start", response_model=TesterSnapshot)
async def api_diag_mtr_start(req: TargetRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.start_mtr(
        req.target,
        rt.iface,
        rt.demo_mode,
        iface_mode=req.iface_mode,
        wifi_iface=rt.wifi_iface,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/mtr/stop", response_model=TesterSnapshot)
async def api_diag_mtr_stop(rt=Depends(get_runtime)):
    rt.diag.stop_mtr()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/dns", response_model=TesterSnapshot)
async def api_diag_dns(req: DnsLookupRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.query)
        if req.custom_resolver.strip():
            validate_host_target(req.custom_resolver.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    cur = rt.latest_snapshot
    try:
        await rt.diag.run_dns_lookup(
            query=req.query,
            record_type=req.record_type,
            iface=rt.iface,
            demo_mode=rt.demo_mode,
            iface_mode=req.iface_mode,
            wifi_iface=rt.wifi_iface,
            custom_resolver=req.custom_resolver,
            fallback_dns=cur.l3.dns_server,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/mtu", response_model=TesterSnapshot)
async def api_diag_mtu(req: TargetRequest, rt=Depends(get_runtime)):
    try:
        validate_host_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await rt.diag.run_mtu_test(
        req.target,
        rt.iface,
        rt.demo_mode,
        iface_mode=req.iface_mode,
        wifi_iface=rt.wifi_iface,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/burnin/start", response_model=TesterSnapshot)
async def api_diag_burnin_start(req: BurnInStartRequest, rt=Depends(get_runtime)):
    cur = rt.latest_snapshot
    target = (req.target or "").strip()
    if not target or target == "gw":
        target = cur.l3.gateway_ip if cur.l3.gateway_ip not in ("", "—") else "1.1.1.1"
    try:
        if target != "—":
            validate_host_target(target)
        await rt.burnin.start(
            iface=rt.iface,
            target=target,
            duration_min=req.duration_min,
            interval_sec=req.interval_sec,
            demo_mode=rt.demo_mode,
            demo_scenario=rt.demo_scenario,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/burnin/stop", response_model=TesterSnapshot)
async def api_diag_burnin_stop(rt=Depends(get_runtime)):
    rt.burnin.stop()
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/diag/burnin/marker", response_model=TesterSnapshot)
async def api_diag_burnin_marker(req: BurnInMarkerRequest, rt=Depends(get_runtime)):
    try:
        rt.burnin.add_marker(req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/diag/burnin/export.csv")
async def api_diag_burnin_export(rt=Depends(get_runtime)):
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return StreamingResponse(
        rt.burnin.iter_csv_chunks(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="JackTrace_BurnIn_{ts}.csv"'},
    )


@router.get("/api/diag/burnin/history")
async def api_diag_burnin_history(rt=Depends(get_runtime)):
    runs = await asyncio.to_thread(rt.burnin.list_history, 20)
    return {"runs": [r.model_dump() for r in runs]}


@router.get("/api/diag/burnin/runs/{run_id}.csv")
async def api_diag_burnin_run_csv(run_id: str, rt=Depends(get_runtime)):
    try:
        chunks = rt.burnin.iter_run_csv_chunks(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return StreamingResponse(
        chunks,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="JackTrace_BurnIn_{run_id}.csv"'},
    )


@router.delete("/api/diag/burnin/runs/{run_id}", response_model=TesterSnapshot)
async def api_diag_burnin_run_delete(run_id: str, rt=Depends(get_runtime)):
    try:
        deleted = await asyncio.to_thread(rt.burnin.delete_run, run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Burn-In run not found")
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.get("/api/services", response_model=ServiceBrowserState)
async def api_services_get(rt=Depends(get_runtime)):
    return rt.service_mgr.snapshot(demo_mode=rt.demo_mode, demo_scenario=rt.demo_scenario)


@router.post("/api/services/scan", response_model=TesterSnapshot)
async def api_services_scan(rt=Depends(get_runtime)):
    await rt.service_mgr.scan_all(
        demo_mode=rt.demo_mode,
        demo_scenario=rt.demo_scenario,
        bind_ip=rt.latest_snapshot.l3.ipv4_address,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/scan/start", response_model=TesterSnapshot)
async def api_start_scan(rt=Depends(get_runtime)):
    if not rt.demo_mode:
        asyncio.create_task(rt.run_subnet_scan())
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/security/probe", response_model=TesterSnapshot)
async def api_probe_security(rt=Depends(get_runtime)):
    if not rt.demo_mode:
        asyncio.create_task(rt.run_dhcp_security_probe())
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/vlan/presets", response_model=TesterSnapshot)
async def api_vlan_presets(req: VlanPresetsRequest, rt=Depends(get_runtime)):
    try:
        await asyncio.to_thread(rt.vlan_prober.set_presets, req.vlans)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/vlan/probe", response_model=TesterSnapshot)
async def api_vlan_probe(req: VlanProbeRequest, rt=Depends(get_runtime)):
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
async def api_snmp_query(req: SnmpQueryRequest, rt=Depends(get_runtime)):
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
        version=req.version,
        v3_username=req.v3_username,
        v3_sec_level=req.v3_sec_level,
        v3_auth_proto=req.v3_auth_proto,
        v3_auth_pass=req.v3_auth_pass,
        v3_priv_proto=req.v3_priv_proto,
        v3_priv_pass=req.v3_priv_pass,
    )
    snap = await rt.collect_snapshot()
    await rt.broadcast(snap)
    return snap


@router.post("/api/host/inspect", response_model=HostInspectResult)
async def api_host_inspect(req: HostInspectRequest, rt=Depends(get_runtime)):
    try:
        clean_ip = validate_host_target(req.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    existing = next((h for h in rt.latest_snapshot.scan.hosts if h.ip == clean_ip), None)
    return await inspect_host_deep(clean_ip, existing, rt.demo_mode, iface=None if rt.demo_mode else rt.iface)


@router.post("/api/host/wol")
async def api_host_wol(req: HostWolRequest, rt=Depends(get_runtime)):
    try:
        if rt.demo_mode:
            build_wol_magic_packet(req.mac)
            ok = True
        else:
            ok = await asyncio.to_thread(send_wol_packet, req.mac, "255.255.255.255", rt.iface)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "ok": ok,
        "ip": req.ip,
        "mac": req.mac,
        "sent_at": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
    }

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import app.pentest_recon as pentest_recon
from app.pentest_recon import PentestReconManager, probe_snmp_default_communities_sync
from app.probes import parse_lldpcli_json
from app.snmp_client import encode_snmp_v2c_request
from app.vlan_probe import VlanTrunkProber


def _build_snmp_get_response(req_id: int, community: str, pairs: list[tuple[str, str]], version: int = 1) -> bytes:
    from app.snmp_client import _enc_int, _enc_tlv, encode_oid

    vbs = b"".join(_enc_tlv(0x30, encode_oid(oid) + _enc_tlv(0x04, val.encode("utf-8"))) for oid, val in pairs)
    pdu = _enc_tlv(0xA2, _enc_int(req_id) + _enc_int(0) + _enc_int(0) + _enc_tlv(0x30, vbs))
    return _enc_tlv(0x30, _enc_int(version) + _enc_tlv(0x04, community.encode("utf-8")) + pdu)


def test_parse_lldpcli_prefers_switch_over_linux_peer_any_order():
    switch_ent = {
        "via": "LLDP",
        "rid": "1",
        "chassis": {
            "Core PoE": {
                "id": {"type": "mac", "value": "02:aa:bb:cc:dd:01"},
                "descr": "GWN7806P",
                "mgmt-ip": "192.0.2.254",
                "capability": [
                    {"type": "Bridge", "enabled": True},
                    {"type": "Router", "enabled": True},
                ],
            }
        },
        "port": {
            "id": {"type": "local", "value": "eth1/0/49"},
            "descr": "Office",
        },
        "vlan": {"vlan-id": "1", "pvid": True},
        "lldp-med": {
            "device-type": "Network Connectivity Device",
            "inventory": {
                "manufacturer": "Grandstream Networks, Inc.",
                "model": "GWN7806P",
            },
        },
    }
    linux_peer_ent = {
        "via": "LLDP",
        "rid": "2",
        "chassis": {
            "peer-deb": {
                "id": {"type": "mac", "value": "02:aa:bb:cc:dd:02"},
                "descr": "Debian GNU/Linux 13 (trixie) Linux 6.12.118+deb13-amd64 #1 SMP x86_64",
                "mgmt-ip": ["192.0.2.112"],
                "capability": [
                    {"type": "Bridge", "enabled": False},
                    {"type": "Wlan", "enabled": True},
                ],
            }
        },
        "port": {
            "id": {"type": "mac", "value": "02:aa:bb:cc:dd:02"},
            "descr": "enp1s0",
        },
    }

    for order in ([switch_ent, linux_peer_ent], [linux_peer_ent, switch_ent]):
        raw = json.dumps({"lldp": {"interface": [{"eth0": e} for e in order]}})
        sw, _poe, native_vlan, _vname, _voice = parse_lldpcli_json(raw, "eth0")
        assert sw.detected is True
        assert sw.switch_name == "Core PoE"
        assert sw.model == "Grandstream GWN7806P"
        assert sw.vendor == "Grandstream Networks"
        assert sw.port_id == "eth1/0/49"
        assert sw.mgmt_ip == "192.0.2.254"
        assert native_vlan == 1


def test_parse_lldpcli_still_merges_same_switch_lldp_and_cdp():
    lldp_ent = {
        "via": "LLDP",
        "chassis": {
            "SW-01": {
                "id": {"type": "mac", "value": "02:11:22:33:44:55"},
                "descr": "Cisco Catalyst C9200L-24P-4G",
                "mgmt-ip": "192.0.2.10",
                "capability": [{"type": "Bridge", "enabled": True}],
            }
        },
        "port": {
            "id": {"type": "ifname", "value": "Gi1/0/24"},
            "power": {"supported": "yes", "enabled": "yes", "class": "class 4", "allocated": "25500"},
        },
    }
    cdp_ent = {
        "via": "CDPv2",
        "chassis": {
            "SW-01": {
                "id": {"type": "mac", "value": "02:11:22:33:44:55"},
                "descr": "Cisco IOS Software, C9200L-24P-4G",
            }
        },
        "port": {"id": {"type": "ifname", "value": "Gi1/0/24"}, "descr": "Desk 24"},
        "vlan": {"vlan-id": "40", "pvid": True},
    }
    raw = json.dumps({"lldp": {"interface": [{"eth0": [lldp_ent, cdp_ent]}]}})
    sw, poe, native_vlan, _vname, _voice = parse_lldpcli_json(raw, "eth0")
    assert sw.protocols == ["LLDP", "CDP"]
    assert sw.port_id == "Gi1/0/24"
    assert sw.port_descr == "Desk 24"
    assert poe.supported is True
    assert poe.allocated_watts == 25.5
    assert native_vlan == 40


def test_vlan_probe_allows_empty_presets_and_probes_observed(tmp_path: Path):
    cfg = tmp_path / "vlan_settings.json"
    prober = VlanTrunkProber(settings_path=cfg)
    assert len(prober.snapshot().preset_vlans) > 0

    cleaned = prober.set_presets([])
    assert cleaned == []
    assert prober.snapshot().preset_vlans == []

    # Fresh instance must reload [] instead of falling back to defaults
    reloaded = VlanTrunkProber(settings_path=cfg)
    assert reloaded.snapshot().preset_vlans == []

    res_obs = asyncio.run(
        reloaded.run_probe(
            iface="eth0",
            local_mac="02:00:00:00:00:01",
            observed_vlans=[40, 108],
            demo_mode=True,
        )
    )
    assert res_obs.preset_vlans == []
    assert [e.vlan_id for e in res_obs.results] == [40, 108]

    res_empty = asyncio.run(
        reloaded.run_probe(
            iface="eth0",
            local_mac="02:00:00:00:00:01",
            observed_vlans=[],
            demo_mode=True,
        )
    )
    assert res_empty.results == []
    assert "No detected or custom VLANs" in res_empty.error


def test_snmp_defaults_probes_beyond_16_hosts_and_supports_v1_and_v2c():
    hosts = [f"192.0.2.{i}" for i in range(1, 30)]  # 29 hosts (> 16)

    class _FakeUdpSocket:
        def __init__(self, *_a, **_kw):
            self._last_pkt = b""
            self._target = ""

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def settimeout(self, _t):
            pass

        def sendto(self, pkt, addr):
            self._last_pkt = pkt
            self._target = addr[0]

        def recvfrom(self, _buf):
            # Byte offset 4 carries SNMP version integer value (0x02 0x01 0x00=v1 or 0x01=v2c)
            is_v2c = b"\x02\x01\x01\x04\x06public" in self._last_pkt
            is_v1 = b"\x02\x01\x00\x04\x06public" in self._last_pkt
            if self._target == "192.0.2.2" and is_v2c:
                return (
                    _build_snmp_get_response(
                        4201,
                        "public",
                        [("1.3.6.1.2.1.1.5.0", "Core-V2"), ("1.3.6.1.2.1.1.1.0", "GWN7806P")],
                        version=1,
                    ),
                    (self._target, 161),
                )
            if self._target == "192.0.2.24" and is_v1:
                return (
                    _build_snmp_get_response(
                        4201,
                        "public",
                        [("1.3.6.1.2.1.1.5.0", "Legacy-V1"), ("1.3.6.1.2.1.1.1.0", "PrintServer")],
                        version=0,
                    ),
                    (self._target, 161),
                )
            raise TimeoutError("timed out")

    with patch("app.pentest_recon.socket.socket", _FakeUdpSocket):
        findings = probe_snmp_default_communities_sync(hosts, timeout=0.05)

    by_ip = {f.host_ip: f for f in findings}
    assert "192.0.2.2" in by_ip
    assert "SNMPv2c" in by_ip["192.0.2.2"].title
    assert "192.0.2.24" in by_ip
    assert "SNMPv1" in by_ip["192.0.2.24"].title
    assert "Legacy-V1" in by_ip["192.0.2.24"].detail

    # Ensure PentestReconManager.run_profile passes >16 hosts for snmp_defaults
    captured_hosts = []

    def _fake_probe(h_list, **_kw):
        captured_hosts.extend(h_list)
        return []

    mgr = PentestReconManager()
    with patch("app.pentest_recon.os.name", "posix"), patch(
        "app.pentest_recon.probe_snmp_default_communities_sync", side_effect=_fake_probe
    ):
        asyncio.run(mgr.run_profile("snmp_defaults", "192.0.2.0/24", discovered_ips=hosts, demo_mode=False))

    assert len(captured_hosts) == 29
    assert "192.0.2.24" in captured_hosts
    # Verify version=0 encoder differs cleanly from version=1
    assert encode_snmp_v2c_request("public", ["1.3.6.1.2.1.1.1.0"], version=0) != encode_snmp_v2c_request(
        "public", ["1.3.6.1.2.1.1.1.0"], version=1
    )
    assert pentest_recon is not None


def test_ui_bugfix_markers_present():
    base = Path(__file__).resolve().parent.parent
    css = (base / "static" / "style.css").read_text(encoding="utf-8")
    assert "max-width: 240px;" in css
    assert ".target-chip.vlan-chip-auto" in css

    diag_js = (base / "static" / "js" / "views_diag.js").read_text(encoding="utf-8")
    assert "vlan-chip-auto" in diag_js
    assert "if (!next.length) return;" not in diag_js

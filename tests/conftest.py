"""Pytest session fixtures to isolate persistent JackTrace runtime data from the repo's data/ directory."""

from __future__ import annotations

import pytest

import app.main as app_main
from app.audit import AuditStore
from app.burnin import BurnInMonitor
from app.sync_client import SyncManager


@pytest.fixture(scope="session", autouse=True)
def _isolate_runtime_data_dir(tmp_path_factory: pytest.TempPathFactory):
    tmp_data = tmp_path_factory.mktemp("jacktrace_test_data")
    rt = app_main.runtime

    orig_data_dir = app_main.DATA_DIR
    orig_audit_store = rt.audit_store
    orig_burnin = rt.burnin
    orig_sync_mgr = rt.sync_mgr
    orig_snmp_path = rt.snmp_mgr._settings_path
    orig_printer_path = rt.printer_mgr.settings_path
    orig_vlan_path = rt.vlan_prober._settings_path
    orig_mac_path = rt.mac_mgr.settings_path
    orig_serial_data_dir = rt.serial_mgr._data_dir
    orig_sla_paths = (rt.sla_mgr.db_path, rt.sla_mgr.settings_path)
    orig_fp_paths = (rt.floorplan_mgr.db_path, rt.floorplan_mgr.floorplans_dir)
    orig_staging_db = rt.staging_mgr.db_path

    db_path = tmp_data / "jacktrace_audit.db"
    app_main.DATA_DIR = tmp_data
    rt.audit_store = AuditStore(db_path=db_path)
    rt.burnin = BurnInMonitor(
        csv_path=tmp_data / "burnin_latest.csv",
        db_path=db_path,
        history_dir=tmp_data / "burnin_runs",
        on_change=rt.trigger_push,
    )
    rt.sync_mgr = SyncManager(
        db_path=db_path,
        settings_path=tmp_data / "sync_settings.json",
        on_change=rt.trigger_push,
    )
    rt.snmp_mgr._settings_path = tmp_data / "snmp_settings.json"
    rt.printer_mgr.settings_path = tmp_data / "printer_settings.json"
    rt.vlan_prober._settings_path = tmp_data / "vlan_settings.json"
    rt.mac_mgr.settings_path = tmp_data / "original_macs.json"
    rt.serial_mgr.set_data_dir(tmp_data)
    rt.sla_mgr.set_paths(db_path, tmp_data / "sla_settings.json")
    rt.floorplan_mgr.set_paths(db_path, tmp_data / "floorplans")
    rt.staging_mgr.set_db_path(db_path)

    try:
        yield tmp_data
    finally:
        app_main.DATA_DIR = orig_data_dir
        rt.audit_store = orig_audit_store
        rt.burnin = orig_burnin
        rt.sync_mgr = orig_sync_mgr
        rt.snmp_mgr._settings_path = orig_snmp_path
        rt.printer_mgr.settings_path = orig_printer_path
        rt.vlan_prober._settings_path = orig_vlan_path
        rt.mac_mgr.settings_path = orig_mac_path
        rt.serial_mgr.set_data_dir(orig_serial_data_dir)
        rt.sla_mgr.set_paths(*orig_sla_paths)
        rt.floorplan_mgr.set_paths(*orig_fp_paths)
        rt.staging_mgr.set_db_path(orig_staging_db)

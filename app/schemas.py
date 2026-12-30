from typing import List, Optional
from pydantic import BaseModel, Field


class AuthLoginRequest(BaseModel):
    pin: str = Field(default="", max_length=64)


class PortalTokenRequest(BaseModel):
    token: str = Field(default="", max_length=128)


class BlinkRequest(BaseModel):
    mode: str = Field(default="speed-cycle", max_length=32)


class ModeRequest(BaseModel):
    demo_mode: bool
    demo_scenario: str = Field(default="healthy_1g", max_length=64)
    iface: Optional[str] = Field(default=None, max_length=16)


class StressRequest(BaseModel):
    count: int = Field(default=20, ge=1, le=500)


class SavePortRequest(BaseModel):
    custom_label: Optional[str] = Field(default=None, max_length=48)
    notes: str = Field(default="", max_length=160)


class JobMetaRequest(BaseModel):
    job_name: str = Field(max_length=80)
    next_drop: Optional[int] = Field(default=None, ge=1, le=999999)
    clear_ports: bool = False


class HotspotRequest(BaseModel):
    enable: bool


class PcapRequest(BaseModel):
    duration_sec: float = Field(default=15.0, ge=0.0, le=3600.0)
    filter_preset: str = Field(default="all", max_length=32)


class BacklightRequest(BaseModel):
    pct: int = Field(ge=0, le=100)


class PowerRequest(BaseModel):
    action: str = Field(max_length=16)


class WiredUiRequest(BaseModel):
    allow: bool


class AutoTestConfigRequest(BaseModel):
    profile: str = Field(default="standard", max_length=32)
    auto_log: bool = False


class TargetRequest(BaseModel):
    target: str = Field(max_length=255)
    iface_mode: str = Field(default="auto", max_length=16)


class IperfClientRequest(BaseModel):
    target: str = Field(max_length=255)
    duration_sec: int = Field(default=5, ge=1, le=60)
    port: int = Field(default=5201, ge=1, le=65535)
    mode: str = Field(default="upload", max_length=24)
    streams: int = Field(default=4, ge=1, le=16)
    udp_bitrate_mbps: int = Field(default=100, ge=1, le=2500)


class IperfServerRequest(BaseModel):
    enable: bool
    advertise_mdns: bool = True


class IperfTargetsRequest(BaseModel):
    targets: List[str] = Field(max_length=24)


class WifiWalkRequest(BaseModel):
    bssid: str = Field(default="", max_length=32)
    mode: str = Field(default="bssid", max_length=16)


class WifiConnectRequest(BaseModel):
    ssid: str = Field(default="", max_length=64)
    password: Optional[str] = Field(default=None, max_length=128)
    hidden: bool = False
    profile_name: Optional[str] = Field(default=None, max_length=128)


class WifiForgetRequest(BaseModel):
    uuid: str = Field(default="", max_length=64)
    name: str = Field(default="", max_length=128)


class VlanProbeRequest(BaseModel):
    vlans: Optional[List[int]] = Field(default=None, max_length=24)


class VlanPresetsRequest(BaseModel):
    vlans: List[int] = Field(max_length=24)


class SnmpQueryRequest(BaseModel):
    target_ip: Optional[str] = Field(default=None, max_length=64)
    community: Optional[str] = Field(default=None, max_length=128)
    version: str = Field(default="v2c", max_length=8)
    v3_username: str = Field(default="", max_length=64)
    v3_sec_level: str = Field(default="authPriv", max_length=24)
    v3_auth_proto: str = Field(default="SHA", max_length=16)
    v3_auth_pass: Optional[str] = Field(default=None, max_length=128)
    v3_priv_proto: str = Field(default="AES", max_length=16)
    v3_priv_pass: Optional[str] = Field(default=None, max_length=128)


class DnsLookupRequest(BaseModel):
    query: str = Field(max_length=255)
    record_type: str = Field(default="A", max_length=12)
    iface_mode: str = Field(default="auto", max_length=16)
    custom_resolver: str = Field(default="", max_length=64)


class HostInspectRequest(BaseModel):
    ip: str = Field(max_length=255)


class HostWolRequest(BaseModel):
    ip: str = Field(max_length=255)
    mac: str = Field(max_length=32)


class AuditPrefixRequest(BaseModel):
    prefix: str = Field(max_length=24)


class AuditJobSwitchRequest(BaseModel):
    job_name: str = Field(max_length=80)
    prefix: Optional[str] = Field(default=None, max_length=24)


class AuditPortNotesRequest(BaseModel):
    notes: str = Field(default="", max_length=160)


class OrientationRequest(BaseModel):
    flipped: bool


class SyncConfigRequest(BaseModel):
    webhook_url: Optional[str] = Field(default=None, max_length=512)
    webhook_token: Optional[str] = Field(default=None, max_length=256)
    webhook_enabled: Optional[bool] = None
    netbox_url: Optional[str] = Field(default=None, max_length=512)
    netbox_token: Optional[str] = Field(default=None, max_length=256)
    netbox_enabled: Optional[bool] = None
    auto_sync_on_save: Optional[bool] = None


class SyncQueueClearRequest(BaseModel):
    only_sent: bool = False


class PrinterSelectRequest(BaseModel):
    mac: str = Field(max_length=32)
    name: str = Field(default="BT Thermal", max_length=64)
    channel: int = Field(default=1, ge=1, le=30)
    protocol: str = Field(default="auto", max_length=16)


class NicSelectRequest(BaseModel):
    iface: str = Field(max_length=16)


class TapToggleRequest(BaseModel):
    enable: bool
    nic_a: str = Field(default="eth0", max_length=16)
    nic_b: str = Field(default="eth1", max_length=16)


class SpeedTestRequest(BaseModel):
    iface_mode: str = Field(default="auto", max_length=16)


class StaticIpRequest(BaseModel):
    ip_cidr: str = Field(max_length=32)
    gateway: str = Field(default="", max_length=32)
    dns: str = Field(default="", max_length=32)


class TdrCalibrationRequest(BaseModel):
    preset: Optional[str] = Field(default=None, max_length=24)
    nvp_pct: Optional[float] = None


class Dot1xStartRequest(BaseModel):
    identity: str = Field(max_length=128)
    password: str = Field(max_length=256)
    method: str = Field(default="PEAP", max_length=16)
    ca_cert: str = Field(default="", max_length=256)
    domain_suffix_match: str = Field(default="", max_length=128)


class OverlayFsRequest(BaseModel):
    enable: bool


class PentestModeRequest(BaseModel):
    enable: bool
    authorized_ack: bool = False


class SerialConnectRequest(BaseModel):
    port: str = Field(max_length=128)
    baud: int = Field(default=9600, ge=300, le=921600)


class SerialSendRequest(BaseModel):
    data: str = Field(max_length=4096)
    append_cr: bool = False


class SerialAutobaudRequest(BaseModel):
    port: str = Field(max_length=128)


class SerialBackupConfigRequest(BaseModel):
    vendor: str = Field(default="auto", max_length=16)


class SerialMacroItem(BaseModel):
    label: str = Field(max_length=24)
    command: str = Field(max_length=160)


class SerialMacrosRequest(BaseModel):
    macros: List[SerialMacroItem] = Field(default_factory=list, max_length=12)


class TailcatStartRequest(BaseModel):
    mode: str = Field(default="web_ui", max_length=24)
    iface: Optional[str] = Field(default=None, max_length=16)


class ReconStartRequest(BaseModel):
    profile: str = Field(default="quick_banners", max_length=32)
    target: Optional[str] = Field(default=None, max_length=64)


class MacSpoofRequest(BaseModel):
    mac: Optional[str] = Field(default=None, max_length=32)
    random_local: bool = False
    label: str = Field(default="", max_length=64)


class WifiWatchRequest(BaseModel):
    ssid: str = Field(default="", max_length=64)


class GoldenBaselineCaptureRequest(BaseModel):
    port_id: Optional[int] = Field(default=None, ge=1)
    label: Optional[str] = Field(default=None, max_length=48)


class BurnInStartRequest(BaseModel):
    duration_min: int = Field(default=60, ge=1, le=1440)
    target: Optional[str] = Field(default=None, max_length=255)
    interval_sec: float = Field(default=2.0, ge=0.5, le=60.0)


class BurnInMarkerRequest(BaseModel):
    label: str = Field(default="", max_length=80)


class UpdateConfigRequest(BaseModel):
    auto_check: Optional[bool] = None
    include_prereleases: Optional[bool] = None
    check_interval_hours: Optional[int] = Field(default=None, ge=1, le=168)


class UpdateInstallRequest(BaseModel):
    allow_ephemeral_live: bool = False


class SlaConfigRequest(BaseModel):
    interval_sec: Optional[int] = Field(default=None, ge=60, le=3600)
    ping_target: Optional[str] = Field(default=None, max_length=255)
    dns_query: Optional[str] = Field(default=None, max_length=255)
    http_url: Optional[str] = Field(default=None, max_length=512)
    webhook_url: Optional[str] = Field(default=None, max_length=512)
    webhook_token: Optional[str] = Field(default=None, max_length=256)
    webhook_enabled: Optional[bool] = None
    prometheus_enabled: Optional[bool] = None
    latency_warn_ms: Optional[float] = Field(default=None, ge=10.0, le=5000.0)
    tls_warn_days: Optional[int] = Field(default=None, ge=1, le=365)


class VoipRunRequest(BaseModel):
    target: str = Field(default="1.1.1.1", max_length=255)
    sip_target: str = Field(default="", max_length=255)
    packet_count: int = Field(default=50, ge=5, le=200)
    interval_ms: int = Field(default=20, ge=10, le=200)


class VoipResponderRequest(BaseModel):
    enable: bool


class FloorplanUploadRequest(BaseModel):
    image_b64: str = Field(max_length=7_000_000)
    filename: str = Field(default="floorplan.png", max_length=128)


class FloorplanPinRequest(BaseModel):
    drop_label: str = Field(max_length=48)
    x_pct: float = Field(ge=0.0, le=100.0)
    y_pct: float = Field(ge=0.0, le=100.0)
    note: str = Field(default="", max_length=160)


class FloorplanWifiPointRequest(BaseModel):
    x_pct: float = Field(ge=0.0, le=100.0)
    y_pct: float = Field(ge=0.0, le=100.0)
    rssi_dbm: int = Field(ge=-110, le=-10)
    ssid: str = Field(default="", max_length=64)
    bssid: str = Field(default="", max_length=32)
    channel: Optional[int] = Field(default=None, ge=1, le=233)


class StagingDhcpRequest(BaseModel):
    enable: bool
    pool_start: str = Field(default="198.18.0.100", max_length=32)
    pool_end: str = Field(default="198.18.0.200", max_length=32)
    option_43: str = Field(default="", max_length=256)
    option_66: str = Field(default="", max_length=128)
    option_150: str = Field(default="", max_length=64)
    boot_file: str = Field(default="", max_length=128)
    session_name: str = Field(default="Default Bench", max_length=64)


class StagingCaptureRequest(BaseModel):
    asset_tag: str = Field(default="", max_length=48)
    notes: str = Field(default="", max_length=160)


class StagingDeviceNotesRequest(BaseModel):
    asset_tag: str = Field(default="", max_length=48)
    notes: str = Field(default="", max_length=160)

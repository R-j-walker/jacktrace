from typing import List, Optional
from pydantic import BaseModel


class AuthLoginRequest(BaseModel):
    pin: str = ""


class BlinkRequest(BaseModel):
    mode: str = "speed-cycle"


class ModeRequest(BaseModel):
    demo_mode: bool
    demo_scenario: str = "healthy_1g"
    iface: Optional[str] = None


class StressRequest(BaseModel):
    count: int = 20


class SavePortRequest(BaseModel):
    custom_label: Optional[str] = None
    notes: str = ""


class JobMetaRequest(BaseModel):
    job_name: str
    next_drop: Optional[int] = None
    clear_ports: bool = False


class HotspotRequest(BaseModel):
    enable: bool


class PcapRequest(BaseModel):
    duration_sec: float = 15.0
    filter_preset: str = "all"


class BacklightRequest(BaseModel):
    pct: int


class PowerRequest(BaseModel):
    action: str


class AutoTestConfigRequest(BaseModel):
    profile: str = "standard"
    auto_log: bool = False


class TargetRequest(BaseModel):
    target: str
    iface_mode: str = "auto"


class IperfClientRequest(BaseModel):
    target: str
    duration_sec: int = 5
    port: int = 5201
    mode: str = "upload"
    streams: int = 4
    udp_bitrate_mbps: int = 100


class IperfServerRequest(BaseModel):
    enable: bool
    advertise_mdns: bool = True


class IperfTargetsRequest(BaseModel):
    targets: List[str]


class WifiWalkRequest(BaseModel):
    bssid: str


class WifiConnectRequest(BaseModel):
    ssid: str = ""
    password: Optional[str] = None
    hidden: bool = False
    profile_name: Optional[str] = None


class WifiForgetRequest(BaseModel):
    uuid: str = ""
    name: str = ""


class VlanProbeRequest(BaseModel):
    vlans: Optional[List[int]] = None


class VlanPresetsRequest(BaseModel):
    vlans: List[int]


class SnmpQueryRequest(BaseModel):
    target_ip: Optional[str] = None
    community: str = "public"
    version: str = "v2c"
    v3_username: str = ""
    v3_sec_level: str = "authPriv"
    v3_auth_proto: str = "SHA"
    v3_auth_pass: Optional[str] = None
    v3_priv_proto: str = "AES"
    v3_priv_pass: Optional[str] = None


class DnsLookupRequest(BaseModel):
    query: str
    record_type: str = "A"
    iface_mode: str = "auto"
    custom_resolver: str = ""


class HostInspectRequest(BaseModel):
    ip: str


class HostWolRequest(BaseModel):
    ip: str
    mac: str


class AuditPrefixRequest(BaseModel):
    prefix: str


class AuditJobSwitchRequest(BaseModel):
    job_name: str
    prefix: Optional[str] = None


class AuditPortNotesRequest(BaseModel):
    notes: str = ""


class OrientationRequest(BaseModel):
    flipped: bool


class SyncConfigRequest(BaseModel):
    webhook_url: Optional[str] = None
    webhook_token: Optional[str] = None
    webhook_enabled: Optional[bool] = None
    netbox_url: Optional[str] = None
    netbox_token: Optional[str] = None
    netbox_enabled: Optional[bool] = None
    auto_sync_on_save: Optional[bool] = None


class SyncQueueClearRequest(BaseModel):
    only_sent: bool = False


class PrinterSelectRequest(BaseModel):
    mac: str
    name: str = "BT Thermal"
    channel: int = 1
    protocol: str = "auto"


class NicSelectRequest(BaseModel):
    iface: str


class TapToggleRequest(BaseModel):
    enable: bool
    nic_a: str = "eth0"
    nic_b: str = "eth1"


class SpeedTestRequest(BaseModel):
    iface_mode: str = "auto"


class StaticIpRequest(BaseModel):
    ip_cidr: str
    gateway: str = ""
    dns: str = ""


class TdrCalibrationRequest(BaseModel):
    preset: Optional[str] = None
    nvp_pct: Optional[float] = None


class Dot1xStartRequest(BaseModel):
    identity: str
    password: str
    method: str = "PEAP"


class OverlayFsRequest(BaseModel):
    enable: bool


class PentestModeRequest(BaseModel):
    enable: bool
    authorized_ack: bool = False


class SerialConnectRequest(BaseModel):
    port: str
    baud: int = 9600


class SerialSendRequest(BaseModel):
    data: str
    append_cr: bool = False


class TailcatStartRequest(BaseModel):
    mode: str = "web_ui"
    iface: Optional[str] = None


class ReconStartRequest(BaseModel):
    profile: str = "quick_banners"
    target: Optional[str] = None


class MacSpoofRequest(BaseModel):
    mac: Optional[str] = None
    random_local: bool = False
    label: str = ""


class WifiWatchRequest(BaseModel):
    ssid: str = ""


class GoldenBaselineCaptureRequest(BaseModel):
    port_id: Optional[int] = None
    label: Optional[str] = None


class BurnInStartRequest(BaseModel):
    duration_min: int = 60
    target: Optional[str] = None
    interval_sec: float = 2.0


class BurnInMarkerRequest(BaseModel):
    label: str = ""


class UpdateConfigRequest(BaseModel):
    auto_check: Optional[bool] = None
    include_prereleases: Optional[bool] = None
    check_interval_hours: Optional[int] = None


class UpdateInstallRequest(BaseModel):
    allow_ephemeral_live: bool = False

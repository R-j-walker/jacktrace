from typing import ClassVar, List, Optional
from pydantic import BaseModel, Field

from .version import APP_VERSION, DEFAULT_GITHUB_REPO


class PhysicalPanelLocation(BaseModel):
    port_number: Optional[int] = None
    total_ports: int = 24
    row_label: str = "Unknown Row"
    pair_column: Optional[int] = None
    summary: str = "Standard Switch Port"
    active_peer_ports: List[int] = Field(default_factory=list)


class PhyWiringState(BaseModel):
    supported: bool = False
    phy_name: str = "—"
    mdix_state: str = "Unknown"  # "MDI", "MDI-X", "Unknown"
    master_slave: str = "Unknown"  # "Master", "Slave", "Unknown"
    local_rx_ok: Optional[bool] = None
    remote_rx_ok: Optional[bool] = None
    descrambler_locked: Optional[bool] = None
    idle_errors: int = 0
    rx_symbol_errors: int = 0
    false_carrier_errors: int = 0
    local_rx_not_ok_count: int = 0
    remote_rx_not_ok_count: int = 0
    verdict: str = "IDLE"  # "PASS", "WARN", "FAIL", "UNPATCHED", "IDLE"
    summary: str = "Waiting for link or TDR pulse"


class SfpDomState(BaseModel):
    supported: bool = False
    present: bool = False
    vendor: str = "—"
    part_number: str = "—"
    serial_number: str = "—"
    transceiver_type: str = "—"
    connector_type: str = "—"
    reach_summary: str = "—"
    wavelength_nm: Optional[float] = None
    temp_c: Optional[float] = None
    voltage_v: Optional[float] = None
    bias_ma: Optional[float] = None
    tx_power_dbm: Optional[float] = None
    rx_power_dbm: Optional[float] = None
    tx_high_alarm_dbm: Optional[float] = None
    tx_low_alarm_dbm: Optional[float] = None
    rx_high_alarm_dbm: Optional[float] = None
    rx_low_warn_dbm: Optional[float] = None
    rx_low_alarm_dbm: Optional[float] = None
    rx_margin_warn_db: Optional[float] = None
    rx_margin_alarm_db: Optional[float] = None
    attenuation_db: Optional[float] = None
    status: str = "N/A"  # "OK" | "WARN" | "ALARM" | "N/A"


class LinkTelemetry(BaseModel):
    iface: str = "eth0"
    carrier_up: bool = False
    operstate: str = "down"
    mac_address: str = "00:00:00:00:00:00"
    speed_mbps: Optional[int] = None
    duplex: str = "Unknown"
    autoneg: bool = True
    partner_supports_1g: bool = False
    partner_advertised_modes: List[str] = Field(default_factory=list)
    local_supports_1g: bool = True
    pair_downshift_suspected: bool = False
    pair_diagnostic_note: str = "Waiting for link..."
    rx_crc_errors: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    phy_wiring: PhyWiringState = Field(default_factory=PhyWiringState)
    sfp_dom: SfpDomState = Field(default_factory=SfpDomState)


class PoeTelemetry(BaseModel):
    supported: bool = False
    enabled: bool = False
    standard: str = "None Detected"
    poe_type: str = "—"
    power_class: str = "—"
    allocated_watts: Optional[float] = None
    requested_watts: Optional[float] = None
    pse_max_watts: Optional[float] = None
    four_pair: bool = False
    power_pairs: str = "—"
    source_protocol: str = "None"


class SwitchNeighbor(BaseModel):
    detected: bool = False
    protocols: List[str] = Field(default_factory=list)
    confidence: str = "NONE"
    switch_name: str = "No Switch Detected"
    model: str = "Waiting for LLDP / CDP..."
    vendor: str = "—"
    raw_descr: str = ""
    mgmt_ip: str = "—"
    chassis_mac: str = "—"
    port_id: str = "—"
    port_descr: str = "—"
    panel: PhysicalPanelLocation = Field(default_factory=PhysicalPanelLocation)


class VlanAndNacTelemetry(BaseModel):
    native_vlan: Optional[int] = None
    native_vlan_name: str = "Untagged / Unknown"
    voice_vlan: Optional[int] = None
    tagged_vlans: List[int] = Field(default_factory=list)
    eapol_8021x_seen: bool = False
    nac_status: str = "Open (No EAPOL Challenge)"


class L3Connectivity(BaseModel):
    ipv4_address: str = "—"
    subnet_cidr: str = "—"
    dhcp_status: str = "Waiting"
    dhcp_dora_ms: Optional[float] = None
    gateway_ip: str = "—"
    gateway_ping_ms: Optional[float] = None
    dns_server: str = "—"
    dns_resolve_ms: Optional[float] = None
    internet_ok: bool = False
    http_probe_ms: Optional[float] = None
    captive_portal: bool = False
    ipv6_global: str = "—"
    ipv6_gateway: str = "—"
    ipv6_slaac_ok: bool = False
    ntp_ok: bool = False
    ntp_rtt_ms: Optional[float] = None
    ntp_server: str = "—"


class BlinkState(BaseModel):
    active: bool = False
    mode: str = "speed-cycle"
    phase: str = "idle"
    remaining_seconds: int = 0
    warning: str = ""


class StressTestResult(BaseModel):
    running: bool = False
    completed_at: Optional[str] = None
    target_ip: str = "—"
    packets_sent: int = 0
    packets_received: int = 0
    loss_percent: float = 0.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    crc_delta: int = 0
    verdict: str = "Not Run"


# ==========================================
# PHASE 3: BROADCOM BCM54213PE HARDWARE TDR
# ==========================================


class TdrPairResult(BaseModel):
    pair_name: str       # "Pair A"
    pins: str            # "Pins 1–2"
    wire_colors: str     # "White/Orange • Orange"
    status: str          # "OK", "OPEN", "SHORT", "CROSS_SHORT", "UNPROBED"
    distance_m: Optional[float] = None
    detail: str = "Not pulsed yet"


class TdrReportState(BaseModel):
    running: bool = False
    supported: bool = True
    method: str = "BCM54213PE MDIO ECD"
    phy_id: str = "—"
    tested_at: Optional[str] = None
    cable_type: str = "Cat5e (69%)"
    nvp_pct: float = 69.0
    overall_verdict: str = "NOT_RUN"  # "PASS", "WARN", "FAIL", "UNPATCHED", "NOT_RUN"
    summary: str = "Tap PULSE TDR to measure 4-pair cable length & faults"
    raw_debug: str = ""
    pairs: List[TdrPairResult] = Field(default_factory=list)


class PlatformCapabilities(BaseModel):
    platform_kind: str = "generic_linux"  # "raspberry_pi" | "x86_linux" | "generic_linux" | "demo"
    arch: str = ""
    is_raspberry_pi: bool = False
    has_battery: bool = False
    supports_backlight: bool = False
    supports_dsi_flip: bool = False
    supports_live_flip: bool = False
    supports_overlayfs: bool = False
    supports_tdr: bool = True


class SystemHealthState(BaseModel):
    hostname: str = "jacktrace"
    app_version: str = APP_VERSION
    cpu_temp_c: Optional[float] = None
    uptime_str: str = "—"
    backlight_pct: Optional[int] = None
    battery_pct: Optional[int] = None
    battery_status: str = ""
    wifi_iface: str = "wlan0"
    screen_flipped: bool = False
    reboot_required: bool = False
    overlayfs_active: bool = False
    overlayfs_pending_enable: bool = False
    wired_ui_allowed: bool = False
    capabilities: PlatformCapabilities = Field(default_factory=PlatformCapabilities)


# ==========================================
# PHASE 2: SUBNET SCANNER, SECURITY & AUDIT
# ==========================================


class DiscoveredHost(BaseModel):
    ip: str
    hostname: str = "—"
    mac: str = "—"
    vendor: str = "Unknown"
    open_ports: List[int] = Field(default_factory=list)
    role: str = "Host"
    rtt_ms: Optional[float] = None


class SubnetScanState(BaseModel):
    scanning: bool = False
    subnet: str = "—"
    last_scan_at: Optional[str] = None
    duration_s: float = 0.0
    active_count: int = 0
    hosts: List[DiscoveredHost] = Field(default_factory=list)


class DhcpOfferInfo(BaseModel):
    server_ip: str
    offered_ip: str = "—"
    server_mac: str = "—"
    vendor: str = "Unknown"
    router_ip: str = "—"
    dns_ip: str = "—"
    authorized: bool = True
    subnet_mask: str = "—"
    lease_time_s: Optional[int] = None
    domain_name: str = "—"
    ntp_server: str = "—"
    tftp_server: str = "—"
    boot_file: str = "—"
    vendor_opt43: str = "—"
    wpad_url: str = "—"


class StpBpduInfo(BaseModel):
    detected: bool = False
    protocol: str = "None"
    root_priority: Optional[int] = None
    root_mac: str = "—"
    root_path_cost: Optional[int] = None
    bridge_mac: str = "—"
    port_id: str = "—"
    bpdu_count: int = 0


class Ipv6RaSender(BaseModel):
    src_mac: str
    src_ipv6: str
    vendor: str = "Unknown"
    router_lifetime_s: int = 0
    count: int = 1


class ExposureTalker(BaseModel):
    protocol: str          # "LLMNR" | "NBT-NS" | "mDNS" | "WPAD"
    src_ip: str
    src_mac: str = "—"
    vendor: str = "Unknown"
    query: str = "—"
    risk: str = "HIGH"     # "HIGH" | "INFO"
    count: int = 1
    last_seen: str = ""


class CleartextAlert(BaseModel):
    severity: str          # "CRITICAL" | "HIGH" | "WARN"
    protocol: str          # "HTTP-BASIC" | "HTTP-AUTH" | "FTP" | "TELNET" | "SNMPv2c" | "NTLMSSP" | "SMBv1" | "MAIL" | "MQTT" | "SIP"
    src_ip: str
    dst_ip: str
    dst_port: int = 0
    detail: str
    count: int = 1
    last_seen: str = ""


class PassiveExposureState(BaseModel):
    llmnr_count: int = 0
    nbns_count: int = 0
    mdns_count: int = 0
    wpad_count: int = 0
    cleartext_count: int = 0
    talkers: List[ExposureTalker] = Field(default_factory=list)
    cleartext_alerts: List[CleartextAlert] = Field(default_factory=list)


class L2ForensicsState(BaseModel):
    stp: StpBpduInfo = Field(default_factory=StpBpduInfo)
    bcast_pps: float = 0.0
    mcast_pps: float = 0.0
    storm_detected: bool = False
    ipv6_ra_senders: List[Ipv6RaSender] = Field(default_factory=list)
    rogue_ra_detected: bool = False
    exposure: PassiveExposureState = Field(default_factory=PassiveExposureState)


class SecurityFinding(BaseModel):
    severity: str
    title: str
    detail: str


class SecurityMetricBar(BaseModel):
    name: str
    score: int
    max_score: int
    status: str


class SecurityReportState(BaseModel):
    probing: bool = False
    last_checked_at: Optional[str] = None
    score: int = 96
    grade: str = "A"
    summary: str = "Protected"
    dhcp_offers: List[DhcpOfferInfo] = Field(default_factory=list)
    rogue_dhcp_detected: bool = False
    arp_frames_checked: int = 0
    arp_conflicts: List[str] = Field(default_factory=list)
    arp_status: str = "PROTECTED"
    metrics: List[SecurityMetricBar] = Field(default_factory=list)
    findings: List[SecurityFinding] = Field(default_factory=list)
    forensics: L2ForensicsState = Field(default_factory=L2ForensicsState)


class SavedWallPort(BaseModel):
    id: int
    job_name: str
    drop_label: str
    saved_at: str
    verdict: str
    switch_name: str
    switch_model: str
    switch_ip: str
    port_id: str
    panel_summary: str
    speed_summary: str
    poe_summary: str
    vlan_summary: str
    ip_cidr: str
    gateway_summary: str
    security_grade: str
    tdr_summary: str = "—"
    notes: str = ""
    baseline_drift: str = ""
    dns_server: str = ""
    throughput_summary: str = ""
    l3_extras: str = ""


class GoldenBaseline(BaseModel):
    saved_at: str = ""
    source_label: str = ""
    switch_name: str = ""
    switch_ip: str = ""
    speed_mbps: Optional[int] = None
    duplex: str = ""
    poe_enabled: bool = False
    poe_standard: str = ""
    poe_min_watts: Optional[float] = None
    native_vlan: Optional[int] = None
    voice_vlan: Optional[int] = None
    tagged_vlans: List[int] = Field(default_factory=list)
    gateway_ip: str = ""
    dns_server: str = ""


class BaselineDriftItem(BaseModel):
    field: str
    severity: str = "WARN"  # "FAIL" | "WARN"
    expected: str = "—"
    actual: str = "—"
    message: str = ""


class BaselineDiffState(BaseModel):
    active: bool = False
    baseline: Optional[GoldenBaseline] = None
    status: str = "NONE"  # "NONE" | "MATCH" | "DRIFT" | "NO_LINK"
    drift_count: int = 0
    drifts: List[BaselineDriftItem] = Field(default_factory=list)


class PcapCaptureState(BaseModel):
    capturing: bool = False
    continuous: bool = False
    filename: str = "—"
    packets_captured: int = 0
    size_bytes: int = 0
    completed_at: Optional[str] = None
    filter_preset: str = "all"
    filter_label: str = "Full Capture"


class AutoTestJobProfile(BaseModel):
    min_speed_mbps: int = 0
    require_poe: bool = False
    expected_native_vlan: Optional[int] = None
    expected_voice_vlan: Optional[int] = None
    max_gateway_rtt_ms: float = 50.0
    require_ipv6: bool = False
    require_ntp: bool = False


class AuditJobSummary(BaseModel):
    name: str
    count: int = 0
    prefix: str = "W"
    next_drop: int = 1
    profile: AutoTestJobProfile = Field(default_factory=AutoTestJobProfile)
    has_baseline: bool = False


class AuditPortalState(BaseModel):
    job_name: str = "Site Floor Audit"
    drop_prefix: str = "W"
    next_drop_number: int = 1
    next_drop_label: str = "W-01"
    total_saved: int = 0
    pass_count: int = 0
    warn_fail_count: int = 0
    portal_url: str = "http://localhost:8080"
    companion_url: str = "http://localhost:8080/mobile"
    pdf_url: str = "http://localhost:8080/api/audit/report.pdf"
    csv_url: str = "http://localhost:8080/api/audit/report.csv"
    qr_svg_data_uri: str = ""
    wifi_ap_active: bool = False
    wifi_ssid: str = "Client Wi-Fi"
    wifi_ip: str = "—"
    pcap: PcapCaptureState = Field(default_factory=PcapCaptureState)
    recent_ports: List[SavedWallPort] = Field(default_factory=list)
    jobs: List[AuditJobSummary] = Field(default_factory=list)
    profile: AutoTestJobProfile = Field(default_factory=AutoTestJobProfile)
    baseline: Optional[GoldenBaseline] = None


# ==========================================
# MILESTONE 1: AUTOTEST & SPEED/PATH DIAG
# ==========================================


class AutoTestStep(BaseModel):
    key: str
    label: str
    status: str  # "PASS", "WARN", "FAIL", "SKIP", "WAIT"
    value: str = "—"
    detail: str = ""


class AutoTestState(BaseModel):
    profile: str = "standard"  # "standard" or "lan_only"
    auto_log: bool = False
    running: bool = False
    verdict: str = "WAITING"
    summary: str = "Plug into wall port to start AutoTest"
    passed_count: int = 0
    total_count: int = 7
    duration_s: float = 0.0
    last_run_at: Optional[str] = None
    steps: List[AutoTestStep] = Field(default_factory=list)
    job_profile: AutoTestJobProfile = Field(default_factory=AutoTestJobProfile)


class PingSample(BaseModel):
    seq: int
    ts: str
    rtt_ms: Optional[float] = None
    ok: bool = False


class PingMonitorState(BaseModel):
    running: bool = False
    target: str = "—"
    iface_mode: str = "auto"  # "auto" | "eth" | "wifi"
    egress_iface: str = "—"
    egress_ip: str = "—"
    error: str = ""
    sent: int = 0
    received: int = 0
    loss_percent: float = 0.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    samples: List[PingSample] = Field(default_factory=list)


class TracerouteHop(BaseModel):
    hop: int
    host: str = "*"
    ip: str = "*"
    rtt_ms: Optional[float] = None
    loss: bool = False


class TracerouteState(BaseModel):
    running: bool = False
    target: str = "—"
    iface_mode: str = "auto"
    egress_iface: str = "—"
    egress_ip: str = "—"
    completed_at: Optional[str] = None
    error: str = ""
    hops: List[TracerouteHop] = Field(default_factory=list)


class SpeedTestState(BaseModel):
    running: bool = False
    provider: str = "Cloudflare Edge"
    iface_mode: str = "auto"  # "auto" | "eth" | "wifi"
    egress_iface: str = "—"
    egress_ip: str = "—"
    completed_at: Optional[str] = None
    download_mbps: Optional[float] = None
    upload_mbps: Optional[float] = None
    unloaded_ms: Optional[float] = None
    loaded_ms: Optional[float] = None
    bufferbloat_grade: str = "—"
    status: str = "Ready"


class StaticIpState(BaseModel):
    iface: str = "eth0"
    mode: str = "dhcp"  # "dhcp" | "static"
    ip_cidr: str = ""
    gateway: str = ""
    dns: str = ""
    status: str = "DHCP (Auto)"
    error: str = ""


class Dot1xTestState(BaseModel):
    supported: bool = True
    active: bool = False
    iface: str = "eth0"
    method: str = "PEAP"
    identity: str = ""
    has_password: bool = False
    status: str = "Idle"  # "Idle" | "Authenticating..." | "Authenticated" | "Failed" | "Stopped"
    detail: str = "Test 802.1X EAP-PEAP on locked switch ports"


class DiscoveredService(BaseModel):
    name: str
    service_type: str
    protocol: str = "mDNS"  # "mDNS" | "SSDP"
    category: str = "other"  # "iperf3" | "printer" | "camera" | "nas" | "cast" | "network" | "other"
    host: str = "—"
    ip: str = "—"
    port: int = 0
    txt: List[str] = Field(default_factory=list)
    is_jacktrace: bool = False
    last_seen: str = ""


class ServiceBrowserState(BaseModel):
    scanning: bool = False
    last_scan_at: Optional[str] = None
    duration_s: float = 0.0
    total_count: int = 0
    iperf_count: int = 0
    error: str = ""
    services: List[DiscoveredService] = Field(default_factory=list)


class BurnInEvent(BaseModel):
    ts: str
    elapsed_s: int = 0
    kind: str = "INFO"  # "START" | "LINK_DOWN" | "LINK_UP" | "SPEED_CHANGE" | "CRC_SPIKE" | "PING_LOSS" | "JITTER_SPIKE" | "MARKER" | "STOP" | "COMPLETE"
    severity: str = "INFO"  # "INFO" | "WARN" | "FAIL"
    detail: str = ""


class BurnInSample(BaseModel):
    seq: int
    ts: str
    elapsed_s: int = 0
    carrier_up: bool = True
    speed_mbps: Optional[int] = None
    rx_crc_total: int = 0
    crc_delta: int = 0
    ping_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    ping_ok: bool = False


class BurnInRunSummary(BaseModel):
    run_id: str
    iface: str = "eth0"
    target: str = "—"
    duration_min: int = 60
    started_at: str = ""
    ended_at: Optional[str] = None
    elapsed_s: int = 0
    samples_total: int = 0
    link_flaps: int = 0
    crc_delta_total: int = 0
    loss_percent: float = 0.0
    avg_rtt_ms: Optional[float] = None
    max_rtt_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    verdict: str = "IDLE"
    csv_filename: str = ""


class BurnInState(BaseModel):
    run_id: str = ""
    running: bool = False
    iface: str = "eth0"
    target: str = "—"
    duration_min: int = 60
    interval_sec: float = 2.0
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    elapsed_s: int = 0
    remaining_s: int = 0
    samples_total: int = 0
    link_flaps: int = 0
    crc_delta_total: int = 0
    ping_sent: int = 0
    ping_lost: int = 0
    loss_percent: float = 0.0
    avg_rtt_ms: Optional[float] = None
    max_rtt_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    verdict: str = "IDLE"  # "IDLE" | "RUNNING" | "PASS" | "WARN" | "FAIL"
    recent_samples: List[BurnInSample] = Field(default_factory=list)
    events: List[BurnInEvent] = Field(default_factory=list)
    history: List[BurnInRunSummary] = Field(default_factory=list)


class IperfState(BaseModel):
    client_running: bool = False
    server_running: bool = False
    server_bind_ip: str = "—"
    server_port: int = 5201
    target: str = "—"
    mode: str = "upload"  # "upload" | "download" | "bidir" | "udp"
    streams: int = 4
    udp_bitrate_mbps: int = 100
    saved_targets: List[str] = Field(default_factory=lambda: ["192.168.0.1"])
    completed_at: Optional[str] = None
    tx_mbps: Optional[float] = None
    rx_mbps: Optional[float] = None
    retransmits: Optional[int] = None
    jitter_ms: Optional[float] = None
    lost_packets: Optional[int] = None
    lost_percent: Optional[float] = None
    status: str = "Ready"
    error: str = ""
    mdns_advertising: bool = False
    mdns_service_name: str = ""
    discovered_servers: List[DiscoveredService] = Field(default_factory=list)


class MtuTestState(BaseModel):
    running: bool = False
    target: str = "—"
    iface_mode: str = "auto"
    egress_iface: str = "—"
    egress_ip: str = "—"
    completed_at: Optional[str] = None
    max_mtu: Optional[int] = None
    jumbo_supported: bool = False
    status: str = "Ready"


class MtrHopStats(BaseModel):
    hop: int
    ip: str = "*"
    host: str = "*"
    sent: int = 0
    received: int = 0
    loss_percent: float = 0.0
    last_ms: Optional[float] = None
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None


class MtrMonitorState(BaseModel):
    running: bool = False
    discovering: bool = False
    target: str = "—"
    iface_mode: str = "auto"
    egress_iface: str = "—"
    egress_ip: str = "—"
    cycles: int = 0
    error: str = ""
    hops: List[MtrHopStats] = Field(default_factory=list)


class DnsResolverResult(BaseModel):
    label: str
    resolver_ip: str
    status: str = "OK"
    rtt_ms: Optional[float] = None
    ttl: Optional[int] = None
    records: List[str] = Field(default_factory=list)
    error: str = ""


class DnsDiagState(BaseModel):
    running: bool = False
    query: str = "google.com"
    record_type: str = "A"
    iface_mode: str = "auto"
    egress_iface: str = "—"
    egress_ip: str = "—"
    custom_resolver: str = ""
    completed_at: Optional[str] = None
    consistent: bool = True
    summary: str = "Ready"
    results: List[DnsResolverResult] = Field(default_factory=list)


class DiagnosticsState(BaseModel):
    ping: PingMonitorState = Field(default_factory=PingMonitorState)
    traceroute: TracerouteState = Field(default_factory=TracerouteState)
    speedtest: SpeedTestState = Field(default_factory=SpeedTestState)
    iperf: IperfState = Field(default_factory=IperfState)
    mtu: MtuTestState = Field(default_factory=MtuTestState)
    mtr: MtrMonitorState = Field(default_factory=MtrMonitorState)
    dns: DnsDiagState = Field(default_factory=DnsDiagState)


# ==========================================
# MILESTONE 2: WI-FI SITE SURVEY & ANALYZER
# ==========================================


class WifiNetwork(BaseModel):
    bssid: str
    ssid: str = "<Hidden>"
    vendor: str = "Unknown"
    freq_mhz: int = 2412
    channel: int = 1
    band: str = "2.4 GHz"
    width_mhz: int = 20
    center_channel: int = 1
    signal_dbm: int = -90
    quality_pct: int = 0
    security: str = "Open"
    wifi_gen: str = "Wi-Fi 4"
    associated: bool = False
    station_count: Optional[int] = None
    channel_util_pct: Optional[int] = None
    roam_caps: List[str] = Field(default_factory=list)


class WifiWalkSample(BaseModel):
    seq: int
    ts: str
    signal_dbm: Optional[int] = None
    rx_mbps: Optional[float] = None
    tx_mbps: Optional[float] = None
    bssid: str = ""
    channel: Optional[int] = None


class WifiRoamEvent(BaseModel):
    ts: str
    from_bssid: str
    to_bssid: str
    from_channel: Optional[int] = None
    to_channel: Optional[int] = None
    from_dbm: Optional[int] = None
    to_dbm: Optional[int] = None
    gap_ms: int = 0


class WifiWalkState(BaseModel):
    running: bool = False
    mode: str = "bssid"  # "bssid" | "roam"
    bssid: str = "—"
    ssid: str = "—"
    band: str = "—"
    channel: int = 0
    freq_mhz: int = 0
    current_dbm: Optional[int] = None
    min_dbm: Optional[int] = None
    max_dbm: Optional[int] = None
    avg_dbm: Optional[float] = None
    rx_mbps: Optional[float] = None
    tx_mbps: Optional[float] = None
    roam_count: int = 0
    roam_events: List[WifiRoamEvent] = Field(default_factory=list)
    samples: List[WifiWalkSample] = Field(default_factory=list)


class WifiSurveyState(BaseModel):
    scanning: bool = False
    ap_mode_blocked: bool = False
    iface: str = "wlan0"
    connected_ssid: str = "—"
    connected_bssid: str = "—"
    connected_dbm: Optional[int] = None
    connected_channel: Optional[int] = None
    last_scan_at: Optional[str] = None
    total_count: int = 0
    count_24g: int = 0
    count_5g: int = 0
    count_6g: int = 0
    best_24g_channel: Optional[int] = None
    error: str = ""
    networks: List[WifiNetwork] = Field(default_factory=list)
    walk: WifiWalkState = Field(default_factory=WifiWalkState)


class WifiClientNetwork(BaseModel):
    ssid: str
    bssid: str = "—"
    signal_pct: int = 0
    band: str = "2.4 GHz"
    security: str = "Open"
    in_use: bool = False
    saved: bool = False
    profile_name: str = ""


class WifiSavedProfile(BaseModel):
    name: str
    ssid: str
    uuid: str
    active: bool = False
    autoconnect: bool = True


class WifiClientState(BaseModel):
    available: bool = True
    iface: str = "wlan0"
    connected: bool = False
    ap_mode_active: bool = False
    active_ssid: str = "—"
    active_profile: str = ""
    ipv4: str = "—"
    signal_pct: Optional[int] = None
    busy: bool = False
    status: str = "Ready"
    error: str = ""
    last_scan_at: Optional[str] = None
    saved_profiles: List[WifiSavedProfile] = Field(default_factory=list)
    available_networks: List[WifiClientNetwork] = Field(default_factory=list)


# ==========================================
# MILESTONE 3: VLAN PROBER, SNMP & TAP HOST
# ==========================================


class VlanProbeEntry(BaseModel):
    vlan_id: int
    source: str = "preset"
    status: str = "NO_REPLY"
    dhcp_server_ip: str = "—"
    offered_ip: str = "—"
    router_ip: str = "—"
    dns_ip: str = "—"
    subnet_mask: str = "—"


class VlanProbeState(BaseModel):
    running: bool = False
    last_run_at: Optional[str] = None
    preset_vlans: List[int] = Field(default_factory=lambda: [10, 20, 30, 50, 99, 100, 200])
    results: List[VlanProbeEntry] = Field(default_factory=list)
    error: str = ""


class SnmpPortEntry(BaseModel):
    if_index: int
    port_number: Optional[int] = None
    if_name: str = "—"
    if_alias: str = ""
    oper_up: bool = False
    admin_down: bool = False
    speed_mbps: Optional[int] = None


class SnmpSwitchState(BaseModel):
    running: bool = False
    version: str = "v2c"  # "v2c" | "v3"
    community: str = ""
    has_community: bool = False
    v3_username: str = ""
    v3_sec_level: str = "authPriv"  # "noAuthNoPriv" | "authNoPriv" | "authPriv"
    v3_auth_proto: str = "SHA"      # "MD5" | "SHA" | "SHA256"
    v3_priv_proto: str = "AES"      # "AES"
    has_auth_pass: bool = False
    has_priv_pass: bool = False
    target_ip: str = "—"
    last_run_at: Optional[str] = None
    sys_name: str = "—"
    sys_descr: str = "—"
    uptime_str: str = "—"
    matched_port: str = "—"
    matched_if_name: str = "—"
    matched_if_alias: str = ""
    matched_port_macs: List[str] = Field(default_factory=list)
    if_names: List[str] = Field(default_factory=list)
    if_in_errors: Optional[int] = None
    if_out_errors: Optional[int] = None
    poe_budget_w: Optional[float] = None
    poe_draw_w: Optional[float] = None
    ports_up_count: int = 0
    ports_total_count: int = 0
    ports: List[SnmpPortEntry] = Field(default_factory=list)
    walk_method: str = "GETBULK"
    error: str = ""


class HostInspectResult(BaseModel):
    ip: str
    hostname: str = "—"
    mac: str = "—"
    vendor: str = "Unknown"
    role: str = "Host"
    rtt_ms: Optional[float] = None
    open_ports: List[int] = Field(default_factory=list)
    port_services: List[str] = Field(default_factory=list)
    http_title: str = ""
    mdns_services: List[str] = Field(default_factory=list)
    wol_sent_at: Optional[str] = None
    scanned_at: Optional[str] = None


# ==========================================
# MILESTONE 4: SYNC, BT PRINTER & MULTI-NIC TAP
# ==========================================


class SyncQueueEntry(BaseModel):
    id: int
    target: str
    drop_label: str
    job_name: str
    status: str  # "PENDING", "SENT", "FAILED"
    attempts: int = 0
    created_at: str
    last_error: str = ""


class SyncState(BaseModel):
    webhook_url: str = ""
    webhook_has_token: bool = False
    webhook_enabled: bool = False
    netbox_url: str = ""
    netbox_has_token: bool = False
    netbox_enabled: bool = False
    auto_sync_on_save: bool = False
    syncing: bool = False
    pending_count: int = 0
    sent_count: int = 0
    failed_count: int = 0
    last_sync_at: Optional[str] = None
    last_status: str = "Not configured"
    recent_queue: List[SyncQueueEntry] = Field(default_factory=list)


class BluetoothPrinterDevice(BaseModel):
    mac: str
    name: str
    paired: bool = False
    connected: bool = False
    rssi: Optional[int] = None


class PrinterState(BaseModel):
    bt_available: bool = True
    scanning: bool = False
    printing: bool = False
    selected_mac: str = ""
    selected_name: str = "Not Paired"
    rfcomm_channel: int = 1
    protocol: str = "auto"
    resolved_protocol: str = "escpos"
    devices: List[BluetoothPrinterDevice] = Field(default_factory=list)
    last_print_at: Optional[str] = None
    last_status: str = "Tap Scan to find BT thermal printer"
    last_preview: str = ""


class NicInterfaceInfo(BaseModel):
    iface: str
    mac: str = "—"
    carrier_up: bool = False
    operstate: str = "down"
    speed_mbps: Optional[int] = None
    max_speed_mbps: int = 1000
    driver: str = "unknown"
    is_usb: bool = False
    supports_2500: bool = False
    active: bool = False


class InlineTapState(BaseModel):
    active: bool = False
    bridge_iface: str = "br0"
    nic_a: str = "eth0"
    nic_b: str = ""
    eapol_lldp_passthrough: bool = True
    rx_packets: int = 0
    tx_packets: int = 0
    status: str = "Inactive"
    error: str = ""


class NetworkHardwareState(BaseModel):
    active_iface: str = "eth0"
    nics: List[NicInterfaceInfo] = Field(default_factory=list)
    tap: InlineTapState = Field(default_factory=InlineTapState)


class ReconFinding(BaseModel):
    severity: str          # "CRITICAL" | "HIGH" | "WARN" | "INFO"
    profile: str           # "quick_banners" | "smb_signing" | "tls_audit" | "snmp_defaults"
    host_ip: str
    port: int = 0
    service: str = "—"
    title: str
    detail: str


class ReconAuditState(BaseModel):
    running: bool = False
    nmap_installed: bool = False
    active_profile: str = "quick_banners"
    target: str = "—"
    last_run_at: Optional[str] = None
    duration_s: float = 0.0
    status: str = "Ready"
    error: str = ""
    findings: List[ReconFinding] = Field(default_factory=list)


class MacSpoofState(BaseModel):
    spoofed: bool = False
    iface: str = "eth0"
    original_mac: str = "—"
    current_mac: str = "—"
    cloned_label: str = ""
    status: str = "Original Hardware MAC"
    error: str = ""


class RogueApFinding(BaseModel):
    severity: str          # "CRITICAL" | "HIGH" | "WARN"
    ssid: str
    bssid: str
    vendor: str = "Unknown"
    channel: int = 0
    security: str = "—"
    signal_dbm: int = -90
    reason: str


class WifiAuditState(BaseModel):
    watch_ssid: str = ""
    rogue_count: int = 0
    weak_sec_count: int = 0
    findings: List[RogueApFinding] = Field(default_factory=list)


class PentestState(BaseModel):
    enabled: bool = False
    enabled_at: Optional[str] = None
    authorized_ack: bool = False
    active_iface: str = "eth0"
    active_mac: str = "—"
    mac_spoofed: bool = False
    usb_wifi_iface: Optional[str] = None
    passive_hits: int = 0
    cleartext_alerts: int = 0
    recon_findings: int = 0
    recon: ReconAuditState = Field(default_factory=ReconAuditState)
    mac_spoof: MacSpoofState = Field(default_factory=MacSpoofState)
    wifi_audit: WifiAuditState = Field(default_factory=WifiAuditState)


class TailcatState(BaseModel):
    installed: bool = False
    binary_path: str = ""
    running: bool = False
    mode: str = "idle"  # "idle" | "web_ui" | "pcap_stream" | "iperf" | "ssh"
    iface: str = "eth0"
    address: str = ""
    client_cmd: str = ""
    qr_svg_data_uri: str = ""
    started_at: Optional[str] = None
    status: str = "Idle"
    error: str = ""
    webhook_pushed_at: Optional[str] = None
    webhook_status: str = ""


class SerialPortInfo(BaseModel):
    device: str
    description: str = ""
    hwid: str = ""
    is_usb: bool = False


class SerialMacro(BaseModel):
    label: str
    command: str


class SerialConfigBackupInfo(BaseModel):
    filename: str
    created_at: str = ""
    size_bytes: int = 0
    lines: int = 0


class SerialConsoleState(BaseModel):
    available: bool = True
    connected: bool = False
    port: str = ""
    baud: int = 9600
    bytes_rx: int = 0
    bytes_tx: int = 0
    status: str = "Disconnected"
    error: str = ""
    ports: List[SerialPortInfo] = Field(default_factory=list)
    recent_output: str = ""
    autobaud_running: bool = False
    backup_running: bool = False
    last_backup_file: str = ""
    backups: List[SerialConfigBackupInfo] = Field(default_factory=list)
    macros: List[SerialMacro] = Field(default_factory=list)


class UpdateState(BaseModel):
    current_version: str = APP_VERSION
    repo: str = DEFAULT_GITHUB_REPO
    install_mode: str = "demo"  # "systemd" | "overlayfs_ro" | "live_usb" | "demo" | "local_dev"
    can_install: bool = False
    install_block_reason: str = ""
    auto_check: bool = True
    include_prereleases: bool = False
    check_interval_hours: int = 6
    stage: str = "idle"  # "idle" | "checking" | "downloading" | "verifying" | "extracting" | "dependencies" | "installing" | "restarting" | "error"
    busy: bool = False
    progress_pct: int = 0
    status_detail: str = "Ready"
    error: str = ""
    last_checked_at: Optional[str] = None
    update_available: bool = False
    latest_version: str = ""
    latest_tag: str = ""
    is_prerelease: bool = False
    release_title: str = ""
    release_notes: str = ""
    published_at: Optional[str] = None
    release_url: str = ""
    asset_name: str = ""
    asset_size_bytes: int = 0
    rollback_available: bool = False
    rollback_version: str = ""


# ==========================================
# PRO USE CASES: SLA, VOIP/QOS, FLOORPLAN, STAGING
# ==========================================


class SlaSample(BaseModel):
    ts: str
    up: bool = True
    ping_ms: Optional[float] = None
    dns_ms: Optional[float] = None
    http_status: Optional[int] = None
    http_ms: Optional[float] = None
    tls_days_left: Optional[int] = None
    wan_down_mbps: Optional[float] = None
    detail: str = ""


class SlaAlertEvent(BaseModel):
    ts: str
    kind: str  # "OUTAGE_START" | "OUTAGE_RECOVERED" | "HIGH_LATENCY" | "TLS_EXPIRING"
    severity: str = "WARN"  # "INFO" | "WARN" | "FAIL"
    message: str = ""
    webhook_ok: Optional[bool] = None


class SlaProbeState(BaseModel):
    running: bool = False
    interval_sec: int = 300
    ping_target: str = "1.1.1.1"
    dns_query: str = "cloudflare.com"
    http_url: str = "https://1.1.1.1"
    webhook_url: str = ""
    has_webhook_token: bool = False
    webhook_enabled: bool = False
    prometheus_enabled: bool = False
    latency_warn_ms: float = 150.0
    tls_warn_days: int = 21
    started_at: Optional[str] = None
    last_check_at: Optional[str] = None
    samples_total: int = 0
    uptime_24h_pct: Optional[float] = None
    uptime_7d_pct: Optional[float] = None
    avg_ping_ms: Optional[float] = None
    p95_ping_ms: Optional[float] = None
    outages_24h: int = 0
    last_http_status: Optional[int] = None
    tls_days_left: Optional[int] = None
    current_up: Optional[bool] = None
    status: str = "Idle"
    recent_samples: List[SlaSample] = Field(default_factory=list)
    alerts: List[SlaAlertEvent] = Field(default_factory=list)


class DscpProbeResult(BaseModel):
    name: str
    dscp_value: int
    sent_tos: int
    echoed_dscp: Optional[int] = None
    status: str = "UNVERIFIED"  # "PRESERVED" | "BLEACHED" | "REMARKED" | "UNVERIFIED" | "FAILED"
    detail: str = ""


class SipAlgResult(BaseModel):
    tested: bool = False
    target: str = "—"
    port: int = 5060
    reachable: bool = False
    rtt_ms: Optional[float] = None
    alg_detected: Optional[bool] = None
    detail: str = "Not tested"


class VoipQosState(BaseModel):
    running: bool = False
    responder_running: bool = False
    responder_port: int = 5064
    target: str = "—"
    sip_target: str = "—"
    packet_count: int = 50
    interval_ms: int = 20
    completed_at: Optional[str] = None
    mode: str = "idle"  # "idle" | "udp_echo" | "icmp_fallback" | "demo"
    sent: int = 0
    received: int = 0
    loss_percent: float = 0.0
    out_of_order_count: int = 0
    avg_rtt_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    max_jitter_ms: Optional[float] = None
    r_factor: Optional[float] = None
    mos_score: Optional[float] = None
    grade: str = "—"  # "EXCELLENT" | "GOOD" | "FAIR" | "POOR" | "—"
    dscp_results: List[DscpProbeResult] = Field(default_factory=list)
    sip_alg: SipAlgResult = Field(default_factory=SipAlgResult)
    status: str = "Ready"
    error: str = ""


class FloorplanPin(BaseModel):
    id: int
    job_name: str
    drop_label: str
    x_pct: float
    y_pct: float
    note: str = ""


class FloorplanWifiPoint(BaseModel):
    id: int
    job_name: str
    x_pct: float
    y_pct: float
    rssi_dbm: int
    ssid: str = ""
    bssid: str = ""
    channel: Optional[int] = None


class FloorplanState(BaseModel):
    job_name: str = ""
    has_image: bool = False
    image_width: int = 0
    image_height: int = 0
    updated_at: Optional[str] = None
    image_url: str = ""
    pins: List[FloorplanPin] = Field(default_factory=list)
    wifi_points: List[FloorplanWifiPoint] = Field(default_factory=list)


class StagedDevice(BaseModel):
    id: int
    session_name: str = "Default Bench"
    staged_at: str
    mac: str
    vendor: str = "Unknown"
    assigned_ip: str = "—"
    hostname: str = "—"
    vendor_class: str = ""
    lldp_info: str = "—"
    poe_summary: str = "—"
    open_ports: List[int] = Field(default_factory=list)
    asset_tag: str = ""
    notes: str = ""
    printed: bool = False


class BenchStagingState(BaseModel):
    dhcp_running: bool = False
    dhcp_iface: str = ""
    pool_start: str = "198.18.0.100"
    pool_end: str = "198.18.0.200"
    option_43: str = ""
    option_66: str = ""
    option_150: str = ""
    boot_file: str = ""
    session_name: str = "Default Bench"
    total_staged: int = 0
    status: str = "Idle"
    error: str = ""
    devices: List[StagedDevice] = Field(default_factory=list)


class TesterSnapshot(BaseModel):
    __test__: ClassVar[bool] = False
    timestamp: str
    mode: str = "live"
    demo_scenario: str = "healthy_1g"
    autotest_verdict: str = "WAITING"
    autotest_duration_s: float = 0.0
    port_session_id: int = 1
    link: LinkTelemetry
    poe: PoeTelemetry
    switch: SwitchNeighbor
    vlan: VlanAndNacTelemetry
    l3: L3Connectivity
    blink: BlinkState
    stress: StressTestResult
    tdr: TdrReportState = Field(default_factory=TdrReportState)
    system: SystemHealthState = Field(default_factory=SystemHealthState)
    scan: SubnetScanState = Field(default_factory=SubnetScanState)
    security: SecurityReportState = Field(default_factory=SecurityReportState)
    audit: AuditPortalState = Field(default_factory=AuditPortalState)
    autotest: AutoTestState = Field(default_factory=AutoTestState)
    diagnostics: DiagnosticsState = Field(default_factory=DiagnosticsState)
    wifi: WifiSurveyState = Field(default_factory=WifiSurveyState)
    vlan_probe: VlanProbeState = Field(default_factory=VlanProbeState)
    snmp: SnmpSwitchState = Field(default_factory=SnmpSwitchState)
    sync: SyncState = Field(default_factory=SyncState)
    printer: PrinterState = Field(default_factory=PrinterState)
    hw_nics: NetworkHardwareState = Field(default_factory=NetworkHardwareState)
    wifi_client: WifiClientState = Field(default_factory=WifiClientState)
    static_ip: StaticIpState = Field(default_factory=StaticIpState)
    dot1x: Dot1xTestState = Field(default_factory=Dot1xTestState)
    pentest: PentestState = Field(default_factory=PentestState)
    tailcat: TailcatState = Field(default_factory=TailcatState)
    serial: SerialConsoleState = Field(default_factory=SerialConsoleState)
    baseline_diff: BaselineDiffState = Field(default_factory=BaselineDiffState)
    burnin: BurnInState = Field(default_factory=BurnInState)
    services: ServiceBrowserState = Field(default_factory=ServiceBrowserState)
    update: UpdateState = Field(default_factory=UpdateState)
    sla: SlaProbeState = Field(default_factory=SlaProbeState)
    voip: VoipQosState = Field(default_factory=VoipQosState)
    floorplan: FloorplanState = Field(default_factory=FloorplanState)
    staging: BenchStagingState = Field(default_factory=BenchStagingState)

// JackTrace ES Module Entrypoint & Global Coordinator

import { S, H, applyThemeMode, toggleThemeMode, acceptConfirmModal, closeConfirmModal, formatRedactedJson } from './js/state.js?v=6.9';
import {
  toggleKbVirtualKeys,
  closeTouchKeyboard,
  toggleKbLayoutMode,
  kbToggleSymbols,
  kbToggleReveal,
  kbType,
  kbTypeIdx,
  kbBackspace,
  kbClear,
  kbToggleShift,
  kbSubmit,
  kbMoveCursor,
  openCmdPalette,
  closeCmdPalette,
  renderCmdPaletteResults,
  runCmdPaletteIdx,
  onCmdPaletteKey,
} from './js/keyboard.js?v=6.9';
import {
  drillAutoTestStep,
  openLiveFaultAction,
  quickHomeAction,
  renderAutoTestView,
  renderSwitchView,
  renderLinkView,
  renderHomeView,
  renderTopbar,
  setLinkTab,
  resetPhyErrors,
  copyQuickField,
  copySwitchIdentity,
  toggleBlink,
  rescanPort,
  runTdrPulse,
  runStress,
  toggleAutotestProfile,
  toggleAutotestAutoLog,
  runAutotestNow,
  setTdrPreset,
  openCustomNvp,
  toggleCableUnit,
  selectFaceplatePort,
} from './js/views_core.js?v=6.9';
import {
  renderPingCanvas,
  renderBurnInCanvas,
  renderDiagnosticsView,
  renderDnsPane,
  renderScanView,
  renderServicesPane,
  renderSecurityView,
  renderVlanProbePane,
  renderSnmpPane,
  renderWifiView,
  renderWifiChanCanvas,
  renderWifiWalkCanvas,
  setDiagTab,
  selectBurnInDuration,
  openCustomBurnInTarget,
  toggleBurnInNow,
  toggleBurnInHistory,
  deleteBurnInRun,
  addBurnInMarkerPrompt,
  discoverIperfPeersNow,
  setScanTab,
  setServiceCatFilter,
  scanServicesNow,
  launchIperfFromService,
  inspectScanHost,
  selectPingIface,
  selectPingTarget,
  openCustomPingTarget,
  togglePingMonitor,
  selectTraceIface,
  selectTraceTarget,
  openCustomTraceTarget,
  runTracerouteNow,
  toggleMtrMonitor,
  selectDnsType,
  selectDnsIface,
  openCustomDnsQuery,
  openCustomDnsResolver,
  runDnsLookupNow,
  runMtuNow,
  selectSpeedIface,
  runSpeedTestNow,
  selectIperfTarget,
  selectIperfMode,
  selectIperfStreams,
  openAddIperfTarget,
  removeIperfTarget,
  runIperfClientNow,
  toggleIperfServerNow,
  startSubnetScan,
  prevScanPage,
  nextScanPage,
  setScanRoleFilter,
  cycleScanSort,
  openScanSearch,
  clearScanSearch,
  probeSecurity,
  setSwTab,
  setSecTab,
  openAddVlanPreset,
  removeVlanPreset,
  runVlanProbeNow,
  editSnmpTarget,
  editSnmpCommunity,
  setSnmpVersion,
  editSnmpV3User,
  cycleSnmpV3SecLevel,
  cycleSnmpV3AuthProto,
  editSnmpV3AuthPass,
  editSnmpV3PrivPass,
  querySnmpNow,
  openHostModal,
  closeHostModal,
  rescanHostModal,
  sendHostWol,
  pingHostFromModal,
  traceHostFromModal,
  setWifiTab,
  setWifiBandFilter,
  setWifiGraphBand,
  scanWifiNow,
  walkWifiAp,
  walkConnectedWifi,
  startRoamWalk,
  toggleWifiWalk,
  joinSurveyWifiIdx,
  toggleHighlightWifiAp,
  openWifiSearch,
  clearWifiSearch,
  cycleWifiSort,
} from './js/views_diag.js?v=6.9';
import {
  openAuthPinModal,
  submitAuthPin,
  checkAuthStatus,
  renderAuditView,
  renderPcapPane,
  renderSyncPane,
  renderPrinterPane,
  renderNicsPane,
  renderSysNetCalPane,
  renderWifiClientPane,
  renderPdfTouchSheet,
  selectPcapFilter,
  startPcap,
  quickSavePort,
  deleteSavedPort,
  editPortNotes,
  editPortNotesByIdx,
  deleteSavedPortByIdx,
  switchAuditJob,
  openRenameJobKeyboard,
  openNewJobKeyboard,
  deleteActiveAuditJob,
  setDropPrefix,
  clearAuditJob,
  openJobProfileModal,
  closeJobProfileModal,
  setJobProfSpeed,
  setJobProfRtt,
  toggleJobProfBool,
  editJobProfVlan,
  saveJobProfileNow,
  resetJobProfileNow,
  setPdfTab,
  openPdfReport,
  openAuditPortalLink,
  closePdfReport,
  toggleHotspot,
  toggleSysModal,
  closeSysModal,
  setSysTab,
  editStaticIpCidr,
  editStaticGw,
  editStaticDns,
  applyStaticIpNow,
  revertDhcpNow,
  renewDhcpNow,
  downloadDiagBundle,
  editDot1xIdentity,
  editDot1xPassword,
  startDot1xNow,
  stopDot1xNow,
  toggleOverlayFs,
  toggleWiredUiAccess,
  setOrientation,
  openSysWifiTab,
  refreshWifiClientNow,
  scanWifiClientNow,
  joinClientSavedIdx,
  joinClientAvailIdx,
  _promptJoinSsid,
  openHiddenWifiJoin,
  disconnectWifiNow,
  forgetClientIdx,
  setAuditTab,
  editWebhookUrl,
  editWebhookToken,
  clearWebhookToken,
  toggleWebhookEnabled,
  editNetboxUrl,
  editNetboxToken,
  clearNetboxToken,
  toggleNetboxEnabled,
  testNetboxNow,
  toggleAutoSync,
  pushJobToSync,
  flushSyncNow,
  clearSyncQueueNow,
  scanPrintersNow,
  selectPrinterDevice,
  selectPrinterByIdx,
  openManualPrinterMac,
  printLiveReceiptNow,
  printSavedPort,
  printLastSavedDrop,
  refreshNicsNow,
  selectTestNic,
  toggleInlineTap,
  openSysNicsTab,
  openSysNetCalTab,
  openSysRemoteTab,
  openSysUpdateTab,
  renderUpdatePane,
  startUpdateRestartPoller,
  checkUpdatesNow,
  installUpdateNow,
  rollbackUpdateNow,
  toggleAutoUpdateCheck,
  toggleUpdatePrereleases,
  openAuditFromTap,
  setBacklight,
  powerAction,
  changeMode,
  toggleRawJson,
  enterKiosk,
  enterAppMode,
  captureGoldenBaselineNow,
  captureGoldenFromPort,
  clearGoldenBaselineNow,
  setAuditFilter,
  openAuditSearch,
  clearAuditSearch,
  prevAuditPage,
  nextAuditPage,
  openAuditActionSheet,
  closeAuditActionSheet,
  closeAuditActionSheetBackdrop,
  auditSheetSetGolden,
  auditSheetPrint,
  auditSheetEditNotes,
  auditSheetDelete,
} from './js/views_audit_sys.js?v=6.9';
import {
  applyPentestTheme,
  onModePillClick,
  closePentestGate,
  confirmEnterPentestMode,
  setPentestMode,
  startTailcat,
  stopTailcat,
  pushTailcatWebhook,
  launchTailcatPcapStream,
  setPtSniffTab,
  stopPcap,
  clearSnifferExposure,
  setPtReconTab,
  setReconProfile,
  editReconTarget,
  selectReconFindingIdx,
  selectReconTarget,
  reconInspectorSetTarget,
  reconInspectorHostModal,
  reconInspectorPing,
  runPtReconNow,
  stopPtReconNow,
  clearPtReconNow,
  cloneSelectedHostMac,
  spoofRandomLocalMac,
  editCustomSpoofMac,
  restoreOriginalMac,
  editWifiWatchSsid,
  clearWifiWatchSsid,
  togglePtPcapStream,
  togglePtInlineTap,
  copyTailcatCmd,
  renderTailcatUI,
  renderPentestViews,
  disconnectSerialWs,
  connectSerialWs,
  renderSerialPane,
  refreshSerialPorts,
  toggleSerialConnect,
  serialSendRaw,
  serialQuickCmd,
  serialSendBreak,
  serialSendCtrlC,
  serialClearTerm,
  openSerialKeyboard,
  serialDownloadLog,
  serialAutoBaud,
  serialBackupConfig,
  openAddSerialMacro,
  runSerialMacroIdx,
  deleteSerialMacroIdx,
} from './js/views_pentest_serial.js?v=6.9';
import {
  renderOpticsPane,
  renderSlaPane,
  toggleSlaProbe,
  setSlaInterval,
  editSlaTarget,
  editSlaWebhook,
  toggleSlaPrometheus,
  toggleSlaWebhook,
  testSlaWebhook,
  renderVoipPane,
  editVoipTarget,
  runVoipQosNow,
  toggleVoipResponder,
  renderFloorplanPane,
  setFloorplanMode,
  loadDemoFloorplan,
  triggerFloorplanUpload,
  handleFloorplanFileChange,
  clearFloorplanHeat,
  clearFloorplanAll,
  onFloorplanCanvasClick,
  renderStagingPane,
  toggleStagingDhcp,
  editStagingOpt,
  captureStagedDevice,
  editStagedTag,
  printStagedDevice,
  deleteStagedDevice,
  clearStagedDevices,
} from './js/views_pro.js?v=6.9';

export function toggleToolsDrawer() {
  const d = document.getElementById('tools-drawer');
  if (d) d.classList.toggle('hidden');
}

export function closeToolsDrawer() {
  const d = document.getElementById('tools-drawer');
  if (d) d.classList.add('hidden');
}

document.addEventListener('click', (ev) => {
  const drawer = document.getElementById('tools-drawer');
  const btn = document.getElementById('rail-tools');
  if (!drawer || drawer.classList.contains('hidden')) return;
  if (!drawer.contains(ev.target) && (!btn || !btn.contains(ev.target))) {
    drawer.classList.add('hidden');
  }
});

export function nav(viewId) {
  if (S.currentView === 'sw' && viewId !== 'sw') {
    S.snmpV3AuthPass = '';
    S.snmpV3PrivPass = '';
  }
  S.currentView = viewId;
  closeToolsDrawer();
  const allViews = [
    'home', 'autotest', 'sw', 'link', 'diag', 'scan', 'wifi', 'sec', 'audit', 'staging', 'serial',
    'pt-hub', 'pt-recon', 'pt-sniff', 'pt-nac', 'pt-wifi'
  ];
  allViews.forEach(v => {
    const el = document.getElementById('view-' + v);
    if (el) el.classList.toggle('active', v === viewId);
  });
  const railMap = {
    home: 'rail-home',
    autotest: 'rail-autotest',
    sw: 'rail-sw',
    link: 'rail-link',
    diag: 'rail-diag',
    scan: 'rail-scan',
    wifi: 'rail-wifi',
    sec: 'rail-sec',
    audit: S.pentestUiActive ? 'rail-pt-log' : 'rail-audit',
    staging: 'rail-staging',
    serial: 'rail-serial',
    'pt-hub': 'rail-pt-hub',
    'pt-recon': 'rail-pt-recon',
    'pt-sniff': 'rail-pt-sniff',
    'pt-nac': 'rail-pt-nac',
    'pt-wifi': 'rail-pt-wifi'
  };
  [
    'rail-home', 'rail-autotest', 'rail-sw', 'rail-link', 'rail-diag', 'rail-scan', 'rail-wifi', 'rail-sec', 'rail-audit', 'rail-staging', 'rail-serial',
    'rail-pt-hub', 'rail-pt-recon', 'rail-pt-sniff', 'rail-pt-nac', 'rail-pt-wifi', 'rail-pt-log'
  ].forEach(id => {
    const r = document.getElementById(id);
    if (r) r.classList.toggle('active', id === railMap[viewId]);
  });
  const toolsBtn = document.getElementById('rail-tools');
  if (toolsBtn) {
    toolsBtn.classList.toggle('active', ['scan', 'sec', 'serial', 'autotest', 'staging'].includes(viewId));
  }
  const titles = {
    home: 'LIVE WORKBENCH',
    autotest: 'AUTOTEST',
    sw: 'SWITCH & PORT',
    link: 'CABLE TDR & PHY',
    diag: 'SPEED & PATH',
    scan: 'SUBNET HOSTS',
    wifi: 'WI-FI SPECTRUM',
    sec: 'SECURITY & TAP',
    audit: 'AUDIT & SYNC',
    staging: 'BENCH STAGING',
    serial: 'SERIAL CONSOLE',
    'pt-hub': 'PENTEST HUB',
    'pt-recon': 'ACTIVE RECON',
    'pt-sniff': 'PASSIVE SNIFF',
    'pt-nac': 'NAC & TAP',
    'pt-wifi': 'WI-FI & ROGUE AP'
  };
  document.getElementById('top-title').textContent = titles[viewId] || 'JACKTRACE';
  if (viewId === 'serial') {
    connectSerialWs();
    refreshSerialPorts();
    requestAnimationFrame(() => {
      const term = document.getElementById('serial-term');
      if (term) term.scrollTop = term.scrollHeight;
    });
  } else {
    disconnectSerialWs();
  }
  if (S.latestSnap) {
    renderActiveView(S.latestSnap);
  }
  if (viewId === 'diag' && S.latestSnap) {
    requestAnimationFrame(() => {
      if (S.diagTab === 'ping' && S.latestSnap.diagnostics) renderPingCanvas(S.latestSnap.diagnostics.ping);
      else if (S.diagTab === 'burnin' && S.latestSnap.burnin) renderBurnInCanvas(S.latestSnap.burnin);
    });
  }
  if (viewId === 'scan' && S.scanTab === 'hosts' && S.latestSnap) {
    requestAnimationFrame(() => {
      if (S.currentView === 'scan' && S.scanTab === 'hosts' && S.latestSnap) {
        renderScanView(S.latestSnap.scan);
      }
    });
  }
  if (viewId === 'wifi' && S.latestSnap && S.latestSnap.wifi) {
    if (!S.wifiAutoScannedOnce && (!S.latestSnap.wifi.networks || !S.latestSnap.wifi.networks.length) && !S.latestSnap.wifi.scanning && !S.latestSnap.wifi.ap_mode_blocked) {
      S.wifiAutoScannedOnce = true;
      scanWifiNow();
    }
    requestAnimationFrame(() => {
      if (S.wifiTab === 'graph') renderWifiChanCanvas(S.latestSnap.wifi);
      else if (S.wifiTab === 'walk') renderWifiWalkCanvas(S.latestSnap.wifi.walk);
    });
  }
}

export function renderActiveView(s) {
  if (!s) return;
  if (S.currentView === 'home') {
    renderHomeView(s);
  } else if (S.currentView === 'autotest') {
    renderAutoTestView(s);
  } else if (S.currentView === 'sw') {
    renderSwitchView(s);
    if (S.swTab === 'vlan') renderVlanProbePane(s);
    else if (S.swTab === 'snmp') renderSnmpPane(s);
  } else if (S.currentView === 'link') {
    renderLinkView(s);
    if (S.linkActiveTab === 'optics' || (document.body.classList.contains('app-mode') && window.innerWidth >= 1080 && window.innerHeight >= 580)) {
      renderOpticsPane(s);
    }
  } else if (S.currentView === 'diag') {
    if (S.diagTab === 'sla') renderSlaPane(s.sla || {});
    else if (S.diagTab === 'voip') renderVoipPane(s.voip || {});
    else renderDiagnosticsView(s);
  } else if (S.currentView === 'scan') {
    if (S.scanTab === 'services') renderServicesPane(s.services || {});
    else renderScanView(s.scan);
  } else if (S.currentView === 'wifi') {
    renderWifiView(s.wifi || {});
  } else if (S.currentView === 'sec') {
    renderSecurityView(s.security, s.scan.active_count || 0);
    if (S.secTab === 'pcap') {
      renderNicsPane(s.hw_nics || {}, s.link || {});
      renderPcapPane(s.audit || {}, s.hw_nics || {}, s.link || {});
    }
  } else if (S.currentView === 'audit') {
    if (S.auditTab === 'log') renderAuditView(s.audit);
    else if (S.auditTab === 'map') renderFloorplanPane(s.floorplan || {});
    else if (S.auditTab === 'sync') renderSyncPane(s.sync || {});
    else if (S.auditTab === 'printer') renderPrinterPane(s.printer || {}, s.audit || {});
  } else if (S.currentView === 'staging') {
    renderStagingPane(s.staging || {});
  } else if (S.currentView === 'serial') {
    renderSerialPane(s.serial || {});
  } else if (S.currentView.startsWith('pt-')) {
    renderPentestViews(s);
    if (S.currentView === 'pt-sniff') renderTailcatUI(s);
  }

  const sysModal = document.getElementById('sys-modal');
  if (sysModal && !sysModal.classList.contains('hidden')) {
    if (S.sysTab === 'wifi') renderWifiClientPane(s.wifi_client || {});
    else if (S.sysTab === 'netcal') renderSysNetCalPane(s);
    else if (S.sysTab === 'nics') renderNicsPane(s.hw_nics || {}, s.link || {});
    else if (S.sysTab === 'remote') renderTailcatUI(s);
    else if (S.sysTab === 'update') renderUpdatePane(s.update || {});
  }
}

export function renderSnapshot(s) {
  S.latestSnap = s;
  renderTopbar(s);
  renderActiveView(s);

  const pdfModal = document.getElementById('pdf-modal');
  if (pdfModal && !pdfModal.classList.contains('hidden') && S.pdfActiveTab === 'sheet') {
    renderPdfTouchSheet();
  }

  const tc = s.tailcat || {};
  const pillTc = document.getElementById('pill-tailcat');
  if (pillTc) {
    pillTc.classList.toggle('hidden', !tc.running);
    if (tc.running) pillTc.textContent = `TC • ${String(tc.mode || '').toUpperCase()}`;
  }

  const liveSave = document.getElementById('live-btn-save');
  if (liveSave && !liveSave.dataset.toast && s.audit) {
    liveSave.textContent = `💾 LOG ${s.audit.next_drop_label}`;
  }
  const atSave = document.getElementById('at-save-title');
  if (atSave && s.audit) atSave.textContent = `SAVE ${s.audit.next_drop_label}`;
  const swSave = document.getElementById('sw-save-title');
  if (swSave && s.audit) swSave.textContent = `SAVE ${s.audit.next_drop_label}`;
  const tdrSave = document.getElementById('tdr-save-title');
  if (tdrSave && s.audit) tdrSave.textContent = `SAVE ${s.audit.next_drop_label}`;
  const secSave = document.getElementById('sec-save-title');
  if (secSave && s.audit) secSave.textContent = `SAVE ${s.audit.next_drop_label}`;
  const auditSave = document.getElementById('audit-save-title');
  if (auditSave && s.audit) auditSave.textContent = `SAVE ${s.audit.next_drop_label}`;

  if (s.system) {
    const caps = s.system.capabilities || {};
    const sysWifiIf = s.system.wifi_iface || (s.wifi && s.wifi.iface) || 'wlan0';
    const batPill = document.getElementById('pill-bat');
    if (batPill) {
      const bp = s.system.battery_pct;
      if (bp !== null && bp !== undefined) {
        const bst = String(s.system.battery_status || '').toLowerCase();
        const isChg = bst.includes('charg') && !bst.includes('discharg');
        batPill.classList.remove('hidden', 'bat-low', 'bat-warn', 'bat-chg');
        if (isChg) batPill.classList.add('bat-chg');
        else if (bp <= 15) batPill.classList.add('bat-low');
        else if (bp <= 35) batPill.classList.add('bat-warn');
        batPill.textContent = `${isChg ? '⚡' : '🔋'} ${bp}%`;
        batPill.title = `Battery: ${bp}%${s.system.battery_status ? ' (' + s.system.battery_status + ')' : ''}`;
      } else {
        batPill.classList.add('hidden');
      }
    }

    const verTag = s.system.app_version ? `v${s.system.app_version} • ` : '';
    document.getElementById('sys-host').textContent = `${s.system.hostname} • ${verTag}${s.system.uptime_str}`;
    document.getElementById('sys-temp').textContent = s.system.cpu_temp_c !== null ? `${s.system.cpu_temp_c} °C` : '—';
    const sysWlanIfEl = document.getElementById('sys-wlan-iface');
    if (sysWlanIfEl) sysWlanIfEl.textContent = sysWifiIf;
    document.getElementById('sys-wlan').textContent = `${s.audit.wifi_ssid} (${s.audit.wifi_ip})`;
    document.getElementById('sys-eth').textContent = `${s.link.iface}: ${s.l3.ipv4_address}`;

    const blSec = document.getElementById('sys-sec-backlight');
    if (blSec) blSec.classList.toggle('hidden', caps.supports_backlight === false);

    const dsiFlipSupported = caps.supports_dsi_flip !== false;
    const liveFlipSupported = Boolean(caps.supports_live_flip);
    const anyFlipSupported = dsiFlipSupported || liveFlipSupported;
    const overlaySupported = caps.supports_overlayfs !== false;
    document.getElementById('btn-ori-normal').classList.toggle('hidden', !anyFlipSupported);
    document.getElementById('btn-ori-flipped').classList.toggle('hidden', !anyFlipSupported);
    document.getElementById('btn-ori-normal').classList.toggle('active', !s.system.screen_flipped);
    document.getElementById('btn-ori-flipped').classList.toggle('active', Boolean(s.system.screen_flipped));
    document.getElementById('sys-reboot-note').classList.toggle('hidden', !s.system.reboot_required);

    const btnRo = document.getElementById('btn-sys-ro');
    if (btnRo) {
      btnRo.classList.toggle('hidden', !overlaySupported);
      const roActive = Boolean(s.system.overlayfs_active);
      const roPending = Boolean(s.system.overlayfs_pending_enable);
      btnRo.classList.toggle('active', roActive || roPending);
      btnRo.textContent = roActive
        ? '🛡 RO Root: ON'
        : (roPending ? '🛡 RO Root: REBOOT' : '🛡 RO Root: OFF');
    }
    const btnWiredUi = document.getElementById('btn-sys-wired-ui');
    if (btnWiredUi) {
      const wAllow = Boolean(s.system.wired_ui_allowed);
      btnWiredUi.classList.toggle('active', wAllow);
      btnWiredUi.textContent = wAllow ? 'Wired Web UI: ALLOWED' : 'Wired Web UI: BLOCKED';
    }
    const optsLbl = document.getElementById('sys-opts-label');
    if (optsLbl) {
      if (liveFlipSupported) {
        optsLbl.textContent = 'Display Orientation (Live Flip) & Testing Mode';
      } else if (dsiFlipSupported || overlaySupported) {
        optsLbl.textContent = 'DSI Orientation & Read-Only Root (OverlayFS)';
      } else {
        optsLbl.textContent = 'Security & Testing Mode';
      }
    }
  }

  const upd = s.update || {};
  const pillUpd = document.getElementById('pill-update');
  if (pillUpd) {
    const showUpd = Boolean(upd.update_available && upd.latest_version);
    pillUpd.classList.toggle('hidden', !showUpd);
    if (showUpd) pillUpd.textContent = `⬆ v${upd.latest_version}`;
  }
  const sysTabUpd = document.getElementById('systab-update');
  if (sysTabUpd) sysTabUpd.classList.toggle('has-update', Boolean(upd.update_available));
  const railSys = document.getElementById('rail-sys');
  if (railSys) railSys.classList.toggle('has-update', Boolean(upd.update_available));
  if (upd.stage === 'restarting') {
    startUpdateRestartPoller(upd.status_detail || 'Restarting JackTrace...');
  }

  const drawer = document.getElementById('json-drawer');
  if (!drawer.classList.contains('hidden')) {
    drawer.textContent = formatRedactedJson(s);
  }
}

function _setWsOfflineBanner(offline) {
  const banner = document.getElementById('ws-offline-banner');
  if (banner) banner.classList.toggle('hidden', !offline);
  const wsPill = document.getElementById('pill-ws');
  if (wsPill) {
    wsPill.classList.toggle('offline', Boolean(offline));
    wsPill.textContent = offline ? '● OFFLINE' : '● WS';
  }
}

export function connectWs(immediate = false) {
  if (S.wsReconnectTimer) {
    clearTimeout(S.wsReconnectTimer);
    S.wsReconnectTimer = null;
  }
  if (S.ws && (S.ws.readyState === WebSocket.OPEN || S.ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  if (immediate) S.wsRetryDelayMs = 1000;
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  S.ws = new WebSocket(`${proto}://${window.location.host}/ws`);
  S.ws.onopen = () => {
    S.wsRetryDelayMs = 1000;
    _setWsOfflineBanner(false);
  };
  S.ws.onmessage = (ev) => {
    try {
      const data = JSON.parse(ev.data);
      if (!data || typeof data !== 'object' || Array.isArray(data)) return;
      renderSnapshot(data);
    } catch (_) {}
  };
  S.ws.onerror = () => {
    try { S.ws.close(); } catch (_) {}
  };
  S.ws.onclose = (ev) => {
    S.ws = null;
    _setWsOfflineBanner(true);
    if (ev && ev.code === 1008) {
      openAuthPinModal('Session expired — enter PIN');
      return;
    }
    const delay = S.wsRetryDelayMs;
    S.wsRetryDelayMs = Math.min(10000, S.wsRetryDelayMs * 2);
    S.wsReconnectTimer = setTimeout(() => connectWs(false), delay);
  };
}

let _resizeRedrawTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(_resizeRedrawTimer);
  _resizeRedrawTimer = setTimeout(() => {
    if (S.latestSnap) renderActiveView(S.latestSnap);
  }, 120);
});

// Wire cross-module coordinator hooks
Object.assign(H, {
  nav,
  renderActiveView,
  renderSnapshot,
  connectWs,
  checkAuthStatus,
  openAuthPinModal,
  promptJoinSsid: _promptJoinSsid,
  refreshNicsNow,
  refreshWifiClientNow,
  refreshSerialPorts,
  renderSysNetCalPane,
  applyPentestTheme,
  openHostModal,
  toggleBlink,
  quickSavePort,
  runTdrPulse,
  runAutotestNow,
  runSpeedTestNow,
  setDiagTab,
  setScanTab,
  setLinkTab,
  setSecTab,
  setSwTab,
  closeToolsDrawer,
  closeSysModal,
  closeHostModal,
  closePdfReport,
  closePentestGate,
  closeJobProfileModal,
  closeAuditActionSheet,
});

function navBrandHome() {
  nav(S.pentestUiActive ? 'pt-hub' : 'home');
}

function closeCmdPaletteBackdrop(ev) {
  const modal = document.getElementById('cmd-palette-modal');
  if (ev && ev.target === modal) closeCmdPalette();
}

// Unified action registry used by delegated [data-action] dispatcher (isolated null-prototype map)
const ACTIONS = Object.assign(Object.create(null), {
  nav,
  navBrandHome,
  closeCmdPaletteBackdrop,
  toggleToolsDrawer,
  closeToolsDrawer,
  connectWs,
  renderActiveView,
  renderTopbar,
  renderSnapshot,
  acceptConfirmModal,
  closeConfirmModal,
  submitAuthPin,
  openCmdPalette,
  closeCmdPalette,
  renderCmdPaletteResults,
  runCmdPaletteIdx,
  onCmdPaletteKey,
  toggleKbVirtualKeys,
  closeTouchKeyboard,
  toggleKbLayoutMode,
  kbToggleSymbols,
  kbToggleReveal,
  kbType,
  kbTypeIdx,
  kbBackspace,
  kbClear,
  kbToggleShift,
  kbSubmit,
  kbMoveCursor,
  drillAutoTestStep,
  openLiveFaultAction,
  quickHomeAction,
  toggleThemeMode,
  toggleAutotestProfile,
  toggleAutotestAutoLog,
  runAutotestNow,
  setSwTab,
  setSecTab,
  setLinkTab,
  resetPhyErrors,
  copyQuickField,
  copySwitchIdentity,
  toggleBlink,
  rescanPort,
  runTdrPulse,
  runStress,
  setTdrPreset,
  openCustomNvp,
  toggleCableUnit,
  selectFaceplatePort,
  setDiagTab,
  selectBurnInDuration,
  openCustomBurnInTarget,
  toggleBurnInNow,
  toggleBurnInHistory,
  deleteBurnInRun,
  addBurnInMarkerPrompt,
  discoverIperfPeersNow,
  setScanTab,
  setServiceCatFilter,
  scanServicesNow,
  launchIperfFromService,
  inspectScanHost,
  selectPingIface,
  selectPingTarget,
  openCustomPingTarget,
  togglePingMonitor,
  selectTraceIface,
  selectTraceTarget,
  openCustomTraceTarget,
  runTracerouteNow,
  toggleMtrMonitor,
  selectDnsType,
  selectDnsIface,
  openCustomDnsQuery,
  openCustomDnsResolver,
  runDnsLookupNow,
  runMtuNow,
  selectSpeedIface,
  runSpeedTestNow,
  selectIperfTarget,
  selectIperfMode,
  selectIperfStreams,
  openAddIperfTarget,
  removeIperfTarget,
  runIperfClientNow,
  toggleIperfServerNow,
  startSubnetScan,
  prevScanPage,
  nextScanPage,
  setScanRoleFilter,
  cycleScanSort,
  openScanSearch,
  clearScanSearch,
  probeSecurity,
  openAddVlanPreset,
  removeVlanPreset,
  runVlanProbeNow,
  editSnmpTarget,
  editSnmpCommunity,
  setSnmpVersion,
  editSnmpV3User,
  cycleSnmpV3SecLevel,
  cycleSnmpV3AuthProto,
  editSnmpV3AuthPass,
  editSnmpV3PrivPass,
  querySnmpNow,
  openHostModal,
  closeHostModal,
  rescanHostModal,
  sendHostWol,
  pingHostFromModal,
  traceHostFromModal,
  setWifiTab,
  setWifiBandFilter,
  setWifiGraphBand,
  scanWifiNow,
  walkWifiAp,
  walkConnectedWifi,
  startRoamWalk,
  toggleWifiWalk,
  joinSurveyWifiIdx,
  toggleHighlightWifiAp,
  openWifiSearch,
  clearWifiSearch,
  cycleWifiSort,
  setAuditTab,
  selectPcapFilter,
  startPcap,
  stopPcap,
  clearSnifferExposure,
  quickSavePort,
  deleteSavedPort,
  editPortNotes,
  editPortNotesByIdx,
  deleteSavedPortByIdx,
  captureGoldenBaselineNow,
  captureGoldenFromPort,
  clearGoldenBaselineNow,
  setAuditFilter,
  openAuditSearch,
  clearAuditSearch,
  prevAuditPage,
  nextAuditPage,
  openAuditActionSheet,
  closeAuditActionSheet,
  closeAuditActionSheetBackdrop,
  auditSheetSetGolden,
  auditSheetPrint,
  auditSheetEditNotes,
  auditSheetDelete,
  switchAuditJob,
  openRenameJobKeyboard,
  openNewJobKeyboard,
  deleteActiveAuditJob,
  setDropPrefix,
  clearAuditJob,
  openJobProfileModal,
  closeJobProfileModal,
  setJobProfSpeed,
  setJobProfRtt,
  toggleJobProfBool,
  editJobProfVlan,
  saveJobProfileNow,
  resetJobProfileNow,
  setPdfTab,
  openPdfReport,
  openAuditPortalLink,
  closePdfReport,
  toggleHotspot,
  editWebhookUrl,
  editWebhookToken,
  clearWebhookToken,
  toggleWebhookEnabled,
  editNetboxUrl,
  editNetboxToken,
  clearNetboxToken,
  toggleNetboxEnabled,
  testNetboxNow,
  toggleAutoSync,
  pushJobToSync,
  flushSyncNow,
  clearSyncQueueNow,
  scanPrintersNow,
  selectPrinterDevice,
  selectPrinterByIdx,
  openManualPrinterMac,
  printLiveReceiptNow,
  printSavedPort,
  printLastSavedDrop,
  toggleSysModal,
  closeSysModal,
  setSysTab,
  openSysWifiTab,
  openSysNicsTab,
  openSysNetCalTab,
  openSysRemoteTab,
  openSysUpdateTab,
  checkUpdatesNow,
  installUpdateNow,
  rollbackUpdateNow,
  toggleAutoUpdateCheck,
  toggleUpdatePrereleases,
  openAuditFromTap,
  scanWifiClientNow,
  joinClientSavedIdx,
  joinClientAvailIdx,
  openHiddenWifiJoin,
  disconnectWifiNow,
  forgetClientIdx,
  editStaticIpCidr,
  editStaticGw,
  editStaticDns,
  applyStaticIpNow,
  revertDhcpNow,
  renewDhcpNow,
  downloadDiagBundle,
  editDot1xIdentity,
  editDot1xPassword,
  startDot1xNow,
  stopDot1xNow,
  toggleOverlayFs,
  toggleWiredUiAccess,
  setOrientation,
  refreshNicsNow,
  selectTestNic,
  toggleInlineTap,
  setBacklight,
  powerAction,
  changeMode,
  toggleRawJson,
  enterKiosk,
  enterAppMode,
  onModePillClick,
  closePentestGate,
  confirmEnterPentestMode,
  setPentestMode,
  startTailcat,
  stopTailcat,
  pushTailcatWebhook,
  launchTailcatPcapStream,
  setPtSniffTab,
  setPtReconTab,
  setReconProfile,
  editReconTarget,
  selectReconFindingIdx,
  selectReconTarget,
  reconInspectorSetTarget,
  reconInspectorHostModal,
  reconInspectorPing,
  runPtReconNow,
  stopPtReconNow,
  clearPtReconNow,
  cloneSelectedHostMac,
  spoofRandomLocalMac,
  editCustomSpoofMac,
  restoreOriginalMac,
  editWifiWatchSsid,
  clearWifiWatchSsid,
  togglePtPcapStream,
  togglePtInlineTap,
  copyTailcatCmd,
  refreshSerialPorts,
  toggleSerialConnect,
  serialSendRaw,
  serialQuickCmd,
  serialSendBreak,
  serialSendCtrlC,
  serialClearTerm,
  openSerialKeyboard,
  serialDownloadLog,
  serialAutoBaud,
  serialBackupConfig,
  openAddSerialMacro,
  runSerialMacroIdx,
  deleteSerialMacroIdx,
  renderOpticsPane,
  renderSlaPane,
  toggleSlaProbe,
  setSlaInterval,
  editSlaTarget,
  editSlaWebhook,
  toggleSlaPrometheus,
  toggleSlaWebhook,
  testSlaWebhook,
  renderVoipPane,
  editVoipTarget,
  runVoipQosNow,
  toggleVoipResponder,
  renderFloorplanPane,
  setFloorplanMode,
  loadDemoFloorplan,
  triggerFloorplanUpload,
  handleFloorplanFileChange,
  clearFloorplanHeat,
  clearFloorplanAll,
  onFloorplanCanvasClick,
  renderStagingPane,
  toggleStagingDhcp,
  editStagingOpt,
  captureStagedDevice,
  editStagedTag,
  printStagedDevice,
  deleteStagedDevice,
  clearStagedDevices,
});

function _parseDataArg(el) {
  if (!el.hasAttribute('data-arg')) return undefined;
  const raw = el.getAttribute('data-arg');
  const typ = el.getAttribute('data-arg-type');
  if (typ === 'bool') return raw === 'true';
  if (typ === 'num') return Number(raw);
  return raw;
}

function _dispatchDataAction(el, ev) {
  const actName = el.getAttribute('data-action');
  if (!actName) return;
  const fn = ACTIONS[actName];
  if (typeof fn !== 'function') return;
  if (el.getAttribute('data-prevent') === '1') ev.preventDefault();
  if (el.getAttribute('data-stop') === '1') ev.stopPropagation();
  if (actName === 'closeCmdPaletteBackdrop' || actName === 'onFloorplanCanvasClick') {
    fn(ev);
    return;
  }
  if (el.hasAttribute('data-arg')) {
    fn(_parseDataArg(el));
  } else {
    fn();
  }
}

document.addEventListener('click', (ev) => {
  const target = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
  if (!target) return;
  _dispatchDataAction(target, ev);
});

document.addEventListener('keydown', (ev) => {
  const kTarget = ev.target && ev.target.closest ? ev.target.closest('[data-keydown-action]') : null;
  if (kTarget) {
    const kAct = kTarget.getAttribute('data-keydown-action');
    const reqKey = kTarget.getAttribute('data-key');
    if ((!reqKey || ev.key === reqKey) && kAct && typeof ACTIONS[kAct] === 'function') {
      ACTIONS[kAct](ev);
    }
    return;
  }
  if (ev.key !== 'Enter' && ev.key !== ' ') return;
  const target = ev.target && ev.target.closest ? ev.target.closest('[role="button"][data-action]') : null;
  if (!target) return;
  ev.preventDefault();
  _dispatchDataAction(target, ev);
});

document.addEventListener('change', (ev) => {
  const target = ev.target && ev.target.closest ? ev.target.closest('[data-change-action]') : null;
  if (!target) return;
  const actName = target.getAttribute('data-change-action');
  if (actName && typeof ACTIONS[actName] === 'function') ACTIONS[actName](ev);
});

document.addEventListener('input', (ev) => {
  const target = ev.target && ev.target.closest ? ev.target.closest('[data-input-action]') : null;
  if (!target) return;
  const actName = target.getAttribute('data-input-action');
  if (actName && typeof ACTIONS[actName] === 'function') ACTIONS[actName](ev);
});

// Show Phone Companion hint bar automatically on narrow portrait phones (outside kiosk/app mode)
function updateMobileCompanionHint() {
  const bar = document.getElementById('mobile-companion-bar');
  if (!bar) return;
  const q = new URLSearchParams(window.location.search);
  const blocked = document.body.classList.contains('kiosk-mode')
    || document.body.classList.contains('app-mode')
    || q.get('view') === 'desktop';
  const isPhonePortrait = !blocked && window.innerWidth <= 640 && window.innerHeight > window.innerWidth;
  bar.classList.toggle('hidden', !isPhonePortrait);
  if (q.has('token') && window.history && window.history.replaceState) {
    q.delete('token');
    const rest = q.toString();
    window.history.replaceState({}, '', window.location.pathname + (rest ? `?${rest}` : ''));
  }
  const link = bar.querySelector('a');
  if (link) link.href = '/mobile';
}
window.addEventListener('resize', updateMobileCompanionHint);
updateMobileCompanionHint();

// Bootstrap application
applyThemeMode();
checkAuthStatus().then((st) => {
  if (st && !st.authenticated && st.pin_required) return;
  fetch('/api/snapshot')
    .then(r => {
      if (r.status === 401) {
        openAuthPinModal('');
        return null;
      }
      return r.ok ? r.json() : null;
    })
    .then(d => { if (d) renderSnapshot(d); })
    .catch(() => {});

  connectWs();
});

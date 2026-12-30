// Shared reactive client state, DOM utilities, and API helpers for JackTrace.

export const S = {
  latestSnap: null,
  currentView: 'home',
  scanPage: 0,
  ws: null,

  // Active sub-tabs & selectors
  diagTab: 'ping',
  scanTab: 'hosts',
  serviceCatFilter: 'all',
  burninDurationMin: 60,
  burninTarget: 'gw',
  customBurninTarget: '',
  selectedScanHostIp: '',
  selectedReconFindingIdx: -1,
  selectedReconTargetIp: '',
  selectedPingTarget: 'gw',
  customPingTarget: '',
  pingIfaceMode: 'auto',
  selectedTraceTarget: '1.1.1.1',
  customTraceTarget: '',
  traceIfaceMode: 'auto',
  selectedIperfTarget: '',
  selectedIperfPort: 5201,
  iperfMode: 'upload',
  iperfStreams: 4,
  iperfUdpBitrate: 100,
  speedIfaceMode: 'auto',
  burninShowHistory: false,
  dnsQuery: 'google.com',
  dnsRecordType: 'A',
  dnsIfaceMode: 'auto',
  dnsCustomResolver: '',
  snmpVersion: 'v2c',
  snmpV3Username: '',
  snmpV3SecLevel: 'authPriv',
  snmpV3AuthProto: 'SHA',
  snmpV3AuthPass: '',
  snmpV3PrivProto: 'AES',
  snmpV3PrivPass: '',
  staticIpDraft: { ip_cidr: '192.168.0.50/24', gateway: '', dns: '' },
  dot1xDraft: { identity: '', password: '' },
  wifiTab: 'list',
  wifiBandFilter: 'ALL',
  wifiGraphBand: '2.4 GHz',
  selectedWalkBssid: '',
  wifiAutoScannedOnce: false,
  swTab: 'panel',
  customSnmpTarget: '',
  linkActiveTab: 'tdr',
  secTab: 'grade',
  auditTab: 'log',
  sysTab: 'general',
  ptSniffTab: 'exp',
  ptReconTab: 'findings',
  ptReconProfile: 'quick_banners',
  ptReconTarget: '',
  activeHostInspect: null,
  pentestUiActive: false,
  pcapFilterPreset: 'all',

  // Touch keyboard state
  kbValue: '',
  kbMode: 'text', // 'text' | 'ip' | 'hex'
  kbShift: false,
  kbSymbols: false,
  kbSecret: false,
  kbReveal: false,
  kbKeyChars: [],
  kbCallback: null,
  kbShowVirtualKeys: (() => {
    try {
      const stored = localStorage.getItem('jacktrace_kb_virtual');
      if (stored === '0' || stored === '1') return stored === '1';
    } catch (_) {}
    return !document.body.classList.contains('app-mode');
  })(),

  // Cached table rows & modal callbacks
  wifiSurveyRows: [],
  wifiClientSavedRows: [],
  wifiClientAvailRows: [],
  auditRecentRows: [],
  auditAllRows: null,
  auditAllSig: '',
  auditAllLoading: false,
  voipTarget: '1.1.1.1',
  fpMode: 'pin',
  stageOpt43: null,
  stageOpt66: null,
  stageOpt150: null,
  printerDevRows: [],
  confirmCallback: null,
  renderSigs: {},
  highlightedWifiBssid: '',
  cmdPaletteItems: [],
  cmdPaletteActiveIdx: 0,
  pdfActiveTab: 'sheet',
  liveFaultAction: '',
  cableUnit: (() => {
    try {
      return localStorage.getItem('jacktrace_cable_unit') === 'ft' ? 'ft' : 'm';
    } catch (_) {
      return 'm';
    }
  })(),
  selectedFpPort: null,
  auditFilter: 'ALL',
  auditSearch: '',
  auditPage: 0,
  auditActionPortId: null,
  scanSearch: '',
  scanRoleFilter: 'ALL',
  scanSort: 'ip',
  wifiSearch: '',
  wifiSort: 'rssi',
  themeMode: (() => {
    try {
      return localStorage.getItem('jacktrace_theme') === 'sunlight' ? 'sunlight' : 'dark';
    } catch (_) {
      return 'dark';
    }
  })(),

  // Job profile modal draft
  jobProfileDraft: {
    min_speed_mbps: 0,
    require_poe: false,
    expected_native_vlan: null,
    expected_voice_vlan: null,
    max_gateway_rtt_ms: 50.0,
    require_ipv6: false,
    require_ntp: false,
  },

  // Speed history (persisted per session across tabs)
  speedRunHistory: (() => {
    try {
      const raw = sessionStorage.getItem('jt_speed_history');
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch (_) {
      return [];
    }
  })(),

  // WebSocket & serial streaming state
  wsRetryDelayMs: 1000,
  wsReconnectTimer: null,
  serialWs: null,
  serialTextBuf: '',
  serialFlushScheduled: false,
};

// Cross-module coordinator hooks wired by static/app.js
export const H = {
  nav: () => {},
  renderActiveView: () => {},
  renderSnapshot: () => {},
  connectWs: () => {},
  checkAuthStatus: async () => ({ authenticated: true }),
  openAuthPinModal: () => {},
  promptJoinSsid: () => {},
  refreshNicsNow: () => {},
  refreshWifiClientNow: () => {},
  refreshSerialPorts: () => {},
  renderSysNetCalPane: () => {},
  applyPentestTheme: () => {},
  openHostModal: () => {},
  toggleBlink: () => {},
  quickSavePort: () => {},
  runTdrPulse: () => {},
  runAutotestNow: () => {},
  runSpeedTestNow: () => {},
  setDiagTab: () => {},
  setScanTab: () => {},
  setLinkTab: () => {},
  setSecTab: () => {},
  setSwTab: () => {},
  closeToolsDrawer: () => {},
  closeSysModal: () => {},
  closeHostModal: () => {},
  closePdfReport: () => {},
  closePentestGate: () => {},
  closeJobProfileModal: () => {},
  closeAuditActionSheet: () => {},
};

const params = new URLSearchParams(window.location.search);
if (params.get('kiosk') === '1') {
  document.body.classList.add('kiosk-mode');
} else if (params.get('mode') === 'app' || params.get('mode') === 'fluid') {
  document.body.classList.add('app-mode');
}

export function isWideAppMode() {
  return document.body.classList.contains('app-mode') && window.innerWidth >= 1080;
}

export function applyThemeMode(mode = S.themeMode) {
  const isSun = mode === 'sunlight';
  S.themeMode = isSun ? 'sunlight' : 'dark';
  document.body.classList.toggle('sunlight-mode', isSun);
  try {
    localStorage.setItem('jacktrace_theme', S.themeMode);
  } catch (_) {}
  const topBtn = document.getElementById('pill-theme');
  if (topBtn) {
    topBtn.textContent = isSun ? '🌙' : '☀';
    topBtn.title = isSun ? 'Switch to Dark Lab Theme' : 'Switch to Sunlight High-Contrast Theme';
  }
  const sysBtn = document.getElementById('btn-sys-theme');
  if (sysBtn) {
    sysBtn.textContent = isSun ? '🌙 Theme: Sunlight' : '☀ Theme: Dark Lab';
    sysBtn.classList.toggle('active', isSun);
  }
}

export function toggleThemeMode() {
  applyThemeMode(S.themeMode === 'sunlight' ? 'dark' : 'sunlight');
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export const WIFI_PALETTE = ['#f59e0b', '#4ade80', '#fb7185', '#a78bfa', '#38bdf8', '#fb923c', '#e879f9', '#2dd4bf'];
export const WIFI_PALETTE_SUN = ['#b45309', '#15803d', '#be123c', '#6d28d9', '#0369a1', '#c2410c', '#a21caf', '#0f766e'];

export function getChartTheme() {
  const isSun = document.body.classList.contains('sunlight-mode');
  const isPentest = document.body.classList.contains('pentest-mode');
  if (isSun) {
    return {
      isSun: true,
      isPentest,
      bg: '#f8fafc',
      grid: '#cbd5e1',
      gridSub: '#e2e8f0',
      axis: '#475569',
      text: '#0f172a',
      muted: '#475569',
      trace: isPentest ? '#dc2626' : '#d97706',
      traceAlt: '#0284c7',
      good: '#15803d',
      warn: '#b45309',
      bad: '#dc2626',
      labelBg: '#ffffff',
      highlightStroke: '#0f172a',
      wmBoxBg: '#ffffff',
      wmBoxText: '#0f172a',
      wmIdle: '#94a3b8',
      wmNoiseBg: '#fef3c7',
      wmOpenBg: '#fee2e2',
      wmOpenUnpBg: '#fef3c7',
      wmShortBg: '#fee2e2',
      wifiPalette: WIFI_PALETTE_SUN,
    };
  }
  return {
    isSun: false,
    isPentest,
    bg: '#111214',
    grid: '#252830',
    gridSub: '#1c1f26',
    axis: '#8b909a',
    text: '#f4f4f5',
    muted: '#71717a',
    trace: isPentest ? '#ef4444' : '#f59e0b',
    traceAlt: '#38bdf8',
    good: '#4ade80',
    warn: '#facc15',
    bad: '#fda4af',
    labelBg: '#14171d',
    highlightStroke: '#ffffff',
    wmBoxBg: '#111214',
    wmBoxText: '#f4f4f5',
    wmIdle: '#2b2e36',
    wmNoiseBg: '#2a1f0a',
    wmOpenBg: '#251318',
    wmOpenUnpBg: '#261e0e',
    wmShortBg: '#3b131a',
    wifiPalette: WIFI_PALETTE,
  };
}

export function fmtDistance(meters, decimals = 1) {
  if (meters === null || meters === undefined || Number.isNaN(Number(meters))) return '—';
  const m = Number(meters);
  if (S.cableUnit === 'ft') {
    return `${(m * 3.28084).toFixed(decimals)}ft`;
  }
  return `${m.toFixed(decimals)}m`;
}

export function toggleCableUnit() {
  S.cableUnit = S.cableUnit === 'ft' ? 'm' : 'ft';
  try {
    localStorage.setItem('jacktrace_cable_unit', S.cableUnit);
  } catch (_) {}
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function signalColor(dbm) {
  const isSun = document.body.classList.contains('sunlight-mode');
  if (dbm >= -60) return isSun ? '#15803d' : '#4ade80';
  if (dbm >= -72) return isSun ? '#b45309' : '#facc15';
  return isSun ? '#dc2626' : '#f87171';
}

export function signalQualityLabel(dbm) {
  if (dbm === null || dbm === undefined) return '—';
  if (dbm >= -55) return 'EXCELLENT';
  if (dbm >= -67) return 'GOOD';
  if (dbm >= -78) return 'FAIR';
  return 'WEAK';
}

export function getScanPageSize() {
  const isApp = document.body.classList.contains('app-mode');
  const wrap = document.getElementById('scan-table-wrap');
  if (wrap && wrap.clientHeight > 60) {
    const thead = wrap.querySelector('thead');
    const theadH = thead ? thead.offsetHeight : 23;
    const sampleRow = wrap.querySelector('tbody tr:not(:has(td[colspan]))') || wrap.querySelector('tbody tr');
    let rowH = isApp ? 28 : 27;
    if (sampleRow && !sampleRow.querySelector('td[colspan]')) {
      const measured = sampleRow.getBoundingClientRect().height;
      if (measured >= 20 && measured <= 64) rowH = measured;
    }
    return Math.max(6, Math.floor((wrap.clientHeight - theadH - 2) / Math.max(22, rowH)));
  }
  const estRowH = isApp ? 28 : 27;
  const overhead = isApp ? 185 : 170;
  return Math.max(6, Math.floor((window.innerHeight - overhead) / estRowH));
}

export function sizeCanvasForDpr(canvas) {
  const rect = canvas.getBoundingClientRect();
  const w = Math.max(200, Math.round(rect.width || canvas.clientWidth || parseInt(canvas.getAttribute('width') || '692', 10)));
  const h = Math.max(110, Math.round(rect.height || canvas.clientHeight || parseInt(canvas.getAttribute('height') || '190', 10)));
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const bw = Math.round(w * dpr);
  const bh = Math.round(h * dpr);
  if (canvas.width !== bw || canvas.height !== bh) {
    canvas.width = bw;
    canvas.height = bh;
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h };
}

export function copyToClipboard(text, label = 'Copied') {
  const val = String(text || '').trim();
  if (!val || val === '—') {
    showToast('Nothing to copy yet', 'warn');
    return;
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(val).then(
      () => showToast(`${label}: ${val}`, 'ok', 2000),
      () => showToast(`${label}: ${val}`, 'info', 2200)
    );
  } else {
    showToast(`${label}: ${val}`, 'info', 2200);
  }
}

export function hasChanged(key, obj) {
  const sig = typeof obj === 'string' ? obj : JSON.stringify(obj);
  if (S.renderSigs[key] === sig) return false;
  S.renderSigs[key] = sig;
  return true;
}

export function setQrSrc(imgEl, uri) {
  if (!imgEl || !uri) return;
  const safeUri = String(uri);
  if (!/^data:image\/(svg\+xml|png);base64,[A-Za-z0-9+/=]+$/.test(safeUri)) return;
  if (imgEl.dataset.qr !== safeUri) {
    imgEl.dataset.qr = safeUri;
    imgEl.src = safeUri;
  }
}

export function showToast(message, type = 'info', durationMs = 2800) {
  const host = document.getElementById('toast-host');
  if (!host || !message) return;
  const el = document.createElement('div');
  const cls = type === 'ok' ? 'toast-ok' : (type === 'warn' ? 'toast-warn' : (type === 'err' ? 'toast-err' : ''));
  el.className = `jt-toast ${cls}`;
  el.textContent = String(message);
  host.appendChild(el);
  while (host.children.length > 3) {
    host.removeChild(host.firstChild);
  }
  setTimeout(() => {
    if (el.parentNode) el.parentNode.removeChild(el);
  }, durationMs);
}

export function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function setVerdictClass(el, verdict) {
  if (!el) return;
  el.classList.remove('verdict-pass', 'verdict-warn', 'verdict-fail');
  if (verdict === 'PASS') el.classList.add('verdict-pass');
  else if (verdict === 'WARN' || verdict === 'UNPATCHED' || verdict === 'TESTING' || verdict === 'NOT_RUN' || verdict === 'WAIT' || verdict === 'WAITING') el.classList.add('verdict-warn');
  else el.classList.add('verdict-fail');
}

export function openConfirmModal({ title, message, confirmText = 'Confirm', danger = true, onConfirm }) {
  S.confirmCallback = typeof onConfirm === 'function' ? onConfirm : null;
  const titleEl = document.getElementById('confirm-title');
  const msgEl = document.getElementById('confirm-msg');
  const okBtn = document.getElementById('confirm-ok-btn');
  const dlg = document.getElementById('confirm-dialog');
  if (titleEl) titleEl.textContent = title || 'CONFIRM ACTION';
  if (msgEl) msgEl.textContent = message || '';
  if (okBtn) {
    okBtn.textContent = confirmText;
    okBtn.className = 'sys-btn confirm-btn ' + (danger ? 'sys-danger' : 'active');
  }
  if (dlg) dlg.classList.toggle('pt-gate-dialog', Boolean(danger));
  const modal = document.getElementById('confirm-modal');
  if (modal) modal.classList.remove('hidden');
}

export function closeConfirmModal() {
  S.confirmCallback = null;
  const modal = document.getElementById('confirm-modal');
  if (modal) modal.classList.add('hidden');
}

export function acceptConfirmModal() {
  const cb = S.confirmCallback;
  closeConfirmModal();
  if (cb) cb();
}

export function recordSpeedRunHistory(spd) {
  if (!spd || spd.running || !spd.download_mbps || !spd.completed_at) return;
  const iface = spd.egress_iface || 'auto';
  const key = `${spd.completed_at}|${iface}|${spd.download_mbps}`;
  if (!S.speedRunHistory.some(r => r.key === key)) {
    S.speedRunHistory.unshift({
      key,
      iface,
      time: spd.completed_at,
      dl: spd.download_mbps,
      ul: spd.upload_mbps ?? '?',
      grade: spd.bufferbloat_grade || '—'
    });
    S.speedRunHistory = S.speedRunHistory.slice(0, 4);
    try { sessionStorage.setItem('jt_speed_history', JSON.stringify(S.speedRunHistory)); } catch (_) {}
  }
}

export function formatRedactedJson(obj) {
  try {
    const raw = JSON.stringify(obj, (k, v) => {
      if (k === 'qr_svg_data_uri' && v) return '[omitted]';
      if (typeof v === 'string' && v.includes('token=')) {
        return v.replace(/([?&]token=)[^&\s"']+/gi, '$1***REDACTED***');
      }
      return v;
    }, 2);
    return raw;
  } catch (_) {
    return '';
  }
}

export async function apiFetch(path, opts = {}) {
  const res = await fetch(path, opts);
  if (res.status === 401) {
    H.openAuthPinModal('Session locked — enter PIN to continue');
    return null;
  }
  return res;
}

export async function apiPost(path, body = {}) {
  try {
    const res = await apiFetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!res) return null;
    if (res.ok) {
      const data = await res.json();
      if (data && data.link) H.renderSnapshot(data);
      return data;
    }
    const errPayload = await res.json().catch(() => ({}));
    showToast(errPayload.detail || `Request failed (${res.status})`, 'err');
  } catch (_) {
    showToast('Connection error — check network link', 'err');
  }
  return null;
}

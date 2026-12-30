// Audit Log, Job Spec Profile, PDF Portal, PCAP Filter, Sync/NetBox, BT Printer, System Modal & Auth PIN.

import {
  S,
  H,
  esc,
  formatRedactedJson,
  hasChanged,
  setQrSrc,
  setVerdictClass,
  isWideAppMode,
  showToast,
  openConfirmModal,
  apiFetch,
  apiPost,
} from './state.js?v=6.9';
import { openTouchKeyboard } from './keyboard.js?v=6.9';

// ==================== AUTH PIN MODAL ====================
export function openAuthPinModal(msg = '') {
  const m = document.getElementById('auth-pin-modal');
  const inp = document.getElementById('auth-pin-input');
  const err = document.getElementById('auth-pin-err');
  if (err) err.textContent = msg;
  if (m) m.classList.remove('hidden');
  if (inp) {
    inp.value = '';
    setTimeout(() => inp.focus(), 50);
  }
}

export async function submitAuthPin() {
  const inp = document.getElementById('auth-pin-input');
  const err = document.getElementById('auth-pin-err');
  const pin = (inp ? inp.value : '').trim();
  if (inp) inp.value = '';
  if (!pin) {
    if (err) err.textContent = 'Enter the 6-digit PIN';
    return;
  }
  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin })
    });
    if (res.ok) {
      const m = document.getElementById('auth-pin-modal');
      if (m) m.classList.add('hidden');
      if (err) err.textContent = '';
      await checkAuthStatus();
      apiFetch('/api/snapshot').then(r => (r && r.ok) ? r.json() : null).then(d => { if (d) H.renderSnapshot(d); }).catch(() => {});
      H.connectWs();
      return;
    }
    const payload = await res.json().catch(() => ({}));
    if (err) err.textContent = payload.detail || `Unlock failed (${res.status})`;
  } catch (_) {
    if (err) err.textContent = 'Network error — retry';
  }
}

export async function checkAuthStatus() {
  try {
    const res = await fetch('/api/auth/status');
    if (!res.ok) return { authenticated: true };
    const st = await res.json();
    const pinEl = document.getElementById('sys-remote-pin');
    if (pinEl && st.pin) pinEl.textContent = st.pin;
    if (!st.authenticated && st.pin_required) {
      openAuthPinModal('');
    }
    return st;
  } catch (_) {
    return { authenticated: true };
  }
}

// ==================== AUDIT LOG, JOB SPEC & PCAP ====================
export function computeAuditBaseline(rows) {
  if (!rows || rows.length < 2) return null;
  const spdCounts = {};
  const vlanCounts = {};
  rows.forEach(r => {
    const sp = (r.speed_summary || '').split(' ')[0];
    if (sp && sp !== '—') spdCounts[sp] = (spdCounts[sp] || 0) + 1;
    const vl = r.vlan_summary || '';
    if (vl && vl !== '—') vlanCounts[vl] = (vlanCounts[vl] || 0) + 1;
  });
  const topKey = (obj) => Object.entries(obj).sort((a, b) => b[1] - a[1])[0]?.[0] || '';
  const topVlan = topKey(vlanCounts).replace(/\s*\(.*\)$/, '');
  return { speed: topKey(spdCounts), vlan: topVlan };
}

function _classifyAuditRow(r, golden, baseline) {
  const goldenDriftStr = (r.baseline_drift && r.baseline_drift !== 'MATCH' && r.baseline_drift !== 'NO_LINK') ? r.baseline_drift : '';
  const rowSpd = (r.speed_summary || '').split(' ')[0];
  const rowVlan = (r.vlan_summary || '').replace(/\s*\(.*\)$/, '');
  const hasHeuristicDrift = Boolean(!golden && baseline && (
    (baseline.speed && rowSpd && rowSpd !== baseline.speed) ||
    (baseline.vlan && rowVlan && rowVlan !== baseline.vlan)
  ));
  const driftStr = goldenDriftStr || (hasHeuristicDrift ? 'Differs from job baseline' : '');
  const isFail = r.verdict !== 'PASS';
  const cat = isFail ? 'FAIL' : (driftStr ? 'DRIFT' : 'PASS');
  return { cat, driftStr };
}

function _populateAuditActionSheet(r) {
  const modal = document.getElementById('audit-action-sheet');
  if (!modal || !r) return;
  const audit = (S.latestSnap && S.latestSnap.audit) || {};
  const golden = audit.baseline || null;
  const isGoldenSrc = Boolean(golden && golden.source_label === r.drop_label);
  const swPort = r.port_id && r.port_id !== '—' ? `${r.switch_name} • ${r.port_id}` : (r.switch_name || '—');

  const titleEl = document.getElementById('aas-title');
  const subEl = document.getElementById('aas-sub');
  const vEl = document.getElementById('aas-verdict');
  const metaEl = document.getElementById('aas-meta');
  const driftEl = document.getElementById('aas-drift');
  const notesEl = document.getElementById('aas-notes');
  const goldBtn = document.getElementById('aas-btn-golden');

  if (titleEl) titleEl.textContent = `${r.drop_label}${isGoldenSrc ? ' ★ GOLDEN BASELINE' : ''}`;
  if (subEl) subEl.textContent = `${swPort} · ${r.saved_at || ''}`;
  if (vEl) {
    vEl.textContent = r.verdict || 'PASS';
    setVerdictClass(vEl, r.verdict || 'PASS');
  }
  if (metaEl) {
    metaEl.textContent = [r.speed_summary, r.vlan_summary, r.poe_summary, r.tdr_summary, r.throughput_summary, r.l3_extras].filter(x => x && x !== '—').join(' · ') || '—';
  }
  const hasDrift = Boolean(r.baseline_drift && r.baseline_drift !== 'MATCH' && r.baseline_drift !== 'NO_LINK');
  if (driftEl) {
    driftEl.className = hasDrift ? 'golden-drift-strip drift' : 'golden-drift-strip hidden';
    if (hasDrift) driftEl.textContent = `⚠ Golden Baseline Drift: ${r.baseline_drift}`;
  }
  if (notesEl) {
    notesEl.textContent = (r.notes && r.notes.trim()) ? r.notes : 'No notes recorded for this drop. Tap ✎ Edit Notes below to add rack/plate details.';
  }
  if (goldBtn) {
    goldBtn.classList.toggle('active', isGoldenSrc);
    goldBtn.textContent = isGoldenSrc ? '★ Golden Active' : '★ Set Golden';
  }
}

export function openAuditActionSheet(portId) {
  const rows = S.auditRecentRows || [];
  const r = rows.find(x => Number(x.id) === Number(portId));
  if (!r) return;
  S.auditActionPortId = Number(r.id);
  _populateAuditActionSheet(r);
  const modal = document.getElementById('audit-action-sheet');
  if (modal) modal.classList.remove('hidden');
}

export function closeAuditActionSheet() {
  S.auditActionPortId = null;
  const modal = document.getElementById('audit-action-sheet');
  if (modal) modal.classList.add('hidden');
}

export function closeAuditActionSheetBackdrop(ev) {
  const modal = document.getElementById('audit-action-sheet');
  if (ev && ev.target === modal) closeAuditActionSheet();
}

export function auditSheetSetGolden() {
  if (!S.auditActionPortId) return;
  const pid = S.auditActionPortId;
  closeAuditActionSheet();
  captureGoldenFromPort(pid);
}

export function auditSheetPrint() {
  if (!S.auditActionPortId) return;
  const pid = S.auditActionPortId;
  closeAuditActionSheet();
  printSavedPort(pid);
}

export function auditSheetEditNotes() {
  const r = (S.auditRecentRows || []).find(x => Number(x.id) === Number(S.auditActionPortId));
  if (!r) return;
  editPortNotes(r.id, r.drop_label, r.notes || '');
}

export function auditSheetDelete() {
  const r = (S.auditRecentRows || []).find(x => Number(x.id) === Number(S.auditActionPortId));
  if (!r) return;
  closeAuditActionSheet();
  deleteSavedPort(r.id, r.drop_label || '');
}

export function setAuditFilter(filter) {
  S.auditFilter = ['ALL', 'PASS', 'DRIFT', 'FAIL'].includes(filter) ? filter : 'ALL';
  S.auditPage = 0;
  if (S.latestSnap && S.latestSnap.audit) renderAuditView(S.latestSnap.audit);
}

export function openAuditSearch() {
  openTouchKeyboard({
    title: 'Search Drops, Switches, VLAN, or Notes',
    initialValue: S.auditSearch || '',
    mode: 'text',
    onDone: (val) => {
      S.auditSearch = val.trim();
      S.auditPage = 0;
      if (S.latestSnap && S.latestSnap.audit) renderAuditView(S.latestSnap.audit);
    }
  });
}

export function clearAuditSearch() {
  S.auditSearch = '';
  S.auditPage = 0;
  if (S.latestSnap && S.latestSnap.audit) renderAuditView(S.latestSnap.audit);
}

export function prevAuditPage() {
  S.auditPage = Math.max(0, (S.auditPage || 0) - 1);
  if (S.latestSnap && S.latestSnap.audit) renderAuditView(S.latestSnap.audit);
}

export function nextAuditPage() {
  S.auditPage = (S.auditPage || 0) + 1;
  if (S.latestSnap && S.latestSnap.audit) renderAuditView(S.latestSnap.audit);
}

function _getAuditRows(audit) {
  const total = Number((audit && audit.total_saved) || 0);
  if (total > 25 && Array.isArray(S.auditAllRows)) return S.auditAllRows;
  return (audit && audit.recent_ports) || [];
}

async function _syncFullAuditRowsIfNeeded(audit) {
  const total = Number((audit && audit.total_saved) || 0);
  if (total <= 25) {
    S.auditAllRows = null;
    S.auditAllSig = '';
    return;
  }
  const rp0 = (audit.recent_ports && audit.recent_ports[0]) || {};
  const sig = [
    audit.job_name || '',
    total,
    audit.pass_count || 0,
    audit.warn_fail_count || 0,
    rp0.id || 0,
    rp0.notes || '',
    rp0.baseline_drift || '',
  ].join('|');
  if (sig === S.auditAllSig || S.auditAllLoading) return;
  S.auditAllLoading = true;
  try {
    const res = await apiFetch('/api/audit/ports?limit=1000');
    if (res && res.ok) {
      const data = await res.json();
      if (data && Array.isArray(data.ports)) {
        S.auditAllRows = data.ports;
        S.auditAllSig = sig;
        if (S.latestSnap && S.latestSnap.audit) {
          if (S.currentView === 'audit') renderAuditView(S.latestSnap.audit);
          const pdfModal = document.getElementById('pdf-modal');
          if (pdfModal && !pdfModal.classList.contains('hidden')) renderPdfTouchSheet();
        }
      }
    }
  } catch (_) {
  } finally {
    S.auditAllLoading = false;
  }
}

export function renderAuditView(audit) {
  const jobs = audit.jobs || [];
  const sel = document.getElementById('sel-audit-job');
  if (sel && document.activeElement !== sel) {
    const optsHtml = jobs.length
      ? jobs.map(j => `<option value="${esc(j.name)}">${esc(j.name)} (${j.count})</option>`).join('')
      : `<option value="${esc(audit.job_name)}">${esc(audit.job_name)}</option>`;
    if (hasChanged('sel-audit-job', optsHtml)) {
      sel.innerHTML = optsHtml;
    }
    if (audit.job_name && sel.value !== audit.job_name) {
      sel.value = audit.job_name;
    }
  }

  const curPref = audit.drop_prefix || 'W';
  document.querySelectorAll('#audit-prefix-bar .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-p') === curPref);
  });

  const btnSpec = document.getElementById('btn-job-profile');
  if (btnSpec) {
    const jp = audit.profile || {};
    const customSpec = Boolean(jp.min_speed_mbps || jp.require_poe || jp.expected_native_vlan || jp.expected_voice_vlan || jp.require_ipv6 || jp.require_ntp || (jp.max_gateway_rtt_ms && jp.max_gateway_rtt_ms !== 50));
    btnSpec.classList.toggle('active', customSpec);
  }

  document.getElementById('audit-next-lbl').textContent = `NEXT: ${audit.next_drop_label}`;
  document.getElementById('at-save-title').textContent = `SAVE ${audit.next_drop_label}`;
  document.getElementById('sw-save-title').textContent = `SAVE ${audit.next_drop_label}`;
  document.getElementById('tdr-save-title').textContent = `SAVE ${audit.next_drop_label}`;
  document.getElementById('sec-save-title').textContent = `SAVE ${audit.next_drop_label}`;
  document.getElementById('audit-save-title').textContent = `SAVE ${audit.next_drop_label}`;
  const liveSave = document.getElementById('live-btn-save');
  if (liveSave && !liveSave.dataset.toast) liveSave.textContent = `💾 LOG ${audit.next_drop_label}`;

  const rows = _getAuditRows(audit);
  S.auditRecentRows = rows;
  _syncFullAuditRowsIfNeeded(audit);
  const golden = audit.baseline || null;
  const bdiff = (S.latestSnap && S.latestSnap.baseline_diff) || {};
  const baseline = computeAuditBaseline(rows);
  const basePill = document.getElementById('audit-baseline-pill');
  const clearGoldenBtn = document.getElementById('btn-clear-golden');
  const setGoldenBtn = document.getElementById('btn-set-golden');
  if (basePill) {
    if (golden) {
      const parts = [];
      if (golden.speed_mbps) parts.push(`${golden.speed_mbps}M`);
      if (golden.native_vlan != null) parts.push(`V${golden.native_vlan}`);
      if (golden.poe_enabled) parts.push(golden.poe_standard ? golden.poe_standard.split(' ')[0] : 'PoE');
      basePill.classList.remove('hidden');
      basePill.classList.add('golden-pill');
      basePill.textContent = `★ ${golden.source_label || 'Golden'}${parts.length ? ' · ' + parts.join(' ') : ''}`;
      basePill.title = `Golden Port Baseline (${golden.saved_at || 'Saved'})`;
    } else if (baseline && (baseline.speed || baseline.vlan)) {
      basePill.classList.remove('hidden', 'golden-pill');
      basePill.textContent = `Base: ${[baseline.speed, baseline.vlan].filter(Boolean).join(' · ')}`;
    } else {
      basePill.classList.add('hidden');
    }
  }
  if (clearGoldenBtn) clearGoldenBtn.classList.toggle('hidden', !golden);
  if (setGoldenBtn) setGoldenBtn.classList.toggle('active', Boolean(golden));

  const driftStrip = document.getElementById('audit-golden-drift');
  if (driftStrip) {
    if (golden && bdiff.active && bdiff.status === 'DRIFT') {
      const msgs = (bdiff.drifts || []).slice(0, 3).map(d => d.message).join(' · ');
      driftStrip.className = 'golden-drift-strip drift';
      driftStrip.textContent = `⚠ LIVE PORT DRIFT (${bdiff.drift_count}): ${msgs}`;
    } else if (golden && bdiff.active && bdiff.status === 'MATCH') {
      driftStrip.className = 'golden-drift-strip match';
      driftStrip.textContent = `★ LIVE PORT MATCHES GOLDEN BASELINE (${golden.source_label || 'Active'})`;
    } else {
      driftStrip.className = 'golden-drift-strip hidden';
    }
  }

  let cntPass = 0, cntDrift = 0, cntFail = 0;
  const annotated = rows.map(r => {
    const info = _classifyAuditRow(r, golden, baseline);
    if (info.cat === 'PASS') cntPass += 1;
    else if (info.cat === 'DRIFT') cntDrift += 1;
    else cntFail += 1;
    return { r, ...info };
  });

  const afAll = document.getElementById('af-all');
  const afPass = document.getElementById('af-pass');
  const afDrift = document.getElementById('af-drift');
  const afFail = document.getElementById('af-fail');
  if (afAll) afAll.textContent = `ALL ${rows.length}`;
  if (afPass) afPass.textContent = `PASS ${cntPass}`;
  if (afDrift) afDrift.textContent = `DRIFT ${cntDrift}`;
  if (afFail) afFail.textContent = `FAIL ${cntFail}`;
  document.querySelectorAll('#audit-filter-bar .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-af') === (S.auditFilter || 'ALL'));
  });

  const totalN = Math.max(1, rows.length);
  const segPass = document.getElementById('audit-prog-pass');
  const segDrift = document.getElementById('audit-prog-drift');
  const segFail = document.getElementById('audit-prog-fail');
  const progTxt = document.getElementById('audit-prog-txt');
  if (segPass) segPass.style.width = `${rows.length ? Math.round((cntPass / totalN) * 100) : 0}%`;
  if (segDrift) segDrift.style.width = `${rows.length ? Math.round((cntDrift / totalN) * 100) : 0}%`;
  if (segFail) segFail.style.width = `${rows.length ? Math.round((cntFail / totalN) * 100) : 0}%`;
  if (progTxt) progTxt.textContent = `${cntPass}✓ ${cntDrift}! ${cntFail}✕`;

  const searchBtn = document.getElementById('btn-audit-search');
  const searchClr = document.getElementById('btn-audit-search-clr');
  if (searchBtn) {
    searchBtn.textContent = S.auditSearch ? `🔍 ${S.auditSearch}` : '🔍';
    searchBtn.classList.toggle('active', Boolean(S.auditSearch));
  }
  if (searchClr) searchClr.classList.toggle('hidden', !S.auditSearch);

  const qA = (S.auditSearch || '').trim().toLowerCase();
  const filtered = annotated.filter(({ r, cat }) => {
    if (S.auditFilter && S.auditFilter !== 'ALL' && cat !== S.auditFilter) return false;
    if (qA) {
      const hay = `${r.drop_label} ${r.switch_name} ${r.port_id} ${r.tdr_summary || ''} ${r.vlan_summary || ''} ${r.speed_summary || ''} ${r.notes || ''}`.toLowerCase();
      if (!hay.includes(qA)) return false;
    }
    return true;
  });

  const pageSize = isWideAppMode() ? 10 : 5;
  const maxPage = Math.max(0, Math.ceil(filtered.length / pageSize) - 1);
  S.auditPage = Math.max(0, Math.min(S.auditPage || 0, maxPage));
  const pageLbl = document.getElementById('audit-page-lbl');
  if (pageLbl) pageLbl.textContent = filtered.length ? `${S.auditPage + 1}/${maxPage + 1}` : '1/1';

  const startIdx = S.auditPage * pageSize;
  const slice = filtered.slice(startIdx, startIdx + pageSize);

  const tbody = document.getElementById('audit-tbody');
  let auditHtml = '';
  if (!rows.length) {
    auditHtml = `<tr><td colspan="4" class="v-muted" style="text-align:center;padding:22px;">No wall ports logged yet in "${esc(audit.job_name)}". Tap SAVE ${esc(audit.next_drop_label)} above to record.</td></tr>`;
  } else if (!slice.length) {
    auditHtml = `<tr><td colspan="4" class="v-muted" style="text-align:center;padding:20px;">No drops match filter / search criteria.</td></tr>`;
  } else {
    auditHtml = slice.map(({ r, cat }) => {
      const swPort = r.port_id !== '—' ? `${r.switch_name} • ${r.port_id}` : r.switch_name;
      const isGoldenSrc = Boolean(golden && golden.source_label === r.drop_label);
      const goldStar = isGoldenSrc ? `<span class="golden-tag">★ GOLD</span>` : '';
      const noteDot = r.notes ? ` <span class="audit-note-dot" title="${esc(r.notes)}">✎</span>` : '';
      const spdCompact = (r.speed_summary || '').replace(/\s+Full$/i, '');
      const tdrVlan = r.tdr_summary && r.tdr_summary !== '—' ? r.tdr_summary : (r.vlan_summary || '');
      const noteSub = r.notes ? r.notes : [tdrVlan, r.poe_summary].filter(x => x && x !== '—').join(' · ');
      const vCls = cat === 'PASS' ? 'audit-verdict-pass' : (cat === 'DRIFT' ? 'audit-verdict-drift' : 'audit-verdict-fail');
      const vTxt = cat === 'DRIFT' ? 'DRIFT ▸' : `${r.verdict} ▸`;
      return `<tr class="audit-tap-row" data-action="openAuditActionSheet" data-arg="${Number(r.id)}" data-arg-type="num" title="Tap row to inspect notes, print label, set Golden, or delete">
        <td class="audit-drop-lbl">${esc(r.drop_label)}${noteDot}${goldStar}</td>
        <td style="max-width:140px;overflow:hidden;text-overflow:ellipsis;">${esc(swPort)}</td>
        <td>
          <div>${esc(spdCompact || '—')}</div>
          <div class="audit-notes-preview">${esc(noteSub || '—')}</div>
        </td>
        <td style="text-align:right;white-space:nowrap;"><span class="${vCls}">${esc(vTxt)}</span></td>
      </tr>`;
    }).join('');
  }
  if (hasChanged('audit-tbody', { html: auditHtml, p: S.auditPage, f: S.auditFilter, q: qA })) {
    tbody.innerHTML = auditHtml;
  }

  const sheetEl = document.getElementById('audit-action-sheet');
  if (sheetEl && !sheetEl.classList.contains('hidden') && S.auditActionPortId) {
    const activeRow = rows.find(x => Number(x.id) === Number(S.auditActionPortId));
    if (activeRow) _populateAuditActionSheet(activeRow);
    else closeAuditActionSheet();
  }

  document.getElementById('audit-foot').textContent =
    `Total Logged: ${audit.total_saved} (${audit.pass_count} Pass • ${audit.warn_fail_count} Warn/Fail)`;

  if (audit.qr_svg_data_uri) setQrSrc(document.getElementById('audit-qr'), audit.qr_svg_data_uri);

  let cleanDisplayUrl = `${audit.portal_url || window.location.origin}/mobile`;
  if (audit.companion_url) {
    try {
      const u = new URL(audit.companion_url);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        const candidate = u.pathname;
        if (candidate.startsWith('/') && !candidate.startsWith('//') && !candidate.startsWith('/\\')) {
          cleanDisplayUrl = `${u.origin}${candidate}`;
        }
      }
    } catch (_) {}
  }
  const pdfLink = document.getElementById('audit-pdf-link');
  pdfLink.href = '/mobile';
  pdfLink.textContent = cleanDisplayUrl;
  const mobBtn = document.getElementById('btn-open-mobile');
  if (mobBtn) mobBtn.href = '/mobile';

  const wifiMode = audit.wifi_ap_active ? `AP: ${audit.wifi_ssid}` : `${audit.wifi_ssid} (${audit.wifi_ip})`;
  document.getElementById('audit-wifi-lbl').textContent = wifiMode;
  document.getElementById('btn-hotspot').textContent = audit.wifi_ap_active ? 'Stop AP' : 'Field AP';

  const pc = audit.pcap || {};
  const dlPcap = document.getElementById('btn-dl-pcap');
  if (pc.capturing) {
    document.getElementById('audit-pcap-lbl').textContent = `Capturing (${pc.packets_captured} pkts)...`;
    dlPcap.classList.add('hidden');
  } else if (pc.filename && pc.filename !== '—') {
    const kb = Math.max(1, Math.round(pc.size_bytes / 1024));
    document.getElementById('audit-pcap-lbl').textContent = `${pc.filename} (${kb} KB)`;
    dlPcap.classList.remove('hidden');
  } else {
    document.getElementById('audit-pcap-lbl').textContent = 'None recorded';
    dlPcap.classList.add('hidden');
  }
}

export function renderPcapPane(audit, hw, link) {
  const pc = (audit && audit.pcap) || {};
  const tapActive = Boolean(hw && hw.tap && hw.tap.active);
  const stEl = document.getElementById('pcap-pane-status');
  const ifEl = document.getElementById('pcap-pane-iface');
  const fileEl = document.getElementById('pcap-pane-file');
  const dlEl = document.getElementById('btn-pcap-pane-dl');
  const stopBtn = document.getElementById('btn-pcap-stop');
  if (!stEl) return;

  document.querySelectorAll('#pcap-filter-bar .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-bpf') === S.pcapFilterPreset);
  });

  ifEl.textContent = tapActive ? 'br0 (Inline Tap Bridge)' : ((link && link.iface) || 'eth0');
  if (stopBtn) stopBtn.classList.toggle('hidden', !pc.capturing);

  const fltTxt = pc.filter_label && pc.filter_preset !== 'all' ? ` · ${pc.filter_label}` : '';

  if (pc.capturing) {
    const modeTag = pc.continuous ? 'CONTINUOUS' : 'CAPTURING';
    stEl.textContent = `${modeTag} (${pc.packets_captured || 0} pkts)${fltTxt}`;
    stEl.className = 'v v-warn';
    fileEl.textContent = pc.filename || 'Recording...';
    dlEl.classList.add('hidden');
  } else if (pc.filename && pc.filename !== '—') {
    const kb = Math.max(1, Math.round((pc.size_bytes || 0) / 1024));
    stEl.textContent = `Complete (${pc.packets_captured || 0} pkts)${fltTxt}`;
    stEl.className = 'v v-good';
    fileEl.textContent = `${pc.filename} (${kb} KB)`;
    dlEl.classList.remove('hidden');
  } else {
    stEl.textContent = 'Idle';
    stEl.className = 'v v-cyan';
    fileEl.textContent = 'None recorded';
    dlEl.classList.add('hidden');
  }

  ['btn-pcap-15', 'btn-pcap-60', 'btn-pcap-cont'].forEach(id => {
    const b = document.getElementById(id);
    if (b) b.disabled = Boolean(pc.capturing);
  });
}

export function selectPcapFilter(preset) {
  S.pcapFilterPreset = ['all', 'l2_control', 'dhcp_arp_dns', 'icmp_tcp_syn'].includes(preset) ? preset : 'all';
  document.querySelectorAll('#pcap-filter-bar .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-bpf') === S.pcapFilterPreset);
  });
}

export function startPcap(durationSec = 15.0) {
  const n = Number(durationSec);
  const dur = Number.isFinite(n) ? n : 15.0;
  apiPost('/api/audit/pcap/start', { duration_sec: dur, filter_preset: S.pcapFilterPreset || 'all' });
}

export async function quickSavePort() {
  const saved = await apiPost('/api/audit/save', {});
  S.auditAllSig = '';
  if (saved && saved.drop_label) {
    const liveSave = document.getElementById('live-btn-save');
    if (liveSave) {
      liveSave.dataset.toast = '1';
      liveSave.textContent = `✓ SAVED ${saved.drop_label}`;
      setTimeout(() => {
        delete liveSave.dataset.toast;
        if (S.latestSnap && S.latestSnap.audit) liveSave.textContent = `💾 LOG ${S.latestSnap.audit.next_drop_label}`;
      }, 1800);
    }
    const swSave = document.getElementById('sw-save-title');
    if (swSave) {
      swSave.textContent = `✓ ${saved.drop_label}`;
      setTimeout(() => {
        if (S.latestSnap && S.latestSnap.audit) swSave.textContent = `SAVE ${S.latestSnap.audit.next_drop_label}`;
      }, 1800);
    }
  }
  const snapRes = await apiFetch('/api/snapshot');
  if (snapRes && snapRes.ok) H.renderSnapshot(await snapRes.json());
}

export function deleteSavedPort(rowId, dropLabel = '') {
  const lbl = dropLabel ? ` "${dropLabel}"` : '';
  const safeId = Number(rowId);
  if (!Number.isInteger(safeId) || safeId <= 0) return;
  openConfirmModal({
    title: 'DELETE SAVED DROP',
    message: `Delete logged wall drop${lbl} from the active audit job?`,
    confirmText: 'Delete Drop',
    danger: true,
    onConfirm: async () => {
      S.auditAllSig = '';
      const res = await apiFetch(`/api/audit/port/${encodeURIComponent(String(safeId))}`, { method: 'DELETE' });
      if (res && res.ok) H.renderSnapshot(await res.json());
    }
  });
}

export function editPortNotes(rowId, dropLbl, existingNotes) {
  const safeId = Number(rowId);
  if (!Number.isInteger(safeId) || safeId <= 0) return;
  openTouchKeyboard({
    title: `Notes for ${dropLbl}`,
    initialValue: existingNotes || '',
    mode: 'text',
    onDone: (val) => {
      S.auditAllSig = '';
      apiPost(`/api/audit/port/${encodeURIComponent(String(safeId))}/notes`, { notes: val.trim() });
    }
  });
}

export function editPortNotesByIdx(idx) {
  const r = S.auditRecentRows[idx];
  if (!r) return;
  editPortNotes(r.id, r.drop_label, r.notes || '');
}

export function deleteSavedPortByIdx(idx) {
  const r = S.auditRecentRows[idx];
  if (!r) return;
  deleteSavedPort(r.id, r.drop_label || '');
}

export function switchAuditJob() {
  const sel = document.getElementById('sel-audit-job');
  if (sel && sel.value) {
    S.auditAllRows = null;
    S.auditAllSig = '';
    S.auditPage = 0;
    apiPost('/api/audit/job/switch', { job_name: sel.value });
  }
}

export function openRenameJobKeyboard() {
  const curName = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.job_name) || 'West Wing Audit';
  openTouchKeyboard({
    title: 'Rename Active Audit Job',
    initialValue: curName,
    mode: 'text',
    onDone: (val) => {
      const cleaned = val.trim() || 'Site Audit';
      apiPost('/api/audit/job', { job_name: cleaned, clear_ports: false });
    }
  });
}

export function openNewJobKeyboard() {
  openTouchKeyboard({
    title: 'Create New Audit Job Name',
    initialValue: 'Floor 2 Audit',
    mode: 'text',
    onDone: (val) => {
      const cleaned = val.trim();
      if (cleaned) apiPost('/api/audit/job/switch', { job_name: cleaned });
    }
  });
}

export function deleteActiveAuditJob() {
  if (!S.latestSnap || !S.latestSnap.audit) return;
  const cur = S.latestSnap.audit.job_name;
  openConfirmModal({
    title: 'DELETE AUDIT JOB',
    message: `Delete job "${cur}" and all its logged drops?`,
    confirmText: 'Delete Job',
    danger: true,
    onConfirm: async () => {
      const res = await apiFetch(`/api/audit/job/${encodeURIComponent(cur)}`, { method: 'DELETE' });
      if (res && res.ok) H.renderSnapshot(await res.json());
    }
  });
}

export function setDropPrefix(pref) {
  apiPost('/api/audit/prefix', { prefix: pref });
}

export function clearAuditJob() {
  const name = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.job_name) || 'Site Audit';
  openConfirmModal({
    title: 'RESET AUDIT JOB',
    message: `Clear all saved drops in "${name}" and reset counter to -01?`,
    confirmText: 'Reset Job',
    danger: true,
    onConfirm: () => {
      S.auditAllRows = null;
      S.auditAllSig = '';
      S.auditPage = 0;
      apiPost('/api/audit/job', { job_name: name, next_drop: 1, clear_ports: true });
    }
  });
}

// ==================== JOB AUTOTEST PROFILE SPEC MODAL ====================
function _renderJobProfileModal() {
  const d = S.jobProfileDraft;
  const jobName = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.job_name) || 'Active Job';
  const titleEl = document.getElementById('jp-modal-title');
  if (titleEl) titleEl.textContent = `⚙ SPEC • ${jobName}`;

  [0, 100, 1000, 2500].forEach(sp => {
    const b = document.getElementById('jp-spd-' + sp);
    if (b) b.classList.toggle('active', Number(d.min_speed_mbps) === sp);
  });
  [10, 25, 50, 100].forEach(ms => {
    const b = document.getElementById('jp-rtt-' + ms);
    if (b) b.classList.toggle('active', Math.abs(Number(d.max_gateway_rtt_ms) - ms) < 0.5);
  });
  const btnNv = document.getElementById('btn-jp-nvlan');
  if (btnNv) btnNv.textContent = d.expected_native_vlan ? `VLAN ${d.expected_native_vlan}` : 'Any';
  const btnVv = document.getElementById('btn-jp-vvlan');
  if (btnVv) btnVv.textContent = d.expected_voice_vlan ? `VLAN ${d.expected_voice_vlan}` : 'Any';

  const btnPoe = document.getElementById('jp-btn-poe');
  if (btnPoe) {
    btnPoe.classList.toggle('active', Boolean(d.require_poe));
    btnPoe.textContent = d.require_poe ? '⚡ Require PoE: ON' : '⚡ Require PoE: OFF';
  }
  const btnV6 = document.getElementById('jp-btn-v6');
  if (btnV6) {
    btnV6.classList.toggle('active', Boolean(d.require_ipv6));
    btnV6.textContent = d.require_ipv6 ? '🌐 Require IPv6: ON' : '🌐 Require IPv6: OFF';
  }
  const btnNtp = document.getElementById('jp-btn-ntp');
  if (btnNtp) {
    btnNtp.classList.toggle('active', Boolean(d.require_ntp));
    btnNtp.textContent = d.require_ntp ? '⏱ Require NTP: ON' : '⏱ Require NTP: OFF';
  }
}

export function openJobProfileModal() {
  const cur = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.profile) || {};
  S.jobProfileDraft = {
    min_speed_mbps: Number(cur.min_speed_mbps || 0),
    require_poe: Boolean(cur.require_poe),
    expected_native_vlan: cur.expected_native_vlan ?? null,
    expected_voice_vlan: cur.expected_voice_vlan ?? null,
    max_gateway_rtt_ms: Number(cur.max_gateway_rtt_ms || 50.0),
    require_ipv6: Boolean(cur.require_ipv6),
    require_ntp: Boolean(cur.require_ntp),
  };
  _renderJobProfileModal();
  const modal = document.getElementById('job-profile-modal');
  if (modal) modal.classList.remove('hidden');
}

export function closeJobProfileModal() {
  const modal = document.getElementById('job-profile-modal');
  if (modal) modal.classList.add('hidden');
}

export function setJobProfSpeed(mbps) {
  S.jobProfileDraft.min_speed_mbps = Number(mbps) || 0;
  _renderJobProfileModal();
}

export function setJobProfRtt(ms) {
  S.jobProfileDraft.max_gateway_rtt_ms = Number(ms) || 50.0;
  _renderJobProfileModal();
}

export function toggleJobProfBool(key) {
  S.jobProfileDraft[key] = !S.jobProfileDraft[key];
  _renderJobProfileModal();
}

export function editJobProfVlan(which) {
  const field = which === 'voice' ? 'expected_voice_vlan' : 'expected_native_vlan';
  const cur = S.jobProfileDraft[field];
  openTouchKeyboard({
    title: which === 'voice' ? 'Expected Voice VLAN ID (CLR = Any)' : 'Expected Native VLAN ID (CLR = Any)',
    initialValue: cur ? String(cur) : '',
    mode: 'ip',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) {
        S.jobProfileDraft[field] = null;
      } else {
        const vid = parseInt(cleaned, 10);
        if (vid >= 1 && vid <= 4094) S.jobProfileDraft[field] = vid;
      }
      _renderJobProfileModal();
    }
  });
}

export async function saveJobProfileNow() {
  const res = await apiPost('/api/audit/job/profile', S.jobProfileDraft);
  if (res) {
    closeJobProfileModal();
    showToast('Job AutoTest spec saved', 'ok', 2000);
  }
}

export async function resetJobProfileNow() {
  S.jobProfileDraft = {
    min_speed_mbps: 0,
    require_poe: false,
    expected_native_vlan: null,
    expected_voice_vlan: null,
    max_gateway_rtt_ms: 50.0,
    require_ipv6: false,
    require_ntp: false,
  };
  await saveJobProfileNow();
}

// ==================== PDF REPORT VIEWER & HOTSPOT ====================
export function renderPdfTouchSheet() {
  const box = document.getElementById('pdf-sheet-body');
  if (!box || !S.latestSnap) return;
  const audit = S.latestSnap.audit || {};
  const sec = S.latestSnap.security || {};
  const scan = S.latestSnap.scan || {};
  const ports = _getAuditRows(audit).slice().reverse();

  document.getElementById('pdf-modal-title').textContent = `AUDIT REPORT • ${audit.job_name || 'Site Audit'}`;

  const rowsHtml = ports.length
    ? ports.map(r => {
        const ok = r.verdict === 'PASS';
        const swPort = r.port_id && r.port_id !== '—' ? `${r.switch_name} • ${r.port_id}` : r.switch_name;
        return `<tr>
          <td class="audit-drop-lbl">${esc(r.drop_label)}</td>
          <td>${esc(swPort)}</td>
          <td class="v-amber">${esc(r.vlan_summary)} • ${esc(r.poe_summary)}</td>
          <td>${esc(r.tdr_summary || '—')}</td>
          <td>${esc(r.speed_summary)}</td>
          <td><span class="${ok ? 'audit-verdict-pass' : 'audit-verdict-fail'}">${esc(r.verdict)}</span></td>
        </tr>`;
      }).join('')
    : `<tr><td colspan="6" class="v-muted" style="text-align:center;padding:24px;">No wall ports saved yet. Tap ◄ BACK and save a port (e.g. ${esc(audit.next_drop_label || 'W-01')}) to populate the report.</td></tr>`;

  const sheetHtml = `
    <div class="pdf-summary-strip">
      <div class="pdf-stat-box">
        <div class="pdf-stat-lbl">Logged Drops</div>
        <div class="pdf-stat-val">${audit.total_saved || 0} (${audit.pass_count || 0} Pass / ${audit.warn_fail_count || 0} Warn)</div>
      </div>
      <div class="pdf-stat-box">
        <div class="pdf-stat-lbl">Security Grade</div>
        <div class="pdf-stat-val">${esc(sec.grade || '—')} (${sec.score ?? 0}/100)</div>
      </div>
      <div class="pdf-stat-box">
        <div class="pdf-stat-lbl">Subnet Hosts</div>
        <div class="pdf-stat-val">${scan.active_count || 0} • ${esc(scan.subnet || '—')}</div>
      </div>
      <div class="pdf-stat-box">
        <div class="pdf-stat-lbl">Phone PDF URL</div>
        <div class="pdf-stat-val" style="color:#fbbf24">${esc(audit.portal_url || '—')}</div>
      </div>
    </div>
    <table class="data-table compact-table">
      <thead>
        <tr>
          <th>DROP</th>
          <th>SWITCH / PORT</th>
          <th>VLAN / PoE</th>
          <th>TDR / CABLE</th>
          <th>SPEED</th>
          <th>VERDICT</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  `;
  if (hasChanged('pdf-sheet-body', sheetHtml)) box.innerHTML = sheetHtml;
}

export function setPdfTab(tab) {
  S.pdfActiveTab = tab;
  const isSheet = tab === 'sheet';
  document.getElementById('btn-pdf-tab-sheet').classList.toggle('active', isSheet);
  document.getElementById('btn-pdf-tab-raw').classList.toggle('active', !isSheet);
  document.getElementById('pdf-sheet-body').classList.toggle('hidden', !isSheet);
  const iframe = document.getElementById('pdf-iframe');
  iframe.classList.toggle('hidden', isSheet);
  if (isSheet) {
    iframe.src = 'about:blank';
    renderPdfTouchSheet();
  } else {
    iframe.src = `/api/audit/report.pdf?t=${Date.now()}#toolbar=0&navpanes=0&view=FitH`;
  }
}

export function openPdfReport() {
  const modal = document.getElementById('pdf-modal');
  modal.classList.remove('hidden');
  const preferSheet = document.body.classList.contains('kiosk-mode') || window.innerWidth <= 820;
  setPdfTab(preferSheet ? 'sheet' : 'raw');
}

export function openAuditPortalLink() {
  // Never navigate the kiosk browser out of ?kiosk=1; open the touch PDF sheet modal instead
  if (document.body.classList.contains('kiosk-mode')) {
    openPdfReport();
    return;
  }
  const el = document.getElementById('audit-pdf-link');
  const href = el ? el.getAttribute('href') : '/mobile';
  const safeHref = (href && href.startsWith('/') && !href.startsWith('//') && !href.startsWith('/\\')) ? href : '/mobile';
  window.open(safeHref, '_blank', 'noopener,noreferrer');
}

export function closePdfReport() {
  document.getElementById('pdf-modal').classList.add('hidden');
  const iframe = document.getElementById('pdf-iframe');
  if (iframe) iframe.src = 'about:blank';
}

export function toggleHotspot() {
  if (!S.latestSnap) return;
  const enable = !S.latestSnap.audit.wifi_ap_active;
  if (enable) {
    openConfirmModal({
      title: 'ENABLE FIELD HOTSPOT',
      message: 'Switch wlan0 from client Wi-Fi into standalone Field Hotspot (SSID: JackTrace-AP)?\n\nIf you are viewing this page over Wi-Fi, your browser will disconnect until you join JackTrace-AP.',
      confirmText: 'Start Field AP',
      danger: false,
      onConfirm: () => apiPost('/api/audit/hotspot', { enable: true })
    });
    return;
  }
  apiPost('/api/audit/hotspot', { enable: false });
}

// ==================== SYSTEM MODAL, STATIC IP, 802.1X & DIAG ZIP ====================
export function closeSysModal() {
  const m = document.getElementById('sys-modal');
  if (m) m.classList.add('hidden');
  S.dot1xDraft.password = '';
}

export function toggleSysModal() {
  const m = document.getElementById('sys-modal');
  m.classList.toggle('hidden');
  if (m.classList.contains('hidden')) {
    S.dot1xDraft.password = '';
  } else {
    if (S.sysTab === 'nics') refreshNicsNow();
    else if (S.sysTab === 'wifi') refreshWifiClientNow();
    if (S.latestSnap) H.renderActiveView(S.latestSnap);
  }
}

export function setSysTab(tab) {
  S.sysTab = ['general', 'wifi', 'netcal', 'nics', 'remote', 'update'].includes(tab) ? tab : 'general';
  ['general', 'wifi', 'netcal', 'nics', 'remote', 'update'].forEach(t => {
    const btn = document.getElementById('systab-' + t);
    const pane = document.getElementById('sys-pane-' + t);
    if (btn) btn.classList.toggle('active', t === S.sysTab);
    if (pane) pane.classList.toggle('hidden', t !== S.sysTab);
  });
  if (S.sysTab === 'nics') refreshNicsNow();
  else if (S.sysTab === 'wifi') refreshWifiClientNow();
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function renderSysNetCalPane(s) {
  const sip = s.static_ip || {};
  const d1x = s.dot1x || {};
  const tdr = s.tdr || {};

  const sipIface = document.getElementById('sip-iface-lbl');
  if (!sipIface) return;
  sipIface.textContent = (s.link && s.link.iface) || sip.iface || 'eth0';

  const sipBadge = document.getElementById('sip-mode-badge');
  sipBadge.textContent = sip.error ? 'ERROR' : (sip.mode === 'static' ? 'STATIC' : 'DHCP (Auto)');
  sipBadge.style.color = sip.error ? '#fda4af' : (sip.mode === 'static' ? '#fbbf24' : '#4ade80');

  if (sip.ip_cidr && !S.staticIpDraft._edited) {
    S.staticIpDraft.ip_cidr = sip.ip_cidr;
    S.staticIpDraft.gateway = sip.gateway || '';
    S.staticIpDraft.dns = sip.dns || '';
  }
  document.getElementById('sip-cidr').textContent = S.staticIpDraft.ip_cidr || '192.168.0.50/24';
  document.getElementById('sip-gwdns').textContent = `${S.staticIpDraft.gateway || 'No GW'} · ${S.staticIpDraft.dns || 'No DNS'}`;

  const doraLbl = document.getElementById('sip-dora-lbl');
  if (doraLbl) {
    const doraMs = s.l3 && s.l3.dhcp_dora_ms;
    doraLbl.textContent = (doraMs !== null && doraMs !== undefined) ? `DORA: ${doraMs} ms` : 'DORA: —';
  }

  const cType = tdr.cable_type || 'Cat5e (69%)';
  const nvp = tdr.nvp_pct || 69.0;
  document.getElementById('nvp-active-lbl').textContent = `${cType}`;
  document.getElementById('btn-nvp-cat5e').classList.toggle('active', Math.abs(nvp - 69.0) < 0.2);
  document.getElementById('btn-nvp-cat6').classList.toggle('active', Math.abs(nvp - 72.0) < 0.2);
  document.getElementById('btn-nvp-cat6a').classList.toggle('active', Math.abs(nvp - 76.0) < 0.2);

  const d1xBadge = document.getElementById('d1x-status-badge');
  d1xBadge.textContent = d1x.status || 'Idle';
  d1xBadge.style.color = d1x.status === 'Authenticated' ? '#4ade80' : (d1x.status === 'Failed' ? '#fda4af' : '#38bdf8');
  document.getElementById('d1x-id-lbl').textContent = S.dot1xDraft.identity || d1x.identity || 'Not set';
  document.getElementById('d1x-pw-lbl').textContent = S.dot1xDraft.password ? '••••••••' : (d1x.has_password ? 'Set' : 'Not set');
  document.getElementById('d1x-detail-lbl').textContent = d1x.detail || 'Ready';
}

export function editStaticIpCidr() {
  openTouchKeyboard({
    title: 'Wired Static IPv4/CIDR (e.g. 192.168.0.50/24)',
    initialValue: S.staticIpDraft.ip_cidr || '192.168.0.50/24',
    mode: 'ip',
    onDone: (val) => {
      S.staticIpDraft.ip_cidr = val.trim();
      S.staticIpDraft._edited = true;
      if (S.latestSnap) renderSysNetCalPane(S.latestSnap);
    }
  });
}

export function editStaticGw() {
  openTouchKeyboard({
    title: 'Optional Gateway IPv4',
    initialValue: S.staticIpDraft.gateway || '192.168.0.1',
    mode: 'ip',
    onDone: (val) => {
      S.staticIpDraft.gateway = val.trim();
      S.staticIpDraft._edited = true;
      if (S.latestSnap) renderSysNetCalPane(S.latestSnap);
    }
  });
}

export function editStaticDns() {
  openTouchKeyboard({
    title: 'Optional DNS IPv4',
    initialValue: S.staticIpDraft.dns || '1.1.1.1',
    mode: 'ip',
    onDone: (val) => {
      S.staticIpDraft.dns = val.trim();
      S.staticIpDraft._edited = true;
      if (S.latestSnap) renderSysNetCalPane(S.latestSnap);
    }
  });
}

export async function applyStaticIpNow() {
  const res = await apiFetch('/api/net/ipv4/static', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ip_cidr: S.staticIpDraft.ip_cidr,
      gateway: S.staticIpDraft.gateway,
      dns: S.staticIpDraft.dns
    })
  });
  if (!res) return;
  if (res.ok) {
    S.staticIpDraft._edited = false;
    H.renderSnapshot(await res.json());
  } else {
    const err = await res.json().catch(() => ({}));
    document.getElementById('sip-mode-badge').textContent = err.detail || 'Invalid IP';
    document.getElementById('sip-mode-badge').style.color = '#fda4af';
  }
}

export function revertDhcpNow() {
  S.staticIpDraft._edited = false;
  apiPost('/api/net/ipv4/dhcp', {});
}

export async function renewDhcpNow() {
  const btn = document.getElementById('btn-dhcp-renew');
  if (btn) btn.disabled = true;
  try {
    const snap = await apiPost('/api/net/dhcp-renew', {});
    if (snap && snap.l3 && snap.l3.dhcp_dora_ms !== null && snap.l3.dhcp_dora_ms !== undefined) {
      showToast(`DHCP DORA renewed in ${snap.l3.dhcp_dora_ms} ms`, 'ok', 2400);
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function downloadDiagBundle() {
  window.location.href = '/api/system/diag.zip';
  showToast('Downloading redacted diagnostics ZIP...', 'info', 2200);
}

export function editDot1xIdentity() {
  openTouchKeyboard({
    title: '802.1X EAP-PEAP Username / Identity',
    initialValue: S.dot1xDraft.identity || '',
    mode: 'text',
    onDone: (val) => {
      S.dot1xDraft.identity = val.trim();
      if (S.latestSnap) renderSysNetCalPane(S.latestSnap);
    }
  });
}

export function editDot1xPassword() {
  openTouchKeyboard({
    title: '802.1X EAP-PEAP Password',
    initialValue: '',
    mode: 'text',
    secret: true,
    onDone: (val) => {
      S.dot1xDraft.password = val;
      if (S.latestSnap) renderSysNetCalPane(S.latestSnap);
    }
  });
}

export async function startDot1xNow() {
  if (!S.dot1xDraft.identity || !S.dot1xDraft.password) {
    document.getElementById('d1x-detail-lbl').textContent = 'Enter Identity & Password first';
    return;
  }
  const res = await fetch('/api/dot1x/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identity: S.dot1xDraft.identity, password: S.dot1xDraft.password, method: 'PEAP' })
  });
  S.dot1xDraft.password = '';
  if (res.status === 401) {
    openAuthPinModal('Remote access PIN required');
    return;
  }
  if (res.ok) {
    H.renderSnapshot(await res.json());
  } else {
    const err = await res.json().catch(() => ({}));
    document.getElementById('d1x-detail-lbl').textContent = err.detail || '802.1X start failed';
  }
}

export function toggleWiredUiAccess() {
  const sys = (S.latestSnap && S.latestSnap.system) || {};
  const nextAllow = !Boolean(sys.wired_ui_allowed);
  apiPost('/api/system/wired-ui', { allow: nextAllow });
}

export function stopDot1xNow() {
  apiPost('/api/dot1x/stop', {});
}

export function toggleOverlayFs() {
  const sys = (S.latestSnap && S.latestSnap.system) || {};
  const nextEnable = !(sys.overlayfs_active || sys.overlayfs_pending_enable);
  const msg = nextEnable
    ? 'Enable Read-Only Root (OverlayFS) on next reboot? OS & system config become immutable against SD power loss (data/ stays writable if separate).'
    : 'Disable Read-Only Root (OverlayFS) on next reboot?';
  openConfirmModal({
    title: nextEnable ? 'ENABLE READ-ONLY ROOT' : 'DISABLE READ-ONLY ROOT',
    message: msg,
    confirmText: nextEnable ? 'Enable OverlayFS' : 'Disable OverlayFS',
    danger: false,
    onConfirm: () => apiPost('/api/system/overlayfs', { enable: nextEnable })
  });
}

export function setOrientation(flipped) {
  apiPost('/api/system/orientation', { flipped: Boolean(flipped) });
}

export function openSysWifiTab() {
  document.getElementById('sys-modal').classList.remove('hidden');
  setSysTab('wifi');
}

// ==================== WI-FI CLIENT ====================
export function renderWifiClientPane(wc) {
  const activeLbl = document.getElementById('wcli-active-lbl');
  if (!activeLbl) return;

  const busy = Boolean(wc.busy);
  const apOn = Boolean(wc.ap_mode_active);
  const sigTxt = (wc.signal_pct !== null && wc.signal_pct !== undefined) ? `${wc.signal_pct}%` : '—';

  if (apOn) {
    activeLbl.textContent = 'wlan0: Field AP (JackTrace-AP)';
    activeLbl.style.color = '#fcd34d';
    document.getElementById('wcli-active-sub').textContent = 'Hotspot active — joining a Wi-Fi SSID stops Field AP';
  } else if (wc.connected) {
    activeLbl.textContent = `Connected: ${wc.active_ssid || '—'}`;
    activeLbl.style.color = '#4ade80';
    document.getElementById('wcli-active-sub').textContent = `IPv4: ${wc.ipv4 || '—'} • Signal: ${sigTxt} • Profile: ${wc.active_profile || '—'}`;
  } else {
    activeLbl.textContent = 'wlan0: Disconnected';
    activeLbl.style.color = '#94a3b8';
    document.getElementById('wcli-active-sub').textContent = wc.available === false
      ? 'NetworkManager (nmcli) unavailable'
      : 'Select a Saved or Nearby network below to connect';
  }

  document.getElementById('wcli-ap-banner').classList.toggle('hidden', !apOn);
  const btnScan = document.getElementById('btn-wcli-scan');
  btnScan.textContent = busy ? '⏳ Busy...' : '🔍 Scan';
  btnScan.disabled = busy || wc.available === false;
  const btnDisc = document.getElementById('btn-wcli-disc');
  btnDisc.disabled = busy || !wc.connected;
  const btnAp = document.getElementById('btn-wcli-ap');
  if (btnAp) {
    btnAp.textContent = apOn ? '⏹ Stop AP' : '📡 Field AP';
    btnAp.classList.toggle('active', apOn);
    btnAp.disabled = busy;
  }

  const saved = wc.saved_profiles || [];
  S.wifiClientSavedRows = saved;
  const savedEl = document.getElementById('wcli-saved-list');
  const savedHtml = !saved.length
    ? `<div class="v-muted" style="font-size:10.5px;padding:8px 4px;">No saved Wi-Fi profiles on ${esc(wc.iface || 'wlan0')}.</div>`
    : saved.map((p, idx) => `
      <div class="wcli-row ${p.active ? 'selected' : ''}">
        <div style="min-width:0;flex:1;">
          <div style="font-size:11px;" class="wifi-ssid-txt ${p.active ? 'assoc' : ''}">${p.active ? '● ' : ''}${esc(p.ssid)}</div>
          <div class="wifi-sub-txt" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(p.name)}</div>
        </div>
        <div style="display:flex;gap:4px;flex-shrink:0;">
          <button class="mini-btn ${p.active ? 'active' : ''}" ${busy || p.active ? 'disabled' : ''} data-action="joinClientSavedIdx" data-arg="${idx}" data-arg-type="num">${p.active ? 'Active' : 'Use'}</button>
          <button class="del-btn" ${busy ? 'disabled' : ''} data-action="forgetClientIdx" data-arg="${idx}" data-arg-type="num" title="Forget network">×</button>
        </div>
      </div>
    `).join('');
  if (savedEl && hasChanged('wcli-saved-list', savedHtml)) {
    savedEl.innerHTML = savedHtml;
  }

  const avail = wc.available_networks || [];
  S.wifiClientAvailRows = avail;
  const availEl = document.getElementById('wcli-avail-list');
  const availHtml = !avail.length
    ? `<div class="v-muted" style="font-size:10.5px;padding:8px 4px;">${busy ? 'Scanning nearby 2.4 / 5 GHz SSIDs...' : 'Tap 🔍 Scan to search nearby Wi-Fi networks.'}</div>`
    : avail.map((n, idx) => {
      const tag = n.saved ? ' • Saved' : '';
      return `<div class="wcli-row ${n.in_use ? 'selected' : ''}">
        <div style="min-width:0;flex:1;">
          <div style="font-size:11px;" class="wifi-ssid-txt ${n.in_use ? 'assoc' : ''}">${n.in_use ? '● ' : ''}${esc(n.ssid)}</div>
          <div class="wifi-sub-txt" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(n.signal_pct)}% • ${esc(n.band)} • ${esc(n.security)}${tag}</div>
        </div>
        <button class="mini-btn ${n.in_use ? 'active' : ''}" ${busy || n.in_use ? 'disabled' : ''} data-action="joinClientAvailIdx" data-arg="${idx}" data-arg-type="num">${n.in_use ? 'Connected' : 'Join'}</button>
      </div>`;
    }).join('');
  if (availEl && hasChanged('wcli-avail-list', availHtml)) {
    availEl.innerHTML = availHtml;
  }

  const stEl = document.getElementById('wcli-status');
  if (wc.error) {
    stEl.textContent = wc.error;
    stEl.style.color = '#fda4af';
  } else {
    const tsPart = wc.last_scan_at ? ` • Scanned ${wc.last_scan_at}` : '';
    stEl.textContent = `${wc.status || 'Ready'}${tsPart}`;
    stEl.style.color = '#94a3b8';
  }
}

export async function refreshWifiClientNow() {
  try {
    const res = await apiFetch('/api/wifi/client/status');
    if (res && res.ok) {
      const wc = await res.json();
      if (S.latestSnap) S.latestSnap.wifi_client = wc;
      renderWifiClientPane(wc);
    }
  } catch (_) {}
}

export function scanWifiClientNow() {
  apiPost('/api/wifi/client/scan', {});
}

function _confirmWifiLeaveOrConnect(ssid, fn) {
  const wc = (S.latestSnap && S.latestSnap.wifi_client) || {};
  const isRemoteBrowser = window.location.hostname && !['localhost', '127.0.0.1'].includes(window.location.hostname);
  if (wc.ap_mode_active && isRemoteBrowser) {
    openConfirmModal({
      title: 'SWITCH WI-FI MODE',
      message: `Joining "${ssid}" will disable Field AP (JackTrace-AP) and switch wlan0 to client Wi-Fi. Continue?`,
      confirmText: 'Join Network',
      danger: false,
      onConfirm: fn
    });
    return;
  }
  fn();
}

export function joinClientSavedIdx(idx) {
  const p = S.wifiClientSavedRows[idx];
  if (!p) return;
  _confirmWifiLeaveOrConnect(p.ssid || p.name, () => {
    apiPost('/api/wifi/client/connect', { ssid: p.ssid || '', profile_name: p.name });
  });
}

export function _promptJoinSsid(ssid, security, saved, profileName) {
  if (saved && profileName) {
    _confirmWifiLeaveOrConnect(ssid, () => {
      apiPost('/api/wifi/client/connect', { ssid, profile_name: profileName });
    });
    return;
  }
  if ((security || '').toLowerCase() === 'open') {
    _confirmWifiLeaveOrConnect(ssid, () => {
      apiPost('/api/wifi/client/connect', { ssid });
    });
    return;
  }
  openTouchKeyboard({
    title: `Wi-Fi Password • ${ssid}`,
    initialValue: '',
    mode: 'text',
    secret: true,
    onDone: (pw) => {
      _confirmWifiLeaveOrConnect(ssid, () => {
        apiPost('/api/wifi/client/connect', { ssid, password: pw });
      });
    }
  });
}

export function joinClientAvailIdx(idx) {
  const n = S.wifiClientAvailRows[idx];
  if (!n) return;
  _promptJoinSsid(n.ssid, n.security, Boolean(n.saved), n.profile_name || '');
}

export function openHiddenWifiJoin() {
  openTouchKeyboard({
    title: 'Hidden Wi-Fi Network SSID',
    initialValue: '',
    mode: 'text',
    onDone: (rawSsid) => {
      const ssid = (rawSsid || '').trim();
      if (!ssid) return;
      openTouchKeyboard({
        title: `Password for "${ssid}" (CLR if Open)`,
        initialValue: '',
        mode: 'text',
        secret: true,
        onDone: (pw) => {
          _confirmWifiLeaveOrConnect(ssid, () => {
            apiPost('/api/wifi/client/connect', { ssid, password: pw || null, hidden: true });
          });
        }
      });
    }
  });
}

export function disconnectWifiNow() {
  const wc = (S.latestSnap && S.latestSnap.wifi_client) || {};
  if (!wc.connected) return;
  openConfirmModal({
    title: 'DISCONNECT WI-FI',
    message: `Disconnect wlan0 from "${wc.active_ssid}"? If managing remotely over Wi-Fi, you will lose connection until reconnected on touchscreen.`,
    confirmText: 'Disconnect',
    danger: true,
    onConfirm: () => apiPost('/api/wifi/client/disconnect', {})
  });
}

export function forgetClientIdx(idx) {
  const p = S.wifiClientSavedRows[idx];
  if (!p) return;
  openConfirmModal({
    title: 'FORGET SAVED WI-FI',
    message: `Forget saved Wi-Fi network "${p.ssid || p.name}"?`,
    confirmText: 'Forget Network',
    danger: true,
    onConfirm: () => apiPost('/api/wifi/client/forget', { uuid: p.uuid, name: p.name })
  });
}

// ==================== SYNC, NETBOX & BT PRINTER ====================
export function setAuditTab(tab) {
  S.auditTab = ['log', 'map', 'sync', 'printer'].includes(tab) ? tab : 'log';
  ['log', 'map', 'sync', 'printer'].forEach(t => {
    document.getElementById('atab-' + t)?.classList.toggle('active', t === S.auditTab);
    document.getElementById('audit-pane-' + t)?.classList.toggle('hidden', t !== S.auditTab);
  });
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function renderSyncPane(sy) {
  const whBtn = document.getElementById('btn-wh-toggle');
  whBtn.textContent = sy.webhook_enabled ? 'ON' : 'OFF';
  whBtn.classList.toggle('active', Boolean(sy.webhook_enabled));
  document.getElementById('sync-wh-url').textContent = sy.webhook_url || 'Not set';
  document.getElementById('sync-wh-tok').textContent = sy.webhook_has_token ? 'Configured (Masked)' : 'None';

  const nbBtn = document.getElementById('btn-nb-toggle');
  nbBtn.textContent = sy.netbox_enabled ? 'ON' : 'OFF';
  nbBtn.classList.toggle('active', Boolean(sy.netbox_enabled));
  document.getElementById('sync-nb-url').textContent = sy.netbox_url || 'Not set';
  document.getElementById('sync-nb-tok').textContent = sy.netbox_has_token ? 'Configured (Masked)' : 'None';

  document.getElementById('sync-queue-summary').textContent =
    `OFFLINE RETRY QUEUE • ${sy.pending_count || 0} Pending • ${sy.sent_count || 0} Sent • ${sy.failed_count || 0} Failed`;

  const autoBtn = document.getElementById('btn-sync-auto');
  autoBtn.textContent = sy.auto_sync_on_save ? 'Auto-Sync: ON' : 'Auto-Sync: OFF';
  autoBtn.classList.toggle('active', Boolean(sy.auto_sync_on_save));
  document.getElementById('btn-sync-flush').textContent = sy.syncing ? '⏳ Syncing...' : '🔄 Flush';

  const rows = (sy.recent_queue || []).slice(0, 4);
  const tbody = document.getElementById('sync-queue-tbody');
  const syncHtml = !rows.length
    ? '<tr><td colspan="4" style="text-align:center;color:#64748b;padding:16px;">Sync queue is empty. Tap ☁️ Push Job or enable Auto-Sync on Save.</td></tr>'
    : rows.map(q => {
      const col = q.status === 'SENT' ? '#4ade80' : (q.status === 'FAILED' ? '#fda4af' : '#fcd34d');
      const det = q.last_error ? q.last_error : (q.status === 'SENT' ? 'Delivered' : 'Waiting retry');
      return `<tr>
        <td style="text-transform:uppercase;font-weight:700;">${esc(q.target)}</td>
        <td>${esc(q.drop_label)}</td>
        <td style="font-weight:800;color:${col}">${esc(q.status)}</td>
        <td style="color:#94a3b8">#${q.attempts} • ${esc(det)}</td>
      </tr>`;
    }).join('');
  if (tbody && hasChanged('sync-queue-tbody', syncHtml)) {
    tbody.innerHTML = syncHtml;
  }
  const tsSuffix = sy.last_sync_at ? ` (${sy.last_sync_at})` : '';
  document.getElementById('sync-last-status').textContent = `${sy.last_status || 'Ready'}${tsSuffix}`;
}

export function editWebhookUrl() {
  const cur = (S.latestSnap && S.latestSnap.sync && S.latestSnap.sync.webhook_url) || 'http://192.168.0.';
  openTouchKeyboard({
    title: 'Webhook (JSON) Endpoint URL',
    initialValue: cur,
    mode: 'text',
    onDone: (val) => apiPost('/api/sync/config', { webhook_url: val.trim(), webhook_enabled: Boolean(val.trim()) })
  });
}

export function editWebhookToken() {
  openTouchKeyboard({
    title: 'Webhook Bearer Token (Stored Masked)',
    initialValue: '',
    mode: 'text',
    secret: true,
    onDone: (val) => {
      if (val.trim()) apiPost('/api/sync/config', { webhook_token: val.trim() });
    }
  });
}

export function clearWebhookToken() {
  apiPost('/api/sync/config', { webhook_token: '' });
}

export function toggleWebhookEnabled() {
  const cur = Boolean(S.latestSnap && S.latestSnap.sync && S.latestSnap.sync.webhook_enabled);
  apiPost('/api/sync/config', { webhook_enabled: !cur });
}

export function editNetboxUrl() {
  const cur = (S.latestSnap && S.latestSnap.sync && S.latestSnap.sync.netbox_url) || 'http://192.168.0.';
  openTouchKeyboard({
    title: 'NetBox DCIM Base URL',
    initialValue: cur,
    mode: 'text',
    onDone: (val) => apiPost('/api/sync/config', { netbox_url: val.trim(), netbox_enabled: Boolean(val.trim()) })
  });
}

export function editNetboxToken() {
  openTouchKeyboard({
    title: 'NetBox API Token (Stored Masked)',
    initialValue: '',
    mode: 'text',
    secret: true,
    onDone: (val) => {
      if (val.trim()) apiPost('/api/sync/config', { netbox_token: val.trim() });
    }
  });
}

export function clearNetboxToken() {
  apiPost('/api/sync/config', { netbox_token: '' });
}

export function toggleNetboxEnabled() {
  const cur = Boolean(S.latestSnap && S.latestSnap.sync && S.latestSnap.sync.netbox_enabled);
  apiPost('/api/sync/config', { netbox_enabled: !cur });
}

export function testNetboxNow() {
  apiPost('/api/sync/test-netbox', {});
}

export function toggleAutoSync() {
  const cur = Boolean(S.latestSnap && S.latestSnap.sync && S.latestSnap.sync.auto_sync_on_save);
  apiPost('/api/sync/config', { auto_sync_on_save: !cur });
}

export function pushJobToSync() {
  apiPost('/api/sync/push-job', {});
}

export function flushSyncNow() {
  apiPost('/api/sync/flush', {});
}

export function clearSyncQueueNow() {
  apiPost('/api/sync/queue/clear', { only_sent: false });
}

export function renderPrinterPane(prt, audit) {
  document.getElementById('btn-prt-scan').textContent = prt.scanning ? '⏳ Scanning...' : '🔍 Scan BT';
  const protoTag = prt.resolved_protocol === 'orgbro_x3' ? 'ORGBRO X3' : 'ESC/POS';
  document.getElementById('prt-selected-lbl').textContent = prt.selected_mac
    ? `${prt.selected_name} (${prt.selected_mac} · ${protoTag})`
    : 'Not Paired';

  const devs = prt.devices || [];
  S.printerDevRows = devs;
  const listEl = document.getElementById('prt-dev-list');
  const prtHtml = !devs.length
    ? '<div style="font-size:10.5px;color:#64748b;padding:8px 4px;">No Bluetooth printers listed yet. Tap 🔍 Scan BT or ✎ MAC.</div>'
    : devs.map((d, idx) => {
      const sel = d.mac && d.mac === prt.selected_mac;
      const badge = d.paired ? 'Paired' : 'Discovered';
      return `<div class="prt-row ${sel ? 'selected' : ''}">
        <div style="min-width:0;">
          <div style="font-size:11px;" class="wifi-ssid-txt">${esc(d.name)}</div>
          <div class="wifi-sub-txt mono">${esc(d.mac)} • ${badge}</div>
        </div>
        <button class="mini-btn ${sel ? 'active' : ''}" data-action="selectPrinterByIdx" data-arg="${idx}" data-arg-type="num">${sel ? '✓ Active' : 'Pair / Use'}</button>
      </div>`;
    }).join('');
  if (listEl && hasChanged('prt-dev-list', prtHtml)) {
    listEl.innerHTML = prtHtml;
  }

  const hasSaved = Boolean(audit && audit.recent_ports && audit.recent_ports.length);
  document.getElementById('btn-prt-last').disabled = !hasSaved;
  document.getElementById('btn-prt-live').textContent = prt.printing ? '⏳ Printing...' : '🧾 Print Live Port';

  if (prt.last_preview) {
    document.getElementById('prt-preview').textContent = prt.last_preview;
  }
  const printTs = prt.last_print_at ? ` • ${prt.last_print_at}` : '';
  document.getElementById('prt-status').textContent = `${prt.last_status || 'Ready'}${printTs}`;
}

export function scanPrintersNow() {
  apiPost('/api/printer/scan', {});
}

export function selectPrinterDevice(mac, name) {
  apiPost('/api/printer/select', { mac, name, channel: 1 });
}

export function selectPrinterByIdx(idx) {
  const d = S.printerDevRows[idx];
  if (!d) return;
  selectPrinterDevice(d.mac || '', d.name || 'BT Thermal');
}

export function openManualPrinterMac() {
  const cur = (S.latestSnap && S.latestSnap.printer && S.latestSnap.printer.selected_mac) || '00:11:22:33:44:55';
  openTouchKeyboard({
    title: 'Bluetooth Thermal Printer MAC (AA:BB:CC:DD:EE:FF)',
    initialValue: cur,
    mode: 'hex',
    onDone: (val) => {
      const cleaned = val.trim().toUpperCase();
      if (cleaned) apiPost('/api/printer/select', { mac: cleaned, name: 'BT 58mm Printer', channel: 1 });
    }
  });
}

export function printLiveReceiptNow() {
  apiPost('/api/printer/print-live', {});
}

export function printSavedPort(rowId) {
  H.nav('audit');
  setAuditTab('printer');
  apiPost(`/api/printer/print-port/${rowId}`, {});
}

export function printLastSavedDrop() {
  const rows = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.recent_ports) || [];
  if (!rows.length) return;
  apiPost(`/api/printer/print-port/${rows[0].id}`, {});
}

// ==================== MULTI-NIC & INLINE TAP ====================
export function renderNicsPane(hw, link) {
  const nics = hw.nics || [];
  const tap = hw.tap || {};
  const listEl = document.getElementById('sys-nic-list');

  const nicsHtml = !nics.length
    ? '<div style="font-size:11px;color:#64748b;">No wired Ethernet NICs detected</div>'
    : nics.map(n => {
      const spd = n.carrier_up
        ? (n.speed_mbps >= 2500 ? `${(n.speed_mbps / 1000).toFixed(1)}GbE` : `${n.speed_mbps || '?'}M`)
        : 'Down';
      const usbTag = n.is_usb ? 'USB' : 'Onboard';
      const capTag = n.supports_2500 ? '2.5G Capable' : '1G';
      return `<div class="nic-row ${n.active ? 'selected' : ''}">
        <div style="min-width:0;">
          <div style="font-size:11.5px;" class="wifi-ssid-txt">${esc(n.iface)} • <span class="v-amber">${spd}</span> (${usbTag} / ${esc(n.driver)} / ${capTag})</div>
          <div class="wifi-sub-txt mono">MAC: ${esc(n.mac)} • State: ${esc(n.operstate)}</div>
        </div>
        <button class="mini-btn ${n.active ? 'active' : ''}" ${tap.active ? 'disabled' : ''} data-action="selectTestNic" data-arg="${esc(n.iface)}">${n.active ? '✓ Active' : 'Use Port'}</button>
      </div>`;
    }).join('');
  if (listEl && hasChanged('sys-nic-list', nicsHtml)) {
    listEl.innerHTML = nicsHtml;
  }

  const selA = document.getElementById('sel-tap-nica');
  const selB = document.getElementById('sel-tap-nicb');
  const selSecA = document.getElementById('sel-sec-tap-nica');
  const selSecB = document.getElementById('sel-sec-tap-nicb');

  const optsB = nics.length > 1 ? nics : [...nics, { iface: 'eth1' }];
  const optsAHtml = nics.map(n => `<option value="${esc(n.iface)}">${esc(n.iface)}</option>`).join('');
  const optsBHtml = optsB.map(n => `<option value="${esc(n.iface)}">${esc(n.iface)}</option>`).join('');
  [selA, selSecA].forEach((el, idx) => {
    if (el && document.activeElement !== el) {
      const cur = el.value || tap.nic_a || (nics[0] ? nics[0].iface : 'eth0');
      if (hasChanged(`tap-sel-a-${idx}`, optsAHtml)) el.innerHTML = optsAHtml;
      if (cur && el.value !== cur) el.value = cur;
    }
  });
  [selB, selSecB].forEach((el, idx) => {
    if (el && document.activeElement !== el) {
      const defB = nics.length > 1 ? nics[1].iface : 'eth1';
      const cur = el.value || tap.nic_b || defB;
      if (hasChanged(`tap-sel-b-${idx}`, optsBHtml)) el.innerHTML = optsBHtml;
      if (cur && el.value !== cur) el.value = cur;
    }
  });

  const pktTxt = tap.active
    ? `ACTIVE br0 (${tap.rx_packets || 0} RX / ${tap.tx_packets || 0} TX)`
    : 'Inactive';
  document.getElementById('tap-pkt-lbl').textContent = pktTxt;
  const secPkt = document.getElementById('sec-tap-pkt');
  if (secPkt) secPkt.textContent = pktTxt;

  let noteTxt = '';
  let noteCol = '#94a3b8';
  if (tap.error) {
    noteTxt = tap.error;
    noteCol = '#fcd34d';
  } else if (tap.active) {
    noteTxt = tap.status || `Bridging ${tap.nic_a} ⇄ br0 ⇄ ${tap.nic_b} (LLDP/802.1X passthrough)`;
    noteCol = '#4ade80';
  } else {
    noteTxt = nics.length < 2
      ? 'Only 1 Ethernet NIC detected — plug a USB Ethernet adapter to enable Dual-NIC Inline Tap'
      : 'Ready: bridges Wall Jack ⇄ Client transparently with net.ipv4.ip_forward=0';
  }

  const noteEl = document.getElementById('tap-status-note');
  noteEl.textContent = noteTxt;
  noteEl.style.color = noteCol;
  const secNote = document.getElementById('sec-tap-note');
  if (secNote) {
    secNote.textContent = noteTxt;
    secNote.style.color = noteCol;
  }

  const btnTap = document.getElementById('btn-tap-toggle');
  btnTap.textContent = tap.active ? '⏹ STOP INLINE TAP' : '🔀 ENABLE INLINE TAP';
  btnTap.classList.toggle('active', Boolean(tap.active));
  const btnSecTap = document.getElementById('btn-sec-tap-toggle');
  if (btnSecTap) {
    btnSecTap.textContent = tap.active ? '⏹ STOP INLINE TAP' : '🔀 ENABLE TAP';
    btnSecTap.classList.toggle('active', Boolean(tap.active));
  }
}

export async function refreshNicsNow() {
  try {
    const res = await apiFetch('/api/nics/list');
    if (res && res.ok) {
      const hw = await res.json();
      if (S.latestSnap) {
        S.latestSnap.hw_nics = hw;
        renderNicsPane(hw, S.latestSnap.link || {});
      }
    }
  } catch (_) {}
}

export function selectTestNic(iface) {
  apiPost('/api/nics/select', { iface });
}

export function toggleInlineTap(source = 'sys') {
  const tapActive = Boolean(S.latestSnap && S.latestSnap.hw_nics && S.latestSnap.hw_nics.tap && S.latestSnap.hw_nics.tap.active);
  const idA = source === 'sec' ? 'sel-sec-tap-nica' : 'sel-tap-nica';
  const idB = source === 'sec' ? 'sel-sec-tap-nicb' : 'sel-tap-nicb';
  const nicA = (document.getElementById(idA) && document.getElementById(idA).value) || 'eth0';
  const nicB = (document.getElementById(idB) && document.getElementById(idB).value) || 'eth1';
  apiPost('/api/tap/toggle', { enable: !tapActive, nic_a: nicA, nic_b: nicB });
}

export function openSysNicsTab() {
  document.getElementById('sys-modal').classList.remove('hidden');
  setSysTab('nics');
}

export function openSysNetCalTab() {
  document.getElementById('sys-modal').classList.remove('hidden');
  setSysTab('netcal');
}

export function openSysRemoteTab() {
  document.getElementById('sys-modal').classList.remove('hidden');
  setSysTab('remote');
}

export function openSysUpdateTab() {
  document.getElementById('sys-modal').classList.remove('hidden');
  setSysTab('update');
}

// ==================== OTA SOFTWARE UPDATE ====================
let _restartPollTimer = null;
let _restartSawDown = false;
let _restartStartedAt = 0;

function _fmtInlineMd(escapedLine) {
  let out = escapedLine;
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  return out;
}

export function formatReleaseNotesHtml(mdText) {
  const raw = String(mdText || '').trim();
  if (!raw) return '<div class="v-muted">No release notes provided for this release.</div>';
  const lines = raw.split(/\r?\n/);
  const parts = [];
  let inList = false;

  const closeList = () => {
    if (inList) {
      parts.push('</ul>');
      inList = false;
    }
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      closeList();
      continue;
    }
    const hMatch = trimmed.match(/^(#{1,3})\s+(.*)$/);
    if (hMatch) {
      closeList();
      parts.push(`<div class="upd-md-h">${_fmtInlineMd(esc(hMatch[2]))}</div>`);
      continue;
    }
    const bMatch = trimmed.match(/^[-*•]\s+(.*)$/);
    if (bMatch) {
      if (!inList) {
        parts.push('<ul class="upd-md-list">');
        inList = true;
      }
      parts.push(`<li>${_fmtInlineMd(esc(bMatch[1]))}</li>`);
      continue;
    }
    closeList();
    parts.push(`<p class="upd-md-p">${_fmtInlineMd(esc(trimmed))}</p>`);
  }
  closeList();
  return parts.join('');
}

function _fmtBytesMb(bytes) {
  const n = Number(bytes) || 0;
  if (n <= 0) return '';
  if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024))} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function startUpdateRestartPoller(detailMsg = '') {
  const modal = document.getElementById('update-restart-modal');
  const msgEl = document.getElementById('upd-restart-msg');
  if (modal) modal.classList.remove('hidden');
  if (msgEl && detailMsg) msgEl.textContent = detailMsg;
  if (_restartPollTimer) return;

  _restartSawDown = false;
  _restartStartedAt = Date.now();
  const elapsedEl = document.getElementById('upd-restart-elapsed');
  _restartPollTimer = setInterval(async () => {
    const secs = Math.round((Date.now() - _restartStartedAt) / 1000);
    if (elapsedEl) elapsedEl.textContent = `Waiting for server (${secs}s)...`;
    try {
      const res = await fetch(`/api/auth/status?t=${Date.now()}`, { cache: 'no-store' });
      if (res.ok && (_restartSawDown || secs >= 5)) {
        clearInterval(_restartPollTimer);
        _restartPollTimer = null;
        window.location.reload();
      }
    } catch (_) {
      _restartSawDown = true;
    }
  }, 2000);
}

export function renderUpdatePane(upd) {
  if (!upd) return;
  const curEl = document.getElementById('upd-cur-ver');
  if (!curEl) return;

  curEl.textContent = `Installed v${upd.current_version || '—'}`;
  const badge = document.getElementById('upd-latest-badge');
  const modeBadge = document.getElementById('upd-mode-badge');
  const lastCheck = document.getElementById('upd-last-check');
  const banner = document.getElementById('upd-banner');
  const bannerTxt = document.getElementById('upd-banner-txt');
  const progWrap = document.getElementById('upd-progress-wrap');
  const progFill = document.getElementById('upd-progress-fill');
  const progTxt = document.getElementById('upd-progress-txt');
  const btnCheck = document.getElementById('btn-upd-check');
  const btnInstall = document.getElementById('btn-upd-install');
  const btnAuto = document.getElementById('btn-upd-auto');
  const btnPre = document.getElementById('btn-upd-pre');
  const btnRb = document.getElementById('btn-upd-rollback');
  const notesHdr = document.getElementById('upd-notes-hdr');
  const notesBody = document.getElementById('upd-notes-body');
  const foot = document.getElementById('upd-status-foot');

  if (badge) {
    if (upd.update_available && upd.latest_version) {
      const preTag = upd.is_prerelease ? ' (Pre)' : '';
      badge.textContent = `⬆ v${upd.latest_version}${preTag} Available`;
      badge.className = 'tile-stat upd-badge-avail';
    } else if (upd.latest_version) {
      badge.textContent = `✓ Up to date`;
      badge.className = 'tile-stat upd-badge-ok';
    } else {
      badge.textContent = upd.last_checked_at ? 'No release' : 'Not checked';
      badge.className = 'tile-stat';
    }
  }

  if (modeBadge) {
    const modeLabels = {
      systemd: 'systemd',
      overlayfs_ro: 'RO OverlayFS',
      live_usb: 'Live USB (RAM)',
      demo: 'Demo Mode',
      local_dev: 'Local Dev',
    };
    modeBadge.textContent = modeLabels[upd.install_mode] || upd.install_mode || 'unknown';
  }

  if (lastCheck) {
    const repoTxt = upd.repo || 'GitHub';
    const checkedTxt = upd.last_checked_at ? `Checked ${upd.last_checked_at}` : 'Not checked yet';
    lastCheck.textContent = `${repoTxt} • ${checkedTxt}`;
  }

  if (banner && bannerTxt) {
    const errMsg = upd.error || '';
    const blockMsg = upd.install_block_reason || '';
    if (errMsg) {
      banner.classList.remove('hidden');
      banner.classList.add('upd-banner-err');
      bannerTxt.textContent = `⚠ ${errMsg}`;
    } else if (blockMsg) {
      banner.classList.remove('hidden', 'upd-banner-err');
      bannerTxt.textContent = blockMsg;
    } else {
      banner.classList.add('hidden');
      banner.classList.remove('upd-banner-err');
    }
  }

  const showProg = Boolean(upd.busy || upd.stage === 'restarting');
  if (progWrap) progWrap.classList.toggle('hidden', !showProg);
  if (progFill) progFill.style.width = `${Math.max(5, Number(upd.progress_pct) || 0)}%`;
  if (progTxt) progTxt.textContent = upd.status_detail || 'Working...';

  if (btnCheck) {
    btnCheck.disabled = Boolean(upd.busy);
    btnCheck.textContent = upd.stage === 'checking' ? '⏳ Checking...' : '↻ Check Now';
  }

  if (btnInstall) {
    const canInstallNow = Boolean(upd.update_available && upd.can_install && !upd.busy && upd.stage !== 'restarting');
    btnInstall.disabled = !canInstallNow;
    btnInstall.classList.toggle('active', canInstallNow);
    btnInstall.textContent = upd.busy && upd.stage !== 'checking'
      ? `⏳ ${String(upd.stage || 'working').toUpperCase()}...`
      : (upd.update_available && upd.latest_version ? `⬇ Install v${upd.latest_version}` : '✓ Up to Date');
  }

  if (btnAuto) {
    btnAuto.classList.toggle('active', Boolean(upd.auto_check));
    btnAuto.textContent = upd.auto_check ? 'Auto-Check: ON' : 'Auto-Check: OFF';
  }
  if (btnPre) {
    btnPre.classList.toggle('active', Boolean(upd.include_prereleases));
    btnPre.textContent = upd.include_prereleases ? 'Pre-releases: ON' : 'Pre-releases: OFF';
  }
  if (btnRb) {
    const showRb = Boolean(upd.rollback_available);
    btnRb.classList.toggle('hidden', !showRb);
    btnRb.disabled = Boolean(upd.busy || !upd.can_install);
    btnRb.textContent = upd.rollback_version ? `↩ Rollback v${upd.rollback_version}` : '↩ Rollback';
  }

  if (notesHdr && notesBody) {
    if (upd.latest_version) {
      const pubDate = upd.published_at ? String(upd.published_at).slice(0, 10) : '';
      const sz = _fmtBytesMb(upd.asset_size_bytes);
      const meta = [pubDate, sz].filter(Boolean).join(' • ');
      notesHdr.textContent = `${upd.release_title || 'Release ' + upd.latest_tag}${meta ? ' — ' + meta : ''}`;
      const notesHtml = formatReleaseNotesHtml(upd.release_notes);
      if (hasChanged('upd-notes-body', notesHtml)) {
        notesBody.innerHTML = notesHtml;
      }
    } else {
      notesHdr.textContent = 'Release Notes';
      const emptyHtml = 'Tap <b>Check Now</b> to check GitHub Releases for a newer version of JackTrace.';
      if (hasChanged('upd-notes-body', emptyHtml)) {
        notesBody.innerHTML = emptyHtml;
      }
    }
  }

  if (foot) {
    foot.textContent = upd.error ? `Error: ${upd.error}` : (upd.status_detail || 'Ready');
    foot.style.color = upd.error ? '#fda4af' : '';
  }
}

export async function checkUpdatesNow() {
  const btn = document.getElementById('btn-upd-check');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '⏳ Checking...';
  }
  const snap = await apiPost('/api/update/check', {});
  if (snap && snap.update) {
    if (snap.update.error) showToast(snap.update.error, 'err', 2600);
    else if (snap.update.update_available) showToast(`Update v${snap.update.latest_version} available!`, 'ok', 2600);
    else showToast(`JackTrace v${snap.update.current_version} is up to date`, 'info', 2200);
  }
}

export function installUpdateNow() {
  const upd = (S.latestSnap && S.latestSnap.update) || {};
  if (!upd.update_available || !upd.latest_version) return;
  const isLive = upd.install_mode === 'live_usb';
  const msg = isLive
    ? `Download and install v${upd.latest_version} into RAM?\n\nNote: On Live USB, this update only lasts until reboot. Flash the latest Live ISO for permanent updates.`
    : `Download, verify SHA-256 checksum, and install JackTrace v${upd.latest_version}?\n\nYour audit logs and settings in data/ will be preserved. The service will restart automatically.`;
  openConfirmModal({
    title: `INSTALL JACKTRACE v${upd.latest_version}`,
    message: msg,
    confirmText: `Install v${upd.latest_version}`,
    danger: false,
    onConfirm: async () => {
      const snap = await apiPost('/api/update/install', { allow_ephemeral_live: isLive });
      if (snap && snap.update) renderUpdatePane(snap.update);
    }
  });
}

export function rollbackUpdateNow() {
  const upd = (S.latestSnap && S.latestSnap.update) || {};
  if (!upd.rollback_available) return;
  const ver = upd.rollback_version ? `v${upd.rollback_version}` : 'previous backup';
  openConfirmModal({
    title: 'ROLLBACK JACKTRACE',
    message: `Restore JackTrace to ${ver} from the local backup and restart? Your data/ directory will not be modified.`,
    confirmText: `Restore ${ver}`,
    danger: true,
    onConfirm: async () => {
      const snap = await apiPost('/api/update/rollback', {});
      if (snap && snap.update) renderUpdatePane(snap.update);
    }
  });
}

export function toggleAutoUpdateCheck() {
  const cur = Boolean(S.latestSnap && S.latestSnap.update && S.latestSnap.update.auto_check);
  apiPost('/api/update/config', { auto_check: !cur });
}

export function toggleUpdatePrereleases() {
  const cur = Boolean(S.latestSnap && S.latestSnap.update && S.latestSnap.update.include_prereleases);
  apiPost('/api/update/config', { include_prereleases: !cur });
}

export function openAuditFromTap() {
  document.getElementById('sys-modal').classList.add('hidden');
  H.nav('sec');
  H.setSecTab('pcap');
}

export function setBacklight(pct) {
  apiPost('/api/system/backlight', { pct });
}

export function powerAction(action) {
  const isShut = action === 'shutdown';
  const label = isShut
    ? 'Safely shut down the device now? Wait 10 seconds for the LED to stop flashing before unplugging USB-C power.'
    : 'Reboot JackTrace now?';
  openConfirmModal({
    title: isShut ? 'SAFE SHUTDOWN' : 'REBOOT JACKTRACE',
    message: label,
    confirmText: isShut ? 'Shut Down' : 'Reboot',
    danger: true,
    onConfirm: async () => {
      await apiPost('/api/system/power', { action });
      toggleSysModal();
    }
  });
}

export function changeMode() {
  const val = document.getElementById('sel-source').value;
  const iface = document.getElementById('inp-iface').value.trim() || 'eth0';
  if (val === 'live') {
    apiPost('/api/mode', { demo_mode: false, demo_scenario: 'healthy_1g', iface });
  } else {
    const scen = val.split(':')[1] || 'healthy_1g';
    apiPost('/api/mode', { demo_mode: true, demo_scenario: scen, iface });
  }
}

export function toggleRawJson() {
  const d = document.getElementById('json-drawer');
  d.classList.toggle('hidden');
  if (!d.classList.contains('hidden') && S.latestSnap) {
    d.textContent = formatRedactedJson(S.latestSnap);
  }
}

export function enterKiosk() {
  document.body.classList.remove('app-mode');
  document.body.classList.toggle('kiosk-mode');
}

export function enterAppMode() {
  document.body.classList.remove('kiosk-mode');
  document.body.classList.toggle('app-mode');
}

export async function captureGoldenBaselineNow() {
  const data = await apiPost('/api/audit/baseline/capture', {});
  if (data) showToast('★ Saved current port as Golden Port Baseline', 'ok', 2200);
}

export async function captureGoldenFromPort(rowId) {
  S.auditAllSig = '';
  const data = await apiPost('/api/audit/baseline/capture', { port_id: Number(rowId) });
  if (data) showToast('★ Promoted saved drop to Golden Port Baseline', 'ok', 2200);
}

export async function clearGoldenBaselineNow() {
  try {
    const res = await apiFetch('/api/audit/baseline', { method: 'DELETE' });
    if (!res) return;
    if (res.ok) {
      const data = await res.json();
      if (data && data.link) H.renderSnapshot(data);
      showToast('Golden Port Baseline cleared', 'info', 2000);
    }
  } catch (_) {
    showToast('Failed to clear Golden Baseline', 'err');
  }
}

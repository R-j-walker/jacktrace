// Core views: Topbar, LIVE Workbench, AutoTest Checklist, Switch Faceplate & Cable TDR/Wiremap.

import {
  S,
  H,
  esc,
  hasChanged,
  setVerdictClass,
  copyToClipboard,
  apiPost,
  recordSpeedRunHistory,
  getChartTheme,
  fmtDistance,
  toggleCableUnit,
} from './state.js?v=6.9';
import { openTouchKeyboard } from './keyboard.js?v=6.9';

export { toggleCableUnit };

export function isWideLinkSplit() {
  return document.body.classList.contains('app-mode') && window.innerWidth >= 1080 && window.innerHeight >= 580;
}

export function drillAutoTestStep(key) {
  if (key === 'link') { H.nav('link'); return; }
  if (key === 'switch') { H.nav('sw'); H.setSwTab('panel'); return; }
  if (key === 'dhcp') { H.nav('sec'); H.setSecTab('forensics'); return; }
  if (key === 'gateway') { H.nav('diag'); H.setDiagTab('ping'); return; }
  if (key === 'dns') { H.nav('diag'); H.setDiagTab('dns'); return; }
  if (key === 'wan') { H.nav('diag'); H.setDiagTab('speed'); return; }
  if (key === 'security') { H.nav('sec'); H.setSecTab('grade'); return; }
  if (key === 'poe_vlan') { H.nav('sw'); H.setSwTab('vlan'); }
}

export function renderAutoTestView(s) {
  const at = s.autotest || {};
  const banner = document.getElementById('at-banner');
  const chip = document.getElementById('at-verdict-chip');
  const verdict = at.verdict || s.autotest_verdict || 'WAITING';

  document.getElementById('at-banner-title').textContent = `AUTOTEST • ${verdict} (${at.passed_count || 0}/${at.total_count || 7})`;
  document.getElementById('at-banner-sub').textContent = `${at.summary || 'Waiting for link...'} • Time: ${at.duration_s || 0}s`;
  banner.classList.toggle('warn', verdict === 'FAIL');

  chip.textContent = verdict;
  setVerdictClass(chip, verdict);

  const btnProf = document.getElementById('btn-at-profile');
  const isLan = at.profile === 'lan_only';
  btnProf.textContent = isLan ? 'Profile: LAN-Only' : 'Profile: WAN';
  btnProf.classList.toggle('active', isLan);

  const btnAutoLog = document.getElementById('btn-at-autolog');
  btnAutoLog.textContent = at.auto_log ? 'Auto-Log: ON' : 'Auto-Log: OFF';
  btnAutoLog.classList.toggle('active', Boolean(at.auto_log));

  const steps = at.steps || [];
  const cardsHtml = steps.map(st => `
    <div class="at-step clickable st-${esc(st.status)}" data-action="drillAutoTestStep" data-arg="${esc(st.key)}" title="Tap to open diagnostic view">
      <div class="at-step-top">
        <span class="at-step-lbl">${esc(st.label)}<span class="at-step-arr">▸</span></span>
        <span class="st-badge ${esc(st.status)}">${esc(st.status)}</span>
      </div>
      <div class="at-step-val">${esc(st.value)}</div>
      <div class="at-step-det">${esc(st.detail)}</div>
    </div>
  `).join('');

  const poeStr = (s.poe && s.poe.supported)
    ? `${s.poe.standard}${s.poe.allocated_watts ? ' (' + s.poe.allocated_watts + 'W)' : ''}`
    : 'No PoE TLV';
  const taggedList = (s.vlan && s.vlan.tagged_vlans) ? s.vlan.tagged_vlans : [];
  const baseVlan = s.vlan && s.vlan.native_vlan ? `VLAN ${s.vlan.native_vlan}` : 'Untagged';
  const extraTags = taggedList.filter(v => v !== (s.vlan && s.vlan.native_vlan));
  const vlanStr = extraTags.length
    ? (s.vlan && s.vlan.native_vlan ? `${baseVlan} • Tag: ${extraTags.join(',')}` : `Tag: ${extraTags.join(',')}`)
    : baseVlan;
  const nextDrop = s.audit && s.audit.next_drop_label ? s.audit.next_drop_label : 'W-01';
  const l3Meta = [];
  if (s.l3 && s.l3.ipv6_slaac_ok) l3Meta.push('IPv6 OK');
  if (s.l3 && s.l3.ntp_ok) l3Meta.push(`NTP ${s.l3.ntp_rtt_ms ?? ''}ms`);
  if (s.l3 && s.l3.dhcp_dora_ms !== null && s.l3.dhcp_dora_ms !== undefined) l3Meta.push(`DORA ${s.l3.dhcp_dora_ms}ms`);
  const extraMeta = l3Meta.length ? ` • ${l3Meta.join(' · ')}` : '';
  const eighthCard = `
    <div class="at-step clickable st-WAIT" data-action="drillAutoTestStep" data-arg="poe_vlan" title="Tap to open VLAN Trunk Probe">
      <div class="at-step-top">
        <span class="at-step-lbl">PoE / VLAN / Audit Drop<span class="at-step-arr">▸</span></span>
        <span class="st-badge WAIT">${esc(nextDrop)}</span>
      </div>
      <div class="at-step-val">${esc(vlanStr)} • ${esc(poeStr)}</div>
      <div class="at-step-det">Session #${s.port_session_id || 1} • Logged Drops: ${s.audit ? s.audit.total_saved : 0}${esc(extraMeta)}</div>
    </div>
  `;

  const gridHtml = cardsHtml + eighthCard;
  if (hasChanged('at-grid', gridHtml)) {
    document.getElementById('at-grid').innerHTML = gridHtml;
  }
}

export function selectFaceplatePort(portKey) {
  S.selectedFpPort = String(portKey);
  if (S.latestSnap && S.latestSnap.switch) {
    renderFaceplate(S.latestSnap.switch, S.latestSnap.blink || {}, S.latestSnap);
  }
}

function _buildSnmpPortMap(s) {
  const m = new Map();
  const list = (s && s.snmp && Array.isArray(s.snmp.ports)) ? s.snmp.ports : [];
  list.forEach(pe => {
    if (pe && pe.port_number != null) m.set(Number(pe.port_number), pe);
  });
  return m;
}

function _formatSnmpPortBadge(pe) {
  if (!pe) return '';
  const st = pe.admin_down ? 'ADMIN DOWN' : (pe.oper_up ? `UP${pe.speed_mbps ? ' ' + (pe.speed_mbps >= 1000 ? (pe.speed_mbps / 1000) + 'G' : pe.speed_mbps + 'M') : ''}` : 'DOWN');
  const alias = pe.if_alias ? ` · "${pe.if_alias}"` : '';
  return `${pe.if_name} · ${st}${alias}`;
}

function _buildFpInspectorText(sw, s, selKey, total, sfpBase, sfpCount, target, snmpMap) {
  const link = (s && s.link) || {};
  const poe = (s && s.poe) || {};
  const vlan = (s && s.vlan) || {};
  const peers = new Set((sw.panel && sw.panel.active_peer_ports) || []);
  const sfpDom = link.sfp_dom || {};
  if (String(selKey).startsWith('sfp-')) {
    const idx = parseInt(String(selKey).slice(4), 10) || 0;
    const sfpNum = sfpBase + idx;
    const sfpSnmp = snmpMap && snmpMap.get(sfpNum);
    if (sfpDom.present && idx === 0) {
      const txS = sfpDom.tx_power_dbm != null ? `Tx ${sfpDom.tx_power_dbm}dBm` : '';
      const rxS = sfpDom.rx_power_dbm != null ? `Rx ${sfpDom.rx_power_dbm}dBm` : '';
      const tS = sfpDom.temp_c != null ? `${sfpDom.temp_c}°C` : '';
      return `SFP+ Bay ${sfpNum} · Optics DOM Active (${[txS, rxS, tS].filter(Boolean).join(' · ') || sfpDom.vendor})`;
    }
    if (target === sfpNum) {
      return `SFP+ Bay ${sfpNum} (${sw.port_id}) · Connected Uplink (${link.speed_mbps || '?'}M)`;
    }
    if (sfpSnmp) {
      return `SFP+ Bay ${sfpNum} · ${_formatSnmpPortBadge(sfpSnmp)}`;
    }
    return `SFP+ Bay ${sfpNum} (${sw.switch_name || 'Switch'}) · Fiber Uplink Slot (${idx < sfpCount ? 'Ready' : '—'})`;
  }
  const p = parseInt(String(selKey), 10);
  if (!Number.isFinite(p)) return 'Tap any RJ45 port or SFP+ bay to inspect live switch/port telemetry';
  const pe = snmpMap && snmpMap.get(p);
  if (p === target) {
    const spd = link.carrier_up ? `${link.speed_mbps >= 2500 ? (link.speed_mbps / 1000).toFixed(1) + 'G' : (link.speed_mbps || '?') + 'M'}` : 'No Carrier';
    const poeShort = poe.standard
      ? poe.standard.replace(/^802\.3[a-z]+\s+/i, '').trim()
      : 'PoE';
    const poeTxt = poe.supported ? `${poeShort}${poe.allocated_watts ? ' ' + poe.allocated_watts + 'W' : ''}` : 'No PoE';
    const vlanTxt = vlan.native_vlan ? `V${vlan.native_vlan}` : 'Untagged';
    const sn = (s && s.snmp) || {};
    const aliasTxt = (sn.matched_if_alias || (pe && pe.if_alias) || '').trim();
    const aliasPart = aliasTxt ? ` · "${aliasTxt}"` : '';
    const macCnt = Array.isArray(sn.matched_port_macs) ? sn.matched_port_macs.length : 0;
    const macPart = macCnt ? ` · ${macCnt} MAC${macCnt === 1 ? '' : 's'}` : '';
    const snmpMatched = sn.matched_port && sn.matched_port !== '—'
      ? ` · Err ${sn.if_in_errors ?? 0}/${sn.if_out_errors ?? 0}`
      : '';
    return `Port ${p} (${sw.port_id || 'This Port'})${aliasPart} · ${spd} · ${poeTxt} · ${vlanTxt} · ${link.rx_crc_errors || 0} CRC${macPart}${snmpMatched}`;
  }
  if (pe) {
    return `Port ${p} · ${_formatSnmpPortBadge(pe)}`;
  }
  if (peers.has(p)) {
    return `Port ${p} · Active Peer Port on ${sw.switch_name || 'Switch'} (tap SNMP tab for per-port status/aliases)`;
  }
  return `Port ${p} · Down / Unpatched on ${sw.switch_name || 'Switch'}`;
}

export function renderFaceplate(sw, blink, fullSnap = null) {
  const grid = document.getElementById('fp-grid');
  if (!grid) return;
  const s = fullSnap || S.latestSnap || {};
  const poeSupported = Boolean(s.poe && s.poe.supported);
  const sfpDom = (s.link && s.link.sfp_dom) || {};
  const card = grid.closest('.faceplate-panel');
  const total = (sw.panel && sw.panel.total_ports) ? sw.panel.total_ports : 24;
  const target = sw.detected && sw.panel ? sw.panel.port_number : null;
  const peers = new Set((sw.panel && sw.panel.active_peer_ports) || []);
  const snmpMap = _buildSnmpPortMap(s);

  const _portClassAndTitle = (p) => {
    const isTgt = p === target;
    if (isTgt) {
      const pe = snmpMap.get(p);
      const tTitle = pe ? `Port ${p} — ${_formatSnmpPortBadge(pe)}` : `Port ${p} (Connected)`;
      return { cls: targetCls, title: tTitle };
    }
    const pe = snmpMap.get(p);
    if (pe) {
      const cls = pe.oper_up ? ((pe.speed_mbps != null && pe.speed_mbps < 1000) ? 'peer-slow' : 'peer') : (pe.admin_down ? 'admin-down' : '');
      return { cls, title: `Port ${p} — ${_formatSnmpPortBadge(pe)}` };
    }
    return { cls: peers.has(p) ? 'peer' : '', title: `Port ${p}` };
  };

  if (!S.selectedFpPort && target) {
    S.selectedFpPort = String(target);
  }
  const selKey = S.selectedFpPort || (target ? String(target) : '');

  const fpTitle = document.getElementById('fp-title');
  if (fpTitle) {
    const upCnt = s.snmp && s.snmp.ports_total_count ? ` (${s.snmp.ports_up_count}/${s.snmp.ports_total_count} UP)` : '';
    fpTitle.textContent = `${total}-PORT PANEL MAP${upCnt}`;
  }
  grid.classList.remove('cols-8', 'cols-12', 'cols-24');
  if (card) card.classList.toggle('wide-48', total > 24);

  const blinkTag = document.getElementById('fp-blink-tag');
  if (blinkTag) {
    if (blink.active) {
      blinkTag.textContent = `● ${blink.phase} (${blink.remaining_seconds}s)`;
      blinkTag.classList.add('active');
    } else {
      blinkTag.textContent = 'LED: NORMAL';
      blinkTag.classList.remove('active');
    }
  }

  let targetCls = 'target';
  if (blink.active) {
    if (blink.phase.includes('GREEN') || blink.phase.includes('ON')) targetCls = 'target-green';
    else if (blink.phase.includes('AMBER')) targetCls = 'target-amber';
    else if (blink.phase.includes('OFF')) targetCls = 'target-off';
  }

  const fpFoot = document.getElementById('fp-footer');
  let cells = [];
  if (total === 8) {
    grid.classList.add('cols-8');
    if (fpFoot) fpFoot.textContent = 'Single Row (01–08) + SFP+ Uplinks';
    for (let p = 1; p <= 8; p++) {
      const isTgt = p === target;
      const { cls, title } = _portClassAndTitle(p);
      const selCls = selKey === String(p) ? 'selected' : '';
      const poeMark = (isTgt && poeSupported) ? '<span class="rj-poe-mark">⚡</span>' : '';
      cells.push(`<button type="button" class="rj-cell ${cls} ${selCls}" data-action="selectFaceplatePort" data-arg="${p}" title="${esc(title)}">${poeMark}${p}</button>`);
    }
  } else {
    const cols = Math.min(24, Math.max(8, Math.floor(total / 2)));
    grid.classList.add(cols === 8 ? 'cols-8' : (cols > 12 ? 'cols-24' : 'cols-12'));
    if (fpFoot) fpFoot.textContent = `Top: Odd (01–${String(total - 1).padStart(2, '0')}) · Bot: Even (02–${String(total).padStart(2, '0')})`;
    for (const start of [1, 2]) {
      for (let c = 0; c < cols; c++) {
        const p = start + c * 2;
        const isTgt = p === target;
        const { cls, title } = _portClassAndTitle(p);
        const selCls = selKey === String(p) ? 'selected' : '';
        const poeMark = (isTgt && poeSupported) ? '<span class="rj-poe-mark">⚡</span>' : '';
        const lbl = String(p).padStart(2, '0');
        cells.push(`<button type="button" class="rj-cell ${cls} ${selCls}" data-action="selectFaceplatePort" data-arg="${p}" title="${esc(title)}">${poeMark}${lbl}</button>`);
      }
    }
  }
  const fpHtml = cells.join('');
  if (hasChanged('fp-grid', fpHtml)) {
    grid.innerHTML = fpHtml;
  }

  const sfpBank = document.getElementById('fp-sfp-bank');
  const sfpCount = total === 8 ? 2 : 4;
  const sfpBase = total + 1;
  if (sfpBank) {
    let sfpHtml = '';
    for (let i = 0; i < sfpCount; i++) {
      const sfpNum = sfpBase + i;
      const key = `sfp-${i}`;
      const sfpSnmp = snmpMap.get(sfpNum);
      const isActive = (target === sfpNum) || (i === 0 && Boolean(sfpDom.present)) || Boolean(sfpSnmp && sfpSnmp.oper_up);
      const isSel = selKey === key ? 'selected' : '';
      const sfpTitle = sfpSnmp ? `SFP+ ${sfpNum} — ${_formatSnmpPortBadge(sfpSnmp)}` : `SFP+ Uplink ${sfpNum}`;
      sfpHtml += `<button type="button" class="rj-cell sfp-bay ${isActive ? 'active' : ''} ${isSel}" data-action="selectFaceplatePort" data-arg="${key}" title="${esc(sfpTitle)}">S${sfpNum}</button>`;
    }
    if (hasChanged('fp-sfp-bank', sfpHtml)) sfpBank.innerHTML = sfpHtml;
  }

  const inspEl = document.getElementById('fp-inspector');
  if (inspEl) {
    const txt = _buildFpInspectorText(sw, s, selKey, total, sfpBase, sfpCount, target, snmpMap);
    if (hasChanged('fp-inspector', txt)) inspEl.textContent = txt;
  }
}

export function renderTdrSection(s) {
  const tdr = s.tdr || {};
  const link = s.link;
  const pBanner = document.getElementById('pair-banner');
  const pChip = document.getElementById('pair-chip');

  const curNvp = tdr.nvp_pct || 69.0;
  const b5e = document.getElementById('tdr-nvp-cat5e');
  const b6 = document.getElementById('tdr-nvp-cat6');
  const b6a = document.getElementById('tdr-nvp-cat6a');
  if (b5e) b5e.classList.toggle('active', Math.abs(curNvp - 69.0) < 0.2);
  if (b6) b6.classList.toggle('active', Math.abs(curNvp - 72.0) < 0.2);
  if (b6a) b6a.classList.toggle('active', Math.abs(curNvp - 76.0) < 0.2);

  const tdrSupported = tdr.supported !== false && (!s.system || !s.system.capabilities || s.system.capabilities.supports_tdr !== false);
  const hasTdr = tdr.pairs && tdr.pairs.length === 4;
  if (hasTdr) {
    document.getElementById('pair-banner-title').textContent = tdr.summary;
    const dbg = (tdr.raw_debug && tdr.overall_verdict === 'WARN') ? ` • ${tdr.raw_debug}` : '';
    document.getElementById('pair-banner-sub').textContent =
      `PHY: ${tdr.phy_id} • Tested: ${tdr.tested_at || 'Live'} • Mode: ${tdr.method}${dbg}`;
    pBanner.classList.toggle('warn', tdr.overall_verdict === 'FAIL');
    pChip.textContent = tdr.overall_verdict;
    setVerdictClass(pChip, tdr.overall_verdict);
  } else {
    document.getElementById('pair-banner-title').textContent = link.pair_diagnostic_note;
    document.getElementById('pair-banner-sub').textContent = tdrSupported
      ? 'Tap PULSE TDR above to measure all 4 pairs (works on dead or live sockets)'
      : (tdr.summary || `Hardware TDR unsupported on ${link.iface} — showing active link speed & 20-Pkt Stress`);
    pBanner.classList.toggle('warn', link.pair_downshift_suspected);
    const lv = !link.carrier_up ? 'UNPROBED' : (link.pair_downshift_suspected ? 'WARN' : 'PASS');
    pChip.textContent = lv;
    setVerdictClass(pChip, lv === 'UNPROBED' ? 'WARN' : lv);
  }

  const btnTdr = document.getElementById('btn-tdr');
  if (btnTdr) btnTdr.disabled = !tdrSupported;
  document.getElementById('btn-tdr-title').textContent = !tdrSupported
    ? 'NO HW TDR'
    : (tdr.running ? 'PULSING...' : '⚡ PULSE');

  const swatches = ['sw-ora', 'sw-grn', 'sw-blu', 'sw-brn'];
  const defaultSpecs = [
    { pair_name: 'Pair A', pins: 'Pins 1–2', wire_colors: 'White/Orange' },
    { pair_name: 'Pair B', pins: 'Pins 3–6', wire_colors: 'White/Green' },
    { pair_name: 'Pair C', pins: 'Pins 4–5', wire_colors: 'Blue' },
    { pair_name: 'Pair D', pins: 'Pins 7–8', wire_colors: 'White/Brown' }
  ];

  const unitBtn = document.getElementById('btn-cable-unit');
  if (unitBtn) {
    unitBtn.textContent = S.cableUnit === 'ft' ? 'ft' : 'm';
    unitBtn.classList.toggle('active', S.cableUnit === 'ft');
  }

  const skewBadge = document.getElementById('tdr-skew-badge');
  if (skewBadge) {
    const validDists = hasTdr ? tdr.pairs.map(p => p.distance_m).filter(d => d !== null && d !== undefined && Number(d) > 0) : [];
    if (validDists.length >= 2) {
      const skewM = Math.max(...validDists) - Math.min(...validDists);
      const isHigh = skewM > 1.5;
      skewBadge.classList.remove('hidden', 'v-good', 'v-warn');
      skewBadge.classList.add(isHigh ? 'v-warn' : 'v-good');
      skewBadge.textContent = `Skew: Δ ${fmtDistance(skewM)} (${isHigh ? 'High' : 'Clean'})`;
    } else {
      skewBadge.classList.add('hidden');
    }
  }

  let maxScaleM = 40.0;
  if (hasTdr) {
    const dists = tdr.pairs.map(p => p.distance_m || 0);
    maxScaleM = Math.max(20.0, ...dists) * 1.25;
  }
  const scaleEl = document.getElementById('tdr-scale-labels');
  if (scaleEl) {
    const mMax = Math.ceil(maxScaleM / 4) * 4;
    maxScaleM = mMax;
    const fMult = S.cableUnit === 'ft' ? 3.28084 : 1;
    const uSuffix = S.cableUnit === 'ft' ? 'ft' : 'm';
    const scaleHtml = `<span>0${uSuffix}</span><span>${Math.round(mMax * 0.25 * fMult)}${uSuffix}</span><span>${Math.round(mMax * 0.5 * fMult)}${uSuffix}</span><span>${Math.round(mMax * 0.75 * fMult)}${uSuffix}</span><span>${Math.round(mMax * fMult)}${uSuffix} SCALE</span>`;
    if (hasChanged('tdr-scale-labels', scaleHtml)) scaleEl.innerHTML = scaleHtml;
  }

  const rowsHtml = (hasTdr ? tdr.pairs : defaultSpecs).map((p, idx) => {
    let fillCls = 'tdr-fill-ok';
    let pct = 0;
    let statTxt = '';
    let pillCls = 'ok';
    let trackFault = false;

    if (hasTdr) {
      const dLabel = (p.distance_m !== null && p.distance_m !== undefined) ? fmtDistance(p.distance_m) : null;
      if (p.status === 'OK') {
        fillCls = 'tdr-fill-ok';
        pct = p.distance_m ? Math.min(92, Math.max(20, Math.round((p.distance_m / maxScaleM) * 100))) : 88;
        statTxt = dLabel ? `PASS · ${dLabel}` : 'PASS · 100Ω';
        pillCls = 'ok';
      } else if (p.status === 'OPEN') {
        const isFault = tdr.overall_verdict === 'FAIL';
        fillCls = isFault ? 'tdr-fill-bad' : 'tdr-fill-open';
        trackFault = isFault;
        pct = p.distance_m !== null ? Math.min(90, Math.max(8, Math.round((p.distance_m / maxScaleM) * 100))) : 45;
        statTxt = dLabel ? `OPEN · ${dLabel}` : 'OPEN';
        pillCls = isFault ? 'bad' : 'warn';
      } else {
        fillCls = 'tdr-fill-bad';
        trackFault = true;
        pct = p.distance_m !== null ? Math.min(90, Math.max(12, Math.round((p.distance_m / maxScaleM) * 100))) : 40;
        statTxt = dLabel ? `${p.status} · ${dLabel}` : p.status;
        pillCls = 'bad';
      }
    } else {
      if (!link.carrier_up) {
        pct = 0;
        statTxt = 'NO CARRIER';
        pillCls = '';
      } else if (link.speed_mbps >= 1000) {
        pct = 100;
        statTxt = link.speed_mbps >= 2500 ? `${(link.speed_mbps / 1000).toFixed(1)}G ACTIVE` : '1G ACTIVE';
        pillCls = 'ok';
      } else if (link.speed_mbps === 100 && idx < 2) {
        pct = 85;
        statTxt = '100M OK';
        pillCls = 'ok';
      } else if (link.pair_downshift_suspected) {
        fillCls = 'tdr-fill-bad';
        trackFault = true;
        pct = 45;
        statTxt = 'FAULT?';
        pillCls = 'bad';
      } else {
        pct = 0;
        statTxt = 'UNUSED';
        pillCls = '';
      }
    }

    return `<div class="tdr-row">
      <div class="tdr-label">
        <span class="pair-swatch ${swatches[idx]}"></span>
        <div>
          <div class="tdr-pname">${esc(p.pair_name)} (${esc(p.pins)})</div>
          <div class="tdr-pcol">${esc(p.wire_colors)}</div>
        </div>
      </div>
      <div class="tdr-track ${trackFault ? 'fault' : ''}">
        <div class="${fillCls}" style="width:${pct}%"></div>
      </div>
      <div class="tdr-stat"><span class="tdr-stat-pill ${pillCls}">${esc(statTxt)}</span></div>
    </div>`;
  }).join('');

  if (hasChanged('tdr-rows', rowsHtml)) {
    document.getElementById('tdr-rows').innerHTML = rowsHtml;
  }
}

export function setLinkTab(tab) {
  S.linkActiveTab = ['tdr', 'wiremap', 'optics'].includes(tab) ? tab : 'tdr';
  ['tdr', 'wiremap', 'optics'].forEach(t => {
    const btn = document.getElementById('ltab-' + t);
    const pane = document.getElementById('link-pane-' + t);
    if (btn) btn.classList.toggle('active', t === S.linkActiveTab);
    if (pane) pane.classList.toggle('hidden', t !== S.linkActiveTab);
  });
  const nvpBar = document.getElementById('tdr-nvp-bar');
  const topActs = document.getElementById('tdr-top-acts');
  if (nvpBar) nvpBar.classList.toggle('hidden', S.linkActiveTab !== 'tdr');
  if (topActs) topActs.classList.toggle('hidden', S.linkActiveTab !== 'tdr');
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function resetPhyErrors() {
  apiPost('/api/phy/reset-counters', {});
}

export function renderWiremapSection(s) {
  const link = s.link || {};
  const tdr = s.tdr || {};
  const pw = link.phy_wiring || {};
  const carrier = Boolean(link.carrier_up);
  const verdict = pw.verdict || 'IDLE';

  const banner = document.getElementById('wm-banner');
  const chip = document.getElementById('wm-chip');
  const titleEl = document.getElementById('wm-title');
  const subEl = document.getElementById('wm-sub');
  if (!banner || !chip || !titleEl || !subEl) return;

  const tdrSupported = tdr.supported !== false && (!s.system || !s.system.capabilities || s.system.capabilities.supports_tdr !== false);
  const btnWmTdr = document.getElementById('btn-wm-tdr');
  if (btnWmTdr) btnWmTdr.classList.toggle('hidden', !tdrSupported);
  banner.classList.toggle('warn', verdict === 'FAIL' || verdict === 'WARN');
  chip.textContent = verdict;
  setVerdictClass(chip, verdict);
  titleEl.textContent = pw.summary || 'Waiting for link or TDR pulse';
  const phySub = pw.phy_name && pw.phy_name !== '—' ? pw.phy_name : (tdrSupported ? 'IEEE / ethtool PHY' : 'IEEE 802.3 & NIC Link Integrity');
  subEl.textContent = `${link.iface || 'eth0'} · ${phySub}${tdr.tested_at ? ` · TDR: ${tdr.tested_at}` : ''}`;

  const mdixEl = document.getElementById('wm-mdix');
  const mdixTxt = (pw.mdix_state === 'MDI' || pw.mdix_state === 'MDI-X')
    ? `${pw.mdix_state} (Auto)`
    : (pw.mdix_state || 'Unknown');
  mdixEl.textContent = mdixTxt;
  mdixEl.className = 'v ' + (pw.mdix_state === 'MDI-X' ? 'v-cyan' : (pw.mdix_state === 'MDI' ? 'v-good' : ''));

  const hdrRoleEl = document.getElementById('wm-hdr-role');
  if (hdrRoleEl) {
    hdrRoleEl.textContent = (carrier && (pw.mdix_state === 'MDI' || pw.mdix_state === 'MDI-X'))
      ? `4-PAIR SOFTWARE WIREMAP · PHY: ${pw.mdix_state} (Auto)`
      : '4-PAIR SOFTWARE WIREMAP';
  }

  const roleEl = document.getElementById('wm-role');
  roleEl.textContent = pw.master_slave || 'Unknown';
  roleEl.className = 'v ' + (pw.master_slave && pw.master_slave !== 'Unknown' ? 'v-cyan' : '');

  const rxEl = document.getElementById('wm-rxlock');
  if (!carrier) {
    rxEl.textContent = 'No Carrier';
    rxEl.className = 'v';
  } else if (pw.local_rx_ok !== null && pw.local_rx_ok !== undefined) {
    const locTxt = pw.local_rx_ok ? 'OK' : 'FAIL';
    const remTxt = pw.remote_rx_ok ? 'OK' : 'FAIL';
    const scrTxt = pw.descrambler_locked === false ? ' (UNLK)' : '';
    rxEl.textContent = `${locTxt} / ${remTxt}${scrTxt}`;
    rxEl.className = 'v ' + (pw.local_rx_ok && pw.remote_rx_ok && pw.descrambler_locked !== false ? 'v-good' : 'v-bad');
  } else if (pw.descrambler_locked !== null && pw.descrambler_locked !== undefined) {
    rxEl.textContent = pw.descrambler_locked ? 'Descrambler Locked' : 'Unlocked';
    rxEl.className = 'v ' + (pw.descrambler_locked ? 'v-good' : 'v-bad');
  } else {
    rxEl.textContent = 'Link Active';
    rxEl.className = 'v v-good';
  }

  document.getElementById('wm-phy').textContent = phySub;

  const setErrEl = (id, val, txt) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = txt !== undefined ? txt : String(val);
    el.className = 'v ' + (val > 0 ? 'v-warn' : 'v-good');
  };
  setErrEl('wm-idle', pw.idle_errors || 0);
  setErrEl('wm-sym', pw.rx_symbol_errors || 0);
  setErrEl('wm-fcs', pw.false_carrier_errors || 0);
  const nokSum = (pw.local_rx_not_ok_count || 0) + (pw.remote_rx_not_ok_count || 0);
  setErrEl('wm-nok', nokSum, `${pw.local_rx_not_ok_count || 0} / ${pw.remote_rx_not_ok_count || 0}`);

  const svg = document.getElementById('wm-svg');
  if (!svg) return;
  const ct = getChartTheme();
  const hasTdr = tdr.pairs && tdr.pairs.length === 4;
  // 8-pin TIA-568B mapping: Pins 1-2 Pair A, Pins 3&6 Pair B, Pins 4-5 Pair C, Pins 7-8 Pair D
  const pinsSpec = [
    { pin: 1, pairIdx: 0, wire: '1 W/O', col: '#fb923c', band: '#f8fafc' },
    { pin: 2, pairIdx: 0, wire: '2 ORG', col: '#ea580c', band: '#ea580c' },
    { pin: 3, pairIdx: 1, wire: '3 W/G', col: '#22c55e', band: '#f8fafc' },
    { pin: 4, pairIdx: 2, wire: '4 BLU', col: '#3b82f6', band: '#2563eb' },
    { pin: 5, pairIdx: 2, wire: '5 W/B', col: '#60a5fa', band: '#f8fafc' },
    { pin: 6, pairIdx: 1, wire: '6 GRN', col: '#16a34a', band: '#16a34a' },
    { pin: 7, pairIdx: 3, wire: '7 W/BR', col: '#d97706', band: '#f8fafc' },
    { pin: 8, pairIdx: 3, wire: '8 BRN', col: '#92400e', band: '#92400e' },
  ];
  const pairMeta = [
    { name: 'Pair A', pins: '1–2', col: '#fb923c' },
    { name: 'Pair B', pins: '3–6', col: '#22c55e' },
    { name: 'Pair C', pins: '4–5', col: '#3b82f6' },
    { name: 'Pair D', pins: '7–8', col: '#b45309' },
  ];

  const statuses = pairMeta.map((m, idx) => {
    const tp = hasTdr ? tdr.pairs[idx] : null;
    let st = 'IDLE';
    let lbl = 'UNPROBED';
    if (tp && tp.status && tp.status !== 'UNKNOWN') {
      st = tp.status;
      lbl = tp.distance_m !== null && tp.distance_m !== undefined ? `${st} ${fmtDistance(tp.distance_m)}` : st;
    } else if (carrier) {
      if (link.speed_mbps >= 1000) {
        st = 'OK';
        lbl = link.speed_mbps >= 2500 ? '2.5G OK' : '1G OK';
      } else if (link.speed_mbps === 100 && idx < 2) {
        st = 'OK';
        lbl = '100M OK';
      } else if (link.pair_downshift_suspected && idx >= 2) {
        st = 'OPEN';
        lbl = 'OPEN?';
      } else {
        st = 'UNUSED';
        lbl = 'UNUSED';
      }
    }
    return { st, lbl };
  });

  const hasNoise = verdict === 'WARN';
  let parts = [];
  const pinY = (pinNum) => 12 + (pinNum - 1) * 22;

  for (let i = 0; i < 8; i++) {
    const ps = pinsSpec[i];
    const y = pinY(ps.pin);
    const { st, lbl } = statuses[ps.pairIdx];
    parts.push(`<rect x="8" y="${y - 9}" width="92" height="18" rx="3" fill="${ct.wmBoxBg}" stroke="${ps.col}" stroke-width="1.4"/>`);
    parts.push(`<rect x="12" y="${y - 5}" width="6" height="10" rx="1" fill="${ps.band}" stroke="${ps.col}" stroke-width="0.9"/>`);
    parts.push(`<text x="23" y="${y + 3.5}" fill="${ct.wmBoxText}" font-size="10" font-family="Consolas, monospace" font-weight="700">${ps.wire}</text>`);

    let farStCol = ct.muted;
    if (st === 'OK') farStCol = hasNoise ? ct.warn : ct.good;
    else if (st === 'OPEN') farStCol = tdr.overall_verdict === 'UNPATCHED' ? ct.warn : ct.bad;
    else if (st === 'SHORT' || st === 'CROSS_SHORT') farStCol = ct.bad;

    parts.push(`<rect x="572" y="${y - 9}" width="100" height="18" rx="3" fill="${ct.wmBoxBg}" stroke="${ps.col}" stroke-width="1.3"/>`);
    parts.push(`<text x="582" y="${y + 3.5}" fill="${ct.wmBoxText}" font-size="9.5" font-family="Consolas, monospace" font-weight="700">Pin ${ps.pin}</text>`);
    parts.push(`<text x="665" y="${y + 3.5}" text-anchor="end" fill="${farStCol}" font-size="9" font-family="Consolas, monospace" font-weight="800">${esc(lbl)}</text>`);

    const x0 = 100;
    const x1 = 572;
    if (st === 'OK') {
      parts.push(`<line x1="${x0}" y1="${y}" x2="${x1}" y2="${y}" stroke="${hasNoise ? ct.warn : ct.good}" stroke-width="2.2" ${hasNoise ? 'stroke-dasharray="7 4"' : ''}/>`);
    } else if (st === 'OPEN') {
      const col = tdr.overall_verdict === 'UNPATCHED' ? ct.warn : ct.bad;
      parts.push(`<line x1="${x0}" y1="${y}" x2="310" y2="${y}" stroke="${col}" stroke-width="2" stroke-dasharray="5 4"/>`);
      parts.push(`<line x1="362" y1="${y}" x2="${x1}" y2="${y}" stroke="${ct.wmIdle}" stroke-width="1.3" stroke-dasharray="3 4"/>`);
    } else if (st === 'SHORT') {
      parts.push(`<line x1="${x0}" y1="${y}" x2="310" y2="${y}" stroke="${ct.bad}" stroke-width="2.2"/>`);
    } else if (st === 'CROSS_SHORT') {
      const targetPin = Math.min(8, ps.pin + 1);
      const yNext = pinY(targetPin);
      parts.push(`<line x1="${x0}" y1="${y}" x2="305" y2="${y}" stroke="${ct.bad}" stroke-width="2.2"/>`);
      parts.push(`<line x1="305" y1="${y}" x2="365" y2="${yNext}" stroke="${ct.bad}" stroke-width="2" stroke-dasharray="3 2"/>`);
    } else {
      parts.push(`<line x1="${x0}" y1="${y}" x2="${x1}" y2="${y}" stroke="${ct.wmIdle}" stroke-width="1.4" stroke-dasharray="3 4"/>`);
    }
  }

  // Pair badges at midpoint for NOISE / OPEN / SHORT / CROSS_SHORT clarity
  [
    { pIdx: 0, yMid: (pinY(1) + pinY(2)) / 2 },
    { pIdx: 1, yMid: (pinY(3) + pinY(6)) / 2 },
    { pIdx: 2, yMid: (pinY(4) + pinY(5)) / 2 },
    { pIdx: 3, yMid: (pinY(7) + pinY(8)) / 2 },
  ].forEach(({ pIdx, yMid }) => {
    const { st } = statuses[pIdx];
    const pm = pairMeta[pIdx];
    if (st === 'OK' && hasNoise) {
      parts.push(`<rect x="298" y="${yMid - 8}" width="76" height="16" rx="3" fill="${ct.wmNoiseBg}" stroke="${ct.warn}" stroke-width="1"/>`);
      parts.push(`<text x="336" y="${yMid + 3}" text-anchor="middle" fill="${ct.warn}" font-size="9" font-family="Consolas, monospace" font-weight="800">${pm.name} NOISE</text>`);
    } else if (st === 'OPEN') {
      const col = tdr.overall_verdict === 'UNPATCHED' ? ct.warn : ct.bad;
      const bg = tdr.overall_verdict === 'UNPATCHED' ? ct.wmOpenUnpBg : ct.wmOpenBg;
      parts.push(`<rect x="302" y="${yMid - 8}" width="68" height="16" rx="3" fill="${bg}" stroke="${col}" stroke-width="1"/>`);
      parts.push(`<text x="336" y="${yMid + 3}" text-anchor="middle" fill="${col}" font-size="9" font-family="Consolas, monospace" font-weight="800">OPEN</text>`);
    } else if (st === 'SHORT' || st === 'CROSS_SHORT') {
      parts.push(`<rect x="298" y="${yMid - 8}" width="76" height="16" rx="3" fill="${ct.wmShortBg}" stroke="${ct.bad}" stroke-width="1.1"/>`);
      parts.push(`<text x="336" y="${yMid + 3}" text-anchor="middle" fill="${ct.bad}" font-size="9" font-family="Consolas, monospace" font-weight="800">${st === 'SHORT' ? 'SHORT' : 'X-SHORT'}</text>`);
    }
  });

  const wmSvgHtml = parts.join('');
  if (hasChanged('wm-svg', { sun: ct.isSun, unit: S.cableUnit, html: wmSvgHtml })) {
    svg.innerHTML = wmSvgHtml;
  }
}

export function copyQuickField(kind) {
  const s = S.latestSnap;
  if (!s) return;
  if (kind === 'ip') {
    copyToClipboard(s.l3 && s.l3.ipv4_address, 'IPv4');
  } else if (kind === 'sw') {
    const sw = s.switch || {};
    const txt = sw.detected ? `${sw.switch_name} ${sw.port_id}` : (s.link && s.link.iface);
    copyToClipboard(txt, 'Switch/Port');
  } else if (kind === 'mac') {
    const sw = s.switch || {};
    const mac = (sw.detected && sw.chassis_mac && sw.chassis_mac !== '—') ? sw.chassis_mac : (s.link && s.link.mac_address);
    copyToClipboard(mac, 'MAC');
  }
}

export function copySwitchIdentity() {
  const s = S.latestSnap;
  if (!s || !s.switch) return;
  const sw = s.switch;
  const txt = sw.detected
    ? `${sw.switch_name} (${sw.mgmt_ip}) Port ${sw.port_id}`
    : (s.link ? `${s.link.iface} (${s.link.mac_address})` : '');
  copyToClipboard(txt, 'Switch');
}

export function renderTopbar(s) {
  recordSpeedRunHistory(s.diagnostics && s.diagnostics.speedtest);
  const selSource = document.getElementById('sel-source');
  const expectedVal = s.mode === 'demo' ? `demo:${s.demo_scenario}` : 'live';
  if (selSource && document.activeElement !== selSource) selSource.value = expectedVal;

  const inpIface = document.getElementById('inp-iface');
  if (inpIface && document.activeElement !== inpIface && s.link && s.link.iface) inpIface.value = s.link.iface;

  const isCompactKiosk = !document.body.classList.contains('app-mode') && window.innerWidth < 960;
  const hw = s.hw_nics || {};
  const tapActive = Boolean(hw.tap && hw.tap.active);
  const ptEnabled = Boolean(s.pentest && s.pentest.enabled);
  H.applyPentestTheme(ptEnabled);
  const modeBase = ptEnabled ? 'PENTEST' : (s.mode === 'demo' ? 'DEMO' : 'LIVE');
  const pillMode = document.getElementById('pill-mode');
  if (pillMode) {
    pillMode.textContent = tapActive ? `${modeBase} • TAP` : modeBase;
    pillMode.classList.toggle('pentest-active', ptEnabled);
  }
  const pillTemp = document.getElementById('pill-temp');
  if (pillTemp && s.system && s.system.cpu_temp_c !== null) {
    pillTemp.textContent = `${Math.round(s.system.cpu_temp_c)}°C`;
  }

  const pillPoe = document.getElementById('pill-poe');
  if (pillPoe) {
    if (s.poe && s.poe.supported) {
      pillPoe.classList.remove('hidden');
      const stdShort = String(s.poe.standard || 'PoE').replace('802.3bt', 'PoE++').replace('802.3at', 'PoE+').replace('802.3af', 'PoE').split(' ')[0];
      const w = s.poe.allocated_watts ? ` ${s.poe.allocated_watts}W` : '';
      pillPoe.textContent = `⚡ ${stdShort}${w}`;
    } else {
      pillPoe.classList.add('hidden');
    }
  }

  const dot = document.getElementById('link-dot');
  if (dot) dot.className = 'dot ' + (!s.link.carrier_up ? 'down' : (s.link.pair_downshift_suspected ? 'warn' : 'up'));
  const spdStr = !s.link.carrier_up
    ? 'NO LINK'
    : (s.link.speed_mbps >= 2500 ? `${(s.link.speed_mbps / 1000).toFixed(1)}GbE` : (s.link.speed_mbps >= 1000 ? '1GbE' : `${s.link.speed_mbps || '?'}M`));
  const ipShort = (s.l3.ipv4_address && s.l3.ipv4_address !== '—') ? s.l3.ipv4_address : 'No IP';
  const nicTag = (s.link.iface && s.link.iface !== 'eth0') ? `${s.link.iface} • ` : '';
  const pillLinkTxt = document.getElementById('pill-link-txt');
  if (pillLinkTxt) {
    pillLinkTxt.textContent = isCompactKiosk ? `${nicTag}${spdStr}` : `${nicTag}${spdStr} • ${ipShort}`;
  }

  const wcTop = s.wifi_client || {};
  const wDot = document.getElementById('wifi-dot');
  const wTxt = document.getElementById('pill-wifi-txt');
  if (wDot && wTxt) {
    if (wcTop.ap_mode_active) {
      wDot.className = 'dot warn';
      wTxt.textContent = `AP • ${wcTop.ipv4 && wcTop.ipv4 !== '—' ? wcTop.ipv4 : '10.42.0.1'}`;
    } else if (wcTop.connected || (s.audit && s.audit.wifi_ip && s.audit.wifi_ip !== '—')) {
      wDot.className = 'dot up';
      const rawSsid = wcTop.active_ssid || (s.audit && s.audit.wifi_ssid) || 'Wi-Fi';
      const shortSsid = rawSsid.length > 9 ? rawSsid.slice(0, 8) + '…' : rawSsid;
      const wIp = (wcTop.ipv4 && wcTop.ipv4 !== '—') ? wcTop.ipv4 : ((s.audit && s.audit.wifi_ip) || '—');
      wTxt.textContent = isCompactKiosk ? shortSsid : `${shortSsid} • ${wIp}`;
    } else {
      wDot.className = 'dot down';
      wTxt.textContent = 'Wi-Fi Off';
    }
  }
}

export function renderHomeView(s) {
  const spdStr = !s.link.carrier_up
    ? 'NO LINK'
    : (s.link.speed_mbps >= 2500 ? `${(s.link.speed_mbps / 1000).toFixed(1)}GbE` : (s.link.speed_mbps >= 1000 ? '1GbE' : `${s.link.speed_mbps || '?'}M`));
  const ipShort = (s.l3.ipv4_address && s.l3.ipv4_address !== '—') ? s.l3.ipv4_address : 'No IP';
  const wcTop = s.wifi_client || {};
  const hw = s.hw_nics || {};
  const tapActive = Boolean(hw.tap && hw.tap.active);

  const at = s.autotest || {};
  const atVerdict = at.verdict || s.autotest_verdict || 'WAITING';
  const pnum = s.switch.panel && s.switch.panel.port_number;

  // Adaptive Fault Callout Banner (only displayed when an active fault is present)
  const faultBanner = document.getElementById('live-fault-banner');
  const faultTxtEl = document.getElementById('live-fault-txt');
  const faultCtaEl = document.getElementById('live-fault-cta');
  if (faultBanner && faultTxtEl && faultCtaEl) {
    let fMsg = '';
    let fCta = 'INSPECT ▸';
    let fAct = '';
    if (s.security && s.security.rogue_dhcp_detected) {
      fMsg = '🚨 ROGUE DHCP SERVER DETECTED';
      fCta = 'INSPECT SEC ▸';
      fAct = 'sec';
    } else if (s.security && (s.security.arp_conflicts || []).length > 0) {
      fMsg = '⚠ ARP IP CONFLICT DETECTED';
      fCta = 'INSPECT SEC ▸';
      fAct = 'sec';
    } else if (s.security && s.security.forensics && (s.security.forensics.storm_detected || s.security.forensics.rogue_ra_detected)) {
      fMsg = '⚠ L2 STORM / ROGUE RA ALERT';
      fCta = 'INSPECT SEC ▸';
      fAct = 'sec';
    } else if (s.link && s.link.pair_downshift_suspected) {
      fMsg = '⚠ PAIR DOWNSHIFT (100M) — Check Pairs C/D';
      fCta = 'OPEN TDR ▸';
      fAct = 'link';
    } else if (s.tdr && s.tdr.overall_verdict === 'FAIL') {
      fMsg = `⚠ CABLE FAULT — ${s.tdr.summary || 'Short / Split / Open Pair'}`;
      fCta = 'OPEN TDR ▸';
      fAct = 'link';
    } else if (s.baseline_diff && s.baseline_diff.active && s.baseline_diff.status === 'DRIFT') {
      const firstDrift = (s.baseline_diff.drifts && s.baseline_diff.drifts[0]) ? s.baseline_diff.drifts[0].message : 'Port differs from Golden Baseline';
      fMsg = `★ GOLDEN DRIFT (${s.baseline_diff.drift_count}) — ${firstDrift}`;
      fCta = 'AUDIT DIFF ▸';
      fAct = 'audit';
    } else if (atVerdict === 'FAIL' && s.link && s.link.carrier_up) {
      fMsg = `⚠ AUTOTEST FAIL — ${at.summary || 'Checklist Failed'}`;
      fCta = 'VIEW CHECKLIST ▸';
      fAct = 'autotest';
    }
    S.liveFaultAction = fAct;
    faultBanner.classList.toggle('hidden', !fAct);
    if (fAct) {
      faultTxtEl.textContent = fMsg;
      faultCtaEl.textContent = fCta;
    }
  }

  document.getElementById('live-port-num').textContent = s.switch.detected
    ? (pnum ? String(pnum) : s.switch.port_id.slice(0, 4))
    : (s.link.carrier_up ? 'UP' : '—');

  const liveAtChip = document.getElementById('live-at-chip');
  if (liveAtChip) {
    liveAtChip.textContent = `AUTOTEST ${at.passed_count || 0}/${at.total_count || 7} ${atVerdict}`;
    setVerdictClass(liveAtChip, atVerdict);
  }

  const swBadgeEl = document.getElementById('live-sw-badge');
  if (swBadgeEl) {
    const protoBrief = s.switch.protocols.length ? s.switch.protocols.join('+') : 'PASSIVE';
    swBadgeEl.textContent = s.switch.detected ? `${s.switch.switch_name} · ${s.switch.port_id}` : `${protoBrief} · ${spdStr}`;
  }

  document.getElementById('live-sw-model').textContent = s.switch.detected
    ? `${s.switch.model}`
    : (s.link.carrier_up ? 'Link Active — Listening for LLDP / CDP' : 'No Carrier — Plug into Wall Port');

  const gwTxt = s.l3.gateway_ping_ms !== null ? `GW ${s.l3.gateway_ping_ms}ms` : 'GW —';
  const vlanBrief = s.vlan.native_vlan ? `VLAN ${s.vlan.native_vlan}${s.vlan.native_vlan_name && !s.vlan.native_vlan_name.startsWith('VLAN ') ? ' (' + s.vlan.native_vlan_name + ')' : ''}` : s.vlan.native_vlan_name;
  document.getElementById('live-sw-sub').textContent = s.switch.detected
    ? `${vlanBrief} • ${ipShort} • ${gwTxt}`
    : (s.tdr && s.tdr.summary ? s.tdr.summary : s.link.pair_diagnostic_note);

  const stageStrip = document.getElementById('live-stage-strip');
  if (stageStrip) {
    const shortKeys = { link: 'L1', switch: 'SW', dhcp: 'IP', gateway: 'GW', dns: 'DNS', wan: 'WAN', security: 'SEC' };
    const steps = at.steps || [];
    const pillsHtml = steps.map((st, idx) => {
      const code = shortKeys[st.key] || String(st.label || `S${idx + 1}`).slice(0, 3).toUpperCase();
      const cls = st.status === 'PASS' ? 'pass' : (st.status === 'WARN' ? 'warn' : (st.status === 'FAIL' ? 'fail' : ''));
      const sym = st.status === 'PASS' ? '✓' : (st.status === 'FAIL' ? '✕' : (st.status === 'WARN' ? '!' : '·'));
      return `<button type="button" class="stage-pill ${cls}" data-action="drillAutoTestStep" data-arg="${esc(st.key)}" data-stop="1" title="${esc(st.label)}: ${esc(st.value)}">${sym} ${esc(code)}</button>`;
    }).join('') + `<span class="stage-dur">${at.duration_s ? at.duration_s + 's' : ''}</span>`;
    if (hasChanged('live-stage-strip', pillsHtml)) stageStrip.innerHTML = pillsHtml;
  }

  const liveBlink = document.getElementById('live-btn-blink');
  if (liveBlink) {
    liveBlink.classList.toggle('blinking', Boolean(s.blink.active));
    liveBlink.textContent = s.blink.active ? `⏹ STOP (${s.blink.remaining_seconds}s)` : '⚡ BLINK LED';
  }

  const setMetric = (id, text, cls) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = text;
    el.className = 'bench-tile-metric' + (cls ? ' ' + cls : '');
  };

  // Tile 1: Cable & PHY + 4-pair pips
  const pwLive = s.link.phy_wiring || {};
  const tdrDists = (s.tdr && s.tdr.pairs) ? s.tdr.pairs.map(p => p.distance_m).filter(d => d !== null && d !== undefined) : [];
  const tdrAvgM = tdrDists.length ? fmtDistance(tdrDists.reduce((a, b) => a + b, 0) / tdrDists.length) : '';
  document.getElementById('home-badge-03').textContent = (s.tdr && s.tdr.overall_verdict !== 'NOT_RUN') ? s.tdr.overall_verdict : (pwLive.verdict || 'PHY');
  setMetric('home-val-03', tdrAvgM || spdStr,
    !s.link.carrier_up ? (s.tdr && s.tdr.overall_verdict === 'UNPATCHED' ? 'v-amber' : '') : (s.link.pair_downshift_suspected ? 'v-bad' : 'v-good'));
  document.getElementById('home-sub-03').textContent = pwLive.mdix_state && pwLive.mdix_state !== 'Unknown'
    ? `${pwLive.mdix_state} · ${pwLive.master_slave || 'Auto'}`
    : (s.link.carrier_up ? spdStr : 'No Link');
  document.getElementById('home-meta-03').textContent = `${(s.tdr && s.tdr.cable_type) || 'Cat5e 69%'} · ${s.link.rx_crc_errors || 0} CRC`;

  const pipsEl = document.getElementById('home-pair-pips');
  if (pipsEl) {
    const tdrPairs = (s.tdr && s.tdr.pairs && s.tdr.pairs.length === 4) ? s.tdr.pairs : null;
    const pipHtml = [0, 1, 2, 3].map(idx => {
      let cls = 'pip-idle';
      if (tdrPairs) {
        const st = tdrPairs[idx].status;
        cls = st === 'OK' ? 'pip-ok' : (st === 'OPEN' && s.tdr.overall_verdict !== 'FAIL' ? 'pip-warn' : 'pip-bad');
      } else if (s.link.carrier_up) {
        if (s.link.speed_mbps >= 1000) cls = 'pip-ok';
        else if (idx < 2) cls = 'pip-ok';
        else if (s.link.pair_downshift_suspected) cls = 'pip-bad';
      }
      return `<span class="pair-pip ${cls}"></span>`;
    }).join('');
    if (hasChanged('home-pair-pips', pipHtml)) pipsEl.innerHTML = pipHtml;
  }

  // Tile 2: Speed & Path + Inline RTT Sparkline + IPv6/NTP badges
  const diag = s.diagnostics || {};
  const pingObj = diag.ping || {};
  const spdObj = diag.speedtest || {};
  let diagBadge = s.l3.internet_ok ? 'WAN OK' : (s.l3.gateway_ping_ms !== null ? 'GW OK' : 'IDLE');
  let diagVal = s.l3.gateway_ping_ms !== null ? `GW ${s.l3.gateway_ping_ms} ms` : 'READY';
  let diagCls = s.l3.internet_ok ? 'v-good' : '';
  const protoTags = [];
  if (s.l3.ipv6_slaac_ok) protoTags.push('v6');
  if (s.l3.ntp_ok) protoTags.push('NTP');
  if (s.l3.dhcp_dora_ms !== null && s.l3.dhcp_dora_ms !== undefined) protoTags.push(`${Math.round(s.l3.dhcp_dora_ms)}ms`);
  const protoSuffix = protoTags.length ? ` · ${protoTags.join('/')}` : '';
  let diagMeta = s.l3.dns_resolve_ms !== null
    ? `DNS ${s.l3.dns_resolve_ms}ms · HTTP ${s.l3.http_probe_ms ?? '—'}ms${protoSuffix}`
    : 'Ping, Trace, WAN & iperf3';
  if (pingObj.running && pingObj.avg_ms !== null) {
    diagBadge = 'PINGING';
    diagVal = `${pingObj.avg_ms} ms`;
    diagCls = 'v-cyan';
    diagMeta = `Loss ${pingObj.loss_percent}% · Jit ${pingObj.jitter_ms ?? '—'}ms`;
  } else if (spdObj.download_mbps) {
    diagBadge = `BB ${spdObj.bufferbloat_grade || 'OK'}`;
    diagVal = `${spdObj.download_mbps}↓ ${spdObj.upload_mbps || '?'}↑`;
    diagCls = 'v-good';
    diagMeta = `${spdObj.unloaded_ms ?? '?'}→${spdObj.loaded_ms ?? '?'}ms · ${spdObj.egress_iface || 'WAN'}`;
  } else if (diag.iperf && diag.iperf.tx_mbps) {
    diagBadge = 'iPERF3';
    diagVal = `${diag.iperf.tx_mbps} Mbps`;
    diagCls = 'v-cyan';
    diagMeta = `LAN → ${diag.iperf.target}`;
  }
  document.getElementById('home-badge-04').textContent = diagBadge;
  setMetric('home-val-04', diagVal, diagCls);
  document.getElementById('home-meta-04').textContent = diagMeta;

  const sparkSvg = document.getElementById('home-ping-spark');
  if (sparkSvg) {
    const ctHome = getChartTheme();
    const pts = (pingObj.samples || []).filter(p => p.ok && p.rtt_ms !== null).slice(-14).map(p => p.rtt_ms);
    let sparkHtml = '';
    if (pts.length >= 2) {
      const mx = Math.max(5, ...pts);
      const poly = pts.map((v, i) => {
        const x = Math.round((i / (pts.length - 1)) * 116) + 2;
        const y = Math.round(19 - Math.min(1, v / mx) * 15);
        return `${x},${y}`;
      }).join(' ');
      sparkHtml = `<polyline fill="none" stroke="${ctHome.traceAlt}" stroke-width="1.8" stroke-linecap="round" points="${poly}"/>`;
    } else if (s.l3.gateway_ping_ms !== null) {
      sparkHtml = `<line x1="2" y1="13" x2="118" y2="13" stroke="${ctHome.good}" stroke-width="1.6" stroke-dasharray="3,2"/><circle cx="114" cy="13" r="2.3" fill="${ctHome.good}"/>`;
    } else {
      sparkHtml = `<line x1="2" y1="16" x2="118" y2="16" stroke="${ctHome.grid}" stroke-width="1.5" stroke-dasharray="3,3"/>`;
    }
    if (hasChanged('home-ping-spark', { sun: ctHome.isSun, html: sparkHtml })) sparkSvg.innerHTML = sparkHtml;
  }

  // Tile 3: Wi-Fi Survey + RSSI Bar
  const wifiState = s.wifi || {};
  const sigTopPct = (wcTop.signal_pct !== null && wcTop.signal_pct !== undefined)
    ? wcTop.signal_pct
    : (wifiState.networks && wifiState.networks.length ? (wifiState.networks[0].quality_pct || 0) : 0);
  document.getElementById('home-badge-06').textContent = wcTop.ap_mode_active
    ? 'AP ON'
    : (wifiState.best_24g_channel ? `BEST CH ${wifiState.best_24g_channel}` : (wcTop.connected ? 'CLIENT' : 'SCAN'));
  const wifiIf = (s.system && s.system.wifi_iface) || (s.wifi && s.wifi.iface) || 'wlan0';
  if (wcTop.ap_mode_active) {
    setMetric('home-val-06', 'Field AP', 'v-amber');
  } else if (wcTop.connected) {
    setMetric('home-val-06', `${wcTop.active_ssid || 'Wi-Fi'}`, 'v-good');
  } else {
    setMetric('home-val-06', wifiState.total_count > 0 ? `${wifiState.total_count} APs` : 'Disconnected', '');
  }
  const wifiBar = document.getElementById('home-wifi-bar-fill');
  if (wifiBar) wifiBar.style.width = `${wcTop.ap_mode_active ? 100 : Math.min(100, Math.max(0, sigTopPct))}%`;
  const cnt6Home = wifiState.count_6g ? `/${wifiState.count_6g}` : '';
  document.getElementById('home-meta-06').textContent = wcTop.connected
    ? `${sigTopPct ? sigTopPct + '% · ' : ''}${wifiState.total_count || 0} APs (${wifiIf})`
    : (wifiState.total_count > 0 ? `2.4:${wifiState.count_24g} 5G:${wifiState.count_5g}${cnt6Home}` : 'Tap to survey RF');

  // Tile 4: Subnet Hosts + Role Breakdown Chips
  document.getElementById('home-badge-05').textContent = s.scan.scanning ? 'SCAN...' : 'ARP /24';
  setMetric('home-val-05', s.scan.scanning ? 'SCANNING' : `${s.scan.active_count || 0} HOSTS`, s.scan.active_count > 0 ? 'v-cyan' : '');
  const hosts = s.scan.hosts || [];
  const gwCnt = hosts.filter(h => (h.role || '').toLowerCase().includes('gateway') || (h.role || '').toLowerCase().includes('router')).length;
  const swCnt = hosts.filter(h => (h.role || '').toLowerCase().includes('switch') || (h.role || '').toLowerCase().includes('ap')).length;
  const otherCnt = Math.max(0, hosts.length - gwCnt - swCnt);
  const chipsEl = document.getElementById('home-host-chips');
  if (chipsEl) {
    const chHtml = hosts.length
      ? `<span class="role-chip">${gwCnt} GW</span><span class="role-chip">${swCnt} SW/AP</span><span class="role-chip">${otherCnt} End</span>`
      : `<span class="role-chip">${esc(s.scan.subnet && s.scan.subnet !== '—' ? s.scan.subnet : 'No subnet')}</span>`;
    if (hasChanged('home-host-chips', chHtml)) chipsEl.innerHTML = chHtml;
  }
  document.getElementById('home-meta-05').textContent = s.scan.last_scan_at ? `${s.scan.subnet} · ${s.scan.last_scan_at}` : 'Tap to sweep & WoL';

  // Tile 5: Security L2
  const tapTxt = tapActive ? 'TAP ON' : (s.security.rogue_dhcp_detected ? 'ROGUE!' : `${s.security.score}/100`);
  document.getElementById('home-badge-07').textContent = tapTxt;
  setMetric('home-val-07', tapActive
    ? 'br0 TAP'
    : (s.link.carrier_up ? `GRADE ${s.security.grade}` : 'L2 IDLE'),
    tapActive ? 'v-amber' : (s.security.grade === 'A' ? 'v-good' : (s.link.carrier_up ? 'v-warn' : '')));
  document.getElementById('home-sub-07').textContent = s.link.carrier_up
    ? (s.security.rogue_dhcp_detected ? 'ROGUE DHCP ALERT!' : 'DHCP Clean · No Conflict')
    : 'Rogue DHCP, PCAP & br0';
  document.getElementById('home-meta-07').textContent = s.audit && s.audit.pcap && s.audit.pcap.capturing
    ? `Capturing (${s.audit.pcap.packets_captured} pkts)`
    : `${s.vlan.eapol_8021x_seen ? '802.1X Active' : 'No 802.1X'} · L2 Guard`;

  // Tile 6: Audit & Sync
  const syncPend = (s.sync && s.sync.pending_count) || 0;
  document.getElementById('home-badge-08').textContent = `${s.audit.total_saved} LOGS`;
  setMetric('home-val-08', `${s.audit.next_drop_label} NEXT`, 'v-amber');
  document.getElementById('home-sub-08').textContent = `${s.audit.job_name}`;
  document.getElementById('home-meta-08').textContent = `Queue: ${syncPend} · BT: ${(s.printer && s.printer.selected_mac) ? 'Paired' : 'None'}`;

  // App-Mode Docked Inspector
  const inspStepsEl = document.getElementById('live-insp-steps');
  if (inspStepsEl && document.body.classList.contains('app-mode') && window.innerWidth >= 1080) {
    const bdiff = s.baseline_diff || {};
    const goldenRow = (bdiff.active && bdiff.baseline)
      ? `<div class="insp-step-row" data-action="nav" data-arg="audit">
          <div style="min-width:0;">
            <div class="insp-step-title">★ Golden Baseline</div>
            <div class="insp-step-det">${esc(bdiff.status === 'DRIFT' && bdiff.drifts && bdiff.drifts[0] ? bdiff.drifts[0].message : (bdiff.baseline.source_label || 'Active'))}</div>
          </div>
          <span class="st-badge ${bdiff.status === 'MATCH' ? 'PASS' : (bdiff.status === 'DRIFT' ? 'FAIL' : 'WAIT')}">${esc(bdiff.status === 'DRIFT' ? `DRIFT ${bdiff.drift_count}` : bdiff.status)}</span>
        </div>`
      : '';
    const stepsHtml = goldenRow + (at.steps || []).map(st => `
      <div class="insp-step-row" data-action="drillAutoTestStep" data-arg="${esc(st.key)}">
        <div style="min-width:0;">
          <div class="insp-step-title">${esc(st.label)}</div>
          <div class="insp-step-det">${esc(st.value)}</div>
        </div>
        <span class="st-badge ${esc(st.status)}">${esc(st.status)}</span>
      </div>
    `).join('');
    if (hasChanged('live-insp-steps', stepsHtml)) inspStepsEl.innerHTML = stepsHtml;
    const cIp = document.getElementById('btn-copy-ip');
    const cSw = document.getElementById('btn-copy-sw');
    const cMac = document.getElementById('btn-copy-mac');
    if (cIp) cIp.textContent = `📋 ${ipShort}`;
    if (cSw) cSw.textContent = s.switch.detected ? `📋 ${s.switch.switch_name} ${s.switch.port_id}` : `📋 ${s.link.iface}`;
    const macShort = (s.switch.detected && s.switch.chassis_mac !== '—') ? s.switch.chassis_mac : s.link.mac_address;
    if (cMac) cMac.textContent = `📋 ${macShort}`;
  }
}

export function renderSwitchView(s) {
  const pnum = s.switch.panel && s.switch.panel.port_number;
  const protoStr = s.switch.protocols.length ? s.switch.protocols.join(' + ') : 'PASSIVE LISTEN';
  const durStr = s.autotest_duration_s > 0 ? ` • ${s.autotest_duration_s}s` : '';
  document.getElementById('sw-kicker').textContent = s.switch.detected
    ? `${protoStr} (${s.switch.confidence})${durStr}`
    : (s.link.carrier_up ? 'CARRIER UP • LISTENING...' : 'NO CARRIER');

  const vChip = document.getElementById('sw-verdict');
  vChip.textContent = s.autotest_verdict;
  setVerdictClass(vChip, s.autotest_verdict);

  document.getElementById('sw-model').textContent = s.switch.detected
    ? s.switch.model
    : (s.link.carrier_up ? 'Unmanaged Switch / Listening' : 'No Switch Detected');
  const swMetaEl = document.getElementById('sw-meta');
  if (s.switch.detected) {
    const metaHtml =
      `<span><b>${esc(s.switch.switch_name)}</b></span>` +
      `<span>·</span>` +
      `<span>${esc(s.switch.mgmt_ip)}</span>`;
    if (hasChanged('sw-meta', metaHtml)) swMetaEl.innerHTML = metaHtml;
  } else {
    const plainMeta = `${s.link.iface} (${s.link.mac_address})`;
    if (hasChanged('sw-meta', ['plain', plainMeta])) swMetaEl.textContent = plainMeta;
  }

  document.getElementById('sw-port').textContent = s.switch.detected
    ? (pnum ? `P${pnum} (${s.switch.port_id})` : s.switch.port_id)
    : (s.link.carrier_up ? 'LIVE LINK' : 'UNPLUGGED');

  const descSuffix = (s.switch.port_descr && s.switch.port_descr !== '—' && s.switch.port_descr !== s.switch.port_id)
    ? ` · "${s.switch.port_descr}"`
    : '';
  document.getElementById('sw-loc').textContent = s.switch.detected
    ? `${s.switch.panel.summary}${descSuffix}`
    : s.link.pair_diagnostic_note;

  renderFaceplate(s.switch, s.blink, s);

  const elMgmt = document.getElementById('sw-kv-mgmt');
  if (elMgmt) elMgmt.textContent = s.switch.detected ? s.switch.mgmt_ip : '—';

  const elMac = document.getElementById('sw-kv-mac');
  if (elMac) elMac.textContent = s.switch.detected ? s.switch.chassis_mac : s.link.mac_address;

  const elSpd = document.getElementById('sw-kv-speed');
  elSpd.textContent = s.link.carrier_up ? `${s.link.speed_mbps || '?'} Mbps ${s.link.duplex}` : 'Link Down';
  elSpd.className = 'v ' + (!s.link.carrier_up ? 'v-bad' : (s.link.pair_downshift_suspected ? 'v-warn' : 'v-good'));

  const elPoe = document.getElementById('sw-kv-poe');
  const elPoeW = document.getElementById('sw-poe-watts');
  const elPoeBar = document.getElementById('sw-poe-bar-fill');
  if (s.poe.supported) {
    const std = String(s.poe.standard || '802.3at');
    const allocW = Number(s.poe.allocated_watts || 0);
    const maxW = s.poe.pse_max_watts
      ? Number(s.poe.pse_max_watts)
      : ((std.includes('Type 4') || allocW > 60) ? 90 : ((std.includes('bt') || s.poe.four_pair || allocW > 30) ? 60 : (std.includes('af') ? 15.4 : 30)));
    const pairHint = s.poe.four_pair ? ' · 4-Pair' : '';
    elPoe.textContent = `${std}${pairHint}`;
    if (elPoeW) elPoeW.textContent = allocW ? `${allocW}W / ${maxW}W` : `Max ${maxW}W`;
    if (elPoeBar) elPoeBar.style.width = `${allocW ? Math.min(100, Math.round((allocW / maxW) * 100)) : 50}%`;
  } else {
    elPoe.textContent = 'No PoE TLV';
    if (elPoeW) elPoeW.textContent = '0W';
    if (elPoeBar) elPoeBar.style.width = '0%';
  }

  document.getElementById('sw-kv-proto').textContent = s.switch.detected
    ? `${s.switch.port_id} · ${s.switch.protocols.join('/')}`
    : '—';

  const elNac = document.getElementById('sw-kv-nac');
  elNac.textContent = s.vlan.nac_status;
  elNac.className = 'v ' + (s.vlan.eapol_8021x_seen ? 'v-warn' : 'v-good');

  document.getElementById('sw-kv-pvid').textContent = s.vlan.native_vlan_name;
  document.getElementById('sw-kv-voice').textContent = s.vlan.voice_vlan ? `VLAN ${s.vlan.voice_vlan} (VOIP)` : 'None';

  const tagsEl = document.getElementById('sw-kv-tags');
  if (tagsEl) {
    const tagList = s.vlan.tagged_vlans || [];
    const tagsHtml = tagList.length
      ? tagList.map(v => `<span class="vlan-pill">${esc(v)}</span>`).join('')
      : '<span style="color:#a1a1aa">Access Port</span>';
    if (hasChanged('sw-kv-tags', tagsHtml)) tagsEl.innerHTML = tagsHtml;
  }

  const elGw = document.getElementById('sw-kv-gw');
  if (s.l3.gateway_ip !== '—') {
    const rtt = s.l3.gateway_ping_ms !== null ? `${s.l3.gateway_ping_ms}ms` : 'timeout';
    elGw.textContent = `${s.l3.gateway_ip} (${rtt})`;
    elGw.className = 'v ' + (s.l3.gateway_ping_ms !== null ? 'v-good' : 'v-warn');
  } else {
    elGw.textContent = 'No Gateway';
    elGw.className = 'v';
  }

  const sfpRow = document.getElementById('sw-sfp-row');
  const sfpVal = document.getElementById('sw-kv-sfp');
  const dom = s.link && s.link.sfp_dom;
  if (sfpRow && sfpVal) {
    if (dom && dom.present) {
      sfpRow.classList.remove('hidden');
      const txS = dom.tx_power_dbm !== null && dom.tx_power_dbm !== undefined ? `Tx ${dom.tx_power_dbm}` : '';
      const rxS = dom.rx_power_dbm !== null && dom.rx_power_dbm !== undefined ? `Rx ${dom.rx_power_dbm}dBm` : '';
      const tS = dom.temp_c !== null && dom.temp_c !== undefined ? `${dom.temp_c}°C` : '';
      sfpVal.textContent = [txS, rxS, tS].filter(Boolean).join(' · ') || dom.transceiver_type || dom.vendor;
      sfpVal.className = 'v ' + (dom.status === 'ALARM' ? 'v-bad' : (dom.status === 'WARN' ? 'v-warn' : 'v-cyan'));
    } else {
      sfpRow.classList.add('hidden');
    }
  }

  const btnBlink = document.getElementById('btn-blink');
  const bTitle = document.getElementById('btn-blink-title');
  if (s.blink.active) {
    btnBlink.classList.add('blinking');
    bTitle.textContent = `⏹ BLINKING (${s.blink.remaining_seconds}s)`;
  } else {
    btnBlink.classList.remove('blinking');
    bTitle.textContent = '⚡ BLINK LED';
  }
}

export function renderLinkView(s) {
  if (isWideLinkSplit()) {
    renderTdrSection(s);
    renderWiremapSection(s);
  } else if (S.linkActiveTab === 'wiremap') {
    renderWiremapSection(s);
  } else {
    renderTdrSection(s);
  }

  const phySpd = s.link.carrier_up
    ? (s.link.speed_mbps >= 2500 ? `${(s.link.speed_mbps / 1000).toFixed(1)}GbE` : `${s.link.speed_mbps || '?'} Mbps`)
    : 'Link Down';
  const phySpdEl = document.getElementById('phy-nic-speed');
  phySpdEl.textContent = s.link.carrier_up ? `${s.link.iface} · ${phySpd} ${s.link.duplex}` : `${s.link.iface} · Down`;
  phySpdEl.className = 'pdf-stat-val ' + (!s.link.carrier_up ? 'v-bad' : (s.link.pair_downshift_suspected ? 'v-warn' : 'v-good'));
  const pw = s.link.phy_wiring || {};
  const mdixBadge = (pw.mdix_state && pw.mdix_state !== 'Unknown') ? ` · ${pw.mdix_state}` : '';
  const phyAutonegEl = document.getElementById('phy-autoneg');
  const pModes = Array.isArray(s.link.partner_advertised_modes) ? s.link.partner_advertised_modes : [];
  if (s.link.carrier_up) {
    let partnerTxt = s.link.partner_supports_1g ? '1G+ Partner' : '10/100';
    if (pModes.length > 0) {
      const compact = [];
      for (const m of pModes) {
        const lbl = m.endsWith('/FD') ? m.slice(0, -3) : m;
        if (!compact.includes(lbl)) compact.push(lbl);
      }
      partnerTxt = `Partner: ${compact.join('/')}`;
      phyAutonegEl.title = `Link partner advertised: ${pModes.join(', ')}`;
    } else {
      phyAutonegEl.removeAttribute('title');
    }
    phyAutonegEl.textContent = `${s.link.autoneg ? 'Auto-Neg' : 'Forced'} · ${partnerTxt}${mdixBadge}`;
  } else {
    phyAutonegEl.textContent = 'No Carrier';
    phyAutonegEl.removeAttribute('title');
  }
  document.getElementById('phy-frames').textContent =
    `${s.link.pair_downshift_suspected ? '2-Pair Downshift' : (s.link.carrier_up ? '4 Pairs Active' : 'Idle')} · ${s.link.rx_packets || 0} RX`;

  const stV = document.getElementById('st-verdict');
  stV.textContent = s.stress.verdict;
  stV.className = 'pdf-stat-val ' + (s.stress.verdict.startsWith('PASS') ? 'v-good' : (s.stress.verdict === 'Not Run' ? '' : 'v-warn'));
  document.getElementById('st-loss').textContent = s.stress.packets_sent > 0
    ? `${s.stress.loss_percent}% loss · avg ${s.stress.avg_ms || '—'} ms`
    : 'Tap 20-PKT STRESS above';
  const phyErrSum = (pw.idle_errors || 0) + (pw.rx_symbol_errors || 0) + (pw.false_carrier_errors || 0);
  document.getElementById('st-crc').textContent = phyErrSum > 0
    ? `${s.link.rx_crc_errors} CRC · ${phyErrSum} PHY`
    : `${s.link.rx_crc_errors} total (Δ ${s.stress.crc_delta})`;
  document.getElementById('btn-stress-title').textContent = s.stress.running ? 'TESTING...' : '20-PKT STRESS';
}

export function toggleBlink() {
  const mode = document.getElementById('sel-blink-mode').value;
  apiPost('/api/blink/toggle', { mode });
}

export async function rescanPort() {
  const t = document.getElementById('btn-rescan-title');
  t.textContent = 'PROBING...';
  await apiPost('/api/rescan', {});
  setTimeout(() => { t.textContent = 'RE-SCAN'; }, 400);
}

export function runTdrPulse() {
  apiPost('/api/tdr/run', {});
}

export function runStress() {
  apiPost('/api/stress', { count: 20 });
}

export function toggleAutotestProfile() {
  if (!S.latestSnap || !S.latestSnap.autotest) return;
  const nextProf = S.latestSnap.autotest.profile === 'lan_only' ? 'standard' : 'lan_only';
  apiPost('/api/autotest/config', { profile: nextProf, auto_log: Boolean(S.latestSnap.autotest.auto_log) });
}

export function toggleAutotestAutoLog() {
  if (!S.latestSnap || !S.latestSnap.autotest) return;
  const nextAutoLog = !S.latestSnap.autotest.auto_log;
  apiPost('/api/autotest/config', { profile: S.latestSnap.autotest.profile || 'standard', auto_log: nextAutoLog });
}

export async function runAutotestNow() {
  const btn = document.getElementById('btn-at-run-title');
  btn.textContent = 'RUNNING...';
  await apiPost('/api/autotest/run', {});
  setTimeout(() => { btn.textContent = 'RE-RUN'; }, 400);
}

export function setTdrPreset(preset) {
  apiPost('/api/tdr/calibration', { preset });
}

export function openLiveFaultAction() {
  const act = S.liveFaultAction || 'autotest';
  if (act === 'sec') {
    H.nav('sec');
    H.setSecTab('grade');
  } else if (act === 'link') {
    H.nav('link');
    setLinkTab('tdr');
  } else if (act === 'audit') {
    H.nav('audit');
  } else {
    H.nav('autotest');
  }
}

export function quickHomeAction(action) {
  const s = S.latestSnap;
  if (action === 'tdr') {
    H.nav('link');
    setLinkTab('tdr');
    const tdrSupported = !s || !s.system || !s.system.capabilities || s.system.capabilities.supports_tdr !== false;
    if (tdrSupported) runTdrPulse();
    return;
  }
  if (action === 'ping') {
    H.nav('diag');
    H.setDiagTab('ping');
    const pingRunning = Boolean(s && s.diagnostics && s.diagnostics.ping && s.diagnostics.ping.running);
    if (!pingRunning) {
      const gw = (s && s.l3 && s.l3.gateway_ip && s.l3.gateway_ip !== '—') ? s.l3.gateway_ip : '1.1.1.1';
      apiPost('/api/diag/ping/start', { target: S.customPingTarget || gw });
    }
    return;
  }
  if (action === 'wifi') {
    H.nav('wifi');
    apiPost('/api/wifi/scan', {});
    return;
  }
  if (action === 'scan') {
    H.nav('scan');
    apiPost('/api/scan/start', {});
    return;
  }
  if (action === 'pcap') {
    H.nav('sec');
    H.setSecTab('forensics');
    return;
  }
  if (action === 'save') {
    H.quickSavePort();
  }
}

export function openCustomNvp() {
  const cur = (S.latestSnap && S.latestSnap.tdr && S.latestSnap.tdr.nvp_pct) || 69;
  openTouchKeyboard({
    title: 'Cable NVP Percentage (55–85%)',
    initialValue: String(cur),
    mode: 'ip',
    onDone: (val) => {
      const num = parseFloat(val.trim());
      if (num >= 55 && num <= 85) apiPost('/api/tdr/calibration', { nvp_pct: num });
    }
  });
}

// Pro Use-Case Views: SFP+ Fiber Optics, Leave-Behind SLA Probe, VoIP/QoS, Floorplan Heatmap & Bench Staging.

import { S, H, esc, hasChanged, showToast, openConfirmModal, apiFetch, apiPost } from './state.js?v=6.9';
import { openTouchKeyboard } from './keyboard.js?v=6.9';

// ==================== 1. FIBER / SFP+ OPTICS DOM ====================
export function renderOpticsPane(s) {
  const dom = (s && s.link && s.link.sfp_dom) || {};
  const badge = document.getElementById('opt-status-badge');
  const empty = document.getElementById('opt-empty-banner');
  const body = document.getElementById('opt-body');
  if (!badge || !empty || !body) return;

  if (!dom.present) {
    badge.textContent = 'N/A';
    badge.className = 'verdict-chip';
    empty.classList.remove('hidden');
    body.classList.add('hidden');
    return;
  }

  empty.classList.add('hidden');
  body.classList.remove('hidden');
  const st = String(dom.status || 'OK').toUpperCase();
  badge.textContent = st;
  badge.className = `verdict-chip ${st === 'ALARM' ? 'fail' : (st === 'WARN' ? 'warn' : 'pass')}`;

  const _set = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };
  _set('opt-vendor', dom.vendor || '—');
  _set('opt-pn', `${dom.part_number || '—'}${dom.serial_number && dom.serial_number !== '—' ? ' / ' + dom.serial_number : ''}`);
  _set('opt-xcvr', dom.transceiver_type || '—');
  _set('opt-wl', [dom.wavelength_nm ? `${dom.wavelength_nm} nm` : '', dom.reach_summary && dom.reach_summary !== '—' ? dom.reach_summary : '', dom.connector_type && dom.connector_type !== '—' ? dom.connector_type : ''].filter(Boolean).join(' · ') || '—');
  _set('opt-tx', dom.tx_power_dbm != null ? `${dom.tx_power_dbm} dBm` : '—');
  _set('opt-rx', dom.rx_power_dbm != null ? `${dom.rx_power_dbm} dBm` : '—');
  _set('opt-margin', dom.rx_margin_warn_db != null ? `+${dom.rx_margin_warn_db} dB warn / +${dom.rx_margin_alarm_db ?? '?'} dB alarm` : '—');
  _set('opt-atten', dom.attenuation_db != null ? `${dom.attenuation_db} dB` : '—');
  _set('opt-temp', dom.temp_c != null ? `${dom.temp_c} °C` : '—');
  _set('opt-volt', [dom.voltage_v != null ? `${dom.voltage_v} V` : '', dom.bias_ma != null ? `${dom.bias_ma} mA` : ''].filter(Boolean).join(' · ') || '—');
  _set('opt-thr', `Rx Warn ${dom.rx_low_warn_dbm ?? -18} / Alarm ${dom.rx_low_alarm_dbm ?? -24} dBm`);

  const pctFor = (dbm) => Math.max(0, Math.min(100, Math.round(((Number(dbm) + 30) / 35) * 100)));
  const warnPos = pctFor(dom.rx_low_warn_dbm != null ? dom.rx_low_warn_dbm : -18);
  const alarmPos = pctFor(dom.rx_low_alarm_dbm != null ? dom.rx_low_alarm_dbm : -24);
  const zAlarm = document.getElementById('opt-zone-alarm');
  const zWarn = document.getElementById('opt-zone-warn');
  const zGood = document.getElementById('opt-zone-good');
  if (zAlarm) zAlarm.style.width = `${alarmPos}%`;
  if (zWarn) {
    zWarn.style.left = `${alarmPos}%`;
    zWarn.style.width = `${Math.max(0, warnPos - alarmPos)}%`;
  }
  if (zGood) {
    zGood.style.left = `${warnPos}%`;
    zGood.style.width = `${Math.max(0, 100 - warnPos)}%`;
  }
  const mTx = document.getElementById('opt-marker-tx');
  const mRx = document.getElementById('opt-marker-rx');
  if (mTx && dom.tx_power_dbm != null) {
    mTx.classList.remove('hidden');
    mTx.style.left = `${pctFor(dom.tx_power_dbm)}%`;
  } else if (mTx) mTx.classList.add('hidden');
  if (mRx && dom.rx_power_dbm != null) {
    mRx.classList.remove('hidden');
    mRx.style.left = `${pctFor(dom.rx_power_dbm)}%`;
  } else if (mRx) mRx.classList.add('hidden');
}

// ==================== 2. LEAVE-BEHIND SLA PROBE ====================
export function renderSlaPane(sla) {
  if (!sla) return;
  const btnToggle = document.getElementById('btn-sla-toggle');
  if (btnToggle) {
    btnToggle.textContent = sla.running ? '⏹ STOP SLA' : '▶ START SLA';
    btnToggle.classList.toggle('running', Boolean(sla.running));
  }
  [60, 300, 900].forEach(sec => {
    const b = document.getElementById('sla-intv-' + sec);
    if (b) b.classList.toggle('active', Number(sla.interval_sec) === sec);
  });
  const btnProm = document.getElementById('btn-sla-prom');
  if (btnProm) {
    btnProm.textContent = sla.prometheus_enabled ? '/metrics: ON' : '/metrics: OFF';
    btnProm.classList.toggle('active', Boolean(sla.prometheus_enabled));
  }
  const btnWh = document.getElementById('btn-sla-wh-toggle');
  if (btnWh) {
    btnWh.textContent = sla.webhook_enabled ? 'Webhook: ON' : 'Webhook: OFF';
    btnWh.classList.toggle('active', Boolean(sla.webhook_enabled));
  }

  const _set = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };
  _set('sla-stat-up', sla.uptime_24h_pct != null ? `${sla.uptime_24h_pct}%` : '—');
  _set('sla-stat-rtt', sla.avg_ping_ms != null ? `${sla.avg_ping_ms} / ${sla.p95_ping_ms ?? '?'} ms` : '—');
  _set('sla-stat-outages', String(sla.outages_24h ?? 0));
  _set('sla-stat-tls', sla.tls_days_left != null ? `${sla.tls_days_left} d` : '—');
  _set('sla-status-lbl', `${sla.status || 'Idle'} · ${sla.samples_total || 0} samples · Target: ${sla.ping_target || '1.1.1.1'}`);

  const canvas = document.getElementById('sla-canvas');
  if (canvas) {
    const samples = Array.isArray(sla.recent_samples) ? sla.recent_samples : [];
    const cw = canvas.clientWidth || 680;
    const ch = canvas.clientHeight || 110;
    if (cw > 0 && ch > 0 && hasChanged('canvas:sla', { cw, ch, n: samples.length, last: samples[samples.length - 1] })) {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(cw * dpr);
      canvas.height = Math.round(ch * dpr);
      const ctx = canvas.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cw, ch);
      if (!samples.length) {
        ctx.fillStyle = '#94a3b8';
        ctx.font = '11px Segoe UI, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('Tap ▶ START SLA to record continuous uptime, latency & TLS expiry checks', cw / 2, ch / 2);
      } else {
        const padL = 36, padR = 10, padT = 10, padB = 16;
        const pw = cw - padL - padR;
        const ph = ch - padT - padB;
        const maxMs = Math.max(50, ...samples.map(x => Number(x.ping_ms || 0))) * 1.15;
        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = 2;
        ctx.beginPath();
        let started = false;
        samples.forEach((pt, i) => {
          const x = padL + (samples.length === 1 ? pw / 2 : (i / (samples.length - 1)) * pw);
          if (!pt.up || pt.ping_ms == null) {
            ctx.save();
            ctx.strokeStyle = '#ef4444';
            ctx.beginPath();
            ctx.moveTo(x, padT);
            ctx.lineTo(x, padT + ph);
            ctx.stroke();
            ctx.restore();
            started = false;
            return;
          }
          const y = padT + ph - (Math.min(maxMs, pt.ping_ms) / maxMs) * ph;
          if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
        });
        ctx.stroke();
        ctx.fillStyle = '#94a3b8';
        ctx.font = '9px Consolas, monospace';
        ctx.fillText(`${Math.round(maxMs)}ms`, 2, padT + 8);
        ctx.fillText('0ms', 6, padT + ph);
      }
    }
  }

  const alertsEl = document.getElementById('sla-alerts-list');
  if (alertsEl) {
    const alerts = Array.isArray(sla.alerts) ? sla.alerts : [];
    const html = alerts.length
      ? alerts.slice(0, 6).map(a => `<div class="roam-event-row"><span>[${esc(a.severity)}] ${esc(a.kind)} · ${esc(a.message)}</span><span class="v-muted">${esc(String(a.ts || '').slice(-8))}</span></div>`).join('')
      : '<div class="v-muted">No SLA outage or threshold alerts recorded</div>';
    if (hasChanged('sla-alerts-list', html)) alertsEl.innerHTML = html;
  }
}

export function toggleSlaProbe() {
  const running = Boolean(S.latestSnap && S.latestSnap.sla && S.latestSnap.sla.running);
  apiPost(running ? '/api/sla/stop' : '/api/sla/start', {});
}

export function setSlaInterval(sec) {
  apiPost('/api/sla/config', { interval_sec: Number(sec) });
}

export function editSlaTarget() {
  const cur = (S.latestSnap && S.latestSnap.sla && S.latestSnap.sla.ping_target) || '1.1.1.1';
  openTouchKeyboard({
    title: 'SLA Ping Target (IP or Hostname)',
    initialValue: cur,
    mode: 'ip',
    onDone: (val) => { if (val.trim()) apiPost('/api/sla/config', { ping_target: val.trim() }); },
  });
}

export function editSlaWebhook() {
  const cur = (S.latestSnap && S.latestSnap.sla && S.latestSnap.sla.webhook_url) || '';
  openTouchKeyboard({
    title: 'SLA Alert Webhook URL (https://...)',
    initialValue: cur,
    mode: 'text',
    onDone: (val) => apiPost('/api/sla/config', { webhook_url: val.trim(), webhook_enabled: Boolean(val.trim()) }),
  });
}

export function toggleSlaPrometheus() {
  const cur = Boolean(S.latestSnap && S.latestSnap.sla && S.latestSnap.sla.prometheus_enabled);
  apiPost('/api/sla/config', { prometheus_enabled: !cur });
}

export function toggleSlaWebhook() {
  const cur = Boolean(S.latestSnap && S.latestSnap.sla && S.latestSnap.sla.webhook_enabled);
  apiPost('/api/sla/config', { webhook_enabled: !cur });
}

export function testSlaWebhook() {
  apiPost('/api/sla/test-webhook', {});
}

// ==================== 3. VOIP / REAL-TIME MEDIA & QOS ====================
export function renderVoipPane(v) {
  if (!v) return;
  const tgt = S.voipTarget || (v.target && v.target !== '—' ? v.target : '1.1.1.1');
  const tgtEl = document.getElementById('voip-target-lbl');
  if (tgtEl) tgtEl.textContent = tgt;

  const btnRun = document.getElementById('btn-voip-run');
  if (btnRun) {
    btnRun.textContent = v.running ? 'TESTING...' : '▶ RUN VOIP/QOS';
    btnRun.classList.toggle('running', Boolean(v.running));
  }
  const btnResp = document.getElementById('btn-voip-resp');
  if (btnResp) {
    btnResp.textContent = v.responder_running ? 'Echo :5064 ON' : 'Echo :5064 OFF';
    btnResp.classList.toggle('active', Boolean(v.responder_running));
  }

  const _set = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };
  _set('voip-mos', v.mos_score != null ? String(v.mos_score.toFixed(2)) : '—');
  const gr = document.getElementById('voip-grade');
  if (gr) {
    gr.textContent = v.grade || '—';
    gr.className = `verdict-chip ${v.grade === 'POOR' ? 'fail' : ((v.grade === 'FAIR' || v.grade === 'GOOD') ? 'warn' : (v.grade === 'EXCELLENT' ? 'pass' : ''))}`;
  }
  _set('voip-rfactor', v.r_factor != null ? `R-Factor ${v.r_factor} · ${v.mode}` : v.status || 'Ready');
  _set('voip-jitter', v.jitter_ms != null ? `${v.jitter_ms} ms` : '—');
  _set('voip-rtt', v.avg_rtt_ms != null ? `${v.avg_rtt_ms} ms` : '—');
  _set('voip-loss', v.sent ? `${v.loss_percent}% (${v.out_of_order_count || 0} OOO)` : '—');

  const dscpBody = document.getElementById('voip-dscp-tbody');
  if (dscpBody) {
    const list = Array.isArray(v.dscp_results) ? v.dscp_results : [];
    const html = list.length
      ? list.map(d => {
          const cls = d.status === 'PRESERVED' ? 'v-good' : (d.status === 'BLEACHED' || d.status === 'FAILED' ? 'v-bad' : 'v-warn');
          return `<tr><td>${esc(d.name)}</td><td class="mono">${d.dscp_value}</td><td class="mono">${d.echoed_dscp != null ? d.echoed_dscp : '—'}</td><td class="${cls}" style="font-weight:700;">${esc(d.status)}</td></tr>`;
        }).join('')
      : '<tr><td colspan="4" class="v-muted" style="text-align:center;padding:8px;">Tap ▶ RUN VOIP/QOS to test jitter, MOS, DSCP &amp; SIP ALG</td></tr>';
    if (hasChanged('voip-dscp-tbody', html)) dscpBody.innerHTML = html;
  }
  const sip = v.sip_alg || {};
  _set('voip-sip-lbl', sip.tested ? sip.detail : 'Not tested');
}

export function editVoipTarget() {
  openTouchKeyboard({
    title: 'VoIP / QoS Target IP or Hostname',
    initialValue: S.voipTarget || '1.1.1.1',
    mode: 'ip',
    onDone: (val) => {
      if (val.trim()) {
        S.voipTarget = val.trim();
        if (S.latestSnap) renderVoipPane(S.latestSnap.voip || {});
      }
    },
  });
}

export function runVoipQosNow() {
  const tgt = S.voipTarget || '1.1.1.1';
  apiPost('/api/voip/run', { target: tgt, packet_count: 50, interval_ms: 20 });
}

export function toggleVoipResponder() {
  const cur = Boolean(S.latestSnap && S.latestSnap.voip && S.latestSnap.voip.responder_running);
  apiPost('/api/voip/responder', { enable: !cur });
}

// ==================== 4. FLOORPLAN PIN-DROP & WI-FI HEATMAP ====================
let _fpCachedImgUrl = '';
let _fpCachedImg = null;

function _drawFloorplanCanvas(fp) {
  const canvas = document.getElementById('floorplan-canvas');
  if (!canvas) return;
  const cw = canvas.clientWidth || 680;
  const ch = canvas.clientHeight || 275;
  if (cw <= 0 || ch <= 0) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = Math.round(cw * dpr);
  canvas.height = Math.round(ch * dpr);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cw, ch);

  if (!fp.has_image || !_fpCachedImg || !_fpCachedImg.complete || !_fpCachedImg.naturalWidth) {
    ctx.fillStyle = '#64748b';
    ctx.font = '12px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Tap 🗺 Demo Map or 📤 Upload to load a site floorplan (PNG / JPEG / WebP)', cw / 2, ch / 2);
    return;
  }

  const iw = _fpCachedImg.naturalWidth;
  const ih = _fpCachedImg.naturalHeight;
  const scale = Math.min(cw / iw, ch / ih);
  const dw = iw * scale;
  const dh = ih * scale;
  const ox = (cw - dw) / 2;
  const oy = (ch - dh) / 2;
  canvas.dataset.ox = String(ox);
  canvas.dataset.oy = String(oy);
  canvas.dataset.dw = String(dw);
  canvas.dataset.dh = String(dh);

  ctx.drawImage(_fpCachedImg, ox, oy, dw, dh);

  // Subtle IDW Wi-Fi RSSI heatmap overlay
  const wpts = Array.isArray(fp.wifi_points) ? fp.wifi_points : [];
  if (wpts.length) {
    wpts.forEach(pt => {
      const px = ox + (pt.x_pct / 100) * dw;
      const py = oy + (pt.y_pct / 100) * dh;
      const t = Math.max(0, Math.min(1, (pt.rssi_dbm + 90) / 50));
      const col = t >= 0.6 ? '34,197,94' : (t >= 0.35 ? '245,158,11' : '239,68,68');
      const g = ctx.createRadialGradient(px, py, 2, px, py, Math.max(28, dw * 0.14));
      g.addColorStop(0, `rgba(${col}, 0.45)`);
      g.addColorStop(1, `rgba(${col}, 0)`);
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(px, py, Math.max(28, dw * 0.14), 0, Math.PI * 2);
      ctx.fill();
    });
  }

  const ports = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.recent_ports) || [];
  const vmap = {};
  ports.forEach(r => {
    vmap[r.drop_label] = (r.verdict === 'PASS' && r.baseline_drift && r.baseline_drift !== 'MATCH' && r.baseline_drift !== 'NO_LINK')
      ? 'DRIFT'
      : r.verdict;
  });

  (fp.pins || []).forEach(pin => {
    const px = ox + (pin.x_pct / 100) * dw;
    const py = oy + (pin.y_pct / 100) * dh;
    const v = String(vmap[pin.drop_label] || 'PASS').toUpperCase();
    const fill = v === 'PASS' ? '#22c55e' : (v === 'DRIFT' || v === 'WARN' ? '#f59e0b' : '#ef4444');
    ctx.fillStyle = fill;
    ctx.strokeStyle = '#ffffff';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(px, py, 7, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    ctx.font = 'bold 10px Consolas, monospace';
    const tw = ctx.measureText(pin.drop_label).width;
    ctx.fillStyle = 'rgba(15,17,21,0.85)';
    ctx.fillRect(px + 9, py - 8, tw + 6, 15);
    ctx.fillStyle = '#f8fafc';
    ctx.textAlign = 'left';
    ctx.fillText(pin.drop_label, px + 12, py + 3);
  });
}

export function renderFloorplanPane(fp) {
  if (!fp) return;
  document.getElementById('btn-fp-mode-pin')?.classList.toggle('active', S.fpMode !== 'wifi');
  document.getElementById('btn-fp-mode-wifi')?.classList.toggle('active', S.fpMode === 'wifi');
  const meta = document.getElementById('fp-map-meta');
  if (meta) {
    meta.textContent = fp.has_image
      ? `${(fp.pins || []).length} pins · ${(fp.wifi_points || []).length} heat pts (${S.fpMode === 'wifi' ? 'Tap map to log RSSI' : 'Tap map to pin next drop'})`
      : 'No floorplan loaded for this job';
  }
  if (fp.has_image && fp.image_url && fp.image_url !== _fpCachedImgUrl) {
    _fpCachedImgUrl = fp.image_url;
    const img = new Image();
    img.onload = () => { if (S.latestSnap && S.latestSnap.floorplan) _drawFloorplanCanvas(S.latestSnap.floorplan); };
    img.src = fp.image_url;
    _fpCachedImg = img;
  } else if (!fp.has_image) {
    _fpCachedImgUrl = '';
    _fpCachedImg = null;
  }
  _drawFloorplanCanvas(fp);
}

export function setFloorplanMode(mode) {
  S.fpMode = mode === 'wifi' ? 'wifi' : 'pin';
  if (S.latestSnap) renderFloorplanPane(S.latestSnap.floorplan || {});
}

export function loadDemoFloorplan() {
  apiPost('/api/floorplan/demo', {});
}

export function triggerFloorplanUpload() {
  const inp = document.getElementById('fp-file-input');
  if (inp) inp.click();
}

export function handleFloorplanFileChange(ev) {
  const file = ev && ev.target && ev.target.files && ev.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = async () => {
    const b64 = String(reader.result || '');
    await apiPost('/api/floorplan/upload', { image_b64: b64, filename: file.name || 'floorplan.png' });
    ev.target.value = '';
  };
  reader.readAsDataURL(file);
}

export function clearFloorplanHeat() {
  apiFetch('/api/floorplan/wifi-points', { method: 'DELETE' })
    .then(r => (r && r.ok) ? r.json() : null)
    .then(d => { if (d) H.renderSnapshot(d); });
}

export function clearFloorplanAll() {
  openConfirmModal({
    title: 'CLEAR FLOORPLAN',
    message: 'Remove the floorplan image, all drop pins, and Wi-Fi heatmap samples for this job?',
    confirmText: 'Clear Map',
    danger: true,
    onConfirm: async () => {
      const res = await apiFetch('/api/floorplan', { method: 'DELETE' });
      if (res && res.ok) H.renderSnapshot(await res.json());
    },
  });
}

export function onFloorplanCanvasClick(ev) {
  const canvas = document.getElementById('floorplan-canvas');
  const fp = (S.latestSnap && S.latestSnap.floorplan) || {};
  if (!canvas || !fp.has_image) return;
  const rect = canvas.getBoundingClientRect();
  const ox = parseFloat(canvas.dataset.ox || '0');
  const oy = parseFloat(canvas.dataset.oy || '0');
  const dw = parseFloat(canvas.dataset.dw || String(rect.width));
  const dh = parseFloat(canvas.dataset.dh || String(rect.height));
  const x = ev.clientX - rect.left;
  const y = ev.clientY - rect.top;
  if (x < ox || y < oy || x > ox + dw || y > oy + dh) return;
  const xPct = Math.max(0, Math.min(100, ((x - ox) / dw) * 100));
  const yPct = Math.max(0, Math.min(100, ((y - oy) / dh) * 100));

  if (S.fpMode === 'wifi') {
    const wf = (S.latestSnap && S.latestSnap.wifi) || {};
    const rssi = wf.connected_dbm != null ? Number(wf.connected_dbm) : -62;
    apiPost('/api/floorplan/wifi-points', {
      x_pct: Number(xPct.toFixed(1)),
      y_pct: Number(yPct.toFixed(1)),
      rssi_dbm: rssi,
      ssid: wf.connected_ssid && wf.connected_ssid !== '—' ? wf.connected_ssid : 'Wi-Fi',
      channel: wf.connected_channel || null,
    });
  } else {
    const defLabel = (S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.next_drop_label) || 'W-01';
    openTouchKeyboard({
      title: 'Pin Drop Label',
      initialValue: defLabel,
      mode: 'text',
      onDone: (val) => {
        if (val.trim()) {
          apiPost('/api/floorplan/pins', {
            drop_label: val.trim(),
            x_pct: Number(xPct.toFixed(1)),
            y_pct: Number(yPct.toFixed(1)),
          });
        }
      },
    });
  }
}

// ==================== 5. BENCH STAGING / PRE-DEPLOYMENT ====================
export function renderStagingPane(st) {
  if (!st) return;
  const btnDhcp = document.getElementById('btn-stage-dhcp');
  if (btnDhcp) {
    btnDhcp.textContent = st.dhcp_running ? '⏹ STOP DHCP' : '▶ BENCH DHCP';
    btnDhcp.classList.toggle('running', Boolean(st.dhcp_running));
  }
  const _set = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };
  _set('stage-status-lbl', st.error || st.status || 'Idle');
  _set('stage-count-lbl', `${st.total_staged || 0} staged`);
  _set('btn-stage-opt43', `Opt 43: ${st.option_43 ? st.option_43.slice(0, 10) : '—'}`);
  _set('btn-stage-opt66', `Opt 66: ${st.option_66 || '—'}`);
  _set('btn-stage-opt150', `Opt 150: ${st.option_150 || '—'}`);

  const tbody = document.getElementById('stage-tbody');
  if (!tbody) return;
  const devs = Array.isArray(st.devices) ? st.devices : [];
  const html = devs.length
    ? devs.map(d => `<tr>
        <td class="mono" style="font-weight:700;">${esc(d.asset_tag || '—')}<div class="wifi-sub-txt">${esc(d.mac)}</div></td>
        <td>${esc(d.vendor)}<div class="wifi-sub-txt">${esc(d.vendor_class || d.hostname)}</div></td>
        <td class="mono v-cyan">${esc(d.assigned_ip)}</td>
        <td>${esc(d.poe_summary)}</td>
        <td style="white-space:nowrap;text-align:right;">
          <button class="mini-btn" data-action="editStagedTag" data-arg="${d.id}" data-arg-type="num" title="Edit Asset Tag / Notes">✎</button>
          <button class="mini-btn" data-action="printStagedDevice" data-arg="${d.id}" data-arg-type="num" title="Print Asset QR Sticker">${d.printed ? '✓🖨' : '🖨'}</button>
          <button class="mini-btn" data-action="deleteStagedDevice" data-arg="${d.id}" data-arg-type="num" title="Remove">✕</button>
        </td>
      </tr>`).join('')
    : '<tr><td colspan="5" class="v-muted" style="text-align:center;padding:18px;">Plug a camera, AP, or VoIP phone into the bench port and tap <b>➕ Capture</b></td></tr>';
  if (hasChanged('stage-tbody', html)) tbody.innerHTML = html;
}

function _stageDhcpBody(enable) {
  const cur = (S.latestSnap && S.latestSnap.staging) || {};
  return {
    enable,
    pool_start: cur.pool_start || '198.18.0.100',
    pool_end: cur.pool_end || '198.18.0.200',
    option_43: S.stageOpt43 ?? cur.option_43 ?? '',
    option_66: S.stageOpt66 ?? cur.option_66 ?? '',
    option_150: S.stageOpt150 ?? cur.option_150 ?? '',
    boot_file: cur.boot_file || '',
    session_name: cur.session_name || 'Default Bench',
  };
}

export function toggleStagingDhcp() {
  const running = Boolean(S.latestSnap && S.latestSnap.staging && S.latestSnap.staging.dhcp_running);
  apiPost('/api/staging/dhcp', _stageDhcpBody(!running));
}

export function editStagingOpt(optKey) {
  const cur = (S.latestSnap && S.latestSnap.staging) || {};
  const labelMap = { option_43: 'DHCP Option 43 (Hex or ASCII)', option_66: 'DHCP Option 66 (TFTP Server)', option_150: 'DHCP Option 150 (Cisco TFTP IP)' };
  openTouchKeyboard({
    title: labelMap[optKey] || optKey,
    initialValue: cur[optKey] || '',
    mode: optKey === 'option_150' ? 'ip' : 'text',
    onDone: (val) => {
      if (optKey === 'option_43') S.stageOpt43 = val.trim();
      else if (optKey === 'option_66') S.stageOpt66 = val.trim();
      else if (optKey === 'option_150') S.stageOpt150 = val.trim();
      if (cur.dhcp_running) apiPost('/api/staging/dhcp', _stageDhcpBody(true));
      else showToast('Option saved — applies when Bench DHCP starts', 'info', 2000);
    },
  });
}

export function captureStagedDevice() {
  apiPost('/api/staging/capture', {});
}

export function editStagedTag(id) {
  const devs = (S.latestSnap && S.latestSnap.staging && S.latestSnap.staging.devices) || [];
  const d = devs.find(x => Number(x.id) === Number(id));
  if (!d) return;
  openTouchKeyboard({
    title: `Asset Tag for ${d.mac}`,
    initialValue: d.asset_tag || '',
    mode: 'text',
    onDone: (val) => apiPost(`/api/staging/device/${encodeURIComponent(String(id))}/notes`, { asset_tag: val.trim(), notes: d.notes || '' }),
  });
}

export function printStagedDevice(id) {
  apiPost(`/api/staging/print/${encodeURIComponent(String(id))}`, {}).then(d => {
    if (d) showToast('Asset label sent to BT printer', 'ok', 2000);
  });
}

export function deleteStagedDevice(id) {
  apiFetch(`/api/staging/device/${encodeURIComponent(String(id))}`, { method: 'DELETE' })
    .then(r => (r && r.ok) ? r.json() : null)
    .then(d => { if (d) H.renderSnapshot(d); });
}

export function clearStagedDevices() {
  openConfirmModal({
    title: 'CLEAR STAGING INVENTORY',
    message: 'Remove all staged devices from the current bench session?',
    confirmText: 'Clear All',
    danger: true,
    onConfirm: () => apiPost('/api/staging/clear', {}),
  });
}

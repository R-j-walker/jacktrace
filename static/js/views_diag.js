// Diagnostics (Ping/Trace/Speed/iperf3), Subnet Scanner, Security L2, VLAN/SNMP, Host Deep Dive & Wi-Fi Survey.

import {
  S,
  H,
  esc,
  hasChanged,
  sizeCanvasForDpr,
  setVerdictClass,
  apiFetch,
  apiPost,
  recordSpeedRunHistory,
  getScanPageSize,
  isWideAppMode,
  showToast,
  getChartTheme,
  WIFI_PALETTE,
  signalColor,
  signalQualityLabel,
} from './state.js?v=6.9';
import { openTouchKeyboard } from './keyboard.js?v=6.9';

export function resolvedGateway(s) {
  if (s && s.l3 && s.l3.gateway_ip && s.l3.gateway_ip !== '—') return s.l3.gateway_ip;
  if (s && s.switch && s.switch.mgmt_ip && s.switch.mgmt_ip !== '—') return s.switch.mgmt_ip;
  return '1.1.1.1';
}

export function getEffectivePingTarget() {
  if (S.selectedPingTarget === 'gw') return resolvedGateway(S.latestSnap);
  if (S.selectedPingTarget === 'custom' && S.customPingTarget) return S.customPingTarget;
  return S.selectedPingTarget || '1.1.1.1';
}

export function getEffectiveTraceTarget() {
  if (S.selectedTraceTarget === 'gw') return resolvedGateway(S.latestSnap);
  if (S.selectedTraceTarget === 'custom' && S.customTraceTarget) return S.customTraceTarget;
  return S.selectedTraceTarget || '1.1.1.1';
}

export function updateTargetChipUI(containerId, selectedKey, customVal) {
  const row = document.getElementById(containerId);
  if (!row) return;
  row.querySelectorAll('.target-chip').forEach(btn => {
    const key = btn.getAttribute('data-t');
    btn.classList.toggle('active', key === selectedKey);
    if (key === 'custom') {
      btn.textContent = customVal ? `⌨ ${customVal}` : '⌨ Custom';
    }
  });
}

export function renderPingCanvas(ping) {
  const canvas = document.getElementById('ping-canvas');
  if (!canvas) return;
  const cw = canvas.clientWidth || parseInt(canvas.getAttribute('width') || '0', 10);
  const ch = canvas.clientHeight || parseInt(canvas.getAttribute('height') || '0', 10);
  if (cw <= 0 || ch <= 0) return;
  const ct = getChartTheme();
  if (!hasChanged('canvas:ping-canvas', { w: cw, h: ch, sun: ct.isSun, pt: ct.isPentest, ping })) return;
  const { ctx, w, h } = sizeCanvasForDpr(canvas);
  ctx.clearRect(0, 0, w, h);

  const samples = (ping && ping.samples) || [];
  const padL = 42, padR = 14, padT = 14, padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const rtts = samples.filter(p => p.ok && p.rtt_ms !== null).map(p => p.rtt_ms);
  const maxRtt = rtts.length ? Math.max(5, Math.ceil(Math.max(...rtts) * 1.25)) : 20;

  ctx.strokeStyle = ct.grid;
  ctx.lineWidth = 1;
  ctx.font = '10px Consolas, monospace';
  ctx.fillStyle = ct.axis;
  [0, 0.5, 1].forEach(frac => {
    const y = padT + plotH * (1 - frac);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    const labelVal = (maxRtt * frac).toFixed(maxRtt >= 10 ? 0 : 1);
    ctx.fillText(`${labelVal}ms`, 4, y + 3);
  });

  if (!samples.length) {
    ctx.fillStyle = ct.muted;
    ctx.font = '12px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Select a target above and tap ▶ START PING for 1 Hz rolling sparkline', w / 2, h / 2);
    ctx.textAlign = 'left';
    return;
  }

  const maxSlots = Math.max(samples.length, 40);
  const stepX = plotW / Math.max(1, maxSlots - 1);
  const offsetSlots = maxSlots - samples.length;

  ctx.strokeStyle = ct.trace;
  ctx.lineWidth = 2;
  ctx.beginPath();
  let drawing = false;
  samples.forEach((pt, i) => {
    const x = padL + (offsetSlots + i) * stepX;
    if (!pt.ok || pt.rtt_ms === null) {
      drawing = false;
      return;
    }
    const y = padT + plotH - (Math.min(pt.rtt_ms, maxRtt) / maxRtt) * plotH;
    if (!drawing) {
      ctx.moveTo(x, y);
      drawing = true;
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.stroke();

  samples.forEach((pt, i) => {
    const x = padL + (offsetSlots + i) * stepX;
    if (!pt.ok || pt.rtt_ms === null) {
      ctx.strokeStyle = ct.bad;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
    } else {
      const y = padT + plotH - (Math.min(pt.rtt_ms, maxRtt) / maxRtt) * plotH;
      ctx.fillStyle = pt.rtt_ms > 50 ? ct.warn : ct.good;
      ctx.beginPath();
      ctx.arc(x, y, 2.7, 0, Math.PI * 2);
      ctx.fill();
    }
  });
}

function _formatEgressPillText(stateObj, mode, activeNic, wifiNic, snap) {
  if (stateObj && stateObj.egress_iface && stateObj.egress_iface !== '—') {
    const ipPart = stateObj.egress_ip && stateObj.egress_ip !== '—' ? ` (${stateObj.egress_ip})` : '';
    return `VIA ${stateObj.egress_iface}${ipPart}`;
  }
  if (mode === 'eth') {
    const ethIp = snap && snap.l3 && snap.l3.ipv4_address !== '—' ? ` (${snap.l3.ipv4_address})` : '';
    return `TARGET: ${activeNic}${ethIp}`;
  }
  if (mode === 'wifi') {
    const wIp = snap && snap.wifi_client && snap.wifi_client.ipv4 && snap.wifi_client.ipv4 !== '—'
      ? ` (${snap.wifi_client.ipv4})`
      : '';
    return `TARGET: ${wifiNic}${wIp}`;
  }
  return 'EGRESS: AUTO ROUTE';
}

export function renderDiagnosticsView(s) {
  const diag = s.diagnostics || {};
  const ping = diag.ping || {};
  const trace = diag.traceroute || {};
  const spd = diag.speedtest || {};
  const ipf = diag.iperf || {};
  const mtu = diag.mtu || {};
  const activeNic = (s.link && s.link.iface) || 'eth0';
  const wifiNic = (s.system && s.system.wifi_iface) || 'wlan0';
  const tab = S.diagTab || 'ping';

  if (tab === 'ping') {
    updateTargetChipUI('ping-target-chips', S.selectedPingTarget, S.customPingTarget);
    const btnEthPing = document.getElementById('btn-ping-eth');
    if (btnEthPing) btnEthPing.textContent = `ETH (${activeNic})`;
    const btnWifiPing = document.getElementById('btn-ping-wifi');
    if (btnWifiPing) btnWifiPing.textContent = `Wi-Fi (${wifiNic})`;
    document.querySelectorAll('#ping-iface-chips .target-chip').forEach(ch => {
      ch.classList.toggle('active', ch.dataset.s === S.pingIfaceMode);
    });
    const pingEgPill = document.getElementById('ping-egress-pill');
    if (pingEgPill) {
      pingEgPill.textContent = _formatEgressPillText(ping, S.pingIfaceMode, activeNic, wifiNic, s);
    }

    const effPingTarget = ping.running ? ping.target : getEffectivePingTarget();
    document.getElementById('ping-hdr-left').textContent = `PING SPARKLINE • TARGET: ${effPingTarget}`;
    document.getElementById('ping-hdr-right').textContent = ping.error
      ? `Error: ${ping.error}`
      : (ping.running
        ? `● LIVE (${ping.sent || 0} sent / ${ping.received || 0} recv)`
        : (ping.sent > 0 ? `Stopped (${ping.sent} sent)` : 'Idle'));
    const btnPing = document.getElementById('btn-ping-toggle');
    btnPing.textContent = ping.running ? '⏹ STOP PING' : '▶ START PING';
    btnPing.classList.toggle('running', Boolean(ping.running));

    document.getElementById('ping-stat-avg').textContent = ping.avg_ms !== null && ping.avg_ms !== undefined ? `${ping.avg_ms} ms` : '—';
    document.getElementById('ping-stat-minmax').textContent = (ping.min_ms !== null && ping.min_ms !== undefined)
      ? `${ping.min_ms} / ${ping.max_ms} ms`
      : '—';
    document.getElementById('ping-stat-jitter').textContent = ping.jitter_ms !== null && ping.jitter_ms !== undefined ? `${ping.jitter_ms} ms` : '—';
    const elLoss = document.getElementById('ping-stat-loss');
    const lossPct = ping.loss_percent ?? 0;
    elLoss.textContent = `${lossPct}%`;
    elLoss.className = 'pdf-stat-val ' + (lossPct > 5 ? 'v-bad' : (lossPct > 0 ? 'v-warn' : 'v-good'));
    renderPingCanvas(ping);
    return;
  }

  if (tab === 'trace') {
    updateTargetChipUI('trace-target-chips', S.selectedTraceTarget, S.customTraceTarget);
    const btnEthTrace = document.getElementById('btn-trace-eth');
    if (btnEthTrace) btnEthTrace.textContent = `ETH (${activeNic})`;
    const btnWifiTrace = document.getElementById('btn-trace-wifi');
    if (btnWifiTrace) btnWifiTrace.textContent = `Wi-Fi (${wifiNic})`;
    document.querySelectorAll('#trace-iface-chips .target-chip').forEach(ch => {
      ch.classList.toggle('active', ch.dataset.s === S.traceIfaceMode);
    });
    const mtr = diag.mtr || {};
    const mtrHops = mtr.hops || [];
    const showMtr = Boolean(mtr.running || mtr.discovering || (mtrHops.length && !(trace.running || (trace.hops && trace.hops.length && S.traceViewPref === 'trace'))));

    const traceEgPill = document.getElementById('trace-egress-pill');
    if (traceEgPill) {
      const egState = showMtr ? mtr : ((trace.running || (trace.hops && trace.hops.length) || trace.error) ? trace : mtu);
      traceEgPill.textContent = _formatEgressPillText(egState, S.traceIfaceMode, activeNic, wifiNic, s);
    }

    const effTraceTarget = getEffectiveTraceTarget();
    document.getElementById('mtu-target-lbl').textContent = showMtr && mtr.target !== '—'
      ? mtr.target
      : (mtu.target && mtu.target !== '—' ? mtu.target : effTraceTarget);
    const statEl = document.getElementById('mtu-status-txt');
    if (statEl) {
      if (mtr.running || mtr.discovering) {
        statEl.textContent = mtr.discovering ? `Discovering path to ${mtr.target}...` : `MTR live · Cycle #${mtr.cycles || 0} (${mtrHops.length} hops)`;
      } else if (mtu.running) {
        statEl.textContent = `Probing PMTU to ${mtu.target}...`;
      } else {
        statEl.textContent = mtu.status || 'Ready';
      }
    }

    const btnTrace = document.getElementById('btn-trace-run');
    btnTrace.textContent = trace.running ? 'TRACING...' : 'TRACEROUTE';
    btnTrace.classList.toggle('running', Boolean(trace.running));
    const btnMtr = document.getElementById('btn-mtr-toggle');
    if (btnMtr) {
      btnMtr.textContent = mtr.running ? `⏹ STOP MTR (${mtr.cycles || 0})` : '▶ LIVE MTR';
      btnMtr.classList.toggle('running', Boolean(mtr.running));
    }
    const btnMtu = document.getElementById('btn-mtu-run');
    btnMtu.textContent = mtu.running ? 'PROBING...' : 'CHECK MTU';

    const trTbl = document.getElementById('trace-table');
    const mtrTbl = document.getElementById('mtr-table');
    if (trTbl) trTbl.classList.toggle('hidden', showMtr);
    if (mtrTbl) mtrTbl.classList.toggle('hidden', !showMtr);

    if (showMtr) {
      const mBody = document.getElementById('mtr-tbody');
      if (mBody) {
        const mtrHtml = !mtrHops.length
          ? `<tr><td colspan="7" class="v-muted" style="text-align:center;padding:22px;">${esc(
              mtr.error ? `MTR Error: ${mtr.error}` : `Discovering hops to ${mtr.target || effTraceTarget}...`
            )}</td></tr>`
          : mtrHops.map(h => {
              const lossCls = h.loss_percent >= 20 ? 'v-bad' : (h.loss_percent > 0 ? 'v-warn' : 'v-good');
              const mm = (h.min_ms !== null && h.min_ms !== undefined) ? `${h.min_ms}/${h.max_ms}` : '—';
              return `<tr>
                <td class="v-muted" style="font-weight:800;">${h.hop}</td>
                <td class="${h.ip === '*' ? 'v-muted' : 'v-amber'}" style="font-weight:700;">${esc(h.ip)}</td>
                <td class="${lossCls}" style="font-weight:700;">${h.loss_percent}%</td>
                <td>${h.sent}</td>
                <td class="v-cyan">${h.avg_ms !== null && h.avg_ms !== undefined ? h.avg_ms + 'ms' : '—'}</td>
                <td class="v-muted">${esc(mm)}</td>
                <td>${h.jitter_ms !== null && h.jitter_ms !== undefined ? h.jitter_ms + 'ms' : '—'}</td>
              </tr>`;
            }).join('');
        if (hasChanged('mtr-tbody', mtrHtml)) mBody.innerHTML = mtrHtml;
      }
      return;
    }

    const hops = trace.hops || [];
    const tBody = document.getElementById('trace-tbody');
    const traceHtml = !hops.length
      ? `<tr><td colspan="5" style="text-align:center;color:#71717a;padding:24px;">${esc(
          trace.running
            ? `Running traceroute to ${effTraceTarget}...`
            : (trace.error ? `Error: ${trace.error}` : `Select target and tap TRACEROUTE, LIVE MTR, or CHECK MTU above.`)
        )}</td></tr>`
      : hops.map(h => `<tr>
        <td class="v-muted" style="font-weight:800;">${h.hop}</td>
        <td class="${h.loss ? 'v-muted' : 'v-amber'}" style="font-weight:700;">${esc(h.ip)}</td>
        <td>${esc(h.host)}</td>
        <td class="${h.loss ? 'v-warn' : 'v-good'}">${h.rtt_ms !== null && h.rtt_ms !== undefined ? h.rtt_ms + ' ms' : '*'}</td>
        <td>${h.loss ? '<span class="v-warn">Timeout *</span>' : '<span class="v-good">OK</span>'}</td>
      </tr>`).join('');
    if (hasChanged('trace-tbody', traceHtml)) tBody.innerHTML = traceHtml;
    return;
  }

  if (tab === 'speed') {
    const btnEthSpd = document.getElementById('btn-spd-eth');
    if (btnEthSpd) btnEthSpd.textContent = `ETH (${activeNic})`;
    const btnWifiSpd = document.getElementById('btn-spd-wifi');
    if (btnWifiSpd) btnWifiSpd.textContent = `Wi-Fi (${wifiNic})`;
    document.querySelectorAll('#speed-iface-chips .target-chip').forEach(ch => {
      ch.classList.toggle('active', ch.dataset.s === S.speedIfaceMode);
    });

    const egPill = document.getElementById('speed-egress-pill');
    if (egPill) {
      egPill.textContent = _formatEgressPillText(spd, S.speedIfaceMode, activeNic, wifiNic, s);
    }

    document.getElementById('speed-status-title').textContent = spd.running
      ? `Testing ${spd.egress_iface || 'WAN'}...`
      : (spd.status || 'Ready');
    const viaTxt = (spd.egress_iface && spd.egress_iface !== '—') ? `Via ${spd.egress_iface} (${spd.egress_ip || '—'})` : 'Auto Egress';
    document.getElementById('speed-status-sub').textContent = spd.completed_at
      ? `${spd.completed_at} · ${viaTxt}`
      : `Measures HTTP DL/UL + loaded latency · ${viaTxt}`;
    const btnSpd = document.getElementById('btn-speed-run');
    btnSpd.textContent = spd.running ? 'TESTING WAN...' : '▶ RUN SPEED TEST';
    btnSpd.classList.toggle('running', Boolean(spd.running));

    const dlVal = spd.download_mbps;
    const ulVal = spd.upload_mbps;
    document.getElementById('spd-dl').textContent = dlVal !== null && dlVal !== undefined ? `${dlVal} Mbps` : '—';
    document.getElementById('spd-ul').textContent = ulVal !== null && ulVal !== undefined ? `${ulVal} Mbps` : '—';
    const dlBar = document.getElementById('spd-dl-bar');
    const ulBar = document.getElementById('spd-ul-bar');
    if (dlBar) dlBar.style.width = `${dlVal ? Math.min(100, Math.max(3, Math.round((dlVal / 1000) * 100))) : 0}%`;
    if (ulBar) ulBar.style.width = `${ulVal ? Math.min(100, Math.max(3, Math.round((ulVal / 500) * 100))) : 0}%`;

    const unl = spd.unloaded_ms;
    const lod = spd.loaded_ms;
    const unlEl = document.getElementById('spd-lat-unloaded');
    const lodEl = document.getElementById('spd-lat-loaded');
    const unlBar = document.getElementById('spd-bar-unloaded');
    const lodBar = document.getElementById('spd-bar-loaded');
    if (unlEl) unlEl.textContent = unl !== null && unl !== undefined ? `${unl} ms` : '—';
    if (lodEl) {
      if (lod !== null && lod !== undefined) {
        const delta = unl !== null && unl !== undefined ? (lod - unl).toFixed(1) : null;
        lodEl.textContent = delta !== null ? `${lod} ms (+${delta} ms)` : `${lod} ms`;
      } else {
        lodEl.textContent = '—';
      }
    }
    if (unlBar) unlBar.style.width = `${unl ? Math.min(100, Math.max(4, Math.round((unl / 120) * 100))) : 0}%`;
    if (lodBar) lodBar.style.width = `${lod ? Math.min(100, Math.max(4, Math.round((lod / 120) * 100))) : 0}%`;

    document.getElementById('spd-lat').textContent = (unl !== null && unl !== undefined)
      ? `${unl} → ${lod ?? unl} ms`
      : '—';
    const bloatEl = document.getElementById('spd-bloat');
    const bGrade = spd.bufferbloat_grade || '—';
    bloatEl.textContent = bGrade !== '—' ? `GRADE ${bGrade}` : '—';
    setVerdictClass(bloatEl, ['A+', 'A'].includes(bGrade) ? 'PASS' : (bGrade === 'B' ? 'WARN' : (bGrade === '—' ? 'WAIT' : 'FAIL')));

    recordSpeedRunHistory(spd);
    const histEl = document.getElementById('spd-history-list');
    if (histEl) {
      const histHtml = S.speedRunHistory.length
        ? S.speedRunHistory.map((r, idx) => `<div class="spd-hist-row ${idx === 0 ? 'latest' : ''}">
            <span class="${String(r.iface).startsWith('wl') ? 'v-cyan' : 'v-amber'}">${esc(r.iface)} (${esc(r.time)})</span>
            <span>${esc(r.dl)}↓ / ${esc(r.ul)}↑</span>
            <span class="${['A+', 'A'].includes(r.grade) ? 'v-good' : 'v-warn'}">BB ${esc(r.grade)}</span>
          </div>`).join('')
        : '<div style="font-size:10px;color:#71717a;padding:6px 2px;">Run ETH and Wi-Fi speed tests to compare uplinks side by side.</div>';
      if (hasChanged('spd-history-list', histHtml)) histEl.innerHTML = histHtml;
    }
    return;
  }

  if (tab === 'iperf') {
    const savedTargets = ipf.saved_targets || ['192.168.0.1'];
    const discPeers = ipf.discovered_servers || [];
    const peerIps = discPeers.map(p => p.ip).filter(ip => ip && ip !== '—');
    const allTargets = [...savedTargets, ...peerIps];
    if (!S.selectedIperfTarget || !allTargets.includes(S.selectedIperfTarget)) {
      S.selectedIperfTarget = (ipf.target && ipf.target !== '—' && allTargets.includes(ipf.target))
        ? ipf.target
        : (peerIps[0] || savedTargets[0] || '192.168.0.1');
    }
    const mdnsCntEl = document.getElementById('iperf-mdns-count');
    if (mdnsCntEl) mdnsCntEl.textContent = String(discPeers.length);
    const mdnsChipsEl = document.getElementById('iperf-mdns-chips');
    if (mdnsChipsEl) {
      const mdnsHtml = discPeers.length
        ? discPeers.map(p => {
            const pPort = Number(p.port) || 5201;
            const active = (p.ip === S.selectedIperfTarget && pPort === (S.selectedIperfPort || 5201)) ? 'active' : '';
            const jtTag = p.is_jacktrace ? '⚡ ' : '📡 ';
            const portSuffix = pPort !== 5201 ? `:${pPort}` : '';
            const argVal = `${p.ip}|${pPort}`;
            return `<button class="target-chip vlan-chip-auto ${active}" data-action="selectIperfTarget" data-arg="${esc(argVal)}" title="${esc(p.host)}:${pPort} (${esc((p.txt || []).join(', '))})">${jtTag}${esc(p.name)} (${esc(p.ip)}${portSuffix})</button>`;
          }).join('')
        : '<span class="stat-micro">No mDNS _iperf3._tcp peers found yet — tap 📡 Discover or enable server on peer JackTrace</span>';
      if (hasChanged('iperf-mdns-chips', mdnsHtml)) mdnsChipsEl.innerHTML = mdnsHtml;
    }

    const chipsHtml = savedTargets.map(t => {
      const active = (t === S.selectedIperfTarget && (S.selectedIperfPort || 5201) === 5201) ? 'active' : '';
      const delBtn = savedTargets.length > 1
        ? `<span class="target-del" data-action="removeIperfTarget" data-arg="${esc(t)}" data-stop="1" title="Remove">×</span>`
        : '';
      return `<button class="target-chip ${active}" data-action="selectIperfTarget" data-arg="${esc(t)}">${esc(t)}${delBtn}</button>`;
    }).join('');
    if (hasChanged('iperf-target-chips', chipsHtml)) {
      document.getElementById('iperf-target-chips').innerHTML = chipsHtml;
    }

    document.querySelectorAll('#iperf-mode-chips .target-chip').forEach(ch => {
      ch.classList.toggle('active', ch.getAttribute('data-im') === (S.iperfMode || 'upload'));
    });
    document.querySelectorAll('#iperf-stream-chips .target-chip').forEach(ch => {
      ch.classList.toggle('active', Number(ch.getAttribute('data-is')) === Number(S.iperfStreams || 4));
      ch.disabled = (S.iperfMode === 'udp');
    });

    document.getElementById('ipf-target').textContent = (S.selectedIperfPort && S.selectedIperfPort !== 5201)
      ? `${S.selectedIperfTarget}:${S.selectedIperfPort}`
      : S.selectedIperfTarget;
    document.getElementById('ipf-tx').textContent = ipf.tx_mbps !== null && ipf.tx_mbps !== undefined ? `${ipf.tx_mbps} Mbps` : '—';
    document.getElementById('ipf-rx').textContent = ipf.rx_mbps !== null && ipf.rx_mbps !== undefined ? `${ipf.rx_mbps} Mbps` : '—';
    const udpRow = document.getElementById('ipf-udp-row');
    const udpVal = document.getElementById('ipf-udp-val');
    const showUdp = ipf.mode === 'udp' || ipf.jitter_ms !== null && ipf.jitter_ms !== undefined;
    if (udpRow) udpRow.classList.toggle('hidden', !showUdp);
    if (udpVal && showUdp) {
      udpVal.textContent = `${ipf.jitter_ms ?? '—'} ms · ${ipf.lost_percent ?? 0}% loss (${ipf.lost_packets ?? 0} pkts)`;
    }
    const retTxt = ipf.retransmits !== null && ipf.retransmits !== undefined ? `${ipf.retransmits} retr • ` : '';
    document.getElementById('ipf-status').textContent = ipf.error ? ipf.error : `${retTxt}${ipf.status || 'Ready'}`;
    const modeLabel = S.iperfMode === 'bidir' ? 'BIDIR' : (S.iperfMode === 'download' ? 'RX (-R)' : (S.iperfMode === 'udp' ? 'UDP' : `TX -P${S.iperfStreams || 4}`));
    const btnIpfCli = document.getElementById('btn-ipf-client');
    btnIpfCli.textContent = ipf.client_running ? '⏳ RUNNING iPERF3...' : `⚡ RUN 5s iPERF3 (${modeLabel})`;
    btnIpfCli.classList.toggle('running', Boolean(ipf.client_running));

    const bindIp = ipf.server_bind_ip && ipf.server_bind_ip !== '—' ? ipf.server_bind_ip : (s.l3 ? s.l3.ipv4_address : '—');
    const srvEl = document.getElementById('ipf-srv-status');
    srvEl.textContent = ipf.server_running ? 'LISTENING (:5201)' : 'Stopped';
    srvEl.className = 'v ' + (ipf.server_running ? 'v-good' : '');
    const mdnsEl = document.getElementById('ipf-srv-mdns');
    if (mdnsEl) {
      mdnsEl.textContent = ipf.mdns_advertising
        ? `● ${ipf.mdns_service_name || 'JackTrace'} (_iperf3._tcp)`
        : 'Inactive';
      mdnsEl.className = 'v ' + (ipf.mdns_advertising ? 'v-good' : 'v-cyan');
    }
    document.getElementById('ipf-srv-ip').textContent = bindIp || '—';
    document.getElementById('ipf-srv-cli').textContent = `iperf3 -c ${bindIp && bindIp !== '—' ? bindIp : '<pi-ip>'}`;
    const btnIpfSrv = document.getElementById('btn-ipf-srv');
    btnIpfSrv.textContent = ipf.server_running ? '⏹ STOP LOCAL SERVER' : '🖥 START LOCAL SERVER';
    btnIpfSrv.classList.toggle('running', Boolean(ipf.server_running));
    return;
  }

  if (tab === 'burnin') {
    renderBurnInPane(s.burnin || {}, s);
    return;
  }

  if (tab === 'dns') {
    renderDnsPane(diag.dns || {}, s);
  }
}

export function renderDnsPane(dns, snap) {
  const activeNic = (snap && snap.link && snap.link.iface) || 'eth0';
  const wifiNic = (snap && snap.system && snap.system.wifi_iface) || 'wlan0';
  document.querySelectorAll('#dns-type-chips .target-chip[data-dt]').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-dt') === (S.dnsRecordType || 'A'));
  });
  const qBtn = document.getElementById('btn-dns-query');
  if (qBtn) qBtn.textContent = `⌨ ${S.dnsQuery || 'google.com'}`;
  const rBtn = document.getElementById('btn-dns-resolver');
  if (rBtn) {
    rBtn.textContent = S.dnsCustomResolver ? `NS: ${S.dnsCustomResolver}` : 'Custom NS';
    rBtn.classList.toggle('active', Boolean(S.dnsCustomResolver));
  }
  const bEth = document.getElementById('btn-dns-eth');
  if (bEth) bEth.textContent = `ETH (${activeNic})`;
  const bWifi = document.getElementById('btn-dns-wifi');
  if (bWifi) bWifi.textContent = `Wi-Fi (${wifiNic})`;
  document.querySelectorAll('#dns-iface-chips .target-chip').forEach(ch => {
    ch.classList.toggle('active', ch.dataset.s === (S.dnsIfaceMode || 'auto'));
  });
  const runBtn = document.getElementById('btn-dns-run');
  if (runBtn) {
    runBtn.textContent = dns.running ? 'QUERYING...' : '▶ LOOKUP';
    runBtn.classList.toggle('running', Boolean(dns.running));
  }
  const bar = document.getElementById('dns-consistency-bar');
  if (bar) {
    const via = (dns.egress_iface && dns.egress_iface !== '—') ? `VIA ${dns.egress_iface} · ` : '';
    bar.textContent = `${via}${dns.summary || 'Ready'}`;
    bar.className = 'tile-stat ' + (dns.consistent === false ? 'v-bad' : 'v-cyan');
  }
  const tbody = document.getElementById('dns-tbody');
  if (!tbody) return;
  const rows = dns.results || [];
  const html = !rows.length
    ? `<tr><td colspan="5" class="v-muted" style="text-align:center;padding:24px;">${esc(
        dns.running ? `Querying ${S.dnsQuery} (${S.dnsRecordType})...` : 'Choose record type & query, then tap ▶ LOOKUP to compare resolvers.'
      )}</td></tr>`
    : rows.map(r => {
        const stCls = r.status === 'OK' ? 'v-good' : (r.status === 'EMPTY' ? 'v-warn' : 'v-bad');
        const rttTxt = r.rtt_ms !== null && r.rtt_ms !== undefined ? `${r.rtt_ms}ms` : '—';
        const ttlTxt = r.ttl !== null && r.ttl !== undefined ? ` / ${r.ttl}s` : '';
        const ansTxt = r.records && r.records.length ? r.records.slice(0, 3).join(', ') : (r.error || 'No records');
        return `<tr>
          <td style="font-weight:700;">${esc(r.label)}</td>
          <td class="mono v-cyan">${esc(r.resolver_ip)}</td>
          <td class="${stCls}" style="font-weight:700;">${esc(r.status)}</td>
          <td class="mono v-muted">${esc(rttTxt + ttlTxt)}</td>
          <td class="mono">${esc(ansTxt)}</td>
        </tr>`;
      }).join('');
  if (hasChanged('dns-tbody', html)) tbody.innerHTML = html;
}

function _fmtBurnInDur(sec) {
  const s = Math.max(0, Number(sec || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return h > 0 ? `${h}h ${m}m` : `${m}m ${r}s`;
}

export function renderBurnInCanvas(bi) {
  const canvas = document.getElementById('burnin-canvas');
  if (!canvas) return;
  const cw = canvas.clientWidth || parseInt(canvas.getAttribute('width') || '0', 10);
  const ch = canvas.clientHeight || parseInt(canvas.getAttribute('height') || '0', 10);
  if (cw <= 0 || ch <= 0) return;
  const ct = getChartTheme();
  if (!hasChanged('canvas:burnin-canvas', { w: cw, h: ch, sun: ct.isSun, pt: ct.isPentest, bi })) return;
  const { ctx, w, h } = sizeCanvasForDpr(canvas);
  ctx.clearRect(0, 0, w, h);

  const samples = (bi && bi.recent_samples) || [];
  const padL = 38, padR = 12, padT = 12, padB = 20;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const rtts = samples.filter(p => p.ping_ok && p.ping_ms !== null).map(p => p.ping_ms);
  const maxRtt = rtts.length ? Math.max(10, Math.ceil(Math.max(...rtts) * 1.25)) : 25;

  ctx.strokeStyle = ct.grid;
  ctx.lineWidth = 1;
  ctx.font = '9.5px Consolas, monospace';
  ctx.fillStyle = ct.axis;
  [0, 0.5, 1].forEach(frac => {
    const y = padT + plotH * (1 - frac);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(`${Math.round(maxRtt * frac)}ms`, 3, y + 3);
  });

  if (!samples.length) {
    ctx.fillStyle = ct.muted;
    ctx.font = '11px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Select duration (15m–24h) and tap ▶ START for continuous fault logging', w / 2, h / 2);
    ctx.textAlign = 'left';
    return;
  }

  const slots = Math.max(samples.length, 30);
  const stepX = plotW / Math.max(1, slots - 1);
  const offset = slots - samples.length;

  // Pass 1: Draw red vertical fault bars for link-down or ping-loss ticks (separate path so RTT polyline is never wiped)
  samples.forEach((pt, i) => {
    if (!pt.carrier_up || !pt.ping_ok || pt.ping_ms === null) {
      const x = padL + (offset + i) * stepX;
      ctx.strokeStyle = !pt.carrier_up ? ct.bad : 'rgba(220, 38, 38, 0.72)';
      ctx.lineWidth = !pt.carrier_up ? 2.2 : 1.4;
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
    }
  });

  // Pass 2: Draw continuous RTT trace across healthy segments
  const traceColor = ct.traceAlt;
  ctx.strokeStyle = traceColor;
  ctx.lineWidth = 1.8;
  ctx.beginPath();
  let drawing = false;
  samples.forEach((pt, i) => {
    const x = padL + (offset + i) * stepX;
    if (!pt.carrier_up || !pt.ping_ok || pt.ping_ms === null) {
      drawing = false;
      return;
    }
    const y = padT + plotH - (Math.min(pt.ping_ms, maxRtt) / maxRtt) * plotH;
    if (!drawing) {
      ctx.moveTo(x, y);
      drawing = true;
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.stroke();

  // Pass 3: Sample dots (ensures isolated points & spikes read clearly) + amber CRC delta markers
  samples.forEach((pt, i) => {
    const x = padL + (offset + i) * stepX;
    if (pt.carrier_up && pt.ping_ok && pt.ping_ms !== null) {
      const y = padT + plotH - (Math.min(pt.ping_ms, maxRtt) / maxRtt) * plotH;
      ctx.fillStyle = pt.ping_ms > 50 ? ct.warn : traceColor;
      ctx.beginPath();
      ctx.arc(x, y, 2.2, 0, Math.PI * 2);
      ctx.fill();
    }
    if (pt.crc_delta > 0) {
      ctx.fillStyle = ct.trace;
      ctx.beginPath();
      ctx.arc(x, padT + 6, 3.2, 0, Math.PI * 2);
      ctx.fill();
    }
  });
}

export function renderBurnInPane(bi, snap) {
  const elEl = document.getElementById('bi-stat-elapsed');
  if (!elEl) return;

  document.querySelectorAll('#burnin-dur-chips .target-chip[data-dur]').forEach(btn => {
    btn.classList.toggle('active', Number(btn.dataset.dur) === Number(S.burninDurationMin));
  });
  const tgtBtn = document.getElementById('btn-bi-target');
  if (tgtBtn) {
    const tLbl = S.burninTarget === 'custom' && S.customBurninTarget
      ? S.customBurninTarget
      : (bi.running && bi.target && bi.target !== '—' ? bi.target : resolvedGateway(snap));
    tgtBtn.textContent = `Target: ${tLbl}`;
  }

  const toggleBtn = document.getElementById('btn-bi-toggle');
  if (toggleBtn) {
    toggleBtn.textContent = bi.running ? '⏹ STOP' : '▶ START';
    toggleBtn.classList.toggle('running', Boolean(bi.running));
  }

  elEl.textContent = `${_fmtBurnInDur(bi.elapsed_s)} • ${bi.verdict || 'IDLE'}`;
  elEl.className = 'pdf-stat-val ' + (bi.verdict === 'FAIL' ? 'v-bad' : (bi.verdict === 'WARN' ? 'v-warn' : (bi.verdict === 'PASS' ? 'v-good' : 'v-cyan')));

  const flEl = document.getElementById('bi-stat-flaps');
  flEl.textContent = String(bi.link_flaps || 0);
  flEl.className = 'pdf-stat-val ' + ((bi.link_flaps || 0) > 0 ? 'v-bad' : 'v-good');

  const crcEl = document.getElementById('bi-stat-crc');
  crcEl.textContent = `+${bi.crc_delta_total || 0}`;
  crcEl.className = 'pdf-stat-val ' + ((bi.crc_delta_total || 0) > 0 ? 'v-warn' : 'v-good');

  const lossEl = document.getElementById('bi-stat-loss');
  const jitTxt = bi.jitter_ms !== null && bi.jitter_ms !== undefined ? `${bi.jitter_ms}ms` : '—';
  lossEl.textContent = `${bi.loss_percent ?? 0}% • ${jitTxt}`;
  lossEl.className = 'pdf-stat-val ' + ((bi.loss_percent || 0) >= 2 ? 'v-bad' : ((bi.loss_percent || 0) > 0 ? 'v-warn' : 'v-good'));

  document.getElementById('bi-hdr-left').textContent = bi.running
    ? `BURN-IN (${bi.duration_min}m • REM ${_fmtBurnInDur(bi.remaining_s)})`
    : 'BURN-IN RTT & FAULT TIMELINE';
  document.getElementById('bi-hdr-right').textContent = `${bi.samples_total || 0} samples`;

  const evs = (bi.events || []).slice().reverse();
  const histRuns = bi.history || [];
  const histBtn = document.getElementById('btn-bi-history');
  if (histBtn) {
    histBtn.textContent = S.burninShowHistory ? 'Events' : `History (${histRuns.length})`;
    histBtn.classList.toggle('active', Boolean(S.burninShowHistory));
  }
  const rightHdr = document.getElementById('bi-right-hdr');
  if (rightHdr) rightHdr.textContent = S.burninShowHistory ? 'PAST BURN-IN RUNS' : 'EVENT MARKERS & FAULTS';
  document.getElementById('bi-ev-count').textContent = S.burninShowHistory ? `${histRuns.length} saved runs` : `${evs.length} events`;

  const evListEl = document.getElementById('bi-event-list');
  const histListEl = document.getElementById('bi-history-list');
  if (evListEl) evListEl.classList.toggle('hidden', Boolean(S.burninShowHistory));
  if (histListEl) histListEl.classList.toggle('hidden', !S.burninShowHistory);

  if (evListEl && !S.burninShowHistory) {
    const evHtml = !evs.length
      ? '<div class="md-empty" style="padding:14px 6px;">No events logged yet. Start Burn-In or tap + Marker during a run.</div>'
      : evs.slice(0, 40).map(ev => {
          const sevCls = ev.severity === 'FAIL' ? 'sev-CRITICAL' : (ev.severity === 'WARN' ? 'sev-WARN' : 'sev-INFO');
          const shortTs = String(ev.ts || '').split(' ').pop();
          return `<div class="bi-ev-row">
            <span class="mono" style="color:#8b909a;flex-shrink:0;">${esc(shortTs)}</span>
            <span class="sev-badge ${sevCls}" style="flex-shrink:0;">${esc(ev.kind)}</span>
            <span class="bi-ev-det">${esc(ev.detail)}</span>
          </div>`;
        }).join('');
    if (hasChanged('bi-event-list', evHtml)) evListEl.innerHTML = evHtml;
  }

  if (histListEl && S.burninShowHistory) {
    const histHtml = !histRuns.length
      ? '<div class="md-empty" style="padding:14px 6px;">No saved Burn-In runs yet. Start and stop a run to archive its CSV.</div>'
      : histRuns.map(r => {
          const sevCls = r.verdict === 'FAIL' ? 'sev-CRITICAL' : (r.verdict === 'WARN' ? 'sev-WARN' : (r.verdict === 'PASS' ? 'sev-PASS' : 'sev-INFO'));
          const delBtn = r.verdict === 'RUNNING' ? '' : `<button class="mini-btn" data-action="deleteBurnInRun" data-arg="${esc(r.run_id)}" title="Delete Run">✕</button>`;
          return `<div class="bi-ev-row" style="justify-content:space-between;">
            <div style="min-width:0;display:flex;align-items:center;gap:6px;">
              <span class="sev-badge ${sevCls}" style="flex-shrink:0;">${esc(r.verdict)}</span>
              <span class="mono v-muted" style="font-size:10px;flex-shrink:0;">${esc(_fmtBurnInDur(r.elapsed_s))}</span>
              <span class="bi-ev-det" title="${esc(r.started_at)}">${esc(r.target)} · Flaps:${r.link_flaps} · CRC:${r.crc_delta_total} · Loss:${r.loss_percent}%</span>
            </div>
            <div style="display:flex;gap:4px;flex-shrink:0;">
              <a class="mini-btn kiosk-hide" href="/api/diag/burnin/runs/${encodeURIComponent(r.run_id)}.csv" style="text-decoration:none;">⬇</a>
              ${delBtn}
            </div>
          </div>`;
        }).join('');
    if (hasChanged('bi-history-list', histHtml)) histListEl.innerHTML = histHtml;
  }

  if (S.currentView === 'diag' && S.diagTab === 'burnin') {
    renderBurnInCanvas(bi);
  }
}

function _ipTuple(ip) {
  return String(ip || '').split('.').map(n => parseInt(n, 10) || 0);
}

function _filterSortScanHosts(hosts) {
  const roleF = S.scanRoleFilter || 'ALL';
  const q = (S.scanSearch || '').trim().toLowerCase();
  let out = hosts.filter(h => {
    const roleL = String(h.role || '').toLowerCase();
    if (roleF === 'GW' && !(roleL.includes('gateway') || roleL.includes('router'))) return false;
    if (roleF === 'SW' && !(roleL.includes('switch') || roleL.includes('ap'))) return false;
    if (roleF === 'END' && (roleL.includes('gateway') || roleL.includes('router') || roleL.includes('switch') || roleL.includes('ap'))) return false;
    if (q) {
      const hay = `${h.ip} ${h.hostname || ''} ${h.vendor || ''} ${h.role || ''} ${(h.open_ports || []).join(',')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const sortMode = S.scanSort || 'ip';
  out = out.slice().sort((a, b) => {
    if (sortMode === 'rtt') {
      return (a.rtt_ms ?? 99999) - (b.rtt_ms ?? 99999);
    }
    if (sortMode === 'name') {
      return String(a.hostname || a.ip).localeCompare(String(b.hostname || b.ip));
    }
    const ta = _ipTuple(a.ip);
    const tb = _ipTuple(b.ip);
    for (let i = 0; i < 4; i++) {
      if ((ta[i] || 0) !== (tb[i] || 0)) return (ta[i] || 0) - (tb[i] || 0);
    }
    return 0;
  });
  return out;
}

export function renderScanView(scan) {
  const pageSize = getScanPageSize();
  const allHosts = scan.hosts || [];
  if (S.selectedScanHostIp && !allHosts.some(h => h.ip === S.selectedScanHostIp)) {
    S.selectedScanHostIp = '';
    _populateHostDetailPane(null, '');
  }
  document.querySelectorAll('#scan-role-chips .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-sr') === (S.scanRoleFilter || 'ALL'));
  });
  const sortBtn = document.getElementById('btn-scan-sort');
  if (sortBtn) {
    const sLbl = S.scanSort === 'rtt' ? 'RTT' : (S.scanSort === 'name' ? 'Name' : 'IP');
    sortBtn.textContent = `Sort: ${sLbl}`;
  }
  const sBtn = document.getElementById('btn-scan-search');
  const sClr = document.getElementById('btn-scan-search-clr');
  if (sBtn) {
    sBtn.textContent = S.scanSearch ? `🔍 "${S.scanSearch}"` : '🔍 Search';
    sBtn.classList.toggle('active', Boolean(S.scanSearch));
  }
  if (sClr) sClr.classList.toggle('hidden', !S.scanSearch);

  const hosts = _filterSortScanHosts(allHosts);
  const total = hosts.length;
  const maxPage = Math.max(0, Math.ceil(total / pageSize) - 1);
  S.scanPage = Math.max(0, Math.min(S.scanPage, maxPage));

  const startIdx = S.scanPage * pageSize;
  const slice = hosts.slice(startIdx, startIdx + pageSize);

  document.getElementById('scan-hdr-left').textContent = total > 0
    ? `SHOWING ${startIdx + 1}–${startIdx + slice.length} OF ${total} DEVICES • SUBNET: ${scan.subnet}`
    : `${allHosts.length > 0 ? '0 MATCHED / ' + allHosts.length : '0'} DEVICES • SUBNET: ${scan.subnet}`;
  document.getElementById('scan-hdr-right').textContent = scan.scanning
    ? '⏳ Scanning...'
    : (scan.last_scan_at ? `Tap host: Ports & WoL • ${scan.duration_s}s` : 'Tap any host for Ports & WoL');

  document.getElementById('btn-scan-title').textContent = scan.scanning ? 'SWEEPING...' : 'SWEEP /24';
  document.getElementById('btn-scan-page-sub').textContent = total > 0
    ? `PG ${S.scanPage + 1}/${maxPage + 1}`
    : 'PG 1/1';

  const tbody = document.getElementById('scan-tbody');
  if (!slice.length) {
    if (hasChanged('scan-tbody', ['empty', Boolean(scan.scanning), S.scanRoleFilter, S.scanSearch, allHosts.length])) {
      const msg = scan.scanning
        ? 'Sweeping local /24 subnet via ARP, rDNS, NetBIOS & TCP probes...'
        : (allHosts.length ? 'No discovered hosts match current role/search filter.' : 'Tap SWEEP /24 above to discover active hosts on this subnet.');
      tbody.innerHTML = `<tr><td colspan="4" class="v-muted" style="text-align:center;padding:26px;">${esc(msg)}</td></tr>`;
    }
    return;
  }

  if (hasChanged('scan-tbody', { startIdx, pageSize, slice, sel: S.selectedScanHostIp })) {
    tbody.innerHTML = slice.map(h => {
      const pStr = h.open_ports && h.open_ports.length ? h.open_ports.slice(0, 4).join(',') + ' • ' : '';
      const isRogue = h.role.toLowerCase().includes('rogue');
      const selCls = (S.selectedScanHostIp && S.selectedScanHostIp === h.ip) ? 'row-selected' : '';
      return `<tr class="${selCls}" data-action="inspectScanHost" data-arg="${esc(h.ip)}" title="Tap for deep host inspection &amp; WoL">
        <td class="${isRogue ? 'scan-ip-rogue' : 'scan-ip-ok'}">${esc(h.ip)}</td>
        <td>${esc(h.hostname)}</td>
        <td class="v-muted">${esc(h.vendor)}</td>
        <td class="${isRogue ? 'scan-ip-rogue' : 'scan-role-ok'}">${esc(pStr + h.role)}</td>
      </tr>`;
    }).join('');
  }
}

export function renderServicesPane(svcState) {
  const tbody = document.getElementById('svc-tbody');
  if (!tbody) return;
  const st = svcState || {};
  const allSvcs = st.services || [];
  const cntAll = document.getElementById('svccnt-all');
  const cntIpf = document.getElementById('svccnt-iperf3');
  if (cntAll) cntAll.textContent = String(allSvcs.length);
  if (cntIpf) cntIpf.textContent = String(allSvcs.filter(x => x.category === 'iperf3').length);

  document.querySelectorAll('#svc-cat-chips .target-chip').forEach(ch => {
    ch.classList.toggle('active', ch.dataset.cat === S.serviceCatFilter);
  });

  const scanBtn = document.getElementById('btn-svc-scan');
  if (scanBtn) {
    scanBtn.textContent = st.scanning ? '⏳ SCANNING...' : '↻ SCAN SERVICES';
    scanBtn.classList.toggle('running', Boolean(st.scanning));
  }
  const metaEl = document.getElementById('svc-scan-meta');
  if (metaEl) {
    metaEl.textContent = st.scanning
      ? 'Browsing mDNS (5353) + SSDP (1900)...'
      : (st.last_scan_at ? `${allSvcs.length} found • ${st.duration_s || 0}s (${st.last_scan_at})` : 'Tap Scan Services');
  }

  const filtered = S.serviceCatFilter === 'all'
    ? allSvcs
    : allSvcs.filter(x => x.category === S.serviceCatFilter);

  if (!filtered.length) {
    const emptyMsg = st.scanning
      ? 'Querying mDNS (224.0.0.251:5353) and SSDP (239.255.255.250:1900)...'
      : (st.error ? `Error: ${st.error}` : 'No services in this category. Tap ↻ SCAN SERVICES above.');
    if (hasChanged('svc-tbody', ['empty', emptyMsg])) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:#71717a;padding:24px;">${esc(emptyMsg)}</td></tr>`;
    }
    return;
  }

  const catLabels = {
    iperf3: 'iPERF3',
    printer: 'PRINTER',
    camera: 'CAMERA',
    nas: 'NAS',
    cast: 'CAST/AV',
    network: 'NET',
    other: 'OTHER',
  };

  if (hasChanged('svc-tbody', filtered)) {
    tbody.innerHTML = filtered.map(sv => {
      const catTag = catLabels[sv.category] || 'SVC';
      const jtStar = sv.is_jacktrace ? '<span class="v-amber">★ </span>' : '';
      const ep = sv.port ? `${sv.ip}:${sv.port}` : sv.ip;
      const txtShort = (sv.txt && sv.txt.length) ? sv.txt.slice(0, 2).join(' · ') : sv.host;
      let actBtn = '';
      if (sv.category === 'iperf3' && sv.ip && sv.ip !== '—') {
        const ipArg = `${sv.ip}|${Number(sv.port) || 5201}`;
        actBtn = `<button class="mini-btn active" data-action="launchIperfFromService" data-arg="${esc(ipArg)}" title="Test throughput with this iPerf3 server">⚡ iPerf</button>`;
      } else if (sv.ip && sv.ip !== '—') {
        actBtn = `<button class="mini-btn" data-action="inspectScanHost" data-arg="${esc(sv.ip)}" title="Inspect host ports &amp; WoL">Inspect</button>`;
      }
      return `<tr>
        <td>
          <div class="svc-name">${jtStar}${esc(sv.name)}</div>
          <div class="svc-host mono">${esc(sv.host)}</div>
        </td>
        <td>
          <span class="svc-cat-badge cat-${esc(sv.category)}">${esc(catTag)}</span>
          <div class="svc-proto">${esc(sv.protocol)}</div>
        </td>
        <td class="mono v-cyan" style="font-weight:700;">${esc(ep)}</td>
        <td class="svc-txt">
          <div class="mono svc-type">${esc(sv.service_type)}</div>
          <div>${esc(txtShort)}</div>
        </td>
        <td style="text-align:right;">${actBtn}</td>
      </tr>`;
    }).join('');
  }
}

export function renderSecurityView(sec, scanCount) {
  const gBox = document.getElementById('sec-grade-box');
  gBox.classList.remove('warn', 'crit');
  if (sec.rogue_dhcp_detected || (sec.arp_conflicts && sec.arp_conflicts.length) ||
      (sec.forensics && (sec.forensics.storm_detected || sec.forensics.rogue_ra_detected))) {
    gBox.classList.add('crit');
  } else if (sec.score < 85) {
    gBox.classList.add('warn');
  }

  document.getElementById('sec-grade').textContent = sec.grade;
  document.getElementById('sec-score').textContent = `${sec.score} / 100 PTS`;
  document.getElementById('sec-summary').textContent = sec.summary;
  document.getElementById('btn-sec-probe-title').textContent = sec.probing
    ? 'LISTENING...'
    : 'PROBE DHCP';

  if (S.secTab === 'grade') {
    const mDiv = document.getElementById('sec-metrics');
    if (hasChanged('sec-metrics', sec.metrics || [])) {
      mDiv.innerHTML = (sec.metrics || []).map(m => {
        const pct = Math.round((m.score / Math.max(1, m.max_score)) * 100);
        const col = m.status === 'FAIL' ? '#ef4444' : (m.status === 'WARN' ? '#f59e0b' : '#22c55e');
        return `<div class="m-item">
          <div class="m-row"><span>${esc(m.name)}</span><span style="font-family:Consolas,monospace;font-weight:700;color:${col}">${m.score}/${m.max_score}</span></div>
          <div class="m-bar"><div class="m-fill" style="width:${pct}%;background:${col}"></div></div>
        </div>`;
      }).join('');
    }

    const fDiv = document.getElementById('sec-findings');
    if (hasChanged('sec-findings', sec.findings || [])) {
      fDiv.innerHTML = (sec.findings || []).map(f => `
        <div class="find-card ${esc(f.severity)}">
          <div class="find-t">[${esc(f.severity)}] ${esc(f.title)}</div>
          <div class="find-d">${esc(f.detail)}</div>
        </div>
      `).join('');
    }
    return;
  }

  if (S.secTab === 'forensics') {
    const f = sec.forensics || {};
    const stp = f.stp || {};
    document.getElementById('for-stp-proto').textContent = stp.detected
      ? `${stp.protocol} (${stp.bpdu_count || 0} BPDUs)`
      : 'No STP BPDU Heard';
    document.getElementById('for-stp-root').textContent = stp.detected
      ? `Pri ${stp.root_priority ?? '?'} • ${stp.root_mac}`
      : '—';
    document.getElementById('for-stp-cost').textContent = stp.detected
      ? `Cost ${stp.root_path_cost ?? 0} • Port ${stp.port_id}`
      : '—';

    document.getElementById('for-pps').textContent = `${f.bcast_pps ?? 0} bcast/s • ${f.mcast_pps ?? 0} mcast/s`;
    const strmEl = document.getElementById('for-storm');
    strmEl.textContent = f.storm_detected ? `ALERT: STORM (${f.bcast_pps} pps)` : 'Normal (<100 pps)';
    strmEl.className = 'v ' + (f.storm_detected ? 'v-bad' : 'v-good');

    const ras = f.ipv6_ra_senders || [];
    const raEl = document.getElementById('for-ra');
    if (f.rogue_ra_detected) {
      raEl.textContent = `🚨 ${ras.length} Senders (Rogue RA!)`;
      raEl.className = 'v v-bad';
    } else if (ras.length === 1) {
      raEl.textContent = `1 Router (${ras[0].src_mac})`;
      raEl.className = 'v v-good';
    } else {
      raEl.textContent = '0 RA Senders';
      raEl.className = 'v';
    }

    const exp = f.exposure || {};
    const expEl = document.getElementById('for-exposure');
    if (expEl) {
      const poisonCnt = (exp.llmnr_count || 0) + (exp.nbns_count || 0) + (exp.wpad_count || 0);
      const clrCnt = exp.cleartext_count || 0;
      if (clrCnt > 0) {
        expEl.textContent = `${clrCnt} Cleartext • ${poisonCnt} Poison`;
        expEl.className = 'v v-bad';
      } else if (poisonCnt > 0) {
        expEl.textContent = `${poisonCnt} Poison Talker(s)`;
        expEl.className = 'v v-warn';
      } else {
        expEl.textContent = 'Clean (0)';
        expEl.className = 'v v-good';
      }
    }

    const offers = sec.dhcp_offers || [];
    const dBody = document.getElementById('for-dhcp-tbody');
    const dhcpHtml = !offers.length
      ? '<tr><td colspan="5" style="text-align:center;color:#64748b;padding:18px;">Tap Refresh Probe to inspect DHCP Options (Subnet Mask, NTP, PXE/TFTP Opt 66/150, Boot 67, Opt 43, WPAD 252).</td></tr>'
      : offers.map(o => {
          const lease = o.lease_time_s ? `${Math.round(o.lease_time_s / 3600)}h` : '—';
          const wpadCls = (o.wpad_url && o.wpad_url !== '—') ? 'v-warn' : 'v-muted';
          return `<tr>
            <td style="font-weight:700;" class="${o.authorized ? 'v-good' : 'v-bad'}">${esc(o.server_ip)}</td>
            <td>${esc(o.subnet_mask || '—')} • ${esc(lease)}</td>
            <td>${esc(o.domain_name || '—')} • ${esc(o.ntp_server || '—')}</td>
            <td>${esc(o.tftp_server || '—')} / ${esc(o.boot_file || '—')}</td>
            <td class="${wpadCls}">${esc(o.vendor_opt43 || '—')} • ${esc(o.wpad_url || '—')}</td>
          </tr>`;
        }).join('');
    if (hasChanged('for-dhcp-tbody', dhcpHtml)) dBody.innerHTML = dhcpHtml;
  }
}

export function renderVlanProbePane(s) {
  const vp = s.vlan_probe || {};
  const vlanInfo = s.vlan || {};
  const obsSet = new Set();
  (Array.isArray(vlanInfo.tagged_vlans) ? vlanInfo.tagged_vlans : []).forEach(v => {
    const n = parseInt(v, 10);
    if (n >= 1 && n <= 4094) obsSet.add(n);
  });
  if (vlanInfo.voice_vlan) {
    const vn = parseInt(vlanInfo.voice_vlan, 10);
    if (vn >= 1 && vn <= 4094) obsSet.add(vn);
  }
  const observed = Array.from(obsSet).sort((a, b) => a - b);
  const presets = Array.isArray(vp.preset_vlans) ? vp.preset_vlans : [];

  const obsHtml = observed.map(v =>
    `<span class="target-chip vlan-chip-auto" title="Auto-detected on wire (probed automatically)">● ${v} <span class="vlan-tag-lbl">AUTO</span></span>`
  ).join('');
  const presetHtml = presets.map(v => {
    const vid = Number(v);
    return `<span class="target-chip">${vid}<span class="target-del" data-action="removeVlanPreset" data-arg="${vid}" data-arg-type="num" data-stop="1" title="Remove">×</span></span>`;
  }).join('');
  const chipEl = document.getElementById('vlan-preset-chips');
  if (chipEl) {
    const chipHtml = (obsHtml || presetHtml)
      ? (obsHtml + presetHtml)
      : '<span class="k" style="font-size:10px;">No VLANs queued — tap + VLAN</span>';
    if (hasChanged('vlan-preset-chips', chipHtml)) chipEl.innerHTML = chipHtml;
  }

  const btn = document.getElementById('btn-vlan-probe');
  btn.textContent = vp.running ? 'PROBING...' : 'PROBE TRUNK';
  btn.classList.toggle('running', Boolean(vp.running));
  document.getElementById('vlan-probe-ts').textContent = vp.running
    ? 'Testing tagged DHCP...'
    : (vp.last_run_at ? `Last Probe: ${vp.last_run_at}` : (vp.error || 'Ready'));

  const res = vp.results || [];
  const tbody = document.getElementById('vlan-probe-tbody');
  const vpHtml = !res.length
    ? `<tr><td colspan="5" style="text-align:center;color:#71717a;padding:24px;">${
        esc(vp.error || 'Tap PROBE TRUNK above to actively probe DHCP/connectivity across observed & preset VLAN IDs.')
      }</td></tr>`
    : res.map(e => {
        const col = e.status === 'LIVE_DHCP' ? 'v-good' : (e.status === 'TRAFFIC_ONLY' ? 'v-warn' : '');
        const srv = e.offered_ip && e.offered_ip !== '—' ? `${e.dhcp_server_ip} → ${e.offered_ip}` : e.dhcp_server_ip;
        const gw = e.router_ip && e.router_ip !== '—' ? `${e.router_ip} (${e.subnet_mask})` : '—';
        return `<tr>
          <td class="v-amber" style="font-weight:800;">VLAN ${e.vlan_id}</td>
          <td>${esc(e.source)}</td>
          <td class="${col}" style="font-weight:700">${esc(e.status)}</td>
          <td>${esc(srv)}</td>
          <td>${esc(gw)}</td>
        </tr>`;
      }).join('');
  if (hasChanged('vlan-probe-tbody', vpHtml)) tbody.innerHTML = vpHtml;
}

export function renderSnmpPane(s) {
  const sn = s.snmp || {};
  const autoIp = (s.switch && s.switch.mgmt_ip && s.switch.mgmt_ip !== '—') ? s.switch.mgmt_ip : '—';
  const tgtIp = S.customSnmpTarget || autoIp;
  document.getElementById('snmp-target-lbl').textContent = tgtIp;
  document.getElementById('btn-snmp-comm').textContent = sn.has_community ? '•••••• ⌨' : 'public ⌨';

  const ver = S.snmpVersion || sn.version || 'v2c';
  const bV2 = document.getElementById('btn-snmp-v2c');
  const bV3 = document.getElementById('btn-snmp-v3');
  if (bV2) bV2.classList.toggle('active', ver === 'v2c');
  if (bV3) bV3.classList.toggle('active', ver === 'v3');
  const v2Row = document.getElementById('snmp-v2-row');
  const v3Row = document.getElementById('snmp-v3-row');
  if (v2Row) v2Row.classList.toggle('hidden', ver === 'v3');
  if (v3Row) v3Row.classList.toggle('hidden', ver !== 'v3');

  const uName = S.snmpV3Username || sn.v3_username || '';
  const secLvl = S.snmpV3SecLevel || sn.v3_sec_level || 'authPriv';
  const authProto = S.snmpV3AuthProto || sn.v3_auth_proto || 'SHA';
  const hasAuthP = Boolean(S.snmpV3AuthPass || sn.has_auth_pass);
  const hasPrivP = Boolean(S.snmpV3PrivPass || sn.has_priv_pass);
  const bUser = document.getElementById('btn-snmp-v3-user');
  const bLvl = document.getElementById('btn-snmp-v3-lvl');
  const bAp = document.getElementById('btn-snmp-v3-ap');
  const bApw = document.getElementById('btn-snmp-v3-apass');
  const bPpw = document.getElementById('btn-snmp-v3-ppass');
  if (bUser) bUser.textContent = `User: ${uName || '—'} ⌨`;
  if (bLvl) bLvl.textContent = secLvl;
  if (bAp) {
    bAp.textContent = authProto;
    bAp.classList.toggle('hidden', secLvl === 'noAuthNoPriv');
  }
  if (bApw) {
    bApw.textContent = hasAuthP ? 'Auth ✓ ⌨' : 'Auth Pass ⌨';
    bApw.classList.toggle('active', hasAuthP);
    bApw.classList.toggle('hidden', secLvl === 'noAuthNoPriv');
  }
  if (bPpw) {
    bPpw.textContent = hasPrivP ? 'AES ✓ ⌨' : 'AES Pass ⌨';
    bPpw.classList.toggle('active', hasPrivP);
    bPpw.classList.toggle('hidden', secLvl !== 'authPriv');
  }

  const btn = document.getElementById('btn-snmp-query');
  btn.textContent = sn.running ? 'QUERYING...' : 'QUERY SNMP';
  btn.classList.toggle('running', Boolean(sn.running));

  document.getElementById('snmp-sysname').textContent = sn.sys_name || '—';
  document.getElementById('snmp-sysdescr').textContent = sn.sys_descr || '—';
  document.getElementById('snmp-uptime').textContent = sn.uptime_str || '—';
  const errEl = document.getElementById('snmp-err');
  const walkTag = sn.walk_method ? ` (${sn.walk_method})` : '';
  errEl.textContent = sn.error
    ? sn.error
    : (sn.last_run_at ? `Queried ${sn.target_ip} at ${sn.last_run_at}${walkTag}` : 'Manual-tap only (never auto-polls)');
  errEl.className = 'v ' + (sn.error ? 'v-warn' : '');

  const portLabel = sn.matched_if_name && sn.matched_if_name !== '—' && sn.matched_if_name !== sn.matched_port
    ? `${sn.matched_if_name} (${sn.matched_port})`
    : (sn.matched_port || '—');
  document.getElementById('snmp-port').textContent = portLabel;
  const aliasEl = document.getElementById('snmp-alias');
  if (aliasEl) aliasEl.textContent = sn.matched_if_alias || '—';
  const portCntEl = document.getElementById('snmp-port-counts');
  if (portCntEl) {
    const names = sn.if_names || [];
    portCntEl.textContent = sn.ports_total_count
      ? `${sn.ports_up_count || 0}/${sn.ports_total_count} UP (${names.length} ifName)`
      : (names.length ? `${names.length} ports (${names.slice(0, 4).join(', ')})` : '—');
  }
  const macsEl = document.getElementById('snmp-port-macs');
  if (macsEl) {
    const macs = sn.matched_port_macs || [];
    macsEl.textContent = macs.length ? `${macs.length}: ${macs.slice(0, 2).join(', ')}${macs.length > 2 ? '…' : ''}` : '—';
  }
  const ifNamesEl = document.getElementById('snmp-ifnames');
  if (ifNamesEl) {
    const names = sn.if_names || [];
    ifNamesEl.textContent = names.length ? `${names.length} ports (${names.slice(0, 4).join(', ')})` : '—';
  }
  const inS = sn.if_in_errors !== null && sn.if_in_errors !== undefined ? String(sn.if_in_errors) : '—';
  const outS = sn.if_out_errors !== null && sn.if_out_errors !== undefined ? String(sn.if_out_errors) : '—';
  document.getElementById('snmp-in-err').textContent = `${inS} / ${outS}`;
  document.getElementById('snmp-out-err').textContent = outS;
  document.getElementById('snmp-poe').textContent = sn.poe_draw_w !== null && sn.poe_draw_w !== undefined
    ? `${sn.poe_draw_w}W / ${sn.poe_budget_w || '?'}W`
    : '—';
}

// Diagnostics Actions
export function setDiagTab(tab) {
  S.diagTab = ['ping', 'trace', 'speed', 'iperf', 'burnin', 'dns', 'sla', 'voip'].includes(tab) ? tab : 'ping';
  ['ping', 'trace', 'speed', 'iperf', 'burnin', 'dns', 'sla', 'voip'].forEach(t => {
    const b = document.getElementById('dtab-' + t);
    const p = document.getElementById('diag-pane-' + t);
    if (b) b.classList.toggle('active', t === S.diagTab);
    if (p) p.classList.toggle('hidden', t !== S.diagTab);
  });
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
  if (S.diagTab === 'burnin' && S.latestSnap && S.latestSnap.burnin) {
    requestAnimationFrame(() => renderBurnInCanvas(S.latestSnap.burnin));
  }
}

export function toggleBurnInHistory() {
  S.burninShowHistory = !S.burninShowHistory;
  if (S.latestSnap) renderBurnInPane(S.latestSnap.burnin || {}, S.latestSnap);
}

export function deleteBurnInRun(runId) {
  if (!runId) return;
  apiFetch(`/api/diag/burnin/runs/${encodeURIComponent(runId)}`, { method: 'DELETE' })
    .then(r => (r && r.ok) ? r.json() : null)
    .then(d => { if (d) H.renderSnapshot(d); })
    .catch(() => {});
}

export function selectBurnInDuration(mins) {
  const n = parseInt(mins, 10);
  if (!Number.isNaN(n) && n >= 15 && n <= 1440) {
    S.burninDurationMin = n;
    if (S.latestSnap) renderBurnInPane(S.latestSnap.burnin || {}, S.latestSnap);
  }
}

export function openCustomBurnInTarget() {
  openTouchKeyboard({
    title: 'Burn-In Ping Target (blank = Gateway)',
    initialValue: S.customBurninTarget || '',
    mode: 'ip',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) {
        S.burninTarget = 'gw';
        S.customBurninTarget = '';
      } else {
        S.burninTarget = 'custom';
        S.customBurninTarget = cleaned;
      }
      if (S.latestSnap) renderBurnInPane(S.latestSnap.burnin || {}, S.latestSnap);
    }
  });
}

export function toggleBurnInNow() {
  const running = S.latestSnap && S.latestSnap.burnin && S.latestSnap.burnin.running;
  if (running) {
    apiPost('/api/diag/burnin/stop', {});
  } else {
    const tgt = S.burninTarget === 'custom' && S.customBurninTarget ? S.customBurninTarget : 'gw';
    apiPost('/api/diag/burnin/start', {
      duration_min: S.burninDurationMin || 60,
      target: tgt,
      interval_sec: 2.0,
    });
  }
}

export function addBurnInMarkerPrompt() {
  openTouchKeyboard({
    title: 'Add Timestamped Burn-In Event Marker',
    initialValue: '',
    mode: 'text',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) return;
      apiPost('/api/diag/burnin/marker', { label: cleaned }).then(r => {
        if (r) showToast(`Marker logged: ${cleaned}`, 'ok', 2000);
      });
    }
  });
}

export function discoverIperfPeersNow() {
  const btn = document.getElementById('btn-iperf-discover');
  if (btn) btn.textContent = '⏳ Scanning...';
  return apiPost('/api/diag/iperf/discover', {}).finally(() => {
    if (btn) btn.textContent = '📡 Discover';
  });
}

export function setScanTab(tab) {
  S.scanTab = tab === 'services' ? 'services' : 'hosts';
  ['hosts', 'services'].forEach(t => {
    const b = document.getElementById('scantab-' + t);
    const p = document.getElementById('scan-pane-' + t);
    if (b) b.classList.toggle('active', t === S.scanTab);
    if (p) p.classList.toggle('hidden', t !== S.scanTab);
  });
  const ha = document.getElementById('scan-hosts-acts');
  const sa = document.getElementById('scan-services-acts');
  if (ha) ha.classList.toggle('hidden', S.scanTab !== 'hosts');
  if (sa) sa.classList.toggle('hidden', S.scanTab !== 'services');
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
  if (S.scanTab === 'hosts' && S.latestSnap) {
    requestAnimationFrame(() => {
      if (S.currentView === 'scan' && S.scanTab === 'hosts' && S.latestSnap) {
        renderScanView(S.latestSnap.scan);
      }
    });
  }
}

export function setServiceCatFilter(cat) {
  S.serviceCatFilter = cat || 'all';
  if (S.latestSnap) renderServicesPane(S.latestSnap.services || {});
}

export function scanServicesNow() {
  return apiPost('/api/services/scan', {});
}

function _parseIperfTargetArg(arg) {
  const raw = String(arg || '').trim();
  if (raw.includes('|')) {
    const [ip, pStr] = raw.split('|', 2);
    const p = parseInt(pStr, 10);
    return { ip: ip.trim(), port: (!Number.isNaN(p) && p >= 1 && p <= 65535) ? p : 5201 };
  }
  return { ip: raw, port: 5201 };
}

export function launchIperfFromService(arg) {
  const { ip, port } = _parseIperfTargetArg(arg);
  if (!ip || ip === '—') return;
  S.selectedIperfTarget = ip;
  S.selectedIperfPort = port;
  H.nav('diag');
  setDiagTab('iperf');
  showToast(`iPerf3 target set to ${port !== 5201 ? `${ip}:${port}` : ip}`, 'ok', 2000);
}

export function selectPingIface(mode) {
  S.pingIfaceMode = ['auto', 'eth', 'wifi'].includes(mode) ? mode : 'auto';
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function selectPingTarget(key) {
  S.selectedPingTarget = key;
  updateTargetChipUI('ping-target-chips', S.selectedPingTarget, S.customPingTarget);
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function openCustomPingTarget() {
  openTouchKeyboard({
    title: 'Enter Ping Target IP / Hostname',
    initialValue: S.customPingTarget || '192.168.0.1',
    mode: 'ip',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) return;
      S.customPingTarget = cleaned;
      S.selectedPingTarget = 'custom';
      if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
    }
  });
}

export function togglePingMonitor() {
  const running = S.latestSnap && S.latestSnap.diagnostics && S.latestSnap.diagnostics.ping && S.latestSnap.diagnostics.ping.running;
  if (running) {
    apiPost('/api/diag/ping/stop', {});
  } else {
    apiPost('/api/diag/ping/start', {
      target: getEffectivePingTarget(),
      iface_mode: S.pingIfaceMode,
    });
  }
}

export function selectTraceIface(mode) {
  S.traceIfaceMode = ['auto', 'eth', 'wifi'].includes(mode) ? mode : 'auto';
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function selectTraceTarget(key) {
  S.selectedTraceTarget = key;
  updateTargetChipUI('trace-target-chips', S.selectedTraceTarget, S.customTraceTarget);
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function openCustomTraceTarget() {
  openTouchKeyboard({
    title: 'Enter Traceroute / MTU Target IP or Host',
    initialValue: S.customTraceTarget || '1.1.1.1',
    mode: 'ip',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) return;
      S.customTraceTarget = cleaned;
      S.selectedTraceTarget = 'custom';
      if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
    }
  });
}

export function runTracerouteNow() {
  S.traceViewPref = 'trace';
  apiPost('/api/diag/traceroute', {
    target: getEffectiveTraceTarget(),
    iface_mode: S.traceIfaceMode,
  });
}

export function toggleMtrMonitor() {
  const mtrRunning = S.latestSnap && S.latestSnap.diagnostics && S.latestSnap.diagnostics.mtr && S.latestSnap.diagnostics.mtr.running;
  if (mtrRunning) {
    apiPost('/api/diag/mtr/stop', {});
  } else {
    S.traceViewPref = 'mtr';
    apiPost('/api/diag/mtr/start', {
      target: getEffectiveTraceTarget(),
      iface_mode: S.traceIfaceMode,
    });
  }
}

export function selectDnsType(rtype) {
  S.dnsRecordType = ['A', 'AAAA', 'PTR', 'SRV', 'TXT'].includes(rtype) ? rtype : 'A';
  if (S.dnsRecordType === 'PTR' && S.dnsQuery === 'google.com') {
    S.dnsQuery = '1.1.1.1';
  } else if (S.dnsRecordType !== 'PTR' && S.dnsQuery === '1.1.1.1') {
    S.dnsQuery = 'google.com';
  }
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function selectDnsIface(mode) {
  S.dnsIfaceMode = ['auto', 'eth', 'wifi'].includes(mode) ? mode : 'auto';
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function openCustomDnsQuery() {
  openTouchKeyboard({
    title: `DNS Query (${S.dnsRecordType || 'A'})`,
    initialValue: S.dnsQuery || 'google.com',
    mode: 'text',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned) return;
      S.dnsQuery = cleaned;
      if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
    }
  });
}

export function openCustomDnsResolver() {
  openTouchKeyboard({
    title: 'Custom DNS Resolver IP (blank = none)',
    initialValue: S.dnsCustomResolver || '',
    mode: 'ip',
    onDone: (val) => {
      S.dnsCustomResolver = val.trim();
      if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
    }
  });
}

export function runDnsLookupNow() {
  apiPost('/api/diag/dns', {
    query: S.dnsQuery || 'google.com',
    record_type: S.dnsRecordType || 'A',
    iface_mode: S.dnsIfaceMode || 'auto',
    custom_resolver: S.dnsCustomResolver || '',
  });
}

export function runMtuNow() {
  apiPost('/api/diag/mtu', {
    target: getEffectiveTraceTarget(),
    iface_mode: S.traceIfaceMode,
  });
}

export function selectSpeedIface(mode) {
  S.speedIfaceMode = ['auto', 'eth', 'wifi'].includes(mode) ? mode : 'auto';
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function runSpeedTestNow() {
  apiPost('/api/diag/speedtest', { iface_mode: S.speedIfaceMode });
}

export function selectIperfTarget(arg) {
  const { ip, port } = _parseIperfTargetArg(arg);
  S.selectedIperfTarget = ip;
  S.selectedIperfPort = port;
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function selectIperfMode(mode) {
  S.iperfMode = ['upload', 'download', 'bidir', 'udp'].includes(mode) ? mode : 'upload';
  if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
}

export function selectIperfStreams(n) {
  const num = parseInt(n, 10);
  if ([1, 2, 4, 8].includes(num)) {
    S.iperfStreams = num;
    if (S.latestSnap) renderDiagnosticsView(S.latestSnap);
  }
}

export function openAddIperfTarget() {
  openTouchKeyboard({
    title: 'Add LAN iperf3 Server IP / Host',
    initialValue: '192.168.0.',
    mode: 'ip',
    onDone: (val) => {
      const cleaned = val.trim();
      if (!cleaned || !S.latestSnap) return;
      const cur = (S.latestSnap.diagnostics && S.latestSnap.diagnostics.iperf && S.latestSnap.diagnostics.iperf.saved_targets) || [];
      const nextList = cur.includes(cleaned) ? cur : [...cur, cleaned];
      S.selectedIperfTarget = cleaned;
      apiPost('/api/diag/iperf/targets', { targets: nextList });
    }
  });
}

export function removeIperfTarget(ip) {
  if (!S.latestSnap || !S.latestSnap.diagnostics || !S.latestSnap.diagnostics.iperf) return;
  const cur = S.latestSnap.diagnostics.iperf.saved_targets || [];
  const nextList = cur.filter(x => x !== ip);
  if (!nextList.length) return;
  if (S.selectedIperfTarget === ip) S.selectedIperfTarget = nextList[0];
  apiPost('/api/diag/iperf/targets', { targets: nextList });
}

export function runIperfClientNow() {
  apiPost('/api/diag/iperf/client', {
    target: S.selectedIperfTarget || '192.168.0.1',
    duration_sec: 5,
    port: S.selectedIperfPort || 5201,
    mode: S.iperfMode || 'upload',
    streams: S.iperfStreams || 4,
    udp_bitrate_mbps: S.iperfUdpBitrate || 100,
  });
}

export function toggleIperfServerNow() {
  const running = S.latestSnap && S.latestSnap.diagnostics && S.latestSnap.diagnostics.iperf && S.latestSnap.diagnostics.iperf.server_running;
  apiPost('/api/diag/iperf/server', { enable: !running });
}

export function startSubnetScan() {
  S.scanPage = 0;
  apiPost('/api/scan/start', {});
}

export function prevScanPage() {
  if (!S.latestSnap || !S.latestSnap.scan) return;
  const filtered = _filterSortScanHosts(S.latestSnap.scan.hosts || []);
  if (!filtered.length) return;
  const maxPage = Math.max(0, Math.ceil(filtered.length / getScanPageSize()) - 1);
  S.scanPage = (S.scanPage - 1) < 0 ? maxPage : (S.scanPage - 1);
  renderScanView(S.latestSnap.scan);
}

export function nextScanPage() {
  if (!S.latestSnap || !S.latestSnap.scan) return;
  const filtered = _filterSortScanHosts(S.latestSnap.scan.hosts || []);
  if (!filtered.length) return;
  const maxPage = Math.max(0, Math.ceil(filtered.length / getScanPageSize()) - 1);
  S.scanPage = (S.scanPage + 1) > maxPage ? 0 : (S.scanPage + 1);
  renderScanView(S.latestSnap.scan);
}

export function setScanRoleFilter(role) {
  S.scanRoleFilter = ['ALL', 'GW', 'SW', 'END'].includes(role) ? role : 'ALL';
  S.scanPage = 0;
  if (S.latestSnap && S.latestSnap.scan) renderScanView(S.latestSnap.scan);
}

export function cycleScanSort() {
  const order = ['ip', 'rtt', 'name'];
  const idx = order.indexOf(S.scanSort || 'ip');
  S.scanSort = order[(idx + 1) % order.length];
  S.scanPage = 0;
  if (S.latestSnap && S.latestSnap.scan) renderScanView(S.latestSnap.scan);
}

export function openScanSearch() {
  openTouchKeyboard({
    title: 'Filter Hosts (IP, Hostname, Vendor, Port)',
    initialValue: S.scanSearch || '',
    mode: 'text',
    onDone: (val) => {
      S.scanSearch = val.trim();
      S.scanPage = 0;
      if (S.latestSnap && S.latestSnap.scan) renderScanView(S.latestSnap.scan);
    }
  });
}

export function clearScanSearch() {
  S.scanSearch = '';
  S.scanPage = 0;
  if (S.latestSnap && S.latestSnap.scan) renderScanView(S.latestSnap.scan);
}

export function probeSecurity() {
  apiPost('/api/security/probe', {});
}

export function setSwTab(tab) {
  S.swTab = tab;
  ['panel', 'vlan', 'snmp'].forEach(t => {
    document.getElementById('swtab-' + t).classList.toggle('active', t === tab);
    document.getElementById('sw-pane-' + t).classList.toggle('hidden', t !== tab);
  });
  const panelCmds = document.getElementById('sw-panel-cmds');
  if (panelCmds) panelCmds.classList.toggle('hidden', tab !== 'panel');
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function setSecTab(tab) {
  S.secTab = ['grade', 'forensics', 'pcap'].includes(tab) ? tab : 'grade';
  ['grade', 'forensics', 'pcap'].forEach(t => {
    document.getElementById('sectab-' + t).classList.toggle('active', t === S.secTab);
    document.getElementById('sec-pane-' + t).classList.toggle('hidden', t !== S.secTab);
  });
  if (S.secTab === 'pcap') H.refreshNicsNow();
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function openAddVlanPreset() {
  openTouchKeyboard({
    title: 'Add 802.1Q VLAN ID (1–4094)',
    initialValue: '',
    mode: 'ip',
    onDone: (val) => {
      const vid = parseInt(val.trim(), 10);
      if (!vid || vid < 1 || vid > 4094 || !S.latestSnap) return;
      const vp = S.latestSnap.vlan_probe;
      const cur = (vp && Array.isArray(vp.preset_vlans)) ? vp.preset_vlans : [];
      const next = cur.includes(vid) ? cur : [...cur, vid];
      apiPost('/api/vlan/presets', { vlans: next });
    }
  });
}

export function removeVlanPreset(vid) {
  if (!S.latestSnap || !S.latestSnap.vlan_probe) return;
  const cur = Array.isArray(S.latestSnap.vlan_probe.preset_vlans) ? S.latestSnap.vlan_probe.preset_vlans : [];
  const next = cur.filter(x => x !== vid);
  apiPost('/api/vlan/presets', { vlans: next });
}

export function runVlanProbeNow() {
  apiPost('/api/vlan/probe', {});
}

export function editSnmpTarget() {
  const curIp = S.customSnmpTarget || (S.latestSnap && S.latestSnap.switch && S.latestSnap.switch.mgmt_ip !== '—' ? S.latestSnap.switch.mgmt_ip : '192.0.2.254');
  openTouchKeyboard({
    title: 'Switch SNMPv2c Target IP',
    initialValue: curIp,
    mode: 'ip',
    onDone: (val) => {
      S.customSnmpTarget = val.trim();
      if (S.latestSnap) renderSnmpPane(S.latestSnap);
    }
  });
}

export function setSnmpVersion(ver) {
  S.snmpVersion = ver === 'v3' ? 'v3' : 'v2c';
  if (S.latestSnap) renderSnmpPane(S.latestSnap);
}

export function editSnmpV3User() {
  openTouchKeyboard({
    title: 'SNMPv3 USM Username',
    initialValue: S.snmpV3Username || (S.latestSnap && S.latestSnap.snmp && S.latestSnap.snmp.v3_username) || '',
    mode: 'text',
    onDone: (val) => {
      S.snmpV3Username = val.trim();
      if (S.latestSnap) renderSnmpPane(S.latestSnap);
    }
  });
}

export function cycleSnmpV3SecLevel() {
  const order = ['authPriv', 'authNoPriv', 'noAuthNoPriv'];
  const cur = S.snmpV3SecLevel || 'authPriv';
  S.snmpV3SecLevel = order[(order.indexOf(cur) + 1) % order.length];
  if (S.latestSnap) renderSnmpPane(S.latestSnap);
}

export function cycleSnmpV3AuthProto() {
  const order = ['SHA', 'SHA256', 'MD5'];
  const cur = S.snmpV3AuthProto || 'SHA';
  S.snmpV3AuthProto = order[(order.indexOf(cur) + 1) % order.length];
  if (S.latestSnap) renderSnmpPane(S.latestSnap);
}

export function editSnmpV3AuthPass() {
  openTouchKeyboard({
    title: `SNMPv3 Auth Pass (${S.snmpV3AuthProto || 'SHA'})`,
    initialValue: '',
    secret: true,
    mode: 'text',
    onDone: (val) => {
      S.snmpV3AuthPass = val;
      if (S.latestSnap) renderSnmpPane(S.latestSnap);
    }
  });
}

export function editSnmpV3PrivPass() {
  openTouchKeyboard({
    title: 'SNMPv3 AES-128 Privacy Pass',
    initialValue: '',
    secret: true,
    mode: 'text',
    onDone: (val) => {
      S.snmpV3PrivPass = val;
      if (S.latestSnap) renderSnmpPane(S.latestSnap);
    }
  });
}

export function editSnmpCommunity() {
  openTouchKeyboard({
    title: 'SNMPv2c Read Community String',
    initialValue: '',
    secret: true,
    mode: 'text',
    onDone: (val) => {
      const cleaned = val.trim();
      const tgt = S.customSnmpTarget || (S.latestSnap && S.latestSnap.switch && S.latestSnap.switch.mgmt_ip !== '—' ? S.latestSnap.switch.mgmt_ip : '');
      const payload = { target_ip: tgt || null, version: 'v2c' };
      if (cleaned) payload.community = cleaned;
      apiPost('/api/snmp/query', payload);
    }
  });
}

export function querySnmpNow() {
  const sn = (S.latestSnap && S.latestSnap.snmp) || {};
  const tgt = S.customSnmpTarget || (S.latestSnap && S.latestSnap.switch && S.latestSnap.switch.mgmt_ip !== '—' ? S.latestSnap.switch.mgmt_ip : '');
  const payload = {
    target_ip: tgt || null,
    version: S.snmpVersion || sn.version || 'v2c',
    v3_username: S.snmpV3Username || sn.v3_username || '',
    v3_sec_level: S.snmpV3SecLevel || sn.v3_sec_level || 'authPriv',
    v3_auth_proto: S.snmpV3AuthProto || sn.v3_auth_proto || 'SHA',
    v3_priv_proto: 'AES',
  };
  if (S.snmpV3AuthPass) payload.v3_auth_pass = S.snmpV3AuthPass;
  if (S.snmpV3PrivPass) payload.v3_priv_pass = S.snmpV3PrivPass;
  apiPost('/api/snmp/query', payload);
  S.snmpV3AuthPass = '';
  S.snmpV3PrivPass = '';
}

function _populateHostDetailPane(res, loadingIp = '') {
  const emptyEl = document.getElementById('sd-empty');
  const contEl = document.getElementById('sd-content');
  if (!emptyEl || !contEl) return;
  if (!res && !loadingIp) {
    emptyEl.classList.remove('hidden');
    contEl.classList.add('hidden');
    return;
  }
  emptyEl.classList.add('hidden');
  contEl.classList.remove('hidden');
  if (!res) {
    document.getElementById('sd-title').textContent = `HOST • ${loadingIp}`;
    document.getElementById('sd-ip').textContent = loadingIp;
    document.getElementById('sd-host').textContent = 'Probing 17 TCP ports...';
    document.getElementById('sd-mac').textContent = '—';
    document.getElementById('sd-vendor').textContent = '—';
    document.getElementById('sd-role').textContent = 'Scanning...';
    document.getElementById('sd-ports').innerHTML = '';
    document.getElementById('sd-http').textContent = '—';
    document.getElementById('sd-mdns').textContent = '—';
    return;
  }
  const rttTxt = res.rtt_ms !== null && res.rtt_ms !== undefined ? ` (${res.rtt_ms}ms)` : '';
  document.getElementById('sd-title').textContent = `HOST • ${res.ip}`;
  document.getElementById('sd-ip').textContent = `${res.ip}${rttTxt}`;
  document.getElementById('sd-host').textContent = res.hostname || '—';
  document.getElementById('sd-mac').textContent = res.mac || '—';
  document.getElementById('sd-vendor').textContent = res.vendor || 'Unknown';
  document.getElementById('sd-role').textContent = res.role || 'Host';
  const svcs = res.port_services || [];
  document.getElementById('sd-ports').innerHTML = svcs.length
    ? svcs.map(p => `<span class="target-chip active">${esc(p)}</span>`).join('')
    : '<span class="k" style="font-size:10px;">No common TCP services open</span>';
  document.getElementById('sd-http').textContent = res.http_title || 'No HTTP title';
  document.getElementById('sd-mdns').textContent = (res.mdns_services && res.mdns_services.length)
    ? res.mdns_services.join(' • ')
    : 'None';
  const btnWol = document.getElementById('sd-btn-wol');
  if (btnWol) {
    btnWol.disabled = !(res.mac && res.mac !== '—');
    btnWol.textContent = '⚡ WoL';
  }
}

let _hostInspectSeq = 0;

export async function inspectScanHost(ip) {
  S.selectedScanHostIp = ip;
  if (S.latestSnap && S.latestSnap.scan) renderScanView(S.latestSnap.scan);

  // On wide App Mode (1080px+) in SCAN → Hosts, use the docked master-detail pane instead of a blocking modal
  if (isWideAppMode() && S.currentView === 'scan' && S.scanTab === 'hosts') {
    const seq = ++_hostInspectSeq;
    S.activeHostInspect = null;
    _populateHostDetailPane(null, ip);
    const res = await apiPost('/api/host/inspect', { ip });
    if (!res || seq !== _hostInspectSeq) return;
    S.activeHostInspect = res;
    _populateHostDetailPane(res);
    return;
  }
  return openHostModal(ip);
}

export async function openHostModal(ip) {
  const seq = ++_hostInspectSeq;
  S.activeHostInspect = null;
  document.getElementById('host-modal').classList.remove('hidden');
  document.getElementById('hm-title').textContent = `🔍 HOST DEEP DIVE • ${ip}`;
  document.getElementById('hm-host').textContent = 'Scanning ports...';
  document.getElementById('hm-mac').textContent = '—';
  document.getElementById('hm-vendor').textContent = '—';
  document.getElementById('hm-role').textContent = 'Probing 17 TCP ports...';
  document.getElementById('hm-ports').innerHTML = '';
  document.getElementById('hm-http').textContent = '—';
  document.getElementById('hm-mdns').textContent = '—';

  const res = await apiPost('/api/host/inspect', { ip });
  if (!res || seq !== _hostInspectSeq) return;
  S.activeHostInspect = res;
  _populateHostDetailPane(res);
  document.getElementById('hm-title').textContent = `🔍 HOST DEEP DIVE • ${res.ip}`;
  document.getElementById('hm-host').textContent = res.hostname || '—';
  document.getElementById('hm-mac').textContent = res.mac || '—';
  document.getElementById('hm-vendor').textContent = res.vendor || 'Unknown';
  const rttTxt = res.rtt_ms !== null && res.rtt_ms !== undefined ? ` (${res.rtt_ms}ms)` : '';
  document.getElementById('hm-role').textContent = `${res.role || 'Host'}${rttTxt}`;

  const svcs = res.port_services || [];
  document.getElementById('hm-ports').innerHTML = svcs.length
    ? svcs.map(p => `<span class="target-chip active">${esc(p)}</span>`).join('')
    : '<span class="k" style="font-size:11px;">No common TCP services open</span>';
  document.getElementById('hm-http').textContent = res.http_title || 'No HTTP title';
  document.getElementById('hm-mdns').textContent = (res.mdns_services && res.mdns_services.length)
    ? res.mdns_services.join(' • ')
    : 'None';

  const btnWol = document.getElementById('hm-btn-wol');
  const hasMac = Boolean(res.mac && res.mac !== '—');
  btnWol.disabled = !hasMac;
  btnWol.textContent = '⚡ Wake-on-LAN';
}

export function closeHostModal() {
  document.getElementById('host-modal').classList.add('hidden');
}

export function rescanHostModal() {
  if (S.activeHostInspect && S.activeHostInspect.ip) inspectScanHost(S.activeHostInspect.ip);
}

export async function sendHostWol() {
  if (!S.activeHostInspect || !S.activeHostInspect.mac || S.activeHostInspect.mac === '—') return;
  const res = await apiPost('/api/host/wol', { ip: S.activeHostInspect.ip, mac: S.activeHostInspect.mac });
  const btn = document.getElementById('hm-btn-wol');
  if (btn) btn.textContent = (res && res.ok) ? '✓ Magic Pkt Sent!' : 'WoL Failed';
  const sdBtn = document.getElementById('sd-btn-wol');
  if (sdBtn) sdBtn.textContent = (res && res.ok) ? '✓ Sent!' : 'Failed';
}

export function pingHostFromModal() {
  if (!S.activeHostInspect || !S.activeHostInspect.ip) return;
  const ip = S.activeHostInspect.ip;
  closeHostModal();
  S.customPingTarget = ip;
  S.selectedPingTarget = 'custom';
  H.nav('diag');
  setDiagTab('ping');
  apiPost('/api/diag/ping/start', { target: ip, iface_mode: S.pingIfaceMode });
}

export function traceHostFromModal() {
  if (!S.activeHostInspect || !S.activeHostInspect.ip) return;
  const ip = S.activeHostInspect.ip;
  closeHostModal();
  S.customTraceTarget = ip;
  S.selectedTraceTarget = 'custom';
  H.nav('diag');
  setDiagTab('trace');
  apiPost('/api/diag/traceroute', { target: ip, iface_mode: S.traceIfaceMode });
}

// Wi-Fi Survey, Channel Graph & Walk
export function setWifiTab(tab) {
  S.wifiTab = tab;
  ['list', 'graph', 'walk'].forEach(t => {
    document.getElementById('wtab-' + t).classList.toggle('active', t === tab);
    document.getElementById('wifi-pane-' + t).classList.toggle('hidden', t !== tab);
  });
  if (S.latestSnap) H.renderActiveView(S.latestSnap);
}

export function setWifiBandFilter(band) {
  S.wifiBandFilter = band;
  document.querySelectorAll('#wifi-band-chips .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-b') === band);
  });
  if (S.latestSnap && S.latestSnap.wifi) renderWifiView(S.latestSnap.wifi);
}

export function setWifiGraphBand(band) {
  S.wifiGraphBand = band;
  document.querySelectorAll('#wifi-graph-band-chips .target-chip').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-gb') === band);
  });
  if (S.latestSnap && S.latestSnap.wifi) renderWifiChanCanvas(S.latestSnap.wifi);
}

export function scanWifiNow() {
  apiPost('/api/wifi/scan', {});
}

export function walkWifiAp(bssid) {
  if (!bssid || bssid === '—') return;
  S.selectedWalkBssid = bssid;
  setWifiTab('walk');
  apiPost('/api/wifi/walk/start', { bssid });
}

export function walkConnectedWifi() {
  if (!S.latestSnap || !S.latestSnap.wifi) return;
  const wf = S.latestSnap.wifi;
  const target = (wf.connected_bssid && wf.connected_bssid !== '—')
    ? wf.connected_bssid
    : (wf.networks && wf.networks.length ? wf.networks[0].bssid : '');
  if (target) walkWifiAp(target);
}

export function startRoamWalk() {
  setWifiTab('walk');
  apiPost('/api/wifi/walk/start', { bssid: '', mode: 'roam' });
}

export function toggleWifiWalk() {
  const wf = (S.latestSnap && S.latestSnap.wifi) || {};
  const walk = wf.walk || {};
  if (walk.running) {
    apiPost('/api/wifi/walk/stop', {});
    return;
  }
  if (walk.mode === 'roam') {
    apiPost('/api/wifi/walk/start', { bssid: '', mode: 'roam' });
    return;
  }
  const bssid = S.selectedWalkBssid || (walk.bssid && walk.bssid !== '—' ? walk.bssid : '') ||
    (wf.connected_bssid && wf.connected_bssid !== '—' ? wf.connected_bssid : '') ||
    (wf.networks && wf.networks.length ? wf.networks[0].bssid : '');
  if (bssid) apiPost('/api/wifi/walk/start', { bssid, mode: 'bssid' });
}

export function joinSurveyWifiIdx(idx) {
  const n = S.wifiSurveyRows[idx];
  if (!n || !n.ssid || n.ssid === '<Hidden>') return;
  const saved = ((S.latestSnap && S.latestSnap.wifi_client && S.latestSnap.wifi_client.saved_profiles) || [])
    .find(p => p.ssid === n.ssid);
  H.promptJoinSsid(n.ssid, n.security, Boolean(saved), saved ? saved.name : '');
}

export function openWifiSearch() {
  openTouchKeyboard({
    title: 'Filter Wi-Fi (SSID, BSSID, Vendor, Ch)',
    initialValue: S.wifiSearch || '',
    mode: 'text',
    onDone: (val) => {
      S.wifiSearch = val.trim();
      if (S.latestSnap && S.latestSnap.wifi) renderWifiView(S.latestSnap.wifi);
    }
  });
}

export function clearWifiSearch() {
  S.wifiSearch = '';
  if (S.latestSnap && S.latestSnap.wifi) renderWifiView(S.latestSnap.wifi);
}

export function cycleWifiSort() {
  const order = ['rssi', 'ch', 'ssid'];
  const idx = order.indexOf(S.wifiSort || 'rssi');
  S.wifiSort = order[(idx + 1) % order.length];
  if (S.latestSnap && S.latestSnap.wifi) renderWifiView(S.latestSnap.wifi);
}

export function renderWifiView(wf) {
  const nets = wf.networks || [];
  const apWarn = document.getElementById('wifi-ap-warn');
  apWarn.classList.toggle('hidden', !wf.ap_mode_blocked);
  if (wf.ap_mode_blocked && wf.error) {
    document.getElementById('wifi-ap-warn-sub').textContent = wf.error;
  }

  document.getElementById('wcnt-all').textContent = wf.total_count ?? nets.length;
  document.getElementById('wcnt-24').textContent = wf.count_24g ?? 0;
  document.getElementById('wcnt-5').textContent = wf.count_5g ?? 0;
  const cnt6 = wf.count_6g ?? nets.filter(n => n.band === '6 GHz').length;
  const wcnt6El = document.getElementById('wcnt-6');
  if (wcnt6El) wcnt6El.textContent = cnt6;
  const show6 = cnt6 > 0 || S.wifiBandFilter === '6 GHz' || S.wifiGraphBand === '6 GHz';
  const btnBand6 = document.getElementById('btn-wband-6g');
  if (btnBand6) btnBand6.classList.toggle('hidden', !show6);
  const btnGraph6 = document.getElementById('btn-wgraph-6g');
  if (btnGraph6) btnGraph6.classList.toggle('hidden', !show6);

  const wSortBtn = document.getElementById('btn-wifi-sort');
  if (wSortBtn) {
    const sl = S.wifiSort === 'ch' ? 'Ch' : (S.wifiSort === 'ssid' ? 'SSID' : 'RSSI');
    wSortBtn.textContent = `Sort: ${sl}`;
  }
  const wSearchBtn = document.getElementById('btn-wifi-search');
  const wClrBtn = document.getElementById('btn-wifi-search-clr');
  if (wSearchBtn) {
    wSearchBtn.textContent = S.wifiSearch ? `🔍 ${S.wifiSearch}` : '🔍';
    wSearchBtn.classList.toggle('active', Boolean(S.wifiSearch));
  }
  if (wClrBtn) wClrBtn.classList.toggle('hidden', !S.wifiSearch);

  const bestChTxt = wf.best_24g_channel ? `Best 2.4G: Ch ${wf.best_24g_channel}` : 'Best 2.4G: Ch —';
  document.getElementById('wifi-best-ch').textContent = bestChTxt;
  document.getElementById('wifi-graph-best-ch').textContent = bestChTxt;

  const btnScan = document.getElementById('btn-wifi-scan');
  btnScan.textContent = wf.scanning ? 'SCANNING...' : 'SCAN WI-FI';
  btnScan.classList.toggle('running', Boolean(wf.scanning));
  const btnRescan = document.getElementById('btn-wifi-rescan');
  btnRescan.textContent = wf.scanning ? 'SCANNING...' : 'RE-SCAN';
  btnRescan.classList.toggle('running', Boolean(wf.scanning));

  const qW = (S.wifiSearch || '').trim().toLowerCase();
  let filtered = S.wifiBandFilter === 'ALL'
    ? nets
    : nets.filter(n => n.band === S.wifiBandFilter);
  if (qW) {
    filtered = filtered.filter(n => `${n.ssid} ${n.bssid} ${n.vendor} ch ${n.channel}`.toLowerCase().includes(qW));
  }
  filtered = filtered.slice().sort((a, b) => {
    if (S.wifiSort === 'ch') return (a.channel || 0) - (b.channel || 0);
    if (S.wifiSort === 'ssid') return String(a.ssid || '').localeCompare(String(b.ssid || ''));
    return (b.signal_dbm ?? -100) - (a.signal_dbm ?? -100);
  });
  S.wifiSurveyRows = filtered;

  const isSunRow = document.body.classList.contains('sunlight-mode');
  const tbody = document.getElementById('wifi-tbody');
  if (!filtered.length) {
    const wifiIfLbl = wf.iface || 'wlan0';
    const msg = wf.scanning
      ? `Scanning RF channels via ${wifiIfLbl}...`
      : (wf.error || (qW ? 'No Wi-Fi networks match filter.' : 'No networks in this filter. Tap SCAN WI-FI above.'));
    if (hasChanged('wifi-tbody', ['empty', msg])) {
      tbody.innerHTML = `<tr><td colspan="5" class="v-muted" style="text-align:center;padding:24px;">${esc(msg)}</td></tr>`;
    }
  } else if (hasChanged('wifi-tbody', { sun: isSunRow, filtered })) {
    tbody.innerHTML = filtered.map((n, idx) => {
      const col = signalColor(n.signal_dbm);
      const assocDot = n.associated ? `<span class="v-good">● </span>` : '';
      const bndShort = n.band === '2.4 GHz' ? '2.4G' : (n.band === '5 GHz' ? '5G' : (n.band === '6 GHz' ? '6G' : n.band));
      const joinBtn = (!n.associated && n.ssid && n.ssid !== '<Hidden>')
        ? `<button class="mini-btn" style="padding:1px 5px;font-size:9px;margin-left:5px;" data-action="joinSurveyWifiIdx" data-arg="${idx}" data-arg-type="num" data-stop="1">Join</button>`
        : '';
      const utilParts = [];
      let utilCls = '';
      if (n.channel_util_pct !== null && n.channel_util_pct !== undefined) {
        utilParts.push(`Util ${n.channel_util_pct}%`);
        if (n.channel_util_pct >= 75) utilCls = 'high';
        else if (n.channel_util_pct >= 50) utilCls = 'warn';
      }
      if (n.station_count !== null && n.station_count !== undefined) {
        utilParts.push(`${n.station_count} sta`);
      }
      const utilHtml = utilParts.length
        ? `<div class="wifi-util-line ${utilCls}">${esc(utilParts.join(' · '))}</div>`
        : '';
      const rcaps = Array.isArray(n.roam_caps) ? n.roam_caps : [];
      const rcapHtml = rcaps.length
        ? `<span class="wifi-roam-badges">${rcaps.map(c => `<span class="wifi-roam-pill">${esc(c)}</span>`).join('')}</span>`
        : '';
      return `<tr data-action="walkWifiAp" data-arg="${esc(n.bssid)}" title="Tap to track live dBm in Walk Meter">
        <td>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
            <span class="wifi-ssid-txt ${n.associated ? 'assoc' : ''}">${assocDot}${esc(n.ssid)}</span>${joinBtn}
          </div>
          <div class="wifi-sub-txt">${esc(n.bssid)} • ${esc(bndShort)}</div>
        </td>
        <td class="v-amber" style="font-weight:700;">Ch ${n.channel} <span class="v-muted" style="font-weight:400;">(${n.width_mhz}MHz)</span>${utilHtml}</td>
        <td>
          <div class="wifi-sec-txt">${esc(n.security)}${rcapHtml}</div>
          <div class="wifi-sub-txt">${esc(n.wifi_gen)}</div>
        </td>
        <td class="v-muted">${esc(n.vendor)}</td>
        <td>
          <div class="sig-wrap">
            <span style="font-weight:800;color:${col};min-width:46px;">${n.signal_dbm} dBm</span>
            <div class="sig-bar-track"><div class="sig-bar-fill" style="width:${n.quality_pct}%;background:${col};"></div></div>
          </div>
        </td>
      </tr>`;
    }).join('');
  }

  const walk = wf.walk || {};
  const walkBssid = walk.bssid && walk.bssid !== '—' ? walk.bssid : (wf.connected_bssid || '—');
  const walkSsid = walk.ssid && walk.ssid !== '—' ? walk.ssid : (wf.connected_ssid || 'No AP Selected');
  document.getElementById('walk-ap-title').textContent = `Tracking: ${walkSsid} (${walkBssid})`;
  document.getElementById('walk-ap-sub').textContent = walk.channel
    ? `${walk.band} • Channel ${walk.channel} (${walk.freq_mhz || '?'} MHz) • Tap STOP to freeze`
    : 'Tap any AP row in Networks or click Track Connected';

  const btnWalk = document.getElementById('btn-walk-toggle');
  btnWalk.textContent = walk.running ? '⏹ STOP WALK' : '▶ START WALK';
  btnWalk.classList.toggle('running', Boolean(walk.running));

  const curEl = document.getElementById('walk-stat-cur');
  if (walk.current_dbm !== null && walk.current_dbm !== undefined) {
    curEl.textContent = `${walk.current_dbm} dBm • ${signalQualityLabel(walk.current_dbm)}`;
    curEl.style.color = signalColor(walk.current_dbm);
  } else {
    curEl.textContent = '—';
    curEl.style.color = '';
  }
  document.getElementById('walk-stat-minmax').textContent = (walk.min_dbm !== null && walk.min_dbm !== undefined)
    ? `${walk.min_dbm} / ${walk.max_dbm} dBm`
    : '—';
  document.getElementById('walk-stat-avg').textContent = (walk.avg_dbm !== null && walk.avg_dbm !== undefined)
    ? `${walk.avg_dbm} dBm`
    : '—';
  document.getElementById('walk-stat-rate').textContent = (walk.rx_mbps || walk.tx_mbps)
    ? `${walk.rx_mbps || '?'} / ${walk.tx_mbps || '?'} M`
    : '—';

  const roamEvents = Array.isArray(walk.roam_events) ? walk.roam_events : [];
  const roamCard = document.getElementById('walk-roam-card');
  if (roamCard) {
    const showRoam = walk.mode === 'roam' || roamEvents.length > 0;
    roamCard.classList.toggle('hidden', !showRoam);
    const rcEl = document.getElementById('walk-roam-count');
    if (rcEl) rcEl.textContent = `${walk.roam_count || roamEvents.length} roam${(walk.roam_count || roamEvents.length) === 1 ? '' : 's'}`;
    const rlEl = document.getElementById('walk-roam-list');
    if (rlEl && showRoam) {
      const rlHtml = roamEvents.length
        ? roamEvents.slice().reverse().map(ev => {
            const chTxt = (ev.from_channel && ev.to_channel) ? `Ch ${ev.from_channel}→${ev.to_channel}` : '';
            const dbTxt = (ev.from_dbm != null && ev.to_dbm != null) ? `${ev.from_dbm}→${ev.to_dbm}dBm` : '';
            const gapTxt = ev.gap_ms ? ` · gap ${ev.gap_ms}ms` : '';
            return `<div class="roam-event-row"><span>⇄ ${esc(ev.ts)} · ${esc(ev.from_bssid.slice(-8))} → ${esc(ev.to_bssid.slice(-8))}</span><span class="v-cyan">${esc([chTxt, dbTxt].filter(Boolean).join(' '))}${esc(gapTxt)}</span></div>`;
          }).join('')
        : '<div class="v-muted">No BSSID handoffs yet — walk between APs to log roams</div>';
      if (hasChanged('walk-roam-list', rlHtml)) rlEl.innerHTML = rlHtml;
    }
  }

  document.getElementById('walk-hdr-right').textContent = walk.running
    ? `● ${walk.mode === 'roam' ? 'ROAM ' : ''}TRACKING (${(walk.samples || []).length} pts)`
    : ((walk.samples || []).length ? `Paused (${walk.samples.length} pts)` : 'Idle');

  if (S.currentView === 'wifi') {
    if (S.wifiTab === 'graph') renderWifiChanCanvas(wf);
    else if (S.wifiTab === 'walk') renderWifiWalkCanvas(walk);
  }
}

export function toggleHighlightWifiAp(bssid) {
  S.highlightedWifiBssid = (S.highlightedWifiBssid === bssid) ? '' : bssid;
  if (S.latestSnap && S.latestSnap.wifi) {
    renderWifiView(S.latestSnap.wifi);
  }
}

export function renderWifiChanCanvas(wf) {
  const canvas = document.getElementById('wifi-chan-canvas');
  if (!canvas) return;
  const ct = getChartTheme();
  const pal = ct.wifiPalette;
  const is24 = S.wifiGraphBand === '2.4 GHz';
  const is6 = S.wifiGraphBand === '6 GHz';
  const aps = (wf.networks || []).filter(n => n.band === S.wifiGraphBand);
  document.getElementById('wifi-graph-hdr-left').textContent = `${S.wifiGraphBand} CHANNEL OVERLAP & DENSITY`;
  document.getElementById('wifi-graph-hdr-right').textContent = `${aps.length} APs Visible`;

  const sideEl = document.getElementById('wifi-graph-ap-list');
  if (sideEl) {
    const sideHtml = aps.length
      ? aps.slice(0, 14).map((ap, i) => {
          const sel = S.highlightedWifiBssid && S.highlightedWifiBssid === ap.bssid;
          const col = pal[i % pal.length];
          return `<div class="wifi-side-item ${sel ? 'selected' : ''}" data-action="toggleHighlightWifiAp" data-arg="${esc(ap.bssid)}">
            <div style="min-width:0;">
              <div style="font-weight:800;font-size:10.5px;color:${col};white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(ap.ssid)}</div>
              <div class="wifi-sub-txt">Ch ${ap.channel} · ${esc(ap.security)}</div>
            </div>
            <span style="font-weight:800;font-size:10.5px;color:${signalColor(ap.signal_dbm)}">${ap.signal_dbm}dBm</span>
          </div>`;
        }).join('')
      : '<div class="v-muted" style="font-size:10px;padding:8px;">No APs in band</div>';
    if (hasChanged('wifi-graph-ap-list', { sun: ct.isSun, html: sideHtml })) sideEl.innerHTML = sideHtml;
  }

  const cw = canvas.clientWidth || parseInt(canvas.getAttribute('width') || '0', 10);
  const ch = canvas.clientHeight || parseInt(canvas.getAttribute('height') || '0', 10);
  if (cw <= 0 || ch <= 0) return;
  if (!hasChanged('canvas:wifi-chan-canvas', { w: cw, h: ch, sun: ct.isSun, pt: ct.isPentest, band: S.wifiGraphBand, hl: S.highlightedWifiBssid, aps })) return;
  const { ctx, w, h } = sizeCanvasForDpr(canvas);
  ctx.clearRect(0, 0, w, h);

  const padL = 46, padR = 16, padT = 20, padB = 26;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const minDbm = -100, maxDbm = -30;

  const chMin = is24 ? -1 : (is6 ? -5 : 30);
  const chMax = is24 ? 15 : (is6 ? 240 : 171);
  const xForCh = (ch) => padL + ((ch - chMin) / (chMax - chMin)) * plotW;
  const yForDbm = (dbm) => padT + plotH - ((Math.max(minDbm, Math.min(maxDbm, dbm)) - minDbm) / (maxDbm - minDbm)) * plotH;

  if (is24 && wf.best_24g_channel) {
    const bx = xForCh(wf.best_24g_channel);
    const bw = (xForCh(wf.best_24g_channel + 2) - xForCh(wf.best_24g_channel - 2));
    ctx.fillStyle = ct.isSun ? 'rgba(21, 128, 61, 0.12)' : 'rgba(34, 197, 94, 0.08)';
    ctx.fillRect(bx - bw / 2, padT, bw, plotH);
  }

  ctx.strokeStyle = ct.grid;
  ctx.lineWidth = 1;
  ctx.font = '10px Consolas, monospace';
  ctx.fillStyle = ct.axis;
  [-40, -60, -80, -100].forEach(db => {
    const y = yForDbm(db);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(`${db}dB`, 4, y + 3);
  });

  const ticks = is24
    ? [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
    : (is6 ? [1, 33, 65, 97, 129, 161, 193, 229] : [36, 48, 52, 64, 100, 116, 132, 149, 165]);
  ctx.textAlign = 'center';
  ticks.forEach(ch => {
    const x = xForCh(ch);
    ctx.strokeStyle = ct.gridSub;
    ctx.beginPath();
    ctx.moveTo(x, padT);
    ctx.lineTo(x, padT + plotH);
    ctx.stroke();
    ctx.fillStyle = (is24 && ch === wf.best_24g_channel) ? ct.good : ct.axis;
    ctx.fillText(String(ch), x, h - 8);
  });
  ctx.textAlign = 'left';

  if (!aps.length) {
    ctx.fillStyle = ct.muted;
    ctx.font = '12px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(`No ${S.wifiGraphBand} APs detected — tap RE-SCAN`, w / 2, h / 2);
    ctx.textAlign = 'left';
    return;
  }

  const baseY = yForDbm(minDbm);
  const peakLabels = [];
  aps.forEach((ap, idx) => {
    const col = pal[idx % pal.length];
    const halfSpan = is24
      ? (ap.width_mhz >= 40 ? 4.0 : 2.0)
      : (ap.width_mhz >= 160 ? 15.0 : (ap.width_mhz >= 80 ? 7.5 : (ap.width_mhz >= 40 ? 3.8 : 2.0)));
    const cx = ap.center_channel || ap.channel;
    const xL = xForCh(cx - halfSpan);
    const xTL = xForCh(cx - halfSpan * 0.52);
    const xTR = xForCh(cx + halfSpan * 0.52);
    const xR = xForCh(cx + halfSpan);
    const yPeak = yForDbm(ap.signal_dbm);
    const isSel = S.highlightedWifiBssid && S.highlightedWifiBssid === ap.bssid;
    const isDim = S.highlightedWifiBssid && S.highlightedWifiBssid !== ap.bssid;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(xL, baseY);
    ctx.quadraticCurveTo(xL + (xTL - xL) * 0.25, yPeak, xTL, yPeak);
    ctx.lineTo(xTR, yPeak);
    ctx.quadraticCurveTo(xR - (xR - xTR) * 0.25, yPeak, xR, baseY);
    ctx.closePath();

    ctx.globalAlpha = isSel ? 0.34 : (isDim ? 0.06 : (ap.associated ? 0.28 : 0.14));
    ctx.fillStyle = col;
    ctx.fill();

    ctx.globalAlpha = isSel ? 1.0 : (isDim ? 0.3 : (ap.associated ? 1.0 : 0.85));
    ctx.strokeStyle = isSel ? ct.highlightStroke : (ap.associated ? ct.highlightStroke : col);
    ctx.lineWidth = isSel ? 2.8 : (ap.associated ? 2.4 : 1.7);
    ctx.stroke();
    ctx.restore();

    if (idx < 7 || isSel) {
      const shortSsid = ap.ssid.length > 16 ? ap.ssid.slice(0, 15) + '…' : ap.ssid;
      peakLabels.push({
        txt: `${shortSsid} ${ap.signal_dbm}`,
        px: xForCh(cx),
        py: yPeak,
        col: ap.associated ? ct.good : col
      });
    }
  });

  ctx.font = 'bold 9.5px Consolas, monospace';
  const placedBoxes = [];
  peakLabels.sort((a, b) => a.py - b.py).forEach(lb => {
    const tw = Math.ceil(ctx.measureText(lb.txt).width) + 10;
    const bh = 16;
    let bx = Math.max(padL, Math.min(w - padR - tw, lb.px - tw / 2));
    let by = Math.max(padT + 2, lb.py - bh - 5);
    let tries = 0;
    while (tries < 6 && placedBoxes.some(o => !(bx + tw + 3 < o.x || bx - 3 > o.x + o.w || by + bh + 2 < o.y || by - 2 > o.y + o.h))) {
      by += bh + 4;
      if (by + bh > baseY - 6) {
        by = Math.max(padT + 2, lb.py - bh - 5 - tries * (bh + 3));
      }
      tries += 1;
    }
    by = Math.max(padT + 2, Math.min(baseY - bh - 4, by));
    placedBoxes.push({ x: bx, y: by, w: tw, h: bh });

    if (Math.abs((by + bh / 2) - lb.py) > 10) {
      ctx.save();
      ctx.strokeStyle = lb.col;
      ctx.globalAlpha = 0.65;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(lb.px, lb.py);
      ctx.lineTo(bx + tw / 2, by + bh);
      ctx.stroke();
      ctx.restore();
    }
    ctx.fillStyle = ct.labelBg;
    ctx.strokeStyle = lb.col;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(bx, by, tw, bh, 3);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = lb.col;
    ctx.textAlign = 'center';
    ctx.fillText(lb.txt, bx + tw / 2, by + 11.5);
  });
  ctx.textAlign = 'left';
}

export function renderWifiWalkCanvas(walk) {
  const canvas = document.getElementById('wifi-walk-canvas');
  if (!canvas) return;
  const cw = canvas.clientWidth || parseInt(canvas.getAttribute('width') || '0', 10);
  const ch = canvas.clientHeight || parseInt(canvas.getAttribute('height') || '0', 10);
  if (cw <= 0 || ch <= 0) return;
  const ct = getChartTheme();
  if (!hasChanged('canvas:wifi-walk-canvas', { w: cw, h: ch, sun: ct.isSun, pt: ct.isPentest, walk })) return;
  const { ctx, w, h } = sizeCanvasForDpr(canvas);
  ctx.clearRect(0, 0, w, h);

  const samples = (walk && walk.samples) || [];
  const padL = 46, padR = 16, padT = 14, padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const minDbm = -95, maxDbm = -30;
  const yForDbm = (dbm) => padT + plotH - ((Math.max(minDbm, Math.min(maxDbm, dbm)) - minDbm) / (maxDbm - minDbm)) * plotH;

  const zones = [
    { db: -50, col: ct.good, lbl: '-50 EXCELLENT' },
    { db: -67, col: ct.warn, lbl: '-67 GOOD' },
    { db: -80, col: ct.bad, lbl: '-80 WEAK' }
  ];
  ctx.font = '9.5px Consolas, monospace';
  zones.forEach(z => {
    const y = yForDbm(z.db);
    ctx.strokeStyle = z.col;
    ctx.globalAlpha = 0.55;
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = 0.9;
    ctx.fillStyle = ct.axis;
    ctx.fillText(`${z.db}dB`, 4, y + 3);
    ctx.globalAlpha = 0.55;
    ctx.fillText(z.lbl, padL + 6, y - 3);
  });
  ctx.globalAlpha = 1.0;

  if (!samples.length) {
    ctx.fillStyle = ct.muted;
    ctx.font = '12px Segoe UI, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('Tap ▶ START WALK and walk the floor to map dBm signal strength', w / 2, h / 2);
    ctx.textAlign = 'left';
    return;
  }

  const maxSlots = Math.max(samples.length, 60);
  const stepX = plotW / Math.max(1, maxSlots - 1);
  const offset = maxSlots - samples.length;

  ctx.strokeStyle = ct.trace;
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  let drawing = false;
  samples.forEach((pt, i) => {
    const x = padL + (offset + i) * stepX;
    if (pt.signal_dbm === null || pt.signal_dbm === undefined) {
      drawing = false;
      return;
    }
    const y = yForDbm(pt.signal_dbm);
    if (!drawing) {
      ctx.moveTo(x, y);
      drawing = true;
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.stroke();

  samples.forEach((pt, i) => {
    const x = padL + (offset + i) * stepX;
    if (i > 0 && pt.bssid && samples[i - 1].bssid && pt.bssid !== samples[i - 1].bssid) {
      ctx.save();
      ctx.strokeStyle = ct.accent || '#38bdf8';
      ctx.lineWidth = 1.4;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = ct.accent || '#38bdf8';
      ctx.font = 'bold 10px Consolas, monospace';
      ctx.fillText('⇄', x - 4, padT + 10);
      ctx.restore();
    }
    if (pt.signal_dbm === null || pt.signal_dbm === undefined) {
      ctx.strokeStyle = ct.bad;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(x, padT);
      ctx.lineTo(x, padT + plotH);
      ctx.stroke();
    } else {
      const y = yForDbm(pt.signal_dbm);
      ctx.fillStyle = signalColor(pt.signal_dbm);
      ctx.beginPath();
      ctx.arc(x, y, 2.8, 0, Math.PI * 2);
      ctx.fill();
    }
  });
}

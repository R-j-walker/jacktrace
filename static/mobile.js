(() => {
  const params = new URLSearchParams(window.location.search);
  const token = (params.get('token') || '').trim();
  const tokQ = token ? `?token=${encodeURIComponent(token)}` : '';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

  function applyTheme(light) {
    document.body.classList.toggle('m-light', light);
    const btn = $('m-btn-theme');
    if (btn) btn.textContent = light ? '🌙' : '☀';
    try { localStorage.setItem('jacktrace_mobile_theme', light ? 'light' : 'dark'); } catch (_) {}
  }

  let isLight = false;
  try { isLight = localStorage.getItem('jacktrace_mobile_theme') === 'light'; } catch (_) {}
  applyTheme(isLight);

  $('m-btn-theme')?.addEventListener('click', () => {
    isLight = !isLight;
    applyTheme(isLight);
  });

  // Wire download links with QR portal token
  $('m-dl-pdf').href = `/api/audit/report.pdf${tokQ}`;
  $('m-dl-csv').href = `/api/audit/report.csv${tokQ}`;
  $('m-dl-json').href = `/api/audit/report.json${tokQ}`;
  $('m-dl-pcap').href = `/api/audit/latest.pcap${tokQ}`;
  $('m-dl-burnin').href = `/api/diag/burnin/export.csv${tokQ}`;

  function chipClass(verdict) {
    const v = String(verdict || '').toUpperCase();
    if (v === 'PASS' || v === 'MATCH') return 'm-chip pass';
    if (v === 'FAIL' || v === 'DRIFT') return 'm-chip fail';
    return 'm-chip warn';
  }

  function fmtDur(sec) {
    const s = Math.max(0, Number(sec || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    return h > 0 ? `${h}h ${m}m` : `${m}m ${r}s`;
  }

  function renderSummary(d) {
    $('m-auth-alert').classList.add('hidden');
    $('m-body').classList.remove('hidden');

    const audit = d.audit || {};
    const link = d.link || {};
    const sw = d.switch || {};
    const poe = d.poe || {};
    const vlan = d.vlan || {};
    const l3 = d.l3 || {};
    const sec = d.security || {};
    const bdiff = d.baseline_diff || {};
    const bi = d.burnin || {};

    $('m-job-title').textContent = audit.job_name || 'JackTrace Companion';
    $('m-host-sub').textContent = `${d.hostname || 'jacktrace'} • ${link.iface || 'eth0'}`;
    $('m-drop-counts').textContent = `${audit.total_saved || 0} drops (${audit.pass_count || 0} pass)`;
    $('m-next-drop').textContent = `Next: ${audit.next_drop_label || 'W-01'}`;

    // PCAP download button
    const pc = audit.pcap || {};
    const pcapBtn = $('m-dl-pcap');
    if (pc.capturing) {
      pcapBtn.classList.add('disabled');
      pcapBtn.setAttribute('aria-disabled', 'true');
      pcapBtn.setAttribute('tabindex', '-1');
      $('m-pcap-note').textContent = `PCAP capturing (${pc.packets_captured || 0} pkts)...`;
    } else if (pc.filename && pc.filename !== '—') {
      const kb = Math.max(1, Math.round((pc.size_bytes || 0) / 1024));
      pcapBtn.classList.remove('disabled');
      pcapBtn.removeAttribute('aria-disabled');
      pcapBtn.removeAttribute('tabindex');
      pcapBtn.textContent = `🦈 Download ${pc.filename} (${kb} KB)`;
      $('m-pcap-note').textContent = `${pc.packets_captured || 0} packets • ${pc.filter_label || 'Full Capture'}`;
    } else {
      pcapBtn.classList.add('disabled');
      pcapBtn.setAttribute('aria-disabled', 'true');
      pcapBtn.setAttribute('tabindex', '-1');
      pcapBtn.textContent = '🦈 Latest PCAP (None)';
      $('m-pcap-note').textContent = 'Start a PCAP capture on JackTrace to download here';
    }

    // Burn-In card & CSV button
    const hasBurnIn = Boolean(bi.running || (bi.samples_total || 0) > 0);
    $('m-dl-burnin').classList.toggle('hidden', !hasBurnIn);
    $('m-burnin-card').classList.toggle('hidden', !hasBurnIn);
    if (hasBurnIn) {
      const biChip = $('m-burnin-chip');
      biChip.textContent = bi.running ? 'RUNNING' : (bi.verdict || 'IDLE');
      biChip.className = chipClass(bi.verdict);
      $('m-bi-elapsed').textContent = fmtDur(bi.elapsed_s);
      $('m-bi-flaps').textContent = String(bi.link_flaps || 0);
      $('m-bi-crc').textContent = String(bi.crc_delta_total || 0);
      $('m-bi-loss').textContent = `${bi.loss_percent ?? 0}%`;
    }

    // Live port card
    const vChip = $('m-verdict-chip');
    vChip.textContent = d.autotest_verdict || 'WAIT';
    vChip.className = chipClass(d.autotest_verdict);

    $('m-port-num').textContent = sw.detected && sw.port_id && sw.port_id !== '—' ? sw.port_id : '—';
    $('m-sw-name').textContent = sw.detected ? sw.switch_name : (link.carrier_up ? 'Unmanaged / No LLDP' : 'No Link');
    $('m-sw-meta').textContent = sw.detected
      ? `${sw.model || 'Switch'} • ${sw.mgmt_ip || '—'}`
      : (link.pair_diagnostic_note || 'Plug into wall jack');

    // Golden Port Baseline Diff
    const driftBox = $('m-drift-box');
    let driftCls = 'hidden';
    let driftHtml = '';
    if (bdiff.active && bdiff.baseline) {
      if (bdiff.status === 'MATCH') {
        driftCls = 'match';
        driftHtml = `<strong>★ GOLDEN PORT MATCH</strong> (${esc(bdiff.baseline.source_label || 'Baseline')})`;
      } else if (bdiff.status === 'DRIFT') {
        driftCls = 'drift';
        const items = (bdiff.drifts || []).map(x => `• ${esc(x.message)}`).join('<br>');
        driftHtml = `<strong>⚠ GOLDEN DRIFT (${bdiff.drift_count})</strong><br>${items}`;
      }
    }
    driftBox.classList.remove('hidden', 'match', 'drift');
    driftBox.classList.add(driftCls);
    if (window.__lastDriftHtml !== driftHtml) {
      window.__lastDriftHtml = driftHtml;
      driftBox.innerHTML = driftHtml;
    }

    $('m-kv-link').textContent = link.carrier_up ? `${link.speed_mbps || '?'}M ${link.duplex || ''}`.trim() : 'Link Down';
    $('m-kv-poe').textContent = poe.enabled ? `${poe.standard}${poe.allocated_watts ? ` (${poe.allocated_watts}W)` : ''}` : 'No PoE';
    const vParts = [];
    if (vlan.native_vlan != null) vParts.push(`V${vlan.native_vlan}`);
    if (vlan.voice_vlan != null) vParts.push(`VoIP:${vlan.voice_vlan}`);
    if (vlan.tagged_vlans && vlan.tagged_vlans.length) vParts.push(`T:${vlan.tagged_vlans.join(',')}`);
    $('m-kv-vlan').textContent = vParts.length ? vParts.join(' ') : 'Untagged';
    $('m-kv-ip').textContent = l3.subnet_cidr && l3.subnet_cidr !== '—' ? l3.subnet_cidr : (l3.ipv4_address || '—');
    $('m-kv-gw').textContent = l3.gateway_ip && l3.gateway_ip !== '—'
      ? `${l3.gateway_ip}${l3.gateway_ping_ms != null ? ` (${l3.gateway_ping_ms}ms)` : ''}`
      : '—';
    $('m-kv-sec').textContent = `${sec.grade || '—'} (${sec.score ?? 0}/100)`;

    // Saved wall drops list
    const listEl = $('m-drops-list');
    const drops = audit.recent_ports || [];
    const dropsHtml = !drops.length
      ? '<div class="m-empty">No wall drops saved in this job yet.</div>'
      : drops.map(r => {
        const swTxt = r.port_id && r.port_id !== '—' ? `${r.switch_name} • ${r.port_id}` : r.switch_name;
        const hasDrift = r.baseline_drift && r.baseline_drift !== 'MATCH' && r.baseline_drift !== 'NO_LINK';
        const driftTag = hasDrift ? `<span class="m-tag drift">⚠ ${esc(r.baseline_drift)}</span>` : '';
        const noteHtml = r.notes ? `<div class="m-drop-sub">📝 ${esc(r.notes)}</div>` : '';
        return `<article class="m-drop-card">
          <div class="m-drop-top">
            <span class="m-drop-lbl">${esc(r.drop_label)}</span>
            <span class="${chipClass(r.verdict)}">${esc(r.verdict)}</span>
          </div>
          <div class="m-drop-sub">${esc(swTxt)} • ${esc(r.saved_at || '')}</div>
          <div class="m-drop-pills">
            <span class="m-tag">${esc(r.speed_summary)}</span>
            <span class="m-tag">${esc(r.vlan_summary)}</span>
            <span class="m-tag">${esc(r.poe_summary)}</span>
            ${r.tdr_summary && r.tdr_summary !== '—' ? `<span class="m-tag">${esc(r.tdr_summary)}</span>` : ''}
            ${driftTag}
          </div>
          ${noteHtml}
        </article>`;
      }).join('');
    if (window.__lastDropsHtml !== dropsHtml) {
      window.__lastDropsHtml = dropsHtml;
      listEl.innerHTML = dropsHtml;
    }

    $('m-updated').textContent = `Updated ${d.timestamp || 'now'}`;
  }

  async function refresh() {
    try {
      const res = await fetch(`/api/mobile/summary${tokQ}`, { cache: 'no-store' });
      if (res.status === 401) {
        $('m-auth-alert').classList.remove('hidden');
        $('m-body').classList.add('hidden');
        return;
      }
      if (!res.ok) return;
      const data = await res.json();
      renderSummary(data);
    } catch (_) {}
  }

  $('m-btn-refresh')?.addEventListener('click', refresh);
  refresh();
  setInterval(refresh, 5000);
})();

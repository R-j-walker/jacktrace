(() => {
  const params = new URLSearchParams(window.location.search);
  const initialToken = (params.get('token') || '').trim();
  if (params.has('token') && window.history && window.history.replaceState) {
    window.history.replaceState({}, '', window.location.pathname);
  }
  let portalAuthFailed = false;

  function wireDownloadLinks() {
    $('m-dl-pdf').href = '/api/audit/report.pdf';
    $('m-dl-csv').href = '/api/audit/report.csv';
    $('m-dl-json').href = '/api/audit/report.json';
    $('m-dl-pcap').href = '/api/audit/latest.pcap';
    $('m-dl-burnin').href = '/api/diag/burnin/export.csv';
  }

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

  let activeEditDropId = null;
  let mobileExpandedDrops = false;
  let mobileAllDrops = null;
  let lastSummaryData = null;
  let ws = null;
  let wsRetryMs = 1000;
  let wsConnected = false;

  function showRemoteFeedback(msg, isErr = false) {
    const el = $('m-remote-feedback');
    if (!el) return;
    el.textContent = msg;
    el.style.color = isErr ? 'var(--m-bad)' : 'var(--m-good)';
    el.classList.remove('hidden');
    clearTimeout(window.__mFbTimer);
    window.__mFbTimer = setTimeout(() => el.classList.add('hidden'), 3500);
  }

  function setWsBadge(live, label) {
    wsConnected = live;
    const b = $('m-ws-badge');
    const f = $('m-conn-mode');
    if (b) {
      b.textContent = label;
      b.classList.toggle('live', live);
    }
    if (f) f.textContent = live ? 'WebSocket Live' : 'Auto-refresh 5s';
  }

  async function postMobile(path, body = {}) {
    try {
      const res = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (res.status === 401) {
        $('m-auth-alert').classList.remove('hidden');
        $('m-body').classList.add('hidden');
        return null;
      }
      if (!res.ok) {
        let det = `HTTP ${res.status}`;
        try { const e = await res.json(); if (e.detail) det = e.detail; } catch (_) {}
        showRemoteFeedback(det, true);
        return null;
      }
      const data = await res.json();
      if (data && data.summary) {
        renderSummary(data.summary);
      } else if (data && data.audit) {
        renderSummary(data);
      }
      return data;
    } catch (err) {
      showRemoteFeedback('Network error sending command', true);
      return null;
    }
  }

  function renderSummary(d) {
    lastSummaryData = d;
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
    const blink = d.blink || {};

    $('m-job-title').textContent = audit.job_name || 'JackTrace Companion';
    $('m-host-sub').textContent = `${d.hostname || 'jacktrace'} • ${link.iface || 'eth0'}`;
    $('m-drop-counts').textContent = `${audit.total_saved || 0} drops (${audit.pass_count || 0} pass)`;
    $('m-next-drop').textContent = `Next: ${audit.next_drop_label || 'W-01'}`;

    const blinkBtn = $('m-btn-blink');
    if (blinkBtn) {
      blinkBtn.classList.toggle('blinking', Boolean(blink.active));
      blinkBtn.textContent = blink.active
        ? `⏹ Blink (${blink.remaining_seconds || 0}s)`
        : '⚡ Blink LED';
    }
    const saveBtn = $('m-btn-save');
    if (saveBtn) {
      saveBtn.textContent = `💾 Save ${audit.next_drop_label || 'Drop'}`;
    }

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
    let driftSig = '';
    if (bdiff.active && bdiff.baseline) {
      if (bdiff.status === 'MATCH') {
        driftCls = 'match';
        driftSig = `MATCH:${bdiff.baseline.source_label || 'Baseline'}`;
      } else if (bdiff.status === 'DRIFT') {
        driftCls = 'drift';
        driftSig = `DRIFT:${Number(bdiff.drift_count || 0)}:${(bdiff.drifts || []).map(x => String(x.message || '')).join('|')}`;
      }
    }
    driftBox.classList.remove('hidden', 'match', 'drift');
    driftBox.classList.add(driftCls);
    if (window.__lastDriftHtml !== driftSig) {
      window.__lastDriftHtml = driftSig;
      driftBox.replaceChildren();
      if (driftCls === 'match') {
        const strong = document.createElement('strong');
        strong.textContent = '★ GOLDEN PORT MATCH';
        driftBox.append(strong, document.createTextNode(` (${String(bdiff.baseline.source_label || 'Baseline')})`));
      } else if (driftCls === 'drift') {
        const strong = document.createElement('strong');
        strong.textContent = `⚠ GOLDEN DRIFT (${Number(bdiff.drift_count || 0)})`;
        driftBox.append(strong);
        (bdiff.drifts || []).forEach(x => {
          driftBox.append(document.createElement('br'), document.createTextNode(`• ${String(x.message || '')}`));
        });
      }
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

    // Saved wall drops list (skip DOM rewrite while user is typing an inline note)
    if (activeEditDropId === null) {
      const listEl = $('m-drops-list');
      const totalSaved = Number(audit.total_saved || 0);
      if (totalSaved <= 25 && mobileExpandedDrops) {
        mobileExpandedDrops = false;
        mobileAllDrops = null;
      }
      const drops = (mobileExpandedDrops && Array.isArray(mobileAllDrops))
        ? mobileAllDrops
        : (audit.recent_ports || []);
      const dropsSig = JSON.stringify({ drops, totalSaved, expanded: mobileExpandedDrops });
      if (window.__lastDropsHtml !== dropsSig) {
        window.__lastDropsHtml = dropsSig;
        listEl.replaceChildren();
        if (!drops.length) {
          const empty = document.createElement('div');
          empty.className = 'm-empty';
          empty.textContent = 'No wall drops saved in this job yet.';
          listEl.appendChild(empty);
        } else {
          const frag = document.createDocumentFragment();
          drops.forEach(r => {
            const dropId = String(Number(r.id));
            const art = document.createElement('article');
            art.className = 'm-drop-card';
            art.dataset.dropId = dropId;

            const top = document.createElement('div');
            top.className = 'm-drop-top';
            const lbl = document.createElement('span');
            lbl.className = 'm-drop-lbl';
            lbl.textContent = String(r.drop_label ?? '');
            const acts = document.createElement('div');
            acts.className = 'm-drop-actions';
            const btn = document.createElement('button');
            btn.className = 'm-mini-btn';
            btn.type = 'button';
            btn.dataset.editDrop = dropId;
            btn.dataset.curNote = String(r.notes || '');
            btn.textContent = '✎ Note';
            const chip = document.createElement('span');
            chip.className = chipClass(r.verdict);
            chip.textContent = String(r.verdict ?? '');
            acts.append(btn, chip);
            top.append(lbl, acts);

            const swTxt = r.port_id && r.port_id !== '—' ? `${r.switch_name} • ${r.port_id}` : String(r.switch_name ?? '');
            const sub = document.createElement('div');
            sub.className = 'm-drop-sub';
            sub.textContent = `${swTxt} • ${r.saved_at || ''}`;

            const pills = document.createElement('div');
            pills.className = 'm-drop-pills';
            [r.speed_summary, r.vlan_summary, r.poe_summary].forEach(val => {
              const sp = document.createElement('span');
              sp.className = 'm-tag';
              sp.textContent = String(val ?? '');
              pills.appendChild(sp);
            });
            if (r.tdr_summary && r.tdr_summary !== '—') {
              const tdrSp = document.createElement('span');
              tdrSp.className = 'm-tag';
              tdrSp.textContent = String(r.tdr_summary);
              pills.appendChild(tdrSp);
            }
            if (r.throughput_summary) {
              const tpSp = document.createElement('span');
              tpSp.className = 'm-tag';
              tpSp.textContent = String(r.throughput_summary);
              pills.appendChild(tpSp);
            }
            if (r.l3_extras) {
              const exSp = document.createElement('span');
              exSp.className = 'm-tag';
              exSp.textContent = String(r.l3_extras);
              pills.appendChild(exSp);
            }
            if (r.baseline_drift && r.baseline_drift !== 'MATCH' && r.baseline_drift !== 'NO_LINK') {
              const drSp = document.createElement('span');
              drSp.className = 'm-tag drift';
              drSp.textContent = `⚠ ${String(r.baseline_drift)}`;
              pills.appendChild(drSp);
            }

            art.append(top, sub, pills);
            if (r.notes) {
              const noteDiv = document.createElement('div');
              noteDiv.className = 'm-drop-sub';
              noteDiv.textContent = `📝 ${String(r.notes)}`;
              art.appendChild(noteDiv);
            }
            frag.appendChild(art);
          });
          if (!mobileExpandedDrops && totalSaved > drops.length) {
            const moreBtn = document.createElement('button');
            moreBtn.className = 'm-btn';
            moreBtn.type = 'button';
            moreBtn.dataset.loadAllDrops = '1';
            moreBtn.textContent = `Load all ${totalSaved} drops`;
            frag.appendChild(moreBtn);
          }
          listEl.appendChild(frag);
        }
      }
    }

    $('m-updated').textContent = `Updated ${d.timestamp || 'now'}`;
  }

  $('m-btn-blink')?.addEventListener('click', () => {
    postMobile('/api/mobile/blink', { mode: 'speed-cycle' }).then(res => {
      if (res) showRemoteFeedback(res.blink && res.blink.active ? 'Port LED blink started' : 'Port LED blink stopped');
    });
  });

  $('m-btn-autotest')?.addEventListener('click', () => {
    postMobile('/api/mobile/autotest', {}).then(res => {
      if (res) showRemoteFeedback(`AutoTest refreshed: ${res.autotest_verdict || 'DONE'}`);
    });
  });

  async function loadAllMobileDrops() {
    try {
      const res = await fetch('/api/mobile/ports?limit=500', { cache: 'no-store' });
      if (res.status === 401) {
        $('m-auth-alert').classList.remove('hidden');
        $('m-body').classList.add('hidden');
        return;
      }
      if (!res.ok) return;
      const data = await res.json();
      if (data && Array.isArray(data.ports)) {
        mobileExpandedDrops = true;
        mobileAllDrops = data.ports;
        window.__lastDropsHtml = '';
        if (lastSummaryData) renderSummary(lastSummaryData);
      }
    } catch (_) {
      showRemoteFeedback('Failed to load all drops', true);
    }
  }

  $('m-btn-save')?.addEventListener('click', () => {
    const noteEl = $('m-save-note');
    const noteVal = noteEl ? noteEl.value.trim() : '';
    postMobile('/api/mobile/save', { notes: noteVal }).then(res => {
      if (res && res.saved) {
        if (noteEl) noteEl.value = '';
        showRemoteFeedback(`Saved drop ${res.saved.drop_label}`);
        if (mobileExpandedDrops) loadAllMobileDrops();
      }
    });
  });

  $('m-drops-list')?.addEventListener('click', (ev) => {
    const loadAllBtn = ev.target && ev.target.closest ? ev.target.closest('[data-load-all-drops]') : null;
    if (loadAllBtn) {
      loadAllBtn.disabled = true;
      loadAllBtn.textContent = 'Loading...';
      loadAllMobileDrops();
      return;
    }

    const editBtn = ev.target && ev.target.closest ? ev.target.closest('[data-edit-drop]') : null;
    if (editBtn) {
      const id = Number(editBtn.getAttribute('data-edit-drop'));
      const curNote = editBtn.getAttribute('data-cur-note') || '';
      const card = editBtn.closest('.m-drop-card');
      if (!card) return;
      activeEditDropId = id;
      const existing = card.querySelector('.m-note-editor');
      if (existing) existing.remove();
      const box = document.createElement('div');
      box.className = 'm-note-editor';
      box.innerHTML = `<input type="text" maxlength="140" value="${esc(curNote)}" placeholder="Drop note..." />
        <button class="m-mini-btn" type="button" data-save-note="${id}">Save</button>
        <button class="m-mini-btn" type="button" data-cancel-note="1">✕</button>`;
      card.appendChild(box);
      box.querySelector('input')?.focus();
      return;
    }

    const saveBtn = ev.target && ev.target.closest ? ev.target.closest('[data-save-note]') : null;
    if (saveBtn) {
      const id = Number(saveBtn.getAttribute('data-save-note'));
      if (!Number.isInteger(id) || id <= 0) return;
      const box = saveBtn.closest('.m-note-editor');
      const val = box ? (box.querySelector('input')?.value || '').trim() : '';
      activeEditDropId = null;
      window.__lastDropsHtml = '';
      postMobile(`/api/mobile/port/${encodeURIComponent(String(id))}/notes`, { notes: val }).then(res => {
        if (res) {
          showRemoteFeedback('Drop note updated');
          if (mobileExpandedDrops) loadAllMobileDrops();
        }
      });
      return;
    }

    const cancelBtn = ev.target && ev.target.closest ? ev.target.closest('[data-cancel-note]') : null;
    if (cancelBtn) {
      const box = cancelBtn.closest('.m-note-editor');
      if (box) box.remove();
      activeEditDropId = null;
    }
  });

  function connectMobileWs() {
    if (portalAuthFailed) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/mobile`;
    try {
      ws = new WebSocket(wsUrl);
    } catch (_) {
      setWsBadge(false, 'POLLING');
      return;
    }
    ws.onopen = () => {
      wsRetryMs = 1000;
      setWsBadge(true, 'WS LIVE');
    };
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (!data || typeof data !== 'object' || Array.isArray(data)) return;
        renderSummary(data);
      } catch (_) {}
    };
    ws.onerror = () => {};
    ws.onclose = (ev) => {
      setWsBadge(false, 'POLLING');
      if (ev && ev.code === 1008) {
        portalAuthFailed = true;
        $('m-auth-alert').classList.remove('hidden');
        $('m-body').classList.add('hidden');
        return;
      }
      setTimeout(connectMobileWs, wsRetryMs);
      wsRetryMs = Math.min(8000, wsRetryMs * 2);
    };
  }

  async function refresh() {
    if (portalAuthFailed) return;
    try {
      const res = await fetch('/api/mobile/summary', { cache: 'no-store' });
      if (res.status === 401) {
        $('m-auth-alert').classList.remove('hidden');
        $('m-body').classList.add('hidden');
        return;
      }
      if (!res.ok) return;
      const data = await res.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) return;
      renderSummary(data);
    } catch (_) {}
  }

  async function exchangePortalToken() {
    if (!initialToken) return true;
    try {
      const res = await fetch('/api/auth/portal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: initialToken }),
      });
      if (res.ok) {
        return true;
      }
    } catch (_) {}
    portalAuthFailed = true;
    $('m-auth-alert').classList.remove('hidden');
    $('m-body').classList.add('hidden');
    return false;
  }

  $('m-btn-refresh')?.addEventListener('click', refresh);
  exchangePortalToken().then((ok) => {
    if (!ok) return;
    wireDownloadLinks();
    refresh();
    connectMobileWs();
  });
  setInterval(() => {
    if (!wsConnected && !portalAuthFailed) refresh();
  }, 5000);
})();

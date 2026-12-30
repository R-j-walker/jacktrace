// Touch Keyboard (QWERTY, Symbols, IP Numpad, Hex MAC Keypad) & Ctrl+K Command Palette.

import { S, H, esc, closeConfirmModal } from './state.js?v=6.6';

export function applyKbVirtualKeysState() {
  const modal = document.getElementById('kb-modal');
  const toggleBtn = document.getElementById('btn-kb-keys-toggle');
  const hint = document.getElementById('kb-hw-hint');
  if (modal) modal.classList.toggle('kb-compact', !S.kbShowVirtualKeys);
  if (toggleBtn) toggleBtn.textContent = S.kbShowVirtualKeys ? 'Hide Keys' : 'Show Keys';
  if (hint) hint.classList.toggle('hidden', S.kbShowVirtualKeys);
}

export function toggleKbVirtualKeys() {
  S.kbShowVirtualKeys = !S.kbShowVirtualKeys;
  try {
    localStorage.setItem('jacktrace_kb_virtual', S.kbShowVirtualKeys ? '1' : '0');
  } catch (_) {}
  applyKbVirtualKeysState();
}

export function openTouchKeyboard({ title, initialValue, mode, secret, onDone }) {
  S.kbValue = String(initialValue ?? '');
  S.kbMode = (mode === 'ip' || mode === 'hex') ? mode : 'text';
  S.kbShift = false;
  S.kbSymbols = false;
  S.kbSecret = Boolean(secret);
  S.kbReveal = false;
  S.kbCallback = onDone;
  document.getElementById('kb-title').textContent = title || 'TOUCH INPUT';
  const eyeBtn = document.getElementById('btn-kb-eye');
  if (eyeBtn) {
    eyeBtn.classList.toggle('hidden', !S.kbSecret);
    eyeBtn.textContent = '👁 Show';
  }
  const inp = document.getElementById('kb-display');
  if (inp) {
    inp.type = S.kbSecret ? 'password' : 'text';
    inp.value = S.kbValue;
  }
  document.getElementById('kb-modal').classList.remove('hidden');
  applyKbVirtualKeysState();
  renderTouchKeyboard();
  if (inp) {
    setTimeout(() => {
      try {
        inp.focus();
        const len = inp.value.length;
        inp.setSelectionRange(len, len);
      } catch (_) {}
    }, 20);
  }
}

export function isTouchKeyboardOpen() {
  const m = document.getElementById('kb-modal');
  return Boolean(m && !m.classList.contains('hidden'));
}

export function closeTouchKeyboard() {
  document.getElementById('kb-modal').classList.add('hidden');
  S.kbValue = '';
  S.kbSecret = false;
  S.kbReveal = false;
  S.kbCallback = null;
  const inp = document.getElementById('kb-display');
  if (inp) {
    inp.value = '';
    inp.type = 'password';
  }
}

export function toggleKbLayoutMode() {
  if (S.kbMode === 'text') S.kbMode = 'ip';
  else if (S.kbMode === 'ip') S.kbMode = 'hex';
  else S.kbMode = 'text';
  S.kbSymbols = false;
  renderTouchKeyboard();
}

export function kbToggleSymbols() {
  S.kbSymbols = !S.kbSymbols;
  S.kbShift = false;
  renderTouchKeyboard();
}

export function kbToggleReveal() {
  S.kbReveal = !S.kbReveal;
  const eyeBtn = document.getElementById('btn-kb-eye');
  if (eyeBtn) eyeBtn.textContent = S.kbReveal ? '🙈 Hide' : '👁 Show';
  const inp = document.getElementById('kb-display');
  if (inp) {
    const start = inp.selectionStart;
    const end = inp.selectionEnd;
    inp.type = (S.kbSecret && !S.kbReveal) ? 'password' : 'text';
    try {
      inp.focus();
      if (start !== null && end !== null) inp.setSelectionRange(start, end);
    } catch (_) {}
  }
  renderKbDisplay();
}

function _kbSyncCaret(pos) {
  const inp = document.getElementById('kb-display');
  if (!inp) return;
  inp.value = S.kbValue;
  const clamped = Math.max(0, Math.min(S.kbValue.length, pos));
  try {
    inp.focus();
    inp.setSelectionRange(clamped, clamped);
  } catch (_) {}
}

export function kbMoveCursor(delta) {
  const inp = document.getElementById('kb-display');
  if (!inp) return;
  const cur = (inp.selectionStart !== null && inp.selectionStart !== undefined) ? inp.selectionStart : S.kbValue.length;
  const next = Math.max(0, Math.min(S.kbValue.length, cur + Number(delta || 0)));
  try {
    inp.focus();
    inp.setSelectionRange(next, next);
  } catch (_) {}
}

export function kbType(ch) {
  const inp = document.getElementById('kb-display');
  const start = (inp && inp.selectionStart !== null) ? inp.selectionStart : S.kbValue.length;
  const end = (inp && inp.selectionEnd !== null) ? inp.selectionEnd : start;
  S.kbValue = S.kbValue.slice(0, start) + ch + S.kbValue.slice(end);
  renderKbDisplay();
  _kbSyncCaret(start + ch.length);
}

export function kbTypeIdx(idx) {
  if (idx >= 0 && idx < S.kbKeyChars.length) {
    kbType(S.kbKeyChars[idx]);
  }
}

export function kbBackspace() {
  const inp = document.getElementById('kb-display');
  const start = (inp && inp.selectionStart !== null) ? inp.selectionStart : S.kbValue.length;
  const end = (inp && inp.selectionEnd !== null) ? inp.selectionEnd : start;
  if (end > start) {
    S.kbValue = S.kbValue.slice(0, start) + S.kbValue.slice(end);
    renderKbDisplay();
    _kbSyncCaret(start);
  } else if (start > 0) {
    S.kbValue = S.kbValue.slice(0, start - 1) + S.kbValue.slice(start);
    renderKbDisplay();
    _kbSyncCaret(start - 1);
  }
}

export function kbClear() {
  S.kbValue = '';
  renderKbDisplay();
  _kbSyncCaret(0);
}

export function kbToggleShift() {
  S.kbShift = !S.kbShift;
  renderTouchKeyboard();
}

export function kbSubmit() {
  const inp = document.getElementById('kb-display');
  if (inp) S.kbValue = inp.value;
  const cb = S.kbCallback;
  const out = S.kbValue;
  closeTouchKeyboard();
  if (cb) cb(out);
}

export function renderKbDisplay() {
  const inp = document.getElementById('kb-display');
  if (!inp) return;
  const wantType = (S.kbSecret && !S.kbReveal) ? 'password' : 'text';
  if (inp.type !== wantType) inp.type = wantType;
  if (inp.value !== S.kbValue) inp.value = S.kbValue;
}

const _kbInp = document.getElementById('kb-display');
if (_kbInp) {
  _kbInp.addEventListener('input', () => {
    S.kbValue = _kbInp.value;
  });
}

export function renderTouchKeyboard() {
  renderKbDisplay();
  const modeLbl = S.kbMode === 'ip'
    ? 'Mode: 123 IP'
    : (S.kbMode === 'hex' ? 'Mode: HEX MAC' : (S.kbSymbols ? 'Mode: !@# SYM' : 'Mode: QWERTY'));
  document.getElementById('btn-kb-mode').textContent = modeLbl;
  const container = document.getElementById('kb-keys');

  if (S.kbMode === 'ip') {
    const keys = [
      { lbl: '1', act: 'kbType', arg: '1' },
      { lbl: '2', act: 'kbType', arg: '2' },
      { lbl: '3', act: 'kbType', arg: '3' },
      { lbl: '/', act: 'kbType', arg: '/' },
      { lbl: '4', act: 'kbType', arg: '4' },
      { lbl: '5', act: 'kbType', arg: '5' },
      { lbl: '6', act: 'kbType', arg: '6' },
      { lbl: ':', act: 'kbType', arg: ':' },
      { lbl: '7', act: 'kbType', arg: '7' },
      { lbl: '8', act: 'kbType', arg: '8' },
      { lbl: '9', act: 'kbType', arg: '9' },
      { lbl: 'HEX', cls: 'kb-key-alt', act: 'toggleKbLayoutMode' },
      { lbl: '.', act: 'kbType', arg: '.' },
      { lbl: '0', act: 'kbType', arg: '0' },
      { lbl: '⌫', cls: 'kb-key-alt', act: 'kbBackspace' },
      { lbl: '✓ DONE', cls: 'kb-key-alt', act: 'kbSubmit' }
    ];
    container.innerHTML = `<div class="kb-numpad">${
      keys.map(k => `<button class="kb-key ${k.cls || ''}" data-action="${k.act}"${k.arg !== undefined ? ` data-arg="${esc(k.arg)}"` : ''}>${k.lbl}</button>`).join('')
    }</div>`;
    return;
  }

  if (S.kbMode === 'hex') {
    const hexKeys = [
      { lbl: '0', act: 'kbType', arg: '0' },
      { lbl: '1', act: 'kbType', arg: '1' },
      { lbl: '2', act: 'kbType', arg: '2' },
      { lbl: 'A', act: 'kbType', arg: 'A' },
      { lbl: '3', act: 'kbType', arg: '3' },
      { lbl: '4', act: 'kbType', arg: '4' },
      { lbl: '5', act: 'kbType', arg: '5' },
      { lbl: 'B', act: 'kbType', arg: 'B' },
      { lbl: '6', act: 'kbType', arg: '6' },
      { lbl: '7', act: 'kbType', arg: '7' },
      { lbl: '8', act: 'kbType', arg: '8' },
      { lbl: 'C', act: 'kbType', arg: 'C' },
      { lbl: '9', act: 'kbType', arg: '9' },
      { lbl: ':', act: 'kbType', arg: ':' },
      { lbl: '-', act: 'kbType', arg: '-' },
      { lbl: 'D', act: 'kbType', arg: 'D' },
      { lbl: 'E', act: 'kbType', arg: 'E' },
      { lbl: 'F', act: 'kbType', arg: 'F' },
      { lbl: '⌫', cls: 'kb-key-alt', act: 'kbBackspace' },
      { lbl: '✓ DONE', cls: 'kb-key-alt', act: 'kbSubmit' },
      { lbl: 'CLR', cls: 'kb-key-alt', act: 'kbClear' },
      { lbl: 'ABC', cls: 'kb-key-alt', act: 'toggleKbLayoutMode' }
    ];
    container.innerHTML = `<div class="kb-hexpad">${
      hexKeys.map(k => `<button class="kb-key ${k.cls || ''}" data-action="${k.act}"${k.arg !== undefined ? ` data-arg="${esc(k.arg)}"` : ''}>${k.lbl}</button>`).join('')
    }</div>`;
    return;
  }

  S.kbKeyChars = [];
  const renderRow = (arr) => arr.map(ch => {
    const idx = S.kbKeyChars.push(ch) - 1;
    return `<button class="kb-key" data-action="kbTypeIdx" data-arg="${idx}" data-arg-type="num">${esc(ch)}</button>`;
  }).join('');

  if (S.kbSymbols) {
    const s1 = ['!', '@', '#', '$', '%', '^', '&', '*', '(', ')'];
    const s2 = ['-', '_', '=', '+', '[', ']', '{', '}', ';', ':'];
    const s3 = ["'", '"', ',', '.', '/', '?', '\\', '|', '<', '>'];
    const s4 = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'];
    container.innerHTML = `
      <div class="kb-row">${renderRow(s1)}</div>
      <div class="kb-row">${renderRow(s2)}</div>
      <div class="kb-row">${renderRow(s3)}</div>
      <div class="kb-row">${renderRow(s4)}</div>
      <div class="kb-row">
        <button class="kb-key kb-key-alt" data-action="kbToggleSymbols">ABC</button>
        <button class="kb-key kb-key-alt" data-action="kbClear">CLR</button>
        <button class="kb-key kb-key-space" data-action="kbType" data-arg=" ">SPACE</button>
        <button class="kb-key kb-key-alt" data-action="kbBackspace">⌫</button>
        <button class="kb-key kb-key-alt" style="background:#16a34a;color:#fff;" data-action="kbSubmit">✓ DONE</button>
      </div>
    `;
    return;
  }

  const row1 = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'];
  const row2 = 'qwertyuiop'.split('').map(c => S.kbShift ? c.toUpperCase() : c);
  const row3 = [...'asdfghjkl'.split('').map(c => S.kbShift ? c.toUpperCase() : c), '-'];
  const row4Chars = [...'zxcvbnm'.split('').map(c => S.kbShift ? c.toUpperCase() : c), '_', '.', '/', ':'];

  container.innerHTML = `
    <div class="kb-row">${renderRow(row1)}</div>
    <div class="kb-row">${renderRow(row2)}</div>
    <div class="kb-row">${renderRow(row3)}</div>
    <div class="kb-row">
      <button class="kb-key kb-key-alt" style="${S.kbShift ? 'background:#f59e0b;color:#111214;' : ''}" data-action="kbToggleShift">⇧</button>
      ${renderRow(row4Chars)}
    </div>
    <div class="kb-row">
      <button class="kb-key kb-key-alt" data-action="kbToggleSymbols">!@#</button>
      <button class="kb-key kb-key-alt" data-action="kbClear">CLR</button>
      <button class="kb-key kb-key-space" data-action="kbType" data-arg=" ">SPACE</button>
      <button class="kb-key kb-key-alt" data-action="kbBackspace">⌫</button>
      <button class="kb-key kb-key-alt" style="background:#16a34a;color:#fff;" data-action="kbSubmit">✓ DONE</button>
    </div>
  `;
}

export function openCmdPalette() {
  const modal = document.getElementById('cmd-palette-modal');
  const inp = document.getElementById('cmd-palette-input');
  if (!modal) return;
  S.cmdPaletteActiveIdx = 0;
  modal.classList.remove('hidden');
  if (inp) {
    inp.value = '';
    setTimeout(() => inp.focus(), 30);
  }
  renderCmdPaletteResults();
}

export function closeCmdPalette() {
  const modal = document.getElementById('cmd-palette-modal');
  if (modal) modal.classList.add('hidden');
}

export function renderCmdPaletteResults() {
  const listEl = document.getElementById('cmd-palette-list');
  const inp = document.getElementById('cmd-palette-input');
  if (!listEl) return;
  const q = (inp ? inp.value : '').trim().toLowerCase();
  const baseItems = [
    { label: '⚡ Pulse Hardware Cable TDR', cat: 'Action', run: () => { H.nav('link'); H.setLinkTab('tdr'); H.runTdrPulse(); } },
    { label: '🔄 Re-Run AutoTest Checklist', cat: 'Action', run: () => { H.nav('autotest'); H.runAutotestNow(); } },
    { label: '⚡ Blink Switch Port LED', cat: 'Action', run: () => H.toggleBlink() },
    { label: '💾 Quick Save Active Drop', cat: 'Action', run: () => H.quickSavePort() },
    { label: '▶ Run WAN Speed Test', cat: 'Action', run: () => { H.nav('diag'); H.setDiagTab('speed'); H.runSpeedTestNow(); } },
    { label: '⊞ LIVE Workbench', cat: 'View', run: () => H.nav('home') },
    { label: '▦ Switch & Port Faceplate', cat: 'View', run: () => H.nav('sw') },
    { label: '∿ Cable TDR & Wiremap', cat: 'View', run: () => H.nav('link') },
    { label: '◔ Speed & Path Diagnostics', cat: 'View', run: () => H.nav('diag') },
    { label: '◎ Subnet Host Scanner', cat: 'View', run: () => H.nav('scan') },
    { label: '◉ Wi-Fi Spectrum & Survey', cat: 'View', run: () => H.nav('wifi') },
    { label: '⛨ Security Grade & PCAP/Tap', cat: 'View', run: () => H.nav('sec') },
    { label: '▤ Audit Log & Reports', cat: 'View', run: () => H.nav('audit') },
    { label: '>_ Serial Switch Console', cat: 'View', run: () => H.nav('serial') },
    { label: '⬆ Check for Software Updates', cat: 'System', run: () => { H.openSysUpdateTab(); H.checkUpdatesNow(); } }
  ];
  const hosts = ((S.latestSnap && S.latestSnap.scan && S.latestSnap.scan.hosts) || []).slice(0, 20).map(h => ({
    label: `Host ${h.ip} · ${h.hostname || h.vendor}`,
    cat: 'Host',
    run: () => { H.nav('scan'); H.openHostModal(h.ip); }
  }));
  const drops = ((S.latestSnap && S.latestSnap.audit && S.latestSnap.audit.recent_ports) || []).slice(0, 15).map(r => ({
    label: `Drop ${r.drop_label} · ${r.switch_name} ${r.port_id}`,
    cat: r.verdict,
    run: () => H.nav('audit')
  }));
  S.cmdPaletteItems = [...baseItems, ...hosts, ...drops]
    .filter(it => !q || it.label.toLowerCase().includes(q) || it.cat.toLowerCase().includes(q))
    .slice(0, 12);
  if (S.cmdPaletteActiveIdx >= S.cmdPaletteItems.length) S.cmdPaletteActiveIdx = 0;

  listEl.innerHTML = S.cmdPaletteItems.length
    ? S.cmdPaletteItems.map((it, idx) => `<div class="cmdp-item ${idx === S.cmdPaletteActiveIdx ? 'active' : ''}" data-action="runCmdPaletteIdx" data-arg="${idx}" data-arg-type="num">
        <span>${esc(it.label)}</span><span class="cmdp-cat">${esc(it.cat)}</span>
      </div>`).join('')
    : '<div style="font-size:11px;color:#71717a;padding:12px;text-align:center;">No matching views, hosts, or drops</div>';
}

export function runCmdPaletteIdx(idx) {
  const item = S.cmdPaletteItems[idx];
  closeCmdPalette();
  if (item && item.run) item.run();
}

export function onCmdPaletteKey(ev) {
  if (ev.key === 'Escape') {
    ev.preventDefault();
    closeCmdPalette();
  } else if (ev.key === 'ArrowDown') {
    ev.preventDefault();
    if (S.cmdPaletteItems.length) {
      S.cmdPaletteActiveIdx = (S.cmdPaletteActiveIdx + 1) % S.cmdPaletteItems.length;
      renderCmdPaletteResults();
    }
  } else if (ev.key === 'ArrowUp') {
    ev.preventDefault();
    if (S.cmdPaletteItems.length) {
      S.cmdPaletteActiveIdx = (S.cmdPaletteActiveIdx - 1 + S.cmdPaletteItems.length) % S.cmdPaletteItems.length;
      renderCmdPaletteResults();
    }
  } else if (ev.key === 'Enter') {
    ev.preventDefault();
    runCmdPaletteIdx(S.cmdPaletteActiveIdx);
  }
}

function _isOpen(id) {
  const el = document.getElementById(id);
  return Boolean(el && !el.classList.contains('hidden'));
}

document.addEventListener('keydown', (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
    ev.preventDefault();
    if (_isOpen('cmd-palette-modal')) closeCmdPalette();
    else openCmdPalette();
    return;
  }
  if (isTouchKeyboardOpen()) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === 'Enter') {
      ev.preventDefault();
      kbSubmit();
      return;
    }
    if (ev.key === 'Escape') {
      ev.preventDefault();
      closeTouchKeyboard();
      return;
    }
    const inp = document.getElementById('kb-display');
    if (document.activeElement === inp) {
      // Let native <input> handle cursor arrows, Backspace, Delete, and character typing without double insertion
      return;
    }
    if (ev.key === 'Backspace') {
      ev.preventDefault();
      kbBackspace();
    } else if (ev.key === 'ArrowLeft') {
      ev.preventDefault();
      kbMoveCursor(-1);
    } else if (ev.key === 'ArrowRight') {
      ev.preventDefault();
      kbMoveCursor(1);
    } else if (ev.key.length === 1) {
      ev.preventDefault();
      kbType(ev.key);
    }
    return;
  }
  if (ev.key === 'Escape') {
    if (_isOpen('confirm-modal')) { ev.preventDefault(); closeConfirmModal(); return; }
    if (_isOpen('cmd-palette-modal')) { ev.preventDefault(); closeCmdPalette(); return; }
    if (_isOpen('audit-action-sheet')) { ev.preventDefault(); H.closeAuditActionSheet(); return; }
    if (_isOpen('job-profile-modal')) { ev.preventDefault(); H.closeJobProfileModal(); return; }
    if (_isOpen('pentest-gate-modal')) { ev.preventDefault(); H.closePentestGate(); return; }
    if (_isOpen('pdf-modal')) { ev.preventDefault(); H.closePdfReport(); return; }
    if (_isOpen('host-modal')) { ev.preventDefault(); H.closeHostModal(); return; }
    if (_isOpen('sys-modal')) { ev.preventDefault(); H.closeSysModal(); return; }
    if (_isOpen('tools-drawer')) { ev.preventDefault(); H.closeToolsDrawer(); return; }
  }
});

document.addEventListener('paste', (ev) => {
  if (!isTouchKeyboardOpen()) return;
  const inp = document.getElementById('kb-display');
  if (document.activeElement === inp) return;
  const txt = ev.clipboardData ? ev.clipboardData.getData('text') : '';
  if (txt) {
    ev.preventDefault();
    kbType(txt.replace(/[\r\n]+/g, ''));
  }
});

/* Steganography Analyzer. Everything shown comes from the API, and nothing here invents a result or says a file is clean.
   All text is set with textContent. File names and metadata are untrusted and are never interpreted as markup. */
(function () {
  'use strict';
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const num = (n) => Number(n || 0).toLocaleString();
  const when = (iso) => (iso ? new Date(iso).toLocaleString() : 'not yet');
  const size = (n) => (n < 1024 ? num(n) + ' bytes' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
  const hex = (n, w) => '0x' + Number(n).toString(16).padStart(w || 4, '0');

  const STATUS = { uploaded: 'Not analyzed yet', queued: 'Waiting to start', analyzing: 'Analyzing', analyzed: 'Analyzed', failed: 'Failed', cancelled: 'Cancelled' };
  const RISK = { informational: 'Nothing stood out', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical', inconclusive: 'Inconclusive' };
  const SEVERITY = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Information' };
  const CATEGORY = {
    confirmed_embedded: 'Embedded content found', structural_anomaly: 'Structure anomaly', statistical_indicator: 'Statistical indicator',
    possible_stego: 'Possible hidden data', inconclusive: 'Inconclusive',
  };
  const TABS = ['overview', 'findings', 'metadata', 'structure', 'embedded', 'hex'];
  const PAGE = 10;
  const state = { id: null, file: null, tab: 'overview', page: 1, total: 0, timer: null, canWrite: false, canDelete: false, policy: null, hexOffset: 0, loaded: {} };

  async function busy(id, fn) {
    const button = $(id), label = button.textContent;
    button.disabled = true; button.setAttribute('aria-busy', 'true');
    try { await fn(); } finally { button.disabled = false; button.removeAttribute('aria-busy'); button.textContent = label; }
  }
  function fill(id, ...nodes) {
    const box = $(id);
    box.classList.remove('empty', 'error'); box.removeAttribute('role'); box.removeAttribute('aria-busy');
    box.replaceChildren(...nodes);
  }
  const say = (id, text) => { const box = $(id); box.classList.add('empty'); box.classList.remove('error'); box.replaceChildren(document.createTextNode(text)); };
  const row = (label, value) => { const r = el('div', 'settings-row'); r.append(el('span', '', label)); const b = el('b'); if (value instanceof Node) b.append(value); else b.textContent = value; r.append(b); return r; };
  const verdict = (level, text) => { const p = el('p', 'verdict ' + level, text); p.setAttribute('role', 'status'); return p; };
  const note = (text) => el('p', 'muted', text);
  const hash = (value) => { const c = el('code', 'fx-hash', value); return c; };
  const shortHash = (value) => { const c = el('code', '', value.slice(0, 12)); c.title = value; return c; };

  function table(columns, rows) {
    const wrap = el('div', 'table-wrap');
    const t = el('table', 'cp-table');
    const head = t.createTHead().insertRow();
    columns.forEach((c) => { const th = el('th', c.short ? 'ns-short' : 'fx-wide', c.label); th.scope = 'col'; head.append(th); });
    const body = t.createTBody();
    rows.forEach((r) => {
      const tr = body.insertRow();
      columns.forEach((c) => {
        const cell = tr.insertCell();
        cell.className = c.short ? 'ns-short' : 'fx-wide';
        const value = c.cell(r);
        if (value instanceof Node) cell.append(value); else cell.textContent = value == null || value === '' ? 'n/a' : String(value);
      });
    });
    wrap.append(t);
    return wrap;
  }
  const statusFlag = (s) => el('span', 'status-flag ' + (s === 'analyzed' ? 'ok' : s === 'failed' ? 'warn' : ''), STATUS[s] || s);
  const sevTag = (s) => el('span', 'severity-tag ' + s, SEVERITY[s] || s);
  const riskTag = (r) => (r ? el('span', 'severity-tag ' + (r.class === 'informational' || r.class === 'inconclusive' ? 'info' : r.class), RISK[r.class] || r.class) : 'Not analyzed');
  const authHeaders = () => {
    const h = {}, s = window.Session;
    if (s && s.token) { h.Authorization = 'Bearer ' + s.token; if (s.org) h['X-Organization-ID'] = s.org; }
    return h;
  };
  const path = (suffix) => '/forensics/files/' + encodeURIComponent(state.id) + suffix;

  // ---------------------------------------------------------------- rules and totals
  async function loadPolicy() {
    try {
      const p = await request('/forensics/policy');
      state.policy = p; state.canWrite = !!p.can_write; state.canDelete = !!p.can_delete;
      const list = el('ul', 'ns-scope-list');
      p.protections.forEach((t) => list.append(el('li', '', t)));
      const nodes = [];
      if (!p.storage_ready) nodes.push(verdict('bad', 'Uploads are turned off: ' + p.storage_problem));
      nodes.push(list, row('Largest file', p.max_upload_mb + ' MB'), row('Files are kept for', p.retention_days + ' days'),
        row('Time limit per file', p.analysis_seconds + ' seconds'), row('Formats', p.formats.map((f) => f.label).join(', ')),
        row('Engine version', p.engine_version), note('Not built yet: ' + p.not_yet));
      fill('fx-policy', ...nodes);
      const allowed = state.canWrite && p.storage_ready;
      $('fx-upload').disabled = !allowed; $('fx-file').disabled = !allowed;
      $('fx-drop-note').textContent = allowed ? 'PNG, JPEG, BMP, TIFF, WAV, MP3, FLAC, MP4, AVI and PDF. Up to ' + p.max_upload_mb + ' MB each.'
        : (state.canWrite ? 'Uploads are turned off.' : 'Your role can read results but cannot upload files.');
    } catch (e) { err('fx-policy', e); }
  }

  async function loadStats() {
    try {
      const s = await request('/forensics/statistics');
      const by = (o) => Object.keys(o).map((k) => (STATUS[k] || RISK[k] || k) + ': ' + num(o[k])).join(', ') || 'none';
      fill('fx-stats', row('Files stored', num(s.files)), row('Space used', size(s.bytes)), row('Uploaded in the last 24 hours', num(s.last_24h)),
        row('By status', by(s.by_status)), row('By result', by(s.by_risk)), row('Findings by severity', Object.keys(s.findings_by_severity).map((k) => (SEVERITY[k] || k) + ': ' + num(s.findings_by_severity[k])).join(', ') || 'none'));
    } catch (e) { err('fx-stats', e); }
  }

  // ---------------------------------------------------------------- upload
  function sendOne(file, caseId, analyze, onProgress) {
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', api + '/forensics/files');
      const h = authHeaders();
      Object.keys(h).forEach((k) => xhr.setRequestHeader(k, h[k]));
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
      xhr.onload = () => {
        let body = {};
        try { body = JSON.parse(xhr.responseText); } catch (_) { body = {}; }
        if (xhr.status === 401 && window.Auth) window.Auth.open();
        resolve(xhr.status === 201 ? { ok: true, item: body } : { ok: false, message: typeof body.detail === 'string' ? body.detail : 'The upload failed (' + xhr.status + ').' });
      };
      xhr.onerror = () => resolve({ ok: false, message: 'The upload could not reach the server.' });
      const data = new FormData();
      data.append('file', file); data.append('analyze', analyze ? 'true' : 'false');
      if (caseId) data.append('case_id', caseId);
      xhr.send(data);
    });
  }

  async function uploadAll() {
    const files = Array.from($('fx-file').files || []);
    if (!files.length) { toast('Choose at least one file.'); $('fx-file').focus(); return; }
    const limit = state.policy ? state.policy.max_upload_mb * 1048576 : Infinity;
    const progress = $('fx-upload-progress');
    progress.hidden = false;
    const done = [];
    for (let i = 0; i < files.length; i += 1) {
      const f = files[i];
      progress.value = 0;
      if (f.size > limit) { done.push({ name: f.name, ok: false, message: 'Larger than the ' + state.policy.max_upload_mb + ' MB limit.' }); continue; }
      const r = await sendOne(f, $('fx-upload-case').value, $('fx-auto').checked, (v) => { progress.value = v; });
      done.push(Object.assign({ name: f.name }, r));
    }
    progress.hidden = true;
    const list = el('ul', 'fx-outcomes');
    done.forEach((d) => {
      const li = el('li');
      li.append(el('b', '', d.name + ': '));
      if (d.ok) {
        li.append(document.createTextNode('uploaded as ' + d.item.type.toUpperCase() + (d.item.duplicate_of ? '. The same content was uploaded before.' : '.') + (d.item.extension_note ? ' ' + d.item.extension_note : '')));
      } else li.append(document.createTextNode(d.message));
      list.append(li);
    });
    const ok = done.filter((d) => d.ok);
    fill('fx-upload-result', verdict(ok.length === done.length ? 'ok' : 'warn', ok.length + ' of ' + done.length + ' uploaded.'), list);
    $('fx-file').value = '';
    await Promise.all([loadFiles(), loadStats()]);
    if (ok.length === 1) openFile(ok[0].item.id);
  }

  // ---------------------------------------------------------------- file list
  async function loadFiles() {
    const q = new URLSearchParams({ page: state.page, page_size: PAGE });
    [['q', 'fx-q'], ['status', 'fx-f-status'], ['category', 'fx-f-category'], ['risk', 'fx-f-risk']].forEach(([k, id]) => { const v = $(id).value.trim(); if (v) q.set(k, v); });
    try {
      const data = await request('/forensics/files?' + q);
      state.total = data.total;
      if (!data.items.length) { say('fx-files', data.total ? 'No files on this page.' : 'No files match.'); return; }
      fill('fx-files', table([
        { label: 'Name', cell: (f) => f.name }, { label: 'Kind', cell: (f) => f.type.toUpperCase(), short: true },
        { label: 'Size', cell: (f) => size(f.size), short: true }, { label: 'Status', cell: (f) => statusFlag(f.status), short: true },
        { label: 'Result', cell: (f) => riskTag(f.risk), short: true }, { label: 'Uploaded', cell: (f) => when(f.uploaded_at), short: true },
        { label: 'Open', cell: (f) => { const b = el('button', 'secondary', 'Open'); b.type = 'button'; b.setAttribute('aria-label', 'Open ' + f.name); b.addEventListener('click', () => openFile(f.id)); return b; }, short: true },
      ], data.items), el('p', 'ns-page-note', 'Showing ' + ((state.page - 1) * PAGE + 1) + ' to ' + ((state.page - 1) * PAGE + data.items.length) + ' of ' + num(data.total) + '.'));
    } catch (e) { err('fx-files', e); }
  }

  // ---------------------------------------------------------------- one file
  function stopPolling() { if (state.timer) { clearTimeout(state.timer); state.timer = null; } }
  function schedulePoll() {
    stopPolling();
    if (!state.file || !['queued', 'analyzing'].includes(state.file.status)) return;
    state.timer = setTimeout(refreshDetail, 1500);
  }

  async function openFile(id) {
    stopPolling();
    state.id = id; state.loaded = {}; state.hexOffset = 0;
    $('fx-delete-confirm').hidden = true;
    try {
      const f = await request(path(''));
      $('fx-detail').hidden = false;
      renderDetail(f);
      setTab('overview');
      $('fx-detail-title').focus();
      $('fx-detail').scrollIntoView({ block: 'start' });
    } catch (e) { toast(e.message); }
  }

  async function refreshDetail() {
    if (!state.id || !$('forensics').classList.contains('active')) return;
    try {
      const before = state.file && state.file.status;
      const f = await request(path(''));
      renderDetail(f);
      if (before !== f.status && !['queued', 'analyzing'].includes(f.status)) {
        state.loaded = {};
        setTab(state.tab, false);
        loadFiles(); loadStats();
      }
    } catch (e) { stopPolling(); toast(e.message); }
  }

  function renderDetail(f) {
    state.file = f;
    $('fx-detail-title').textContent = f.name;
    const status = [statusFlag(f.status), document.createTextNode(' ' + f.type.toUpperCase() + ', ' + size(f.size) + ', uploaded ' + when(f.uploaded_at))];
    if (f.error) status.push(verdict('bad', f.error));
    $('fx-detail-status').replaceChildren(...status);
    const running = ['queued', 'analyzing'].includes(f.status);
    $('fx-analyze').textContent = f.status === 'uploaded' ? 'Run analysis' : 'Run analysis again';
    $('fx-analyze').hidden = !state.canWrite || running;
    $('fx-cancel').hidden = !state.canWrite || !running;
    $('fx-delete').hidden = !state.canDelete || running;
    $('fx-assign-row').hidden = !state.canWrite;
    $('fx-assign').value = f.case_id || '';
    renderOverview(f);
    schedulePoll();
  }

  function renderOverview(f) {
    if (['queued', 'analyzing'].includes(f.status)) {
      const bar = el('progress', 'progress-meter'); bar.setAttribute('aria-label', 'Analysis in progress');
      fill('fx-overview', el('p', '', f.status === 'queued' ? 'Waiting for a free analysis slot. This page updates by itself.' : 'Analyzing in a separate process. This page updates by itself.'), bar);
      return;
    }
    if (!f.risk) {
      say('fx-overview', f.status === 'uploaded' ? 'This file has not been analyzed yet. Choose Run analysis.' : 'There are no results for this file.');
      return;
    }
    const r = f.risk_detail || {};
    const level = f.risk.class === 'critical' || f.risk.class === 'high' ? 'bad' : (f.risk.class === 'medium' ? 'warn' : '');
    const nodes = [verdict(level, 'Result: ' + RISK[f.risk.class] + (f.risk.class === 'informational' ? '' : ' (score ' + f.risk.score + ')')),
      el('p', '', f.risk.explanation), el('p', 'muted', r.not_established || '')];
    const counts = Object.keys(f.finding_counts || {}).map((k) => (SEVERITY[k] || k) + ': ' + f.finding_counts[k]).join(', ') || 'none';
    nodes.push(row('Detected type', f.detected ? f.detected.label : f.type), row('Findings', counts), row('SHA-256', hash(f.sha256)),
      row('Analyzed', when(f.analyzed_at)), row('Analysis engine', f.engine_version || 'n/a'), row('Stored until', when(f.expires_at)));
    if (f.timed_out) nodes.unshift(verdict('warn', 'The time limit was reached, so this result is partial.'));
    if (r.contributions && r.contributions.length) {
      nodes.push(el('h3', '', 'How the score was reached'), table([
        { label: 'Finding', cell: (c) => c.name }, { label: 'Severity', cell: (c) => sevTag(c.severity), short: true },
        { label: 'Confidence', cell: (c) => c.confidence, short: true }, { label: 'Points', cell: (c) => c.points, short: true },
      ], r.contributions));
    }
    if (f.warnings && f.warnings.length) {
      const ul = el('ul', 'ns-scope-list'); f.warnings.forEach((w) => ul.append(el('li', '', w)));
      nodes.push(el('h3', '', 'Limits of this analysis'), ul);
    }
    fill('fx-overview', ...nodes);
  }

  // ---------------------------------------------------------------- tabs
  function setTab(name, focus) {
    state.tab = name;
    TABS.forEach((t) => {
      const on = t === name;
      const tab = $('fx-tab-' + t);
      tab.setAttribute('aria-selected', on ? 'true' : 'false'); tab.tabIndex = on ? 0 : -1;
      $('fx-panel-' + t).hidden = !on;
      if (on && focus) tab.focus();
    });
    if (!state.id || state.loaded[name]) return;
    state.loaded[name] = true;
    ({ findings: loadFindings, metadata: renderMetadata, structure: loadStructure, embedded: loadEmbedded, hex: loadHex }[name] || (() => {}))();
  }

  document.querySelectorAll('.fx-tab').forEach((tab) => {
    tab.addEventListener('click', () => setTab(tab.dataset.tab));
    tab.addEventListener('keydown', (e) => {
      const i = TABS.indexOf(tab.dataset.tab);
      const next = { ArrowRight: (i + 1) % TABS.length, ArrowLeft: (i + TABS.length - 1) % TABS.length, Home: 0, End: TABS.length - 1 }[e.key];
      if (next == null) return;
      e.preventDefault(); setTab(TABS[next], true);
    });
  });

  const notRun = () => (state.file && state.file.status === 'analyzed' ? null : 'This file has not been analyzed, so there is nothing to show yet.');

  // ---------------------------------------------------------------- findings
  function findingCard(f) {
    const card = el('article', 'fx-finding');
    const head = el('h3', '', f.name + ' ');
    head.append(sevTag(f.severity));
    card.append(head);
    card.append(el('p', 'muted', CATEGORY[f.category] + '. Confidence: ' + f.confidence + '. Method: ' + f.method + '.'
      + (f.offset != null ? ' At byte ' + num(f.offset) + ' (' + hex(f.offset) + ')' + (f.length != null ? ', ' + num(f.length) + ' bytes' : '') + '.' : '')));
    card.append(el('p', '', f.explanation));
    const lim = el('p'); lim.append(el('b', '', 'What this does not show: '), document.createTextNode(f.limitations)); card.append(lim);
    const rec = el('p'); rec.append(el('b', '', 'Suggested next step: '), document.createTextNode(f.recommendation)); card.append(rec);
    const keys = Object.keys(f.evidence || {});
    if (keys.length) {
      const d = el('details'); d.append(el('summary', '', 'Evidence'));
      keys.forEach((k) => { const v = f.evidence[k]; d.append(row(k.replace(/_/g, ' '), v instanceof Object ? JSON.stringify(v) : String(v))); });
      card.append(d);
    }
    if (f.offset != null && state.canWrite) {
      const b = el('button', 'secondary', 'Show in the hex viewer'); b.type = 'button';
      b.addEventListener('click', () => showInHex(f.offset));
      card.append(b);
    }
    return card;
  }

  async function loadFindings() {
    const blocked = notRun();
    if (blocked) { say('fx-findings', blocked); return; }
    try {
      const sev = $('fx-sev').value;
      const data = await request(path('/findings' + (sev ? '?severity=' + encodeURIComponent(sev) : '')));
      if (!data.items.length) {
        say('fx-findings', sev ? 'No findings with that severity.' : 'No findings. These methods found nothing that stands out. That is not the same as the file being clean: this version does not test pixel or sample values.');
        return;
      }
      fill('fx-findings', el('p', 'ns-page-note', num(data.total) + ' finding' + (data.total === 1 ? '' : 's') + ', most serious first.'), ...data.items.map(findingCard));
    } catch (e) { err('fx-findings', e); }
  }

  // ---------------------------------------------------------------- metadata
  function renderMetadata() {
    const blocked = notRun();
    if (blocked) { say('fx-metadata', blocked); return; }
    const m = state.file.metadata || {};
    const keys = Object.keys(m);
    if (!keys.length) { say('fx-metadata', 'No readable metadata was found.'); return; }
    fill('fx-metadata', el('p', 'ns-page-note', 'Text from the file is shown exactly as written and is never treated as markup.'), ...keys.map((k) => row(k.replace(/_/g, ' '), String(m[k]))));
  }

  // ---------------------------------------------------------------- structure
  function entropyChart(profile) {
    const ns = 'http://www.w3.org/2000/svg';
    const width = Math.max(profile.length * 4, 40);
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + width + ' 80'); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('class', 'fx-chart'); svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Entropy of each block of the file, from 0 to 8 bits per byte');
    profile.forEach((p, i) => {
      const h = Math.max(1, (p.entropy / 8) * 78);
      const bar = document.createElementNS(ns, 'rect');
      bar.setAttribute('class', 'fx-bar'); bar.setAttribute('x', String(i * 4)); bar.setAttribute('y', String(80 - h)); bar.setAttribute('width', '3'); bar.setAttribute('height', String(h));
      const t = document.createElementNS(ns, 'title'); t.textContent = 'From byte ' + num(p.offset) + ': ' + p.entropy + ' bits per byte';
      bar.append(t); svg.append(bar);
    });
    return svg;
  }

  async function loadStructure() {
    const blocked = notRun();
    if (blocked) { say('fx-structure', blocked); return; }
    try {
      const s = await request(path('/structure'));
      const nodes = [];
      if (s.entropy_profile.length) {
        const top = s.entropy_profile.reduce((a, b) => (b.entropy > a.entropy ? b : a));
        nodes.push(el('h3', '', 'Entropy across the file'), entropyChart(s.entropy_profile),
          note('Highest block: ' + top.entropy + ' bits per byte at byte ' + num(top.offset) + '. Compressed and encrypted data both read high, and images, audio and video are compressed on purpose, so a high value alone shows nothing.'));
      }
      const shown = s.regions.slice(0, 300);
      nodes.push(el('h3', '', 'Parts of the file'), table([
        { label: 'Start', cell: (r) => hex(r.start), short: true }, { label: 'Bytes', cell: (r) => num(r.length), short: true },
        { label: 'Kind', cell: (r) => r.kind, short: true }, { label: 'Part', cell: (r) => r.label },
        { label: 'Looks like', cell: (r) => (r.nature ? r.nature + ' (' + r.entropy + ')' : '') },
      ], shown), note(s.regions.length > shown.length ? 'Showing the first ' + shown.length + ' of ' + num(s.regions.length) + ' parts.' : num(s.regions.length) + ' parts.'));
      if (s.truncated) nodes.push(note('The file has more parts than are listed.'));
      fill('fx-structure', ...nodes);
    } catch (e) { err('fx-structure', e); }
  }

  // ---------------------------------------------------------------- embedded
  async function loadEmbedded() {
    const blocked = notRun();
    if (blocked) { say('fx-embedded', blocked); return; }
    try {
      const d = await request(path('/embedded'));
      if (!d.items.length) { say('fx-embedded', 'No embedded content was found by signature checks. ' + d.note); return; }
      fill('fx-embedded', el('p', 'ns-page-note', d.note), table([
        { label: 'Kind', cell: (e) => e.kind.toUpperCase(), short: true }, { label: 'Starts at', cell: (e) => num(e.offset) + ' (' + hex(e.offset) + ')', short: true },
        { label: 'Bytes', cell: (e) => num(e.size) + (e.size_known ? '' : ' to the end of the file'), short: true },
        { label: 'Confidence', cell: (e) => e.confidence, short: true }, { label: 'Where', cell: (e) => e.location },
        { label: 'Why it was accepted', cell: (e) => e.validation }, { label: 'SHA-256', cell: (e) => shortHash(e.sha256), short: true },
        { label: 'Status', cell: (e) => (e.extraction_status === 'not_extracted' ? 'Not extracted' : e.extraction_status), short: true },
        { label: 'Show', cell: (e) => { if (!state.canWrite) return 'n/a'; const b = el('button', 'secondary', 'Hex'); b.type = 'button'; b.setAttribute('aria-label', 'Show ' + e.kind + ' at byte ' + e.offset + ' in the hex viewer'); b.addEventListener('click', () => showInHex(e.offset)); return b; }, short: true },
      ], d.items));
    } catch (e) { err('fx-embedded', e); }
  }

  // ---------------------------------------------------------------- hex viewer
  function showInHex(offset) {
    $('fx-hex-offset').value = Math.max(0, offset - (offset % 16));
    state.loaded.hex = true;
    setTab('hex', true);
    loadHex();
  }

  async function loadHex() {
    if (!state.canWrite) { say('fx-hex', 'Your role can read results but not the raw bytes.'); return; }
    const offset = Math.max(0, parseInt($('fx-hex-offset').value, 10) || 0), length = parseInt($('fx-hex-length').value, 10);
    try {
      const d = await request(path('/hex?offset=' + offset + '&length=' + length));
      state.hexOffset = d.offset;
      if (!d.rows.length) { say('fx-hex', 'That position is past the end of the file, which has ' + num(d.total_size) + ' bytes.'); return; }
      fill('fx-hex', table([
        { label: 'Offset', cell: (r) => { const c = el('code', '', hex(r.offset, 8)); return c; }, short: true },
        { label: 'Bytes', cell: (r) => el('code', 'fx-bytes', r.hex) }, { label: 'Text', cell: (r) => el('code', 'fx-bytes', r.ascii), short: true },
        { label: 'Part', cell: (r) => r.region },
      ], d.rows), el('p', 'ns-page-note', 'Bytes ' + num(d.offset) + ' to ' + num(d.offset + d.length - 1) + ' of ' + num(d.total_size) + '.'));
    } catch (e) { err('fx-hex', e); }
  }

  async function searchFile() {
    const query = $('fx-find').value.trim();
    if (!query) { toast('Enter something to search for.'); $('fx-find').focus(); return; }
    try {
      const d = await request(path('/search?query=' + encodeURIComponent(query) + '&mode=' + $('fx-find-mode').value));
      if (!d.hits.length) { say('fx-hits', 'Not found.'); return; }
      const list = el('div', 'button-row');
      d.hits.forEach((h) => { const b = el('button', 'secondary', 'Byte ' + num(h) + ' (' + hex(h) + ')'); b.type = 'button'; b.addEventListener('click', () => showInHex(h)); list.append(b); });
      fill('fx-hits', el('p', 'ns-page-note', d.hits.length + (d.more ? ' or more' : '') + ' match' + (d.hits.length === 1 && !d.more ? '' : 'es') + '.'), list);
    } catch (e) { err('fx-hits', e); }
  }

  // ---------------------------------------------------------------- cases
  async function loadCases() {
    try {
      const d = await request('/forensics/cases');
      ['fx-upload-case', 'fx-assign'].forEach((id) => {
        const sel = $(id), keep = sel.value;
        sel.replaceChildren(new Option('No case', ''));
        d.items.forEach((c) => sel.append(new Option(c.name, c.id)));
        sel.value = keep && d.items.some((c) => c.id === keep) ? keep : '';
      });
      if (state.file) $('fx-assign').value = state.file.case_id || '';
      if (!d.items.length) { say('fx-cases', 'No cases yet.'); return; }
      fill('fx-cases', table([
        { label: 'Case', cell: (c) => c.name }, { label: 'Files', cell: (c) => c.files, short: true }, { label: 'Created', cell: (c) => when(c.created_at), short: true },
        { label: 'Open', cell: (c) => { const b = el('button', 'secondary', 'Open'); b.type = 'button'; b.setAttribute('aria-label', 'Open case ' + c.name); b.addEventListener('click', () => openCase(c.id)); return b; }, short: true },
      ], d.items));
    } catch (e) { err('fx-cases', e); }
  }

  let caseId = null;
  async function openCase(id) {
    caseId = id;
    try {
      const c = await request('/forensics/cases/' + encodeURIComponent(id));
      $('fx-case-detail').hidden = false;
      $('fx-case-title').textContent = c.name;
      const nodes = [];
      if (c.description) nodes.push(note(c.description));
      nodes.push(el('h4', '', 'Files'));
      nodes.push(c.files.length ? table([
        { label: 'Name', cell: (f) => f.name }, { label: 'Status', cell: (f) => statusFlag(f.status), short: true }, { label: 'Result', cell: (f) => riskTag(f.risk), short: true },
        { label: 'Open', cell: (f) => { const b = el('button', 'secondary', 'Open'); b.type = 'button'; b.setAttribute('aria-label', 'Open ' + f.name); b.addEventListener('click', () => openFile(f.id)); return b; }, short: true },
      ], c.files) : note('No files in this case yet.'));
      nodes.push(el('h4', '', 'Notes'));
      if (c.notes.length) { const ul = el('ul', 'fx-notes'); c.notes.forEach((n) => { const li = el('li'); li.append(el('span', 'muted', when(n.created_at) + ': '), document.createTextNode(n.text)); ul.append(li); }); nodes.push(ul); } else nodes.push(note('No notes yet.'));
      fill('fx-case-body', ...nodes);
      $('fx-case-title').focus();
    } catch (e) { toast(e.message); }
  }

  // ---------------------------------------------------------------- buttons
  $('fx-upload').addEventListener('click', () => busy('fx-upload', uploadAll));
  $('fx-apply').addEventListener('click', () => busy('fx-apply', async () => { state.page = 1; await loadFiles(); toast(num(state.total) + (state.total === 1 ? ' file matches.' : ' files match.')); }));
  $('fx-refresh').addEventListener('click', () => busy('fx-refresh', async () => { await Promise.all([loadFiles(), loadStats(), loadCases()]); toast('Refreshed.'); }));
  $('fx-prev').addEventListener('click', () => { if (state.page > 1) { state.page -= 1; loadFiles(); } else toast('This is the first page.'); });
  $('fx-next').addEventListener('click', () => { if (state.page * PAGE < state.total) { state.page += 1; loadFiles(); } else toast('This is the last page.'); });
  $('fx-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('fx-apply').click(); });
  $('fx-sev').addEventListener('change', loadFindings);
  $('fx-hex-go').addEventListener('click', loadHex);
  $('fx-hex-prev').addEventListener('click', () => { $('fx-hex-offset').value = Math.max(0, state.hexOffset - parseInt($('fx-hex-length').value, 10)); loadHex(); });
  $('fx-hex-next').addEventListener('click', () => { $('fx-hex-offset').value = state.hexOffset + parseInt($('fx-hex-length').value, 10); loadHex(); });
  $('fx-find-go').addEventListener('click', searchFile);
  $('fx-find').addEventListener('keydown', (e) => { if (e.key === 'Enter') searchFile(); });

  $('fx-analyze').addEventListener('click', () => busy('fx-analyze', async () => {
    try { await request(path('/analyze'), { method: 'POST' }); state.loaded = {}; await refreshDetail(); loadFiles(); } catch (e) { toast(e.message); }
  }));
  $('fx-cancel').addEventListener('click', () => busy('fx-cancel', async () => {
    try { await request(path('/cancel'), { method: 'POST' }); toast('Cancelling.'); schedulePoll(); } catch (e) { toast(e.message); }
  }));
  $('fx-delete').addEventListener('click', () => { $('fx-delete-confirm').hidden = false; $('fx-delete-no').focus(); });
  $('fx-delete-no').addEventListener('click', () => { $('fx-delete-confirm').hidden = true; $('fx-delete').focus(); });
  $('fx-delete-yes').addEventListener('click', () => busy('fx-delete-yes', async () => {
    try {
      await request(path(''), { method: 'DELETE' });
      stopPolling(); state.id = null; state.file = null;
      $('fx-detail').hidden = true; $('fx-delete-confirm').hidden = true;
      toast('File deleted.');
      await Promise.all([loadFiles(), loadStats(), loadCases()]);
      $('fx-refresh').focus();
    } catch (e) { toast(e.message); }
  }));
  $('fx-assign-go').addEventListener('click', () => busy('fx-assign-go', async () => {
    try { await request(path('/assign'), form({ case_id: $('fx-assign').value || null })); toast('Case saved.'); await Promise.all([loadCases(), loadFiles()]); } catch (e) { toast(e.message); }
  }));
  $('fx-case-create').addEventListener('click', () => busy('fx-case-create', async () => {
    const name = $('fx-case-name').value.trim();
    if (!name) { toast('Give the case a name.'); $('fx-case-name').focus(); return; }
    try {
      const c = await request('/forensics/cases', form({ name, description: $('fx-case-desc').value.trim() || null }));
      $('fx-case-name').value = ''; $('fx-case-desc').value = '';
      await loadCases(); toast('Case created.'); openCase(c.id);
    } catch (e) { toast(e.message); }
  }));
  $('fx-note-add').addEventListener('click', () => busy('fx-note-add', async () => {
    const text = $('fx-note').value.trim();
    if (!caseId || !text) { toast('Write a note first.'); $('fx-note').focus(); return; }
    try { await request('/forensics/cases/' + encodeURIComponent(caseId) + '/notes', form({ text })); $('fx-note').value = ''; await openCase(caseId); toast('Note saved.'); } catch (e) { toast(e.message); }
  }));

  // Drag and drop onto the upload area, in addition to the file chooser.
  const drop = $('fx-drop');
  ['dragenter', 'dragover'].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add('dragging'); }));
  ['dragleave', 'drop'].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove('dragging'); }));
  drop.addEventListener('drop', (e) => {
    if (!state.canWrite || $('fx-file').disabled) return;
    if (e.dataTransfer && e.dataTransfer.files.length) { $('fx-file').files = e.dataTransfer.files; toast(e.dataTransfer.files.length + ' file(s) ready to upload.'); }
  });
  $('fx-file').addEventListener('change', () => { const n = $('fx-file').files.length; if (n) $('fx-drop-note').textContent = n + ' file(s) chosen. Select Upload to continue.'; });

  // Load the page data when it is opened, and stop polling when it is left.
  const onOpen = () => { loadPolicy().then(() => { loadStats(); loadCases(); loadFiles(); if (state.id) refreshDetail(); }); };
  document.querySelectorAll('[data-view="forensics"], [data-open="forensics"]').forEach((b) => b.addEventListener('click', onOpen));
  document.querySelectorAll('.nav[data-view]').forEach((b) => b.addEventListener('click', () => { if (b.dataset.view !== 'forensics') stopPolling(); }));
  window.addEventListener('hashchange', () => { if (location.hash === '#forensics') onOpen(); });
  if (location.hash === '#forensics') onOpen();
  window.Forensics = { reload: onOpen };
})();

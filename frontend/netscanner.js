/* Network Scanner. Everything shown comes from the API; nothing here invents progress or results. All text is set with textContent. */
(function () {
  'use strict';
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const num = (n) => Number(n || 0).toLocaleString();
  const when = (iso) => (iso ? new Date(iso).toLocaleString() : 'not yet');
  const STATUS = { queued: 'Queued', running: 'Running', completed: 'Completed', failed: 'Failed', cancelled: 'Cancelled' };
  const PAGE = 50;
  const state = { scanId: null, scan: null, timer: null, offset: 0, total: 0, canScan: false };

  function missing(message, field) {
    toast(message);
    const input = $(field);
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    input.addEventListener('input', () => input.removeAttribute('aria-invalid'), { once: true });
    input.addEventListener('change', () => input.removeAttribute('aria-invalid'), { once: true });
  }

  // Like run(), but without the loading skeleton: the scan panel holds several result areas that must stay put.
  async function busy(id, fn) {
    const button = $(id), label = button.textContent;
    button.disabled = true; button.setAttribute('aria-busy', 'true');
    try { await fn(); } finally { button.disabled = false; button.removeAttribute('aria-busy'); button.textContent = label; }
  }

  function fill(id, ...nodes) {
    const box = $(id);
    box.classList.remove('empty', 'error');
    box.removeAttribute('role');
    box.removeAttribute('aria-busy');
    box.replaceChildren(...nodes);
  }
  const say = (id, text) => { const box = $(id); box.classList.add('empty'); box.classList.remove('error'); box.replaceChildren(document.createTextNode(text)); };
  const row = (label, value) => { const r = el('div', 'settings-row'); r.append(el('span', '', label), el('b', '', value)); return r; };
  const verdict = (level, text) => { const p = el('p', 'verdict ' + level, text); p.setAttribute('role', 'status'); return p; };

  function table(columns, rows) {
    const wrap = el('div', 'table-wrap');
    const t = el('table', 'cp-table');
    const head = t.createTHead().insertRow();
    columns.forEach((c) => { const th = el('th', c.short ? 'ns-short' : '', c.label); th.scope = 'col'; head.append(th); });
    const body = t.createTBody();
    rows.forEach((r) => {
      const tr = body.insertRow();
      columns.forEach((c) => {
        const cell = tr.insertCell();
        if (c.short) cell.className = 'ns-short';
        const value = c.cell(r);
        if (value instanceof Node) cell.append(value); else cell.textContent = value == null || value === '' ? 'n/a' : String(value);
      });
    });
    wrap.append(t);
    return wrap;
  }

  const statusFlag = (status) => el('span', 'status-flag ' + (status === 'completed' ? 'ok' : status === 'failed' ? 'warn' : ''), STATUS[status] || status);
  const stateFlag = (value) => el('span', 'ns-state ' + value, value);

  // ---------------------------------------------------------------- scope and limits
  const MODE_TEXT = {
    'private-networks': 'Private networks only. A public address needs a range that an administrator has approved.',
    allowlist: 'Only ranges that an administrator has approved.',
    locked: 'Locked. An administrator must approve scan ranges before anything can be scanned.',
  };

  async function loadPolicy() {
    try {
      const p = await request('/network/policy');
      if (p.mode === 'misconfigured') { fill('ns-policy', verdict('bad', p.error)); state.canScan = false; return; }
      state.canScan = !!p.can_scan;
      $('ns-start').disabled = !state.canScan;
      $('ns-auth-text').textContent = p.authorization_statement;
      const list = el('ul', 'ns-scope-list');
      (p.always_blocked || []).forEach((t) => list.append(el('li', '', t)));
      fill('ns-policy',
        row('Who can be scanned', MODE_TEXT[p.mode] || p.mode),
        row('Approved ranges', p.allowed_ranges.length ? p.allowed_ranges.join(', ') : 'none listed'),
        row('Loopback (this computer)', p.loopback_allowed ? 'Allowed for testing' : 'Not allowed'),
        row('Size of one scan', num(p.limits.max_hosts) + ' addresses, ' + num(p.limits.max_ports) + ' ports, ' + num(p.limits.max_probes) + ' connection attempts'),
        row('Scans at the same time', num(p.limits.max_active_scans) + ' per organization, ' + num(p.limits.max_scans_per_hour) + ' per hour'),
        row('Time limit and history', Math.round(p.max_seconds / 60) + ' minutes per scan, results kept ' + p.retention_days + ' days'),
        row('Your role', p.your_role + (state.canScan ? '' : '. You can read scans but not start them.')),
        el('p', 'muted', 'Never scannable, whatever the settings:'), list);
    } catch (e) { fill('ns-policy', verdict('bad', 'Could not load the scan rules: ' + e.message)); }
  }

  // ---------------------------------------------------------------- new scan
  const targetsFromForm = () => $('ns-targets').value.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean);
  const scopeBody = () => ({ targets: targetsFromForm(), ports: $('ns-ports').value.trim() || 'top', discovery: $('ns-discovery').value });

  $('ns-check').addEventListener('click', () => run('ns-check', async () => {
    if (!targetsFromForm().length) return missing('Add at least one target', 'ns-targets');
    try {
      const r = await request('/network/targets/validate', form(scopeBody()));
      if (!r.ok) { fill('ns-check-result', verdict('bad', r.error)); return; }
      fill('ns-check-result',
        verdict('ok', 'In scope: ' + num(r.addresses) + ' address(es), ' + num(r.ports) + ' port(s), at most ' + num(r.max_connection_attempts) + ' connection attempts.'),
        table([{ label: 'Target', cell: (t) => t.raw }, { label: 'Kind', cell: (t) => t.kind }, { label: 'Addresses', cell: (t) => num(t.addresses) }], r.targets));
    } catch (e) { err('ns-check-result', e); }
  }));

  $('ns-start').addEventListener('click', () => run('ns-start', async () => {
    if (!$('ns-name').value.trim()) return missing('Give the scan a name', 'ns-name');
    if (!targetsFromForm().length) return missing('Add at least one target', 'ns-targets');
    if (!$('ns-auth-by').value.trim()) return missing('Enter the name of the person who authorized this scan', 'ns-auth-by');
    if (!$('ns-auth-confirm').checked) return missing('Confirm that you are authorized to scan these targets', 'ns-auth-confirm');
    const payload = {
      ...scopeBody(), name: $('ns-name').value.trim(), timeout: Number($('ns-timeout').value), rate: Number($('ns-rate').value),
      concurrency: Number($('ns-conc').value), store_closed: $('ns-store-closed').checked,
      authorization: { confirmed: true, authorized_by: $('ns-auth-by').value.trim(), reference: $('ns-auth-ref').value.trim() || null },
    };
    try {
      const scan = await request('/network/scans', form(payload));
      say('ns-check-result', 'Scan started. Follow it in the details below.');
      toast('Scan started');
      await refreshList();
      openScan(scan.id);
    } catch (e) { err('ns-check-result', e); }
  }));

  // ---------------------------------------------------------------- history
  async function refreshList() {
    try {
      const data = await request('/network/scans?limit=25');
      if (!data.items.length) { say('ns-scans', 'No scans yet. Start one above.'); return; }
      const open = (scan) => { const b = el('button', 'secondary', 'View'); b.type = 'button'; b.setAttribute('aria-label', 'View scan ' + scan.name); b.addEventListener('click', () => openScan(scan.id)); return b; };
      fill('ns-scans', table([
        { label: 'Name', cell: (s) => s.name },
        { label: 'Scope', cell: (s) => (s.targets || []).join(', ') },
        { label: 'Status', cell: (s) => statusFlag(s.status) },
        { label: 'Hosts up', cell: (s) => num(s.progress.hosts_up) },
        { label: 'Open ports', cell: (s) => num(s.progress.open_ports) },
        { label: 'Started', cell: (s) => when(s.started_at || s.created_at) },
        { label: 'Details', cell: open },
      ], data.items), el('p', 'ns-page-note', 'Showing ' + data.items.length + ' of ' + num(data.total) + ' scans, newest first.'));
    } catch (e) { err('ns-scans', e); }
  }
  $('ns-refresh').addEventListener('click', () => run('ns-refresh', async () => { await refreshList(); toast('Scan list updated'); }));

  // ---------------------------------------------------------------- one scan
  function stopPolling() { clearInterval(state.timer); state.timer = null; }

  function openScan(id) {
    stopPolling();
    state.scanId = id; state.offset = 0;
    $('ns-detail').hidden = false;
    $('ns-detail').scrollIntoView({ block: 'start' });
    loadScan(true);
  }

  function phaseText(scan) {
    const p = scan.progress;
    if (scan.status === 'queued') return 'Waiting for a free worker.';
    if (scan.phase === 'discovery') return 'Discovery: ' + num(p.units_done) + ' of ' + num(p.units_total) + ' addresses checked, ' + num(p.hosts_up) + ' responding.';
    if (scan.phase === 'port_scan') return 'Port scan: ' + num(p.units_done) + ' of ' + num(p.units_total) + ' connection attempts made, ' + num(p.open_ports) + ' open ports so far.';
    if (scan.phase === 'finalizing') return 'Looking up host names and saving the results.';
    if (scan.status === 'running') return 'Starting.';
    return 'Finished. ' + num(p.ports_checked) + ' ports checked, ' + num(p.hosts_up) + ' hosts responded, ' + num(p.open_ports) + ' open ports.';
  }

  function showScan(scan) {
    $('ns-detail-title').textContent = scan.name;
    fill('ns-detail-status', statusFlag(scan.status), el('span', 'muted', ' ' + (scan.targets || []).join(', ')));
    const progress = $('ns-progress');
    const active = scan.status === 'running' && scan.progress.units_total > 0;
    if (active) { progress.max = scan.progress.units_total; progress.value = scan.progress.units_done; }
    else if (scan.status === 'completed') { progress.max = 1; progress.value = 1; }
    else { progress.max = 1; progress.removeAttribute('value'); }
    $('ns-progress-label').textContent = phaseText(scan);
    const facts = [
      row('Addresses in scope', num(scan.progress.addresses_total)),
      row('Hosts responding', num(scan.progress.hosts_up)),
      row('Ports checked', num(scan.progress.ports_checked)),
      row('Open ports', num(scan.progress.open_ports)),
      row('Started', when(scan.started_at)),
      row('Time taken', Math.round(scan.elapsed_seconds) + ' seconds'),
      row('Authorized by', scan.authorization.authorized_by + (scan.authorization.reference ? ' (' + scan.authorization.reference + ')' : '')),
      row('Settings', 'ports ' + scan.ports + ', ' + scan.config.rate + ' per second, ' + scan.config.concurrency + ' parallel, timeout ' + scan.config.timeout + ' s' + (scan.config.timeout_used > scan.config.timeout ? ' (' + scan.config.timeout_used + ' s used on this system)' : '')),
    ];
    if (scan.error) facts.push(verdict('bad', scan.error));
    $('ns-detail-facts').replaceChildren(...facts);
    $('ns-cancel').hidden = !scan.can_cancel || !state.canScan;
    $('ns-results-note').textContent = scan.can_cancel ? 'Results are saved when the scan ends.' : 'Results saved by this scan.';
  }

  async function loadScan(first) {
    const id = state.scanId;
    try {
      const scan = await request('/network/scans/' + id);
      if (id !== state.scanId) return;
      state.scan = scan;
      showScan(scan);
      if (scan.can_cancel) {
        if (!state.timer) state.timer = setInterval(() => { if (!document.hidden && $('netscanner').classList.contains('active')) loadScan(false); }, 2000);
      } else {
        const wasPolling = !!state.timer;
        stopPolling();
        if (first || wasPolling) { await Promise.all([loadHosts(), loadPorts()]); refreshList(); }
      }
    } catch (e) { stopPolling(); fill('ns-detail-status', verdict('bad', 'Could not load this scan: ' + e.message)); }
  }

  $('ns-cancel').addEventListener('click', () => busy('ns-cancel', async () => {
    try { await request('/network/scans/' + state.scanId + '/cancel', { method: 'POST' }); toast('Cancelling the scan'); await loadScan(false); refreshList(); }
    catch (e) { toast(e.message); }
  }));

  async function loadHosts() {
    try {
      const data = await request('/network/scans/' + state.scanId + '/hosts?limit=200');
      if (!data.items.length) { say('ns-hosts', 'No host answered during this scan.'); return; }
      const counts = (h) => h.ports.open + ' open, ' + h.ports.closed + ' closed, ' + h.ports.filtered + ' filtered';
      fill('ns-hosts', table([
        { label: 'Address', cell: (h) => h.ip , short: true }, { label: 'Host name', cell: (h) => h.hostname, short: true },
        { label: 'MAC address', cell: (h) => h.mac , short: true }, { label: 'Status', cell: (h) => h.status , short: true },
        { label: 'Found by', cell: (h) => h.discovery_method }, { label: 'Ports', cell: counts },
        { label: 'Last seen', cell: (h) => when(h.observed_at) },
      ], data.items), el('p', 'ns-page-note', num(data.total) + ' host(s). A MAC address only appears for hosts on the same network segment as this computer.'));
    } catch (e) { err('ns-hosts', e); }
  }

  async function loadPorts() {
    const q = new URLSearchParams({ limit: String(PAGE), offset: String(state.offset) });
    if ($('ns-f-state').value) q.set('state', $('ns-f-state').value);
    if ($('ns-f-ip').value.trim()) q.set('ip', $('ns-f-ip').value.trim());
    if ($('ns-f-port').value) q.set('port', $('ns-f-port').value);
    try {
      const data = await request('/network/scans/' + state.scanId + '/ports?' + q);
      state.total = data.total;
      $('ns-prev').disabled = state.offset === 0;
      $('ns-next').disabled = state.offset + PAGE >= data.total;
      if (!data.items.length) { say('ns-ports-table', data.total ? 'No ports on this page.' : 'No ports match. Closed and filtered ports are counted per host unless you chose to save them.'); return; }
      const service = (p) => (p.service ? p.service + ' (' + p.service_confidence + ' confidence, by ' + p.identification_method + ')' : 'not identified');
      const banner = (p) => (p.banner ? el('span', 'ns-banner', p.banner) : 'none');
      fill('ns-ports-table', table([
        { label: 'Address', cell: (p) => p.ip , short: true }, { label: 'Port', cell: (p) => p.port + '/' + p.protocol , short: true },
        { label: 'State', cell: (p) => stateFlag(p.state) , short: true }, { label: 'Service', cell: service },
        { label: 'Banner seen', cell: banner }, { label: 'Evidence', cell: (p) => p.evidence },
      ], data.items), el('p', 'ns-page-note', 'Showing ' + (state.offset + 1) + ' to ' + (state.offset + data.items.length) + ' of ' + num(data.total) + '.'));
    } catch (e) { err('ns-ports-table', e); }
  }

  $('ns-f-apply').addEventListener('click', () => busy('ns-f-apply', async () => { state.offset = 0; await loadPorts(); }));
  $('ns-prev').addEventListener('click', () => { state.offset = Math.max(0, state.offset - PAGE); loadPorts(); });
  $('ns-next').addEventListener('click', () => { if (state.offset + PAGE < state.total) { state.offset += PAGE; loadPorts(); } });

  // Load the page data when it is opened, and again after sign-in changes the organization.
  const onOpen = () => { loadPolicy(); refreshList(); };
  document.querySelectorAll('[data-view="netscanner"], [data-open="netscanner"]').forEach((b) => b.addEventListener('click', onOpen));
  window.addEventListener('hashchange', () => { if (location.hash === '#netscanner') onOpen(); });
  if (location.hash === '#netscanner') onOpen();
  window.NetworkScanner = { reload: onOpen };
})();

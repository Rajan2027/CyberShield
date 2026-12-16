'use strict';
// Control-plane view. Everything is rendered with textContent / createElement so server data can
// never be interpreted as HTML (the page also runs under a strict CSP with no inline script).
(function () {
  const $ = (id) => document.getElementById(id);
  let token = null;       // in memory only: never persisted to browser storage
  let session = null;

  async function call(path, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
    if (token) headers.Authorization = 'Bearer ' + token;
    const response = await fetch('/api' + path, Object.assign({}, options, { headers }));
    const raw = await response.text();
    let data = {};
    try { data = raw ? JSON.parse(raw) : {}; } catch (e) { data = { detail: raw || response.statusText }; }
    if (!response.ok) throw new Error(typeof errorText === 'function' ? errorText(data, response) : (data.detail || response.statusText));
    return data;
  }
  const org = () => $('cp-org').value;
  const say = (id, text) => { const el = $(id); el.textContent = text; el.classList.toggle('empty', !text); };

  function fill(select, rows, label) {
    select.replaceChildren();
    rows.forEach((row) => { const o = document.createElement('option'); o.value = row.id; o.textContent = label(row); select.appendChild(o); });
  }

  function table(rows, columns, onClick) {
    const t = document.createElement('table');
    t.className = 'cp-table';
    const head = t.createTHead().insertRow();
    columns.forEach((c) => { const th = document.createElement('th'); th.textContent = c[0]; head.appendChild(th); });
    const body = t.createTBody();
    rows.forEach((row) => {
      const tr = body.insertRow();
      columns.forEach((c) => { tr.insertCell().textContent = row[c[1]] == null ? 'n/a' : String(row[c[1]]); });
      if (onClick) { tr.classList.add('clickable'); tr.addEventListener('click', () => onClick(row)); }
    });
    return t;
  }

  async function loadAgents() {
    const { agents } = await call(`/organizations/${org()}/agents`);
    const box = $('cp-agents');
    box.replaceChildren();
    box.classList.toggle('empty', agents.length === 0);
    if (!agents.length) box.textContent = 'No agents enrolled yet.';
    else {
      box.appendChild(table(agents, [['Name', 'name'], ['Status', 'status'], ['Version', 'agent_version'], ['Last seen', 'last_seen_at']]));
      const row = document.createElement('div');
      row.className = 'inline-form';
      const pick = document.createElement('select');
      pick.id = 'cp-revoke-agent';
      fill(pick, agents.filter((a) => a.status !== 'revoked'), (a) => a.name);
      const btn = document.createElement('button');
      btn.className = 'secondary'; btn.id = 'cp-revoke'; btn.textContent = 'Revoke agent';
      btn.addEventListener('click', async () => {
        if (!pick.value || !window.confirm('Revoke this agent? It will stop receiving jobs immediately.')) return;
        try { await call(`/organizations/${org()}/agents/${pick.value}/revoke`, { method: 'POST', body: '{}' }); toast('Agent revoked'); await loadAgents(); }
        catch (e) { toast(e.message); }
      });
      row.append(pick, btn);
      box.appendChild(row);
    }
    const active = agents.filter((a) => a.status === 'active');
    fill($('cp-job-agent'), active, (a) => a.name);
    fill($('cp-jobs-agent'), agents, (a) => `${a.name} (${a.status})`);
    if (agents.length) await loadJobs();
  }

  async function loadJobs() {
    const agent = $('cp-jobs-agent').value;
    if (!agent) return;
    const { jobs } = await call(`/organizations/${org()}/agents/${agent}/jobs`);
    const box = $('cp-jobs');
    box.replaceChildren();
    if (!jobs.length) { box.textContent = 'No jobs for this agent.'; return; }
    box.appendChild(table(jobs, [['Capability', 'capability'], ['Status', 'status'], ['Created', 'created_at'], ['Expires', 'expires_at']], showJob));
  }

  async function showJob(job) {
    try {
      const detail = await call(`/organizations/${org()}/jobs/${job.id}`);
      say('cp-job-detail', JSON.stringify(detail, null, 2));
    } catch (e) { say('cp-job-detail', e.message); }
  }

  // Draw the QR code (rows of 0 and 1) with a four-module white border, black on white so scanners read it in any theme.
  function drawQr(rows) {
    const c = $('cp-2fa-qr');
    if (!rows || !rows.length) { c.hidden = true; return; }
    const quiet = 4, n = rows.length + quiet * 2, scale = Math.max(3, Math.floor(240 / n));
    c.width = c.height = n * scale;
    const g = c.getContext('2d');
    g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.fillStyle = '#000';
    rows.forEach((row, y) => { for (let x = 0; x < row.length; x++) if (row[x] === '1') g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale); });
    c.hidden = false;
  }

  async function load2fa() {
    try {
      const s = await call('/auth/2fa/status');
      $('cp-2fa-status').textContent = s.enabled ? `Two-factor is on. ${s.recovery_codes_left} recovery codes left.` : 'Two-factor is off.';
      $('cp-2fa-setup').hidden = s.enabled; $('cp-2fa-disable-box').hidden = !s.enabled; $('cp-2fa-setup-box').hidden = true;
    } catch (e) { $('cp-2fa-status').textContent = e.message; }
  }

  let pending = null;
  function closeAct() { pending = null; $('cp-act-box').hidden = true; $('cp-act-pass').value = ''; }
  function openAct(kind, member) {
    pending = { kind, member };
    const who = member.display_name || member.email;
    $('cp-act-title').firstChild.textContent = kind === 'password' ? `Set a temporary password for ${who}` : `Turn off two-factor for ${who}`;
    $('cp-act-text').textContent = kind === 'password'
      ? 'They are signed out everywhere and must sign in with this password. Tell them through a separate channel, and ask them to change it.'
      : 'Use this only if they lost their phone and recovery codes and you have confirmed who they are. They are signed out everywhere.';
    $('cp-act-pass-wrap').hidden = kind !== 'password';
    $('cp-act-box').hidden = false;
    (kind === 'password' ? $('cp-act-pass') : $('cp-act-confirm')).focus();
  }
  $('cp-act-cancel').addEventListener('click', closeAct);
  $('cp-act-confirm').addEventListener('click', async () => {
    if (!pending) return;
    const { kind, member } = pending;
    try {
      if (kind === 'password') {
        const pw = $('cp-act-pass').value;
        if (pw.length < 12) { say('cp-m-result', 'Enter a temporary password of at least 12 characters.'); $('cp-act-pass').focus(); return; }
        await call(`/organizations/${org()}/members/${member.user_id}/reset-password`, { method: 'POST', body: JSON.stringify({ new_password: pw }) });
        say('cp-m-result', `Password reset for ${member.email}. They were signed out.`);
      } else {
        await call(`/organizations/${org()}/members/${member.user_id}/reset-2fa`, { method: 'POST' });
        say('cp-m-result', `Two-factor turned off for ${member.email}. They were signed out.`);
      }
      closeAct();
    } catch (e) { say('cp-m-result', e.message); }
  });

  function showLink(link, note) {
    $('cp-link-value').value = new URL(link, location.origin).href;
    $('cp-link-note').textContent = note;
    $('cp-link-box').hidden = false;
    $('cp-link-value').focus(); $('cp-link-value').select();
  }
  $('cp-link-copy').addEventListener('click', async () => {
    const field = $('cp-link-value');
    try { await navigator.clipboard.writeText(field.value); toast('Link copied'); }
    catch (e) { field.focus(); field.select(); toast('Press Ctrl+C to copy the link'); }
  });

  async function loadInvites() {
    const box = $('cp-invites');
    try {
      const { invitations } = await call(`/organizations/${org()}/invitations`);
      if (!invitations.length) { say('cp-invites', 'No pending invitations.'); return; }
      const t = table(invitations, [['Email', 'email'], ['Role', 'role'], ['Expires', 'expires_at']]);
      t.tHead.rows[0].appendChild(Object.assign(document.createElement('th'), { textContent: 'Actions' }));
      invitations.forEach((inv, i) => {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'secondary'; b.textContent = 'Revoke';
        b.setAttribute('aria-label', `Revoke invitation for ${inv.email}`);
        b.addEventListener('click', async () => {
          try { await call(`/organizations/${org()}/invitations/${inv.id}`, { method: 'DELETE' }); say('cp-i-result', `Invitation for ${inv.email} revoked.`); loadInvites(); }
          catch (e) { say('cp-i-result', e.message); }
        });
        t.tBodies[0].rows[i].insertCell().appendChild(b);
      });
      box.classList.remove('empty'); box.replaceChildren(t);
    } catch (e) { say('cp-invites', e.message); }
  }
  $('cp-i-add').addEventListener('click', async () => {
    const email = $('cp-i-email').value.trim();
    if (!email) { say('cp-i-result', 'Enter the email address to invite.'); $('cp-i-email').focus(); return; }
    try {
      const r = await call(`/organizations/${org()}/invitations`, { method: 'POST', body: JSON.stringify({ email, role: $('cp-i-role').value }) });
      $('cp-i-email').value = '';
      if (r.emailed) { $('cp-link-box').hidden = true; say('cp-i-result', `Invitation emailed to ${r.email} as ${r.role}.`); }
      else { say('cp-i-result', `Invitation created for ${r.email} as ${r.role}. Email is not set up on this server, so send them the link yourself.`); showLink(r.link, 'Shown once. It works once and expires in 72 hours.'); }
      loadInvites();
    } catch (e) { say('cp-i-result', e.message); }
  });

  async function resetLink(m) {
    try {
      const r = await call(`/organizations/${org()}/members/${m.user_id}/reset-link`, { method: 'POST' });
      if (r.emailed) { $('cp-link-box').hidden = true; say('cp-m-result', `A reset link was emailed to ${m.email}. It works once and expires in ${r.expires_in_minutes} minutes.`); }
      else { say('cp-m-result', `Reset link for ${m.email} created. Send it to them through a channel you trust.`); showLink(r.link, `Shown once. It works once and expires in ${r.expires_in_minutes} minutes. Their other sign-ins end when they use it.`); }
    } catch (e) { say('cp-m-result', e.message); }
  }

  async function loadMembers() {
    const box = $('cp-members');
    try {
      const { members } = await call(`/organizations/${org()}/members`);
      const mine = (session.organizations || []).find((o) => o.id === org());
      const isOwner = mine && mine.role === 'owner';
      const t = table(members, [['Name', 'display_name'], ['Email', 'email'], ['Role', 'role']]);
      if (isOwner) {
        t.tHead.rows[0].appendChild(Object.assign(document.createElement('th'), { textContent: 'Actions' }));
        members.forEach((m, i) => {
          const cell = t.tBodies[0].rows[i].insertCell();
          if (m.user_id === session.user.id) { cell.textContent = 'You'; return; }
          const sel = document.createElement('select');
          sel.setAttribute('aria-label', `Role for ${m.email}`);
          ['viewer', 'analyst', 'admin', 'owner'].forEach((r) => { const o = document.createElement('option'); o.value = r; o.textContent = r; o.selected = r === m.role; sel.appendChild(o); });
          const mk = (label, fn) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'secondary'; b.textContent = label; b.setAttribute('aria-label', `${label} for ${m.email}`); b.addEventListener('click', fn); return b; };
          cell.append(sel,
            mk('Save role', async () => { try { await call(`/organizations/${org()}/members/${m.user_id}`, { method: 'PATCH', body: JSON.stringify({ role: sel.value }) }); say('cp-m-result', `${m.email} is now ${sel.value}.`); loadMembers(); } catch (e) { say('cp-m-result', e.message); } }),
            mk('Reset two-factor', () => openAct('2fa', m)), mk('Set password', () => openAct('password', m)), mk('Reset link', () => resetLink(m)));
        });
      }
      box.classList.remove('empty'); box.replaceChildren(t);
    } catch (e) { say('cp-members', e.message); }
  }

  async function refresh() {
    window.Session.org = org();
    const mine = (session.organizations || []).find((o) => o.id === org());
    if (mine && ['owner', 'admin'].includes(mine.role)) { loadMembers(); loadInvites(); }
    else { say('cp-members', 'Only owners and admins can see the team.'); say('cp-invites', ''); }
    load2fa();
    try { await loadAgents(); } catch (e) { toast(e.message); }
  }

  async function enter(data) {
    token = data.access_token; session = data;
    window.Session.token = token; window.Session.user = data.user; window.Session.organizations = data.organizations;
    fill($('cp-org'), data.organizations, (o) => `${o.name} (${o.role})`);
    $('cp-whoami').textContent = `Signed in as ${data.user.email}`;
    $('cp-login-panel').hidden = true; $('cp-workspace').hidden = false;
    await refresh();
  }
  document.addEventListener('cs-signed-in', (e) => { enter(e.detail.data).catch((err) => toast(err.message)); });
  $('cp-login').addEventListener('click', async () => {
    try {
      const data = await call('/auth/login', { method: 'POST', body: JSON.stringify({ email: $('cp-email').value, password: $('cp-password').value, otp: $('cp-otp').value.trim() || undefined }) });
      $('cp-password').value = ''; $('cp-otp').value = '';
      await enter(data);
    } catch (e) { say('cp-login-result', e.message); }
  });
  $('cp-logout').addEventListener('click', async () => {
    try { await call('/auth/logout', { method: 'POST' }); } catch (e) { /* token may already be invalid */ }
    token = null; session = null; window.Session.token = null; window.Session.org = null;
    $('cp-workspace').hidden = true; $('cp-login-panel').hidden = false; say('cp-login-result', 'Signed out.');
    if (window.Auth) window.Auth.signOut();
  });
  $('cp-audit-load').addEventListener('click', async () => {
    try {
      const { events } = await call(`/organizations/${org()}/audit?limit=100`);
      const box = $('cp-audit-events'); box.classList.remove('empty'); box.replaceChildren(
        events.length ? table(events, [['#', 'seq'], ['Time (UTC)', 'ts'], ['Action', 'action'], ['Resource', 'resource'], ['IP', 'ip'], ['Detail', 'detail'], ['Hash', 'hash']]) : document.createTextNode('No events yet.'));
    } catch (e) { say('cp-audit-events', e.message); }
  });
  $('cp-audit-verify').addEventListener('click', async () => {
    try {
      const head = $('cp-audit-head').value.trim();
      const v = await call(`/organizations/${org()}/audit/verify` + (head ? `?expected_head=${encodeURIComponent(head)}` : ''));
      const box = $('cp-audit-verdict'); box.classList.remove('empty', 'error');
      box.textContent = v.ok ? `Chain intact: ${v.events_checked} events checked.\nHead hash: ${v.head}`
        : `Chain broken${v.first_problem && v.first_problem.seq ? ' at event #' + v.first_problem.seq : ''}: ${v.first_problem.reason}`;
      if (!v.ok) { box.classList.add('error'); box.setAttribute('role', 'alert'); } else box.removeAttribute('role');
    } catch (e) { say('cp-audit-verdict', e.message); }
  });
  $('cp-m-add').addEventListener('click', async () => {
    const name = $('cp-m-name').value.trim(), email = $('cp-m-email').value.trim(), password = $('cp-m-pass').value;
    if (!name || !email || password.length < 12) { say('cp-m-result', 'Enter a name, an email and a password of at least 12 characters.'); return; }
    try {
      const r = await call(`/organizations/${org()}/members`, { method: 'POST', body: JSON.stringify({ display_name: name, email, password, role: $('cp-m-role').value }) });
      $('cp-m-pass').value = ''; $('cp-m-name').value = ''; $('cp-m-email').value = '';
      say('cp-m-result', `Added ${r.email} as ${r.role}. Give them the temporary password through a separate channel and ask them to change it.`);
      loadMembers();
    } catch (e) { say('cp-m-result', e.message); }
  });
  $('cp-pw-change').addEventListener('click', async () => {
    const oldp = $('cp-pw-old').value, newp = $('cp-pw-new').value;
    if (!oldp || newp.length < 12) { say('cp-pw-result', 'Enter your current password and a new one of at least 12 characters.'); return; }
    try {
      await call('/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password: oldp, new_password: newp }) });
      $('cp-pw-old').value = ''; $('cp-pw-new').value = '';
      say('cp-pw-result', 'Password changed. Your other sessions were signed out.');
    } catch (e) { say('cp-pw-result', e.message); }
  });
  $('cp-2fa-setup').addEventListener('click', async () => {
    try {
      const d = await call('/auth/2fa/setup', { method: 'POST' });
      $('cp-2fa-secret').textContent = d.secret; drawQr(d.qr_matrix); $('cp-2fa-setup-box').hidden = false; $('cp-2fa-code').focus();
      say('cp-2fa-result', 'Secret created. It is not active until you confirm a code.');
    } catch (e) { say('cp-2fa-result', e.message); }
  });
  $('cp-2fa-enable').addEventListener('click', async () => {
    const code = $('cp-2fa-code').value.trim();
    if (!code) { say('cp-2fa-result', 'Enter the code from your app.'); return; }
    try {
      const d = await call('/auth/2fa/enable', { method: 'POST', body: JSON.stringify({ code }) });
      $('cp-2fa-code').value = ''; $('cp-2fa-secret').textContent = '';
      say('cp-2fa-result', 'Two-factor is on. Save these recovery codes now, each works once:\n' + d.recovery_codes.join('\n'));
      load2fa();
    } catch (e) { say('cp-2fa-result', e.message); }
  });
  $('cp-2fa-disable').addEventListener('click', async () => {
    const password = $('cp-2fa-dpass').value, code = $('cp-2fa-dcode').value.trim();
    if (!password || !code) { say('cp-2fa-result', 'Enter your password and a current or recovery code.'); return; }
    try {
      await call('/auth/2fa/disable', { method: 'POST', body: JSON.stringify({ password, code }) });
      $('cp-2fa-dpass').value = ''; $('cp-2fa-dcode').value = '';
      say('cp-2fa-result', 'Two-factor is off.'); load2fa();
    } catch (e) { say('cp-2fa-result', e.message); }
  });
  $('cp-refresh').addEventListener('click', refresh);
  $('cp-org').addEventListener('change', refresh);
  $('cp-jobs-agent').addEventListener('change', () => loadJobs().catch((e) => toast(e.message)));
  $('cp-enroll-token').addEventListener('click', async () => {
    try {
      const data = await call(`/organizations/${org()}/agents/enrollment-tokens`, { method: 'POST', body: '{}' });
      say('cp-token-result', `Token (shown once): ${data.token}\nExpires: ${data.expires_at}`);
    } catch (e) { say('cp-token-result', e.message); }
  });
  $('cp-job-issue').addEventListener('click', async () => {
    const capability = $('cp-job-cap').value;
    const limit = parseInt($('cp-job-limit').value, 10);
    const payload = capability === 'crypto.scan'
      ? { source: 'local-directory', max_files: limit } : { source: 'local-file', max_bytes: limit };
    try {
      const data = await call(`/organizations/${org()}/agents/${$('cp-job-agent').value}/jobs`, { method: 'POST', body: JSON.stringify({ capability, payload }) });
      say('cp-job-result', `Issued job ${data.job.job_id} (expires ${new Date(data.job.expires_at * 1000).toISOString()})`);
      await loadJobs();
    } catch (e) { say('cp-job-result', e.message); }
  });
})();

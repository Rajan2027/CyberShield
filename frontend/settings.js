'use strict';
// Settings: a read-only view of the running server's real configuration (GET /api/settings).
// Everything from the server is written with textContent; secrets are never sent, only whether they are set.
(function () {
  const $ = (id) => document.getElementById(id);
  const STATUS_TEXT = { ok: 'In good shape', warn: 'Needs attention' };
  let loading = false;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function row(item) {
    const wrap = el('div', 'settings-row');
    wrap.append(el('span', '', item.label));
    const value = el('b', '', item.value);
    if (STATUS_TEXT[item.status]) {
      const flag = el('span', 'status-flag ' + item.status, STATUS_TEXT[item.status]);
      value.prepend(flag, document.createTextNode(' '));
    }
    wrap.append(value);
    if (item.env || item.hint) {
      const note = el('div', 'settings-note muted tiny');
      if (item.env) { note.append(document.createTextNode('Environment variable '), el('code', '', item.env)); }
      if (item.env && item.hint) note.append(document.createTextNode('. '));
      if (item.hint) note.append(document.createTextNode(item.hint));
      wrap.append(note);
    }
    return wrap;
  }

  function section(data) {
    const panel = el('article', 'panel');
    panel.append(el('h2', 'panel-title', data.title));
    if (data.description) panel.append(el('p', 'muted', data.description));
    data.rows.forEach((item) => panel.append(row(item)));
    return panel;
  }

  function showLoading(body) {
    body.setAttribute('aria-busy', 'true');
    const box = el('div', 'skeleton');
    box.setAttribute('role', 'status');
    box.append(el('span', 'sr-only', 'Loading settings from the server'));
    ['w90', 'w80', 'w70', 'w90', 'w80'].forEach((w) => box.append(el('span', 'skeleton-line ' + w)));
    body.replaceChildren(box);
  }

  function showError(body, message) {
    const box = el('div', 'result error');
    box.setAttribute('role', 'alert');
    box.append(el('p', '', 'Could not load settings from the server. ' + message));
    const retry = el('button', 'secondary', 'Try again');
    retry.type = 'button';
    retry.addEventListener('click', load);
    box.append(retry);
    body.replaceChildren(box);
  }

  async function load() {
    const body = $('settings-body');
    if (!body || loading) return;
    loading = true;
    showLoading(body);
    try {
      const data = await request('/settings');
      body.replaceChildren(...data.sections.map(section));
    } catch (error) {
      showError(body, error.message || 'The server did not answer.');
    } finally {
      body.removeAttribute('aria-busy');
      loading = false;
    }
  }

  $('settings-refresh')?.addEventListener('click', load);
  const originalShow = window.show;
  window.show = function (id) { originalShow(id); if (id === 'settings') load(); };
  if (location.hash === '#settings') load();
})();

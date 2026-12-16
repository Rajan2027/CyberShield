/* Web Security page: renders the passive web check result. DOM building only, untrusted text is never parsed as markup. */
(function () {
  'use strict';
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

  function renderWeb(data) {
    const out = $('wc-result');
    out.classList.remove('empty', 'error'); out.removeAttribute('role'); out.removeAttribute('aria-busy');
    const parts = [];
    parts.push(toolbarFor('wc-result', data));
    const c = data.counts || {};
    const summary = el('p', 'lib-summary', `${data.url} (${data.ip}) answered HTTP ${data.status} ${data.reason || ''}`.trim());
    parts.push(summary);
    parts.push(el('p', null, `Findings: ${c.high || 0} high, ${c.medium || 0} medium, ${c.low || 0} low, ${c.info || 0} informational.`));
    if (data.redirect_to) parts.push(el('p', 'muted', 'Redirects to: ' + data.redirect_to));
    if (data.tls && data.tls.version) {
      const dl = el('dl', 'lib-fields');
      const rows = [['TLS version', data.tls.version], ['Cipher', data.tls.cipher], ['Certificate trusted', data.tls.certificate_verified ? 'Yes' : 'No'],
        ['Subject', data.tls.subject], ['Issuer', data.tls.issuer], ['Expires', data.tls.expires ? `${data.tls.expires} (${data.tls.days_left} days left)` : ''], ['Public key', data.tls.public_key]];
      for (const [k, v] of rows) if (v) { dl.append(el('dt', null, k), el('dd', null, String(v))); }
      parts.push(dl);
    }
    if (!data.findings.length) {
      parts.push(el('p', null, 'No findings in this single request. That does not prove the site is secure.'));
    } else {
      const list = el('div', 'rule-list');
      for (const f of data.findings) {
        const item = el('div', 'rule-item');
        const head = el('div', 'rule-item-head');
        head.append(el('span', 'severity-tag ' + f.severity, f.severity), el('b', null, f.title));
        item.append(head, el('p', null, f.detail));
        if (f.fix) item.append(el('p', 'rule-remediation', 'How to fix: ' + f.fix));
        list.append(item);
      }
      parts.push(list);
    }
    parts.push(el('p', 'muted', data.note));
    out.replaceChildren(...parts);
  }

  $('wc-run').addEventListener('click', () => run('wc-run', async () => {
    const url = $('wc-url').value.trim();
    $('wc-url').removeAttribute('aria-invalid');
    if (!url) { $('wc-url').setAttribute('aria-invalid', 'true'); err('wc-result', new Error('Enter an address to check, for example https://example.com/')); return; }
    try { renderWeb(await request('/webcheck', form({ url, authorized: $('wc-authorized').checked }))); }
    catch (e) { err('wc-result', e); }
  }));
})();

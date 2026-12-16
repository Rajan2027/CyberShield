/* Hash & integrity, public-key toolkit and digital signatures. Results are rendered as text only. */
(function () {
  'use strict';
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const file = (id) => $(id).files[0] || null;

  // A verdict line above the JSON, for results that are a yes/no answer.
  function verdict(id, data, ok, headline) {
    render(id, data);
    const box = el('p', 'verdict ' + (ok ? 'ok' : 'bad'), headline);
    box.setAttribute('role', 'status');
    $(id).prepend(box);
  }
  function missing(msg, field) { toast(msg); if (field) { $(field).setAttribute('aria-invalid', 'true'); $(field).focus(); $(field).addEventListener('input', () => $(field).removeAttribute('aria-invalid'), { once: true }); } }

  // ----- hashing and integrity
  $('int-run').addEventListener('click', () => run('int-run', async () => {
    const f = file('int-file'); if (!f) return missing('Choose a file first', 'int-file');
    const fd = new FormData(); fd.append('file', f); fd.append('expected', $('int-expected').value);
    try {
      const d = await request('/integrity/file', { method: 'POST', body: fd });
      if (d.match === undefined) render('int-result', d);
      else verdict('int-result', d, d.strong_match, d.strong_match ? 'Match: the file has the checksum you expected.' : (d.match ? 'Only a weak hash matched. Do not rely on it.' : 'No match: this is not the file that checksum describes.'));
    } catch (e) { err('int-result', e); }
  }));
  $('cmp-run').addEventListener('click', () => run('cmp-run', async () => {
    const a = file('cmp-a'), b = file('cmp-b'); if (!a || !b) return missing('Choose both files', a ? 'cmp-b' : 'cmp-a');
    const fd = new FormData(); fd.append('file_a', a); fd.append('file_b', b);
    try { const d = await request('/integrity/compare', { method: 'POST', body: fd }); verdict('cmp-result', d, d.identical, d.identical ? 'Identical: same SHA-256.' : 'Different: the files do not match.'); } catch (e) { err('cmp-result', e); }
  }));

  // ----- public keys
  $('pki-gen').addEventListener('click', () => run('pki-gen', async () => {
    try { const d = await request('/pki/keypair', form({ algorithm: $('pki-algo').value, passphrase: $('pki-pass').value })); render('pki-gen-result', d); $('pki-pass').value = ''; }
    catch (e) { err('pki-gen-result', e); }
  }));
  $('pki-inspect').addEventListener('click', () => run('pki-inspect', async () => {
    if (!$('pki-inspect-pem').value.trim()) return missing('Paste a key first', 'pki-inspect-pem');
    try { render('pki-inspect-result', await request('/pki/inspect', form({ pem: $('pki-inspect-pem').value, passphrase: $('pki-inspect-pass').value }))); } catch (e) { err('pki-inspect-result', e); }
  }));
  $('pki-cert').addEventListener('click', () => run('pki-cert', async () => {
    if (!$('pki-cert-pem').value.trim()) return missing('Paste a certificate first', 'pki-cert-pem');
    try {
      const d = await request('/pki/certificate', form({ pem: $('pki-cert-pem').value }));
      const bad = d.findings.length > 0;
      verdict('pki-cert-result', d, !bad, bad ? d.findings.length + ' concern(s): ' + d.findings.join(' ') : 'No concerns found in the certificate itself.');
    } catch (e) { err('pki-cert-result', e); }
  }));
  $('pki-enc').addEventListener('click', () => run('pki-enc', async () => {
    if (!$('pki-enc-pub').value.trim()) return missing('Paste the recipient public key', 'pki-enc-pub');
    if (!$('pki-enc-msg').value) return missing('Enter a message', 'pki-enc-msg');
    try { render('pki-enc-result', await request('/pki/encrypt', form({ public_key_pem: $('pki-enc-pub').value, message: $('pki-enc-msg').value }))); } catch (e) { err('pki-enc-result', e); }
  }));
  $('pki-dec').addEventListener('click', () => run('pki-dec', async () => {
    if (!$('pki-dec-priv').value.trim()) return missing('Paste your private key', 'pki-dec-priv');
    if (!$('pki-dec-ct').value.trim()) return missing('Paste the ciphertext', 'pki-dec-ct');
    try { render('pki-dec-result', await request('/pki/decrypt', form({ private_key_pem: $('pki-dec-priv').value, ciphertext_b64: $('pki-dec-ct').value.trim(), passphrase: $('pki-dec-pass').value }))); $('pki-dec-priv').value = ''; $('pki-dec-pass').value = ''; }
    catch (e) { err('pki-dec-result', e); }
  }));

  // ----- signatures
  function docForm(fileId, textId) {
    const fd = new FormData(), f = file(fileId), t = $(textId).value;
    if (f) fd.append('file', f); else if (t) fd.append('text', t); else return null;
    return fd;
  }
  $('sig-sign').addEventListener('click', () => run('sig-sign', async () => {
    if (!$('sig-priv').value.trim()) return missing('Paste your private key', 'sig-priv');
    const fd = docForm('sig-file', 'sig-text'); if (!fd) return missing('Choose a document or enter text', 'sig-text');
    fd.append('private_key_pem', $('sig-priv').value); fd.append('passphrase', $('sig-pass').value);
    try { render('sig-sign-result', await request('/signature/sign', { method: 'POST', body: fd })); $('sig-priv').value = ''; $('sig-pass').value = ''; } catch (e) { err('sig-sign-result', e); }
  }));
  $('ver-run').addEventListener('click', () => run('ver-run', async () => {
    if (!$('ver-pub').value.trim()) return missing('Paste the signer public key', 'ver-pub');
    if (!$('ver-sig').value.trim()) return missing('Paste the signature', 'ver-sig');
    const fd = docForm('ver-file', 'ver-text'); if (!fd) return missing('Choose the document or enter the text', 'ver-text');
    fd.append('public_key_pem', $('ver-pub').value); fd.append('signature_b64', $('ver-sig').value.trim());
    try { const d = await request('/signature/verify', { method: 'POST', body: fd }); verdict('ver-result', d, d.valid, d.valid ? 'Valid signature for this exact document.' : 'Not valid: do not trust this document.'); } catch (e) { err('ver-result', e); }
  }));
})();

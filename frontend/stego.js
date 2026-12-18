/* Steganography Studio. Results are rendered as text and images only; files are decoded in memory and saved on request. */
(function () {
  'use strict';
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const file = (id) => $(id).files[0] || null;
  const missing = (message, field) => { toast(message); $(field).setAttribute('aria-invalid', 'true'); $(field).focus(); $(field).addEventListener('input', () => $(field).removeAttribute('aria-invalid'), { once: true }); $(field).addEventListener('change', () => $(field).removeAttribute('aria-invalid'), { once: true }); };

  // Show the JSON without the bulky base64 fields, then add a verdict line above it.
  function showDetails(id, data, level, headline) {
    const slim = JSON.parse(JSON.stringify(data, (key, value) => (key === 'base64' ? undefined : value)));
    render(id, slim);
    if (headline) {
      const box = el('p', 'verdict ' + level, headline);
      box.setAttribute('role', 'status');
      $(id).prepend(box);
    }
  }
  function bytesFrom(b64) {
    const bin = atob(b64), bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  function saveButton(label, name, mime, b64) {
    const button = el('button', 'secondary', label);
    button.type = 'button';
    button.addEventListener('click', () => {
      const url = URL.createObjectURL(new Blob([bytesFrom(b64)], { type: mime }));
      const link = el('a'); link.href = url; link.download = name;
      document.body.append(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    return button;
  }
  function picture(mime, b64, alt, extraClass) {
    const img = el('img', 'stego-preview' + (extraClass ? ' ' + extraClass : ''));
    img.src = 'data:' + mime + ';base64,' + b64;
    img.alt = alt;
    return img;
  }
  const readable = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' bytes');

  $('sg-capacity').addEventListener('click', () => run('sg-capacity', async () => {
    const cover = file('sg-cover'); if (!cover) return missing('Choose a cover image first', 'sg-cover');
    const fd = new FormData(); fd.append('file', cover);
    try {
      const d = await request('/stego/capacity', { method: 'POST', body: fd });
      const bits = $('sg-bits').value;
      showDetails('sg-embed-result', d, 'ok', 'This image holds up to ' + readable(d.capacity_bytes[bits]) + ' at ' + bits + ' bit(s) per channel, or ' + readable(d.capacity_bytes_with_password[bits]) + ' with a password.');
    } catch (e) { err('sg-embed-result', e); }
  }));

  $('sg-embed').addEventListener('click', () => run('sg-embed', async () => {
    const cover = file('sg-cover'); if (!cover) return missing('Choose a cover image first', 'sg-cover');
    const payload = file('sg-file'), message = $('sg-message').value;
    if (!payload && !message) return missing('Type a message or choose a file to hide', 'sg-message');
    const fd = new FormData();
    fd.append('file', cover); fd.append('bits', $('sg-bits').value); fd.append('password', $('sg-pass').value);
    if (payload) fd.append('payload', payload); else fd.append('message', message);
    try {
      const d = await request('/stego/embed', { method: 'POST', body: fd });
      const s = d.summary;
      showDetails('sg-embed-result', d, 'ok', 'Hidden ' + readable(s.payload_bytes) + (s.encrypted ? ' with a password' : '') + ' in the image. It is using ' + Math.round(s.share_used * 100) + '% of its capacity.');
      const row = el('div', 'button-row');
      row.append(saveButton('Download stego.png', d.filename, d.mime, d.base64));
      $('sg-embed-result').append(row, picture(d.mime, d.base64, 'The image with your data hidden in it. It looks the same as the original.'));
      $('sg-pass').value = '';
    } catch (e) { err('sg-embed-result', e); }
  }));

  $('sg-reveal').addEventListener('click', () => run('sg-reveal', async () => {
    const image = file('sg-reveal-image'); if (!image) return missing('Choose the image first', 'sg-reveal-image');
    const fd = new FormData(); fd.append('file', image); fd.append('password', $('sg-reveal-pass').value);
    try {
      const d = await request('/stego/extract', { method: 'POST', body: fd });
      showDetails('sg-reveal-result', d, 'ok', 'Recovered ' + readable(d.bytes) + ' (' + d.name + ').');
      if (d.text !== null) {
        $('sg-reveal-result').append(el('h3', null, 'Text'), el('pre', 'stego-text', d.text));
        if (d.text_truncated) $('sg-reveal-result').append(el('p', 'muted', 'Only the first part of the text is shown. Download the file for all of it.'));
      }
      const row = el('div', 'button-row');
      row.append(saveButton('Download ' + d.name, d.name, d.mime, d.base64));
      $('sg-reveal-result').append(row);
      $('sg-reveal-pass').value = '';
    } catch (e) { err('sg-reveal-result', e); }
  }));

  $('sg-inspect').addEventListener('click', () => run('sg-inspect', async () => {
    const image = file('sg-inspect-image'); if (!image) return missing('Choose an image first', 'sg-inspect-image');
    const fd = new FormData(); fd.append('file', image);
    try {
      const d = await request('/stego/analyze', { method: 'POST', body: fd });
      showDetails('sg-inspect-result', d, d.level === 'none' ? 'ok' : (d.level === 'unknown' ? 'ok' : 'bad'), d.verdict);
      const plane = d.low_bit_plane;
      $('sg-inspect-result').append(picture(plane.mime, plane.base64, 'The low bit of every colour sample. ' + plane.caption, 'pixels'), el('p', 'muted', plane.caption));
    } catch (e) { err('sg-inspect-result', e); }
  }));
})();

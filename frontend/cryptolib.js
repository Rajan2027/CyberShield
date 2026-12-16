'use strict';
// Cryptography Lab technique library. Builds its forms from /api/cryptolab/catalog, so the server stays the single
// source of truth for every technique, parameter and limit. All server text is rendered with textContent only.
(function () {
  const root = document.getElementById('lib-panel');
  if (!root) return;
  const $ = (id) => document.getElementById(id);
  const state = { catalog: null, current: null, files: {}, loading: false };
  const MAX_FILE = 6 * 1024 * 1024;

  function el(tag, props, ...kids) {
    const node = document.createElement(tag);
    if (props) for (const k of Object.keys(props)) {
      if (k === 'class') node.className = props[k];
      else if (k === 'text') node.textContent = props[k];
      else if (k in node && typeof props[k] !== 'object') node[k] = props[k];
      else node.setAttribute(k, props[k]);
    }
    for (const kid of kids) if (kid != null) node.append(kid);
    return node;
  }

  async function loadCatalog() {
    if (state.catalog || state.loading) return;
    state.loading = true;
    const sk = $('lib-list'); if (sk) sk.replaceChildren(el('div', { class: 'skeleton', role: 'status' }, el('span', { class: 'sr-only', text: 'Loading techniques' }), el('span', { class: 'skeleton-line w90' }), el('span', { class: 'skeleton-line w70' }), el('span', { class: 'skeleton-line w80' })));
    try {
      state.catalog = await request('/cryptolab/catalog');
      const select = $('lib-group');
      for (const g of state.catalog.groups) select.append(el('option', { value: g, text: g }));
      $('lib-count').textContent = state.catalog.count + ' techniques · practicals ' + Math.min(...state.catalog.practicals) + '–' + Math.max(...state.catalog.practicals);
      renderList();
    } catch (e) {
      $('lib-list').replaceChildren(el('p', { class: 'muted', text: 'Could not load the technique list: ' + e.message }));
    } finally { state.loading = false; }
  }

  function matches(t, q, group) {
    if (group !== 'all' && t.group !== group) return false;
    if (!q) return true;
    const num = q.replace(/^#/, '');
    if (/^\d+$/.test(num) && t.numbers.includes(Number(num))) return true;
    return (t.title + ' ' + t.id + ' ' + t.group + ' ' + t.summary + ' ' + t.tags).toLowerCase().includes(q);
  }

  function renderList() {
    const q = $('lib-search').value.trim().toLowerCase(), group = $('lib-group').value;
    const box = $('lib-list');
    const nodes = [];
    let last = '';
    let shown = 0;
    for (const t of state.catalog.techniques) {
      if (!matches(t, q, group)) continue;
      shown++;
      if (t.group !== last) { nodes.push(el('div', { class: 'lib-group', text: t.group })); last = t.group; }
      const btn = el('button', { type: 'button', class: 'lib-item' + (state.current && state.current.id === t.id ? ' active' : ''), 'aria-pressed': String(!!(state.current && state.current.id === t.id)) });
      btn.append(el('span', { class: 'lib-item-title', text: t.title }));
      if (t.numbers.length) btn.append(el('span', { class: 'lib-num', text: '#' + t.numbers.join(', #') }));
      btn.addEventListener('click', () => select(t));
      nodes.push(btn);
    }
    if (!shown) nodes.push(el('p', { class: 'muted', text: 'No technique matches. Try a name (aes, vigenere), a practical number (47) or a word like hash or certificate.' }));
    box.replaceChildren(...nodes);
  }

  function select(t) {
    state.current = t; state.files = {};
    $('lib-result').className = 'result empty';
    $('lib-result').textContent = 'Output appears here.';
    const head = $('lib-head');
    head.replaceChildren(el('h3', { text: t.title }), el('p', { class: 'muted', text: t.summary }));
    const badges = el('div', { class: 'lib-badges' });
    if (t.numbers.length) badges.append(el('span', { class: 'lib-badge', text: 'Practical ' + t.numbers.join(' / ') }));
    badges.append(el('span', { class: 'lib-badge soft', text: t.group }));
    if (t.level) badges.append(el('span', { class: 'lib-badge warn', text: t.level }));
    head.append(badges);
    buildForm(t);
    renderList();
  }

  function fieldId(name) { return 'lib-p-' + name; }

  function buildForm(t) {
    const form = $('lib-form');
    const nodes = [];
    for (const p of t.params) {
      const id = fieldId(p.name);
      let input;
      if (p.type === 'textarea') {
        input = el('textarea', { id, rows: 4, spellcheck: false, maxLength: p.maxlen });
        input.value = p.default || (p.name === 'text' ? 'Attack at dawn. Bring 12 ladders!' : '');
      } else if (p.type === 'select') {
        input = el('select', { id });
        for (const o of p.options) input.append(el('option', { value: o, text: o }));
        input.value = String(p.default);
      } else if (p.type === 'checkbox') {
        input = el('input', { id, type: 'checkbox' }); input.checked = !!p.default;
        nodes.push(el('label', { class: 'checkline' }, input, document.createTextNode(' ' + p.label)));
        continue;
      } else if (p.type === 'number') {
        input = el('input', { id, type: 'number', step: 1 }); input.value = p.default === '' ? '' : String(p.default);
      } else if (p.type === 'file') {
        input = el('input', { id, type: 'file' });
        if (p.accept) input.accept = p.accept;
        const info = el('small', { class: 'muted', id: id + '-info', text: 'No file chosen (up to 6 MB).' });
        input.addEventListener('change', () => readFile(p.name, input, info));
        nodes.push(el('label', { for: id }, document.createTextNode(p.label + (p.required ? '' : ' (optional)')), input, info));
        continue;
      } else {
        input = el('input', { id, type: 'text', spellcheck: false, maxLength: p.maxlen });
        input.value = p.default || '';
      }
      const label = el('label', { for: id }, document.createTextNode(p.label + (p.required || p.type === 'select' ? '' : ' (optional)')), input);
      if (p.help) label.append(el('small', { class: 'muted', text: p.help }));
      nodes.push(label);
    }
    nodes.push(el('button', { type: 'submit', class: 'primary', id: 'lib-run', text: 'Run ' + t.title }));
    form.replaceChildren(...nodes);
    form.hidden = false;
  }

  function readFile(name, input, info) {
    const file = input.files && input.files[0];
    delete state.files[name];
    if (!file) { info.textContent = 'No file chosen (up to 6 MB).'; return; }
    if (file.size > MAX_FILE) { input.value = ''; info.textContent = 'That file is ' + (file.size / 1048576).toFixed(1) + ' MB; the limit is 6 MB.'; toast('File too large (limit 6 MB)'); return; }
    const reader = new FileReader();
    reader.onload = () => {
      const bytes = new Uint8Array(reader.result);
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      state.files[name] = btoa(bin);
      info.textContent = file.name + ' · ' + file.size.toLocaleString() + ' bytes ready';
      const nameBox = $('lib-p-name'); if (nameBox && !nameBox.dataset.touched) nameBox.value = file.name;
    };
    reader.onerror = () => { info.textContent = 'Could not read that file.'; };
    reader.readAsArrayBuffer(file);
  }

  function collect(t) {
    const params = {};
    for (const p of t.params) {
      const node = $(fieldId(p.name));
      if (p.type === 'file') params[p.name] = state.files[p.name] || '';
      else if (p.type === 'checkbox') params[p.name] = node.checked;
      else params[p.name] = node.value;
    }
    return params;
  }

  function download(file) {
    const bin = atob(file.base64), bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([bytes], { type: file.mime || 'application/octet-stream' }));
    const a = el('a', { href: url, download: file.name });
    document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
  }

  function showResult(r) {
    const box = $('lib-result');
    box.className = 'result lib-out';
    const nodes = [el('div', { class: 'lib-summary', text: r.summary })];
    if (r.result) {
      const pre = el('pre', { class: 'lib-pre', text: r.result });
      const bar = el('div', { class: 'result-toolbar' });
      const copy = el('button', { type: 'button', class: 'result-action', text: 'Copy output' });
      copy.addEventListener('click', async () => { try { await navigator.clipboard.writeText(r.result); toast('Output copied'); } catch (e) { toast('Clipboard is unavailable here'); } });
      bar.append(copy);
      const target = state.current.params.find((p) => p.type === 'textarea' && ['text', 'data', 'message', 'pem', 'secret_or_store'].includes(p.name));
      if (target) {
        const reuse = el('button', { type: 'button', class: 'result-action', text: 'Use output as input' });
        reuse.addEventListener('click', () => {
          $(fieldId(target.name)).value = r.result;
          const op = $(fieldId('op'));
          if (op && Array.from(op.options).some((o) => o.value === 'decrypt') && op.value === 'encrypt') op.value = 'decrypt';
          toast('Output moved to the input box' + (op && op.value === 'decrypt' ? ' and operation set to decrypt' : ''));
        });
        bar.append(reuse);
      }
      nodes.push(bar, pre);
    }
    const keys = Object.keys(r.fields || {});
    if (keys.length) {
      const dl = el('dl', { class: 'lib-fields' });
      for (const k of keys) dl.append(el('dt', { text: k }), el('dd', { text: String(r.fields[k]) }));
      nodes.push(dl);
    }
    if ((r.notes || []).length) {
      const ul = el('ul', { class: 'lib-notes' });
      for (const n of r.notes) ul.append(el('li', { text: n }));
      nodes.push(ul);
    }
    if ((r.files || []).length) {
      const row = el('div', { class: 'lib-files' });
      for (const f of r.files) {
        const b = el('button', { type: 'button', class: 'secondary', text: 'Download ' + f.name });
        b.addEventListener('click', () => download(f));
        row.append(b);
      }
      nodes.push(row);
    }
    box.replaceChildren(...nodes);
  }

  $('lib-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const t = state.current;
    if (!t) return;
    const btn = $('lib-run'), label = btn.textContent;
    btn.disabled = true; btn.textContent = 'Working…';
    try {
      showResult(await request('/cryptolab/run', form({ technique: t.id, params: collect(t) })));
    } catch (e) {
      const box = $('lib-result');
      box.className = 'result lib-out lib-error';
      box.replaceChildren(el('div', { class: 'lib-summary', text: 'Could not run: ' + e.message }));
      toast(e.message);
    } finally { btn.disabled = false; btn.textContent = label; }
  });

  $('lib-search').addEventListener('input', () => state.catalog && renderList());
  $('lib-group').addEventListener('change', () => state.catalog && renderList());
  document.addEventListener('input', (e) => { if (e.target && e.target.id === 'lib-p-name') e.target.dataset.touched = '1'; });
  window.addEventListener('hashchange', () => { if (location.hash === '#cryptolab') loadCatalog(); });
  loadCatalog();
})();

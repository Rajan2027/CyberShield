// Guided lessons: list, lesson page, exercise check, instructor class view. All answers are checked on the server.
(() => {
  const TOTAL_FALLBACK = 8;
  let lessons = [], current = null, hintsShown = 0, signedIn = false;

  // Light per-browser conveniences: an anonymous learner id and the list of finished lessons. Storage can be blocked, so every use is guarded.
  const store = {
    get(key) { try { return localStorage.getItem(key); } catch (e) { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch (e) { /* storage blocked: progress lasts for this page only */ } },
  };
  function learnerId() {
    let id = store.get('cs-learner');
    if (!id || !/^[A-Za-z0-9_-]{8,64}$/.test(id)) {
      const bytes = new Uint8Array(12); crypto.getRandomValues(bytes);
      id = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(''); store.set('cs-learner', id);
    }
    return id;
  }
  const localDone = () => { try { return new Set(JSON.parse(store.get('cs-lessons-done') || '[]')); } catch (e) { return new Set(); } };
  const markLocal = (id) => { const d = localDone(); d.add(id); store.set('cs-lessons-done', JSON.stringify([...d])); };

  const el = (tag, props = {}, text = '') => Object.assign(document.createElement(tag), props, text ? { textContent: text } : {});
  const say = (text) => { const box = $('ls-feedback'); box.classList.remove('empty', 'ok-text'); box.textContent = text; };

  async function loadList() {
    try {
      const data = await request('/lessons');
      signedIn = data.signed_in;
      const mine = localDone();
      lessons = data.lessons.map((l) => ({ ...l, done: signedIn ? l.done : mine.has(l.id) }));
      renderList();
    } catch (e) { $('ls-progress').textContent = e.message; }
  }

  function renderList() {
    const list = $('ls-list'); list.replaceChildren();
    lessons.forEach((l) => {
      const row = el('button', { type: 'button', className: 'lesson-row' });
      row.append(el('b', {}, l.title), el('small', {}, `${l.module_title} · ${l.level} · ${l.minutes} min`),
        el('span', { className: 'lesson-state' }, l.done ? 'Done' : 'Start'));
      row.addEventListener('click', () => openLesson(l.id));
      list.append(row);
    });
    const done = lessons.filter((l) => l.done).length, total = lessons.length || TOTAL_FALLBACK;
    $('ls-meter').max = total; $('ls-meter').value = done;
    $('ls-progress').textContent = `${done} of ${total} lessons finished.` + (signedIn ? ' Your progress is saved to your account.' : ' Progress is kept in this browser only. Sign in to save it to your account.');
  }

  async function openLesson(id) {
    try {
      const l = await request(`/lessons/${encodeURIComponent(id)}?learner=${learnerId()}`);
      current = l; hintsShown = 0;
      $('ls-title').textContent = l.title;
      $('ls-meta').textContent = `${l.module_title} · ${l.level} · about ${l.minutes} minutes`;
      $('ls-objective').textContent = 'Goal: ' + l.objective;
      $('ls-steps').replaceChildren(...l.steps.map((t) => el('li', {}, t)));
      const ex = l.exercise;
      $('ls-prompt').textContent = ex.prompt;
      $('ls-shown').hidden = !ex.shown; $('ls-shown').textContent = ex.shown;
      const choice = ex.kind === 'choice';
      $('ls-text-wrap').hidden = choice; $('ls-choices').hidden = !choice;
      $('ls-answer').value = ''; $('ls-answer').inputMode = ex.kind === 'number' ? 'numeric' : 'text';
      const group = $('ls-choices'); [...group.querySelectorAll('label')].forEach((n) => n.remove());
      if (choice) ex.choices.forEach((c) => {
        const input = el('input', { type: 'radio', name: 'ls-choice', value: c });
        const label = el('label'); label.append(input, document.createTextNode(c)); group.append(label);
      });
      $('ls-hint').disabled = false; $('ls-hint').textContent = 'Show a hint';
      const fb = $('ls-feedback'); fb.className = 'result empty'; fb.textContent = '';
      $('ls-list-panel').hidden = true; $('ls-detail').hidden = false;
      $('ls-title').focus();
    } catch (e) { toast(e.message); }
  }

  function backToList() {
    $('ls-detail').hidden = true; $('ls-list-panel').hidden = false; current = null;
    loadList().then(() => { const first = $('ls-list').querySelector('button'); if (first) first.focus(); });
  }

  async function check() {
    if (!current) return;
    const ex = current.exercise;
    const picked = document.querySelector('input[name="ls-choice"]:checked');
    const answer = ex.kind === 'choice' ? (picked ? picked.value : '') : $('ls-answer').value.trim();
    if (!answer) { say(ex.kind === 'choice' ? 'Choose one of the options first.' : 'Type your answer first.'); return; }
    $('ls-check').disabled = true;
    try {
      const r = await request(`/lessons/${encodeURIComponent(current.id)}/check`, form({ answer, learner: learnerId() }));
      if (r.correct) {
        say(`Correct. ${r.solution}`);
        if (!signedIn) markLocal(current.id);
        const row = lessons.find((l) => l.id === current.id); if (row) row.done = true;
        toast('Lesson finished');
      } else say(r.message);
    } catch (e) { say(e.message); }
    finally { $('ls-check').disabled = false; }
  }

  async function hint() {
    if (!current) return;
    const next = hintsShown + 1;
    try {
      const r = await request(`/lessons/${encodeURIComponent(current.id)}/hint`, form({ number: next }));
      hintsShown = next; say(`Hint ${next} of ${current.hint_count}: ${r.hint}`);
      if (!r.remaining) { $('ls-hint').disabled = true; $('ls-hint').textContent = 'No more hints'; }
    } catch (e) { say(e.message); }
  }

  // ---- instructor view ----
  let classData = null;
  const myRole = () => {
    const s = window.Session || {}; const org = (s.organizations || []).find((o) => o.id === s.org);
    return org ? org.role : null;
  };
  function showClassPanel() {
    const teach = !!(window.Session && window.Session.token) && ['owner', 'admin'].includes(myRole());
    $('ls-class').hidden = !teach;
    if (teach) loadClass();
  }
  async function loadClass() {
    const box = $('ls-class-table');
    try {
      classData = await request(`/organizations/${window.Session.org}/lessons/progress`);
      const total = classData.lessons.length;
      const table = el('table'); const head = table.createTHead().insertRow();
      ['Name', 'Email', 'Role', 'Finished', 'Attempts', 'Lessons done'].forEach((h) => head.append(el('th', { scope: 'col' }, h)));
      const body = table.createTBody(); const titles = Object.fromEntries(classData.lessons.map((l) => [l.id, l.title]));
      classData.learners.forEach((p) => {
        const row = body.insertRow();
        [p.name, p.email, p.role, `${p.done.length} of ${total}`, String(p.attempts), p.done.map((i) => titles[i]).join(', ') || 'None yet']
          .forEach((t) => row.insertCell().textContent = t);
      });
      box.classList.remove('empty'); box.replaceChildren(table);
    } catch (e) { box.classList.add('empty'); box.textContent = e.message; }
  }
  const safeCell = (v) => { const t = String(v).replace(/"/g, '""'); return /^[=+\-@\t\r]/.test(t) ? `"'${t}"` : `"${t}"`; };
  function classCsv() {
    if (!classData) { toast('Load the class progress first'); return; }
    const head = ['Name', 'Email', 'Role', 'Finished', 'Attempts', ...classData.lessons.map((l) => l.title)];
    const lines = [head.map(safeCell).join(',')];
    classData.learners.forEach((p) => lines.push([p.name, p.email, p.role, p.done.length, p.attempts, ...classData.lessons.map((l) => (p.done.includes(l.id) ? 'done' : ''))].map(safeCell).join(',')));
    const url = URL.createObjectURL(new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv' }));
    const a = el('a', { href: url, download: 'class-progress.csv' }); document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
  }

  $('ls-back').addEventListener('click', backToList);
  $('ls-check').addEventListener('click', check);
  $('ls-hint').addEventListener('click', hint);
  $('ls-answer').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); check(); } });
  $('ls-open-tool').addEventListener('click', () => { if (current) show(current.module); });
  $('ls-class-load').addEventListener('click', loadClass);
  $('ls-class-csv').addEventListener('click', classCsv);
  document.querySelector('.nav[data-view="lessons"]').addEventListener('click', () => { loadList(); showClassPanel(); });
  document.addEventListener('cs-signed-in', () => { loadList(); showClassPanel(); });
  loadList();
})();

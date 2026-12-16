// Functional smoke test: every nav item and [data-open] button opens its page; every action button, clicked with
// empty input, must finish (not stay busy), raise no script error and give visible feedback (result or toast).
// Usage: node tools/ui_functional.cjs [baseUrl]
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const base = process.argv[2] || 'http://localhost:8765/';
const SKIP = /^(pref-|theme|compact|cp-logout|settings-|eml-paste-btn|refresh|nav-toggle|lib-)/;
(async () => {
  const b = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  const p = await b.newPage({ viewport: { width: 1280, height: 900 } });
  const fail = []; p.on('pageerror', e => fail.push('script error: ' + e.message));
  await p.goto(base); await p.waitForTimeout(600);
  const navs = await p.$$eval('.nav[data-view]', n => n.map(x => x.dataset.view));
  for (const v of navs) { await p.click(`.nav[data-view="${v}"]`); const ok = await p.$eval(`#${v}`, e => e.classList.contains('active')); const cur = await p.$eval(`.nav[data-view="${v}"]`, e => e.getAttribute('aria-current')); if (!ok || cur !== 'page') fail.push('nav ' + v); }
  await p.click('.nav[data-view="overview"]');
  const opens = await p.$$eval('.view [data-open]', n => n.map(x => ({ t: x.dataset.open, v: x.closest('.view').id })));
  for (const o of opens) { await p.click(`.nav[data-view="${o.v}"]`); await p.click(`#${o.v} [data-open="${o.t}"]`); if (!(await p.$eval(`#${o.t}`, e => e.classList.contains('active')))) fail.push(`open ${o.v}->${o.t}`); }
  let checked = 0;
  for (const v of navs) {
    await p.click(`.nav[data-view="${v}"]`);
    const ids = await p.$$eval(`#${v} button.primary[id], #${v} button.secondary[id]`, n => n.map(x => x.id).filter(Boolean));
    for (const id of ids) {
      if (SKIP.test(id) || !(await p.isVisible('#' + id))) continue;
      const before = await p.$eval(`#${v}`, e => e.innerText);
      await p.evaluate(() => document.getElementById('toast').classList.remove('show'));
      await p.click('#' + id, { timeout: 3000 }); await p.waitForTimeout(900);
      const st = await p.evaluate(i => { const e = document.getElementById(i); return { busy: !!e && (e.disabled || e.getAttribute('aria-busy') === 'true'), toast: document.getElementById('toast').classList.contains('show') }; }, id);
      const after = await p.$eval(`#${v}`, e => e.innerText);
      checked++;
      if (st.busy) fail.push(`${v}/${id}: still busy`);
      if (!st.toast && before === after) fail.push(`${v}/${id}: no visible feedback with empty input`);
    }
  }
  await b.close();
  console.log(`navigated ${navs.length} pages, ${opens.length} open-buttons, clicked ${checked} action buttons`);
  console.log(fail.join('\n') || 'no problems found'); process.exit(fail.length ? 1 : 0);
})();

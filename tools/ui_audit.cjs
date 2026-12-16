// UI audit: for every page at 390/820/1440 px measure text size, touch targets, horizontal overflow,
// gradients/blur, inline styles/handlers, console errors, and optionally save screenshots.
// Usage: node tools/ui_audit.cjs [baseUrl] [screenshotDir]
// Needs Playwright (NODE_PATH or PLAYWRIGHT_MODULE) and a Chrome (CHROME_PATH, default /usr/bin/google-chrome).
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const base = process.argv[2] || 'http://localhost:8765/';
const shots = process.argv[3];
const sizes = { mobile: [390, 844], tablet: [820, 1100], laptop: [1280, 800], desktop: [1440, 900] };
(async () => {
  const b = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  let problems = 0; const report = [];
  for (const [name, [w, h]] of Object.entries(sizes)) {
    const p = await b.newPage({ viewport: { width: w, height: h } });
    const errs = []; p.on('console', m => m.type() === 'error' && errs.push(m.text())); p.on('pageerror', e => errs.push(e.message));
    await p.goto(base); await p.waitForTimeout(700);
    const ids = await p.evaluate(() => [...document.querySelectorAll('section.view')].map(s => s.id));
    for (const id of ids) {
      await p.evaluate(i => show(i), id); await p.waitForTimeout(250);
      const r = await p.evaluate(() => {
        const vis = e => e.offsetParent !== null || getComputedStyle(e).position === 'fixed';
        const all = [...document.querySelectorAll('body *')].filter(vis);
        const tiny = [], fams = new Set();
        for (const e of all) {
          if ([...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) {
            const s = parseFloat(getComputedStyle(e).fontSize); if (s < 14) tiny.push(e.tagName + ':' + s);
            fams.add(getComputedStyle(e).fontFamily.split(',')[0].replace(/["']/g, '').trim());
          }
        }
        const small = [...document.querySelectorAll('button, a[href], input:not([type=checkbox]):not([type=radio]), select, textarea, summary')]
          .filter(e => vis(e) && !e.closest('[hidden]') && !(e.matches('a') && e.closest('p, li') && !e.closest('footer')))
          .filter(e => { const r = e.getBoundingClientRect(); return r.width < 44 || r.height < 44; })
          .map(e => (e.textContent || e.id || e.tagName).trim().slice(0, 24) + ' ' + Math.round(e.getBoundingClientRect().width) + 'x' + Math.round(e.getBoundingClientRect().height));
        const wide = [...document.querySelectorAll('.view.active *')].filter(e => vis(e) && e.getBoundingClientRect().right > innerWidth + 1 && !e.closest('pre, .result, .lib-list, .table-wrap')).length;
        return { tiny: [...new Set(tiny)], small, hScroll: document.documentElement.scrollWidth > innerWidth + 1, wide,
          gradients: [...document.querySelectorAll('*')].filter(e => /gradient/.test(getComputedStyle(e).backgroundImage)).length,
          blur: [...document.querySelectorAll('*')].filter(e => /blur/.test(getComputedStyle(e).backdropFilter || '')).length,
          inline: [...document.querySelectorAll('[style]')].filter(e => e.getAttribute('style').trim()).length, h1: document.querySelectorAll('.view.active h1').length, fams: [...fams] };
      });
      const bad = r.tiny.length || r.small.length || r.hScroll || r.gradients || r.blur || r.inline || r.h1 !== 1;
      if (bad) { problems++; report.push(`${name}/${id}: ${JSON.stringify({ tiny: r.tiny, small: r.small.slice(0, 5), hScroll: r.hScroll, gradients: r.gradients, blur: r.blur, inline: r.inline, h1: r.h1 })}`); }
      if (shots) await p.screenshot({ path: `${shots}/ui_${name}_${id}.png`, fullPage: true });
    }
    if (errs.length) { problems++; report.push(`${name}: console errors ${JSON.stringify(errs.slice(0, 3))}`); }
    await p.close();
  }
  await b.close();
  console.log(report.join('\n') || 'no problems found'); console.log('pages with problems:', problems);
  process.exit(problems ? 1 : 0);
})();

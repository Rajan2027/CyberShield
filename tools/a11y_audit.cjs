// Automated accessibility audit with axe-core on every page and on the sign-in screen, light and dark theme.
// Usage: AXE_PATH=/path/to/axe.min.js node tools/a11y_audit.cjs [baseUrl]
// Automated rules catch roughly a third of accessibility problems. This is not a screen-reader test.
const fs = require('fs');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const base = process.argv[2] || 'http://localhost:8765/';
const axeSource = fs.readFileSync(process.env.AXE_PATH || require.resolve('axe-core/axe.min.js'), 'utf8');
(async () => {
  const b = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  const seen = new Map(); let pages = 0;
  for (const scheme of ['light', 'dark']) {
    const p = await b.newPage({ viewport: { width: 1280, height: 900 }, colorScheme: scheme });
    await p.goto(base); await p.waitForTimeout(600);
    await p.evaluate(axeSource);
    const ids = await p.evaluate(() => [...document.querySelectorAll('section.view')].map((s) => s.id));
    const run = async (label) => {
      pages++;
      const res = await p.evaluate(() => axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }));
      for (const v of res.violations) for (const n of v.nodes) {
        const key = `${v.id}|${n.target.join(' ')}`;
        if (!seen.has(key)) seen.set(key, { id: v.id, impact: v.impact, help: v.help, target: n.target.join(' '), where: `${label}/${scheme}`, html: n.html.slice(0, 120) });
      }
    };
    for (const id of ids) { await p.evaluate((i) => show(i), id); await p.waitForTimeout(150); await run(id); }
    await p.close();
  }
  const list = [...seen.values()];
  const byRule = {};
  for (const v of list) (byRule[v.id] = byRule[v.id] || []).push(v);
  for (const [rule, items] of Object.entries(byRule)) {
    console.log(`${rule} (${items[0].impact}): ${items[0].help} - ${items.length} element(s)`);
    for (const i of items.slice(0, +(process.env.A11Y_MAX || 4))) console.log(`   ${i.where} ${i.target}  ${i.html}`);
  }
  console.log(`checked ${pages} page views; ${list.length} distinct violations`);
  await b.close();
  process.exit(list.length ? 1 : 0);
})();

// Screenshots every route at 4 widths and fails on real layout defects.
// Setup: npm i -D playwright && npx playwright install chromium
// Run:   node scripts/ui-check.mjs / /desk /ledger   (console routes need UI_EMAIL and UI_PASSWORD)
import { mkdirSync } from 'node:fs';
import { chromium } from 'playwright';

const base = process.env.UI_BASE ?? 'http://localhost:3001';
const routes = process.argv.slice(2).length ? process.argv.slice(2) : ['/'];
const sizes = [
  ['phone', 390, 844],
  ['tablet', 820, 1180],
  ['laptop', 1366, 768],
  ['wide', 1920, 1080],
];
mkdirSync('ui-shots', { recursive: true });
const browser = await chromium.launch();
let failures = 0;
for (const [name, width, height] of sizes) {
  const context = await browser.newContext({ viewport: { width, height } });
  const page = await context.newPage();
  const errors = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(e.message));
  if (process.env.UI_EMAIL) {
    await page.goto(`${base}/login`);
    await page.fill('input[type=email]', process.env.UI_EMAIL);
    await page.fill('input[type=password]', process.env.UI_PASSWORD ?? '');
    await page.click('button[type=submit]');
    await page.waitForURL((u) => !u.pathname.startsWith('/login'));
  }
  for (const route of routes) {
    errors.length = 0;
    await page.goto(base + route, { waitUntil: 'load' });
    await page.waitForTimeout(1500);
    const r = await page.evaluate(() => {
      const label = (e) =>
        `${e.tagName.toLowerCase()} "${(e.textContent || e.id || '').trim().slice(0, 30)}"`;
      const visible = (e) =>
        e.getBoundingClientRect().width > 0 && getComputedStyle(e).visibility !== 'hidden';
      return {
        pageOverflow: document.documentElement.scrollWidth - innerWidth,
        sideScrollers: [...document.querySelectorAll('body *')]
          .filter(
            (e) =>
              visible(e) &&
              ['auto', 'scroll'].includes(getComputedStyle(e).overflowX) &&
              e.scrollWidth > e.clientWidth + 4,
          )
          .map((e) => `${e.scrollWidth}px inside ${e.clientWidth}px`),
        smallTargets: [...document.querySelectorAll('button, select, input, [role=button], nav a')]
          .filter((e) => {
            const b = e.getBoundingClientRect();
            return visible(e) && (b.height < 44 || b.width < 24);
          })
          .map(label),
      };
    });
    const bad = [];
    if (r.pageOverflow > 0) bad.push(`page overflows by ${r.pageOverflow}px`);
    if (name === 'phone' && r.sideScrollers.length)
      bad.push(`side-scrolling boxes: ${r.sideScrollers.join(', ')}`);
    if (name === 'phone' && r.smallTargets.length)
      bad.push(
        `${r.smallTargets.length} small tap targets: ${r.smallTargets.slice(0, 4).join('; ')}`,
      );
    if (errors.length) bad.push(`console: ${errors[0].slice(0, 120)}`);
    failures += bad.length;
    console.log(`${bad.length ? 'FAIL' : 'ok  '} ${name} ${route} ${bad.join(' | ')}`);
    await page.screenshot({
      path: `ui-shots/${name}${route.replaceAll('/', '_') || '_root'}.png`,
      fullPage: true,
    });
  }
  await context.close();
}
await browser.close();
console.log(
  failures
    ? `${failures} failure(s). Look at ui-shots/ too: passing is necessary, not sufficient.`
    : 'All checks passed. Now LOOK at ui-shots/.',
);
process.exit(failures ? 1 : 0);

// engines.mjs: every page of the live site in WebKit, Firefox and Chromium, on phones, tablets and laptops. Measures what a person would trip over, uses the
// menu, the look switch, the tabs and the copy buttons, and keeps pictures. Prints one line for each fault.
import fs from 'node:fs';
import { chromium, devices, firefox, webkit } from 'playwright';
const base = 'https://www.guards.md';
const map = await (await fetch(`${base}/sitemap.xml`)).text();
const pages = [...map.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
const d = (name) => devices[name];
const sets = {
  webkit: [['iPhone SE', { ...d('iPhone SE'), viewport: { width: 320, height: 568 } }], ['iPhone 13 mini', d('iPhone 13 mini')], ['iPhone 15', d('iPhone 15')], ['iPhone 15 Pro Max', d('iPhone 15 Pro Max')], ['iPhone 15 landscape', d('iPhone 15 landscape')], ['iPad Mini', d('iPad Mini')], ['iPad Pro 11', d('iPad Pro 11')], ['MacBook Safari', { viewport: { width: 1440, height: 900 } }]],
  chromium: [['Galaxy S9+', d('Galaxy S9+')], ['Android 360', { ...d('Pixel 7'), viewport: { width: 360, height: 740 } }], ['Pixel 7', d('Pixel 7')], ['Galaxy Tab S4', d('Galaxy Tab S4')]],
  firefox: [['Firefox 390', { viewport: { width: 390, height: 844 } }], ['Firefox 1280', { viewport: { width: 1280, height: 800 } }]],
};
const only = process.argv[2];
fs.mkdirSync('shots', { recursive: true });
const measure = () => {
  const out = [];
  const W = document.documentElement.clientWidth;
  const wide = document.documentElement.scrollWidth - W;
  if (wide > 0) out.push(`scrolls sideways by ${wide} px`);
  const seen = (e) => e.checkVisibility?.() !== false && e.getClientRects().length > 0;
  const text = (e) => (e.getAttribute('aria-label') || e.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 36);
  // A button that stands alone on a row although it belongs to a group.
  for (const b of document.querySelectorAll('main button, main a[class*="button"], main a[class*="btn"]')) {
    if (!seen(b) || b.closest('[role="tablist"]')) continue;
    const box = b.parentElement; const style = getComputedStyle(box);
    if (!/flex/.test(style.display) || box.children.length < 2) continue;
    const r = b.getBoundingClientRect();
    const mates = [...box.children].filter((c) => c !== b && seen(c));
    const same = mates.filter((c) => { const q = c.getBoundingClientRect(); return q.top < r.bottom - 2 && q.bottom > r.top + 2; });
    if (mates.length > 0 && same.length === 0) out.push(`button alone on a row: "${text(b)}" beside "${text(mates[0])}"`);
  }
  // Too small for a thumb: links inside a sentence are left out.
  if (W < 900) for (const e of document.querySelectorAll('header a, header button, main button, footer a, [role="tab"], summary')) { if (!seen(e)) continue; const r = e.getBoundingClientRect(); if (r.height < 43.5 && r.width > 0) out.push(`low target ${Math.round(r.height)} px: "${text(e)}"`); }
  for (const e of document.querySelectorAll('main h1, main h2, main h3, main p, main li, main td, main th, main button, main label')) { if (!seen(e)) continue; const s = getComputedStyle(e); if (parseFloat(s.fontSize) < 14) out.push(`text of ${s.fontSize}: "${text(e)}"`); const r = e.getBoundingClientRect(); if (r.right > W + 1 && !e.closest('[class*="scroll"], pre, [role="tablist"]')) out.push(`runs out of the page by ${Math.round(r.right - W)} px: "${text(e)}"`); }
  // A command that breaks in the middle of a word.
  for (const c of document.querySelectorAll('main code, main pre')) { if (!seen(c)) continue; const s = getComputedStyle(c); if (s.wordBreak === 'break-all' && c.getClientRects().length > 1) out.push(`command may break inside a word: "${text(c)}"`); }
  return [...new Set(out)];
};
let faults = 0;
for (const [engine, list] of Object.entries(sets)) {
  if (only && only !== engine) continue;
  const browser = await { webkit, chromium, firefox }[engine].launch();
  for (const [name, device] of list) {
    const context = await browser.newContext({ ...device, colorScheme: 'dark', ...(engine === 'chromium' ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}) });
    const say = (page, what) => { faults += 1; console.log(`FAULT ${engine} ${name} ${page} | ${what}`); };
    for (const page of pages) {
      const tab = await context.newPage(); const errors = [];
      tab.on('pageerror', (e) => errors.push(`script error: ${String(e.message).slice(0, 160)}`));
      tab.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text().slice(0, 200)}`); });
      tab.on('response', (r) => { if (r.status() >= 400 && r.url().startsWith(base)) errors.push(`${r.status()} ${r.url()}`); });
      try {
        await tab.goto(base + page, { waitUntil: 'load', timeout: 45000 }); await tab.waitForTimeout(500);
        for (const f of await tab.evaluate(measure)) say(page, f);
        if (['/', '/evals/', '/agents/', '/editor/', '/packages/', '/redaction/'].includes(page)) await tab.screenshot({ path: `shots/${engine}-${name.replace(/\W+/g, '-')}-${page.replace(/\W+/g, '') || 'home'}.png`, fullPage: page !== '/spec/' });
        if (page === '/') {
          const W = await tab.evaluate(() => document.documentElement.clientWidth);
          const menu = tab.locator('header button[popovertarget], header button[aria-controls]').first();
          if (W <= 760 && await menu.count()) {
            await menu.click(); await tab.waitForTimeout(300); await tab.screenshot({ path: `shots/${engine}-${name.replace(/\W+/g, '-')}-menu.png` });
            const links = await tab.evaluate(() => [...document.querySelectorAll('[popover]:popover-open a, nav[data-open] a')].filter((a) => a.getClientRects().length).map((a) => a.textContent.trim()));
            if (links.length < 4) say(page, `the menu shows ${links.length} links`);
            await tab.keyboard.press('Escape'); await tab.waitForTimeout(200);
            if (await tab.evaluate(() => document.querySelectorAll('[popover]:popover-open').length)) say(page, 'Escape does not close the menu');
          }
          // The look switch: both looks, and back after a reload.
          const look = tab.locator('header button[data-theme-toggle], header button[aria-label*="look" i], header button[aria-label*="theme" i], header button[aria-label*="dark" i], header button[aria-label*="light" i]').first();
          if (await look.count()) {
            const was = await tab.evaluate(() => getComputedStyle(document.body).backgroundColor); await look.click(); await tab.waitForTimeout(250);
            const now = await tab.evaluate(() => getComputedStyle(document.body).backgroundColor); if (was === now) say(page, 'the look switch changes nothing');
            for (const f of await tab.evaluate(measure)) say(page, `light look: ${f}`);
            await tab.screenshot({ path: `shots/${engine}-${name.replace(/\W+/g, '-')}-home-light.png`, fullPage: true }); await look.click();
          } else say(page, 'no look switch found');
          // Every tab of the examples shows its own text.
          const tabs = tab.locator('main [role="tab"]'); const n = await tabs.count(); const texts = new Set();
          for (let i = 0; i < n; i += 1) { await tabs.nth(i).scrollIntoViewIfNeeded(); await tabs.nth(i).click(); await tab.waitForTimeout(120); const id = await tabs.nth(i).getAttribute('aria-controls'); const t = id ? await tab.evaluate((x) => { const p = document.getElementById(x); return p && p.getClientRects().length ? p.innerText.slice(0, 400) : ''; }, id) : ''; if (!t) say(page, `tab "${await tabs.nth(i).innerText()}" shows nothing`); else texts.add(t); for (const f of await tab.evaluate(measure)) if (/alone|sideways|runs out/.test(f)) say(page, `tab ${await tabs.nth(i).innerText()}: ${f}`); }
          if (n && texts.size < n - 1) say(page, `${n} tabs show ${texts.size} different texts`);
          const copy = tab.locator('main button:has-text("Copy")').first();
          if (await copy.count()) { const before = (await copy.innerText()).trim(); await copy.scrollIntoViewIfNeeded(); await copy.click(); await tab.waitForTimeout(200); const after = (await copy.innerText()).trim(); if (before === after) say(page, 'the copy button gives no sign that it copied'); }
        }
      } catch (e) { say(page, `did not load or could not be used: ${String(e.message).split('\n')[0].slice(0, 200)}`); }
      for (const e of [...new Set(errors)].slice(0, 4)) say(page, e);
      await tab.close();
    }
    await context.close(); console.log(`done ${engine} ${name}`);
  }
  await browser.close();
}
console.log(`${faults} faults`);

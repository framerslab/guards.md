#!/usr/bin/env node
// Opens every page of site/ in a real browser at many widths, in dark and light, and measures what a reader would notice:
// sideways scrolling, text under 16 px, contrast under 10 to 1, targets that are hard to hit, and a menu that does not work.
//
//   node scripts/site/screens.mjs [--pages /,/spec/] [--widths 320,390,768,1440] [--themes dark,light] [--shots <folder>] [--full]
//   node scripts/site/screens.mjs --card      draws site/og-image.png from scripts/site/og-image.html
//
// Needs puppeteer (npm install --no-save puppeteer) or PUPPETEER_MODULE and PUPPETEER_EXECUTABLE_PATH pointing at one.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const site = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'site');
const option = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? fallback : process.argv[i + 1];
};
const every = fs.readdirSync(site, { recursive: true }).map(String).filter((f) => f.endsWith('index.html')).map((f) => `/${f.split(path.sep).join('/').replace(/index\.html$/, '')}`).sort();
const pages = option('pages', '') ? option('pages').split(',') : every;
const widths = option('widths', '320,360,390,430,560,640,768,820,1024,1280,1440,1920').split(',').map(Number);
const themes = option('themes', 'dark,light').split(',');
const shots = option('shots', '');
const TYPES = { html: 'text/html', css: 'text/css', js: 'text/javascript', svg: 'image/svg+xml', png: 'image/png', woff2: 'font/woff2', json: 'application/json', ico: 'image/x-icon', txt: 'text/plain', md: 'text/markdown', webmanifest: 'application/manifest+json', xml: 'application/xml' };
const csp = /Content-Security-Policy: (.*)/.exec(fs.readFileSync(path.join(site, '_headers'), 'utf8'))[1];

const server = http.createServer((req, res) => {
  const wanted = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  const card = wanted === '/og-image.html' ? path.join(path.dirname(fileURLToPath(import.meta.url)), 'og-image.html') : '';
  const file = card || path.join(site, wanted.endsWith('/') ? `${wanted}index.html` : wanted);
  if (!(card || file.startsWith(site)) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(wanted.startsWith('/api/') ? 204 : 404).end();
    return;
  }
  res.writeHead(200, { 'Content-Type': `${TYPES[path.extname(file).slice(1)] || 'application/octet-stream'}; charset=utf-8`, ...(card ? {} : { 'Content-Security-Policy': csp }) }).end(fs.readFileSync(file));
});
await new Promise((ready) => { server.listen(0, '127.0.0.1', ready); });
const base = `http://127.0.0.1:${server.address().port}`;

const { default: puppeteer } = await import(process.env.PUPPETEER_MODULE ? pathToFileURL(process.env.PUPPETEER_MODULE).href : 'puppeteer');
const browser = await puppeteer.launch({ headless: true, args: ['--no-sandbox', '--hide-scrollbars'] });
if (shots) fs.mkdirSync(shots, { recursive: true });
if (process.argv.includes('--card')) {
  const tab = await browser.newPage();
  await tab.setViewport({ width: 1200, height: 630, deviceScaleFactor: 1 });
  await tab.goto(`${base}/og-image.html`, { waitUntil: 'networkidle0' });
  await tab.evaluate(() => document.fonts.ready.then(() => true));
  await tab.screenshot({ path: path.join(site, 'og-image.png') });
  await browser.close();
  server.close();
  console.log('site/og-image.png drawn');
  process.exit(0);
}

// Runs in the page.
const measure = () => {
  const found = [];
  const wide = document.documentElement.scrollWidth - window.innerWidth;
  if (wide > 0) {
    const guilty = [...document.body.querySelectorAll('*')].filter((e) => e.getBoundingClientRect().right > window.innerWidth + 1).slice(0, 3).map((e) => `${e.tagName.toLowerCase()}.${e.className}`);
    found.push(`scrolls sideways by ${wide} px (${guilty.join(', ')})`);
  }
  // A row with its own scrollbar can hide a choice even when the page fits.
  const install = document.querySelector('[data-cmd-strip]');
  if (install) {
    const row = install.getBoundingClientRect();
    const choices = [...install.querySelectorAll('[data-init-cmd]')];
    if (install.scrollWidth > install.clientWidth + 1) found.push('the install choices scroll sideways');
    for (const choice of choices) {
      const box = choice.getBoundingClientRect();
      if (box.height < 44 || box.left < row.left - 1 || box.right > row.right + 1 ||
          box.top !== row.top || choice.scrollWidth > choice.clientWidth + 1) {
        found.push('install choice cut off, wrapped or too small: ' + choice.textContent);
      }
    }
  }
  for (const el of document.querySelectorAll('main button, main p, main h1, main h2, main label, main summary')) {
    if (!el.checkVisibility() || el.closest('.visually-hidden,[role="tablist"],.table-scroll')) continue;
    if (el.clientWidth && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX === 'hidden') {
      found.push('cut off: ' + el.textContent.trim().slice(0, 40));
    }
  }
  for (const t of document.querySelectorAll('.table-scroll:has(.stack-table)')) if (window.innerWidth <= 760 && t.scrollWidth > t.clientWidth + 1) found.push(`a table that should stack is cut off by ${t.scrollWidth - t.clientWidth} px`);
  const rgb = (c) => (c.match(/[\d.]+/g) || []).map(Number);
  const light = ([r, g, b]) => [r, g, b].map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  const behind = (e) => {
    for (let n = e; n; n = n.parentElement) {
      const c = rgb(getComputedStyle(n).backgroundColor);
      if (c.length === 3 || c[3] === 1) return c;
    }
    return [0, 0, 0];
  };
  const small = new Map();
  const weak = new Map();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent.trim();
    const e = walker.currentNode.parentElement;
    if (!text || !e || e.closest('script,style,noscript,.visually-hidden,[aria-hidden="true"]') || !e.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) continue;
    const s = getComputedStyle(e);
    if (s.clipPath !== 'none' && s.position === 'absolute') continue;
    const size = parseFloat(s.fontSize);
    if (size < 15.99) small.set(`${size} px: "${text.slice(0, 40)}"`, 1);
    const [a, b] = [light(rgb(s.color)), light(behind(e))].sort((x, y) => y - x);
    const contrast = (a + 0.05) / (b + 0.05);
    if (contrast < 10 && !e.closest(':disabled')) weak.set(`${contrast.toFixed(1)} to 1: "${text.slice(0, 40)}"`, 1);
  }
  if (small.size) found.push(`text under 16 px: ${[...small.keys()].slice(0, 3).join('; ')}`);
  if (weak.size) found.push(`contrast under 10: ${[...weak.keys()].slice(0, 3).join('; ')}`);
  const low = [...document.querySelectorAll('header a:not(.skip-link), header button, main button, footer nav a')].filter((e) => e.checkVisibility() && !e.closest('[popover]:not(:popover-open)')).filter((e) => { const r = e.getBoundingClientRect(); return r.height < 43.5 || r.width < 24; });
  const skip = document.querySelector('body a[href]');
  if (skip?.getAttribute('href') !== '#main' || !document.querySelector('main#main')) found.push('the first link of the page does not lead past the header');
  const lost = [...document.querySelectorAll('.stack-table')].filter((e) => e.getAttribute('role') !== 'table' || e.querySelector('tr:not([role]), th:not([role]), td:not([role])'));
  if (lost.length) found.push(`${lost.length} tables lose their meaning for a screen reader when they are stacked`);
  if (low.length) found.push(`${low.length} targets lower than 44 px, first "${(low[0].textContent.trim() || low[0].getAttribute('aria-label') || '').slice(0, 30)}"`);
  if (document.querySelectorAll('h1').length !== 1) found.push(`${document.querySelectorAll('h1').length} main headings`);
  return found;
};

const problems = [];
const say = (where, what) => { problems.push(`${where}: ${what}`); console.error(`${where}: ${what}`); };
let looked = 0;
// Four tabs side by side, one page and theme each.
const jobs = themes.flatMap((theme) => pages.map((page) => ({ theme, page })));
const look = async () => {
  for (let job = jobs.shift(); job; job = jobs.shift()) {
    const { theme, page } = job;
    const context = await browser.createBrowserContext();
    const tab = await context.newPage();
    // At rest: the examples on the home page only play for readers who allow motion.
    await tab.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
    tab.on('pageerror', (e) => say(`${tab.url().replace(base, '')} ${theme}`, `script error ${e.message}`));
    tab.on('console', (m) => { if (m.type() === 'error' && !/favicon|api\/event/.test(m.text())) say(`${tab.url().replace(base, '')} ${theme}`, `console ${m.text().slice(0, 160)}`); });
    await tab.evaluateOnNewDocument((t) => { localStorage.setItem('guards-theme', t); localStorage.setItem('plausible_ignore', 'true'); }, theme);
    await tab.setViewport({ width: widths[0], height: 844, deviceScaleFactor: 1 });
    await tab.goto(base + page, { waitUntil: 'load' });
    await tab.evaluate(() => document.fonts.ready.then(() => true));
    for (const width of widths) {
      await tab.setViewport({ width, height: width < 700 ? 844 : 900, deviceScaleFactor: 1 });
      await new Promise((r) => { setTimeout(r, 60); });
      looked += 1;
      const where = `${page} ${width} ${theme}`;
      for (const what of await tab.evaluate(measure)) say(where, what);
      const name = `${page.replace(/\W+/g, '-').replace(/^-|-$/g, '') || 'home'}-${width}-${theme}`;
      if (shots) await tab.screenshot({ path: path.join(shots, `${name}.png`), fullPage: process.argv.includes('--full') });
      const narrow = await tab.evaluate(() => { const b = document.querySelector('.menu-button'); return Boolean(b && b.checkVisibility()); });
      if (narrow !== width <= 760) say(where, narrow ? 'the menu button shows although the links fit' : 'no menu button');
      if (!narrow || page !== pages[0]) continue;
      await tab.click('.menu-button');
      await new Promise((r) => { setTimeout(r, 320); });
      const open = await tab.evaluate(() => {
        const m = document.querySelector('#site-menu');
        const r = m.getBoundingClientRect();
        const links = [...m.querySelectorAll('a')];
        return { open: m.matches(':popover-open'), links: links.length, low: links.filter((a) => a.getBoundingClientRect().height < 43.5).length, wide: m.scrollWidth > m.clientWidth, top: Math.round(r.top), header: Math.round(document.querySelector('.site-header').getBoundingClientRect().bottom), expanded: document.querySelector('.menu-button').ariaExpanded ?? document.querySelector('.menu-button').getAttribute('aria-expanded') };
      });
      if (!open.open || open.links < 10) say(where, `the menu did not open (${JSON.stringify(open)})`);
      if (open.low || open.wide || Math.abs(open.top - open.header) > 2) say(where, `the open menu is wrong: ${JSON.stringify(open)}`);
      for (const what of await tab.evaluate(measure)) say(`${where} menu open`, what);
      if (shots) await tab.screenshot({ path: path.join(shots, `${name}-menu.png`) });
      await tab.keyboard.press('Escape');
      await new Promise((r) => { setTimeout(r, 280); });
      const after = await tab.evaluate(() => ({ open: document.querySelector('#site-menu').matches(':popover-open'), focus: document.activeElement?.className }));
      if (after.open || !/menu-button/.test(after.focus || '')) say(where, `Escape did not close the menu and give the focus back (${JSON.stringify(after)})`);
    }
      await context.close();
  }
};
await Promise.all(Array.from({ length: 4 }, look));
// The examples on the home page play for readers who allow motion: the second one has to come, and a pause has to show everything.
if (pages.includes('/')) {
  const tab = await browser.newPage();
  tab.on('pageerror', (e) => say('/ playing', `script error ${e.message}`));
  await tab.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'no-preference' }]);
  await tab.setViewport({ width: 1440, height: 900 });
  await tab.goto(`${base}/`, { waitUntil: 'load' });
  await tab.waitForSelector('.stage .tab:nth-child(2)[aria-selected="true"]', { timeout: 40000 }).catch(() => say('/ playing', 'the second example never came'));
  await tab.click('.play');
  if (await tab.$('.call[data-at]')) say('/ playing', 'a call stays hidden after a pause');
}

await browser.close();
server.close();
console.log(`${looked} views of ${pages.length} pages, ${problems.length} problems`);
process.exit(problems.length ? 1 : 0);

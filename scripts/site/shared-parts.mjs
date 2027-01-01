#!/usr/bin/env node
// Puts the one header (with the phone menu) and the one footer into every page of site/.
//
//   node scripts/site/shared-parts.mjs           write them
//   node scripts/site/shared-parts.mjs --check   change nothing, exit 1 when a page differs (CI)
//
// Edit scripts/site/header.html and scripts/site/footer.html, never the copies in the pages.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const site = path.join(here, '..', '..', 'site');
const read = (name) => fs.readFileSync(path.join(here, name), 'utf8').replace(/\r\n/g, '\n').trimEnd();
const [header, footer] = [read('header.html'), read('footer.html')];
// The wordmark uses Mono and the navigation uses Next on every page.
const fonts = ['next', 'mono'].map(family =>
  `  <link rel="preload" href="/fonts/atkinson-hyperlegible-${family}.woff2" as="font" type="font/woff2" crossorigin />`
).join('\n');
const icons = [
  '  <link rel="shortcut icon" href="/favicon.ico" />',
  '  <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48" type="image/x-icon" />',
  '  <link rel="icon" type="image/png" sizes="48x48" href="/favicon-48x48.png" />',
  '  <link rel="icon" type="image/png" sizes="96x96" href="/icon-serp-96.png" />',
  '  <link rel="icon" type="image/png" sizes="32x32" href="/favicon-32x32.png" />',
  '  <link rel="icon" type="image/png" sizes="16x16" href="/favicon-16x16.png" />',
  '  <link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png" />',
  '  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />',
  '  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />',
].join('\n');
const check = process.argv.includes('--check');

const pages = fs.readdirSync(site, { recursive: true }).map(String).filter((f) => f.endsWith('.html')).sort();
const wrong = [];
for (const page of pages) {
  const file = path.join(site, page);
  const text = fs.readFileSync(file, 'utf8');
  const address = `/${page.split(path.sep).join('/').replace(/index\.html$/, '')}`;
  // The page a reader is on is marked in the menus. An article belongs to its list, and a page of the documentation to Docs.
  const current = /^\/(?:blog|docs)\//.exec(address)?.[0] ?? address;
  const mark = (html) => html.replaceAll(`<a href="${current}"`, `<a href="${current}" aria-current="page"`)
    .replaceAll(`class="wordmark" href="${current}"`, `class="wordmark" href="${current}" aria-current="page"`);
  const parts = [[/^ *<header class="site-header">[\s\S]*?<\/header>/m, header], [/^ *<footer class="site-footer">[\s\S]*?<\/footer>/m, footer]];
  let next = text.replace(/<head>[\s\S]*?<\/head>/, head => {
    const clean = head.replace(/^ *<link rel="preload" href="\/fonts\/[^"]+\.woff2"[^>]*>\r?\n/gm, '');
    const withIcon = clean.replace(/(?:^ *<link rel="(?:shortcut )?icon"[^>]*>\r?\n|^ *<link rel="apple-touch-icon"[^>]*>\r?\n)+/m, icons + '\n');
    return withIcon.replace(/^ *<meta name="theme-color"/m, line => fonts + '\n' + line);
  });
  if (!next.includes(fonts)) throw new Error(`${page} has no place for the font links`);
  for (const [pattern, part] of parts) {
    if (!pattern.test(next)) throw new Error(`${page} has no ${part.includes('<header') ? 'header' : 'footer'} to replace`);
    next = next.replace(pattern, () => mark(part));
  }
  if (next === text) continue;
  wrong.push(page);
  if (!check) fs.writeFileSync(file, next);
}
// Links inside the site: every page, file and place on a page that one of them names has to exist.
const html = new Map(pages.map((p) => [`/${p.split(path.sep).join('/').replace(/index\.html$/, '')}`, fs.readFileSync(path.join(site, p), 'utf8')]));
const dead = [];
for (const [address, text] of html) {
  for (const [, href] of text.matchAll(/href="([/#][^"]*)"/g)) {
    // The editor takes a whole file from the address after #policy=, so that is not a place on its page.
    const [file, place] = href.replace(/#policy=[\w-]+$/, '').split('#');
    const to = file.split('?')[0] || address;
    if (html.has(to) ? place && !html.get(to).includes(`id="${place}"`) : !fs.existsSync(path.join(site, to))) dead.push(`${address} links to ${href}`);
  }
}
if (dead.length > 0) {
  console.error(`These links lead nowhere:\n  ${[...new Set(dead)].join('\n  ')}`);
  process.exit(1);
}

if (check && wrong.length > 0) {
  console.error(`These pages need the shared header, footer or font links. Run node scripts/site/shared-parts.mjs:\n  ${wrong.join('\n  ')}`);
  process.exit(1);
}
console.log(check ? `${pages.length} pages carry the shared header and footer, and every link inside the site leads somewhere` : `${wrong.length} of ${pages.length} pages updated`);

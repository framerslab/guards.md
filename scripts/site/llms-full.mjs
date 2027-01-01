#!/usr/bin/env node
// Write the reading copy from the pages themselves.
//
//   node scripts/site/llms-full.mjs           write it
//   node scripts/site/llms-full.mjs --stdout  preview it without changing files
//   node scripts/site/llms-full.mjs --check   change nothing, exit 1 when it is out of date (CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { STARTER_TEMPLATES } from '../../site/guards-compiler.js';

const site = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'site');
const sitemap = fs.readFileSync(path.join(site, 'sitemap.xml'), 'utf8');
const pages = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(([, url]) => new URL(url));
if (!pages.length) throw new Error('No pages found in sitemap.xml');
const decode = (s) => s.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"').replaceAll('&#x27;', "'").replaceAll('&#39;', "'").replaceAll('&nbsp;', ' ').replaceAll('&amp;', '&');
// Tags go until none is left, also where taking one out would leave another.
const withoutTags = (html) => {
  let text = html;
  for (let before = ''; before !== text;) {
    before = text;
    text = text.replace(/<[^>]*>/g, '');
  }
  return text.replaceAll('<', '');
};
const inline = (html) => decode(withoutTags(html
  .replace(/<a [^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g, (_, href, text) => (href.startsWith('#') ? text : `[${text}](${href.startsWith('/') ? `https://www.guards.md${href}` : href})`))
  .replace(/<code[^>]*>([\s\S]*?)<\/code>/g, '`$1`')
  .replace(/<(?:strong|b)(?: [^>]*)?>([\s\S]*?)<\/(?:strong|b)>/g, '**$1**')
  ).replace(/\s+/g, ' ')).trim();

// Every tab becomes a heading over what it opens.
function openTabs(html) {
  const names = new Map([...html.matchAll(/<button [^>]*role="tab" id="([^"]+)"[^>]*>([^<]+)<\/button>/g)].map(([, id, name]) => [id, name]));
  if (!names.size) throw new Error('No tabs found');
  return html
    .replace(/(<div [^>]*role="tabpanel"[^>]*aria-labelledby="([^"]+)"[^>]*>)/g, (_, start, id) => `${start}<h3>${names.get(id)}</h3>`)
    .replace(/<code id="(?:init-cmd-text|place-\w+)">([\s\S]*?)<\/code>/g, '<pre>$1</pre>')
    .replace(/<p class="(?:ways-key|own-note)"[\s\S]*?<\/p>/g, '');
}

function editorSections(html) {
  const headings = new Map();
  for (const [, name, label] of html.matchAll(/<button [^>]*data-wb-tab="([^"]+)"[^>]*>([^<]+)<\/button>/g)) {
    headings.set(name, label);
  }
  const examples = STARTER_TEMPLATES.map(item => `<li><strong>${item.label}</strong> — ${item.summary}</li>`);
  return html
    .replace(/<div id="wb-panel-([\w-]+)"[^>]*>/g, (_, name) => `<h2>${headings.get(name)}</h2>`)
    .replace(/<div id="wb-template-grid"[^>]*><\/div>/, () => examples.join('\n'))
    .replace(/<div class="table-carousel" data-wb-valtable-carousel>[\s\S]*?<\/table>/g, '');
}

// Takes these elements out, until none is left.
const without = (html, elements) => {
  let left = html;
  for (let before = ''; before !== left;) {
    before = left;
    left = left.replace(elements, '');
  }
  return left;
};

const toText = (html, page) => {
  let body = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/)?.[1];
  if (!body || !body.includes('<h1')) throw new Error('No main heading on ' + page);
  if (page === '/' || page === '/evals/') body = openTabs(body);
  if (page === '/editor/') body = editorSections(body);
  const main = without(body, /<(script|style|svg|button|textarea)\b[\s\S]*?<\/\1>/g)
    .replace(/<div class="code-head">[\s\S]*?<\/div>/g, '')
    .replace(/<div id="policy-stale-banner"[\s\S]*?<\/div>/g, '')
    .replace(/(<li>(?:(?!<\/?li>)[\s\S])*?)<ul>/g, '$1</li><ul>') // the items of a list inside an item are lines of their own
    .replace(/<label class="(?:wb-field|wb-check-row)"[^>]*>([\s\S]*?)<\/label>/g, (_, content) => {
      const label = content.match(/<span>([\s\S]*?)<\/span>/)?.[1];
      const options = [...content.matchAll(/<option[^>]*>([^<]+)<\/option>/g)].map(m => m[1]);
      return label ? '<li>' + label + (options.length ? ' — ' + options.join(' / ') : '') + '</li>' : '';
    });
  const out = [];
  const blocks = /<(h[1-4]|p|li|pre|tr|dt|dd|figcaption|summary)(?: [^>]*)?>([\s\S]*?)<\/\1>/g;
  for (const [, tag, body] of main.matchAll(blocks)) {
    if (tag === 'pre') {
      const text = decode(withoutTags(body)).trimEnd();
      if (text) out.push('```', text, '```', '');
    } else if (tag === 'tr') {
      const cells = [...body.matchAll(/<t[hd](?: [^>]*)?>([\s\S]*?)<\/t[hd]>/g)].map((m) => inline(m[1]));
      out.push(`| ${cells.join(' | ')} |`);
      if (/<th scope="col"/.test(body)) out.push(`|${cells.map(() => ' --- |').join('')}`);
    } else {
      const text = inline(body);
      if (!text) continue;
      if (tag[0] === 'h') out.push('', `${'#'.repeat(Number(tag[1]) + 1)} ${text}`, '');
      else if (tag === 'summary') out.push('', '### ' + text, '');
      else if (tag === 'li') out.push(`- ${text}`);
      else if (tag === 'dt') out.push(`- ${text}`);
      else if (tag === 'dd') out[out.length - 1] += `: ${text}`;
      else out.push(text, '');
    }
  }
  return out.join('\n').replace(/(\|\n)(?=[^|\n])/g, '$1\n').replace(/\n{3,}/g, '\n\n').trim();
};

const parts = ['# GUARDS.md', '', '> The pages in the site map, without menus, buttons or live results. A short list is at https://www.guards.md/llms.txt', ''];
for (const page of pages) {
  const file = path.join(site, page.pathname, page.pathname.endsWith('/') ? 'index.html' : '');
  if (!file.endsWith('.html')) continue;
  const html = fs.readFileSync(file, 'utf8');
  parts.push(`---\n\nPage: ${page.href}\n`, toText(html, page.pathname), '');
}
const next = `${parts.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
const file = path.join(site, 'llms-full.txt');
if (process.argv.includes('--stdout')) {
  process.stdout.write(next);
} else if (process.argv.includes('--check')) {
  if (fs.readFileSync(file, 'utf8') !== next) {
    console.error('site/llms-full.txt is out of date. Run node scripts/site/llms-full.mjs');
    process.exit(1);
  }
  console.log('llms-full.txt says what the pages say');
} else {
  fs.writeFileSync(file, next);
  console.log(`llms-full.txt written, ${Math.round(next.length / 1024)} KB`);
}

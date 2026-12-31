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
const ENTITIES = { lt: '<', gt: '>', quot: '"', '#x27': "'", '#39': "'", nbsp: ' ', amp: '&' };
const decode = (s) => s.replace(/&(lt|gt|quot|#x27|#39|nbsp|amp);/g, (_, e) => ENTITIES[e]);
const isAsciiAlpha = (code) => (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
const isTagBoundary = (ch) => !ch || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '/' || ch === '>';

// Tags go until none is left, also where taking one out would leave another.
const withoutTags = (html) => {
  let text = html;
  while (text.includes('<')) {
    let out = '';
    let pos = 0;
    while (pos < text.length) {
      const open = text.indexOf('<', pos);
      if (open < 0) {
        out += text.slice(pos);
        break;
      }
      out += text.slice(pos, open);
      const close = text.indexOf('>', open + 1);
      if (close < 0) {
        out += text.slice(open + 1);
        break;
      }
      pos = close + 1;
    }
    text = out;
  }
  return text;
};
const inline = (html) => decode(withoutTags(html
  .replace(/<a [^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g, (_, href, text) => (href.startsWith('#') ? text : `[${text}](${href.startsWith('/') ? `https://www.guards.md${href}` : href})`))
  .replace(/<code[^>]*>([\s\S]*?)<\/code>/g, '`$1`')
  .replace(/<(?:strong|b)(?: [^>]*)?>([\s\S]*?)<\/(?:strong|b)>/g, '**$1**')
  ).replace(/\s+/g, ' ')).trim();

// Group each install choice with its own command, note and example before removing buttons.
function installChoices(html) {
  const choices = new Map();
  for (const [, attrs, title] of html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)) {
    const key = /data-pm="([^"]+)"/.exec(attrs)?.[1];
    if (!key) continue;
    const command = /data-init-cmd="([^"]+)"/.exec(attrs)?.[1];
    choices.set(key, { title, command });
  }
  const rest = html.replace(/<(p|figcaption|pre)\b[^>]*>([\s\S]*?)<\/\1>/g, (block, tag, body) => {
    if (!block.includes('data-for=')) return block;
    if (tag === 'figcaption') {
      for (const [, key, label] of body.matchAll(/<span data-for="([^"]+)"[^>]*>([\s\S]*?)<\/span>/g)) {
        choices.get(key).label = label;
      }
    } else {
      const key = /data-for="([^"]+)"/.exec(block)[1];
      choices.get(key)[tag] = body;
    }
    return '';
  });
  if (!choices.size || !rest.includes('id="init-cmd-text"')) throw new Error('No install choices found');
  const sections = [...choices.values()].map(({ title, command, p, label, pre }) => {
    if (!title || !command || !p) throw new Error('Missing install instructions for ' + title);
    return `<h2>${title}</h2><pre>${command}</pre><p>${p}</p>` +
      (label ? `<p>${label}</p>` : '') + (pre ? `<pre>${pre}</pre>` : '');
  });
  return rest.replace(/<code id="init-cmd-text"[^>]*>[\s\S]*?<\/code>/, () => sections.join('\n'));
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

// Takes these elements out by tag name, until none is left.
const without = (html, tagNames) => {
  const blocked = new Set(tagNames.map((t) => t.toLowerCase()));
  let text = html;
  for (let before = ''; before !== text;) {
    before = text;
    const lower = text.toLowerCase();
    let out = '';
    let pos = 0;
    while (pos < text.length) {
      const open = text.indexOf('<', pos);
      if (open < 0) {
        out += text.slice(pos);
        break;
      }
      let nameEnd = open + 1;
      while (nameEnd < text.length && isAsciiAlpha(text.charCodeAt(nameEnd))) {
        nameEnd += 1;
      }
      const tag = lower.slice(open + 1, nameEnd);
      if (!tag || !blocked.has(tag) || !isTagBoundary(text[nameEnd])) {
        out += text.slice(pos, open + 1);
        pos = open + 1;
        continue;
      }
      out += text.slice(pos, open);
      const openEnd = text.indexOf('>', nameEnd);
      if (openEnd < 0) break;
      const needle = `</${tag}`;
      let searchFrom = openEnd + 1;
      let nextPos = text.length;
      while (searchFrom < text.length) {
        const closeStart = lower.indexOf(needle, searchFrom);
        if (closeStart < 0) break;
        const afterName = closeStart + needle.length;
        const nextCh = text[afterName];
        if (!nextCh || nextCh === '>' || nextCh === ' ' || nextCh === '\t' || nextCh === '\r' || nextCh === '\n') {
          const closeEnd = text.indexOf('>', afterName);
          nextPos = closeEnd < 0 ? text.length : closeEnd + 1;
          break;
        }
        searchFrom = afterName;
      }
      pos = nextPos;
    }
    text = out;
  }
  return text;
};

const toText = (html, page) => {
  let body = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/)?.[1];
  if (!body || !body.includes('<h1')) throw new Error('No main heading on ' + page);
  if (page === '/') body = installChoices(body);
  if (page === '/editor/') body = editorSections(body);
  const main = without(body, ['script', 'style', 'svg', 'button', 'textarea'])
    .replace(/<div class="code-head">[\s\S]*?<\/div>/g, '')
    .replace(/<div id="policy-stale-banner"[\s\S]*?<\/div>/g, '')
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

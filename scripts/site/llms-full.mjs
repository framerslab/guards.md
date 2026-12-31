#!/usr/bin/env node
// Writes site/llms-full.txt from the pages themselves, so that the text for AI tools never says something else than the site.
//
//   node scripts/site/llms-full.mjs           write it
//   node scripts/site/llms-full.mjs --check   change nothing, exit 1 when it is out of date (CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const site = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'site');
const pages = ['', 'agents/', 'tests/', 'packages/', 'redaction/', 'faq/', 'self-host/', 'about/', 'contact/'];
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

const toText = (html) => {
  const main = html.slice(html.indexOf('<main'), html.indexOf('</main>'))
    .replace(/<(script|style|svg|button|textarea|details)[\s\S]*?<\/\1>/g, '')
    .replace(/<div class="code-head">[\s\S]*?<\/div>/g, '')
    .replace(/<code id="init-cmd-text"[^>]*>([\s\S]*?)<\/code>/, '<pre>$1</pre>');
  const out = [];
  const blocks = /<(h[1-4]|p|li|pre|tr|dt|dd|figcaption)(?: [^>]*)?>([\s\S]*?)<\/\1>/g;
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
      else if (tag === 'li') out.push(`- ${text}`);
      else if (tag === 'dt') out.push(`- ${text}`);
      else if (tag === 'dd') out[out.length - 1] += `: ${text}`;
      else out.push(text, '');
    }
  }
  return out.join('\n').replace(/(\|\n)(?=[^|\n])/g, '$1\n').replace(/\n{3,}/g, '\n\n').trim();
};

const parts = ['# GUARDS.md', '', '> The text of https://www.guards.md/ for AI tools, page by page. A short list of the pages is at https://www.guards.md/llms.txt', ''];
for (const page of pages) parts.push(`---\n\nPage: https://www.guards.md/${page}\n`, toText(fs.readFileSync(path.join(site, page, 'index.html'), 'utf8')), '');
const next = `${parts.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
const file = path.join(site, 'llms-full.txt');
if (process.argv.includes('--check')) {
  if (fs.readFileSync(file, 'utf8') !== next) {
    console.error('site/llms-full.txt is out of date. Run node scripts/site/llms-full.mjs');
    process.exit(1);
  }
  console.log('llms-full.txt says what the pages say');
} else {
  fs.writeFileSync(file, next);
  console.log(`llms-full.txt written, ${Math.round(next.length / 1024)} KB`);
}

#!/usr/bin/env node
// Writes the text of site/spec/index.html from SPEC.md, so that the page and the file never say two things.
//
//   node scripts/site/spec.mjs           write it
//   node scripts/site/spec.mjs --check   change nothing, exit 1 when the page is not what this writes (CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const page = path.join(root, 'site/spec/index.html');
const REPOSITORY = 'https://github.com/framerslab/guards.md/blob/master/';
// Where other pages, and links from elsewhere, point to. A heading that isn't here gets its name from its words.
const IDS = {
  'The keys': 'keys',
  'Reading the file': 'schema',
  'Closed files': 'closed-files',
  'Keys, passwords and personal data in a text': 'boundaries',
  Subfolders: 'inheritance',
  'What holds for every program': 'host-checks',
  'Saying that a program follows this': 'portability',
  "What a file like this can't do": 'limits',
  'Files from before 1.0 was final': 'older-files',
  Changes: 'governance',
  'The kinds in each group': 'detectors',
  'Patterns of your own': 'byog',
};

const escape = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const idOf = (title) => IDS[title] || title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

// A long name may break after a slash, a dot or an underscore. Short names, hyphenated words and flags stay whole.
function code(text) {
  const shown = escape(text);
  if (text.length <= 16 || /^-/.test(text) || /^[a-z]+(?:-[a-z]+)+$/.test(text)) return `<code class="nb">${shown}</code>`;
  return `<code>${shown.replace(/([/_]|\.(?=[a-z])|, )(?=[^<]{2})/g, '$1<wbr>')}</code>`;
}

function inline(text) {
  const out = [];
  for (const part of text.split(/(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))/)) {
    if (part.startsWith('`') && part.length > 1) out.push(code(part.slice(1, -1)));
    else if (part.startsWith('**')) out.push(`<strong>${inline(part.slice(2, -2))}</strong>`);
    else if (/^\[[^\]]+\]\(/.test(part)) {
      const [, label, to] = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(part);
      const href = to.replace(/^https:\/\/www\.guards\.md(?=\/)/, '').replace(/^\.\//, REPOSITORY);
      out.push(`<a href="${escape(href)}">${inline(label)}</a>`);
    } else out.push(escape(part));
  }
  return out.join('');
}

const cells = (line) => line.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll('\\|', '|'));

function table(rows) {
  const [head, , ...body] = rows.map(cells);
  const out = [
    '        <div class="table-scroll">',
    '          <table role="table" class="ruled-table stack-table labels-above">',
    '            <thead role="rowgroup">',
    '              <tr role="row">',
    ...head.map((cell) => `                <th role="columnheader" scope="col">${inline(cell)}</th>`),
    '              </tr>',
    '            </thead>',
    '            <tbody role="rowgroup">',
  ];
  for (const [first, ...rest] of body) {
    out.push('              <tr role="row">', `                <th role="rowheader" scope="row"><span class="cell">${inline(first)}</span></th>`);
    rest.forEach((cell, i) => out.push(`                <td role="cell" data-label="${escape(head[i + 1])}"><span class="cell">${inline(cell) || 'Nothing'}</span></td>`));
    out.push('              </tr>');
  }
  return [...out, '            </tbody>', '          </table>', '        </div>'].join('\n');
}

let frames = 0;
function frame(lines) {
  frames += 1;
  const id = `spec-file-${frames}`;
  return [
    '        <div class="code-frame">',
    '          <div class="code-head">',
    '            <span>GUARDS.md</span>',
    `            <button type="button" class="bar-btn" data-copy-target="#${id}" aria-label="Copy: GUARDS.md, example ${frames}">Copy</button>`,
    '          </div>',
    `          <pre role="group" id="${id}" class="code-body keeps-lines" tabindex="0" aria-label="GUARDS.md, example ${frames}">${escape(lines.join('\n'))}</pre>`,
    '        </div>',
  ].join('\n');
}

// What stands between two headings.
function blocks(lines) {
  const out = [];
  for (let i = 0; i < lines.length; ) {
    const line = lines[i];
    const take = (fits) => {
      const from = i;
      while (i < lines.length && fits(lines[i], i - from)) i += 1;
      return lines.slice(from, i);
    };
    if (line.trim() === '' || line === '---') i += 1;
    else if (line.startsWith('```')) {
      i += 1;
      out.push(frame(take((one) => !one.startsWith('```'))));
      i += 1;
    } else if (line.startsWith('### ')) {
      out.push(`        <h3 id="${idOf(line.slice(4))}">${inline(line.slice(4))}</h3>`);
      i += 1;
    } else if (line.startsWith('|')) out.push(table(take((one) => one.startsWith('|'))));
    else if (/^(?:- |\d+\. )/.test(line)) {
      const tag = line.startsWith('- ') ? 'ul' : 'ol';
      const items = take((one) => /^(?:- |\d+\. |\s+\S)/.test(one)).join('\n').split(/\n(?=- |\d+\. )/);
      out.push([`        <${tag} class="plain-list">`, ...items.map((one) => `          <li>${inline(one.replace(/^(?:- |\d+\. )/, '').replace(/\n\s+/g, ' '))}</li>`), `        </${tag}>`].join('\n'));
    } else out.push(`        <p>${inline(take((one, n) => one.trim() !== '' && (n === 0 || !/^(?:- |\d+\. |\||```|#)/.test(one))).join(' '))}</p>`);
  }
  return out.join('\n');
}

const text = fs.readFileSync(path.join(root, 'SPEC.md'), 'utf8').replace(/\r\n/g, '\n');
const [opening, ...chapters] = text.split(/\n(?=## )/);
const intro = opening.split('\n').slice(1).filter((line) => !/^- \*\*(?:Status|License|Steward|This page|Repository):\*\*/.test(line));
const named = chapters.map((one) => {
  const [head, ...lines] = one.split('\n');
  const title = head.slice(3).replace(/^(?:\d+|Appendix [A-Z])\. /, '');
  return { title, shown: head.slice(3), id: idOf(title), lines };
});
const made = [
  '    <section class="doc-section page-intro">',
  '      <div class="wrap">',
  '        <h1>GUARDS.md <span class="nb">1.0 specification</span></h1>',
  blocks(intro),
  `        <p>If you only want to use GUARDS.md, <a href="/">the overview</a> is enough. This page is made from <a href="${REPOSITORY}SPEC.md">SPEC.md</a> in the repository. There are also <a href="/schemas/guards-md-v1.schema.json">a JSON schema</a> and <a href="${REPOSITORY}conformance/guards-md-v1/fixtures.json">the shared test cases</a>.</p>`,
  '        <h2 id="contents">Contents</h2>',
  '        <ol class="plain-list">',
  ...named.map(({ id, title }) => `          <li><a href="#${id}">${inline(title)}</a></li>`),
  '        </ol>',
  '      </div>',
  '    </section>',
  ...named.flatMap(({ id, shown, lines }) => [
    '',
    `    <section id="${id}" class="doc-section" aria-labelledby="${id}-title">`,
    '      <div class="wrap">',
    `        <h2 id="${id}-title">${inline(shown)}</h2>`,
    blocks(lines),
    '      </div>',
    '    </section>',
  ]),
].join('\n');

const before = fs.readFileSync(page, 'utf8').replace(/\r\n/g, '\n');
const from = before.indexOf('<main id="main" tabindex="-1">\n') + '<main id="main" tabindex="-1">\n'.length;
const to = before.indexOf('\n  </main>');
if (from < 40 || to < from) throw new Error('site/spec/index.html has no main part');
const after = before.slice(0, from) + made + before.slice(to);
if (process.argv.includes('--check')) {
  if (after !== before) {
    console.error('site/spec/index.html is not what scripts/site/spec.mjs writes from SPEC.md. Run node scripts/site/spec.mjs');
    process.exit(1);
  }
  console.log('The specification page says what SPEC.md says');
} else {
  if (after !== before) fs.writeFileSync(page, after);
  console.log(`site/spec/index.html: ${named.length} parts from SPEC.md, ${frames} examples`);
}

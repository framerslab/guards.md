#!/usr/bin/env node
// Writes the documentation: the list of its pages with the search, on the left of each of them, the index that the search
// reads, and the pages that are made from a file of the repository.
//
//   node scripts/site/docs.mjs           write them
//   node scripts/site/docs.mjs --check   change nothing, exit 1 when something differs (CI)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { escape, markdown, slug } from './markdown.mjs';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const site = path.join(root, 'site');
const check = process.argv.includes('--check');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8').replace(/\r\n/g, '\n');
const REPOSITORY = 'https://github.com/framerslab/guards.md/blob/master/';

const NAV = [
  ['Get started', [
    ['/docs/', 'Set up GUARDS.md'],
    ['/docs/examples/', 'Examples to copy'],
    ['/docs/actions/', 'Rules for actions'],
    ['/yolo-mode/', 'Agents without prompts'],
    ['/ignore-files/', 'Ignore files of each agent'],
  ]],
  ['Coding agents', [
    ['/agents/', 'All agents'],
    ['/agents/claude-code/', 'Claude Code'],
    ['/agents/codex/', 'Codex'],
    ['/agents/copilot/', 'GitHub Copilot'],
    ['/agents/opencode/', 'OpenCode'],
    ['/agents/antigravity/', 'Antigravity'],
  ]],
  ['Your own app', [
    ['/packages/', 'Libraries for ten languages'],
    ['/redaction/', 'Secrets in streamed replies'],
    ['/guardrails/', 'What guardrails are'],
    ['/self-host/', 'Run it yourself'],
    ['/catalog/', 'Catalog of packages and tools'],
  ]],
  ['Reference', [
    ['/spec/', 'Specification'],
    ['/evals/', 'Tests and results'],
    ['/faq/', 'Questions and answers'],
    ['/docs/changelog/', 'Changelog'],
    ['/editor/', 'Editor'],
    ['/blog/', 'Engineering notes'],
  ]],
];
// These keep their whole width: the editor and the catalog are tools, and the notes are articles.
const WITHOUT = new Set(['/editor/', '/blog/', '/catalog/']);
const fileOf = (address) => path.join(site, address, 'index.html');
const plain = (html) => html.replace(/<(script|style|svg)\b[\s\S]*?<\/\1>|<button\b[\s\S]*?<\/button>/g, ' ').replace(/<wbr>/g, '').replace(/<\/(?:p|li|td|th|tr|h\d|pre|div)>/g, ' ').replace(/<[^>]+>/g, '')
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();

// Each heading with the place that a link leads to: its own id, or that of the section around it.
function parts(main) {
  const found = [];
  let place = '';
  for (const m of main.matchAll(/<(section|article|div)\b[^>]*?\bid="([^"]+)"[^>]*>|<(h[1-3])\b([^>]*)>([\s\S]*?)<\/\3>/g)) {
    if (m[1]) { if (m[1] !== 'div') place = m[2]; continue; }
    const own = /\bid="([^"]+)"/.exec(m[4])?.[1];
    found.push({ level: Number(m[3][1]), id: m[3] === 'h1' ? '' : m[3] === 'h2' && place ? place : own || place, title: plain(m[5]), from: m.index + m[0].length, at: m.index });
    if (m[3] === 'h2') place = '';
  }
  return found.map((one, i) => ({ ...one, text: plain(main.slice(one.from, found[i + 1]?.at ?? main.length)) }));
}
const mainOf = (html) => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)[1];

function side(address, html) {
  const here = parts(mainOf(html)).filter((one) => one.level === 2 && one.id && one.id !== 'contents');
  const inPage = here.length > 1 && here.length <= 24 && !WITHOUT.has(address)
    ? [`            <ul class="docs-here" aria-label="On this page">`, ...here.map((one) => `              <li><a href="#${one.id}">${escape(one.title)}</a></li>`), '            </ul>'] : [];
  return [
    '  <div class="docs-shell">',
    '  <!-- docs-side: scripts/site/docs.mjs writes this -->',
    '  <aside class="docs-side" aria-label="Documentation">',
    '    <div class="docs-tools">',
    '      <form class="docs-search" role="search" action="/docs/">',
    '        <label class="visually-hidden" for="docs-query">Search the documentation</label>',
    '        <input id="docs-query" name="q" type="search" placeholder="Search the docs" autocomplete="off" autocapitalize="off" spellcheck="false" aria-controls="docs-results" aria-describedby="docs-said" />',
    '      </form>',
    '      <button type="button" class="plain-btn docs-menu-key" data-docs-menu aria-expanded="false" aria-controls="docs-nav">All pages</button>',
    '    </div>',
    '    <p id="docs-said" class="docs-said" role="status"></p>',
    '    <ul id="docs-results" class="docs-results" hidden></ul>',
    '    <nav id="docs-nav" class="docs-nav" aria-label="Pages of the documentation">',
    ...NAV.flatMap(([title, pages], n) => [
      `      <p id="docs-group-${n + 1}" class="docs-group">${title}</p>`,
      `      <ul aria-labelledby="docs-group-${n + 1}">`,
      ...pages.flatMap(([to, name]) => (to === address
        ? [`        <li><a href="${to}" aria-current="page">${name}</a>`, ...inPage.map((line) => line.slice(2)), '        </li>']
        : [`        <li><a href="${to}">${name}</a></li>`])),
      '      </ul>',
    ]),
    '    </nav>',
    '  </aside>',
    '  <!-- /docs-side -->',
  ].join('\n');
}

function framed(address, html) {
  const bare = html.replace(/ *<div class="docs-shell">\n *<!-- docs-side:[\s\S]*?<!-- \/docs-side -->\n/, '').replace(/( *<\/main>)\n *<\/div><!-- \/docs-shell -->/, '$1').replace(/\n *<script type="module" src="\/docs-nav\.js[^"]*"><\/script>/, '');
  const stamp = /src="\/app\.js(\?v=[^"]+)"/.exec(bare)[1];
  const out = bare.replace(/^( *<main id="main")/m, () => `${side(address, bare)}\n  <main id="main"`).replace(/^( *)<\/main>/m, () => '  </main>\n  </div><!-- /docs-shell -->')
    .replace(/^( *<script type="module" src="\/app\.js[^"]*"><\/script>)/m, (line) => `${line}\n  <script type="module" src="/docs-nav.js${stamp}"></script>`);
  if (!out.includes('docs-shell') || !out.includes('/docs-nav.js')) throw new Error(`${address} has no place for the list of pages`);
  return out;
}

// The pages made from a file. They take head, header and footer from the setup page.
const pattern = read('site/docs/index.html');
function made(address, { title, description, headline, main }) {
  if (title.length > 65 || description.length > 160) throw new Error(`${address}: the title has ${title.length} characters, the description ${description.length}`);
  const was = { title: /<title>(.*?)<\/title>/.exec(pattern)[1], description: /<meta name="description" content="([^"]*)"/.exec(pattern)[1], headline: /"headline": "([^"]*)"/.exec(pattern)[1] };
  const head = pattern.slice(0, pattern.indexOf('</head>')).replaceAll(was.title, () => escape(title)).replaceAll(was.description, () => escape(description))
    .replace(`"headline": "${was.headline}"`, () => `"headline": ${JSON.stringify(headline)}`).replaceAll('https://www.guards.md/docs/"', () => `https://www.guards.md${address}"`);
  const rest = pattern.slice(pattern.indexOf('</head>')).replace(/<main\b[\s\S]*?<\/main>/, () => `<main id="main" tabindex="-1">\n${main}\n  </main>`);
  return head + rest;
}
const section = (id, title, body) => `    <section id="${id}" class="doc-section" aria-labelledby="${id}-title">\n      <div class="wrap">\n        <h2 id="${id}-title">${title}</h2>\n${body}\n      </div>\n    </section>`;
const opening = (title, body) => `    <section class="doc-section page-intro">\n      <div class="wrap">\n        <h1>${title}</h1>\n${body}\n      </div>\n    </section>`;
const places = { 'SPEC.md': '/spec/', 'docs/actions.md': '/docs/actions/', 'CHANGELOG.md': '/docs/changelog/' };
const SPEC_PLACES = { '10-rules-for-actions-11': 'rules-for-actions-1-1', 'patterns-1': 'patterns' };
const specPage = read('site/spec/index.html');
function link(from) {
  return (href) => {
    if (/^(?:https?:|mailto:|#)/.test(href)) return href.replace(/^https:\/\/www\.guards\.md(?=\/)/, '');
    const [to, place = ''] = href.split('#');
    const file = path.posix.normalize(path.posix.join(path.posix.dirname(from), to));
    if (places[file] === '/spec/' && place) {
      const id = [SPEC_PLACES[place], place, place.replace(/^\d+-/, '')].find((one) => one && specPage.includes(`id="${one}"`));
      return id ? `/spec/#${id}` : '/spec/';
    }
    return places[file] ? places[file] + (place ? `#${place}` : '') : REPOSITORY + file + (place ? `#${place}` : '');
  };
}

function actionsPage() {
  const md = markdown({ link: link('docs/actions.md'), prefix: 'da' });
  const [first, ...rest] = read('docs/actions.md').split(/\n(?=## )/);
  const intro = first.split('\n').slice(1).filter((line) => !/^- \[/.test(line) && !/^- The names: /.test(line));
  return made('/docs/actions/', {
    title: 'Rules for actions: every command behind each name | GUARDS.md', headline: 'Rules for actions',
    description: 'Which commands, addresses and tools count as publishing, pushing, deploying, deleting, paying or posting in GUARDS.md, and what goes through.',
    main: [opening('Rules for actions', md.blocks(intro)), ...rest.map((one) => { const [head, ...lines] = one.split('\n'); const title = head.slice(3); return section(slug(title), md.inline(title), md.blocks(lines)); })].join('\n\n'),
  });
}
function changelogPage() {
  const md = markdown({ link: link('CHANGELOG.md'), prefix: 'cl' });
  const [, ...versions] = read('CHANGELOG.md').split(/\n(?=## )/);
  return made('/docs/changelog/', {
    title: 'Changelog: what is new in each version | GUARDS.md', headline: 'Changelog',
    description: 'What is new in each version of GUARDS.md: the check for coding agents, the format, the MCP proxy and the libraries, newest first.',
    main: [opening('Changelog', '        <p>What changed in each version, newest first. To bring a project up to date, run <code>npx <span class="nb">guards-md@latest</span> sync</code> and commit the change.</p>'),
      ...versions.map((one) => { const [head, ...lines] = one.split('\n'); const title = head.slice(3); const id = `v${title.split(',')[0].trim().replace(/[^\w]+/g, '-').toLowerCase()}`; return section(id, md.inline(title), md.blocks(lines, { heading: (text) => `${id}-${slug(text)}` })); })].join('\n\n'),
  });
}
function examplesPage() {
  const md = markdown({ prefix: 'ct' });
  const entries = JSON.parse(read('scripts/site/examples.json'));
  const answers = { refused: 'refused', asks: 'waits for your yes', runs: 'runs' };
  const box = (text, name) => md.frame(text.trimEnd().split('\n'), '', name);
  return made('/docs/examples/', {
    title: 'Examples: GUARDS.md files to copy for your kind of project', headline: 'Examples of GUARDS.md files',
    description: `${entries.length} GUARDS.md files to copy: npm packages, web apps, Terraform, databases, payments, open source, and agents that run without prompts.`,
    main: [opening('Examples to copy', `        <p>${entries.length} files to copy, each for one kind of project. Set up the check with <code>npx <span class="nb">guards-md</span> init <span class="nb">--hooks</span></code>, put the file in the place of <code>GUARDS.md</code>, and run <code>npx <span class="nb">guards-md</span> sync</code>. We gave each file to the check and asked it about the calls below it, so the answers are its own. Claude Code, GitHub Copilot, Gemini CLI and Antigravity can show you a question. In every other agent a call that waits for your yes is refused.</p>\n        <p>Every one is a start: take lines from two of them if your project is both. All settings stand in <a href="/spec/#keys">the specification</a>.</p>`),
      ...entries.map((one) => section(one.id, escape(one.title), [
        `        <p>${md.inline(one.for)}</p>`, box(one.file, 'GUARDS.md'),
        one.second ? box(one.second.file, one.second.path) : '',
        md.table(['| The agent wants to | Answer |', '| --- | --- |', ...one.tries.map((t) => `| ${t.tool ? `use the tool \`${t.tool}\`` : `\`${t.call.replace(/\|/g, '\\|')}\``} | ${answers[t.answer]} |`)]),
        one.note ? `        <p>${md.inline(one.note)}</p>` : '',
        `        <p><a href="/editor/#policy=${Buffer.from(one.file).toString('base64url')}">Change it in the editor</a></p>`,
      ].filter(Boolean).join('\n')))].join('\n\n'),
  });
}

const next = new Map();
for (const [address, make] of [['/docs/actions/', actionsPage], ['/docs/changelog/', changelogPage], ['/docs/examples/', examplesPage]]) next.set(address, make());
const all = NAV.flatMap(([, pages]) => pages.map(([to]) => to));
for (const address of all.filter((one) => !WITHOUT.has(one))) next.set(address, framed(address, next.get(address) ?? fs.readFileSync(fileOf(address), 'utf8').replace(/\r\n/g, '\n')));

// What the search reads: one entry for each heading, with the text below it.
const notes = fs.readdirSync(path.join(site, 'blog'), { withFileTypes: true }).filter((one) => one.isDirectory()).map((one) => `/blog/${one.name}/`).sort();
const names = new Map(NAV.flatMap(([, pages]) => pages));
const index = [...all, ...notes].flatMap((address) => {
  const html = next.get(address) ?? fs.readFileSync(fileOf(address), 'utf8');
  const found = parts(mainOf(html));
  const page = names.get(address) ?? found[0]?.title ?? address;
  return found.filter((one) => one.id !== 'contents' && (one.text || one.level > 1)).map((one) => ({ u: address + (one.id ? `#${one.id}` : ''), p: page, h: one.title, t: one.text }));
});

const files = new Map([...next].map(([address, html]) => [fileOf(address), html]));
files.set(path.join(site, 'docs/search.json'), `[\n${index.map((one) => JSON.stringify(one)).join(',\n')}\n]\n`);
const wrong = [];
for (const [file, text] of files) {
  const before = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') : '';
  if (before === text) continue;
  wrong.push(path.relative(root, file));
  if (!check) { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); }
}
if (check && wrong.length > 0) {
  console.error(`These are not what scripts/site/docs.mjs writes. Run node scripts/site/docs.mjs:\n  ${wrong.join('\n  ')}`);
  process.exit(1);
}
console.log(check ? `${next.size} pages of the documentation have the same list, and the search knows ${index.length} places` : `${wrong.length} files written; ${next.size} pages in the list, ${index.length} places in the search`);

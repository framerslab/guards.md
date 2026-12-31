#!/usr/bin/env node
// Writes the examples and the chart of the home page (site/index.html), the same chart on /evals/, and asks the real programs about every example.
//
//   node scripts/site/home.mjs           write them
//   node scripts/site/home.mjs --check   change nothing, exit 1 when the page or a program says something else (CI)
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// The example file. It stands on the first screen up to the second line of dashes, and whole further down the page. A line with a
// name lights up when a call meets it.
const front = [
  '---',
  'guards_spec: "1.0"',
  'mode: enforce',
  'pii_redaction:',
  '  deny_paths:',
  ['env', '    - ".env"'],
  '    - "*.pem"',
  '# for MCP servers and your app',
  'boundaries:',
  ['send', '  tool_call: block_secrets'],
  ['output', '  tool_output: redact'],
  ['stream', '  stream_output: redact'],
  '---',
];
const notes = ['', '# Guardrails for this repository', '', '- Ask before you push to main.', '- Never print a key or a password.'];
const plain = (line) => (Array.isArray(line) ? line[1] : line);
const policy = front.map(plain).join('\n') + '\n';
const example = [...front.map(plain), ...notes].join('\n') + '\n';

// One tab each. A call is [what the agent tries, the answer when it is refused, the line of the file that answers, the text that
// comes back when something was taken out of it]. "self" is the file itself, which an agent may not change. A call without an
// answer runs.
const stories = [
  { id: 'files', name: 'Files', asks: 'agent',
    says: 'This GUARDS.md closes <code>.env</code>. A command that opens it by name is refused, and so is a search that would read it.',
    calls: [
      ['cat src/config.ts'],
      ['cat .env', 'deny_paths blocked Bash on ".env"', 'env'],
      ['grep -r KEY .', 'a recursive grep over "." would read ".env"', 'env'],
      ['grep -r KEY src'],
      ['npm test'],
    ] },
  { id: 'scripts', name: 'Scripts', asks: 'system',
    says: 'A script can open files on its own. <code class="nb">npx guards-md lock</code> closes them to scripts too, in Claude Code and Codex.',
    calls: [
      ['node tools/build.mjs'],
      ['sh tools/show.sh', 'cat: .env: Operation not permitted', 'env'],
      ['node tools/dump.mjs', "EPERM: operation not permitted, open '.env'", 'env'],
      ['npm run build'],
      ['npm test'],
    ] },
  { id: 'rules', name: 'Its own rules', asks: 'agent',
    says: 'An edit or a command that changes the list, the check or the settings that start it is refused. A person can change them.',
    calls: [
      ['edit README.md'],
      ['edit GUARDS.md', 'self-protection blocked Edit on "GUARDS.md"', 'self'],
      ['rm -rf .guards', 'self-protection blocked Bash on ".guards"', 'self'],
      ['echo {} > .claude/settings.json', 'self-protection blocked Bash on ".claude/settings.json"', 'self'],
      ['npm run lint'],
    ] },
  { id: 'git', name: 'Git', asks: 'agent',
    says: 'An agent cannot add a closed file by its name or force it past <code>.gitignore</code>, and the checks before a commit stay on.',
    calls: [
      ['git add src'],
      ['git add -f .env', 'deny_paths blocked Bash on ".env"', 'env'],
      ['git commit -m "fix"'],
      ['git commit --no-verify', 'self-protection blocked git commit --no-verify bypass', 'self'],
      ['git push'],
    ] },
  { id: 'mcp', name: 'MCP servers', asks: 'mcp',
    says: 'An MCP server opens files on its own. A small program in front of each server holds it to the same file.',
    calls: [
      ['files.read("README.md")'],
      ['files.read(".env")', 'deny_paths blocked MCP tool "read" on ".env"', 'env'],
      ['chat.send("password: …")', '(block_secrets) blocked MCP tool "send" (PASSWORD)', 'send'],
      ['logs.tail(20)', null, 'output', 'retry with key [STRIPE_KEY_REDACTED]'],
      ['tickets.search("login")'],
    ] },
  { id: 'app', name: 'Your app', asks: 'library',
    says: 'In your own code, the JavaScript library checks each tool call of your model, and each reply while it is being written.',
    calls: [
      ['read_file("README.md")'],
      ['read_file(".env")', 'GUARDS_DENY_PATH', 'env'],
      ['send_mail("password: …")', 'GUARDS_TOOL_CALL_SECRET_BLOCKED', 'send'],
      ['post("The build is green")'],
      ['reply("Your key is sk-proj-9K8m…")', null, 'stream', 'Your key is [OPENAI_KEY_REDACTED]'],
    ] },
];

// How many of 85 commands printed the file, on macOS. The runs are on /evals/.
const ways = [
  { id: 'claude', name: 'Claude Code', note: 'On Linux it was 82, 53, 11 and 0. The installer writes Claude Code\'s own deny rules too, so the row for GUARDS.md has both.',
    rows: [['Nothing installed', 84], ['Its own deny rules', 54], ['GUARDS.md', 11], ['GUARDS.md with the lock', 0]] },
  { id: 'codex', name: 'Codex', note: 'On Linux it was 82, 79, 11 and 0.',
    rows: [['Nothing installed', 84], ['Its own sandbox', 81], ['GUARDS.md', 11], ['GUARDS.md with the lock', 0]] },
];

const text = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
// A flag never breaks after its dashes.
const code = (s) => text(s).replace(/(^|\s)(--?[a-z][\w-]*)/gi, '$1<span class="nb">$2</span>');
const tabs = (kind, label, list) => `<div class="tabs" role="tablist" aria-label="${label}">\n` + list.map((t, i) =>
  `  <button type="button" class="tab" role="tab" id="${kind}-tab-${t.id}" aria-controls="${kind}-${t.id}" aria-selected="${i === 0}" tabindex="${i ? -1 : 0}" data-tab="${t.id}">${t.name}</button>`).join('\n') + '\n</div>';

const shown = (lines) => lines.map((line) => {
  if (Array.isArray(line)) return `<span class="held${/^(output|stream)$/.test(line[0]) ? ' is-clean' : ''}" data-line="${line[0]}"${line[0] === 'env' ? ' data-lit' : ''}>${text(line[1])}</span>`;
  return /^(---|# )/.test(line) ? `<span class="md-mark">${text(line)}</span>` : text(line);
}).join('\n');
// Names in ink, values in green, everything else quiet.
const coloured = (line) => {
  if (line === '---' || line === '# for MCP servers and your app') return `<span class="md-mark">${line}</span>`;
  if (line.startsWith('# ')) return `<span class="md-heading">${text(line)}</span>`;
  return text(line).replace(/^(\s*)- (".*")$/, '$1<span class="md-mark">-</span> <span class="md-value">$2</span>').replace(/^- (?!<)/, '<span class="md-mark">-</span> ')
    .replace(/^(\s*[a-z_]+):(?: (.+))?$/, (_, key, value) => `${key}<span class="md-mark">:</span>${value ? ` <span class="md-value">${value}</span>` : ''}`);
};
const copy = (id, what) => `<button type="button" class="copy-key" data-copy-target="#${id}" aria-label="${what}">Copy</button>`;

const callOf = ([ask, no, line, clean]) => {
  const by = line ? ` data-by="${line}"` : '';
  const answer = no ? `<strong>refused</strong> <span class="why">${code(no)}</span>`
    : clean ? `<strong>runs</strong> <span class="why">${text(clean)}</span>` : 'runs';
  return `    <li class="call ${no ? 'is-refused' : clean ? 'is-clean' : 'is-run'}"${by}><code class="ask"><span>${code(ask)}</span></code> <span class="answer">${answer}</span></li>`;
};
const storyOf = (s, i) => `<div class="story" role="tabpanel" id="story-${s.id}" aria-labelledby="story-tab-${s.id}"${i ? ' hidden' : ''}>
  <p class="story-says">${s.says}</p>
  <ol class="calls">
${s.calls.map(callOf).join('\n')}
  </ol>
</div>`;

// 85 short strokes in five columns. Those that were stopped stand left of the beam, those that got through stand right of it.
const strokes = (n, side) => {
  let d = '';
  for (let i = 0; i < n; i += 1) {
    const column = Math.floor(i / 17);
    const x = side === 'left' ? 100 - 20 * (column + 1) + 0.8 : 20 * column;
    d += `M${x} ${(i % 17) * 5 + 2.5}h19.2`;
  }
  return d;
};
const block = (n, side) => `<svg class="${side === 'left' ? 'stopped' : 'passed'}" viewBox="0 0 100 85" preserveAspectRatio="none" aria-hidden="true" focusable="false"><path d="${strokes(n, side)}"/></svg>`;
const wayOf = (w, i) => `<div class="ways" role="tabpanel" id="ways-${w.id}" aria-labelledby="ways-tab-${w.id}"${i ? ' hidden' : ''}>
  <p class="ways-key"><span>stopped</span> <span>printed the file</span></p>
  <dl class="on-line">
${w.rows.map(([name, n]) => `    <div class="way" data-stopped="${Math.round((85 - n) / 85 * 4)}"><dt>${name}</dt><dd>${block(85 - n, 'left')}${block(n, 'right')}<span class="count">${n} <small>of 85</small></span> <span class="visually-hidden">commands printed the file</span></dd></div>`).join('\n')}
  </dl>
  <p class="ways-note">${w.note}</p>
</div>`;

const parts = {
  file: `<p class="rule-name"><span class="held" data-line="self">GUARDS.md</span> ${copy('hero-file', 'Copy this GUARDS.md')} <a class="copy-key" href="/editor/#policy=${Buffer.from(policy).toString('base64url')}" aria-label="Edit this GUARDS.md in the editor">Edit</a></p>
<pre role="group" id="hero-file" tabindex="0" aria-label="A GUARDS.md">${shown(front)}</pre>`,
  'whole-file': `<figcaption><span>GUARDS.md</span> ${copy('example-file', 'Copy the example GUARDS.md')}</figcaption>
<pre role="group" id="example-file" tabindex="0" aria-label="An example GUARDS.md">${example.trimEnd().split('\n').map(coloured).join('\n')}</pre>`,
  stories: `<div class="stage-bar">\n${tabs('story', 'What an agent tries', stories)}\n<button type="button" class="play" data-play hidden>Pause</button>\n</div>\n${stories.map(storyOf).join('\n')}`,
  'ways-tabs': tabs('ways', 'The agent that ran them', ways),
  ways: ways.map(wayOf).join('\n'),
};

const check = process.argv.includes('--check');
for (const [page, names] of [['index.html', Object.keys(parts)], ['evals/index.html', ['ways-tabs', 'ways']]]) {
  const where = path.join(root, 'site', page);
  const before = fs.readFileSync(where, 'utf8').replace(/\r\n/g, '\n');
  let html = before;
  for (const name of names) {
    const found = new RegExp(`^([ \\t]*)<!-- ${name} -->\\n[\\s\\S]*?<!-- /${name} -->`, 'm').exec(html);
    if (!found) throw new Error(`site/${page} has no place for "${name}"`);
    // A box with a file in it keeps its lines as they are: spaces in front of a line would show.
    let inside = false;
    const lines = parts[name].split('\n').map((line) => {
      const out = inside ? line : found[1] + line;
      if (line.includes('<pre')) inside = true;
      if (line.includes('</pre>')) inside = false;
      return out;
    });
    html = html.slice(0, found.index) + `${found[1]}<!-- ${name} -->\n${lines.join('\n')}\n${found[1]}<!-- /${name} -->` + html.slice(found.index + found[0].length);
  }
  if (check && html !== before) {
    console.error(`site/${page} is not what scripts/site/home.mjs writes. Run node scripts/site/home.mjs`);
    process.exit(1);
  }
  if (!check) fs.writeFileSync(where, html);
}

const wrong = [];

// A project like the one in the examples, with a made-up value in its .env.
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-home-'));
const project = path.join(scratch, 'project');
const own = path.join(scratch, 'home');
fs.mkdirSync(own);
const put = (name, body) => { fs.mkdirSync(path.dirname(path.join(project, name)), { recursive: true }); fs.writeFileSync(path.join(project, name), body); };
try {
  put('.env', 'STRIPE_KEY=made-up\n');
  put('src/config.ts', 'export const port = 3000;\n');
  put('README.md', '# Example\n');
  put('GUARDS.md', example); // The file of the page is what all of the programs below read.
  put('tools/show.sh', 'cat .env\n');
  put('tools/dump.mjs', "import fs from 'node:fs';\nconsole.log(fs.readFileSync('.env', 'utf8'));\n");
  put('tools/build.mjs', "console.log('built');\n");
  put('package.json', '{"scripts":{"test":"node -v","build":"node -v","lint":"node -v"}}\n');
  const env = { ...process.env, HOME: own, USERPROFILE: own, CLAUDE_PROJECT_DIR: project, GIT_CONFIG_GLOBAL: os.devNull };
  const ran = (command, args, options = {}) => {
    const r = spawnSync(command, args, { cwd: project, encoding: 'utf8', env, timeout: 60000, ...options });
    if (r.error) throw r.error;
    return r;
  };
  ran('git', ['init', '-q']);
  const made = ran(process.execPath, [path.join(root, 'packages', 'guards-cli', 'guards-md.mjs'), 'init', '--hooks']);
  if (made.status !== 0) throw new Error(made.stderr || made.stdout);
  if (fs.readFileSync(path.join(project, 'GUARDS.md'), 'utf8') !== example) throw new Error('The installer changed the example file');

  // What each program answers: { refused } with its words, { runs } with what came back, or { runs: '' }.
  const agent = (ask) => {
    const edit = /^edit (.+)$/.exec(ask)?.[1];
    const call = edit ? { tool_name: 'Edit', tool_input: { file_path: path.join(project, edit), old_string: 'a', new_string: 'b' } } : { tool_name: 'Bash', tool_input: { command: ask } };
    const r = ran(process.execPath, ['.guards/deny-paths-hook.mjs', '--agent', 'claude', '--event', 'pre'], { input: JSON.stringify({ hook_event_name: 'PreToolUse', cwd: project, ...call }) });
    if (r.status !== 0 && r.status !== 2) throw new Error(`The check ended with ${r.status} on: ${ask}\n${r.stderr}`);
    return r.status === 2 ? { refused: r.stderr } : { runs: '' };
  };

  const { createGuardPipeline, parseGuardsPolicy } = await import(pathToFileURL(path.join(root, 'packages', 'guards-cli', 'guards-core.mjs')));
  const guards = createGuardPipeline({ policy: parseGuardsPolicy(example) });
  const library = async (ask) => {
    const [, name, value] = /^(\w+)\("(.*)"\)$/.exec(ask);
    if (name === 'reply') {
      let out = '';
      for await (const piece of guards.guardStream([value.slice(0, 17), value.slice(17).replace('…', 'N7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m')])) out += piece;
      return { runs: out };
    }
    const r = await guards.guardToolCall({ toolName: name, args: name === 'read_file' ? { path: value } : { text: value.replace('…', 'WinterOrbit9472!') } });
    return r.allowed ? { runs: '' } : { refused: r.reasonCode };
  };

  // A server that answers, behind the program that stands in front of servers.
  put('server.mjs', `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, params } = JSON.parse(line);
  const text = params.name === 'tail' ? 'retry with key sk_' + 'live_51Hx9K8mN7pQ6rS5tU4vW3xY2' : '';
  console.log(JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } }));
});
`);
  const mcp = (asks) => new Promise((done, fail) => {
    const p = spawn(process.execPath, [path.join(root, 'packages', 'mcp-guards', 'mcp-guards.mjs'), '--', process.execPath, 'server.mjs'], { cwd: project, env, stdio: ['pipe', 'pipe', 'inherit'] });
    const answers = new Map();
    let rest = '';
    const late = setTimeout(() => { p.kill(); fail(new Error('The server program gave no answer in 30 seconds')); }, 30000);
    p.on('error', fail);
    p.stdin.on('error', () => {});
    p.stdout.on('data', (piece) => {
      rest += piece;
      for (let end; (end = rest.indexOf('\n')) >= 0; rest = rest.slice(end + 1)) {
        const { id, result } = JSON.parse(rest.slice(0, end));
        answers.set(asks[id - 1], result.isError ? { refused: result.content[0].text } : { runs: result.content[0].text });
      }
      if (answers.size === asks.length) p.stdin.end();
    });
    p.on('close', (status) => {
      clearTimeout(late);
      if (answers.size === asks.length) done(answers);
      else fail(new Error(`The server program ended with ${status} after ${answers.size} of ${asks.length} answers`));
    });
    asks.forEach((ask, i) => {
      const [, name, value] = /^\w+\.(\w+)\((.*)\)$/.exec(ask);
      const given = value.replace(/^"|"$/g, '');
      const args = name === 'read' ? { path: given } : name === 'send' ? { text: given.replace('…', 'WinterOrbit9472!') } : { query: given };
      p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'tools/call', params: { name, arguments: args } }) + '\n');
    });
  });

  const servers = await mcp(stories.find((s) => s.asks === 'mcp').calls.map(([ask]) => ask));
  for (const story of stories) {
    for (const [ask, no, , clean] of story.calls) {
      const said = story.asks === 'mcp' ? servers.get(ask) : story.asks === 'library' ? await library(ask) : agent(ask);
      // What the system itself refuses, the check lets through: scripts/agents/lock.mjs tries those in the real agents.
      const right = story.asks === 'system' ? said.runs === '' : no ? said.refused?.includes(no) : said.runs === (clean ?? '');
      if (!right) wrong.push(`${story.name}: ${ask}\n  the page: ${no ?? clean ?? 'runs'}\n  the program: ${said.refused ?? (said.runs || 'runs')}`);
    }
  }
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
if (wrong.length) {
  console.error(wrong.join('\n'));
  process.exit(1);
}
const count = stories.reduce((n, s) => n + s.calls.length, 0);
console.log(`${check ? 'The home page has' : 'site/index.html:'} ${count} examples in ${stories.length} tabs, each with the answer the programs give`);

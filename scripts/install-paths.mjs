#!/usr/bin/env node
// Follows the PUBLISHED guards-md through a project's life, the way one package manager installs it:
// install, block, configure, repeat, remove. Prints one JSON object; exit 1 when a step that must hold does not.
//
//   node scripts/install-paths.mjs --path npx --version 1.3.2
//   node scripts/install-paths.mjs --list
//
// The project has a space in its name, its own AGENTS.md and its own .claude/settings.json, because real ones do.
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : process.argv[i + 1];
};
const V = arg('version', 'latest');
const windows = process.platform === 'win32';
const pin = V === 'latest' ? '' : `==${V}`;
const goPin = V === 'latest' ? 'latest' : `v${V}`;
const venvBin = windows ? '.venv\\Scripts\\' : '.venv/bin/';

// cli: how the same install runs a later command. hooks: whether its init is documented to wire coding agents.
const PATHS = {
  npx: { init: `npx -y guards-md@${V} init --hooks`, cli: `npx -y guards-md@${V}`, hooks: true },
  'npm-create': { init: `npm create -y guards@${V} -- --hooks`, cli: `npx -y guards-md@${V}`, hooks: true },
  'npm-dev': { install: `npm i -D guards-md@${V}`, init: 'npx guards-md init --hooks', cli: 'npx guards-md', drop: 'npm rm guards-md', hooks: true },
  'npm-global': { install: `npm i -g guards-md@${V}`, init: 'guards-md init --hooks', cli: 'guards-md', drop: 'npm rm -g guards-md', hooks: true },
  'pnpm-dlx': { init: `pnpm dlx guards-md@${V} init --hooks`, cli: `pnpm dlx guards-md@${V}`, hooks: true },
  'pnpm-create': { init: `pnpm create guards@${V} --hooks`, cli: `pnpm dlx guards-md@${V}`, hooks: true },
  'yarn-dlx': { init: `yarn dlx guards-md@${V} init --hooks`, cli: `yarn dlx guards-md@${V}`, hooks: true },
  bunx: { init: `bunx guards-md@${V} init --hooks`, cli: `bunx guards-md@${V}`, hooks: true },
  'bun-create': { init: `bun create guards@${V} --hooks`, cli: `bunx guards-md@${V}`, hooks: true },
  deno: { init: `deno run -A npm:guards-md@${V} init --hooks`, cli: `deno run -A npm:guards-md@${V}`, hooks: true },
  brew: { install: 'brew install framerslab/tap/guards-md', init: 'guards-md init --hooks', cli: 'guards-md', drop: 'brew uninstall guards-md', hooks: true },
  uvx: { init: `uvx guards-md@${V} init`, cli: `uvx guards-md@${V}`, hooks: false },
  pipx: { init: `pipx run guards-md${pin} init`, cli: `pipx run guards-md${pin}`, hooks: false },
  pip: { install: `python -m venv .venv && ${venvBin}pip install -q guards-md${pin}`, init: `${venvBin}guards-md init`, cli: `${venvBin}guards-md`, drop: `${venvBin}pip uninstall -y guards-md`, hooks: false },
  'go-run': { init: `go run guards.md/cmd/guards-md@${goPin} init`, cli: `go run guards.md/cmd/guards-md@${goPin}`, hooks: false },
};

// --tarball <file>: the same walk for a package that is packed and not published yet, so a release is tried before it is cut.
const tarball = arg('tarball', '');
if (tarball) {
  const file = `"${path.resolve(tarball).replace(/\\/g, '/')}"`;
  PATHS['npx-tarball'] = { init: `npx -y --package=${file} guards-md init --hooks`, cli: `npx -y --package=${file} guards-md`, hooks: true };
  PATHS['npm-dev-tarball'] = { install: `npm i -D ${file}`, init: 'npx guards-md init --hooks', cli: 'npx guards-md', drop: 'npm rm guards-md', hooks: true };
}

if (process.argv.includes('--list')) {
  console.log(Object.keys(PATHS).join('\n'));
  process.exit(0);
}
const id = arg('path', 'npx');
const p = PATHS[id];
if (!p) {
  console.error(`Unknown path "${id}". Known: ${Object.keys(PATHS).join(', ')}`);
  process.exit(2);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-'));
const dir = path.join(root, 'my app');
const empty = path.join(root, 'empty.gitconfig');
fs.mkdirSync(dir);
fs.writeFileSync(empty, '');
const env = { ...process.env, GIT_CONFIG_GLOBAL: empty, CI: '1', NO_COLOR: '1' };

const run = (cmd, opts = {}) => {
  const started = Date.now();
  const r = spawnSync(cmd, { shell: true, cwd: dir, env, encoding: 'utf8', timeout: 150_000, ...opts });
  return { exit: r.status ?? `signal ${r.signal}`, ms: Date.now() - started, out: `${r.stdout || ''}${r.stderr || ''}`.trim() };
};
const put = (rel, text) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
};
const SKIP = /^(?:\.git|node_modules|\.venv|\.yarn|\.pnp.*|yarn\.lock|package-lock\.json|bun\.lockb?|deno\.lock)$/;
const snapshot = (at = dir, rel = '', files = {}, folders = []) => {
  for (const e of fs.readdirSync(at, { withFileTypes: true })) {
    if (!rel && SKIP.test(e.name)) continue;
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) {
      folders.push(r);
      snapshot(path.join(at, e.name), r, files, folders);
    } else files[r] = crypto.createHash('sha256').update(fs.readFileSync(path.join(at, e.name))).digest('hex');
  }
  return { files, folders };
};
const changes = (a, b) => ({
  added: Object.keys(b.files).filter((f) => !(f in a.files)),
  changed: Object.keys(b.files).filter((f) => f in a.files && a.files[f] !== b.files[f]),
  removed: Object.keys(a.files).filter((f) => !(f in b.files)),
});

// Claude Code runs a hook's command through a POSIX shell, on Windows the one that comes with Git.
const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
const ask = (tool, input) => {
  const file = path.join(dir, '.claude', 'settings.json');
  const command = JSON.parse(fs.readFileSync(file, 'utf8')).hooks?.PreToolUse?.[0]?.hooks?.[0]?.command;
  if (!command) return { exit: 'no hook' };
  const started = Date.now();
  const r = spawnSync(windows ? gitBash : '/bin/sh', ['-c', command], {
    cwd: dir,
    env: { ...env, CLAUDE_PROJECT_DIR: dir },
    encoding: 'utf8',
    timeout: 20_000,
    input: JSON.stringify({ session_id: 's', cwd: dir, hook_event_name: 'PreToolUse', permission_mode: 'bypassPermissions', tool_name: tool, tool_input: input }),
  });
  return { exit: r.status, ms: Date.now() - started, said: (r.stderr || r.stdout || '').trim().slice(0, 160) };
};
const read = (rel) => ask('Read', { file_path: path.join(dir, rel) });
const shell = (command) => ask('Bash', { command });

// 1. A project somebody already works in.
const settings = { permissions: { allow: ['Bash(npm test)'], deny: ['Read(./drafts/**)'] }, model: 'opus' };
put('package.json', '{ "name": "my-app", "version": "1.0.0", "private": true }\n');
put('src/index.js', 'export const x = 1;\n');
put('private/notes.txt', 'plain notes\n');
put('.env', 'API_TOKEN=made-up-value-for-this-test\n');
put('.env.example', 'API_TOKEN=\n');
put('.gitignore', 'node_modules\n.venv\n.env\n');
put('AGENTS.md', '# AGENTS.md\n\nUse Node 22.\n');
put('.claude/settings.json', `${JSON.stringify(settings, null, 2)}\n`);
run('git init -q && git add -A && git -c user.name=t -c user.email=t@example.com commit -qm "a project"');
const before = snapshot();

const row = { path: id, version: V, os: process.platform, node: process.version, documented_to_wire_agents: p.hooks };
const problems = [];

// 2. Install and set up.
if (p.install) {
  const r = run(p.install);
  row.install = { exit: r.exit, seconds: +(r.ms / 1000).toFixed(1) };
  if (r.exit !== 0) problems.push(`install failed: ${r.out.slice(-600)}`);
}
const init = run(p.init);
row.init = { command: p.init, exit: init.exit, seconds: +(init.ms / 1000).toFixed(1), last_line: init.out.split('\n').pop() };
if (init.exit !== 0) problems.push(`init failed: ${init.out.slice(-900)}`);
const installed = snapshot();
row.wrote = changes(before, installed);
// Some package managers hold back a release for its first day, so "latest" is not always the newest one.
row.served = run(`${p.cli} --version`).out.split('\n').pop().replace(/^.*\bv?(\d+\.\d+\.\d+).*$/, '$1');
row.hook_kb = fs.existsSync(path.join(dir, '.guards/deny-paths-hook.mjs')) ? Math.round(fs.statSync(path.join(dir, '.guards/deny-paths-hook.mjs')).size / 1024) : 0;

// 3. Does it stop an agent, and does it leave ordinary work alone?
row.enforces = { read_env: read('.env').exit, shell_env: shell('cat .env').exit, read_source: read('src/index.js').exit, npm_test: shell('npm test').exit, read_env_example: read('.env.example').exit, shell_env_example: shell('cat .env.example').exit };
if (p.hooks && init.exit === 0) {
  for (const [k, want] of [['read_env', 2], ['shell_env', 2], ['read_source', 0], ['npm_test', 0]]) {
    if (row.enforces[k] !== want) problems.push(`${k}: hook answered ${row.enforces[k]}, expected ${want}`);
  }
  const times = Array.from({ length: 9 }, () => shell('npm test').ms).sort((a, b) => a - b);
  row.hook_ms_median = times[4];
}

// 4. Add a rule of one's own.
const policy = path.join(dir, 'GUARDS.md');
if (fs.existsSync(policy)) {
  fs.writeFileSync(policy, fs.readFileSync(policy, 'utf8').replace(/( {4}- "\*\*\/\.env"\r?\n)/, '$1    - "private/**"\n'));
  row.configure = { check: run(`${p.cli} check .`).exit };
  if (p.hooks) {
    row.configure.before_sync = read('private/notes.txt').exit;
    row.configure.sync = run(`${p.cli} sync`).exit;
    row.configure.after_sync = read('private/notes.txt').exit;
    if (row.configure.after_sync !== 2) problems.push(`an added rule is not enforced after sync (${row.configure.after_sync})`);
    row.doctor = run(`${p.cli} doctor`).exit;
  }
}

// 4b. The git check, in the repository's own hooks folder: an ordinary commit passes, one that holds .env does not.
if (p.hooks && init.exit === 0) {
  const commit = 'git -c user.name=t -c user.email=t@example.com commit -q';
  const added = run(`${p.cli} install-hooks --agent git`);
  const plain = run(`${commit} --allow-empty -m "an ordinary commit"`);
  run('git add -f .env');
  const withEnv = run(`${commit} -m "a commit that holds .env"`);
  run('git reset -q');
  row.git = { install: added.exit, ordinary_commit: plain.exit, env_commit: withEnv.exit, said: withEnv.out.split('\n').pop().slice(0, 160) };
  if (added.exit !== 0) problems.push(`git hooks did not install: ${added.out.slice(-400)}`);
  if (plain.exit !== 0) problems.push(`an ordinary commit is refused once the git check is in: ${plain.out.slice(-400)}`);
  if (withEnv.exit === 0) problems.push('a commit that holds .env went through with the git check installed');
}

// 5. Run it again, then take it out.
if (p.hooks && init.exit === 0) {
  const a = snapshot();
  const again = run(p.init);
  const d = changes(a, snapshot());
  row.second_run = { exit: again.exit, added: d.added, changed: d.changed };
}
const gone = run(`${p.cli} uninstall`);
row.uninstall = { exit: gone.exit, last_line: gone.out.split('\n').pop().slice(0, 200) };
if (p.drop) row.drop = run(p.drop).exit;
const after = snapshot();
const left = changes(before, after);
const emptyFolders = after.folders.filter((f) => !before.folders.includes(f) && !Object.keys(after.files).some((x) => x.startsWith(`${f}/`)));
const same = (() => {
  try {
    return JSON.stringify(JSON.parse(fs.readFileSync(path.join(dir, '.claude/settings.json'), 'utf8'))) === JSON.stringify(settings);
  } catch (e) {
    return `unreadable: ${e.message}`;
  }
})();
row.left_behind = { ...left, empty_folders: emptyFolders, own_settings_kept: same };
if (same !== true) problems.push("the project's own .claude/settings.json did not come back as it was");
if (p.hooks && read('.env').exit === 2) problems.push('the hook still answers after uninstall');

row.problems = problems;
console.log(JSON.stringify(row, null, 2));
try {
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 });
} catch {
  // a package manager may still hold a file on Windows; the runner is thrown away anyway
}
process.exit(problems.length ? 1 : 0);

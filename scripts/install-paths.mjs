#!/usr/bin/env node
// Follow guards-md through a project's life, from a package or the local checkout.
// install, block, configure, repeat, remove. Prints one JSON object; exit 1 when a step that must hold does not.
//
//   node scripts/install-paths.mjs --path npx --version 1.6.1
//   node scripts/install-paths.mjs --path local
//   node scripts/install-paths.mjs --list
//
// The project has a space in its name, its own AGENTS.md and its own .claude/settings.json, because real ones do.
import './own-git.mjs';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
// Use the checkout for an offline walk with --path local.
const local = `"${process.execPath}" "${fileURLToPath(new URL('../packages/guards-cli/guards-md.mjs', import.meta.url))}"`;
const PATHS = {
  local: { init: `${local} init --hooks`, cli: local, hooks: true },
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
  // Homebrew installs the Rust program. It writes and checks the file and does not set up agents, so there is no --hooks to ask for.
  brew: { install: 'brew install framerslab/tap/guards-md', init: 'guards-md init', cli: 'guards-md', drop: 'brew uninstall guards-md', hooks: false },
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

const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-')));
const dir = path.join(root, 'my app');
const empty = path.join(root, 'empty.gitconfig');
fs.mkdirSync(dir);
fs.writeFileSync(empty, '');
const env = { ...process.env, HOME: root, USERPROFILE: root, GIT_CONFIG_GLOBAL: empty, GIT_CONFIG_NOSYSTEM: '1', CI: '1', NO_COLOR: '1' };

for (const k of Object.keys(env)) if (/^GIT_(DIR|WORK_TREE|INDEX_FILE|PREFIX|COMMON_DIR)$/.test(k)) delete env[k];
delete env.CLAUDE_PROJECT_DIR;
if (id === 'npm-global') {
  env.npm_config_prefix = path.join(root, 'prefix');
  const key = Object.keys(env).find((k) => k.toUpperCase() === 'PATH');
  env[key] = (windows ? env.npm_config_prefix : path.join(env.npm_config_prefix, 'bin')) + path.delimiter + env[key];
}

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

const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
const commandFor = (file, key = 'command') => {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')).hooks.PreToolUse[0].hooks[0][key];
  } catch {
    return undefined;
  }
};
const claude = () => commandFor('.claude/settings.json');
function ask(tool, input, command = claude(), powerShell = '', project = true, cwd = dir) {
  if (!command) return { exit: 'no hook' };
  const started = Date.now();
  const executable = powerShell || (windows ? gitBash : '/bin/sh');
  // EncodedCommand keeps the quotes in the installed command intact in both versions of PowerShell.
  const args = powerShell ? ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(command, 'utf16le').toString('base64')] : ['-c', command];
  const r = spawnSync(executable, args, {
    cwd,
    env: project ? { ...env, CLAUDE_PROJECT_DIR: dir } : env,
    encoding: 'utf8',
    timeout: 20_000,
    input: JSON.stringify({ session_id: 's', cwd, hook_event_name: 'PreToolUse', permission_mode: 'bypassPermissions', tool_name: tool, tool_input: input }),
  });
  return { exit: r.status, ms: Date.now() - started, said: (r.error?.message || r.stderr || r.stdout || '').trim().slice(0, 160) };
}
const read = (rel) => ask('Read', { file_path: path.join(dir, rel) });
const shell = (command) => ask('Bash', { command });

function checkWindows() {
  row.windows = {};
  const line = claude();
  const codex = commandFor('.codex/hooks.json', 'commandWindows');
  const finish = '\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1';
  // Git Bash uses the original shell variable. PowerShell uses the environment variable spelling.
  const cases = [
    ['Git Bash with the project folder', line, '', true],
    ['Git Bash without the variable', line, '', false],
    ['Git Bash from src', line, '', true, 'Read', path.join(dir, 'src')],
  ];
  for (const exe of ['powershell.exe', 'pwsh.exe']) {
    const rewritten = line?.replaceAll('${CLAUDE_PROJECT_DIR}', '${env:CLAUDE_PROJECT_DIR}');
    // Return the native exit code so a refusal (2) is distinct from a shell error (1).
    cases.push(
      [exe + ' with the project folder', rewritten && rewritten + '\nexit $LASTEXITCODE', exe, true],
      [exe + ' from src', rewritten && rewritten + '\nexit $LASTEXITCODE', exe, true, 'Read', path.join(dir, 'src')],
      [exe + ' without the variable', line && line + '\nexit $LASTEXITCODE', exe, false],
      [exe + ' for Codex', codex && codex + finish, exe, false, 'read_file'],
    );
  }
  for (const [name, command, exe, project, tool = 'Read', cwd] of cases) {
    const results = {};
    row.windows[name] = results;
    for (const [rel, expected] of [['.env', 2], ['src/index.js', 0]]) {
      const result = ask(tool, { file_path: path.join(dir, rel) }, command || '', exe, project, cwd);
      results[rel] = result.exit;
      check(result.exit === expected, `${name} reading ${rel} returned ${result.exit}, expected ${expected}. ${result.said || ''}`);
    }
  }
}

// 1. A project somebody already works in.
const settings = { permissions: { allow: ['Bash(npm test)'], deny: ['Read(./drafts/**)'] }, theme: 'dark' };
put('package.json', '{ "name": "my-app", "version": "1.0.0", "private": true }\n');
put('src/index.js', 'export const x = 1;\n');
put('private/notes.txt', 'plain notes\n');
put('.env', 'API_TOKEN=made-up-value-for-this-test\n');
put('.env.example', 'API_TOKEN=\n');
put('.gitignore', 'node_modules\n.venv\n.env\n');
put('AGENTS.md', '# AGENTS.md\n\nUse Node 22.\n');
put('.claude/settings.json', `${JSON.stringify(settings, null, 2)}\n`);
const start = run('git init -q && git add -A && git -c user.name=t -c user.email=t@example.com commit -qm "a project"');
const before = snapshot();

const row = { path: id, version: id === 'local' ? 'checkout' : V, os: process.platform, node: process.version, documented_to_wire_agents: p.hooks };
const problems = [];
let checks = 0;
function check(ok, detail) {
  checks++;
  if (!ok) problems.push(detail);
}
check(start.exit === 0, `could not commit the original project: ${start.out}`);

// 2. Install and set up.
if (p.install) {
  const r = run(p.install);
  row.install = { exit: r.exit, seconds: +(r.ms / 1000).toFixed(1) };
  check(r.exit === 0, `install failed: ${r.out.slice(-600)}`);
}
const init = run(p.init);
row.init = { command: p.init, exit: init.exit, seconds: +(init.ms / 1000).toFixed(1), last_line: init.out.split('\n').pop() };
check(init.exit === 0, `init failed: ${init.out.slice(-900)}`);
const installed = snapshot();
row.wrote = changes(before, installed);
check(row.wrote.added.includes('GUARDS.md'), 'init did not write GUARDS.md');
if (p.hooks) check(row.wrote.added.includes('.guards/deny-paths-hook.mjs'), 'init did not install the hook');
// Some package managers hold back a release for its first day, so "latest" is not always the newest one.
row.served = run(`${p.cli} --version`).out.split('\n').pop().replace(/^.*\bv?(\d+\.\d+\.\d+).*$/, '$1');
row.hook_kb = fs.existsSync(path.join(dir, '.guards/deny-paths-hook.mjs')) ? Math.round(fs.statSync(path.join(dir, '.guards/deny-paths-hook.mjs')).size / 1024) : 0;

// 3. Does it stop an agent, and does it leave ordinary work alone?
row.enforces = { read_env: read('.env').exit, shell_env: shell('cat .env').exit, read_source: read('src/index.js').exit, npm_test: shell('npm test').exit, read_env_example: read('.env.example').exit, shell_env_example: shell('cat .env.example').exit };
if (p.hooks && init.exit === 0) {
  for (const [k, want] of [['read_env', 2], ['shell_env', 2], ['read_source', 0], ['npm_test', 0], ['read_env_example', 0], ['shell_env_example', 0]]) {
    check(row.enforces[k] === want, `${k}: hook answered ${row.enforces[k]}, expected ${want}`);
  }
  if (windows) checkWindows();
  const times = Array.from({ length: 9 }, () => shell('npm test').ms).sort((a, b) => a - b);
  row.hook_ms_median = times[4];
}

// 4. Add a rule of one's own.
const policy = path.join(dir, 'GUARDS.md');
if (fs.existsSync(policy)) {
  const original = fs.readFileSync(policy, 'utf8');
  const edited = original.replace(/^( *)deny_paths:\r?$/m, '$&\n$1  - "private/**"');
  check(edited !== original, 'could not add an entry to deny_paths');
  fs.writeFileSync(policy, edited);
  row.configure = { check: run(`${p.cli} check .`).exit };
  check(row.configure.check === 0, 'check failed after editing GUARDS.md');
  if (p.hooks) {
    row.configure.before_sync = read('private/notes.txt').exit;
    row.configure.sync = run(`${p.cli} sync`).exit;
    row.configure.after_sync = read('private/notes.txt').exit;
    check(row.configure.sync === 0, 'sync failed after editing GUARDS.md');
    check(row.configure.after_sync === 2, `an added rule is not enforced after sync (${row.configure.after_sync})`);
    const doctor = run(`${p.cli} doctor`);
    row.doctor = doctor.exit;
    check(doctor.exit === 0, `doctor failed: ${doctor.out.slice(-400)}`);
  }
}

// 4b. The git check, in the repository's own hooks folder: an ordinary commit passes, one that holds .env does not.
if (p.hooks && init.exit === 0) {
  const commit = 'git -c user.name=t -c user.email=t@example.com commit -q';
  const added = run(`${p.cli} install-hooks --agent git`);
  put('notes.txt', 'ordinary work\n');
  const plain = run(`git add notes.txt && ${commit} -m "an ordinary commit"`);
  run('git reset -q');
  fs.rmSync(path.join(dir, 'notes.txt'), { force: true });
  const withEnv = run(`git add -f .env && ${commit} -m "a commit that holds .env"`);
  run('git reset -q');
  row.git = { install: added.exit, ordinary_commit: plain.exit, env_commit: withEnv.exit, said: withEnv.out.split('\n').pop().slice(0, 160) };
  check(added.exit === 0, `git hooks did not install: ${added.out.slice(-400)}`);
  check(plain.exit === 0, `an ordinary commit is refused once the git check is in: ${plain.out.slice(-400)}`);
  check(withEnv.exit !== 0 && /GUARDS\.md/.test(withEnv.out) && /\.env/.test(withEnv.out), `the git check did not refuse .env: ${withEnv.out.slice(-400)}`);
}

// 5. Run it again, then take it out.
if (p.hooks && init.exit === 0) {
  const a = snapshot();
  const again = run(p.init);
  const d = changes(a, snapshot());
  row.second_run = { exit: again.exit, ...d };
  check(again.exit === 0, `the second init failed: ${again.out.slice(-400)}`);
  check(!d.added.length && !d.changed.length && !d.removed.length, `the second init changed files: ${JSON.stringify(d)}`);
}
const gone = run(`${p.cli} uninstall`);
row.uninstall = { exit: gone.exit, last_line: gone.out.split('\n').pop().slice(0, 200) };
if (p.hooks) check(gone.exit === 0, `uninstall failed: ${gone.out.slice(-400)}`);
if (p.drop) {
  const removed = changes(before, snapshot()).removed;
  check(!removed.length, `uninstall removed project files before package removal: ${removed.join(', ')}`);
  row.drop = run(p.drop).exit;
}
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
check(same === true, "the project's own .claude/settings.json did not come back as it was");
check(!left.removed.length, `uninstall removed project files: ${left.removed.join(', ')}`);
if (p.hooks) {
  const changed = left.changed.filter((file) => !(id.startsWith('npm-dev') && file === 'package.json'));
  const extra = left.added.filter((file) => file !== 'GUARDS.md');
  check(left.added.includes('GUARDS.md'), 'uninstall took away GUARDS.md');
  check(!changed.length, `project files changed: ${changed.join(', ')}`);
  check(!extra.length && !emptyFolders.length, `files or folders left over: ${[...extra, ...emptyFolders].join(', ')}`);
  check(!claude(), 'the hook is still configured after uninstall');
  check(['pre-commit', 'commit-msg'].every((name) => !fs.existsSync(path.join(dir, '.git/hooks', name))), 'git hooks remain after uninstall');
}
row.checks = checks;

row.problems = problems;
console.log(JSON.stringify(row, null, 2));
try {
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 3 });
} catch {
  // a package manager may still hold a file on Windows; the runner is thrown away anyway
}
process.exit(problems.length ? 1 : 0);

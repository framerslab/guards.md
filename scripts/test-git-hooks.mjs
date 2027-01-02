#!/usr/bin/env node
// test-git-hooks.mjs: `guards-md install-hooks --git` in the repositories people really have. The git hooks belong to the
// user, and core.hooksPath may point at a folder that every repository on the machine shares, so each case checks two
// things: our check runs, and nothing of the user's is lost. Real commits, real git; exit 1 on a wrong answer.
import './own-git.mjs';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const windows = process.platform === 'win32';
const gitHome = windows && path.join(process.env.ProgramFiles, 'Git');
const shell = windows ? path.join(gitHome, 'bin', 'bash.exe') : '/bin/sh';
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-git-')));
let wrong = 0;
let checks = 0;
let current = '';
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  const reason = String(detail).replaceAll(token, '[made up]').replace(/\s+/g, ' ').trim();
  console.error(`WRONG in "${current}": ${what}${reason ? ' ' + reason.slice(-500) : ''}`);
};

// Every case gets its own home and its own global git config, so the machine that runs this is never touched.
let gitBin;
function project(name, globalConfig = '') {
  current = name;
  const home = path.join(root, name.replace(/\W+/g, '-'));
  const dir = path.join(home, 'my app');
  fs.mkdirSync(dir, { recursive: true });
  // A backslash in a git config value starts an escape such as \t.
  const gitConfig = globalConfig.replaceAll('$HOME', home.split(path.sep).join('/'));
  fs.writeFileSync(path.join(home, 'gitconfig'), `[user]\n\tname = t\n\temail = t@example.com\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n${gitConfig}`);
  const env = { ...process.env, HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1' };
  for (const k of Object.keys(env)) if (/^GIT_(?:DIR|WORK_TREE|INDEX_FILE|PREFIX|COMMON_DIR)$/.test(k)) delete env[k];
  delete env.CLAUDE_PROJECT_DIR;
  env.NODE_COMPILE_CACHE = path.join(root, 'cache');
  const p = {
    home,
    dir,
    run: (cmd, args, cwd = dir, extra = {}, input) => {
      const r = spawnSync(cmd, args, { cwd, env: { ...env, ...extra }, input, encoding: 'utf8' });
      if (r.error) throw r.error;
      return { exit: r.status, out: `${r.stdout || ''}${r.stderr || ''}` };
    },
    git: (...args) => p.run('git', args),
    cli: (...args) => p.run(process.execPath, [CLI, ...args]),
    put: (rel, text, mode) => {
      const f = path.resolve(dir, rel);
      fs.mkdirSync(path.dirname(f), { recursive: true });
      fs.writeFileSync(f, text, mode ? { mode } : undefined);
      return f;
    },
    text: (rel) => (fs.existsSync(path.resolve(dir, rel)) ? fs.readFileSync(path.resolve(dir, rel), 'utf8') : null),
    commit: (message, cwd = dir) => p.run('git', ['commit', '-qm', message], cwd),
  };
  // On macOS use the git binary behind the developer tools launcher for repeated calls.
  if (process.platform === 'darwin') {
    gitBin ??= p.git('--exec-path').out.trim();
    if (fs.existsSync(path.join(gitBin, 'git'))) env.PATH = gitBin + path.delimiter + env.PATH;
  }
  // Copy the same clean first commit. All later commits run the hooks in this project's own repository.
  const base = path.join(root, 'base-repository');
  if (!fs.existsSync(path.join(base, '.git', 'HEAD'))) {
    fs.rmSync(base, { recursive: true, force: true });
    p.git('init', '-q');
    p.put('README.md', '# app\n');
    p.git('add', '-A');
    const start = p.commit('start');
    if (start.exit !== 0) throw Error(start.out);
    const baseTmp = `${base}-${process.pid}-${Date.now()}`;
    fs.cpSync(dir, baseTmp, { recursive: true });
    fs.renameSync(baseTmp, base);
  } else fs.cpSync(base, dir, { recursive: true });
  return p;
}
const token = ['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join(''); // made up, joined here so that no scanner stops at this file

// What the check itself must do, wherever it was put.
function guarded(p, cwd = p.dir) {
  fs.writeFileSync(path.join(cwd, 'notes.txt'), `${Math.random()}\n`);
  p.run('git', ['add', 'notes.txt'], cwd);
  const plain = p.commit('add notes', cwd);
  is('an ordinary commit goes through', plain.exit === 0, plain.out);
  fs.writeFileSync(path.join(cwd, '.env'), 'KEY=made-up\n');
  p.run('git', ['add', '-f', '.env'], cwd);
  const env = p.commit('add settings', cwd);
  is('a commit that holds .env is refused', env.exit !== 0 && /GUARDS\.md/.test(env.out) && /\.env/.test(env.out), env.out || 'the commit went through');
  p.run('git', ['reset', '-q', '--hard', env.exit === 0 ? 'HEAD~1' : 'HEAD'], cwd);
  fs.writeFileSync(path.join(cwd, 'notes.txt'), `${Math.random()}\n`);
  p.run('git', ['add', 'notes.txt'], cwd);
  const msg = p.commit(`use ${token}`, cwd);
  is('a message that holds a token is refused', msg.exit !== 0 && /GUARDS\.md/.test(msg.out) && /commit-msg|message/i.test(msg.out), msg.out || 'the commit went through');
  if (msg.exit === 0) p.run('git', ['reset', '-q', '--hard', 'HEAD~1'], cwd);
  else p.run('git', ['reset', '-q', '--hard'], cwd);
}
function commitInstall(p, cwd = p.dir) {
  const staged = p.run('git', ['add', '-A'], cwd);
  const c = p.commit('add GUARDS.md', cwd);
  is('the installer files pass the installed checks', staged.exit === 0 && c.exit === 0, staged.out + c.out);
}
const install = (p) => {
  p.cli('init');
  const r = p.cli('install-hooks', '--claude', '--git');
  if (r.exit === 0) commitInstall(p);
  return r;
};

const hooks = ['pre-commit', 'commit-msg'];
const bothLines = (p, folder = '.git/hooks') => hooks.every((name) => p.text(folder + '/' + name)?.includes('deny-paths-hook.mjs'));
const pre = '.git/hooks/pre-commit';
const msg = '.git/hooks/commit-msg';
const marked = (s) => s?.split('\n').filter((l) => l.includes('# guards-md:git-')) ?? [];
const cliAt = (p, dir, ...args) => p.run(process.execPath, [CLI, ...args], dir);

// PART=2/3 runs every third group of checks, starting with the second, so that the groups can run side by side.
const [part, parts] = (process.env.PART || '1/1').split('/').map(Number);
let groups = 0;
const group = async (checksOf) => {
  groups += 1;
  if ((groups - 1) % parts !== part - 1) return;
  try { await checksOf(); } catch (e) { is('could finish the case', false, e.stack); }
};

await group(async () => {
  const p = project('no hooks yet');
  const r = install(p);
  is('install says yes', r.exit === 0, r.out);
  guarded(p);
  p.cli('install-hooks', '--claude', '--git');
  is('a second install adds no second line', p.text('.git/hooks/pre-commit').split('guards-md:git-pre-commit').length === 2, p.text('.git/hooks/pre-commit'));
  p.cli('uninstall');
  is('uninstall takes both files away again', p.text('.git/hooks/pre-commit') === null && p.text('.git/hooks/commit-msg') === null);
});

await group(async () => {
  const p = project('own hooks that end in exit 0');
  const pre = '#!/usr/bin/env bash\necho "own check" >> own.log\nexit 0\n';
  const msg = '#!/bin/sh\n# runs our style check --git-commit-msg\necho "own message check" >> own.log\nexit 0\n';
  p.put('.git/hooks/pre-commit', pre, 0o755);
  p.put('.git/hooks/commit-msg', msg, 0o755);
  install(p);
  guarded(p);
  is('the own hooks still run', /own check/.test(p.text('own.log') || '') && /own message check/.test(p.text('own.log') || ''), p.text('own.log'));
  is('a comment that only names git-commit-msg is kept', p.text('.git/hooks/commit-msg').includes('runs our style check --git-commit-msg'), p.text('.git/hooks/commit-msg'));
  p.cli('uninstall');
  is('uninstall gives back pre-commit as it was', p.text('.git/hooks/pre-commit') === pre, p.text('.git/hooks/pre-commit'));
  is('uninstall gives back commit-msg as it was', p.text('.git/hooks/commit-msg') === msg, p.text('.git/hooks/commit-msg'));
});

await group(async () => {
  const p = project('hooks folder shared by every repository', '[core]\n\thooksPath = $HOME/shared-hooks\n');
  const own = '#!/usr/bin/env bash\nset -euo pipefail\nnode "$HOME/check.mjs" --git-commit-msg "$1"\n';
  const shared = p.put('../shared-hooks/commit-msg', own, 0o755);
  p.put('../check.mjs', '');
  const r = install(p);
  is('nothing in the shared folder changes', fs.readFileSync(shared, 'utf8') === own && !fs.existsSync(path.join(p.home, 'shared-hooks/pre-commit')), fs.readFileSync(shared, 'utf8'));
  is('it says that git hooks were not installed, and why', r.exit === 1 && /core\.hooksPath/.test(r.out) && /not installed/i.test(r.out), r.out);
  is('it prints the line to add by hand', /guards-md:git-commit-msg/.test(r.out), r.out);
  is('the coding agent part is installed all the same', p.text('.claude/settings.json') !== null);
  p.cli('sync');
  is('sync leaves the shared folder alone', fs.readFileSync(shared, 'utf8') === own, fs.readFileSync(shared, 'utf8'));
  const d = JSON.parse(p.cli('doctor', '--json').out);
  is('doctor does not count git hooks as installed', !JSON.stringify(d).includes('"agent":"git-hooks","configured":true'), JSON.stringify(d).slice(0, 300));
});

await group(async () => {
  // 1.3.2 wrote there. Its line names one repository by its absolute path, so uninstall in that repository can take it out.
  const p = project('a line that 1.3.2 left in the shared folder', '[core]\n\thooksPath = $HOME/shared-hooks\n');
  const mine = `node "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`;
  const other = `node "${p.home}/other${p.dir.replace(/^[a-z]:/i, '')}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`;
  const shared = p.put('../shared-hooks/pre-commit', `#!/usr/bin/env bash\n${mine}${other}exit 0\n`, 0o755);
  p.cli('init', '--hooks');
  p.cli('uninstall');
  is('uninstall removes this repository\'s line and no other', fs.readFileSync(shared, 'utf8') === `#!/usr/bin/env bash\n${other}exit 0\n`, fs.readFileSync(shared, 'utf8')); // F8
});

await group(async () => {
  // The line this tool prints for a shared folder finds the hook from the repository a commit is made in, so one copy of it
  // serves every repository. Uninstall in one of them leaves it there.
  const p = project('a line added by hand to the shared folder', '[core]\n\thooksPath = $HOME/shared-hooks\n');
  const r = p.cli('init', '--hooks', '--git');
  const line = r.out.split('\n').map((l) => l.trim()).find((l) => l.endsWith('# guards-md:git-pre-commit'));
  is('the line to add by hand is printed whole', Boolean(line) && line.includes('git rev-parse --show-toplevel'), r.out);
  const message = r.out.split('\n').map((l) => l.trim()).find((l) => l.endsWith('# guards-md:git-commit-msg'));
  p.put('../shared-hooks/commit-msg', `#!/bin/sh\n${message}\n`, 0o755);
  const text = `#!/usr/bin/env bash\n${line}\nexit 0\n`;
  const shared = p.put('../shared-hooks/pre-commit', text, 0o755);
  const check = p.cli('sync', '--check');
  is('both lines added by hand count as installed', message && check.exit === 0, check.out); // F10
  const u = p.cli('uninstall');
  is('uninstall leaves a hand-added line in the shared folder', fs.readFileSync(shared, 'utf8') === text, fs.readFileSync(shared, 'utf8'));
  is('and says that it did', /added by hand/.test(u.out), u.out);
});

if (process.platform !== 'win32') await group(async () => {
  // Windows drops a space at the end of a folder name; elsewhere it is part of the name.
  const p = project('a repository whose folder name ends in a space');
  const odd = path.join(p.home, 'odd ');
  fs.mkdirSync(odd);
  p.run('git', ['init', '-q'], odd);
  const r = cliAt(p, odd, 'init', '--hooks', '--git');
  const hook = path.join(odd, '.git/hooks/pre-commit');
  is('git hooks go into it', r.exit === 0 && fs.existsSync(hook) && fs.readFileSync(hook, 'utf8').includes('# guards-md:git-pre-commit'), r.out);
  commitInstall(p, odd);
  guarded(p, odd);
  p.run(process.execPath, [CLI, 'uninstall'], odd);
  is('and come out again', !fs.existsSync(hook), 'pre-commit is still there');
});

await group(async () => {
  const p = project('an empty hook file git would skip');
  p.put('.git/hooks/pre-commit', '', 0o644);
  const r = install(p);
  // Git for Windows does not use a Unix executable bit.
  if (windows) is('the empty hook gets the check', r.exit === 0 && bothLines(p), r.out);
  else is('an empty hook file that is not executable is not called installed', p.text('.git/hooks/pre-commit') === '' && /not executable/.test(r.out), r.out);
  const q = project('sync --check after an install');
  q.cli('init', '--hooks', '--git');
  const c = q.cli('sync', '--check');
  is('sync --check finds nothing to change right after an install with git hooks', c.exit === 0, c.out);
});

await group(async () => {
  const p = project('upgrade from 1.3.2');
  p.cli('init', '--hooks');
  p.put('.git/hooks/pre-commit', `#!/usr/bin/env sh\nset -e\nnode "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`, 0o755);
  p.cli('sync');
  is('sync replaces the old absolute path', !p.text('.git/hooks/pre-commit').includes(p.dir) && p.text('.git/hooks/pre-commit').split('guards-md:git-pre-commit').length === 2, p.text('.git/hooks/pre-commit'));
  commitInstall(p);
  guarded(p);
});

for (const folder of ['.husky', '.config/husky']) await group(async () => {
  const p = project('husky in ' + folder);
  p.put(folder + '/_/pre-commit', '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n', 0o755);
  p.put(folder + '/_/commit-msg', '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n', 0o755);
  p.put(folder + '/_/h', '#!/usr/bin/env sh\nn=$(basename "$0")\ns=$(dirname "$(dirname "$0")")/$n\n[ ! -f "$s" ] && exit 0\nsh -e "$s" "$@"\nexit $?\n', 0o755);
  p.put(folder + '/_/.gitignore', '*\n');
  p.put(folder + '/pre-commit', 'echo "lint" >> own.log\n');
  p.git('config', 'core.hooksPath', folder + '/_');
  const generated = hooks.map((name) => p.text(folder + '/_/' + name));
  const r = install(p);
  is(`both lines go into ${folder}`, bothLines(p, folder), r.out); // F4
  is('the folder Husky writes again stays as it was', hooks.every((name, i) => p.text(folder + '/_/' + name) === generated[i]));
  guarded(p);
  p.cli('uninstall');
  is(`uninstall gives back ${folder}/pre-commit as it was`, p.text(folder + '/pre-commit') === 'echo "lint" >> own.log\n', p.text(folder + '/pre-commit'));
});

await group(async () => {
  for (const [name, text] of [
    ['a hook written in Python', '#!/usr/bin/env python3\nprint("own")\n'],
    ['a hook that lefthook writes', '#!/bin/sh\nif [ "$LEFTHOOK" = "0" ]; then exit 0; fi\ncall_lefthook run "pre-commit" "$@"\n'],
    ['a hook that pre-commit writes', '#!/usr/bin/env bash\n# File generated by pre-commit: https://pre-commit.com\nexec pre-commit hook-impl "$@"\n'],
  ]) {
    const p = project(name);
    p.put('.git/hooks/pre-commit', text, 0o755);
    const r = p.cli('init', '--hooks', '--git');
    is('the file stays as it was', p.text('.git/hooks/pre-commit') === text, p.text('.git/hooks/pre-commit'));
    if (name.includes('Python')) {
      is('it prints the command a Python hook can start', r.exit === 1 && /node \.guards\/deny-paths-hook\.mjs --agent git-pre-commit/.test(r.out), r.out); // F11
    } else is('it says so and prints the line', r.exit === 1 && /pre-commit/.test(r.out) && /guards-md:git-pre-commit/.test(r.out), r.out);
  }
});

await group(async () => {
  const p = project('worktree and a branch without the policy');
  p.git('branch', 'before');
  install(p);
  const tree = path.join(p.home, 'tree');
  p.git('worktree', 'add', '-q', tree, '-b', 'side');
  guarded(p, tree);
  const u = p.run(process.execPath, [CLI, 'uninstall'], tree);
  is('uninstall explains why the other worktree still needs both hooks', /worktree|work tree/i.test(u.out) && !fs.existsSync(path.join(tree, '.guards/deny-paths-hook.mjs')) && bothLines(p), u.out); // F3
  guarded(p); // F3
  p.git('checkout', '-q', 'before');
  p.put('notes.txt', 'x\n');
  p.git('add', 'notes.txt');
  const r = p.commit('work on an older branch');
  is('a branch that has no .guards folder can still commit', r.exit === 0, r.out);
});

await group(async () => {
  const p = project('installed from a folder of a larger repository');
  p.put('packages/shop/package.json', '{}\n');
  const shop = path.join(p.dir, 'packages/shop');
  cliAt(p, shop, 'init', '--hooks', '--git', '--subfolder');
  p.put('GUARDS.md', '---\nguards_spec: 1.0\nmode: wrong\n---\n'); // outside the installed project
  commitInstall(p);
  guarded(p, shop);
});

await group(async () => {
  const p = project('hook files that are not ours to edit');
  const bytes = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x80, 0xff, 0x00, 0x01]);
  fs.writeFileSync(path.join(p.dir, '.git/hooks/pre-commit'), bytes, { mode: 0o755 });
  p.put('.git/hooks/commit-msg', '#!/bin/sh\necho own\n', 0o644);
  const r = install(p);
  is('a hook that is a program, not text, keeps its bytes', fs.readFileSync(path.join(p.dir, '.git/hooks/pre-commit')).equals(bytes) && /not a text file/.test(r.out), r.out);
  if (windows) is('the shell hook keeps its own command', p.text(msg).includes('echo own') && marked(p.text(msg)).length === 1, r.out);
  else is('a hook that is not executable is left alone, with the reason', p.text(msg) === '#!/bin/sh\necho own\n' && /not executable/.test(r.out), r.out);
});

await group(async () => {
  const p = project('a hook that is a link');
  const shared = path.join(p.home, 'shared-pre-commit');
  fs.writeFileSync(shared, '#!/bin/sh\necho shared\n', { mode: 0o755 });
  fs.symlinkSync(shared, path.join(p.dir, '.git/hooks/pre-commit'));
  const r = install(p);
  is('a hook file that is a link is not written through', fs.readFileSync(shared, 'utf8') === '#!/bin/sh\necho shared\n' && /a link to another file/.test(r.out), r.out);
});

await group(async () => {
  const p = project('a skeleton of the user');
  p.put('.git/hooks/pre-commit', '#!/bin/bash\nset -e\n', 0o755);
  p.cli('init', '--agent', 'git');
  p.cli('uninstall');
  is('uninstall keeps a hook file that held only the user\'s first lines', p.text('.git/hooks/pre-commit') === '#!/bin/bash\nset -e\n', p.text('.git/hooks/pre-commit'));
});

await group(async () => {
  const p = project('two installs in one repository');
  p.cli('init', '--hooks', '--git');
  const api = path.join(p.dir, 'api');
  fs.mkdirSync(api);
  p.run(process.execPath, [CLI, 'init', '--agent', 'codex', '--subfolder'], api);
  const before = p.text('.git/hooks/pre-commit');
  p.run(process.execPath, [CLI, 'sync'], api);
  is('sync in a folder below leaves the git line of the top alone', p.text('.git/hooks/pre-commit') === before, p.text('.git/hooks/pre-commit'));
  p.run(process.execPath, [CLI, 'uninstall'], api);
  is('and so does uninstall there', p.text('.git/hooks/pre-commit') === before, p.text('.git/hooks/pre-commit'));
});

await group(async () => {
  const p = project('a line 1.3.2 left in the folder Husky writes');
  p.put('.husky/_/h', '#!/usr/bin/env sh\n', 0o755);
  p.put('.husky/pre-commit', 'echo lint\n');
  p.git('config', 'core.hooksPath', '.husky/_');
  p.cli('init', '--hooks');
  p.put('.husky/_/pre-commit', `#!/usr/bin/env sh\n. "$(dirname "$0")/h"\nnode "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`, 0o755);
  p.cli('sync');
  is('sync moves the line out of the folder Husky writes and into .husky/pre-commit', !p.text('.husky/_/pre-commit').includes('guards-md:git-pre-commit') && p.text('.husky/pre-commit').includes('guards-md:git-pre-commit'), `${p.text('.husky/_/pre-commit')}\n---\n${p.text('.husky/pre-commit')}`);
});

await group(async () => {
  const p = project('the files init asks the team to commit');
  const r = p.cli('init', '--hooks', '--git');
  is('agents and both git hooks install together', r.exit === 0 && p.text('.claude/settings.json') && p.text('.codex/hooks.json') && bothLines(p), r.out);
  commitInstall(p);
  const q = project('git only');
  q.cli('init');
  const git = q.cli('install-hooks', '--agent', 'git');
  is('git alone installs both checks without agent settings', git.exit === 0 && bothLines(q) && !q.text('.claude/settings.json') && !q.text('.codex/hooks.json'), git.out);
});

await group(async () => {
  const p = project('a commit with no Node on the path');
  p.cli('init', '--agent', 'git');
  // Git for Windows ships the shell and its tools together, without Node.
  const bin = windows ? ['cmd', 'bin', 'usr/bin'].map((part) => path.join(gitHome, part)).join(path.delimiter) : path.join(p.home, 'bin');
  if (!windows) {
    fs.mkdirSync(bin);
    for (const name of ['git', 'sh', 'bash', 'dirname', 'basename', 'env']) {
      const found = p.run(shell, ['-c', 'command -v ' + name]);
      fs.symlinkSync(found.out.trim(), path.join(bin, name));
    }
  }
  p.put('notes.txt', 'new\n');
  p.git('add', 'notes.txt');
  const c = p.run('git', ['commit', '-qm', 'notes'], p.dir, { PATH: bin });
  is('one line names GUARDS.md and Node when the commit cannot run', c.exit !== 0 && /^.*GUARDS\.md.*$/i.test(c.out.trim()) && /\bnode\b/i.test(c.out), c.out); // F1
});

await group(async () => {
  const p = project('a team moves the check below its setup');
  p.put(pre, '#!/bin/sh\nexport PATH="$HOME/bin:$PATH"\nexit 0\n', 0o755);
  p.cli('init', '--agent', 'git');
  const lines = p.text(pre).split('\n');
  const [line] = marked(p.text(pre));
  const moved = lines.filter((s) => s !== line);
  moved.splice(moved.indexOf('exit 0'), 0, line);
  p.put(pre, moved.join('\n'));
  const s = p.cli('sync');
  is('sync leaves the check where the team put it', line && s.exit === 0 && p.text(pre) === moved.join('\n'), p.text(pre)); // F1
});

for (const action of ['sync', 'install-hooks', 'uninstall']) await group(async () => {
  const p = project(action + ' after a move');
  p.cli('init', '--hooks');
  for (const name of hooks) {
    const arg = name === 'commit-msg' ? ' "$1"' : '';
    p.put('.git/hooks/' + name, `#!/bin/sh\nnode "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-${name}${arg} # guards-md:git-${name}\necho team\n`, 0o755);
  }
  const moved = path.join(p.home, 'new place');
  fs.renameSync(p.dir, moved);
  const r = cliAt(p, moved, action, ...(action === 'install-hooks' ? ['--git'] : []));
  for (const name of hooks) {
    const s = p.text(path.join(moved, '.git/hooks', name));
    is(`${action} clears the dead path in ${name} and keeps the team line`, r.exit === 0 && s?.includes('echo team') && !s.includes(p.dir) && marked(s).length === (action === 'uninstall' ? 0 : 1), s || r.out); // F2
  }
});

await group(async () => {
  const p = project('Husky before npm install');
  p.put('.husky/pre-commit', 'echo team\n');
  const r = p.cli('init', '--hooks', '--git');
  is('git hooks wait for Husky and the message says to run npm install', r.exit === 1 && /husky/i.test(r.out) && /npm install/i.test(r.out) && !p.text(pre) && !p.text(msg) && p.text('.husky/pre-commit') === 'echo team\n', r.out); // F4
});

for (const [kind, reason] of [
  ['a link', /link/i], ['older text', /utf-?8|text file|encoding/i], ['read only', /writ|permission|read.only/i], ['a folder', /folder|directory/i],
]) await group(async () => {
  const p = project('pre-commit is ' + kind);
  const file = path.join(p.dir, pre);
  const target = kind === 'a link' ? path.join(p.home, 'shared') : file;
  const own = Buffer.from('#!/bin/sh\n# ' + (kind === 'older text' ? 'caf\xe9' : 'team') + '\n', 'latin1');
  if (kind === 'a folder') fs.mkdirSync(file);
  else {
    if (kind === 'a link') fs.symlinkSync(target, file);
    p.put(target, own, kind === 'read only' ? 0o555 : 0o755);
  }
  const check = (cmd, r, data) => {
    const intact = kind === 'a folder' ? fs.statSync(file).isDirectory() && fs.readdirSync(file).length === 0
      : fs.existsSync(target) && fs.readFileSync(target).equals(data) && (kind !== 'a link' || fs.lstatSync(file).isSymbolicLink());
    is(`${cmd} leaves it untouched`, intact); // F5
    if (cmd === 'install' || kind !== 'a folder') is(`${cmd} explains why it left pre-commit alone`, /pre-commit/.test(r.out) && reason.test(r.out.replaceAll(p.dir, '')) && !/\n\s+at /.test(r.out), r.out); // F5
  };
  check('install', p.cli('init', '--hooks', '--git'), own);
  const withLine = Buffer.concat([own, Buffer.from(`node "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`)]);
  if (kind !== 'a folder') {
    if (kind === 'read only') fs.chmodSync(target, 0o755);
    fs.writeFileSync(target, withLine);
    if (kind === 'read only') fs.chmodSync(target, 0o555);
  }
  const u = p.cli('uninstall');
  check('uninstall', u, withLine);
  is(`uninstall ends with ${kind === 'a folder' ? '0, since nothing of ours was there' : '1, since a line of ours stays'}`, u.exit === (kind === 'a folder' ? 0 : 1), u.out);
});

for (const command of ['set -e; exec true', 'set -e \\\n  -u']) await group(async () => {
  const p = project(command.includes('exec') ? 'a set line with another command' : 'a set line continued below');
  p.put(pre, `#!/bin/sh\n${command}\n`, 0o755);
  p.cli('init', '--hooks', '--git');
  const s = p.text(pre);
  const [line] = marked(s);
  is('the check goes above the entire command', line && s.indexOf(line) < s.indexOf(command), s); // F6
  p.put('.env', 'KEY=made-up\n');
  p.git('add', '-f', '.env');
  const c = p.commit('settings');
  is('the check runs before the rest of the script', c.exit !== 0 && /GUARDS\.md/.test(c.out), c.out); // F6
});

for (const [tool, signature, where] of [
  ['simple-git-hooks', 'if [ "$SKIP_SIMPLE_GIT_HOOKS" = "1" ]; then exit 0; fi', /package\.json|\.simple-git-hooks/],
  ['Husky 4', '# husky', /package\.json|\.huskyrc/],
  ['prek', '# File generated by prek', /\.pre-commit-config\.ya?ml|prek\.toml/],
]) await group(async () => {
  const p = project('a hook generated by ' + tool);
  const own = `#!/bin/sh\n${signature}\necho team\n`;
  p.put(pre, own, 0o755);
  const r = p.cli('init', '--hooks', '--git');
  is('the generated file stays as it was', p.text(pre) === own, p.text(pre)); // F7
  is('the message says where to put the check', r.exit === 1 && where.test(r.out), r.out); // F7
});

await group(async () => {
  const p = project('shared hooks inside the project', '[core]\n\thooksPath = "$HOME/my app/shared"\n');
  p.put('shared/pre-commit', '#!/bin/sh\necho team\n', 0o755);
  const r = p.cli('init', '--hooks', '--git');
  is('a global hooks folder inside the repository stays untouched', r.exit === 1 && p.text('shared/pre-commit') === '#!/bin/sh\necho team\n' && !p.text('shared/commit-msg'), r.out); // F8
});

await group(async () => {
  const p = project('empty hooks path');
  p.git('config', 'core.hooksPath', '');
  const r = p.cli('init', '--hooks', '--git');
  is('an empty hooks path is explained and no hooks go in', r.exit === 1 && /core\.hooksPath/i.test(r.out) && ![pre, msg, ...hooks].some((f) => p.text(f) !== null), r.out); // F9
});

if (process.platform !== 'win32') await group(async () => {
  const p = project('a backslash in the folder name');
  const odd = path.join(p.home, 'back\\slash');
  fs.renameSync(p.dir, odd);
  const r = cliAt(p, odd, 'init', '--hooks', '--git');
  is('the installer refuses before writing anything', r.exit === 1 && fs.readdirSync(odd).sort().join(' ') === '.git README.md' && !hooks.some((s) => fs.existsSync(path.join(odd, '.git/hooks', s))), r.out); // F9
});

await group(async () => {
  const p = project('a hook with no line naming a shell');
  const own = 'echo team\nexit 0\n';
  p.put(pre, own, 0o755);
  const r = p.cli('init', '--hooks', '--git');
  const [line] = marked(r.out);
  is('the file stays untouched and the line is printed', r.exit === 1 && p.text(pre) === own && line?.includes('git-pre-commit'), r.out);
  if (line) p.put(pre, line.trim() + '\n' + own);
  const check = p.cli('sync', '--check');
  is('sync accepts the line copied by hand', line && check.exit === 0 && bothLines(p), check.out); // F10
});

await group(async () => {
  const p = project('lefthook checks the message');
  const own = '#!/bin/sh\ncall_lefthook run "commit-msg" "$@"\n';
  p.put(msg, own, 0o755);
  const r = p.cli('init', '--hooks', '--git');
  is('the suggested command uses the lefthook argument', p.text(msg) === own && /git-commit-msg.*\{1\}/.test(r.out), r.out); // F11
  is('one half is not called set up', !/set up for [^\n]*git commits/.test(r.out) && r.out.includes('only half set up'), r.out);
  const half = p.cli('doctor');
  is('doctor reports the missing half', half.exit === 1 && half.out.includes('only half set up'), half.out);
  // What a person adds to lefthook.yml counts, though git's own file stays lefthook's.
  p.put('lefthook.yml', 'commit-msg:\n  commands:\n    guards:\n      run: node .guards/deny-paths-hook.mjs --agent git-commit-msg {1}\n');
  const [sync, whole] = [p.cli('sync'), p.cli('doctor')];
  is('with the line in lefthook.yml both halves count', sync.exit === 0 && whole.exit === 0 && /Set up:[^\n]*git commits/.test(whole.out), `${sync.out} ${whole.out}`);
});

await group(async () => {
  const p = project('Windows line ends in Husky');
  p.put('.husky/_/h', '#!/bin/sh\n');
  p.git('config', 'core.hooksPath', '.husky/_');
  const r = p.cli('init', '--hooks', '--git');
  is('Husky has both checks', r.exit === 0 && bothLines(p, '.husky'), r.out); // F13
  for (const name of hooks) {
    const rel = '.husky/' + name;
    if (p.text(rel)) p.put(rel, p.text(rel).replace(/\r?\n/g, '\r\n'));
  }
  p.cli('uninstall');
  is('uninstall removes both files including their first lines', hooks.every((name) => p.text('.husky/' + name) === null)); // F13
});

await group(async () => {
  const p = project('two installs with git hooks');
  p.cli('init', '--hooks', '--git');
  const api = path.join(p.dir, 'api');
  fs.mkdirSync(api);
  const r = cliAt(p, api, 'init', '--agent', 'codex,git', '--subfolder');
  is('each hook holds both lines', r.exit === 0 && [pre, msg].every((f) => marked(p.text(f)).length === 2), r.out); // F12
  for (const dir of [p.dir, api]) {
    const check = cliAt(p, dir, 'sync', '--check');
    is(`both lines are current from ${path.basename(dir)}`, check.exit === 0, check.out); // F12
  }
  for (const dir of [p.dir, api]) {
    const sync = cliAt(p, dir, 'sync');
    is(`sync in ${path.basename(dir)} keeps both checks`, sync.exit === 0 && [pre, msg].every((f) => marked(p.text(f)).length === 2), sync.out); // F12
  }
  p.cli('uninstall');
  for (const f of [pre, msg]) {
    const lines = marked(p.text(f));
    is(`uninstall at the top keeps only the api line in ${f}`, lines.length === 1 && lines[0].includes('/api/.guards/deny-paths-hook.mjs'), p.text(f)); // F12
  }
});

for (const name of hooks) await group(async () => {
  const p = project('doctor without ' + name);
  p.cli('init', '--hooks', '--git');
  const configured = () => JSON.parse(p.cli('doctor', '--json').out).agents.some((a) => a.agent === 'git-hooks' && a.configured);
  is('doctor counts the two installed checks', configured() === true); // F14
  p.put('.git/hooks/' + name, '#!/bin/sh\necho team\n');
  const r = p.cli('doctor');
  is('doctor stops counting git and names the missing check', configured() === false && r.out.includes(name), r.out); // F14
});

await group(async () => {
  const p = project('a different repository owner');
  const dir = path.join(p.dir, 'pkg');
  fs.mkdirSync(dir);
  const env = { GIT_TEST_ASSUME_DIFFERENT_OWNER: '1', LC_ALL: 'C' };
  const status = p.run('git', ['status'], dir, env);
  is('git reports dubious ownership', /dubious ownership/.test(status.out), status.out); // F15
  const r = p.run(process.execPath, [CLI, 'init', '--hooks', '--git'], dir, env);
  is('the installer explains the ownership problem and writes nothing', r.exit === 1 && /ownership|owner|safe\.directory/i.test(r.out) && !fs.readdirSync(dir).length && !p.text('GUARDS.md') && !p.text(pre), r.out); // F15
});

await group(async () => {
  const p = project('inside the git directory');
  const dir = path.join(p.dir, '.git');
  const before = fs.readdirSync(dir).sort().join(' ');
  const r = cliAt(p, dir, 'init', '--hooks');
  is('init refuses to write inside .git', r.exit === 1 && fs.readdirSync(dir).sort().join(' ') === before, r.out); // F15
});

await group(async () => {
  const p = project('a template in a commit');
  p.cli('init', '--agent', 'git');
  p.put('.env.example', 'KEY=\n');
  p.git('add', '-f', '.env.example');
  for (const args of [[], ['--files', '.env.example']]) {
    const r = p.cli('pre-commit', ...args);
    is(`pre-commit ${args.join(' ')} lets the template through`, r.exit === 0, r.out); // F16
  }
  const c = p.commit('add template');
  is('the git hook lets the template through', c.exit === 0, c.out); // F16
});

for (const driver of ['ordinary diff', 'diff.external', 'textconv', '-diff']) await group(async () => {
  const p = project('a made-up token with ' + driver);
  p.cli('init', '--agent', 'git');
  if (driver === 'diff.external') p.git('config', 'diff.external', 'true');
  if (driver === 'textconv') {
    p.git('config', 'diff.summary.textconv', 'true');
    p.put('.gitattributes', '*.js diff=summary\n');
  }
  if (driver === '-diff') p.put('.gitattributes', '*.js -diff\n');
  p.put('example.js', `const example = "${token}";\n`);
  p.git('add', 'example.js');
  const check = p.cli('pre-commit');
  is('the command finds the token in the staged file', check.exit !== 0 && /example\.js/.test(check.out), check.out); // F16
  const c = p.commit('add example');
  is('the commit is refused because of the staged file', c.exit !== 0 && /GUARDS\.md/.test(c.out) && /example\.js/.test(c.out), c.out); // F16
});

await group(async () => {
  const p = project('shell punctuation in a folder name');
  const odd = path.join(p.dir, 'a$(pwd)b');
  fs.mkdirSync(odd);
  const r = cliAt(p, odd, 'init', '--agent', 'codex,git', '--subfolder');
  is('the subfolder gets both checks', r.exit === 0 && bothLines(p), r.out);
  p.put('notes.txt', 'notes\n');
  p.git('add', 'notes.txt');
  const c = p.commit('notes');
  is('an ordinary commit goes through with the literal folder name', c.exit === 0, c.out);
  const line = JSON.parse(p.text(path.join(odd, '.codex/hooks.json'))).hooks.PreToolUse[0].hooks[0].command;
  const call = p.run(shell, ['-c', line], odd, {}, '{"tool_name":"shell","tool_input":{"command":"ls"}}');
  is('Codex finds the hook under the literal name', call.exit === 0, call.out);
  p.put('a$(pwd)b/.env', 'KEY=made-up\n');
  p.git('add', '-f', 'a$(pwd)b/.env');
  const env = p.commit('settings');
  is('git finds the same hook and refuses .env', env.exit !== 0 && /GUARDS\.md/.test(env.out) && /\.env/.test(env.out), env.out);
});

await group(async () => {
  const p = project('a team line without the marker');
  const own = '#!/bin/sh\nnode "$(git rev-parse --show-toplevel)/.guards/deny-paths-hook.mjs" --agent git-pre-commit || exit 7\n';
  p.put(pre, own, 0o755);
  p.cli('init', '--agent', 'git');
  is('install keeps the team command', p.text(pre).includes(own.split('\n')[1]), p.text(pre));
  p.cli('uninstall');
  is('uninstall restores the complete file', p.text(pre) === own, p.text(pre));
});

await group(async () => {
  if (process.platform === 'win32' || process.getuid() === 0) return;
  const p = project('hooks that may not be read or written');
  p.git('init', '-q');
  const pre = path.join(p.dir, '.git/hooks/pre-commit');
  fs.mkdirSync(path.dirname(pre), { recursive: true });
  fs.writeFileSync(pre, '#!/bin/sh\nexit 0\n');
  for (const [mode, why] of [[0o200, 'cannot be read'], [0o555, 'cannot be written']]) {
    fs.chmodSync(pre, mode);
    const r = p.cli('init', '--hooks', '--git');
    is(`a hook that ${why} is named with its reason, and the agents are set up`, r.exit === 1 && /pre-commit hook not installed/.test(r.out) && r.out.includes(why) && !/node:/.test(r.out) && fs.existsSync(path.join(p.dir, '.claude/settings.json')), r.out);
  }
  fs.chmodSync(pre, 0o200);
  const off = p.cli('uninstall');
  is('uninstall says that it could not read the hook, and takes out the rest', off.exit === 1 && /pre-commit could not be read \(EACCES\)/.test(off.out) && !fs.existsSync(path.join(p.dir, '.guards')), off.out);
  fs.chmodSync(pre, 0o755);
});

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} git hook checks right`);
process.exit(wrong ? 1 : 0);

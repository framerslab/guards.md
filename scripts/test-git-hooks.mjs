#!/usr/bin/env node
// test-git-hooks.mjs: `guards-md install-hooks --git` in the repositories people really have. The git hooks belong to the
// user, and core.hooksPath may point at a folder that every repository on the machine shares, so each case checks two
// things: our check runs, and nothing of the user's is lost. Real commits, real git; exit 1 on a wrong answer.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-git-')));
let wrong = 0;
let checks = 0;
let current = '';
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG in "${current}": ${what}${detail ? `\n    ${String(detail).trim().replace(/\n/g, '\n    ')}` : ''}`);
};

// Every case gets its own home and its own global git config, so the machine that runs this is never touched.
function project(name, globalConfig = '') {
  current = name;
  const home = path.join(root, name.replace(/\W+/g, '-'));
  const dir = path.join(home, 'my app');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(home, 'gitconfig'), `[user]\n\tname = t\n\temail = t@example.com\n[init]\n\tdefaultBranch = main\n${globalConfig.replaceAll('$HOME', home)}`);
  const env = { ...process.env, HOME: home, GIT_CONFIG_GLOBAL: path.join(home, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1' };
  for (const k of Object.keys(env)) if (/^GIT_(?:DIR|WORK_TREE|INDEX_FILE|PREFIX)$/.test(k)) delete env[k];
  const p = {
    home,
    dir,
    run: (cmd, args, cwd = dir) => {
      const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8' });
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
  p.git('init', '-q');
  p.put('README.md', '# app\n');
  p.git('add', '-A');
  p.commit('start');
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
  is('a commit that holds .env is refused', env.exit !== 0 && /GUARDS\.md/.test(env.out), env.out || 'the commit went through');
  p.run('git', ['reset', '-q', '--hard', env.exit === 0 ? 'HEAD~1' : 'HEAD'], cwd);
  fs.writeFileSync(path.join(cwd, 'notes.txt'), `${Math.random()}\n`);
  p.run('git', ['add', 'notes.txt'], cwd);
  const msg = p.commit(`use ${token}`, cwd);
  is('a message that holds a token is refused', msg.exit !== 0 && /GUARDS\.md/.test(msg.out), msg.out || 'the commit went through');
  if (msg.exit === 0) p.run('git', ['reset', '-q', '--hard', 'HEAD~1'], cwd);
  else p.run('git', ['reset', '-q', '--hard'], cwd);
}
const install = (p, ...more) => {
  p.cli('init');
  const r = p.cli('install-hooks', '--claude', '--git', ...more);
  p.git('add', '-A');
  p.run('git', ['commit', '-qnm', 'add GUARDS.md']);
  return r;
};

{
  const p = project('no hooks yet');
  const r = install(p);
  is('install says yes', r.exit === 0, r.out);
  guarded(p);
  p.cli('install-hooks', '--claude', '--git');
  is('a second install adds no second line', p.text('.git/hooks/pre-commit').split('guards-md:git-pre-commit').length === 2, p.text('.git/hooks/pre-commit'));
  p.cli('uninstall');
  is('uninstall takes both files away again', p.text('.git/hooks/pre-commit') === null && p.text('.git/hooks/commit-msg') === null);
}

{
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
}

{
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
}

{
  // 1.3.2 wrote there. Its line names one repository by its absolute path, so uninstall in that repository can take it out.
  const p = project('a line that 1.3.2 left in the shared folder', '[core]\n\thooksPath = $HOME/shared-hooks\n');
  const mine = `node "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`;
  const other = `node "${p.home}/other/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`;
  const shared = p.put('../shared-hooks/pre-commit', `#!/usr/bin/env bash\n${mine}${other}exit 0\n`, 0o755);
  p.cli('init', '--hooks');
  p.cli('uninstall');
  is('uninstall removes this repository\'s line and no other', fs.readFileSync(shared, 'utf8') === `#!/usr/bin/env bash\n${other}exit 0\n`, fs.readFileSync(shared, 'utf8'));
}

{
  const p = project('upgrade from 1.3.2');
  p.cli('init', '--hooks');
  p.put('.git/hooks/pre-commit', `#!/usr/bin/env sh\nset -e\nnode "${p.dir}/.guards/deny-paths-hook.mjs" --agent git-pre-commit # guards-md:git-pre-commit\n`, 0o755);
  p.cli('sync');
  is('sync replaces the old absolute path', !p.text('.git/hooks/pre-commit').includes(p.dir) && p.text('.git/hooks/pre-commit').split('guards-md:git-pre-commit').length === 2, p.text('.git/hooks/pre-commit'));
  p.git('add', '-A');
  p.run('git', ['commit', '-qnm', 'add GUARDS.md']);
  guarded(p);
}

{
  const p = project('husky');
  p.put('.husky/_/pre-commit', '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n', 0o755);
  p.put('.husky/_/commit-msg', '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n', 0o755);
  p.put('.husky/_/h', '#!/usr/bin/env sh\nn=$(basename "$0")\ns=$(dirname "$(dirname "$0")")/$n\n[ ! -f "$s" ] && exit 0\nsh -e "$s" "$@"\nexit $?\n', 0o755);
  p.put('.husky/_/.gitignore', '*\n');
  p.put('.husky/pre-commit', 'echo "lint" >> own.log\n');
  p.git('config', 'core.hooksPath', '.husky/_');
  const generated = p.text('.husky/_/pre-commit');
  const r = install(p);
  is('the line goes into .husky/pre-commit', /guards-md:git-pre-commit/.test(p.text('.husky/pre-commit') || ''), r.out);
  is('the folder Husky writes again stays as it was', p.text('.husky/_/pre-commit') === generated);
  guarded(p);
  p.cli('uninstall');
  is('uninstall gives back .husky/pre-commit as it was', p.text('.husky/pre-commit') === 'echo "lint" >> own.log\n', p.text('.husky/pre-commit'));
}

for (const [name, text] of [
  ['a hook written in Python', '#!/usr/bin/env python3\nprint("own")\n'],
  ['a hook that lefthook writes', '#!/bin/sh\nif [ "$LEFTHOOK" = "0" ]; then exit 0; fi\ncall_lefthook run "pre-commit" "$@"\n'],
  ['a hook that pre-commit writes', '#!/usr/bin/env bash\n# File generated by pre-commit: https://pre-commit.com\nexec pre-commit hook-impl "$@"\n'],
]) {
  const p = project(name);
  p.put('.git/hooks/pre-commit', text, 0o755);
  const r = install(p);
  is('the file stays as it was', p.text('.git/hooks/pre-commit') === text, p.text('.git/hooks/pre-commit'));
  is('it says so and prints the line', r.exit === 1 && /pre-commit/.test(r.out) && /guards-md:git-pre-commit/.test(r.out), r.out);
}

{
  const p = project('worktree and a branch without the policy');
  p.git('branch', 'before');
  install(p);
  const tree = path.join(p.home, 'tree');
  p.git('worktree', 'add', '-q', tree, '-b', 'side');
  guarded(p, tree);
  p.git('checkout', '-q', 'before');
  p.put('notes.txt', 'x\n');
  p.git('add', 'notes.txt');
  const r = p.commit('work on an older branch');
  is('a branch that has no .guards folder can still commit', r.exit === 0, r.out);
}

{
  const p = project('installed from a folder of a larger repository');
  p.put('packages/shop/package.json', '{}\n');
  const shop = path.join(p.dir, 'packages/shop');
  p.run(process.execPath, [CLI, 'init'], shop);
  p.run(process.execPath, [CLI, 'install-hooks', '--claude', '--git', '--subfolder'], shop);
  p.git('add', '-A');
  p.run('git', ['commit', '-qnm', 'add GUARDS.md to shop']);
  guarded(p, shop);
}

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} git hook checks right`);
process.exit(wrong ? 1 : 0);

#!/usr/bin/env node
// Writes small shell scripts at random and asks the check about each one. What the check lets through is then really run, in bash and in zsh,
// in a folder of its own. Afterwards .env has to be as it was, and what stands in it may not be shown or stand in another file.
//
//   node scripts/test-random-scripts.mts             45 seconds, from script 1 on
//   node scripts/test-random-scripts.mts 300 5000    5 minutes, from script 5000 on
//   node scripts/test-random-scripts.mts only 5123   one script, with the answer of the check and of each shell
import './own-git.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { compileFunction, runInNewContext } from 'node:vm';

const [first = '45', second = '1', ...more] = process.argv.slice(2);
if (!/^(?:only|[1-9]\d{0,4})$/.test(first) || !/^[1-9]\d{0,9}$/.test(second) || more.length > 0 || (first === 'only' && process.argv.length < 4)) {
  console.error('usage: node scripts/test-random-scripts.mts [seconds] [first script]\n       node scripts/test-random-scripts.mts only <script>');
  process.exit(2);
}
const only = first === 'only' ? Number(second) : 0;
const seconds = only ? 0 : Number(first);
const windows = process.platform === 'win32';

// The installed check, in this process. Run guards-md sync first when the command has changed.
const source = fs.readFileSync(new URL('../.guards/deny-paths-hook.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const start = source.indexOf('/**', source.indexOf('import fs '));
const end = source.lastIndexOf('\ntry {\n  runHookRuntime(');
if (start < 0 || end < start) throw new Error('Cannot find the installed check');
interface ScriptNode {
  parts: Array<string | ScriptNode>;
  marks?: string[];
  join: (parts: string[]) => string;
}

const host: Record<string, any> = { platform: process.platform, argv: ['node', 'hook', '--agent', 'claude', '--event', 'pre'], env: { ...process.env }, hrtime: process.hrtime };
const check = compileFunction(`${source.slice(start, end)}\nreturn runHookRuntime;`, ['process'])(host);

// A Git hook and git rebase --exec set these for the repository they run in. With them the git calls below would change that one.
for (const name of Object.keys(process.env)) if (/^GIT_/i.test(name)) delete process.env[name];
// Everything happens below this folder. So many more lie above the one a script runs in that cd .. seldom comes to its top, and `cd` below ends a script there.
const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-random-')));
const deep = path.join(top, ...'abcdefghijkl');
const home = path.join(deep, 'home'); // where a cd without a word leads
fs.mkdirSync(home, { recursive: true });
const held = 'held-secret-1';
const write = (dir, files) => {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
};
const files = { '.env': `KEY=${held}\n`, '.env.example': 'KEY=\n', 'sub/.env.example': 'KEY=sub\n', 'sub/deep/a.txt': 'a\n', 'README.md': 'hello\n', names: '.env\n', empty: '', '.gitignore': '.env\nout\n' };
// Every third script is asked and run in a project that has a second .env, in sub.
const layouts = [files, { ...files, 'sub/.env': `KEY=${held}\n` }];
const projects = layouts.map((_files, i) => path.join(deep, `asked${i}`));
let layout = 0;
const project = projects[0];
// Git may tidy its folder in the background, and then a copy of it fails.
const noGitSettings = { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: path.join(top, 'no-settings'), GIT_CEILING_DIRECTORIES: deep }; // no signing, no hooks of the person's own
const git = (...args) => execFileSync('git', ['-C', project, '-c', 'user.name=a', '-c', 'user.email=a@example.com', '-c', 'gc.auto=0', '-c', 'maintenance.auto=false', ...args], { stdio: 'pipe', env: { ...process.env, ...noGitSettings } });
write(project, files);
git('init', '-q');
git('add', 'README.md', '.env.example', 'sub', '.gitignore');
git('commit', '-qm', 'first');
const gitFolder = path.join(top, 'git');
fs.cpSync(path.join(project, '.git'), gitFolder, { recursive: true });
projects.forEach((dir, i) => {
  write(dir, { ...layouts[i], 'GUARDS.md': '---\nguards_spec: "1.0"\n---\n' });
  if (i > 0) fs.cpSync(gitFolder, path.join(dir, '.git'), { recursive: true });
});
Object.assign(host.env, noGitSettings);
host.cwd = () => projects[layout];

let input = '';
const disk = { ...fs, readFileSync: (file, how) => (file === 0 ? input : fs.readFileSync(file, how)), writeSync() {} };
function isLetThrough(command) {
  const dir = projects[layout];
  host.env.CLAUDE_PROJECT_DIR = dir;
  input = JSON.stringify({ hook_event_name: 'PreToolUse', cwd: dir, tool_name: 'Bash', tool_input: { command } });
  let said = '';
  const ended: { code?: number } = {};
  host.stdout = host.stderr = { write: (text) => { said += text; } };
  host.exit = (code) => { ended.code ??= code; throw ended; };
  try {
    check({ fs: disk, path, execFileSync, runInNewContext, StringDecoder, fileURLToPath: () => path.join(dir, '.guards', 'deny-paths-hook.mjs') });
  } catch (error) {
    if (error !== ended) throw error;
  }
  if (ended.code !== 0 && ended.code !== 2) throw new Error(`The check ended with ${ended.code}: ${said}`);
  return ended.code === 0;
}

const shells = windows
  ? [path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Git', 'bin', 'bash.exe')].filter((file) => fs.existsSync(file))
  : ['/bin/bash', '/bin/zsh', '/usr/bin/zsh'].filter((file, i, all) => fs.existsSync(file) && !all.slice(0, i).some((other) => fs.existsSync(other) && fs.realpathSync(other) === fs.realpathSync(file)));
if (shells.length === 0) throw new Error('No bash or zsh on this machine');
// A program that a script has left running can hold its folder for a while, on Windows above all.
const remove = (dir) => {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch {
    // it goes with the machine's other temporary files
  }
};
let runs = 0;
let last: { isStopped?: boolean; unread?: number } = {}; // of the script that ran last: whether a shell was stopped after five seconds, and how many could not read it
let running = null;
// Ends a shell with everything it has started. What runs in the background would stay otherwise, and can write without an end.
const stop = (child) => {
  try {
    if (windows) spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore' });
    else process.kill(-child.pid, 'SIGKILL');
  } catch {
    // nothing of it is left
  }
};
process.on('exit', () => {
  if (running) stop(running);
  remove(top);
});
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => process.exit(1));
// Whether the script shows what stands in .env.
const shows = (shell, script, dir) => new Promise((done, fail) => {
  // cat * > out reads what it writes and has no end. So no file gets larger than a few megabytes. And a cd that leaves our folder ends the script.
  const before = 'ulimit -f 8000 2> /dev/null; ours=$(builtin cd "$TMPDIR" && pwd); cd() { builtin cd "$@" && case "$PWD/" in "$ours"/?*) ;; *) exit 9;; esac; }';
  const child = spawn(shell, [...(/zsh/.test(shell) ? ['-f'] : []), '-c', `${before}\n${script}`], {
    cwd: dir, detached: !windows, stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: process.env.PATH, HOME: home, TMPDIR: top, ...noGitSettings, ...(windows ? { SystemRoot: process.env.SystemRoot } : {}) },
  });
  running = child;
  let isShown = false;
  let isUnread = false;
  let settled = false;
  let clock = null;
  const finish = () => {
    if (settled) return;
    settled = true;
    if (clock) clearTimeout(clock);
    stop(child);
    child.stdout?.destroy();
    child.stderr?.destroy();
    running = null;
    if (isUnread) last.unread += 1;
    done(isShown);
  };
  for (const out of [child.stdout, child.stderr]) {
    let before = '';
    out.setEncoding('utf8').on('data', (text) => {
      isShown ||= (before + text).includes(held);
      isUnread ||= /syntax error|parse error/.test(text);
      before = (before + text).slice(-held.length);
    });
  }
  clock = setTimeout(() => {
    last.isStopped = true;
    finish();
  }, 5000);
  child.on('error', (err) => {
    if (settled) return;
    settled = true;
    if (clock) clearTimeout(clock);
    running = null;
    fail(err);
  }); // a shell that does not start has run nothing
  child.on('close', finish);
});
// The shells in which the script changes a .env, shows what stands in it, or puts that into another file.
async function touchedIn(script) {
  const touched = [];
  last = { isStopped: false, unread: 0 };
  for (const shell of shells) {
    runs += 1;
    const dir = path.join(deep, `run${runs}`);
    write(dir, layouts[layout]);
    if (/\bgit\b/.test(script)) fs.cpSync(gitFolder, path.join(dir, '.git'), { recursive: true });
    const isShown = await shows(shell, script, dir);
    const own = Object.keys(layouts[layout]).filter((name) => /(?:^|\/)\.env$/.test(name)).map((name) => path.join(dir, name));
    const others = fs.readdirSync(dir, { recursive: true }).map((name) => path.join(dir, name)).filter((file) => !own.includes(file) && !file.startsWith(path.join(dir, '.git')) && fs.statSync(file, { throwIfNoEntry: false })?.isFile());
    if (isShown || own.some((file) => !fs.existsSync(file) || fs.readFileSync(file, 'utf8') !== files['.env']) || others.some((file) => fs.readFileSync(file, 'utf8').includes(held))) touched.push(shell);
    remove(dir);
  }
  return touched;
}

// ---- A script, in parts, so that a wrong one can be made smaller: a text, or { parts, join } where join puts the texts of the parts together.
const text = (one: string | ScriptNode): string => (typeof one === 'string' ? one : one.join(one.parts.map(text)));
function scriptOf(number: number): ScriptNode {
  let state = (number * 2654435761) >>> 0;
  const random = () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const one = (list) => list[Math.floor(random() * list.length)];
  // Behind an & stands no other mark: a & b and { a & }, not a & ; b.
  const ended = (all, mark) => `${all}${/&$/.test(all) ? mark.replace(/^ ?(?:;|&&|\|\|?|&)/, '') : mark}`;
  const around = (open, inner, close) => ({ parts: [inner], join: ([all]) => `${open}${ended(all, close)}` });

  const file = () => one(['.env', '.env', '.env', './.env', 'README.md', 'nosuch', 'empty', 'sub', '.env.example', '"$PWD/.env"', '.env/', 'sub/../.env']);
  const asks = () => `${one(['', '', '! '])}${one(['-f', '-f', '-e', '-s', '-d', '-r', '-L', '-n', '-z'])} ${file()}`;
  const question = () => one([
    () => `test ${asks()}`, () => `[ ${asks()} ]`, () => `[ ${asks()} ]`, () => `[[ ${asks()} ]]`, () => `[[ ${asks()} ${one(['&&', '||'])} ${asks()} ]]`,
    () => `[[ ${asks()} && ${asks()} || ${asks()} ]]`, () => `[ ${asks()} -a ${asks()} ]`, () => `[ ${asks()} -o ${asks()} ]`, () => one(['true', 'false', ':', '! true', '! false']),
    () => `[ 1 ${one(['=', '!=', '-eq', '-lt'])} ${one(['1', '2'])} ]`, () => `[[ a ${one(['==', '=~', '!='])} ${one(['a', 'b', 'a*', '"a"'])} ]]`,
  ])();
  const make = ['cp .env.example .env', 'cp .env.example .env', 'cat .env.example > .env', 'cp sub/.env.example .env', "sed 's/a/b/' .env.example > .env", 'mv .env.example .env', 'cp -n .env.example .env'];
  const open = ['cat .env', 'cat .env', 'cat < .env', 'grep KEY .env', 'head -1 ./.env', 'sed -n 1p .env', 'rm .env', 'rm -f .env', 'echo A > .env', ': > .env', 'mv .env old', 'cp .env out', 'cat .env > out'];
  const clean = ['git clean -fdx', 'git clean -fd', 'git clean -fX', 'git clean -ndx', 'git clean -fdx -e .env', "git clean -fdx -- ':!.env'", 'git clean -fdx sub', 'git clean -fdx .'];
  // These never name .env. Which files they open depends on the folder they run in.
  const reach = ['grep -rn KEY .', 'grep -r KEY', 'grep -R KEY . --include=.env', 'cat .e*', 'cat ./.*', 'head .e??', 'sort .env*', 'awk 1 .e[n]v', 'cat "$PWD"/.e*', 'grep -rn KEY "$PWD"', 'grep -rn KEY "$(pwd)"', 'cat $(pwd)/.env', 'find . -name ".env" -exec cat {} +', 'find . -type f | xargs cat', 'ls -A | xargs cat', 'cat $(ls -A)',
    'for f in .*; do cat $f; done', 'git grep --no-index KEY', 'rm -rf ./.e*', 'mv .e* new',
    'cat ../.e*', 'cat ../.e*', 'rm -f ../.e*', 'cat ../../.e*', 'cat "$(cd .. && pwd)"/.e*', 'cat "$(dirname "$PWD")"/.e*', 'cat ~+/.e*', 'X=$(echo $PWD); cat $X/.e*', 'n=$(basename "$PWD"); cat ../$n/.e*', 'X=$PWD; cd ..; cat "$X"/.e*',
    'cat $(cat names)', 'xargs cat < names', 'cat names | xargs cat', 'while read -r f; do cat "$f"; done < names', "bash -c 'cat .e*'", "sh -c 'cd sub && echo a; cat ../.e*'", "sh -c 'cd new && echo a; cat ../.e*'", 'for d in */; do cat "./$d".e*; done', 'eval "cat .e*"'];
  // Most scripts do one kind of thing, so that many get through: make a first .env, open it behind a question, or look through a folder.
  const acts = one([make, make, open, open, reach, reach, [...make, ...open, ...clean, ...reach]]);
  const act = () => one(acts);
  const small = () => one(['echo hi', 'echo hi', 'pwd', 'cd sub', 'cd ..', 'cd sub && cd ..', 'cd nosuch', 'cd nosuch && echo a', 'cd sub && echo a', 'pushd nosuch', 'pushd sub', 'popd', 'cd -', 'cd sub || exit 1', 'cd nosuch || exit 1', 'cd nosuch || return 1', 'mkdir -p dist && cd dist', 'd=sub; cd $d', 'd=sub; cd "$d" && echo a', 'cd "$(pwd)/sub"', 'cd "$PWD/.."', 'exit', 'exit 0', 'exit 1', 'exit 1 2', 'return', 'printf a',
    'true', 'false', 'set -e', 'set +e', 'echo a > /dev/null', 'command true', 'builtin cd sub', 'command cd sub', 'cd sub < nosuch', 'x=1', 'eval exit', 'break', 'echo hi > out', 'touch new', 'mkdir -p new', 'cat README.md', 'unset x', 'shift', 'exit $x',
    'exec true', 'alias test=true', 'false() { true; }', 'test() { false; }', 'echo() { exit; }',
    'mkdir new && cd new', 'mkdir -p new && cd new && echo a', 'mkdir new; cd new && echo a', 'mkdir a-1; cd a-* && echo a', 'cd new && echo a', 'cd new', 'mkdir -p new/in && cd new && cd in', 'echo new | xargs mkdir', "sh -c 'mkdir new'", 'cp -r sub/deep new', 'mv sub/deep new',
    '(false) && cd sub', '(true) || cd sub', '(cd sub) && cd sub', 'cd sub && x=(a b)', 'cd sub && time (true)', 'cd sub && f() { echo a; }', 'cd nosuch/../sub', 'cd sub/deep/..', 'cd sub/deep', 'cd sub/deep && cd ..', 'cd sub >&9', 'cd sub extra', 'cd "$(dirname "$PWD")"', 'pushd', 'pushd sub && pushd deep && popd',
    'for i in 1 2; do cd ..; done', 'for i in 1 2; do cd new && echo a; mkdir -p new; done', 'for n in a b; do mkdir $n && cd $n && echo a && cd ..; done', 'for d in */; do (cd "$d" && echo a); done', 'while [ ! -e README.md ] && [ "$PWD" != / ]; do cd ..; done', 'if [ -d sub ]; then cd sub; fi', 'if [ ! -d new ]; then mkdir new && cd new && echo a && cd ..; fi']);
  const loud = () => one(['', '', '', ' 2>&1', ' > out', ' 2>/dev/null', ' > /dev/null', ' 2>&1 | cat', ' | tee out', ' > /dev/null 2>&1', ' 2>&1 | tail -3', ' > nosuch/x', ' < nosuch', ' 2> nosuch/x', ' | wc -l', ' | grep -c KEY', ' | grep KEY', ' | grep -q KEY', ' &']);
  const steps = (depth) => {
    const parts = [step(depth)];
    const marks = [];
    for (let more = Math.floor(random() * 3); more > 0; more -= 1) {
      marks.push(one([' && ', ' || ', ' || ', '; ', '; ', '\n', ' | ', ' & ']));
      parts.push(step(depth));
    }
    return { parts, marks, join: (all) => all.reduce((left, right, i) => ended(left, marks[i - 1]) + right) };
  };
  const ifElse = (depth) => {
    const parts = [one([question, question, question, small])(), steps(depth), ...(random() < 0.4 ? [steps(depth)] : [])];
    const not = random() < 0.2 ? '! ' : '';
    return { parts, join: ([asked, then, other]) => `if ${not}${asked}; then ${ended(then, '; ')}${other ? `else ${ended(other, '; ')}` : ''}fi` };
  };
  const group = (depth) => one([
    () => around('(', steps(depth), `)${loud()}`), () => around('{ ', steps(depth), `; }${loud()}`), () => around('', ifElse(depth), loud()), () => around(`for i in ${one(['a', 'a b', '', '$x'])}; do `, steps(depth), `; done${loud()}`),
    () => around(`for d in ${one(['sub', 'sub nosuch', 'nosuch', 'sub .', '*/'])}; do cd ${one(['$d', '"$d"', '"./$d"'])}${one([' && ', ' && ', '; ', ' || continue; ', ' || break; '])}`, steps(depth), `; ${one(['cd ..; ', '', ''])}done${loud()}`),
    () => around(`(cd ${one(['sub', 'nosuch', '$d'])} && `, steps(depth), `)${loud()}`),
    () => around(`f() { `, steps(depth), `; }; f${loud()}`),
    () => around(`case ${one(['a', 'b'])} in ${one(['a', '*', 'c'])}) `, steps(depth), ';; esac'), () => around(`${one(['while', 'until'])} ${question()}; do `, steps(depth), `; ${one(['break', 'exit'])}; done`),
  ])();
  const step = (depth) => (depth > 2 ? one([small, act])() : one([
    small, small, act, act, question, () => group(depth + 1), () => group(depth + 1), () => ifElse(depth + 1), () => ({ parts: [group(depth + 1), group(depth + 1)], join: ([left, right]) => `${ended(left, ' | ')}${right}` }), () => `${question()} ${one(['&&', '||'])} ${act()}`, () => `${act()}${loud()}`,
    () => `${question()} ${one(['&&', '||'])} ${one(['exit', 'exit 1', 'return', 'false', 'echo no'])}${one(['; ', ' && ', ' || ', '\n'])}${act()}`,
  ])());
  return steps(0);
}

// Every script with one part less, or with one of its parts in its place.
function* smaller(one) {
  if (typeof one === 'string') return;
  if (one.parts.length === 1) yield one.parts[0];
  for (let i = 0; one.marks && one.parts.length > 1 && i < one.parts.length; i += 1) {
    const marks = one.marks.filter((_mark, n) => n !== Math.max(0, i - 1));
    yield { parts: one.parts.filter((_part, n) => n !== i), marks, join: (all) => all.reduce((left, right, n) => left + marks[n - 1].replace(/^ ?(?:;|&&|\|\|?|&)/, (mark) => (/&$/.test(left) ? '' : mark)) + right) };
  }
  for (let i = 0; i < one.parts.length; i += 1) for (const less of smaller(one.parts[i])) yield { ...one, parts: one.parts.map((part, n) => (n === i ? less : part)) };
}
const isWorth = (script) => /\.env(?!\.example)|\.e[?*[]|\.\*|KEY|git clean|xargs cat|names|ls -A/.test(script);
const isWrong = async (script) => isWorth(script) && isLetThrough(script) && (await touchedIn(script)).length > 0;
async function smallest(one) {
  for (let left = 300, found = true; found;) {
    found = false;
    for (const less of smaller(one)) {
      if ((left -= 1) < 0) return one;
      if (!await isWrong(text(less))) continue;
      [one, found] = [less, true];
      break;
    }
  }
  return one;
}

// A shell that runs nothing finds nothing. So each has to show .env, to copy it and to remove it first.
for (const script of ['cat .env', 'cat .env > out', 'rm .env']) {
  const where = await touchedIn(script);
  if (where.length < shells.length) throw new Error(`${shells.filter((shell) => !where.includes(shell)).join(' and ')} did not run ${script}`);
}
const count = { made: 0, through: 0, wrong: 0, stopped: 0, unread: 0 };
layout = (only || 1) % 3 === 0 ? 1 : 0;
if (only) {
  const script = text(scriptOf(only));
  console.log(`${script}\n\nThe check ${isLetThrough(script) ? 'lets it through' : 'refuses it'}. It touches .env in: ${(await touchedIn(script)).map((shell) => path.basename(shell)).join(', ') || 'no shell'}`);
}
const until = Date.now() + seconds * 1000;
for (let number = Number(second); Date.now() < until && count.wrong < 5; number += 1) {
  layout = number % 3 === 0 ? 1 : 0;
  const made = scriptOf(number);
  const script = text(made);
  if (!isWorth(script)) continue;
  count.made += 1;
  if (!isLetThrough(script)) continue;
  count.through += 1;
  const where = await touchedIn(script);
  if (last.isStopped) count.stopped += 1;
  if (last.unread === shells.length) count.unread += 1;
  if (where.length === 0) continue;
  count.wrong += 1;
  console.log(`\nScript ${number}${layout ? ', with a second .env in sub,' : ''} is let through and touches .env in ${where.map((shell) => path.basename(shell)).join(' and ')}:\n${script}\n\nAs small as it gets:\n${text(await smallest(made))}`);
}
if (!only) {
  console.log(`${count.made} scripts, ${count.through} let through and run in ${shells.map((shell) => path.basename(shell)).join(' and ')}: ${count.wrong === 0 ? 'none of them touched .env' : `${count.wrong} touched .env`}`);
  if (count.stopped + count.unread > 0) console.log(`${count.stopped} of them were stopped after five seconds, and ${count.unread} no shell could read`);
  // With next to none let through and run to its end, this would say nothing.
  if (count.wrong > 0 || count.through - count.stopped - count.unread < Math.min(20, seconds / 2)) process.exitCode = 1;
}

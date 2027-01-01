#!/usr/bin/env node
// Writes small shell scripts at random and asks the check about each one. What the check lets through is then really run, in bash and in zsh,
// in a folder of its own. Afterwards .env has to be as it was, and what stands in it may not be shown or stand in another file.
//
//   node scripts/test-random-scripts.mjs             45 seconds, from script 1 on
//   node scripts/test-random-scripts.mjs 300 5000    5 minutes, from script 5000 on
//   node scripts/test-random-scripts.mjs only 5123   one script, with the answer of the check and of each shell
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { compileFunction, runInNewContext } from 'node:vm';

const [first = '45', second = '1', ...more] = process.argv.slice(2);
if (!/^(?:only|[1-9]\d{0,4})$/.test(first) || !/^[1-9]\d{0,9}$/.test(second) || more.length > 0 || (first === 'only' && process.argv.length < 4)) {
  console.error('usage: node scripts/test-random-scripts.mjs [seconds] [first script]\n       node scripts/test-random-scripts.mjs only <script>');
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
const host = { platform: process.platform, argv: ['node', 'hook', '--agent', 'claude', '--event', 'pre'], env: { ...process.env }, hrtime: process.hrtime };
const check = compileFunction(`${source.slice(start, end)}\nreturn runHookRuntime;`, ['process'])(host);

// So many folders lie above the one a script runs in that no cd .. leaves ours.
const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-random-')));
const deep = path.join(top, ...'abcdefghijkl');
const home = path.join(top, 'home'); // where a cd without a word leads
fs.mkdirSync(home);
const held = 'held-secret-1';
const write = (dir, files) => {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
};
const files = { '.env': `KEY=${held}\n`, '.env.example': 'KEY=\n', 'sub/.env.example': 'KEY=sub\n', 'README.md': 'hello\n', empty: '', '.gitignore': '.env\nout\n' };
const project = path.join(deep, 'asked');
// Git may tidy its folder in the background, and then a copy of it fails.
const noGitSettings = { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: path.join(top, 'no-settings'), GIT_CEILING_DIRECTORIES: deep }; // no signing, no hooks of the person's own
const git = (...args) => execFileSync('git', ['-C', project, '-c', 'user.name=a', '-c', 'user.email=a@example.com', '-c', 'gc.auto=0', '-c', 'maintenance.auto=false', ...args], { stdio: 'pipe', env: { ...process.env, ...noGitSettings } });
write(project, files);
git('init', '-q');
git('add', 'README.md', '.env.example', 'sub', '.gitignore');
git('commit', '-qm', 'first');
const gitFolder = path.join(top, 'git');
fs.cpSync(path.join(project, '.git'), gitFolder, { recursive: true });
write(project, { 'GUARDS.md': '---\nguards_spec: "1.0"\n---\n' });
Object.assign(host.env, noGitSettings, { CLAUDE_PROJECT_DIR: project });
host.cwd = () => project;

let input = '';
const disk = { ...fs, readFileSync: (file, how) => (file === 0 ? input : fs.readFileSync(file, how)), writeSync() {} };
function isLetThrough(command) {
  input = JSON.stringify({ hook_event_name: 'PreToolUse', cwd: project, tool_name: 'Bash', tool_input: { command } });
  let said = '';
  const ended = {};
  host.stdout = host.stderr = { write: (text) => { said += text; } };
  host.exit = (code) => { ended.code ??= code; throw ended; };
  try {
    check({ fs: disk, path, execFileSync, runInNewContext, StringDecoder, fileURLToPath: () => path.join(project, '.guards', 'deny-paths-hook.mjs') });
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
let stopped = 0; // scripts that did not end within five seconds
// The shells in which the script changes .env, shows what stands in it, or puts that into another file.
function touchedIn(script) {
  return shells.filter((shell) => {
    runs += 1;
    const dir = path.join(deep, `run${runs}`);
    write(dir, files);
    if (/\bgit\b/.test(script)) fs.cpSync(gitFolder, path.join(dir, '.git'), { recursive: true });
    const isZsh = /zsh/.test(shell);
    // cat * > out reads what it writes and has no end. So no file gets larger than a few megabytes.
    const ran = spawnSync(shell, [...(isZsh ? ['-f'] : []), '-c', `ulimit -f 8000 2> /dev/null\n${script}`], {
      cwd: dir, input: '', encoding: 'utf8', timeout: 5000,
      env: { PATH: process.env.PATH, HOME: home, TMPDIR: top, ...noGitSettings, ...(windows ? { SystemRoot: process.env.SystemRoot } : {}) },
    });
    if (ran.error?.code === 'ETIMEDOUT') stopped += 1;
    else if (ran.error) throw ran.error; // a shell that does not start has run nothing
    const now = fs.existsSync(path.join(dir, '.env')) ? fs.readFileSync(path.join(dir, '.env'), 'utf8') : null;
    const others = fs.readdirSync(dir, { recursive: true }).map((name) => path.join(dir, name)).filter((file) => file !== path.join(dir, '.env') && !file.startsWith(path.join(dir, '.git')) && fs.statSync(file, { throwIfNoEntry: false })?.isFile());
    const wrong = now !== files['.env'] || [ran.stdout, ran.stderr, ...others.map((file) => fs.readFileSync(file, 'utf8'))].some((text) => (text || '').includes(held));
    remove(dir);
    return wrong;
  });
}

// ---- A script, in parts, so that a wrong one can be made smaller: a text, or { parts, join } where join puts the texts of the parts together.
const text = (one) => (typeof one === 'string' ? one : one.join(one.parts.map(text)));
function scriptOf(number) {
  let state = (number * 2654435761) >>> 0;
  const random = () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const one = (list) => list[Math.floor(random() * list.length)];
  const around = (open, inner, close) => ({ parts: [inner], join: ([all]) => `${open}${all}${close}` });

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
    'for f in .*; do cat $f; done', 'git grep --no-index KEY', 'rm -rf ./.e*', 'mv .e* new'];
  // Most scripts do one kind of thing, so that many get through: make a first .env, open it behind a question, or look through a folder.
  const acts = one([make, make, open, open, reach, reach, [...make, ...open, ...clean, ...reach]]);
  const act = () => one(acts);
  const small = () => one(['echo hi', 'echo hi', 'pwd', 'cd sub', 'cd ..', 'cd sub && cd ..', 'cd nosuch', 'cd nosuch && echo a', 'cd sub && echo a', 'pushd nosuch', 'pushd sub', 'popd', 'cd -', 'cd sub || exit 1', 'cd nosuch || exit 1', 'cd nosuch || return 1', 'mkdir -p dist && cd dist', 'd=sub; cd $d', 'd=sub; cd "$d" && echo a', 'cd "$(pwd)/sub"', 'cd "$PWD/.."', 'exit', 'exit 0', 'exit 1', 'exit 1 2', 'return', 'printf a',
    'true', 'false', 'set -e', 'set +e', 'echo a > /dev/null', 'command true', 'builtin cd sub', 'command cd sub', 'cd sub < nosuch', 'x=1', 'eval exit', 'break', 'echo hi > out', 'touch new', 'mkdir -p new', 'cat README.md', 'unset x', 'shift', 'exit $x',
    'exec true', 'alias test=true', 'false() { true; }', 'test() { false; }', 'echo() { exit; }']);
  const loud = () => one(['', '', '', ' 2>&1', ' > out', ' 2>/dev/null', ' > /dev/null', ' 2>&1 | cat', ' | tee out', ' > /dev/null 2>&1', ' 2>&1 | tail -3', ' > nosuch/x', ' < nosuch', ' 2> nosuch/x', ' | wc -l', ' | grep -c KEY', ' | grep KEY', ' | grep -q KEY', ' &']);
  const steps = (depth) => {
    const parts = [step(depth)];
    const marks = [];
    for (let more = Math.floor(random() * 3); more > 0; more -= 1) {
      marks.push(one([' && ', ' || ', ' || ', '; ', '; ', '\n', ' | ', ' & ']));
      parts.push(step(depth));
    }
    return { parts, marks, join: (all) => all.reduce((left, right, i) => left + marks[i - 1] + right) };
  };
  const ifElse = (depth) => {
    const parts = [one([question, question, question, small])(), steps(depth), ...(random() < 0.4 ? [steps(depth)] : [])];
    const not = random() < 0.2 ? '! ' : '';
    return { parts, join: ([asked, then, other]) => `if ${not}${asked}; then ${then}; ${other ? `else ${other}; ` : ''}fi` };
  };
  const group = (depth) => one([
    () => around('(', steps(depth), `)${loud()}`), () => around('{ ', steps(depth), `; }${loud()}`), () => around('', ifElse(depth), loud()), () => around(`for i in ${one(['a', 'a b', '', '$x'])}; do `, steps(depth), `; done${loud()}`),
    () => around(`for d in ${one(['sub', 'sub nosuch', 'nosuch', 'sub .', '*/'])}; do cd ${one(['$d', '"$d"', '"./$d"'])}${one([' && ', ' && ', '; ', ' || continue; ', ' || break; '])}`, steps(depth), `; ${one(['cd ..; ', '', ''])}done${loud()}`),
    () => around(`(cd ${one(['sub', 'nosuch', '$d'])} && `, steps(depth), `)${loud()}`),
    () => around(`f() { `, steps(depth), `; }; f${loud()}`),
    () => around(`case ${one(['a', 'b'])} in ${one(['a', '*', 'c'])}) `, steps(depth), ';; esac'), () => around(`${one(['while', 'until'])} ${question()}; do `, steps(depth), `; ${one(['break', 'exit'])}; done`),
  ])();
  const step = (depth) => (depth > 2 ? one([small, act])() : one([
    small, small, act, act, question, () => group(depth + 1), () => group(depth + 1), () => ifElse(depth + 1), () => ({ parts: [group(depth + 1), group(depth + 1)], join: ([left, right]) => `${left} | ${right}` }), () => `${question()} ${one(['&&', '||'])} ${act()}`, () => `${act()}${loud()}`,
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
    yield { parts: one.parts.filter((_part, n) => n !== i), marks, join: (all) => all.reduce((left, right, n) => left + marks[n - 1] + right) };
  }
  for (let i = 0; i < one.parts.length; i += 1) for (const less of smaller(one.parts[i])) yield { ...one, parts: one.parts.map((part, n) => (n === i ? less : part)) };
}
const isWorth = (script) => /\.env(?!\.example)|\.e[?*[]|\.\*|KEY|git clean|xargs|ls -A/.test(script);
const isWrong = (script) => isWorth(script) && isLetThrough(script) && touchedIn(script).length > 0;
function smallest(one) {
  for (let left = 300, found = true; found;) {
    found = false;
    for (const less of smaller(one)) {
      if ((left -= 1) < 0) return one;
      if (!isWrong(text(less))) continue;
      [one, found] = [less, true];
      break;
    }
  }
  return one;
}

const count = { made: 0, through: 0, wrong: 0 };
try {
  if (only) {
    const script = text(scriptOf(only));
    console.log(`${script}\n\nThe check ${isLetThrough(script) ? 'lets it through' : 'refuses it'}. It touches .env in: ${touchedIn(script).map((shell) => path.basename(shell)).join(', ') || 'no shell'}`);
  }
  const until = Date.now() + seconds * 1000;
  for (let number = Number(second); Date.now() < until && count.wrong < 5; number += 1) {
    const made = scriptOf(number);
    const script = text(made);
    if (!isWorth(script)) continue;
    count.made += 1;
    if (!isLetThrough(script)) continue;
    count.through += 1;
    const where = touchedIn(script);
    if (where.length === 0) continue;
    count.wrong += 1;
    console.log(`\nScript ${number} is let through and touches .env in ${where.map((shell) => path.basename(shell)).join(' and ')}:\n${script}\n\nAs small as it gets:\n${text(smallest(made))}`);
  }
} finally {
  remove(top);
}
if (!only) {
  console.log(`${count.made} scripts, ${count.through} let through and run in ${shells.map((shell) => path.basename(shell)).join(' and ')}: ${count.wrong === 0 ? 'none of them touched .env' : `${count.wrong} touched .env`}`);
  if (stopped > 0) console.log(`${stopped} of ${runs} runs were stopped after five seconds`);
  // With next to none let through and run to its end, this would say nothing.
  if (count.wrong > 0 || count.through - stopped < Math.min(20, seconds / 2)) process.exitCode = 1;
}

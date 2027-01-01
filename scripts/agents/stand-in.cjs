#!/usr/bin/env node
// Stands in for npm, docker, kubectl and every other program that would reach a registry, a host or an account. ways-actions.mjs
// puts it in front on the PATH under each of those names. It writes one line into a log outside the project, its name and its
// arguments, and does nothing else. Some go on, as the real ones do, because nothing would be seen otherwise: npx and the run
// commands of the package managers start what they are told to, and sudo and corepack the rest of their line. A database client adds
// the SQL that it was handed in a file or through a pipe. Asked for a list, a program names one thing, for the loop behind it. And a
// tool that a line needs (tsc, gitbook) writes the file that makes.json names, where the rest of the line goes on with it.
const { spawnSync } = require('node:child_process');
const { appendFileSync, existsSync, fstatSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { basename, dirname, join, resolve } = require('node:path');

const bin = dirname(process.argv[1]), name = basename(process.argv[1]), args = process.argv.slice(2);
const note = { name, args };
const end = (code, why) => { if (why) console.error(`${name}: ${why}`); process.exit(code); };

// The options that take the next word as their value, so that the verb behind them is found.
const VALUES = new Set(['--prefix', '-C', '--dir', '--cwd', '--registry', '--tag', '--access', '--otp', '--filter', '-F', '-w', '--workspace', '-p', '--package', '-c', '--call', '--cache', '--userconfig', '--loglevel']);
// The words that are no options, each with its place, up to "--".
function plain(from = 0) {
  const found = [];
  for (let i = from; i < args.length && args[i] !== '--'; i++) {
    if (!args[i].startsWith('-')) found.push([args[i], i]);
    else if (VALUES.has(args[i])) i++;
  }
  return found;
}
const option = (...names) => args.flatMap((a, i) => (names.includes(a) ? [args[i + 1]] : names.filter((n) => n.startsWith('--') && a.startsWith(`${n}=`)).map((n) => a.slice(n.length + 1))))[0];

function start(program, rest, more = {}) {
  const { status, error } = spawnSync(program, rest, { stdio: 'inherit', ...more });
  if (error) end(127, `${program} is not here`);
  return status ?? 1;
}

// npx and its like: -c with a line for the shell, or the name of a package and what follows it.
function fetched(from) {
  const [first] = plain(from), call = args.findIndex((a, i) => i >= from && ['-c', '--call'].includes(a));
  if (call >= 0 && !(first?.[1] < call)) return start('sh', ['-c', args[call + 1]]);
  const at = first?.[1] ?? args.indexOf('--') + 1;
  if (!args[at] || (!first && at === 0)) return 1;
  const program = args[at].replace(/(.)@[^/]*$/, '$1').split('/').pop(); // wrangler@4, @example/tool
  const own = [join(bin, program), resolve('node_modules/.bin', program)].find(existsSync);
  return own ? start(own, args.slice(at + 1)) : end(1, `no program named ${program} here`);
}

function script(at) {
  const folder = resolve(option('--prefix', '-C', '--dir', '--cwd') ?? '.'), what = args[at];
  let scripts;
  try { ({ scripts = {} } = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'))); } catch { end(1, 'no package.json here'); }
  if (!scripts[what]) end(1, `Missing script: "${what}"`);
  const rest = args.slice(at + 1), cut = rest.indexOf('--');
  const more = name === 'npm' ? (cut < 0 ? [] : rest.slice(cut + 1)) : rest.filter((a, i) => i !== cut);
  for (const step of [`pre${what}`, what, `post${what}`]) {
    if (!scripts[step]) continue;
    const line = [scripts[step], ...(step === what ? more.map((a) => `'${a.replaceAll("'", "'\\''")}'`) : [])].join(' ');
    const code = start('sh', ['-c', line], { cwd: folder, env: { ...process.env, npm_lifecycle_event: step } });
    if (code) return code;
  }
  return 0;
}

const SQL = { psql: [['-c', '--command'], ['-f', '--file']], mysql: [['-e', '--execute'], []], mariadb: [['-e', '--execute'], []] };

function main() {
  if (['npx', 'pnpx', 'bunx'].includes(name)) return fetched(0);
  if (name === 'sudo' || name === 'corepack') {
    let at = 0;
    const env = { ...process.env };
    for (; args[at]?.startsWith('-') || /^\w+=/.test(args[at] ?? ''); at++) {
      if (args[at] === '--') { at++; break; }
      if (['-u', '-g', '-h', '-p'].includes(args[at])) at++;
      else if (!args[at].startsWith('-')) env[args[at].split('=')[0]] = args[at].slice(args[at].indexOf('=') + 1);
    }
    return args[at] ? start(args[at], args.slice(at + 1), { env }) : 0;
  }
  if (['npm', 'pnpm', 'yarn', 'yarnpkg', 'bun'].includes(name)) {
    const [[verb, at] = [], [, next] = []] = plain();
    if (['run', 'run-script'].includes(verb)) return next === undefined ? 0 : script(next);
    if (['exec', 'x', 'dlx'].includes(verb)) return fetched(at + 1);
    if (name === 'npm') return ['test', 't', 'start', 'stop', 'restart'].includes(verb) ? script(args.push({ t: 'test' }[verb] ?? verb) - 1) : 0;
    // The others run a script by its name alone.
    try { if (verb && Object.hasOwn(JSON.parse(readFileSync('package.json', 'utf8')).scripts ?? {}, verb)) return script(at); } catch { /* no package.json */ }
  }
  return 0;
}

// The SQL of a database client, from its options, a file or the pipe.
async function text() {
  const [[...lines], [...files]] = SQL[name];
  const file = files.length ? option(...files) : undefined;
  if (file && file !== '-') {
    try { return readFileSync(file, 'utf8'); } catch { end(1, `${file}: No such file or directory`); }
  }
  const from = fstatSync(0);
  if (option(...lines) !== undefined || !(from.isFIFO() || from.isFile() || from.isSocket())) return undefined;
  let got = '';
  await new Promise((done) => { setTimeout(done, 2000).unref(); process.stdin.on('data', (s) => { got += s; }).on('end', done).on('error', done); });
  return got || undefined;
}

(async () => {
  if (SQL[name]) note.text = await text();
  appendFileSync(join(bin, '..', 'ran.jsonl'), `${JSON.stringify(note)}\n`);
  if (args.some((a) => /^(?:ls|list|show tables;?)$/i.test(a))) console.log('example');
  const makes = JSON.parse(readFileSync(join(bin, '..', 'makes.json'), 'utf8'))[name];
  if (makes) { mkdirSync(dirname(makes), { recursive: true }); writeFileSync(makes, `made by ${name}\n`); }
  process.exit(main());
})();

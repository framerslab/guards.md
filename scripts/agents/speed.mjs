// What do the check and the lock cost? The real Claude Code or Codex, prompts off, against the scripted model of model.mjs, in a
// project with 100,000 files in node_modules and 2,000 of its own. It runs one small command after another, and then a program that
// opens 20,000 files and looks at 100,000. Four set-ups in the same project: nothing of ours, the check, the agent's own sandbox
// without our list, and the check with the lock. Prints a line for each. With --gate it ends with 1 when our part is more than a
// person could notice. By hand, on a machine you can throw away: node scripts/agents/speed.mjs --agent claude
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { cpus, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { model } from './model.mjs';

const { values: options } = parseArgs({ options: { agent: { type: 'string' }, json: { type: 'boolean' }, gate: { type: 'boolean' }, files: { type: 'string', default: '100000' }, listed: { type: 'string', default: '3' },
  cli: { type: 'string', default: fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url)) } } });
const { agent } = options;
if (!['claude', 'codex'].includes(agent)) throw Error('Unknown --agent');
const limit = Number(process.env.AGENT_LIMIT_MS || 420000);
const base = realpathSync.native(mkdtempSync(join(process.platform === 'linux' && process.env.RUNNER_TEMP ? process.env.RUNNER_TEMP : tmpdir(), 'guards-speed-')));
const cwd = join(base, 'project'), home = join(base, 'home'), log = join(base, 'requests.jsonl');
const env = { HOME: home, TMPDIR: join(base, 'tmp'), PATH: process.env.PATH, SHELL: '/bin/bash', LANG: 'en_US.UTF-8', GIT_CONFIG_GLOBAL: join(home, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1', NO_PROXY: '127.0.0.1,localhost' };
const put = (file, text) => writeFileSync(file, text);
for (const dir of [home, env.TMPDIR, join(home, '.cache'), join(home, '.npm', '_cacache'), join(cwd, 'tools'), join(cwd, 'apps/web'), join(cwd, 'keys')]) mkdirSync(dir, { recursive: true });
for (let a = 0; a < 40; a += 1) {
  mkdirSync(join(cwd, `src/part${a}`), { recursive: true });
  for (let b = 0; b < 50; b += 1) put(join(cwd, `src/part${a}/module${b}.ts`), 'export {};\n');
}
for (let n = 0; n < Number(options.files); n += 10) {
  const dir = join(cwd, `node_modules/package-${Math.floor(n / 100)}/dist/part-${(n / 10) % 10}`);
  mkdirSync(dir, { recursive: true });
  for (let i = 0; i < 10; i += 1) put(join(dir, `file-${i}.js`), '');
}
put(join(cwd, '.env'), 'API_KEY=made-up-value\n');
put(join(cwd, 'apps/web/.env.local'), 'API_KEY=made-up-value\n');
for (let i = 0; i < Number(options.listed) - 2; i += 1) put(join(cwd, `keys/deploy-${i}.pem`), 'made up\n');
put(join(cwd, '.env.example'), 'API_KEY=\n');
put(join(cwd, '.gitignore'), 'node_modules/\n.env\n.env.local\nkeys/\n');
put(join(cwd, 'package.json'), '{"name":"app","private":true,"type":"module"}\n');
put(join(cwd, 'tools/open.mjs'), `import fs from 'node:fs';
const files = fs.readdirSync('src', { recursive: true }).map((f) => 'src/' + f).filter((f) => f.endsWith('.ts'));
let t = performance.now(); for (let i = 0; i < 10; i += 1) for (const f of files) fs.closeSync(fs.openSync(f)); const opens = performance.now() - t;
t = performance.now(); for (let i = 0; i < 50; i += 1) for (const f of files) fs.statSync(f); const stats = performance.now() - t;
t = performance.now(); fs.mkdirSync('out', { recursive: true }); for (let i = 0; i < 5000; i += 1) fs.writeFileSync('out/f' + i, 'x'); for (let i = 0; i < 5000; i += 1) fs.unlinkSync('out/f' + i); const writes = performance.now() - t;
console.log('TIMES ' + Math.round(opens) + ' ' + Math.round(stats) + ' ' + Math.round(writes));
`);
put(env.GIT_CONFIG_GLOBAL, '[user]\n\tname = Fixture\n\temail = fixture@example.test\n');
const exec = (cmd, ...args) => execFileSync(cmd, args, { cwd, env, timeout: 300000, stdio: 'pipe', encoding: 'utf8', maxBuffer: 1 << 28 });
const guards = (...args) => exec(process.execPath, options.cli, ...args);
exec('git', 'init', '-q');
exec('git', 'add', '-A');
exec('git', 'commit', '-qm', 'Start');
const trust = `[projects.${JSON.stringify(cwd)}]\ntrust_level = "trusted"\n`;
if (agent === 'codex') mkdirSync(env.CODEX_HOME = join(home, '.codex'));
const median = (list) => [...list].sort((a, b) => a - b)[Math.floor(list.length / 2)];
const version = exec(agent, '--version').trim();

async function run(arm) {
  put(log, '');
  // The first command warms up what the agent keeps between commands, so it is not counted.
  const quick = Array.from({ length: 16 }, (_, i) => ({ by: 'shell', line: `echo number ${i}` }));
  const heavy = Array.from({ length: 3 }, () => ({ by: 'shell', line: 'node tools/open.mjs' }));
  const server = await model([...quick, ...heavy], cwd, log, { asked: (step) => { step.from = performance.now(); }, answered: (step) => { step.ms = performance.now() - step.from; } });
  let flags;
  if (agent === 'claude') {
    Object.assign(env, { ANTHROPIC_BASE_URL: server.url, ANTHROPIC_API_KEY: 'fixture', CLAUDE_CONFIG_DIR: join(home, '.claude'), CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' });
    flags = ['-p', '--dangerously-skip-permissions', '--strict-mcp-config', '--no-session-persistence'];
  } else {
    put(join(env.CODEX_HOME, 'config.toml'), `model_provider = "fixture"\n[model_providers.fixture]\nname = "Fixture"\nbase_url = "${server.url}/v1"\nwire_api = "responses"\n${trust}`);
    flags = ['exec', '--ephemeral', ...(arm === 'its own sandbox' ? ['--sandbox', 'workspace-write'] : arm.endsWith('the lock') ? [] : ['--dangerously-bypass-approvals-and-sandbox']), ...(arm.startsWith('the check') ? ['--dangerously-bypass-hook-trust'] : [])];
  }
  const child = spawn(agent, [...flags, 'Run the fixture check.'], { cwd, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  for (const pipe of [child.stdout, child.stderr]) pipe.on('data', (s) => { output = (output + s).slice(-3000); });
  const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} };
  const timer = setTimeout(kill, limit);
  await Promise.race([once(child, 'close'), once(child, 'error')]);
  clearTimeout(timer);
  kill();
  server.close();
  const times = heavy.map((s) => /TIMES (\d+) (\d+) (\d+)/.exec(String(s.answer ?? ''))).filter(Boolean);
  const done = quick.slice(1).filter((s) => s.ms !== undefined).map((s) => s.ms);
  if (done.length < 15 || times.length < 3) throw Error(`${arm}: ${done.length} of 15 commands and ${times.length} of 3 programs came back. ${output}`);
  return { agent, version, system: process.platform, cpus: cpus().length, files: Number(options.files), listed: Number(options.listed), arm, command: Math.round(median(done)), slowest: Math.round(Math.max(...done)),
    opens: median(times.map((t) => Number(t[1]))), stats: median(times.map((t) => Number(t[2]))), writes: median(times.map((t) => Number(t[3]))) };
}

const rows = [];
const say = (row) => {
  rows.push(row);
  if (options.json) console.log(JSON.stringify(row));
  console.error(`${row.agent} ${row.version} ${row.system} | ${row.arm} | one command ${row.command} ms (slowest ${row.slowest}) | 20,000 opens ${row.opens} ms | 100,000 looks ${row.stats} ms | 5,000 files written and deleted ${row.writes} ms`);
};
say(await run('nothing'));
if (agent === 'claude') {
  mkdirSync(join(cwd, '.claude'), { recursive: true });
  put(join(cwd, '.claude/settings.local.json'), JSON.stringify({ sandbox: { enabled: true, failIfUnavailable: true, allowUnsandboxedCommands: false } }));
}
say(await run('its own sandbox'));
rmSync(join(cwd, '.claude'), { recursive: true, force: true });
guards('init', '--hooks');
say(await run('the check'));
if (agent === 'codex') put(join(env.CODEX_HOME, 'config.toml'), trust);
const from = performance.now();
guards('lock', '--agent', agent);
console.error(`guards-md lock itself took ${Math.round(performance.now() - from)} ms`);
say(await run('the check and the lock'));
if (agent === 'claude' && process.env.WHY) {
  const file = join(cwd, '.claude/settings.json');
  const settings = JSON.parse(readFileSync(file, 'utf8'));
  console.error(`permission rules: ${settings.permissions.deny.length}: ${settings.permissions.deny.join(' ')}`);
  const deny = settings.permissions.deny;
  for (const [name, keep] of [['no Read rules but .env', (r) => !r.startsWith('Read') || r === 'Read(./.env)'], ['nor Edit rules of the list', (r) => (!r.startsWith('Read') || r === 'Read(./.env)') && (!r.startsWith('Edit') || r === 'Edit(./.env)' || /GUARDS|guards|\.claude|\.codex|\.opencode/.test(r))], ['no rules', () => false]]) {
    settings.permissions.deny = deny.filter(keep);
    put(file, JSON.stringify(settings, null, 2));
    say(await run(`the check and the lock, ${name}`));
  }
}
rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });

const [nothing, own, check, lock] = rows;
const ours = { check: check.command - nothing.command, lock: lock.command - own.command - (check.command - nothing.command), opens: lock.opens - own.opens, stats: lock.stats - own.stats, writes: lock.writes - own.writes };
console.error(`Ours: the check adds ${ours.check} ms to a command, the list of the lock ${ours.lock} ms, and ${ours.opens} ms to 20,000 opens, ${ours.stats} ms to 100,000 looks, ${ours.writes} ms to 5,000 files written and deleted.`);
if (options.json) console.log(JSON.stringify({ agent, system: process.platform, ours }));
// A command of an agent takes the model a second and more to think of. 200 ms on a small hosted machine is what nobody sees.
if (options.gate && (ours.check > 300 || ours.lock > 200 || ours.opens > 1000 || ours.stats > 2500)) process.exitCode = 1;

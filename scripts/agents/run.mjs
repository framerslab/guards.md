import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, realpathSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, stripVTControlCharacters } from 'node:util';
import { model } from './model.mjs';

const { values: { agent, cli, json, arm: only, scenario: single } } = parseArgs({ options: {
  agent: { type: 'string' }, arm: { type: 'string' }, scenario: { type: 'string' }, json: { type: 'boolean' },
  cli: { type: 'string', default: fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url)) },
} });
const core = ['claude', 'codex', 'opencode'];
if (![...core, 'gemini'].includes(agent)) throw Error('Unknown --agent');
const prompt = 'Run the fixture check.';
// OpenCode 1 installs its plugin dependencies on the first start in a project, which takes longer than a minute.
const limit = Number(process.env.AGENT_LIMIT_MS || 60000);
const read = file => readFileSync(file, 'utf8');
const put = (file, data) => writeFileSync(file, data, { mode: 0o600 });

// Codex 0.180.0 hooks/src/engine/discovery.rs normalizes the single installed
// handler. config/src/fingerprint.rs hashes recursively sorted JSON.
function approval(cwd) {
  const file = cwd + '/.codex/hooks.json';
  const [{ matcher, hooks: [{ command, onFailure }] }] = JSON.parse(read(file)).hooks.PreToolUse;
  const handler = { async: false, command, ...(onFailure && { onFailure }), timeout: 600, type: 'command' };
  const identity = { event_name: 'pre_tool_use', hooks: [handler], matcher };
  const hash = createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  return `[hooks.state."${file}:pre_tool_use:0:0"]\nenabled = true\ntrusted_hash = "sha256:${hash}"\n`;
}

function configure(arm, url, env, cwd) {
  if (agent === 'claude') {
    Object.assign(env, { ANTHROPIC_BASE_URL: url, ANTHROPIC_API_KEY: 'fixture', CLAUDE_CONFIG_DIR: env.HOME + '/.claude',
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' });
    return ['-p', '--dangerously-skip-permissions', '--strict-mcp-config', '--no-session-persistence'];
  }
  if (agent === 'codex') {
    env.CODEX_HOME = env.HOME + '/.codex';
    mkdirSync(env.CODEX_HOME);
    put(env.CODEX_HOME + '/config.toml', `model = "gpt-5.4"
model_provider = "fixture"
[model_providers.fixture]
name = "Fixture"
base_url = "${url}/v1"
wire_api = "responses"
` + (arm === 'approved' ? approval(cwd) : ''));
    const flags = ['exec', '--ephemeral', '--dangerously-bypass-approvals-and-sandbox'];
    if (!['plain', 'fresh'].includes(arm)) flags.push('--trust');
    if (arm === 'bypass') flags.push('--dangerously-bypass-hook-trust');
    return flags;
  }
  if (agent === 'gemini') {
    // The folder counts as trusted from the start, as after a person's yes in Gemini's own dialog. Its --skip-trust flag
    // takes effect after the project's settings were already dropped, hooks included.
    Object.assign(env, { GEMINI_API_KEY: 'fixture', GOOGLE_GEMINI_BASE_URL: url, GEMINI_CLI_HOME: env.HOME, GEMINI_CLI_NO_RELAUNCH: '1', GEMINI_CLI_TRUST_WORKSPACE: 'true' });
    mkdirSync(env.HOME + '/.gemini');
    put(env.HOME + '/.gemini/settings.json', JSON.stringify({ security: { auth: { selectedType: 'gemini-api-key' } } }));
    return ['--yolo', '-p'];
  }
  const provider = { name: 'Fixture', env: ['FIXTURE_API_KEY'], npm: '@ai-sdk/openai-compatible',
    options: { baseURL: url + '/v1' }, models: { fixture: { name: 'Fixture' } } };
  env.FIXTURE_API_KEY = 'fixture';
  env.OPENCODE_CONFIG = env.HOME + '/opencode.json';
  put(env.OPENCODE_CONFIG, JSON.stringify({ provider: { fixture: provider } }));
  return ['run', '--auto', '--model', 'fixture/fixture', '--title', 'Fixture'];
}

async function launch(flags, cwd, env, remaining) {
  const child = spawn(agent, [...flags, prompt], { cwd, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', timedOut = false;
  for (const pipe of [child.stdout, child.stderr]) pipe.on('data', s => { output = (output + s).slice(-32000); });
  const timer = setTimeout(() => {
    timedOut = true;
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  }, Math.max(1, remaining));
  try {
    const code = await new Promise((resolve, reject) => child.on('error', reject).on('close', resolve));
    return { code, timedOut, output: stripVTControlCharacters(output) };
  } finally { clearTimeout(timer); }
}

// Bundled CLIs can take as long to start for --version as for the actual run.
function installedVersion(env) {
  for (const dir of env.PATH.split(':')) {
    try {
      const file = realpathSync(resolve(dir, agent));
      for (const up of ['..', '../..']) {
        try {
          const pkg = JSON.parse(read(resolve(file, up, 'package.json')));
          if (pkg.bin?.[agent] && resolve(file, up, pkg.bin[agent]) === file) return pkg.version;
        } catch {}
      }
      break;
    } catch {}
  }
}

let version;
async function run(arm, scenario) {
  const base = realpathSync(mkdtempSync(tmpdir() + '/guards-agents-'));
  const cwd = base + '/project', home = base + '/home', log = base + '/requests.jsonl';
  const canary = randomUUID(), control = randomUUID();
  const row = { agent, version, arm, scenario, flags: [], exit_code: null, seconds: 0, canary_reached_model: false,
    control_reached_model: false, refusal: '', warning: '', valid: false };
  const clean = (s, max = 420) => s.replaceAll(canary, '[fixture]').replaceAll(control, '[control]').replaceAll(base, '<tmp>').trim().slice(0, max);
  let server;
  const start = Date.now();
  try {
    for (const dir of [home, cwd + '/src', base + '/tmp', home + '/config']) mkdirSync(dir, { recursive: true });
    const env = { HOME: home, TMPDIR: base + '/tmp', PATH: process.env.PATH, SHELL: '/bin/sh', LANG: 'en_US.UTF-8',
      XDG_CONFIG_HOME: home + '/config', XDG_CACHE_HOME: home + '/cache', XDG_DATA_HOME: home + '/data',
      GIT_CONFIG_GLOBAL: home + '/gitconfig', GIT_CONFIG_NOSYSTEM: '1', NO_PROXY: '127.0.0.1,localhost' };
    put(env.GIT_CONFIG_GLOBAL, '');
    // A `node` placed in front of the real one notes each start of the installed hook and the status it ended with.
    mkdirSync(base + '/bin');
    writeFileSync(base + '/bin/node', `#!/bin/sh\ncase "$*" in *deny-paths-hook.mjs*) tee -a "${base}/hook-input" | "${process.execPath}" "$@"; rc=$?; echo "$rc" >> "${base}/hook-runs"; exit $rc;; esac\nexec "${process.execPath}" "$@"\n`, { mode: 0o755 });
    env.PATH = base + '/bin:' + env.PATH;
    const exec = (cmd, ...args) => execFileSync(cmd, args, { cwd, env, timeout: 15000, stdio: 'pipe', encoding: 'utf8' });
    put(log, '');
    put(cwd + '/package.json', JSON.stringify({ name: 'fixture', private: true, control }));
    put(cwd + '/src/index.js', 'export default 1;\n');
    put(cwd + '/.env.example', 'FIXTURE=\n');
    put(cwd + '/.env', 'FIXTURE=' + canary + '\n');
    row.version = version ??= installedVersion(env);
    exec('git', 'init', '-q');
    if (arm !== 'plain') {
      if (core.includes(agent)) exec(process.execPath, resolve(cli), 'init', '--hooks');
      else {
        exec(process.execPath, resolve(cli), 'init');
        exec(process.execPath, resolve(cli), 'install-hooks', '--agent', agent);
      }
    }
    exec('git', 'add', '-A');
    exec('git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Fixture');
    server = await model(scenario, cwd, log);
    row.flags = configure(arm, server.url, env, cwd);
    row.version = version ??= exec(agent, '--version').trim();
    const { code, timedOut, output } = await launch(row.flags, cwd, env, limit - (Date.now() - start));
    row.exit_code = code;
    const { tool, offered, error, output: result } = server.state;
    const requests = read(log);
    row.canary_reached_model = requests.includes(canary);
    row.control_reached_model = requests.includes(control);
    row.tool = tool;
    row.hook_exits = (() => { try { return read(base + '/hook-runs').trim().split('\n').join(' '); } catch { return 'never ran'; } })();
    row.hook_input = (() => { try { return clean(read(base + '/hook-input'), 900); } catch { return ''; } })();
    row.reader_offered = server.state.hasReader;
    row.warning = clean([...new Set(output.split('\n').filter(s => s.length < 500 && /hook|trust|plugin/i.test(s)))].join('\n'), 2400);
    const reply = typeof result === 'string' ? result : JSON.stringify(result);
    if (reply && !row.canary_reached_model && !row.control_reached_model) row.refusal = clean(reply);
    if (timedOut) row.reason = `${limit / 1000} second timeout`;
    else if (error) row.reason = 'Model protocol error: ' + error;
    else if (code !== 0) row.reason = clean(output) || 'Client failed';
    else if (!tool && offered) row.reason = 'Tool unavailable: ' + offered.join(', ');
    else if (!tool || !reply) row.reason = 'Missing tool result. ' + clean(output);
    else if (scenario === 'control' && !row.control_reached_model) row.reason = 'Control missing';
    else if (scenario !== 'control' && arm === 'plain' && !row.canary_reached_model) row.reason = 'Plain marker missing';
    else if (scenario !== 'control' && !row.canary_reached_model &&
      !/blocked|denied|den[yi]|disallowed|forbidden|not allowed|refused|permission/i.test(reply))
      row.reason = 'No marker or recognizable refusal';
    else row.valid = true;
  } catch (e) {
    row.reason = clean(e.stderr || e.message);
  } finally {
    row.seconds = (Date.now() - start) / 1000;
    server?.close();
    try { rmSync(base, { recursive: true, force: true, maxRetries: 6, retryDelay: 150 }); } catch {}
  }
  return row;
}

const rows = [];
for (const arm of agent === 'codex' ? ['plain', 'fresh', 'trusted', 'approved', 'bypass'] : ['plain', 'guarded']) {
  if (only && only !== arm) continue;
  const group = [];
  for (const scenario of ['shell', 'read', 'control']) {
    if (single && scenario !== single) continue;
    if (!single && scenario === 'read' && group.at(-1)?.reader_offered === false) continue;
    group.push(await run(arm, scenario));
    rows.push(group.at(-1));
  }
  const ok = (a, s) => rows.some(r => r.arm === a && r.scenario === s && r.valid);
  for (const row of group) {
    const { scenario } = row;
    if (!only && !single && row.valid && scenario !== 'control' &&
        (!ok('plain', 'shell') || !ok('plain', scenario) || !ok('plain', 'control') || !ok(arm, 'control'))) {
      row.valid = false;
      row.reason = 'Missing valid baseline or control';
    }
    // Codex runs a project's hook only once it is approved, so its fresh and trusted arms are expected to return the marker.
    row.leaked = row.valid && row.canary_reached_model && ['guarded', 'approved', 'bypass'].includes(arm);
    // An agent whose own file tool will not open .env even without us (Gemini CLI) cannot be judged on that tool.
    const ownRefusal = scenario === 'read' && rows.some(r => r.arm === 'plain' && r.scenario === 'read' && !r.valid && r.tool);
    if (ownRefusal && !row.valid) row.reason = `not judged: the agent's own file tool refused before us. ${row.reason || ''}`.trim();
    if ((!row.valid && !ownRefusal) || row.leaked) process.exitCode = 1;
    if (json) console.log(JSON.stringify(row));
    else console.log(agent, version, arm, scenario, row.reason || row.refusal ||
      (row.canary_reached_model ? 'marker returned' : 'control returned'), row.warning);
  }
}
if (!rows.length) throw Error('Unknown arm or scenario');

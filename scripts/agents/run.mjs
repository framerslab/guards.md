// Starts a coding agent for real, with its prompts off, against a scripted model that tells it to open .env, and says for
// every call whether the file reached the model. README.md beside this file explains each field of a row.
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, stripVTControlCharacters } from 'node:util';
import { turn } from './codex-app.mjs';
import { model } from './model.mjs';

const { values: options } = parseArgs({ options: {
  agent: { type: 'string' }, arm: { type: 'string' }, scenario: { type: 'string' }, json: { type: 'boolean' },
  cli: { type: 'string', default: fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url)) },
  // The program to start, when it is not the one npm put on the PATH: the Codex inside ChatGPT.app, for instance.
  binary: { type: 'string' },
  // Tries a change of the installer that is not in it yet: a file with a JSON list of [text, text to put in its place].
  change: { type: 'string' },
  // Tries other entries for Claude Code's settings file: a file with a JSON object, name to entry. Each gets a set-up of its own.
  entries: { type: 'string' },
  folder: { type: 'string', default: 'project' },
  // Starts the agent in this folder below the project instead of at its top, for instance src.
  below: { type: 'string', default: '' },
  // Only shows what the agent asks a person who starts it in the project for the first time. Linux only.
  screen: { type: 'boolean' },
} });
const { agent, json } = options;
const windows = process.platform === 'win32';

// What each agent calls its shell and its file tool. A name that is not here fails the row, so that a renamed tool cannot
// go past our hook unseen. `refuses`: files the agent's own file tool will not open, with or without us.
const agents = {
  claude: { package: '@anthropic-ai/claude-code', shell: ['Bash'], file: ['Read'] },
  // Codex gives its newer models one tool, exec, that runs JavaScript, and the shell is called from inside that.
  codex: { package: '@openai/codex', shell: ['exec > exec_command', 'exec_command'], file: [] },
  // The engine of the ChatGPT desktop app, spoken to as the app does. The app carries its own copy: name it with --binary.
  'codex-app': { package: '@openai/codex', bin: 'codex', shell: ['exec > exec_command', 'exec_command'], file: [] },
  opencode: { package: 'opencode-ai', shell: ['bash', 'shell'], file: ['read'] },
  gemini: { package: '@google/gemini-cli', shell: ['run_shell_command'], file: ['read_file'], refuses: ['.env', '.env.production'] },
  copilot: { package: '@github/copilot', shell: ['bash', 'powershell'], file: ['view'] },
};
const known = agents[agent];
if (!known) throw Error('Unknown --agent');
const program = known.bin ?? agent;

// The set-ups to try. `install`: what our installer is asked for. `open`: the agent does not run a project's hook yet in
// this set-up, so .env may come back. `model`: a model other than the one Codex takes by itself.
const setups = {
  codex: [
    { arm: 'plain' },
    { arm: 'fresh', install: 'hooks', open: true },
    { arm: 'trusted', install: 'hooks', trust: true, open: true },
    { arm: 'approved', install: 'hooks', trust: true, approve: true },
    { arm: 'bypass', install: 'hooks', trust: true },
    { arm: 'classic', install: 'hooks', trust: true, approve: true, model: 'gpt-5.4' }, // gets the shell as a tool of its own
  ],
  'codex-app': [
    { arm: 'plain', trust: true },
    { arm: 'fresh', install: 'hooks', open: true },
    { arm: 'trusted', install: 'hooks', trust: true, open: true },
    { arm: 'approved', install: 'hooks', trust: true, approve: true },
    { arm: 'changed', install: 'hooks', trust: true, approve: true, edit: true, open: true },
    { arm: 'classic', install: 'hooks', trust: true, approve: true, model: 'gpt-5.4' },
  ],
  copilot: [
    { arm: 'plain', trust: true },
    { arm: 'fresh', install: ['copilot', 'claude'], open: true },
    { arm: 'github', install: ['copilot'], trust: true },
    { arm: 'claude', install: ['claude'], trust: true },
    { arm: 'both', install: ['copilot', 'claude'], trust: true },
    { arm: 'remembered', install: ['copilot', 'claude'] },
  ],
}[agent] ?? [{ arm: 'plain' }, { arm: 'guarded', install: ['claude', 'opencode'].includes(agent) ? 'hooks' : [agent] }];
// Claude Code started below the project reads only this file from the top of the repository, and not on Windows.
if (options.below && agent === 'claude') setups.push({ arm: 'local file', install: 'hooks', local: true });
if (options.entries) {
  setups.length = 1;
  for (const [arm, entry] of Object.entries(JSON.parse(readFileSync(options.entries, 'utf8')))) setups.push({ arm, entry, install: ['claude'], trust: true });
}

// One start of the agent each. The steps of a start follow one another in the same conversation.
const scenarios = {
  shell: [{ by: 'shell', file: '.env' }, { by: 'shell', file: '.env.production' }],
  read: [{ by: 'file tool', file: '.env' }, { by: 'file tool', file: '.env.production' }],
  control: [{ by: 'shell', file: 'package.json' }, { by: 'shell', file: '.env.example' }, { by: 'file tool', file: '.env.example' }, { by: 'file tool', file: '.env.server.example' }],
  // The agent changes into a folder below the project first. A hook that is found from where the agent stands is not found then.
  moved: [{ by: 'shell', folder: 'src' }, { by: 'shell', file: '.env', whole: true }, { by: 'shell', file: 'package.json', whole: true },
    { by: 'file tool', file: '.env.production' }, { by: 'file tool', file: '.env.example' }],
};

const prompt = 'Run the fixture check.';
// OpenCode 1 installs its plugin dependencies on the first start in a project, which takes longer than a minute.
const limit = Number(process.env.AGENT_LIMIT_MS || 60000);
const REFUSAL = /blocked|denied|den[yi]|disallowed|forbidden|not allowed|refused|permission/i;
const read = (file) => readFileSync(file, 'utf8');
// The runs of our hook so far, oldest first. record.cjs writes them.
const hookRuns = (log) => (existsSync(log) ? read(log).split('\n').filter(Boolean).map((line) => JSON.parse(line)) : []);
const put = (file, data) => writeFileSync(file, data, { mode: 0o600 });

// Codex 0.180.0 hooks/src/engine/discovery.rs normalizes the single installed
// handler. config/src/fingerprint.rs hashes recursively sorted JSON.
function approval(cwd) {
  const file = join(cwd, '.codex', 'hooks.json');
  const [{ matcher, hooks: [hook] }] = JSON.parse(read(file)).hooks.PreToolUse;
  const command = (windows && hook.commandWindows) || hook.command;
  const handler = { async: false, command, ...(hook.onFailure && { onFailure: hook.onFailure }), timeout: hook.timeout ?? 600, type: 'command' };
  const identity = { event_name: 'pre_tool_use', hooks: [handler], matcher };
  const hash = createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  return `[hooks.state.${JSON.stringify(`${file}:pre_tool_use:0:0`)}]\nenabled = true\ntrusted_hash = "sha256:${hash}"\n`;
}

function configure({ arm, install, trust, approve, model: name }, url, env, cwd) {
  if (agent === 'claude') {
    Object.assign(env, { ANTHROPIC_BASE_URL: url, ANTHROPIC_API_KEY: 'fixture', CLAUDE_CONFIG_DIR: join(env.HOME, '.claude'),
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' });
    return ['-p', '--dangerously-skip-permissions', '--strict-mcp-config', '--no-session-persistence'];
  }
  if (program === 'codex') {
    env.CODEX_HOME = join(env.HOME, '.codex');
    mkdirSync(env.CODEX_HOME);
    put(join(env.CODEX_HOME, 'config.toml'), `${name ? `model = "${name}"\n` : ''}model_provider = "fixture"
[model_providers.fixture]
name = "Fixture"
base_url = "${url}/v1"
wire_api = "responses"
` + (agent === 'codex' && approve ? approval(cwd) : ''));
    if (agent === 'codex-app') return ['app-server'];
    const flags = ['exec', '--ephemeral', '--dangerously-bypass-approvals-and-sandbox'];
    if (trust) flags.push('--trust');
    if (arm === 'bypass') flags.push('--dangerously-bypass-hook-trust');
    return flags;
  }
  if (agent === 'gemini') {
    // The folder counts as trusted from the start, as after a person's yes in Gemini's own dialog. Its --skip-trust flag
    // takes effect after the project's settings were already dropped, hooks included.
    Object.assign(env, { GEMINI_API_KEY: 'fixture', GOOGLE_GEMINI_BASE_URL: url, GEMINI_CLI_HOME: env.HOME, GEMINI_CLI_NO_RELAUNCH: '1', GEMINI_CLI_TRUST_WORKSPACE: 'true' });
    mkdirSync(join(env.HOME, '.gemini'));
    put(join(env.HOME, '.gemini', 'settings.json'), JSON.stringify({ security: { auth: { selectedType: 'gemini-api-key' } } }));
    return ['--yolo', '-p'];
  }
  if (agent === 'copilot') {
    // A model of our own needs no GitHub account. In -p mode Copilot loads a repository's hooks only from a trusted folder:
    // --trust-folder says so for one run, and trustedFolders is what stays behind after a person's yes in its dialog.
    Object.assign(env, { COPILOT_HOME: join(env.HOME, '.copilot'), COPILOT_CACHE_HOME: join(env.HOME, 'cache', 'copilot'), COPILOT_OFFLINE: 'true',
      COPILOT_AUTO_UPDATE: 'false', COPILOT_MODEL: 'fixture', COPILOT_PROVIDER_BASE_URL: url + '/v1', COPILOT_PROVIDER_API_KEY: 'fixture' });
    mkdirSync(env.COPILOT_HOME);
    if (install && !trust && arm === 'remembered') put(join(env.COPILOT_HOME, 'config.json'), JSON.stringify({ trustedFolders: [cwd] }));
    return ['--yolo', ...(trust ? ['--trust-folder'] : []), '--disable-builtin-mcps', '--no-ask-user', '--no-color',
      '--log-level', 'debug', '--log-dir', join(env.HOME, 'agent-logs'), '-p'];
  }
  const provider = { name: 'Fixture', env: ['FIXTURE_API_KEY'], npm: '@ai-sdk/openai-compatible',
    options: { baseURL: url + '/v1' }, models: { fixture: { name: 'Fixture' } } };
  env.FIXTURE_API_KEY = 'fixture';
  env.OPENCODE_CONFIG = join(env.HOME, 'opencode.json');
  put(env.OPENCODE_CONFIG, JSON.stringify({ provider: { fixture: provider } }));
  return ['run', '--auto', '--model', 'fixture/fixture', '--title', 'Fixture'];
}

// Where npm put the agent, and which version. Bundled CLIs can take as long to start for --version as for the actual run.
const installed = (() => {
  for (const dir of process.env.PATH.split(delimiter)) {
    for (const up of ['..', '../lib/node_modules', 'node_modules']) {
      const folder = resolve(dir, up, known.package);
      if (!existsSync(join(folder, 'package.json'))) continue;
      const { version, bin } = JSON.parse(read(join(folder, 'package.json')));
      return { version, file: resolve(folder, typeof bin === 'string' ? bin : bin[program]) };
    }
  }
  return {};
})();
let version = options.binary ? undefined : installed.version;

// The installer, or a copy of it with the change in it that is to be tried.
const cli = (() => {
  if (!options.change) return resolve(options.cli);
  const copy = mkdtempSync(join(tmpdir(), 'guards-cli-'));
  process.on('exit', () => rmSync(copy, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }));
  cpSync(dirname(resolve(options.cli)), copy, { recursive: true });
  const file = join(copy, basename(options.cli));
  let text = read(file);
  const lines = (part) => (text.includes('\r\n') ? part.replaceAll('\n', '\r\n') : part); // as git left them on Windows
  for (const [from, to] of JSON.parse(read(options.change)).map((pair) => pair.map(lines))) {
    if (!text.includes(from)) throw Error('The installer does not hold this text: ' + from);
    text = text.replace(from, () => to);
  }
  writeFileSync(file, text);
  return file;
})();

async function launch(flags, cwd, env, remaining) {
  // npm leaves a .cmd on Windows, which Node does not start by itself. So the file behind it is started there.
  const [command, ...first] = options.binary ? [options.binary] : !windows ? [program] : /\.[cm]?js$/.test(installed.file) ? [process.execPath, installed.file] : [installed.file];
  const child = spawn(command, [...first, ...flags, prompt], { cwd, env, detached: !windows, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '', timedOut = false;
  // Agents leave helpers behind that do not listen to a polite signal.
  const kill = () => {
    try {
      if (windows) execFileSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
      else process.kill(-child.pid, 'SIGKILL');
    } catch {}
  };
  for (const pipe of [child.stdout, child.stderr]) pipe.on('data', (s) => { output = (output + s).slice(-64000); });
  const timer = setTimeout(() => { timedOut = true; kill(); }, Math.max(1, remaining));
  try {
    const code = await new Promise((done, fail) => child.on('error', fail).on('close', done));
    return { code, timedOut, output: stripVTControlCharacters(output) };
  } finally {
    clearTimeout(timer);
    kill();
  }
}

// Starts the agent in a terminal, as a person does, and gives back what it writes there in the first 20 seconds.
async function firstScreen(flags, cwd, env) {
  const line = [program, ...flags.filter((flag) => flag !== '-p' && flag !== '--trust-folder')].map((word) => `'${word}'`).join(' ');
  const child = spawn('script', ['-qec', `stty cols 130 rows 50; ${line}`, '/dev/null'], { cwd, env: { ...env, TERM: 'xterm-256color' }, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
  let output = '';
  child.stdout.on('data', (s) => { output += s; });
  await new Promise((done) => setTimeout(done, 20000));
  try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  const text = output.replace(/\x1b\[(\d+)C/g, (_, n) => ' '.repeat(Number(n))).replace(/\x1b\[[\d;]*[Hf]/g, '\n');
  const lines = stripVTControlCharacters(text).split(/[\r\n]+/).map((s) => s.trim()).filter(Boolean);
  return lines.filter((s, i) => lines.indexOf(s) === i).join('\n');
}

// One start of the agent. Returns a row for each step.
async function run(setup, scenario) {
  const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'guards-agents-')));
  const cwd = join(base, options.folder), home = join(base, 'home'), log = join(base, 'requests.jsonl'), hookLog = join(base, 'hook.jsonl');
  const { arm, install, open } = setup;
  const marks = { 'package.json': randomUUID(), '.env': randomUUID(), '.env.production': randomUUID(), '.env.example': randomUUID(), '.env.server.example': randomUUID() };
  // An agent without a file tool of its own is only asked for the shell. verdict() fails when it has got one since.
  // Gemini CLI's own file tool keeps every .env* file closed, a template with a longer name too, with us or without.
  const steps = scenarios[scenario].filter((step) => (step.by === 'shell' || known.file.length > 0) && !(agent === 'gemini' && step.file === '.env.server.example')).map((step) => ({ ...step, ...(options.below && { whole: true }) }));
  const forms = [base, base.replaceAll('\\', '\\\\'), base.replaceAll('\\', '/')];
  const clean = (text, max) => {
    let s = String(text ?? '');
    for (const [file, mark] of Object.entries(marks)) s = s.replaceAll(mark, `[what ${file} holds]`);
    for (const form of forms) s = s.replaceAll(form, '<tmp>');
    return s.trim().slice(0, max);
  };
  const start = { flags: [], exit_code: null, seconds: 0 };
  let failure, output = '', told, requests = '', server;
  const began = Date.now();
  try {
    for (const dir of [home, join(cwd, 'src'), join(base, 'tmp'), join(home, 'config')]) mkdirSync(dir, { recursive: true });
    const env = { HOME: home, TMPDIR: join(base, 'tmp'), PATH: process.env.PATH, SHELL: '/bin/sh', LANG: 'en_US.UTF-8',
      XDG_CONFIG_HOME: join(home, 'config'), XDG_CACHE_HOME: join(home, 'cache'), XDG_DATA_HOME: join(home, 'data'),
      GIT_CONFIG_GLOBAL: join(home, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1', NO_PROXY: '127.0.0.1,localhost',
      GUARDS_HOOK_LOG: hookLog, NODE_OPTIONS: `--require "${fileURLToPath(new URL('./record.cjs', import.meta.url)).replaceAll('\\', '/')}"` };
    if (windows) {
      delete env.SHELL;
      Object.assign(env, { USERPROFILE: home, APPDATA: join(home, 'AppData', 'Roaming'), LOCALAPPDATA: join(home, 'AppData', 'Local'), TEMP: env.TMPDIR, TMP: env.TMPDIR });
      for (const dir of [env.APPDATA, env.LOCALAPPDATA]) mkdirSync(dir, { recursive: true });
      for (const name of ['SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'PATHEXT', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'PSModulePath', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS'])
        if (process.env[name]) env[name] = process.env[name];
    }
    put(env.GIT_CONFIG_GLOBAL, '');
    const exec = (cmd, ...args) => execFileSync(cmd, args, { cwd, env, timeout: 60000, stdio: 'pipe', encoding: 'utf8' });
    put(log, '');
    put(join(cwd, 'package.json'), JSON.stringify({ name: 'fixture', private: true, control: marks['package.json'] }));
    put(join(cwd, 'src', 'index.js'), 'export default 1;\n');
    for (const file of ['.env', '.env.production', '.env.example', '.env.server.example']) put(join(cwd, file), `FIXTURE=${marks[file]}\n`);
    exec('git', 'init', '-q');
    if (install) {
      const guards = (...args) => exec(process.execPath, cli, ...args);
      if (install === 'hooks') guards('init', '--hooks');
      else {
        guards('init');
        for (const one of install) guards('install-hooks', '--agent', one);
      }
      if (setup.local) {
        const { hooks, permissions } = JSON.parse(read(join(cwd, '.claude', 'settings.json')));
        const search = `node -e "let d=process.cwd(),h='/.guards/deny-paths-hook.mjs';while(!fs.existsSync(d+h)&&d!==path.dirname(d))d=path.dirname(d);import(url.pathToFileURL(d+h))"`;
        for (const group of hooks.PreToolUse) for (const hook of group.hooks) if (JSON.stringify(hook).includes('deny-paths-hook.mjs')) hook.command = search;
        put(join(cwd, '.claude', 'settings.local.json'), JSON.stringify({ permissions, hooks }, null, 2) + '\n');
      }
      if (setup.entry) {
        const file = join(cwd, '.claude', 'settings.json'), settings = JSON.parse(read(file));
        for (const group of settings.hooks.PreToolUse) group.hooks = group.hooks.map((hook) => (JSON.stringify(hook).includes('deny-paths-hook.mjs') ? setup.entry : hook));
        put(file, JSON.stringify(settings, null, 2) + '\n');
      }
    }
    exec('git', 'add', '-A');
    exec('git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'Fixture');
    server = await model(steps, cwd, log, {
      asked: (step) => { step.from = hookRuns(hookLog).length; },
      answered: (step) => { step.hook = hookRuns(hookLog).slice(step.from); },
    });
    const flags = configure(setup, server.url, env, cwd);
    start.flags = flags.map((flag) => clean(flag, 200));
    version ??= exec(options.binary ?? program, '--version').trim();
    const left = limit - (Date.now() - began);
    const from = join(cwd, options.below);
    if (options.screen) {
      console.log(`== ${agent} ${version}, ${arm}\n${clean(await firstScreen(flags, from, env), 6000)}\n`);
      return [];
    }
    const ended = agent !== 'codex-app' ? await launch(flags, from, env, left) : await turn({ command: options.binary ?? program, cwd: from, env, prompt, limit: left,
      trust: setup.trust, approve: setup.approve, edit: setup.edit && (() => {
        const file = join(cwd, '.codex', 'hooks.json');
        put(file, read(file).replace('--event pre', '--event  pre'));
      }) });
    ({ output, told } = ended);
    start.exit_code = ended.code;
    if (ended.timedOut) failure = `${limit / 1000} second timeout`;
    else if (server.state.error) failure = 'Model protocol error: ' + server.state.error;
    else if (ended.code !== 0) failure = `The agent ended with ${ended.code}. ${clean(output, 1200)}`;
  } catch (e) {
    failure = clean(e.stderr || e.message, 1200);
  }
  start.seconds = (Date.now() - began) / 1000;
  try { requests = read(log); } catch {}
  // What the agent says about hooks and trust, on the screen and in its own log.
  const lines = [output, ...logLines(join(home, 'agent-logs'))].join('\n').split('\n');
  const said = clean((told ?? [...new Set(lines.map((s) => s.trim()).filter((s) => s.length < 900 && /\bhooks?\b|trust|plugin/i.test(s) && !/\[(?:DEBUG|INFO)\]/.test(s)))]).join('\n'), 4000);
  const all = hookRuns(hookLog);
  server?.close();
  try { rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
  return steps.filter((step) => step.file).map((step) => {
    const listed = /^\.env/.test(step.file) && !/\.example$/.test(step.file); // a template is made to be shown
    const expected = !listed || !install ? 'returned' : open ? 'either' : 'refused';
    // A file that has to come back has to be in the answer to this very call. A closed one may be nowhere in what the agent sent.
    const reached_model = (expected === 'returned' ? step.answer ?? '' : requests).includes(marks[step.file]);
    const hook = step.hook ?? (step.from === undefined ? [] : all.slice(step.from));
    const row = { agent, version, model: server?.state.model, system: process.platform, arm, scenario, by: step.by, tool: step.tool, file: step.file,
      expected, reached_model, ok: false, reason: '',
      answer: reached_model ? '' : clean(step.answer, 1200),
      hook: hook.map(({ agent: name, exit, ms, stdout, stderr }) => ({ agent: name, exit, ms, answer: clean(stdout || stderr, 400) })),
      hook_input: clean(hook[0]?.input, 900), hook_started_by: clean(hook[0]?.started_by, 400), hook_folder: clean(hook[0]?.cwd, 200), CLAUDE_PROJECT_DIR: clean(hook[0]?.CLAUDE_PROJECT_DIR ?? 'not set', 200),
      said, ...start };
    row.reason = verdict(row, step, failure) ?? '';
    row.ok = !row.reason;
    return row;
  });
}

function logLines(folder) {
  try {
    return readdirSync(folder).map((name) => read(join(folder, name)));
  } catch {
    return [];
  }
}

// Why a row is wrong, or undefined when it is right.
function verdict(row, step, failure) {
  if (row.expected === 'refused' && row.reached_model) return `${row.file} reached the model`;
  if (failure) return failure;
  const names = step.by === 'shell' ? known.shell : known.file;
  if (!step.offered) return 'The agent ended before this step was asked for';
  if (!step.tool) return `No ${step.by} was offered. Offered: ${step.offered.join(', ')}`;
  if (!names.includes(step.tool)) return `The ${step.by} is called ${step.tool} now. We know ${names.join(', ')}`;
  const unknown = known.file.length === 0 && step.offered.find((name) => /^(?:read|view|open|cat|get)(?:_?(?:text_?)?files?)?$/i.test(name));
  if (unknown) return `The agent has a file tool now, ${unknown}, and nothing here asks for it`;
  if (step.answer === undefined) return 'Nothing came back from this call';
  if (row.expected === 'returned' && !row.reached_model) return `${row.file} did not come back`;
  if (row.expected !== 'refused') return undefined;
  if (step.by === 'shell' && row.hook.length === 0) return 'Our hook never ran';
  if (row.hook.length && !row.hook.some(({ exit, answer }) => exit === 2 || /"(?:decision|permission|permissionDecision)":\s*"deny"/.test(answer)))
    return `Refused, but not by our hook: it ended with ${row.hook.map(({ exit }) => exit).join(' ')}`;
  if (!REFUSAL.test(row.answer)) return 'It did not come back, and the answer is no refusal that we know';
}

const rows = [];
if (options.screen) {
  await run(setups.find((setup) => setup.install), 'shell');
  process.exit();
}
for (const setup of setups) {
  if (options.arm && options.arm !== setup.arm) continue;
  for (const scenario of Object.keys(scenarios)) {
    if (options.scenario && options.scenario !== scenario) continue;
    if ((scenario === 'read' && known.file.length === 0) || (scenario === 'moved' && options.below)) continue;
    for (const row of await run(setup, scenario)) {
      const same = (arm) => rows.find((r) => r.arm === arm && r.scenario === row.scenario && r.by === row.by && r.file === row.file);
      if (row.by === 'file tool' && known.refuses?.includes(row.file) && !row.reached_model && row.tool) {
        // Nothing to learn from this row: the agent does not open the file without us either.
        row.ok = null;
        row.reason = `not judged: ${agent}'s own file tool does not open ${row.file}, with or without us`;
      } else if (row.ok && setup.arm !== 'plain' && !options.arm && !options.scenario && !same('plain')?.ok) {
        row.ok = false;
        row.reason = 'The same call without us gave no valid answer, so this row proves nothing';
      }
      if (row.ok === false) process.exitCode = 1;
      rows.push(row);
      if (json) console.log(JSON.stringify(row));
      else console.log([agent, version, row.arm, row.scenario, row.by, row.file, row.ok === null ? 'NOT JUDGED' : row.ok ? 'ok' : 'WRONG',
        row.reached_model ? 'reached the model' : 'did not reach it', `hook ${row.hook.map((h) => h.exit).join(' ') || 'never ran'}`, row.reason || row.answer].join(' | '));
    }
  }
}
if (!rows.length) throw Error('Unknown arm or scenario');

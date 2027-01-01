#!/usr/bin/env node
// test-install.mjs: what `init --hooks` writes for the coding agents, and where it must write nothing. Each case has a home
// folder of its own. scripts/agents starts the real programs; this one is quick and needs nothing but Node and git.
import './own-git.mjs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-install-')));
let wrong = 0;
let checks = 0;
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}${detail ? `\n    ${String(detail).trim().slice(0, 900).replace(/\n/g, '\n    ')}` : ''}`);
};
// Without the folders that hold another agent's program, so that a case finds only the agents it put there.
const PLAIN_PATH = (process.env.PATH || '').split(path.delimiter).filter((folder) => !['agy', 'antigravity', 'copilot', 'cursor', 'cursor-agent', 'gemini']
  .some((name) => ['', '.cmd', '.exe'].some((end) => fs.existsSync(path.join(folder, name + end))))).join(path.delimiter);
const place = (name) => {
  const home = path.join(root, name);
  const dir = path.join(home, 'code/app');
  fs.mkdirSync(dir, { recursive: true });
  const env = { ...process.env, PATH: PLAIN_PATH, HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, 'none') };
  const cli = (cwd, ...args) => {
    const r = spawnSync(process.execPath, [CLI, ...args], { cwd, env, encoding: 'utf8' });
    return { exit: r.status, out: `${r.stdout}${r.stderr}` };
  };
  const put = (rel, text) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  };
  const json = (rel) => JSON.parse(fs.readFileSync(path.join(dir, rel), 'utf8'));
  return { home, dir, cli, put, json, has: (rel) => fs.existsSync(path.join(dir, rel)) };
};

// The JSON in what a command printed, with what it wrote to its error output around it.
const jsonIn = (out) => JSON.parse(/^\{[\s\S]*?^\}/m.exec(out)?.[0] || '{}');

// PART=2/3 runs every third group of checks, starting with the second, so that the groups can run side by side.
const [part, parts] = (process.env.PART || '1/1').split('/').map(Number);
let groups = 0;
const group = async (checksOf) => {
  groups += 1;
  if ((groups - 1) % parts === part - 1) await checksOf();
};

// eslint . and prettier --check . read the files that an install writes as well.
await group(async () => {
  for (const [name, text] of [['lines', 'dist\n!dist/keep.js\n'], ['last line without an end', 'dist'], ['Windows line ends', 'dist\r\ncoverage\r\n'], ['empty', '']]) {
    const p = place(`prettier-${name.replace(/\W+/g, '-')}`);
    fs.mkdirSync(path.join(p.dir, '.git'));
    p.put('.prettierignore', text);
    p.cli(p.dir, 'init', '--hooks', '--agent', 'claude,opencode');
    const now = fs.readFileSync(path.join(p.dir, '.prettierignore'), 'utf8');
    is(`.prettierignore, ${name}: the files that sync writes again stand in it, above the project's own lines`, /^# guards-md:start\r?\n(?:#.*\r?\n)?\.guards\/\r?\n\.opencode\/plugins\/guards-md-deny-paths\.js\r?\n# guards-md:end\r?\n/.test(now) && now.endsWith(text), now);
    is(`.prettierignore, ${name}: sync --check has nothing to say`, p.cli(p.dir, 'sync', '--check').exit === 0);
    fs.writeFileSync(path.join(p.dir, '.prettierignore'), text);
    is(`.prettierignore, ${name}: sync --check names it when our lines are gone`, /\.prettierignore/.test(p.cli(p.dir, 'sync', '--check').out));
    p.cli(p.dir, 'sync');
    const r = p.cli(p.dir, 'uninstall');
    is(`.prettierignore, ${name}: uninstall gives it back byte for byte`, r.exit === 0 && fs.readFileSync(path.join(p.dir, '.prettierignore'), 'utf8') === text, r.out);
  }
  const p = place('prettier-none');
  fs.mkdirSync(path.join(p.dir, '.git'));
  const plain = p.cli(p.dir, 'init', '--hooks', '--agent', 'claude');
  is('no .prettierignore is made', !p.has('.prettierignore') && !/Prettier/.test(plain.out), plain.out);
  p.put('.prettierrc', '{}\n');
  is('a project with Prettier and no .prettierignore is told which line keeps it off the check', /\.guards\//.test(/.*Prettier.*/.exec(p.cli(p.dir, 'install-hooks', '--agent', 'claude').out)?.[0] || ''));
  const check = fs.readFileSync(path.join(p.dir, '.guards/deny-paths-hook.mjs'), 'utf8').split('\n');
  is('ESLint is kept off the check by a mark that always has something to cover', /^\/\* eslint max-lines: \["error", \d+\] \*\/$/.test(check[1]) && check[2] === '/* eslint-disable */' && Number(/\d+/.exec(check[1])[0]) > 3, check.slice(0, 4).join('\n'));
  // prettier --write puts empty lines around a comment, and wraps with proseWrap: always.
  const said = fs.readFileSync(path.join(p.dir, 'AGENTS.md'), 'utf8');
  for (const [how, text] of [['empty lines', said.replace('\n## Guardrails', '\n\n## Guardrails').replace('\n<!-- guards-md:end', '\n\n<!-- guards-md:end')], ['wrapped lines', said.replace(/ in this repository: do not open them, /, ' in this repository: do not\n  open them, ')]]) {
    p.put('AGENTS.md', text);
    is(`a formatter's ${how} in our block of AGENTS.md stay`, text !== said && p.cli(p.dir, 'sync', '--check').exit === 0 && p.cli(p.dir, 'sync').exit === 0 && fs.readFileSync(path.join(p.dir, 'AGENTS.md'), 'utf8') === text);
  }
});

await group(async () => {
  const p = place('home');
  const own = '{\n  "model": "opus"\n}\n';
  fs.mkdirSync(path.join(p.home, '.claude'));
  fs.writeFileSync(path.join(p.home, '.claude/settings.json'), own);
  for (const cwd of [p.home, path.dirname(p.home)]) {
    const r = p.cli(cwd, 'init', '--hooks');
    is('init --hooks in the home folder, or above it, is refused', r.exit === 1 && /home folder/.test(r.out), r.out);
  }
  is('and writes nothing there', fs.readFileSync(path.join(p.home, '.claude/settings.json'), 'utf8') === own && !fs.existsSync(path.join(p.home, '.guards')) && !fs.existsSync(path.join(p.home, 'GUARDS.md')), fs.readdirSync(p.home).join(' '));
  is('a repository inside the home folder is fine', p.cli(p.dir, 'init', '--hooks').exit === 0);
});

await group(async () => {
  const p = place('agents');
  const r = p.cli(p.dir, 'init', '--hooks');
  is('Codex: the hook refuses when it cannot start', p.json('.codex/hooks.json').hooks.PreToolUse[0].hooks[0].onFailure === 'block');
  is('Codex: the installer says that the hook has to be approved', /\/hooks/.test(r.out) && /--yolo/.test(r.out), r.out);
  const doctor = p.cli(p.dir, 'doctor');
  is('Codex: doctor says that nobody has approved it', doctor.exit === 0 && /NOT APPROVED yet on this computer/.test(doctor.out), doctor.out);
  {
    // As Codex 0.180 writes it when a person approves the hook in /hooks.
    const file = path.join(p.dir, '.codex/hooks.json');
    const [{ matcher, hooks: [hook] }] = p.json('.codex/hooks.json').hooks.PreToolUse;
    const command = (process.platform === 'win32' && hook.commandWindows) || hook.command;
    const sum = (one) => createHash('sha256').update(JSON.stringify({ event_name: 'pre_tool_use', hooks: [{ async: false, command: one, onFailure: 'block', timeout: 600, type: 'command' }], matcher })).digest('hex');
    const write = (more) => fs.writeFileSync(path.join(p.home, '.codex/config.toml'), `model = "x"\n\n[hooks.state.${JSON.stringify(`${file}:pre_tool_use:0:0`)}]\n${more}\n\n[projects."/x"]\ntrust_level = "trusted"\n`);
    fs.mkdirSync(path.join(p.home, '.codex'), { recursive: true });
    const said = () => JSON.parse(p.cli(p.dir, 'doctor', '--json').out).agents.find((a) => a.agent === 'codex').approval;
    write(`enabled = true\ntrusted_hash = "sha256:${sum(command)}"`);
    is('Codex: doctor sees the approval', said() === 'approved' && /approved in Codex on this computer/.test(p.cli(p.dir, 'doctor').out), said());
    is('Codex: the installer does not ask for it again', !/open \/hooks/.test(p.cli(p.dir, 'init', '--hooks').out));
    write(`enabled = true\ntrusted_hash = "sha256:${sum('node old.mjs')}"`);
    is('Codex: doctor sees that the hook has changed since', said() === 'changed', said());
    write(`enabled = false\ntrusted_hash = "sha256:${sum(command)}"`);
    is('Codex: doctor sees that it is switched off', said() === 'off', said());
    fs.rmSync(path.join(p.home, '.codex'), { recursive: true });
  }
  is('Claude Code: no Write(path) rules, which it warns about at every start', p.json('.claude/settings.json').permissions.deny.every((x) => !x.startsWith('Write(')));
  is('OpenCode: no settings file, which OpenCode 1 and 2 read differently', !p.has('.opencode/opencode.json'));
  const deny = p.json('.claude/settings.json').permissions.deny;
  // With Claude Code's sandbox on, each Read rule with ** costs time at every command, so there is none (scripts/agents/speed.mjs).
  is('Claude Code: .env itself has a native rule, and no Read rule looks through the whole project', deny.includes('Read(./.env)') && deny.includes('Edit(**/.env)') && !deny.some((r) => /^Read\(.*\*\*/.test(r)), deny.join(' '));
  {
    const dry = place('dry-run');
    dry.cli(dry.dir, 'init', '--hooks');
    const file = path.join(dry.dir, 'GUARDS.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('mode: enforce', 'mode: dry-run'));
    dry.cli(dry.dir, 'sync');
    const rules = dry.json('.claude/settings.json').permissions.deny;
    is('mode: dry-run leaves Claude Code no rule that refuses a listed file', !rules.some((x) => /\.env|\.pem|id_/.test(x)), rules.filter((x) => /\.env|\.pem|id_/.test(x)).join(' '));
    is('and keeps the rules that stop the agent editing the policy', rules.includes('Edit(./GUARDS.md)'));
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('mode: dry-run', 'mode: enforce'));
    dry.cli(dry.dir, 'sync');
    is('back in enforce mode the rules return', dry.json('.claude/settings.json').permissions.deny.includes('Edit(**/.env)'));
  }
  is('Claude Code: .env.production is closed by a native rule, and .env.example is opened again behind it', deny.includes('Edit(**/.env.*)') && deny.indexOf('Edit(!.env.example)') > deny.indexOf('Edit(**/.env.*)') && deny.includes('Edit(!.env.example)'), deny.filter((x) => /\.env\./.test(x)).join(' '));
  const both = place('git-beside');
  both.cli(both.dir, 'init', '--hooks', '--git');
  is('init --hooks --git installs the agents as well as the git hooks', both.has('.claude/settings.json') && both.has('.codex/hooks.json'));
  const alone = place('git-alone');
  alone.cli(alone.dir, 'init');
  alone.cli(alone.dir, 'install-hooks', '--agent', 'git');
  is('install-hooks --agent git installs the git hooks alone', !alone.has('.claude/settings.json') && alone.has('.guards/deny-paths-hook.mjs'));

  p.put('.env', 'KEY=made-up\n');
  p.put('src/index.js', 'export {};\n');
  const plugin = (await import(pathToFileURL(path.join(p.dir, '.opencode/plugins/guards-md-deny-paths.js')).href)).default;
  const refused = async (f) => {
    try {
      await f();
      return '';
    } catch (e) {
      return e.message;
    }
  };
  const back = process.cwd();
  process.chdir(p.dir);
  const one = (await plugin.server())['tool.execute.before'];
  let two;
  await plugin.setup({ tool: { hook: async (name, f) => { two = name === 'execute.before' ? f : undefined; } } });
  for (const [version, ask] of [['1', (tool, args) => one({ tool }, { args })], ['2', (tool, input) => two({ tool, input })]]) {
    is(`OpenCode ${version}: reading .env is refused`, /GUARDS\.md/.test(await refused(() => ask('read', { filePath: '.env' }))));
    is(`OpenCode ${version}: cat .env is refused`, /GUARDS\.md/.test(await refused(() => ask(version === '1' ? 'bash' : 'shell', { command: 'cat .env' }))));
    is(`OpenCode ${version}: ordinary calls go through`, (await refused(() => ask('read', { filePath: 'src/index.js' }))) === '');
  }
  const PATH = process.env.PATH;
  process.env.PATH = path.join(p.home, 'empty');
  is('OpenCode: without Node on the PATH the call is refused, with the reason', /could not run.*Node 18/.test(await refused(() => one({ tool: 'read' }, { args: { filePath: 'src/index.js' } }))));
  process.env.PATH = PATH;
  process.chdir(back);
});

await group(async () => {
  // What 1.3.2 wrote: OpenCode 2 rules, on which OpenCode 1 does not start.
  const p = place('upgrade');
  p.cli(p.dir, 'init', '--hooks');
  const ours = [{ action: 'read', resource: '*/.env', effect: 'deny' }, { action: 'edit', resource: '.guards/*', effect: 'deny' }];
  const managed = p.json('.guards/managed.json');
  const before = (createdByUs, extra) => {
    p.put('.opencode/opencode.json', JSON.stringify({ $schema: 'https://opencode.ai/config.json', ...extra, permissions: [...(extra.permissions || []), ...ours] }));
    p.put('.guards/managed.json', JSON.stringify({ ...managed, openCodePermissions: ours.map((r) => `${r.action}:${r.resource}:${r.effect}`), createdFiles: [...managed.createdFiles, ...(createdByUs ? ['.opencode/opencode.json'] : [])] }));
  };
  before(true, {});
  p.cli(p.dir, 'sync');
  is('sync takes away the settings file that 1.3.2 made', !p.has('.opencode/opencode.json'));
  before(false, { theme: 'x', permissions: [{ action: 'shell', resource: 'rm *', effect: 'deny' }] });
  p.cli(p.dir, 'sync');
  is('in a file of the user only our rules go', JSON.stringify(p.json('.opencode/opencode.json')) === JSON.stringify({ $schema: 'https://opencode.ai/config.json', theme: 'x', permissions: [{ action: 'shell', resource: 'rm *', effect: 'deny' }] }), JSON.stringify(p.json('.opencode/opencode.json')));
  before(true, {});
  p.cli(p.dir, 'uninstall');
  is('uninstall takes it away as well', !p.has('.opencode/opencode.json') && !p.has('.opencode/plugins/guards-md-deny-paths.js'));
});

await group(async () => {
  // A project is the same after uninstall as before init --hooks, but for GUARDS.md and the line in AGENTS.md's place.
  const p = place('leaves-nothing');
  p.put('package.json', '{}\n');
  p.put('.claude/settings.json', '{\n  "model": "opus"\n}\n');
  const list = () => spawnSync('find', ['.', '-not', '-path', './.git/*', '-not', '-name', '.git'], { cwd: p.dir, encoding: 'utf8' }).stdout.split('\n').filter(Boolean).sort().join(' ');
  const before = list();
  const r = p.cli(p.dir, 'init', '--all-agents');
  is('the installer ends by saying how to try, change and remove it', /npx guards-md doctor/.test(r.out) && /npx guards-md uninstall/.test(r.out) && /deny_paths in GUARDS\.md/.test(r.out), r.out.slice(-500));
  p.cli(p.dir, 'uninstall');
  const after = list().split(' ').filter((f) => !before.split(' ').includes(f));
  is('uninstall leaves GUARDS.md and nothing else of ours', after.join(' ') === './GUARDS.md', after.join(' '));
  is('and the project\'s own settings are as they were', JSON.stringify(p.json('.claude/settings.json')) === '{"model":"opus"}');
});

await group(async () => {
  const p = place('comments');
  const own = '{\n  // our own file, with a comment\n  "theme": "x"\n}\n';
  p.put('.opencode/opencode.json', own);
  is('a user\'s opencode.json with comments is no obstacle and stays as it was', p.cli(p.dir, 'init', '--hooks').exit === 0 && fs.readFileSync(path.join(p.dir, '.opencode/opencode.json'), 'utf8') === own);
});

await group(async () => {
  // What an agent runs before each tool, on a machine without Node and in a checkout without the hook file.
  const p = place('teammate');
  p.cli(p.dir, 'init', '--hooks');
  const windows = process.platform === 'win32';
  const line = (file) => p.json(file).hooks.PreToolUse[0].hooks[0];
  // On Windows Claude Code starts a hook in Git's bash, and Codex starts the line that is written for Windows.
  const bash = windows ? path.join(process.env.ProgramFiles, 'Git', 'bin', 'bash.exe') : '/bin/sh';
  const system = windows ? { SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec, PATHEXT: process.env.PATHEXT } : {};
  const ask = (hook, env, input = '{"tool_name":"Read","tool_input":{"file_path":"README.md"}}') => {
    const own = windows && hook.commandWindows;
    const r = spawnSync(own ? process.env.ComSpec : bash, own ? ['/d', '/s', '/c', `"${own}"`] : ['-c', hook.command], { cwd: p.dir, env: { ...system, CLAUDE_PROJECT_DIR: p.dir, ...env }, input, encoding: 'utf8', windowsVerbatimArguments: Boolean(own) });
    return { exit: r.status, said: r.stderr };
  };
  const empty = path.join(p.home, 'no-node');
  fs.mkdirSync(empty);
  for (const [agent, file] of [['Claude Code', '.claude/settings.json'], ['Codex', '.codex/hooks.json']]) {
    const here = ask(line(file), { PATH: process.env.PATH });
    is(`${agent}: with Node and the hook file an ordinary call goes through`, here.exit === 0, here.said);
    const noNode = ask(line(file), { PATH: empty });
    is(`${agent}: without Node the hook fails, which refuses the call, and says that node is missing`, noNode.exit !== 0 && /node.*(?:not found|not recognized)/.test(noNode.said) && p.json(file).hooks.PreToolUse[0].hooks[0].onFailure === 'block', `${noNode.exit} ${noNode.said}`);
  }
  fs.renameSync(path.join(p.dir, '.guards/deny-paths-hook.mjs'), path.join(p.dir, '.guards/away.mjs'));
  const gone = ask(line('.claude/settings.json'), { PATH: process.env.PATH });
  is('without the hook file it refuses as well, and says in one line what is missing', gone.exit === 2 && /^GUARDS\.md: no \.guards in this branch\.[^\n]*\n$/.test(gone.said), `${gone.exit} ${gone.said}`);
});

await group(async () => {
  // A person folds their own hook into our group. sync and uninstall take out ours and nothing else.
  const p = place('own-hook-in-our-group');
  p.cli(p.dir, 'init', '--hooks');
  const own = { type: 'command', command: './scripts/audit-log.sh' };
  for (const file of ['.claude/settings.json', '.codex/hooks.json']) {
    const c = p.json(file);
    c.hooks.PreToolUse[0].hooks.push(own);
    p.put(file, JSON.stringify(c, null, 2));
  }
  p.cli(p.dir, 'sync');
  const kept = (file) => p.has(file) && JSON.stringify(p.json(file)).includes('audit-log.sh');
  is('sync keeps a hook of the user that shares our group', kept('.claude/settings.json') && kept('.codex/hooks.json'));
  is('and ours is there once', p.json('.claude/settings.json').hooks.PreToolUse.flatMap((g) => g.hooks).filter((h) => h.command.includes('.guards/deny-paths-hook.mjs')).length === 1);
  p.cli(p.dir, 'uninstall');
  is('uninstall keeps it too, and the file with it', kept('.claude/settings.json') && kept('.codex/hooks.json') && !JSON.stringify(p.json('.claude/settings.json')).includes('deny-paths-hook'));
});

await group(async () => {
  // A second clone: the note of what is ours travels with the repository.
  const p = place('second-clone');
  p.put('.claude/settings.json', JSON.stringify({ permissions: { deny: ['Read(./drafts/**)'] } }));
  p.cli(p.dir, 'init', '--hooks');
  is('the note of what was installed is not kept out of git', !fs.readFileSync(path.join(p.dir, '.guards/.gitignore'), 'utf8').includes('managed.json') && p.has('.guards/managed.json'));
  // 1.3.2 and earlier did keep it out, and wrote three rules for each path behind the user's own: such a clone has no note at all.
  fs.rmSync(path.join(p.dir, '.guards/managed.json'));
  const c = p.json('.claude/settings.json');
  const old = ['.env', '.env.*', '*.pem', '*.key', '*id_rsa*', '*id_ed25519*', '*id_ecdsa*'].flatMap((x) => [`**/${x}`, `./${x}`]).flatMap((x) => [`Read(${x})`, `Edit(${x})`, `Write(${x})`]);
  const kept = ['./GUARDS.md', '**/GUARDS.md', './guards.lock', '**/guards.lock', './.guards/**', './.claude/settings.json'].flatMap((x) => [`Edit(${x})`, `Write(${x})`]);
  c.permissions.deny = ['Read(./drafts/**)', ...old, ...kept];
  p.put('.claude/settings.json', JSON.stringify(c, null, 2));
  p.cli(p.dir, 'uninstall');
  const left = p.json('.claude/settings.json').permissions?.deny || [];
  is('uninstall in a clone without the note still takes our rules out, old forms included', left.length === 1 && left[0] === 'Read(./drafts/**)', left.join(' '));
});

await group(async () => {
  const p = place('below-the-top');
  const git = (...a) => spawnSync('git', a, { cwd: p.dir, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: path.join(p.home, 'none') } });
  git('init', '-q');
  p.put('packages/api/.env', 'KEY=made-up\n');
  const api = path.join(p.dir, 'packages/api');
  const no = p.cli(api, 'init', '--hooks');
  is('init --hooks in a folder below the top of a repository is refused, with the reason', no.exit === 1 && /inside the repository at/.test(no.out) && /--subfolder/.test(no.out), no.out);
  is('and writes nothing there', !fs.existsSync(path.join(api, 'GUARDS.md')) && !fs.existsSync(path.join(api, '.guards')));
  const yes = p.cli(api, 'init', '--hooks', '--subfolder');
  is('with --subfolder it installs', yes.exit === 0 && fs.existsSync(path.join(api, '.claude/settings.json')), yes.out);
  const codex = JSON.parse(fs.readFileSync(path.join(api, '.codex/hooks.json'), 'utf8')).hooks.PreToolUse[0].hooks[0].command;
  is('and Codex is pointed at the hook in that folder, from the top', codex.includes('/packages/api/.guards/deny-paths-hook.mjs'), codex);
  const doctor = p.cli(api, 'doctor');
  is('doctor says that an agent started at the top is not covered', /is not covered by what is installed here/.test(doctor.out), doctor.out);
});

await group(async () => {
  // An install that stopped half way: the files are there, our hook is not in them.
  const p = place('not-wired');
  p.cli(p.dir, 'init');
  p.put('.claude/settings.json', '{\n  "model": "opus"\n}\n');
  const doctor = p.cli(p.dir, 'doctor');
  is('doctor does not call an agent wired whose settings lack our hook', /Set up: +no agent/.test(doctor.out) && /Nothing is refused yet/.test(doctor.out), doctor.out);
});

await group(async () => {
  const p = place('aider');
  const own = 'model: sonnet\nread:\n  - CONVENTIONS.md\nlint-cmd: "npx eslint --fix"\n';
  p.put('.aider.conf.yml', own);
  const r = p.cli(p.dir, 'init', '--hooks');
  is('an Aider file with its own read and lint-cmd is left as it is, and the note says what to add', fs.readFileSync(path.join(p.dir, '.aider.conf.yml'), 'utf8') === own && /already sets read and lint-cmd/.test(r.out), r.out.slice(-400));
});

await group(async () => {
  // What 1.5.1 wrote for the agents whose line is another one now: some went on when their hook failed, and none of them knew the copy in the git
  // folder. sync puts today's line in its place, and doctor and uninstall know both.
  const p = place('lines-of-151');
  const agents = ['gemini', 'windsurf', 'cline', 'cursor', 'copilot', 'antigravity'];
  p.cli(p.dir, 'init', '--hooks', '--agent', agents.join());
  const files = ['.gemini/settings.json', '.windsurf/hooks.json', '.clinerules/hooks/PreToolUse', '.cursor/hooks.json', '.github/hooks/guards-md.json', '.agents/hooks.json'];
  const read = () => files.map((rel) => fs.readFileSync(path.join(p.dir, rel), 'utf8'));
  const today = read();
  const line = (agent, folder = '') => `node ${folder}.guards/deny-paths-hook.mjs --agent ${agent} --event pre`;
  const earlier = today.map((text, i) => (agents[i] === 'cline' ? [...text.split('\n').slice(0, 4), 'exec node "$ROOT/.guards/deny-paths-hook.mjs" --agent cline --event pre', ''].join('\n')
    : text.replace(/ node -e [^|]*\|\|(?= printf)/, '').replace(' && exit 0"', '"').replace(/node -e .*?"( \.guards\/deny-paths-hook\.mjs --agent \w+ --event \w+)(?: ; exit [^"]*)?/g, 'node$1')));
  const back = () => files.forEach((rel, i) => p.put(rel, earlier[i]));
  is('their lines are others than those of 1.5.1', today.every((text, i) => text !== earlier[i]) && [`"command": "${line('gemini')}"`, `"command": "${line('windsurf')}"`, 'exec node', `"command": "${line('cursor')}"`, `"powershell": "${line('copilot')}"`, `"command": "${line('antigravity', '../')} || printf '{`].every((text, i) => earlier[i].includes(text)), earlier.join('\n'));
  back();
  const seen = jsonIn(p.cli(p.dir, 'doctor', '--json').out).agents || [];
  is('doctor knows the lines of 1.5.1', agents.every((agent) => seen.some((a) => a.agent === agent && a.configured)), JSON.stringify(seen));
  is('sync brings the lines of 1.5.1 up to date', p.cli(p.dir, 'sync').exit === 0 && read().every((text, i) => text === today[i]), read().join('\n'));
  back();
  const r = p.cli(p.dir, 'uninstall');
  is('uninstall takes the lines of 1.5.1 out', r.exit === 0 && files.every((rel) => !p.has(rel)), r.out);
});

await group(async () => {
  // Whose hook is it. A command of the user's that only mentions our file stays; so does their hook in a Gemini group.
  const p = place('whose-hook');
  p.put('.claude/settings.json', JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: './scripts/audit.sh .guards/deny-paths-hook.mjs' }] }] } }));
  p.cli(p.dir, 'init', '--hooks');
  p.cli(p.dir, 'install-hooks', '--agent', 'gemini');
  const g = p.json('.gemini/settings.json');
  g.hooks.BeforeTool[0].hooks.push({ name: 'audit', type: 'command', command: './audit.sh' });
  p.put('.gemini/settings.json', JSON.stringify(g, null, 2));
  p.cli(p.dir, 'sync');
  is('a command that only mentions the hook file survives init and sync', JSON.stringify(p.json('.claude/settings.json')).includes('./scripts/audit.sh'));
  const q = place('gemini-direct');
  q.cli(q.dir, 'init');
  q.cli(q.dir, 'install-hooks', '--agent', 'gemini');
  const g2 = q.json('.gemini/settings.json');
  g2.hooks.BeforeTool[0].hooks.push({ name: 'audit', type: 'command', command: './audit.sh' });
  q.put('.gemini/settings.json', JSON.stringify(g2, null, 2));
  q.cli(q.dir, 'uninstall');
  is('uninstall keeps a hook of the user in a Gemini group', q.has('.gemini/settings.json') && JSON.stringify(q.json('.gemini/settings.json')).includes('./audit.sh') && !JSON.stringify(q.json('.gemini/settings.json')).includes('deny-paths-hook'));
  p.cli(p.dir, 'uninstall');
  is('and uninstall keeps the mentioning command', p.has('.claude/settings.json') && JSON.stringify(p.json('.claude/settings.json')).includes('./scripts/audit.sh'));
});

await group(async () => {
  // Without a word about agents a project is set up for the three usual ones, for those it has files of, and for those on this computer.
  const p = place('on-this-computer');
  const bare = p.cli(p.dir, 'init', '--hooks');
  is('on a computer without other agents the three usual ones are set up', !['.cursor', '.agents', '.clinerules'].some(p.has) && !/Cursor|Antigravity|Cline/.test(bare.out), bare.out);
  const q = place('with-others');
  for (const at of ['.gemini/antigravity', '.cursor', '.vscode/extensions/saoudrizwan.claude-dev-3.40.0']) fs.mkdirSync(path.join(q.home, at), { recursive: true });
  const r = q.cli(q.dir, 'init', '--hooks');
  is('Antigravity, Cline and Cursor are set up where they are on this computer, and that is said', q.has('.agents/hooks.json') && q.has('.cursor/hooks.json') && /Antigravity, Cline and Cursor are set up because they are on this computer\. To choose yourself: npx guards-md init --hooks --agent claude,codex,opencode/.test(r.out), r.out);
  const chosen = place('chosen');
  fs.mkdirSync(path.join(chosen.home, '.cursor'), { recursive: true });
  const c = chosen.cli(chosen.dir, 'init', '--hooks', '--agent', 'claude');
  is('agents that are named are the only ones', chosen.has('.claude/settings.json') && !chosen.has('.cursor') && !chosen.has('.codex') && !/on this computer/.test(c.out), c.out);
});

await group(async () => {
  // A clone that never had the note (1.3.2 kept it out of git): uninstall says what it took for ours and leaves no empty files.
  const p = place('no-note');
  p.cli(p.dir, 'init', '--hooks');
  fs.rmSync(path.join(p.dir, '.guards/managed.json'));
  p.put('.opencode/opencode.json', JSON.stringify({ $schema: 'https://opencode.ai/config.json', permissions: [{ action: 'read', resource: '*/.env', effect: 'deny' }, { action: 'edit', resource: '.guards/*', effect: 'deny' }] }));
  const check = p.cli(p.dir, 'sync', '--check');
  is('sync --check says that the note is missing', check.exit === 1 && /managed\.json/.test(check.out), check.out);
  const r = p.cli(p.dir, 'uninstall');
  const left = spawnSync('find', ['.', '-type', 'f'], { cwd: p.dir, encoding: 'utf8' }).stdout.split('\n').filter(Boolean).sort().join(' ');
  is('without the note uninstall still leaves only GUARDS.md', left === './GUARDS.md', left);
  is('and says which rules it took for ours', /holds no note of what was installed/.test(r.out) && /Edit\(\*\*\/\.env\)/.test(r.out), r.out.slice(-500));
});

await group(async () => {
  const p = place('opencode-own');
  p.cli(p.dir, 'init', '--hooks');
  const managed = p.json('.guards/managed.json');
  p.put('.opencode/opencode.json', JSON.stringify({ $schema: './team-schema.json', permissions: [{ action: 'read', resource: '*/.env', effect: 'deny' }] }));
  p.put('.guards/managed.json', JSON.stringify({ ...managed, openCodePermissions: ['read:*/.env:deny'], createdFiles: [...managed.createdFiles, '.opencode/opencode.json'] }));
  p.cli(p.dir, 'sync');
  is('an opencode.json whose $schema the user changed is kept', p.has('.opencode/opencode.json') && p.json('.opencode/opencode.json').$schema === './team-schema.json' && !p.json('.opencode/opencode.json').permissions);
  const q = place('opencode-foreign-plugin');
  const own = 'export default { id: "mine", async server() { return {}; } };\n';
  q.put('.opencode/plugins/guards-md-deny-paths.js', own);
  const r = q.cli(q.dir, 'init', '--hooks');
  is('a file of the user at our plugin name is left as it is, and the installer says so', fs.readFileSync(path.join(q.dir, '.opencode/plugins/guards-md-deny-paths.js'), 'utf8') === own && /is not the plugin this tool writes/.test(r.out), r.out.slice(-300));
  q.cli(q.dir, 'uninstall');
  is('and uninstall does not delete it', q.has('.opencode/plugins/guards-md-deny-paths.js'));
});

await group(() => {
  const p = place('opencode-plugin-of-1.5.1');
  const plugin = '.opencode/plugins/guards-md-deny-paths.js';
  const read = () => fs.readFileSync(path.join(p.dir, plugin), 'utf8');
  p.cli(p.dir, 'init', '--hooks', '--agent', 'opencode');
  const now = read();
  is('what the plugin exports has a name, as eslint-config-next asks', /\nexport default \w+;\n$/.test(now), now.slice(-200));
  const before = now.replace('const plugin = {', 'export default {').replace('export default plugin;\n', '');
  is('that is the text of 1.5.1, to the letter', createHash('sha256').update(before).digest('hex') === '92b8e8c1c31373e08fb682879879d9add10d858faf4fbc0bad3ff2635f0c762d', before);
  p.put(plugin, before);
  const r = p.cli(p.dir, 'sync');
  is('sync writes the plugin of 1.5.1 again', read() === now, r.out);
  p.put(plugin, before);
  p.cli(p.dir, 'uninstall');
  is('and uninstall takes it away', !p.has(plugin));
});

await group(async () => {
  const p = place('scoped-template');
  p.cli(p.dir, 'init');
  const file = path.join(p.dir, 'GUARDS.md');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('  - ".env.*"\n', '  - "services/api/.env.*"\n'));
  p.cli(p.dir, 'install-hooks', '--agent', 'claude');
  const deny = p.json('.claude/settings.json').permissions.deny;
  is('a pattern for one folder that also matches .env.example is a native rule, and .env.example is opened again', deny.includes('Edit(services/api/.env.*)') && deny.includes('Edit(!.env.example)'), deny.filter((x) => /services|!/.test(x)).join(' '));
  const a = place('aider-doctor');
  a.put('.aider.conf.yml', 'lint-cmd: "npx eslint --fix"\n');
  a.cli(a.dir, 'init', '--agent', 'aider');
  const d = a.cli(a.dir, 'doctor');
  is('doctor does not call Aider wired when its own file was left alone', /Set up: +/.test(d.out) && !/Set up:.*Aider/.test(d.out), d.out);
});

await group(async () => {
  const p = place('check-is-quiet');
  p.cli(p.dir, 'init', '--hooks');
  const c = p.cli(p.dir, 'sync', '--check');
  is('sync --check finds nothing to change right after init --hooks', c.exit === 0, c.out);
  p.cli(p.dir, 'sync');
  const again = p.cli(p.dir, 'sync', '--check');
  is('and nothing after a sync', again.exit === 0, again.out);
});

await group(async () => {
  // A pinned or global program that is older than the one that set the project up.
  const p = place('a-newer-check');
  const hook = path.join(p.dir, '.guards/deny-paths-hook.mjs');
  const from = (version, change = (text) => text) => fs.writeFileSync(hook, change(fs.readFileSync(hook, 'utf8').replace(/ generated by guards-md \d[\w.-]*\. /, ` generated by guards-md ${version}. `)));
  const all = () => fs.readdirSync(p.dir, { recursive: true }).map(String).sort().map((rel) => path.join(p.dir, rel)).filter((f) => fs.statSync(f).isFile()).map((f) => `${f}\n${fs.readFileSync(f, 'utf8')}`).join('\n');
  p.cli(p.dir, 'init', '--agent', 'claude,codex');
  const mine = / generated by guards-md (\d[\w.-]*)\. /.exec(fs.readFileSync(hook, 'utf8'))[1];
  const [major, minor] = mine.split('.').map(Number);
  const newer = `${major}.${minor + 10}.0`;
  from(newer, (text) => `${text}// a line of a later version\n`);
  const before = all();
  for (const args of [['sync'], ['sync', '--check'], ['sync', '--dry-run'], ['init', '--hooks'], ['init', '--agent', 'cursor'], ['init', '--all', '--dry-run'], ['install-hooks'], ['lock']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} leaves the check of a newer version, and names both versions and what to run`, r.exit === 1 && r.out.startsWith(`The check in this project is from guards-md ${newer}, and this is ${mine}. Nothing was changed. Run: npx guards-md@latest ${args[0]}`) && /sync --downgrade$/m.test(r.out), r.out);
  }
  for (const args of [['sync', '--check'], ['init', '--hooks'], ['lock']]) {
    const r = p.cli(p.dir, ...args, '--json');
    const said = jsonIn(r.out);
    is(`${args.join(' ')} --json says so too`, r.exit === 1 && said.ok === false && said.hookVersion === newer && said.programVersion === mine && said.reason.includes('guards-md@latest') && said.reason.endsWith('sync --downgrade'), r.out);
  }
  const d = p.cli(p.dir, 'doctor');
  is('doctor sends nobody to an older sync', d.exit === 1 && d.out.includes(`is from guards-md ${newer}, which is newer than this ${mine}`) && /Run: npx guards-md@latest doctor$/m.test(d.out) && !/npx guards-md (?:sync|lock|init)/.test(d.out), d.out);
  is('doctor --json names both versions', (({ ok, hookVersion, programVersion }) => !ok && hookVersion === newer && programVersion === mine)(jsonIn(p.cli(p.dir, 'doctor', '--json').out)));
  is('and nothing was written by any of them', all() === before);
  from(newer, (text) => text.replace(/\r?\n/g, '\r\n'));
  is('Windows line ends change nothing', p.cli(p.dir, 'sync').exit === 1);
  for (const args of [['sync'], ['init', '--agent', 'claude']]) {
    from(newer);
    const r = p.cli(p.dir, ...args, '--downgrade');
    is(`${args.join(' ')} --downgrade puts the older check in place, and says so`, r.exit === 0 && r.out.includes(`The older check of guards-md ${mine} is in place of the one from ${newer}.`) && p.cli(p.dir, 'doctor').exit === 0 && p.cli(p.dir, 'sync').exit === 0, r.out);
  }
  for (const [what, change] of [['an earlier version', (text) => text.replace(mine, '1.0.99')], ['no version', (text) => text.replace(`guards-md ${mine}.`, 'guards-md.')], ['this version, with another one further down', (text) => `${text}// generated by guards-md ${newer}. \n`]]) {
    from(mine, (text) => change(`${text}// changed\n`));
    const r = p.cli(p.dir, 'sync');
    is(`a changed check with ${what} is written again`, r.exit === 0 && /Synced 1 file/.test(r.out) && p.cli(p.dir, 'doctor').exit === 0, r.out);
  }
  fs.mkdirSync(path.join(p.dir, 'web/.guards'), { recursive: true });
  from(newer);
  fs.renameSync(hook, path.join(p.dir, 'web/.guards/deny-paths-hook.mjs'));
  is('a newer check in another folder of a monorepo does not count', p.cli(p.dir, 'sync').exit === 0);
  p.cli(p.dir, 'lock');
  from(newer);
  fs.rmSync(path.join(p.dir, '.claude/settings.json'));
  const locked = p.cli(p.dir, 'doctor', '--json');
  is('what doctor --json says of the lock names the newest version as well', locked.exit === 1 && !/npx guards-md (?:sync|lock|init)/.test(locked.out), locked.out);
});

await group(async () => {
  const p = place('where-it-runs');
  const env = { ...process.env, GIT_CONFIG_GLOBAL: path.join(p.home, 'none') };
  spawnSync('git', ['init', '-q'], { cwd: p.dir, env });
  const fresh = p.cli(p.dir, 'init', '--hooks', '--dir', 'new/path');
  is('init --hooks for a folder that is not there yet, below the top, is refused and writes nothing', fresh.exit === 1 && !fs.existsSync(path.join(p.dir, 'new')), fresh.out);
  fs.mkdirSync(path.join(p.dir, ' api'));
  p.cli(path.join(p.dir, ' api'), 'init', '--agent', 'codex', '--subfolder');
  const codex = JSON.parse(fs.readFileSync(path.join(p.dir, ' api/.codex/hooks.json'), 'utf8')).hooks.PreToolUse[0].hooks[0].command;
  is('a folder name that starts with a space is kept whole in the Codex command', codex.includes('/ api/.guards/deny-paths-hook.mjs'), codex);
  const q = place('no-git');
  q.cli(q.dir, 'init');
  const j = q.cli(q.dir, 'install-hooks', '--agent', 'git');
  is('git hooks asked for outside a repository end with a failure', j.exit === 1 && /not in a git repository/.test(j.out), j.out);
  const bare = path.join(p.home, 'bare.git');
  spawnSync('git', ['init', '-q', '--bare', bare], { env });
  const b = p.cli(bare, 'init', '--hooks');
  is('a bare repository is refused', b.exit === 1 && /bare repository/.test(b.out) && !fs.existsSync(path.join(bare, 'GUARDS.md')), b.out);
});

await group(async () => {
  // The two files a team commits: short, about this repository, and naming nothing but the format.
  const p = place('what-it-writes');
  p.cli(p.dir, 'init', '--hooks');
  const policy = fs.readFileSync(path.join(p.dir, 'GUARDS.md'), 'utf8');
  const note = fs.readFileSync(path.join(p.dir, 'AGENTS.md'), 'utf8');
  is('the policy it writes holds the list and no setting that a coding agent does not use', /^deny_paths:\n  - "\.env"\n/m.test(policy) && !/boundaries:|presets:/.test(policy), policy);
  is('the only address in either file is the format\'s', [...`${policy}${note}`.matchAll(/https?:\/\/[^\s)]+/g)].every((m) => m[0] === 'https://www.guards.md/spec/'), `${policy}${note}`);
  is('and the short policy passes the check', p.cli(p.dir, 'check', '.').exit === 0);
});

await group(async () => {
  // What a person reads after the install: names, not ids; paths from the project; every file that has to be committed.
  const p = place('what-it-says');
  const first = p.cli(p.dir, 'init', '--hooks').out;
  is('it names the agents and the files closed to them', /^GUARDS\.md is set up for Claude Code, Codex and OpenCode\.\nClosed to them: \.env, \.env\.\*,/.test(first), first);
  const listed = ['GUARDS.md', 'AGENTS.md', '.guards/ (the check itself, and a note of what was installed)', '.claude/settings.json', '.codex/hooks.json', '.opencode/plugins/guards-md-deny-paths.js', '.opencode/package.json'];
  const plain = first.replaceAll('\\', '/');
  is('it lists what it wrote, by path from the project', listed.every((f) => plain.includes(`\n  - ${f}\n`)), first);
  is('it says that Codex needs an approval', /Codex: start codex in this folder/.test(first), first);
  const second = p.cli(p.dir, 'init', '--hooks').out;
  is('a second run says that nothing was written', /Everything was in place already/.test(second) && !/Written in/.test(second) && !/Commit these files/.test(second), second);
  const q = place('told-only');
  const told = q.cli(q.dir, 'init', '--agent', 'aider').out;
  is('an agent without a hook is not called closed', /^Aider is told to leave these files alone/.test(told) && !/Closed to/.test(told) && /shell commands are not checked/.test(told), told);
});

await group(async () => {
  // GUARDS.md stands for the folder it is in; any other file is named, with what the command takes.
  const p = place('a-file-for-a-folder');
  p.cli(p.dir, 'init', '--hooks');
  p.put('notes.txt', 'x\n');
  for (const args of [['check', 'GUARDS.md'], ['doctor', './GUARDS.md'], ['sync', '--dir', 'GUARDS.md', '--dry-run'], ['install-hooks', 'GUARDS.md', '--dry-run']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} means the folder`, r.exit === 0 && !/node:|ENOTDIR/.test(r.out), r.out);
  }
  for (const args of [['check', 'notes.txt'], ['init', '--hooks', 'notes.txt'], ['uninstall', '--dir', 'notes.txt']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} says what it takes`, r.exit === 1 && /notes\.txt is a file\. guards-md \w+ takes the folder/.test(r.out), r.out);
  }
  p.put('claude', 'x\n');
  is('the value of --agent is no folder', p.cli(p.dir, 'init', '--hooks', '--agent', 'claude').exit === 0);
});

await group(async () => {
  // doctor and sync --check after Claude Code could not be set up, or has lost its check.
  const settings = '.claude/settings.json';
  const names = (out) => out.replaceAll('\\', '/').includes(settings);
  const change = (p, work) => fs.writeFileSync(path.join(p.dir, settings), work(fs.readFileSync(path.join(p.dir, settings), 'utf8')));
  const matcher = (to) => (text) => text.replace(/"matcher": ".*"/, `"matcher": ${JSON.stringify(to)}`);
  for (const [name, work, why] of [
    ['deleted', (p) => fs.rmSync(path.join(p.dir, settings)), /is not there/],
    ['written over', (p) => p.put(settings, '{"model":"opus"}\n'), /does not start the check/],
    ['broken', (p) => p.put(settings, '{"model":'), /not valid JSON/],
    ['with a matcher that leaves out Bash', (p) => change(p, matcher('Read|Edit|Write')), /so Bash goes unchecked/],
    ['with a matcher that leaves out Read', (p) => change(p, matcher('^(Edit|Write|Bash)$')), /so Read goes unchecked/],
    ['with its hooks switched off', (p) => change(p, (text) => `{ "disableAllHooks": true,${text.slice(text.indexOf('{') + 1)}`), /disableAllHooks/],
  ]) {
    const p = place(`lost-${name.replaceAll(' ', '-')}`);
    p.cli(p.dir, 'init', '--hooks');
    work(p);
    for (const args of [['doctor'], ['sync', '--check']]) {
      const r = p.cli(p.dir, ...args);
      is(`${args.join(' ')} names Claude Code, the file and the reason when the settings are ${name}`, r.exit === 1 && /Claude Code/.test(r.out) && names(r.out) && why.test(r.out) && !/^OK|PASS/m.test(r.out), r.out);
      const j = jsonIn(p.cli(p.dir, ...args, '--json').out);
      is(`${args.join(' ')} --json says so too when the settings are ${name}`, j.ok === false && /claude/.test(JSON.stringify(args[0] === 'doctor' ? j.agents.filter((a) => a.lost) : [...(j.unchecked || []), ...j.skipped])), JSON.stringify(j));
    }
  }
  // init --hooks over settings like these: the JSON has the reason as well, in the same place as that of sync.
  for (const [name, work, file, why] of [
    ['hooks switched off', (p) => p.put('.claude/settings.local.json', '{"disableAllHooks":true}\n'), '.claude/settings.local.json', /disableAllHooks/],
    ['a matcher of Bash alone', (p) => change(p, matcher('Bash')), settings, /so Read, Edit and Write go unchecked/],
  ]) {
    const p = place(`init-json-${name.replaceAll(' ', '-')}`);
    p.cli(p.dir, 'init', '--hooks');
    is('a whole installation has nothing in unchecked', jsonIn(p.cli(p.dir, 'init', '--hooks', '--json').out).unchecked?.length === 0);
    work(p);
    const r = p.cli(p.dir, 'init', '--hooks', '--json');
    const j = jsonIn(r.out);
    is(`init --hooks --json gives the agent, the file and the reason with ${name}`, r.exit === 1 && j.ok === false && j.unchecked?.length === 1 && j.unchecked[0].agent === 'claude' && j.unchecked[0].file === file && why.test(j.unchecked[0].reason), r.out);
  }
  // An agent that could not be set up in the first place is remembered, and sync tries again.
  const p = place('never-set-up');
  p.put(settings, '{\n  // team\n  "model": "opus"\n}\n');
  is('init ends with 1 when Claude Code could not be set up', p.cli(p.dir, 'init', '--hooks').exit === 1);
  for (const args of [['doctor'], ['sync', '--check'], ['sync']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} does not call the rest the whole`, r.exit === 1 && /Claude Code/.test(r.out) && names(r.out) && !/^OK|PASS/m.test(r.out), r.out);
  }
  p.put(settings, '{\n  "model": "opus"\n}\n');
  is('once the file is right, sync sets Claude Code up', p.cli(p.dir, 'sync').exit === 0 && p.cli(p.dir, 'doctor').exit === 0 && p.cli(p.dir, 'sync', '--check').exit === 0 && !p.json('.guards/managed.json').notSetUp);
  // Where sync would leave the settings alone, doctor gives its reason and not the command alone.
  if (process.platform !== 'win32') {
    const l = place('settings-that-lead-out');
    fs.writeFileSync(path.join(l.home, 'claude.json'), '{}\n');
    fs.mkdirSync(path.join(l.dir, '.claude'));
    fs.symlinkSync(path.join(l.home, 'claude.json'), path.join(l.dir, settings));
    l.cli(l.dir, 'init', '--hooks');
    const says = [l.cli(l.dir, 'doctor'), l.cli(l.dir, 'sync')];
    is('doctor and sync both say that the settings lead out of the project', says.every((r) => r.exit === 1 && /it leads to .*claude\.json, outside this project/.test(r.out)) && !/To put the check back/.test(says[0].out), says.map((r) => r.out).join('\n'));
    if (process.getuid() !== 0) {
      const c = place('settings-that-may-not-be-written');
      fs.mkdirSync(path.join(c.dir, '.claude'), { mode: 0o555 });
      c.cli(c.dir, 'init', '--hooks');
      const r = c.cli(c.dir, 'doctor');
      const s = c.cli(c.dir, 'sync');
      fs.chmodSync(path.join(c.dir, '.claude'), 0o755);
      is('doctor and sync both say that the settings cannot be written', [r, s].every((x) => x.exit === 1 && /it cannot be written \(EACCES\)/.test(x.out)) && !/To put the check back/.test(r.out), `${r.out}\n${s.out}`);
      is('once they may be, sync does what doctor says', /Put that right, then run npx guards-md sync$/m.test(r.out) && c.cli(c.dir, 'sync').exit === 0 && c.cli(c.dir, 'doctor').exit === 0);
    }
  }
  // Settings that git ignores are not in every checkout. Where they are, they count.
  const g = place('ignored-settings');
  spawnSync('git', ['init', '-q'], { cwd: g.dir, env: { ...process.env, GIT_CONFIG_GLOBAL: path.join(g.home, 'none') } });
  g.put('.gitignore', '.claude/\n');
  for (const [text, why] of [['{"model":"opus",}\n', /a comma too many/], ['{"model":"opus"}\n', /does not start the check/]]) {
    g.put(settings, text);
    if (text.includes(',')) g.cli(g.dir, 'init', '--agent', 'claude,codex');
    for (const args of [['doctor'], ['sync', '--check']]) {
      const r = g.cli(g.dir, ...args);
      is(`${args.join(' ')} does not pass over settings because git ignores them: ${text.trim()}`, r.exit === 1 && names(r.out) && why.test(r.out) && !/^OK|PASS/m.test(r.out), r.out);
    }
    const j = jsonIn(g.cli(g.dir, 'sync', '--check', '--json').out);
    is('and the JSON says so', j.ok === false && j.inSync === false && [...j.skipped, ...j.unchecked].some((s) => s.agent === 'claude' && why.test(s.reason)), JSON.stringify(j));
  }
  fs.rmSync(path.join(g.dir, '.claude'), { recursive: true });
  is('in a checkout without them sync --check has nothing to compare', g.cli(g.dir, 'sync', '--check').exit === 0);
  if (process.platform !== 'win32' && process.getuid() !== 0) {
    g.cli(g.dir, 'sync');
    fs.chmodSync(path.join(g.dir, '.claude'), 0);
    const [shut, json] = [[], ['--json']].map((more) => g.cli(g.dir, 'sync', '--check', ...more));
    fs.chmodSync(path.join(g.dir, '.claude'), 0o755);
    is('a folder that may not be opened is not one that is missing, and sync --check names it', shut.exit === 1 && /cannot be read \(EACCES\), since the folder .*\.claude cannot be opened/.test(shut.out) && !/PASS/.test(shut.out), shut.out);
    is('and its JSON says so', json.exit === 1 && jsonIn(json.out).ok === false && jsonIn(json.out).skipped.some((s) => s.agent === 'claude'), json.out);
    is('once it may be opened, all is in line', g.cli(g.dir, 'sync', '--check').exit === 0);
    fs.rmSync(path.join(g.dir, '.claude'), { recursive: true });
  }
  // Whoever names other agents has not asked for this one.
  const q = place('not-asked-for');
  q.put(settings, '{\n  // team\n  "model": "opus"\n}\n');
  q.cli(q.dir, 'init', '--agent', 'codex');
  const d = q.cli(q.dir, 'doctor');
  is('an agent that nobody asked for is named and is no failure', d.exit === 0 && /Claude Code: has no check here/.test(d.out) && q.cli(q.dir, 'sync', '--check').exit === 0, d.out);
  // 1.5.0 and older kept no note of an agent that they left out. doctor names its settings file, and what it says to do has to work.
  const o = place('left-out-by-an-earlier-version');
  o.put(settings, '{"model":"opus",}\n');
  o.cli(o.dir, 'init', '--hooks');
  const { notSetUp, ...older } = o.json('.guards/managed.json');
  o.put('.guards/managed.json', JSON.stringify(older));
  const named = o.cli(o.dir, 'doctor');
  is('doctor names the settings that an earlier version passed over, and init --hooks', notSetUp.join() === 'claude' && /Claude Code: has no check here, and \.claude\/settings\.json cannot be used: it has a comma too many in line 1, .*run npx guards-md init --hooks\./.test(named.out), named.out);
  o.put(settings, '{"model":"opus"}\n');
  is('which sets that agent up once the comma is out', o.cli(o.dir, 'init', '--hooks').exit === 0 && JSON.stringify(o.json(settings)).includes('deny-paths-hook') && o.cli(o.dir, 'doctor').exit === 0);
  // The settings are there, and the check they start is not.
  const n = place('no-check');
  n.cli(n.dir, 'init', '--hooks');
  fs.rmSync(path.join(n.dir, '.guards'), { recursive: true });
  const m = n.cli(n.dir, 'doctor');
  is('doctor says that the check itself is missing', m.exit === 1 && /Check: +not installed, and Claude Code, Codex and OpenCode would start it/.test(m.out), m.out);
});

await group(async () => {
  // A folder that this user may not open, such as the one a database in Docker keeps its files in. Windows and root have no such folder.
  if (process.platform === 'win32' || process.getuid() === 0) return;
  const p = place('folder-of-another-user');
  p.cli(p.dir, 'init', '--hooks');
  fs.mkdirSync(path.join(p.dir, 'db/data'), { recursive: true });
  p.put('web/GUARDS.md', '---\nguards_spec: "1.0"\ndeny_paths: [drafts]\n---\n');
  fs.chmodSync(path.join(p.dir, 'db/data'), 0);
  const runs = [['doctor'], ['check'], ['check', '--json'], ['doctor', '--json']].map((args) => [args.join(' '), p.cli(p.dir, ...args)]);
  fs.chmodSync(path.join(p.dir, 'db/data'), 0o755);
  for (const [name, r] of runs) is(`${name} passes over a folder that cannot be read, and names it once`, r.exit === 0 && r.out.split('db/data: this folder cannot be read').length === 2 && !/node:/.test(r.out), r.out);
  is('the rest of the project is read all the same', /Verified 2 GUARDS\.md/.test(runs[1][1].out) && JSON.parse(runs[2][1].out).filesChecked === 2, runs[1][1].out);
});

await group(async () => {
  // The folders that the installer makes can be on the list themselves. They count from the first run on.
  for (const agents of [[], ['--all-agents']]) {
    const p = place(`list-of-dot-names${agents.join('')}`);
    p.put('GUARDS.md', '---\nguards_spec: "1.0"\ndeny_paths: [".*"]\n---\n');
    p.cli(p.dir, 'init', '--hooks', ...agents);
    const check = p.cli(p.dir, 'sync', '--check');
    is('a list that closes the folders of the agents is in line after the first run', check.exit === 0, check.out);
    is('and the second run changes nothing', /Everything was in place already/.test(p.cli(p.dir, 'init', '--hooks', ...agents).out));
  }
});

await group(async () => {
  // doctor asks the check for a closed file and for an open one, whatever the list is.
  for (const [name, list, says] of [
    ['the names doctor used to ask for', '["src", "*.txt", "*.sample", "*.md"]', /Check: +works.*Reading src was refused, reading \S+ was let through/],
    ['every file', '["*"]', /Check: +works.*was refused\. The list closes every file that doctor knows to ask for/],
  ]) {
    const p = place(`list-of-${name.replaceAll(' ', '-')}`);
    p.put('GUARDS.md', `---\nguards_spec: "1.0"\ndeny_paths: ${list}\n---\n`);
    p.cli(p.dir, 'init', '--hooks');
    const r = p.cli(p.dir, 'doctor');
    is(`doctor says that the check works with a list of ${name}`, r.exit === 0 && says.test(r.out), r.out);
  }
  const p = place('list-in-src');
  p.put('src/GUARDS.md', '---\nguards_spec: "1.0"\ndeny_paths: ["*.ts"]\n---\n');
  p.cli(p.dir, 'init', '--hooks');
  const r = p.cli(p.dir, 'doctor');
  is('a list in src counts when doctor looks for an open file there', r.exit === 0 && /reading README\.md was let through/.test(r.out), r.out);
});

await group(async () => {
  // What sync prints, what it says in JSON and its exit code are one answer.
  const p = place('sync-says-one-thing');
  p.cli(p.dir, 'init', '--hooks');
  const doc = path.join(p.dir, 'AGENTS.md');
  const whole = fs.readFileSync(doc, 'utf8');
  p.put('AGENTS.md', '# Team\n<!-- guards-md:start -->\n');
  for (const args of [['sync', '--check'], ['sync']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} fails over a broken block in AGENTS.md without counting 0 files`, r.exit === 1 && /AGENTS\.md/.test(r.out) && !/\b0 file|PASS|in place already/.test(r.out), r.out);
    const j = p.cli(p.dir, ...args, '--json');
    const said = jsonIn(j.out);
    is(`${args.join(' ')} --json says false in both places, and why`, j.exit === 1 && said.ok === false && said.inSync === false && /AGENTS\.md/.test(said.warnings.join()), j.out);
  }
  if (process.platform !== 'win32' && process.getuid() !== 0) {
    fs.writeFileSync(doc, whole.replace('## Guardrails', '## Older words'), 'utf8');
    fs.chmodSync(doc, 0o444);
    const r = p.cli(p.dir, 'sync');
    is('a file that could not be written is not in the list of those that were', r.exit === 1 && /AGENTS\.md is left as it is: it cannot be written/.test(r.out) && !/Synced/.test(r.out), r.out);
    fs.chmodSync(doc, 0o644);
  }
  // init passes over a text that is not UTF-8 with a word on it, and so does sync.
  const q = place('agents-md-in-utf-16');
  q.put('AGENTS.md', Buffer.from('\uFEFF# Team\r\n', 'utf16le'));
  const first = q.cli(q.dir, 'init', '--hooks');
  const check = q.cli(q.dir, 'sync', '--check');
  is('sync --check passes where init did, and names the file', first.exit === 0 && check.exit === 0 && /AGENTS\.md.*not a text file in UTF-8/.test(check.out) && /PASS/.test(check.out), check.out);
  is('and its JSON says so', jsonIn(q.cli(q.dir, 'sync', '--check', '--json').out).ok === true);
});

await group(async () => {
  // Help after any command, and a word that no command knows.
  const p = place('help-and-unknown-words');
  for (const command of ['init', 'discover', 'sync', 'uninstall', 'check', 'doctor', 'names', 'lock', 'unlock', 'install-hooks', 'gate', 'pipe', 'pre-commit', 'commit-msg', 'mcp-server', 'mcp-wrap-config', 'compile', 'catalog', 'convert-guardrails', 'verify-conformance']) {
    const r = p.cli(p.dir, command, command.length % 2 ? '--help' : '-h');
    is(`${command} prints the help when it is asked for`, r.exit === 0 && /^Usage:/m.test(r.out), r.out);
  }
  is('and does nothing else', fs.readdirSync(p.dir).length === 0, fs.readdirSync(p.dir).join(' '));
  // pre-commit gets file names, and a file may have any name.
  for (const args of [['--files', '.env', '-h'], ['--files', '--help', '.env'], ['.env', '-h'], ['--dir', '.', '--files', '.env', '--help']]) {
    const r = p.cli(p.dir, 'pre-commit', ...args);
    is(`pre-commit ${args.join(' ')} looks at the files`, r.exit === 1 && /\.env: file path matches GUARDS\.md deny_paths/.test(r.out) && !/^Usage:/m.test(r.out), r.out);
  }
  const before = p.cli(p.dir, 'pre-commit', '--dir', '.', '-h', '--files', '.env');
  is('pre-commit prints the help for a -h in front of the files', before.exit === 0 && /^Usage:/m.test(before.out), before.out);
  p.put('server.sh', 'echo "got $1" >&2\n');
  if (process.platform !== 'win32') is('behind mcp-wrap the word belongs to the other program', /got --help/.test(p.cli(p.dir, 'mcp-wrap', '--', 'sh', 'server.sh', '--help').out));
  const wrong = p.cli(p.dir, 'instal', '--hooks');
  is('an unknown command is named', wrong.exit === 1 && /Unknown command "instal"/.test(wrong.out), wrong.out);
  for (const command of ['check', 'names']) {
    const r = p.cli(p.dir, command, '--jsno');
    is(`${command} refuses an option it does not know`, r.exit === 1 && r.out.includes(`Unknown option "--jsno" for ${command}`), r.out);
  }
  for (const command of ['doctor', 'check', 'sync', 'uninstall', 'discover', 'names', 'install-hooks', 'pipe']) {
    const r = p.cli(p.dir, command, '--dir', 'nope');
    is(`${command} says that a folder is not there`, r.exit === 1 && /There is no folder .*nope/.test(r.out), r.out);
  }
  // The word behind an option that a command does not have is no folder.
  for (const [command, option] of [...['uninstall', 'sync', 'doctor', 'check', 'discover'].map((c) => [c, '--agent']), ['gate', '--boundary'], ['pipe', '--colour'], ['install-hooks', '--boundary']]) {
    const r = p.cli(p.dir, command, option, 'codex');
    is(`${command} ${option} codex names the option`, r.exit === 1 && r.out.includes(`Unknown option "${option}" for ${command}`) && !/There is no folder/.test(r.out), r.out);
  }
});

await group(async () => {
  // A comment or a comma too many is the usual reason why settings cannot be read. The person reads that first, and in plain words.
  for (const [what, text, says] of [
    ['a comment', '{\n  // team\n  "model": "opus"\n}\n', /^Claude Code is not set up\. \.claude.settings\.json is left as it is: it has a comment in line 2, .*Take it out and run this again\.$/m],
    ['a comma too many', '{\n  "model": "opus",\n}\n', /: it has a comma too many in line 2, .*Take it out and run this again\.$/m],
  ]) {
    const p = place(`settings-with-${what.replaceAll(' ', '-')}`);
    p.put('.claude/settings.json', text);
    const r = p.cli(p.dir, 'init', '--hooks');
    is(`${what} is named with its line and what to do`, r.exit === 1 && says.test(r.out) && !/position \d|Expected/.test(r.out), r.out);
    is('the agent that was left out stands in the first line on what was set up', /^GUARDS\.md is set up for Codex and OpenCode, and not for Claude Code\.$/m.test(r.out), r.out);
    is('doctor says what to do as well', /Take it out and run npx guards-md sync\./.test(p.cli(p.dir, 'doctor').out));
    is('the file is as it was', fs.readFileSync(path.join(p.dir, '.claude/settings.json'), 'utf8') === text);
  }
  const p = place('failures-first');
  p.put('.claude/settings.json', '{ // team\n}\n');
  const env = { ...process.env, PATH: PLAIN_PATH, HOME: p.home, USERPROFILE: p.home, GIT_CONFIG_GLOBAL: path.join(p.home, 'none') };
  // Both outputs into one file, in the order a terminal shows them.
  const shown = path.join(p.home, 'shown.txt');
  const to = fs.openSync(shown, 'w');
  spawnSync(process.execPath, [CLI, 'init', '--hooks'], { cwd: p.dir, env, stdio: ['ignore', to, to] });
  fs.closeSync(to);
  is('what could not be set up is the first thing a person reads', fs.readFileSync(shown, 'utf8').startsWith('Claude Code is not set up.'), fs.readFileSync(shown, 'utf8'));
});

await group(async () => {
  // A file that may not be written is found before the first write. The rest is set up, and the file is named in one sentence.
  if (process.platform === 'win32' || process.getuid() === 0) return;
  const mode = (p, rel, to) => fs.chmodSync(path.join(p.dir, rel), to);
  for (const [rel, more, exit] of [['AGENTS.md', [], 0], ['AGENTS.md', ['--link-agents-md'], 1], ['llms.txt', ['--link-llms-txt'], 1], ['.guards/.gitignore', [], 0]]) {
    const p = place(`read-only-${rel.replaceAll('/', '-')}-${exit}`);
    const own = rel.startsWith('.guards') ? 'managed.json\n' : '# Team\n';
    p.put(rel, own);
    mode(p, rel, 0o444);
    const plan = p.cli(p.dir, 'init', '--hooks', ...more, '--dry-run');
    const r = p.cli(p.dir, 'init', '--hooks', ...more);
    is(`a read-only ${rel} is left alone and named, and the agents are set up${exit ? ', and since it was asked for the run ends with 1' : ''}`, r.exit === exit && r.out.includes(`${rel} is left as it is: it cannot be written`) && !/node:|^ +at /m.test(r.out) && p.has('.guards/managed.json') && p.has('.claude/settings.json') && fs.readFileSync(path.join(p.dir, rel), 'utf8') === own, r.out);
    is('the preview says so too', plan.exit === exit && plan.out.includes(`${rel} is left as it is: it cannot be written`), plan.out);
    is('and sync --check is content afterwards', p.cli(p.dir, 'sync', '--check').exit === 0);
  }
  const p = place('read-only-note');
  p.cli(p.dir, 'init', '--agent', 'codex');
  mode(p, '.guards/managed.json', 0o444);
  const r = p.cli(p.dir, 'init', '--agent', 'claude');
  is('without its note nothing is installed, since uninstall would not know it', r.exit === 1 && /managed\.json is left as it is: it cannot be written/.test(r.out) && !p.has('.claude'), r.out);
  for (const rel of ['.guards/deny-paths-hook.mjs', '.codex/hooks.json']) mode(p, rel, 0o444);
  is('sync --check writes nothing, so it passes in a read-only copy', p.cli(p.dir, 'sync', '--check').exit === 0);
  // Without what the note says nobody knows what is installed, or what was there before. So each command stops at it, in one line.
  const u = place('unreadable-note');
  u.cli(u.dir, 'init', '--agent', 'codex');
  mode(u, '.guards/managed.json', 0o200);
  for (const args of [['init', '--agent', 'claude'], ['init', '--agent', 'claude', '--json'], ['sync'], ['sync', '--check'], ['uninstall'], ['doctor']]) {
    const said = u.cli(u.dir, ...args);
    is(`${args.join(' ')} says that the note cannot be read, and ends with 1`, said.exit === 1 && /managed\.json.* cannot be read \(EACCES\)/.test(said.out) && !/node:|^ +at /m.test(said.out) && (args[0] === 'doctor' || said.out.trim().split('\n').length === 1), said.out);
  }
  mode(u, '.guards/managed.json', 0o644);
  is('and none of them wrote anything or took anything out', !u.has('.claude') && u.has('.codex/hooks.json') && u.json('.guards/managed.json').agents.join() === 'codex');
  is('once it may be read, uninstall does its work', u.cli(u.dir, 'uninstall').exit === 0 && !u.has('.guards') && !u.has('.codex'));
  const q = place('read-only-folder');
  mode(q, '.', 0o555);
  const plain = q.cli(q.dir, 'init');
  mode(q, '.', 0o755);
  is('init in a folder that may not be written says so', plain.exit === 1 && /^Nothing was written\./.test(plain.out) && !/node:/.test(plain.out), plain.out);
});

await group(async () => {
  // Each of these named a step that does not work, or none at all.
  const p = place('the-next-step');
  spawnSync('git', ['init', '-q'], { cwd: p.dir, env: { ...process.env, GIT_CONFIG_GLOBAL: path.join(p.home, 'none') } });
  p.put('GUARDS.md', '# Our guards\n\nBe careful.\n');
  for (const args of [['init', '--hooks'], ['check'], ['doctor'], ['sync']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} says what to do with a GUARDS.md that holds no policy`, r.exit !== 0 && /There is no policy in it\..*GUARDS\.md\.bak: npx guards-md init --force/.test(r.out), r.out);
  }
  fs.rmSync(path.join(p.dir, 'GUARDS.md'));
  for (const args of [['init', '--hooks', '--dir', 'nope'], ['lock', '--dir', 'nope']]) {
    const r = p.cli(p.dir, ...args);
    is(`${args.join(' ')} says that there is no such folder`, r.exit === 1 && /There is no folder .*nope\.$/m.test(r.out) && !/is a folder inside/.test(r.out) && !p.has('nope'), r.out);
  }
  const api = path.join(p.dir, 'packages/my api');
  fs.mkdirSync(api, { recursive: true });
  const first = p.cli(api, 'init');
  is('plain init below the top names the command that works, with the top in it', first.exit === 0 && !/install-hooks/.test(first.out) && /npx guards-md init --hooks .*app["']?$/m.test(first.out), first.out);
  is('that command does work', p.cli(api, 'init', '--hooks', p.dir).exit === 0);
  const then = p.cli(api, 'init');
  is('and once the check is there, it names sync at the top', /The check at the top of this repository reads this file as well/.test(then.out) && then.out.includes('npx guards-md sync ') && p.cli(api, 'sync', p.dir).exit === 0, then.out);
});

await group(async () => {
  // A policy whose first line is not a bare --- is still the person's list. init --force would take it out of the file, so nobody is sent there.
  const policy = 'guards_spec: "1.0"\npii_redaction:\n  deny_paths:\n    - "payroll/**"\n';
  const p = place('a-policy-that-starts-too-late');
  for (const [what, text, says, mended] of [
    ['a space behind the first ---', `--- \n${policy}---\n# G\n`, /Take out the space beside the --- in line 1$/m, `---\n${policy}---\n# G\n`],
    ['a mark at the start, a tab and CRLF', `\uFEFF---\t\n${policy}---\n`.replaceAll('\n', '\r\n'), /Take out the space beside the --- in line 1$/m, `---\n${policy}---\n`.replaceAll('\n', '\r\n')],
    ['a title above it', `# Ours\n\n---\n${policy}---\n# G\n`, /Take out everything above the --- in line 3, blank lines too$/m, `---\n${policy}---\n# G\n`],
    ['a blank line above it', `\n---\n${policy}---\n`, /Take out everything above the --- in line 2, blank lines too$/m, `---\n${policy}---\n`],
    ['a comment and no first ---', `# Ours\n${policy}---\n# G\n`, /Put a line with --- above the policy, as the first line of the file$/m, `---\n# Ours\n${policy}---\n# G\n`],
    ['no --- at all', policy, /Put a line with --- above the policy, as the first line of the file$/m, `---\n${policy}---\n`],
    ['the line ends of an old Mac', `---\n${policy}---\n`.replaceAll('\n', '\r'), /Save the file with the line ends of Linux or Windows$/m, `---\n${policy}---\n`],
  ]) {
    p.put('GUARDS.md', text);
    for (const args of [['check'], ['doctor'], ['sync'], ['init', '--hooks']]) {
      const r = p.cli(p.dir, ...args);
      is(`${args.join(' ')} says what to mend in a policy with ${what}, and nothing of a new file`, r.exit !== 0 && says.test(r.out) && !/no policy in it|--force/.test(r.out), r.out);
    }
    p.put('GUARDS.md', mended);
    const then = p.cli(p.dir, 'check', '--json');
    is(`and once that is done the list counts (${what})`, then.exit === 0 && jsonIn(then.out).policies[0].denyPathsCount === 1, then.out);
  }
});

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} install checks right`);
process.exit(wrong ? 1 : 0);

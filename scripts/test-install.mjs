#!/usr/bin/env node
// test-install.mjs: what `init --hooks` writes for the coding agents, and where it must write nothing. Each case has a home
// folder of its own. scripts/agents starts the real programs; this one is quick and needs nothing but Node and git.
import { spawnSync } from 'node:child_process';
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
const place = (name) => {
  const home = path.join(root, name);
  const dir = path.join(home, 'code/app');
  fs.mkdirSync(dir, { recursive: true });
  const env = { ...process.env, HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, 'none') };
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

{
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
}

{
  const p = place('agents');
  const r = p.cli(p.dir, 'init', '--hooks');
  is('Codex: the hook refuses when it cannot start', p.json('.codex/hooks.json').hooks.PreToolUse[0].hooks[0].onFailure === 'block');
  is('Codex: the installer says that the hook has to be approved', /\/hooks/.test(r.out) && /--yolo/.test(r.out), r.out);
  const doctor = p.cli(p.dir, 'doctor');
  is('Codex: doctor says so too', doctor.exit === 0 && /cannot see whether the hook is approved/.test(doctor.out), doctor.out);
  is('Claude Code: no Write(path) rules, which it warns about at every start', p.json('.claude/settings.json').permissions.deny.every((x) => !x.startsWith('Write(')));
  is('OpenCode: no settings file, which OpenCode 1 and 2 read differently', !p.has('.opencode/opencode.json'));
  const deny = p.json('.claude/settings.json').permissions.deny;
  is('Claude Code: .env itself has a native rule', deny.includes('Read(**/.env)') && deny.includes('Edit(**/.env)'));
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
    is('back in enforce mode the rules return', dry.json('.claude/settings.json').permissions.deny.includes('Read(**/.env)'));
  }
  is('Claude Code: no native rule that would also refuse cat .env.example', !deny.some((x) => /\.env\.\*/.test(x)) && deny.includes('Read(**/*id_ed25519*)'), deny.filter((x) => /\.env\.\*/.test(x)).join(' '));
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
}

{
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
}

{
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
}

{
  const p = place('comments');
  const own = '{\n  // our own file, with a comment\n  "theme": "x"\n}\n';
  p.put('.opencode/opencode.json', own);
  is('a user\'s opencode.json with comments is no obstacle and stays as it was', p.cli(p.dir, 'init', '--hooks').exit === 0 && fs.readFileSync(path.join(p.dir, '.opencode/opencode.json'), 'utf8') === own);
}

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} install checks right`);
process.exit(wrong ? 1 : 0);

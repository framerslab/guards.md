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

{
  // What an agent runs before each tool, on a machine without Node and in a checkout without the hook file.
  const p = place('teammate');
  p.cli(p.dir, 'init', '--hooks');
  const line = (file) => p.json(file).hooks.PreToolUse[0].hooks[0].command;
  const ask = (command, env, input = '{"tool_name":"Read","tool_input":{"file_path":"README.md"}}') => {
    const r = spawnSync('/bin/sh', ['-c', command], { cwd: p.dir, env: { CLAUDE_PROJECT_DIR: p.dir, ...env }, input, encoding: 'utf8' });
    return { exit: r.status, said: r.stderr };
  };
  const empty = path.join(p.home, 'no-node');
  fs.mkdirSync(empty);
  for (const [agent, file] of [['Claude Code', '.claude/settings.json'], ['Codex', '.codex/hooks.json']]) {
    const here = ask(line(file), { PATH: process.env.PATH });
    is(`${agent}: with Node and the hook file an ordinary call goes through`, here.exit === 0, here.said);
    const noNode = ask(line(file), { PATH: empty });
    is(`${agent}: without Node the call is refused and the line says why`, noNode.exit === 2 && /needs Node 18 or newer on the PATH/.test(noNode.said), `${noNode.exit} ${noNode.said}`);
  }
  fs.renameSync(path.join(p.dir, '.guards/deny-paths-hook.mjs'), path.join(p.dir, '.guards/away.mjs'));
  const gone = ask(line('.claude/settings.json'), { PATH: process.env.PATH });
  is('without the hook file the call is refused and the line names the file', gone.exit === 2 && /deny-paths-hook\.mjs is not in this checkout/.test(gone.said), `${gone.exit} ${gone.said}`);
}

{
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
  is('and ours is there once', JSON.stringify(p.json('.claude/settings.json')).split('--agent claude --event pre').length === 2);
  p.cli(p.dir, 'uninstall');
  is('uninstall keeps it too, and the file with it', kept('.claude/settings.json') && kept('.codex/hooks.json') && !JSON.stringify(p.json('.claude/settings.json')).includes('deny-paths-hook'));
}

{
  // A second clone: the note of what is ours travels with the repository.
  const p = place('second-clone');
  p.put('.claude/settings.json', JSON.stringify({ permissions: { deny: ['Read(./drafts/**)'] } }));
  p.cli(p.dir, 'init', '--hooks');
  is('the note of what was installed is not kept out of git', !fs.readFileSync(path.join(p.dir, '.guards/.gitignore'), 'utf8').includes('managed.json') && p.has('.guards/managed.json'));
  // 1.3.2 and earlier did keep it out, and wrote Write(path) rules and a rule for .env.*: such a clone has no note at all.
  fs.rmSync(path.join(p.dir, '.guards/managed.json'));
  const c = p.json('.claude/settings.json');
  c.permissions.deny.push('Write(**/.env)', 'Read(**/.env.*)', 'Write(./.claude/commands/**)');
  p.put('.claude/settings.json', JSON.stringify(c, null, 2));
  p.cli(p.dir, 'uninstall');
  const left = p.json('.claude/settings.json').permissions?.deny || [];
  is('uninstall in a clone without the note still takes our rules out, old forms included', left.length === 1 && left[0] === 'Read(./drafts/**)', left.join(' '));
}

{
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
}

{
  // An install that stopped half way: the files are there, our hook is not in them.
  const p = place('not-wired');
  p.cli(p.dir, 'init');
  p.put('.claude/settings.json', '{\n  "model": "opus"\n}\n');
  const doctor = p.cli(p.dir, 'doctor');
  is('doctor does not call an agent wired whose settings lack our hook', !/Wired targets \([1-9]/.test(doctor.out) && /Nothing is enforced yet/.test(doctor.out), doctor.out);
}

{
  const p = place('aider');
  const own = 'model: sonnet\nread:\n  - CONVENTIONS.md\nlint-cmd: "npx eslint --fix"\n';
  p.put('.aider.conf.yml', own);
  const r = p.cli(p.dir, 'init', '--hooks');
  is('an Aider file with its own read and lint-cmd is left as it is, and the note says what to add', fs.readFileSync(path.join(p.dir, '.aider.conf.yml'), 'utf8') === own && /already sets read or lint-cmd/.test(r.out), r.out.slice(-400));
}

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} install checks right`);
process.exit(wrong ? 1 : 0);

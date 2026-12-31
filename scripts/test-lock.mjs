#!/usr/bin/env node
// test-lock.mjs: what `guards-md lock` writes, where it must write nothing, and that `lock --off` puts everything back. Each
// case has a home folder of its own. scripts/agents/lock.mjs starts the real programs; this one needs Node and git alone.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-lock-')));
let wrong = 0;
let checks = 0;
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}${detail ? `\n    ${String(detail).trim().slice(0, 1200).replace(/\n/g, '\n    ')}` : ''}`);
};

// The lock asks the machine for a sandbox. Here every system says it has one, unless a case says otherwise: `as` is the system
// the tool believes it runs on, and `bin` holds the only programs it finds beside git.
const pretend = path.join(root, 'pretend.cjs');
fs.writeFileSync(pretend, "if (process.env.AS_SYSTEM) Object.defineProperty(process, 'platform', { value: process.env.AS_SYSTEM });\n");
const git = spawnSync(process.platform === 'win32' ? 'where' : 'which', ['git'], { encoding: 'utf8' }).stdout.split(/\r?\n/)[0];

const onWindows = process.platform === 'win32';
const place = (name, { as = onWindows ? 'win32' : 'darwin', bin = {}, hooks = true } = {}) => {
  const home = path.join(root, name);
  const dir = path.join(home, 'code/app');
  const tools = path.join(home, 'bin');
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(tools);
  for (const [tool, text] of Object.entries(bin)) fs.writeFileSync(path.join(tools, tool), text, { mode: 0o755 });
  const env = { ...process.env, HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, 'none'), PATH: [tools, path.dirname(git)].join(path.delimiter), AS_SYSTEM: as, CODEX_HOME: path.join(home, '.codex') };
  delete env.CLAUDE_CONFIG_DIR;
  delete env.XDG_CONFIG_HOME; // hosted Linux sets it, and then git's own ignore file is not below this case's home
  const cli = (...args) => {
    const r = spawnSync(process.execPath, ['--require', pretend, CLI, ...args], { cwd: dir, env, encoding: 'utf8' });
    return { exit: r.status, out: `${r.stdout}${r.stderr}` };
  };
  const file = (rel) => path.join(dir, rel);
  const put = (rel, text) => {
    fs.mkdirSync(path.dirname(file(rel)), { recursive: true });
    fs.writeFileSync(file(rel), text);
  };
  const read = (rel) => (fs.existsSync(file(rel)) ? fs.readFileSync(file(rel), 'utf8') : null);
  const p = { home, dir, cli, put, read, json: (rel) => JSON.parse(read(rel)) };
  spawnSync('git', ['init', '-q'], { cwd: dir, env });
  if (hooks) is(`${name}: the check goes in first`, cli('init', '--hooks').exit === 0);
  return p;
};
const CLAUDE = '.claude/settings.local.json';
const CODEX = '.codex/config.toml';
const NOTE = '.guards/lock.json';
// A pattern as the lock writes it where the sandbox goes by the exact name: each letter in both forms.
const anyCase = (pattern) => pattern.replace(/[a-z]/gi, (s) => `[${s.toLowerCase()}${s.toUpperCase()}]`);
// The deny lines of Codex's file as rules, to see which paths they close. Codex reads **/, *, ?, [ab] and [!ab] this way.
const codexRules = (toml) => {
  const lines = [...toml.matchAll(/^"(.+)" = "deny"\r?$/gm)].map(([, x]) => x);
  const rules = lines.map((x) => new RegExp(`^${x.replace(/\*\*\/|\*\*|\*|\?|\[!|[.+^${}()|\\]/g, (m) => ({ '**/': '(?:.*/)?', '**': '.*', '*': '[^/]*', '?': '[^/]', '[!': '[^' }[m] || `\\${m}`))}$`));
  return { lines, shut: (name) => rules.some((r) => r.test(name)) };
};

if (!onWindows) {
  const p = place('plain');
  const r = p.cli('lock');
  const box = p.json(CLAUDE).sandbox;
  is('lock ends with 0', r.exit === 0, r.out);
  is('it says for whom', /^Locked for Claude Code and Codex:/m.test(r.out), r.out);
  is('Claude Code: the sandbox is on, has to start, and lets no command out', box.enabled && box.failIfUnavailable && box.allowUnsandboxedCommands === false, JSON.stringify(box));
  is('Claude Code: .env is shut at the top and below', box.filesystem.denyRead.includes('./.env') && box.filesystem.denyRead.includes('./**/.env'));
  is('Claude Code: the template opens, at the top and in every folder', ['./.env.example', './**/.env.example'].every((x) => box.filesystem.allowRead.includes(x)), box.filesystem.allowRead.join(' '));
  is('Claude Code: package caches can be written, nothing on the PATH can', box.filesystem.allowWrite.includes('~/.npm/_cacache') && !box.filesystem.allowWrite.some((x) => /(?:^|\/)s?bin(?:\/|$)/.test(x) || ['~', '~/', '/', '~/.cargo', '~/go', '~/.bun'].includes(x)));
  // npx starts programs from ~/.npm/_npx, and an MCP server started with npx runs outside the sandbox.
  is('Claude Code: of ~/.npm only the downloads and the logs, not the programs that npx starts', !box.filesystem.allowWrite.some((x) => x === '~/.npm' || x.includes('_npx')) && box.filesystem.allowWrite.includes('~/.npm/_logs'), box.filesystem.allowWrite.join(' '));
  is('it says where commands can still write, and what that means', /Commands can write in the project and in the package caches in your home folder\. A program they leave there runs outside the lock/.test(r.out), r.out);
  const toml = p.read(CODEX);
  is('Codex: the profile is chosen above the first table', toml.indexOf('default_permissions = "guards"') > -1 && toml.indexOf('default_permissions') < toml.indexOf('['), toml);
  is('Codex: .env is shut, in every folder and whatever its capitals', toml.includes(`"${anyCase('**/.env')}" = "deny"`) && toml.includes('extends = ":workspace"'), toml);
  {
    const { lines, shut } = codexRules(toml);
    is('Codex: every .env file is shut', ['.env', 'apps/web/.env', '.ENV', '.env.local', '.env.production', '.env.e', '.env.exam', '.env.examples', '.env.example.local', '.env.test', '.env.templ', '.env.sample2', '.env.s', '.env._x', '.env.1', '.Env.Local'].every(shut), toml);
    // A copy that cp --backup leaves, and names in other alphabets: the first sign behind the dot can be any sign at all.
    is('Codex: also one whose name goes on with a sign that is no letter', ['.env.~1~', '.env.@prod', '.env.#old', '.env.ключ', '.env.名簿', 'sub/.env. copy'].every(shut), toml);
    is('Codex: the templates open', !['.env.example', '.env.sample', '.env.template', 'apps/web/.env.example'].some(shut), toml);
    is('Codex: other files open', !['README.md', 'src/env.js', '.envrc', 'server.txt'].some(shut), toml);
    // Behind **/ the sandbox of macOS takes "[!st]" for every sign there is, and "[!s-t]" for what it says.
    const sideBySide = (set) => [...set.replace(/.-./g, '')].some((s, i, all) => all.some((o) => o.charCodeAt(0) === s.charCodeAt(0) + 1));
    is('Codex: "any sign but" never names two neighbours of the alphabet one by one', lines.some((x) => x.includes('[!')) && !lines.some((x) => [...x.matchAll(/\[!([^\]]*)\]/g)].some(([, set]) => sideBySide(set))), toml);
    is('Codex: a key in other capitals is shut', ['certs/SERVER.PEM', 'server.pem', 'a/b/Id_Rsa.old'].every(shut), toml);
  }
  is('Codex: no network and no commits by itself', !/network|"\.git"/.test(toml));
  // Codex starts the check from .guards outside its sandbox, so a command that could write there could switch it off.
  is('Codex: a command can read the check and the list, and change neither', toml.includes('".guards" = "read"') && toml.includes('"GUARDS.md" = "read"'), toml);
  is('Codex: it says that nothing was tried without Codex here', /Codex: written, and not tried, because Codex is not on this machine/.test(r.out), r.out);
  const seen = spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: p.dir, encoding: 'utf8' }).stdout;
  is('git does not offer the personal settings file or the note', !/settings\.local|lock\.json/.test(seen) && seen.includes(CODEX), seen);
  const before = [CLAUDE, CODEX, NOTE].map(p.read).join();
  const again = p.cli('lock');
  is('a second run writes nothing', again.exit === 0 && /nothing was written/.test(again.out) && [CLAUDE, CODEX, NOTE].map(p.read).join() === before, again.out);
  is('doctor says it is on', /Lock: +on for Claude Code and Codex/.test(p.cli('doctor').out), p.cli('doctor').out);
  is('sync --check is content', p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  const free = p.cli('lock', '--free');
  is('--free opens the network and commits in Codex', /\[permissions\.guards\.network\]\r?\nenabled = true/.test(p.read(CODEX)) && p.read(CODEX).includes('".git" = "write"'), free.out);
  // git runs what stands in .git/hooks, and .git/config says where it looks for them, at the person's next commit and outside the sandbox.
  is('--free keeps the hooks of git and its config shut, and says so', ['".git/hooks" = "read"', '".git/config" = "read"'].every((x) => p.read(CODEX).includes(x)) && /--free leaves \.git\/hooks and \.git\/config shut to its commands/.test(free.out), `${free.out}\n${p.read(CODEX)}`);
  // --free is read back from Codex's own file at every later run, so it needs a way back of its own.
  const shutAgain = p.cli('lock', '--no-free');
  is('--free says how it is taken back, and --no-free takes it back', /npx guards-md lock --no-free/.test(free.out) && shutAgain.exit === 0 && !/network|"\.git/.test(p.read(CODEX)) && !/--no-free/.test(shutAgain.out), `${shutAgain.out}\n${p.read(CODEX)}`);
  const off = p.cli('lock', '--off');
  is('--off takes out the files that were not there before', off.exit === 0 && [CLAUDE, CODEX, NOTE].every((f) => p.read(f) === null), off.out);
  is('--off leaves no line of ours in this clone of git', !fs.readFileSync(path.join(p.dir, '.git/info/exclude'), 'utf8').includes('guards-md'));
  is('doctor says it is off, and how to turn it on', /Lock: +off\. .*npx guards-md lock/.test(p.cli('doctor').out));
  is('--off with no lock is no error', p.cli('unlock').exit === 0 && /There is no lock/.test(p.cli('unlock').out));
}

if (!onWindows) {
  const p = place('own-settings');
  const claude = '{\r\n\t"model": "opus",\r\n\t"sandbox": { "enabled": false, "excludedCommands": ["docker *"], "filesystem": { "denyRead": ["~/.pgpass"] }, "network": { "allowedDomains": ["example.com"] } },\r\n\t"permissions": { "allow": ["Bash(npm test)"] }\r\n}\r\n';
  const codex = '# mine\nmodel = "gpt-6"\n\n[mcp_servers.docs]\ncommand = "docs"\nargs = ["[permissions]"]\n';
  p.put(CLAUDE, claude);
  p.put(CODEX, codex);
  const r = p.cli('lock', '--except', 'npm run dev', '--except', 'npm run dev');
  const box = p.json(CLAUDE).sandbox;
  is('settings that were there stay', r.exit === 0 && p.json(CLAUDE).model === 'opus' && box.network.allowedDomains[0] === 'example.com' && box.filesystem.denyRead[0] === '~/.pgpass' && p.read(CLAUDE).includes('\r\n\t"model"'), r.out);
  is('an exception is added once, behind the ones that were there', JSON.stringify(box.excludedCommands) === '["docker *","npm run dev"]', JSON.stringify(box.excludedCommands));
  is('Codex: what was there stands between our two blocks', p.read(CODEX).includes(codex), p.read(CODEX));
  p.cli('lock', '--except', 'npm start');
  is('other exceptions replace ours and leave theirs', JSON.stringify(p.json(CLAUDE).sandbox.excludedCommands) === '["docker *","npm start"]', p.read(CLAUDE));
  p.cli('lock');
  is('without words the exceptions stay', JSON.stringify(p.json(CLAUDE).sandbox.excludedCommands) === '["docker *","npm start"]');
  // An exception is a command that runs outside the lock with all it starts, so there has to be a way to end the last one.
  const none = p.cli('lock', '--no-except');
  is('an exception says how it is ended', /"npm run dev" runs outside the lock in Claude Code, with everything it starts\. To end that: npx guards-md lock --no-except/.test(r.out), r.out);
  is('--no-except ends ours and leaves theirs', none.exit === 0 && JSON.stringify(p.json(CLAUDE).sandbox.excludedCommands) === '["docker *"]' && !/outside the lock in Claude Code/.test(none.out), `${none.out}\n${p.read(CLAUDE)}`);
  is('and they stay ended at the next run', p.cli('lock').exit === 0 && JSON.stringify(p.json(CLAUDE).sandbox.excludedCommands) === '["docker *"]', p.read(CLAUDE));
  const off = p.cli('lock', '--off');
  is('--off gives Claude Code its file back, byte for byte', p.read(CLAUDE) === claude, p.read(CLAUDE));
  is('--off gives Codex its file back, byte for byte', p.read(CODEX) === codex, `${off.out}\n${p.read(CODEX)}`);
  p.cli('lock');
  const changed = p.json(CLAUDE);
  changed.sandbox.failIfUnavailable = false;
  changed.sandbox.filesystem.denyRead.push('./mine.txt');
  p.put(CLAUDE, JSON.stringify(changed, null, 2));
  is('doctor sees that a value was changed', /behind GUARDS\.md|on for/.test(p.cli('doctor').out) && !/Lock: +on for Claude Code and Codex$/m.test(p.cli('doctor').out), p.cli('doctor').out);
  p.cli('unlock');
  const left = p.json(CLAUDE).sandbox;
  is('what the person changed since stays', left.failIfUnavailable === false && left.filesystem.denyRead.includes('./mine.txt') && left.enabled === false && !left.filesystem.denyRead.includes('./.env'), JSON.stringify(left));
}

if (!onWindows) {
  const p = place('policy');
  p.cli('lock');
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n    - "**/*.sqlite"\n    - "config/keys.json"\n    - "/top.txt"\n    - "~/.aws/**"\n    - "token.txt"\n    - "vault/"\n'));
  is('doctor says that the lock is behind the policy', /behind GUARDS\.md/.test(p.cli('doctor').out), p.cli('doctor').out);
  is('sync --check fails then', p.cli('sync', '--check').exit === 1);
  is('sync brings it in line', p.cli('sync').exit === 0 && p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('a pattern for any depth, a fixed path and a path at home all arrive', ['./**/*.sqlite', './config/keys.json', '~/.aws'].every((x) => deny.includes(x)) && !deny.includes('./**/config/keys.json'), deny.join(' '));
  is('a name tied to the top stays there, and is no path from the root of the disk', deny.includes('./top.txt') && !deny.some((x) => x === '/top.txt' || x === './**/top.txt'), deny.join(' '));
  is('a name alone is shut in every folder, and so is a folder named with a slash at its end', ['./token.txt', './**/token.txt', './vault', './**/vault'].every((x) => deny.includes(x)), deny.join(' '));
  // Claude Code opens what allowRead names inside a closed folder too, and the check keeps vault/.env.example shut.
  const allow = p.json(CLAUDE).sandbox.filesystem.allowRead;
  is('with a folder on the list a template opens at the top only, so the one inside that folder stays shut', allow.includes('./.env.example') && !allow.some((x) => x.includes('**')) && /open at the top of the project only/.test(p.cli('lock').out), allow.join(' '));
  is('and in Codex', ['top.txt', anyCase('**/*.sqlite'), 'config/keys.json', '~/.aws'].every((x) => p.read(CODEX).includes(`"${x}" = "deny"`)), p.read(CODEX));
  {
    const { lines, shut } = codexRules(p.read(CODEX));
    // On Linux Codex closes the files a pattern finds, and a folder is none of them. On macOS a name with a wildcard in it does not cover what is in the folder.
    is('Codex: a listed folder is written with what is in it', [anyCase('**/vault'), anyCase('**/vault/**')].every((x) => lines.includes(x)) && ['vault/key.txt', 'api/vault/deep/key.txt', 'Vault/Key.txt'].every(shut), p.read(CODEX));
    is('Codex: a fixed path stands as it was typed, and in any capitals as well', lines.includes('config/keys.json') && lines.includes(anyCase('config/keys.json')) && shut('Config/Keys.JSON') && !shut('other/config/keys.json'), p.read(CODEX));
  }
  const below = (...lines) => `---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths:\n${lines.map((l) => `    - "${l}"\n`).join('')}---\n`;
  p.put('packages/api/GUARDS.md', below('**/dump.sql', '/packages/api/config/keys.json', '*/api/any.json', 'config/own.json', '/top-of-api.txt'));
  p.put('build/GUARDS.md', below('signing.txt'));
  p.put('private/GUARDS.md', below('**'));
  p.cli('sync');
  const nested = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('a policy in a folder below counts from there', nested.includes('./packages/api/**/dump.sql'), nested.join(' '));
  // The check reads a path with a slash from the top of the project, in a folder's own GUARDS.md too.
  is('there a path from the top is written once, and a star in it stands for that folder', ['./packages/api/config/keys.json', './packages/api/any.json'].every((x) => nested.includes(x)) && !nested.some((x) => x.includes('api/packages')), nested.join(' '));
  is('and a path that leads out of that folder is not written, as the check closes nothing for it', !nested.some((x) => /own\.json|top-of-api/.test(x)), nested.join(' '));
  const said = p.cli('lock').out;
  is('the command says that such a path closes no file, and how to write it', said.includes('packages/api/GUARDS.md lists "config/own.json"') && said.includes('write "packages/api/config/own.json"') && said.includes('write "packages/api/top-of-api.txt"'), said);
  is('a GUARDS.md in a folder called build counts, as it does for the check', nested.includes('./build/signing.txt') && nested.includes('./build/**/signing.txt'), nested.join(' '));
  is('"**" in a folder\'s own GUARDS.md closes that folder, and the lock goes on', nested.includes('./private') && !nested.some((x) => x === './**' || x === './*'), nested.join(' '));
  is('Codex: a folder\'s own GUARDS.md is kept from change as well', ['"packages/api/GUARDS.md" = "read"', '"build/GUARDS.md" = "read"'].every((x) => p.read(CODEX).includes(x)), p.read(CODEX));
  p.put('GUARDS.md', p.read('GUARDS.md').replace('mode: enforce', 'mode: dry-run'));
  const dry = p.cli('lock');
  is('mode: dry-run closes nothing, so nothing is locked', dry.exit === 1 && /mode: dry-run/.test(dry.out), dry.out);
  is('uninstall takes the lock out as well', p.cli('uninstall').exit === 0 && p.read(CLAUDE) === null && p.read(CODEX) === null && !fs.existsSync(path.join(p.dir, '.guards')), fs.readdirSync(p.dir).join(' '));
}

if (!onWindows) {
  // One agent of two cannot be followed for a while. What the note says of it has to stay, or its lock could never be taken out.
  const p = place('left-out');
  const claude = '{"model":"opus"}';
  p.put(CLAUDE, claude);
  p.cli('lock');
  const noted = JSON.stringify(p.json(NOTE).claude);
  const kept = () => p.json(NOTE).agents.includes('claude') && JSON.stringify(p.json(NOTE).claude) === noted;
  fs.mkdirSync(path.join(p.home, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.claude/settings.json'), '{ "sandbox": { "filesystem": { "disabled": true } } }');
  const r = p.cli('lock');
  is('an agent that cannot be followed at a second run keeps its place in the note', r.exit === 1 && /^Locked for Codex:/m.test(r.out) && kept(), `${r.out}\n${p.read(NOTE)}`);
  is('and is not called "not locked" while its earlier lock is in its file', /Claude Code was not brought up to date: .*What an earlier run wrote for it is in \.claude\/settings\.local\.json as it was\./.test(r.out) && !/Claude Code is not locked/.test(r.out), r.out);
  fs.rmSync(path.join(p.home, '.claude/settings.json'));
  // The same through sync: the policy has changed, and Claude Code's file has a slip in it at that moment.
  const locked = p.read(CLAUDE);
  p.put(CLAUDE, locked.replace('{', '{,'));
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n    - "**/*.sqlite"\n'));
  const s = p.cli('sync');
  is('sync keeps it in the note as well, and follows the policy for the other agent', s.exit === 1 && /could not follow GUARDS\.md for Claude Code/.test(s.out) && kept() && p.read(CODEX).includes(anyCase('**/*.sqlite')), `${s.out}\n${p.read(NOTE)}`);
  // A lock that could not follow is no pass and no "ok", and the reason has to be in what is printed, JSON included.
  const check = p.cli('sync', '--check');
  is('sync --check does not say PASS when the lock could not follow', check.exit === 1 && !/PASS/.test(check.out) && /sync check FAIL: the lock does not follow GUARDS\.md\./.test(check.out) && /could not follow GUARDS\.md for Claude Code/.test(check.out), check.out);
  const told = p.cli('sync', '--json');
  const said = (() => {
    try {
      return JSON.parse(told.out);
    } catch {
      return {};
    }
  })();
  is('sync --json says then that it is not ok, and why', told.exit === 1 && said.ok === false && said.inSync === false && said.lock?.left[0].agent === 'claude' && /not valid JSON/.test(said.lock.left[0].reason), told.out);
  p.put(CLAUDE, locked);
  const caught = p.cli('sync');
  is('once the file is put right, sync brings Claude Code in line, and both are content again', caught.exit === 0 && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./**/*.sqlite') && p.cli('sync', '--check').exit === 0 && /PASS/.test(p.cli('sync', '--check').out) && JSON.parse(p.cli('sync', '--json').out).ok === true, `${caught.out}\n${p.cli('sync', '--check').out}`);
  const off = p.cli('lock', '--off');
  is('so --off still gives Claude Code its file back, byte for byte', off.exit === 0 && p.read(CLAUDE) === claude && p.read(CODEX) === null && p.read(NOTE) === null, `${off.out}\n${p.read(CLAUDE)}`);
}

if (!onWindows) {
  const p = place('one-agent');
  const claude = '{\n  "model": "opus"\n}\n';
  p.put(CLAUDE, claude);
  p.cli('lock');
  const locked = p.read(CLAUDE);
  const off = p.cli('lock', '--off', '--agent', 'codex');
  is('--off --agent codex takes the lock out for Codex alone', off.exit === 0 && p.read(CODEX) === null && p.read(CLAUDE) === locked && /out of \.codex\/config\.toml\./.test(off.out), off.out);
  is('doctor says then that it is on for Claude Code', /Lock: +on for Claude Code$/m.test(p.cli('doctor').out), p.cli('doctor').out);
  is('--off for an agent that has no lock says so', /There is no lock for Codex in /.test(p.cli('unlock', '--agent', 'codex').out) && p.read(CLAUDE) === locked);
  is('and --off for the other agent gives its file back', p.cli('unlock', '--agent', 'claude').exit === 0 && p.read(CLAUDE) === claude && p.read(NOTE) === null, p.read(CLAUDE));
}

if (!onWindows) {
  // The note is ignored by git and easily lost. Claude Code's file then still shows the lock, and nobody can say which of its
  // values the person had before. So nothing in it is changed, and the person is told what to do by hand.
  const p = place('no-note');
  const claude = '{"model":"opus"}';
  p.put(CLAUDE, claude);
  p.cli('lock');
  const locked = p.read(CLAUDE);
  fs.rmSync(path.join(p.dir, NOTE));
  const off = p.cli('lock', '--off', '--agent', 'claude');
  is('without the note --off changes nothing in Claude Code\'s file, and says what to do by hand', off.exit === 1 && p.read(CLAUDE) === locked && /the lock is in it, and \.guards\/lock\.json no longer says what stood there before\. Take out by hand what is not yours under "sandbox"/.test(off.out) && !/There is no lock|is taken out/.test(off.out), off.out);
  is('doctor does not say off then', /Lock: +NOT IN ORDER for Claude Code: .*the lock is in it/.test(p.cli('doctor').out), p.cli('doctor').out);
  const again = p.cli('lock');
  is('a new lock does not take the lock\'s own values for the person\'s', again.exit === 1 && p.read(CLAUDE) === locked && /^Locked for Codex:/m.test(again.out) && /then run npx guards-md lock again/.test(again.out) && !('claude' in p.json(NOTE)), `${again.out}\n${p.read(NOTE)}`);
  p.put(CLAUDE, claude);
  is('once the lock is taken out by hand, a new one goes in and comes out again', p.cli('lock').exit === 0 && p.json(CLAUDE).sandbox.enabled === true && p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === claude, p.read(CLAUDE));
  // A note that is there and cannot be read is not "no note": it stays, and so does everything it stands for.
  p.cli('lock');
  const before = [CLAUDE, CODEX].map(p.read).join();
  for (const text of ['{ "agents": ["claude", ', '{"hello": 1}\n']) {
    p.put(NOTE, text);
    const r = p.cli('lock');
    const o = p.cli('lock', '--off', '--agent', 'claude');
    is(`a note that reads ${JSON.stringify(text)} is kept, and nothing is changed by guesswork`, r.exit === 1 && /Nothing was locked\..*cannot be read as the note of the lock/.test(r.out) && o.exit === 1 && /Nothing was taken out/.test(o.out) && p.read(NOTE) === text && [CLAUDE, CODEX].map(p.read).join() === before, `${r.out}\n${o.out}`);
  }
  is('doctor and sync say so too', /Lock: +NOT IN ORDER for Claude Code: .*cannot be read as the note/.test(p.cli('doctor').out) && p.cli('sync').exit === 1, p.cli('doctor').out);
  fs.rmSync(path.join(p.dir, NOTE));
  const un = p.cli('uninstall');
  is('uninstall leaves a lock without its note in place, says so, and ends with 1', un.exit === 1 && p.read(CLAUDE) === locked && /The lock stays in place for Claude Code/.test(un.out), un.out);
}

{
  // What is not known to be ours is not deleted: a file of the name of our list for git, and anything at all where there is no lock.
  const p = place('not-ours');
  p.put('.guards/lock.ignore', 'mine\n');
  const exclude = path.join(p.dir, '.git/info/exclude');
  fs.mkdirSync(path.dirname(exclude), { recursive: true });
  fs.writeFileSync(exclude, '# guards-md:lock:start\n/elsewhere/.guards/lock.json\n# guards-md:lock:end\n');
  const none = p.cli('unlock');
  is('--off with no lock changes no file', none.exit === 0 && /There is no lock/.test(none.out) && p.read('.guards/lock.ignore') === 'mine\n' && fs.readFileSync(exclude, 'utf8').includes('/elsewhere/'), none.out);
  fs.rmSync(exclude);
  p.cli('lock');
  p.cli('unlock');
  is('a file called .guards/lock.ignore that this tool did not write stays, through lock and --off', p.read('.guards/lock.ignore') === 'mine\n' && p.read(CODEX) === null);
}

{
  // --off gives each file back byte for byte, however its last line ended. Codex's file can be shared through git and the
  // note cannot, so the file itself has to say how it ended: each text is tried with the note, and as in a clone without it.
  const p = place('bytes');
  for (const text of ['model = "x"', 'model = "x"\n', 'model = "x"\n\n', '# mine\r\nmodel = "gpt-6"', '# mine\r\nmodel = "gpt-6"\r\n', '\nmodel = "x"\n', 'a = 1\n  ', '\uFEFFmodel = "x"\n']) {
    for (const clone of [false, true]) {
      p.put(CODEX, text);
      const on = p.cli('lock', '--agent', 'codex');
      const mid = p.read(CODEX);
      p.cli('lock', '--agent', 'codex');
      const stable = p.read(CODEX) === mid;
      if (clone) fs.rmSync(path.join(p.dir, NOTE));
      p.cli('lock', '--off', '--agent', 'codex');
      is(`Codex: ${JSON.stringify(text)} comes back byte for byte${clone ? ', without the note too' : ''}`, on.exit === 0 && mid.includes(text.replace('\uFEFF', '')) && mid.includes('default_permissions = "guards"') && stable && p.read(CODEX) === text, JSON.stringify(p.read(CODEX)));
    }
  }
  // A byte order mark is the first sign of a file or no mark at all: in line 5 it is a sign that TOML does not know.
  p.put(CODEX, '\uFEFFmodel = "x"\n');
  p.cli('lock', '--agent', 'codex');
  is('Codex: a byte order mark stays the first sign of the file, with the lock behind it', p.read(CODEX).startsWith('\uFEFF# guards-md:lock:start') && p.read(CODEX).lastIndexOf('\uFEFF') === 0, JSON.stringify(p.read(CODEX).slice(0, 80)));
  p.cli('lock', '--off', '--agent', 'codex');
  // What stands between the two marks is replaced at the next run and deleted by --off. A line that somebody put there since
  // must not go with it, so a block that is not as it was written is left alone.
  p.put(CODEX, 'model = "x"\n');
  p.cli('lock', '--agent', 'codex');
  is('Codex: each block says in its first line that it is replaced, and that a person\'s lines belong outside', (p.read(CODEX).match(/^# guards-md writes, replaces and deletes what stands between these two marks\. Keep your own lines outside them\. \(sum [0-9a-f]{12}\)$/gm) || []).length === 2, p.read(CODEX));
  const added = p.read(CODEX).replace('"GUARDS.md" = "read"', '"GUARDS.md" = "read"\n"build" = "write"');
  p.put(CODEX, added);
  const kept = p.cli('lock', '--off', '--agent', 'codex');
  const again = p.cli('lock', '--agent', 'codex');
  is('Codex: a line added between the marks is not deleted with the lock: the file is left alone, with what to do', added.includes('"build" = "write"') && kept.exit === 1 && /Nothing was taken out\.\s+Codex: .*are not as guards-md wrote them.*Move your own lines out from between the marks/.test(kept.out) && again.exit === 1 && /Codex was not brought up to date/.test(again.out) && p.read(CODEX) === added, `${kept.out}\n${again.out}`);
  p.put(CODEX, added.replace('\n"build" = "write"', '').replace('model = "x"\n', 'model = "x"\n# mine\n'));
  is('once that line stands outside them, --off takes the lock out and leaves the line', p.cli('lock', '--off', '--agent', 'codex').exit === 0 && p.read(CODEX) === 'model = "x"\n# mine\n', p.read(CODEX));
  fs.rmSync(path.join(p.dir, CODEX));
  const exclude = path.join(p.dir, '.git/info/exclude');
  fs.mkdirSync(path.dirname(exclude), { recursive: true });
  for (const text of ['*.log\n\n', '*.log', '*.log\n', '*.log\r\n']) {
    fs.writeFileSync(exclude, text);
    p.cli('lock', '--agent', 'codex');
    const mid = fs.readFileSync(exclude, 'utf8');
    p.cli('lock', '--off', '--agent', 'codex');
    is(`this clone's own list for git, ${JSON.stringify(text)}, comes back byte for byte`, mid.startsWith(text) && mid.includes('/.guards/lock.json') && fs.readFileSync(exclude, 'utf8') === text, JSON.stringify(fs.readFileSync(exclude, 'utf8')));
  }
}

if (!onWindows) {
  // A settings file with no setting in it, or with null or [] where the lock needs an object or a list, comes back as it was written.
  const p = place('shapes');
  const texts = ['', '\n', '{ }', '{\n}\n', '{"sandbox": null}', '{"sandbox":[]}', '{"sandbox": {"filesystem": {"denyRead": null}}}', '{"sandbox": {"filesystem": null}, "model": "x"}',
    '{"sandbox":{"network":null,"excludedCommands":null}}', '{ "sandbox": { "filesystem": { } } }\n', '{"sandbox": {"filesystem": {"denyRead": [ ]}}}', '\uFEFF{"model":"opus"}'];
  for (const text of texts) {
    p.put(CLAUDE, text);
    const on = p.cli('lock', '--agent', 'claude', '--except', 'npm run dev');
    const mid = p.read(CLAUDE);
    p.cli('lock', '--agent', 'claude');
    const stable = p.read(CLAUDE) === mid;
    const off = p.cli('lock', '--off');
    is(`Claude Code: ${JSON.stringify(text)} comes back byte for byte`, on.exit === 0 && /"failIfUnavailable":\s*true/.test(mid) && mid.includes('"npm run dev"') && stable && off.exit === 0 && p.read(CLAUDE) === text && p.read(NOTE) === null, JSON.stringify(p.read(CLAUDE)));
  }
  // A link that leads to no file: the lock would make the file behind it, and --off could not say whose that file is.
  const l = place('dead-link');
  fs.mkdirSync(path.join(l.dir, 'conf'));
  fs.symlinkSync('../conf/local.json', path.join(l.dir, CLAUDE));
  fs.symlinkSync('../conf/codex.toml', path.join(l.dir, CODEX));
  const r = l.cli('lock');
  is('a settings file that is a link to no file is left alone, and no file is made behind it', r.exit === 1 && /Claude Code is not locked: .*is a link to .*local\.json, where no file is\. Make that file, or take the link away/.test(r.out) && /Codex is not locked: .*where no file is/.test(r.out) && fs.readdirSync(path.join(l.dir, 'conf')).length === 0 && l.read(NOTE) === null, r.out);
  l.put('conf/local.json', '{"model":"opus"}');
  l.put('conf/codex.toml', 'model = "x"');
  const on = l.cli('lock');
  const locked = l.read('conf/local.json').includes('failIfUnavailable') && l.read('conf/codex.toml').includes('guards-md:lock:start');
  const off = l.cli('lock', '--off');
  is('once the files are there the lock goes in behind the links, and --off leaves the links and gives the files back', on.exit === 0 && locked && off.exit === 0 && [CLAUDE, CODEX].every((f) => fs.lstatSync(path.join(l.dir, f)).isSymbolicLink()) && l.read('conf/local.json') === '{"model":"opus"}' && l.read('conf/codex.toml') === 'model = "x"', `${on.out}\n${off.out}`);
}

{
  // Two checkouts of one repository share .git/info/exclude, where the lock asks git to pass by the note and the personal
  // settings. And a lock is at the top of a repository, wherever in it --off is run.
  const p = place('worktrees');
  const second = path.join(p.home, 'code/second');
  const gitDo = (...args) => spawnSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.test', ...args], { cwd: p.dir, encoding: 'utf8' });
  gitDo('commit', '-qm', 'start', '--allow-empty');
  gitDo('worktree', 'add', '-q', second, '-b', 'second');
  p.cli('init', '--hooks', '--dir', second);
  p.cli('lock', '--agent', 'codex');
  p.cli('lock', '--agent', 'codex', '--dir', second);
  const exclude = () => fs.readFileSync(path.join(p.dir, '.git/info/exclude'), 'utf8');
  const offered = () => spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: second, encoding: 'utf8' }).stdout;
  const first = p.cli('lock', '--off');
  is('--off in one checkout leaves the lines for git while another checkout has a lock', first.exit === 0 && p.read(CODEX) === null && fs.existsSync(path.join(second, NOTE)) && exclude().includes('/.guards/lock.json') && offered().includes('GUARDS.md') && !/lock\.json/.test(offered()), `${exclude()}\n${offered()}`);
  const last = p.cli('lock', '--off', '--dir', second);
  is('and the last --off takes them out', last.exit === 0 && !fs.existsSync(path.join(second, NOTE)) && !exclude().includes('guards-md'), exclude());
  fs.mkdirSync(path.join(p.dir, 'src'));
  p.cli('lock', '--agent', 'codex');
  const below = p.cli('lock', '--off', '--dir', path.join(p.dir, 'src'));
  is('--off in a folder below the top takes nothing out, and says where the lock is', below.exit === 1 && /There is no lock in .*src\. There is one at the top of this repository\. To take it out: npx guards-md lock --off /.test(below.out) && p.read(CODEX) !== null && exclude().includes('/.guards/lock.json'), below.out);
}

{
  // A GUARDS.md with a mistake in it, in a folder below or at the top: one line with the reason from lock, and from doctor
  // its whole report with the mistake in it. Never the trace of an error.
  const p = place('mistake');
  const noTrace = (out) => !/\bat .*guards-md\.mjs|Error:/.test(out);
  const bad = '---\nguards_spec: "1.0"\nmode: maybe\n---\n';
  p.put('packages/api/GUARDS.md', bad);
  const r = p.cli('lock', '--agent', 'codex');
  is('a mistake in a folder\'s own GUARDS.md: nothing is locked, and one line names the file', r.exit === 1 && r.out.trim() === 'Nothing was locked: packages/api/GUARDS.md: Invalid mode "maybe".' && p.read(CODEX) === null, r.out);
  fs.rmSync(path.join(p.dir, 'packages/api/GUARDS.md'));
  p.cli('lock', '--agent', 'codex');
  p.put('packages/api/GUARDS.md', bad);
  const d = p.cli('doctor');
  is('with the lock on, doctor gives its whole report, and its Lock line names the file', /Policy: .*with mistakes/.test(d.out) && /Set up:/.test(d.out) && /Lock: +in place for Codex as it was last written, and it does not follow GUARDS\.md now: packages\/api\/GUARDS\.md: Invalid mode "maybe"\./.test(d.out) && noTrace(d.out), d.out);
  const dj = p.cli('doctor', '--json');
  const report = (() => {
    try {
      return JSON.parse(dj.out);
    } catch {
      return {};
    }
  })();
  is('doctor --json says the same', report.lock?.on.includes('codex') && report.lock.left[0].reason === 'packages/api/GUARDS.md: Invalid mode "maybe"', dj.out);
  const s = p.cli('sync');
  is('and sync says in one line why the lock could not follow', s.exit === 1 && /The lock could not follow GUARDS\.md for Codex: packages\/api\/GUARDS\.md: Invalid mode "maybe"\./.test(s.out) && noTrace(s.out), s.out);
  fs.rmSync(path.join(p.dir, 'packages/api/GUARDS.md'));
  const policy = p.read('GUARDS.md');
  p.put('GUARDS.md', policy.replace('mode: enforce', 'mode: nonsense'));
  const top = p.cli('doctor');
  is('a mistake in the GUARDS.md at the top does not cut doctor\'s report short either', policy.includes('mode: enforce') && /Policy: .*with mistakes/.test(top.out) && /Set up:/.test(top.out) && /Lock: +in place for Codex as it was last written, and it does not follow GUARDS\.md now: GUARDS\.md: Invalid mode "nonsense"\./.test(top.out) && noTrace(top.out), top.out);
  const l = p.cli('lock', '--agent', 'codex');
  is('and lock says it in one line', l.exit === 1 && l.out.trim() === 'Nothing was locked: GUARDS.md: Invalid mode "nonsense".', l.out);
  p.put('GUARDS.md', policy);
  // doctor tries Codex's lock in a folder that it makes in .guards. Where it cannot make one it says what it knows.
  if (!onWindows) {
    fs.chmodSync(path.join(p.dir, '.guards'), 0o555);
    const shut = p.cli('doctor');
    fs.chmodSync(path.join(p.dir, '.guards'), 0o755);
    is('doctor with a .guards that cannot be written says that the lock is on, and does not end in an error', /Lock: +on for Codex$/m.test(shut.out) && noTrace(shut.out), shut.out);
  }
  fs.renameSync(path.join(p.dir, '.guards'), path.join(p.home, 'guards-aside'));
  const gone = p.cli('doctor');
  is('doctor without .guards gives its whole report as well', /Check: +not installed/.test(gone.out) && /Lock: +on for Codex/.test(gone.out) && noTrace(gone.out), gone.out);
}

{
  const p = place('no-check', { hooks: false });
  const r = p.cli('lock');
  is('without the check it says what comes first', r.exit === 1 && /init --hooks/.test(r.out) && p.read(CLAUDE) === null && p.read(CODEX) === null, r.out);
}

{
  const p = place('windows', { as: 'win32' });
  const r = p.cli('lock');
  is('Windows: Claude Code is left out with the reason, Codex is locked', r.exit === 1 && /WSL2/.test(r.out) && p.read(CLAUDE) === null && p.read(CODEX) !== null, r.out);
}

{
  // One line in place of the two usual ones, as in many a .gitignore, and a folder whose files are listed with a star.
  const p = place('star');
  p.put('GUARDS.md', '---\nguards_spec: "1.0"\nmode: enforce\npii_redaction:\n  deny_paths:\n    - ".env*"\n    - "secrets/*"\n    - "certs-*/"\n---\n');
  const r = p.cli('lock', '--agent', 'codex');
  const { lines, shut } = codexRules(p.read(CODEX) || '');
  is('Codex: ".env*" shuts .env itself, and every name that goes on from it', /^Locked for Codex/m.test(r.out) && ['.env', 'apps/web/.env', '.envrc', '.env~', '.env copy', '.env.local', '.ENV', '.env.~1~', '.env.ключ'].every(shut), `${r.out}\n${p.read(CODEX)}`);
  is('Codex: and leaves the three templates open', !['.env.example', '.env.sample', 'apps/.env.template'].some(shut), p.read(CODEX));
  is('Codex: "secrets/*" is every name in that folder, a template too, as it is for the check', lines.includes(anyCase('secrets/*')) && ['secrets/@prod.json', 'secrets/#old.txt', 'secrets/ключ.txt', 'secrets/.env.example'].every(shut) && !shut('secrets/deep/x.txt'), p.read(CODEX));
  is('Codex: a folder with a star in its name is shut with what is in it', ['certs-prod/k.txt', 'ops/certs-old/deep/k.txt'].every(shut) && !shut('certs.txt'), p.read(CODEX));
}

{
  // What `guards-md check` fails closes no file, and a lock made of it would say that it does. "*" at the top is every file.
  const p = place('refused');
  const policy = p.read('GUARDS.md');
  for (const [line, why] of [['**/*.{pem,key}', /not read as a choice/], ['!.env.test', /no exceptions with !/], ['*', /closes the whole project/]]) {
    p.put('GUARDS.md', policy.replace(/deny_paths:\r?\n/, `deny_paths:\n    - "${line}"\n`));
    const r = p.cli('lock');
    is(`a list with "${line}" in it is not locked, and the reason is given`, r.exit === 1 && /Nothing was locked/.test(r.out) && why.test(r.out) && [CLAUDE, CODEX, NOTE].every((f) => p.read(f) === null), r.out);
  }
}

if (process.platform !== 'win32') {
  const bare = place('linux-bare', { as: 'linux' });
  const r = bare.cli('lock', '--agent', 'claude');
  is('Linux without bubblewrap: nothing is written, and the line to install it is there', r.exit === 1 && /apt-get install bubblewrap socat/.test(r.out) && bare.read(CLAUDE) === null && bare.read(NOTE) === null, r.out);
  const held = place('linux-held', { as: 'linux', bin: { bwrap: '#!/bin/sh\necho "bwrap: setting up uid map: Permission denied" >&2\nexit 1\n', socat: '#!/bin/sh\n' } });
  const h = held.cli('lock', '--agent', 'claude');
  is('Linux where bubblewrap cannot start: the reason and the page', h.exit === 1 && /uid map/.test(h.out) && /apparmor/.test(h.out) && held.read(CLAUDE) === null, h.out);
  const fine = place('linux', { as: 'linux', bin: { bwrap: '#!/bin/sh\nexit 0\n', socat: '#!/bin/sh\n' } });
  const inner = place('linux-inner', { as: 'linux', bin: { bwrap: '#!/bin/sh\ncase "$*" in *unshare\\ --user*) echo "unshare: write failed /proc/self/setgroups: Permission denied" >&2; exit 1;; esac\nexit 0\n', socat: '#!/bin/sh\n' } });
  const i = inner.cli('lock', '--agent', 'claude');
  is('Linux where bubblewrap starts and nothing runs in it: refused as well', i.exit === 1 && /setgroups/.test(i.out) && inner.read(CLAUDE) === null, i.out);
  fs.mkdirSync(path.join(fine.home, '.config/git'), { recursive: true });
  fs.writeFileSync(path.join(fine.home, '.config/git/ignore'), '*.swp\n');
  is('Linux with both: locked', fine.cli('lock', '--agent', 'claude').exit === 0 && fine.json(CLAUDE).sandbox.enabled === true);
  const exact = fine.json(CLAUDE).sandbox.filesystem.denyRead;
  is('Linux: the sandbox goes by the exact name there, so Claude Code gets each letter in both forms', ['./.env', `./${anyCase('.env')}`, `./${anyCase('**/.env')}`, `./${anyCase('**/*.pem')}`].every((x) => exact.includes(x)) && !exact.includes('./**/*.pem'), exact.join(' '));
  const list = fine.read('.guards/lock.ignore');
  is('Linux: the git commands of the agent pass by the placeholders of its sandbox, and what the person ignores everywhere', fine.json(CLAUDE).env.GIT_CONFIG_VALUE_0 === path.join(fine.dir, '.guards/lock.ignore') && /^\.bash_profile$/m.test(list) && /^\.claude\/agents$/m.test(list) && /^\.claude\/commands$/m.test(list) && /^\*\.swp$/m.test(list), list);
  is('Linux: --off takes that out as well', fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === null && fine.read('.guards/lock.ignore') === null);
  // The three names under "env" by which the agent's git gets its list. A value of the person's under one of them is not written over.
  const mine = '{\n  "env": {\n    "GIT_CONFIG_KEY_0": "user.name",\n    "GIT_CONFIG_VALUE_0": "Me"\n  }\n}\n';
  fine.put(CLAUDE, mine);
  const own = fine.cli('lock', '--agent', 'claude');
  is('Linux: git settings of the person\'s own under "env" stay as they are', own.exit === 0 && fine.json(CLAUDE).sandbox.enabled === true && JSON.stringify(fine.json(CLAUDE).env) === '{"GIT_CONFIG_KEY_0":"user.name","GIT_CONFIG_VALUE_0":"Me"}', fine.read(CLAUDE));
  is('Linux: and --off gives that file back byte for byte', fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === mine, fine.read(CLAUDE));
  for (const text of ['{"env": null}', '{"env": {"A": "1"}}', '']) {
    fine.put(CLAUDE, text);
    const on = fine.cli('lock', '--agent', 'claude');
    const set = /"GIT_CONFIG_COUNT":\s*"1"/.test(fine.read(CLAUDE));
    is(`Linux: ${JSON.stringify(text)} comes back byte for byte`, on.exit === 0 && set && fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === text, JSON.stringify(fine.read(CLAUDE)));
  }
  fine.put('.guards/lock.ignore', 'mine\n');
  fine.put(CLAUDE, '{}\n');
  const foreign = fine.cli('lock', '--agent', 'claude');
  is('Linux: a file called .guards/lock.ignore that this tool did not write is not written over', foreign.exit === 1 && /lock\.ignore is left as it is: it is not the list that guards-md lock writes there\. Move it away/.test(foreign.out) && fine.read('.guards/lock.ignore') === 'mine\n' && fine.read(CLAUDE) === '{}\n', foreign.out);
  const answers = { shut: 'echo guards-md-plain; echo "cat: denied" >&2; exit 1', open: 'echo guards-md-plain; echo guards-md-closed', broken: 'echo "no sandbox here" >&2; exit 1' };
  for (const [name, line] of Object.entries(answers)) {
    const c = place(`codex-${name}`, { bin: { codex: `#!/bin/sh\n${line}\n` } });
    const t = c.cli('lock', '--agent', 'codex');
    if (name === 'shut') is('Codex keeps the file shut: said so', t.exit === 0 && /tried just now, and a listed file did not open/.test(t.out), t.out);
    if (name === 'open') is('Codex opens the file: NOT LOCKED, and what to do', t.exit === 1 && /NOT LOCKED/.test(t.out) && /trust/.test(t.out), t.out);
    if (name === 'broken') is('Codex cannot start its sandbox: said so, and its settings are taken back', t.exit === 1 && /Codex is not locked: its sandbox does not start here \(no sandbox here\)/.test(t.out) && c.read(CODEX) === null && c.read(NOTE) === null, t.out);
    is(`Codex ${name}: nothing of the trial is left`, !fs.readdirSync(path.join(c.dir, '.guards')).some((f) => f.startsWith('try-')));
  }
  // A sandbox that stops starting after the lock went in. The second run must leave Codex's file as it was before that run:
  // with the earlier lock in it, which the note still knows, and not without any.
  const later = place('codex-later');
  later.put(CODEX, 'model = "x"\n');
  later.cli('lock', '--agent', 'codex');
  const stood = later.read(CODEX);
  later.put('GUARDS.md', later.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n    - "**/*.sqlite"\n'));
  fs.writeFileSync(path.join(later.home, 'bin/codex'), `#!/bin/sh\n${answers.broken}\n`, { mode: 0o755 });
  const b = later.cli('lock', '--agent', 'codex');
  is('Codex stops starting its sandbox after the lock went in: its file is as it was before that run, and that is said', b.exit === 1 && /Codex was not brought up to date: its sandbox does not start here \(no sandbox here\)\. What an earlier run wrote for it is in \.codex\/config\.toml as it was\./.test(b.out) && !/Written:/.test(b.out) && stood.includes('guards-md:lock:start') && later.read(CODEX) === stood && later.json(NOTE).agents.includes('codex'), `${b.out}\n${later.read(CODEX)}`);
  fs.rmSync(path.join(later.home, 'bin/codex'));
  is('and --off still gives that file back', later.cli('lock', '--off').exit === 0 && later.read(CODEX) === 'model = "x"\n' && later.read(NOTE) === null, later.read(CODEX));
  // The trial has to ask for a file inside a listed folder: a file that only bears the folder's name is shut where the folder is open.
  const asks = place('codex-asked', { bin: { codex: '#!/bin/sh\nprintf "%s\\n" "$@" > "$HOME/asked.txt"\necho guards-md-plain\nexit 1\n' } });
  asks.put('GUARDS.md', asks.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n    - "vault/"\n'));
  asks.cli('lock', '--agent', 'codex');
  const asked = fs.existsSync(path.join(asks.home, 'asked.txt')) ? fs.readFileSync(path.join(asks.home, 'asked.txt'), 'utf8').split('\n') : [];
  is('Codex is asked for a file inside a listed folder, and for one of each other pattern', [/\/vault\/probe\.txt$/, /\/\.env$/, /\/\.env\.probe$/, /\/probe\.pem$/, /\/plain\.txt$/].every((re) => asked.some((a) => re.test(a))), asked.join(' '));
}

{
  const p = place('codex-clash');
  const cases = {
    'sandbox_mode = "workspace-write"\n': /sandbox_mode/, 'default_permissions = "mine"\n': /profile of its own/, '[permissions.guards]\nextends = ":read-only"\n': /profile of its own/,
    'permissions = { a = {} }\n': /profile of its own/, 'notes = """\n[x]\n"""\n': /several lines/, '# guards-md:lock:start\nx = 1\n': /Put that right by hand/,
    // Behind a byte order mark the first line is a line like any other.
    '\uFEFFsandbox_mode = "workspace-write"\n': /sandbox_mode/, '\uFEFFdefault_permissions = "mine"\n': /profile of its own/,
  };
  for (const [text, why] of Object.entries(cases)) {
    p.put(CODEX, text);
    const r = p.cli('lock', '--agent', 'codex');
    is(`Codex: ${JSON.stringify(text)} is left alone with the reason`, r.exit === 1 && why.test(r.out) && p.read(CODEX) === text, r.out);
  }
  p.put(CODEX, '[permissions.other]\nextends = ":read-only"');
  {
    const r = p.cli('lock', '--agent', 'codex');
    is('Codex: a profile of another name is no obstacle', r.exit === 0, `${r.out}\n${p.read(CODEX)}`);
  }
  fs.mkdirSync(path.join(p.home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.codex/config.toml'), 'sandbox_mode = "danger-full-access"\n');
  const clone = place('codex-clone');
  clone.cli('lock', '--agent', 'codex', '--free');
  fs.rmSync(path.join(clone.dir, NOTE));
  is('Codex: a clone without the note is in line, --free included', clone.cli('sync', '--check').exit === 0, clone.cli('sync', '--check').out);
  is('and can take the lock out', clone.cli('lock', '--off').exit === 0 && clone.read(CODEX) === null, clone.read(CODEX));
  is('Codex: sandbox_mode in the home folder counts too', p.cli('lock', '--agent', 'codex').exit === 1);
}

if (!onWindows) {
  const p = place('claude-clash');
  p.put(CLAUDE, '{ "sandbox": { "enabled": true, }');
  const r = p.cli('lock', '--agent', 'claude');
  is('Claude Code: a file that is not JSON is left alone', r.exit === 1 && /not valid JSON/.test(r.out) && p.read(CLAUDE) === '{ "sandbox": { "enabled": true, }', r.out);
  fs.rmSync(path.join(p.dir, CLAUDE));
  fs.mkdirSync(path.join(p.home, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.claude/settings.json'), '{ "sandbox": { "filesystem": { "disabled": true } } }');
  is('Claude Code: a sandbox that leaves files open is no lock', p.cli('lock', '--agent', 'claude').exit === 1 && p.read(CLAUDE) === null);
}

if (!onWindows) {
  const p = place('says');
  p.put('.env', 'K=1\n');
  fs.linkSync(path.join(p.dir, '.env'), path.join(p.dir, 'copy.txt'));
  p.put('package.json', JSON.stringify({ scripts: { dev: 'next dev', test: 'vitest', start: 'node --env-file=.env server.js', lint: 'eslint .' } }));
  p.put('compose.yaml', 'services: {}\n');
  spawnSync('git', ['remote', 'add', 'origin', 'git@github.com:acme/app.git'], { cwd: p.dir });
  // A link that bears a listed name and leads to a file that is not listed, and a key 13 names down, one further than Codex looks on Linux.
  const deep = 'a/b/c/d/e/f/g/h/i/j/k/l/deep.pem';
  p.put('config/app-values', 'K=2\n');
  p.put('a/b/c/d/e/f/g/h/i/j/k/near.pem', 'K=3\n');
  p.put(deep, 'K=4\n');
  fs.mkdirSync(path.join(p.dir, 'apps/web'), { recursive: true });
  fs.symlinkSync('../../config/app-values', path.join(p.dir, 'apps/web/.env'));
  const r = p.cli('lock');
  is('it names what will stop, with the words to let it through', ['npm run dev', 'npm run start', 'docker compose *', 'git push *'].every((c) => r.out.includes(`--except "${c}"`)), r.out);
  is('and nothing that will not', !/npm run (?:test|lint)/.test(r.out), r.out);
  is('it names a second name of a listed file', /\.env has another name on this disk, copy\.txt,/.test(r.out), r.out);
  is('it names a link whose file is not on the list, and what to add', r.out.includes('apps/web/.env is a link to config/app-values, which is not on the list, so what it holds stays open. Add "config/app-values" to deny_paths.'), r.out);
  is('it names a listed file that lies deeper than Codex looks on Linux and Windows, and how to list it', r.out.includes(`${deep} lies deeper than Codex looks`) && r.out.includes(`"/${deep}"`) && !r.out.includes('near.pem'), r.out);
  is('and the first line does not say that the listed files cannot be read without pointing there', /^Locked for .*, apart from what is named under "Still open" below\.$/m.test(r.out), r.out);
  is('an exception that is there is not offered again', !p.cli('lock', '--except', 'npm run dev').out.includes('"dev" in package.json'));
  is('an https remote is no reason', (() => { spawnSync('git', ['remote', 'set-url', 'origin', 'https://github.com/acme/app.git'], { cwd: p.dir }); return !p.cli('lock').out.includes('git push'); })());
  const json = JSON.parse(p.cli('lock', '--json').out);
  is('--json says the same', json.ok && json.locked.length === 2 && json.except[0] === 'npm run dev' && json.secondNames[0].others[0] === 'copy.txt' && json.links[0].file === 'apps/web/.env' && json.links[0].to === 'config/app-values' && json.tooDeep[0] === deep, JSON.stringify(json));
  is('Claude Code alone has no such depth, so nothing is said of it', !p.cli('lock', '--agent', 'claude').out.includes('lies deeper'));
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, `deny_paths:\n    - "config/app-values"\n    - "/${deep}"\n`));
  const listed = p.cli('lock');
  is('once both are listed the way it said, they are shut and nothing is left to say of them', !/is a link to|lies deeper/.test(listed.out) && p.read(CODEX).includes(`"${deep}" = "deny"`) && p.read(CODEX).includes('"config/app-values" = "deny"'), listed.out);
}

if (!onWindows) {
  const p = place('dry');
  const r = p.cli('lock', '--dry-run');
  is('--dry-run writes nothing', r.exit === 0 && /Would be written/.test(r.out) && [CLAUDE, CODEX, NOTE].every((f) => p.read(f) === null), r.out);
  p.cli('lock');
  const before = [CLAUDE, CODEX, NOTE].map(p.read).join();
  is('--off --dry-run writes nothing', p.cli('lock', '--off', '--dry-run').exit === 0 && [CLAUDE, CODEX, NOTE].map(p.read).join() === before);
  is('an unknown agent is refused', p.cli('lock', '--agent', 'cursor').exit === 1);
  is('an unknown option is refused', p.cli('lock', '--hard').exit === 1);
}

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} checks right`);
process.exit(wrong > 0 ? 1 : 0);

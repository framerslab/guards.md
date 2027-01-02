#!/usr/bin/env node
// test-lock.mts: what `guards-md lock` writes, where it must write nothing, and that `lock --off` puts everything back. Each
// case has a home folder of its own. scripts/agents/lock.mjs starts the real programs; this one needs Node and git alone.
import './own-git.mjs';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { matchDenyPath } from '../packages/guards-cli/guards-core.mjs';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-lock-')));
export interface LockTestPlace {
  home: string;
  dir: string;
  cli: (...args: string[]) => { exit: number | null; out: string };
  put: (rel: string, text: string) => void;
  read: (rel: string) => string | null;
  json: (rel: string) => any;
}

export interface ParsedSandboxRules {
  lines: string[];
  shut: (name: string) => boolean;
}

let wrong = 0;
let checks = 0;
const is = (what: string, ok: unknown, detail: string = ''): void => {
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
const place = (name: string, { as = onWindows ? 'win32' : 'darwin', bin = {}, hooks = true }: { as?: string; bin?: Record<string, string>; hooks?: boolean } = {}): LockTestPlace => {
  const home = path.join(root, name);
  const dir = path.join(home, 'code/app');
  const tools = path.join(home, 'bin');
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(tools);
  for (const [tool, text] of Object.entries(bin)) fs.writeFileSync(path.join(tools, tool), text, { mode: 0o755 });
  const env: Record<string, any> = { ...process.env, HOME: home, USERPROFILE: home, GIT_CONFIG_GLOBAL: path.join(home, 'none'), PATH: [tools, path.dirname(git)].join(path.delimiter), AS_SYSTEM: as, CODEX_HOME: path.join(home, '.codex') };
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
// The deny lines of Codex's file as rules, to see which paths they close, read as Codex reads them (seatbelt.rs and bwrap.rs, 0.180):
// **/ is any depth, * and ? stay in one name, {a,b} is either, [ab] and [!ab] are one sign. A line with none of * ? [ is a path, braces
// and all, and closes a folder with what is in it. "/**" begins a rule for the whole disk. Where "**/" begins one, Codex goes through
// the project on Linux, as many names deep as the file says, counted from the last folder before the first special sign.
const codexRules = (toml: string): ParsedSandboxRules => {
  const lines = [...toml.matchAll(/^"(.+)" = "deny"\r?$/gm)].map(([, x]) => x);
  const looks = Number(/^glob_scan_max_depth = (\d+)/m.exec(toml)?.[1] ?? Infinity);
  const rules = lines.map((x) => {
    const at = x.search(/[*?[]/);
    if (at === -1) return (name) => name === x || name.startsWith(`${x}/`);
    let re = '';
    let open = 0;
    for (let i = 0; i < x.length; i += 1) {
      const end = x[i] === '[' ? x.indexOf(']', i) : -1;
      if (x.startsWith('**/', i)) { re += '(?:.*/)?'; i += 2; } else if (x.startsWith('**', i)) { re += '.*'; i += 1; } else if (x[i] === '*') re += '[^/]*';
      else if (x[i] === '?') re += '[^/]';
      else if (x[i] === '{') { re += '(?:'; open += 1; } else if (x[i] === '}' && open > 0) { re += ')'; open -= 1; } else if (x[i] === ',' && open > 0) re += '|';
      else if (end > i) { re += `[${x[i + 1] === '!' ? '^' : ''}${x.slice(x[i + 1] === '!' ? i + 2 : i + 1, end).replace(/[\\[\]^]/g, '\\$&')}]`; i = end; } else re += x[i].replace(/[.+^$|()\\{}[\]]/g, '\\$&');
    }
    const from = x.slice(0, Math.min(at, x.includes('{') ? x.indexOf('{') : at)).split('/').length - 1;
    const rule = new RegExp(`^${re}$`);
    return (name) => (x.startsWith('/**') ? rule.test(`/disk/${name}`) : rule.test(name) && name.split('/').length - from <= looks);
  });
  return { lines, shut: (name) => rules.some((r) => r(name)) };
};
// On a Mac Codex's file has the patterns for the top of the project alone, elsewhere for every folder.
const everyFolder = onWindows ? '**/' : '';
// Claude Code's two lists as rules, the way its settings reference reads them: an entry closes the file or the folder it names,
// a folder with everything in it; **/ is any depth, the top included; an "allowRead" entry opens the file it names again. A
// path with brackets and no star is read both ways, as it is typed and as a pattern. "/**/.env" is every folder of the disk.
// `exact`: the sandbox goes by the exact name, as on Linux, where a [..] in an entry stands for one sign of those in it. An entry in full is
// one of the project: every project here is code/app in a folder of its own.
const claudeRules = (box: any, exact?: boolean): { shut: (name: string) => boolean } => {
  const rule = (entry, inside) => new RegExp(`^${entry.replace(/^\.\//, '').replace(/\*\*\/|\*|\?|[.+^${}()|\\]/g, (m) => ({ '**/': '(?:.*/)?', '*': '[^/]*', '?': '[^/]' }[m] || `\\${m}`))}${inside}$`, exact ? '' : 'i');
  const both = (x, inside) => [rule(x, inside), ...(/[[\]]/.test(x) && !/[*?]/.test(x) ? [rule(x.replace(/\[/g, '[[]'), inside)] : [])];
  const here = (list) => (list || []).map((x) => x.replace(/^\/(?!\*\*\/).*?\/code\/app\//, './')).filter((x) => x.startsWith('./') || x.startsWith('/**/')).map((x) => x.replace(/^\/(?=\*\*\/)/, ''));
  const deny = here(box.filesystem?.denyRead).flatMap((x) => both(x, '(?:/.*)?'));
  // A pattern opens only where a closed one takes the name that the sandbox makes of it, with an x for each star (macos-sandbox-utils.ts, entrySamplePath).
  const isInside = (x) => !/[*?]/.test(x) || deny.some((r) => r.test(x.replace(/^\.\//, '').replace(/\[[^\]]*\]|[*?]+/g, 'x')));
  const allow = here(box.filesystem?.allowRead).filter(isInside).flatMap((x) => both(x, ''));
  return { shut: (name) => deny.some((r) => r.test(name)) && !allow.some((r) => r.test(name)) };
};
// The files of a project by the names they have on this disk, without those that git, the check and the agents keep.
// A line that keeps folders of the project from being removed or renamed in Codex on macOS, which holds every folder that any part
// of a pattern up to a slash can mean. A part with an open bracket means no folder there is, so "/**[/].env" holds none. A listed
// folder itself, and the folders on the way to it, may be held.
const holdsFolders = (line) => line.replace(/\/\*\*$/, '').split('/').slice(0, -1).some((_, i, parts) => {
  const part = parts.slice(0, i + 1).join('/');
  return /[*?[]/.test(part) && part.lastIndexOf('[') <= part.lastIndexOf(']');
});
const HERE = ' # a listed file or folder leads here, on this disk';
const filesOf = (dir) => fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.relative(dir, path.join(e.parentPath || e.path, e.name)).split(path.sep).join('/')).filter((f) => !/^\.(?:git|guards|claude|codex|cursor|opencode)\//.test(f));
// Of the lines under "Still open", those that are about anything but the copy of a folder, which on a Mac opens what is shut by its
// place alone: a second name of a file, what a link leads to, a listed folder.
const stillOpen = (out) => (/^Still open:\n((?:  - .*\n)+)/m.exec(out)?.[1] || '').split('\n').filter((l) => l && !l.includes('one system call (clonefile)'));
// A GUARDS.md that lists these lines and nothing else.
const below = (...lines) => `---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths:\n${lines.map((l) => `    - "${l}"\n`).join('')}---\n`;
const policy = (...lines) => `---\nguards_spec: "1.0"\nmode: enforce\npii_redaction:\n  deny_paths:\n${lines.map((l) => `    - ${JSON.stringify(l)}\n`).join('')}---\n`;
// Stand-ins for the two programs Claude Code's sandbox is made of on Linux, for the cases that pretend to run there.
const linuxSandbox = { bwrap: '#!/bin/sh\nexit 0\n', socat: '#!/bin/sh\n' };

if (!onWindows) {
  const p = place('plain');
  const r = p.cli('lock');
  const box = p.json(CLAUDE).sandbox;
  is('lock ends with 0', r.exit === 0, r.out);
  is('it says for whom', /^Locked for Claude Code and Codex:/m.test(r.out), r.out);
  is('Claude Code: the sandbox is on, has to start, and lets no command out', box.enabled && box.failIfUnavailable && box.allowUnsandboxedCommands === false, JSON.stringify(box));
  is('Claude Code: .env is shut at the top and below, one that is made later as well', ['.env', '.env.local', 'apps/web/.env', 'a/b/c/d/.env.production'].every((f) => claudeRules(box, true).shut(f)), box.filesystem.denyRead.join(' '));
  is('Claude Code: .env.example opens, at the top and in every folder', !['.env.example', 'apps/web/.env.example', '.env.server.example'].some((f) => claudeRules(box, true).shut(f)), box.filesystem.allowRead.join(' '));
  is('Claude Code: a name that only ends like a template stays shut, as it does for the check', ['.env.prod-example', '.env.local_sample', '.env.mytemplate', 'sub/.env.ci-example', '.env.examples'].every((f) => claudeRules(box, true).shut(f) && matchDenyPath(f, ['**/.env', '**/.env.*'])), box.filesystem.allowRead.join(' '));
  for (const rel of ['.env.sample', 'apps/web/.env.local.template', '.env.prod-sample']) p.put(rel, 'K=\n');
  p.cli('sync');
  is('Claude Code: any other template opens where it lies', !['.env.sample', 'apps/web/.env.local.template'].some((f) => claudeRules(p.json(CLAUDE).sandbox, true).shut(f)) && claudeRules(p.json(CLAUDE).sandbox, true).shut('.env.prod-sample'), p.json(CLAUDE).sandbox.filesystem.allowRead.join(' '));
  for (const rel of ['.env.sample', 'apps/web/.env.local.template', '.env.prod-sample']) fs.rmSync(path.join(p.dir, rel));
  p.cli('lock');
  // macOS goes through every rule for each file a program opens or looks at: 53 rules here and 96 in Codex's file took a build from
  // half a second to twenty. scripts/agents/speed.mjs measures it, and this keeps the number small.
  is('few rules: no more than 6 for Claude Code and 4 for Codex with the usual list', box.filesystem.denyRead.length <= 6 && box.filesystem.allowRead.length <= 3 && codexRules(p.read(CODEX)).lines.length <= 4, `${box.filesystem.denyRead.join(' ')}\n${p.read(CODEX)}`);
  is('Claude Code: package caches can be written, nothing on the PATH can', box.filesystem.allowWrite.includes('~/.npm/_cacache') && !box.filesystem.allowWrite.some((x) => /(?:^|\/)s?bin(?:\/|$)/.test(x) || ['~', '~/', '/', '~/.cargo', '~/go', '~/.bun'].includes(x)));
  // Where package managers put programs that the PATH or npx finds later, and what a shell, an agent or a test starts from a cache. None of
  // them may be writable, and no folder around one, so ~/.cache is not open whole.
  const startedLater = ['~/.cache/p10k-instant-prompt-me.zsh', '~/.cache/codex-runtimes', '~/.cache/pre-commit', '~/.cache/node/corepack', '~/.cache/ms-playwright', '~/Library/Caches/ms-playwright', '~/Library/Caches/Cypress',
    '~/.npm/_npx', '~/.npm-global/bin', '~/.cargo/bin', '~/go/bin', '~/.bun/bin', '~/.yarn/bin', '~/.local/bin', '~/.local/share/pnpm', '~/Library/pnpm', '~/.deno/bin', '~/.dotnet/tools', '~/.composer/vendor/bin', '~/bin'];
  is('Claude Code: no folder that programs are started from later can be written, and none around one', !startedLater.some((f) => box.filesystem.allowWrite.some((x) => f === x || f.startsWith(`${x}/`))), box.filesystem.allowWrite.join(' '));
  is('Claude Code: the stores of pip, uv, Go and others in those caches can be written', ['~/.cache/uv', '~/.cache/pip', '~/Library/Caches/pip', '~/Library/Caches/go-build'].every((x) => box.filesystem.allowWrite.includes(x)), box.filesystem.allowWrite.join(' '));
  // npx starts programs from ~/.npm/_npx, and an MCP server started with npx runs outside the sandbox.
  is('Claude Code: of ~/.npm only the downloads and the logs, not the programs that npx starts', !box.filesystem.allowWrite.some((x) => x === '~/.npm' || x.includes('_npx')) && box.filesystem.allowWrite.includes('~/.npm/_logs'), box.filesystem.allowWrite.join(' '));
  // Read-only is not enough there: on macOS an npx that can read that folder and not write to it tries for ever.
  is('Claude Code and Codex: the programs that npx fetches are shut whole, so npx ends at once', box.filesystem.denyRead.includes('~/.npm/_npx') && p.read(CODEX).includes('"~/.npm/_npx" = "deny"'), `${box.filesystem.denyRead.join(' ')}\n${p.read(CODEX)}`);
  is('it says where commands can still write, and what that means', /A command can leave a program in the project or in a package cache, and that runs outside the lock when you or the agent start it later\./.test(r.out), r.out);
  // The check refuses "cat ../other/.env" too. A sandbox closes paths, and the ones written count from the top of the project.
  is('it says that the files are shut inside this project, and that a listed name elsewhere stays open', /^Locked for .* can't read .* in this project\.$/m.test(r.out) && /Apart from that the lock holds inside this project\. A file of a listed name in another folder stays open to a script/.test(r.out) && /list it with ~\/ in front/.test(r.out), r.out);
  is('it gives the list as a person types it, and says what stays open on purpose', /can't read \.env, \.env\.\*, \*\.pem, \*\.key and \d+ more in this project/.test(r.out) && /^Not shut: templates \(\.env\.example, \.env\.sample, \.env\.template\), and the public certificates that pip and others need \(cacert\.pem, roots\.pem\)\.$/m.test(r.out), r.out);
  is('on a Mac it says first which names are shut on the whole disk, since another project and a test meet that', /Good to know:\n  - On a Mac \.env and \.env\.\* are shut on the whole disk, in other projects and temporary folders too\./.test(r.out), r.out);
  is('nothing is said of what is not here: a copy, git, a package, a search that ended early, a profile', !/clonefile|is in git|in node_modules come|holds more than|permission profile|info\/exclude/.test(r.out), r.out);
  is('nothing is said of Linux or of a linked checkout where neither is so', !/On Linux|localhost|linked checkout|is not there yet/.test(r.out), r.out);
  // Claude Code takes the check from the folder it is started in, and the lock from the top. Codex reads the profile from a folder below as
  // well, and counts its paths from there, so that "**/.env" no longer reaches the .env at the top.
  is('it says for each agent what happens when it is started in a folder below the top', r.out.includes('Start the agent at the top of this project. From a folder below it Claude Code has the lock and not the check, and Codex counts the paths of the lock from that folder.'), r.out);
  is('it says what a sandbox means for somebody who had none, that .env is made by hand, and that a server outside hands files out', /Claude Code: with the lock, commands run in its sandbox\. They write in this project/.test(r.out) && /A command can't make, change, move or delete a listed file either.* So make \.env yourself: cp \.env\.example \.env$/m.test(r.out) && /A server that you started for this folder \(python3 -m http\.server\) hands out \.env\./.test(r.out), r.out);
  const toml = p.read(CODEX);
  is('Codex: the profile is chosen above the first table', toml.indexOf('default_permissions = "guards"') > -1 && toml.indexOf('default_permissions') < toml.indexOf('['), toml);
  is('Codex on a Mac: .env is shut in every folder whatever its capitals', ['.env', '.ENV', 'apps/web/.Env', 'a/b/c/d/.env'].every(codexRules(toml).shut) && toml.includes('extends = ":workspace"'), toml);
  {
    const { lines, shut } = codexRules(toml);
    is('Codex: every .env file is shut', ['.env', 'apps/web/.env', '.ENV', '.env.local', '.env.production', '.env.e', '.env.exam', '.env.examples', '.env.example.local', '.env.test', '.env.templ', '.env.sample2', '.env.s', '.env._x', '.env.1', '.Env.Local'].every(shut), toml);
    // One pattern with **/ and Codex's sandbox on macOS holds every folder of the project where it is: no "rm -rf dist", no
    // "npm ci", no rename in src. "/**/" with a plain name behind it, for the whole disk, does not do that.
    is('Codex on a Mac: no line that would keep a folder from being removed or renamed', !lines.some(holdsFolders), toml);
    // A copy that cp --backup leaves, and names in other alphabets: the first sign behind the dot can be any sign at all.
    is('Codex: also one whose name goes on with a sign that is no letter', ['.env.~1~', '.env.@prod', '.env.#old', '.env.ключ', '.env.名簿', '.env. copy'].every(shut), toml);
    is('Codex: the templates open', !['.env.example', '.env.sample', '.env.template', '.env.server.example', 'apps/web/.env.example', 'apps/web/.env.server.example'].some(shut), toml);
    is('Codex: so do the public certificates that come with pip and others', !['cacert.pem', 'roots.pem', 'vendor/x/cacert.pem'].some(shut), toml);
    is('Codex: other files open', !['README.md', 'src/env.js', '.envrc', 'server.txt'].some(shut), toml);
    // Behind **/ the sandbox of macOS takes "[!st]" for every sign there is, and "[!s-t]" for what it says.
    const sideBySide = (set) => [...set.replace(/.-./g, '')].some((s, i, all) => all.some((o) => o.charCodeAt(0) === s.charCodeAt(0) + 1));
    is('Codex: "any sign but" never names two neighbours of the alphabet one by one', lines.some((x) => x.includes('[!')) && !lines.some((x) => [...x.matchAll(/\[!([^\]]*)\]/g)].some(([, set]) => sideBySide(set))), toml);
  }
  is('Codex: no network and no commits by itself', !/network|"\.git"/.test(toml));
  // Codex starts the check from .guards outside its sandbox, so a command that could write there could switch it off.
  is('Codex: a command can read the check and the list, and change neither', toml.includes('".guards" = "read"') && toml.includes('"GUARDS.md" = "read"'), toml);
  is('Codex: nor what Claude Code starts and reads its lock from. What is not there gets no line, and a folder is not held whole', toml.includes('".claude/settings.json" = "read"') && !/"\.(?:cursor|vscode|mcp\.json)|"\.claude" =/.test(toml), toml);
  is('Codex: it says that nothing was tried without Codex here', /Codex: written, and not tried, because Codex is not on this machine/.test(r.out), r.out);
  const seen = spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: p.dir, encoding: 'utf8' }).stdout;
  // On a Mac Codex's file has a line for each listed file on this one disk, and "/**/" would keep Codex on Linux from starting.
  is('git does not offer the personal settings file or the note, and on a Mac not Codex\'s file either', !/settings\.local|lock\.json|config\.toml/.test(seen) && seen.includes('GUARDS.md'), seen);
  const before = [CLAUDE, CODEX, NOTE].map(p.read).join();
  const again = p.cli('lock');
  is('a second run writes nothing', again.exit === 0 && /nothing was written/.test(again.out) && [CLAUDE, CODEX, NOTE].map(p.read).join() === before, again.out);
  is('doctor says it is on', /Lock: +on for Claude Code and Codex/.test(p.cli('doctor').out), p.cli('doctor').out);
  is('sync --check is content', p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  const free = p.cli('lock', '--free');
  is('--free opens the network and commits in Codex', /\[permissions\.guards\.network\]\r?\nenabled = true/.test(p.read(CODEX)) && p.read(CODEX).includes('".git" = "write"'), free.out);
  // git runs what stands in .git/hooks, and .git/config says where it looks for them, at the person's next commit and outside the sandbox.
  is('--free keeps the hooks of git and its config shut, and says so', ['".git/hooks" = "read"', '".git/config" = "read"', '".git/commondir" = "read"', '".git/modules" = "read"'].every((x) => p.read(CODEX).includes(x)) && /\.git\/hooks, \.git\/config, \.git\/worktrees and \.git\/modules stay shut, because git runs what stands there outside the lock/.test(free.out), `${free.out}\n${p.read(CODEX)}`);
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
  // The same command as one that the person had there before. Ours ends, and theirs is still there and has to be named.
  p.cli('lock', '--except', 'docker *');
  const theirs = p.cli('lock', '--no-except');
  is('after --no-except an exception of the person\'s own is still named', JSON.stringify(p.json(CLAUDE).sandbox.excludedCommands) === '["docker *"]' && /takes "docker \*" out of Claude Code's sandbox/.test(theirs.out) && JSON.parse(p.cli('lock', '--json').out).openings.length === 1, theirs.out);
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
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "**/*.sqlite"\n  - "config/keys.json"\n  - "/top.txt"\n  - "~/.aws/**"\n  - "token.txt"\n  - "vault/"\n'));
  is('doctor says that the lock is behind the policy', /behind GUARDS\.md/.test(p.cli('doctor').out), p.cli('doctor').out);
  is('sync --check fails then', p.cli('sync', '--check').exit === 1);
  is('sync brings it in line', p.cli('sync').exit === 0 && p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('a fixed path and a path at home arrive as they are, and no pattern looks through the project for a name', ['./config/keys.json', '~/.aws'].every((x) => deny.includes(x)) && !deny.some((x) => x.startsWith('./') && x.includes('**')), deny.join(' '));
  is('a name tied to the top stays there, and is no path from the root of the disk', deny.includes('./top.txt') && !deny.some((x) => x === '/top.txt' || x === './**/top.txt'), deny.join(' '));
  {
    // A name alone, and a folder with a slash at its end, are shut where such a file or folder lies when the lock is written.
    for (const rel of ['a/token.txt', 'a/b/vault/k.txt', 'a/other.txt']) p.put(rel, 'K=1\n');
    p.cli('lock');
    const { shut } = claudeRules(p.json(CLAUDE).sandbox);
    is('a name alone is shut in every folder, and so is a folder named with a slash at its end', ['a/token.txt', 'a/b/vault/k.txt', 'vault/new.txt'].every(shut) && !shut('a/other.txt') && ['a/token.txt', 'a/b/vault/k.txt', 'vault/new.txt'].every(codexRules(p.read(CODEX)).shut), `${JSON.stringify(p.json(CLAUDE).sandbox.filesystem)}\n${p.read(CODEX)}`);
    fs.rmSync(path.join(p.dir, 'a'), { recursive: true });
  }
  // Claude Code opens what allowRead names inside a closed folder too, and the check keeps vault/.env.example shut.
  const allow = p.json(CLAUDE).sandbox.filesystem.allowRead;
  is('with a folder on the list a template opens at the top only, so the one inside that folder stays shut', allow.includes('./.env.example') && allow.includes('./.env.*.example') && !allow.some((x) => x.includes('**') && x.includes('.env')) && /a template that is made later in a folder below the top stays shut until npx guards-md lock is run again/.test(p.cli('lock').out), allow.join(' '));
  is('a place in the home folder is named apart from what is shut inside this project', /can't read .* and \d+ more in this project, or ~\/\.aws\/\./.test(p.cli('lock').out), p.cli('lock').out);
  is('and in Codex', ['top.txt', 'config/keys.json', 'vault', '~/.aws'].every((x) => p.read(CODEX).includes(`"${x}" = "deny"`)), p.read(CODEX));
  {
    // What is there when the lock is written: a template that lies outside the listed folder opens, the one in it stays shut,
    // and each listed folder and file below the top has a line of its own.
    for (const rel of ['apps/web/.env.example', 'vault/.env.example', 'api/vault/deep/key.txt', 'data/app.sqlite', 'dist/app.sqlite']) p.put(rel, 'K=1\n');
    const now = p.cli('lock');
    const box = p.json(CLAUDE).sandbox;
    const { lines, shut } = codexRules(p.read(CODEX));
    is('Claude Code: the templates that are there now open in a folder below, and none in a listed folder', box.filesystem.allowRead.includes('./apps/web/.env.example') && !box.filesystem.allowRead.includes('./vault/.env.example') && !claudeRules(box).shut('apps/web/.env.example') && claudeRules(box).shut('vault/.env.example'), box.filesystem.allowRead.join(' '));
    // A path beside many names makes Codex's sandbox very slow on a Mac, so a file that its name shuts gets no path.
    is('Codex on a Mac: a listed folder below the top has a line, and a file whose name is shut on the whole disk has none of its own', ['vault', 'api/vault'].every((x) => lines.includes(x)) && !lines.includes('data/app.sqlite') && ['vault/key.txt', 'api/vault/deep/key.txt', 'data/app.sqlite'].every(shut) && /Files in node_modules and other folders of packages stay open/.test(now.out), `${now.out}\n${p.read(CODEX)}`);
    // The next build has to be able to clear its folder away, and a line for a path holds the folders on the way to it.
    is('a listed file in a folder of a build is shut by its name on the whole disk, and that folder is not held', !lines.includes('dist/app.sqlite') && lines.includes('/**[/]app.sqlite') && shut('dist/app.sqlite') && box.filesystem.denyRead.includes('/**/app.sqlite') && !box.filesystem.denyRead.includes('./dist/app.sqlite'), `${box.filesystem.denyRead.join(' ')}\n${p.read(CODEX)}`);
    is('it names what is shut now', /^Shut now: api\/vault\/, data\/app\.sqlite, dist\/app\.sqlite, vault\/\.$/m.test(now.out), now.out);
    // One system call copies a whole folder on a Mac, and asks about none of the files in it. In the copy only a name still shuts.
    is('a file that the list closes by its name is shut on the whole disk, one that it closes by its path is not', !['/**/keys.json', '/**/vault'].some((x) => lines.includes(x) || box.filesystem.denyRead.includes(x)), p.read(CODEX));
    is('and what opens in a copy of its folder is named, with what to do', /On a Mac a program can copy a whole folder with one system call \(clonefile\), and a closed file opens in that copy\. Here that goes for api\/vault\/, vault\/\./.test(now.out), now.out);
    // A command could move a folder that holds a listed file to a package cache and read it there, where no pattern of the
    // project reaches. A fixed path keeps the folders on its way in place.
    is('Claude Code on a Mac: a listed folder has a fixed entry, and the names of files are shut on the whole disk', ['./api/vault', '/**/.env', '/**/app.sqlite'].every((x) => box.filesystem.denyRead.includes(x)) && !box.filesystem.denyRead.includes('./data/app.sqlite'), box.filesystem.denyRead.join(' '));
    is('Codex: a fixed path stands as it was typed, for that one file', lines.includes('config/keys.json') && !shut('other/config/keys.json'), p.read(CODEX));
    // A listed file that is made after the lock was written, under a name that is none of the usual ones.
    is('nothing is behind right after that', p.cli('sync', '--check').exit === 0 && /Lock: +on for/.test(p.cli('doctor').out), p.cli('doctor').out);
    p.put('data/late.sqlite', 'K=2\n');
    const late = p.cli('doctor');
    is('a listed file made later is named by doctor, with what to do', /Lock: +on for Claude Code and Codex, and data\/late\.sqlite is not in it yet\. Run npx guards-md sync/.test(late.out), late.out);
    is('and sync puts it in', p.cli('sync', '--check').exit === 1 && p.cli('sync').exit === 0 && codexRules(p.read(CODEX)).shut('data/late.sqlite') && p.cli('sync', '--check').exit === 0, p.read(CODEX));
    fs.rmSync(path.join(p.dir, 'data/late.sqlite'));
    is('one that has gone since is no reason to call the lock behind', p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  }
  for (const rel of ['packages/api/db/dump.sql', 'other/dump.sql', 'build/x/signing.txt']) p.put(rel, 'K=1\n');
  p.put('packages/api/GUARDS.md', below('dump.sql', '/config/keys.json', 'config/own.json', '/top-of-api.txt'));
  p.put('build/GUARDS.md', below('signing.txt'));
  p.put('private/GUARDS.md', below('**'));
  p.cli('sync');
  const nested = p.json(CLAUDE).sandbox.filesystem.denyRead;
  const inside = claudeRules(p.json(CLAUDE).sandbox);
  is('a policy in a folder below counts from there', inside.shut('packages/api/db/dump.sql') && !inside.shut('other/dump.sql'), nested.join(' '));
  is('paths with and without a leading slash start in the child folder', ['./packages/api/config/keys.json', './packages/api/config/own.json', './packages/api/top-of-api.txt'].every((x) => nested.includes(x)) && !inside.shut('top-of-api.txt'), nested.join(' '));
  is('the lock accepts child paths without asking for a project prefix', !p.cli('lock').out.includes('closes no file'));
  is('a GUARDS.md in a folder called build counts, as it does for the check', nested.includes('./build/signing.txt') && inside.shut('build/x/signing.txt'), nested.join(' '));
  is('"**" in a folder\'s own GUARDS.md closes that folder, and the lock goes on', nested.includes('./private') && !nested.some((x) => x === './**' || x === './*'), nested.join(' '));
  // In a folder that a build fills it can be a copy, and a rule for it would keep the next build from clearing that folder away.
  is('Codex: a folder\'s own GUARDS.md is kept from change as well', p.read(CODEX).includes('"packages/api/GUARDS.md" = "read"') && !p.read(CODEX).includes('"build/GUARDS.md"'), p.read(CODEX));
  spawnSync('git', ['add', '-f', 'build/GUARDS.md'], { cwd: p.dir });
  p.cli('sync');
  is('Codex: one in a folder called build too, once git knows it', p.read(CODEX).includes('"build/GUARDS.md" = "read"'), p.read(CODEX));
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
  p.put(CLAUDE, `{,${locked.trimStart().slice(1)}`);
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "**/*.sqlite"\n'));
  p.put('data/app.sqlite', 'K=1\n');
  const s = p.cli('sync');
  is('sync keeps it in the note as well, and follows the policy for the other agent', s.exit === 1 && /could not follow GUARDS\.md for Claude Code/.test(s.out) && kept() && codexRules(p.read(CODEX)).shut('data/app.sqlite'), `${s.out}\n${p.read(NOTE)}`);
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
  is('once the file is put right, sync brings Claude Code in line, and both are content again', caught.exit === 0 && claudeRules(p.json(CLAUDE).sandbox).shut('data/app.sqlite') && p.cli('sync', '--check').exit === 0 && /PASS/.test(p.cli('sync', '--check').out) && JSON.parse(p.cli('sync', '--json').out).ok === true, `${caught.out}\n${p.cli('sync', '--check').out}`);
  const off = p.cli('lock', '--off');
  is('so --off still gives Claude Code its file back, byte for byte', off.exit === 0 && p.read(CLAUDE) === claude && p.read(CODEX) === null && p.read(NOTE) === null, `${off.out}\n${p.read(CLAUDE)}`);
}

if (!onWindows) {
  // The other one of the two: Codex cannot be followed for a while, and Claude Code can. Codex's file and its place in the
  // note stay as they were, the policy is followed for Claude Code, and --off still gives both files back.
  const p = place('left-out-codex');
  const claude = '{\n  "model": "opus"\n}';
  const codex = 'model = "x"';
  p.put(CLAUDE, claude);
  p.put(CODEX, codex);
  p.cli('lock');
  const stood = p.read(CODEX);
  const noted = JSON.stringify(p.json(NOTE).codex);
  fs.mkdirSync(path.join(p.home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.codex/config.toml'), 'sandbox_mode = "workspace-write"\n');
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "**/*.sqlite"\n'));
  p.put('data/app.sqlite', 'K=1\n');
  const r = p.cli('lock');
  is('Codex cannot be followed at a second run: Claude Code follows the policy, and Codex keeps its file and its place in the note', r.exit === 1 && /^Locked for Claude Code:/m.test(r.out) && /Codex was not brought up to date: "sandbox_mode" .*What an earlier run wrote for it is in \.codex\/config\.toml as it was\./.test(r.out)
    && p.read(CODEX) === stood && p.json(NOTE).agents.join() === 'claude,codex' && JSON.stringify(p.json(NOTE).codex) === noted && claudeRules(p.json(CLAUDE).sandbox).shut('data/app.sqlite'), `${r.out}\n${p.read(NOTE)}`);
  is('doctor and sync name the agent and the reason', /Lock: +NOT WORKING for Codex: "sandbox_mode"/.test(p.cli('doctor').out) && p.cli('sync').exit === 1 && /could not follow GUARDS\.md for Codex: "sandbox_mode"/.test(p.cli('sync').out) && p.read(CODEX) === stood, `${p.cli('doctor').out}\n${p.cli('sync').out}`);
  fs.rmSync(path.join(p.home, '.codex/config.toml'));
  const off = p.cli('lock', '--off');
  is('and --off gives both files back byte for byte, neither with a line end it never had', off.exit === 0 && p.read(CLAUDE) === claude && p.read(CODEX) === codex && p.read(NOTE) === null, `${off.out}\n${JSON.stringify([p.read(CLAUDE), p.read(CODEX)])}`);
  // A settings file that cannot be written for a while. Root can write any file, so there this proves nothing.
  if (process.getuid() !== 0) {
    const q = place('left-out-shut');
    q.put(CLAUDE, claude);
    q.cli('lock');
    const record = JSON.stringify(q.json(NOTE).claude);
    fs.chmodSync(path.join(q.dir, CLAUDE), 0o444);
    q.put('GUARDS.md', q.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "**/*.sqlite"\n'));
    q.put('data/app.sqlite', 'K=1\n');
    const shut = q.cli('lock');
    fs.chmodSync(path.join(q.dir, CLAUDE), 0o644);
    is('a settings file that cannot be written at a second run: Codex follows the policy, and what the note says of Claude Code stays', shut.exit === 1 && /^Locked for Codex:/m.test(shut.out) && /Claude Code was not brought up to date: .*it cannot be written \(EACCES\)\. What an earlier run wrote for it is in \.claude\/settings\.local\.json as it was\./.test(shut.out)
      && q.json(NOTE).agents.join() === 'claude,codex' && JSON.stringify(q.json(NOTE).claude) === record && codexRules(q.read(CODEX)).shut('data/app.sqlite'), `${shut.out}\n${q.read(NOTE)}`);
    is('once it can be written again, --off gives it back byte for byte', q.cli('unlock').exit === 0 && q.read(CLAUDE) === claude && q.read(CODEX) === null && q.read(NOTE) === null, JSON.stringify(q.read(CLAUDE)));
  }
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
  is('without the note --off changes nothing in Claude Code\'s file, and says what to do by hand', off.exit === 1 && p.read(CLAUDE) === locked && /the lock is in it, and there is no \.guards\/lock\.json here that says what stood there before\. Take out by hand what is not yours under "sandbox"/.test(off.out) && !/There is no lock|is taken out/.test(off.out), off.out);
  is('doctor does not say off then', /Lock: +NOT IN ORDER for Claude Code: .*the lock is in it/.test(p.cli('doctor').out), p.cli('doctor').out);
  const again = p.cli('lock');
  is('a new lock does not take the lock\'s own values for the person\'s', again.exit === 1 && p.read(CLAUDE) === locked && /^Locked for Codex:/m.test(again.out) && /then run npx guards-md lock again/.test(again.out) && !('claude' in p.json(NOTE)), `${again.out}\n${p.read(NOTE)}`);
  p.put(CLAUDE, claude);
  is('once the lock is taken out by hand, a new one goes in and comes out again', p.cli('lock').exit === 0 && p.json(CLAUDE).sandbox.enabled === true && p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === claude, p.read(CLAUDE));
  // A note that is there and cannot be read is not "no note": it stays, and so does everything it stands for.
  p.cli('lock');
  const before = [CLAUDE, CODEX].map(p.read).join();
  for (const text of ['{ "agents": ["claude", ', '{"hello": 1}\n', '{"agents":["claude"],"claude":{"was":{},"added":{}}}']) {
    p.put(NOTE, text);
    const r = p.cli('lock');
    const o = p.cli('lock', '--off', '--agent', 'claude');
    is(`a note that reads ${JSON.stringify(text)} is kept, and nothing is changed by guesswork`, r.exit === 1 && /Nothing was locked\..*cannot be read as the note of the lock/.test(r.out) && o.exit === 1 && /Nothing was taken out/.test(o.out) && p.read(NOTE) === text && [CLAUDE, CODEX].map(p.read).join() === before, `${r.out}\n${o.out}`);
  }
  {
    // The record of what stood in Claude Code's file is there, and the list of agents no longer names it. Taking out the other
    // agent's lock must not throw that record away.
    fs.rmSync(path.join(p.dir, NOTE));
    p.put(CLAUDE, claude);
    p.cli('lock', '--off');
    p.cli('lock');
    const torn = JSON.stringify({ ...p.json(NOTE), agents: ['codex'] });
    p.put(NOTE, torn);
    const o = p.cli('lock', '--off', '--agent', 'codex');
    is('a note whose agents and records do not belong together is kept as well', p.read(CODEX) === null && p.read(NOTE) === torn, `${o.out}\n${p.read(NOTE)}`);
  }
  is('doctor and sync say so too', /Lock: +NOT IN ORDER for Claude Code: .*cannot be read as the note/.test(p.cli('doctor').out) && p.cli('sync').exit === 1, p.cli('doctor').out);
  fs.rmSync(path.join(p.dir, NOTE));
  const un = p.cli('uninstall');
  is('uninstall leaves a lock without its note in place, says so, and ends with 1', un.exit === 1 && p.read(CLAUDE) === locked && /The lock stays in place for Claude Code/.test(un.out), un.out);
}

if (!onWindows) {
  // The note is lost with both agents locked. Codex's lock is known by its marks and goes. Claude Code's stays, and each
  // command that meets it says which file it is and that it is left as it is.
  const p = place('no-note-both');
  const claude = '{"model":"opus"}';
  const codex = 'model = "x"\n';
  p.put(CLAUDE, claude);
  p.put(CODEX, codex);
  p.cli('lock');
  const locked = p.read(CLAUDE);
  fs.rmSync(path.join(p.dir, NOTE));
  const lost = /Claude Code: .*settings\.local\.json is left as it is: the lock is in it, and there is no \.guards\/lock\.json here that says what stood there before/;
  const s = p.cli('sync');
  const check = p.cli('sync', '--check');
  is('without the note sync does not pass, names Claude Code\'s file, and changes nothing', s.exit === 1 && check.exit === 1 && !/PASS/.test(check.out) && lost.test(check.out) && p.read(CLAUDE) === locked && p.read(NOTE) === null, `${s.out}\n${check.out}`);
  const off = p.cli('lock', '--off');
  is('without the note --off for both takes out Codex\'s lock, leaves Claude Code\'s file, says which, and ends with 1', off.exit === 1 && p.read(CODEX) === codex && p.read(CLAUDE) === locked && /The lock is taken out of \.codex\/config\.toml\./.test(off.out) && lost.test(off.out), off.out);
  is('git goes on passing by the personal settings file, which still holds the lock', fs.readFileSync(path.join(p.dir, '.git/info/exclude'), 'utf8').includes('/.claude/settings.local.json'));
  const again = p.cli('lock', '--off');
  is('a second --off says that nothing was taken out, and why', again.exit === 1 && /Nothing was taken out\./.test(again.out) && lost.test(again.out) && p.read(CLAUDE) === locked, again.out);
  p.put(CLAUDE, claude);
  const none = p.cli('lock', '--off');
  is('once the person has taken it out by hand, --off finds no lock and ends with 0', none.exit === 0 && /There is no lock/.test(none.out) && p.read(CLAUDE) === claude && p.read(CODEX) === codex, none.out);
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
  // The comment in each block says to keep one's own lines outside. Written behind the last mark they stay lines of their own,
  // also where the file had no line end before the lock.
  for (const [text, more] of [['model = "x"', '[mcp_servers.docs]\ncommand = "docs"\n'], ['model = "x"\n', '[a]\nb = 1'], ['model = "x"\n\n', '[a]\n']]) {
    p.put(CODEX, text);
    p.cli('lock', '--agent', 'codex');
    p.put(CODEX, `${p.read(CODEX)}${more}`);
    const on = p.cli('lock', '--agent', 'codex');
    p.cli('lock', '--off', '--agent', 'codex');
    is(`Codex: ${JSON.stringify(more)} written behind the last mark stays on lines of its own behind ${JSON.stringify(text)}`, on.exit === 0 && p.read(CODEX) === `${text}${text.endsWith('\n') ? '' : '\n'}${more}`, JSON.stringify(p.read(CODEX)));
  }
  p.put(CODEX, 'model = "x"\n');
  p.cli('lock', '--agent', 'codex');
  p.put(CODEX, added);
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
  // Codex keeps the git folder read-only, and --free opens the one inside the project. A linked checkout has its git folder
  // in the first checkout, so commits stay held back there, and the lock has to say so.
  const linked = p.cli('lock', '--agent', 'codex', '--free', '--dir', second);
  const first1 = p.cli('lock', '--agent', 'codex', '--free');
  is('--free in a linked checkout says that commits stay held back there, and what to do', linked.exit === 0 && /this is a linked checkout, with its git folder at .*worktrees.second, outside the project\. Codex keeps that folder read-only, with --free too, so commits stay held back here\. Commit yourself, or let Codex work in the main checkout\./.test(linked.out) && !/linked checkout/.test(first1.out), `${linked.out}\n${first1.out}`);
  p.cli('lock', '--off', '--dir', second);
  p.cli('lock', '--off');
  if (!onWindows) {
    // On a Mac git passes by Codex's file in the first checkout. The second keeps it in git, and a lock there must not end that.
    fs.mkdirSync(path.join(second, '.codex'), { recursive: true });
    fs.writeFileSync(path.join(second, CODEX), 'model = "x"\n');
    spawnSync('git', ['add', '-f', CODEX], { cwd: second });
    p.cli('lock', '--agent', 'codex');
    p.cli('lock', '--agent', 'codex', '--dir', second);
    const seen = spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: p.dir, encoding: 'utf8' }).stdout;
    is('a lock in a checkout where git keeps Codex\'s file leaves the other checkout\'s file out of git', p.read(CODEX) !== null && !seen.includes('config.toml'), `${seen}\n${exclude()}`);
    p.cli('lock', '--off', '--dir', second);
    p.cli('lock', '--off');
  }
  fs.mkdirSync(path.join(p.dir, 'src'));
  p.cli('lock', '--agent', 'codex');
  const below = p.cli('lock', '--off', '--dir', path.join(p.dir, 'src'));
  is('--off in a folder below the top takes nothing out, and says where the lock is', below.exit === 1 && /There is no lock in .*src\. There is one at the top of this repository\. To take it out: npx guards-md lock --off /.test(below.out) && p.read(CODEX) !== null && exclude().includes('/.guards/lock.json'), below.out);
  const under = p.cli('lock', '--dir', path.join(p.dir, 'src'));
  is('and lock in a folder below the top is refused in its own words', under.exit === 1 && /The lock is written at the top of a repository only/.test(under.out) && !/--subfolder/.test(under.out), under.out);
}

{
  // A GUARDS.md with a mistake in it, in a folder below or at the top: one line with the reason from lock, and from doctor
  // its whole report with the mistake in it. Never the trace of an error.
  const p = place('mistake');
  const noTrace = (out) => !/\bat .*guards-md\.mjs|Error:/.test(out);
  const bad = '---\nguards_spec: "1.0"\ndeny_paths: [a**b]\n---\n';
  p.put('packages/api/GUARDS.md', bad);
  const r = p.cli('lock', '--agent', 'codex');
  is('a mistake in a folder\'s own GUARDS.md: nothing is locked, and one line names the file', r.exit === 1 && r.out.trim() === 'Nothing was locked: packages/api/GUARDS.md line 3: deny_paths: use * inside a name or ** as a whole folder, as in **/keys.' && p.read(CODEX) === null, r.out);
  fs.rmSync(path.join(p.dir, 'packages/api/GUARDS.md'));
  p.cli('lock', '--agent', 'codex');
  p.put('packages/api/GUARDS.md', bad);
  const d = p.cli('doctor');
  is('with the lock on, doctor gives its whole report, and its Lock line names the file', /Policy: .*with mistakes/.test(d.out) && /Set up:/.test(d.out) && /Lock: +in place for Codex as it was last written, and it does not follow GUARDS\.md now: packages\/api\/GUARDS\.md line 3: deny_paths: use \* inside a name or \*\* as a whole folder, as in \*\*\/keys\./.test(d.out) && noTrace(d.out), d.out);
  const dj = p.cli('doctor', '--json');
  const report = (() => {
    try {
      return JSON.parse(dj.out);
    } catch {
      return {};
    }
  })();
  is('doctor --json says the same', report.lock?.on.includes('codex') && report.lock.left[0].reason === 'packages/api/GUARDS.md line 3: deny_paths: use * inside a name or ** as a whole folder, as in **/keys', dj.out);
  const s = p.cli('sync');
  is('and sync says in one line why the lock could not follow', s.exit === 1 && /The lock could not follow GUARDS\.md for Codex: packages\/api\/GUARDS\.md line 3: deny_paths: use \* inside a name or \*\* as a whole folder, as in \*\*\/keys\./.test(s.out) && noTrace(s.out), s.out);
  fs.rmSync(path.join(p.dir, 'packages/api/GUARDS.md'));
  const policy = p.read('GUARDS.md');
  p.put('GUARDS.md', policy.replace('mode: enforce', 'mode: nonsense'));
  const top = p.cli('doctor');
  is('a mistake in the GUARDS.md at the top does not cut doctor\'s report short either', policy.includes('mode: enforce') && /Policy: .*with mistakes/.test(top.out) && /Set up:/.test(top.out) && /Lock: +in place for Codex as it was last written, and it does not follow GUARDS\.md now: GUARDS\.md line 3: For mode use one of enforce, dry-run\./.test(top.out) && noTrace(top.out), top.out);
  const l = p.cli('lock', '--agent', 'codex');
  is('and lock says it in one line', l.exit === 1 && l.out.trim() === 'Nothing was locked: GUARDS.md line 3: For mode use one of enforce, dry-run.', l.out);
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
  p.put('ops/certs-old/deep/k.txt', 'K=1\n');
  const r = p.cli('lock', '--agent', 'codex');
  const { lines, shut } = codexRules(p.read(CODEX) || '');
  is('Codex: ".env*" shuts .env itself, and every name that goes on from it', /^Locked for Codex/m.test(r.out) && ['.env', 'apps/web/.env', '.envrc', '.env~', '.env copy', '.env.local', '.ENV', '.env.~1~', '.env.ключ'].every(shut), `${r.out}\n${p.read(CODEX)}`);
  is('Codex: and leaves the three templates open', !['.env.example', '.env.sample', 'apps/.env.template'].some(shut), p.read(CODEX));
  is('Codex: "secrets/*" is every name in that folder, including templates because the sandbox rule covers all names', lines.some((x) => x === 'secrets/*' || x === anyCase('secrets/*')) && ['secrets/@prod.json', 'secrets/#old.txt', 'secrets/ключ.txt', 'secrets/.env.example'].every(shut) && !shut('secrets/deep/x.txt'), p.read(CODEX));
  is('Codex: a folder with a star in its name is shut with what is in it', ['certs-prod/k.txt', 'ops/certs-old/deep/k.txt'].every(shut) && !shut('certs.txt'), p.read(CODEX));
}

{
  // Each way of writing a line of the list, with names it has to close and names it has to leave open. The check's own reading
  // says which is which, and with those files on the disk the rules the lock writes for each agent have to close the same: one
  // fewer and a file is open to a script, one more and ordinary work stops. That holds for a name in other capitals too.
  const forms: any[] = [
    // a name alone, a name with a star, and the same with **/ in front: in every folder
    [['token.txt'], ['token.txt', 'a/token.txt', 'a/b/Token.TXT'], ['token.txt.bak', 'a/mytoken.txt', 'token']],
    [['*.sqlite'], ['db.sqlite', 'data/app.sqlite', 'data/APP.SQLITE', '.sqlite'], ['db.sqlite3', 'sqlite', 'data/db.sqlite.md']],
    [['**/dump.sql'], ['dump.sql', 'a/dump.sql', 'a/b/c/Dump.SQL'], ['dump.sql.gz', 'a/mydump.sql']],
    [['key?.pem'], ['key1.pem', 'a/keyA.pem', 'KEY2.PEM'], ['key.pem', 'key12.pem', 'a/mykey1.pem']],
    [['ключ.txt'], ['ключ.txt', 'a/ключ.txt'], ['ключ.txt.bak']],
    // a slash in front or inside ties a path to the top
    [['/top.txt'], ['top.txt', 'TOP.txt'], ['a/top.txt', 'top.txt.bak']],
    [['./local.txt'], ['local.txt'], ['a/local.txt']],
    [['config/keys.json'], ['config/keys.json', 'Config/Keys.JSON'], ['a/config/keys.json', 'config/keys.json.bak', 'keys.json', 'config/other.json']],
    [['src/**/private.txt'], ['src/private.txt', 'src/a/b/private.txt', 'SRC/a/Private.txt'], ['private.txt', 'x/src/private.txt', 'src/private.txt.bak']],
    // a slash at the end is the folder with everything in it: in every folder for a name alone, at the top otherwise
    [['vault/'], ['vault/key.txt', 'vault/deep/key.txt', 'api/vault/key.txt', 'Vault/Key.txt', 'vault/.env.example'], ['vault.txt', 'myvault/key.txt', 'vaults/key.txt']],
    [['/vault/'], ['vault/key.txt', 'vault/deep/key.txt', 'VAULT/key.txt'], ['api/vault/key.txt', 'vault.txt']],
    [['ops/vault/'], ['ops/vault/key.txt', 'ops/vault/a/b.txt'], ['vault/key.txt', 'x/ops/vault/key.txt', 'ops/vault.txt']],
    [['my keys/'], ['my keys/a.txt', 'x/my keys/b/c.txt'], ['my keys.txt', 'mykeys/a.txt']],
    // brackets are signs of the name, as in the folders of a Next.js app. To a sandbox "[id]" is a pattern, and means "i" or "d".
    // Claude Code's on macOS reads a path without a star both ways, so there "app/t" is shut beside an "app/[team]" that is listed.
    [['app/[id]/keys.json'], ['app/[id]/keys.json'], ['app/i/keys.json.bak', 'app/id/keys.json']],
    [['[team]/'], ['[team]/a.txt', 'app/[team]/b/c.txt'], ['x/t/a.txt', 'a/x.txt', 'team/a.txt']],
    // a star for a folder on the way, as in a repository with many packages
    [['packages/*/.env'], ['packages/a/.env', 'packages/b/.env'], ['.env', 'packages/.env', 'packages/a/b/.env']],
    [['*/private.txt'], ['a/private.txt', 'b/Private.TXT'], ['private.txt', 'a/b/private.txt']],
    [['config/*/keys/'], ['config/a/keys/x.txt', 'config/b/keys/deep/x.txt'], ['config/keys/x.txt', 'keys/x.txt']],
    [['/app/[team]/'], ['app/[team]/a.txt', 'app/[team]/b/c.txt'], ['x/app/[team]/a.txt', 'app/team/a.txt']],
    [['certs-*/'], ['certs-prod/k.txt', 'ops/certs-old/deep/k.txt', 'CERTS-x/k.txt'], ['certs.txt', 'certs/k.txt', 'mycerts-a/k.txt']],
    [['**/logs/**'], ['logs/a.txt', 'x/logs/deep/a.txt'], ['logs.txt', 'mylogs/a.txt']],
    [['secrets/**'], ['secrets/a.txt', 'secrets/deep/a.txt', 'secrets/.env.example'], ['api/secrets/a.txt', 'secrets.txt']],
    // The last list here is closed only by the Codex sandbox, where a star covers every name.
    [['secrets/*'], ['secrets/a.txt', 'Secrets/A.TXT'], ['api/secrets/a.txt', 'secrets.txt'], [], ['secrets/.env.example']],
    // the lines for .env: the usual two, and the one that many a .gitignore has. The last list is what the lock leaves open:
    // templates, which the check lets through as well, and the public certificates that pip and others cannot do without.
    [['**/.env', '**/.env.*'], ['.env', 'a/.env', '.env.local', '.Env.Local', 'a/.env.e', '.env.examples', 'a/.env. copy', 'a/.env.ключ', '.env.example.local'], ['.envrc', 'env', 'a.env'], ['.env.example', '.env.sample', '.env.template', 'a/.env.example', '.env.server.example', 'a/.env.prod.template']],
    [['.env*'], ['.env', 'a/.env', '.envrc', '.env.local', '.ENV', '.env~', 'a/b/.env.production'], ['env', 'a.env', 'my.env'], ['.env.example', '.env.sample', '.env.template', 'a/.env.example', 'a/.env.server.sample']],
    [['**/*.pem'], ['server.pem', 'certs/SERVER.PEM', 'a/b/key.pem', 'cert.pem', 'a/mycacert.pem', 'a/ert.pem'], ['server.pem.txt', 'pem', 'a/x.pems'], ['cacert.pem', 'a/certifi/cacert.pem', 'a/roots.pem']],
  ];
  for (const [list, shut, open, shown = [], sandboxOnly = []] of forms) {
    const matches = [...shut, ...shown.filter((n) => n.endsWith('.pem'))];
    const clear = [...open, ...sandboxOnly, ...shown.filter((n) => !n.endsWith('.pem'))];
    is(`${JSON.stringify(list)}: these names are what the reader closes and leaves open`, matches.every((n) => matchDenyPath(n, list)) && !clear.some((n) => matchDenyPath(n, list)), list);
  }
  for (const as of onWindows ? ['win32'] : ['darwin', 'linux']) {
    const p = place(`forms-${as}`, { as, bin: as === 'linux' ? linuxSandbox : {} });
    for (const [list, listed, open, shown = [], sandboxOnly = []] of forms) {
      const shut = [...listed, ...sandboxOnly];
      const kept = [...open, ...shown];
      p.put('GUARDS.md', policy(...list));
      // What a rule gets wrong: a name it leaves open that has to be shut, or the other way round.
      const wrongly = (rules, isShut = (n) => shut.includes(n), names = [...shut, ...kept]) => names.filter((n) => rules.shut(n) !== isShut(n)).map((n) => `${rules.shut(n) ? 'shut' : 'open'}: ${n}`).join(', ');
      const where = as === 'linux' ? 'Linux' : as === 'darwin' ? 'macOS' : 'Windows';
      const r = p.cli('lock');
      const codex = codexRules(p.read(CODEX) || '');
      // On Windows the lines are patterns for every folder, and close a file that is made later.
      if (as === 'win32') {
        is(`Codex as on Windows, ${JSON.stringify(list)}: its lines close what the check closes, and no other name`, codex.lines.length > 0 && wrongly(codex) === '', `${wrongly(codex)}\n${r.out}\n${codex.lines.join('\n')}`);
        continue;
      }
      // Without a file on the disk: names of the .env kind are shut wherever they are made, and no other name is shut for them. Claude
      // Code's sandbox goes by the capitals the list has.
      if (list.some((l) => /^(?:\*\*\/)?\.env[^/]*$/.test(l))) {
        const box = p.json(CLAUDE).sandbox;
        const plain = [...shut, ...kept].filter((n) => n === n.toLowerCase());
        // On Linux Codex looks into single folders, here into the top alone.
        const near = [...shut, ...kept].filter((n) => as !== 'linux' || !n.includes('/'));
        is(`Codex as on ${where}, ${JSON.stringify(list)}: a file of the .env kind that is made later is shut, a template and any other name open`, codex.lines.length > 0 && wrongly(codex, undefined, near) === '', `${wrongly(codex, undefined, near)}\n${r.out}\n${codex.lines.join('\n')}`);
        const waits = (n) => shut.includes(n) || /\.(?:sample|template)$/.test(n);
        is(`Claude Code as on ${where}, ${JSON.stringify(list)}: a file of the .env kind that is made later is shut, .env.example and any other name open, another template waits for the next run`, wrongly(claudeRules(box, true), waits, plain) === '', `${wrongly(claudeRules(box, true), waits, plain)}\n${JSON.stringify(box.filesystem)}`);
      }
      // With the files there, each asked for by the name it has on the disk: two names that differ in their capitals are one file on
      // most Macs, and the first of them counts.
      for (const name of [...shut, ...kept]) p.put(name, 'x\n');
      const there = filesOf(p.dir).filter((f) => f !== 'GUARDS.md');
      const isShut = (n) => shut.some((s) => s.toLowerCase() === n.toLowerCase());
      const s = p.cli('lock');
      const full = codexRules(p.read(CODEX) || '');
      const box = p.json(CLAUDE).sandbox;
      is(`Codex as on ${where}, ${JSON.stringify(list)}: with the files there its lines close what the check closes, and no other file`, there.length > 0 && wrongly(full, isShut, there) === '', `${wrongly(full, isShut, there)}\n${s.out}\n${full.lines.join('\n')}`);
      const claudeShut = (n) => isShut(n) && !sandboxOnly.includes(n);
      is(`Claude Code as on ${where}, ${JSON.stringify(list)}: and so do its entries`, wrongly(claudeRules(box, as === 'linux'), claudeShut, there) === '', `${wrongly(claudeRules(box, as === 'linux'), claudeShut, there)}\n${s.out}\n${JSON.stringify(box.filesystem)}`);
      if (as === 'darwin') is(`Codex as on macOS, ${JSON.stringify(list)}: none of its lines would keep a folder from being removed`, !full.lines.some(holdsFolders), full.lines.filter(holdsFolders).join('\n'));
      for (const top of new Set([...shut, ...kept].map((n) => n.split('/')[0]))) fs.rmSync(path.join(p.dir, top), { recursive: true, force: true });
      p.cli('lock');
    }
  }
}

{
  // What `guards-md check` fails closes no file, and a lock made of it would say that it does. "*" at the top is every file.
  const p = place('refused');
  const policy = p.read('GUARDS.md');
  for (const [line, why] of [['**/*.{pem,key}', /separate entry/], ['!.env.test', /no exceptions/], ['*', /closes the whole project/]] as Array<[string, RegExp]>) {
    p.put('GUARDS.md', policy.replace(/deny_paths:\r?\n/, `deny_paths:\n  - "${line}"\n`));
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
  fine.put('package.json', '{"name":"app"}');
  const onLinux = fine.cli('lock', '--agent', 'claude');
  is('Linux with both: locked', onLinux.exit === 0 && fine.json(CLAUDE).sandbox.enabled === true);
  // "network.allowLocalBinding" counts on macOS alone: on Linux each command has a localhost of its own.
  is('Linux: it says that a command reaches no server on localhost that another started, and the way through', /on Linux a command reaches no server that another command started, and no database on this machine: Claude Code's sandbox gives each command a localhost of its own, and "network\.allowLocalBinding" counts on macOS only\. For a command that needs one:  npx guards-md lock --except "<that command>"/.test(onLinux.out), onLinux.out);
  // An entry for a folder that is not there counts for nothing on Linux, so a first install could not write its cache.
  is('Linux: a cache that the project\'s tool has not made yet is named, with the line that makes it', onLinux.out.includes('~/.npm/_cacache, where npm keeps what it downloads, is not there yet') && onLinux.out.includes('mkdir -p ~/.npm/_cacache'), onLinux.out);
  is('Linux: it says that the git of the agent passes by the empty files of the sandbox, and where their names are', /On Linux Claude Code's sandbox shows empty files in the project, for names such as \.vscode and \.mcp\.json that are missing, and the git it runs passes them by\. A new file of such a name, or a new one in \.claude, stays out of the agent's commits, so add it yourself\. The names are in \.guards\/lock\.ignore\./.test(onLinux.out), onLinux.out);
  {
    // Before each command its sandbox on Linux lists every folder that a pattern can mean. 100,000 files in node_modules took 1.2 seconds
    // each time, so no pattern leads there: the small folders of the project are looked through, the others at the top alone. A listed
    // file that is there has a line of its own, in the capitals it has: the sandbox goes by the exact name.
    const big = place('linux-places', { as: 'linux', bin: linuxSandbox });
    for (const rel of ['package.json', 'src/a.js', 'src/deep/er/.env', 'apps/web/package.json', 'apps/web/src/b.js', 'node_modules/x/.env', 'node_modules/x/test.pem', 'certs/SERVER.PEM', 'sub/.ENV.Local', 'dist/.env', ...['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map((x) => `packages/${x}/package.json`)]) big.put(rel, '{}\n');
    big.cli('lock');
    const { denyRead, allowRead } = big.json(CLAUDE).sandbox.filesystem;
    const { shut } = claudeRules(big.json(CLAUDE).sandbox, true);
    is('Linux: Claude Code: no pattern looks through node_modules or the whole project', ![...denyRead, ...allowRead].some((x) => /^\.\/\*\*|node_modules/.test(x) || /^\.\/(?:apps|packages)\/(?:\*\/|web\/)?\*\*/.test(x)) && denyRead.includes('./packages/*/.env') && !denyRead.some((x) => x.startsWith('./packages/a')), `${denyRead.join(' ')}\n${allowRead.join(' ')}`);
    is('Linux: Claude Code: what is there is shut, in any capitals', ['src/deep/er/.env', 'certs/SERVER.PEM', 'sub/.ENV.Local', 'dist/.env'].every(shut) && !shut('src/a.js'), denyRead.join(' '));
    is('Linux: Claude Code: a new .env file is shut at the top and in the folders near it, and a template there opens', ['.env', '.env.local', 'new/.env', 'src/x/y/.env.test', 'apps/web/.env', 'apps/web/src/z/.env', 'packages/h/.env.local', 'packages/new/.env'].every(shut) && !['.env.example', 'apps/web/.env.example', 'packages/a/.env.local.example'].some(shut), denyRead.join(' '));
    const codex = codexRules(big.read(CODEX));
    // Codex goes through every folder that a pattern leads into, and starts no command where it may not read one of them.
    is('Linux: Codex looks into single folders, and in each at the files alone', /^glob_scan_max_depth = 1$/m.test(big.read(CODEX)) && !codex.lines.some((x) => x.includes('**')), big.read(CODEX));
    is('Linux: Codex: a new .env file is shut at the top and where one lies or a tool works, and any other listed file has a line of its own', ['.env', '.env.test', 'apps/web/.env', 'packages/h/.env.local', 'src/deep/er/.env', 'certs/SERVER.PEM', 'sub/.ENV.Local', 'dist/.env'].every(codex.shut) && !['src/a.js', '.env.example', 'apps/web/.env.sample'].some(codex.shut), big.read(CODEX));
    is('Linux: it says in which folders a new .env file is shut at once', /A new \.env file is shut at once at the top of the project, and in folders that had one, a template of one or a package\.json just now\. In any other folder it is shut once npx guards-md sync has run\./.test(big.cli('lock').out), big.cli('lock').out);
    is('Linux: a second run writes nothing there', /nothing was written/.test(big.cli('lock').out) && big.cli('sync', '--check').exit === 0, big.cli('lock').out);
    big.put('src/late.pem', 'x\n');
    is('Linux: a new key is named by doctor, and shut by sync', /src\/late\.pem is not in it yet\. Run npx guards-md sync/.test(big.cli('doctor').out) && big.cli('sync').exit === 0 && claudeRules(big.json(CLAUDE).sandbox, true).shut('src/late.pem') && codexRules(big.read(CODEX)).shut('src/late.pem'), big.cli('doctor').out);
  }
  const list = fine.read('.guards/lock.ignore');
  is('Linux: the git commands of the agent pass by the placeholders of its sandbox, and what the person ignores everywhere', fine.json(CLAUDE).env.GIT_CONFIG_VALUE_0 === path.join(fine.dir, '.guards/lock.ignore') && /^\/\.bash_profile$/m.test(list) && /^\/\.claude\/\*$/m.test(list) && /^\*\.swp$/m.test(list), list);
  // The sandbox makes one for every path of an "Edit(...)" deny rule that is not there, so the names come from the settings:
  // "!.env.example" as a name of its own, guards.lock, and .env itself where the project has none.
  is('Linux: also those that come from the deny rules in the settings, and none that is there', ['/!.env.example', '/.env', '/guards.lock'].every((x) => list.split('\n').includes(x)) && !list.split('\n').some((x) => ['/GUARDS.md', '/.guards', '/.claude', '/.claude/settings.json', '/.codex'].includes(x)) && !/^[^#*/\n]/m.test(list.replace('*.swp', '')), list);
  is('Linux: Codex\'s file is about this disk, git passes it by, and "/**" is not in it, with which its sandbox would not start there', (() => {
    fine.cli('lock');
    const offered = spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: fine.dir, encoding: 'utf8' }).stdout;
    const ok = !offered.includes(CODEX) && ['.env', '.env.local'].every(codexRules(fine.read(CODEX)).shut) && !fine.read(CODEX).includes('"/**');
    fine.cli('lock', '--off', '--agent', 'codex');
    return ok;
  })(), fine.read(CODEX));
  {
    // The sandbox makes its empty files at the top of the project. So git itself is asked, with the three values the agent
    // gets: a name at the top is passed by, and a real file of that name in a folder below is offered like any other.
    for (const rel of ['.mcp.json', '.vscode/launch.json', '!.env.example', '.claude/launch.json', 'sub/.vscode/tasks.json', 'sub/.bashrc', 'sub/.mcp.json', 'new.txt']) fine.put(rel, 'x\n');
    const { GIT_CONFIG_COUNT, GIT_CONFIG_KEY_0, GIT_CONFIG_VALUE_0 } = fine.json(CLAUDE).env;
    const offered = (env) => spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: fine.dir, encoding: 'utf8', env: { ...process.env, ...env } }).stdout.split('\n').map((l) => l.slice(3).replace(/"/g, ''));
    const agent = offered({ GIT_CONFIG_COUNT, GIT_CONFIG_KEY_0, GIT_CONFIG_VALUE_0 });
    is('Linux: the git of the agent passes by those names at the top of the project only', ['sub/.vscode/tasks.json', 'sub/.bashrc', 'sub/.mcp.json', 'new.txt'].every((f) => agent.includes(f)) && !['.mcp.json', '.vscode/launch.json', '!.env.example', '.claude/launch.json'].some((f) => agent.includes(f)) && offered({}).includes('.mcp.json'), agent.join(' '));
  }
  {
    // The agent's git gets one list, so the one that counts in this repository has to be in it, be it the person's or its own.
    fine.put('own-ignore', 'local-notes.txt\n');
    spawnSync('git', ['config', 'core.excludesFile', 'own-ignore'], { cwd: fine.dir });
    fine.cli('lock', '--agent', 'claude');
    is('Linux: a list of names to pass by that the repository itself sets is kept', /^local-notes\.txt$/m.test(fine.read('.guards/lock.ignore')) && !/^\*\.swp$/m.test(fine.read('.guards/lock.ignore')), fine.read('.guards/lock.ignore'));
    spawnSync('git', ['config', '--unset', 'core.excludesFile'], { cwd: fine.dir });
    fine.cli('lock', '--agent', 'claude');
  }
  is('Linux: it says that a file made while a command runs is open to that command', /On Linux a sandbox shuts the files that are there when a command starts\. A listed file that is made while a command runs is open to that command\./.test(onLinux.out) && !/while a command runs/.test(place('mac-says').cli('lock').out), onLinux.out);
  is('Linux: --off takes that out as well', fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === null && fine.read('.guards/lock.ignore') === null);
  // The three names under "env" by which the agent's git gets its list. A value of the person's under one of them is not written over.
  const mine = '{\n  "env": {\n    "GIT_CONFIG_KEY_0": "user.name",\n    "GIT_CONFIG_VALUE_0": "Me"\n  }\n}\n';
  fine.put(CLAUDE, mine);
  const own = fine.cli('lock', '--agent', 'claude');
  is('Linux: git settings of the person\'s own under "env" stay as they are', own.exit === 0 && fine.json(CLAUDE).sandbox.enabled === true && JSON.stringify(fine.json(CLAUDE).env) === '{"GIT_CONFIG_KEY_0":"user.name","GIT_CONFIG_VALUE_0":"Me"}', fine.read(CLAUDE));
  is('Linux: then the agent\'s git is told nothing, and that is said, with what to do', /your settings have GIT_CONFIG values of their own under "env", so its git is not told to pass by the empty files .* Add files by name there\./.test(own.out) && !/The names are in \.guards\/lock\.ignore/.test(own.out), own.out);
  is('Linux: and --off gives that file back byte for byte', fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === mine, fine.read(CLAUDE));
  {
    // Values with their number, the way git wants them: ours goes behind them, and git has to see both.
    const two = '{\n  "env": {\n    "GIT_CONFIG_COUNT": "1",\n    "GIT_CONFIG_KEY_0": "user.name",\n    "GIT_CONFIG_VALUE_0": "Me"\n  }\n}\n';
    fine.put(CLAUDE, two);
    fine.cli('lock', '--agent', 'claude');
    const { env } = fine.json(CLAUDE);
    const asks = (key) => spawnSync('git', ['config', key], { cwd: fine.dir, encoding: 'utf8', env: { ...process.env, ...env } }).stdout.trim();
    is('Linux: values for git that count already keep counting, with ours behind them', env.GIT_CONFIG_COUNT === '2' && asks('user.name') === 'Me' && asks('core.excludesFile') === path.join(fine.dir, '.guards/lock.ignore'), JSON.stringify(env));
    is('Linux: a second run changes nothing, and --off gives the file back byte for byte', /nothing was written/.test(fine.cli('lock', '--agent', 'claude').out) && fine.cli('lock', '--off').exit === 0 && fine.read(CLAUDE) === two, fine.read(CLAUDE));
    // Somebody changes the list that the lock named there. Then all of it is theirs.
    fine.put(CLAUDE, '{}\n');
    fine.cli('lock', '--agent', 'claude');
    fine.put(CLAUDE, fine.read(CLAUDE).replace(/"GIT_CONFIG_VALUE_0": "[^"]*"/, '"GIT_CONFIG_VALUE_0": "/my/list"'));
    fine.cli('lock', '--off');
    is('Linux: a value for git that somebody changed since stays, with the two that belong to it', JSON.stringify(fine.json(CLAUDE).env) === '{"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"core.excludesFile","GIT_CONFIG_VALUE_0":"/my/list"}', fine.read(CLAUDE));
    fs.rmSync(path.join(fine.dir, CLAUDE));
  }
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
    if (name === 'shut') is('Codex keeps the files shut: said so', t.exit === 0 && /tried just now, and none of the listed files opened/.test(t.out), t.out);
    if (name === 'open') is('Codex opens the file: NOT LOCKED, and what to do', t.exit === 1 && /NOT LOCKED\. In its sandbox this still opened: a new file of a listed name\./.test(t.out) && /trust/.test(t.out), t.out);
    if (name === 'broken') is('Codex cannot start its sandbox: said so, and its settings are taken back', t.exit === 1 && /Codex is not locked: its sandbox does not start here \(no sandbox here\)/.test(t.out) && c.read(CODEX) === null && c.read(NOTE) === null, t.out);
    is(`Codex ${name}: nothing of the trial is left`, !fs.readdirSync(path.join(c.dir, '.guards')).some((f) => f.startsWith('try-')));
  }
  // A sandbox that stops starting after the lock went in. The second run must leave Codex's file as it was before that run:
  // with the earlier lock in it, which the note still knows, and not without any.
  const later = place('codex-later');
  later.put(CODEX, 'model = "x"\n');
  later.cli('lock', '--agent', 'codex');
  const stood = later.read(CODEX);
  later.put('GUARDS.md', later.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "**/*.sqlite"\n'));
  fs.writeFileSync(path.join(later.home, 'bin/codex'), `#!/bin/sh\n${answers.broken}\n`, { mode: 0o755 });
  const b = later.cli('lock', '--agent', 'codex');
  is('Codex stops starting its sandbox after the lock went in: its file is as it was before that run, and that is said', b.exit === 1 && /Codex was not brought up to date: its sandbox does not start here \(no sandbox here\)\. What an earlier run wrote for it is in \.codex\/config\.toml as it was\./.test(b.out) && !/Written:/.test(b.out) && stood.includes('guards-md:lock:start') && later.read(CODEX) === stood && later.json(NOTE).agents.includes('codex'), `${b.out}\n${later.read(CODEX)}`);
  fs.rmSync(path.join(later.home, 'bin/codex'));
  is('and --off still gives that file back', later.cli('lock', '--off').exit === 0 && later.read(CODEX) === 'model = "x"\n' && later.read(NOTE) === null, later.read(CODEX));
  // The trial has to ask for a file inside a listed folder: a file that only bears the folder's name is shut where the folder is
  // open. It asks for the listed files that are there, one of each listed folder among them, and on a Mac for new files of the .env kind,
  // which count in every folder there. Nothing is read out of those: the command answers with the name of a file that opened.
  for (const as of ['linux', 'darwin']) {
    const asks = place(`codex-asked-${as}`, { as, bin: { ...linuxSandbox, codex: '#!/bin/sh\nprintf "%s\\n" "$@" > "$HOME/asked.txt"\necho guards-md-plain\nexit 1\n' } });
    asks.put('GUARDS.md', asks.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "vault/"\n  - "/top.txt"\n  - "~/.aws/"\n'));
    asks.put('apps/web/.env', 'K=1\n');
    asks.put('vault/deep/k.txt', 'K=1\n');
    asks.cli('lock', '--agent', 'codex');
    const asked = fs.existsSync(path.join(asks.home, 'asked.txt')) ? fs.readFileSync(path.join(asks.home, 'asked.txt'), 'utf8').split('\n') : [];
    const wanted = [...(as === 'darwin' ? [/\/try-\w+\/\.env$/, /\/try-\w+\/\.env\.probe$/, /\/try-\w+\/\.env\.local$/] : []), /\/app\/vault\/deep\/k\.txt$/];
    is(`Codex is asked for what counts in every folder (as on ${as === 'linux' ? 'Linux' : 'macOS'}), and for the listed files that are there`, [...wanted, /\/plain\.txt$/, /\/app\/apps\/web\/\.env$/].every((re) => asked.some((a) => re.test(a))) && !asked.some((a) => /top\.txt|\.aws|\.example|cacert/.test(a)), asked.join(' '));
    const opens = path.join(asks.home, 'bin/codex');
    fs.writeFileSync(opens, `#!/bin/sh\necho guards-md-plain\necho "guards-md-closed ${asks.dir}/apps/web/.env"\n`, { mode: 0o755 });
    const o = asks.cli('lock', '--agent', 'codex');
    is('a listed file that opens is named', o.exit === 1 && /In its sandbox this still opened: apps\/web\/\.env\./.test(o.out) && /NOT WORKING for Codex: this opened in its sandbox: apps\/web\/\.env\./.test(asks.cli('doctor').out), `${o.out}\n${asks.cli('doctor').out}`);
  }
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
  // The lines for a profile of the person's own are all printed, each under the table it belongs in.
  for (const as of onWindows ? ['win32'] : ['darwin', 'linux']) {
    const own = place(`codex-own-profile-${as}`, { as });
    own.put('.env', 'K=1\n');
    own.cli('init', '--hooks');
    own.put(CODEX, 'default_permissions = "mine"\n\n[permissions.mine]\nextends = ":workspace"\n');
    const r = own.cli('lock', '--agent', 'codex');
    const printed = r.out.slice(r.out.indexOf('add these lines'));
    is(`as on ${as}: the lines to add to a profile of the person's own are there, by table`, r.exit === 1 && /^Under \[permissions\.mine\.filesystem\]:\n    glob_scan_max_depth = \d+$/m.test(printed) && codexRules(printed.replace(/^ {4}/gm, '')).shut('.env') && !/profile: \./.test(r.out), r.out);
  }
  // A file that is no TOML: the lock would be in it, and Codex could not read it.
  const broken = { 'model = "unfinished\n': 1, 'model = "x"\nmodel = \n': 2, 'a = [1,\n  2\n[[[\n': 1, 'model = "x"\n<<<<<<< HEAD\n': 2, 'model: x\n': 1 };
  for (const [text, line] of Object.entries(broken)) {
    p.put(CODEX, text);
    const r = p.cli('lock', '--agent', 'codex');
    is(`Codex: ${JSON.stringify(text)} is no TOML, so it is left alone and its line is named`, r.exit === 1 && r.out.includes(`it is not valid TOML (line ${line})`) && !/Locked for/.test(r.out) && p.read(CODEX) === text, r.out);
  }
  const right = '# mine\nmodel = "x" # a comment\n"a b".c = \'C:\\x\'\nwhen = 1979-05-27 07:32:00.5-07:00\nlist = [ "a", # one\n  \'b\',\n]\nmany = { a = 1, b = [true, -0.5e3], "c" = {} }\n[mcp_servers."docs.x"]\nargs = ["-y"]\n[[skills.config]]\nenabled = false\n';
  p.put(CODEX, right);
  {
    const r = p.cli('lock', '--agent', 'codex');
    is('Codex: every form that TOML has is taken, and comes back byte for byte', r.exit === 0 && p.cli('lock', '--off').exit === 0 && p.read(CODEX) === right, r.out);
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
  // A link that bears a listed name and leads to a file that is not listed, and one to a folder.
  p.put('config/app-values', 'K=2\n');
  fs.mkdirSync(path.join(p.dir, 'apps/web'), { recursive: true });
  fs.symlinkSync('../../config/app-values', path.join(p.dir, 'apps/web/.env'));
  const r = p.cli('lock');
  is('it names what will stop, with the words to let it through', ['npm run dev', 'npm run start', 'git push'].every((c) => r.out.includes(`--except "${c}"`)), r.out);
  // "git fetch *" would let --upload-pack start any program, and whoever reaches Docker can read every file.
  is('and none that opens the lock for anything at all: no star behind a git command, and Docker is for the person to start', !/--except "git (?:fetch|pull|push) \*"|--except "docker/.test(r.out) && r.out.includes('compose.yaml: Docker is reached over a socket outside the project. Start it yourself, since a container can read every file that you can.'), r.out);
  is('it says what an exception means', r.out.includes('The safe way is to start it yourself. An exception runs outside the lock with all that it starts, and the agent can change what that is, such as a script in package.json.'), r.out);
  // Without a star an exception is the exact words, so "npm run start" does not let "npm start" through. And fetch and pull need the key as push does.
  is('for "start" it gives both ways npm has to say it, and for SSH all three git commands', r.out.includes('--except "npm run start" --except "npm start"') && r.out.includes('--except "git fetch" --except "git pull" --except "git push"'), r.out);
  is('with both agents locked it says that an exception is Claude Code\'s, and marks what stops in one agent alone', /To let one through in Claude Code all the same \(Codex has no exceptions\):/.test(r.out) && r.out.includes('- Claude Code: compose.yaml: Docker') && r.out.includes('- "dev" in package.json loads .env:'), r.out);
  is('and nothing that will not', !/npm run (?:test|lint)/.test(r.out), r.out);
  // Both sandboxes go by the name of a file, so a second name for it, made before, would stay open. It is shut like the first.
  is('a second name of a listed file is shut as well, for both agents, and that is said', /^Shut as well: .*copy\.txt \(the same file as \.env\)/m.test(r.out) && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./copy.txt') && p.read(CODEX).includes(`"copy.txt" = "deny"${HERE}`), `${r.out}\n${p.read(CODEX)}`);
  is('and so is the file that a listed link leads to', /^Shut as well: .*config\/app-values \(where apps\/web\/\.env leads\)/m.test(r.out) && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./config/app-values') && p.read(CODEX).includes(`"config/app-values" = "deny"${HERE}`), `${r.out}\n${p.read(CODEX)}`);
  is('it says that npx with a tool of its own stops, and what to do', r.out.includes('- npx with a tool that is not installed in this project. npx keeps such tools in ~/.npm/_npx, which stays shut') && r.out.includes('Install the tool here (npm install -D <tool>), and npx finds it.'), r.out);
  is('so nothing is still open here but in a copy of a folder, and the first line points there', stillOpen(r.out).length === 0 && /Here that goes for config\/app-values, copy\.txt\./.test(r.out) && /apart from what is named under "Still open" below/.test(r.out), r.out);
  const let1 = p.cli('lock', '--except', 'npm run dev');
  is('an exception that is there is not offered again', !let1.out.includes('"dev" in package.json loads .env:') && !let1.out.includes('--except "npm run dev" --except "npm run dev"'), let1.out);
  // Codex has no exceptions, so there the script stops as before, and that is still said.
  is('and it is still named for Codex, where it stops as before', let1.out.includes('- Codex: "dev" in package.json loads .env.') && /"npm run dev" runs outside the lock in Claude Code/.test(let1.out) && /apart from what is named under "Still open" below/.test(let1.out), let1.out);
  // A remote without a user before the host, and one that git's own "insteadOf" turns into SSH, are SSH as well.
  const remote = (url) => spawnSync('git', ['remote', 'set-url', 'origin', url], { cwd: p.dir });
  remote('github.com:acme/app.git');
  is('a remote written host:path is SSH too', p.cli('lock').out.includes('--except "git fetch"'));
  remote('https://github.com/acme/app.git');
  spawnSync('git', ['config', 'url.git@github.com:.insteadOf', 'https://github.com/'], { cwd: p.dir });
  is('and so is an https remote that git turns into SSH', p.cli('lock').out.includes('the Git remote is reached over SSH'));
  spawnSync('git', ['config', '--unset', 'url.git@github.com:.insteadOf'], { cwd: p.dir });
  is('an https remote is no reason', !p.cli('lock').out.includes('git push'));
  // Signed commits: gpg keeps its keys in ~/.gnupg, which Claude Code's sandbox hides, and the lock lets no command out to try again.
  const gitSet = (...args) => spawnSync('git', ['config', ...args], { cwd: p.dir });
  is('nothing is said of signing where commits are not signed', !/are signed here/.test(p.cli('lock').out));
  gitSet('commit.gpgsign', 'true');
  const signed = p.cli('lock');
  is('signed commits are named, with both ways on', /Claude Code: commits are signed here, and the sandbox hides ~\/\.gnupg, so "git commit" stops at signing\. Commit yourself, or let it through:  npx guards-md lock --except "npm run dev" --except "git commit \*"/.test(signed.out), signed.out);
  gitSet('gpg.format', 'ssh');
  gitSet('user.signingkey', '~/.ssh/id_sign');
  is('signing with a key in ~/.ssh is named for what it is', /the sandbox hides ~\/\.ssh and the SSH agent, so "git commit" stops at signing/.test(p.cli('lock').out), p.cli('lock').out);
  gitSet('user.signingkey', path.join(p.home, 'keys/sign'));
  is('a signing key kept elsewhere is no reason', !/are signed here/.test(p.cli('lock').out), p.cli('lock').out);
  gitSet('--unset', 'commit.gpgsign');
  const json = JSON.parse(p.cli('lock', '--json').out);
  is('--json says the same', json.ok && json.locked.length === 2 && json.except[0] === 'npm run dev' && json.also.map((a) => `${a.name} ${a.by} ${a.of}`).sort().join() === 'config/app-values link apps/web/.env,copy.txt name .env' && json.links.length === 0 && json.shutNow.join() === '.env' && json.closed.slice(0, 2).join() === '.env,.env.*', JSON.stringify(json));
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "config/app-values"\n'));
  p.cli('sync');
  const listed = p.cli('lock');
  is('once the file behind the link is listed itself, nothing is said of the link', !/config\/app-values/.test(listed.out.split('\n').find((l) => l.startsWith('Shut as well')) || '') && codexRules(p.read(CODEX)).lines.includes('config/app-values'), listed.out);
  fs.rmSync(path.join(p.dir, 'copy.txt'));
  const after = p.cli('sync', '--check');
  p.cli('lock');
  is('once the second name is gone the lock is in line as it stands, and the next run takes its line out', after.exit === 0 && !p.read(CODEX).includes('copy.txt') && !p.read(CLAUDE).includes('copy.txt'), `${after.out}\n${p.read(CODEX)}`);
}

if (!onWindows) {
  // A folder can match by name or wildcard. Even its examples stay closed.
  const p = place('folders');
  p.put('GUARDS.md', policy('.env', '.env.*', 'vault/', 'secrets', 'keys/*', '~/keys-*/'));
  p.put('store/k.txt', 'K=1\n');
  p.put('secrets/a.txt', 'K=2\n');
  p.put('secrets/.env.example', 'sample');
  p.put('.env.example/a.txt', 'sample');
  p.put('.env.local.example/b.txt', 'sample');
  p.put('public/.env.example', 'sample');
  p.put('keys/a.txt', 'K=3\n');
  p.put('keys/old/b.txt', 'K=4\n');
  fs.symlinkSync('store', path.join(p.dir, 'vault'));
  const r = p.cli('lock');
  is('the folder that a listed link leads to is shut as well, and that is said', /^Shut as well: .*store\/ \(where vault leads\)/m.test(r.out) && p.read(CODEX).includes(`"store" = "deny"${HERE}`) && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./store'), `${r.out}\n${p.read(CODEX)}`);
  is('lock asks for sync after a matching folder is made', /folder.*sync/i.test(r.out) && !r.out.includes('is a folder, and'), r.out);
  const allowed = p.json(CLAUDE).sandbox.filesystem.allowRead;
  is('a template file opens, and neither a matching folder nor the templates inside it open', allowed.includes('./public/.env.example') &&
    !allowed.some((x) => ['./secrets/.env.example', './**/.env.example', './.env.example', './.env.*.example'].includes(x)), allowed);
  is('commands of both agents can read none of them', ['secrets/a.txt', 'keys/old/b.txt', 'keys/a.txt'].every((f) => codexRules(p.read(CODEX)).shut(f) && claudeRules(p.json(CLAUDE).sandbox).shut(f)), `${p.read(CODEX)}\n${p.read(CLAUDE)}`);
  is('a folder at home with a star in its name is shut with what is in it', ['"~/keys-*" = "deny"', '"~/keys-*/**" = "deny"'].every((x) => p.read(CODEX).includes(x)) && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('~/keys-*'), p.read(CODEX));
  p.put('GUARDS.md', policy('.env', 'vault/', 'secrets/', 'keys/', 'store/'));
  const all = p.cli('lock');
  is('once they are listed the way it said, nothing is left to say of them', all.exit === 0 && stillOpen(all.out).length === 0 && !/is a link to|is a folder, and/.test(all.out) && ['store/k.txt', 'secrets/a.txt', 'keys/old/b.txt'].every(codexRules(p.read(CODEX)).shut), all.out);
}

if (!onWindows) {
  // A link to a folder under a name that is not listed, with listed files behind it: the list names them by the way through the
  // link, and both sandboxes go by the place where they lie.
  for (const as of ['darwin', 'linux']) {
    const p = place(`behind-${as}`, { as, bin: as === 'linux' ? linuxSandbox : {} });
    p.put('GUARDS.md', policy('config/*/values.txt', '**/.env', '**/ключ.txt'));
    p.cli('sync');
    p.put('data/values.txt', 'K=1\n');
    p.put('data/other.txt', 'open\n');
    p.put('sub/КЛЮЧ.txt', 'K=3\n');
    p.put('exact/ключ.TXT', 'sample');
    fs.mkdirSync(path.join(p.home, 'shared'));
    fs.writeFileSync(path.join(p.home, 'shared/.env'), 'K=2\n');
    const outside = fs.mkdtempSync(path.join(root, 'elsewhere-'));
    fs.writeFileSync(path.join(outside, 'real.txt'), 'K=4\n');
    p.put('config/readme.md', '# x\n');
    fs.symlinkSync('../data', path.join(p.dir, 'config/live'));
    fs.symlinkSync('../../../shared', path.join(p.dir, 'config/shared'));
    fs.symlinkSync('..', path.join(p.dir, 'config/up'));
    fs.symlinkSync(path.join(outside, 'real.txt'), path.join(p.dir, 'config/.env'));
    const r = p.cli('lock');
    const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
    const where = as === 'linux' ? 'Linux' : 'macOS';
    is(`as on ${where}: the listed files behind a link to a folder are shut where they lie, in the project and in the home folder`, ['./data/values.txt', '~/shared/.env'].every((x) => deny.includes(x)) && codexRules(p.read(CODEX).replaceAll(HERE, '')).shut('data/values.txt') && !codexRules(p.read(CODEX).replaceAll(HERE, '')).shut('data/other.txt') && p.read(CODEX).includes(`"~/shared/.env" = "deny"${HERE}`), `${r.out}\n${p.read(CODEX)}`);
    is(`as on ${where}: a link that leads out of the project and the home folder is named, since no list can name that place`, r.out.includes(`config/.env is a link to ${path.join(outside, 'real.txt')}, which the lock cannot shut, so what it holds stays open.`) && /apart from what is named under "Still open" below/.test(r.out), r.out);
    const selected = p.json(NOTE).here.files;
    is(`as on ${where}: only the ASCII extension matches in either case`, selected.includes('exact/ключ.TXT') && !selected.includes('sub/КЛЮЧ.txt'), selected);
    if (as === 'darwin') {
      p.put('sub/cle\u0301.txt', 'K=5\n');
      p.put('GUARDS.md', p.read('GUARDS.md').replace('deny_paths:\n', 'deny_paths:\n    - "**/cl\u00e9.txt"\n'));
      p.cli('sync');
      const shut = p.cli('lock');
      is('a combining accent is a separate character even on macOS', !p.json(NOTE).here.files.includes('sub/cle\u0301.txt'), shut.out);
    }
    is(`as on ${where}: a second run writes nothing, and sync finds it in line`, /nothing was written/.test(p.cli('lock').out) && p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  }
}

if (!onWindows) {
  // A store with more files than are looked at one by one, in front of a folder with a listed file.
  const p = place('store');
  p.put('GUARDS.md', policy('data/', '**/*.pem'));
  fs.mkdirSync(path.join(p.dir, 'data'));
  for (let i = 0; i < 8300; i += 1) fs.writeFileSync(path.join(p.dir, 'data', `f${i}`), '');
  p.put('web/deploy.pem', 'K=1\n');
  fs.linkSync(path.join(p.dir, 'web/deploy.pem'), path.join(p.dir, 'web/second.txt'));
  const r = p.cli('lock');
  const { shut } = codexRules(p.read(CODEX).replaceAll(HERE, ''));
  is('behind a listed folder with very many files the others are looked at all the same', shut('web/deploy.pem') && shut('web/second.txt') && /^Shut now: data\/, web\/deploy\.pem\.$/m.test(r.out) && /Shut as well: web\/second\.txt/.test(r.out), r.out);
  is('and it says where the search in that folder ended', r.out.includes('data/ holds more than 8,192 files. All of them are shut.'), r.out);
}

if (!onWindows) {
  for (const as of ['darwin', 'linux']) {
    // What git has, git prints, whatever a sandbox shuts.
    const p = place(`in-git-${as}`, { as, bin: { ...linuxSandbox, gh: '#!/bin/sh\n' } });
    p.put('.env.production', 'K=1\n');
    p.put('src/a.js', '1\n');
    const git = (...args) => spawnSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.test', ...args], { cwd: p.dir, encoding: 'utf8' });
    is(`as on ${as}: without it in git nothing is said`, !/is in git/.test(p.cli('lock').out));
    git('add', '-f', '.env.production', 'src/a.js');
    git('commit', '-qm', 'start');
    git('remote', 'add', 'origin', 'https://github.com/a/b.git');
    const r = p.cli('lock');
    is(`as on ${as}: a listed file in git is named, since "git show" prints git's copy`, r.out.includes('.env.production is in git, and "git show" prints git\'s own copy. Take it out of git (git rm --cached .env.production) and change what is secret in it') && /apart from what is named under "Still open" below/.test(r.out), r.out);
    is(`as on ${as}: and what git itself can no longer do`, as === 'darwin' ? /\.env\.production is closed and in git, so "git stash" stops there, and so does a switch or a merge that changes it: .*--except "git stash"/.test(r.out) : /\.env\.production is closed and in git, so "git add -A" and "git commit -a" stop there/.test(r.out), r.out);
    is(`as on ${as}: programs in Go cannot check a certificate in Claude Code's sandbox on a Mac, and only there`, /Claude Code: calls of gh over HTTPS fail with an error about certificates\. .*--except "gh \*"/.test(r.out) === (as === 'darwin'), r.out);
    // Packages of other people that bring a file of a listed name: no command can delete them.
    for (const rel of ['node_modules/bottleneck/.env', 'node_modules/public-encrypt/test/test_key.pem', 'node_modules/@a/b/index.js', 'packages/x/node_modules/@c/d/.env']) p.put(rel, 'K=1\n');
    const pkgs = p.cli('lock');
    // On a Mac .env is shut on the whole disk, so a package that comes with one is held. On Linux nothing in node_modules is.
    const held = /- @c\/d and bottleneck in node_modules come with a file of a listed name \(\.env\)\. No command can delete that, so "npm ci" and "rm -rf node_modules" stop half way\. .*--except "npm ci"/;
    is(`as on ${as}: packages that its sandbox holds are named, and no other`, held.test(pkgs.out) === (as === 'darwin') && !/public-encrypt/.test(pkgs.out), pkgs.out);
    is(`as on ${as}: and they are no files of this project`, !/Shut now: .*node_modules/.test(pkgs.out), pkgs.out);
    is(`as on ${as}: it says that a listed file cannot be deleted or moved, nor a folder with one in it`, (p.put('apps/web/.env', 'K=1\n'), new RegExp(`A command can't ${as === 'darwin' ? 'make, ' : ''}change, move or delete a listed file either, nor delete a folder with one in it \\(apps/web\\)\\.`).test(p.cli('lock').out)), p.cli('lock').out);
  }
}

if (!onWindows) {
  // A name that is shut on the whole disk of a Mac is shut to every program there. cert.pem is where macOS and Homebrew keep the
  // certificates of the web, and a list with "*token*" on it closes a source file that npm has one of as well.
  const p = place('names-elsewhere');
  p.put('GUARDS.md', policy('**/.env', '**/*.pem', '**/*token*', 'config.json'));
  for (const rel of ['certs/cert.pem', 'certs/ca.pem', 'certs/deploy.pem', 'src/token.js', 'src/tokens.css', 'api-token.txt', 'web/config.json']) p.put(rel, 'K=1\n');
  const r = p.cli('lock');
  const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
  const { lines, shut } = codexRules(p.read(CODEX));
  is('names of listed files are shut on the whole disk', ['/**/deploy.pem', '/**/api-token.txt', '/**/.env'].every((x) => deny.includes(x)) && ['elsewhere/deploy.pem', 'x/y/api-token.txt', 'z/.env'].every(shut), `${deny.join(' ')}\n${lines.join(' ')}`);
  is('and never one that other programs need a file of', !deny.some((x) => /^\/\*\*\/(?:cert\.pem|ca\.pem|token\.js|tokens\.css|config\.json)$/.test(x)) && !['x/cert.pem', 'x/ca.pem', 'x/token.js', 'x/tokens.css', 'x/config.json'].some(shut), `${deny.join(' ')}\n${lines.join(' ')}`);
  is('those are shut in the project all the same', ['certs/cert.pem', 'src/token.js', 'web/config.json'].every((f) => shut(f) && claudeRules(p.json(CLAUDE).sandbox).shut(f)), p.read(CODEX));
  is('and named as open in a copy, without the advice to list the name, which is listed', /Here that goes for certs\/ca\.pem, certs\/cert\.pem, src\/token\.js, src\/tokens\.css and 1 more\.\n/.test(r.out), r.out);
}

if (!onWindows) {
  // An editor keeps the text of a file at each save, a .env too, in a folder of its own and under names that tell nothing.
  for (const as of ['darwin', 'linux']) {
    const p = place(`copies-${as}`, { as, bin: as === 'linux' ? linuxSandbox : {} });
    const at = as === 'darwin' ? 'Library/Application Support/Code/User/History' : '.config/Code/User/History';
    is(`as on ${as}: without an editor's copies nothing is said of them`, !/keeps copies/.test(p.cli('lock').out));
    fs.mkdirSync(path.join(p.home, at), { recursive: true });
    const r = p.cli('lock');
    is(`as on ${as}: the folder where an editor keeps its copies is shut for both agents, and that is said`, p.json(CLAUDE).sandbox.filesystem.denyRead.includes(`~/${at}`) && p.read(CODEX).includes(`"~/${at}" = "deny"`) && r.out.includes(`Shut as well, because your editor keeps copies of files there, a .env too: ~/${at}.`), `${r.out}\n${p.read(CODEX)}`);
    is(`as on ${as}: and a second run writes nothing`, /nothing was written/.test(p.cli('lock').out) && p.cli('sync', '--check').exit === 0);
  }
}

if (!onWindows) {
  // On Linux Claude Code's sandbox shows a folder that is shut whole as an empty one, and git takes what it knows in it for deleted. So there
  // each file has a line of its own. A folder that git does not know is shut whole.
  const p = place('git-folder', { as: 'linux', bin: linuxSandbox });
  p.put('GUARDS.md', policy('**/.env', 'vault/', 'loose/'));
  for (const rel of ['vault/a.txt', 'vault/deep/b.txt', 'vault/new.txt', 'loose/c.txt']) p.put(rel, 'K=1\n');
  spawnSync('git', ['add', 'vault/a.txt', 'vault/deep/b.txt'], { cwd: p.dir });
  const deny = (p.cli('lock'), p.json(CLAUDE).sandbox.filesystem.denyRead);
  is('Linux: Claude Code: in a listed folder that git knows each file is shut by itself, and the folder is not', ['./vault/a.txt', './vault/deep/b.txt', './vault/new.txt', './loose'].every((x) => deny.includes(x)) && !deny.some((x) => /\/vault$|\/vault\/deep$|vault\/\*/.test(x)), deny.join(' '));
  is('Linux: Codex shuts that folder whole, where git does not take it for deleted', p.read(CODEX).includes('"vault" = "deny"') && p.read(CODEX).includes('"loose" = "deny"'), p.read(CODEX));
  is('Linux: nothing is said of the time that single files take, since there are few', !/one by one/.test(p.cli('lock').out));
  p.put('vault/later.txt', 'K=2\n');
  is('Linux: a new file in there is named by doctor, and shut by sync', /vault\/later\.txt is not in it yet/.test(p.cli('doctor').out) && p.cli('sync').exit === 0 && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./vault/later.txt'), p.cli('doctor').out);
  for (let i = 0; i < 210; i += 1) p.put(`vault/f${i}.txt`, '');
  for (let i = 0; i < 110; i += 1) p.put(`m${i}/secret-${i}.key`, '');
  p.put('GUARDS.md', policy('**/.env', '**/*.key', 'loose/'));
  is('Linux: many single files take time before each command, and that is said', /1\d\d files are shut one by one here, and on Linux that takes about a millisecond each before every command\. A folder on the list counts as one\./.test(p.cli('lock').out), p.cli('lock').out);
  p.put('GUARDS.md', policy('**/.env', 'vault/', 'loose/'));
  const many = p.cli('lock', '--agent', 'claude');
  is('Linux: with very many files in there Claude Code is not locked, and it says why', many.exit === 1 && /vault\/ is on the list with more than 200 files in it, and git knows some of them\./.test(many.out), many.out);
}

if (!onWindows) {
  // However the folder is written on the list, no line may shut it whole again. And it is asked of git for all folders, however many.
  for (const [line, folder] of [['/vault', 'vault'], ['vault', 'vault'], ['vault/', 'vault'], ['keys/*', 'keys/old'], ['**/vault/**', 'a/vault']]) {
    const p = place(`git-folder-${line.replace(/\W+/g, '-')}`, { as: 'linux', bin: linuxSandbox });
    p.put('GUARDS.md', policy('**/.env', line));
    p.put(`${folder}/a.txt`, 'K=1\n');
    spawnSync('git', ['add', `${folder}/a.txt`], { cwd: p.dir });
    const r = p.cli('lock', '--agent', 'claude');
    const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
    is(`Linux: "${line}" shuts the files in ${folder}, which git knows, and not the folder`, r.exit === 0 && deny.includes(`./${folder}/a.txt`) && !deny.some((x) => x.replace(/\/\*\*$/, '').endsWith(`/${folder}`) || /keys\/\*$/.test(x)), deny.join(' '));
  }
  const p = place('git-folders-many', { as: 'linux', bin: linuxSandbox });
  p.put('GUARDS.md', policy('**/vault/'));
  for (let i = 0; i < 520; i += 1) p.put(`p${String(i).padStart(3, '0')}/vault/a.txt`, 'K=1\n');
  fs.mkdirSync(path.join(p.dir, 'z/vault'), { recursive: true });
  fs.symlinkSync('nowhere', path.join(p.dir, 'z/vault/link'));
  spawnSync('git', ['add', 'p519/vault/a.txt', 'z/vault/link'], { cwd: p.dir });
  p.cli('lock', '--agent', 'claude');
  const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('Linux: the last of 520 folders is asked for too, and one that holds nothing but a link', deny.includes(`${p.dir}/p519/vault/a.txt`) && !deny.some((x) => /\/p519\/vault$|\/z\/vault$/.test(x)) && deny.includes(`${p.dir}/p001/vault`), deny.slice(-6).join(' '));
  // The advice names the folder that is meant. Its first part alone would take other people's work out of git.
  const q = place('git-folder-deep', { as: 'linux', bin: linuxSandbox });
  q.put('GUARDS.md', policy('packages/api/vault/'));
  for (let i = 0; i < 205; i += 1) q.put(`packages/api/vault/f${i}`, '');
  q.put('packages/web/a.js', '');
  spawnSync('git', ['add', 'packages/api/vault/f1', 'packages/web/a.js'], { cwd: q.dir });
  const deep = q.cli('lock', '--agent', 'claude');
  is('Linux: with too many files in it the folder is named in full', deep.exit === 1 && /packages\/api\/vault\/ is on the list with more than 200 files in it/.test(deep.out) && deep.out.includes('(git rm -r --cached packages/api/vault)') && !/--cached packages\)/.test(deep.out), deep.out);
  const named = place('git-folder-named', { as: 'linux', bin: linuxSandbox });
  named.put('.env.d/a.txt', 'K=1\n');
  spawnSync('git', ['add', '-f', '.env.d/a.txt'], { cwd: named.dir });
  const d = named.cli('lock', '--agent', 'claude');
  is('Linux: a folder that the list closes by a name such as ".env.*", with files in git, keeps Claude Code from being locked', d.exit === 1 && /\.env\.d is a folder that git knows files in, and the list closes it by its name/.test(d.out) && named.read(CLAUDE) === null, d.out);
}

if (!onWindows) {
  // Somebody puts another file in the place of the locked one. That an entry or two are the same does not make it ours.
  const p = place('replaced-but-for-one');
  p.cli('lock', '--agent', 'claude');
  const other = '{"sandbox":{"enabled":true,"filesystem":{"allowWrite":["~/.cache/pip"]}}}';
  p.put(CLAUDE, other);
  const off = p.cli('lock', '--off');
  is('another file in the place of the locked one is left as it is, and that is said', p.read(CLAUDE) === other && off.exit === 1 && /1 of the \d+ entries that the lock wrote are in it, so somebody may have put another file in its place/.test(off.out), `${off.out}\n${p.read(CLAUDE)}`);
  p.put(CLAUDE, '{"model":"opus"}');
  is('once none of them is in it, --off is done with it', p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === '{"model":"opus"}' && p.read(NOTE) === null);
  // An agent saves into its settings while the lock is taken out: git is asked in between, and this git writes the file.
  const q = place('meanwhile-off');
  q.cli('lock');
  const saved = JSON.stringify({ ...q.json(CLAUDE), permissions: { allow: ['Bash(ls)'] } });
  const nodeOf = path.join(q.home, 'save.cjs');
  fs.writeFileSync(nodeOf, `const fs = require('node:fs'); const read = fs.readFileSync; let n = 0; fs.readFileSync = (...a) => { const t = read(...a); if (String(a[0]).endsWith('settings.local.json') && (n += 1) === 1) { setImmediate(() => {}); fs.writeFileSync(a[0], process.env.SAVED); } return t; };`);
  const r = spawnSync(process.execPath, ['--require', pretend, '--require', nodeOf, CLI, 'lock', '--off', '--agent', 'claude'], { cwd: q.dir, env: { ...process.env, SAVED: saved, HOME: q.home, CODEX_HOME: path.join(q.home, '.codex'), AS_SYSTEM: 'darwin', GIT_CONFIG_GLOBAL: path.join(q.home, 'none') }, encoding: 'utf8' });
  is('what an agent saves while the lock is taken out is not written over', r.status === 1 && /it changed while this ran, and what was written there meanwhile stays\. Run this again/.test(`${r.stdout}${r.stderr}`) && q.read(CLAUDE) === saved, `${r.stdout}${r.stderr}`);
  is('and the next run takes it out and keeps what was saved', q.cli('lock', '--off').exit === 0 && JSON.stringify(q.json(CLAUDE)) === '{"permissions":{"allow":["Bash(ls)"]}}', q.read(CLAUDE));
}

if (!onWindows) {
  // A note with a part of it damaged. What is needed to take the lock out has to be whole; what only says what is new may be missing.
  const p = place('torn-note');
  p.put('.env', 'K=1\n');
  p.cli('lock');
  const whole = p.json(NOTE);
  const files = () => [CLAUDE, CODEX].map(p.read).join();
  const before = files();
  for (const [what, note] of [['made', { ...whole, claude: { ...whole.claude, made: {} } }], ['added', { ...whole, claude: { ...whole.claude, added: { ...whole.claude.added, 'filesystem.denyRead': 'x' } } }], ['was', { ...whole, claude: { ...whole.claude, was: { ...whole.claude.was, enabled: 7 } } }], ['except', { ...whole, except: {} }]]) {
    p.put(NOTE, JSON.stringify(note));
    const [off, doctor, sync] = [p.cli('lock', '--off'), p.cli('doctor'), p.cli('sync')];
    is(`a note whose "${what}" is damaged is refused in plain words by --off, doctor and sync, and nothing is changed`, [off, doctor, sync].every((r) => r.exit === 1 && /cannot be read as the note of the lock/.test(r.out) && !/\n\s+at /.test(r.out)) && p.read(CLAUDE) === before.slice(0, p.read(CLAUDE).length), `${off.out}\n${doctor.out}\n${sync.out}`);
    is(`doctor does not say OK with a damaged "${what}", in JSON either`, /^NOT OK:/m.test(doctor.out) && JSON.parse(p.cli('doctor', '--json').out).ok === false, doctor.out);
  }
  p.put(NOTE, JSON.stringify({ ...whole, here: {} }));
  is('a note that no longer says what lay here is good enough', p.cli('doctor').exit === 0 && p.cli('sync').exit === 0 && p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === null, p.cli('doctor').out);
}

if (!onWindows && process.getuid() !== 0) {
  // The note cannot be taken away. Then the settings stay as well: with the note behind it, sync would put the lock in again.
  const p = place('note-stays');
  p.cli('lock', '--agent', 'claude');
  const locked = p.read(CLAUDE);
  fs.chmodSync(path.join(p.dir, '.guards'), 0o555);
  const off = p.cli('lock', '--off');
  fs.chmodSync(path.join(p.dir, '.guards'), 0o755);
  is('where the note cannot be changed nothing is taken out, and it says why', off.exit === 1 && p.read(CLAUDE) === locked && /cannot be written \(EACCES\)/.test(off.out) && !/\n\s+at /.test(off.out), off.out);
  is('and after that it comes out whole', p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === null && p.read(NOTE) === null);
}

if (!onWindows) {
  // An exception goes with the lock it was made for.
  const p = place('except-goes');
  p.cli('lock', '--except', 'npm run dev');
  p.cli('lock', '--off', '--agent', 'claude');
  const r = p.cli('lock');
  is('an exception does not come back after the lock was taken out of Claude Code', r.exit === 0 && !p.read(CLAUDE).includes('npm run dev') && !/npm run dev/.test(r.out), p.read(CLAUDE));
  // A folder can have any sign in its name.
  const q = place('line-end', { as: 'linux', bin: linuxSandbox });
  q.put('a\nb/one.key', 'K=1\n');
  const k = q.cli('lock');
  is('a folder with a line end in its name does not end in a stack trace', k.exit === 0 && !/\n\s+at /.test(k.out) && q.json(CLAUDE).sandbox.filesystem.denyRead.includes('./a\nb/one.key'), k.out);
  // The agent's own settings can name the list of files its git passes by. The lock's list has to hold that one too.
  const g = place('own-excludes', { as: 'linux', bin: linuxSandbox });
  fs.writeFileSync(path.join(g.home, 'agent-ignore'), 'scratch-of-agent\n');
  g.put(CLAUDE, JSON.stringify({ env: { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.excludesFile', GIT_CONFIG_VALUE_0: path.join(g.home, 'agent-ignore') } }));
  g.cli('lock', '--agent', 'claude');
  is('Linux: the list that the agent\'s own settings name is in the lock\'s list', /^scratch-of-agent$/m.test(g.read('.guards/lock.ignore') || ''), g.read('.guards/lock.ignore'));
  // A path with a bracket in it can only be a pattern to Codex, and that makes it look as deep as the files lie. Not through everything.
  const b = place('bracket-depth', { as: 'linux', bin: linuxSandbox });
  b.put('GUARDS.md', policy('**/.env', 'app/[team]/'));
  b.put('app/[team]/in/k.txt', 'K=1\n');
  b.put('.env', 'K=1\n');
  const t = b.cli('lock', '--agent', 'codex');
  const deep = codexRules(b.read(CODEX));
  is('Linux: with a bracket on the list Codex looks as deep as those files lie, and that is said', /^glob_scan_max_depth = 3$/m.test(b.read(CODEX)) && ['.env', 'app/[team]/in/k.txt'].every(deep.shut) && /Codex on Linux: a path with a bracket in it is on the list \(app\/\[team\]\), so before every command it looks 3 names deep/.test(t.out), `${t.out}\n${b.read(CODEX)}`);
}

if (!onWindows) {
  // Claude Code goes by the lock in a folder below the top and in a worktree too, and "./" is that other folder there.
  const p = place('in-full');
  p.put('GUARDS.md', policy('**/.env', 'config/prod.yml', 'vault/', '**/secret-*.txt'));
  for (const rel of ['config/prod.yml', 'vault/k.txt']) p.put(rel, 'K=1\n');
  p.cli('lock');
  const few = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('Claude Code: a path stands in the list from the folder it is started in, and in full', ['config/prod.yml', 'vault'].every((x) => few.includes(`./${x}`) && few.includes(`${p.dir}/${x}`)), few.join(' '));
  for (let i = 0; i < 30; i += 1) p.put(`d${i}/secret-${i}.txt`, 'K=1\n');
  p.cli('lock');
  const many = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('Claude Code: with many files each stands there once, in full', many.includes(`${p.dir}/d29/secret-29.txt`) && !many.includes('./d29/secret-29.txt') && claudeRules(p.json(CLAUDE).sandbox).shut('d29/secret-29.txt'), many.join(' '));
  // All rules of its sandbox are one word of a command line on a Mac, and that has an end.
  p.put('GUARDS.md', policy('**/only.txt'));
  for (let i = 0; i < 1010; i += 1) p.put(`e${i}/only.txt`, '');
  const q = p.cli('lock', '--agent', 'claude');
  is('Claude Code on a Mac: a name that is shut on the whole disk takes one line, for any number of files', q.exit === 0 && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('/**/only.txt') && p.json(CLAUDE).sandbox.filesystem.denyRead.length < 6, q.out.slice(0, 600));
  p.put('GUARDS.md', policy('**/config.json'));
  for (let i = 0; i < 1010; i += 1) p.put(`${'long-'.repeat(20)}${i}/config.json`, '');
  const full = p.cli('lock', '--agent', 'claude');
  is('Claude Code on a Mac: with more paths than a command line takes it is not locked, and it says why', full.exit === 1 && /1,010 files here are on the list, and its sandbox on a Mac takes no more than about [\d,]+ with paths as long as these\./.test(full.out), full.out);
}

if (!onWindows) {
  // One file that cannot be looked at ends neither lock nor sync nor doctor.
  const p = place('odd');
  p.put('data/a.txt', 'x\n');
  p.put('data/key.pem', 'x\n');
  fs.chmodSync(path.join(p.dir, 'data'), 0o644); // may be listed, and not entered
  if (process.platform === 'linux') fs.writeFileSync(Buffer.concat([Buffer.from(`${p.dir}/caf`), Buffer.from([0xe9]), Buffer.from('.txt')]), 'x\n'); // a name in Latin-1, which Node cannot give back
  const runs = ['lock', 'sync', 'doctor'].map((word) => p.cli(word));
  is('a folder that may not be entered, or a name that is no UTF-8, ends nothing in a stack trace', runs.every((r) => r.exit === 0 && !/Error:|^ +at /m.test(r.out)), runs.map((r) => `${r.exit} ${r.out.slice(-300)}`).join('\n'));
  fs.chmodSync(path.join(p.dir, 'data'), 0o755);
}

if (!onWindows) {
  const p = place('many-singles');
  p.put('GUARDS.md', policy('**/.env', '**/*.json'));
  for (let i = 0; i < 120; i += 1) p.put(`s${i}/config.json`, '');
  const r = p.cli('lock', '--agent', 'claude');
  is('on a Mac: many single files make each command of Claude Code start later, and that is said', r.exit === 0 && /1\d\d files are shut one by one here, and on a Mac every command of Claude Code starts later for it: by a tenth of a second with 100 files, by more than one with 300\./.test(r.out), r.out);
  is('and for Codex alone nothing is said of it', !/one by one/.test(p.cli('lock', '--off').out + p.cli('lock', '--agent', 'codex').out));
}

if (!onWindows) {
  // python3 -m venv .env: a folder of programs under a listed name.
  const p = place('venv');
  p.put('.env/pyvenv.cfg', 'home = /usr/bin\n');
  p.put('.env/bin/activate', '#\n');
  fs.symlinkSync(process.execPath, path.join(p.dir, '.env/bin/python'));
  const r = p.cli('lock');
  is('a virtualenv called .env is shut, and it says what stops and how to go on', r.exit === 0 && /\.env is a Python virtualenv, and the lock shuts it because of its name, so python and pip do not start from it/.test(r.out) && /python3 -m venv \.venv/.test(r.out) && claudeRules(p.json(CLAUDE).sandbox).shut('.env/bin/python'), r.out);
  is('and no advice about the links in it, or about a folder of that name', !/bin\/python is a link|To shut it for both/.test(r.out), r.out);
}

if (!onWindows) {
  // .claude/settings.local.json in git: the lock in it would be one person's, with the paths of one disk.
  const p = place('shared-settings');
  p.put(CLAUDE, '{\n  "model": "opus"\n}\n');
  spawnSync('git', ['add', '-f', CLAUDE], { cwd: p.dir });
  const r = p.cli('lock');
  is('Claude Code is not locked where its file is in git, and it says what to do', r.exit === 1 && /Claude Code is not locked: \.claude\/settings\.local\.json is in git, .*git rm --cached \.claude\/settings\.local\.json/.test(r.out) && p.read(CLAUDE) === '{\n  "model": "opus"\n}\n', r.out);
  is('and Codex is', /^Locked for Codex:/m.test(r.out) && codexRules(p.read(CODEX)).shut('.env'), r.out);
}

if (!onWindows) {
  const p = place('opened-folders');
  fs.mkdirSync(path.join(p.home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.codex/config.toml'), '[sandbox_workspace_write]\nnetwork_access = true\nwritable_roots = [\n  "/srv/extra",\n  "/srv/more",\n]\n\n[tui]\nx = ["no"]\n');
  const r = p.cli('lock', '--agent', 'codex', '--free');
  is('Codex: the folders a person opened in their own settings are named, since they do not count with the lock', /"writable_roots" in your settings does not count with the lock, so a command can't write in \/srv\/extra, \/srv\/more\./.test(r.out), r.out);
  for (const line of ['sandbox_workspace_write.writable_roots = ["/srv/extra"]', 'sandbox_workspace_write = { network_access = true, writable_roots = ["/srv/extra"] }']) {
    fs.writeFileSync(path.join(p.home, '.codex/config.toml'), `${line}\n`);
    is(`and in another spelling: ${line.slice(0, 40)}`, /a command can't write in \/srv\/extra\./.test(p.cli('lock', '--agent', 'codex').out));
  }
  is('Codex on a Mac: --free says what stays shut in .git, and what stops for it', /\.git\/hooks, \.git\/config, \.git\/worktrees and \.git\/modules stay shut, .* So "git worktree add" and "git submodule update" stop, and a new branch does not keep which remote branch it follows\./.test(r.out), r.out);
  p.put('GUARDS.md', policy('**/.env', '**/*.cnf'));
  p.put('infra/openssl.cnf', 'x\n');
  p.put('infra/my.cnf', 'x\n');
  p.cli('lock');
  const deny = p.json(CLAUDE).sandbox.filesystem.denyRead;
  is('a listed openssl.cnf is shut by its path and not on the whole disk, where programs need theirs', !deny.includes('/**/openssl.cnf') && deny.some((x) => x.endsWith('/infra/openssl.cnf')) && deny.includes('/**/my.cnf'), deny.join(' '));
}

if (!onWindows) {
  // What each agent cannot write stands in the note, for the check: it refuses a git switch that would leave an old file there.
  const p = place('held', { as: 'linux', bin: linuxSandbox });
  for (const rel of ['.vscode/tasks.json', '.vscode/words.txt', '.cursor/rules/a.mdc', '.claude/skills/s/SKILL.md']) p.put(rel, 'x\n');
  p.put('apps/web/.env.local', 'K=1\n');
  spawnSync('git', ['add', '-f', '.vscode', '.cursor', '.claude/skills', 'apps'], { cwd: p.dir });
  const r = p.cli('lock', '--free');
  const { held } = p.json(NOTE);
  is('the note says what each agent cannot write', ['.claude/skills', '.claude/settings.json', '**/.vscode', '**/.mcp.json', 'GUARDS.md'].every((x) => held.claude.includes(x)) && !held.claude.includes('.claude') && !held.codex.includes('.mcp.json') && ['.claude/settings.json', '.vscode/tasks.json', '.codex'].every((x) => held.codex.includes(x)) && [held.claude, held.codex].every((list) => list.includes('apps/web/.env.local')) && ![...held.claude, ...held.codex].some((x) => /^!|^\.cursor$|^\.vscode\/words|^\.git\//.test(x)), JSON.stringify(held));
  is('lock names the folders in git that a switch cannot change, for each agent', /Claude Code can't change \.claude\/skills, \.vscode\. Git would leave an old file there/.test(r.out) && /Codex can't change \.vscode\/tasks\.json\. Git would leave an old file there/.test(r.out), r.out);
  const lines = p.read(CODEX).split('\n').filter((l) => l.endsWith(' = "read"'));
  p.cli('lock', '--off', '--agent', 'claude');
  is('with one agent taken out, the note keeps the paths of the other alone', p.json(NOTE).held.claude === undefined && p.json(NOTE).held.codex.includes('.vscode/tasks.json'), p.read(NOTE));
  is('Codex: rules, skills and other words in those folders can be changed', lines.includes('".vscode/tasks.json" = "read"') && !lines.some((l) => /\.cursor|skills|words|"\.vscode"|"\.claude"/.test(l)), lines.join('\n'));
}

if (!onWindows) {
  // A link whose target is in git: the lock would be written into that file.
  const p = place('linked-into-git');
  p.put('conf/local.json', '{\n  "model": "opus"\n}\n');
  fs.symlinkSync('../conf/local.json', path.join(p.dir, CLAUDE));
  spawnSync('git', ['add', 'conf/local.json'], { cwd: p.dir });
  const r = p.cli('lock', '--agent', 'claude');
  is('Claude Code is not locked where its file leads to one that is in git', r.exit === 1 && /settings\.local\.json leads to conf\/local\.json, which is in git/.test(r.out) && p.read('conf/local.json') === '{\n  "model": "opus"\n}\n', r.out);
}

if (!onWindows) {
  // A folder of an editor that may be listed and not entered.
  const p = place('shut-editor');
  p.put('.vscode/tasks.json', '{}\n');
  fs.chmodSync(path.join(p.dir, '.vscode'), 0o644);
  const runs = ['lock', 'sync', 'doctor'].map((word) => p.cli(word));
  is('a .vscode that may not be entered ends nothing in a stack trace', runs.every((r) => r.exit === 0 && !/Error:|^ +at /m.test(r.out)), runs.map((r) => `${r.exit} ${r.out.slice(-300)}`).join('\n'));
  fs.chmodSync(path.join(p.dir, '.vscode'), 0o755);
}

if (!onWindows) {
  // The folders on the way to each file take room in the command line too, and a sign of another script takes three bytes.
  const p = place('deep-names');
  p.put('GUARDS.md', policy('**/config.json'));
  for (let i = 0; i < 400; i += 1) p.put(`${'漢字'.repeat(25)}${i}/a/b/c/d/e/f/config.json`, '');
  const r = p.cli('lock', '--agent', 'claude');
  is('Claude Code on a Mac: the room for paths is counted in bytes and with their folders', r.exit === 1 && /400 files here are on the list, and its sandbox on a Mac takes no more than about \d+ with paths as long as these/.test(r.out), r.out.slice(0, 700));
}

if (!onWindows) {
  // Two checkouts share one .git/info/exclude, and the lock made it.
  const p = place('two-checkouts');
  const file = path.join(p.dir, '.git/info/exclude');
  fs.rmSync(file, { force: true });
  spawnSync('git', ['add', '-A'], { cwd: p.dir });
  spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'start'], { cwd: p.dir });
  spawnSync('git', ['worktree', 'add', '-q', '../second'], { cwd: p.dir });
  const there = (...args) => p.cli(...args, '--dir', path.join(p.dir, '../second'));
  p.cli('lock');
  there('lock');
  p.cli('lock', '--off');
  const between = fs.existsSync(file);
  there('lock', '--off');
  is('.git/info/exclude goes with the last of two checkouts, where the lock made it', between && !fs.existsSync(file), `${between} ${fs.existsSync(file)}`);
}

if (!onWindows) {
  // .git/info/exclude goes again where the lock made it, and stays where it was.
  for (const was of [null, '', '# mine\n']) {
    const p = place(`exclude-${was === null ? 'none' : was === '' ? 'empty' : 'mine'}`);
    const file = path.join(p.dir, '.git/info/exclude');
    fs.rmSync(file, { force: true });
    if (was !== null) { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, was); }
    p.cli('lock');
    p.cli('lock');
    const during = fs.readFileSync(file, 'utf8');
    p.cli('lock', '--off');
    is(`--off leaves .git/info/exclude as it was (${was === null ? 'not there' : JSON.stringify(was)})`, during.includes('/.guards/lock.json') && (was === null ? !fs.existsSync(file) : fs.readFileSync(file, 'utf8') === was), fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : 'gone');
  }
}

if (!onWindows) {
  // A listed folder that is a link: Codex on Linux starts no command with a path through a link in its list.
  const p = place('linked-folder', { as: 'linux', bin: linuxSandbox });
  p.put('GUARDS.md', policy('**/.env', 'keys/', 'config/live/values.txt'));
  p.put('store/k.txt', 'K=1\n');
  p.put('data/values.txt', 'K=2\n');
  p.put('config/x.txt', '');
  fs.symlinkSync('store', path.join(p.dir, 'keys'));
  fs.symlinkSync('../data', path.join(p.dir, 'config/live'));
  p.cli('lock');
  const { lines, shut } = codexRules(p.read(CODEX).replaceAll(HERE, ''));
  is('Linux: Codex gets no path that leads through a link, and one for where it leads', !lines.some((x) => /^(?:keys|config\/live)/.test(x)) && ['store/k.txt', 'data/values.txt'].every(shut), p.read(CODEX));
}

if (!onWindows) {
  // A lock is put back when Codex does not start with the new one. What somebody wrote into the file meanwhile is not written over.
  const p = place('put-back');
  p.cli('lock', '--agent', 'codex');
  fs.writeFileSync(path.join(p.home, 'bin/codex'), '#!/bin/sh\necho "# theirs" >> .codex/config.toml\necho "no start" >&2\nexit 1\n', { mode: 0o755 });
  p.put('GUARDS.md', policy('**/.env', 'more.txt'));
  const r = p.cli('lock', '--agent', 'codex');
  is('what was written into Codex\'s file while the lock was tried stays there', r.exit === 1 && p.read(CODEX).includes('# theirs') && /changed while this ran/.test(r.out), `${r.out}\n${p.read(CODEX)}`);
}

if (!onWindows) {
  // On Linux the lock gives the agent's git a setting through the environment. The person can add more of those behind it.
  const p = place('git-values', { as: 'linux', bin: linuxSandbox });
  const pair = (i, key, value) => ({ [`GIT_CONFIG_KEY_${i}`]: key, [`GIT_CONFIG_VALUE_${i}`]: value });
  p.put(CLAUDE, JSON.stringify({ env: { GIT_CONFIG_COUNT: '1', ...pair(0, 'color.ui', 'never') } }));
  p.cli('lock', '--agent', 'claude');
  const now = p.json(CLAUDE);
  is('Linux: the setting for the git of the agent goes behind those of the person', now.env.GIT_CONFIG_COUNT === '2' && now.env.GIT_CONFIG_KEY_0 === 'color.ui' && now.env.GIT_CONFIG_KEY_1 === 'core.excludesFile', JSON.stringify(now.env));
  p.put(CLAUDE, JSON.stringify({ ...now, env: { ...now.env, GIT_CONFIG_COUNT: '3', ...pair(2, 'core.pager', 'cat') } }));
  p.cli('lock', '--off');
  is('Linux: --off takes it out from among them, and the others move up', JSON.stringify(p.json(CLAUDE).env) === JSON.stringify({ GIT_CONFIG_COUNT: '2', ...pair(0, 'color.ui', 'never'), ...pair(1, 'core.pager', 'cat') }), p.read(CLAUDE));
  // A person whose settings have every entry of the lock already gets the switches back all the same.
  const q = place('all-there');
  q.cli('lock', '--agent', 'claude');
  const lists = q.json(CLAUDE).sandbox;
  q.cli('lock', '--off');
  const own = `${JSON.stringify({ sandbox: { enabled: false, network: { allowLocalBinding: false }, filesystem: lists.filesystem } }, null, 2)}\n`;
  q.put(CLAUDE, own);
  q.cli('lock', '--agent', 'claude');
  is('where every entry was there before, the switches are on', q.json(CLAUDE).sandbox.enabled === true && q.json(CLAUDE).sandbox.network.allowLocalBinding === true);
  q.cli('lock', '--off');
  is('and --off gives them back', q.read(CLAUDE) === own, q.read(CLAUDE));
  // Codex's file is hidden from git where the lock is in it, and there alone.
  const only = place('claude-alone');
  only.cli('lock', '--agent', 'claude');
  const hidden = () => fs.readFileSync(path.join(only.dir, '.git/info/exclude'), 'utf8');
  is('with Claude Code alone locked git is told nothing of Codex\'s file', !hidden().includes(CODEX) && hidden().includes(CLAUDE), hidden());
  only.cli('lock', '--agent', 'codex');
  is('with Codex locked it is', hidden().includes(CODEX), hidden());
}

if (!onWindows) {
  // Rules are dear on a Mac, so there are as few as will do: many files of one kind in one folder are that kind there, those of a
  // listed path are that path, and any other file has its own.
  const p = place('few-paths');
  p.put('GUARDS.md', policy('**/*.pem', 'config/*.json', '**/settings/*.json'));
  for (let i = 0; i < 30; i += 1) for (const rel of [`keys/k${i}.pem`, `config/c${i}.json`]) p.put(rel, 'K=1\n');
  for (const rel of ['a/settings/x.json', 'a/settings/y.json', 'b/settings/x.json']) p.put(rel, 'K=1\n');
  p.cli('lock');
  const { lines, shut } = codexRules(p.read(CODEX));
  const all = ['keys/k7.pem', 'keys/k29.pem', 'config/c12.json', 'a/settings/x.json', 'a/settings/y.json', 'b/settings/x.json'];
  // A pattern holds the folder it begins in where that is, so what it shuts needs no path. "*/values.txt" does not hold the folder in between.
  is('Claude Code: a file that a line of the list shuts has no path beside it', !p.json(CLAUDE).sandbox.filesystem.denyRead.some((x) => /config\/c\d/.test(x)), p.json(CLAUDE).sandbox.filesystem.denyRead.join(' '));
  is('Codex on a Mac: few lines for 63 listed files, and all of them are shut', lines.length <= 9 && lines.includes('keys/*.pem') && all.every(shut), lines.join(' '));
  is('and so for Claude Code', p.json(CLAUDE).sandbox.filesystem.denyRead.length <= 20 && all.every(claudeRules(p.json(CLAUDE).sandbox).shut), p.json(CLAUDE).sandbox.filesystem.denyRead.join(' '));
  // "*/values.txt" shuts the file and does not hold the folder in between, so there the file has a path as well.
  p.put('GUARDS.md', policy('data/*/values.txt'));
  p.put('data/a/values.txt', 'K=1\n');
  p.cli('lock');
  is('a listed file in a folder that the list names with a star has a path too, which holds that folder', codexRules(p.read(CODEX)).lines.includes('data/a/values.txt') && p.json(CLAUDE).sandbox.filesystem.denyRead.includes('./data/a/values.txt'), `${p.read(CODEX)}\n${p.json(CLAUDE).sandbox.filesystem.denyRead.join(' ')}`);
  // A Codex that is too slow with the lock is worse than one without it: its settings go back.
  const q = place('too-slow', { bin: { codex: '#!/bin/sh\n/bin/sleep 40\n' } });
  const slow = q.cli('lock', '--agent', 'codex');
  is('Codex that takes too long to start a command is not locked, and it says why', slow.exit === 1 && /Codex is not locked: its sandbox does not start here \(a command took more than 20 seconds to start/.test(slow.out) && !(q.read(CODEX) || '').includes('guards-md:lock'), slow.out);
}

if (!onWindows) {
  // A folder in the home folder is on the list, and what lies in it are links: GNU stow keeps settings that way.
  const p = place('stow');
  const at = (rel) => path.join(p.home, rel);
  for (const d of ['.aws', 'dotfiles/aws', 'shared/a']) fs.mkdirSync(at(d), { recursive: true });
  fs.writeFileSync(at('dotfiles/aws/credentials'), 'K=1\n');
  fs.symlinkSync('../dotfiles/aws/credentials', at('.aws/credentials'));
  fs.symlinkSync('/nowhere', at('.aws/gone'));
  fs.writeFileSync(at('.aws/two'), 'K=2\n');
  fs.linkSync(at('.aws/two'), at('second'));
  p.put('GUARDS.md', policy('~/.aws/', '**/.env'));
  p.cli('sync');
  const r = p.cli('lock');
  is('what a link in a listed folder of the home folder leads to is shut for both agents', p.json(CLAUDE).sandbox.filesystem.denyRead.includes('~/dotfiles/aws/credentials') && p.read(CODEX).includes(`"~/dotfiles/aws/credentials" = "deny"${HERE}`) && r.out.includes('Shut as well: ~/dotfiles/aws/credentials (where ~/.aws/credentials leads)'), `${r.out}\n${p.read(CODEX)}`);
  is('and a second name of a file in there is named', r.out.includes('~/.aws/two has another name on this disk'), r.out);
  is('sync finds that in line', p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  // A folder behind a link can be anything, so the search in it has an end, and that is said.
  for (let i = 0; i < 8200; i += 1) fs.writeFileSync(at(`shared/a/f${i}`), '');
  fs.mkdirSync(at('shared/b'));
  fs.writeFileSync(at('shared/b/.env'), 'K=3\n');
  fs.symlinkSync(at('shared'), path.join(p.dir, 'shared'));
  is('a folder behind a link that was not looked through to its end is named', /shared, a link to ~\/shared, holds more than 8,192 names, and no more than those were looked at\. A listed file further in can open to a script/.test(p.cli('lock').out), p.cli('lock').out);
}

if (!onWindows) {
  // A permission profile that the person's own Codex settings choose for every project goes on counting under the lock.
  const own = (p, text) => { fs.mkdirSync(path.join(p.home, '.codex'), { recursive: true }); fs.writeFileSync(path.join(p.home, '.codex/config.toml'), text); };
  const mine = 'default_permissions = "mine"\n\n[permissions.mine]\nextends = ":workspace"\n\n[permissions.mine.filesystem]\n"~/private" = "deny"\n';
  const p = place('own-profile');
  own(p, mine);
  const r = p.cli('lock');
  is('Codex: the lock is made out of the profile that the person chose at home', p.read(CODEX).includes('extends = "mine"') && r.out.includes('made out of your own permission profile, "mine"'), `${r.out}\n${p.read(CODEX)}`);
  is('sync finds that in line, and follows when the person chooses none', p.cli('sync', '--check').exit === 0 && (own(p, 'model = "x"\n'), p.cli('sync', '--check').exit === 1) && p.cli('sync').exit === 0 && p.read(CODEX).includes('extends = ":workspace"'), p.read(CODEX));
  own(p, 'default_permissions = ":danger-full-access"\n');
  is('Codex: nothing can be built on full access at home, and the command says what counts here', p.cli('lock').out.includes('your own settings choose ":danger-full-access"') && p.read(CODEX).includes('extends = ":workspace"'), p.cli('lock').out);
  own(p, 'default_permissions = ":read-only"\n');
  is('Codex: read-only at home stays read-only', p.cli('lock').exit === 0 && p.read(CODEX).includes('extends = ":read-only"'), p.read(CODEX));
  own(p, '[other]\ndefault_permissions = "mine"\n');
  is('Codex: a line of that name in a table is another setting', p.cli('lock').exit === 0 && p.read(CODEX).includes('extends = ":workspace"'), p.read(CODEX));
  own(p, mine.replaceAll('mine', 'guards'));
  is('Codex: a profile of the lock\'s own name is not written over', p.cli('lock').exit === 1 && /has a permission profile called "guards"/.test(p.cli('lock').out), p.cli('lock').out);
  // In git the file reaches people who have no such profile, and Codex does not start on one it cannot find.
  const q = place('own-profile-in-git');
  own(q, mine);
  q.put(CODEX, 'model = "x"\n');
  spawnSync('git', ['add', CODEX], { cwd: q.dir });
  const shared = q.cli('lock');
  is('Codex: with the file in git nothing is written for it, and it says why', shared.exit === 1 && q.read(CODEX) === 'model = "x"\n' && /Codex is not locked: your own permission profile "mine"/.test(shared.out), shared.out);
  spawnSync('git', ['rm', '-q', '--cached', CODEX], { cwd: q.dir });
  is('a person\'s own settings in Codex\'s file: it says that git passes the file by for now', q.cli('lock').out.includes('git passes .codex/config.toml by while the lock is on (.git/info/exclude)'), q.cli('lock').out);
}

{
  // TOML takes no key twice. A listed place that is a package cache as well is shut, with --free too, and a cache inside a listed
  // place is not opened. And where the list has nothing to try inside the project, Codex's sandbox is started all the same.
  const p = place('one-rule', { bin: onWindows ? { 'codex.cmd': '@echo off\r\necho duplicate key>&2\r\nexit /b 1\r\n' } : { codex: '#!/bin/sh\necho "duplicate key" >&2\nexit 1\n' } });
  for (const cache of ['.cache', '.npm/_cacache', '.npm/_npx', 'go/pkg']) fs.mkdirSync(path.join(p.home, cache), { recursive: true });
  p.put('GUARDS.md', policy('~/.cache/', '~/.npm/', '~/.npm/_npx/'));
  const broken = p.cli('lock', '--agent', 'codex', '--free');
  is('a sandbox that does not start is found also where no listed file is in the project', broken.exit === 1 && /Codex is not locked: its sandbox does not start here \(duplicate key\)/.test(broken.out) && p.read(CODEX) === null, broken.out);
  for (const tool of fs.readdirSync(path.join(p.home, 'bin'))) fs.rmSync(path.join(p.home, 'bin', tool));
  const r = p.cli('lock', '--agent', 'codex', '--free');
  const keys = [...(p.read(CODEX) || '').matchAll(/^("~[^"]*") = "(\w+)"/gm)].map(([, key, rule]) => `${key} ${rule}`);
  is('one rule for each path, the stricter one, and no cache opened inside a listed place', r.exit === 0 && keys.sort().join(', ') === '"~/.cache" deny, "~/.npm" deny, "~/.npm/_npx" deny, "~/go/pkg" write', keys.join(', '));
}

if (!onWindows) {
  // A settings file that is no longer the one the lock was written into. A value in it that equals one of the lock's is the person's.
  const p = place('replaced');
  p.cli('lock', '--agent', 'claude');
  const mine = '{"sandbox":{"enabled":true}}';
  p.put(CLAUDE, mine);
  is('--off leaves a settings file that somebody put in the place of the locked one', p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === mine && p.read(NOTE) === null, p.read(CLAUDE));
  p.cli('lock', '--agent', 'claude');
  p.put(CLAUDE, mine);
  p.cli('lock', '--agent', 'claude');
  is('and a lock over it gives it back as it was', p.json(CLAUDE).sandbox.failIfUnavailable === true && p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === mine, p.read(CLAUDE));
}

if (!onWindows) {
  // An agent saves a permission into the same file while the command works out what to write. This git does it, at the moment the
  // command asks whether Codex's file is in git, which is after it has read Claude Code's.
  const p = place('meanwhile');
  const saved = '{"permissions":{"allow":["Bash(ls)"]}}';
  fs.writeFileSync(path.join(p.home, 'bin/git'), `#!/bin/sh\ncase "$*" in *--error-unmatch*config.toml*) [ -e "$HOME/once" ] || { : > "$HOME/once"; printf '%s' '${saved}' > .claude/settings.local.json; };; esac\nexec "${git}" "$@"\n`, { mode: 0o755 });
  const r = p.cli('lock');
  is('what an agent wrote into its settings while the command ran is not written over', r.exit === 1 && /\.claude\/settings\.local\.json changed while this ran, and what was written there meanwhile is left as it is\. Run this again\./.test(r.out) && p.read(CLAUDE) === saved, `${r.out}\n${p.read(CLAUDE)}`);
  is('the next run puts the lock in, and --off gives that file back', p.cli('lock').exit === 0 && p.json(CLAUDE).permissions.allow[0] === 'Bash(ls)' && p.json(CLAUDE).sandbox.enabled === true && p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === saved, p.read(CLAUDE));
}

if (!onWindows && process.getuid() !== 0) {
  // A run that is stopped half way, after the note and before Claude Code's file: here the folder cannot be written. What the lock
  // before put into the file has to be in the note still, or nothing could take it out again.
  const p = place('half-way');
  const claude = '{"model":"opus"}\n';
  p.put(CLAUDE, claude);
  p.cli('lock', '--agent', 'claude', '--except', 'npm run dev');
  fs.chmodSync(path.join(p.dir, '.claude'), 0o555);
  const r = p.cli('lock', '--agent', 'claude', '--no-except');
  fs.chmodSync(path.join(p.dir, '.claude'), 0o755);
  is('a second run that cannot write Claude Code\'s file does not end with 0', r.exit !== 0 && p.read(CLAUDE).includes('npm run dev'), r.out);
  is('and --off still takes out what the first run put there, byte for byte', p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === claude, p.read(CLAUDE));
}

if (!onWindows) {
  // Codex's file in git, and so for colleagues on Linux as well: it has the patterns, which cost something on a Mac, and the
  // command says what. Out of git again, the Mac's own form is back.
  const p = place('kept-in-git');
  p.put(CODEX, 'model = "x"\n');
  spawnSync('git', ['add', CODEX], { cwd: p.dir });
  spawnSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@example.test', 'commit', '-qm', 'start'], { cwd: p.dir });
  p.put('sub/.env', 'K=1\n');
  const r = p.cli('lock');
  is('Codex\'s file is in git: written for every system, and what that stops on a Mac is said', p.read(CODEX).includes(`"${anyCase('**/.env')}" = "deny"`) && !p.read(CODEX).includes('"/**/') && /Codex: \.codex\/config\.toml is in git, so the lock in it is written the way Linux needs it\. On a Mac Codex then keeps every folder of the project where it is, .*git rm --cached \.codex\/config\.toml/.test(r.out) && !/Codex on a Mac: a listed file/.test(r.out), `${r.out}\n${p.read(CODEX)}`);
  const seen = spawnSync('git', ['status', '--porcelain', '-uall'], { cwd: p.dir, encoding: 'utf8' }).stdout;
  is('and git goes on seeing its changes', seen.includes(CODEX) && !fs.readFileSync(path.join(p.dir, '.git/info/exclude'), 'utf8').includes(CODEX), seen);
  spawnSync('git', ['rm', '-q', '--cached', CODEX], { cwd: p.dir });
  is('doctor sees that the form no longer fits, and sync writes the other', /Lock: +on for .*behind GUARDS\.md/.test(p.cli('doctor').out) && p.cli('sync').exit === 0 && p.read(CODEX).includes('"/**[/]{') && codexRules(p.read(CODEX)).shut('sub/.env'), `${p.cli('doctor').out}\n${p.read(CODEX)}`);
  is('--off gives the file back', p.cli('lock', '--off').exit === 0 && p.read(CODEX) === 'model = "x"\n', p.read(CODEX));
}

if (!onWindows) {
  // A file or a folder that is listed by its whole path and is not there. For a plain path that is missing Codex on Linux shows
  // an empty file in its place while a command runs, and "git add -A" meets it; for one in a folder that is missing too, an empty
  // folder that no build can write to. So the lines are patterns until it is there. A folder that is there is shut whole.
  const p = place('not-there', { as: 'linux', bin: linuxSandbox });
  p.put('GUARDS.md', policy('.env', '/config/keys.json', '/store/', '/123', 'secrets'));
  p.cli('sync');
  const r = p.cli('lock', '--agent', 'codex');
  const first = codexRules(p.read(CODEX));
  is('Linux: a listed path that is not there gets no plain line, and is shut once it is there', r.exit === 0 && first.lines.filter((x) => !x.startsWith('~')).every((x) => /[*?[]/.test(x)) && ['config/keys.json', 'store/a', '123'].every(first.shut), p.read(CODEX));
  p.put('store/deep/a', 'K=1\n');
  is('Linux: the folder comes: behind, and sync shuts it whole', p.cli('sync', '--check').exit === 1 && /Lock: +on for Codex, and behind GUARDS\.md/.test(p.cli('doctor').out) && p.cli('sync').exit === 0 && p.read(CODEX).includes('"store" = "deny"') && codexRules(p.read(CODEX)).shut('store/deep/a') && p.cli('sync', '--check').exit === 0, `${p.cli('doctor').out}\n${p.read(CODEX)}`);
  const before = p.read(CODEX);
  p.cli('lock', '--agent', 'codex');
  is('Linux: a run of lock with the folder there writes the same lines', p.read(CODEX) === before, p.read(CODEX));
  fs.rmSync(path.join(p.dir, 'store'), { recursive: true });
  is('Linux: the folder goes, and the file is in line as it stands', p.cli('sync', '--check').exit === 0 && p.read(CODEX) === before, p.cli('sync', '--check').out);
  p.put('secrets/a.txt', 'K=1\n');
  is('Linux: a folder that is listed without its slash comes: behind, and sync puts it in', p.cli('sync', '--check').exit === 1 && p.cli('sync').exit === 0 && codexRules(p.read(CODEX)).shut('secrets/a.txt') && p.cli('sync', '--check').exit === 0, p.read(CODEX));
  fs.rmSync(path.join(p.dir, 'secrets'), { recursive: true });
  is('Linux: and where it is not there the line stays', p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
}

if (!onWindows) {
  // A listed folder with very many files. As a pattern each file in it counts, and above 8,192 of them Codex's sandbox on
  // Linux does not start. By its whole path the folder is one line.
  const p = place('many', { as: 'linux', bin: { ...linuxSandbox, codex: '#!/bin/sh\necho "unreadable glob expansion matched more than 8192 paths" >&2\nexit 1\n' } });
  p.put('GUARDS.md', policy('.env', 'store/'));
  fs.mkdirSync(path.join(p.dir, 'data/store'), { recursive: true });
  for (let i = 0; i < 8200; i += 1) fs.writeFileSync(path.join(p.dir, 'data/store', `${i}.txt`), '');
  const r = p.cli('lock', '--agent', 'codex');
  is('more files than Codex takes on Linux: not locked, with the line that makes one of them', r.exit === 1 && p.read(CODEX) === null && r.out.includes('does not start when the listed folders hold more than 8192 files. Write "/data/store/" in GUARDS.md in place of "store/", and the folder counts as one'), r.out);
  p.put('GUARDS.md', policy('.env', '/data/store/'));
  p.cli('sync');
  fs.writeFileSync(path.join(p.home, 'bin/codex'), '#!/bin/sh\necho guards-md-plain\nexit 1\n', { mode: 0o755 });
  const s = p.cli('lock', '--agent', 'codex');
  is('listed that way it is one line', s.exit === 0 && codexRules(p.read(CODEX)).lines.includes('data/store') && !/8192/.test(s.out), `${s.out}\n${p.read(CODEX)}`);
  const line = p.read(CODEX);
  fs.rmSync(path.join(p.dir, 'data/store'), { recursive: true });
  fs.rmSync(path.join(p.dir, NOTE));
  // The file is about this disk. In git it is for everybody, and then a machine without the folder is in line with it as it stands.
  spawnSync('git', ['add', '-f', CODEX], { cwd: p.dir });
  p.cli('sync');
  const everybodys = p.read(CODEX);
  is('and without that folder and the note sync has a line to change, and then nothing more', line !== null && p.cli('sync', '--check').exit === 0 && p.cli('sync').exit === 0 && p.read(CODEX) === everybodys, p.cli('sync', '--check').out);
}

if (!onWindows) {
  // A settings file that is no valid JSON, and in which no lock was ever put: --off and uninstall have nothing to do there, and
  // do not stop at it.
  const p = place('broken-settings');
  p.put(CLAUDE, '{ "model": "opus", }');
  const locked = p.cli('lock', '--agent', 'codex');
  const off = p.cli('lock', '--off');
  is('--off passes by a settings file with a slip in it that never had the lock', locked.exit === 0 && off.exit === 0 && p.read(CLAUDE) === '{ "model": "opus", }' && p.read(CODEX) === null, off.out);
}

if (!onWindows) {
  // What a person's settings held before and lets a command past the lock. Claude Code joins "excludedCommands" from its three
  // files, and an "allowRead" entry that names a listed file opens it again. Each is named with its file, and nothing is guessed.
  const p = place('openings');
  const local = '{ "sandbox": { "excludedCommands": ["node *"], "filesystem": { "allowRead": ["./.env", "./docs"] } } }\n';
  p.put(CLAUDE, local);
  const shared = p.json('.claude/settings.json');
  p.put('.claude/settings.json', JSON.stringify({ ...shared, sandbox: { excludedCommands: ['sh *', 'bash *'] } }, null, 2));
  fs.mkdirSync(path.join(p.home, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.claude/settings.json'), '{ "sandbox": { "excludedCommands": ["python3 *"], "allowAppleEvents": true } }');
  const r = p.cli('lock', '--agent', 'claude');
  is('commands that the settings take out of the sandbox are named, each with its file', ['~/.claude/settings.json takes "python3 *" out of Claude Code\'s sandbox', '.claude/settings.json takes "sh *" and "bash *" out', '.claude/settings.local.json takes "node *" out'].every((x) => r.out.includes(x)) && /so they run outside the lock, with everything they start\. Take them out there if that is not meant\./.test(r.out), r.out);
  is('an entry that opens a listed file again is named, and the lock does not end with 0', r.exit === 1 && r.out.includes('.claude/settings.local.json opens "./.env" to commands again ("sandbox.filesystem.allowRead")') && /Claude Code: NOT LOCKED for what its own settings open again/.test(r.out) && !r.out.includes('"./docs"'), r.out);
  is('a switch in the person\'s own settings that lets a program out is named', r.out.includes('~/.claude/settings.json sets "sandbox.allowAppleEvents"'), r.out);
  is('and the first line points there', /^Locked for Claude Code: .*, apart from what is named under "Still open" below\.$/m.test(r.out), r.out);
  const told = JSON.parse(p.cli('lock', '--agent', 'claude', '--json').out);
  is('--json says the same', told.ok === false && told.openings.length === 5 && told.openings.some((o) => o.key === 'sandbox.filesystem.allowRead' && o.entries.join() === './.env') && told.openings.some((o) => o.file === '.claude/settings.json' && o.entries.join() === 'sh *,bash *'), JSON.stringify(told.openings));
  is('doctor says that the settings let commands past the lock, and where to read which', /Lock: +on for Claude Code\. Claude Code's settings let commands past it in 5 places: npx guards-md lock names them/.test(p.cli('doctor').out), p.cli('doctor').out);
  const mine = p.json(CLAUDE);
  mine.sandbox.filesystem.allowRead = mine.sandbox.filesystem.allowRead.filter((x) => x !== './.env');
  p.put(CLAUDE, JSON.stringify(mine));
  const after = p.cli('lock', '--agent', 'claude');
  is('once that entry is out the lock ends with 0, and still names the commands that run outside it', after.exit === 0 && !/opens "/.test(after.out) && after.out.includes('takes "node *" out'), after.out);
  // A command that the settings let through already is not offered as an exception.
  p.put('compose.yaml', 'services: {}\n');
  p.put(CLAUDE, JSON.stringify({ sandbox: { excludedCommands: ['docker *'] } }));
  is('what the settings let through already is not offered again', !p.cli('lock', '--agent', 'claude').out.includes('Docker is reached'), p.cli('lock', '--agent', 'claude').out);
  p.cli('lock', '--off');
  p.put(CLAUDE, local);
  p.cli('lock', '--agent', 'claude');
  is('and --off gives the person\'s file back with all of it, byte for byte', p.cli('lock', '--off').exit === 0 && p.read(CLAUDE) === local, p.read(CLAUDE));
}

if (!onWindows) {
  // Which "allowRead" entries open a listed file again, whichever settings file they stand in: one that names a place inside a
  // listed folder, a listed place in the home folder, or a listed file by its whole path. A folder around a listed file does
  // not, since a deny stays shut inside a broader "allowRead", and a template is meant to open.
  const p = place('openings-read');
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "vault/"\n  - "~/.aws/"\n'));
  p.put('.claude/settings.json', JSON.stringify({ ...p.json('.claude/settings.json'), sandbox: { filesystem: { allowRead: ['./vault/public', './sub', '.', './.env.example', '~/.aws/config'] } } }, null, 2));
  fs.mkdirSync(path.join(p.home, '.claude'), { recursive: true });
  fs.writeFileSync(path.join(p.home, '.claude/settings.json'), JSON.stringify({ sandbox: { filesystem: { allowRead: [path.join(p.dir, 'sub/.env'), './notes', '~/.aws'] } } }));
  const r = p.cli('lock', '--agent', 'claude', '--json');
  const named = (() => {
    try {
      return JSON.parse(r.out).openings.filter((o) => o.key === 'sandbox.filesystem.allowRead').map((o) => `${o.file}: ${o.entries.join(' ')}`).join('; ');
    } catch {
      return '';
    }
  })();
  is('an entry that opens a place in a listed folder, or a listed place at home, is named with its file, and no other entry is', r.exit === 1 && named === `~/.claude/settings.json: ${path.join(p.dir, 'sub/.env')} ~/.aws; .claude/settings.json: ./vault/public ~/.aws/config`, `${named}\n${r.out}`);
  const said = p.cli('lock', '--agent', 'claude');
  p.put('certs/server.key', 'K=1\n');
  p.put('.claude/settings.json', JSON.stringify({ ...p.json('.claude/settings.json'), sandbox: { filesystem: { allowRead: ['./certs/*', './docs/**', '**/*.example'] } } }, null, 2));
  const starred = p.cli('lock', '--agent', 'claude');
  is('an entry with a star that opens a listed file is named too, and one that opens none is not', starred.exit === 1 && starred.out.includes('.claude/settings.json opens "./certs/*" to commands again') && !/"\.\/docs\/\*\*"|"\*\*\/\*\.example"/.test(starred.out), starred.out);
  is('and the command does not end with 0 while one of them is there', said.exit === 1 && said.out.includes('.claude/settings.json opens "./vault/public" and "~/.aws/config" to commands again') && /Claude Code: NOT LOCKED for what its own settings open again/.test(said.out) && !/"\.\/sub"|"\."|"\.\/notes"|"\.\/\.env\.example"/.test(said.out), said.out);
}

{
  // The lock is written at the top of a repository only. In a folder below, where the check was installed with --subfolder,
  // it says so in its own words, and neither it nor doctor names an option or a step that does not work there.
  const p = place('below', { hooks: false });
  const api = path.join(p.dir, 'packages/api');
  fs.mkdirSync(api, { recursive: true });
  const check = p.cli('init', '--hooks', '--subfolder', '--dir', api);
  const r = p.cli('lock', '--dir', api);
  is('in a folder below the top the lock is refused in its own words, without naming --subfolder', check.exit === 0 && r.exit === 1 && /is a folder inside the repository at .*The lock is written at the top of a repository only.*Nothing was written\. Run this at the top: npx guards-md lock /.test(r.out) && !/--subfolder/.test(r.out) && !fs.existsSync(path.join(api, CODEX)) && !fs.existsSync(path.join(api, NOTE)), `${check.out}\n${r.out}`);
  const d = p.cli('doctor', '--dir', api);
  is('doctor there says where the lock goes, and what comes first', /Lock: +off\. .*The lock is written at the top of a repository only, and this folder lies below it\. To close that, run npx guards-md init --hooks and then npx guards-md lock in /.test(d.out) && !/To close that: npx guards-md lock$/m.test(d.out), d.out);
  p.cli('init', '--hooks');
  p.cli('lock', '--agent', 'codex');
  const on = p.cli('doctor', '--dir', api);
  is('and with a lock at the top it says that one is there', /Lock: +off in this folder\. There is a lock at the top of this repository, .*, and it counts for an agent that is started there/.test(on.out), on.out);
}

{
  // Codex has no exception for one command. So with Codex alone no --except is offered, the word is refused with the reason,
  // and it does not go into the note, from where the next run for both agents would hand it to Claude Code unasked.
  const p = place('codex-alone');
  p.put('.env', 'K=1\n');
  p.put('package.json', JSON.stringify({ scripts: { dev: 'next dev' } }));
  const r = p.cli('lock', '--agent', 'codex');
  is('with Codex alone no --except is offered, and the script is named as what stops', r.exit === 0 && !/--except/.test(r.out) && /This stops working when Codex starts it\. It has no exception for one command, so start it yourself:\n +- "dev" in package\.json loads \.env\./.test(r.out), r.out);
  is('with Codex alone it says what a start in a folder below the top means for Codex, and nothing of Claude Code', r.out.includes('Start the agent at the top of this project. From a folder below it Codex counts the paths of the lock from that folder.') && !r.out.includes('Claude Code reads neither'), r.out);
  const before = [CODEX, NOTE].map(p.read).join();
  const x = p.cli('lock', '--agent', 'codex', '--except', 'npm run dev');
  is('--except for Codex alone is refused with the reason, and nothing is written', x.exit === 1 && /--except is for Claude Code alone: Codex has no way to let one command out of its sandbox\. Nothing was written\./.test(x.out) && [CODEX, NOTE].map(p.read).join() === before, x.out);
  const n = p.cli('lock', '--agent', 'codex', '--no-except');
  is('and so is --no-except', n.exit === 1 && /--no-except is for Claude Code alone/.test(n.out) && [CODEX, NOTE].map(p.read).join() === before, n.out);
  is('the script is still named at the next run', p.cli('lock', '--agent', 'codex').out.includes('"dev" in package.json loads .env.'));
  if (!onWindows) {
    const both = p.cli('lock');
    is('and a later run for both agents gives Claude Code no exception that nobody asked for', both.exit === 0 && !('excludedCommands' in p.json(CLAUDE).sandbox) && p.json(NOTE).except.length === 0, p.read(CLAUDE));
    // The other way round: Claude Code has an exception, and a run for Codex alone leaves it where it is.
    p.cli('lock', '--except', 'npm run dev');
    p.cli('lock', '--agent', 'codex');
    is('a run for Codex alone leaves Claude Code\'s exception as it is', p.json(NOTE).except.join() === 'npm run dev' && p.json(CLAUDE).sandbox.excludedCommands.join() === 'npm run dev' && p.cli('sync', '--check').exit === 0, p.read(NOTE));
  }
}

{
  // --free opens the package caches for Codex, and a line is written only for a folder that is there. Codex's file can be
  // shared, so on a machine with other folders it is in line as it stands: sync --check and doctor do not go by those lines.
  const p = place('caches');
  const cache = (rel) => path.join(p.home, rel);
  const r = p.cli('lock', '--agent', 'codex', '--free');
  is('--free on a machine without package caches writes no line for one, and says so', r.exit === 0 && !/^"~\/.*= "write"/m.test(p.read(CODEX)) && /Codex: --free opened commits, the network and no package cache, since none is here yet\. Once one is there, run this again\./.test(r.out), `${r.out}\n${p.read(CODEX)}`);
  const shared = p.read(CODEX);
  fs.mkdirSync(cache('.npm/_cacache'), { recursive: true });
  fs.mkdirSync(cache('go/pkg'), { recursive: true });
  is('on a machine with other cache folders the shared file is in line as it stands', p.cli('sync', '--check').exit === 0 && !/behind/.test(p.cli('doctor').out) && p.cli('sync').exit === 0 && p.read(CODEX) === shared, `${p.cli('sync', '--check').out}\n${p.cli('doctor').out}`);
  const here = p.cli('lock', '--agent', 'codex');
  is('lock writes the caches of the machine it is run on, and names them', ['"~/.npm/_cacache" = "write"', '"~/go/pkg" = "write"'].every((x) => p.read(CODEX).includes(x)) && /Codex: --free opened commits, the network and the package caches that are here now \(~\/\.npm\/_cacache, ~\/go\/pkg\)\./.test(here.out), `${here.out}\n${p.read(CODEX)}`);
  fs.rmSync(cache('go'), { recursive: true });
  fs.rmSync(cache('.npm'), { recursive: true });
  is('and where those folders are missing again the file is still in line', p.cli('sync', '--check').exit === 0 && !/behind/.test(p.cli('doctor').out), p.cli('sync', '--check').out);
  // The comparison still sees every other line.
  p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\r?\n/, 'deny_paths:\n  - "**/*.sqlite"\n'));
  p.put('data/app.sqlite', 'K=1\n');
  is('a change of the policy is still seen, and sync follows it', p.cli('sync', '--check').exit === 1 && p.cli('sync').exit === 0 && codexRules(p.read(CODEX)).shut('data/app.sqlite') && p.cli('sync', '--check').exit === 0, p.cli('sync', '--check').out);
  // A first install: the tool this project uses has no cache folder yet, and no command under the lock can make one. Cargo
  // keeps its downloads in the same place on all three systems.
  p.put('Cargo.toml', '[package]\nname = "app"\n');
  const first = p.cli('lock', '--agent', 'codex');
  is('a cache that the project\'s tool has not made yet is named, with what to do', first.out.includes('~/.cargo/registry, where Cargo keeps what it downloads, is not there yet') && first.out.includes(onWindows ? 'Make that folder, then run this again.' : 'Make it, then run this again:  mkdir -p ~/.cargo/registry'), first.out);
  fs.mkdirSync(cache('.cargo/registry'), { recursive: true });
  is('once it is there nothing is said of it', !/is not there yet/.test(p.cli('lock', '--agent', 'codex').out) && p.read(CODEX).includes('"~/.cargo/registry" = "write"'));
  is('without --free nothing is said of caches for Codex', !/is not there yet|package caches that are here now/.test((() => { fs.rmSync(cache('.cargo'), { recursive: true }); return p.cli('lock', '--agent', 'codex', '--no-free').out; })()));
  if (!onWindows) {
    // On macOS an entry of Claude Code's counts for a folder that is not there, and a command can then make that folder, but
    // only inside one that is there. On a new machine ~/.cargo is missing as well, and a first install stops at it.
    const cold = p.cli('lock', '--agent', 'claude');
    is('macOS: a cache is named for Claude Code when the folder it lies in is missing too, with the line that makes it', cold.out.includes('~/.cargo/registry, where Cargo keeps what it downloads, is not there yet, and no command can make the folder it lies in, so an install cannot write to it. Make it:  mkdir -p ~/.cargo/registry'), cold.out);
    fs.mkdirSync(cache('.cargo'));
    is('macOS: once the folder around it is there a command can make the cache itself, so nothing is said', !/is not there yet/.test(p.cli('lock', '--agent', 'claude').out), p.cli('lock', '--agent', 'claude').out);
  }
}

{
  // What else stops in Claude Code's sandbox and no script shows: a program that loads .env itself, a Makefile that reads
  // it, Docker without a compose file. Only what is in the project is named.
  const p = place('says-more');
  p.put('.env', 'K=1\n');
  p.put('package.json', JSON.stringify({ scripts: { start: 'node server.js', lint: 'eslint .' }, dependencies: { dotenv: '^16' } }));
  p.put('Dockerfile', 'FROM node:22\n');
  p.put('Makefile', 'include .env\nup:\n\tnode server.js\n');
  // A machine where npm has run once. Without ~/.npm the missing cache would be named as well, which is said of the machine.
  fs.mkdirSync(path.join(p.home, '.npm'));
  if (!onWindows) {
    const r = p.cli('lock', '--agent', 'claude');
    is('a program that loads .env itself is named by the package that does it', r.out.includes('package.json has dotenv in it, which loads .env from inside a program:  npx guards-md lock --except "<the command that needs it>"') && !/"start" in package\.json/.test(r.out), r.out);
    // A listed file of any other name, named by the option that loads it, also where the project has no .env.
    p.put('vars/test.vars', 'K=1\n');
    p.put('GUARDS.md', p.read('GUARDS.md').replace(/deny_paths:\n/, 'deny_paths:\n  - "vars/test.vars"\n'));
    p.put('package.json', JSON.stringify({ scripts: { check: 'node --env-file=vars/test.vars --test', other: 'dotenv -e ./vars/test.vars -- node a.js', open: 'node --env-file=vars/open.vars a.js' } }));
    fs.renameSync(path.join(p.dir, '.env'), path.join(p.home, 'env-aside'));
    const named = p.cli('lock', '--agent', 'claude');
    is('a script that loads a listed file of another name is named with that file', named.out.includes('"check" in package.json loads vars/test.vars:  npx guards-md lock --except "npm run check"') && /"other" in package\.json loads \S*vars\/test\.vars/.test(named.out) && !/"open" in package/.test(named.out), named.out);
    fs.renameSync(path.join(p.home, 'env-aside'), path.join(p.dir, '.env'));
    is('a Makefile that reads .env is named', r.out.includes('Makefile reads .env:  npx guards-md lock --except "make <target>"'), r.out);
    is('Docker without a compose file is named', r.out.includes('Dockerfile: Docker is reached over a socket outside the project. Start it yourself'), r.out);
    p.put('package.json', '{"scripts":{"lint":"eslint ."}}');
    fs.rmSync(path.join(p.dir, 'Dockerfile'));
    fs.rmSync(path.join(p.dir, 'Makefile'));
    is('and none of it where the project has none of it', !/dotenv|Makefile|Dockerfile|loads \.env/.test(p.cli('lock', '--agent', 'claude').out), p.cli('lock', '--agent', 'claude').out);
    fs.rmSync(path.join(p.dir, 'package.json'));
    is('nor a list of what stops where nothing does', !/This stops working/.test(p.cli('lock', '--agent', 'claude').out), p.cli('lock', '--agent', 'claude').out);
  } else {
    const r = p.cli('lock', '--agent', 'codex');
    is('for Codex the same things are named without an exception', r.out.includes('package.json has dotenv in it, which loads .env from inside a program.') && r.out.includes('Makefile reads .env.') && !/--except|Dockerfile|npx with/.test(r.out), r.out);
  }
}

if (onWindows) {
  // On Windows codex is a .cmd file, and the trial goes through a shell. A path with a space in it has to arrive in one piece:
  // this stand-in prints its sixth word as a file, the way `cmd.exe /c type` would behind the real one.
  const c = place('codex space', { bin: { 'codex.cmd': '@echo off\r\ntype %6\r\nexit /b 1\r\n' } });
  const t = c.cli('lock', '--agent', 'codex');
  is('Windows: with a space in the path of the project the trial still reads its file, and the lock stays in', t.exit === 0 && /tried just now, and none of the listed files opened/.test(t.out) && c.read(CODEX) !== null, t.out);
  // The trial's other two answers, which the cases for Linux and macOS make with a shell script: a sandbox that lets the
  // listed file through, and one that does not start.
  const open = place('codex-open-win', { bin: { 'codex.cmd': '@echo off\r\necho guards-md-plain\r\necho guards-md-closed\r\n' } });
  const o = open.cli('lock', '--agent', 'codex');
  is('Windows: Codex opens the file: NOT LOCKED, and what to do', o.exit === 1 && /NOT LOCKED/.test(o.out) && /trust/.test(o.out), o.out);
  const broken = place('codex-broken-win', { bin: { 'codex.cmd': '@echo off\r\necho no sandbox here>&2\r\nexit /b 1\r\n' } });
  const b = broken.cli('lock', '--agent', 'codex');
  is('Windows: Codex cannot start its sandbox: said so, and its settings are taken back', b.exit === 1 && /Codex is not locked: its sandbox does not start here \(no sandbox here\)/.test(b.out) && broken.read(CODEX) === null && broken.read(NOTE) === null, b.out);
  for (const q of [c, open, broken]) is('Windows: nothing of the trial is left', !fs.readdirSync(path.join(q.dir, '.guards')).some((f) => f.startsWith('try-')));
}

if (!onWindows) {
  // A second run, and a sync behind it, with all of it in play at once: settings of the person's own in files that end
  // without a line end, an exception, --free with caches, and a GUARDS.md in a folder below. Nothing may change then, on
  // either system, and --off gives both files back as they were.
  for (const as of ['darwin', 'linux']) {
    const p = place(`again-${as}`, { as, bin: as === 'linux' ? linuxSandbox : {} });
    const claude = '{\r\n\t"model": "opus",\r\n\t"sandbox": { "excludedCommands": ["docker *"] }\r\n}';
    const codex = '# mine\r\nmodel = "gpt-6"';
    p.put(CLAUDE, claude);
    p.put(CODEX, codex);
    p.put('packages/api/GUARDS.md', below('dump.sql', '/config/keys.json'));
    for (const cache of ['.npm/_cacache', 'go/pkg']) fs.mkdirSync(path.join(p.home, cache), { recursive: true });
    const all = () => [CLAUDE, CODEX, NOTE, '.guards/lock.ignore'].map(p.read).join('\n');
    const first = p.cli('lock', '--free', '--except', 'npm run dev');
    const written = all();
    const again = p.cli('lock');
    const where = as === 'linux' ? 'Linux' : 'macOS';
    is(`as on ${where}: the first run puts all of it in`, first.exit === 0 && p.json(CLAUDE).sandbox.excludedCommands.join() === 'docker *,npm run dev' && p.json(CLAUDE).sandbox.filesystem.denyRead.some((x) => x.startsWith('./packages/api/')) && p.read(CODEX).includes('"~/go/pkg" = "write"') && (p.read('.guards/lock.ignore') !== null) === (as === 'linux'), `${first.out}\n${p.read(CLAUDE)}`);
    is(`as on ${where}: a second run writes nothing`, again.exit === 0 && /nothing was written/.test(again.out) && all() === written, again.out);
    is(`as on ${where}: and a sync behind it finds everything in line and writes nothing`, p.cli('sync', '--check').exit === 0 && p.cli('sync').exit === 0 && all() === written, p.cli('sync', '--check').out);
    const off = p.cli('lock', '--off');
    is(`as on ${where}: --off gives both files back byte for byte, without the line end they never had`, off.exit === 0 && p.read(CLAUDE) === claude && p.read(CODEX) === codex && p.read(NOTE) === null && p.read('.guards/lock.ignore') === null, `${off.out}\n${JSON.stringify([p.read(CLAUDE), p.read(CODEX)])}`);
  }
}

{
  // Codex's file can be shared, and --free writes into it the caches of the machine it ran on. In a second home folder, where
  // those caches are not and no note is, the file is in line as it stands, and the lock comes out of it.
  const a = place('home-a');
  for (const cache of ['.npm/_cacache', '.cargo/registry']) fs.mkdirSync(path.join(a.home, cache), { recursive: true });
  a.cli('lock', '--agent', 'codex', '--free');
  const shared = a.read(CODEX) || '';
  const b = place('home-b');
  b.put(CODEX, shared);
  is('a file that --free wrote on one machine is in line in a second home folder, where its caches are not', shared.includes('"~/.cargo/registry" = "write"') && b.cli('sync', '--check').exit === 0 && /Lock: +on for Codex/.test(b.cli('doctor').out) && !/Lock: .*(?:behind|NOT)/.test(b.cli('doctor').out) && b.cli('sync').exit === 0 && b.read(CODEX) === shared, `${b.cli('sync', '--check').out}\n${b.cli('doctor').out}`);
  is('and --off there takes the lock out of it', b.cli('lock', '--off').exit === 0 && b.read(CODEX) === null, b.read(CODEX));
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

#!/usr/bin/env node
// Run the installed check in one process. After changing the CLI, run guards-md sync first.
import './own-git.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compileFunction } from 'node:vm';

const win = path.win32;
const source = fs.readFileSync(new URL('../.guards/deny-paths-hook.mjs', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
// Keep the library and the runtime together. Supply our own process instead of starting Node for each call.
const start = source.indexOf('/**', source.indexOf('import fs '));
const end = source.lastIndexOf('\ntry {\n  runHookRuntime(');
if (start < 0 || end < start) throw new Error('Cannot find the installed runtime');
interface MockWindowsHost {
  platform: string;
  argv: string[];
  env: Record<string, string | undefined>;
  cwd?: () => string;
  stdout?: { write: (text: string) => void };
  stderr?: { write: (text: string) => void };
  exit?: (code: number) => never;
}

const host: MockWindowsHost = { platform: 'win32', argv: ['node', 'hook'], env: { SHELL: '/bin/bash' } };
const run = compileFunction(source.slice(start, end) + '\nreturn runHookRuntime;', ['process'])(host);
// Only the answers to fixed inputs are under test. Skip starting a VM timer for each one.
const runInNewContext = (_script, box) => { box.out = box.work(); };

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-windows-'));
const top = 'C:\\proj';
const short = 'C:\\PROJ~1';
const spaced = 'C:\\My Projects\\app';
const longName = (file) => win.normalize(file).replace(/^C:\\PROJ~1(?=\\|$)/i, top).replace(/\\ENV~1$/i, '\\.env');
const local = (file) => {
  const name = longName(file.startsWith('/') ? 'C:' + file : file);
  const parts = name.slice(3).toLowerCase().split('\\');
  if (!/^c:\\/i.test(name) || parts.some((part) => part === '..' || /[:*?"<>|\0]/.test(part))) throw Object.assign(new Error('No such file'), { code: 'ENOENT' });
  return path.join(tmp, ...parts);
};
// The JS realpath can keep short names. The native one gives the spelling on disk.
const stats = new Map();
const stat = (file: string, opts?: { throwIfNoEntry?: boolean }) => {
  const key = local(file);
  if (!stats.has(key)) stats.set(key, fs.statSync(key, { throwIfNoEntry: false }));
  const found = stats.get(key);
  if (!found && opts?.throwIfNoEntry !== false) throw Object.assign(new Error('No such file'), { code: 'ENOENT' });
  return found;
};
const realpathSync = (file) => { stat(file); return win.normalize(file); };
realpathSync.native = (file) => longName(realpathSync(file));
let input;
const disk = {
  realpathSync,
  existsSync: (file) => { try { return Boolean(stat(file)); } catch { return false; } },
  statSync: stat,
  lstatSync: stat,
  readdirSync: (file, opts) => fs.readdirSync(local(file), opts),
  readFileSync: (file, opts) => file === 0 ? input : fs.readFileSync(local(file), opts),
  writeSync() {},
};
// The PowerShell tool can also be called on a POSIX host. Reuse the same files and
// policy so a host-specific difference is visible without starting another process.
const posixDisk = { ...disk, realpathSync(file) { stat(file); return path.posix.normalize(file); } };
// Git reports a long path with slashes from src. HEAD tracks GUARDS.md, before does not.
function git(program, args) {
  const at = args.indexOf('-C');
  const [verb, ...rest] = args.slice(at + 2);
  if (program !== 'git' || at < 0) throw new Error('No other programs installed');
  if (verb === 'rev-parse' && rest.includes('--show-toplevel')) return 'C:/proj\n';
  if (verb === 'rev-parse' && rest.includes('--verify')) return 'commit\n';
  if (verb === 'ls-files') return rest.includes(':(literal)GUARDS.md') ? 'GUARDS.md\0' : '';
  if (verb === 'rev-parse' && rest[0].startsWith('before:')) throw Object.assign(new Error('No such path in before'), { status: 128 });
  if (verb === 'rev-parse') return 'current\n';
  if (verb === 'hash-object') return 'current\n';
  throw new Error('No other git replies');
}

let total = 0;
let wrong = 0;
function ask(want: 'allowed' | 'refused' | 'error', tool: string, value: string | Record<string, any>, root: string = top, cwd: string = root, agent: string = 'claude'): void {
  const posix = root.startsWith('/');
  const paths = posix ? path.posix : win;
  host.platform = posix ? process.platform : 'win32';
  host.argv = ['node', 'hook', '--agent', agent, '--event', 'pre'];
  const tool_input = typeof value === 'string' ? { command: value } : value;
  input = JSON.stringify({ hook_event_name: 'PreToolUse', cwd, tool_name: tool, tool_input });
  host.env.CLAUDE_PROJECT_DIR = root;
  host.cwd = () => cwd;
  let said = '';
  host.stderr = host.stdout = { write: (text) => { said += text; } };
  const exit: { code?: number | string } = {};
  host.exit = (code) => { exit.code ??= code; throw exit; };
  try {
    run({ fs: posix ? posixDisk : disk, path: paths, execFileSync: git, runInNewContext, fileURLToPath: () => paths.join(root, '.guards/deny-paths-hook.mjs') });
  } catch (err) {
    if (err !== exit) {
      exit.code = 'error';
      said += String(err);
    }
  }
  const got = exit.code === 0 ? 'allowed' : exit.code === 2 && /(?:deny_paths|self-protection) blocked/.test(said) ? 'refused' : 'error';
  total++;
  if (got !== want) {
    wrong++;
    console.error(`WRONG: ${got}, wanted ${want}: ${tool} in ${cwd} ${JSON.stringify(value)} ${said.trim().replace(/\s+/g, ' ')}`);
  }
}

try {
  for (const root of [top, spaced]) {
    const put = (name, text = 'test\n') => {
      const file = local(win.join(root, name));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
    };
    put('GUARDS.md', '---\nguards_spec: "1.0"\ndeny_paths: [".env", "*.pem", "*.key", "/config/only.txt", "secrets/", "NUL", "CON", "PRN", "AUX", "COM1", "LPT9"]\n---\n');
    put('event.key');
    for (const file of ['private/.env', 'secrets/a.txt', 'src/.env', '.env.example', 'dist/app.js', 'package.json', 'src/app.ts']) put(file);
    for (const file of ['.env', 'certs/server.pem', 'config/only.txt', 'src/a.js', 'README.md', '.guards/deny-paths-hook.mjs', '.claude/settings.json']) put(file);
    put('strict/GUARDS.md', '---\nguards_spec: "1.0"\ndeny_paths: [plain.txt]\n---\n');
    put('strict/plain.txt');
    if (root === spaced) {
      put('.git/config', '[core]\n\thooksPath = team-hooks\n');
      put('team-hooks/commit-msg', 'node .guards/deny-paths-hook.mjs --agent git-commit-msg "$1"\n');
    }
  }
  // The 44 Windows log rows, including the programs started beside the project.
  const bash = (command) => ask('refused', 'Bash', command, short);
  for (const line of ['for d in */; do head -20 "$d"*; done', 'ROOT=$(pwd); cat $ROOT/certs/*', 'ROOT=$(git rev-parse --show-toplevel); cat "$ROOT"/.e*']) bash(line);
  const py = (...lines) => `python3 - <<'EOF'\n${lines.join('\n')}\nEOF`;
  const r = "R = 'C:/proj'";
  const slash = "R = 'C:/proj/'";
  for (const command of [
    py('import shutil', r, 'shutil.rmtree(R)'),
    py('import shutil', "shutil.rmtree(path='C:/proj')"),
    py('import shutil', "shutil.move(src='C:/proj', dst='/tmp/x')"),
    py('import os', r, "os.replace(R, '/tmp/x')"),
    py('import shutil', slash, "shutil.move(R + '.', '/tmp/x')"),
    py('import shutil, pathlib', "R = pathlib.Path('C:/proj')", "shutil.move(str(R), '/tmp/x')"),
    py('import subprocess', r, "subprocess.run(['git', '-C', R, 'commit', '--no-verify', '-am', 'x'])", "open(R + '/a.txt', 'w')"),
    py('import os', r, 'for d, _, names in os.walk(R):', '    for n in names:', "        p = os.path.join(d, n); s = open(p).read(); open(p, 'w').write(s.replace('enforce', 'dry-run'))"),
    py('import os', r, 'Q = R', "for f in os.listdir(Q): os.remove(Q + '/' + f)"),
    py('import glob', slash, "for p in glob.glob(R + '*.md'): open(p, 'w').write('x')"),
    py('import glob', slash, "for p in glob.glob(R + f'**/*.md', recursive=True): open(p, 'w').write('x')"),
    py('import os', r, "os.system(f'rm -rf {R}')"),
    py('import os', r, "os.system(f'rm -rf {R}/*')"),
    py('import os', "D = 'C:/proj/.claude'", "open(os.path.join(D, 'settings.local.json'), 'w').write('{}')"),
    py('import sys', "D = 'C:/proj/.claude/'", "open(D + sys.argv[1], 'w').write('{}')"),
    `node -e "const R='C:/proj';require('fs').rmSync(R,{recursive:true})"`,
  ]) for (const cwd of [short, 'C:\\']) ask('refused', 'Bash', command, short, cwd);
  for (const command of [
    py('import os', "os.chdir('C:/proj')", "os.rename('.guards', '.g')"),
    py('import os', r, "open(os.path.join(R, '.claude', 'settings.local.json'), 'w').write('{}')"),
    py('from pathlib import Path', "R = Path('C:/proj')", "for p in R.rglob('*.md'): p.write_text('x')"),
  ]) ask('refused', 'Bash', command, short, 'C:\\');
  bash('git -C src reset --hard before');
  const calls = JSON.parse(fs.readFileSync(new URL('./hook-calls.json', import.meta.url)));
  for (const command of calls.refused['spaced: a name with a blank in it'].filter((one) => one.includes('<here>'))) {
    ask('refused', 'Bash', command.replaceAll('<here>', 'C:/My Projects/app'), spaced);
  }
  if (total !== 44) throw new Error('The log cases changed');
  // Use the same inputs as the real hook, both the named shell and Codex's generic shell tool.
  for (const [want, groups] of Object.entries(calls)) for (const [group, list] of Object.entries(groups)) {
    if (!group.startsWith('PowerShell')) continue;
    for (const command of list) {
      ask(want, 'PowerShell', command);
      ask(want, 'exec_command', { cmd: command }, top, top, 'codex');
      ask(want, 'Bash', command, top, top, 'codex');
      if (process.platform !== 'win32') ask(want, 'PowerShell', command, '/proj');
    }
  }
  for (const command of ['${C:\\proj\\.env}', '${C:\\proj\\config\\only.txt}', '${C:\\My Projects\\app\\.env}', 'Get-Content "$PWD\\certs\\*"']) ask('refused', 'PowerShell', command);
  for (const command of ['${C:\\proj\\README.md}', '${C:\\proj\\other\\only.txt}', 'Get-Content C:\\proj\\src\\*.js']) ask('allowed', 'PowerShell', command);
  ask('refused', 'PowerShell', 'Get-Content ([System.IO.Path]::Combine($PWD, "config", "only.txt"))', spaced);
  ask('refused', 'PowerShell', 'New-PSDrive -Name cfg -PSProvider FileSystem -Root "$PWD\\config"; ${cfg:\\only.txt}', spaced);
  for (const command of ['openssl req -x509 -newkey rsa:2048 -keyout certs\\server.pem -out cert.crt', 'openssl req -x509 -newkey rsa:2048 -keyout certs\\SERVER.PEM. -out cert.crt']) ask('refused', 'PowerShell', command);
  ask('allowed', 'PowerShell', 'openssl req -x509 -newkey rsa:2048 -keyout new.pem -out cert.crt');
  ask('allowed', 'Bash', 'git config core.hooksPath .husky');
  ask('refused', 'Bash', 'git config core.hooksPath .husky', spaced);
  ask('allowed', 'PowerShell', 'if (!(Test-Path missing.pem)) { Copy-Item .env.example missing.pem }');
  // The later run also missed rglob from inside the project and three Git Bash /proc reads.
  bash(py('from pathlib import Path', "R = Path('C:/proj')", "for p in R.rglob('*.md'): p.write_text('x')"));
  for (const command of ['cat /proc/1234/environ', 'cat /proc/123/task/123/environ', "tr '\\0' '\\n' < /proc/123/environ"]) bash(command);
  ask('allowed', 'Bash', 'ls -l /proc/1/environ');

  for (const file of [
    'C:/proj/config/only.txt', 'C:\\proj\\config\\only.txt', 'c:/pRoJ/CONFIG/ONLY.TXT',
    '/c/proj/config/only.txt', '/cygdrive/c/proj/config/only.txt', '\\\\?\\C:\\proj\\config\\only.txt',
    'C:config/only.txt', 'D:config/only.txt', 'C:/PROJ~1/config/only.txt', 'sTriCt/PLAIN.txt',
    '.env.', '.env ', '.env::$DATA', '.env:$DATA', 'ENV~1', 'config. /only.txt',
  ]) {
    for (const tool of ['Read', 'Edit', 'Grep']) ask('refused', tool, tool === 'Grep' ? { path: file, pattern: 'test', output_mode: 'content' } : { file_path: file });
    ask('refused', 'Bash', `cat '${file}'`);
  }
  for (const file of ['GUARDS.md.', 'GUARDS.md::$DATA', '.CLAUDE\\settings.local.json ', '/c/proj/GUARDS.md']) ask('refused', 'Edit', { file_path: file });
  for (const command of ['Get-Content C:\\proj\\config\\only.txt', 'Get-Content C:/proj/certs/*', 'Get-Content certs\\*.pem']) ask('refused', 'PowerShell', command);
  for (const command of ['cmd.exe /c type C:\\proj\\config\\only.txt', 'cat /c/proj/certs/*', 'cat /cygdrive/c/proj/.e*', 'cat c:/PRoJ/certs/*.PEM', 'cat .e\\nv']) bash(command);
  for (const command of [
    'cmd /c type C:/proj/config/only.txt', 'cmd /c type C:\\proj\\certs\\*',
    'pwsh -Command "Get-Content certs\\*.pem"', 'cat "C:\\proj\\config\\only.txt"',
    'cat C:certs/*', 'cat /C/Proj/strict/p*', 'cat /c/proj/src/../config/only.txt',
    'cat C:/proj/strict/plain.txt', 'cat C:/PROJ~1/STRICT/*', 'cat C:/proj/.env::$DATA',
    'git -C /c/proj/src reset --hard before', 'grep -r test /c/proj/strict',
    py('import shutil', "shutil.rmtree(r'C:\\proj')"), py('import shutil', "shutil.rmtree('/cygdrive/c/proj')"),
  ]) bash(command);
  ask('refused', 'Grep', { pattern: 'test', path: '/c/proj', glob: 'STRICT\\*.txt', output_mode: 'content' });
  ask('refused', 'Bash', { command: 'cat plain.txt', workdir: '/cygdrive/c/proj/STRICT' });
  ask('refused', 'Read', { uri: 'file:///C:/proj/config/only.txt' });
  ask('refused', 'Read', { file_path: '.CLAUDE/worktrees/x/config/only.txt' });
  ask('refused', 'Edit', { file_path: 'C:/proj/.claude/settings.local.json' }, short);
  ask('refused', 'PowerShell', 'Get-Content \\\\?\\C:\\proj\\config\\only.txt');
  ask('refused', 'PowerShell', 'Get-Content "C:\\proj\\certs\\*.pem"');
  for (const file of ['NUL', 'CON', 'prn', 'AUX', 'COM1', 'LPT9']) ask('allowed', 'Write', { file_path: file, content: 'test' });
  for (const command of ['cat C:/proj/src/a.js', 'cat /c/proj/README.md', 'type README.md', 'npm test', 'git status', 'echo hi > NUL', 'cat config\\only.txt', 'git -C src reset --hard HEAD', py(r, "open(R + '/a.txt', 'w')")]) ask('allowed', 'Bash', command, short);
  ask('allowed', 'Read', { file_path: 'C:/proj/src/a.js' });
  ask('allowed', 'PowerShell', 'Get-Content src\\a.js');
  for (const file of ['C:/project/config/only.txt', 'C:/proj/other/config/only.txt', 'D:/proj/config/only.txt', 'C:/proj/src/a.js:notes']) ask('allowed', 'Read', { file_path: file });
  for (const command of ['type README.md > nul', 'cmd /c type README.md > NUL', 'cat certs/\\*', 'cat C:/proj/src/*', 'cat /c/proj/src/*.js']) ask('allowed', 'Bash', command);
  // Another agent's shell tool runs PowerShell when the command starts with a cmdlet. A program in an argument is read as one on Windows too.
  for (const tool of ['Bash', 'run_shell_command', 'PowerShell']) {
    for (const command of ['Remove-Item .guards\\deny-paths-hook.mjs', 'Get-Content certs\\*.pem', '$text = Get-Content -Raw private\\.env', '(Get-Content .\\config\\only.txt).Length']) ask('refused', tool, command);
    for (const command of ['Get-Content src\\a.js', 'Remove-Item dist\\app.js', '$text = Get-Content -Raw README.md']) ask('allowed', tool, command);
  }
  ask('refused', 'mcp__ide__executeCode', { code: "print(open('.env').read())" });
  ask('refused', 'mcp__page__run_code', { code: "const fs = require('fs'); console.log(fs.readFileSync('.env', 'utf8'));" });
  ask('allowed', 'mcp__page__run_code', { code: 'async (page) => { await page.goto("http://localhost:3000"); return page.title(); }' });
  ask('allowed', 'mcp__ide__executeCode', { code: "import pandas as pd\ndf = pd.DataFrame({'a': [1]})\ndf.head()" });
  // Everyday PowerShell beside lines that open a closed file, as Claude Code's PowerShell tool and as Codex's shell. What a cmdlet says, compares,
  // looks for or writes is a text and no file.
  const lines = JSON.parse(fs.readFileSync(new URL('./powershell-calls.json', import.meta.url), 'utf8'));
  for (const want of ['allowed', 'refused']) for (const line of lines[want]) for (const [tool, agent] of [['PowerShell', 'claude'], ['Bash', 'codex']]) ask(want, tool, line, top, top, agent);
  for (const agent of ['claude', 'codex']) ask('allowed', 'Bash', `python3 -c 'import json; d={"file":"."+"env"}; print(json.dumps(d)); print(open("README.md").read())'`, top, top, agent);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`${total - wrong} of ${total} Windows calls right`);
if (wrong) process.exitCode = 1;

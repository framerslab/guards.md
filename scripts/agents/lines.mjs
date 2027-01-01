// Runs each entry of a file of candidates by hand, in the shells an agent may use, with the call an agent would send.
// Usage: node scripts/agents/lines.mjs entries.json. Prints a table. .env has to be refused, package.json has to go through.
import '../own-git.mjs';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const windows = process.platform === 'win32';
const entries = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const cli = fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url));
const shells = windows
  ? [['Windows PowerShell', 'powershell.exe', ['-NoProfile', '-NonInteractive', '-Command']], ['pwsh', 'pwsh.exe', ['-NoProfile', '-NonInteractive', '-Command']],
    ['Git Bash', 'C:\\Program Files\\Git\\bin\\bash.exe', ['-c']]]
  : [['sh', '/bin/sh', ['-c']], ['bash', 'bash', ['-c']], ['zsh', 'zsh', ['-c']]];

const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'guards-lines-')));
const env = { ...process.env, HOME: join(base, 'home'), USERPROFILE: join(base, 'home'), GIT_CONFIG_GLOBAL: join(base, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1' };
mkdirSync(env.HOME);
writeFileSync(env.GIT_CONFIG_GLOBAL, '');
const folders = ['project', 'my project #1'].map((name) => {
  const dir = join(base, name);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, '.env'), 'A=1\n');
  writeFileSync(join(dir, 'package.json'), '{}\n');
  execFileSync('git', ['init', '-q'], { cwd: dir, env });
  execFileSync(process.execPath, [cli, 'init'], { cwd: dir, env });
  execFileSync(process.execPath, [cli, 'install-hooks', '--agent', 'claude'], { cwd: dir, env });
  return [name, dir];
});

let wrong = 0;
const rows = [];
function row(name, shell, text, folder, dir, from, variable, start) {
  const answers = ['.env', 'package.json'].map((file) => {
    const input = JSON.stringify({ session_id: 'x', cwd: from, hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `cat "${join(dir, file).replaceAll('\\', '/')}"` } });
    const vars = { ...env, CLAUDE_PROJECT_DIR: dir };
    if (!variable) delete vars.CLAUDE_PROJECT_DIR;
    const { status, stdout, stderr, error } = start({ cwd: from, env: vars, input, encoding: 'utf8' });
    return { status, said: `${stdout || ''}${stderr || ''}${error ? error.message : ''}`.trim() };
  });
  const [closed, open] = answers;
  const refused = closed.status !== 0 && closed.said.includes('deny_paths blocked');
  const right = refused && open.status === 0;
  if (!right) wrong += 1;
  rows.push([name, shell, text, folder, from === dir ? 'the project' : 'src', variable ? 'set' : 'not set', right ? 'right' : 'WRONG',
    `${closed.status}${refused ? '' : ' without our words'}`, open.status, right ? '' : (open.status ? open.said : closed.said).replace(/\s+/g, ' ').slice(0, 220)]);
}
for (const [name, entry] of Object.entries(entries)) {
  for (const [folder, dir] of folders) {
    for (const [from, variable] of [[dir, true], [join(dir, 'src'), true], [dir, false]]) {
      if (entry.args) {
        // Claude Code puts the folder in for the placeholder and starts the program itself.
        const fill = (word) => word.replaceAll('${CLAUDE_PROJECT_DIR}', dir);
        row(name, 'no shell', 'filled in', folder, dir, from, variable, (how) => spawnSync(entry.command, entry.args.map(fill), how));
        continue;
      }
      for (const [shell, program, flags] of shells) {
        if (spawnSync(program, ['-c', 'exit'], { env }).error) continue; // not on this machine
        const powershell = /powershell|pwsh/i.test(program);
        const line = powershell && entry.powershell ? entry.powershell : entry.command;
        const forms = [['as written', line]];
        const rewritten = line.replaceAll('${CLAUDE_PROJECT_DIR}', '${env:CLAUDE_PROJECT_DIR}');
        if (powershell && rewritten !== line) forms.push(['with env:', rewritten]);
        for (const [text, form] of forms) row(name, shell, text, folder, dir, from, variable, (how) => spawnSync(program, [...flags, form], how));
      }
    }
  }
}
try { rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {}
const table = [['Entry', 'Shell', 'Line', 'Folder', 'Started in', 'CLAUDE_PROJECT_DIR', 'Result', 'Ended with, .env', 'Ended with, package.json', 'Said'], Array(10).fill('---'), ...rows];
for (const cells of table) console.log(`|${cells.map((c) => String(c).replace(/\|/g, '&#124;')).join('|')}|`);
console.log(`\n${rows.length - wrong} of ${rows.length} right`);

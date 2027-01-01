#!/usr/bin/env node
// test-start-lines.mjs: the line that starts the check, in every shell that may read it. The lines come out of the settings the installer writes.
// A stand-in takes the place of the check and ends with the code it is told. Then the same line runs where there is no Node. An agent that only
// takes exit code 2 for a refusal has to get a 2 both times.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const windows = process.platform === 'win32';
const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-lines-')));
const dir = path.join(root, 'project');
const noNode = path.join(root, 'no-node');
for (const folder of [dir, noNode]) fs.mkdirSync(folder);
let wrong = 0;
let checks = 0;
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}${detail ? `\n    ${String(detail).trim().slice(0, 900).replace(/\n/g, '\n    ')}` : ''}`);
};

// Windows writes the name of this variable as Path, and two of them would leave it open which one counts.
const env = { ...Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toUpperCase() !== 'PATH')), HOME: root, USERPROFILE: root, GIT_CONFIG_GLOBAL: path.join(root, 'none') };
const withNode = { ...env, PATH: [path.dirname(process.execPath), process.env.PATH].join(path.delimiter) };
const withoutNode = { ...env, PATH: noNode };

const setUp = spawnSync(process.execPath, [CLI, 'init', '--hooks', '--agent', 'gemini,windsurf,cline,copilot,cursor', '--dir', dir], { cwd: dir, env: withNode, encoding: 'utf8' });
if (setUp.status !== 0) throw new Error(`init --hooks failed: ${setUp.stdout}${setUp.stderr}`);
const json = (rel) => JSON.parse(fs.readFileSync(path.join(dir, rel), 'utf8'));
const gemini = json('.gemini/settings.json').hooks;
const windsurf = json('.windsurf/hooks.json').hooks;
const copilot = json('.github/hooks/guards-md.json').hooks.preToolUse[0];
const cursor = json('.cursor/hooks.json').hooks.preToolUse[0];

// What a shell is started with, and which of two kinds of words it knows.
const powershell = (program) => ({ kind: 'powershell', program, args: (line) => ['-NoProfile', '-NonInteractive', '-Command', line] });
const posix = (program) => ({ kind: 'sh', program, args: (line) => ['-c', line] });
const shells = Object.entries(windows
  ? {
    'Windows PowerShell 5.1': powershell(path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe')),
    'PowerShell 7': powershell(path.join(process.env.ProgramFiles, 'PowerShell/7/pwsh.exe')),
    'cmd.exe': { kind: 'cmd', program: process.env.ComSpec, args: (line) => ['/d', '/s', '/c', `"${line}"`], exact: true },
    'Git Bash': posix(path.join(process.env.ProgramFiles, 'Git/bin/bash.exe')),
  }
  : Object.fromEntries(['sh', 'bash', 'zsh', 'dash'].map((name) => [name, posix(['/bin', '/usr/bin'].map((folder) => path.join(folder, name)).find((file) => fs.existsSync(file)) || '')])))
  .filter(([name, shell]) => {
    const there = fs.existsSync(shell.program);
    if (!there && ['zsh', 'dash'].includes(name)) console.log(`${name} is not on this machine`);
    else is(`${name} is on this machine`, there, shell.program);
    return there;
  });
const start = (shell, line, more, input) => {
  const r = spawnSync(shell.program, shell.args(line), { cwd: dir, encoding: 'utf8', windowsVerbatimArguments: Boolean(shell.exact), ...(input === undefined ? { stdio: ['ignore', 'pipe', 'pipe'] } : { input }), ...more });
  return { code: r.status, out: r.stdout || '', said: `${r.stdout || ''}${r.stderr || ''}${r.error ? r.error.message : ''}` };
};

const hook = path.join(dir, '.guards/deny-paths-hook.mjs');
const check = fs.readFileSync(hook, 'utf8');
// It writes to both outputs, since a shell may take a word on the error output for a failure.
const standIn = "process.stdout.write('{}'); process.stderr.write('a word'); process.exitCode = Number(process.env.CODE);\n";
// The codes a line ends with when the check says yes, says no, fails, and when there is no Node.
const codes = (shell, line) => [...[0, 2, 1].map((code) => start(shell, line, { env: { ...withNode, CODE: String(code) } })), start(shell, line, { env: withoutNode })];

fs.writeFileSync(hook, standIn);
for (const [name, shell] of shells) {
  // Gemini CLI and Windsurf: a 2 for every failure. cmd.exe does not read the end of the line, and there it has to be as it was without it.
  const lines = { 'Gemini CLI': gemini.BeforeTool[0].hooks[0].command, 'Gemini CLI, after a call': gemini.AfterTool[0].hooks[0].command, ...Object.fromEntries(Object.entries(windsurf).map(([event, [entry]]) => [`Windsurf, ${event}`, entry.command])) };
  // Gemini CLI puts this behind a line for PowerShell (packages/core/src/hooks/hookRunner.ts).
  if (shell.kind === 'powershell') lines['Gemini CLI, with its own end'] = `${lines['Gemini CLI']}; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`;
  for (const [agent, line] of Object.entries(lines)) {
    const got = codes(shell, line);
    const [yes, no, failed, none] = got.map((r) => r.code);
    const detail = `${line}\n${[yes, no, failed, none].join(' ')}\n${got[3].said}`;
    is(`${agent} in ${name}: 0 and 2 stay as they are`, yes === 0 && no === 2, detail);
    is(`${agent} in ${name}: a failure is a refusal`, shell.kind === 'cmd' ? failed === 1 && none !== 0 : failed === 2 && none === 2, detail);
    is(`${agent} in ${name}: without Node the shell names it`, /node/.test(got[3].said), detail);
  }
  if (shell.kind === 'sh') {
    const line = lines['Gemini CLI'];
    for (const before of ['IFS=x; ', 'IFS=; ']) is(`${name}, ${before}the same`, codes(shell, before + line).map((r) => r.code).join(' ') === '0 2 2 2');
    // $true has no value, so with set -u nothing goes through, also what the check allows. No agent starts its shell that way.
    is(`${name}, set -u; nothing goes through`, codes(shell, `set -u; ${line}`).every((r) => r.code !== 0));
  }
  // Copilot and Cursor refuse after every failure, so any code but 0 will do.
  const theirs = { Cursor: cursor.command, ...(shell.kind === 'sh' ? { Copilot: copilot.bash } : shell.kind === 'powershell' ? { Copilot: copilot.powershell } : {}) };
  for (const [agent, line] of Object.entries(theirs)) {
    const got = codes(shell, line).map((r) => r.code);
    is(`${agent} in ${name}: 0 when the check says yes, and no 0 otherwise`, got[0] === 0 && got.slice(1).every((code) => code !== 0), `${line}\n${got.join(' ')}`);
  }
}
is('Cursor refuses after a failure', cursor.failClosed === true);

// The check itself, by the same lines: what stands behind its own words must not change its answer.
fs.writeFileSync(hook, check);
fs.writeFileSync(path.join(dir, '.env'), 'A=made-up\n');
fs.writeFileSync(path.join(dir, 'package.json'), '{}\n');
for (const [name, shell] of shells) {
  for (const [file, refused] of [['.env', true], ['package.json', false]]) {
    const g = start(shell, gemini.BeforeTool[0].hooks[0].command, { env: withNode }, JSON.stringify({ cwd: dir, tool_name: 'read_file', tool_input: { file_path: file } }));
    is(`Gemini CLI in ${name}: ${file} is ${refused ? 'refused' : 'read'}`, g.code === 0 && g.out.includes(`"decision":"${refused ? 'deny' : 'allow'}"`), `${g.code} ${g.said}`);
    const w = start(shell, windsurf.pre_read_code[0].command, { env: withNode }, JSON.stringify({ agent_action_name: 'pre_read_code', tool_info: { file_path: path.join(dir, file) } }));
    is(`Windsurf in ${name}: ${file} is ${refused ? 'refused' : 'read'}`, w.code === (refused ? 2 : 0), `${w.code} ${w.said}`);
  }
}

// A branch from before the check has no .guards, and a session keeps the lines it has read. They go on from the copy in the git folder.
spawnSync('git', ['init', '-q'], { cwd: dir, env: withNode });
const call = (shell, command) => start(shell, gemini.BeforeTool[0].hooks[0].command, { env: withNode }, JSON.stringify({ cwd: dir, tool_name: 'run_shell_command', tool_input: { command } }));
if (shells.length) call(shells[0][1], 'ls'); // makes the copy
const away = ['.guards', 'GUARDS.md'].map((name) => [path.join(dir, name), path.join(root, name)]);
for (const [from, to] of away) fs.renameSync(from, to);
for (const [name, shell] of shells) {
  for (const [command, answer] of [['ls', 'allow'], ['git switch -', 'allow'], ['cat .env', 'deny']]) {
    const r = call(shell, command);
    is(`Gemini CLI in ${name}, on a branch without .guards: ${command} gets ${answer}`, r.code === 0 && r.out.includes(`"decision":"${answer}"`), `${r.code} ${r.said}`);
  }
}
fs.rmSync(path.join(dir, '.git/guards'), { recursive: true, force: true });
for (const [name, shell] of shells) {
  const r = call(shell, 'ls');
  is(`Gemini CLI in ${name}, without the copy too: a refusal that says what to do`, r.code === 2 && /git switch to one that has it/.test(r.said), `${r.code} ${r.said}`);
}
for (const [from, to] of away) fs.renameSync(to, from);

// Cline reads only what its script prints. It starts this one on Linux and macOS; on Windows it looks for PreToolUse.ps1.
if (!windows) {
  for (const tool of ['sh', 'dirname']) fs.symlinkSync(['/bin', '/usr/bin'].map((folder) => path.join(folder, tool)).find((file) => fs.existsSync(file)), path.join(noNode, tool));
  const cline = (more, file = 'package.json') => {
    const r = spawnSync(path.join(dir, '.clinerules/hooks/PreToolUse'), { cwd: dir, encoding: 'utf8', input: JSON.stringify({ preToolUse: { toolName: 'read_file', parameters: { path: file } } }), ...more });
    return { said: `${r.status} ${r.stdout}${r.stderr}`, answer: JSON.parse(r.stdout || '{}') };
  };
  const yes = cline({ env: withNode });
  is('Cline: an ordinary file is read', yes.answer.cancel === false, yes.said);
  const no = cline({ env: withNode }, '.env');
  is('Cline: .env is refused, with the reason of the check', no.answer.cancel === true && /deny_paths/.test(no.answer.errorMessage), no.said);
  const none = cline({ env: withoutNode });
  is('Cline: without Node the call is refused, and the reason names Node', none.answer.cancel === true && /Node 18/.test(none.answer.errorMessage), none.said);
  fs.writeFileSync(hook, 'process.exitCode = 1;\n');
  const failed = cline({ env: withNode });
  is('Cline: a check that fails is a refusal', failed.answer.cancel === true, failed.said);
  fs.writeFileSync(hook, "console.log('No version is set for node'); process.exitCode = 126;\n");
  const words = cline({ env: withNode });
  is('Cline: words that are no answer are a refusal', words.said.includes('"cancel":true'), words.said);
}

try {
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
} catch {
  // Windows may hold a file for a moment longer
}
console.log(`${checks - wrong} of ${checks} checks right`);
process.exit(wrong ? 1 : 0);

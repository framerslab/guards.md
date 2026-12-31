// Stands in front of `node` while an agent runs. Everything goes on to the real one. When the line starts our hook, this
// also writes down what the hook was given, what it answered and how long it took.
import { spawnSync } from 'node:child_process';
import { appendFileSync, chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(import.meta.url);

// Puts a `node` into `folder` that starts this file. Put the folder first on the PATH of the agent.
export function standIn(folder, log) {
  mkdirSync(folder, { recursive: true });
  if (process.platform === 'win32') {
    writeFileSync(join(folder, 'node.cmd'), `@echo off\r\n"${process.execPath}" "${here}" "${log}" %*\r\nexit /b %errorlevel%\r\n`);
    return;
  }
  const file = join(folder, 'node');
  writeFileSync(file, `#!/bin/sh
case "$*" in *deny-paths-hook.mjs*) exec "${process.execPath}" "${here}" "${log}" "$@";; esac
exec "${process.execPath}" "$@"
`);
  chmodSync(file, 0o755);
}

// The runs of our hook so far, oldest first.
export function hookRuns(log) {
  try {
    return readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

// What started the hook: the shell and the line it was given.
function startedBy() {
  if (process.platform === 'win32') return '';
  return (spawnSync('ps', ['-o', 'args=', '-p', String(process.ppid)], { encoding: 'utf8' }).stdout || '').trim();
}

if (process.argv[1] === here) {
  const [log, ...args] = process.argv.slice(2);
  if (args.some((arg) => arg.includes('deny-paths-hook.mjs'))) {
    const input = readFileSync(0);
    const parent = startedBy();
    const start = Date.now();
    const run = spawnSync(process.execPath, args, { input, maxBuffer: 64 * 1024 * 1024 });
    appendFileSync(log, `${JSON.stringify({
      agent: args[args.indexOf('--agent') + 1], event: args[args.indexOf('--event') + 1], exit: run.status, ms: Date.now() - start,
      cwd: process.cwd(), CLAUDE_PROJECT_DIR: process.env.CLAUDE_PROJECT_DIR ?? null, started_by: parent,
      input: String(input), stdout: String(run.stdout), stderr: String(run.stderr),
    })}\n`);
    process.stdout.write(run.stdout);
    process.stderr.write(run.stderr);
    process.exitCode = run.status ?? 1;
  } else {
    process.exitCode = spawnSync(process.execPath, args, { stdio: 'inherit' }).status ?? 1;
  }
}

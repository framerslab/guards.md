#!/usr/bin/env node
// test-output.mts: what guards-md and mcp-guards write arrives whole, also when the program that reads it is slow, and a reader that
// goes away early is no error.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-output-')));
let checks = 0;
let wrong = 0;
interface PipeRunResult {
  out: string;
  code: number | null;
  err: string;
}

const is = (what: string, ok: unknown, detail: string = ''): void => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}\n    ${String(detail).slice(0, 500)}`);
};
// The reader waits first, so that the pipe between the two is full long before it starts. With `stop` it goes away after so many characters.
const run = (args: string[], input: string, stop: number = Infinity): Promise<PipeRunResult> => new Promise<PipeRunResult>((resolve) => {
  const child = spawn(process.execPath, [CLI, ...args], { cwd: dir, env: { ...process.env, HOME: dir, USERPROFILE: dir } });
  let out = '';
  let err = '';
  child.stdin.on('error', () => {}); // it may have ended before it read everything
  child.stdin.end(input);
  child.stderr.on('data', (d) => { err += d; });
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (d) => {
    out += d;
    if (out.length >= stop) child.stdout.destroy();
  });
  child.stdout.pause();
  setTimeout(() => child.stdout.resume(), 1000);
  child.on('close', (code) => resolve({ out, code, err }));
});

const log = 'compiled module number seventeen without a warning\n'.repeat(12000);
{
  const r = await run(['pipe'], log);
  is('pipe: a slow reader gets the whole text', r.out === log && r.code === 0, `${r.out.length} of ${log.length} characters, exit ${r.code} ${r.err}`);
  const early = await run(['pipe'], log, 100);
  is('pipe: a reader that stops early is no error', early.out.length >= 100 && early.code === 0 && early.err === 'There is no GUARDS.md at the top. Using the defaults.\n', `exit ${early.code} ${early.err}`);
}
{
  const lines = Array.from({ length: 2000 }, (_, i) => JSON.stringify({ boundary: 'input', text: `line ${i} for ann${i}@example.com` })).join('\n');
  const r = await run(['gate', '--jsonl'], `${lines}\n`);
  const got = r.out.trim().split('\n');
  is('gate --jsonl: a slow reader gets an answer to every line', got.length === 2000 && got.every((l) => JSON.parse(l)) && r.code === 0, `${got.length} answers, exit ${r.code} ${r.err}`);
}
{
  const ask = (n) => Array.from({ length: n }, (_, i) => JSON.stringify({ jsonrpc: '2.0', id: i, method: 'tools/list' })).join('\n'); // no line end after the last one
  const answers = (text) => text.trim().split('\n').map((l) => JSON.parse(l).id);
  for (const [name, args] of [['the MCP server', ['mcp-server']], ['the proxy in front of it', ['mcp-wrap', '--', process.execPath, CLI, 'mcp-server']]] as Array<[string, string[]]>) {
    const r = await run(args, ask(60));
    let ids = [];
    try {
      ids = answers(r.out);
    } catch (e) {
      ids = [e.message];
    }
    is(`${name}: a slow reader gets every answer, in order`, ids.length === 60 && ids.every((id, i) => id === i) && r.code === 0, `${ids.length} answers, ${r.out.length} characters, exit ${r.code} ${r.err}`);
  }
}
fs.rmSync(dir, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} output checks right`);
process.exitCode = wrong ? 1 : 0;

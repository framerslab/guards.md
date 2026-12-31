#!/usr/bin/env node
// test-output.mjs: what guards-md and mcp-guards write arrives whole, also when the program that reads it is slow, and a reader that
// goes away early is no error. Needs Node and a POSIX shell.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../packages/guards-cli/guards-md.mjs');
const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-output-')));
let checks = 0;
let wrong = 0;
const is = (what, ok, detail = '') => {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}\n    ${String(detail).slice(0, 500)}`);
};
// The reader sleeps first, so that the pipe between the two is full long before it starts.
const run = (args, input, reader) => {
  fs.writeFileSync(path.join(dir, 'in'), input);
  const r = spawnSync('/bin/sh', ['-c', `{ "$NODE" "$CLI" ${args} < in; echo "$?" > code; } 2> err | { ${reader}; }`], { cwd: dir, env: { ...process.env, NODE: process.execPath, CLI, HOME: dir }, encoding: 'utf8', maxBuffer: 1 << 28 });
  return { out: r.stdout, code: fs.readFileSync(path.join(dir, 'code'), 'utf8').trim(), err: fs.readFileSync(path.join(dir, 'err'), 'utf8') };
};
const slow = 'sleep 1; cat';

const log = 'compiled module number seventeen without a warning\n'.repeat(12000);
{
  const r = run('pipe', log, slow);
  is('pipe: a slow reader gets the whole text', r.out === log && r.code === '0', `${r.out.length} of ${log.length} characters, exit ${r.code} ${r.err}`);
  const early = run('pipe', log, 'head -c 100');
  is('pipe: a reader that stops early is no error', early.out.length === 100 && early.code === '0' && early.err === '', `exit ${early.code} ${early.err}`);
}
{
  const lines = Array.from({ length: 2000 }, (_, i) => JSON.stringify({ boundary: 'input', text: `line ${i} for ann${i}@example.com` })).join('\n');
  const r = run('gate --jsonl', `${lines}\n`, slow);
  const got = r.out.trim().split('\n');
  is('gate --jsonl: a slow reader gets an answer to every line', got.length === 2000 && got.every((l) => JSON.parse(l)) && r.code === '0', `${got.length} answers, exit ${r.code} ${r.err}`);
}
{
  const ask = (n) => Array.from({ length: n }, (_, i) => JSON.stringify({ jsonrpc: '2.0', id: i, method: 'tools/list' })).join('\n'); // no line end after the last one
  const answers = (text) => text.trim().split('\n').map((l) => JSON.parse(l).id);
  for (const [name, args] of [['the MCP server', 'mcp-server'], ['the proxy in front of it', 'mcp-wrap -- "$NODE" "$CLI" mcp-server']]) {
    const r = run(args, ask(60), slow);
    let ids = [];
    try {
      ids = answers(r.out);
    } catch (e) {
      ids = [e.message];
    }
    is(`${name}: a slow reader gets every answer, in order`, ids.length === 60 && ids.every((id, i) => id === i) && r.code === '0', `${ids.length} answers, ${r.out.length} characters, exit ${r.code} ${r.err}`);
  }
}
fs.rmSync(dir, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} output checks right`);
process.exitCode = wrong ? 1 : 0;

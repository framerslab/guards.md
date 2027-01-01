#!/usr/bin/env node
// Puts mcp-wrap in front of a small server that writes down all it gets, and looks at what reaches it and what comes back:
// single calls, several in one array, calls without an id, and what the server itself sends in an array.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'packages', 'guards-cli', 'guards-md.mjs');
const KEY = `ghp_${'a1B2c3D4'.repeat(5).slice(0, 36)}`; // made up
let wrong = 0;
const is = (what, ok, detail = '') => {
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}\n  ${detail}`);
};

const SERVER = `
import fs from 'node:fs';
import readline from 'node:readline';
const answer = (m) => ({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } });
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  fs.appendFileSync('got.txt', line + '\\n');
  const m = JSON.parse(line);
  if (m.method === 'talk') process.stdout.write(JSON.stringify([{ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'the key is ${KEY}' }] } }, { jsonrpc: '2.0', method: 'notifications/progress', params: {} }]) + '\\n');
  else if (m.method === 'say') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: m.params }) + '\\n'); // what the test wants to hear
  else if (Array.isArray(m)) process.stdout.write(JSON.stringify(m.filter((x) => x.id !== undefined).map(answer)) + '\\n');
  else if (m.id !== undefined) process.stdout.write(JSON.stringify(answer(m)) + '\\n');
});
`;

async function talk(mode, messages) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-mcp-'));
  fs.writeFileSync(path.join(dir, 'GUARDS.md'), `---\nguards_spec: "1.0"\nmode: ${mode}\npii_redaction:\n  deny_paths:\n    - "**/.env"\n---\n`);
  fs.writeFileSync(path.join(dir, 'server.mjs'), SERVER);
  const wrap = spawn(process.execPath, [CLI, 'mcp-wrap', '--', process.execPath, 'server.mjs'], { cwd: dir, stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  let log = '';
  wrap.stdout.on('data', (d) => { out += d; });
  wrap.stderr.on('data', (d) => { log += d; });
  // The last message has an id of its own: once its answer is there, everything before it has been dealt with.
  const all = [...messages, { jsonrpc: '2.0', id: 'last', method: 'ping' }];
  for (const message of all) wrap.stdin.write(`${JSON.stringify(message)}\n`);
  const until = Date.now() + 30000;
  while (!out.includes('"id":"last"') && Date.now() < until) await new Promise((done) => setTimeout(done, 50));
  const closed = new Promise((done) => wrap.on('close', done));
  wrap.stdin.end();
  wrap.kill();
  await closed;
  const got = fs.existsSync(path.join(dir, 'got.txt')) ? fs.readFileSync(path.join(dir, 'got.txt'), 'utf8') : '';
  fs.rmSync(dir, { recursive: true, force: true });
  return { got, log, answers: out.split('\n').filter(Boolean).map((line) => JSON.parse(line)) };
}

const read = (id, file) => ({ jsonrpc: '2.0', ...(id === undefined ? {} : { id }), method: 'tools/call', params: { name: 'read_file', arguments: { path: file } } });
const find = (r, id) => r.answers.find((one) => one.id === id);

{
  const r = await talk('enforce', [read(1, 'README.md'), read(2, '.env')]);
  is('a harmless call goes through', find(r, 1)?.result?.content?.[0]?.text === 'done', JSON.stringify(r));
  is('a call on a closed file is refused', find(r, 2)?.result?.isError === true && !r.got.includes('.env'), JSON.stringify(r));
}
{
  const r = await talk('enforce', [[read(1, '.env'), { jsonrpc: '2.0', id: 2, method: 'ping' }], [read(3, 'README.md')], [], [{ jsonrpc: '2.0', method: 'notifications/initialized' }]]);
  is('no message of a batch reaches the server', r.got.trim().split('\n').length === 1, JSON.stringify(r));
  is('each call of a batch gets an error', [1, 2, 3].every((id) => find(r, id)?.error?.code === -32600), JSON.stringify(r));
  is('a batch that waits for no answer gets one error without an id', r.answers.filter((one) => one.id === null && one.error?.code === -32600).length === 2, JSON.stringify(r));
}
{
  const r = await talk('enforce', [read(undefined, '.env'), { jsonrpc: '2.0', method: 'resources/read', params: { uri: 'file:///x/.env' } }, { jsonrpc: '2.0', method: 'notifications/initialized' }]);
  is('a call without an id does not reach the server, a notification does', !r.got.includes('.env') && r.got.includes('notifications/initialized'), JSON.stringify(r));
}
{
  const r = await talk('enforce', [{ jsonrpc: '2.0', id: 1, method: 'talk' }]);
  is('a key that a server sends in a batch is taken out', find(r, 1)?.result?.content?.[0]?.text === 'the key is [GITHUB_PAT_REDACTED]' && !JSON.stringify(r.answers).includes(KEY), JSON.stringify(r.answers));
  is('the rest of its batch arrives', r.answers.some((one) => one.method === 'notifications/progress'), JSON.stringify(r.answers));
}
{
  const r = await talk('dry-run', [[read(1, '.env')]]);
  is('with mode: dry-run a batch goes through and the log says so', r.got.includes('.env') && r.log.includes('[dry-run]'), JSON.stringify(r));
}
{
  const fields = { password: 'correct-horse-9xyz', API_KEY: 'abcd1234abcd1234', [KEY]: 1, count: 12 };
  const r = await talk('enforce', [{ jsonrpc: '2.0', id: 1, method: 'say', params: { content: [], structuredContent: fields } }, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'log_in', arguments: fields } }]);
  const clean = { password: '[PASSWORD_REDACTED]', API_KEY: '[ENV_SECRET_ASSIGNMENT_REDACTED]', '[GITHUB_PAT_REDACTED]': 1, count: 12 };
  is('a password in a field of an answer is taken out', JSON.stringify(find(r, 1)?.result?.structuredContent) === JSON.stringify(clean), JSON.stringify(r.answers));
  is('a call with a password in a field is refused', find(r, 2)?.result?.isError === true && !r.got.includes('log_in'), JSON.stringify(r));
}

console.log(wrong ? `${wrong} wrong` : 'mcp-wrap: single calls, batches and calls without an id are all right');
process.exit(wrong ? 1 : 0);

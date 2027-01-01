import './own-git.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { createGuardedFetch, createGuardPipeline, createSseGuardTransformStream, guardStreamSync, redactOnePass } from '../packages/guards-cli/guards-core.mjs';
import worker from '../site/_worker.js';
import { redactOnePass as redactOnSite, runAgentosGuardStream } from '../site/tier0-engine.js';

test('long blocks preserve the text on either side, including when the end is split', () => {
  const block = '-----BEGIN PRIVATE KEY-----\n' + 'x'.repeat(20000) + '\n-----END PRIVATE KEY-----';
  const text = 'before ' + block + ' after';
  const expected = 'before [PEM_PRIVATE_KEY_REDACTED] after';
  assert.equal(redactOnePass(text), expected);
  for (const width of [31, 4096, text.length]) {
    const pieces = [];
    for (let i = 0; i < text.length; i += width) pieces.push(text.slice(i, i + width));
    assert.equal([...guardStreamSync(pieces, { maxBlockChars: 512, maxTokenChars: 256 })].join(''), expected);
  }
  for (const split of ['full', '16-byte']) assert.equal(runAgentosGuardStream(text, split).guardedOutput, expected);
});

type SseEventPayload = Record<string, any>;

async function readEvents(events: SseEventPayload[], ending: string = '\n\n'): Promise<any[]> {
  const input = new ReadableStream({
    start(controller) {
      for (const [i, event] of events.entries()) {
        controller.enqueue(`data: ${JSON.stringify(event)}${i === events.length - 1 ? ending : '\n\n'}`);
      }
      controller.close();
    },
  });
  let output = '';
  for await (const piece of input.pipeThrough(createSseGuardTransformStream())) output += piece;
  return output.trim().split('\n\n').map(frame => JSON.parse(frame.split('\n').find(line => line.startsWith('data: ')).slice('data: '.length)));
}

const keyParts = ['Before ghp_', 'abcdefghij'.repeat(2), 'klmnopqrst after'];
for (const [parts, expected] of [
  [['Before ', 'and ', 'after'], 'Before and after'],
  [keyParts, 'Before [GITHUB_PAT_REDACTED] after'],
]) {
  for (const sizes of [[1, 1, 1], [2, 1], [1, 2]]) {
    test(`Gemini returns ${expected} with ${sizes.join(' then ')} parts`, async () => {
      const remaining = [...parts];
      const events = sizes.map((size, i) => ({
        candidates: [{
          index: 0,
          content: { parts: remaining.splice(0, size).map(text => ({ text })) },
          finishReason: i === sizes.length - 1 ? 'STOP' : undefined,
        }],
      }));
      const output = await readEvents(events);
      assert.equal(output.flatMap(e => e.candidates[0].content.parts).map(p => p.text).join(''), expected);
    });
  }
}

test('Chat text parts in one choice share a buffer across events', async () => {
  const output = await readEvents([keyParts.slice(0, 2), keyParts.slice(2)].map((parts, i) => ({
    choices: [{
      index: 0,
      delta: { content: parts.map(text => ({ type: 'text', text })) },
      finish_reason: i ? 'stop' : null,
    }],
  })));
  const parts = output.flatMap(e => e.choices[0].delta.content);
  assert.equal(parts.map(p => p.text).join(''), 'Before [GITHUB_PAT_REDACTED] after');
});

test('Chat text parts are complete when the last event holds no text', async () => {
  const output = await readEvents([
    { choices: [{ index: 0, delta: { content: [{ type: 'text', text: 'Before ghp_abcdefghij' }] }, finish_reason: null }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
  ]);
  assert.equal(output[1].choices[0].finish_reason, 'stop');
  assert.equal(output.flatMap(e => e.choices[0].delta.content).map(p => p.text).join(''), 'Before ghp_abcdefghij');
});

const gemini = (parts: any[], finishReason?: string) => ({ candidates: [{ index: 0, content: { role: 'model', parts }, finishReason }] });
const partsOf = (events) => events.flatMap(e => e.candidates[0].content.parts);
test('What Gemini thinks aloud never ends up in its answer', async () => {
  const parts = partsOf(await readEvents([
    gemini([{ text: 'I should look at ', thought: true }]),
    gemini([{ text: 'the bill first.', thought: true }]),
    gemini([{ text: 'Your bill ' }]),
    gemini([{ text: 'is paid.' }], 'STOP'),
  ]));
  assert.equal(parts.filter(p => p.thought).map(p => p.text).join(''), 'I should look at the bill first.');
  assert.equal(parts.filter(p => !p.thought).map(p => p.text).join(''), 'Your bill is paid.');
  assert.ok(parts.findLastIndex(p => p.thought && p.text) < parts.findIndex(p => !p.thought && p.text));
});

test('Text before a function call stays before it', async () => {
  const call = { functionCall: { name: 'look', args: {} } };
  const parts = partsOf(await readEvents([
    gemini([{ text: 'I look ' }]),
    gemini([{ text: 'that up.' }, call]),
    gemini([{ text: 'Done.' }], 'STOP'),
  ]));
  const at = parts.findIndex(p => p.functionCall);
  assert.equal(parts.slice(0, at).map(p => p.text).join(''), 'I look that up.');
  assert.equal(parts.slice(at + 1).map(p => p.text).join(''), 'Done.');
});

test('A part with a signature is read as well', async () => {
  const parts = partsOf(await readEvents([
    gemini([{ text: 'Use ghp_' }]),
    gemini([{ text: `${'abcdefghij'.repeat(2)}klmnopqrst now`, thoughtSignature: 'c2ln' }], 'STOP'),
  ]));
  assert.equal(parts.map(p => p.text).join(''), 'Use [GITHUB_PAT_REDACTED] now');
  assert.equal(parts.filter(p => p.thoughtSignature).length, 1);
});

test('The last numbered event and its buffered text stay separate at end of input', async () => {
  const events = await readEvents([
    { type: 'text-delta', id: 'a', sequence_number: 7, delta: 'some words '.repeat(80) },
  ], '');
  assert.deepEqual(events.map(e => e.sequence_number), [7, 8]);
  assert.equal(events.map(e => e.delta).join(''), 'some words '.repeat(80));
});

test('Gemini keeps candidates separate when the stream ends without a stop event', async () => {
  const output = await readEvents([
    { candidates: [
      { index: 1, content: { parts: [{ text: 'a' }, { text: 'b' }] } },
      { index: 0, content: { parts: [{ text: 'other' }] } },
    ] },
    { candidates: [{ index: 1, content: { parts: [{ text: 'c' }] } }] },
  ]);
  const text = ['', ''];
  for (const { candidates } of output) {
    for (const c of candidates) text[c.index] += c.content.parts.map(p => p.text).join('');
  }
  assert.deepEqual(text, ['other', 'abc']);
});

for (const delta of ['short', 'some words '.repeat(80)]) {
  test(`Responses keeps sequence numbers increasing for ${delta.length} characters`, async () => {
    const output = await readEvents([
      { type: 'response.created', sequence_number: 0 },
      { type: 'response.output_text.delta', sequence_number: 1, delta },
      { type: 'response.in_progress', sequence_number: 2 },
      { type: 'response.output_text.done', sequence_number: 3, text: delta },
      { type: 'response.completed', sequence_number: 4 },
      { type: 'other', sequence_number: 5 },
    ]);
    assert.equal(output.filter(e => e.type === 'response.output_text.delta').map(e => e.delta).join(''), delta);
    assert.deepEqual(output.slice(-3).map(e => e.type), ['response.output_text.done', 'response.completed', 'other']);
    let previous = -1;
    for (const event of output) {
      assert.ok(event.sequence_number > previous, `${event.type} had ${event.sequence_number} after ${previous}`);
      previous = event.sequence_number;
    }
  });
}

for (const style of ['placeholder', 'category-tag', 'indexed-placeholder', 'mask', 'hash'] as const) {
  test(`The site uses ${style} for a whole answer and across chunks`, async () => {
    const text = 'First pat@example.test ' + keyParts.join('') + ' more'.repeat(75) + ' last pat@example.test';
    const expected = redactOnePass(text, { style });
    assert.equal(redactOnSite(text, { style }), expected);
    assert.equal(runAgentosGuardStream(text, '4-char', { style }).guardedOutput, expected);
    const markdown = `---\nguards_spec: "1.0"\npii_redaction:\n  style: ${style}\n---\n`;
    const response = await worker.fetch(new Request('https://example.test/api/v1/redact', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, markdown, chunkSize: '4-char' }),
    }), {});
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.redactedText, expected);
    assert.equal(result.singlePassEquivalent, true);
  });
}

test('A key or a password is never hashed: a short hash can be guessed back', () => {
  for (const redact of [redactOnePass, redactOnSite]) assert.equal(redact('DB_PASSWORD=WinterOrbit9472! bob@acme.com', { style: 'hash' }), 'DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]');
});

test('Text in place of an object is refused or looked at, never let through', async () => {
  const guard = createGuardPipeline();
  assert.throws(() => (guard as any).guardToolCall('read_file', { path: '.env' }), /takes an object/);
  await assert.rejects(() => (guard as any).guardMemoryWrite('bob@acme.com'), /takes an object/);
  assert.equal((guard as any).guardToolOutput('ask bob@acme.com').text, 'ask [EMAIL]');
});

// A made-up key cut in two, in every kind of text a provider streams. It may come out in no event, whole or in halves.
const half = ['ghp_', 'aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hJ3lM6'];
const whole = half.join('');
const cut = [`note ${whole.slice(0, 19)}`, `${whole.slice(19)} end`];
const streams = {
  'Anthropic thinking': (text, last) => [{ type: 'content_block_delta', index: 0, delta: { type: 'thinking_delta', thinking: text } }, ...(last ? [{ type: 'content_block_stop', index: 0 }] : [])],
  'Anthropic text in the start of a block': (text, last) => (last ? [{ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text } }, { type: 'message_stop' }] : [{ type: 'content_block_start', index: 0, content_block: { type: 'text', text } }]),
  'Chat reasoning_content': (text, last) => [{ choices: [{ index: 0, delta: { reasoning_content: text }, finish_reason: null }] }, ...(last ? [{ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }] : [])],
  'Chat refusal': (text, last) => [{ choices: [{ index: 0, delta: { refusal: text }, finish_reason: last ? 'stop' : null }] }],
  'Responses reasoning summary': (text, last) => [{ type: 'response.reasoning_summary_text.delta', item_id: 'r', output_index: 0, summary_index: 0, delta: text }, ...(last ? [{ type: 'response.reasoning_summary_text.done', item_id: 'r', output_index: 0, summary_index: 0, text: cut.join('') }] : [])],
  'Responses refusal': (text, last) => [{ type: 'response.refusal.delta', item_id: 'r', output_index: 0, content_index: 0, delta: text }, ...(last ? [{ type: 'response.completed', response: {} }] : [])],
  'Vercel reasoning': (text, last) => [{ type: 'reasoning-delta', id: 'r1', delta: text }, ...(last ? [{ type: 'reasoning-end', id: 'r1' }] : [])],
};
for (const [name, events] of Object.entries(streams)) {
  test(`${name}: a key cut in two never comes out`, async () => {
    const out = JSON.stringify(await readEvents([...events(cut[0], false), ...events(cut[1], true)]));
    assert.ok(!out.includes(whole.slice(4, 19)) && !out.includes(whole.slice(19)), out);
    assert.ok(out.includes('GITHUB_PAT_REDACTED') && out.includes('note ') && out.includes(' end'), out);
  });
}

test('Text that is no JSON is looked through as well', async () => {
  const input = new ReadableStream({ start(c) { c.enqueue(`data: ${cut[0]}\n\ndata: ${cut[1]}\n\ndata: [DONE]\n\n`); c.close(); } });
  let out = '';
  for await (const piece of input.pipeThrough(createSseGuardTransformStream())) out += piece;
  assert.ok(!out.includes(whole.slice(4, 19)) && !out.includes(whole.slice(19)) && out.includes('GITHUB_PAT_REDACTED') && out.trimEnd().endsWith('data: [DONE]'), out);
});

test('The end of block 1 leaves block 10 alone', async () => {
  const delta = (text) => ({ type: 'content_block_delta', index: 10, delta: { type: 'text_delta', text } });
  const out = JSON.stringify(await readEvents([delta(cut[0]), { type: 'content_block_stop', index: 1 }, delta(cut[1]), { type: 'content_block_stop', index: 10 }]));
  assert.ok(!out.includes(whole.slice(4, 19)) && out.includes('GITHUB_PAT_REDACTED'), out);
});

test('Detectors in a shape that cannot be read are an error', () => {
  for (const given of ['{"detectors":[]}', { detectors: [] }]) assert.throws(() => createGuardPipeline({ customDetectors: given as any }), /customDetectors takes/);
});

test('Old addresses of the site lead to the new ones', async () => {
  for (const [from, to] of [
    ['https://www.guards.md/tests/', 'https://www.guards.md/evals/'],
    ['https://www.guards.md/tests', 'https://www.guards.md/evals/'],
    ['https://guards.md/tests/?ref=npm', 'https://www.guards.md/evals/?ref=npm'],
    ['https://www.guards.md/verifier', 'https://www.guards.md/editor/#validate'],
    ['https://guardrails.tools/', 'https://www.guards.md/'],
    ['https://www.guardrails.tools/faq/?ref=x', 'https://www.guards.md/faq/?ref=x'],
    ['https://guards-md.pages.dev/agents/', 'https://www.guards.md/agents/'],
    ['https://guardrails.tools/styles.css?v=1', 'https://www.guards.md/styles.css?v=1'],
    ['https://guardrails.tools/tests/', 'https://www.guards.md/evals/'],
    ['https://www.guardrails.tools/verifier', 'https://www.guards.md/editor/#validate'],
  ]) {
    const answer = await (worker as any).fetch(new Request(from), { ASSETS: { fetch: () => new Response('') } }, { waitUntil() {} });
    assert.equal(answer.status, 301, from);
    assert.equal(answer.headers.get('location'), to);
  }
});

test('A preview, a copy on another address and the MCP server answer where they are', async () => {
  const env = { ASSETS: { fetch: () => new Response('page', { headers: { 'Content-Type': 'text/html' } }) } };
  for (const address of [
    'https://www.guards.md/agents/',
    'https://site-words.guards-md.pages.dev/agents/',
    'https://0a1b2c3d.guards-md.pages.dev/',
    'https://guards.example.com/faq/',
  ]) {
    const answer = await (worker as any).fetch(new Request(address), env, { waitUntil() {} });
    assert.equal(answer.status, 200, address);
    assert.equal(await answer.text(), 'page', address);
  }
  const ping = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) };
  for (const address of ['https://mcp.guards.md/mcp', 'https://www.guards.md/mcp', 'https://guardrails.tools/mcp', 'https://guards-md.pages.dev/mcp']) {
    const answer = await (worker as any).fetch(new Request(address, ping), env, { waitUntil() {} });
    assert.equal(answer.status, 200, address);
    assert.deepEqual(await answer.json(), { jsonrpc: '2.0', id: 1, result: {} }, address);
  }
  const check = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path: '.env', denyPaths: ['.env'] }) };
  const answer = await (worker as any).fetch(new Request('https://guardrails.tools/api/v1/check-path', check), env, { waitUntil() {} });
  assert.equal(answer.status, 200);
  assert.equal((await answer.json()).denied, true);
});

// Made-up sign-in tokens, as long as real ones get: many groups in the payload, or a signature of a 4096-bit key.
const inPieces = (text: string, size: number): string[] => {
  const pieces = [];
  let seed = 7;
  for (let i = 0; i < text.length;) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    const width = size || 1 + (seed % 90);
    pieces.push(text.slice(i, i + width));
    i += width;
  }
  return pieces;
};
const signInToken = (payload, signature = 43) => `eyJ${'hbGciOiJSUzI1NiJ9'}.eyJ${'Zm9vYmFy_-'.repeat(payload / 10)}.${'s1G-n_'.repeat(1 + signature / 6).slice(0, signature)}`;
test('A long sign-in token is taken out, whole and in pieces', () => {
  const long = [signInToken(1000), signInToken(3000), signInToken(9000), signInToken(40, 683), signInToken(40, 9000)];
  for (const token of long) {
    for (const [before, after] of [['the token is ', ' and more'], ['Authorization: Bearer ', '\nAccept: */*'], ['("', '")'], ['Use Bearer ', '. Then go on.'], ['', '']]) {
      const text = `${before}${token}${after}`;
      const whole = redactOnePass(text);
      assert.ok(whole.startsWith(`${before}[JWT_BEARER_REDACTED]`) && whole.length < before.length + after.length + 22, `${token.length}: ${whole.slice(0, 90)}`);
      for (const size of after === ' and more' ? [1, 4, 16, 64, 0] : [16, 0]) assert.equal([...guardStreamSync(inPieces(text, size))].join(''), whole, `${token.length} characters in pieces of ${size || 'many sizes'}`);
    }
  }
  const two = `first ${long[1]} then ${long[3]}, done`;
  for (const size of [1, 4, 16, 64, 0]) assert.equal([...guardStreamSync(inPieces(two, size))].join(''), 'first [JWT_BEARER_REDACTED] then [JWT_BEARER_REDACTED], done');
});

test('A long value after Bearer is taken out to its end, and what only looks like a token stays', () => {
  const text = `curl -H "Authorization: Bearer ${'aB3dE6gH9j'.repeat(300)}" https://example.com`;
  const half = `cursor eyJ${'Zm9vYmFy_-'.repeat(2000)} and eyJ${'Zm9v'.repeat(900)}.pdf ${'words '.repeat(80)}`;
  for (const size of [0, 1, 16, 64]) {
    assert.equal([...guardStreamSync(inPieces(text, size))].join(''), 'curl -H "Authorization: Bearer [API_KEY_REDACTED]" https://example.com');
    assert.equal([...guardStreamSync(inPieces(half, size))].join(''), half);
  }
  assert.equal(redactOnePass(half), half);
});

// Made-up secrets that only the name of their field gives away.
const named = {
  password: ['correct-horse-9xyz', 'PASSWORD'],
  db_password: ['it"s-a-long-0ne', 'PASSWORD'],
  userPassword: [`two'quotes'and"more"7x9`, 'PASSWORD'],
  SecretAccessKey: [`wJalr${'XUtnFEMI/K7MDENG/bPxRfiCYzzzzzzKEY'}`, 'AWS_KEY'],
  API_KEY: ['abcd1234abcd1234', 'ENV_SECRET_ASSIGNMENT'],
  client_secret: ['"abcd1234abcd1234"', 'ENV_SECRET_ASSIGNMENT'],
};
test('A password or key in an object is taken out, as it is in the same data as text', async () => {
  const given = Object.fromEntries(Object.entries(named).map(([name, [value]]) => [name, value]));
  const clean = (value) => { for (const [secret] of Object.values(named)) assert.ok(!JSON.stringify(value).includes(JSON.stringify(secret.replace(/^"|"$/g, '')).slice(1, -1)), JSON.stringify(value)); };
  const guard = createGuardPipeline();
  for (const output of [given, { rows: [{ deep: given }] }, { password: [named.password[0]] }]) {
    const result = guard.guardToolOutput({ output });
    assert.equal(result.decision, 'redact');
    clean(result.output);
  }
  const all = guard.guardToolOutput({ output: given });
  for (const [name, [, category]] of Object.entries(named)) assert.match(all.output[name], new RegExp(`\\[${category}_REDACTED\\]`), name);
  for (const [name, value] of Object.entries(given)) assert.equal(guard.guardToolCall({ toolName: 'log_in', args: { [name]: value } }).decision, 'block', name);
  clean((await guard.guardMemoryWrite({ record: given })).record);
  const seen = [];
  const answer = await guard.guardFetch(async (_url, init) => {
    seen.push(init.body);
    return new Response(JSON.stringify({ output: [{ arguments: given }] }), { headers: { 'content-type': 'application/json' } });
  })('https://example.com/v1', { method: 'POST', body: JSON.stringify({ messages: [{ role: 'user', content: [{ input: given }] }] }) });
  clean(JSON.parse(seen[0]));
  clean(await answer.json());
});

test('A key used as the name of a field is taken out, and no value is lost', () => {
  const key = (end) => `ghp_${'a1B2c3D4'.repeat(4)}${end}xyz`;
  const { output } = createGuardPipeline().guardToolOutput({ output: { [key('a')]: 1, [key('b')]: 2, other: 3 } });
  assert.deepEqual(output, { '[GITHUB_PAT_REDACTED]': 1, '[GITHUB_PAT_REDACTED]_2': 2, other: 3 });
});

test('Ordinary fields stay as they are, and the settings count for named values as well', () => {
  const guard = createGuardPipeline();
  for (const ordinary of [
    { password: '' }, { password: '********' }, { password: 'string' }, { password: null }, { password: '<your password>' }, { password: '${DB_PASSWORD}' },
    { password: 'must be at least 8 characters' }, { password: 'Enter your password' }, { password: '[PASSWORD_REDACTED]' }, { password: { type: 'string', minLength: 8 } },
    { type: 'password' }, { name: 'password', value: 'on' }, { token_count: 12 }, { max_tokens: 1000, prompt_tokens: 3 }, { required: ['password', 'api_key'] },
    { apiKey: 'OPENAI_API_KEY' }, { apiKey: '${OPENAI_API_KEY}' }, { API_KEY: '{{ vault.api_key }}' }, { privateKey: '/home/ann/.ssh/id_ed25519' }, { privateKey: '~/.ssh/deploy' },
    { PRIVATE_KEY: 'C:\\keys\\deploy.key' }, { key: 'Enter' }, { primaryKey: 'customer_identifier' }, { monkey: 'a long tail and a banana' }, { keyword: 'guard rails for agents' },
    { path: 'src/index.ts', limit: 40 }, { command: 'npm test -- --watch=false' }, { old_string: 'const a = 1;', new_string: 'const a = 2;' }, { url: 'https://example.com/docs?page=2' },
    { pattern: 'password|token', path: 'src' }, { title: 'Reset the password', body: 'The link is valid for an hour.' }, { selector: '#password', text: 'Sign in' },
  ]) {
    assert.deepEqual(guard.guardToolOutput({ output: ordinary }).output, ordinary);
    assert.equal(guard.guardToolOutput({ output: ordinary }).decision, 'allow', JSON.stringify(ordinary));
    assert.equal(guard.guardToolCall({ toolName: 'some_tool', args: ordinary }).decision, 'allow', JSON.stringify(ordinary));
  }
  const given = { password: named.password[0] };
  const policy = (lines) => createGuardPipeline({ policy: `---\nguards_spec: "1.0"\n${lines}---\n` });
  assert.equal(policy('pii_redaction:\n  allowlist:\n    - correct-horse-9xyz\n').guardToolOutput({ output: given }).decision, 'allow');
  assert.equal(policy('pii_redaction:\n  enabled: false\n').guardToolOutput({ output: given }).decision, 'allow');
  const dry = policy('mode: dry-run\n').guardToolOutput({ output: given });
  assert.deepEqual([dry.decision, dry.output], ['flag', given]);
});

test('A value with line breaks is taken out whole, and labels, messages and rules under the name of a password stay', () => {
  const policy = (action) => createGuardPipeline({ policy: `---\nguards_spec: "1.0"\nboundaries:\n  tool_call: ${action}\n---\n` });
  for (const [name, value, category] of [
    ['password', `line1Secret\n${'line2'}Secret`, 'PASSWORD'], ['API_KEY', `tab\tSecr${'et99x'}`, 'ENV_SECRET_ASSIGNMENT'],
    ['privateKey', `MIIEvQIBADANBgkqhkiG9w0B\n${'AQEFAASCBKcwggSj'}AgEA1234`, 'ENV_SECRET_ASSIGNMENT'],
  ]) {
    assert.deepEqual(policy('redact').guardToolCall({ toolName: 't', args: { [name]: value } }).args, { [name]: `[${category}_REDACTED]` });
    assert.equal(redactOnePass(JSON.stringify({ [name]: value })), JSON.stringify({ [name]: `[${category}_REDACTED]` }));
  }
  for (const args of [
    { errors: { password: ['is invalid'] } }, { password: ['has already been used', 'is too short'] }, { password: ['user', 'admin_user'] }, { password: ['password.too_short'] },
    { password: 'is invalid' }, { password: 'Wrong password' }, { password: 'has already been used' },
    { translations: { password: 'Mot de passe' } }, { translations: { password: 'Passwort' } }, { translations: { apiKey: 'API-Schlüssel' } }, { errors: { password: 'must contain a digit' } },
    { errors: { password: ['パスワードが一致しません'] } }, { selectors: { password: 'input[type=password]' } }, { selectors: { password: '#login-password' } }, { rules: { password: 'required|min:8' } },
    { patterns: { password: '^.{8,64}$' } }, { password: 'the cat is on my roof' }, { labels: { password: 'Password*', resetPassword: 'Zurücksetzen!' } }, { labels: { password: '密码（必填，8位）' } },
    { columns: { password: 'varchar(255)' } }, { rules: { password: 'min:8,max:64' } }, { errors: { password: 'ERR_PASSWORD_422' } }, { testIds: { password: 'login-password-input-1' } },
    { selectors: { password: 'input#password' } }, { password: 'env:DB_PASSWORD_2' }, { password: 'ssm:/prod/db/password1' }, { apiKey: 'x-api-key-2024-10' }, { data: [{ secretKey: 'db-password-v2' }] },
    { privateKey: 'certs/server2.key' }, { accessToken: 'ACCESS_TOKEN_V2' },
  ]) {
    assert.equal(policy('block').guardToolCall({ toolName: 't', args }).decision, 'allow', JSON.stringify(args));
    assert.deepEqual(createGuardPipeline().guardToolOutput({ output: args }).output, args);
  }
});

test('Every function that the library exports stands in its types', () => {
  const read = (file) => fs.readFileSync(new URL(`../packages/guards-cli/${file}`, import.meta.url), 'utf8');
  const names = Array.from(read('guards-core.mjs').matchAll(/^export (?:async )?function\*? (\w+)/gm), (m) => m[1]);
  assert.ok(names.length > 30);
  for (const file of ['guards-core.d.mts', 'guards-core.d.ts']) for (const name of names) assert.match(read(file), new RegExp(`^export declare (?:async )?function\\*? ${name}\\b`, 'm'), `${name} in ${file}`);
});

test('guardToolCall takes the arguments as text or as an object, and finds the file under any name', () => {
  const guard = createGuardPipeline({ repoRoot: '/work/app' });
  const decide = (args: any, toolName: string = 'read_file') => guard.guardToolCall({ toolName, args });
  for (const args of [
    { path: '.env' }, { file: '.env' }, { filename: '.env' }, { paths: ['a.txt', '.env'] }, { path: ['.env'] }, { source: '.env', destination: 'x' }, { files: [{ name: '.env' }] },
    { command: 'cat .env' }, { cmd: ['cat', '.env'] }, { uri: 'file:/a/.env' }, { url: 'file:///work/app/%2eenv' }, { absolute_path: '/work/app/.env' },
  ]) {
    for (const given of [args, JSON.stringify(args)]) {
      const result = decide(given);
      assert.deepEqual([result.decision, result.reasonCode], ['block', 'GUARDS_DENY_PATH'], JSON.stringify(given));
      assert.equal(result.args, given);
    }
  }
  for (const args of [
    { path: 'README.md' }, { path: '.env.example' }, { query: '.env' }, { path: 'notes.txt', content: '.env' }, { command: 'grep -n ".env" README.md' }, { command: 'echo .env >> .gitignore' },
    { url: 'https://example.com/.env' }, { title: '.env', body: 'The .env file is missing' }, { old_string: '.env', new_string: '.env.local', path: 'README.md' },
  ]) for (const given of [args, JSON.stringify(args)]) assert.equal(decide(given).decision, 'allow', JSON.stringify(given));
  for (const tool of ['write_file', 'update_file', 'append_file']) assert.equal(decide('{"file":"GUARDS.md"}', tool).reasonCode, 'GUARDS_SELF_PROTECTED_PATH', tool);
  assert.equal(decide({ command: 'cat GUARDS.md' }, 'edit').decision, 'allow');
  assert.equal(decide('{"password":"correct-horse-9xyz"}', 'log_in').decision, 'block');
});

test('A login value that ends in = is taken out, and the sentence goes on', () => {
  const login = `dXNlcjpwYXNzd29y${'ZDEyMw'}`;
  for (const value of [`${login}==`, `${login}=`, `${'aB3dE6gH9j'.repeat(300)}==`]) {
    for (const after of ['. Then go on', ', then', '', '\nAccept: */*']) sameInPieces(`Use Authorization: Basic ${value}${after}`, `Use Authorization: Basic [API_KEY_REDACTED]${after}`);
  }
  for (const text of ['Basic configuration-options=foo', 'AuthType=Basic ConnectionTimeout=30', 'the Bearer of news']) sameInPieces(text, text);
});

test('A long value behind the name of a secret is taken out to its end', () => {
  for (const [before, after, category] of [
    ['MY_ACCESS_TOKEN=', '\nPORT=3000', 'ENV_SECRET_ASSIGNMENT'], ['API_KEY="', '", next', 'ENV_SECRET_ASSIGNMENT'], ['aws_session_token=', '\nPORT=3000', 'AWS_KEY'], ["AWS_SESSION_TOKEN: '", "'", 'AWS_KEY'],
    ['AWS_SECRET_ACCESS_KEY=', ' end', 'AWS_KEY'], ['ACCESS_TOKEN=', '; done', 'ENV_SECRET_ASSIGNMENT'],
  ]) {
    for (const length of [250, 600, 3000]) {
      const text = `${before}${'Zx9'.repeat(length / 3)}${after}`;
      assert.equal(redactOnePass(text), `${before}[${category}_REDACTED]${after}`);
      for (const size of [1, 16, 0]) assert.equal([...guardStreamSync(inPieces(text, size))].join(''), `${before}[${category}_REDACTED]${after}`, `${before} ${length} characters`);
    }
  }
  for (const size of [1, 64, 0]) assert.equal([...guardStreamSync(inPieces(`ACCESS_TOKEN=${signInToken(3000)}.x:y, next`, size))].join(''), 'ACCESS_TOKEN=[JWT_BEARER_REDACTED], next');
});

// Made-up key text. The first line is written in two parts, like the keys above.
const FIRST = `-----BEGIN ${'RSA PRIVATE KEY-----'}`;
const LAST = FIRST.replace('BEGIN', 'END');
const keyText = (lines) => Array.from({ length: lines }, (_, i) => 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD1+/9x'.slice(i % 9).padEnd(64, 'aB3d')).join('\n');
const sameInPieces = (text: string, expected: string): void => {
  assert.equal(redactOnePass(text), expected);
  assert.equal(redactOnSite(text), expected);
  assert.equal(runAgentosGuardStream(text, '16-byte').guardedOutput, expected);
  for (const size of [1, 16, 64, 0]) assert.equal([...guardStreamSync(inPieces(text, size))].join(''), expected, `in pieces of ${size || 'many sizes'}`);
};
test('A text that only speaks of the first line of a private key keeps what follows', () => {
  const rest = `Then run step two: npm start. ${'Here is the rest of the long answer. '.repeat(40)}`;
  for (const text of [
    `Your file has to begin with ${FIRST} on a line of its own. ${rest}`,
    `It starts with ${FIRST} and ends with ${LAST}. ${rest}`,
    `if (text.includes('${FIRST}')) {\n  return true;\n}\nexport const isReady = checkTheCertificateOfTheServer();\n${rest}`,
    `Look for\n${FIRST}\nin the file. ${rest}`, `The file is missing its ${FIRST}`, `grep -l "${FIRST}" /etc/ssl/private/server.key\n${rest}`,
  ]) sameInPieces(text, text);
});
test('A private key is taken out in every form it is written in, also without its last line', () => {
  const key = `${FIRST}\n${keyText(25)}\n${LAST}`;
  const gone = '[PEM_PRIVATE_KEY_REDACTED]';
  for (const [text, expected] of [
    [`a ${key} b`, `a ${gone} b`], [JSON.stringify({ key }), `{"key":"${gone}"}`], [`> ${key.replaceAll('\n', '\n> ')}\nb`, `> ${gone}\nb`], [key.replaceAll('\n', ' '), gone], [key.replaceAll('\n', ''), gone],
    [key.split('\n').map((line, i) => `${String(i + 1).padStart(6)}\t${line}`).join('\n'), `     1\t${gone}`], [`${FIRST}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n${key.slice(FIRST.length + 1)}`, gone], [key.replaceAll('\n', '\r\n'), gone],
    [`'${key.split('\n').join("\\n' +\n  '")}'`, `'${gone}'`], [`${FIRST}\nabc\n${LAST} b`, `${gone} b`], [`${FIRST}\n${keyText(3)}\n${'log line number\n'.repeat(1200)}`, gone],
    [`First comes ${FIRST} alone. ${'word '.repeat(60)}${key} b`, `First comes ${FIRST} alone. ${'word '.repeat(60)}${gone} b`],
  ]) sameInPieces(text, expected);
});

test('A private key is taken out behind tags, colours, code and what a log puts in front of each line', () => {
  const lines = (count) => `${FIRST}\n${keyText(count)}\n${LAST}`.split('\n');
  const time = '2026-12-31T10:00:00.000Z';
  const forms = {
    spans: (key) => `<pre>${key.map((line) => `<span>${line}</span>`).join('\n')}</pre>`,
    paragraphs: (key) => key.map((line) => `<p>${line}</p>`).join('\n'),
    cells: (key) => key.map((line, i) => `<tr><td class="blob-num" data-line-number="${i + 1}"></td><td class="blob-code"><span class="string">${line}</span></td></tr>`).join('\n'),
    colours: (key) => key.map((line) => `\x1b[32m${line}\x1b[0m`).join('\n'),
    numbers: (key) => key.map((line, i) => `\x1b[38;5;238m   ${i + 1}\x1b[0m   \x1b[38;5;231m${line}\x1b[0m`).join('\n'),
    log: (key) => key.map((line) => JSON.stringify({ level: 'info', ts: time, msg: line })).join('\n'),
    'long log': (key) => key.map((line) => `${time} app-deployment-7d9f8c6b5-x2x4z container=api level=info logger=com.example.config msg=${line}`).join('\n'),
    'a call for each line': (key) => key.map((line) => `sb.AppendLine("${line}");`).join('\n'),
    'a sum': (key) => key.map((line) => `s += "${line}";`).join('\n'),
    sql: (key) => key.map((line) => `'${line}' || chr(10) ||`).join('\n'),
    entities: (key) => key.join('&#10;'),
    semicolons: (key) => key.join(';'),
    'short lines': (key) => [key[0], ...key.slice(1, -1).join('').match(/.{1,10}/g), key.at(-1)].join('\n'),
    'JSON in JSON': (key) => JSON.stringify(JSON.stringify({ key: [key[0], 'Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,00', '', ...key.slice(1)].join('\n') })),
    'found by grep': (key) => [key[0], 'Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,00', '', ...key.slice(1)].map((line, i) => `${i + 1}:${line}`).join('\n'),
  };
  for (const [name, form] of Object.entries(forms)) {
    const text = `a ${form(lines(name === 'spans' ? 30 : 4))} b`;
    const clean = `${text.slice(0, text.indexOf(FIRST))}[PEM_PRIVATE_KEY_REDACTED]${text.slice(text.indexOf(LAST) + LAST.length)}`;
    assert.equal(redactOnePass(text), clean, name);
    sameInPieces(text, clean);
  }
});
test('Other long text near a mention of the first line is no private key', () => {
  const rest = `Then run step two: npm start. ${'Here is the rest of the long answer. '.repeat(60)}`;
  const line = 'MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ';
  for (const text of [
    `The file holds "${FIRST}", the other one:\n-----BEGIN CERTIFICATE-----\n${line}\n${line}\n-----END CERTIFICATE-----\n${rest}`,
    `"${FIRST}"\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDw4oaf3dE4kSqRSZ8fFqM2BZ3dXkL9mPqRsTuVwXyZ ann\n${rest}`,
    `"${FIRST}"\n<script integrity="sha512-v2+R0p4HqL9mX7tW3kY8nF1cZ6bJ5dE0gA4sV9uP2wQ8rK3jM7xT1yC5vN6hB4lD9fG2sA8kW1pQ3rT5uV7xYz=="></script>${rest}`,
    `Error: expected ${FIRST}\n${'    at parse (/Users/ann/Projects/MyApp2/src/features/signIn/tokens.ts:12:3)\n'.repeat(4)}${rest}`,
    `grep -rl "${FIRST}"\n/usr/local/share/company2/certs/archive/server\n/home/ann2/projects/app/config/keys/old/deploy\n${rest}`,
    `if (!key.startsWith('${FIRST}') || !key.endsWith('${LAST}')) throw new Error('no key');\n${rest}`,
  ]) sameInPieces(text, text);
  sameInPieces(`Sign with the key (${FIRST}) and you get ${signInToken(100)}. ${rest}`, `Sign with the key (${FIRST}) and you get [JWT_BEARER_REDACTED]. ${rest}`);
});

test('Responses: every event that repeats the text is looked through, also when the answer was cut off or failed', async () => {
  const text = cut.join('');
  const response = { status: 'x', instructions: `say ${whole}`, output: [{ type: 'message', content: [{ type: 'output_text', text }] }] };
  for (const last of [
    ...['completed', 'incomplete', 'failed', 'cancelled'].map((name) => ({ type: `response.${name}`, response })),
    { type: 'response.output_item.done', item: response.output[0] }, { type: 'response.content_part.done', part: response.output[0].content[0] },
  ]) {
    const out = await readEvents([
      { type: 'response.created', response }, { type: 'response.in_progress', response }, { type: 'response.output_item.added', item: { type: 'message', content: [] } },
      { type: 'response.content_part.added', part: { type: 'output_text', text: whole } }, ...cut.map((delta) => ({ type: 'response.output_text.delta', item_id: 'a', delta })), last,
    ]);
    assert.ok(!JSON.stringify(out).includes(half[1].slice(0, 15)) && !JSON.stringify(out).includes(half[1].slice(15)), `${last.type}: ${JSON.stringify(out)}`);
    assert.equal(out.filter((e) => e.delta !== undefined).map((e) => e.delta).join(''), 'note [GITHUB_PAT_REDACTED] end');
    assert.equal(out.at(-1).type, last.type);
  }
});

test('A long list of addresses takes time in step with its length, and overlaps are settled as before', () => {
  const list = (count) => Array.from({ length: count }, (_, i) => `550e8400-e29b-41d4-a716-${String(i).padStart(12, '0')},ann${i}@acme.io,1.2.3`).join('\n');
  const time = (text) => {
    const start = performance.now();
    assert.ok(!redactOnePass(text).includes('@acme.io'));
    return performance.now() - start;
  };
  time(list(2000));
  const [short, long] = [time(list(5000)), time(list(40000))];
  assert.ok(long < 30 * Math.max(short, 5), `5,000 lines took ${short} ms and 40,000 took ${long} ms`); // eight times the lines, and 64 times the work if each is compared with all
  assert.equal(redactOnePass(`a 550e8400-e29b-41d4-a716-446655440000 b https://ann:WinterOrbit9472@acme.io/x c ann@acme.io d v1.2.3 e 10.20.30.40`), 'a 550e8400-e29b-41d4-a716-446655440000 b [DATABASE_URI_REDACTED] c [EMAIL] d v1.2.3 e [IP_ADDRESS]');
});

test('Addresses of a database with a password, and keys of OpenRouter', () => {
  const word = `S3cretPassw${'0rd'}`;
  for (const address of [`redis://:${word}@cache:6379/0`, `redis://:${word}@db`, `postgres://app:${word}@db`, `redis://:${'correct-horse'}-battery@cache:6379`, `redis://:${'correct'}horse@cache`, `postgresql+psycopg2://app:${word}@db/app`, `mysql+pymysql://u:${word}@db.internal/app`, `mongodb+srv://u:${word}@c.acme.io/x`]) {
    sameInPieces(`URL=${address} next`, 'URL=[DATABASE_URI_REDACTED] next');
  }
  sameInPieces(`key sk-${'or-v1-'}${'0123456789abcdef'.repeat(4)} next`, 'key [API_KEY_REDACTED] next');
  for (const text of ['redis://cache:6379/0', 'postgres://localhost/app', 'http://localhost:3000/@scope/pkg', 'https://example.com:8443/a@b', 'redis://:@cache', 'redis://:${REDIS_PASSWORD}@redis:6379', 'redis://:changeme123@redis:6379', 'redis://:redis-password@cache', 'redis://:your_password_here@cache', 'redis://:REDIS_PASSWORD@cache', 'postgresql+psycopg2://superset:superset@db/x', 'postgresql+asyncpg://{user}:{key_1}@{host}/app']) sameInPieces(text, text);
});

test('Ordinary rows of numbers, counts of files, versions and addresses of Git stay as they are', () => {
  const git = ['git', 'github.com'].join('@');
  for (const text of [
    'batch sizes: 256 512 1024 2048', '--sizes 256 512 1024', 'Use context sizes 256 512 1024 for each model.', 'number of tokens: 256 512 1024', 'text sizes 256 512 1024', '800 600\n2026 1080', '256\n512\n1024', '[256, 512, 1024]',
    '256 GB USB Drive', 'Found 3 files in Google Drive', '5 files saved to Drive', '7 Steps to Lead the Way', '2 files moved to Shared Drive',
    `"resolved": "git+ssh://${git}/acme/tool.git#0123456789abcdef0123456789abcdef01234567"`, `${git}:a/b.git`, `ssh://${git}:22/a/b.git`,
    'v1.2.3-beta.1+10.0.0.1', 'run 2026-12-31-20-02-02.log', ['icon', '2x.avif'].join('@'), 'https://example.com/u/johnny/', 'src/u/helpers',
  ]) sameInPieces(text, text);
  const mail = ['jane.roe', 'acme-mail.com'].join('@');
  for (const [text, expected] of [
    ['call 415 555 2671 now', 'call [PHONE] now'], ['text 415 555 2671', 'text [PHONE]'], ['my number: 415 555 2671', 'my number: [PHONE]'], ['+1 415 555 2671', '[PHONE]'], ['(415) 555-2671', '[PHONE]'], ['415-555-2671', '[PHONE]'],
    ['12 Oak Drive', '[STREET_ADDRESS]'], ['1600 Amphitheatre Way, Suite 4', '[STREET_ADDRESS]'], ['9 Elm Court', '[STREET_ADDRESS]'], ['55 main St', '[STREET_ADDRESS]'],
    [`ssh://${mail}/x`, 'ssh://[EMAIL]/x'], [`write to ${mail}`, 'write to [EMAIL]'], ['00-1A-2B-3C-4D-5E', '[MAC_ADDRESS]'],
    ['https://www.reddit.com/u/johnny_d', 'https://www.reddit.com/[SOCIAL_HANDLE]'], ['u/johnny_d said', '[SOCIAL_HANDLE] said'],
  ]) sameInPieces(text, expected);
});

test('A refusal or a thought that comes with the end of an answer keeps its own order', async () => {
  const text = `I cannot help with that request. ${'It asks me to do something that I am not able to do for anybody, whoever they are. '.repeat(5)}You can ask me for something else.`;
  for (const field of ['refusal', 'reasoning', 'reasoning_content', 'content']) {
    for (const cut of [[text], text.match(/.{1,10}/gs)]) {
      const out = await readEvents([...cut.map((piece, i) => ({ id: 'x', choices: [{ index: 0, delta: { [field]: piece }, finish_reason: i === cut.length - 1 ? 'stop' : null }] }))]);
      assert.equal(out.map((e) => e.choices?.[0]?.delta?.[field] ?? '').join(''), text, `${field} in ${cut.length} events`);
    }
  }
});

test('A whole number that JavaScript would round passes the guarded fetch as it was written', { skip: typeof JSON.rawJSON !== 'function' }, async () => {
  const mail = ['jane.roe', 'acme-mail.com'].join('@');
  let sent = '';
  const guarded = createGuardedFetch({ fetch: async (_, init) => { sent = init.body; return new Response(`{"revision":9007199254740993,"price":1.5,"message":"write to ${mail}"}`, { headers: { 'content-type': 'application/json' } }); } });
  const answer = await guarded('https://example.invalid/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: `{"seed":9007199254740993,"messages":[{"role":"user","content":"I am ${mail}"}]}` });
  assert.equal(await answer.text(), '{"revision":9007199254740993,"price":1.5,"message":"write to [EMAIL]"}');
  assert.ok(sent.includes('"seed":9007199254740993') && !sent.includes(mail), sent);
});

test('Plain text that is held back goes out before the event that ends the answer, and a ping does not cut a key in two', async () => {
  const through = async (body) => {
    const guarded = createGuardedFetch({ fetch: async () => new Response(body, { headers: { 'content-type': 'text/event-stream' } }) });
    return (await guarded('https://example.invalid/')).text();
  };
  const body = 'event: delta\ndata: hello\n\nevent: done\ndata: {"done":true}\n\n';
  assert.equal(await through(body), body);
  const key = `ghp_${'a1B2c3D4'.repeat(5).slice(0, 36)}`;
  const out = await through(`event: delta\ndata: the key is ${key.slice(0, 20)}\n\nevent: ping\ndata: {"type":"ping"}\n\nevent: delta\ndata: ${key.slice(20)}\n\nevent: done\ndata: {"done":true}\n\n`);
  assert.ok(out.includes('the key is [GITHUB_PAT_REDACTED]') && !out.includes(key.slice(4, 20)) && out.indexOf('REDACTED') < out.indexOf('"done"'), out);
});

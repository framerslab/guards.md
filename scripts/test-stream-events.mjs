import assert from 'node:assert/strict';
import test from 'node:test';
import { createGuardPipeline, createSseGuardTransformStream, redactOnePass } from '../packages/guards-cli/guards-core.mjs';
import worker from '../site/_worker.js';
import { redactOnePass as redactOnSite, runAgentosGuardStream } from '../site/tier0-engine.js';

async function readEvents(events, ending = '\n\n') {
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
  return output.trim().split('\n\n').map(frame => JSON.parse(frame.slice('data: '.length)));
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

const gemini = (parts, finishReason) => ({ candidates: [{ index: 0, content: { role: 'model', parts }, finishReason }] });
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

for (const style of ['placeholder', 'category-tag', 'indexed-placeholder', 'mask', 'hash']) {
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

test('Text in place of an object is refused or looked at, never let through', async () => {
  const guard = createGuardPipeline();
  assert.throws(() => guard.guardToolCall('read_file', { path: '.env' }), /takes an object/);
  await assert.rejects(() => guard.guardMemoryWrite('bob@acme.com'), /takes an object/);
  assert.equal(guard.guardToolOutput('ask bob@acme.com').text, 'ask [EMAIL]');
});

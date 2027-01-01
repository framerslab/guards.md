// Exercise the deployed entry points in memory. No server, assets or network needed.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import worker from '../../site/_worker.js';
import * as editor from '../../site/editor/policy.js';
import { changeSetting } from '../../site/editor/settings.js';
import * as reader from '../../site/editor/reader.js';
import * as demo from '../../site/tier0-engine.js';
import { compilePolicyFromPrompt, serializeGuardsPolicy, STARTER_TEMPLATES } from '../../site/guards-compiler.js';
import * as core from '../../packages/guards-cli/guards-core.mjs';

const read = path => readFileSync(new URL('../../' + path, import.meta.url), 'utf8');
const cases = JSON.parse(read('conformance/guards-md-v1/fixtures.json'));
const file = settings => '---\nguards_spec: 1.0\n' + settings + '\n---\n';
async function post(route, data, status = 200) {
  const response = await worker.fetch(new Request('https://www.guards.md' + route, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: data instanceof Uint8Array ? data : JSON.stringify(data),
  }), {});
  assert.equal(response.status, status, route);
  return response.json();
}
const validate = markdown => post('/api/v1/validate', { markdown });
async function tool(name, args) {
  const reply = await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } });
  return reply.result.structuredContent;
}

for (const id of ['valid-deny-paths-at-the-top', 'valid-redaction', 'valid-deny-paths-empty']) {
  test('worker and editor round trip ' + id, async () => {
    const { markdown } = cases.parseValid.find(c => c.id === id);
    const first = await validate(markdown);
    assert.equal(first.valid, true, first.error);
    const parsed = editor.parseEditableGuardsPolicy(markdown);
    assert.deepEqual(first.policy, parsed.policy);
    const saved = serializeGuardsPolicy(parsed.policy, '');
    const second = await validate(saved);
    assert.equal(second.valid, true, second.error);
    assert.deepEqual(second.policy.denyPaths, first.policy.denyPaths);
    if (id === 'valid-deny-paths-empty') assert.deepEqual(second.policy.denyPaths, []);
  });
}

test('compile and validate only write current settings', async () => {
  const prompt = 'A writing project';
  const result = await post('/api/v1/compile', { prompt });
  assert.equal(result.markdown, compilePolicyFromPrompt(prompt).markdown);
  assert.match(result.markdown, /^  memory_write: redact$/m);
  for (const markdown of [result.markdown, ...STARTER_TEMPLATES.map(t => t.guardsMd)]) {
    assert.match(markdown, /^deny_paths:/m);
    if (markdown === result.markdown) assert.match(markdown, /^redaction:/m);
    assert.doesNotMatch(markdown, /pii_redaction|premise_guard|verify_and_redact/);
    core.parseGuardsFile(markdown, { onWarning: assert.fail });
    const checked = await validate(markdown);
    assert.equal(checked.valid, true, checked.error);
    assert.deepEqual(checked.warnings ?? [], []);
  }
  const old = await validate(file('boundaries:\n  memory_write: verify_and_redact'));
  assert.equal(old.policy.boundaries.memory_write, 'redact');
  assert.ok(old.warnings.some(message => message.includes('verify_and_redact')));
});

test('the worker requires literal fences and a single initial BOM', async () => {
  const text = file('deny_paths: []');
  for (const bad of ['\uFEFF\uFEFF' + text, '\n' + text, text.trimEnd() + ' ', text.replace('[]', '[]\0')]) {
    assert.equal((await validate(bad)).valid, false);
  }
  assert.equal((await validate('\uFEFF' + text)).valid, true);
});

test('site schemas reflect the reader and the published copies match', () => {
  for (const name of ['guards-md-v1', 'guards.policy', 'custom-detectors-v1']) {
    const path = 'schemas/' + name + '.schema.json';
    assert.equal(read('site/' + path), read(path));
    if (name === 'custom-detectors-v1') continue;
    const { properties } = JSON.parse(read(path));
    const pattern = new RegExp(properties.deny_paths.items.pattern);
    assert.equal(pattern.test('note{draft}.txt'), false);
    assert.equal(pattern.test('app/[id]/file'), true);
    assert.doesNotMatch(read(path), /"uniqueItems"/);
    assert.deepEqual(properties.guards_spec.enum ?? [properties.guards_spec.const], name === 'guards-md-v1' ? ['1.0', '1.1'] : ['1.0']);
  }
});

test('prefix minimum depends on the prefix', () => {
  const schema = JSON.parse(read('schemas/custom-detectors-v1.schema.json'));
  const minimum = schema.properties.detectors.items.properties.min_len;
  for (const [prefix, length] of [['hue_', 8], ['longname_', 13]]) {
    const config = { custom_detectors_spec: '1.0', detectors: [{ id: 'COLOR_WORD', kind: 'prefix', prefix }] };
    for (const api of [core, demo]) assert.equal(api.validateCustomDetectorsConfig(config).detectors[0].minLen, length);
  }
  assert.equal(minimum.default, undefined);
  assert.match(minimum.description, /8.*4/);
});

test('request policies add paths and cannot change MCP defaults', async () => {
  const markdown = '---\nguards_spec: 2.0\nmode: dry-run\ndeny_paths: [ledger.csv]\n---';
  for (const path of ['ledger.csv', '.env']) {
    assert.equal((await tool('guards_check_path', { path, markdown })).denied, true);
  }
  assert.equal((await tool('guards_redact', { text: 'test@company.org', markdown })).redactedText, '[EMAIL]');
  assert.equal((await tool('guards_validate', { markdown })).valid, false);
  assert.equal((await tool('guards_check_path', { path: 'x', markdown: file('deny_paths: [/]') })).ok, false);
});

test('invalid direct patterns give input errors, including after a match', async () => {
  const args = { path: 'x', denyPaths: ['x', '/'] };
  assert.throws(() => editor.matchDenyPath(args.path, args.denyPaths), readerError);
  assert.equal((await post('/api/v1/check-path', args, 422)).ok, false);
  assert.equal(editor.matchDenyPath(Buffer.from('caf\xe9/.env', 'latin1'), ['**/.env']), true);
});
function readerError(error) { return error.name === 'GuardsPolicyParseError'; }

test('unknown version takes precedence and reports its own line', () => {
  assert.throws(() => reader.parseGuardsPolicy('---\nother: no\nguards_spec: 1.2\n---'), {
    message: 'GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program',
  });
  assert.equal(reader.parseGuardsPolicy(file('issuer: "  Example Lab  "')).issuer, '  Example Lab  ');
  for (const name of ['redaction', 'pii_redaction']) {
    assert.throws(() => reader.parseGuardsPolicy(file(name + ':\n  unknown: true')), new RegExp('under ' + name));
  }
});

test('a copied child joins without a folder and keeps the parent settings', () => {
  const parent = reader.parseGuardsPolicy('{"guards_spec":"1.0","deny_paths":[]}');
  const child = core.parseGuardsFile(file('mode: dry-run\ndeny_paths: [x]'));
  for (const copy of [{ ...child }, structuredClone(child)]) {
    const joined = reader.mergeGuardsPolicies(parent, copy);
    assert.equal(joined.mode, 'enforce');
    assert.deepEqual(joined.piiRedaction.denyPaths, ['**/x']);
  }
});

test('a denylist term survives every cut including between surrogate halves', () => {
  for (const term of ['🌿'.repeat(33), '🌿 '.repeat(31) + '🌿🌿', 'two words '.repeat(10) + 'end']) {
    const limit = term.startsWith('🌿') ? 64 : 128;
    const parsed = editor.parseEditableGuardsPolicy(file(`redaction:\n  holdback_chars: 64\n  max_token_chars: ${limit}\n  denylist: ["${term}"]`));
    assert.equal(parsed.ok, true, parsed.error);
    const text = 'start ' + term + ' end';
    for (let i = 0; i <= text.length; i++) {
      const parts = [text.slice(0, i), text.slice(i)];
      const result = demo.runAgentosGuardStream(parts, 'provided', parsed.policy);
      assert.equal(result.chunkCount, parts.length);
      assert.equal(result.guardedOutput, 'start [CUSTOM_DENYLIST_REDACTED] end', 'cut ' + i);
    }
  }
});

test('category aliases, password detection and the memory preview', () => {
  const text = 'test@company.org';
  assert.equal(demo.redactOnePass(text, { style: 'category-tag' }), '[EMAIL]');
  const parsed = editor.parseEditableGuardsPolicy(file('redaction:\n  categories: [ENV_SECRET_ASSIGNMENT]'));
  assert.deepEqual(parsed.policy.categories, ['ENV_SECRET_ASSIGNMENT']);
  assert.match(demo.redactOnePass('password=' + 'sample'.repeat(3), parsed.policy), /\[PASSWORD_REDACTED\]/);
  for (const mode of ['dry-run', 'enforce']) {
    const options = editor.parseEditableGuardsPolicy(file('mode: ' + mode + '\nboundaries:\n  memory_write: block')).policy;
    for (const [input, blocked] of [[text, true], ['clean', false]]) {
      const preview = demo.runAgentosGuardStream(input, 'full', options);
      assert.equal(preview.wouldBlockMemoryWrite, blocked);
      assert.equal(preview.allowMemoryWrite, mode === 'dry-run' || !blocked);
    }
  }
});

test('file bytes must be UTF-8 all the way through the body', async () => {
  const text = file('deny_paths: []');
  const bytes = Buffer.from(text);
  assert.equal(editor.parseEditableGuardsPolicy(editor.decodeFile(Buffer.from(text, 'utf16le'))).ok, false);
  for (const [data, line] of [[Buffer.from('\uFEFF' + text, 'utf16le'), 1], [Buffer.concat([bytes.subarray(0, 5), Buffer.of(255)]), 2],
    [Buffer.concat([bytes, Buffer.of(255)]), 5]]) {
    assert.throws(() => editor.decodeFile(data), { name: 'GuardsPolicyParseError', line });
  }
  const invalidJson = Buffer.concat([Buffer.from('{"markdown":"'), Buffer.of(255), Buffer.from('"}')]);
  assert.equal((await post('/api/v1/validate', invalidJson, 400)).ok, false);
});

// Fixtures describe the fields that matter for each case. Compare the complete
// policy with core as well, so a default cannot drift unnoticed.
function checkFields(actual, expected, id) {
  for (const [key, value] of Object.entries(expected)) {
    if (value && typeof value === 'object' && !Array.isArray(value)) checkFields(actual[key], value, id);
    else assert.deepEqual(actual[key], value, id + ' ' + key);
  }
}
const { parseValid, parseInvalid, mergeMonotonic, denyPathCases, streamingVectors, convertGuardrailsCases } = cases;
test('worker, editor and core read ' + parseValid.length + ' files', async () => {
  for (const { id, markdown, expected } of parseValid) {
    const policy = reader.parseGuardsFile(markdown);
    assert.deepEqual(policy, core.parseGuardsFile(markdown), id);
    checkFields(policy, expected, id);
    const parsed = demo.parseEditableGuardsPolicy(markdown);
    assert.equal(parsed.ok, true, id);
    assert.deepEqual((await validate(markdown)).policy, parsed.policy, id);
    const saved = serializeGuardsPolicy(parsed.policy, parsed.policy.markdownBody);
    const reread = core.parseGuardsFile(saved, { onWarning: assert.fail });
    assert.deepEqual(reread.boundaries, policy.boundaries, id);
    assert.deepEqual(reread.piiRedaction.denyPaths, policy.piiRedaction.denyPaths, id);
  }
});

test('worker and editor refuse ' + parseInvalid.length + ' files', async () => {
  for (const { id, markdown } of parseInvalid) {
    assert.equal((await validate(markdown)).valid, false, id);
    assert.equal(editor.parseEditableGuardsPolicy(markdown).ok, false, id);
    assert.throws(() => core.parseGuardsFile(markdown), readerError, id);
  }
});

test('join ' + mergeMonotonic.length + ' subfolder files', () => {
  for (const { id, parentMarkdown, childMarkdown, childFolder, expected, expectedError } of mergeMonotonic) {
    const join = api => api.mergeGuardsPolicies(api.parseGuardsFile(parentMarkdown), childMarkdown, childFolder);
    if (expectedError) {
      for (const api of [reader, core]) assert.throws(() => join(api), readerError, id);
    } else {
      const joined = join(reader);
      assert.deepEqual(joined, join(core), id);
      checkFields(joined, expected, id);
    }
  }
});

test('check ' + denyPathCases.length + ' paths', async () => {
  for (const { path, patterns, denied } of denyPathCases) {
    assert.equal(demo.matchDenyPath(path, patterns), denied, path);
    assert.equal(core.matchDenyPath(path, patterns), denied, path);
    assert.equal((await post('/api/v1/check-path', { path, denyPaths: patterns })).denied, denied, path);
  }
});

test('process ' + streamingVectors.length + ' running answers with the supplied cuts', () => {
  for (const { id, payloadParts, expected } of streamingVectors) {
    const output = demo.runAgentosGuardStream(payloadParts, 'provided');
    assert.equal(output.chunkCount, payloadParts.length, id);
    assert.equal(output.guardedOutput, expected, id);
    assert.equal([...core.guardStreamSync(payloadParts)].join(''), expected, id);
  }
});

test('read ' + convertGuardrailsCases.length + ' files made by the converter', async () => {
  for (const c of convertGuardrailsCases) {
    const markdown = core.convertGuardrailsMd(c.sourceMarkdown);
    const checked = await validate(markdown);
    assert.equal(checked.valid, true, c.id);
    assert.equal(checked.policy.mode, c.expectedMode, c.id);
    assert.ok(checked.policy.markdownBody.includes(c.expectedBodyContains), c.id);
    const { denyPaths } = reader.parseGuardsFile(markdown).piiRedaction;
    for (const pattern of c.expectedDenyPathsContain ?? []) assert.ok(denyPaths.includes(pattern), c.id);
  }
});

test('the form keeps a quoted hash in the entry and only preserves real comments', () => {
  const before = file('deny_paths: ["a #b"] # keep');
  const edited = changeSetting(before, 'deny_paths', ['a #b', 'next']);
  assert.equal(edited, file('deny_paths: # keep\n  - "a #b"\n  - "next"'));
  const empty = changeSetting(edited, 'deny_paths', []);
  assert.equal(empty, file('deny_paths: [] # keep'));
  assert.deepEqual(editor.parseEditableGuardsPolicy(empty).policy.denyPaths, []);
});

test('the editor keeps the first spelling and deduplicates ordinary lists', () => {
  const source = file(`deny_paths: [docs/notes, /DOCS/notes, ./docs/notes, .ENV, .env]
pii_redaction:
  deny_paths: [.env, other]
  presets: [pii, pii]
  categories: [EMAIL, EMAIL]
  denylist: [word, word]
  vault_allow_tools:
    "mcp:lookup": [email, email]`);
  const { policy } = editor.parseEditableGuardsPolicy(source);
  assert.deepEqual(policy.denyPaths, ['docs/notes', '.ENV', 'other']);
  assert.deepEqual(policy.presets, ['pii']);
  assert.deepEqual(policy.categories, ['EMAIL']);
  assert.deepEqual(policy.denylist, ['word']);
  assert.deepEqual(policy.vaultAllowTools, { 'mcp:lookup': ['email'] });
});

test('editing preserves the spelling of quoted patterns', async () => {
  const paths = ['**/!draft', 'tab\tname', 'docs/Notes'];
  const parsed = editor.parseEditableGuardsPolicy(file('deny_paths: ["**/!draft", "tab\tname", docs/Notes, ./DOCS/notes]'));
  assert.deepEqual(parsed.policy.denyPaths, paths);
  const again = await validate(serializeGuardsPolicy(parsed.policy));
  assert.equal(again.valid, true, again.error);
  assert.deepEqual(again.policy.denyPaths, paths);
});

test('the generated browser check reads only the list of a subfolder', async () => {
  const [stamp] = /\?v=\w+/.exec(read('site/shell-check-worker.js'));
  const { runHookRuntime } = await import('../../site/shell-check.js' + stamp);
  const { diskOf, judge } = await import('../../site/shell-check-host.js' + stamp);
  const { project, examples } = await import('../../site/try-command.js' + stamp);
  const disk = diskOf({
    ...project.files,
    'public/GUARDS.md': file('mode: dry-run\nextra: ignored\ndeny_paths: [ledger.csv]'),
    'public/notes.txt': '',
    'public/ledger.csv': '',
  }, project.closed);
  for (const { command, verdict } of examples) assert.equal(judge(runHookRuntime, disk, command).verdict, verdict, command);
  assert.equal(judge(runHookRuntime, disk, 'cat public/notes.txt').verdict, 'through');
  assert.equal(judge(runHookRuntime, disk, 'cat public/ledger.csv').verdict, 'refused');
});

test('the worker compares the stream with a whole answer under the same policy', async () => {
  const text = 'test@company.org';
  for (const setting of ['mode: dry-run', 'redaction:\n  enabled: false', 'redaction:\n  categories: []']) {
    const result = await post('/api/v1/redact', { text, markdown: file(setting) });
    assert.equal(result.redactedText, text, setting);
    assert.equal(result.singlePassEquivalent, true, setting);
  }
});

test('both memory spellings give the same preview with and without the premise demo', () => {
  for (const enablePremiseGateDemo of [false, true]) {
    const preview = action => {
      const { policy } = editor.parseEditableGuardsPolicy(file('boundaries:\n  memory_write: ' + action));
      const { guardedOutput, wouldBlockMemoryWrite, allowMemoryWrite } = demo.runAgentosGuardStream(
        'As we agreed, contact test@company.org', '4-char', { ...policy, enablePremiseGateDemo });
      return { guardedOutput, wouldBlockMemoryWrite, allowMemoryWrite };
    };
    assert.deepEqual(preview('verify_and_redact'), preview('redact'));
  }
});

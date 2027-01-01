#!/usr/bin/env node
// Exercise the same SDK, command and installed check as a project uses, without a network.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CANONICAL_GUARDS_MD, GuardsPolicyParseError, createGuardPipeline, createGuardedFetch, createStreamProcessor,
  guardStreamSync, matchDenyPath, mergeGuardsPolicies, parseGuardsPolicy, policyToScanOptions, redactOnePass,
} from '../packages/guards-sdk/index.mjs';

const cli = fileURLToPath(new URL('../packages/guards-cli/guards-md.mjs', import.meta.url));
interface PolicyRunResult {
  code: number | null;
  out: string;
  stdout: string;
}

const doc = (body: string = ''): string => `---\nguards_spec: "1.0"\n${body}\n---\n`;
const paths = (policy: { piiRedaction: { denyPaths: string[] } }): string[] => policy.piiRedaction.denyPaths;

function project(t: any) {
  const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-policy-')));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const dir = path.join(home, 'shop');
  const file = (name) => path.join(dir, name);
  const put = (name, value) => {
    fs.mkdirSync(path.dirname(file(name)), { recursive: true });
    fs.writeFileSync(file(name), value);
  };
  const run = (args: string[], input?: string | Buffer, cwd: string = dir, command: string = process.execPath): PolicyRunResult => {
    const env = { ...process.env, HOME: home, USERPROFILE: home, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1' };
    for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GUARDS_REPO_ROOT', 'CLAUDE_PROJECT_DIR']) delete env[key];
    const result = spawnSync(command, args, { cwd, input, encoding: 'utf8', env, timeout: 20000 });
    if (result.error) throw result.error;
    return { code: result.status, out: result.stdout + result.stderr, stdout: result.stdout };
  };
  put('README.md', 'Hello\n');
  put('src/index.js', 'hello\n');
  ok(run(['init', '-q'], undefined, dir, 'git'));
  ok(run(['add', 'README.md', 'src'], undefined, dir, 'git'));
  const hook = (tool, input) => run([file('.guards/deny-paths-hook.mjs'), '--agent', 'claude', '--event', 'pre'],
    JSON.stringify({ hook_event_name: 'PreToolUse', cwd: dir, tool_name: tool, tool_input: input }));
  return {
    file, put, run, cmd: (...args) => run([cli, ...args]),
    read: (name) => hook('Read', { file_path: file(name) }), bash: (command) => hook('Bash', { command }),
  };
}

function ok(result: PolicyRunResult): string {
  assert.equal(result.code, 0, result.out);
  return result.out;
}

test('the public matcher agrees with each closed and open example of section 3', () => {
  const rows = [
    [['.env'], ['.env', 'app/.ENV'], ['.env.local']],
    [['secrets'], ['secrets', 'secrets/a', 'app/secrets/b/c'], ['secrets.txt']],
    [['*.pem'], ['a.pem', 'certs/b.pem'], ['a.pem.txt']],
    [['secrets/'], ['secrets/a', 'app/secrets/b/c'], ['secrets']],
    [['/config/prod.json', 'config/prod.json', './config/prod.json'], ['config/prod.json'], ['app/config/prod.json']],
    [['/secrets/'], ['secrets/a'], ['app/secrets/a', 'secrets']],
    [['config/*.json'], ['config/a.json'], ['config/b/a.json']],
    [['config/**'], ['config/a', 'config/b/c.example'], ['app/config/a', 'config']],
    [['**/keys/*.txt'], ['keys/a.txt', 'app/keys/a.txt'], ['keys/old/a.txt']],
    [['report?.csv'], ['report1.csv'], ['report10.csv']],
    [['app/[id]/key'], ['app/[id]/key'], ['app/i/key']],
  ];
  for (const [index, [patterns, closed, open]] of rows.entries()) {
    for (const pattern of patterns) {
      for (const name of [...closed, ...open]) {
        assert.equal(matchDenyPath(name, [pattern]), closed.includes(name), `row ${index + 1}, ${pattern} on ${name}`);
      }
    }
  }
});

test('a direct match validates every pattern and accepts byte paths', () => {
  for (const bad of ['/', './', '././a', '!x', '   ', 'note{draft}.txt', 'x\\y', 'x//y', 'a**b']) {
    assert.throws(() => matchDenyPath('a', ['a', bad]), GuardsPolicyParseError);
  }
  const bytes = Buffer.from('caf\xe9/.env', 'latin1');
  assert.equal(matchDenyPath(bytes, ['**/.env']), true);
  assert.equal(matchDenyPath(bytes, ['café/.env']), false);
  assert.equal(matchDenyPath(bytes, ['caf�/.env']), false);
  assert.equal(matchDenyPath('x.ſample', ['*']), true);
  assert.equal(matchDenyPath(Buffer.from('card🌿.txt'), ['card?.txt']), true);
});

test('the version comes first, then the earliest bad line', () => {
  assert.throws(() => parseGuardsPolicy('---\nno: 1\n"guards_spec": 1.2\n---'), {
    message: 'GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program',
  });
  for (const [input, line] of [
    ['---\nmode: dry-run\n---', 1], [doc('mode: dry-run\0'), 3], [doc('issuer: x # a\rb'), 3],
    [doc('bad: 1\nmode:\tbad'), 3], [doc('redaction:\n  categories:\n    - EMAIL\n    - UNKNOWN'), 6],
    [doc(`redaction:\n  denylist:\n    - x\n    - ${'z'.repeat(65)}\n  max_token_chars: 64`), 6],
    [doc('deny_paths: ["a" "b"]'), 3], [doc('deny_paths:\n  - - x'), 4],
  ] as Array<[string, number]>) assert.throws(() => parseGuardsPolicy(input), { name: 'GuardsPolicyParseError', line });
});

test('only a small x or o starts a hexadecimal or octal number', () => {
  const policy = parseGuardsPolicy(doc('issuer: 0XFF\nredaction:\n  denylist: [0Xff, 0O7, 12:30]'));
  assert.equal(policy.issuer, '0XFF');
  assert.deepEqual(policy.piiRedaction.denylist, ['0Xff', '0O7', '12:30']);
  for (const value of ['0xFF', '0xff', '0o7', '1E-1', '.inf', '.NaN']) {
    assert.throws(() => parseGuardsPolicy(doc(`deny_paths: [${value}]`)), { line: 3 });
    assert.throws(() => parseGuardsPolicy(doc(`issuer: ${value}`)), { line: 3 });
  }
});

test('quoted blanks belong to the issuer, and diagnostics use the section that was written', () => {
  assert.equal(parseGuardsPolicy(doc('issuer: "  Example Lab  "')).issuer, '  Example Lab  ');
  assert.equal(parseGuardsPolicy(doc('issuer: "a\tb\u00a0"')).issuer, 'a\tb\u00a0');
  for (const key of ['redaction', 'pii_redaction']) {
    for (const row of ['unknown: 1', 'max_token_chars: 64.0', 'categories: [UNKNOWN]']) {
      assert.throws(() => parseGuardsPolicy(doc(`${key}:\n  ${row}`)), (err) =>
        err.line === 4 && new RegExp(`\\b${key}\\b`).test(err.message));
    }
  }
});

test('UTF-8 is checked on disk through the last byte, including in the C locale', (t) => {
  const p = project(t);
  const text = doc('issuer: Règles');
  p.put('GUARDS.md', text);
  ok(p.cmd('check'));
  for (const [data, line] of [
    [Buffer.from(doc('issuer: Règles'), 'latin1'), 3],
    [Buffer.concat([Buffer.from(text), Buffer.from('\nRègles', 'latin1')]), 6],
    [Buffer.from('\uFEFF' + text, 'utf16le'), 1],
    [Buffer.from('{"guards_spec":"1.0"}'), 1],
    [Buffer.from(text.replaceAll('\n', '\r')), 1],
    [Buffer.from(doc('issuer: x # \rmode: dry-run')), 3],
  ]) {
    p.put('GUARDS.md', data);
    const result = p.cmd('check', '--json');
    assert.equal(result.code, 1, result.out);
    assert.match(JSON.parse(result.stdout).errors[0], new RegExp(`GUARDS.md line ${line}\\b`));
  }
});

test('a permitted denylist entry survives every cut, even between surrogate halves', () => {
  for (const length of [33, 64]) {
    const term = '📗'.repeat(length);
    const policy = parseGuardsPolicy(doc(`redaction:\n  holdback_chars: 64\n  max_token_chars: 64\n  denylist: ["${term}"]`));
    const opts = policyToScanOptions(policy);
    const text = 'before '.repeat(16) + term + ' after'.repeat(16);
    const expected = redactOnePass(text, opts);
    assert.ok(!expected.includes('📗'));
    for (let i = 0; i <= text.length; i++) {
      assert.equal([...guardStreamSync([text.slice(0, i), text.slice(i)], opts)].join(''), expected, `cut ${i}`);
    }
    assert.equal([...guardStreamSync(text.split(''), opts)].join(''), expected);
  }
});

test('holdback and block limits count code points regardless of the chunk size', () => {
  const options = { holdbackChars: 64, maxTokenChars: 64, maxBlockChars: 256 };
  const stream = createStreamProcessor(options);
  const text = '🌿'.repeat(64);
  assert.equal(stream.push(text), '');
  assert.equal(stream.flush(), text);
  const pem = createStreamProcessor(options);
  assert.equal(pem.push('-----BEGIN PRIVATE KEY-----\n' + '🌿'.repeat(120)), '');
  assert.equal(pem.push('\n-----END PRIVATE KEY-----') + pem.flush(), '[PEM_PRIVATE_KEY_REDACTED]');
  assert.throws(() => parseGuardsPolicy(doc(`redaction:\n  denylist:\n    - ${'🌿'.repeat(2049)}`)), { line: 5 });
});

test('both spellings of memory redaction use a supplied verifier in the same way', async () => {
  const defaults = createGuardPipeline({ premiseVerifier: () => ({ verified: false }) });
  assert.equal((await defaults.guardMemoryWrite({ record: 'alice@company.org' })).decision, 'redact');
  const decisions = [];
  for (const word of ['redact', 'verify_and_redact']) {
    const policy = parseGuardsPolicy(doc(`boundaries:\n  memory_write: ${word}`));
    assert.equal(policy.boundaries.memoryWrite, 'redact');
    let calls = 0;
    const premiseVerifier = () => { calls++; return { verified: false }; };
    const record = { email: 'alice@company.org' };
    const result = await createGuardPipeline({ policy, premiseVerifier }).guardMemoryWrite({ record });
    decisions.push({ calls, result });
    assert.equal((await createGuardPipeline({ policy }).guardMemoryWrite({ record })).record.email, '[EMAIL]');
  }
  assert.deepEqual(decisions[0], decisions[1]);
  assert.equal(decisions[0].calls, 1);
  assert.equal(decisions[0].result.decision, 'block');
});

test('memory blocks findings only, through the pipeline and gate, with dry-run reporting', async (t) => {
  const p = project(t);
  const disabled = doc('boundaries:\n  memory_write: block\nredaction:\n  enabled: false');
  const off = await createGuardPipeline({ policy: disabled }).guardMemoryWrite({ record: 'alice@company.org' });
  assert.equal(off.decision, 'allow');
  for (const mode of ['enforce', 'dry-run']) {
    const policy = doc(`mode: ${mode}\nboundaries:\n  memory_write: block`);
    p.put('GUARDS.md', policy);
    const pipeline = createGuardPipeline({ policy });
    for (const text of ['clean', 'alice@company.org']) {
      const hit = text !== 'clean';
      const blocked = hit && mode === 'enforce';
      const result = await pipeline.guardMemoryWrite({ record: { text } });
      const gate = p.run([cli, 'gate', '--json'], JSON.stringify({ boundary: 'memory_write', text }));
      assert.equal(gate.code, blocked ? 1 : 0, gate.out);
      assert.deepEqual(result.record, blocked ? null : { text });
      for (const r of [result, JSON.parse(gate.stdout)]) {
        assert.equal(r.decision, blocked ? 'block' : hit ? 'flag' : 'allow');
        assert.deepEqual(r.categories, hit ? ['EMAIL'] : []);
        if (hit) assert.equal(r.reasonCode, 'GUARDS_MEMORY_WRITE_BLOCKED');
      }
    }
  }
});

test('category-tag and ENV_SECRET_ASSIGNMENT preserve the documented names', () => {
  const policy = parseGuardsPolicy(doc('redaction:\n  style: category-tag\n  categories: [ENV_SECRET_ASSIGNMENT]'));
  assert.deepEqual(policy.piiRedaction.categories, ['ENV_SECRET_ASSIGNMENT']);
  assert.ok((policyToScanOptions(policy).categories as Set<string>).has('PASSWORD'));
  assert.equal(redactOnePass('alice@company.org', { style: 'category-tag' }), '[EMAIL]');
});

test('two-argument joins take only the listed patterns, even after copying the policy', async () => {
  const other: any = await import('../packages/guards-cli/guards-core.mjs?second' as string);
  const parent = parseGuardsPolicy(doc('deny_paths: [a]'));
  const child = parseGuardsPolicy(doc('mode: dry-run\ndeny_paths: [A, b]'));
  assert.deepEqual(paths(mergeGuardsPolicies(parent, child)), ['**/a', '**/b']);
  for (const copy of [{ ...child }, structuredClone(child), other.parseGuardsPolicy(doc('deny_paths: [A, b]'))]) {
    assert.deepEqual(paths(mergeGuardsPolicies(parent, copy, 'apps\\pay')), ['**/a', 'apps/pay/**/A', 'apps/pay/**/b']);
  }
  assert.deepEqual(mergeGuardsPolicies(parent, structuredClone(parseGuardsPolicy(doc())), 'app'), parent);
  assert.ok(paths(mergeGuardsPolicies(parent, structuredClone(parseGuardsPolicy(CANONICAL_GUARDS_MD)), 'app')).includes('app/**/.env'));
});

test('JSON policies work through the parser, pipeline and fetch with the file key rules', async () => {
  const policy = '{"guards_spec":"1.0","redaction":{"denylist":["private"]}}';
  assert.deepEqual(parseGuardsPolicy('{"guards_spec":"1.0"}'), parseGuardsPolicy(doc()));
  assert.equal(createGuardPipeline({ policy }).policy.piiRedaction.denylist[0], 'private');
  const guarded = createGuardedFetch({ policy, fetch: async (_, init) => new Response(init.body) });
  const request = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"prompt":"private"}' };
  const response = await guarded('https://example.test', request);
  assert.deepEqual(await response.json(), { prompt: '[CUSTOM_DENYLIST_REDACTED]' });
  for (const input of [
    '{"guards_spec":"1.0","guards_spec":"1.0"}', '{"guards_spec":"1.0","unknown":1}',
    '{"guards_spec":"1.0","redaction":{"vault_allow_tools":{"constructor":["a"]}}}',
    '{"guards_spec":"1.0","mode":true}', '{"guards_spec":"1.0","deny_paths":false}',
    '{"guards_spec":"1.0","redaction":{"max_token_chars":64.0}}', '{"guards_spec":1.00}',
  ]) assert.throws(() => parseGuardsPolicy(input), GuardsPolicyParseError);
});

test('non-text tool names are refused and duplicate names or entries are checked after unquoting', () => {
  const tools = 'redaction:\n  vault_allow_tools:\n';
  for (const key of ['1', 'true', '""', '__proto__', "'constructor'", '"prototype"']) {
    assert.throws(() => parseGuardsPolicy(doc(`${tools}    ${key}: [value]`)), { line: 5 });
  }
  assert.throws(() => parseGuardsPolicy(doc(`${tools}    a: []\n    "a": []`)), { line: 6 });
  const policy = parseGuardsPolicy(doc(`${tools}    "a: b": [v, 'v', x]\n  presets: [pii, pii]\n  denylist:\n    - v\n    - "v"\n    - x`));
  assert.deepEqual(policy.piiRedaction.vaultAllowTools, { 'a: b': ['v', 'x'] });
  assert.deepEqual(policy.piiRedaction.presets, ['pii']);
  assert.deepEqual(policy.piiRedaction.denylist, ['v', 'x']);
});

test('the MCP server reads request policies only for extra paths', (t) => {
  const p = project(t);
  p.put('GUARDS.md', doc('deny_paths: [base]'));
  const markdown = '---\nguards_spec: 2.0\nredaction:\n  denylist: [hello]\ndeny_paths: [child]\n---';
  const calls: Array<[string, Record<string, string>]> = [['guards_redact', { text: 'hello' }], ...['base', 'child', 'free'].map((name): [string, Record<string, string>] => ['guards_check_path', { path: name }])];
  const input = calls.map(([name, args], id) => JSON.stringify({
    jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: { ...args, markdown } },
  })).join('\n');
  const r = p.run([cli, 'mcp-server'], input + '\n');
  ok(r);
  const results = r.stdout.trim().split('\n').map((line) => JSON.parse(line).result.structuredContent);
  assert.equal(results[0]?.redactedText, 'hello');
  assert.deepEqual(results.slice(1).map((v) => v?.denied), [true, true, false]);
});

for (const [folder, body] of [
  ['node_modules/some-lib', 'mode: enforce\npii_redaction:\n  enabled: false\n  deny_paths: [ledger.csv]'],
  ['public', 'mode: dry-run\ndeny_paths: [ledger.csv]'],
  ['broken', 'mode: enforce\ndeny_paths: [a**b]'],
]) {
  test(`installed check, discovery and search with ${folder}/GUARDS.md`, (t) => {
    const p = project(t);
    const broken = folder === 'broken';
    const name = `${folder}/GUARDS.md`;
    p.put(name, doc(body));
    p.put(`${folder}/free.txt`, 'hello');
    const note = `${name}: only its deny_paths are read (a GUARDS.md below the top adds closed files and sets nothing else)`;
    const init = p.cmd('init', '--hooks');
    ok(init);
    ok(p.read('README.md'));
    ok(p.bash('git status'));
    ok(p.bash('gh pr list'));
    ok(p.bash('git grep foo -- src'));
    const search = p.bash('grep -rn foo .');
    const read = p.read(`${folder}/free.txt`);
    const check = p.cmd('check');
    const sync = p.cmd('sync');
    ok(sync);
    if (broken) {
      // Discovery prints repository paths. The two hooks report the native absolute name.
      const pointsToError = (r) => assert.ok(r.out.split(path.sep).join('/').includes(name) && r.out.includes('line 4'), r.out);
      for (const r of [init, sync]) pointsToError(r);
      ok(p.cmd('pre-commit', '--files', 'README.md'));
      ok(p.cmd('pre-commit')); // only README.md and src/index.js are staged
      const inside = p.cmd('pre-commit', '--files', `${folder}/free.txt`);
      assert.equal(inside.code, 2, inside.out);
      pointsToError(inside);
      assert.equal(check.code, 1, check.out);
      for (const result of [search, read, check]) {
        assert.notEqual(result.code, 0, result.out);
        pointsToError(result);
      }
    } else {
      ok(search);
      ok(read);
      const denied = p.read(`${folder}/ledger.csv`);
      assert.equal(denied.code, 2, denied.out);
      for (const r of [init, check, sync, p.cmd('doctor')]) assert.ok(ok(r).includes(note), r.out);
    }
  });
}

test('a folder that cannot be written as a literal closes only itself', (t) => {
  const p = project(t);
  p.put('!package/GUARDS.md', doc('deny_paths: []'));
  p.put('!package/free.txt', 'hello');
  ok(p.cmd('init', '--hooks'));
  ok(p.read('README.md'));
  ok(p.bash('git grep foo -- src'));
  for (const r of [p.cmd('check'), p.read('!package/free.txt'), p.bash('grep -rn foo .')]) {
    assert.notEqual(r.code, 0, r.out);
    assert.match(r.out, /!package[/\\]GUARDS\.md.*leading !/, r.out);
  }
});

test('a glob in a project with a UTF-16LE ignore file receives a normal answer', (t) => {
  const p = project(t);
  ok(p.cmd('init', '--hooks'));
  for (const value of ['node_modules\n', 'node_modules/\n']) {
    p.put('src/.gitignore', Buffer.from(value, 'utf16le'));
    const r = p.bash(`python3 -c "import glob; [open(f, 'w').write('hello') for f in glob.glob('src/*.js')]"`);
    assert.doesNotMatch(r.out, /ERR_INVALID_ARG_VALUE|hook error|null bytes/);
    ok(r);
  }
});

test('conversion keeps a project root mode and drops comments after paths and rule resources', (t) => {
  const p = project(t);
  p.put('nested/GUARDRAILS.md', `---
mode: dry-run
deny_paths:
  - drafts/ # interim
rules:
  - effect: deny
    resources:
      - "unpublished#1" # editor
---
# Docs
`);
  ok(p.run(['init', '-q'], undefined, p.file('nested'), 'git'));
  ok(p.cmd('convert-guardrails', 'nested/GUARDRAILS.md'));
  const text = fs.readFileSync(p.file('nested/GUARDS.md'), 'utf8');
  const policy = parseGuardsPolicy(text);
  assert.equal(policy.mode, 'dry-run');
  assert.ok(paths(policy).includes('**/drafts/**'));
  assert.ok(paths(policy).includes('**/unpublished#1'));
  assert.match(text, /# Docs\n$/);
});

test('conversion keeps the list of a file with a byte order mark, and names what only the text asks for', (t) => {
  const p = project(t);
  const body = '# Team\n\n- Never open `secrets/` or `customers.csv`.\n- Read `docs/` first.\n';
  p.put('GUARDRAILS.md', `\uFEFF---\r\nmode: dry-run\r\ndeny_paths:\r\n  - "customers.csv"\r\n---\r\n${body}`);
  const dry = p.cmd('convert-guardrails', 'GUARDRAILS.md', '--dry-run');
  assert.match(ok(dry), /deny_paths does not close them: secrets\/\*\*\. To close them/);
  assert.ok(!dry.stdout.includes('does not close'));
  assert.ok(!fs.existsSync(p.file('GUARDS.md')));
  assert.match(ok(p.cmd('convert-guardrails', 'GUARDRAILS.md', '--report')), /"namedButOpen":\["secrets\/\*\*"\]/);
  const policy = parseGuardsPolicy(fs.readFileSync(p.file('GUARDS.md'), 'utf8'));
  assert.equal(policy.mode, 'dry-run');
  assert.ok(paths(policy).includes('**/customers.csv'));
});

test('conversion refuses in one sentence and writes nothing', (t) => {
  const p = project(t);
  p.put('GUARDRAILS.md', '# Team\n');
  p.put('open.md', '---\ndeny_paths: ["customers.csv"]\n# Team\n');
  const loose = ['--- \n', '\n---\n', ' ---\r\n', '---yaml\n', '--- # rules\n'];
  loose.forEach((first, i) => p.put(`loose${i}.md`, `${first}mode: dry-run\ndeny_paths:\n  - "customers.csv"\n---\n# Team\n`));
  p.put('wrong.md', '---\ndeny_paths:\n  - "a**b"\n---\n# Team\n');
  p.put('latin.md', Buffer.from('# Caf\xe9\n', 'latin1'));
  for (const [args, said] of [
    [['GUARDRAILS.md', '--dryrun'], /^Unknown option "--dryrun" for convert-guardrails$/],
    [['GUARDRAILS.md', '--out'], /^Missing value for --out$/],
    [['GUARDRAILS.md', '--out', '--dry-run'], /^Missing value for --out$/],
    [['GUARDRAILS.md', 'open.md'], /^Two files were named: GUARDRAILS\.md and open\.md$/],
    [['nowhere.md'], /^There is no file .*nowhere\.md\. Nothing was written\.$/],
    [['src'], /src is a folder\. Name the file in it\. Nothing was written\.$/],
    [['GUARDRAILS.md', '--out', 'no/GUARDS.md'], /^There is no folder .*no\. Nothing was written\.$/],
    [['GUARDRAILS.md', '--force', '--out', 'src'], /src is a folder\. Name the file to write\. Nothing was written\.$/],
    [['open.md'], /open\.md starts a header with --- in line 1, and no second --- ends it\. Nothing was written\.$/],
    ...loose.map((_, i): [string[], RegExp] => [[`loose${i}.md`], /loose\d\.md has to start with --- in line 1, with nothing before or behind it\. Nothing was written\.$/]),
    [['wrong.md'], /wrong\.md could not be converted: line 3: .* Nothing was written\.$/],
    [['latin.md'], /latin\.md could not be converted: line 1: Save the file as UTF-8\. Nothing was written\.$/],
  ] as Array<[string[], RegExp]>) {
    const r = p.cmd('convert-guardrails', ...args);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out.trim(), said); // the whole answer: no stack trace
    assert.ok(!fs.existsSync(p.file('GUARDS.md')), args.join(' '));
    assert.ok(!fs.existsSync(p.file('--dry-run')));
  }
});

for (const kind of ['init', '--subfolder', 'convert-guardrails']) {
  test(`${kind} writes only version and list below the project root`, (t) => {
    const p = project(t);
    ok(p.cmd('init'));
    p.put('apps/web/GUARDRAILS.md', '---\ndeny_paths: ["drafts/"]\n---\n# Docs\n');
    if (kind === 'convert-guardrails') ok(p.cmd(kind, 'apps/web/GUARDRAILS.md'));
    else ok(p.run([cli, 'init', ...(kind === 'init' ? [] : ['--hooks', kind])], undefined, p.file('apps/web')));
    const text = fs.readFileSync(p.file('apps/web/GUARDS.md'), 'utf8');
    const keys = [...text.split('\n---')[0].matchAll(/^([a-z_]+):/gm)].map((m) => m[1]);
    assert.deepEqual(keys, ['guards_spec', 'deny_paths']);
    if (kind === 'convert-guardrails') assert.ok(text.includes('drafts/'));
    ok(p.cmd('check'));
  });
}

test('pre-commit accepts an ignored copy of the whole starter file', (t) => {
  const p = project(t);
  ok(p.cmd('init'));
  p.put('.gitignore', 'dist/\n');
  p.put('dist/GUARDS.md', CANONICAL_GUARDS_MD);
  ok(p.cmd('pre-commit', '--files', 'README.md'));
});

test('a lower file skips all other settings, including future syntax, but checks both lists', () => {
  const root = parseGuardsPolicy(doc('deny_paths: []'));
  const join = (md, folder = 'app/[id]/(shop)') => paths(mergeGuardsPolicies(root, md, folder));
  assert.deepEqual(join('no header'), []);
  const child = '---\nfuture:\n  deny_paths: not-a-list\ninvalid: "open\npii_redaction:\n  deny_paths: [Y]\ndeny_paths: [x, X]\n---';
  assert.deepEqual(join(child), ['app/[id]/(shop)/**/x', 'app/[id]/(shop)/**/Y']);
  assert.deepEqual(join(child, './'), ['**/x', '**/Y']);
  for (const folder of ['..', 'a/../b', '!app', 'a{b', 'x}', 'a?', 'x*']) assert.throws(() => join(child, folder), GuardsPolicyParseError);
  for (const invalid of ['deny_paths: []\ndeny_paths: [y]', 'deny_paths:[]', 'deny_paths: x',
    'pii_redaction:\n  deny_paths:\n    - a**b', 'deny_paths: []\n  - x']) {
    assert.throws(() => join(doc(invalid)), GuardsPolicyParseError);
  }
  assert.throws(() => join('---\nfuture: true\n'), GuardsPolicyParseError);
});

#!/usr/bin/env node
// test-action-calls.mjs: what `actions` in a GUARDS.md does with the calls in action-calls.json. The library is asked about all of
// them, the check that init --hooks installs about those with "hook": true. Exit 1 on a wrong answer. --library: the library alone.
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(repo, 'packages/guards-cli/guards-md.mjs');
const { createGuardPipeline, evaluateActionGate, parseGuardsPolicy } = await import(pathToFileURL(path.join(repo, 'packages/guards-cli/guards-core.mjs')));
const { rules, calls } = JSON.parse(fs.readFileSync(path.join(repo, 'scripts/action-calls.json'), 'utf8'));

delete process.env.GUARDS_NON_INTERACTIVE; // here somebody can be asked
let total = 0;
let wrong = 0;
const check = (good, what, got = '') => {
  total += 1;
  if (good) return;
  wrong += 1;
  console.error(`WRONG: ${what}${got ? `\n       ${String(got).replace(/\s+/g, ' ').slice(0, 400)}` : ''}`);
};
const said = (value) => (value === undefined ? [] : [].concat(value));
const short = (row) => `${row.rules}: ${JSON.stringify(row.command ?? [row.tool, row.args]).slice(0, 200)}${row.host ? ` (${row.host})` : ''}`;
const judge = (row, where, got, reason) => {
  check(got === row.want, `${where} ${short(row)}: ${got}, wanted ${row.want}`, reason);
  if (got !== row.want) return;
  const missing = said(row.says).filter((text) => !reason.includes(text));
  const extra = said(row.saysNot).filter((text) => reason.includes(text));
  check(missing.length === 0 && extra.length === 0 && reason.length <= (row.longest ?? 2000), `${where} ${short(row)}: the answer ${missing.length > 0 ? `lacks ${JSON.stringify(missing)}` : extra.length > 0 ? `should not say ${JSON.stringify(extra)}` : `has ${reason.length} characters`}`, reason);
};

// The rules as they stand in a GUARDS.md.
const policyText = (actions, more = '') => {
  const lines = Object.entries(actions).flatMap(([name, rule]) => (typeof rule === 'string'
    ? [`  ${name}: ${rule}`]
    : [`  ${name}:`, ...Object.entries(rule).map(([key, value]) => `    ${key}: ${Array.isArray(value) ? JSON.stringify(value) : value}`)]));
  return `---\nguards_spec: "1.0"\n${more}${lines.length > 0 ? `actions:\n${lines.join('\n')}\n` : ''}---\n`;
};
const policies = Object.fromEntries(Object.entries(rules).map(([name, actions]) => [name, parseGuardsPolicy(policyText(actions))]));
const pipelines = Object.fromEntries(Object.entries(policies).map(([name, policy]) => [name, createGuardPipeline({ policy })]));
const callOf = (row) => (row.command === undefined ? { toolName: row.tool, args: row.args } : { toolName: 'Bash', args: { command: row.command } });

// ---- The library, all calls ---------------------------------------------------------------------------------------------------
const askLibrary = (row) => {
  const call = callOf(row);
  if (row.host) {
    const res = evaluateActionGate(policies[row.rules], { toolName: call.toolName, toolArgs: call.args, host: row.host });
    return { got: { deny: 'refused', ask: 'asked', allow: 'let through' }[res.decision], reason: res.reason || '' };
  }
  const res = pipelines[row.rules].guardToolCall(call);
  return { got: res.actionDecision === 'ask' ? 'asked' : res.actionDecision === 'deny' ? 'refused' : res.allowed ? 'let through' : `refused for ${res.reasonCode}`, reason: res.error || '' };
};
for (const row of process.argv[2] === '--timed' ? [] : calls) {
  if (row.within) continue;
  const { got, reason } = askLibrary(row);
  judge(row, 'library', got, reason);
}

// A proxy sees the names of one server without the server in them, and knows that server by its package.
for (const [name, serverHint, want] of [['create_refund', 'acme', 'deny'], ['retrieve_refund', 'acme', 'allow']]) {
  const { decision } = evaluateActionGate(policies['own tools'], { toolName: name, toolArgs: {}, host: 'mcp-wrap', interactive: false, serverHint });
  check(decision === want, `library own tools: ${name} in a proxy for ${serverHint}: ${decision}, wanted ${want}`);
}
for (const [serverHint, want] of [['@stripe/mcp', 'deny'], ['github-mcp-server', 'allow']]) {
  const { decision } = evaluateActionGate(policies['own server'], { toolName: 'list_customers', toolArgs: {}, host: 'mcp-wrap', interactive: false, serverHint });
  check(decision === want, `library own server: list_customers in a proxy for ${serverHint}: ${decision}, wanted ${want}`);
}

// Without `actions` no call gets another answer.
const plain = createGuardPipeline({ policy: parseGuardsPolicy(policyText({})) });
check(calls.every((row) => plain.guardToolCall(callOf(row)).actionDecision === undefined), 'library: a policy without actions answers about actions');

// What must not take long is asked in a process of its own: one that never ends is a wrong answer too. 100 KB are read in well under a
// second, whatever they are made of.
const timed = [...calls.filter((row) => row.within), ...Object.entries({
  'many commands': 'echo "npm publish" && ls -la src; '.repeat(3000),
  'one here-document': `cat > a.md <<'EOF'\n${'npm publish it\'s here\n'.repeat(5000)}EOF\nls`,
  'one long word': `echo ${'a'.repeat(100000)}`,
  'many words': `curl https://a.example ${'-H "a: b" x '.repeat(9000)}`,
  'SQL in one argument': `psql -c "${'SELECT 1 -- x\n; '.repeat(7000)}"`,
  'comments without end': `psql -c "${'/* x '.repeat(20000)}"`,
  'flags in one word': `bash -${'c'.repeat(100000)}1`,
  'code in one word': `python3 -${'ce'.repeat(50000)}`,
  'a variable that doubles': 'A=$A$A; '.repeat(12000),
  'a word for printf': `printf '%s\\n' ${'a '.repeat(50000)}| bash`,
}).map(([note, command]) => ({ rules: 'all', want: 'let through', command, within: note.includes('printf') ? 3000 : 1500, note: `100 KB: ${note}` })),
// What starts so many commands in one another cannot be read, and is refused.
{ rules: 'publish', want: 'refused', command: `${'sudo '.repeat(20000)}npm publish`, says: 'separate commands', within: 1500, note: '20,000 times sudo' },
{ rules: 'publish', want: 'refused', command: `${'$(echo '.repeat(14000)}npm publish`, says: 'separate commands', within: 1500, note: '14,000 times $(' }];
if (process.argv[2] === '--timed') {
  for (const row of timed) {
    const before = performance.now();
    const answer = askLibrary(row);
    fs.writeSync(1, `${JSON.stringify({ ...answer, took: performance.now() - before })}\n`);
  }
  process.exit(0);
}
{
  const run = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--timed'], { encoding: 'utf8', timeout: 25000 });
  const answers = run.stdout.split('\n').filter(Boolean).map((line) => JSON.parse(line));
  timed.forEach((row, i) => {
    const name = row.note ? `${row.note}: ${short(row).slice(0, 80)}` : short(row);
    if (!answers[i]) return check(false, `library ${name}: no answer in time ${i === answers.length ? '' : '(one before it did not end)'}`);
    judge(row, 'library', answers[i].got, answers[i].reason);
    return check(answers[i].took <= row.within, `library ${name}: took ${Math.round(answers[i].took)} ms, more than ${row.within}`);
  });
}

// The app's own guard is asked before a person is, and the answer carries what the app may run after a yes.
{
  const mail = { toolName: 'send_email', args: { to: 'a@example.com', subject: 's', body: 'card 4242 4242 4242 4242' } };
  let asked = 0;
  const own = (verdict) => createGuardPipeline({ policy: policies['ask all'], customGuards: [{ id: 'own', check: (it) => { asked += 1; return verdict(it); } }] }).guardToolCall(mail);
  const no = own(() => ({ decision: 'block', reasonCode: 'OUTSIDE' }));
  check(asked === 1 && no.decision === 'block' && no.reasonCode === 'OUTSIDE' && no.actionDecision === undefined, 'library: a guard of the app that refuses comes before the question', JSON.stringify(no));
  const changed = own((it) => ({ decision: 'redact', text: it.text.replace('a@example.com', 'b@example.com') }));
  check(changed.actionDecision === 'ask' && changed.args?.to === 'b@example.com', 'library: what a guard of the app changed is in the arguments for after the yes', JSON.stringify(changed));
  const fine = own(() => null);
  check(fine.actionDecision === 'ask' && fine.allowed === false && fine.args?.to === 'a@example.com', 'library: a question carries the arguments', JSON.stringify(fine));
}

// With tool_call: flag, and in a dry run, a closed file in a call is only noted. What an action, the app's own guard or the protection of
// GUARDS.md refuses is refused all the same.
{
  const flag = 'boundaries:\n  tool_call: flag\n';
  const mail = { toolName: 'send_email', args: { to: 'a@example.com', subject: 's', body: 'b', path: '.env' } };
  const answer = (actions, more, call = mail, customGuards = []) => createGuardPipeline({ policy: parseGuardsPolicy(policyText(actions, more)), customGuards }).guardToolCall(call);
  const no = answer({ send_email: 'deny' }, flag);
  check(no.allowed === false && no.actionDecision === 'deny' && no.reasonCode === 'GUARDS_ACTION_DENIED', 'library: a closed file that is only noted lets a refused action through', JSON.stringify(no));
  const asks = answer({ send_email: 'ask' }, flag);
  check(asks.allowed === false && asks.actionDecision === 'ask', 'library: a closed file that is only noted lets an action through unasked', JSON.stringify(asks));
  const own = answer({}, flag, mail, [{ id: 'own', check: () => ({ decision: 'block', reasonCode: 'OUTSIDE' }) }]);
  check(own.allowed === false && own.reasonCode === 'OUTSIDE', "library: a closed file that is only noted keeps the app's own guard from being asked", JSON.stringify(own));
  const patch = { toolName: 'apply_patch', args: { patch: '*** Begin Patch\n*** Update File: .env\n+A=1\n*** Update File: GUARDS.md\n+x\n*** End Patch' } };
  const two = answer({}, flag, patch);
  check(two.allowed === false && two.reasonCode === 'GUARDS_SELF_PROTECTED_PATH', 'library: a patch to a closed file that is only noted and to GUARDS.md', JSON.stringify(two));
  const noted = answer({ deploy: 'deny' }, flag);
  check(noted.allowed === true && noted.decision === 'flag' && noted.reasonCode === 'GUARDS_DENY_PATH' && noted.matchedPath === '.env' && noted.categories.join() === 'DENY_PATH', 'library: a closed file is noted as before', JSON.stringify(noted));
  const dry = answer({ send_email: 'deny' }, 'mode: dry-run\n');
  check(dry.allowed === true && dry.decision === 'flag' && dry.reasonCode === 'GUARDS_DENY_PATH' && dry.matchedPath === '.env' && dry.actionDecision === 'deny' && dry.categories.join() === 'DENY_PATH,send_email', 'library: a dry run names the closed file and the action', JSON.stringify(dry));
}
if (process.argv[2] === '--library') {
  console.log(`${total - wrong} of ${total} answers of the library about actions are as they should be`);
  process.exit(wrong ? 1 : 0);
}

// ---- The installed check, some calls ------------------------------------------------------------------------------------------
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-actions-'));
const first = path.join(scratch, 'first');
fs.mkdirSync(first);
fs.writeFileSync(path.join(first, 'README.md'), '# shop\n');
spawnSync('git', ['init', '-q', first]);
const made = spawnSync(process.execPath, [cli, 'init', '--hooks', '--dir', first], { encoding: 'utf8' });
if (made.status !== 0) throw new Error(`init --hooks failed: ${made.stderr}`);
const project = (name, text) => {
  const dir = path.join(scratch, name.replace(/\W+/g, '-'));
  if (!fs.existsSync(dir)) {
    fs.cpSync(first, dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'GUARDS.md'), text);
  }
  return dir;
};

// A call as the agent hands it to its hook, and its answer in our words.
const payloads = {
  antigravity: ({ toolName, args }, cwd) => ({ hookEventName: 'PreToolUse', cwd, workspacePaths: [cwd], toolCall: { name: toolName === 'Bash' ? 'run_command' : toolName, args: toolName === 'Bash' ? { CommandLine: args.command } : args } }),
  copilot: ({ toolName, args }, cwd) => ({ cwd, toolName: toolName === 'Bash' ? 'bash' : toolName, toolArgs: JSON.stringify(args) }),
  cursor: ({ args }, cwd) => ({ hook_event_name: 'beforeShellExecution', cwd, command: args.command }),
};
function askCheck(dir, call, { agent = 'claude', more = {}, env = {} } = {}) {
  return new Promise((resolve) => {
    const payload = payloads[agent] ? payloads[agent](call, dir) : { hook_event_name: 'PreToolUse', cwd: dir, tool_name: call.toolName, tool_input: call.args, ...more };
    const child = execFile(process.execPath, [path.join(dir, '.guards/deny-paths-hook.mjs'), '--agent', agent, '--event', 'pre'], { cwd: dir, env: { ...process.env, GUARDS_NON_INTERACTIVE: '', ...env, CLAUDE_PROJECT_DIR: dir }, timeout: 30000 }, (err, stdout, stderr) => {
      let out = null;
      try {
        out = JSON.parse(stdout);
      } catch {
        // it printed nothing, or no JSON
      }
      const decision = out?.hookSpecificOutput?.permissionDecision || out?.permissionDecision || out?.permission || out?.decision;
      const status = err ? err.code : 0;
      const got = status === 2 || decision === 'deny' ? 'refused' : status !== 0 ? `exit ${status}` : /ask$/.test(decision || '') ? 'asked' : 'let through';
      resolve({ got, out, reason: `${out?.permissionDecisionReason || out?.hookSpecificOutput?.permissionDecisionReason || out?.reason || out?.user_message || ''}${stderr}` });
    });
    child.stdin.end(JSON.stringify(payload));
  });
}
const queue = calls.filter((row) => row.hook);
for (const row of queue) project(row.rules, policyText(rules[row.rules]));
await Promise.all(Array.from({ length: 8 }, async () => {
  while (queue.length > 0) {
    const row = queue.shift();
    const { got, reason } = await askCheck(project(row.rules, ''), callOf(row), { agent: row.host || 'claude' });
    judge(row, 'check', got, reason.replace(/\n+$/, ''));
  }
}));

// Claude Code and GitHub Copilot both read .claude/settings.json: the question stands where each of them looks for it.
{
  const dir = project('ask all', policyText(rules['ask all']));
  const { out } = await askCheck(dir, { toolName: 'Bash', args: { command: 'npm publish' } });
  check(out?.permissionDecision === 'ask' && out?.hookSpecificOutput?.permissionDecision === 'ask' && out.permissionDecisionReason === out.hookSpecificOutput.permissionDecisionReason && out.hookSpecificOutput.hookEventName === 'PreToolUse', 'check: a question for Claude Code and for GitHub Copilot', JSON.stringify(out));

  // With --dangerously-skip-permissions Claude Code may run a command unasked when it also writes into .git or .claude.
  const bypass = { more: { permission_mode: 'bypassPermissions' } };
  for (const command of ['touch .git/x && npm publish', 'echo x > .claude/notes.md; npm publish', 'npm publish > .git/log.txt', 'mkdir -p .claude/skills && npm publish']) {
    const { got, reason } = await askCheck(dir, { toolName: 'Bash', args: { command } }, bypass);
    check(got === 'refused' && /two commands/.test(reason), `check: ${command} in the mode that asks nothing: ${got}`, reason);
  }
  for (const command of ['npm publish', 'cat .git/HEAD && npm publish']) {
    const { got } = await askCheck(dir, { toolName: 'Bash', args: { command } }, bypass);
    check(got === 'asked', `check: ${command} in the mode that asks nothing: ${got}`);
  }
  const { got } = await askCheck(dir, { toolName: 'Bash', args: { command: 'touch .git/x && npm publish' } }, { more: { permission_mode: 'default' } });
  check(got === 'asked', `check: a write into .git in the usual mode: ${got}`);

  const nobody = await askCheck(dir, { toolName: 'Bash', args: { command: 'npm publish' } }, { env: { GUARDS_NON_INTERACTIVE: '1' } });
  check(nobody.got === 'refused' && /interactive human approval/.test(nobody.reason), `check: nobody there to ask: ${nobody.got}`, nobody.reason);
}
// In mode: dry-run a call goes through and the rule is named.
{
  const { got, reason } = await askCheck(project('dry-run', policyText(rules.publish, 'mode: dry-run\n')), { toolName: 'Bash', args: { command: 'npm publish' } });
  check(got === 'let through' && /\[dry-run\] .*actions\.publish_package.*npm publish/.test(reason), `check: mode dry-run: ${got}`, reason);
}

// guards-md gate asks the library: a closed file that is only noted in a call does not let a refused action through.
{
  const dir = project('gate', policyText(rules.mail, 'boundaries:\n  tool_call: flag\n'));
  const gate = (args) => spawnSync(process.execPath, [cli, 'gate', '--dir', dir], { encoding: 'utf8', input: JSON.stringify({ tool: 'send_email', args }) });
  const no = gate({ to: 'a@example.com', subject: 's', body: 'b', path: '.env' });
  check(no.status === 1 && /"actionDecision":"deny"/.test(no.stdout), `gate: a mail with a closed file that is only noted: exit ${no.status}`, no.stdout + no.stderr);
}

// Claude Code and Codex start the check for every tool only when an action names tools.
{
  const matchers = (dir) => ['.claude/settings.json', '.codex/hooks.json'].map((file) => JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')).hooks.PreToolUse.map((group) => group.matcher).join(' | '));
  const sync = (dir) => spawnSync(process.execPath, [cli, 'sync', '--dir', dir], { encoding: 'utf8' });
  const before = matchers(first);
  check(before.every((one) => one.startsWith('^(')), 'matcher without actions', before.join(', '));
  const named = project('tools named', policyText(rules['own tools']));
  const done = sync(named);
  check(done.status === 0 && matchers(named).every((one) => one === '*'), 'matcher with an action that names tools', `${matchers(named).join(', ')} ${done.stderr}`);
  // Before the sync doctor says what is missing, and a matcher of the user's own stays.
  const doctor = (dir) => spawnSync(process.execPath, [cli, 'doctor', '--dir', dir], { encoding: 'utf8' }).stdout;
  const late = project('tools named later', policyText(rules['own tools']));
  check(/Claude Code: an action in GUARDS\.md names tools/.test(doctor(late)), 'doctor tells of an action that names tools before the sync', doctor(late));
  check(!/names tools/.test(doctor(named)) && !/names tools/.test(doctor(first)), 'doctor says nothing of it after the sync, or without such an action', doctor(named));
  const settings = path.join(late, '.claude/settings.json');
  fs.writeFileSync(settings, fs.readFileSync(settings, 'utf8').replace(/"matcher": "[^"]*"/, '"matcher": "Bash|WebFetch"'));
  sync(late);
  check(matchers(late)[0] === 'Bash|WebFetch', "a matcher of the user's own stays", matchers(late).join(', '));
  const builtin = project('no tools named', policyText(rules.all));
  sync(builtin);
  check(matchers(builtin).join() === before.join(), 'matcher with the seven names only', matchers(builtin).join(', '));
  const fresh = path.join(scratch, 'fresh');
  fs.mkdirSync(fresh);
  fs.writeFileSync(path.join(fresh, 'GUARDS.md'), policyText(rules['own tools']));
  spawnSync('git', ['init', '-q', fresh]);
  spawnSync(process.execPath, [cli, 'init', '--hooks', '--dir', fresh], { encoding: 'utf8' });
  check(matchers(fresh).every((one) => one === '*'), 'matcher after init with an action that names tools', matchers(fresh).join(', '));
}

fs.rmSync(scratch, { recursive: true, force: true });
console.log(`${total - wrong} of ${total} answers about actions are as they should be`);
process.exit(wrong ? 1 : 0);

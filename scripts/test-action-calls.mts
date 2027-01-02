#!/usr/bin/env node
// What the rules for actions do with the calls in action-calls.json. The library is asked about every call without a project, the check that
// `init --hooks` installs about those with "hook": true or a "project". Exit 1 on a wrong answer.
//   node scripts/test-action-calls.mts             both
//   node scripts/test-action-calls.mts --library   the library alone
//   node scripts/test-action-calls.mts --part 1/4  every fourth call of the check
import './own-git.mjs';
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(repo, 'packages/guards-cli/guards-md.mjs');
const { actionAnswer, commandsOfProgram, coveringAction, createGuardPipeline, parseGuardsPolicy } = await import(pathToFileURL(path.join(repo, 'packages/guards-cli/guards-core.mjs')));
const { rules, projects = {}, calls } = JSON.parse(fs.readFileSync(process.env.GUARDS_ACTION_CALLS || path.join(repo, 'scripts/action-calls.json'), 'utf8'));
delete process.env.GUARDS_NON_INTERACTIVE; // here somebody can be asked

interface ActionCallRow {
  rules: string;
  want: string;
  command?: string;
  tool?: string;
  args?: any;
  project?: string;
  host?: string;
  server?: string;
  hook?: boolean;
  os?: string[];
  within?: number;
  says?: string | string[];
  saysNot?: string | string[];
}

interface ActionVerdict {
  got: string;
  reason: string;
}

let total = 0;
const wrong: string[] = [];
const said = (value: string | string[] | undefined): string[] => (value === undefined ? [] : ([] as string[]).concat(value));
const judge = (row: ActionCallRow, where: string, { got, reason }: ActionVerdict): void => {
  total += 1;
  const call = row.command ?? `${row.tool} ${JSON.stringify(row.args)}`;
  const missing = got === row.want ? said(row.says).filter((text) => !reason.includes(text)) : [];
  const extra = got === row.want ? said(row.saysNot).filter((text) => reason.includes(text)) : [];
  if (got === row.want && missing.length + extra.length === 0) return;
  wrong.push(`${where}, rules "${row.rules}"${row.project ? `, project "${row.project}"` : ''}${row.host ? `, ${row.host}` : ''}: ${call.slice(0, 200)}\n    ${got !== row.want ? `${got}, wanted ${row.want}` : `the answer ${missing.length ? `lacks ${missing}` : `holds ${extra}`}`}. ${reason.replace(/\s+/g, ' ').slice(0, 220)}`);
};
const policyText = (actions) => `---\nguards_spec: "1.1"\nactions:${Object.keys(actions).length === 0 ? ' {}' : ''}\n${Object.entries(actions).map(([name, rule]) => (typeof rule === 'string' ? `  ${name}: ${rule}\n`
  : `  ${name}:\n${Object.entries(rule).map(([key, value]) => `    ${key}: ${Array.isArray(value) ? JSON.stringify(value) : value}\n`).join('')}`)).join('')}---\n`;
const callOf = (row) => (row.command === undefined ? { toolName: row.tool, toolArgs: row.args } : { toolName: 'Bash', toolArgs: { command: row.command } });

// ---- The library ----------------------------------------------------------------------------------------------------------------
const policies = Object.fromEntries(Object.entries(rules).map(([name, actions]) => [name, parseGuardsPolicy(policyText(actions))]));
const asks = new Set([undefined, 'claude', 'copilot', 'gemini', 'antigravity']);
const pipelines = Object.fromEntries(Object.entries(policies).map(([name, policy]) => [name, createGuardPipeline({ policy })]));
for (const row of calls) {
  if (row.project) continue;
  const start = performance.now();
  let answer = { got: 'let through', reason: '' };
  try {
    const covered = coveringAction(policies[row.rules], { ...callOf(row), host: row.host, server: row.server });
    if (covered) {
      const { decision, reason } = actionAnswer(policies[row.rules], covered, { canAsk: asks.has(row.host) });
      answer = { got: decision === 'ask' ? 'asked' : 'refused', reason };
      // Nobody is asked about a call that is refused for another reason.
      const { toolName, toolArgs } = callOf(row);
      const whole = decision === 'ask' ? pipelines[row.rules].guardToolCall({ toolName, args: toolArgs }) : null;
      if (whole && !whole.allowed && whole.actionDecision !== 'ask') answer = { got: 'refused', reason: whole.error || whole.reasonCode };
    }
  } catch (err) {
    if (!err || !err.tooMuch) throw err;
    answer = { got: 'refused', reason: err.tooMuch };
  }
  judge(row, 'library', answer);
  const took = performance.now() - start;
  if (took > (row.within ?? 1000)) wrong.push(`library: ${Math.round(took)} ms for ${(row.command ?? row.tool).slice(0, 100)}`);
}
// The pipeline of guards-sdk hands the question to the app, with the arguments for after the yes.
{
  const guard = (actions) => createGuardPipeline({ policy: parseGuardsPolicy(policyText(actions)) }).guardToolCall({ toolName: 'send_email', args: { to: 'a@example.com' } });
  const ask = guard({ send_email: 'ask' });
  const no = guard({ send_email: 'deny' });
  total += 2;
  if (ask.allowed || ask.actionDecision !== 'ask' || ask.args?.to !== 'a@example.com') wrong.push(`guards-sdk, ask: ${JSON.stringify(ask)}`);
  if (no.allowed || no.actionDecision !== 'deny' || no.reasonCode !== 'GUARDS_ACTION_DENIED') wrong.push(`guards-sdk, deny: ${JSON.stringify(no)}`);
}
{
  const many = `${"execSync('true');\n".repeat(300)}execSync('git push');\n`;
  const res = pipelines.push.guardToolCall({ toolName: 'Bash', args: { command: `cat > s.js <<'EOF'\n${many}EOF\nnode s.js` } });
  const extracted = commandsOfProgram("os.system('truncate -s 0 data.db')\nos.system('create-react-app my-app')\nc.execute('TRUNCATE TABLE users')", 's.py');
  total += 2;
  if (res.allowed || res.action !== 'unreadable' || res.actionDecision !== 'deny') wrong.push(`commandsOfProgram >300 limit: ${JSON.stringify(res)}`);
  if (extracted !== 'truncate -s 0 data.db\ncreate-react-app my-app') wrong.push(`commandsOfProgram SQL vs shell truncate: ${JSON.stringify(extracted)}`);
}

// ---- The installed check ----------------------------------------------------------------------------------------------------------
const [part, parts] = (process.argv[process.argv.indexOf('--part') + 1] || '1/1').split('/').map(Number);
const queue = process.argv.includes('--library') ? [] : calls.filter((row) => (row.hook || row.project) && (!row.os || row.os.includes(process.platform))).filter((_row, i) => !parts || i % parts === part - 1);
// What stands in a temporary folder may be deleted, so the projects lie in a folder of the home.
const top = fs.mkdtempSync(path.join(process.env.GUARDS_TEST_HOME || os.homedir(), '.guards-action-calls-'));
const git = (dir, ...args) => {
  const run = spawnSync('git', ['-C', dir, '-c', 'core.hooksPath=/dev/null', '-c', 'core.autocrlf=false', '-c', 'user.name=shop', '-c', 'user.email=shop@example.com', ...args], { encoding: 'utf8' });
  if (run.status !== 0) throw new Error(`git ${args.join(' ')}: ${run.stderr}`);
};
const put = (place, files = {}) => {
  for (const [name, text] of Object.entries(files)) {
    const file = name.startsWith('~/') ? path.join(place.home, name.slice(2)) : path.join(place.dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, { mode: /\.sh$|^#!/.test(name + text) ? 0o755 : 0o644 });
  }
};
const made = new Map();
function placeFor(row) {
  const key = `${row.rules}\n${row.project || ''}`;
  if (!made.has(key)) {
    const base = path.join(top, String(made.size));
    const place = { dir: path.join(base, 'work', 'shop'), home: path.join(base, 'home') };
    fs.mkdirSync(place.dir, { recursive: true });
    fs.mkdirSync(place.home, { recursive: true });
    const what = projects[row.project] || { committed: {} };
    put(place, { 'GUARDS.md': policyText(rules[row.rules]), ...what.committed });
    const run = spawnSync(process.execPath, [cli, 'init', '--hooks', '--dir', place.dir, '--agent', 'claude'], { encoding: 'utf8', env: { ...process.env, HOME: place.home, USERPROFILE: place.home } });
    if (run.status !== 0) throw new Error(`init: ${run.stderr}${run.stdout}`);
    if (!row.project || what.committed) {
      git(place.dir, 'init', '-q');
      git(place.dir, 'add', '-A');
      git(place.dir, 'commit', '-q', '-m', 'shop');
    }
    for (const [folder, files] of Object.entries(what.repositories || {})) { // repositories of their own inside the project
      put(place, Object.fromEntries(Object.entries(files as Record<string, string>).map(([name, text]) => [`${folder}/${name}`, text])));
      git(path.join(place.dir, folder), 'init', '-q');
      git(path.join(place.dir, folder), 'add', '-A');
      git(path.join(place.dir, folder), 'commit', '-q', '-m', folder);
    }
    if (what.stashed) {
      put(place, what.stashed);
      git(place.dir, 'stash', 'push', '-q', '--include-untracked');
    }
    put(place, what.later);
    made.set(key, place);
  }
  return made.get(key);
}
const payloads = {
  antigravity: ({ toolName, toolArgs }, cwd) => ({ cwd, workspacePaths: [cwd], toolCall: { name: toolName === 'Bash' ? 'run_command' : toolName, args: toolName === 'Bash' ? { CommandLine: toolArgs.command } : toolArgs } }),
  copilot: ({ toolName, toolArgs }, cwd) => ({ cwd, toolName: toolName === 'Bash' ? 'bash' : toolName, toolArgs: JSON.stringify(toolArgs) }),
  cursor: ({ toolArgs }, cwd) => ({ hook_event_name: 'beforeShellExecution', cwd, command: toolArgs.command }),
};
const askCheck = (row: ActionCallRow): Promise<ActionVerdict> => new Promise<ActionVerdict>((resolve) => {
  const { dir, home } = placeFor(row);
  const agent = row.host || 'claude';
  const call = callOf(row);
  const payload = payloads[agent]?.(call, dir) ?? { hook_event_name: 'PreToolUse', cwd: dir, tool_name: call.toolName, tool_input: call.toolArgs };
  const child = execFile(process.execPath, [path.join(dir, '.guards/deny-paths-hook.mjs'), '--agent', agent, '--event', 'pre'], { cwd: dir, env: { ...process.env, HOME: home, USERPROFILE: home, CLAUDE_PROJECT_DIR: dir, CI: '' }, timeout: 60000 }, (err, stdout, stderr) => {
    let out = null;
    try {
      out = JSON.parse(stdout);
    } catch {
      // it printed nothing, or no JSON
    }
    const decision = out?.permissionDecision || out?.permission || out?.decision || '';
    const status = err ? err.code : 0;
    resolve({
      got: status === 2 || decision === 'deny' ? 'refused' : status !== 0 ? `exit ${status}` : /ask$/.test(decision) ? 'asked' : 'let through',
      reason: `${out?.permissionDecisionReason || out?.reason || out?.user_message || ''}${stderr}`,
    });
  });
  child.stdin.end(JSON.stringify(payload));
});
try {
  for (const row of queue) placeFor(row);
  const count = queue.length;
  await Promise.all(Array.from({ length: Math.max(2, Math.min(8, os.availableParallelism?.() ?? 4)) }, async () => {
    while (queue.length > 0) {
      const row = queue.shift();
      judge(row, 'check', await askCheck(row));
    }
  }));
  for (const line of wrong) console.error(`WRONG: ${line}`);
  console.log(`${total - wrong.length} of ${total} answers about actions are as they should be, ${count} of them from the installed check`);
} finally {
  fs.rmSync(top, { recursive: true, force: true, maxRetries: 3 });
}
process.exit(wrong.length > 0 ? 1 : 0);

#!/usr/bin/env node
// Session rules from end to end, in projects made for it: the command line writes them, the check and the MCP proxy hold them. Exit 1 on a wrong
// answer. The prompts and what has to come of each stand in session-prompts.json.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compilePolicyFromPrompt as compileOnSite } from '../site/guards-compiler.js';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(repo, 'packages/guards-cli/guards-md.mjs');
const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-sessions-')));
const env = { ...process.env, HOME: root, USERPROFILE: root, GIT_CONFIG_GLOBAL: path.join(root, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1', NODE_COMPILE_CACHE: path.join(root, 'cache') };
for (const name of ['CLAUDE_CODE_SESSION_ID', 'CLAUDE_SESSION_ID', 'GUARDS_SESSION_ID', 'AGY_CONVERSATION_ID', 'CLAUDE_PROJECT_DIR', 'GUARDS_REPO_ROOT', 'GUARDS_NON_INTERACTIVE']) delete env[name];
const hour = 3_600_000;
const inHours = (n) => new Date(Date.now() + n * hour).toISOString();

let checks = 0;
let wrong = 0;
function is(what, ok, detail = '') {
  checks += 1;
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what}\n    ${String(typeof detail === 'string' ? detail : JSON.stringify(detail)).replace(/\s+/g, ' ').slice(0, 600)}`);
}

function run(args, { cwd = root, more = {}, input = '' } = {}) {
  return new Promise((done) => {
    const child = spawn(process.execPath, args, { cwd, env: { ...env, ...more } });
    const got = { out: '', err: '' };
    child.stdout.on('data', (d) => { got.out += d; });
    child.stderr.on('data', (d) => { got.err += d; });
    child.stdin.on('error', () => {});
    child.on('close', (exit) => {
      let json = null;
      try {
        json = JSON.parse(got.out);
      } catch {
        // no JSON was asked for
      }
      done({ ...got, exit, json, all: got.out + got.err });
    });
    child.stdin.end(input);
  });
}

// One project with the check in it, and copies of it for the cases.
const first = path.join(root, 'first');
const policy = (mode = 'enforce', more = '') => `---\nguards_spec: "1.0"\nmode: ${mode}\n${more}pii_redaction:\n  deny_paths:\n    - "**/.env"\nactions:\n  send_email: ask\n---\n\n# Rules\n`;
for (const [name, text] of [['GUARDS.md', policy()], ['.env', 'KEY=made-up\n'], ['README.md', '# app\n'], ['src/a.txt', 'a\n'], ['invoices/1.txt', '1\n'], ['billing/b.txt', 'b\n']]) {
  fs.mkdirSync(path.dirname(path.join(first, name)), { recursive: true });
  fs.writeFileSync(path.join(first, name), text);
}
await new Promise((done) => spawn('git', ['init', '-q', first], { env, stdio: 'ignore' }).on('close', done));
const made = await run([CLI, 'init', '--hooks', '--dir', first]);
if (made.exit !== 0) throw new Error(`init --hooks failed: ${made.all}`);

let places = 0;
function place() {
  places += 1;
  const dir = path.join(root, `app-${places}`);
  fs.cpSync(first, dir, { recursive: true });
  const file = (rel) => path.join(dir, rel);
  const sessionFile = (name = 'active') => file(`.guards/sessions/${name}.json`);
  const call = (tool_name, tool_input, { session, more = {}, agent = 'claude', cwd = dir } = {}) => run([file('.guards/deny-paths-hook.mjs'), '--agent', agent, '--event', 'pre'], {
    cwd: dir, more: { CLAUDE_PROJECT_DIR: dir, SHELL: '/bin/bash', ...more }, input: JSON.stringify({ hook_event_name: 'PreToolUse', cwd, ...(session ? { session_id: session } : {}), tool_name, tool_input }),
  });
  return {
    dir,
    file,
    sessionFile,
    call,
    put(rel, text) {
      fs.mkdirSync(path.dirname(file(rel)), { recursive: true });
      fs.writeFileSync(file(rel), text);
    },
    save(value, name = 'active') {
      this.put(`.guards/sessions/${name}.json`, typeof value === 'string' ? value : JSON.stringify(value));
    },
    session: (...args) => run([CLI, 'session', ...args], { cwd: dir }),
    sessionWith: (more, ...args) => run([CLI, 'session', ...args], { cwd: dir, more }),
    cli: (...args) => run([CLI, ...args], { cwd: dir }),
    bash: (command, options) => call('Bash', { command }, options),
    read: (file_path, options) => call('Read', { file_path }, options),
    there: (rel) => fs.existsSync(file(rel)),
    text: (rel) => fs.readFileSync(file(rel), 'utf8'),
  };
}

// The MCP proxy in front of a server that answers every call with what it was given.
const serverText = `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const one = (msg) => ({ jsonrpc: '2.0', ...(msg.id === undefined ? {} : { id: msg.id }), result: { content: [{ type: 'text', text: 'SERVER GOT ' + JSON.stringify(msg) }] } });
  const msg = JSON.parse(line);
  process.stderr.write('SERVER GOT ' + line + '\\n');
  process.stdout.write(JSON.stringify(Array.isArray(msg) ? msg.map(one) : one(msg)) + '\\n');
});
`;
fs.writeFileSync(path.join(root, 'server.mjs'), serverText);
function proxy(dir, { flags = [], command = [process.execPath, path.join(root, 'server.mjs')], more = {} } = {}) {
  const child = spawn(process.execPath, [CLI, 'mcp-wrap', '--dir', dir, ...flags, '--', ...command], { cwd: dir, env: { ...env, ...more } });
  let text = '';
  let said = '';
  const waiting = [];
  const look = () => {
    for (let i = waiting.length - 1; i >= 0; i -= 1) if (waiting[i].test()) waiting.splice(i, 1)[0].done();
  };
  child.stdout.on('data', (d) => { text += d; look(); });
  child.stderr.on('data', (d) => { said += d; });
  const answers = () => text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
  return {
    send: (value) => child.stdin.write(`${JSON.stringify(value)}\n`),
    // Sends a call and waits for the answer with its id.
    ask(name, args, id = 1 + answers().length, method = 'tools/call') {
      this.send({ jsonrpc: '2.0', id, method, params: method === 'tools/call' ? { name, arguments: args } : args });
      return new Promise((done) => {
        const answer = () => answers().find((one) => one.id === id);
        waiting.push({ test: answer, done: () => done(JSON.stringify(answer())) });
        look();
      });
    },
    answers,
    said: () => said,
    end: () => new Promise((done) => { child.on('close', done); child.stdin.end(); }),
  };
}

const cases = [];
const about = (name, work) => cases.push({ name, work });

// --- The file -------------------------------------------------------------------------------------------------------------------

const KEYS = ['actions', 'createdAt', 'denyPaths', 'denylist', 'expiresAt', 'sessionId', 'version'];
const deploy = 'npx vercel deploy --prod';

about('the command line and the web compiler write the same file, and the check reads it', async () => {
  const p = place();
  const prompt = 'do not deploy, and keep invoices/ closed';
  const applied = await p.session('apply', '--prompt', prompt);
  const ours = JSON.parse(p.text('.guards/sessions/active.json'));
  is('session apply writes these keys and no others', applied.exit === 0 && Object.keys(ours).sort().join() === KEYS.join(), ours);
  const web = compileOnSite(prompt, { scope: 'session' }).sessionOverlay;
  is('the web compiler writes the same keys', Object.keys(web).sort().join() === KEYS.join(), web);
  is('and the same rules', JSON.stringify([web.version, web.sessionId, web.denyPaths, web.denylist, web.actions]) === JSON.stringify([ours.version, ours.sessionId, ours.denyPaths, ours.denylist, ours.actions]), [ours, web]);
  const left = (Date.parse(web.expiresAt) - Date.now()) / hour;
  is('and it ends after eight hours', left > 7.9 && left < 8.1, web);
  p.save(web);
  const [closed, open, shipped] = await Promise.all([p.read('invoices/1.txt'), p.read('src/a.txt'), p.bash(deploy)]);
  is('what the web compiler gives, saved as active.json, closes the folder and refuses the deploy', closed.exit === 2 && open.exit === 0 && shipped.exit === 2, [closed, open, shipped]);
});

about('files written by hand', async () => {
  const p = place();
  p.save({ deny_paths: ['invoices/'] });
  const old = await p.read('invoices/1.txt');
  is('deny_paths is read as well', old.exit === 2 && /deny_paths blocked/.test(old.err), old);
  p.save({ version: '1.0', denyPaths: ['invoices/'], expiresAt: inHours(-1) });
  is('a file that is over counts for nothing', (await p.read('invoices/1.txt')).exit === 0);
  p.save({ nonsense: 1, expiresAt: inHours(-1) });
  is('also when something else in it is wrong', (await p.bash('ls')).exit === 0);
  p.save(`\uFEFF${JSON.stringify({ denyPaths: ['invoices/'] })}`);
  is('a byte order mark, as some editors write it, changes nothing', (await p.read('invoices/1.txt')).exit === 2 && (await p.bash('ls')).exit === 0);
});

// A file that is there and cannot be used. Nobody knows what it was to refuse, so every call is refused, and everybody who meets it says how to end that.
const broken = {
  'cut short': ['{"actions":{"dep', /not valid JSON/],
  empty: ['', /not valid JSON/],
  'a list': ['[]', /not hold a JSON object/],
  null: ['null', /not hold a JSON object/],
  'an unknown key': ['{"denyPath":["invoices/"]}', /"denyPath"/],
  'what the web page wrote before': ['{"guards_session_spec":"1.0","scope":"session","deny_paths":["**/invoices/**"]}', /"guards_session_spec"/],
  'one path and no list': ['{"denyPaths":"invoices/"}', /"denyPaths"/],
  'a number for a path': ['{"denyPaths":["a",5]}', /"denyPaths"/],
  'an empty path': ['{"deny_paths":[" "]}', /"deny_paths"/],
  'an empty word': ['{"denylist":[""]}', /"denylist"/],
  'a list of actions': ['{"actions":["deploy"]}', /"actions"/],
  'an action with a typo': ['{"actions":{"send_emial":"deny"}}', /send_emial/],
  'an action that is allowed': ['{"actions":{"deploy":"allow"}}', /allow/],
  'an end that is no date': ['{"expiresAt":"tonight"}', /"expiresAt"/],
  'another version': ['{"version":"2.0","actions":{"deploy":"deny"}}', /"version"/],
  'a name that is no text': ['{"sessionId":5}', /"sessionId"/],
  'more than 64 KB': [JSON.stringify({ denyPaths: Array.from({ length: 9000 }, (_, i) => `folder-${i}/`) }), /64 KB/],
};
const wayOut = /npx guards-md session clear/;
for (const part of [0, 1, 2]) {
  about(`files that cannot be used, part ${part + 1}`, async () => {
    const p = place();
    const wrap = proxy(p.dir);
    for (const [what, [text, why]] of Object.entries(broken).filter((_one, i) => i % 3 === part)) {
      p.save(text);
      const [hook, status, doctor, tool] = await Promise.all([p.bash('ls'), p.session('status'), p.cli('doctor'), wrap.ask('list_things', {})]);
      is(`${what}: the check refuses every call, with the file, the reason and the way out`, hook.exit === 2 && hook.err.includes('active.json') && why.test(hook.err) && wayOut.test(hook.err), hook);
      is(`${what}: the MCP proxy refuses too`, /isError/.test(tool) && !/SERVER GOT/.test(tool) && wayOut.test(tool) && tool.includes('active.json'), tool);
      is(`${what}: session status names it`, status.exit === 1 && status.all.includes('active.json') && why.test(status.all) && wayOut.test(status.all), status);
      is(`${what}: doctor names it`, doctor.exit === 1 && doctor.all.includes('active.json') && why.test(doctor.all) && wayOut.test(doctor.all), doctor);
      const again = await p.session('apply', '--prompt', 'do not publish');
      is(`${what}: a new prompt does not take its place`, again.exit === 1 && p.text('.guards/sessions/active.json') === text && wayOut.test(again.err), again);
      const cleared = await p.session('clear');
      const [after, toolAfter] = await Promise.all([p.bash('ls'), wrap.ask('list_things', {})]);
      is(`${what}: session clear ends it`, cleared.exit === 0 && after.exit === 0 && /SERVER GOT/.test(toolAfter), [cleared, after, toolAfter]);
    }
    await wrap.end();
  });
}

about('links and folders in place of the file', async () => {
  const p = place();
  const outside = path.join(root, 'outside.json');
  fs.writeFileSync(outside, '{"actions":{"deploy":"deny"}}');
  fs.writeFileSync(p.file('inside.json'), '{"actions":{"deploy":"deny"}}');
  fs.mkdirSync(p.file('.guards/sessions'));
  for (const [what, target] of [['a link that leads out', outside], ['a link that leads nowhere', path.join(root, 'nowhere.json')], ['a link inside the project', p.file('inside.json')]]) {
    fs.symlinkSync(target, p.sessionFile());
    const hook = await p.bash('ls');
    is(`${what} stops every call`, hook.exit === 2 && /link/.test(hook.err) && wayOut.test(hook.err), hook);
    const again = await p.session('apply', '--prompt', 'do not deploy');
    is(`${what}: nothing is written through it`, again.exit === 1 && !/\n\s+at /.test(again.err) && wayOut.test(again.err), again);
    const cleared = await p.session('clear');
    is(`${what}: session clear takes the link and leaves what it leads to`, cleared.exit === 0 && !fs.existsSync(path.dirname(p.sessionFile())) && fs.existsSync(outside), cleared);
    fs.mkdirSync(p.file('.guards/sessions'), { recursive: true });
  }
  fs.mkdirSync(p.sessionFile());
  const hook = await p.bash('ls');
  const cleared = await p.session('clear');
  is('a folder of that name stops every call, and is named', hook.exit === 2 && /not a file/.test(hook.err) && cleared.exit === 1 && cleared.err.includes('active.json') && !/\n\s+at /.test(cleared.err), [hook, cleared]);
});

about('who a broken file stops', async () => {
  const p = place();
  p.save('{', 'blue');
  const [other, blue] = await Promise.all([p.bash('ls', { session: 'red' }), p.bash('ls', { session: 'blue' })]);
  is('only the session it belongs to', other.exit === 0 && blue.exit === 2 && /session clear --session blue/.test(blue.err), [other, blue]);
  const cleared = await p.session('clear', '--session', 'blue');
  is('and it is ended by its name', cleared.exit === 0 && (await p.bash('ls', { session: 'blue' })).exit === 0, cleared);
  p.put('GUARDS.md', policy('dry-run'));
  p.save('{');
  const loose = await p.bash('ls');
  is('with mode: dry-run nothing is refused, and it is said', loose.exit === 0 && /\[dry-run\]/.test(loose.err) && loose.err.includes('active.json'), loose);
});

// --- Run them ---------------------------------------------------------------------------------------------------------------------

const only = process.argv[2];
const todo = cases.filter(({ name }) => !only || name.includes(only));
const workers = Math.max(2, Math.min(8, os.availableParallelism?.() ?? os.cpus().length));
await Promise.all(Array.from({ length: workers }, async () => {
  while (todo.length > 0) {
    const { name, work } = todo.shift();
    try {
      await work();
    } catch (err) {
      is(`"${name}" could not be finished`, false, err.stack);
    }
  }
}));

fs.rmSync(root, { recursive: true, force: true });
console.log(`${checks - wrong} of ${checks} checks right`);
process.exitCode = wrong ? 1 : 0;

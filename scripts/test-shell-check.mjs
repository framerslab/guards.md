#!/usr/bin/env node
// On the website a visitor types a command, and the check itself answers it in the browser. This asks that build of the check here,
// without a browser, and holds its answers against those of the installed one:
//   - the commands of hook-calls.json that test-hook-calls.mjs asks in its plain project, in the same project;
//   - the examples of the page, which the installed check is asked as well, in a folder with the files of the page's project.
// There is no git in a browser, and no rg. Where the answer hangs on them the website has to say so, and not give one.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// PART=2/4 asks every fourth one, starting with the second, so that the parts can run side by side.
const [part, parts] = (process.env.PART || '1/1').split('/').map(Number);
const mine = (list) => list.filter((_one, i) => i % parts === part - 1);

let wrong = 0;
const is = (what, ok, detail = '') => {
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what} ${detail}`.trim());
};

// Stand-ins for what a browser has and Node does not. The worker hears and answers through self.
let heard = null;
globalThis.self = { postMessage: (answer) => { heard = answer; } };
const askWorker = (question) => {
  self.onmessage({ data: question });
  return heard;
};
// The page starts a Worker. This one gives no answer to one command, and fails when it is told to.
const workers = [];
const stuck = 'sleep 1';
globalThis.Worker = class {
  constructor(address) {
    this.address = String(address);
    workers.push(this);
  }

  postMessage(question) {
    if (question.command === stuck) return;
    setTimeout(() => {
      if (this.fails) this.onerror();
      else if (!this.ended) this.onmessage({ data: askWorker(question) });
    });
  }

  terminate() {
    this.ended = true;
  }
};

// The files of the site import each other with a stamp. Without it Node would load them a second time, and the two would not meet.
const [stamp] = /\?v=\w+/.exec(fs.readFileSync(path.join(root, 'site/shell-check-worker.js'), 'utf8'));
const { runHookRuntime } = await import(`../site/shell-check.js${stamp}`);
const host = await import(`../site/shell-check-host.js${stamp}`);
const { askTheCheck, examples, project } = await import(`../site/try-command.js${stamp}`);
await import('../site/shell-check-worker.js');

// Every file under a folder, by its name from there. A link is { link: where it leads }.
function filesIn(folder, files = {}, above = '') {
  for (const entry of fs.readdirSync(path.join(folder, above), { withFileTypes: true })) {
    const name = above + entry.name;
    const file = path.join(folder, name);
    if (entry.isDirectory()) filesIn(folder, files, `${name}/`);
    else files[name] = entry.isSymbolicLink() ? { link: fs.readlinkSync(file) } : fs.readFileSync(file, 'utf8');
  }
  return files;
}

function askList(scratch) {
  const list = path.join(scratch, 'calls.json');
  const made = spawnSync(process.execPath, [path.join(root, 'scripts/test-hook-calls.mjs'), '--list', list], { encoding: 'utf8', env: { ...process.env, TMPDIR: scratch } });
  if (made.status !== 0) throw new Error(`test-hook-calls.mjs gave no list: ${made.stderr}`);
  const { project: shop, cases } = JSON.parse(fs.readFileSync(list, 'utf8'));
  const disk = host.diskOf(filesIn(shop));
  const calls = mine(cases);
  let agree = 0;
  let depend = 0;
  for (const { command, want } of calls) {
    const { verdict, said, failed } = host.judge(runHookRuntime, disk, command);
    if (verdict === (want === 'allowed' ? 'through' : want)) agree += 1;
    else if (verdict === 'depends') depend += 1;
    else is(JSON.stringify(command), false, `${verdict}, wanted ${want}. ${failed?.stack ?? said}`);
  }
  is('few answers depend on git', depend * 10 < calls.length, `${depend} of ${calls.length} do`); // else this would prove little
  console.log(`${calls.length} of the ${cases.length} commands asked: ${agree} answered as the list says, ${depend} depend on git, ${calls.length - agree - depend} wrong`);
}

function askExamples(scratch) {
  const home = path.join(scratch, 'home');
  const shop = path.join(home, 'shop');
  for (const [name, text] of Object.entries(project.files)) {
    fs.mkdirSync(path.dirname(path.join(shop, name)), { recursive: true });
    fs.writeFileSync(path.join(shop, name), text);
  }
  const check = '.guards/deny-paths-hook.mjs';
  fs.copyFileSync(path.join(root, check), path.join(shop, check));
  const env = { PATH: process.env.PATH, HOME: home, CLAUDE_PROJECT_DIR: shop, SHELL: '/bin/bash' };
  const list = mine(examples);
  let alike = 0;
  for (const { command, verdict } of list) {
    const input = JSON.stringify({ hook_event_name: 'PreToolUse', cwd: shop, tool_name: 'Bash', tool_input: { command } });
    const real = spawnSync(process.execPath, [check, '--agent', 'claude', '--event', 'pre'], { cwd: shop, encoding: 'utf8', env, input, timeout: 20_000 });
    // A question to a person comes with exit code 0, as JSON on standard output.
    const question = real.status === 0 && real.stdout ? JSON.parse(real.stdout).hookSpecificOutput : null;
    const installed = question ? { verdict: question.permissionDecision === 'ask' ? 'asks' : real.stdout, said: question.permissionDecisionReason }
      : { verdict: { 0: 'through', 2: 'refused' }[real.status] ?? `exit ${real.status}`, said: real.stderr.trim() };
    const website = askWorker({ id: 7, command });
    const isSame = website.id === 7 && website.verdict === installed.verdict && website.said === installed.said;
    if (isSame) alike += 1;
    is(`${command}: the website and the installed check differ`, isSame, JSON.stringify({ website, installed }));
    is(`${command}: the page says ${verdict}, and the check says ${installed.verdict}`, verdict === installed.verdict);
  }
  console.log(`${list.length} of the ${examples.length} examples asked: ${alike} answered word for word as the installed check does`);
}

// The page's side: no worker before the first question, an answer for the newest one only, and two seconds for each.
async function askAsThePage() {
  const pause = (ms) => new Promise((done) => { setTimeout(done, ms); });
  const isOpen = (promise) => Promise.race([promise.then(() => false), pause(50).then(() => true)]);

  is('the page starts no worker by itself', workers.length === 0);
  const long = await askTheCheck('x'.repeat(2001));
  is('a command of 2,001 letters gets no answer and starts nothing', long.verdict === 'none' && workers.length === 0, JSON.stringify(long));
  const older = askTheCheck('cat README.md');
  const newest = await askTheCheck('cat .env');
  is('the newest question is answered, and the older one is not', newest.verdict === 'refused' && await isOpen(older), JSON.stringify(newest));
  is('one worker answers both, with the stamp of the other files', workers.length === 1 && workers[0].address.endsWith(`/site/shell-check-worker.js${stamp}`), workers[0]?.address);

  const start = Date.now();
  const late = await askTheCheck(stuck);
  const took = Date.now() - start;
  is('after two seconds there is no answer, and the worker is ended', late.verdict === 'none' && workers[0].ended && took > 1900 && took < 5000, `${late.verdict} after ${took} ms`);
  askTheCheck(stuck);
  await pause(50);
  const next = await askTheCheck('cat .env');
  is('a question behind a stuck one gets its answer from a new worker', next.verdict === 'refused' && workers.length === 3 && workers[1].ended, `${next.verdict}, ${workers.length} workers`);

  workers[2].fails = true;
  const failed = await askTheCheck('cat .env');
  const after = await askTheCheck('npm run release');
  is('a worker that fails gives no answer, and the next question starts a new one', failed.verdict === 'none' && after.verdict === 'through' && workers.length === 4, `${failed.verdict}, ${after.verdict}, ${workers.length} workers`);

  workers[3].fails = true;
  await askTheCheck('cat .env');
  delete globalThis.Worker;
  const without = await askTheCheck('cat .env');
  is('a browser without workers gives no answer', without.verdict === 'none', without.verdict);
}

// The ways a run of the check can end, and what the website makes of each. Nothing but an answer is given as one.
function checkEndings() {
  const { exit, stderr, stdout } = host.process;
  const askGit = ({ execFileSync }, program = 'git') => {
    try {
      return execFileSync(program);
    } catch {
      return null;
    }
  };
  const refuse = () => {
    stderr.write('no\n');
    exit(2);
  };
  const ends = (what, verdict, run) => {
    const got = host.judge(run, host.diskOf({}), 'ls').verdict;
    is(`${what} is "${verdict}"`, got === verdict, `and not "${got}"`);
  };
  ends('a failure', 'none', () => { throw new Error('made to fail'); });
  ends('a run that stops without an exit', 'none', () => {});
  ends('another exit code', 'none', () => exit(1));
  ends('a refusal without a word', 'none', () => exit(2));
  const question = (permissionDecision, permissionDecisionReason) => stdout.write(JSON.stringify({ hookSpecificOutput: { permissionDecision, permissionDecisionReason } }));
  ends('a question to a person', 'asks', () => {
    question('ask', 'yes or no');
    exit(0);
  });
  ends('a question after git was asked', 'depends', (deps) => {
    askGit(deps);
    question('ask', 'yes or no');
    exit(0);
  });
  ends('a question with another exit code', 'none', () => {
    question('ask', 'yes or no');
    exit(1);
  });
  ends('a question without a word', 'none', () => {
    question('ask', '');
    exit(0);
  });
  ends('another answer on standard output', 'none', () => {
    question('later', 'not now');
    exit(0);
  });
  ends('a refusal, and an exit after it', 'refused', () => {
    try {
      refuse();
    } catch {
      exit(0);
    }
  });
  ends('let through after git was asked', 'depends', (deps) => {
    askGit(deps);
    exit(0);
  });
  ends('refused whatever git says', 'refused', (deps) => {
    askGit(deps);
    refuse();
  });
  ends('refused only as long as git says nothing', 'depends', (deps) => {
    if (askGit(deps) === null) refuse();
    exit(0);
  });
  ends('refused without rg, which is there where the check is installed', 'depends', (deps) => {
    askGit(deps, 'rg');
    refuse();
  });
}

// What the browser lacks, the host makes by hand. It has to do what Node does, with odd names and broken texts as well.
function compareWithNode() {
  const bits = ['', '/', '//', '.', '..', 'a', '.env', 'b.txt/'];
  const names = bits.flatMap((a) => bits.flatMap((b) => bits.map((c) => a + b + c)));
  const same = (what, given) => is(`${what}(${given.map((one) => JSON.stringify(one)).join(', ')})`, host.path[what](...given) === path.posix[what](...given), `gives ${host.path[what](...given)}`);
  for (const name of names) {
    for (const what of ['normalize', 'dirname', 'basename', 'isAbsolute']) same(what, [name]);
    same('join', [name, '..', name]);
    same('resolve', ['/a/b', name, 'c']);
    same('relative', [`/a/${name}`, '/a/b.txt']);
  }
  same('basename', ['a/b.txt', '.txt']);
  same('basename', ['.env', '.env']);
  const texts = ['', '.env', 'LmVudg==', 'LmVudg', 'Lm Vu\ndg=', 'LmVu=dg==', 'L', '-_+/', '2e656e76', '2e656e7', '2e65zz76', '\ufeff.\u00e9\u20ac\ud83d\ude00'];
  const encodings = ['utf8', 'hex', 'base64', 'base64url', 'latin1', 'ascii', 'utf16le'];
  for (const text of texts) for (const from of encodings) for (const to of encodings) {
    is(`${JSON.stringify(text)} from ${from} to ${to}`, host.Buffer.from(text, from).toString(to) === Buffer.from(text, from).toString(to));
  }
}

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-website-'));
try {
  askList(scratch);
  askExamples(scratch);
  if (part === 1) {
    checkEndings();
    compareWithNode();
    await askAsThePage();
  }
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
process.exit(wrong ? 1 : 0);

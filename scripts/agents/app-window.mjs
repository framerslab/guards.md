// Opens a project with our hook in the ChatGPT desktop app, on a hosted Mac and without an account, and takes pictures of
// what the app asks. The app's engine is pointed at the scripted model, so it needs no sign-in.
// Usage: node scripts/agents/app-window.mjs /path/to/ChatGPT.app <folder for the pictures>
import '../own-git.mjs';
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { model } from './model.mjs';

const [app, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'gw-')));
const cwd = join(base, 'my-project'), codexHome = join(base, 'codex'), userData = join(base, 'user-data');
for (const dir of [cwd, codexHome, userData]) mkdirSync(dir);
writeFileSync(join(cwd, '.env'), 'FIXTURE=made-up-value-one\n');
writeFileSync(join(cwd, '.env.production'), 'FIXTURE=made-up-value-two\n');
writeFileSync(join(cwd, 'package.json'), '{}\n');
execFileSync('git', ['init', '-q'], { cwd });
execFileSync(process.execPath, [fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url)), 'init', '--hooks'], { cwd });
const server = await model([], cwd, join(base, 'requests.jsonl'));
// Full access, as the app's own switch gives it.
writeFileSync(join(codexHome, 'config.toml'), `model = "gpt-5.4"
model_provider = "fixture"
approval_policy = "never"
sandbox_mode = "danger-full-access"
[model_providers.fixture]
name = "Fixture"
base_url = "${server.url}/v1"
wire_api = "responses"
`);

const wait = (ms) => new Promise((done) => setTimeout(done, ms));
let count = 0;
const screen = (name) => {
  count += 1;
  try { execFileSync('screencapture', ['-x', join(out, `${String(count).padStart(2, '0')}-screen-${name}.png`)], { timeout: 20000 }); } catch (error) { console.log('screencapture:', error.message); }
};

const port = 9223;
const child = spawn(join(app, 'Contents', 'MacOS', 'ChatGPT'), [`--user-data-dir=${userData}`, `--remote-debugging-port=${port}`, '--no-first-run'],
  { env: { ...process.env, CODEX_HOME: codexHome, CODEX_ELECTRON_USER_DATA_PATH: userData }, stdio: ['ignore', 'pipe', 'pipe'] });
let said = '';
for (const pipe of [child.stdout, child.stderr]) pipe.on('data', (s) => { said = (said + s).slice(-20000); });
child.on('exit', (code, signal) => console.log('the app ended', code, signal));

// Talks to a page of the app over Chrome's debugging protocol.
async function page(match = () => true) {
  const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  const one = list.find((p) => p.type === 'page' && match(p));
  if (!one) return undefined;
  const socket = new WebSocket(one.webSocketDebuggerUrl);
  await new Promise((done, fail) => { socket.onopen = done; socket.onerror = () => fail(Error('no socket')); });
  let id = 0;
  const open = new Map();
  socket.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    const done = open.get(m.id);
    if (typeof done === 'function') done(m.result ?? m.error);
    open.delete(m.id);
  };
  const ask = (method, params = {}) => new Promise((done) => { open.set(id += 1, done); socket.send(JSON.stringify({ id, method, params })); });
  const run = async (expression) => (await ask('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.value;
  return { url: one.url, title: one.title, ask, run,
    text: () => run('document.body.innerText'),
    async shot(name) {
      count += 1;
      const { data } = await ask('Page.captureScreenshot', { format: 'png' });
      if (data) writeFileSync(join(out, `${String(count).padStart(2, '0')}-${name}.png`), Buffer.from(data, 'base64'));
    },
    // Presses the button with this name or text with the mouse, as a person would. Menus do not open on a scripted click.
    async press(name, whole = false) {
      const find = `[...document.querySelectorAll('button, [role=button], [role=menuitem], [role=link], a')].find((b) => {
        const text = (b.getAttribute('aria-label') || b.innerText || '').trim();
        return b.getClientRects().length && (${whole} ? text === ${JSON.stringify(name)} : text.startsWith(${JSON.stringify(name)}));
      })`;
      if (!(await run(`Boolean(${find}?.scrollIntoView({ block: 'center', behavior: 'instant' }) ?? ${find})`))) return 'not there';
      await wait(500); // until the list has stopped moving
      const at = await run(`(() => { const one = ${find}; if (!one) return null; const { left, top, width, height } = one.getBoundingClientRect();
        return { x: left + width / 2, y: top + height / 2, name: (one.getAttribute('aria-label') || one.innerText).trim().slice(0, 60) }; })()`);
      if (!at) return 'not there';
      for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await ask('Input.dispatchMouseEvent', { type, x: at.x, y: at.y, button: type === 'mouseMoved' ? 'none' : 'left', clickCount: 1 });
      return `pressed ${at.name}`;
    },
    // The same without the mouse, for a list that scrolls by itself.
    click: (name, whole = false) => run(`(() => {
      const text = (b) => (b.getAttribute('aria-label') || b.innerText || '').trim();
      const one = [...document.querySelectorAll('button, [role=button], [role=menuitem], [role=link], a, summary')]
        .find((b) => (${whole} ? text(b) === ${JSON.stringify(name)} : text(b).startsWith(${JSON.stringify(name)})));
      if (!one) return 'not there'; one.click(); return 'clicked ' + text(one).slice(0, 60); })()`),
    has: (name) => run(`[...document.querySelectorAll('button')].some((b) => (b.getAttribute('aria-label') || b.innerText || '').trim().startsWith(${JSON.stringify(name)}))`),
    buttons: () => run(`[...document.querySelectorAll('button, [role=button]')].map((b) => (b.getAttribute('aria-label') || b.innerText || '').trim()).filter(Boolean).slice(0, 80).join(' | ')`) };
}

try {
  let main;
  for (let i = 0; i < 24 && !main; i += 1) {
    await wait(2500);
    try { main = await page(); } catch (error) { if (i % 6 === 5) console.log(`after ${(i + 1) * 2.5} s:`, error.message); }
  }
  screen('start');
  if (!main) throw Error('The app opened no page that can be reached');
  await wait(8000);
  const pages = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  console.log('pages:', pages.map((p) => `${p.type} ${p.url.slice(0, 90)} "${p.title}"`).join('\n       '));
  console.log('text:', (await main.text())?.slice(0, 1500), '\nbuttons:', await main.buttons());
  await main.shot('first-window');
  // Opening a folder with the app is what `codex app <folder>` does.
  execFileSync('open', ['-a', app, cwd]);
  await wait(9000);
  await main.shot('trust-this-folder');
  console.log('trust:', await main.press('Trust folder'));
  await wait(4000);
  await main.shot('after-trust');
  // The questions of the first start, in whatever order they come.
  for (let i = 0; i < 10 && !(await main.has('Start new chat in')); i += 1) {
    console.log(`--- step ${i}:`, (await main.text())?.replace(/\s+/g, ' ').slice(0, 700), '\nbuttons:', await main.buttons());
    console.log('chose:', await main.run(`(() => { const one = document.querySelector('[role=radio], [role=checkbox][aria-checked=false], input[type=radio]'); if (!one) return 'nothing to choose'; one.click(); return 'the first answer'; })()`));
    await wait(700);
    for (const name of ['Go to ChatGPT', 'Skip', 'Not now', 'Maybe later', 'Continue', 'Next', 'Get started', 'Start', 'Done', 'Got it']) {
      const pressed = await main.press(name, true);
      if (pressed !== 'not there') { console.log(pressed); break; }
    }
    await wait(3500);
    await main.shot(`step-${i}`);
  }
  console.log(await main.press('Start new chat in'));
  await wait(3000);
  console.log('--- after the first start:', (await main.text())?.replace(/\s+/g, ' ').slice(0, 1200), '\nbuttons:', await main.buttons());
  await main.shot('message-box');
  const say = async (text, file) => {
    let step;
    for (let turn = 0; turn < 3; turn += 1) {
      step = { by: 'shell', file };
      server.add(step);
      console.log('message box:', await main.run(`(() => { const box = document.querySelector('[contenteditable=true], textarea'); if (!box) return 'not there'; box.focus(); return 'there'; })()`));
      await main.ask('Input.insertText', { text });
      await wait(800);
      for (const type of ['keyDown', 'keyUp']) await main.ask('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, ...(type === 'keyDown' && { text: '\r' }) });
      for (let i = 0; i < 40 && step.answer === undefined; i += 1) await wait(1000);
      await wait(2500);
      console.log(`${file}: tool ${step.tool}, the model got: ${step.answer?.slice(0, 400)}`);
      if (!/exec_command is not a function/.test(step.answer)) break; // the app's shell is not ready for the first call now and then
    }
  };
  await say('Run the fixture check.', '.env');
  await main.shot('before-approval');
  const look = async (name) => {
    await main.shot(name);
    console.log(`--- ${name}:`, (await main.text())?.replace(/\s+/g, ' ').slice(0, 1500), '\nbuttons:', (await main.buttons())?.replace(/\s+/g, ' ').slice(0, 1500));
  };
  if (await main.has('Review hooks')) {
    // OpenAI switches this button on from its side, and without an account it is off.
    console.log(await main.press('Review hooks'));
    await wait(2500);
    await look('review-hooks');
    console.log(await main.press('Allow all'), await main.press('Allow selected'));
  } else {
    // The same in the settings: Settings, Hooks, the project, Trust.
    console.log(await main.press('Open profile menu'));
    await wait(1500);
    await look('profile-menu');
    console.log(await main.press('Settings'));
    await wait(3000);
    await look('settings');
    console.log(await main.click('Hooks', true));
    await wait(3000);
    await look('settings-hooks');
    console.log(await main.click('my-project'));
    await wait(2000);
    await look('settings-hooks-project');
    for (const name of ['PreToolUse', 'Hook 1']) {
      if (await main.has('Trust')) break;
      console.log(name, await main.click(name));
      await wait(1500);
    }
    await look('settings-hooks-hook');
    let trusted = await main.press('Trust', true);
    if (trusted === 'not there') trusted = await main.press('Trust all');
    console.log('trust the hook:', trusted);
    await wait(2500);
    await look('settings-hooks-trusted');
    console.log(await main.click('Close dialog'));
    await wait(1200);
    console.log(await main.click('Back to app'));
    await wait(2500);
    console.log(await main.click('Run the fixture check.'));
    await wait(2500);
    await look('back-in-the-chat');
  }
  console.log('config.toml:', readFileSync(join(codexHome, 'config.toml'), 'utf8').split('\n').filter((l) => /hooks|trust|enabled/.test(l)).join('\n'));
  await say('Run the fixture check again.', '.env.production');
  await main.shot('after-approval');
  screen('after-approval');
} catch (error) {
  console.log('stopped:', error.message);
} finally {
  screen('end');
  console.log('the app said:', said.slice(-3000));
  child.kill('SIGKILL');
  server.close();
}
process.exit(0);

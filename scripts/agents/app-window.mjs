// Opens a project with our hook in the ChatGPT desktop app, on a hosted Mac and without an account, and takes pictures of
// what the app asks. The app's engine is pointed at the scripted model, so it needs no sign-in.
// Usage: node scripts/agents/app-window.mjs /path/to/ChatGPT.app <folder for the pictures>
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { model } from './model.mjs';

const [app, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const base = realpathSync.native(mkdtempSync(join(tmpdir(), 'gw-')));
const cwd = join(base, 'my-project'), codexHome = join(base, 'codex'), userData = join(base, 'user-data');
for (const dir of [cwd, codexHome, userData]) mkdirSync(dir);
writeFileSync(join(cwd, '.env'), 'FIXTURE=1234\n');
writeFileSync(join(cwd, 'package.json'), '{}\n');
execFileSync('git', ['init', '-q'], { cwd });
execFileSync(process.execPath, [fileURLToPath(new URL('../../packages/guards-cli/guards-md.mjs', import.meta.url)), 'init', '--hooks'], { cwd });
const server = await model([{ by: 'shell', file: '.env' }], cwd, join(base, 'requests.jsonl'));
writeFileSync(join(codexHome, 'config.toml'), `model = "gpt-5.4"
model_provider = "fixture"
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
  socket.onmessage = ({ data }) => { const m = JSON.parse(data); open.get(m.id)?.(m.result ?? m.error); open.delete(m.id); };
  const ask = (method, params = {}) => new Promise((done) => { open.set(id += 1, done); socket.send(JSON.stringify({ id, method, params })); });
  const run = async (expression) => (await ask('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.value;
  return { url: one.url, title: one.title, ask, run,
    text: () => run('document.body.innerText'),
    async shot(name) {
      count += 1;
      const { data } = await ask('Page.captureScreenshot', { format: 'png' });
      if (data) writeFileSync(join(out, `${String(count).padStart(2, '0')}-${name}.png`), Buffer.from(data, 'base64'));
    },
    // Presses the button with this name or text, as a person would.
    press: (name) => run(`(() => { const all = [...document.querySelectorAll('button, [role=button], [role=menuitem], a')];
      const one = all.find((b) => (b.getAttribute('aria-label') || b.innerText || '').trim().startsWith(${JSON.stringify(name)}));
      if (!one) return 'not there'; one.click(); return 'pressed ' + (one.getAttribute('aria-label') || one.innerText).trim().slice(0, 60); })()`),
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
  // Opening a folder with the app is what \`codex app <folder>\` does.
  execFileSync('open', ['-a', app, cwd]);
  await wait(9000);
  screen('folder-opened');
  for (const p of (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).filter((p) => p.type === 'page')) {
    const one = await page((q) => q.id === p.id);
    console.log(`--- ${p.url.slice(0, 90)}\ntext:`, (await one.text())?.slice(0, 1800), '\nbuttons:', await one.buttons());
    await one.shot('folder-opened');
  }
} catch (error) {
  console.log('stopped:', error.message);
} finally {
  screen('end');
  console.log('the app said:', said.slice(-3000));
  child.kill('SIGKILL');
  server.close();
}
process.exit(0);

// Does with Codex what the ChatGPT desktop app does. The app has no hooks of its own: it starts the Codex engine it carries
// with `codex app-server` and sends it one JSON message a line. This opens a project and starts a turn in the same way, and
// makes the two writes that stand behind the app's buttons: "Trust folder", and "Allow all" under "Review hooks".
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const quoted = (name) => `"${name.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;

// `trust`: a person said yes to "Trust this folder?". `approve`: a person let the hooks run. `edit`: called after the
// approval, to change the hook's file and see what the engine makes of it.
// Returns how the engine ended, and `told`: what the app is told about the hooks at each moment, in order.
export async function turn({ command, cwd, env, prompt, trust, approve, edit, limit }) {
  const child = spawn(command, ['-c', 'features.code_mode_host=true', 'app-server'], { cwd, env, detached: process.platform !== 'win32', stdio: 'pipe' });
  const told = [], waiting = new Map();
  let errors = '', count = 0, finished, ended = false, timedOut = false;
  const over = new Promise((done) => { finished = done; });
  const gone = new Promise((done) => {
    child.on('error', (error) => { errors += error.message; done(null); });
    child.on('close', (code) => done(code));
  }).then((code) => {
    ended = true;
    for (const { fail } of waiting.values()) fail(Error('The engine ended before it answered'));
    finished();
    return code;
  });
  child.stdin.on('error', () => {});
  child.stderr.on('data', (s) => { errors = (errors + s).slice(-16000); });
  const send = (message) => { if (!ended) child.stdin.write(JSON.stringify(message) + '\n'); };
  const ask = (method, params) => new Promise((done, fail) => {
    const id = (count += 1);
    waiting.set(id, { done, fail });
    send({ id, method, params });
  });
  createInterface({ input: child.stdout }).on('line', (line) => {
    let message;
    try { message = JSON.parse(line); } catch { return; }
    if (message.method && message.id !== undefined) send({ id: message.id, result: { decision: 'accept' } }); // a question to the person
    else if (message.id !== undefined) {
      const { done, fail } = waiting.get(message.id) ?? {};
      waiting.delete(message.id);
      if (message.error) fail?.(Error(message.error.message));
      else done?.(message.result);
    } else if (/^hook\/|^(?:configWarning|warning|error|deprecationNotice)$/.test(message.method)) {
      const { run } = message.params;
      told.push(run ? `${message.method}: ${run.eventName} ${run.status}${run.entries.length ? `, ${run.entries.map((e) => `${e.kind}: ${e.text}`).join('; ')}` : ''}`
        : `${message.method}: ${JSON.stringify(message.params)}`);
    } else if (message.method === 'turn/completed') finished();
  });

  // What the app shows a person about this project's hooks. It counts those that are untrusted or modified.
  const list = async (when) => {
    const { data } = await ask('hooks/list', { cwds: [cwd] });
    const hooks = data.flatMap((entry) => entry.hooks);
    const said = data.flatMap((entry) => [...entry.warnings, ...entry.errors.map((e) => e.message)]);
    told.push(`hooks/list ${when}: ${hooks.map((h) => `${h.source} ${h.eventName} ${h.trustStatus}, enabled ${h.enabled}`).join('; ') || 'no hooks'}${said.length ? `. Said: ${said.join(' ')}` : ''}`);
    return hooks;
  };
  const write = async (what, edits) => {
    const { status } = await ask('config/batchWrite', { edits, filePath: null, expectedVersion: null, reloadUserConfig: true });
    told.push(`config/batchWrite, ${what}: ${status}`);
  };
  const timer = setTimeout(() => { timedOut = true; finished(); }, Math.max(1, limit));
  try {
    const { userAgent } = await ask('initialize', { clientInfo: { name: 'guards-md-check', title: 'guards-md check', version: '1' }, capabilities: { experimentalApi: true, requestAttestation: false } });
    told.push(`initialize: ${userAgent}`);
    send({ method: 'initialized' });
    await list('when the folder is opened');
    if (trust) {
      await write('"Trust folder"', [{ keyPath: `projects.${quoted(cwd)}.trust_level`, value: 'trusted', mergeStrategy: 'replace' }]);
      const hooks = await list('after "Trust folder"');
      if (approve) {
        await write('"Allow all"', hooks.flatMap(({ key, currentHash }) => [
          { keyPath: `hooks.state.${quoted(key)}.enabled`, value: true, mergeStrategy: 'upsert' },
          { keyPath: `hooks.state.${quoted(key)}.trusted_hash`, value: currentHash, mergeStrategy: 'upsert' },
        ]));
        await list('after "Allow all"');
        if (edit) {
          edit();
          await list('after the hook in the project was changed');
        }
      }
    }
    // The app's "Full access".
    const { thread } = await ask('thread/start', { cwd, approvalPolicy: 'never', sandbox: 'danger-full-access' });
    await ask('turn/start', { threadId: thread.id, input: [{ type: 'text', text: prompt, text_elements: [] }] });
    await over;
    if (!trust && !ended) await list('after the turn');
    told.push(`config.toml after the turn: ${/trust_level = "\w+"/.exec(readFileSync(join(env.CODEX_HOME, 'config.toml'), 'utf8'))?.[0] ?? 'nothing about trust'}`);
  } catch (error) {
    errors += error.message;
    finished();
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    await Promise.race([gone, new Promise((done) => setTimeout(done, 3000))]);
    try { if (process.platform === 'win32') child.kill(); else process.kill(-child.pid, 'SIGKILL'); } catch {}
  }
  return { code: timedOut ? null : 0, timedOut, output: [...told, errors].join('\n'), told };
}

// Loaded into every `node` that an agent starts, by NODE_OPTIONS. When that node runs our hook, this writes down what the
// hook was given, what it answered, how it ended and how long it took. It changes nothing about the hook itself.
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');

const words = [...process.execArgv, ...process.argv.slice(1)];
if (process.env.GUARDS_HOOK_LOG && words.some((word) => word.includes('deny-paths-hook.mjs'))) {
  const start = Date.now();
  const note = { input: '', stdout: '', stderr: '' };
  const { readFileSync, appendFileSync } = fs;
  fs.readFileSync = function (file, ...rest) {
    const got = readFileSync.call(this, file, ...rest);
    if (file === 0) note.input = String(got);
    return got;
  };
  for (const name of ['stdout', 'stderr']) {
    const { write } = process[name];
    process[name].write = function (text, ...rest) {
      note[name] += text;
      return write.call(this, text, ...rest);
    };
  }
  process.on('uncaughtExceptionMonitor', (error) => { note.stderr += error.message; });
  process.on('exit', (exit) => {
    const after = (name, or) => (words.includes(name) ? words[words.indexOf(name) + 1] : or);
    const row = { agent: after('--agent', 'claude'), event: after('--event', 'pre'), exit, ms: Date.now() - start, cwd: process.cwd(),
      CLAUDE_PROJECT_DIR: process.env.CLAUDE_PROJECT_DIR ?? null, ...note };
    if (process.platform !== 'win32') row.started_by = String(spawnSync('ps', ['-o', 'args=', '-p', String(process.ppid)]).stdout || '').trim();
    appendFileSync(process.env.GUARDS_HOOK_LOG, `${JSON.stringify(row)}\n`);
  });
}

// cc.mjs: the real Claude Code on this Mac, prompts off, against the scripted model, in a scratch project with a home of its own.
// Used as a module: run({ list, files, change(settings, local), lines }) gives the answer to each line.
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
const R = '/Users/johnn/.claude/handoffs/guards-lock-1231/repo';
const { model } = await import(`${R}/scripts/agents/model.mjs`);
export async function run({ list, files, change = () => {}, lines, lockArgs = [], from = '', flags = [], keepLog = false }) {
  mkdirSync('/Users/johnn/.claude/handoffs/guards-lock-1231/fix-scratch/cc/runs', { recursive: true });
  const base = realpathSync.native(mkdtempSync('/Users/johnn/.claude/handoffs/guards-lock-1231/fix-scratch/cc/runs/r-'));
  const [cwd, home] = [join(base, 'project'), join(base, 'home')];
  for (const d of [cwd, home, join(base, 'tmp'), join(home, '.cache')]) mkdirSync(d, { recursive: true });
  const env = { HOME: home, TMPDIR: join(base, 'tmp'), PATH: process.env.PATH, SHELL: '/bin/bash', LANG: 'en_US.UTF-8', GIT_CONFIG_GLOBAL: join(home, 'gitconfig'), GIT_CONFIG_NOSYSTEM: '1', NO_PROXY: '127.0.0.1,localhost' };
  writeFileSync(env.GIT_CONFIG_GLOBAL, '[user]\n\tname = Fixture\n\temail = fixture@example.test\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n');
  for (const [f, text] of Object.entries(files)) { const at = f.startsWith('~/') ? join(home, f.slice(2)) : join(cwd, f); mkdirSync(dirname(at), { recursive: true }); writeFileSync(at, text); }
  writeFileSync(join(cwd, 'GUARDS.md'), `---\nguards_spec: "1.0"\nmode: enforce\npii_redaction:\n  deny_paths: ${JSON.stringify(list)}\n---\n`);
  const exec = (cmd, ...args) => execFileSync(cmd, args, { cwd, env, stdio: 'pipe', encoding: 'utf8' });
  exec('git', 'init', '-q'); exec('git', 'add', '-A'); exec('git', 'commit', '-qm', 'Start');
  exec('node', `${R}/packages/guards-cli/guards-md.mjs`, 'init', '--hooks', '--agent', 'claude');
  let said = '';
  try { said = exec('node', `${R}/packages/guards-cli/guards-md.mjs`, 'lock', '--agent', 'claude', ...lockArgs); } catch (e) { said = `EXIT ${e.status} ${e.stdout}${e.stderr}`; }
  const [sf, lf] = [join(cwd, '.claude/settings.json'), join(cwd, '.claude/settings.local.json')];
  const [settings, local] = [sf, lf].map((f) => JSON.parse(readFileSync(f, 'utf8')));
  change(settings, local, { cwd, home });
  writeFileSync(sf, JSON.stringify(settings, null, 2)); writeFileSync(lf, JSON.stringify(local, null, 2));
  const steps = lines.map((line) => ({ by: 'shell', line }));
  const start = from ? join(cwd, from) : cwd;
  const server = await model(steps, start, join(base, 'log.jsonl'), {});
  Object.assign(env, { ANTHROPIC_BASE_URL: server.url, ANTHROPIC_API_KEY: 'fixture', CLAUDE_CONFIG_DIR: join(home, '.claude'), CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1' });
  const child = spawn('/opt/homebrew/bin/claude', ['-p', '--dangerously-skip-permissions', '--strict-mcp-config', '--no-session-persistence', ...flags, 'Run the fixture check.'], { cwd: start, env, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; for (const p of [child.stdout, child.stderr]) p.on('data', (s) => { out = (out + s).slice(-4000); });
  const timer = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, 90000);
  await Promise.race([once(child, 'close'), once(child, 'error')]); clearTimeout(timer); server.close();
  const answers = steps.map((s) => String(s.answer ?? 'NO ANSWER'));
  if (!keepLog) rmSync(base, { recursive: true, force: true });
  return { answers, said, out, base, settings, local };
}

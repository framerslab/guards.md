#!/usr/bin/env node
// test-hook-calls.mjs: makes a project with secrets in it, installs the hook from this checkout, and hands it the calls a
// coding agent makes. Each call is one that must be refused or one that must be let through; exit 1 on a wrong answer.
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const project = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'guards-hook-')), 'shop');
const put = (file, text) => {
  fs.mkdirSync(path.dirname(path.join(project, file)), { recursive: true });
  fs.writeFileSync(path.join(project, file), text);
};
put('README.md', '# shop\n');
put('src/index.js', 'export const a = 1;\n');
put('src/a b.js', 'x\n');
put('notes.txt', 'x\n');
put('package.json', '{"scripts":{}}\n');
put('clean/deep/a.ts', 'x\n');
put('clean/.env.example', 'KEY=\n');
put('.env', 'KEY=made-up\n');
put('.env.example', 'KEY=\n');
put('certs/server.pem', 'x\n');
put('keys/id_ed25519', 'x\n');
put('node_modules/x/test.pem', 'x\n');
put('private/.env', 'KEY=made-up\n');
put('private/.env.local', 'KEY=made-up\n');
put('private/notes.txt', 'x\n');
put('vendored/node_modules/y/deep.pem', 'x\n');
put('strict/GUARDS.md', '---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths:\n    - "**/*.example"\n    - "**/plain.txt"\n---\n');
put('strict/a.example', 'KEY=\n');
put('strict/plain.txt', 'KEY=\n');
put('linked/readme.txt', 'x\n');
fs.symlinkSync('../private', path.join(project, 'linked/there'));
for (let i = 0; i < 3000; i += 1) put(`many/${i % 30}/f${i}.txt`, 'x\n');
put('.gitignore', '.env\nnode_modules\ncerts\nkeys\nprivate\n');
put('tracked/site.pem', 'KEY\n');
put('deep/a/b/server.pem', 'KEY\n');
spawnSync('git', ['init', '-q', project], { stdio: 'inherit' });
spawnSync('git', ['-C', project, 'add', 'README.md', 'src', 'tracked'], { stdio: 'inherit' });
const install = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', project], { encoding: 'utf8' });
if (install.status !== 0) throw new Error(`init --hooks failed: ${install.stderr}`);

let wrong = 0;
let total = 0;
const cases = [];
const shell = (command, want) => cases.push({ command, want });
function ask({ command, want }) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [path.join(project, '.guards/deny-paths-hook.mjs'), '--agent', 'claude', '--event', 'pre'], {
      cwd: project,
      env: { ...process.env, CLAUDE_PROJECT_DIR: project },
    }, (err, stdout, stderr) => {
      const status = err ? err.code : 0;
      const got = status === 2 ? 'refused' : status === 0 ? 'allowed' : `exit ${status}`;
      total += 1;
      if (got !== want) {
        wrong += 1;
        console.error(`WRONG: ${got}, wanted ${want}: ${JSON.stringify(command)} ${(stderr || stdout).trim()}`);
      }
      resolve();
    });
    child.stdin.end(JSON.stringify({ hook_event_name: 'PreToolUse', cwd: project, tool_name: 'Bash', tool_input: { command } }));
  });
}

// The calls stand in hook-calls.json, by the answer they must get and why. A new way past the hook goes there first.
const calls = JSON.parse(fs.readFileSync(path.join(repo, 'scripts/hook-calls.json'), 'utf8'));
for (const [want, groups] of Object.entries(calls)) for (const list of Object.values(groups)) for (const command of list) shell(command, want);
// rg itself says which files a type holds; without rg on the machine such a search is refused.
if (spawnSync('rg', ['--version']).status === 0) shell('rg -uu -t js KEY deep', 'allowed');

await Promise.all(Array.from({ length: 8 }, async () => {
  while (cases.length > 0) await ask(cases.shift());
}));

// A search of a folder with thousands of files answers well inside an agent's limit for a hook.
const before = Date.now();
await ask({ command: 'rg KEY many', want: 'allowed' });
await ask({ command: 'grep -r KEY many', want: 'allowed' });
total += 1;
if (Date.now() - before > 6000) {
  wrong += 1;
  console.error(`WRONG: two searches of 3,000 files took ${Date.now() - before} ms`);
}

// A second copy of the repository, with the first one gone, runs its own hook: Cline's file must not name the first's folder.
const all = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'install-hooks', '--all-agents', '--dir', project], { encoding: 'utf8' });
if (all.status !== 0) throw new Error(`install-hooks --all-agents failed: ${all.stderr}`);
const copy = path.join(path.dirname(project), 'second copy');
fs.renameSync(project, copy);
const cline = spawnSync('sh', [path.join(copy, '.clinerules/hooks/PreToolUse')], {
  cwd: copy,
  encoding: 'utf8',
  input: JSON.stringify({ preToolUse: { toolName: 'read_file', parameters: { path: '.env' } } }),
});
total += 1;
if (!`${cline.stdout}${cline.stderr}`.includes('deny_paths blocked')) {
  wrong += 1;
  console.error(`WRONG: Cline's hook in a second copy did not refuse .env: exit ${cline.status} ${cline.stdout}${cline.stderr}`);
}

console.log(`${total - wrong} of ${total} calls answered as they should be`);
process.exit(wrong ? 1 : 0);

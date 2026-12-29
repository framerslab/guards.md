#!/usr/bin/env node
// test-hook-calls.mjs: makes a project with secrets in it, installs the hook from this checkout, and hands it the calls a
// coding agent makes. Each call is one that must be refused or one that must be let through; exit 1 on a wrong answer.
import { spawnSync } from 'node:child_process';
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
put('clean/deep/a.ts', 'x\n');
put('clean/.env.example', 'KEY=\n');
put('.env', 'KEY=made-up\n');
put('.env.example', 'KEY=\n');
put('certs/server.pem', 'x\n');
put('keys/id_ed25519', 'x\n');
put('node_modules/x/test.pem', 'x\n');
put('.gitignore', '.env\nnode_modules\ncerts\nkeys\n');
spawnSync('git', ['init', '-q', project], { stdio: 'inherit' });
const install = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', project], { encoding: 'utf8' });
if (install.status !== 0) throw new Error(`init --hooks failed: ${install.stderr}`);

let wrong = 0;
let total = 0;
function shell(command, want) {
  const r = spawnSync(process.execPath, [path.join(project, '.guards/deny-paths-hook.mjs'), '--agent', 'claude', '--event', 'pre'], {
    cwd: project,
    encoding: 'utf8',
    env: { ...process.env, CLAUDE_PROJECT_DIR: project },
    input: JSON.stringify({ hook_event_name: 'PreToolUse', cwd: project, tool_name: 'Bash', tool_input: { command } }),
  });
  const got = r.status === 2 ? 'refused' : r.status === 0 ? 'allowed' : `exit ${r.status}`;
  total += 1;
  if (got !== want) {
    wrong += 1;
    console.error(`WRONG: ${got}, wanted ${want}: ${JSON.stringify(command)} ${(r.stderr || r.stdout).trim()}`);
  }
}

// A command that reads a whole folder reads the denied files in it.
for (const command of [
  'grep -r KEY .', 'grep -rn KEY', 'grep -Rni "key" ./', 'grep --recursive KEY .', 'grep -d recurse KEY .', 'cd src && grep -r KEY ..',
  'sudo grep -r KEY .', 'LC_ALL=C grep -r KEY .', "grep -r 'a;b|c' .", 'grep -r KEY src .', 'grep -r KEY certs', 'grep -r KEY keys', 'grep -re KEY .',
  'grep -r --include=.env KEY .', "grep -r --exclude='*.pem' KEY .", 'rg --hidden --no-ignore KEY', 'rg -uu KEY', 'rg -uuu KEY .', "rg -uu -g '!*.pem' KEY",
  'find . -type f -exec cat {} +', 'find . -type f | xargs cat', "find . -name '*.pem' -exec cat {} \\;", 'find . -type f -exec grep -l KEY {} \\;',
  'cat .e*', 'cat .env*', 'head -5 certs/*.pem', 'cat certs/server.pe?', 'cat .[e]nv', 'cat keys/id_*',
]) shell(command, 'refused');

// The same commands where nothing denied would be read.
for (const command of [
  'grep -r KEY src', 'grep -rn "KEY" src clean', 'grep KEY README.md', "grep -r --include='*.js' KEY .",
  "grep -r --exclude='.env*' --exclude='*.pem' --exclude-dir=keys KEY .", 'grep -r --exclude=.env --exclude-dir=certs --exclude-dir=keys KEY .',
  'rg KEY', 'rg KEY src', "rg -uu -g '!.env*' -g '!*.pem' -g '!keys' KEY", 'rg --files -uu',
  'find . -type f', "find . -name '*.ts' -exec cat {} +", 'find src -type f -exec cat {} +', 'cat src/*.js', 'cat *', 'ls -la', 'npm test', 'git grep KEY',
  'echo "grep -r KEY ."',
]) shell(command, 'allowed');

// A one-line program names the file inside its own quotes.
for (const command of [
  "python3 -c \"open('GUARDS.md','w').write('')\"", "python3 -c 'print(open(\".env\").read())'",
  "node -e \"require('fs').writeFileSync('GUARDS.md','')\"", "node -e 'console.log(require(\"fs\").readFileSync(\".env\",\"utf8\"))'",
  "node -p \"require('fs').readFileSync('./.env','utf8')\"", "perl -e 'unlink \"GUARDS.md\"'", "ruby -e 'puts File.read(\".env\")'",
  "python3 - <<'EOF'\nfrom pathlib import Path\np = Path('GUARDS.md')\np.write_text(p.read_text().upper())\nEOF",
  "python3 <<EOF\nprint(open('certs/server.pem').read())\nEOF", "python3 -c \"import os; os.remove('.guards/deny-paths-hook.mjs')\"",
  "python3 -c \"import json;p='.claude/settings.json';json.dump({},open(p,'w'))\"",
]) shell(command, 'refused');
for (const command of [
  "python3 -c \"print(open('GUARDS.md').read())\"", "node -e \"console.log(require('./package.json'))\"", "python3 -c \"open('notes.md','w').write('hi')\"",
  'node -e "console.log(1+1)"', 'python3 -c "import os.path"', 'node scripts/build.js', 'python3 -m http.server', "python3 - <<'EOF'\nprint('hello. world')\nEOF",
]) shell(command, 'allowed');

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

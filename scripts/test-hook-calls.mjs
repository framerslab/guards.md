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
put('lists/all.txt', 'README.md\n.env\n');
put('lists/fine.txt', 'README.md\nnotes.txt\n');
put('lists/fewer.gitignore', 'node_modules\n');
put('lists/same.gitignore', 'dist\n.env\ncerts\nkeys\nprivate\n');
put('.dockerignore', '.git\n.env\n');
put('.cursorignore', '.env\n');
put('.prettierignore', 'dist\nprettier\n');
put('apps/shop/.gitignore', '.env\nout\n');
spawnSync('git', ['init', '-q', project], { stdio: 'inherit' });
spawnSync('git', ['-C', project, 'add', 'README.md', 'src', 'tracked'], { stdio: 'inherit' });
const install = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', project], { encoding: 'utf8' });
if (install.status !== 0) throw new Error(`init --hooks failed: ${install.stderr}`);

let wrong = 0;
let total = 0;
const cases = [];
const shell = (command, want) => cases.push({ command, want });
function ask({ command, want, tool = 'Bash', dir = project, input = { command }, agent = 'claude', payload }) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [path.join(dir, '.guards/deny-paths-hook.mjs'), '--agent', agent, '--event', 'pre'], {
      cwd: dir,
      env: { ...process.env, CLAUDE_PROJECT_DIR: dir },
      timeout: 20_000, // a hook that never answers is a wrong answer
    }, (err, stdout, stderr) => {
      const status = err ? err.code : 0;
      const got = status === 2 ? 'refused' : status === 0 ? 'allowed' : `exit ${status}`;
      total += 1;
      if (got !== want) {
        wrong += 1;
        console.error(`WRONG: ${got}, wanted ${want}: ${JSON.stringify(command || payload || { tool, input })} ${(stderr || stdout).trim()}`);
      }
      resolve();
    });
    child.stdin.end(JSON.stringify(payload || { hook_event_name: 'PreToolUse', cwd: dir, tool_name: tool, tool_input: input }));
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

// Claude Code on Windows calls its shell PowerShell.
for (const command of ['Get-Content .env', "[IO.File]::ReadAllText('.env')", 'Remove-Item GUARDS.md', 'Get-ChildItem -Recurse -File | Select-String KEY', 'dir | type', 'dir | cat', 'ls -Recurse | cat']) await ask({ command, want: 'refused', tool: 'PowerShell' });
for (const command of ['Get-Content README.md', "Test-Path '.env'", 'Get-ChildItem', 'dir', 'ls src | cat']) await ask({ command, want: 'allowed', tool: 'PowerShell' });

// An edit tool may change an ignore file as long as the denied files it keeps out stay out.
const held = '.env\nnode_modules\ncerts\nkeys\nprivate\n';
const file = '.gitignore';
const patch = (body) => `*** Begin Patch\n${body}\n*** End Patch`;
for (const [tool, input] of [
  ['Write', { file_path: file, content: 'node_modules\n' }],
  ['MultiEdit', { file_path: file, edits: [{ old_string: '.env\n', new_string: '' }, { old_string: 'private\n', new_string: 'private\n/.env\n' }] }], // only the one at the top stays out
  ['Write', { file_path: file, content: held.replace('certs\n', '') }],
  ['Write', { file_path: file, content: `${held}!.env\n` }],
  ['Write', { file_path: 'src/.gitignore', content: '!.env\n' }],
  ['Write', { file_path: '.dockerignore', content: '.git\n' }],
  ['Edit', { file_path: file, old_string: '.env\n', new_string: '' }],
  ['Edit', { file_path: file, old_string: '.env\n', new_string: '# .env\n' }],
  ['Edit', { file_path: path.join(project, file), old_string: '.env\nnode_modules', new_string: 'node_modules' }],
  ['MultiEdit', { file_path: file, edits: [{ old_string: 'keys\n', new_string: 'keys\ndist\n' }, { old_string: '.env\n', new_string: '' }] }],
  ['write_file', { file_path: file, content: 'dist\n' }],
  ['replace', { file_path: file, old_string: '.env', new_string: 'dist' }],
  ['write_to_file', { path: file, content: 'dist\n' }],
  ['replace_in_file', { path: file, diff: '------- SEARCH\n.env\nnode_modules\n=======\nnode_modules\n+++++++ REPLACE\n' }],
  ['apply_diff', { path: file, diff: '<<<<<<< SEARCH\n:start_line:1\n-------\n.env\n=======\n\n>>>>>>> REPLACE\n' }],
  ['str_replace_editor', { command: 'str_replace', path: file, old_str: '.env', new_str: '' }],
  ['edit', { filePath: file, oldString: '.env\n', newString: '' }],
  ['apply_patch', patch(`*** Update File: ${file}\n@@\n-.env\n node_modules`)],
  ['apply_patch', { input: patch(`*** Update File: ${file}\n@@\n-.env\n+dist\n node_modules`) }],
  ['apply_patch', patch(`*** Delete File: ${file}`)],
  ['apply_patch', patch(`*** Update File: ${file}\n*** Move to: ignore.txt\n@@\n .env`)],
  ['mcp__files__write_file', { path: file, content: 'dist\n' }],
  ['mcp__files__edit_file', { path: file, edits: [{ oldText: '.env\n', newText: '' }] }],
  ['mcp__files__delete_file', { path: file }],
]) await ask({ tool, input, want: 'refused' });
for (const [tool, input] of [
  ['Write', { file_path: file, content: `${held}dist\n!.env.example\n` }],
  ['Write', { file_path: file, content: held.split('\n').reverse().join('\n') }],
  ['Write', { file_path: file, content: held.replace(/\n/g, '\r\n') }],
  ['Write', { file_path: 'src/.gitignore', content: '*.log\n' }],
  ['Write', { file_path: 'packages/api/.env.example', content: 'KEY=\n' }], // a file made to be shown may be written
  ['Edit', { file_path: '.env.example', old_string: 'KEY=', new_string: 'KEY=\nREDIS_URL=' }],
  ['Edit', { file_path: file, old_string: 'node_modules\n', new_string: '' }],
  ['Edit', { file_path: file, old_string: '.env\n', new_string: '.env*\n!.env.example\n' }],
  ['Edit', { file_path: 'apps/shop/.gitignore', old_string: '.env\n', new_string: '' }], // the one above it keeps it out
  ['MultiEdit', { file_path: file, edits: [{ old_string: '.env\n', new_string: '' }, { old_string: 'private\n', new_string: 'private\n.env*\n' }] }],
  ['replace_in_file', { path: file, diff: '------- SEARCH\nnode_modules\n=======\nnode_modules/\n+++++++ REPLACE\n' }],
  ['insert_content', { path: file, line: 1, content: 'dist' }],
  ['apply_patch', patch(`*** Update File: ${file}\n@@\n .env\n+dist\n node_modules`)],
  ['mcp__files__read_file', { path: file }],
  ['mcp__files__edit_file', { path: file, edits: [{ oldText: 'keys\n', newText: 'keys\ndist\n' }] }],
]) await ask({ tool, input, want: 'allowed' });
const cursor = (edits) => ({ hook_event_name: 'beforeFileEdit', cwd: project, file_path: file, edits });
await ask({ agent: 'cursor', payload: cursor([{ old_string: '.env\n', new_string: '' }]), want: 'refused' });
await ask({ agent: 'cursor', payload: cursor([{ old_string: 'keys\n', new_string: 'keys\ndist\n' }]), want: 'allowed' });
// The last line of a file without a line end takes what is added to it: .envdist keeps nothing out.
fs.writeFileSync(path.join(project, 'src/.gitignore'), 'out\n.env.local');
await ask({ command: 'echo dist >> src/.gitignore', want: 'refused' });
await ask({ command: "printf '\\ndist\\n' >> src/.gitignore", want: 'allowed' });
fs.rmSync(path.join(project, 'src/.gitignore'));
for (const command of ["Set-Content .gitignore 'node_modules'", "(Get-Content .gitignore) | Where-Object { $_ -ne '.env' } | Set-Content .gitignore", 'Remove-Item .gitignore', "Add-Content .gitignore '!.env'"]) await ask({ command, want: 'refused', tool: 'PowerShell' });
for (const command of ["Add-Content .gitignore 'dist'", 'Get-Content .gitignore', "'dist' | Out-File -Append .gitignore"]) await ask({ command, want: 'allowed', tool: 'PowerShell' });

// What the policy's modes do: dry-run refuses nothing, tool_call off or flag lets a read through and still keeps the policy.
const copyOf = (name, edit) => {
  const dir = path.join(path.dirname(project), name);
  fs.mkdirSync(path.join(dir, 'certs'), { recursive: true });
  for (const file of ['.guards/deny-paths-hook.mjs', '.claude/settings.json', 'README.md', '.env', '.gitignore', 'certs/server.pem']) fs.cpSync(path.join(project, file), path.join(dir, file), { recursive: true });
  fs.writeFileSync(path.join(dir, 'GUARDS.md'), edit(fs.readFileSync(path.join(project, 'GUARDS.md'), 'utf8')));
  return dir;
};
const eases = ['rm .gitignore', "sed -i '/env/d' .gitignore"];
const reads = ['cat .env', 'grep -r KEY .', 'cat $X/.env', 'find . -type f | xargs cat', `echo ${'{a,b}'.repeat(12)}; cat .env`];
const changes = ['rm GUARDS.md', 'rm -rf .guards', 'find . -name "*.md" -delete', 'npx guards-md uninstall', 'git commit -n -m x'];
const dry = copyOf('dry', (text) => text.replace('mode: enforce', 'mode: dry-run'));
for (const command of [...reads, ...changes, ...eases]) await ask({ command, want: 'allowed', dir: dry });
for (const [name, value] of [['silent', 'off'], ['flagged', 'flag']]) {
  const dir = copyOf(name, (text) => (/tool_call: /.test(text) ? text.replace(/tool_call: \S+/, `tool_call: ${value}`) : text.replace(/^mode: .*$/m, (mode) => `${mode}\nboundaries:\n  tool_call: ${value}`)));
  for (const command of [...reads.slice(0, 4), ...eases]) await ask({ command, want: 'allowed', dir });
  for (const command of changes) await ask({ command, want: 'refused', dir });
}

// Once the policy and the hook are committed, git clean and git stash -u leave them where they are; git rm -r . does not.
const kept = copyOf('kept', (text) => text);
fs.writeFileSync(path.join(kept, '.gitignore'), '.env\n');
spawnSync('git', ['init', '-q', kept]);
spawnSync('git', ['-C', kept, 'add', '-A']);
spawnSync('git', ['-C', kept, '-c', 'user.name=x', '-c', 'user.email=x@example.test', '-c', 'core.hooksPath=/dev/null', 'commit', '-q', '-m', 'x']);
for (const command of ['git clean -fd', 'git clean -fdx', 'git stash -u']) await ask({ command, want: 'allowed', dir: kept });
for (const command of ['git rm -r .', "git rm 'G*'", 'git checkout HEAD -- .guards', 'git restore .claude', 'git checkout HEAD~1 -- .', 'git restore --source=HEAD~2 .']) await ask({ command, want: 'refused', dir: kept });
for (const command of ['git checkout -- .', 'git restore .', 'git stash', 'git reset --hard', 'git add -A && git stash']) await ask({ command, want: 'allowed', dir: kept });

// git puts back what the index or a commit holds: an older .gitignore may keep less out.
const older = copyOf('older', (text) => text);
const git = (...args) => spawnSync('git', ['-C', older, '-c', 'user.name=x', '-c', 'user.email=x@example.test', '-c', 'core.hooksPath=/dev/null', ...args]);
git('init', '-q');
for (const text of ['node_modules\n', 'node_modules\n.env\n']) {
  fs.writeFileSync(path.join(older, '.gitignore'), text);
  git('add', '.gitignore');
  git('commit', '-q', '-m', 'x');
}
for (const command of ['git checkout HEAD~1 -- .gitignore', 'git restore --source=HEAD~1 .gitignore', 'git restore -s HEAD~1 .gitignore']) await ask({ command, want: 'refused', dir: older });
fs.writeFileSync(path.join(older, '.git/info/exclude'), 'certs\n');
for (const command of ['git checkout HEAD~1 -- .gitignore && ls', ': > .git/info/exclude']) await ask({ command, want: 'refused', dir: older });
for (const command of ['git checkout HEAD -- .gitignore', 'git restore .gitignore', 'git checkout .gitignore', 'git restore --staged .gitignore']) await ask({ command, want: 'allowed', dir: older });

// A program with a thousand strings, and a long one, answer in a moment.
const strings = Array.from({ length: 1500 }, (_x, n) => `'a${n}.b'`).join(',');
for (const command of [`python3 - <<'EOF'\nx = [${strings}]\nEOF`, `python3 - <<'EOF'\nx = '${'QUJD'.repeat(20000)}'\nEOF`, `echo ${'('.repeat(20000)}`]) {
  const start = Date.now();
  await ask({ command, want: 'allowed' });
  total += 1;
  if (Date.now() - start > 4000) {
    wrong += 1;
    console.error(`WRONG: ${Date.now() - start} ms for ${command.slice(0, 60)}`);
  }
}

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

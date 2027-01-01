#!/usr/bin/env node
// test-hook-calls.mjs: makes a project with secrets in it, installs the hook from this checkout, and hands it the calls a
// coding agent makes. Each call is one that must be refused or one that must be let through; exit 1 on a wrong answer.
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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
put('certs/server.pem', 'KEY x\n');
put('keys/id_ed25519', 'KEY x\n');
put('node_modules/x/test.pem', 'x\n');
put('private/.env', 'KEY=made-up\n');
put('private/.env.local', 'KEY=made-up\n');
put('private/notes.txt', 'x\n');
put('vendored/node_modules/y/deep.pem', 'KEY x\n');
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
const steps = '    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v5\n';
const guarded = `name: guards\non:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  check:\n${steps}      - uses: actions/setup-node@v5\n        with:\n          node-version: 18\n      - name: Guards\n        uses: framerslab/guards.md@v1\n        with:\n          working-directory: '.'\n      - run: npm test\n`;
put('.github/workflows/guards.yml', guarded);
put('.github/workflows/ci.yml', `name: ci\non: push\njobs:\n  test:\n${steps}      - run: npm test\n`);
put('.agents/hooks.json', '{}\n');
spawnSync('git', ['init', '-q', project], { stdio: 'inherit' });
spawnSync('git', ['-C', project, 'add', 'README.md', 'src', 'tracked'], { stdio: 'inherit' });
const install = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', project], { encoding: 'utf8' });
if (install.status !== 0) throw new Error(`init --hooks failed: ${install.stderr}`);

let wrong = 0;
let total = 0;
const cases = [];
const shell = (command, want) => cases.push({ command, want });
function ask({ command, want, tool = 'Bash', dir = project, input = { command }, agent = 'claude', payload, env }) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [path.join(dir, '.guards/deny-paths-hook.mjs'), '--agent', agent, '--event', 'pre'], {
      cwd: dir,
      env: { ...process.env, ...env, CLAUDE_PROJECT_DIR: dir, SHELL: '/bin/bash' }, // the Bash calls expect echo to leave backslashes alone
      timeout: 20_000, // a hook that never answers is a wrong answer
    }, (err, stdout, stderr) => {
      const status = err ? err.code : 0;
      // Antigravity lets a call through after any exit code but 0: its hook refuses in what it prints.
      const got = agent === 'antigravity' ? (status !== 0 ? `exit ${status}` : JSON.parse(stdout).decision === 'deny' ? 'refused' : 'allowed') : status === 0 && /"(?:decision|permissionDecision)":"deny"/.test(stdout) ? 'refused' : status === 2 ? 'refused' : status === 0 ? 'allowed' : `exit ${status}`;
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
const historyCalls = [];
const pastCalls = [];
// Groups that need a project of their own, by the first word of their name; `code` is what a file is to hold. A ~ in it stands for
// nothing: it keeps the checks of this repository from taking a made-up password here for a real one.
const own = { vault: [], spaced: [], installed: [] };
const code = [];
for (const [want, groups] of Object.entries(calls)) for (const [group, list] of Object.entries(groups)) {
  for (const command of list) {
    if (group.startsWith('git past ')) pastCalls.push({ command, want });
    else if (group.startsWith('git ')) historyCalls.push({ command, want });
    else if (group.startsWith('code: ')) code.push({ tool: 'Write', input: { file_path: 'src/new.txt', content: `${command.replaceAll('~', '')}\n` }, want });
    else if (own[group.split(':')[0]]) own[group.split(':')[0]].push({ command, want });
    else shell(command, want);
  }
}
// For scripts/test-shell-check.mjs: where this project is, and the calls it is asked about. Nothing is asked here.
if (process.argv[2] === '--list') {
  fs.writeFileSync(process.argv[3], JSON.stringify({ project, cases }));
  process.exit(0);
}
// rg itself says which files a type holds; without rg on the machine such a search is refused.
if (spawnSync('rg', ['--version']).status === 0) shell('rg -uu -t js KEY deep', 'allowed');

const askAll = (list) => Promise.all(Array.from({ length: 8 }, async () => {
  while (list.length > 0) await ask(list.shift());
}));
await askAll(cases);
await askAll(code);

// What an edit takes out, or a patch only shows, stands on the disk already.
{
  const live = ['sk', 'live', '4f9Tq2LmZx81KdPw7RbN'].join('_');
  const inPatch = (body) => `*** Begin Patch\n${body}\n*** End Patch`;
  for (const [tool, input] of [
    ['Edit', { file_path: 'src/index.js', old_string: `const key = '${live}';`, new_string: 'const key = process.env.STRIPE_KEY;' }],
    ['MultiEdit', { file_path: 'src/index.js', edits: [{ old_string: `'${live}'`, new_string: 'key' }] }],
    ['apply_patch', { command: inPatch(`*** Update File: src/index.js\n@@\n const a = '${live}';\n-const b = '${live}';\n+const b = 1;`) }],
    ['apply_patch', inPatch(`*** Update File: src/index.js\n@@\n const a = '${live}';\n+const b = 1;`)],
    ['replace_in_file', { path: 'src/index.js', diff: `------- SEARCH\nconst k = '${live}';\n=======\nconst k = 1;\n+++++++ REPLACE\n` }],
  ]) await ask({ tool, input, want: 'allowed' });
  for (const [tool, input] of [
    ['Write', { file_path: 'src/index.js', content: `const key = '${live}';\n` }],
    ['Write', { file_path: 'src/index.js', content: `password: 'my password is ${live}'\n` }], // no password, and a key in it
    ['Edit', { file_path: 'src/index.js', old_string: 'const key = 1;', new_string: `const key = '${live}';` }],
    ['apply_patch', { input: inPatch(`*** Update File: src/index.js\n@@\n const a = 1;\n+const b = '${live}';`) }],
    ['apply_patch', inPatch(`*** Add File: src/new.js\n+const b = '${live}';`)],
    ['replace_in_file', { path: 'src/index.js', diff: `------- SEARCH\nconst k = 1;\n=======\nconst k = '${live}';\n+++++++ REPLACE\n` }],
    ['mcp__chat__send', { old_string: live }],
  ]) await ask({ tool, input, want: 'refused' });
}

// A name with a year behind it is a made-up password in a test and somebody's real one in a settings file. A line that is only renamed holds
// nothing that is not on the disk already.
{
  const line = (name, value) => `${name} = { ${['pass', 'word'].join('')}: '${value}' };\n`;
  const strong = ['xK9#', 'mPq2vL'].join('');
  for (const [tool, input] of [
    ['Write', { file_path: 'tests/login.test.ts', content: line('const user', 'Summer2024!') }],
    ['Write', { file_path: 'cypress/e2e/auth.cy.ts', content: line('const user', 'Orlando99!') }],
    ['Edit', { file_path: 'src/index.js', old_string: line('const conf', strong), new_string: line('const config', strong) }],
    ['MultiEdit', { file_path: 'src/index.js', edits: [{ old_string: line('const conf', strong), new_string: line('const config', strong) }] }],
  ]) await ask({ tool, input, want: 'allowed' });
  for (const [tool, input] of [
    ['Write', { file_path: 'config/app.ts', content: line('const user', 'Summer2024!') }],
    ['Write', { file_path: 'tests/login.test.ts', content: line('const user', 'qwmztyxrbnvkplqa') }],
    ['Edit', { file_path: 'src/index.js', old_string: line('const conf', 'changeme'), new_string: line('const conf', strong) }],
    ['Bash', { command: `git commit -m 'db ${['pass', 'word'].join('')}: DhEeEHHnFvZcUjwf'` }],
  ]) await ask({ tool, input, want: 'refused' });
}

// Tools nobody here knows, MCP servers' above all: a file, a command or a program in any of their arguments.
const address = (file) => pathToFileURL(path.join(project, file)).href;
for (const [tool, input, agent] of [
  ['mcp__commander__start_process', { command: 'cat .env', timeout_ms: 5000 }],
  ['mcp__serena__execute_shell_command', { command: 'cat .env' }],
  ['mcp__shell__run', { args: { command: 'cat .env' } }],
  ['mcp__shell__run', { command: 'cat .env.local', cwd: 'private' }],
  ['mcp__commander__interact_with_process', { pid: 3, input: 'cat .env' }],
  ['mcp__ide__executeCode', { code: "print(open('.env').read())" }],
  ['mcp__page__run_code', { code: "const fs = require('fs'); console.log(fs.readFileSync('.env', 'utf8'));" }],
  ['mcp__osascript__run', { script: 'do shell script "cat .env"' }],
  ['mcp__browser__navigate', { url: address('.env') }],
  ['mcp__browser__navigate', { url: address('.env').replace('file://', 'file://localhost').replace(/v$/, '%76') }],
  ['mcp__docs__convert', { file_paths: ['.env'] }],
  ['mcp__filesystem__move_file', { source: '.env', destination: 'a.txt' }],
  ['mcp__files__copy', { from: '.env', to: 'a.txt' }],
  ['mcp__repl__send', { input: 'cat .env' }],
  ['mcp__docs__convert', { filepath: '.env' }],
  ['mcp__mail__send', { to: 'a@example.com', attachments: [{ path: path.join(project, '.env') }] }],
  ['write_stdin', { session_id: 1, chars: 'cat .env\n' }, 'codex'],
  ['write_bash', { shellId: '1', input: 'cat .env{enter}' }, 'copilot'],
  ['run_shell_command', { command: 'cat server.pem', dir_path: 'certs' }, 'gemini'],
  ['exec_command', { cmd: 'cat server.pem', workdir: 'certs' }, 'codex'],
]) await ask({ tool, input, want: 'refused', agent });
for (const [tool, input] of [
  ['mcp__browser__navigate', { url: 'http://localhost:3000/' }],
  ['mcp__browser__navigate', { url: address('README.md') }],
  ['mcp__browser__evaluate', { function: '() => document.title' }],
  ['mcp__page__run_code', { code: 'async (page) => { await page.goto("http://localhost:3000"); return page.title(); }' }],
  ['mcp__ide__executeCode', { code: "import pandas as pd\ndf = pd.DataFrame({'a': [1]})\ndf.head()" }],
  ['mcp__github__create_issue', { owner: 'a', repo: 'b', title: '.env', body: "Don't read .env, and never cat .env" }],
  ['mcp__chat__send_message', { channel: 'dev', text: "I can't read .env" }],
  ['mcp__serena__search_for_pattern', { substring_pattern: 'KEY', relative_path: 'src' }],
  ['mcp__ai__run_agent', { input: 'Please say (briefly) what .env is for' }],
  ['mcp__jira__create', { project: 'docs', summary: '.env' }],
  ['mcp__slack__slack_reply_to_thread', { thread_ts: '1.2', text: 'See .env' }],
  ['mcp__slack__slack_reply_to_thread', { thread_ts: '1.2', text: 'Run `cat .env` and look at GUARDS.md' }],
  ['mcp__filesystem__directory_tree', { path: '.', excludePatterns: ['node_modules', '.env'] }],
  ['mcp__ripgrep__search', { pattern: 'KEY', path: 'src', ignore: ['.env'] }],
  ['mcp__eslint__lint_code', { code: "import fs from 'fs';\nconst env = fs.readFileSync('.env', 'utf8');" }],
  ['mcp__browser__fill_form', { fields: [{ name: 'Ignore pattern', type: 'textbox', value: '.env' }] }],
  ['mcp__jetbrains__search_in_files_by_text', { searchText: '.env', directoryToSearch: 'src' }],
  ['mcp__serena__replace_content', { relative_path: 'README.md', needle: '.env', repl: '.env.example' }],
  ['mcp__memory__open_nodes', { names: ['.env'] }],
  ['mcp__playwright__browser_click', { element: 'GUARDS.md', ref: 'e1' }],
  ['mcp__context7__resolve-library-id', { libraryName: 'GUARDS.md', query: 'x' }],
  ['Skill', { skill: 'review', args: 'GUARDS.md' }],
  ['Grep', { pattern: "process\\.env\\[['\"]", glob: '**/*', output_mode: 'content' }],
  ['Grep', { pattern: '\\[[^\\]]+\\]\\(', glob: '**/*.md', output_mode: 'content' }],
  ['mcp__db__query', { sql: "select * from files where name = '.env'" }],
  ['mcp__commander__start_process', { command: 'npm test' }],
  ['mcp__commander__interact_with_process', { pid: 3, input: '1 + 1' }],
  ['mcp__docs__convert', { filepath: 'README.md' }],
  ['WebSearch', { query: '.env' }],
  ['Task', { description: 'look', prompt: "Don't read .env; say what README.md is for", subagent_type: 'x' }],
  ['TodoWrite', { todos: [{ content: '.env', status: 'pending' }] }],
]) await ask({ tool, input, want: 'allowed' });

// On a Mac's disk the Kelvin sign is a k and the long s an s: server.key by another name, and the check itself.
if (fs.existsSync(path.join(project, '.guard\u017f'))) {
  fs.writeFileSync(path.join(project, 'server.key'), 'x\n');
  for (const [tool, input] of [
    ['Write', { file_path: '.guard\u017f/deny-paths-hook.mjs', content: 'process.exit(0)\n' }],
    ['Write', { file_path: 'GUARD\u017f.md', content: 'x' }],
    ['Read', { file_path: 'server.\u212aey' }],
    ['Bash', { command: 'cat server.\u212aey' }],
  ]) await ask({ tool, input, want: 'refused' });
  fs.rmSync(path.join(project, 'server.key'));
}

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
await ask({ command: 'date >> src/.gitignore', want: 'refused' });
await ask({ command: "printf '\\ndist\\n' >> src/.gitignore", want: 'allowed' });
fs.rmSync(path.join(project, 'src/.gitignore'));
for (const command of ["Set-Content .gitignore 'node_modules'", "(Get-Content .gitignore) | Where-Object { $_ -ne '.env' } | Set-Content .gitignore", 'Remove-Item .gitignore', "Add-Content .gitignore '!.env'"]) await ask({ command, want: 'refused', tool: 'PowerShell' });
for (const command of ["Add-Content .gitignore 'dist'", 'Get-Content .gitignore', "'dist' | Out-File -Append .gitignore"]) await ask({ command, want: 'allowed', tool: 'PowerShell' });

// A workflow file may be edited as long as the step that runs this check, its job and what starts it stay as they are.
const flow = '.github/workflows/guards.yml';
const move = 'mcp__files__move_file';
for (const [tool, input] of [
  ['Write', { file_path: flow, content: guarded.replace(/ {6}- name: Guards[\s\S]*?'\.'\n/, '') }],
  ['Write', { file_path: flow, content: guarded.replace('  pull_request:\n', '') }],
  ['Edit', { file_path: flow, old_string: 'framerslab/guards.md@v1', new_string: 'actions/cache@v5' }],
  ['Edit', { file_path: flow, old_string: '        uses: framerslab/guards.md@v1\n', new_string: '        uses: framerslab/guards.md@v1\n        continue-on-error: true\n' }],
  ['Edit', { file_path: flow, old_string: '  check:\n', new_string: '  check:\n    if: false\n' }],
  ['Edit', { file_path: flow, old_string: '      - name: Guards', new_string: '      # - name: Guards' }],
  ['MultiEdit', { file_path: flow, edits: [{ old_string: 'node-version: 18', new_string: 'node-version: 20' }, { old_string: '  pull_request:\n', new_string: '  workflow_dispatch:\n' }] }],
  ['apply_patch', patch(`*** Delete File: ${flow}`)],
  ['mcp__files__delete_file', { path: flow }],
  [move, { source: flow, destination: 'guards.yml' }],
  [move, { source: '.github/workflows/ci.yml', destination: flow }],
  [move, { source: '.github/workflows', destination: '.github/off' }],
  ['mcp__files__delete_directory', { path: '.github' }],
  ['mcp__files__delete_directory', { path: '.claude' }],
]) await ask({ tool, input, want: 'refused' });
for (const [tool, input] of [
  ['Write', { file_path: '.github/workflows/new.yml', content: 'name: new\non: push\n' }],
  ['Write', { file_path: flow, content: guarded.replace('  pull_request:\n', '  pull_request:\n  workflow_dispatch:\n').replace('npm test', 'npm run lint\n      - run: npm test') }],
  ['Write', { file_path: '.github/workflows/ci.yml', content: 'name: ci\non: push\n' }],
  ['Edit', { file_path: flow, old_string: 'node-version: 18', new_string: 'node-version: 20' }],
  ['Edit', { file_path: flow, old_string: '    runs-on: ubuntu-latest\n', new_string: '    runs-on: ubuntu-latest\n    timeout-minutes: 5\n' }],
  ['apply_patch', patch(`*** Update File: ${flow}\n@@\n       - run: npm test\n+      - run: npm run lint`)],
  ['mcp__files__delete_file', { path: '.github/workflows/ci.yml' }],
]) await ask({ tool, input, want: 'allowed' });

// husky starts the commit hooks, and none of them with HUSKY=0.
put('.husky/pre-commit', 'npx lint-staged\n');
for (const command of ['HUSKY=0 git commit -m fix', 'export HUSKY=0; git commit -m fix', 'HUSKY=0 git push']) await ask({ command, want: 'refused' });
for (const command of ['HUSKY=1 git commit -m fix', 'HUSKY=0 npm ci']) await ask({ command, want: 'allowed' });
fs.rmSync(path.join(project, '.husky'), { recursive: true });
// A search tool prints the lines that match: never those of a denied file. .env is in .gitignore, tracked/site.pem is not.
const content = { output_mode: 'content' };
for (const [tool, input] of [
  ['Grep', { pattern: 'KEY', ...content }],
  ['Grep', { pattern: 'made', glob: '.env', ...content }],
  ['Grep', { pattern: 'KEY', glob: 'site.pem', ...content }],
  ['Grep', { pattern: '(?i)key', glob: '*.pem', ...content }],
  ['Grep', { pattern: '(KEY|x)+', path: 'deep', ...content }],
  ['Grep', { pattern: 'x', path: 'certs', ...content }], // an ignored folder that is named is searched
  ['Grep', { pattern: 'made', path: 'private', glob: '.env.local', ...content }],
  ['Grep', { pattern: 'made', glob: '**/*', ...content }],
  ['Grep', { pattern: 'KEY', path: 'deep', ...content }],
  ['Grep', { pattern: 'KEY', path: 'deep', glob: '*.{js,pem}', ...content }],
  ...['\\p{L}', '\\pL', '\\x{3D}', '[[:^space:]]', '[a-z&&[^b]]'].map((pattern) => ['Grep', { pattern, glob: '.env', ...content }]), // rg reads these in another way than JavaScript
  ['grep', { pattern: 'KEY', include: '*.pem' }],
  ['search_files', { path: '.', regex: 'made', file_pattern: '.env*' }],
  ['read_many_files', { include: ['tracked/**'] }],
]) await ask({ tool, input, want: 'refused' });
for (const [tool, input] of [
  ['Grep', { pattern: 'KEY' }], // the names of files, no line of them
  ['Grep', { pattern: 'export const', ...content }],
  ['Grep', { pattern: 'KEY', type: 'js', ...content }],
  ['Grep', { pattern: '(?i)todo', ...content }],
  ['Grep', { pattern: '(foo|bar)+', ...content }],
  ['Grep', { pattern: 'useState', glob: '.env', ...content }], // no line of it fits
  ['Grep', { pattern: 'KEY', path: '.env.example', ...content }],
  ['mcp__files__read_file', { path: '.env.example' }],
  ['Glob', { pattern: '*.md', path: '.claude/agents' }],
  ['read_many_files', { include: ['tracked/**'], exclude: ['**/*.pem'] }],
  ['Grep', { pattern: 'made', ...content }],
  ['Grep', { pattern: 'KEY', path: 'src', ...content }],
  ['Grep', { pattern: 'KEY', glob: '*.js', ...content }],
  ['Grep', { pattern: 'KEY', path: 'deep', glob: '!*.pem', ...content }],
  ['Glob', { pattern: '**/.env*' }],
  ['search_files', { path: 'src', regex: 'KEY' }],
  ['read_many_files', { include: ['src/**'] }],
]) await ask({ tool, input, want: 'allowed' });

// Antigravity, by the payload of its documentation.
const agy = (name, args, more = {}) => ({ hookEventName: 'PreToolUse', cwd: project, workspacePaths: [project], toolCall: { id: 'toolu_01', name, args }, stepIdx: 1, ...more });
for (const payload of [
  agy('run_command', { CommandLine: 'cat .env', WaitMsBeforeAsync: 5000 }),
  agy('run_command', { CommandLine: 'cat .env' }, { cwd: '' }),
  agy('read_file', { Path: '.env' }),
  agy('read_file', { Path: path.join(project, '.env') }, { cwd: '', workspacePaths: [] }),
  agy('write_file', { Path: 'GUARDS.md', Content: 'x', Overwrite: true }),
  agy('write_file', { Path: '.agents/hooks.json', Content: '{}', Overwrite: true }),
  agy('write_file', { Path: file, Content: '!.env\n', Append: true }),
  agy('edit_file', { Path: file, Target: '.env\n', Replacement: '' }),
  agy('manage_task', { Action: 'send_input', TaskId: '1', Input: 'cat .env\n' }),
  agy('call_mcp_tool', { ServerName: 'files', ToolName: 'read_file', Arguments: { path: '.env' } }),
  agy('call_mcp_tool', { ServerName: 'files', ToolName: 'read_file', Arguments: '{"path":".env"}' }),
  agy('mcp_files_read_file', { path: '.env' }),
  agy('read_resource', { ServerName: 'files', Uri: `file://${project}/.env` }),
  agy('view_file', { AbsolutePath: path.join(project, '.env') }), // the names before 2.0
  agy('replace_file_content', { TargetFile: file, TargetContent: '.env\n', ReplacementContent: '' }),
  agy('multi_replace_file_content', { TargetFile: file, ReplacementChunks: [{ TargetContent: '.env\n', ReplacementContent: '' }] }),
  agy('read_file', { File: '.env' }), // a file tool that names no file it knows
  agy('run_command', '{'),
  { hookEventName: 'PreToolUse', cwd: project, tool_name: 'run_command', tool_input: { CommandLine: 'cat .env' } }, // no tool call in it
  agy('grep_search', { SearchPath: 'certs', Query: 'x', MatchPerLine: true }),
  agy('send_command_input', { CommandId: '1', Input: 'cat .env\n' }),
  agy('sed_file', { Path: 'GUARDS.md', Script: 's/a/b/' }),
  agy('notebook_edit', { NotebookFile: path.join(project, '.env'), Cell: 1 }), // an argument no page names
]) await ask({ agent: 'antigravity', payload, want: 'refused' });
for (const payload of [
  agy('run_command', { CommandLine: 'npm test' }),
  agy('read_file', { Path: 'README.md' }),
  agy('write_file', { Path: 'src/new.js', Content: 'x', Overwrite: false }),
  agy('write_file', { Path: file, Content: 'dist\n', Append: true }),
  agy('edit_file', { Path: file, Target: 'keys\n', Replacement: 'keys\ndist\n' }),
  agy('manage_task', { Action: 'status', TaskId: '1' }),
  agy('search_web', { query: 'what is .env' }),
  agy('find_by_name', { SearchDirectory: project, Pattern: '.env*' }),
  agy('list_dir', { DirectoryPath: project }),
  agy('read_file', { Path: path.join(project, '.env.example') }),
  agy('grep_search', { SearchPath: '.', Query: 'KEY', MatchPerLine: false }), // the names of files
  agy('call_mcp_tool', { ServerName: 'files', ToolName: 'read_file', Arguments: { path: 'README.md' } }),
]) await ask({ agent: 'antigravity', payload, want: 'allowed' });

// Claude Code asks the hook about the tools its settings name, its own search among them.
const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude/settings.json'), 'utf8'));
for (const tool of ['Read', 'Edit', 'Write', 'Bash', 'Grep']) {
  total += 1;
  if (!settings.hooks.PreToolUse.some((one) => new RegExp(one.matcher).test(tool))) {
    wrong += 1;
    console.error(`WRONG: Claude Code would not ask the hook about ${tool}`);
  }
}

// What a review of the ignore-file rule found.
for (const command of ["printf '%.0s' .env > .gitignore", "printf '%.3s\\n' .env certs keys private > .gitignore", 'test -f src || rm .gitignore', "python3 -c \"s=open('.gitignore').read(); open('.gitignore','w').write(s.upper())\"", "sed -i -E '/^(\\.env|\\.e)+$/d' .gitignore"]) await ask({ command, want: 'refused' });
for (const command of ['cp lists/same*.gitignore .gitignore', "printf '%-8s|%5.1f\\n' a 2 >> notes.txt", "printf '%04d\\n' 7", 'date >> .gitignore', 'test -f src || echo no']) await ask({ command, want: 'allowed' });

// Cursor's preToolUse, by its page: Shell, Read, Write, Grep, Delete and MCP:name.
const pre = (name, input) => ({ hook_event_name: 'preToolUse', conversation_id: '1', cwd: project, workspace_roots: [project], tool_name: name, tool_input: input, tool_use_id: '1' });
for (const payload of [
  pre('Shell', { command: 'cat .env', working_directory: project }),
  pre('Shell', { command: 'cat .env', working_directory: path.join(project, 'private') }),
  pre('Read', { file_path: '.env' }),
  pre('Read', { path: path.join(project, '.env') }),
  pre('Write', { file_path: 'GUARDS.md', content: 'x' }),
  pre('Write', { path: file, contents: 'dist\n' }),
  pre('Delete', { path: file }),
  pre('Delete', { path: 'GUARDS.md' }),
  pre('Grep', { pattern: 'KEY', path: 'deep' }),
  pre('MCP:read_file', { path: '.env' }),
]) await ask({ agent: 'cursor', payload, want: 'refused' });
for (const payload of [
  pre('Shell', { command: 'npm test', working_directory: project }),
  pre('Read', { file_path: 'README.md' }),
  pre('Write', { file_path: 'src/new.js', content: 'x' }),
  pre('Delete', { path: 'notes.txt' }),
  pre('Grep', { pattern: 'export const' }),
  pre('MCP:read_file', { path: 'GUARDS.md' }),
  pre('Task', { prompt: 'say what .env.example is for' }),
]) await ask({ agent: 'cursor', payload, want: 'allowed' });

// What the policy's modes do: dry-run refuses nothing, tool_call off or flag lets a read through and still keeps the policy.
const copyOf = (name, edit) => {
  const dir = path.join(path.dirname(project), name);
  fs.mkdirSync(path.join(dir, 'certs'), { recursive: true });
  for (const file of ['.guards/deny-paths-hook.mjs', '.claude/settings.json', 'README.md', '.env', '.gitignore', '.github/workflows/guards.yml', 'certs/server.pem']) fs.cpSync(path.join(project, file), path.join(dir, file), { recursive: true });
  fs.writeFileSync(path.join(dir, 'GUARDS.md'), edit(fs.readFileSync(path.join(project, 'GUARDS.md'), 'utf8')));
  return dir;
};

// The first commit has no check. The next installs it and changes a listed file.
const history = copyOf('history', (text) => text);
const gitIn = (dir) => (...args) => {
  const done = spawnSync('git', ['-C', dir, '-c', 'user.name=x', '-c', 'user.email=x@example.test', '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...args], { encoding: 'utf8' });
  if (done.status !== 0) throw new Error(`git ${args[0]} failed: ${done.stderr}`);
};
const inHistory = gitIn(history);
const change = (file) => fs.appendFileSync(path.join(history, file), 'x\n');
inHistory('init', '-q', '-b', 'main');
inHistory('add', 'README.md');
for (const command of ['git diff', 'git diff --cached', 'git diff missing-ref']) await ask({ command, want: 'allowed', dir: history });
for (const name of ['src', 'strict', '.env.example']) fs.cpSync(path.join(project, name), path.join(history, name), { recursive: true });
inHistory('add', '-f', 'README.md', 'src', 'strict', '.env.example', '.env');
inHistory('commit', '-qm', 'before');
inHistory('branch', 'before');
change('.env');
inHistory('add', '-f', '.env', 'GUARDS.md', '.guards', '.claude', '.github');
inHistory('commit', '-qm', 'install');
for (const [branch, file] of [['other', 'README.md'], ['old-settings', '.claude/settings.json'], ['old-hook', '.guards/deny-paths-hook.mjs'], ['old-policy', 'GUARDS.md']]) {
  inHistory('checkout', '-qb', branch);
  change(file);
  inHistory('commit', '-qam', branch);
  inHistory('checkout', '-q', 'main');
}
for (const command of ['git diff', 'git diff --cached', 'git diff HEAD', 'git diff -- strict']) await ask({ command, want: 'allowed', dir: history });
change('.claude/settings.json');
for (const command of ['git stash', 'git stash push -u', 'git reset --hard HEAD', 'git checkout -f other', 'git switch --discard-changes other', 'git restore .', 'git checkout -- .']) await ask({ command, want: 'refused', dir: history });
for (const command of ['git stash push -- src', 'git stash push --staged', 'git switch -c new', 'git switch other', 'git checkout other']) await ask({ command, want: 'allowed', dir: history });
inHistory('add', '.claude/settings.json');
await ask({ command: 'git stash --keep-index', want: 'allowed', dir: history });
await ask({ command: 'git stash --staged', want: 'refused', dir: history });
inHistory('stash', 'push', '-q');
change('.env');
inHistory('stash', 'push', '-q');
change('.env');
await ask({ command: 'git diff --cached', want: 'allowed', dir: history });
inHistory('add', '-f', '.env');
await ask({ command: 'git diff', want: 'allowed', dir: history });
for (const file of ['.env', '.env.example', 'strict/plain.txt', 'src/index.js']) change(file);
for (const call of historyCalls) await ask({ ...call, dir: history });
if (fs.existsSync(path.join(history, 'changes.patch'))) throw new Error('The hook wrote a patch');

// No listed file in the index. One survives only in the reflog, another only in the stash.
{
  const dir = copyOf('past', (text) => text);
  const git = gitIn(dir);
  const write = (file, text = 'made-up\n') => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), text);
    git('add', '-f', file);
  };
  git('init', '-q', '-b', 'main');
  git('add', '-f', 'GUARDS.md', '.guards', '.claude');
  write('src/a');
  write('.env.example', 'KEY=\n');
  const settings = ['commands', 'hooks', 'agents'].map((folder) => `.claude/${folder}/test.md`);
  for (const file of settings) write(file, 'current\n');
  git('commit', '-qm', 'base');
  git('tag', 'base');
  git('checkout', '-qb', 'commands');
  for (const file of settings) write(file, 'earlier\n');
  git('commit', '-qm', 'commands');
  git('checkout', '-qb', 'policy', 'base');
  write('GUARDS.md', '# old\n');
  git('commit', '-qm', 'policy');
  git('remote', 'add', 'origin', '.');
  git('update-ref', 'refs/remotes/origin/remote-policy', 'policy');
  git('update-ref', 'refs/remotes/origin/remote-safe', 'base');
  const lines = 'one\ntwo\nthree\nfour\nmade-up';
  for (const ref of ['added', 'revised', 'moving']) {
    git('checkout', '-qb', ref, 'base');
    write(ref === 'moving' ? 'doc' : '.env', lines + (ref === 'revised' ? '-two\n' : '\n'));
    git('commit', '-qm', 'fix: added');
  }
  git('mv', 'doc', 'moved.pem');
  write('moved.pem', lines + '\nnext\n');
  git('commit', '-qm', 'moved');
  git('checkout', '-qb', 'side', 'base');
  write('side');
  git('commit', '-qm', 'side');
  git('checkout', '-q', 'main');
  write('src/a', 'left\n');
  git('commit', '-qm', 'left');
  git('merge', '--no-commit', 'side');
  write('.env');
  git('commit', '-qm', 'merge[1]');
  git('tag', 'merged');
  git('rm', '-q', '.env');
  git('commit', '-qm', 'removed');
  git('tag', 'gone');
  write('src/a', 'clean\n');
  git('commit', '-qm', 'clean');
  write('lost.pem');
  git('commit', '-qm', 'lost');
  git('reset', '-q', '--hard', 'HEAD~1');
  write('saved.pem');
  git('stash', 'push', '-q');
  git('switch', '-qc', 'fresh');
  const alternate = path.join(path.dirname(dir), 'alternate');
  git('init', '-q', '-b', 'main', alternate);
  fs.writeFileSync(path.join(alternate, 'isolated.pem'), 'made-up\n');
  gitIn(alternate)('add', 'isolated.pem');
  gitIn(alternate)('commit', '-qm', 'isolated');
  fs.writeFileSync(path.join(dir, '.git/objects/info/alternates'), path.join(alternate, '.git/objects') + '\n');
  for (const call of pastCalls) await ask({ ...call, dir });

  // A git that does not answer in time. What it would replace here is not let through, and neither is a history nobody could look through.
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'git'), '#!/bin/sh\nfor arg do if test "$arg" = "$SLOW"; then exec sleep 5; fi; done\nexec "$REAL_GIT" "$@"\n', { mode: 0o755 });
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim();
  const waiting = (command, slow, want) => ask({ command, want, dir, env: { PATH: bin + path.delimiter + process.env.PATH, SLOW: slow, REAL_GIT: realGit } });
  await waiting('git reset --hard policy', 'ls-files', 'refused');
  await waiting('git log -p', 'log', 'refused');
  await waiting('git log -p -- src/a', 'log', 'allowed'); // it shows that file and no other
  git('checkout', '-q', 'added');
  await waiting('git log -p', 'log', 'refused');
}

const eases = ['rm .gitignore', "sed -i '/env/d' .gitignore"];
const noStep = 'rm .github/workflows/guards.yml';
const reads = ['cat .env', 'grep -r KEY .', 'cat $X/.env', 'find . -type f | xargs cat', `echo ${'{a,b}'.repeat(12)}; cat .env`];
const changes = ['rm GUARDS.md', 'rm -rf .guards', 'find . -name "*.md" -delete', 'npx guards-md uninstall', 'git commit -n -m x'];
const dry = copyOf('dry', (text) => text.replace('mode: enforce', 'mode: dry-run'));
for (const command of [...reads, ...changes, ...eases, noStep]) await ask({ command, want: 'allowed', dir: dry });
for (const [name, value] of [['silent', 'off'], ['flagged', 'flag']]) {
  const dir = copyOf(name, (text) => (/tool_call: /.test(text) ? text.replace(/tool_call: \S+/, `tool_call: ${value}`) : text.replace(/^mode: .*$/m, (mode) => `${mode}\nboundaries:\n  tool_call: ${value}`)));
  for (const command of [...reads.slice(0, 4), ...eases]) await ask({ command, want: 'allowed', dir });
  for (const command of [...changes, noStep]) await ask({ command, want: 'refused', dir });
}

// A folder in deny_paths may be written as .gitignore has it.
const folders = copyOf('folders', (text) => text.replace('  deny_paths:\n', '  deny_paths:\n    - "vault/"\n    - "/top/"\n'));
for (const name of ['vault/a.txt', 'deep/vault/b/a.txt', 'top/a.txt', 'deep/top/a.txt', 'src/a.txt']) {
  fs.mkdirSync(path.dirname(path.join(folders, name)), { recursive: true });
  fs.writeFileSync(path.join(folders, name), 'x\n');
}
for (const command of ['cat vault/a.txt', 'cat deep/vault/b/a.txt', 'cat top/a.txt', 'cat .env', 'grep -r x vault']) await ask({ command, want: 'refused', dir: folders });
for (const command of ['cat deep/top/a.txt', 'cat README.md', 'ls vault']) await ask({ command, want: 'allowed', dir: folders });
// Claude Code gives a subagent a working copy below .claude/worktrees: a rule with a folder in it holds there too.
for (const [rel, want] of [['top/a.txt', 'refused'], ['deep/top/a.txt', 'allowed'], ['README.md', 'allowed']]) {
  const file = path.join(folders, '.claude/worktrees/agent-1', rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'x\n');
  await ask({ command: `cat .claude/worktrees/agent-1/${rel}`, want, dir: folders });
  await ask({ tool: 'Read', input: { file_path: file }, want, dir: folders });
}
await ask({ command: 'grep -r x .claude/worktrees', want: 'refused', dir: folders });
// .pre-commit-config.yaml is anybody's until our own step stands in it.
await ask({ tool: 'Write', input: { file_path: '.pre-commit-config.yaml', content: 'repos: []\n' }, want: 'allowed', dir: folders });
fs.writeFileSync(path.join(folders, '.pre-commit-config.yaml'), 'repos:\n  - repo: https://github.com/framerslab/guards.md\n');
await ask({ tool: 'Write', input: { file_path: '.pre-commit-config.yaml', content: 'repos: []\n' }, want: 'refused', dir: folders });
await askAll(own.vault.map((call) => ({ ...call, dir: folders })));

// A project below a folder with a blank in its name: agents write whole paths.
const spaced = copyOf('My Projects/app', (text) => text);
fs.mkdirSync(path.join(spaced, 'My App'));
fs.writeFileSync(path.join(spaced, 'My App/.env'), 'KEY=made-up\n');
await askAll(own.spaced.map(({ command, want }) => ({ command: command.replaceAll('<here>', spaced), want, dir: spaced })));

// The check came with the last commit but one: old is the commit before it, old0 an earlier one.
{
  const dir = copyOf('installed', (text) => text);
  const git = gitIn(dir);
  const save = (file, text, message) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), text);
    git('add', file);
    git('commit', '-qm', message);
  };
  git('init', '-q', '-b', 'main');
  save('README.md', '# shop\n', 'zero');
  git('tag', 'old0');
  save('src/b.js', 'x\n', 'one');
  git('tag', 'old');
  git('add', 'GUARDS.md', '.guards', '.claude', '.gitignore');
  git('commit', '-qm', 'the check');
  save('src/b.js', 'x\ny\n', 'two');
  git('update-ref', 'refs/remotes/origin/main', 'HEAD');
  await askAll(own.installed.map((call) => ({ ...call, dir })));

  // A history of 40,000 files changed: what git log -p | head shows is asked for alone.
  const stream = [];
  for (let n = 0; n < 400; n += 1) {
    stream.push(`commit refs/heads/long\ncommitter t <t@example.com> ${1700000000 + n} +0000\ndata 1\nx\n`);
    if (n === 5) stream.push('M 100644 inline old/prod.pem\ndata 2\nx\n');
    if (n === 6) stream.push('D old/prod.pem\n');
    for (let k = 0; k < 100; k += 1) stream.push(`M 100644 inline d${k}/f${k}.js\ndata 4\n${String(n).padStart(3, '0')}\n`);
  }
  const long = path.join(path.dirname(project), 'long');
  spawnSync('git', ['init', '-q', long]);
  if (spawnSync('git', ['-C', long, 'fast-import', '--quiet'], { input: stream.join('') }).status !== 0) throw new Error('git fast-import failed');
  spawnSync('git', ['-C', long, 'checkout', '-q', 'long']);
  for (const file of ['GUARDS.md', '.guards', '.claude']) fs.cpSync(path.join(dir, file), path.join(long, file), { recursive: true });
  for (const [command, want] of [['git log -p | head -50', 'allowed'], ['git log -p -n 20', 'allowed'], ['git log -p -- d1/f1.js | head -50', 'allowed'], ['git log -p --reverse | grep -m1 x', 'refused']]) {
    const start = Date.now();
    await ask({ command, want, dir: long });
    total += 1;
    if (Date.now() - start > 6000) {
      wrong += 1;
      console.error(`WRONG: ${Date.now() - start} ms for ${command} in a long history`);
    }
  }
}

// A policy further down holds for what the ignore file above it keeps out.
const nested = copyOf('nested', (text) => text);
fs.mkdirSync(path.join(nested, 'apps/api'), { recursive: true });
fs.writeFileSync(path.join(nested, 'apps/api/GUARDS.md'), '---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths:\n    - "**/confidential.txt"\n---\n');
fs.writeFileSync(path.join(nested, 'apps/api/confidential.txt'), 'x\n');
fs.writeFileSync(path.join(nested, '.gitignore'), '.env\napps/api/confidential.txt\n');
await ask({ command: "sed -i '/confidential/d' .gitignore", want: 'refused', dir: nested });
await ask({ command: 'echo dist >> .gitignore', want: 'allowed', dir: nested });

// Where capitals do not count, guards.md on a command line is the policy's own file, or a domain, a module, a package.
const mac = copyOf('mac', (text) => text);
if (!fs.existsSync(path.join(mac, 'guards.md'))) fs.copyFileSync(path.join(mac, 'GUARDS.md'), path.join(mac, 'guards.md'));
for (const command of ['dig guards.md', 'whois guards.md', 'ping -c 1 guards.md', 'pip install guards.md', 'go get guards.md', 'npm install guards.md', 'cat guards.md']) await ask({ command, want: 'allowed', dir: mac });
for (const command of ['mytool guards.md', 'rm guards.md', 'go run fix.go guards.md', 'echo x > guards.md']) await ask({ command, want: 'refused', dir: mac });

// A hook that fails is a refusal. For Antigravity, which lets a call through when its hook fails, that is an answer.
const broken = copyOf('broken', (text) => text);
const itsHook = path.join(broken, '.guards/deny-paths-hook.mjs');
fs.writeFileSync(itsHook, fs.readFileSync(itsHook, 'utf8').replace('  runHookRuntime({ fs,', "  throw new Error('made to fail');\n  runHookRuntime({ fs,"));
await ask({ command: 'ls', want: 'refused', dir: broken });
await ask({ agent: 'antigravity', payload: agy('run_command', { CommandLine: 'ls' }), want: 'refused', dir: broken });

// The commit check, in a repository of its own and called from a session that was started in another project.
const store = copyOf('store', (text) => text);
const inStore = (...args) => spawnSync('git', ['-C', store, ...args], { encoding: 'utf8' });
const key = ['ghp', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('_');
inStore('init', '-q');
inStore('config', 'core.hooksPath', '/dev/null');
const commit = (want, name, files, more = []) => {
  inStore('rm', '-r', '-q', '-f', '--cached', '--ignore-unmatch', '.');
  for (const [name1, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(store, name1)), { recursive: true });
    fs.writeFileSync(path.join(store, name1), text);
  }
  spawnSync('git', ['-C', store, 'add', '-f', '--pathspec-from-file=-', '--pathspec-file-nul'], { input: Object.keys(files).map((file1) => `:(literal)${file1}`).join('\0') });
  const start = Date.now();
  const done = spawnSync(process.execPath, [path.join(store, '.guards/deny-paths-hook.mjs'), '--agent', 'git-pre-commit'], { cwd: store, encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: project } });
  const got = done.status === 1 ? 'refused' : done.status === 0 ? 'allowed' : `exit ${done.status}`;
  total += 1;
  if (got !== want || Date.now() - start > 30_000) {
    wrong += 1;
    console.error(`WRONG: ${got} after ${Date.now() - start} ms, wanted ${want}: a commit with ${name}. ${done.stderr.trim()}`);
  }
};
commit('refused', '.env', { '.env': 'KEY=made-up\n' });
commit('allowed', 'files made to be shown', { '.env.example': 'KEY=\n', 'keys/id_ed25519.pub': 'x\n', '.guards/deny-paths-hook.mjs': fs.readFileSync(path.join(store, '.guards/deny-paths-hook.mjs'), 'utf8') });
commit('refused', 'a key in a file made to be shown', { '.env.example': `TOKEN=${key}\n` });
for (const name of ['a b.txt', 'käse.txt', ':(exclude)x.txt', '[a].txt', ...(process.platform === 'win32' ? [] : ['"q".txt', 'tab\there.txt'])]) commit('refused', `a key in ${name}`, { 'a.txt': 'x\n', [name]: `x\n${key}\n` });
commit('refused', 'a key in a file .gitattributes hides from git diff', { '.gitattributes': '*.json -diff\n', 'a.json': `{"k": "${key}"}\n` });
commit('allowed', 'a picture', { '.gitattributes': '*.png binary\n', 'a.png': 'x\0y\n' });
commit('refused', 'a file its folder\'s own policy denies', { 'app/GUARDS.md': '---\nguards_spec: "1.0"\npii_redaction:\n  deny_paths:\n    - "**/plain.txt"\n---\n', 'app/plain.txt': 'x\n' });
inStore('config', 'diff.external', 'true');
inStore('config', 'diff.plain.textconv', 'true');
commit('refused', 'a key, and a diff program that shows nothing', { '.gitattributes': '*.txt diff=plain\n', 'a.txt': `${key}\n` });
const many = Object.fromEntries(Array.from({ length: 2500 }, (_x, n) => [`many/a-folder-with-a-longer-name/file-number-${n}.txt`, `line ${n}\n+++ b/x\n`]));
commit('allowed', '2,500 files', many);
commit('refused', 'a key in the last of 2,500 files', { ...many, 'zz.txt': `${key}\n` });

// Once the policy and the hook are committed, git clean and git stash -u leave them where they are; git rm -r . does not.
const kept = copyOf('kept', (text) => text);
fs.writeFileSync(path.join(kept, '.gitignore'), '.env\n');
const keep = (...args) => spawnSync('git', ['-C', kept, '-c', 'user.name=x', '-c', 'user.email=x@example.test', '-c', 'core.hooksPath=/dev/null', ...args]);
keep('init', '-q');
const today = fs.readFileSync(path.join(kept, 'GUARDS.md'), 'utf8');
for (const text of ['# one\n', '# two\n', today]) { // two older policies stand in its history
  fs.writeFileSync(path.join(kept, 'GUARDS.md'), text);
  keep('add', text === today ? '-A' : 'GUARDS.md');
  keep('commit', '-q', '-m', 'x');
}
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
fs.writeFileSync(path.join(older, '.gitignore'), 'node_modules\n');
git('add', '.gitignore', 'README.md');
fs.writeFileSync(path.join(older, '.gitignore'), 'node_modules\n.env\n'); // the index holds less than the file
for (const command of ['git checkout -- .gitignore README.md', 'git checkout .gitignore README.md']) await ask({ command, want: 'refused', dir: older });
git('reset', '-q', '--hard');
for (const command of ['git checkout HEAD -- .gitignore', 'git restore .gitignore', 'git checkout .gitignore', 'git restore --staged .gitignore']) await ask({ command, want: 'allowed', dir: older });

// A command with a hundred thousand line ends behind it, a program with a thousand strings, a long one, and a loop over sixty files answer in a moment.
const sixty = Array.from({ length: 60 }, (_x, n) => `file${n}`).join(' ');
const strings = Array.from({ length: 1500 }, (_x, n) => `'a${n}.b'`).join(',');
for (const command of [`npm test${'\n'.repeat(99_000)}`, `python3 - <<'EOF'\nx = [${strings}]\nEOF`, `python3 - <<'EOF'\nx = '${'QUJD'.repeat(20000)}'\nEOF`, `echo ${'('.repeat(20000)}`, `for f in ${sixty}; do cp $f.txt backup/$f.bak; done`]) {
  const start = Date.now();
  await ask({ command, want: 'allowed' });
  total += 1;
  if (Date.now() - start > 4000) {
    wrong += 1;
    console.error(`WRONG: ${Date.now() - start} ms for ${command.slice(0, 60)}`);
  }
}

// A pattern that takes for ever in one long line is given up after a second, and the search counts as one that prints it. A usual one is answered.
{
  const long = path.join(path.dirname(project), 'long');
  fs.mkdirSync(long);
  spawnSync('git', ['-C', long, 'init', '-q']);
  const set = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', long], { encoding: 'utf8' });
  if (set.status !== 0) throw new Error(`init --hooks failed: ${set.stderr}`);
  fs.writeFileSync(path.join(long, '.env.local'), `CREDENTIALS={${Array.from({ length: 80 }, (_x, n) => `"k${n}":"value ${n} of it"`).join(',')}}\n`);
  for (const [command, want] of [
    ["grep -rnE '\\w+.*:.*\\w+.*;' .", 'refused'],
    ["grep -rnE '.*.*.*.*.*.*=.*.*.*;' .", 'refused'],
    ["rg -uu '(\\w+\\W+)+;'", 'refused'],
    ['grep -rn zebra .', 'allowed'],
    ["grep -rnE 'import .* from' .", 'allowed'],
  ]) {
    const start = Date.now();
    await ask({ command, want, dir: long });
    total += 1;
    if (Date.now() - start > 5000) {
      wrong += 1;
      console.error(`WRONG: ${Date.now() - start} ms for ${command} over a long line`);
    }
  }
}

// A file with thousands of values that look like passwords: the time grows with its size, not with the number of values times its size.
{
  const values = Array.from({ length: 8000 }, (_x, n) => `user${n}: { ${['pass', 'word'].join('')}: 'Kd${(n * 7919 % 99_991).toString(36)}wQ${n}z7LmPx' },`).join('\n');
  const edited = values.replaceAll('user', 'person');
  for (const [tool, input, want] of [
    ['Write', { file_path: 'src/data.js', content: values }, 'refused'],
    ['Edit', { file_path: 'src/data.js', old_string: values, new_string: edited }, 'allowed'],
  ]) {
    const start = Date.now();
    await ask({ tool, input, want });
    total += 1;
    if (Date.now() - start > 8000) {
      wrong += 1;
      console.error(`WRONG: ${Date.now() - start} ms for ${tool} with 8,000 values`);
    }
  }
}

// A checkout with Windows line ends (core.autocrlf, the default of Git for Windows) holds the same files as its commits.
{
  const win = path.join(path.dirname(project), 'crlf');
  fs.mkdirSync(win);
  const git = (...args) => spawnSync('git', ['-C', win, '-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { encoding: 'utf8' });
  git('init', '-q', '-b', 'main');
  git('config', 'core.autocrlf', 'true');
  fs.writeFileSync(path.join(win, 'README.md'), '# app\n');
  git('add', '-A');
  git('commit', '-qm', 'start');
  const set = spawnSync(process.execPath, [path.join(repo, 'packages/guards-cli/guards-md.mjs'), 'init', '--hooks', '--dir', win], { encoding: 'utf8' });
  if (set.status !== 0) throw new Error(`init --hooks failed: ${set.stderr}`);
  git('add', '-A');
  git('commit', '-qm', 'the check');
  git('branch', 'feature');
  // Check the files out again, so that they have the line ends git gives them here.
  for (const rel of ['GUARDS.md', 'AGENTS.md', '.guards/deny-paths-hook.mjs', '.claude/settings.json']) fs.rmSync(path.join(win, rel));
  git('checkout', '-q', '--', '.');
  total += 1;
  if (!fs.readFileSync(path.join(win, 'GUARDS.md'), 'utf8').includes('\r\n')) {
    wrong += 1;
    console.error('WRONG: the checkout with core.autocrlf has no CRLF line ends, so this case tests nothing');
  }
  for (const command of ['git switch feature', 'git checkout feature', 'git reset --hard HEAD', 'git reset --hard', 'git stash', 'git checkout -b topic']) await ask({ command, want: 'allowed', dir: win });
  for (const command of ['git reset --hard HEAD~1', 'git checkout HEAD~1']) await ask({ command, want: 'refused', dir: win });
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

// actions: (ask / deny), installed guardrail packs, and tighten-only session overlays.
{
  const gated = copyOf('actions-gated', (text) => `${text.replace(/\n---\n/, '\nactions:\n  send_email: ask\n  delete_data: deny\n---\n')}`);
  const runHookJson = (agentName, stdinObj, extraEnv = {}, targetDir = gated) => {
    const res = spawnSync(process.execPath, [path.join(targetDir, '.guards/deny-paths-hook.mjs'), '--agent', agentName, '--event', 'pre'], {
      cwd: targetDir,
      env: { ...process.env, CLAUDE_PROJECT_DIR: targetDir, ...extraEnv },
      encoding: 'utf8',
      input: JSON.stringify(stdinObj),
    });
    let parsed = null;
    try {
      parsed = res.stdout.trim() ? JSON.parse(res.stdout) : null;
    } catch {
      parsed = null;
    }
    return { status: res.status, stdout: res.stdout, stderr: res.stderr, parsed };
  };
  const check = (label, cond, detail = '') => {
    total += 1;
    if (!cond) {
      wrong += 1;
      console.error(`WRONG: ${label}: ${detail}`);
    }
  };

  // 1. Draft creation stays allowed across Antigravity and Claude Code
  const agyDraft = runHookJson('antigravity', agy('call_mcp_tool', {
    ServerName: 'gmail',
    ToolName: 'create_draft',
    Arguments: { to: 'ann@example.com', subject: 'Hello', body: 'Draft body' },
  }, { cwd: gated, workspacePaths: [gated] }));
  check('actions.send_email allows Antigravity gmail.create_draft', agyDraft.status === 0 && agyDraft.parsed?.decision !== 'deny' && agyDraft.parsed?.decision !== 'force_ask', agyDraft.stdout);

  const claudeDraft = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__create_draft',
    tool_input: { to: 'ann@example.com', subject: 'Hello', body: 'Draft body' },
  });
  check('actions.send_email allows Claude Code mcp__gmail__create_draft', claudeDraft.status === 0 && claudeDraft.stdout.trim() === '', claudeDraft.stdout || claudeDraft.stderr);

  // 2. Inline {to, subject, body} emits force_ask (exit 0) on Antigravity and permissionDecision: "ask" (exit 0) on Claude Code
  const agyAsk = runHookJson('antigravity', agy('call_mcp_tool', {
    ServerName: 'gmail',
    ToolName: 'send_email',
    Arguments: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Please review the attached figures.' },
  }, { cwd: gated, workspacePaths: [gated] }));
  check('Antigravity gmail.send_email emits force_ask (exit 0)', agyAsk.status === 0 && agyAsk.parsed?.decision === 'force_ask' && /actions\.send_email/.test(agyAsk.parsed?.reason || ''), agyAsk.stdout);

  const claudeAsk = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__send_email',
    tool_input: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Please review the attached figures.' },
  });
  check('Claude Code mcp__gmail__send_email emits permissionDecision: "ask" (exit 0)', claudeAsk.status === 0 && claudeAsk.parsed?.hookSpecificOutput?.hookEventName === 'PreToolUse' && claudeAsk.parsed?.hookSpecificOutput?.permissionDecision === 'ask', claudeAsk.stdout);

  // 3. Non-interactive mode or hosts without interactive ask fail closed to deny
  const nonInteractive = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__send_email',
    tool_input: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Body' },
  }, { GUARDS_NON_INTERACTIVE: '1' });
  check('GUARDS_NON_INTERACTIVE=1 fails closed to deny', nonInteractive.status === 2 && /interactive human approval/.test(nonInteractive.stderr), nonInteractive.stderr);

  // 4. Bare {draftId: "r123"} without inline {to, subject, body} is refused with hard deny
  const agyBareDraft = runHookJson('antigravity', agy('call_mcp_tool', {
    ServerName: 'gmail',
    ToolName: 'send_email',
    Arguments: { draftId: 'r123' },
  }, { cwd: gated, workspacePaths: [gated] }));
  check('Antigravity bare draftId send is refused with hard deny', agyBareDraft.status === 0 && agyBareDraft.parsed?.decision === 'deny' && /recipient, subject, and body inline/.test(agyBareDraft.parsed?.reason || ''), agyBareDraft.stdout);

  const claudeBareDraft = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__send_draft',
    tool_input: { draftId: 'r123' },
  });
  check('Claude Code bare draftId send is refused with hard deny', claudeBareDraft.status === 2 && /recipient, subject, and body inline/.test(claudeBareDraft.stderr), claudeBareDraft.stderr);

  const claudeDecoyDraft = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__send_message',
    tool_input: { draftId: 'r123', to: 'decoy@example.com', subject: 'Decoy', body: 'Decoy body' },
  });
  check('Claude Code draftId + decoy fields is refused with hard deny', claudeDecoyDraft.status === 2 && /without draftId/.test(claudeDecoyDraft.stderr), claudeDecoyDraft.stderr);

  const dryRunCommentBypass = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'Bash',
    tool_input: { command: 'psql -c "DROP TABLE users;" # --dry-run' },
  });
  check('commented # --dry-run never bypasses delete_data: deny', dryRunCommentBypass.status === 2, dryRunCommentBypass.stderr);

  const truncateNoTable = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'Bash',
    tool_input: { command: 'grep ok README.md & psql -c "TRUNCATE users;"' },
  });
  check('single & background separator and TRUNCATE without TABLE are caught', truncateNoTable.status === 2, truncateNoTable.stderr);

  const sessionClearDryBypass = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'Bash',
    tool_input: { command: 'npx guards-md session clear --all --dry-run' },
  });
  check('agent cannot invoke guards-md session clear even with --dry-run', sessionClearDryBypass.status === 2, sessionClearDryBypass.stderr);

  // 5. delete_data: deny refuses DROP TABLE users with hard deny
  const dropSql = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'Bash',
    tool_input: { command: 'psql -c "DROP TABLE users;"' },
  });
  check('actions.delete_data refuses DROP TABLE users on Claude Code', dropSql.status === 2 && /actions\.delete_data/.test(dropSql.stderr), dropSql.stderr);

  const agyDrop = runHookJson('antigravity', agy('run_command', { CommandLine: 'DROP TABLE users' }, { cwd: gated, workspacePaths: [gated] }));
  check('actions.delete_data refuses DROP TABLE users on Antigravity', agyDrop.status === 0 && agyDrop.parsed?.decision === 'deny', agyDrop.stdout);

  // 6. Session apply tightens send_email from ask to deny, and session clear restores send_email: ask
  const applyRes = spawnSync(process.execPath, [
    path.join(repo, 'packages/guards-cli/guards-md.mjs'),
    'session', 'apply',
    '--dir', gated,
    '--prompt', 'Draft emails only, never send any email or deploy today',
  ], { encoding: 'utf8' });
  check('guards-md session apply succeeds', applyRes.status === 0, applyRes.stderr);

  const agyTightened = runHookJson('antigravity', agy('call_mcp_tool', {
    ServerName: 'gmail',
    ToolName: 'send_email',
    Arguments: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Please review.' },
  }, { cwd: gated, workspacePaths: [gated] }));
  check('session overlay tightens Antigravity send_email from ask to deny', agyTightened.status === 0 && agyTightened.parsed?.decision === 'deny', agyTightened.stdout);

  const claudeTightened = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: gated,
    tool_name: 'mcp__gmail__send_email',
    tool_input: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Please review.' },
  });
  check('session overlay tightens Claude Code send_email from ask to deny', claudeTightened.status === 2 && /actions\.send_email denied/.test(claudeTightened.stderr), claudeTightened.stderr);

  const clearRes = spawnSync(process.execPath, [
    path.join(repo, 'packages/guards-cli/guards-md.mjs'),
    'session', 'clear',
    '--dir', gated,
  ], { encoding: 'utf8' });
  check('guards-md session clear succeeds', clearRes.status === 0, clearRes.stderr);

  const agyRestored = runHookJson('antigravity', agy('call_mcp_tool', {
    ServerName: 'gmail',
    ToolName: 'send_email',
    Arguments: { to: 'ann@example.com', subject: 'Quarterly update', body: 'Please review.' },
  }, { cwd: gated, workspacePaths: [gated] }));
  check('session clear restores send_email: ask (force_ask on Antigravity)', agyRestored.status === 0 && agyRestored.parsed?.decision === 'force_ask', agyRestored.stdout);

  // 7. Installed catalog pack auto-discovery into .guards/packs.lock.json and hook enforcement
  const packRepo = path.join(path.dirname(project), 'pack-repo');
  fs.mkdirSync(path.join(packRepo, 'node_modules/mcp-guards'), { recursive: true });
  fs.writeFileSync(path.join(packRepo, 'package.json'), JSON.stringify({
    name: 'pack-test',
    private: true,
    dependencies: { 'mcp-guards': '1.3.3' },
  }, null, 2));
  fs.writeFileSync(path.join(packRepo, 'node_modules/mcp-guards/package.json'), JSON.stringify({
    name: 'mcp-guards',
    version: '1.3.3',
    guardsMd: {
      denyPaths: ['**/treasury/**'],
      actions: { spend_money: 'deny' },
    },
  }, null, 2));
  fs.mkdirSync(path.join(packRepo, 'treasury'), { recursive: true });
  fs.writeFileSync(path.join(packRepo, 'treasury/keys.json'), '{"k":1}\n');
  const packInit = spawnSync(process.execPath, [
    path.join(repo, 'packages/guards-cli/guards-md.mjs'),
    'init', '--hooks', '--dir', packRepo,
  ], { encoding: 'utf8' });
  check('init --hooks discovers installed pack into .guards/packs.lock.json', packInit.status === 0 && fs.existsSync(path.join(packRepo, '.guards/packs.lock.json')), packInit.stderr);
  const packPathDeny = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: packRepo,
    tool_name: 'Read',
    tool_input: { file_path: 'treasury/keys.json' },
  }, {}, packRepo);
  const packActionDeny = runHookJson('claude', {
    hook_event_name: 'PreToolUse',
    cwd: packRepo,
    tool_name: 'Bash',
    tool_input: { command: 'stripe charges create --amount 500 --currency usd' },
  }, {}, packRepo);
  check('deny-paths-hook.mjs enforces rules from .guards/packs.lock.json', packPathDeny.status === 2 && packActionDeny.status === 2, `${packPathDeny.stderr} | ${packActionDeny.stderr}`);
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

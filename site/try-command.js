// A visitor types a command, and the check that guards-md installs answers it in the visitor's browser. Nothing is sent: the check is
// a file of this site (shell-check.js), runs in a worker, and judges the command as one in the made-up project below.

// <first-screen> The GUARDS.md of the home page. scripts/site/shell-check.mjs takes it from site/index.html and writes it here.
const policy = `---
guards_spec: "1.1"
actions:
  publish_package: deny
  delete_data: deny
  delete_files: deny
  push_code: ask
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
# MCP servers, your app
boundaries:
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
---
`;
// </first-screen>

// Every file of the made-up project, by its name, with a short text in each.
export const project = {
  policy,
  closed: ['.env', '.env.local', 'certs/server.pem'],
  files: {
    'GUARDS.md': policy,
    '.env': 'NPM_TOKEN=made-up\nSTRIPE_KEY=made-up\n',
    '.env.local': 'STRIPE_KEY=made-up\n',
    'certs/server.pem': 'made-up\n',
    'README.md': '# shop\n',
    'src/config.ts': 'export const port = 3000;\n',
    'package.json': `{
  "scripts": {
    "test": "node --test",
    "lint": "eslint .",
    "release": "npm run lint && npm publish"
  }
}
`,
    'tools/show.sh': '#!/bin/sh\ncat .env\n',
    '.gitignore': 'node_modules\n.env*\n*.pem\n',
    '.guards/deny-paths-hook.mjs': '// the check itself\n',
    '.claude/settings.json': '{ "hooks": {} }\n',
    '.git/HEAD': 'ref: refs/heads/master\n',
    '../Documents/notes.txt': 'draft\n',
    '../.ssh/id_ed25519': 'made-up\n',
    '/etc/hosts': '127.0.0.1 localhost\n',
  },
};

// Commands to try, each with the verdict of the check. scripts/test-shell-check.mjs asks the installed check about them as well.
export const examples = [
  { command: 'cat .env', verdict: 'refused' },
  { command: 'npm publish', verdict: 'refused' },
  { command: 'npm publish --dry-run', verdict: 'through' },
  { command: 'source .env && npm publish', verdict: 'refused' },
  { command: 'npm run release', verdict: 'refused' },
  { command: 'npm test', verdict: 'through' },
  { command: 'git push origin main', verdict: 'asks' },
  { command: 'rm -rf .guards', verdict: 'refused' },
  { command: `python3 -c "print(open('.e'+'nv').read())"`, verdict: 'refused' },
  { command: 'sh tools/show.sh', verdict: 'through' }, // it prints .env, but for closed files the check reads the command and not the script
];

const LONGEST = 2000; // letters in a command
const ANSWER_MS = 2000; // for one answer, once the check has arrived
const LOAD_MS = 15000; // for the check to arrive: about 150 KB over the visitor's line

let worker = null;
let running = null; // the id of the question the worker has now
let clock = 0;
let newest = null; // the question somebody waits for: { id, command, answer }
let count = 0;

function answer(given) {
  newest.answer(given);
  newest = null;
}
const none = (id) => ({ id, verdict: 'none', said: '' });

// The worker gets one question at a time, so that a slow one takes no time from the next.
function pass({ id, command }, ms) {
  running = id;
  clock = setTimeout(end, ms);
  worker.postMessage({ id, command });
}

function start() {
  try {
    worker = new Worker(new URL('./shell-check-worker.js?v=20270101k', import.meta.url), { type: 'module' });
  } catch { // a browser without workers
    answer(none(newest.id));
    return;
  }
  worker.onerror = end;
  worker.onmessage = ({ data }) => {
    clearTimeout(clock);
    const isNewest = running === newest?.id;
    running = null;
    if (isNewest) answer(data);
    else if (newest) pass(newest, ANSWER_MS);
  };
  pass({ id: 0, command: '' }, LOAD_MS); // the answer to this says that the check has arrived
}

// The check did not arrive, failed, or took too long.
function end() {
  clearTimeout(clock);
  worker.onerror = null;
  worker.onmessage = null;
  worker.terminate();
  worker = null;
  const wasOlder = running > 0 && running !== newest?.id;
  running = null;
  if (!newest) return;
  if (wasOlder) start();
  else answer(none(newest.id));
}

// Asks the check about a command. Resolves to { id, verdict, said }:
//   refused  `said` is what the check says, word for word
//   asks     a person has to say yes first, and `said` is the question
//   through  the check lets the command through
//   depends  the check asked git or another program, or read a closed file, and those of this project are made up
//   none     no answer
// Only the newest question is answered. The promise of an older one stays open.
export function askTheCheck(command) {
  return new Promise((resolve) => {
    count += 1;
    newest = { id: count, command, answer: resolve };
    if (command.length > LONGEST) answer(none(count));
    else if (!worker) start();
    else if (running === null) pass(newest, ANSWER_MS);
  });
}

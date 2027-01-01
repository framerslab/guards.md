#!/usr/bin/env node
// Writes site/session-prompt.js, with which the web compiler reads a prompt into session rules. It is the same code that `guards-md session apply` uses:
// the lines between the two session-prompt marks in packages/guards-cli/guards-core.mjs. So both give the same answer.
//
//   node scripts/site/session-prompt.mjs           write it
//   node scripts/site/session-prompt.mjs --check   change nothing, exit 1 when the two differ (CI, in scripts/test-sessions.mjs)
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const core = fileURLToPath(new URL('../../packages/guards-cli/guards-core.mjs', import.meta.url));
const page = fileURLToPath(new URL('../../site/session-prompt.js', import.meta.url));
const read = (file) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') : '');
const found = /^\/\/ <session-prompt>.*\n([\s\S]*?)^\/\/ <\/session-prompt>$/m.exec(read(core));
if (!found || !found[1].includes('\nconst readSessionPrompt = ')) throw new Error(`${core} has no readSessionPrompt between its two session-prompt marks`);
const wanted = `// scripts/site/session-prompt.mjs writes this file from packages/guards-cli/guards-core.mjs. Change it there.\n${found[1].replace('\nconst readSessionPrompt = ', '\nexport const readSessionPrompt = ')}`;
if (read(page) === wanted) {
  console.log('site/session-prompt.js reads a prompt as the command line does');
} else if (process.argv.includes('--check')) {
  console.error('site/session-prompt.js is not what the command line uses. Run node scripts/site/session-prompt.mjs');
  process.exit(1);
} else {
  fs.writeFileSync(page, wanted);
  console.log('Wrote site/session-prompt.js');
}

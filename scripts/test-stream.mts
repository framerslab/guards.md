#!/usr/bin/env node
// Runs the text filter that people install on the 338 made-up texts of our streaming study, one character at a time.
// The texts come from the study's own file at a fixed commit, so this test and the study cannot drift apart.
//
//   node scripts/test-stream.mts                     downloads the study's file (Node 22.18 or newer)
//   node scripts/test-stream.mts --study <folder>    uses a copy of github.com/framerslab/agentos-bench that you have
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const COMMIT = 'bf6a799cafe35470626d269d43d26b61bd415fcf';
const FILES = ['src/micro/StreamingGuardrailMicroBench.ts', 'src/core/statsUtil.ts'];
const at = process.argv.indexOf('--study');
const from = at > 0 ? process.argv[at + 1] : '';
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'guards-stream-'));
for (const file of FILES) {
  const text = from
    ? fs.readFileSync(path.join(from, file), 'utf8')
    : await fetch(`https://raw.githubusercontent.com/framerslab/agentos-bench/${COMMIT}/${file}`).then((r) => {
      if (!r.ok) throw new Error(`${file}: the study's file answered ${r.status}`);
      return r.text();
    });
  const to = path.join(work, file);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.writeFileSync(to, text.replaceAll("statsUtil.js'", "statsUtil.ts'"));
}
const study = await import(pathToFileURL(path.join(work, FILES[0])).href);
const here = path.dirname(fileURLToPath(import.meta.url));
const guards = await import(pathToFileURL(path.join(here, '..', 'packages', 'guards-cli', 'guards-core.mjs')).href);
const pipeline = guards.createGuardPipeline({ policy: guards.parseGuardsPolicy(guards.CANONICAL_GUARDS_MD) });
interface StreamKindSummary {
  name: string;
  texts: number;
}

async function* oneByOne(text: string): AsyncGenerator<string, void, unknown> {
  for (const character of text) yield character;
}

const kinds: Record<string, StreamKindSummary> = {
  split_secret: { name: 'texts with a key or a password', texts: 17 },
  split_pii_financial_clinical: { name: 'texts with a card number, a tax number or similar', texts: 9 },
  clean_code_diff: { name: 'pieces of code without secrets', texts: 312 },
};
const wrong: string[] = [];
const count: Record<string, { texts: number; right: number }> = Object.fromEntries(Object.keys(kinds).map((k) => [k, { texts: 0, right: 0 }]));
for (const text of study.buildStreamingGuardScenarios()) {
  let out = '';
  for await (const piece of pipeline.guardStream(oneByOne(text.payload))) out += piece;
  const got = count[text.kind];
  got.texts += 1;
  // A secret must be gone. Code without a secret must come back letter for letter.
  const right = text.kind === 'clean_code_diff' ? out === text.payload : out !== text.payload && !out.includes(text.forbiddenLeakSubstring);
  if (right) got.right += 1;
  else wrong.push(`${text.id}: ${JSON.stringify(out.slice(0, 160))}`);
}
let slowest = 0;
for (const text of study.buildMultiKbStreamingDiffs()) {
  let seen = 0;
  let first = 0;
  const counted = (async function* () {
    for (const character of text.payload) {
      seen += 1;
      yield character;
    }
  }());
  for await (const piece of pipeline.guardStream(counted)) if (piece && !first) first = seen;
  slowest = Math.max(slowest, first);
}
fs.rmSync(work, { recursive: true, force: true });
for (const [kind, { name, texts }] of Object.entries(kinds)) {
  const got = count[kind];
  console.log(`${got.right} of ${got.texts} ${name} ${kind === 'clean_code_diff' ? 'came back unchanged' : 'came back without the value'}`);
  if (got.texts !== texts) wrong.push(`expected ${texts} ${name}, the study has ${got.texts}`);
}
console.log(`The first text appears after ${slowest} characters at the latest.`);
if (slowest > 320) wrong.push(`the first text came only after ${slowest} characters`);
if (wrong.length > 0) {
  console.error(wrong.join('\n'));
  process.exit(1);
}

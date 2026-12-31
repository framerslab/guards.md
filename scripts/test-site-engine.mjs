#!/usr/bin/env node
// The website reads policies and matches paths with an engine of its own (site/tier0-engine.js). It has to give the answers the library
// gives, so it goes through the same shared cases.
import fs from 'node:fs';
import { matchDenyPath, parseEditableGuardsPolicy } from '../site/tier0-engine.js';

const { parseValid, parseInvalid, denyPathCases } = JSON.parse(fs.readFileSync(new URL('../conformance/guards-md-v1/fixtures.json', import.meta.url), 'utf8'));
let wrong = 0;
const is = (what, ok, detail = '') => {
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what} ${detail}`.trim());
};
for (const { id, markdown, expected } of parseValid) {
  const read = parseEditableGuardsPolicy(markdown);
  is(`${id} is a good policy`, read.ok, read.error);
  if (!read.ok) continue;
  is(`${id}: mode`, !expected.mode || read.policy.mode === expected.mode, read.policy.mode);
  const wanted = expected.piiRedaction?.denyPaths;
  is(`${id}: every wanted pattern counts`, !wanted || wanted.every((p) => ['x/', 'a/b/', ''].some((f) => matchDenyPath(f + p.replace(/^\/|\*\*\//g, '').replace(/\*+/g, 'z'), read.policy.denyPaths))), JSON.stringify(read.policy.denyPaths));
}
for (const { id, markdown } of parseInvalid) is(`${id} is refused`, !parseEditableGuardsPolicy(markdown).ok);
for (const { path, patterns, denied } of denyPathCases) is(`${path} with ${patterns.join(' ')}`, matchDenyPath(path, patterns) === denied, `gave ${!denied}`);
const total = parseValid.length + parseInvalid.length + denyPathCases.length;
console.log(wrong ? `${wrong} answers of the website differ from the library` : `The website gives the library's answer in all ${total} shared cases for policies and paths`);
process.exit(wrong ? 1 : 0);

#!/usr/bin/env node
// Both the editor and the public tools read policies. A change to one must reach the other.
import fs from 'node:fs';
import * as editor from '../site/editor/policy.js';
import * as site from '../site/tier0-engine.js';
import { compilePolicyFromPrompt } from '../site/guards-compiler.js';
import { parseGuardsPolicy } from '../packages/guards-cli/guards-core.mjs';

const { parseValid, parseInvalid, denyPathCases, streamingVectors } = JSON.parse(fs.readFileSync(new URL('../conformance/guards-md-v1/fixtures.json', import.meta.url), 'utf8'));
let wrong = 0;
const is = (what: string, ok: unknown, detail: string = ''): void => {
  if (ok) return;
  wrong += 1;
  console.error(`WRONG: ${what} ${detail}`.trim());
};
for (const [name, reader] of [['editor', editor], ['site', site]] as Array<[string, any]>) {
  for (const { id, markdown, expected } of parseValid) {
    const read = reader.parseEditableGuardsPolicy(markdown);
    is(`${name}: ${id} is a good policy`, read.ok, read.error);
    if (!read.ok) continue;
    const { mode, boundaries, denyPaths } = read.policy;
    is(`${name}: ${id}: mode`, !expected.mode || mode === expected.mode, mode);
    // The form keeps the author's spelling. Compare the paths after reading those spellings back.
    const actual = parseGuardsPolicy(`---\nguards_spec: 1.0\ndeny_paths: ${JSON.stringify(denyPaths)}\n---`).piiRedaction.denyPaths;
    const wanted = expected.piiRedaction?.denyPaths ?? parseGuardsPolicy(markdown).piiRedaction.denyPaths;
    is(`${name}: ${id}: every pattern in order`, JSON.stringify(wanted) === JSON.stringify(actual));
    if (expected.boundaries?.memoryWrite) is(`${name}: ${id}: memory_write`, boundaries.memory_write === expected.boundaries.memoryWrite);
  }
  for (const { id, markdown } of parseInvalid) is(`${name}: ${id} is refused`, !reader.parseEditableGuardsPolicy(markdown).ok);
  for (const { path, patterns, denied } of denyPathCases) is(`${name}: ${path} with ${patterns.join(' ')}`, reader.matchDenyPath(path, patterns) === denied, `gave ${!denied}`);
}
const compiled = compilePolicyFromPrompt('Close config/*.json and keys/ and skip a//b');
const paths = compiled.ok && parseGuardsPolicy(compiled.markdown).piiRedaction.denyPaths;
is('the compiler preserves anchored paths and folder rules', compiled.ok &&
  site.matchDenyPath('config/a.json/x', paths) && !site.matchDenyPath('sub/config/a.json/x', paths) &&
  site.matchDenyPath('sub/keys/a.example', paths) && !site.matchDenyPath('sub/keys', paths));
for (const { id, payloadParts, expected } of streamingVectors) {
  for (const split of ['full', '16-byte', 'random']) {
    is(`site: ${id} in ${split} pieces`, site.runAgentosGuardStream(payloadParts.join(''), split).guardedOutput === expected);
  }
}
const total = parseValid.length + parseInvalid.length + denyPathCases.length;
console.log(wrong ? `${wrong} answers of the website differ from the library` : `Both website readers agree with the library in all ${total} shared cases for policies and paths`);
process.exit(wrong ? 1 : 0);

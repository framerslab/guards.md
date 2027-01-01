// JavaScript's answer to each line of a file made by lines.py: node answer.mjs < lines.txt > answers.txt
import { readFileSync, writeSync } from 'node:fs';
import { GuardsPolicyParseError, matchDenyPath, mergeGuardsPolicies, parseGuardsFile } from '../../packages/guards-cli/guards-core.mjs';

const judge = (path, patterns) => (matchDenyPath(path, patterns) ? 'closed' : 'open');
const shown = (policy) => `ok\t${JSON.stringify(policy.piiRedaction.denyPaths)}\t${JSON.stringify(policy)}`;

function answer(f) {
  let stage = '';
  try {
    if (f[0] === 'match') return judge(f[2], [f[1]]);
    const policy = parseGuardsFile(JSON.parse(f[1]));
    if (f[0] === 'parse') return shown(policy);
    if (f[0] === 'fmatch') return judge(f[2], policy.piiRedaction.denyPaths);
    stage = 'lower ';
    const child = JSON.parse(f[3]);
    const merged = mergeGuardsPolicies(policy, f[0] === 'lower' ? child : parseGuardsFile(child), f[2]);
    return f[0] === 'mmatch' ? judge(f[4], merged.piiRedaction.denyPaths) : shown(merged);
  } catch (error) {
    if (!(error instanceof GuardsPolicyParseError)) return `broke\t${error.name} ${String(error.message).replace(/\s+/g, ' ').slice(0, 160)}`;
    return `error\t${stage}${error.line ?? 0}`;
  }
}

const said = Buffer.from(readFileSync(0, 'utf8').split('\n').slice(0, -1).map((line) => `${answer(line.split('\t'))}\n`).join(''));
for (let at = 0; at < said.length;) {
  try { at += writeSync(1, said, at); } catch (error) { if (error.code !== 'EAGAIN') throw error; }
}

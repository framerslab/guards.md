// Turns the rows of run.mjs (one JSON object a line) into a table for the page of a workflow run.
import { readFileSync } from 'node:fs';

const cell = (value) => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/\|/g, '&#124;').replace(/\r?\n/g, ' ');
const yes = (value) => (value ? 'yes' : 'no');
const rows = readFileSync(process.argv[2], 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));

console.log('|Version|Set-up|Asked with|Tool|File|Should be|Reached the model|Right|Our hook ended with|Seconds|What the model got, or what is wrong|');
console.log('|---|---|---|---|---|---|---|---|---|---|---|');
for (const row of rows) {
  const ended = row.hook.map(({ agent, exit, ms }) => `${agent} ${exit} (${ms} ms)`).join(', ') || 'never ran';
  console.log(`|${[row.version, row.arm, row.by, row.tool, row.file, row.expected, yes(row.reached_model), row.ok === null ? 'not judged' : yes(row.ok),
    ended, row.seconds, [row.reason, row.answer].filter(Boolean).join(' / ')].map(cell).join('|')}|`);
}
const said = [...new Set(rows.map((row) => row.warning).filter(Boolean))];
if (said.length) console.log(`\n<details><summary>What the agent said about hooks and trust</summary>\n\n${said.map((text) => '```\n' + text.replace(/```/g, "'''") + '\n```').join('\n')}\n</details>`);

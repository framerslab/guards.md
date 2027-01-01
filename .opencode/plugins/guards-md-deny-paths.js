// Written by guards-md, and written again by its sync: put code of your own into a file beside this one.
// Copyright 2026 Framers Lab, Inc. SPDX-License-Identifier: Apache-2.0. Keep this line when you copy the file; you need no separate licence file.
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HOOK_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../.guards/deny-paths-hook.mjs');

// Asks the hook before a tool runs. A refusal, and a check that cannot run, both stop the call.
function check(tool, args) {
  const asked = spawnSync('node', [HOOK_PATH, '--agent', 'opencode', '--event', 'pre'], {
    input: JSON.stringify({ tool_name: tool, tool_input: args || {} }),
    encoding: 'utf8',
  });
  if (asked.status === 0) return;
  throw new Error((asked.stderr || '').trim() || `GUARDS.md: the check could not run (${asked.error?.message || `exit ${asked.status}`}). It needs Node 18 or newer on the PATH.`);
}

// OpenCode 1 (1.18.29 and newer) calls server(), OpenCode 2 calls setup().
const plugin = {
  id: 'guards-md',
  async server() {
    return { 'tool.execute.before': async (input, output) => check(input.tool, output.args) };
  },
  async setup(ctx) {
    await ctx.tool.hook('execute.before', (event) => check(event.tool, event.input));
  },
};
export default plugin;

# guards-sdk

AI agent guardrails for your own app, with the rules in a [GUARDS.md](https://www.guards.md/) file. It takes API keys, passwords and personal data out of what goes into a language model and out of what comes back, also while the answer is still being written.

An answer arrives in small pieces, and a key can come in two halves. This library holds back the last 256 characters until it is sure that no secret starts in them. [See it work in your browser](https://www.guards.md/redaction/)

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs`. The filter catches a made-up key that arrives in two pieces, then the program checks which files the policy blocks.

```js
import {
  createGuardPipeline, matchDenyPath, parseGuardsPolicy,
} from 'guards-sdk';

const policy = parseGuardsPolicy(`---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
---`);
const guard = createGuardPipeline({ policy });
const chunks = [
  'sk-' + 'proj-' + '9K8mN7pQ6rS5tU4v',
  'W3xY2zA1bC0dE9fG8hJ7kL6m',
];
let safe = '';
for await (const piece of guard.guardStream(chunks)) safe += piece;
console.log(safe);

for (const path of ['.env', 'src/index.ts']) {
  const blocked = matchDenyPath(path, policy.piiRedaction.denyPaths);
  console.log(path + ': ' + (blocked ? 'blocked' : 'allowed'));
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

To use the same filter with OpenAI and Anthropic, install the clients and set `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` in your environment. Each client uses the guarded fetch function for its requests and streamed replies. In a streamed reply it reads the answer, what the model thinks aloud and a refusal. It leaves the arguments of a tool call as they are: check those with `guardToolCall` once they are whole.

```bash
npm install guards-sdk openai @anthropic-ai/sdk
```

```js
import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { createGuardedFetch, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy('---\nguards_spec: "1.0"\nmode: enforce\n---\n');
const guardedFetch = createGuardedFetch({ policy });
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, fetch: guardedFetch });
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY, fetch: guardedFetch });
```

### Ask a person first

`guardToolCall` checks only the policy you pass to `createGuardPipeline`. If you pass the top-level `GUARDS.md`, actions in a subfolder have no effect. To apply both files there, parse each with `parseGuardsPolicy` and pass `mergeGuardsPolicies(parent, child)` as the policy.

A tool call under an `ask` rule of `actions:` comes back with `allowed: false` and `actionDecision: 'ask'`. The library asks nobody, your app does: show `error` and `args`, and after a yes call the tool with `args`. Your own `customGuards` have run by then, and what they changed is in `args`.

```js
const check = guard.guardToolCall({ toolName, args });
const allowed = check.actionDecision === 'ask' && !check.allowed ? await askPerson(check.error, check.args) : check.allowed;
if (allowed) await tools[toolName](check.args);
```

The settings come from a `GUARDS.md` file (including `deny_paths`, `boundaries`, and `actions:` `ask` or `deny` rules), so an app and a coding agent can share one list. It runs on Node 18 and newer, Deno, Bun, Cloudflare Workers and in browsers, and needs no other package.

- [Examples for OpenAI, Anthropic and the Vercel AI SDK](https://www.guards.md/redaction/#stacks)
- [The 36 formats it recognises, and what it does not find](https://www.guards.md/redaction/#formats)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

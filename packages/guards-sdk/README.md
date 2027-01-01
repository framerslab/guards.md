# guards-sdk

AI agent guardrails for your own app, with the rules in a [GUARDS.md](https://www.guards.md/) file. It takes API keys, passwords and personal data out of what goes into a language model and out of what comes back, also while the answer is still being written.

[Set it up step by step](https://www.guards.md/docs/)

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
deny_paths:
  - ".env"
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

Use `parseGuardsFile(markdown)` for a project’s `GUARDS.md`. The SDK also accepts a JSON policy string through `parseGuardsPolicy`, `createGuardPipeline` and `createGuardedFetch`.

To add a subfolder’s rules, pass its text directly to `mergeGuardsPolicies(parent, markdown, 'apps/pay')`. Only its `deny_paths` count. Omitting the folder adds those paths at the project root. The second argument can also be a parsed policy.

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

The settings come from a `GUARDS.md` file, so an app and a coding agent can share one list. It runs on Node 18 and newer, Deno, Bun, Cloudflare Workers and in browsers, and needs no other package.

- [Examples for OpenAI, Anthropic and the Vercel AI SDK](https://www.guards.md/redaction/#stacks)
- [The 36 formats it recognises, and what it does not find](https://www.guards.md/redaction/#formats)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

# guards-sdk

AI agent guardrails for your own app, with the rules in a [GUARDS.md](https://www.guards.md/) file. It takes API keys, passwords and personal data out of what goes into a language model and out of what comes back, also while the answer is still being written.

An answer arrives in small pieces, and a key can come in two halves. This library holds back the last 256 characters until it is sure that no secret starts in them. [See it work in your browser](https://www.guards.md/redaction/)

```bash
npm install guards-sdk
```

```ts
import OpenAI from 'openai';
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy(guardsPolicyMarkdown);
const client = new OpenAI({
  fetch: createGuardedFetch({ policy }),
});

const pipeline = createGuardPipeline({ policy });
const inputGate = pipeline.guardInput(userPrompt);
const toolGate = pipeline.guardToolCall({ toolName: 'read_file', args: { path: 'src/index.ts' } });
```

The settings come from a `GUARDS.md` file, so an app and a coding agent can share one list. It runs on Node 18 and newer, Deno, Bun, Cloudflare Workers and in browsers, and needs no other package.

- [Examples for OpenAI, Anthropic and the Vercel AI SDK](https://www.guards.md/redaction/#stacks)
- [The 36 formats it recognises, and what it does not find](https://www.guards.md/redaction/#formats)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

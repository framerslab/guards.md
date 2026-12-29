# guards-sdk

Standalone zero-dependency five-boundary deterministic guardrail pipeline (36 built-in detectors including `PASSWORD`), SSE demultiplexer (`createSseGuardTransformStream`), and drop-in `createGuardedFetch` SDK for OpenAI, Anthropic, Vercel AI SDK, Mastra, Gemini, and OpenRouter.

Runs in Cloudflare Workers, Vercel Edge, Deno, Bun, browsers, and Node.js 18+ with zero `node:*` imports (also published under the optional org-scoped mirror `@framers/guardrails`).

## Installation and Usage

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

---
name: streaming-pii-redaction
description: Add zero-dependency sliding-window secret and PII redaction across Web Streams, OpenAI/Anthropic/Gemini/Vercel AI SDK SSE fetch streams, AsyncIterables, and Python token iterators.
---

# Streaming PII and Secret Redaction Skill

Use this skill when adding real-time credential, financial, clinical, or PII redaction to streaming LLM responses, Edge functions, or CLI output pipelines without buffering full responses.

## Drop-In Multi-Provider `fetch` Wrapper (`@framers/guardrails` / `guards-md/core`)

Wrap any SDK that accepts a custom `fetch` implementation (OpenAI, Anthropic, Vercel AI SDK, Mastra, Gemini, OpenRouter). The wrapper scrubs outbound prompt roots and demultiplexes inbound `text/event-stream` SSE deltas per logical channel using a 256-character lookahead sliding window:

```ts
import OpenAI from 'openai';
import { createGuardedFetch, parseGuardsPolicy } from '@framers/guardrails';

const policy = parseGuardsPolicy(guardsPolicyText);
const openai = new OpenAI({
  fetch: createGuardedFetch({ policy }),
});
```

## Pure Web `TransformStream` and `AsyncIterable` (`@framers/guards` / `guards-md/core`)

Contains zero `node:*` imports so it runs directly on Cloudflare Workers, Vercel Edge, Deno, Bun, browsers, and Node 18+:

```ts
import { createGuardTransformStream, guardStream } from '@framers/guards';

// WHATWG ReadableStream
const cleanStream = rawTokenStream.pipeThrough(
  createGuardTransformStream({ holdbackChars: 256 }),
);

// AsyncIterable
for await (const cleanDelta of guardStream(rawAsyncIterable, { holdbackChars: 256 })) {
  writeToClient(cleanDelta);
}
```

## Python Standard-Library Streaming (`guards-md`)

```python
from pathlib import Path
from guards_md import guard_stream, parse_guards_policy

policy = parse_guards_policy(Path("GUARDS.md").read_text(encoding="utf-8"))
for safe_chunk in guard_stream(token_iterator, holdback_chars=policy["piiRedaction"]["holdbackChars"]):
    emit(safe_chunk)
```

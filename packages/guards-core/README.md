# guards-core

Zero-dependency Edge, Browser, Cloudflare Workers, Vercel Edge, Deno, Bun, and Node.js runtime for `GUARDS.md` 1.0 deterministic streaming redaction (36 built-in detectors including `PASSWORD`) and five-boundary policy enforcement.

The default `guards-core` entrypoint contains zero `node:*` imports (also published unscoped as `guardrails-core` and under the optional org-scoped mirror `@framers/guards`). Node-specific CLI and filesystem discovery helpers are available under `guards-core/node`.

## Installation and Usage

```bash
npm install guards-core
# or alias:
npm install guardrails-core
```

```ts
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-core';
// or: import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guardrails-core';

const policy = parseGuardsPolicy(guardsPolicyText);
const fetchWithGuards = createGuardedFetch({ policy });
const pipeline = createGuardPipeline({ policy });
```

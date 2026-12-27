# guards-core

Zero-dependency Edge, Browser, Cloudflare Workers, Vercel Edge, Deno, Bun, and Node.js runtime for `GUARDS.md` 1.0 deterministic streaming redaction and five-boundary policy enforcement.

The default `guards-core` entrypoint contains zero `node:*` imports. Node-specific CLI and filesystem discovery helpers are available under `guards-core/node` (also published under the optional org-scoped mirror `@framers/guards`).

## Installation and Usage

```bash
npm install guards-core
```

```ts
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-core';

const policy = parseGuardsPolicy(guardsPolicyText);
const fetchWithGuards = createGuardedFetch({ policy });
const pipeline = createGuardPipeline({ policy });
```

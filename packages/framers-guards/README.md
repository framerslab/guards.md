# @framers/guards

Zero-dependency Edge, Browser, Cloudflare Workers, Vercel Edge, Deno, Bun, and Node.js SDK for `GUARDS.md` 1.0 deterministic streaming redaction and five-boundary policy enforcement.

The default `@framers/guards` entrypoint contains zero `node:*` imports. Node-specific CLI and filesystem discovery helpers are available under `@framers/guards/node`.

## Usage

```ts
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from '@framers/guards';

const policy = parseGuardsPolicy(guardsPolicyText);
const fetchWithGuards = createGuardedFetch({ policy });
const pipeline = createGuardPipeline({ policy });
```

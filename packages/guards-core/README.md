# guards-core

The core of [GUARDS.md](https://www.guards.md/), a simple, open format for AI agent guardrails. It reads the file, checks a path against its list and takes secrets out of text. It uses nothing from Node, so it also runs in a browser, on Cloudflare Workers, in Deno and in Bun.

If you build an app, install [`guards-sdk`](https://www.npmjs.com/package/guards-sdk), which contains this. To set up a coding agent, run `npx guards-md init --hooks`.

```bash
npm install guards-core
```

```ts
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-core';

const policy = parseGuardsPolicy(guardsPolicyText);
const fetchWithGuards = createGuardedFetch({ policy });
const pipeline = createGuardPipeline({ policy });
```

- [How it takes secrets out of a streamed answer](https://www.guards.md/redaction/)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

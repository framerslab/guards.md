# guards-core

The core of [GUARDS.md](https://www.guards.md/), a simple, open format for AI agent guardrails. It reads the file (including `deny_paths` and `actions:` `ask` or `deny` rules), checks a path against its list, merges subfolder policies monotonically, and takes secrets out of text. It uses nothing from Node, so it also runs in a browser, on Cloudflare Workers, in Deno and in Bun.

If you build an app, install [`guards-sdk`](https://www.npmjs.com/package/guards-sdk), which contains this. To set up a coding agent, run `npx guards-md init --hooks`.

```bash
npm install guards-core
```

Save this as `example.mjs` and run `node example.mjs`. The filter catches a made-up key that arrives in two pieces, then the program checks which files the policy blocks.

```js
import { createGuardPipeline, matchDenyPath, parseGuardsPolicy } from 'guards-core';

const policy = parseGuardsPolicy(`---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
---`);
const guard = createGuardPipeline({ policy });
const chunks = ['sk-' + 'proj-' + '9K8mN7pQ6rS5tU4v', 'W3xY2zA1bC0dE9fG8hJ7kL6m'];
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

This package installs the library only. Install `guards-md` for the command line.

- [How it takes secrets out of a streamed answer](https://www.guards.md/redaction/)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

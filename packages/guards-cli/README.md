# guards-md

Zero-dependency Node 18+ CLI, repository discovery scanner, hook and ignore-file installer for 21 coding agents and IDEs (13 pre-tool hooks or permission rules and 8 ignore or privacy files), local MCP tool filter and server, offline prompt compiler, and WHATWG Web Streams / `AsyncIterable` streaming secret and PII redactor (36 built-in deterministic detectors including `PASSWORD`) for `GUARDS.md` 1.0 policies (also published as `guards-cli` and optional mirror `@framers/guards-md`).

- **Website:** https://www.guards.md/
- **Approved Catalog:** https://www.guards.md/catalog.json
- **Specification:** https://www.guards.md/spec/

## CLI Commands

```bash
# Write GUARDS.md and link any existing AGENTS.md early in place (no hidden folder writes by default)
npx guards-md init

# Write GUARDS.md without touching an existing AGENTS.md
npx guards-md init --no-link-agents-md

# Write GUARDS.md, link or create AGENTS.md, and install fail-closed coding-agent hooks
npx guards-md init --hooks

# Inspect repository signals (.gitignore secret globs, instruction rules, MCP configs)
npx guards-md discover --json

# Run self-tests on GUARDS.md policy tree and installed hooks
npx guards-md doctor --json

# Sync installed hooks and fences when GUARDS.md changes (add --check in CI to verify drift without writing)
npx guards-md sync
npx guards-md sync --check

# Filter any local MCP server with deterministic path and secret enforcement
npx guards-md mcp-wrap -- npx -y @modelcontextprotocol/server-filesystem .

# Pipe live command or token output through the sliding-window redactor
your-command | npx guards-md pipe

# Run all 46 GUARDS.md 1.0 conformance checks
npx guards-md verify-conformance
```

## Programmatic Runtime (`guards-md` and `guards-md/core`)

Import `guards-md/core` (or `guards-core` / `guards-sdk`) in Cloudflare Workers, Vercel Edge, Deno, Bun, or browsers with zero `node:*` imports:

```js
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-md/core';

const policy = parseGuardsPolicy(guardsMarkdown);
const guardedFetch = createGuardedFetch({ policy });
const pipeline = createGuardPipeline({ policy });
```

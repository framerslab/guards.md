# guards-md (`@framers/guards-md`)

Zero-dependency Node 18+ CLI, policy parser, coding-agent hook installer, and Web Streams / `AsyncIterable` streaming secret and PII redactor for `GUARDS.md` 1.0 policies.

- **Website:** https://www.guards.md/
- **Approved Catalog:** https://www.guards.md/catalog.json
- **Specification:** https://www.guards.md/spec/

## CLI Commands

```bash
# Write GUARDS.md, link AGENTS.md, and install Claude Code, Codex, and OpenCode permissions + hooks
npx guards-md init --hooks

# Inspect the official Framers Lab Approved Guardrails Catalog
npx guards-md catalog

# Validate root and nested GUARDS.md files and monotonic inheritance
npx guards-md check . --json

# Migrate a legacy GUARDRAILS.md file into GUARDS.md 1.0
npx guards-md convert-guardrails GUARDRAILS.md

# Run all 42 GUARDS.md 1.0 conformance checks (including 10 split-chunk streaming vectors)
npx guards-md verify-conformance
```

## Programmatic Streaming Runtime (`Node >= 18` & Edge Web Streams)

```js
import { readFileSync } from 'node:fs';
import { createGuardTransformStream, guardStream, parseGuardsPolicy, redactOnePass } from 'guards-md';

const policy = parseGuardsPolicy(readFileSync('./GUARDS.md', 'utf8'));
const cleanPrompt = redactOnePass(rawPrompt);
const safeWebStream = rawTokenStream.pipeThrough(
  createGuardTransformStream({ holdbackChars: policy.piiRedaction.holdbackChars }),
);
```

Native permissions and file-tool hooks exit with code `2` before reading or writing paths matching `deny_paths` or mutating `GUARDS.md`. Pair file-tool hooks with an OS or container sandbox for unrestricted shell execution (`Bash`).

# GUARDS.md

**An open policy format and deterministic runtime contract for the checks that run around an AI agent.**

- **Website & Live Conformance Verifier:** https://guards.md/
- **Full Specification (v1.0):** [SPEC.md](./SPEC.md) · https://guards.md/spec/
- **License:** Apache-2.0
- **Maintainer:** Built and maintained by [Framers Lab, Inc.](https://frame.dev)

---

## Why GUARDS.md

`llms.txt` indexes documentation for agents. `AGENTS.md` gives coding agents advisory instructions. **`GUARDS.md` defines the rules that deterministic host code enforces.**

> **The Deterministic Guardrail Axiom:** A model may answer a question inside a guardrail. Host code decides when to ask, which answers are legal, and what each answer does.

```text
Conformant guardrail (host code owns the arrows):
  event -> Tier-0 rules -> [Bounded Oracle: pass | flag | block] -> fixed reducer -> action + receipt

Non-conformant agentic flow (model owns the arrows):
  goal  -> [model] -> picks tool -> [model] -> picks next step -> ...
```

**Same model. In a guardrail, code owns the arrows.**

Guardrails can invoke an LLM-as-a-judge (for example, checking whether a user's claim about a prior agreement contradicts saved memory records), provided the judge runs as a bounded, tool-free, single-shot oracle inside a fixed deterministic control-flow graph with explicit failure handling.

---

## Quick Start (Two Safe Lanes)

Initialization is always run by a human maintainer or CI workflow. Autonomous agents reading repository Markdown do not run package installs.

### Lane A: Zero-dependency policy, paired `AGENTS.md`, and coding-agent hooks

```bash
# 1. Create default GUARDS.md and add the bounded Guardrails block to AGENTS.md (offline)
node packages/guards-cli/guards-md.mjs init --link-agents-md

# 2. Install fail-closed local PreToolUse file-tool hooks for Claude Code, Codex, and OpenCode
node packages/guards-cli/guards-md.mjs install-hooks --tool all

# 3. Validate root and nested GUARDS.md policy files (monotonic tightening)
node packages/guards-cli/guards-md.mjs check . --json

# 4. Run cross-language conformance vectors
node packages/guards-cli/guards-md.mjs verify-conformance
```

### Lane B: Recommended TypeScript reference runtime (`@framers/agentos`)

For TypeScript / Node / Edge agent loops (`OpenAI SDK`, `Anthropic SDK`, `Vercel AI SDK`, `LangGraph`, `Mastra`, `Mem0`, `ElizaOS`, or `AgentOS GMI`), install the pinned reference runtime after reviewing the lockfile diff:

```bash
npm install --save-exact --ignore-scripts @framers/agentos@0.24.17
```

```ts
import { readFileSync } from 'node:fs';
import { createGuardPipeline, parseGuardsPolicy } from '@framers/agentos/safety/guardrails';

const guards = createGuardPipeline({
  policy: parseGuardsPolicy(readFileSync('./GUARDS.md', 'utf8')),
});

const safeInput = guards.guardInput(userPrompt);
const toolGate = guards.guardToolCall({ toolName, args });
const safeOutput = guards.guardToolOutput({ toolName, output });
const safeStream = tokenStream.pipeThrough(guards.toTransformStream());
const memoryGate = await guards.guardMemoryWrite({ userMessage, record, generateDraft });
```

### Python 3.9+ standard-library runtime (zero pip dependencies)

```bash
python3 -m unittest packages/guards-md-py/test_guards_md.py
```

```python
from pathlib import Path
from guards_md import guard_stream, match_deny_path, parse_guards_policy, redact_one_pass

policy = parse_guards_policy(Path("GUARDS.md").read_text(encoding="utf-8"))
clean_prompt = redact_one_pass(user_prompt)
for safe_chunk in guard_stream(token_stream, holdback_chars=policy["piiRedaction"]["holdbackChars"]):
    yield safe_chunk
```

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`SPEC.md`](./SPEC.md) | Normative `GUARDS.md` 1.0 specification and the 7 Deterministic Guardrail Invariants |
| [`GUARDS.md`](./GUARDS.md) | Canonical 24-line Apache-2.0 default policy file |
| [`AGENTS.md`](./AGENTS.md) | Default companion advisory file for coding agents |
| [`templates/`](./templates/) | Clean copyable `GUARDS.md` and `AGENTS.md` starter templates |
| [`schemas/guards-md-v1.schema.json`](./schemas/guards-md-v1.schema.json) | JSON Schema (Draft 2020-12) for `GUARDS.md` 1.0 frontmatter validation |
| [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json) | Language-neutral JSON test vectors verified across TypeScript, Node CLI, and Python |
| [`packages/guards-cli/`](./packages/guards-cli/) | Zero-dependency Node 18+ CLI and coding-agent hook installer |
| [`packages/guards-md-py/`](./packages/guards-md-py/) | Pure Python 3.9+ stdlib reference implementation and unit tests |
| [`packages/guards-action/`](./packages/guards-action/) | Composite GitHub Action for pull-request policy checks |

---

## Verified CI Benchmarks

All benchmark harnesses and JSON receipts are published openly under Apache-2.0 in [`framerslab/agentos-bench`](https://github.com/framerslab/agentos-bench):

- **Split-chunk streaming redaction (338 CI cases, 3,042 timed runs/arm):** `17/17` split credentials caught with 256-character lookahead (`0/17` with per-chunk regex), `0/312` clean code diffs altered (exact one-sided 95% Clopper-Pearson upper bound `0.96%`), and `259` characters median time-to-first-safe-character (`7.4%` vs `100%` batch buffering). Receipt: [`streaming-pii-secret-redaction.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/streaming-pii-secret-redaction.json).
- **Cross-library memory write integrity (32 false-premise traps):** Adding `guardMemoryWrite()` lifts pushback across ElizaOS (`0` to `30`), Mem0 (`3` to `31`), AgentOS (`2` to `27`), and Mastra (`0` to `17`). Receipt: [`cross-library-premise-guard.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/cross-library-premise-guard.json).

---

## Contributing and Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for RFC proposals, independent runtime implementations, and Guardrail Pack submissions.
- Read [SECURITY.md](./SECURITY.md) for coordinated vulnerability reporting.
- Built and maintained by **Framers Lab, Inc.** under the [Apache-2.0](./LICENSE) license.

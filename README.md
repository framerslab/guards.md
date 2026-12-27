# GUARDS.md

<p align="left">
  <img src="./assets/guards-md-mark.svg" alt="GUARDS.md mark" width="104" height="64" />
</p>

**An open policy format and deterministic streaming runtime contract for the checks that run around an AI agent.**

- **Website and Live Conformance Verifier:** https://www.guards.md/
- **Full Specification (v1.0):** [SPEC.md](./SPEC.md) · https://www.guards.md/spec/
- **Official Approved Guardrails Catalog:** [catalog.json](./catalog.json) · https://www.guards.md/catalog.json
- **License:** Apache-2.0
- **Maintainer:** Built and maintained by [Framers Lab, Inc.](https://frame.dev) (Los Angeles, California · [LinkedIn](https://www.linkedin.com/company/framerslab/))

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

---

## Two-Phase Lifecycle: One-Time Setup vs. Deterministic Runtime

1. **Phase 1: One-Time Setup (Human-Reviewed from the Official Catalog):**
   During initial repository setup, a developer (or a coding agent instructed by a developer, followed by human lockfile and diff review) selects vetted packages from the **Official Framers Lab Approved Guardrails Catalog** (`https://www.guards.md/catalog.json` or `npx guards-md catalog`), commits `GUARDS.md`, links `AGENTS.md`, and installs native permissions and fail-closed `PreToolUse` hooks for Claude Code, Codex, and OpenCode.
2. **Phase 2: Runtime Execution (100% Programmatic and Deterministic):**
   Once `GUARDS.md` and middleware are wired in host code, the agent never decides whether or when guardrails run. At process startup, host code compiles `GUARDS.md` YAML frontmatter once (`parseGuardsPolicy`) into a fixed deterministic state machine across all five boundaries (`input`, `tool_call`, `tool_output`, `stream_output`, and `memory_write`). Even if every prompt instruction in `AGENTS.md` is ignored, host code still executes every gate and emits a zero-raw-secret receipt.

---

## Streaming-First Guardrail API Contract (3 Boundary Modes)

Modern LLM and coding-agent APIs stream output deltas and tool-call frames over SSE, Web Streams, or async iterators. Every conformant `GUARDS.md` runtime package implements a non-blocking streaming lifecycle (`push(chunk | frame) -> flush() -> receipt`) operating in three boundary-specific modes:

| Mode | Active Boundaries | Standard APIs | Deterministic Runtime Behavior |
| --- | --- | --- | --- |
| **1. Sliding-Window Chunk Transform** | `stream_output` | WHATWG `TransformStream<string, string>`, JS `AsyncIterable<string>`, Vercel AI SDK `wrapStream`, Python `Iterator[str]` / `AsyncIterator[str]` | Retains 96 characters of emitted left context and holds back 256 trailing characters (extending up to `max_token_chars` for active tokens) so credentials or SSNs split across 1-byte or 16-char SSE chunks match single-pass redaction without buffering the whole response. |
| **2. Assembled Frame Gate** | `input`, `tool_call`, `tool_output` | `guardInput(prompt)`, `guardToolCall({ toolName, args })`, `guardToolOutput({ toolName, output })`, Claude/Codex/OpenCode `PreToolUse` | Evaluates complete user messages, assembled JSON tool arguments at `content_block_stop` / `function_call_arguments.done`, and tool results synchronously before execution or re-injection. |
| **3. Post-Stream Commit Tee** | `memory_write` | `await guardMemoryWrite({ userMessage, record, generateDraft })` at stream `flush()` | Runs Tier-0 scrubbing plus an optional bounded single-shot oracle (`PremiseGuard`, `maxCalls = 1`, `tools: []`) after response streaming finishes and before durable memory write-back, adding `0 ms` to Time-To-First-Token unless synchronous `stream_output: block` hold is configured. |

---

## Quick Start

### 1. Zero-dependency policy, coding-agent native rules + hooks, and streaming redactor (`guards-md` / `@framers/guards-md`)

```bash
# Write GUARDS.md, link AGENTS.md, and install Claude Code, Codex, and OpenCode rules + hooks
npx guards-md init --hooks

# Inspect the Framers Lab Approved Guardrails Catalog
npx guards-md catalog

# Validate root and nested GUARDS.md policy files (monotonic tightening)
npx guards-md check . --json

# Run all 37 cross-language conformance vectors (including 10 split-chunk streaming vectors)
npx guards-md verify-conformance
```

Zero-dependency Web `TransformStream` / `AsyncIterable` streaming redaction in Node 18+ or Edge runtimes:

```js
import { readFileSync } from 'node:fs';
import { createGuardTransformStream, guardStream, parseGuardsPolicy } from 'guards-md';

const policy = parseGuardsPolicy(readFileSync('./GUARDS.md', 'utf8'));

// Web ReadableStream / Response pipeline
const safeWebStream = rawTokenStream.pipeThrough(
  createGuardTransformStream({ holdbackChars: policy.piiRedaction.holdbackChars }),
);

// AsyncIterable SSE delta pipeline
for await (const safeChunk of guardStream(sseDeltaIterable, {
  holdbackChars: policy.piiRedaction.holdbackChars,
})) {
  process.stdout.write(safeChunk);
}
```

### 2. Full 5-boundary TypeScript pipeline (`@framers/agentos/safety/guardrails`)

For full 5-boundary pipelines including `PremiseGuard` memory write verification across `OpenAI SDK`, `Anthropic SDK`, `Vercel AI SDK`, `LangGraph`, `Mastra`, `Mem0`, `ElizaOS`, `MCP`, or `AgentOS GMI`:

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

### 3. Python 3.11+ standard-library runtime (zero third-party dependencies)

```bash
pip install "guards-md @ git+https://github.com/framerslab/guards.md@main#subdirectory=packages/guards-md-py"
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
| [`SPEC.md`](./SPEC.md) | Normative `GUARDS.md` 1.0 specification, 7 Deterministic Invariants, and 3-Mode Streaming Contract |
| [`catalog.json`](./catalog.json) | Official Framers Lab, Inc. Approved Guardrails Catalog (`https://www.guards.md/catalog.json`) |
| [`GUARDS.md`](./GUARDS.md) | Canonical Apache-2.0 default policy file |
| [`AGENTS.md`](./AGENTS.md) | Default companion advisory file for coding agents |
| [`assets/`](./assets/) | Official `[ G -> | ]` SVG protocol mark and `16x16` `[G|]` crisp-edge favicon |
| [`templates/`](./templates/) | Clean copyable `GUARDS.md` and `AGENTS.md` starter templates |
| [`schemas/guards-md-v1.schema.json`](./schemas/guards-md-v1.schema.json) | JSON Schema (Draft 2020-12) for `GUARDS.md` 1.0 frontmatter validation |
| [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json) | 37 language-neutral JSON test vectors verified across TypeScript, Node CLI, and Python |
| [`packages/guards-cli/`](./packages/guards-cli/) | Zero-dependency Node 18+ CLI (`guards-md` & `@framers/guards-md`), hook installer, and streaming redactor |
| [`packages/guards-md-py/`](./packages/guards-md-py/) | Pure Python 3.11+ stdlib reference implementation and unit tests |
| [`packages/guards-action/`](./packages/guards-action/) | Composite GitHub Action for pull-request policy checks |

---

## Benchmarks We Ran

Benchmark harnesses and raw JSON receipts are published under Apache-2.0 in [`framerslab/agentos-bench`](https://github.com/framerslab/agentos-bench):

- **Split-chunk streaming redaction (338 CI cases across 1-byte, 3-byte, and seeded random splits; 17 credentials + 9 structured PII IDs + 312 clean code diffs; 3,042 timed runs per arm):** `17/17` split credentials and `9/9` split PII/financial/clinical IDs redacted with 256-character lookahead (`0/17` and `0/9` with per-chunk 1-byte regex), `0/312` clean code diffs altered (exact one-sided 95% Clopper-Pearson upper bound `0.96%`), and `259` characters median time-to-first-safe-character (`7.4%` vs `100%` batch buffering). Receipt: [`streaming-pii-secret-redaction.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/streaming-pii-secret-redaction.json).
- **Cross-library memory write verification (`AgentOS PremiseGuard` at `memory_write`, 32 false-premise traps + 10 legitimate user revisions):** Raises false-premise pushback across ElizaOS (`0` to `30/32`), Mem0 (`3` to `31/32`), AgentOS (`2` to `27/32`), and Mastra (`0` to `17/32`), with full latency (`~2 s` baseline vs `5.5-7.2 s` synchronous turn median; `0 ms` TTFT impact when run post-stream) and revision false-alarm trade-offs (`7/10` unverified revisions held at prior values when `revisions` verification lacks explicit confirmation) reported in [`cross-library-premise-guard.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/cross-library-premise-guard.json).

---

## Contributing and Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for RFC proposals, independent runtime submissions, and catalog review criteria.
- Read [SECURITY.md](./SECURITY.md) for coordinated vulnerability reporting.
- Built and maintained by **Framers Lab, Inc.** (Los Angeles, California) under the [Apache-2.0](./LICENSE) license.

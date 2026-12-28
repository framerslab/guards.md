# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md Vaulted Boundary Gate mark" width="52" height="52" />
  </picture>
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

## One-Command Entrypoints

```bash
# 1. Initialize GUARDS.md cleanly with zero prior installation (global unscoped packages)
npm create guards

# 2. Initialize GUARDS.md and wire fail-closed coding-agent hooks (dot, hyphen, and compact aliases all resolve)
npx guards.md init --hooks
npx guards-md init --hooks

# 3. Install the standalone SDK, pure Edge/Web core, or full CLI (all zero dependencies)
npm i guards-sdk
npm i guards-core
npm i guards-md

# 4. Install the pure-Python stdlib CLI and runtime (Python 3.9+, zero dependencies)
pip install guards-md

# 5. Wrap any stdio MCP server with deterministic deny_paths and output redaction
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# 6. Install GUARDS.md skills for Claude Code, Cursor, Codex, and Gemini CLI
npx skills add framerslab/guards.md
```

---

## Five-Boundary Enforcement and Streaming Contract

Modern LLM and coding-agent APIs stream output deltas and tool-call frames over SSE, Web Streams, or async iterators. Every conformant `GUARDS.md` runtime package implements a non-blocking streaming lifecycle (`push(chunk | frame) -> flush() -> receipt`) operating in three boundary-specific modes:

| Mode | Active Boundaries | Standard APIs | Deterministic Runtime Behavior |
| --- | --- | --- | --- |
| **1. Sliding-Window Chunk Transform** | `stream_output` | WHATWG `TransformStream<string, string>`, `createSseGuardTransformStream`, JS `AsyncIterable<string>`, Python `Iterator[str]` | Retains 96 characters of emitted left context and holds back 256 trailing characters (extending up to `max_token_chars` for active tokens) so credentials or SSNs split across 1-byte or 16-char SSE chunks match single-pass redaction without buffering the whole response. |
| **2. Assembled Frame Gate** | `input`, `tool_call`, `tool_output` | `createGuardedFetch`, `guardInput`, `guardToolCall`, `guardToolOutput`, `mcp-guards`, 12-agent `PreToolUse` hooks | Evaluates complete user messages, assembled JSON tool arguments at `content_block_stop` / `function_call_arguments.done`, and tool results synchronously before execution or re-injection. |
| **3. Post-Stream Commit Tee** | `memory_write` | `await guardMemoryWrite({ userMessage, draftReply, record })` at stream `flush()` | Runs Tier-0 scrubbing plus an optional bounded single-shot oracle (`PremiseGuard`, `maxCalls = 1`, `tools: []`) after response streaming finishes and before durable memory write-back, adding `0 ms` to Time-To-First-Token unless synchronous `stream_output: block` hold is configured. |

---

## Quick Start

### 1. Drop-In Multi-Provider `createGuardedFetch` (`guards-sdk` / `guards-core` / `guards-md/core`)

Runs in Cloudflare Workers, Vercel Edge, Deno, Bun, browsers, and Node 18+ with zero `node:*` imports. Scrubs outbound JSON prompt roots and demultiplexes inbound `text/event-stream` SSE deltas per logical channel across OpenAI Chat, OpenAI Responses, Anthropic Messages, Gemini SSE, OpenRouter, Mastra, and Vercel AI SDK:

```bash
npm i guards-sdk
```

```ts
import OpenAI from 'openai';
import { createGuardedFetch, createGuardPipeline, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy(guardsPolicyText);

const openai = new OpenAI({
  fetch: createGuardedFetch({ policy }),
});

const pipeline = createGuardPipeline({ policy });
const inputGate = pipeline.guardInput(userPrompt);
const toolGate = pipeline.guardToolCall({ toolName: 'read_file', args: { path: 'src/index.ts' } });
```

### 2. Coding-Agent Hooks Across 12 Agents, Repo Discovery, and UNIX Pipes (`guards-md`)

`guards-md` discovers existing `.gitignore` credential globs, negative-read instructions in `AGENTS.md` / `CLAUDE.md` / `.cursorrules`, and `.mcp.json` servers without reading secret files, and wires native rules and fail-closed hooks across **Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, Roo Code, Gemini CLI, GitHub Copilot, Aider, Goose, and Continue**:

```bash
# Inspect discovered repo signals (zero file mutations)
npx guards-md discover --json

# Write GUARDS.md with discovered deny_paths and wire detected coding agents
npx guards-md init --from-repo --agent auto

# Or wire all 12 coding-agent configurations plus git pre-commit and commit-msg hooks
npx guards-md install-hooks --all-agents --git

# Run self-tests verifying .env blocks (exit 2) and src/index.ts allows (exit 0)
npx guards-md doctor --json

# Keep installed hooks and fenced blocks synchronized after GUARDS.md edits
npx guards-md sync --check

# Pipe live command or token output through the ANSI-aware streaming redactor
your-command | npx guards-md pipe
```

### 3. Stdio MCP Firewall Proxy and Server (`mcp-guards`)

```bash
# Firewall any stdio MCP server (ndjson and UTF-8 Content-Length framing)
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# Wrap every unwrapped stdio server in .mcp.json or .cursor/mcp.json
npx mcp-guards wrap-config .mcp.json --dry-run

# Expose deterministic guards_validate, guards_redact, guards_check_path, and guards_catalog tools
npx mcp-guards --server
```

### 4. Python 3.9+ Standard-Library CLI and Runtime (`guards-md`)

```bash
pip install guards-md
guards-md check . --json
```

```python
from pathlib import Path
from guards_md import guard_stream, match_deny_path, parse_guards_policy, redact_one_pass

policy = parse_guards_policy(Path("GUARDS.md").read_text(encoding="utf-8"))
clean_prompt = redact_one_pass(user_prompt)
for safe_chunk in guard_stream(token_stream, holdback_chars=policy["piiRedaction"]["holdbackChars"]):
    yield safe_chunk
```

### 5. GitHub Actions and `pre-commit` Integration

GitHub Actions workflow check:

```yaml
- uses: framerslab/guards.md@v1
  with:
    working-directory: '.'
```

`.pre-commit-config.yaml` hooks:

```yaml
repos:
  - repo: https://github.com/framerslab/guards.md
    rev: v1.1.0
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

*(Note: All packages install and run directly by their unscoped names above. Optional `@framers`-scoped mirrors such as `@framers/guards-md` and cognitive-memory bindings in `@framers/agentos/safety/guardrails` are also listed in [`catalog.json`](./catalog.json) for teams already standardizing on `@framers/*`.)*

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`SPEC.md`](./SPEC.md) | Normative `GUARDS.md` 1.0 specification, 7 Deterministic Invariants, and 3-Mode Streaming Contract |
| [`catalog.json`](./catalog.json) | Official Framers Lab, Inc. Approved Guardrails Catalog (`https://www.guards.md/catalog.json`) |
| [`GUARDS.md`](./GUARDS.md) | Canonical Apache-2.0 default policy file |
| [`AGENTS.md`](./AGENTS.md) | Default companion advisory file for coding agents |
| [`action.yml`](./action.yml) | Root composite GitHub Action (`uses: framerslab/guards.md@v1`) |
| [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml) | Official `pre-commit` and `commit-msg` hooks (`Node` and `Python`) |
| [`server.json`](./server.json) | Official MCP Registry manifest (`io.github.framerslab/guards-md`) |
| [`skills/`](./skills/) | Agent skills (`guards-md` and `streaming-pii-redaction`) for `npx skills add` and Claude/Gemini marketplaces |
| [`schemas/guards.policy.schema.json`](./schemas/guards.policy.schema.json) | JSON Schema (Draft-07) for `GUARDS.md` 1.0 frontmatter and JSON policies |
| [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json) | 42 language-neutral JSON test vectors verified across TypeScript, Node CLI, and Python |
| [`packages/guards-cli/`](./packages/guards-cli/) | Zero-dependency Node 18+ CLI (`guards-md` and `guards-cli`) and Web Streams core |
| [`packages/create-guards/`](./packages/create-guards/) | `npm create guards` project initializer (`create-guards` and `create-guards-md`) |
| [`packages/guards-core/`](./packages/guards-core/) | Pure Edge/Browser/Workers/Node runtime (`guards-core`) |
| [`packages/guards-sdk/`](./packages/guards-sdk/) | Standalone five-boundary pipeline and guarded SSE `fetch` SDK (`guards-sdk`) |
| [`packages/mcp-guards/`](./packages/mcp-guards/) | Standalone stdio MCP JSON-RPC 2.0 firewall proxy and server (`mcp-guards`) |
| [`packages/guards-md-py/`](./packages/guards-md-py/) | Pure Python 3.9+ stdlib CLI, reference implementation, and unit tests (`guards-md` on PyPI) |

---

## Benchmarks We Ran

Benchmark harnesses and raw JSON receipts are published under Apache-2.0 in [`framerslab/agentos-bench`](https://github.com/framerslab/agentos-bench):

- **Split-chunk streaming redaction (338 CI cases across 1-byte, 3-byte, and seeded random splits; 17 credentials + 9 structured PII IDs + 312 clean code diffs; 3,042 timed runs per arm):** `17/17` split credentials and `9/9` split PII/financial/clinical IDs redacted with 256-character lookahead (`0/17` and `0/9` with per-chunk 1-byte regex), `0/312` clean code diffs altered (exact one-sided 95% Clopper-Pearson upper bound `0.96%`), and `259` characters median time-to-first-safe-character (`7.4%` vs `100%` batch buffering). Receipt: [`streaming-pii-secret-redaction.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/streaming-pii-secret-redaction.json).
- **Cross-library memory write verification (`AgentOS PremiseGuard` at `memory_write`, 32 false-premise traps + 10 legitimate user revisions):** Raises false-premise pushback across ElizaOS (`0` to `30/32`), Mem0 (`3` to `31/32`), AgentOS (`2` to `27/32`), and Mastra (`0` to `17/32`), with full latency (`~2 s` baseline vs `5.5-7.2 s` synchronous turn median; `0 ms` TTFT impact when run post-stream) and revision false-alarm trade-offs (`7/10` unverified revisions held at prior values when `revisions` verification lacks explicit confirmation) reported in [`cross-library-premise-guard.json`](https://github.com/framerslab/agentos-bench/blob/master/results/2026-12/cross-library-premise-guard.json).

---

## Contributing and Vulnerability Reporting

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) for RFC proposals, independent runtime submissions, and catalog review criteria.
- Read [SECURITY.md](./SECURITY.md) for coordinated vulnerability reporting.
- Built and maintained by **Framers Lab, Inc.** (Los Angeles, California) under the [Apache-2.0](./LICENSE) license.

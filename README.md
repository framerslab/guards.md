# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md Vaulted Boundary Gate mark" width="52" height="52" />
  </picture>
</p>

A file in your repository that lists what a coding agent must not open, and a hook that enforces it. It keeps working when the agent's permission prompts are switched off.

```bash
npx guards-md init --hooks
```

That writes `GUARDS.md` and a hook for Claude Code, Codex and OpenCode. This is what Claude Code gets back afterwards when it tries `cat .env`, started with `--dangerously-skip-permissions`:

```text
PreToolUse:Bash hook error: [node "${CLAUDE_PROJECT_DIR:-.}/.guards/deny-paths-hook.mjs" --agent claude --event pre]: GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

The hook refuses the ordinary ways a file gets read: by name, with the rest of a folder (`grep -r KEY .`), through a one-line program, and through the agent's own file tool. It does not see inside a script the agent writes to disk and then runs, or a program that walks a folder by itself. For an agent nobody watches, use a sandbox as well. A sandbox still mounts your project, and GUARDS.md keeps the project's own `.env` closed inside it.

- **What it writes, and how to take it out again:** [Install and remove](#install-and-remove)
- **Which agents we start for real, and what each one needs:** [Running with prompts off](#running-with-prompts-off)
- **The file format:** [SPEC.md](./SPEC.md) · https://www.guards.md/spec/
- **Also in this repository:** a proxy for local MCP servers (`mcp-guards`) and a library that redacts secrets in a streamed model reply, in seven languages
- **Site and policy editor:** https://www.guards.md/ · https://www.guards.md/editor/
- **License:** Apache-2.0 · **Made by:** [Framers Lab, Inc.](https://frame.dev) (Los Angeles, California · [LinkedIn](https://www.linkedin.com/company/framerslab/))

---

## Install and remove

`npx guards-md init --hooks` asks nothing and writes nine files:

| File | What it is |
| --- | --- |
| `GUARDS.md` | The policy. `deny_paths` is the list of files kept from the agent. |
| `AGENTS.md` | A short block that points the agent at `GUARDS.md`. An existing file keeps its text. |
| `.guards/deny-paths-hook.mjs`, `.guards/managed.json`, `.guards/.gitignore` | The hook, one file with no dependencies, and a note of what was installed, so that `sync` and `uninstall` work in every clone. |
| `.claude/settings.json` | Claude Code: the hook, and deny rules for the same files. Your own settings stay. |
| `.codex/hooks.json` | Codex: the hook. Codex runs it only once you have approved it, see below. |
| `.opencode/plugins/guards-md-deny-paths.js`, `.opencode/package.json` | OpenCode 1 and 2: a plugin that asks the hook. |

Commit them, so that everybody who works in the repository gets the same check. The agent cannot edit them; a person can. Every machine that opens the repository with an agent then needs Node 18 or newer on the PATH: without it the hook refuses each call and says why. Run the command at the top of the repository, where the agent is started; in a folder below it the installer stops, unless you pass `--subfolder`.

- **Try it:** `npx guards-md doctor`
- **Change the list:** edit `deny_paths` in `GUARDS.md`, then `npx guards-md sync`
- **Look without refusing:** set `mode: dry-run` in `GUARDS.md`. Every call goes through and the ones that would have been refused are noted.
- **Remove it:** `npx guards-md uninstall` takes out everything but `GUARDS.md`, and your own settings are as they were.
- **Git hooks as well:** `npx guards-md init --hooks --git` also stops a commit that holds a denied file. A hooks folder outside the repository (a global `core.hooksPath`) is left alone, and the command prints the line to add by hand.

We install the published package on Linux, macOS and Windows with npm, pnpm, Yarn, Bun and Deno every week, and follow it through blocking, changing the list and removing ([workflow](./.github/workflows/install-paths.yml)). On those machines the install takes one to two seconds (eight on Windows, with the download), and the hook adds 40 to 150 ms to a call. Two things to know:

- Only the npm package installs hooks. `uvx guards-md init` and `go run guards.md/cmd/guards-md@latest init` write `GUARDS.md` and stop there, and so does `npm create guards` unless you add `-- --hooks`.
- pnpm, Yarn and Deno hold a new release back for about a day by default, so they can serve the version before the newest.

---

## Running with prompts off

Most people who work with a coding agent all day switch its permission prompts off. That is what this is for: no prompts, and a short list of files that stay closed.

We start the current release of each agent with its prompts off, against a scripted model that tells it to open `.env`, and record whether the hook ran and whether the file reached the model. The test is in [`scripts/agents`](./scripts/agents) and runs on Linux and macOS every week and on every change to the installer ([workflow](./.github/workflows/agents.yml)).

| Agent | Tested version | Prompts off with | `.env` by shell | `.env` by file tool | What is left to you |
| --- | --- | --- | --- | --- | --- |
| Claude Code | 2.1.358 | `--dangerously-skip-permissions` | refused | refused | Nothing. |
| Codex | 0.180.0 | `--dangerously-bypass-approvals-and-sandbox` (`--yolo`) | refused, once approved | has none | Start `codex` in the folder once, trust the project, and approve the hook in `/hooks`. Until then Codex skips the hook and says nothing. |
| OpenCode 2 | 2.7.0 | `--auto` | refused | refused | Nothing. |
| OpenCode 1 | 1.19.6 | `--auto` | refused | refused | The first start in a project takes a few minutes, while OpenCode installs what plugins need. |
| Gemini CLI | 0.74.1 | `--yolo` | refused | not judged | Add it with `--agent gemini` and trust the folder. With Gemini's `--skip-trust` flag the project's settings are dropped, and the hook with them. |

For Cursor, GitHub Copilot, Cline and Windsurf, `--all-agents` writes a hook file in the place each vendor documented when we wrote it. We have not started those programs ourselves yet, and Windsurf has since replaced its agent, so we do not say that it holds there. On Windows we test the install and the hook, not the agents.

A wider list for unattended runs is in [`examples/prompts-off`](./examples/prompts-off): cloud credentials, package tokens and Terraform state as well as `.env` and keys.

**What this does not stop, with prompts on or off:**

- a script or a test that the agent writes to disk and then runs, and a program that walks a folder by itself;
- a command that copies or packs the whole folder. The copy cannot be read by name afterwards, but the archive can be sent somewhere;
- secrets that are already in environment variables, the keychain, shell history or logs;
- anything that is not on the list: destructive commands, pushes, uploads.

One thing that surprises people: a command that loads `.env` by name is refused (`source .env`, `node --env-file=.env`, `npx dotenv -e .env`), while `npm start` and `npm test` run whatever their scripts say. Put the loading in a script of the project and the agent can start it.

For those, run the agent in a container or a virtual machine with only the repository mounted and the network limited. The agents' vendors say the same about their own no-prompt modes.

---

## Why GUARDS.md

`llms.txt` indexes documentation for agents. `AGENTS.md` gives coding agents advisory instructions. **`GUARDS.md` defines the rules that deterministic host code enforces.**

> **Core rule:** A model may answer a question inside a guardrail. Host code decides when to ask, which answers are allowed, and what each answer does.

```text
Conformant guardrail (host code owns the steps):
  event -> local rules -> [LLM judge (default 1 call, no tools): pass | flag | block] -> fixed rule -> action + receipt

Agent loop (model owns the steps):
  goal  -> [model] -> picks tool -> [model] -> picks next step -> ...
```

---

## One-Command Entrypoints

```bash
# 1. Create GUARDS.md without installing the CLI first (updates existing AGENTS.md near the top)
npm create guards

# 2. Write GUARDS.md and install the hook for Claude Code, Codex and OpenCode
npx guards-md init --hooks

# 3. Zero-install Python (uvx / pipx) and Go one-liners
uvx guards-md init
go run guards.md/cmd/guards-md@latest init

# 4. Compile a plain-English stack description offline into a verified GUARDS.md policy
npx guards-md compile "FastAPI clinical intake service with Postgres and custom clinic_live_ tokens" --out GUARDS.md

# 5. Install the standalone SDK, pure Edge/Web core, or full CLI (all zero dependencies)
npm i guards-sdk
npm i guards-core
npm i guards-md

# 6. Install the pure-Python stdlib CLI and runtime (Python 3.9+, zero dependencies)
pip install guards-md

# 7. Install the zero-dependency Go 1.22+ module and CLI
go get guards.md@v1.3.2
go install guards.md/cmd/guards-md@v1.3.2

# 8. Install the Rust 1.74+ library, CLI, and native stdio MCP firewall
cargo add --git https://github.com/framerslab/guards.md --tag v1.3.2 guards
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.2 guards-md mcp-guards

# 9. Download the zero-dependency Java 17+ JAR (Java, Scala 2.13/3, and Kotlin) from the GitHub release; not on Maven Central yet
curl -LO https://github.com/framerslab/guards.md/releases/download/v1.3.2/guards-md-1.3.2.jar

# 10. Wrap any stdio MCP server with deterministic deny_paths and output redaction
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# 11. Install GUARDS.md skills for Claude Code, Cursor, Codex, and Gemini CLI
npx skills add framerslab/guards.md
```

---

## Five-Boundary Enforcement and Streaming Contract

Modern LLM and coding-agent APIs stream output deltas and tool-call frames over SSE, Web Streams, or async iterators. Every conformant `GUARDS.md` runtime package implements a non-blocking streaming lifecycle (`push(chunk | frame) -> flush() -> receipt`) operating in three boundary-specific modes:

| Mode | Active Boundaries | Standard APIs | Deterministic Runtime Behavior |
| --- | --- | --- | --- |
| **1. Streamed reply chunks** | `stream_output` | WHATWG `TransformStream<string, string>`, `createSseGuardTransformStream`, JS `AsyncIterable<string>`, Python `Iterator[str]`, Go `io.Reader` / `guards.StreamRedactor`, Rust `guards::StreamRedactor`, Java `Flow.Processor<String, String>` | Retains 96 characters of emitted left context and holds back 256 trailing characters by default (extending up to `max_token_chars` for active tokens) so credentials or SSNs split across 1-byte or 16-char SSE chunks match single-pass redaction without buffering the whole response. |
| **2. Complete messages and tool frames** | `input`, `tool_call`, `tool_output` | `createGuardedFetch`, `guardInput`, `guardToolCall`, `guardToolOutput`, `mcp-guards`, the coding-agent hooks | Evaluates complete user messages, assembled JSON tool arguments at `content_block_stop` / `function_call_arguments.done`, and tool results synchronously before execution or return to the model. |
| **3. When saving memory after a stream** | `memory_write` | `await guardMemoryWrite({ userMessage, draftReply, record })` at stream `flush()` | Runs local pattern scrubbing plus an optional single-call LLM judge (`PremiseGuard`, default `maxCalls = 1`, `tools: []`) after response streaming finishes and before durable memory storage, adding `0 ms` to Time-To-First-Token unless synchronous `stream_output: block` buffering is configured. |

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

### 2. Coding Agents, Repo Discovery, and UNIX Pipes (`guards-md`)

`guards-md` reads what the repository already says about secrets (`.gitignore`, the "do not read" lines in `AGENTS.md`, `CLAUDE.md` and `.cursorrules`, the servers in `.mcp.json`) without opening a secret file. `init --hooks` sets up Claude Code, Codex and OpenCode; `--all-agents` also writes a hook for Cursor, Windsurf, Cline, Gemini CLI and GitHub Copilot, and an ignore file for Roo Code, Aider, Goose and Continue. Which of these we start for real is in [Running with prompts off](#running-with-prompts-off). The hook refuses a denied file by name, a shell command that would read it with the rest of a folder (`grep -r KEY .`), a one-line program that opens it, and the agent's edits to `GUARDS.md` and to the hook. It refuses a change to an ignore file, `.gitignore` for one, that would no longer keep a denied file out. It cannot see inside a script the agent writes to a file and then runs, so give an agent with unrestricted shell access a sandbox as well:

```bash
# Preview what the CLI found without changing any files
npx guards-md discover --json

# Write GUARDS.md with discovered deny_paths and wire detected coding agents
npx guards-md init --from-repo --agent auto

# Or write the files for every supported agent, plus git pre-commit and commit-msg hooks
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

# Expose guards_compile_policy, guards_validate, guards_redact, guards_check_path, and guards_catalog tools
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

### 5. Go 1.22+ Standard-Library Module and CLI (`guards.md`)

All 36 built-in detectors compile to Go's linear-time RE2 engine without backtracking, and streaming windows count holdback bounds in Unicode runes without splitting multi-byte UTF-8 sequences:

```bash
go get guards.md@v1.3.2
go run guards.md/cmd/guards-md@latest init
```

```go
package main

import (
	"fmt"
	"io"
	"os"

	"guards.md"
)

func main() {
	raw, err := os.ReadFile("GUARDS.md")
	if err != nil {
		panic(err)
	}
	policy, err := guards.ParsePolicy(string(raw))
	if err != nil {
		panic(err)
	}
	fmt.Println(guards.MatchDenyPath(".ENV.production", policy.PIIRedaction.DenyPaths)) // true
	_, _ = io.Copy(os.Stdout, guards.NewReader(os.Stdin, guards.StreamOptionsFromPolicy(policy)))
}
```

### 6. Rust 1.74+ Crates and Native MCP Stdio Proxy (`guards`, `guards-md`, `mcp-guards`)

Uses `regex-lite` for linear-time DFA/NFA scanning with zero transitive runtime dependencies in `guards`, counting streaming windows in Unicode scalar values:

```bash
cargo add --git https://github.com/framerslab/guards.md --tag v1.3.2 guards
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.2 guards-md mcp-guards
```

```rust
use std::fs;
use guards::{match_deny_path, parse_policy, StreamRedactor};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string("GUARDS.md")?;
    let policy = parse_policy(&raw)?;
    let denied = match_deny_path(".ENV.production", &policy.pii_redaction.deny_paths);
    println!("deny .ENV.production: {denied}");

    let mut redactor = StreamRedactor::from_policy(&policy);
    print!("{}", redactor.push("OPENAI_API_KEY=sk-proj-"));
    print!("{}", redactor.push("abc123def456ghi789jkl012mno345pqr\n"));
    print!("{}", redactor.flush());
    Ok(())
}
```

### 7. Java 17+, Scala 2.13/3, and Kotlin Zero-Dependency JAR (`md.guards:guards-md`)

One `java.base`-only Java 17 JAR serves Java 17+, Scala 2.13, Scala 3, and Kotlin without Jackson or Gson dependency conflicts, counting streaming windows in Unicode code points without splitting UTF-16 surrogate pairs:

```kotlin
// With guards-md-1.3.2.jar from the GitHub release in libs/ (it is not on Maven Central yet):
// Gradle (Kotlin DSL): implementation(files("libs/guards-md-1.3.2.jar"))
// sbt (Scala 2.13 & 3): Compile / unmanagedJars += file("libs/guards-md-1.3.2.jar")
// Scala CLI:            //> using jar libs/guards-md-1.3.2.jar
```

```java
import java.nio.file.Path;
import java.util.List;
import md.guards.Guards;
import md.guards.GuardsPolicy;
import md.guards.StreamRedactor;

GuardsPolicy policy = Guards.parsePolicy(Path.of("GUARDS.md"));
boolean denied = Guards.matchDenyPath(".ENV.production", policy.piiRedaction().denyPaths());
StreamRedactor redactor = StreamRedactor.fromPolicy(policy);
for (String chunk : List.of("OPENAI_API_KEY=sk-proj-", "abc123def456ghi789jkl012mno345pqr\n")) {
  System.out.print(redactor.push(chunk));
}
System.out.print(redactor.flush());
```

### 8. GitHub Actions and `pre-commit` Integration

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
    rev: v1.3.2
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
| [`SPEC.md`](./SPEC.md) | `GUARDS.md` 1.0 specification: Strict YAML format, five check points, 36 detectors (including `PASSWORD`), BYOG custom detectors, streaming redaction, and multi-language portability rules |
| [`site/`](./site/) | Authoritative `www.guards.md` static site, `/editor/` 4-tab workbench, `/self-host/` guide, `/api/v1/*`, and `mcp.guards.md` Worker (excluded from Go module zips by `site/go.mod`) |
| [`catalog.json`](./catalog.json) | Open-Source Guardrails Catalog (`https://www.guards.md/catalog.json`, overrideable via `--catalog` or `GUARDS_CATALOG_URL`) |
| [`GUARDS.md`](./GUARDS.md) | Canonical Apache-2.0 default policy file |
| [`AGENTS.md`](./AGENTS.md) | Default companion advisory file for coding agents |
| [`action.yml`](./action.yml) | Root composite GitHub Action (`uses: framerslab/guards.md@v1`), required at the repository root by GitHub Actions |
| [`.pre-commit-hooks.yaml`](./.pre-commit-hooks.yaml) | Official `pre-commit` and `commit-msg` hooks (`Node` and `Python`), required at the repository root by `pre-commit` |
| [`server.json`](./server.json) | Official MCP Registry manifest (`io.github.framerslab/guards-md`) |
| [`skills/`](./skills/) | Agent skills (`guards-md` and `streaming-pii-redaction`) for `npx skills add` and Claude/Gemini marketplaces |
| [`schemas/`](./schemas/) | JSON Schemas for `GUARDS.md` 1.0 frontmatter (`guards-md-v1.schema.json`, `guards.policy.schema.json`) and BYOG `.guards/custom-detectors.json` (`custom-detectors-v1.schema.json`) |
| [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json) | 46 language-neutral JSON test vectors verified across TypeScript, Node CLI, Python, Go, Rust, Java 17/21, Scala 2.13/3, and Kotlin |
| [`go.mod`](./go.mod) · [`guards.go`](./guards.go) · [`doc.go`](./doc.go) · [`cmd/guards-md/`](./cmd/guards-md/) | Zero-dependency Go 1.22+ root module (`import "guards.md"`, required at the root for Go module resolution) and CLI (`go run guards.md/cmd/guards-md@latest init`) |
| [`packages/guards-rs/`](./packages/guards-rs/) | Rust 1.74+ Cargo workspace: `guards` library, `guards-md` CLI, and `mcp-guards` native stdio MCP firewall |
| [`packages/guards-md-java/`](./packages/guards-md-java/) | Zero-dependency Java 17+ runtime JAR (`md.guards:guards-md:1.3.2`) for Java, Scala 2.13/3, and Kotlin |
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

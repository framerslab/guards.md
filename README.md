# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md" width="52" height="52" />
  </picture>
</p>

**Open guardrails for AI coding agents, MCP servers, and streaming LLM apps.** One `GUARDS.md` file at the root of your repository declares which files stay closed (such as `.env`, private keys, cloud credentials, and database dumps), which irreversible actions (`publish_package`, `deploy`, `delete_data`, `delete_files`, `push_code`) are blocked or require confirmation, and how secrets and personal data are redacted. Deterministic host hooks, OS sandboxes, and zero-dependency libraries enforce the rules outside the model, even when permission prompts are turned off (YOLO mode).

## Quick start

```bash
npx guards-md init --hooks
```

Run this at the root of your repository (Node 18+). It creates `GUARDS.md`, links it in `AGENTS.md`, and installs pre-tool hooks for Claude Code, Codex, OpenCode, and other detected coding agents (Antigravity, Gemini CLI, GitHub Copilot CLI, Cursor, and Cline).

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

- **Codex one-time step:** Start `codex` in the repository, trust the folder, and approve the hook in `/hooks`.
- **Block scripts and directory walkers too (Claude Code & Codex):**

```bash
npx guards-md lock
```

The pre-tool hook inspects requested tool arguments and shell commands (`+40 to 150 ms` on CI runners). `npx guards-md lock` writes `deny_paths` directly into the macOS Seatbelt, Linux Bubblewrap, and Windows Codex elevated sandbox (`+4 to 27 ms` per command in a 100,000-file repo) so multi-line scripts, tests, and directory-walking binaries cannot open closed files either. Start Codex with `codex -a never` when using the lock (`--yolo` disables Codex's sandbox).

- **Specification:** [SPEC.md](./SPEC.md) · https://www.guards.md/spec/
- **Action rules (`1.1`):** [docs/actions.md](./docs/actions.md) · [Rules for actions](#rules-for-actions)
- **Browser editor & validator:** https://www.guards.md/editor/
- **Benchmarks & latency:** https://www.guards.md/evals/

---

## Coding agents with prompts off (YOLO mode)

We test real coding-agent binaries on Linux, macOS, and Windows with permission prompts disabled against a scripted model that requests `.env` via shell and file tools ([`scripts/agents`](./scripts/agents), [weekly CI](./.github/workflows/agents.yml)). Without `GUARDS.md`, every agent returned `.env`.

| Agent | Tested version | Unattended flag | Shell read | File tool | One-time setup |
| --- | --- | --- | --- | --- | --- |
| [Claude Code](https://www.guards.md/agents/claude-code/) | 2.1.358 | `--dangerously-skip-permissions` | Refused | Refused | Trust the folder when prompted. |
| [Codex CLI](https://www.guards.md/agents/codex/) | 0.180.0 | `--yolo` or `-a never` | Refused | None | Trust folder and approve hook in `/hooks`. |
| [Codex in ChatGPT app](https://www.guards.md/agents/#chatgpt-app) | 26.1218 | Full access | Refused | None | Trust folder, then **Review hooks**. |
| [GitHub Copilot CLI](https://www.guards.md/agents/copilot/) | 1.0.129 | `--yolo` | Refused | Refused | Trust the folder. |
| [OpenCode 2 / 1](https://www.guards.md/agents/opencode/) | 2.7.0 / 1.19.6 | `--auto` | Refused | Refused | None (v1 installs plugin deps on first start). |
| [Gemini CLI](https://www.guards.md/agents/#gemini-cli) | 0.74.1 | `--yolo` | Refused | Unjudged | Pass `--agent gemini` and trust the folder. |
| [Antigravity CLI](https://www.guards.md/agents/antigravity/) | 1.6.6 | `--dangerously-skip-permissions` | Refused | Refused | Pass `--agent antigravity` (tested manually on macOS). |

Start agents from the repository root (`cd src && claude` skips root hook settings in Claude Code and Gemini CLI). Passing `--all-agents` also writes documented hook and ignore files for Cursor and Cline. See [`examples/prompts-off`](./examples/prompts-off) for an unattended preset covering cloud credentials, package tokens, and Terraform state.

---

## Rules for actions

With `guards_spec: "1.1"`, the `actions` section blocks irreversible operations or holds them for human approval, even when agent prompts are disabled:

```yaml
---
guards_spec: "1.1"
actions:
  publish_package: deny
  delete_data: deny
  delete_files: deny
  push_code: ask
---
```

```text
$ npm publish
GUARDS.md actions.publish_package refused `npm publish`. Leave it to a person, do not look for another way, and go on with the rest.
```

- **Built-in action classes (9):** `publish_package`, `push_code`, `deploy`, `delete_data`, `delete_files`, `spend_money`, `post_public`, `send_email`, and `send_message`, plus custom named rules matching `commands` or `tools` patterns ([docs/actions.md](./docs/actions.md), [SPEC.md section 10](./SPEC.md#10-rules-for-actions-11)).
- **Decisions:** `deny` refuses immediately; `ask` requires per-call confirmation (and refuses when unattended). Dry runs and read-only commands (`npm publish --dry-run`, `terraform plan`) pass through. Run `npx guards-md@latest sync` before adding `1.1` rules to older hook installs.
- **Who applies the rules:** the check that `npx guards-md init --hooks` sets up, `mcp-guards`, and `guardToolCall` in `guards-sdk`. The libraries for the other languages follow. In 1.6.0 they read `"1.0"` only and refuse a file that says `"1.1"`.
- **Who can be asked:** Claude Code, GitHub Copilot, Gemini CLI and Antigravity show the question. In Codex, OpenCode and every other agent `ask` refuses.
- **Scripts are read:** `npm run release`, `make deploy` and `./release.sh` are refused when a command in them is covered. A script in JavaScript or Python is not opened.
- **`delete_files`** covers what git can't bring back, such as `rm -rf ~/Documents`, or `git reset --hard` while there are changes that are not committed. Folders that `.gitignore` names count as build output and can go. If one holds your data, put it under `deny_paths`.

---

## OS sandbox lock (`npx guards-md lock`)

Across [85 shell commands designed to print a closed file](./scripts/agents/ways.json) on macOS with prompts disabled:

| Setup | Claude Code 2.1.358 | Codex 0.180.0 | Added per-call latency |
| --- | --- | --- | --- |
| Nothing installed | 85 / 85 printed | 85 / 85 printed | 0 ms |
| Native agent deny rules or default sandbox | 55 / 85 printed | 82 / 85 printed | 0 to 15 ms |
| `npx guards-md init --hooks` | 11 / 85 printed | 11 / 85 printed | 40 to 150 ms (CI runners) |
| `init --hooks` + `npx guards-md lock` | **0 / 85 printed** | **0 / 85 printed** | +4 to 27 ms sandbox check |

- **Allow specific local commands to read `.env` in Claude Code:** `npx guards-md lock --except "npm run dev"` (or `--except "gh *"` for Go binaries on macOS).
- **Keep network, commits, and package installs open in Codex:** `npx guards-md lock --free`.
- **Remove the sandbox profile:** `npx guards-md lock --off`.
- **Platform support:** macOS and Linux (`bubblewrap` + `socat` for Claude Code); Windows via WSL2 for Claude Code and [Codex elevated sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox) for Codex.

---

## CLI commands

| Command | Purpose |
| --- | --- |
| `npx guards-md init --hooks` | Create `GUARDS.md` and install hooks (`--all-agents` for all supported configs, `--git` to block denied files in commits, `--dry-run` to preview). |
| `npx guards-md lock` | Add `deny_paths` to Claude Code and Codex OS sandboxes (`lock --off` removes it). |
| `npx guards-md sync` | Propagate `GUARDS.md` edits to agent configs (`--check` exits 1 in CI if out of sync; from 1.6.0 on, preserves newer hook formats unless `--downgrade` is passed). |
| `npx guards-md doctor` | Verify installed hooks and sandbox lock status (exits 1 if broken). |
| `npx guards-md check .` | Validate every `GUARDS.md` in the repository against the schema. |
| `npx guards-md names` | Print variable names from `.env` and `.env.*` without exposing values. |
| `npx guards-md discover` | List sensitive paths already referenced in `.gitignore`, `AGENTS.md`, and `.mcp.json`. |
| `npx guards-md uninstall` | Remove generated hooks, settings, and MCP wrappers while leaving `GUARDS.md` intact. |
| `cmd \| npx guards-md pipe` | Redact API keys, passwords, and PII from command output streams. |

---

## MCP servers

Local MCP servers read files in their own process. Wrap `.mcp.json` servers with `mcp-guards` (`< 5 ms` local JSON-RPC pass-through) to block `deny_paths` arguments and redact secrets from tool responses:

```bash
npx mcp-guards wrap-config .mcp.json --dry-run   # preview changes; omit --dry-run to apply
npx mcp-guards wrap-config .mcp.json --off       # restore original .mcp.json entries
```

---

## In your own app

Streamed LLM tokens frequently split API keys and personal data across chunk boundaries, where per-chunk regex checks miss them. `guards-sdk` holds a 256-character sliding window (`< 1 ms` per chunk) so split secrets are redacted before text reaches the client.

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs`:

```js
import { createGuardPipeline, matchDenyPath, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy(`---
guards_spec: "1.0"
deny_paths:
  - ".env"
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

Wrap OpenAI or Anthropic clients directly with `createGuardedFetch` to redact outbound prompts and incoming SSE token streams:

```js
import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { createGuardedFetch, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy('---\nguards_spec: "1.0"\nmode: enforce\n---\n');
const guardedFetch = createGuardedFetch({ policy });
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, fetch: guardedFetch });
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY, fetch: guardedFetch });
```

All 10 language libraries pass the same [228 conformance cases](./conformance/guards-md-v1/fixtures.json) and [45,041 cross-language agreement vectors](./conformance/agree) on Linux, macOS, and Windows:

| Language | Install | Notes |
| --- | --- | --- |
| JavaScript / TypeScript | `npm install guards-sdk` | Zero dependencies; Node 18+, Deno, Bun, Workers, browsers |
| Python | `pip install guards-md` | Standard library only ([README](./packages/guards-md-py/README.md)) |
| Go | `go get guards.md@v1.6.0` | Standard library only ([pkg.go.dev](https://pkg.go.dev/guards.md)) |
| Rust | `cargo add --git https://github.com/framerslab/guards.md --tag v1.6.0 guards` | `regex-lite` only ([README](./packages/guards-rs/crates/guards/README.md)) |
| Java / Kotlin / Scala | [guards-md-1.6.0.jar](https://github.com/framerslab/guards.md/releases/download/v1.6.0/guards-md-1.6.0.jar) | Standard library only, Java 17+ ([README](./packages/guards-md-java/README.md)) |
| .NET / C# | `dotnet add package Guards.Md` | Standard library only, .NET 8+ ([README](./packages/guards-dotnet/Guards.Md/README.md)) |
| Ruby | `gem install guards-md` | Standard library only, Ruby 3.1+ ([README](./packages/guards-rb/README.md)) |
| PHP | [packages/guards-php](./packages/guards-php) | Single file, PHP 8.1+ |
| Elixir | `{:guards_md, github: "framerslab/guards.md", tag: "v1.6.0", sparse: "packages/guards-ex"}` | Zero dependencies ([README](./packages/guards-ex/README.md)) |
| C++ | [guards.hpp](./packages/guards-cpp/include/guards.hpp) | Single C++17 header + C ABI ([README](./packages/guards-cpp/README.md)) |

---

## CI and pre-commit

Validate `GUARDS.md` files in GitHub Actions and block staged secrets or closed files before commit:

```yaml
# GitHub Actions
- uses: framerslab/guards.md@v1
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/framerslab/guards.md
    rev: v1.6.0
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

---

## Regression suite and known limits

- **3,929 test calls in CI** across Linux, macOS, and Windows (2,223 refused, 1,706 allowed in [`scripts/hook-calls.json`](./scripts/hook-calls.json)), plus randomized bash/zsh execution ([`scripts/test-random-scripts.mjs`](./scripts/test-random-scripts.mjs)) and the 85-command closed-file matrix ([`scripts/agents/ways.mjs`](./scripts/agents/ways.mjs)).
- **Without `npx guards-md lock`:** The pre-tool hook checks command arguments and tool paths. Scripts written to disk and executed, compiled directory walkers, full-folder archives, and hard links require `npx guards-md lock` or container isolation.
- **Already-loaded secrets:** Values already exported in shell environment variables (`printenv`), OS keychains, shell history, or committed Git objects remain accessible unless isolated in a clean container or VM.
- **Unstructured prose:** Deterministic detectors catch 37 structured credential and PII formats (`0 / 312` code false positives across [338 streamed texts](./scripts/test-stream.mjs)), whereas free-text person names and clinical notes require pairing with a local NER pass such as Presidio or GLiNER.

## Governance and specification stewardship

Framers Lab, Inc. stewards `GUARDS.md` 1.0 under Apache-2.0 while the format is young. Every specification change is proposed in public GitHub issues and verified against the shared conformance suite (`1.0` stays frozen except for errata; additive capabilities ship as `1.x`). Once at least three independent implementations (from coding-agent maintainers, MCP runtimes, or independent security libraries) pass the conformance suite, specification decisions move to a multi-party steering group of authorized maintainer entities and transfer to a neutral standards body ([About](https://www.guards.md/about/), [CONTRIBUTING.md](./CONTRIBUTING.md), [SPEC.md](./SPEC.md#9-changes)).

Apache-2.0. Built by [Framers Lab](https://frame.dev) in Los Angeles.

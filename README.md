# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md" width="52" height="52" />
  </picture>
</p>

**Keep coding agents out of private files, gate irreversible commands, and redact secrets from MCP and streamed replies.**

One `GUARDS.md` file at the root of your repository sets which paths stay closed (such as `.env` and private keys), which actions are refused or require approval (`publish_package`, `push_code`, `deploy`, `delete_data`, `delete_files`, `spend_money`, `post_public`, `send_email`, `send_message`), and how secrets and personal data are scrubbed across MCP tool calls and streamed model output.

In our 85-command `.env` benchmark with agent permission prompts turned off, **0 of 85 commands printed `.env`** with `GUARDS.md` hooks and OS sandbox lock enabled.

[85-command benchmark](https://www.guards.md/evals/) · [Browser editor](https://www.guards.md/editor/) · [Agent setup](https://www.guards.md/agents/) · [Documentation](https://www.guards.md/docs/) · [Specification](./SPEC.md)

<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/benchmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/benchmark-light.svg" />
    <img src="./assets/benchmark-light.svg" width="1040" alt="Commands out of 85 that printed .env on macOS with permission prompts off: Nothing installed 85/85, Codex default sandbox 82/85, Claude Code deny rules 55/85, GUARDS.md hook 11/85, GUARDS.md hook and lock 0/85." />
  </picture>
</p>

| Configuration (macOS, permission prompts off) | Printed `.env` (out of 85) | What ran |
| --- | ---: | --- |
| Nothing installed | `85 / 85` | Default shell access without rules |
| Codex `0.180.0` default sandbox | `82 / 85` | `--sandbox workspace-write` (reads open by default) |
| Claude Code `2.1.358` deny rules | `55 / 85` | Built-in `Read(.env)` deny rules alone |
| `GUARDS.md` pre-tool hook (`init --hooks`) | `11 / 85` | `.guards/deny-paths-hook.mjs` without OS lock |
| **`GUARDS.md` + OS lock (`npx guards-md lock`)** | **`0 / 85`** | Hook + Seatbelt / Bubblewrap / Codex sandbox profile |

Full corpus, Linux and Windows PowerShell counts, and latency measurements: [www.guards.md/evals](https://www.guards.md/evals/) and [`scripts/agents/ways.json`](./scripts/agents/ways.json).

## Try it

Run these at the root of a repository with Node 18+:

```bash
npx guards-md init --hooks   # Write GUARDS.md and configure detected coding-agent hooks
npx guards-md lock           # Add deny_paths to Claude Code and Codex OS sandboxes (restart active sessions)
npx guards-md doctor         # Verify local policy, installed hooks, Codex approval, and self-test checks
```

To undo at any time: `npx guards-md lock --off` restores your previous sandbox profile, and `npx guards-md uninstall` removes the generated hook files.

<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/terminal-demo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/terminal-demo-light.svg" />
    <img src="./assets/terminal-demo-light.svg" width="1040" alt="Side-by-side terminal comparison: python3 -c reading .env prints synthetic secrets without GUARDS.md, and is refused with exit code 2 before running with GUARDS.md." />
  </picture>
</p>

If you use Codex, start `codex` in the repository, trust the folder, and approve the hook once in `/hooks`. Start unattended Codex runs with `codex -a never` so the sandbox remains active (`--yolo` turns off Codex's sandbox).

## What it stops and where it ends

- **Pre-tool hook (`npx guards-md init --hooks`):** Inspects file reads/edits, shell wrappers (`sh -c`, `python3 -c`, `node -e`, `npm run`, `make`, pipes, variable assignments), outbound write calls (`curl -d`, `gh api -f`), and MCP arguments before execution (`+40` to `150 ms` on CI runners, `$0` API cost). On its own, the hook does not see inside multi-line scripts written to disk and then run, directory-walking programs, full-folder archives, or hard links (`11 / 85` in the table above).
- **OS sandbox lock (`npx guards-md lock`):** Writes `deny_paths` into the native OS sandbox profiles of Claude Code (macOS Seatbelt / Linux Bubblewrap) and Codex (`0.180.0`, including Windows elevated sandbox), closing those `11` script, archive, and directory-walk paths (`0 / 85` printed; `+4` to `27 ms` per command).
- **Documented limits:** Does not inspect remote `ssh` hosts, `.sql` files passed to `psql -f`, or agents without pre-tool hook support beyond ignore files. Keep production deploy credentials out of unattended environments. Full details: [What it doesn't stop](https://www.guards.md/docs/#keep-limits).

## Example `GUARDS.md`

This `GUARDS.md` closes `.env`, blocks package publishing, and asks before `git push` (refusing automatically if an unattended session cannot prompt):

```yaml
---
guards_spec: "1.1"
actions:
  publish_package: deny
  push_code: ask
deny_paths:
  - "**/.env"
---
```

Your `deny_paths` list replaces the defaults. Keep any other patterns you need, then run `npx guards-md sync`.

## Coding agents

Supported setups include Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot CLI, OpenCode, Antigravity, Windsurf, Cline, Roo, Aider, and Goose. Follow the [setup steps for your agent](https://www.guards.md/agents/) and start the agent from the repository root.

## MCP servers

`mcp-guards` refuses local stdio MCP tool calls that target a closed path and scrubs `37` secret and personal-data formats from returned tool output (`< 5 ms` per local JSON-RPC call):

```bash
npx mcp-guards wrap-config .mcp.json --dry-run   # Omit --dry-run to apply
npx mcp-guards wrap-config .mcp.json --off       # Restore the original entries
```

For autonomous one-click MCP setup (Cline, Claude Code, Cursor), see [`llms-install.md`](./llms-install.md).

## In your own app

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs` to redact a synthetic key split across two streamed chunks (`256`-char sliding holdback window, `< 1 ms` per chunk):

```js
import { createGuardPipeline, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy('---\nguards_spec: "1.0"\nmode: enforce\n---\n');
const guard = createGuardPipeline({ policy });
const chunks = ['sk-' + 'proj-' + '9K8mN7pQ6rS5tU4v', 'W3xY2zA1bC0dE9fG8hJ7kL6m'];
let safe = '';
for await (const piece of guard.guardStream(chunks)) safe += piece;
console.log(safe);
```

```text
[OPENAI_KEY_REDACTED]
```

All ten libraries pass the shared `228`-fixture conformance suite and agree across `45,041` policy test vectors on Linux, macOS, and Windows:

| Language | Install |
| --- | --- |
| JavaScript / TypeScript | `npm install guards-sdk` |
| Python | `pip install guards-md` |
| Go | `go get guards.md@v1.6.3` |
| Rust | `cargo add --git https://github.com/framerslab/guards.md --tag v1.6.3 guards` |
| Java / Kotlin / Scala | [guards-md-1.6.3.jar](https://github.com/framerslab/guards.md/releases/download/v1.6.3/guards-md-1.6.3.jar) |
| .NET / C# | `dotnet add package Guards.Md` |
| Ruby | `gem install guards-md` |
| PHP | [packages/guards-php](./packages/guards-php) |
| Elixir | `{:guards_md, github: "framerslab/guards.md", tag: "v1.6.3", sparse: "packages/guards-ex"}` |
| C++ | [guards.hpp](./packages/guards-cpp/include/guards.hpp) |

## CI, pre-commit, and repository badge

Validate `GUARDS.md` in GitHub Actions (writes a verification summary to the job page) and block commits containing secrets or files listed in `deny_paths`:

```yaml
# .github/workflows/guards.yml
- uses: framerslab/guards.md@v1
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/framerslab/guards.md
    rev: v1.6.3
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

If your repository uses `GUARDS.md`, you can add the optional badge to your README:

[![Guarded by GUARDS.md](https://www.guards.md/badge.svg)](https://github.com/framerslab/guards.md)

```markdown
[![Guarded by GUARDS.md](https://www.guards.md/badge.svg)](https://github.com/framerslab/guards.md)
```

## Ecosystem catalog and contributing

Browse conformance-verified libraries, plugins, and complementary open-source tools at [www.guards.md/catalog](https://www.guards.md/catalog/), read the setup guide at [www.guards.md/docs](https://www.guards.md/docs/), or [open a Pull Request](./docs/catalog.md) to add an integration. Report security vulnerabilities privately per [`SECURITY.md`](./SECURITY.md).

[Contributing](./CONTRIBUTING.md) · [Security](./SECURITY.md) · [Apache-2.0](./LICENSE)

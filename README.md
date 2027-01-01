# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md" width="52" height="52" />
  </picture>
</p>

**GUARDS.md is an open format for AI agent guardrails.** One file in your repository says what an agent may not do (publish, push, deploy, delete, spend, send), which files stay closed, and what happens to keys and personal data in prompts, answers and MCP replies.

A program checks each call before it runs, so the rules hold even when the model never read the file. It works in coding agents, with MCP servers and in your own app.

## Quick start

Run this at the root of your repository with Node 18+. It creates `GUARDS.md` and installs the hook.

```bash
npx guards-md init --hooks
```

### Rules for actions

This `GUARDS.md` blocks package publishing and asks you before each push. If the hook can't ask, it blocks the push.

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

An agent trying to read `.env` gets this reply.

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

If you use Codex, start `codex` in the repository and trust the folder. Approve the hook once in `/hooks`.

In Claude Code and Codex, this command adds `deny_paths` to the sandbox so scripts can't open those files either.

```bash
npx guards-md lock
```

Start Codex with `codex -a never` because `--yolo` turns off the sandbox.

## Coding agents

Follow the [setup steps for your agent](https://www.guards.md/agents/) and start it from the repository root.

## MCP servers

`mcp-guards` blocks calls that name a closed file and removes secrets from local MCP server replies.

```bash
npx mcp-guards wrap-config .mcp.json --dry-run   # Omit --dry-run to apply
npx mcp-guards wrap-config .mcp.json --off       # Restore the original entries
```

## In your own app

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs` to redact a fake key split across two chunks.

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

All ten libraries can check file paths and redact secrets.

| Language | Install |
| --- | --- |
| JavaScript / TypeScript | `npm install guards-sdk` |
| Python | `pip install guards-md` |
| Go | `go get guards.md@v1.6.2` |
| Rust | `cargo add --git https://github.com/framerslab/guards.md --tag v1.6.2 guards` |
| Java / Kotlin / Scala | [guards-md-1.6.2.jar](https://github.com/framerslab/guards.md/releases/download/v1.6.2/guards-md-1.6.2.jar) |
| .NET / C# | `dotnet add package Guards.Md` |
| Ruby | `gem install guards-md` |
| PHP | [packages/guards-php](./packages/guards-php) |
| Elixir | `{:guards_md, github: "framerslab/guards.md", tag: "v1.6.2", sparse: "packages/guards-ex"}` |
| C++ | [guards.hpp](./packages/guards-cpp/include/guards.hpp) |

## CI and pre-commit

GitHub Actions checks `GUARDS.md`, and the Git hooks block commits that include secrets or files listed in `deny_paths`.

```yaml
# GitHub Actions
- uses: framerslab/guards.md@v1
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/framerslab/guards.md
    rev: v1.6.2
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

[Setup step by step](https://www.guards.md/docs/) · [What it doesn't stop](https://www.guards.md/docs/#keep-limits) · [Spec](./SPEC.md) · [Actions](./docs/actions.md) · [Editor](https://www.guards.md/editor/) · [Tests and numbers](https://www.guards.md/evals/)

[Contributing](./CONTRIBUTING.md)  
[Apache-2.0](./LICENSE)

## Ecosystem catalog and contributing integrations

Browse conformance-verified libraries, optional plugins, and complementary open-source tools at [www.guards.md/catalog](https://www.guards.md/catalog/), follow the step-by-step setup guide at [www.guards.md/docs](https://www.guards.md/docs/), or [open a Pull Request](./docs/catalog.md) to add a language port, coding-agent integration, or complementary security tool.

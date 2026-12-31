# create-guards

Writes a [GUARDS.md](https://www.guards.md/) into your repository, a simple, open format for AI agent guardrails covering closed files (`deny_paths`), external side-effect gates (`actions:` `ask` or `deny`), and secret redaction. With `--hooks` it also sets up Claude Code, Codex and OpenCode (or all 22 supported coding agents with `--all-agents`) to keep to it.

```bash
npm create guards -- --hooks
```

npm keeps everything before the two dashes for itself, so they are needed. With the other package managers:

```bash
pnpm create guards --hooks
bun create guards --hooks
```

This is the same as `npx guards-md init --hooks`. Everything about the tool is in [`guards-md`](https://www.npmjs.com/package/guards-md) and at https://www.guards.md/.

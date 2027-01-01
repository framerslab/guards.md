# create-guards

Writes a [GUARDS.md](https://www.guards.md/) into your repository, a simple, open format for AI agent guardrails. With `--hooks` it also sets up Claude Code, Codex and OpenCode to keep to it, and the other agents it finds on your computer.

[Set it up step by step](https://www.guards.md/docs/)

```bash
npm create guards -- --hooks
```

npm keeps everything before the two dashes for itself, so they are needed. With the other package managers:

```bash
pnpm create guards --hooks
bun create guards --hooks
```

This is the same as `npx guards-md init --hooks`. Everything about the tool is in [`guards-md`](https://www.npmjs.com/package/guards-md) and at https://www.guards.md/.

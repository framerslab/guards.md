# mcp-guards

AI agent guardrails for MCP servers, with the rules in a [GUARDS.md](https://www.guards.md/) file. An MCP server is a separate program that your agent talks to, and it can open files or trigger side effects on its own. This puts a small program in front of each server on your machine:

- A call that gives a closed file as a path is refused.
- A tool or a command that `actions` in `GUARDS.md` names is refused, with `deny` and with `ask` alike: a program in between has nobody to ask. It knows the usual tools and commands.
- The rules of `npx guards-md session` count here too.
- Secrets are taken out of what the server sends back.
- Each call in a batch gets the same checks as a single call. The server receives the allowed calls together, in order.

Put `actions` in the top-level `GUARDS.md` where you start the proxy, or in the folder you pass with `--dir`. The proxy skips rules in subfolders.

What a command in a call does with a closed file is not looked at, only whether `actions` names the command.

```bash
# Put it in front of every server in .mcp.json. Leave out --dry-run to change the file.
npx mcp-guards wrap-config .mcp.json --dry-run

# Or start one server behind it
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .
```

It can also be a server itself, so that your agent can write a `GUARDS.md`, check one, or ask whether a path is closed:

```bash
npx mcp-guards --server
```

- [What GUARDS.md is](https://www.guards.md/)
- [MCP servers and coding agents](https://www.guards.md/agents/#mcp)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

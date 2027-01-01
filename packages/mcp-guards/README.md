# mcp-guards

AI agent guardrails for MCP servers, with the rules in a [GUARDS.md](https://www.guards.md/) file. An MCP server is a separate program that your agent talks to, and it can open files on its own. This puts a small program in front of each server on your machine. It refuses a call that names a closed file, and takes secrets out of what the server sends back.

[Set it up step by step](https://www.guards.md/docs/)

```bash
# Put it in front of every server in .mcp.json. Leave out --dry-run to change the file.
npx mcp-guards wrap-config .mcp.json --dry-run

# Take it out again
npx mcp-guards wrap-config .mcp.json --off

# Or start one server behind it
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .
```

It can also be a server itself, so that your agent can write a `GUARDS.md`, check one, or ask whether a path is closed:

```bash
npx mcp-guards --server
```

In `guards_check_path` and `guards_redact`, a request’s optional `markdown` can add closed paths. The project’s own file controls redaction and all other settings.

- [What GUARDS.md is](https://www.guards.md/)
- [MCP servers and coding agents](https://www.guards.md/agents/#mcp)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

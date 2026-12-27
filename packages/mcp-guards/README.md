# mcp-guards

Zero-dependency stdio JSON-RPC 2.0 MCP firewall proxy (`ndjson` and UTF-8 `Content-Length` dual framing), MCP configuration wrapper, and deterministic `GUARDS.md` 1.0 MCP server (also published under optional mirror `@framers/mcp-guards`).

## Usage

```bash
# Wrap any stdio MCP server with GUARDS.md deny_paths and output redaction
npx mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# Run as a standalone deterministic GUARDS.md MCP server
npx mcp-guards --server

# Wrap every unwrapped stdio entry in an MCP config JSON file
npx mcp-guards wrap-config .mcp.json --dry-run
```

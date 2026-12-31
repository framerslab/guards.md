# mcp-guards

Native stdio JSON-RPC firewall proxy for Model Context Protocol (MCP) servers. `mcp-guards` launches any child MCP server after `--`, inspects bidirectional JSON-RPC traffic (both newline-delimited JSON and `Content-Length` framing), blocks `tools/call` and `resources/read` requests targeting `deny_paths` or self-protected policy files, blocks outbound secrets in tool arguments, and redacts secrets and PII in `tool_output` payloads and error responses.

## Install

```bash
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.2 mcp-guards
```

## Usage

```bash
# Wrap any stdio MCP server using GUARDS.md in the current directory
mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# Specify a repository root directory explicitly
mcp-guards --dir /path/to/repo -- python3 my_mcp_server.py

# Return JSON-RPC -32002 error frames instead of MCP tool isError results
mcp-guards --jsonrpc-errors -- ./my-mcp-binary
```

## MCP Client Configuration Example

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-guards",
      "args": ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

## Conformance and Firewall Smoke Test

```bash
cargo test -p mcp-guards
```

## License

Apache-2.0. Built and maintained by [Framers Lab, Inc.](https://www.guards.md)

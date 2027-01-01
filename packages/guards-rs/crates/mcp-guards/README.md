# mcp-guards in Rust

This program runs in front of a local MCP server. It checks file paths and filters server output according to [GUARDS.md](https://www.guards.md/). It does not read rules from `guards-md session`.

If the policy contains any action, the program exits with code 1 before starting the server and prints this message.

> GUARDS.md has actions. This program does not apply them. Use npx mcp-guards, which does.

Send one JSON-RPC request at a time. The program refuses batches and returns error `-32600` for each member with an ID.

## Install

```bash
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.7 mcp-guards
```

## Usage

```bash
# Start a server behind it, with the GUARDS.md of this folder
mcp-guards -- npx -y @modelcontextprotocol/server-filesystem .

# With the GUARDS.md of another folder
mcp-guards --dir /path/to/repo -- python3 my_mcp_server.py

# Answer a refused call with a JSON-RPC error and not with a tool result
mcp-guards --jsonrpc-errors -- ./my-mcp-binary
```

## In your .mcp.json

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

## Test it

```bash
cargo test -p mcp-guards
```

## License

Apache-2.0, made by [Framers Lab](https://www.guards.md/about/).

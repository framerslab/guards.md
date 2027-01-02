# mcp-guards in Rust

Goes in front of an MCP server that runs on your machine. It refuses a call that names a file on your [GUARDS.md](https://www.guards.md/) list, and takes secrets out of what the server sends back. One program, no Node.

The proxy reads `actions` (1.1) and leaves those decisions to the calling program.

The directory passed to `--dir` is the root. A `GUARDS.md` below it can add paths for its own folder. Settings for text scanning such as `tool_call: off` leave file checks in place. If a file on the way to the target cannot be read, the call is refused even in dry-run mode.

The proxy checks the paths and resource addresses it receives. It cannot see inside programs launched by the server.

## Install

```bash
cargo install --git https://github.com/framerslab/guards.md --tag v1.6.3 mcp-guards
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

# Installing GUARDS.md MCP Server & Coding-Agent Hooks

This guide enables autonomous coding agents (such as Cline, Claude Code, Cursor, Codex, and Windsurf) to configure the `GUARDS.md` MCP server and local stdio proxy without external API keys.

## Prerequisites

- Node.js `>= 18.0.0` (`node -v` and `npx -v` available in `PATH`)

## 1. Initialize `GUARDS.md` and Coding-Agent Hooks

Run `init --hooks` at the workspace root (existing `GUARDS.md` files are preserved when `--force` is omitted, while missing coding-agent hooks are installed):

```bash
npx -y guards-md@latest init --hooks
```

Verify the local policy, installed hooks, and self-test checks:

```bash
npx -y guards-md@latest doctor
```

## 2. Register the `guards-md` MCP Server

Add the following `guards-md` entry to your MCP settings JSON (for Cline: `cline_mcp_settings.json`; for project-scoped MCP: `.mcp.json`):

```json
{
  "mcpServers": {
    "guards-md": {
      "command": "npx",
      "args": [
        "-y",
        "guards-md@latest",
        "mcp-server"
      ]
    }
  }
}
```

The `guards-md mcp-server` stdio server exposes five local tools (`guards_compile_policy`, `guards_validate`, `guards_check_path`, `guards_redact` across 37 secret and structured-PII formats, and `guards_catalog`) with zero external runtime dependencies and zero API keys required. Irreversible action gates (`actions`) are enforced by the coding-agent pre-tool hook configured in Step 1.

## 3. Optional: Wrap Existing Local Stdio MCP Servers

To enforce `GUARDS.md` `deny_paths` and output secret redaction in front of existing stdio MCP servers in `.mcp.json`:

```bash
npx -y mcp-guards@latest wrap-config .mcp.json --dry-run
```

Omit `--dry-run` to write the wrapped configuration, or pass `--off` at any time to restore the original `.mcp.json` entries byte-for-byte.

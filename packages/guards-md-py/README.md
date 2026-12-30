# guards-md (`packages/guards-md-py`, v1.3.1)

Zero-dependency Python 3.9+ standard-library CLI, stdio MCP server, and reference runtime (`1.3.1`) for the `GUARDS.md` 1.0 open file format, monotonic directory policy inheritance, `deny_paths` glob matching, legacy guardrail rule conversion, git pre-commit scanning, and bounded-lookahead streaming PII and secret redaction across all 36 built-in Tier-0 detectors (including `PASSWORD`), verified against all 46 cross-language conformance checks.

## Installation and CLI Usage

```bash
# Zero-install execution
uvx guards-md init
pipx run guards-md init

# Or install from PyPI (1.3.1)
pip install guards-md==1.3.1

# Global PyPI aliases: guardrails-md, mcp-guards, mcp-guardrails-md, guards-mcp, guards-sdk, guards-cli, guards-core, guardrails-core, guardsmd, guardrailsmd

# Initialize GUARDS.md (updates existing AGENTS.md near top in place; pass --link-agents-md to create AGENTS.md or --no-link-agents-md to skip)
guards-md init
guards-md init --link-agents-md
guards-md init --no-link-agents-md --dry-run

# Validate root and nested GUARDS.md files
guards-md check . --json

# Stream-redact stdin to stdout
your-command | guards-md pipe

# Scan staged git commits or explicit files
guards-md pre-commit

# Run all 46 cross-language conformance checks
guards-md verify-conformance
```

## Programmatic Usage

```python
from guards_md import (
    guard_async_stream,
    guard_stream,
    load_policy_for_dir,
    match_deny_path,
)

policy = load_policy_for_dir(".")
assert match_deny_path("apps/web/.env.production", policy["piiRedaction"]["denyPaths"])

# Synchronous iterator streaming
for safe_chunk in guard_stream(token_iterator, policy=policy):
    emit_to_client(safe_chunk)

# Async iterator streaming (FastAPI / Starlette StreamingResponse)
async for safe_chunk in guard_async_stream(async_token_iterator, policy=policy):
    await emit_async(safe_chunk)
```

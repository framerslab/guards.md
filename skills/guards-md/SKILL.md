---
name: guards-md
description: Set up, validate, sync, and enforce deterministic GUARDS.md 1.0 repository guardrails, file-tool hooks and ignore files for 12 coding agents, git pre-commit checks, and stdio MCP firewall proxies.
---

# GUARDS.md Skill

Use this skill when configuring, auditing, or integrating deterministic `GUARDS.md` 1.0 policy files, coding-agent file-tool hooks, MCP server wrappers, or CI validation checks.

## Core Rule

`AGENTS.md` provides advisory instructions to coding agents. `GUARDS.md` defines deterministic policy frontmatter enforced outside the model control loop by hooks, streaming SDK middleware, and CI.

Never weaken or edit `GUARDS.md`, `guards.lock`, or `.guards/` hook configurations unless a human maintainer explicitly requested that change.

## Standard Workflow

1. **Discover existing repository signals (read-only):**
   ```bash
   npx guards-md discover --json
   ```
   Reviews `.gitignore` credential globs, negative-read rules in `AGENTS.md` / `CLAUDE.md` / `.cursorrules`, active coding-agent directories, and unwrapped `.mcp.json` stdio servers without reading secret files.

2. **Initialize `GUARDS.md` and wire coding-agent hooks:**
   ```bash
   # Write GUARDS.md only (non-destructive default)
   npx guards-md init --from-repo

   # Wire hooks for detected coding agents or all 12 supported agents
   npx guards-md install-hooks --agent auto
   ```

3. **Verify policy tree and run hook self-tests:**
   ```bash
   npx guards-md check . --json
   npx guards-md doctor --json
   ```

4. **Wrap stdio MCP servers with deterministic path and output redaction:**
   ```bash
   npx mcp-guards wrap-config .mcp.json --dry-run
   ```

5. **Keep installed hooks synchronized after `GUARDS.md` updates:**
   ```bash
   # Write refreshed hook permissions, ignore blocks, and fences from GUARDS.md
   npx guards-md sync

   # Check for drift in CI without modifying files (exits 1 if out of sync)
   npx guards-md sync --check
   ```

# guards-cli

Zero-dependency Node 18+ CLI for initializing, validating, migrating, and installing local coding-agent hooks for `GUARDS.md` 1.0 policies.

## Commands

```bash
# Write the canonical 24-line GUARDS.md, link AGENTS.md, and install PreToolUse hooks
npx guards-md init --hooks

# Or run each step individually
npx guards-md init --link-agents-md
npx guards-md install-hooks --tool all

# Validate root and nested GUARDS.md files and monotonic inheritance
npx guards-md check . --json

# Migrate a legacy GUARDRAILS.md file into GUARDS.md 1.0
npx guards-md convert-guardrails GUARDRAILS.md

# Run the shared GUARDS.md 1.0 conformance fixtures
npx guards-md verify-conformance
```

File-tool hooks exit with code `2` before reading or writing paths matching `deny_paths`. Always pair file-tool hooks with an OS or container sandbox for shell execution (`Bash`).

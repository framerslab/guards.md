# guards-md (`packages/guards-md-py`)

Zero-dependency Python 3.9+ standard-library CLI and reference runtime for the `GUARDS.md` 1.0 open file format, monotonic directory policy inheritance, `deny_paths` glob matching, `GUARDRAILS.md` conversion, git pre-commit scanning, and bounded-lookahead streaming PII and secret redaction across all 35 built-in Tier-0 detectors.

## Installation and CLI Usage

```bash
pip install "guards-md @ git+https://github.com/framerslab/guards.md@main#subdirectory=packages/guards-md-py"

# Initialize GUARDS.md
guards-md init

# Validate root and nested GUARDS.md files
guards-md check . --json

# Stream-redact stdin to stdout
your-command | guards-md pipe

# Scan staged git commits or explicit files
guards-md pre-commit
```

## Programmatic Usage

```python
from pathlib import Path
from guards_md import guard_stream, match_deny_path, merge_guards_policies, parse_guards_policy

policy = parse_guards_policy(Path("GUARDS.md").read_text(encoding="utf-8"))
assert match_deny_path("apps/web/.env.production", policy["piiRedaction"]["denyPaths"])

for safe_chunk in guard_stream(token_iterator, holdback_chars=policy["piiRedaction"]["holdbackChars"]):
    emit_to_client(safe_chunk)
```

# guards-md for Python

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. Needs nothing besides Python.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install, and use it in a terminal

```bash
# Without installing it
uvx guards-md init
pipx run guards-md init

# Or install it
pip install guards-md==1.3.2

# Write a GUARDS.md, and a note in AGENTS.md if there is one
guards-md init
guards-md init --link-agents-md
guards-md init --no-link-agents-md --dry-run

# Look for mistakes in every GUARDS.md of the repository
guards-md check . --json

# Take secrets out of what a command prints
your-command | guards-md pipe

# Look through what is about to be committed
guards-md pre-commit

# Run the 46 test cases that every language version shares
guards-md verify-conformance
```

## In your program

```python
from guards_md import (
    guard_async_stream,
    guard_stream,
    load_policy_for_dir,
    match_deny_path,
)

policy = load_policy_for_dir(".")
assert match_deny_path("apps/web/.env.production", policy["piiRedaction"]["denyPaths"])

# Text that arrives piece by piece
for safe_chunk in guard_stream(token_iterator, policy=policy):
    emit_to_client(safe_chunk)

# The same with async, for FastAPI for example
async for safe_chunk in guard_async_stream(async_token_iterator, policy=policy):
    await emit_async(safe_chunk)
```

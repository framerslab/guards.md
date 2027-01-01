# guards-md for Python

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is writing it. Needs nothing besides Python.

`actions` is read and handed to your program as data. This library does not stop a call.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install, and use it in a terminal

```bash
# Without installing it
uvx guards-md init
pipx run guards-md init

# Or install it
pip install guards-md==1.3.7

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

# Run the 82 shared test cases
guards-md verify-conformance
```

## In your program

```python
from guards_md import (
    guard_stream, match_deny_path, parse_guards_policy,
)

policy = parse_guards_policy("""---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - "**/.env"
---
""")
chunks = ["sk-" + "proj-" + "9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m"]
print("".join(guard_stream(chunks, policy=policy)))

for path in [".env", "src/index.ts"]:
    closed = policy["piiRedaction"]["denyPaths"]
    blocked = match_deny_path(path, closed)
    print(path, "blocked" if blocked else "allowed", sep=": ")
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

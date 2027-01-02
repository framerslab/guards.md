# guards-md for Python

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. Needs nothing besides Python.

[Set it up step by step](https://www.guards.md/docs/)

The library passes `actions` (1.1) to your program. It does not stop commands itself.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install, and use it in a terminal

```bash
# Without installing it
uvx guards-md init
pipx run guards-md init

# Or install it
pip install guards-md==1.6.3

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

# Run the 268 test cases that every language version shares
guards-md verify-conformance
```

## In your program

```python
from guards_md import (
    guard_stream, match_deny_path, parse_guards_policy,
)

policy = parse_guards_policy("""---
guards_spec: "1.0"
deny_paths:
  - ".env"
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

An invalid pattern raises `GuardsPolicyParseError` even when you call
`match_deny_path` directly. You can pass a path as bytes. The matcher compares
each name that cannot be decoded as UTF-8 byte by byte.

## Subfolders

Parse the root file and pass the child file's Markdown directly to
`merge_guards_policies(parent, child_markdown, 'apps/pay')`.
The folder is relative to the project root. A child rule for `ledger.csv` covers
only `apps/pay` and its subfolders. Omit the folder to add the child's
patterns at the project root. You can also pass a parsed child or `child.copy()`.

The merge reads `deny_paths` first, then adds any new patterns from
`pii_redaction.deny_paths`. It ignores all other child settings, including the
version. Only the root supplies defaults. A child with no front matter or no list
adds nothing. An unreadable list closes that folder until the file is fixed.
The merge rejects a folder with `*`, `?`, braces, a backslash, a leading `!`
or a `..` path component. Brackets and parentheses are literal.

For MCP calls to `guards_check_path` and `guards_redact`, request Markdown
adds only closed paths for that call. The project controls text redaction.

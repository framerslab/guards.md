# guards-md for Ruby

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Ruby 3.1 and newer, without other gems.

[Set it up step by step](https://www.guards.md/docs/)

The library passes `actions` (1.1) to your program. It does not stop commands itself.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
gem install guards-md -v 1.6.2
```

## Usage

```ruby
require "guards_md"

policy = GuardsMd.parse_policy(<<~POLICY)
  ---
  guards_spec: "1.0"
  deny_paths:
    - ".env"
  ---
POLICY
chunks = ["sk-" + "proj-" + "9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m"]
puts GuardsMd.guard_stream(chunks, policy: policy).to_a.join

[".env", "src/index.ts"].each do |path|
  blocked = GuardsMd.match_deny_path?(path, policy["piiRedaction"]["denyPaths"])
  puts "#{path}: #{blocked ? 'blocked' : 'allowed'}"
end
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

An invalid pattern raises `GuardsMd::ParseError` even when you call
`match_deny_path?` directly. The matcher compares each name that cannot be
decoded as UTF-8 byte by byte.

Run the 268 shared cases with `guards-md verify-conformance`.

## Subfolders

Parse the root file and pass the child file's Markdown directly to
`GuardsMd.merge_policies(parent, child_markdown, 'apps/pay')`.
The folder is relative to the project root. A child rule for `ledger.csv` covers
only `apps/pay` and its subfolders. Omit the folder to add the child's
patterns at the project root. You can also pass a parsed child or `child.dup`.

The merge reads `deny_paths` first, then adds any new patterns from
`pii_redaction.deny_paths`. It ignores all other child settings, including the
version. Only the root supplies defaults. A child with no front matter or no list
adds nothing. An unreadable list closes that folder until the file is fixed.
The merge rejects a folder with `*`, `?`, braces, a backslash, a leading `!`
or a `..` path component. Brackets and parentheses are literal.

For MCP calls to `guards_check_path` and `guards_redact`, request Markdown
adds only closed paths for that call. The project controls text redaction.

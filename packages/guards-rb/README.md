# guards-md for Ruby

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Ruby 3.1 and newer, without other gems.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
gem install guards-md -v 1.5.0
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

## Subfolders

Pass the two parsed files and the child folder relative to the repository root to
`GuardsMd.merge_policies(parent, child, 'apps/pay')`. A child rule for `ledger.csv` then covers only
`apps/pay` and its subfolders. The parent keeps its settings. A child with no
`deny_paths` adds nothing. Put settings such as `mode` and `redaction` in the root file.

# guards-md for Ruby

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Ruby 3.1 and newer, without other gems.

`actions` is read and handed to your program as data. This library does not stop a call.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
gem install guards-md -v 1.3.7
```

## Usage

```ruby
require "guards_md"

policy = GuardsMd.parse_policy(<<~POLICY)
  ---
  guards_spec: "1.0"
  pii_redaction:
    deny_paths:
      - "**/.env"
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

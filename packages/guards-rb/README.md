# guards-md (Ruby 3.1+)

Zero-dependency Ruby 3.1+ policy parser, monotonic subdirectory policy inheritance, `deny_paths` glob matcher, CLI, stdio MCP server, and bounded-holdback streaming secret and PII redactor for [GUARDS.md 1.0](https://www.guards.md/).

## Install

```bash
gem install guards-md -v 1.3.2
```

## Usage

```ruby
require "guards_md"

policy = GuardsMd.parse_policy(File.read("GUARDS.md"))
raise "Blocked path" if GuardsMd.match_deny_path?("apps/web/.env.production", policy["piiRedaction"]["denyPaths"])

clean = GuardsMd.redact_one_pass("key=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", policy: policy)

streamed = +""
GuardsMd.guard_stream(token_chunks, policy: policy) { |piece| streamed << piece }
```

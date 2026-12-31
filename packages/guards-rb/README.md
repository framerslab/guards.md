# guards-md for Ruby

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Ruby 3.1 and newer, without other gems.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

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

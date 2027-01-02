# guards for Rust

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Rust 1.74 and newer. The only dependency is `regex-lite`.

[Set it up step by step](https://www.guards.md/docs/)

The library passes `actions` (1.1) to your program. It does not stop commands on its own.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
cargo add --git https://github.com/framerslab/guards.md --tag v1.6.3 guards
```

## Example

```rust
use guards::{match_deny_path, parse_policy, StreamOptions, StreamRedactor};

fn main() {
    let policy = parse_policy(r#"---
guards_spec: "1.0"
deny_paths:
  - ".env"
---
"#).unwrap();
    let mut guard = StreamRedactor::new(StreamOptions::from_policy(&policy));
    let first = concat!("sk-", "proj-", "9K8mN7pQ6rS5tU4v");
    let mut safe = guard.push(first);
    safe.push_str(&guard.push("W3xY2zA1bC0dE9fG8hJ7kL6m"));
    safe.push_str(&guard.flush());
    println!("{safe}");

    for path in [".env", "src/index.ts"] {
        let blocked = match_deny_path(path, &policy.pii_redaction.deny_paths);
        println!("{path}: {}", if blocked { "blocked" } else { "allowed" });
    }
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

## Subfolders

Parse the root file, then call `merge_subfolder(&parent, child_markdown, "apps/pay")`. Pass the original text of the subfolder file and its folder relative to the root. Only its explicit path lists count. Handle the returned Result before applying the policy.

## Test it

The 268 test cases that every language version shares are in the crate:

```rust
use guards::{verify_conformance, EMBEDDED_FIXTURES_JSON};

let report = verify_conformance(EMBEDDED_FIXTURES_JSON);
assert!(report.is_ok());
assert_eq!(report.passed, 195);
```

```bash
cargo test -p guards
```

## License

Apache-2.0, made by [Framers Lab](https://www.guards.md/about/).

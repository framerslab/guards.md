# guards for Rust

Reads a [GUARDS.md](https://www.guards.md/) file, says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is still writing it. For Rust 1.74 and newer. The only dependency is `regex-lite`.

To set up a coding agent, use `npx guards-md init --hooks`; this package is for your own program.

## Install

```bash
cargo add --git https://github.com/framerslab/guards.md --tag v1.3.2 guards
```

## Example

```rust
use guards::{match_deny_path, parse_policy, StreamOptions, StreamRedactor};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let markdown = std::fs::read_to_string("GUARDS.md")?;
    let policy = parse_policy(&markdown)?;
    assert!(match_deny_path("apps/web/.env.production", &policy.pii_redaction.deny_paths));

    let mut redactor = StreamRedactor::new(StreamOptions::from_policy(&policy));
    let mut out = redactor.push("Reach alice@company.org or ");
    out.push_str(&redactor.push("bob@company.org"));
    out.push_str(&redactor.flush());
    assert_eq!(out, "Reach [EMAIL] or [EMAIL]");
    Ok(())
}
```

## Test it

The 46 test cases that every language version shares are in the crate:

```rust
use guards::{verify_conformance, EMBEDDED_FIXTURES_JSON};

let report = verify_conformance(EMBEDDED_FIXTURES_JSON);
assert!(report.is_ok());
assert_eq!(report.passed, 46);
```

```bash
cargo test -p guards
```

## License

Apache-2.0, made by [Framers Lab](https://www.guards.md/about/).

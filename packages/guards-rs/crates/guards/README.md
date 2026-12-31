# guards

Deterministic Rust runtime for the `GUARDS.md` 1.0 open policy format, monotonic directory inheritance, `deny_paths` glob matching, legacy guardrail rule conversion, and bounded-lookahead streaming secret and PII redaction across 36 built-in detectors. All regular expressions execute in guaranteed linear time on `regex-lite` with zero transitive runtime dependencies and explicit code-point window tracking.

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

## Conformance

Run the 46 cross-language `GUARDS.md` 1.0 conformance checks in code or via `cargo test`:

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

Apache-2.0. Built and maintained by [Framers Lab, Inc.](https://www.guards.md)

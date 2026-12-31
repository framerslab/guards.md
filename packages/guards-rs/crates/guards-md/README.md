# guards-md

Command-line tool and library re-export for the `GUARDS.md` 1.0 policy format, directory tree validation, legacy guardrail rule migration, conformance verification, and streaming stdin-to-stdout secret and PII redaction.

## Install

```bash
# Install the CLI binary
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.2 guards-md

# Or add the library crate (re-exports guards::*)
cargo add --git https://github.com/framerslab/guards.md --tag v1.3.2 guards-md
```

## CLI Usage

```bash
# Write a canonical GUARDS.md policy (and update AGENTS.md if present)
guards-md init

# Also create AGENTS.md when absent
guards-md init --link-agents-md

# Validate root and nested GUARDS.md files with monotonic inheritance
guards-md check . --json

# Stream-redact secrets and PII from stdin to stdout
your-command | guards-md redact

# Stream-redact ANSI-colored terminal output
your-command | guards-md pipe

# Run all 46 cross-language GUARDS.md 1.0 conformance checks
guards-md verify-conformance
```

## Library Example

```rust
use guards_md::{parse_policy, redact, ParseError, CANONICAL_GUARDS_MD};

fn main() -> Result<(), ParseError> {
    let policy = parse_policy(CANONICAL_GUARDS_MD)?;
    assert_eq!(policy.mode, "enforce");
    assert_eq!(redact("Wire BE68539007547034 USD"), "Wire [IBAN] USD");
    Ok(())
}
```

## License

Apache-2.0. Built and maintained by [Framers Lab, Inc.](https://www.guards.md)

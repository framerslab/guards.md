# guards-md for the terminal, in Rust

A single program that writes a [GUARDS.md](https://www.guards.md/) file, looks for mistakes in it (including `deny_paths` and `actions:` `ask` or `deny` rules), and takes secrets out of what a command prints.

It does not set up coding agents. For that, use `npx guards-md init --hooks`.

## Install

```bash
# The program
cargo install --git https://github.com/framerslab/guards.md --tag v1.3.7 guards-md

# Or as a library, the same as the guards crate
cargo add --git https://github.com/framerslab/guards.md --tag v1.3.7 guards-md
```

## Use it

```bash
# Write a GUARDS.md, and a note in AGENTS.md if there is one
guards-md init

# Write an AGENTS.md too if there is none
guards-md init --link-agents-md

# Look for mistakes in every GUARDS.md of the repository
guards-md check . --json

# Take secrets out of a text
your-command | guards-md redact

# The same for coloured terminal output
your-command | guards-md pipe

# Run the 82 shared test cases
guards-md verify-conformance
```

## Library Example

`actions` is read and handed to your program as data. This library does not stop a call.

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

Apache-2.0, made by [Framers Lab](https://www.guards.md/about/).

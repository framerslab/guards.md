# create-guards (`npm create guards`)

Zero-dependency project initializer for `GUARDS.md` 1.0 deterministic policy files and coding-agent hooks.

- **Website:** https://www.guards.md/
- **Specification:** https://www.guards.md/spec/

## Usage

```bash
# Write GUARDS.md and link any existing AGENTS.md early in place
npm create guards

# Write GUARDS.md without editing an existing AGENTS.md
npm create guards -- --no-link-agents-md

# Also available across pnpm, yarn, and bun
pnpm create guards
bun create guards

# Write GUARDS.md, merge discovered .gitignore / AGENTS.md deny_paths, and wire agent hooks
npm create guards -- --from-repo --hooks
```

# Security Policy

## Reporting a Vulnerability

Please report security issues privately using one of the channels below. Do not open a public GitHub issue for an undisclosed vulnerability:

- **GitHub Private Vulnerability Reporting:** Use the Security tab on `https://github.com/framerslab/guards.md/security/advisories/new`
- **Email:** `team@frame.dev` (subject: `[VULNERABILITY] guards.md`)

Include a minimal reproduction input, the affected component (`guards-cli`, `guards-md-py`, `guards.md` Go module, `guards-rs`, `guards-md-java`, `guards-action`, or `SPEC.md`), and the expected vs. observed behavior.

## Versions

Fixes go into the newest version only. The check is a file in your repository: after an update run `npx guards-md@latest sync` in each project and commit the change. `npx guards-md doctor` says which version of the check a project has.

## Scope Notes

- **In scope:** Parser bypasses (unknown-key acceptance, rule-relaxation bypasses across subdirectories or later check stages), symlink escape in `deny_paths` hook enforcement, chunk-boundary secret leaks in streaming redaction, vault handle spoofing, fail-open hook crashes, and a command or a tool call that opens a listed file although the check read it.
- **Out of scope / documented limitations:** Unstructured free-text entities outside the 36 built-in pattern detectors, the limits that the README names under "What the check does not stop", and legal compliance certifications.

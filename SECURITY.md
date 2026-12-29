# Security Policy

## Reporting a Vulnerability

Please report security issues privately using one of the channels below. Do not open a public GitHub issue for an undisclosed vulnerability:

- **GitHub Private Vulnerability Reporting:** Use the Security tab on `https://github.com/framerslab/guards.md/security/advisories/new`
- **Email:** `team@manic.agency` (subject: `[VULNERABILITY] guards.md`)

Include a minimal reproduction input, the affected component (`guards-cli`, `guards-md-py`, `guards.md` Go module, `guards-rs`, `guards-md-java`, `guards-action`, or `SPEC.md`), and the expected vs. observed behavior.

## Scope Notes

- **In scope:** Parser bypasses (unknown-key acceptance, rule-relaxation bypasses across subdirectories or later check stages), symlink escape in `deny_paths` hook enforcement, chunk-boundary secret leaks in streaming redaction, vault handle spoofing, and fail-open hook crashes.
- **Out of scope / documented limitations:** Unstructured free-text entities outside the 36 built-in pattern detectors, arbitrary Bash shell evasion outside an OS/container sandbox, and legal compliance certifications.

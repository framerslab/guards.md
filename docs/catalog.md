# Submitting to the GUARDS.md Ecosystem Catalog

The public ecosystem catalog at [`https://www.guards.md/catalog/`](https://www.guards.md/catalog/) (backed by [`catalog.json`](../catalog.json), `GET https://www.guards.md/api/v1/catalog`, and `npx guards-md catalog`) lists two categories of open-source software:

1. **Conforming `GUARDS.md` packages and optional guardrail plugins (`packages[]`):** Reference libraries across 10 languages, third-party `GUARDS.md` implementations, coding-agent hook adapters, and optional open-source guardrail extensions.
2. **Complementary open-source tools (`complementary_tools[]`):** Established open-source tools that pair with `GUARDS.md` to cover documented out-of-scope layers such as unstructured prose NER (`Presidio`, `GLiNER`), Git history scanning at rest (`Gitleaks`, `detect-secrets`), Linux mount-namespace sandboxes (`Bubblewrap`), CI red-team evaluations (`Promptfoo`), and dialog rails (`NeMo Guardrails`).

Once **three independent conforming implementations** (maintained outside Framers Lab) are verified in this catalog against [`conformance/guards-md-v1/fixtures.json`](../conformance/guards-md-v1/fixtures.json), specification decisions move to a multi-party steering group and transfer to a neutral foundation ([governance details](https://www.guards.md/about/)).

---

## Eligibility rules

Every catalog entry must satisfy `eligibility_policy` or `complementary_tools_policy` in [`catalog.json`](../catalog.json):

- **Open-source only:** `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, or `ISC` (`LGPL-2.0-or-later` is also accepted for out-of-process complementary CLI tools).
- **Public source and direct download:** Both `repository` and `download_url` must resolve publicly without an account, waitlist, trial form, or sales gate (`"requires_signup": false`).
- **Reproducible verification:**
  - Entries in `packages[]` with `"tier": "reference"` or `"tier": "community"` must pass the shared conformance fixtures in `conformance/guards-md-v1/fixtures.json` (`268` cases) and provide a runnable `verification_command`.
  - Entries in `complementary_tools[]` must set `"parses_guards_md_natively": false` and name the documented limit they cover in `addresses_documented_limit`.

---

## Entry templates

### 1. Native `GUARDS.md` implementation or optional plugin (`packages[]`)

```json
{
  "id": "guards-swift",
  "package_name": "GuardsMD",
  "tier": "community",
  "version": "0.2.0",
  "runtime": "Swift 6.0+ package (Foundation only, macOS and Linux)",
  "license": "Apache-2.0",
  "open_source": true,
  "requires_signup": false,
  "status": "approved",
  "provenance": "GitHub release tag",
  "repository": "https://github.com/example-org/guards-swift",
  "download_url": "https://github.com/example-org/guards-swift/archive/refs/tags/v0.2.0.tar.gz",
  "boundaries": ["input", "tool_call", "tool_output", "stream_output", "memory_write"],
  "streaming_modes": ["sliding_window_chunk", "assembled_frame_gate"],
  "exports": ["parseGuardsPolicy", "matchDenyPath", "guardStream"],
  "install_command": "swift package add-dependency https://github.com/example-org/guards-swift --from 0.2.0",
  "setup_command": "swift test --filter ConformanceTests",
  "verification_command": "swift test --filter ConformanceTests"
}
```

### 2. Complementary open-source tool (`complementary_tools[]`)

```json
{
  "id": "example-secret-scanner",
  "name": "Example Scanner",
  "version": "1.4.0",
  "repository": "https://github.com/example-org/example-scanner",
  "license": "MIT",
  "open_source": true,
  "requires_signup": false,
  "parses_guards_md_natively": false,
  "adjacent_layer": "Pre-commit and CI static secret scanning paired with GUARDS.md runtime hooks",
  "addresses_documented_limit": "git_history_at_rest",
  "download_url": "https://github.com/example-org/example-scanner/archive/refs/tags/v1.4.0.tar.gz",
  "pairing_command": "example-scanner check ."
}
```

---

## Opening a Pull Request

1. Add your JSON entry to [`catalog.json`](../catalog.json) and copy the updated file to `site/catalog.json` (and `packages/guards-cli/catalog.json`).
2. Regenerate the catalog page and LLM index:
   ```bash
   node scripts/site/catalog.mjs
   node scripts/site/shared-parts.mjs
   node scripts/site/llms-full.mjs
   ```
3. Open a Pull Request using the [Catalog Addition PR template](https://github.com/framerslab/guards.md/compare/master...master?quick_pull=1&template=catalog_addition.md), or propose an entry first through the [Catalog Submission Issue Form](https://github.com/framerslab/guards.md/issues/new?template=catalog-submission.yml).

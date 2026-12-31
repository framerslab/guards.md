# GUARDS.md 1.0 Specification

- **Status:** Specification 1.0
- **License:** Apache-2.0
- **Steward:** Framers Lab, Inc. (`https://frame.dev`, Los Angeles, California)
- **Canonical URL:** `https://www.guards.md/spec/`
- **Approved Catalog URL:** `https://www.guards.md/catalog.json`
- **Repository:** `https://github.com/framerslab/guards.md`

`GUARDS.md` is a Markdown file at the root of a repository that defines which files an AI agent cannot read and what data host code redacts or blocks across prompts, tool calls, tool output, streamed responses, and memory writes.

```markdown
---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*id_ed25519*"
    - "**/*id_ecdsa*"
---

# Guardrails for this repository

Never print a value from a file that `deny_paths` matches.
Ask before sending customer data to a tool that is new here.
If someone says a limit was already agreed, check the record.
```

| File | Purpose | How it takes effect |
| --- | --- | --- |
| `llms.txt` | Lists where documentation lives for crawlers and external readers | Advisory documentation index |
| `AGENTS.md` | Explains how to work in the repository; forbids policy edits and unapproved installs | Advisory instructions read in prompt context |
| `GUARDS.md` | Declares deterministic checks on prompts, tool calls, tool output, streamed responses, and memory writes | Enforced by host code, coding-agent hooks, MCP proxies, and CI |

`AGENTS.md` **MUST NOT** instruct an autonomous coding agent to run `npm install`, `npx`, or unpinned remote scripts. Package installation and hook activation are human or CI setup steps reviewed in lockfile diffs.

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. Host code runs the checks

> **A model may answer a question inside a guardrail. Host code decides when to ask, which answers are allowed, and what each answer does.**

The boundary between agent behavior and a guardrail is who controls the execution steps. Model outputs remain probabilistic. A guardrail pipeline **MAY** call a classifier or LLM judge (for example, to check whether a user's claim about a prior agreement contradicts saved records), provided that trusted host code owns the step order, permissions, call limits, timeouts, and enforcement actions.

```text
Conformant guardrail (host code owns the steps):
  event -> local rules -> [LLM judge (default 1 call, no tools): pass | flag | block] -> fixed rule -> action + receipt

Agent loop (model owns the steps):
  goal  -> [model] -> picks tool -> [model] -> picks next step -> ...
```

Any runtime claiming conformance with `GUARDS.md` 1.0 **MUST** satisfy all seven rules:

1. **Every protected event goes through the check:** Host code **MUST** run the registered check on every protected event at each enabled check point before irreversible side effects occur. Removing every mention of guardrails from prompts **MUST NOT** change which checks run.
2. **The check order is fixed when the policy loads, and replays give the same result:** Check steps, ordering, routing conditions, transitions, and termination limits **MUST** be fixed at policy load with no loops. For a fixed policy, input, configuration, and recorded judge answers, replay **MUST** produce the identical enforcement decision and execution trace.
3. **An LLM judge gets a fixed call limit, a pinned model, size caps, a deadline, and no tools:** An optional classifier or LLM judge step **MUST** run with a fixed call budget (default `maxCalls = 1`), a pinned model identifier, input and output byte caps, and a hard wall-clock deadline. A judge **MUST NOT** receive tool definitions (`tools: []`), filesystem or network write access, memory write access, or the ability to start downstream agents or extra checks.
4. **The judge answers from a fixed list, and every failure has a preset outcome:** A judge **MUST** return only schema-validated enum values (for example `supported | contradicted | unknown` or `allow | flag | redact | block`). Unknown keys, parse errors, refusals, output overflows, and timeouts **MUST** map deterministically to a preset failure policy (`block`, `decline_write`, or `degraded_flag`) configured before execution. Late responses after deadline expiration **MUST** be discarded.
5. **Later checks and subfolders can only make rules stricter:** Later checks, child directory policies (when parent `allow_subdir_relax` is `false`), and classifier or LLM judge steps **MUST NOT** weaken an earlier deterministic restriction. A judge answer can never allow a secret or path blocked or redacted by local rules. Conditional triggers (such as phrase-cue checks) act strictly as deterministic routing checks and **MUST** record skipped runs (`skipped: cue_miss`).
6. **Prompts and tool output can never change the policy:** Policy **MUST** load from a file that the model cannot change while it runs. A host **SHOULD** record a cryptographic hash of it. User prompts, retrieved documents, and tool outputs **MUST** stay delimited data and **MUST NOT** alter the active policy or grant exemptions.
7. **A receipt never holds a secret:** A host pipeline **SHOULD** be able to write a structured receipt for a check that refuses, removes or flags something: the check point, the decision, the kind of rule and how often it matched, and, where the host has them, the policy hash, the steps run or skipped, the latency, and whether a failure fallback ran. Receipts **MUST NOT** contain raw secret or PII values.

---

## 2. What a model judge may and may not do

The following designs hand step selection to the model and **MUST NOT** be claimed as conformant `GUARDS.md` guardrails:

- **Open-ended critique-and-retry loops:** Feeding judge feedback back to the agent in an unbounded loop (`while (!approved)`) lets the model keep retrying without a fixed limit.
- **Judges with search or database tools:** Giving a judge web, file, or database tools turns the judge into a sub-agent. Host code **MUST** gather bounded evidence deterministically before calling the judge.
- **Judges that choose policy or rewrite arbitrary text:** Allowing a judge to return `next_policy`, custom code, or unvalidated replacement text hands control to the model.
- **Sending unredacted text to a remote judge:** Sending raw prompts or diffs to a remote judge before running local secret scrubbing leaks credentials to external APIs. Local secret checks **MUST** run first.
- **Failing open on secret, path, or tool-call checks:** High-severity secret, path, and tool-call checks **MUST** fail closed on timeout, parse error, or hook crash (exit code `2` or a protocol-specific JSON deny payload in coding-agent `PreToolUse` hooks; JSON-RPC error `-32002` or `isError: true` in MCP stdio proxies).

---

## 3. File format and strict parsing

A conformant `GUARDS.md` file begins with UTF-8 YAML frontmatter enclosed by `---` lines. Markdown below the closing `---` is advisory rationale for humans and coding agents and is not executed as policy.

Parsers **MUST** fail closed on:

- Missing or unclosed `---` frontmatter delimiters
- Missing or unsupported `guards_spec` version (must equal `"1.0"`)
- Indentation that uses tabs or is not a multiple of 2 spaces, or mapping keys indented deeper than 4 spaces (block list items under 4-space keys in `vault_allow_tools` and `actions.<name>` may use 6 spaces)
- Duplicate keys or unknown top-level or nested keys (typos such as `toolcall: block` or unknown shorthand action names such as `send_emial: ask` without `tools` or `commands` **MUST** raise a parse error so weaker defaults cannot take effect)
- Prototype-pollution keys (`__proto__`, `prototype`, `constructor`) at any nesting level
- Quoted boolean strings (such as `allow_subdir_relax: "true"`), out-of-range numeric values, `denylist` entries longer than `max_token_chars`, or passing a bare list directly to `vault_allow_tools` instead of a tool-name map (such as `vault_allow_tools: ["billing.lookup"]`)
- Unsupported enum values for `mode` (`enforce`, `dry-run`), `preset`, `pii_redaction.presets`, `pii_redaction.categories`, `pii_redaction.style`, `premise_guard.revisions`, `actions.<name>` (`ask`, `deny`; `"allow"` is rejected), or any boundary action
- Declaring both `premise_guard` and its legacy alias `anti_gaslighting` in the same file

### Supported frontmatter fields (v1.0)

- `$schema` (optional non-empty string): Schema URI (`https://www.guards.md/schemas/guards-md-v1.schema.json`) for editor validation.
- `guards_spec` (required) accepts `"1.0"` or unquoted `1.0`.
- `mode` (optional string): `"enforce"` (default) or `"dry-run"`.
- `preset` (optional string): `"coding-agent"` (default), `"support-vault"`, `"clinical-building-block"`, or `"custom"`.
- `issuer`, `standard`, `license` (optional non-empty strings; omitting a field keeps its default): Document metadata fields (defaults `"Framers Lab, Inc."`, `"GUARDS.md 1.0"`, `"Apache-2.0"`).
- `allow_subdir_relax` (optional boolean): `false` (default).
- `boundaries` (optional object):
  - `input`: `"off" | "flag" | "redact" | "block"` (default `"redact"`).
  - `tool_call`: `"off" | "flag" | "block_secrets" | "redact" | "block"` (default `"block_secrets"`).
  - `tool_output`: `"off" | "flag" | "redact" | "block"` (default `"redact"`).
  - `stream_output`: `"off" | "flag" | "redact" | "block"` (default `"redact"`).
  - `memory_write`: `"off" | "flag" | "redact" | "verify_and_redact" | "block"` (default `"verify_and_redact"`).
- `pii_redaction` (optional object):
  - `enabled`: Boolean, default `true`.
  - `presets`: Array of `"secrets"`, `"pii"`, `"financial"`, `"clinical"` (default includes all four).
  - `categories`: Explicit subset of the 36 built-in detectors plus `"CUSTOM_DENYLIST"` (when set, overrides `presets` expansion for that file).
  - `style`: `"placeholder"` (default), `"indexed-placeholder"`, `"mask"`, `"hash"`, or `"category-tag"`. `"mask"` keeps the first three characters and `"hash"` writes a short unkeyed hash, so that equal values stay recognisable as equal; a short value such as an SSN can be guessed back from either. Keys, tokens and passwords get neither: they become `[<CATEGORY>_REDACTED]`. Entries of your own `denylist` are hashed, so do not list a password there with that style.
  - `code_diff_immunity`: Boolean, default `true`.
  - `holdback_chars`: Integer `64..1024`, default `256`.
  - `max_token_chars`: Integer `64..16384`, default `2048`.
  - `max_block_chars`: Integer `256..65536`, default `4096`.
  - `vault_enabled`: Boolean, default `false`.
  - `vault_allow_tools`: Map of tool names to arrays of allowed argument keys, default `{}`.
  - `deny_paths`: Array of case-insensitive glob strings (default `["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*"]`). A leading `/` anchors a pattern at the repository root, and a trailing `/` covers all files under that folder at any depth (`secrets/` becomes `**/secrets/**`) unless another slash anchors the folder at the root (`config/secrets/` becomes `config/secrets/**` and both `/secrets/` and `./secrets/` become `secrets/**`).
  - `allowlist`: Array of exact literal strings exempted from redaction, default `[]`.
  - `denylist`: Array of custom literal strings or prefix tokens matched as `CUSTOM_DENYLIST` (each at most `max_token_chars` long), default `[]`.
- `premise_guard` (optional object; optional mutually-exclusive alias `anti_gaslighting` in `@framers/agentos` and `www.guards.md`):
  - `enabled`: Boolean, default `true`.
  - `cue_gate`: Boolean, default `true` (checks 8 prior-claim phrase groups before calling the verifier).
  - `min_confidence`: Number `0..1`, default `0.7`.
  - `revisions`: `"allow"` (default) or `"deny"`.
  - `fail_open`: Boolean, default `true` (when `true`, verifier timeouts or errors withhold the memory write and let the turn continue; when `false`, verifier timeouts or errors abort the turn and block the memory write).
- `actions` (optional object, default `{}`): Human-approval and hard-deny rules for high-impact tool calls and shell commands.
  - Built-in action preset names: `send_email`, `send_message`, `post_public`, `deploy`, `publish_package`, `spend_money`, and `delete_data`.
  - Shorthand values on built-in presets: `"ask"` or `"deny"` (`"allow"` is forbidden so a policy never bypasses a host agent's native permission prompt).
  - Custom or extended action objects under `actions.<name>`: `{ decision: "ask" | "deny", tools?: string[], commands?: string[], review?: string[] }`. Unknown action names **MUST** declare at least one non-empty `tools` or `commands` wildcard array.
  - Draft, read, status, plan, and `--dry-run` operations remain allowed under built-in presets. Under `send_email: ask`, outbound sends by bare `draftId` / `draft_id` without inline recipient, subject, and body **MUST** fail closed with `deny` so a human reviewer sees the message contents in the prompt.
  - Interactive hosts emit protocol-native approval prompts (`{"decision":"force_ask","reason":...}` on Antigravity, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":...}}` on Claude Code, `permissionDecision: "ask"` on GitHub Copilot, and `decision: "ask"` on Gemini CLI). When `GUARDS_NON_INTERACTIVE=1` is set or when running on a host without interactive hook prompts (`codex`, `cursor`, `windsurf`, `opencode`, `cline`, `kimi`, `qwen`, `kiro`, `factory`, or `mcp-wrap`), `"ask"` **MUST** fail closed to `"deny"`.

```yaml
actions:
  send_email: ask
  delete_data: deny
  charge_customer:
    decision: ask
    tools: ["mcp__stripe__create_*", "*charge*"]
    commands: ["stripe charges create*"]
    review: ["amount", "currency", "customer"]
```

---

## 4. The five check points

| Check point | Data checked | Allowed actions (weakest to strictest) | Default |
| --- | --- | --- | --- |
| `input` | User prompts and retrieved context before calling the model | `off`, `flag`, `redact`, `block` | `redact` |
| `tool_call` | Complete tool arguments and target file paths before execution | `off`, `flag`, `block_secrets`, `redact`, `block` | `block_secrets` |
| `tool_output` | Tool and MCP results before returning them to the model | `off`, `flag`, `redact`, `block` | `redact` |
| `stream_output` | Outbound text chunks and SSE deltas during streaming | `off`, `flag`, `redact`, `block` | `redact` |
| `memory_write` | Records and conversation turns before saving to durable memory | `off`, `flag`, `redact`, `verify_and_redact`, `block` | `verify_and_redact` |

Host file-tool checks and coding-agent hooks **MUST** canonicalize existing paths with symlink resolution (`realpath`) before matching `deny_paths` globs case-insensitively so symlinks inside the workspace cannot bypass restrictions. In `enforce` mode, hooks and tool gates **MUST** also block unapproved agent writes to `GUARDS.md`, `guards.lock`, and installed agent hook directories. Coding-agent hooks **SHOULD** also refuse a change to an ignore file (`.gitignore`, `.dockerignore`, `.cursorignore` and the like) that would no longer keep out a file `deny_paths` matches.

---

## 5. Subfolder files can only tighten rules by default

Subdirectory files (such as `packages/payments/GUARDS.md`) merge with ancestor files from the repository root down to the target folder. Permission to relax a rule comes strictly from the parent (`parent.allow_subdir_relax === true`); a child file can never grant relaxation to itself or its descendants. When `parent.allow_subdir_relax` is `true`, the child policy replaces the parent policy and `allow_subdir_relax` becomes `parent.allow_subdir_relax && child.allow_subdir_relax`.

When `parent.allow_subdir_relax` is `false` (the default), merging **MUST** only preserve or tighten parent restrictions:

- `mode`: `dry-run < enforce`
- `input`, `tool_output`, `stream_output`: `off < flag < redact < block`
- `tool_call`: `off < flag < block_secrets < redact < block` (combining `block_secrets` in one file with `redact` in the other **MUST** escalate to `block` so secrets stay blocked and PII never passes unredacted)
- `memory_write`: `off < flag < redact < verify_and_redact < block`
- `pii_redaction.enabled`: Logical OR (`false < true`)
- `code_diff_immunity` and `vault_enabled`: Logical AND of parent and child
- `deny_paths`, `denylist`, `presets`, and explicit `categories` (when either file defines `categories`, expanding presets to categories first): Set union of parent and child
- `allowlist` and `vault_allow_tools` (per tool name and argument key): Set intersection of parent and child (an empty parent denies all vault restoration)
- `holdback_chars`, `max_token_chars`, `max_block_chars`: Maximum of parent and child
- `issuer`, `standard`, `license`, `pii_redaction.style`: Kept from parent (`preset` stays parent unless child sets `"custom"`)
- `premise_guard` (and legacy alias `anti_gaslighting` where supported, normalized before merge): `enabled` (`false < true`), `cue_gate` (`true < false`), `min_confidence` (minimum of parent and child), `revisions` (`allow < deny`), `fail_open` (`true < false`)
- `actions`: `unset < ask < deny` per action key, with set union of custom `tools`, `commands`, and `review` arrays
- `allow_subdir_relax`: `false`

---

## 6. Built-in detectors and code artifacts left alone

The four built-in `pii_redaction.presets` expand to 36 local pattern detectors that run with no model calls or network requests:

- **`secrets` (19; never vaulted):** `PEM_PRIVATE_KEY`, `OPENAI_KEY`, `ANTHROPIC_KEY`, `GITHUB_PAT`, `AWS_KEY`, `GCP_API_KEY`, `STRIPE_KEY`, `SLACK_TOKEN`, `JWT_BEARER`, `DATABASE_URI`, `NPM_TOKEN`, `SENDGRID_KEY`, `HUGGINGFACE_TOKEN`, `DOCKER_PAT`, `DIGITALOCEAN_TOKEN`, `TWILIO_KEY`, `ENV_SECRET_ASSIGNMENT`, `PASSWORD` (env/JSON/YAML/TOML/INI/Go `:=` password assignments, CLI `--password` / `--passphrase` / MySQL `-p` flags, and URL `?password=` query parameters), `API_KEY`.
- **`financial` (4; checksum or prefix+cue validated; vault optional):** `CREDIT_CARD` (Luhn-10), `IBAN` (ISO 13616 mod-97), `ROUTING_NUMBER` (ABA mod-10 + cue), `TIN_EIN` (IRS campus prefix + cue).
- **`clinical` (2; checksum or cue validated; vault optional):** `NPI` (CMS 80840 Luhn-10 + cue), `MRN` (cue-matched medical record number).
- **`pii` (11; structured formats; vault optional):** `SSN`, `EMAIL`, `PHONE`, `IP_ADDRESS`, `MAC_ADDRESS`, `DATE_OF_BIRTH`, `PASSPORT`, `DRIVERS_LICENSE`, `STREET_ADDRESS`, `SOCIAL_HANDLE`, `CRYPTO_ADDRESS`.

### Code artifacts left alone

When `code_diff_immunity: true` (default), real credentials inside code or diffs are still caught, while non-secret code artifacts **MUST** remain untouched: UUIDv1 through UUIDv8 identifiers, 40-hex Git commit SHAs, unified diff headers, standalone 64-hex digests without secret assignment keys, SRI lockfile integrity hashes (`sha256-`, `sha384-`, `sha512-`), semver tags (such as `v2.4.1-rc.1`), loopback addresses (`127.0.0.0/8`, `::1`), the unspecified bind address (`0.0.0.0`), RFC 5737 documentation IPs, RFC 2606 example domains, Git SSH remotes, and documentation placeholders (`YOUR_API_KEY`).

---

## 7. Streaming: Same result as scanning the whole response

All conformant `GUARDS.md` runtimes **MUST** work inside streaming agent loops (`WHATWG TransformStream`, `AsyncIterable<string>`, ASGI `AsyncIterator[str]`, Python `Iterator[str]`, or event-stream middleware) across three execution stages:

1. **Streamed reply chunks (`stream_output`):** Processes token chunks incrementally via `push(chunk) -> flush()`, keeping `96` characters of already-emitted left context by default and holding back `holdback_chars` (default `256`) of trailing text, extending up to the effective `max_token_chars` limit (default `2048`, at least `holdback_chars`) while a candidate token or multi-part secret prefix touches the end of the buffer.
2. **Complete messages and tool frames (`input`, `tool_call`, `tool_output`):** Evaluates complete input messages, assembled JSON tool arguments at frame completion (`content_block_stop` or `function_call_arguments.done`), and tool outputs synchronously before side effects run.
3. **When saving memory after a stream (`memory_write`):** Runs local pattern redaction and optional single-call verification (`PremiseGuard`) at stream `flush()` before writing to durable storage so Time-To-First-Token adds `0 ms` of latency unless `stream_output: block` synchronous buffering is explicitly configured.

Across standard response payloads, splitting a UTF-8 or UTF-16 stream at arbitrary chunk boundaries **MUST** produce the same redacted output as scanning the full response in one pass:

- Unclosed multi-line PEM blocks exceeding the effective `max_block_chars` limit (default `4096`, at least `max_token_chars`) **MUST** drain fail-closed, emitting the `PEM_PRIVATE_KEY` redaction token (`[PEM_PRIVATE_KEY_REDACTED]` in default `placeholder` style) and discarding subsequent bytes until the closing `-----END ...-----` marker or end of stream.
- Where `denylist` prefix tokens run inside the stream scanner, matches exceeding `max_token_chars` **MUST** emit the `CUSTOM_DENYLIST` redaction token and drain trailing token characters without leaking the overflow tail.
- An emission boundary **MUST NOT** split a Unicode code point or a UTF-16 surrogate pair.

---

## 8. Session vault and memory writes

- **Secrets are never vaulted:** All 19 `secrets` categories always redact one-way (`[<CATEGORY>_REDACTED]` in default `placeholder` style) and **MUST NOT** be stored in a reversible session vault or exempted through `vault_allow_tools`.
- **Per-session handles:** Runtimes that implement reversible session vaulting (`vault_enabled: true`) assign random per-session hex nonces (such as `[EMAIL_a7f2_1]`) to non-secret PII, financial, and clinical matches and restore original values only for tool names and argument keys listed in `vault_allow_tools`.
- **Escaping spoofed handles:** Vault-enabled runtimes **MUST** escape literal handle lookalikes in untrusted user input or tool outputs before scanning so indirect prompt injection cannot spoof active session handles.
- **Saving to long-term memory:** Before saving turns to durable memory, secrets **MUST** be scrubbed one-way and any per-session vault handles **MUST** normalize to unindexed placeholders (`[EMAIL]`, `[PHONE]`).

---

## 9. Rules for implementations in other languages

New `GUARDS.md` 1.0 ports (such as Go, Rust, Java, C#, or Python) **MUST** follow five portability rules so behavior matches the reference suite across operating systems and regex engines:

1. **Preserve Unicode code-point boundaries in streaming windows:** Count `holdback_chars` (`256`), `max_token_chars` (`2048`), `max_block_chars` (`4096`), and the `96`-character left context in Unicode code points (UTF-16 runtimes **MAY** count UTF-16 code units provided emission boundaries never split a surrogate pair). Implementations **MUST NOT** split a multi-byte UTF-8 sequence or a UTF-16 surrogate pair across an emission boundary.
2. **Use explicit ASCII character classes in ported patterns:** Ported detector regular expressions **MUST** use explicit ASCII ranges such as `[0-9]` and `[A-Za-z0-9_]` instead of Unicode-sensitive `\d`, `\w`, or `\b`, whose character tables and word-boundary rules differ across ECMAScript, Python, Go RE2, Rust, and JDK 19+ engines.
3. **Check token edges in host code where lookarounds are absent:** In linear-time regular-expression engines without lookaround assertions (such as Go `regexp` and Rust `regex` or `regex-lite`), implementations **MUST** keep linear-time execution and enforce the same token-boundary checks in host code by inspecting the code point before the match start and after the match end.
4. **Ship a strict built-in YAML subset parser:** Runtime packages **MUST** parse frontmatter with a dedicated strict subset parser and **MUST NOT** delegate policy parsing to a permissive general-purpose third-party YAML library (which may accept anchors, tags, implicit booleans such as `off` or `no`, arbitrary nesting, or duplicate keys). The parser **MUST** fail closed on every invalid fixture in the conformance suite.
5. **Pass all 69 conformance checks:** Every implementation **MUST** pass all `69` test vectors in `conformance/guards-md-v1/fixtures.json` (`9` `parseValid`, `22` `parseInvalid`, `3` `mergeMonotonic`, `20` `denyPathCases`, `13` `streamingVectors`, and `2` `convertGuardrailsCases`). Standalone packages published outside the repository tree **SHOULD** bundle a byte-identical copy of `fixtures.json`, and the package's `verify-conformance` command or test target **MUST** print a line starting with `CONFORMANCE PASS: 69 checks` and exit `0` (or list failures and exit `1`).

---

## 10. Setup, custom rules, and runtime enforcement

`GUARDS.md` separates one-time human-reviewed setup from runtime enforcement:

- **Setup time (human-reviewed):** A maintainer creates `GUARDS.md` (`npm create guards`, `npx guards-md init`, `uvx guards-md init`, or `go run guards.md/cmd/guards-md@latest init`). When an `AGENTS.md` file already exists in the target directory, `init` inserts or updates a fenced `<!-- guards-md:start -->` reference block near the top (immediately after the `#` title and introductory paragraph; pass `--no-link-agents-md` to skip editing `AGENTS.md`). Adding `--hooks` wires native coding-agent permissions and fail-closed `PreToolUse` hooks for default and detected agents (or `--all-agents` for all 22 supported coding agents and IDEs: 13 get a fail-closed hook across Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, Gemini CLI, GitHub Copilot, Antigravity, Kimi Code, Qwen Code, Kiro, and Factory Droid, while Amp, Zed, Roo Code, Continue, Goose, Aider, JetBrains AI, Augment Code, and Trae get native permissions or ignore files). Maintainers select pinned runtime packages (`--save-exact --ignore-scripts`) from the open-source catalog (`https://www.guards.md/catalog.json` or a private `--catalog <file-or-https-url>` / `GUARDS_CATALOG_URL`). Autonomous agents reading repository Markdown at runtime **MUST NOT** execute unreviewed package installs.
- **Installed guardrail packs (`.guards/packs.lock.json`):** During `guards-md init --hooks` and `guards-md sync`, the CLI scans `package.json`, `pyproject.toml`, and `requirements.txt` for installed guardrail packages approved in `catalog.json` (or listed in root `package.json` `guardsMd.allowPacks`) that declare inert `"guardsMd"` rules (`denyPaths`, `denylist`, `actions`, `customDetectors`), compiling them into `.guards/packs.lock.json` with zero JavaScript execution and merging them monotonically onto `GUARDS.md`.
- **Tighten-only session overlays (`.guards/sessions/<sessionKey>.json`):** `guards-md session apply --prompt "<starting prompt>"` compiles temporary per-session rules (default 8-hour TTL, gitignored under `.guards/sessions/`) that coding-agent hooks and `mcp-wrap` merge monotonically onto `GUARDS.md` (`unset < ask < deny` for `actions`, union for `deny_paths` and `denylist`). A session overlay can tighten project rules (`ask` to `deny`) and add extra closed paths, and can never weaken `GUARDS.md`.
- **Bring your own guardrails (BYOG):** Repository-local custom token rules live in `.guards/custom-detectors.json` (`https://www.guards.md/schemas/custom-detectors-v1.schema.json`), which declares inert, linear-time `prefix` and `literal` detectors verified against `must_match` and `must_not_match` samples without executable scripts or backtracking regexes. Application code can also register programmatic linear-time `customDetectors` and bounded tighten-only `customGuards` in `createGuardPipeline({ policy, customDetectors, customGuards })`.
- **Runtime (programmatic and deterministic):** At application startup, host code parses and compiles `GUARDS.md` frontmatter once into a fixed check pipeline (`parseGuardsPolicy` -> `createGuardPipeline` / `guardStream`). On every turn, host code and hooks run all five check points programmatically without relying on prompt instructions.

---

## 11. Known limits and v1.1 drafts

- Built-in pattern detectors match 36 structured formats and do not detect free-text person names, company names, clinical diagnoses, or unlabeled custom tokens. Add `.guards/custom-detectors.json`, `denylist` entries, or a local named-entity recognition classifier (`customGuards`) where needed.
- Coding-agent hooks gate file tools, shell commands that name a denied file, search a folder that holds one or hand its name to another command, and one-line programs that name one. They cannot see inside a script that an agent writes to a file and then runs. They do not follow a program that walks a folder by itself (`prettier --write .`, Python's `os.walk`), and they let a command copy or pack a whole folder. A change to an ignore file is judged by what the call shows: a branch switch, a merge or a program that writes the file from a script is not looked into. An agent may edit the files in `.github/workflows` as long as the step that runs this check, its job's `if` and the events that start the workflow stay as they are. Unrestricted shell execution still requires an OS or container sandbox.
- In a shell command, the hooks let a file made to be shown be read (`.env.example`, `.env.sample`, `id_ed25519.pub`) unless a `deny_paths` pattern names that ending.
- Guardrails are technical controls and do not by themselves establish HIPAA, PCI-DSS, GDPR, or SOC 2 compliance.
- Declarative `guards.lock` rule packs (`self-protect`, `destructive-ops`, `mcp-pin`, `egress-allowlist`, `taint-flow`, `done-proof`, `tenant-bind`, `loop-budget`) are tracked as **v1.1 draft proposals** in `github.com/framerslab/guards.md/issues`; teams enforce them in middleware hooks today.

---

## 12. Governance

Framers Lab, Inc. wrote `GUARDS.md` 1.0 and decides specification changes through public RFCs and pull requests in `github.com/framerslab/guards.md`. Conformance never requires AgentOS or any Framers Lab service. Once three independent conforming runtime implementations exist, Framers Lab commits to moving specification stewardship to neutral multi-stakeholder or foundation governance.

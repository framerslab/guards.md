# GUARDS.md 1.0 Specification

- **Status:** Specification 1.0
- **License:** Apache-2.0
- **Steward:** Framers Lab, Inc. (`https://frame.dev`, Los Angeles, California)
- **Canonical URL:** `https://www.guards.md/spec/`
- **Approved Catalog URL:** `https://www.guards.md/catalog.json`
- **Repository:** `https://github.com/framerslab/guards.md`

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in RFC 2119.

---

## 1. The Deterministic Guardrail Axiom

> **A model may answer a question inside a guardrail. Host code decides when to ask, which answers are legal, and what each answer does.**

The defining boundary between **agentic behavior** and **guardrails** is **determinism of outer control flow**. Individual model outputs remain probabilistic. A guardrail pipeline **MAY** call a classifier or LLM-as-a-judge (for example, to check whether a user's claim about a prior agreement contradicts saved records), provided that trusted host code owns the execution graph, authority boundaries, budgets, timeouts, and enforcement actions.

```text
Conformant guardrail (host code owns the arrows):
  event -> Tier-0 rules -> [Bounded Oracle: pass | flag | block] -> fixed reducer -> action + receipt

Non-conformant agentic flow (model owns the arrows):
  goal  -> [model] -> picks tool -> [model] -> picks next step -> ...
```

### 1.1 Seven Normative Invariants

Any runtime claiming conformance with the `GUARDS.md` deterministic control-flow contract **MUST** satisfy all seven invariants:

1. **Complete Mediation:** Host code **MUST** invoke the registered guardrail gate on every protected event at each enabled boundary before irreversible effects occur. Removing every mention of guardrails from prompts **MUST NOT** change which checks run.
2. **Closed Acyclic Graph:** Guard nodes, ordering, routing predicates, transitions, and termination bounds **MUST** be fixed at policy load and acyclic. For a fixed policy, input, configuration, and recorded oracle verdicts, replay **MUST** produce the identical enforcement decision and execution trace.
3. **Bounded Oracle Contract (LLM-as-a-Judge):** An optional classifier or LLM-as-a-judge node **MUST** run with a fixed invocation budget (default `maxCalls = 1`), pinned model identifier, input/output byte caps, and a hard wall-clock deadline. An oracle **MUST NOT** be granted tool definitions (`tools: []`), filesystem or network side-effect authority, memory write access, or the ability to invoke downstream agents or additional checks.
4. **Closed Verdict Schema and Declared Failure:** An oracle **MUST** return only schema-validated enumerated values (for example `supported | contradicted | unknown` or `allow | flag | redact | block`). Unknown keys, parse errors, refusals, output overflows, and timeouts **MUST** map deterministically to a declared failure policy (`block`, `decline_write`, or explicit `degraded_flag`) configured before execution. Late responses after deadline expiration **MUST** be discarded.
5. **Monotonic Tightening:** Later gates, child directory policies, and Tier-1/Tier-2 oracles **MUST NOT** weaken an earlier Tier-0 restriction. An oracle verdict can never authorize a secret blocked or redacted by Tier-0. Applicability gates (such as cue matching) act strictly as deterministic routing predicates and **MUST** log skipped evaluations explicitly (`skipped: cue_miss`).
6. **Policy Isolation:** Policy **MUST** load from a trusted, immutable source revision and carry a cryptographic hash. User prompts, retrieved documents, and tool outputs **MUST** be treated strictly as delimited data and **MUST NOT** alter the active policy hash or grant exemptions.
7. **Privacy-Preserving Receipt per Gate:** Every gate invocation **MUST** emit a structured receipt recording policy hash, boundary, executed or skipped nodes, verdict, latency, and whether a failure fallback triggered. Receipts **MUST NOT** contain raw secret or PII values.

### 1.2 Non-Conformant Patterns (Agentic Degradation Traps)

The following patterns violate the axiom and **MUST NOT** be represented as conformant guardrails:

- **Unbounded critique-and-retry loops:** Feeding judge feedback back to the agent in an open loop (`while (!approved)`) converts enforcement into an agentic negotiation loop.
- **Investigating judges:** Giving a judge search, web, or database tools turns the judge into a sub-agent. Host code **MUST** fetch bounded evidence deterministically before calling the oracle.
- **Routing or authoring judges:** Allowing an oracle to return `next_policy`, custom code, or unvalidated replacement text delegates control flow to the model.
- **Pre-scrub cloud leakage:** Sending raw prompts or diffs to a remote judge before running local Tier-0 secret scrubbing leaks credentials to third-party APIs.
- **Silent fail-open on high-severity boundaries:** High-severity secret, path, and tool-call gates **MUST** fail closed on timeout, parse error, or hook crash.

---

## 2. Two-Plane Repository Architecture (`AGENTS.md` + `GUARDS.md` + `llms.txt`)

| File | Plane | Consumer | Authority |
| --- | --- | --- | --- |
| `llms.txt` | Discovery | Agents & crawlers | Advisory documentation index |
| `AGENTS.md` | Instructions | Coding agents & humans | Advisory workflow rules; forbids policy edits and unapproved installs |
| `GUARDS.md` | Policy | Deterministic hooks, SDK middleware, CI | Enforced by host code |

`AGENTS.md` **MUST NOT** instruct an autonomous coding agent to run `npm install`, `npx`, or unpinned remote scripts. Package installation and hook activation are human or CI bootstrap actions gated by lockfile review.

---

## 3. File Layout and Strict Parsing (`guards_spec: "1.0"`)

A conformant `GUARDS.md` file begins with UTF-8 YAML frontmatter delimited by `---` lines. Markdown below the closing `---` is advisory rationale for humans and coding agents.

Parsers **MUST** fail closed on:
- Missing or unclosed `---` frontmatter delimiters
- Unsupported `guards_spec` version (must equal `"1.0"`)
- Duplicate keys or unknown top-level / nested keys (typos such as `toolcall: block` **MUST** raise a parse error so weaker defaults cannot take effect)
- Prototype-pollution keys (`__proto__`, `prototype`, `constructor`)
- Unsupported enum values for `mode` (`enforce`, `dry-run`) or any boundary action

### Supported Frontmatter Fields (v1.0)

- `guards_spec` (required string): `"1.0"`
- `mode` (optional string): `"enforce"` (default) or `"dry-run"`
- `preset` (optional string): `"coding-agent"` (default), `"support-vault"`, `"clinical-building-block"`, or `"custom"`
- `issuer`, `standard`, `license` (optional strings): Document metadata fields
- `allow_subdir_relax` (optional boolean): `false` (default)
- `boundaries` (object): `input`, `tool_call`, `tool_output`, `stream_output`, `memory_write`
- `pii_redaction` (object): `enabled`, `presets` (`secrets`, `pii`, `financial`, `clinical`), `categories` (explicit subset of the 35 Tier-0 detectors), `style` (`placeholder`, `indexed-placeholder`, `mask`, `hash`, `category-tag`), `code_diff_immunity`, `holdback_chars` (`64..1024`, default `256`), `max_token_chars` (`64..16384`, default `2048`), `max_block_chars` (`256..65536`, default `4096`), `vault_enabled`, `vault_allow_tools`, `deny_paths`, `allowlist`, `denylist`
- `premise_guard` (object): `enabled`, `cue_gate`, `min_confidence` (`0..1`), `revisions` (`"allow"` or `"deny"`), `fail_open`

---

## 4. Five Runtime Boundaries and Monotonic Subdirectory Inheritance

Subdirectory files (such as `packages/payments/GUARDS.md`) merge with ancestor files up to the repository root. When `allow_subdir_relax` is `false` (the default), merging **MUST** be strictly monotonic:

- `mode`: `dry-run < enforce`
- `input`, `tool_output`, `stream_output`: `off < flag < redact < block`
- `tool_call`: `off < flag < block_secrets < redact < block`
- `memory_write`: `off < flag < redact < verify_and_redact < block`
- `deny_paths`, `denylist`, `presets`: Set union of parent and child
- `allowlist`, `vault_allow_tools`: Set intersection of parent and child (empty parent denies all vault restoration)
- `holdback_chars`, `max_token_chars`, `max_block_chars`: Maximum of parent and child
- `allow_subdir_relax`: Logical AND of parent and child

File-tool path guards **MUST** canonicalize paths with symlink resolution (`realpath`) before matching `deny_paths` globs so symlinks inside the workspace cannot escape restrictions.

---

## 5. Built-In Tier-0 Presets (35 Categories) and Code-Artifact Immunity

The four built-in `pii_redaction.presets` expand to 35 deterministic pattern categories:

- **`secrets` (18, non-vaultable):** `PEM_PRIVATE_KEY`, `OPENAI_KEY`, `ANTHROPIC_KEY`, `GITHUB_PAT`, `AWS_KEY`, `GCP_API_KEY`, `STRIPE_KEY`, `SLACK_TOKEN`, `JWT_BEARER`, `DATABASE_URI`, `NPM_TOKEN`, `SENDGRID_KEY`, `HUGGINGFACE_TOKEN`, `DOCKER_PAT`, `DIGITALOCEAN_TOKEN`, `TWILIO_KEY`, `ENV_SECRET_ASSIGNMENT`, `API_KEY`.
- **`financial` (4, vaultable):** `CREDIT_CARD` (Luhn), `IBAN` (mod-97), `ROUTING_NUMBER` (ABA checksum), `TIN_EIN`.
- **`clinical` (2, vaultable):** `NPI` (Luhn + cue), `MRN` (cue).
- **`pii` (11, vaultable):** `SSN`, `EMAIL`, `PHONE`, `IP_ADDRESS`, `MAC_ADDRESS`, `DATE_OF_BIRTH`, `PASSPORT`, `DRIVERS_LICENSE`, `STREET_ADDRESS`, `SOCIAL_HANDLE`, `CRYPTO_ADDRESS`.

When `code_diff_immunity: true` (default), Tier-0 **MUST** leave UUIDv1-v8 identifiers, 40-hex Git commit SHAs, unified diff headers, standalone 64-hex digests without secret assignment keys, SRI lockfile integrity hashes (`sha256-`, `sha384-`, `sha512-`), semver tags, loopback and RFC 5737 documentation IPs, RFC 2606 example domains, Git SSH remotes, and docs placeholders (`YOUR_API_KEY`) untouched.

---

## 6. Streaming-First Lifecycle and Partition-Equivalence Contract

All conformant `GUARDS.md` guardrails **MUST** be compatible with streaming agent loops (`WHATWG TransformStream`, `AsyncIterable<string>`, ASGI `AsyncIterator[str]`, or event-stream middleware) through three boundary-specific execution modes:

1. **Sliding-Window Chunk Transform (`stream_output`):** Processes token chunks incrementally via `push(chunk) -> flush()`, retaining at least 96 characters of emitted left context and holding back `holdback_chars` (default `256`) of trailing text, extending up to `max_token_chars` (default `2048`) when an active token or multi-part secret anchor touches the right edge.
2. **Assembled Frame Gate (`input`, `tool_call`, `tool_output`):** Evaluates complete input messages, assembled JSON tool arguments at frame completion (`content_block_stop` / `function_call_arguments.done`), and tool outputs synchronously before side effects execute.
3. **Post-Stream Commit Tee (`memory_write`):** Runs Tier-0 redaction and optional bounded single-shot verification (`PremiseGuard`) at stream `flush()` before durable memory persistence so Time-To-First-Token incurs zero added latency unless `stream_output: block` synchronous hold is explicitly configured.

A conformant streaming redactor wrapping arbitrary UTF-8/UTF-16 chunk splits **MUST** produce the same redacted output as scanning the entire response in one pass:

- Drain oversized unclosed PEM blocks fail-closed once they reach `max_block_chars` (default `4096`), emitting `[PEM_PRIVATE_KEY_REDACTED]` and discarding bytes until the closing marker or EOF.
- Never split a UTF-16 surrogate pair across an emission boundary.

---

## 7. Session Vault and Memory-Write Invariants

- **Secrets are never vaulted:** All 18 credential categories always emit one-way `[<CATEGORY>_REDACTED]`.
- **Per-session handles:** Vaulted PII uses random per-session hex nonces (such as `[EMAIL_a7f2_1]`) and restores only for explicit allowlisted tool names and argument keys.
- **Untrusted handle escaping:** Literal handle lookalikes in user input or tool outputs **MUST** be escaped before scanning so indirect prompt injection cannot spoof active handles.
- **Unindexed persistence:** Before saving turns to long-term memory, secrets are scrubbed and session handles normalize to unindexed placeholders (`[EMAIL]`, `[PHONE]`).

---

## 8. Two-Phase Lifecycle and Approved Guardrails Catalog

`GUARDS.md` separates **Phase 1 (One-Time Setup)** from **Phase 2 (Programmatic Deterministic Runtime)**:

- **Phase 1 (Setup Time, Human-Reviewed):** A maintainer (or a coding agent instructed during setup, subject to human lockfile and diff review) initializes `GUARDS.md`, links `AGENTS.md`, installs native coding-agent permissions and fail-closed `PreToolUse` hooks (`npx guards-md init --hooks`), and selects runtime packages from the official **Framers Lab Approved Guardrails Catalog** (`https://www.guards.md/catalog.json` / `npx guards-md catalog`) using pinned versions (`--save-exact --ignore-scripts`). Autonomous agents reading repository Markdown at runtime **MUST NOT** execute unreviewed package installs.
- **Phase 2 (Runtime, Programmatic and Deterministic):** At application startup, host code compiles `GUARDS.md` YAML frontmatter once into a deterministic state machine (`parseGuardsPolicy` -> `createGuardPipeline` / `guardStream`). On every turn, host code mediates all five boundaries programmatically without relying on prompt adherence.

---

## 9. Known Limitations and v1.1 Draft Scope

- Deterministic Tier-0 rules do not detect unstructured free-text person names, company names, clinical diagnoses, or bare unlabeled custom tokens. Layer a local Tier-1 NER classifier or explicit `denylist` where required.
- File-tool hooks protect file tools; arbitrary shell execution still requires an OS or container sandbox.
- Guardrails are technical controls and do not by themselves establish HIPAA, PCI-DSS, GDPR, or SOC 2 compliance.
- Declarative `guards.lock` rule packs (`self-protect`, `destructive-ops`, `mcp-pin`, `egress-allowlist`, `taint-flow`, `done-proof`, `tenant-bind`, `loop-budget`) are tracked as **v1.1 draft proposals**; teams enforce them programmatically via middleware hooks today.

---

## 10. Governance and Neutrality Commitment

Framers Lab, Inc. wrote `GUARDS.md` 1.0 and decides specification changes through public RFCs and pull requests in `github.com/framerslab/guards.md`. Normative conformance never requires AgentOS or any Framers Lab service. Once three independent conforming runtime implementations exist, Framers Lab commits to transitioning specification stewardship to neutral multi-stakeholder or foundation governance.

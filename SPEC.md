# GUARDS.md 1.0 Specification

- **Status:** Specification 1.0
- **License:** Apache-2.0
- **Steward:** Framers Lab, Inc. (`https://frame.dev`, Los Angeles, California)
- **Canonical URL:** `https://www.guards.md/spec/`
- **Approved Catalog URL:** `https://www.guards.md/catalog.json`
- **Repository:** `https://github.com/framerslab/guards.md`

`GUARDS.md` is a Markdown file at the root of a repository that defines which files an AI agent cannot read, which actions wait for a person's yes or are refused, and what data host code redacts or blocks across prompts, tool calls, tool output, streamed responses, and memory writes.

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
- `actions` (optional object, default `{}`): Actions that wait for a person's yes, or that an agent may not do. What a program does with them is in [section 4.1](#41-rules-for-actions).
  - Each key is one of the seven built-in names `send_email`, `send_message`, `post_public`, `deploy`, `publish_package`, `spend_money` and `delete_data`, or a name of your own. Upper and lower case differ, so `Deploy` is a name of your own.
  - The value of a built-in name is `"ask"` or `"deny"`, or an object. A name of your own always has an object.
  - The object holds `decision` (required, `"ask"` or `"deny"`) and the lists `tools`, `commands` and `review`, whose entries are non-empty strings. A name of your own needs an entry in `tools` or in `commands`. A built-in name with `decision` alone is the same as its short form.
  - A list stands on one line in `[ ]`, or below its key with each entry behind `- `, indented by 4 or 6 spaces. An object on one line (`{ decision: ask }`) is an error.

```yaml
actions:
  publish_package: ask
  delete_data: deny
  refunds:
    decision: ask
    tools: ["mcp__shop__refund_order"]
    commands: ["shop refunds create"]
    review: ["amount", "customer"]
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

## 4.1 Rules for actions

An action is something an agent does outside the files of a project. It sends a mail, publishes a package, deploys, pays, or deletes data. `actions` names the ones that wait for a person's yes (`ask`) and the ones that are refused (`deny`).

```yaml
actions:
  publish_package: ask
  deploy: ask
  delete_data: deny
```

With these lines `npm publish` waits for a yes, `psql -c "DROP TABLE users"` is refused, and `npm test` runs. "The reference check" below is the one that `npx guards-md init --hooks` sets up.

### The seven built-in names

| Name | What it covers | Examples |
| --- | --- | --- |
| `send_email` | A mail that goes out, also a reply, a forwarded mail and a draft that is sent | `mail -s Hello a@example.com`, a POST to `https://api.resend.com/emails`, the tool `mcp__gmail__send_email` |
| `send_message` | A message in a chat, or an SMS | a POST to `https://hooks.slack.com/services/...`, the tool `mcp__slack__post_message` |
| `post_public` | Something for others to read: a post in a social network, and on GitHub or GitLab an issue, a pull request, a comment, a release, a gist or a public repository | `gh pr create`, `gh issue comment 5 --body "Fixed"`, the tool `mcp__linkedin__create_post` |
| `deploy` | A change to what runs on a host, in a cluster or in the cloud, with many tools also rolling it back or taking it down | `vercel --prod`, `kubectl apply -f app.yml`, `terraform destroy` |
| `publish_package` | A new version in a package registry or an image registry, or a release on GitHub | `npm publish`, `docker push example/app`, `gh release create v1.2.0` |
| `spend_money` | A charge, a refund, a payout, a subscription, a domain, a rented server | `stripe charges create --amount=500`, `vercel domains buy example.com`, the tool `create_refund` |
| `delete_data` | Databases, tables, rows, buckets, volumes and repositories that are deleted or emptied | `psql -c "DROP TABLE users"`, `aws s3 rm s3://backups --recursive`, `docker volume rm data` |

One call can belong to two names. `gh release create v1.2.0` belongs to `publish_package` and to `post_public`.

The table says what each name is about. What counts is in [docs/actions.md](./docs/actions.md), which lists every command, web address and tool name that the reference check covers, and how it reads them. An implementation of the built-in names **SHOULD** cover the same ones, and **MUST** say which of them it leaves out.

### `ask` and `deny`

- `deny` refuses the call. `ask` holds the call until a person has answered, and only a yes lets it run.
- A program that applies `actions` **MUST** judge each tool call before it runs. `boundaries.tool_call: off` does not switch `actions` off.
- Where nobody can be asked, `ask` **MUST** refuse the call.
- There is no `allow`. A call that no rule covers is not approved by that. The other checks and the agent's own permission prompts decide about it, as they do without `actions`.
- When several rules cover a call, a refusal wins over a question. Between equal rules the first one in the file gives the reason. Nobody is asked about a call that another check refuses, for example because it opens a closed file.
- A call is judged as a whole. When a rule covers one command in a line, the whole line is refused or waits. A question names one rule, also when the line holds two actions, as in `npm publish && vercel --prod`, and a yes lets the whole line run.
- The answer names the action and the command or tool, and a question about a tool also names the fields of the call. An answer **MUST NOT** hold a secret. The reference check takes keys and passwords out and shows at most 120 characters of a command.
- A yes counts for the one call that was shown. The reference check keeps no yes and asks again the next time.
- In `mode: dry-run` nothing is refused and nobody is asked. The program only reports which rule covers the call.

### What goes through

- **Reading:** `gh pr view 5`, `kubectl get pods`, and a tool whose name begins with a word such as get, list, read or search.
- **Drafts:** `gh release create v1.2.0 --draft`, and a tool such as `create_draft`. To send a draft is an action. So is `gh pr create --draft`, because others can read that pull request.
- **Plans and dry runs:** `terraform plan` and `npm publish --dry-run`. A dry run goes through only where the table in docs/actions.md names its flag, and only when the line does not take it back. `npm publish --dry-run=false` is a real run. `vercel deploy --dry-run` counts as a deployment, because the table has no such flag for it.
- **What the list leaves out:** a command that is not in docs/actions.md goes through, also when it belongs to a name by its meaning. `npm unpublish`, `gh release delete` and `aws ec2 terminate-instances` are such commands.
- **What is not looked into:** a script, a make target or a script in `package.json` (`./release.sh`, `make deploy`, `npm run release`), a `git push` or a workflow run that deploys elsewhere, a file with SQL, a command for another computer (`ssh host "npm publish"`), and a tool whose name does not say what it does.
- **Files of the project:** `rm -rf dist` is not `delete_data`.

A rule of your own can name any of these.

### How a call is read

- The command line of a call is the text that its tool runs. In a tool that is no shell, it is the text in the field `command`, `CommandLine`, `command_line`, `cmd` or `script`. When patch, edit or replace stands in the tool's name, such a field is text and no command. Several command lines in one call are read one by one.
- Every simple command in a line is judged: behind `;`, `&&`, `||`, `|` and a new line, in `$( )`, backticks, `( )` and `{ }`, and in `if` and loops. So is a command that another one starts, for example behind `sudo`, `npx`, `sh -c`, `xargs`, `find -exec` and `docker exec`.
- A variable is filled in when the same line sets it to a plain text, so `P=publish; npm $P` counts. Any other variable is unknown, and `npm $P` alone goes through.
- Text is no command. `echo npm publish` goes through. `echo "npm publish" | bash` counts, because a shell runs the text.
- A web address counts when the call sends something there. SQL counts when it goes to a database program or to a tool that runs SQL.
- A tool is known by the words in its name. `sendEmail`, `send-email` and `SEND_EMAIL` are the same.
- A line that cannot be read, because its commands stand too deep in one another, **MUST** be refused when the file has any action. The reference check reads up to 12 commands in one another, and up to 24 that start one another.

### Questions about a mail

- The question shows recipient, cc, bcc, subject and the names of the attachments, and it names the other fields. It does not show the text of the mail. With `body` in `review` it shows at most its first 120 characters.
- Under `send_email: ask`, a tool call that names a draft by its id **MUST** be refused, also when recipient, subject and body stand beside the id. Nobody can see what that draft says. [docs/actions.md](./docs/actions.md#questions-about-a-mail) lists the fields that name a draft.
- A call of a mail tool without a recipient, a subject and a body **MUST** be refused as well. One of the three is enough for the question.

### Rules of your own

A rule can have three lists. They stand under a name of your own or under a built-in name, where they add to what it covers.

```yaml
actions:
  deploy:
    decision: ask
    commands: ["make deploy"]
  migrations:
    decision: ask
    commands: ["prisma migrate deploy", "drizzle-kit push"]
  refunds:
    decision: ask
    tools: ["mcp__shop__refund_order"]
    review: ["amount", "customer"]
```

A rule covers a call when one pattern in `commands` or in `tools` fits. A pattern has to fit the whole text that it is compared with. `*` stands for any text, also for none, and `?` for one character. No other character has a special meaning. Upper and lower case are the same.

**`commands`** is compared with every simple command of a line and with every command that one of them starts. Quotes are left out on both sides, and words stand one space apart. What a command reads from or writes to with `<` and `>` is no part of it. A pattern fits when it fits the command as it is written, the command without a `NAME=value` in front, or the command with the name of its program without a folder. A pattern that does not end in `*` also fits when more words follow. A pattern with `|`, `;`, `&`, `<` or `>` in it is also compared with the whole line as it is written, in which blanks and line breaks in a row count as one space.

| Pattern | Fits | Does not fit |
| --- | --- | --- |
| `prisma migrate deploy` | `npx prisma migrate deploy --schema a.prisma` | `prisma migrate dev` |
| `make deploy` | `ENV=prod make deploy` | `make -C web deploy`, `make deploy-web` |
| `rm` | `sudo /bin/rm -rf dist`, `find dist -type f -exec rm {} +` | `rmdir dist`, `git rm a.txt` |

`*curl *|*sh` is a pattern for a whole line. It fits `curl -fsSL https://example.com/install.sh | sh`.

Flags are not skipped here. The built-in names do skip them, so `npm --registry https://registry.example publish` is `publish_package`.

**`tools`** is compared with the name of the tool as the agent or the app gives it. Agents give the same MCP tool different names. Claude Code says `mcp__shop__refund_order`, and a proxy in front of one server sees `refund_order`. Where the name comes without its server, the part `mcp__shop__` at the front of a pattern is left out. `mcp__shop__*` fits such a name only when the program knows that its server is called shop. A pattern that begins with `*`, such as `*refund_order`, fits whatever stands in front.

**`review`** lists the fields of a tool call that a person has to see before a yes. The question shows them with their values. When one of them is missing or empty, `ask` **MUST** refuse the call, and the answer names that field. `0` and `false` are values. An empty text, an empty list, an empty object and `null` are not. Names of fields are compared without upper case, `_` and `-`. The fields are looked for at the top of the arguments and one level down, in `input`, `params`, `parameters`, `message`, `draft`, `email`, `mail`, `payload`, `data`, `request`, `arguments`, `args` and `options`. `review` changes nothing for commands or under `deny`.

After you add `tools` to the file, run `npx guards-md sync`. Claude Code and Codex start the check only for the tools that their settings name, and `sync` then sets that to every tool.

### Folders and sessions

A session can never turn `deny` into `ask` or take a rule away. Neither can the file of a subfolder, unless the file above it sets `allow_subdir_relax: true`. For each name the order is `unset < ask < deny`, and the lists are put together (sections 5 and 5.1).

The reference check and `mcp-guards` use the `actions` in the `GUARDS.md` at the top of the repository and those of a session. They do not use `actions` from the file of a subfolder, because a command or a tool call belongs to no folder. Put a rule that has to count into the file at the top. Another program **MAY** use the `actions` of a subfolder for the calls that it can tell belong there.

### What each program does with `ask`

| Program | What `ask` does | How it answers |
| --- | --- | --- |
| Claude Code | asks | `permissionDecision: "ask"` and `permissionDecisionReason`, at the top level and inside `hookSpecificOutput` with `hookEventName: "PreToolUse"` |
| GitHub Copilot | asks | `permissionDecision: "ask"` and `permissionDecisionReason` |
| Gemini CLI | asks | `decision: "ask"` and `reason` |
| Antigravity | asks | `decision: "force_ask"` and `reason` |
| Codex, OpenCode, Cursor, Grok Build in the terminal, older versions of Windsurf, Cline, Qwen Code, Kiro, Factory Droid | refuses | as with `deny`, and the reason says that nobody can be asked |
| `mcp-guards` from npm | refuses | a tool result with `isError: true`, or the JSON-RPC error `-32002` with `--jsonrpc-errors` |
| `guards-sdk` | hands the question to the app | `guardToolCall` returns `allowed: false`, `actionDecision: "ask"`, the question in `error` and the arguments in `args`. After a yes the app calls the tool with those `args`. |

With `GUARDS_NON_INTERACTIVE=1` in the environment the check and `guards-sdk` refuse instead of asking. Set it where nobody watches.

### A file with a mistake

An unknown name in the short form, `allow`, an unknown key in a rule, a rule without `decision` and a name that stands there twice are errors (section 3). A program that applies `actions` **MUST NOT** go on without the rules in that case. The reference check refuses every call until a person has corrected the file. `mcp-guards` does not start, and `parseGuardsPolicy` throws.

A check from before version 1.5.0 does not know the key `actions` and refuses every call, until `npx guards-md sync` has renewed it.

### Programs that do not apply `actions`

- A library that only reads the file **MUST** check `actions` like every other setting, **MUST** hand the rules over as data, and **MUST** say in its documentation that it stops no call because of them. The libraries for languages other than JavaScript do this.
- A program that decides about calls itself and does not apply `actions` **MUST NOT** run with a file that has any. The Rust program `mcp-guards` ends with exit code `1` and names `npx mcp-guards`.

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
- `actions`: `unset < ask < deny` for each name, and set union of its `tools`, `commands`, and `review`
- `allow_subdir_relax`: `false`

---

## 5.1 Rules for one session

A session file adds rules to `GUARDS.md` for some hours, without a change to that file. It can close more files, refuse more words and add actions. It can never open a file or let a call through that `GUARDS.md` refuses.

```json
{
  "version": "1.0",
  "sessionId": "active",
  "createdAt": "2026-12-31T18:00:00.000Z",
  "expiresAt": "2027-01-01T02:00:00.000Z",
  "denyPaths": ["**/invoices/**", "**/invoices"],
  "denylist": [],
  "actions": { "deploy": "deny" }
}
```

### Where the files lie

- `.guards/sessions/active.json`, in the folder of the `GUARDS.md` at the top, counts for every agent session in that checkout.
- `.guards/sessions/<id>.json` counts for the session with that id, together with `active.json`. Every character of the id that is no ASCII letter, no digit and none of `.`, `_` and `-` is written as `_` in the file name. Dots at its front become one `_`, and the name ends after 120 characters. A file with any other name counts for nobody else.
- The id comes from the call, in the field `session_id`, `sessionId`, `conversation_id` or `conversationId` of what the agent hands to its check, and from the environment variables `GUARDS_SESSION_ID`, `CLAUDE_CODE_SESSION_ID` and `AGY_CONVERSATION_ID`. Each id that is there counts. A call without one is held to `active.json` alone.

### What stands in a file

A session file is JSON with these keys. Each of them may be left out, and any other key is an error.

| Key | Value |
| --- | --- |
| `version` | `"1.0"` |
| `sessionId`, `createdAt` | Texts for whoever reads the file. Its name alone decides which session it counts for. |
| `expiresAt` | When the rules end, as an ISO 8601 time with its zone. Without it they count until a person ends them. |
| `denyPaths` | A list of patterns, read like `deny_paths`. The spelling `deny_paths` means the same. No entry is empty or longer than 2048 characters. |
| `denylist` | A list of words, as in `pii_redaction.denylist`, with the same limits for an entry. A word longer than `max_token_chars` in `GUARDS.md` has no effect. |
| `actions` | Rules as in section 3, written in JSON |

### How the rules count

- `denyPaths` and `denylist` are added to the lists in `GUARDS.md`. For `actions` the order is `unset < ask < deny`, as in section 5. Every other setting stays as it is in `GUARDS.md`, also `mode` and `boundaries`. So where `GUARDS.md` has `tool_call: off`, the files and words of a session are not refused, and its actions are.
- A program that applies session rules **MUST** read the files again at every call. So rules that begin or end while an agent works count from its next call on.
- After `expiresAt` a file counts for nothing. `guards-md session apply` sets eight hours, or what `--ttl-minutes` says, from 1 to 43200 (thirty days). To apply again adds rules and never brings the end nearer. Nothing ends when a chat or an agent is closed.

### A file that cannot be used

A session file that is there and cannot be used **MUST** stop every call of the sessions it counts for, because nobody can tell what it was to refuse. A file cannot be used when one of these is true:

- It is not JSON, or it holds no object.
- It has an unknown key, or a `version` other than `"1.0"`.
- `expiresAt` is no date, a value has the wrong type, or a list has an entry that is empty or too long.
- `actions` has a mistake in it.
- It is larger than 64 KB, it is a link, or its folder is a link that leads out of the project.

A file whose time is over is not judged further.

In `mode: dry-run` the calls go through, and the program reports the file. `npx guards-md session clear`, run by a person, takes the file away.

### Who applies them

- The reference check does, in each agent that has one. So do `mcp-guards` from npm and the command `guards-md gate`. `mcp-guards` learns the id of a session only from the environment.
- `guards-sdk` does not read session files by itself. An app can do it with `sessionInForce` and `mergeSessionOverlay`.
- The libraries for other languages, the Rust programs and agents without a check do not read them.
- Git hooks do not apply them, because a commit may be a person's own.
- They count in one checkout. `guards-md session apply` writes `sessions/` into `.guards/.gitignore`, so a clone and another worktree do not have them.
- Only a person ends a session before its time. A program that applies session rules **MUST** refuse a call that writes into a session file or deletes it, as it does for `GUARDS.md` (section 4). The reference check also refuses `guards-md session clear` to an agent. It lets `guards-md session apply` through, which only adds rules. It does not look into a script that the agent writes and then runs.
- Another program that writes session files **SHOULD** keep them out of git too. It **SHOULD** put a new file in place in one step, because a check that finds half a file stops the call.

How a sentence such as "Do not deploy, and keep invoices/ closed" becomes rules is not part of this specification. `guards-md session apply` reads it by its words, in English and without a model, and prints what it did not understand.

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
5. **Pass all 82 conformance checks:** Every implementation **MUST** pass all `82` test vectors in `conformance/guards-md-v1/fixtures.json` (`13` `parseValid`, `30` `parseInvalid`, `4` `mergeMonotonic`, `20` `denyPathCases`, `13` `streamingVectors`, and `2` `convertGuardrailsCases`). Standalone packages published outside the repository tree **SHOULD** bundle a byte-identical copy of `fixtures.json`, and the package's `verify-conformance` command or test target **MUST** print a line starting with `CONFORMANCE PASS: 82 checks` and exit `0` (or list failures and exit `1`).

---

## 10. Setup, custom rules, and runtime enforcement

`GUARDS.md` separates one-time human-reviewed setup from runtime enforcement:

- **Setup time (human-reviewed):** A maintainer creates `GUARDS.md` (`npm create guards`, `npx guards-md init`, `uvx guards-md init`, or `go run guards.md/cmd/guards-md@latest init`). When an `AGENTS.md` file already exists in the target directory, `init` inserts or updates a fenced `<!-- guards-md:start -->` reference block near the top (immediately after the `#` title and introductory paragraph; pass `--no-link-agents-md` to skip editing `AGENTS.md`). Adding `--hooks` sets up the check in Claude Code, Codex and OpenCode and in the other agents that are found in the project or on the computer, or in all 20 with `--all-agents`: 13 run a check before each call (Claude Code, Codex, OpenCode, Cursor, Grok Build in the terminal, older versions of Windsurf, Cline, Gemini CLI, GitHub Copilot, Antigravity, Qwen Code, Kiro, Factory Droid), and 7 have only an ignore list or a setting of their own (Roo Code, Continue, Goose, Aider, Zed, JetBrains AI Assistant, Augment). Maintainers select pinned runtime packages (`--save-exact --ignore-scripts`) from the open-source catalog (`https://www.guards.md/catalog.json` or a private `--catalog <file-or-https-url>` / `GUARDS_CATALOG_URL`). Autonomous agents reading repository Markdown at runtime **MUST NOT** execute unreviewed package installs.
- **Session rules:** `guards-md session apply --prompt "<what the agent must not do>"` adds rules for a limited time. `status` shows what is in force, `clear` ends the rules, and `promote` prints the lines that put them into `GUARDS.md` for good and changes nothing itself. The files and how they count are in [section 5.1](#51-rules-for-one-session).
- **Bring your own guardrails (BYOG):** Repository-local custom token rules live in `.guards/custom-detectors.json` (`https://www.guards.md/schemas/custom-detectors-v1.schema.json`), which declares inert, linear-time `prefix` and `literal` detectors verified against `must_match` and `must_not_match` samples without executable scripts or backtracking regexes. Application code can also register programmatic linear-time `customDetectors` and bounded tighten-only `customGuards` in `createGuardPipeline({ policy, customDetectors, customGuards })`.
- **Runtime (programmatic and deterministic):** At application startup, host code parses and compiles `GUARDS.md` frontmatter once into a fixed check pipeline (`parseGuardsPolicy` -> `createGuardPipeline` / `guardStream`). On every turn, host code and hooks run all five check points programmatically without relying on prompt instructions.

---

## 11. Known limits and v1.1 drafts

- Built-in pattern detectors match 36 structured formats and do not detect free-text person names, company names, clinical diagnoses, or unlabeled custom tokens. Add `.guards/custom-detectors.json`, `denylist` entries, or a local named-entity recognition classifier (`customGuards`) where needed.
- Coding-agent hooks gate file tools, shell commands that name a denied file, search a folder that holds one or hand its name to another command, and one-line programs that name one. They cannot see inside a script that an agent writes to a file and then runs. They do not follow a program that walks a folder by itself (`prettier --write .`, Python's `os.walk`), and they let a command copy or pack a whole folder. A change to an ignore file is judged by what the call shows: a branch switch, a merge or a program that writes the file from a script is not looked into. An agent may edit the files in `.github/workflows` as long as the step that runs this check, its job's `if` and the events that start the workflow stay as they are. Unrestricted shell execution still requires an OS or container sandbox.
- `actions` goes by the command line of a call and by the name of its tool. A script that deploys, and a tool whose name does not say what it does, go through. [docs/actions.md](./docs/actions.md#what-goes-through) lists what else does.
- In a shell command, the hooks let a file made to be shown be read (`.env.example`, `.env.sample`, `id_ed25519.pub`) unless a `deny_paths` pattern names that ending.
- Guardrails are technical controls and do not by themselves establish HIPAA, PCI-DSS, GDPR, or SOC 2 compliance.
- Declarative `guards.lock` rule packs (`self-protect`, `destructive-ops`, `mcp-pin`, `egress-allowlist`, `taint-flow`, `done-proof`, `tenant-bind`, `loop-budget`) are tracked as **v1.1 draft proposals** in `github.com/framerslab/guards.md/issues`; teams enforce them in middleware hooks today.

---

## 12. Governance

Framers Lab, Inc. wrote `GUARDS.md` 1.0 and decides specification changes through public RFCs and pull requests in `github.com/framerslab/guards.md`. Conformance never requires AgentOS or any Framers Lab service. Once three independent conforming runtime implementations exist, Framers Lab commits to moving specification stewardship to neutral multi-stakeholder or foundation governance.

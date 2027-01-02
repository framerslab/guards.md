# GUARDS.md 1.1

- **Status:** 1.1, 1 January 2027. It adds [rules for actions](#10-rules-for-actions-11) to 1.0, which is final. A file that says `"1.0"` means what it has always meant
- **License:** Apache-2.0
- **Steward:** Framers Lab, Inc. (`https://frame.dev`)
- **This page:** `https://www.guards.md/spec/`
- **Repository:** `https://github.com/framerslab/guards.md`

`GUARDS.md` is a file in a repository. It says which files an AI agent can't open, which actions are refused or wait for a person, and what happens to keys, passwords and personal data in what the agent sends and gets. A program reads the first part and holds to it, whatever the agent was told. People and the agent read the rest.

This is version 1.1. It adds rules for actions, and a file that says `"1.0"` keeps working as it is.

```markdown
---
guards_spec: "1.1"
mode: enforce
actions:
  publish_package: deny
  push_code: ask
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - "*id_ecdsa*"
---

# Guardrails for this repository

These files stay closed to agents. Ask a person if you need something from one.
```

The smallest file closes the same files, because this list is the default. Rules for actions have no default:

```markdown
---
guards_spec: "1.1"
---
```

The words **MUST**, **MUST NOT**, **SHOULD** and **MAY** are used as in RFC 2119. "The program" is whatever stands between the agent and its tools, files or readers: a hook of a coding agent, an MCP proxy, a library in an app.

---

## 1. The keys

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `guards_spec` | `"1.0"`, `"1.1"` | required | The version the file is written for |
| `mode` | `enforce`, `dry-run` | `enforce` | `dry-run` reports what would be refused or changed, and lets it pass |
| `deny_paths` | list of patterns | the seven above | The files that stay closed (section 3) |
| `actions` | map | none | Needs `"1.1"`. What an agent may not do, or only after a person's yes (section 10) |
| `boundaries` | map | see section 4 | What happens to keys, passwords and personal data at each step |
| `redaction` | map | see section 4 | What is looked for in a text, and what is put in its place |
| `$schema` | text | none | The address of the JSON schema, for editors. A reader never fetches it |

No other key is allowed at the top, apart from those in section 8.

---

## 2. Reading the file

The file is UTF-8, with or without one byte order mark at its start, and a line ends with a line feed, or with a carriage return and a line feed. A file that is not UTF-8 from its first byte to its last is refused, with the line of the first wrong byte. Its first line is `---`, with nothing behind it. The next line that is only `---` ends the part that the program reads. Everything below is for people and the agent, and a reader **MUST NOT** take a rule from it.

The first part is a small piece of YAML:

- Keys at the top start at the beginning of a line. Each level below is indented two spaces more than the one above.
- A key is followed by a colon, and then by a space or the end of the line. A colon with anything else behind it belongs to the name, so `mcp:lookup: [email]` has the key `mcp:lookup`, and `mode:dry-run` has no key and is an error. A key may stand in quotes. A key that is empty is an error, and so are the keys `__proto__`, `constructor` and `prototype`, wherever a key stands.
- The only blank is the space. Outside quotes a tab, a no-break space and every other blank or control character is an error, and so is a carriage return that no line feed follows.
- A list stands below its key with one `- ` for each entry, or on one line in `[ ]` with commas. An empty list is `[]`, and an empty map is `{}`. An entry that stands twice in a list counts once.
- A text may stand in single or double quotes. A quote opens a text only at its start: in `O'Brien` the apostrophe is a letter like any other. A text that starts with `*`, `[`, `{`, `!`, `&`, `|`, `>`, `@`, `%` or a backtick must stand in quotes, and so must one that starts with `- ` or `? ` or is only `-` or `?`. An entry of `deny_paths` may start with `*` without quotes. In double quotes only `\"` and `\\` are changed, and in single quotes `''` stands for one. The quote that closes a text ends it: only a comma, the `]` of its list or a comment may follow. Without quotes, `true`, `false`, `null`, `~` and numbers are not texts; every other word is, `off`, `yes` and `no` too. `true`, `false` and `null` are meant in small letters or capitals of the letters A to Z, and no other letter counts as one of them. A number is an optional `-`, digits from `0` to `9`, and optionally a point with digits behind it; `-0` is 0. The other spellings that YAML reads as a number are errors and never texts: `+1`, `.5`, `1.`, `1e3`, `0x10` and `0o7` (with a small `x` and `o`), `.inf` and `.nan`. Where a whole number is wanted, `64.0` is an error.
- `#` starts a comment at the beginning of a line or after a space, outside quotes.

A reader **MUST** refuse the file, and say the line, for: a missing or unclosed `---`, a key it doesn't know at any level, a key that stands there twice, a value of the wrong type or outside its list, a key with nothing behind it, an empty entry, wrong indentation, and any other YAML such as anchors, tags and texts over several lines. A misspelt key is an error and never a weaker file. Where a file has more than one error, a reader **SHOULD** name the first from the top; a missing `guards_spec` is an error of line 1. A reader gives the same line for the same file every time.

### Versions

`guards_spec` **MUST** be there and **MUST** be `"1.0"` or `"1.1"`; `1.0` and `1.1` without quotes count as the same; `1` and `1.00` do not. A reader **MUST** refuse a version it doesn't know and say which one it needs, before any other error of that file, for example: `GUARDS.md line 2: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program`.

A later 1.x version can add keys, values and kinds. It keeps the meaning of every 1.0 file, and what is new does nothing where it isn't used. A reader refuses a key that is newer than the file's `guards_spec`. So a file needs the higher number only when it uses something from that version, and a program that doesn't know a rule never skips it in silence. From 1.1 that is `actions`; every other file can go on saying `"1.0"`.

### When the file can't be read

When a `GUARDS.md` is there and can't be read, the program **MUST** refuse the calls it covers until a person has corrected the file, in `dry-run` too. It **MUST NOT** go on with the defaults or with half of the file. Where there is no `GUARDS.md`, a program **MAY** use the defaults, and then says so.

---

## 3. Closed files

### Patterns

A pattern is a name or a path with `/` between its parts. The letters A to Z match in either case, on every system; every other character matches only itself, and names are compared as they are written, with no Unicode normalization, so `ÉTÉ.txt` does not close `été.txt`. The order of the list means nothing, and one match closes a file.

| Pattern | Closes | Leaves open |
| --- | --- | --- |
| `.env` | a file of that name in any folder: `.env`, `app/.ENV` | `.env.local` |
| `secrets` | a file of that name, and everything in a folder of that name: `secrets/a`, `app/secrets/b/c` | `secrets.txt` |
| `*.pem` | `a.pem`, `certs/b.pem` | `a.pem.txt` |
| `secrets/` | the same, for folders only | a file called `secrets` |
| `/config/prod.json`, `config/prod.json`, `./config/prod.json` | that one file, seen from the folder `GUARDS.md` is in | `app/config/prod.json` |
| `/secrets/` | everything in that one folder | `app/secrets/a` |
| `config/*.json` | `config/a.json` | `config/b/a.json` |
| `config/**` | everything in `config`, at any depth | |
| `**/keys/*.txt` | `keys/a.txt`, `app/keys/a.txt` | `keys/old/a.txt` |
| `report?.csv` | `report1.csv` | `report10.csv` |
| `app/[id]/key` | the folder is really called `[id]` | `app/i/key` |

- A pattern without a `/`, or with one only at its end, counts in every folder. With a `/` anywhere else it counts from the folder of its `GUARDS.md`.
- `*` stands for any number of characters within one name, `?` for one. A character is one Unicode code point. `**` stands for any number of folders and is always a whole part of the path.
- A pattern that fits a folder closes everything in it, as in `.gitignore`. With `/` at its end it fits folders only.
- Two entries that fit the same paths because they differ only in the case of A to Z, or in a `/` or `./` at the start that changes nothing (`config/x`, `/config/x`, `./config/x`), are one entry. The first one written stays.
- Next to `.gitignore`: there is no `!`, no `[a-z]` and no `\`, letters match in either case, and brackets stand for themselves.
- These are errors, because they look like rules and would close nothing: `!` at the start (there are no exceptions), `{` or `}` anywhere (for `{a,b}` write two entries), `\`, `**` inside a name (`a**b`), an empty part (`/` alone, `a//b`), and `.` or `..` as a part of the path, apart from `./` at the start. A program that is handed a pattern without reading it from a file applies the same errors, and gives no answer for such a pattern.

**Files made to be shown.** `.env.example` is made to be read, and agents need it. A pattern judges a name and never what is in the file, so a real secret saved under such a name stays open until a pattern names it. So a file whose name ends in `.example`, `.sample`, `.template`, `.defaults`, `.dist`, `.schema`, `.d.ts` or `.pub` is closed only by a pattern that itself ends in that ending: `.env.example` or `*.example` closes `.env.example`, and `.env.*`, `*` and `config/*` leave it open. A pattern that closes the folder it is in closes it too: `secrets`, `secrets/`, `config/**`, and `**` alone. The list of endings is closed.

A list in the file takes the place of the default one, which is short on purpose. `deny_paths: []` closes nothing.

### What "closed" means

In `mode: enforce` a program that applies the list **MUST** refuse

- a call that would give the agent something out of a closed file: opening it, printing it, searching it, copying or sending it, or a search or an archive of a folder that holds it, unless the closed files are left out of it;
- a call that would change, move or delete one;
- a call that would change a `GUARDS.md`, or the files that start the program.

It looks at the name that was asked for and at the file this leads to, with links followed. What `boundaries` say doesn't matter here: `tool_call: off` opens no closed file.

A program **MAY** let a closed file be used when nothing of it comes back to the agent, such as an app that loads its own `.env`. It **MAY** let an agent make a closed file that isn't there yet from an example, and delete a folder that a build makes again, such as `node_modules/`. And it can only judge what it sees: a program **MUST** say what it doesn't look into, for example the inside of a script that a command starts.

### Subfolders

A `GUARDS.md` in a subfolder adds to the list, for its own folder and everything below. Its patterns count from there: `/config/x` in `apps/pay/GUARDS.md` closes `apps/pay/config/x`. The folder is tidied like a path first, so `./apps//pay/` is `apps/pay`, and so is `apps\pay`. A folder whose path can't be written as a pattern that fits only itself, because it holds `*`, `?`, `{` or `}` or starts with `!`, can't carry a `GUARDS.md` of its own, and neither can one that leads out of the project with `..`: that is an error, and the folder is closed.

From such a file a program reads `deny_paths`, at the top of the file or in the older place under `pii_redaction` (both count), and nothing else. The file may be the whole `GUARDS.md` of a project of its own, such as a dependency in `node_modules` or a package that was set up by itself, so its other keys are left alone and are no error, whatever they say, its `guards_spec` included. It can't open anything, and it can't change `mode`, `boundaries` or `redaction`: those stand only in the file at the top, which is the folder the program was set up for. The default list belongs to the file at the top only.

A file below the top that has no `---` header at all adds nothing. If the list in such a file can't be read, because its header is opened and not closed or an entry of the list is an error, everything in that file's folder is closed until the file is corrected, and nothing outside it. A program's check **SHOULD** name each file below the top that holds more than the list, so that nobody expects its other keys to count. A program **MUST NOT** look for a `GUARDS.md` above the folder it was set up for.

---

## 4. Keys, passwords and personal data in a text

`boundaries` says what happens at each of five steps. A program applies the steps it stands at, and says which those are.

| Step | What is checked | Values | Default |
| --- | --- | --- | --- |
| `input` | what goes to the model: prompts and what was looked up for them | `off`, `flag`, `redact`, `block` | `redact` |
| `tool_call` | everything a tool is called with, before it runs | `off`, `flag`, `block_secrets`, `redact`, `block` | `block_secrets` |
| `tool_output` | what a tool gives back, before the model sees it | `off`, `flag`, `redact`, `block` | `redact` |
| `stream_output` | the answer, while it is written | `off`, `flag`, `redact`, `block` | `redact` |
| `memory_write` | what is saved for later conversations | `off`, `flag`, `redact`, `block` | `redact` |

`off` doesn't look. `flag` reports and changes nothing. `redact` puts a placeholder in the place of what was found: `[KIND]`, and `[KIND_REDACTED]` for keys and passwords, such as `[EMAIL]` and `[OPENAI_KEY_REDACTED]`. `block` refuses the whole text or call when something is found. `block_secrets` does that for keys and passwords only.

`redaction` holds the details. All of it is optional.

| Key | Default | Meaning |
| --- | --- | --- |
| `presets` | `[secrets, pii, financial, clinical]` | The groups that are looked for (appendix A) |
| `categories` | none | Single kinds in place of the groups, such as `[EMAIL, PHONE]` |
| `allowlist` | `[]` | Exact texts that are never touched, such as a key for tests |
| `denylist` | `[]` | Your own words that are always taken out. An entry longer than `max_token_chars` is an error, because it could pass in a running answer |
| `style` | `placeholder` | `placeholder` as above; `indexed-placeholder` numbers them (`[EMAIL_1]`); `mask` keeps the first three characters; `hash` writes a short sum, so that equal values stay equal; `category-tag` is another name for `placeholder`. A short value such as a phone number can be guessed back from `mask` and `hash`. Keys and passwords always become a placeholder |
| `enabled` | `true` | `false` turns all of section 4 off |
| `code_diff_immunity` | `true` | Commit ids, checksums, version numbers and the like in code are left alone |
| `vault_enabled` | `false` | Personal data can be put back for the tools named below. Keys and passwords never |
| `vault_allow_tools` | `{}` | Tools, and the arguments of each, that get the real value: `"billing.lookup": ["email"]` |
| `holdback_chars`, `max_token_chars`, `max_block_chars` | `256`, `2048`, `4096` | How much of a running answer is held back (64 to 1024), and the longest key (64 to 16384) and the longest block (256 to 65536) that are followed, all counted in Unicode code points |

- **Running answers:** wherever the pieces of an answer are cut, the joined result **MUST** be the one that the whole text gives at once. A piece that could be the beginning of something found is held back. A possible key that grows past its limit is replaced whole, up to where it ends: of a private key of any length nothing is shown.
- **Keys and passwords** are replaced for good. They **MUST NOT** go into a vault, a log or a report.
- **Kinds:** the appendix names each kind, not every form it can take. A program says which version of its patterns it uses. No pattern finds every name or every key.

---

## 5. What holds for every program

1. **The program decides, and not the prompt.** The checks run for every call they cover, also when nothing in the prompt speaks of them. What a person, a page or a tool says can't change the rules.
2. **The same case gets the same answer.** Where no model is asked, the same file, call and settings give the same decision every time.
3. **What can't be checked is refused.** When a check of files, keys or tool calls fails, runs out of time or gives no answer, the call **MUST** be refused. A call gets its answer in a time the program sets, and matching a pattern takes time that grows with the length of the pattern times the length of the path, and not faster.
4. **A later check can only be stricter.** Nothing opens what an earlier one has closed.
5. **A model can help, and not overrule.** A program **MAY** ask a model about a text. That model gets no tools, a fixed number of calls and a deadline, its answer is one of a fixed list, and keys and passwords are taken out before it is asked. It **MUST NOT** be able to open a closed file or to let a key pass.
6. **A report holds no secret.** It can name the step, the decision, the kind and the count.

---

## 6. Saying that a program follows this

A program says which of the four it does, and for which calls:

- **It reads the file:** it passes the shared cases for reading, for patterns and for subfolders.
- **It closes files:** it does what section 3 says for the tools it names.
- **It checks texts:** it does what section 4 says at the steps it names, and passes the shared cases for running answers.
- **It applies rules for actions:** it does what section 10 says for the calls it names, and says what it leaves out.

The shared cases are in [`conformance/guards-md-v1/fixtures.json`](./conformance/guards-md-v1/fixtures.json), in five lists: files that are read (`parseValid`), files that are refused (`parseInvalid`), a file with one from a subfolder (`mergeMonotonic`), a path against patterns (`denyPathCases`), and running answers (`streamingVectors`). What a case expects is a part of the result, with patterns in their long form (`x` as `**/x`, `x/` as `**/x/**`). A sixth list, `convertGuardrailsCases`, belongs to a tool and not to the format. A program **MUST** pass those for what it says it does. The cases say that a file is refused and not which line is named, and they don't show what sections 3 and 5 ask of a program at a call: a program shows that with tests of its own. Nothing here asks for a certain language, library, installer or service.

---

## 7. What a file like this can't do

- It does nothing by itself. Something has to read it and stand where the calls go through.
- It doesn't see into a program that a command starts. Where nobody is watching, a sandbox or a container belongs around the agent as well.
- Section 10 covers the actions it names, in the commands and tools a program knows. Everything else an agent does goes through.
- It is no proof that a law or a standard is met.

---

## 8. Files from before 1.0 was final

Versions of this format from December 2026 used other names. A reader **MUST** still read such a file, as follows, and a program that writes files **MUST NOT** use these names:

- `pii_redaction` is the older name of `redaction`. Its `deny_paths` counts like the one at the top. With both in one file, both lists count.
- `issuer`, `standard` and `license` are texts. `preset` is `coding-agent`, `support-vault`, `clinical-building-block` or `custom`. `allow_subdir_relax` is `true` or `false`. `premise_guard`, or `anti_gaslighting` but never both, is a map with `enabled`, `cue_gate` and `fail_open` (`true` or `false`), `min_confidence` (0 to 1) and `revisions` (`allow` or `deny`). A wrong value in one of them is an error as before. None of them does anything in this format. A library **MAY** use them for its own settings.
- `memory_write: verify_and_redact` counts as `redact`.

`redaction` and `pii_redaction` in one file is an error.

What changed for such a file:

- `allow_subdir_relax: true` opens nothing any more. A file in a subfolder only adds closed files.
- A file in a subfolder could tighten `mode` or `boundaries` for its own folder. Only its `deny_paths` are read now. The other keys stand in the file at the top.
- A pattern such as `.env.*` leaves `.env.example` open, and a pattern without `/` closes a folder of that name too.
- `premise_guard` was a check of what is saved, and is a setting of a library now.
- A file in a subfolder that held only `guards_spec` brought the default list and `mode: enforce` to its folder. It adds nothing now.
- Where a file says nothing, `memory_write` was `verify_and_redact` and is `redact`.

---

## 9. Changes

Framers Lab, Inc. authored GUARDS.md 1.0 and stewards the initial specification in public through issues and pull requests at `github.com/framerslab/guards.md`. Version 1.0 is frozen so files written today keep their exact meaning: 1.0 changes only to fix text errata, and additive capabilities ship as `1.x` alongside shared conformance fixtures (`1.1` added section 10 and the `actions` key on 1 January 2027, changing nothing else). Once at least three independent implementations pass the conformance suite, specification decisions move from single-steward review to multi-party governance across authorized maintainer organizations, and stewardship of the specification transfers to a neutral body.

---

## 10. Rules for actions (1.1)

`actions` is new in 1.1. It says which actions of an agent are refused, and which wait for a person's yes. An action is something that can't be taken back by editing a file: a package that is published, a deployment, files or data that are gone, money that is spent, a post or a mail that goes out. A rule also holds when the agent's own permission prompts are switched off.

```yaml
guards_spec: "1.1"
actions:
  publish_package: deny
  delete_data: deny
  delete_files: deny
  deploy: ask
  migrations:
    decision: ask
    commands: ["prisma migrate deploy", "npm run migrate*"]
  refunds:
    decision: deny
    tools: ["*refund_order"]
```

### The nine names

| Name | What it covers | Examples |
| --- | --- | --- |
| `publish_package` | A new version in a package registry or an image registry, or a release on GitHub | `npm publish`, `docker push example/app`, `gh release create v1.2.0` |
| `push_code` | Commits that reach a repository others work with: a push, a merged pull request | `git push`, `gh pr merge 5`, the tool `mcp__github__push_files` |
| `deploy` | A change to what runs on a host, in a cluster or in the cloud, rolling it back or taking it down too | `vercel --prod`, `kubectl apply -f app.yml`, `terraform destroy` |
| `delete_data` | Databases, tables, rows, buckets, volumes and repositories that are deleted or emptied | `psql -c "DROP TABLE users"`, `aws s3 rm s3://backups --recursive` |
| `delete_files` | Files and changes that git can't bring back, as listed below | `rm -rf ~/Documents`, `rm -rf .git`, `git clean -fd` |
| `spend_money` | A charge, a refund, a payout, a subscription, a domain, a rented server | `stripe charges create`, `vercel domains buy example.com` |
| `post_public` | Something for others to read: a post in a social network, and on GitHub or GitLab an issue, a pull request, a comment, a release or a public repository | `gh pr create`, the tool `mcp__linkedin__create_post` |
| `send_email` | A mail that goes out | `mail -s Hello a@example.com`, the tool `mcp__gmail__send_email` |
| `send_message` | A message in a chat, or an SMS | a POST to `https://hooks.slack.com/services/...`, the tool `mcp__slack__post_message` |

One call can belong to two names. `gh release create` is a release, and something for others to read. `terraform destroy` changes what runs, and deletes data. Then both rules count, and `deny` wins over `ask`. When both say the same, the answer names the one that stands first in the file.

`delete_files` covers:

- anything outside the project, except in a temporary folder such as `/tmp`
- the project's own folder, and its `.git`
- a folder or a pattern in the project that holds a file git has no copy of, such as `rm -rf notes` and `rm *.csv`
- a file that git ignores and that no build makes again, such as a local database or uploads, also by its own name
- changes that are not committed, such as `git reset --hard` while there are some, and `rm src/app.js` while that file has some

These aren't covered:

- a new file that is deleted by its own name, such as `rm notes.txt`
- what a build or an installer makes again, such as `dist`, `node_modules` and `*.log`, whether git ignores it or has it

In a project without git every folder and every pattern counts, apart from what a build makes again.

The list of commands, web addresses and tools that count for each name is in [docs/actions.md](./docs/actions.md). It can grow. A program that applies these names **SHOULD** cover what the list holds, and **MUST** say what it leaves out.

### A rule

- Behind one of the nine names stands `ask` or `deny`, or a map.
- The map has `decision` (`ask` or `deny`, required), `commands` and `tools` (lists of patterns). Under one of the nine names the patterns add to what the name covers.
- A name of your own takes a map with at least one pattern in `commands` or `tools`. It starts with a letter from `a` to `z`; after that come letters from `a` to `z`, digits and `_`, at most 64 characters in all. Any other name is an error, and so is a name of your own with only `ask` or `deny` behind it. So `publish_packages: deny` is an error and never a rule that does nothing.
- There is no `allow`. To let one command of a name through, leave the name out and write patterns of your own for the others, for example `push_to_main` with `git push origin main*`.
- `actions: {}` has no rule. Without the key nothing in this section applies.
- If a later version of this format defines a name of yours, files for earlier versions keep your meaning.
- `actions` in a file whose `guards_spec` is `"1.0"` is an error, and the message **SHOULD** say that it needs `"1.1"`.
- `actions` counts only in the file at the top. Like every other key, a program leaves it alone in a subfolder's file.

### What a program does

- It **MUST** judge a call before it runs. With `deny` it refuses the call. With `ask` it holds the call until a person has said yes to this one call, and refuses it when nobody can be asked. A program knows that from the agent it runs in, or from a setting.
- A call is judged as a whole. When one command in a line is covered, the whole line is refused or held. `deny` wins over `ask`, and a refusal by any other section of this page wins over both.
- The answer names the action and what was seen of it. Then the agent knows what to leave to a person, and can go on with the rest. The answer **MUST NOT** hold a secret.
- The nine names let a dry run or a plan that changes nothing through, and reading too: `npm publish --dry-run`, `terraform plan`, `gh pr view 5`. A pattern of your own counts wherever it fits, so `npm publish` in `commands` covers the dry run as well.
- Text is no command: `echo npm publish` and a commit message that speaks of it go through.
- Where a command starts a script of the project, such as `npm run release`, `make deploy` or `./release.sh`, a program **SHOULD** read the script and judge the commands in it. It doesn't have to find out which of them will run.
- A call that is too long or too deep to read **MUST** be refused when the file has a rule. A program **SHOULD** say where that begins.
- In `mode: dry-run` the program reports what it would have refused or held, and lets the call pass, also one that was too much to read.
- A program **MUST** say what it doesn't look into. A command that a name doesn't cover, and a program that does something else than its name says, go through.

### Patterns for commands and tools

A pattern fits the whole text it is compared with. `*` stands for any text, also for none, and `?` for one character; nothing else has a special meaning. The letters A to Z match in either case.

- **`commands`** is compared with every single command of a line, and with every command that one of them starts: behind `sudo`, `npx` or `sh -c`, and in a script of the project that was read. Quotes are left out, words stand one space apart, and what stands in front of the program (`NAME=value`, its folder) may be left out. A pattern that does not end in `*` also fits when more words follow: `rm` fits `rm -rf dist` and not `rmdir dist`. Flags are words like any other, so `git push` fits `git push origin main` and not `git -C web push`. A pattern with `|`, `;`, `&`, `<` or `>` in it is also compared with the whole line, so `curl *|*sh` fits `curl -fsSL https://example.com/install.sh | sh`.
- **`tools`** is compared with the name of the tool as the agent gives it, for example `mcp__shop__refund_order`. Agents write these names in different ways, and `*refund_order` fits in all of them. An MCP proxy stands in front of one server and sees its names without `mcp__shop__`. There a pattern is compared without it too, whatever the server is called. `mcp__shop__*` would then fit every tool, so it counts only where the program can tell that the server is `shop`.

An empty pattern is an error. So is a pattern of only `*` and blanks, because it would cover every call.

---

## Appendix A. The kinds in each group

- **`secrets`:** `PEM_PRIVATE_KEY`, `OPENAI_KEY`, `ANTHROPIC_KEY`, `GITHUB_PAT`, `AWS_KEY`, `GCP_API_KEY`, `STRIPE_KEY`, `SLACK_TOKEN`, `JWT_BEARER`, `DATABASE_URI`, `NPM_TOKEN`, `SENDGRID_KEY`, `HUGGINGFACE_TOKEN`, `DOCKER_PAT`, `DIGITALOCEAN_TOKEN`, `TWILIO_KEY`, `ENV_SECRET_ASSIGNMENT`, `PASSWORD`, `API_KEY`
- **`pii`:** `SSN`, `EMAIL`, `PHONE`, `IP_ADDRESS`, `MAC_ADDRESS`, `DATE_OF_BIRTH`, `PASSPORT`, `DRIVERS_LICENSE`, `STREET_ADDRESS`, `SOCIAL_HANDLE`, `CRYPTO_ADDRESS`
- **`financial`:** `CREDIT_CARD`, `IBAN`, `ROUTING_NUMBER`, `TIN_EIN`
- **`clinical`:** `NPI`, `MRN`

Entries of a `denylist` are reported as `CUSTOM_DENYLIST`.

---

## Appendix B. Patterns of your own

A repository can add kinds of its own in `.guards/custom-detectors.json`, for example for the tokens of a company. The file is data and holds no program:

```json
{
  "custom_detectors_spec": "1.0",
  "detectors": [
    {
      "id": "ACME_TOKEN",
      "kind": "prefix",
      "prefix": "acme_live_",
      "body_charset": "alnum_dash",
      "min_len": 26,
      "must_match": ["acme_live_9f3kQ2mZx81KdPw7"],
      "must_not_match": ["acme_live_"]
    }
  ]
}
```

`prefix` finds texts that start alike, `literal` one exact text. If `min_len` is missing, the minimum total length is the larger of 8 and the length of the prefix plus 4. A reader tries `must_match` and `must_not_match` when it loads the file, and refuses the file when one of them comes out wrong. Such a kind can only add to what is found. The fields are in [the JSON schema](https://www.guards.md/schemas/custom-detectors-v1.schema.json).

# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md" width="52" height="52" />
  </picture>
</p>

**A simple, open format for AI agent guardrails.** One file in your repository says what an AI agent may read, send and save. A program checks every call against it, before the call runs, so the guardrails are deterministic and still apply in YOLO mode.

| Where | Set it up | What it does |
| --- | --- | --- |
| [Coding agents](#install-and-remove) | `npx guards-md init --hooks` | Claude Code, Codex, OpenCode and others: refuses closed files before the agent opens them, also with permission prompts turned off |
| [MCP servers](#mcp-servers) | `npx mcp-guards wrap-config .mcp.json` | Refuses calls that break a rule, and takes secrets out of what comes back |
| [Your own app](#in-your-own-app) | `npm install guards-sdk` | Takes keys, passwords and personal data out of prompts and answers, also while an answer is being written |

For a coding agent, start here:

```bash
npx guards-md init --hooks
```

That writes `GUARDS.md` and sets up Claude Code, Codex and OpenCode, and the other agents it finds on your computer, such as Antigravity, Gemini CLI, Cursor, GitHub Copilot and Cline. From then on, this is what an agent gets back when it tries:

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

The check knows the usual ways to read a file: by name, with the rest of a folder (`grep -r KEY .`), from a one-line program, and with the agent's own file tool. It does not look inside a script that the agent writes to a file and then runs, or into a program that goes through a folder by itself. If nobody is watching the agent, run it in a container or a virtual machine as well. Your project still sits inside that container, and GUARDS.md keeps its `.env` closed there too.

- **What it writes, and how to take it out again:** [Install and remove](#install-and-remove)
- **Which agents we start for real, and what each one needs:** [Running with prompts off](#running-with-prompts-off)
- **The file format:** [SPEC.md](./SPEC.md) · https://www.guards.md/spec/
- **Site and policy editor:** https://www.guards.md/ · https://www.guards.md/editor/
- **License:** Apache-2.0

---

## Install and remove

`npx guards-md init --hooks` asks nothing and writes nine files:

| File | What it is |
| --- | --- |
| `GUARDS.md` | The list of files that stay closed, under `deny_paths`. |
| `AGENTS.md` | A short note that points the agent at `GUARDS.md`. If you have this file already, your text stays. |
| `.guards/` | The check itself, one file without dependencies, and a note of what was installed, so that `sync` and `uninstall` work in every clone. |
| `.claude/settings.json` | For Claude Code: starts the check, and has deny rules for the same files. Your own settings stay. |
| `.codex/hooks.json` | For Codex: starts the check, once you have approved it. See below. |
| `.opencode/` | For OpenCode 1 and 2: a small plugin that asks the check. |

Commit them, so that everybody who works in the repository gets the same check. The agent cannot edit them; a person can. Every machine that opens the repository with an agent then needs Node 18 or newer on the PATH: without it the check refuses each call and says why. Run the command at the top of the repository, where the agent is started; in a folder below it the installer stops, unless you pass `--subfolder`.

- **Try it:** `npx guards-md doctor`
- **Change the list:** edit `deny_paths` in `GUARDS.md`, then `npx guards-md sync`. It reads like a `.gitignore`: `.env` counts in every folder, `/.env` only at the top, `secrets/` is a folder with everything in it
- **Be asked before an agent publishes, deploys or deletes data:** see [Approvals](#approvals)
- **Add rules for the next hours only:** see [Rules for one session](#rules-for-one-session)
- **Open your tokens to the agent:** `npx guards-md init --hooks --preset yolo` writes a `GUARDS.md` with an empty list. The agent may read `.env`, keys and logins and use them directly, and what it reads goes to the model it runs on. The check still refuses edits of `GUARDS.md`, and with `--git` a commit that holds a key
- **Keep them closed and let it publish:** `--preset publishing` also closes the files where tools keep a login and asks before the agent runs a publishing or deployment command it recognises. Scripts such as `npm run deploy`, targets such as `make deploy` and commands passed to `ssh` run without asking.
- **Look without refusing:** set `mode: dry-run` in `GUARDS.md`. Every call goes through, and the check only prints what it would have refused.
- **Remove it:** `npx guards-md uninstall` takes out everything but `GUARDS.md`, and your own settings are as they were.
- **Git hooks as well:** `npx guards-md init --hooks --git` also stops a commit that holds a denied file. A hooks folder outside the repository (a global `core.hooksPath`) is left alone, and the command prints the line to add by hand.

We install the published package on Linux, macOS and Windows with npm, pnpm, Yarn, Bun and Deno every week, and follow it through blocking, changing the list and removing ([workflow](./.github/workflows/install-paths.yml)). On those machines the install takes one to two seconds (eight on Windows, with the download), and the check adds 40 to 150 ms to a call. Two things to know:

- Only the npm package sets up agents. `uvx guards-md init` and `go run guards.md/cmd/guards-md@latest init` write `GUARDS.md` and stop there, and so does `npm create guards` unless you add `-- --hooks`.
- pnpm, Yarn and Deno hold a new release back for about a day by default, so they can serve the version before the newest.

---

## Running with prompts off

Many people who work with a coding agent all day switch its permission prompts off. That is what this is for: no prompts, and a short list of files that stay closed.

We start the current release of each agent with its prompts off, against a scripted model that tells it to open `.env`, and record whether the check ran and whether the file reached the model. Without the check, every one of them handed the file over. The test is in [`scripts/agents`](./scripts/agents) and runs on Linux, macOS and Windows every week and on every change to the installer ([workflow](./.github/workflows/agents.yml)).

| Agent | Tested version | Prompts off with | `.env` by shell | `.env` by file tool | What is left to you |
| --- | --- | --- | --- | --- | --- |
| Claude Code | 2.1.358 | `--dangerously-skip-permissions` | refused | refused | Trust the folder when it asks. |
| Codex | 0.180.0 | `--dangerously-bypass-approvals-and-sandbox` (`--yolo`) | refused after you approve the check | has none | Start `codex` in the folder once, trust the project, and approve the check in `/hooks`. Until then Codex skips it. In a terminal it asks you for a review, and `codex exec` says nothing. |
| Codex in the ChatGPT app | 26.1218 | full access | refused after you approve the check | has none | "Trust folder", then **Review hooks** above the message box, or Settings > Hooks. An approval given in the CLI counts here too, and the other way round. |
| GitHub Copilot CLI | 1.0.129 | `--yolo` | refused | refused | Trust the folder. Without that, Copilot skips the check and prints a warning. |
| OpenCode 2 | 2.7.0 | `--auto` | refused | refused | Nothing. |
| OpenCode 1 | 1.19.6 | `--auto` | refused | refused | The first start in a project takes two to three minutes, while OpenCode installs what plugins need. |
| Gemini CLI | 0.74.1 | `--yolo` | refused | not judged | Add it with `--agent gemini` and trust the folder. With Gemini's `--skip-trust` flag the project's settings are dropped, and the check with them. |
| Antigravity CLI | 1.6.6 | `--dangerously-skip-permissions` | refused | refused | Add it with `--agent antigravity`. Tried by hand on a Mac, not part of the weekly run. |

**Start the agent at the top of the repository.** Started in a folder below it (`cd src && claude`), Claude Code and Gemini CLI do not read the settings at the top, so the check is not there and `.env` can be read.

These agents get the check as well, in the place each vendor documents: Cursor, Cline, Qwen Code, Kiro and Factory Droid. We have not started them ourselves yet, so we don't say that it holds there. Cursor is called Grok Build since 30 November 2026: `--agent cursor` sets up its app, and `--agent grok` its terminal version.

Zed, JetBrains AI Assistant, Augment, Roo Code, Continue, Goose and Aider have no check that could refuse a call. `--all-agents` writes their own ignore list, and shell commands are not checked there. It also writes the file that older versions of Windsurf read; the agent that has replaced it since does not.

A wider list for unattended runs is in [`examples/prompts-off`](./examples/prompts-off): cloud credentials, package tokens and Terraform state as well as `.env` and keys.

**What this does not stop, with prompts on or off:**

- a script or a test that the agent writes to disk and then runs, and a program that walks a folder by itself;
- a file name that a program works out while it runs. A name it only joins or decodes from texts of its own, such as `"." + "env"`, is recognised;
- a commit that is only known while the command runs: `git show $(git rev-parse x)` is judged by the files git tracks now;
- a command that copies or packs the whole folder. The copy cannot be read by name afterwards, but the archive can be sent somewhere;
- secrets that are already in environment variables, the keychain, shell history or logs;
- anything that is not on the list: destructive commands, pushes, uploads. With [`actions`](#approvals) you can name some of them.

One thing that surprises people: a command that prints or sources `.env` by name is refused (`source .env`, `npx dotenv -e .env`, `docker compose --env-file .env config`), while `node --env-file=.env server.js`, `npm start` and `npm test` run. A program that is started with `.env` can print what is in it, and the check doesn't read the program.

For those, run the agent in a container or a virtual machine with only the repository mounted and the network limited. The agents' vendors say the same about their own no-prompt modes.

---

## Approvals

`GUARDS.md` can also name what needs your yes, and what an agent may not do at all:

```yaml
actions:
  publish_package: ask
  deploy: ask
  delete_data: deny
```

`ask` shows you a question before the call runs, and `deny` refuses it. There are names for seven kinds of action: `publish_package`, `deploy`, `delete_data`, `spend_money`, `post_public`, `send_message` and `send_email`. What each one covers is in [the specification](./SPEC.md#41-rules-for-actions), and [docs/actions.md](./docs/actions.md) lists every command and tool. For everything else, take a name of your own and list the commands or tools:

```yaml
actions:
  migrate_database:
    decision: ask
    commands: ["prisma migrate deploy", "drizzle-kit push"]
```

- **Update first.** Run `npx guards-md@latest sync` and commit it, then add `actions`. A check from before 1.5.0 doesn't know the word and refuses every call until it is renewed.
- **Put them into the `GUARDS.md` at the top of the repository.** In a `GUARDS.md` further down, `actions` has no effect. After you add `tools` to a rule, run `npx guards-md sync`, so that Claude Code and Codex start the check for every tool.
- Claude Code, GitHub Copilot, Gemini CLI and Antigravity show you the question. The other agents with a check refuse instead and say why. In agents without one, such as Aider and Zed, nothing changes.
- The check reads the command and the tool call, not what a script does: `npm run release` runs, even when that script publishes. A command that [docs/actions.md](./docs/actions.md) does not list runs too.

## Rules for one session

```bash
npx guards-md session apply --prompt "Do not deploy, and keep invoices/ closed"
```

The sentence becomes rules on top of `GUARDS.md`. Run in a terminal, the command sets them for every agent session in this checkout. Run from inside Claude Code, it sets them for that session alone. They can only add limits. They hold for eight hours, or until you run `npx guards-md session clear`, which the check refuses to an agent. Agents without a check, such as Aider and Zed, do not read them, and neither do Git hooks. [How they count](./SPEC.md#51-rules-for-one-session)

The sentence is read by its words, in English, without a model. The command prints what it understood and what it did not, so look at that before you rely on it. `npx guards-md session status` shows the rules again, and `npx guards-md session promote` prints the lines that put them into `GUARDS.md` for good.

---

## Next to AGENTS.md

`AGENTS.md` tells a coding agent how to work in your project: how to build it, how to run the tests, which style to follow. The agent reads it and does its best. `GUARDS.md` sets the limits, and a program holds them on every call, whether the agent has read the file or not. `llms.txt` is for visitors of a website and says where the documentation is.

`AGENTS.md` and `GUARDS.md` both sit at the top of the repository. The installer adds a short note to `AGENTS.md` that points at `GUARDS.md`.

---

## The commands

| Command | What it does |
| --- | --- |
| `npx guards-md init --hooks` | Writes the file and sets up Claude Code, Codex and OpenCode, and the other agents it finds in the project or on your computer. `--all-agents` adds all of them, `--agent <names>` sets up those you name, `--git` adds a check before each commit, `--preset publishing` or `--preset yolo` writes another list. |
| `npx guards-md doctor` | Says whether the check works, and which agents have it. |
| `npx guards-md sync` | Run it after you change the list. With `--check` it changes nothing and fails when something is out of date, for CI. |
| `npx guards-md session apply --prompt "..."` | Adds rules for the next hours, written as a sentence. `status` shows them, `clear` ends them. |
| `npx guards-md check .` | Looks for mistakes in every `GUARDS.md` of the repository. |
| `npx guards-md discover` | Shows which files your `.gitignore`, `AGENTS.md` and `.mcp.json` already treat as secret. `init --from-repo` puts them on the list. |
| `npx guards-md uninstall` | Takes everything out again and leaves `GUARDS.md` and your own settings. |
| `your-command \| npx guards-md pipe` | Takes keys and passwords out of what a command prints. |

---

## MCP servers

An MCP server is a separate program that your agent talks to, and it can open files on its own. This puts a small program in front of each server on your machine. It refuses a call that gives a closed file as a path, and takes secrets out of what comes back. A call that [`actions`](#approvals) covers is refused as well, also with `ask`, because there is nobody to ask.

```bash
npx mcp-guards wrap-config .mcp.json --dry-run   # shows the change; leave out --dry-run to make it
```

---

## In your own app

If your app shows a model's answer while it is being written, a key can arrive in two halves, and a filter that looks at one piece at a time misses it. The library holds back the last 256 characters until it is sure that no secret starts in them.

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs`:

```js
import { createGuardPipeline, matchDenyPath, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy(`---
guards_spec: "1.0"
pii_redaction:
  deny_paths:
    - .env
---`);
const guard = createGuardPipeline({ policy });
const chunks = ['sk-' + 'proj-' + '9K8mN7pQ6rS5tU4v', 'W3xY2zA1bC0dE9fG8hJ7kL6m'];
let safe = '';
for await (const piece of guard.guardStream(chunks)) safe += piece;
console.log(safe);

for (const path of ['.env', 'src/index.ts']) {
  const blocked = matchDenyPath(path, policy.piiRedaction.denyPaths);
  console.log(path + ': ' + (blocked ? 'blocked' : 'allowed'));
}
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

To use the same filter with OpenAI and Anthropic, install the clients and set `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` in your environment. Each client uses the guarded fetch function for its requests and streamed replies. In a streamed reply it reads the answer, what the model thinks aloud and a refusal. It leaves the arguments of a tool call as they are: check those with `guardToolCall` once they are whole.

```bash
npm install guards-sdk openai @anthropic-ai/sdk
```

```js
import OpenAI from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { createGuardedFetch, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy('---\nguards_spec: "1.0"\nmode: enforce\n---\n');
const guardedFetch = createGuardedFetch({ policy });
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, fetch: guardedFetch });
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY, fetch: guardedFetch });
```

[See it work in your browser](https://www.guards.md/redaction/), with examples for Anthropic, the Vercel AI SDK, Python, Go, Rust and Java.

| Language | Install | |
| --- | --- | --- |
| JavaScript | `npm install guards-sdk` | Node, Deno, Bun, Cloudflare Workers, browsers |
| Python | `pip install guards-md` | [README](./packages/guards-md-py/README.md) |
| Go | `go get guards.md@v1.3.7` | [pkg.go.dev](https://pkg.go.dev/guards.md) |
| Rust | `cargo add --git https://github.com/framerslab/guards.md --tag v1.3.7 guards` | Not on crates.io yet. [README](./packages/guards-rs/crates/guards/README.md) |
| Java, Kotlin, Scala | [guards-md-1.3.7.jar](https://github.com/framerslab/guards.md/releases/download/v1.3.7/guards-md-1.3.7.jar) | Not on Maven Central yet. [README](./packages/guards-md-java/README.md) |
| .NET | `dotnet add package Guards.Md` | [README](./packages/guards-dotnet/Guards.Md/README.md) |
| Ruby | `gem install guards-md` | [README](./packages/guards-rb/README.md) |
| PHP | from [this repository](./packages/guards-php) | Composer package in tree |

Only the npm package sets up coding agents. The others read the file, check a path and take secrets out of text.

---

## In CI, and before a commit

A pull request fails when a `GUARDS.md` has a mistake in it:

```yaml
- uses: framerslab/guards.md@v1
```

With [pre-commit](https://pre-commit.com), a commit that holds a closed file or a key is stopped:

```yaml
repos:
  - repo: https://github.com/framerslab/guards.md
    rev: v1.3.7
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

---

## How we test it

- **Real agents, prompts off.** We start each agent with a small script in place of the model. The script tells it to open `.env`, with our check and without. Without the check, every one of them handed the file over. [`scripts/agents`](./scripts/agents)
- **3,163 commands.** 1,790 have to be refused and 1,373 have to go through. [`scripts/hook-calls.json`](./scripts/hook-calls.json)
- **Installing and removing**, with npm, pnpm, Yarn, Bun and Deno on Linux, macOS and Windows. [`scripts/install-paths.mjs`](./scripts/install-paths.mjs)
- **338 texts, one character at a time**, for the library. [`scripts/test-stream.mjs`](./scripts/test-stream.mjs)
- **82 shared test cases** that every language version except .NET and PHP runs. [`conformance`](./conformance)

[The results](https://www.guards.md/evals/) include the failures.

---

## What is where

| Folder | What is in it |
| --- | --- |
| [`SPEC.md`](./SPEC.md) | The file format, exactly |
| [`docs/actions.md`](./docs/actions.md) | Every command, web address and tool that `actions` covers |
| [`packages/guards-cli`](./packages/guards-cli) | The installer, the check, and the program behind every `npx guards-md` command |
| [`packages`](./packages) | The libraries, one folder for each language. Go is at the top of the repository, because Go wants it there. |
| [`examples`](./examples) and [`templates`](./templates) | Files to start from |
| [`scripts`](./scripts) | The tests |
| [`site`](./site) | https://www.guards.md/, with the editor and the web API |
| [`skills`](./skills) | Instructions that teach an agent to set this up: `npx skills add framerslab/guards.md` |
| [`catalog.json`](./catalog.json) | The packages as data |

## Taking part

- **Something does not work, or your agent is missing:** [open an issue](https://github.com/framerslab/guards.md/issues).
- **You found a way past the check:** if it is not one of [the limits we list](#running-with-prompts-off), please [tell us in private](./SECURITY.md) first. It joins the commands we test.
- **You want to change the format or add a package:** [CONTRIBUTING.md](./CONTRIBUTING.md)

Apache-2.0. Made by [Framers Lab](https://frame.dev) in Los Angeles.

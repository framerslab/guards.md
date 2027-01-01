# GUARDS.md

<p align="left">
  <picture>
    <source media="(prefers-color-scheme:dark)" srcset="./assets/guards-md-mark-dark.svg" />
    <img src="./assets/guards-md-mark.svg" alt="GUARDS.md" width="52" height="52" />
  </picture>
</p>

**A simple, open format for AI agent guardrails.** One file in your repository says what an AI agent may read, send and save. A program checks the agent's file, shell and MCP calls against it before they run, so the guardrails are deterministic and still apply in YOLO mode.

```bash
npx guards-md init --hooks
```

That writes `GUARDS.md` and sets up Claude Code, Codex and OpenCode, and the other agents it finds on your computer, such as Antigravity, Gemini CLI, Cursor, GitHub Copilot and Cline. From then on, this is what an agent gets back when it tries:

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

**In Codex one step is left to you:** start `codex` in the folder, trust the project, and approve the check in `/hooks`. Until then Codex skips it.

The check reads what the agent asks for: a file by its name, a folder with the file in it (`grep -r KEY .`), a one-line program, the agent's own file tool. A script that the agent writes to a file and then runs gets past it. In Claude Code and Codex a second command closes that gap, with the sandbox both of them already have:

```bash
npx guards-md lock
```

Of [85 commands that print a closed file](#close-the-files-to-scripts-too), 83 to 85 work in these two agents with nothing installed, 11 with the first command, and none with both. For the lock, start Codex with `codex -a never` in place of `--yolo`: it asks nothing either, and `--yolo` would switch its sandbox off.

**Or a container?** If your agent can do its work in a container that has no secrets in it, use that. What isn't in there can't be read. This is for the repository you work in every day, with the `.env` it needs to run. If nobody is watching the agent, use a container in any case, and this in it, because your project and its `.env` usually sit in the container too.

**Publishing, pushing, deploying and deleting** can be refused too, or wait for your yes. That is a second list in the same file, [`actions`](#rules-for-actions).

The same file is used in two other places:

- **[MCP servers](#mcp-servers):** `npx mcp-guards wrap-config .mcp.json` puts a small program in front of each MCP server on your machine. It refuses a call that gives a closed file as a path, and takes secrets out of what comes back.
- **[Your own app](#in-your-own-app):** `npm install guards-sdk` takes keys, passwords and personal data out of prompts and answers, also while an answer is being written.

More about it:

- **What it writes, and how to take it out again:** [Install and remove](#install-and-remove)
- **Which agents we start for real, and what each one needs:** [Running with prompts off](#running-with-prompts-off)
- **The file format:** [SPEC.md](./SPEC.md) · https://www.guards.md/spec/
- **Site and policy editor:** https://www.guards.md/ · https://www.guards.md/editor/
- **License:** Apache-2.0

---

## Install and remove

`npx guards-md init --hooks` asks nothing. Add `--dry-run` to see first what it would write. For Claude Code, Codex and OpenCode it writes the ten files below. Each other agent it finds on your computer adds one or two, such as `.cursor/hooks.json` and `.cursorignore`.

| File | What it is |
| --- | --- |
| `GUARDS.md` | The list of files that stay closed, under `deny_paths`. |
| `AGENTS.md` | A short note that points the agent at `GUARDS.md`. If you have this file already, your text stays. |
| `.guards/` | The check itself, one file without dependencies, and a note of what was installed, so that `sync` and `uninstall` work in every clone. Two small files tell git what to keep out and that the check is made by a program, so that GitHub folds it in a pull request and doesn't count it among your languages. |
| `.claude/settings.json` | For Claude Code: starts the check, and has a few deny rules. They close the top `.env` to reading, and the files on the list to changes. Your own settings stay. |
| `.codex/hooks.json` | For Codex: starts the check, once you have approved it. See below. |
| `.opencode/` | For OpenCode 1 and 2: a small plugin that asks the check. |

Commit them, so that everybody who works in the repository gets the same check. It is plain JavaScript in `.guards/` and changes only when you run `sync`, so you can read it and review each change (`git diff --text .guards` shows every line). The check refuses an agent that tries to edit `GUARDS.md`, the check itself or the settings that start it. You edit them as you edit any file. Every machine that opens the repository with an agent then needs Node 18 or newer on the PATH that the agent gets, which for an app can be another one than in your terminal. Without it the check cannot start. Claude Code, Codex, OpenCode, GitHub Copilot, Gemini CLI and Antigravity then refuse each call. Claude Code before 2.1.295, Codex before 0.173, a Codex hook from `guards-md` 1.3.2 or earlier and the Local sessions of VS Code go on without the check ([each agent](https://www.guards.md/agents/#without-node)). Run the command at the top of the repository, where the agent is started; in a folder below it the installer stops, unless you pass `--subfolder`.

Linters and formatters read these files as well. A mark in the check keeps ESLint off it. If you have a `.prettierignore`, `.guards/` and the plugin for OpenCode go into it, and `uninstall` takes them out again. For Biome, add `"!.guards"` and `"!.opencode/plugins"` to `files.includes` in `biome.json` yourself.

A branch that is older than the check does not have these files. In a running session of Claude Code, Gemini CLI or GitHub Copilot's command line the check stays on there all the same: it keeps a copy of itself and of your policies in the git folder (`.git/guards/`). Codex refuses each call there with the words `PreToolUse hook failed`, and you switch back in a terminal.

- **Try it:** `npx guards-md doctor`
- **Change the list:** edit `deny_paths` in `GUARDS.md`, then `npx guards-md sync`. It reads like a `.gitignore`: `.env` counts in every folder, `/.env` only at the top, `secrets/` is a folder with everything in it
- **See what the settings are called:** `npx guards-md names` prints the names in `.env` and `.env.*`, without the values. An agent may run it.
- **Look without refusing:** set `mode: dry-run` in `GUARDS.md`. Every call goes through, and the check only prints what it would have refused.
- **Remove it:** `npx guards-md uninstall` takes out everything but `GUARDS.md`, and your own settings are as they were. MCP servers that `mcp-guards` stood in front of start without it again. `guards-sdk` stays if you added it, because your code may use it.
- **Git hooks as well:** `npx guards-md init --hooks --git` also stops a commit that holds a denied file. A hooks folder outside the repository (a global `core.hooksPath`) is left alone, and the command prints the line to add by hand.

A test installs the published package on Linux, macOS and Windows with npm, pnpm, Yarn, Bun and Deno, every week from Monday 4 January 2027, and follows it through blocking, changing the list and removing ([workflow](./.github/workflows/install-paths.yml)). On those machines the install takes one to two seconds (eight on Windows, with the download), and the check adds 40 to 150 ms to a call. Two things to know:

- Only the npm package sets up agents. `uvx guards-md init` and `go run guards.md/cmd/guards-md@latest init` write `GUARDS.md`, add a note to an `AGENTS.md` that is there already, and stop there. So does `npm create guards`, unless you add `-- --hooks`.
- pnpm, Yarn and Deno hold a new release back for about a day by default, so they can serve the version before the newest.

---

## Running with prompts off

Many people who work with a coding agent all day switch its permission prompts off. That is what this is for: no prompts, and a short list of files that stay closed.

We start the current release of each agent with its prompts off, against a scripted model that tells it to open `.env`, and record whether the check ran and whether the file reached the model. Without the check, every one of them handed the file over. The test is in [`scripts/agents`](./scripts/agents) and runs on Linux, macOS and Windows on every change to the installer, and every week from Monday 4 January 2027 ([workflow](./.github/workflows/agents.yml)).

| Agent | Tested version | Prompts off with | `.env` by shell | `.env` by file tool | What is left to you |
| --- | --- | --- | --- | --- | --- |
| [Claude Code](https://www.guards.md/agents/claude-code/) | 2.1.358 | `--dangerously-skip-permissions` | refused | refused | Trust the folder when it asks. |
| [Codex](https://www.guards.md/agents/codex/) | 0.180.0 | `--dangerously-bypass-approvals-and-sandbox` (`--yolo`) | refused after you approve the check | has none | Start `codex` in the folder once, trust the project, and approve the check in `/hooks`. Until then Codex skips it. In a terminal it asks you for a review, and `codex exec` says nothing. |
| [Codex in the ChatGPT app](https://www.guards.md/agents/#chatgpt-app) | 26.1218 | full access | refused after you approve the check | has none | "Trust folder", then **Review hooks** above the message box, or Settings > Hooks. An approval given in the CLI counts here too, and the other way round. |
| [GitHub Copilot CLI](https://www.guards.md/agents/copilot/) | 1.0.129 | `--yolo` | refused | refused | Trust the folder. Without that, Copilot skips the check and prints a warning. |
| [OpenCode 2](https://www.guards.md/agents/opencode/) | 2.7.0 | `--auto` | refused | refused | Nothing. |
| [OpenCode 1](https://www.guards.md/agents/opencode/) | 1.19.6 | `--auto` | refused | refused | The first start in a project takes two to three minutes, while OpenCode installs what plugins need. |
| [Gemini CLI](https://www.guards.md/agents/#gemini-cli) | 0.74.1 | `--yolo` | refused | not judged | Add it with `--agent gemini` and trust the folder. With Gemini's `--skip-trust` flag the project's settings are dropped, and the check with them. |
| [Antigravity CLI](https://www.guards.md/agents/antigravity/) | 1.6.6 | `--dangerously-skip-permissions` | refused | refused | Add it with `--agent antigravity`. Tried by hand on a Mac, not part of the weekly run. |

**Start the agent at the top of the repository.** Started in a folder below it (`cd src && claude`), Claude Code and Gemini CLI do not read the settings at the top, so the check is not there and `.env` can be read.

The names in the table lead to what the site has on each agent. For Claude Code, Codex, GitHub Copilot CLI, OpenCode and Antigravity that is a page with the agent's own settings for `.env`.

For Cursor and Cline, `--all-agents` writes the check in the place each vendor documents. We have not started those two ourselves yet, so we don't say that it holds there. It also writes the file that older versions of Windsurf read; the agent that has replaced it since does not.

A wider list for unattended runs is in [`examples/prompts-off`](./examples/prompts-off): cloud credentials, package tokens and Terraform state as well as `.env` and keys.

**What the check does not stop, with prompts on or off:**

- a script or a test that the agent writes to disk and then runs, and a program that walks a folder by itself;
- a file name that a program works out while it runs. A name it only joins or decodes from texts of its own, such as `"." + "env"`, is recognised;
- a command that copies or packs the whole folder. The copy cannot be read by name afterwards, but the archive can be sent somewhere;
- a commit that is only known while the command runs: `git show $(git rev-parse x)` is judged by the files git tracks now;
- questions about what is in a closed file: a search through a folder is refused only when it would print a line of one, and a search that only counts or names files can go through. An agent that asks many times can work out the text from the answers;
- secrets that are already in environment variables, the keychain, shell history or logs;
- anything your file has no rule for. For publishing, pushes, deployments and deletions there are [rules for actions](#rules-for-actions).

One thing that surprises people: a command that prints or sources `.env` by name is refused (`source .env`, `npx dotenv -e .env`, `docker compose --env-file .env config`), while `node --env-file=.env server.js`, `npm start` and `npm test` run. A program that is started with `.env` can print what is in it, and the check doesn't read the program.

In Claude Code and Codex, [`npx guards-md lock`](#close-the-files-to-scripts-too) closes the first three. For the rest, run the agent in a container or a virtual machine with only the repository mounted and the network limited. The agents' vendors say the same about their own no-prompt modes.

---

## Rules for actions

With `actions` in `GUARDS.md` an agent can't publish a package, push, deploy or delete, or only after your yes. The rules hold with the prompts off too.

```markdown
---
guards_spec: "1.1"
actions:
  publish_package: deny
  delete_data: deny
  delete_files: deny
  push_code: ask
---
```

This is what the agent gets back:

```text
$ npm publish
GUARDS.md actions.publish_package refused `npm publish`. Leave it to a person, do not look for another way, and go on with the rest.
```

- **`deny`** refuses the call. **`ask`** holds it until you have said yes to this one call. Claude Code, GitHub Copilot, Gemini CLI and Antigravity can show that question. In Codex, OpenCode and every other agent `ask` refuses.
- **Nine names** are known: `publish_package`, `push_code`, `deploy`, `delete_data`, `delete_files`, `spend_money`, `post_public`, `send_email` and `send_message`. For anything else you write a rule of your own, with the commands or the tools it covers.
- **`delete_files`** covers what git can't bring back, such as `rm -rf ~/Documents`, or `git reset --hard` while there are changes that are not committed. Folders that `.gitignore` names count as build output and can go. If one holds your data, put it under `deny_paths`: then it can't be deleted either.
- **Scripts of the project are read.** `npm run release`, `make deploy` and `./release.sh` are refused when a command in them is covered.
- **What goes through:** reading, dry runs and plans (`npm publish --dry-run`, `terraform plan`), a command that no name covers, and a program that does something else than its name says.
- **Who applies the rules:** in version 1.6.0 the check that `npx guards-md init --hooks` sets up. The libraries for the other languages follow.
- **With an older check in the project,** run `npx guards-md@latest sync` before you write the first rule. An older check doesn't know `"1.1"` and refuses every call.

[docs/actions.md](./docs/actions.md) lists every command, web address and tool behind each name, and what goes through. How a rule is written is in [section 10 of the specification](./SPEC.md#10-rules-for-actions-11).

---

## Close the files to scripts too

The check reads the commands an agent asks for. A script that the agent writes and then runs can still open `.env`. Claude Code and Codex both come with a sandbox that can stop that, and this puts your list into it:

```bash
npx guards-md lock
```

Start the agent again after that. From then on the operating system refuses the closed files to every command these two agents run, and to everything such a command starts: a script, a test, a program that goes through the folder. Nobody has to answer a question, so it holds with the prompts off too.

```text
$ sh tools/show.sh
cat: .env: Operation not permitted
```

It looks through your project first and prints what will stop working and what stays open, each with the line that changes it.

**What stops working**

- **A command that needs `.env` itself,** for example `npm run dev` in a Next.js project. `npx guards-md lock --except "npm run dev"` lets that one through in Claude Code, in exactly these words. Codex has no exception for a single command, so start it yourself there.
- **Making, changing, moving or deleting a closed file.** Write `.env` yourself: `cp .env.example .env`. A folder that holds a closed file can't be deleted either. On a Mac a few npm packages come with a `.env` of their own, and then `npm ci` stops half way. The command names them.
- **A program that goes through a folder with a closed file in it** does the rest. `grep -r`, `cp -r` and `tar` say `Operation not permitted` for that one file and end with an error code.
- **Git, where a branch brings other editor or agent files.** Commands can't change `.vscode`, or the skills, commands and settings in `.claude`. Git would leave the old file there and still say that it switched, or stop a merge half way. So the check refuses a switch, merge or rebase that brings a change to one of them, and names the file. Do it yourself, and a `git pull` too when such files have changed.
- **Docker in Claude Code,** since a container can read every file that you can. Start it yourself. On a Mac also `gh`, `terraform` and other programs written in Go, which can't check certificates there. `npx guards-md lock --except "gh *"` lets one through.
- **In Codex,** commits, the network and package installs, as in Codex's own sandbox. `npx guards-md lock --free` opens those three. `--yolo` switches the sandbox off and the lock with it, so start Codex with `codex -a never`: it asks nothing and keeps the lock.

**What stays open**

- **Templates** such as `.env.example`, and the public certificates that `pip` and other tools bring along (`cacert.pem`).
- **What git has.** If a file on your list is committed, `git show` prints git's own copy. The command names the file, so that you can take it out of git and change the secret.
- **On a Mac, some files in a copy of their folder.** A program there can copy a whole folder with one system call (`clonefile`). `.env` files and up to eight more names are therefore shut on the whole disk, in other projects too. Any other listed file opens in such a copy, and the command says which.
- **MCP servers and hooks.** They run outside the sandbox. For MCP servers there is [`mcp-guards`](#mcp-servers).
- **A program that the agent leaves in the project,** once you start it yourself. So for an agent nobody watches, a container is still a good idea.

**Setting it up**

- Everybody runs it once, on their own machine, at the top of the repository. Start the agent there too.
- It writes `.claude/settings.local.json` and `.codex/config.toml`, two notes for itself in `.guards/`, and a few lines in `.git/info/exclude` that keep all of these out of your commits.
- After a change of the list, or when a new file with another name than `.env` has come, run `npx guards-md sync`. `npx guards-md doctor` says whether the lock is on and in order.
- `npx guards-md lock --off` takes it out. Both files are then as they were before.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Claude Code | yes, with `bubblewrap` and `socat` installed | yes | in WSL2 |
| Codex | yes | yes | yes, with the sandbox that Codex calls [elevated](https://learn.chatgpt.com/docs/windows/windows-sandbox) |

**What it costs.** In a project with 100,000 files in `node_modules` your list adds 4 to 27 milliseconds to each command on GitHub's machines. On a Mac a program also waits a little for every file it looks at: for 100,000 of them two to three seconds in Claude Code, and under one in Codex. Files that are shut one by one take longer when there are many of them: about a millisecond each on Linux, and on a Mac more than a second for every command of Claude Code from 300 files on. The command tells you, and a folder on the list counts as one.

**What we tested.** We start both agents on Linux and macOS with the lock on, on every change of it and every week from Monday 4 January 2027. They run some 30 small programs that go for a closed file, next to ordinary work such as tests, commits and an install ([`scripts/agents/lock.mjs`](./scripts/agents/lock.mjs)). Without the lock every one of those programs brings its file back. With it, none does, unless the lock said so beforehand.

An AI reviewer that had not seen our tests also wrote down 85 shell commands that print a closed file ([`ways.json`](./scripts/agents/ways.json)). Both agents run all of them with the prompts off, and this many bring the file back on a Mac:

| | Claude Code 2.1.358 | Codex 0.180.0 |
| --- | --- | --- |
| nothing installed | 85 of 85 | 85 of 85 |
| what the agent brings | 55, with its own deny rules | 82, in its own sandbox |
| its sandbox, set up by hand | 8, with the same deny rules | 8, with a permission profile that denies the files |
| `npx guards-md init --hooks` | 11 | 11 |
| and `npx guards-md lock` | 0 | 0 |

On Linux the rows are 83 and 83, 54 and 80, 8 and 7, 11 and 11, and 0. On Windows Claude Code runs the same commands in Git's bash: 81 with nothing installed, 53 with its own deny rules, 10 with the check. Codex runs PowerShell there and has [85 commands of its own](./scripts/agents/ways-powershell.json): 83 print the file with nothing installed, 81 in its own sandbox, 8 with the check and none with the lock. Those that get past a sandbox set up by hand read the file through a second name for it, a hard link, which the lock shuts as well. The commands were written for version 1.3.2, which let 13 of them through without the lock. We have worked on those since, so by now this is a regression test.

---

## Next to AGENTS.md

`AGENTS.md` tells a coding agent how to work in your project: how to build it, how to run the tests, which style to follow. The agent reads it and does its best. `GUARDS.md` sets the limits, and a program holds them, whether the agent has read the file or not. `llms.txt` is for visitors of a website and says where the documentation is.

`AGENTS.md` and `GUARDS.md` both sit at the top of the repository. The installer adds a short note to `AGENTS.md` that points at `GUARDS.md`.

---

## The commands

| Command | What it does |
| --- | --- |
| `npx guards-md init --hooks` | Writes the file and sets up Claude Code, Codex and OpenCode, and the other agents it finds in the project or on your computer. `--all-agents` adds all of them, `--agent <names>` sets up those you name, `--git` adds a check before each commit. |
| `npx guards-md doctor` | Says whether the check works, and which agents have it or have lost it. Ends with 1 when something is not in order. |
| `npx guards-md lock` | Closes the files to scripts as well, in Claude Code and Codex. `lock --off` takes that out. [More](#close-the-files-to-scripts-too) |
| `npx guards-md sync` | Run it after you change the list. With `--check` it changes nothing and fails when something is out of date, for CI. From 1.6.0 on, an older version leaves the check of a newer one alone, unless you add `--downgrade`. |
| `npx guards-md check .` | Looks for mistakes in every `GUARDS.md` of the repository. |
| `npx guards-md discover` | Shows which files your `.gitignore`, `AGENTS.md` and `.mcp.json` already treat as secret. `init --from-repo` puts them on the list. |
| `npx guards-md uninstall` | Takes everything out again and leaves `GUARDS.md` and your own settings. Names what it could not take out, and ends with 1 then. |
| `your-command \| npx guards-md pipe` | Takes keys and passwords out of what a command prints. |

---

## MCP servers

An MCP server is a separate program that your agent talks to, and it can open files on its own. This puts a small program in front of each server on your machine. It refuses a call that gives a closed file as a path, and takes secrets out of what comes back.

```bash
npx mcp-guards wrap-config .mcp.json --dry-run   # shows the change; leave out --dry-run to make it
npx mcp-guards wrap-config .mcp.json --off       # each server starts as before
```

---

## In your own app

If your app shows a model's answer while it is being written, a secret or piece of personal data can span two or more streamed chunks, and a filter that checks one piece at a time misses it. The library holds back the last 256 characters until it is sure that no secret starts in them.

```bash
npm install guards-sdk
```

Save this as `example.mjs` and run `node example.mjs`:

```js
import { createGuardPipeline, matchDenyPath, parseGuardsPolicy } from 'guards-sdk';

const policy = parseGuardsPolicy(`---
guards_spec: "1.0"
deny_paths:
  - ".env"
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
| Go | `go get guards.md@v1.6.0` | [pkg.go.dev](https://pkg.go.dev/guards.md) |
| Rust | `cargo add --git https://github.com/framerslab/guards.md --tag v1.6.0 guards` | Not on crates.io yet. [README](./packages/guards-rs/crates/guards/README.md) |
| Java, Kotlin, Scala | [guards-md-1.6.0.jar](https://github.com/framerslab/guards.md/releases/download/v1.6.0/guards-md-1.6.0.jar) | Not on Maven Central yet. [README](./packages/guards-md-java/README.md) |
| .NET | `dotnet add package Guards.Md` | [README](./packages/guards-dotnet/Guards.Md/README.md) |
| Ruby | `gem install guards-md` | [README](./packages/guards-rb/README.md) |
| PHP | from [this repository](./packages/guards-php) | Not on Packagist yet |
| Elixir | a line in `mix.exs` | Not on Hex yet, so Mix takes it from the repository. [README](./packages/guards-ex/README.md) |
| C++ | copy [guards.hpp](./packages/guards-cpp/include/guards.hpp) | One header for C++17 and newer, with a C interface. [README](./packages/guards-cpp/README.md) |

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
    rev: v1.6.0
    hooks:
      - id: guards-md-check
      - id: guards-md-pre-commit
      - id: guards-md-commit-msg
        stages: [commit-msg]
```

---

## How we test it

- **Real agents, prompts off.** We start each agent with a small script in place of the model. The script tells it to open `.env`, with our check and without. Without the check, every one of them handed the file over. [`scripts/agents`](./scripts/agents)
- **3,929 commands,** on Linux, macOS and Windows. 2,223 have to be refused and 1,706 have to go through. [`scripts/hook-calls.json`](./scripts/hook-calls.json)
- **Small shell scripts made at random.** What the check lets through is really run in bash and zsh, and `.env` has to be as it was. [`scripts/test-random-scripts.mjs`](./scripts/test-random-scripts.mjs)
- **85 commands that print a closed file**, run by Claude Code and Codex with nothing installed, with the check, and with the lock. [`scripts/agents/ways.mjs`](./scripts/agents/ways.mjs)

- **Installing and removing**, with npm, pnpm, Yarn, Bun and Deno on Linux, macOS and Windows. [`scripts/install-paths.mjs`](./scripts/install-paths.mjs)
- **338 texts, one character at a time**, for the library. [`scripts/test-stream.mjs`](./scripts/test-stream.mjs)
- **[228 shared test cases](./conformance/guards-md-v1/fixtures.json)** cover different parts of the format. Readers run the cases for reading files, matching paths and joining subfolder lists. Programs that check text also run the cases for running answers. Two cases test the converter alone.

Programs that close files test the actual calls they cover separately. [Section 6 of the specification](./SPEC.md#6-saying-that-a-program-follows-this) explains what each program can claim.

[The results](https://www.guards.md/evals/) include the failures.

---

## What is where

| Folder | What is in it |
| --- | --- |
| [`SPEC.md`](./SPEC.md) | The file format, exactly |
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

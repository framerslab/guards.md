# guards-md

[GUARDS.md](https://www.guards.md/) is a simple, open format for AI agent guardrails: one file in your repository that says what an AI agent may read, send and save. This package sets it up for coding agents such as Claude Code, Codex and OpenCode.

[Set it up step by step](https://www.guards.md/docs/)

```bash
npx guards-md init --hooks
```

That writes `GUARDS.md` and sets up Claude Code, Codex and OpenCode, and the other agents it finds on your computer, such as Antigravity, Gemini CLI, Cursor, GitHub Copilot and Cline. From then on a small check looks at every file the agent opens and every command it runs, and refuses the ones that touch the list. It also works with permission prompts turned off.

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

**In Codex one step is left to you.** Start `codex` in the folder, trust the project, and approve the check in `/hooks`. Until then Codex skips it. In a terminal it asks you for a review, and `codex exec` says nothing.

**What it does not stop.** It does not look inside a script that the agent writes to a file and then runs. In Claude Code and Codex, `npx guards-md lock` closes the files to those as well, with the sandbox both agents already have. If nobody is watching the agent, run it in a container or a virtual machine too.

## Commands

| Command | What it does |
| --- | --- |
| `npx guards-md init --hooks` | Writes the file and sets up the agents. `--all-agents` adds Cursor, GitHub Copilot, Cline, Gemini CLI and others, `--git` adds a check before each commit. |
| `npx guards-md doctor` | Says whether the check works, and which agents have it or have lost it. Ends with 1 when something is not in order. |
| `npx guards-md lock` | Closes the files to scripts as well, in Claude Code and Codex. It prints what will stop working and what stays open. `lock --off` takes it out. |
| `npx guards-md sync` | Run it after you change the list. With `--check` it changes nothing and fails when something is out of date. From 1.5.3 on, an older version leaves the check of a newer one alone, unless you add `--downgrade`. |
| `npx guards-md check .` | Checks the file at the top and the `deny_paths` lists in subfolders. |
| `npx guards-md discover` | Shows which files your `.gitignore`, `AGENTS.md` and `.mcp.json` already treat as secret. |
| `npx guards-md uninstall` | Takes everything out again and leaves `GUARDS.md` and your own settings. Names what it could not take out, and ends with 1 then. |
| `your-command \| npx guards-md pipe` | Takes keys and passwords out of what a command prints. |

Needs Node 18 or newer and no other package. Each computer where an agent opens the repository needs Node too: without it the check cannot start, and most agents then refuse each call, but [some go on without the check](https://www.guards.md/agents/#without-node). `npx guards-md --help` lists every option.

## In your own app

The same package can take secrets out of a model's answer while it is being written. For that, [`guards-sdk`](https://www.npmjs.com/package/guards-sdk) is the smaller one to install. [How it works](https://www.guards.md/redaction/)

## More

- [What each agent needs](https://www.guards.md/agents/)
- [Evals: the tests and their results](https://www.guards.md/evals/)
- [Questions and answers](https://www.guards.md/faq/)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

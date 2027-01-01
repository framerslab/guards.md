# guards-md

[GUARDS.md](https://www.guards.md/) is a simple, open format for AI agent guardrails: one file in your repository that says what an AI agent may read, send and save. This package sets it up for coding agents such as Claude Code, Codex and OpenCode.

```bash
npx guards-md init --hooks
```

That writes `GUARDS.md` and sets up Claude Code, Codex and OpenCode, and the other agents it finds on your computer, such as Antigravity, Gemini CLI, Cursor, GitHub Copilot and Cline. From then on a small check looks at every file the agent opens and every command it runs, and refuses the ones that touch the list. It also works with permission prompts turned off.

```text
$ cat .env
GUARDS.md deny_paths blocked Bash on ".env" (matched "**/.env")
```

**In Codex one step is left to you.** Start `codex` in the folder, trust the project, and approve the check in `/hooks`. Until then Codex skips it and says nothing.

**What it does not stop.** It does not look inside a script that the agent writes to a file and then runs. If nobody is watching the agent, run it in a container or a virtual machine as well.

## Commands

| Command | What it does |
| --- | --- |
| `npx guards-md init --hooks` | Writes the file and sets up Claude Code, Codex and OpenCode, and the other agents it finds in the project or on your computer. `--all-agents` adds all 20 it knows, `--agent <names>` sets up those you name, `--git` adds a check before each commit. |
| `npx guards-md doctor` | Says whether the check works, and which agents have it. |
| `npx guards-md session <apply\|status\|clear\|promote>` | Rules for a few hours on top of `GUARDS.md`, read from a sentence. `status` shows them, `clear` ends them, and `promote` prints the lines that put them into `GUARDS.md` for good. |
| `npx guards-md sync` | Run it after you change `GUARDS.md`. With `--check` it changes nothing and fails when something is out of date. |
| `npx guards-md check .` | Looks for mistakes in every `GUARDS.md` of the repository. |
| `npx guards-md discover` | Shows which files your `.gitignore`, `AGENTS.md` and `.mcp.json` already treat as secret. |
| `npx guards-md uninstall` | Takes everything out again and leaves `GUARDS.md` and your own settings. |
| `your-command \| npx guards-md pipe` | Takes keys and passwords out of what a command prints. |

Needs Node 18 or newer and no other package. `npx guards-md --help` lists every option.

## In your own app

The same package can take secrets out of a model's answer while it is being written. For that, [`guards-sdk`](https://www.npmjs.com/package/guards-sdk) is the smaller one to install. [How it works](https://www.guards.md/redaction/)

## More

- [What each agent needs](https://www.guards.md/agents/)
- [Evals: the tests and their results](https://www.guards.md/evals/)
- [Questions and answers](https://www.guards.md/faq/)
- [The file format](https://www.guards.md/spec/)
- [Source code](https://github.com/framerslab/guards.md), Apache-2.0

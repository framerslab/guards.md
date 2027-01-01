---
name: guards-md
description: Set up GUARDS.md, which closes .env files, keys and other files with secrets to coding agents such as Claude Code, Codex, OpenCode and GitHub Copilot. Use it to write the file, set up its check, change the list of closed files, or find out why a call was refused.
---

# GUARDS.md

`GUARDS.md` stands at the top of a repository. Its `deny_paths` list says which files a coding agent may not open. A check, which the agent starts before each file, shell and MCP call, refuses the calls that name one of them.

The list and the settings that start the check belong to a person. Do not edit `GUARDS.md`, `.guards/` or the agents' settings unless a person asks for it. When the check refuses something, say what it refused and stop.

## Set it up

Run these at the top of the repository:

```bash
npx guards-md discover        # shows which files .gitignore, AGENTS.md and .mcp.json already treat as secret
npx guards-md init --hooks    # writes GUARDS.md and sets up the agents
npx guards-md doctor          # says whether the check works, and which agents have it
```

In Codex a person has to approve the check: start `codex` in the folder, trust the project, and open `/hooks`. Until then Codex skips it.

## Change the list

```bash
npx guards-md sync            # after a change of deny_paths
npx guards-md check .         # looks for mistakes in every GUARDS.md
npx guards-md sync --check    # for CI: changes nothing and fails when something is out of date
```

## MCP servers

```bash
npx mcp-guards wrap-config .mcp.json --dry-run    # shows the change. Leave out --dry-run to make it
```

## What the check does not stop

A script that an agent writes to a file and then runs, and a command that copies the whole folder. In Claude Code and Codex, `npx guards-md lock` puts the list into the sandbox these two agents have, and the operating system then refuses the files to scripts as well. If nobody is watching the agent, run it in a container or a virtual machine as well.

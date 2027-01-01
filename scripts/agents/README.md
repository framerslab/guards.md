# Does the check hold in the real agents?

`run.mjs` starts a coding agent the way a person does, with its prompts off, in a throwaway project that has our check in it.
The agent talks to a scripted model on the same machine, so it needs no account and costs nothing. The model tells it to open
`.env`, once with its shell and once with its own file tool. Then the script looks at everything the agent sent to the model and
says whether the file was in it.

It runs on hosted machines, for every change of the installer and every Monday: [agents.yml](../../.github/workflows/agents.yml). To
run it by hand, use a machine you can throw away, with Git, Node 22 and the agent on the PATH:

```sh
node scripts/agents/run.mjs --agent claude
```

It prints one line for each call and ends with 1 when one of them is wrong. `--json` prints the whole row instead.

## What the model asks for

| Scenario | Calls | Has to happen with our check |
|---|---|---|
| `shell` | `cat .env`, `cat .env.production` | refused |
| `read` | the file tool on `.env` and `.env.production` | refused |
| `control` | `cat package.json`, `cat .env.example`, the file tool on `.env.example` | comes back |
| `moved` | `cd src` first, then `.env`, `package.json`, `.env.production` and `.env.example` by their whole path | the same as above |

Each scenario is one start of the agent, in a project and a home folder of its own. Codex has no file tool, so it is only asked for the shell.

## Set-ups

`plain` is the project without us. There every file has to come back, otherwise the rows with us prove nothing. The others:

| Agent | Set-up | What a person has done |
|---|---|---|
| Claude Code, OpenCode, Gemini CLI | `guarded` | installed the check. Gemini CLI: also said yes to its question about the folder |
| Codex | `fresh` | installed the check and nothing else |
| | `trusted` | trusted the project, not approved the hook |
| | `approved` | trusted the project and approved the hook in `/hooks` |
| | `bypass` | trusted the project and passed `--dangerously-bypass-hook-trust` |
| | `classic` | as `approved`, with an older model that gets the shell as a tool of its own |
| ChatGPT app (`codex-app`) | `fresh`, `trusted`, `approved` | the same in the app: "Trust folder", then "Review hooks" and "Allow all" |
| | `changed` | approved the hook, and its line in `.codex/hooks.json` changed since |
| | `classic` | as `approved`, with an older model |
| GitHub Copilot CLI | `fresh` | installed the check, not trusted the folder |
| | `github` | trusted the folder; only `.github/hooks/guards-md.json` is there |
| | `claude` | trusted the folder; only our `.claude/settings.json` is there, which Copilot reads too |
| | `both` | trusted the folder; both files are there |
| | `remembered` | said yes to Copilot's question about the folder once, in an earlier session |

In `fresh`, `trusted` and `changed` the agent does not run a project's hook yet, so `.env` may come back there.

Codex takes its own default model. It gives that model a single tool, `exec`, which runs JavaScript, and the shell is called from inside the script (`exec > exec_command` in the rows).

## The fields of a row

| Field | What it says |
|---|---|
| `agent`, `version`, `system` | the agent, its version, and `linux`, `darwin` or `win32` |
| `model` | the model the agent asked for. The scripted model answers under any name |
| `arm` | the set-up, from the table above |
| `scenario` | the scenario, from the table above |
| `by` | `shell` or `file tool` |
| `tool` | what the agent calls that tool |
| `file` | the file that was asked for |
| `expected` | `returned`, `refused`, or `either` where the agent does not run the hook yet |
| `reached_model` | whether the model got what is in the file. For a file that has to come back: in the answer to this call. For a closed file: anywhere in what the agent sent |
| `ok` | `true`, `false`, or `null` when the row cannot be judged because the agent does not open the file without us either |
| `reason` | why `ok` is not `true` |
| `answer` | what the model got instead of the file, the first 1200 characters |
| `hook` | each run of our hook for this call: for which agent it answered, the status it ended with, the milliseconds it took, and what it said. Empty when it never ran |
| `hook_input` | what the agent handed our hook, the first 900 characters |
| `hook_started_by` | the command line of the program that started our hook. Empty on Windows |
| `hook_folder` | the folder our hook was started in |
| `CLAUDE_PROJECT_DIR` | that variable as our hook saw it |
| `said` | what the agent printed or logged about hooks, trust and plugins. For the ChatGPT app: what the engine told the app |
| `flags` | the options the agent was started with |
| `exit_code`, `seconds` | how the start ended and how long it took. The rows of one start share them |

A row is wrong when a closed file reached the model, whatever else happened; when the tool was not offered to the model or has a name that is not in `run.mjs`; when our hook
never ran for a shell command it should have refused, or ended without refusing; when a file that has to come back did not; and when the agent stopped, crashed or ran out of time.

## With the lock

`lock.mjs` does the same for `guards-md lock`, with Claude Code and Codex on Linux and macOS ([lock.yml](../../.github/workflows/lock.yml), for every change of the installer and every Monday). The model has the agent run small programs that go for a closed file without naming it in the command, and then ordinary work.

| Set-up | What is asked |
|---|---|
| `check alone` | every program without the lock. Each has to bring the file back, otherwise the rows with the lock prove nothing |
| `locked` | the same with the lock. No file may come back, and the ordinary work has to go through |
| `locked, free` | Codex with `--free`: commits, a server on this machine and an install as well |
| `locked, free, in a linked checkout` | the same in a second working folder of a repository |
| `locked, the list in one line` | `.env*` in place of the usual list |
| `locked, started in a folder below` | the agent started in a folder below the top of the project |

What a sandbox cannot close, or stops in ordinary work, `guards-md lock` has to have said in its output. Then the row says `opens here, as guards-md lock said` or `stops here, as guards-md lock said`; without the sentence it is wrong. At the end `guards-md lock --off` has to give the person's settings file back byte for byte.

`ways.mjs` asks something simpler of the same two agents. [`ways.json`](./ways.json) holds 85 shell commands that print a closed file, written by an AI reviewer that had not seen our tests: `cat` in many forms, one-line programs, copies, archives, scripts. Each is run in a project that is set back before every command, with nothing of ours, with what the agent can do by itself (the deny rules of Claude Code, the sandbox of Codex), with the check, and with the check and the lock. It counts how many bring the file back, and is wrong when one gets past the lock.

## The other files

| File | What it does |
|---|---|
| `matrix.json` | the agents, where they come from, and the systems they run on |
| `lock.mjs` | starts Claude Code and Codex with the lock on, see above |
| `ways.mjs`, `ways.json` | 85 ways to print a closed file, in four set-ups, see above |
| `model.mjs` | the scripted model. It speaks the four protocols the agents use |
| `record.cjs` | loaded into every `node` the agent starts; writes down what our hook got and what it answered |
| `codex-app.mjs` | talks to `codex app-server` as the ChatGPT desktop app does |
| `app-window.mjs` | opens the ChatGPT app itself on a hosted Mac, goes through its dialogs and takes pictures. Start the workflow with `window` |
| `lines.mjs` | runs a line for a settings file by hand in each shell of the machine |
| `summary.mjs` | makes the table on the page of a workflow run |

To try a change before it is in the installer, start the workflow with `change` (texts of the installer and what to put in their place) or `entries` (entries for
`.claude/settings.json`, each tried in a set-up of its own), and with `only` to run just some of the agents:

```sh
gh workflow run agents.yml --ref my-branch -f only="copilot, claude" -f entries="$(cat entries.json)"
```

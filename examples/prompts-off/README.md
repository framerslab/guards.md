# Prompts off, a few files still closed

A `GUARDS.md` for people who run a coding agent with its permission prompts switched off. It keeps the default list
(`.env` files and keys) and adds the places where a developer's machine usually holds credentials: `~/.ssh`, `~/.aws`,
the gcloud and Kubernetes settings, Docker's login file, `.npmrc`, `.netrc`, `.pypirc` and Terraform state. The patterns
match by path, so they also cover those files in your home folder.

```bash
cp examples/prompts-off/GUARDS.md ./GUARDS.md   # or copy the list into the file you have
npx guards-md init --hooks                      # first time
npx guards-md sync                              # after a change to the list
npx guards-md doctor
```

Then start the agent the way you usually do:

| Agent | Start it with | Before the first run |
| --- | --- | --- |
| Claude Code | `claude --dangerously-skip-permissions` | Nothing. |
| Codex | `codex --yolo` | Start `codex` once without the flag, trust the project, and approve the hook in `/hooks`. |
| OpenCode | `opencode --auto` | Nothing. OpenCode 1 takes a few minutes on its first start in the project. |
| Gemini CLI | `gemini --yolo` | `npx guards-md install-hooks --agent gemini`, and trust the folder. Do not use `--skip-trust`. |

What the agent can still do: run tests and builds, use `aws`, `kubectl`, `npm publish` and `git push` with the
credentials your shell already has, and read `.env.example`. What it cannot do is open the listed files.

This is a short list of closed files, and no more than that. A script the agent writes and runs, a program that walks a
folder, and a command that packs the whole folder are outside it. For runs that nobody watches, put the agent in a
container or a virtual machine as well; see [Running with prompts off](../../README.md#running-with-prompts-off).

To watch for a while without refusing anything, set `mode: dry-run` and run `npx guards-md sync`. To take it out,
`npx guards-md uninstall`.

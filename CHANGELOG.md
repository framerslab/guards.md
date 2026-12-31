# Changelog

## 1.3.3, 31 December 2026

**If you used an earlier version:** run `npx guards-md@latest sync` in each project, look at what changed, and commit it. The check itself is a file in your repository, so a new version of the program does not change it. Codex asks you to approve the check again when its line has changed.

### Closed

- 38 further ways to open a listed file by a shell command, and search tools that print the lines of a listed file.
- An edit that would let a listed file past `.gitignore` or another ignore file is refused.
- Your own patterns in `.guards/custom-detectors.json` now count in the check of the agents, in `gate`, in both commit checks and in front of MCP servers. Before, only `pipe` and the MCP tool used them.
- Python: `denylist`, `allowlist`, `code_diff_immunity` and `style` in GUARDS.md were read and not used.

### Agents

- OpenCode starts again. The settings that 1.3.2 wrote stopped version 1.
- New: Antigravity. Tested with the real programs: GitHub Copilot, the Codex in the ChatGPT app, and Claude Code, Codex and Copilot on Windows.
- Claude Code asks the check about MCP tools too.
- Cursor: the check runs before every call, and a check that cannot start refuses.

### Installing and removing

- Settings files are changed in place. Comments, order and spacing stay, and a file that cannot be changed safely is left alone with the reason.
- Uninstall takes out only what the installer wrote. It leaves a `.guards` folder of another program alone.
- `doctor` prints the paths it tried and the version that wrote the check, and reports a Git check that is only half in place.

### The format

- `deny_paths` reads like a `.gitignore`: `.env` counts in every folder, `/.env` only at the top, `secrets/` is a folder with everything in it. Before, `.env` without `**/` closed only the file at the top.
- `guards_spec: 1.0` works without quotes. Tabs, and patterns that are numbers or lists, are refused in all eight languages.
- `check` reports patterns that would close nothing, such as `!name` and `{a,b}`.

### Library and packages

- Streams: a key in what a model thinks aloud, in a refusal or in plain text is replaced, as in the answer itself.
- Streams: text parts keep their order, no event number comes twice, and what a model thinks aloud stays out of its answer.
- `guards-core` no longer installs a `guards-md` command.
- Each package carries its licence.

Earlier versions are described in the [releases](https://github.com/framerslab/guards.md/releases).

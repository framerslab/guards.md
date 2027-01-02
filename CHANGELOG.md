# Changelog

## 1.6.3, not released yet

**`delete_files` covers files that git ignores.** A local database, uploads or notes that `.gitignore` names were open to `rm` until now, although nothing brings them back. They are asked about, by their own name too. What a build, an installer, a test or an editor makes again goes through as before: `node_modules`, `vendor`, `.terraform`, caches, logs and the like.

**A repository inside the project is asked itself.** `cd tool && git reset --hard` was judged by the changes of the repository around `tool`. It is judged by those in `tool` now.

**A variable in front of a command doesn't hide it.** `$DRY npm publish` went through in 1.6.2, and ran when `$DRY` was empty.

## 1.6.2, 1 January 2027

**Ordinary work goes through again.** With `delete_files` in the file, 1.6.0 and 1.6.1 stopped commands that lose nothing: `find . -name "*.log" -exec rm {} \;`, a loop with `rm -r "$d"` over `dist` and `build`, `rm -rf "$ROOT/dist"` in a build script, a script that removes its own temporary folder, `rm -f .git/index.lock`, `rm -rf notes.txt`, `git clean -X`, and `git clean -fd -e notes` where only `notes` would be lost. `bash -n release.sh` only reads the script, and goes through too. So does `gh pr edit`. And `psql -c "COPY (SELECT * FROM users) TO STDOUT"` was stopped in every version until now, with or without rules for actions.

**The check follows more of what an agent writes:**

- **Scripts in JavaScript, TypeScript, Python, Ruby, Perl and PHP:** `node release.mjs` is refused when the file runs `execSync("npm publish")`, and `python deploy.py` when it runs `subprocess.run(["kubectl", "apply"])`. What a script does by itself, such as a request, still goes through.
- **A script that the same line writes and starts:** `echo "npm publish" > s.sh && sh s.sh`.
- **Other names:** an alias of git (`git p`), and an alias or a function of the same line.
- **Programs that start another one:** `tmux`, `screen`, `nix develop .#ci -c`, `conda run`, `lerna exec`, `xargs` with words from a pipe, and more.
- **Deletions:** `rm -rf $DIR` without quotes, `find ... | xargs rm`, `rm` of a file with changes that are not committed, and `git reset --hard`, `git switch -f` and `git restore :/` from a folder below the top, which take changes away in the whole project. `git clean -x` is asked about ignored files too.
- **GitLab and Gitea:** `glab mr rebase`, `tea pr merge`, and the web addresses of GitLab for merges, commits, issues and comments.

**`npx guards-md init --hooks --actions`** writes a file with six rules that ask first: `publish_package`, `push_code`, `deploy`, `delete_data`, `delete_files` and `spend_money`. `npx guards-md doctor` says which rules your file has, and in which of your agents a question becomes a refusal. `npx guards-md check` names them too.

**A list of 5,712 calls is a test of the repository.** Each stands there with the answer it has to get, and more than half of them have to go through. 1.6.1 answered 126 of them wrongly. [`scripts/action-calls.json`](./scripts/action-calls.json)

[docs/actions.md](./docs/actions.md) says for every name what counts, and what the check still doesn't see.

## 1.6.1, 1 January 2027

**All ten languages read `guards_spec: "1.1"`.** The libraries for Python, Go, Rust, Java, .NET, Ruby, PHP, Elixir and C++ refused a file with rules for actions in 1.6.0. Now they read it and hand the rules to your program as `actions`, each with its decision, its commands and its tools. They don't stop a command by themselves: that is done by the check in your coding agent, by `mcp-guards`, and by `guardToolCall` in `guards-sdk`. A file that says `"1.0"` is read as before.

The ten share 268 test cases now, 40 of them for version 1.1.

## 1.6.0, 1 January 2027

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change before you write `actions` into a file. The check of 1.5.3 and older reads only `guards_spec: "1.0"`, and refuses every call while the file says `"1.1"`.

**Rules for actions.** `GUARDS.md` can say now what an agent may not do, or only after your yes:

```yaml
---
guards_spec: "1.1"
actions:
  publish_package: deny
  delete_data: deny
  push_code: ask
---
```

- **Nine names** have a meaning: `publish_package`, `push_code`, `deploy`, `delete_data`, `delete_files`, `spend_money`, `post_public`, `send_email` and `send_message`. Each stands for a list of commands, web addresses and tools, all of them in [docs/actions.md](./docs/actions.md).
- **`deny`** refuses the call, and **`ask`** holds it until a person has said yes to this one call. Claude Code, GitHub Copilot, Gemini CLI and Antigravity can show that question. In every other agent `ask` refuses. The rules hold with the prompts off too.
- **Scripts of the project are read:** a script in `package.json`, a target of a `Makefile` or a `justfile`, and a shell script. `npm run release` is refused when it runs `npm publish`.
- **`delete_files`** asks git what it has. `rm -rf src/old` goes through when everything in it is committed, and is refused when a file in it is not.
- **Rules of your own** take patterns for commands and tools: `commands: ["prisma migrate deploy"]`, `tools: ["*refund_order"]`.
- **Reading, dry runs and plans go through**, and so does a text that only speaks of a command, such as `echo npm publish`.
- **The check that `npx guards-md init --hooks` sets up applies the rules.** So do `mcp-guards` in front of an MCP server, where `ask` refuses, and `guardToolCall` in `guards-sdk`, which leaves the question to your app.
- **The libraries for the other languages follow.** In 1.6.0 they read `"1.0"` only, and refuse a file that says `"1.1"`. If a program of yours in Python, Go or another language reads the same `GUARDS.md`, leave `actions` out for now.

**The format is 1.1.** `actions` is the one new key, in [section 10 of the specification](./SPEC.md#10-rules-for-actions-11). A file that says `"1.0"` means what it has always meant and needs no change. `actions` in such a file is an error.

## 1.5.3, 1 January 2027

**A search is asked about ignored folders and about the folder above.** `rg -g secrets -g 'secrets/**' KEY .` goes into a folder that git ignores and showed the `.env` in it. Claude Code's search did the same with these two patterns, and the one in VS Code with the second alone. A search that starts above the project, with `..` as its path, showed the project's closed files. Both are refused now, and so is a search of a folder that holds too many files to be looked through: the message asks for the folders you need. What the check says was compared with what ripgrep prints for more than 2,400 searches.

**What `find -exec` names itself is checked.** Only the files that `find` hands over were. With a filter that leaves `.env` out, as in `find . -name a.js -exec cat .env \;`, the command went through, and so did `rm .env` and `sh -c 'cat .env'` in its place, and `fd js -x cat .env`. All are refused now.

**Git commands that throw changes away.** `git reset --hard`, `git checkout -f`, `git switch -f`, `git checkout .` and `git restore .` are refused while a closed file holds a change that stands in no commit, or is staged and in no commit at all: git has no copy of it. `git stash` keeps one and goes through. `git add -p`, `git reset -p` and their like print every change, so they are asked like `git diff`.

**A variable holds what it really holds.** In `f=.env; f=README.md & cat "$f"` the second value is set in another shell, and `.env` was shown. The same held behind a pipe, behind `f\=README.md`, which is no assignment, and for a value from `${d:=sub}` in a command that does not run. Small scripts made at random found these too.

**Options that start a program are read.** `ssh -o 'ProxyCommand=cat .env'`, `rsync -e`, GNU `tar -I`, `man -P`, `GIT_EXTERNAL_DIFF`, `expect` and `:!` in `vim` start a program on your computer, and its command is judged like any other now. `rsync -e "ssh -i ~/.ssh/id_ed25519"` goes through as before.

**More everyday commands go through.**

- **Unstaging.** `git restore --staged .env` takes what was added of the file out of the next commit and leaves the file itself as it is.
- **The first `.env` of several folders.** `for d in apps/*/; do [ -f "$d/.env" ] || cp "$d/.env.example" "$d/.env"; done`, and the same with `if`. The question has to stand right in front of the copy and name the same file.
- **What a script is given.** In `python3 manage.py test app.tests.RsaTest.test_rsa_key` and `node i18n.js --key event.key` the last word is a test or a label, as long as no such file is there.
- **Searches that print nothing of a closed file.** `rg -q KEY .` prints nothing at all, `-w` and `-x` take whole words and whole lines, and with `-S` a capital letter counts.
- **Branches that are named like files.** In `git checkout fix/event.key` and `git diff main fix/event.key` the name is a branch.
- **A repository beside this one.** `git -C ../other commit --no-verify` is that repository's business, unless it has a GUARDS.md of its own or is a second working folder of this one.

**A commit of thousands of files is checked in time.** `git cherry-pick` of a commit with 3,500 new files took the check up to ten seconds, and takes less than one now.

**When the check cannot start, more agents refuse.** That happens where an agent finds no Node. Cline on macOS and Linux, and older versions of Windsurf, went on without the check then. Gemini CLI went on when the check ended with an error. All three refuse the call now. Antigravity got its refusal on Windows together with an error code, and it takes no answer that comes with one. Now it comes without. Run `npx guards-md@latest sync` and commit the change. Gemini CLI then names the changed lines once and runs them. Claude Code before 2.1.295 and Codex before 0.173 go on without the check, so update those. So does every Codex whose hook was written by `guards-md` 1.3.2 or earlier. `sync` leaves that hook alone, because you have approved it. Run `npx guards-md@latest init --hooks --agent codex` once, commit `.codex/hooks.json` and approve the hook again. [What each agent does](https://www.guards.md/agents/#without-node)

**The check stays on in branches that are older than it, also outside Claude Code.** A session keeps the line that it read at its start, and on a branch without `.guards` that line found no check. In GitHub Copilot and Antigravity every call was then refused, `git switch` back too, and Gemini CLI went on without the check. Now the line goes on from the copy in the git folder, as Claude Code's does. Cursor's line does the same. In Gemini CLI and Copilot's command line the agent may make that switch itself. Where there is no copy, each call is refused, and the message says what is missing.

- **Codex.** On such a branch it refuses each call, as before, with the words `PreToolUse hook failed`, and you switch back in a terminal. Its line stays as it is, because you read and approve it there.
- **Cursor and Antigravity.** Cursor loads its hooks again when their file changes, and Antigravity starts them in the folder `.agents`. On a branch without those files they may start no check at all, so there `git switch` to one stays a step for you.

**From this version on, an older `guards-md` leaves the check of a newer one alone.** A pinned package, a global install or a CI job with a version in it put its older check over the newer one and said "Synced". `sync`, `init --hooks`, `install-hooks` and `lock` now write nothing then, name both versions and what to run, and end with 1. With `--json`, all but `install-hooks` give `hookVersion`, `programVersion` and `reason`. `doctor` sends you to the newest version too. To put the older check in place all the same, add `--downgrade` to `sync` or `init --hooks`. 1.5.2 and earlier do not know this and write over a newer check as before, so raise the version where you have pinned one.

**Aider: a `read:` of your own no longer takes the check out.** When `.aider.conf.yml` had a `read:` or a `lint-cmd:` of your own, `sync` took out both of ours and then said that all was well. Now only the key you set is left to you, and the other one stays. Where you have to add something by hand, `sync`, `sync --check` and `doctor` say so each time. If you have such a file, `sync` puts the missing key in. A file in braces, as JSON has them, or with a `...` line at its end is left as it is, since a line below that would break it, and you are told what to add.

**`sync --check` fails where it cannot open an agent's folder.** When git ignored `.claude` and nobody was allowed to open it, the answer was PASS. It names the folder now and ends with 1, as `doctor` did.

**The plugin for OpenCode passes `eslint-config-next`**, which asks for a name for what a file exports.

## 1.5.2, 1 January 2027

**The check knows better which folder a command runs in.** In these lines the last command reached the `.env` at the top of the project, and 1.5.1 let them through:

- `cd frontend && npm test`, with `grep -rn KEY .` on the next line, when there is no `frontend`. The search then runs where the line began. The same held for `cat .e*`, `find . -exec cat` and `rm -rf ./.e*`.
- `cd app && npm run dev & cat .e*`: the `&` takes the `cd` into a shell of its own.
- `(false) && cd app; cp .env.example .env`, and `cd nosuch/../app; cp .env.example .env`: the `cd` is never reached, or it fails.
- `cd sub; cat "$(cd .. && pwd)"/.e*`, the same with `"$(dirname "$PWD")"`, and behind `cd -` or `popd`.
- `cd src/deep; while [ ! -f package.json ]; do cd ..; done; grep -rn KEY .`: a loop that goes up.

They are refused now. A folder that the line makes itself counts as there, as before: `git clone ... && cd app`, `mkdir -p dist && cd dist`.

**Work in the folders of a project goes through more often.** 1.5.1 refused these for a `.env` at the top that they don't touch:

- `for d in apps/*/; do (cd "$d" && git clean -fdx); done`
- `cd app && cd .. && cd lib && grep -rn KEY .`
- `cd app 2>/dev/null; cp .env.example .env`, when `app` has no `.env` yet.

**Small shell scripts made at random are a test of the repository.** The check is asked about each one, and what it lets through is really run in bash and zsh in a folder of its own. Then `.env` has to be as it was, and what stands in it may not be shown or stand in another file. While 1.5.1 and 1.5.2 were made, more than seven million of them found what our written lists had not. The test runs for 45 seconds on Linux, macOS and Windows.

## 1.5.1, 1 January 2027

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change. If `mcp-guards` stands in front of your MCP servers, run `npx mcp-guards@latest wrap-config .mcp.json` too. Where an agent was left out then, such as Claude Code because of a comment or a comma too many in `.claude/settings.json`, take that out and run `npx guards-md@latest init --hooks` once more, with the same `--agent` if you gave one: earlier versions kept no note of it for `sync` to go by. `doctor` names such a file.

**Everyday commands that were refused go through.**

- **The first `.env` of a fresh clone.** `npm install && cp .env.example .env` and `git clone ... && cd ... && cp .env.example .env` were refused, because the check thought of the `.env` that the line makes. They go through as long as there is no `.env`. So does the same copy in an `if` or behind `test -f .env ||` when it cannot run.
- **Words that only look like files.** A search pattern, a label or the name of a test is no file: `git diff -I 'item.key'`, `node --test --test-name-pattern='event.key'`, `pytest -k test_invalid_rsa_signature`.

**`git clean -fdx` is refused when it would delete a closed file** that git has no copy of, such as `.env`. The message names the `-e` that keeps it. A folder that two patterns close, such as `dist/secrets`, can't be deleted as a build folder any more. `git log -pw`, `-pU5` and `-pS KEY` count as printing a patch.

**Long sign-in tokens are found in every language.** A token with many groups in it, or signed with a 4096-bit key, came out whole. So did a long value behind `Bearer`, and the end of a long value behind `ACCESS_TOKEN=` in JavaScript, Ruby, PHP, .NET and Elixir. In Python a key that touched a letter outside ASCII, such as a Chinese one, was not found at all. Ruby, PHP, .NET and Elixir know `Bearer` and `Basic` now. Two new shared cases hold every language to it.

**The JavaScript library and `mcp-guards` find more, and lose less.**

- **Passwords in objects.** `{ password: '...' }` went through in tool calls, tool output, memory records, requests and answers, while the same data as text was caught. A value is now read together with its name, and the names of fields are looked through too. Labels and messages stay, such as `{ labels: { password: 'Mot de passe' } }`, and so does a passphrase of several words.
- **Closed files in MCP calls.** `mcp-guards` knew 14 argument names. It now refuses a closed file under any name that holds a path, in a list, in JSON text and in an address such as `file:///.../.env`. In a command it refuses what plainly opens the file, such as `cat .env` or `cp .env x`. It does not follow a command further, as the check for coding agents does. A call that only searches for `.env` or writes about it goes through. `guardToolCall` reads arguments that arrive as text and uses the same search.
- **Everything a server sends.** `mcp-guards` also looks through prompts, log lines, progress, and what a server asks the model or the person. Names of tools, schemas and pictures stay as they are.
- **Long whole numbers.** `mcp-guards` and the guarded fetch rounded every whole number over 2^53, such as the id of a message, also when there was nothing to take out. They pass as they were written now. Node 18 and 20 cannot do that, so there they are still rounded.
- **Ordinary text stays.** `256 512 1024` became a phone number, `3 files in Google Drive` a street address, and the address npm writes for a Git dependency lost its host. Three groups of digits with only spaces between them need a word such as `phone` or `call` near them now.
- **The order of an answer.** A refusal or a thought that came in the same event as the end of an answer was given out end first.
- **Answers that are cut off.** When an answer of the OpenAI Responses API failed or reached its limit, its last event repeated the whole text unread.
- **Text about keys.** An answer that mentioned the first line of a private key lost everything behind it. Now only a key is taken out, also from a web page, a coloured terminal or a log with a prefix in front of each line.
- **More addresses.** `redis://:password@host`, `postgresql+psycopg2://` and short host names, and keys of OpenRouter.
- **Long lists.** 40,000 lines with an e-mail address took 24 seconds on our machine and take less than one.

C++ has the same rules for text, except for the one about keys: it still takes out everything behind the first line of a key.

**Your own text stays when the tool writes beside it.**

- A line that you add under our heading in `AGENTS.md` or `llms.txt` goes below the block at the next `init`, `sync` or `uninstall`, and the command names it. It used to be deleted. (`init` looks at `llms.txt` only with `--link-llms-txt`.) In Python, `init` does the same with `AGENTS.md`. In Go, Rust and Java, `init` writes the whole block anew, so put your lines below it. The block in `AGENTS.md` says in its first line whose it is.
- The address that you gave with `--policy-url` stays in `llms.txt` when a formatter has been over our line, and when `init --link-llms-txt` runs again without it.
- A line that you add inside our block in `.aider.conf.yml`, such as a second entry under `read:`, stays there at `init` and `sync`, and `uninstall` leaves it in the file.
- `uninstall` gives back a settings file in which a place was empty, such as `"hooks": null`, as you had it. That holds for each such place, also when `sync` filled one of them later.
- `init --force` writes a new `GUARDS.md` and keeps the old one, byte for byte, as `GUARDS.md.bak`. It used to be replaced with no copy in Python, Ruby, Go, Rust and Java. In Node it also names the entries of your `deny_paths` that the new one does not have. With `--link-llms-txt`, `--force` is for a generated `llms.txt` alone and leaves `GUARDS.md` as it is.
- `init --link-llms-txt` leaves an `llms.txt` alone that leads out of the project, is not UTF-8 or holds one of our marks without the other. It says why and ends with exit code 1. `sync` leaves one alone that leads out of the project.
- `convert-guardrails` refuses an option it does not know and a header that starts loosely or never ends, and names the files that your text closes and `deny_paths` does not.
- The check is marked as generated in `.guards/.gitattributes`, so that GitHub folds it in a pull request and does not count it among your languages.
- `eslint . --max-warnings=0` and `prettier --check .` pass after an install. The check has a mark for ESLint, and a `.prettierignore` that you have gets lines for the files that `sync` writes again. `uninstall` takes them out. In a project that uses Prettier and has no such file, the command says which line to put in one.
- `sync` leaves our block in `AGENTS.md` alone when a formatter has only wrapped its lines or put empty ones between them.

**The commands say what is wrong.**

- `doctor` and `sync --check` fail when an agent has lost its check, or could not be set up in the first place. They name the agent and the file. The settings can be deleted, written over or broken, or hold a matcher that leaves out Bash or Read, and Aider's can have lost the entry for `GUARDS.md`. `doctor` used to say OK. In a checkout without the settings, because Git ignores them, `sync --check` has nothing to compare and passes.
- `init` prints first what it could not set up. A comment or a comma too many in a settings file is named with its line. With `--json`, `unchecked` lists the agents that are checked in part only, as `sync` does.
- A file that may not be read or written is named in one line, before anything is written into it. `init` goes on without an `AGENTS.md` like that. When the note of what was installed, `.guards/managed.json`, may not be read, `init --hooks`, `sync` and `uninstall` change nothing and end with 1. `doctor` and `check` pass over a folder they may not open.
- `--help` works after every command, an unknown command is named, and `check` and `names` refuse an option they do not know.
- `lock` leaves a `config.toml` alone that is not TOML, and prints the lines to add when Codex has a permission profile of your own.
- `uninstall` names what of ours it could not take out, such as a file that may not be written or a block that has lost one of its two marks, and ends with 1. The note stays then, so that the next run can finish. Where it could not read a file, it used to say that the file starts the check. Now it says just that it could not read it.
- A `GUARDS.md` that does not start with a bare `---` is told what to take out or put in. 1.4.0 read a file with a space behind that first `---`, and 1.5.0 refuses it: take the space out.

## 1.5.0, 1 January 2027

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change, before you write a file in the new form. The check of 1.4.0 and older does not know it and refuses every call until the file is changed back.

**If you stream answers through the Python or Go library, update now.** Up to 1.4.0 a part of a 4096-bit private key came through when the answer arrived in pieces, 18 of its 50 lines in our test. In one piece it was always taken out. Now it is taken out whole in every language.

**GUARDS.md 1.0 is final.** If you have a file from December, check its patterns and move any settings you rely on in subfolders to the file at the top. [Section 8](./SPEC.md#8-files-from-before-10-was-final) lists the changes.

**`deny_paths` stands at the top of the file.** It stood under `pii_redaction`, as if a `.env` were personal data. `init` writes the new form, with short patterns:

```yaml
---
guards_spec: "1.0"
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
---
```

**`pii_redaction` is called `redaction`,** since it is about keys and passwords as much as about personal data. The reader still accepts the old name. If both places contain `deny_paths`, it reads the list at the top first and adds any new entries from `pii_redaction`. Use only one of `redaction` and `pii_redaction` in a file.

**A subfolder can only add closed files.** Only its `deny_paths` counts, including the list under `pii_redaction`. For example, `/config/x` in `apps/pay/GUARDS.md` closes `apps/pay/config/x`. A file with just the version adds nothing. It used to add the seven defaults and set `mode: enforce`.

A subfolder used to be able to tighten `mode` or `boundaries`. Now the reader ignores every other setting there, even in a dependency with its own complete file. The top file sets `mode`, `boundaries` and `redaction`, and `allow_subdir_relax: true` opens nothing. If the reader cannot read a subfolder's list, it closes only that folder.

**A closed file is closed whatever `boundaries` say.** With `tool_call: off` or `flag` the library let a call to a closed file through. Only `mode: dry-run` does that now.

**A pattern that fits a folder closes everything in it, as in `.gitignore`.** `secrets` and `.ssh` closed only a file of that name, and nothing in a folder called so. `secrets/` still matches folders only. A pattern such as `.env.*` now leaves `.env.example` open. To close it too, name it or add `*.example`.

**A folder on the list can't be taken whole.** With `secrets/` on the list, `cat secrets/a.txt` was refused, but `tar cf x.tar secrets`, `cp -r secrets public`, `rm -rf secrets` and an upload of the folder went through. Now they are refused as well. A folder that a build makes again, such as `node_modules/`, can still be deleted.

**Patterns that would close nothing are errors.** `!keep.env`, `{a,b}.txt`, a backslash, `a//b` and `a**b` looked like rules and matched no file. The message says what to write instead. The reader also refuses files it used to read loosely, including `mode:dry-run` without a space, a key with no value and an empty list entry.

**Saving text.** The default for `memory_write` changed from `verify_and_redact` to `redact`. Both spellings now mean `redact`. The check that `premise_guard` used to request when saving text is now a library setting. Readers still accept that key and its alias `anti_gaslighting`, along with `issuer`, `standard`, `license` and `preset`. New files leave them out.

**The specification is rewritten in plain words,** and the page on the site is made from [`SPEC.md`](./SPEC.md). It says how the format grows: a new key needs a new version number, and a program that meets a newer file says so and stops.

**Every reader gives the same answer.** For a file written loosely, one language refused what another read: `deny_paths:[]` without a blank, a no-break space behind an entry, two quoted entries without a comma. Each such point has one answer now. The shared test cases went from 69 to 226, and with every change to one of them the readers of all ten languages also answer the same [45,041 made-up lines](./conformance/agree/README.md) on Linux, macOS and Windows, and a program compares the answers. Readers run the cases for reading files, matching paths and joining subfolder lists. Programs that check text run the cases for running answers. The two converter cases test the tool alone. Programs test the calls they cover separately.

**On Windows the check knows PowerShell and `cmd`.** Codex and Gemini CLI run PowerShell there. The check now follows names that are put together (`Join-Path`, `'.e' + 'nv'`), `Invoke-Expression`, `Start-Process`, text that is piped into another program, and loops over files in `cmd`. A file that an agent writes with a here-string is no longer refused because of the braces or the quoted names in it, and neither are searches, comparisons and messages that only mention `.env`. With 1.4.0, 44 of our own test calls went the wrong way on Windows, most of them programs that keep the project's folder in a variable. Those are mended. We now run the test calls, the installer, the git hooks, the lock and the MCP proxy on Linux, macOS and Windows with every change to them.

**There is a library for Elixir,** [`guards_md`](./packages/guards-ex/README.md). It is not on Hex yet, so Mix takes it from the repository. It reads the file, says whether a path is closed, and takes keys and personal data out of a text or of an answer that arrives in pieces.

## 1.4.0, 31 December 2026

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change. If `mcp-guards` stands in front of your MCP servers, run `npx mcp-guards@latest wrap-config .mcp.json` too. Earlier versions passed several calls in one message on to the server unread.

**New: `npx guards-md lock`** closes the files on your list to scripts too, in Claude Code and Codex.

The check reads the commands an agent asks for, so a script that the agent writes and then runs could still open `.env`. Claude Code and Codex both come with a sandbox. `lock` puts your list into it, and the operating system then refuses those files to every command these two agents run and to everything such a command starts.

- It is off until you run it. `init` does not turn it on.
- It looks through the project first and prints what will stop working and what stays open, each with the line that changes it.
- `--except "npm run dev"` lets one command through in Claude Code. `--free` opens commits, the network and the package caches in Codex.
- `.env.example` and other templates stay open, and so do the public certificates that `pip` and others bring along. A second name for a listed file is shut, and so is what a listed link leads to, and the copies that VS Code, Cursor and Claude Code keep of your files.
- It names what it can't close: a listed file that is committed, since `git show` prints git's own copy, and, on a Mac, a file that opens in a copy of its whole folder.
- No command can make, change, move or delete a listed file. Where a package comes with a `.env` of its own, or a Python virtualenv is called `.env`, it says so beforehand.
- With the lock on, the check refuses a `git switch`, a merge or a rebase that would change files of the agent or of the editor which the sandbox keeps as they are. Git would leave the old file there and say that it worked, or stop half way.
- If your own Codex settings choose a permission profile, the lock is built on it, so your rules go on counting.
- `sync` keeps it in line with the list, `doctor` says whether it is on and in order, `lock --off` and `uninstall` give the settings files back as they were.
- Where it cannot work it writes nothing and says why: Claude Code on Windows itself, Linux without `bubblewrap` and `socat`, a settings file that is in git, more single files than a sandbox takes.

It does not cover MCP servers and hooks, which run outside the sandbox, and Codex with `--yolo`. [What to know before you turn it on](./README.md#close-the-files-to-scripts-too)

We had Claude Code and Codex run 85 commands that print a closed file, with the prompts off. On a Mac all 85 do with nothing installed, 11 with the check, 8 in either agent's own sandbox when it is set up by hand, and none with the check and the lock ([the list](./scripts/agents/ways.json), [the test](./scripts/agents/ways.mjs)).

**`npx guards-md uninstall` takes out more.** MCP servers that `mcp-guards wrap-config` had put behind it start as before again, and `npx mcp-guards wrap-config .mcp.json --off` does the same by itself. It names what stays: `GUARDS.md`, and `guards-sdk` if you added it to your app.

**The check stays on in branches that are older than it.** In Claude Code, changing to such a branch was refused, and after `gh pr checkout` of an older pull request every call was refused until a person went back in a terminal. The check now goes on there from a copy in the git folder. `npx guards-md@latest sync` writes the new start line.

**One program that edits several files goes through when it keeps the project's folder in a variable.** It is refused where it names the policy, the check or the agents' settings, or takes the folder as a whole.

**`doctor` says whether Codex has approved the check.** Codex runs a project's check only after you approve it in `/hooks`. Until then nothing is checked there, and `init` and `doctor` now say so for this computer.

**Fewer deny rules in `.claude/settings.json`.** Of the rules for reading, `sync` keeps the one for `.env` at the top. Claude Code hands each of them to its sandbox, and there the others slowed every command down in a large project. The check refuses those reads as before.

**`mcp-guards` passes no batch on.** A client could put several messages into one array, and the calls in it reached the server unread, as did a call without an id. MCP dropped batches in June 2025 and current clients send none. Each message of a batch now gets an error, and what a server sends in one is looked through.

**When git is slow,** `git show` of a commit is refused and can be tried again. Before, the check then looked only at the files that are there now.

## 1.3.8, 31 December 2026

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change.

**The check gives its answer after ten seconds at the latest.** A command made for it could keep the earlier versions busy without end, or use up their memory: a file pattern with dozens of stars, tens of thousands of commands in one line, a named pipe where the check reads a file, a variable that doubles itself. Current versions of Claude Code, Codex and Cursor then refuse the call, Claude Code and Codex after ten minutes of waiting. GitHub Copilot, Antigravity and Gemini CLI run it after 15 to 60 seconds, also when it reads a listed file. What the check can't judge in ten seconds is now refused, and the message says so.

**Faster with many folders in one command.** For `rg hello packages/*` and `git checkout -- packages/*` the check started git once or twice for every folder. With 160 packages that took 8 to 28 seconds on a Mac, and now it takes about one.

**GitHub Copilot waits for the check as long as it does by itself,** 30 seconds instead of 15. `sync` writes that.

No rule has changed.

## 1.3.7, 31 December 2026

**If you installed an earlier version:** run `npx guards-md@latest sync` and commit the change. The check is a new one.

**`init --hooks` sets up the agents you use.** Claude Code, Codex and OpenCode as before, and now Antigravity, Gemini CLI, Cursor, GitHub Copilot and Cline too when they are on your computer. Before, they were set up only where the project had files of theirs, and nothing said that they were left out. `--agent claude,codex` sets up the ones you name and no other.

**The check stays out of the way of ordinary work.** These were refused and pass now:

- Sign-in code, its messages, its types and its tests: `errors.password = 'Password is required'`, `{ accessToken: newAccessToken }`, `password: 'Password123!'`, `STRIPE_SECRET_KEY=your_stripe_secret_key`, `postgres://app:${process.env.DB_PASSWORD}@db/shop`, `sk-ant-...`. Keys of a known form and values that are no words are refused as before. A password made of plain words only is no longer seen, and in a test file a simple one such as `Summer2024!` isn't either.
- An edit that takes a key out of the code, and a patch that only shows one.
- `grep -rn word .`, `rg word` and `git grep word` when no line of a listed file fits.
- Starting a program with its `.env`: `node --env-file=.env server.js`, `docker run --env-file .env app`, `docker compose --env-file .env up`. `docker compose config`, `docker run ... env` and `node -p process.env` are refused.
- `[ -f .env ] || cp .env.example .env`, `cp -n .env.example .env`, `grep -q KEY .env`, `git diff -S '.env'`, `jq -n '.env'`, and a `.pre-commit-config.yaml` without a step of ours.

**More ways to a listed file are closed:**

- One-line programs that name a file with a blank in its path, or join the name: `os.path.join`, `path.join`, `Path(...) / ...`, a name read after `os.chdir`.
- Commands, programs, file names and `file://` addresses in the arguments of MCP tools and other tools the check doesn't know.
- git commands that put the files of before the check in place: `reset --keep` and `--merge`, `bisect`, `rebase --onto`, `read-tree`, `sparse-checkout`, `revert`.
- On a Mac, a look-alike letter in a name (`server.\u212Aey` opens `server.key` there).
- A name glued to an option (`curl -d@.env`, `gh issue create --body-file=.env`), a text handed to `ssh`, `sqlite3` or `env -S`, `git cat-file --batch`, and names from `git show --name-only` or `git ls-tree` handed to `cat`.
- Search patterns that ripgrep reads in another way than JavaScript, such as `\p{L}`.
- A rule with a folder in it, such as `config/prod.yml`, holds in `.claude/worktrees/<name>/` too.

**What you wrote is kept.** These cases lost it before:

- `sync` and `uninstall` dropped lines you had added to the rule files for Roo Code and Continue, to the OpenCode plugin or the Cline script. Such a file is now left alone, and the command says so.
- `uninstall` deleted files that were there before and empty, such as `.cursorignore` and `.goosehints`, and a git hook with nothing in it but its first lines.
- `uninstall` added a line end to an `AGENTS.md` that had none.

**Advice you can follow as it is printed:** paths with a blank in them are in quotes, a second folder on the command line is refused, `doctor` finds the check from a folder below the top, and outside a git repository nothing tells you to commit. `compile --out <file> --json` writes the file.

**Faster:** `git log -p | head -50` no longer walks the whole history, a new branch takes fewer git processes, and thousands of line ends behind a command cost nothing. `git log -p` over a history that is too long to look through in a moment is refused, with the way to write it.

## 1.3.6, 31 December 2026

**If you installed 1.3.5 or earlier:** run `npx guards-md@latest sync` and commit the change.

More ways past the check, found by reviewers and by our own reading of it. Each was run for real, and each is in the list of commands we test now:

- A one-line program that joins the file name from pieces or decodes it: `open("." + "env")`, `[".", "env"].join("")`, `chr(46) + "env"`, base64.
- Escapes that JavaScript, Perl, Ruby, awk and Python read and the check did not: `".\env"`, `"\N{FULL STOP}env"`.
- A name decoded in the shell: `cat $(echo LmVudg== | base64 -d)`.
- git commands that print a listed file which is in the history: `git log --dd`, `--binary` and `--remerge-diff`, `git diff-tree -p`, `git format-patch`, `git fast-export`, `git reflog -p`, and `git log -p` with `--invert-grep`, `-R` or `--full-diff`.
- `git checkout <old commit> -- .` and `git restore --source <old commit> .` could put older versions of `.claude/commands`, `.claude/agents` and other hooks back.
- When git took too long to say what a checkout or a reset would replace, the command went through. Now it is refused, with the reason.
- An apostrophe in a note on the same line, `/* don't */`, could hide a file name from the check.

Slow or stuck before, and quick now:

- A loop over many files, such as `for f in …; do cp $f.txt backup/$f.bak; done`, took the check ten seconds and more. It takes a fraction of a second.
- On a Mac, a command that writes to `/dev/stderr` or `/dev/stdout`, such as `npm test | tee /dev/stderr`, made the check wait for ever. It reads files only now.
- The check never asks a server for a commit that is missing from a partial clone, and it gives git a limited time.

Refused before, and let through now:

- `git switch -`, a branch name that does not exist, and switching branches while a person has an uncommitted edit in `GUARDS.md` that git would keep.
- A database address with a one-word host that is on your `allowlist`.

Also:

- `style: hash` no longer writes a hash in place of a key, a token or a password. A short hash of a weak password can be guessed back. They become `[PASSWORD_REDACTED]`, as in the other styles. All languages.
- `npx guards-md check GUARDS.md` and `doctor GUARDS.md` ended in a stack trace. The file now stands for the folder it is in.
- The site: on the page about streamed replies, the text box disappeared as soon as somebody typed in it.

A name that a program works out in any other way while it runs is still not recognised. It is in the [list of what this does not stop](./README.md#running-with-prompts-off).

## 1.3.5, 31 December 2026

**If you installed 1.3.4:** run `npx guards-md@latest sync` and commit the change.

- On a checkout with Windows line ends (`core.autocrlf`, the default of Git for Windows), 1.3.4 refused `git switch`, `git checkout <branch>`, `git reset --hard` and `git stash`, because it took the files of the check for changed. It compares them the way git stores them now.

## 1.3.4, 31 December 2026

**If you installed 1.3.3 or earlier:** run `npx guards-md@latest sync` and commit the change.

Four ways past the check, found by a reviewer on the day 1.3.3 came out:

- A file name written with escapes in a one-line program, such as `"\x2eenv"`, was not recognised.
- `git diff`, `git log -p` and `git show` printed a listed file when git tracks it. Now they are refused when what they would print includes one, and work as before otherwise.
- `git reset --hard` and its relatives could take the working tree back to before the check was added. Now they are refused when the check, the policy or the settings would be gone or different afterwards.
- A database address with a one-word host, such as `@db/`, let any password through. Only throwaway passwords and local hosts are let through now.

Also:

- Template files such as `.env.server.example` stay readable in Claude Code's own rules and in the ignore files.
- Codex is asked about MCP tools too, on new installs. An entry you approved keeps its own list until you install again.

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
- Cursor: the settings ask for the check before every call, and for a refusal when it cannot start. We have not tried it in Cursor.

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

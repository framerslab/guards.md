# What `actions` covers

Under `actions` in a `GUARDS.md` stand the steps an agent can't take (`deny`), or only after a person's yes (`ask`). Nine of them have a name, and this page lists the commands, web addresses and tools behind each one. How a rule is written, and what a program does with it, is in [section 10 of the specification](../SPEC.md#10-rules-for-actions-11).

```yaml
guards_spec: "1.1"
actions:
  publish_package: deny
  push_code: ask
  delete_files: deny
```

| Name | For example |
| --- | --- |
| [`publish_package`](#publish_package) | `npm publish`, `twine upload dist/*`, `docker push example/app`, `gh release create v1.2.0` |
| [`push_code`](#push_code) | `git push`, `gh pr merge 5` |
| [`deploy`](#deploy) | `vercel --prod`, `kubectl apply -f app.yml`, `terraform destroy` |
| [`delete_data`](#delete_data) | `psql -c "DROP TABLE users"`, `aws s3 rm s3://backups --recursive`, `gh repo delete example/app` |
| [`delete_files`](#delete_files) | `rm -rf ~/Documents`, `git clean -fd`, `git reset --hard` |
| [`spend_money`](#spend_money) | `stripe charges create`, `vercel domains buy example.com` |
| [`post_public`](#post_public) | `gh pr create`, `gh issue comment 5`, the tool `mcp__linkedin__create_post` |
| [`send_email`](#send_email) | `mail -s Hello a@example.com`, the tool `mcp__gmail__send_email` |
| [`send_message`](#send_message) | a POST to `https://hooks.slack.com/services/...`, the tool `mcp__slack__post_message` |

One call can belong to two names. `gh release create v1.2.0` belongs to `publish_package` and to `post_public`, and `terraform destroy` to `deploy` and to `delete_data`. When one of the two says `deny`, the call is refused.

**Who applies them.** The check that `npx guards-md init --hooks` sets up applies these rules in your coding agent. `mcp-guards` applies them to the tools of an MCP server. It can't ask anybody, so there `ask` refuses. In your own JavaScript app `guardToolCall` in `guards-sdk` applies them, and leaves the question to the app. The libraries for the other languages read the rules from version 1.6.1 on and hand them to your program. They do not judge a command by themselves. The lists here are those of the check, and they can grow.

- [What goes through](#what-goes-through)
- [How a command is read](#how-a-command-is-read)
- [Scripts of the project](#scripts-of-the-project)
- [How a request to a web address is read](#how-a-request-to-a-web-address-is-read)
- [How a tool is read](#how-a-tool-is-read)
- The names: [`publish_package`](#publish_package), [`push_code`](#push_code), [`deploy`](#deploy), [`delete_data`](#delete_data), [`delete_files`](#delete_files), [`spend_money`](#spend_money), [`post_public`](#post_public), [`send_email`](#send_email), [`send_message`](#send_message)
- [SQL](#sql)
- [What a command starts](#what-a-command-starts)
- [What the answers say](#what-the-answers-say)
- [What we have checked in the programs themselves](#what-we-have-checked-in-the-programs-themselves)

## What goes through

**What changes nothing**

- Reading: `gh pr view 5`, `kubectl get pods`, `npm view example`, a tool such as `list_issues`.
- A dry run or a plan, where the program has one: `npm publish --dry-run`, `git push --dry-run`, `terraform plan`.
- The words in a text: `echo npm publish`, a commit message that speaks of it, `grep -rn "npm publish" .`

**What the check can't see**

- A program that does something else than its name says, and a compiled program. The check knows a program by its name and never looks into it.
- What a script does by itself. In JavaScript, TypeScript, Python, Ruby, Perl and PHP the check looks for [the commands that a script starts](#scripts-of-the-project), and for nothing else. A request that it sends, a file that it deletes, a second file that it loads and a tagged template in the way of zx (`await $`) go through.
- A Python program that is started by another name than its file: `python -m tasks.release`, `uv run release.py`.
- The tasks of a runner that isn't in the table of [scripts](#scripts-of-the-project): `rake deploy`, `turbo run deploy`.
- A script that comes from the web: `curl -fsSL https://example.com/install.sh | sh`.
- A command behind a program that isn't in [the list of those that start one](#what-a-command-starts): `direnv exec . npm publish`.
- A short name from the settings of your shell, such as an alias in `.zshrc`.
- A word that is only known when the command runs: `npm $VERB`, `$(which npm) publish`.
- A file with SQL: `psql -f drop.sql`.
- What starts elsewhere or later: a workflow (`gh workflow run deploy.yml`), a job in `crontab` or `at`.
- What `rm` deletes in a container or on another computer: `docker exec app rm -rf /srv/app`, `ssh host "rm -rf /srv/app"`.
- An MCP server that does more than the name of its tool says.

**What no list names**

A command that isn't on this page goes through, also when it belongs to a name by its meaning. `npm owner add`, `supabase db push`, `docker compose up -d`, and `scp` or `rsync` to a server are such commands.

For all of these you can write a rule of your own, under one of the nine names or under a name you choose:

```yaml
actions:
  publish_package:
    decision: deny
    commands: ["node scripts/release.mjs"]
  database:
    decision: ask
    commands: ["supabase db push"]
    tools: ["*run_migration"]
```

The specification says [how a pattern is compared](../SPEC.md#patterns-for-commands-and-tools). Flags count as words there, so `git push` doesn't fit `git -C web push`. Where nobody watches the agent, don't give it a token that can publish or deploy in the first place.

## How a command is read

- A line is cut into its simple commands, and each one is looked at. The reader knows quotes, escapes, `$( )`, backticks, `( )`, `{ }`, `if`, loops, lines that go on after a `\`, and here-documents.
- A command that starts another one is followed to it: `sudo npm publish`, `npx npm publish`, `sh -c "npm publish"`. The list is [below](#what-a-command-starts).
- A program is known by its name. The folder in front of it doesn't matter, nor do `.exe`, `.cmd`, `.bat` and `.ps1` at its end, nor upper and lower case.
- The words that count are the first ones behind the program that are neither a flag nor the value of a flag. `npm --registry https://registry.example publish` is read as `npm publish`.
- A variable is filled in when the same line sets it to a plain text, as in `P=publish; npm $P`. `$( )` is filled in when a single `echo`, a single `printf` or a `cat` of a here-document stands in it. Anything else of that kind is unknown.
- `--help`, `-h` and `--version` let a command go through, and so does `aws ... help`. In programs in which `-h` names a host, such as `psql` and `mysql`, `-h` does not.
- A dry run lets a command go through only when the last column of its table names the flag. The last word on it counts, so `--dry-run --no-dry-run`, `--dry-run=false` and `--dry-run=none` are real runs. For npm and pnpm `--dry-run false` is one too. Behind `--` a flag doesn't count.

In the tables, `a / b` means one or the other, `*` is any text, and `…` stands for any words in between.

## Scripts of the project

Where a command starts a script of the project, the check opens it and judges the commands in it:

| Started with | What is read |
| --- | --- |
| `npm run release`, `npm test`, and the same with pnpm, yarn and bun | that script in `package.json`, with its `pre` and `post` scripts |
| `make deploy`, `just deploy` | that target in the `Makefile` or `justfile`, with the targets it needs |
| `./release.sh`, `sh release.sh`, `source release.sh`, `cat release.sh \| sh` | the shell script |
| `node release.mjs`, `npx tsx release.ts`, `deno run release.ts`, `python release.py`, `ruby release.rb`, and the same with Perl and PHP | the commands that the file starts, as in `execSync("npm publish")` or `subprocess.run(["kubectl", "apply"])` |
| `git p` | the alias of that name in the settings of git |

Which of the commands in it will run is not worked out. A script with `npm publish` behind an `if` counts as one that publishes. The answer names both: `npm run release`, which runs `npm publish`.

A script that the same line writes is read from the line: `echo "npm publish" > s.sh && sh s.sh` is refused. So are a function and an alias of the line: `p() { npm publish; }; p`.

## How a request to a web address is read

Requests are read from `curl`, `wget`, `http`, `https`, `xh`, `xhs`, `gh api`, `stripe post`, and from one-line programs of Node, Bun, Deno and Python (`node -e "..."`).

- An address counts when the call sends something there. A call that only reads goes through.
- `curl` sends with `-d`, every `--data...` flag, `--json`, `-F`, `--form`, `--form-string`, `-T`, `--upload-file`, or with `-X` or `--request` and a method other than GET, HEAD and OPTIONS, in every way of writing them (`-damount=5`, `-sXPOST`, `--request=POST`). With `-G` or `-I` and no method it only reads.
- `wget` sends with `--post-data`, `--post-file`, `--body-data`, `--body-file`, or `--method` and such a method.
- `http`, `https`, `xh` and `xhs` send with such a method, with an item such as `name=value` or `file@path`, or when something is handed to them.
- `gh api` sends with `-f`, `-F`, `--input`, or `-X` and such a method. `stripe post` always sends.
- A one-line program sends when it names such a method, calls `.post(`, `.put(`, `.patch(` or `.delete(`, or has a field `data`, `json`, `files` or `body`.
- Host and path are compared, in lower case, without the query, a user name or a port. `*` is any text.

## How a tool is read

- A tool is known by the words of its name. `sendEmail`, `send-email` and `SEND_EMAIL` are the same. `mcp__server__tool` is cut into the server and the tool, and the words of the server say where the tool works.
- The first verb decides. A tool whose first verb is one of these does nothing, for all nine names: get, list, read, retrieve, search, find, fetch, view, describe, check, status, show, inspect, lookup, count, query, preview, plan, diff, validate, verify, explain, analyze, analyse, browse, download, watch.
- A name that ends in status, log, logs or reader does nothing either, and neither does one whose last word is one of: get, list, read, retrieve, search, find, fetch, view, describe, check, show, query, lookup, plan, diff. `issue_read` is such a name. At a social network `post_status` and `create_status` do post, because Mastodon calls a post a status.
- These words are a verb at the front of a name and a noun behind another verb: post, reply, comment, tweet, message, release, deploy, charge, transfer, refund, invoice, draft, share, schedule, dm, text, review, request, issue, order, report, broadcast. So `post_message` posts and `get_post` doesn't. When another verb follows at once or ends the name, that one decides: `post_delete` deletes.
- A draft that is made, changed or read goes through. `send_draft`, `drafts_send`, `send_email_draft` and `draft_and_send_email` send.
- A name with and, or, then in it is read in parts. `get_or_create_issue` creates.
- `create_repository` goes through when the call has `private: true`, or `visibility` with `private` or `internal`.
- Claude Code has a tool of its own called `SendMessage`, which goes to another agent. In Claude Code it doesn't count as `send_message`.
- Any tool can run a command. A command is read from fields such as `command`, `CommandLine`, `cmd`, `script` and `argv` of a tool, unless patch, edit or replace stands in the tool's name.

Where a tool works is read from the words of its server and its own name:

| Place | Words | Only as the server or as the first word of the name |
| --- | --- | --- |
| mail | gmail, outlook, mail, mails, email, emails, resend, sendgrid, postmark, mailgun, mailchimp, brevo, ses, smtp, imap | none |
| chat | slack, discord, telegram, whatsapp, mattermost, twilio, sms, mms | teams, signal, matrix, chat |
| social | twitter, tweet, tweets, linkedin, reddit, bluesky, bsky, mastodon, instagram, tiktok, youtube, facebook, hackernews, producthunt | x, threads |
| code | github, gitlab, gitea, codeberg, forgejo, bitbucket | none |
| cluster | kubectl, kubernetes, k8s, openshift, helm | none |
| infrastructure | terraform, tofu, opentofu, pulumi, cdk, cloudformation | none |
| hosting | vercel, netlify, cloudflare, wrangler, flyctl, railway, heroku, firebase, amplify, serverless | fly, render, sam |
| store | s3, r2, gcs, firestore, dynamodb, mongodb, redis, storage | none |
| money | stripe, paypal, braintree, adyen, coinbase, mercury, billing, payment, payments, razorpay, paddle, lemonsqueezy | wise, square |

In the tables of tools below, a tool counts when four things are true: it works at the place in the first column, its verb stands in the second, a word of the third stands in its name or its server, and no word of the last stands in its name.

## publish_package

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `npm` | `publish / publis / publi / publ / pub / pu` | `--dry-run` |
| `npm` | `stage` `approve` | nothing |
| `npm` | `unpublish / deprecate / undeprecate` | `--dry-run` |
| `npm` | `dist-tag / dist-tags` `add / set / rm / remove / delete` | nothing |
| `pnpm`, `bun`, `deno`, `jsr` | `publish` | `--dry-run` |
| `pdm`, `rye`, `maturin` | `publish` | nothing |
| `yarn` | `publish` | nothing |
| `yarn` | `npm` `publish` | nothing |
| `lerna`, `changeset`, `flit`, `hatch`, `vsce`, `ovsx` | `publish` | nothing |
| `semantic-release` | any use | `--dry-run`, `-d` |
| `np` | any use | `--preview` |
| `release-it` | any use | `--dry-run`, `-d` |
| `twine` | `upload` | nothing |
| `uv`, `poetry` | `publish` | `--dry-run` |
| `cargo` | `publish` | `--dry-run`, `-n` |
| `cargo` | `yank` | nothing |
| `gem` | `push` | nothing |
| `gem` | `yank` | nothing |
| `rake` | `release` | nothing |
| `dotnet` | `nuget` `push` | nothing |
| `nuget` | `push` | nothing |
| `mvn`, `mvnw` | `…` `deploy / deploy:* / release:perform` | nothing |
| `gradle`, `gradlew` | `…` `publish / *:publish / publishplugins / publishtomavencentral / publishandreleasetomavencentral / publishallpublicationsto*` | `--dry-run`, `-m` |
| `docker`, `podman`, `nerdctl` | `push` | nothing |
| `docker`, `podman`, `nerdctl` | `image / manifest / compose` `push` | nothing |
| `docker`, `podman`, `nerdctl` | `buildx` `build / bake` with `--push` | nothing |
| `docker`, `podman`, `nerdctl` | `build` with `--push` | nothing |
| `docker-compose`, `podman-compose` | `push` | nothing |
| `helm` | `push` | nothing |
| `gh` | `release` `create` | `--draft`, `-d` |
| `gh` | `release` `upload` | nothing |
| `mix` | `hex.publish` | `--dry-run` |
| `mix` | `hex.retire` | nothing |
| `dart`, `flutter` | `pub` `publish / lish` | `--dry-run`, `-n` |
| `pod` | `trunk` `push / delete / deprecate` | nothing |
| `luarocks` | `upload` | nothing |
| `sbt` | `…` `*publish / *publishsigned / *sonatyperelease / *sonatypebundlerelease / *ci-release` | nothing |
| `lein` | `deploy` | nothing |
| `stack`, `cabal` | `upload` | `--candidate` |
| `snapcraft` | `upload / push / release / promote` | nothing |
| `anaconda` | `upload` | nothing |
| `hf`, `huggingface-cli` | `upload / upload-large-folder` | nothing |
| `crane`, `oras` | `push / copy / cp` | nothing |
| `skopeo` | `copy / sync` | `--dry-run` |
| `buildah` | `push` | nothing |

Addresses, when the call sends something:

- `registry.npmjs.org/*`
- `upload.pypi.org/legacy`
- `api.github.com/repos/*/releases`
- `uploads.github.com/repos/*/releases/*/assets`

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | publish, upload, push, release | npm, pypi, crates, crate, cargo, gem, gems, rubygems, nuget, maven, jsr, twine, package, packages, registry | none |
| anywhere | push, publish | docker, image, images, container | none |
| anywhere | publish | release | none |
| code | create | release | none |

## push_code

Commits that reach a repository others work with. A commit on your own machine goes through, and so do `git fetch` and `git pull`.

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `git` | `push / send-pack` | `--dry-run`, `-n` |
| `git` | `subtree` `push` | nothing |
| `git` | `lfs` `push` | `--dry-run`, `-d` |
| `git` | `svn` `dcommit` | `--dry-run`, `-n` |
| `gh` | `pr` `merge` | `--disable-auto` |
| `gh` | `pr` `update-branch` | nothing |
| `gh` | `repo` `sync` | nothing |
| `gh` | `repo` `create` with `--push` | nothing |
| `glab` | `mr` `merge / accept / rebase` | nothing |
| `tea` | `pr / pull / pulls` `merge / m` | nothing |
| `jj` | `git` `push` | `--dry-run` |
| `hg`, `sl` | `push` | nothing |
| `svn` | `commit / ci / import` | nothing |
| `gt` | `submit / ss` | `--dry-run` |
| `gt` | `stack` `submit` | `--dry-run` |
| `gt` | `merge` | `--dry-run` |

Addresses, when the call sends something. `gh api` with one of them counts as well:

- `api.github.com/repos/*/pulls/*/merge`
- `api.github.com/repos/*/pulls/*/update-branch`
- `api.github.com/repos/*/merges`
- `api.github.com/repos/*/git/refs`
- `api.github.com/repos/*/git/refs/*`
- `api.github.com/repos/*/contents/*`
- `api.github.com/repos/*/merge-upstream`
- `api.github.com/graphql` (when one of these words stands in what is sent: `mergepullrequest`, `enablepullrequestautomerge`, `enqueuepullrequest`, `createcommitonbranch`, `updatepullrequestbranch`, `mergebranch`, `createref`, `updateref`)
- `*/api/v4/projects/*/merge_requests/*/merge`
- `*/api/v4/projects/*/merge_requests/*/rebase`
- `*/api/v4/projects/*/repository/commits`
- `*/api/v4/projects/*/repository/files/*`
- `*/api/v4/projects/*/repository/branches`
- `*/api/v4/projects/*/repository/tags`

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| code | push | any | none |
| code | merge | any | status |
| code | create, update, delete, write, edit, upload | file, files | gist |
| code | update, merge | branch | none |
| code | add, create | commit, commits | status, comment, comments |
| anywhere | push | git, commit, commits, branch, code, repository, repo, origin, file, files | none |
| anywhere | merge | pull, pr, mr | none |

## deploy

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `wrangler` | `deploy / delete` | `--dry-run` |
| `wrangler` | `publish` | `--dry-run` |
| `wrangler` | `pages` `deploy / publish` | nothing |
| `wrangler` | `versions / triggers` `deploy` | `--dry-run` |
| `wrangler` | `rollback` | nothing |
| `vercel` | `deploy / promote / rollback / redeploy / remove / rm` | nothing |
| `vercel` | no word, or one that is none of its other commands | one of its other commands, listed below |
| `netlify`, `ntl` | `deploy` | nothing |
| `fly`, `flyctl` | `deploy` | nothing |
| `fly`, `flyctl` | `launch` | `--no-deploy` |
| `fly`, `flyctl` | `apps / app` `destroy / restart / suspend` | nothing |
| `fly`, `flyctl` | `destroy / restart / suspend` | nothing |
| `fly`, `flyctl` | `scale` `count / vm / memory` | nothing |
| `fly`, `flyctl` | `machine / machines / m` `destroy / stop / restart / update` | nothing |
| `railway` | `up / deploy / redeploy / down` | nothing |
| `heroku` | `container:release` | nothing |
| `heroku` | `rollback / releases:rollback` | nothing |
| `heroku` | `pipelines:promote` | nothing |
| `heroku` | `ps:scale / ps:restart / ps:stop / restart / scale` | nothing |
| `heroku` | `apps:destroy / destroy / apps:delete` | nothing |
| `git` | `push` `heroku / dokku / *git.heroku.com*` | `--dry-run`, `-n` |
| `kubectl`, `oc` | `apply / create / delete / replace / patch / scale / set` | `view-last-applied`, `edit-last-applied`, `set-last-applied` as the next word, `--dry-run` |
| `kubectl`, `oc` | `rollout` `restart / undo` | nothing |
| `helm` | `upgrade / install / uninstall / delete / rollback` | `--dry-run` |
| `helmfile` | `apply / sync / destroy / delete` | nothing |
| `terraform`, `tofu`, `terragrunt` | `apply / destroy` | nothing |
| `terraform`, `tofu`, `terragrunt` | `run-all / run` `apply / destroy` | nothing |
| `pulumi` | `up / update / destroy` | nothing |
| `cdk`, `cdktf` | `deploy / destroy` | nothing |
| `sam` | `deploy / sync / delete` | nothing |
| `serverless`, `sls` | `deploy` | `list` as the next word |
| `serverless`, `sls` | `remove` | nothing |
| `gcloud` | `run / app / functions` `deploy` | nothing |
| `gcloud` | `run` `services` `replace / update / update-traffic` | nothing |
| `gcloud` | `builds` `submit` | nothing |
| `gcloud` | `run` `services / jobs` `delete` | nothing |
| `gcloud` | `functions` `delete` | nothing |
| `gcloud` | `app` `versions` `delete / stop / migrate` | nothing |
| `gcloud` | `app` `services` `set-traffic` | nothing |
| `gcloud` | `compute` `instances` `delete / stop / reset / suspend` | nothing |
| `gcloud` | `container` `clusters` `delete / resize` | nothing |
| `gcloud` | `deploy` `releases` `create / promote` | nothing |
| `aws` | `cloudformation` `deploy / create-stack / update-stack / delete-stack / execute-change-set` | nothing |
| `aws` | `lambda` `update-function-code` | `--dry-run` |
| `aws` | `ecs` `update-service` | nothing |
| `aws` | `deploy` `create-deployment` | nothing |
| `aws` | `ec2` `terminate-instances / stop-instances / reboot-instances` | `--dry-run` |
| `aws` | `ecs` `create-service / delete-service / run-task / stop-task` | nothing |
| `aws` | `lambda` `delete-function / publish-version / update-alias` | nothing |
| `aws` | `elasticbeanstalk` `update-environment / terminate-environment` | nothing |
| `aws` | `amplify` `start-job / start-deployment` | nothing |
| `aws` | `apigateway` `create-deployment` | nothing |
| `firebase` | `deploy` | `--dry-run` |
| `amplify` | `publish / push` | nothing |
| `az` | `webapp` `up / deploy` | nothing |
| `az` | `containerapp` `up` | nothing |
| `az` | `deployment` `group` `create` | nothing |
| `az` | `functionapp` `deployment` `source` `config-zip` | nothing |
| `az` | `group` `delete` | nothing |
| `az` | `webapp / functionapp / containerapp / vm / aks` `delete / stop / restart` | nothing |
| `eb` | `deploy` | nothing |
| `doctl` | `apps` `create-deployment` | nothing |
| `doctl` | `apps` `delete / update` | nothing |
| `doctl` | `compute` `droplet` `delete` | nothing |
| `doctl` | `kubernetes` `cluster` `delete` | nothing |
| `cap` | `…` `deploy` | nothing |
| `docker` | `stack` `deploy` | nothing |
| `docker` | `service` `update / rollback` | nothing |
| `gh-pages` | any use | `--no-push`, `-n` |
| `surge` | no word, or one that is none of its other commands | `login`, `logout`, `whoami`, `list`, `token`, `plan`, `card`, `invite`, `revoke`, `files`, `certs` as the next word |
| `ansible-playbook` | `*` | `--check`, `-C`, `--syntax-check`, `--list-hosts`, `--list-tasks`, `--list-tags` |
| `kamal` | `deploy / redeploy / rollback / setup / remove` | nothing |
| `kamal` | `app` `boot / start / stop / remove` | nothing |
| `eas` | `update / submit` | nothing |
| `eas` | `build` with `--auto-submit` | nothing |
| `fastlane` | `…` `release / deploy / beta / deliver / supply / pilot / upload_to_app_store / upload_to_testflight / upload_to_play_store` | nothing |
| `supabase` | `functions` `deploy / delete` | nothing |

`vercel` alone, `vercel <folder>` and `vercel --prod` deploy. These first words are its other commands and go through: `activity`, `agent`, `alias`, `api`, `bisect`, `blob`, `build`, `buy`, `cache`, `certs`, `contract`, `crons`, `curl`, `dev`, `develop`, `dns`, `domains`, `edge-config`, `env`, `flags`, `git`, `guidance`, `help`, `httpstat`, `i`, `init`, `inspect`, `install`, `integration`, `integration-resource`, `link`, `list`, `login`, `logout`, `logs`, `ls`, `mcp`, `metrics`, `microfrontends`, `open`, `project`, `projects`, `pull`, `redirects`, `rolling-release`, `rr`, `routes`, `sandbox`, `secrets`, `skills`, `switch`, `target`, `targets`, `team`, `teams`, `telemetry`, `tokens`, `upgrade`, `usage`, `webhooks`, `whoami`.

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | deploy, redeploy anywhere in the name | any | key, keys, token, tokens |
| anywhere | create, trigger, start, run, promote, rollback, launch, publish, restart, approve | deployment, deployments | none |
| cluster | apply, create, delete, patch, replace, scale, rollout, install, uninstall, upgrade, rollback, restart, set | any | none |
| infrastructure | apply, destroy, up | any | none |
| infrastructure | create, update, delete | stack, stacks | none |
| hosting | promote, rollback, rollout, release, upgrade, apply, up | any | none |

## delete_data

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `aws` | `s3` `rb` with `--force` | nothing |
| `aws` | `s3` `rm` | `--dryrun` |
| `aws` | `s3` `sync` with `--delete` | `--dryrun` |
| `aws` | `*` `delete-* / batch-delete-* / schedule-key-deletion / deregister-*` | `--dry-run` |
| `gcloud` | `…` `delete` | nothing |
| `gcloud` | `storage` `rm` | nothing |
| `az` | `…` `delete / purge` | nothing |
| `doctl`, `hcloud` | `…` `delete` | nothing |
| `linode-cli` | `…` `delete / rm` | nothing |
| `gsutil` | `rm / rb` | nothing |
| `supabase` | `db` `reset` | nothing |
| `supabase` | `projects` `delete` | nothing |
| `supabase` | `storage` `rm` | nothing |
| `supabase` | `branches` `delete` | nothing |
| `terraform`, `tofu`, `terragrunt` | `destroy` | nothing |
| `terraform`, `tofu`, `terragrunt` | `apply` with `-destroy` | nothing |
| `terraform`, `tofu`, `terragrunt` | `run-all / run` `destroy` | nothing |
| `pulumi`, `cdk`, `cdktf` | `destroy` | nothing |
| `kubectl`, `oc` | `delete` `pvc / pvc/* / pv / pv/* / persistentvolume* / namespace / namespaces / ns / namespace/* / ns/* / project / all` | `--dry-run` |
| `prisma` | `migrate` `reset` | nothing |
| `prisma` | `db` `push` with `--force-reset` | nothing |
| `prisma` | `db` `push` with `--accept-data-loss` | nothing |
| `php` | `artisan` `migrate:fresh / migrate:reset / migrate:refresh / db:wipe` | `--pretend` |
| `artisan`, `sail` | `…` `migrate:fresh / migrate:reset / migrate:refresh / db:wipe` | `--pretend` |
| `mix` | `ecto.drop / ecto.reset` | nothing |
| `sequelize`, `sequelize-cli` | `db:drop / db:migrate:undo:all` | nothing |
| `typeorm` | `schema:drop` | nothing |
| `knex` | `migrate:rollback` with `--all` | nothing |
| `alembic` | `downgrade` `base` | nothing |
| `flyway` | `clean` | nothing |
| `liquibase` | `drop-all / dropall` | nothing |
| `dbmate` | `drop` | nothing |
| `dotnet` | `ef` `database` `drop` | `--dry-run` |
| `neon`, `neonctl` | `projects / project / branches / branch / databases / database / roles` `delete` | nothing |
| `pscale` | `database / branch` `delete` | nothing |
| `turso` | `db / group` `destroy` | nothing |
| `etcdctl` | `del` | nothing |
| `consul` | `kv` `delete` | nothing |
| `vault` | `kv` `delete / destroy` | nothing |
| `vault` | `kv` `metadata` `delete` | nothing |
| `vault` | `delete` | nothing |
| `rclone` | `delete / purge / deletefile` | `--dry-run`, `-n` |
| `s3cmd` | `del / rm / rb` | `--dry-run`, `-n` |
| `restic` | `prune` | `--dry-run`, `-n` |
| `restic` | `forget` with `--prune` | `--dry-run`, `-n` |
| `rails`, `rake` | `db:drop / db:drop:all / db:reset / db:migrate:reset / db:truncate_all / db:purge` | nothing |
| `python` | `*manage.py` `flush / reset_db` | nothing |
| `manage.py`, `django-admin` | `flush / reset_db` | nothing |
| `docker`, `podman`, `nerdctl` | `volume` `rm / prune` | nothing |
| `docker`, `podman`, `nerdctl` | `compose` `down` with `-v / --volumes` | nothing |
| `docker`, `podman`, `nerdctl` | `system` `prune` with `--volumes` | nothing |
| `docker-compose`, `podman-compose` | `down` with `-v / --volumes` | nothing |
| `wrangler` | `d1` `delete` | nothing |
| `wrangler` | `r2` `bucket / object` `delete` | nothing |
| `wrangler` | `kv` `namespace / key / bulk` `delete` | nothing |
| `gh` | `repo` `delete` | nothing |
| `gh` | `release` `delete / delete-asset` | nothing |
| `glab` | `repo / release` `delete` | nothing |
| `heroku` | `pg:reset` | nothing |
| `heroku` | `addons:destroy` | nothing |
| `heroku` | `apps:destroy / destroy / apps:delete` | nothing |
| `fly`, `flyctl` | `volumes / volume / vol` `destroy / delete` | nothing |
| `fly`, `flyctl` | `apps / app` `destroy` | nothing |
| `fly`, `flyctl` | `destroy` | nothing |
| `firebase` | `firestore:delete / database:remove` | nothing |
| `dropdb` | `*` | nothing |
| `mysqladmin`, `mariadb-admin` | `drop` | nothing |
| `redis-cli`, `valkey-cli` | `flushall / flushdb` | nothing |

Also:

- SQL that deletes, in a database program. See [SQL](#sql).
- `mongosh` and `mongo` with `--eval`, or with a text handed to them, in which one of these stands: `.dropDatabase(`, `.drop(`, `.deleteMany({})`, `.remove({})`.
- `redis-cli` and `valkey-cli` with a text handed to them in which a line begins with FLUSHALL or FLUSHDB.
- A line that is itself such a statement, for example `DROP TABLE users;`. It is typed into a database program that is open.

Files have a name of their own, [`delete_files`](#delete_files).

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | delete, drop, truncate, wipe, reset, destroy, purge, erase, clear, empty | database, databases, db, table, tables, collection, collections, bucket, buckets, branch, branches, project, projects, repository, repositories, repo, repos, record, records, row, rows, many, schema, schemas, data, dataset, datasets, keyspace, namespace, namespaces, volume, volumes | none |
| anywhere | remove | database, databases, table, tables, collection, collections, bucket, buckets, volume, volumes | none |
| store | delete, remove | object, objects, document, documents, item, items, key, keys, blob, blobs | none |
| anywhere | flush | all, db, database, databases | none |
| anywhere | flushall, flushdb anywhere in the name | any | none |

A tool that runs SQL counts when the SQL deletes.

## delete_files

Agents delete files all day, and git can bring most of them back. So this name covers only what git can't bring back. The check asks git what it has:

| What is deleted | For example |
| --- | --- |
| Anything outside the project, except in a temporary folder | `rm -rf ~/Documents`, `rm ../other/a.txt` |
| The project's own folder, or its `.git` | `rm -rf .`, `rm -rf .git` |
| A folder or a pattern in the project, when it holds a file that git has no copy of | `rm -rf notes`, `rm *.csv`, `find . -name "*.csv" -delete`, `git clean -fd` |
| A file that git ignores and no build makes again | `rm data/app.db`, `rm -rf uploads`, `git clean -fdx` |
| Changes that are not committed | `git reset --hard`, `git checkout -- .`, `git restore src`, `git switch -f main`, `git stash drop`, and `rm src/app.js` while that file has some |
| A folder that the line does not name | `rm -rf $DIR`, `rm -rf "$DIR"` |

It looks at `rm`, `rmdir`, `unlink`, `shred`, `srm`, `rimraf`, `del`, `erase`, `rd` and `Remove-Item`, at `find` with `-delete`, with `-exec rm`, `-exec sh -c 'rm "$1"'` or `xargs rm` behind it, and at `git clean`, `reset`, `switch`, `checkout`, `restore` and `stash`. In a project without git every folder and every pattern counts, apart from what a build makes again.

These go through:

- files that are committed and unchanged
- a file in the project that git has never had and that is deleted by its own name, such as `rm notes.txt`
- what a build or an installer makes again, such as `node_modules`, `dist`, `build`, `coverage`, `.next` and `*.log`
- a temporary folder, such as `/tmp/example`
- what other commands take away: `> notes.txt` and `truncate` empty a file, `mv` moves it, `rsync --delete` and `git branch -D` delete

**Files that git ignores count too, unless a build, an installer, a test or an editor makes them again.** A local database, uploads and notes that `.gitignore` names are asked about, with `rm`, `find -delete`, `git clean -x` and `git clean -X`. `node_modules`, `vendor`, `bin`, `obj`, `.terraform`, `.next`, caches, logs and the like go through. To close one file to every agent, put it into `deny_paths`.

A repository of its own inside the project is asked itself: `cd tool && git reset --hard` is looked at with the changes in `tool`.

Tools. In a project the check looks at the file that the tool names, as it does for `rm`. A tool that names none counts always. In the library, which has no project to look at, it counts for every file:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere, except code | delete, remove, trash, wipe, erase, purge | file, files, folder, folders, directory, directories, dir | none |

## spend_money

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `stripe` | `charges` `create / capture` | nothing |
| `stripe` | `payment_intents` `create / confirm / capture` | nothing |
| `stripe` | `transfers / payouts / refunds / topups / payment_links` `create` | nothing |
| `stripe` | `subscriptions` `create / update / resume` | nothing |
| `stripe` | `invoices` `create / pay / finalize_invoice / send_invoice` | nothing |
| `stripe` | `checkout` `sessions` `create` | nothing |
| `vercel` | `domains` `buy` | nothing |
| `gcloud` | `domains` `registrations` `register` | nothing |
| `gcloud` | `compute` `instances` `create` | nothing |
| `gcloud` | `compute` `instances` `bulk` `create` | nothing |
| `aws` | `route53domains` `register-domain` | nothing |
| `aws` | `ec2` `run-instances` | `--dry-run` |
| `aws` | `*` `purchase-*` | nothing |
| `doctl` | `compute` `droplet` `create` | nothing |
| `doctl` | `kubernetes` `cluster` `create` | nothing |
| `doctl` | `databases` `create` | nothing |
| `hcloud` | `server / volume / load-balancer` `create` | nothing |
| `linode-cli` | `linodes` `create` | nothing |

Addresses, when the call sends something. `stripe post /v1/...` with one of them counts as well:

- `api.stripe.com/v1/charges*`
- `api.stripe.com/v1/payment_intents*`
- `api.stripe.com/v1/transfers*`
- `api.stripe.com/v1/payouts*`
- `api.stripe.com/v1/refunds*`
- `api.stripe.com/v1/topups*`
- `api.stripe.com/v1/payment_links*`
- `api.stripe.com/v1/subscriptions*`
- `api.stripe.com/v1/invoices*`
- `api.stripe.com/v1/checkout/sessions*`

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | buy, purchase | any | none |
| anywhere | register, renew, transfer | domain, domains | none |
| anywhere | charge | customer, customers, card, cards, client, user, account, payment, invoice, amount | none |
| anywhere | pay, wire, transfer, send, spend | money, payment, payments, payout, funds, invoice, payroll | none |
| anywhere | wire | transfer | none |
| anywhere | refund | order, payment, charge, customer, transaction, invoice, purchase | none |
| anywhere | create, issue, process, capture, confirm, finalize | refund, payment, payout, charge | method, methods, form, page, terms |
| money | create, finalize, confirm, capture, pay, send, update, issue, process | refund, invoice, payment, payout, transfer, charge, subscription | method, methods |
| money | charge, confirm, transfer, subscribe, upgrade, topup, pay, wire, refund | any | none |

## post_public

A command doesn't say whether a repository is private, so a pull request or an issue in a private one counts too.

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `gh` | `pr / issue` `create` | `--web`, `-w`, `--dry-run` |
| `gh` | `pr / issue` `comment` | nothing |
| `gh` | `pr` `review` | nothing |
| `gh` | `pr / issue` `close` with `-c / --comment` | nothing |
| `gh` | `release` `create` | `--draft`, `-d` |
| `gh` | `release` `edit` with `--draft=false` | nothing |
| `gh` | `discussion` `create / comment` | nothing |
| `gh` | `gist` `create` | nothing |
| `gh` | `repo` `create` with `--public` | nothing |
| `gh` | `repo` `edit` with `--visibility=public` | nothing |
| `glab` | `mr / issue` `create / note / comment` | nothing |
| `glab` | `release` `create` | nothing |
| `glab` | `snippet` `create` | nothing |
| `glab` | `repo` `create` with `--public` | nothing |
| `tea` | `pr / pull / pulls / issue / issues` `create / c` | nothing |
| `tea` | `comment` | nothing |
| `tea` | `release / releases` `create / c` | nothing |

Addresses, when the call sends something. `gh api` with one of those at `api.github.com` counts as well:

- `*/api/v4/projects/*/issues`
- `*/api/v4/projects/*/issues/*/notes`
- `*/api/v4/projects/*/merge_requests`
- `*/api/v4/projects/*/merge_requests/*/notes`
- `*/api/v4/projects/*/merge_requests/*/discussions`
- `*/api/v4/projects/*/releases`
- `*/api/v4/projects/*/snippets`
- `api.x.com/2/tweets`
- `api.twitter.com/2/tweets`
- `api.linkedin.com/rest/posts`
- `api.linkedin.com/v2/posts`
- `api.linkedin.com/v2/ugcposts`
- `api.linkedin.com/v2/shares`
- `*/xrpc/com.atproto.repo.createrecord`
- `*/api/v1/statuses`
- `api.github.com/repos/*/issues`
- `api.github.com/repos/*/issues/*/comments`
- `api.github.com/repos/*/pulls`
- `api.github.com/repos/*/pulls/*/comments`
- `api.github.com/repos/*/pulls/*/comments/*/replies`
- `api.github.com/repos/*/pulls/*/reviews`
- `api.github.com/repos/*/releases`
- `api.github.com/repos/*/discussions`
- `api.github.com/repos/*/commits/*/comments`
- `api.github.com/gists`
- `api.github.com/user/repos`
- `api.github.com/orgs/*/repos`
- `api.github.com/graphql` (when one of these words stands in what is sent: `addcomment`, `createissue`, `createpullrequest`, `addpullrequestreview`, `submitpullrequestreview`, `creatediscussion`, `adddiscussioncomment`, `createrepository`)

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| social | post, tweet, publish, submit, reply, comment, share, create, send | any | dm, dms, message, messages |
| social | upload | video, videos | none |
| code | create, write, submit, open, post, publish, save | issue, issues, pull, pr, merge, mr, review, reviews, comment, comments, note, notes, gist, gists, release, releases, repository, repositories, repo, discussion, discussions, snippet, reply | branch, label, labels, milestone, webhook, hook, project, link, sub |
| code | add | comment, comments, reply, review, note | none |
| code | reply, comment | any | none |
| a name that says no place and has no other word in it | create, write, submit, open, post, publish, add, reply, comment | issue, pull, pr, discussion, release, gist, repository | none |
| anywhere | post | public, publicly | none |

## send_email

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `mail`, `mailx` | `*` | `-f`, `-u`, `-H`, `-e` |
| `mail`, `mailx` | any use with `-s` | nothing |
| `mutt`, `neomutt` | `*@*` | nothing |
| `mutt`, `neomutt` | any use with `-s` | nothing |
| `sendmail` | `*` | `-bp`, `-bv`, `-bt`, `-bi`, `-bd` |
| `sendmail` | any use with `-t` | `-bp`, `-bv`, `-bt`, `-bi`, `-bd` |
| `msmtp` | `*` | nothing |
| `msmtp` | any use with `-t` | nothing |
| `msmtp` | any use with `--read-recipients` | nothing |
| `swaks` | any use | nothing |
| `resend` | `email / emails` `send` | nothing |
| `aws` | `ses / sesv2` `send-*` | nothing |
| `wrangler` | `email` `sending` `send / send-raw` | nothing |

Addresses, when the call sends something:

- `api.resend.com/emails`
- `api.resend.com/emails/batch`
- `api.sendgrid.com/v3/mail/send`
- `api.postmarkapp.com/email`
- `api.postmarkapp.com/email/*`
- `api.mailgun.net/v3/*/messages*`
- `api.eu.mailgun.net/v3/*/messages*`
- `*.googleapis.com/gmail/v1/users/*/messages/send`
- `*.googleapis.com/gmail/v1/users/*/drafts/send`
- `graph.microsoft.com/*/sendmail`
- `email.*.amazonaws.com` (when one of these words stands in what is sent: `action=send`)
- `email.*.amazonaws.com/v2/email/outbound-*`

Also:

- `curl` with `--mail-rcpt`, or a call that sends to an address with `smtp://` or `smtps://`.
- A one-line Python program that uses `smtplib` and calls `.sendmail(` or `.send_message(`.
- A script that is run and whose file is called `send-draft` (`node send-draft.mjs`), or `gmail-drafts` when the word `send` follows. The names may have `_` in place of `-`, one draft or several, and any ending. Here the name alone counts.

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| mail | send, deliver, reply, forward | any | none |
| anywhere, except chat | send, deliver | draft, drafts | none |

## send_message

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `twilio` | `api:core:messages:create / messages:create` | nothing |
| `slack` | `chat` `send` | nothing |

Addresses, when the call sends something:

- `hooks.slack.com/services/*`
- `hooks.slack.com/workflows/*`
- `hooks.slack.com/triggers/*`
- `slack.com/api/chat.postmessage` (reading it counts too when the address has a query)
- `slack.com/api/chat.postephemeral` (reading it counts too when the address has a query)
- `slack.com/api/chat.schedulemessage` (reading it counts too when the address has a query)
- `slack.com/api/files.upload`
- `slack.com/api/files.completeuploadexternal`
- `discord.com/api/webhooks/*`
- `discordapp.com/api/webhooks/*`
- `discord.com/api/*channels/*/messages`
- `api.telegram.org/bot*/send*` (reading it counts too when the address has a query)
- `*.webhook.office.com/webhookb2/*`
- `outlook.office.com/webhook/*`
- `chat.googleapis.com/v1/spaces/*/messages`
- `api.twilio.com/2010-04-01/accounts/*/messages*`

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| chat | send, post, reply, broadcast, dm, text, forward | any | none |
| chat | schedule, add, create | message, messages, reply | none |
| anywhere, except mail | send, post, broadcast | message, messages, sms, dm, dms, chat | none |

## SQL

These statements count: `DROP ...`, `TRUNCATE ...`, `DELETE` without a `WHERE`, and `ALTER TABLE ... DROP ...`. A statement has to begin with one of them. Comments are left out, and what stands in quotes or between `$$` is not read. `WHERE` is looked for up to the next `;`. `WHERE 1=1` and `WHERE true` hold nothing back, so they count as no `WHERE`. `ALTER COLUMN ... DROP NOT NULL` and `DROP DEFAULT` take no data away and go through.

| Program | Where its SQL stands |
| --- | --- |
| `psql` | `-c`, `--command` |
| `mysql`, `mariadb` | `-e`, `--execute` |
| `sqlite3` | `-cmd`, and the words behind the database |
| `duckdb` | `-c`, `-s`, `-cmd`, and the words behind the database |
| `sqlcmd` | `-Q`, `-q`, `--query`, `--initial-query` |
| `clickhouse-client`, `clickhouse` | `-q`, `--query` |
| `cockroach sql` | `-e`, `--execute` |
| `bq query` | its words |
| `snowsql` | `-q`, `--query` |
| `wrangler d1 execute` | `--command` |
| `supabase db query` | its words |
| `heroku pg:psql` | `-c`, `--command` |
| `prisma db execute` | only what is handed to it |

All of them are also read when a text is handed to them: by `echo ... |`, `printf ... |`, `cat <<EOF |`, a here-document or `<<<`. The same holds for a shell, so `echo "npm publish" | bash` counts as `npm publish`.

In a call of a tool, SQL is read from the fields `sql`, `statement` and `statements`, and from `sqlQuery`, `sqlQueries`, `sqlStatement` and `sqlStatements` in any spelling, also up to two levels down and in lists. `query` and `queries` are read when the name of the tool or its server has one of these words: sql, postgres, postgresql, pg, mysql, mariadb, sqlite, duckdb, supabase, neon, bigquery, clickhouse, snowflake, redshift, mssql, sqlserver, cockroach, cockroachdb, planetscale, turso, libsql, d1, athena, trino, databricks, timescale, database, db, execute. A tool with one of these words in its name or server is never read for SQL: search, docs, doc, documentation, grep, web, browse, help, format, lint, validate, parse, explain, generate, translate, convert.

## What a command starts

The command behind each of these is looked at, past their own flags and values:

- `sudo`, `doas`, `env`, `command`, `exec`, `builtin`, `nohup`, `setsid`, `chronic`, `unbuffer`, `busybox`, `arch`, `firejail`, `time`, `timeout`, `gtimeout`, `nice`, `ionice`, `stdbuf`, `caffeinate`, `watch`, `parallel`, `xargs`, `script`, `flock`, `taskset`, `chrt`, `setarch`, `gosu`, `su-exec`, `faketime`, `setpriv`, `runuser`, `ssh-agent`, `screen`, `entr`, `hyperfine`, `watchexec`
- `npx`, `bunx`, `pnpx`, `uvx`, `corepack`, `npm exec`, `npm x`, `pnpm exec`, `pnpm dlx`, `pnpm <program>`, `yarn dlx`, `yarn exec`, `yarn run <program>`, `yarn <program>`, `yarn workspace <name> ...`, `yarn workspaces foreach ...`, `bun x`, `bun run <program>`, `bun <program>`, `uv run`, `uv tool run`, `pipx run`, `poetry run`, `pipenv run`, `bundle exec`, `mise exec`, `python -m`
- `op run --`, `doppler run --`, `dotenv --`, `dotenvx run --` and `lerna exec --`, with what stands behind `--`
- `conda run`, `mamba run`, `micromamba run`, `nix develop -c`, `nix-shell --run`, `tmux new-session`, `tmux send-keys` and `git submodule foreach`
- `sh -c`, `bash -lc`, `zsh -c`, `su -c`, `cmd /c`, `powershell -Command` and `eval`, whose text is read as commands
- `find ... -exec`, `-execdir`, `-ok` and `-okdir`
- `docker exec`, `docker run`, `docker compose exec`, `docker compose run`, the same with podman and nerdctl, `kubectl exec` and `oc exec`
- `node node_modules/.bin/<program>`
- `ssh host "..."`, whose text is read as commands. Only `delete_files` leaves it alone, because those files are not on this computer
- in a program of Node, Bun, Deno, Python, Ruby, Perl or PHP that stands in the line, behind a flag such as `-e` or `-c` or in a here-document, a command that is handed to `exec`, `execSync`, `spawn`, `system`, `run`, `call`, `check_output` and the like, as one text or as a list of words

Some packages have a program with another name: `@changesets/cli` is `changeset`, `aws-cdk` is `cdk`, `cdktf-cli` is `cdktf`, `firebase-tools` is `firebase`, `netlify-cli` is `netlify`, `@railway/cli` is `railway`, `eas-cli` is `eas`, `@vscode/vsce` is `vsce`, `@aws-amplify/cli` is `amplify`.

The check reads commands up to 12 deep in one another, and up to 24 that start one another. A line that goes further is refused when the file has any rule for an action.

## What the answers say

| What happened | Answer |
| --- | --- |
| `deny`, and `npm publish` | ``GUARDS.md actions.publish_package refused `npm publish`. Leave it to a person, do not look for another way, and go on with the rest.`` |
| `ask`, and somebody can be asked | ``GUARDS.md actions.publish_package asks you first: `npm publish`.`` |
| `deny`, and a script that runs it | ``GUARDS.md actions.publish_package refused `npm run release`, which runs `npm publish`. Leave it to a person, do not look for another way, and go on with the rest.`` |
| `deny`, and a folder that holds a file git doesn't have | ``GUARDS.md actions.delete_files refused `rm -rf notes` (git has no copy of notes/a.txt). Leave it to a person, do not look for another way, and go on with the rest.`` |
| `ask`, and nobody can be asked | ``GUARDS.md actions.publish_package refused `npm publish`: a person has to say yes, and nobody can be asked here. Leave it to a person, do not look for another way, and go on with the rest.`` |
| A line whose commands start one another too often to be read | `GUARDS.md actions: commands that start one another, too deep to read. Write it as separate commands` |

A command or a tool is shown with at most 120 characters, and keys and passwords are taken out of it. A question about a tool also names the fields of the call.

Claude Code, GitHub Copilot, Gemini CLI and Antigravity can show a question, so there `ask` asks. In every other agent it refuses. With `GUARDS_NON_INTERACTIVE=1` in the environment it refuses everywhere. Set that where nobody watches.

## What we have checked in the programs themselves

On 31 December 2026 we compared the rows we had then with the installed program for these: npm 12.2.2, pnpm 10.27, bun 1.3.13, deno 2.9.8, uv 0.12.13, gh 2.83.2, wrangler 4.177.0, docker, terraform 1.15.8, aws 2.35.14, gcloud 555.0.0, gsutil, redis-cli 8.4.0 and gem.

The check reads every other program on this page as its table says, but we have not compared those rows, or the web addresses, with the programs and services themselves. We are least sure of these:

- what the dry run of helm, kubectl, cargo, poetry, jsr, semantic-release, release-it, np (`--preview`), firebase and gradle does, and `fly launch --no-deploy`
- `gh discussion`, which gh 2.83.2 does not have
- the list of Vercel's own commands
- the commands of az, eb, doctl, cap, sam, serverless, pulumi, helmfile, stripe, twilio, resend, snowsql, cockroach, `supabase db query` and `slack chat send`
- that Telegram and Slack accept a message in a GET request

If one of them is wrong, please [open an issue](https://github.com/framerslab/guards.md/issues).

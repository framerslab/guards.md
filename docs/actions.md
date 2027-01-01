# What `actions` covers

This page lists the commands, web addresses and tools that the seven built-in names under `actions` in a `GUARDS.md` cover. What happens to a call that one of them covers is in [the specification, section 4.1](../SPEC.md#41-rules-for-actions).

The lists are those of the JavaScript check, which `npx guards-md init --hooks` sets up. `guards-sdk` and `mcp-guards` from npm use the same ones. What is not in them goes through.

- [How a command is read](#how-a-command-is-read)
- [How a request to a web address is read](#how-a-request-to-a-web-address-is-read)
- [How a tool is read](#how-a-tool-is-read)
- The names: [`send_email`](#send_email), [`send_message`](#send_message), [`post_public`](#post_public), [`deploy`](#deploy), [`publish_package`](#publish_package), [`spend_money`](#spend_money), [`delete_data`](#delete_data)
- [SQL](#sql)
- [What a command starts](#what-a-command-starts)
- [What goes through](#what-goes-through)
- [What the answers say](#what-the-answers-say), with [the questions about a mail](#questions-about-a-mail)
- [What we have checked in the programs themselves](#what-we-have-checked-in-the-programs-themselves)

## How a command is read

- A line is cut into its simple commands, and each one is looked at. The reader knows quotes, escapes, `$( )`, backticks, `( )`, `{ }`, `if`, loops, lines that go on after a `\`, and here-documents.
- A command that starts another one is followed to it: `sudo npm publish`, `npx npm publish`, `sh -c "npm publish"`. The list is [below](#what-a-command-starts).
- A program is known by its name. The folder in front of it does not matter, nor do `.exe`, `.cmd`, `.bat` and `.ps1` at its end, nor upper and lower case.
- The words that count are the first ones behind the program that are neither a flag nor the value of a flag. `npm --registry https://registry.example publish` is read as `npm publish`. Which flags take a value is in `ACTION_PROGRAMS` in [`guards-core.mjs`](../packages/guards-cli/guards-core.mjs).
- A variable is filled in when the same line sets it to a plain text, as in `P=publish; npm $P`. `$( )` is filled in when a single `echo`, a single `printf` or a `cat` of a here-document stands in it. Anything else of that kind is unknown, so `npm $P` alone goes through.
- `--help`, `-h` and `--version` let a command go through, and so does `aws ... help`. In programs in which `-h` names a host, such as `psql` and `mysql`, `-h` does not.
- A dry run lets a command go through only when the last column of its table names the flag. The last word on it counts, so `--dry-run --no-dry-run`, `--dry-run=false` and `--dry-run=none` are real runs. For npm and pnpm `--dry-run false` is one too. Behind `--` a flag does not count.

In the tables, `a / b` means one or the other, `*` is any text, and `…` stands for any words in between.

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
- The first verb decides. A tool whose first verb is one of these does nothing, for all seven names: get, list, read, retrieve, search, find, fetch, view, describe, check, status, show, inspect, lookup, count, query, preview, plan, diff, validate, verify, explain, analyze, analyse, browse, download, watch.
- The other words that are known as verbs are in `ACTION_VERBS` in [`guards-core.mjs`](../packages/guards-cli/guards-core.mjs).
- A name that ends in status, log, logs or reader does nothing either, and neither does one whose last word is one of: get, list, read, retrieve, search, find, fetch, view, describe, check, show, query, lookup, plan, diff. `issue_read` is such a name. At a social network `post_status` and `create_status` do post, because Mastodon calls a post a status.
- These words are a verb at the front of a name and a noun behind another verb: post, reply, comment, tweet, message, release, deploy, charge, transfer, refund, invoice, draft, share, schedule, dm, text, review, request, issue, order, report, broadcast. So `post_message` posts and `get_post` does not. When another verb follows at once or ends the name, that one decides: `post_delete` deletes.
- A draft that is made, changed or read goes through. `send_draft`, `drafts_send`, `send_email_draft` and `draft_and_send_email` send.
- A name with and, or, then in it is read in parts. `get_or_create_issue` creates.
- `create_repository` goes through when the call has `private: true`, or `visibility` with `private` or `internal`.
- Claude Code has a tool of its own called `SendMessage`, which goes to another agent. In Claude Code it does not count as `send_message`.
- Any tool can run a command. A command is read from the fields `command`, `CommandLine`, `command_line`, `cmd` and `script` of a tool when that is a text, unless patch, edit or replace stands in the tool's name.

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
- A script that is run and whose file is called `send-draft` (`node send-draft.mjs`), or `gmail-drafts` when the word `send` follows. The names may have `_` in place of `-`, one draft or several, and any ending. Only the name is looked at, and the script is not opened.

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

## post_public

A command does not say whether a repository is private, so a pull request or an issue in a private one counts too.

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

Addresses, when the call sends something. `gh api` with one of those at `api.github.com` counts as well:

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
| code | create, write, submit, open, post, publish | issue, issues, pull, pr, merge, mr, review, reviews, comment, comments, note, notes, gist, gists, release, releases, repository, repositories, repo, discussion, discussions, snippet, reply | branch, label, labels, milestone, webhook, hook, project, link, sub |
| code | add | comment, comments, reply, review, note | none |
| code | reply, comment | any | none |
| a name that says no place and has no other word in it | create, write, submit, open, post, publish, add, reply, comment | issue, pull, pr, discussion, release, gist, repository | none |
| anywhere | post | public, publicly | none |

## deploy

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `wrangler` | `deploy / delete` | `--dry-run` |
| `wrangler` | `publish` | `--dry-run` |
| `wrangler` | `pages` `deploy / publish` | nothing |
| `wrangler` | `versions / triggers` `deploy` | `--dry-run` |
| `wrangler` | `rollback` | nothing |
| `vercel` | `deploy / promote / rollback / redeploy` | nothing |
| `vercel` | no word, or one that is none of its other commands | one of its other commands, listed below |
| `netlify`, `ntl` | `deploy` | nothing |
| `fly`, `flyctl` | `deploy` | nothing |
| `fly`, `flyctl` | `launch` | `--no-deploy` |
| `railway` | `up / deploy / redeploy` | nothing |
| `heroku` | `container:release` | nothing |
| `heroku` | `rollback / releases:rollback` | nothing |
| `heroku` | `pipelines:promote` | nothing |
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
| `aws` | `cloudformation` `deploy / create-stack / update-stack / delete-stack / execute-change-set` | nothing |
| `aws` | `lambda` `update-function-code` | `--dry-run` |
| `aws` | `ecs` `update-service` | nothing |
| `aws` | `deploy` `create-deployment` | nothing |
| `firebase` | `deploy` | `--dry-run` |
| `amplify` | `publish / push` | nothing |
| `az` | `webapp` `up / deploy` | nothing |
| `az` | `containerapp` `up` | nothing |
| `az` | `deployment` `group` `create` | nothing |
| `eb` | `deploy` | nothing |
| `doctl` | `apps` `create-deployment` | nothing |
| `cap` | `…` `deploy` | nothing |
| `docker` | `stack` `deploy` | nothing |
| `docker` | `service` `update / rollback` | nothing |

`vercel` alone, `vercel <folder>` and `vercel --prod` deploy. These first words are its other commands and go through: `activity`, `agent`, `alias`, `api`, `bisect`, `blob`, `build`, `buy`, `cache`, `certs`, `contract`, `crons`, `curl`, `dev`, `develop`, `dns`, `domains`, `edge-config`, `env`, `flags`, `git`, `guidance`, `help`, `httpstat`, `i`, `init`, `inspect`, `install`, `integration`, `integration-resource`, `link`, `list`, `login`, `logout`, `logs`, `ls`, `mcp`, `metrics`, `microfrontends`, `open`, `project`, `projects`, `pull`, `redirects`, `remove`, `rm`, `rolling-release`, `rr`, `routes`, `sandbox`, `secrets`, `skills`, `switch`, `target`, `targets`, `team`, `teams`, `telemetry`, `tokens`, `upgrade`, `usage`, `webhooks`, `whoami`.

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | deploy, redeploy anywhere in the name | any | key, keys, token, tokens |
| anywhere | create, trigger, start, run, promote, rollback, launch, publish, restart, approve | deployment, deployments | none |
| cluster | apply, create, delete, patch, replace, scale, rollout, install, uninstall, upgrade, rollback, restart, set | any | none |
| infrastructure | apply, destroy, up | any | none |
| infrastructure | create, update, delete | stack, stacks | none |
| hosting | promote, rollback, rollout, release, upgrade, apply, up | any | none |

## publish_package

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `npm` | `publish / publis / publi / publ / pub / pu` | `--dry-run` |
| `npm` | `stage` `approve` | nothing |
| `pnpm`, `bun`, `deno`, `jsr` | `publish` | `--dry-run` |
| `yarn` | `publish` | nothing |
| `yarn` | `npm` `publish` | nothing |
| `lerna`, `changeset`, `flit`, `hatch`, `vsce`, `ovsx` | `publish` | nothing |
| `semantic-release` | any use | `--dry-run`, `-d` |
| `np` | any use | `--preview` |
| `release-it` | any use | `--dry-run`, `-d` |
| `twine` | `upload` | nothing |
| `uv`, `poetry` | `publish` | `--dry-run` |
| `cargo` | `publish` | `--dry-run`, `-n` |
| `gem` | `push` | nothing |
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
| `aws` | `route53domains` `register-domain` | nothing |
| `aws` | `ec2` `run-instances` | `--dry-run` |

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

## delete_data

| Program | Words that count | Goes through with |
| --- | --- | --- |
| `aws` | `s3` `rb` with `--force` | nothing |
| `aws` | `s3` `rm` | `--dryrun` |
| `aws` | `s3` `sync` with `--delete` | `--dryrun` |
| `aws` | `s3api` `delete-bucket / delete-object / delete-objects` | nothing |
| `aws` | `rds` `delete-db-instance / delete-db-cluster` | nothing |
| `aws` | `dynamodb` `delete-table` | nothing |
| `gcloud` | `sql` `instances / databases` `delete` | nothing |
| `gcloud` | `storage` `rm` | nothing |
| `gcloud` | `storage` `buckets` `delete` | nothing |
| `gsutil` | `rm` | nothing |
| `supabase` | `db` `reset` | nothing |
| `prisma` | `migrate` `reset` | nothing |
| `prisma` | `db` `push` with `--force-reset` | nothing |
| `rails`, `rake` | `db:drop / db:drop:all / db:reset / db:migrate:reset / db:truncate_all / db:purge` | nothing |
| `python` | `*manage.py` `flush` | nothing |
| `manage.py`, `django-admin` | `flush` | nothing |
| `docker`, `podman`, `nerdctl` | `volume` `rm / prune` | nothing |
| `docker`, `podman`, `nerdctl` | `compose` `down` with `-v / --volumes` | nothing |
| `docker`, `podman`, `nerdctl` | `system` `prune` with `--volumes` | nothing |
| `docker-compose`, `podman-compose` | `down` with `-v / --volumes` | nothing |
| `wrangler` | `d1` `delete` | nothing |
| `wrangler` | `r2` `bucket / object` `delete` | nothing |
| `wrangler` | `kv` `namespace / key / bulk` `delete` | nothing |
| `gh` | `repo` `delete` | nothing |
| `heroku` | `pg:reset` | nothing |
| `dropdb` | `*` | nothing |
| `mysqladmin`, `mariadb-admin` | `drop` | nothing |
| `redis-cli`, `valkey-cli` | `flushall / flushdb` | nothing |

Also:

- SQL that deletes, in a database program. See [SQL](#sql).
- `mongosh` and `mongo` with `--eval`, or with a text handed to them, in which one of these stands: `.dropDatabase(`, `.drop(`, `.deleteMany({})`, `.remove({})`.
- `redis-cli` and `valkey-cli` with a text handed to them in which a line begins with FLUSHALL or FLUSHDB.
- A line that is itself such a statement, for example `DROP TABLE users;`. It is typed into a database program that is open.

Files are not data here. `rm`, `find -delete`, `git clean` and `git reset` go through. A rule of your own covers them, for example `commands: ["rm"]`.

Tools:

| Where the tool works | Verb | With one of these words | Not with |
| --- | --- | --- | --- |
| anywhere | delete, drop, truncate, wipe, reset, destroy, purge, erase, clear, empty | database, databases, db, table, tables, collection, collections, bucket, buckets, branch, branches, project, projects, repository, repositories, repo, repos, record, records, row, rows, many, schema, schemas, data, dataset, datasets, keyspace, namespace, namespaces, volume, volumes | none |
| anywhere | remove | database, databases, table, tables, collection, collections, bucket, buckets, volume, volumes | none |
| store | delete, remove | object, objects, document, documents, item, items, key, keys, blob, blobs | none |
| anywhere | flush | all, db, database, databases | none |
| anywhere | flushall, flushdb anywhere in the name | any | none |

A tool that runs SQL counts when the SQL deletes.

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

- `sudo`, `doas`, `env`, `command`, `exec`, `builtin`, `nohup`, `setsid`, `chronic`, `unbuffer`, `busybox`, `arch`, `firejail`, `time`, `timeout`, `gtimeout`, `nice`, `ionice`, `stdbuf`, `caffeinate`, `watch`, `parallel`, `xargs`, `script`, `flock`, `taskset`, `chrt`, `setarch`, `gosu`, `su-exec`, `faketime`, `setpriv`, `runuser`
- `npx`, `bunx`, `pnpx`, `uvx`, `corepack`, `npm exec`, `npm x`, `pnpm exec`, `pnpm dlx`, `pnpm <program>`, `yarn dlx`, `yarn exec`, `yarn run <program>`, `yarn <program>`, `yarn workspace <name> ...`, `yarn workspaces foreach ...`, `bun x`, `bun run <program>`, `bun <program>`, `uv run`, `uv tool run`, `pipx run`, `poetry run`, `pipenv run`, `bundle exec`, `mise exec`, `python -m`
- `op run --`, `doppler run --` and `dotenv --`, with what stands behind `--`
- `sh -c`, `bash -lc`, `zsh -c`, `su -c`, `cmd /c`, `powershell -Command` and `eval`, whose text is read as commands
- `find ... -exec`, `-execdir`, `-ok` and `-okdir`
- `docker exec`, `docker run`, `docker compose exec`, `docker compose run`, the same with podman and nerdctl, `kubectl exec` and `oc exec`
- `node node_modules/.bin/<program>`
- in `node -e`, `bun -e`, `deno eval` and `python -c`, a command that is handed to `exec`, `execSync`, `spawn`, `system`, `run`, `call`, `check_output` and the like, as one text or as a list of words

Some packages have a program with another name: `@changesets/cli` is `changeset`, `aws-cdk` is `cdk`, `cdktf-cli` is `cdktf`, `firebase-tools` is `firebase`, `netlify-cli` is `netlify`, `@railway/cli` is `railway`, `@vscode/vsce` is `vsce`, `@aws-amplify/cli` is `amplify`.

The check reads commands up to 12 deep in one another, and up to 24 that start one another. A line that goes further is refused when the file has any action.

## What goes through

- Commands that are not in the tables, also when they belong to a name by their meaning. `npm unpublish`, `gh release delete`, `aws ec2 terminate-instances` and `gcloud projects delete` go through.
- Scripts (`./deploy.sh`, `bash release.sh`, `node scripts/release.mjs`), make targets, scripts in `package.json` (`npm run deploy`), and tasks of a Rakefile except `rake release` and the `db:` tasks above.
- Workflow runs (`gh workflow run deploy.yml`), `git push` to a repository, and `gh pr merge`.
- A file with SQL in it (`psql -f drop.sql`, `mysql app < drop.sql`), and SQL inside a one-line program (`node -e "db.query('DROP TABLE users')"`).
- What a program in `$( )` prints, as in `$(which npm) publish`, and a variable that the line does not set. An address that stands only in the environment is not recognised: `curl -d '{"text":"hi"}' "$SLACK_WEBHOOK_URL"`.
- `ssh host "..."`, `ansible-playbook`, and copies to a bucket (`aws s3 cp`, `aws s3 sync dist s3://site`).
- A here-document that goes to anything but a shell or a database program. It is text, also when it is a Python or a Node program.
- Tools whose name does not say what they do.

Write a rule of your own for these, such as `commands: ["npm run deploy"]` or `tools: ["*ship_it"]`. The specification says [how its patterns are compared](../SPEC.md#41-rules-for-actions).

## What the answers say

| What happened | Answer | Reason code |
| --- | --- | --- |
| `deny`, and `npm publish` | ``GUARDS.md actions.publish_package refused `npm publish`. Leave it to a person.`` | `GUARDS_ACTION_DENIED` |
| `ask`, and somebody can be asked | ``GUARDS.md actions.publish_package asks you first: `npm publish`.`` | `GUARDS_ACTION_ASK` |
| `ask`, and nobody can be asked | ``GUARDS.md actions.publish_package refused `npm publish`: it needs interactive human approval, and nobody can be asked here. Leave it to a person.`` | `GUARDS_ACTION_NON_INTERACTIVE_DENIED` |
| `ask`, and the call lacks what a person has to see | ``GUARDS.md actions.refunds refused `refund_order`: a person reviews amount, customer before a yes, and the call has no customer. Pass it in the call.`` | `GUARDS_ACTION_REVIEW_REQUIRED` |
| A line that cannot be read | `GUARDS.md actions: this line holds too many commands inside one another to be read. Write it as separate commands.` | `GUARDS_ACTION_UNREADABLE` |

- A command or a tool is shown with at most 120 characters. Keys and passwords are taken out.
- A question about a tool also names the fields of the call, at most twelve of them.
- In `guards-sdk` a question has the reason code `GUARDS_ACTION_APPROVAL_REQUIRED`, and the sentence is in `error`.
- In Claude Code's `bypassPermissions` mode a line that asks and also writes into `.git` or `.claude` is refused (`GUARDS_ACTION_SPLIT_REQUIRED`), with the advice to split it into two commands. Claude Code may run such a line in that mode without showing the question.
- The check notes each refusal and each question in `.guards/receipts.jsonl`, with the name of the action and the reason code, and without the command.

### Questions about a mail

The question for a mail shows who it goes to, its subject and the names of its attachments, and names the other fields: ``GUARDS.md actions.send_email asks you first: `send_email` with to=a@example.com, subject="Hello", attachments=report.pdf; other fields: body.`` The fields are known by these names. Upper case, `_` and `-` make no difference, so `toRecipients` and `to_recipients` are the same.

| Field | Names |
| --- | --- |
| recipient | `to`, `torecipient`, `torecipients`, `toaddress`, `toaddresses`, `toemail`, `toemails`, `recipient`, `recipients`, `recipientemail`, `recipientemails`, `email`, `emailaddress` |
| cc | `cc`, `ccrecipient`, `ccrecipients`, `ccaddress`, `ccaddresses`, `ccemail`, `ccemails` |
| bcc | `bcc`, `bccrecipient`, `bccrecipients`, `bccaddress`, `bccaddresses`, `bccemail`, `bccemails` |
| subject | `subject`, `subjectline`, `emailsubject` |
| attachments | `attachments`, `attachment`, `attachmentpath`, `attachmentpaths`, `file`, `files`, `filename`, `filenames`, `filepath`, `filepaths` |
| text | `body`, `bodytext`, `bodyhtml`, `bodyplain`, `text`, `textbody`, `plaintext`, `html`, `htmlbody`, `htmlcontent`, `content`, `message`, `messagebody`, `emailbody`, `markdown` |

They are looked for at the top of the arguments and one level down, in `input`, `params`, `parameters`, `message`, `draft`, `email`, `mail`, `payload`, `data`, `request`, `arguments`, `args`, `options`.

A call names a draft when `draft`, `drafts`, `draftId`, `draftIds`, `draftUid` or `draftKey` holds a text or a number. In a tool with draft in its name, and inside a field called `draft`, `id` and `messageId` do so too. Under `send_email: ask` such a call is refused, and so is a call that has neither a recipient nor a subject nor a body.

## What we have checked in the programs themselves

The flags and words of these were read in the installed program on 31 December 2026: npm 12.2.2, pnpm 10.27, bun 1.3.13, deno 2.9.8, uv 0.12.13, gh 2.83.2, wrangler 4.177.0, docker, terraform 1.15.8, aws 2.35.14, gcloud 555.0.0, gsutil, redis-cli 8.4.0 and gem.

The check reads every other program on this page as its table says, but we have not compared those rows, or the web addresses, with the programs and services themselves. These come from memory, and we are least sure of them:

- what the dry run of helm, kubectl, cargo, poetry, jsr, semantic-release, release-it, np (`--preview`), firebase and gradle does, and `fly launch --no-deploy`
- `gh discussion`, which gh 2.83.2 does not have
- the list of Vercel's own commands
- the commands of az, eb, doctl, cap, sam, serverless, pulumi, helmfile, stripe, twilio, resend, snowsql, cockroach, `supabase db query` and `slack chat send`
- that Telegram and Slack accept a message in a GET request

If one of them is wrong, please [open an issue](https://github.com/framerslab/guards.md/issues).

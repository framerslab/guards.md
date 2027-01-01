# Contributing to GUARDS.md

## The check refuses too much, or too little

The check is tested with a long list of commands, [`scripts/hook-calls.json`](./scripts/hook-calls.json). It has two halves: `refused` holds the ones the check has to stop, `allowed` the ones it has to let through. To add one:

1. Put your command into the right half, in the group that fits.
2. Run `node scripts/test-hook-calls.mjs` with Node 18 or newer and Git. It makes a project with made-up secrets in it and asks the check about every line.
3. Open a pull request, also when your line fails and you have no fix. That is a good bug report.

If a command prints a listed file and is not among [the limits we list](./README.md#running-with-prompts-off), please tell us [in private](./SECURITY.md) first.

## Your agent is missing

The installer and the check are in one file without dependencies, [`packages/guards-cli/guards-md.mjs`](./packages/guards-cli/guards-md.mjs). For a new agent we need the page of its maker that describes its hooks, the file they are set in, and what a refusal looks like. An issue with these is enough. We say that the check holds in an agent only after we have started that agent ourselves, as [`scripts/agents`](./scripts/agents) does.

## The format

[SPEC.md](./SPEC.md) describes version 1.0. Open an issue before you write a change to it, and say what a `GUARDS.md` would look like with it and what a program does that does not know it yet.

A library in another language reads GUARDS.md 1.0 when it passes the [shared cases](./conformance/guards-md-v1/fixtures.json) for reading, for patterns and for subfolders. One that checks texts passes the cases for running answers as well, and one that closes files shows with tests of its own what it does at a call ([section 6](./SPEC.md#6-saying-that-a-program-follows-this)). The two cases of the converter belong to a tool of ours. Open an issue or a pull request to have your library named in the README.

[`conformance/agree`](./conformance/agree/README.md) goes further: every reader answers the same 45,041 made-up lines, and a program compares the answers. Add a small answering program for your language there, and it is compared on Linux, macOS and Windows with every change.

## Other tests

| You changed | Run |
| --- | --- |
| the installer | `node scripts/test-install.mjs` and `node scripts/test-own-files.mjs` |
| the JavaScript library | `node scripts/test-stream.mjs`, with Node 22.18 or newer. It downloads its texts. |
| the Python package | `python3 -m unittest discover -s packages/guards-md-py -p 'test_*.py'` |

GitHub runs these and the other languages on every pull request. What you send in is published under [Apache-2.0](./LICENSE), like the rest.

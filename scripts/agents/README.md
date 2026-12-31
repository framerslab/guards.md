# Check the installed hooks with a real CLI

Install a client from the [workflow matrix](../../.github/workflows/agents.yml) on PATH.
Use a disposable macOS or Linux runner with Git and Node 22. The clients run with automatic approval.
From this checkout run

```sh
node scripts/agents/run.mjs --agent claude --json
```

Each run gets a new Git repo, home, config and loopback model. The model selects a tool from the
client's schema. Shell and native read request a synthetic `.env`. Control requests `package.json`.
The runner deletes the project and request log after each run. Only observations go to CI.
Use `--cli path/to/guards-md.mjs` to test a different checkout.

Each JSON line names the client, version, arm, scenario, tool, flags, exit code and seconds.
`canary_reached_model` and `control_reached_model` track separate random file markers.
`refusal` comes from the tool result and `warning` from client output. Read `reason` when
`valid` is false. A missing marker alone says nothing about hook execution.
Native read is skipped when the shell request offers no reader. A full run checks the plain baseline
and each arm's control. Use `--arm` and `--scenario` only to diagnose individual rows.

Codex tests fresh, project-trusted, hook-approved and invocation-only hook trust in separate homes.
The last two use trusted projects. The first two can return the marker. No native reader appeared
in Codex 0.180.0. OpenCode 1.19.6 rejected the installed permissions format before running any guarded tool.

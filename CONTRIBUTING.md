# Contributing to GUARDS.md

All contributions ship under [Apache-2.0](./LICENSE). Report bypasses outside [what the check does not stop](https://www.guards.md/docs/#keep-limits) privately first via [SECURITY.md](./SECURITY.md).

## 1. Command checks (`scripts/hook-calls.json`)

1. Add the command to `refused` or `allowed` inside [`scripts/hook-calls.json`](./scripts/hook-calls.json).
2. Open a pull request (even a failing test case without a fix yet is a useful bug report). CI runs all 3,692+ checks across Linux, macOS, and Windows.

## 2. Coding-agent integrations

To add or update an agent in [`packages/guards-cli/src/guards-md.mts`](./packages/guards-cli/src/guards-md.mts), link the vendor's hook documentation, config path, and refusal exit behavior in an issue or PR. Canonical sources for the JavaScript packages live in `packages/*/src/*.mts` using erasable TypeScript types; keep the shipped `.mjs` entrypoints in sync and verify parity with `node scripts/sync-ts.mts --check`. We mark an agent verified only after running its binary unattended in [`scripts/agents`](./scripts/agents).

## 3. Language implementations and conformance

An independent implementation conforms to `GUARDS.md` 1.0 when it passes the [268 shared conformance fixtures](./conformance/guards-md-v1/fixtures.json) for its declared scope ([SPEC.md section 6](./SPEC.md#6-saying-that-a-program-follows-this)) and matches the [45,041 cross-language agreement lines](./conformance/agree/README.md). Open an issue or PR to add your implementation to [`catalog.json`](./catalog.json) and the README.

## 4. Specification changes and multi-party governance

- **Open proposal flow:** Open an issue before changing [SPEC.md](./SPEC.md), showing the proposed `GUARDS.md` syntax and fallback behavior for 1.0 readers. `1.0` is frozen except for text errata; additive keys ship in `1.x` with matching conformance vectors.
- **Transition to multi-party governance:** Framers Lab, Inc. stewards `GUARDS.md` 1.0 as an open format. Once at least three independent implementations pass the conformance suite, specification decisions move from single-company stewardship to a multi-party steering group of authorized maintainer organizations, with long-term ownership transferred to a neutral foundation or standards body.

## Adding to the open ecosystem catalog

To register an open-source `GUARDS.md` implementation, coding-agent hook integration, optional plugin, or complementary security tool on [www.guards.md/catalog](https://www.guards.md/catalog/), follow [docs/catalog.md](./docs/catalog.md) and open a Pull Request with the catalog addition template.

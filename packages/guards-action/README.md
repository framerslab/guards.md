# GUARDS.md check for GitHub Actions

Fails a pull request when a [GUARDS.md](https://www.guards.md/) file in the repository has a mistake in it, for example a misspelled setting. The result is on the summary page of the run. It does not refuse anything to an agent; for that, run `npx guards-md init --hooks` in the repository.

[Set it up step by step](https://www.guards.md/docs/)

## Use it

```yaml
name: GUARDS.md
on: [pull_request]

permissions:
  contents: read

jobs:
  guards:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - uses: framerslab/guards.md/packages/guards-action@v1
        with:
          working-directory: '.'
```

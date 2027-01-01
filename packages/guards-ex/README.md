# guards_md for Elixir

Read a [GUARDS.md](https://www.guards.md/) file, check a path, or remove keys,
passwords and personal data from a reply as it arrives. The library runs on
Elixir 1.15 and newer with OTP 26 or newer. It has no runtime dependencies.

[Set it up step by step](https://www.guards.md/docs/)

The library passes `actions` (1.1) to your program. It does not stop commands itself.

## Install

Add this line to `deps` in `mix.exs` and run `mix deps.get`. The package is not on
Hex yet, so Mix takes it from the repository.

```
{:guards_md, github: "framerslab/guards.md", tag: "v1.6.2", sparse: "packages/guards-ex"}
```

## Usage

Save this as `example.exs` and run `mix run example.exs` in your project.

```elixir
policy =
  GuardsMd.parse!("""
  ---
  guards_spec: "1.0"
  deny_paths:
    - ".env"
  ---
  """)

chunks = ["sk-" <> "proj-" <> "9K8mN7pQ6rS5tU4v", "W3xY2zA1bC0dE9fG8hJ7kL6m"]
IO.puts(GuardsMd.stream(chunks, policy) |> Enum.join())

for path <- [".env", "src/index.ts"] do
  IO.puts("#{path}: #{if GuardsMd.closed?(policy, path), do: "blocked", else: "allowed"}")
end
```

```text
[OPENAI_KEY_REDACTED]
.env: blocked
src/index.ts: allowed
```

To use a file on disk, call `GuardsMd.load("GUARDS.md")`. It returns `{:ok, policy}` or
`{:error, %GuardsMd.ParseError{}}`, as does `GuardsMd.parse(markdown)`.
A parse error gives the line and reason. Refuse access until the file is fixed.
Use `GuardsMd.default_policy()` when there is no file and tell the caller.

`closed?/2` accepts a policy or a list of patterns. An invalid pattern raises
`GuardsMd.ParseError`. It compares each name that is invalid UTF-8 byte by byte.
The library checks only the supplied path. Your application checks both the
requested and resolved names, filters directory listings and protects writes
to the policy and its hooks. It decides how to apply `mode` and `boundaries`.

## Subfolders

```elixir
root = GuardsMd.default_policy()
child = "---\ndeny_paths: [ledger.csv]\n---"
{:ok, policy} = GuardsMd.merge(root, child, "apps/pay")
true = GuardsMd.closed?(policy, "apps/pay/reports/ledger.csv")
false = GuardsMd.closed?(policy, "apps/shop/ledger.csv")
```

Pass the child Markdown to ignore its other settings, including its version.
A parsed child also works. Only explicit paths count, first at the top and
then under the older `pii_redaction` key. The folder is relative to the root.
If the list is unreadable, keep that folder closed and use the parent elsewhere.
`GuardsMd.merge!/3` raises on error.

## Check text

```elixir
policy = GuardsMd.default_policy()
"Send to [EMAIL]" = GuardsMd.redact("Send to ana@corp.test", policy)

pieces = ["Send to ana@", "corp.test"]
"Send to [EMAIL]" = GuardsMd.stream(pieces, policy) |> Enum.join()
```

Both functions default to `GuardsMd.default_policy()`. They apply the 1.6.2
detectors to the text you pass in. No detector finds every key or address.
The application chooses where to check text. The library stores no vault.

## Stream a reply in a GenServer

This process handles one reply. Give the client only the text returned by
`push/2` and `finish/1`. Keep the state private because it can hold unfinished
text. A piece can end partway through a UTF-8 character.

```elixir
defmodule Reply do
  use GenServer
  alias GuardsMd.Stream, as: Filter

  @impl true
  def init(policy), do: {:ok, Filter.new(policy)}

  @impl true
  def handle_call({:chunk, bytes}, _from, state) do
    {out, next} = Filter.push(state, bytes)
    {:reply, out, next}
  end

  def handle_call(:done, _from, state) do
    {:stop, :normal, Filter.finish(state), nil}
  end
end

{:ok, pid} = GenServer.start_link(Reply, GuardsMd.default_policy())
first = GenServer.call(pid, {:chunk, "From ana@"})
second = GenServer.call(pid, {:chunk, "corp.test"})
"From [EMAIL]" = first <> second <> GenServer.call(pid, :done)
```

## Erlang

```erlang
Policy = 'Elixir.GuardsMd':default_policy().
true = 'Elixir.GuardsMd':'closed?'(Policy, <<".env">>).
```

## Mix tasks

```sh
mix guards.check .
printf 'From ana@corp.test\n' | mix guards.redact
mix guards.verify_conformance
```

`guards.check` checks the tree and exits with status 1 on errors or when it
finds no policy. `guards.redact` reads the current folder's policy and uses
defaults if absent. An invalid policy stops it with status 2 before it reads
standard input. `guards.verify_conformance` checks the bundled cases or a file
named with `--fixtures`. A failure lists the affected cases and exits with status 1.

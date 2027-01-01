defmodule GuardsMd do
  @moduledoc """
  Read GUARDS.md 1.0 and check paths or text in your own application.

      iex> policy = GuardsMd.parse!("---\\nguards_spec: 1.0\\n---")
      iex> GuardsMd.closed?(policy, "app/.ENV")
      true
      iex> GuardsMd.closed?(policy, ".env.example")
      false
      iex> GuardsMd.redact("From ana@corp.test", policy)
      "From [EMAIL]"
      iex> GuardsMd.stream(["From ana@", "corp.test"], policy) |> Enum.join()
      "From [EMAIL]"

  These functions check only the names and text you supply. Your application
  enforces the mode and boundaries, checks resolved paths too, and refuses
  access on errors. Text detectors follow the 1.5.0 rules.
  """

  alias GuardsMd.{ParseError, Parser, Patterns, Policy}
  alias GuardsMd.Stream, as: Redactor

  @doc "The settings of a file declaring only version 1.0."
  def default_policy, do: %Policy{}

  @doc "Parse UTF-8 Markdown, returning `{:ok, policy}` or `{:error, error}`."
  def parse(markdown) do
    {:ok, parse!(markdown)}
  rescue
    error in ParseError -> {:error, error}
  end

  @doc "Like `parse/1`, raising `GuardsMd.ParseError` on failure."
  def parse!(markdown), do: Parser.parse!(markdown)

  @doc "Read exactly the named file. A missing or unreadable file returns a parse error."
  def load(path) do
    case File.read(path) do
      {:ok, bytes} -> parse(bytes)
      {:error, reason} -> {:error, %ParseError{reason: "Cannot read file (#{reason})"}}
    end
  end

  @doc """
  Add only the child's explicit closed paths, relative to `folder`.
  Pass the child's Markdown to ignore unrelated settings and its version.
  On error keep the affected folder closed.
  """
  def merge(parent, child, folder \\ "") do
    {:ok, merge!(parent, child, folder)}
  rescue
    error in ParseError -> {:error, error}
  end

  @doc "Like `merge/3`, raising `GuardsMd.ParseError` on failure."
  def merge!(parent, child, folder \\ "") do
    {merged, _extra} = merge_with_notice!(parent, child, folder)
    merged
  end

  @doc false
  def merge_with_notice!(%Policy{} = parent, child, folder) do
    scope = Patterns.folder!(folder)
    {paths, extra} = Parser.child!(child)
    scoped = Patterns.scope(paths, scope)
    combined = Patterns.unique(parent.redaction.deny_paths ++ scoped)
    redaction = %{parent.redaction | deny_paths: combined}
    declared = Patterns.unique(parent.declared_paths ++ scoped)
    {%{parent | redaction: redaction, declared_paths: declared}, extra}
  rescue
    error in ParseError -> reraise %{error | folder: folder}, __STACKTRACE__
  end

  @doc """
  Check a binary path against a policy or list of patterns. A name that is
  invalid UTF-8 is compared byte by byte. Invalid patterns raise `GuardsMd.ParseError`.
  """
  def closed?(%Policy{} = policy, path), do: closed?(policy.redaction.deny_paths, path)
  def closed?(patterns, path), do: Patterns.closed?(patterns, path)

  @doc "Replace detected values in a UTF-8 text."
  def redact(text, policy \\ %Policy{}) do
    {out, state} = Redactor.push(Redactor.new(policy), text)
    out <> Redactor.finish(state)
  end

  @doc "Lazily redact a stream of binary pieces, including cuts inside UTF-8 characters."
  def stream(enumerable, policy \\ %Policy{}) do
    Stream.transform(
      enumerable,
      fn -> Redactor.new(policy) end,
      fn chunk, state ->
        {out, next} = Redactor.push(state, chunk)
        {pieces(out), next}
      end,
      fn state -> {pieces(Redactor.finish(state)), state} end,
      fn _ -> :ok end
    )
  end

  defp pieces(""), do: []
  defp pieces(text), do: [text]
end

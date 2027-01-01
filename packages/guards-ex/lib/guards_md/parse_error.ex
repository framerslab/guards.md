defmodule GuardsMd.ParseError do
  @moduledoc "A refused policy or pattern. Line zero denotes an error outside a file."
  defexception line: 0, reason: "", folder: nil

  @impl true
  def message(error) do
    file = if error.folder in [nil, ""], do: "GUARDS.md", else: error.folder <> "/GUARDS.md"
    where = if error.line > 0, do: "#{file} line #{error.line}", else: file
    "#{where}: #{error.reason}"
  end

  @doc false
  def fail(line, reason), do: raise(__MODULE__, line: line, reason: reason)
end

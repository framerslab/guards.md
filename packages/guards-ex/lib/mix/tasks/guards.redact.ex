defmodule Mix.Tasks.Guards.Redact do
  use Mix.Task

  @shortdoc "Redact standard input using the current project's GUARDS.md"
  @requirements ["compile"]

  @impl true
  def run(args) do
    folder =
      case args do
        [] -> "."
        ["--dir", dir] -> dir
        ["--dir=" <> dir] -> dir
        [arg | _] -> fail("Unknown option #{inspect(arg)} for pipe", 1)
      end

    path = Path.join(folder, "GUARDS.md")

    policy =
      case File.lstat(path) do
        {:error, :enoent} ->
          IO.puts(:stderr, "No GUARDS.md found. Using defaults.")
          GuardsMd.default_policy()

        _ ->
          case GuardsMd.load(path) do
            {:ok, policy} -> policy
            {:error, error} -> fail("Malformed GUARDS.md: #{Exception.message(error)}", 2)
          end
      end

    # Standard input gives characters, not bytes, from OTP 26 on.
    :ok = :io.setopts(:standard_io, encoding: :unicode)

    IO.stream(:stdio, :line)
    |> GuardsMd.stream(policy)
    |> Enum.each(&IO.write(:stdio, &1))
  rescue
    _ in [ArgumentError, IO.StreamError] -> fail("Expected UTF-8 text", 2)
  end

  defp fail(reason, code) do
    IO.puts(:stderr, reason)
    System.halt(code)
  end
end

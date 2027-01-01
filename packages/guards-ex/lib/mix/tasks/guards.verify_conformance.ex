defmodule Mix.Tasks.Guards.VerifyConformance do
  use Mix.Task
  alias GuardsMd.{Conformance, JSON}

  @shortdoc "Run the shared GUARDS.md cases"
  @requirements ["compile"]

  @impl true
  def run(args) do
    file =
      case args do
        [] -> Application.app_dir(:guards_md, "priv/fixtures.json")
        ["--fixtures", path] -> Path.expand(path)
        ["--fixtures=" <> path] -> Path.expand(path)
        [arg | _] -> fail("Unknown option #{inspect(arg)} for verify-conformance")
      end

    case Conformance.verify(read(file)) do
      {:ok, count} ->
        IO.puts("CONFORMANCE PASS: #{count} checks verified against #{file}")

      :incomplete ->
        fail("Incomplete conformance fixtures in #{file}")

      {:error, ids} ->
        IO.puts(:stderr, "CONFORMANCE FAIL (#{length(ids)} failure(s)):")
        Enum.each(ids, &IO.puts(:stderr, "  - #{&1}"))
        System.halt(1)
    end
  end

  defp read(file) do
    case File.read(file) do
      {:ok, text} -> JSON.decode!(text)
      {:error, _} -> fail("Fixtures file not found: #{file}")
    end
  rescue
    ArgumentError -> fail("Malformed fixtures JSON: Invalid JSON")
  end

  defp fail(message) do
    IO.puts(:stderr, message)
    System.halt(1)
  end
end

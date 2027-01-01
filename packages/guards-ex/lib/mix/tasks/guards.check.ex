defmodule Mix.Tasks.Guards.Check do
  use Mix.Task
  alias GuardsMd.{JSON, ParseError, Policy}

  @shortdoc "Check GUARDS.md in a project and its subfolders"
  @requirements ["compile"]
  @skip ~w(
    .git node_modules dist build .next coverage .turbo .cache __pycache__ .venv venv vendor
  )

  @impl true
  def run(args) do
    {folder, json} = options(args, ".", false)
    root = Path.expand(folder)
    initial = %{errors: [], notices: [], policies: [], count: 0}
    report = walk(root, "", GuardsMd.default_policy(), initial)

    errors =
      if report.count == 0 and report.errors == [] do
        ["No GUARDS.md found"]
      else
        Enum.reverse(report.errors)
      end

    notices = Enum.reverse(report.notices)

    if json do
      result = %{
        "ok" => errors == [],
        "rootDir" => root,
        "filesChecked" => report.count,
        "errors" => errors,
        "notices" => notices,
        "policies" => Enum.reverse(report.policies)
      }

      IO.puts(JSON.encode(result))
    else
      Enum.each(notices, &IO.puts/1)

      if errors == [] do
        IO.puts("PASS: Verified #{report.count} GUARDS.md file(s) under #{root}")
      else
        IO.puts(:stderr, "FAIL: #{length(errors)} error(s) in GUARDS.md files under #{root}")
        Enum.each(errors, &IO.puts(:stderr, "  - #{&1}"))
      end
    end

    if errors != [], do: System.halt(1)
  end

  defp options([], dir, json), do: {dir, json}
  defp options(["--json" | tail], dir, _), do: options(tail, dir, true)
  defp options(["--dir", dir | tail], _, json), do: options(tail, dir, json)
  defp options(["--dir=" <> dir | tail], _, json), do: options(tail, dir, json)

  defp options(["-" <> _ = arg | _], _, _) do
    IO.puts(:stderr, "Unknown option #{inspect(arg)} for check")
    System.halt(1)
  end

  defp options([dir | tail], _, json), do: options(tail, dir, json)

  defp walk(dir, folder, parent, report) do
    case File.ls(dir) do
      {:error, reason} ->
        error(report, "#{dir}: #{reason}")

      {:ok, entries} ->
        {policy, report} =
          if "GUARDS.md" in entries do
            read(Path.join(dir, "GUARDS.md"), folder, parent, %{report | count: report.count + 1})
          else
            {parent, report}
          end

        Enum.reduce(Enum.sort(entries), report, fn entry, acc ->
          path = Path.join(dir, entry)

          if entry not in @skip and entry != "GUARDS.md" do
            case File.lstat(path) do
              {:ok, %{type: :directory}} -> walk(path, relative(folder, entry), policy, acc)
              {:ok, _} -> acc
              {:error, reason} -> error(acc, "#{path}: #{reason}")
            end
          else
            acc
          end
        end)
    end
  end

  defp relative("", name), do: name
  defp relative(folder, name), do: folder <> "/" <> name

  defp read(path, folder, parent, report) do
    file = relative(folder, "GUARDS.md")

    {policy, extra} =
      case File.read(path) do
        {:ok, bytes} when folder == "" ->
          {GuardsMd.parse!(bytes), false}

        {:ok, bytes} ->
          GuardsMd.merge_with_notice!(parent, bytes, folder)

        {:error, reason} ->
          raise ParseError, folder: folder, reason: "Cannot read file (#{reason})"
      end

    notices =
      if extra do
        message =
          "#{file}: only its deny_paths are read " <>
            "(a GUARDS.md below the top adds closed files and sets nothing else)"

        [message | report.notices]
      else
        report.notices
      end

    summary = %{
      "file" => file,
      "mode" => policy.mode,
      "boundaries" => Policy.to_map(policy)["boundaries"],
      "denyPathsCount" => length(policy.redaction.deny_paths),
      "vaultEnabled" => policy.redaction.vault_enabled
    }

    {policy, %{report | notices: notices, policies: [summary | report.policies]}}
  rescue
    e in ParseError -> {parent, error(report, Exception.message(e))}
  end

  defp error(report, message), do: %{report | errors: [message | report.errors]}
end

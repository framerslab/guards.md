defmodule GuardsMd.Conformance do
  @moduledoc false
  alias GuardsMd.{Parser, Policy, Syntax}

  @sections ~w(
    parseValid parseInvalid mergeMonotonic denyPathCases streamingVectors convertGuardrailsCases
  )

  def verify(fixtures) do
    if is_map(fixtures) and Enum.all?(@sections, &match?([_ | _], fixtures[&1])) do
      checks =
        for section <- @sections, {entry, index} <- Enum.with_index(fixtures[section], 1) do
          unless passed?(section, entry) do
            fallback = "#{section} #{index}"
            if is_map(entry) and is_binary(entry["id"]), do: entry["id"], else: fallback
          end
        end

      case Enum.reject(checks, &is_nil/1) do
        [] -> {:ok, length(checks)}
        failed -> {:error, failed}
      end
    else
      :incomplete
    end
  end

  defp passed?(section, entry) do
    check(section, entry)
  rescue
    _ -> false
  end

  defp check("parseValid", %{"markdown" => text, "expected" => expected}) do
    subset?(Policy.to_map(GuardsMd.parse!(text)), expected)
  end

  defp check("parseInvalid", %{"markdown" => text}) do
    match?({:error, %GuardsMd.ParseError{}}, GuardsMd.parse(text))
  end

  defp check("mergeMonotonic", entry) do
    parent = GuardsMd.parse!(Map.fetch!(entry, "parentMarkdown"))
    child = Map.fetch!(entry, "childMarkdown")
    folder = Map.fetch!(entry, "childFolder")

    case GuardsMd.merge(parent, child, folder) do
      {:error, _} ->
        entry["expectedError"] == true

      {:ok, merged} ->
        cats = merged.redaction.categories || []

        entry["expectedError"] != true and
          subset?(Policy.to_map(merged), entry["expected"] || %{}) and
          Enum.all?(entry["expectedContainsCategories"] || [], &(&1 in cats))
    end
  end

  defp check("denyPathCases", %{"patterns" => patterns, "path" => path, "denied" => result}) do
    GuardsMd.closed?(patterns, path) == result
  end

  defp check("streamingVectors", %{"payloadParts" => parts, "expected" => expected}) do
    text = Enum.join(parts)
    chars = String.codepoints(text)
    triples = chars |> Enum.chunk_every(3) |> Enum.map(&Enum.join/1)

    GuardsMd.redact(text) == expected and
      Enum.all?([parts, chars, triples], &(Enum.join(GuardsMd.stream(&1)) == expected))
  end

  defp check("convertGuardrailsCases", entry) do
    {policy, body} = convert(entry["sourceMarkdown"])
    paths = policy.redaction.deny_paths

    policy.mode == entry["expectedMode"] and
      String.contains?(body, entry["expectedBodyContains"]) and
      Enum.all?(entry["expectedDenyPathsContain"] || [], &(&1 in paths))
  end

  defp subset?(actual, expected) when is_map(actual) and is_map(expected) do
    Enum.all?(expected, fn
      {key, value} when key in ["vaultAllowTools", "actions"] -> actual[key] == value
      {key, value} -> Map.has_key?(actual, key) and subset?(actual[key], value)
    end)
  end

  defp subset?(actual, expected), do: actual == expected

  # The two tool cases migrate GUARDRAILS.md. Keep prose and mode, and add
  # old paths to the defaults. Read the resulting 1.0 header back as a check.
  defp convert(source) do
    text = source |> String.replace_prefix("\uFEFF", "") |> String.replace("\r\n", "\n")

    {header, body} =
      case String.split(text, "\n") do
        ["---" | lines] ->
          {rows, ["---" | rest]} = Enum.split_while(lines, &(&1 != "---"))
          {rows, Enum.join(rest, "\n")}

        _ ->
          {[], text}
      end

    mode =
      Enum.find_value(header, "enforce", fn
        "mode: " <> raw ->
          value = Syntax.scalar(Syntax.trim(raw), 2, :mode)
          if value in ["enforce", "dry-run"], do: value

        _ ->
          nil
      end)

    {extra, _} = Parser.child!(Enum.join(["---" | header] ++ ["---"], "\n"))
    paths = GuardsMd.default_policy().redaction.deny_paths ++ extra
    entries = Enum.map_join(paths, "\n", &("  - '" <> String.replace(&1, "'", "''") <> "'"))
    file = "---\nguards_spec: \"1.0\"\nmode: #{mode}\ndeny_paths:\n#{entries}\n---\n#{body}"
    {GuardsMd.parse!(file), body}
  end
end

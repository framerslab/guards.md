defmodule GuardsMd.Patterns do
  @moduledoc false

  import GuardsMd.ParseError, only: [fail: 2]

  @shown ~w(.example .sample .template .defaults .dist .schema .d.ts .pub)

  def normalize(pattern, line \\ 0)

  def normalize(pattern, line) when is_binary(pattern) do
    cond do
      not String.valid?(pattern) or String.trim(pattern, " ") == "" ->
        fail(line, "Write a non-empty UTF-8 pattern")

      String.starts_with?(pattern, "!") ->
        fail(line, "Remove ! and list only files to close")

      String.contains?(pattern, ["{", "}"]) ->
        fail(line, "Write separate entries instead of braces")

      String.contains?(pattern, "\\") ->
        fail(line, "Use / between folders")

      pattern in ["/", "./"] or String.contains?(pattern, "//") ->
        fail(line, "Write a name between slashes and after a leading slash")

      true ->
        expand(String.replace_prefix(pattern, "./", "/"), line)
    end
  end

  def normalize(_, line), do: fail(line, "Write a non-empty pattern")

  defp expand(pattern, line) do
    Enum.each(String.split(pattern, "/"), fn part ->
      if part in [".", ".."], do: fail(line, "Remove . and .. except for an initial ./")

      if part != "**" and String.contains?(part, "**") do
        fail(line, "Use * within a name and ** as a whole path part")
      end
    end)

    name = String.replace_suffix(pattern, "/", "")
    long = if String.contains?(name, "/"), do: name, else: "**/" <> name
    if name == pattern, do: long, else: unroot(long) <> "/**"
  end

  defp unroot(pattern), do: String.replace_prefix(pattern, "/", "")
  defp fold(name), do: String.downcase(name, :ascii)

  def unique(patterns), do: Enum.uniq_by(patterns, &fold(unroot(&1)))

  def folder!(folder) do
    unless is_binary(folder) and String.valid?(folder) do
      fail(0, "Use a UTF-8 child folder")
    end

    if ".." in split(folder), do: fail(0, "Use a child folder without ..")
    if String.contains?(folder, ~w(* ? { })), do: fail(0, "Use a literal folder without * ? { }")
    name = folder |> parts() |> Enum.join("/")
    if String.starts_with?(name, "!"), do: fail(0, "Remove the leading ! from the folder")
    name
  end

  def scope(paths, ""), do: paths
  def scope(paths, folder), do: Enum.map(paths, &(folder <> "/" <> unroot(&1)))

  defp split(path), do: :binary.split(path, ["/", "\\"], [:global])

  defp parts(path) do
    absolute = String.starts_with?(path, ["/", "\\"])

    path
    |> split()
    |> Enum.reduce([], fn
      empty, acc when empty in ["", "."] -> acc
      "..", [top | rest] when top != ".." -> rest
      "..", acc when absolute -> acc
      name, acc -> [name | acc]
    end)
    |> Enum.reverse()
  end

  def closed?(patterns, path) when is_list(patterns) and is_binary(path) do
    # Validate every pattern, even if the first one closes the file.
    rules = Enum.map(patterns, &fold(normalize(&1)))
    names = Enum.map(parts(path), &fold/1)
    last = List.last(names) || ""
    ending = Enum.find(@shown, &String.ends_with?(last, &1))

    names != [] and
      Enum.any?(rules, fn rule ->
        leaf = is_nil(ending) or String.ends_with?(rule, ending)
        match_parts(String.split(unroot(rule), "/"), names, leaf)
      end)
  end

  def closed?(_, _), do: fail(0, "Pass a list of patterns and a binary path")

  # Row j says whether the first j names fit the pattern so far. An ancestor
  # closes even a shown file. A final ** needs at least one more name.
  defp match_parts(parts, names, leaf) do
    row = [true | List.duplicate(false, length(names))]
    advance(parts, names, row, leaf)
  end

  defp advance([], _, row, leaf), do: Enum.any?(Enum.drop(row, -1)) or (leaf and List.last(row))
  defp advance(["**"], _, row, _), do: Enum.any?(Enum.drop(row, -1))

  defp advance(["**" | rest], names, row, leaf) do
    advance(rest, names, Enum.scan(row, false, &(&1 or &2)), leaf)
  end

  defp advance([part | rest], names, row, leaf) do
    chars = String.to_charlist(part)
    bytes = :binary.bin_to_list(part)

    next =
      Enum.zip_with(row, names, fn
        false, _ ->
          false

        true, name ->
          if String.valid?(name) do
            fits?(chars, String.to_charlist(name), nil)
          else
            fits?(bytes, :binary.bin_to_list(name), nil)
          end
      end)

    advance(rest, names, [false | next], leaf)
  end

  # Only the latest star needs to grow. Each retry advances one name unit.
  defp fits?([?* | rest], name, _), do: fits?(rest, name, {rest, name})
  defp fits?([], [], _), do: true

  defp fits?([p | ps], [n | ns], star) when p == ?? or p == n do
    fits?(ps, ns, star)
  end

  defp fits?(_, _, {rest, [_ | tail]}), do: fits?(rest, tail, {rest, tail})
  defp fits?(_, _, _), do: false
end

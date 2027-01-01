defmodule GuardsMd.Parser do
  @moduledoc false
  alias GuardsMd.{Detectors, ParseError, Patterns, Policy, Syntax}
  import ParseError, only: [fail: 2]

  @actions ~w(off flag redact block)
  @builtins ~w(
    publish_package push_code deploy delete_data delete_files
    spend_money post_public send_email send_message
  )
  @styles ~w(placeholder indexed-placeholder mask hash category-tag)
  @ranges %{holdback_chars: 64..1024, max_token_chars: 64..16_384, max_block_chars: 256..65_536}
  @sections [:boundaries, :redaction, :premise_guard]

  def parse!(markdown) do
    {lines, eof, version} = header(markdown, :root)
    settings = %{limit: token_limit(lines), version: version}
    {values, []} = mapping(lines, 0, :root, settings, %{})
    if eof, do: fail(eof, "Unclosed YAML frontmatter delimiter '---'")

    {top, values} = Map.pop(values, :deny_paths)
    {nested, redaction} = Map.pop(Map.get(values, :redaction, %{}), :deny_paths)
    policy = struct!(Policy, Map.drop(values, [:schema | @sections]))

    policy =
      Enum.reduce(@sections, policy, fn section, acc ->
        settings = if section == :redaction, do: redaction, else: Map.get(values, section, %{})
        Map.update!(acc, section, &Map.merge(&1, settings))
      end)

    if top || nested do
      paths = Patterns.unique((top || []) ++ (nested || []))
      %{policy | declared_paths: paths, redaction: %{policy.redaction | deny_paths: paths}}
    else
      policy
    end
  end

  defp header(text, kind) when is_binary(text) do
    lines =
      text
      |> String.replace_prefix("\uFEFF", "")
      |> :binary.replace("\r\n", "\n", [:global])
      |> :binary.split("\n", [:global])

    {body, tail} = Enum.split_while(tl(lines), &(&1 != "---"))
    root = kind == :root
    opened = hd(lines) == "---"
    numbered = Enum.with_index(body, 2)
    version = if root and opened, do: check_versions(numbered)

    unless String.valid?(text) do
      {_, prefix, _} = :unicode.characters_to_binary(text)
      fail(length(:binary.matches(prefix, "\n")) + 1, "Save the file as UTF-8")
    end

    cond do
      root and not opened ->
        fail(1, "Missing opening YAML frontmatter delimiter '---'")

      not opened ->
        {[], nil, nil}

      root and version == false ->
        fail(1, ~s(Add guards_spec: "1.0"))

      true ->
        rows =
          for {raw, line} <- numbered,
              value = Syntax.trim(raw),
              value != "",
              not comment?(value, kind) do
            indent = byte_size(raw) - byte_size(String.trim_leading(raw, " "))
            {indent, value, line}
          end

        {rows, if(tail == [], do: length(lines)), version}
    end
  end

  defp header(_, _), do: fail(1, "Markdown input must be a binary")

  defp comment?("#" <> _ = text, kind) do
    if kind == :root do
      not Regex.match?(~r/(?! )[\p{Cc}\p{Z}]/u, text)
    else
      not String.contains?(text, "\r")
    end
  end

  defp comment?(_, _), do: false

  # An unsupported version outranks even an earlier bad setting. Leave
  # malformed values for the normal pass so their errors stay in file order.
  defp check_versions(rows) do
    Enum.reduce(rows, false, fn {raw, line}, found ->
      if String.valid?(raw) and Regex.match?(~r/\A(["']?)guards_spec\1 *:(?= |\z)/, raw) do
        version =
          try do
            {_, value} = Syntax.entry(raw, line)
            Syntax.scalar(value, line, :version)
          rescue
            ParseError -> nil
          end

        if version, do: version!(version, line), else: :malformed
      else
        found
      end
    end)
  end

  defp version!(version, _) when version in ["1.0", "1.1"], do: version

  defp version!(version, line) do
    reason =
      "this file is written for #{version}, and this program reads 1.0 and 1.1. Update the program"

    fail(line, reason)
  end

  defp token_limit(rows) do
    Enum.reduce_while(rows, false, fn
      {0, text, _}, _ ->
        {:cont, Regex.match?(~r/\A(["']?)(?:pii_)?redaction\1 *:(?: +#.*)?\z/, text)}

      {2, text, _}, true ->
        case Regex.run(~r/\A(["']?)max_token_chars\1 *: +0*([0-9]{1,5})(?: +#.*)?\z/, text) do
          [_, _, digits] -> {:halt, String.to_integer(digits)}
          _ -> {:cont, true}
        end

      _, active ->
        {:cont, active}
    end)
    |> case do
      limit when is_integer(limit) and limit in 64..16_384 -> limit
      _ -> 2048
    end
  end

  defp mapping([], _, _, _, acc), do: {acc, []}

  defp mapping([{level, _, _} | _] = rows, indent, _, _, acc) when level < indent do
    {acc, rows}
  end

  defp mapping([{level, text, line} | rest], indent, section, settings, acc) do
    if level != indent, do: fail(line, "Indent each level two spaces")
    {name, raw} = Syntax.entry(text, line)
    key = field(section, name, line)
    if Map.has_key?(acc, key), do: fail(line, "Duplicate key or alias in #{section}")

    {value, tail} = read_value(section, name, key, raw, rest, indent, line, settings)

    acc =
      case key do
        :actions ->
          {order, rules} = Map.pop(value, :action_order, [])
          acc |> Map.put(:actions, rules) |> Map.put(:action_order, Enum.reverse(order))

        _ when section == :actions ->
          acc |> Map.put(key, value) |> Map.update(:action_order, [key], &[key | &1])

        _ ->
          Map.put(acc, key, value)
      end

    mapping(tail, indent, section, settings, acc)
  end

  defp read_value(section, name, key, raw, rest, indent, line, settings) do
    cond do
      section == :vault_allow_tools ->
        list(raw, rest, indent, line, :argument, settings.limit)

      key == :actions and settings.version == "1.0" ->
        fail(line, ~s(actions needs guards_spec: "1.1"))

      section == :actions ->
        action(name, raw, rest, indent, line, settings)

      key in @sections or key in [:vault_allow_tools, :actions] ->
        child = if name == "pii_redaction", do: :pii_redaction, else: key

        case Syntax.without_comment(raw, line) do
          "{}" ->
            {%{}, rest}

          "" ->
            require_child(rest, indent, line)
            mapping(rest, indent + 2, child, settings, %{})

          _ ->
            fail(line, "Expected a map for #{name}")
        end

      key in [:deny_paths, :categories, :presets, :allowlist, :denylist, :commands, :tools] ->
        list(raw, rest, indent, line, key, settings.limit)

      true ->
        {setting(key, raw, line), rest}
    end
  rescue
    e in ParseError ->
      if section in [:redaction, :pii_redaction] do
        reraise %{e | reason: "#{section}: #{e.reason}"}, __STACKTRACE__
      else
        reraise e, __STACKTRACE__
      end
  end

  defp action(name, raw, rest, indent, line, settings) do
    unless Regex.match?(~r/\A[a-z][a-z0-9_]{0,63}\z/, name) do
      fail(line, "Use up to 64 lowercase letters, digits or _, starting with a letter")
    end

    {rule, tail} =
      if raw == "" do
        require_child(rest, indent, line)
        mapping(rest, indent + 2, :action, settings, %{})
      else
        {%{decision: setting(:decision, raw, line)}, rest}
      end

    unless Map.has_key?(rule, :decision), do: fail(line, "Give #{name} a decision of ask or deny")
    rule = Map.merge(%{commands: [], tools: []}, rule)

    if name not in @builtins and rule.commands == [] and rule.tools == [] do
      fail(line, "Give #{name} a pattern in commands or tools")
    end

    {rule, tail}
  end

  defp require_child([{level, _, _} | _], indent, _) when level > indent, do: :ok
  defp require_child(_, _, line), do: fail(line, "Give the key a value or an indented entry")

  defp field(section, name, line) do
    if Syntax.trim(name) == "" or name in ["__proto__", "constructor", "prototype"] do
      fail(line, "Forbidden key")
    end

    case {section, name} do
      {:vault_allow_tools, _} -> name
      {:actions, _} -> name
      {:action, "decision"} -> :decision
      {:action, "commands"} -> :commands
      {:action, "tools"} -> :tools
      {:action, _} -> fail(line, "Use decision, commands or tools in an action")
      {:root, "$schema"} -> :schema
      {:root, "deny_paths"} -> :deny_paths
      {:root, "pii_redaction"} -> :redaction
      {:root, "anti_gaslighting"} -> :premise_guard
      {:redaction, "deny_paths"} -> fail(line, "Write deny_paths at the top level")
      _ -> known_field(section, name, line)
    end
  end

  defp known_field(section, name, line) do
    defaults =
      case section do
        :root -> Map.drop(Map.from_struct(%Policy{}), [:declared_paths, :action_order])
        :pii_redaction -> %Policy{}.redaction
        _ -> Map.fetch!(%Policy{}, section)
      end

    Enum.find(Map.keys(defaults), &(Atom.to_string(&1) == name)) ||
      fail(line, "Unknown key in #{section}")
  end

  @booleans ~w(allow_subdir_relax enabled cue_gate fail_open code_diff_immunity vault_enabled)a

  defp setting(key, raw, line) when key in @booleans do
    case String.downcase(Syntax.without_comment(raw, line), :ascii) do
      "true" -> true
      "false" -> false
      _ -> fail(line, "Expected a boolean for #{key}")
    end
  end

  defp setting(key, raw, line) when is_map_key(@ranges, key) do
    digits = Syntax.without_comment(raw, line)

    with [_, number] <- Regex.run(~r/\A0*([0-9]{1,5})\z/, digits),
         value = String.to_integer(number),
         true <- value in Map.fetch!(@ranges, key) do
      value
    else
      _ -> fail(line, "Expected an integer in range for #{key}")
    end
  end

  defp setting(:min_confidence, raw, line) do
    text = Syntax.without_comment(raw, line)

    with true <- Regex.match?(~r/\A-?[0-9]+(?:\.[0-9]+)?\z/, text),
         {value, ""} when value >= 0 and value <= 1 <- Float.parse(text) do
      value
    else
      _ -> fail(line, "Expected min_confidence between 0 and 1")
    end
  end

  defp setting(:guards_spec, raw, line), do: version!(Syntax.scalar(raw, line, :version), line)

  defp setting(:decision, raw, line) do
    value = Syntax.scalar(raw, line, :decision)
    unless value in ["ask", "deny"], do: fail(line, "Choose ask or deny for the action")
    value
  end

  defp setting(key, raw, line) do
    value = Syntax.scalar(raw, line, key)

    allowed =
      case key do
        :mode -> ~w(enforce dry-run)
        :style -> @styles
        :preset -> ~w(coding-agent support-vault clinical-building-block custom)
        :revisions -> ~w(allow deny)
        :tool_call -> ["block_secrets" | @actions]
        :memory_write -> ["verify_and_redact" | @actions]
        action when action in [:input, :tool_output, :stream_output] -> @actions
        _ -> [value]
      end

    unless value in allowed, do: fail(line, "Invalid value for #{key}")
    if key == :memory_write and value == "verify_and_redact", do: "redact", else: value
  end

  defp list("", rows, indent, line, key, limit) do
    require_child(rows, indent, line)
    block(rows, indent + 2, key, limit, [])
  end

  defp list(raw, rows, _, line, key, limit) do
    values = Enum.map(Syntax.inline(raw, line, key), &item(&1, key, limit, line))
    {Enum.uniq(values), rows}
  end

  defp block([{level, text, line} | rest], indent, key, limit, acc) when level >= indent do
    case text do
      "- " <> tail when level == indent ->
        value = tail |> Syntax.trim() |> Syntax.value_start(line) |> Syntax.scalar(line, key)
        block(rest, indent, key, limit, [item(value, key, limit, line) | acc])

      _ ->
        fail(line, "Indent each list entry two spaces and use -")
    end
  end

  defp block(rows, _, _, _, []), do: fail(elem(hd(rows), 2), "Indent list entries two spaces")
  defp block(rows, _, _, _, acc), do: {acc |> Enum.reverse() |> Enum.uniq(), rows}

  defp item(value, :deny_paths, _, line), do: Patterns.normalize(value, line)

  defp item(value, key, _, line) when key in [:commands, :tools] do
    if Regex.match?(~r/\A[ *]*\z/, value) do
      fail(line, "Give the pattern more than stars and spaces")
    end

    value
  end

  defp item(value, :denylist, limit, line) do
    if length(String.to_charlist(value)) > limit do
      fail(line, "denylist entry exceeds max_token_chars (#{limit})")
    end

    value
  end

  defp item(value, :categories, _, line) do
    unless Detectors.category?(value), do: fail(line, "Unknown category")
    value
  end

  defp item(value, :presets, _, line) do
    unless value in ~w(secrets pii financial clinical), do: fail(line, "Unknown preset")
    value
  end

  defp item(value, _, _, _), do: value

  def child!(%Policy{} = policy), do: {policy.declared_paths, false}

  def child!(markdown) do
    {rows, eof, _} = header(markdown, :child)
    {lists, extra} = child_rows(rows, false, %{}, false)
    if eof, do: fail(eof, "Unclosed YAML frontmatter delimiter '---'")
    {Map.get(lists, 0, []) ++ Map.get(lists, 2, []), extra}
  end

  defp child_rows([], _, lists, extra), do: {lists, extra}

  defp child_rows([{level, text, line} | rest], legacy, lists, extra) do
    if String.contains?(text, "\r"), do: fail(line, "Use LF or CR LF for line endings")
    legacy = legacy and level > 0
    relevant = level == 0 or (legacy and level == 2)

    cond do
      relevant and Regex.match?(~r/\A(["']?)deny_paths\1 *:(?= |\z)/, text) ->
        if Map.has_key?(lists, level), do: fail(line, "Write deny_paths once at this level")
        {_, raw} = Syntax.entry(text, line)
        {paths, tail} = list(raw, rest, level, line, :deny_paths, nil)
        check_tail(tail, level)
        child_rows(tail, legacy, Map.put(lists, level, paths), extra)

      relevant and Regex.match?(~r/\A[\p{Cc}\p{Z}]*(["']?)deny_paths\1[\p{Cc}\p{Z}]*:/u, text) and
          not Regex.match?(~r/\A(["']?)deny_paths\1 *:[^ ]+:(?= |\z)/, text) ->
        fail(line, "Use spaces around deny_paths and after its colon")

      level == 0 and Regex.match?(~r/\A(["']?)pii_redaction\1 *:(?: +#.*)?\z/, text) ->
        child_rows(rest, true, lists, extra)

      level == 0 and Regex.match?(~r/\A(["']?)(guards_spec|\$schema)\1 *:/, text) ->
        child_rows(rest, false, lists, extra)

      true ->
        child_rows(rest, legacy, lists, true)
    end
  end

  defp check_tail([{indent, text, line} | _], level) do
    if indent > level or text == "-" or String.starts_with?(text, "- ") do
      fail(line, "Indent each deny_paths entry two spaces and use -")
    end
  end

  defp check_tail([], _), do: :ok
end

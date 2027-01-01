defmodule GuardsMd.Syntax do
  @moduledoc false
  import GuardsMd.ParseError, only: [fail: 2]

  def trim(text), do: String.trim(text, " ")

  def outside!(text, line) do
    if Regex.match?(~r/(?! )[\p{Cc}\p{Z}]/u, text) do
      fail(line, "Use only spaces outside quotes and LF or CR LF for line endings")
    end

    text
  end

  def entry(text, line) do
    case text do
      <<q, rest::binary>> when q in [?", ?'] ->
        {key, tail} = quoted(rest, q, line, "")
        {key, after_key(String.trim_leading(tail, " "), line)}

      _ ->
        case Regex.run(~r/:(?= |\z)/, text, return: :index) do
          [{at, 1}] ->
            <<key::binary-size(at), tail::binary>> = text
            {plain(trim(key), line, false), after_key(tail, line)}

          nil ->
            fail(line, "Expected a key followed by a colon and a space")
        end
    end
  end

  defp after_key(":", _), do: ""
  defp after_key(": " <> rest, line), do: value_start(trim(rest), line)
  defp after_key(_, line), do: fail(line, "Use a space after the colon")

  def value_start("#" <> _ = comment, line) do
    outside!(comment, line)
    ""
  end

  def value_start(value, _), do: value

  def scalar(<<q, rest::binary>>, line, _) when q in [?", ?'] do
    {value, tail} = quoted(rest, q, line, "")
    end_value(tail, line)
    nonempty(value, line)
  end

  def scalar(raw, line, kind) do
    value = without_comment(raw, line)
    if kind == :version, do: nonempty(value, line), else: plain(value, line, kind == :deny_paths)
  end

  def without_comment(raw, line) do
    outside!(raw, line)
    [first | _] = :binary.split(raw, " #")
    trim(first)
  end

  defp end_value("", _), do: :ok

  defp end_value(" " <> tail, line) do
    if value_start(trim(tail), line) != "", do: fail(line, "Unexpected text after the value")
  end

  defp end_value(_, line), do: fail(line, "Unexpected text after the value")

  defp plain(value, line, star) do
    outside!(value, line)
    lower = String.downcase(value, :ascii)
    number = ~r/\A[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[+-]?[0-9]+)?|\.inf)\z/

    if value in ["-", "?"] or String.starts_with?(value, ~w([ { ! & | > @ % `)) or
         String.starts_with?(value, ["- ", "? "]) or
         (not star and String.starts_with?(value, "*")) or
         Regex.match?(~r/\A.+:(?: |\z)/su, value) or
         lower in ~w(true false null ~ .nan) or Regex.match?(number, lower) or
         Regex.match?(~r/\A(?:0x[0-9a-fA-F]+|0o[0-7]+)\z/, value) do
      fail(line, "Put quotes around this text")
    end

    nonempty(value, line)
  end

  defp nonempty(value, line) do
    if trim(value) == "", do: fail(line, "Remove the empty entry or write [] for an empty list")
    value
  end

  defp quoted(<<"''", rest::binary>>, ?', line, acc), do: quoted(rest, ?', line, acc <> "'")

  defp quoted(<<?\\, c, rest::binary>>, ?", line, acc) when c in [?", ?\\] do
    quoted(rest, ?", line, <<acc::binary, c>>)
  end

  defp quoted(<<q, tail::binary>>, q, _, acc), do: {acc, tail}
  defp quoted("", _, line, _), do: fail(line, "Unterminated quoted string")
  defp quoted("\r" <> _, _, line, _), do: fail(line, "Use LF or CR LF for line endings")

  defp quoted(<<c, rest::binary>>, q, line, acc) do
    quoted(rest, q, line, <<acc::binary, c>>)
  end

  def inline("[" <> rest, line, kind) do
    case element_start(rest, line) do
      "]" <> tail ->
        end_value(tail, line)
        []

      text ->
        elements(text, line, kind, [])
    end
  end

  def inline(_, line, _), do: fail(line, "Expected a list in brackets")

  defp element_start(" " <> rest, line) do
    value_start(String.trim_leading(rest, " "), line)
  end

  defp element_start(rest, _), do: rest

  defp elements(text, line, kind, acc) do
    {value, rest} =
      case text do
        <<q, raw::binary>> when q in [?", ?'] ->
          quoted(raw, q, line, "")

        _ ->
          # Brackets inside a name are literal, as in app/[id]/key.
          {raw, tail} = unquoted(text, line, "")
          {plain(trim(raw), line, kind == :deny_paths), tail}
      end

    acc = [nonempty(value, line) | acc]

    case String.trim_leading(rest, " ") do
      "," <> tail ->
        elements(element_start(tail, line), line, kind, acc)

      "]" <> tail ->
        end_value(tail, line)
        Enum.reverse(acc)

      _ ->
        fail(line, "Separate entries with commas and close the list with ]")
    end
  end

  defp unquoted("", line, _), do: fail(line, "Unclosed list")
  defp unquoted(" #" <> _, line, _), do: fail(line, "Unclosed list before comment")
  defp unquoted("," <> _ = tail, _, acc), do: {acc, tail}

  # The bracket that closes the list is the last one of the line. One before it is a letter of the name.
  defp unquoted("]" <> rest = text, line, acc) do
    if trim(rest) == "" or Regex.match?(~r/\A +#/, rest) do
      {acc, text}
    else
      unquoted(rest, line, <<acc::binary, "]">>)
    end
  end

  defp unquoted(<<c, rest::binary>>, line, acc), do: unquoted(rest, line, <<acc::binary, c>>)
end

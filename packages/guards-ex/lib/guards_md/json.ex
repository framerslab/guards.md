defmodule GuardsMd.JSON do
  @moduledoc false

  # The case files and the agreement reader also run on Elixir 1.15.
  # Object keys stay binaries. Never include input in an error message.
  def decode!(text) do
    {item, rest} = value(space(text))
    if space(rest) != "", do: invalid()
    item
  end

  defp invalid, do: raise(ArgumentError, "Invalid JSON")
  defp space(<<c, rest::binary>>) when c in [9, 10, 13, 32], do: space(rest)
  defp space(text), do: text

  defp value("true" <> rest), do: {true, rest}
  defp value("false" <> rest), do: {false, rest}
  defp value("null" <> rest), do: {nil, rest}
  defp value("\"" <> rest), do: string(rest, "")

  defp value("[" <> rest) do
    case space(rest) do
      "]" <> tail -> {[], tail}
      text -> array(text, [])
    end
  end

  defp value("{" <> rest) do
    case space(rest) do
      "}" <> tail -> {%{}, tail}
      text -> object(text, %{})
    end
  end

  defp value(text) do
    number = ~r/\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?/

    with [raw] <- Regex.run(number, text),
         parser = if(String.contains?(raw, [".", "e", "E"]), do: Float, else: Integer),
         {n, ""} <- parser.parse(raw) do
      size = byte_size(raw)
      {n, binary_part(text, size, byte_size(text) - size)}
    else
      _ -> invalid()
    end
  end

  defp array(text, acc) do
    {item, tail} = value(text)

    case space(tail) do
      "]" <> rest -> {Enum.reverse([item | acc]), rest}
      "," <> rest -> array(space(rest), [item | acc])
      _ -> invalid()
    end
  end

  defp object("\"" <> text, acc) do
    {key, tail} = string(text, "")

    case space(tail) do
      ":" <> rest ->
        {item, more} = value(space(rest))
        updated = Map.put(acc, key, item)

        case space(more) do
          "}" <> last -> {updated, last}
          "," <> last -> object(space(last), updated)
          _ -> invalid()
        end

      _ ->
        invalid()
    end
  end

  defp object(_, _), do: invalid()

  defp string("\"" <> rest, acc), do: {acc, rest}

  defp string(<<"\\u", hex::binary-size(4), rest::binary>>, acc) do
    case unit(hex) do
      high when high in 0xD800..0xDBFF ->
        with <<"\\u", low::binary-size(4), tail::binary>> <- rest,
             n when n in 0xDC00..0xDFFF <- unit(low) do
          cp = 0x10000 + (high - 0xD800) * 1024 + n - 0xDC00
          string(tail, <<acc::binary, cp::utf8>>)
        else
          _ -> invalid()
        end

      low when low in 0xDC00..0xDFFF ->
        invalid()

      cp ->
        string(rest, <<acc::binary, cp::utf8>>)
    end
  end

  defp string(<<?\\, c, tail::binary>>, acc) do
    char =
      case c do
        ?n -> 10
        ?r -> 13
        ?b -> 8
        ?t -> 9
        ?f -> 12
        c when c in [?", ?\\, ?/] -> c
        _ -> invalid()
      end

    string(tail, <<acc::binary, char>>)
  end

  defp string(<<c::utf8, tail::binary>>, acc) when c >= 32 do
    string(tail, <<acc::binary, c::utf8>>)
  end

  defp string(_, _), do: invalid()

  defp unit(hex) do
    if Regex.match?(~r/\A[0-9a-fA-F]{4}\z/, hex), do: String.to_integer(hex, 16), else: invalid()
  end

  def encode(nil), do: "null"
  def encode(value) when is_boolean(value) or is_number(value), do: to_string(value)
  def encode(list) when is_list(list), do: "[" <> Enum.map_join(list, ",", &encode/1) <> "]"

  def encode(map) when is_map(map) do
    entries = Enum.map_join(map, ",", fn {k, v} -> encode(k) <> ":" <> encode(v) end)
    "{" <> entries <> "}"
  end

  def encode(text) when is_binary(text) do
    escaped =
      for <<c::utf8 <- text>>, into: "" do
        cond do
          c in [?", ?\\] -> <<?\\, c>>
          c < 32 -> "\\u" <> String.pad_leading(Integer.to_string(c, 16), 4, "0")
          true -> <<c::utf8>>
        end
      end

    "\"" <> escaped <> "\""
  end
end

defmodule GuardsMd.Stream do
  @moduledoc """
  Incremental redaction for a process handling one reply at a time.

      state = GuardsMd.Stream.new()
      {piece, state} = GuardsMd.Stream.push(state, "hello")
      reply = piece <> GuardsMd.Stream.finish(state)

  Keep the state private. It may hold part of a key. Discard it after `finish/1`.
  """

  alias GuardsMd.{Detectors, Policy}

  @padded ~r/[^A-Za-z0-9_~+\/=-]/

  @derive {Inspect, only: [:hold, :token, :block]}
  defstruct [
    :config,
    :hold,
    :token,
    :block,
    :step,
    bytes: "",
    left: "",
    buf: "",
    counts: %{},
    drain: nil
  ]

  @doc "Start one reply."
  def new(policy \\ %Policy{})

  def new(%Policy{redaction: %{enabled: false}}), do: %__MODULE__{}

  def new(%Policy{redaction: settings}) do
    longest =
      (settings.denylist ++ settings.allowlist)
      |> Enum.map(&length(String.to_charlist(&1)))
      |> Enum.max(fn -> 0 end)

    hold = max(settings.holdback_chars, min(longest, settings.max_token_chars))

    %__MODULE__{
      config: Detectors.prepare(settings),
      hold: hold,
      step: max(128, settings.holdback_chars),
      token: settings.max_token_chars,
      block: settings.max_block_chars
    }
  end

  @doc "Accept bytes, even an incomplete UTF-8 character. Return safe output and the next state."
  def push(%__MODULE__{config: nil} = state, chunk), do: {chunk, state}

  def push(%__MODULE__{} = state, chunk) when is_binary(chunk) do
    feed(state, state.bytes <> chunk, [])
  end

  @doc "Release the remaining text. An unterminated private key stays redacted."
  def finish(%__MODULE__{config: nil}), do: ""

  def finish(%__MODULE__{} = state) do
    {out, _} = consume(state, state.bytes, true)
    out
  end

  # Always inspect the same windows regardless of caller chunk sizes. A
  # partial character at the right edge is completed in the next window.
  defp feed(%{step: step} = state, input, acc) when byte_size(input) < step do
    oversized = :binary.referenced_byte_size(input) > step * 2
    bytes = if oversized, do: :binary.copy(input), else: input
    {acc |> Enum.reverse() |> IO.iodata_to_binary(), %{state | bytes: bytes}}
  end

  defp feed(%{step: step} = state, input, acc) do
    <<frame::binary-size(step), _::binary>> = input
    size = step - incomplete(frame)
    {out, state} = consume(state, binary_part(frame, 0, size), false)
    feed(state, suffix(input, size), [out | acc])
  end

  defp incomplete(frame) do
    case :unicode.characters_to_binary(frame) do
      {:incomplete, _, tail} -> byte_size(tail)
      {:error, _, <<_, rest::binary>>} -> incomplete(rest)
      _ -> 0
    end
  end

  # Give the Unicode patterns valid text at the same byte offsets. Emit the original bytes.
  defp scan_text(text) do
    if String.valid?(text) do
      text
    else
      for ch <- String.codepoints(text), into: "" do
        if String.valid?(ch), do: ch, else: <<1>>
      end
    end
  end

  defp consume(%{drain: :pem} = state, text, final) do
    end_block(state, state.buf <> text, final)
  end

  defp consume(%{drain: :bearer} = state, text, final) do
    case Regex.run(~r/[^A-Za-z0-9._~+\/-]/, text, return: :index) do
      nil -> {"", state}
      [{at, _}] -> consume(%{state | drain: @padded}, suffix(text, at), final)
    end
  end

  defp consume(%{drain: re} = state, text, final) when not is_nil(re) do
    case Regex.run(re, scan_text(text), return: :index, capture: :first) do
      nil -> {"", state}
      [{at, _}] -> consume(%{state | drain: nil}, suffix(text, at), final)
    end
  end

  defp consume(state, text, final) do
    buf = state.buf <> text

    marker =
      if "PEM_PRIVATE_KEY" in state.config.active do
        Regex.run(~r/-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/, buf, return: :index)
      end

    case marker do
      [{at, size}] ->
        {before, state} = flush(state, binary_part(buf, 0, at), true)
        {tag, counts} = Detectors.tag("PEM_PRIVATE_KEY", "", state.config.style, state.counts)
        state = %{state | drain: :pem, counts: counts, buf: "", left: ""}
        {tail, state} = end_block(state, suffix(buf, at + size), final)
        {before <> tag <> tail, state}

      nil ->
        flush(state, buf, final)
    end
  end

  # Discard a block as soon as the opener is certain. Only a possible
  # split end marker (at most 47 ASCII characters) needs to survive.
  defp end_block(state, body, final) do
    case Regex.run(~r/-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/, body, return: :index) do
      nil ->
        keep = min(state.block, 48)
        tail = suffix(body, max(0, byte_size(body) - keep))
        {"", %{state | buf: :binary.copy(tail)}}

      [{at, size}] ->
        consume(%{state | drain: nil, buf: ""}, suffix(body, at + size), final)
    end
  end

  defp flush(state, "", _), do: {"", %{state | buf: ""}}

  defp flush(state, buf, final) do
    base = byte_size(state.left)
    raw = state.left <> buf
    text = scan_text(raw)
    cut = if final, do: byte_size(text), else: max(base, tail_start(text, state.hold))
    open = if not final and cut > base, do: pending(text, state.config.active, base)

    # A partial sign-in token may already look like a complete API key.
    # Wait for the signature before choosing the label or discarding bytes.
    if cut == base or match?({^base, "JWT_BEARER", nil}, open) do
      {"", %{state | buf: buf}}
    else
      hits = Enum.filter(Detectors.scan(text, state.config), &(elem(&1, 0) >= base))
      {cut, drain} = boundary(state, text, hits, open, cut, final)
      {out, counts} = Detectors.render(raw, hits, base, cut, state.config.style, state.counts)
      left = binary_part(text, 0, cut)
      context = suffix(left, tail_start(left, 144))
      state = %{state | counts: counts, left: :binary.copy(context), buf: suffix(raw, cut)}

      case drain do
        nil ->
          {out, state}

        {kind, stop} ->
          {tag, counts} = Detectors.tag(kind, state.buf, state.config.style, counts)
          {out <> tag, %{state | counts: counts, drain: stop, buf: "", left: ""}}
      end
    end
  end

  defp boundary(_, _, _, _, cut, true), do: {cut, nil}

  defp boundary(state, text, hits, open, cut, false) do
    # First protect unfinished structured values, then move a cut out of
    # any complete match. An oversized token needs only its end condition.
    last = byte_size(text)

    open =
      Enum.reduce(hits, open, fn
        {a, ^last, "CUSTOM_DENYLIST" = kind}, acc ->
          value = String.downcase(suffix(text, a), :ascii)

          if String.starts_with?(value, state.config.prefixes) do
            earlier(acc, {a, kind, terminator(kind, text, a)})
          else
            acc
          end

        {a, ^last, kind}, acc ->
          earlier(acc, {a, kind, match_end(kind, text, a, state.config.active)})

        _, acc ->
          acc
      end)

    safe = if open, do: min(cut, elem(open, 0)), else: cut

    safe =
      Enum.reduce(hits, safe, fn
        {a, b, _}, n when a < n and n < b -> a
        _, n -> n
      end)

    case open do
      {^safe, kind, stop} when not is_nil(stop) ->
        if length(String.to_charlist(suffix(text, safe))) > state.token do
          {safe, {kind, stop}}
        else
          {safe, nil}
        end

      _ ->
        {safe, nil}
    end
  end

  defp earlier(nil, next), do: next
  defp earlier({a, _, _}, {b, _, _} = next) when b < a, do: next
  defp earlier(current, _), do: current

  defp pending(text, active, base) do
    jwt =
      ~r"""
      (?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{0,8192}
      (?:\.(?:e|ey|eyJ[A-Za-z0-9_-]{0,16384}(?:\.[A-Za-z0-9_-]{0,15})?)?)?\z
      """x

    password =
      ~r"""
      (?:
        (?<![A-Za-z0-9_.?&-])["']?(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?
        (?:password|passwd|passphrase|pwd)["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}
        |(?:^|(?<=[ \t\r\n'"(`]))
        (?:--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])
        (?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})
        |-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)
        |(?<=[ \t])-p
      )(?:"([^"\r\n]*)|'([^'\r\n]*))\z
      """uxi

    uri =
      ~r"""
      (?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^ \t\r\n'"]*\z
      """xi

    candidates = [
      {"JWT_BEARER", jwt},
      {"SENDGRID_KEY", ~r/(?<!\w)SG\.[\w-]*(?:\.[\w-]*)?\z/},
      {"DATABASE_URI", uri},
      {"EMAIL", ~r/[A-Za-z0-9_][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9.-]{0,448}\z/},
      {"PASSWORD", password}
    ]

    Enum.reduce(candidates, nil, fn {kind, re}, acc ->
      case kind in active && Regex.run(re, text, return: :index) do
        [{at, _}] when at >= base and kind == "JWT_BEARER" ->
          earlier(acc, {at, kind, nil})

        [{at, _}] when at >= base ->
          earlier(acc, {at, kind, terminator(kind, text, at)})

        [_, _ | _] = groups ->
          {at, _} = Enum.find(tl(groups), fn {a, _} -> a >= 0 end)

          if at >= base do
            earlier(acc, {at, kind, terminator(kind, text, at)})
          else
            acc
          end

        _ ->
          acc
      end
    end)
  end

  # An enclosing value can extend past the token, even into a later piece.
  defp match_end(kind, text, at, active) do
    left = binary_part(text, 0, at)
    authorization = ~r/(?<![A-Za-z0-9_])(?:Bearer|Basic)[ \t]{1,8}\z/

    assignment =
      ~r"""
      (?<![A-Za-z0-9_])(?:[A-Z0-9_]{1,40}_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|
      PRIVATE_KEY|CLIENT_SECRET)[ \t]{0,8}=[ \t]{0,8}["']?\z
      """x

    cond do
      not Detectors.secret?(kind) ->
        nil

      "API_KEY" in active and Regex.match?(authorization, left) ->
        if String.ends_with?(text, "="), do: @padded, else: :bearer

      "ENV_SECRET_ASSIGNMENT" in active and Regex.match?(assignment, left) ->
        terminator("ENV_SECRET_ASSIGNMENT", text, at)

      true ->
        terminator(kind, text, at)
    end
  end

  defp terminator("EMAIL", _, _), do: nil
  defp terminator("DATABASE_URI", _, _), do: ~r/[ \t\r\n'"`<>]/
  defp terminator("ENV_SECRET_ASSIGNMENT", _, _), do: ~r/[\t-\r\p{Z}\x{FEFF}'"`,;]/u
  defp terminator("SENDGRID_KEY", _, _), do: ~r/[^\w.-]/

  defp terminator("PASSWORD", text, at) when at > 0 do
    case :binary.at(text, at - 1) do
      ?" -> ~r/["\r\n]/
      ?' -> ~r/['\r\n]/
      _ -> ~r/[ \t\r\n'"`,;]/
    end
  end

  defp terminator(_, _, _), do: ~r/[^A-Za-z0-9_-]/

  defp tail_start(text, count) do
    text |> String.to_charlist() |> Enum.drop(-count) |> List.to_string() |> byte_size()
  end

  defp suffix(text, at), do: binary_part(text, at, byte_size(text) - at)
end

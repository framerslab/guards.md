defmodule GuardsMd.Detectors do
  @moduledoc false
  alias GuardsMd.{Checks, Rules}

  @secrets ~w(
    PEM_PRIVATE_KEY OPENAI_KEY ANTHROPIC_KEY GITHUB_PAT AWS_KEY GCP_API_KEY
    STRIPE_KEY SLACK_TOKEN JWT_BEARER DATABASE_URI NPM_TOKEN SENDGRID_KEY
    HUGGINGFACE_TOKEN DOCKER_PAT DIGITALOCEAN_TOKEN TWILIO_KEY ENV_SECRET_ASSIGNMENT
    PASSWORD API_KEY
  )
  @groups %{
    "secrets" => @secrets,
    "financial" => ~w(CREDIT_CARD IBAN ROUTING_NUMBER TIN_EIN),
    "clinical" => ~w(NPI MRN),
    "pii" => ~w(
      SSN EMAIL PHONE IP_ADDRESS MAC_ADDRESS DATE_OF_BIRTH PASSPORT DRIVERS_LICENSE
      STREET_ADDRESS SOCIAL_HANDLE CRYPTO_ADDRESS
    )
  }

  def category?(name) do
    name == "CUSTOM_DENYLIST" or Enum.any?(@groups, fn {_, names} -> name in names end)
  end

  def secret?(name), do: name in @secrets or name == "CUSTOM_DENYLIST"

  def prepare(settings) do
    categories = settings.categories || Enum.flat_map(settings.presets, &Map.fetch!(@groups, &1))
    env = "ENV_SECRET_ASSIGNMENT" in categories
    active = if env, do: ["PASSWORD" | categories], else: categories
    allow = MapSet.new(settings.allowlist)
    deny = Enum.reject(settings.denylist, &MapSet.member?(allow, &1))

    prefixes =
      for term <- deny, String.ends_with?(term, ["-", "_"]), do: String.downcase(term, :ascii)

    %{
      active: active,
      rules: Enum.filter(Rules.all(), fn {kind, _, _} -> kind in active end),
      immune: if(settings.code_diff_immunity, do: Rules.immunity(), else: []),
      allow: allow,
      deny: deny,
      prefixes: prefixes,
      style: settings.style
    }
  end

  # Offsets are always bytes. A candidate is {first, past_last, category}.
  def scan(text, config) do
    immune =
      for re <- config.immune,
          [{at, size}] <- Regex.scan(re, text, return: :index),
          do: {at, at + size}

    matches =
      for {kind, re, group} <- config.rules,
          [full | _] = parts <- Regex.scan(re, text, return: :index),
          {at, size} = capture(parts, group),
          value = binary_part(text, at, size),
          not MapSet.member?(config.allow, value),
          not MapSet.member?(config.allow, binary_part(text, elem(full, 0), elem(full, 1))),
          secret?(kind) or not intersects?(immune, at, at + size),
          Checks.valid?(kind, value, text, at, parts) do
        {at, at + size, kind}
      end

    resolve(matches ++ custom(text, config), text)
  end

  defp capture(parts, :flag) do
    parts |> Enum.drop(2) |> Enum.find(fn {at, _} -> at >= 0 end)
  end

  defp capture(parts, group), do: Enum.at(parts, group)

  defp intersects?(intervals, start, stop) do
    Enum.any?(intervals, fn {a, b} -> a < stop and start < b end)
  end

  defp custom(_, %{deny: []}), do: []

  defp custom(text, config) do
    folded = String.downcase(text, :ascii)

    Enum.flat_map(config.deny, fn term ->
      prefix = String.ends_with?(term, ["-", "_"])
      occurrences = :binary.matches(folded, String.downcase(term, :ascii))

      {_, hits} =
        Enum.reduce(occurrences, {0, []}, fn
          {at, _}, {last, _} = acc when at < last ->
            acc

          {at, size}, {_, hits} ->
            stop = if prefix, do: token_end(text, at + size), else: at + size
            value = binary_part(text, at, stop - at)

            if MapSet.member?(config.allow, value) do
              {stop, hits}
            else
              {stop, [{at, stop, "CUSTOM_DENYLIST"} | hits]}
            end
        end)

      hits
    end)
  end

  defp token_end(text, at) when at == byte_size(text), do: at

  defp token_end(text, at) do
    c = :binary.at(text, at)

    if c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c in [?_, ?-] do
      token_end(text, at + 1)
    else
      at
    end
  end

  # Prefer secrets, then the longest value. Disjoint runs can be resolved
  # separately, so a long document with many addresses needs no pairwise scan.
  defp resolve(matches, text) do
    matches
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.reduce({[], [], 0}, fn {start, stop, _} = hit, {done, run, last} ->
      if start < last do
        {done, [hit | run], max(last, stop)}
      else
        {choose(run, text) ++ done, [hit], stop}
      end
    end)
    |> then(fn {done, run, _} -> Enum.sort_by(choose(run, text) ++ done, &elem(&1, 0)) end)
  end

  defp choose([], _), do: []
  defp choose([hit], _), do: [hit]

  defp choose(run, text) do
    # Keep the sign-in label even when the enclosing value has extra characters.
    tokens = for {a, _, "JWT_BEARER"} <- run, into: %{}, do: {a, "JWT_BEARER"}

    run
    |> Enum.reverse()
    |> Enum.map(fn
      {a, b, kind} when kind in ["API_KEY", "ENV_SECRET_ASSIGNMENT"] ->
        {a, b, Map.get(tokens, a, kind)}

      hit ->
        hit
    end)
    |> Enum.sort_by(fn {a, b, kind} ->
      {not secret?(kind), -length(String.to_charlist(binary_part(text, a, b - a))), a}
    end)
    |> Enum.reduce([], fn {a, b, kind} = hit, kept ->
      {overlap, others} = Enum.split_with(kept, fn {i, j, _} -> a < j and b > i end)

      case overlap do
        [] ->
          [hit | kept]

        [{_, _, winner} | _] ->
          if secret?(kind) do
            # A longer competing secret must never expose the shorter one's tail.
            union = Enum.reduce(overlap, {a, b, winner}, &extend/2)
            [union | others]
          else
            kept
          end
      end
    end)
  end

  defp extend({a, b, _}, {first, last, kind}), do: {min(a, first), max(b, last), kind}

  def render(text, hits, base, cut, style, counts) do
    {pieces, last, counts} =
      Enum.reduce(hits, {[], base, counts}, fn
        {a, b, kind}, {acc, pos, counts} when a >= pos and b <= cut ->
          value = binary_part(text, a, b - a)
          {tag, counts} = tag(kind, value, style, counts)
          {[tag, binary_part(text, pos, a - pos) | acc], b, counts}

        _, state ->
          state
      end)

    pieces = [binary_part(text, last, cut - last) | pieces]
    out = pieces |> Enum.reverse() |> IO.iodata_to_binary()
    {out, counts}
  end

  def tag(kind, _, "indexed-placeholder", counts) do
    counts = Map.update(counts, kind, 1, &(&1 + 1))
    {"[#{kind}_#{counts[kind]}]", counts}
  end

  def tag(kind, value, style, counts) do
    replacement =
      cond do
        style == "hash" and (not secret?(kind) or kind == "CUSTOM_DENYLIST") ->
          "[#{kind}_#{hash(value)}]"

        secret?(kind) ->
          "[#{kind}_REDACTED]"

        style == "mask" ->
          Enum.join(Enum.take(String.codepoints(value), 3)) <> "***"

        true ->
          "[#{kind}]"
      end

    {replacement, counts}
  end

  # FNV-1a over UTF-16 code units, as in the other readers.
  defp hash(value) do
    units = :unicode.characters_to_binary(value, :utf8, {:utf16, :little})

    result =
      for <<unit::little-16 <- units>>, reduce: 0x811C9DC5 do
        h -> Bitwise.band(Bitwise.bxor(h, unit) * 0x01000193, 0xFFFFFFFF)
      end

    result |> Integer.to_string(16) |> String.downcase(:ascii) |> String.pad_leading(8, "0")
  end
end

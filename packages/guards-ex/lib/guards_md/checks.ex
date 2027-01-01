defmodule GuardsMd.Checks do
  @moduledoc false

  @password_examples ~w(
    your_password your-password yourpassword your_passwd your-passwd
    your_passphrase your-passphrase example_password dummy_password
    sample_password change_me_placeholder replace_me replace-me
    current-password new-password one-time-code redacted password
    passphrase passwd secret string str int integer float number bool
    boolean bytes byte char varchar text json jsonb uuid object any
    unknown never void nil none null undefined true false optional
    required hidden masked encrypted hashed
  )
  @aws_sample "AKIA" <> "IOSFODNN7EXAMPLE"
  @stripe_sample "sk_test_" <> "4eC39HqLyjWDarjtT1zdp7dc"
  @env_examples [String.downcase(@aws_sample), String.downcase(@stripe_sample)]

  def valid?("AWS_KEY", value, _, _, _), do: value != @aws_sample
  def valid?("STRIPE_KEY", value, _, _, _), do: value != @stripe_sample

  # Only Bearer and Basic have a label before the API key. "Basic internationalization" is a heading.
  def valid?("API_KEY", value, _, at, [{start, _} | _]) when start < at do
    env_secret?(value) and not Regex.match?(~r/\A[A-Za-z][a-z]+\z/, value)
  end

  def valid?("ENV_SECRET_ASSIGNMENT", value, _, _, _), do: env_secret?(value)

  def valid?("PASSWORD", value, text, at, [_, key | _]) do
    label = binary_part(text, elem(key, 0), elem(key, 1))
    quoted = :binary.at(text, at - 1) in [?", ?']

    cue =
      case label do
        "-p" ->
          context = before(text, elem(key, 0), 64)
          Regex.match?(~r/\b(?:mysql|mysqldump|mysqladmin|mariadb)\b/i, context)

        other ->
          other not in ["PWD", "OLDPWD"]
      end

    cue and password?(value, quoted)
  end

  def valid?("CREDIT_CARD", value, _, _, _) do
    digits = for <<c <- value>>, c in ?0..?9, do: c - ?0

    sum =
      digits
      |> Enum.reverse()
      |> Enum.with_index()
      |> Enum.reduce(0, fn {d, i}, sum ->
        n = if rem(i, 2) == 0, do: d, else: 2 * d
        sum + if(n > 9, do: n - 9, else: n)
      end)

    length(Enum.uniq(digits)) > 1 and rem(sum, 10) == 0
  end

  def valid?("IBAN", <<head::binary-size(4), tail::binary>>, _, _, _) do
    rearranged = tail <> head

    remainder =
      for <<c <- rearranged>>, reduce: 0 do
        acc when c in ?0..?9 -> rem(acc * 10 + c - ?0, 97)
        acc -> rem(acc * 100 + c - ?A + 10, 97)
      end

    remainder == 1
  end

  def valid?("ROUTING_NUMBER", value, text, at, _) do
    [a, b, c, d, e, f, g, h, i] = for <<digit <- value>>, do: digit - ?0
    sum = 3 * (a + d + g) + 7 * (b + e + h) + c + f + i
    prefix = a * 10 + b
    fed = prefix in 1..12 or prefix in 21..32 or prefix in 61..72 or prefix == 80

    sum != 0 and rem(sum, 10) == 0 and
      (fed or Regex.match?(~r/routing|aba|rtn|ach|wire|bank/i, before(text, at, 40)))
  end

  def valid?("SSN", value, _, _, _) do
    [area, group, serial] = String.split(value, "-")
    area not in ["000", "666"] and area < "900" and group != "00" and serial != "0000"
  end

  def valid?("EMAIL", value, text, at, _) do
    [name, domain] = value |> String.downcase(:ascii) |> String.split("@")
    last = at + byte_size(value)
    next = if last < byte_size(text), do: :binary.at(text, last)

    git =
      name == "git" and
        (next == ?: or (next == ?/ and String.downcase(before(text, at, 6), :ascii) == "ssh://"))

    not git and domain not in ~w(example.com example.org example.net localhost test.local) and
      not Regex.match?(~r/\A[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)\z/, domain)
  end

  def valid?("PHONE", value, text, at, _) do
    cue =
      ~r"""
      \b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b
      [^\n]{0,24}\z|\b(?:text|number)\b[ \t:#.]{0,3}\z
      """ix

    not Regex.match?(~r/\A[0-9]{3}[ \t][0-9]{3}[ \t][0-9]{4}\z/, value) or
      Regex.match?(cue, phone_context(before(text, at, 40)))
  end

  def valid?("STREET_ADDRESS", value, _, _, _) do
    ambiguous = ~r/\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\b/

    other =
      ~r"""
      [ \t][a-z]|\A[0-9]+[ \t]+[KMGTPkmgtp][Ii]?[Bb]\b|
      \b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b
      """x

    not Regex.match?(ambiguous, value) or not Regex.match?(other, value)
  end

  def valid?(_, _, _, _, _), do: true

  # Only ASCII words count. Each UTF-16 unit takes one place, as in JavaScript.
  defp phone_context(left) do
    for <<unit::16 <- :unicode.characters_to_binary(left, :utf8, :utf16)>>, into: "" do
      if unit < 128, do: <<unit>>, else: "!"
    end
  end

  defp before(text, at, count) do
    # At most four bytes per preceding code point.
    start = max(0, at - 4 * count)

    binary_part(text, start, at - start)
    |> String.codepoints()
    |> Enum.take(-count)
    |> IO.iodata_to_binary()
  end

  defp env_secret?(value) do
    placeholder =
      ~r"""
      \A(?:your[_-]?(?:api[_-]?key|secret(?:[_-]?key)?|token)|replace[_-]?me|
          sk-test-example-0000)\z
      """xi

    code =
      ~r"""
      \A(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|
          \$\{?[a-z_]|<[a-z_]|https?://|(?:await|return|typeof|new)(?=[\s(])|
          (?:null|undefined|true|false)(?=\z|[\s,;)?:\]}])|
          [a-z_$][\w$]*(?:\.[a-z_$][\w$]*)+(?=\z|[ \t]*[;,)\]}])|
          [a-z_$][\w$.:]*\()
      """xi

    String.downcase(value, :ascii) not in @env_examples and
      not Regex.match?(placeholder, value) and
      not Regex.match?(code, value)
  end

  defp password?(value, quoted) do
    lower = String.downcase(value, :ascii)
    trimmed = Regex.replace(~r/\A[ \t]+|[ \t]+\z/, value, "")

    code =
      ~r"""
      \A(?:os\.getenv|os\.environ|process\.env|import\.meta\.env|
          system\.getenv|std::env|env\[|https?://)
      """x

    length(String.to_charlist(trimmed)) >= 6 and lower not in @password_examples and
      not String.starts_with?(value, ~w(= > : $ / op:// vault: arn:aws: {{)) and
      not (String.starts_with?(value, "<") and String.ends_with?(value, ">")) and
      not Regex.match?(code, lower) and
      (quoted or
         (not String.contains?(value, ["(", ")"]) and
            not Regex.match?(~r/\A[a-z]+(?:[A-Z][a-z]+)+\z/, value)))
  end
end

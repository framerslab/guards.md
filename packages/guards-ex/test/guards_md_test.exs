defmodule GuardsMdTest do
  use ExUnit.Case, async: true

  doctest GuardsMd

  alias GuardsMd.{Conformance, JSON, ParseError, Policy}
  alias GuardsMd.Stream, as: Redactor

  @header "---\nguards_spec: 1.0\n"

  defp with_settings(settings) do
    GuardsMd.parse!(@header <> "redaction:\n  " <> settings <> "\n---")
  end

  test "the packaged cases match the repository and all pass" do
    file = Application.app_dir(:guards_md, "priv/fixtures.json")
    source = Path.expand("../../../conformance/guards-md-v1/fixtures.json", __DIR__)
    assert File.read!(file) == File.read!(source)
    cases = JSON.decode!(File.read!(file))
    count = Enum.sum(for {_, list} <- cases, is_list(list), do: length(list))
    assert {:ok, ^count} = Conformance.verify(cases)
  end

  test "a bracket inside a name, a lone colon and a blank key" do
    for {list, paths} <- [
          {"[x]]", ["**/x]"]},
          {"[a]b, c]", ["**/a]b", "**/c"]},
          {"[a] ] # two", ["**/a]"]},
          {"[a]#b]", ["**/a]#b"]},
          {"[app/[id]/key]", ["app/[id]/key"]}
        ] do
      assert GuardsMd.parse!(@header <> "deny_paths: #{list}\n---").redaction.deny_paths == paths
    end

    assert {:ok, _} = GuardsMd.parse(@header <> "issuer: :\n---")

    for bad <- ["issuer: ::", "issuer: a: b", "deny_paths: [[x]", "deny_paths: [a #b]"] do
      assert {:error, %ParseError{line: 3}} = GuardsMd.parse(@header <> bad <> "\n---")
    end

    tools = "redaction:\n  vault_allow_tools:\n    \" \": [email]\n---"
    assert {:error, %ParseError{line: 5}} = GuardsMd.parse(@header <> tools)
  end

  test "reads bytes to the last line and gives an unknown version precedence" do
    assert {:error, %ParseError{line: 4}} = GuardsMd.parse(@header <> "---\n" <> <<255>>)
    assert {:error, %ParseError{line: 3}} = GuardsMd.parse(@header <> <<226, 130>>)
    assert {:error, %ParseError{line: 1}} = GuardsMd.parse("---\nunknown: 1\n---")
    assert {:error, %ParseError{line: 3}} = GuardsMd.parse(@header <> "mode: bad\n")

    e =
      assert_raise ParseError, fn ->
        GuardsMd.parse!("---\nunknown: 1\n'guards_spec': 1.1\n---\n" <> <<255>>)
      end

    assert Exception.message(e) ==
             "GUARDS.md line 3: this file is written for 1.1, " <>
               "and this program reads 1.0. Update the program"
  end

  @tag :tmp_dir
  test "load refuses malformed UTF-8 in the body", %{tmp_dir: dir} do
    path = Path.join(dir, "GUARDS.md")
    File.write!(path, "\uFEFF" <> @header <> "issuer: Règles\r\n---")
    assert {:ok, %Policy{issuer: "Règles"}} = GuardsMd.load(path)
    File.write!(path, @header <> "---\n# " <> <<255>>)
    assert {:error, %ParseError{line: 4, folder: nil}} = GuardsMd.load(path)
  end

  @tag :tmp_dir
  test "the check task reports ignored child settings", %{tmp_dir: dir} do
    File.write!(Path.join(dir, "GUARDS.md"), @header <> "---")
    File.mkdir!(Path.join(dir, "sub"))
    child = "---\nmode: unknown\ndeny_paths: [ledger]\n---"
    File.write!(Path.join(dir, "sub/GUARDS.md"), child)

    output = ExUnit.CaptureIO.capture_io(fn -> Mix.Tasks.Guards.Check.run([dir]) end)
    assert output =~ "sub/GUARDS.md: only its deny_paths are read"
    assert output =~ "PASS: Verified 2 GUARDS.md file(s)"
  end

  test "the matcher validates the entire list and handles invalid names individually" do
    for bad <- ["/", "./", "././a", "!x", " ", "a**", "a//b", nil] do
      assert_raise ParseError, fn -> GuardsMd.closed?(["a", bad], "a") end
    end

    assert GuardsMd.closed?(["caf?/?/.env"], <<"caf", 233, "/📗/.ENV">>)
    refute GuardsMd.closed?(["?"], "e\u0301")
    assert GuardsMd.closed?(["??"], "e\u0301")
    assert GuardsMd.closed?(["a/**/b/"], "a/x/y/b/a.pub")
    refute GuardsMd.closed?(["a/**/b/"], "a/x/y/b")
    refute GuardsMd.closed?(["a/*"], "a/index.d.ts")
    assert GuardsMd.closed?(["a/*.d.ts"], "a/index.d.ts")
  end

  test "only explicit paths from children count" do
    parent = GuardsMd.parse!(@header <> "deny_paths: []\nmode: dry-run\n---")
    assert parent == GuardsMd.merge!(parent, GuardsMd.parse!(@header <> "---"), "sub")
    assert parent == GuardsMd.merge!(parent, "# prose")

    child = """
    ---
    guards_spec: 9
    mode: bad
    deny_paths: [x]
    pii_redaction:
      deny_paths: [/y]
    ---
    """

    merged = GuardsMd.merge!(parent, child, "./apps\\pay//")
    assert merged.mode == "dry-run"
    assert merged.redaction.deny_paths == ["apps/pay/**/x", "apps/pay/y"]
    refute GuardsMd.closed?(merged, "apps/x")
    assert GuardsMd.closed?(merged, "apps/pay/lib/x")
    child_text = "---\ndeny_paths: [x]\n---"
    parsed = GuardsMd.parse!(@header <> "deny_paths: [x]\n---")
    assert GuardsMd.merge!(parent, parsed) == GuardsMd.merge!(parent, child_text)
    nested = GuardsMd.merge!(GuardsMd.default_policy(), parsed, "nested")
    scoped = GuardsMd.merge!(parent, nested, "app")
    assert scoped.redaction.deny_paths == ["app/nested/**/x"]

    for bad <- ["deny_paths:[]", "deny_paths: [x]\0", "\tdeny_paths: [x]", "deny_paths:"] do
      assert {:error, %ParseError{line: 2, folder: "sub"}} =
               GuardsMd.merge(parent, "---\n#{bad}\n---", "sub")
    end
  end

  test "stream_cut_everywhere" do
    key = "sk-" <> "proj-" <> String.duplicate("A9", 20)
    pad = String.duplicate("a ", 127)
    text = pad <> "📗" <> key <> " é"
    expected = pad <> "📗[OPENAI_KEY_REDACTED] é"

    for i <- 0..byte_size(text) do
      <<a::binary-size(i), b::binary>> = text
      {one, state} = Redactor.push(Redactor.new(), a)
      {two, state} = Redactor.push(state, b)
      assert one <> two <> Redactor.finish(state) == expected
    end
  end

  test "counts code points even when the limit follows the denylist" do
    term = String.duplicate("📗", 64)
    policy = with_settings("denylist: [#{term}]\n  max_token_chars: 64")
    pieces = for <<byte <- term>>, do: <<byte>>
    assert Enum.join(GuardsMd.stream(pieces, policy)) == "[CUSTOM_DENYLIST_REDACTED]"
    assert GuardsMd.redact(term <> "extra", policy) == "[CUSTOM_DENYLIST_REDACTED]extra"

    bad = "redaction:\n  denylist:\n    - #{term}x\n  max_token_chars: 64\n---"
    assert {:error, %ParseError{line: 5}} = GuardsMd.parse(@header <> bad)
  end

  test "a 3,272 character key, a longer token and a split private key footer" do
    key = "team_" <> String.duplicate("a", 3267)
    policy = with_settings("denylist: [team_]\n  holdback_chars: 64")
    block = "-----BEGIN PRIVATE KEY-----\n" <> String.duplicate("X", 20_000)
    footer = "-----END PRIVATE KEY-----"

    for {text, expected} <- [
          {key, "[CUSTOM_DENYLIST_REDACTED]"},
          {"sk-" <> "proj-" <> String.duplicate("Z", 3264), "[OPENAI_KEY_REDACTED]"},
          {block, "[PEM_PRIVATE_KEY_REDACTED]"},
          {block <> footer <> " ok", "[PEM_PRIVATE_KEY_REDACTED] ok"}
        ] do
      assert GuardsMd.redact(text, policy) == expected
      assert Enum.join(GuardsMd.stream(String.codepoints(text), policy)) == expected
    end
  end

  test "password detection at a small holdback and a multi-piece quoted value" do
    policy = with_settings("categories: [ENV_SECRET_ASSIGNMENT]\n  holdback_chars: 64")
    value = String.duplicate("make believe ", 30)
    head = String.duplicate("word ", 49) <> "DB_PASSWORD=\""
    parts = [head, value, "\" done"]
    expected = head <> "[PASSWORD_REDACTED]\" done"
    assert Enum.join(GuardsMd.stream(parts, policy)) == expected
  end

  test "the stream emits before the last chunk and keeps numbering" do
    policy = with_settings("style: indexed-placeholder")
    pad = String.duplicate("hello ", 1000)
    {out, state} = Redactor.push(Redactor.new(policy), "a@corp.com " <> pad)
    assert String.starts_with?(out, "[EMAIL_1] ")
    {more, state} = Redactor.push(state, "b@corp.com")
    assert out <> more <> Redactor.finish(state) == "[EMAIL_1] " <> pad <> "[EMAIL_2]"
  end

  test "an allowed prefix can grow into a denied token" do
    allowed = "team_" <> String.duplicate("a", 123)
    rules = "denylist: [team_]\n  allowlist: [#{allowed}]\n  holdback_chars: 64"
    policy = with_settings(rules)
    assert GuardsMd.redact(allowed, policy) == allowed
    assert Enum.join(GuardsMd.stream([allowed, "b."], policy)) == "[CUSTOM_DENYLIST_REDACTED]."
  end

  test "an email suffix inside a delivered mask does not start a second match" do
    policy = with_settings("holdback_chars: 64\n  style: mask")
    pad = String.duplicate("a ", 64)
    text = pad <> "bob@acme.com " <> pad
    assert GuardsMd.redact(text, policy) == pad <> "bob*** " <> pad
  end

  test "checksums, cues and code immunity" do
    assert GuardsMd.redact("4111111111111111 4111111111111112") ==
             "[CREDIT_CARD] 4111111111111112"

    assert GuardsMd.redact("GB82WEST12345698765432 and GB83WEST12345698765432") ==
             "[IBAN] and GB83WEST12345698765432"

    assert GuardsMd.redact("021000021 and 021000022") == "[ROUTING_NUMBER] and 021000022"
    assert GuardsMd.redact("127.0.0.1 and 10.1.2.3") == "127.0.0.1 and [IP_ADDRESS]"
    assert GuardsMd.redact("bob@acme.com", with_settings("style: hash")) == "[EMAIL_e5078189]"
    assert GuardsMd.redact("") == ""
  end

  test "provider prefixes, clinical identifiers and other structured values" do
    for {prefix, size, kind} <- [
          {"AIza", 35, "GCP_API_KEY"},
          {"xoxb-", 20, "SLACK_TOKEN"},
          {"npm_", 32, "NPM_TOKEN"},
          {"hf_", 30, "HUGGINGFACE_TOKEN"},
          {"dckr_pat_", 30, "DOCKER_PAT"},
          {"dop_v1_", 64, "DIGITALOCEAN_TOKEN"},
          {"SK", 32, "TWILIO_KEY"},
          {"glpat-", 32, "API_KEY"}
        ] do
      value = prefix <> String.duplicate("a", size)
      assert GuardsMd.redact(value) == "[#{kind}_REDACTED]"
    end

    key = "SG." <> String.duplicate("a", 22) <> "." <> String.duplicate("b", 43)
    assert GuardsMd.redact(key) == "[SENDGRID_KEY_REDACTED]"

    for {input, output} <- [
          {"NPI: 1234567890", "NPI: [NPI]"},
          {"MRN: XX-10001", "MRN: [MRN]"},
          {"EIN: 12-3456789", "EIN: [TIN_EIN]"},
          {"DOB: 1992-03-12", "DOB: [DATE_OF_BIRTH]"},
          {"DL: CA12345", "DL: [DRIVERS_LICENSE]"},
          {"passport: AA123456", "passport: [PASSPORT]"},
          {"42 Sunset Avenue", "[STREET_ADDRESS]"},
          {"github: @somebody", "github: [SOCIAL_HANDLE]"},
          {"00:11:22:33:44:55", "[MAC_ADDRESS]"},
          {"+12025550100", "[PHONE]"},
          {"0x" <> String.duplicate("f", 40), "[CRYPTO_ADDRESS]"}
        ] do
      assert GuardsMd.redact(input) == output
    end
  end

  test "JSON preserves non-BMP escapes and controls without creating atoms" do
    assert JSON.decode!(~S("\ud83d\udcd7")) == "📗"
    value = %{"a" => [true, false, nil, 12, -0.5, "x\t\n\0📗"]}
    assert JSON.decode!(JSON.encode(value)) == value
    assert_raise ArgumentError, fn -> JSON.decode!("[1,]") end
  end
end

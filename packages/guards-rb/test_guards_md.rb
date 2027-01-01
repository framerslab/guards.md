# frozen_string_literal: true

require "stringio"
require "tmpdir"
require_relative "lib/guards_md"

def assert_true(cond, label)
  raise "Assertion failed (#{label})" unless cond
end

def assert_equal(expected, actual, label)
  return if expected == actual

  raise "#{label}: expected #{expected.inspect}, got #{actual.inspect}"
end

def assert_raises_parse(markdown, label)
  raised = false
  begin
    GuardsMd.parse_policy(markdown)
  rescue GuardsMd::ParseError
    raised = true
  end
  assert_true(raised, "#{label}: expected GuardsMd::ParseError")
end

def split_chunks(text, size)
  chunks = []
  i = 0
  while i < text.length
    chunks << text[i, size]
    i += size
  end
  chunks
end

Dir.mktmpdir do |dir|
  file = File.join(dir, "GUARDS.md")
  header = "---\nguards_spec: 1.0\n"
  File.binwrite(file, header + "issuer: Règles\n---")
  assert_equal("Règles", GuardsMd::CLI.send(:load_repo_policy, dir)["issuer"], "UTF-8 loader")
  [
    [header + "mode: enforce\0\n---", 3],
    [header + "#\rdeny_paths: []\n---", 3],
    [header + "# \xff\n---", 3],
    [header + "---\n# \xff", 4],
    [(header + "---").encode("UTF-16"), 1],
    ["---\nguards_spec: 1.2\n---\n\xff", 2],
    ["---\nunknown: 1\n---", 1],
    [header + "mode: bad\nunknown: 1\n", 3],
    [header + "redaction:\n  denylist:\n    - " + "é"*65 + "\n  max_token_chars: 64\n---", 5],
    [header + "redaction:\n  denylist:\n    - " + "x"*2049 + "\n---", 5]
  ].each do |bytes, line|
    File.binwrite(file, bytes)
    begin
      GuardsMd::CLI.send(:load_repo_policy, dir)
      raise "Expected a parse error on line #{line}"
    rescue GuardsMd::ParseError => e
      assert_equal(line, e.line, "first error")
    end
  end
end
begin
  GuardsMd.parse_policy("---\nunknown: 1\n\"guards_spec\": 1.2\n---")
  raise "Expected a version error"
rescue GuardsMd::ParseError => e
  assert_equal("GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program",
               e.message, "version first")
end

rules = "---\n\"actions\":\n  deploy: ask\nguards_spec: "
begin
  GuardsMd.parse_policy(rules + "1.0\n---")
  raise "Expected a version error for actions"
rescue GuardsMd::ParseError => e
  assert_equal('GUARDS.md line 2: actions needs guards_spec: "1.1"', e.message, "actions before version")
end
parent = GuardsMd.parse_policy(rules + "1.1\n---")
child = "---\nguards_spec: 1.0\nactions: broken\n---"
assert_equal(parent, GuardsMd.merge_policies(parent, child, "app"), "only root actions apply")

["/", "./", "././a", "!x", " "].each do |pat|
  begin
    GuardsMd.match_deny_path?("a", ["a", pat])
    raise "Expected a pattern error"
  rescue GuardsMd::ParseError
    # Expected even if an earlier pattern matched.
  end
end
assert_true(GuardsMd.match_deny_path?("caf\xe9/.env", ["**/.env"]), "binary path")
assert_true(!GuardsMd.match_deny_path?("caf\xe9/notes.txt", ["**/.env"]), "other binary path")
assert_true(GuardsMd.match_deny_path?("caf\xe9/.env", ["caf?/.env"]), "one raw byte")
parent = GuardsMd.parse_policy("---\nguards_spec: 1.0\nissuer: \"a\tb\0\"\ndeny_paths: []\nredaction:\n  enabled: FaLsE\n---")
assert_equal("a\tb\0", parent["issuer"], "quoted controls")
assert_equal(false, parent["piiRedaction"]["enabled"], "ASCII boolean")
child = "---\ndeny_paths:other: ignored\ndeny_paths: [x]\n---"
assert_equal(["**/x"], GuardsMd.merge_policies(parent, child, "./")["piiRedaction"]["denyPaths"], "child keys")
["deny_paths:[]", "deny_paths: [x]\0", "deny_paths:\n  - x\u2003",
 "\tdeny_paths: [x]", "deny_paths\u00a0: [x]", "deny_paths:\n  - don't\u2003"].each do |bad|
  begin
    GuardsMd.merge_policies(parent, "---\n#{bad}\n---", "sub")
    raise "Expected a child parse error"
  rescue GuardsMd::ParseError => e
    assert_true(e.message.start_with?("sub/GUARDS.md line "), "child error location")
  end
end

canonical_md = <<~MD
  ---
  guards_spec: "1.0"
  mode: enforce
  boundaries:
    input: redact
    tool_call: block_secrets
    tool_output: redact
    stream_output: redact
    memory_write: verify_and_redact
  pii_redaction:
    holdback_chars: 256
    presets: [secrets, pii, financial, clinical]
    deny_paths:
      - "**/.env"
      - "**/.env.*"
      - "**/*.pem"
      - "**/*.key"
    allowlist: ["shared-allow", "parent-only"]
    denylist: ["ACME-SECRET-"]
  ---

  # Guardrails
MD

parsed = GuardsMd.parse_policy(canonical_md)
assert_equal("1.0", parsed["guardsSpec"], "guardsSpec")
assert_equal("enforce", parsed[:mode], "mode symbol access")
assert_equal("block_secrets", parsed["boundaries"]["toolCall"], "toolCall")
assert_equal(256, parsed[:pii_redaction][:holdback_chars], "holdback snake symbol access")

assert_equal("redact", parsed["boundaries"]["memoryWrite"], "legacy memory action")
header = "---\nguards_spec: 1.0\n"
%w[+1 +0.5 .5 1. 1e3 1E-1 0x10 0o7 .inf -.Inf .NaN - ? %x *x].each do |word|
  assert_raises_parse(header + "issuer: #{word}\n---", word)
end
%w[redaction pii_redaction].each do |section|
  ["style: bad", "categories: [BAD]", "enabled: no", "holdback_chars: 64.0"].each do |bad|
    begin
      GuardsMd.parse_policy(header + "#{section}:\n  #{bad}\n---")
      raise "expected error for #{bad}"
    rescue GuardsMd::ParseError => e
      assert_true(e.message.match?(/\b#{section}\b/), "section in #{e.message}")
    end
  end
end
term = "📗" * 33
md = header + "issuer: \"  Example Lab  \"\nredaction:\n  holdback_chars: 64\n  max_token_chars: 64\n"
policy = GuardsMd.parse_policy(md + "  denylist: [#{term}]\n  categories: [ENV_SECRET_ASSIGNMENT]\n---")
assert_equal("  Example Lab  ", policy["issuer"], "issuer spaces")
assert_equal(["ENV_SECRET_ASSIGNMENT"], policy["piiRedaction"]["categories"], "declared categories")
assert_equal("DB_PASSWORD=[PASSWORD_REDACTED]", GuardsMd.redact_one_pass("DB_PASSWORD=prod.db.secret.2024", policy: policy), "password")
assert_raises_parse(md + "  denylist: [#{"📗" * 65}]\n---", "code point limit")
pad = "x " * 40
(0..term.length).each do |i|
  pieces = [pad + term[0...i], term[i..] + pad]
  assert_equal(pad + "[CUSTOM_DENYLIST_REDACTED]" + pad, GuardsMd.guard_stream(pieces, policy: policy).to_a.join, "cut #{i}")
end
policy = GuardsMd.parse_policy(header + "redaction:\n  denylist: [O'Brien, 'a, b', O'Brien, a\"b, 'it''s #1']\n  vault_allow_tools:\n    O'Brien:\n      - email\n      - email\n---")
assert_equal(["O'Brien", "a, b", 'a"b', "it's #1"], policy["piiRedaction"]["denylist"], "plain quotes")
assert_equal({ "O'Brien" => ["email"] }, policy["piiRedaction"]["vaultAllowTools"], "tool list")
base = GuardsMd.parse_policy(header + "deny_paths: [Docs/a]\n---")
copy = GuardsMd.parse_policy(header + "deny_paths: [/docs/a, x]\n---").dup
assert_equal(["Docs/a", "**/x"], GuardsMd.merge_policies(base, copy)["piiRedaction"]["denyPaths"], "two arguments")
assert_equal(base, GuardsMd.merge_policies(base, policy.dup), "no defaults from copy")
other = Module.new
reader = File.join(__dir__, "lib", "guards_md.rb")
other.module_eval(File.read(reader, encoding: "UTF-8"), reader)
foreign = other::GuardsMd.parse_policy(header + "deny_paths: [x]\n---")
assert_equal(["Docs/a", "**/x"], GuardsMd.merge_policies(base, foreign)["piiRedaction"]["denyPaths"], "second reader")
["!x", "./!x", "a*b", "a?b", "{a", "a}", "a/../b", "a\\..\\b"].each do |folder|
  begin
    GuardsMd.merge_policies(base, copy, folder)
    raise "expected folder error for #{folder}"
  rescue GuardsMd::ParseError
  end
end
joined = GuardsMd.merge_policies(base, copy, "app/[id]/(shop)")
assert_true(joined["piiRedaction"]["denyPaths"].include?("app/[id]/(shop)/**/x"), "literal folder")
windows = GuardsMd.merge_policies(base, copy, "apps\\pay")
assert_true(windows["piiRedaction"]["denyPaths"].include?("apps/pay/**/x"), "a folder as Windows writes it")

["deny_paths: [*.csv]", "deny_paths:\n  - *.csv # report"].each do |source|
  converted = GuardsMd.convert_guardrails("---\n#{source}\n---\n")
  assert_true(GuardsMd.parse_policy(converted)["piiRedaction"]["denyPaths"].include?("**/*.csv"), "converted wildcard")
end

# Invalid frontmatter errors
assert_raises_parse("guards_spec: \"1.0\"\n---\n", "missing opening delimiter")
assert_raises_parse("---\nguards_spec: \"1.0\"\nmode: enforce\n", "unclosed frontmatter")
assert_raises_parse("---\nguards_spec: \"2.0\"\n---\n", "unsupported version")
assert_raises_parse("---\nguards_spec: \"1.0\"\nmode: invalid\n---\n", "unknown mode")
assert_raises_parse("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 16\n---\n", "holdback below 64")

# An MCP request can add paths only.
child_md = <<~MD
  ---
  guards_spec: "1.0"
  mode: dry-run
  allow_subdir_relax: true
  boundaries:
    input: off
    tool_call: redact
  pii_redaction:
    enabled: false
    holdback_chars: 320
    deny_paths: ["**/*.p12"]
    allowlist: ["shared-allow", "child-only"]
    denylist: ["SUBDIR_TOKEN"]
  ---
MD

scoped = GuardsMd.merge_policies(parsed, GuardsMd.parse_policy(child_md), "apps/pay")
assert_equal(parsed["mode"], scoped["mode"], "child mode ignored")
assert_equal(parsed["boundaries"], scoped["boundaries"], "child boundaries ignored")
assert_equal(parsed["piiRedaction"]["enabled"], scoped["piiRedaction"]["enabled"], "child redaction ignored")
header = "---\nguards_spec: 1.0\n"
assert_raises_parse(header + "redaction:\n  deny_paths: []\n---", "paths need the old section or top level")
assert_raises_parse(header + "deny_paths: [a,]\n---", "empty trailing item")
assert_raises_parse(header + "boundaries:\n---", "empty map")
parent = GuardsMd.parse_policy(header + "allow_subdir_relax: true\ndeny_paths: []\n---")
child = GuardsMd.parse_policy(header + "$schema: schema.json\ndeny_paths: [ledger, /local]\n---")
scoped = GuardsMd.merge_policies(parent, child, "apps/pay")
assert_equal(["apps/pay/**/ledger", "apps/pay/local"], scoped["piiRedaction"]["denyPaths"], "scoped paths")
assert_equal([], parent["piiRedaction"]["denyPaths"], "parent left intact")
assert_true(GuardsMd.match_deny_path?("dir/x.d.ts", ["dir/"]), "closed folder includes samples")
assert_true(!GuardsMd.match_deny_path?("dir/x.d.ts", ["dir/*"]), "name wildcard leaves samples open")
merged = GuardsMd.merge_request_policy(parsed, GuardsMd.parse_policy(child_md))
assert_equal(parsed["boundaries"], merged["boundaries"], "request leaves boundaries alone")
assert_equal(parsed["piiRedaction"]["denylist"], merged["piiRedaction"]["denylist"], "request leaves denylist alone")
assert_true(merged["piiRedaction"]["denyPaths"].include?("**/*.p12"), "request adds a path")

assert_true(GuardsMd.match_deny_path?("a/keys/archive.pub", ["keys"]), "folder closes a sample")
assert_true(GuardsMd.match_deny_path?("a/long/é/x.pub", ["a/**/?"]), "one character folder")
assert_true(!GuardsMd.match_deny_path?("a/É", ["a/é"]), "only ASCII folds")
assert_raises_parse(header + "pii_redaction:\n  deny_paths: [a//b]\n---", "empty path part")
assert_raises_parse(header + "preset: missing\n---", "unknown preset")
literal = GuardsMd.parse_policy(header + "redaction:\n" + '  denylist: ["a\nb"]' + "\n---")
assert_equal(['a\nb'], literal["piiRedaction"]["denylist"], "literal backslash")

# match_deny_path?
patterns = parsed["piiRedaction"]["denyPaths"]
assert_true(GuardsMd.match_deny_path?(".env", patterns), ".env denied")
assert_true(GuardsMd.match_deny_path?(".ENV.production", patterns), ".ENV.production denied")
assert_true(GuardsMd.match_deny_path?("apps\\api\\.env.local", patterns), "backslash .env.local denied")
assert_true(GuardsMd.match_deny_path?("config/prod.key", patterns), "config/prod.key denied")
assert_true(!GuardsMd.match_deny_path?("src/config/env.ts", patterns), "src/config/env.ts allowed")

# redact_one_pass + 3-char split-chunk guard_stream equivalence + Git SHA / UUID immunity
openai_key = "sk-proj-" + "9kLmN0pQrStUvWxYzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
anthropic_key = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
gh_key = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
aws_key = "AKIA" + "WXYZ1234567890AB"
gcp_key = "AIza" + "SyDaGmWKa4JsXZ-0123456789abcdefGHIJ"
jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
npm_tok = "npm_" + "1234567890abcdefghijklmnopqrstuvwxyz"
slack_tok = "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
stripe_key = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz"].join("_")
pem_block = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD1234567890\n-----END PRIVATE KEY-----"
git_sha = "50d1bdd8916a70320743b33e746a4817513fbe7d"
uuid = "550e8400-e29b-41d4-a716-446655440000"

sample = [
  "openai=#{openai_key}",
  "anthropic=#{anthropic_key}",
  "gh=#{gh_key}",
  "aws=#{aws_key}",
  "gcp=#{gcp_key}",
  "jwt=#{jwt_tok}",
  "npm=#{npm_tok}",
  "slack=#{slack_tok}",
  "stripe=#{stripe_key}",
  "pem=#{pem_block}",
  "DB_PASSWORD=Tr0ub4dor&3!Prod99",
  'password="CorrectHorseBattery99!"',
  "ssn=123-45-6789",
  "email=alice@corp.internal",
  "ip=10.24.38.99",
  "custom=ACME-SECRET-9988",
  "commit=#{git_sha} req=#{uuid} local=127.0.0.1"
].join(" ")

one_pass = GuardsMd.redact_one_pass(sample, policy: parsed)
assert_true(one_pass.include?("[OPENAI_KEY_REDACTED]"), "OpenAI redacted")
assert_true(one_pass.include?("[ANTHROPIC_KEY_REDACTED]"), "Anthropic redacted")
assert_true(one_pass.include?("[GITHUB_PAT_REDACTED]"), "GitHub redacted")
assert_true(one_pass.include?("[AWS_KEY_REDACTED]"), "AWS redacted")
assert_true(one_pass.include?("[GCP_API_KEY_REDACTED]"), "GCP redacted")
assert_true(one_pass.include?("[JWT_BEARER_REDACTED]"), "JWT redacted")
assert_true(one_pass.include?("[NPM_TOKEN_REDACTED]"), "NPM redacted")
assert_true(one_pass.include?("[SLACK_TOKEN_REDACTED]"), "Slack redacted")
assert_true(one_pass.include?("[STRIPE_KEY_REDACTED]"), "Stripe redacted")
assert_true(one_pass.include?("[PEM_PRIVATE_KEY_REDACTED]"), "PEM redacted")
assert_true(one_pass.include?("DB_PASSWORD=[PASSWORD_REDACTED]"), "DB_PASSWORD redacted")
assert_true(one_pass.include?('password="[PASSWORD_REDACTED]"'), "quoted password redacted")
assert_true(one_pass.include?("ssn=[SSN]"), "SSN redacted")
assert_true(one_pass.include?("email=[EMAIL]"), "Email redacted")
assert_true(one_pass.include?("ip=[IP_ADDRESS]"), "IPv4 redacted")
assert_true(one_pass.include?("custom=[CUSTOM_DENYLIST_REDACTED]"), "Custom denylist redacted")
assert_true(one_pass.include?(git_sha), "Git SHA preserved")
assert_true(one_pass.include?(uuid), "UUID preserved")
assert_true(one_pass.include?("127.0.0.1"), "Loopback IP preserved")

def test_long_sign_in_tokens_and_keys_in_pieces
  check = lambda do |text, expected|
    assert_equal(expected, GuardsMd.redact_one_pass(text), "one pass")
    [1, 4, 16, 64].each do |size|
      assert_equal(expected, GuardsMd.guard_stream(split_chunks(text, size)).to_a.join, "pieces of #{size}")
    end
  end
  token = nil
  [1300, 3000, 9000].each do |length|
    token = "eyJ" + "Ab3_-Z.eyJ" + "z9P_" * (length / 4) + "." + "V7w_" * 4
    check.call("[#{token}].", "[[JWT_BEARER_REDACTED]].")
  end
  check.call("Bearer #{token}.+/==, ok", "Bearer [JWT_BEARER_REDACTED], ok")
  check.call("AUTH_TOKEN=#{token}=; ok", "AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok")
  check.call("eyJ" + "Ab3_-Z.eyJz9P_Q7." + "a" * 683 + ".", "[JWT_BEARER_REDACTED].")
  check.call("Bearer " + "Xy3_" * 100, "Bearer [API_KEY_REDACTED]")
  check.call("Basic " + "Q7+/" * 600 + "==; ok", "Basic [API_KEY_REDACTED]; ok")
  key = "sk-" + "proj-" + "Ab3Z" * 10
  check.call("密钥是#{key}は#{key}é", "密钥是[OPENAI_KEY_REDACTED]は[OPENAI_KEY_REDACTED]é")
  check.call("--db-password S3cret" + "Passw0rd", "--db-password [PASSWORD_REDACTED]")
  check.call("--no-password file" + "name.txt", "--no-password filename.txt")
  check.call("--skip.password=file" + "name.txt", "--skip.password=filename.txt")

  header = "eyJ" + "eyJ" * 2730 + "-Z"
  body = ".eyJ" + "z9P_" * 4096
  signature = "." + "V7w_" * 4
  assert_equal("[JWT_BEARER_REDACTED]", GuardsMd.redact_one_pass(header + body + signature), "both limits")
  ["-" + token, header + "x" + body + signature, header + body + "x" + signature].each do |text|
    assert_equal(text, GuardsMd.redact_one_pass(text), "outside the token rule")
  end
  check.call(token.chop, token.chop)
end

test_long_sign_in_tokens_and_keys_in_pieces

def test_long_assignment_in_pieces
  parts = ["ACCESS_TOKEN=" + "Az7_" * 600, "~Final42, done"]
  text = parts.join
  expected = "ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED], done"
  assert_equal(expected, GuardsMd.redact_one_pass(text), "one pass")
  assert_equal(expected, GuardsMd.guard_stream([text]).to_a.join, "one piece")
  assert_equal(expected, GuardsMd.guard_stream(parts).to_a.join, "cut before tilde")
  [1, 16, 64].each do |size|
    assert_equal(expected, GuardsMd.guard_stream(split_chunks(text, size)).to_a.join, "pieces of #{size}")
  end
  # Raw bytes, as Net::HTTP returns them, and a space from Japanese text.
  raw = "Z\u00fcrich ACCESS_TOKEN=#{"Az7_" * 5}~x, ok".b
  clean = "Z\u00fcrich ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED], ok".b
  assert_equal(clean, GuardsMd.redact_one_pass(raw), "raw bytes")
  assert_equal(clean, GuardsMd.guard_stream([raw]).to_a.join, "raw bytes in a stream")
  wide = "ACCESS_TOKEN=#{"Az7_" * 5}\u3000next"
  assert_equal("ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED]\u3000next", GuardsMd.redact_one_pass(wide), "wide space")
end

test_long_assignment_in_pieces

["Basic internationalization", "Basic settings.service.key", "Bearer process.env.ACCESS_TOKEN"].each do |text|
  assert_equal(text, GuardsMd.redact_one_pass(text), "words and code behind Basic and Bearer")
  assert_equal(text, GuardsMd.guard_stream(split_chunks(text, 3)).to_a.join, "the same in pieces")
end

streamed_yield = +""
GuardsMd.guard_stream(split_chunks(sample, 3), policy: parsed) { |piece| streamed_yield << piece }
assert_equal(one_pass, streamed_yield, "3-char guard_stream yield equivalence")

streamed_enum = GuardsMd.guard_stream(split_chunks(sample, 3), policy: parsed).to_a.join
assert_equal(one_pass, streamed_enum, "3-char guard_stream enumerator equivalence")

lists = "denylist: [\"acme-secret\", \"team_\"]\n  allowlist: [\"help@acme.com\", \"team_ok\", \"help.desk@acme.com\"]"
contacts = "ACME-secret help@acme.com bob@acme.com team_ok TEAM_A-b2."
allowed = "team_" + "a" * 130
tail = "-e29b-41d4-a716-446655440000" + " " * 40
[
  [lists, contacts, "[CUSTOM_DENYLIST_REDACTED] help@acme.com [EMAIL] team_ok [CUSTOM_DENYLIST_REDACTED]."],
  [lists + "\n  style: mask", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob***"],
  [lists + "\n  style: category-tag", "ACME-secret bob@acme.com", "[CUSTOM_DENYLIST] [EMAIL]"],
  [lists + "\n  style: indexed-placeholder", "ACME-secret team_X", "[CUSTOM_DENYLIST_1] [CUSTOM_DENYLIST_2]"],
  [lists + "\n  enabled: false", contacts, contacts],
  ["code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]"],
  ["categories: [IP_ADDRESS]", "127.0.0.1 bob@acme.com", "127.0.0.1 bob@acme.com"],
  ["presets: [financial]", "bob@acme.com 4111111111111111", "bob@acme.com [CREDIT_CARD]"],
  ["categories: []", contacts, contacts],
  ["presets: []", contacts, contacts],
  [lists + "\n  categories: []", "acme-secret bob@acme.com", "[CUSTOM_DENYLIST_REDACTED] bob@acme.com"],
  [lists, "help.desk@acme.com", "help.desk@acme.com"],
  ["denylist: [\"🌍café-\"]\n  style: hash", "🌍CAFÉ-42", "[CUSTOM_DENYLIST_b4646830]"],
  ["style: hash", "DB_PASSWORD=WinterOrbit9472! bob@acme.com", "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]"],
  ["denylist: [\"team_\"]\n  allowlist: [\"#{allowed}\"]", allowed + "B.", "[CUSTOM_DENYLIST_REDACTED]."],
  ['denylist: ["x 550e8400"]', "x 550e8400" + tail, "[CUSTOM_DENYLIST_REDACTED]" + tail]
].each do |settings, input, expected|
  policy = GuardsMd.parse_policy("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  #{settings}\n---\n")
  assert_equal(expected, GuardsMd.redact_one_pass(input, policy: policy), "#{settings} one pass")
  assert_equal(expected, GuardsMd.guard_stream(input.chars, policy: policy).to_a.join, "#{settings} stream")
end

body = "-----BEGIN PRIVATE KEY-----\n" + ("A" * 64 + "\n") * 300
footer = "-----END PRIVATE KEY-----"
complete = body + footer + " done"
expected = "[PEM_PRIVATE_KEY_REDACTED] done"
assert_equal(expected, GuardsMd.redact_one_pass(complete), "long PEM in one pass")
[[complete], [body, footer[0, 10], footer[10..] + " done"]].each do |pieces|
  assert_equal(expected, GuardsMd.guard_stream(pieces).to_a.join, "long PEM and split footer")
end

# Fail-closed oversized (>5000 char) unterminated PEM stream
oversized_pem = "lead-in -----BEGIN PRIVATE KEY-----\n" + ("M" * 5500)
drained_pem = GuardsMd.guard_stream(split_chunks(oversized_pem, 64), policy: parsed).to_a.join
assert_equal("lead-in [PEM_PRIVATE_KEY_REDACTED]", drained_pem, "Oversized unterminated PEM fails closed")
assert_true(!drained_pem.include?("MMMM"), "Zero PEM key body leaked")

# Unicode case-folding offset safety (U+0130 'İ') + large denylist holdback + oversized prefix drain
unicode_policy = GuardsMd.parse_policy(<<~MD)
  ---
  guards_spec: "1.0"
  pii_redaction:
    max_token_chars: 4096
    denylist: ["SENSITIVE", "#{'LONG_LIT_' + ('Z' * 3000) + '_END'}", "ACME-"]
  ---
MD

dotted_i_text = ("İ" * 9) + " SENSITIVE tailtailtail"
expected_dotted = ("İ" * 9) + " [CUSTOM_DENYLIST_REDACTED] tailtailtail"
assert_equal(expected_dotted, GuardsMd.redact_one_pass(dotted_i_text, policy: unicode_policy), "U+0130 one-pass offsets")
assert_equal(expected_dotted, GuardsMd.guard_stream(split_chunks(dotted_i_text, 4), policy: unicode_policy).to_a.join, "U+0130 stream offsets")

long_lit = "LONG_LIT_" + ("Z" * 3000) + "_END"
assert_equal(
  "before [CUSTOM_DENYLIST_REDACTED] after",
  GuardsMd.guard_stream(split_chunks("before #{long_lit} after", 97), policy: unicode_policy).to_a.join,
  "3000-char denylist literal held back"
)

huge_prefix = "head ACME-" + ("A" * 20_000) + " tail"
assert_equal(
  "head [CUSTOM_DENYLIST_REDACTED] tail",
  GuardsMd.guard_stream(split_chunks(huge_prefix, 128), policy: unicode_policy).to_a.join,
  "20000-char denylist prefix drains cleanly"
)

%w[
  .opencode/config.json .windsurf/hooks.json .clinerules .gemini/settings.json
  .github/hooks/pre.sh .git/hooks/pre-commit guards.lock
].each do |prot|
  assert_true(GuardsMd.match_deny_path?(prot, GuardsMd::SELF_PROTECTED_PATTERNS), "#{prot} self-protected")
end

# init --force keeps the old file byte for byte. Neither of these is UTF-8, and the second one finds the first name taken.
Dir.mktmpdir("guards-rb-force") do |tmp|
  base = File.join(tmp, "app")
  Dir.mkdir(base)
  policy = File.join(base, "GUARDS.md")
  force = lambda do
    out = StringIO.new
    [GuardsMd::CLI.run(["init", "--dir", base, "--force"], stdout: out, stderr: out), out.string]
  end
  { "GUARDS.md.bak" => "# Caf\xE9\r\n".b, "GUARDS.md.bak-2" => "\xFF\xFE#\x00".b }.each do |name, old|
    File.binwrite(policy, old)
    rc, out = force.call
    assert_equal(0, rc, "init --force exit code")
    assert_equal(old, File.binread(File.join(base, name)), "old policy kept as #{name}")
    assert_equal(GuardsMd::CANONICAL_GUARDS_MD, File.read(policy, encoding: "UTF-8"), "new policy written")
    assert_true(out.include?(name), "output names #{name}")
  end
  assert_equal(0, force.call[0], "init --force over the same policy")
  assert_equal("# Caf\xE9\r\n".b, File.binread(File.join(base, "GUARDS.md.bak")), "first copy untouched")
  assert_true(!File.exist?(File.join(base, "GUARDS.md.bak-3")), "no copy of a policy that says the same")
  unless Gem.win_platform?
    outside = File.join(tmp, "team.md")
    File.write(outside, "# Team\n")
    File.delete(policy)
    File.symlink(outside, policy)
    assert_equal(1, force.call[0], "init --force refuses a link out of the folder")
    assert_equal("# Team\n", File.read(outside), "file outside untouched")
  end
end

# CLI init + check + symlink loop protection + ancestor policy merge in Dir.mktmpdir
Dir.mktmpdir("guards-rb-test") do |tmp|
  Dir.mkdir(File.join(tmp, ".git"))
  out_init = StringIO.new
  err_init = StringIO.new
  rc_init = GuardsMd::CLI.run(["init", "--dir", tmp, "--link-agents-md"], stdout: out_init, stderr: err_init)
  assert_equal(0, rc_init, "CLI init exit code")
  assert_true(File.exist?(File.join(tmp, "GUARDS.md")), "GUARDS.md created")
  assert_true(File.exist?(File.join(tmp, "AGENTS.md")), "AGENTS.md created")

  sub_dir = File.join(tmp, "packages", "sub")
  Dir.mkdir(File.join(tmp, "packages"))
  Dir.mkdir(sub_dir)
  File.symlink(tmp, File.join(sub_dir, "cycle_link"))

  File.write(File.join(sub_dir, "GUARDS.md"), "---\nmode: unknown\nactions:\n  deny_paths: false\n" \
             "pii_redaction:\n  style: [\n  deny_paths: [ledger]\n---")
  out_check = StringIO.new
  err_check = StringIO.new
  rc_check = GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: err_check)
  assert_equal(0, rc_check, "CLI check exit code with symlink cycle")
  assert_true(out_check.string.include?("PASS:"), "CLI check PASS output")
  assert_true(out_check.string.include?("packages/sub/GUARDS.md: only its deny_paths are read"), "child notice")

  md = "---\nguards_spec: 2.0\nmode: unknown\ndeny_paths: [extra]\nredaction:\n  denylist: [hello]\n---"
  calls = [["guards_check_path", { "path" => "a/extra" }], ["guards_redact", { "text" => "hello" }]]
  requests = calls.each_with_index.map do |(name, args), index|
    JSON.generate("jsonrpc" => "2.0", "id" => index, "method" => "tools/call",
                  "params" => { "name" => name, "arguments" => args.merge("markdown" => md) })
  end
  replies = StringIO.new
  GuardsMd::CLI.run(["mcp-server", "--dir", tmp], stdin: StringIO.new(requests.join("\n")), stdout: replies)
  results = replies.string.lines.map { |line| JSON.parse(line).dig("result", "structuredContent") }
  assert_equal(true, results[0]["denied"], "request adds a path")
  assert_equal("hello", results[1]["redactedText"], "request redaction ignored")

  paths = ["packages/sub/deep/ledger", "packages/other/ledger", File.join(sub_dir, "ledger")]
  requests = paths.each_with_index.map do |path, index|
    JSON.generate("jsonrpc" => "2.0", "id" => index, "method" => "tools/call",
                  "params" => { "name" => "guards_check_path", "arguments" => { "path" => path } })
  end
  replies = StringIO.new
  GuardsMd::CLI.run(["mcp-server", "--dir", tmp], stdin: StringIO.new(requests.join("\n")), stdout: replies)
  denied = replies.string.lines.map { |line| JSON.parse(line).dig("result", "structuredContent", "denied") }
  assert_equal([true, false, true], denied, "nested and absolute paths stay scoped to the child")

  File.write(File.join(sub_dir, "GUARDS.md"), "---\ndeny_paths: []\ndeny_paths: [ledger]\n---")
  rc_check = GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: err_check)
  assert_equal(1, rc_check, "CLI rejects duplicate child lists")
  assert_true(err_check.string.match?(%r{packages/sub/GUARDS.md.*line 3}), "CLI points to the duplicate list")

  unless File::ALT_SEPARATOR
    literal = File.join(tmp, 'a\b')
    Dir.mkdir(literal)
    File.write(File.join(literal, "GUARDS.md"), "---\ndeny_paths: [ledger]\n---")
    errors = StringIO.new
    GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: errors)
    assert_true(!errors.string.include?('a\b/GUARDS.md'), "a folder with a backslash in its name is read")
  end

  empty_fix = File.join(tmp, "empty.json")
  File.write(empty_fix, "{}\n")
  out_empty = StringIO.new
  err_empty = StringIO.new
  rc_empty = GuardsMd::CLI.run(["verify-conformance", "--fixtures", empty_fix], stdout: out_empty, stderr: err_empty)
  assert_equal(1, rc_empty, "CLI verify-conformance fails closed on empty fixtures")
end

out_vc = StringIO.new
err_vc = StringIO.new
rc_vc = GuardsMd::CLI.run(["verify-conformance"], stdout: out_vc, stderr: err_vc)
assert_equal(0, rc_vc, "CLI verify-conformance exit code (#{err_vc.string})")
fixtures = JSON.parse(File.binread(File.join(__dir__, "fixtures.json")))
count = fixtures.values.grep(Array).sum(&:length)
assert_true(out_vc.string.include?("CONFORMANCE PASS: #{count} checks"), "CLI verify-conformance count")

puts "RUBY GUARDS.MD PASS"

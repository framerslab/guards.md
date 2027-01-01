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

# Invalid frontmatter errors
assert_raises_parse("guards_spec: \"1.0\"\n---\n", "missing opening delimiter")
assert_raises_parse("---\nguards_spec: \"1.0\"\nmode: enforce\n", "unclosed frontmatter")
assert_raises_parse("---\nguards_spec: \"2.0\"\n---\n", "unsupported version")
assert_raises_parse("---\nguards_spec: \"1.0\"\nmode: invalid\n---\n", "unknown mode")
assert_raises_parse("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 16\n---\n", "holdback below 64")

# An optional MCP request policy can still tighten redaction.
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

begin
  GuardsMd.merge_policies(parsed, GuardsMd.parse_policy(child_md), "apps/pay")
  raise "child mode must be rejected"
rescue GuardsMd::ParseError => e
  assert_true(e.message.match?(/line 3.*mode.*top/), "child diagnostic")
end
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
assert_equal("enforce", merged["mode"], "merged mode")
assert_equal(false, merged["allowSubdirRelax"], "merged allowSubdirRelax")
assert_equal("redact", merged["boundaries"]["input"], "merged input boundary")
assert_equal("block", merged["boundaries"]["toolCall"], "merged toolCall boundary")
assert_equal(true, merged["piiRedaction"]["enabled"], "merged enabled")
assert_equal(320, merged["piiRedaction"]["holdbackChars"], "merged holdbackChars")
assert_true(merged["piiRedaction"]["denyPaths"].include?("**/.env") && merged["piiRedaction"]["denyPaths"].include?("**/*.p12"), "merged denyPaths")
assert_true(merged["piiRedaction"]["denylist"].include?("ACME-SECRET-") && merged["piiRedaction"]["denylist"].include?("SUBDIR_TOKEN"), "merged denylist")
assert_equal(["shared-allow"], merged["piiRedaction"]["allowlist"], "merged allowlist intersection")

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

  File.write(File.join(sub_dir, "GUARDS.md"), header + "deny_paths: [ledger]\n---")
  out_check = StringIO.new
  err_check = StringIO.new
  rc_check = GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: err_check)
  assert_equal(0, rc_check, "CLI check exit code with symlink cycle")
  assert_true(out_check.string.include?("PASS:"), "CLI check PASS output")

  paths = ["packages/sub/deep/ledger", "packages/other/ledger", File.join(sub_dir, "ledger")]
  requests = paths.each_with_index.map do |path, index|
    JSON.generate("jsonrpc" => "2.0", "id" => index, "method" => "tools/call",
                  "params" => { "name" => "guards_check_path", "arguments" => { "path" => path } })
  end
  replies = StringIO.new
  GuardsMd::CLI.run(["mcp-server", "--dir", tmp], stdin: StringIO.new(requests.join("\n")), stdout: replies)
  denied = replies.string.lines.map { |line| JSON.parse(line).dig("result", "structuredContent", "denied") }
  assert_equal([true, false, true], denied, "nested and absolute paths stay scoped to the child")

  File.write(File.join(sub_dir, "GUARDS.md"), header + "mode: enforce\n---")
  rc_check = GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: err_check)
  assert_equal(1, rc_check, "CLI rejects a child mode even when it equals the default")
  assert_true(err_check.string.match?(/line 3.*mode.*top/), "CLI points to the child setting")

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
assert_true(out_vc.string.include?("CONFORMANCE PASS: 163 checks"), "CLI verify-conformance 163 checks output")

puts "RUBY GUARDS.MD PASS"

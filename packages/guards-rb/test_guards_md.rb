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

# Monotonic merge_policies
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

merged = GuardsMd.merge_policies(parsed, GuardsMd.parse_policy(child_md))
assert_equal("enforce", merged["mode"], "merged mode")
assert_equal(false, merged["allowSubdirRelax"], "merged allowSubdirRelax")
assert_equal("redact", merged["boundaries"]["input"], "merged input boundary")
assert_equal("block", merged["boundaries"]["toolCall"], "merged toolCall boundary")
assert_equal(true, merged["piiRedaction"]["enabled"], "merged enabled")
assert_equal(320, merged["piiRedaction"]["holdbackChars"], "merged holdbackChars")
assert_true(merged["piiRedaction"]["denyPaths"].include?("**/.env") && merged["piiRedaction"]["denyPaths"].include?("**/*.p12"), "merged denyPaths")
assert_true(merged["piiRedaction"]["denylist"].include?("ACME-SECRET-") && merged["piiRedaction"]["denylist"].include?("SUBDIR_TOKEN"), "merged denylist")
assert_equal(["shared-allow"], merged["piiRedaction"]["allowlist"], "merged allowlist intersection")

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

# CLI init + check in Dir.mktmpdir
Dir.mktmpdir("guards-rb-test") do |tmp|
  out_init = StringIO.new
  err_init = StringIO.new
  rc_init = GuardsMd::CLI.run(["init", "--dir", tmp, "--link-agents-md"], stdout: out_init, stderr: err_init)
  assert_equal(0, rc_init, "CLI init exit code")
  assert_true(File.exist?(File.join(tmp, "GUARDS.md")), "GUARDS.md created")
  assert_true(File.exist?(File.join(tmp, "AGENTS.md")), "AGENTS.md created")

  out_check = StringIO.new
  err_check = StringIO.new
  rc_check = GuardsMd::CLI.run(["check", tmp], stdout: out_check, stderr: err_check)
  assert_equal(0, rc_check, "CLI check exit code")
  assert_true(out_check.string.include?("PASS:"), "CLI check PASS output")
end

puts "RUBY GUARDS.MD PASS"

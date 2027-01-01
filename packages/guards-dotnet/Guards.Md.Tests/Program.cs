using Guards.Md;

static void Assert(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException($"Assertion failed: {message}");
    }
}

static void AssertEqual<T>(T expected, T actual, string label)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
    {
        throw new InvalidOperationException($"{label}: expected '{expected}', got '{actual}'");
    }
}

static void AssertThrowsParse(string markdown, string label)
{
    var threw = false;
    try
    {
        GuardsEngine.ParsePolicy(markdown);
    }
    catch (GuardsPolicyParseException)
    {
        threw = true;
    }
    Assert(threw, $"{label}: expected GuardsPolicyParseException");
}

static IEnumerable<string> SplitFixed(string text, int step)
{
    for (var i = 0; i < text.Length; i += step)
    {
        var len = Math.Min(step, text.Length - i);
        yield return text.Substring(i, len);
    }
}

// 1. Valid ParsePolicy
const string canonicalMd = """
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
  allowlist: ["safe-token-123", "shared-allow"]
  denylist: ["ACME-SECRET-"]
---

# Guardrails
""";

var parsed = GuardsEngine.ParsePolicy(canonicalMd);
AssertEqual("1.0", parsed.GuardsSpec, "GuardsSpec");
AssertEqual("enforce", parsed.Mode, "Mode");
AssertEqual("block_secrets", parsed.Boundaries.ToolCall, "Boundaries.ToolCall");
AssertEqual(256, parsed.PiiRedaction.HoldbackChars, "HoldbackChars");
AssertEqual(4, parsed.PiiRedaction.DenyPaths.Count, "DenyPaths.Count");

// 2. Invalid ParsePolicy cases
AssertThrowsParse("guards_spec: \"1.0\"\n---\n", "missing opening delimiter");
AssertThrowsParse("---\nguards_spec: \"1.0\"\nmode: enforce\n", "unclosed frontmatter");
AssertThrowsParse("---\nguards_spec: \"2.0\"\n---\n", "unsupported guards_spec");
AssertThrowsParse("---\nguards_spec: \"1.0\"\nmode: permissive\n---\n", "unknown mode");
AssertThrowsParse("---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 16\n---\n", "holdback below 64");

// 3. Monotonic MergePolicies
const string childMd = """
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
  allowlist: ["shared-allow", "child-only-allow"]
  denylist: ["SUBDIR_TOKEN"]
---
""";

var child = GuardsEngine.ParsePolicy(childMd);
var merged = GuardsEngine.MergePolicies(parsed, child);
AssertEqual("enforce", merged.Mode, "Merged Mode");
AssertEqual(false, merged.AllowSubdirRelax, "Merged AllowSubdirRelax");
AssertEqual("redact", merged.Boundaries.Input, "Merged Boundaries.Input");
AssertEqual("block", merged.Boundaries.ToolCall, "Merged Boundaries.ToolCall");
AssertEqual(true, merged.PiiRedaction.Enabled, "Merged PiiRedaction.Enabled");
AssertEqual(320, merged.PiiRedaction.HoldbackChars, "Merged HoldbackChars");
Assert(merged.PiiRedaction.DenyPaths.Contains("**/.env") && merged.PiiRedaction.DenyPaths.Contains("**/*.p12"), "Merged DenyPaths union");
Assert(merged.PiiRedaction.Denylist.Contains("ACME-SECRET-") && merged.PiiRedaction.Denylist.Contains("SUBDIR_TOKEN"), "Merged Denylist union");
AssertEqual(1, merged.PiiRedaction.Allowlist.Count, "Merged Allowlist intersection count");
AssertEqual("shared-allow", merged.PiiRedaction.Allowlist[0], "Merged Allowlist intersection item");

var folderPolicy = GuardsEngine.ParsePolicy("---\nguards_spec: 1.0\npii_redaction:\n  deny_paths: [secrets/, config/private/, /keys/, ./local/, /.env, \"123\"]\n---\n");
var folders = folderPolicy.PiiRedaction.DenyPaths;
Assert(folders.SequenceEqual(new[] { "**/secrets/**", "config/private/**", "keys/**", "local/**", "/.env", "**/123" }), "folder patterns");
Assert(GuardsEngine.MatchDenyPath("app/secrets/a.txt", folders), "nested folder");
Assert(GuardsEngine.MatchDenyPath(".env", folders), "top-level file");
Assert(!GuardsEngine.MatchDenyPath("app/.env", folders), "nested file");
Assert(!GuardsEngine.MatchDenyPath("app/keys/a.txt", folders), "nested namesake");
foreach (var invalid in new[] { "\t\tdeny_paths: [a]", "  deny_paths:\n    - 123", "  deny_paths: [false]", "  deny_paths: [null]" })
{
    AssertThrowsParse($"---\nguards_spec: \"1.0\"\npii_redaction:\n{invalid}\n---\n", invalid);
}

// 4. MatchDenyPath
var patterns = parsed.PiiRedaction.DenyPaths;
Assert(GuardsEngine.MatchDenyPath(".env", patterns), ".env denied");
Assert(GuardsEngine.MatchDenyPath(".ENV.production", patterns), ".ENV.production denied");
Assert(GuardsEngine.MatchDenyPath(@"apps\api\.ENV.production", patterns), "backslash .ENV.production denied");
Assert(GuardsEngine.MatchDenyPath("config/prod.key", patterns), "config/prod.key denied");
Assert(GuardsEngine.MatchDenyPath("./certs/server.pem", patterns), "./certs/server.pem denied");
Assert(!GuardsEngine.MatchDenyPath("src/config/env.ts", patterns), "src/config/env.ts allowed");

// 5. RedactOnePass + 3-char split-chunk GuardStream equivalence + Git SHA & UUID preservation
var openAiKey = "sk-proj-" + "9kLmN0pQrStUvWxYzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
var anthropicKey = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
var githubKey = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz";
var awsKey = "AKIA" + "WXYZ1234567890AB";
var gcpKey = "AIza" + "SyDaGmWKa4JsXZ-0123456789abcdefGHIJ";
var jwtTok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
var npmTok = "npm_" + "1234567890abcdefghijklmnopqrstuvwxyz";
var slackToken = "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx";
var stripeKey = string.Join("_", "sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz");
var pemBlock = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD1234567890\n-----END PRIVATE KEY-----";
const string gitSha = "50d1bdd8916a70320743b33e746a4817513fbe7d";
const string uuid = "550e8400-e29b-41d4-a716-446655440000";

var sample =
    $"openai={openAiKey} " +
    $"anthropic={anthropicKey} " +
    $"gh={githubKey} " +
    $"aws={awsKey} " +
    $"gcp={gcpKey} " +
    $"jwt={jwtTok} " +
    $"npm={npmTok} " +
    $"slack={slackToken} " +
    $"stripe={stripeKey} " +
    $"pem={pemBlock} " +
    "DB_PASSWORD=Tr0ub4dor&3!Prod99 " +
    "password=\"CorrectHorseBattery99!\" " +
    "ssn=123-45-6789 " +
    "email=alice@corp.internal " +
    "ip=10.24.38.99 " +
    "custom=ACME-SECRET-9988 " +
    $"commit {gitSha} req={uuid} local=127.0.0.1";

var onePass = GuardsEngine.RedactOnePass(sample, parsed);
Assert(onePass.Contains("[OPENAI_KEY_REDACTED]", StringComparison.Ordinal), "OpenAI redacted");
Assert(onePass.Contains("[ANTHROPIC_KEY_REDACTED]", StringComparison.Ordinal), "Anthropic redacted");
Assert(onePass.Contains("[GITHUB_PAT_REDACTED]", StringComparison.Ordinal), "GitHub redacted");
Assert(onePass.Contains("[AWS_KEY_REDACTED]", StringComparison.Ordinal), "AWS redacted");
Assert(onePass.Contains("[GCP_API_KEY_REDACTED]", StringComparison.Ordinal), "GCP redacted");
Assert(onePass.Contains("[JWT_BEARER_REDACTED]", StringComparison.Ordinal), "JWT redacted");
Assert(onePass.Contains("[NPM_TOKEN_REDACTED]", StringComparison.Ordinal), "NPM redacted");
Assert(onePass.Contains("[SLACK_TOKEN_REDACTED]", StringComparison.Ordinal), "Slack redacted");
Assert(onePass.Contains("[STRIPE_KEY_REDACTED]", StringComparison.Ordinal), "Stripe redacted");
Assert(onePass.Contains("[PEM_PRIVATE_KEY_REDACTED]", StringComparison.Ordinal), "PEM redacted");
Assert(onePass.Contains("DB_PASSWORD=[PASSWORD_REDACTED]", StringComparison.Ordinal), "DB_PASSWORD redacted");
Assert(onePass.Contains("password=\"[PASSWORD_REDACTED]\"", StringComparison.Ordinal), "quoted password redacted");
Assert(onePass.Contains("ssn=[SSN]", StringComparison.Ordinal), "SSN redacted");
Assert(onePass.Contains("email=[EMAIL]", StringComparison.Ordinal), "Email redacted");
Assert(onePass.Contains("ip=[IP_ADDRESS]", StringComparison.Ordinal), "IPv4 redacted");
Assert(onePass.Contains("custom=[CUSTOM_DENYLIST_REDACTED]", StringComparison.Ordinal), "Custom denylist redacted");
Assert(onePass.Contains(gitSha, StringComparison.Ordinal), "40-char Git SHA preserved");
Assert(onePass.Contains(uuid, StringComparison.Ordinal), "UUID preserved");
Assert(onePass.Contains("127.0.0.1", StringComparison.Ordinal), "Loopback IP preserved");

var streamed3 = string.Concat(GuardsEngine.GuardStream(SplitFixed(sample, 3), parsed));
AssertEqual(onePass, streamed3, "3-char GuardStream equivalence");

var streamed1 = string.Concat(GuardsEngine.GuardStream(SplitFixed(sample, 1), parsed));
AssertEqual(onePass, streamed1, "1-char GuardStream equivalence");

const string lists = "denylist: [\"acme-secret\"]\n  allowlist: [\"help.desk@acme.com\"]";
const string contacts = "ACME-secret help.desk@acme.com bob@acme.com";
var allowed = "team_" + new string('a', 130);
var tail = "-e29b-41d4-a716-446655440000" + new string(' ', 40);
foreach (var (settings, input, expected) in new[]
{
    (lists, contacts, "[CUSTOM_DENYLIST_REDACTED] help.desk@acme.com [EMAIL]"),
    (lists + "\n  enabled: false", contacts, contacts),
    (lists + "\n  categories: []", contacts, "[CUSTOM_DENYLIST_REDACTED] help.desk@acme.com bob@acme.com"),
    ("presets: [financial]", "bob@acme.com 4111111111111111", "bob@acme.com [CREDIT_CARD]"),
    ("code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]"),
    ("denylist: [\"🌍café-\"]\n  style: hash", "🌍CAFÉ-42", "[CUSTOM_DENYLIST_b4646830]"),
    ("style: hash", "DB_PASSWORD=WinterOrbit9472! bob@acme.com", "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]"),
    ($"denylist: [\"team_\"]\n  allowlist: [\"{allowed}\"]", allowed + "B.", "[CUSTOM_DENYLIST_REDACTED]."),
    ("denylist: [\"x 550e8400\"]", "x 550e8400" + tail, "[CUSTOM_DENYLIST_REDACTED]" + tail),
})
{
    var policy = GuardsEngine.ParsePolicy($"---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n  {settings}\n---\n");
    AssertEqual(expected, GuardsEngine.RedactOnePass(input, policy), settings + " one pass");
    var pieces = GuardsEngine.GuardStream(SplitFixed(input, 1), policy);
    AssertEqual(expected, string.Concat(pieces), settings + " stream");
}

// 6. Fail-closed oversized (>5000 char) unterminated PEM stream
var oversizedPem = "lead-in -----BEGIN PRIVATE KEY-----\n" + new string('M', 5500);
var drainedPem = string.Concat(GuardsEngine.GuardStream(SplitFixed(oversizedPem, 64), parsed));
AssertEqual("lead-in [PEM_PRIVATE_KEY_REDACTED]", drainedPem, "Oversized unterminated PEM fails closed without leaking body");
Assert(!drainedPem.Contains("MMMM", StringComparison.Ordinal), "Zero PEM key body leaked");

// 7. MySQL short -p<secret>, large denylist holdback (>2048), and oversized denylist prefix drain
var mysqlCmd = "run --password=Winter2026!Pass and mysql -u admin -pMySqlRoot99! ok";
var mysqlOnePass = GuardsEngine.RedactOnePass(mysqlCmd, parsed);
AssertEqual("run --password=[PASSWORD_REDACTED] and mysql -u admin -p[PASSWORD_REDACTED] ok", mysqlOnePass, "MySQL -p redacted");
var mysqlStream3 = string.Concat(GuardsEngine.GuardStream(SplitFixed(mysqlCmd, 3), parsed));
AssertEqual(mysqlOnePass, mysqlStream3, "MySQL -p 3-char stream equivalence");

var longLiteral = "LONG_LITERAL_" + new string('Z', 3000) + "_END";
var longDenylistPolicy = GuardsEngine.ParsePolicy($"""
---
guards_spec: "1.0"
pii_redaction:
  max_token_chars: 4096
  denylist: ["{longLiteral}", "ACME-"]
---
""");
var longStreamed = string.Concat(GuardsEngine.GuardStream(SplitFixed($"before {longLiteral} after", 97), longDenylistPolicy));
AssertEqual("before [CUSTOM_DENYLIST_REDACTED] after", longStreamed, "3000-char denylist literal held back under max_token_chars=4096");

var hugePrefixStream = "head ACME-" + new string('A', 12000) + " tail";
var drainedPrefix = string.Concat(GuardsEngine.GuardStream(SplitFixed(hugePrefixStream, 128), longDenylistPolicy));
AssertEqual("head [CUSTOM_DENYLIST_REDACTED] tail", drainedPrefix, "Oversized denylist prefix drains in bounded memory");

// 8. actions: parsing, fail-closed validation, and monotonic merge
AssertEqual(7, GuardsEngine.BuiltinActionNames.Count, "BuiltinActionNames.Count");
AssertEqual(0, GuardsEngine.ParsePolicy("---\nguards_spec: \"1.0\"\n---\n").Actions.Count, "Default empty actions");
AssertEqual(0, GuardsEngine.ParsePolicy("---\nguards_spec: \"1.0\"\nactions: {}\n---\n").Actions.Count, "actions: {} empty");

var actionsPol = GuardsEngine.ParsePolicy("""
---
guards_spec: "1.0"
actions:
  send_email: ask
  send_message: ask
  post_public: deny
  deploy:
    decision: ask
    commands:
      - "vercel --prod*"
  publish_package:
    decision: deny
  spend_money:
    decision: ask
    tools: ["stripe.create_*"]
    review: ["amount", "currency"]
  delete_data: deny
  rotate_keys:
    decision: ask
    tools:
    - "kms.rotate_*"
    commands: ["vault key rotate*"]
---
""");
AssertEqual("ask", actionsPol.Actions["send_email"].Decision, "actions.send_email");
Assert(actionsPol.Actions["deploy"].Commands.SequenceEqual(new[] { "vercel --prod*" }), "actions.deploy.commands");
Assert(actionsPol.Actions["spend_money"].Tools.SequenceEqual(new[] { "stripe.create_*" }), "actions.spend_money.tools");
Assert(actionsPol.Actions["spend_money"].Review.SequenceEqual(new[] { "amount", "currency" }), "actions.spend_money.review");
AssertEqual("deny", actionsPol.Actions["delete_data"].Decision, "actions.delete_data");
Assert(actionsPol.Actions["rotate_keys"].Tools.SequenceEqual(new[] { "kms.rotate_*" }), "actions.rotate_keys.tools");
Assert(actionsPol.Actions["rotate_keys"].Commands.SequenceEqual(new[] { "vault key rotate*" }), "actions.rotate_keys.commands");

foreach (var badActions in new[]
{
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: allow\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: true\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    tools: [\"mail.send\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: deny\n  send_email: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools:\n        - \"kms.rotate_*\"\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: allow\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_emial: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email: {}\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    extra: [\"x\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  constructor: ask\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    __proto__: [\"x\"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools: [\"   \"]\n---\n",
    "---\nguards_spec: \"1.0\"\nactions:\n  __proto__:\n    decision: ask\n    tools: [\"x.*\"]\n---\n",
})
{
    AssertThrowsParse(badActions, badActions);
}

var actParent = GuardsEngine.ParsePolicy("""
---
guards_spec: "1.0"
actions:
  send_email: ask
  spend_money: deny
  rotate_keys:
    decision: deny
    tools: ["kms.rotate_*"]
    review: ["key_id"]
---
""");
var actChild = GuardsEngine.ParsePolicy("""
---
guards_spec: "1.0"
actions:
  send_email: deny
  spend_money: ask
  deploy: ask
  rotate_keys:
    decision: ask
    tools: ["vault.rotate_*"]
    commands: ["vault key rotate*"]
    review: ["key_id", "reason"]
---
""");
var actMerged = GuardsEngine.MergePolicies(actParent, actChild);
AssertEqual("deny", actMerged.Actions["send_email"].Decision, "Merged send_email");
AssertEqual("deny", actMerged.Actions["spend_money"].Decision, "Merged spend_money");
AssertEqual("ask", actMerged.Actions["deploy"].Decision, "Merged deploy");
AssertEqual("deny", actMerged.Actions["rotate_keys"].Decision, "Merged rotate_keys.decision");
Assert(actMerged.Actions["rotate_keys"].Tools.SequenceEqual(new[] { "kms.rotate_*", "vault.rotate_*" }), "Merged rotate_keys.tools");
Assert(actMerged.Actions["rotate_keys"].Commands.SequenceEqual(new[] { "vault key rotate*" }), "Merged rotate_keys.commands");
Assert(actMerged.Actions["rotate_keys"].Review.SequenceEqual(new[] { "key_id", "reason" }), "Merged rotate_keys.review");

Console.WriteLine("DOTNET GUARDS.MD PASS");
return 0;

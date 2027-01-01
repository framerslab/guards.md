using System.Text.Json;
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

static void CheckSubset(JsonElement actual, JsonElement expected, string label)
{
    if (expected.ValueKind == JsonValueKind.Object)
    {
        if (label.EndsWith(".actions", StringComparison.Ordinal))
            Assert(actual.EnumerateObject().Select(p => p.Name).SequenceEqual(expected.EnumerateObject().Select(p => p.Name)), label);
        foreach (var property in expected.EnumerateObject())
        {
            CheckSubset(actual.GetProperty(property.Name), property.Value, $"{label}.{property.Name}");
        }
        return;
    }
    if (expected.ValueKind == JsonValueKind.Array)
    {
        AssertEqual(expected.GetArrayLength(), actual.GetArrayLength(), label);
        for (int i = 0; i < expected.GetArrayLength(); i++)
        {
            CheckSubset(actual[i], expected[i], $"{label}[{i}]");
        }
        return;
    }
    Assert(actual.ValueKind == expected.ValueKind && actual.ToString() == expected.ToString(), label);
}

static void RunConformance()
{
    using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "fixtures.json")));
    var fixtures = document.RootElement;
    var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    int passed = 0;
    foreach (var c in fixtures.GetProperty("parseValid").EnumerateArray())
    {
        var policy = GuardsEngine.ParsePolicy(c.GetProperty("markdown").GetString()!);
        CheckSubset(JsonSerializer.SerializeToElement(policy, options), c.GetProperty("expected"), c.GetProperty("id").GetString()!);
        passed++;
    }
    foreach (var c in fixtures.GetProperty("parseInvalid").EnumerateArray())
    {
        AssertThrowsParse(c.GetProperty("markdown").GetString()!, c.GetProperty("id").GetString()!);
        passed++;
    }
    foreach (var c in fixtures.GetProperty("mergeMonotonic").EnumerateArray())
    {
        var parent = GuardsEngine.ParsePolicy(c.GetProperty("parentMarkdown").GetString()!);
        var childMarkdown = c.GetProperty("childMarkdown").GetString()!;
        var expectError = c.TryGetProperty("expectedError", out var flag) && flag.GetBoolean();
        var id = c.GetProperty("id").GetString()!;
        try
        {
            var merged = GuardsEngine.MergeSubfolder(parent, childMarkdown, c.GetProperty("childFolder").GetString()!);
            Assert(!expectError, id);
            CheckSubset(JsonSerializer.SerializeToElement(merged, options), c.GetProperty("expected"), id);
        }
        catch (GuardsPolicyParseException) when (expectError) { }
        passed++;
    }
    foreach (var c in fixtures.GetProperty("denyPathCases").EnumerateArray())
    {
        var path = c.GetProperty("path").GetString()!;
        var patterns = c.GetProperty("patterns").Deserialize<string[]>()!;
        AssertEqual(c.GetProperty("denied").GetBoolean(), GuardsEngine.MatchDenyPath(path, patterns), path);
        passed++;
    }
    foreach (var c in fixtures.GetProperty("streamingVectors").EnumerateArray())
    {
        var parts = c.GetProperty("payloadParts").Deserialize<string[]>()!;
        var expected = c.GetProperty("expected").GetString();
        var id = c.GetProperty("id").GetString()!;
        var text = string.Concat(parts);
        Assert(expected == GuardsEngine.RedactOnePass(text), id);
        Assert(expected == string.Concat(GuardsEngine.GuardStream(parts)), id);
        Assert(expected == string.Concat(GuardsEngine.GuardStream(SplitFixed(text, 1))), id);
        passed++;
    }
    foreach (var c in fixtures.GetProperty("convertGuardrailsCases").EnumerateArray())
    {
        var result = GuardsEngine.ConvertGuardrails(c.GetProperty("sourceMarkdown").GetString()!);
        var policy = GuardsEngine.ParsePolicy(result);
        var id = c.GetProperty("id").GetString()!;
        AssertEqual(c.GetProperty("expectedMode").GetString(), policy.Mode, id);
        Assert(result.Contains(c.GetProperty("expectedBodyContains").GetString()!), id);
        if (c.TryGetProperty("expectedDenyPathsContain", out var required))
        {
            foreach (var path in required.EnumerateArray())
                Assert(policy.PiiRedaction.DenyPaths.Contains(path.GetString()!), id);
        }
        passed++;
    }
    var count = fixtures.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array)
        .Sum(p => p.Value.GetArrayLength());
    AssertEqual(count, passed, "conformance count");
    Console.WriteLine($"CONFORMANCE PASS: {passed} checks");
}

RunConformance();

{
    const string start = "---\nactions:\n  send_message: ask\n  deploy: deny\nguards_spec: ";
    try
    {
        GuardsEngine.ParsePolicy(start + "1.0\n---");
        throw new InvalidOperationException("Accepted actions in 1.0");
    }
    catch (GuardsPolicyParseException e)
    {
        AssertEqual("GUARDS.md line 2: actions needs guards_spec: \"1.1\"", e.Message, "actions before version");
    }
    var root = GuardsEngine.ParsePolicy(start + "1.1\n---");
    var actionMerge = GuardsEngine.MergeSubfolder(root, "---\nguards_spec: 1.0\nactions: bad\n---", "pkg");
    AssertEqual("1.1", actionMerge.GuardsSpec, "root version");
    Assert(actionMerge.Actions.Keys.SequenceEqual(new[] { "send_message", "deploy" }), "root action order");
    AssertEqual("deny", actionMerge.Actions["deploy"].Decision, "root decision");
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
var inherited = GuardsEngine.MergePolicies(parsed, child, "apps/pay");
AssertEqual(parsed.Mode, inherited.Mode, "Root mode");
AssertEqual(parsed.PiiRedaction.Enabled, inherited.PiiRedaction.Enabled, "Root redaction");
AssertEqual("apps/pay/**/*.p12", inherited.PiiRedaction.DenyPaths.Last(), "Legacy child pattern");
var noHeader = GuardsEngine.MergeSubfolder(parsed, "# No settings", "apps/pay");
Assert(noHeader.PiiRedaction.DenyPaths.SequenceEqual(parsed.PiiRedaction.DenyPaths), "No defaults");
var nested = "---\nactions:\n  deny_paths: bad\npii_redaction:\n  other:\n    deny_paths: [!ignored]\n  deny_paths: [x]\n---";
var scoped = GuardsEngine.MergeSubfolder(parsed, nested, "apps/pay");
Assert(scoped.PiiRedaction.DenyPaths.Skip(4).SequenceEqual(new[] { "apps/pay/**/x" }), "Ignore other keys");
try
{
    GuardsEngine.MergeSubfolder(parsed, "---\ndeny_paths: []\ndeny_paths: []\n---", "apps/pay");
    throw new InvalidOperationException("Expected a duplicate list error");
}
catch (GuardsPolicyParseException e)
{
    AssertEqual(3, e.Line, "Duplicate list line");
}
var additions = GuardsEngine.ParsePolicy("---\nguards_spec: 1.0\ndeny_paths: [ledger.csv, /config/x, keys/]\n---\n");
var merged = GuardsEngine.MergePolicies(parsed, additions, "apps/pay");
AssertEqual("block_secrets", merged.Boundaries.ToolCall, "Root tool_call");
Assert(merged.PiiRedaction.DenyPaths.Skip(4).SequenceEqual(new[] {
    "apps/pay/**/ledger.csv", "apps/pay/config/x", "apps/pay/**/keys/**"
}), "Child paths only");
AssertEqual(4, parsed.PiiRedaction.DenyPaths.Count, "Unchanged parent");

const string header = "---\nguards_spec: 1.0\n";
var both = GuardsEngine.ParsePolicy(header + "pii_redaction:\n  deny_paths: [second, first]\ndeny_paths: [first]\n---");
Assert(both.PiiRedaction.DenyPaths.SequenceEqual(new[] { "**/first", "**/second" }), "Top paths first");
AssertThrowsParse(header + "redaction:\n  deny_paths: [x]\n---", "deny_paths under redaction");
AssertThrowsParse(header + "deny_paths:\n  - ok\n  - a/./b\n---", "dot segment");
AssertThrowsParse(header + "deny_paths: [x,]\n---", "trailing empty entry");

AssertThrowsParse(header + "pii_redaction:\n  deny_paths: [a//b]\n---", "empty part");
Assert(GuardsEngine.MatchDenyPath("apps/pay/first/x.pub", new[] { "apps/pay/**/first" }), "closed folder");
AssertThrowsParse(header + "issuer: @name\n---", "unquoted leading at sign");
var quoted = GuardsEngine.ParsePolicy(header + "redaction:\n  denylist: [\"a\\nb\"]\n---");
AssertEqual(@"a\nb", quoted.PiiRedaction.Denylist.Single(), "Literal backslash in a quoted entry");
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

static void TestLongSignInTokensAndKeysInPieces()
{
    static void Check(string text, string expected)
    {
        AssertEqual(expected, GuardsEngine.RedactOnePass(text), "one pass");
        foreach (var size in new[] { 1, 4, 16, 64 })
        {
            var output = string.Concat(GuardsEngine.GuardStream(SplitFixed(text, size)));
            AssertEqual(expected, output, $"pieces of {size}");
        }
    }

    var token = "";
    foreach (var length in new[] { 1300, 3000, 9000 })
    {
        token = "eyJ" + "Ab3_-Z.eyJ" + string.Concat(Enumerable.Repeat("z9P_", length / 4)) + "." + new string('V', 16);
        Check("[" + token + "].", "[[JWT_BEARER_REDACTED]].");
    }
    Check("Bearer " + token + ".+/==, ok", "Bearer [JWT_BEARER_REDACTED], ok");
    Check("AUTH_TOKEN=" + token + "=; ok", "AUTH_TOKEN=[JWT_BEARER_REDACTED]; ok");
    Check("eyJ" + "Ab3_-Z.eyJz9P_Q7." + new string('a', 683) + ".", "[JWT_BEARER_REDACTED].");
    Check("Bearer " + string.Concat(Enumerable.Repeat("Xy3_", 100)), "Bearer [API_KEY_REDACTED]");
    Check("Basic " + string.Concat(Enumerable.Repeat("Q7+/", 600)) + "==; ok", "Basic [API_KEY_REDACTED]; ok");
    var key = "sk-" + "proj-" + string.Concat(Enumerable.Repeat("Ab3Z", 10));
    Check("密钥是" + key + "は" + key + "é", "密钥是[OPENAI_KEY_REDACTED]は[OPENAI_KEY_REDACTED]é");
    Check("--db-password S3cret" + "Passw0rd", "--db-password [PASSWORD_REDACTED]");
    Check("--no-password file" + "name.txt", "--no-password filename.txt");
    Check("--skip.password=file" + "name.txt", "--skip.password=filename.txt");

    var header = "eyJ" + string.Concat(Enumerable.Repeat("eyJ", 2730)) + "-Z";
    var body = ".eyJ" + string.Concat(Enumerable.Repeat("z9P_", 4096));
    var signature = "." + new string('V', 16);
    AssertEqual("[JWT_BEARER_REDACTED]", GuardsEngine.RedactOnePass(header + body + signature), "both limits");
    foreach (var text in new[] { "-" + token, header + "x" + body + signature, header + body + "x" + signature })
    {
        AssertEqual(text, GuardsEngine.RedactOnePass(text), "outside the token rule");
    }
    Check(token[..^1], token[..^1]);
}

TestLongSignInTokensAndKeysInPieces();

static void TestLongAssignmentInPieces()
{
    var parts = new[] { "ACCESS_TOKEN=" + string.Concat(Enumerable.Repeat("Az7_", 600)), "~Final42, done" };
    var text = string.Concat(parts);
    const string expected = "ACCESS_TOKEN=[ENV_SECRET_ASSIGNMENT_REDACTED], done";
    AssertEqual(expected, GuardsEngine.RedactOnePass(text), "one pass");
    AssertEqual(expected, string.Concat(GuardsEngine.GuardStream(new[] { text })), "one piece");
    AssertEqual(expected, string.Concat(GuardsEngine.GuardStream(parts)), "cut before tilde");
    foreach (var size in new[] { 1, 16, 64 })
    {
        var output = string.Concat(GuardsEngine.GuardStream(SplitFixed(text, size)));
        AssertEqual(expected, output, $"pieces of {size}");
    }
}

TestLongAssignmentInPieces();

foreach (var words in new[] { "Basic internationalization", "Basic settings.service.key", "Bearer process.env.ACCESS_TOKEN" })
{
    AssertEqual(words, GuardsEngine.RedactOnePass(words), "words and code behind Basic and Bearer");
    AssertEqual(words, string.Concat(GuardsEngine.GuardStream(SplitFixed(words, 3))), "the same in pieces");
}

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
var hugeBlock = oversizedPem + new string('M', 15000) + "\n-----END PRIVATE KEY----- after";
AssertEqual("lead-in [PEM_PRIVATE_KEY_REDACTED] after",
    string.Concat(GuardsEngine.GuardStream(new[] { hugeBlock }, parsed)), "Large complete block");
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


{
    const string head = "---\nguards_spec: 1.0\n";
    var file = Path.GetTempFileName();
    try
    {
        foreach (var (input, line) in new[] {
            (head + "deny_paths: []\0\n---", 3), (head + "# é\n---", 3),
            (head + "---\n# é", 4), ("ÿþ-\0-\0-\0", 1), (head + "mode: bad\nunknown: bad\n---", 3),
            ("---\nunknown: bad\nguards_spec: 1.2\n---", 3),
            ("---\n# é\nguards_spec: 1.2\n---", 3) })
        {
            File.WriteAllBytes(file, System.Text.Encoding.Latin1.GetBytes(input));
            try { GuardsEngine.LoadPolicy(file); throw new Exception("Expected parse error"); }
            catch (GuardsPolicyParseException e)
            {
                AssertEqual(line, e.Line, "source line");
                if (input.Contains("1.2"))
                    AssertEqual("GUARDS.md line 3: this file is written for 1.2, and this program reads 1.0 and 1.1. Update the program", e.Message, "version");
            }
        }
        File.WriteAllText(file, head + "---\n# Règles");
        GuardsEngine.LoadPolicy(file);
    }
    finally { File.Delete(file); }
    try { GuardsEngine.MatchDenyPath("x", new[] { "x", "/" }); throw new Exception("Expected pattern error"); }
    catch (GuardsPolicyParseException) { }
    var bytes = System.Text.Encoding.Latin1.GetBytes("café/.env");
    Assert(GuardsEngine.MatchDenyPathBytes(bytes, new[] { "**/.env" }), "invalid UTF-8 path");
    Assert(!GuardsEngine.MatchDenyPathBytes(bytes, new[] { "caf�/.env" }), "distinct bytes");
}

{
    var parent = GuardsEngine.ParsePolicy(header + "deny_paths: [Docs/x]\nissuer: \"  Example Lab  \"\n---");
    AssertEqual("  Example Lab  ", parent.Issuer, "quoted blanks");
    AssertEqual("redact", parsed.Boundaries.MemoryWrite, "legacy memory action");
    AssertEqual(parsed.Boundaries.MemoryWrite, parent.Boundaries.MemoryWrite, "default memory action");
    var copied = GuardsEngine.ParsePolicy(header + "mode: dry-run\ndeny_paths: [*.csv, /docs/X]\n---").Clone();
    var combined = GuardsEngine.MergePolicies(parent, copied);
    AssertEqual(parent.Mode, combined.Mode, "root mode");
    Assert(combined.PiiRedaction.DenyPaths.SequenceEqual(new[] { "Docs/x", "**/*.csv" }), "root join");
    var tools = GuardsEngine.ParsePolicy(header + "redaction:\n  vault_allow_tools:\n"
        + "    O'Brien: [x, x]\n    '1':\n      - y\n      - y\n---").PiiRedaction.VaultAllowTools;
    AssertEqual("x", tools["O'Brien"].Single(), "inline tool fields");
    AssertEqual("y", tools["1"].Single(), "block tool fields");
    foreach (var toolName in new[] { "true", "1", "' '", "0x10" })
        AssertThrowsParse(header + "redaction:\n  vault_allow_tools:\n    " + toolName + ": [x]\n---", "tool name");
    foreach (var section in new[] { "redaction", "pii_redaction" })
    {
        try
        {
            GuardsEngine.ParsePolicy(header + section + ":\n  enabled: wrong\n---");
            throw new Exception("Expected invalid boolean");
        }
        catch (GuardsPolicyParseException e)
        {
            Assert(e.Message.Contains(section + ".enabled"), "section name");
            if (section == "redaction") Assert(!e.Message.Contains("pii_redaction"), "new name");
        }
    }
    foreach (var modeName in new[] { "dry-run", "enforce" })
    {
        var memory = GuardsEngine.ParsePolicy(header + "mode: " + modeName + "\nboundaries:\n  memory_write: block\n---");
        AssertEqual("block", memory.Boundaries.MemoryWrite, "block setting");
    }
    var envOnly = GuardsEngine.ParsePolicy(header + "redaction:\n  categories: [ENV_SECRET_ASSIGNMENT]\n---");
    AssertEqual("ENV_SECRET_ASSIGNMENT", envOnly.PiiRedaction.Categories!.Single(), "written categories");
    var assignment = "DB_PASSWORD=" + new string('z', 16);
    AssertEqual("DB_PASSWORD=[PASSWORD_REDACTED]", GuardsEngine.RedactOnePass(assignment, envOnly), "PASSWORD");
    AssertEqual("DB_PASSWORD=[PASSWORD_REDACTED]",
        string.Concat(GuardsEngine.GuardStream(SplitFixed(assignment, 1), envOnly)), "streamed PASSWORD");

    var word = string.Concat(Enumerable.Repeat("📗", 33));
    var pad = new string(' ', 80);
    var astral = GuardsEngine.ParsePolicy(header + "redaction:\n  holdback_chars: 64\n  max_token_chars: 64\n  denylist: [" + word + "]\n---");
    for (int cut = 0; cut <= word.Length; cut++)
    {
        var pieces = new[] { pad + word[..cut], word[cut..] + pad };
        AssertEqual(pad + "[CUSTOM_DENYLIST_REDACTED]" + pad,
            string.Concat(GuardsEngine.GuardStream(pieces, astral)), $"cut {cut}");
    }
}

Console.WriteLine("DOTNET GUARDS.MD PASS");
return 0;

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Guards.Md;

/// <summary>
/// Exception thrown when a GUARDS.md policy frontmatter document fails syntax or schema validation.
/// </summary>
public sealed class GuardsPolicyParseException : Exception
{
    public int Line { get; }

    public GuardsPolicyParseException(string message, int line = 0)
        : base(line > 0 ? $"GUARDS.md line {line}: {message}" : $"GUARDS.md: {message}")
    {
        Line = line;
    }

    public GuardsPolicyParseException(string message, Exception innerException)
        : base(message, innerException)
    {
        Line = 0;
    }
}

/// <summary>
/// Enforcement actions across the five GUARDS.md 1.0 agent execution boundaries.
/// </summary>
public sealed class GuardsBoundaries
{
    public string Input { get; set; } = "redact";
    public string ToolCall { get; set; } = "block_secrets";
    public string ToolOutput { get; set; } = "redact";
    public string StreamOutput { get; set; } = "redact";
    public string MemoryWrite { get; set; } = "redact";

    public GuardsBoundaries Clone() => new()
    {
        Input = Input,
        ToolCall = ToolCall,
        ToolOutput = ToolOutput,
        StreamOutput = StreamOutput,
        MemoryWrite = MemoryWrite,
    };
}

/// <summary>
/// Deterministic secret and PII redaction, streaming holdback, vault, and deny_paths settings.
/// </summary>
public sealed class GuardsPiiRedaction
{
    public bool Enabled { get; set; } = true;
    public int HoldbackChars { get; set; } = 256;
    public int MaxTokenChars { get; set; } = 2048;
    public int MaxBlockChars { get; set; } = 4096;
    public bool CodeDiffImmunity { get; set; } = true;
    public string Style { get; set; } = "placeholder";
    public List<string> Presets { get; set; } = new() { "secrets", "pii", "financial", "clinical" };
    public List<string>? Categories { get; set; }
    public bool VaultEnabled { get; set; }
    public Dictionary<string, List<string>> VaultAllowTools { get; set; } = new(StringComparer.Ordinal);
    public List<string> DenyPaths { get; set; } = new()
    {
        "**/.env",
        "**/.env.*",
        "**/*.pem",
        "**/*.key",
        "**/*id_rsa*",
        "**/*id_ed25519*",
        "**/*id_ecdsa*",
    };
    public List<string> Allowlist { get; set; } = new();
    public List<string> Denylist { get; set; } = new();

    public GuardsPiiRedaction Clone()
    {
        var vaultCopy = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var kv in VaultAllowTools)
        {
            vaultCopy[kv.Key] = new List<string>(kv.Value);
        }
        return new GuardsPiiRedaction
        {
            Enabled = Enabled,
            HoldbackChars = HoldbackChars,
            MaxTokenChars = MaxTokenChars,
            MaxBlockChars = MaxBlockChars,
            CodeDiffImmunity = CodeDiffImmunity,
            Style = Style,
            Presets = new List<string>(Presets),
            Categories = Categories is null ? null : new List<string>(Categories),
            VaultEnabled = VaultEnabled,
            VaultAllowTools = vaultCopy,
            DenyPaths = new List<string>(DenyPaths),
            Allowlist = new List<string>(Allowlist),
            Denylist = new List<string>(Denylist),
        };
    }
}

/// <summary>
/// Premise verification settings for the memory_write boundary.
/// </summary>
public sealed class GuardsPremiseGuard
{
    public bool Enabled { get; set; } = true;
    public bool CueGate { get; set; } = true;
    public double MinConfidence { get; set; } = 0.7;
    public string Revisions { get; set; } = "allow";
    public bool FailOpen { get; set; } = true;

    public GuardsPremiseGuard Clone() => new()
    {
        Enabled = Enabled,
        CueGate = CueGate,
        MinConfidence = MinConfidence,
        Revisions = Revisions,
        FailOpen = FailOpen,
    };
}

/// <summary>
/// A decision and the extra patterns supplied by the file.
/// </summary>
public sealed class GuardsActionRule
{
    public string Decision { get; set; } = "";
    public List<string> Commands { get; set; } = new();
    public List<string> Tools { get; set; } = new();

    public GuardsActionRule Clone() => new()
    {
        Decision = Decision,
        Commands = new List<string>(Commands),
        Tools = new List<string>(Tools),
    };
}

/// <summary>
/// Parsed and validated GUARDS.md policy configuration.
/// </summary>
public sealed class GuardsPolicy
{
    public string GuardsSpec { get; set; } = "1.0";
    public string Issuer { get; set; } = "Framers Lab, Inc.";
    public string Standard { get; set; } = "GUARDS.md 1.0";
    public string License { get; set; } = "Apache-2.0";
    public string Mode { get; set; } = "enforce";
    public string Preset { get; set; } = "coding-agent";
    public bool AllowSubdirRelax { get; set; }
    public GuardsBoundaries Boundaries { get; set; } = new();
    public GuardsPiiRedaction PiiRedaction { get; set; } = new();
    public GuardsPremiseGuard PremiseGuard { get; set; } = new();
    public Dictionary<string, GuardsActionRule> Actions { get; set; } = new(StringComparer.Ordinal);

    // Defaults are not declarations when this file is read as a child.
    internal bool HasPaths { get; set; }

    public GuardsPolicy Clone() => new()
    {
        HasPaths = HasPaths,
        GuardsSpec = GuardsSpec,
        Issuer = Issuer,
        Standard = Standard,
        License = License,
        Mode = Mode,
        Preset = Preset,
        AllowSubdirRelax = AllowSubdirRelax,
        Boundaries = Boundaries.Clone(),
        PiiRedaction = PiiRedaction.Clone(),
        PremiseGuard = PremiseGuard.Clone(),
        Actions = Actions.ToDictionary(pair => pair.Key, pair => pair.Value.Clone(), StringComparer.Ordinal),
    };
}

/// <summary>
/// Deterministic GUARDS.md 1.0 and 1.1 parser, monotonic policy merger, deny_paths matcher, and NonBacktracking redactor.
/// </summary>
public static class GuardsEngine
{
    public const string Version = "1.6.2";

    private const RegexOptions NonBt = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const RegexOptions NonBtCI = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private static readonly string DocStripeSample = string.Join("_", "sk", "test", "4eC39HqLyjWDarjtT1zdp7dc");
    private static readonly string DocAwsSample = "AKIA" + "IOSFODNN7EXAMPLE";

    private static readonly HashSet<string> ValidTopKeys = new(StringComparer.Ordinal)
    {
        "$schema", "guards_spec", "actions", "issuer", "standard", "license", "mode", "preset",
        "allow_subdir_relax", "boundaries", "pii_redaction", "premise_guard", "deny_paths",
    };

    private static readonly HashSet<string> ForbiddenKeys = new(StringComparer.Ordinal)
    {
        "__proto__", "prototype", "constructor",
    };

    private static readonly HashSet<string> ValidBoundaryKeys = new(StringComparer.Ordinal)
    {
        "input", "tool_call", "tool_output", "stream_output", "memory_write",
    };

    private static readonly HashSet<string> ValidPiiKeys = new(StringComparer.Ordinal)
    {
        "enabled", "presets", "categories", "style", "code_diff_immunity",
        "holdback_chars", "max_token_chars", "max_block_chars", "vault_enabled",
        "vault_allow_tools", "deny_paths", "allowlist", "denylist",
    };

    private static readonly HashSet<string> ValidPremiseKeys = new(StringComparer.Ordinal)
    {
        "enabled", "cue_gate", "min_confidence", "revisions", "fail_open",
    };

    private static readonly HashSet<string> ValidPresets = new(StringComparer.Ordinal)
    {
        "secrets", "pii", "financial", "clinical",
    };

    private static readonly HashSet<string> ValidStyles = new(StringComparer.Ordinal)
    {
        "placeholder", "indexed-placeholder", "mask", "hash", "category-tag",
    };

    private static readonly string[] SecretCategories =
    {
        "PEM_PRIVATE_KEY", "OPENAI_KEY", "ANTHROPIC_KEY", "GITHUB_PAT", "AWS_KEY",
        "GCP_API_KEY", "STRIPE_KEY", "SLACK_TOKEN", "JWT_BEARER", "DATABASE_URI",
        "NPM_TOKEN", "SENDGRID_KEY", "HUGGINGFACE_TOKEN", "DOCKER_PAT",
        "DIGITALOCEAN_TOKEN", "TWILIO_KEY", "ENV_SECRET_ASSIGNMENT", "PASSWORD", "API_KEY",
    };

    private static readonly string[] FinancialCategories =
    {
        "CREDIT_CARD", "IBAN", "ROUTING_NUMBER", "TIN_EIN",
    };

    private static readonly string[] ClinicalCategories =
    {
        "NPI", "MRN",
    };

    private static readonly string[] PersonalCategories =
    {
        "SSN", "EMAIL", "PHONE", "IP_ADDRESS", "MAC_ADDRESS", "DATE_OF_BIRTH",
        "PASSPORT", "DRIVERS_LICENSE", "STREET_ADDRESS", "SOCIAL_HANDLE", "CRYPTO_ADDRESS",
    };

    private static readonly HashSet<string> AllCategories = BuildAllCategories();

    private static readonly Dictionary<string, int> TextBoundaryRank = new(StringComparer.Ordinal)
    {
        ["off"] = 0,
        ["flag"] = 1,
        ["redact"] = 2,
        ["block"] = 3,
    };

    private static readonly Dictionary<string, int> ToolCallBoundaryRank = new(StringComparer.Ordinal)
    {
        ["off"] = 0,
        ["flag"] = 1,
        ["block_secrets"] = 2,
        ["redact"] = 3,
        ["block"] = 4,
    };

    private static readonly Dictionary<string, int> MemoryWriteBoundaryRank = new(StringComparer.Ordinal)
    {
        ["off"] = 0,
        ["flag"] = 1,
        ["redact"] = 2,
        ["verify_and_redact"] = 3,
        ["block"] = 4,
    };

    private static readonly HashSet<string> PasswordRejectValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "your_password", "your-password", "yourpassword", "your_passwd", "your-passwd",
        "your_passphrase", "your-passphrase", "example_password", "dummy_password",
        "sample_password", "change_me_placeholder", "replace_me", "replace-me",
        "current-password", "new-password", "one-time-code", "redacted", "password",
        "passphrase", "passwd", "secret", "string", "str", "int", "integer", "float",
        "number", "bool", "boolean", "bytes", "byte", "char", "varchar", "text",
        "json", "jsonb", "uuid", "object", "any", "unknown", "never", "void", "nil",
        "none", "null", "undefined", "true", "false", "optional", "required",
        "hidden", "masked", "encrypted", "hashed",
    };

    private static readonly HashSet<string> EnvSecretRejectValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "your_api_key", "your-api-key", "your_secret_key", "your-secret-key",
        "your_token", "your-token", "redacted", "replace_me", "replace-me",
        "changeme", "change_me", "example", "dummy", "none", "null", "undefined",
        "sk-test-example-0000",
    };

    // Keep all NonBacktracking patterns free of large {min,max} quantifiers so each DFA stays < 100 nodes.
    private static readonly Regex PemBeginRegex = new(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", NonBt);
    private static readonly Regex PemEndRegex = new(@"-----END [A-Z0-9 ]*PRIVATE KEY-----", NonBt);

    private static readonly Regex UuidRegex = new(
        @"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}",
        NonBt);

    private static readonly Regex GitShaRegex = new(@"[0-9a-f]+", NonBt);
    private static readonly Regex CommitLineRegex = new(@"commit [0-9A-Fa-f]+|index [0-9A-Fa-f]+\.\.[0-9A-Fa-f]+", NonBtCI);
    private static readonly Regex SemverRegex = new(@"(?:v|\^|~|@)?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", NonBt);

    private const string Ipv4Octet = @"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";

    private static readonly Regex LoopbackIpRegex = new(
        @"127\." + Ipv4Octet + @"\." + Ipv4Octet + @"\." + Ipv4Octet +
        @"|0\.0\.0\.0" +
        @"|192\.0\.2\." + Ipv4Octet +
        @"|198\.51\.100\." + Ipv4Octet +
        @"|203\.0\.113\." + Ipv4Octet,
        NonBt);

    private static readonly Regex PendingQuotedPasswordRegex = new(
        @"[""']?([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd))[""']?[ \t]*(?::=|=|:)[ \t]*(?:""[^""\r\n]*|'[^'\r\n]*)$",
        NonBtCI);

    private const string PasswordFlag =
        @"((?:--(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})" +
        @"|-D[A-Za-z0-9_.-]+\.(?:password|passwd|passphrase|pwd)=))";
    private static readonly Regex ExcludedFlagRegex = new(
        @"^--(?:no|without|skip|disable|enable|prompt|ask)[-_.]", NonBtCI);
    private static readonly Regex PendingCliQuotedPasswordRegex = new(
        PasswordFlag + @"(?:""[^""\r\n]*|'[^'\r\n]*)$",
        NonBtCI);

    private static readonly Regex PendingUriRegex = new(
        @"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^ \t\r\n'""]*$",
        NonBtCI);

    private static readonly Regex PendingJwtRegex = new(
        @"(?:^|[^A-Za-z0-9_-])(eyJ([A-Za-z0-9_-]*)(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]*)(\.[A-Za-z0-9_-]{0,15})?)?)?)\z",
        NonBt);

    private static readonly Regex PendingMysqlQuotedPasswordRegex = new(
        @"[ \t]-p(?:""[^""\r\n]*|'[^'\r\n]*)$",
        NonBt);

    private static readonly Regex MysqlCueRegex = new(@"(?:mysql|mysqldump|mysqladmin|mariadb)", NonBtCI);

    private static readonly Regex RoutingCueRegex = new(@"(?:routing|aba|rtn|ach|wire|bank)", NonBtCI);

    private static readonly DetectorRule[] Rules = BuildDetectorRules();

    private static HashSet<string> BuildAllCategories()
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in SecretCategories) set.Add(c);
        foreach (var c in FinancialCategories) set.Add(c);
        foreach (var c in ClinicalCategories) set.Add(c);
        foreach (var c in PersonalCategories) set.Add(c);
        set.Add("CUSTOM_DENYLIST");
        return set;
    }

    public static GuardsPolicy DefaultPolicy() => new();

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static GuardsPolicy LoadPolicy(string path)
    {
        var bytes = File.ReadAllBytes(path);
        try { return ParsePolicy(StrictUtf8.GetString(bytes)); }
        catch (DecoderFallbackException e)
        {
            // Only version lookup can precede the decoding error.
            var text = Encoding.UTF8.GetString(bytes);
            if (text.StartsWith('\uFEFF')) text = text[1..];
            var lines = text.Replace("\r\n", "\n").Split('\n');
            if (lines[0] == "---") HeaderSettings(lines, lines.Length, DefaultPolicy());
            int line = 1;
            for (int i = 0; i < e.Index; i++) if (bytes[i] == '\n') line++;
            throw new GuardsPolicyParseException("Save the file as UTF-8", line);
        }
    }

    // The limit can follow the denylist. Defer malformed values to the ordered pass.
    private static int? HeaderSettings(string[] lines, int end, GuardsPolicy policy)
    {
        bool found = false, redaction = false;
        int? limit = null;
        for (int i = 1; i < end; i++)
        {
            if (lines[i] == "---") break;
            string text = StripInlineComment(lines[i]);
            if (text.Length == 0) continue;
            int indent = text.Length - text.TrimStart(' ').Length;
            if (indent == 0) redaction = false;
            int colon = FindKeyColon(text);
            if (colon < 0) continue;
            string key = text[..colon].Trim(' ');
            if (key.Length >= 2 && (key[0] is '"' or '\'') && key[^1] == key[0]) key = key[1..^1];
            string raw = text[(colon + 1)..].Trim(' ');
            if (indent == 0)
            {
                redaction = (key is "redaction" or "pii_redaction") && raw.Length == 0;
                if (key != "guards_spec") continue;
                found = true;
                if (raw.Length == 0 || "[{*&|>@`".Contains(raw[0])) continue;
                string version;
                try { StripInlineComment(raw, i + 1); version = ParseYamlString(raw, i + 1); }
                catch (GuardsPolicyParseException) { continue; }
                policy.GuardsSpec = version;
                if (!version.Contains('\uFFFD') && version is not ("1.0" or "1.1"))
                    throw new GuardsPolicyParseException($"this file is written for {version}, and this program reads 1.0 and 1.1. Update the program", i + 1);
            }
            else if (indent == 2 && redaction && key == "max_token_chars" && limit is null &&
                     int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int n) &&
                     n is >= 64 and <= 16384)
                limit = n;
        }
        return found ? limit ?? 2048 : null;
    }

    public static GuardsPolicy ParsePolicy(string markdown)
    {
        if (markdown is null)
        {
            throw new GuardsPolicyParseException("Markdown input must not be null");
        }

        var normalized = markdown;
        if (normalized.Length > 0 && normalized[0] == '\uFEFF')
        {
            normalized = normalized[1..];
        }
        normalized = normalized.Replace("\r\n", "\n");

        var lines = normalized.Split('\n');
        if (lines.Length == 0 || lines[0] != "---")
        {
            throw new GuardsPolicyParseException("Start the file with --- on its own line", 1);
        }

        var closeIdx = -1;
        for (var i = 1; i < lines.Length; i++)
        {
            if (lines[i] == "---")
            {
                closeIdx = i;
                break;
            }
        }
        bool unclosed = closeIdx < 0;
        if (unclosed) closeIdx = lines.Length;
        var policy = DefaultPolicy();
        int tokenLimit = HeaderSettings(lines, closeIdx, policy)
            ?? throw new GuardsPolicyParseException("Add guards_spec: \"1.0\"", 1);
        string? actionName = null;
        int actionLine = 0;
        bool actionMap = false;
        var redaction = false;
        string RedactionName() => redaction ? "redaction" : "pii_redaction";
        List<string>? topPaths = null;
        List<string>? legacyPaths = null;
        string? pendingKey = null;
        int pendingLine = 0, pendingIndent = 0;
        int listIndent = 0;

        var seenTop = new HashSet<string>(StringComparer.Ordinal);
        var seenNested = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        string? currentSection = null;
        string? activeListOwner = null;
        List<string>? activeList = null;
        var inVaultAllowTools = false;
        string? currentVaultTool = null;

        for (var i = 1; i < closeIdx; i++)
        {
            var lineNo = i + 1;
            var rawLine = lines[i];
            var commentStripped = StripInlineComment(rawLine, lineNo);
            if (string.IsNullOrWhiteSpace(commentStripped))
            {
                continue;
            }

            var indent = CountLeadingSpaces(rawLine, lineNo);
            var trimmed = commentStripped.Trim(' ');

            if (trimmed.StartsWith("- ", StringComparison.Ordinal) || trimmed == "-")
            {
                var itemRaw = trimmed.Length > 1 ? trimmed[1..].Trim(' ') : string.Empty;
                pendingKey = null;
                if (indent == 6 && inVaultAllowTools && currentVaultTool is not null)
                {
                    var val = ParseListString(itemRaw, lineNo, "");
                    policy.PiiRedaction.VaultAllowTools[currentVaultTool].Add(val);
                    continue;
                }
                if (indent == listIndent && activeList is not null && activeListOwner is not null)
                {
                    var val = ParseListString(itemRaw, lineNo, activeListOwner);
                    ValidateListElement(activeListOwner, val, lineNo, RedactionName());
                    if (activeListOwner == "denylist" && val.EnumerateRunes().Count() > tokenLimit)
                        throw new GuardsPolicyParseException($"Shorten the entry in {RedactionName()}.denylist or increase max_token_chars", lineNo);
                    activeList.Add(val);
                    continue;
                }
                throw new GuardsPolicyParseException("Indent each list entry two spaces below its key", lineNo);
            }

            if (pendingKey is not null && indent <= pendingIndent)
                throw MissingValue(pendingKey, pendingLine);
            pendingKey = null;
            var colonIdx = FindKeyColon(trimmed);
            if (colonIdx <= 0)
            {
                throw new GuardsPolicyParseException("Write a key followed by a colon and a value", lineNo);
            }

            var rawKey = trimmed[..colonIdx].Trim(' ');
            var key = indent == 4 || (indent == 2 && currentSection == "actions")
                ? ParseListString(rawKey, lineNo, "") : UnquoteKeyIfNeeded(rawKey, lineNo);
            var rawVal = trimmed[(colonIdx + 1)..].Trim(' ');

            if (key.Length == 0 || ForbiddenKeys.Contains(key))
            {
                throw new GuardsPolicyParseException($"Forbidden key '{key}'", lineNo);
            }

            if (rawVal.Length == 0)
            {
                pendingKey = indent == 2 && currentSection == "pii_redaction" ? RedactionName() + "." + key : key;
                pendingLine = lineNo;
                pendingIndent = indent;
                listIndent = indent + 2;
            }
            if (indent <= 2 && actionName is not null)
            {
                FinishAction(actionName, policy.Actions[actionName], actionLine);
                actionName = null;
            }
            if (indent == 0)
            {
                string originalKey = key;
                if (key == "redaction")
                {
                    redaction = true;
                    key = "pii_redaction";
                }
                else if (key == "anti_gaslighting")
                {
                    key = "premise_guard";
                }

                currentSection = null;
                activeListOwner = null;
                activeList = null;
                inVaultAllowTools = false;
                currentVaultTool = null;

                if (!ValidTopKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown top-level key '{key}'", lineNo);
                }
                if (!seenTop.Add(key))
                {
                    throw new GuardsPolicyParseException($"Write {originalKey} only once, under one name", lineNo);
                }

                switch (key)
                {
                    case "deny_paths":
                        topPaths = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                        break;
                    case "$schema":
                        ParseListString(rawVal, lineNo, key);
                        break;
                    case "guards_spec":
                        var spec = ParseYamlString(rawVal, lineNo);
                        if (spec is not ("1.0" or "1.1"))
                        {
                            throw new GuardsPolicyParseException($"this file is written for {spec}, and this program reads 1.0 and 1.1. Update the program", lineNo);
                        }
                        policy.GuardsSpec = spec;
                        break;
                    case "issuer":
                        policy.Issuer = ParseListString(rawVal, lineNo, key);
                        break;
                    case "standard":
                        policy.Standard = ParseListString(rawVal, lineNo, key);
                        break;
                    case "license":
                        policy.License = ParseListString(rawVal, lineNo, key);
                        break;
                    case "mode":
                        var mode = ParseYamlString(rawVal, lineNo);
                        if (mode != "enforce" && mode != "dry-run")
                        {
                            throw new GuardsPolicyParseException($"Invalid mode '{mode}' (expected 'enforce' or 'dry-run')", lineNo);
                        }
                        policy.Mode = mode;
                        break;
                    case "preset":
                        policy.Preset = ParseListString(rawVal, lineNo, key);
                        if (policy.Preset is not ("coding-agent" or "support-vault" or "clinical-building-block" or "custom"))
                            throw new GuardsPolicyParseException("Choose a supported preset", lineNo);
                        break;
                    case "allow_subdir_relax":
                        policy.AllowSubdirRelax = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "actions" when policy.GuardsSpec != "1.1":
                        throw new GuardsPolicyParseException("actions needs guards_spec: \"1.1\"", lineNo);
                    case "actions":
                    case "boundaries":
                    case "pii_redaction":
                    case "premise_guard":
                        if (rawVal.Length > 0 && rawVal != "{}")
                        {
                            throw new GuardsPolicyParseException($"Section '{originalKey}' must be a mapping", lineNo);
                        }
                        currentSection = rawVal.Length == 0 ? key : null;
                        seenNested[key] = new HashSet<string>(StringComparer.Ordinal);
                        break;
                }
                continue;
            }

            if (currentSection is null)
            {
                throw new GuardsPolicyParseException($"Unexpected indented key '{key}' outside section", lineNo);
            }

            if (currentSection == "actions")
            {
                activeList = null;
                activeListOwner = null;
                var fields = seenNested[currentSection];
                if (indent == 2)
                {
                    if (!Regex.IsMatch(key, @"\A[a-z][a-z0-9_]{0,63}\z", NonBt))
                        throw new GuardsPolicyParseException("Start the action name with a lowercase letter and use up to 64 lowercase letters, digits or underscores", lineNo);
                    var rule = new GuardsActionRule();
                    if (!policy.Actions.TryAdd(key, rule))
                        throw new GuardsPolicyParseException("Write each action only once", lineNo);
                    actionName = key;
                    actionLine = lineNo;
                    fields.Clear();
                    actionMap = rawVal.Length == 0;
                    if (!actionMap) rule.Decision = ParseDecision(rawVal, lineNo);
                }
                else if (indent == 4 && actionName is not null && actionMap)
                {
                    if (!fields.Add(key))
                        throw new GuardsPolicyParseException($"Write {key} only once per action", lineNo);
                    var rule = policy.Actions[actionName];
                    switch (key)
                    {
                        case "decision":
                            rule.Decision = ParseDecision(rawVal, lineNo);
                            break;
                        case "commands":
                            rule.Commands = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                            break;
                        case "tools":
                            rule.Tools = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                            break;
                        default:
                            throw new GuardsPolicyParseException("Use only decision, commands or tools under an action", lineNo);
                    }
                }
                else throw new GuardsPolicyParseException("Indent each action and its settings by two spaces", lineNo);
                continue;
            }

            if (indent == 4 && currentSection == "pii_redaction" && inVaultAllowTools)
            {
                currentVaultTool = rawVal.Length == 0 ? key : null;
                if (policy.PiiRedaction.VaultAllowTools.ContainsKey(key))
                {
                    throw new GuardsPolicyParseException($"Duplicate {RedactionName()}.vault_allow_tools entry '{key}'", lineNo);
                }
                if (rawVal.Length == 0)
                {
                    policy.PiiRedaction.VaultAllowTools[key] = new List<string>();
                }
                else
                {
                    policy.PiiRedaction.VaultAllowTools[key] = ParseInlineList(rawVal, lineNo);
                }
                continue;
            }

            if (indent != 2)
            {
                throw new GuardsPolicyParseException($"Unexpected indentation ({indent} spaces) for '{key}'", lineNo);
            }

            activeListOwner = null;
            activeList = null;
            inVaultAllowTools = false;
            currentVaultTool = null;

            if (!seenNested[currentSection].Add(key))
            {
                var section = currentSection == "pii_redaction" ? RedactionName() : currentSection;
                throw new GuardsPolicyParseException($"Duplicate key '{key}' in '{section}'", lineNo);
            }

            if (currentSection == "boundaries")
            {
                if (!ValidBoundaryKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown boundaries key '{key}'", lineNo);
                }
                var action = ParseYamlString(rawVal, lineNo);
                ApplyBoundaryAction(policy.Boundaries, key, action, lineNo);
            }
            else if (currentSection == "pii_redaction")
            {
                if (key == "deny_paths" && redaction)
                    throw new GuardsPolicyParseException("Move redaction.deny_paths to the top of the file", lineNo);
                if (!ValidPiiKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown key '{RedactionName()}.{key}'", lineNo);
                }
                string label = RedactionName() + "." + key;
                switch (key)
                {
                    case "enabled":
                        policy.PiiRedaction.Enabled = ParseYamlBool(rawVal, label, lineNo);
                        break;
                    case "code_diff_immunity":
                        policy.PiiRedaction.CodeDiffImmunity = ParseYamlBool(rawVal, label, lineNo);
                        break;
                    case "style":
                        var style = ParseYamlString(rawVal, lineNo);
                        if (!ValidStyles.Contains(style))
                        {
                            throw new GuardsPolicyParseException($"Invalid {RedactionName()}.style '{style}'", lineNo);
                        }
                        policy.PiiRedaction.Style = style;
                        break;
                    case "holdback_chars":
                        var hb = ParseYamlInt(rawVal, label, lineNo);
                        if (hb < 64 || hb > 1024)
                        {
                            throw new GuardsPolicyParseException($"{label} {hb} out of range [64, 1024]", lineNo);
                        }
                        policy.PiiRedaction.HoldbackChars = hb;
                        break;
                    case "max_token_chars":
                        var mt = ParseYamlInt(rawVal, label, lineNo);
                        if (mt < 64 || mt > 16384)
                        {
                            throw new GuardsPolicyParseException($"{label} {mt} out of range [64, 16384]", lineNo);
                        }
                        policy.PiiRedaction.MaxTokenChars = mt;
                        break;
                    case "max_block_chars":
                        var mb = ParseYamlInt(rawVal, label, lineNo);
                        if (mb < 256 || mb > 65536)
                        {
                            throw new GuardsPolicyParseException($"{label} {mb} out of range [256, 65536]", lineNo);
                        }
                        policy.PiiRedaction.MaxBlockChars = mb;
                        break;
                    case "vault_enabled":
                        policy.PiiRedaction.VaultEnabled = ParseYamlBool(rawVal, label, lineNo);
                        break;
                    case "vault_allow_tools":
                        policy.PiiRedaction.VaultAllowTools = new Dictionary<string, List<string>>(StringComparer.Ordinal);
                        if (rawVal.Length == 0)
                        {
                            inVaultAllowTools = true;
                        }
                        else if (rawVal == "{}")
                        {
                            inVaultAllowTools = false;
                        }
                        else
                        {
                            throw new GuardsPolicyParseException($"{label} must be a mapping of tool names to field lists", lineNo);
                        }
                        break;
                    case "presets":
                        policy.PiiRedaction.Presets = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner, RedactionName());
                        break;
                    case "categories":
                        policy.PiiRedaction.Categories = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner, RedactionName());
                        break;
                    case "deny_paths":
                        legacyPaths = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner, RedactionName());
                        break;
                    case "allowlist":
                        policy.PiiRedaction.Allowlist = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner, RedactionName());
                        break;
                    case "denylist":
                        policy.PiiRedaction.Denylist = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner, RedactionName());
                        if (policy.PiiRedaction.Denylist.Any(s => s.EnumerateRunes().Count() > tokenLimit))
                            throw new GuardsPolicyParseException($"Shorten the entry in {RedactionName()}.denylist or increase max_token_chars", lineNo);
                        break;
                }
            }
            else if (currentSection == "premise_guard")
            {
                if (!ValidPremiseKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown premise_guard key '{key}'", lineNo);
                }
                switch (key)
                {
                    case "enabled":
                        policy.PremiseGuard.Enabled = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "cue_gate":
                        policy.PremiseGuard.CueGate = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "min_confidence":
                        if (!PlainNumber.IsMatch(rawVal) || !double.TryParse(rawVal, NumberStyles.Float, CultureInfo.InvariantCulture, out var mc) || !double.IsFinite(mc) || mc < 0.0 || mc > 1.0)
                        {
                            throw new GuardsPolicyParseException($"Invalid premise_guard.min_confidence '{rawVal}'", lineNo);
                        }
                        policy.PremiseGuard.MinConfidence = mc;
                        break;
                    case "revisions":
                        var rev = ParseYamlString(rawVal, lineNo);
                        if (rev != "allow" && rev != "deny")
                        {
                            throw new GuardsPolicyParseException($"Invalid premise_guard.revisions '{rev}'", lineNo);
                        }
                        policy.PremiseGuard.Revisions = rev;
                        break;
                    case "fail_open":
                        policy.PremiseGuard.FailOpen = ParseYamlBool(rawVal, key, lineNo);
                        break;
                }
            }
        }

        if (pendingKey is not null) throw MissingValue(pendingKey, pendingLine);
        if (actionName is not null) FinishAction(actionName, policy.Actions[actionName], actionLine);
        if (unclosed)
            throw new GuardsPolicyParseException("End the settings with --- on its own line", lines.Length);

        var pii = policy.PiiRedaction;
        Deduplicate(pii.Presets);
        if (pii.Categories is not null) Deduplicate(pii.Categories);
        Deduplicate(pii.Allowlist);
        Deduplicate(pii.Denylist);
        foreach (var fields in pii.VaultAllowTools.Values) Deduplicate(fields);
        policy.HasPaths = topPaths is not null || legacyPaths is not null;
        if (policy.HasPaths)
        {
            policy.PiiRedaction.DenyPaths = UniquePaths(topPaths ?? new List<string>(), legacyPaths ?? new List<string>());
        }
        return policy;
    }

    private static string ParseDecision(string raw, int line)
    {
        var decision = ParseYamlString(raw, line);
        if (decision is not ("ask" or "deny"))
            throw new GuardsPolicyParseException("Choose ask or deny for this action", line);
        return decision;
    }

    private static void FinishAction(string name, GuardsActionRule rule, int line)
    {
        if (rule.Decision.Length == 0)
            throw new GuardsPolicyParseException($"Give {name} a decision of ask or deny", line);
        if (rule.Commands.Count == 0 && rule.Tools.Count == 0 &&
            name is not ("publish_package" or "push_code" or "deploy" or "delete_data" or "delete_files" or
                         "spend_money" or "post_public" or "send_email" or "send_message"))
            throw new GuardsPolicyParseException($"Give {name} at least one command or tool pattern", line);
        Deduplicate(rule.Commands);
        Deduplicate(rule.Tools);
    }

    private static GuardsPolicyParseException MissingValue(string key, int line) =>
        new($"Give {key} a value. For an empty list write []", line);

    /// <summary>Carry legacy mode, closed paths and prose into a GUARDS.md file.</summary>
    public static string ConvertGuardrails(string markdown)
    {
        var lines = markdown.TrimStart('\uFEFF').Replace("\r\n", "\n").Split('\n');
        var end = lines[0] == "---" ? Array.IndexOf(lines, "---", 1) : -1;
        var mode = "enforce";
        var paths = DefaultPolicy().PiiRedaction.DenyPaths;
        var inPaths = false;
        for (var i = 1; i < end; i++)
        {
            var text = StripInlineComment(lines[i]).Trim();
            if (text.Length == 0) continue;
            if (inPaths && text.StartsWith("- ", StringComparison.Ordinal))
            {
                paths.Add(ParseYamlString(text[2..].Trim(), i + 1));
                continue;
            }
            inPaths = false;
            if (text.StartsWith("mode:", StringComparison.Ordinal))
            {
                var value = ParseYamlString(text[5..].Trim(), i + 1);
                if (value is "enforce" or "dry-run") mode = value;
            }
            else if (text.StartsWith("deny_paths:", StringComparison.Ordinal))
            {
                var rest = text["deny_paths:".Length..].Trim();
                inPaths = rest.Length == 0;
                if (!inPaths) paths.AddRange(ParseInlineList(rest, i + 1));
            }
        }

        var output = new StringBuilder("---\nguards_spec: \"1.0\"\nmode: ");
        output.Append(mode).Append("\ndeny_paths:\n");
        foreach (var pattern in paths.Select(NormalizeDenyPattern).Distinct(StringComparer.Ordinal))
        {
            var name = pattern.StartsWith("**/", StringComparison.Ordinal) && !pattern[3..].Contains('/')
                ? pattern[3..] : pattern;
            output.Append("  - \"").Append(name.Replace("\"", "\\\"")).Append("\"\n");
        }
        var body = string.Join("\n", lines.Skip(end + 1)).Trim();
        var converted = output.Append("---\n\n").Append(body).Append('\n').ToString();
        ParsePolicy(converted);
        return converted;
    }

    public static GuardsPolicy MergePolicies(GuardsPolicy parent, GuardsPolicy child) =>
        MergePolicies(parent, child, "");

    public static GuardsPolicy MergePolicies(GuardsPolicy parent, GuardsPolicy child, string childFolder)
    {
        return AddPaths(parent, child.HasPaths ? child.PiiRedaction.DenyPaths : Array.Empty<string>(), childFolder);
    }

    /// <summary>Read only the explicit path lists in a subfolder's original GUARDS.md text.</summary>
    public static GuardsPolicy MergeSubfolder(GuardsPolicy parent, string markdown, string childFolder)
    {
        if (markdown.StartsWith('\uFEFF')) markdown = markdown[1..];
        var lines = markdown.Replace("\r\n", "\n").Split('\n');
        if (lines[0] != "---") return AddPaths(parent, Array.Empty<string>(), childFolder);

        List<string>? top = null, legacy = null, active = null;
        var inPii = false;
        var listIndent = -1;
        var pending = 0;
        for (var i = 1; i < lines.Length; i++)
        {
            var raw = lines[i];
            var line = i + 1;
            if (raw.Contains('\r'))
                throw new GuardsPolicyParseException("Use LF or CR LF line endings", line);
            var text = raw.Trim(' ');
            if (text.Length == 0 || text.StartsWith('#')) continue;
            var indent = raw.Length - raw.TrimStart(' ').Length;
            var item = text == "-" || text.StartsWith("- ", StringComparison.Ordinal);
            if (listIndent >= 0 && (indent > listIndent || item))
            {
                if (active is null || !item || indent != listIndent + 2)
                    throw new GuardsPolicyParseException("Indent entries two spaces below deny_paths", line);
                active.Add(ParseListString(StripInlineComment(text, line)[1..].Trim(' '), line, "deny_paths"));
                pending = 0;
                continue;
            }
            if (pending != 0) throw MissingValue("deny_paths", pending);
            listIndent = -1;
            if (raw == "---")
                return AddPaths(parent, (top ?? new List<string>()).Concat(legacy ?? new List<string>()), childFolder);

            // Skip values in every unrelated section, including newer versions of the format.
            if (indent != 0 && !(inPii && indent == 2)) continue;
            var colon = text.IndexOf(':');
            var key = colon < 0 ? "" : CandidateKey(text[..colon]);
            if (key.Length >= 2 && (key[0] is '"' or '\'') && key[^1] == key[0])
                key = key[1..^1];
            if (indent == 0)
                inPii = key == "pii_redaction" && StripInlineComment(text[(colon + 1)..]).Trim(' ').Length == 0;
            if (key != "deny_paths" || FindKeyColon(StripInlineComment(text)) > colon) continue;
            StripInlineComment(raw, line);
            if (FindKeyColon(text) != colon)
                throw new GuardsPolicyParseException("Write a space after the colon", line);
            if ((indent == 0 ? top : legacy) is not null)
                throw new GuardsPolicyParseException("Write deny_paths only once at this level", line);

            var value = StripInlineComment(text[(colon + 1)..]).Trim(' ');
            var paths = ParseOrBeginList(value, key, line, out active, out _);
            listIndent = indent;
            if (active is not null) pending = line;
            if (indent == 0) top = paths;
            else legacy = paths;
        }
        throw new GuardsPolicyParseException("End the settings with --- on its own line", lines.Length);
    }

    private static GuardsPolicy AddPaths(GuardsPolicy parent, IEnumerable<string> paths, string childFolder)
    {
        var merged = parent.Clone();
        if (childFolder.Replace('\\', '/').Split('/').Contains(".."))
            throw new GuardsPolicyParseException("Remove .. from the folder");
        var folder = NormalizePosixPath(childFolder);
        if (folder.StartsWith('!') || folder.IndexOfAny(new[] { '*', '?', '{', '}' }) >= 0)
            throw new GuardsPolicyParseException("Folder starts with ! or contains a wildcard or brace");
        var additions = paths.Select(pattern =>
            folder.Length == 0 ? pattern : folder + "/" + pattern.TrimStart('/'));
        merged.PiiRedaction.DenyPaths = UniquePaths(parent.PiiRedaction.DenyPaths, additions);
        return merged;
    }

    private static readonly string[] ExampleEndings =
        { ".example", ".sample", ".template", ".defaults", ".dist", ".schema", ".d.ts", ".pub" };

    public static bool MatchDenyPathBytes(byte[] path, IEnumerable<string> patterns)
    {
        string text;
        try { text = StrictUtf8.GetString(path); }
        catch (DecoderFallbackException)
        {
            // Map each byte to one character without changing ASCII separators or wildcards.
            return MatchDenyPath(Encoding.Latin1.GetString(path),
                patterns.Select(p => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(p))));
        }
        return MatchDenyPath(text, patterns);
    }

    public static bool MatchDenyPath(string filePath, IEnumerable<string> patterns)
    {
        if (patterns is null) return false;
        var norm = FoldAscii(NormalizePosixPath(filePath ?? ""));
        var suffix = Array.Find(ExampleEndings, s => norm.EndsWith(s, StringComparison.Ordinal)) ?? "";
        var names = norm.Split('/').Select(name => name.EnumerateRunes().ToArray()).ToArray();
        bool matched = false;
        foreach (var rawPat in patterns)
        {
            ValidatePattern(rawPat, 0);
            if (matched || norm.Length == 0) continue;
            matched = MatchesPath(FoldAscii(NormalizeDenyPattern(rawPat)), names, suffix);
        }
        return matched;
    }

    public static string RedactOnePass(string text, GuardsPolicy? policy = null)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? string.Empty;
        }
        var activePolicy = policy ?? DefaultPolicy();
        if (!activePolicy.PiiRedaction.Enabled)
        {
            return text;
        }
        var (matches, _) = ScanSpans(text, activePolicy);
        if (matches.Count == 0)
        {
            return text;
        }

        var counts = activePolicy.PiiRedaction.Style == "indexed-placeholder"
            ? new Dictionary<string, int>(StringComparer.Ordinal)
            : null;

        var sb = new StringBuilder(text.Length);
        var cur = 0;
        foreach (var m in matches)
        {
            if (m.Start < cur)
            {
                continue;
            }
            sb.Append(text, cur, m.Start - cur);
            sb.Append(FormatTag(m, text.Substring(m.Start, m.End - m.Start), activePolicy.PiiRedaction.Style, counts));
            cur = m.End;
        }
        sb.Append(text, cur, text.Length - cur);
        return sb.ToString();
    }

    public static IEnumerable<string> GuardStream(IEnumerable<string> chunks, GuardsPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(chunks);
        var activePolicy = policy ?? DefaultPolicy();
        if (!activePolicy.PiiRedaction.Enabled)
        {
            foreach (var chunk in chunks)
            {
                if (!string.IsNullOrEmpty(chunk))
                {
                    yield return chunk;
                }
            }
            yield break;
        }

        var state = new StreamRedactorState(activePolicy);
        foreach (var chunk in chunks)
        {
            var piece = state.Push(chunk);
            if (piece.Length > 0)
            {
                yield return piece;
            }
        }
        var tail = state.Flush();
        if (tail.Length > 0)
        {
            yield return tail;
        }
    }

    public static async IAsyncEnumerable<string> GuardStreamAsync(
        IAsyncEnumerable<string> chunks,
        GuardsPolicy? policy = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(chunks);
        var activePolicy = policy ?? DefaultPolicy();
        if (!activePolicy.PiiRedaction.Enabled)
        {
            await foreach (var chunk in chunks.WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                if (!string.IsNullOrEmpty(chunk))
                {
                    yield return chunk;
                }
            }
            yield break;
        }

        var state = new StreamRedactorState(activePolicy);
        await foreach (var chunk in chunks.WithCancellation(cancellationToken).ConfigureAwait(false))
        {
            var piece = state.Push(chunk);
            if (piece.Length > 0)
            {
                yield return piece;
            }
        }
        var tail = state.Flush();
        if (tail.Length > 0)
        {
            yield return tail;
        }
    }

    private sealed class StreamRedactorState
    {
        private readonly GuardsPolicy _policy;
        private readonly bool _pemActive;
        private readonly int _holdback;
        private readonly int _leftLimit = 96;
        private readonly int _maxToken;
        private readonly int _maxBlock;
        private readonly Dictionary<string, int>? _counts;
        private string _leftContext = string.Empty;
        private readonly StringBuilder _buf = new();
        private bool _drainingPem;
        private string _pemDrainTail = string.Empty;
        private readonly bool _jwtActive;
        private int _tokenRoom;
        private TokenDrain _roomKind;
        private TokenDrain _drain;

        public StreamRedactorState(GuardsPolicy policy)
        {
            _policy = policy;
            var categories = BuildActiveCategorySet(policy.PiiRedaction);
            _pemActive = categories.Contains("PEM_PRIVATE_KEY");
            _jwtActive = categories.Contains("JWT_BEARER");
            var rawMaxTok = policy.PiiRedaction.MaxTokenChars > 0 ? policy.PiiRedaction.MaxTokenChars : 2048;
            var configuredMaxTok = Math.Clamp(rawMaxTok, 64, 65536);
            var hb = policy.PiiRedaction.HoldbackChars > 0 ? policy.PiiRedaction.HoldbackChars : 256;
            foreach (var term in policy.PiiRedaction.Denylist)
            {
                if (term is null)
                {
                    continue;
                }
                hb = Math.Max(hb, Math.Min(65536, term.EnumerateRunes().Count()));
            }
            // An allowed value can still grow into a denied identifier.
            foreach (var term in policy.PiiRedaction.Allowlist)
            {
                hb = Math.Max(hb, Math.Min(configuredMaxTok, term.EnumerateRunes().Count()));
            }
            _holdback = Math.Max(64, hb);
            _maxToken = Math.Max(_holdback, configuredMaxTok);
            _maxBlock = Math.Max(_maxToken, policy.PiiRedaction.MaxBlockChars > 0 ? policy.PiiRedaction.MaxBlockChars : 4096);
            if (policy.PiiRedaction.Style == "indexed-placeholder")
            {
                _counts = new Dictionary<string, int>(StringComparer.Ordinal);
            }
        }

        // Detector offsets are UTF-16 indices. Convert only the bounded tail to code points.
        private static int TailStart(string text, int count)
        {
            int end = text.Length;
            if (end > 0 && char.IsHighSurrogate(text[end - 1])) end--;
            if (end <= count) return 0;
            int cut = end - count;
            if (text.AsSpan(cut, count).IndexOfAnyInRange('\uD800', '\uDFFF') < 0) return cut;
            while (end > 0 && count-- > 0)
            {
                end--;
                if (end > 0 && char.IsSurrogatePair(text, end - 1)) end--;
            }
            return end;
        }

        public string Push(string? chunk)
        {
            if (string.IsNullOrEmpty(chunk))
            {
                return string.Empty;
            }

            var incoming = chunk;
            if (_drain != TokenDrain.None)
            {
                var idx = 0;
                while (idx < incoming.Length && IsTokenChar(_drain, incoming[idx]))
                {
                    idx++;
                }
                if (idx == incoming.Length)
                {
                    return string.Empty;
                }
                _drain = TokenDrain.None;
                incoming = incoming[idx..];
            }
            if (_drainingPem)
            {
                var combined = _pemDrainTail + incoming;
                var endMatch = FindValidPemEnd(combined, 0);
                if (!endMatch.Success)
                {
                    _pemDrainTail = combined.Length > 64 ? combined[^64..] : combined;
                    return string.Empty;
                }
                _drainingPem = false;
                _pemDrainTail = string.Empty;
                var footer = endMatch.Value;
                var nextLeft = _leftContext + footer;
                _leftContext = nextLeft.Length > _leftLimit ? nextLeft[^_leftLimit..] : nextLeft;
                incoming = combined[(endMatch.Index + endMatch.Length)..];
                if (incoming.Length == 0)
                {
                    return string.Empty;
                }
            }

            _buf.Append(incoming);
            if (incoming.Length < _tokenRoom && incoming.All(c => IsTokenChar(_roomKind, c)))
            {
                _tokenRoom -= incoming.Length;
                return string.Empty;
            }
            _tokenRoom = 0;
            _roomKind = TokenDrain.Word;
            if (_buf.Length <= _holdback)
            {
                return string.Empty;
            }

            var bufStr = _buf.ToString();
            var safeCut = TailStart(bufStr, _holdback);
            if (safeCut == 0) return string.Empty;
            var window = _leftContext + bufStr;
            var baseOffset = _leftContext.Length;

            // Skip token detectors while the unfinished block fits in the buffer.
            var openPemStart = -1;
            var openPemBody = -1;
            if (_pemActive)
            {
                var pemSearchPos = 0;
                while (pemSearchPos < window.Length)
                {
                    var pm = FindValidPemBegin(window, pemSearchPos);
                    if (!pm.Success)
                    {
                        break;
                    }
                    var bStart = pm.Index;
                    var bEnd = pm.Index + pm.Length;
                    if (bStart >= baseOffset && !FindValidPemEnd(window, bEnd).Success)
                    {
                        if (TailStart(window, _maxBlock) <= bStart) return string.Empty;
                        openPemStart = bStart;
                        openPemBody = bEnd;
                        safeCut = Math.Min(safeCut, bStart - baseOffset);
                        break;
                    }
                    pemSearchPos = bEnd;
                }
            }

            var (allMatches, immuneSpans) = ScanSpans(window, _policy);

            var bufMatches = new List<DetectedSpan>();
            foreach (var m in allMatches)
            {
                if (m.Start >= baseOffset)
                {
                    bufMatches.Add(m);
                }
            }

            if (openPemStart >= baseOffset)
            {
                var prefixLen = openPemStart - baseOffset;
                var prefix = RenderPrefix(bufStr, prefixLen, bufMatches, baseOffset);
                var combinedLeft = _leftContext + bufStr[..prefixLen];
                _leftContext = combinedLeft.Length > _leftLimit ? combinedLeft[^_leftLimit..] : combinedLeft;
                var afterBegin = window[openPemBody..];
                _pemDrainTail = afterBegin.Length > 64 ? afterBegin[^64..] : afterBegin;
                _drainingPem = true;
                _buf.Clear();
                var hit = new DetectedSpan("PEM_PRIVATE_KEY", true, openPemStart, window.Length);
                return prefix + FormatTag(hit, "PEM_PRIVATE_KEY", _policy.PiiRedaction.Style, _counts);
            }

            var tokenStart = window.Length;
            if (_jwtActive)
            {
                var pending = PendingJwtRegex.Match(window);
                while (pending.Success && (pending.Groups[1].Index < baseOffset ||
                    pending.Groups[2].Length > 8192 || pending.Groups[3].Length > 16384))
                {
                    // The next part may start another token.
                    var first = pending.Groups[2];
                    pending = PendingJwtRegex.Match(window, first.Index + first.Length);
                }
                if (pending.Success)
                {
                    tokenStart = pending.Groups[1].Index;
                    if (safeCut >= tokenStart - baseOffset && !pending.Groups[4].Success)
                    {
                        var header = pending.Groups[2];
                        var payload = pending.Groups[3];
                        if (payload.Success) _tokenRoom = 16384 - payload.Length;
                        else if (header.Index + header.Length == window.Length) _tokenRoom = 8192 - header.Length;
                    }
                    safeCut = Math.Min(safeCut, tokenStart - baseOffset);
                }
            }

            foreach (var m in bufMatches)
            {
                if (m.End == window.Length && m.Start < tokenStart)
                {
                    if (m.Drain != TokenDrain.None && m.End - m.Start < _maxToken && safeCut >= m.Start - baseOffset)
                    {
                        _tokenRoom = _maxToken - (m.End - m.Start);
                        _roomKind = m.Drain;
                    }
                    if (m.Drain != TokenDrain.None &&
                        m.End - m.Start >= _maxToken && TailStart(window, _maxToken - 1) > m.Start)
                    {
                        var prefixLen = m.Start - baseOffset;
                        var outSb = new StringBuilder();
                        if (prefixLen > 0)
                        {
                            outSb.Append(RenderPrefix(bufStr, prefixLen, bufMatches, baseOffset));
                            var combinedLeft = _leftContext + bufStr[..prefixLen];
                            _leftContext = combinedLeft.Length > _leftLimit ? combinedLeft[^_leftLimit..] : combinedLeft;
                        }
                        var sampleMatched = bufStr.Substring(prefixLen, Math.Min(32, bufStr.Length - prefixLen));
                        var nextLeft = _leftContext + sampleMatched;
                        _leftContext = nextLeft.Length > _leftLimit ? nextLeft[^_leftLimit..] : nextLeft;
                        outSb.Append(FormatTag(m, window.Substring(m.Start, m.End - m.Start), _policy.PiiRedaction.Style, _counts));
                        _drain = m.Drain;
                        _buf.Clear();
                        return outSb.ToString();
                    }
                    safeCut = Math.Min(safeCut, m.Start - baseOffset);
                }
            }

            // Hold pending unclosed quoted password assignments or URIs at end of window.
            var pq = PendingQuotedPasswordRegex.Match(window);
            if (pq.Success && pq.Index >= baseOffset && pq.Length <= 320)
            {
                safeCut = Math.Min(safeCut, pq.Index - baseOffset);
            }
            var pqCli = PendingCliQuotedPasswordRegex.Match(window);
            if (pqCli.Success && pqCli.Index >= baseOffset && IsCliFlagLeft(window, pqCli.Index)
                && IsPasswordFlag(pqCli.Groups[1].Value) && pqCli.Length - pqCli.Groups[1].Length <= 257)
            {
                safeCut = Math.Min(safeCut, pqCli.Index - baseOffset);
            }
            var pqMysql = PendingMysqlQuotedPasswordRegex.Match(window);
            if (pqMysql.Success && pqMysql.Index + 1 >= baseOffset && pqMysql.Length <= 160 && HasMysqlCueLeft(window, pqMysql.Index + 1))
            {
                safeCut = Math.Min(safeCut, pqMysql.Index + 1 - baseOffset);
            }
            var pUri = PendingUriRegex.Match(window);
            if (pUri.Success && pUri.Index >= baseOffset && pUri.Length <= 320)
            {
                safeCut = Math.Min(safeCut, pUri.Index - baseOffset);
            }
            // Retreat to whitespace within 64 chars (or up to _maxToken for unfinished @ / :// tokens at buffer tail).
            if (safeCut > 0 && safeCut < bufStr.Length && !IsStreamSpace(bufStr[safeCut - 1]) && !IsStreamSpace(bufStr[safeCut]))
            {
                var tokStart = safeCut;
                int tokenChars = 0;
                while (tokStart > 0 && !IsStreamSpace(bufStr[tokStart - 1]) && tokenChars < _maxToken)
                {
                    tokStart--;
                    if (tokStart > 0 && char.IsSurrogatePair(bufStr, tokStart - 1)) tokStart--;
                    tokenChars++;
                }
                if (tokenChars <= 64 && (tokStart == 0 || IsStreamSpace(bufStr[tokStart - 1])))
                {
                    safeCut = tokStart;
                }
                else
                {
                    var tokEnd = safeCut;
                    while (tokEnd < bufStr.Length && !IsStreamSpace(bufStr[tokEnd]) && tokenChars < _maxToken)
                    {
                        tokEnd += char.IsSurrogatePair(bufStr, tokEnd) ? 2 : 1;
                        tokenChars++;
                    }
                    if (tokEnd == bufStr.Length && tokenChars < _maxToken && (tokStart == 0 || IsStreamSpace(bufStr[tokStart - 1])))
                    {
                        var tokenSlice = bufStr.AsSpan(tokStart, tokEnd - tokStart);
                        if (tokenSlice.IndexOf('@') >= 0 || tokenSlice.IndexOf("://".AsSpan()) >= 0)
                        {
                            safeCut = tokStart;
                        }
                    }
                }
            }

            if (safeCut > 0)
            {
                var cutW = baseOffset + safeCut;
                foreach (var sp in immuneSpans)
                {
                    if (sp.Start < cutW && cutW < sp.End && sp.Start >= baseOffset && sp.End - sp.Start <= 128)
                    {
                        safeCut = sp.Start - baseOffset;
                        break;
                    }
                }
                // Moving back to an immune span can put the cut inside a secret.
                cutW = baseOffset + safeCut;
                foreach (var m in bufMatches)
                {
                    if (m.Start < cutW && cutW < m.End)
                    {
                        safeCut = m.Start - baseOffset;
                        break;
                    }
                }
            }

            if (safeCut <= 0)
            {
                return string.Empty;
            }

            var rendered = RenderPrefix(bufStr, safeCut, bufMatches, baseOffset);
            AdvanceBuffer(bufStr, safeCut);
            return rendered;
        }

        public string Flush()
        {
            _tokenRoom = 0;
            if (_drainingPem || _drain != TokenDrain.None)
            {
                _drainingPem = false;
                _drain = TokenDrain.None;
                _pemDrainTail = string.Empty;
                _buf.Clear();
                return string.Empty;
            }
            if (_buf.Length == 0)
            {
                return string.Empty;
            }
            var bufStr = _buf.ToString();
            var window = _leftContext + bufStr;
            var baseOffset = _leftContext.Length;
            var (allMatches, _) = ScanSpans(window, _policy);

            var bufMatches = new List<DetectedSpan>();
            foreach (var m in allMatches)
            {
                if (m.Start >= baseOffset)
                {
                    bufMatches.Add(m);
                }
            }

            var rendered = RenderPrefix(bufStr, bufStr.Length, bufMatches, baseOffset);
            AdvanceBuffer(bufStr, bufStr.Length);
            return rendered;
        }

        private string RenderPrefix(string bufStr, int prefixLen, List<DetectedSpan> bufMatches, int baseOffset)
        {
            if (prefixLen <= 0)
            {
                return string.Empty;
            }
            var cutW = baseOffset + prefixLen;
            var sb = new StringBuilder(prefixLen);
            var cur = 0;
            foreach (var m in bufMatches)
            {
                if (m.End > cutW)
                {
                    continue;
                }
                var rs = m.Start - baseOffset;
                var re = m.End - baseOffset;
                if (rs < cur || re > prefixLen)
                {
                    continue;
                }
                sb.Append(bufStr, cur, rs - cur);
                sb.Append(FormatTag(m, bufStr.Substring(rs, re - rs), _policy.PiiRedaction.Style, _counts));
                cur = re;
            }
            sb.Append(bufStr, cur, prefixLen - cur);
            return sb.ToString();
        }

        private void AdvanceBuffer(string bufStr, int consumed)
        {
            var combinedLeft = _leftContext + bufStr[..consumed];
            _leftContext = combinedLeft.Length > _leftLimit
                ? combinedLeft[(combinedLeft.Length - _leftLimit)..]
                : combinedLeft;
            _buf.Clear();
            if (consumed < bufStr.Length)
            {
                _buf.Append(bufStr, consumed, bufStr.Length - consumed);
            }
        }
    }

    private readonly record struct ImmuneSpan(int Start, int End);

    private enum TokenDrain { None, Word, Bearer, Assignment }

    private static bool IsTokenChar(TokenDrain drain, char ch) =>
        IsAsciiWord(ch) || ch == '-' ||
        (drain == TokenDrain.Bearer && ".~+/=".Contains(ch)) ||
        (drain == TokenDrain.Assignment && !IsStreamSpace(ch) && !char.IsSeparator(ch) &&
            !"\uFEFF'\"`,;".Contains(ch));

    private readonly record struct DetectedSpan(string Category, bool IsSecret, int Start, int End,
        bool IsPrefix = false, TokenDrain Drain = TokenDrain.None);

    private sealed record DetectorRule(
        string Category,
        bool IsSecret,
        bool PostStage,
        Regex Pattern,
        int BoundaryGroup,
        int ValueGroup,
        Func<string, int, bool>? LeftCheck,
        Func<string, int, bool>? RightCheck,
        Func<string, string, Match, bool>? Validate);

    private static DetectorRule[] BuildDetectorRules()
    {
        return new DetectorRule[]
        {
            new(
                "ANTHROPIC_KEY",
                true,
                false,
                new Regex(@"sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 28 && val.Length <= 190),
            new(
                "OPENAI_KEY",
                true,
                false,
                new Regex(@"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]+|sk-[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => IsValidOpenAiKey(val)),
            new(
                "GITHUB_PAT",
                true,
                false,
                new Regex(@"gh[pousr]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 28 && val.Length <= 140),
            new(
                "AWS_KEY",
                true,
                false,
                new Regex(@"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => !string.Equals(val, DocAwsSample, StringComparison.Ordinal)),
            new(
                "GCP_API_KEY",
                true,
                false,
                new Regex(@"AIza[0-9A-Za-z_-]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length == 39),
            new(
                "SLACK_TOKEN",
                true,
                false,
                new Regex(@"xox[baprs]-[0-9A-Za-z-]+|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 20 && val.Length <= 160),
            new(
                "STRIPE_KEY",
                true,
                false,
                new Regex(@"(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 22 && val.Length <= 140 && !string.Equals(val, DocStripeSample, StringComparison.Ordinal)),
            new(
                "JWT_BEARER",
                true,
                false,
                new Regex(@"(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)", NonBt),
                1,
                1,
                IsNotJwtCharLeft,
                IsNotJwtCharRight,
                static (val, _, _) => IsValidJwtBearer(val)),
            new(
                "DATABASE_URI",
                true,
                false,
                new Regex(@"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^: \t\r\n'""/@]+:[^ \t\r\n'""/@]+@[^ \t\r\n'""`<>]+", NonBtCI),
                0,
                0,
                IsWordBoundaryLeft,
                null,
                static (val, _, _) => IsValidDatabaseUri(val)),
            new(
                "NPM_TOKEN",
                true,
                false,
                new Regex(@"npm_[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 34 && val.Length <= 64),
            new(
                "SENDGRID_KEY",
                true,
                false,
                new Regex(@"SG\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => IsValidSendGridKey(val)),
            new(
                "HUGGINGFACE_TOKEN",
                true,
                false,
                new Regex(@"hf_[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 27 && val.Length <= 67),
            new(
                "DOCKER_PAT",
                true,
                false,
                new Regex(@"dckr_pat_[A-Za-z0-9_-]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 33 && val.Length <= 73),
            new(
                "DIGITALOCEAN_TOKEN",
                true,
                false,
                new Regex(@"dop_v1_[a-f0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length == 71),
            new(
                "TWILIO_KEY",
                true,
                false,
                new Regex(@"SK[0-9a-f]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length == 34),
            new(
                "API_KEY",
                true,
                false,
                new Regex(@"glpat-[A-Za-z0-9_-]+|GOCSPX-[A-Za-z0-9_-]+|xai-[A-Za-z0-9_-]+|gsk_[A-Za-z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length >= 24 && val.Length <= 170),
            new(
                "API_KEY",
                true,
                false,
                new Regex(@"(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})", NonBt),
                0,
                1,
                IsWordBoundaryLeft,
                static (s, end) => end == s.Length || s[end] == '.' || !IsTokenChar(TokenDrain.Bearer, s[end]),
                static (val, _, _) => IsValidEnvSecretValue(val) && !IsReadableLogin(val)),
            new(
                "ENV_SECRET_ASSIGNMENT",
                true,
                false,
                new Regex(@"((?:[A-Z0-9_]+_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET))[ \t]*=[ \t]*[""']?([^\t-\r\p{Z}\uFEFF'""`,;]+)[""']?", NonBt),
                1,
                2,
                IsWordBoundaryLeft,
                null,
                static (val, _, m) => m.Groups[1].Length <= 56 && IsValidEnvSecretValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"[""']?([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd))[""']?[ \t]*(?::=|=|:)[ \t]*""([^""\r\n]+)""", NonBtCI),
                1,
                2,
                IsPasswordKeyLeft,
                null,
                ValidatePasswordKv),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"[""']?([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd))[""']?[ \t]*(?::=|=|:)[ \t]*'([^'\r\n]+)'", NonBtCI),
                1,
                2,
                IsPasswordKeyLeft,
                null,
                ValidatePasswordKv),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"[""']?([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd))[""']?[ \t]*(?::=|=|:)[ \t]*([^ \t\r\n'""`,;]+)", NonBtCI),
                1,
                2,
                IsPasswordKeyLeft,
                null,
                ValidatePasswordKv),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(PasswordFlag + @"""([^""\r\n]+)""", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, m) => IsPasswordFlag(m.Groups[1].Value) && val.Length >= 8 && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(PasswordFlag + @"'([^'\r\n]+)'", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, m) => IsPasswordFlag(m.Groups[1].Value) && val.Length >= 8 && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(PasswordFlag + @"([^ \t\r\n\v\f'""`;|&<>-][^ \t\r\n\v\f'""`;|&<>]+)", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, m) => IsPasswordFlag(m.Groups[1].Value) && val.Length >= 8 && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"(-p)""([^""\r\n]+)""", NonBt),
                1,
                2,
                IsMysqlShortFlagLeft,
                null,
                static (val, fullText, m) => val.Length <= 128 && HasMysqlCueLeft(fullText, m.Groups[1].Index) && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"(-p)'([^'\r\n]+)'", NonBt),
                1,
                2,
                IsMysqlShortFlagLeft,
                null,
                static (val, fullText, m) => val.Length <= 128 && HasMysqlCueLeft(fullText, m.Groups[1].Index) && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"(-p)([^ \t\r\n'""`;|&<>-][^ \t\r\n'""`;|&<>]+)", NonBt),
                1,
                2,
                IsMysqlShortFlagLeft,
                null,
                static (val, fullText, m) => val.Length <= 128 && HasMysqlCueLeft(fullText, m.Groups[1].Index) && IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n'""`<>]+)", NonBtCI),
                0,
                1,
                null,
                null,
                static (val, _, _) => IsValidPasswordValue(val)),
            new(
                "CREDIT_CARD",
                false,
                true,
                new Regex(@"[0-9]{4}(?:[ -]?[0-9]{4}){3}|[0-9]{4}[ -]?[0-9]{6}[ -]?[0-9]{5}|[0-9]{13,19}", NonBt),
                0,
                0,
                IsNotCardNeighborLeft,
                IsNotCardNeighborRight,
                static (val, _, _) => IsValidLuhn(val)),
            new(
                "IBAN",
                false,
                true,
                new Regex(@"[A-Z]{2}[0-9]{2}[A-Z0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => IsValidIbanMod97(val)),
            new(
                "ROUTING_NUMBER",
                false,
                true,
                new Regex(@"[0-9]{9}", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, fullText, m) => IsValidRoutingNumber(val, fullText, m.Index)),
            new(
                "TIN_EIN",
                false,
                true,
                new Regex(@"(?:EIN|TIN)[ \t:=#-]+([0-9]{2}-[0-9]{7})", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (_, _, m) => m.Groups[1].Index - m.Index <= 10),
            new(
                "NPI",
                false,
                true,
                new Regex(@"NPI[ \t:=#-]+([0-9]{10})", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (_, _, m) => m.Groups[1].Index - m.Index <= 10),
            new(
                "MRN",
                false,
                true,
                new Regex(@"MRN[ \t:=#-]+([A-Z0-9-]+)", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, m) => val.Length >= 6 && val.Length <= 16 && m.Groups[1].Index - m.Index <= 10),
            new(
                "SSN",
                false,
                true,
                new Regex(@"[0-9]{3}-[0-9]{2}-[0-9]{4}", NonBt),
                0,
                0,
                IsNotSsnNeighborLeft,
                IsNotSsnNeighborRight,
                static (val, _, _) => IsValidSsn(val)),
            new(
                "EMAIL",
                false,
                true,
                new Regex(@"[A-Za-z0-9_][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,16}", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, fullText, m) => IsValidEmail(val, fullText, m.Index + m.Length)),
            new(
                "PHONE",
                false,
                true,
                new Regex(@"(?:\+1[ -]?)?\([2-9][0-9]{2}\)[ -]?[2-9][0-9]{2}-[0-9]{4}|\+[1-9][0-9]{7,14}", NonBt),
                0,
                0,
                IsNotDigitLeft,
                IsNotDigitRight,
                null),
            new(
                "IP_ADDRESS",
                false,
                true,
                new Regex(Ipv4Octet + @"(?:\." + Ipv4Octet + @"){3}", NonBt),
                0,
                0,
                IsNotIpNeighborLeft,
                IsNotIpNeighborRight,
                null),
            new(
                "MAC_ADDRESS",
                false,
                true,
                new Regex(@"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                null),
            new(
                "DATE_OF_BIRTH",
                false,
                true,
                new Regex(@"(?:DOB|date[ _-]of[ _-]birth)[ \t:=]+([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{2}/[0-9]{2}/[0-9]{4})", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (_, _, m) => m.Groups[1].Index - m.Index <= 22),
            new(
                "PASSPORT",
                false,
                true,
                new Regex(@"passport[ \t:=#-]+([A-Z0-9]{6,9})", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (_, _, m) => m.Groups[1].Index - m.Index <= 16),
            new(
                "DRIVERS_LICENSE",
                false,
                true,
                new Regex(@"(?:DL|driver'?s?[ _-]license)[ \t:=#-]+([A-Z0-9-]+)", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, m) => val.Length >= 6 && val.Length <= 16 && m.Groups[1].Index - m.Index <= 24),
            new(
                "STREET_ADDRESS",
                false,
                true,
                new Regex(@"[0-9]{1,5} [A-Z][A-Za-z0-9.'-]*(?: [A-Za-z0-9.'-]+){0,3} (?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length <= 64),
            new(
                "SOCIAL_HANDLE",
                false,
                true,
                new Regex(@"(?:handle|twitter|x|github)[ \t:=]+(@[A-Za-z0-9_]+)", NonBtCI),
                0,
                1,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, m) => val.Length >= 3 && val.Length <= 31 && m.Groups[1].Index - m.Index <= 14),
            new(
                "CRYPTO_ADDRESS",
                false,
                true,
                new Regex(@"0x[a-fA-F0-9]+", NonBt),
                0,
                0,
                IsWordBoundaryLeft,
                IsWordBoundaryRight,
                static (val, _, _) => val.Length == 42),
        };
    }

    private static Match FindValidPemBegin(string text, int startAt)
    {
        var pos = startAt;
        while (pos < text.Length)
        {
            var m = PemBeginRegex.Match(text, pos);
            if (!m.Success)
            {
                return m;
            }
            if (m.Length <= 52)
            {
                return m;
            }
            pos = m.Index + 1;
        }
        return Match.Empty;
    }

    private static Match FindValidPemEnd(string text, int startAt)
    {
        var pos = startAt;
        while (pos < text.Length)
        {
            var m = PemEndRegex.Match(text, pos);
            if (!m.Success)
            {
                return m;
            }
            if (m.Length <= 50)
            {
                return m;
            }
            pos = m.Index + 1;
        }
        return Match.Empty;
    }

    private static (List<DetectedSpan> Matches, List<ImmuneSpan> Immune) ScanSpans(string text, GuardsPolicy policy)
    {
        var activeCategories = BuildActiveCategorySet(policy.PiiRedaction);
        var allowSet = policy.PiiRedaction.Allowlist.Count > 0
            ? new HashSet<string>(policy.PiiRedaction.Allowlist, StringComparer.Ordinal)
            : null;

        var immune = new List<ImmuneSpan>();
        if (policy.PiiRedaction.CodeDiffImmunity)
        {
            CollectImmune(text, UuidRegex, IsWordBoundaryLeft, IsWordBoundaryRight, null, immune);
            CollectImmune(text, GitShaRegex, IsNotHexTokenLeft, IsWordBoundaryRight, static m => m.Length is 40 or 64, immune);
            CollectImmune(text, CommitLineRegex, IsWordBoundaryLeft, IsWordBoundaryRight, static m => m.Length >= 15 && m.Length <= 140, immune);
            CollectImmune(text, SemverRegex, IsNotDotOrDigitLeft, IsNotDotOrDigitRight, static m => m.Length <= 48, immune);
            CollectImmune(text, LoopbackIpRegex, IsNotIpNeighborLeft, IsNotIpNeighborRight, null, immune);
        }

        var candidates = new List<DetectedSpan>();

        // 1. Multi-line PEM private key blocks.
        if (activeCategories.Contains("PEM_PRIVATE_KEY"))
        {
            var pos = 0;
            while (pos < text.Length)
            {
                var bm = FindValidPemBegin(text, pos);
                if (!bm.Success)
                {
                    break;
                }
                var bStart = bm.Index;
                var bEnd = bm.Index + bm.Length;
                var em = FindValidPemEnd(text, bEnd);
                // Even a complete block can arrive in one chunk larger than the buffer.
                var matchEnd = em.Success ? em.Index + em.Length : text.Length;
                var val = text.Substring(bStart, matchEnd - bStart);
                if (allowSet is null || !allowSet.Contains(val))
                {
                    candidates.Add(new DetectedSpan("PEM_PRIVATE_KEY", true, bStart, matchEnd));
                }
                pos = matchEnd > pos ? matchEnd : bEnd;
            }
        }

        // 2. Built-in NonBacktracking secret and PII rules.
        foreach (var rule in Rules)
        {
            if (!activeCategories.Contains(rule.Category)) continue;

            var pos = 0;
            while (pos < text.Length)
            {
                var m = rule.Pattern.Match(text, pos);
                if (!m.Success)
                {
                    break;
                }
                var bg = m.Groups[rule.BoundaryGroup];
                var vg = m.Groups[rule.ValueGroup];
                if (!bg.Success || !vg.Success)
                {
                    pos = m.Index + 1;
                    continue;
                }
                var bStart = bg.Index;
                var bEnd = rule.BoundaryGroup == 0 && rule.ValueGroup == 0 ? m.Index + m.Length : vg.Index + vg.Length;
                if (rule.LeftCheck is not null && !rule.LeftCheck(text, bStart))
                {
                    pos = m.Index + 1;
                    continue;
                }
                if (rule.RightCheck is not null && !rule.RightCheck(text, bEnd))
                {
                    pos = m.Index + 1;
                    continue;
                }
                var val = vg.Value;
                if (allowSet is not null && (allowSet.Contains(val) || allowSet.Contains(m.Value)))
                {
                    pos = m.Index + m.Length;
                    continue;
                }
                if (rule.PostStage && policy.PiiRedaction.CodeDiffImmunity && OverlapsImmune(vg.Index, vg.Index + vg.Length, immune))
                {
                    pos = m.Index + 1;
                    continue;
                }
                if (rule.Validate is not null && !rule.Validate(val, text, m))
                {
                    pos = m.Index + 1;
                    continue;
                }
                var drain = rule.Category switch
                {
                    "JWT_BEARER" => TokenDrain.Word,
                    "API_KEY" when rule.ValueGroup == 1 => TokenDrain.Bearer,
                    "ENV_SECRET_ASSIGNMENT" => TokenDrain.Assignment,
                    _ => TokenDrain.None
                };
                candidates.Add(new DetectedSpan(rule.Category, rule.IsSecret, vg.Index, vg.Index + vg.Length, Drain: drain));
                var next = vg.Index + vg.Length;
                pos = next > m.Index ? next : m.Index + 1;
            }
        }

        // 3. Custom denylist literals and prefixes.
        if (policy.PiiRedaction.Denylist.Count > 0 && activeCategories.Contains("CUSTOM_DENYLIST"))
        {
            foreach (var term in policy.PiiRedaction.Denylist)
            {
                if (string.IsNullOrEmpty(term))
                {
                    continue;
                }
                var isPrefix = term.EndsWith('-') || term.EndsWith('_');
                var pos = 0;
                while (pos < text.Length)
                {
                    var idx = text.IndexOf(term, pos, StringComparison.OrdinalIgnoreCase);
                    if (idx < 0)
                    {
                        break;
                    }
                    var end = idx + term.Length;
                    if (isPrefix)
                    {
                        while (end < text.Length && (IsAsciiWord(text[end]) || text[end] == '-'))
                        {
                            end++;
                        }
                    }
                    var matchedVal = text.Substring(idx, end - idx);
                    if (allowSet is null || (!allowSet.Contains(matchedVal) && !allowSet.Contains(term)))
                    {
                        candidates.Add(new DetectedSpan("CUSTOM_DENYLIST", true, idx, end, isPrefix,
                            isPrefix ? TokenDrain.Word : TokenDrain.None));
                    }
                    pos = end > idx ? end : idx + 1;
                }
            }
        }

        if (candidates.Count == 0)
        {
            return (candidates, immune);
        }

        // Both matches must use the same label and end, even on a tie.
        var tokens = new Dictionary<int, int>();
        for (var i = 0; i < candidates.Count; i++)
        {
            if (candidates[i].Category == "JWT_BEARER") tokens[candidates[i].Start] = i;
        }
        for (var i = 0; i < candidates.Count; i++)
        {
            var hit = candidates[i];
            if ((hit.Category is "API_KEY" or "ENV_SECRET_ASSIGNMENT") && tokens.TryGetValue(hit.Start, out var j))
            {
                var token = candidates[j];
                candidates[i] = candidates[j] = token with
                {
                    End = Math.Max(token.End, hit.End),
                    Drain = hit.Drain == TokenDrain.None ? token.Drain : hit.Drain
                };
            }
        }

        candidates.Sort(static (a, b) =>
        {
            if (a.IsSecret != b.IsSecret)
            {
                return a.IsSecret ? -1 : 1;
            }
            var lenCmp = (b.End - b.Start).CompareTo(a.End - a.Start);
            return lenCmp != 0 ? lenCmp : a.Start.CompareTo(b.Start);
        });

        var kept = new List<DetectedSpan>(candidates.Count);
        foreach (var cand in candidates)
        {
            var overlaps = false;
            foreach (var k in kept)
            {
                if (cand.Start < k.End && cand.End > k.Start)
                {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps)
            {
                kept.Add(cand);
            }
        }

        kept.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        return (kept, immune);
    }

    private static void CollectImmune(
        string text,
        Regex regex,
        Func<string, int, bool> leftCheck,
        Func<string, int, bool> rightCheck,
        Func<Match, bool>? matchFilter,
        List<ImmuneSpan> dest)
    {
        var pos = 0;
        while (pos < text.Length)
        {
            var m = regex.Match(text, pos);
            if (!m.Success)
            {
                break;
            }
            var start = m.Index;
            var end = m.Index + m.Length;
            if ((matchFilter is null || matchFilter(m)) && leftCheck(text, start) && rightCheck(text, end))
            {
                dest.Add(new ImmuneSpan(start, end));
            }
            pos = end > start ? end : start + 1;
        }
    }

    private static bool OverlapsImmune(int start, int end, List<ImmuneSpan> immune)
    {
        foreach (var sp in immune)
        {
            if (start < sp.End && end > sp.Start)
            {
                return true;
            }
        }
        return false;
    }

    private static string FormatTag(DetectedSpan span, string rawValue, string style, Dictionary<string, int>? counts)
    {
        switch (style)
        {
            case "category-tag":
                return $"[{span.Category}]";
            case "indexed-placeholder":
                var next = 1;
                if (counts is not null)
                {
                    counts.TryGetValue(span.Category, out var cur);
                    next = cur + 1;
                    counts[span.Category] = next;
                }
                return $"[{span.Category}_{next}]";
            case "mask":
                if (span.IsSecret)
                {
                    return $"[{span.Category}_REDACTED]";
                }
                var prefix = rawValue.Length > 3 ? rawValue[..3] : rawValue;
                return $"{prefix}***";
            case "hash" when !span.IsSecret || span.Category == "CUSTOM_DENYLIST": // a short hash of a password can be guessed back
                return $"[{span.Category}_{Fnv1aHex(rawValue)}]";
            default:
                return span.IsSecret ? $"[{span.Category}_REDACTED]" : $"[{span.Category}]";
        }
    }

    private static string Fnv1aHex(string value)
    {
        var h = 0x811c9dc5u;
        foreach (var unit in value)
        {
            h ^= unit;
            h *= 0x01000193u;
        }
        return h.ToString("x8", CultureInfo.InvariantCulture);
    }

    private static HashSet<string> BuildActiveCategorySet(GuardsPiiRedaction pr)
    {
        var set = new HashSet<string>(ExpandCategories(pr), StringComparer.Ordinal);
        if (pr.Denylist.Count > 0)
        {
            set.Add("CUSTOM_DENYLIST");
        }
        return set;
    }

    private static List<string> ExpandCategories(GuardsPiiRedaction pr)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (pr.Categories is not null)
        {
            foreach (var c in pr.Categories)
            {
                if (seen.Add(c)) list.Add(c);
            }
        }
        else
        {
            foreach (var preset in pr.Presets)
            {
                IEnumerable<string> group = preset switch
                {
                    "secrets" => SecretCategories,
                    "financial" => FinancialCategories,
                    "clinical" => ClinicalCategories,
                    "pii" => PersonalCategories,
                    _ => Array.Empty<string>(),
                };
                foreach (var c in group)
                {
                    if (seen.Add(c)) list.Add(c);
                }
            }
        }
        if (seen.Contains("ENV_SECRET_ASSIGNMENT") && seen.Add("PASSWORD")) list.Add("PASSWORD");
        if (pr.Denylist.Count > 0 && seen.Add("CUSTOM_DENYLIST"))
        {
            list.Add("CUSTOM_DENYLIST");
        }
        return list;
    }

    private static bool IsValidOpenAiKey(string val)
    {
        if (string.Equals(val, "sk-test-example-0000", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        if (val.StartsWith("sk-proj-", StringComparison.Ordinal)
            || val.StartsWith("sk-svcacct-", StringComparison.Ordinal)
            || val.StartsWith("sk-admin-", StringComparison.Ordinal))
        {
            return val.Length >= 28 && val.Length <= 220;
        }
        return val.Length >= 23 && val.Length <= 67;
    }

    private static bool IsValidJwtBearer(string val)
    {
        var parts = val.Split('.');
        return parts.Length == 3
            && parts[0].Length is >= 9 and <= 8195
            && parts[1].Length is >= 9 and <= 16387
            && parts[2].Length >= 16;
    }

    private static bool IsValidSendGridKey(string val)
    {
        var parts = val.Split('.');
        return parts.Length == 3
            && parts[1].Length >= 16 && parts[1].Length <= 64
            && parts[2].Length >= 16 && parts[2].Length <= 64;
    }

    private static bool IsValidDatabaseUri(string val)
    {
        var schemeSep = val.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep < 0)
        {
            return false;
        }
        var rest = val[(schemeSep + 3)..];
        var atIdx = rest.IndexOf('@');
        var colonIdx = rest.IndexOf(':');
        if (colonIdx <= 0 || atIdx <= colonIdx + 1)
        {
            return false;
        }
        var userLen = colonIdx;
        var passLen = atIdx - colonIdx - 1;
        var hostLen = rest.Length - atIdx - 1;
        return userLen <= 64 && passLen >= 6 && passLen <= 128 && hostLen >= 3 && hostLen <= 200;
    }

    // "Basic internationalization" is a heading, and "Bearer settings.service.key" is code.
    private static bool IsReadableLogin(string val)
    {
        var parts = val.Split('.');
        if (parts.Length == 1)
        {
            return val.Length > 1 && char.IsAsciiLetter(val[0]) && val.AsSpan(1).IndexOfAnyExceptInRange('a', 'z') < 0;
        }
        return Array.TrueForAll(parts, static part => part.Length > 0 && part.All(static ch => char.IsAsciiLetter(ch) || ch == '_'));
    }

    private static bool IsValidEnvSecretValue(string val)
    {
        if (val.Length < 12)
        {
            return false;
        }
        if (val.StartsWith('$') || EnvSecretRejectValues.Contains(val))
        {
            return false;
        }
        return true;
    }

    private static bool ValidatePasswordKv(string val, string fullText, Match m)
    {
        var key = m.Groups[1].Value;
        if (key.Length > 48 || !IsValidPasswordKey(key))
        {
            return false;
        }
        var vg = m.Groups[2];
        var betweenLen = vg.Index - (m.Groups[1].Index + m.Groups[1].Length);
        if (betweenLen < 0 || betweenLen > 36)
        {
            return false;
        }
        var between = fullText.Substring(m.Groups[1].Index + m.Groups[1].Length, betweenLen);
        if (between.Contains("==", StringComparison.Ordinal)
            || between.Contains("!=", StringComparison.Ordinal)
            || between.Contains("<=", StringComparison.Ordinal)
            || between.Contains(">=", StringComparison.Ordinal)
            || between.Contains("=>", StringComparison.Ordinal))
        {
            return false;
        }
        return IsValidPasswordValue(val);
    }

    private static bool IsValidPasswordKey(string key)
    {
        if (string.IsNullOrEmpty(key) || key[0] is '-' or '.')
        {
            return false;
        }
        if (string.Equals(key, "PWD", StringComparison.Ordinal) || string.Equals(key, "OLDPWD", StringComparison.Ordinal))
        {
            return false;
        }
        var lower = key.ToLowerInvariant();
        if (lower.EndsWith("_hash", StringComparison.Ordinal)
            || lower.EndsWith("_file", StringComparison.Ordinal)
            || lower.EndsWith("_path", StringComparison.Ordinal)
            || lower.EndsWith("_env", StringComparison.Ordinal)
            || lower.EndsWith("_field", StringComparison.Ordinal))
        {
            return false;
        }
        return true;
    }

    private static bool IsValidPasswordValue(string val)
    {
        if (string.IsNullOrWhiteSpace(val) || val.Length < 6 || val.Length > 256)
        {
            return false;
        }
        if (PasswordRejectValues.Contains(val))
        {
            return false;
        }
        if (val.StartsWith("${", StringComparison.Ordinal)
            || val.StartsWith('$')
            || (val.StartsWith('<') && val.EndsWith('>'))
            || val.StartsWith("os.Getenv", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("os.environ", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("process.env", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("System.getenv", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("Environment.GetEnvironmentVariable", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || val.StartsWith('/'))
        {
            return false;
        }
        return true;
    }

    private static bool IsValidIbanMod97(string val)
    {
        if (val.Length < 15 || val.Length > 34)
        {
            return false;
        }
        var rearranged = val[4..] + val[..4];
        var remainder = 0;
        foreach (var ch in rearranged)
        {
            if (ch >= '0' && ch <= '9')
            {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
            else if (ch >= 'A' && ch <= 'Z')
            {
                var num = ch - 'A' + 10;
                remainder = (remainder * 100 + num) % 97;
            }
            else
            {
                return false;
            }
        }
        return remainder == 1;
    }

    private static bool IsValidRoutingNumber(string val, string fullText, int startIdx)
    {
        if (val.Length != 9 || val == "000000000")
        {
            return false;
        }
        Span<int> d = stackalloc int[9];
        for (var i = 0; i < 9; i++)
        {
            if (!IsAsciiDigit(val[i])) return false;
            d[i] = val[i] - '0';
        }
        var checksum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
        if (checksum % 10 != 0)
        {
            return false;
        }
        var prefix = d[0] * 10 + d[1];
        var validFedPrefix = (prefix >= 1 && prefix <= 12)
            || (prefix >= 21 && prefix <= 32)
            || (prefix >= 61 && prefix <= 72)
            || prefix == 80;
        if (validFedPrefix)
        {
            var leftStart = Math.Max(0, startIdx - 40);
            var leftSlice = fullText.Substring(leftStart, startIdx - leftStart);
            if (RoutingCueRegex.IsMatch(leftSlice))
            {
                return true;
            }
            return true;
        }
        var cueStart = Math.Max(0, startIdx - 40);
        return RoutingCueRegex.IsMatch(fullText.Substring(cueStart, startIdx - cueStart));
    }

    private static bool IsValidSsn(string val)
    {
        var parts = val.Split('-');
        if (parts.Length != 3)
        {
            return false;
        }
        var area = int.Parse(parts[0], CultureInfo.InvariantCulture);
        var group = int.Parse(parts[1], CultureInfo.InvariantCulture);
        var serial = int.Parse(parts[2], CultureInfo.InvariantCulture);
        return area != 0 && area != 666 && area < 900 && group != 0 && serial != 0;
    }

    private static bool IsValidLuhn(string raw)
    {
        Span<int> digits = stackalloc int[24];
        var count = 0;
        foreach (var ch in raw)
        {
            if (ch >= '0' && ch <= '9')
            {
                if (count >= digits.Length) return false;
                digits[count++] = ch - '0';
            }
            else if (ch != ' ' && ch != '-')
            {
                return false;
            }
        }
        if (count < 13 || count > 19)
        {
            return false;
        }
        var allSame = true;
        for (var i = 1; i < count; i++)
        {
            if (digits[i] != digits[0])
            {
                allSame = false;
                break;
            }
        }
        if (allSame)
        {
            return false;
        }
        var sum = 0;
        var alt = false;
        for (var i = count - 1; i >= 0; i--)
        {
            var d = digits[i];
            if (alt)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            alt = !alt;
        }
        return sum % 10 == 0;
    }

    private static bool IsValidEmail(string val, string fullText, int endPos)
    {
        if (val.Length > 540)
        {
            return false;
        }
        var atIdx = val.LastIndexOf('@');
        if (atIdx <= 0 || atIdx > 64)
        {
            return false;
        }
        var domain = val[(atIdx + 1)..].ToLowerInvariant();
        if (domain is "example.com" or "example.org" or "example.net" or "localhost" or "test.local")
        {
            return false;
        }
        if (val.StartsWith("git@", StringComparison.OrdinalIgnoreCase) && endPos < fullText.Length && fullText[endPos] == ':')
        {
            return false;
        }
        if (domain.StartsWith("1x.", StringComparison.Ordinal)
            || domain.StartsWith("2x.", StringComparison.Ordinal)
            || domain.StartsWith("3x.", StringComparison.Ordinal)
            || domain.StartsWith("4x.", StringComparison.Ordinal))
        {
            return false;
        }
        return true;
    }

    private static bool IsAsciiDigit(char c) => c >= '0' && c <= '9';
    private static bool IsAsciiAlpha(char c) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    private static bool IsAsciiAlphaNum(char c) => IsAsciiAlpha(c) || IsAsciiDigit(c);
    private static bool IsAsciiWord(char c) => IsAsciiAlphaNum(c) || c == '_';
    private static bool IsStreamSpace(char c) => c is ' ' or '\t' or '\r' or '\n' or '\v' or '\f';

    private static bool IsWordBoundaryLeft(string s, int idx) => idx <= 0 || !IsAsciiWord(s[idx - 1]);
    private static bool IsWordBoundaryRight(string s, int idx) => idx >= s.Length || !IsAsciiWord(s[idx]);
    private static bool IsNotDigitLeft(string s, int idx) => idx <= 0 || !IsAsciiDigit(s[idx - 1]);
    private static bool IsNotDigitRight(string s, int idx) => idx >= s.Length || !IsAsciiDigit(s[idx]);
    private static bool IsNotJwtCharLeft(string s, int idx) => idx <= 0 || (!IsAsciiWord(s[idx - 1]) && s[idx - 1] != '-');
    private static bool IsNotJwtCharRight(string s, int idx) => idx >= s.Length || (!IsAsciiWord(s[idx]) && s[idx] != '-');
    private static bool IsNotHexTokenLeft(string s, int idx) => idx <= 0 || (!IsAsciiWord(s[idx - 1]) && s[idx - 1] != '-');
    private static bool IsNotDotOrDigitLeft(string s, int idx) => idx <= 0 || (s[idx - 1] != '.' && !IsAsciiDigit(s[idx - 1]));
    private static bool IsNotDotOrDigitRight(string s, int idx) => idx >= s.Length || (s[idx] != '.' && !IsAsciiDigit(s[idx]));
    private static bool IsNotSsnNeighborLeft(string s, int idx) => idx <= 0 || (!IsAsciiAlphaNum(s[idx - 1]) && s[idx - 1] != '-');
    private static bool IsNotSsnNeighborRight(string s, int idx) => idx >= s.Length || (!IsAsciiAlphaNum(s[idx]) && s[idx] != '-');
    private static bool IsNotCardNeighborLeft(string s, int idx) => idx <= 0 || (!IsAsciiWord(s[idx - 1]) && s[idx - 1] != '.' && s[idx - 1] != '-');
    private static bool IsNotCardNeighborRight(string s, int idx) => idx >= s.Length || (!IsAsciiWord(s[idx]) && s[idx] != '.' && s[idx] != '-');
    private static bool IsNotIpNeighborLeft(string s, int idx) => idx <= 0 || (!IsAsciiAlphaNum(s[idx - 1]) && s[idx - 1] != '.');
    private static bool IsNotIpNeighborRight(string s, int idx) => idx >= s.Length || (!IsAsciiAlphaNum(s[idx]) && s[idx] != '.');
    private static bool IsPasswordKeyLeft(string s, int idx) => idx <= 0 || (!IsAsciiWord(s[idx - 1]) && s[idx - 1] != '-' && s[idx - 1] != '.' && s[idx - 1] != '?' && s[idx - 1] != '&');
    private static bool IsPasswordFlag(string flag) =>
        flag.StartsWith("--", StringComparison.Ordinal)
            ? !ExcludedFlagRegex.IsMatch(flag)
            : flag.LastIndexOf('.') - 2 <= 48;

    private static bool IsCliFlagLeft(string s, int idx) => idx <= 0 || IsStreamSpace(s[idx - 1]) || s[idx - 1] is '\'' or '"' or '(' or '`';
    private static bool IsMysqlShortFlagLeft(string s, int idx) => idx > 0 && (s[idx - 1] == ' ' || s[idx - 1] == '\t');

    private static bool HasMysqlCueLeft(string s, int flagIdx)
    {
        var lineStart = flagIdx;
        while (lineStart > 0 && s[lineStart - 1] != '\n' && s[lineStart - 1] != '\r' && flagIdx - lineStart < 96)
        {
            lineStart--;
        }
        var slice = s.Substring(lineStart, flagIdx - lineStart);
        var pos = 0;
        while (pos < slice.Length)
        {
            var m = MysqlCueRegex.Match(slice, pos);
            if (!m.Success)
            {
                return false;
            }
            if (IsWordBoundaryLeft(slice, m.Index) && IsWordBoundaryRight(slice, m.Index + m.Length))
            {
                return true;
            }
            pos = m.Index + 1;
        }
        return false;
    }

    private static string NormalizePosixPath(string filePath)
    {
        var raw = filePath.Replace('\\', '/');
        var isAbs = raw.StartsWith('/');
        var parts = raw.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        foreach (var seg in parts)
        {
            if (seg == ".")
            {
                continue;
            }
            if (seg == "..")
            {
                if (stack.Count > 0 && stack[^1] != "..")
                {
                    stack.RemoveAt(stack.Count - 1);
                }
                else if (!isAbs)
                {
                    stack.Add("..");
                }
            }
            else
            {
                stack.Add(seg);
            }
        }
        return string.Join('/', stack);
    }

    private static string NormalizeDenyPattern(string pattern)
    {
        // Keep the slash on anchored names so another pass preserves their scope.
        var norm = pattern.Replace('\\', '/');
        if (norm.StartsWith("./", StringComparison.Ordinal))
        {
            while (norm.StartsWith("./", StringComparison.Ordinal)) norm = norm[2..];
            norm = "/" + norm;
        }
        var folder = norm.Length > 1 && norm.EndsWith('/');
        if (norm.Length > 0 && !(folder ? norm[..^1] : norm).Contains('/')) norm = "**/" + norm;
        return folder ? norm.TrimStart('/') + "**" : norm;
    }

    private static string FoldAscii(string value)
    {
        var chars = value.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            if (chars[i] is >= 'A' and <= 'Z') chars[i] = (char)(chars[i] + ('a' - 'A'));
        }
        return new string(chars);
    }

    // On a mismatch only the latest star needs to absorb another character.
    private static bool MatchName(Rune[] pattern, Rune[] name)
    {
        int p = 0, i = 0, star = -1, retry = 0;
        while (i < name.Length)
        {
            if (p < pattern.Length && pattern[p].Value == '*')
            {
                star = p++;
                retry = i;
            }
            else if (p < pattern.Length && (pattern[p].Value == '?' || pattern[p] == name[i]))
            {
                p++;
                i++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                i = ++retry;
            }
            else return false;
        }
        while (p < pattern.Length && pattern[p].Value == '*') p++;
        return p == pattern.Length;
    }

    private static bool MatchesPath(string pattern, Rune[][] names, string suffix)
    {
        // reachable[j] means the pattern so far fits the first j names.
        var n = names.Length;
        var reachable = new bool[n + 1];
        reachable[0] = true;
        var parts = pattern.TrimStart('/').Split('/');
        for (var k = 0; k < parts.Length; k++)
        {
            if (parts[k] == "**")
            {
                // A final ** needs a descendant, including for the short form dir/.
                if (k == parts.Length - 1) return Array.IndexOf(reachable, true, 0, n) >= 0;
                for (var j = 1; j <= n; j++) reachable[j] |= reachable[j - 1];
            }
            else
            {
                var glob = parts[k].EnumerateRunes().ToArray();
                for (var j = n; j > 0; j--)
                    reachable[j] = reachable[j - 1] && MatchName(glob, names[j - 1]);
                reachable[0] = false;
            }
        }
        // A closed folder also closes examples under it.
        return Array.IndexOf(reachable, true, 1, n - 1) >= 0
            || (reachable[n] && pattern.EndsWith(suffix, StringComparison.Ordinal));
    }

    private static void Deduplicate(List<string> values)
    {
        if (values.Count < 2) return;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        values.RemoveAll(item => !seen.Add(item));
    }

    private static List<string> UniquePaths(IEnumerable<string> first, IEnumerable<string> second)
    {
        var outList = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in first)
        {
            if (seen.Add(FoldAscii(s.TrimStart('/')))) outList.Add(s);
        }
        foreach (var s in second)
        {
            if (seen.Add(FoldAscii(s.TrimStart('/')))) outList.Add(s);
        }
        return outList;
    }

    private static void ApplyBoundaryAction(GuardsBoundaries b, string key, string action, int lineNo)
    {
        switch (key)
        {
            case "input":
                if (!TextBoundaryRank.ContainsKey(action))
                    throw new GuardsPolicyParseException($"Invalid boundaries.input action '{action}'", lineNo);
                b.Input = action;
                break;
            case "tool_call":
                if (!ToolCallBoundaryRank.ContainsKey(action))
                    throw new GuardsPolicyParseException($"Invalid boundaries.tool_call action '{action}'", lineNo);
                b.ToolCall = action;
                break;
            case "tool_output":
                if (!TextBoundaryRank.ContainsKey(action))
                    throw new GuardsPolicyParseException($"Invalid boundaries.tool_output action '{action}'", lineNo);
                b.ToolOutput = action;
                break;
            case "stream_output":
                if (!TextBoundaryRank.ContainsKey(action))
                    throw new GuardsPolicyParseException($"Invalid boundaries.stream_output action '{action}'", lineNo);
                b.StreamOutput = action;
                break;
            case "memory_write":
                if (!MemoryWriteBoundaryRank.ContainsKey(action))
                    throw new GuardsPolicyParseException($"Invalid boundaries.memory_write action '{action}'", lineNo);
                b.MemoryWrite = action == "verify_and_redact" ? "redact" : action;
                break;
        }
    }

    private static List<string> ParseOrBeginList(
        string rawVal,
        string key,
        int lineNo,
        out List<string>? activeList,
        out string? activeListOwner,
        string section = "pii_redaction")
    {
        if (rawVal.Length == 0)
        {
            var list = new List<string>();
            activeList = list;
            activeListOwner = key;
            return list;
        }
        activeList = null;
        activeListOwner = null;
        var parsed = ParseInlineList(rawVal, lineNo, key);
        foreach (var item in parsed)
        {
            ValidateListElement(key, item, lineNo, section);
        }
        return parsed;
    }

    private static void ValidateListElement(string key, string value, int lineNo, string section)
    {
        if ((key is "commands" or "tools") && value.All(c => c is '*' or ' '))
            throw new GuardsPolicyParseException("Add a character other than a star or space to the pattern", lineNo);
        if (key == "presets" && !ValidPresets.Contains(value))
        {
            throw new GuardsPolicyParseException($"Unknown preset in {section}.presets", lineNo);
        }
        if (key == "categories" && !AllCategories.Contains(value))
        {
            throw new GuardsPolicyParseException($"Unknown category in {section}.categories", lineNo);
        }
    }

    private static int CountLeadingSpaces(string line, int lineNo)
    {
        var count = 0;
        foreach (var ch in line)
        {
            if (ch == ' ')
            {
                count++;
            }
            else if (ch == '\t')
            {
                throw new GuardsPolicyParseException("Tabs are not permitted in YAML frontmatter indentation", lineNo);
            }
            else
            {
                break;
            }
        }
        return count;
    }

    private static string StripInlineComment(string raw, int line = 0)
    {
        if (line != 0 && raw.Contains('\r'))
            throw new GuardsPolicyParseException("Use LF or CR LF line endings", line);
        int end = raw.Length;
        char quote = '\0';
        bool start = true, list = false, first = true, separator = false;
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (quote != '\0')
            {
                if (quote == '"' && c == '\\') i++;
                else if (quote == '\'' && c == quote && i + 1 < end && raw[i + 1] == quote) i++;
                else if (c == quote) quote = '\0';
                continue;
            }
            if (c == ' ') continue;
            if (line != 0 && (char.IsControl(c) || char.IsWhiteSpace(c)))
                throw new GuardsPolicyParseException("Use only spaces outside quotes", line);
            if (i >= end) continue;
            if (c == '#' && (i == 0 || raw[i - 1] == ' '))
            {
                end = i;
                continue;
            }
            if (start && (c is '"' or '\'')) quote = c;
            bool colon = !separator && c == ':' && (i + 1 == end || raw[i + 1] == ' ');
            separator |= colon;
            bool open = start && c == '[';
            list |= open;
            start = colon || open || (list && c == ',') ||
                (first && c == '-' && i + 1 < end && raw[i + 1] == ' ');
            first = false;
        }
        return raw[..end].TrimEnd(' ');
    }

    // Only for recognizing malformed list keys. The original line must still pass validation.
    private static string CandidateKey(string text)
    {
        int start = 0, end = text.Length;
        while (start < end && (char.IsControl(text[start]) || char.IsWhiteSpace(text[start]))) start++;
        while (end > start && (char.IsControl(text[end - 1]) || char.IsWhiteSpace(text[end - 1]))) end--;
        return text[start..end];
    }

    private static int FindKeyColon(string line)
    {
        int first = line.Length - line.TrimStart(' ').Length;
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inSingle)
            {
                if (c == '\'')
                {
                    if (i + 1 < line.Length && line[i + 1] == '\'') i++;
                    else inSingle = false;
                }
            }
            else if (inDouble)
            {
                if (c == '\\') i++;
                else if (c == '"') inDouble = false;
            }
            else
            {
                if (i == first && c == '\'') inSingle = true;
                else if (i == first && c == '"') inDouble = true;
                else if (c == ':' && (i + 1 == line.Length || line[i + 1] == ' '))
                {
                    return i;
                }
            }
        }
        return -1;
    }

    private static string UnquoteKeyIfNeeded(string rawKey, int lineNo)
    {
        if (rawKey.Length > 0 && (rawKey[0] is '"' or '\''))
        {
            return ParseYamlString(rawKey, lineNo);
        }
        return rawKey;
    }

    private static bool ParseYamlBool(string raw, string key, int lineNo)
    {
        raw = FoldAscii(raw);
        if (raw == "true") return true;
        if (raw == "false") return false;
        throw new GuardsPolicyParseException($"Expected boolean ('true' or 'false') for '{key}', got '{raw}'", lineNo);
    }

    private static int ParseYamlInt(string raw, string key, int lineNo)
    {
        if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var val))
        {
            throw new GuardsPolicyParseException($"Expected positive integer for '{key}', got '{raw}'", lineNo);
        }
        return val;
    }

    private static string ParseYamlString(string raw, int lineNo)
    {
        if (raw.Length == 0)
        {
            throw new GuardsPolicyParseException("Expected string value, got empty", lineNo);
        }
        if (raw[0] == '[')
        {
            throw new GuardsPolicyParseException("Expected scalar string, got list", lineNo);
        }
        if (raw[0] == '"')
        {
            if (raw.Length < 2 || raw[^1] != '"')
            {
                throw new GuardsPolicyParseException("Unterminated double-quoted string", lineNo);
            }
            var sb = new StringBuilder(raw.Length - 2);
            for (var i = 1; i < raw.Length - 1; i++)
            {
                var c = raw[i];
                if (c == '\\')
                {
                    if (i + 1 >= raw.Length - 1)
                    {
                        throw new GuardsPolicyParseException("Invalid trailing backslash in string", lineNo);
                    }
                    i++;
                    if (raw[i] != '"' && raw[i] != '\\') sb.Append('\\');
                    sb.Append(raw[i]);
                }
                else
                {
                    if (c == '"') throw new GuardsPolicyParseException("Unexpected text after closing quote", lineNo);
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }
        if (raw[0] == '\'')
        {
            if (raw.Length < 2 || raw[^1] != '\'')
            {
                throw new GuardsPolicyParseException("Unterminated single-quoted string", lineNo);
            }
            for (int i = 1; i < raw.Length - 1; i++)
                if (raw[i] == '\'' && (++i >= raw.Length - 1 || raw[i] != '\''))
                    throw new GuardsPolicyParseException("Unexpected text after closing quote", lineNo);
            return raw[1..^1].Replace("''", "'", StringComparison.Ordinal);
        }
        return raw;
    }

    private static readonly Regex PlainNumber = new(@"^-?[0-9]+(?:\.[0-9]+)?$", NonBt);
    private static readonly Regex YamlNumber = new(
        @"^(?:[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?" +
        @"|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$", NonBt);
    private static readonly Regex NonStringPattern = new(
        @"^(?:true|false|null|~|-|\?)$|^[\[{]|^[^""'].*:(?: |$)", NonBt);

    private static string ParseListString(string raw, int lineNo, string key)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new GuardsPolicyParseException("Write an entry or use [] for an empty list", lineNo);
        if (key == "deny_paths")
        {
            if (raw.Replace("\\\"", "").Contains('\\'))
                throw new GuardsPolicyParseException("Use / between folders", lineNo);
            if (raw.StartsWith('!'))
                throw new GuardsPolicyParseException("Remove !. Patterns cannot make exceptions", lineNo);
            if (raw.Contains('{') || raw.Contains('}'))
                throw new GuardsPolicyParseException("Write separate entries instead of using braces", lineNo);
        }
        if (NonStringPattern.IsMatch(FoldAscii(raw)) || YamlNumber.IsMatch(raw) ||
            (key != "deny_paths" && raw[0] == '*') || "%&!|>@`".Contains(raw[0]) ||
            raw.StartsWith("- ", StringComparison.Ordinal) || raw.StartsWith("? ", StringComparison.Ordinal))
            throw new GuardsPolicyParseException("Put quotes around this entry", lineNo);

        var value = ParseYamlString(raw, lineNo);
        if (value.Trim(' ').Length == 0)
            throw new GuardsPolicyParseException("Write an entry or use [] for an empty list", lineNo);
        if (key != "deny_paths") return value;
        ValidatePattern(value, lineNo);
        return NormalizeDenyPattern(value);
    }

    private static void ValidatePattern(string value, int lineNo)
    {
        if (string.IsNullOrEmpty(value) || value.Trim(' ').Length == 0)
            throw new GuardsPolicyParseException("Write a non-empty pattern", lineNo);
        if (value.Contains('{') || value.Contains('}'))
            throw new GuardsPolicyParseException("Write separate entries instead of using braces", lineNo);
        if (value.StartsWith('!'))
            throw new GuardsPolicyParseException("Remove !. Patterns cannot make exceptions", lineNo);
        if (value.Contains('\\'))
            throw new GuardsPolicyParseException("Use / between folders", lineNo);
        if (value is "/" or "./" || value.Contains("//", StringComparison.Ordinal))
            throw new GuardsPolicyParseException("Write a name between slashes", lineNo);
        var path = value.StartsWith("./", StringComparison.Ordinal) ? value[2..] : value;
        foreach (var part in path.Split('/'))
        {
            if (part is "." or "..")
                throw new GuardsPolicyParseException("Remove . and .. from the path. Only a leading ./ is allowed", lineNo);
            if (part != "**" && part.Contains("**", StringComparison.Ordinal))
                throw new GuardsPolicyParseException("Use ** as a whole path part, or * inside a name", lineNo);
        }
    }

    private static List<string> ParseInlineList(string raw, int lineNo, string key = "")
    {
        if (raw.Length < 2 || raw[0] != '[' || raw[^1] != ']')
        {
            throw new GuardsPolicyParseException("Write a list, for example [one, two]", lineNo);
        }
        var inner = raw[1..^1].Trim(' ');
        var result = new List<string>();
        if (inner.Length == 0)
        {
            return result;
        }

        var tokenStart = 0;
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i <= inner.Length; i++)
        {
            if (i == inner.Length)
            {
                if (inSingle || inDouble)
                {
                    throw new GuardsPolicyParseException("Unterminated quote inside inline list", lineNo);
                }
                var part = inner[tokenStart..i].Trim(' ');
                result.Add(ParseListString(part, lineNo, key));
                break;
            }
            var c = inner[i];
            if (inSingle)
            {
                if (c == '\'')
                {
                    if (i + 1 < inner.Length && inner[i + 1] == '\'') i++;
                    else inSingle = false;
                }
            }
            else if (inDouble)
            {
                if (c == '\\') i++;
                else if (c == '"') inDouble = false;
            }
            else
            {
                if (i == tokenStart && c == ' ') tokenStart++;
                else if (i == tokenStart && c == '\'') inSingle = true;
                else if (i == tokenStart && c == '"') inDouble = true;
                else if (c == ',')
                {
                    var part = inner[tokenStart..i].Trim(' ');
                    if (part.Length == 0)
                    {
                        throw new GuardsPolicyParseException("Empty element in inline list", lineNo);
                    }
                    result.Add(ParseListString(part, lineNo, key));
                    tokenStart = i + 1;
                }
            }
        }
        return result;
    }
}

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Guards.Md;

/// <summary>
/// Exception thrown when a GUARDS.md 1.0 policy frontmatter document fails syntax or schema validation.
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
    public string MemoryWrite { get; set; } = "verify_and_redact";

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
/// Approval ("ask") or refusal ("deny") rule for a built-in or custom action in GUARDS.md 1.0.
/// </summary>
public sealed class GuardsActionRule
{
    public string Decision { get; set; } = "ask";
    public List<string> Tools { get; set; } = new();
    public List<string> Commands { get; set; } = new();
    public List<string> Review { get; set; } = new();

    public GuardsActionRule Clone() => new()
    {
        Decision = Decision,
        Tools = new List<string>(Tools),
        Commands = new List<string>(Commands),
        Review = new List<string>(Review),
    };
}

/// <summary>
/// Parsed and validated GUARDS.md 1.0 policy configuration.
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

    public GuardsPolicy Clone()
    {
        var actionsCopy = new Dictionary<string, GuardsActionRule>(StringComparer.Ordinal);
        foreach (var kv in Actions)
        {
            actionsCopy[kv.Key] = kv.Value.Clone();
        }
        return new GuardsPolicy
        {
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
            Actions = actionsCopy,
        };
    }
}

/// <summary>
/// Deterministic GUARDS.md 1.0 parser, monotonic policy merger, deny_paths matcher, and NonBacktracking redactor.
/// </summary>
public static class GuardsEngine
{
    public const string Version = "1.3.7";

    public static IReadOnlyList<string> BuiltinActionNames { get; } = new[]
    {
        "send_email",
        "send_message",
        "post_public",
        "deploy",
        "publish_package",
        "spend_money",
        "delete_data",
    };

    private const RegexOptions NonBt = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const RegexOptions NonBtCI = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private static readonly string DocStripeSample = string.Join("_", "sk", "test", "4eC39HqLyjWDarjtT1zdp7dc");
    private static readonly string DocAwsSample = "AKIA" + "IOSFODNN7EXAMPLE";

    private static readonly HashSet<string> ValidTopKeys = new(StringComparer.Ordinal)
    {
        "$schema", "guards_spec", "issuer", "standard", "license", "mode", "preset",
        "allow_subdir_relax", "boundaries", "pii_redaction", "premise_guard", "actions",
    };

    private static readonly HashSet<string> BuiltinActionSet = new(BuiltinActionNames, StringComparer.Ordinal);

    private static readonly HashSet<string> ValidActionDecisions = new(StringComparer.Ordinal)
    {
        "ask", "deny",
    };

    private static readonly HashSet<string> ValidActionRuleKeys = new(StringComparer.Ordinal)
    {
        "decision", "tools", "commands", "review",
    };

    private static readonly Dictionary<string, int> ActionDecisionRank = new(StringComparer.Ordinal)
    {
        ["ask"] = 1,
        ["deny"] = 2,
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

    private static readonly Regex PendingCliQuotedPasswordRegex = new(
        @"--(?:password|passwd|passphrase|pwd)(?:=|[ \t]+)(?:""[^""\r\n]*|'[^'\r\n]*)$",
        NonBtCI);

    private static readonly Regex PendingUriRegex = new(
        @"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^ \t\r\n'""]*$",
        NonBtCI);

    private static readonly Regex PendingJwtRegex = new(
        @"(?:^|[ \t\r\n'""(=,:])(eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,2})$",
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
        normalized = normalized.Replace("\r\n", "\n").Replace('\r', '\n');

        var lines = normalized.Split('\n');
        if (lines.Length == 0 || lines[0].Trim() != "---")
        {
            throw new GuardsPolicyParseException("Missing opening YAML frontmatter delimiter '---'", 1);
        }

        var closeIdx = -1;
        for (var i = 1; i < lines.Length; i++)
        {
            if (lines[i].Trim() == "---")
            {
                closeIdx = i;
                break;
            }
        }
        if (closeIdx < 0)
        {
            throw new GuardsPolicyParseException("Unclosed YAML frontmatter delimiter '---'", lines.Length);
        }

        var policy = DefaultPolicy();
        var sawGuardsSpec = false;

        var seenTop = new HashSet<string>(StringComparer.Ordinal);
        var seenNested = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        string? currentSection = null;
        string? activeListOwner = null;
        List<string>? activeList = null;
        var inVaultAllowTools = false;
        string? currentVaultTool = null;
        string? currentActionName = null;
        HashSet<string>? currentActionSeenProps = null;
        List<string>? currentActionList = null;

        for (var i = 1; i < closeIdx; i++)
        {
            var lineNo = i + 1;
            var rawLine = lines[i];
            var commentStripped = StripInlineComment(rawLine);
            if (string.IsNullOrWhiteSpace(commentStripped))
            {
                continue;
            }

            var indent = CountLeadingSpaces(rawLine, lineNo);
            var trimmed = commentStripped.Trim();

            if (trimmed.StartsWith("- ", StringComparison.Ordinal) || trimmed == "-")
            {
                var itemRaw = trimmed.Length > 1 ? trimmed[1..].Trim() : string.Empty;
                if ((indent == 4 || indent == 6) && currentSection == "actions" && currentActionList is not null)
                {
                    var val = ParseYamlString(itemRaw, lineNo);
                    if (string.IsNullOrWhiteSpace(val))
                    {
                        throw new GuardsPolicyParseException("Action pattern list entries must be non-empty strings", lineNo);
                    }
                    currentActionList.Add(val);
                    continue;
                }
                if (indent >= 6 && inVaultAllowTools && currentVaultTool is not null)
                {
                    var val = ParseYamlString(itemRaw, lineNo);
                    policy.PiiRedaction.VaultAllowTools[currentVaultTool].Add(val);
                    continue;
                }
                if (indent >= 4 && activeList is not null && activeListOwner is not null)
                {
                    var val = ParseListString(itemRaw, lineNo, activeListOwner);
                    ValidateListElement(activeListOwner, val, lineNo);
                    activeList.Add(val);
                    continue;
                }
                throw new GuardsPolicyParseException($"Unexpected YAML list item '{trimmed}'", lineNo);
            }

            currentActionList = null;
            var colonIdx = FindKeyColon(trimmed);
            if (colonIdx <= 0)
            {
                throw new GuardsPolicyParseException($"Malformed YAML entry '{trimmed}'", lineNo);
            }

            var rawKey = trimmed[..colonIdx].Trim();
            var key = UnquoteKeyIfNeeded(rawKey, lineNo);
            var rawVal = trimmed[(colonIdx + 1)..].Trim();

            if (ForbiddenKeys.Contains(key))
            {
                throw new GuardsPolicyParseException($"Forbidden key '{key}'", lineNo);
            }

            if (indent == 0)
            {
                currentSection = null;
                activeListOwner = null;
                activeList = null;
                inVaultAllowTools = false;
                currentVaultTool = null;
                currentActionName = null;
                currentActionSeenProps = null;

                if (!ValidTopKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown top-level key '{key}'", lineNo);
                }
                if (!seenTop.Add(key))
                {
                    throw new GuardsPolicyParseException($"Duplicate top-level key '{key}'", lineNo);
                }

                switch (key)
                {
                    case "$schema":
                        _ = ParseYamlString(rawVal, lineNo);
                        break;
                    case "guards_spec":
                        var spec = ParseYamlString(rawVal, lineNo);
                        if (spec != "1.0")
                        {
                            throw new GuardsPolicyParseException($"Unsupported guards_spec '{spec}' (expected '1.0')", lineNo);
                        }
                        policy.GuardsSpec = spec;
                        sawGuardsSpec = true;
                        break;
                    case "issuer":
                        policy.Issuer = ParseYamlString(rawVal, lineNo);
                        break;
                    case "standard":
                        policy.Standard = ParseYamlString(rawVal, lineNo);
                        break;
                    case "license":
                        policy.License = ParseYamlString(rawVal, lineNo);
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
                        policy.Preset = ParseYamlString(rawVal, lineNo);
                        break;
                    case "allow_subdir_relax":
                        policy.AllowSubdirRelax = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "boundaries":
                    case "pii_redaction":
                    case "premise_guard":
                    case "actions":
                        if (rawVal.Length > 0 && rawVal != "{}")
                        {
                            throw new GuardsPolicyParseException($"Section '{key}' must be a mapping", lineNo);
                        }
                        if (rawVal.Length == 0)
                        {
                            currentSection = key;
                            seenNested[key] = new HashSet<string>(StringComparer.Ordinal);
                        }
                        break;
                }
                continue;
            }

            if (currentSection is null)
            {
                throw new GuardsPolicyParseException($"Unexpected indented key '{key}' outside section", lineNo);
            }

            if (indent >= 4 && currentSection == "actions" && currentActionName is not null)
            {
                if (indent != 4)
                {
                    throw new GuardsPolicyParseException($"Unexpected indentation ({indent} spaces) for '{key}'", lineNo);
                }
                if (!ValidActionRuleKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown key '{key}' in actions.{currentActionName}", lineNo);
                }
                if (currentActionSeenProps is not null && !currentActionSeenProps.Add(key))
                {
                    throw new GuardsPolicyParseException($"Duplicate key '{key}' in actions.{currentActionName}", lineNo);
                }
                var actRule = policy.Actions[currentActionName];
                if (key == "decision")
                {
                    var dec = ParseYamlString(rawVal, lineNo);
                    if (!ValidActionDecisions.Contains(dec))
                    {
                        throw new GuardsPolicyParseException($"Invalid decision '{dec}' in actions.{currentActionName} (expected 'ask' or 'deny')", lineNo);
                    }
                    actRule.Decision = dec;
                }
                else
                {
                    List<string> targetList;
                    if (rawVal.Length == 0)
                    {
                        targetList = new List<string>();
                        currentActionList = targetList;
                    }
                    else
                    {
                        targetList = ParseInlineList(rawVal, lineNo);
                        foreach (var entry in targetList)
                        {
                            if (string.IsNullOrWhiteSpace(entry))
                            {
                                throw new GuardsPolicyParseException($"actions.{currentActionName}.{key} entries must be non-empty strings", lineNo);
                            }
                        }
                    }
                    switch (key)
                    {
                        case "tools":
                            actRule.Tools = targetList;
                            break;
                        case "commands":
                            actRule.Commands = targetList;
                            break;
                        case "review":
                            actRule.Review = targetList;
                            break;
                    }
                }
                continue;
            }

            if (indent >= 4 && currentSection == "pii_redaction" && inVaultAllowTools)
            {
                currentVaultTool = key;
                if (policy.PiiRedaction.VaultAllowTools.ContainsKey(key))
                {
                    throw new GuardsPolicyParseException($"Duplicate vault_allow_tools entry '{key}'", lineNo);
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
            currentActionName = null;
            currentActionSeenProps = null;

            if (!seenNested[currentSection].Add(key))
            {
                throw new GuardsPolicyParseException($"Duplicate key '{key}' in '{currentSection}'", lineNo);
            }

            if (currentSection == "actions")
            {
                if (key.Length == 0)
                {
                    throw new GuardsPolicyParseException("Action key must not be empty", lineNo);
                }
                if (ForbiddenKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Forbidden prototype-pollution key '{key}' in actions", lineNo);
                }
                if (rawVal.Length == 0)
                {
                    currentActionName = key;
                    currentActionSeenProps = new HashSet<string>(StringComparer.Ordinal);
                    policy.Actions[key] = new GuardsActionRule { Decision = string.Empty };
                }
                else if (rawVal == "{}")
                {
                    throw new GuardsPolicyParseException($"Invalid empty rule for actions.{key} (missing required decision)", lineNo);
                }
                else
                {
                    var dec = ParseYamlString(rawVal, lineNo);
                    if (!ValidActionDecisions.Contains(dec))
                    {
                        throw new GuardsPolicyParseException($"Invalid action decision '{dec}' for actions.{key} (expected 'ask' or 'deny')", lineNo);
                    }
                    if (!BuiltinActionSet.Contains(key))
                    {
                        throw new GuardsPolicyParseException($"Unknown built-in action '{key}'; custom actions must specify tools or commands", lineNo);
                    }
                    policy.Actions[key] = new GuardsActionRule { Decision = dec };
                }
            }
            else if (currentSection == "boundaries")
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
                if (!ValidPiiKeys.Contains(key))
                {
                    throw new GuardsPolicyParseException($"Unknown pii_redaction key '{key}'", lineNo);
                }
                switch (key)
                {
                    case "enabled":
                        policy.PiiRedaction.Enabled = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "code_diff_immunity":
                        policy.PiiRedaction.CodeDiffImmunity = ParseYamlBool(rawVal, key, lineNo);
                        break;
                    case "style":
                        var style = ParseYamlString(rawVal, lineNo);
                        if (!ValidStyles.Contains(style))
                        {
                            throw new GuardsPolicyParseException($"Invalid pii_redaction.style '{style}'", lineNo);
                        }
                        policy.PiiRedaction.Style = style;
                        break;
                    case "holdback_chars":
                        var hb = ParseYamlInt(rawVal, key, lineNo);
                        if (hb < 64 || hb > 1024)
                        {
                            throw new GuardsPolicyParseException($"holdback_chars {hb} out of range [64, 1024]", lineNo);
                        }
                        policy.PiiRedaction.HoldbackChars = hb;
                        break;
                    case "max_token_chars":
                        var mt = ParseYamlInt(rawVal, key, lineNo);
                        if (mt < 64 || mt > 16384)
                        {
                            throw new GuardsPolicyParseException($"max_token_chars {mt} out of range [64, 16384]", lineNo);
                        }
                        policy.PiiRedaction.MaxTokenChars = mt;
                        break;
                    case "max_block_chars":
                        var mb = ParseYamlInt(rawVal, key, lineNo);
                        if (mb < 256 || mb > 65536)
                        {
                            throw new GuardsPolicyParseException($"max_block_chars {mb} out of range [256, 65536]", lineNo);
                        }
                        policy.PiiRedaction.MaxBlockChars = mb;
                        break;
                    case "vault_enabled":
                        policy.PiiRedaction.VaultEnabled = ParseYamlBool(rawVal, key, lineNo);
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
                            throw new GuardsPolicyParseException("vault_allow_tools must be a mapping of tool names to field lists", lineNo);
                        }
                        break;
                    case "presets":
                        policy.PiiRedaction.Presets = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                        break;
                    case "categories":
                        policy.PiiRedaction.Categories = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                        break;
                    case "deny_paths":
                        policy.PiiRedaction.DenyPaths = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                        break;
                    case "allowlist":
                        policy.PiiRedaction.Allowlist = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
                        break;
                    case "denylist":
                        policy.PiiRedaction.Denylist = ParseOrBeginList(rawVal, key, lineNo, out activeList, out activeListOwner);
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
                        if (!double.TryParse(rawVal, NumberStyles.Float, CultureInfo.InvariantCulture, out var mc) || mc < 0.0 || mc > 1.0)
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

        if (!sawGuardsSpec)
        {
            throw new GuardsPolicyParseException("Missing required 'guards_spec: \"1.0\"' field in frontmatter", 1);
        }

        foreach (var kv in policy.Actions)
        {
            var actName = kv.Key;
            var rule = kv.Value;
            if (!ValidActionDecisions.Contains(rule.Decision))
            {
                throw new GuardsPolicyParseException($"Invalid or missing decision in actions.{actName} (expected 'ask' or 'deny')");
            }
            if (!BuiltinActionSet.Contains(actName) && rule.Tools.Count == 0 && rule.Commands.Count == 0)
            {
                throw new GuardsPolicyParseException($"Custom action '{actName}' must specify at least one pattern in tools or commands");
            }
        }

        return policy;
    }

    public static GuardsPolicy MergePolicies(GuardsPolicy parent, GuardsPolicy child)
    {
        ArgumentNullException.ThrowIfNull(parent);
        ArgumentNullException.ThrowIfNull(child);

        if (parent.AllowSubdirRelax)
        {
            var relaxed = child.Clone();
            relaxed.AllowSubdirRelax = parent.AllowSubdirRelax && child.AllowSubdirRelax;
            return relaxed;
        }

        var parentAllow = new HashSet<string>(parent.PiiRedaction.Allowlist, StringComparer.Ordinal);
        var mergedAllowlist = new List<string>();
        foreach (var item in child.PiiRedaction.Allowlist)
        {
            if (parentAllow.Contains(item) && !mergedAllowlist.Contains(item))
            {
                mergedAllowlist.Add(item);
            }
        }

        var mergedVault = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var kv in parent.PiiRedaction.VaultAllowTools)
        {
            if (!child.PiiRedaction.VaultAllowTools.TryGetValue(kv.Key, out var childFields))
            {
                continue;
            }
            var childSet = new HashSet<string>(childFields, StringComparer.Ordinal);
            var inter = new List<string>();
            foreach (var f in kv.Value)
            {
                if (childSet.Contains(f))
                {
                    inter.Add(f);
                }
            }
            if (inter.Count > 0)
            {
                mergedVault[kv.Key] = inter;
            }
        }

        List<string>? mergedCategories = null;
        if (parent.PiiRedaction.Categories is not null || child.PiiRedaction.Categories is not null)
        {
            mergedCategories = UnionPreserve(ExpandCategories(parent.PiiRedaction), ExpandCategories(child.PiiRedaction));
        }

        return new GuardsPolicy
        {
            GuardsSpec = "1.0",
            Issuer = parent.Issuer,
            Standard = parent.Standard,
            License = parent.License,
            Mode = parent.Mode == "enforce" || child.Mode == "enforce" ? "enforce" : "dry-run",
            Preset = child.Preset == "custom" ? "custom" : parent.Preset,
            AllowSubdirRelax = false,
            Boundaries = new GuardsBoundaries
            {
                Input = StricterAction(parent.Boundaries.Input, child.Boundaries.Input, TextBoundaryRank),
                ToolCall = StricterToolCall(parent.Boundaries.ToolCall, child.Boundaries.ToolCall),
                ToolOutput = StricterAction(parent.Boundaries.ToolOutput, child.Boundaries.ToolOutput, TextBoundaryRank),
                StreamOutput = StricterAction(parent.Boundaries.StreamOutput, child.Boundaries.StreamOutput, TextBoundaryRank),
                MemoryWrite = StricterAction(parent.Boundaries.MemoryWrite, child.Boundaries.MemoryWrite, MemoryWriteBoundaryRank),
            },
            PiiRedaction = new GuardsPiiRedaction
            {
                Enabled = parent.PiiRedaction.Enabled || child.PiiRedaction.Enabled,
                HoldbackChars = Math.Max(parent.PiiRedaction.HoldbackChars, child.PiiRedaction.HoldbackChars),
                MaxTokenChars = Math.Max(parent.PiiRedaction.MaxTokenChars, child.PiiRedaction.MaxTokenChars),
                MaxBlockChars = Math.Max(parent.PiiRedaction.MaxBlockChars, child.PiiRedaction.MaxBlockChars),
                CodeDiffImmunity = parent.PiiRedaction.CodeDiffImmunity && child.PiiRedaction.CodeDiffImmunity,
                Style = parent.PiiRedaction.Style,
                Presets = UnionPreserve(parent.PiiRedaction.Presets, child.PiiRedaction.Presets),
                Categories = mergedCategories,
                VaultEnabled = parent.PiiRedaction.VaultEnabled && child.PiiRedaction.VaultEnabled,
                VaultAllowTools = mergedVault,
                DenyPaths = UnionPreserve(parent.PiiRedaction.DenyPaths, child.PiiRedaction.DenyPaths),
                Allowlist = mergedAllowlist,
                Denylist = UnionPreserve(parent.PiiRedaction.Denylist, child.PiiRedaction.Denylist),
            },
            PremiseGuard = new GuardsPremiseGuard
            {
                Enabled = parent.PremiseGuard.Enabled || child.PremiseGuard.Enabled,
                CueGate = parent.PremiseGuard.CueGate && child.PremiseGuard.CueGate,
                MinConfidence = Math.Min(parent.PremiseGuard.MinConfidence, child.PremiseGuard.MinConfidence),
                Revisions = parent.PremiseGuard.Revisions == "deny" || child.PremiseGuard.Revisions == "deny" ? "deny" : "allow",
                FailOpen = parent.PremiseGuard.FailOpen && child.PremiseGuard.FailOpen,
            },
            Actions = MergeActionMaps(parent.Actions, child.Actions),
        };
    }

    private static Dictionary<string, GuardsActionRule> MergeActionMaps(
        Dictionary<string, GuardsActionRule> parentActions,
        Dictionary<string, GuardsActionRule> childActions)
    {
        var outMap = new Dictionary<string, GuardsActionRule>(StringComparer.Ordinal);
        var keys = UnionPreserve(parentActions.Keys, childActions.Keys);
        foreach (var k in keys)
        {
            if (ForbiddenKeys.Contains(k))
            {
                continue;
            }
            var hasP = parentActions.TryGetValue(k, out var pRule);
            var hasC = childActions.TryGetValue(k, out var cRule);
            if (hasP && !hasC && pRule is not null)
            {
                outMap[k] = pRule.Clone();
            }
            else if (!hasP && hasC && cRule is not null)
            {
                outMap[k] = cRule.Clone();
            }
            else if (pRule is not null && cRule is not null)
            {
                var pRank = ActionDecisionRank.GetValueOrDefault(pRule.Decision, 0);
                var cRank = ActionDecisionRank.GetValueOrDefault(cRule.Decision, 0);
                outMap[k] = new GuardsActionRule
                {
                    Decision = pRank >= cRank ? pRule.Decision : cRule.Decision,
                    Tools = UnionPreserve(pRule.Tools, cRule.Tools),
                    Commands = UnionPreserve(pRule.Commands, cRule.Commands),
                    Review = UnionPreserve(pRule.Review, cRule.Review),
                };
            }
        }
        return outMap;
    }

    public static bool MatchDenyPath(string filePath, IEnumerable<string> patterns)
    {
        if (string.IsNullOrEmpty(filePath) || patterns is null)
        {
            return false;
        }
        var norm = NormalizePosixPath(filePath);
        if (norm.Length == 0)
        {
            return false;
        }
        foreach (var rawPat in patterns)
        {
            if (string.IsNullOrWhiteSpace(rawPat))
            {
                continue;
            }
            var regex = GlobToRegex(rawPat);
            if (regex.IsMatch(norm))
            {
                return true;
            }
        }
        return false;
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
        private bool _drainingPrefixToken;

        public StreamRedactorState(GuardsPolicy policy)
        {
            _policy = policy;
            _pemActive = BuildActiveCategorySet(policy.PiiRedaction).Contains("PEM_PRIVATE_KEY");
            var rawMaxTok = policy.PiiRedaction.MaxTokenChars > 0 ? policy.PiiRedaction.MaxTokenChars : 2048;
            var configuredMaxTok = Math.Clamp(rawMaxTok, 64, 65536);
            var hb = policy.PiiRedaction.HoldbackChars > 0 ? policy.PiiRedaction.HoldbackChars : 256;
            foreach (var term in policy.PiiRedaction.Denylist)
            {
                if (term is null)
                {
                    continue;
                }
                var ceiling = Math.Min(65536, Math.Max(configuredMaxTok, term.Length));
                if (term.Length > hb && term.Length <= ceiling)
                {
                    hb = term.Length;
                }
            }
            // An allowed value can still grow into a denied identifier.
            foreach (var term in policy.PiiRedaction.Allowlist)
            {
                hb = Math.Max(hb, Math.Min(configuredMaxTok, term.Length));
            }
            _holdback = Math.Max(64, hb);
            _maxToken = Math.Max(_holdback, configuredMaxTok);
            _maxBlock = Math.Max(_maxToken, policy.PiiRedaction.MaxBlockChars > 0 ? policy.PiiRedaction.MaxBlockChars : 4096);
            if (policy.PiiRedaction.Style == "indexed-placeholder")
            {
                _counts = new Dictionary<string, int>(StringComparer.Ordinal);
            }
        }

        public string Push(string? chunk)
        {
            if (string.IsNullOrEmpty(chunk))
            {
                return string.Empty;
            }

            var incoming = chunk;
            if (_drainingPrefixToken)
            {
                var idx = 0;
                while (idx < incoming.Length && (IsAsciiWord(incoming[idx]) || incoming[idx] == '-'))
                {
                    idx++;
                }
                if (idx == incoming.Length)
                {
                    return string.Empty;
                }
                _drainingPrefixToken = false;
                incoming = incoming[idx..];
            }
            if (_drainingPem)
            {
                var combined = _pemDrainTail + incoming;
                var endMatch = FindValidPemEnd(combined, 0);
                if (!endMatch.Success)
                {
                    _pemDrainTail = combined.Length > 48 ? combined[^48..] : combined;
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
            if (_buf.Length <= _holdback)
            {
                return string.Empty;
            }

            var bufStr = _buf.ToString();
            var window = _leftContext + bufStr;
            var baseOffset = _leftContext.Length;
            var (allMatches, immuneSpans) = ScanSpans(window, _policy);

            var bufMatches = new List<DetectedSpan>();
            foreach (var m in allMatches)
            {
                if (m.Start >= baseOffset)
                {
                    bufMatches.Add(m);
                }
            }

            var safeCut = Math.Max(0, bufStr.Length - _holdback);

            // Hold open PEM private key block until END footer, or fail closed into drain mode past maxBlockChars.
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
                        if (window.Length - bStart > _maxBlock)
                        {
                            var prefixLen = bStart - baseOffset;
                            var outSb = new StringBuilder();
                            if (prefixLen > 0)
                            {
                                outSb.Append(RenderPrefix(bufStr, prefixLen, bufMatches, baseOffset));
                                var combinedLeft = _leftContext + bufStr[..prefixLen];
                                _leftContext = combinedLeft.Length > _leftLimit ? combinedLeft[^_leftLimit..] : combinedLeft;
                            }
                            outSb.Append(FormatTag(new DetectedSpan("PEM_PRIVATE_KEY", true, bStart, window.Length), "PEM_PRIVATE_KEY", _policy.PiiRedaction.Style, _counts));
                            var afterBegin = window[bEnd..];
                            _pemDrainTail = afterBegin.Length > 48 ? afterBegin[^48..] : afterBegin;
                            _drainingPem = true;
                            _buf.Clear();
                            return outSb.ToString();
                        }
                        safeCut = Math.Min(safeCut, bStart - baseOffset);
                    }
                    pemSearchPos = bEnd;
                }
            }

            // Fail closed on oversized denylist prefix tokens reaching _maxToken, or hold matches touching end of buffer.
            foreach (var m in bufMatches)
            {
                if (m.End == window.Length)
                {
                    if (m.Category == "CUSTOM_DENYLIST" && m.IsPrefix && m.End - m.Start >= _maxToken)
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
                        _drainingPrefixToken = true;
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
            if (pqCli.Success && pqCli.Index >= baseOffset && pqCli.Length <= 320)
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
            var pJwt = PendingJwtRegex.Match(window);
            if (pJwt.Success && pJwt.Groups[1].Index >= baseOffset && pJwt.Groups[1].Length <= 2048)
            {
                safeCut = Math.Min(safeCut, pJwt.Groups[1].Index - baseOffset);
            }

            // Retreat to whitespace within 64 chars (or up to _maxToken for unfinished @ / :// tokens at buffer tail).
            if (safeCut > 0 && safeCut < bufStr.Length && !IsStreamSpace(bufStr[safeCut - 1]) && !IsStreamSpace(bufStr[safeCut]))
            {
                var tokStart = safeCut;
                while (tokStart > 0 && !IsStreamSpace(bufStr[tokStart - 1]) && safeCut - tokStart < _maxToken)
                {
                    tokStart--;
                }
                if (safeCut - tokStart <= 64 && (tokStart == 0 || IsStreamSpace(bufStr[tokStart - 1])))
                {
                    safeCut = tokStart;
                }
                else
                {
                    var tokEnd = safeCut;
                    while (tokEnd < bufStr.Length && !IsStreamSpace(bufStr[tokEnd]) && tokEnd - tokStart < _maxToken)
                    {
                        tokEnd++;
                    }
                    if (tokEnd == bufStr.Length && tokEnd - tokStart < _maxToken && (tokStart == 0 || IsStreamSpace(bufStr[tokStart - 1])))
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
            if (_drainingPem || _drainingPrefixToken)
            {
                _drainingPem = false;
                _drainingPrefixToken = false;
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

    private readonly record struct DetectedSpan(string Category, bool IsSecret, int Start, int End, bool IsPrefix = false);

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
                new Regex(@"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", NonBt),
                0,
                0,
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
                "ENV_SECRET_ASSIGNMENT",
                true,
                false,
                new Regex(@"((?:[A-Z0-9_]+_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET))[ \t]*=[ \t]*""([A-Za-z0-9_./+=-]+)""", NonBt),
                1,
                2,
                IsWordBoundaryLeft,
                null,
                static (val, _, m) => m.Groups[1].Length <= 56 && IsValidEnvSecretValue(val)),
            new(
                "ENV_SECRET_ASSIGNMENT",
                true,
                false,
                new Regex(@"((?:[A-Z0-9_]+_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET))[ \t]*=[ \t]*'([A-Za-z0-9_./+=-]+)'", NonBt),
                1,
                2,
                IsWordBoundaryLeft,
                null,
                static (val, _, m) => m.Groups[1].Length <= 56 && IsValidEnvSecretValue(val)),
            new(
                "ENV_SECRET_ASSIGNMENT",
                true,
                false,
                new Regex(@"((?:[A-Z0-9_]+_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET))[ \t]*=[ \t]*([A-Za-z0-9_./+=-]+)", NonBt),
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
                new Regex(@"(--(?:password|passwd|passphrase|pwd))(?:=|[ \t]+)""([^""\r\n]+)""", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, _) => IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"(--(?:password|passwd|passphrase|pwd))(?:=|[ \t]+)'([^'\r\n]+)'", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, _) => IsValidPasswordValue(val)),
            new(
                "PASSWORD",
                true,
                false,
                new Regex(@"(--(?:password|passwd|passphrase|pwd))(?:=|[ \t]+)([^ \t\r\n'""`;|&<>]+)", NonBtCI),
                1,
                2,
                IsCliFlagLeft,
                null,
                static (val, _, _) => IsValidPasswordValue(val)),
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
                int matchEnd;
                if (em.Success && em.Index - bEnd >= 1 && em.Index - bEnd <= 16384)
                {
                    matchEnd = em.Index + em.Length;
                }
                else if (!em.Success && text.Length - bEnd <= 16384)
                {
                    matchEnd = text.Length;
                }
                else
                {
                    pos = bEnd;
                    continue;
                }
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
            if (!activeCategories.Contains(rule.Category))
            {
                if (!(rule.Category == "PASSWORD" && activeCategories.Contains("ENV_SECRET_ASSIGNMENT")))
                {
                    continue;
                }
            }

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
                candidates.Add(new DetectedSpan(rule.Category, rule.IsSecret, vg.Index, vg.Index + vg.Length));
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
                        candidates.Add(new DetectedSpan("CUSTOM_DENYLIST", true, idx, end, isPrefix));
                    }
                    pos = end > idx ? end : idx + 1;
                }
            }
        }

        if (candidates.Count == 0)
        {
            return (candidates, immune);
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
            && parts[0].Length >= 10 && parts[0].Length <= 512
            && parts[1].Length >= 10 && parts[1].Length <= 1024
            && parts[2].Length >= 10 && parts[2].Length <= 512;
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

    private static bool IsValidEnvSecretValue(string val)
    {
        if (val.Length < 12 || val.Length > 256)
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
        if (string.IsNullOrEmpty(key))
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
    private static bool IsPasswordKeyLeft(string s, int idx) => idx <= 0 || (!IsAsciiWord(s[idx - 1]) && s[idx - 1] != '-' && s[idx - 1] != '?' && s[idx - 1] != '&');
    private static bool IsCliFlagLeft(string s, int idx) => idx <= 0 || IsStreamSpace(s[idx - 1]) || s[idx - 1] is '\'' or '"' or '(';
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
        // A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
        // the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
        // again changes nothing.
        var norm = pattern.Replace('\\', '/');
        if (norm.StartsWith("./", StringComparison.Ordinal))
        {
            while (norm.StartsWith("./", StringComparison.Ordinal)) norm = norm[2..];
            norm = "/" + norm;
        }
        var folder = norm.Length > 1 && norm.EndsWith('/');
        if (norm.Length > 0 && !(folder ? norm[..^1] : norm).Contains('/')) norm = "**/" + norm;
        if (folder) norm += "**";
        norm = norm.TrimStart('/');
        return norm.Contains('/') ? norm : "/" + norm;
    }

    private static Regex GlobToRegex(string pattern)
    {
        var norm = NormalizeDenyPattern(pattern.Trim()).TrimStart('/');
        var sb = new StringBuilder("^");
        var i = 0;
        var n = norm.Length;
        while (i < n)
        {
            if (i + 3 <= n && norm.AsSpan(i, 3).SequenceEqual("**/"))
            {
                sb.Append("(?:.*/)?");
                i += 3;
            }
            else if (i + 2 <= n && norm.AsSpan(i, 2).SequenceEqual("**"))
            {
                sb.Append(".*");
                i += 2;
            }
            else if (norm[i] == '*')
            {
                sb.Append("[^/]*");
                i++;
            }
            else if (norm[i] == '?')
            {
                sb.Append("[^/]");
                i++;
            }
            else
            {
                sb.Append(Regex.Escape(norm[i].ToString()));
                i++;
            }
        }
        sb.Append('$');
        return new Regex(sb.ToString(), NonBtCI | RegexOptions.Singleline);
    }

    private static List<string> UnionPreserve(IEnumerable<string> first, IEnumerable<string> second)
    {
        var outList = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in first)
        {
            if (seen.Add(s)) outList.Add(s);
        }
        foreach (var s in second)
        {
            if (seen.Add(s)) outList.Add(s);
        }
        return outList;
    }

    private static string StricterAction(string a, string b, Dictionary<string, int> rank)
    {
        var ra = rank.TryGetValue(a, out var va) ? va : 0;
        var rb = rank.TryGetValue(b, out var vb) ? vb : 0;
        return ra >= rb ? a : b;
    }

    private static string StricterToolCall(string a, string b)
    {
        if ((a == "block_secrets" && b == "redact") || (a == "redact" && b == "block_secrets"))
        {
            return "block";
        }
        return StricterAction(a, b, ToolCallBoundaryRank);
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
                b.MemoryWrite = action;
                break;
        }
    }

    private static List<string> ParseOrBeginList(
        string rawVal,
        string key,
        int lineNo,
        out List<string>? activeList,
        out string? activeListOwner)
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
            ValidateListElement(key, item, lineNo);
        }
        return parsed;
    }

    private static void ValidateListElement(string key, string value, int lineNo)
    {
        if (key == "presets" && !ValidPresets.Contains(value))
        {
            throw new GuardsPolicyParseException($"Unknown pii_redaction preset '{value}'", lineNo);
        }
        if (key == "categories" && !AllCategories.Contains(value))
        {
            throw new GuardsPolicyParseException($"Unknown pii_redaction category '{value}'", lineNo);
        }
        if (key == "deny_paths" && string.IsNullOrWhiteSpace(value))
        {
            throw new GuardsPolicyParseException("deny_paths entries must not be empty", lineNo);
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

    private static string StripInlineComment(string raw)
    {
        var inSingle = false;
        var inDouble = false;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (inSingle)
            {
                if (c == '\'')
                {
                    if (i + 1 < raw.Length && raw[i + 1] == '\'')
                    {
                        i++;
                    }
                    else
                    {
                        inSingle = false;
                    }
                }
            }
            else if (inDouble)
            {
                if (c == '\\')
                {
                    i++;
                }
                else if (c == '"')
                {
                    inDouble = false;
                }
            }
            else
            {
                if (c == '\'')
                {
                    inSingle = true;
                }
                else if (c == '"')
                {
                    inDouble = true;
                }
                else if (c == '#' && (i == 0 || raw[i - 1] == ' ' || raw[i - 1] == '\t'))
                {
                    return raw[..i].TrimEnd();
                }
            }
        }
        return raw.TrimEnd();
    }

    private static int FindKeyColon(string line)
    {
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
                if (c == '\'') inSingle = true;
                else if (c == '"') inDouble = true;
                else if (c == ':' && (i + 1 == line.Length || line[i + 1] == ' ' || line[i + 1] == '\t'))
                {
                    return i;
                }
            }
        }
        return -1;
    }

    private static string UnquoteKeyIfNeeded(string rawKey, int lineNo)
    {
        if (rawKey.Length >= 2 && ((rawKey[0] == '"' && rawKey[^1] == '"') || (rawKey[0] == '\'' && rawKey[^1] == '\'')))
        {
            return ParseYamlString(rawKey, lineNo);
        }
        return rawKey;
    }

    private static bool ParseYamlBool(string raw, string key, int lineNo)
    {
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
                    sb.Append(raw[i] switch
                    {
                        '"' => '"',
                        '\\' => '\\',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '/' => '/',
                        _ => raw[i],
                    });
                }
                else
                {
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
            return raw[1..^1].Replace("''", "'", StringComparison.Ordinal);
        }
        return raw;
    }

    private static readonly Regex NonStringPattern = new(
        @"^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^""'].*:(?:[ \t]|$)",
        NonBtCI);

    private static string ParseListString(string raw, int lineNo, string key)
    {
        if (key != "deny_paths") return ParseYamlString(raw, lineNo);
        if (NonStringPattern.IsMatch(raw))
        {
            throw new GuardsPolicyParseException("Each deny_paths entry must be a string", lineNo);
        }
        return NormalizeDenyPattern(ParseYamlString(raw, lineNo));
    }

    private static List<string> ParseInlineList(string raw, int lineNo, string key = "")
    {
        if (raw.Length < 2 || raw[0] != '[' || raw[^1] != ']')
        {
            throw new GuardsPolicyParseException($"Expected YAML inline list '[...]', got '{raw}'", lineNo);
        }
        var inner = raw[1..^1].Trim();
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
                var part = inner[tokenStart..i].Trim();
                if (part.Length > 0)
                {
                    result.Add(ParseListString(part, lineNo, key));
                }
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
                if (c == '\'') inSingle = true;
                else if (c == '"') inDouble = true;
                else if (c == ',')
                {
                    var part = inner[tokenStart..i].Trim();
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

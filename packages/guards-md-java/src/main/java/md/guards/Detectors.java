package md.guards;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic Tier-0 secret and structured PII detector table, validators, and tag formatter.
 *
 * <p>Follows GUARDS.md cross-language regex portability rules: explicit ASCII character classes
 * ({@code [0-9]}, {@code [A-Za-z0-9_]}) and explicit ASCII word-boundary lookarounds, without
 * {@code \d}, {@code \w}, or {@code \b}.
 */
final class Detectors {

    private Detectors() {}

    /** Explicit ASCII word boundary equivalent to ASCII {@code \b} on every JDK version. */
    static final String WB =
            "(?:(?<=[A-Za-z0-9_])(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]))";

    private static final String WS = " \\t\\r\\n\\u000B\\f";

    static final String DOC_STRIPE = String.join("_", "sk", "test", "4eC39HqLyjWDarjtT1zdp7dc");
    static final String DOC_AWS = "AKIA" + "IOSFODNN7EXAMPLE";

    static final Pattern PEM_BEGIN_RE =
            Pattern.compile("-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----");
    static final Pattern PEM_END_RE =
            Pattern.compile("-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----");
    static final Pattern PENDING_JWT_RE =
            Pattern.compile(
                    "(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\\.[A-Za-z0-9_-]{0,15})?)?)?\\z");
    static final Pattern AFTER_BEARER_RE =
            Pattern.compile("(?<![A-Za-z0-9_])(?:Bearer|Basic)[ \\t]{1,8}\\z");
    static final Pattern AFTER_SECRET_RE =
            Pattern.compile(
                    "(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)"
                            + "[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?\\z");
    static final Pattern PENDING_URI_RE =
            Pattern.compile(
                    "(?:^|["
                            + WS
                            + "\"'`(=,])((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?)://[^"
                            + WS
                            + "'\"]*)$",
                    Pattern.CASE_INSENSITIVE);

    static final Pattern ANSI_SGR_RE = Pattern.compile("\\u001B\\[[0-9;]*m");
    static final Pattern PARTIAL_ANSI_RE = Pattern.compile("\\u001B(?:\\[[0-9;]*)?$");

    private static final Pattern SYNTH_RE =
            Pattern.compile(
                    "^(?:YOUR[_-]?API[_-]?KEY|YOUR[_-]?SECRET(?:[_-]?KEY)?|YOUR[_-]?TOKEN|sk-test-example-0000|REPLACE[_-]?ME|"
                            + Pattern.quote(DOC_STRIPE)
                            + "|"
                            + Pattern.quote(DOC_AWS)
                            + "|process\\.env\\.[A-Za-z0-9_.]+)$",
                    Pattern.CASE_INSENSITIVE);

    private static final Pattern CODE_EXPR_VALUE_RE =
            Pattern.compile(
                    "^(?:process\\.env|import\\.meta\\.env|os\\.environ|os\\.getenv|system\\.getenv|std::env|\\$\\{?[A-Za-z_]|<[A-Za-z_]|https?://|(?:await|return|typeof|new)[ \\t\\r\\n(]|[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$][A-Za-z0-9_$]*)++(?=$|[ \\t]*[;,)\\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\\()",
                    Pattern.CASE_INSENSITIVE);

    private static final Pattern SCREAMING_ENV_KEY_RE =
            Pattern.compile("^[A-Z0-9_]*[A-Z][A-Z0-9_]*$");

    private static final Pattern SCREAMING_CODE_REF_RE =
            Pattern.compile(
                    "^(?:process\\.env\\.|import\\.meta\\.env\\.|os\\.environ|os\\.getenv\\(|std::env::|system\\.getenv\\()",
                    Pattern.CASE_INSENSITIVE);

    static final Pattern PENDING_PWD_P1_RE =
            Pattern.compile(
                    "(?<![A-Za-z0-9_.?&-])([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$",
                    Pattern.CASE_INSENSITIVE);

    private static final String PASSWORD_FLAG =
            "(?<![^ \\t\\r\\n'\"(`])(?:--(?!(?:no|without|skip|disable|enable|prompt|ask)[-_.])"
                    + "(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \\t]{1,8})"
                    + "|-D[A-Za-z0-9_.-]{1,48}\\.(?:password|passwd|passphrase|pwd)=)";

    static final Pattern PENDING_PWD_P2A_RE =
            Pattern.compile(
                    PASSWORD_FLAG + "(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$",
                    Pattern.CASE_INSENSITIVE);

    static final Pattern PENDING_PWD_P2B_RE =
            Pattern.compile("(?<=[ \\t])-p(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$");

    private static final String PWD_PREFIX_ALT =
            "(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)";
    private static final Pattern MYSQL_CUE_RE =
            Pattern.compile(
                    WB + "(?:mysql|mysqldump|mysqladmin|mariadb)" + WB, Pattern.CASE_INSENSITIVE);
    private static final Pattern PWD_CAMEL_KEY_RE =
            Pattern.compile("^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$");
    private static final Pattern PWD_SHORT_LOWER_RE =
            Pattern.compile("^" + PWD_PREFIX_ALT + "[_.-]pwd$");
    private static final Pattern PWD_SHORT_CAMEL_RE =
            Pattern.compile("^" + PWD_PREFIX_ALT + "Pwd$");
    private static final Pattern PWD_RUST_PATH_RE =
            Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+");
    private static final Pattern PWD_CAMEL_VAL_RE =
            Pattern.compile("^[a-z]+(?:[A-Z][a-z]+)+$");

    private static final Set<String> PASSWORD_REJECT_LOWER =
            Set.of(
                    "your_password",
                    "your-password",
                    "yourpassword",
                    "your_passwd",
                    "your-passwd",
                    "your_passphrase",
                    "your-passphrase",
                    "example_password",
                    "dummy_password",
                    "sample_password",
                    "change_me_placeholder",
                    "replace_me",
                    "replace-me",
                    "current-password",
                    "new-password",
                    "one-time-code",
                    "redacted",
                    "password",
                    "passphrase",
                    "passwd",
                    "secret",
                    "string",
                    "str",
                    "int",
                    "integer",
                    "float",
                    "number",
                    "bool",
                    "boolean",
                    "bytes",
                    "byte",
                    "char",
                    "varchar",
                    "text",
                    "json",
                    "jsonb",
                    "uuid",
                    "object",
                    "any",
                    "unknown",
                    "never",
                    "void",
                    "nil",
                    "none",
                    "null",
                    "undefined",
                    "true",
                    "false",
                    "optional",
                    "required",
                    "hidden",
                    "masked",
                    "encrypted",
                    "hashed");

    private static final Pattern SSN_CUE_RE =
            Pattern.compile(
                    WB + "(?:ssn|social[ \\t]+security(?:[ \\t]+number)?)" + WB + "[ \\t:=#-]{0,12}$",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern TWILIO_CUE_RE =
            Pattern.compile(WB + "twilio" + WB, Pattern.CASE_INSENSITIVE);
    private static final Pattern ROUTING_CUE_RE =
            Pattern.compile(WB + "(?:routing|aba|rtn|wire|ach|bank)" + WB, Pattern.CASE_INSENSITIVE);
    private static final Pattern EIN_CUE_RE =
            Pattern.compile(
                    WB
                            + "(?:ein|tin|tax["
                            + WS
                            + "]*id|employer["
                            + WS
                            + "]*id|fein)"
                            + WB,
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern NPI_CUE_RE =
            Pattern.compile(
                    WB + "(?:npi|provider[" + WS + "]*(?:id|number|#))" + WB,
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern EMAIL_EXAMPLE_RE =
            Pattern.compile(
                    "@(?:example\\.(?:com|org|net)|localhost|test\\.local)$",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern EMAIL_ASSET_RE =
            Pattern.compile(
                    "@[1-4]x\\.(?:png|jpg|jpeg|svg|webp|gif)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern THREE_GROUPS_RE =
            Pattern.compile("[0-9]{3}[ \\t][0-9]{3}[ \\t][0-9]{4}");
    private static final Pattern NON_BMP_RE = Pattern.compile("[\\x{10000}-\\x{10ffff}]");
    private static final Pattern PHONE_CUE_RE =
            Pattern.compile(
                    WB + "(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)"
                            + WB + "[^\\n]{0,24}\\z|"
                            + WB + "(?:text|number)" + WB + "[ \\t:#.]{0,3}\\z",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern AMBIGUOUS_STREET_RE =
            Pattern.compile(WB + "(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)" + WB);
    private static final Pattern NOT_STREET_RE =
            Pattern.compile(
                    "[ \\t][a-z]|^[0-9]+[ \\t]+[KMGTPkmgtp][Ii]?[Bb]" + WB
                            + "|" + WB + "(?:Google|Hard|USB|Flash|External|Shared|Network)[ \\t]+Drive" + WB);
    private static final Pattern FOUR_DIGITS_RE = Pattern.compile("[0-9]{4,}");
    private static final Pattern CRYPTO_CUE_RE =
            Pattern.compile(
                    WB + "(?:eth|ethereum|wallet|address|crypto|usdc|usdt)" + WB,
                    Pattern.CASE_INSENSITIVE);

    private static final List<Pattern> IMMUNE_PATTERNS =
            List.of(
                    Pattern.compile(
                            WB
                                    + "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
                                    + WB,
                            Pattern.CASE_INSENSITIVE),
                    Pattern.compile(
                            WB + "sha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}(?![A-Za-z0-9+/=])"),
                    Pattern.compile(
                            WB
                                    + "(?:index [0-9a-f]{7,64}\\.\\.[0-9a-f]{7,64}(?: [0-9]{6})?|commit [0-9a-f]{40})"
                                    + WB,
                            Pattern.CASE_INSENSITIVE),
                    Pattern.compile(
                            "@@ -[0-9]{1,7}(?:,[0-9]{1,7})? \\+[0-9]{1,7}(?:,[0-9]{1,7})? @@"),
                    Pattern.compile(
                            "(?<![.0-9])(?:v|\\^|~|@)?[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.0-9])"),
                    Pattern.compile("(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})" + WB),
                    Pattern.compile(
                            WB
                                    + "(?:127\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
                                    + "|0\\.0\\.0\\.0"
                                    + "|192\\.0\\.2\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
                                    + "|198\\.51\\.100\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])"
                                    + "|203\\.0\\.113\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9]))"
                                    + WB),
                    Pattern.compile(
                            WB
                                    + "(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|"
                                    + Pattern.quote(DOC_STRIPE)
                                    + "|"
                                    + Pattern.quote(DOC_AWS)
                                    + ")"
                                    + WB));

    private static final Map<String, Integer> IBAN_COUNTRY_LENGTHS = buildIbanLengths();
    private static final Set<String> VALID_EIN_PREFIXES =
            Set.of(
                    "01", "02", "03", "04", "05", "06", "10", "11", "12", "13", "14", "15", "16",
                    "20", "21", "22", "23", "24", "25", "26", "27", "30", "32", "33", "34", "35",
                    "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
                    "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62",
                    "63", "64", "65", "66", "67", "68", "71", "72", "73", "74", "75", "76", "77",
                    "80", "81", "82", "83", "84", "85", "86", "87", "88", "90", "91", "92", "93",
                    "94", "95", "98", "99");

    @FunctionalInterface
    interface Validator {
        boolean validate(String matchValue, String fullText, int start);

        default boolean validate(
                String matchValue, String fullText, int start, Matcher matcher) {
            return validate(matchValue, fullText, start);
        }
    }

    @FunctionalInterface
    interface MatcherValidator extends Validator {
        @Override
        default boolean validate(String matchValue, String fullText, int start) {
            return false;
        }

        @Override
        boolean validate(String matchValue, String fullText, int start, Matcher matcher);
    }

    record Rule(
            String category,
            boolean isSecret,
            boolean postStage,
            Pattern pattern,
            int valueGroup,
            Validator validator) {}

    record Span(int start, int end) {}

    record Hit(String category, boolean isSecret, int start, int end, boolean isPrefix) {}

    record ScanResult(List<Hit> hits, List<Span> immuneSpans) {}

    record ScanOptions(
            boolean enabled,
            Set<String> categories,
            boolean codeDiffImmunity,
            String style,
            Set<String> allowlist,
            List<String> denylist) {

        static final ScanOptions DEFAULT =
                new ScanOptions(true, null, true, "placeholder", Set.of(), List.of());

        static ScanOptions fromPolicy(GuardsPolicy policy) {
            if (policy == null) {
                return DEFAULT;
            }
            GuardsPolicy.PiiRedaction pr = policy.piiRedaction();
            Set<String> cats = new LinkedHashSet<>(pr.effectiveCategories());
            if (cats.contains("ENV_SECRET_ASSIGNMENT")) {
                cats.add("PASSWORD");
            }
            Set<String> allow =
                    pr.allowlist().isEmpty() ? Set.of() : new HashSet<>(pr.allowlist());
            return new ScanOptions(
                    pr.enabled(),
                    cats,
                    pr.codeDiffImmunity(),
                    pr.style(),
                    allow,
                    pr.denylist());
        }
    }

    static final List<Rule> RULES = buildRules();

    private static List<Rule> buildRules() {
        List<Rule> r = new ArrayList<>();

        r.add(
                new Rule(
                        "ANTHROPIC_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]{24,160}"
                                        + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "OPENAI_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}"
                                        + WB
                                        + "|"
                                        + WB
                                        + "sk-[A-Za-z0-9]{40,64}"
                                        + WB),
                        0,
                        (m, f, s) -> !SYNTH_RE.matcher(m).find()));
        r.add(
                new Rule(
                        "GITHUB_PAT",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})"
                                        + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "AWS_KEY",
                        true,
                        false,
                        Pattern.compile(WB + "(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}" + WB),
                        0,
                        (m, f, s) -> !m.equals(DOC_AWS)));
        r.add(
                new Rule(
                        "AWS_KEY",
                        true,
                        false,
                        Pattern.compile(
                                "[\"']?"
                                        + WB
                                        + "(?:aws_secret_access_key|aws_session_token|SecretAccessKey)"
                                        + WB
                                        + "[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?([A-Za-z0-9+/=_-]{24,512})[\"']?",
                                Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> isValidEnvSecretValue(m)));
        r.add(
                new Rule(
                        "GCP_API_KEY",
                        true,
                        false,
                        Pattern.compile(WB + "AIza[0-9A-Za-z_-]{35}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "STRIPE_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}"
                                        + WB),
                        0,
                        (m, f, s) -> !m.equals(DOC_STRIPE)));
        r.add(
                new Rule(
                        "SLACK_TOKEN",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "xox[abprs]-[0-9A-Za-z-]{16,120}"
                                        + WB
                                        + "|https://hooks\\.slack\\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40}"
                                        + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "NPM_TOKEN",
                        true,
                        false,
                        Pattern.compile(WB + "npm_[A-Za-z0-9]{30,60}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "SENDGRID_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB + "SG\\.[A-Za-z0-9_-]{16,40}\\.[A-Za-z0-9_-]{30,64}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "HUGGINGFACE_TOKEN",
                        true,
                        false,
                        Pattern.compile(WB + "hf_[A-Za-z0-9]{24,64}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "DOCKER_PAT",
                        true,
                        false,
                        Pattern.compile(WB + "dckr_pat_[A-Za-z0-9_-]{24,64}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "DIGITALOCEAN_TOKEN",
                        true,
                        false,
                        Pattern.compile(WB + "dop_v1_[a-f0-9]{64}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "TWILIO_KEY",
                        true,
                        false,
                        Pattern.compile(WB + "SK[0-9a-f]{32}" + WB),
                        0,
                        (m, f, s) -> {
                            int lo = CodePoints.stepBack(f, s, 48);
                            int hi = CodePoints.stepForward(f, s, 48);
                            return TWILIO_CUE_RE.matcher(f.substring(lo, hi)).find();
                        }));
        r.add(
                new Rule(
                        "DATABASE_URI",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|https?)://[^:"
                                        + WS
                                        + "'\"/@]{1,64}:[^"
                                        + WS
                                        + "'\"/@]{8,128}@[^"
                                        + WS
                                        + "'\"`<>]{3,200}",
                                Pattern.CASE_INSENSITIVE),
                        0,
                        null));
        r.add(
                new Rule(
                        "JWT_BEARER",
                        true,
                        false,
                        Pattern.compile(
                                "(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,8192}\\.eyJ[A-Za-z0-9_-]{6,16384}\\.[A-Za-z0-9_-]{16,}"),
                        0,
                        null));
        r.add(
                new Rule(
                        "API_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "(?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})"
                                        + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "API_KEY",
                        true,
                        false,
                        Pattern.compile(
                                WB
                                        + "(?:Bearer|Basic)[ \\t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9_~+/=-])"),
                        1,
                        (m, f, s) -> isValidEnvSecretValue(m)));
        r.add(
                new Rule(
                        "ENV_SECRET_ASSIGNMENT",
                        true,
                        false,
                        Pattern.compile(
                                "[\"']?"
                                        + WB
                                        + "[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)"
                                        + WB
                                        + "[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?([^"
                                        + WS
                                        + "'\"`,;]{12,})[\"']?"),
                        1,
                        (m, f, s) -> isValidEnvSecretValue(m)));
        String pwdKvPrefix =
                "(?<![A-Za-z0-9_.?&-])([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}";
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(pwdKvPrefix + "\"([^\"\\r\\n]{8,512})\"", Pattern.CASE_INSENSITIVE),
                        2,
                        (MatcherValidator) Detectors::validatePasswordKv));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(pwdKvPrefix + "'([^'\\r\\n]{8,512})'", Pattern.CASE_INSENSITIVE),
                        2,
                        (MatcherValidator) Detectors::validatePasswordKv));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(
                                pwdKvPrefix + "([^" + WS + "'\"`,;]{8,512})",
                                Pattern.CASE_INSENSITIVE),
                        2,
                        (MatcherValidator) Detectors::validatePasswordKv));

        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(PASSWORD_FLAG + "\"([^\"\\r\\n]{8,256})\"", Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> isValidPasswordValue(m, isQuotedAt(f, s), false)));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(PASSWORD_FLAG + "'([^'\\r\\n]{8,256})'", Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> isValidPasswordValue(m, isQuotedAt(f, s), false)));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(
                                PASSWORD_FLAG + "([^" + WS + "'\"`;|&<>-][^" + WS
                                        + "'\"`;|&<>]{7,255})(?![^" + WS + "'\"`;|&<>])",
                                Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> isValidPasswordValue(m, isQuotedAt(f, s), false)));

        MatcherValidator mysqlValidator =
                (m, f, s, mr) -> {
                    int cp = CodePoints.count(m);
                    if (cp < 8 || cp > 128) {
                        return false;
                    }
                    int flagStart = mr.start();
                    int lo = CodePoints.stepBack(f, flagStart, 64);
                    if (!MYSQL_CUE_RE.matcher(f.substring(lo, flagStart)).find()) {
                        return false;
                    }
                    return isValidPasswordValue(m, isQuotedAt(f, s), false);
                };
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile("(?<=[ \\t])-p\"([^\"\\r\\n]{8,256})\""),
                        1,
                        mysqlValidator));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile("(?<=[ \\t])-p'([^'\\r\\n]{8,256})'"),
                        1,
                        mysqlValidator));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(
                                "(?<=[ \\t])-p([^"
                                        + WS
                                        + "'\"`;|&<>-][^"
                                        + WS
                                        + "'\"`;|&<>]{7,255})"),
                        1,
                        mysqlValidator));
        r.add(
                new Rule(
                        "PASSWORD",
                        true,
                        false,
                        Pattern.compile(
                                "[?&](?:password|passwd|passphrase|pwd)=([^&#"
                                        + WS
                                        + "'\"`<>]{8,256})",
                                Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> {
                            int cp = CodePoints.count(m);
                            return cp >= 8 && cp <= 128 && isValidPasswordValue(m, false, false);
                        }));

        // Structured PII detectors (post-immunity stage)
        r.add(
                new Rule(
                        "CREDIT_CARD",
                        false,
                        true,
                        Pattern.compile(
                                "(?<![.0-9A-Za-z_-])(?:[0-9][ -]?){13,18}[0-9](?![.0-9A-Za-z_-])"),
                        0,
                        (m, f, s) -> {
                            String digits = stripNonAsciiDigits(m);
                            if (digits.length() == 13
                                    && digits.charAt(0) == '1'
                                    && digits.charAt(1) >= '6'
                                    && digits.charAt(1) <= '9') {
                                return false;
                            }
                            return isValidLuhn(digits);
                        }));
        r.add(
                new Rule(
                        "IBAN",
                        false,
                        true,
                        Pattern.compile(WB + "[A-Z]{2}[0-9]{2}(?=[A-Z0-9 ]{11})"),
                        0,
                        null));
        r.add(
                new Rule(
                        "ROUTING_NUMBER",
                        false,
                        true,
                        Pattern.compile("(?<![0-9])([0-9]{9})(?![0-9])"),
                        0,
                        (m, f, s) -> {
                            int lo = CodePoints.stepBack(f, s, 36);
                            return ROUTING_CUE_RE.matcher(f.substring(lo, s)).find()
                                    && isValidAba(m);
                        }));
        r.add(
                new Rule(
                        "TIN_EIN",
                        false,
                        true,
                        Pattern.compile(WB + "([0-9]{2}-[0-9]{7})" + WB),
                        0,
                        (m, f, s) -> {
                            if (!VALID_EIN_PREFIXES.contains(m.substring(0, 2))) {
                                return false;
                            }
                            int lo = CodePoints.stepBack(f, s, 48);
                            return EIN_CUE_RE.matcher(f.substring(lo, s)).find();
                        }));
        r.add(
                new Rule(
                        "NPI",
                        false,
                        true,
                        Pattern.compile("(?<![0-9])([12][0-9]{9})(?![0-9])"),
                        0,
                        (m, f, s) -> {
                            int lo = CodePoints.stepBack(f, s, 32);
                            return NPI_CUE_RE.matcher(f.substring(lo, s)).find() && isValidNpi(m);
                        }));
        r.add(
                new Rule(
                        "MRN",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "(?:mrn|medical[ \\t]+record(?:[ \\t]+number|[ \\t]+id)?|patient[ \\t]+id)[ \\t]{0,4}[:#-]?[ \\t]{0,8}([A-Z]{0,3}[0-9]{5,12})"
                                        + WB,
                                Pattern.CASE_INSENSITIVE),
                        1,
                        null));
        r.add(
                new Rule(
                        "SSN",
                        false,
                        true,
                        Pattern.compile(
                                "(?<![0-9A-Za-z-])(?:[0-9]{3}[-"
                                        + WS
                                        + "][0-9]{2}[-"
                                        + WS
                                        + "][0-9]{4}|[0-9]{9})(?![0-9A-Za-z-])"),
                        0,
                        Detectors::isValidSsn));
        r.add(
                new Rule(
                        "EMAIL",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){0,6}\\.[A-Za-z]{2,16}"
                                        + WB),
                        0,
                        (m, f, s) -> {
                            if (EMAIL_EXAMPLE_RE.matcher(m).find()) {
                                return false;
                            }
                            if (m.regionMatches(true, 0, "git@", 0, 4)) {
                                char nextCh =
                                        s + m.length() < f.length()
                                                ? f.charAt(s + m.length())
                                                : '\0';
                                if (nextCh == ':'
                                        || (nextCh == '/' && s >= 6
                                                && f.regionMatches(true, s - 6, "ssh://", 0, 6))) {
                                    return false;
                                }
                            }
                            return !EMAIL_ASSET_RE.matcher(m).find();
                        }));
        r.add(
                new Rule(
                        "PHONE",
                        false,
                        true,
                        Pattern.compile(
                                "(?<![0-9])(?:\\+?1[-."
                                        + WS
                                        + "]?)?(?:\\([2-9][0-9]{2}\\)|[2-9][0-9]{2})[-. \\t][2-9][0-9]{2}[-. \\t][0-9]{4}(?![0-9])"),
                        0,
                        (m, f, s) -> {
                            if (!THREE_GROUPS_RE.matcher(m).matches()) {
                                return true;
                            }
                            // The pattern counts a surrogate pair as one character. JavaScript counts two.
                            String left = f.substring(Math.max(0, s - 40), s);
                            return PHONE_CUE_RE.matcher(NON_BMP_RE.matcher(left).replaceAll("!!")).find();
                        }));
        r.add(
                new Rule(
                        "IP_ADDRESS",
                        false,
                        true,
                        Pattern.compile(
                                "(?<![.0-9A-Za-z])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![.0-9A-Za-z])"),
                        0,
                        null));
        r.add(
                new Rule(
                        "MAC_ADDRESS",
                        false,
                        true,
                        Pattern.compile(WB + "(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}" + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "DATE_OF_BIRTH",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "(?:dob|date[ \\t]{1,4}of[ \\t]{1,4}birth|born(?:[ \\t]{1,4}on)?)[ \\t]{0,4}[:=-]?[ \\t]{0,8}([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4})"
                                        + WB,
                                Pattern.CASE_INSENSITIVE),
                        1,
                        null));
        r.add(
                new Rule(
                        "PASSPORT",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "passport(?:[ \\t]{0,4}(?:no\\.?|number|#|id))?[ \\t]{0,4}[:=-]?[ \\t]{0,8}([A-Z0-9]{6,12})"
                                        + WB,
                                Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> FOUR_DIGITS_RE.matcher(m).find()));
        r.add(
                new Rule(
                        "DRIVERS_LICENSE",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "(?:driver'?s?[ \\t]{1,4}license|dl(?:[ \\t]{0,4}#|[ \\t]{0,4}no\\.?)?)[ \\t]{0,4}[:=-]?[ \\t]{0,8}([A-Z0-9-]{6,16})"
                                        + WB,
                                Pattern.CASE_INSENSITIVE),
                        1,
                        (m, f, s) -> FOUR_DIGITS_RE.matcher(m).find()));
        r.add(
                new Rule(
                        "STREET_ADDRESS",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "[0-9]{1,6}[ \\t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \\t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\\.?(?:[ \\t]{0,4},?[ \\t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \\t]{0,4}[A-Za-z0-9-]{1,10})?"
                                        + WB),
                        0,
                        (m, f, s) -> !AMBIGUOUS_STREET_RE.matcher(m).find()
                                || !NOT_STREET_RE.matcher(m).find()));
        r.add(
                new Rule(
                        "SOCIAL_HANDLE",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "(?:https?://(?:www\\.)?(?:x\\.com|twitter\\.com|instagram\\.com|tiktok\\.com|linkedin\\.com/in)/[A-Za-z0-9_.-]{2,40}|u/[A-Za-z0-9_-]{3,24})"
                                        + WB),
                        0,
                        null));
        r.add(
                new Rule(
                        "CRYPTO_ADDRESS",
                        false,
                        true,
                        Pattern.compile(
                                WB
                                        + "(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})"
                                        + WB),
                        0,
                        (m, f, s) -> {
                            if (!m.startsWith("0x")) {
                                return true;
                            }
                            int lo = CodePoints.stepBack(f, s, 48);
                            int hi = CodePoints.stepForward(f, s, 48);
                            return CRYPTO_CUE_RE.matcher(f.substring(lo, hi)).find();
                        }));

        return List.copyOf(r);
    }

    static ScanResult scanDeterministic(String text, ScanOptions opts) {
        if (text == null || text.isEmpty() || !opts.enabled()) {
            return new ScanResult(List.of(), List.of());
        }

        List<Span> immune = new ArrayList<>();
        if (opts.codeDiffImmunity()) {
            for (Pattern p : IMMUNE_PATTERNS) {
                Matcher m = p.matcher(text);
                while (m.find()) {
                    if (m.end() > m.start()) {
                        immune.add(new Span(m.start(), m.end()));
                    }
                }
            }
        }

        Set<String> catFilter = opts.categories();
        Set<String> allow = opts.allowlist();
        List<Hit> candidates = new ArrayList<>();

        // Marker-based linear-time PEM private key scanning without a fixed body-size cap
        if (catFilter == null || catFilter.contains("PEM_PRIVATE_KEY")) {
            Matcher beginM = PEM_BEGIN_RE.matcher(text);
            int pemPos = 0;
            while (pemPos < text.length() && beginM.find(pemPos)) {
                int start = beginM.start();
                Matcher endM = PEM_END_RE.matcher(text);
                int end = endM.find(beginM.end()) ? endM.end() : text.length();
                String val = text.substring(start, end);
                if (allow.isEmpty() || !allow.contains(val)) {
                    candidates.add(new Hit("PEM_PRIVATE_KEY", true, start, end, false));
                }
                if (end >= text.length()) {
                    break;
                }
                pemPos = end;
            }
        }

        for (Rule rule : RULES) {
            if (catFilter != null
                    && !catFilter.contains(rule.category())
                    && !("PASSWORD".equals(rule.category())
                            && catFilter.contains("ENV_SECRET_ASSIGNMENT"))) {
                continue;
            }
            Matcher m = rule.pattern().matcher(text);
            if ("IBAN".equals(rule.category())) {
                int searchFrom = 0;
                while (searchFrom < text.length() && m.find(searchFrom)) {
                    int ibanEnd = extractValidIbanEnd(text, m.start());
                    if (ibanEnd < 0) {
                        searchFrom = m.start() + 1;
                        continue;
                    }
                    int start = m.start();
                    String val = text.substring(start, ibanEnd);
                    searchFrom = ibanEnd;
                    if (!allow.isEmpty() && allow.contains(val)) {
                        continue;
                    }
                    if (opts.codeDiffImmunity() && overlapsImmune(start, ibanEnd, immune)) {
                        continue;
                    }
                    candidates.add(new Hit("IBAN", false, start, ibanEnd, false));
                }
                continue;
            }
            int searchPos = 0;
            while (searchPos < text.length() && m.find(searchPos)) {
                int start;
                int end;
                String val;
                if (rule.valueGroup() > 0 && m.group(rule.valueGroup()) != null) {
                    start = m.start(rule.valueGroup());
                    end = m.end(rule.valueGroup());
                    val = m.group(rule.valueGroup());
                } else {
                    start = m.start();
                    end = m.end();
                    val = m.group(0);
                }

                if (!allow.isEmpty() && (allow.contains(val) || allow.contains(m.group(0)))) {
                    searchPos = Math.max(m.end(), CodePoints.stepForward(text, m.start(), 1));
                    continue;
                }
                if (rule.postStage()
                        && opts.codeDiffImmunity()
                        && overlapsImmune(start, end, immune)) {
                    searchPos = CodePoints.stepForward(text, m.start(), 1);
                    continue;
                }
                if (rule.validator() != null && !rule.validator().validate(val, text, start, m)) {
                    searchPos = CodePoints.stepForward(text, m.start(), 1);
                    continue;
                }
                candidates.add(new Hit(rule.category(), rule.isSecret(), start, end, false));
                searchPos = Math.max(m.end(), CodePoints.stepForward(text, m.start(), 1));
            }
        }

        List<String> denylist = opts.denylist();
        if (!denylist.isEmpty() && (catFilter == null || catFilter.contains("CUSTOM_DENYLIST"))) {
            for (String term : denylist) {
                if (term == null || term.isEmpty()) {
                    continue;
                }
                boolean isPrefix = term.endsWith("-") || term.endsWith("_");
                int pos = 0;
                int maxStart = text.length() - term.length();
                while (pos <= maxStart) {
                    int idx = indexOfIgnoreCaseExactCoords(text, term, pos);
                    if (idx < 0) {
                        break;
                    }
                    int end = idx + term.length();
                    if (isPrefix) {
                        while (end < text.length() && isCustomTokenChar(text.charAt(end))) {
                            end++;
                        }
                    }
                    String matchedVal = text.substring(idx, end);
                    if (allow.isEmpty()
                            || (!allow.contains(matchedVal) && !allow.contains(term))) {
                        candidates.add(
                                new Hit("CUSTOM_DENYLIST", true, idx, end, isPrefix));
                    }
                    pos = Math.max(idx + 1, end);
                }
            }
        }

        // A header or assignment can extend a sign-in token past its signature.
        Set<Integer> tokens = new HashSet<>();
        for (Hit hit : candidates) {
            if ("JWT_BEARER".equals(hit.category())) {
                tokens.add(hit.start());
            }
        }
        if (!tokens.isEmpty()) {
            candidates.replaceAll(h -> tokens.contains(h.start())
                            && ("API_KEY".equals(h.category()) || "ENV_SECRET_ASSIGNMENT".equals(h.category()))
                    ? new Hit("JWT_BEARER", true, h.start(), h.end(), false)
                    : h);
        }

        candidates.sort(
                Comparator.<Hit>comparingInt(h -> h.isSecret() ? 0 : 1)
                        .thenComparingInt(h -> -(h.end() - h.start()))
                        .thenComparingInt(Hit::start));

        List<Hit> kept = new ArrayList<>();
        for (Hit cand : candidates) {
            boolean overlap = false;
            for (Hit k : kept) {
                if (cand.start() < k.end() && cand.end() > k.start()) {
                    overlap = true;
                    break;
                }
            }
            if (!overlap) {
                kept.add(cand);
            }
        }
        kept.sort(Comparator.comparingInt(Hit::start));
        return new ScanResult(kept, immune);
    }

    static String formatTag(Hit hit, String matchedValue, String style, Map<String, Integer> counts) {
        String effStyle = style != null ? style : "placeholder";
        return switch (effStyle) {
            case "category-tag" -> "[" + hit.category() + "]";
            case "indexed-placeholder" -> {
                int nextIdx = counts != null ? counts.getOrDefault(hit.category(), 0) + 1 : 1;
                if (counts != null) {
                    counts.put(hit.category(), nextIdx);
                }
                yield "[" + hit.category() + "_" + nextIdx + "]";
            }
            case "mask" -> {
                if (hit.isSecret()) {
                    yield "[" + hit.category() + "_REDACTED]";
                }
                yield CodePoints.headCodePoints(matchedValue != null ? matchedValue : "", 3) + "***";
            }
            // A short hash of a password can be guessed back.
            case "hash" -> hit.isSecret() && !"CUSTOM_DENYLIST".equals(hit.category())
                    ? "[" + hit.category() + "_REDACTED]"
                    : "[" + hit.category() + "_" + fnv1aHex(matchedValue != null ? matchedValue : "") + "]";
            default -> hit.isSecret()
                    ? "[" + hit.category() + "_REDACTED]"
                    : "[" + hit.category() + "]";
        };
    }

    static String redactOnePass(String text, ScanOptions opts) {
        if (text == null || text.isEmpty() || !opts.enabled()) {
            return text != null ? text : "";
        }
        List<Hit> hits = scanDeterministic(text, opts).hits();
        if (hits.isEmpty()) {
            return text;
        }
        Map<String, Integer> counts =
                "indexed-placeholder".equals(opts.style()) ? new HashMap<>() : null;
        StringBuilder out = new StringBuilder(text.length());
        int cur = 0;
        for (Hit h : hits) {
            out.append(text, cur, h.start());
            out.append(formatTag(h, text.substring(h.start(), h.end()), opts.style(), counts));
            cur = h.end();
        }
        out.append(text, cur, text.length());
        return out.toString();
    }

    static String stripAnsiSgr(String text) {
        if (text == null || text.indexOf('\u001B') < 0) {
            return text != null ? text : "";
        }
        return ANSI_SGR_RE.matcher(text).replaceAll("");
    }

    private static String fnv1aHex(String s) {
        int h = 0x811c9dc5;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 0x01000193;
        }
        return String.format("%08x", Integer.toUnsignedLong(h));
    }

    private static int indexOfIgnoreCaseExactCoords(String text, String term, int fromIndex) {
        int max = text.length() - term.length();
        int len = term.length();
        for (int i = Math.max(0, fromIndex); i <= max; i++) {
            if (text.regionMatches(true, i, term, 0, len)) {
                return i;
            }
        }
        return -1;
    }

    private static boolean overlapsImmune(int start, int end, List<Span> immune) {
        for (Span sp : immune) {
            if (sp.end() > start && sp.start() < end) {
                return true;
            }
        }
        return false;
    }

    static boolean isCustomTokenChar(char ch) {
        return (ch >= 'A' && ch <= 'Z')
                || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9')
                || ch == '_'
                || ch == '-';
    }

    private static boolean isAsciiDigit(char ch) {
        return ch >= '0' && ch <= '9';
    }

    private static boolean isAsciiAlnum(char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
    }

    private static String stripNonAsciiDigits(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (isAsciiDigit(ch)) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    static boolean isValidLuhn(String digits) {
        if (digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        for (int i = 0; i < digits.length(); i++) {
            if (!isAsciiDigit(digits.charAt(i))) {
                return false;
            }
        }
        int total = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (dbl) {
                n *= 2;
                if (n > 9) {
                    n -= 9;
                }
            }
            total += n;
            dbl = !dbl;
        }
        return total % 10 == 0;
    }

    static boolean isValidAba(String digits) {
        if (digits.length() != 9) {
            return false;
        }
        for (int i = 0; i < 9; i++) {
            if (!isAsciiDigit(digits.charAt(i))) {
                return false;
            }
        }
        int prefix = (digits.charAt(0) - '0') * 10 + (digits.charAt(1) - '0');
        if (!((prefix >= 1 && prefix <= 12)
                || (prefix >= 21 && prefix <= 32)
                || (prefix >= 61 && prefix <= 72)
                || prefix == 80)) {
            return false;
        }
        int[] weights = {3, 7, 1};
        int sum = 0;
        for (int i = 0; i < 9; i++) {
            sum += (digits.charAt(i) - '0') * weights[i % 3];
        }
        return sum % 10 == 0;
    }

    static boolean isValidNpi(String digits) {
        if (digits.length() != 10) {
            return false;
        }
        char first = digits.charAt(0);
        if (first != '1' && first != '2') {
            return false;
        }
        for (int i = 1; i < 10; i++) {
            if (!isAsciiDigit(digits.charAt(i))) {
                return false;
            }
        }
        return isValidLuhn("80840" + digits);
    }

    static boolean isValidIban(String raw) {
        StringBuilder cleanSb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') {
                cleanSb.append(Character.toUpperCase(ch));
            }
        }
        String clean = cleanSb.toString();
        if (clean.length() < 15 || clean.length() > 34) {
            return false;
        }
        if (!(clean.charAt(0) >= 'A'
                && clean.charAt(0) <= 'Z'
                && clean.charAt(1) >= 'A'
                && clean.charAt(1) <= 'Z'
                && isAsciiDigit(clean.charAt(2))
                && isAsciiDigit(clean.charAt(3)))) {
            return false;
        }
        for (int i = 4; i < clean.length(); i++) {
            char ch = clean.charAt(i);
            if (!((ch >= 'A' && ch <= 'Z') || isAsciiDigit(ch))) {
                return false;
            }
        }
        Integer expectedLen = IBAN_COUNTRY_LENGTHS.get(clean.substring(0, 2));
        if (expectedLen != null && clean.length() != expectedLen) {
            return false;
        }
        String rearranged = clean.substring(4) + clean.substring(0, 4);
        int rem = 0;
        for (int i = 0; i < rearranged.length(); i++) {
            char ch = rearranged.charAt(i);
            if (ch >= '0' && ch <= '9') {
                rem = (rem * 10 + (ch - '0')) % 97;
            } else {
                rem = (rem * 100 + (ch - 55)) % 97;
            }
        }
        return rem == 1;
    }

    static int extractValidIbanEnd(String text, int start) {
        if (start + 15 > text.length()) {
            return -1;
        }
        String cc = text.substring(start, start + 2);
        Integer expectedLen = IBAN_COUNTRY_LENGTHS.get(cc);
        if (expectedLen == null) {
            return -1;
        }
        if (!isAsciiDigit(text.charAt(start + 2)) || !isAsciiDigit(text.charAt(start + 3))) {
            return -1;
        }
        StringBuilder alnum = new StringBuilder(expectedLen);
        boolean prevSpace = false;
        for (int i = start; i < text.length() && (i - start) < 48; i++) {
            char ch = text.charAt(i);
            if ((ch >= 'A' && ch <= 'Z') || isAsciiDigit(ch)) {
                alnum.append(ch);
                prevSpace = false;
                if (alnum.length() == expectedLen) {
                    int endPos = i + 1;
                    if (endPos < text.length() && isAsciiAlnum(text.charAt(endPos))) {
                        return -1;
                    }
                    return isValidIban(alnum.toString()) ? endPos : -1;
                }
            } else if (ch == ' ' && !prevSpace && alnum.length() >= 4) {
                prevSpace = true;
            } else {
                break;
            }
        }
        return -1;
    }

    static boolean isValidSsn(String val, String fullText, int start) {
        int a;
        int g;
        int s;
        boolean hasSep = false;
        for (int i = 0; i < val.length(); i++) {
            char ch = val.charAt(i);
            if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                hasSep = true;
                break;
            }
        }
        if (hasSep) {
            List<String> parts = new ArrayList<>(3);
            StringBuilder cur = new StringBuilder();
            for (int i = 0; i < val.length(); i++) {
                char ch = val.charAt(i);
                if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                    parts.add(cur.toString());
                    cur.setLength(0);
                } else {
                    cur.append(ch);
                }
            }
            parts.add(cur.toString());
            if (parts.size() != 3
                    || parts.get(0).length() != 3
                    || parts.get(1).length() != 2
                    || parts.get(2).length() != 4) {
                return false;
            }
            try {
                a = Integer.parseInt(parts.get(0));
                g = Integer.parseInt(parts.get(1));
                s = Integer.parseInt(parts.get(2));
            } catch (NumberFormatException ex) {
                return false;
            }
        } else if (val.length() == 9) {
            for (int i = 0; i < 9; i++) {
                if (!isAsciiDigit(val.charAt(i))) {
                    return false;
                }
            }
            int lo = CodePoints.stepBack(fullText, start, 32);
            String left = fullText.substring(lo, start);
            if (!SSN_CUE_RE.matcher(left).find()) {
                return false;
            }
            a = Integer.parseInt(val.substring(0, 3));
            g = Integer.parseInt(val.substring(3, 5));
            s = Integer.parseInt(val.substring(5, 9));
        } else {
            return false;
        }
        return a != 0 && a != 666 && a < 900 && g != 0 && s != 0;
    }

    static boolean isValidEnvSecretValue(String val) {
        if (SYNTH_RE.matcher(val).find() || CODE_EXPR_VALUE_RE.matcher(val).find()) {
            return false;
        }
        return !val.equals(DOC_STRIPE) && !val.equals(DOC_AWS);
    }

    private record PasswordKeyCheck(boolean ok, boolean isPwd) {}

    private static boolean isQuotedAt(String fullText, int valueStart) {
        if (valueStart <= 0 || valueStart > fullText.length()) {
            return false;
        }
        char prev = fullText.charAt(valueStart - 1);
        return prev == '"' || prev == '\'';
    }

    static PasswordKeyCheck isValidPasswordKey(String rawKey) {
        if (rawKey == null || rawKey.isEmpty()) {
            return new PasswordKeyCheck(false, false);
        }
        char first = rawKey.charAt(0);
        if (!isAsciiAlnum(first) && first != '_') {
            return new PasswordKeyCheck(false, false);
        }
        if ("PWD".equals(rawKey) || "OLDPWD".equals(rawKey)) {
            return new PasswordKeyCheck(false, false);
        }
        String lower = rawKey.toLowerCase(Locale.ROOT);
        if ("password".equals(lower)
                || "passwd".equals(lower)
                || "passphrase".equals(lower)
                || lower.endsWith("_password")
                || lower.endsWith("-password")
                || lower.endsWith(".password")
                || lower.endsWith("_passwd")
                || lower.endsWith("-passwd")
                || lower.endsWith(".passwd")
                || lower.endsWith("_passphrase")
                || lower.endsWith("-passphrase")
                || lower.endsWith(".passphrase")
                || PWD_CAMEL_KEY_RE.matcher(rawKey).matches()) {
            return new PasswordKeyCheck(true, false);
        }
        if ("pwd".equals(rawKey)
                || "Pwd".equals(rawKey)
                || PWD_SHORT_LOWER_RE.matcher(lower).matches()
                || PWD_SHORT_CAMEL_RE.matcher(rawKey).matches()) {
            return new PasswordKeyCheck(true, true);
        }
        return new PasswordKeyCheck(false, false);
    }

    record PendingQuotedPassword(
            int matchStart,
            int valStart,
            char quote,
            int maxCpLen,
            boolean isPwd,
            boolean isScreamingEnvKey) {}

    static PendingQuotedPassword findPendingQuotedPassword(String win) {
        Matcher m1 = PENDING_PWD_P1_RE.matcher(win);
        int searchPos = 0;
        while (searchPos < win.length() && m1.find(searchPos)) {
            String rawKey = m1.group(1);
            PasswordKeyCheck kc = isValidPasswordKey(rawKey);
            int keyEnd = m1.end(1);
            int valStart = m1.group(2) != null ? m1.start(2) : m1.start(3);
            char quote = m1.group(2) != null ? '"' : '\'';
            if (kc.ok() && keyEnd >= 0 && keyEnd <= valStart) {
                String between = win.substring(keyEnd, valStart);
                if (!between.contains("==")
                        && !between.contains("!=")
                        && !between.contains("<=")
                        && !between.contains(">=")
                        && !between.contains("=>")
                        && !between.contains("::")) {
                    boolean screaming = SCREAMING_ENV_KEY_RE.matcher(rawKey).matches();
                    return new PendingQuotedPassword(
                            m1.start(), valStart, quote, 256, kc.isPwd(), screaming);
                }
            }
            searchPos = CodePoints.stepForward(win, m1.start(), 1);
        }

        Matcher m2a = PENDING_PWD_P2A_RE.matcher(win);
        if (m2a.find()) {
            int valStart = m2a.group(1) != null ? m2a.start(1) : m2a.start(2);
            char quote = m2a.group(1) != null ? '"' : '\'';
            return new PendingQuotedPassword(m2a.start(), valStart, quote, 256, false, false);
        }

        Matcher m2b = PENDING_PWD_P2B_RE.matcher(win);
        if (m2b.find()) {
            int flagStart = m2b.start();
            int lo = CodePoints.stepBack(win, flagStart, 64);
            if (MYSQL_CUE_RE.matcher(win.substring(lo, flagStart)).find()) {
                int valStart = m2b.group(1) != null ? m2b.start(1) : m2b.start(2);
                char quote = m2b.group(1) != null ? '"' : '\'';
                return new PendingQuotedPassword(flagStart, valStart, quote, 128, false, false);
            }
        }
        return null;
    }

    private static boolean validatePasswordKv(
            String val, String fullText, int valueStart, Matcher matcher) {
        String rawKey = matcher.group(1);
        PasswordKeyCheck keyCheck = isValidPasswordKey(rawKey);
        int keyEnd = matcher.end(1);
        if (!keyCheck.ok() || keyEnd < 0 || keyEnd > valueStart) {
            return false;
        }
        String between = fullText.substring(keyEnd, valueStart);
        if (between.contains("==")
                || between.contains("!=")
                || between.contains("<=")
                || between.contains(">=")
                || between.contains("=>")
                || between.contains("::")) {
            return false;
        }
        boolean screaming = SCREAMING_ENV_KEY_RE.matcher(rawKey).matches();
        return isValidPasswordValue(
                val, isQuotedAt(fullText, valueStart), keyCheck.isPwd(), screaming);
    }

    private static boolean isPercentPlaceholder(String val) {
        if (val.length() < 3 || val.charAt(0) != '%' || val.charAt(val.length() - 1) != '%') {
            return false;
        }
        for (int i = 1; i < val.length() - 1; i++) {
            char c = val.charAt(i);
            if (!isAsciiAlnum(c) && c != '_') {
                return false;
            }
        }
        return true;
    }

    private static boolean isRepeatedMask(String val) {
        boolean allStar = true;
        boolean allX = true;
        boolean allDot = true;
        boolean allBullet = true;
        boolean allUnder = true;
        boolean allDash = true;
        for (int i = 0; i < val.length(); i++) {
            char c = val.charAt(i);
            allStar &= (c == '*');
            allX &= (c == 'x' || c == 'X');
            allDot &= (c == '.');
            allBullet &= (c == '\u2022');
            allUnder &= (c == '_');
            allDash &= (c == '-');
        }
        return allStar || allX || allDot || allBullet || allUnder || allDash;
    }

    private static boolean isWindowsDrivePath(String val) {
        if (val.length() < 3) {
            return false;
        }
        char d = val.charAt(0);
        boolean letter = (d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z');
        char sep = val.charAt(2);
        return letter && val.charAt(1) == ':' && (sep == '\\' || sep == '/');
    }

    static boolean isValidPasswordValue(String val, boolean isQuoted, boolean isPwd) {
        return isValidPasswordValue(val, isQuoted, isPwd, false);
    }

    static boolean isValidPasswordValue(
            String val, boolean isQuoted, boolean isPwd, boolean isScreamingEnvKey) {
        if (val == null) {
            return false;
        }
        int cpLen = CodePoints.count(val);
        if (cpLen < 8 || cpLen > 256) {
            return false;
        }
        char first = val.charAt(0);
        if (first == '=' || first == '>' || first == ':') {
            return false;
        }
        if (val.equals(DOC_STRIPE) || val.equals(DOC_AWS) || SYNTH_RE.matcher(val).find()) {
            return false;
        }
        String lower = val.toLowerCase(Locale.ROOT);
        if (PASSWORD_REJECT_LOWER.contains(lower)) {
            return false;
        }
        if (lower.startsWith("op://")
                || lower.startsWith("vault:")
                || lower.startsWith("arn:aws:")
                || lower.startsWith("/run/secrets/")
                || lower.startsWith("$(")
                || lower.startsWith("${{")
                || lower.startsWith("{{")
                || lower.startsWith("http://")
                || lower.startsWith("https://")) {
            return false;
        }
        char last = val.charAt(val.length() - 1);
        if ((first == '<' && last == '>')
                || (first == '{' && last == '}')
                || (first == '[' && last == ']')
                || first == '$'
                || isPercentPlaceholder(val)) {
            return false;
        }
        if (isRepeatedMask(val)) {
            return false;
        }
        if (isScreamingEnvKey) {
            if (SCREAMING_CODE_REF_RE.matcher(val).find()) {
                return false;
            }
        } else {
            if (CODE_EXPR_VALUE_RE.matcher(val).find() || PWD_RUST_PATH_RE.matcher(val).find()) {
                return false;
            }
            if (!isQuoted
                    && (val.indexOf('(') >= 0
                            || val.indexOf(')') >= 0
                            || PWD_CAMEL_VAL_RE.matcher(val).matches())) {
                return false;
            }
        }
        if (isPwd
                && (val.startsWith("/")
                        || val.startsWith("./")
                        || val.startsWith("../")
                        || val.startsWith("~/")
                        || isWindowsDrivePath(val))) {
            return false;
        }
        return true;
    }

    private static Map<String, Integer> buildIbanLengths() {
        Map<String, Integer> m = new HashMap<>();
        String[] entries = {
            "AL", "28", "AD", "24", "AT", "20", "AZ", "28", "BH", "22", "BY", "28", "BE", "16",
            "BA", "20", "BR", "29", "BG", "22", "CR", "22", "HR", "21", "CY", "28", "CZ", "24",
            "DK", "18", "DO", "28", "TL", "23", "SV", "28", "EE", "20", "FO", "18", "FI", "18",
            "FR", "27", "GE", "22", "DE", "22", "GI", "23", "GR", "27", "GL", "18", "GT", "28",
            "HU", "28", "IS", "26", "IQ", "23", "IE", "22", "IL", "23", "IT", "27", "JO", "30",
            "KZ", "20", "XK", "20", "KW", "30", "LV", "21", "LB", "28", "LI", "21", "LT", "20",
            "LU", "20", "MK", "19", "MT", "31", "MR", "27", "MU", "30", "MC", "27", "MD", "24",
            "ME", "22", "NL", "18", "NO", "15", "PK", "24", "PS", "29", "PL", "28", "PT", "25",
            "QA", "29", "RO", "24", "LC", "32", "SM", "27", "ST", "25", "SA", "24", "RS", "22",
            "SC", "31", "SK", "24", "SI", "19", "ES", "24", "SD", "18", "SE", "24", "CH", "21",
            "TN", "24", "TR", "26", "UA", "29", "AE", "23", "GB", "22", "VA", "22", "VG", "24"
        };
        for (int i = 0; i < entries.length; i += 2) {
            m.put(entries[i], Integer.parseInt(entries[i + 1]));
        }
        return Map.copyOf(m);
    }
}

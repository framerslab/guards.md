use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex_lite::Regex;

use crate::policy::Policy;

const DOC_STRIPE_SAMPLE: &str = concat!("sk", "_test_", "4eC39HqLyjWDarjtT1zdp7dc");
const DOC_AWS_SAMPLE: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");

const PASSWORD_REJECT_LOWER: &[&str] = &[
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
    "hashed",
];

const VALID_EIN_PREFIXES: &[&str] = &[
    "01", "02", "03", "04", "05", "06", "10", "11", "12", "13", "14", "15", "16", "20", "21", "22",
    "23", "24", "25", "26", "27", "30", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41",
    "42", "43", "44", "45", "46", "47", "48", "50", "51", "52", "53", "54", "55", "56", "57", "58",
    "59", "60", "61", "62", "63", "64", "65", "66", "67", "68", "71", "72", "73", "74", "75", "76",
    "77", "80", "81", "82", "83", "84", "85", "86", "87", "88", "90", "91", "92", "93", "94", "95",
    "98", "99",
];

fn iban_expected_len(country: &str) -> Option<usize> {
    match country {
        "NO" => Some(15),
        "BE" => Some(16),
        "DK" | "FO" | "FI" | "GL" | "NL" | "SD" => Some(18),
        "MK" | "SI" => Some(19),
        "AT" | "BA" | "EE" | "KZ" | "XK" | "LT" | "LU" => Some(20),
        "HR" | "LV" | "LI" | "CH" => Some(21),
        "BH" | "BG" | "CR" | "GE" | "DE" | "IE" | "ME" | "RS" | "GB" | "VA" => Some(22),
        "TL" | "GI" | "IQ" | "IL" | "AE" => Some(23),
        "AD" | "CZ" | "MD" | "PK" | "RO" | "SA" | "SK" | "ES" | "SE" | "TN" | "VG" => Some(24),
        "PT" | "ST" => Some(25),
        "IS" | "TR" => Some(26),
        "FR" | "GR" | "IT" | "MR" | "MC" | "SM" => Some(27),
        "AL" | "AZ" | "BY" | "CY" | "DO" | "SV" | "GT" | "HU" | "LB" | "PL" => Some(28),
        "BR" | "PS" | "QA" | "UA" => Some(29),
        "JO" | "KW" | "MU" => Some(30),
        "MT" | "SC" => Some(31),
        "LC" => Some(32),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeRule {
    None,
    Word,
    SlackLeft,
    PasswordKeyLeft,
    CliLongFlagLeft,
    SpaceOrTabLeft,
    Semver,
    HexHashLeft,
    HexHashRight,
    JwtEdge,
    BearerRight,
    CreditCard,
    Digit,
    Ssn,
    IpEdge,
    SriRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Pre,
    Post,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValidatorKind {
    None,
    NotSynthetic,
    NotDocAws,
    NotDocStripe,
    EnvSecret,
    Jwt,
    PasswordKv,
    PasswordCliLong,
    PasswordMysqlShort,
    PasswordUrlQuery,
    TwilioContext,
    CreditCardLuhn,
    Iban,
    RoutingAba,
    TinEin,
    Npi,
    Ssn,
    Email,
    Phone,
    Street,
    FourDigits,
    CryptoEthContext,
}

struct ImmuneRule {
    re: Regex,
    left: EdgeRule,
    right: EdgeRule,
}

struct DetectorRule {
    category: &'static str,
    is_secret: bool,
    stage: Stage,
    re: Regex,
    left: EdgeRule,
    right: EdgeRule,
    value_group: Option<usize>,
    validator: ValidatorKind,
}

struct CompiledEngine {
    immune: Vec<ImmuneRule>,
    detectors: Vec<DetectorRule>,
    pem_begin: Regex,
    pem_end: Regex,
    synth_re: Regex,
    code_expr_re: Regex,
    mysql_cue: Regex,
    pwd_camel_key: Regex,
    pwd_short_lower: Regex,
    pwd_short_camel: Regex,
    pwd_rust_path: Regex,
    pwd_camel_val: Regex,
    screaming_env_key: Regex,
    screaming_code_ref: Regex,
    pending_pwd_kv: Regex,
    pending_pwd_cli: Regex,
    after_bearer: Regex,
    after_secret_name: Regex,
    pending_pwd_mysql: Regex,
    twilio_cue: Regex,
    routing_cue: Regex,
    ein_cue: Regex,
    npi_cue: Regex,
    ssn_cue: Regex,
    eth_cue: Regex,
    three_groups: Regex,
    phone_cue: Regex,
    ambiguous_street: Regex,
    not_street: Regex,
    four_digits: Regex,
    ansi_sgr: Regex,
    ansi_partial: Regex,
}

fn engine() -> &'static CompiledEngine {
    static ENGINE: OnceLock<CompiledEngine> = OnceLock::new();
    ENGINE.get_or_init(build_engine)
}

fn must_re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid built-in detector regex")
}

fn build_engine() -> CompiledEngine {
    let octet = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])";
    let loopback_pat = format!(
        "(?:127\\.{o}\\.{o}\\.{o}|0\\.0\\.0\\.0|192\\.0\\.2\\.{o}|198\\.51\\.100\\.{o}|203\\.0\\.113\\.{o})",
        o = octet
    );
    let doc_pat = format!(
        "(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|{}|{})",
        DOC_STRIPE_SAMPLE, DOC_AWS_SAMPLE
    );
    let ipv4_pat = format!("{o}(?:\\.{o}){{3}}", o = octet);

    let immune = vec![
        ImmuneRule {
            re: must_re(
                "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
        },
        ImmuneRule {
            re: must_re("sha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}"),
            left: EdgeRule::Word,
            right: EdgeRule::SriRight,
        },
        ImmuneRule {
            re: must_re(
                "(?i)(?:index [0-9a-f]{7,64}\\.\\.[0-9a-f]{7,64}(?: [0-9]{6})?|commit [0-9a-f]{40})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
        },
        ImmuneRule {
            re: must_re("@@ -[0-9]{1,7}(?:,[0-9]{1,7})? \\+[0-9]{1,7}(?:,[0-9]{1,7})? @@"),
            left: EdgeRule::None,
            right: EdgeRule::None,
        },
        ImmuneRule {
            re: must_re(
                "(?:v|\\^|~|@)?[0-9]{1,4}\\.[0-9]{1,4}\\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,32})?",
            ),
            left: EdgeRule::Semver,
            right: EdgeRule::Semver,
        },
        ImmuneRule {
            re: must_re("(?:[0-9a-f]{64}|[0-9a-f]{40})"),
            left: EdgeRule::HexHashLeft,
            right: EdgeRule::HexHashRight,
        },
        ImmuneRule {
            re: must_re(&loopback_pat),
            left: EdgeRule::IpEdge,
            right: EdgeRule::IpEdge,
        },
        ImmuneRule {
            re: must_re(&doc_pat),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
        },
    ];

    let env_keys_pat = concat!(
        "[A-Za-z0-9_]{0,32}(?:",
        "API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|",
        "PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|",
        "JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)",
        "[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?([^\\t\\n\\x0b\\x0c\\r '\"`,;]{12,})"
    );

    let pwd_kv_prefix = concat!(
        "(?i)([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|",
        "(?:password|passwd|passphrase|pwd))",
        "[\"']?[ \\t]{0,16}(?::=|=|:)[ \\t]{0,16}"
    );
    let pwd_kv_dq = format!("{pwd_kv_prefix}\"([^\"\\r\\n]{{8,256}})\"");
    let pwd_kv_sq = format!("{pwd_kv_prefix}'([^'\\r\\n]{{8,256}})'");
    let pwd_kv_uq = format!("{pwd_kv_prefix}([^ \\t\\r\\n\\x0b\\x0c'\"`,;]{{8,256}})");
    let pwd_kv_pend = format!("{pwd_kv_prefix}(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$");

    let pwd_cli_prefix = concat!(
        r"(?i)(?:--(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})",
        r"|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)",
    );
    let pwd_cli_dq = format!("{pwd_cli_prefix}\"([^\"\\r\\n]{{8,256}})\"");
    let pwd_cli_sq = format!("{pwd_cli_prefix}'([^'\\r\\n]{{8,256}})'");
    let pwd_cli_uq = format!(
        "{pwd_cli_prefix}([^ \\t\\r\\n\\x0b\\x0c'\"`;|&<>-][^ \\t\\r\\n\\x0b\\x0c'\"`;|&<>]{{7,255}})(?:$|[ \\t\\r\\n\\x0b\\x0c'\"`;|&<>])"
    );
    let pwd_cli_pend = format!("{pwd_cli_prefix}(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$");

    let pwd_mysql_dq = "-p\"([^\"\\r\\n]{8,128})\"";
    let pwd_mysql_sq = "-p'([^'\\r\\n]{8,128})'";
    let pwd_mysql_uq = concat!(
        "-p([^ \\t\\r\\n\\x0b\\x0c'\"`;|&<>-]",
        "[^ \\t\\r\\n\\x0b\\x0c'\"`;|&<>]{7,127})"
    );
    let pwd_mysql_pend = "-p(?:\"([^\"\\r\\n]*)|'([^'\\r\\n]*))$";

    let pwd_url_pat = concat!(
        "(?i)[?&](?:password|passwd|passphrase|pwd)=",
        "([^&# \\t\\r\\n\\x0b\\x0c'\"`<>]{8,256})"
    );

    let street_pat = concat!(
        "[0-9]{1,6}[ \\t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \\t]{1,4}){1,4}",
        "(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|",
        "Way|Terrace|Ter|Circle|Cir|Trail|Trl)",
        "(?:\\.?[ \\t]{0,4},?[ \\t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \\t]{0,4}",
        "[A-Za-z0-9-]{0,9}[A-Za-z0-9])?"
    );

    let detectors = vec![
        DetectorRule {
            category: "ANTHROPIC_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "sk-ant-(?:api[0-9]{2}|admin[0-9]{2}|oat[0-9]{2}|sid[0-9]{2})-[A-Za-z0-9_-]{23,159}[A-Za-z0-9_]",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "OPENAI_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{23,199}[A-Za-z0-9_]|sk-[A-Za-z0-9]{40,64}",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::NotSynthetic,
        },
        DetectorRule {
            category: "GITHUB_PAT",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "AWS_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::NotDocAws,
        },
        DetectorRule {
            category: "AWS_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "(?i)(?:aws_secret_access_key|aws_session_token|SecretAccessKey)[\"']?[ \\t]{0,16}[:=][ \\t]{0,16}[\"']?([A-Za-z0-9+/=_-]{24,512})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::EnvSecret,
        },
        DetectorRule {
            category: "GCP_API_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("AIza[0-9A-Za-z_-]{35}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "STRIPE_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::NotDocStripe,
        },
        DetectorRule {
            category: "SLACK_TOKEN",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "xox[abprs]-[0-9A-Za-z-]{15,119}[0-9A-Za-z]|https://hooks\\.slack\\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{20,40}",
            ),
            left: EdgeRule::SlackLeft,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "NPM_TOKEN",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("npm_[A-Za-z0-9]{30,60}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "SENDGRID_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("SG\\.[A-Za-z0-9_-]{16,40}\\.[A-Za-z0-9_-]{29,63}[A-Za-z0-9_]"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "HUGGINGFACE_TOKEN",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("hf_[A-Za-z0-9]{24,64}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "DOCKER_PAT",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("dckr_pat_[A-Za-z0-9_-]{23,63}[A-Za-z0-9_]"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "DIGITALOCEAN_TOKEN",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("dop_v1_[a-f0-9]{64}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "TWILIO_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("SK[0-9a-f]{32}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::TwilioContext,
        },
        DetectorRule {
            category: "DATABASE_URI",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|https?)://[^:\\t\\n\\x0b\\x0c\\r '\"/@]{1,64}:[^\\t\\n\\x0b\\x0c\\r '\"/@]{8,128}@[^\\t\\n\\x0b\\x0c\\r '\"`<>]{3,200}",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::None,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "JWT_BEARER",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                r"(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{16,})",
            ),
            left: EdgeRule::None,
            right: EdgeRule::JwtEdge,
            value_group: Some(1),
            validator: ValidatorKind::Jwt,
        },
        DetectorRule {
            category: "API_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(
                "(?:glpat-[A-Za-z0-9_-]{19,79}[A-Za-z0-9_]|GOCSPX-[A-Za-z0-9_-]{19,79}[A-Za-z0-9_]|xai-[A-Za-z0-9_-]{31,159}[A-Za-z0-9_]|gsk_[A-Za-z0-9]{32,120})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "API_KEY",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re("(?:Bearer|Basic)[ \\t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})"),
            left: EdgeRule::Word,
            right: EdgeRule::BearerRight,
            value_group: Some(1),
            validator: ValidatorKind::EnvSecret,
        },
        DetectorRule {
            category: "ENV_SECRET_ASSIGNMENT",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(env_keys_pat),
            left: EdgeRule::Word,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::EnvSecret,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_kv_dq),
            left: EdgeRule::PasswordKeyLeft,
            right: EdgeRule::None,
            value_group: Some(2),
            validator: ValidatorKind::PasswordKv,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_kv_sq),
            left: EdgeRule::PasswordKeyLeft,
            right: EdgeRule::None,
            value_group: Some(2),
            validator: ValidatorKind::PasswordKv,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_kv_uq),
            left: EdgeRule::PasswordKeyLeft,
            right: EdgeRule::None,
            value_group: Some(2),
            validator: ValidatorKind::PasswordKv,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_cli_dq),
            left: EdgeRule::CliLongFlagLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordCliLong,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_cli_sq),
            left: EdgeRule::CliLongFlagLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordCliLong,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(&pwd_cli_uq),
            left: EdgeRule::CliLongFlagLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordCliLong,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(pwd_mysql_dq),
            left: EdgeRule::SpaceOrTabLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordMysqlShort,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(pwd_mysql_sq),
            left: EdgeRule::SpaceOrTabLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordMysqlShort,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(pwd_mysql_uq),
            left: EdgeRule::SpaceOrTabLeft,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordMysqlShort,
        },
        DetectorRule {
            category: "PASSWORD",
            is_secret: true,
            stage: Stage::Pre,
            re: must_re(pwd_url_pat),
            left: EdgeRule::None,
            right: EdgeRule::None,
            value_group: Some(1),
            validator: ValidatorKind::PasswordUrlQuery,
        },
        DetectorRule {
            category: "CREDIT_CARD",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("(?:[0-9][ -]?){13,18}[0-9]"),
            left: EdgeRule::CreditCard,
            right: EdgeRule::CreditCard,
            value_group: None,
            validator: ValidatorKind::CreditCardLuhn,
        },
        DetectorRule {
            category: "IBAN",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("[A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,38}"),
            left: EdgeRule::Word,
            right: EdgeRule::None,
            value_group: None,
            validator: ValidatorKind::Iban,
        },
        DetectorRule {
            category: "ROUTING_NUMBER",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("[0-9]{9}"),
            left: EdgeRule::Digit,
            right: EdgeRule::Digit,
            value_group: None,
            validator: ValidatorKind::RoutingAba,
        },
        DetectorRule {
            category: "TIN_EIN",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("[0-9]{2}-[0-9]{7}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::TinEin,
        },
        DetectorRule {
            category: "NPI",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("[12][0-9]{9}"),
            left: EdgeRule::Digit,
            right: EdgeRule::Digit,
            value_group: None,
            validator: ValidatorKind::Npi,
        },
        DetectorRule {
            category: "MRN",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?i)(?:mrn|medical[ \\t]+record(?:[ \\t]+number|[ \\t]+id)?|patient[ \\t]+id)[ \\t]{0,4}[:#-]?[ \\t]{0,8}([A-Z]{0,3}[0-9]{5,12})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: Some(1),
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "SSN",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("(?:[0-9]{3}[- \\t\\r\\n][0-9]{2}[- \\t\\r\\n][0-9]{4}|[0-9]{9})"),
            left: EdgeRule::Ssn,
            right: EdgeRule::Ssn,
            value_group: None,
            validator: ValidatorKind::Ssn,
        },
        DetectorRule {
            category: "EMAIL",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){0,6}\\.[A-Za-z]{2,16}",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::Email,
        },
        DetectorRule {
            category: "PHONE",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?:\\+?1[-. \\t\\r\\n]?)?(?:\\([2-9][0-9]{2}\\)|[2-9][0-9]{2})[-. \\t][2-9][0-9]{2}[-. \\t][0-9]{4}",
            ),
            left: EdgeRule::Digit,
            right: EdgeRule::Digit,
            value_group: None,
            validator: ValidatorKind::Phone,
        },
        DetectorRule {
            category: "IP_ADDRESS",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(&ipv4_pat),
            left: EdgeRule::IpEdge,
            right: EdgeRule::IpEdge,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "MAC_ADDRESS",
            is_secret: false,
            stage: Stage::Post,
            re: must_re("(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "DATE_OF_BIRTH",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?i)(?:dob|date[ \\t]{1,4}of[ \\t]{1,4}birth|born(?:[ \\t]{1,4}on)?)[ \\t]{0,4}[:=-]?[ \\t]{0,8}([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: Some(1),
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "PASSPORT",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?i)passport(?:[ \\t]{0,4}(?:no\\.?|number|#|id))?[ \\t]{0,4}[:=-]?[ \\t]{0,8}([A-Z0-9]{6,12})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: Some(1),
            validator: ValidatorKind::FourDigits,
        },
        DetectorRule {
            category: "DRIVERS_LICENSE",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?i)(?:driver'?s?[ \\t]{1,4}license|dl(?:[ \\t]{0,4}#|[ \\t]{0,4}no\\.?)?)[ \\t]{0,4}[:=-]?[ \\t]{0,8}([A-Z0-9-]{5,15}[A-Z0-9])",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: Some(1),
            validator: ValidatorKind::FourDigits,
        },
        DetectorRule {
            category: "STREET_ADDRESS",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(street_pat),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::Street,
        },
        DetectorRule {
            category: "SOCIAL_HANDLE",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?:https?://(?:www\\.)?(?:x\\.com|twitter\\.com|instagram\\.com|tiktok\\.com|linkedin\\.com/in)/[A-Za-z0-9_.-]{1,39}[A-Za-z0-9_]|u/[A-Za-z0-9_-]{2,23}[A-Za-z0-9_])",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::None,
        },
        DetectorRule {
            category: "CRYPTO_ADDRESS",
            is_secret: false,
            stage: Stage::Post,
            re: must_re(
                "(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})",
            ),
            left: EdgeRule::Word,
            right: EdgeRule::Word,
            value_group: None,
            validator: ValidatorKind::CryptoEthContext,
        },
    ];

    let synth_pat = format!(
        "(?i)^(?:YOUR[_-]?API[_-]?KEY|YOUR[_-]?SECRET(?:[_-]?KEY)?|YOUR[_-]?TOKEN|REPLACE[_-]?ME|sk-test-example-0000|{}|{}|process\\.env\\.[0-9A-Za-z_.]{{1,64}})$",
        DOC_STRIPE_SAMPLE, DOC_AWS_SAMPLE
    );

    let code_expr_pat = concat!(
        "(?i)^(?:process\\.env|import\\.meta\\.env|os\\.environ|",
        "os\\.getenv|system\\.getenv|std::env|",
        "\\$\\{?[A-Za-z_]|<[A-Za-z_]|https?://|",
        "(?:await|return|typeof|new)[ \\t\\r\\n(]|",
        "[A-Za-z_$][0-9A-Za-z_$]*(?:\\.[A-Za-z_$][0-9A-Za-z_$]*)+(?:$|[ \\t]*[;,)\\]}])|",
        "[A-Za-z_$][0-9A-Za-z_$.:]*\\()"
    );

    let screaming_ref_pat = concat!(
        "(?i)^(?:process\\.env\\.|import\\.meta\\.env\\.|os\\.environ|",
        "os\\.getenv\\(|std::env::|system\\.getenv\\()"
    );

    let pwd_prefix_pat =
        "(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)";

    CompiledEngine {
        immune,
        detectors,
        pem_begin: must_re("-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----"),
        pem_end: must_re("-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----"),
        synth_re: must_re(&synth_pat),
        code_expr_re: must_re(code_expr_pat),
        mysql_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^0-9A-Za-z_])",
        ),
        pwd_camel_key: must_re("^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$"),
        pwd_short_lower: must_re(&format!("^{pwd_prefix_pat}[_.-]pwd$")),
        pwd_short_camel: must_re(&format!("^{pwd_prefix_pat}Pwd$")),
        pwd_rust_path: must_re("^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+"),
        pwd_camel_val: must_re("^[a-z]+(?:[A-Z][a-z]+)+$"),
        screaming_env_key: must_re("^[A-Z0-9_]*[A-Z][A-Z0-9_]*$"),
        screaming_code_ref: must_re(screaming_ref_pat),
        pending_pwd_kv: must_re(&pwd_kv_pend),
        pending_pwd_cli: must_re(&pwd_cli_pend),
        after_bearer: must_re(r"(?:^|[^A-Za-z0-9_])(?:Bearer|Basic)[ \t]{1,8}$"),
        after_secret_name: must_re(concat!(
            "(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)",
            r#"["']?[ \t]{0,16}[:=][ \t]{0,16}["']?$"#,
        )),
        pending_pwd_mysql: must_re(pwd_mysql_pend),
        twilio_cue: must_re("(?i)(?:^|[^0-9A-Za-z_])twilio(?:$|[^0-9A-Za-z_])"),
        routing_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:routing|aba|rtn|wire|ach|bank)(?:$|[^0-9A-Za-z_])",
        ),
        ein_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:ein|tin|tax[ \\t\\r\\n]*id|employer[ \\t\\r\\n]*id|fein)(?:$|[^0-9A-Za-z_])",
        ),
        npi_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:npi(?:$|[^0-9A-Za-z_])|provider[ \\t\\r\\n]*(?:(?:id|number)(?:$|[^0-9A-Za-z_])|#))",
        ),
        ssn_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:ssn|social[ \\t]+security(?:[ \\t]+number)?)[ \\t:=#-]{0,12}$",
        ),
        eth_cue: must_re(
            "(?i)(?:^|[^0-9A-Za-z_])(?:eth|ethereum|wallet|address|crypto|usdc|usdt)(?:$|[^0-9A-Za-z_])",
        ),
        three_groups: must_re(r"^[0-9]{3}[ \t][0-9]{3}[ \t][0-9]{4}$"),
        phone_cue: must_re(concat!(
            r"(?i)\b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b[^\n]{0,24}$|",
            r"\b(?:text|number)\b[ \t:#.]{0,3}$",
        )),
        ambiguous_street: must_re(
            r"\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\b",
        ),
        not_street: must_re(concat!(
            r"[ \t][a-z]|^[0-9]+[ \t]+[KMGTPkmgtp][Ii]?[Bb]\b|",
            r"\b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b",
        )),
        four_digits: must_re("[0-9]{4}"),
        ansi_sgr: must_re("\\x1b\\[[0-9;]*m"),
        ansi_partial: must_re("\\x1b(?:\\[[0-9;]*)?$"),
    }
}

fn is_ascii_word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_password_key_blocked_left(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '?' | '&')
}

fn is_cli_flag_left_delim(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n' | '\'' | '"' | '(' | '`')
}

fn prev_char(text: &str, byte_idx: usize) -> Option<char> {
    text[..byte_idx].chars().next_back()
}

fn next_char(text: &str, byte_idx: usize) -> Option<char> {
    text[byte_idx..].chars().next()
}

fn next_char_boundary(text: &str, byte_idx: usize) -> usize {
    if byte_idx >= text.len() {
        return text.len();
    }
    match text[byte_idx..].chars().next() {
        Some(ch) => byte_idx + ch.len_utf8(),
        None => text.len(),
    }
}

fn char_count(s: &str) -> usize {
    s.chars().count()
}

fn byte_index_of_char(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

fn tail_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    let total = char_count(s);
    if total <= max_chars {
        return s;
    }
    let skip = total - max_chars;
    &s[byte_index_of_char(s, skip)..]
}

fn char_window_around(text: &str, center_byte: usize, before: usize, after: usize) -> &str {
    let start_byte = if before == 0 {
        center_byte
    } else {
        text[..center_byte]
            .char_indices()
            .rev()
            .nth(before - 1)
            .map_or(0, |(idx, _)| idx)
    };
    let end_byte = center_byte + byte_index_of_char(&text[center_byte..], after);
    &text[start_byte..end_byte]
}

fn check_left_edge(rule: EdgeRule, text: &str, start: usize, matched: &str) -> bool {
    let prev = prev_char(text, start);
    match rule {
        EdgeRule::None => true,
        EdgeRule::Word => {
            let left_w = prev.is_some_and(is_ascii_word);
            let right_w = matched.chars().next().is_some_and(is_ascii_word);
            left_w != right_w
        }
        EdgeRule::SlackLeft => {
            if matched.starts_with("https://") {
                true
            } else {
                !prev.is_some_and(is_ascii_word)
            }
        }
        EdgeRule::PasswordKeyLeft => !prev.is_some_and(is_password_key_blocked_left),
        EdgeRule::CliLongFlagLeft => {
            let excluded = [
                "no", "without", "skip", "disable", "enable", "prompt", "ask",
            ];
            let first = matched
                .strip_prefix("--")
                .and_then(|s| s.split(['-', '_', '.']).next());
            prev.map_or(true, is_cli_flag_left_delim)
                && !first.is_some_and(|word| excluded.iter().any(|p| word.eq_ignore_ascii_case(p)))
        }
        EdgeRule::SpaceOrTabLeft => matches!(prev, Some(' ' | '\t')),
        EdgeRule::Semver => !matches!(prev, Some(c) if c == '.' || c.is_ascii_digit()),
        EdgeRule::HexHashLeft => {
            !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || matches!(c, '_' | '=' | '-'))
        }
        EdgeRule::JwtEdge => {
            !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-')
        }
        EdgeRule::CreditCard => !matches!(
            prev,
            Some(c) if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
        ),
        EdgeRule::Digit => !matches!(prev, Some(c) if c.is_ascii_digit()),
        EdgeRule::Ssn => !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '-'),
        EdgeRule::IpEdge => {
            !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '.')
        }
        EdgeRule::HexHashRight | EdgeRule::BearerRight | EdgeRule::SriRight => true,
    }
}

fn check_right_edge(rule: EdgeRule, text: &str, end: usize, matched: &str) -> bool {
    let next = next_char(text, end);
    match rule {
        EdgeRule::None => true,
        EdgeRule::Word => {
            let left_w = matched.chars().next_back().is_some_and(is_ascii_word);
            let right_w = next.is_some_and(is_ascii_word);
            left_w != right_w
        }
        EdgeRule::Semver => !matches!(next, Some(c) if c == '.' || c.is_ascii_digit()),
        EdgeRule::HexHashRight => !matches!(
            next,
            Some(c) if c.is_ascii_alphanumeric() || matches!(c, '_' | '=' | '@' | '.' | '-')
        ),
        EdgeRule::JwtEdge => {
            !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-')
        }
        EdgeRule::BearerRight => !matches!(
            next,
            Some(c) if c.is_ascii_alphanumeric()
                || matches!(c, '_' | '~' | '+' | '/' | '-' | '=')
        ),
        EdgeRule::CreditCard => !matches!(
            next,
            Some(c) if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
        ),
        EdgeRule::Digit => !matches!(next, Some(c) if c.is_ascii_digit()),
        EdgeRule::Ssn => !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '-'),
        EdgeRule::IpEdge => {
            !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '.')
        }
        EdgeRule::SriRight => {
            !matches!(next, Some(c) if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        }
        EdgeRule::SlackLeft
        | EdgeRule::PasswordKeyLeft
        | EdgeRule::CliLongFlagLeft
        | EdgeRule::SpaceOrTabLeft
        | EdgeRule::HexHashLeft => true,
    }
}

pub fn is_valid_luhn(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut total: u32 = 0;
    let mut dbl = false;
    for b in digits.bytes().rev() {
        let mut n = (b - b'0') as u32;
        if dbl {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        total += n;
        dbl = !dbl;
    }
    total % 10 == 0
}

pub fn is_valid_aba(digits: &str) -> bool {
    if digits.len() != 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = digits[..2].parse::<u32>() else {
        return false;
    };
    let valid_prefix = (1..=12).contains(&prefix)
        || (21..=32).contains(&prefix)
        || (61..=72).contains(&prefix)
        || prefix == 80;
    if !valid_prefix {
        return false;
    }
    let weights = [3u32, 7, 1];
    let sum: u32 = digits
        .bytes()
        .enumerate()
        .map(|(idx, b)| ((b - b'0') as u32) * weights[idx % 3])
        .sum();
    sum % 10 == 0
}

pub fn is_valid_npi(digits: &str) -> bool {
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let first = digits.as_bytes()[0];
    if first != b'1' && first != b'2' {
        return false;
    }
    is_valid_luhn(&format!("80840{digits}"))
}

pub fn is_valid_iban(raw: &str) -> bool {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let bytes = clean.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    if let Some(exp_len) = iban_expected_len(&clean[..2]) {
        if clean.len() != exp_len {
            return false;
        }
    }
    let rearranged = format!("{}{}", &clean[4..], &clean[..4]);
    let mut rem: u32 = 0;
    for b in rearranged.bytes() {
        rem = if b.is_ascii_digit() {
            (rem * 10 + (b - b'0') as u32) % 97
        } else {
            (rem * 100 + (b - b'A' + 10) as u32) % 97
        };
    }
    rem == 1
}

fn extract_valid_iban_end(text: &str, start: usize) -> Option<usize> {
    if start + 15 > text.len() {
        return None;
    }
    let rest = &text[start..];
    if !rest.is_char_boundary(2) || !rest.is_char_boundary(4) {
        return None;
    }
    let expected_len = iban_expected_len(&rest[..2])?;
    if !rest[2..4].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut alnum = String::with_capacity(expected_len);
    let mut prev_space = false;
    for (scanned, (rel_byte, ch)) in rest.char_indices().enumerate() {
        if scanned >= 48 {
            break;
        }
        if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
            alnum.push(ch);
            prev_space = false;
            if alnum.len() == expected_len {
                let end_pos = start + rel_byte + ch.len_utf8();
                if next_char(text, end_pos).is_some_and(char::is_alphanumeric) {
                    return None;
                }
                return if is_valid_iban(&alnum) {
                    Some(end_pos)
                } else {
                    None
                };
            }
        } else if ch == ' ' && !prev_space && alnum.len() >= 4 {
            prev_space = true;
        } else {
            break;
        }
    }
    None
}

fn is_valid_ssn(val: &str, full_text: &str, start: usize, eng: &CompiledEngine) -> bool {
    let (a, g, s) = if val.contains('-') || val.chars().any(char::is_whitespace) {
        let parts: Vec<&str> = val
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() != 3 {
            return false;
        }
        let (Ok(a), Ok(g), Ok(s)) = (
            parts[0].parse::<u32>(),
            parts[1].parse::<u32>(),
            parts[2].parse::<u32>(),
        ) else {
            return false;
        };
        (a, g, s)
    } else if val.len() == 9 && val.bytes().all(|b| b.is_ascii_digit()) {
        let left = char_window_around(full_text, start, 32, 0);
        if !eng.ssn_cue.is_match(left) {
            return false;
        }
        let (Ok(a), Ok(g), Ok(s)) = (
            val[..3].parse::<u32>(),
            val[3..5].parse::<u32>(),
            val[5..9].parse::<u32>(),
        ) else {
            return false;
        };
        (a, g, s)
    } else {
        return false;
    };
    a != 0 && a != 666 && a < 900 && g != 0 && s != 0
}

fn is_valid_env_secret_value(val: &str, eng: &CompiledEngine) -> bool {
    if eng.synth_re.is_match(val) || eng.code_expr_re.is_match(val) {
        return false;
    }
    val != DOC_STRIPE_SAMPLE && val != DOC_AWS_SAMPLE
}

fn is_valid_password_key(raw_key: &str, eng: &CompiledEngine) -> (bool, bool) {
    let Some(&first) = raw_key.as_bytes().first() else {
        return (false, false);
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return (false, false);
    }
    if raw_key == "PWD" || raw_key == "OLDPWD" {
        return (false, false);
    }
    let lower = raw_key.to_ascii_lowercase();
    if matches!(lower.as_str(), "password" | "passwd" | "passphrase")
        || lower.ends_with("_password")
        || lower.ends_with("-password")
        || lower.ends_with(".password")
        || lower.ends_with("_passwd")
        || lower.ends_with("-passwd")
        || lower.ends_with(".passwd")
        || lower.ends_with("_passphrase")
        || lower.ends_with("-passphrase")
        || lower.ends_with(".passphrase")
        || eng.pwd_camel_key.is_match(raw_key)
    {
        return (true, false);
    }
    if raw_key == "pwd"
        || raw_key == "Pwd"
        || eng.pwd_short_lower.is_match(&lower)
        || eng.pwd_short_camel.is_match(raw_key)
    {
        return (true, true);
    }
    (false, false)
}

fn is_repeated_mask(val: &str) -> bool {
    val.chars().all(|c| c == '*')
        || val.chars().all(|c| c == 'x' || c == 'X')
        || val.chars().all(|c| c == '.')
        || val.chars().all(|c| c == '\u{2022}')
        || val.chars().all(|c| c == '_')
        || val.chars().all(|c| c == '-')
}

fn is_percent_placeholder(val: &str) -> bool {
    if val.len() < 3 || !val.starts_with('%') || !val.ends_with('%') {
        return false;
    }
    let inner = &val[1..val.len() - 1];
    inner.chars().all(is_ascii_word)
}

fn is_windows_drive_path(val: &str) -> bool {
    let bytes = val.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_valid_password_value(
    val: &str,
    quoted: bool,
    is_pwd: bool,
    screaming_env: bool,
    eng: &CompiledEngine,
) -> bool {
    let cp_len = char_count(val);
    if !(8..=256).contains(&cp_len) {
        return false;
    }
    if val.starts_with('=') || val.starts_with('>') || val.starts_with(':') {
        return false;
    }
    if val == DOC_STRIPE_SAMPLE || val == DOC_AWS_SAMPLE || eng.synth_re.is_match(val) {
        return false;
    }
    let lower = val.to_lowercase();
    if PASSWORD_REJECT_LOWER.contains(&lower.as_str()) {
        return false;
    }
    if lower.starts_with("op://")
        || lower.starts_with("vault:")
        || lower.starts_with("arn:aws:")
        || lower.starts_with("/run/secrets/")
        || lower.starts_with("$(")
        || lower.starts_with("${{")
        || lower.starts_with("{{")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
        return false;
    }
    if (val.starts_with('<') && val.ends_with('>'))
        || (val.starts_with('{') && val.ends_with('}'))
        || (val.starts_with('[') && val.ends_with(']'))
        || val.starts_with('$')
        || is_percent_placeholder(val)
    {
        return false;
    }
    if is_repeated_mask(val) {
        return false;
    }
    if screaming_env {
        if eng.screaming_code_ref.is_match(val) {
            return false;
        }
    } else {
        if eng.code_expr_re.is_match(val) || eng.pwd_rust_path.is_match(val) {
            return false;
        }
        let has_paren = val.contains('(') || val.contains(')');
        if !quoted && (has_paren || eng.pwd_camel_val.is_match(val)) {
            return false;
        }
    }
    !(is_pwd
        && (val.starts_with('/')
            || val.starts_with("./")
            || val.starts_with("../")
            || val.starts_with("~/")
            || is_windows_drive_path(val)))
}

struct MatchCtx<'a> {
    val: &'a str,
    full_text: &'a str,
    start: usize,
    end: usize,
    full_start: usize,
    key_span: Option<(usize, usize)>,
}

fn validate_password_kv(ctx: &MatchCtx<'_>, eng: &CompiledEngine) -> bool {
    let Some((k_start, k_end)) = ctx.key_span else {
        return false;
    };
    let raw_key = &ctx.full_text[k_start..k_end];
    let (ok, is_pwd) = is_valid_password_key(raw_key, eng);
    if !ok || k_end > ctx.start {
        return false;
    }
    let between = &ctx.full_text[k_end..ctx.start];
    if between.contains("==")
        || between.contains("!=")
        || between.contains("<=")
        || between.contains(">=")
        || between.contains("=>")
        || between.contains("::")
    {
        return false;
    }
    let quoted = matches!(prev_char(ctx.full_text, ctx.start), Some('"' | '\''));
    let is_env = eng.screaming_env_key.is_match(raw_key);
    is_valid_password_value(ctx.val, quoted, is_pwd, is_env, eng)
}

fn is_valid_email(val: &str, full_text: &str, end: usize) -> bool {
    let lower = val.to_ascii_lowercase();
    for suffix in &[
        "@example.com",
        "@example.org",
        "@example.net",
        "@localhost",
        "@test.local",
    ] {
        if lower.ends_with(suffix) {
            return false;
        }
    }
    if lower.starts_with("git@") {
        let before = char_window_around(full_text, end - val.len(), 6, 0);
        if full_text[end..].starts_with(':')
            || (full_text[end..].starts_with('/') && before.eq_ignore_ascii_case("ssh://"))
        {
            return false;
        }
    }
    for retina in &["@1x.", "@2x.", "@3x.", "@4x."] {
        if let Some((_, ext)) = lower.rsplit_once(retina) {
            if matches!(ext, "png" | "jpg" | "jpeg" | "svg" | "webp" | "gif") {
                return false;
            }
        }
    }
    true
}

fn validate_candidate(kind: ValidatorKind, ctx: &MatchCtx<'_>, eng: &CompiledEngine) -> bool {
    let val = ctx.val;
    let full_text = ctx.full_text;
    let start = ctx.start;
    let end = ctx.end;
    match kind {
        ValidatorKind::None | ValidatorKind::Iban => true,
        ValidatorKind::NotSynthetic => !eng.synth_re.is_match(val),
        ValidatorKind::NotDocAws => val != DOC_AWS_SAMPLE,
        ValidatorKind::NotDocStripe => val != DOC_STRIPE_SAMPLE,
        ValidatorKind::EnvSecret => is_valid_env_secret_value(val, eng),
        ValidatorKind::Jwt => {
            // Keep the large repetition counts out of the compiled pattern.
            let mut parts = val.split('.');
            parts.next().is_some_and(|p| p.len() <= 8195)
                && parts.next().is_some_and(|p| p.len() <= 16387)
        }
        ValidatorKind::PasswordKv => validate_password_kv(ctx, eng),
        ValidatorKind::PasswordCliLong => {
            let quoted = matches!(prev_char(full_text, start), Some('"' | '\''));
            is_valid_password_value(val, quoted, false, false, eng)
        }
        ValidatorKind::PasswordMysqlShort => {
            let cp_len = char_count(val);
            let left = char_window_around(full_text, ctx.full_start, 64, 0);
            let quoted = matches!(prev_char(full_text, start), Some('"' | '\''));
            let ok_val = is_valid_password_value(val, quoted, false, false, eng);
            (8..=128).contains(&cp_len) && eng.mysql_cue.is_match(left) && ok_val
        }
        ValidatorKind::PasswordUrlQuery => {
            let cp_len = char_count(val);
            (8..=128).contains(&cp_len) && is_valid_password_value(val, false, false, false, eng)
        }
        ValidatorKind::TwilioContext => eng
            .twilio_cue
            .is_match(char_window_around(full_text, start, 48, 48)),
        ValidatorKind::CreditCardLuhn => {
            let digits: String = val.chars().filter(char::is_ascii_digit).collect();
            let is_unix_ms = digits.len() == 13
                && digits.starts_with('1')
                && matches!(digits.as_bytes().get(1), Some(b'6'..=b'9'));
            !is_unix_ms && is_valid_luhn(&digits)
        }
        ValidatorKind::RoutingAba => {
            eng.routing_cue
                .is_match(char_window_around(full_text, start, 36, 0))
                && is_valid_aba(val)
        }
        ValidatorKind::TinEin => {
            val.len() >= 2
                && VALID_EIN_PREFIXES.contains(&&val[..2])
                && eng
                    .ein_cue
                    .is_match(char_window_around(full_text, start, 48, 0))
        }
        ValidatorKind::Npi => {
            eng.npi_cue
                .is_match(char_window_around(full_text, start, 32, 0))
                && is_valid_npi(val)
        }
        ValidatorKind::Ssn => is_valid_ssn(val, full_text, start, eng),
        ValidatorKind::Email => is_valid_email(val, full_text, end),
        ValidatorKind::Phone => {
            if !eng.three_groups.is_match(val) {
                return true;
            }
            // Only ASCII words count. Keep one place per UTF-16 unit.
            let left = char_window_around(full_text, start, 40, 0);
            if left.is_ascii() {
                return eng.phone_cue.is_match(left);
            }
            let context: String = left
                .encode_utf16()
                .map(|u| if u < 128 { u as u8 as char } else { '!' })
                .collect();
            eng.phone_cue.is_match(&context)
        }
        ValidatorKind::Street => {
            !eng.ambiguous_street.is_match(val) || !eng.not_street.is_match(val)
        }
        ValidatorKind::FourDigits => eng.four_digits.is_match(val),
        ValidatorKind::CryptoEthContext => {
            if val.starts_with("0x") {
                eng.eth_cue
                    .is_match(char_window_around(full_text, start, 48, 48))
            } else {
                true
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub category: String,
    pub is_secret: bool,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug)]
struct InternalHit {
    category: String,
    is_secret: bool,
    start: usize,
    end: usize,
    is_prefix: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOptions {
    pub enabled: bool,
    pub categories: Option<HashSet<String>>,
    pub only_secrets: bool,
    pub code_diff_immunity: bool,
    pub style: String,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    pub strip_ansi: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            categories: None,
            only_secrets: false,
            code_diff_immunity: true,
            style: "placeholder".to_string(),
            allowlist: Vec::new(),
            denylist: Vec::new(),
            strip_ansi: false,
        }
    }
}

impl ScanOptions {
    pub fn from_policy(policy: &Policy) -> Self {
        let cats: HashSet<String> = policy.effective_categories().into_iter().collect();
        Self {
            enabled: policy.pii_redaction.enabled,
            categories: Some(cats),
            only_secrets: false,
            code_diff_immunity: policy.pii_redaction.code_diff_immunity,
            style: policy.pii_redaction.style.clone(),
            allowlist: policy.pii_redaction.allowlist.clone(),
            denylist: policy.pii_redaction.denylist.clone(),
            strip_ansi: false,
        }
    }
}

pub fn strip_ansi_sgr(text: &str) -> String {
    if text.contains("\x1b[") {
        engine().ansi_sgr.replace_all(text, "").into_owned()
    } else {
        text.to_string()
    }
}

fn scan_internal(text: &str, options: &ScanOptions) -> (Vec<InternalHit>, Vec<(usize, usize)>) {
    if text.is_empty() || !options.enabled {
        return (Vec::new(), Vec::new());
    }
    let eng = engine();
    let allow_set: Option<HashSet<&str>> = if options.allowlist.is_empty() {
        None
    } else {
        Some(options.allowlist.iter().map(String::as_str).collect())
    };

    let mut immune = Vec::new();
    if options.code_diff_immunity {
        for ir in &eng.immune {
            let mut pos = 0;
            while pos < text.len() {
                let Some(m) = ir.re.find_at(text, pos) else {
                    break;
                };
                if m.start() == m.end() {
                    pos = next_char_boundary(text, m.start());
                    continue;
                }
                let matched = m.as_str();
                if check_left_edge(ir.left, text, m.start(), matched)
                    && check_right_edge(ir.right, text, m.end(), matched)
                {
                    immune.push((m.start(), m.end()));
                    pos = m.end();
                } else {
                    pos = next_char_boundary(text, m.start());
                }
            }
        }
    }

    let overlaps_immune =
        |s: usize, e: usize| -> bool { immune.iter().any(|&(is, ie)| ie > s && is < e) };

    let mut candidates: Vec<InternalHit> = Vec::new();

    // PEM_PRIVATE_KEY linear two-anchor scan (avoids 16384-state repetition NFA)
    let pem_allowed = options
        .categories
        .as_ref()
        .map_or(true, |set| set.contains("PEM_PRIVATE_KEY"));
    if pem_allowed {
        let mut pos = 0;
        while pos < text.len() {
            let Some(bm) = eng.pem_begin.find_at(text, pos) else {
                break;
            };
            let rest = &text[bm.end()..];
            let mut matched_end = None;
            if let Some(em) = eng.pem_end.find(rest) {
                let inner_chars = char_count(&rest[..em.start()]);
                if inner_chars >= 1 {
                    matched_end = Some(bm.end() + em.end());
                }
            } else {
                matched_end = Some(text.len());
            }
            if let Some(end) = matched_end {
                let val = &text[bm.start()..end];
                let allowed = allow_set.as_ref().is_some_and(|s| s.contains(val));
                if !allowed {
                    candidates.push(InternalHit {
                        category: "PEM_PRIVATE_KEY".to_string(),
                        is_secret: true,
                        start: bm.start(),
                        end,
                        is_prefix: false,
                    });
                }
                pos = end.max(next_char_boundary(text, bm.start()));
            } else {
                pos = next_char_boundary(text, bm.start());
            }
        }
    }

    for rule in &eng.detectors {
        if options.only_secrets && !rule.is_secret {
            continue;
        }
        if let Some(cat_set) = &options.categories {
            let has_cat = cat_set.contains(rule.category);
            let env_compat =
                rule.category == "PASSWORD" && cat_set.contains("ENV_SECRET_ASSIGNMENT");
            if !has_cat && !env_compat {
                continue;
            }
        }

        if let Some(group_idx) = rule.value_group {
            let mut locs = rule.re.capture_locations();
            let mut pos = 0;
            while pos < text.len() {
                let Some(full_m) = rule.re.captures_read_at(&mut locs, text, pos) else {
                    break;
                };
                if full_m.start() == full_m.end() {
                    pos = next_char_boundary(text, full_m.start());
                    continue;
                }
                let full_str = full_m.as_str();
                if !check_left_edge(rule.left, text, full_m.start(), full_str)
                    || !check_right_edge(rule.right, text, full_m.end(), full_str)
                {
                    pos = next_char_boundary(text, full_m.start());
                    continue;
                }
                let Some((g_start, g_end)) = locs.get(group_idx) else {
                    pos = next_char_boundary(text, full_m.start());
                    continue;
                };
                let val = &text[g_start..g_end];
                if let Some(aset) = &allow_set {
                    if aset.contains(val) || aset.contains(full_str) {
                        pos = full_m.end();
                        continue;
                    }
                }
                if rule.stage == Stage::Post
                    && options.code_diff_immunity
                    && overlaps_immune(g_start, g_end)
                {
                    pos = next_char_boundary(text, full_m.start());
                    continue;
                }
                let key_span = (group_idx == 2).then(|| locs.get(1)).flatten();
                let ctx = MatchCtx {
                    val,
                    full_text: text,
                    start: g_start,
                    end: g_end,
                    full_start: full_m.start(),
                    key_span,
                };
                if !validate_candidate(rule.validator, &ctx, eng) {
                    pos = next_char_boundary(text, full_m.start());
                    continue;
                }
                candidates.push(InternalHit {
                    category: rule.category.to_string(),
                    is_secret: rule.is_secret,
                    start: g_start,
                    end: g_end,
                    is_prefix: false,
                });
                pos = full_m.end();
            }
        } else {
            let mut pos = 0;
            while pos < text.len() {
                let Some(m) = rule.re.find_at(text, pos) else {
                    break;
                };
                if m.start() == m.end() {
                    pos = next_char_boundary(text, m.start());
                    continue;
                }
                let start = m.start();
                let mut end = m.end();
                let matched = m.as_str();
                if !check_left_edge(rule.left, text, start, matched) {
                    pos = next_char_boundary(text, start);
                    continue;
                }
                if rule.validator == ValidatorKind::Iban {
                    let Some(iban_end) = extract_valid_iban_end(text, start) else {
                        pos = next_char_boundary(text, start);
                        continue;
                    };
                    end = iban_end;
                } else if !check_right_edge(rule.right, text, end, matched) {
                    pos = next_char_boundary(text, start);
                    continue;
                }
                let val = &text[start..end];
                if let Some(aset) = &allow_set {
                    if aset.contains(val) || aset.contains(matched) {
                        pos = end;
                        continue;
                    }
                }
                if rule.stage == Stage::Post
                    && options.code_diff_immunity
                    && overlaps_immune(start, end)
                {
                    pos = next_char_boundary(text, start);
                    continue;
                }
                let ctx = MatchCtx {
                    val,
                    full_text: text,
                    start,
                    end,
                    full_start: start,
                    key_span: None,
                };
                if !validate_candidate(rule.validator, &ctx, eng) {
                    pos = next_char_boundary(text, start);
                    continue;
                }
                candidates.push(InternalHit {
                    category: rule.category.to_string(),
                    is_secret: rule.is_secret,
                    start,
                    end,
                    is_prefix: false,
                });
                pos = end;
            }
        }
    }

    let custom_allowed = options
        .categories
        .as_ref()
        .map_or(true, |set| set.contains("CUSTOM_DENYLIST"));
    if !options.denylist.is_empty() && custom_allowed {
        for term in &options.denylist {
            if term.is_empty() {
                continue;
            }
            let is_prefix = term.ends_with('-') || term.ends_with('_');
            let mut next_start = 0;
            for (idx, mut end) in find_case_insensitive_ascii_or_utf8(text, term) {
                if idx < next_start {
                    continue;
                }
                if is_prefix {
                    while let Some(ch) = next_char(text, end) {
                        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                            end += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                }
                // Skip the entire identifier even when it was allowed.
                next_start = end;
                let matched_val = &text[idx..end];
                let allowed = allow_set
                    .as_ref()
                    .is_some_and(|s| s.contains(matched_val) || s.contains(term.as_str()));
                if !allowed {
                    candidates.push(InternalHit {
                        category: "CUSTOM_DENYLIST".to_string(),
                        is_secret: true,
                        start: idx,
                        end,
                        is_prefix,
                    });
                }
            }
        }
    }

    // The longer match wins, with the sign-in label even if it includes padding.
    let tokens: HashSet<usize> = candidates
        .iter()
        .filter(|h| h.category == "JWT_BEARER")
        .map(|h| h.start)
        .collect();
    for hit in &mut candidates {
        if matches!(hit.category.as_str(), "API_KEY" | "ENV_SECRET_ASSIGNMENT")
            && tokens.contains(&hit.start)
        {
            hit.category = "JWT_BEARER".to_string();
        }
    }

    candidates.sort_by(|a, b| {
        let sec_ord = b.is_secret.cmp(&a.is_secret);
        let len_a = a.end - a.start;
        let len_b = b.end - b.start;
        sec_ord
            .then_with(|| len_b.cmp(&len_a))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut kept: Vec<InternalHit> = Vec::new();
    for cand in candidates {
        if !kept
            .iter()
            .any(|k| cand.start < k.end && cand.end > k.start)
        {
            kept.push(cand);
        }
    }
    kept.sort_by_key(|c| c.start);
    (kept, immune)
}

fn find_case_insensitive_ascii_or_utf8(haystack: &str, needle: &str) -> Vec<(usize, usize)> {
    let mut results = Vec::new();
    if needle.is_ascii() {
        let needle_lower = needle.to_ascii_lowercase();
        let n_bytes = needle_lower.as_bytes();
        let h_bytes = haystack.as_bytes();
        let mut pos = 0;
        while pos + n_bytes.len() <= h_bytes.len() {
            if !haystack.is_char_boundary(pos) || !haystack.is_char_boundary(pos + n_bytes.len()) {
                pos += 1;
                continue;
            }
            let slice = &h_bytes[pos..pos + n_bytes.len()];
            if slice
                .iter()
                .zip(n_bytes.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
            {
                results.push((pos, pos + n_bytes.len()));
                pos += n_bytes.len().max(1);
            } else {
                pos = next_char_boundary(haystack, pos);
            }
        }
    } else {
        let needle_chars: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
        let hay_indices: Vec<(usize, char)> = haystack.char_indices().collect();
        let mut idx = 0;
        while idx < hay_indices.len() {
            let start_byte = hay_indices[idx].0;
            let mut matched_chars = Vec::new();
            let mut end_idx = idx;
            while end_idx < hay_indices.len() && matched_chars.len() < needle_chars.len() {
                matched_chars.extend(hay_indices[end_idx].1.to_lowercase());
                end_idx += 1;
            }
            if matched_chars == needle_chars {
                let end_byte = if end_idx < hay_indices.len() {
                    hay_indices[end_idx].0
                } else {
                    haystack.len()
                };
                results.push((start_byte, end_byte));
                idx = end_idx.max(idx + 1);
            } else {
                idx += 1;
            }
        }
    }
    results
}

pub fn scan(text: &str, options: &ScanOptions) -> Vec<Detection> {
    let normalized;
    let target = if options.strip_ansi && text.contains("\x1b[") {
        normalized = strip_ansi_sgr(text);
        normalized.as_str()
    } else {
        text
    };
    let (hits, _) = scan_internal(target, options);
    hits.into_iter()
        .map(|h| Detection {
            category: h.category,
            is_secret: h.is_secret,
            start: h.start,
            end: h.end,
        })
        .collect()
}

fn fnv1a_hex(val: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for unit in val.encode_utf16() {
        h ^= unit as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    format!("{h:08x}")
}

fn format_tag(
    category: &str,
    is_secret: bool,
    value: &str,
    style: &str,
    counts: &mut HashMap<String, usize>,
) -> String {
    match style {
        "category-tag" => format!("[{category}]"),
        "indexed-placeholder" => {
            let entry = counts.entry(category.to_string()).or_insert(0);
            *entry += 1;
            format!("[{category}_{entry}]")
        }
        "mask" => {
            if is_secret {
                format!("[{category}_REDACTED]")
            } else {
                let prefix: String = value.chars().take(3).collect();
                format!("{prefix}***")
            }
        }
        // A short hash of a password can be guessed back.
        "hash" if !is_secret || category == "CUSTOM_DENYLIST" => {
            format!("[{category}_{}]", fnv1a_hex(value))
        }
        _ => {
            if is_secret {
                format!("[{category}_REDACTED]")
            } else {
                format!("[{category}]")
            }
        }
    }
}

pub fn redact(text: &str) -> String {
    redact_with_options(text, &ScanOptions::default())
}

pub fn redact_with_policy(text: &str, policy: &Policy) -> String {
    redact_with_options(text, &ScanOptions::from_policy(policy))
}

pub fn redact_with_options(text: &str, options: &ScanOptions) -> String {
    let normalized;
    let target = if options.strip_ansi && text.contains("\x1b[") {
        normalized = strip_ansi_sgr(text);
        normalized.as_str()
    } else {
        text
    };
    let (hits, _) = scan_internal(target, options);
    if hits.is_empty() {
        return target.to_string();
    }
    let mut counts = HashMap::new();
    let mut out = String::with_capacity(target.len());
    let mut cur = 0;
    for h in hits {
        out.push_str(&target[cur..h.start]);
        out.push_str(&format_tag(
            &h.category,
            h.is_secret,
            &target[h.start..h.end],
            &options.style,
            &mut counts,
        ));
        cur = h.end;
    }
    out.push_str(&target[cur..]);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamOptions {
    pub holdback_chars: usize,
    pub left_context_chars: usize,
    pub max_token_chars: usize,
    pub max_block_chars: usize,
    pub scan_options: ScanOptions,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            holdback_chars: 256,
            left_context_chars: 96,
            max_token_chars: 2048,
            max_block_chars: 4096,
            scan_options: ScanOptions::default(),
        }
    }
}

impl StreamOptions {
    pub fn from_policy(policy: &Policy) -> Self {
        Self {
            holdback_chars: policy.pii_redaction.holdback_chars,
            left_context_chars: 96,
            max_token_chars: policy.pii_redaction.max_token_chars,
            max_block_chars: policy.pii_redaction.max_block_chars,
            scan_options: ScanOptions::from_policy(policy),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DrainMode {
    Pem,
    Uri,
    EnvVal,
    EnvValDouble,
    EnvValSingle,
    Token,
    Bearer,
    Padded,
    Assignment,
    CustomIdent,
}

impl DrainMode {
    fn is_stop_char(self, ch: char) -> bool {
        match self {
            Self::Pem => false,
            Self::Uri => ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>'),
            Self::EnvVal => {
                let q_or_sep = matches!(ch, '\'' | '"' | '`' | ',' | ';');
                let shell_op = matches!(ch, '&' | '|' | '<' | '>');
                ch.is_whitespace() || q_or_sep || shell_op
            }
            Self::EnvValDouble => matches!(ch, '"' | '\r' | '\n'),
            Self::EnvValSingle => matches!(ch, '\'' | '\r' | '\n'),
            Self::Token => {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '"' | '\''
                            | '`'
                            | '<'
                            | '>'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | ','
                            | ';'
                    )
            }
            Self::CustomIdent => !is_jwt_char(ch),
            Self::Bearer => !is_jwt_char(ch) && !matches!(ch, '.' | '~' | '+' | '/' | '='),
            Self::Padded => !is_jwt_char(ch) && !matches!(ch, '~' | '+' | '/' | '='),
            Self::Assignment => {
                ch.is_ascii_whitespace() || matches!(ch, '\x0b' | '\'' | '"' | '`' | ',' | ';')
            }
        }
    }
}

fn is_jwt_char(c: char) -> bool {
    is_ascii_word(c) || c == '-'
}

// Only the last three parts can still be a token. Return the start and how
// many letters can follow before we need to look again.
fn find_pending_jwt_start(win: &str) -> Option<(usize, usize)> {
    let mut end = win.len();
    let mut result = None;
    for _ in 0..3 {
        let part = win[..end].rsplit(|c| !is_jwt_char(c)).next()?;
        let start = end - part.len();
        if part.starts_with("eyJ") && part.len() <= 8195 {
            let mut rest = win[end..].split('.').skip(1);
            let room = match (rest.next(), rest.next()) {
                (None, _) => Some(8195 - part.len()),
                (Some("" | "e" | "ey"), None) => Some(0),
                (Some(p), sig) if p.starts_with("eyJ") && p.len() <= 16387 => match sig {
                    None => Some(16387 - p.len()),
                    Some(s) if s.len() <= 15 => Some(0),
                    _ => None,
                },
                _ => None,
            };
            if let Some(room) = room {
                result = Some((start, room));
            }
        }
        if start == 0 || win.as_bytes()[start - 1] != b'.' {
            break;
        }
        end = start - 1;
    }
    result
}

fn find_pending_uri_start(win: &str) -> Option<usize> {
    let sep = win.rfind("://")?;
    let after = &win[sep + 3..];
    if after
        .chars()
        .any(|c| c.is_whitespace() || c == '\'' || c == '"')
    {
        return None;
    }
    let db_schemes = [
        "postgresql",
        "postgres",
        "mongodb+srv",
        "mongodb",
        "mariadb",
        "mysql",
        "rediss",
        "redis",
        "amqps",
        "amqp",
    ];
    let before = &win[..sep];
    let before_lower = before.to_ascii_lowercase();
    for scheme in db_schemes {
        if before_lower.ends_with(scheme) {
            let start = sep - scheme.len();
            let prev_ok = match prev_char(win, start) {
                None => true,
                Some(c) => c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | '=' | ','),
            };
            if prev_ok {
                return Some(start);
            }
        }
    }
    for http_scheme in ["https", "http"] {
        if before_lower.ends_with(http_scheme) && !after.contains('/') && !after.contains('@') {
            if let Some((user_part, pass_part)) = after.split_once(':') {
                let has_cred_shape = !user_part.is_empty()
                    && user_part.len() <= 64
                    && !pass_part.is_empty()
                    && !pass_part.bytes().all(|b| b.is_ascii_digit());
                if has_cred_shape {
                    let start = sep - http_scheme.len();
                    let prev_ok = match prev_char(win, start) {
                        None => true,
                        Some(c) => {
                            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | '=' | ',')
                        }
                    };
                    if prev_ok {
                        return Some(start);
                    }
                }
            }
        }
    }
    None
}

struct PendingQuotedPwd {
    match_start: usize,
    val_start: usize,
    quote: char,
    max_len: usize,
    is_pwd: bool,
    is_env: bool,
}

fn find_pending_quoted_pwd(win: &str, eng: &CompiledEngine) -> Option<PendingQuotedPwd> {
    let mut locs = eng.pending_pwd_kv.capture_locations();
    let mut pos = 0;
    while pos < win.len() {
        let Some(m) = eng.pending_pwd_kv.captures_read_at(&mut locs, win, pos) else {
            break;
        };
        let full_s = m.as_str();
        if check_left_edge(EdgeRule::PasswordKeyLeft, win, m.start(), full_s) {
            if let Some((ks, ke)) = locs.get(1) {
                let raw_key = &win[ks..ke];
                let (ok, is_pwd) = is_valid_password_key(raw_key, eng);
                if ok {
                    let (vs, quote) = if let Some((s2, _)) = locs.get(2) {
                        (s2, '"')
                    } else if let Some((s3, _)) = locs.get(3) {
                        (s3, '\'')
                    } else {
                        break;
                    };
                    let between = &win[ke..vs];
                    let bad_op = between.contains("==")
                        || between.contains("!=")
                        || between.contains("<=")
                        || between.contains(">=")
                        || between.contains("=>")
                        || between.contains("::");
                    if !bad_op {
                        let is_env = eng.screaming_env_key.is_match(raw_key);
                        return Some(PendingQuotedPwd {
                            match_start: m.start(),
                            val_start: vs,
                            quote,
                            max_len: 256,
                            is_pwd,
                            is_env,
                        });
                    }
                }
            }
        }
        pos = next_char_boundary(win, m.start());
    }

    let mut cli_locs = eng.pending_pwd_cli.capture_locations();
    let mut cli_pos = 0;
    while cli_pos < win.len() {
        let Some(m) = eng
            .pending_pwd_cli
            .captures_read_at(&mut cli_locs, win, cli_pos)
        else {
            break;
        };
        if check_left_edge(EdgeRule::CliLongFlagLeft, win, m.start(), m.as_str()) {
            let (vs, quote) = if let Some((s1, _)) = cli_locs.get(1) {
                (s1, '"')
            } else if let Some((s2, _)) = cli_locs.get(2) {
                (s2, '\'')
            } else {
                break;
            };
            return Some(PendingQuotedPwd {
                match_start: m.start(),
                val_start: vs,
                quote,
                max_len: 256,
                is_pwd: false,
                is_env: false,
            });
        }
        cli_pos = next_char_boundary(win, m.start());
    }

    let mut my_locs = eng.pending_pwd_mysql.capture_locations();
    let mut my_pos = 0;
    while my_pos < win.len() {
        let Some(m) = eng
            .pending_pwd_mysql
            .captures_read_at(&mut my_locs, win, my_pos)
        else {
            break;
        };
        if check_left_edge(EdgeRule::SpaceOrTabLeft, win, m.start(), m.as_str()) {
            let left = char_window_around(win, m.start(), 64, 0);
            if eng.mysql_cue.is_match(left) {
                let (vs, quote) = if let Some((s1, _)) = my_locs.get(1) {
                    (s1, '"')
                } else if let Some((s2, _)) = my_locs.get(2) {
                    (s2, '\'')
                } else {
                    break;
                };
                return Some(PendingQuotedPwd {
                    match_start: m.start(),
                    val_start: vs,
                    quote,
                    max_len: 128,
                    is_pwd: false,
                    is_env: false,
                });
            }
        }
        my_pos = next_char_boundary(win, m.start());
    }

    None
}

pub struct StreamRedactor {
    eff_holdback: usize,
    eff_left: usize,
    eff_max_token: usize,
    eff_max_block: usize,
    scan_options: ScanOptions,
    pem_active: bool,
    jwt_active: bool,
    token_room: usize,
    bearer_room: bool,
    uri_active: bool,
    pwd_active: bool,
    left_context: String,
    buf: String,
    ansi_carry: String,
    drain_mode: Option<DrainMode>,
    drain_tail: String,
    style_counts: HashMap<String, usize>,
}

impl Default for StreamRedactor {
    fn default() -> Self {
        Self::new(StreamOptions::default())
    }
}

impl StreamRedactor {
    pub fn new(options: StreamOptions) -> Self {
        let longest_denylist = options
            .scan_options
            .denylist
            .iter()
            .map(|s| char_count(s))
            .max()
            .unwrap_or(0);
        let mut eff_holdback = options.holdback_chars.max(32).max(longest_denylist);
        // An allowed value can still grow into a denied identifier.
        for term in &options.scan_options.allowlist {
            eff_holdback = eff_holdback.max(char_count(term).min(options.max_token_chars));
        }
        let eff_left = options.left_context_chars.max(48);
        let eff_max_token = options.max_token_chars.max(eff_holdback);
        let eff_max_block = options.max_block_chars.max(eff_max_token);

        let cat_check = |name: &str| -> bool {
            options.scan_options.enabled
                && options
                    .scan_options
                    .categories
                    .as_ref()
                    .map_or(true, |set| set.contains(name))
        };
        let pwd_active = cat_check("PASSWORD") || cat_check("ENV_SECRET_ASSIGNMENT");

        Self {
            // Retain a split header even with the longest allowed key type.
            eff_holdback: if cat_check("PEM_PRIVATE_KEY") {
                eff_holdback.max(51)
            } else {
                eff_holdback
            },
            eff_left,
            eff_max_token,
            eff_max_block,
            pem_active: cat_check("PEM_PRIVATE_KEY"),
            jwt_active: cat_check("JWT_BEARER"),
            token_room: 0,
            bearer_room: false,
            uri_active: cat_check("DATABASE_URI"),
            pwd_active,
            scan_options: options.scan_options,
            left_context: String::new(),
            buf: String::new(),
            ansi_carry: String::new(),
            drain_mode: None,
            drain_tail: String::new(),
            style_counts: HashMap::new(),
        }
    }

    pub fn from_policy(policy: &Policy) -> Self {
        Self::new(StreamOptions::from_policy(policy))
    }

    fn update_left_context(&mut self, appended: &str) {
        let combined = format!("{}{}", self.left_context, appended);
        self.left_context = tail_chars(&combined, self.eff_left).to_string();
    }

    fn emit_buf_prefix(&mut self, cut_byte_in_buf: usize, buf_hits: &[InternalHit]) -> String {
        if cut_byte_in_buf == 0 {
            return String::new();
        }
        let base = self.left_context.len();
        let cut_w = base + cut_byte_in_buf;
        let raw = &self.buf[..cut_byte_in_buf];
        let mut out = String::with_capacity(raw.len());
        let mut cur = 0usize;
        for h in buf_hits {
            if h.end > cut_w || h.start < base {
                continue;
            }
            let rs = h.start - base;
            let re = h.end - base;
            if rs < cur || re > raw.len() {
                continue;
            }
            out.push_str(&raw[cur..rs]);
            out.push_str(&format_tag(
                &h.category,
                h.is_secret,
                &raw[rs..re],
                &self.scan_options.style,
                &mut self.style_counts,
            ));
            cur = re;
        }
        out.push_str(&raw[cur..]);
        let consumed = raw.to_string();
        self.update_left_context(&consumed);
        self.buf.drain(..cut_byte_in_buf);
        out
    }

    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        let eng = engine();
        let incoming_owned;
        let mut incoming = chunk;

        if self.scan_options.strip_ansi {
            let combined_ansi = format!("{}{}", self.ansi_carry, incoming);
            self.ansi_carry.clear();
            if let Some(pm) = eng.ansi_partial.find(&combined_ansi) {
                if char_count(&combined_ansi[pm.start()..]) <= 16 {
                    self.ansi_carry = combined_ansi[pm.start()..].to_string();
                    incoming_owned = strip_ansi_sgr(&combined_ansi[..pm.start()]);
                } else {
                    incoming_owned = strip_ansi_sgr(&combined_ansi);
                }
            } else {
                incoming_owned = strip_ansi_sgr(&combined_ansi);
            }
            if incoming_owned.is_empty() {
                return String::new();
            }
            incoming = incoming_owned.as_str();
        }

        if !self.scan_options.enabled {
            return incoming.to_string();
        }

        let reassembled;
        if let Some(mode) = self.drain_mode {
            match mode {
                DrainMode::Pem => {
                    reassembled = format!("{}{}", self.drain_tail, incoming);
                    if let Some(em) = eng.pem_end.find(&reassembled) {
                        self.update_left_context(em.as_str());
                        self.drain_mode = None;
                        self.drain_tail.clear();
                        incoming = &reassembled[em.end()..];
                        if incoming.is_empty() {
                            return String::new();
                        }
                    } else {
                        self.drain_tail = tail_chars(&reassembled, 64).to_string();
                        return String::new();
                    }
                }
                mut other_mode => {
                    let mut stop_byte = None;
                    for (b_idx, ch) in incoming.char_indices() {
                        if other_mode == DrainMode::Bearer && ch == '=' {
                            other_mode = DrainMode::Padded;
                            self.drain_mode = Some(other_mode);
                        }
                        if other_mode.is_stop_char(ch) {
                            stop_byte = Some(b_idx);
                            break;
                        }
                    }
                    if let Some(sb) = stop_byte {
                        self.drain_mode = None;
                        self.drain_tail.clear();
                        incoming = &incoming[sb..];
                    } else {
                        return String::new();
                    }
                }
            }
        }

        self.buf.push_str(incoming);
        if incoming.len() < self.token_room
            && incoming
                .chars()
                .all(|c| is_jwt_char(c) || (self.bearer_room && ".~+/".contains(c)))
        {
            self.token_room -= incoming.len();
            return String::new();
        }
        self.token_room = 0;
        self.bearer_room = false;
        let win = format!("{}{}", self.left_context, self.buf);
        let base = self.left_context.len();

        let buf_chars = char_count(&self.buf);
        let safe_cut_chars = buf_chars.saturating_sub(self.eff_holdback);
        let mut safe_cut = byte_index_of_char(&self.buf, safe_cut_chars);

        let mut open_pem_start = None;
        if self.pem_active {
            let mut pos = base;
            while pos < win.len() {
                let Some(pm) = eng.pem_begin.find_at(&win, pos) else {
                    break;
                };
                if pm.start() >= base && !eng.pem_end.is_match(&win[pm.end()..]) {
                    open_pem_start = Some(pm.start());
                    safe_cut = safe_cut.min(pm.start() - base);
                    break;
                }
                pos = pm.end().max(next_char_boundary(&win, pm.start()));
            }
        }

        // Token detectors cannot release anything inside an unfinished block.
        if open_pem_start.is_some() && buf_chars <= self.eff_max_block {
            return String::new();
        }
        let (all_hits, immune) = scan_internal(&win, &self.scan_options);
        let buf_hits: Vec<InternalHit> = all_hits.into_iter().filter(|h| h.start >= base).collect();

        if let Some(pem_s) = open_pem_start {
            if char_count(&win[pem_s..]) > self.eff_max_block {
                let mut emitted = self.emit_buf_prefix(pem_s - base, &buf_hits);
                emitted.push_str(&format_tag(
                    "PEM_PRIVATE_KEY",
                    true,
                    "PEM_PRIVATE_KEY",
                    &self.scan_options.style,
                    &mut self.style_counts,
                ));
                self.drain_mode = Some(DrainMode::Pem);
                self.drain_tail = tail_chars(&win, 64).to_string();
                self.buf.clear();
                return emitted;
            }
        }

        let mut token_start = win.len();
        if self.jwt_active {
            if let Some((start, room)) = find_pending_jwt_start(&win) {
                if start >= base {
                    token_start = start;
                    if safe_cut >= start - base {
                        self.token_room = room;
                    }
                    safe_cut = safe_cut.min(start - base);
                }
            }
        }

        for h in &buf_hits {
            if h.start >= token_start {
                continue;
            }
            // Only the block limit above may start a PEM drain.
            if h.end == win.len() && h.category != "PEM_PRIVATE_KEY" {
                let can_grow = h.category != "CUSTOM_DENYLIST" || h.is_prefix;
                if !can_grow {
                    continue;
                }
                let length = char_count(&win[h.start..]);
                let left = char_window_around(&win, h.start, 96, 0);
                let bearer = matches!(h.category.as_str(), "JWT_BEARER" | "API_KEY")
                    && eng.after_bearer.is_match(left);
                if length < self.eff_max_token
                    && safe_cut >= h.start - base
                    && (bearer || h.category == "JWT_BEARER")
                {
                    self.token_room = self.eff_max_token - length;
                    self.bearer_room = bearer;
                }
                if length >= self.eff_max_token {
                    let mut emitted = self.emit_buf_prefix(h.start - base, &buf_hits);
                    let matched_slice = self.buf.clone();
                    emitted.push_str(&format_tag(
                        &h.category,
                        h.is_secret,
                        &matched_slice,
                        &self.scan_options.style,
                        &mut self.style_counts,
                    ));
                    let head_ctx = &matched_slice[..byte_index_of_char(&matched_slice, 32)];
                    self.update_left_context(head_ctx);
                    self.buf.clear();
                    self.drain_mode = Some(match h.category.as_str() {
                        "CUSTOM_DENYLIST" => DrainMode::CustomIdent,
                        "DATABASE_URI" => DrainMode::Uri,
                        _ if bearer && matched_slice.ends_with('=') => DrainMode::Padded,
                        _ if bearer => DrainMode::Bearer,
                        "JWT_BEARER" if eng.after_secret_name.is_match(left) => {
                            DrainMode::Assignment
                        }
                        "JWT_BEARER" => DrainMode::CustomIdent,
                        "ENV_SECRET_ASSIGNMENT" => DrainMode::Assignment,
                        "PASSWORD" => match prev_char(&win, h.start) {
                            Some('"') => DrainMode::EnvValDouble,
                            Some('\'') => DrainMode::EnvValSingle,
                            _ => DrainMode::EnvVal,
                        },
                        _ => DrainMode::Token,
                    });
                    return emitted;
                }
                safe_cut = safe_cut.min(h.start - base);
            }
        }

        if self.pwd_active {
            if let Some(pq) = find_pending_quoted_pwd(&win, eng) {
                if pq.val_start >= base {
                    let pq_val = &win[pq.val_start..];
                    let pq_chars = char_count(pq_val);
                    if self.eff_max_token <= pq.max_len && pq_chars >= self.eff_max_token {
                        let sample_end = byte_index_of_char(pq_val, pq.max_len);
                        let sample = &pq_val[..sample_end];
                        let ok = is_valid_password_value(sample, true, pq.is_pwd, pq.is_env, eng);
                        if ok {
                            let mut emitted = self.emit_buf_prefix(pq.val_start - base, &buf_hits);
                            let matched_slice = self.buf.clone();
                            emitted.push_str(&format_tag(
                                "PASSWORD",
                                true,
                                &matched_slice,
                                &self.scan_options.style,
                                &mut self.style_counts,
                            ));
                            let head_end = byte_index_of_char(&matched_slice, 32);
                            self.update_left_context(&matched_slice[..head_end]);
                            self.buf.clear();
                            self.drain_mode = Some(match pq.quote {
                                '"' => DrainMode::EnvValDouble,
                                _ => DrainMode::EnvValSingle,
                            });
                            return emitted;
                        }
                    } else if pq_chars <= pq.max_len {
                        let hold = pq.match_start.saturating_sub(base);
                        safe_cut = safe_cut.min(hold);
                    }
                }
            }
        }

        if self.uri_active {
            if let Some(uri_s) = find_pending_uri_start(&win) {
                if uri_s >= base {
                    if char_count(&win[uri_s..]) > self.eff_max_token {
                        let mut emitted = self.emit_buf_prefix(uri_s - base, &buf_hits);
                        emitted.push_str(&format_tag(
                            "DATABASE_URI",
                            true,
                            &win[uri_s..],
                            &self.scan_options.style,
                            &mut self.style_counts,
                        ));
                        self.drain_mode = Some(DrainMode::Uri);
                        self.buf.clear();
                        return emitted;
                    }
                    safe_cut = safe_cut.min(uri_s - base);
                }
            }
        }

        if safe_cut > 0 {
            let cut_w = base + safe_cut;
            for &(is, ie) in &immune {
                if is < cut_w && cut_w < ie && is >= base && char_count(&win[is..ie]) <= 128 {
                    safe_cut = is - base;
                    break;
                }
            }
            // Moving back to an immune span can put the cut inside a secret.
            let cut_w = base + safe_cut;
            for h in &buf_hits {
                if h.start < cut_w && cut_w < h.end {
                    safe_cut = h.start - base;
                    break;
                }
            }
        }

        if safe_cut > 0 {
            self.emit_buf_prefix(safe_cut, &buf_hits)
        } else {
            String::new()
        }
    }

    pub fn flush(&mut self) -> String {
        self.token_room = 0;
        if !self.ansi_carry.is_empty() {
            let cleaned = strip_ansi_sgr(&self.ansi_carry);
            self.ansi_carry.clear();
            self.buf.push_str(&cleaned);
        }
        if matches!(self.drain_mode, Some(DrainMode::Pem)) {
            self.drain_mode = None;
            self.drain_tail.clear();
            self.buf.clear();
            return String::new();
        }
        self.drain_mode = None;
        self.drain_tail.clear();
        if self.buf.is_empty() {
            return String::new();
        }
        if !self.scan_options.enabled {
            return std::mem::take(&mut self.buf);
        }
        let win = format!("{}{}", self.left_context, self.buf);
        let base = self.left_context.len();
        let (all_hits, _) = scan_internal(&win, &self.scan_options);
        let buf_hits: Vec<InternalHit> = all_hits.into_iter().filter(|h| h.start >= base).collect();
        let len = self.buf.len();
        self.emit_buf_prefix(len, &buf_hits)
    }
}

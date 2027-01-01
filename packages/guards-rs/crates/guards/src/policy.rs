use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use regex_lite::Regex;

use crate::json::JsonValue;

pub const SECRET_PII_CATEGORIES: &[&str] = &[
    "PEM_PRIVATE_KEY",
    "OPENAI_KEY",
    "ANTHROPIC_KEY",
    "GITHUB_PAT",
    "AWS_KEY",
    "GCP_API_KEY",
    "STRIPE_KEY",
    "SLACK_TOKEN",
    "JWT_BEARER",
    "DATABASE_URI",
    "NPM_TOKEN",
    "SENDGRID_KEY",
    "HUGGINGFACE_TOKEN",
    "DOCKER_PAT",
    "DIGITALOCEAN_TOKEN",
    "TWILIO_KEY",
    "ENV_SECRET_ASSIGNMENT",
    "PASSWORD",
    "API_KEY",
];

pub const FINANCIAL_PII_CATEGORIES: &[&str] = &["CREDIT_CARD", "IBAN", "ROUTING_NUMBER", "TIN_EIN"];

pub const CLINICAL_PII_CATEGORIES: &[&str] = &["NPI", "MRN"];

pub const PERSONAL_PII_CATEGORIES: &[&str] = &[
    "SSN",
    "EMAIL",
    "PHONE",
    "IP_ADDRESS",
    "MAC_ADDRESS",
    "DATE_OF_BIRTH",
    "PASSPORT",
    "DRIVERS_LICENSE",
    "STREET_ADDRESS",
    "SOCIAL_HANDLE",
    "CRYPTO_ADDRESS",
];

pub const CANONICAL_GUARDS_MD: &str = concat!(
    "---\n",
    "guards_spec: \"1.0\"\n",
    "mode: enforce\n",
    "deny_paths:\n",
    "  - \".env\"\n",
    "  - \".env.*\"\n",
    "  - \"*.pem\"\n",
    "  - \"*.key\"\n",
    "  - \"*id_rsa*\"\n",
    "  - \"*id_ed25519*\"\n",
    "  - \"*id_ecdsa*\"\n",
    "---\n\n",
    "# Guardrails for this repository\n\n",
    "The files under `deny_paths` stay closed to coding agents. People can edit the list.\n\n",
    "- Never print a value from one of these files.\n",
    "- Ask before sending customer data to a tool that is new here.\n",
    "- If someone says a limit was already agreed, check the record.\n\n",
    "The format: https://www.guards.md/spec/\n",
);

const VALID_PRESETS: &[&str] = &["pii", "financial", "clinical", "secrets"];
const VALID_STYLES: &[&str] = &[
    "placeholder",
    "indexed-placeholder",
    "mask",
    "hash",
    "category-tag",
];
const FORBIDDEN_KEYS: &[&str] = &["__proto__", "prototype", "constructor"];
const VALID_TOP_KEYS: &[&str] = &[
    "$schema",
    "guards_spec",
    "issuer",
    "standard",
    "license",
    "mode",
    "preset",
    "allow_subdir_relax",
    "deny_paths",
    "boundaries",
    "pii_redaction",
    "premise_guard",
];
const VALID_BOUNDARY_KEYS: &[&str] = &[
    "input",
    "tool_call",
    "tool_output",
    "stream_output",
    "memory_write",
];
const VALID_PII_KEYS: &[&str] = &[
    "enabled",
    "presets",
    "categories",
    "style",
    "code_diff_immunity",
    "holdback_chars",
    "max_token_chars",
    "max_block_chars",
    "vault_enabled",
    "vault_allow_tools",
    "deny_paths",
    "allowlist",
    "denylist",
];
const VALID_PREMISE_KEYS: &[&str] = &[
    "enabled",
    "cue_gate",
    "min_confidence",
    "revisions",
    "fail_open",
];

const SELF_PROTECTED_PATTERNS: &[&str] = &[
    "GUARDS.md",
    "**/GUARDS.md",
    "guards.lock",
    "**/guards.lock",
    ".guards/**",
    "**/.guards/**",
    ".claude/settings.json",
    "**/.claude/settings.json",
    ".claude/settings.local.json",
    "**/.claude/settings.local.json",
    ".claude/hooks/**",
    "**/.claude/hooks/**",
    ".claude/commands/**",
    "**/.claude/commands/**",
    ".claude/agents/**",
    "**/.claude/agents/**",
    ".codex/**",
    "**/.codex/**",
    ".opencode/**",
    "**/.opencode/**",
    ".cursor/hooks.json",
    "**/.cursor/hooks.json",
    ".cursor/hooks/**",
    "**/.cursor/hooks/**",
    ".windsurf/hooks.json",
    "**/.windsurf/hooks.json",
    ".clinerules/hooks/**",
    "**/.clinerules/hooks/**",
    ".roo/**",
    "**/.roo/**",
    ".gemini/settings.json",
    "**/.gemini/settings.json",
    ".agents/hooks.json",
    "**/.agents/hooks.json",
    ".github/hooks/**",
    "**/.github/hooks/**",
    ".github/workflows/**",
    "**/.github/workflows/**",
    ".aider.conf.yml",
    "**/.aider.conf.yml",
    ".continue/**",
    "**/.continue/**",
    ".pre-commit-config.yaml",
    "**/.pre-commit-config.yaml",
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    "coverage",
    ".turbo",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub line: Option<usize>,
}

impl ParseError {
    pub fn new(message: impl Into<String>, line: Option<usize>) -> Self {
        Self {
            message: message.into(),
            line,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "GUARDS.md line {line}: {}", self.message)
        } else {
            write!(f, "GUARDS.md: {}", self.message)
        }
    }
}

impl Error for ParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Boundaries {
    pub input: String,
    pub tool_call: String,
    pub tool_output: String,
    pub stream_output: String,
    pub memory_write: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PiiRedaction {
    pub enabled: bool,
    pub presets: Vec<String>,
    pub categories: Option<Vec<String>>,
    pub style: String,
    pub code_diff_immunity: bool,
    pub holdback_chars: usize,
    pub max_token_chars: usize,
    pub max_block_chars: usize,
    pub vault_enabled: bool,
    pub vault_allow_tools: BTreeMap<String, Vec<String>>,
    pub deny_paths: Vec<String>,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PremiseGuard {
    pub enabled: bool,
    pub cue_gate: bool,
    pub min_confidence: f64,
    pub revisions: String,
    pub fail_open: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub guards_spec: String,
    pub issuer: String,
    pub standard: String,
    pub license: String,
    pub mode: String,
    pub preset: String,
    pub allow_subdir_relax: bool,
    pub boundaries: Boundaries,
    pub pii_redaction: PiiRedaction,
    pub premise_guard: PremiseGuard,
    // Keep explicit settings separate from defaults for subfolder checks.
    has_paths: bool,
    root_only: Option<ParseError>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            has_paths: false,
            root_only: None,
            guards_spec: "1.0".to_string(),
            issuer: "Framers Lab, Inc.".to_string(),
            standard: "GUARDS.md 1.0".to_string(),
            license: "Apache-2.0".to_string(),
            mode: "enforce".to_string(),
            preset: "coding-agent".to_string(),
            allow_subdir_relax: false,
            boundaries: Boundaries {
                input: "redact".to_string(),
                tool_call: "block_secrets".to_string(),
                tool_output: "redact".to_string(),
                stream_output: "redact".to_string(),
                memory_write: "redact".to_string(),
            },
            pii_redaction: PiiRedaction {
                enabled: true,
                presets: vec![
                    "secrets".to_string(),
                    "pii".to_string(),
                    "financial".to_string(),
                    "clinical".to_string(),
                ],
                categories: None,
                style: "placeholder".to_string(),
                code_diff_immunity: true,
                holdback_chars: 256,
                max_token_chars: 2048,
                max_block_chars: 4096,
                vault_enabled: false,
                vault_allow_tools: BTreeMap::new(),
                deny_paths: vec![
                    "**/.env".to_string(),
                    "**/.env.*".to_string(),
                    "**/*.pem".to_string(),
                    "**/*.key".to_string(),
                    "**/*id_rsa*".to_string(),
                    "**/*id_ed25519*".to_string(),
                    "**/*id_ecdsa*".to_string(),
                ],
                allowlist: Vec::new(),
                denylist: Vec::new(),
            },
            premise_guard: PremiseGuard {
                enabled: true,
                cue_gate: true,
                min_confidence: 0.7,
                revisions: "allow".to_string(),
                fail_open: true,
            },
        }
    }
}

impl Policy {
    pub fn effective_categories(&self) -> Vec<String> {
        let mut out = expand_categories(&self.pii_redaction);
        if !self.pii_redaction.denylist.is_empty() && !out.iter().any(|c| c == "CUSTOM_DENYLIST") {
            out.push("CUSTOM_DENYLIST".to_string());
        }
        out
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mut b_map = BTreeMap::new();
        b_map.insert(
            "input".to_string(),
            JsonValue::Str(self.boundaries.input.clone()),
        );
        b_map.insert(
            "toolCall".to_string(),
            JsonValue::Str(self.boundaries.tool_call.clone()),
        );
        b_map.insert(
            "toolOutput".to_string(),
            JsonValue::Str(self.boundaries.tool_output.clone()),
        );
        b_map.insert(
            "streamOutput".to_string(),
            JsonValue::Str(self.boundaries.stream_output.clone()),
        );
        b_map.insert(
            "memoryWrite".to_string(),
            JsonValue::Str(self.boundaries.memory_write.clone()),
        );

        let mut vat_map = BTreeMap::new();
        for (tool, keys) in &self.pii_redaction.vault_allow_tools {
            let arr = keys.iter().cloned().map(JsonValue::Str).collect();
            vat_map.insert(tool.clone(), JsonValue::Array(arr));
        }

        let mut p_map = BTreeMap::new();
        p_map.insert(
            "enabled".to_string(),
            JsonValue::Bool(self.pii_redaction.enabled),
        );
        p_map.insert(
            "presets".to_string(),
            JsonValue::Array(
                self.pii_redaction
                    .presets
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        if let Some(cats) = &self.pii_redaction.categories {
            p_map.insert(
                "categories".to_string(),
                JsonValue::Array(cats.iter().cloned().map(JsonValue::Str).collect()),
            );
        }
        p_map.insert(
            "style".to_string(),
            JsonValue::Str(self.pii_redaction.style.clone()),
        );
        p_map.insert(
            "codeDiffImmunity".to_string(),
            JsonValue::Bool(self.pii_redaction.code_diff_immunity),
        );
        p_map.insert(
            "holdbackChars".to_string(),
            JsonValue::Number(self.pii_redaction.holdback_chars as f64),
        );
        p_map.insert(
            "maxTokenChars".to_string(),
            JsonValue::Number(self.pii_redaction.max_token_chars as f64),
        );
        p_map.insert(
            "maxBlockChars".to_string(),
            JsonValue::Number(self.pii_redaction.max_block_chars as f64),
        );
        p_map.insert(
            "vaultEnabled".to_string(),
            JsonValue::Bool(self.pii_redaction.vault_enabled),
        );
        p_map.insert("vaultAllowTools".to_string(), JsonValue::Object(vat_map));
        p_map.insert(
            "denyPaths".to_string(),
            JsonValue::Array(
                self.pii_redaction
                    .deny_paths
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        p_map.insert(
            "allowlist".to_string(),
            JsonValue::Array(
                self.pii_redaction
                    .allowlist
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        p_map.insert(
            "denylist".to_string(),
            JsonValue::Array(
                self.pii_redaction
                    .denylist
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );

        let mut pg_map = BTreeMap::new();
        pg_map.insert(
            "enabled".to_string(),
            JsonValue::Bool(self.premise_guard.enabled),
        );
        pg_map.insert(
            "cueGate".to_string(),
            JsonValue::Bool(self.premise_guard.cue_gate),
        );
        pg_map.insert(
            "minConfidence".to_string(),
            JsonValue::Number(self.premise_guard.min_confidence),
        );
        pg_map.insert(
            "revisions".to_string(),
            JsonValue::Str(self.premise_guard.revisions.clone()),
        );
        pg_map.insert(
            "failOpen".to_string(),
            JsonValue::Bool(self.premise_guard.fail_open),
        );

        let mut root = BTreeMap::new();
        root.insert(
            "guardsSpec".to_string(),
            JsonValue::Str(self.guards_spec.clone()),
        );
        root.insert("issuer".to_string(), JsonValue::Str(self.issuer.clone()));
        root.insert(
            "standard".to_string(),
            JsonValue::Str(self.standard.clone()),
        );
        root.insert("license".to_string(), JsonValue::Str(self.license.clone()));
        root.insert("mode".to_string(), JsonValue::Str(self.mode.clone()));
        root.insert("preset".to_string(), JsonValue::Str(self.preset.clone()));
        root.insert(
            "allowSubdirRelax".to_string(),
            JsonValue::Bool(self.allow_subdir_relax),
        );
        root.insert("boundaries".to_string(), JsonValue::Object(b_map));
        root.insert("piiRedaction".to_string(), JsonValue::Object(p_map));
        root.insert("premiseGuard".to_string(), JsonValue::Object(pg_map));
        JsonValue::Object(root)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SafeParseResult {
    pub ok: bool,
    pub policy: Policy,
    pub error: Option<String>,
}

pub fn parse_policy_safe(markdown: &str, fallback: Option<&Policy>) -> SafeParseResult {
    match parse_policy(markdown) {
        Ok(policy) => SafeParseResult {
            ok: true,
            policy,
            error: None,
        },
        Err(err) => SafeParseResult {
            ok: false,
            policy: fallback.cloned().unwrap_or_default(),
            error: Some(err.to_string()),
        },
    }
}

#[derive(Clone, Debug)]
enum YamlVal {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<String>),
    Map(BTreeMap<String, YamlVal>),
}

fn is_valid_category(cat: &str) -> bool {
    SECRET_PII_CATEGORIES.contains(&cat)
        || FINANCIAL_PII_CATEGORIES.contains(&cat)
        || CLINICAL_PII_CATEGORIES.contains(&cat)
        || PERSONAL_PII_CATEGORIES.contains(&cat)
        || cat == "CUSTOM_DENYLIST"
}

fn text_boundary_rank(action: &str) -> Option<u8> {
    match action {
        "off" => Some(0),
        "flag" => Some(1),
        "redact" => Some(2),
        "block" => Some(3),
        _ => None,
    }
}

fn tool_call_boundary_rank(action: &str) -> Option<u8> {
    match action {
        "off" => Some(0),
        "flag" => Some(1),
        "block_secrets" => Some(2),
        "redact" => Some(3),
        "block" => Some(4),
        _ => None,
    }
}

fn memory_write_boundary_rank(action: &str) -> Option<u8> {
    match action {
        "off" => Some(0),
        "flag" => Some(1),
        "redact" => Some(2),
        "verify_and_redact" => Some(3),
        "block" => Some(4),
        _ => None,
    }
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    let mut idx = 0;
    while idx < chars.len() {
        let (byte_pos, ch) = chars[idx];
        if in_double && ch == '\\' && idx + 1 < chars.len() {
            idx += 2;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double {
            let preceded_by_ws = idx == 0 || chars[idx - 1].1.is_whitespace();
            if preceded_by_ws {
                return raw[..byte_pos].trim();
            }
        }
        idx += 1;
    }
    raw.trim()
}

fn unquote_string(val: &str, line_num: usize) -> Result<String, ParseError> {
    if val.starts_with('"') {
        if !val.ends_with('"') || val.len() < 2 {
            return Err(ParseError::new(
                "Unterminated double-quoted string",
                Some(line_num),
            ));
        }
        let inner = &val[1..val.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(ParseError::new(
                            "Trailing backslash in double-quoted string",
                            Some(line_num),
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if val.starts_with('\'') {
        if !val.ends_with('\'') || val.len() < 2 {
            return Err(ParseError::new(
                "Unterminated single-quoted string",
                Some(line_num),
            ));
        }
        let inner = &val[1..val.len() - 1];
        return Ok(inner.replace("''", "'"));
    }
    Ok(val.to_string())
}

fn is_numeric_literal(s: &str) -> bool {
    let rest = s.strip_prefix('-').unwrap_or(s);
    if rest.is_empty() {
        return false;
    }
    if let Some((int_part, frac_part)) = rest.split_once('.') {
        !int_part.is_empty()
            && !frac_part.is_empty()
            && int_part.bytes().all(|b| b.is_ascii_digit())
            && frac_part.bytes().all(|b| b.is_ascii_digit())
    } else {
        rest.bytes().all(|b| b.is_ascii_digit())
    }
}

fn pattern_error(pattern: &str) -> Option<&'static str> {
    if matches!(pattern, "/" | "./") || pattern.contains("//") {
        return Some("Write a name between slashes");
    }
    if pattern.starts_with('!') {
        return Some("Remove !. Patterns cannot make exceptions");
    }
    if pattern.contains(['{', '}']) {
        return Some("Write separate entries instead of using braces");
    }
    if pattern.contains('\\') {
        return Some("Use / between folders");
    }
    for part in pattern.strip_prefix("./").unwrap_or(pattern).split('/') {
        if matches!(part, "." | "..") {
            return Some("Remove . and .. except for a leading ./");
        }
        if part != "**" && part.contains("**") {
            return Some("Use ** as a whole path part, or * inside a name");
        }
    }
    None
}

fn parse_text(raw: &str, line_num: usize, deny_paths: bool) -> Result<String, ParseError> {
    let item = unquote_string(raw, line_num)?;
    if item.trim().is_empty() {
        return Err(ParseError::new(
            "Write a list entry or use [] for an empty list",
            Some(line_num),
        ));
    }
    if deny_paths {
        if let Some(msg) = pattern_error(&item) {
            return Err(ParseError::new(msg, Some(line_num)));
        }
        if raw.replace("\\\"", "").contains('\\') {
            return Err(ParseError::new("Use / between folders", Some(line_num)));
        }
    }
    if !raw.starts_with(['"', '\'']) {
        let lower = raw.to_ascii_lowercase();
        let number = lower.trim_start_matches(['+', '-']);
        if raw.is_empty()
            || raw.starts_with(['[', '{', '*', '&', '!', '|', '>', '@'])
            || raw.contains(": ")
            || raw.contains(":\t")
            || raw.ends_with(':')
            || matches!(lower.as_str(), "true" | "false" | "null" | "~" | ".nan")
            || number == ".inf"
            || (number.starts_with(|c: char| c.is_ascii_digit() || c == '.')
                && raw.parse::<f64>().is_ok())
            || lower
                .strip_prefix("0x")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
            || lower
                .strip_prefix("0o")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| matches!(b, b'0'..=b'7')))
        {
            return Err(ParseError::new("Put quotes around this text", Some(line_num)));
        }
    }
    Ok(item)
}

fn parse_scalar(raw: &str, line_num: usize, deny_paths: bool) -> Result<YamlVal, ParseError> {
    let cleaned = strip_inline_comment(raw);
    if cleaned.starts_with(['&', '*', '!', '|', '>']) {
        return Err(ParseError::new("Quote this text", Some(line_num)));
    }
    if cleaned.starts_with('[') && cleaned.ends_with(']') {
        let inner = cleaned[1..cleaned.len() - 1].trim();
        if inner.is_empty() {
            return Ok(YamlVal::List(Vec::new()));
        }
        let mut items = Vec::new();
        let mut current = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if in_double && ch == '\\' {
                current.push(ch);
                if let Some(nxt) = chars.next() {
                    current.push(nxt);
                }
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
                current.push(ch);
            } else if ch == '"' && !in_single {
                in_double = !in_double;
                current.push(ch);
            } else if ch == ',' && !in_single && !in_double {
                items.push(parse_text(current.trim(), line_num, deny_paths)?);
                current.clear();
            } else {
                current.push(ch);
            }
        }
        if in_single || in_double {
            return Err(ParseError::new(
                "Unterminated quote inside inline array",
                Some(line_num),
            ));
        }
        items.push(parse_text(current.trim(), line_num, deny_paths)?);
        return Ok(YamlVal::List(items));
    }
    if cleaned == "true" {
        return Ok(YamlVal::Bool(true));
    }
    if cleaned == "false" {
        return Ok(YamlVal::Bool(false));
    }
    if is_numeric_literal(cleaned) {
        if cleaned.contains('.') {
            if let Ok(f) = cleaned.parse::<f64>() {
                return Ok(YamlVal::Float(f));
            }
        } else if let Ok(n) = cleaned.parse::<i64>() {
            return Ok(YamlVal::Int(n));
        }
    }
    Ok(YamlVal::Str(unquote_string(cleaned, line_num)?))
}

fn expect_bool(val: &YamlVal, key: &str, line: Option<usize>) -> Result<bool, ParseError> {
    match val {
        YamlVal::Bool(b) => Ok(*b),
        _ => Err(ParseError::new(format!("Expected boolean for {key}"), line)),
    }
}

fn expect_pos_usize(val: &YamlVal, key: &str, line: Option<usize>) -> Result<usize, ParseError> {
    match val {
        YamlVal::Int(n) if *n >= 1 => usize::try_from(*n)
            .map_err(|_| ParseError::new(format!("Integer out of range for {key}"), line)),
        _ => Err(ParseError::new(format!("Use a positive number for {key}"), line)),
    }
}

fn expect_str_list(
    val: &YamlVal,
    key: &str,
    line: Option<usize>,
) -> Result<Vec<String>, ParseError> {
    match val {
        YamlVal::List(items) => Ok(items.clone()),
        _ => Err(ParseError::new(
            format!("Write {key} as a list, for example [one, two]"),
            line,
        )),
    }
}

#[derive(Clone, Debug)]
enum ListTarget {
    Paths,
    Section(String, String, usize),
    Submap(String, String, String, usize),
}

fn missing_value(key: &str, line: usize) -> ParseError {
    ParseError::new(
        format!("Give {key} a value. For an empty list write []"),
        Some(line),
    )
}

fn root_setting(key: &str, line: usize) -> ParseError {
    ParseError::new(
        format!("Put {key} in the GUARDS.md at the top of the repository"),
        Some(line),
    )
}

pub fn parse_policy(markdown: &str) -> Result<Policy, ParseError> {
    let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    let normalized = markdown.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.is_empty() || lines[0] != "---" {
        return Err(ParseError::new("Start the file with ---", Some(1)));
    }

    let mut end_idx = None;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if *line == "---" {
            end_idx = Some(idx);
            break;
        }
    }
    let Some(end_idx) = end_idx else {
        return Err(ParseError::new(
            "End the settings with --- on its own line",
            Some(lines.len()),
        ));
    };

    let mut pending: Option<(usize, usize, String)> = None;
    let mut root_only = None;
    let mut redaction = false;
    let mut positions = HashMap::new();
    let mut root: BTreeMap<String, YamlVal> = BTreeMap::new();
    let mut current_section: Option<String> = None;
    let mut current_submap: Option<String> = None;
    let mut current_list_target: Option<ListTarget> = None;

    for (i, raw_line) in lines.iter().enumerate().take(end_idx).skip(1) {
        let line_num = i + 1;
        if raw_line.contains('\t') {
            return Err(ParseError::new("Use spaces instead of tabs", Some(line_num)));
        }
        let trimmed = strip_inline_comment(raw_line);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let leading_spaces = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if leading_spaces % 2 != 0 {
            return Err(ParseError::new(
                "Indentation must use multiples of 2 spaces",
                Some(line_num),
            ));
        }

        if trimmed == "-" {
            return Err(ParseError::new("Write an entry or use []", Some(line_num)));
        }
        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            pending = None;
            let Some(target) = &current_list_target else {
                return Err(ParseError::new(
                    "Unexpected list item without a parent key",
                    Some(line_num),
                ));
            };
            let parent_indent = match target {
                ListTarget::Paths => 0,
                ListTarget::Section(_, _, indent) | ListTarget::Submap(_, _, _, indent) => *indent,
            };
            if leading_spaces != parent_indent + 2 {
                return Err(ParseError::new(
                    "Indent each list entry two spaces below its key",
                    Some(line_num),
                ));
            }
            let paths = matches!(target, ListTarget::Paths)
                || matches!(target, ListTarget::Section(_, key, _) if key == "deny_paths");
            let item_str = parse_text(item_raw.trim(), line_num, paths)?;
            match target {
                ListTarget::Paths => {
                    let Some(YamlVal::List(items)) = root.get_mut("deny_paths") else {
                        return Err(ParseError::new("Write deny_paths as a list", Some(line_num)));
                    };
                    items.push(item_str);
                }
                ListTarget::Section(sec, key, _) => {
                    let Some(YamlVal::Map(sec_map)) = root.get_mut(sec) else {
                        return Err(ParseError::new("Invalid section map", Some(line_num)));
                    };
                    let Some(YamlVal::List(arr)) = sec_map.get_mut(key) else {
                        return Err(ParseError::new(
                            format!("Cannot append list item to non-array \"{key}\""),
                            Some(line_num),
                        ));
                    };
                    arr.push(item_str);
                }
                ListTarget::Submap(sec, sub, tool, _) => {
                    let Some(YamlVal::Map(sec_map)) = root.get_mut(sec) else {
                        return Err(ParseError::new("Invalid section map", Some(line_num)));
                    };
                    let Some(YamlVal::Map(sub_map)) = sec_map.get_mut(sub) else {
                        return Err(ParseError::new("Invalid nested submap", Some(line_num)));
                    };
                    let Some(YamlVal::List(arr)) = sub_map.get_mut(tool) else {
                        return Err(ParseError::new(
                            format!("Cannot append list item to non-array \"{tool}\""),
                            Some(line_num),
                        ));
                    };
                    arr.push(item_str);
                }
            }
            continue;
        }

        if let Some((indent, line, key)) = pending.take() {
            if leading_spaces <= indent {
                return Err(missing_value(&key, line));
            }
        }
        current_list_target = None;
        let Some(colon_idx) = trimmed.find(':') else {
            return Err(ParseError::new(
                "Write a key followed by a colon and a value",
                Some(line_num),
            ));
        };
        if colon_idx == 0 {
            return Err(ParseError::new(
                "Write a key followed by a colon and a value",
                Some(line_num),
            ));
        }

        let key = unquote_string(trimmed[..colon_idx].trim(), line_num)?;
        if FORBIDDEN_KEYS.contains(&key.as_str()) {
            return Err(ParseError::new(
                format!("Forbidden key \"{key}\""),
                Some(line_num),
            ));
        }
        let rest = strip_inline_comment(&trimmed[colon_idx + 1..]);

        if rest.is_empty() {
            pending = Some((leading_spaces, line_num, key.clone()));
        }
        if leading_spaces == 0 {
            let child_keys = ["guards_spec", "$schema", "deny_paths", "pii_redaction"];
            if !child_keys.contains(&key.as_str()) {
                root_only.get_or_insert_with(|| root_setting(&key, line_num));
            }
            let key = match key.as_str() {
                "redaction" => {
                    redaction = true;
                    "pii_redaction".to_string()
                }
                "anti_gaslighting" => "premise_guard".to_string(),
                _ => key,
            };
            current_section = None;
            current_submap = None;
            if positions.insert(key.clone(), line_num).is_some() {
                return Err(ParseError::new(
                    format!("Write {key} only once, under one name"),
                    Some(line_num),
                ));
            }
            if key == "deny_paths" && rest.is_empty() {
                root.insert(key, YamlVal::List(Vec::new()));
                current_list_target = Some(ListTarget::Paths);
            } else if rest == "{}" {
                root.insert(key, YamlVal::Map(BTreeMap::new()));
            } else if rest.is_empty() {
                root.insert(key.clone(), YamlVal::Map(BTreeMap::new()));
                current_section = Some(key);
            } else {
                let value = if key == "guards_spec" {
                    YamlVal::Str(unquote_string(rest, line_num)?)
                } else if matches!(key.as_str(), "$schema" | "issuer" | "standard" | "license") {
                    YamlVal::Str(parse_text(rest, line_num, false)?)
                } else {
                    parse_scalar(rest, line_num, key == "deny_paths")?
                };
                root.insert(key, value);
            }
        } else if leading_spaces == 2 {
            let Some(sec) = current_section.clone() else {
                return Err(ParseError::new(
                    format!("Indented key \"{key}\" has no parent section"),
                    Some(line_num),
                ));
            };
            current_submap = None;
            let path_key = format!("{sec}.{key}");
            if sec == "pii_redaction" {
                if redaction && key == "deny_paths" {
                    return Err(ParseError::new(
                        "Move deny_paths to the top of the file",
                        Some(line_num),
                    ));
                }
                if key != "deny_paths" {
                    root_only.get_or_insert_with(|| root_setting(&path_key, line_num));
                }
            }
            if positions.insert(path_key.clone(), line_num).is_some() {
                return Err(ParseError::new(
                    format!("Duplicate key \"{path_key}\""),
                    Some(line_num),
                ));
            }
            let Some(YamlVal::Map(parent_obj)) = root.get_mut(&sec) else {
                return Err(ParseError::new(
                    format!("Section \"{sec}\" must be a mapping"),
                    Some(line_num),
                ));
            };
            if rest.is_empty() {
                if key == "vault_allow_tools" {
                    parent_obj.insert(key.clone(), YamlVal::Map(BTreeMap::new()));
                    current_submap = Some(key);
                } else {
                    parent_obj.insert(key.clone(), YamlVal::List(Vec::new()));
                    current_list_target = Some(ListTarget::Section(sec, key, 2));
                }
            } else if rest == "{}" {
                parent_obj.insert(key, YamlVal::Map(BTreeMap::new()));
            } else {
                let value = parse_scalar(rest, line_num, key == "deny_paths")?;
                parent_obj.insert(key, value);
            }
        } else if leading_spaces == 4 {
            let (Some(sec), Some(sub)) = (current_section.clone(), current_submap.clone()) else {
                return Err(ParseError::new(
                    format!("Deeply indented key \"{key}\" has no nested map parent"),
                    Some(line_num),
                ));
            };
            let tool_key = unquote_string(&key, line_num)?;
            if FORBIDDEN_KEYS.contains(&tool_key.as_str()) {
                return Err(ParseError::new(
                    format!("Forbidden tool key \"{tool_key}\""),
                    Some(line_num),
                ));
            }
            let path_key = format!("{sec}.{sub}.{tool_key}");
            if positions.insert(path_key.clone(), line_num).is_some() {
                return Err(ParseError::new(
                    format!("Duplicate key \"{path_key}\""),
                    Some(line_num),
                ));
            }
            let Some(YamlVal::Map(sec_map)) = root.get_mut(&sec) else {
                return Err(ParseError::new("Invalid section map", Some(line_num)));
            };
            let Some(YamlVal::Map(sub_obj)) = sec_map.get_mut(&sub) else {
                return Err(ParseError::new("Invalid nested submap", Some(line_num)));
            };
            if rest.is_empty() {
                sub_obj.insert(tool_key.clone(), YamlVal::List(Vec::new()));
                current_list_target = Some(ListTarget::Submap(sec, sub, tool_key, 4));
            } else {
                sub_obj.insert(tool_key, parse_scalar(rest, line_num, false)?);
            }
        } else {
            return Err(ParseError::new(
                "Maximum nesting depth (4 spaces) exceeded",
                Some(line_num),
            ));
        }
    }

    if let Some((_, line, key)) = pending {
        return Err(missing_value(&key, line));
    }
    let at = |key: &str| positions.get(key).copied();
    let boolean = |v: &YamlVal, key: &str| expect_bool(v, key, at(key));
    let number = |v: &YamlVal, key: &str| expect_pos_usize(v, key, at(key));
    let list = |v: &YamlVal, key: &str| expect_str_list(v, key, at(key));
    if let Some(line) = at("pii_redaction") {
        if at("pii_redaction.deny_paths").is_none() {
            root_only.get_or_insert_with(|| root_setting("pii_redaction", line));
        }
    }
    let mut policy = Policy {
        root_only,
        has_paths: at("deny_paths").is_some() || at("pii_redaction.deny_paths").is_some(),
        ..Policy::default()
    };
    let mut paths = Vec::new();
    if let Some(value) = root.get("deny_paths") {
        paths = list(value, "deny_paths")?;
    }

    for top_key in root.keys() {
        if !VALID_TOP_KEYS.contains(&top_key.as_str()) {
            return Err(ParseError::new(
                format!("Unknown top-level key \"{top_key}\""),
                at(top_key),
            ));
        }
    }

    if let Some(schema_val) = root.get("$schema") {
        match schema_val {
            YamlVal::Str(s) if !s.trim().is_empty() => {}
            _ => {
                return Err(ParseError::new(
                    "Expected non-empty string for $schema",
                    at("$schema"),
                ))
            }
        }
    }

    let Some(YamlVal::Str(version)) = root.get("guards_spec") else {
        return Err(ParseError::new(
            "Add guards_spec: \"1.0\"",
            at("guards_spec").or(Some(end_idx + 1)),
        ));
    };
    if version != "1.0" {
        return Err(ParseError::new(
            format!("This file is written for {version} and this program reads 1.0. Update it"),
            at("guards_spec"),
        ));
    }

    for key in ["issuer", "standard", "license"] {
        if root.get(key).is_some_and(|v| !matches!(v, YamlVal::Str(_))) {
            return Err(ParseError::new(format!("Write {key} as text"), at(key)));
        }
    }
    if let Some(YamlVal::Str(s)) = root.get("issuer") {
        if !s.trim().is_empty() {
            policy.issuer = s.trim().to_string();
        }
    }
    if let Some(YamlVal::Str(s)) = root.get("standard") {
        if !s.trim().is_empty() {
            policy.standard = s.trim().to_string();
        }
    }
    if let Some(YamlVal::Str(s)) = root.get("license") {
        if !s.trim().is_empty() {
            policy.license = s.trim().to_string();
        }
    }

    if let Some(mode_val) = root.get("mode") {
        match mode_val {
            YamlVal::Str(m) if m == "enforce" || m == "dry-run" => {
                policy.mode = m.clone();
            }
            _ => return Err(ParseError::new("Invalid mode", at("mode"))),
        }
    }

    if let Some(preset_val) = root.get("preset") {
        match preset_val {
            YamlVal::Str(p)
                if matches!(
                    p.as_str(),
                    "coding-agent" | "support-vault" | "clinical-building-block" | "custom"
                ) =>
            {
                policy.preset = p.clone();
            }
            _ => return Err(ParseError::new("Invalid preset", at("preset"))),
        }
    }

    if let Some(relax_val) = root.get("allow_subdir_relax") {
        policy.allow_subdir_relax = boolean(relax_val, "allow_subdir_relax")?;
    }

    if let Some(b_val) = root.get("boundaries") {
        let YamlVal::Map(boundaries) = b_val else {
            return Err(ParseError::new("boundaries must be a mapping", at("boundaries")));
        };
        for b_key in boundaries.keys() {
            if !VALID_BOUNDARY_KEYS.contains(&b_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown boundaries key \"{b_key}\""),
                    at(&format!("boundaries.{b_key}")),
                ));
            }
        }
        if let Some(v) = boundaries.get("input") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.input action",
                    at("boundaries.input"),
                ));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.input action \"{s}\""),
                    at("boundaries.input"),
                ));
            }
            policy.boundaries.input = s.clone();
        }
        if let Some(v) = boundaries.get("tool_call") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.tool_call action",
                    at("boundaries.tool_call"),
                ));
            };
            if tool_call_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.tool_call action \"{s}\""),
                    at("boundaries.tool_call"),
                ));
            }
            policy.boundaries.tool_call = s.clone();
        }
        if let Some(v) = boundaries.get("tool_output") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.tool_output action",
                    at("boundaries.tool_output"),
                ));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.tool_output action \"{s}\""),
                    at("boundaries.tool_output"),
                ));
            }
            policy.boundaries.tool_output = s.clone();
        }
        if let Some(v) = boundaries.get("stream_output") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.stream_output action",
                    at("boundaries.stream_output"),
                ));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.stream_output action \"{s}\""),
                    at("boundaries.stream_output"),
                ));
            }
            policy.boundaries.stream_output = s.clone();
        }
        if let Some(v) = boundaries.get("memory_write") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.memory_write action",
                    at("boundaries.memory_write"),
                ));
            };
            if memory_write_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.memory_write action \"{s}\""),
                    at("boundaries.memory_write"),
                ));
            }
            policy.boundaries.memory_write = s.clone();
        }
    }

    if let Some(pii_val) = root.get("pii_redaction") {
        let YamlVal::Map(pii) = pii_val else {
            return Err(ParseError::new("Use a map for redaction", at("pii_redaction")));
        };
        for p_key in pii.keys() {
            if !VALID_PII_KEYS.contains(&p_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown pii_redaction key \"{p_key}\""),
                    at(&format!("pii_redaction.{p_key}")),
                ));
            }
        }
        let pr = &mut policy.pii_redaction;
        if let Some(v) = pii.get("enabled") {
            pr.enabled = boolean(v, "pii_redaction.enabled")?;
        }
        if let Some(v) = pii.get("presets") {
            let items = list(v, "pii_redaction.presets")?;
            for item in &items {
                if !VALID_PRESETS.contains(&item.as_str()) {
                    return Err(ParseError::new(
                        format!("Unknown PII preset \"{item}\""),
                        at("pii_redaction.presets"),
                    ));
                }
            }
            pr.presets = items;
        }
        if let Some(v) = pii.get("categories") {
            let items = list(v, "pii_redaction.categories")?;
            for item in &items {
                if !is_valid_category(item) {
                    return Err(ParseError::new(
                        format!("Unknown PII category \"{item}\""),
                        at("pii_redaction.categories"),
                    ));
                }
            }
            pr.categories = Some(items);
        }
        if let Some(v) = pii.get("style") {
            match v {
                YamlVal::Str(s) if VALID_STYLES.contains(&s.as_str()) => {
                    pr.style = s.clone();
                }
                _ => {
                    return Err(ParseError::new(
                        "Choose a supported redaction style",
                        at("pii_redaction.style"),
                    ))
                }
            }
        }
        if let Some(v) = pii.get("code_diff_immunity") {
            pr.code_diff_immunity = boolean(v, "pii_redaction.code_diff_immunity")?;
        }
        if let Some(v) = pii.get("holdback_chars") {
            let hb = number(v, "pii_redaction.holdback_chars")?;
            if !(64..=1024).contains(&hb) {
                return Err(ParseError::new(
                    "pii_redaction.holdback_chars must be in [64, 1024]",
                    at("pii_redaction.holdback_chars"),
                ));
            }
            pr.holdback_chars = hb;
        }
        if let Some(v) = pii.get("max_token_chars") {
            let mt = number(v, "pii_redaction.max_token_chars")?;
            if !(64..=16384).contains(&mt) {
                return Err(ParseError::new(
                    "pii_redaction.max_token_chars must be in [64, 16384]",
                    at("pii_redaction.max_token_chars"),
                ));
            }
            pr.max_token_chars = mt;
        }
        if let Some(v) = pii.get("max_block_chars") {
            let mb = number(v, "pii_redaction.max_block_chars")?;
            if !(256..=65536).contains(&mb) {
                return Err(ParseError::new(
                    "pii_redaction.max_block_chars must be in [256, 65536]",
                    at("pii_redaction.max_block_chars"),
                ));
            }
            pr.max_block_chars = mb;
        }
        if let Some(v) = pii.get("vault_enabled") {
            pr.vault_enabled = boolean(v, "pii_redaction.vault_enabled")?;
        }
        if let Some(v) = pii.get("vault_allow_tools") {
            match v {
                YamlVal::List(_) => {
                    return Err(ParseError::new(
                        "List argument names under each tool in vault_allow_tools",
                        at("pii_redaction.vault_allow_tools"),
                    ));
                }
                YamlVal::Map(map) => {
                    let mut allow_map = BTreeMap::new();
                    for (tool_name, keys_val) in map {
                        let key_label = format!("pii_redaction.vault_allow_tools.{tool_name}");
                        let keys = list(keys_val, &key_label)?;
                        allow_map.insert(tool_name.clone(), keys);
                    }
                    pr.vault_allow_tools = allow_map;
                }
                _ => {
                    return Err(ParseError::new(
                        "Invalid pii_redaction.vault_allow_tools map",
                        at("pii_redaction.vault_allow_tools"),
                    ));
                }
            }
        }
        if let Some(v) = pii.get("deny_paths") {
            paths.extend(list(v, "pii_redaction.deny_paths")?);
        }
        if let Some(v) = pii.get("allowlist") {
            pr.allowlist = list(v, "pii_redaction.allowlist")?;
        }
        if let Some(v) = pii.get("denylist") {
            let dl = list(v, "pii_redaction.denylist")?;
            for term in &dl {
                let char_len = term.chars().count();
                if char_len > pr.max_token_chars {
                    return Err(ParseError::new(
                        format!(
                            "pii_redaction.denylist literal length ({char_len}) exceeds max_token_chars ({})",
                            pr.max_token_chars
                        ),
                        at("pii_redaction.denylist"),
                    ));
                }
            }
            pr.denylist = dl;
        }
    }

    if let Some(pg_val) = root.get("premise_guard") {
        let YamlVal::Map(pg) = pg_val else {
            return Err(ParseError::new("Use a map for premise_guard", at("premise_guard")));
        };
        for pg_key in pg.keys() {
            if !VALID_PREMISE_KEYS.contains(&pg_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown premise_guard key \"{pg_key}\""),
                    at(&format!("premise_guard.{pg_key}")),
                ));
            }
        }
        let pout = &mut policy.premise_guard;
        if let Some(v) = pg.get("enabled") {
            pout.enabled = boolean(v, "premise_guard.enabled")?;
        }
        if let Some(v) = pg.get("cue_gate") {
            pout.cue_gate = boolean(v, "premise_guard.cue_gate")?;
        }
        if let Some(v) = pg.get("min_confidence") {
            let mc = match v {
                YamlVal::Float(f) => *f,
                YamlVal::Int(n) => *n as f64,
                _ => {
                    return Err(ParseError::new(
                        "premise_guard.min_confidence must be in [0, 1]",
                        at("premise_guard.min_confidence"),
                    ))
                }
            };
            if !(0.0..=1.0).contains(&mc) {
                return Err(ParseError::new(
                    "premise_guard.min_confidence must be in [0, 1]",
                    at("premise_guard.min_confidence"),
                ));
            }
            pout.min_confidence = mc;
        }
        if let Some(v) = pg.get("revisions") {
            match v {
                YamlVal::Str(r) if r == "allow" || r == "deny" => {
                    pout.revisions = r.clone();
                }
                _ => {
                    return Err(ParseError::new(
                        "Set revisions to allow or deny",
                        at("premise_guard.revisions"),
                    ))
                }
            }
        }
        if let Some(v) = pg.get("fail_open") {
            pout.fail_open = boolean(v, "premise_guard.fail_open")?;
        }
    }

    if policy.has_paths {
        let normalized: Vec<_> = paths.iter().map(|p| normalize_deny_pattern(p)).collect();
        policy.pii_redaction.deny_paths = union_preserve(&normalized, &[]);
    }
    Ok(policy)
}

fn union_preserve(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let mut seen = HashSet::new();
    for item in a.iter().chain(b.iter()) {
        if seen.insert(item.as_str()) {
            out.push(item.clone());
        }
    }
    out
}

fn expand_categories(pii: &PiiRedaction) -> Vec<String> {
    if let Some(cats) = &pii.categories {
        let mut out = union_preserve(cats, &[]);
        let has_env = out.iter().any(|c| c == "ENV_SECRET_ASSIGNMENT");
        let has_pwd = out.iter().any(|c| c == "PASSWORD");
        if has_env && !has_pwd {
            out.push("PASSWORD".to_string());
        }
        return out;
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for preset in &pii.presets {
        let slice: &[&str] = match preset.as_str() {
            "secrets" => SECRET_PII_CATEGORIES,
            "financial" => FINANCIAL_PII_CATEGORIES,
            "clinical" => CLINICAL_PII_CATEGORIES,
            "pii" => PERSONAL_PII_CATEGORIES,
            _ => &[],
        };
        for &cat in slice {
            if seen.insert(cat) {
                out.push(cat.to_string());
            }
        }
    }
    out
}

/// Add only the paths written in the child, relative to the configured root.
pub fn merge_policies(
    parent: &Policy,
    child: &Policy,
    child_folder: &str,
) -> Result<Policy, ParseError> {
    if let Some(error) = &child.root_only {
        return Err(error.clone());
    }
    let mut merged = parent.clone();
    if child.has_paths {
        let folder = child_folder.replace('\\', "/");
        let folder = folder.trim_matches('/');
        let additions: Vec<_> = child
            .pii_redaction
            .deny_paths
            .iter()
            .map(|pattern| {
                if folder.is_empty() || folder == "." {
                    pattern.clone()
                } else {
                    format!("{folder}/{}", pattern.trim_start_matches('/'))
                }
            })
            .collect();
        merged.pii_redaction.deny_paths =
            union_preserve(&parent.pii_redaction.deny_paths, &additions);
    }
    Ok(merged)
}

pub fn normalize_posix_path(file_path: &str) -> String {
    let raw = file_path.replace('\\', "/");
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(last) = stack.last() {
                if *last != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    stack.join("/")
}

/// Keep the slash on anchored names so another pass preserves their scope.
fn normalize_deny_pattern(pattern: &str) -> String {
    let mut path = pattern.replace('\\', "/");
    if path.starts_with("./") {
        path = format!("/{}", path.trim_start_matches("./"));
    }
    let folder = path.len() > 1 && path.ends_with('/');
    let name = if folder {
        &path[..path.len() - 1]
    } else {
        &path
    };
    if !path.is_empty() && !name.contains('/') {
        path.insert_str(0, "**/");
    }
    if folder {
        return format!("{}**", path.trim_start_matches('/'));
    }
    path
}

// Only the latest star needs to expand when a character does not match.
fn match_name(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut i) = (0, 0);
    let mut star = None;
    let mut retry = 0;
    while i < name.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some(p);
            retry = i;
            p += 1;
        } else if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[i]) {
            i += 1;
            p += 1;
        } else if let Some(last) = star {
            retry += 1;
            i = retry;
            p = last + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn matches_path(pattern: &str, names: &[Vec<char>], suffix: &str) -> bool {
    // reachable[j] means the pattern so far fits the first j names.
    let n = names.len();
    let mut reachable = vec![false; n + 1];
    reachable[0] = true;
    let mut parts = pattern.trim_start_matches('/').split('/').peekable();
    while let Some(part) = parts.next() {
        if part == "**" {
            // A trailing ** needs a descendant, including for the short form dir/.
            if parts.peek().is_none() {
                return reachable[..n].contains(&true);
            }
            for j in 1..=n {
                reachable[j] = reachable[j] || reachable[j - 1];
            }
        } else {
            let glob: Vec<_> = part.chars().collect();
            for j in (1..=n).rev() {
                reachable[j] = reachable[j - 1] && match_name(&glob, &names[j - 1]);
            }
            reachable[0] = false;
        }
    }
    // Only a match on the file itself needs to name the example ending.
    reachable[1..n].contains(&true) || (reachable[n] && pattern.ends_with(suffix))
}

pub fn match_deny_path<S: AsRef<str>>(file_path: &str, patterns: &[S]) -> bool {
    let norm = normalize_posix_path(file_path).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let suffix = [
        ".example", ".sample", ".template", ".defaults", ".dist", ".schema", ".d.ts", ".pub",
    ]
    .into_iter()
    .find(|s| norm.ends_with(*s))
    .unwrap_or("");
    let names: Vec<Vec<char>> = norm.split('/').map(|s| s.chars().collect()).collect();
    patterns.iter().any(|pat| {
        let pattern = normalize_deny_pattern(pat.as_ref()).to_ascii_lowercase();
        matches_path(&pattern, &names, suffix)
    })
}

pub fn is_self_protected_path(file_path: &str, repo_root: &str) -> bool {
    let raw_target = file_path.replace('\\', "/");
    let mut target = if !repo_root.is_empty() {
        let clean_root = normalize_posix_path(repo_root);
        let clean_target = normalize_posix_path(&raw_target);
        let root_prefix = format!("{}/", clean_root.to_ascii_lowercase());
        if !clean_root.is_empty() && clean_target.to_ascii_lowercase().starts_with(&root_prefix) {
            clean_target[clean_root.len() + 1..].to_string()
        } else {
            clean_target
        }
    } else {
        normalize_posix_path(&raw_target)
    };

    if let Ok(wt_dir_re) = Regex::new("(?i)^(?:.*/)?\\.claude/worktrees(?:/[^/]+)?$") {
        if wt_dir_re.is_match(&target) {
            return false;
        }
    }
    if let Ok(wt_prefix_re) = Regex::new("(?i)(?:^|.*/)\\.claude/worktrees/[^/]+/") {
        if let Some(m) = wt_prefix_re.find(&target) {
            target = target[m.end()..].to_string();
        }
    }
    match_deny_path(&target, SELF_PROTECTED_PATTERNS)
}

pub fn unescape_git_diff_path(raw_header: &str, strip_b_prefix: bool) -> String {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut decoded = if trimmed.starts_with('"') {
        let bytes = trimmed.as_bytes();
        let mut out_bytes: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 1;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                break;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                let nxt = bytes[i + 1];
                if (b'0'..=b'7').contains(&nxt) {
                    let mut oct = (nxt - b'0') as u32;
                    i += 1;
                    if i + 1 < bytes.len() && (b'0'..=b'7').contains(&bytes[i + 1]) {
                        oct = oct * 8 + (bytes[i + 1] - b'0') as u32;
                        i += 1;
                    }
                    if i + 1 < bytes.len() && (b'0'..=b'7').contains(&bytes[i + 1]) {
                        oct = oct * 8 + (bytes[i + 1] - b'0') as u32;
                        i += 1;
                    }
                    out_bytes.push((oct & 0xFF) as u8);
                } else {
                    i += 1;
                    match nxt {
                        b'\\' => out_bytes.push(0x5C),
                        b'"' => out_bytes.push(0x22),
                        b't' => out_bytes.push(0x09),
                        b'n' => out_bytes.push(0x0A),
                        b'r' => out_bytes.push(0x0D),
                        b'a' => out_bytes.push(0x07),
                        b'b' => out_bytes.push(0x08),
                        b'f' => out_bytes.push(0x0C),
                        b'v' => out_bytes.push(0x0B),
                        other => out_bytes.push(other),
                    }
                }
            } else {
                out_bytes.push(b);
            }
            i += 1;
        }
        String::from_utf8_lossy(&out_bytes).into_owned()
    } else if let Some((before_tab, _)) = trimmed.split_once('\t') {
        before_tab.to_string()
    } else {
        trimmed.to_string()
    };

    if strip_b_prefix {
        if let Some(rest) = decoded.strip_prefix("b/") {
            decoded = rest.to_string();
        }
    }
    decoded
}

pub fn convert_guardrails(source_markdown: &str) -> Result<String, ParseError> {
    let norm = source_markdown.replace("\r\n", "\n");
    let mut mode = "enforce".to_string();
    let mut extra_deny: Vec<String> = Vec::new();
    let mut body = norm.trim().to_string();

    if norm.starts_with("---\n") {
        let lines: Vec<&str> = norm.split('\n').collect();
        let mut end_idx = None;
        for (i, line) in lines.iter().enumerate().skip(1) {
            if *line == "---" {
                end_idx = Some(i);
                break;
            }
        }
        if let Some(end_i) = end_idx {
            body = lines[end_i + 1..].join("\n").trim().to_string();
            let mut in_deny = false;
            for line in &lines[1..end_i] {
                let t = line.trim();
                if let Some(after_mode) = t.strip_prefix("mode:") {
                    let val = strip_inline_comment(after_mode);
                    let val = val.trim_matches(|c| c == '"' || c == '\'');
                    if val == "enforce" || val == "dry-run" {
                        mode = val.to_string();
                    }
                    in_deny = false;
                } else if let Some(after_deny) = t.strip_prefix("deny_paths:") {
                    let rest = strip_inline_comment(after_deny);
                    if rest.starts_with('[') && rest.ends_with(']') {
                        if let YamlVal::List(items) = parse_scalar(rest, 1, false)? {
                            extra_deny.extend(items);
                        }
                        in_deny = false;
                    } else {
                        in_deny = true;
                    }
                } else if in_deny && t.starts_with("- ") {
                    if let YamlVal::Str(val) = parse_scalar(&t[2..], 1, false)? {
                        extra_deny.push(val);
                    }
                } else if !t.is_empty() && !t.starts_with('#') {
                    in_deny = false;
                }
            }
        }
    }

    let base_deny = vec![
        "**/.env".to_string(),
        "**/.env.*".to_string(),
        "**/*.pem".to_string(),
        "**/*.key".to_string(),
        "**/*id_rsa*".to_string(),
        "**/*id_ed25519*".to_string(),
        "**/*id_ecdsa*".to_string(),
    ];
    let deny_paths = union_preserve(&base_deny, &extra_deny);
    let deny_block = deny_paths
        .iter()
        .map(|p| {
            let path = p.replace('\\', "/");
            let short = match path.strip_prefix("**/") {
                Some(name) if !name.contains('/') => name,
                _ => path.as_str(),
            };
            format!("  - \"{}\"", short.replace('"', "\\\""))
        })
        .collect::<Vec<_>>()
        .join("\n");

    if body.is_empty() {
        body = concat!(
            "# Guardrails for this repository\n\n",
            "Never print a value from a file that `deny_paths` matches.",
        )
        .to_string();
    }

    let converted = format!(
        concat!(
            "---\n",
            "guards_spec: \"1.0\"\n",
            "mode: {mode}\n",
            "deny_paths:\n",
            "{deny_block}\n",
            "---\n\n",
            "{body}\n",
        ),
        mode = mode,
        deny_block = deny_block,
        body = body,
    );
    parse_policy(&converted)?;
    Ok(converted)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySummary {
    pub file: String,
    pub mode: String,
    pub boundaries: Boundaries,
    pub deny_paths_count: usize,
    pub vault_enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PolicyTreeReport {
    pub ok: bool,
    pub root_dir: String,
    pub files_checked: usize,
    pub errors: Vec<String>,
    pub policies: Vec<PolicySummary>,
    pub root_policy: Policy,
}

impl PolicyTreeReport {
    pub fn to_json_pretty(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(self.ok));
        root.insert("rootDir".to_string(), JsonValue::Str(self.root_dir.clone()));
        root.insert(
            "filesChecked".to_string(),
            JsonValue::Number(self.files_checked as f64),
        );
        root.insert(
            "errors".to_string(),
            JsonValue::Array(self.errors.iter().cloned().map(JsonValue::Str).collect()),
        );
        let pol_arr = self
            .policies
            .iter()
            .map(|p| {
                let mut b = BTreeMap::new();
                b.insert(
                    "input".to_string(),
                    JsonValue::Str(p.boundaries.input.clone()),
                );
                b.insert(
                    "toolCall".to_string(),
                    JsonValue::Str(p.boundaries.tool_call.clone()),
                );
                b.insert(
                    "toolOutput".to_string(),
                    JsonValue::Str(p.boundaries.tool_output.clone()),
                );
                b.insert(
                    "streamOutput".to_string(),
                    JsonValue::Str(p.boundaries.stream_output.clone()),
                );
                b.insert(
                    "memoryWrite".to_string(),
                    JsonValue::Str(p.boundaries.memory_write.clone()),
                );

                let mut m = BTreeMap::new();
                m.insert("file".to_string(), JsonValue::Str(p.file.clone()));
                m.insert("mode".to_string(), JsonValue::Str(p.mode.clone()));
                m.insert("boundaries".to_string(), JsonValue::Object(b));
                m.insert(
                    "denyPathsCount".to_string(),
                    JsonValue::Number(p.deny_paths_count as f64),
                );
                m.insert("vaultEnabled".to_string(), JsonValue::Bool(p.vault_enabled));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("policies".to_string(), JsonValue::Array(pol_arr));
        JsonValue::Object(root).to_pretty_string()
    }
}

fn discover_guards_files_rec(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name_str.as_ref()) {
                subdirs.push(path);
            }
        } else if (ft.is_file() || ft.is_symlink()) && name_str == "GUARDS.md" {
            found.push(path);
        }
    }
    for sub in subdirs {
        discover_guards_files_rec(&sub, found);
    }
}

pub fn discover_guards_files(root_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if !root_dir.exists() {
        return found;
    }
    discover_guards_files_rec(root_dir, &mut found);
    found.sort_by(|a, b| {
        let ca = a.components().count();
        let cb = b.components().count();
        ca.cmp(&cb).then_with(|| a.cmp(b))
    });
    found
}

pub fn validate_policy_tree(target_dir: &Path) -> PolicyTreeReport {
    let files = discover_guards_files(target_dir);
    let root_str = target_dir.to_string_lossy().into_owned();
    if files.is_empty() {
        return PolicyTreeReport {
            ok: false,
            root_dir: root_str,
            files_checked: 0,
            errors: vec!["No GUARDS.md found".to_string()],
            policies: Vec::new(),
            root_policy: Policy::default(),
        };
    }

    let mut parsed_by_dir: HashMap<PathBuf, Policy> = HashMap::new();
    let mut errors = Vec::new();
    let mut policies = Vec::new();

    for fpath in &files {
        let rel = fpath
            .strip_prefix(target_dir)
            .unwrap_or(fpath)
            .to_string_lossy()
            .replace('\\', "/");
        match fs::read_to_string(fpath) {
            Ok(raw) => match parse_policy(&raw) {
                Ok(parsed) => {
                    let cur_dir = fpath.parent().unwrap_or(target_dir).to_path_buf();
                    let effective = if cur_dir == target_dir {
                        parsed
                    } else {
                        let parent = cur_dir
                            .ancestors()
                            .skip(1)
                            .find_map(|dir| parsed_by_dir.get(dir));
                        let folder = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
                        let defaults = Policy::default();
                        match merge_policies(parent.unwrap_or(&defaults), &parsed, folder) {
                            Ok(policy) => policy,
                            Err(e) => {
                                errors.push(format!("{rel}: {e}"));
                                continue;
                            }
                        }
                    };
                    policies.push(PolicySummary {
                        file: rel,
                        mode: effective.mode.clone(),
                        boundaries: effective.boundaries.clone(),
                        deny_paths_count: effective.pii_redaction.deny_paths.len(),
                        vault_enabled: effective.pii_redaction.vault_enabled,
                    });
                    parsed_by_dir.insert(cur_dir, effective);
                }
                Err(err) => errors.push(format!("{rel}: {err}")),
            },
            Err(err) => errors.push(format!("{rel}: {err}")),
        }
    }

    let root_policy = parsed_by_dir.get(target_dir).cloned().unwrap_or_default();

    PolicyTreeReport {
        ok: errors.is_empty(),
        root_dir: root_str,
        files_checked: files.len(),
        errors,
        policies,
        root_policy,
    }
}

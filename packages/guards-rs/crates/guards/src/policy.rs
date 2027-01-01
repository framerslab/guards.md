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
    "actions",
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionRule {
    pub decision: String,
    pub commands: Vec<String>,
    pub tools: Vec<String>,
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
    /// True when the file explicitly declared deny_paths, even if empty.
    pub has_paths: bool,
    /// Names in the order they appear in the file.
    pub action_order: Vec<String>,
    pub actions: BTreeMap<String, ActionRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            has_paths: false,
            action_order: Vec::new(),
            actions: BTreeMap::new(),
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
        let mut actions = BTreeMap::new();
        for (name, rule) in &self.actions {
            let mut fields = BTreeMap::new();
            fields.insert("decision".into(), JsonValue::Str(rule.decision.clone()));
            for (key, entries) in [("commands", &rule.commands), ("tools", &rule.tools)] {
                let list = entries.iter().cloned().map(JsonValue::Str).collect();
                fields.insert(key.into(), JsonValue::Array(list));
            }
            actions.insert(name.clone(), JsonValue::Object(fields));
        }
        root.insert("actions".into(), JsonValue::Object(actions));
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

// Scan once for both the key separator and comment. Lookahead defers syntax errors.
fn scan_line(raw: &str, line: Option<usize>) -> Result<(&str, Option<usize>), ParseError> {
    let raw = raw.trim_start_matches(' ');
    let mut end = raw.len();
    let mut colon = None;
    let mut quote = None;
    let mut escaped = false;
    let mut start = true;
    let mut list = false;
    for (i, ch) in raw.char_indices() {
        if line.is_some() && (ch == '\r' || (quote.is_none() && bad_blank(ch))) {
            return Err(ParseError::new("Use spaces and LF or CR LF endings", line));
        }
        if i >= end {
            continue;
        }
        if escaped {
            escaped = false;
        } else if let Some(q) = quote {
            let doubled = q == '\'' && ch == q && raw.as_bytes().get(i + 1) == Some(&b'\'');
            if (q == '"' && ch == '\\') || doubled {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch != ' ' {
            if start && matches!(ch, '"' | '\'') {
                quote = Some(ch);
            } else if ch == '#' && (i == 0 || raw.as_bytes()[i - 1] == b' ') {
                end = i;
            } else if ch == ':' && colon.is_none() && is_separator(raw, i) {
                colon = Some(i);
                start = true;
                continue;
            } else if start && ch == '[' {
                list = true;
                continue;
            }
            start = (list && ch == ',') || (i == 0 && raw.starts_with("- "));
        }
    }
    Ok((raw[..end].trim_end_matches(' '), colon))
}

fn is_separator(text: &str, colon: usize) -> bool {
    colon + 1 == text.len() || text.as_bytes()[colon + 1] == b' '
}

fn bad_blank(ch: char) -> bool {
    ch != ' ' && (ch.is_whitespace() || ch.is_control())
}

fn strip_inline_comment(raw: &str) -> &str {
    scan_line(raw, None).expect("unchecked scan").0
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
            } else if ch == '"' {
                return Err(ParseError::new("Text after closing quote", Some(line_num)));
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
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\'' && chars.next() != Some('\'') {
                return Err(ParseError::new("Text after closing quote", Some(line_num)));
            }
        }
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
    if pattern.trim_matches(' ').is_empty() {
        return Some("Write a non-empty pattern");
    }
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

fn yaml_number(raw: &str) -> bool {
    static NUMBER: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    if !matches!(raw.as_bytes()[0], b'+' | b'-' | b'.' | b'0'..=b'9') {
        return false;
    }
    NUMBER
        .get_or_init(|| {
            Regex::new(concat!(
                r"^(?:[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?",
                r"|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
            ))
            .unwrap()
        })
        .is_match(raw)
}

fn parse_text(raw: &str, line_num: usize, deny_paths: bool) -> Result<String, ParseError> {
    let item = unquote_string(raw, line_num)?;
    if item.trim_matches(' ').is_empty() {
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
        if raw.starts_with(['[', '{', '%', '&', '!', '|', '>', '@', '`'])
            || (!deny_paths && raw.starts_with('*'))
            || matches!(raw, "-" | "?")
            || raw.starts_with("- ")
            || raw.starts_with("? ")
            || raw.contains(": ")
            || (raw.len() > 1 && raw.ends_with(':'))
            || matches!(lower.as_str(), "true" | "false" | "null" | "~")
            || yaml_number(raw)
        {
            return Err(ParseError::new(
                "Put quotes around this text",
                Some(line_num),
            ));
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
        let inner = cleaned[1..cleaned.len() - 1].trim_matches(' ');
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
            if current.is_empty() && ch == ' ' {
                continue;
            }
            if ch == '\'' && !in_double && (in_single || current.is_empty()) {
                if in_single && chars.peek() == Some(&'\'') {
                    current.push_str("''");
                    chars.next();
                    continue;
                }
                in_single = !in_single;
                current.push(ch);
            } else if ch == '"' && !in_single && (in_double || current.is_empty()) {
                in_double = !in_double;
                current.push(ch);
            } else if ch == ',' && !in_single && !in_double {
                items.push(parse_text(current.trim_matches(' '), line_num, deny_paths)?);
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
        items.push(parse_text(current.trim_matches(' '), line_num, deny_paths)?);
        return Ok(YamlVal::List(items));
    }
    if cleaned.eq_ignore_ascii_case("true") {
        return Ok(YamlVal::Bool(true));
    }
    if cleaned.eq_ignore_ascii_case("false") {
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
        _ => Err(ParseError::new(
            format!("Use a positive number for {key}"),
            line,
        )),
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

fn missing_value(key: &str, line: usize) -> ParseError {
    ParseError::new(
        format!("Give {key} a value. For an empty list write []"),
        Some(line),
    )
}

/// Decode the entire file, including the prose below the settings.
pub fn decode_policy(bytes: &[u8]) -> Result<&str, ParseError> {
    std::str::from_utf8(bytes).map_err(|err| {
        let prefix = &bytes[..err.valid_up_to()];
        let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
        ParseError::new("Save the file as UTF-8", Some(line))
    })
}

pub fn parse_policy_bytes(bytes: &[u8]) -> Result<Policy, ParseError> {
    match decode_policy(bytes) {
        Ok(text) => parse_policy(text),
        Err(error) => {
            // Only version lookup can precede the decoding error.
            let text = String::from_utf8_lossy(bytes);
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            let normalized = text.replace("\r\n", "\n");
            let lines: Vec<_> = normalized.split('\n').collect();
            if lines[0] == "---" {
                let _ = header_settings(&lines, &mut Policy::default())?;
            }
            Err(error)
        }
    }
}

// A denylist can precede its limit. Only versions take precedence over earlier errors.
fn header_settings(lines: &[&str], policy: &mut Policy) -> Result<Option<usize>, ParseError> {
    let mut found = false;
    let mut redaction = false;
    let mut limit = None;
    for (i, raw) in lines.iter().enumerate().skip(1) {
        if *raw == "---" {
            break;
        }
        let (text, colon) = scan_line(raw, None)?;
        if text.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if indent == 0 {
            redaction = false;
        }
        let Some(colon) = colon else {
            continue;
        };
        let name = text[..colon].trim_end_matches(' ');
        let key = unquote_string(name, i + 1).unwrap_or_default();
        let value = text[colon + 1..].trim_start_matches(' ');
        if indent == 0 {
            let pii = matches!(key.as_str(), "redaction" | "pii_redaction");
            redaction = pii && value.is_empty();
            if key != "guards_spec" {
                continue;
            }
            found = true;
            if value.is_empty() || value.starts_with(['[', '{', '*', '&', '|', '>', '@', '`']) {
                continue;
            }
            let Ok(version) = unquote_string(value, i + 1) else {
                continue;
            };
            if version == "1.0" || version == "1.1" {
                policy.guards_spec = version;
            } else if scan_line(value, Some(i + 1)).is_ok() {
                return Err(ParseError::new(
                    format!(
                        "this file is written for {version}, and this program reads 1.0 and 1.1. \
                         Update the program"
                    ),
                    Some(i + 1),
                ));
            }
        } else if redaction && indent == 2 && key == "max_token_chars" && limit.is_none() {
            let parsed = value.parse::<usize>().ok();
            limit = parsed.filter(|n| !value.starts_with('+') && (64..=16384).contains(n));
        }
    }
    Ok(found.then_some(limit.unwrap_or(2048)))
}

fn set_scalar(
    p: &mut Policy,
    key: &str,
    label: &str,
    raw: &str,
    line: usize,
) -> Result<(), ParseError> {
    let at = Some(line);
    let invalid = || ParseError::new(format!("Invalid value for {label}"), at);
    if key == "guards_spec" {
        return match unquote_string(raw, line)?.as_str() {
            "1.0" | "1.1" => Ok(()),
            _ => Err(invalid()),
        };
    }
    if matches!(key, "$schema" | "issuer" | "standard" | "license") {
        let text = parse_text(raw, line, false)?;
        match key {
            "issuer" => p.issuer = text,
            "standard" => p.standard = text,
            "license" => p.license = text,
            _ => {}
        }
        return Ok(());
    }
    let value = parse_scalar(raw, line, false)?;
    let boolean = || expect_bool(&value, label, at);
    let number = |low: usize, high: usize| {
        let n = expect_pos_usize(&value, label, at)?;
        if (low..=high).contains(&n) {
            Ok(n)
        } else {
            Err(invalid())
        }
    };
    let text = match &value {
        YamlVal::Str(s) => s.as_str(),
        _ => "",
    };
    let pr = &mut p.pii_redaction;
    let pg = &mut p.premise_guard;
    let b = &mut p.boundaries;
    match key {
        "mode" if matches!(text, "enforce" | "dry-run") => p.mode = text.into(),
        "preset" => match text {
            "coding-agent" | "support-vault" | "clinical-building-block" | "custom" => {
                p.preset = text.into();
            }
            _ => return Err(invalid()),
        },
        "allow_subdir_relax" => p.allow_subdir_relax = boolean()?,
        "boundaries.input" if text_boundary_rank(text).is_some() => b.input = text.into(),
        "boundaries.tool_call" if tool_call_boundary_rank(text).is_some() => {
            b.tool_call = text.into();
        }
        "boundaries.tool_output" if text_boundary_rank(text).is_some() => {
            b.tool_output = text.into();
        }
        "boundaries.stream_output" if text_boundary_rank(text).is_some() => {
            b.stream_output = text.into();
        }
        "boundaries.memory_write" if memory_write_boundary_rank(text).is_some() => {
            b.memory_write = match text {
                "verify_and_redact" => "redact".into(),
                _ => text.into(),
            };
        }
        "pii_redaction.enabled" => pr.enabled = boolean()?,
        "pii_redaction.style" if VALID_STYLES.contains(&text) => pr.style = text.into(),
        "pii_redaction.code_diff_immunity" => pr.code_diff_immunity = boolean()?,
        "pii_redaction.holdback_chars" => pr.holdback_chars = number(64, 1024)?,
        "pii_redaction.max_token_chars" => pr.max_token_chars = number(64, 16384)?,
        "pii_redaction.max_block_chars" => pr.max_block_chars = number(256, 65536)?,
        "pii_redaction.vault_enabled" => pr.vault_enabled = boolean()?,
        "premise_guard.enabled" => pg.enabled = boolean()?,
        "premise_guard.cue_gate" => pg.cue_gate = boolean()?,
        "premise_guard.fail_open" => pg.fail_open = boolean()?,
        "premise_guard.revisions" if matches!(text, "allow" | "deny") => {
            pg.revisions = text.into();
        }
        "premise_guard.min_confidence" => {
            let n = match value {
                YamlVal::Float(f) => f,
                YamlVal::Int(i) => i as f64,
                _ => return Err(invalid()),
            };
            if !(0.0..=1.0).contains(&n) {
                return Err(invalid());
            }
            pg.min_confidence = n;
        }
        _ => return Err(invalid()),
    }
    Ok(())
}

fn check_entry(owner: &str, item: &str, limit: usize, line: usize) -> Result<(), ParseError> {
    let message = match owner {
        "commands" | "tools" if item.trim_matches(|c| c == '*' || c == ' ').is_empty() => {
            "Add a character other than a star or space to the pattern"
        }
        "presets" if !VALID_PRESETS.contains(&item) => "Unknown PII preset",
        "categories" if !is_valid_category(item) => "Unknown PII category",
        "denylist" if item.chars().count() > limit => "Entry exceeds max_token_chars",
        _ => return Ok(()),
    };
    Err(ParseError::new(message, Some(line)))
}

fn read_list(
    lines: &[&str],
    index: &mut usize,
    indent: usize,
    owner: &str,
    value: &str,
    limit: usize,
) -> Result<Vec<String>, ParseError> {
    let line = *index;
    let paths = owner == "deny_paths";
    if !value.is_empty() {
        let parsed = parse_scalar(value, line, paths)?;
        let items = expect_str_list(&parsed, owner, Some(line))?;
        for item in &items {
            check_entry(owner, item, limit, line)?;
        }
        return Ok(if paths { items } else { unique_items(items) });
    }
    let mut items = Vec::new();
    while let Some(&raw) = lines.get(*index) {
        let number = *index + 1;
        let (text, _) = scan_line(raw, Some(number))?;
        if !text.is_empty() {
            if text != "-" && !text.starts_with("- ") {
                break;
            }
            if raw.len() - raw.trim_start_matches(' ').len() != indent + 2 {
                return Err(ParseError::new(
                    "Indent each entry two spaces",
                    Some(number),
                ));
            }
            let item = parse_text(text[1..].trim_matches(' '), number, paths)?;
            check_entry(owner, &item, limit, number)?;
            items.push(item);
        }
        *index += 1;
    }
    if items.is_empty() {
        return Err(missing_value(owner, line));
    }
    Ok(if paths { items } else { unique_items(items) })
}

fn unique_items(mut items: Vec<String>) -> Vec<String> {
    if items.len() > 1 {
        let mut seen = HashSet::new();
        items.retain(|item| seen.insert(item.clone()));
    }
    items
}

fn unique_paths(mut paths: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    paths.retain(|path| seen.insert(path.trim_start_matches('/').to_ascii_lowercase()));
    paths
}

fn action_decision(raw: &str, line: usize) -> Result<String, ParseError> {
    let decision = unquote_string(raw, line)?;
    if decision != "ask" && decision != "deny" {
        return Err(ParseError::new(
            "Choose ask or deny for this action",
            Some(line),
        ));
    }
    Ok(decision)
}

fn read_action(
    lines: &[&str],
    index: &mut usize,
    name: &str,
    value: &str,
    limit: usize,
) -> Result<ActionRule, ParseError> {
    let start = Some(*index);
    if name.len() > 64
        || !name.starts_with(|c: char| c.is_ascii_lowercase())
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    {
        return Err(ParseError::new(
            "Start the action name with a lowercase letter and use up to 64 lowercase letters, digits or underscores",
            start,
        ));
    }
    let mut rule = ActionRule::default();
    if !value.is_empty() {
        rule.decision = action_decision(value, *index)?;
    } else {
        let mut seen = HashSet::new();
        while let Some(&raw) = lines.get(*index) {
            let line = *index + 1;
            let at = Some(line);
            let (text, colon) = scan_line(raw, at)?;
            if text.is_empty() {
                *index += 1;
                continue;
            }
            let indent = raw.len() - raw.trim_start_matches(' ').len();
            if indent <= 2 {
                break;
            }
            if indent != 4 {
                return Err(ParseError::new("Indent action settings four spaces", at));
            }
            let Some(colon) = colon else {
                return Err(ParseError::new("Write a key followed by a colon", at));
            };
            *index += 1;
            let key = parse_text(text[..colon].trim_end_matches(' '), line, false)?;
            let rest = text[colon + 1..].trim_start_matches(' ');
            if !seen.insert(key.clone()) {
                return Err(ParseError::new(format!("Write {key} only once"), at));
            }
            match key.as_str() {
                "decision" => rule.decision = action_decision(rest, line)?,
                "commands" => rule.commands = read_list(lines, index, 4, &key, rest, limit)?,
                "tools" => rule.tools = read_list(lines, index, 4, &key, rest, limit)?,
                _ => {
                    return Err(ParseError::new(
                        "Use only decision, commands or tools under an action",
                        at,
                    ))
                }
            }
        }
    }
    if rule.decision.is_empty() {
        return Err(ParseError::new(
            format!("Give {name} a decision of ask or deny"),
            start,
        ));
    }
    let built_in = matches!(
        name,
        "publish_package"
            | "push_code"
            | "deploy"
            | "delete_data"
            | "delete_files"
            | "spend_money"
            | "post_public"
            | "send_email"
            | "send_message"
    );
    if !built_in && rule.commands.is_empty() && rule.tools.is_empty() {
        return Err(ParseError::new(
            format!("Give {name} at least one command or tool pattern"),
            start,
        ));
    }
    Ok(rule)
}

pub fn parse_policy(markdown: &str) -> Result<Policy, ParseError> {
    let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    let normalized = markdown.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines[0] != "---" {
        return Err(ParseError::new("Start the file with ---", Some(1)));
    }
    let mut policy = Policy::default();
    let limit = header_settings(&lines, &mut policy)?
        .ok_or_else(|| ParseError::new("Add guards_spec: \"1.0\"", Some(1)))?;
    let mut seen = HashSet::new();
    let mut section = String::new();
    let mut tools = false;
    let mut redaction = false;
    let mut pending: Option<(usize, usize, String)> = None;
    let mut top: Vec<String> = Vec::new();
    let mut legacy: Vec<String> = Vec::new();
    let mut index = 1;
    while index < lines.len() {
        let raw = lines[index];
        index += 1;
        let line = index;
        let at = Some(line);
        let (text, colon) = scan_line(raw, at)?;
        if text.is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if let Some((level, start, key)) = pending.take() {
            if indent <= level && !text.starts_with("- ") {
                return Err(missing_value(&key, start));
            }
        }
        if raw == "---" {
            if policy.has_paths {
                let paths = top.iter().chain(&legacy).map(|p| normalize_deny_pattern(p));
                policy.pii_redaction.deny_paths = unique_paths(paths.collect());
            }
            return Ok(policy);
        }
        let Some(colon) = colon else {
            return Err(ParseError::new("Write a key followed by a colon", at));
        };
        let raw_key = text[..colon].trim_end_matches(' ');
        let mut key = if indent == 4 || (indent == 2 && section == "actions") {
            parse_text(raw_key, line, false)?
        } else {
            unquote_string(raw_key, line)?
        };
        if key.is_empty() || FORBIDDEN_KEYS.contains(&key.as_str()) {
            return Err(ParseError::new("Use a valid key", at));
        }
        let value = text[colon + 1..].trim_start_matches(' ');
        if indent <= 2 {
            tools = false;
        }
        if indent == 2 && section == "actions" {
            if policy.actions.contains_key(&key) {
                return Err(ParseError::new("Write each action only once", at));
            }
            let rule = read_action(&lines, &mut index, &key, value, limit)?;
            policy.action_order.push(key.clone());
            policy.actions.insert(key, rule);
            continue;
        }
        let allowed: &[&str] = match indent {
            0 => {
                section.clear();
                match key.as_str() {
                    "redaction" => {
                        redaction = true;
                        key = "pii_redaction".into();
                    }
                    "anti_gaslighting" => key = "premise_guard".into(),
                    _ => {}
                }
                VALID_TOP_KEYS
            }
            2 => match section.as_str() {
                "boundaries" => VALID_BOUNDARY_KEYS,
                "pii_redaction" => VALID_PII_KEYS,
                "premise_guard" => VALID_PREMISE_KEYS,
                _ => return Err(ParseError::new("Missing parent section", at)),
            },
            4 if tools => &[],
            _ => return Err(ParseError::new("Unexpected indentation", at)),
        };
        let field = match indent {
            0 => key.clone(),
            2 => format!("{section}.{key}"),
            _ => format!("pii_redaction.vault_allow_tools.{key}"),
        };
        let label = if redaction {
            field.strip_prefix("pii_").unwrap_or(&field)
        } else {
            field.as_str()
        };
        if indent != 4 && !allowed.contains(&key.as_str()) {
            return Err(ParseError::new(format!("Unknown key {label}"), at));
        }
        let mut read = |owner: &str| {
            read_list(&lines, &mut index, indent, owner, value, limit).map_err(|mut error| {
                error.message = format!("In {label}, {}", error.message);
                error
            })
        };
        if !seen.insert(field.clone()) {
            return Err(ParseError::new(format!("Use {label} only once"), at));
        }
        if redaction && field == "pii_redaction.deny_paths" {
            return Err(ParseError::new("Move redaction.deny_paths to the top", at));
        }
        let name = key.as_str();
        if field == "actions" && policy.guards_spec != "1.1" {
            return Err(ParseError::new("actions needs guards_spec: \"1.1\"", at));
        }
        let section_key = matches!(
            name,
            "actions" | "boundaries" | "pii_redaction" | "premise_guard"
        );
        let mapping = (indent == 0 && section_key) || field == "pii_redaction.vault_allow_tools";
        let list = matches!(
            key.as_str(),
            "deny_paths" | "presets" | "categories" | "allowlist" | "denylist"
        );
        match field.as_str() {
            _ if mapping => {
                if value.is_empty() {
                    pending = Some((indent, line, label.to_string()));
                    if indent == 0 {
                        section = key;
                    } else {
                        tools = true;
                    }
                } else if value != "{}" {
                    let message = format!("Expected a mapping for {label}");
                    return Err(ParseError::new(message, at));
                }
            }
            _ if indent == 4 => {
                let items = read("")?;
                policy.pii_redaction.vault_allow_tools.insert(key, items);
            }
            _ if list => {
                let items = read(&key)?;
                let pr = &mut policy.pii_redaction;
                match field.as_str() {
                    "deny_paths" => top = items,
                    "pii_redaction.deny_paths" => legacy = items,
                    "pii_redaction.presets" => pr.presets = items,
                    "pii_redaction.categories" => pr.categories = Some(items),
                    "pii_redaction.allowlist" => pr.allowlist = items,
                    "pii_redaction.denylist" => pr.denylist = items,
                    _ => return Err(ParseError::new("Unknown list", at)),
                }
                policy.has_paths |= key == "deny_paths";
            }
            _ if value.is_empty() => return Err(missing_value(label, line)),
            _ => set_scalar(&mut policy, &field, label, value, line)?,
        }
    }
    if let Some((_, start, key)) = pending {
        return Err(missing_value(&key, start));
    }
    let last = Some(lines.len());
    Err(ParseError::new("End the settings with ---", last))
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

/// Add the explicit child paths at the parent root.
pub fn merge_policies(parent: &Policy, child: &Policy) -> Policy {
    merge_policies_in_folder(parent, child, "").expect("the root is a valid folder")
}

/// Add only the paths written in the child, relative to the configured root.
pub fn merge_policies_in_folder(
    parent: &Policy,
    child: &Policy,
    child_folder: &str,
) -> Result<Policy, ParseError> {
    if child.has_paths {
        add_paths(parent, &child.pii_redaction.deny_paths, child_folder)
    } else {
        add_paths(parent, &[], child_folder)
    }
}

/// Read a subfolder file without interpreting settings from another project.
pub fn merge_subfolder(
    parent: &Policy,
    markdown: &str,
    child_folder: &str,
) -> Result<Policy, ParseError> {
    let (paths, _) = read_subfolder(markdown)?;
    add_paths(parent, &paths, child_folder)
}

fn read_subfolder(markdown: &str) -> Result<(Vec<String>, bool), ParseError> {
    let markdown = markdown.strip_prefix('\u{feff}').unwrap_or(markdown);
    let normalized = markdown.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    if lines.next() != Some("---") {
        return Ok((Vec::new(), false));
    }

    // Keep the two lists separate so top-level paths always come first.
    let mut lists = [Vec::new(), Vec::new()];
    let mut seen = [false; 2];
    let mut active: Option<(usize, bool)> = None;
    let mut pending = None;
    let mut in_pii = false;
    let mut extra = false;
    let mut last_line = 1;
    for (index, raw) in lines.enumerate() {
        let line = index + 2;
        last_line = line;
        if raw.contains('\r') {
            return Err(ParseError::new("Use LF or CR LF line endings", Some(line)));
        }
        let text = raw.trim_matches(' ');
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        if let Some((level, block)) = active {
            let item = text == "-" || text.starts_with("- ");
            if indent > level * 2 || item {
                if !block || !item || indent != level * 2 + 2 {
                    return Err(ParseError::new(
                        "Indent entries two spaces below deny_paths",
                        Some(line),
                    ));
                }
                let (clean, _) = scan_line(text, Some(line))?;
                let value = clean[1..].trim_matches(' ');
                lists[level].push(parse_text(value, line, true)?);
                pending = None;
                continue;
            }
        }
        if let Some(start) = pending {
            return Err(missing_value("deny_paths", start));
        }
        active = None;
        if raw == "---" {
            let paths = lists
                .iter()
                .flatten()
                .map(|path| normalize_deny_pattern(path))
                .collect();
            return Ok((paths, extra));
        }
        if indent != 0 && !(in_pii && indent == 2) {
            continue;
        }
        let (name, rest) = text.split_once(':').unwrap_or(("", ""));
        // Recognize a malformed path key before validating its original spelling.
        let candidate = name.trim_matches(|c| c == ' ' || bad_blank(c));
        let key = unquote_string(candidate, line).unwrap_or_default();
        if indent == 0 {
            in_pii = key == "pii_redaction" && strip_inline_comment(rest).is_empty();
            if in_pii || key == "guards_spec" || key == "$schema" {
                continue;
            }
        }
        let (_, separator) = scan_line(text, None)?;
        if key != "deny_paths" || separator.is_some_and(|i| i > name.len()) {
            extra = true;
            continue;
        }
        let (_, colon) = scan_line(text, Some(line))?;
        if colon != Some(name.len()) {
            return Err(ParseError::new("Write a space after the colon", Some(line)));
        }
        let level = indent / 2;
        if seen[level] {
            return Err(ParseError::new(
                "Write deny_paths only once at this level",
                Some(line),
            ));
        }
        seen[level] = true;
        let value = strip_inline_comment(rest);
        active = Some((level, value.is_empty()));
        if value.is_empty() {
            pending = Some(line);
        } else {
            let parsed = parse_scalar(value, line, true)?;
            lists[level] = expect_str_list(&parsed, "deny_paths", Some(line))?;
        }
    }
    Err(ParseError::new(
        "End the settings with --- on its own line",
        Some(last_line),
    ))
}

fn add_paths(parent: &Policy, paths: &[String], child_folder: &str) -> Result<Policy, ParseError> {
    if child_folder.split(['/', '\\']).any(|part| part == "..") {
        return Err(ParseError::new("Remove .. from the folder", None));
    }
    let folder = normalize_posix_path(child_folder);
    if folder.starts_with('!') || folder.contains(['*', '?', '{', '}']) {
        return Err(ParseError::new(
            "Folder starts with ! or contains a wildcard or brace",
            None,
        ));
    }
    let mut merged = parent.clone();
    if !paths.is_empty() {
        let additions = paths.iter().map(|pattern| {
            if folder.is_empty() {
                pattern.clone()
            } else {
                format!("{folder}/{}", pattern.trim_start_matches('/'))
            }
        });
        let mut combined = merged.pii_redaction.deny_paths;
        combined.extend(additions);
        merged.pii_redaction.deny_paths = unique_paths(combined);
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

/// Compare arbitrary path bytes, preserving Unicode wildcards on valid UTF-8.
pub fn match_deny_path_bytes<S: AsRef<str>>(path: &[u8], patterns: &[S]) -> bool {
    if let Ok(text) = std::str::from_utf8(path) {
        return match_deny_path(text, patterns);
    }
    // Map each byte to one character, keeping separators and wildcards intact.
    let name: String = path.iter().copied().map(char::from).collect();
    let raw: Vec<String> = patterns
        .iter()
        .map(|p| p.as_ref().bytes().map(char::from).collect())
        .collect();
    match_deny_path(&name, &raw)
}

/// Panics with a ParseError if any pattern is invalid.
pub fn match_deny_path<S: AsRef<str>>(file_path: &str, patterns: &[S]) -> bool {
    for pat in patterns {
        if let Some(message) = pattern_error(pat.as_ref()) {
            std::panic::panic_any(ParseError::new(message, None));
        }
    }
    let norm = normalize_posix_path(file_path).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let suffix = [
        ".example",
        ".sample",
        ".template",
        ".defaults",
        ".dist",
        ".schema",
        ".d.ts",
        ".pub",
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
    pub notices: Vec<String>,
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
        if !self.notices.is_empty() {
            let notices = self.notices.iter().cloned().map(JsonValue::Str).collect();
            root.insert("notices".to_string(), JsonValue::Array(notices));
        }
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
            notices: Vec::new(),
            policies: Vec::new(),
            root_policy: Policy::default(),
        };
    }

    let mut parsed_by_dir: HashMap<PathBuf, Policy> = HashMap::new();
    let mut errors = Vec::new();
    let mut notices = Vec::new();
    let mut policies = Vec::new();

    for fpath in &files {
        let rel = fpath
            .strip_prefix(target_dir)
            .unwrap_or(fpath)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = match fs::read(fpath) {
            Ok(text) => text,
            Err(err) => {
                errors.push(format!("{rel}: {err}"));
                continue;
            }
        };
        let cur_dir = fpath.parent().unwrap_or(target_dir);
        let result = if cur_dir == target_dir {
            parse_policy_bytes(&bytes)
        } else {
            let child = decode_policy(&bytes).and_then(read_subfolder);
            child.and_then(|(paths, extra)| {
                if extra {
                    notices.push(format!(
                        "{rel}: only its deny_paths are read (a GUARDS.md below the top \
                         adds closed files and sets nothing else)"
                    ));
                }
                let parent = cur_dir
                    .ancestors()
                    .skip(1)
                    .find_map(|dir| parsed_by_dir.get(dir));
                let folder = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
                add_paths(parent.unwrap_or(&Policy::default()), &paths, folder)
            })
        };
        match result {
            Ok(effective) => {
                policies.push(PolicySummary {
                    file: rel,
                    mode: effective.mode.clone(),
                    boundaries: effective.boundaries.clone(),
                    deny_paths_count: effective.pii_redaction.deny_paths.len(),
                    vault_enabled: effective.pii_redaction.vault_enabled,
                });
                parsed_by_dir.insert(cur_dir.to_path_buf(), effective);
            }
            Err(err) => errors.push(format!("{rel}: {err}")),
        }
    }

    let root_policy = parsed_by_dir.get(target_dir).cloned().unwrap_or_default();

    PolicyTreeReport {
        ok: errors.is_empty(),
        root_dir: root_str,
        files_checked: files.len(),
        errors,
        notices,
        policies,
        root_policy,
    }
}

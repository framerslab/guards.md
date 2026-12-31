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

pub const BUILTIN_ACTION_NAMES: &[&str] = &[
    "send_email",
    "send_message",
    "post_public",
    "deploy",
    "publish_package",
    "spend_money",
    "delete_data",
];

pub const CANONICAL_GUARDS_MD: &str = concat!(
    "---\n",
    "guards_spec: \"1.0\"\n",
    "mode: enforce\n",
    "pii_redaction:\n",
    "  deny_paths:\n",
    "    - \"**/.env\"\n",
    "    - \"**/.env.*\"\n",
    "    - \"**/*.pem\"\n",
    "    - \"**/*.key\"\n",
    "    - \"**/*id_rsa*\"\n",
    "    - \"**/*id_ed25519*\"\n",
    "    - \"**/*id_ecdsa*\"\n",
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
    "boundaries",
    "pii_redaction",
    "premise_guard",
    "actions",
];
const VALID_ACTION_DECISIONS: &[&str] = &["ask", "deny"];
const VALID_ACTION_RULE_KEYS: &[&str] = &["decision", "tools", "commands", "review"];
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionRule {
    pub decision: String,
    pub tools: Vec<String>,
    pub commands: Vec<String>,
    pub review: Vec<String>,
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
    pub actions: BTreeMap<String, ActionRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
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
                memory_write: "verify_and_redact".to_string(),
            },
            pii_redaction: PiiRedaction {
                enabled: true,
                presets: vec![
                    "pii".to_string(),
                    "financial".to_string(),
                    "clinical".to_string(),
                    "secrets".to_string(),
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
            actions: BTreeMap::new(),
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

        let mut act_map = BTreeMap::new();
        for (name, rule) in &self.actions {
            if BUILTIN_ACTION_NAMES.contains(&name.as_str())
                && rule.tools.is_empty()
                && rule.commands.is_empty()
                && rule.review.is_empty()
            {
                act_map.insert(name.clone(), JsonValue::Str(rule.decision.clone()));
            } else {
                let mut r_obj = BTreeMap::new();
                r_obj.insert(
                    "decision".to_string(),
                    JsonValue::Str(rule.decision.clone()),
                );
                r_obj.insert(
                    "tools".to_string(),
                    JsonValue::Array(rule.tools.iter().cloned().map(JsonValue::Str).collect()),
                );
                r_obj.insert(
                    "commands".to_string(),
                    JsonValue::Array(rule.commands.iter().cloned().map(JsonValue::Str).collect()),
                );
                r_obj.insert(
                    "review".to_string(),
                    JsonValue::Array(rule.review.iter().cloned().map(JsonValue::Str).collect()),
                );
                act_map.insert(name.clone(), JsonValue::Object(r_obj));
            }
        }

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
        root.insert("actions".to_string(), JsonValue::Object(act_map));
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
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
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

fn parse_list_string(raw: &str, line_num: usize, deny_paths: bool) -> Result<String, ParseError> {
    if deny_paths && !raw.starts_with(['"', '\'']) {
        let lower = raw.to_ascii_lowercase();
        let number = lower.trim_start_matches(['+', '-']);
        if raw.is_empty()
            || raw.starts_with(['[', '{'])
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
            return Err(ParseError::new(
                "Each deny_paths entry must be a string",
                Some(line_num),
            ));
        }
    }
    unquote_string(raw, line_num)
}

fn parse_scalar(raw: &str, line_num: usize, deny_paths: bool) -> Result<YamlVal, ParseError> {
    let cleaned = strip_inline_comment(raw);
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
                items.push(parse_list_string(current.trim(), line_num, deny_paths)?);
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
        let tail = current.trim();
        if !tail.is_empty() {
            items.push(parse_list_string(tail, line_num, deny_paths)?);
        }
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

fn expect_bool(val: &YamlVal, key: &str) -> Result<bool, ParseError> {
    match val {
        YamlVal::Bool(b) => Ok(*b),
        _ => Err(ParseError::new(
            format!("Expected boolean for {key}"),
            Some(1),
        )),
    }
}

fn expect_pos_usize(val: &YamlVal, key: &str) -> Result<usize, ParseError> {
    match val {
        YamlVal::Int(n) if *n >= 1 => usize::try_from(*n)
            .map_err(|_| ParseError::new(format!("Integer out of range for {key}"), Some(1))),
        _ => Err(ParseError::new(
            format!("Expected positive integer for {key}"),
            Some(1),
        )),
    }
}

fn expect_str_list(val: &YamlVal, key: &str) -> Result<Vec<String>, ParseError> {
    match val {
        YamlVal::List(items) => Ok(items.clone()),
        _ => Err(ParseError::new(
            format!("Expected string array for {key}"),
            Some(1),
        )),
    }
}

#[derive(Clone, Debug)]
enum ListTarget {
    Section(String, String, usize),
    Submap(String, String, String, usize),
}

pub fn parse_policy(markdown: &str) -> Result<Policy, ParseError> {
    let normalized = markdown.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    if lines.is_empty() || lines[0].trim() != "---" {
        return Err(ParseError::new(
            "Missing opening YAML frontmatter delimiter \"---\"",
            Some(1),
        ));
    }

    let mut end_idx = None;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if line.trim() == "---" {
            end_idx = Some(idx);
            break;
        }
    }
    let Some(end_idx) = end_idx else {
        return Err(ParseError::new(
            "Missing closing YAML frontmatter delimiter \"---\"",
            None,
        ));
    };

    let mut root: BTreeMap<String, YamlVal> = BTreeMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut current_section: Option<String> = None;
    let mut current_submap: Option<String> = None;
    let mut current_list_target: Option<ListTarget> = None;

    for (i, raw_line) in lines.iter().enumerate().take(end_idx).skip(1) {
        let line_num = i + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let leading_spaces = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if raw_line[leading_spaces..].starts_with('\t') || leading_spaces % 2 != 0 {
            return Err(ParseError::new(
                "Indentation must use multiples of 2 spaces",
                Some(line_num),
            ));
        }

        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            let Some(target) = &current_list_target else {
                return Err(ParseError::new(
                    "Unexpected list item without a parent key",
                    Some(line_num),
                ));
            };
            let parent_indent = match target {
                ListTarget::Section(_, _, indent) | ListTarget::Submap(_, _, _, indent) => *indent,
            };
            if leading_spaces != parent_indent && leading_spaces != parent_indent + 2 {
                return Err(ParseError::new(
                    "Invalid indentation for block list item",
                    Some(line_num),
                ));
            }
            let item = if matches!(target, ListTarget::Section(_, key, _) if key == "deny_paths") {
                YamlVal::Str(parse_list_string(
                    strip_inline_comment(item_raw),
                    line_num,
                    true,
                )?)
            } else {
                parse_scalar(item_raw, line_num, false)?
            };
            let item_str = match item {
                YamlVal::Str(s) => s,
                _ => {
                    return Err(ParseError::new(
                        "Block list items must be strings",
                        Some(line_num),
                    ))
                }
            };
            match target {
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

        current_list_target = None;
        let Some(colon_idx) = trimmed.find(':') else {
            return Err(ParseError::new(
                format!("Malformed key-value line \"{trimmed}\""),
                Some(line_num),
            ));
        };
        if colon_idx == 0 {
            return Err(ParseError::new(
                format!("Malformed key-value line \"{trimmed}\""),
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

        if leading_spaces == 0 {
            current_section = None;
            current_submap = None;
            if !seen_paths.insert(key.clone()) {
                return Err(ParseError::new(
                    format!("Duplicate key \"{key}\""),
                    Some(line_num),
                ));
            }
            if rest.is_empty() {
                root.insert(key.clone(), YamlVal::Map(BTreeMap::new()));
                current_section = Some(key);
            } else if rest == "{}" {
                root.insert(key, YamlVal::Map(BTreeMap::new()));
            } else {
                let value = if key == "guards_spec" {
                    YamlVal::Str(unquote_string(rest, line_num)?)
                } else {
                    parse_scalar(rest, line_num, false)?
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
            if !seen_paths.insert(path_key.clone()) {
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
                if key == "vault_allow_tools" || sec == "actions" {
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
            if !seen_paths.insert(path_key.clone()) {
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

    for top_key in root.keys() {
        if !VALID_TOP_KEYS.contains(&top_key.as_str()) {
            return Err(ParseError::new(
                format!("Unknown top-level key \"{top_key}\""),
                None,
            ));
        }
    }

    if let Some(schema_val) = root.get("$schema") {
        match schema_val {
            YamlVal::Str(s) if !s.trim().is_empty() => {}
            _ => {
                return Err(ParseError::new(
                    "Expected non-empty string for $schema",
                    None,
                ))
            }
        }
    }

    let mut policy = Policy::default();

    let Some(spec_val) = root.get("guards_spec") else {
        return Err(ParseError::new(
            "Missing required guards_spec: \"1.0\"",
            None,
        ));
    };
    if !matches!(spec_val, YamlVal::Str(s) if s == "1.0") {
        return Err(ParseError::new(
            "Unsupported guards_spec version (expected \"1.0\")",
            None,
        ));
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
            _ => return Err(ParseError::new("Invalid mode", None)),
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
            _ => return Err(ParseError::new("Invalid preset", None)),
        }
    }

    if let Some(relax_val) = root.get("allow_subdir_relax") {
        policy.allow_subdir_relax = expect_bool(relax_val, "allow_subdir_relax")?;
    }

    if let Some(b_val) = root.get("boundaries") {
        let YamlVal::Map(boundaries) = b_val else {
            return Err(ParseError::new("boundaries must be a mapping", None));
        };
        for b_key in boundaries.keys() {
            if !VALID_BOUNDARY_KEYS.contains(&b_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown boundaries key \"{b_key}\""),
                    None,
                ));
            }
        }
        if let Some(v) = boundaries.get("input") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new("Invalid boundaries.input action", None));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.input action \"{s}\""),
                    None,
                ));
            }
            policy.boundaries.input = s.clone();
        }
        if let Some(v) = boundaries.get("tool_call") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new("Invalid boundaries.tool_call action", None));
            };
            if tool_call_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.tool_call action \"{s}\""),
                    None,
                ));
            }
            policy.boundaries.tool_call = s.clone();
        }
        if let Some(v) = boundaries.get("tool_output") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.tool_output action",
                    None,
                ));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.tool_output action \"{s}\""),
                    None,
                ));
            }
            policy.boundaries.tool_output = s.clone();
        }
        if let Some(v) = boundaries.get("stream_output") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.stream_output action",
                    None,
                ));
            };
            if text_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.stream_output action \"{s}\""),
                    None,
                ));
            }
            policy.boundaries.stream_output = s.clone();
        }
        if let Some(v) = boundaries.get("memory_write") {
            let YamlVal::Str(s) = v else {
                return Err(ParseError::new(
                    "Invalid boundaries.memory_write action",
                    None,
                ));
            };
            if memory_write_boundary_rank(s).is_none() {
                return Err(ParseError::new(
                    format!("Invalid boundaries.memory_write action \"{s}\""),
                    None,
                ));
            }
            policy.boundaries.memory_write = s.clone();
        }
    }

    if let Some(pii_val) = root.get("pii_redaction") {
        let YamlVal::Map(pii) = pii_val else {
            return Err(ParseError::new("pii_redaction must be a mapping", None));
        };
        for p_key in pii.keys() {
            if !VALID_PII_KEYS.contains(&p_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown pii_redaction key \"{p_key}\""),
                    None,
                ));
            }
        }
        let pr = &mut policy.pii_redaction;
        if let Some(v) = pii.get("enabled") {
            pr.enabled = expect_bool(v, "pii_redaction.enabled")?;
        }
        if let Some(v) = pii.get("presets") {
            let items = expect_str_list(v, "pii_redaction.presets")?;
            for item in &items {
                if !VALID_PRESETS.contains(&item.as_str()) {
                    return Err(ParseError::new(
                        format!("Unknown PII preset \"{item}\""),
                        None,
                    ));
                }
            }
            pr.presets = items;
        }
        if let Some(v) = pii.get("categories") {
            let items = expect_str_list(v, "pii_redaction.categories")?;
            for item in &items {
                if !is_valid_category(item) {
                    return Err(ParseError::new(
                        format!("Unknown PII category \"{item}\""),
                        None,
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
                _ => return Err(ParseError::new("Unknown redaction style", None)),
            }
        }
        if let Some(v) = pii.get("code_diff_immunity") {
            pr.code_diff_immunity = expect_bool(v, "pii_redaction.code_diff_immunity")?;
        }
        if let Some(v) = pii.get("holdback_chars") {
            let hb = expect_pos_usize(v, "pii_redaction.holdback_chars")?;
            if !(64..=1024).contains(&hb) {
                return Err(ParseError::new(
                    "pii_redaction.holdback_chars must be in [64, 1024]",
                    None,
                ));
            }
            pr.holdback_chars = hb;
        }
        if let Some(v) = pii.get("max_token_chars") {
            let mt = expect_pos_usize(v, "pii_redaction.max_token_chars")?;
            if !(64..=16384).contains(&mt) {
                return Err(ParseError::new(
                    "pii_redaction.max_token_chars must be in [64, 16384]",
                    None,
                ));
            }
            pr.max_token_chars = mt;
        }
        if let Some(v) = pii.get("max_block_chars") {
            let mb = expect_pos_usize(v, "pii_redaction.max_block_chars")?;
            if !(256..=65536).contains(&mb) {
                return Err(ParseError::new(
                    "pii_redaction.max_block_chars must be in [256, 65536]",
                    None,
                ));
            }
            pr.max_block_chars = mb;
        }
        if let Some(v) = pii.get("vault_enabled") {
            pr.vault_enabled = expect_bool(v, "pii_redaction.vault_enabled")?;
        }
        if let Some(v) = pii.get("vault_allow_tools") {
            match v {
                YamlVal::List(list) if list.is_empty() => {
                    pr.vault_allow_tools = BTreeMap::new();
                }
                YamlVal::List(_) => {
                    return Err(ParseError::new(
                        "pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays",
                        None,
                    ));
                }
                YamlVal::Map(map) => {
                    let mut allow_map = BTreeMap::new();
                    for (tool_name, keys_val) in map {
                        let key_label = format!("pii_redaction.vault_allow_tools.{tool_name}");
                        let keys = expect_str_list(keys_val, &key_label)?;
                        allow_map.insert(tool_name.clone(), keys);
                    }
                    pr.vault_allow_tools = allow_map;
                }
                _ => {
                    return Err(ParseError::new(
                        "Invalid pii_redaction.vault_allow_tools map",
                        None,
                    ));
                }
            }
        }
        if let Some(v) = pii.get("deny_paths") {
            pr.deny_paths = expect_str_list(v, "pii_redaction.deny_paths")?
                .iter()
                .map(|pattern| normalize_deny_pattern(pattern))
                .collect();
        }
        if let Some(v) = pii.get("allowlist") {
            pr.allowlist = expect_str_list(v, "pii_redaction.allowlist")?;
        }
        if let Some(v) = pii.get("denylist") {
            let dl = expect_str_list(v, "pii_redaction.denylist")?;
            for term in &dl {
                let char_len = term.chars().count();
                if char_len > pr.max_token_chars {
                    return Err(ParseError::new(
                        format!(
                            "pii_redaction.denylist literal length ({char_len}) exceeds max_token_chars ({})",
                            pr.max_token_chars
                        ),
                        None,
                    ));
                }
            }
            pr.denylist = dl;
        }
    }

    if let Some(pg_val) = root.get("premise_guard") {
        let YamlVal::Map(pg) = pg_val else {
            return Err(ParseError::new("premise_guard must be a mapping", None));
        };
        for pg_key in pg.keys() {
            if !VALID_PREMISE_KEYS.contains(&pg_key.as_str()) {
                return Err(ParseError::new(
                    format!("Unknown premise_guard key \"{pg_key}\""),
                    None,
                ));
            }
        }
        let pout = &mut policy.premise_guard;
        if let Some(v) = pg.get("enabled") {
            pout.enabled = expect_bool(v, "premise_guard.enabled")?;
        }
        if let Some(v) = pg.get("cue_gate") {
            pout.cue_gate = expect_bool(v, "premise_guard.cue_gate")?;
        }
        if let Some(v) = pg.get("min_confidence") {
            let mc = match v {
                YamlVal::Float(f) => *f,
                YamlVal::Int(n) => *n as f64,
                _ => {
                    return Err(ParseError::new(
                        "premise_guard.min_confidence must be in [0, 1]",
                        None,
                    ))
                }
            };
            if !(0.0..=1.0).contains(&mc) {
                return Err(ParseError::new(
                    "premise_guard.min_confidence must be in [0, 1]",
                    None,
                ));
            }
            pout.min_confidence = mc;
        }
        if let Some(v) = pg.get("revisions") {
            match v {
                YamlVal::Str(r) if r == "allow" || r == "deny" => {
                    pout.revisions = r.clone();
                }
                _ => return Err(ParseError::new("Invalid premise_guard.revisions", None)),
            }
        }
        if let Some(v) = pg.get("fail_open") {
            pout.fail_open = expect_bool(v, "premise_guard.fail_open")?;
        }
    }

    if let Some(actions_val) = root.get("actions") {
        let YamlVal::Map(raw_actions) = actions_val else {
            return Err(ParseError::new("actions must be a mapping", None));
        };
        let mut norm_actions = BTreeMap::new();
        for (act_name, raw_rule) in raw_actions {
            if act_name.is_empty() || FORBIDDEN_KEYS.contains(&act_name.as_str()) {
                return Err(ParseError::new(
                    format!("Forbidden or empty action key \"{act_name}\""),
                    None,
                ));
            }
            match raw_rule {
                YamlVal::Str(dec) => {
                    if !VALID_ACTION_DECISIONS.contains(&dec.as_str()) {
                        return Err(ParseError::new(
                            format!(
                                "Invalid action decision \"{dec}\" for actions.{act_name} (expected \"ask\" or \"deny\")"
                            ),
                            None,
                        ));
                    }
                    if !BUILTIN_ACTION_NAMES.contains(&act_name.as_str()) {
                        return Err(ParseError::new(
                            format!(
                                "Unknown built-in action \"{act_name}\"; custom actions must specify {{ decision, tools }} or {{ decision, commands }}"
                            ),
                            None,
                        ));
                    }
                    norm_actions.insert(
                        act_name.clone(),
                        ActionRule {
                            decision: dec.clone(),
                            tools: Vec::new(),
                            commands: Vec::new(),
                            review: Vec::new(),
                        },
                    );
                }
                YamlVal::Map(rule_map) => {
                    for rk in rule_map.keys() {
                        if FORBIDDEN_KEYS.contains(&rk.as_str()) {
                            return Err(ParseError::new(
                                format!("Forbidden key \"{rk}\" in actions.{act_name}"),
                                None,
                            ));
                        }
                        if !VALID_ACTION_RULE_KEYS.contains(&rk.as_str()) {
                            return Err(ParseError::new(
                                format!("Unknown key \"{rk}\" in actions.{act_name}"),
                                None,
                            ));
                        }
                    }
                    let dec = match rule_map.get("decision") {
                        Some(YamlVal::Str(s)) if VALID_ACTION_DECISIONS.contains(&s.as_str()) => {
                            s.clone()
                        }
                        _ => {
                            return Err(ParseError::new(
                                format!(
                                    "Invalid decision in actions.{act_name} (expected \"ask\" or \"deny\")"
                                ),
                                None,
                            ));
                        }
                    };
                    let parse_pattern_list = |field_name: &str| -> Result<Vec<String>, ParseError> {
                        let Some(val) = rule_map.get(field_name) else {
                            return Ok(Vec::new());
                        };
                        let label = format!("actions.{act_name}.{field_name}");
                        let items = expect_str_list(val, &label)?;
                        if items.iter().any(|s| s.trim().is_empty()) {
                            return Err(ParseError::new(
                                format!("{label} entries must be non-empty strings"),
                                None,
                            ));
                        }
                        Ok(items)
                    };
                    let tools = parse_pattern_list("tools")?;
                    let commands = parse_pattern_list("commands")?;
                    let review = parse_pattern_list("review")?;
                    if !BUILTIN_ACTION_NAMES.contains(&act_name.as_str())
                        && tools.is_empty()
                        && commands.is_empty()
                    {
                        return Err(ParseError::new(
                            format!(
                                "Custom action \"{act_name}\" must specify at least one pattern in tools or commands"
                            ),
                            None,
                        ));
                    }
                    norm_actions.insert(
                        act_name.clone(),
                        ActionRule {
                            decision: dec,
                            tools,
                            commands,
                            review,
                        },
                    );
                }
                _ => {
                    return Err(ParseError::new(
                        format!("Invalid rule for actions.{act_name}"),
                        None,
                    ));
                }
            }
        }
        policy.actions = norm_actions;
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

fn stricter_by<'a>(a: &'a str, b: &'a str, rank_fn: fn(&str) -> Option<u8>) -> String {
    let ra = rank_fn(a).unwrap_or(0);
    let rb = rank_fn(b).unwrap_or(0);
    if ra >= rb {
        a.to_string()
    } else {
        b.to_string()
    }
}

fn stricter_tool_call(a: &str, b: &str) -> String {
    if (a == "block_secrets" && b == "redact") || (a == "redact" && b == "block_secrets") {
        return "block".to_string();
    }
    stricter_by(a, b, tool_call_boundary_rank)
}

pub fn merge_policies(parent: &Policy, child: &Policy) -> Policy {
    if parent.allow_subdir_relax {
        let mut merged = child.clone();
        merged.allow_subdir_relax = parent.allow_subdir_relax && child.allow_subdir_relax;
        return merged;
    }

    let pb = &parent.boundaries;
    let cb = &child.boundaries;
    let pp = &parent.pii_redaction;
    let cp = &child.pii_redaction;
    let pg_p = &parent.premise_guard;
    let pg_c = &child.premise_guard;

    let parent_allow_set: HashSet<&str> = pp.allowlist.iter().map(String::as_str).collect();
    let merged_allowlist: Vec<String> = cp
        .allowlist
        .iter()
        .filter(|x| parent_allow_set.contains(x.as_str()))
        .cloned()
        .collect();

    let mut vault_allow = BTreeMap::new();
    for (tool_name, p_keys) in &pp.vault_allow_tools {
        let Some(c_keys) = cp.vault_allow_tools.get(tool_name) else {
            continue;
        };
        let c_set: HashSet<&str> = c_keys.iter().map(String::as_str).collect();
        let inter: Vec<String> = p_keys
            .iter()
            .filter(|k| c_set.contains(k.as_str()))
            .cloned()
            .collect();
        if !inter.is_empty() {
            vault_allow.insert(tool_name.clone(), inter);
        }
    }

    let merged_categories = if pp.categories.is_some() || cp.categories.is_some() {
        Some(union_preserve(
            &expand_categories(pp),
            &expand_categories(cp),
        ))
    } else {
        None
    };

    let mode = if parent.mode == "enforce" || child.mode == "enforce" {
        "enforce".to_string()
    } else {
        "dry-run".to_string()
    };
    let preset = if child.preset == "custom" {
        "custom".to_string()
    } else {
        parent.preset.clone()
    };
    let revisions = if pg_p.revisions == "deny" || pg_c.revisions == "deny" {
        "deny".to_string()
    } else {
        "allow".to_string()
    };

    Policy {
        guards_spec: "1.0".to_string(),
        issuer: parent.issuer.clone(),
        standard: parent.standard.clone(),
        license: parent.license.clone(),
        mode,
        preset,
        allow_subdir_relax: false,
        boundaries: Boundaries {
            input: stricter_by(&pb.input, &cb.input, text_boundary_rank),
            tool_call: stricter_tool_call(&pb.tool_call, &cb.tool_call),
            tool_output: stricter_by(&pb.tool_output, &cb.tool_output, text_boundary_rank),
            stream_output: stricter_by(&pb.stream_output, &cb.stream_output, text_boundary_rank),
            memory_write: stricter_by(
                &pb.memory_write,
                &cb.memory_write,
                memory_write_boundary_rank,
            ),
        },
        pii_redaction: PiiRedaction {
            enabled: pp.enabled || cp.enabled,
            presets: union_preserve(&pp.presets, &cp.presets),
            categories: merged_categories,
            style: pp.style.clone(),
            code_diff_immunity: pp.code_diff_immunity && cp.code_diff_immunity,
            holdback_chars: pp.holdback_chars.max(cp.holdback_chars),
            max_token_chars: pp.max_token_chars.max(cp.max_token_chars),
            max_block_chars: pp.max_block_chars.max(cp.max_block_chars),
            vault_enabled: pp.vault_enabled && cp.vault_enabled,
            vault_allow_tools: vault_allow,
            deny_paths: union_preserve(&pp.deny_paths, &cp.deny_paths),
            allowlist: merged_allowlist,
            denylist: union_preserve(&pp.denylist, &cp.denylist),
        },
        premise_guard: PremiseGuard {
            enabled: pg_p.enabled || pg_c.enabled,
            cue_gate: pg_p.cue_gate && pg_c.cue_gate,
            min_confidence: pg_p.min_confidence.min(pg_c.min_confidence),
            revisions,
            fail_open: pg_p.fail_open && pg_c.fail_open,
        },
        actions: merge_action_maps(&parent.actions, &child.actions),
    }
}

fn action_decision_rank(decision: &str) -> u8 {
    match decision {
        "deny" => 2,
        "ask" => 1,
        _ => 0,
    }
}

fn merge_action_maps(
    parent_actions: &BTreeMap<String, ActionRule>,
    child_actions: &BTreeMap<String, ActionRule>,
) -> BTreeMap<String, ActionRule> {
    let mut out = BTreeMap::new();
    for (k, p_rule) in parent_actions {
        if FORBIDDEN_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some(c_rule) = child_actions.get(k) {
            let decision = if action_decision_rank(&p_rule.decision)
                >= action_decision_rank(&c_rule.decision)
            {
                p_rule.decision.clone()
            } else {
                c_rule.decision.clone()
            };
            out.insert(
                k.clone(),
                ActionRule {
                    decision,
                    tools: union_preserve(&p_rule.tools, &c_rule.tools),
                    commands: union_preserve(&p_rule.commands, &c_rule.commands),
                    review: union_preserve(&p_rule.review, &c_rule.review),
                },
            );
        } else {
            out.insert(k.clone(), p_rule.clone());
        }
    }
    for (k, c_rule) in child_actions {
        if FORBIDDEN_KEYS.contains(&k.as_str()) {
            continue;
        }
        if !parent_actions.contains_key(k) {
            out.insert(k.clone(), c_rule.clone());
        }
    }
    out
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

/// A pattern reads as in `.gitignore`: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
/// the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
/// again changes nothing.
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
        path.push_str("**");
    }
    let rest = path.trim_start_matches('/');
    if rest.contains('/') {
        rest.to_string()
    } else {
        format!("/{rest}")
    }
}

fn escape_regex_char(out: &mut String, ch: char) {
    if matches!(
        ch,
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

fn glob_to_regex(pattern: &str) -> Option<Regex> {
    let norm = normalize_deny_pattern(pattern);
    let norm = norm.strip_prefix('/').unwrap_or(&norm);
    let chars: Vec<char> = norm.chars().collect();
    let mut out = String::from("(?i)^");
    let mut i = 0;
    while i < chars.len() {
        if i + 3 <= chars.len() && chars[i] == '*' && chars[i + 1] == '*' && chars[i + 2] == '/' {
            out.push_str("(?:(?s:.)*/)?");
            i += 3;
        } else if i + 2 <= chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            out.push_str("(?s:.)*");
            i += 2;
        } else if chars[i] == '*' {
            out.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            escape_regex_char(&mut out, chars[i]);
            i += 1;
        }
    }
    out.push('$');
    Regex::new(&out).ok()
}

pub fn match_deny_path<S: AsRef<str>>(file_path: &str, patterns: &[S]) -> bool {
    let norm = normalize_posix_path(file_path);
    for pat in patterns {
        if let Some(re) = glob_to_regex(pat.as_ref()) {
            if re.is_match(&norm) {
                return true;
            }
        }
    }
    false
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
            if line.trim() == "---" {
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
                    let val = after_mode.trim().trim_matches(|c| c == '"' || c == '\'');
                    if val == "enforce" || val == "dry-run" {
                        mode = val.to_string();
                    }
                    in_deny = false;
                } else if let Some(after_deny) = t.strip_prefix("deny_paths:") {
                    let rest = strip_inline_comment(after_deny);
                    if rest.starts_with('[') && rest.ends_with(']') {
                        if let Ok(YamlVal::List(items)) = parse_scalar(rest, 1, false) {
                            extra_deny.extend(items);
                        }
                        in_deny = false;
                    } else {
                        in_deny = true;
                    }
                } else if in_deny && t.starts_with("- ") {
                    if let Ok(YamlVal::Str(val)) = parse_scalar(&t[2..], 1, false) {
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
        .map(|p| format!("    - \"{p}\""))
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
            "boundaries:\n",
            "  input: redact\n",
            "  tool_call: block_secrets\n",
            "  tool_output: redact\n",
            "  stream_output: redact\n",
            "  memory_write: verify_and_redact\n",
            "pii_redaction:\n",
            "  presets: [secrets, pii, financial, clinical]\n",
            "  deny_paths:\n",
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
        } else if ft.is_file() && name_str == "GUARDS.md" {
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
                    let mut effective = parsed;
                    let mut anc = cur_dir.parent();
                    while let Some(parent_dir) = anc {
                        if !parent_dir.starts_with(target_dir) {
                            break;
                        }
                        if let Some(parent_pol) = parsed_by_dir.get(parent_dir) {
                            effective = merge_policies(parent_pol, &effective);
                            break;
                        }
                        anc = parent_dir.parent();
                    }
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

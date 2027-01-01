//! Deterministic Rust runtime for the `GUARDS.md` 1.0 and 1.1 open file format.
//!
//! Provides strict YAML frontmatter parsing, monotonic directory policy inheritance,
//! `deny_paths` glob matching, legacy guardrail rule conversion, and linear-time streaming
//! PII and secret redaction across all 36 built-in Tier-0 detectors.

mod conformance;
mod json;
mod policy;
mod redact;

pub use conformance::{verify_conformance, ConformanceReport, EMBEDDED_FIXTURES_JSON};
pub use policy::{
    convert_guardrails, decode_policy, discover_guards_files, is_self_protected_path,
    match_deny_path, match_deny_path_bytes, merge_policies, merge_policies_in_folder,
    merge_subfolder, normalize_posix_path, parse_policy, parse_policy_bytes, parse_policy_safe,
    unescape_git_diff_path, validate_policy_tree, ActionRule, Boundaries, ParseError, PiiRedaction,
    Policy, PolicySummary, PolicyTreeReport, PremiseGuard, SafeParseResult, CANONICAL_GUARDS_MD,
    CLINICAL_PII_CATEGORIES, FINANCIAL_PII_CATEGORIES, PERSONAL_PII_CATEGORIES,
    SECRET_PII_CATEGORIES,
};
pub use redact::{
    is_valid_aba, is_valid_iban, is_valid_luhn, is_valid_npi, redact, redact_with_options,
    redact_with_policy, scan, strip_ansi_sgr, Detection, ScanOptions, StreamOptions,
    StreamRedactor,
};

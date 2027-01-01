use crate::json::{parse_json, JsonValue};
use crate::policy::{
    convert_guardrails, match_deny_path, merge_subfolder, parse_policy, parse_policy_safe,
};
use crate::redact::{redact, StreamOptions, StreamRedactor};

pub const EMBEDDED_FIXTURES_JSON: &str = include_str!("../fixtures.json");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    pub passed: usize,
    pub total: usize,
    pub failures: Vec<String>,
}

impl ConformanceReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty() && self.passed == self.total && self.total > 0
    }
}

fn assert_subset(actual: &JsonValue, expected: &JsonValue, label: &str) -> Result<(), String> {
    if let Some(exp_obj) = expected.as_object() {
        let Some(act_obj) = actual.as_object() else {
            return Err(format!("{label}: expected object"));
        };
        let whole = label.ends_with(".vaultAllowTools") || label.ends_with(".actions");
        if whole && act_obj != exp_obj {
            return Err(format!(
                "{label}: map mismatch, expected {}, got {}",
                expected.to_pretty_string(),
                actual.to_pretty_string()
            ));
        }
        for (k, exp_v) in exp_obj {
            let Some(act_v) = act_obj.get(k) else {
                return Err(format!("{label}: missing key {k}"));
            };
            assert_subset(act_v, exp_v, &format!("{label}.{k}"))?;
        }
        Ok(())
    } else if actual != expected {
        Err(format!(
            "{label}: expected {}, got {}",
            expected.to_pretty_string(),
            actual.to_pretty_string()
        ))
    } else {
        Ok(())
    }
}

fn split_test_chunks(text: &str, mode: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    match mode {
        "1-char" => chars.into_iter().map(|c| c.to_string()).collect(),
        "3-char" => chars.chunks(3).map(|s| s.iter().collect()).collect(),
        "16-char" => chars.chunks(16).map(|s| s.iter().collect()).collect(),
        _ => {
            let mut state: u32 = 1337;
            let mut out = Vec::new();
            let mut idx = 0;
            while idx < chars.len() {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let step = 1 + (state as usize % 7);
                let end = (idx + step).min(chars.len());
                out.push(chars[idx..end].iter().collect());
                idx = end;
            }
            out
        }
    }
}

fn run_stream_chunks<S: AsRef<str>>(chunks: &[S]) -> String {
    let mut redactor = StreamRedactor::new(StreamOptions::default());
    let mut out = String::new();
    for chunk in chunks {
        out.push_str(&redactor.push(chunk.as_ref()));
    }
    out.push_str(&redactor.flush());
    out
}

pub fn verify_conformance(fixtures_json: &str) -> ConformanceReport {
    let root = match parse_json(fixtures_json) {
        Ok(val) => val,
        Err(err) => {
            return ConformanceReport {
                passed: 0,
                total: 1,
                failures: vec![format!("invalid fixtures JSON: {err}")],
            };
        }
    };

    let mut passed = 0usize;
    let mut total = 0usize;
    let mut failures = Vec::new();

    if let Some(cases) = root.get("parseValid").and_then(JsonValue::as_array) {
        for case in cases {
            total += 1;
            let id = case
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("parseValid");
            let Some(markdown) = case.get("markdown").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing markdown"));
                continue;
            };
            let Some(expected) = case.get("expected") else {
                failures.push(format!("{id}: missing expected"));
                continue;
            };
            match parse_policy(markdown) {
                Ok(policy) => match assert_subset(&policy.to_json_value(), expected, id) {
                    Ok(()) => passed += 1,
                    Err(e) => failures.push(e),
                },
                Err(e) => failures.push(format!("{id}: unexpected parse error: {e}")),
            }
        }
    } else {
        total += 1;
        failures.push("missing parseValid array".to_string());
    }

    if let Some(cases) = root.get("parseInvalid").and_then(JsonValue::as_array) {
        for case in cases {
            total += 1;
            let id = case
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("parseInvalid");
            let Some(markdown) = case.get("markdown").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing markdown"));
                continue;
            };
            if parse_policy(markdown).is_err() {
                let safe = parse_policy_safe(markdown, None);
                if !safe.ok && safe.policy.mode == "enforce" {
                    passed += 1;
                } else {
                    failures.push(format!("{id}: parse_policy_safe did not fail closed"));
                }
            } else {
                failures.push(format!("{id}: expected ParseError, got Ok"));
            }
        }
    } else {
        total += 1;
        failures.push("missing parseInvalid array".to_string());
    }

    if let Some(cases) = root.get("mergeMonotonic").and_then(JsonValue::as_array) {
        for case in cases {
            total += 1;
            let id = case
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("mergeMonotonic");
            let Some(parent_md) = case.get("parentMarkdown").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing parentMarkdown"));
                continue;
            };
            let Some(child_md) = case.get("childMarkdown").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing childMarkdown"));
                continue;
            };
            let Ok(parent) = parse_policy(parent_md) else {
                failures.push(format!("{id}: failed to parse parent markdown"));
                continue;
            };
            let Some(folder) = case.get("childFolder").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing childFolder"));
                continue;
            };
            let error_flag = case.get("expectedError").and_then(JsonValue::as_bool);
            let expect_error = error_flag == Some(true);
            let merged = match merge_subfolder(&parent, child_md, folder) {
                Err(_) if expect_error => {
                    passed += 1;
                    continue;
                }
                Err(e) => {
                    failures.push(format!("{id}: {e}"));
                    continue;
                }
                Ok(_) if expect_error => {
                    failures.push(format!("{id}: expected a subfolder error"));
                    continue;
                }
                Ok(policy) => policy,
            };
            let mut err_opt = None;
            if let Some(expected) = case.get("expected") {
                if let Err(e) = assert_subset(&merged.to_json_value(), expected, id) {
                    err_opt = Some(e);
                }
            }
            if err_opt.is_none() {
                if let Some(req_cats) = case
                    .get("expectedContainsCategories")
                    .and_then(JsonValue::as_array)
                {
                    let actual_cats = merged.pii_redaction.categories.as_deref().unwrap_or(&[]);
                    for rc in req_cats {
                        if let Some(cat_str) = rc.as_str() {
                            if !actual_cats.iter().any(|c| c == cat_str) {
                                err_opt = Some(format!("{id}: missing category {cat_str}"));
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(e) = err_opt {
                failures.push(e);
            } else {
                passed += 1;
            }
        }
    } else {
        total += 1;
        failures.push("missing mergeMonotonic array".to_string());
    }

    if let Some(cases) = root.get("denyPathCases").and_then(JsonValue::as_array) {
        for case in cases {
            total += 1;
            let Some(path) = case.get("path").and_then(JsonValue::as_str) else {
                failures.push("denyPathCase: missing path".to_string());
                continue;
            };
            let Some(pat_vals) = case.get("patterns").and_then(JsonValue::as_array) else {
                failures.push(format!("denyPathCase {path}: missing patterns"));
                continue;
            };
            let Some(denied) = case.get("denied").and_then(JsonValue::as_bool) else {
                failures.push(format!("denyPathCase {path}: missing denied"));
                continue;
            };
            let patterns: Vec<String> = pat_vals
                .iter()
                .filter_map(JsonValue::as_str)
                .map(String::from)
                .collect();
            if match_deny_path(path, &patterns) == denied {
                passed += 1;
            } else {
                failures.push(format!("denyPath {path}: expected {denied}"));
            }
        }
    } else {
        total += 1;
        failures.push("missing denyPathCases array".to_string());
    }

    if let Some(cases) = root.get("streamingVectors").and_then(JsonValue::as_array) {
        for case in cases {
            total += 1;
            let id = case
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("streamingVector");
            let Some(part_vals) = case.get("payloadParts").and_then(JsonValue::as_array) else {
                failures.push(format!("{id}: missing payloadParts"));
                continue;
            };
            let Some(expected) = case.get("expected").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing expected"));
                continue;
            };
            let parts: Vec<String> = part_vals
                .iter()
                .filter_map(JsonValue::as_str)
                .map(String::from)
                .collect();
            let payload = parts.concat();
            let one_pass = redact(&payload);
            if one_pass != expected {
                failures.push(format!(
                    "{id} one-pass: expected '{expected}', got '{one_pass}'"
                ));
                continue;
            }
            let direct_stream = run_stream_chunks(&parts);
            if direct_stream != expected {
                failures.push(format!(
                    "{id} payloadParts: expected '{expected}', got '{direct_stream}'"
                ));
                continue;
            }
            let mut mode_err = None;
            for mode in ["1-char", "3-char", "16-char", "random"] {
                let split = split_test_chunks(&payload, mode);
                let streamed = run_stream_chunks(&split);
                if streamed != expected {
                    mode_err = Some(format!(
                        "{id} ({mode}): expected '{expected}', got '{streamed}'"
                    ));
                    break;
                }
            }
            if let Some(e) = mode_err {
                failures.push(e);
            } else {
                passed += 1;
            }
        }
    } else {
        total += 1;
        failures.push("missing streamingVectors array".to_string());
    }

    if let Some(cases) = root
        .get("convertGuardrailsCases")
        .and_then(JsonValue::as_array)
    {
        for case in cases {
            total += 1;
            let id = case
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("convertGuardrailsCase");
            let Some(src) = case.get("sourceMarkdown").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing sourceMarkdown"));
                continue;
            };
            let Some(exp_mode) = case.get("expectedMode").and_then(JsonValue::as_str) else {
                failures.push(format!("{id}: missing expectedMode"));
                continue;
            };
            let Some(exp_body) = case.get("expectedBodyContains").and_then(JsonValue::as_str)
            else {
                failures.push(format!("{id}: missing expectedBodyContains"));
                continue;
            };
            let Ok(converted) = convert_guardrails(src) else {
                failures.push(format!("{id}: convert_guardrails failed"));
                continue;
            };
            let Ok(parsed) = parse_policy(&converted) else {
                failures.push(format!("{id}: converted markdown failed parse_policy"));
                continue;
            };
            if parsed.mode != exp_mode {
                failures.push(format!("{id}: mode mismatch"));
                continue;
            }
            if !converted.contains(exp_body) {
                failures.push(format!("{id}: missing expected body substring"));
                continue;
            }
            let mut missing_pat = None;
            if let Some(req_pats) = case
                .get("expectedDenyPathsContain")
                .and_then(JsonValue::as_array)
            {
                for rp in req_pats {
                    if let Some(pat_str) = rp.as_str() {
                        if !parsed.pii_redaction.deny_paths.iter().any(|p| p == pat_str) {
                            missing_pat = Some(pat_str.to_string());
                            break;
                        }
                    }
                }
            }
            if let Some(mp) = missing_pat {
                failures.push(format!("{id}: missing deny_path {mp}"));
            } else {
                passed += 1;
            }
        }
    } else {
        total += 1;
        failures.push("missing convertGuardrailsCases array".to_string());
    }

    ConformanceReport {
        passed,
        total,
        failures,
    }
}

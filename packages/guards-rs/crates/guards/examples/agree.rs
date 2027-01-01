//! Rust's answer to each line of a file made by conformance/agree/lines.py:
//! `cargo run --release --example agree < lines.txt > answers.txt`

use guards::{
    match_deny_path, merge_policies_in_folder, merge_subfolder, parse_policy, ParseError, Policy,
};
use serde_json::json;
use std::io::{Read, Write};
use std::panic::{catch_unwind, set_hook, AssertUnwindSafe};

fn text(field: &str) -> String {
    serde_json::from_str(field).expect("a field is a JSON text")
}

fn shown(p: &Policy) -> String {
    let r = &p.pii_redaction;
    let b = &p.boundaries;
    let all = json!({
        "guardsSpec": p.guards_spec, "issuer": p.issuer, "mode": p.mode,
        "boundaries": {
            "input": b.input, "toolCall": b.tool_call, "toolOutput": b.tool_output,
            "streamOutput": b.stream_output, "memoryWrite": b.memory_write,
        },
        "piiRedaction": {
            "enabled": r.enabled, "presets": r.presets, "categories": r.categories, "style": r.style,
            "holdbackChars": r.holdback_chars, "maxTokenChars": r.max_token_chars,
            "maxBlockChars": r.max_block_chars, "vaultEnabled": r.vault_enabled,
            "vaultAllowTools": r.vault_allow_tools, "denyPaths": r.deny_paths,
            "allowlist": r.allowlist, "denylist": r.denylist,
        },
    });
    format!("ok\t{}\t{}", json!(r.deny_paths), all)
}

fn judge<S: AsRef<str>>(path: &str, patterns: &[S]) -> String {
    let closed = match_deny_path(path, patterns);
    if closed { "closed" } else { "open" }.to_string()
}

fn refused(error: &ParseError, stage: &str) -> String {
    format!("error\t{}{}", stage, error.line.unwrap_or(0))
}

fn answer(f: &[&str]) -> String {
    if f[0] == "match" {
        return judge(f[2], &[f[1]]);
    }
    let policy = match parse_policy(&text(f[1])) {
        Ok(policy) => policy,
        Err(error) => return refused(&error, ""),
    };
    match f[0] {
        "parse" => return shown(&policy),
        "fmatch" => return judge(f[2], &policy.pii_redaction.deny_paths),
        _ => {}
    }
    let child = text(f[3]);
    let merged = if f[0] == "lower" {
        merge_subfolder(&policy, &child, f[2])
    } else {
        parse_policy(&child).and_then(|child| merge_policies_in_folder(&policy, &child, f[2]))
    };
    match merged {
        Err(error) => refused(&error, "lower "),
        Ok(merged) if f[0] == "mmatch" => judge(f[4], &merged.pii_redaction.deny_paths),
        Ok(merged) => shown(&merged),
    }
}

fn main() {
    set_hook(Box::new(|_| {}));
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .expect("the lines are UTF-8");
    let mut out = String::new();
    let mut lines: Vec<&str> = input.split('\n').collect();
    lines.pop();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let said = match catch_unwind(AssertUnwindSafe(|| answer(&f))) {
            Ok(said) => said,
            // A pattern that is an error is raised as the reader's own error, with no line.
            Err(why) if why.downcast_ref::<ParseError>().is_some() => "error\t0".to_string(),
            Err(_) => "broke\tpanic".to_string(),
        };
        out.push_str(&said);
        out.push('\n');
    }
    std::io::stdout()
        .write_all(out.as_bytes())
        .expect("the answers are written");
}

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use guards::{
    is_self_protected_path, match_deny_path, normalize_posix_path, parse_policy,
    redact_with_options, scan, Policy, ScanOptions,
};
use serde_json::{json, Map, Value};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const MCP_PATH_KEYS: &[&str] = &[
    "path",
    "file_path",
    "filePath",
    "uri",
    "file",
    "target",
    "target_file",
    "targetFile",
    "source",
    "destination",
    "directory",
    "notebook_path",
    "notebookPath",
];

const READONLY_PREFIXES: &[&str] = &[
    "read", "get", "view", "list", "search", "stat", "head", "tail", "inspect", "describe",
    "find", "grep",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Ndjson,
    ContentLength,
}

fn print_help() {
    println!(
        concat!(
            "mcp-guards v{ver} (GUARDS.md 1.0 Native MCP Firewall Proxy)\n\n",
            "Usage:\n",
            "  mcp-guards [--dir <path>] [--jsonrpc-errors] [--] <server-command> [args...]\n",
            "  mcp-guards version",
        ),
        ver = VERSION
    );
}

fn strip_win_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

fn resolve_dir(raw: &Path) -> PathBuf {
    match fs::canonicalize(raw) {
        Ok(c) => PathBuf::from(strip_win_verbatim(&c.to_string_lossy())),
        Err(_) => {
            if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(raw)
            }
        }
    }
}

fn load_effective_root_policy(dir: &Path) -> Result<Policy, String> {
    let guards_path = dir.join("GUARDS.md");
    if !guards_path.exists() {
        return Ok(Policy::default());
    }
    let raw = fs::read_to_string(&guards_path)
        .map_err(|e| format!("Failed to read {}: {e}", guards_path.display()))?;
    parse_policy(&raw).map_err(|e| e.to_string())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn uri_or_path_to_rel_check_paths(dir: &Path, raw_candidate: &str) -> Vec<String> {
    let mut cleaned = raw_candidate.trim().to_string();
    if cleaned.is_empty() {
        return Vec::new();
    }
    if let Some(after_file) = cleaned.strip_prefix("file://") {
        let host_stripped = after_file.strip_prefix("localhost").unwrap_or(after_file);
        let mut decoded = percent_decode(host_stripped);
        let db = decoded.as_bytes();
        if db.len() >= 3 && db[0] == b'/' && db[1].is_ascii_alphabetic() && db[2] == b':' {
            decoded.remove(0);
        }
        cleaned = decoded;
    } else if let Some(scheme_sep) = cleaned.find("://") {
        let scheme = &cleaned[..scheme_sep];
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'));
        if valid_scheme {
            let after_scheme = &cleaned[scheme_sep + 3..];
            if let Some(slash_idx) = after_scheme.find('/') {
                cleaned = percent_decode(&after_scheme[slash_idx..])
                    .trim_start_matches('/')
                    .to_string();
            } else {
                return vec![cleaned];
            }
        }
    }

    let cand_path = Path::new(&cleaned);
    let abs = if cand_path.is_absolute() {
        cand_path.to_path_buf()
    } else {
        dir.join(cand_path)
    };
    let real = match fs::canonicalize(&abs) {
        Ok(r) => PathBuf::from(strip_win_verbatim(&r.to_string_lossy())),
        Err(_) => abs.clone(),
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && seen.insert(s.clone()) {
            out.push(s);
        }
    };

    let raw_norm = cleaned
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    push_unique(raw_norm);

    let dir_norm = normalize_posix_path(strip_win_verbatim(&dir.to_string_lossy()));
    let dir_prefix = format!("{}/", dir_norm.to_ascii_lowercase());

    for target in [&abs, &real] {
        let target_str = strip_win_verbatim(&target.to_string_lossy()).replace('\\', "/");
        let target_norm = normalize_posix_path(&target_str);
        if !dir_norm.is_empty()
            && target_norm.to_ascii_lowercase().starts_with(&dir_prefix)
        {
            push_unique(target_norm[dir_norm.len() + 1..].to_string());
        } else if let Ok(rel) = target.strip_prefix(dir) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if !rel_s.is_empty() && !rel_s.starts_with("../") && rel_s != ".." {
                push_unique(rel_s);
            }
        } else {
            push_unique(target_norm);
        }
    }
    out
}

fn is_readonly_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    for prefix in READONLY_PREFIXES {
        if lower == *prefix {
            return true;
        }
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.starts_with('_') || rest.starts_with('-') {
                return true;
            }
        }
    }
    false
}

fn extract_mcp_path_candidates(args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    fn walk(node: &Value, out: &mut Vec<String>, seen: &mut HashSet<String>) {
        match node {
            Value::Array(items) => {
                for item in items {
                    walk(item, out, seen);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if MCP_PATH_KEYS.contains(&k.as_str()) {
                        if let Some(s) = v.as_str() {
                            if !s.is_empty() && seen.insert(s.to_string()) {
                                out.push(s.to_string());
                            }
                        }
                    } else if matches!(k.as_str(), "paths" | "files" | "uris") {
                        if let Some(arr) = v.as_array() {
                            for entry in arr {
                                if let Some(s) = entry.as_str() {
                                    if !s.is_empty() && seen.insert(s.to_string()) {
                                        out.push(s.to_string());
                                    }
                                } else {
                                    walk(entry, out, seen);
                                }
                            }
                        }
                    } else {
                        walk(v, out, seen);
                    }
                }
            }
            _ => {}
        }
    }

    walk(args, &mut out, &mut seen);
    out
}

struct ScrubStats {
    hit_count: usize,
    categories: BTreeMap<String, ()>,
}

impl ScrubStats {
    fn new() -> Self {
        Self {
            hit_count: 0,
            categories: BTreeMap::new(),
        }
    }

    fn categories_csv(&self) -> String {
        self.categories.keys().cloned().collect::<Vec<_>>().join(", ")
    }
}

fn scrub_mcp_value(
    val: &Value,
    scan_opts: &ScanOptions,
    stats: &mut ScrubStats,
    should_redact: bool,
) -> Value {
    match val {
        Value::String(s) => {
            let hits = scan(s, scan_opts);
            if hits.is_empty() {
                return Value::String(s.clone());
            }
            for h in &hits {
                stats.categories.insert(h.category.clone(), ());
            }
            stats.hit_count += hits.len();
            if should_redact {
                Value::String(redact_with_options(s, scan_opts))
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_mcp_value(item, scan_opts, stats, should_redact))
                .collect(),
        ),
        Value::Object(map) => {
            let mut next = Map::with_capacity(map.len());
            for (k, v) in map {
                next.insert(
                    k.clone(),
                    scrub_mcp_value(v, scan_opts, stats, should_redact),
                );
            }
            Value::Object(next)
        }
        other => other.clone(),
    }
}

fn scrub_embedded_resource(
    res_obj: &Value,
    dir: &Path,
    deny_paths: &[String],
    scan_opts: &ScanOptions,
    stats: &mut ScrubStats,
    should_redact: bool,
    dry_run: bool,
) -> (Option<Value>, Option<String>) {
    let Some(map) = res_obj.as_object() else {
        return (Some(res_obj.clone()), None);
    };
    if let Some(uri) = map.get("uri").and_then(Value::as_str) {
        let candidates = uri_or_path_to_rel_check_paths(dir, uri);
        if candidates.iter().any(|c| match_deny_path(c, deny_paths)) {
            if dry_run {
                eprintln!(
                    "[dry-run] GUARDS.md deny_paths flagged embedded MCP resource \"{uri}\""
                );
            } else {
                return (None, Some(uri.to_string()));
            }
        }
    }
    let mut next = map.clone();
    if let Some(text_val) = next.get("text").cloned() {
        if text_val.is_string() {
            next.insert(
                "text".to_string(),
                scrub_mcp_value(&text_val, scan_opts, stats, should_redact),
            );
        }
    }
    (Some(Value::Object(next)), None)
}

fn has_jsonrpc_id(msg: &Value) -> bool {
    msg.as_object()
        .and_then(|m| m.get("id"))
        .map_or(false, |id| !id.is_null())
}

fn rpc_id_key(id: &Value) -> String {
    match id {
        Value::Number(n) => format!("number:{n}"),
        Value::String(s) => format!("string:{s}"),
        other => format!("other:{other}"),
    }
}

fn write_jsonrpc_message<W: Write>(
    writer: &mut W,
    msg: &Value,
    framing: Framing,
) -> io::Result<()> {
    let payload = serde_json::to_string(msg)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
    match framing {
        Framing::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", payload.len());
            writer.write_all(header.as_bytes())?;
            writer.write_all(payload.as_bytes())?;
        }
        Framing::Ndjson => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
    }
    writer.flush()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_content_length_header(header: &str) -> Option<usize> {
    for line in header.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                return val.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

fn read_jsonrpc_stream<R, F>(mut reader: R, label: &str, mut on_message: F)
where
    R: Read,
    F: FnMut(Value, Framing),
{
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);

        loop {
            let lead = buf
                .iter()
                .take_while(|&&b| matches!(b, b'\r' | b'\n' | b' ' | b'\t'))
                .count();
            if lead > 0 {
                buf.drain(..lead);
            }
            if buf.is_empty() {
                break;
            }

            let probe_len = buf.len().min(32);
            let probe = String::from_utf8_lossy(&buf[..probe_len]);
            let is_cl = probe
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("content-length");

            if is_cl {
                let crlf_pos = find_subslice(&buf, b"\r\n\r\n");
                let lf_pos = find_subslice(&buf, b"\n\n");
                let (sep_idx, sep_len) = match (crlf_pos, lf_pos) {
                    (Some(c), Some(l)) if l < c => (l, 2),
                    (Some(c), _) => (c, 4),
                    (None, Some(l)) => (l, 2),
                    (None, None) => break,
                };
                let header_str = String::from_utf8_lossy(&buf[..sep_idx]);
                let Some(byte_len) = parse_content_length_header(&header_str) else {
                    eprintln!("mcp-guards {label} frame error: invalid Content-Length header");
                    buf.drain(..sep_idx + sep_len);
                    continue;
                };
                let total_needed = sep_idx + sep_len + byte_len;
                if buf.len() < total_needed {
                    break;
                }
                let body_bytes = buf[sep_idx + sep_len..total_needed].to_vec();
                buf.drain(..total_needed);
                match serde_json::from_slice::<Value>(&body_bytes) {
                    Ok(val) => on_message(val, Framing::ContentLength),
                    Err(err) => eprintln!("mcp-guards {label} frame parse error: {err}"),
                }
            } else {
                let Some(nl_idx) = buf.iter().position(|&b| b == b'\n') else {
                    break;
                };
                let line_bytes = buf[..nl_idx].to_vec();
                buf.drain(..=nl_idx);
                let line_str = String::from_utf8_lossy(&line_bytes);
                let trimmed = line_str.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(val) => on_message(val, Framing::Ndjson),
                    Err(err) => eprintln!("mcp-guards {label} frame parse error: {err}"),
                }
            }
        }
    }
}

fn make_blocked_reply(id: &Value, reason: &str, as_jsonrpc_error: bool) -> Value {
    if as_jsonrpc_error {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32002,
                "message": reason,
            }
        })
    } else {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "isError": true,
                "content": [
                    {
                        "type": "text",
                        "text": reason,
                    }
                ]
            }
        })
    }
}

fn run_proxy(dir: PathBuf, jsonrpc_errors: bool, cmd_args: Vec<String>) -> u8 {
    let policy = match load_effective_root_policy(&dir) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Malformed GUARDS.md: {err}");
            return 2;
        }
    };
    let dry_run = policy.mode == "dry-run";
    let base_scan_opts = ScanOptions::from_policy(&policy);

    let mut child = match Command::new(&cmd_args[0])
        .args(&cmd_args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!("mcp-guards failed to start \"{}\": {err}", cmd_args[0]);
            return 2;
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        eprintln!("mcp-guards failed to open child stdin");
        return 2;
    };
    let Some(child_stdout) = child.stdout.take() else {
        eprintln!("mcp-guards failed to open child stdout");
        return 2;
    };

    let client_stdout = Arc::new(Mutex::new(io::stdout()));
    let client_framing = Arc::new(Mutex::new(Framing::Ndjson));
    let child_framing = Arc::new(Mutex::new(None::<Framing>));
    let pending_requests: Arc<Mutex<HashMap<String, String>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let policy_child = policy.clone();
    let scan_opts_child = base_scan_opts.clone();
    let dir_child = dir.clone();
    let stdout_for_child = Arc::clone(&client_stdout);
    let client_framing_for_child = Arc::clone(&client_framing);
    let child_framing_for_child = Arc::clone(&child_framing);
    let pending_for_child = Arc::clone(&pending_requests);

    let child_reader_handle = thread::spawn(move || {
        read_jsonrpc_stream(child_stdout, "server", |mut msg, framing| {
            if let Ok(mut cf) = child_framing_for_child.lock() {
                *cf = Some(framing);
            }
            if !msg.is_object() {
                return;
            }
            let msg_id = msg.get("id").cloned().unwrap_or(Value::Null);
            let req_method = if has_jsonrpc_id(&msg) {
                pending_for_child
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&rpc_id_key(&msg_id)))
            } else {
                None
            };

            let out_action = policy_child.boundaries.tool_output.as_str();
            let c_framing = client_framing_for_child
                .lock()
                .map(|f| *f)
                .unwrap_or(Framing::Ndjson);

            let send_client = |payload: &Value| {
                if let Ok(mut out) = stdout_for_child.lock() {
                    let _ = write_jsonrpc_message(&mut *out, payload, c_framing);
                }
            };

            if out_action != "off" && scan_opts_child.enabled {
                let should_redact = out_action == "redact" && !dry_run;
                let should_block = out_action == "block" && !dry_run;

                if msg.get("result").map_or(false, Value::is_object) {
                    let mut stats = ScrubStats::new();
                    let mut denied_embedded_uri: Option<String> = None;

                    if let Some(res_obj) = msg.get_mut("result").and_then(Value::as_object_mut) {
                        if let Some(content_arr) =
                            res_obj.get("content").and_then(Value::as_array).cloned()
                        {
                            let mut next_content = Vec::with_capacity(content_arr.len());
                            for item in content_arr {
                                let item_type = item
                                    .get("type")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if item_type == "text" {
                                    if let Some(mut item_map) = item.as_object().cloned() {
                                        if let Some(t) = item_map.get("text").cloned() {
                                            item_map.insert(
                                                "text".to_string(),
                                                scrub_mcp_value(
                                                    &t,
                                                    &scan_opts_child,
                                                    &mut stats,
                                                    should_redact,
                                                ),
                                            );
                                        }
                                        next_content.push(Value::Object(item_map));
                                    } else {
                                        next_content.push(item);
                                    }
                                } else if item_type == "resource" {
                                    if let Some(res_field) = item.get("resource") {
                                        let (scrubbed_res, denied_uri) = scrub_embedded_resource(
                                            res_field,
                                            &dir_child,
                                            &policy_child.pii_redaction.deny_paths,
                                            &scan_opts_child,
                                            &mut stats,
                                            should_redact,
                                            dry_run,
                                        );
                                        if let Some(d_uri) = denied_uri {
                                            denied_embedded_uri = Some(d_uri.clone());
                                            next_content.push(json!({
                                                "type": "text",
                                                "text": format!("[GUARDS_DENY_PATH_REDACTED: {d_uri}]"),
                                            }));
                                        } else if let (Some(mut item_map), Some(sr)) =
                                            (item.as_object().cloned(), scrubbed_res)
                                        {
                                            item_map.insert("resource".to_string(), sr);
                                            next_content.push(Value::Object(item_map));
                                        } else {
                                            next_content.push(item);
                                        }
                                    } else {
                                        next_content.push(item);
                                    }
                                } else {
                                    next_content.push(item);
                                }
                            }
                            res_obj.insert("content".to_string(), Value::Array(next_content));
                        }

                        if let Some(sc) = res_obj.get("structuredContent").cloned() {
                            if sc.is_object() || sc.is_array() {
                                res_obj.insert(
                                    "structuredContent".to_string(),
                                    scrub_mcp_value(
                                        &sc,
                                        &scan_opts_child,
                                        &mut stats,
                                        should_redact,
                                    ),
                                );
                            }
                        }

                        if let Some(contents_arr) =
                            res_obj.get("contents").and_then(Value::as_array).cloned()
                        {
                            let mut next_contents = Vec::new();
                            for c_item in contents_arr {
                                let (scrubbed_res, denied_uri) = scrub_embedded_resource(
                                    &c_item,
                                    &dir_child,
                                    &policy_child.pii_redaction.deny_paths,
                                    &scan_opts_child,
                                    &mut stats,
                                    should_redact,
                                    dry_run,
                                );
                                if let Some(d_uri) = denied_uri {
                                    denied_embedded_uri = Some(d_uri);
                                } else if let Some(sr) = scrubbed_res {
                                    next_contents.push(sr);
                                }
                            }
                            res_obj.insert("contents".to_string(), Value::Array(next_contents));
                        }
                    }

                    let use_rpc_err =
                        req_method.as_deref() == Some("resources/read") || jsonrpc_errors;

                    if let Some(d_uri) = denied_embedded_uri {
                        if !dry_run {
                            let reason = format!(
                                "GUARDS.md deny_paths blocked embedded MCP resource \"{d_uri}\""
                            );
                            send_client(&make_blocked_reply(&msg_id, &reason, use_rpc_err));
                            return;
                        }
                    }

                    if should_block && stats.hit_count > 0 {
                        let cats = stats.categories_csv();
                        let reason = format!(
                            "GUARDS.md boundaries.tool_output blocked MCP response ({cats})"
                        );
                        send_client(&make_blocked_reply(&msg_id, &reason, use_rpc_err));
                        return;
                    }
                }

                if let Some(err_obj) = msg.get_mut("error").and_then(Value::as_object_mut) {
                    let mut err_stats = ScrubStats::new();
                    if let Some(m_val) = err_obj.get("message").cloned() {
                        if m_val.is_string() {
                            err_obj.insert(
                                "message".to_string(),
                                scrub_mcp_value(
                                    &m_val,
                                    &scan_opts_child,
                                    &mut err_stats,
                                    should_redact,
                                ),
                            );
                        }
                    }
                    if let Some(d_val) = err_obj.get("data").cloned() {
                        err_obj.insert(
                            "data".to_string(),
                            scrub_mcp_value(
                                &d_val,
                                &scan_opts_child,
                                &mut err_stats,
                                should_redact,
                            ),
                        );
                    }
                    if should_block && err_stats.hit_count > 0 {
                        let code = err_obj
                            .get("code")
                            .and_then(Value::as_i64)
                            .unwrap_or(-32002);
                        let cats = err_stats.categories_csv();
                        let mut replacement = Map::new();
                        replacement.insert("code".to_string(), json!(code));
                        replacement.insert(
                            "message".to_string(),
                            Value::String(format!(
                                "GUARDS.md boundaries.tool_output blocked MCP error payload ({cats})"
                            )),
                        );
                        *err_obj = replacement;
                    }
                }
            }

            send_client(&msg);
        });
    });

    let dir_str = dir.to_string_lossy().into_owned();
    read_jsonrpc_stream(io::stdin().lock(), "client", |mut msg, framing| {
        if let Ok(mut cf) = client_framing.lock() {
            *cf = framing;
        }
        let target_child_framing = child_framing
            .lock()
            .ok()
            .and_then(|f| *f)
            .unwrap_or(framing);

        if !msg.is_object() {
            return;
        }
        let method_opt = msg.get("method").and_then(Value::as_str).map(String::from);
        let is_request = method_opt.is_some() && has_jsonrpc_id(&msg);
        let msg_id = msg.get("id").cloned().unwrap_or(Value::Null);

        let send_client = |payload: &Value| {
            if let Ok(mut out) = client_stdout.lock() {
                let _ = write_jsonrpc_message(&mut *out, payload, framing);
            }
        };

        if let Some(ref method) = method_opt {
            if method == "tools/call" && is_request {
                let tool_name = msg
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let tool_args = msg
                    .get("params")
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let readonly = is_readonly_tool(&tool_name);
                let path_candidates = extract_mcp_path_candidates(&tool_args);

                for raw_cand in &path_candidates {
                    let check_paths = uri_or_path_to_rel_check_paths(&dir, raw_cand);
                    if !readonly
                        && check_paths
                            .iter()
                            .any(|p| is_self_protected_path(p, &dir_str))
                    {
                        let reason = format!(
                            "GUARDS.md self-protection blocked MCP tool \"{tool_name}\" on \"{raw_cand}\""
                        );
                        if !dry_run {
                            send_client(&make_blocked_reply(&msg_id, &reason, jsonrpc_errors));
                            return;
                        }
                        eprintln!("[dry-run] {reason}");
                    }

                    if policy.boundaries.tool_call != "off"
                        && check_paths
                            .iter()
                            .any(|p| match_deny_path(p, &policy.pii_redaction.deny_paths))
                    {
                        let reason = format!(
                            "GUARDS.md deny_paths blocked MCP tool \"{tool_name}\" on \"{raw_cand}\""
                        );
                        if !dry_run && policy.boundaries.tool_call != "flag" {
                            send_client(&make_blocked_reply(&msg_id, &reason, jsonrpc_errors));
                            return;
                        }
                        eprintln!("[dry-run] {reason}");
                    }
                }

                let tc_action = policy.boundaries.tool_call.as_str();
                if tc_action != "off" && base_scan_opts.enabled {
                    let mut tc_scan_opts = base_scan_opts.clone();
                    if tc_action == "block_secrets" {
                        tc_scan_opts.only_secrets = true;
                    }
                    let mut stats = ScrubStats::new();
                    let should_redact_args = tc_action == "redact" && !dry_run;
                    let scrubbed_args =
                        scrub_mcp_value(&tool_args, &tc_scan_opts, &mut stats, should_redact_args);
                    if stats.hit_count > 0 {
                        let cats = stats.categories_csv();
                        if (tc_action == "block_secrets" || tc_action == "block") && !dry_run {
                            let reason = format!(
                                "GUARDS.md boundaries.tool_call ({tc_action}) blocked MCP tool \"{tool_name}\" ({cats})"
                            );
                            send_client(&make_blocked_reply(&msg_id, &reason, jsonrpc_errors));
                            return;
                        }
                        if should_redact_args {
                            if let Some(params_obj) =
                                msg.get_mut("params").and_then(Value::as_object_mut)
                            {
                                params_obj.insert("arguments".to_string(), scrubbed_args);
                            }
                        }
                    }
                }
            } else if method == "resources/read" && is_request {
                let uri = msg
                    .get("params")
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let check_paths = uri_or_path_to_rel_check_paths(&dir, uri);
                if policy.boundaries.tool_call != "off"
                    && check_paths
                        .iter()
                        .any(|p| match_deny_path(p, &policy.pii_redaction.deny_paths))
                {
                    let reason = format!("GUARDS.md deny_paths blocked MCP resource \"{uri}\"");
                    if !dry_run && policy.boundaries.tool_call != "flag" {
                        send_client(&json!({
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "error": {
                                "code": -32002,
                                "message": reason,
                                "data": {
                                    "uri": uri,
                                    "reasonCode": "GUARDS_DENY_PATH",
                                }
                            }
                        }));
                        return;
                    }
                    eprintln!("[dry-run] {reason}");
                }
            }

            if is_request {
                if let Ok(mut map) = pending_requests.lock() {
                    map.insert(rpc_id_key(&msg_id), method.clone());
                }
            }
        }

        let _ = write_jsonrpc_message(&mut child_stdin, &msg, target_child_framing);
    });

    drop(child_stdin);
    let _ = child_reader_handle.join();

    match child.wait() {
        Ok(status) => status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(0),
        Err(_) => 1,
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || matches!(raw_args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if matches!(
        raw_args[0].as_str(),
        "version" | "-v" | "-V" | "--version"
    ) {
        println!("{VERSION}");
        return ExitCode::SUCCESS;
    }

    let args = if raw_args[0] == "mcp-wrap" {
        &raw_args[1..]
    } else {
        &raw_args[..]
    };

    let mut dir = resolve_dir(Path::new("."));
    let mut jsonrpc_errors = false;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            cmd_args = args[i + 1..].to_vec();
            break;
        } else if a == "--dir" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --dir");
                return ExitCode::from(1);
            };
            dir = resolve_dir(Path::new(val));
            i += 2;
        } else if a == "--jsonrpc-errors" {
            jsonrpc_errors = true;
            i += 1;
        } else if a.starts_with('-') {
            eprintln!(
                "Unknown option \"{a}\" for mcp-guards (pass \"--\" before wrapped command arguments)"
            );
            return ExitCode::from(1);
        } else {
            cmd_args = args[i..].to_vec();
            break;
        }
    }

    if cmd_args.is_empty() {
        eprintln!(
            "Usage: mcp-guards [--dir <path>] [--jsonrpc-errors] [--] <server-command> [args...]"
        );
        return ExitCode::from(2);
    }

    ExitCode::from(run_proxy(dir, jsonrpc_errors, cmd_args))
}

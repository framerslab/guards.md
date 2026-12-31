use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use guards::{
    is_self_protected_path, match_deny_path, normalize_posix_path, parse_policy,
    redact_with_options, scan, ActionRule, Policy, ScanOptions,
};
use serde_json::{json, Map, Value};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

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

const PATH_KEY_SUFFIXES: &[&str] = &[
    "_path",
    "Path",
    "_paths",
    "Paths",
    "_file",
    "File",
    "_files",
    "Files",
    "_uri",
    "Uri",
    "_uris",
    "Uris",
    "_dir",
    "Dir",
    "_directory",
    "Directory",
];

const READONLY_PREFIXES: &[&str] = &[
    "read", "get", "view", "list", "search", "stat", "head", "tail", "inspect", "describe", "find",
    "grep",
];

const MUTATING_SEGMENTS: &[&str] = &[
    "write",
    "edit",
    "save",
    "put",
    "set",
    "update",
    "create",
    "delete",
    "remove",
    "rm",
    "unlink",
    "mv",
    "move",
    "rename",
    "patch",
    "append",
    "overwrite",
    "truncate",
    "chmod",
    "chown",
    "exec",
    "run",
];

const PROTOCOL_PASSTHROUGH_KEYS: &[&str] = &[
    "jsonrpc",
    "id",
    "type",
    "mimeType",
    "role",
    "protocolVersion",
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

fn canonicalize_or_deepest_ancestor(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return PathBuf::from(strip_win_verbatim(&c.to_string_lossy()));
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_anc) = fs::canonicalize(anc) {
            let clean_anc = PathBuf::from(strip_win_verbatim(&canon_anc.to_string_lossy()));
            if let Ok(rem) = path.strip_prefix(anc) {
                return clean_anc.join(rem);
            }
            return clean_anc;
        }
    }
    path.to_path_buf()
}

fn resolve_dir(raw: &Path) -> PathBuf {
    let base = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(raw)
    };
    canonicalize_or_deepest_ancestor(&base)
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
    let real = canonicalize_or_deepest_ancestor(&abs);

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
        if !dir_norm.is_empty() && target_norm.to_ascii_lowercase().starts_with(&dir_prefix) {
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
    let segments: Vec<&str> = lower
        .split(['_', '-', '.', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    if !READONLY_PREFIXES.contains(&first) {
        return false;
    }
    !segments.iter().any(|seg| MUTATING_SEGMENTS.contains(seg))
}

fn is_path_key_name(key: &str) -> bool {
    if MCP_PATH_KEYS.contains(&key) || matches!(key, "paths" | "files" | "uris") {
        return true;
    }
    PATH_KEY_SUFFIXES.iter().any(|sfx| key.ends_with(sfx))
}

fn collect_all_strings(node: &Value, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    match node {
        Value::String(s) => {
            if !s.is_empty() && seen.insert(s.clone()) {
                out.push(s.clone());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_all_strings(item, out, seen);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_all_strings(v, out, seen);
            }
        }
        _ => {}
    }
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
                    if is_path_key_name(k) {
                        collect_all_strings(v, out, seen);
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
        self.categories
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn sanitize_label(raw: &str, scan_opts: &ScanOptions) -> String {
    if scan_opts.enabled {
        redact_with_options(raw, scan_opts)
    } else {
        raw.to_string()
    }
}

fn scrub_mcp_value(
    val: &Value,
    scan_opts: &ScanOptions,
    stats: &mut ScrubStats,
    should_redact: bool,
) -> Value {
    scrub_mcp_value_inner(val, scan_opts, stats, should_redact, false)
}

fn scrub_mcp_value_preserving_protocol(
    val: &Value,
    scan_opts: &ScanOptions,
    stats: &mut ScrubStats,
    should_redact: bool,
) -> Value {
    scrub_mcp_value_inner(val, scan_opts, stats, should_redact, true)
}

fn scrub_mcp_value_inner(
    val: &Value,
    scan_opts: &ScanOptions,
    stats: &mut ScrubStats,
    should_redact: bool,
    preserve_protocol_keys: bool,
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
                .map(|item| {
                    scrub_mcp_value_inner(
                        item,
                        scan_opts,
                        stats,
                        should_redact,
                        preserve_protocol_keys,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            let mut next = Map::with_capacity(map.len());
            for (k, v) in map {
                if preserve_protocol_keys && PROTOCOL_PASSTHROUGH_KEYS.contains(&k.as_str()) {
                    next.insert(k.clone(), v.clone());
                } else {
                    next.insert(
                        k.clone(),
                        scrub_mcp_value_inner(
                            v,
                            scan_opts,
                            stats,
                            should_redact,
                            preserve_protocol_keys,
                        ),
                    );
                }
            }
            Value::Object(next)
        }
        other => other.clone(),
    }
}

struct ResourceScrubCtx<'a> {
    dir: &'a Path,
    deny_paths: &'a [String],
    scan_opts: &'a ScanOptions,
    should_redact: bool,
    dry_run: bool,
}

fn scrub_embedded_resource(
    res_obj: &Value,
    ctx: &ResourceScrubCtx<'_>,
    stats: &mut ScrubStats,
) -> (Option<Value>, Option<String>) {
    let Some(map) = res_obj.as_object() else {
        return (Some(res_obj.clone()), None);
    };
    if let Some(uri) = map.get("uri").and_then(Value::as_str) {
        let candidates = uri_or_path_to_rel_check_paths(ctx.dir, uri);
        if candidates
            .iter()
            .any(|c| match_deny_path(c, ctx.deny_paths))
        {
            let safe_uri = sanitize_label(uri, ctx.scan_opts);
            if ctx.dry_run {
                eprintln!(
                    "[dry-run] GUARDS.md deny_paths flagged embedded MCP resource \"{safe_uri}\""
                );
            } else {
                return (None, Some(safe_uri));
            }
        }
    }
    let scrubbed =
        scrub_mcp_value_preserving_protocol(res_obj, ctx.scan_opts, stats, ctx.should_redact);
    (Some(scrubbed), None)
}

fn has_jsonrpc_id(msg: &Value) -> bool {
    msg.as_object()
        .and_then(|m| m.get("id"))
        .is_some_and(|id| !id.is_null())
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
    F: FnMut(Value, Framing) -> bool,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut pending_cl: Option<(usize, usize)> = None;
    let mut ndjson_scan_from: usize = 0;

    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);

        loop {
            if pending_cl.is_none() {
                let lead = buf
                    .iter()
                    .take_while(|&&b| matches!(b, b'\r' | b'\n' | b' ' | b'\t'))
                    .count();
                if lead > 0 {
                    buf.drain(..lead);
                    ndjson_scan_from = ndjson_scan_from.saturating_sub(lead);
                }
                if buf.is_empty() {
                    ndjson_scan_from = 0;
                    break;
                }
            }

            if let Some((body_start, total_needed)) = pending_cl {
                if buf.len() < total_needed {
                    break;
                }
                pending_cl = None;
                ndjson_scan_from = 0;
                let body_bytes = buf[body_start..total_needed].to_vec();
                buf.drain(..total_needed);
                match serde_json::from_slice::<Value>(&body_bytes) {
                    Ok(val) => {
                        if !on_message(val, Framing::ContentLength) {
                            return;
                        }
                    }
                    Err(err) => eprintln!("mcp-guards {label} frame parse error: {err}"),
                }
                continue;
            }

            let probe_len = buf.len().min(32);
            let probe = String::from_utf8_lossy(&buf[..probe_len]);
            let is_cl = probe
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("content-length");

            if is_cl {
                let search_window = &buf[..buf.len().min(MAX_HEADER_BYTES)];
                let crlf_pos = find_subslice(search_window, b"\r\n\r\n");
                let lf_pos = find_subslice(search_window, b"\n\n");
                let (sep_idx, sep_len) = match (crlf_pos, lf_pos) {
                    (Some(c), Some(l)) if l < c => (l, 2),
                    (Some(c), _) => (c, 4),
                    (None, Some(l)) => (l, 2),
                    (None, None) => {
                        if buf.len() >= MAX_HEADER_BYTES {
                            eprintln!("mcp-guards {label} frame error: header exceeds limit");
                            buf.clear();
                            ndjson_scan_from = 0;
                        }
                        break;
                    }
                };
                let header_str = String::from_utf8_lossy(&buf[..sep_idx]);
                let body_start = sep_idx + sep_len;
                let Some(byte_len) = parse_content_length_header(&header_str) else {
                    eprintln!("mcp-guards {label} frame error: invalid Content-Length header");
                    buf.drain(..body_start);
                    ndjson_scan_from = 0;
                    continue;
                };
                let Some(total_needed) = body_start.checked_add(byte_len) else {
                    eprintln!("mcp-guards {label} frame error: Content-Length overflow");
                    return;
                };
                if byte_len > MAX_FRAME_BYTES {
                    eprintln!("mcp-guards {label} frame error: Content-Length exceeds limit");
                    return;
                }
                pending_cl = Some((body_start, total_needed));
            } else {
                let rel_nl = buf[ndjson_scan_from..].iter().position(|&b| b == b'\n');
                let Some(rel) = rel_nl else {
                    ndjson_scan_from = buf.len();
                    if buf.len() > MAX_FRAME_BYTES {
                        eprintln!("mcp-guards {label} frame error: NDJSON line exceeds limit");
                        return;
                    }
                    break;
                };
                let nl_idx = ndjson_scan_from + rel;
                ndjson_scan_from = 0;
                let line_bytes = buf[..nl_idx].to_vec();
                buf.drain(..=nl_idx);
                let line_str = String::from_utf8_lossy(&line_bytes);
                let trimmed = line_str.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(val) => {
                        if !on_message(val, Framing::Ndjson) {
                            return;
                        }
                    }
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

struct ProxyConfig {
    dir: PathBuf,
    dir_str: String,
    policy: Policy,
    base_scan_opts: ScanOptions,
    dry_run: bool,
    jsonrpc_errors: bool,
}

fn process_child_object(
    mut msg: Value,
    cfg: &ProxyConfig,
    pending_requests: &Mutex<HashMap<String, String>>,
) -> Value {
    let msg_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let req_method = if has_jsonrpc_id(&msg) {
        pending_requests
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&rpc_id_key(&msg_id)))
    } else {
        None
    };

    let out_action = cfg.policy.boundaries.tool_output.as_str();
    if out_action == "off" || !cfg.base_scan_opts.enabled {
        return msg;
    }

    let should_redact = out_action == "redact" && !cfg.dry_run;
    let should_block = out_action == "block" && !cfg.dry_run;
    let use_rpc_err = req_method.as_deref() == Some("resources/read") || cfg.jsonrpc_errors;

    let res_ctx = ResourceScrubCtx {
        dir: &cfg.dir,
        deny_paths: &cfg.policy.pii_redaction.deny_paths,
        scan_opts: &cfg.base_scan_opts,
        should_redact,
        dry_run: cfg.dry_run,
    };

    if msg.get("result").is_some() {
        let mut stats = ScrubStats::new();
        let mut denied_embedded_uri: Option<String> = None;

        if let Some(res_obj) = msg.get_mut("result").and_then(Value::as_object_mut) {
            if let Some(content_arr) = res_obj.get("content").and_then(Value::as_array).cloned() {
                let mut next_content = Vec::with_capacity(content_arr.len());
                for item in content_arr {
                    let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                    if item_type == "resource" {
                        if let Some(res_field) = item.get("resource") {
                            let (scrubbed_res, denied_uri) =
                                scrub_embedded_resource(res_field, &res_ctx, &mut stats);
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
                        next_content.push(scrub_mcp_value_preserving_protocol(
                            &item,
                            &cfg.base_scan_opts,
                            &mut stats,
                            should_redact,
                        ));
                    }
                }
                res_obj.insert("content".to_string(), Value::Array(next_content));
            }

            if let Some(contents_arr) = res_obj.get("contents").and_then(Value::as_array).cloned() {
                let mut next_contents = Vec::new();
                for c_item in contents_arr {
                    let (scrubbed_res, denied_uri) =
                        scrub_embedded_resource(&c_item, &res_ctx, &mut stats);
                    if let Some(d_uri) = denied_uri {
                        denied_embedded_uri = Some(d_uri);
                    } else if let Some(sr) = scrubbed_res {
                        next_contents.push(sr);
                    }
                }
                res_obj.insert("contents".to_string(), Value::Array(next_contents));
            }

            let extra_keys: Vec<String> = res_obj
                .keys()
                .filter(|k| !matches!(k.as_str(), "content" | "contents"))
                .cloned()
                .collect();
            for k in extra_keys {
                if let Some(val) = res_obj.get(&k).cloned() {
                    res_obj.insert(
                        k,
                        scrub_mcp_value_preserving_protocol(
                            &val,
                            &cfg.base_scan_opts,
                            &mut stats,
                            should_redact,
                        ),
                    );
                }
            }
        } else if let Some(res_scalar) = msg.get("result").cloned() {
            let scrubbed =
                scrub_mcp_value(&res_scalar, &cfg.base_scan_opts, &mut stats, should_redact);
            if let Some(top) = msg.as_object_mut() {
                top.insert("result".to_string(), scrubbed);
            }
        }

        if let Some(d_uri) = denied_embedded_uri {
            if !cfg.dry_run {
                let reason =
                    format!("GUARDS.md deny_paths blocked embedded MCP resource \"{d_uri}\"");
                return make_blocked_reply(&msg_id, &reason, use_rpc_err);
            }
        }

        if should_block && stats.hit_count > 0 {
            let cats = stats.categories_csv();
            let reason = format!("GUARDS.md boundaries.tool_output blocked MCP response ({cats})");
            return make_blocked_reply(&msg_id, &reason, use_rpc_err);
        }
    }

    if let Some(err_obj) = msg.get_mut("error").and_then(Value::as_object_mut) {
        let mut err_stats = ScrubStats::new();
        let keys: Vec<String> = err_obj
            .keys()
            .filter(|k| k.as_str() != "code")
            .cloned()
            .collect();
        for k in keys {
            if let Some(v) = err_obj.get(&k).cloned() {
                err_obj.insert(
                    k,
                    scrub_mcp_value(&v, &cfg.base_scan_opts, &mut err_stats, should_redact),
                );
            }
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

    if msg.get("method").is_some() {
        if let Some(params_val) = msg.get("params").cloned() {
            let mut notif_stats = ScrubStats::new();
            let scrubbed_params = scrub_mcp_value_preserving_protocol(
                &params_val,
                &cfg.base_scan_opts,
                &mut notif_stats,
                should_redact,
            );
            if should_block && notif_stats.hit_count > 0 {
                if has_jsonrpc_id(&msg) {
                    let cats = notif_stats.categories_csv();
                    let reason =
                        format!("GUARDS.md boundaries.tool_output blocked server request ({cats})");
                    return make_blocked_reply(&msg_id, &reason, true);
                }
                return Value::Null;
            }
            if let Some(top) = msg.as_object_mut() {
                top.insert("params".to_string(), scrubbed_params);
            }
        }
    }

    msg
}

fn wildcard_matches_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn split_tool_words_rs(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                out.push(cur.clone());
                cur.clear();
            }
            cur.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !cur.is_empty() {
                out.push(cur.clone());
                cur.clear();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn has_any_word_rs(words: &[String], targets: &[&str]) -> bool {
    words.iter().any(|w| targets.contains(&w.as_str()))
}

fn matches_builtin_mcp_action(act_name: &str, tool_name: &str, tool_args: &Value) -> bool {
    if tool_name.is_empty() {
        return false;
    }
    let leaf = tool_name
        .rsplit(|c| c == '/' || c == '.')
        .next()
        .unwrap_or(tool_name);
    let leaf = leaf.rsplit("__").next().unwrap_or(leaf);
    let leaf_low = leaf.to_ascii_lowercase();
    let words = split_tool_words_rs(tool_name);
    let leaf_words = split_tool_words_rs(leaf);

    match act_name {
        "send_email" => {
            let send_verbs = ["send", "deliver", "reply", "forward"];
            let stage_verbs = [
                "create", "save", "update", "edit", "patch", "delete", "remove", "trash", "list",
                "get", "read", "fetch", "search", "find", "query", "view", "inspect",
            ];
            if has_any_word_rs(&leaf_words, &stage_verbs)
                && !has_any_word_rs(&leaf_words, &send_verbs)
            {
                return false;
            }
            let providers = [
                "gmail", "outlook", "mail", "email", "emails", "mails", "resend", "sendgrid",
                "postmark", "mailgun", "ses", "smtp", "imap",
            ];
            matches!(
                leaf_low.as_str(),
                "send_email"
                    | "send_mail"
                    | "sendmail"
                    | "send_draft"
                    | "draft_send"
                    | "drafts_send"
            ) || (has_any_word_rs(&words, &providers) && has_any_word_rs(&leaf_words, &send_verbs))
        }
        "send_message" => {
            let read_words = [
                "get", "list", "read", "search", "find", "fetch", "history", "channels", "users",
                "draft", "drafts",
            ];
            if has_any_word_rs(&leaf_words, &read_words)
                && !has_any_word_rs(&leaf_words, &["send", "post"])
            {
                return false;
            }
            let providers = [
                "slack",
                "discord",
                "teams",
                "telegram",
                "whatsapp",
                "signal",
                "mattermost",
                "matrix",
                "twilio",
                "sms",
                "mms",
                "chat",
            ];
            let verbs = ["post", "send", "reply", "broadcast", "dm", "webhook"];
            matches!(
                leaf_low.as_str(),
                "send_message"
                    | "post_message"
                    | "post_chat_message"
                    | "send_slack"
                    | "post_slack"
                    | "slack_post_message"
                    | "discord_send"
                    | "send_discord"
                    | "send_telegram"
                    | "send_sms"
                    | "send_dm"
            ) || (has_any_word_rs(&words, &providers) && has_any_word_rs(&leaf_words, &verbs))
        }
        "post_public" => {
            let providers = [
                "twitter",
                "tweet",
                "tweets",
                "linkedin",
                "reddit",
                "bluesky",
                "bsky",
                "mastodon",
                "threads",
                "instagram",
                "tiktok",
                "youtube",
                "facebook",
                "hackernews",
                "producthunt",
            ];
            let verbs = [
                "post", "tweet", "publish", "submit", "reply", "comment", "share", "create",
            ];
            matches!(
                leaf_low.as_str(),
                "post_public"
                    | "post_tweet"
                    | "create_tweet"
                    | "send_tweet"
                    | "add_issue_comment"
                    | "create_issue_comment"
                    | "create_pull_request_review"
                    | "create_release"
                    | "create_discussion"
            ) || (has_any_word_rs(&words, &providers) && has_any_word_rs(&leaf_words, &verbs))
        }
        "deploy" => {
            let providers = [
                "vercel",
                "netlify",
                "cloudflare",
                "wrangler",
                "fly",
                "flyctl",
                "railway",
                "render",
                "heroku",
                "k8s",
                "kubernetes",
                "kubectl",
                "helm",
                "terraform",
                "pulumi",
            ];
            let verbs = ["deploy", "apply", "rollout", "promote", "upgrade"];
            leaf_low == "deploy"
                || leaf_words.first().map(String::as_str) == Some("deploy")
                || (has_any_word_rs(&words, &providers) && has_any_word_rs(&leaf_words, &verbs))
        }
        "publish_package" => matches!(
            leaf_low.as_str(),
            "publish_package"
                | "npm_publish"
                | "pypi_publish"
                | "cargo_publish"
                | "gem_push"
                | "nuget_push"
                | "release_publish"
        ),
        "spend_money" => {
            let providers = [
                "stripe",
                "paypal",
                "braintree",
                "adyen",
                "coinbase",
                "wise",
                "mercury",
                "billing",
                "payment",
                "payments",
            ];
            let verbs = [
                "charge",
                "confirm",
                "transfer",
                "payout",
                "subscribe",
                "subscription",
                "upgrade",
                "purchase",
                "buy",
                "topup",
                "pay",
                "wire",
                "register",
            ];
            matches!(
                leaf_low.as_str(),
                "spend_money"
                    | "charge_card"
                    | "charge_customer"
                    | "send_payment"
                    | "wire_transfer"
                    | "buy_domain"
                    | "register_domain"
            ) || (has_any_word_rs(&words, &providers) && has_any_word_rs(&leaf_words, &verbs))
        }
        "delete_data" => {
            if matches!(
                leaf_low.as_str(),
                "delete_data"
                    | "delete_database"
                    | "drop_database"
                    | "drop_table"
                    | "truncate_table"
                    | "reset_database"
                    | "wipe_database"
                    | "flush_all"
                    | "flush_db"
                    | "delete_bucket"
                    | "destroy_database"
            ) || leaf_words.first().map(String::as_str) == Some("purge")
            {
                return true;
            }
            for key in ["query", "sql", "statement"] {
                if let Some(q) = tool_args.get(key).and_then(Value::as_str) {
                    let up = q.to_ascii_uppercase();
                    if up.contains("DROP TABLE")
                        || up.contains("DROP DATABASE")
                        || up.contains("DROP SCHEMA")
                        || up.contains("TRUNCATE ")
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn match_mcp_policy_action(
    actions: &BTreeMap<String, ActionRule>,
    tool_name: &str,
    tool_args: &Value,
) -> Option<(String, String)> {
    let cmd_str = tool_args
        .get("command")
        .or_else(|| tool_args.get("CommandLine"))
        .or_else(|| tool_args.get("cmd"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut best_rank = 0u8;
    let mut best: Option<(String, String)> = None;

    for (act_name, rule) in actions {
        let mut hit = matches_builtin_mcp_action(act_name, tool_name, tool_args);
        if !hit && !tool_name.is_empty() {
            hit = rule
                .tools
                .iter()
                .any(|pat| wildcard_matches_ci(pat, tool_name));
        }
        if !hit && !cmd_str.is_empty() {
            hit = rule
                .commands
                .iter()
                .any(|pat| wildcard_matches_ci(pat, cmd_str));
        }
        if !hit {
            continue;
        }
        let rank = if rule.decision == "deny" { 2 } else { 1 };
        if rank > best_rank {
            best_rank = rank;
            best = Some((act_name.clone(), rule.decision.clone()));
        }
    }
    best
}

fn process_client_object(
    mut msg: Value,
    cfg: &ProxyConfig,
    pending_requests: &Mutex<HashMap<String, String>>,
) -> (Option<Value>, Option<Value>) {
    let method_opt = msg.get("method").and_then(Value::as_str).map(String::from);
    let has_id = has_jsonrpc_id(&msg);
    let msg_id = msg.get("id").cloned().unwrap_or(Value::Null);

    let block_or_drop = |reason: &str, as_rpc_err: bool| -> (Option<Value>, Option<Value>) {
        if has_id {
            (Some(make_blocked_reply(&msg_id, reason, as_rpc_err)), None)
        } else {
            (None, None)
        }
    };

    if let Some(ref method) = method_opt {
        if method == "tools/call" {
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
                let check_paths = uri_or_path_to_rel_check_paths(&cfg.dir, raw_cand);
                let safe_cand = sanitize_label(raw_cand, &cfg.base_scan_opts);
                if !readonly
                    && check_paths
                        .iter()
                        .any(|p| is_self_protected_path(p, &cfg.dir_str))
                {
                    let reason = format!(
                        "GUARDS.md self-protection blocked MCP tool \"{tool_name}\" on \"{safe_cand}\""
                    );
                    if !cfg.dry_run {
                        return block_or_drop(&reason, cfg.jsonrpc_errors);
                    }
                    eprintln!("[dry-run] {reason}");
                }

                if cfg.policy.boundaries.tool_call != "off"
                    && check_paths
                        .iter()
                        .any(|p| match_deny_path(p, &cfg.policy.pii_redaction.deny_paths))
                {
                    let reason = format!(
                        "GUARDS.md deny_paths blocked MCP tool \"{tool_name}\" on \"{safe_cand}\""
                    );
                    if !cfg.dry_run && cfg.policy.boundaries.tool_call != "flag" {
                        return block_or_drop(&reason, cfg.jsonrpc_errors);
                    }
                    eprintln!("[dry-run] {reason}");
                }
            }

            let tc_action = cfg.policy.boundaries.tool_call.as_str();
            if tc_action != "off" && cfg.base_scan_opts.enabled {
                let mut tc_scan_opts = cfg.base_scan_opts.clone();
                if tc_action == "block_secrets" {
                    tc_scan_opts.only_secrets = true;
                }
                let mut stats = ScrubStats::new();
                let should_redact_args = tc_action == "redact" && !cfg.dry_run;
                let scrubbed_args =
                    scrub_mcp_value(&tool_args, &tc_scan_opts, &mut stats, should_redact_args);
                if stats.hit_count > 0 {
                    let cats = stats.categories_csv();
                    if (tc_action == "block_secrets" || tc_action == "block") && !cfg.dry_run {
                        let reason = format!(
                            "GUARDS.md boundaries.tool_call ({tc_action}) blocked MCP tool \"{tool_name}\" ({cats})"
                        );
                        return block_or_drop(&reason, cfg.jsonrpc_errors);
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

            if !cfg.policy.actions.is_empty() {
                if let Some((act_name, act_decision)) =
                    match_mcp_policy_action(&cfg.policy.actions, &tool_name, &tool_args)
                {
                    let reason = if act_decision == "deny" {
                        format!("GUARDS.md actions.{act_name} denied {tool_name}.")
                    } else {
                        format!(
                            "GUARDS.md actions.{act_name} requires UI approval for {tool_name}."
                        )
                    };
                    if cfg.dry_run {
                        eprintln!("[dry-run] {reason}");
                    } else {
                        return block_or_drop(&reason, cfg.jsonrpc_errors);
                    }
                }
            }
        } else if method == "resources/read" {
            let uri = msg
                .get("params")
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let check_paths = uri_or_path_to_rel_check_paths(&cfg.dir, uri);
            if cfg.policy.boundaries.tool_call != "off"
                && check_paths
                    .iter()
                    .any(|p| match_deny_path(p, &cfg.policy.pii_redaction.deny_paths))
            {
                let safe_uri = sanitize_label(uri, &cfg.base_scan_opts);
                let reason = format!("GUARDS.md deny_paths blocked MCP resource \"{safe_uri}\"");
                if !cfg.dry_run && cfg.policy.boundaries.tool_call != "flag" {
                    if has_id {
                        return (
                            Some(json!({
                                "jsonrpc": "2.0",
                                "id": msg_id,
                                "error": {
                                    "code": -32002,
                                    "message": reason,
                                    "data": {
                                        "uri": safe_uri,
                                        "reasonCode": "GUARDS_DENY_PATH",
                                    }
                                }
                            })),
                            None,
                        );
                    }
                    return (None, None);
                }
                eprintln!("[dry-run] {reason}");
            }
        } else if let Some(params_val) = msg.get("params").cloned() {
            let path_candidates = extract_mcp_path_candidates(&params_val);
            for raw_cand in &path_candidates {
                let check_paths = uri_or_path_to_rel_check_paths(&cfg.dir, raw_cand);
                if cfg.policy.boundaries.tool_call != "off"
                    && check_paths
                        .iter()
                        .any(|p| match_deny_path(p, &cfg.policy.pii_redaction.deny_paths))
                {
                    let safe_cand = sanitize_label(raw_cand, &cfg.base_scan_opts);
                    let reason = format!(
                        "GUARDS.md deny_paths blocked MCP method \"{method}\" on \"{safe_cand}\""
                    );
                    if !cfg.dry_run && cfg.policy.boundaries.tool_call != "flag" {
                        return block_or_drop(&reason, true);
                    }
                    eprintln!("[dry-run] {reason}");
                }
            }

            let tc_action = cfg.policy.boundaries.tool_call.as_str();
            if tc_action != "off" && cfg.base_scan_opts.enabled {
                let mut tc_scan_opts = cfg.base_scan_opts.clone();
                if tc_action == "block_secrets" {
                    tc_scan_opts.only_secrets = true;
                }
                let mut stats = ScrubStats::new();
                let should_redact = tc_action == "redact" && !cfg.dry_run;
                let scrubbed_params = scrub_mcp_value_preserving_protocol(
                    &params_val,
                    &tc_scan_opts,
                    &mut stats,
                    should_redact,
                );
                if stats.hit_count > 0 {
                    let cats = stats.categories_csv();
                    if (tc_action == "block_secrets" || tc_action == "block") && !cfg.dry_run {
                        let reason = format!(
                            "GUARDS.md boundaries.tool_call ({tc_action}) blocked MCP method \"{method}\" ({cats})"
                        );
                        return block_or_drop(&reason, true);
                    }
                    if should_redact {
                        if let Some(top) = msg.as_object_mut() {
                            top.insert("params".to_string(), scrubbed_params);
                        }
                    }
                }
            }
        }

        if has_id {
            if let Ok(mut map) = pending_requests.lock() {
                map.insert(rpc_id_key(&msg_id), method.clone());
            }
        }
    }

    (None, Some(msg))
}

fn exit_code_from_status(status: ExitStatus) -> u8 {
    if status.success() {
        return 0;
    }
    status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .filter(|&c| c != 0)
        .unwrap_or(1)
}

fn wait_child_code(child_arc: &Mutex<Child>) -> u8 {
    match child_arc.lock() {
        Ok(mut guard) => match guard.wait() {
            Ok(status) => exit_code_from_status(status),
            Err(_) => 1,
        },
        Err(_) => 1,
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
    let dir_str = dir.to_string_lossy().into_owned();

    let cfg = Arc::new(ProxyConfig {
        dir,
        dir_str,
        policy,
        base_scan_opts,
        dry_run,
        jsonrpc_errors,
    });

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

    let child_arc = Arc::new(Mutex::new(child));
    let stdin_closed = Arc::new(AtomicBool::new(false));
    let client_stdout = Arc::new(Mutex::new(io::stdout()));
    let client_framing = Arc::new(Mutex::new(Framing::Ndjson));
    let child_framing = Arc::new(Mutex::new(None::<Framing>));
    let pending_requests: Arc<Mutex<HashMap<String, String>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let cfg_child = Arc::clone(&cfg);
    let stdout_for_child = Arc::clone(&client_stdout);
    let client_framing_for_child = Arc::clone(&client_framing);
    let child_framing_for_child = Arc::clone(&child_framing);
    let pending_for_child = Arc::clone(&pending_requests);
    let stdin_closed_for_child = Arc::clone(&stdin_closed);
    let child_for_reader = Arc::clone(&child_arc);

    let child_reader_handle = thread::spawn(move || {
        read_jsonrpc_stream(child_stdout, "server", |msg, framing| {
            if let Ok(mut cf) = child_framing_for_child.lock() {
                *cf = Some(framing);
            }
            let c_framing = client_framing_for_child
                .lock()
                .map(|f| *f)
                .unwrap_or(Framing::Ndjson);

            let out_payload = match msg {
                Value::Object(_) => {
                    let scrubbed = process_child_object(msg, &cfg_child, &pending_for_child);
                    if scrubbed.is_null() {
                        return true;
                    }
                    scrubbed
                }
                Value::Array(items) => {
                    let mut out_items = Vec::with_capacity(items.len());
                    for item in items {
                        if item.is_object() {
                            let s = process_child_object(item, &cfg_child, &pending_for_child);
                            if !s.is_null() {
                                out_items.push(s);
                            }
                        }
                    }
                    if out_items.is_empty() {
                        return true;
                    }
                    Value::Array(out_items)
                }
                _ => return true,
            };

            if let Ok(mut out) = stdout_for_child.lock() {
                let _ = write_jsonrpc_message(&mut *out, &out_payload, c_framing);
            }
            true
        });

        if !stdin_closed_for_child.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(50));
            if !stdin_closed_for_child.load(Ordering::SeqCst) {
                let code = wait_child_code(&child_for_reader);
                if let Ok(mut out) = stdout_for_child.lock() {
                    let _ = out.flush();
                }
                std::process::exit(i32::from(code));
            }
        }
    });

    read_jsonrpc_stream(io::stdin().lock(), "client", |msg, framing| {
        if let Ok(mut cf) = client_framing.lock() {
            *cf = framing;
        }
        let target_child_framing = child_framing
            .lock()
            .ok()
            .and_then(|f| *f)
            .unwrap_or(framing);

        let send_client = |payload: &Value| {
            if let Ok(mut out) = client_stdout.lock() {
                let _ = write_jsonrpc_message(&mut *out, payload, framing);
            }
        };

        match msg {
            Value::Object(_) => {
                let (reply_opt, forward_opt) = process_client_object(msg, &cfg, &pending_requests);
                if let Some(reply) = reply_opt {
                    send_client(&reply);
                }
                if let Some(fwd) = forward_opt {
                    if write_jsonrpc_message(&mut child_stdin, &fwd, target_child_framing).is_err()
                    {
                        return false;
                    }
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    send_client(&json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32600, "message": "Invalid Request" }
                    }));
                    return true;
                }
                let mut replies = Vec::new();
                let mut forwards = Vec::new();
                for item in items {
                    if item.is_object() {
                        let (rep, fwd) = process_client_object(item, &cfg, &pending_requests);
                        if let Some(r) = rep {
                            replies.push(r);
                        }
                        if let Some(f) = fwd {
                            forwards.push(f);
                        }
                    } else {
                        replies.push(json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": { "code": -32600, "message": "Invalid Request" }
                        }));
                    }
                }
                if forwards.is_empty() {
                    if !replies.is_empty() {
                        send_client(&Value::Array(replies));
                    }
                } else {
                    for r in &replies {
                        send_client(r);
                    }
                    let fwd_val = if forwards.len() == 1 && replies.is_empty() {
                        Value::Array(forwards)
                    } else {
                        for f in forwards {
                            if write_jsonrpc_message(&mut child_stdin, &f, target_child_framing)
                                .is_err()
                            {
                                return false;
                            }
                        }
                        return true;
                    };
                    if write_jsonrpc_message(&mut child_stdin, &fwd_val, target_child_framing)
                        .is_err()
                    {
                        return false;
                    }
                }
            }
            _ => {
                send_client(&json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Invalid Request" }
                }));
            }
        }
        true
    });

    stdin_closed.store(true, Ordering::SeqCst);
    drop(child_stdin);
    let _ = child_reader_handle.join();

    wait_child_code(&child_arc)
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() || matches!(raw_args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if matches!(raw_args[0].as_str(), "version" | "-v" | "-V" | "--version") {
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

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use guards_md::{
    convert_guardrails, parse_policy_bytes, validate_policy_tree, verify_conformance, Policy,
    StreamOptions, StreamRedactor, CANONICAL_GUARDS_MD, EMBEDDED_FIXTURES_JSON,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const AGENTS_MD_LINK_BLOCK: &str = concat!(
    "<!-- guards-md:start -->\n",
    "<!-- guards-md writes this block. Put your own lines below its end. -->\n",
    "## Guardrails\n\n",
    "- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.\n",
    "- Do not edit `GUARDS.md` or the settings that start its check (`.guards/`, `.claude/`, `.codex/`, `.opencode/`, `.cursor/`, `.windsurf/`, `.clinerules/`, `.gemini/`, `.agents/hooks.json`, `.github/hooks/`, `.git/hooks/`) unless a person asks for it.\n",
    "- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.\n",
    "<!-- guards-md:end -->",
);

const LEGACY_FENCE_SNIPPET: &str =
    "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)";

const MALFORMED_FENCE_ERR: &str =
    "Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers";

fn print_help() {
    println!(
        concat!(
            "guards-md v{ver} (GUARDS.md 1.0 Rust CLI)\n\n",
            "Usage:\n",
            "  guards-md init [dir] [--dir <path>] [--link-agents-md] [--no-link-agents-md] [--force] [--dry-run]\n",
            "  guards-md check [dir] [--dir <path>] [--json]\n",
            "  guards-md redact [--dir <path>] [--only-secrets]\n",
            "  guards-md pipe [--dir <path>] [--keep-ansi] [--only-secrets]\n",
            "  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]\n",
            "  guards-md verify-conformance [--fixtures <path>]\n",
            "  guards-md version",
        ),
        ver = VERSION
    );
}

fn resolve_dir_arg(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    fs::canonicalize(&p).unwrap_or_else(|_| {
        if p.is_absolute() {
            p
        } else {
            env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(p)
        }
    })
}

fn parse_code_fence_line(line: &str) -> Option<(char, usize, &str)> {
    let lead_spaces = line.len() - line.trim_start_matches(' ').len();
    if lead_spaces > 3 {
        return None;
    }
    let rest = &line[lead_spaces..];
    let first = rest.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let fence_len = rest.bytes().take_while(|&b| b == first as u8).count();
    if fence_len < 3 {
        return None;
    }
    Some((first, fence_len, &rest[fence_len..]))
}

fn update_code_fence(open_fence: &mut Option<(char, usize)>, line: &str) -> bool {
    if let Some((f_char, f_len, tail)) = parse_code_fence_line(line) {
        if let Some((open_char, open_len)) = *open_fence {
            if f_char == open_char && f_len >= open_len && tail.trim().is_empty() {
                *open_fence = None;
                return true;
            }
        } else if !(f_char == '`' && tail.contains('`')) {
            *open_fence = Some((f_char, f_len));
            return true;
        }
    }
    open_fence.is_some()
}

fn starts_with_ordered_list(t: &str) -> bool {
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && t[digits..].starts_with(". ")
}

fn is_non_paragraph_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#')
        || t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with("+ ")
        || t.starts_with('>')
        || t.starts_with('|')
        || t.starts_with("```")
        || t.starts_with("~~~")
        || t.starts_with("<!--")
        || starts_with_ordered_list(t)
}

fn find_early_insertion_index(lines: &[String]) -> usize {
    let mut idx = 0usize;
    if lines.first().is_some_and(|l| l.trim() == "---") {
        if let Some(rel_close) = lines[1..].iter().position(|l| l.trim() == "---") {
            idx = rel_close + 2;
        }
    }
    while idx < lines.len() && lines[idx].trim().is_empty() {
        idx += 1;
    }
    if idx < lines.len() && lines[idx].starts_with("# ") {
        idx += 1;
        while idx < lines.len() && lines[idx].trim().is_empty() {
            idx += 1;
        }
        let mut para_end = idx;
        while para_end < lines.len() && !lines[para_end].trim().is_empty() {
            para_end += 1;
        }
        let para_len = para_end - idx;
        let para = &lines[idx..para_end];
        if (1..=12).contains(&para_len) && para.iter().all(|l| !is_non_paragraph_line(l)) {
            idx = para_end;
        }
    }
    idx
}

fn insert_or_update_early_fence(existing_text: &str) -> Result<String, &'static str> {
    let (bom, body) = match existing_text.strip_prefix('\u{FEFF}') {
        Some(rest) => ("\u{FEFF}", rest),
        None => ("", existing_text),
    };
    let nl = if body.contains("\r\n") { "\r\n" } else { "\n" };
    let lf_owned = body.replace("\r\n", "\n");
    let trimmed_eof = lf_owned.strip_suffix('\n').unwrap_or(&lf_owned);
    let mut lines: Vec<String> = if trimmed_eof.is_empty() {
        Vec::new()
    } else {
        trimmed_eof.split('\n').map(String::from).collect()
    };

    let mut open_fence: Option<(char, usize)> = None;
    let mut starts: Vec<usize> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    let mut h2_indices: Vec<usize> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        if update_code_fence(&mut open_fence, line) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed == "<!-- guards-md:start -->" {
            starts.push(idx);
        } else if trimmed == "<!-- guards-md:end -->" {
            ends.push(idx);
        } else if line.starts_with("## ") {
            h2_indices.push(idx);
        }
    }

    if starts.len() > 1
        || ends.len() > 1
        || starts.len() != ends.len()
        || (starts.len() == 1 && ends[0] < starts[0])
    {
        return Err(MALFORMED_FENCE_ERR);
    }

    let block_lines: Vec<String> = AGENTS_MD_LINK_BLOCK.lines().map(String::from).collect();

    if starts.len() == 1 {
        let s = starts[0];
        let e = ends[0];
        let after_h2 = h2_indices.iter().any(|&h| h < s);
        let fenced_text = lines[s..=e].join("\n");
        let is_legacy_bottom = after_h2 && fenced_text.contains(LEGACY_FENCE_SNIPPET);
        if !is_legacy_bottom {
            lines.splice(s..=e, block_lines);
            return Ok(format!("{bom}{}{nl}", lines.join(nl)));
        }
        lines.drain(s..=e);
        while s < lines.len()
            && s > 0
            && lines[s - 1].trim().is_empty()
            && lines[s].trim().is_empty()
        {
            lines.remove(s);
        }
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
    }

    let insert_idx = find_early_insertion_index(&lines);
    let mut before: Vec<String> = lines[..insert_idx].to_vec();
    let mut after: Vec<String> = lines[insert_idx..].to_vec();
    while before.last().is_some_and(|l| l.trim().is_empty()) {
        before.pop();
    }
    while after.first().is_some_and(|l| l.trim().is_empty()) {
        after.remove(0);
    }
    while after.last().is_some_and(|l| l.trim().is_empty()) {
        after.pop();
    }

    let mut out_lines: Vec<String> = Vec::new();
    if !before.is_empty() {
        out_lines.extend(before);
        out_lines.push(String::new());
    }
    out_lines.extend(block_lines);
    if !after.is_empty() {
        out_lines.push(String::new());
        out_lines.extend(after);
    }

    Ok(format!("{bom}{}{nl}", out_lines.join(nl)))
}

/// Copies the GUARDS.md that `init --force` is about to write over, byte for byte, to
/// GUARDS.md.bak or the next free name. `None` when the new file says the same.
fn keep_old_policy(path: &Path) -> io::Result<Option<PathBuf>> {
    let old = fs::read(path)?;
    if String::from_utf8_lossy(&old).replace("\r\n", "\n") == CANONICAL_GUARDS_MD {
        return Ok(None);
    }
    let mut copy = path.with_file_name("GUARDS.md.bak");
    let mut n = 2;
    while fs::symlink_metadata(&copy).is_ok() {
        copy = path.with_file_name(format!("GUARDS.md.bak-{n}"));
        n += 1;
    }
    fs::copy(path, &copy)?;
    Ok(Some(copy))
}

fn cmd_init(args: &[String]) -> u8 {
    let mut target_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut saw_dir = false;
    let mut force = false;
    let mut dry_run = false;
    let mut link_agents_md = false;
    let mut no_link_agents_md = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--dir" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --dir");
                return 1;
            };
            if saw_dir {
                eprintln!("Duplicate target directory specified for init");
                return 1;
            }
            target_dir = PathBuf::from(val);
            saw_dir = true;
            i += 2;
        } else if let Some(val) = a.strip_prefix("--dir=") {
            if val.is_empty() {
                eprintln!("Missing value for --dir");
                return 1;
            }
            if saw_dir {
                eprintln!("Duplicate target directory specified for init");
                return 1;
            }
            target_dir = PathBuf::from(val);
            saw_dir = true;
            i += 1;
        } else if a == "--force" {
            force = true;
            i += 1;
        } else if a == "--dry-run" {
            dry_run = true;
            i += 1;
        } else if a == "--link-agents-md" {
            link_agents_md = true;
            i += 1;
        } else if a == "--no-link-agents-md" {
            no_link_agents_md = true;
            i += 1;
        } else if !a.starts_with('-') {
            if saw_dir {
                eprintln!("Duplicate target directory specified for init");
                return 1;
            }
            target_dir = PathBuf::from(a);
            saw_dir = true;
            i += 1;
        } else {
            eprintln!("Unknown option \"{a}\" for init");
            return 1;
        }
    }

    if link_agents_md && no_link_agents_md {
        eprintln!("Conflicting flags: --link-agents-md and --no-link-agents-md cannot be combined");
        return 1;
    }

    let guards_path = target_dir.join("GUARDS.md");
    let mut guards_exists = false;
    if let Ok(meta) = fs::symlink_metadata(&guards_path) {
        if meta.file_type().is_symlink() {
            eprintln!(
                "Refusing to write through symlink destination {}",
                guards_path.display()
            );
            return 1;
        }
        guards_exists = true;
    }
    let write_guards = !guards_exists || force;

    let agents_path = target_dir.join("AGENTS.md");
    let agents_plan: Option<String> = if no_link_agents_md {
        None
    } else if let Ok(meta) = fs::symlink_metadata(&agents_path) {
        if meta.file_type().is_symlink() {
            let Ok(real_dir) = fs::canonicalize(&target_dir) else {
                eprintln!(
                    "Refusing to edit AGENTS.md symlink: failed to resolve directory {}",
                    target_dir.display()
                );
                return 1;
            };
            let Ok(real_agents) = fs::canonicalize(&agents_path) else {
                eprintln!(
                    "Refusing to edit broken AGENTS.md symlink at {}",
                    agents_path.display()
                );
                return 1;
            };
            if !real_agents.starts_with(&real_dir) || real_agents == real_dir {
                eprintln!(
                    "Refusing to edit AGENTS.md symlink escaping target directory: {}",
                    agents_path.display()
                );
                return 1;
            }
            if let Ok(rel) = real_agents.strip_prefix(&real_dir) {
                let in_git = rel.components().any(|c| c.as_os_str() == ".git");
                let is_guards = real_agents
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.eq_ignore_ascii_case("guards.md"))
                    .unwrap_or(false);
                if in_git || is_guards {
                    eprintln!(
                        "Refusing to edit AGENTS.md symlink pointing to protected target: {}",
                        agents_path.display()
                    );
                    return 1;
                }
            }
        }
        let existing = match fs::read_to_string(&agents_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("Failed to read {}: {err}", agents_path.display());
                return 1;
            }
        };
        match insert_or_update_early_fence(&existing) {
            Ok(updated) => Some(updated),
            Err(msg) => {
                eprintln!("{msg}");
                return 1;
            }
        }
    } else if link_agents_md {
        Some(format!("# AGENTS.md\n\n{AGENTS_MD_LINK_BLOCK}\n"))
    } else {
        None
    };

    if dry_run {
        if write_guards {
            println!("[dry-run] Would write {}", guards_path.display());
        } else {
            println!(
                "GUARDS.md already exists at {} (pass --force to overwrite)",
                guards_path.display()
            );
        }
        if agents_plan.is_some() {
            println!("[dry-run] Would update {}", agents_path.display());
        }
        return 0;
    }

    if let Err(err) = fs::create_dir_all(&target_dir) {
        eprintln!("Failed to create directory {}: {err}", target_dir.display());
        return 1;
    }
    if write_guards {
        let kept = if guards_exists {
            match keep_old_policy(&guards_path) {
                Ok(copy) => copy,
                Err(err) => {
                    eprintln!(
                        "Failed to keep a copy of {}, so nothing was written: {err}",
                        guards_path.display()
                    );
                    return 1;
                }
            }
        } else {
            None
        };
        if let Err(err) = fs::write(&guards_path, CANONICAL_GUARDS_MD) {
            eprintln!("Failed to write {}: {err}", guards_path.display());
            return 1;
        }
        match kept {
            Some(copy) => println!(
                "Wrote {}. The old one is kept as {}",
                guards_path.display(),
                copy.display()
            ),
            None => println!("Wrote {}", guards_path.display()),
        }
    } else {
        println!(
            "GUARDS.md already exists at {} (pass --force to overwrite)",
            guards_path.display()
        );
    }
    if let Some(agents_body) = agents_plan {
        if let Err(err) = fs::write(&agents_path, agents_body) {
            eprintln!("Failed to write {}: {err}", agents_path.display());
            return 1;
        }
        println!("Updated {}", agents_path.display());
    }
    0
}

fn cmd_check(args: &[String]) -> u8 {
    let mut target_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--json" {
            json_out = true;
            i += 1;
        } else if a == "--dir" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --dir");
                return 1;
            };
            target_dir = resolve_dir_arg(val);
            i += 2;
        } else if !a.starts_with('-') {
            target_dir = resolve_dir_arg(a);
            i += 1;
        } else {
            eprintln!("Unknown option \"{a}\" for check");
            return 1;
        }
    }

    let report = validate_policy_tree(&target_dir);
    if !json_out {
        for notice in &report.notices {
            println!("{notice}");
        }
    }
    if json_out {
        println!("{}", report.to_json_pretty());
    } else if report.ok {
        println!(
            "PASS: Verified {} GUARDS.md file(s) under {}",
            report.files_checked,
            target_dir.display()
        );
    } else {
        eprintln!(
            "FAIL: {} error(s) in GUARDS.md files under {}",
            report.errors.len(),
            target_dir.display()
        );
        for err in &report.errors {
            eprintln!("  - {err}");
        }
    }
    if report.ok {
        0
    } else {
        1
    }
}

fn load_policy_in_dir(dir: &Path) -> Result<Policy, String> {
    let guards_path = dir.join("GUARDS.md");
    if matches!(fs::symlink_metadata(&guards_path), Err(e) if e.kind() == ErrorKind::NotFound) {
        eprintln!("No GUARDS.md found. Using defaults.");
        return Ok(Policy::default());
    }
    let raw = fs::read(&guards_path)
        .map_err(|e| format!("Failed to read {}: {e}", guards_path.display()))?;
    parse_policy_bytes(&raw).map_err(|e| e.to_string())
}

fn write_stdout_handling_pipe(out: &mut io::StdoutLock<'_>, text: &str) -> Result<bool, io::Error> {
    if text.is_empty() {
        return Ok(true);
    }
    match out.write_all(text.as_bytes()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

fn cmd_stream_stdin(args: &[String], subcmd: &str, default_strip_ansi: bool) -> u8 {
    let mut target_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut strip_ansi = default_strip_ansi;
    let mut only_secrets = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--dir" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --dir");
                return 1;
            };
            target_dir = resolve_dir_arg(val);
            i += 2;
        } else if a == "--keep-ansi" && subcmd == "pipe" {
            strip_ansi = false;
            i += 1;
        } else if a == "--only-secrets" {
            only_secrets = true;
            i += 1;
        } else {
            eprintln!("Unknown option \"{a}\" for {subcmd}");
            return 1;
        }
    }

    let policy = match load_policy_in_dir(&target_dir) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Malformed GUARDS.md: {err}");
            return 2;
        }
    };

    let mut opts = StreamOptions::from_policy(&policy);
    opts.scan_options.strip_ansi = strip_ansi;
    if only_secrets {
        opts.scan_options.only_secrets = true;
    }
    let mut redactor = StreamRedactor::new(opts);

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut read_buf = [0u8; 4096];
    let mut utf8_carry: Vec<u8> = Vec::with_capacity(4);

    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("guards-md {subcmd}: stdin read error: {err}");
                return 1;
            }
        };

        utf8_carry.extend_from_slice(&read_buf[..n]);
        let mut cursor = 0usize;
        while cursor < utf8_carry.len() {
            match std::str::from_utf8(&utf8_carry[cursor..]) {
                Ok(valid) => {
                    let safe = redactor.push(valid);
                    match write_stdout_handling_pipe(&mut writer, &safe) {
                        Ok(true) => {}
                        Ok(false) => return 0,
                        Err(err) => {
                            eprintln!("guards-md {subcmd}: stdout write error: {err}");
                            return 1;
                        }
                    }
                    cursor = utf8_carry.len();
                }
                Err(utf_err) => {
                    let valid_len = utf_err.valid_up_to();
                    if valid_len > 0 {
                        let valid_slice =
                            std::str::from_utf8(&utf8_carry[cursor..cursor + valid_len])
                                .unwrap_or("");
                        let safe = redactor.push(valid_slice);
                        match write_stdout_handling_pipe(&mut writer, &safe) {
                            Ok(true) => {}
                            Ok(false) => return 0,
                            Err(err) => {
                                eprintln!("guards-md {subcmd}: stdout write error: {err}");
                                return 1;
                            }
                        }
                        cursor += valid_len;
                    }
                    if let Some(err_len) = utf_err.error_len() {
                        let safe = redactor.push("\u{FFFD}");
                        match write_stdout_handling_pipe(&mut writer, &safe) {
                            Ok(true) => {}
                            Ok(false) => return 0,
                            Err(err) => {
                                eprintln!("guards-md {subcmd}: stdout write error: {err}");
                                return 1;
                            }
                        }
                        cursor += err_len;
                    } else {
                        break;
                    }
                }
            }
        }
        if cursor > 0 {
            utf8_carry.drain(..cursor);
        }
    }

    if !utf8_carry.is_empty() {
        let lossy = String::from_utf8_lossy(&utf8_carry);
        let safe = redactor.push(&lossy);
        match write_stdout_handling_pipe(&mut writer, &safe) {
            Ok(true) => {}
            Ok(false) => return 0,
            Err(err) => {
                eprintln!("guards-md {subcmd}: stdout write error: {err}");
                return 1;
            }
        }
    }

    let tail = redactor.flush();
    match write_stdout_handling_pipe(&mut writer, &tail) {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(err) => {
            eprintln!("guards-md {subcmd}: stdout write error: {err}");
            return 1;
        }
    }
    if let Err(err) = writer.flush() {
        if err.kind() != ErrorKind::BrokenPipe {
            eprintln!("guards-md {subcmd}: stdout flush error: {err}");
            return 1;
        }
    }
    0
}

fn cmd_convert_guardrails(args: &[String]) -> u8 {
    let mut source: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut force = false;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--out" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --out");
                return 1;
            };
            out_path = Some(PathBuf::from(val));
            i += 2;
        } else if a == "--force" {
            force = true;
            i += 1;
        } else if a == "--dry-run" {
            dry_run = true;
            i += 1;
        } else if !a.starts_with('-') && source.is_none() {
            source = Some(PathBuf::from(a));
            i += 1;
        } else {
            eprintln!("Unknown option \"{a}\" for convert-guardrails");
            return 1;
        }
    }

    let Some(src_path) = source else {
        eprintln!(
            "Usage: guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--force]"
        );
        return 1;
    };
    let raw = match fs::read_to_string(&src_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Failed to read {}: {err}", src_path.display());
            return 1;
        }
    };
    let converted = match convert_guardrails(&raw) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Conversion validation failed: {err}");
            return 1;
        }
    };
    if dry_run {
        print!("{converted}");
        return 0;
    }
    let dest = out_path.unwrap_or_else(|| {
        src_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("GUARDS.md")
    });
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() {
            eprintln!(
                "Refusing to write through symlink destination {}",
                dest.display()
            );
            return 1;
        }
        if !force {
            eprintln!(
                "Refusing to overwrite existing {} without --force",
                dest.display()
            );
            return 1;
        }
    }
    if let Err(err) = fs::write(&dest, converted) {
        eprintln!("Failed to write {}: {err}", dest.display());
        return 1;
    }
    println!("Converted {} -> {}", src_path.display(), dest.display());
    0
}

fn cmd_verify_conformance(args: &[String]) -> u8 {
    let mut explicit_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--fixtures" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --fixtures");
                return 1;
            };
            explicit_path = Some(PathBuf::from(val));
            i += 2;
        } else {
            eprintln!("Unknown option \"{a}\" for verify-conformance");
            return 1;
        }
    }

    let (fixtures_label, fixtures_body) = if let Some(path) = explicit_path {
        if !path.exists() {
            eprintln!("Fixtures file not found: {}", path.display());
            return 1;
        }
        let resolved = fs::canonicalize(&path).unwrap_or(path);
        let body = match fs::read_to_string(&resolved) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("Failed to read {}: {err}", resolved.display());
                return 1;
            }
        };
        (resolved.display().to_string(), body)
    } else {
        (
            "embedded:conformance/guards-md-v1/fixtures.json".to_string(),
            EMBEDDED_FIXTURES_JSON.to_string(),
        )
    };

    let report = verify_conformance(&fixtures_body);
    if report.is_ok() {
        println!(
            "CONFORMANCE PASS: {} checks verified against {}",
            report.passed, fixtures_label
        );
        0
    } else {
        eprintln!(
            "CONFORMANCE FAIL: {}/{} checks passed against {}",
            report.passed, report.total, fixtures_label
        );
        for fail in &report.failures {
            eprintln!("  - {fail}");
        }
        1
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let code = match cmd {
        "version" | "-v" | "-V" | "--version" => {
            println!("{VERSION}");
            0
        }
        "init" => cmd_init(rest),
        "check" => cmd_check(rest),
        "redact" => cmd_stream_stdin(rest, "redact", false),
        "pipe" | "stream-redact" => cmd_stream_stdin(rest, "pipe", true),
        "convert-guardrails" => cmd_convert_guardrails(rest),
        "verify-conformance" => cmd_verify_conformance(rest),
        other => {
            eprintln!("Unknown subcommand \"{other}\"");
            1
        }
    };
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn early_fence_placement_and_migration() {
        let doc = concat!(
            "---\n",
            "title: Repo Agents\n",
            "---\n\n",
            "# Repo Agents\n\n",
            "Read GUARDS.md and keep PRs focused.\n\n",
            "## Commands\n\n",
            "- cargo test\n",
        );
        let updated = insert_or_update_early_fence(doc).unwrap();
        let expected = format!(
            concat!(
                "---\n",
                "title: Repo Agents\n",
                "---\n\n",
                "# Repo Agents\n\n",
                "Read GUARDS.md and keep PRs focused.\n\n",
                "{}\n\n",
                "## Commands\n\n",
                "- cargo test\n",
            ),
            AGENTS_MD_LINK_BLOCK
        );
        assert_eq!(updated, expected);
        let second = insert_or_update_early_fence(&updated).unwrap();
        assert_eq!(second, expected);

        // Code block containing literal fence markers must be ignored
        let code_doc = concat!(
            "# Guide\n\n",
            "```markdown\n",
            "<!-- guards-md:start -->\n",
            "example\n",
            "<!-- guards-md:end -->\n",
            "```\n",
        );
        let fenced_code = insert_or_update_early_fence(code_doc).unwrap();
        let expected_prefix = format!("# Guide\n\n{AGENTS_MD_LINK_BLOCK}\n\n```");
        assert!(fenced_code.starts_with(&expected_prefix));

        // Duplicate or malformed markers fail closed
        let dup = concat!(
            "<!-- guards-md:start -->\n<!-- guards-md:end -->\n",
            "<!-- guards-md:start -->\n<!-- guards-md:end -->\n",
        );
        assert!(insert_or_update_early_fence(dup).is_err());
        assert!(insert_or_update_early_fence("<!-- guards-md:start -->\n").is_err());

        // Legacy bottom block migrates to early position
        let legacy = concat!(
            "# Agents\n\n",
            "Short intro.\n\n",
            "## Build\n\n",
            "- cargo check\n\n",
            "<!-- guards-md:start -->\n",
            "## Guardrails\n\n",
            "Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md).\n",
            "<!-- guards-md:end -->\n",
        );
        let migrated = insert_or_update_early_fence(legacy).unwrap();
        let guard_pos = migrated.find("## Guardrails").unwrap();
        let build_pos = migrated.find("## Build").unwrap();
        assert!(guard_pos < build_pos);

        // Preserves UTF-8 BOM and CRLF line endings
        let crlf_doc = "\u{FEFF}# Agents\r\n\r\n## Rules\r\n";
        let crlf_out = insert_or_update_early_fence(crlf_doc).unwrap();
        let crlf_prefix = "\u{FEFF}# Agents\r\n\r\n<!-- guards-md:start -->\r\n";
        assert!(crlf_out.starts_with(crlf_prefix));
        assert!(!crlf_out.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn init_force_keeps_the_old_policy() {
        let tmp_name = format!("guards-md-force-test-{}", std::process::id());
        let base = env::temp_dir().join(tmp_name);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let args = to_args(&["--dir", &base.to_string_lossy(), "--force"]);
        let policy = base.join("GUARDS.md");
        for (name, old) in [
            ("GUARDS.md.bak", b"# Caf\xe9\r\n".to_vec()),
            ("GUARDS.md.bak-2", b"\xff\xfe#\x00".to_vec()),
        ] {
            fs::write(&policy, &old).unwrap();
            assert_eq!(cmd_init(&args), 0);
            assert_eq!(fs::read(base.join(name)).unwrap(), old);
        }
        // The new file over the same file leaves no third copy.
        assert_eq!(cmd_init(&args), 0);
        assert!(!base.join("GUARDS.md.bak-3").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cmd_init_flags_and_agents_md_linking() {
        let tmp_name = format!("guards-md-init-test-{}", std::process::id());
        let base = env::temp_dir().join(tmp_name);
        let _ = fs::remove_dir_all(&base);

        // 1. Bare init without existing AGENTS.md writes only GUARDS.md
        let d1 = base.join("bare");
        assert_eq!(cmd_init(&to_args(&["--dir", &d1.to_string_lossy()])), 0);
        assert!(d1.join("GUARDS.md").is_file());
        assert!(!d1.join("AGENTS.md").exists());

        // 2. --link-agents-md creates AGENTS.md when absent
        let d2 = base.join("linked");
        let d2_s = d2.to_string_lossy().into_owned();
        assert_eq!(cmd_init(&to_args(&["--dir", &d2_s, "--link-agents-md"])), 0);
        assert!(d2.join("GUARDS.md").is_file());
        let created_agents = fs::read_to_string(d2.join("AGENTS.md")).unwrap();
        assert_eq!(
            created_agents,
            format!("# AGENTS.md\n\n{AGENTS_MD_LINK_BLOCK}\n")
        );

        // 3. Bare init updates existing AGENTS.md in place unless --no-link-agents-md
        let d3 = base.join("existing");
        let d3_s = d3.to_string_lossy().into_owned();
        fs::create_dir_all(&d3).unwrap();
        let seed_agents = "# Team Guide\n\n## Testing\n";
        fs::write(d3.join("AGENTS.md"), seed_agents).unwrap();
        assert_eq!(cmd_init(&to_args(&[&d3_s, "--no-link-agents-md"])), 0);
        let untouched = fs::read_to_string(d3.join("AGENTS.md")).unwrap();
        assert!(!untouched.contains("guards-md:start"));

        assert_eq!(cmd_init(&to_args(&[&d3_s])), 0);
        let updated = fs::read_to_string(d3.join("AGENTS.md")).unwrap();
        assert!(updated.contains("<!-- guards-md:start -->"));

        // 4. --dry-run touches nothing; conflicting/unknown flags exit 1
        let d4 = base.join("dry");
        let d4_s = d4.to_string_lossy().into_owned();
        assert_eq!(cmd_init(&to_args(&["--dir", &d4_s, "--dry-run"])), 0);
        assert!(!d4.exists());
        let conflict = to_args(&["--link-agents-md", "--no-link-agents-md"]);
        assert_eq!(cmd_init(&conflict), 1);
        let dup1 = to_args(&["--dir", &d4_s, &d2_s]);
        assert_eq!(cmd_init(&dup1), 1);
        let dup2 = to_args(&["--dir", &d4_s, "--dir", &d2_s]);
        assert_eq!(cmd_init(&dup2), 1);
        assert_eq!(cmd_init(&to_args(&["--unknown-flag"])), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let d5 = base.join("sym-ok");
            fs::create_dir_all(&d5).unwrap();
            fs::write(d5.join("CLAUDE.md"), "# Claude\n").unwrap();
            symlink("CLAUDE.md", d5.join("AGENTS.md")).unwrap();
            assert_eq!(cmd_init(&to_args(&[&d5.to_string_lossy()])), 0);
            let sym_meta = fs::symlink_metadata(d5.join("AGENTS.md")).unwrap();
            assert!(sym_meta.file_type().is_symlink());
            let target_txt = fs::read_to_string(d5.join("CLAUDE.md")).unwrap();
            assert!(target_txt.contains("<!-- guards-md:start -->"));

            let outside = base.join("outside.md");
            fs::write(&outside, "# Secret\n").unwrap();
            let d6 = base.join("sym-escape");
            fs::create_dir_all(&d6).unwrap();
            symlink(&outside, d6.join("AGENTS.md")).unwrap();
            assert_eq!(cmd_init(&to_args(&[&d6.to_string_lossy()])), 1);
        }

        let _ = fs::remove_dir_all(&base);
    }
}

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use guards_md::{
    convert_guardrails, parse_policy, validate_policy_tree, verify_conformance, Policy,
    StreamOptions, StreamRedactor, CANONICAL_GUARDS_MD, EMBEDDED_FIXTURES_JSON,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        concat!(
            "guards-md v{ver} (GUARDS.md 1.0 Rust CLI)\n\n",
            "Usage:\n",
            "  guards-md init [dir] [--dir <path>] [--force]\n",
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

fn cmd_init(args: &[String]) -> u8 {
    let mut target_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--dir" {
            let Some(val) = args.get(i + 1) else {
                eprintln!("Missing value for --dir");
                return 1;
            };
            target_dir = PathBuf::from(val);
            i += 2;
        } else if a == "--force" {
            force = true;
            i += 1;
        } else if !a.starts_with('-') && i == 0 {
            target_dir = PathBuf::from(a);
            i += 1;
        } else {
            eprintln!("Unknown option \"{a}\" for init");
            return 1;
        }
    }
    if let Err(err) = fs::create_dir_all(&target_dir) {
        eprintln!("Failed to create directory {}: {err}", target_dir.display());
        return 1;
    }
    let guards_path = target_dir.join("GUARDS.md");
    if let Ok(meta) = fs::symlink_metadata(&guards_path) {
        if meta.file_type().is_symlink() {
            eprintln!(
                "Refusing to write through symlink destination {}",
                guards_path.display()
            );
            return 1;
        }
        if !force {
            println!(
                "GUARDS.md already exists at {} (pass --force to overwrite)",
                guards_path.display()
            );
            return 0;
        }
    }
    if let Err(err) = fs::write(&guards_path, CANONICAL_GUARDS_MD) {
        eprintln!("Failed to write {}: {err}", guards_path.display());
        return 1;
    }
    println!("Wrote {}", guards_path.display());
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
    if !guards_path.exists() {
        return Ok(Policy::default());
    }
    let raw = fs::read_to_string(&guards_path)
        .map_err(|e| format!("Failed to read {}: {e}", guards_path.display()))?;
    parse_policy(&raw).map_err(|e| e.to_string())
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

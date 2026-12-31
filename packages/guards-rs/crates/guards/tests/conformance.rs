use guards::{
    is_self_protected_path, match_deny_path, merge_policies, parse_policy, redact,
    redact_with_options, unescape_git_diff_path, verify_conformance, ScanOptions, StreamOptions,
    StreamRedactor, CANONICAL_GUARDS_MD, EMBEDDED_FIXTURES_JSON,
};

fn stream_all<S: AsRef<str>>(chunks: &[S], options: StreamOptions) -> String {
    let mut redactor = StreamRedactor::new(options);
    let mut out = String::new();
    for chunk in chunks {
        out.push_str(&redactor.push(chunk.as_ref()));
    }
    out.push_str(&redactor.flush());
    out
}

fn split_n_chars(text: &str, step: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(step)
        .map(|slice| slice.iter().collect())
        .collect()
}

#[test]
fn embedded_conformance_65_checks_pass() {
    let parsed: serde_json::Value =
        serde_json::from_str(EMBEDDED_FIXTURES_JSON).expect("valid embedded fixtures.json");
    assert_eq!(parsed["specVersion"], "1.0");

    let report = verify_conformance(EMBEDDED_FIXTURES_JSON);
    assert!(
        report.is_ok(),
        "conformance failures: {:?}",
        report.failures
    );
    assert_eq!(report.passed, 69);
    assert_eq!(report.total, 69);
}

#[test]
fn policy_redaction_in_one_pass_and_one_character_at_a_time() {
    fn check(settings: &str, input: &str, expected: &str) {
        let header = "---\nguards_spec: \"1.0\"\npii_redaction:\n  holdback_chars: 64\n";
        let markdown = format!("{header}  {settings}\n---\n");
        let policy = parse_policy(&markdown).expect("valid policy");
        assert_eq!(guards::redact_with_policy(input, &policy), expected);
        let chunks = split_n_chars(input, 1);
        let streamed = stream_all(&chunks, StreamOptions::from_policy(&policy));
        assert_eq!(streamed, expected);
    }

    let lists = "denylist: [\"acme-secret\", \"team_\"]\n  allowlist: [\"team_team_ok\"]";
    let sample = "ACME-secret team_team_ok bob@acme.com";
    let expected = "[CUSTOM_DENYLIST_REDACTED] team_team_ok [EMAIL]";
    check(lists, sample, expected);
    check(&format!("{lists}\n  enabled: false"), sample, sample);
    check("code_diff_immunity: false", "127.0.0.1", "[IP_ADDRESS]");
    check("categories: []", sample, sample);
    check("presets: [financial]", sample, sample);
    let unicode = "denylist: [\"🌍café-\"]\n  style: hash";
    check(unicode, "🌍CAFÉ-42", "[CUSTOM_DENYLIST_b4646830]");
    check(
        "style: hash",
        "DB_PASSWORD=WinterOrbit9472! bob@acme.com",
        "DB_PASSWORD=[PASSWORD_REDACTED] [EMAIL_e5078189]",
    );
    let iban = "BE68539007547034 USD";
    check(&format!("allowlist: [\"{iban}\"]"), iban, iban);

    let allowed = format!("team_{}", "a".repeat(130));
    let settings = format!("denylist: [\"team_\"]\n  allowlist: [\"{allowed}\"]");
    let extended = format!("{allowed}B.");
    check(&settings, &extended, "[CUSTOM_DENYLIST_REDACTED].");

    let tail = format!("-e29b-41d4-a716-446655440000{}", " ".repeat(40));
    check(
        "denylist: [\"x 550e8400\"]",
        &format!("x 550e8400{tail}"),
        &format!("[CUSTOM_DENYLIST_REDACTED]{tail}"),
    );
}

#[test]
fn canonical_policy_and_ci_end_to_end_assertions() {
    let policy = parse_policy(CANONICAL_GUARDS_MD).expect("canonical GUARDS.md parses");
    assert_eq!(policy.guards_spec, "1.0");
    assert_eq!(policy.mode, "enforce");
    assert_eq!(policy.boundaries.tool_call, "block_secrets");

    assert!(match_deny_path(
        ".env.production",
        &policy.pii_redaction.deny_paths
    ));
    assert!(match_deny_path(
        ".ENV.production",
        &policy.pii_redaction.deny_paths
    ));
    assert!(!match_deny_path(
        "src/index.ts",
        &policy.pii_redaction.deny_paths
    ));

    assert_eq!(redact("Wire BE68539007547034 USD"), "Wire [IBAN] USD");
    assert_eq!(
        redact("Account BE68 5390 0754 7034 EUR"),
        "Account [IBAN] EUR"
    );
    assert_eq!(
        redact("Mail alice@company.rs and bob@firm.py"),
        "Mail [EMAIL] and [EMAIL]"
    );

    let key = concat!("sk-", "proj-", "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m");
    let sha = "a571293084dc9f7e8348b866c89e089e6fd2aef1";
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let raw = format!("commit {sha}\nreq={uuid}\nOPENAI_API_KEY={key}\n");
    let chunks = split_n_chars(&raw, 4);
    let out = stream_all(&chunks, StreamOptions::from_policy(&policy));
    assert!(out.contains("[OPENAI_KEY_REDACTED]"), "output was: {out}");
    assert!(!out.contains(&key[..12]), "leaked prefix in: {out}");
    assert!(out.contains(sha), "missing sha in: {out}");
    assert!(out.contains(uuid), "missing uuid in: {out}");
}

#[test]
fn unicode_scalar_window_and_cjk_stream_safety() {
    let cjk_opts = StreamOptions {
        holdback_chars: 64,
        ..StreamOptions::default()
    };
    let mut cjk_proc = StreamRedactor::new(cjk_opts);
    let long_cjk = "漢".repeat(300);
    let emitted = cjk_proc.push(&long_cjk);
    assert!(
        emitted.chars().count() >= 200,
        "CJK stream stalled: {} chars",
        emitted.chars().count()
    );
    let rest = cjk_proc.flush();
    assert_eq!(emitted.chars().count() + rest.chars().count(), 300);

    let key = concat!("sk-", "proj-", "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m");
    let unicode_payload = format!("🔐 café 漢字 token={key} 🚀 done");
    let expected = "🔐 café 漢字 token=[OPENAI_KEY_REDACTED] 🚀 done";
    assert_eq!(redact(&unicode_payload), expected);
    for step in [1usize, 2, 3, 5, 11] {
        let chunks = split_n_chars(&unicode_payload, step);
        assert_eq!(stream_all(&chunks, StreamOptions::default()), expected);
    }
}

#[test]
fn pem_uri_jwt_and_denylist_drain_modes() {
    let pem_begin = concat!("-----", "BEGIN PRIVATE KEY", "-----");
    let pem_end = concat!("-----", "END PRIVATE KEY", "-----");
    let following_key = format!("{}{}", concat!("sk-", "proj-"), "B".repeat(24));
    let body_a = "A".repeat(4096);

    let chunks = vec![
        format!("x{pem_begin}\n{body_a}"),
        format!("{pem_end}{following_key} "),
    ];
    assert_eq!(
        stream_all(&chunks, StreamOptions::default()),
        "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] "
    );

    let split_footer = vec![
        format!("x{pem_begin}\n{body_a}"),
        pem_end.to_string(),
        format!("{following_key} "),
    ];
    assert_eq!(
        stream_all(&split_footer, StreamOptions::default()),
        "x[PEM_PRIVATE_KEY_REDACTED][OPENAI_KEY_REDACTED] "
    );

    let small_opts = StreamOptions {
        holdback_chars: 32,
        max_token_chars: 64,
        ..StreamOptions::default()
    };

    let uri_chunks = vec![
        format!("postgres://u:{}", "A".repeat(80)),
        format!(";{}@db/app ", "B".repeat(20)),
    ];
    assert_eq!(
        stream_all(&uri_chunks, small_opts.clone()),
        "[DATABASE_URI_REDACTED] "
    );

    let jwt_chunks = vec![
        format!("eyJhbGciOiJIUzI1NiJ9.{}", "a".repeat(80)),
        ";next=ok".to_string(),
    ];
    assert_eq!(
        stream_all(&jwt_chunks, small_opts),
        "[JWT_BEARER_REDACTED];next=ok"
    );

    let oversized_corp = format!("corp_{}", "A".repeat(80));
    let dl_scan = ScanOptions {
        denylist: vec!["corp_".to_string()],
        ..ScanOptions::default()
    };
    assert_eq!(
        redact_with_options(&oversized_corp, &dl_scan),
        "[CUSTOM_DENYLIST_REDACTED]"
    );

    let framed = format!("pre {oversized_corp} post");
    let chunks5 = split_n_chars(&framed, 5);
    let dl_stream = StreamOptions {
        holdback_chars: 32,
        max_token_chars: 64,
        scan_options: dl_scan,
        ..StreamOptions::default()
    };
    let streamed_corp = stream_all(&chunks5, dl_stream);
    assert_eq!(streamed_corp, "pre [CUSTOM_DENYLIST_REDACTED] post");
}

#[test]
fn widened_secret_formats_and_styles_and_strict_parser() {
    let samples: Vec<(String, &str)> = vec![
        (
            format!("aws_secret_access_key = {}", "q7Zr".repeat(10)),
            "[AWS_KEY_REDACTED]",
        ),
        (
            format!("\"SecretAccessKey\": \"{}\"", "k9Lm".repeat(10)),
            "[AWS_KEY_REDACTED]",
        ),
        (
            format!("AWS_SESSION_TOKEN={}", "S8nP".repeat(95)),
            "[AWS_KEY_REDACTED]",
        ),
        (
            format!(
                "CLAUDE_CODE_OAUTH_TOKEN={}{}",
                concat!("sk-ant-", "oat01-"),
                "aB3d".repeat(24)
            ),
            "[ANTHROPIC_KEY_REDACTED]",
        ),
        (
            format!("GITLAB_TOKEN=glpat-{}", "Xy7K".repeat(6)),
            "[API_KEY_REDACTED]",
        ),
        (
            format!("GOOGLE_SECRET=GOCSPX-{}", "mN4p".repeat(7)),
            "[API_KEY_REDACTED]",
        ),
        (
            format!("XAI_KEY=xai-{}", "rT8v".repeat(20)),
            "[API_KEY_REDACTED]",
        ),
        (
            format!("GROQ_KEY=gsk_{}", "wZ2k".repeat(13)),
            "[API_KEY_REDACTED]",
        ),
        (
            format!(
                "https://hooks.slack.com/services/T12345678/B87654321/{}",
                "AbCdEf12".repeat(3)
            ),
            "[SLACK_TOKEN_REDACTED]",
        ),
        (
            "POSTGRES_PASSWORD=correct-horse-battery-staple".to_string(),
            "[PASSWORD_REDACTED]",
        ),
        (
            "DB_PASSWORD=Tr0ub4dor&3!xK#9pLq$2".to_string(),
            "[PASSWORD_REDACTED]",
        ),
        (
            format!("apiKey: \"{}\"", "Zy9X".repeat(10)),
            "[ENV_SECRET_ASSIGNMENT_REDACTED]",
        ),
        (
            format!("\"client_secret\": \"{}\"", "Lm4N".repeat(10)),
            "[ENV_SECRET_ASSIGNMENT_REDACTED]",
        ),
        (
            format!("AccountKey={}==", "Pq7R".repeat(21)),
            "[ENV_SECRET_ASSIGNMENT_REDACTED]",
        ),
        (
            format!("Authorization: Basic {}==", "Uv5W".repeat(10)),
            "[API_KEY_REDACTED]",
        ),
        (
            format!(
                "git clone https://deploy:{}@git.internal.corp/repo.git",
                "Gh6J".repeat(5)
            ),
            "[DATABASE_URI_REDACTED]",
        ),
        ("SSN: 412889341".to_string(), "[SSN]"),
    ];

    for (raw_line, expected_tag) in samples {
        let full = format!("Config line:\n{raw_line}\nEnd.\n");
        let one_pass = redact(&full);
        assert!(
            one_pass.contains(expected_tag),
            "missing {expected_tag} in {one_pass}"
        );
        let chunks16 = split_n_chars(&full, 16);
        let streamed = stream_all(&chunks16, StreamOptions::default());
        assert_eq!(streamed, one_pass);
    }

    let idx_opts = ScanOptions {
        style: "indexed-placeholder".to_string(),
        ..ScanOptions::default()
    };
    assert_eq!(
        redact_with_options("Reach alice@company.org and bob@company.org", &idx_opts),
        "Reach [EMAIL_1] and [EMAIL_2]"
    );

    let mask_opts = ScanOptions {
        style: "mask".to_string(),
        ..ScanOptions::default()
    };
    assert_eq!(
        redact_with_options("Email alice@company.org", &mask_opts),
        "Email ali***"
    );

    let schema_doc = concat!(
        "---\n",
        "\"$schema\": \"https://www.guards.md/schemas/guards.policy.schema.json\"\n",
        "guards_spec: \"1.0\"\n",
        "mode: enforce\n",
        "---\n",
    );
    assert!(parse_policy(schema_doc).is_ok());
    assert!(parse_policy("---\n$schema: 123\nguards_spec: \"1.0\"\n---\n").is_err());
    let bad_bool_doc = "---\nguards_spec: \"1.0\"\nallow_subdir_relax: \"true\"\n---\n";
    assert!(parse_policy(bad_bool_doc).is_err());

    let misindented_list = concat!(
        "---\n",
        "guards_spec: \"1.0\"\n",
        "pii_redaction:\n",
        "  presets:\n",
        "- secrets\n",
        "---\n",
    );
    assert!(parse_policy(misindented_list).is_err());

    let parent =
        parse_policy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: block_secrets\n---\n")
            .expect("valid parent");
    let child = parse_policy("---\nguards_spec: \"1.0\"\nboundaries:\n  tool_call: redact\n---\n")
        .expect("valid child");
    assert_eq!(
        merge_policies(&parent, &child).boundaries.tool_call,
        "block"
    );

    let oversized_dl = format!(
        concat!(
            "---\nguards_spec: \"1.0\"\npii_redaction:\n",
            "  max_token_chars: 64\n  denylist: [\"{}\"]\n---\n"
        ),
        "Z".repeat(80)
    );
    assert!(parse_policy(&oversized_dl).is_err());

    assert_eq!(
        unescape_git_diff_path("\"caf\\303\\251/data.txt\"", false),
        "café/data.txt"
    );
    assert!(is_self_protected_path(
        "/workspace/app/.claude/settings.json",
        "/workspace/app"
    ));
    assert!(!is_self_protected_path(
        ".claude/worktrees/feat-a/src/app.ts",
        ""
    ));
    assert!(is_self_protected_path(
        ".claude/worktrees/feat-a/GUARDS.md",
        ""
    ));

    let bad_json_report = verify_conformance("{\"bad\":\"\\u\u{00e9}\u{20ac}\"}");
    assert!(!bad_json_report.is_ok());

    let huge_pem = format!(
        "{}\n{}\n{}",
        concat!("-----", "BEGIN PRIVATE KEY", "-----"),
        "M".repeat(20_000),
        concat!("-----", "END PRIVATE KEY", "-----")
    );
    assert_eq!(redact(&huge_pem), "[PEM_PRIVATE_KEY_REDACTED]");

    let small_http = StreamOptions {
        holdback_chars: 32,
        max_token_chars: 64,
        ..StreamOptions::default()
    };
    let http_cred_chunks = vec![
        format!("https://deploy:{}", "P".repeat(80)),
        "@git.internal.corp/repo.git ok".to_string(),
    ];
    assert_eq!(
        stream_all(&http_cred_chunks, small_http),
        "[DATABASE_URI_REDACTED] ok"
    );
}

#[test]
fn password_detector_positive_negative_and_streaming() {
    assert_eq!(guards::SECRET_PII_CATEGORIES.len(), 19);
    let total_cats = guards::SECRET_PII_CATEGORIES.len()
        + guards::FINANCIAL_PII_CATEGORIES.len()
        + guards::CLINICAL_PII_CATEGORIES.len()
        + guards::PERSONAL_PII_CATEGORIES.len();
    assert_eq!(total_cats, 36);

    let positives: &[(&str, &str)] = &[
        (
            "POSTGRES_PASSWORD=Tr0ub4dor&3!Prod99",
            "POSTGRES_PASSWORD=[PASSWORD_REDACTED]",
        ),
        (
            "\"dbPassword\": \"CorrectHorseBattery99!\"",
            "\"dbPassword\": \"[PASSWORD_REDACTED]\"",
        ),
        (
            "user-password: 'Winter2026!Pass'",
            "user-password: '[PASSWORD_REDACTED]'",
        ),
        (
            "auth.passphrase = \"Hunter2Passphrase99!\"",
            "auth.passphrase = \"[PASSWORD_REDACTED]\"",
        ),
        (
            "password := \"GoServicePass99!\"",
            "password := \"[PASSWORD_REDACTED]\"",
        ),
        (
            "db_pwd = \"PgPoolSecret99!\"",
            "db_pwd = \"[PASSWORD_REDACTED]\"",
        ),
        ("dbPwd: PgPoolSecret99!", "dbPwd: [PASSWORD_REDACTED]"),
        (
            "cli --password=Winter2026!Pass --verbose",
            "cli --password=[PASSWORD_REDACTED] --verbose",
        ),
        (
            "cli --passphrase \"Winter2026!Pass\" ok",
            "cli --passphrase \"[PASSWORD_REDACTED]\" ok",
        ),
        (
            "mysql -u admin -pMySqlRoot99! app_db",
            "mysql -u admin -p[PASSWORD_REDACTED] app_db",
        ),
        (
            "mysqldump -h localhost -p\"DumpPass99!\" > out.sql",
            "mysqldump -h localhost -p\"[PASSWORD_REDACTED]\" > out.sql",
        ),
        (
            "https://api.internal/login?password=UrlQueryPass88!&next=/app",
            "https://api.internal/login?password=[PASSWORD_REDACTED]&next=/app",
        ),
        (
            "https://api.internal/cb?u=1&pwd=UrlQueryPass88!#done",
            "https://api.internal/cb?u=1&pwd=[PASSWORD_REDACTED]#done",
        ),
        (
            "password=\"abcdefgh SECRET_TAIL\"",
            "password=\"[PASSWORD_REDACTED]\"",
        ),
        (
            "passphrase: \"correct horse battery staple\"",
            "passphrase: \"[PASSWORD_REDACTED]\"",
        ),
        (
            "cli --password \"correct12 horse battery staple\" --ok",
            "cli --password \"[PASSWORD_REDACTED]\" --ok",
        ),
        (
            "DB_PASSWORD=prod.db.secret.2024",
            "DB_PASSWORD=[PASSWORD_REDACTED]",
        ),
        (
            "DB_PASSWORD=new-Prod-Secret-2024",
            "DB_PASSWORD=[PASSWORD_REDACTED]",
        ),
        (
            "password=\"null-safe-pass-2026\"",
            "password=\"[PASSWORD_REDACTED]\"",
        ),
    ];

    for &(input, expected) in positives {
        assert_eq!(redact(input), expected, "input={input}");
        let chunks = split_n_chars(input, 3);
        assert_eq!(
            stream_all(&chunks, StreamOptions::default()),
            expected,
            "stream input={input}"
        );
    }

    let overlong_url = format!("https://api.internal/login?password={}", "A".repeat(140));
    let negatives: Vec<String> = vec![
        "PWD=/srv/app/current".to_string(),
        "OLDPWD=/srv/app/prev".to_string(),
        "db_pwd = \"/var/lib/postgresql/data\"".to_string(),
        "pwd = \"./local/workdir\"".to_string(),
        "mkdir -p dist/assets/icons".to_string(),
        "docker run -p 8080:8080 nginx".to_string(),
        "mysql -h db.internal -P3306456789".to_string(),
        "password = \"YOUR_PASSWORD\"".to_string(),
        "password = \"<password>\"".to_string(),
        "password = \"{password}\"".to_string(),
        "password = \"[PASSWORD_REDACTED]\"".to_string(),
        "password = \"$DB_PASSWORD\"".to_string(),
        "password = \"%DB_PASSWORD%\"".to_string(),
        "password = \"op://prod/db/password\"".to_string(),
        "password = \"************\"".to_string(),
        "password = \"••••••••••••\"".to_string(),
        "password = confirmPassword".to_string(),
        "password := os.Getenv(\"DB_PASS\")".to_string(),
        "password = std::env::var".to_string(),
        "if password === confirmPassword {".to_string(),
        "mypassword = \"SuperSecret99!\"".to_string(),
        "foo-pwd = \"SuperSecret99!\"".to_string(),
        overlong_url,
    ];

    for neg in &negatives {
        assert_eq!(redact(neg), *neg, "unexpected redaction on: {neg}");
    }

    let small_pwd_opts = StreamOptions {
        holdback_chars: 32,
        max_token_chars: 64,
        ..StreamOptions::default()
    };
    let oversized_pwd = vec![
        format!("DB_PASSWORD=Tr0ub4dor(1)[2]{}", "Z".repeat(70)),
        " next=ok".to_string(),
    ];
    assert_eq!(
        stream_all(&oversized_pwd, small_pwd_opts.clone()),
        "DB_PASSWORD=[PASSWORD_REDACTED] next=ok"
    );

    let oversized_url = vec![
        format!("https://api.internal/login?password={}", "A".repeat(80)),
        format!("{}&next=ok", "B".repeat(20)),
    ];
    let got_url = stream_all(&oversized_url, small_pwd_opts.clone());
    let want_url = "https://api.internal/login?password=[PASSWORD_REDACTED]&next=ok";
    assert_eq!(got_url, want_url);

    let oversized_quoted = vec![
        format!("json \"dbPassword\": \"{}", "P ".repeat(45)),
        "\" ok".to_string(),
    ];
    let got_quoted = stream_all(&oversized_quoted, small_pwd_opts);
    let want_quoted = "json \"dbPassword\": \"[PASSWORD_REDACTED]\" ok";
    assert_eq!(got_quoted, want_quoted);

    let legacy_doc = concat!(
        "---\nguards_spec: \"1.0\"\npii_redaction:\n",
        "  categories: [\"ENV_SECRET_ASSIGNMENT\"]\n---\n"
    );
    let legacy_pol = parse_policy(legacy_doc).expect("valid legacy policy");
    let legacy_scan = ScanOptions::from_policy(&legacy_pol);
    let got_legacy = redact_with_options("DB_PASSWORD=prod.db.secret.2024", &legacy_scan);
    assert_eq!(got_legacy, "DB_PASSWORD=[PASSWORD_REDACTED]");
    let legacy_chunks = split_n_chars("DB_PASSWORD=prod.db.secret.2024", 3);
    let legacy_stream = StreamOptions::from_policy(&legacy_pol);
    let got_legacy_stream = stream_all(&legacy_chunks, legacy_stream);
    assert_eq!(got_legacy_stream, "DB_PASSWORD=[PASSWORD_REDACTED]");
}

#[test]
fn actions_parsing_validation_and_monotonic_merge() {
    assert_eq!(guards::BUILTIN_ACTION_NAMES.len(), 7);

    let default_pol = parse_policy("---\nguards_spec: \"1.0\"\n---\n").unwrap();
    assert!(default_pol.actions.is_empty());

    let empty_pol = parse_policy("---\nguards_spec: \"1.0\"\nactions: {}\n---\n").unwrap();
    assert!(empty_pol.actions.is_empty());

    let valid_md = concat!(
        "---\n",
        "guards_spec: \"1.0\"\n",
        "actions:\n",
        "  send_email: ask\n",
        "  send_message: ask\n",
        "  post_public: deny\n",
        "  deploy:\n",
        "    decision: ask\n",
        "    commands:\n",
        "      - \"vercel --prod*\"\n",
        "  publish_package:\n",
        "    decision: deny\n",
        "  spend_money:\n",
        "    decision: ask\n",
        "    tools: [\"stripe.create_*\"]\n",
        "    review: [\"amount\", \"currency\"]\n",
        "  delete_data: deny\n",
        "  rotate_keys:\n",
        "    decision: ask\n",
        "    tools:\n",
        "      - \"kms.rotate_*\"\n",
        "    commands: [\"vault key rotate*\"]\n",
        "---\n",
    );
    let parsed = parse_policy(valid_md).expect("valid actions policy");
    assert_eq!(parsed.actions["send_email"].decision, "ask");
    assert_eq!(parsed.actions["delete_data"].decision, "deny");
    assert_eq!(parsed.actions["rotate_keys"].tools, vec!["kms.rotate_*"]);
    assert_eq!(
        parsed.actions["rotate_keys"].commands,
        vec!["vault key rotate*"]
    );

    let invalid_cases = [
        "---\nguards_spec: \"1.0\"\nactions:\n  send_email: allow\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: allow\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  send_emial: ask\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  send_email: {}\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    extra: [\"x\"]\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  constructor: ask\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  send_email:\n    decision: ask\n    __proto__: [\"x\"]\n---\n",
        "---\nguards_spec: \"1.0\"\nactions:\n  rotate_keys:\n    decision: ask\n    tools: [\"   \"]\n---\n",
    ];
    for md in invalid_cases {
        assert!(parse_policy(md).is_err(), "expected error for:\n{md}");
    }

    let parent = parse_policy(concat!(
        "---\n",
        "guards_spec: \"1.0\"\n",
        "actions:\n",
        "  send_email: ask\n",
        "  spend_money: deny\n",
        "  rotate_keys:\n",
        "    decision: ask\n",
        "    tools: [\"kms.rotate_*\"]\n",
        "    review: [\"key_id\"]\n",
        "---\n",
    ))
    .unwrap();
    let child = parse_policy(concat!(
        "---\n",
        "guards_spec: \"1.0\"\n",
        "actions:\n",
        "  send_email: deny\n",
        "  spend_money: ask\n",
        "  deploy: ask\n",
        "  rotate_keys:\n",
        "    decision: deny\n",
        "    tools: [\"kms.rotate_*\", \"vault.rotate_*\"]\n",
        "    commands: [\"vault key rotate*\"]\n",
        "    review: [\"key_id\", \"reason\"]\n",
        "---\n",
    ))
    .unwrap();
    let merged = guards::merge_policies(&parent, &child);
    assert_eq!(merged.actions["send_email"].decision, "deny");
    assert_eq!(merged.actions["spend_money"].decision, "deny");
    assert_eq!(merged.actions["deploy"].decision, "ask");
    let rk = &merged.actions["rotate_keys"];
    assert_eq!(rk.decision, "deny");
    assert_eq!(rk.tools, vec!["kms.rotate_*", "vault.rotate_*"]);
    assert_eq!(rk.commands, vec!["vault key rotate*"]);
    assert_eq!(rk.review, vec!["key_id", "reason"]);
}

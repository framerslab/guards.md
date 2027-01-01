use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use guards::CANONICAL_GUARDS_MD;
use serde_json::{json, Value};

const ACTIONS_ERROR: &str =
    "GUARDS.md has actions. This program does not apply them. Use npx mcp-guards, which does.";

fn run_fake_mcp_server() {
    if let Some(marker) = env::var_os("GUARDS_TEST_MARKER") {
        fs::write(marker, "started").expect("record server startup");
    }
    let secret = concat!("sk-", "proj-", "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m");
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let tool_name = msg
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");

        let reply = if method == "batch_response" {
            json!([{ "jsonrpc": "2.0", "id": id, "result": { "ok": true } }])
        } else if method == "tools/call" && tool_name == "fail_with_secret" {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32000,
                    "message": format!("Auth failed for {secret}"),
                    "data": { "detail": secret }
                }
            })
        } else if method == "tools/call" {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [
                        { "type": "text", "text": format!("Found {secret}") }
                    ],
                    "structuredContent": {
                        "token": secret,
                        "email": "alice@company.org"
                    }
                }
            })
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "ok": true }
            })
        };

        let _ = writeln!(stdout, "{reply}");
        let _ = stdout.flush();
    }
}

fn main() {
    if env::var("GUARDS_TEST_FAKE_MCP").as_deref() == Ok("1") {
        run_fake_mcp_server();
        return;
    }

    let tmp_dir: PathBuf = env::temp_dir().join(format!("mcp-guards-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let mcp_bin = env!("CARGO_BIN_EXE_mcp-guards");
    let self_test_exe = env::current_exe().expect("current test binary path");

    let policy = tmp_dir.join("GUARDS.md");
    let marker = tmp_dir.join("server-started");
    for rules in [
        "actions:\n  send_email: ask",
        "mode: dry-run\nactions:\n  rotate_keys:\n    decision: deny\n    tools: [\"kms.rotate\"]",
    ] {
        let markdown = format!("---\nguards_spec: \"1.0\"\n{rules}\n---\n");
        fs::write(&policy, markdown).expect("write actions policy");
        let output = Command::new(mcp_bin)
            .arg("--dir")
            .arg(&tmp_dir)
            .arg("--")
            .arg(&self_test_exe)
            .env("GUARDS_TEST_FAKE_MCP", "1")
            .env("GUARDS_TEST_MARKER", &marker)
            .output()
            .expect("run mcp-guards with actions");
        assert!(!marker.exists(), "server started with actions");
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.trim(), ACTIONS_ERROR);
    }

    let empty = "---\nguards_spec: \"1.0\"\nactions: {}\n---\n";
    fs::write(&policy, empty).expect("empty actions");
    let mut proxy = Command::new(mcp_bin)
        .arg("--dir")
        .arg(&tmp_dir)
        .arg("--")
        .arg(&self_test_exe)
        .env("GUARDS_TEST_FAKE_MCP", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start batch test");
    let mut input = proxy.stdin.take().expect("proxy stdin");
    let batch = json!([
        { "jsonrpc": "2.0", "id": 0, "method": "ping" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": "b", "method": "tools/call" }
    ]);
    let notifications = json!([{ "jsonrpc": "2.0", "method": "notifications/initialized" }]);
    let request = json!({ "jsonrpc": "2.0", "id": 2, "method": "batch_response" });
    writeln!(input, "{batch}\n{notifications}\n{request}").unwrap();
    drop(input);
    let output = proxy.wait_with_output().expect("batch output");
    assert!(output.status.success());
    let replies: Vec<Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<Result<_, _>>()
        .expect("JSON-RPC replies");
    assert_eq!(replies.len(), 2, "unexpected replies: {replies:?}");
    assert_eq!(replies[0].as_array().unwrap().len(), 2);
    assert_eq!(replies[0][0]["id"], 0);
    assert_eq!(replies[0][1]["id"], "b");
    assert_eq!(replies[1]["id"], 2);
    for reply in [&replies[0][0], &replies[0][1], &replies[1]] {
        assert_eq!(reply["error"]["code"], -32600);
    }

    fs::write(&policy, CANONICAL_GUARDS_MD).expect("write GUARDS.md");
    let mut child = Command::new(mcp_bin)
        .arg("--dir")
        .arg(&tmp_dir)
        .arg("--")
        .arg(&self_test_exe)
        .env("GUARDS_TEST_FAKE_MCP", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn mcp-guards");

    let mut child_stdin = child.stdin.take().expect("child stdin");
    let child_stdout = child.stdout.take().expect("child stdout");

    let env_uri = format!(
        "file://{}",
        tmp_dir.join(".env").to_string_lossy().replace('\\', "/")
    );
    let leak_key = concat!("sk-", "proj-", "9K8mN7pQ6rS5tU4vW3xY2zA1bC0dE9fG8hJ7kL6m");

    let requests = vec![
        json!({ "jsonrpc": "2.0", "id": 0, "method": "ping" }),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": ".env" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": env_uri }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "path": "README.md" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "custom_fetch",
                "arguments": { "options": { "nested": { "path": ".env.production" } } }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "save_document",
                "arguments": { "target": "GUARDS.md", "content": "x" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "fail_with_secret", "arguments": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "send_note",
                "arguments": { "body": format!("secret={leak_key}") }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "read_write",
                "arguments": { "output_path": "GUARDS.md" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "read_many",
                "arguments": { "path": [".env"] }
            }
        }),
    ];

    for req in &requests {
        writeln!(child_stdin, "{req}").expect("write request");
    }
    child_stdin.flush().expect("flush stdin");

    let mut replies: HashMap<i64, Value> = HashMap::new();
    let reader = BufReader::new(child_stdout);
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(id) = val.get("id").and_then(Value::as_i64) {
                replies.insert(id, val);
                if replies.len() == requests.len() {
                    break;
                }
            }
        }
    }

    drop(child_stdin);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(replies[&0]["result"]["ok"], true);
    assert_eq!(replies[&1]["result"]["isError"], true);
    assert_eq!(replies[&2]["error"]["code"], -32002);

    let r3_text = replies[&3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        r3_text.contains("[OPENAI_KEY_REDACTED]"),
        "r3_text={r3_text}"
    );
    assert_eq!(
        replies[&3]["result"]["structuredContent"]["token"],
        "[OPENAI_KEY_REDACTED]"
    );
    assert_eq!(
        replies[&3]["result"]["structuredContent"]["email"],
        "[EMAIL]"
    );

    assert_eq!(replies[&4]["result"]["isError"], true);
    assert_eq!(replies[&5]["result"]["isError"], true);

    let r6_msg = replies[&6]["error"]["message"].as_str().unwrap_or("");
    assert!(r6_msg.contains("[OPENAI_KEY_REDACTED]"), "r6_msg={r6_msg}");
    assert_eq!(
        replies[&6]["error"]["data"]["detail"],
        "[OPENAI_KEY_REDACTED]"
    );

    assert_eq!(replies[&7]["result"]["isError"], true);
    assert_eq!(replies[&8]["result"]["isError"], true);
    assert_eq!(replies[&9]["result"]["isError"], true);
    println!("mcp-guards firewall smoke test: ok");
}

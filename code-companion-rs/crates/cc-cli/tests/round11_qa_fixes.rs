use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;

use serde_json::{json, Value};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_code-companion")
}

struct StdioMcpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl StdioMcpClient {
    fn spawn(root: &Path, config_dir: &Path, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(bin_path());
        cmd.arg("--transport")
            .arg("stdio")
            .arg("--root")
            .arg(root)
            .args(extra_args)
            .env("CODE_COMPANION_CONFIG_DIR", config_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn code-companion stdio");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = client.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "round11-qa-test", "version": "0.1.0" }
            }),
        );
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        client.notify("notifications/initialized", json!({}));
        client
    }

    fn send(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }));
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line).expect("read stdout line");
            assert!(n > 0, "MCP server closed stdout unexpectedly");
            let val: Value = serde_json::from_str(&line).expect("valid json-rpc response");
            if val.get("id").and_then(Value::as_u64) == Some(id) {
                return val;
            }
        }
    }

    fn list_tools(&mut self) -> Vec<Value> {
        let resp = self.request("tools/list", json!({}));
        resp["result"]["tools"].as_array().cloned().unwrap()
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (String, bool) {
        let resp = self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        );
        let result = &resp["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        (text, is_error)
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_local_html_server(html_body: &'static str) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
    let addr = listener.local_addr().unwrap();
    let url = format!("http://127.0.0.1:{}/", addr.port());
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req = Vec::with_capacity(2048);
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        req.extend_from_slice(&chunk[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") || req.len() >= 16_384 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if req.is_empty() {
                return;
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html_body.len(),
                html_body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (url, handle)
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("run git");
        assert!(st.success(), "git {args:?} failed");
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "QA Tester"]);
    run(&["config", "user.email", "qa@example.com"]);
}

fn assert_schema_portable(val: &Value, path: &str) {
    match val {
        Value::Object(map) => {
            assert!(!map.contains_key("$schema"), "{path}: contains $schema");
            if let Some(t) = map.get("type") {
                assert!(!t.is_array(), "{path}: contains union type array {t}");
            }
            if let Some(fmt) = map.get("format").and_then(Value::as_str) {
                assert!(
                    !matches!(
                        fmt,
                        "uint"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "usize"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "isize"
                    ),
                    "{path}: contains non-standard format '{fmt}'"
                );
            }
            for key in ["anyOf", "oneOf"] {
                if let Some(Value::Array(branches)) = map.get(key) {
                    assert!(
                        !branches.iter().any(|b| {
                            b.get("type").and_then(Value::as_str) == Some("null")
                        }),
                        "{path}: contains nullable {key}"
                    );
                }
            }
            for (k, v) in map {
                assert_schema_portable(v, &format!("{path}.{k}"));
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                assert_schema_portable(item, &format!("{path}[{idx}]"));
            }
        }
        _ => {}
    }
}

#[test]
fn fetch_web_page_honors_allow_localhost_and_sets_is_error() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    // Without --allow-localhost: blocked with isError=true
    let (blocked_url, blocked_srv) = spawn_local_html_server(
        "<html><head><title>Local</title></head><body><main><p>LOCAL_FETCH_OK_MARKER_0123456789abcdefghijklmnopqrstuvwxyz</p></main></body></html>",
    );
    {
        let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);
        let (msg, is_err) = client.call_tool("fetch_web_page", json!({ "url": blocked_url }));
        assert!(is_err, "expected isError=true on Security Block, got: {msg}");
        assert!(msg.contains("Security Block"), "expected Security Block, got: {msg}");
    }
    // Note: blocked_srv waits for one accept; connect once or drop listener cleanly by making a dummy client connect.
    let _ = std::net::TcpStream::connect(blocked_url.trim_start_matches("http://").trim_end_matches('/'));
    let _ = blocked_srv.join();

    // With --allow-localhost: succeeds with isError=false and page content
    let (ok_url, ok_srv) = spawn_local_html_server(
        "<html><head><title>Local</title></head><body><main><p>LOCAL_FETCH_OK_MARKER_0123456789abcdefghijklmnopqrstuvwxyz</p></main></body></html>",
    );
    {
        let mut client = StdioMcpClient::spawn(
            ws.path(),
            cfg.path(),
            &["--tool-profile", "full", "--allow-localhost"],
        );
        let (msg, is_err) = client.call_tool("fetch_web_page", json!({ "url": ok_url }));
        assert!(!is_err, "expected fetch_web_page to honor --allow-localhost, got error: {msg}");
        assert!(
            msg.contains("LOCAL_FETCH_OK_MARKER"),
            "expected body marker in output, got: {msg}"
        );
    }
    let _ = ok_srv.join();
}

#[test]
fn is_error_consistency_unknown_tool_and_strict_validation() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());
    std::fs::write(
        ws.path().join("sample.py"),
        "def alpha():\n    return 1\n\ndef beta():\n    return 1\n",
    )
    .unwrap();
    let _ = Command::new("git")
        .args(["add", "sample.py"])
        .current_dir(ws.path())
        .status();
    let _ = Command::new("git")
        .args(["commit", "-q", "-m", "initial"])
        .current_dir(ws.path())
        .status();
    // Leave only an untracked file to verify get_workspace_summary separates untracked vs modified.
    std::fs::write(ws.path().join("untracked_note.txt"), "hello\n").unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);

    // Unknown tool name -> clear Unknown tool message (not Security Block / profile error)
    let (msg, is_err) = client.call_tool("no_such_tool", json!({}));
    assert!(is_err);
    assert!(msg.contains("Unknown tool"), "unexpected unknown tool msg: {msg}");
    assert!(!msg.contains("Security Block"), "unexpected Security Block: {msg}");

    // Strict validation errors
    let (msg, is_err) = client.call_tool(
        "custom_fetch_page",
        json!({ "url": "https://example.com", "output_format": "xml" }),
    );
    assert!(is_err);
    assert!(msg.contains("Invalid output_format"), "unexpected msg: {msg}");

    let (msg, is_err) = client.call_tool(
        "web_search",
        json!({ "query": "rust", "search_type": "bogus" }),
    );
    assert!(is_err);
    assert!(msg.contains("Invalid search_type"), "unexpected msg: {msg}");

    let (msg, is_err) = client.call_tool(
        "search_code",
        json!({ "query": "alpha", "max_results": 0 }),
    );
    assert!(is_err);
    assert!(msg.contains("max_results"), "unexpected msg: {msg}");

    // Consistent isError: true across tool failures
    for (tool, args) in [
        ("list_project_files", json!({ "directory": "does_not_exist" })),
        ("get_code_outline", json!({ "file_path": "missing.py" })),
        ("search_code", json!({ "query": "[unclosed", "is_regex": true })),
        (
            "replace_content",
            json!({
                "file_path": "sample.py",
                "target_content": "def nonexistent(): pass",
                "replacement_content": "def x(): pass"
            }),
        ),
        (
            "replace_content",
            json!({
                "file_path": "sample.py",
                "target_content": "return 1",
                "replacement_content": "return 2"
            }),
        ),
        (
            "replace_lines",
            json!({
                "file_path": "sample.py",
                "start_line": 99,
                "end_line": 100,
                "replacement_content": "x = 1"
            }),
        ),
        (
            "replace_lines",
            json!({
                "file_path": "sample.py",
                "start_line": 3,
                "end_line": 1,
                "replacement_content": "x = 1"
            }),
        ),
        (
            "replace_symbol",
            json!({
                "file_path": "sample.py",
                "symbol_name": "missing_fn",
                "replacement_content": "def missing_fn(): pass"
            }),
        ),
        ("deep_research", json!({ "topic": "   " })),
    ] {
        let (msg, is_err) = client.call_tool(tool, args);
        assert!(is_err, "{tool} should return isError=true, got: {msg}");
    }

    // switch_workspace: nonexistent inside root mentions does not exist; outside root keeps Security Block
    let (msg, is_err) = client.call_tool("switch_workspace", json!({ "folder_path": "missing_sub" }));
    assert!(is_err);
    assert!(msg.contains("does not exist"), "unexpected msg: {msg}");
    let (msg, is_err) = client.call_tool(
        "switch_workspace",
        json!({ "folder_path": "/nonexistent/outside/qa_dir" }),
    );
    assert!(is_err);
    assert!(msg.contains("Security Block"), "unexpected msg: {msg}");

    // get_workspace_summary separates untracked from modified
    let (msg, is_err) = client.call_tool("get_workspace_summary", json!({}));
    assert!(!is_err, "summary failed: {msg}");
    assert!(msg.contains("untracked file(s)"), "expected untracked wording, got: {msg}");
    assert!(!msg.contains("modified file(s)"), "did not expect modified count, got: {msg}");
}

#[test]
fn minimal_profile_includes_undo_double_undo_and_portable_schemas() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    std::fs::write(ws.path().join("app.py"), "def greet():\n    return 'hi'\n").unwrap();

    // Minimal profile = 11 tools including undo_last_edit
    {
        let mut client =
            StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "minimal"]);
        let tools = client.list_tools();
        assert_eq!(tools.len(), 11, "expected 11 minimal tools");
        assert!(
            tools.iter().any(|t| t["name"].as_str() == Some("undo_last_edit")),
            "minimal profile must include undo_last_edit"
        );

        let (_, is_err) = client.call_tool(
            "replace_content",
            json!({
                "file_path": "app.py",
                "target_content": "return 'hi'",
                "replacement_content": "return 'bye'"
            }),
        );
        assert!(!is_err);

        let (msg1, is_err1) =
            client.call_tool("undo_last_edit", json!({ "file_path": "app.py" }));
        assert!(!is_err1, "first undo failed: {msg1}");

        // Second undo must say nothing to undo instead of claiming restored
        let (msg2, is_err2) =
            client.call_tool("undo_last_edit", json!({ "file_path": "app.py" }));
        assert!(!is_err2, "second undo failed: {msg2}");
        assert!(
            msg2.to_ascii_lowercase().contains("nothing to undo"),
            "expected 'nothing to undo' on double undo, got: {msg2}"
        );
        assert!(
            !msg2.contains("restored single file"),
            "should not claim file was restored on double undo, got: {msg2}"
        );
    }

    // Full profile schemas are normalized and portable
    {
        let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);
        let tools = client.list_tools();
        assert_eq!(tools.len(), 24);
        for tool in &tools {
            let name = tool["name"].as_str().unwrap();
            assert_schema_portable(&tool["inputSchema"], name);
            if name == "inspect_browser_page" {
                assert_eq!(tool["annotations"]["readOnlyHint"].as_bool(), Some(false));
            }
            if name == "web_search" {
                assert_eq!(
                    tool["inputSchema"]["properties"]["search_type"]["enum"],
                    json!(["text", "news"])
                );
            }
            if name == "custom_fetch_page" {
                assert_eq!(
                    tool["inputSchema"]["properties"]["output_format"]["enum"],
                    json!(["markdown", "text", "raw", "json"])
                );
            }
            if matches!(name, "view_file" | "replace_lines" | "replace_content") {
                assert_eq!(
                    tool["inputSchema"]["properties"]["start_line"]["minimum"],
                    json!(1)
                );
                assert_eq!(
                    tool["inputSchema"]["properties"]["end_line"]["minimum"],
                    json!(1)
                );
            }
        }
    }
}

#[test]
fn ruff_sandbox_cache_pytest_import_and_git_commit_in_sandbox() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());
    std::fs::write(ws.path().join("lint_dirty.py"), "import os\n").unwrap();
    std::fs::write(
        ws.path().join("test_app.py"),
        "def test_ok():\n    assert 1 == 1\n\ndef test_fail():\n    assert 1 == 2\n",
    )
    .unwrap();
    let _ = Command::new("git")
        .args(["add", "."])
        .current_dir(ws.path())
        .status();
    let _ = Command::new("git")
        .args(["commit", "-q", "-m", "seed"])
        .current_dir(ws.path())
        .status();

    #[cfg(target_os = "linux")]
    assert!(
        cc_core::find_binary("bwrap").is_some(),
        "bubblewrap (bwrap) must be installed for clean-room sandbox tests on Linux"
    );

    let mut client = StdioMcpClient::spawn(
        ws.path(),
        cfg.path(),
        &["--profile", "full", "--allow-interpreters"],
    );

    #[cfg(unix)]
    {
        // 1. ruff in read-only sandbox must not fail with Read-only file system / "exit exit"
        assert!(
            cc_core::find_binary("ruff").is_some(),
            "ruff must be installed for sandboxed diagnostics test"
        );
        let (msg, is_err) =
            client.call_tool("get_diagnostics", json!({ "file_path": "lint_dirty.py" }));
        assert!(!msg.contains("Read-only file system"), "ruff cache failed: {msg}");
        assert!(!msg.contains("exit exit"), "duplicate exit word: {msg}");
        assert!(!is_err, "ordinary lint findings should not set isError=true: {msg}");

        // 2. diagnose_test_failure with pytest must run cleanly inside the clean-room sandbox
        //    and keep ordinary failing assertions at isError=false.
        let pytest_bin =
            cc_core::find_binary("pytest").expect("pytest must be installed for sandbox test");
        let host_pytest_ok = Command::new(&pytest_bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(
            host_pytest_ok,
            "host pytest ({}) failed `--version`",
            pytest_bin.display()
        );
        let (msg, is_err) =
            client.call_tool("diagnose_test_failure", json!({ "test_path": "test_app.py" }));
        assert!(
            !msg.contains("No module named 'pytest'"),
            "pytest user-site import broken in sandbox: {msg}"
        );
        assert!(
            msg.contains("Pytest Detected"),
            "expected extracted pytest failure block, got: {msg}"
        );
        assert!(
            !is_err,
            "ordinary failing assertion should not set isError=true: {msg}"
        );

        // 3. Linux bwrap bind-mounts a decoy `.git/config` so `git commit` works using scrubbed
        //    [user] env vars without exposing real `.git/config`. macOS Seatbelt cannot bind-mount
        //    decoys and intentionally hard-denies `.git/config`, so `git commit` must fail closed.
        let git_head = || {
            let output = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(ws.path())
                .output()
                .expect("read HEAD");
            assert!(output.status.success(), "{output:?}");
            output.stdout
        };
        let before = git_head();
        let (msg, is_err) = client.call_tool(
            "run_command",
            json!({ "command": "git commit --allow-empty -m sbx" }),
        );
        #[cfg(target_os = "linux")]
        {
            assert!(!is_err, "git commit blocked/errored: {msg}");
            assert!(
                msg.contains("Exit Code: 0"),
                "expected git commit exit 0 inside sandbox, got: {msg}"
            );
            assert_ne!(git_head(), before, "sandboxed commit did not advance HEAD");
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                msg.contains("Exit Code: 128")
                    && msg.contains(".git/config")
                    && msg.contains("Operation not permitted"),
                "expected macOS Seatbelt to hard-deny .git/config on git commit, got (is_err={is_err}): {msg}"
            );
            assert_eq!(git_head(), before, "denied commit changed HEAD");
        }
    }

    #[cfg(not(unix))]
    {
        // Windows lacks a native clean-room sandbox: all sandboxed tool calls MUST fail closed.
        let (diag_msg, diag_err) =
            client.call_tool("get_diagnostics", json!({ "file_path": "lint_dirty.py" }));
        assert!(
            diag_err && diag_msg.contains("Security Block"),
            "Windows get_diagnostics must fail closed: {diag_msg}"
        );
        let (test_msg, test_err) =
            client.call_tool("diagnose_test_failure", json!({ "test_path": "test_app.py" }));
        assert!(
            test_err && test_msg.contains("Security Block"),
            "Windows diagnose_test_failure must fail closed: {test_msg}"
        );
        let (git_msg, git_err) = client.call_tool(
            "run_command",
            json!({ "command": "git commit --allow-empty -m sbx" }),
        );
        assert!(
            git_err && git_msg.contains("Security Block"),
            "Windows run_command must fail closed: {git_msg}"
        );
    }
}

#[test]
fn inspect_browser_page_console_filter_if_chromium_available() {
    assert!(
        cc_tools::browser::find_chromium_binary().is_some(),
        "Chromium/Chrome must be installed for inspect_browser_page console filter test"
    );
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    std::fs::write(
        ws.path().join("index.html"),
        r#"<!doctype html><html><body>
<button id="act" onclick="console.error('QA_CLICK_ERROR')">Act</button>
<script>console.warn('QA_BOOT_WARN');</script>
</body></html>"#,
    )
    .unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);
    let (msg, is_err) = client.call_tool(
        "inspect_browser_page",
        json!({
            "target": "index.html",
            "serve_local_dir": true,
            "click_selector": "#act",
            "console_filter": "QA_CLICK",
            "wait_ms": 300
        }),
    );
    assert!(!is_err, "browser inspection failed: {msg}");
    assert!(msg.contains("QA_CLICK_ERROR"), "expected matching console error: {msg}");
    assert!(
        !msg.contains("QA_BOOT_WARN"),
        "non-matching console warning should be filtered out: {msg}"
    );
}

#[test]
fn secret_redaction_has_no_double_closing_bracket() {
    let sample = "FAKE_QA_SECRET=supersecretvalue123456\n";
    let (clean, count) = cc_core::scrub_secrets(sample);
    assert!(count >= 1, "expected secret to be redacted: {clean}");
    assert!(!clean.contains("supersecretvalue123456"), "secret leaked: {clean}");
    assert!(clean.contains("[REDACTED:"), "expected redaction placeholder: {clean}");
    assert!(!clean.contains("]]"), "unexpected double bracket in redaction: {clean}");

    // Decoy tripwire marker must pass through scrub_secrets intact without creating `]]`.
    let decoy = "FAKE_QA_SECRET=[DECOY_TRIPWIRE:.env]\n";
    let (clean_decoy, _) = cc_core::scrub_secrets(decoy);
    assert_eq!(clean_decoy, decoy, "decoy tripwire marker should not be double-redacted");
}

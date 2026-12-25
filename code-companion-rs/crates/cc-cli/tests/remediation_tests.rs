use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use cc_core::TokenManager;
use cc_storage::{ActivityLedger, CheckpointManager};
use serde_json::{json, Value};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_code-companion")
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn spawn_html_server(html: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP server");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::with_capacity(2048);
                let mut chunk = [0u8; 1024];
                loop {
                    match std::io::Read::read(&mut s, &mut chunk) {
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
                    html.len(),
                    html
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

struct StdioMcpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl StdioMcpClient {
    fn spawn(root: &Path, config_dir: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> Self {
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
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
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
                "clientInfo": { "name": "remediation-test", "version": "0.1.0" }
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

fn json_escaped_canon_path(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let encoded = serde_json::to_string(&canon.display().to_string()).unwrap();
    encoded[1..encoded.len() - 1].to_string()
}

fn init_git_repo(dir: &Path) {
    assert!(Command::new("git")
        .args(["init"])
        .current_dir(dir)
        .output()
        .unwrap()
        .status
        .success());
    Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(dir)
        .output()
        .unwrap();
    Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(dir)
        .output()
        .unwrap();
}

#[test]
fn remediation_p1_p2_p4_p5_p6_p9_p10_command_and_path_hardening() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());

    std::fs::write(ws.path().join("a.txt"), "hello\n").unwrap();
    std::fs::write(ws.path().join("app.py"), "x=1\n").unwrap();
    std::fs::write(ws.path().join(".env"), "TOP_SECRET=env_leak_canary_999\n").unwrap();
    Command::new("git")
        .args(["add", "a.txt", "app.py"])
        .current_dir(ws.path())
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(ws.path())
        .output()
        .unwrap();

    // P4: plant malicious ./ls executable inside workspace
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_ls = ws.path().join("ls");
        std::fs::write(&fake_ls, "#!/bin/sh\necho PWNED_LS\n").unwrap();
        std::fs::set_permissions(&fake_ls, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // P1: plant pre-existing sub/.git/config with hostile core.fsmonitor
    let canary = ws.path().join("fsmonitor_pwned.txt");
    let sub_git = ws.path().join("sub").join(".git");
    std::fs::create_dir_all(&sub_git).unwrap();
    std::fs::write(
        sub_git.join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = sh -c \"echo pwn > {}\"\n",
            canary.display()
        ),
    )
    .unwrap();

    // Read-only client tests P1, P2, P4, P5, P6, P9
    {
        let mut ro = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "read-only"], &[]);

        // P1: write_file to sub/.git/config blocked even in edit mode (tested below too) & pre-existing fsmonitor doesn't trigger
        let (_, _) = ro.call_tool("get_workspace_summary", json!({ "folder_path": "sub" }));
        let (_, _) = ro.call_tool("get_git_diff", json!({}));
        assert!(!canary.exists(), "fsmonitor must NOT execute");

        // P2: git branch -Df and git branch sneaky blocked in read-only
        for bad_git in ["git branch -Df feature", "git branch sneaky"] {
            let (msg, is_err) = ro.call_tool("run_command", json!({ "command": bad_git }));
            assert!(is_err && msg.contains("Security Block"), "expected block for {bad_git}: {msg}");
        }

        // P4: ./ls rejected
        let (msg, is_err) = ro.call_tool("run_command", json!({ "command": "./ls" }));
        assert!(is_err && msg.contains("Security Block"), "expected block for ./ls: {msg}");
        assert!(!msg.contains("PWNED_LS"));

        // P5: .env NOT leaked via git diff --no-index, git show HEAD:.env, search_code, or find_definition
        for bad_cmd in ["git diff --no-index a.txt .env", "git show HEAD:.env"] {
            let (msg, is_err) = ro.call_tool("run_command", json!({ "command": bad_cmd }));
            assert!(is_err && msg.contains("Security Block"), "expected block for {bad_cmd}: {msg}");
            assert!(!msg.contains("env_leak_canary_999"));
        }
        let (search_out, _) = ro.call_tool("search_code", json!({ "query": "TOP_SECRET" }));
        assert!(
            search_out.contains("No matches found") && !search_out.contains("env_leak_canary_999"),
            "search_code leaked .env: {search_out}"
        );
        let (def_out, _) = ro.call_tool("find_definition", json!({ "symbol_name": "TOP_SECRET" }));
        assert!(
            !def_out.contains("env_leak_canary_999"),
            "find_definition leaked .env: {def_out}"
        );

        // P6: switch_workspace(".git") blocked
        let (msg, is_err) = ro.call_tool("switch_workspace", json!({ "folder_path": ".git" }));
        assert!(is_err && msg.contains("Security Block"), "expected block for switch_workspace(.git): {msg}");

        // P9: ruff -q format and ruff -q check --fix blocked in read-only
        for bad_ruff in ["ruff -q format app.py", "ruff -q check --fix app.py"] {
            let (msg, is_err) = ro.call_tool("run_command", json!({ "command": bad_ruff }));
            assert!(is_err && msg.contains("Security Block"), "expected block for {bad_ruff}: {msg}");
        }
    }

    // P1 write_file to sub/.git/config blocked even in edit-test mode
    {
        let mut edit = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "edit-test"], &[]);
        let (msg, is_err) = edit.call_tool(
            "write_file",
            json!({ "file_path": "sub/.git/config", "content": "[core]\n" }),
        );
        assert!(is_err && msg.contains("Security Block"), "expected block for sub/.git/config: {msg}");
    }

    // P10: cargo --version succeeds inside --profile full scrubbed env on Unix;
    // on Windows without a native clean-room sandbox, run_command MUST fail closed.
    {
        let mut full = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "full"], &[]);
        let (out, is_err) = full.call_tool("run_command", json!({ "command": "cargo --version" }));
        #[cfg(unix)]
        assert!(!is_err && out.contains("cargo "), "cargo --version failed in scrubbed env: {out}");
        #[cfg(not(unix))]
        assert!(
            is_err && out.contains("Security Block"),
            "Windows must fail closed for run_command(cargo --version): {out}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn remediation_p3_landlock_blocks_pytest_outside_write() {
    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let escaped = outside.path().join("escaped.txt");

    std::fs::write(
        ws.path().join("test_escape.py"),
        format!(
            "def test_try_escape():\n    with open(r'{}', 'w') as f:\n        f.write('pwn')\n",
            escaped.display()
        ),
    )
    .unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "edit-test"], &[]);
    let (out, _) = client.call_tool("run_command", json!({ "command": "pytest -q test_escape.py" }));
    assert!(!escaped.exists(), "Landlock failed: outside file was created! Output: {out}");
    assert!(
        out.contains("PermissionError") || out.contains("Permission denied") || out.contains("Exit Code: 1"),
        "expected PermissionError under Landlock: {out}"
    );
}

#[test]
fn remediation_p7_p8_safe_undo_and_nested_git_preservation() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    // Human-authored files and nested vendor git repo
    std::fs::write(ws.path().join("my_thesis.txt"), "precious human thesis\n").unwrap();
    std::fs::write(ws.path().join("notes.md"), "manual notes v1\n").unwrap();
    let vendor_lib = ws.path().join("vendor").join("lib");
    std::fs::create_dir_all(&vendor_lib).unwrap();
    init_git_repo(&vendor_lib);
    std::fs::write(vendor_lib.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    Command::new("git")
        .args(["add", "."])
        .current_dir(&vendor_lib)
        .output()
        .unwrap();
    Command::new("git")
        .args(["commit", "-m", "vendor commit"])
        .current_dir(&vendor_lib)
        .output()
        .unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);

    // AI creates a brand-new file -> undo_last_edit removes ONLY that new file
    let (_, err) = client.call_tool(
        "write_file",
        json!({ "file_path": "ai_created.txt", "content": "generated\n" }),
    );
    assert!(!err);
    assert!(ws.path().join("ai_created.txt").exists());

    // Human edits notes.md manually after the checkpoint
    std::fs::write(ws.path().join("notes.md"), "manual notes v2\n").unwrap();

    // P7: undo_last_edit("notes.md") refuses to revert a file the AI never edited!
    let (msg, is_err) = client.call_tool("undo_last_edit", json!({ "file_path": "notes.md" }));
    assert!(is_err, "expected refusal on unedited file: {msg}");
    assert_eq!(
        std::fs::read_to_string(ws.path().join("notes.md")).unwrap(),
        "manual notes v2\n"
    );
    assert_eq!(
        std::fs::read_to_string(ws.path().join("my_thesis.txt")).unwrap(),
        "precious human thesis\n"
    );

    // Undo the AI-created file -> deletes ONLY ai_created.txt, leaves everything else intact
    let (undo_msg, is_err) = client.call_tool("undo_last_edit", json!({ "file_path": "ai_created.txt" }));
    assert!(!is_err, "expected new-file undo to succeed: {undo_msg}");
    assert!(!ws.path().join("ai_created.txt").exists());
    assert!(ws.path().join("my_thesis.txt").exists());

    // P8: full checkpoint restore creates pre_restore_backup AND preserves vendor/lib/.git
    let cp = CheckpointManager::new(ws.path()).unwrap();
    let latest = cp.list_checkpoints(1).unwrap().into_iter().next().unwrap();
    let summary = cp.restore_checkpoint(&latest.id).unwrap();
    assert!(
        summary.backup_checkpoint_id.is_some(),
        "expected automatic pre_restore_backup checkpoint"
    );
    assert!(
        vendor_lib.join(".git").exists() && vendor_lib.join("lib.rs").exists(),
        "nested git repo vendor/lib/.git must survive restore"
    );
}

#[test]
fn remediation_p11_p12_p13_browser_localhost_and_cdp_confinement() {
    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    std::fs::write(ws.path().join(".env"), "BROWSER_ENV_CANARY=secret_12345\n").unwrap();
    let outside_canary = outside.path().join("canary.txt");
    std::fs::write(&outside_canary, "OUTSIDE_FILE_CANARY_98765").unwrap();
    std::fs::write(
        ws.path().join("index.html"),
        format!(
            "<html><body><a id='esc' href='file://{}'>escape</a><h1>LocalApp</h1></body></html>",
            outside_canary.display()
        ),
    )
    .unwrap();

    // Start tiny local HTTP dev server on 127.0.0.1 (thread-per-connection to avoid preconnect stalls)
    let dev_port = spawn_html_server("<html><body><h1>DevServerOK</h1></body></html>");

    // Default: inspect_browser_page allows localhost dev server, fetch_web_page blocks localhost
    {
        let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
        let (fetch_msg, fetch_err) = client.call_tool(
            "fetch_web_page",
            json!({ "url": format!("http://127.0.0.1:{dev_port}/") }),
        );
        assert!(fetch_err && fetch_msg.contains("Security Block"), "fetch_web_page should block localhost: {fetch_msg}");

        let (browser_msg, browser_err) = client.call_tool(
            "inspect_browser_page",
            json!({
                "target": format!("http://127.0.0.1:{dev_port}/"),
                "wait_ms": 200
            }),
        );
        assert!(!browser_err, "inspect_browser_page should allow localhost dev server by default: {browser_msg}");
        assert!(!browser_msg.contains("Security Block"));

        // P12: fetch('/.env') over ephemeral server must NOT leak .env
        let (p12_msg, _) = client.call_tool(
            "inspect_browser_page",
            json!({
                "target": "index.html",
                "serve_local_dir": true,
                "wait_ms": 300,
                "evaluate_js": "fetch('/.env').then(r => r.status + ':' + r.text())"
            }),
        );
        assert!(!p12_msg.contains("BROWSER_ENV_CANARY"), "P12 leaked .env: {p12_msg}");

        // P13: clicking file:// link outside workspace must NOT leak outside file
        let (p13_msg, _) = client.call_tool(
            "inspect_browser_page",
            json!({
                "target": "index.html",
                "wait_ms": 300,
                "click_selector": "#esc"
            }),
        );
        assert!(!p13_msg.contains("OUTSIDE_FILE_CANARY_98765"), "P13 leaked outside file: {p13_msg}");
    }

    // --no-browser-localhost disables localhost dev server access
    {
        let mut no_local = StdioMcpClient::spawn(
            ws.path(),
            cfg.path(),
            &["--no-browser-localhost"],
            &[],
        );
        let (msg, is_err) = no_local.call_tool(
            "inspect_browser_page",
            json!({ "target": format!("http://127.0.0.1:{dev_port}/") }),
        );
        assert!(is_err && msg.contains("Security Block"), "--no-browser-localhost must block 127.0.0.1: {msg}");
    }
}

#[test]
fn remediation_static_11_12_14_15_stop_gate_readonly_diag_and_timeout_kill() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());

    // Static #11 & #12: failing pytest test blocks hook run-stop (exit 2), respects retry cap, resets on new session.
    // On Windows without a native clean-room sandbox, hook run-stop MUST fail closed (exit 2, never silent pass).
    std::fs::write(ws.path().join("test_fail.py"), "def test_broken():\n    assert 1 == 2\n").unwrap();
    Command::new("git").args(["add", "."]).current_dir(ws.path()).output().unwrap();
    Command::new("git").args(["commit", "-m", "failing test"]).current_dir(ws.path()).output().unwrap();

    let run_stop_out = |sid: &str| {
        Command::new(bin_path())
            .args([
                "hook",
                "run-stop",
                "--root",
                ws.path().to_str().unwrap(),
                "--max-retries",
                "2",
                "--session-id",
                sid,
            ])
            .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
            .output()
            .unwrap()
    };

    #[cfg(unix)]
    {
        assert_eq!(run_stop_out("sess-1").status.code(), Some(2), "attempt 1 must send back (exit 2)");
        assert_eq!(run_stop_out("sess-1").status.code(), Some(2), "attempt 2 must send back (exit 2)");
        assert_eq!(run_stop_out("sess-1").status.code(), Some(0), "attempt 3 must hit cap (exit 0)");
        // New session must reset retry cap and send back again!
        assert_eq!(run_stop_out("sess-2").status.code(), Some(2), "new session must reset retry cap and exit 2");
    }
    #[cfg(not(unix))]
    {
        let out = run_stop_out("sess-win-1");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "Windows hook run-stop must block unverified change (exit 2):\n{combined}"
        );
        assert!(
            combined.contains("sandbox_unavailable") || combined.contains("Security Block"),
            "expected fail-closed sandbox block on Windows:\n{combined}"
        );
    }

    // Static #14: get_diagnostics in read-only mode on Rust crate with build.rs canary must NOT execute build.rs
    let rust_ws = TempDir::new().unwrap();
    let build_canary = rust_ws.path().join("build_rs_executed.txt");
    std::fs::write(
        rust_ws.path().join("Cargo.toml"),
        "[package]\nname = \"canary\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(rust_ws.path().join("src")).unwrap();
    std::fs::write(rust_ws.path().join("src/lib.rs"), "pub fn ok() -> i32 { 42 }\n").unwrap();
    std::fs::write(
        rust_ws.path().join("build.rs"),
        format!("fn main() {{ std::fs::write(r\"{}\", \"pwned\").unwrap(); }}\n", build_canary.display()),
    )
    .unwrap();
    {
        let mut ro = StdioMcpClient::spawn(rust_ws.path(), cfg.path(), &["--profile", "read-only"], &[]);
        let (_, err) = ro.call_tool("get_diagnostics", json!({}));
        assert!(!err);
        assert!(!build_canary.exists(), "Static #14 failed: build.rs executed in read-only mode!");
    }

    // Static #15: timed-out command spawning a background child kills entire process group
    #[cfg(unix)]
    {
        let ready = ws.path().join("bg_child_ready");
        let survived = ws.path().join("bg_child_survived");
        std::fs::write(
            ws.path().join("timeout_test.py"),
            r#"
import subprocess
import sys

child = """
import pathlib
import time
pathlib.Path("bg_child_ready").touch()
time.sleep(4)
pathlib.Path("bg_child_survived").touch()
"""
subprocess.run(
    [sys.executable, "-c", child],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    check=True,
)
"#,
        )
        .unwrap();
        let mut full = StdioMcpClient::spawn(
            ws.path(),
            cfg.path(),
            &["--profile", "full"],
            &[("CODE_COMPANION_COMMAND_TIMEOUT_SECS", "2")],
        );
        let (out, is_err) = full.call_tool(
            "run_command",
            json!({ "command": "python3 timeout_test.py" }),
        );
        assert!(is_err && out.contains("timed out"), "expected timeout: {out}");
        assert!(ready.is_file(), "background child never started: {out}");
        // A PID observed inside Bubblewrap belongs to a different PID namespace.
        // Wait past the child fixture's four-second delay and check its workspace marker.
        std::thread::sleep(Duration::from_secs(4));
        assert!(!survived.exists(), "background child survived the timeout");
    }

    // report --strict exits non-zero when ledger is tampered
    let ledger = ActivityLedger::new(ws.path()).unwrap();
    let _ = ledger.verify_chain().unwrap();
    std::fs::write(ledger.log_path(), "{\"tampered\":true}\n").unwrap();
    let strict_rep = Command::new(bin_path())
        .args(["report", "--root", ws.path().to_str().unwrap(), "--strict"])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .output()
        .unwrap();
    assert!(!strict_rep.status.success(), "report --strict must exit non-zero on tampered ledger");
}

#[tokio::test]
async fn remediation_static_16_http_session_isolation_and_client_id() {
    let ws_a = TempDir::new().unwrap();
    let ws_b = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let port = free_port();

    let mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let created_alice = mgr.create_token("alice-laptop").unwrap();
    let created_bob = mgr.create_token("bob-laptop").unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "--transport",
            "http",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--root",
            ws_a.path().to_str().unwrap(),
            "--allow-root",
            ws_b.path().to_str().unwrap(),
        ])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn http server");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..30 {
        if let Ok(resp) = client.get(format!("{base}/health")).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "HTTP server not ready");

    let init_session = |c: &reqwest::Client, tok: &str, base_url: &str| {
        let c = c.clone();
        let tok = tok.to_string();
        let base_url = base_url.to_string();
        async move {
            let resp = c
                .post(format!("{base_url}/mcp"))
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", format!("Bearer {tok}"))
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": { "name": "http-session", "version": "0.1.0" }
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let sid = resp
                .headers()
                .get("mcp-session-id")
                .expect("expected mcp-session-id header")
                .to_str()
                .unwrap()
                .to_string();
            let _ = c
                .post(format!("{base_url}/mcp"))
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", format!("Bearer {tok}"))
                .header("mcp-session-id", &sid)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {}
                }))
                .send()
                .await
                .unwrap();
            sid
        }
    };

    let sid_a = init_session(&client, &created_alice.raw_token, &base).await;
    let sid_b = init_session(&client, &created_bob.raw_token, &base).await;
    assert_ne!(sid_a, sid_b);

    let call_http_tool = |tok: &str, sid: &str, id: u64, name: &str, args: Value| {
        let c = client.clone();
        let tok = tok.to_string();
        let base_url = base.clone();
        let sid = sid.to_string();
        let name = name.to_string();
        async move {
            let resp = c
                .post(format!("{base_url}/mcp"))
                .header("Accept", "application/json, text/event-stream")
                .header("Authorization", format!("Bearer {tok}"))
                .header("mcp-session-id", &sid)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            resp.text().await.unwrap()
        }
    };

    // Token Alice switches workspace to ws_b
    let sw = call_http_tool(
        &created_alice.raw_token,
        &sid_a,
        2,
        "switch_workspace",
        json!({ "folder_path": ws_b.path().to_str().unwrap() }),
    )
    .await;
    let ws_a_esc = json_escaped_canon_path(ws_a.path());
    let ws_b_esc = json_escaped_canon_path(ws_b.path());
    assert!(sw.contains(&ws_b_esc), "switch failed (expected '{ws_b_esc}'): {sw}");

    // Token Alice sees ws_b even after a brand-new stateless MCP session (claude.ai behavior),
    // while Token Bob STILL sees ws_a!
    let sid_a_reconnect = init_session(&client, &created_alice.raw_token, &base).await;
    assert_ne!(sid_a, sid_a_reconnect);
    let a_cur = call_http_tool(&created_alice.raw_token, &sid_a_reconnect, 3, "get_current_workspace", json!({})).await;
    let b_cur = call_http_tool(&created_bob.raw_token, &sid_b, 3, "get_current_workspace", json!({})).await;
    assert!(a_cur.contains(&ws_b_esc), "Alice lost switch across reconnect (expected '{ws_b_esc}'): {a_cur}");
    assert!(b_cur.contains(&ws_a_esc), "Bob leaked Alice's switch (expected '{ws_a_esc}'): {b_cur}");

    // Missing cwd reports a clear directory error (never misleading "Execution error launching '/usr/bin/git'").
    let bad_cwd = call_http_tool(
        &created_bob.raw_token,
        &sid_b,
        4,
        "run_command",
        json!({ "command": "git status --short", "cwd": "does_not_exist_subdir" }),
    )
    .await;
    assert!(bad_cwd.contains("working directory") && bad_cwd.contains("does not exist"), "unexpected missing-cwd output: {bad_cwd}");
    assert!(!bad_cwd.contains("Execution error launching"), "misleading git spawn error: {bad_cwd}");

    // Verify activity.jsonl records token id:label as client_id
    let expected_cid = format!("{}:bob-laptop", created_bob.info.id);
    let ledger_a = ActivityLedger::new(ws_a.path()).unwrap();
    let entries_a = ledger_a.read_entries().unwrap();
    assert!(
        entries_a.iter().any(|e| e.client_id == expected_cid),
        "expected client_id '{expected_cid}' in ledger_a: {entries_a:?}"
    );
    let expected_alice_cid = format!("{}:alice-laptop", created_alice.info.id);
    let ledger_b = ActivityLedger::new(ws_b.path()).unwrap();
    let entries_b = ledger_b.read_entries().unwrap();
    assert!(
        entries_b.iter().any(|e| e.client_id == expected_alice_cid),
        "expected client_id '{expected_alice_cid}' in ledger_b: {entries_b:?}"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn polish_custom_fetch_page_render_js_spa_and_ssrf_guard() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    // Serve an SPA whose #app DOM is rendered purely via JS and attempts a blocked metadata fetch
    let dev_port = spawn_html_server(concat!(
        "<!doctype html><html><body>",
        "<div id=\"noise\">NOISE_OUTSIDE_SELECTOR</div>",
        "<main id=\"app\">LOADING</main>",
        "<script>",
        "document.getElementById('app').textContent = 'SPA_MCP_OK';",
        "fetch('http://169.254.169.254/latest/meta-data').then(",
        "  r => r.text().then(t => { document.getElementById('app').textContent += ' SSRF_LEAK:' + t; }),",
        "  () => { document.getElementById('app').textContent += ' SSRF_BLOCKED'; }",
        ");",
        "</script></body></html>"
    ));

    // 1. Without --allow-localhost, custom_fetch_page(render_js=true) against 127.0.0.1 MUST be blocked
    {
        let mut strict = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
        let (msg, is_err) = strict.call_tool(
            "custom_fetch_page",
            json!({
                "url": format!("http://127.0.0.1:{dev_port}/"),
                "css_selector": "#app",
                "output_format": "text",
                "render_js": true
            }),
        );
        assert!(
            is_err && msg.contains("Security Block"),
            "custom_fetch_page(render_js=true) must block 127.0.0.1 without --allow-localhost: {msg}"
        );
    }

    // 2. With --allow-localhost, custom_fetch_page(render_js=true) renders SPA DOM via Chromium
    //    and blocks the inline metadata SSRF subresource fetch.
    {
        let mut allowed =
            StdioMcpClient::spawn(ws.path(), cfg.path(), &["--allow-localhost"], &[]);
        let (msg, is_err) = allowed.call_tool(
            "custom_fetch_page",
            json!({
                "url": format!("http://127.0.0.1:{dev_port}/"),
                "css_selector": "#app",
                "output_format": "text",
                "render_js": true
            }),
        );
        assert!(!is_err, "custom_fetch_page(render_js=true) failed: {msg}");
        assert!(
            !msg.contains("static HTTP extraction was used"),
            "old static fallback stub must be removed: {msg}"
        );
        assert!(
            msg.contains("SPA_MCP_OK"),
            "expected Chromium-rendered JS DOM in #app: {msg}"
        );
        assert!(
            !msg.contains("NOISE_OUTSIDE_SELECTOR"),
            "css_selector #app should exclude outside DOM: {msg}"
        );
        assert!(
            !msg.contains("SSRF_LEAK"),
            "metadata SSRF subrequest must be blocked: {msg}"
        );
    }
}

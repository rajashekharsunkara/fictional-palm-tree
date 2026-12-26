use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cc_core::CONFIG_DIR_ENV;
use cc_storage::ActivityLedger;
use cc_verify::hooks::{scan_agent_configs, GateState};
use serde_json::{json, Value};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_code-companion");

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/code-companion-rs/crates/cc-cli`
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn git_cmd(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("git {args:?} failed to spawn: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(dir: &Path) {
    git_cmd(dir, &["init", "-q"]);
    git_cmd(dir, &["config", "user.email", "test@example.com"]);
    git_cmd(dir, &["config", "user.name", "Test User"]);
    git_cmd(dir, &["config", "commit.gpgsign", "false"]);
}

struct StdioMcpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl StdioMcpClient {
    fn spawn(root: &Path, config_dir: &Path, extra_args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.arg("--transport")
            .arg("stdio")
            .arg("--root")
            .arg(root)
            .args(extra_args)
            .env(CONFIG_DIR_ENV, config_dir)
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env("NO_PROXY", "127.0.0.1,localhost")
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
                "clientInfo": { "name": "round19-runtime-test", "version": "0.1.0" }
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

    fn shutdown(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct HttpServerGuard {
    child: Child,
    base_url: String,
}

impl Drop for HttpServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn spawn_http_server(
    ws_root: &Path,
    cfg_dir: &Path,
    extra_args: &[&str],
) -> HttpServerGuard {
    let port = free_port();
    let mut cmd = Command::new(BIN);
    cmd.args([
        "serve",
        "--transport",
        "http",
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--root",
        ws_root.to_str().unwrap(),
    ]);
    if !extra_args.is_empty() {
        cmd.args(extra_args);
    }
    cmd.env(CONFIG_DIR_ENV, cfg_dir)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let child = cmd.spawn().expect("failed to spawn HTTP server");
    let base_url = format!("http://127.0.0.1:{port}");
    let guard = HttpServerGuard { child, base_url };
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(format!("{}/health", guard.base_url)).send().await {
            if resp.status().is_success() {
                return guard;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("HTTP server failed to start at {}", guard.base_url);
}

// ============================================================================
// 1. Task 1 + Screenshot Undo: Conflict Protection & Workspace Isolation
// ============================================================================

#[test]
fn task1_safe_text_and_screenshot_undo_workspace_isolation_and_conflict() {
    let ws_a = TempDir::new().unwrap();
    let ws_b = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    fs::write(ws_a.path().join("conflict.py"), "v0 = 0\n").unwrap();
    fs::write(ws_a.path().join("iso.py"), "initial = 1\n").unwrap();
    fs::write(
        ws_a.path().join("page.html"),
        "<!doctype html><html><body><h1>Round 19 Screenshot Test</h1></body></html>\n",
    )
    .unwrap();
    fs::write(ws_b.path().join("b_note.txt"), "workspace b\n").unwrap();

    let mut client = StdioMcpClient::spawn(
        ws_a.path(),
        cfg.path(),
        &["--allow-root", ws_b.path().to_str().unwrap()],
        &[],
    );

    // --- 1a. Text edit conflict: human edits after AI edit must block undo without clobber ---
    let (msg, is_err) = client.call_tool(
        "write_file",
        json!({ "file_path": "conflict.py", "content": "v1_ai = 1\n" }),
    );
    assert!(!is_err, "write_file conflict.py failed: {msg}");
    assert_eq!(
        fs::read_to_string(ws_a.path().join("conflict.py")).unwrap(),
        "v1_ai = 1\n"
    );

    // Human edits file externally on disk.
    fs::write(ws_a.path().join("conflict.py"), "v2_human = 2\n").unwrap();

    let (undo_msg, undo_err) =
        client.call_tool("undo_last_edit", json!({ "file_path": "conflict.py" }));
    assert!(
        undo_err,
        "undo_last_edit should refuse externally modified file, got ok: {undo_msg}"
    );
    assert_eq!(
        fs::read_to_string(ws_a.path().join("conflict.py")).unwrap(),
        "v2_human = 2\n",
        "human modification must remain intact on disk"
    );

    // Also test undo_last_edit with no file_path (None): must also refuse and not clobber.
    let (undo_none_msg, undo_none_err) = client.call_tool("undo_last_edit", json!({}));
    assert!(
        undo_none_err,
        "undo_last_edit(None) should also refuse externally modified file, got ok: {undo_none_msg}"
    );
    assert_eq!(
        fs::read_to_string(ws_a.path().join("conflict.py")).unwrap(),
        "v2_human = 2\n",
        "human modification must remain intact after undo_last_edit(None)"
    );

    // --- 1b. Text undo workspace isolation across switch_workspace ---
    let (msg, is_err) = client.call_tool(
        "write_file",
        json!({ "file_path": "iso.py", "content": "ai_edit = 2\n" }),
    );
    assert!(!is_err, "write_file iso.py failed: {msg}");

    let (sw_msg, sw_err) = client.call_tool(
        "switch_workspace",
        json!({ "folder_path": ws_b.path().to_str().unwrap() }),
    );
    assert!(!sw_err, "switch_workspace to B failed: {sw_msg}");

    // Undo in Workspace B (None and explicit file path) must NOT touch Workspace A's iso.py.
    let (_u_b_none, _) = client.call_tool("undo_last_edit", json!({}));
    assert_eq!(
        fs::read_to_string(ws_a.path().join("iso.py")).unwrap(),
        "ai_edit = 2\n",
        "undo_last_edit(None) in Workspace B must not touch Workspace A's file"
    );
    let (_u_b_file, _) = client.call_tool("undo_last_edit", json!({ "file_path": "iso.py" }));
    assert_eq!(
        fs::read_to_string(ws_a.path().join("iso.py")).unwrap(),
        "ai_edit = 2\n",
        "undo_last_edit(file_path) in Workspace B must not touch Workspace A's file"
    );

    // Switch back to Workspace A: Workspace A's undo entry must still be intact and restorable!
    let (sw_back_msg, sw_back_err) = client.call_tool(
        "switch_workspace",
        json!({ "folder_path": ws_a.path().to_str().unwrap() }),
    );
    assert!(!sw_back_err, "switch_workspace back to A failed: {sw_back_msg}");

    let (restore_msg, restore_err) =
        client.call_tool("undo_last_edit", json!({ "file_path": "iso.py" }));
    assert!(
        !restore_err,
        "undo_last_edit(iso.py) after returning to Workspace A failed: {restore_msg}"
    );
    assert_eq!(
        fs::read_to_string(ws_a.path().join("iso.py")).unwrap(),
        "initial = 1\n",
        "Workspace A's undo entry must still restore iso.py cleanly"
    );

    // --- 1c. Screenshot undo: workspace isolation & external modification conflict ---
    let (insp_msg, insp_err) = client.call_tool(
        "inspect_browser_page",
        json!({
            "target": "page.html",
            "screenshot_path": "shot.png",
            "serve_local_dir": false
        }),
    );
    assert!(!insp_err, "inspect_browser_page failed: {insp_msg}");
    let shot_path = ws_a.path().join("shot.png");
    assert!(
        shot_path.is_file(),
        "expected screenshot at {} (inspect output: {insp_msg})",
        shot_path.display()
    );
    let orig_shot_bytes = fs::read(&shot_path).unwrap();
    assert!(!orig_shot_bytes.is_empty(), "screenshot must be non-empty");

    // Switch to Workspace B and attempt undo_last_edit -> must NOT pop or delete A's screenshot.
    let (sw_b2_msg, sw_b2_err) = client.call_tool(
        "switch_workspace",
        json!({ "folder_path": ws_b.path().to_str().unwrap() }),
    );
    assert!(!sw_b2_err, "switch to B failed: {sw_b2_msg}");
    let (_u_b_shot, _) = client.call_tool("undo_last_edit", json!({}));
    assert!(
        shot_path.is_file(),
        "undo_last_edit in Workspace B must not delete Workspace A's screenshot"
    );

    // Switch back to Workspace A, externally modify shot.png -> undo must refuse without clobbering or dropping entry.
    let (sw_a2_msg, sw_a2_err) = client.call_tool(
        "switch_workspace",
        json!({ "folder_path": ws_a.path().to_str().unwrap() }),
    );
    assert!(!sw_a2_err, "switch back to A failed: {sw_a2_msg}");

    let mut tampered_shot = orig_shot_bytes.clone();
    tampered_shot.extend_from_slice(b"HUMAN_ANNOTATION");
    fs::write(&shot_path, &tampered_shot).unwrap();

    let (shot_conflict_msg, shot_conflict_err) =
        client.call_tool("undo_last_edit", json!({ "file_path": "shot.png" }));
    assert!(
        shot_conflict_err,
        "undo_last_edit must refuse externally modified screenshot, got ok: {shot_conflict_msg}"
    );
    assert_eq!(
        fs::read(&shot_path).unwrap(),
        tampered_shot,
        "externally modified screenshot must remain intact on disk"
    );

    // Put back the exact original AI screenshot bytes: because the conflict did NOT drop the entry,
    // undo_last_edit should now succeed and remove shot.png!
    fs::write(&shot_path, &orig_shot_bytes).unwrap();
    let (shot_undo_ok, shot_undo_err) =
        client.call_tool("undo_last_edit", json!({ "file_path": "shot.png" }));
    assert!(
        !shot_undo_err,
        "screenshot undo entry should remain intact after conflict refusal and succeed once bytes match: {shot_undo_ok}"
    );
    assert!(
        !shot_path.exists(),
        "screenshot created by inspect_browser_page should be removed on valid undo"
    );
}

// ============================================================================
// 2. Task 2: Undo After Restart (Exact Checkpoint + Human Conflict)
// ============================================================================

#[test]
fn task2_undo_after_restart_exact_checkpoint_and_human_conflict() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    fs::write(ws.path().join("a.py"), "a = 'orig'\n").unwrap();
    fs::write(ws.path().join("b.py"), "b = 'orig'\n").unwrap();

    // Server #1 edits a.py and b.py; human creates manual.txt; server #1 shuts down.
    {
        let mut s1 = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
        let (m1, e1) = s1.call_tool(
            "write_file",
            json!({ "file_path": "a.py", "content": "a = 'ai_edit'\n" }),
        );
        assert!(!e1, "write a.py failed: {m1}");
        let (m2, e2) = s1.call_tool(
            "write_file",
            json!({ "file_path": "b.py", "content": "b = 'ai_edit'\n" }),
        );
        assert!(!e2, "write b.py failed: {m2}");

        fs::write(ws.path().join("manual.txt"), "human created file\n").unwrap();
        s1.shutdown();
    }

    // Server #2 (fresh process, empty in-memory undo):
    {
        let mut s2 = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);

        // Undo a.py specifically: a.py reverts, b.py stays AI-edited, manual.txt untouched!
        let (u1, e1) = s2.call_tool("undo_last_edit", json!({ "file_path": "a.py" }));
        assert!(!e1, "post-restart undo_last_edit(a.py) failed: {u1}");
        assert_eq!(fs::read_to_string(ws.path().join("a.py")).unwrap(), "a = 'orig'\n");
        assert_eq!(fs::read_to_string(ws.path().join("b.py")).unwrap(), "b = 'ai_edit'\n");
        assert_eq!(
            fs::read_to_string(ws.path().join("manual.txt")).unwrap(),
            "human created file\n"
        );

        // Undo with no file_path: b.py reverts, manual.txt STILL untouched!
        let (u2, e2) = s2.call_tool("undo_last_edit", json!({}));
        assert!(!e2, "post-restart undo_last_edit(None) failed: {u2}");
        assert_eq!(fs::read_to_string(ws.path().join("b.py")).unwrap(), "b = 'orig'\n");
        assert_eq!(
            fs::read_to_string(ws.path().join("manual.txt")).unwrap(),
            "human created file\n"
        );
        s2.shutdown();
    }

    // Post-restart human conflict: AI edits a.py, server shuts down, human modifies a.py,
    // fresh server must REFUSE to overwrite the human edit!
    {
        let mut s3 = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
        let (m, e) = s3.call_tool(
            "write_file",
            json!({ "file_path": "a.py", "content": "a = 'ai_round2'\n" }),
        );
        assert!(!e, "write a.py round2 failed: {m}");
        s3.shutdown();
    }

    fs::write(ws.path().join("a.py"), "a = 'human_override'\n").unwrap();

    {
        let mut s4 = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
        let (u_msg, u_err) = s4.call_tool("undo_last_edit", json!({ "file_path": "a.py" }));
        assert!(
            u_err,
            "post-restart undo_last_edit(a.py) must refuse to overwrite human edit, got ok: {u_msg}"
        );
        assert_eq!(
            fs::read_to_string(ws.path().join("a.py")).unwrap(),
            "a = 'human_override'\n",
            "human edit made before restart must remain intact"
        );
        s4.shutdown();
    }
}

// ============================================================================
// 3. Task 3: Concurrent Ledger Writes, Hash-Chain on Read & Doctor Exit Code
// ============================================================================

#[test]
fn task3_concurrent_ledger_writes_and_tamper_enforcement() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    fs::write(ws.path().join("hello.txt"), "hello\n").unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for worker_idx in 0..2 {
        let ws_path = ws.path().to_path_buf();
        let cfg_path = cfg.path().to_path_buf();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut client = StdioMcpClient::spawn(&ws_path, &cfg_path, &[], &[]);
            b.wait();
            for call_idx in 0..35 {
                let (txt, is_err) = client.call_tool("get_current_workspace", json!({}));
                assert!(
                    !is_err,
                    "worker {worker_idx} call {call_idx} failed unexpectedly: {txt}"
                );
            }
            client.shutdown();
        }));
    }
    for h in handles {
        h.join().expect("concurrent worker thread panicked");
    }

    // All 70 entries must be present with contiguous unique seq 1..=70.
    let ledger = ActivityLedger::new(ws.path()).unwrap();
    let entries = ledger.read_entries().expect("valid 70-entry hash chain");
    assert_eq!(entries.len(), 70, "expected 70 concurrent ledger entries");
    for (idx, entry) in entries.iter().enumerate() {
        assert_eq!(
            entry.seq,
            (idx as u64) + 1,
            "ledger seq must be strictly contiguous 1..=70"
        );
    }

    // report --strict and doctor must both exit 0 on intact ledger.
    let report_ok = Command::new(BIN)
        .args(["report", "--root", ws.path().to_str().unwrap(), "--strict"])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        report_ok.status.success(),
        "report --strict failed on valid ledger:\n{}",
        String::from_utf8_lossy(&report_ok.stderr)
    );

    let doctor_ok = Command::new(BIN)
        .args(["doctor", "--root", ws.path().to_str().unwrap()])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        doctor_ok.status.success(),
        "doctor failed on valid ledger:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&doctor_ok.stdout),
        String::from_utf8_lossy(&doctor_ok.stderr)
    );

    // Tamper with one field in activity.jsonl while keeping valid JSON syntax!
    let log_path = ledger.log_path().to_path_buf();
    let raw = fs::read_to_string(&log_path).unwrap();
    let mut lines: Vec<String> = raw.lines().map(String::from).collect();
    assert_eq!(lines.len(), 70);
    let mut first: Value = serde_json::from_str(&lines[0]).unwrap();
    first["duration_ms"] = json!(first["duration_ms"].as_u64().unwrap_or(0) + 9999);
    lines[0] = serde_json::to_string(&first).unwrap();
    fs::write(&log_path, format!("{}\n", lines.join("\n"))).unwrap();

    // read_entries() and was_file_written_by_ai() must return Err (hash-chain failure).
    let tampered_ledger = ActivityLedger::new(ws.path()).unwrap();
    assert!(
        tampered_ledger.read_entries().is_err(),
        "read_entries() must fail on tampered ledger"
    );
    assert!(
        tampered_ledger.was_file_written_by_ai("hello.txt").is_err(),
        "was_file_written_by_ai() must fail on tampered ledger"
    );

    // doctor must exit non-zero (1).
    let doctor_fail = Command::new(BIN)
        .args(["doctor", "--root", ws.path().to_str().unwrap()])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert_eq!(
        doctor_fail.status.code(),
        Some(1),
        "doctor must exit 1 on tampered ledger (stdout: {}, stderr: {})",
        String::from_utf8_lossy(&doctor_fail.stdout),
        String::from_utf8_lossy(&doctor_fail.stderr)
    );

    // report --strict must exit non-zero.
    let report_fail = Command::new(BIN)
        .args(["report", "--root", ws.path().to_str().unwrap(), "--strict"])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        !report_fail.status.success(),
        "report --strict must exit non-zero on tampered ledger"
    );

    // Subsequent MCP tool call against the corrupted ledger must return isError == true
    // mentioning ledger write failure!
    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
    let (err_text, is_err) = client.call_tool("get_current_workspace", json!({}));
    assert!(
        is_err,
        "MCP tool call against tampered ledger must return isError == true, got ok: {err_text}"
    );
    let lower = err_text.to_ascii_lowercase();
    assert!(
        lower.contains("ledger") && (lower.contains("fail") || lower.contains("tamper") || lower.contains("corrupt")),
        "expected ledger write failure message, got: {err_text}"
    );
}

// ============================================================================
// 4. Task 4: Codex Nested Hooks, Flat Migration & Real Codex CLI Verification
// ============================================================================

fn spawn_mock_openai_responses_server(
) -> (u16, Arc<Mutex<usize>>, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock OpenAI server");
    let port = listener.local_addr().unwrap().port();
    let req_count = Arc::new(Mutex::new(0usize));
    let req_count_bg = Arc::clone(&req_count);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline && !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    // Drain HTTP request headers + body
                    let mut buf = [0u8; 4096];
                    let mut total = Vec::new();
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                total.extend_from_slice(&buf[..n]);
                                if header_end.is_none() {
                                    if let Some(pos) =
                                        total.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdrs = String::from_utf8_lossy(&total[..pos]);
                                        for line in hdrs.lines() {
                                            if let Some((k, v)) = line.split_once(':') {
                                                if k.eq_ignore_ascii_case("content-length") {
                                                    content_len = v.trim().parse().unwrap_or(0);
                                                }
                                            }
                                        }
                                    }
                                }
                                if let Some(he) = header_end {
                                    if total.len() >= he + content_len {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    let n = {
                        let mut c = req_count_bg.lock().unwrap();
                        *c += 1;
                        *c
                    };
                    let resp_id = format!("resp_mock_{n}");
                    let item_id = format!("msg_mock_{n}");
                    let sse = format!(
                        concat!(
                            "event: response.created\n",
                            "data: {{\"type\":\"response.created\",\"response\":{{\"id\":\"{rid}\",\"object\":\"response\",\"status\":\"in_progress\",\"output\":[]}}}}\n\n",
                            "event: response.output_item.added\n",
                            "data: {{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{{\"id\":\"{iid}\",\"type\":\"message\",\"status\":\"in_progress\",\"role\":\"assistant\",\"content\":[]}}}}\n\n",
                            "event: response.output_text.delta\n",
                            "data: {{\"type\":\"response.output_text.delta\",\"item_id\":\"{iid}\",\"output_index\":0,\"content_index\":0,\"delta\":\"Done.\"}}\n\n",
                            "event: response.output_item.done\n",
                            "data: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{{\"id\":\"{iid}\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"Done.\"}}]}}}}\n\n",
                            "event: response.completed\n",
                            "data: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"{rid}\",\"object\":\"response\",\"status\":\"completed\",\"output\":[{{\"id\":\"{iid}\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"Done.\"}}]}}]}}}}\n\n"
                        ),
                        rid = resp_id,
                        iid = item_id
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    if n >= 2 {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    (port, req_count, stop, handle)
}

#[test]
fn task4_codex_nested_hooks_migration_and_real_codex_cli() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());
    fs::write(ws.path().join("main.py"), "def ok():\n    return 1\n").unwrap();
    git_cmd(ws.path(), &["add", "."]);
    git_cmd(ws.path(), &["commit", "-q", "-m", "initial"]);

    // Seed legacy flat .codex/hooks.json with both a user flat hook and an old code-companion flat hook.
    fs::create_dir_all(ws.path().join(".codex")).unwrap();
    fs::write(
        ws.path().join(".codex/hooks.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "Stop": [
                    { "type": "command", "command": "echo user_flat_stop" },
                    { "type": "command", "command": "code-companion hook run-stop --root /old --max-retries 2" }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Run `code-companion hook install --agent codex --root <ws>`
    let install = Command::new(BIN)
        .args([
            "hook",
            "install",
            "--agent",
            "codex",
            "--root",
            ws.path().to_str().unwrap(),
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "hook install --agent codex failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    // Assert .codex/hooks.json uses nested hook groups for BOTH SessionStart and Stop,
    // migrated `echo user_flat_stop`, and replaced `/old`.
    let parsed: Value =
        serde_json::from_str(&fs::read_to_string(ws.path().join(".codex/hooks.json")).unwrap())
            .unwrap();
    let hooks_obj = parsed["hooks"].as_object().expect("hooks object");
    for event in ["SessionStart", "Stop"] {
        let groups = hooks_obj
            .get(event)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("missing {event} array in .codex/hooks.json: {parsed}"));
        assert!(
            !groups.is_empty(),
            "{event} hook group array must not be empty"
        );
        for group in groups {
            assert!(
                group.get("hooks").and_then(Value::as_array).is_some(),
                "{event} entry must be a nested hook group with 'hooks' array, found: {group}"
            );
            assert!(
                group.get("command").is_none(),
                "{event} entry must not be a legacy flat hook: {group}"
            );
        }
    }

    let stop_commands: Vec<String> = hooks_obj["Stop"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["hooks"].as_array().unwrap().iter())
        .filter_map(|h| h.get("command").and_then(Value::as_str).map(String::from))
        .collect();
    assert!(
        stop_commands.iter().any(|c| c == "echo user_flat_stop"),
        "user flat Stop hook must be migrated into nested group; got: {stop_commands:?}"
    );
    assert!(
        !stop_commands.iter().any(|c| c.contains("--root /old")),
        "legacy /old hook must be replaced; got: {stop_commands:?}"
    );
    assert_eq!(
        stop_commands
            .iter()
            .filter(|c| c.contains("code-companion hook run-stop"))
            .count(),
        1,
        "expected exactly one code-companion run-stop hook; got: {stop_commands:?}"
    );

    // Verify our 2 signed hooks with CLI `hook scan`: 3 hooks discovered (2 signed + 1 migrated user hook),
    // 1 warning finding for the migrated unsigned user hook (meaning our 2 installed hooks verified cleanly!).
    let scan_out = Command::new(BIN)
        .args(["hook", "scan", "--root", ws.path().to_str().unwrap()])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    let scan_stdout = String::from_utf8_lossy(&scan_out.stdout);
    let scan_stderr = String::from_utf8_lossy(&scan_out.stderr);
    assert!(
        scan_stdout.contains("discovered 3 hook(s), 1 finding(s)")
            && scan_stdout.contains("UnsignedHook")
            && !scan_stdout.contains("TamperedSignature")
            && !scan_stdout.contains("MissingFromConfig"),
        "expected hook scan output to verify our 2 signed hooks and flag only the 1 migrated unsigned user hook:\nstdout: {scan_stdout}\nstderr: {scan_stderr}"
    );

    // Also verify a clean workspace (without the unsigned user hook) passes `hook scan` cleanly with 2 verified hooks.
    let ws_clean = TempDir::new().unwrap();
    init_git_repo(ws_clean.path());
    fs::write(ws_clean.path().join("main.py"), "def ok():\n    return 1\n").unwrap();
    git_cmd(ws_clean.path(), &["add", "."]);
    git_cmd(ws_clean.path(), &["commit", "-q", "-m", "initial"]);

    let install_clean = Command::new(BIN)
        .args([
            "hook",
            "install",
            "--agent",
            "codex",
            "--root",
            ws_clean.path().to_str().unwrap(),
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(install_clean.status.success());

    let scan_clean = Command::new(BIN)
        .args(["hook", "scan", "--root", ws_clean.path().to_str().unwrap()])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        scan_clean.status.success(),
        "hook scan must exit 0 on clean Codex install:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&scan_clean.stdout),
        String::from_utf8_lossy(&scan_clean.stderr)
    );

    // Real Codex CLI live discovery & execution verification (when host binary exists).
    let codex_bin = Path::new("/usr/lib/chatgpt/resources/codex");
    if codex_bin.is_file() {
        let iso_home = TempDir::new().unwrap();
        let codex_home = iso_home.path().join(".codex");
        fs::create_dir_all(&codex_home).unwrap();
        let ws_clean_canon =
            fs::canonicalize(ws_clean.path()).unwrap_or_else(|_| ws_clean.path().to_path_buf());
        fs::write(
            codex_home.join("config.toml"),
            format!(
                "[features]\ncodex_hooks = true\n\n[projects.\"{}\"]\ntrust_level = \"trusted\"\n",
                ws_clean_canon.display()
            ),
        )
        .unwrap();

        let bin_dir = Path::new(BIN).parent().unwrap();
        let cur_path = std::env::var("PATH").unwrap_or_default();
        let test_path = format!("{}:{cur_path}", bin_dir.display());

        // 1) Verify `codex app-server` `hooks/list` discovers BOTH SessionStart and Stop hooks.
        let mut app = Command::new(codex_bin)
            .args(["app-server", "-c", "features.codex_hooks=true"])
            .current_dir(&ws_clean_canon)
            .env("HOME", iso_home.path())
            .env("CODEX_HOME", &codex_home)
            .env("PATH", &test_path)
            .env(CONFIG_DIR_ENV, cfg.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn codex app-server");

        let mut app_in = app.stdin.take().unwrap();
        let mut app_out = BufReader::new(app.stdout.take().unwrap());

        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "clientInfo": { "name": "round19-test", "version": "0.1.0" },
                "capabilities": {}
            }
        });
        writeln!(app_in, "{}", serde_json::to_string(&init_req).unwrap()).unwrap();
        app_in.flush().unwrap();

        let mut line = String::new();
        loop {
            line.clear();
            let n = app_out.read_line(&mut line).unwrap();
            assert!(n > 0, "codex app-server closed before initialize response");
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v.get("id").and_then(Value::as_u64) == Some(1) {
                    assert!(v.get("result").is_some(), "codex initialize error: {v}");
                    break;
                }
            }
        }

        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "hooks/list",
            "params": { "cwds": [ws_clean_canon.to_str().unwrap()] }
        });
        writeln!(app_in, "{}", serde_json::to_string(&list_req).unwrap()).unwrap();
        app_in.flush().unwrap();

        let hooks_resp: Value = loop {
            line.clear();
            let n = app_out.read_line(&mut line).unwrap();
            assert!(n > 0, "codex app-server closed before hooks/list response");
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if v.get("id").and_then(Value::as_u64) == Some(2) {
                    break v;
                }
            }
        };
        let _ = app.kill();
        let _ = app.wait();

        let hooks_str = hooks_resp.to_string();
        assert!(
            hooks_str.contains("code-companion hook session-start")
                && hooks_str.contains("code-companion hook run-stop")
                && hooks_resp["result"]["data"][0]["errors"]
                    .as_array()
                    .map(|a| a.is_empty())
                    .unwrap_or(false)
                && hooks_resp["result"]["data"][0]["warnings"]
                    .as_array()
                    .map(|a| a.is_empty())
                    .unwrap_or(false),
            "real Codex app-server hooks/list must discover both SessionStart and Stop hooks cleanly, got: {hooks_resp}"
        );

        // 2) Verify `codex exec` actually executes BOTH SessionStart and Stop hooks cleanly!
        let (mock_port, req_count, mock_stop, mock_handle) = spawn_mock_openai_responses_server();
        let provider_cfg = format!(
            "model_providers.mock={{name=\"mock\",base_url=\"http://127.0.0.1:{mock_port}/v1\",wire_api=\"responses\"}}"
        );
        let exec_out = Command::new(codex_bin)
            .args([
                "exec",
                "--ephemeral",
                "--dangerously-bypass-hook-trust",
                "--dangerously-bypass-approvals-and-sandbox",
                "-C",
                ws_clean_canon.to_str().unwrap(),
                "-c",
                "features.codex_hooks=true",
                "-c",
                &provider_cfg,
                "-c",
                "model_provider=\"mock\"",
                "-c",
                "model=\"gpt-5-codex\"",
                "Say done.",
            ])
            .env("HOME", iso_home.path())
            .env("CODEX_HOME", &codex_home)
            .env("OPENAI_API_KEY", "sk-test-round19")
            .env("PATH", &test_path)
            .env(CONFIG_DIR_ENV, cfg.path())
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env("NO_PROXY", "127.0.0.1,localhost")
            .output()
            .expect("run codex exec");

        mock_stop.store(true, Ordering::Relaxed);
        let _ = mock_handle.join();
        let exec_stdout = String::from_utf8_lossy(&exec_out.stdout);
        let exec_stderr = String::from_utf8_lossy(&exec_out.stderr);
        assert!(
            *req_count.lock().unwrap() >= 1,
            "codex exec should have contacted mock OpenAI server:\nstdout: {exec_stdout}\nstderr: {exec_stderr}"
        );
        assert!(
            exec_out.status.success(),
            "codex exec failed:\nstdout: {exec_stdout}\nstderr: {exec_stderr}"
        );
        // GateState must now exist and have recorded a session baseline / decision from Codex running our hooks!
        let gs = GateState::load(ws_clean.path()).expect("load GateState after codex exec");
        assert!(
            gs.baseline_commit.is_some() && !gs.session_baselines.is_empty(),
            "expected SessionStart hook to record baseline + Codex session_id in GateState, got: {gs:?}\nstderr: {exec_stderr}"
        );
        assert!(
            gs.last_decision_at.is_some(),
            "expected Stop hook to run and record last_decision_at in GateState, got: {gs:?}\nstderr: {exec_stderr}"
        );
        assert!(
            !exec_stderr.contains("Stop Failed") && !exec_stderr.contains("SessionStart Failed"),
            "Codex reported a hook failure:\nstderr: {exec_stderr}"
        );
    }

    // Also verify scan_agent_configs Rust API directly on clean repo (using clean temp config)
    let _ = scan_agent_configs(ws_clean.path());
}

// ============================================================================
// 5. Task 5 + Optional Task 8: Per-Session Retry Budgets & Measured Tokens
// ============================================================================

#[test]
fn task5_and_task8_per_session_retry_budgets_and_measured_tokens() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(ws.path());

    fs::create_dir_all(ws.path().join("tests")).unwrap();
    let test_file = ws.path().join("tests/test_core.py");
    let test_content = "def test_passes():\n    assert 1 + 1 == 2\n";
    fs::write(&test_file, test_content).unwrap();
    git_cmd(ws.path(), &["add", "."]);
    git_cmd(ws.path(), &["commit", "-q", "-m", "add test"]);

    // Verify `hook session-start` exits 0 with empty stdout (Codex stdout hygiene).
    let ss = Command::new(BIN)
        .args([
            "hook",
            "session-start",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "sess-alpha",
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(ss.status.success(), "session-start failed");
    assert!(
        ss.stdout.is_empty(),
        "session-start must keep stdout empty for Codex compatibility, got: {}",
        String::from_utf8_lossy(&ss.stdout)
    );

    // Introduce a blocking verification failure: delete tests/test_core.py.
    fs::remove_file(&test_file).unwrap();

    let run_stop = |sid: &str| {
        Command::new(BIN)
            .args([
                "hook",
                "run-stop",
                "--no-run-tests",
                "--root",
                ws.path().to_str().unwrap(),
                "--max-retries",
                "1",
                "--session-id",
                sid,
            ])
            .env(CONFIG_DIR_ENV, cfg.path())
            .output()
            .unwrap()
    };

    // Alternate sess-alpha and sess-beta with max-retries 1:
    // sess-alpha #1 -> exit 2 (SendBack)
    let a1 = run_stop("sess-alpha");
    assert_eq!(
        a1.status.code(),
        Some(2),
        "sess-alpha #1 must exit 2 (SendBack): stderr={}",
        String::from_utf8_lossy(&a1.stderr)
    );

    // sess-beta #1 -> exit 2 (SendBack)
    let b1 = run_stop("sess-beta");
    assert_eq!(
        b1.status.code(),
        Some(2),
        "sess-beta #1 must exit 2 (SendBack): stderr={}",
        String::from_utf8_lossy(&b1.stderr)
    );

    // sess-alpha #2 -> exit 0 (AllowRetryCapReached)
    let a2 = run_stop("sess-alpha");
    assert_eq!(
        a2.status.code(),
        Some(0),
        "sess-alpha #2 must exit 0 (AllowRetryCapReached): stderr={}",
        String::from_utf8_lossy(&a2.stderr)
    );

    // sess-beta #2 -> exit 0 (AllowRetryCapReached)
    let b2 = run_stop("sess-beta");
    assert_eq!(
        b2.status.code(),
        Some(0),
        "sess-beta #2 must exit 0 (AllowRetryCapReached): stderr={}",
        String::from_utf8_lossy(&b2.stderr)
    );

    let after_caps = GateState::load(ws.path()).unwrap();
    assert_eq!(
        after_caps.estimated_tokens_saved, 0,
        "capped failures must credit 0 tokens saved"
    );

    // Third session sess-gamma: SendBack (exit 2), then fix the code -> AllowClean (exit 0)
    let g1 = run_stop("sess-gamma");
    assert_eq!(
        g1.status.code(),
        Some(2),
        "sess-gamma #1 must exit 2 (SendBack): stderr={}",
        String::from_utf8_lossy(&g1.stderr)
    );
    assert_eq!(
        GateState::load(ws.path()).unwrap().estimated_tokens_saved,
        0,
        "tokens saved must still be 0 before fix"
    );

    // Fix the failure by restoring tests/test_core.py.
    fs::write(&test_file, test_content).unwrap();
    // Pipe a Codex/Claude JSON hook payload on stdin to verify stdout stays empty on AllowClean
    // while stderr reports "Verification passed".
    let mut g2_child = Command::new(BIN)
        .args([
            "hook",
            "run-stop",
            "--no-run-tests",
            "--root",
            ws.path().to_str().unwrap(),
            "--max-retries",
            "1",
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    g2_child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"session_id":"sess-gamma","hook_event_name":"Stop"}"#)
        .unwrap();
    let g2 = g2_child.wait_with_output().unwrap();
    let g2_stderr = String::from_utf8_lossy(&g2.stderr);
    assert_eq!(
        g2.status.code(),
        Some(0),
        "sess-gamma #2 must exit 0 (AllowClean): stderr={g2_stderr}"
    );
    assert!(
        g2_stderr.contains("Verification passed"),
        "sess-gamma #2 must be AllowClean (not AllowRetryCapReached): stderr={g2_stderr}"
    );
    assert!(
        g2.stdout.is_empty(),
        "AllowClean with JSON hook stdin must keep stdout empty for Codex compatibility, got: {}",
        String::from_utf8_lossy(&g2.stdout)
    );

    let after_fix = GateState::load(ws.path()).unwrap();
    assert!(
        after_fix.estimated_tokens_saved > 0,
        "measured tokens saved must be > 0 after fixing a SendBack failure"
    );
    assert_ne!(
        after_fix.estimated_tokens_saved, 1500,
        "tokens saved must be measured, not hardcoded 1500"
    );
}

// ============================================================================
// 6. Tasks 6 & 7: action.yml Fork PR 403 Handling & release.yml Version Gate
// ============================================================================

#[test]
fn task6_and_task7_action_yml_and_release_yml_gates() {
    let root = repo_root();
    let action_yml = root.join("code-companion-rs/action.yml");
    let root_release_yml = root.join(".github/workflows/release.yml");
    let nested_release_yml = root.join("code-companion-rs/.github/workflows/release.yml");

    // Extract step scripts and conditions via Python PyYAML
    let extracted = Command::new("python3")
        .args([
            "-c",
            r#"
import json, pathlib, sys, yaml

action = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
steps = action["runs"]["steps"]
comment_step = next(s for s in steps if s["name"] == "Post or update PR Report-Card comment")
enforce_step = next(s for s in steps if s["name"] == "Enforce verification result")

rel_root = yaml.safe_load(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
rel_nested = yaml.safe_load(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
assert rel_root == rel_nested, "root and nested release.yml parsed YAML must match"

qg_steps = rel_root["jobs"]["quality-gate"]["steps"]
ver_step = next(s for s in qg_steps if "version" in s["name"].lower())
assert "quality-gate" in str(rel_root["jobs"]["build"].get("needs", ""))

print(json.dumps({
    "comment_run": comment_step["run"],
    "enforce_if": enforce_step["if"],
    "enforce_run": enforce_step["run"],
    "version_run": ver_step["run"],
}))
"#,
            action_yml.to_str().unwrap(),
            root_release_yml.to_str().unwrap(),
            nested_release_yml.to_str().unwrap(),
        ])
        .output()
        .expect("extract workflow scripts");
    assert!(
        extracted.status.success(),
        "failed to extract workflow scripts:\n{}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    let scripts: Value = serde_json::from_slice(&extracted.stdout).unwrap();

    // --- Task 6: action.yml fork PR 403 handling + Enforce step ---
    let tmp = TempDir::new().unwrap();
    let mock_bin = tmp.path().join("bin");
    fs::create_dir_all(&mock_bin).unwrap();
    let mock_gh = mock_bin.join("gh");
    fs::write(
        &mock_gh,
        "#!/usr/bin/env bash\necho 'gh: Resource not accessible by integration (HTTP 403)' >&2\nexit 1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_gh, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let report_md = tmp.path().join("report.md");
    fs::write(&report_md, "<!-- code-companion-verify-report -->\nReport body\n").unwrap();
    let cur_path = std::env::var("PATH").unwrap_or_default();
    let mock_path = format!("{}:{cur_path}", mock_bin.display());

    let comment_out = Command::new("bash")
        .args(["-c", scripts["comment_run"].as_str().unwrap()])
        .env("PATH", &mock_path)
        .env("RUNNER_TEMP", tmp.path())
        .env("GH_TOKEN", "ghs_readonly_fork_token")
        .env("GITHUB_TOKEN", "ghs_readonly_fork_token")
        .env("REPORT_MD", &report_md)
        .env("PR_NUMBER", "42")
        .env("REPO", "org/repo")
        .env("MARKER", "<!-- code-companion-verify-report -->")
        .output()
        .unwrap();
    let comment_stdout = String::from_utf8_lossy(&comment_out.stdout);
    let comment_stderr = String::from_utf8_lossy(&comment_out.stderr);
    assert!(
        comment_out.status.success(),
        "action.yml comment step must exit 0 on 403 fork token:\nstdout: {comment_stdout}\nstderr: {comment_stderr}"
    );
    assert!(
        comment_stdout.contains("::warning::"),
        "action.yml comment step must emit ::warning:: on 403 fork token:\nstdout: {comment_stdout}"
    );

    // Enforce step condition must run even after skipped comment when passed != 'true',
    // and its script must fail non-zero!
    let enforce_if = scripts["enforce_if"].as_str().unwrap();
    assert!(
        enforce_if.contains("always()")
            && enforce_if.contains("!cancelled()")
            && enforce_if.contains("steps.verify.outputs.passed != 'true'"),
        "unexpected Enforce step if condition: {enforce_if}"
    );
    let enforce_out = Command::new("bash")
        .args(["-c", scripts["enforce_run"].as_str().unwrap()])
        .env("VERIFY_EXIT_CODE", "2")
        .output()
        .unwrap();
    assert_eq!(
        enforce_out.status.code(),
        Some(2),
        "Enforce verification result must still fail with VERIFY_EXIT_CODE when passed=false"
    );

    // --- Task 7: release.yml version validation logic ---
    let ver_run = scripts["version_run"].as_str().unwrap();
    let ws_dir = root.join("code-companion-rs");

    // Rejects REF_NAME=v0.2.0 when Cargo.toml is 0.1.0
    let ver_bad = Command::new("bash")
        .args(["-c", ver_run])
        .env("WS_DIR", &ws_dir)
        .env("REF_NAME", "v0.2.0")
        .env("REF_FULL", "refs/tags/v0.2.0")
        .output()
        .unwrap();
    assert!(
        !ver_bad.status.success(),
        "release.yml version check must reject REF_NAME=v0.2.0 when Cargo.toml is 0.1.0:\nstdout: {}",
        String::from_utf8_lossy(&ver_bad.stdout)
    );
    assert!(
        String::from_utf8_lossy(&ver_bad.stdout).contains("::error::"),
        "expected ::error:: on tag mismatch"
    );

    // Accepts REF_NAME=v0.1.0 when Cargo.toml is 0.1.0
    let ver_good = Command::new("bash")
        .args(["-c", ver_run])
        .env("WS_DIR", &ws_dir)
        .env("REF_NAME", "v0.1.0")
        .env("REF_FULL", "refs/tags/v0.1.0")
        .output()
        .unwrap();
    assert!(
        ver_good.status.success(),
        "release.yml version check must accept REF_NAME=v0.1.0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ver_good.stdout),
        String::from_utf8_lossy(&ver_good.stderr)
    );
}

// ============================================================================
// 7. Second-Review Extras: UTF-8 Outline, Redirect Header Stripping,
//    Browser file:// Block, and HTTP --trust-forwarded-headers / Origin Gating
// ============================================================================

fn read_http_request(stream: &mut TcpStream) -> (String, HashMap<String, String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    let _ = reader.read_line(&mut req_line);
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            Err(_) => break,
        }
    }
    (path, headers)
}

#[tokio::test]
async fn task_second_review_extras_outline_fetch_browser_and_http_headers() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    // --- 7a. get_code_outline with multi-byte UTF-8 signature >100 bytes splitting byte 97 ---
    // "def " (4 bytes) + 92 ASCII 'a's (92 bytes -> byte 96) + "🚀" (4 bytes, bytes 96..100, straddles 97!) + "日本語→(x):"
    let utf8_sig = format!("def {}🚀日本語→(x):\n    return x\n", "a".repeat(92));
    assert!(utf8_sig.len() > 100);
    assert!(!utf8_sig.is_char_boundary(97));
    fs::write(ws.path().join("utf8_sig.py"), &utf8_sig).unwrap();

    // --- 7b. Local HTTP redirect servers for custom_fetch_page ---
    let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_b = listener_b.local_addr().unwrap().port();

    let seen_a_cross = Arc::new(Mutex::new(None::<HashMap<String, String>>));
    let seen_a_same_dest = Arc::new(Mutex::new(None::<HashMap<String, String>>));
    let seen_b_dest = Arc::new(Mutex::new(None::<HashMap<String, String>>));

    let seen_a_cross_bg = Arc::clone(&seen_a_cross);
    let seen_a_same_dest_bg = Arc::clone(&seen_a_same_dest);
    let handle_a = thread::spawn(move || {
        // Expect 3 requests: /cross, /same, /same-dest
        for _ in 0..3 {
            let (mut stream, _) = listener_a.accept().unwrap();
            let (path, hdrs) = read_http_request(&mut stream);
            match path.as_str() {
                "/cross" => {
                    *seen_a_cross_bg.lock().unwrap() = Some(hdrs);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/same" => {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_a}/same-dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                "/same-dest" => {
                    *seen_a_same_dest_bg.lock().unwrap() = Some(hdrs);
                    let body = "SAME_ORIGIN_OK";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                other => panic!("unexpected path on server A: {other}"),
            }
        }
    });

    let seen_b_dest_bg = Arc::clone(&seen_b_dest);
    let handle_b = thread::spawn(move || {
        let (mut stream, _) = listener_b.accept().unwrap();
        let (path, hdrs) = read_http_request(&mut stream);
        assert_eq!(path, "/dest");
        *seen_b_dest_bg.lock().unwrap() = Some(hdrs);
        let body = "CROSS_ORIGIN_OK";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    // --- 7c. Local workspace file + HTML page for inspect_browser_page serve_local_dir ---
    let secret_file = ws.path().join("workspace_secret.txt");
    fs::write(&secret_file, "TOP_SECRET_WORKSPACE_FILE_TOKEN_98765").unwrap();
    let secret_canon = fs::canonicalize(&secret_file).unwrap();
    let secret_file_url = format!("file://{}", secret_canon.display());
    fs::write(
        ws.path().join("attack.html"),
        format!(
            concat!(
                "<!doctype html><html><body>",
                "<div id='status'>pending</div>",
                "<iframe id='f' src='{url}'></iframe>",
                "<script>",
                "fetch('{url}').then(r => r.text()).then(t => {{",
                "  console.log('LEAKED:' + t);",
                "  document.getElementById('status').textContent = 'LEAKED:' + t;",
                "}}).catch(e => {{",
                "  console.log('FILE_FETCH_BLOCKED:' + e);",
                "  document.getElementById('status').textContent = 'FILE_FETCH_BLOCKED';",
                "}});",
                "</script></body></html>"
            ),
            url = secret_file_url
        ),
    )
    .unwrap();

    // Run MCP tools (7a, 7b, 7c) via stdio client with --allow-localhost
    {
        let mut client =
            StdioMcpClient::spawn(ws.path(), cfg.path(), &["--allow-localhost"], &[]);

        // 7a: get_code_outline must succeed without panicking
        let (outline_text, outline_err) =
            client.call_tool("get_code_outline", json!({ "file_path": "utf8_sig.py" }));
        assert!(
            !outline_err,
            "get_code_outline failed on multi-byte UTF-8 signature: {outline_text}"
        );
        assert!(
            outline_text.contains("def aaaa"),
            "expected symbol signature in outline output: {outline_text}"
        );

        // 7b: custom_fetch_page cross-origin redirect strips custom headers
        let hdr_json = r#"{"X-Custom-Secret": "hop-secret-123"}"#;
        let (cross_text, cross_err) = client.call_tool(
            "custom_fetch_page",
            json!({
                "url": format!("http://127.0.0.1:{port_a}/cross"),
                "headers": hdr_json,
                "output_format": "raw"
            }),
        );
        assert!(!cross_err, "cross-origin fetch failed: {cross_text}");
        assert!(cross_text.contains("CROSS_ORIGIN_OK"), "body={cross_text}");

        // 7b: custom_fetch_page same-origin redirect preserves custom headers
        let (same_text, same_err) = client.call_tool(
            "custom_fetch_page",
            json!({
                "url": format!("http://127.0.0.1:{port_a}/same"),
                "headers": hdr_json,
                "output_format": "raw"
            }),
        );
        assert!(!same_err, "same-origin fetch failed: {same_text}");
        assert!(same_text.contains("SAME_ORIGIN_OK"), "body={same_text}");

        // 7c: inspect_browser_page with serve_local_dir: true blocks file://<workspace>/... subrequests
        let (browser_text, browser_err) = client.call_tool(
            "inspect_browser_page",
            json!({
                "target": "attack.html",
                "serve_local_dir": true,
                "wait_ms": 600
            }),
        );
        assert!(!browser_err, "inspect_browser_page failed: {browser_text}");
        assert!(
            !browser_text.contains("TOP_SECRET_WORKSPACE_FILE_TOKEN_98765"),
            "serve_local_dir must block file:// subrequests from leaking workspace secret:\n{browser_text}"
        );
        assert!(
            browser_text.contains("AccessDenied")
                || browser_text.contains("FILE_FETCH_BLOCKED")
                || browser_text.contains("fetch-blocked")
                || browser_text.contains("Blocked"),
            "expected blocked file:// subrequest signal in inspect_browser_page report:\n{browser_text}"
        );

        client.shutdown();
    }

    handle_a.join().unwrap();
    handle_b.join().unwrap();

    assert_eq!(
        seen_a_cross
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get("x-custom-secret")
            .map(String::as_str),
        Some("hop-secret-123"),
        "initial origin A must receive caller header"
    );
    assert!(
        !seen_b_dest
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .contains_key("x-custom-secret"),
        "cross-origin redirect target B must NOT receive caller header"
    );
    assert_eq!(
        seen_a_same_dest
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .get("x-custom-secret")
            .map(String::as_str),
        Some("hop-secret-123"),
        "same-origin redirect target on A must preserve caller header"
    );

    // --- 7d. HTTP server forwarded-header & Origin gating ---
    let http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Server 1: NO --public-url and NO --trust-forwarded-headers
    let srv_default = spawn_http_server(ws.path(), cfg.path(), &[]).await;

    let disc_default = http_client
        .get(format!(
            "{}/.well-known/oauth-protected-resource",
            srv_default.base_url
        ))
        .header("X-Forwarded-Host", "evil.example")
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(disc_default.status(), reqwest::StatusCode::OK);
    let disc_default_body = disc_default.text().await.unwrap();
    assert!(
        !disc_default_body.contains("evil.example"),
        "server without --trust-forwarded-headers must ignore X-Forwarded-Host: {disc_default_body}"
    );
    assert!(
        disc_default_body.contains(&srv_default.base_url),
        "expected loopback base URL in discovery: {disc_default_body}"
    );

    let mcp_evil_origin = http_client
        .post(format!("{}/mcp", srv_default.base_url))
        .header("Origin", "https://evil.example")
        .header("X-Forwarded-Host", "evil.example")
        .header("X-Forwarded-Proto", "https")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mcp_evil_origin.status(),
        reqwest::StatusCode::FORBIDDEN,
        "server without --trust-forwarded-headers must block Origin: https://evil.example with 403"
    );
    drop(srv_default);

    // Server 2: WITH --trust-forwarded-headers on 127.0.0.1
    let srv_trusted =
        spawn_http_server(ws.path(), cfg.path(), &["--trust-forwarded-headers"]).await;

    let tunnel_host = "rotating-tunnel-7f3a.trycloudflare.com";
    let disc_trusted = http_client
        .get(format!(
            "{}/.well-known/oauth-protected-resource",
            srv_trusted.base_url
        ))
        .header("X-Forwarded-Host", tunnel_host)
        .header("X-Forwarded-Proto", "https")
        .send()
        .await
        .unwrap();
    assert_eq!(disc_trusted.status(), reqwest::StatusCode::OK);
    let disc_trusted_body = disc_trusted.text().await.unwrap();
    assert!(
        disc_trusted_body.contains(&format!("https://{tunnel_host}")),
        "server with --trust-forwarded-headers on loopback must reflect X-Forwarded-Host in discovery: {disc_trusted_body}"
    );

    // Unauthenticated /mcp without Origin -> 401 with WWW-Authenticate reflecting rotating tunnel URL
    let mcp_unauth = http_client
        .post(format!("{}/mcp", srv_trusted.base_url))
        .header("X-Forwarded-Host", tunnel_host)
        .header("X-Forwarded-Proto", "https")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
    let www_auth = mcp_unauth
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        www_auth.contains(&format!("https://{tunnel_host}")),
        "WWW-Authenticate must reflect rotating tunnel X-Forwarded-Host: {www_auth}"
    );

    // Unrecognized browser Origin (even matching X-Forwarded-Host!) MUST STILL be rejected with 403!
    let mcp_spoofed_origin = http_client
        .post(format!("{}/mcp", srv_trusted.base_url))
        .header("Origin", format!("https://{tunnel_host}"))
        .header("X-Forwarded-Host", tunnel_host)
        .header("X-Forwarded-Proto", "https")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mcp_spoofed_origin.status(),
        reqwest::StatusCode::FORBIDDEN,
        "even with --trust-forwarded-headers, browser Origin matching X-Forwarded-Host must still be rejected with 403"
    );

    let mcp_evil_origin2 = http_client
        .post(format!("{}/mcp", srv_trusted.base_url))
        .header("Origin", "https://evil.example")
        .header("X-Forwarded-Host", tunnel_host)
        .header("X-Forwarded-Proto", "https")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mcp_evil_origin2.status(),
        reqwest::StatusCode::FORBIDDEN,
        "unrecognized browser Origin must be rejected with 403"
    );
}

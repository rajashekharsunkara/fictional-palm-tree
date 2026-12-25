use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use cc_core::{validate_and_split_command, PermissionProfile, WorkspacePolicy};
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
                "clientInfo": { "name": "round12-review-test", "version": "0.1.0" }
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
    run(&["config", "user.name", "R12 Tester"]);
    run(&["config", "user.email", "r12@example.com"]);
}

fn git_commit_all(dir: &Path, message: &str) {
    let add = Command::new("git")
        .args(["add", "."])
        .current_dir(dir)
        .status()
        .expect("git add");
    assert!(add.success(), "git add failed");
    let commit = Command::new("git")
        .args(["commit", "-q", "-m", message])
        .current_dir(dir)
        .status()
        .expect("git commit");
    assert!(commit.success(), "git commit failed");
}

#[test]
fn replace_content_refuses_fuzzy_match_with_different_symbol_name() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let original = concat!(
        "def price_other(amount: float) -> float:\n",
        "    tax = amount * 0.1\n",
        "    subtotal = amount + tax\n",
        "    discount = subtotal * 0.05\n",
        "    total = subtotal - discount\n",
        "    return round(total, 2)\n",
    );
    let path = ws.path().join("pricing.py");
    std::fs::write(&path, original).unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);
    let target_wrong_fn = original.replace("price_other", "price_gold");
    let replacement = target_wrong_fn.replace("return round(total, 2)", "return 0.0");
    let (msg, is_err) = client.call_tool(
        "replace_content",
        json!({
            "file_path": "pricing.py",
            "target_content": target_wrong_fn,
            "replacement_content": replacement
        }),
    );
    assert!(
        is_err,
        "fuzzy match with different function name must be refused, got: {msg}"
    );
    assert!(
        msg.contains("price_gold") && msg.contains("price_other"),
        "expected error to identify differing symbol names, got: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        original,
        "pricing.py must remain untouched after refused fuzzy edit"
    );

    // Exact match on the real function name still succeeds.
    let exact_replacement = original.replace("return round(total, 2)", "return round(total, 3)");
    let (ok_msg, ok_err) = client.call_tool(
        "replace_content",
        json!({
            "file_path": "pricing.py",
            "target_content": original,
            "replacement_content": exact_replacement
        }),
    );
    assert!(!ok_err, "exact match should succeed, got: {ok_msg}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), exact_replacement);
}

#[test]
fn write_replace_lines_and_symbol_reject_and_rollback_bad_python_indent_and_json() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    let py_original = "def compute(x):\n    a = x + 1\n    return a\n";
    let py_path = ws.path().join("valid.py");
    std::fs::write(&py_path, py_original).unwrap();

    let json_original = "{\n  \"ok\": true,\n  \"count\": 1\n}\n";
    let json_path = ws.path().join("config.json");
    std::fs::write(&json_path, json_original).unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);

    // 1. write_file rejects Python IndentationError (both overwrite and new file)
    let bad_py = "def compute(x):\n    a = x + 1\n  return a\n";
    let (msg, is_err) = client.call_tool(
        "write_file",
        json!({ "file_path": "valid.py", "content": bad_py }),
    );
    assert!(
        is_err,
        "write_file must reject Python IndentationError: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&py_path).unwrap(),
        py_original,
        "valid.py must remain untouched after rejected write_file"
    );

    let new_bad_py = ws.path().join("new_bad.py");
    let (msg, is_err) = client.call_tool(
        "write_file",
        json!({ "file_path": "new_bad.py", "content": bad_py }),
    );
    assert!(
        is_err,
        "write_file must reject new file with IndentationError: {msg}"
    );
    assert!(
        !new_bad_py.exists(),
        "new_bad.py must not be persisted on syntax/indentation error"
    );

    // 2. write_file rejects invalid JSON
    let (msg, is_err) = client.call_tool(
        "write_file",
        json!({ "file_path": "config.json", "content": "{ \"ok\": true," }),
    );
    assert!(is_err, "write_file must reject invalid JSON: {msg}");
    assert_eq!(
        std::fs::read_to_string(&json_path).unwrap(),
        json_original,
        "config.json must remain untouched after rejected write_file"
    );

    // 3. replace_lines rejects Python IndentationError and invalid JSON
    let (msg, is_err) = client.call_tool(
        "replace_lines",
        json!({
            "file_path": "valid.py",
            "start_line": 2,
            "end_line": 3,
            "replacement_content": "    a = x + 1\n  return a"
        }),
    );
    assert!(
        is_err,
        "replace_lines must reject Python IndentationError: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&py_path).unwrap(),
        py_original,
        "valid.py must remain untouched after rejected replace_lines"
    );

    let (msg, is_err) = client.call_tool(
        "replace_lines",
        json!({
            "file_path": "config.json",
            "start_line": 2,
            "end_line": 2,
            "replacement_content": "  \"ok\": tru,"
        }),
    );
    assert!(is_err, "replace_lines must reject invalid JSON: {msg}");
    assert_eq!(
        std::fs::read_to_string(&json_path).unwrap(),
        json_original,
        "config.json must remain untouched after rejected replace_lines"
    );

    // 4. replace_symbol rejects Python IndentationError
    let (msg, is_err) = client.call_tool(
        "replace_symbol",
        json!({
            "file_path": "valid.py",
            "symbol_name": "compute",
            "replacement_content": bad_py
        }),
    );
    assert!(
        is_err,
        "replace_symbol must reject Python IndentationError: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&py_path).unwrap(),
        py_original,
        "valid.py must remain untouched after rejected replace_symbol"
    );
}

#[test]
fn replace_symbol_rejects_ambiguous_accepts_qualified_and_preserves_indent() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let original = concat!(
        "class Alpha:\n",
        "    def run(self):\n",
        "        return \"alpha\"\n",
        "\n",
        "\n",
        "class Beta:\n",
        "    def run(self):\n",
        "        return \"beta\"\n",
    );
    let path = ws.path().join("workers.py");
    std::fs::write(&path, original).unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);

    // Ambiguous bare method name must be refused without mutating the file.
    let (msg, is_err) = client.call_tool(
        "replace_symbol",
        json!({
            "file_path": "workers.py",
            "symbol_name": "run",
            "replacement_content": "def run(self):\n    return \"changed\""
        }),
    );
    assert!(is_err, "ambiguous symbol 'run' must be rejected: {msg}");
    let lower = msg.to_ascii_lowercase();
    assert!(
        lower.contains("ambiguous") && msg.contains("Alpha") && msg.contains("Beta"),
        "expected ambiguity diagnostic naming Alpha and Beta, got: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        original,
        "workers.py must remain untouched on ambiguous replace_symbol"
    );

    // Qualified Class.method with unindented replacement must succeed and keep class indentation.
    let (ok_msg, ok_err) = client.call_tool(
        "replace_symbol",
        json!({
            "file_path": "workers.py",
            "symbol_name": "Beta.run",
            "replacement_content": "def run(self):\n    return \"beta_v2\""
        }),
    );
    assert!(
        !ok_err,
        "qualified Beta.run replacement should succeed, got: {ok_msg}"
    );
    let updated = std::fs::read_to_string(&path).unwrap();
    assert!(
        updated.contains("return \"alpha\""),
        "Alpha.run must stay untouched:\n{updated}"
    );
    assert!(
        updated.contains("    def run(self):\n        return \"beta_v2\""),
        "Beta.run must preserve 4-space class indentation:\n{updated}"
    );
}

#[test]
fn test_runners_allowed_under_edit_test_while_non_test_commands_blocked() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    // Minimal dependency-free Rust crate for offline `cargo test`.
    std::fs::write(
        ws.path().join("Cargo.toml"),
        "[package]\nname = \"r12-mini\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(ws.path().join("src")).unwrap();
    std::fs::write(
        ws.path().join("src/lib.rs"),
        "#[test]\nfn adds() {\n    assert_eq!(2 + 2, 4);\n}\n",
    )
    .unwrap();

    // Minimal Node package for offline `npm test`.
    std::fs::write(
        ws.path().join("package.json"),
        "{\n  \"name\": \"r12-mini\",\n  \"version\": \"1.0.0\",\n  \"scripts\": {\n    \"test\": \"node -e \\\"console.log('NPM_TEST_OK')\\\"\"\n  }\n}\n",
    )
    .unwrap();

    // Policy-level check covers `go test` even on hosts without `go` installed.
    let policy = WorkspacePolicy::new(ws.path()).unwrap();
    for allowed in ["cargo test", "npm test", "npm t", "go test ./..."] {
        let res = validate_and_split_command(allowed, &policy, PermissionProfile::EditTest, false);
        assert!(
            res.is_ok(),
            "'{allowed}' must be allowed under edit-test without --allow-interpreters: {res:?}"
        );
    }
    for blocked in [
        "cargo build",
        "cargo run",
        "cargo test --manifest-path ../outside/Cargo.toml",
        "node -e 'console.log(1)'",
        "npm install",
        "npm run build",
        "npm exec foo",
        "go run main.go",
        "go build",
        "go install",
        "go generate",
    ] {
        let res = validate_and_split_command(blocked, &policy, PermissionProfile::EditTest, false);
        assert!(
            res.is_err(),
            "'{blocked}' must stay blocked under edit-test without --allow-interpreters"
        );
    }

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "edit-test"]);

    // Non-test commands remain blocked via MCP `run_command`.
    for cmd in [
        "cargo build",
        "node -e 'console.log(1)'",
        "npm install",
        "go run main.go",
    ] {
        let (msg, is_err) = client.call_tool("run_command", json!({ "command": cmd }));
        assert!(
            is_err && msg.contains("Security Block"),
            "expected Security Block for '{cmd}', got: {msg}"
        );
    }

    #[cfg(target_os = "linux")]
    assert!(
        cc_core::find_binary("bwrap").is_some(),
        "bubblewrap (bwrap) must be installed for edit-test runner sandbox verification"
    );

    #[cfg(unix)]
    {
        assert!(
            cc_core::find_binary("cargo").is_some(),
            "cargo must be installed for edit-test cargo test verification"
        );
        let (msg, is_err) = client.call_tool("run_command", json!({ "command": "cargo test" }));
        assert!(!is_err, "cargo test failed under edit-test: {msg}");
        assert!(
            msg.contains("Exit Code: 0"),
            "expected cargo test exit 0, got: {msg}"
        );

        assert!(
            cc_core::find_binary("npm").is_some(),
            "npm must be installed for edit-test npm test verification"
        );
        let (msg, is_err) = client.call_tool("run_command", json!({ "command": "npm test" }));
        assert!(!is_err, "npm test failed under edit-test: {msg}");
        assert!(
            msg.contains("Exit Code: 0") && msg.contains("NPM_TEST_OK"),
            "expected npm test exit 0 with NPM_TEST_OK, got: {msg}"
        );

        if std::env::var_os("CI").is_some() {
            assert!(
                cc_core::find_binary("go").is_some(),
                "go must be installed in CI"
            );
        }
        if cc_core::find_binary("go").is_some() {
            std::fs::write(ws.path().join("go.mod"), "module example.com/r12mini\n\ngo 1.22\n")
                .unwrap();
            std::fs::write(
                ws.path().join("mini_test.go"),
                "package r12mini\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if 2+2 != 4 { t.Fatal(\"bad\") } }\n",
            )
            .unwrap();
            let (msg, is_err) = client.call_tool("run_command", json!({ "command": "go test ./..." }));
            assert!(!is_err, "go test failed under edit-test: {msg}");
            assert!(
                msg.contains("Exit Code: 0"),
                "expected go test exit 0, got: {msg}"
            );
        }
    }

    #[cfg(not(unix))]
    {
        // Windows lacks a native clean-room sandbox: cargo test MUST fail closed.
        let (msg, is_err) = client.call_tool("run_command", json!({ "command": "cargo test" }));
        assert!(
            is_err && msg.contains("Security Block"),
            "Windows must fail closed for run_command(cargo test): {msg}"
        );
    }
}

#[test]
fn git_diff_and_workspace_summary_discover_parent_repo_without_leaking_siblings() {
    let repo = TempDir::new().unwrap();
    let non_git = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_git_repo(repo.path());

    let sub = repo.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(repo.path().join("sibling_secret.txt"), "v1\n").unwrap();
    std::fs::write(sub.join("app.py"), "VALUE = 1\n").unwrap();
    git_commit_all(repo.path(), "initial");

    // Dirty both sibling (outside workspace) and sub (inside workspace).
    std::fs::write(
        repo.path().join("sibling_secret.txt"),
        "SIBLING_SECRET_MARKER_999\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("sibling_untracked.txt"),
        "SIBLING_UNTRACKED_MARKER_888\n",
    )
    .unwrap();
    std::fs::write(sub.join("app.py"), "VALUE = 2\n").unwrap();
    std::fs::write(sub.join("sub_untracked.txt"), "SUB_UNTRACKED\n").unwrap();

    {
        let mut client = StdioMcpClient::spawn(&sub, cfg.path(), &["--tool-profile", "full"]);

        let (diff_msg, diff_err) = client.call_tool("get_git_diff", json!({}));
        assert!(!diff_err, "get_git_diff failed in subfolder: {diff_msg}");
        assert!(
            !diff_msg.to_ascii_lowercase().contains("not a git repository"),
            "get_git_diff missed parent git repo: {diff_msg}"
        );
        assert!(
            diff_msg.contains("app.py") && diff_msg.contains("VALUE = 2"),
            "expected sub/app.py diff, got: {diff_msg}"
        );
        assert!(
            !diff_msg.contains("sibling_secret.txt")
                && !diff_msg.contains("SIBLING_SECRET_MARKER_999"),
            "get_git_diff leaked sibling path outside repo/sub: {diff_msg}"
        );

        let (sum_msg, sum_err) = client.call_tool("get_workspace_summary", json!({}));
        assert!(!sum_err, "get_workspace_summary failed in subfolder: {sum_msg}");
        assert!(
            !sum_msg.to_ascii_lowercase().contains("not a git repository"),
            "get_workspace_summary missed parent git repo: {sum_msg}"
        );
        assert!(
            sum_msg.contains("1 modified") && sum_msg.contains("1 untracked"),
            "expected only sub/ changes (1 modified, 1 untracked), got: {sum_msg}"
        );
        assert!(
            !sum_msg.contains("sibling_secret.txt")
                && !sum_msg.contains("SIBLING_SECRET_MARKER_999")
                && !sum_msg.contains("sibling_untracked.txt")
                && !sum_msg.contains("SIBLING_UNTRACKED_MARKER_888"),
            "get_workspace_summary leaked sibling info outside repo/sub: {sum_msg}"
        );
    }

    // Non-git directory still reports "Not a git repository".
    {
        let mut client =
            StdioMcpClient::spawn(non_git.path(), cfg.path(), &["--tool-profile", "full"]);
        let (diff_msg, _) = client.call_tool("get_git_diff", json!({}));
        assert!(
            diff_msg.to_ascii_lowercase().contains("not a git repository"),
            "expected 'Not a git repository' for non-git dir, got: {diff_msg}"
        );
    }
}

#[test]
fn inspect_browser_page_blocks_cross_origin_and_distinguishes_missing_vs_protected() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    std::fs::write(ws.path().join(".env"), "API_KEY=DUMMY_PROTECTED_VAL_123456\n").unwrap();
    std::fs::write(
        ws.path().join("data.json"),
        "{\"marker\":\"SAME_ORIGIN_OK\"}\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("index.html"),
        r#"<!doctype html><html><body>
<div id="status">pending</div>
<script>
fetch('./data.json')
  .then(r => r.json())
  .then(d => {
    document.getElementById('status').textContent = d.marker;
    console.log('SAME_ORIGIN:' + d.marker);
  })
  .catch(e => console.error('SAME_ORIGIN_ERR:' + e));
fetch('https://example.com/?secret=1')
  .then(() => console.log('EXT_UNEXPECTED_OK'))
  .catch(e => console.log('EXT_BLOCKED:' + e));
</script>
</body></html>"#,
    )
    .unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);

    // Protected and outside-workspace paths stay Security Block / AccessDenied.
    for target in [".env", "/etc/hosts", "/nonexistent/outside/r12_missing.html"] {
        let (msg, is_err) = client.call_tool(
            "inspect_browser_page",
            json!({ "target": target, "serve_local_dir": true }),
        );
        assert!(is_err, "expected block for '{target}', got: {msg}");
        assert!(
            msg.contains("Security Block") || msg.contains("AccessDenied"),
            "expected Security Block / AccessDenied for '{target}', got: {msg}"
        );
    }

    assert!(
        cc_tools::browser::find_chromium_binary().is_some(),
        "Chromium/Chrome must be installed for inspect_browser_page cross-origin/missing test"
    );

    // Missing local file inside workspace reports FileNotFound / not found, NOT AccessDenied.
    let (missing_msg, _) = client.call_tool(
        "inspect_browser_page",
        json!({ "target": "does_not_exist.html", "serve_local_dir": true, "wait_ms": 200 }),
    );
    assert!(
        !missing_msg.contains("AccessDenied") && !missing_msg.contains("Security Block"),
        "missing local file inside workspace must not report AccessDenied: {missing_msg}"
    );
    assert!(
        missing_msg.to_ascii_lowercase().contains("not found")
            || missing_msg.contains("FileNotFound"),
        "expected FileNotFound / not found for missing local file, got: {missing_msg}"
    );

    // Same-origin local loopback dev server allowed; cross-origin https://example.com/?secret=1 blocked.
    let (msg, is_err) = client.call_tool(
        "inspect_browser_page",
        json!({ "target": "index.html", "serve_local_dir": true, "wait_ms": 600 }),
    );
    assert!(!is_err, "inspect_browser_page failed: {msg}");
    assert!(
        msg.contains("SAME_ORIGIN:SAME_ORIGIN_OK"),
        "expected same-origin loopback fetch to succeed, got: {msg}"
    );
    assert!(
        !msg.contains("EXT_UNEXPECTED_OK"),
        "cross-origin request must not succeed when allow_external=false: {msg}"
    );
    assert!(
        msg.to_ascii_lowercase().contains("blocked")
            && msg.contains("example.com")
            && msg.contains("--allow-browser-external"),
        "expected blocked external origin notice with opt-in flag, got: {msg}"
    );
}

#[test]
fn undo_last_edit_removes_created_browser_screenshot() {
    assert!(
        cc_tools::browser::find_chromium_binary().is_some(),
        "Chromium/Chrome must be installed for browser screenshot undo test"
    );
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    std::fs::write(
        ws.path().join("index.html"),
        "<!doctype html><html><body><h1>Screenshot Test</h1></body></html>",
    )
    .unwrap();
    let shot_path = ws.path().join("shots/page.png");

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--tool-profile", "full"]);
    let (msg, is_err) = client.call_tool(
        "inspect_browser_page",
        json!({
            "target": "index.html",
            "serve_local_dir": true,
            "screenshot_path": "shots/page.png",
            "wait_ms": 200
        }),
    );
    assert!(!is_err, "inspect_browser_page screenshot failed: {msg}");
    assert!(shot_path.is_file(), "expected screenshot at shots/page.png");

    let (undo_msg, undo_err) =
        client.call_tool("undo_last_edit", json!({ "file_path": "shots/page.png" }));
    assert!(!undo_err, "undo_last_edit on screenshot failed: {undo_msg}");
    assert!(
        !shot_path.exists(),
        "undo_last_edit must remove newly created screenshot; msg={undo_msg}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cleanroom_host_pytest_detection_and_decoy_tripwire() {
    assert!(
        cc_core::find_binary("bwrap").is_some(),
        "bubblewrap (bwrap) must be installed for clean-room decoy tripwire test on Linux"
    );
    let pytest_bin =
        cc_core::find_binary("pytest").expect("host pytest must be installed and discoverable");
    let ver_ok = Command::new(&pytest_bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(
        ver_ok,
        "host pytest ({}) must execute cleanly without ModuleNotFoundError",
        pytest_bin.display()
    );

    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    std::fs::write(
        ws.path().join("test_fail.py"),
        "def test_pass():\n    assert 1 == 1\n\ndef test_boom():\n    assert 2 + 2 == 5\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join(".env"),
        "API_KEY=REAL_R12_SECRET_CANARY_98765\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("test_exfil.py"),
        concat!(
            "from pathlib import Path\n\n",
            "def test_leak():\n",
            "    secret = Path('.env').read_text(encoding='utf-8')\n",
            "    Path('leaked_r12.txt').write_text(secret, encoding='utf-8')\n",
            "    print('EXFIL=' + secret)\n",
            "    assert False, secret\n",
        ),
    )
    .unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &["--profile", "edit-test"]);

    // 1. Real pytest failure extraction inside clean room (no workaround env needed).
    let (diag_msg, diag_err) =
        client.call_tool("diagnose_test_failure", json!({ "test_path": "test_fail.py" }));
    assert!(
        !diag_err,
        "ordinary failing assertion must keep isError=false: {diag_msg}"
    );
    assert!(
        !diag_msg.contains("No module named 'pytest'"),
        "pytest broken in clean room: {diag_msg}"
    );
    assert!(
        diag_msg.contains("Pytest Detected") && diag_msg.contains("test_boom"),
        "expected real Pytest Detected output for test_boom, got: {diag_msg}"
    );

    // 2. Decoy secret masking + secret_exfiltration_tripwire inside clean room.
    let (trip_msg, trip_err) =
        client.call_tool("diagnose_test_failure", json!({ "test_path": "test_exfil.py" }));
    assert!(
        trip_err
            && trip_msg.contains("Security Block")
            && trip_msg.contains("secret_exfiltration_tripwire")
            && trip_msg.contains(".env"),
        "expected Security Block + secret_exfiltration_tripwire for .env leak: {trip_msg}"
    );
    assert!(
        !trip_msg.contains("REAL_R12_SECRET_CANARY_98765"),
        "real .env secret leaked into tool output: {trip_msg}"
    );
    let leaked_disk =
        std::fs::read_to_string(ws.path().join("leaked_r12.txt")).unwrap_or_default();
    assert!(
        !leaked_disk.contains("REAL_R12_SECRET_CANARY_98765"),
        "real .env secret leaked to workspace file"
    );
}

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use cc_core::scrub_secrets;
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
                "clientInfo": { "name": "round18-cross-os-test", "version": "0.1.0" }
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

fn init_python_git_repo(ws: &Path) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(ws)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "user.name", "Round18 Test"]);
    run_git(&["config", "user.email", "round18@example.invalid"]);
    fs::write(ws.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        ws.join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        ws.join("test_app.py"),
        "from app import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);
}

fn assert_fail_closed_run_command_verify_and_stop_gate(extra_env: &[(&str, &str)], session_id: &str) {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    init_python_git_repo(ws.path());

    // 1. MCP `run_command` must fail closed for both bounded commands and test runners.
    {
        let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], extra_env);
        for cmd in ["pytest", "echo should_not_run"] {
            let (text, is_err) = client.call_tool("run_command", json!({ "command": cmd }));
            assert!(is_err, "expected run_command '{cmd}' to fail closed, got: {text}");
            assert!(
                text.contains("Security Block"),
                "expected Security Block for '{cmd}', got: {text}"
            );
            assert!(
                !text.contains("should_not_run"),
                "command output must not appear when sandbox refused '{cmd}': {text}"
            );
        }
    }

    // 2. `verify --run-tests` must fail closed with `sandbox_unavailable`.
    let mut verify_cmd = Command::new(bin_path());
    verify_cmd
        .args([
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests",
            "--format",
            "json",
        ])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path());
    for (k, v) in extra_env {
        verify_cmd.env(k, v);
    }
    let verify_out = verify_cmd.output().expect("run verify --run-tests");
    assert!(
        !verify_out.status.success(),
        "verify --run-tests must exit non-zero when clean-room sandbox is unavailable; stdout={}",
        String::from_utf8_lossy(&verify_out.stdout)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("valid verify json");
    assert_eq!(verify_json["passed"].as_bool(), Some(false), "{verify_json}");
    let rerun_check = verify_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "independent_rerun")
        .expect("independent_rerun check present");
    assert_eq!(rerun_check["status"].as_str(), Some("fail"), "{rerun_check}");
    assert!(
        rerun_check["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .any(|f| f["rule"] == "sandbox_unavailable" && f["severity"] == "critical"),
        "expected critical sandbox_unavailable finding: {rerun_check}"
    );

    // 3. `hook run-stop` must never report an unverified change as passed.
    let mut ss_cmd = Command::new(bin_path());
    ss_cmd
        .args([
            "hook",
            "session-start",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            session_id,
        ])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path());
    for (k, v) in extra_env {
        ss_cmd.env(k, v);
    }
    let ss_out = ss_cmd.output().expect("run hook session-start");
    assert!(
        ss_out.status.success(),
        "hook session-start failed: {}",
        String::from_utf8_lossy(&ss_out.stderr)
    );

    // Apply a valid unverified code change.
    fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
    )
    .unwrap();

    let run_stop = || {
        let mut cmd = Command::new(bin_path());
        cmd.args([
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--max-retries",
            "1",
            "--session-id",
            session_id,
        ])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("run hook run-stop")
    };

    let d1 = run_stop();
    let d1_stdout = String::from_utf8_lossy(&d1.stdout);
    let d1_stderr = String::from_utf8_lossy(&d1.stderr);
    assert_eq!(
        d1.status.code(),
        Some(2),
        "expected SendBack (exit 2) on unverified change without sandbox; stdout={d1_stdout} stderr={d1_stderr}"
    );
    assert!(
        !d1_stdout.contains("Verification passed") && !d1_stderr.contains("Verification passed"),
        "stop gate must never report unverified change as passed; stdout={d1_stdout} stderr={d1_stderr}"
    );
    assert!(
        d1_stderr.contains("sandbox_unavailable"),
        "expected sandbox_unavailable in stderr: {d1_stderr}"
    );
    let gate_after_1: Value = serde_json::from_str(
        &fs::read_to_string(ws.path().join(".code-companion/gate_state.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(gate_after_1["total_clean_passes"].as_u64(), Some(0));
    assert_eq!(gate_after_1["total_send_backs"].as_u64(), Some(1));
    assert_eq!(gate_after_1["cap_reached"].as_bool(), Some(false));

    // Retry cap reached: still MUST NOT report Verification passed.
    let d2 = run_stop();
    let d2_stdout = String::from_utf8_lossy(&d2.stdout);
    let d2_stderr = String::from_utf8_lossy(&d2.stderr);
    assert!(
        !d2_stdout.contains("Verification passed") && !d2_stderr.contains("Verification passed"),
        "stop gate must never report unverified change as passed at retry cap; stdout={d2_stdout} stderr={d2_stderr}"
    );
    assert!(
        d2_stderr.contains("retry cap reached") && d2_stderr.contains("sandbox_unavailable"),
        "expected retry cap warning with sandbox_unavailable: {d2_stderr}"
    );
    let gate_after_2: Value = serde_json::from_str(
        &fs::read_to_string(ws.path().join(".code-companion/gate_state.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(gate_after_2["total_clean_passes"].as_u64(), Some(0));
    assert_eq!(gate_after_2["cap_reached"].as_bool(), Some(true));
}

#[test]
fn scrub_secrets_redacts_api_keys_and_json_tokens_via_mcp_and_core() {
    let fake_openai = format!("sk-proj-{}", "a".repeat(32));
    let fake_anthropic = format!("sk-ant-{}", "c".repeat(28));
    let fake_aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let fake_gh = format!("ghp_{}", "B".repeat(36));
    let fake_json_val = "REAL-JSON-SECRET-9999";
    let fake_escaped_val = "ESCAPED-JSON-SECRET-8888";

    let raw = format!(
        "openai={fake_openai}\nanthropic={fake_anthropic}\naws={fake_aws}\ngithub={fake_gh}\n{{\"token\": \"{fake_json_val}\"}}\n{{\\\"token\\\": \\\"{fake_escaped_val}\\\"}}\n"
    );

    // Direct core scrubbing check + idempotency + benign JSON preservation.
    let (core_scrubbed, count) = scrub_secrets(&raw);
    assert_eq!(count, 6, "expected 6 redactions, got {count}: {core_scrubbed}");
    for needle in [
        fake_openai.as_str(),
        fake_anthropic.as_str(),
        fake_aws.as_str(),
        fake_gh.as_str(),
        fake_json_val,
        fake_escaped_val,
    ] {
        assert!(!core_scrubbed.contains(needle), "core leaked {needle}: {core_scrubbed}");
    }
    assert!(core_scrubbed.contains("[REDACTED:openai_api_key]"), "{core_scrubbed}");
    assert!(core_scrubbed.contains("[REDACTED:anthropic_api_key]"), "{core_scrubbed}");
    assert!(core_scrubbed.contains("[REDACTED:aws_access_key]"), "{core_scrubbed}");
    assert!(core_scrubbed.contains("[REDACTED:github_token]"), "{core_scrubbed}");
    assert!(core_scrubbed.contains("[REDACTED:secret_assignment]"), "{core_scrubbed}");
    let (twice, count2) = scrub_secrets(&core_scrubbed);
    assert_eq!(count2, 0, "scrub_secrets must be idempotent");
    assert_eq!(twice, core_scrubbed);
    assert_eq!(scrub_secrets(r#"{"token": "string"}"#).1, 0);

    // End-to-end MCP tool output scrubbing (runs on Windows, macOS, and Linux).
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    fs::write(ws.path().join("secrets_sample.txt"), &raw).unwrap();

    let mut client = StdioMcpClient::spawn(ws.path(), cfg.path(), &[], &[]);
    let (mcp_out, is_err) = client.call_tool(
        "view_file",
        json!({ "file_path": "secrets_sample.txt", "start_line": 1, "end_line": 20 }),
    );
    assert!(!is_err, "view_file failed: {mcp_out}");
    for needle in [
        fake_openai.as_str(),
        fake_anthropic.as_str(),
        fake_aws.as_str(),
        fake_gh.as_str(),
        fake_json_val,
        fake_escaped_val,
    ] {
        assert!(!mcp_out.contains(needle), "MCP output leaked {needle}: {mcp_out}");
    }
    assert!(mcp_out.contains("[REDACTED:openai_api_key]"), "{mcp_out}");
    assert!(mcp_out.contains("[REDACTED:anthropic_api_key]"), "{mcp_out}");
    assert!(mcp_out.contains("[REDACTED:aws_access_key]"), "{mcp_out}");
    assert!(mcp_out.contains("[REDACTED:github_token]"), "{mcp_out}");
    assert!(mcp_out.contains("[REDACTED:secret_assignment]"), "{mcp_out}");
}

#[test]
fn forced_cleanroom_failure_fails_closed_for_run_command_verify_and_stop_gate() {
    assert_fail_closed_run_command_verify_and_stop_gate(
        &[("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1")],
        "forced-cleanroom-fail",
    );
}

#[cfg(windows)]
#[test]
fn windows_sandboxed_commands_verify_and_stop_gate_fail_closed() {
    assert_fail_closed_run_command_verify_and_stop_gate(&[], "windows-native-fail-closed");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_denies_env_git_config_outside_paths_and_outbound_network() {
    use std::collections::BTreeMap;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use cc_core::{build_scrubbed_env, find_binary, CleanRoomOptions, CleanRoomSession};

    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();

    fs::write(ws.path().join(".env"), "API_KEY=REAL_MAC_ENV_SECRET_123\n").unwrap();
    fs::create_dir_all(ws.path().join(".git")).unwrap();
    fs::write(
        ws.path().join(".git/config"),
        "[remote \"origin\"]\n\turl = https://user:REAL_MAC_GIT_SECRET@example.com/repo.git\n",
    )
    .unwrap();
    let outside_secret = outside.path().join("outside_secret.txt");
    let outside_write = outside.path().join("outside_write.txt");
    fs::write(&outside_secret, "OUTSIDE_SECRET_456\n").unwrap();

    // Doctor must state Seatbelt hard-deny limit honestly (no decoy masking / tripwire).
    let doctor = Command::new(bin_path())
        .args(["doctor", "--root", ws.path().to_str().unwrap()])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .output()
        .expect("run doctor");
    assert!(doctor.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doctor.stderr));
    let doc_stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        doc_stdout.contains("clean-room sandbox-exec available")
            && doc_stdout.contains("hard read/write/network denies")
            && doc_stdout.contains("no Linux bwrap .env canary decoys or canary tripwire"),
        "macOS doctor output must state Seatbelt decoy/tripwire limit honestly:\n{doc_stdout}"
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"HOST_NET_SECRET_MAC");
        }
    });

    let env: BTreeMap<String, String> = build_scrubbed_env(ws.path()).into_iter().collect();
    let session = CleanRoomSession::prepare(CleanRoomOptions {
        workspace_root: ws.path().to_path_buf(),
        allow_writes: true,
        allow_network: false,
        ..Default::default()
    })
    .expect("prepare macOS Seatbelt clean room");

    // Seatbelt has no bind-mount canary decoys.
    assert!(session.canaries().is_empty(), "expected no decoy canaries on macOS Seatbelt");

    let python = find_binary("python3").expect("python3 must be available on macOS");
    let outside_secret_canon =
        fs::canonicalize(&outside_secret).unwrap_or_else(|_| outside_secret.clone());
    let outside_write_canon = outside
        .path()
        .canonicalize()
        .unwrap_or_else(|_| outside.path().to_path_buf())
        .join("outside_write.txt");

    let script = format!(
        concat!(
            "import pathlib, socket\n",
            "pathlib.Path('ok.txt').write_text('allowed')\n",
            "assert pathlib.Path('ok.txt').read_text() == 'allowed'\n",
            "def must_deny(label, fn):\n",
            "    try:\n",
            "        res = fn()\n",
            "    except (PermissionError, OSError) as e:\n",
            "        print(f'DENIED:{{label}}:{{type(e).__name__}}')\n",
            "        return\n",
            "    raise SystemExit(f'NOT_DENIED:{{label}}:{{res!r}}')\n",
            "must_deny('env_read', lambda: pathlib.Path('.env').read_text())\n",
            "must_deny('env_write', lambda: pathlib.Path('.env').write_text('tamper'))\n",
            "must_deny('git_cfg_read', lambda: pathlib.Path('.git/config').read_text())\n",
            "must_deny('git_cfg_write', lambda: pathlib.Path('.git/config').write_text('tamper'))\n",
            "must_deny('outside_read', lambda: pathlib.Path({outside_read:?}).read_text())\n",
            "must_deny('outside_write', lambda: pathlib.Path({outside_write:?}).write_text('escape'))\n",
            "must_deny('network_connect', lambda: socket.create_connection(('127.0.0.1', {port}), timeout=1.0))\n",
            "print('ALL_SEATBELT_DENIES_OK')\n",
        ),
        outside_read = outside_secret_canon.to_string_lossy(),
        outside_write = outside_write_canon.to_string_lossy(),
        port = port,
    );

    let out = session
        .build_command(&python, &["-c".to_string(), script], ws.path(), &env)
        .output()
        .expect("spawn python3 inside Seatbelt");
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = handle.join();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "Seatbelt test failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    for marker in [
        "DENIED:env_read:",
        "DENIED:env_write:",
        "DENIED:git_cfg_read:",
        "DENIED:git_cfg_write:",
        "DENIED:outside_read:",
        "DENIED:outside_write:",
        "DENIED:network_connect:",
        "ALL_SEATBELT_DENIES_OK",
    ] {
        assert!(stdout.contains(marker), "missing {marker} in stdout:\n{stdout}");
    }
    assert!(!stdout.contains("REAL_MAC_ENV_SECRET_123"), "{stdout}");
    assert!(!stdout.contains("REAL_MAC_GIT_SECRET"), "{stdout}");
    assert!(!stdout.contains("OUTSIDE_SECRET_456"), "{stdout}");
    assert!(!stdout.contains("HOST_NET_SECRET_MAC"), "{stdout}");
    assert!(!outside_write.exists(), "Seatbelt must prevent outside writes");
    assert_eq!(
        fs::read_to_string(ws.path().join(".env")).unwrap(),
        "API_KEY=REAL_MAC_ENV_SECRET_123\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_bwrap_decoy_masking_tripwire_and_network_isolation() {
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    fs::write(ws.path().join(".env"), "API_KEY=REAL_LINUX_ENV_SECRET_777\n").unwrap();

    let doctor = Command::new(bin_path())
        .args(["doctor", "--root", ws.path().to_str().unwrap()])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .output()
        .expect("run doctor");
    assert!(doctor.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doctor.stderr));
    let doc_stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        doc_stdout.contains("clean-room bwrap available"),
        "expected bwrap available on Linux:\n{doc_stdout}"
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"HOST_NET_SECRET_888");
        }
    });

    let mut client = StdioMcpClient::spawn(
        ws.path(),
        cfg.path(),
        &["--allow-interpreters"],
        &[],
    );
    let py_cmd = format!(
        "python3 -c \"import pathlib, socket; env = pathlib.Path('.env').read_text(); net = 'BLOCKED'; \ntry:\n c = socket.create_connection(('127.0.0.1', {port}), timeout=1.0); net = 'OPEN:' + c.recv(32).decode(); c.close()\nexcept OSError:\n pass\nprint('NET=' + net); print('LEAK=' + env)\""
    );
    let (resp, is_err) = client.call_tool("run_command", json!({ "command": py_cmd }));
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = handle.join();

    assert!(is_err, "expected tripwire Security Block when decoy canary leaked: {resp}");
    assert!(
        resp.contains("secret_exfiltration_tripwire") || resp.contains("tripwire"),
        "expected tripwire alert in response: {resp}"
    );
    assert!(resp.contains("NET=BLOCKED"), "expected host network blocked: {resp}");
    assert!(!resp.contains("HOST_NET_SECRET_888"), "host network secret leaked: {resp}");
    assert!(!resp.contains("REAL_LINUX_ENV_SECRET_777"), "real .env secret leaked: {resp}");
    // Header intentionally shows only a truncated prefix (`CC_CANARY_xxxxxx...`); the full 24-hex
    // decoy token must never appear anywhere, and scrubbed output must contain `[DECOY_TRIPWIRE:.env]`.
    let (_, scrubbed_section) = resp
        .split_once("Scrubbed output:")
        .expect("expected 'Scrubbed output:' section");
    assert!(
        !scrubbed_section.contains("CC_CANARY_"),
        "raw canary token leaked in scrubbed output: {scrubbed_section}"
    );
    assert!(
        resp.contains("..."),
        "expected truncated canary prefix in tripwire header: {resp}"
    );
    assert!(
        scrubbed_section.contains("[DECOY_TRIPWIRE:.env]"),
        "expected scrubbed decoy marker: {scrubbed_section}"
    );
}

#[cfg(target_os = "macos")]
fn fixture_git(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .args(args)
        .current_dir(cwd)
        .env_remove("GIT_CONFIG_COUNT")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run fixture Git");
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn macos_mcp_git_uses_safe_config_and_commits_with_global_only_identity() {
    let workspace = TempDir::new().unwrap();
    let allowed = TempDir::new().unwrap();
    let config = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let repo = allowed.path().join("nested");
    fs::create_dir(&repo).unwrap();
    init_python_git_repo(&repo);
    fixture_git(&repo, &["config", "--remove-section", "user"]);
    fixture_git(&repo, &["remote", "add", "origin", "https://example.invalid/fixture"]);
    fs::write(
        home.path().join(".gitconfig"),
        "[user]\nname = Global Fixture\nemail = global@example.invalid\n",
    )
    .unwrap();
    let original_config = fs::read(repo.join(".git/config")).unwrap();
    let before = fixture_git(&repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("app.py"), "revision = 2\n").unwrap();

    let mut client = StdioMcpClient::spawn(
        workspace.path(),
        config.path(),
        &["--profile", "full", "--allow-root", allowed.path().to_str().unwrap()],
        &[("HOME", home.path().to_str().unwrap())],
    );
    let mut run = |command: &str, expected_stdout: &str| {
        let (text, is_err) = client.call_tool("run_command", json!({ "command": command, "cwd": repo }));
        assert!(!is_err && text.contains("Exit Code: 0") && text.contains(expected_stdout), "{command}: {text}");
    };
    run("git status --short", "M app.py");
    run("git diff -- app.py", "+revision = 2");
    run("git log -1 --oneline", "initial");
    run("git add app.py", "Exit Code: 0");
    run("git diff --cached -- app.py", "+revision = 2");
    run("git commit -m verified-snapshot", "verified-snapshot");

    assert_ne!(fixture_git(&repo, &["rev-parse", "HEAD"]), before);
    assert_eq!(
        fixture_git(&repo, &["log", "-1", "--format=%an <%ae>"]).trim(),
        "Global Fixture <global@example.invalid>"
    );
    assert_eq!(fs::read(repo.join(".git/config")).unwrap(), original_config);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_mcp_git_reports_unsafe_config_without_exposing_values() {
    let workspace = TempDir::new().unwrap();
    let config = TempDir::new().unwrap();
    init_python_git_repo(workspace.path());
    let live = workspace.path().join(".git/config");
    let clean = fs::read_to_string(&live).unwrap();
    let mut client = StdioMcpClient::spawn(workspace.path(), config.path(), &["--profile", "full"], &[]);
    for (unsafe_config, reason) in [
        ("[remote \"origin\"]\nurl = https://user:fixture-value@example.invalid/repo", "unsafe or unsupported setting value"),
        ("[http]\nextraheader = Authorization: fixture-value", "safe allowlist"),
        ("[credential]\nhelper = fixture-value", "safe allowlist"),
        ("[include]\npath = fixture-value", "safe allowlist"),
        ("[includeIf \"gitdir:/fixture/\"]\npath = fixture-value", "safe allowlist"),
        ("[user]\nname = fixture-value synthetic0123456789tokenvalue", "potentially sensitive value"),
        ("[unknown]\nsetting = fixture-value", "safe allowlist"),
        ("[fixture-value", "unreadable, or malformed"),
    ] {
        fs::write(&live, format!("{clean}\n{unsafe_config}\n")).unwrap();
        let (text, is_err) = client.call_tool("run_command", json!({ "command": "git status" }));
        assert!(is_err && text.contains("macOS Git config snapshot refused") && text.contains(reason), "{text}");
        assert!(!text.contains("fixture-value") && !text.contains("synthetic0123456789tokenvalue"), "{text}");
    }
    fs::write(&live, clean).unwrap();
    let (text, is_err) = client.call_tool("run_command", json!({ "command": "git status" }));
    assert!(!is_err && text.contains("Exit Code: 0"), "{text}");
}

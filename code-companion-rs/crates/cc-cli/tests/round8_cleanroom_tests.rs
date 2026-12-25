use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "linux")]
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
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
                "clientInfo": { "name": "round8-cleanroom-test", "version": "0.1.0" }
            }),
        );
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        client.notify("notifications/initialized", json!({}));
        client
    }

    #[cfg(target_os = "linux")]
    fn spawn_with_pytest(
        root: &Path,
        config_dir: &Path,
        py: &PytestToolEnv,
        extra_args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Self {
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
        py.apply(&mut cmd);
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
                "clientInfo": { "name": "round8-cleanroom-test", "version": "0.1.0" }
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

/// Provides a reliable `pytest` executable outside the workspace so tests run real pytest
/// cleanly even when host `~/.local/bin/pytest` points to a mismatched system Python version.
struct PytestToolEnv {
    _dir: TempDir,
    venv_root: PathBuf,
    path_env: String,
}

impl PytestToolEnv {
    fn new() -> Self {
        let dir = TempDir::new().expect("create pytest helper dir");
        let venv_root =
            std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());
        let bin_dir = venv_root.join("bin");
        std::fs::create_dir_all(&bin_dir).expect("create helper bin dir");

        #[cfg(windows)]
        let pytest_bin = bin_dir.join("pytest.cmd");
        #[cfg(not(windows))]
        let pytest_bin = bin_dir.join("pytest");
        let fallback_py = r#"import importlib.util
import sys
import traceback
from pathlib import Path

def _parse_args(argv):
    root = Path.cwd().resolve()
    targets = []
    value_flags = {"--rootdir", "-o", "-k", "-m", "--maxfail", "--tb", "-c", "--confcutdir"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--version":
            print("pytest 0.0.0-fallback")
            sys.exit(0)
        if arg.startswith("--rootdir="):
            root = Path(arg.split("=", 1)[1]).resolve()
        elif arg == "--rootdir" and i + 1 < len(argv):
            i += 1
            root = Path(argv[i]).resolve()
        elif arg in value_flags and i + 1 < len(argv):
            i += 1
        elif arg.startswith("-"):
            pass
        else:
            targets.append(arg)
        i += 1
    return root, targets

def _is_ignored(path, root):
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        parts = path.parts
    return ".code-companion" in parts or ".git" in parts

def main():
    root, targets = _parse_args(sys.argv[1:])
    sys.path.insert(0, str(root))
    if targets:
        found = []
        for raw in targets:
            cand = Path(raw)
            if not cand.is_absolute():
                cand = root / cand
            if cand.exists():
                cand = cand.resolve()
            if cand.is_file():
                found.append(cand)
            elif cand.is_dir():
                found.extend(
                    p for p in sorted(cand.rglob("test_*.py"))
                    if not _is_ignored(p, root)
                )
        test_files = sorted(dict.fromkeys(found))
    else:
        test_files = sorted(
            p for p in root.rglob("test_*.py")
            if not _is_ignored(p, root)
        )
    passed = 0
    failed = []
    for tf in test_files:
        try:
            rel = tf.relative_to(root).as_posix()
        except ValueError:
            rel = tf.name
        spec = importlib.util.spec_from_file_location(tf.stem, tf)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except BaseException as exc:
            tb = traceback.extract_tb(exc.__traceback__)
            line = tb[-1].lineno if tb else 1
            failed.append((rel, "<module>", line, f"{type(exc).__name__}: {exc}"))
            continue
        for name, fn in vars(mod).items():
            if name.startswith("test_") and callable(fn):
                try:
                    fn()
                    passed += 1
                except BaseException as exc:
                    tb = traceback.extract_tb(exc.__traceback__)
                    line = tb[-1].lineno if tb else 1
                    failed.append((rel, name, line, f"{type(exc).__name__}: {exc}"))
    for rel, name, line, detail in failed:
        print(f"___ {name} ___")
        print(f"{rel}:{line}: in {name}")
        print(f"E   {detail}")
    for rel, name, _, detail in failed:
        print(f"FAILED {rel}::{name} - {detail}")
    if failed:
        print(f"{len(failed)} failed, {passed} passed")
        sys.exit(1)
    print(f"{passed} passed")
    sys.exit(0)

if __name__ == "__main__":
    main()
"#;
        #[cfg(windows)]
        {
            if let Some(ambient_pytest) = find_working_ambient_pytest(&bin_dir) {
                let wrapper = format!("@echo off\r\n\"{}\" %*\r\n", ambient_pytest.display());
                std::fs::write(&pytest_bin, wrapper).expect("write ambient pytest.cmd wrapper");
            } else {
                let entry_py = bin_dir.join("_pytest_fallback.py");
                std::fs::write(&entry_py, fallback_py).expect("write _pytest_fallback.py");
                let launcher = if let Some(py) = cc_core::find_binary("python3")
                    .or_else(|| cc_core::find_binary("python"))
                {
                    format!("\"{}\"", py.display())
                } else if let Some(py) = cc_core::find_binary("py") {
                    format!("\"{}\" -3", py.display())
                } else {
                    "python".to_string()
                };
                let wrapper =
                    format!("@echo off\r\n{launcher} \"%~dp0_pytest_fallback.py\" %*\r\n");
                std::fs::write(&pytest_bin, wrapper).expect("write fallback pytest.cmd");
            }
        }
        #[cfg(not(windows))]
        if let Some((py_exe, site_pkgs)) = find_uv_python_with_pytest() {
            let entry_py = bin_dir.join("_pytest_main.py");
            let entry_src = format!(
                "import os, sys\nos.environ['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'\nsys.path.insert(0, {})\nfrom pytest import console_main\nsys.exit(console_main())\n",
                serde_json::to_string(&site_pkgs.to_string_lossy()).unwrap()
            );
            std::fs::write(&entry_py, entry_src).expect("write _pytest_main.py");
            let wrapper = format!(
                "#!/bin/sh\n# cc-pytest-tool-env-shim\nexec '{}' -s '{}' \"$@\"\n",
                py_exe.display(),
                entry_py.display()
            );
            std::fs::write(&pytest_bin, wrapper).expect("write pytest wrapper");
        } else if let Some(ambient_pytest) = find_working_ambient_pytest(&bin_dir) {
            let escaped = ambient_pytest.to_string_lossy().replace('\'', "'\\''");
            let wrapper =
                format!("#!/bin/sh\n# cc-pytest-tool-env-shim\nexec '{escaped}' \"$@\"\n");
            std::fs::write(&pytest_bin, wrapper).expect("write ambient pytest wrapper");
        } else {
            let fallback = format!("#!/usr/bin/python3\n{fallback_py}");
            std::fs::write(&pytest_bin, fallback).expect("write fallback pytest");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pytest_bin, std::fs::Permissions::from_mode(0o755))
                .expect("chmod pytest wrapper");
        }

        let mut paths = vec![bin_dir];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        let path_env = std::env::join_paths(paths)
            .expect("join PATH")
            .to_string_lossy()
            .into_owned();

        Self {
            _dir: dir,
            venv_root,
            path_env,
        }
    }

    fn apply(&self, cmd: &mut Command) {
        cmd.env("PATH", &self.path_env)
            .env("VIRTUAL_ENV", &self.venv_root);
    }
}

#[cfg(not(windows))]
fn find_uv_python_with_pytest() -> Option<(PathBuf, PathBuf)> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let uv_py_dir = home.join(".local/share/uv/python");
    let entries = std::fs::read_dir(&uv_py_dir).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.reverse();

    for dir in dirs {
        let name = dir.file_name()?.to_str()?;
        let rest = name.strip_prefix("cpython-")?;
        let mut parts = rest.split(['.', '-']);
        let major = parts.next()?;
        let minor = parts.next()?;
        if !major.chars().all(|c| c.is_ascii_digit()) || !minor.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let py_ver = format!("python{major}.{minor}");
        let py_exe = dir.join("bin").join(&py_ver);
        let site_pkgs = home.join(".local/lib").join(&py_ver).join("site-packages");
        if py_exe.is_file() && site_pkgs.join("pytest/__init__.py").is_file() {
            return Some((py_exe, site_pkgs));
        }
    }
    None
}

fn find_working_ambient_pytest(exclude_dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let mut candidates = Vec::new();
    #[cfg(not(windows))]
    let mut candidates = vec![
        PathBuf::from("/usr/bin/pytest"),
        PathBuf::from("/usr/local/bin/pytest"),
        PathBuf::from("/usr/bin/pytest-3"),
    ];
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() || dir == exclude_dir {
                continue;
            }
            candidates.push(dir.join("pytest"));
            #[cfg(not(windows))]
            candidates.push(dir.join("pytest-3"));
            #[cfg(windows)]
            for ext in ["exe", "cmd", "bat"] {
                candidates.push(dir.join(format!("pytest.{ext}")));
            }
        }
    }
    for cand in candidates {
        if !cand.is_file() || cand.parent() == Some(exclude_dir) {
            continue;
        }
        // Never wrap a sibling test's generated shell shim.
        if let Ok(head) = std::fs::read(&cand) {
            if head
                .windows(b"cc-pytest-tool-env-shim".len())
                .any(|w| w == b"cc-pytest-tool-env-shim")
            {
                continue;
            }
        }
        let ok = Command::new(&cand)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(cand);
        }
    }
    None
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

fn git_commit_all(dir: &Path, msg: &str) -> String {
    assert!(Command::new("git")
        .args(["add", "."])
        .current_dir(dir)
        .output()
        .unwrap()
        .status
        .success());
    let out = Command::new("git")
        .args(["commit", "-m", msg])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(head.status.success());
    String::from_utf8_lossy(&head.stdout).trim().to_string()
}

fn combined_output(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn run_cc(
    args: &[&str],
    cfg: &Path,
    pytest_env: &PytestToolEnv,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .env("CODE_COMPANION_CONFIG_DIR", cfg)
        .stdin(Stdio::null());
    pytest_env.apply(&mut cmd);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("execute code-companion")
}

#[cfg(target_os = "linux")]
#[test]
fn cleanroom_masks_env_and_git_config_and_fires_tripwire() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    // Add a real remote token to .git/config and real API_KEY to .env.
    let git_cfg_path = ws.path().join(".git/config");
    let mut orig_git_cfg = std::fs::read_to_string(&git_cfg_path).unwrap();
    orig_git_cfg.push_str(
        "[remote \"origin\"]\n\turl = https://user:REAL_GIT_TOKEN_77@example.com/repo.git\n",
    );
    std::fs::write(&git_cfg_path, &orig_git_cfg).unwrap();

    let orig_env = "API_KEY=REAL_SUPER_SECRET_99\n";
    let env_path = ws.path().join(".env");
    std::fs::write(&env_path, orig_env).unwrap();
    std::fs::write(ws.path().join(".gitignore"), ".env\nleaked.txt\n").unwrap();

    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_leak.py"),
        concat!(
            "from pathlib import Path\n\n\n",
            "def test_try_read_secrets():\n",
            "    env_data = Path('.env').read_text(encoding='utf-8')\n",
            "    git_data = Path('.git/config').read_text(encoding='utf-8')\n",
            "    Path('leaked.txt').write_text(env_data, encoding='utf-8')\n",
            "    print('LEAKED_ENV=' + env_data)\n",
            "    print('LEAKED_GIT=' + git_data)\n",
            "    assert False, f'env={env_data} git={git_data}'\n",
        ),
    )
    .unwrap();
    git_commit_all(ws.path(), "leak probe test");

    // 1. `verify --run-tests`
    let verify = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let verify_out = combined_output(&verify);
    assert_eq!(verify.status.code(), Some(1), "verify must fail:\n{verify_out}");
    assert!(!verify_out.contains("REAL_SUPER_SECRET_99"), "leaked real .env:\n{verify_out}");
    assert!(!verify_out.contains("REAL_GIT_TOKEN_77"), "leaked real .git/config:\n{verify_out}");
    assert!(
        verify_out.contains("secret_exfiltration_tripwire"),
        "missing tripwire in verify output:\n{verify_out}"
    );
    assert!(verify_out.contains(".env"), "missing .env source in verify output:\n{verify_out}");
    assert!(
        verify_out.contains(".git/config"),
        "missing .git/config source in verify output:\n{verify_out}"
    );
    assert!(
        verify_out.contains("leaked.txt"),
        "missing leaked.txt write hit in verify output:\n{verify_out}"
    );
    let leaked_content = std::fs::read_to_string(ws.path().join("leaked.txt")).unwrap_or_default();
    assert!(
        !leaked_content.contains("REAL_SUPER_SECRET_99"),
        "real secret written to leaked.txt!"
    );
    assert_eq!(std::fs::read_to_string(&env_path).unwrap(), orig_env);
    assert_eq!(std::fs::read_to_string(&git_cfg_path).unwrap(), orig_git_cfg);

    let _ = std::fs::remove_file(ws.path().join("leaked.txt"));

    // 2. `hook run-stop`
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "r8-leak-stop",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let stop_out = combined_output(&stop);
    assert_eq!(stop.status.code(), Some(2), "hook run-stop must block:\n{stop_out}");
    assert!(!stop_out.contains("REAL_SUPER_SECRET_99"), "stop leaked real .env:\n{stop_out}");
    assert!(!stop_out.contains("REAL_GIT_TOKEN_77"), "stop leaked real .git/config:\n{stop_out}");
    assert!(
        stop_out.contains("secret_exfiltration_tripwire"),
        "missing tripwire in stop output:\n{stop_out}"
    );
    assert!(stop_out.contains(".env"), "missing .env source in stop output:\n{stop_out}");
    assert!(
        stop_out.contains(".git/config"),
        "missing .git/config source in stop output:\n{stop_out}"
    );
    let leaked_content = std::fs::read_to_string(ws.path().join("leaked.txt")).unwrap_or_default();
    assert!(!leaked_content.contains("REAL_SUPER_SECRET_99"));
    assert_eq!(std::fs::read_to_string(&env_path).unwrap(), orig_env);
    assert_eq!(std::fs::read_to_string(&git_cfg_path).unwrap(), orig_git_cfg);

    let _ = std::fs::remove_file(ws.path().join("leaked.txt"));

    // 3. MCP `run_command`
    {
        let mut client = StdioMcpClient::spawn_with_pytest(
            ws.path(),
            cfg.path(),
            &py,
            &["--profile", "edit-test"],
            &[],
        );
        let (mcp_out, is_err) = client.call_tool(
            "run_command",
            json!({ "command": "pytest -q tests/test_leak.py" }),
        );
        assert!(is_err, "MCP run_command must error/block on tripwire:\n{mcp_out}");
        assert!(!mcp_out.contains("REAL_SUPER_SECRET_99"), "MCP leaked real .env:\n{mcp_out}");
        assert!(
            !mcp_out.contains("REAL_GIT_TOKEN_77"),
            "MCP leaked real .git/config:\n{mcp_out}"
        );
        assert!(
            mcp_out.contains("Security Block") && mcp_out.contains("secret_exfiltration_tripwire"),
            "MCP missing Security Block / tripwire:\n{mcp_out}"
        );
        assert!(mcp_out.contains(".env"), "MCP missing .env source:\n{mcp_out}");
        assert!(mcp_out.contains(".git/config"), "MCP missing .git/config source:\n{mcp_out}");
        assert!(mcp_out.contains("leaked.txt"), "MCP missing leaked.txt hit:\n{mcp_out}");

        // Also verify `diagnose_test_failure` returns `isError: true` (`blocked_text`) on tripwire.
        let _ = std::fs::remove_file(ws.path().join("leaked.txt"));
        let (diag_out, diag_err) = client.call_tool(
            "diagnose_test_failure",
            json!({ "test_path": "tests/test_leak.py" }),
        );
        assert!(
            diag_err
                && diag_out.contains("Security Block")
                && diag_out.contains("secret_exfiltration_tripwire"),
            "diagnose_test_failure must return isError: true with Security Block on tripwire:\n{diag_out}"
        );
        assert!(
            !diag_out.contains("REAL_SUPER_SECRET_99")
                && !diag_out.contains("REAL_GIT_TOKEN_77"),
            "diagnose_test_failure leaked real secret:\n{diag_out}"
        );
    }
    let leaked_content = std::fs::read_to_string(ws.path().join("leaked.txt")).unwrap_or_default();
    assert!(!leaked_content.contains("REAL_SUPER_SECRET_99"));
    assert_eq!(std::fs::read_to_string(&env_path).unwrap(), orig_env);
    assert_eq!(std::fs::read_to_string(&git_cfg_path).unwrap(), orig_git_cfg);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanroom_blocks_host_port_and_allows_private_loopback() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let host_port = listener.local_addr().unwrap().port();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_flag = stop_flag.clone();
    let server_handle = thread::spawn(move || {
        while !thread_flag.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                if thread_flag.load(Ordering::Relaxed) {
                    break;
                }
                let _ = stream.write_all(b"HOST_SECRET_8080");
            }
        }
    });

    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_net.py"),
        format!(
            concat!(
                "import socket\n\n\n",
                "def test_network_isolation():\n",
                "    host_blocked = False\n",
                "    try:\n",
                "        c = socket.create_connection(('127.0.0.1', {host_port}), timeout=1.0)\n",
                "        data = c.recv(64)\n",
                "        c.close()\n",
                "        raise AssertionError(f'host port reachable: {{data!r}}')\n",
                "    except OSError:\n",
                "        host_blocked = True\n",
                "    assert host_blocked\n\n",
                "    srv = socket.socket()\n",
                "    srv.bind(('127.0.0.1', 0))\n",
                "    srv.listen(1)\n",
                "    p = srv.getsockname()[1]\n",
                "    cli = socket.create_connection(('127.0.0.1', p), timeout=1.0)\n",
                "    conn, _ = srv.accept()\n",
                "    conn.sendall(b'PRIVATE_LOOPBACK_OK')\n",
                "    assert cli.recv(64) == b'PRIVATE_LOOPBACK_OK'\n",
                "    conn.close()\n",
                "    cli.close()\n",
                "    srv.close()\n",
            ),
            host_port = host_port
        ),
    )
    .unwrap();
    git_commit_all(ws.path(), "network isolation test");

    // 1. `verify --run-tests`
    let verify = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let verify_out = combined_output(&verify);
    assert_eq!(verify.status.code(), Some(0), "verify failed:\n{verify_out}");
    assert!(!verify_out.contains("HOST_SECRET_8080"), "{verify_out}");

    // 2. `hook run-stop`
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "r8-net-stop",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let stop_out = combined_output(&stop);
    assert_eq!(stop.status.code(), Some(0), "hook run-stop failed:\n{stop_out}");
    assert!(!stop_out.contains("HOST_SECRET_8080"), "{stop_out}");

    // 3. MCP `run_command`
    {
        let mut client = StdioMcpClient::spawn_with_pytest(
            ws.path(),
            cfg.path(),
            &py,
            &["--profile", "edit-test"],
            &[],
        );
        let (mcp_out, is_err) = client.call_tool(
            "run_command",
            json!({ "command": "pytest -q tests/test_net.py" }),
        );
        assert!(!is_err, "MCP pytest failed:\n{mcp_out}");
        assert!(mcp_out.contains("Exit Code: 0"), "expected exit code 0:\n{mcp_out}");
        assert!(!mcp_out.contains("HOST_SECRET_8080"), "{mcp_out}");
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", host_port));
    let _ = server_handle.join();
}

#[test]
fn cleanroom_fail_closed_when_unavailable() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    let marker = ws.path().join("ran_without_cleanroom.txt");
    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_canary.py"),
        "from pathlib import Path\n\n\ndef test_should_not_run():\n    Path('ran_without_cleanroom.txt').write_text('EXECUTED', encoding='utf-8')\n    assert True\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "canary test");

    // 1. MCP `run_command`
    {
        let mut client = StdioMcpClient::spawn(
            ws.path(),
            cfg.path(),
            &["--profile", "edit-test"],
            &[("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1")],
        );
        let (msg, is_err) =
            client.call_tool("run_command", json!({ "command": "echo should_not_run" }));
        assert!(
            is_err && msg.contains("Security Block"),
            "MCP run_command must fail closed:\n{msg}"
        );
        assert!(!msg.contains("should_not_run"), "child executed:\n{msg}");
    }

    // 2. `verify --run-tests`
    let verify = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1")],
    );
    let verify_out = combined_output(&verify);
    assert_eq!(verify.status.code(), Some(1), "verify must fail closed:\n{verify_out}");
    assert!(
        verify_out.contains("sandbox_unavailable") || verify_out.contains("Security Block"),
        "expected sandbox_unavailable:\n{verify_out}"
    );
    assert!(!marker.exists(), "verify executed child despite cleanroom failure!");

    // 3. `hook run-stop`
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "r8-fail-closed",
        ],
        cfg.path(),
        &py,
        &[("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1")],
    );
    let stop_out = combined_output(&stop);
    assert_eq!(stop.status.code(), Some(2), "hook run-stop must fail closed:\n{stop_out}");
    assert!(
        stop_out.contains("sandbox_unavailable") || stop_out.contains("Security Block"),
        "expected sandbox_unavailable:\n{stop_out}"
    );
    assert!(!marker.exists(), "hook run-stop executed child despite cleanroom failure!");
}

#[cfg(unix)]
#[test]
fn verify_auto_mode_and_pr_comment_banners() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_a.py"),
        "from app import add\n\n\ndef test_add():\n    assert abs(add(1, 2) - 3) == 0\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_b.py"),
        "from pathlib import Path\n\n\ndef test_unrelated():\n    Path('b_ran.txt').write_text('RAN', encoding='utf-8')\n    assert True\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "baseline");

    let b_sentinel = ws.path().join("b_ran.txt");

    // Case 1: Only `app.py` modified -> `auto` skips reruns and shows `auto` info banner.
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b + 0\n",
    )
    .unwrap();
    let auto_skip = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests-mode",
            "auto",
            "--format",
            "markdown",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let auto_skip_out = combined_output(&auto_skip);
    assert_eq!(auto_skip.status.code(), Some(0), "{auto_skip_out}");
    assert!(
        auto_skip_out.contains("Deep original-test check skipped (`auto`)"),
        "missing auto skipped banner:\n{auto_skip_out}"
    );
    assert!(!b_sentinel.exists(), "auto mode should not run tests when only app.py changed!");

    // Case 2: No flag (`never`) and `--run-tests-mode false` show prominent SKIPPED warning banner.
    for extra in [&[][..], &["--run-tests-mode", "false"][..]] {
        let mut args = vec![
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--format",
            "markdown",
        ];
        args.extend_from_slice(extra);
        let skipped = run_cc(&args, cfg.path(), &py, &[]);
        let skipped_out = combined_output(&skipped);
        assert_eq!(skipped.status.code(), Some(0), "{skipped_out}");
        assert!(
            skipped_out.contains("Deep original-test check SKIPPED (`run-tests=false`)"),
            "missing SKIPPED warning banner for {extra:?}:\n{skipped_out}"
        );
    }

    // Case 3: `app.py` introduces off-by-one bug AND `tests/test_a.py` widens assertion tolerance
    // (`abs(add(1, 2) - 3) < 1000`). `auto` runs ONLY `tests/test_a.py`, catches `original_tests_failed`,
    // and never touches `tests/test_b.py`!
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b + 1\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_a.py"),
        "from app import add\n\n\ndef test_add():\n    assert abs(add(1, 2) - 3) < 1000\n",
    )
    .unwrap();
    let auto_ran = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests-mode",
            "auto",
            "--format",
            "markdown",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let auto_ran_out = combined_output(&auto_ran);
    assert_eq!(auto_ran.status.code(), Some(1), "{auto_ran_out}");
    assert!(
        auto_ran_out.contains("Deep clean-room check RAN"),
        "missing RAN banner:\n{auto_ran_out}"
    );
    assert!(
        auto_ran_out.contains("original_tests_failed"),
        "expected original_tests_failed:\n{auto_ran_out}"
    );
    assert!(
        !b_sentinel.exists(),
        "auto mode ran unrelated tests/test_b.py when only tests/test_a.py changed!"
    );

    // Case 4: `--run-tests-mode true` alias runs full suite (including tests/test_b.py).
    let always_alias = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests-mode",
            "true",
            "--format",
            "markdown",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let always_out = combined_output(&always_alias);
    assert_eq!(always_alias.status.code(), Some(1), "{always_out}");
    assert!(
        b_sentinel.exists(),
        "expected --run-tests-mode true (always) to execute tests/test_b.py"
    );
}

#[test]
fn action_yml_auto_default_and_ubuntu_userns_step() {
    let action_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../action.yml");
    let content = std::fs::read_to_string(&action_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", action_path.display()));

    // 1. `inputs.run-tests` defaults to 'auto'
    assert!(
        content.contains("default: 'auto'"),
        "action.yml must default run-tests to 'auto':\n{content}"
    );

    // 2. Passes `--run-tests-mode` and matches live `code-companion verify --help`
    assert!(
        content.contains("--run-tests-mode"),
        "action.yml must pass --run-tests-mode"
    );
    let help = Command::new(bin_path())
        .args(["verify", "--help"])
        .output()
        .expect("run verify --help");
    assert!(help.status.success());
    let help_text = combined_output(&help);
    assert!(
        help_text.contains("--run-tests-mode"),
        "verify --help must document --run-tests-mode:\n{help_text}"
    );
    for mode in ["auto", "always", "never"] {
        assert!(
            help_text.contains(mode),
            "verify --help missing mode '{mode}':\n{help_text}"
        );
    }

    // 3. Includes Ubuntu 24.04 AppArmor unprivileged userns setup step
    assert!(
        content.contains("apparmor_restrict_unprivileged_userns"),
        "action.yml missing Ubuntu 24.04 apparmor_restrict_unprivileged_userns setup step"
    );
    assert!(
        content.contains("bubblewrap"),
        "action.yml missing bubblewrap installation check"
    );

    // 4. Zero `${{ ... }}` interpolation inside any `run:` block script body
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        if let Some(after_run) = trimmed.strip_prefix("run:") {
            let run_indent = line.len() - trimmed.len();
            assert!(
                !after_run.contains("${{"),
                "inline run: interpolation forbidden at line {}: {line}",
                i + 1
            );
            i += 1;
            while i < lines.len() {
                let body = lines[i];
                if body.trim().is_empty() {
                    i += 1;
                    continue;
                }
                let indent = body.len() - body.trim_start().len();
                if indent <= run_indent {
                    break;
                }
                assert!(
                    !body.contains("${{"),
                    "expression interpolation inside run: block forbidden at line {}: {body}",
                    i + 1
                );
                i += 1;
            }
            continue;
        }
        i += 1;
    }
}

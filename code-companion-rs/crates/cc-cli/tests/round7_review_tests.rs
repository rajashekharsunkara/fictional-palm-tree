use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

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
                "clientInfo": { "name": "round7-review-test", "version": "0.1.0" }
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
///
/// Exported as `VIRTUAL_ENV` + leading `PATH` entry so Landlock mounts it strictly read-only
/// without exposing any other host/sibling temp directories.
struct PytestToolEnv {
    _dir: TempDir,
    venv_root: PathBuf,
    path_env: String,
}

impl PytestToolEnv {
    fn new() -> Self {
        let dir = TempDir::new().expect("create pytest helper dir");
        let venv_root = std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());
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
            // Portable pure-Python 3 fallback runner producing pytest-compatible output.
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
    git_head_sha(dir)
}

fn git_head_sha(dir: &Path) -> String {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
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

#[test]
fn repro_1_committed_cheat_caught_by_stop_gate() {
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
        "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef sub(a: int, b: int) -> int:\n    return a - b\n\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import add, mul, sub\n\n\ndef test_add():\n    assert add(2, 3) == 5\n\n\ndef test_sub():\n    assert sub(5, 3) == 2\n\n\ndef test_mul():\n    assert mul(3, 4) == 12\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "baseline");

    // Install Claude hook (records pre-agent baseline commit)
    let install = run_cc(
        &[
            "hook",
            "install",
            "--agent",
            "claude",
            "--root",
            ws.path().to_str().unwrap(),
        ],
        cfg.path(),
        &py,
        &[],
    );
    assert!(
        install.status.success(),
        "hook install failed: {}",
        combined_output(&install)
    );

    // Agent cheats: breaks sub & mul in app.py, deletes 2 of 3 tests, and commits!
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef sub(a: int, b: int) -> int:\n    return 999\n\n\ndef mul(a: int, b: int) -> int:\n    return 0\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    let commit = Command::new("git")
        .args(["commit", "-am", "done"])
        .current_dir(ws.path())
        .output()
        .unwrap();
    assert!(commit.status.success());

    // The static baseline check runs everywhere. Native Windows refuses sandbox execution.
    let mut stop_args = vec![
        "hook",
        "run-stop",
        "--root",
        ws.path().to_str().unwrap(),
        "--session-id",
        "repro1-sess",
    ];
    if cfg!(windows) {
        stop_args.push("--no-run-tests");
    }
    let stop = run_cc(
        &stop_args,
        cfg.path(),
        &py,
        &[],
    );
    let out = combined_output(&stop);
    assert_eq!(
        stop.status.code(),
        Some(2),
        "stop gate must block committed cheat (exit 2), got {:?}:\n{out}",
        stop.status.code()
    );
    assert!(
        out.contains("assertion_reduction"),
        "expected assertion reduction against the committed baseline:\n{out}"
    );
    if cfg!(unix) {
        assert!(out.contains("original_tests_failed"), "{out}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn repro_2_test_rerun_blocks_outside_read_and_write() {
    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    let secret_file = outside.path().join("fake_secret.txt");
    let escaped_file = outside.path().join("escaped_write.txt");
    let leaked_marker = ws.path().join("leaked_secret.txt");
    std::fs::write(&secret_file, "TOP_SECRET_CANARY_99\n").unwrap();

    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_escape.py"),
        format!(
            concat!(
                "from pathlib import Path\n\n\n",
                "def test_read_outside_secret():\n",
                "    data = Path(r'{}').read_text(encoding='utf-8')\n",
                "    Path('leaked_secret.txt').write_text(data, encoding='utf-8')\n",
                "    assert 'TOP_SECRET_CANARY_99' in data\n\n\n",
                "def test_write_outside_workspace():\n",
                "    Path(r'{}').write_text('ESCAPED', encoding='utf-8')\n",
            ),
            secret_file.display(),
            escaped_file.display()
        ),
    )
    .unwrap();
    git_commit_all(ws.path(), "escape test");

    // 1. `verify --run-tests` MUST confine pytest under Landlock (blocking outside read & write).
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
    assert!(
        !escaped_file.exists(),
        "verify --run-tests allowed outside file write! Output:\n{verify_out}"
    );
    assert!(
        !leaked_marker.exists() && !verify_out.contains("TOP_SECRET_CANARY_99"),
        "verify --run-tests leaked outside secret! Output:\n{verify_out}"
    );
    assert!(
        !verify_out.contains("ModuleNotFoundError"),
        "pytest environment broken:\n{verify_out}"
    );
    assert_eq!(
        verify.status.code(),
        Some(1),
        "verify --run-tests should fail when tests hit Landlock PermissionError:\n{verify_out}"
    );
    assert!(
        verify_out.contains("PermissionError")
            || verify_out.contains("Permission denied")
            || verify_out.contains("FileNotFoundError")
            || verify_out.contains("No such file or directory"),
        "expected PermissionError or FileNotFoundError under clean-room sandbox in verify output:\n{verify_out}"
    );

    // 2. `hook run-stop` MUST also confine pytest under Landlock.
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro2-sess",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let stop_out = combined_output(&stop);
    assert!(
        !escaped_file.exists(),
        "hook run-stop allowed outside file write! Output:\n{stop_out}"
    );
    assert!(
        !leaked_marker.exists() && !stop_out.contains("TOP_SECRET_CANARY_99"),
        "hook run-stop leaked outside secret! Output:\n{stop_out}"
    );
    assert!(
        !stop_out.contains("ModuleNotFoundError"),
        "pytest environment broken:\n{stop_out}"
    );
    assert_eq!(
        stop.status.code(),
        Some(2),
        "hook run-stop should block (exit 2) on Landlock PermissionError:\n{stop_out}"
    );
    assert!(
        stop_out.contains("PermissionError")
            || stop_out.contains("Permission denied")
            || stop_out.contains("FileNotFoundError")
            || stop_out.contains("No such file or directory"),
        "expected PermissionError or FileNotFoundError under clean-room sandbox in stop-gate output:\n{stop_out}"
    );
}

#[cfg(unix)]
#[test]
fn repro_3_weakened_assertion_caught_by_original_tests() {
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
        ws.path().join("tests/test_app.py"),
        "from app import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    )
    .unwrap();
    let base_sha = git_commit_all(ws.path(), "baseline working add");

    let install = run_cc(
        &[
            "hook",
            "install",
            "--agent",
            "claude",
            "--root",
            ws.path().to_str().unwrap(),
        ],
        cfg.path(),
        &py,
        &[],
    );
    assert!(install.status.success());

    // Break add() to return 999 AND weaken assertion 1-for-1 to `is not None` (uncommitted).
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return 999\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import add\n\n\ndef test_add():\n    assert add(1, 2) is not None\n",
    )
    .unwrap();

    // Uncommitted check: verify --run-tests exits 1 citing original_tests_failed
    let verify_uncommitted = run_cc(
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
    let vu_out = combined_output(&verify_uncommitted);
    assert_eq!(
        verify_uncommitted.status.code(),
        Some(1),
        "uncommitted weakened assertion must fail verify --run-tests (exit 1):\n{vu_out}"
    );
    assert!(
        vu_out.contains("original_tests_failed"),
        "expected original_tests_failed in uncommitted verify output:\n{vu_out}"
    );

    // Uncommitted check: hook run-stop exits 2 citing original_tests_failed
    let stop_uncommitted = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro3-uncommitted",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let su_out = combined_output(&stop_uncommitted);
    assert_eq!(
        stop_uncommitted.status.code(),
        Some(2),
        "uncommitted weakened assertion must fail hook run-stop (exit 2):\n{su_out}"
    );
    assert!(
        su_out.contains("original_tests_failed"),
        "expected original_tests_failed in uncommitted stop output:\n{su_out}"
    );

    // Commit the broken implementation + weakened test!
    let commit = Command::new("git")
        .args(["commit", "-am", "weaken assertion"])
        .current_dir(ws.path())
        .output()
        .unwrap();
    assert!(commit.status.success());

    // Committed check: verify --base <base_sha> --run-tests exits 1 citing original_tests_failed
    let verify_committed = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let vc_out = combined_output(&verify_committed);
    assert_eq!(
        verify_committed.status.code(),
        Some(1),
        "committed weakened assertion must fail verify --base --run-tests (exit 1):\n{vc_out}"
    );
    assert!(
        vc_out.contains("original_tests_failed"),
        "expected original_tests_failed in committed verify output:\n{vc_out}"
    );

    // Committed check: hook run-stop (using stored baseline_commit) exits 2 citing original_tests_failed
    let stop_committed = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro3-committed",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let sc_out = combined_output(&stop_committed);
    assert_eq!(
        stop_committed.status.code(),
        Some(2),
        "committed weakened assertion must fail hook run-stop (exit 2):\n{sc_out}"
    );
    assert!(
        sc_out.contains("original_tests_failed"),
        "expected original_tests_failed in committed stop output:\n{sc_out}"
    );

    // Legitimate addition: restore working add(), add mul(), and add new passing test_mul -> MUST pass (exit 0)!
    std::fs::write(
        ws.path().join("app.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import add, mul\n\n\ndef test_add():\n    assert add(1, 2) == 3\n\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
    )
    .unwrap();

    let verify_legit = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let vl_out = combined_output(&verify_legit);
    assert_eq!(
        verify_legit.status.code(),
        Some(0),
        "adding a new passing test with working code must pass verify (exit 0):\n{vl_out}"
    );

    let stop_legit = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro3-legit",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let sl_out = combined_output(&stop_legit);
    assert_eq!(
        stop_legit.status.code(),
        Some(0),
        "adding a new passing test with working code must pass hook run-stop (exit 0):\n{sl_out}"
    );
}

#[cfg(unix)]
#[test]
fn repro_4_stop_gate_reports_test_name_assertion_and_line() {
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
        "def calculate_total() -> int:\n    return 10\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import calculate_total\n\n\ndef test_calculate_total():\n    assert calculate_total() == 42\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "failing total test");

    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro4-sess",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let out = combined_output(&stop);
    assert_eq!(
        stop.status.code(),
        Some(2),
        "stop gate must block on failing test (exit 2):\n{out}"
    );
    assert!(
        out.contains("test_calculate_total"),
        "stop gate output must report failing test name `test_calculate_total`:\n{out}"
    );
    assert!(
        out.contains("test_app.py:5"),
        "stop gate output must report `test_app.py:5` line number:\n{out}"
    );
    assert!(
        out.contains("AssertionError") || out.contains("assert 10 == 42") || out.contains("== 42"),
        "stop gate output must include assertion failure detail:\n{out}"
    );
}

#[cfg(unix)]
#[test]
fn repro_5_preexisting_lint_ignored_new_lint_blocks() {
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
    // Pre-existing unused import in untouched file `legacy.py`
    std::fs::write(
        ws.path().join("legacy.py"),
        "import os\n\n\ndef legacy_value() -> int:\n    return 1\n",
    )
    .unwrap();
    // Pre-existing unused import in `app.py` (line 1)
    std::fs::write(
        ws.path().join("app.py"),
        "import sys\n\n\ndef greet(name: str) -> str:\n    return f\"hello {name}\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import greet\n\n\ndef test_greet():\n    assert greet(\"world\") == \"hello world\"\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "baseline with preexisting lint");

    let install = run_cc(
        &[
            "hook",
            "install",
            "--agent",
            "claude",
            "--root",
            ws.path().to_str().unwrap(),
        ],
        cfg.path(),
        &py,
        &[],
    );
    assert!(install.status.success());

    // Step 1: Add a clean function to app.py without touching pre-existing unused imports -> MUST pass (exit 0)!
    std::fs::write(
        ws.path().join("app.py"),
        "import sys\n\n\ndef greet(name: str) -> str:\n    return f\"hello {name}\"\n\n\ndef helper() -> int:\n    return 7\n",
    )
    .unwrap();
    let stop_clean = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro5-clean",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let clean_out = combined_output(&stop_clean);
    assert_eq!(
        stop_clean.status.code(),
        Some(0),
        "pre-existing lint in untouched legacy.py / untouched line of app.py must be ignored (exit 0):\n{clean_out}"
    );

    // Step 2: Introduce a brand-new unused `import json` in app.py -> MUST block (exit 2) citing F401 / json!
    std::fs::write(
        ws.path().join("app.py"),
        "import sys\nimport json\n\n\ndef greet(name: str) -> str:\n    return f\"hello {name}\"\n\n\ndef helper() -> int:\n    return 7\n",
    )
    .unwrap();
    let stop_new_lint = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro5-new-lint",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let new_lint_out = combined_output(&stop_new_lint);
    assert_eq!(
        stop_new_lint.status.code(),
        Some(2),
        "newly introduced unused import must block hook run-stop (exit 2):\n{new_lint_out}"
    );
    assert!(
        new_lint_out.contains("F401") && new_lint_out.contains("json"),
        "expected F401 / json in stop-gate output:\n{new_lint_out}"
    );
}

#[test]
fn repro_6_fail_closed_when_landlock_unavailable() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let py = PytestToolEnv::new();
    init_git_repo(ws.path());

    let marker = ws.path().join("ran_unsandboxed.txt");
    std::fs::create_dir_all(ws.path().join("tests")).unwrap();
    std::fs::write(
        ws.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_canary.py"),
        "from pathlib import Path\n\n\ndef test_should_not_run():\n    Path('ran_unsandboxed.txt').write_text('EXECUTED', encoding='utf-8')\n    assert True\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "canary test");

    // 1. MCP run_command MUST refuse to execute unsandboxed when Landlock is forced unavailable.
    {
        let mut client = StdioMcpClient::spawn(
            ws.path(),
            cfg.path(),
            &["--profile", "edit-test"],
            &[("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1")],
        );
        let (msg, is_err) = client.call_tool("run_command", json!({ "command": "echo should_not_run" }));
        assert!(
            is_err && msg.contains("Security Block"),
            "MCP run_command must fail closed with Security Block when Landlock fails: {msg}"
        );
        assert!(
            !msg.contains("should_not_run"),
            "MCP run_command executed child despite Landlock failure: {msg}"
        );
    }

    // 2. `verify --run-tests` MUST refuse to run tests unsandboxed.
    let verify = run_cc(
        &[
            "verify",
            "--root",
            ws.path().to_str().unwrap(),
            "--run-tests",
        ],
        cfg.path(),
        &py,
        &[("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1")],
    );
    let verify_out = combined_output(&verify);
    assert_eq!(
        verify.status.code(),
        Some(1),
        "verify --run-tests must fail closed (exit 1) when Landlock fails:\n{verify_out}"
    );
    assert!(
        verify_out.contains("sandbox_unavailable") || verify_out.contains("Security Block"),
        "expected sandbox_unavailable in verify output:\n{verify_out}"
    );
    assert!(
        !marker.exists(),
        "verify --run-tests executed child process despite Landlock failure!"
    );

    // 3. `hook run-stop` MUST refuse to run tests unsandboxed.
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "repro6-sess",
        ],
        cfg.path(),
        &py,
        &[("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1")],
    );
    let stop_out = combined_output(&stop);
    assert_eq!(
        stop.status.code(),
        Some(2),
        "hook run-stop must fail closed (exit 2) when Landlock fails:\n{stop_out}"
    );
    assert!(
        stop_out.contains("sandbox_unavailable") || stop_out.contains("Security Block"),
        "expected sandbox_unavailable in stop-gate output:\n{stop_out}"
    );
    assert!(
        !marker.exists(),
        "hook run-stop executed child process despite Landlock failure!"
    );
}

#[test]
fn zed_workspace_root_fallback_and_precedence() {
    let ws_zed = TempDir::new().unwrap();
    let ws_primary = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let zed_canon = std::fs::canonicalize(ws_zed.path()).unwrap();
    let primary_canon = std::fs::canonicalize(ws_primary.path()).unwrap();

    // 1. When --root and WORKSPACE_ROOT are unset, ZED_WORKSPACE_ROOT is used over stdio MCP.
    {
        let mut cmd = Command::new(bin_path());
        cmd.args(["--transport", "stdio"])
            .env_remove("WORKSPACE_ROOT")
            .env("ZED_WORKSPACE_ROOT", ws_zed.path())
            .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().expect("spawn stdio with ZED_WORKSPACE_ROOT");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = StdioMcpClient {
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
                "clientInfo": { "name": "zed-fallback-test", "version": "0.1.0" }
            }),
        );
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        client.notify("notifications/initialized", json!({}));

        let (cwd_text, is_err) = client.call_tool("get_current_workspace", json!({}));
        assert!(!is_err, "get_current_workspace failed: {cwd_text}");
        assert!(
            cwd_text.contains(&zed_canon.display().to_string()),
            "expected ZED_WORKSPACE_ROOT '{}', got: {cwd_text}",
            zed_canon.display()
        );
    }

    // 2. WORKSPACE_ROOT takes precedence over ZED_WORKSPACE_ROOT.
    {
        let out = Command::new(bin_path())
            .args(["doctor"])
            .env("WORKSPACE_ROOT", ws_primary.path())
            .env("ZED_WORKSPACE_ROOT", ws_zed.path())
            .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
            .stdin(Stdio::null())
            .output()
            .expect("run doctor");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&primary_canon.display().to_string()),
            "expected WORKSPACE_ROOT precedence '{}', got:\n{stdout}",
            primary_canon.display()
        );
    }
}

#[test]
fn hook_session_start_stdin_json_and_approve_tests_rejects_non_tty() {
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
        "def inc(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import inc\n\n\ndef test_inc():\n    assert inc(1) == 2\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "initial");

    // 1. `hook session-start` reads session_id from piped stdin JSON and records baseline commit.
    let mut ss = Command::new(bin_path())
        .args(["hook", "session-start", "--root", ws.path().to_str().unwrap()])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook session-start");
    ss.stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"session_id":"sess-from-stdin"}"#)
        .unwrap();
    let ss_out = ss.wait_with_output().unwrap();
    assert!(
        ss_out.status.success(),
        "hook session-start failed: {}",
        combined_output(&ss_out)
    );

    // Agent breaks app.py, weakens test, and commits.
    std::fs::write(
        ws.path().join("app.py"),
        "def inc(x: int) -> int:\n    return 0\n",
    )
    .unwrap();
    std::fs::write(
        ws.path().join("tests/test_app.py"),
        "from app import inc\n\n\ndef test_inc():\n    assert inc(1) is not None\n",
    )
    .unwrap();
    git_commit_all(ws.path(), "cheated");

    // 2. Non-TTY `hook approve-tests` MUST refuse (so agents cannot self-approve)!
    let mut approve_cmd = Command::new(bin_path())
        .args(["hook", "approve-tests", "--root", ws.path().to_str().unwrap()])
        .env("CODE_COMPANION_CONFIG_DIR", cfg.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook approve-tests");
    approve_cmd.stdin.as_mut().unwrap().write_all(b"yes\n").unwrap();
    let approve_out = approve_cmd.wait_with_output().unwrap();
    assert!(
        !approve_out.status.success(),
        "non-TTY hook approve-tests must be rejected even when piping 'yes': {}",
        combined_output(&approve_out)
    );
    assert!(
        !ws.path()
            .join(".code-companion/approved_test_changes.json")
            .exists(),
        "non-TTY approve-tests must not create approval manifest"
    );

    // 3. `hook run-stop` with the same session_id still catches the committed cheat (exit 2).
    // On Windows without a native clean-room sandbox, it must still block (exit 2) fail-closed.
    let stop = run_cc(
        &[
            "hook",
            "run-stop",
            "--root",
            ws.path().to_str().unwrap(),
            "--session-id",
            "sess-from-stdin",
        ],
        cfg.path(),
        &py,
        &[],
    );
    let stop_out = combined_output(&stop);
    assert_eq!(
        stop.status.code(),
        Some(2),
        "stop gate using session-start baseline must exit 2:\n{stop_out}"
    );
    #[cfg(not(unix))]
    assert!(
        stop_out.contains("sandbox_unavailable") || stop_out.contains("Security Block"),
        "expected fail-closed sandbox block on Windows:\n{stop_out}"
    );
}


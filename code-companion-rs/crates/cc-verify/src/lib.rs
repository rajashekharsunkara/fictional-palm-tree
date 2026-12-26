//! `cc-verify` — Verification checks pack, PR report-card formatter,
//! minimal signed agent hooks, capped-retry stop gate, and agent-config scanner.

pub mod checks;
pub mod diff;
pub mod format;
pub mod hits;
pub mod hooks;

pub use checks::{
    CheckId, CheckResult, CheckStatus, ClaimMismatch, Finding, RerunResult, RerunStatus,
    RunTestsMode, Severity, VerificationReport, VerifierEngine, VerifyOptions,
};
pub use diff::{
    collect_git_diff, current_git_head_or_empty_tree, parse_unified_diff, DiffHunk, DiffLine,
    DiffLineKind, FileChangeKind, FileDiff, ParsedDiff, GIT_EMPTY_TREE_SHA,
};
pub use format::{format_json, format_markdown, format_report, format_text, ReportFormat};
pub use hits::{CheckHitStats, CheckHitStore};
pub use hooks::{
    approve_current_test_changes, ensure_baseline_recorded, evaluate_stop_gate,
    evaluate_stop_gate_with_options, extract_session_id_from_hook_json, install_hook,
    record_session_start, reset_gate_state, scan_agent_configs, uninstall_hook,
    AgentConfigScanReport, AgentKind, ApprovedTestChangeRecord, ApprovedTestChangesManifest,
    DiscoveredHook, GateOutcome, GateState, HookScanFinding, HookScanIssueKind,
    InstalledHookRecord, InstalledHooksManifest, StopGateDecision, DEFAULT_MAX_RETRIES,
};

use thiserror::Error;

/// Errors returned by `cc-verify` operations.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("git error: {0}")]
    Git(String),
    #[error("hook configuration error: {0}")]
    Hook(String),
    #[error("invalid regex: {0}")]
    Regex(#[from] regex::Error),
}

pub type Result<T> = std::result::Result<T, VerifyError>;

/// Ensure `<workspace>/.code-companion/` exists with a `.gitignore` containing `*\n`.
pub(crate) fn ensure_state_dir(workspace_root: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let dir = workspace_root.join(".code-companion");
    std::fs::create_dir_all(&dir)?;
    let gitignore = dir.join(".gitignore");
    if !gitignore.exists() {
        std::fs::write(&gitignore, "*\n")?;
    }
    Ok(dir)
}

/// Resolve the config directory (`CODE_COMPANION_CONFIG_DIR` override or `$XDG_CONFIG_HOME/code-companion` / `$HOME/.config/code-companion` / `%USERPROFILE%\.config\code-companion`).
pub(crate) fn resolve_config_dir() -> std::path::PathBuf {
    cc_core::tokens::default_config_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("code-companion-config"))
}

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    pub struct EnvRestore {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl EnvRestore {
        pub fn set(key: &'static str, val: impl AsRef<std::ffi::OsStr>) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
            Self { key, prev }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            if let Some(ref prev) = self.prev {
                std::env::set_var(self.key, prev);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    /// Provides a working `pytest` executable outside the workspace and sets `PATH` + `VIRTUAL_ENV`
    /// while held (caller MUST hold `crate::TEST_ENV_LOCK`).
    pub struct PytestToolEnv {
        _dir: TempDir,
        _path_restore: EnvRestore,
        _venv_restore: EnvRestore,
    }

    impl PytestToolEnv {
        pub fn new() -> Self {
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
                    let wrapper = format!("@echo off\r\n{launcher} \"%~dp0_pytest_fallback.py\" %*\r\n");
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
            let path_env = std::env::join_paths(paths).expect("join PATH");
            let path_restore = EnvRestore::set("PATH", path_env);
            let venv_restore = EnvRestore::set("VIRTUAL_ENV", &venv_root);

            Self {
                _dir: dir,
                _path_restore: path_restore,
                _venv_restore: venv_restore,
            }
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
            if !major.chars().all(|c| c.is_ascii_digit())
                || !minor.chars().all(|c| c.is_ascii_digit())
            {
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

    pub fn init_git_repo(dir: &Path) {
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git available");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
    }

    pub fn git_commit_all(dir: &Path, msg: &str) -> String {
        let add = Command::new("git")
            .args(["add", "-A"])
            .current_dir(dir)
            .output()
            .expect("git add");
        assert!(add.status.success());
        let commit = Command::new("git")
            .args(["commit", "-m", msg])
            .current_dir(dir)
            .output()
            .expect("git commit");
        assert!(
            commit.status.success(),
            "git commit failed: {}",
            String::from_utf8_lossy(&commit.stderr)
        );
        let head = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(dir)
            .output()
            .expect("git rev-parse HEAD");
        assert!(head.status.success());
        String::from_utf8_lossy(&head.stdout).trim().to_string()
    }
}

//! Linux Landlock kernel filesystem containment for sandboxed subprocesses.
//!
//! Uses raw Linux syscalls (`prctl(PR_SET_NO_NEW_PRIVS)`, `SYS_landlock_create_ruleset`,
//! `SYS_landlock_add_rule`, `SYS_landlock_restrict_self`) handling ABI v1..v3+ gracefully.
//! On non-Linux targets (or when `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` is set),
//! preparation fails closed with `io::ErrorKind::Unsupported`.

use std::io;
#[cfg(not(target_os = "linux"))]
use std::path::{Path, PathBuf};

fn check_forced_landlock_fail() -> io::Result<()> {
    if std::env::var_os("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL").is_some_and(|v| v == "1") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock forced unavailable via CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs;
    use std::io;
    use std::mem::size_of;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr;

    use crate::binary::home_dir;
    use super::check_forced_landlock_fail;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock FS access rights (ABI v1)
    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    // Landlock FS access rights (ABI v2)
    const ACCESS_FS_REFER: u64 = 1 << 13;

    // Landlock FS access rights (ABI v3)
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

    const ACCESS_FS_ABI_V1: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;

    const ACCESS_RO_DIR: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    const ACCESS_RO_FILE: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[derive(Debug, Clone)]
    struct PreparedRule {
        path: CString,
        allowed_access: u64,
    }

    /// Pre-resolved Landlock ruleset safe to apply inside `CommandExt::pre_exec`.
    #[derive(Debug, Clone)]
    pub struct PreparedLandlockSandbox {
        abi: i64,
        handled_access_fs: u64,
        rules: Vec<PreparedRule>,
    }

    fn handled_fs_for_abi(abi: i64) -> u64 {
        let mut mask = ACCESS_FS_ABI_V1;
        if abi >= 2 {
            mask |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            mask |= ACCESS_FS_TRUNCATE;
        }
        mask
    }

    fn rw_file_access_for_abi(abi: i64) -> u64 {
        let mut mask = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;
        if abi >= 3 {
            mask |= ACCESS_FS_TRUNCATE;
        }
        mask
    }

    fn push_rule_if_exists(
        rules: &mut Vec<PreparedRule>,
        path: &Path,
        dir_access: u64,
        file_access: u64,
    ) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        let access = if meta.is_dir() {
            dir_access
        } else {
            file_access
        };
        if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
            rules.push(PreparedRule {
                path: cpath,
                allowed_access: access,
            });
        }
    }

    pub fn landlock_abi_version() -> io::Result<i64> {
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(abi)
        }
    }

    fn canonicalize_or_owned(path: &Path) -> PathBuf {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    impl PreparedLandlockSandbox {
        /// Collects and validates Landlock rules before `fork`/`exec`.
        ///
        /// Creating `sandbox_home` and `sandbox_tmp` happens here so `apply()` only issues raw
        /// syscalls and never invokes `std::fs` or reads process environment locks after `fork`.
        pub fn prepare(
            workspace_root: &Path,
            extra_roots: &[PathBuf],
            allow_writes: bool,
        ) -> io::Result<Self> {
            Self::prepare_with_ro_roots(workspace_root, extra_roots, &[], allow_writes)
        }

        /// Collects and validates Landlock rules before `fork`/`exec`, with explicit
        /// read-write (`extra_rw_roots`, subject to `allow_writes`) and strictly read-only
        /// (`extra_ro_roots`, always read-only even when `allow_writes == true`) extra roots.
        pub fn prepare_with_ro_roots(
            workspace_root: &Path,
            extra_rw_roots: &[PathBuf],
            extra_ro_roots: &[PathBuf],
            allow_writes: bool,
        ) -> io::Result<Self> {
            check_forced_landlock_fail()?;

            let abi = landlock_abi_version()?;
            if abi < 1 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Landlock ABI version < 1",
                ));
            }

            let handled = handled_fs_for_abi(abi);
            let rw_file = rw_file_access_for_abi(abi);

            let canon_workspace = canonicalize_or_owned(workspace_root);
            let sandbox_home = canon_workspace.join(".code-companion").join("sandbox_home");
            let sandbox_tmp = canon_workspace.join(".code-companion").join("sandbox_tmp");
            if canon_workspace.is_dir() {
                let _ = fs::create_dir_all(&sandbox_home);
                let _ = fs::create_dir_all(&sandbox_tmp);
            }

            let mut rules = Vec::with_capacity(44);

            // Read/execute system directories.
            for sys_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc", "/sys", "/run",
            ] {
                push_rule_if_exists(&mut rules, Path::new(sys_dir), ACCESS_RO_DIR, ACCESS_RO_FILE);
            }

            // Read/execute toolchain caches & virtualenvs — NEVER ~/.ssh, ~/.aws, ~/.gnupg,
            // ~/.cargo/credentials*, ~/.local/share (outside uv), or ~/.config/code-companion.
            if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty()) {
                let canon_rustup = canonicalize_or_owned(Path::new(&rustup_home));
                push_rule_if_exists(&mut rules, &canon_rustup, ACCESS_RO_DIR, ACCESS_RO_FILE);
            }
            if let Some(venv) = std::env::var_os("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
                let canon_venv = canonicalize_or_owned(Path::new(&venv));
                push_rule_if_exists(&mut rules, &canon_venv, ACCESS_RO_DIR, ACCESS_RO_FILE);
            }
            if let Some(home) = home_dir() {
                for rel in [
                    ".rustup",
                    ".cargo/bin",
                    ".cargo/registry",
                    ".cargo/git",
                    ".local/bin",
                    ".local/lib",
                    ".local/share/uv",
                    ".cache/uv",
                    ".cache/ms-playwright",
                ] {
                    let candidate = canonicalize_or_owned(&home.join(rel));
                    push_rule_if_exists(&mut rules, &candidate, ACCESS_RO_DIR, ACCESS_RO_FILE);
                }
            }

            // `/dev/null` is always writable/truncatable.
            push_rule_if_exists(&mut rules, Path::new("/dev/null"), handled, rw_file);

            // `<workspace>/.code-companion/sandbox_tmp` is always writable so tools work read-only.
            push_rule_if_exists(&mut rules, &sandbox_tmp, handled, rw_file);

            // Workspace root, explicit extra RW roots, and sandbox_home.
            if allow_writes {
                push_rule_if_exists(&mut rules, &canon_workspace, handled, rw_file);
                push_rule_if_exists(&mut rules, &sandbox_home, handled, rw_file);
                for root in extra_rw_roots {
                    let canon_root = canonicalize_or_owned(root);
                    push_rule_if_exists(&mut rules, &canon_root, handled, rw_file);
                }
            } else {
                push_rule_if_exists(&mut rules, &canon_workspace, ACCESS_RO_DIR, ACCESS_RO_FILE);
                push_rule_if_exists(&mut rules, &sandbox_home, ACCESS_RO_DIR, ACCESS_RO_FILE);
                for root in extra_rw_roots {
                    let canon_root = canonicalize_or_owned(root);
                    push_rule_if_exists(&mut rules, &canon_root, ACCESS_RO_DIR, ACCESS_RO_FILE);
                }
            }

            // Explicit extra RO roots are ALWAYS mounted read-only (even when allow_writes == true).
            for root in extra_ro_roots {
                let canon_root = canonicalize_or_owned(root);
                push_rule_if_exists(&mut rules, &canon_root, ACCESS_RO_DIR, ACCESS_RO_FILE);
            }

            Ok(Self {
                abi,
                handled_access_fs: handled,
                rules,
            })
        }

        /// Returns the detected kernel Landlock ABI version.
        pub fn abi(&self) -> i64 {
            self.abi
        }

        /// Enforces this ruleset on the calling thread/process (safe inside `CommandExt::pre_exec`).
        pub fn apply(&self) -> io::Result<()> {
            let attr = LandlockRulesetAttr {
                handled_access_fs: self.handled_access_fs,
            };

            let ruleset_fd = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &attr as *const LandlockRulesetAttr,
                    size_of::<LandlockRulesetAttr>(),
                    0u32,
                )
            } as i32;
            if ruleset_fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut add_err: Option<io::Error> = None;
            for rule in &self.rules {
                let fd = unsafe {
                    libc::open(
                        rule.path.as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    // Path vanished between prepare and apply; skip gracefully.
                    continue;
                }

                let path_attr = LandlockPathBeneathAttr {
                    allowed_access: rule.allowed_access,
                    parent_fd: fd,
                };
                let ret = unsafe {
                    libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset_fd,
                        LANDLOCK_RULE_PATH_BENEATH,
                        &path_attr as *const LandlockPathBeneathAttr,
                        0u32,
                    )
                };
                let errno = if ret < 0 {
                    Some(io::Error::last_os_error())
                } else {
                    None
                };
                unsafe {
                    libc::close(fd);
                }
                if let Some(err) = errno {
                    // Skip rules rejected only for missing optional perms on special files,
                    // otherwise abort and fail closed.
                    add_err = Some(err);
                    break;
                }
            }

            if let Some(err) = add_err {
                unsafe {
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }

            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }

            let restrict_ret = unsafe {
                libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32)
            };
            let restrict_err = if restrict_ret < 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            unsafe {
                libc::close(ruleset_fd);
            }

            match restrict_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    pub fn apply_landlock_sandbox(
        workspace_root: &Path,
        extra_roots: &[PathBuf],
        allow_writes: bool,
    ) -> io::Result<()> {
        let prepared = PreparedLandlockSandbox::prepare(workspace_root, extra_roots, allow_writes)?;
        prepared.apply()
    }
}

#[cfg(target_os = "linux")]
pub use linux::{apply_landlock_sandbox, landlock_abi_version, PreparedLandlockSandbox};

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone)]
pub struct PreparedLandlockSandbox;

#[cfg(not(target_os = "linux"))]
impl PreparedLandlockSandbox {
    pub fn prepare(
        workspace_root: &Path,
        extra_roots: &[PathBuf],
        allow_writes: bool,
    ) -> io::Result<Self> {
        Self::prepare_with_ro_roots(workspace_root, extra_roots, &[], allow_writes)
    }

    pub fn prepare_with_ro_roots(
        _workspace_root: &Path,
        _extra_rw_roots: &[PathBuf],
        _extra_ro_roots: &[PathBuf],
        _allow_writes: bool,
    ) -> io::Result<Self> {
        check_forced_landlock_fail()?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock kernel filesystem sandbox is only supported on Linux",
        ))
    }

    pub fn abi(&self) -> i64 {
        0
    }

    pub fn apply(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock kernel filesystem sandbox is only supported on Linux",
        ))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_abi_version() -> io::Result<i64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Landlock kernel filesystem sandbox is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_sandbox(
    workspace_root: &Path,
    extra_roots: &[PathBuf],
    allow_writes: bool,
) -> io::Result<()> {
    let prepared = PreparedLandlockSandbox::prepare(workspace_root, extra_roots, allow_writes)?;
    prepared.apply()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use tempfile::TempDir;

    /// Serializes sandbox tests that temporarily modify process env vars.
    static SANDBOX_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvRestore {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, val: &str) -> Self {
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

    #[test]
    fn force_landlock_fail_env_fails_closed() {
        let _lock = SANDBOX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let _restore = EnvRestore::set("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1");

        let err = PreparedLandlockSandbox::prepare(ws.path(), &[], true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(
            err.to_string()
                .contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
            "unexpected error: {err}"
        );

        let err2 =
            PreparedLandlockSandbox::prepare_with_ro_roots(ws.path(), &[], &[], false).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::Unsupported);
        assert!(
            err2.to_string()
                .contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
            "unexpected error: {err2}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_blocks_outside_read_and_write_and_local_share_secrets() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let _lock = SANDBOX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let fake_home = TempDir::new().unwrap();

        let outside_secret = outside.path().join("fake_secret.txt");
        let outside_write = outside.path().join("escaped.txt");
        fs::write(&outside_secret, "TOP_SECRET_VALUE").unwrap();

        // Populate a fake HOME with ~/.local/share/secret.txt (must be BLOCKED)
        // and ~/.local/share/uv/uv_marker.txt (must be READABLE).
        let local_share = fake_home.path().join(".local/share");
        let uv_dir = local_share.join("uv");
        fs::create_dir_all(&uv_dir).unwrap();
        let share_secret = local_share.join("keyring_secret.txt");
        let uv_marker = uv_dir.join("uv_marker.txt");
        fs::write(&share_secret, "LOCAL_SHARE_SECRET").unwrap();
        fs::write(&uv_marker, "UV_OK").unwrap();

        let sandbox = {
            let _home_restore = EnvRestore::set("HOME", fake_home.path().to_str().unwrap());
            PreparedLandlockSandbox::prepare(ws.path(), &[], true).expect("prepare rw sandbox")
        };

        let inside_file = ws.path().join("ok.txt");
        let script = format!(
            concat!(
                "import pathlib\n",
                "pathlib.Path({inside:?}).write_text('written')\n",
                "try:\n",
                "    pathlib.Path({secret:?}).read_text()\n",
                "    raise SystemExit(10)\n",
                "except PermissionError:\n",
                "    print('READ_OUTSIDE_BLOCKED')\n",
                "try:\n",
                "    pathlib.Path({out_write:?}).write_text('escaped')\n",
                "    raise SystemExit(11)\n",
                "except PermissionError:\n",
                "    print('WRITE_OUTSIDE_BLOCKED')\n",
                "try:\n",
                "    pathlib.Path({share_secret:?}).read_text()\n",
                "    raise SystemExit(12)\n",
                "except PermissionError:\n",
                "    print('LOCAL_SHARE_BLOCKED')\n",
                "assert pathlib.Path({uv_marker:?}).read_text() == 'UV_OK'\n",
                "print('UV_READ_ALLOWED')\n",
            ),
            inside = inside_file.to_string_lossy(),
            secret = outside_secret.to_string_lossy(),
            out_write = outside_write.to_string_lossy(),
            share_secret = share_secret.to_string_lossy(),
            uv_marker = uv_marker.to_string_lossy(),
        );

        let mut cmd = Command::new("/usr/bin/python3");
        cmd.args(["-c", &script]).current_dir(ws.path());
        unsafe {
            cmd.pre_exec(move || sandbox.apply());
        }
        let out = cmd.output().expect("spawn sandboxed python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "sandboxed python failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
            out.status
        );
        assert!(stdout.contains("READ_OUTSIDE_BLOCKED"), "{stdout}");
        assert!(stdout.contains("WRITE_OUTSIDE_BLOCKED"), "{stdout}");
        assert!(stdout.contains("LOCAL_SHARE_BLOCKED"), "{stdout}");
        assert!(stdout.contains("UV_READ_ALLOWED"), "{stdout}");
        assert_eq!(fs::read_to_string(&inside_file).unwrap(), "written");
        assert!(!outside_write.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn landlock_extra_ro_roots_permits_read_and_blocks_write() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let _lock = SANDBOX_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let ws = TempDir::new().unwrap();
        let ro_root = TempDir::new().unwrap();
        let ro_file = ro_root.path().join("readonly_data.txt");
        let ro_new_file = ro_root.path().join("cannot_create.txt");
        fs::write(&ro_file, "RO_PAYLOAD").unwrap();

        let sandbox = PreparedLandlockSandbox::prepare_with_ro_roots(
            ws.path(),
            &[],
            &[ro_root.path().to_path_buf()],
            true,
        )
        .expect("prepare_with_ro_roots");

        let ws_file = ws.path().join("ws_written.txt");
        let script = format!(
            concat!(
                "import pathlib\n",
                "assert pathlib.Path({ro_file:?}).read_text() == 'RO_PAYLOAD'\n",
                "print('RO_READ_OK')\n",
                "try:\n",
                "    pathlib.Path({ro_new:?}).write_text('bad')\n",
                "    raise SystemExit(20)\n",
                "except PermissionError:\n",
                "    print('RO_CREATE_BLOCKED')\n",
                "try:\n",
                "    pathlib.Path({ro_file:?}).write_text('overwrite')\n",
                "    raise SystemExit(21)\n",
                "except PermissionError:\n",
                "    print('RO_OVERWRITE_BLOCKED')\n",
                "pathlib.Path({ws_file:?}).write_text('ok')\n",
            ),
            ro_file = ro_file.to_string_lossy(),
            ro_new = ro_new_file.to_string_lossy(),
            ws_file = ws_file.to_string_lossy(),
        );

        let mut cmd = Command::new("/usr/bin/python3");
        cmd.args(["-c", &script]).current_dir(ws.path());
        unsafe {
            cmd.pre_exec(move || sandbox.apply());
        }
        let out = cmd.output().expect("spawn sandboxed python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "extra_ro_roots test failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
            out.status
        );
        assert!(stdout.contains("RO_READ_OK"), "{stdout}");
        assert!(stdout.contains("RO_CREATE_BLOCKED"), "{stdout}");
        assert!(stdout.contains("RO_OVERWRITE_BLOCKED"), "{stdout}");
        assert_eq!(fs::read_to_string(&ro_file).unwrap(), "RO_PAYLOAD");
        assert!(!ro_new_file.exists());
        assert_eq!(fs::read_to_string(&ws_file).unwrap(), "ok");
    }
}

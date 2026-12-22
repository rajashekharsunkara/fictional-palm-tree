//! Linux Landlock kernel filesystem containment for sandboxed subprocesses.
//!
//! Uses raw Linux syscalls (`prctl(PR_SET_NO_NEW_PRIVS)`, `SYS_landlock_create_ruleset`,
//! `SYS_landlock_add_rule`, `SYS_landlock_restrict_self`) handling ABI v1..v3+ gracefully.
//! On non-Linux targets, `apply_landlock_sandbox` is a no-op returning `Ok(())`.

#[cfg(not(target_os = "linux"))]
use std::io;
#[cfg(not(target_os = "linux"))]
use std::path::{Path, PathBuf};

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
            let abi = landlock_abi_version()?;
            if abi < 1 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Landlock ABI version < 1",
                ));
            }

            let handled = handled_fs_for_abi(abi);
            let rw_file = rw_file_access_for_abi(abi);

            let sandbox_home = workspace_root.join(".code-companion").join("sandbox_home");
            let sandbox_tmp = workspace_root.join(".code-companion").join("sandbox_tmp");
            if workspace_root.is_dir() {
                let _ = fs::create_dir_all(&sandbox_home);
                let _ = fs::create_dir_all(&sandbox_tmp);
            }

            let mut rules = Vec::with_capacity(40);

            // Read/execute system directories.
            for sys_dir in [
                "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/dev", "/proc", "/sys", "/run",
            ] {
                push_rule_if_exists(&mut rules, Path::new(sys_dir), ACCESS_RO_DIR, ACCESS_RO_FILE);
            }

            // Read/execute toolchain caches & virtualenvs — NEVER ~/.ssh, ~/.aws, ~/.gnupg,
            // ~/.cargo/credentials*, or ~/.config/code-companion.
            if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty()) {
                push_rule_if_exists(
                    &mut rules,
                    Path::new(&rustup_home),
                    ACCESS_RO_DIR,
                    ACCESS_RO_FILE,
                );
            }
            if let Some(venv) = std::env::var_os("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
                push_rule_if_exists(&mut rules, Path::new(&venv), ACCESS_RO_DIR, ACCESS_RO_FILE);
            }
            if let Some(home) = home_dir() {
                for rel in [
                    ".rustup",
                    ".cargo/bin",
                    ".cargo/registry",
                    ".cargo/git",
                    ".local",
                    ".cache/uv",
                    ".cache/ms-playwright",
                ] {
                    push_rule_if_exists(&mut rules, &home.join(rel), ACCESS_RO_DIR, ACCESS_RO_FILE);
                }
            }

            // `/dev/null` is always writable/truncatable.
            push_rule_if_exists(&mut rules, Path::new("/dev/null"), handled, rw_file);

            // `<workspace>/.code-companion/sandbox_tmp` is always writable so tools work read-only.
            push_rule_if_exists(&mut rules, &sandbox_tmp, handled, rw_file);

            // Workspace root, explicit extra roots, and sandbox_home.
            if allow_writes {
                push_rule_if_exists(&mut rules, workspace_root, handled, rw_file);
                push_rule_if_exists(&mut rules, &sandbox_home, handled, rw_file);
                for root in extra_roots {
                    push_rule_if_exists(&mut rules, root, handled, rw_file);
                }
            } else {
                push_rule_if_exists(&mut rules, workspace_root, ACCESS_RO_DIR, ACCESS_RO_FILE);
                push_rule_if_exists(&mut rules, &sandbox_home, ACCESS_RO_DIR, ACCESS_RO_FILE);
                for root in extra_roots {
                    push_rule_if_exists(&mut rules, root, ACCESS_RO_DIR, ACCESS_RO_FILE);
                }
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
pub struct PreparedLandlockSandbox;

#[cfg(not(target_os = "linux"))]
impl PreparedLandlockSandbox {
    pub fn prepare(
        _workspace_root: &Path,
        _extra_roots: &[PathBuf],
        _allow_writes: bool,
    ) -> io::Result<Self> {
        Ok(Self)
    }

    pub fn abi(&self) -> i64 {
        0
    }

    pub fn apply(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_abi_version() -> io::Result<i64> {
    Ok(0)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock_sandbox(
    _workspace_root: &Path,
    _extra_roots: &[PathBuf],
    _allow_writes: bool,
) -> io::Result<()> {
    Ok(())
}

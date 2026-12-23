//! Portable executable lookup without hardcoded usernames.

use std::path::{Path, PathBuf};

/// Returns the current user's home directory from `HOME` (or `USERPROFILE` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Returns `true` if `path` exists, is a regular file, and is executable.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Searches `PATH`, `~/.local/bin`, and `~/.cargo/bin` for an executable named `name`.
///
/// If `name` already contains a path separator, checks that path directly.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    if trimmed.contains('/') || trimmed.contains('\\') {
        let path = Path::new(trimmed);
        return is_executable_file(path).then(|| path.to_path_buf());
    }

    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() {
                candidate_dirs.push(dir);
            }
        }
    }

    if let Some(home) = home_dir() {
        candidate_dirs.push(home.join(".local").join("bin"));
        candidate_dirs.push(home.join(".cargo").join("bin"));
    }

    for dir in candidate_dirs {
        let candidate = dir.join(trimmed);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{trimmed}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }

    None
}

/// Returns the platform null device path (`"NUL"` on Windows, `"/dev/null"` elsewhere).
pub const fn null_device_path() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

/// Returns the platform `PATH` list separator (`';'` on Windows, `':'` elsewhere).
pub const fn path_list_separator() -> char {
    #[cfg(windows)]
    {
        ';'
    }
    #[cfg(not(windows))]
    {
        ':'
    }
}

/// Returns a conservative fallback system `PATH` when the ambient `PATH` is empty or unset.
pub fn default_system_path() -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let entries = [sys_root.join("System32"), sys_root];
        std::env::join_paths(entries).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_device_and_path_helpers_match_target_os() {
        #[cfg(windows)]
        {
            assert_eq!(null_device_path(), "NUL");
            assert_eq!(path_list_separator(), ';');
        }
        #[cfg(not(windows))]
        {
            assert_eq!(null_device_path(), "/dev/null");
            assert_eq!(path_list_separator(), ':');
        }

        let fallback = default_system_path();
        assert!(!fallback.is_empty());
        let dirs: Vec<PathBuf> = std::env::split_paths(&fallback).collect();
        assert!(!dirs.is_empty());
        assert!(dirs.iter().all(|d| d.is_absolute()));
    }
}

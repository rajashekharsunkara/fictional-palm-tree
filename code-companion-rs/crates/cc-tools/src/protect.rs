//! Shared protected-path filtering and minimal safe subprocess environment helpers.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Directory names blocked as any path component at any depth inside a workspace.
pub const PROTECTED_DIR_COMPONENTS: &[&str] = &[
    ".git",
    ".code-companion",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
];

const ALLOWED_ENV_TEMPLATES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
];

/// Return `true` if `path` refers to a protected directory or sensitive file within
/// `workspace_root` (checked at any depth for protected directory components).
///
/// Strips `workspace_root` (both lexically and canonicalized when available) before
/// inspecting ancestor directory components so parent directories *above* the
/// workspace (e.g., `/home/user/.gemini/scratch/ws`) do not trigger false positives.
pub fn is_protected_workspace_path(path: &Path, workspace_root: &Path) -> bool {
    if check_relative_protected(path, workspace_root) {
        return true;
    }
    if let (Ok(canon_root), Ok(canon_path)) =
        (workspace_root.canonicalize(), path.canonicalize())
    {
        if check_relative_protected(&canon_path, &canon_root) {
            return true;
        }
    }
    false
}

fn check_relative_protected(path: &Path, root: &Path) -> bool {
    let rel = if path.is_absolute() {
        if let Ok(stripped) = path.strip_prefix(root) {
            stripped
        } else {
            // Path is absolute and outside root — check its components/filename conservatively.
            path
        }
    } else {
        path
    };

    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            let name = os.to_string_lossy().to_ascii_lowercase();
            if PROTECTED_DIR_COMPONENTS.contains(&name.as_str()) {
                return true;
            }
        }
    }

    if let Some(file_name) = rel.file_name().and_then(|n| n.to_str()) {
        return is_protected_filename(file_name);
    }
    false
}

/// Check whether a bare filename matches sensitive secret/credential patterns.
pub fn is_protected_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if ALLOWED_ENV_TEMPLATES.contains(&lower.as_str()) {
        return false;
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
    {
        return true;
    }
    if lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
    {
        return true;
    }
    if matches!(
        lower.as_str(),
        ".npmrc" | ".pypirc" | ".netrc" | ".git-credentials" | "credentials.json"
    ) {
        return true;
    }
    if lower.ends_with(".json")
        && (lower.contains("service-account") || lower.contains("client_secret"))
    {
        return true;
    }
    false
}

/// Build a minimal, secret-free environment for internal helper subprocesses
/// (`git`, `ruff`, `pytest`, `cargo`) when the caller did not supply a `cc-core`
/// scrubbed env map.
pub fn build_minimal_safe_env(workspace_root: &Path, include_toolchain: bool) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    let sandbox_home = workspace_root.join(".code-companion").join("sandbox_home");
    let sandbox_tmp = workspace_root.join(".code-companion").join("sandbox_tmp");
    let _ = fs::create_dir_all(&sandbox_home);
    let _ = fs::create_dir_all(&sandbox_tmp);

    // Clean absolute PATH from existing env (or safe fallback).
    let path_val = env::var("PATH")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());
    env_map.insert("PATH".to_string(), path_val);
    env_map.insert("HOME".to_string(), sandbox_home.to_string_lossy().to_string());
    env_map.insert("TMPDIR".to_string(), sandbox_tmp.to_string_lossy().to_string());
    env_map.insert("LANG".to_string(), "C.UTF-8".to_string());
    env_map.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
    env_map.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env_map.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
    env_map.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    if include_toolchain {
        let real_home = env::var_os("HOME").map(PathBuf::from);
        if let Some(rustup_home) = env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .or_else(|| real_home.as_ref().map(|h| h.join(".rustup")))
        {
            if rustup_home.is_dir() {
                env_map.insert(
                    "RUSTUP_HOME".to_string(),
                    rustup_home.to_string_lossy().to_string(),
                );
            }
        }

        // Create isolated CARGO_HOME symlinking only bin/registry/git (never credentials*).
        let real_cargo = env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| real_home.as_ref().map(|h| h.join(".cargo")));
        if let Some(real_cargo_dir) = real_cargo {
            let safe_cargo = sandbox_home.join(".cargo");
            if fs::create_dir_all(&safe_cargo).is_ok() {
                #[cfg(unix)]
                for sub in ["bin", "registry", "git"] {
                    let src = real_cargo_dir.join(sub);
                    let dst = safe_cargo.join(sub);
                    if src.exists() && !dst.exists() {
                        let _ = std::os::unix::fs::symlink(&src, &dst);
                    }
                }
                env_map.insert(
                    "CARGO_HOME".to_string(),
                    safe_cargo.to_string_lossy().to_string(),
                );
            }
        }

        if Path::new("/usr/bin/gcc").is_file() {
            env_map.insert("CC".to_string(), "/usr/bin/gcc".to_string());
            if Path::new("/usr/bin/g++").is_file() {
                env_map.insert("CXX".to_string(), "/usr/bin/g++".to_string());
            }
        }

        if let Some(uv_cache) = env::var_os("UV_CACHE_DIR")
            .map(PathBuf::from)
            .or_else(|| real_home.as_ref().map(|h| h.join(".cache").join("uv")))
        {
            if uv_cache.exists() {
                env_map.insert("UV_CACHE_DIR".to_string(), uv_cache.to_string_lossy().to_string());
            }
        }
    }

    env_map
}

/// Hardened git invocation flags neutralizing repo-local `fsmonitor`, hooks,
/// pagers, and `file://` protocol abuse. Callers running `git diff`/`git show`
/// should additionally pass `--no-ext-diff --no-textconv` (avoiding git's
/// `-c diff.external=` empty-exec error).
pub const SAFE_GIT_CONFIG_ARGS: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "protocol.file.allow=never",
];

/// Construct a hardened `git` `Command` with cleared env and safe config flags.
pub fn safe_git_command(git_bin: &Path, workspace_root: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.args(SAFE_GIT_CONFIG_ARGS);
    cmd.env_clear();
    for (k, v) in build_minimal_safe_env(workspace_root, false) {
        cmd.env(k, v);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn protects_nested_dirs_and_secrets_without_parent_false_positives() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join(".gemini").join("scratch").join("proj");
        fs::create_dir_all(&ws).unwrap();

        // File inside a workspace whose ancestor happens to contain `.gemini` is NOT protected!
        let normal = ws.join("src/main.rs");
        assert!(!is_protected_workspace_path(&normal, &ws));

        // `.git`, `.code-companion`, and agent config trees at ANY depth ARE protected.
        assert!(is_protected_workspace_path(&ws.join(".git"), &ws));
        assert!(is_protected_workspace_path(&ws.join("sub/.git/config"), &ws));
        assert!(is_protected_workspace_path(&ws.join("a/b/.code-companion/logs/activity.jsonl"), &ws));
        assert!(is_protected_workspace_path(&ws.join(".claude/settings.json"), &ws));
        assert!(is_protected_workspace_path(&ws.join(".codex/hooks.json"), &ws));
        assert!(is_protected_workspace_path(&ws.join(".cursor/rules"), &ws));
        assert!(is_protected_workspace_path(&ws.join(".gemini/settings.json"), &ws));

        // Sensitive filenames vs allowed templates.
        assert!(is_protected_workspace_path(&ws.join(".env"), &ws));
        assert!(is_protected_workspace_path(&ws.join("sub/.env.local"), &ws));
        assert!(!is_protected_workspace_path(&ws.join(".env.example"), &ws));
        assert!(!is_protected_workspace_path(&ws.join(".env.sample"), &ws));
        assert!(!is_protected_workspace_path(&ws.join(".env.template"), &ws));
        assert!(!is_protected_workspace_path(&ws.join(".env.dist"), &ws));
        assert!(is_protected_workspace_path(&ws.join("keys/server.pem"), &ws));
        assert!(is_protected_workspace_path(&ws.join("id_ed25519"), &ws));
        assert!(is_protected_workspace_path(&ws.join("credentials.json"), &ws));
        assert!(is_protected_workspace_path(&ws.join("my-service-account-1.json"), &ws));
        assert!(is_protected_workspace_path(&ws.join("client_secret_xyz.json"), &ws));
    }
}

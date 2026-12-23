//! Shared protected-path filtering and minimal safe subprocess environment helpers.

use std::collections::BTreeMap;
use std::path::{Component, Path};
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
    cc_core::is_protected_secret_filename(name)
}

/// Build a minimal, secret-free environment for internal helper subprocesses
/// (`git`, `ruff`, `pytest`, `cargo`) by delegating to [`cc_core::commands::build_scrubbed_env`]
/// so `PATH`, `HOME`/`USERPROFILE`, `XDG_*`, `CC`/`CXX`, linkers, `PYTHONUSERBASE`, and
/// sanitized Git `[user]` identity never drift across crates.
pub fn build_minimal_safe_env(
    workspace_root: &Path,
    include_toolchain: bool,
) -> BTreeMap<String, String> {
    let mut env_map = cc_core::commands::build_scrubbed_env(workspace_root);
    if !include_toolchain {
        for key in [
            "RUSTUP_HOME",
            "CARGO_HOME",
            "CC",
            "CXX",
            "UV_CACHE_DIR",
            "PLAYWRIGHT_BROWSERS_PATH",
            "PYTHONUSERBASE",
        ] {
            env_map.remove(key);
        }
        env_map.retain(|k, _| !(k.starts_with("CARGO_TARGET_") && k.ends_with("_LINKER")));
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
    use std::fs;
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

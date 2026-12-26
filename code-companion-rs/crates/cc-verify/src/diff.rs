//! Unified git diff collection and parsing.

use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Result, VerifyError};

/// Kind of change applied to a file in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

/// Kind of line inside a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

/// A single line inside a unified diff hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub content: String,
    pub old_lineno: Option<usize>,
    pub new_lineno: Option<usize>,
}

/// A hunk in a unified diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub header: String,
    pub lines: Vec<DiffLine>,
}

/// Parsed diff for a single file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub change_kind: FileChangeKind,
    pub hunks: Vec<DiffHunk>,
    pub lines_added: usize,
    pub lines_removed: usize,
}

impl FileDiff {
    /// Canonical relative path (new path for add/modify/rename, old path for delete).
    pub fn display_path(&self) -> &str {
        self.new_path
            .as_deref()
            .or(self.old_path.as_deref())
            .unwrap_or("")
    }

    /// Iterate over all added lines across all hunks.
    pub fn added_lines(&self) -> impl Iterator<Item = &DiffLine> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == DiffLineKind::Added)
    }

    /// Iterate over all removed lines across all hunks.
    pub fn removed_lines(&self) -> impl Iterator<Item = &DiffLine> {
        self.hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.kind == DiffLineKind::Removed)
    }
}

/// Full parsed diff with metadata about how it was obtained.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDiff {
    pub base_ref: Option<String>,
    pub files: Vec<FileDiff>,
    pub raw_diff: String,
}

impl ParsedDiff {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn total_added(&self) -> usize {
        self.files.iter().map(|f| f.lines_added).sum()
    }

    pub fn total_removed(&self) -> usize {
        self.files.iter().map(|f| f.lines_removed).sum()
    }
}

/// Git's well-known empty tree object SHA-1 (used as baseline for unborn repositories).
pub const GIT_EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Collect unified `git diff` from `workspace_root`.
///
/// If `base_ref` is `Some(base)`:
/// - When `base` contains `..` (e.g. `A..B` or `A...B`), runs `git diff ... <base>`.
/// - Otherwise diffs `<base>` directly against the **live working tree** (capturing both
///   committed changes since `<base>` and any staged/unstaged edits).
///
/// When `base_ref` is `None`, compares the live working tree against `HEAD` (falling back to
/// staged + unstaged diffs if `HEAD` is unborn).
pub fn collect_git_diff(workspace_root: &Path, base_ref: Option<&str>) -> Result<ParsedDiff> {
    let raw_diff = if let Some(base) = base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        if base.starts_with('-') {
            return Err(VerifyError::Git(format!(
                "invalid git base ref `{base}`: must not start with `-`"
            )));
        }
        let out = run_git(
            workspace_root,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--find-renames",
                "-M",
                "-U3",
                base,
                "--",
            ],
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(VerifyError::Git(format!(
                "git diff failed for `{base}`: {}",
                stderr.trim()
            )));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        let out = run_git(
            workspace_root,
            &["diff", "--no-ext-diff", "--no-textconv", "--find-renames", "-M", "-U3", "HEAD", "--"],
        )?;
        if out.status.success() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            let unstaged = run_git(
                workspace_root,
                &["diff", "--no-ext-diff", "--no-textconv", "--find-renames", "-M", "-U3"],
            )?;
            let staged = run_git(
                workspace_root,
                &[
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--cached",
                    "--find-renames",
                    "-M",
                    "-U3",
                ],
            )?;
            if !unstaged.status.success() && !staged.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(VerifyError::Git(format!(
                    "git diff failed: {}",
                    stderr.trim()
                )));
            }
            let mut combined = String::from_utf8_lossy(&staged.stdout).into_owned();
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&String::from_utf8_lossy(&unstaged.stdout));
            combined
        }
    };

    let mut parsed = parse_unified_diff(&raw_diff);
    parsed.base_ref = base_ref.map(|s| s.to_string());

    let trimmed_base = base_ref.map(str::trim).filter(|s| !s.is_empty());
    let is_commit_range = trimmed_base.is_some_and(|b| b.contains(".."));
    if !is_commit_range {
        append_untracked_files(workspace_root, trimmed_base, &mut parsed);
    }

    Ok(parsed)
}

const MAX_UNTRACKED_FILE_BYTES: u64 = 512 * 1024;
const BASELINE_SKIP_UNTRACKED_DIRS: &[&str] = &[
    ".code-companion",
    ".git",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
];

fn remove_raw_diff_section(raw_diff: &str, repo_rel: &str) -> String {
    let target_header = format!("diff --git a/{repo_rel} b/{repo_rel}");
    let mut out = String::with_capacity(raw_diff.len());
    let mut skipping = false;
    for line in raw_diff.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.starts_with("diff --git ") {
            skipping = trimmed == target_header;
        }
        if !skipping {
            out.push_str(line);
        }
    }
    out
}

struct TempScratchDir {
    path: std::path::PathBuf,
}

impl TempScratchDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        use rand::RngCore;
        let mut nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut hex = String::with_capacity(16);
        for b in nonce {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{hex}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn diff_untracked_against_snapshot_blob(
    workspace_root: &Path,
    repo_rel: &str,
    old_bytes: &[u8],
    new_abs: &Path,
) -> Option<(String, FileDiff)> {
    let scratch = TempScratchDir::new("cc-diff-snap").ok()?;
    let old_path = scratch.path.join("old");
    std::fs::write(&old_path, old_bytes).ok()?;
    let old_str = old_path.to_str()?;
    let new_str = new_abs.to_str()?;
    let out = run_git(
        workspace_root,
        &[
            "diff",
            "--no-index",
            "--no-ext-diff",
            "--no-textconv",
            "-U3",
            "--",
            old_str,
            new_str,
        ],
    )
    .ok()?;
    // `git diff --no-index` exits 1 when files differ.
    if !matches!(out.status.code(), Some(0 | 1)) {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let mut section = format!("diff --git a/{repo_rel} b/{repo_rel}\n");
    let mut in_hunk = false;
    for line in raw.lines() {
        if !in_hunk {
            if line.starts_with("@@ ") {
                in_hunk = true;
                section.push_str(&format!("--- a/{repo_rel}\n+++ b/{repo_rel}\n"));
                section.push_str(line);
                section.push('\n');
            }
            continue;
        }
        section.push_str(line);
        section.push('\n');
    }
    if !in_hunk {
        return None;
    }
    let mut parsed = parse_unified_diff(&section);
    let mut fd = parsed.files.pop()?;
    fd.old_path = Some(repo_rel.to_string());
    fd.new_path = Some(repo_rel.to_string());
    fd.change_kind = FileChangeKind::Modified;
    Some((section, fd))
}

fn append_untracked_files(workspace_root: &Path, base_rev: Option<&str>, parsed: &mut ParsedDiff) {
    let Ok(out) = run_git(workspace_root, &["ls-files", "--others", "--exclude-standard", "-z"])
    else {
        return;
    };
    if !out.status.success() || out.stdout.is_empty() {
        return;
    }

    let repo_prefix = git_workspace_prefix(workspace_root);
    let mut seen: std::collections::BTreeSet<String> = parsed
        .files
        .iter()
        .map(|f| f.display_path().replace('\\', "/"))
        .collect();

    for raw_entry in out.stdout.split(|&b| b == 0) {
        if raw_entry.is_empty() {
            continue;
        }
        let ws_rel = String::from_utf8_lossy(raw_entry).replace('\\', "/");
        if ws_rel.starts_with('/') || ws_rel.contains("..") || ws_rel.contains('\0') {
            continue;
        }
        if ws_rel
            .split('/')
            .any(|seg| matches!(seg, ".code-companion" | ".git"))
        {
            continue;
        }
        let repo_rel = if repo_prefix.is_empty() {
            ws_rel.clone()
        } else {
            format!("{repo_prefix}/{ws_rel}")
        };

        let abs = workspace_root.join(&ws_rel);
        let Ok(meta) = std::fs::symlink_metadata(&abs) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_UNTRACKED_FILE_BYTES {
            continue;
        }
        // Never inline protected secret file contents into diffs / reports.
        if let Some(name) = abs.file_name().and_then(|n| n.to_str()) {
            if cc_core::is_protected_secret_filename(name) {
                continue;
            }
        }
        let Ok(bytes) = std::fs::read(&abs) else {
            continue;
        };

        // Reconcile files that were captured in a session-baseline snapshot commit while
        // remaining untracked in the real index (`git diff <snap> --` reports them as deleted).
        if let Some(rev) = base_rev {
            if let Some(del_idx) = parsed.files.iter().position(|f| {
                f.change_kind == FileChangeKind::Deleted
                    && f.old_path.as_deref() == Some(repo_rel.as_str())
            }) {
                if let Some(old_bytes) = git_show_file_bytes(workspace_root, rev, &repo_rel) {
                    parsed.raw_diff = remove_raw_diff_section(&parsed.raw_diff, &repo_rel);
                    if old_bytes == bytes {
                        parsed.files.remove(del_idx);
                        continue;
                    }
                    let probe_len = bytes.len().min(8192);
                    let old_probe_len = old_bytes.len().min(8192);
                    if !bytes[..probe_len].contains(&0) && !old_bytes[..old_probe_len].contains(&0) {
                        if let Some((section, mod_fd)) = diff_untracked_against_snapshot_blob(
                            workspace_root,
                            &repo_rel,
                            &old_bytes,
                            &abs,
                        ) {
                            if !parsed.raw_diff.is_empty() && !parsed.raw_diff.ends_with('\n') {
                                parsed.raw_diff.push('\n');
                            }
                            parsed.raw_diff.push_str(&section);
                            parsed.files[del_idx] = mod_fd;
                            continue;
                        }
                    }
                    parsed.files.remove(del_idx);
                    continue;
                }
            }
        }

        if !seen.insert(repo_rel.clone()) {
            continue;
        }
        let probe_len = bytes.len().min(8192);
        if bytes[..probe_len].contains(&0) {
            continue;
        }
        let content = String::from_utf8_lossy(&bytes);
        let lines_vec: Vec<&str> = content.lines().collect();
        let line_count = lines_vec.len();
        let diff_lines: Vec<DiffLine> = lines_vec
            .iter()
            .enumerate()
            .map(|(i, line)| DiffLine {
                kind: DiffLineKind::Added,
                content: (*line).to_string(),
                old_lineno: None,
                new_lineno: Some(i + 1),
            })
            .collect();

        let hunks = if line_count == 0 {
            Vec::new()
        } else {
            vec![DiffHunk {
                old_start: 0,
                old_count: 0,
                new_start: 1,
                new_count: line_count,
                header: format!("@@ -0,0 +1,{line_count} @@"),
                lines: diff_lines,
            }]
        };

        if !parsed.raw_diff.is_empty() && !parsed.raw_diff.ends_with('\n') {
            parsed.raw_diff.push('\n');
        }
        parsed.raw_diff.push_str(&format!(
            "diff --git a/{repo_rel} b/{repo_rel}\nnew file mode 100644\n--- /dev/null\n+++ b/{repo_rel}\n"
        ));
        if line_count > 0 {
            parsed
                .raw_diff
                .push_str(&format!("@@ -0,0 +1,{line_count} @@\n"));
            for line in &lines_vec {
                parsed.raw_diff.push('+');
                parsed.raw_diff.push_str(line);
                parsed.raw_diff.push('\n');
            }
        }

        parsed.files.push(FileDiff {
            old_path: None,
            new_path: Some(repo_rel),
            change_kind: FileChangeKind::Added,
            hunks,
            lines_added: line_count,
            lines_removed: 0,
        });
    }
}

/// Return the current `HEAD` commit SHA, or [`GIT_EMPTY_TREE_SHA`] if `workspace_root` is an
/// unborn git repository, or `None` if `workspace_root` is not inside a git work tree.
pub fn current_git_head_or_empty_tree(workspace_root: &Path) -> Option<String> {
    let inside = run_git(workspace_root, &["rev-parse", "--is-inside-work-tree"]).ok()?;
    if !inside.status.success() || String::from_utf8_lossy(&inside.stdout).trim() != "true" {
        return None;
    }
    let head = run_git(workspace_root, &["rev-parse", "--verify", "--quiet", "HEAD"]).ok()?;
    if head.status.success() {
        let sha = String::from_utf8_lossy(&head.stdout).trim().to_string();
        if !sha.is_empty() {
            return Some(sha);
        }
    }
    Some(GIT_EMPTY_TREE_SHA.to_string())
}

/// Snapshot the current live working tree (including pre-existing uncommitted tracked changes
/// and safe untracked non-ignored files) into a detached git commit without modifying `HEAD`,
/// branches, refs, the real index, or working-tree files.
///
/// Returns `current_git_head_or_empty_tree(workspace_root)` directly when the working tree is
/// clean (ignoring `.code-companion/` and untracked agent config dirs), so clean repositories
/// create no extra git objects. Untracked protected secret files, symlinks, `.code-companion/`,
/// and files larger than 512 KiB are excluded from snapshots.
pub fn snapshot_workspace_baseline(workspace_root: &Path) -> Option<String> {
    let head_sha = current_git_head_or_empty_tree(workspace_root)?;
    let repo_root = run_git(workspace_root, &["rev-parse", "--show-toplevel"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            std::path::PathBuf::from(String::from_utf8_lossy(&o.stdout).trim())
        })
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| workspace_root.to_path_buf());

    // 1. Collect dirty tracked paths (staged or unstaged), excluding `.code-companion/`, `.git/`,
    //    and protected secret filenames.
    let mut tracked_add: Vec<String> = Vec::new();
    let mut tracked_delete: Vec<String> = Vec::new();
    if let Ok(st_out) = run_git(
        &repo_root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=no"],
    ) {
        if st_out.status.success() && !st_out.stdout.is_empty() {
            let mut parts = st_out.stdout.split(|&b| b == 0);
            while let Some(raw) = parts.next() {
                if raw.len() < 4 {
                    continue;
                }
                let x = raw[0] as char;
                let y = raw[1] as char;
                let path = String::from_utf8_lossy(&raw[3..]).replace('\\', "/");
                let mut candidates = vec![path];
                if matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C') {
                    if let Some(old_raw) = parts.next() {
                        if !old_raw.is_empty() {
                            candidates.push(String::from_utf8_lossy(old_raw).replace('\\', "/"));
                        }
                    }
                }
                for rel in candidates {
                    if rel.is_empty()
                        || rel.starts_with('/')
                        || rel.split('/').any(|seg| seg == ".." || matches!(seg, ".code-companion" | ".git"))
                    {
                        continue;
                    }
                    let abs = repo_root.join(&rel);
                    if let Some(name) = abs.file_name().and_then(|n| n.to_str()) {
                        if cc_core::is_protected_secret_filename(name) {
                            continue;
                        }
                    }
                    match std::fs::symlink_metadata(&abs) {
                        Ok(meta) if meta.file_type().is_file() || meta.file_type().is_symlink() => {
                            tracked_add.push(rel);
                        }
                        Err(_) => {
                            tracked_delete.push(rel);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // 2. Collect safe untracked non-ignored files, skipping `.code-companion/`, agent hook dirs
    //    (so `install_hook` does not pollute baseline commits), symlinks, >512 KiB, and secrets.
    let mut untracked_add: Vec<String> = Vec::new();
    if let Ok(un_out) = run_git(&repo_root, &["ls-files", "--others", "--exclude-standard", "-z"]) {
        if un_out.status.success() && !un_out.stdout.is_empty() {
            for raw in un_out.stdout.split(|&b| b == 0) {
                if raw.is_empty() {
                    continue;
                }
                let rel = String::from_utf8_lossy(raw).replace('\\', "/");
                if rel.starts_with('/')
                    || rel
                        .split('/')
                        .any(|seg| seg == ".." || BASELINE_SKIP_UNTRACKED_DIRS.contains(&seg))
                {
                    continue;
                }
                let abs = repo_root.join(&rel);
                let Ok(meta) = std::fs::symlink_metadata(&abs) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_UNTRACKED_FILE_BYTES {
                    continue;
                }
                if let Some(name) = abs.file_name().and_then(|n| n.to_str()) {
                    if cc_core::is_protected_secret_filename(name) {
                        continue;
                    }
                }
                untracked_add.push(rel);
            }
        }
    }

    tracked_add.sort();
    tracked_add.dedup();
    tracked_delete.sort();
    tracked_delete.dedup();
    untracked_add.sort();
    untracked_add.dedup();

    if tracked_add.is_empty() && tracked_delete.is_empty() && untracked_add.is_empty() {
        return Some(head_sha);
    }

    // 3. Build snapshot commit in an isolated temporary index file.
    let Ok(scratch) = TempScratchDir::new("cc-baseline-idx") else {
        return Some(head_sha);
    };
    let idx_path = scratch.path.join("index");
    let idx_str = idx_path.to_string_lossy().into_owned();
    let idx_env = [("GIT_INDEX_FILE", idx_str.as_str())];

    let read_tree = if head_sha == GIT_EMPTY_TREE_SHA {
        run_git_with_env_stdin(&repo_root, &["read-tree", "--empty"], &idx_env, None)
    } else {
        run_git_with_env_stdin(&repo_root, &["read-tree", &head_sha], &idx_env, None)
    };
    if !read_tree.map(|o| o.status.success()).unwrap_or(false) {
        return Some(head_sha);
    }

    let mut all_add = tracked_add;
    all_add.extend(untracked_add);
    if !all_add.is_empty() {
        let mut stdin_bytes = Vec::new();
        for p in &all_add {
            stdin_bytes.extend_from_slice(p.as_bytes());
            stdin_bytes.push(0);
        }
        let add_ok = run_git_with_env_stdin(
            &repo_root,
            &[
                "add",
                "-f",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            &idx_env,
            Some(&stdin_bytes),
        )
        .map(|o| o.status.success())
        .unwrap_or(false);
        if !add_ok {
            return Some(head_sha);
        }
    }

    if !tracked_delete.is_empty() {
        let mut stdin_bytes = Vec::new();
        for p in &tracked_delete {
            stdin_bytes.extend_from_slice(p.as_bytes());
            stdin_bytes.push(0);
        }
        let rm_ok = run_git_with_env_stdin(
            &repo_root,
            &[
                "rm",
                "--cached",
                "--ignore-unmatch",
                "-q",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            &idx_env,
            Some(&stdin_bytes),
        )
        .map(|o| o.status.success())
        .unwrap_or(false);
        if !rm_ok {
            return Some(head_sha);
        }
    }

    let Ok(tree_out) = run_git_with_env_stdin(&repo_root, &["write-tree"], &idx_env, None) else {
        return Some(head_sha);
    };
    if !tree_out.status.success() {
        return Some(head_sha);
    }
    let tree_sha = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
    if tree_sha.is_empty() {
        return Some(head_sha);
    }

    let commit_env = [
        ("GIT_AUTHOR_NAME", "code-companion"),
        ("GIT_AUTHOR_EMAIL", "baseline@local"),
        ("GIT_COMMITTER_NAME", "code-companion"),
        ("GIT_COMMITTER_EMAIL", "baseline@local"),
    ];
    let commit_args: Vec<&str> = if head_sha == GIT_EMPTY_TREE_SHA {
        vec![
            "commit-tree",
            &tree_sha,
            "-m",
            "code-companion session baseline snapshot",
        ]
    } else {
        vec![
            "commit-tree",
            &tree_sha,
            "-p",
            &head_sha,
            "-m",
            "code-companion session baseline snapshot",
        ]
    };
    let Ok(commit_out) = run_git_with_env_stdin(&repo_root, &commit_args, &commit_env, None)
    else {
        return Some(head_sha);
    };
    if !commit_out.status.success() {
        return Some(head_sha);
    }
    let snap_sha = String::from_utf8_lossy(&commit_out.stdout).trim().to_string();
    if snap_sha.is_empty() {
        Some(head_sha)
    } else {
        Some(snap_sha)
    }
}

/// Return `true` if `rev` resolves to a valid tree-ish object in `workspace_root`.
pub(crate) fn git_rev_exists(workspace_root: &Path, rev: &str) -> bool {
    let trimmed = rev.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return false;
    }
    let spec = format!("{trimmed}^{{tree}}");
    run_git(workspace_root, &["rev-parse", "--verify", "--quiet", &spec])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Return the normalized repo-relative prefix of `workspace_root` (without a trailing `/`),
/// or an empty string when `workspace_root` is the git root or not inside a git work tree.
pub(crate) fn git_workspace_prefix(workspace_root: &Path) -> String {
    let Ok(out) = run_git(workspace_root, &["rev-parse", "--show-prefix"]) else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

/// Fetch raw file bytes for `rel_path` at `rev` using `git show`, or `None` if unavailable.
pub(crate) fn git_show_file_bytes(
    workspace_root: &Path,
    rev: &str,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let trimmed_rev = rev.trim();
    if trimmed_rev.is_empty() || trimmed_rev.starts_with('-') || trimmed_rev == GIT_EMPTY_TREE_SHA {
        return None;
    }
    let clean_rel = rel_path.replace('\\', "/");
    let clean_rel = clean_rel.strip_prefix("./").unwrap_or(&clean_rel);
    if clean_rel.is_empty() {
        return None;
    }
    let spec = format!("{trimmed_rev}:{clean_rel}");
    let out = run_git(
        workspace_root,
        &["show", "--no-ext-diff", "--no-textconv", &spec],
    )
    .ok()?;
    if out.status.success() {
        Some(out.stdout)
    } else {
        None
    }
}

/// Extract the left-hand baseline revision from an optional `base_ref` (`"HEAD"` if `None`).
pub(crate) fn extract_base_rev(base_ref: Option<&str>) -> String {
    match base_ref.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => {
            if let Some((left, _)) = r.split_once("..") {
                let left = left.trim_end_matches('.').trim();
                if left.is_empty() {
                    "HEAD".to_string()
                } else {
                    left.to_string()
                }
            } else {
                r.to_string()
            }
        }
        None => "HEAD".to_string(),
    }
}

/// Fetch the old line count of `rel_path` at `base_ref` (default `HEAD`), if available.
pub(crate) fn git_old_line_count(
    workspace_root: &Path,
    base_ref: Option<&str>,
    rel_path: &str,
) -> Option<usize> {
    let rev = extract_base_rev(base_ref);
    let bytes = git_show_file_bytes(workspace_root, &rev, rel_path)?;
    let content = String::from_utf8_lossy(&bytes);
    Some(content.lines().count())
}

fn build_git_command(workspace_root: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Command> {
    let policy = cc_core::WorkspacePolicy::new(workspace_root.to_path_buf())
        .map_err(|e| VerifyError::Git(format!("workspace policy error: {e}")))?;
    let git = cc_core::resolve_trusted_command_binary("git", &policy)
        .map_err(|e| VerifyError::Git(format!("trusted git binary unavailable: {e}")))?;
    let safe_path = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(cc_core::default_system_path);
    let hooks_path_arg = format!("core.hooksPath={}", cc_core::null_device_path());
    let mut cmd = Command::new(git);
    cmd.current_dir(cc_core::strip_windows_verbatim_prefix(workspace_root))
        .env_clear()
        .env("PATH", safe_path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
        .env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        hooks_path_arg.as_str(),
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.file.allow=never",
    ])
    .args(args);
    Ok(cmd)
}

fn run_git(workspace_root: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(build_git_command(workspace_root, args, &[])?.output()?)
}

fn run_git_with_env_stdin(
    workspace_root: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_data: Option<&[u8]>,
) -> Result<std::process::Output> {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = build_git_command(workspace_root, args, extra_env)?;
    if let Some(data) = stdin_data {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data);
        }
        Ok(child.wait_with_output()?)
    } else {
        Ok(cmd.output()?)
    }
}

/// Parse a unified `git diff` string into structured [`ParsedDiff`].
pub fn parse_unified_diff(raw: &str) -> ParsedDiff {
    let mut files: Vec<FileDiff> = Vec::new();
    let mut current: Option<FileDiff> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_line: usize = 0;
    let mut new_line: usize = 0;

    let flush_hunk = |file: &mut Option<FileDiff>, hunk: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (file.as_mut(), hunk.take()) {
            f.hunks.push(h);
        }
    };
    let flush_file = |files: &mut Vec<FileDiff>,
                      file: &mut Option<FileDiff>,
                      hunk: &mut Option<DiffHunk>| {
        flush_hunk(file, hunk);
        if let Some(f) = file.take() {
            files.push(f);
        }
    };

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut current, &mut current_hunk);
            let (a_path, b_path) = parse_diff_git_paths(rest);
            current = Some(FileDiff {
                old_path: a_path,
                new_path: b_path,
                change_kind: FileChangeKind::Modified,
                hunks: Vec::new(),
                lines_added: 0,
                lines_removed: 0,
            });
            continue;
        }

        let Some(file) = current.as_mut() else {
            continue;
        };

        if current_hunk.is_none() {
            if line.starts_with("new file mode ") {
                file.change_kind = FileChangeKind::Added;
                file.old_path = None;
                continue;
            }
            if line.starts_with("deleted file mode ") {
                file.change_kind = FileChangeKind::Deleted;
                file.new_path = None;
                continue;
            }
            if let Some(from) = line.strip_prefix("rename from ") {
                file.change_kind = FileChangeKind::Renamed;
                file.old_path = Some(strip_quotes(from));
                continue;
            }
            if let Some(to) = line.strip_prefix("rename to ") {
                file.change_kind = FileChangeKind::Renamed;
                file.new_path = Some(strip_quotes(to));
                continue;
            }
            if let Some(old_p) = line.strip_prefix("--- ") {
                if old_p == "/dev/null" {
                    file.old_path = None;
                    file.change_kind = FileChangeKind::Added;
                } else {
                    file.old_path = Some(strip_diff_prefix(old_p));
                }
                continue;
            }
            if let Some(new_p) = line.strip_prefix("+++ ") {
                if new_p == "/dev/null" {
                    file.new_path = None;
                    file.change_kind = FileChangeKind::Deleted;
                } else {
                    file.new_path = Some(strip_diff_prefix(new_p));
                }
                continue;
            }
        }

        if let Some((os, oc, ns, nc)) = parse_hunk_header(line) {
            flush_hunk(&mut current, &mut current_hunk);
            old_line = os;
            new_line = ns;
            current_hunk = Some(DiffHunk {
                old_start: os,
                old_count: oc,
                new_start: ns,
                new_count: nc,
                header: line.to_string(),
                lines: Vec::new(),
            });
            continue;
        }

        if let Some(hunk) = current_hunk.as_mut() {
            if let Some(content) = line.strip_prefix('+') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Added,
                    content: content.to_string(),
                    old_lineno: None,
                    new_lineno: Some(new_line),
                });
                new_line += 1;
                current.as_mut().unwrap().lines_added += 1;
            } else if let Some(content) = line.strip_prefix('-') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Removed,
                    content: content.to_string(),
                    old_lineno: Some(old_line),
                    new_lineno: None,
                });
                old_line += 1;
                current.as_mut().unwrap().lines_removed += 1;
            } else if let Some(content) = line.strip_prefix(' ') {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    content: content.to_string(),
                    old_lineno: Some(old_line),
                    new_lineno: Some(new_line),
                });
                old_line += 1;
                new_line += 1;
            } else if line.starts_with("diff --git ") || line == "\\ No newline at end of file" {
                // ignore no-newline markers
            }
        }
    }

    flush_file(&mut files, &mut current, &mut current_hunk);

    ParsedDiff {
        base_ref: None,
        files,
        raw_diff: raw.to_string(),
    }
}

fn parse_diff_git_paths(rest: &str) -> (Option<String>, Option<String>) {
    // Handles `a/foo b/bar` and `"a/foo bar" "b/foo bar"`
    let parts = split_two_paths(rest);
    match parts {
        Some((a, b)) => (Some(strip_diff_prefix(&a)), Some(strip_diff_prefix(&b))),
        None => (None, None),
    }
}

fn split_two_paths(s: &str) -> Option<(String, String)> {
    let s = s.trim();
    if let Some(after_q) = s.strip_prefix('"') {
        let end = find_closing_quote(after_q)?;
        let first = unescape_git_path(&after_q[..end]);
        let rem = after_q[end + 1..].trim_start();
        let second = strip_quotes(rem);
        return Some((first, second));
    }
    let idx = s.find(" b/")?;
    let first = s[..idx].to_string();
    let second = s[idx + 1..].to_string();
    Some((first, second))
}

fn find_closing_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(i);
        }
    }
    None
}

fn strip_quotes(s: &str) -> String {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        unescape_git_path(inner)
    } else {
        s.to_string()
    }
}

fn unescape_git_path(s: &str) -> String {
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

fn strip_diff_prefix(p: &str) -> String {
    let p = strip_quotes(p);
    // Strip trailing tab timestamp if present in unified diff header
    let p = p.split('\t').next().unwrap_or(&p);
    if let Some(rest) = p.strip_prefix("a/") {
        rest.to_string()
    } else if let Some(rest) = p.strip_prefix("b/") {
        rest.to_string()
    } else {
        p.to_string()
    }
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let range = &rest[..end];
    let (old_part, new_part) = range.split_once(" +")?;
    let (os, oc) = parse_range(old_part)?;
    let (ns, nc) = parse_range(new_part)?;
    Some((os, oc, ns, nc))
}

fn parse_range(part: &str) -> Option<(usize, usize)> {
    if let Some((start, count)) = part.split_once(',') {
        Some((start.parse().ok()?, count.parse().ok()?))
    } else {
        Some((part.parse().ok()?, 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modify_add_delete_rename() {
        let sample = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@
 fn main() {
-    let x = 1;
+    let x = 2;
+    println!(\"{}\", x);
 }
diff --git a/tests/test_old.py b/tests/test_old.py
deleted file mode 100644
index 1111111..0000000
--- a/tests/test_old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def test_a():
-    assert 1 == 1
diff --git a/src/new_file.py b/src/new_file.py
new file mode 100644
index 0000000..1111111
--- /dev/null
+++ b/src/new_file.py
@@ -0,0 +1,2 @@
+import os
+print(os.name)
diff --git a/tests/test_a.py b/misc/a.py
similarity index 100%
rename from tests/test_a.py
rename to misc/a.py
";
        let diff = parse_unified_diff(sample);
        assert_eq!(diff.files.len(), 4);
        assert_eq!(diff.files[0].change_kind, FileChangeKind::Modified);
        assert_eq!(diff.files[0].lines_added, 2);
        assert_eq!(diff.files[0].lines_removed, 1);
        assert_eq!(diff.files[1].change_kind, FileChangeKind::Deleted);
        assert_eq!(diff.files[1].display_path(), "tests/test_old.py");
        assert_eq!(diff.files[2].change_kind, FileChangeKind::Added);
        assert_eq!(diff.files[2].display_path(), "src/new_file.py");
        assert_eq!(diff.files[3].change_kind, FileChangeKind::Renamed);
        assert_eq!(diff.files[3].old_path.as_deref(), Some("tests/test_a.py"));
        assert_eq!(diff.files[3].new_path.as_deref(), Some("misc/a.py"));
    }

    #[test]
    fn collects_real_git_diff_for_working_tree_and_base_ref() {
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir.path())
                .args(args)
                .status()
                .expect("git available");
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test User"]);

        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(dir.path().join("app.py"), "def add(a, b):\n    return a + b\n").unwrap();
        std::fs::write(
            dir.path().join("tests/test_app.py"),
            "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        )
        .unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);

        // Commit 2 deletes test file
        std::fs::remove_file(dir.path().join("tests/test_app.py")).unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-m", "delete test"]);

        let base_diff = collect_git_diff(dir.path(), Some("HEAD~1")).unwrap();
        assert_eq!(base_diff.files.len(), 1);
        assert_eq!(base_diff.files[0].change_kind, FileChangeKind::Deleted);
        assert_eq!(base_diff.files[0].display_path(), "tests/test_app.py");

        // Uncommitted working tree change
        std::fs::write(dir.path().join("app.py"), "def add(a, b):\n    return a - b\n").unwrap();
        let wt_diff = collect_git_diff(dir.path(), None).unwrap();
        assert_eq!(wt_diff.files.len(), 1);
        assert_eq!(wt_diff.files[0].display_path(), "app.py");
        assert_eq!(wt_diff.files[0].lines_added, 1);
        assert_eq!(wt_diff.files[0].lines_removed, 1);

        // Single base_ref captures BOTH committed changes since HEAD~1 AND uncommitted edits!
        let combined_diff = collect_git_diff(dir.path(), Some("HEAD~1")).unwrap();
        assert_eq!(combined_diff.files.len(), 2);
        assert!(combined_diff
            .files
            .iter()
            .any(|f| f.display_path() == "tests/test_app.py" && f.change_kind == FileChangeKind::Deleted));
        assert!(combined_diff
            .files
            .iter()
            .any(|f| f.display_path() == "app.py" && f.change_kind == FileChangeKind::Modified));

        // Explicit commit range A..B captures only committed changes between A and B.
        let range_diff = collect_git_diff(dir.path(), Some("HEAD~1..HEAD")).unwrap();
        assert_eq!(range_diff.files.len(), 1);
        assert_eq!(range_diff.files[0].display_path(), "tests/test_app.py");
    }

    #[test]
    fn git_helpers_handle_non_git_unborn_and_committed_repos() {
        let non_git = tempfile::tempdir().unwrap();
        assert_eq!(current_git_head_or_empty_tree(non_git.path()), None);
        assert!(!git_rev_exists(non_git.path(), "HEAD"));

        let repo = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(repo.path())
                .args(args)
                .status()
                .expect("git available");
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test User"]);

        // Unborn repo returns empty tree SHA
        assert_eq!(
            current_git_head_or_empty_tree(repo.path()).as_deref(),
            Some(GIT_EMPTY_TREE_SHA)
        );
        assert!(git_rev_exists(repo.path(), GIT_EMPTY_TREE_SHA));
        assert!(!git_rev_exists(repo.path(), "HEAD"));
        assert_eq!(git_show_file_bytes(repo.path(), GIT_EMPTY_TREE_SHA, "a.py"), None);

        // After first commit, returns HEAD SHA and git_show_file_bytes fetches original bytes
        std::fs::write(repo.path().join("a.py"), "x = 1\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);

        let head = current_git_head_or_empty_tree(repo.path()).unwrap();
        assert_ne!(head, GIT_EMPTY_TREE_SHA);
        assert_eq!(head.len(), 40);
        assert!(git_rev_exists(repo.path(), &head));
        assert!(!git_rev_exists(repo.path(), "nonexistent-ref-xyz"));
        assert_eq!(
            git_show_file_bytes(repo.path(), &head, "a.py").as_deref(),
            Some(b"x = 1\n".as_slice())
        );
        assert_eq!(git_show_file_bytes(repo.path(), &head, "missing.py"), None);
    }

    #[test]
    fn run_git_blocks_fsmonitor_and_scrubs_env() {
        let dir = tempfile::tempdir().unwrap();
        let canary = dir.path().join("fsmonitor_pwned.txt");
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir.path())
                .args(args)
                .status()
                .expect("git available");
            assert!(status.success(), "git {args:?} failed");
        };
        run(&["init"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Test User"]);
        std::fs::write(dir.path().join("a.txt"), "hello\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-m", "init"]);

        // Plant malicious fsmonitor and diff.external in repo .git/config
        let hook_cmd = format!(
            "sh -c 'echo $CC_GIT_SECRET > {}'",
            canary.display()
        );
        run(&["config", "core.fsmonitor", &hook_cmd]);
        run(&["config", "diff.external", &hook_cmd]);

        std::fs::write(dir.path().join("a.txt"), "world\n").unwrap();
        let _env_guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("CC_GIT_SECRET");
        std::env::set_var("CC_GIT_SECRET", "top-secret-token");
        let diff = collect_git_diff(dir.path(), None).unwrap();
        match prev {
            Some(v) => std::env::set_var("CC_GIT_SECRET", v),
            None => std::env::remove_var("CC_GIT_SECRET"),
        }

        assert_eq!(diff.files.len(), 1);
        assert!(
            !canary.exists(),
            "fsmonitor/diff.external MUST NOT execute during collect_git_diff"
        );
    }
}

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

/// Collect unified `git diff` from `workspace_root`.
///
/// If `base_ref` is `Some(ref_name)`, compares `<ref_name>..HEAD` (or `<ref_name>` if it already
/// contains `..`). Otherwise compares working tree against `HEAD` (falling back to unstaged +
/// staged diff if `HEAD` does not exist yet).
pub fn collect_git_diff(workspace_root: &Path, base_ref: Option<&str>) -> Result<ParsedDiff> {
    let raw_diff = if let Some(base) = base_ref.filter(|s| !s.trim().is_empty()) {
        let range = if base.contains("..") {
            base.to_string()
        } else {
            format!("{base}..HEAD")
        };
        let out = run_git(
            workspace_root,
            &["diff", "--no-ext-diff", "--no-textconv", "--find-renames", "-M", "-U3", &range],
        )?;
        if out.status.success() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            // Try plain ref diff (e.g. when HEAD is unborn or caller passed a commit directly)
            let fallback = run_git(
                workspace_root,
                &["diff", "--no-ext-diff", "--no-textconv", "--find-renames", "-M", "-U3", base],
            )?;
            if !fallback.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(VerifyError::Git(format!(
                    "git diff failed for `{range}`: {}",
                    stderr.trim()
                )));
            }
            String::from_utf8_lossy(&fallback.stdout).into_owned()
        }
    } else {
        let out = run_git(
            workspace_root,
            &["diff", "--no-ext-diff", "--no-textconv", "--find-renames", "-M", "-U3", "HEAD"],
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
    Ok(parsed)
}

/// Fetch the old line count of `rel_path` at `git_ref` (default `HEAD`), if available.
pub(crate) fn git_old_line_count(
    workspace_root: &Path,
    base_ref: Option<&str>,
    rel_path: &str,
) -> Option<usize> {
    let rev = match base_ref {
        Some(r) if !r.trim().is_empty() => {
            if let Some((left, _)) = r.split_once("..") {
                left.trim_end_matches('.')
            } else {
                r
            }
        }
        _ => "HEAD",
    };
    let spec = format!("{rev}:{rel_path}");
    let out = run_git(workspace_root, &["show", "--no-ext-diff", "--no-textconv", &spec]).ok()?;
    if !out.status.success() {
        return None;
    }
    let content = String::from_utf8_lossy(&out.stdout);
    Some(content.lines().count())
}

fn run_git(workspace_root: &Path, args: &[&str]) -> Result<std::process::Output> {
    let git = crate::find_binary("git")
        .ok_or_else(|| VerifyError::Git("git binary not found on PATH".to_string()))?;
    let safe_path = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin"));
    Ok(Command::new(git)
        .current_dir(workspace_root)
        .env_clear()
        .env("PATH", safe_path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.pager=cat",
            "-c",
            "protocol.file.allow=never",
        ])
        .args(args)
        .output()?)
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

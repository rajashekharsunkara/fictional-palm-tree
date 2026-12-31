//! Polyglot micro-editor with 3-stage matching, `tree-sitter` syntax guardrail,
//! optional Ruff feedback, and an in-memory 20-snapshot per-file undo cache.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};

use cc_core::error::PublishedChange;
use regex::Regex;

use crate::ast_engine::{extract_symbols, validate_syntax, SymbolSpan};

/// Maximum in-memory undo snapshots retained per file.
pub const MAX_UNDO_SNAPSHOTS: usize = 20;

/// Minimum fuzzy line-block similarity ratio for Stage 3 matching.
pub const FUZZY_MIN_RATIO: f64 = 0.85;

/// Result of an edit operation (`replace_content`, `replace_lines`, `replace_symbol`, `write_file`).
#[derive(Debug, Clone)]
pub struct EditOutcome {
    pub message: String,
    /// Known publication on an error path only.
    pub published: Option<PublishedChange>,
    pub changed: bool,
    pub blocked_by_syntax: bool,
    pub operation: String,
    pub before_content: Option<String>,
    pub after_content: Option<String>,
}

impl EditOutcome {
    fn err(message: impl Into<String>, operation: &str) -> Self {
        Self {
            message: message.into(),
            published: None,
            changed: false,
            blocked_by_syntax: false,
            operation: operation.to_string(),
            before_content: None,
            after_content: None,
        }
    }

    fn syntax_blocked(message: impl Into<String>, operation: &str) -> Self {
        Self {
            message: message.into(),
            published: None,
            changed: false,
            blocked_by_syntax: true,
            operation: operation.to_string(),
            before_content: None,
            after_content: None,
        }
    }
}

/// Result of an in-memory undo operation.
#[derive(Debug, Clone)]
pub struct UndoResult {
    pub message: String,
    /// Known publication on an error path only.
    pub published: Option<PublishedChange>,
    pub restored: bool,
    pub blocked_by_conflict: bool,
    pub path: Option<PathBuf>,
    pub before_content: Option<String>,
    pub after_content: Option<String>,
}

#[derive(Debug, Clone)]
struct UndoEntry {
    id: u64,
    journal_id: Option<u64>,
    workspace_root: PathBuf,
    path: PathBuf,
    before_content: Option<String>,
    expected_after_sha256: Option<String>,
    strict_workspace: bool,
}

#[derive(Debug, Default)]
struct UndoState {
    next_id: u64,
    /// Per-file bounded deques (`MAX_UNDO_SNAPSHOTS` per normalized file path).
    per_file: HashMap<PathBuf, VecDeque<UndoEntry>>,
    /// Chronological order of `(normalized_file_path, entry_id)` across all workspaces.
    global_log: Vec<(PathBuf, u64)>,
}

fn normalize_undo_path(path: &Path) -> PathBuf {
    cc_core::canonicalize_with_existing_ancestor(path, 0)
        .unwrap_or_else(|_| cc_core::normalize_lexical(path))
}

fn entry_matches_workspace(entry: &UndoEntry, norm_root: &Path) -> bool {
    let ws_ok = if entry.strict_workspace {
        entry.workspace_root == norm_root
    } else {
        entry.workspace_root == norm_root || entry.path.starts_with(norm_root)
    };
    ws_ok && entry.path.starts_with(norm_root)
}

/// Thread-safe in-memory undo cache retaining up to [`MAX_UNDO_SNAPSHOTS`] per file.
///
/// Designed to pair with `cc-storage`'s persistent shadow-git checkpoints and undo journal:
/// when `undo_last_edit` reports `restored == false` and `blocked_by_conflict == false` with
/// no in-memory entry, the host can fall back to the persistent undo journal.
#[derive(Debug, Clone, Default)]
pub struct UndoHistory {
    inner: Arc<Mutex<UndoState>>,
}

impl UndoHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a completed edit after `fs::write` succeeded, capturing workspace scope and
    /// expected post-edit SHA-256 so external modifications are never clobbered on undo.
    pub fn record_edit(
        &self,
        workspace_root: &Path,
        target_path: &Path,
        before_content: Option<&str>,
        after_content: &str,
    ) {
        let expected_after_sha256 = Some(cc_core::sha256_hex(after_content));
        self.push_entry(
            workspace_root,
            target_path,
            before_content.map(ToOwned::to_owned),
            expected_after_sha256,
            true,
        );
    }

    /// Backwards-compatible wrapper recording a pre-edit snapshot without conflict hash checking.
    pub fn record_snapshot(&self, target_path: &Path, current_content: &str) {
        let ws_root = target_path.parent().unwrap_or_else(|| Path::new(""));
        self.push_entry(
            ws_root,
            target_path,
            Some(current_content.to_string()),
            None,
            false,
        );
    }

    /// Backwards-compatible wrapper recording that `target_path` was newly created.
    pub fn record_new_file(&self, target_path: &Path) {
        let ws_root = target_path.parent().unwrap_or_else(|| Path::new(""));
        self.push_entry(ws_root, target_path, None, None, false);
    }

    fn push_entry(
        &self,
        workspace_root: &Path,
        target_path: &Path,
        before_content: Option<String>,
        expected_after_sha256: Option<String>,
        strict_workspace: bool,
    ) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        let norm_root = normalize_undo_path(workspace_root);
        let norm_path = normalize_undo_path(target_path);
        state.next_id += 1;
        let id = state.next_id;
        let entry = UndoEntry {
            id,
            journal_id: None,
            workspace_root: norm_root,
            path: norm_path.clone(),
            before_content,
            expected_after_sha256,
            strict_workspace,
        };
        let evicted_id = {
            let deque = state.per_file.entry(norm_path.clone()).or_default();
            let evicted = if deque.len() >= MAX_UNDO_SNAPSHOTS {
                deque.pop_front().map(|e| e.id)
            } else {
                None
            };
            deque.push_back(entry);
            evicted
        };
        if let Some(evicted_id) = evicted_id {
            state.global_log.retain(|(_, log_id)| *log_id != evicted_id);
        }
        state.global_log.push((norm_path, id));
    }

    /// Pop the previous snapshot for a specific file without touching disk.
    /// Returns `Some(Some(content))` for modified files, `Some(None)` for newly created files.
    pub fn pop_file(&self, target_path: &Path) -> Option<Option<String>> {
        let mut state = self.inner.lock().ok()?;
        let key = normalize_undo_path(target_path);
        let entry = state.per_file.get_mut(&key)?.pop_back()?;
        if let Some(pos) = state
            .global_log
            .iter()
            .rposition(|(p, id)| p == &key && *id == entry.id)
        {
            state.global_log.remove(pos);
        }
        Some(entry.before_content)
    }

    /// Pop the most recent edited file snapshot across all workspaces without touching disk.
    pub fn pop_last(&self) -> Option<(PathBuf, Option<String>)> {
        let mut state = self.inner.lock().ok()?;
        while let Some((path, id)) = state.global_log.pop() {
            if let Some(history) = state.per_file.get_mut(&path) {
                if let Some(pos) = history.iter().rposition(|e| e.id == id) {
                    if let Some(entry) = history.remove(pos) {
                        return Some((entry.path, entry.before_content));
                    }
                }
            }
        }
        None
    }

    /// Called under the host's workspace edit lock after persisting a text edit.
    pub fn bind_journal_record(&self, workspace: &Path, target: &Path, id: u64) {
        let root = normalize_undo_path(workspace);
        let key = normalize_undo_path(target);
        if let Ok(mut state) = self.inner.lock() {
            if let Some(entry) = state.per_file.get_mut(&key).and_then(|entries| {
                entries
                    .iter_mut()
                    .rev()
                    .find(|e| entry_matches_workspace(e, &root))
            }) {
                entry.journal_id = Some(id);
            }
        }
    }

    /// Revert the last edit made within `workspace_root` to `target_path` (or the most recent
    /// edit within `workspace_root` when `target_path` is `None`).
    ///
    /// Strictly filters to `workspace_root`, validates `expected_after_sha256` before mutating
    /// disk or popping the entry, and removes newly created files when prior state is `None`.
    pub fn undo_last_edit(&self, workspace_root: &Path, target_path: Option<&Path>) -> UndoResult {
        self.undo_last_edit_checked(workspace_root, target_path, |_, _| true)
    }

    /// Validate the exact cached edit against shared history before any disk change.
    pub fn undo_last_edit_checked(
        &self,
        workspace_root: &Path,
        target_path: Option<&Path>,
        current: impl FnOnce(&Path, Option<u64>) -> bool,
    ) -> UndoResult {
        let norm_root = normalize_undo_path(workspace_root);
        let norm_target = target_path.map(normalize_undo_path);

        let Ok(mut state) = self.inner.lock() else {
            return UndoResult {
                message: "Error during undo: undo history lock poisoned.".to_string(),
                published: None,
                restored: false,
                blocked_by_conflict: false,
                path: target_path.map(Path::to_path_buf),
                before_content: None,
                after_content: None,
            };
        };

        // 1. Peek matching entry strictly scoped to `workspace_root` without removing it yet.
        let peeked: Option<UndoEntry> = match norm_target.as_ref() {
            Some(target_key) => state.per_file.get(target_key).and_then(|deque| {
                deque
                    .iter()
                    .rev()
                    .find(|e| entry_matches_workspace(e, &norm_root))
                    .cloned()
            }),
            None => state.global_log.iter().rev().find_map(|(path_key, id)| {
                state.per_file.get(path_key).and_then(|deque| {
                    deque
                        .iter()
                        .rev()
                        .find(|e| e.id == *id && entry_matches_workspace(e, &norm_root))
                        .cloned()
                })
            }),
        };

        let Some(entry) = peeked else {
            let msg = match target_path {
                Some(p) => format!(
                    "No undo history available for '{}'.",
                    p.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                ),
                None => "No edit history available to undo.".to_string(),
            };
            return UndoResult {
                message: msg,
                published: None,
                restored: false,
                blocked_by_conflict: false,
                path: target_path.map(Path::to_path_buf),
                before_content: None,
                after_content: None,
            };
        };

        let rel = display_path(workspace_root, &entry.path);

        if !current(&entry.path, entry.journal_id) {
            return UndoResult {
                message: format!(
                    "Refusing to undo '{rel}': shared undo history changed or is unavailable. Inspect the latest edit and reopen before retrying."
                ),
                published: None,
                restored: false,
                blocked_by_conflict: true,
                path: Some(entry.path),
                before_content: None,
                after_content: None,
            };
        }

        // 2. Conflict check before mutating disk or popping the entry.
        if let Some(ref expected) = entry.expected_after_sha256 {
            let disk_matches = fs::symlink_metadata(&entry.path)
                .map(|m| m.is_file())
                .unwrap_or(false)
                && fs::read(&entry.path)
                    .ok()
                    .and_then(|bytes| std::str::from_utf8(&bytes).ok().map(cc_core::sha256_hex))
                    .as_deref()
                    == Some(expected.as_str());
            if !disk_matches {
                return UndoResult {
                    message: format!(
                        "Refusing to undo '{rel}': file was modified externally since the last AI edit."
                    ),
                    published: None,
                    restored: false,
                    blocked_by_conflict: true,
                    path: Some(entry.path),
                    before_content: None,
                    after_content: None,
                };
            }
        }

        let before = fs::read_to_string(&entry.path).ok();

        // 3. Apply revert on disk; only remove entry from UndoHistory on success.
        let result = match entry.before_content {
            None => {
                if entry.path.is_file() {
                    if let Err(err) = fs::remove_file(&entry.path) {
                        return UndoResult {
                            message: format!("Error removing newly created file '{rel}': {err}"),
                            published: PublishedChange::from_io(&err),
                            restored: false,
                            blocked_by_conflict: false,
                            path: Some(entry.path),
                            before_content: before,
                            after_content: None,
                        };
                    }
                }
                UndoResult {
                    message: format!(
                        "Successfully reverted creation of '{rel}' (removed newly created file)."
                    ),
                    published: None,
                    restored: true,
                    blocked_by_conflict: false,
                    path: Some(entry.path.clone()),
                    before_content: before,
                    after_content: None,
                }
            }
            Some(previous_content) => {
                if let Some(parent) = entry.path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(err) = fs::write(&entry.path, &previous_content) {
                    return UndoResult {
                        message: format!("Error during undo: {err}"),
                        published: PublishedChange::from_io(&err),
                        restored: false,
                        blocked_by_conflict: false,
                        path: Some(entry.path),
                        before_content: before,
                        after_content: None,
                    };
                }
                UndoResult {
                    message: format!(
                        "Successfully reverted '{rel}' to its state before the last edit ({} characters).",
                        previous_content.chars().count()
                    ),
                    published: None,
                    restored: true,
                    blocked_by_conflict: false,
                    path: Some(entry.path.clone()),
                    before_content: before,
                    after_content: Some(previous_content),
                }
            }
        };

        // 4. Remove the reverted entry by ID.
        if let Some(deque) = state.per_file.get_mut(&entry.path) {
            if let Some(pos) = deque.iter().rposition(|e| e.id == entry.id) {
                deque.remove(pos);
            }
            if deque.is_empty() {
                state.per_file.remove(&entry.path);
            }
        }
        if let Some(pos) = state.global_log.iter().rposition(|(_, id)| *id == entry.id) {
            state.global_log.remove(pos);
        }

        result
    }

    /// Number of retained snapshots for a specific file.
    pub fn len_for_file(&self, target_path: &Path) -> usize {
        let key = normalize_undo_path(target_path);
        self.inner
            .lock()
            .ok()
            .and_then(|s| s.per_file.get(&key).map(|v| v.len()))
            .unwrap_or(0)
    }

    /// Total snapshots currently retained across all files.
    pub fn total_snapshots(&self) -> usize {
        self.inner
            .lock()
            .ok()
            .map(|s| s.per_file.values().map(|v| v.len()).sum())
            .unwrap_or(0)
    }
}

/// Locate an executable in `PATH`, `~/.local/bin`, or `~/.cargo/bin` (delegates to `cc-core`).
pub fn find_binary_in_path(name: &str) -> Option<PathBuf> {
    cc_core::binary::find_binary(name)
}

pub(crate) fn display_path(workspace_root: &Path, target: &Path) -> String {
    if let Ok(rel) = target.strip_prefix(workspace_root) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let (Ok(canon_root), Ok(canon_target)) =
        (workspace_root.canonicalize(), target.canonicalize())
    {
        if let Ok(rel) = canon_target.strip_prefix(&canon_root) {
            return rel.to_string_lossy().replace('\\', "/");
        }
    }
    target.to_string_lossy().to_string()
}

/// Run a fast isolated `ruff check --isolated --no-fix --output-format=concise`
/// on Python edits if `ruff` is installed in a trusted system/toolchain directory,
/// confined inside a read-only bubblewrap clean room with decoy-secret tripwires
/// and a scrubbed environment.
pub fn get_linter_feedback(workspace_root: &Path, target_path: &Path) -> String {
    if target_path.extension().and_then(|e| e.to_str()) != Some("py") {
        return String::new();
    }
    let Ok(policy) = cc_core::WorkspacePolicy::new(workspace_root) else {
        return String::new();
    };
    let Ok(ruff_bin) = cc_core::resolve_trusted_command_binary("ruff", &policy) else {
        return String::new();
    };

    let mut extra_ro_roots = Vec::new();
    cc_core::cleanroom::push_binary_ro_roots(&mut extra_ro_roots, &ruff_bin);

    let env = cc_core::build_scrubbed_env(workspace_root);
    let session = match cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
        workspace_root: workspace_root.to_path_buf(),
        extra_rw_roots: Vec::new(),
        extra_ro_roots,
        allow_writes: false,
        allow_network: false,
    }) {
        Ok(s) => s,
        Err(e) => {
            return format!(
                "\n[Linter Status]: Security Block: Clean-room sandbox unavailable ({e}); refusing to run ruff unsandboxed."
            );
        }
    };

    let before_digests = cc_core::snapshot_text_digests(workspace_root);
    let args = vec![
        "check".to_string(),
        "--isolated".to_string(),
        "--no-fix".to_string(),
        "--no-cache".to_string(),
        "--output-format=concise".to_string(),
        target_path.to_string_lossy().into_owned(),
    ];

    let output = session
        .build_command(&ruff_bin, &args, workspace_root, &env)
        .output();

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let mut hits = session.scan_text(&stdout, "stdout");
            hits.extend(session.scan_text(&stderr, "stderr"));
            hits.extend(session.scan_workspace_writes(&before_digests));
            if !hits.is_empty() {
                let details = hits
                    .iter()
                    .map(|h| format!("{} via {} ({})", h.source_path, h.location, h.matched_token_prefix))
                    .collect::<Vec<_>>()
                    .join("; ");
                return format!(
                    "\n[Linter Status]: Security Block: secret_exfiltration_tripwire triggered — decoy secret detected: {details}"
                );
            }

            let trimmed = stdout.trim();
            if trimmed.is_empty() {
                "\n[Linter Status]: Clean (0 lint errors)".to_string()
            } else {
                let first_five: Vec<&str> = trimmed.lines().take(5).collect();
                format!("\n[Linter Feedback on Edit]:\n{}", first_five.join("\n"))
            }
        }
        Err(_) => String::new(),
    }
}

/// Replace a chunk of code using 3-stage matching:
/// 1. Exact substring match (with ambiguous match line reporting).
/// 2. Whitespace/indentation normalized line match (ignoring blank lines).
/// 3. Fuzzy line similarity (`SequenceMatcher` ratio >= 0.85).
pub fn replace_content(
    workspace_root: &Path,
    target_path: &Path,
    target_content: &str,
    replacement_content: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    undo: Option<&UndoHistory>,
) -> EditOutcome {
    let disp = display_path(workspace_root, target_path);
    if !target_path.is_file() {
        return EditOutcome::err(
            format!("Error: '{disp}' is not a valid file."),
            "replace_content",
        );
    }

    let original_text = match fs::read_to_string(target_path) {
        Ok(s) => s,
        Err(e) => {
            return EditOutcome::err(
                format!("Error reading '{disp}': {e}"),
                "replace_content",
            )
        }
    };

    let trailing_newline = original_text.ends_with('\n');
    let line_slices = split_lines_keepends(&original_text);
    let total_lines = line_slices.len();

    let start_byte = start_line
        .filter(|&s| s > 0)
        .map(|s| line_slices.iter().take((s - 1).min(total_lines)).map(|l| l.len()).sum())
        .unwrap_or(0);
    let end_byte = end_line
        .filter(|&e| e > 0)
        .map(|e| line_slices.iter().take(e.min(total_lines)).map(|l| l.len()).sum())
        .unwrap_or(original_text.len());

    if start_byte > end_byte {
        return EditOutcome::err(
            "Error: start_line cannot be greater than end_line.",
            "replace_content",
        );
    }

    // Stage 1: Exact Match
    let exact_matches = find_exact_matches(&original_text, target_content, start_byte, end_byte);
    if exact_matches.len() == 1 {
        let (m_start, m_end) = exact_matches[0];
        let new_text = format!(
            "{}{}{}",
            &original_text[..m_start],
            replacement_content,
            &original_text[m_end..]
        );
        return save_and_validate(
            workspace_root,
            target_path,
            &original_text,
            &new_text,
            "exact chunk replace",
            undo,
        );
    }
    if exact_matches.len() > 1 {
        let lines: Vec<String> = exact_matches
            .iter()
            .map(|(s, _)| (original_text[..*s].matches('\n').count() + 1).to_string())
            .collect();
        return EditOutcome::err(
            format!(
                "Error: Target content appears {} times in '{disp}' (at lines: [{}]). Please specify start_line and end_line to disambiguate.",
                exact_matches.len(),
                lines.join(", ")
            ),
            "replace_content",
        );
    }

    let raw_lines: Vec<&str> = original_text.lines().collect();
    let target_lines: Vec<&str> = target_content.lines().collect();
    let window_start = start_line.filter(|&s| s > 0).map(|s| (s - 1).min(raw_lines.len())).unwrap_or(0);
    let window_end = end_line.filter(|&e| e > 0).map(|e| e.min(raw_lines.len())).unwrap_or(raw_lines.len());
    let search_lines = &raw_lines[window_start..window_end];

    // Stage 2: Whitespace / Indentation Normalized Match
    let norm_matches = find_normalized_line_matches(search_lines, &target_lines);
    if norm_matches.len() == 1 {
        let (rel_s, rel_e) = norm_matches[0];
        let abs_s = window_start + rel_s;
        let abs_e = window_start + rel_e;
        let new_text = splice_lines(&raw_lines, abs_s, abs_e, replacement_content, trailing_newline);
        return save_and_validate(
            workspace_root,
            target_path,
            &original_text,
            &new_text,
            &format!("normalized match at L{}-L{}", abs_s + 1, abs_e),
            undo,
        );
    }
    if norm_matches.len() > 1 {
        let lines: Vec<String> = norm_matches
            .iter()
            .map(|(s, _)| (window_start + s + 1).to_string())
            .collect();
        return EditOutcome::err(
            format!(
                "Error: Target content (normalized) appears {} times in '{disp}' (at lines: [{}]). Please specify start_line and end_line to disambiguate.",
                norm_matches.len(),
                lines.join(", ")
            ),
            "replace_content",
        );
    }

    // Stage 3: Fuzzy SequenceMatcher (>= 0.85)
    if let Some((rel_s, rel_e, ratio)) =
        find_fuzzy_line_match(search_lines, &target_lines, FUZZY_MIN_RATIO)
    {
        let abs_s = window_start + rel_s;
        let abs_e = window_start + rel_e;
        let candidate_text = raw_lines[abs_s..abs_e].join("\n");
        if let Err(detail) = check_fuzzy_match_symbols(target_content, &candidate_text) {
            return EditOutcome::err(
                format!(
                    "Error: Target content in '{disp}' had no exact match found. Closest candidate at line {} {detail}",
                    abs_s + 1
                ),
                "replace_content",
            );
        }
        let new_text = splice_lines(&raw_lines, abs_s, abs_e, replacement_content, trailing_newline);
        return save_and_validate(
            workspace_root,
            target_path,
            &original_text,
            &new_text,
            &format!(
                "fuzzy match ({}% similarity) at L{}-L{}",
                (ratio * 100.0) as u32,
                abs_s + 1,
                abs_e
            ),
            undo,
        );
    }

    // Closest line hint
    let needle: String = target_content.trim().chars().take(60).collect();
    let hint = closest_line_hint(&needle, &raw_lines, 0.5)
        .map(|l| format!("\nClosest line found in file: '{l}'"))
        .unwrap_or_default();
    EditOutcome::err(
        format!("Error: Target content could not be located in '{disp}'.{hint}"),
        "replace_content",
    )
}

/// Replace lines `start_line..=end_line` (1-indexed, inclusive) with `replacement_content`.
pub fn replace_lines(
    workspace_root: &Path,
    target_path: &Path,
    start_line: usize,
    end_line: usize,
    replacement_content: &str,
    undo: Option<&UndoHistory>,
) -> EditOutcome {
    let disp = display_path(workspace_root, target_path);
    if !target_path.is_file() {
        return EditOutcome::err(
            format!("Error: '{disp}' is not a valid file."),
            "replace_lines",
        );
    }

    let original_text = match fs::read_to_string(target_path) {
        Ok(s) => s,
        Err(e) => {
            return EditOutcome::err(format!("Error reading '{disp}': {e}"), "replace_lines")
        }
    };

    let trailing_newline = original_text.ends_with('\n');
    let raw_lines: Vec<&str> = original_text.lines().collect();
    let total_lines = raw_lines.len();

    if start_line < 1 || start_line > total_lines {
        return EditOutcome::err(
            format!("Error: start_line ({start_line}) must be between 1 and {total_lines}."),
            "replace_lines",
        );
    }
    if end_line < start_line || end_line > total_lines {
        return EditOutcome::err(
            format!("Error: end_line ({end_line}) must be between {start_line} and {total_lines}."),
            "replace_lines",
        );
    }

    let new_text = splice_lines(
        &raw_lines,
        start_line - 1,
        end_line,
        replacement_content,
        trailing_newline,
    );
    save_and_validate(
        workspace_root,
        target_path,
        &original_text,
        &new_text,
        &format!("lines {start_line}-{end_line} replacement"),
        undo,
    )
}

/// Replace an entire function, method, class, struct, enum, trait, impl, interface,
/// or type definition by name across `.py`, `.js`/`.jsx`/`.mjs`/`.ts`/`.tsx`, `.rs`, and `.go`.
pub fn replace_symbol(
    workspace_root: &Path,
    target_path: &Path,
    symbol_name: &str,
    replacement_content: &str,
    undo: Option<&UndoHistory>,
) -> EditOutcome {
    let disp = display_path(workspace_root, target_path);
    if !target_path.is_file() {
        return EditOutcome::err(
            format!("Error: '{disp}' is not a valid file."),
            "replace_symbol",
        );
    }

    let original_text = match fs::read_to_string(target_path) {
        Ok(s) => s,
        Err(e) => {
            return EditOutcome::err(format!("Error reading '{disp}': {e}"), "replace_symbol")
        }
    };

    let span = match resolve_symbol_span(&original_text, target_path, symbol_name) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return EditOutcome::err(
                format!("Error: Symbol '{symbol_name}' not found in '{disp}'."),
                "replace_symbol",
            )
        }
        Err(msg) => return EditOutcome::err(format!("Error: {msg}"), "replace_symbol"),
    };

    let trailing_newline = original_text.ends_with('\n');
    let raw_lines: Vec<&str> = original_text.lines().collect();
    let total = raw_lines.len();
    let start_idx = span.start_line.saturating_sub(1).min(total);
    let end_idx = span.end_line.min(total);
    let base_indent = raw_lines
        .get(start_idx)
        .map(|l| leading_whitespace(l))
        .unwrap_or("");
    let aligned_replacement = align_symbol_indentation(base_indent, replacement_content);
    let new_text = splice_lines(
        &raw_lines,
        start_idx,
        end_idx,
        &aligned_replacement,
        trailing_newline,
    );

    save_and_validate(
        workspace_root,
        target_path,
        &original_text,
        &new_text,
        &format!(
            "symbol '{symbol_name}' ({} L{}-L{}) replacement",
            span.kind, span.start_line, span.end_line
        ),
        undo,
    )
}

/// Write complete content to a file, creating parent directories and checking syntax first.
pub fn write_file(
    workspace_root: &Path,
    target_path: &Path,
    content: &str,
    undo: Option<&UndoHistory>,
) -> EditOutcome {
    let disp = display_path(workspace_root, target_path);
    if let Some(syntax_err) = validate_file_syntax(workspace_root, content, target_path) {
        return EditOutcome::syntax_blocked(
            format!(
                "Error: Syntax validation failed for '{disp}'. File was NOT saved.\n{syntax_err}"
            ),
            "write_file",
        );
    }

    let before = if target_path.is_file() {
        fs::read_to_string(target_path).ok()
    } else {
        None
    };

    if let Some(parent) = target_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return EditOutcome::err(
                format!("Error creating parent directories for '{disp}': {e}"),
                "write_file",
            );
        }
    }

    if let Err(e) = fs::write(target_path, content) {
        let mut out = EditOutcome::err(format!("Error writing '{disp}': {e}"), "write_file");
        out.published = PublishedChange::from_io(&e);
        return out;
    }

    if let Some(u) = undo {
        u.record_edit(workspace_root, target_path, before.as_deref(), content);
    }

    let linter = get_linter_feedback(workspace_root, target_path);
    EditOutcome {
        message: format!(
            "Success: Wrote {} characters to {disp}.{linter}",
            content.chars().count()
        ),
        published: None,
        changed: true,
        blocked_by_syntax: false,
        operation: "write_file".to_string(),
        before_content: before,
        after_content: Some(content.to_string()),
    }
}

fn save_and_validate(
    workspace_root: &Path,
    target_path: &Path,
    original_text: &str,
    new_text: &str,
    operation_name: &str,
    undo: Option<&UndoHistory>,
) -> EditOutcome {
    if let Some(syntax_err) = validate_file_syntax(workspace_root, new_text, target_path) {
        return EditOutcome::syntax_blocked(
            format!(
                "Blocked by Syntax Guardrail: The {operation_name} produced invalid syntax.\n{syntax_err}\nOriginal file was preserved unchanged. Please correct the code and retry."
            ),
            operation_name,
        );
    }

    if let Err(e) = fs::write(target_path, new_text) {
        let mut out = EditOutcome::err(format!("Error saving file: {e}"), operation_name);
        out.published = PublishedChange::from_io(&e);
        return out;
    }

    if let Some(u) = undo {
        u.record_edit(workspace_root, target_path, Some(original_text), new_text);
    }

    let linter = get_linter_feedback(workspace_root, target_path);
    let disp = display_path(workspace_root, target_path);
    EditOutcome {
        message: format!("Success: Applied {operation_name} to '{disp}'.{linter}"),
        published: None,
        changed: true,
        blocked_by_syntax: false,
        operation: operation_name.to_string(),
        before_content: Some(original_text.to_string()),
        after_content: Some(new_text.to_string()),
    }
}

fn split_lines_keepends(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_inclusive('\n').collect()
}

fn splice_lines(
    raw_lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    replacement: &str,
    trailing_newline: bool,
) -> String {
    let mut out: Vec<&str> = Vec::with_capacity(raw_lines.len());
    out.extend_from_slice(&raw_lines[..start_idx]);
    out.extend(replacement.lines());
    out.extend_from_slice(&raw_lines[end_idx..]);
    let mut joined = out.join("\n");
    if trailing_newline {
        joined.push('\n');
    }
    joined
}

fn find_exact_matches(
    full_text: &str,
    target: &str,
    start_byte: usize,
    end_byte: usize,
) -> Vec<(usize, usize)> {
    if target.is_empty() || start_byte >= end_byte {
        return Vec::new();
    }
    let slice = &full_text[start_byte..end_byte];
    let mut matches = Vec::new();
    let mut offset = 0;
    while let Some(pos) = slice[offset..].find(target) {
        let abs_start = start_byte + offset + pos;
        matches.push((abs_start, abs_start + target.len()));
        offset += pos + 1;
        while offset < slice.len() && !slice.is_char_boundary(offset) {
            offset += 1;
        }
    }
    matches
}

fn normalize_ws(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_normalized_line_matches(file_lines: &[&str], target_lines: &[&str]) -> Vec<(usize, usize)> {
    let norm_target: Vec<String> = target_lines
        .iter()
        .map(|l| normalize_ws(l))
        .filter(|l| !l.is_empty())
        .collect();
    if norm_target.is_empty() {
        return Vec::new();
    }

    // Index non-blank lines with their original line indices so extra/missing blank lines still match cleanly.
    let non_blank: Vec<(usize, String)> = file_lines
        .iter()
        .enumerate()
        .map(|(i, l)| (i, normalize_ws(l)))
        .filter(|(_, n)| !n.is_empty())
        .collect();

    let tlen = norm_target.len();
    if non_blank.len() < tlen {
        return Vec::new();
    }

    let mut matches = Vec::new();
    for i in 0..=(non_blank.len() - tlen) {
        let ok = (0..tlen).all(|k| non_blank[i + k].1 == norm_target[k]);
        if ok {
            let start = non_blank[i].0;
            let end = non_blank[i + tlen - 1].0 + 1;
            matches.push((start, end));
        }
    }
    matches
}

fn find_fuzzy_line_match(
    file_lines: &[&str],
    target_lines: &[&str],
    min_ratio: f64,
) -> Option<(usize, usize, f64)> {
    let tlen = target_lines.len();
    if tlen == 0 || file_lines.len() < tlen {
        return None;
    }
    let target_str: String = target_lines
        .iter()
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join("\n");

    let mut best: Option<(usize, usize, f64)> = None;
    let mut best_ratio = 0.0;
    for i in 0..=(file_lines.len() - tlen) {
        let window_str: String = file_lines[i..i + tlen]
            .iter()
            .map(|l| l.trim())
            .collect::<Vec<_>>()
            .join("\n");
        let ratio = sequence_matcher_ratio(&target_str, &window_str);
        if ratio > best_ratio && ratio >= min_ratio {
            best_ratio = ratio;
            best = Some((i, i + tlen, ratio));
        }
    }
    best
}

fn closest_line_hint<'a>(needle: &str, file_lines: &[&'a str], cutoff: f64) -> Option<&'a str> {
    if needle.is_empty() {
        return None;
    }
    let mut best_line = None;
    let mut best_ratio = cutoff;
    for &line in file_lines {
        let ratio = sequence_matcher_ratio(needle, line);
        if ratio >= best_ratio {
            best_ratio = ratio;
            best_line = Some(line);
        }
    }
    best_line
}

/// Ratcliff/Obershelp similarity ratio matching Python's `difflib.SequenceMatcher.ratio()`.
pub fn sequence_matcher_ratio(a: &str, b: &str) -> f64 {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let total = ac.len() + bc.len();
    if total == 0 {
        return 1.0;
    }
    let matches = lcs_matching_chars(&ac, &bc);
    (2.0 * matches as f64) / total as f64
}

fn lcs_matching_chars(a: &[char], b: &[char]) -> usize {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let mut stack = vec![(0usize, a.len(), 0usize, b.len())];
    let mut total = 0usize;
    while let Some((alo, ahi, blo, bhi)) = stack.pop() {
        let (ai, bi, size) = find_longest_match(&a[alo..ahi], &b[blo..bhi]);
        if size == 0 {
            continue;
        }
        total += size;
        let mid_a = alo + ai;
        let mid_b = blo + bi;
        if alo < mid_a && blo < mid_b {
            stack.push((alo, mid_a, blo, mid_b));
        }
        if mid_a + size < ahi && mid_b + size < bhi {
            stack.push((mid_a + size, ahi, mid_b + size, bhi));
        }
    }
    total
}

fn find_longest_match(a: &[char], b: &[char]) -> (usize, usize, usize) {
    let mut best_i = 0;
    let mut best_j = 0;
    let mut best_size = 0;
    let blen = b.len();
    let mut prev = vec![0usize; blen + 1];
    let mut curr = vec![0usize; blen + 1];
    for (i, &ac) in a.iter().enumerate() {
        curr.fill(0);
        for (j, &bc) in b.iter().enumerate() {
            if ac == bc {
                let len = prev[j] + 1;
                curr[j + 1] = len;
                if len > best_size {
                    best_size = len;
                    best_i = i + 1 - len;
                    best_j = j + 1 - len;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    (best_i, best_j, best_size)
}

pub fn validate_file_syntax(workspace_root: &Path, content: &str, target_path: &Path) -> Option<String> {
    let ext = target_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    if ext.as_deref() == Some("json") {
        if let Err(err) = serde_json::from_str::<serde_json::Value>(content) {
            return Some(format!(
                "SyntaxError (JSON) at line {}, col {}: {err}",
                err.line(),
                err.column()
            ));
        }
        return None;
    }

    if let Some(err) = validate_syntax(content, target_path) {
        return Some(err);
    }

    if matches!(ext.as_deref(), Some("py" | "pyi")) {
        if let Some(err) = check_python_indentation(content) {
            return Some(err);
        }
        if let Some(err) = check_python_syntax_with_ruff(workspace_root, content, target_path) {
            return Some(err);
        }
    }

    None
}

#[derive(Clone, Copy)]
struct PyStringState {
    quote: char,
    triple: bool,
    escaped: bool,
}

fn check_python_indentation(source: &str) -> Option<String> {
    // Tracks (col_tabsize_8, col_tabsize_1) matching CPython's TabError detection.
    let mut indent_stack: Vec<(usize, usize)> = vec![(0, 0)];
    let mut paren_depth: usize = 0;
    let mut prev_continued = false;
    let mut expect_indent = false;
    let mut expect_indent_line = 0usize;
    let mut in_string: Option<PyStringState> = None;

    for (idx, line) in source.lines().enumerate() {
        let line_num = idx + 1;
        let skip_indent_check = in_string.is_some() || paren_depth > 0 || prev_continued;

        if !skip_indent_check {
            let (content_start, col8, col1) = measure_python_indent(line);
            let rest = &line[content_start..];
            // Blank and comment-only lines do not affect indentation state.
            if rest.is_empty() || rest.starts_with('#') {
                continue;
            }
            let top = *indent_stack.last().unwrap_or(&(0, 0));
            if expect_indent {
                if col8 > top.0 && col1 > top.1 {
                    indent_stack.push((col8, col1));
                    expect_indent = false;
                } else if col8 <= top.0 && col1 <= top.1 {
                    return Some(format!(
                        "IndentationError (Python) at line {line_num}, col 1: Expected an indented block after line {expect_indent_line}\nProblematic code: {}",
                        rest.trim()
                    ));
                } else {
                    return Some(format!(
                        "TabError (Python) at line {line_num}, col 1: Inconsistent use of tabs and spaces in indentation\nProblematic code: {}",
                        rest.trim()
                    ));
                }
            } else if col8 > top.0 && col1 > top.1 {
                return Some(format!(
                    "IndentationError (Python) at line {line_num}, col 1: Unexpected indent\nProblematic code: {}",
                    rest.trim()
                ));
            } else if col8 < top.0 && col1 < top.1 {
                while let Some(&(s8, s1)) = indent_stack.last() {
                    if col8 < s8 && col1 < s1 {
                        indent_stack.pop();
                    } else {
                        break;
                    }
                }
                let matched = indent_stack.last().copied().unwrap_or((0, 0));
                if col8 == matched.0 && col1 == matched.1 {
                    // Matches an outer indentation level.
                } else if (col8 == matched.0) != (col1 == matched.1)
                    || (col8 > matched.0) != (col1 > matched.1)
                {
                    return Some(format!(
                        "TabError (Python) at line {line_num}, col 1: Inconsistent use of tabs and spaces in indentation\nProblematic code: {}",
                        rest.trim()
                    ));
                } else {
                    return Some(format!(
                        "IndentationError (Python) at line {line_num}, col 1: Unindent does not match any outer indentation level\nProblematic code: {}",
                        rest.trim()
                    ));
                }
            } else if col8 != top.0 || col1 != top.1 {
                return Some(format!(
                    "TabError (Python) at line {line_num}, col 1: Inconsistent use of tabs and spaces in indentation\nProblematic code: {}",
                    rest.trim()
                ));
            }
        }

        let (new_paren, new_str, continued, ends_with_colon, had_code) =
            scan_python_line(line, paren_depth, in_string);
        paren_depth = new_paren;
        in_string = new_str;
        prev_continued = continued;

        if in_string.is_none() && paren_depth == 0 && !continued && had_code {
            expect_indent = ends_with_colon;
            if expect_indent {
                expect_indent_line = line_num;
            }
        }
    }

    if expect_indent {
        return Some(format!(
            "IndentationError (Python) at line {expect_indent_line}: Expected an indented block before end of file"
        ));
    }
    None
}

fn measure_python_indent(line: &str) -> (usize, usize, usize) {
    let mut col8 = 0usize;
    let mut col1 = 0usize;
    let mut idx = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => {
                col8 += 1;
                col1 += 1;
                idx += 1;
            }
            '\t' => {
                col8 += 8 - (col8 % 8);
                col1 += 1;
                idx += 1;
            }
            '\x0c' => {
                col8 = 0;
                col1 = 0;
                idx += 1;
            }
            _ => break,
        }
    }
    (idx, col8, col1)
}

fn scan_python_line(
    line: &str,
    mut paren_depth: usize,
    mut in_string: Option<PyStringState>,
) -> (usize, Option<PyStringState>, bool, bool, bool) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut last_non_ws: Option<char> = None;
    let mut ends_with_colon = false;
    let mut had_code = false;

    while i < chars.len() {
        if let Some(mut st) = in_string {
            had_code = true;
            ends_with_colon = false;
            if st.escaped {
                st.escaped = false;
                in_string = Some(st);
                i += 1;
                continue;
            }
            if chars[i] == '\\' {
                st.escaped = true;
                in_string = Some(st);
                i += 1;
                continue;
            }
            if st.triple
                && chars[i] == st.quote
                && i + 2 < chars.len()
                && chars[i + 1] == st.quote
                && chars[i + 2] == st.quote
            {
                in_string = None;
                last_non_ws = Some('"');
                i += 3;
                continue;
            }
            if !st.triple && chars[i] == st.quote {
                in_string = None;
                last_non_ws = Some('"');
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }

        let ch = chars[i];
        if ch == '#' {
            break;
        }
        if ch == '\'' || ch == '"' {
            had_code = true;
            ends_with_colon = false;
            last_non_ws = Some('"');
            if i + 2 < chars.len() && chars[i + 1] == ch && chars[i + 2] == ch {
                in_string = Some(PyStringState {
                    quote: ch,
                    triple: true,
                    escaped: false,
                });
                i += 3;
            } else {
                in_string = Some(PyStringState {
                    quote: ch,
                    triple: false,
                    escaped: false,
                });
                i += 1;
            }
            continue;
        }
        if matches!(ch, '(' | '[' | '{') {
            paren_depth += 1;
            had_code = true;
            ends_with_colon = false;
            last_non_ws = Some(ch);
        } else if matches!(ch, ')' | ']' | '}') {
            paren_depth = paren_depth.saturating_sub(1);
            had_code = true;
            ends_with_colon = false;
            last_non_ws = Some(ch);
        } else if !ch.is_whitespace() {
            had_code = true;
            last_non_ws = Some(ch);
            ends_with_colon = ch == ':' && paren_depth == 0;
        }
        i += 1;
    }

    let mut continued = false;
    if let Some(mut st) = in_string {
        if st.triple || st.escaped {
            st.escaped = false;
            in_string = Some(st);
        } else {
            // Unclosed single-line string is reported by tree-sitter; avoid poisoning later lines.
            in_string = None;
        }
    } else {
        continued = last_non_ws == Some('\\');
    }

    (paren_depth, in_string, continued, ends_with_colon, had_code)
}

fn check_python_syntax_with_ruff(
    workspace_root: &Path,
    content: &str,
    target_path: &Path,
) -> Option<String> {
    let policy = cc_core::WorkspacePolicy::new(workspace_root).ok()?;
    let ruff_bin = cc_core::resolve_trusted_command_binary("ruff", &policy).ok()?;

    let mut extra_ro_roots = Vec::new();
    cc_core::cleanroom::push_binary_ro_roots(&mut extra_ro_roots, &ruff_bin);

    let env = cc_core::build_scrubbed_env(workspace_root);
    // Never run ruff unsandboxed; fall back to the in-process checks if bwrap is unavailable.
    let session = cc_core::CleanRoomSession::prepare(cc_core::CleanRoomOptions {
        workspace_root: workspace_root.to_path_buf(),
        extra_rw_roots: Vec::new(),
        extra_ro_roots,
        allow_writes: false,
        allow_network: false,
    })
    .ok()?;

    let filename = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("script.py");
    let args = vec![
        "check".to_string(),
        "--isolated".to_string(),
        "--no-fix".to_string(),
        "--no-cache".to_string(),
        "--output-format=concise".to_string(),
        "--select".to_string(),
        "E9".to_string(),
        "--stdin-filename".to_string(),
        filename.to_string(),
        "-".to_string(),
    ];

    let mut child = session
        .build_command(&ruff_bin, &args, workspace_root, &env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let writer = child.stdin.take().map(|mut stdin| {
        let bytes = content.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        })
    });
    let out = child.wait_with_output().ok()?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut hits = session.scan_text(&stdout, "stdout");
    hits.extend(session.scan_text(&stderr, "stderr"));
    if !hits.is_empty() {
        return Some(
            "Security Block: secret_exfiltration_tripwire triggered during Python syntax check."
                .to_string(),
        );
    }

    if out.status.code() == Some(1) {
        let summary: Vec<&str> = stdout
            .trim()
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with("Found "))
            .take(5)
            .collect();
        if !summary.is_empty() {
            return Some(format!("SyntaxError (Python/ruff):\n{}", summary.join("\n")));
        }
    }
    None
}

fn declared_symbol_regex() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(
            r"^\s*(?:(?:export\s+)?(?:default\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?(?:const\s+)?(?:static\s+)?)?(?:(?:def|class|function\*?|fn|struct|enum|trait|type|const|let(?:\s+mut)?|var)\s+([A-Za-z_][A-Za-z0-9_]*)|func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|impl(?:<[^>]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_:<>',]*\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*))",
        )
        .expect("valid declared symbol regex")
    })
}

fn identifier_regex() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("valid identifier regex"))
}

fn extract_declared_symbols(text: &str) -> BTreeSet<String> {
    let rx = declared_symbol_regex();
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if let Some(caps) = rx.captures(line) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(3)) {
                out.insert(m.as_str().to_string());
            }
        }
    }
    out
}

fn extract_identifiers(text: &str) -> BTreeSet<String> {
    identifier_regex()
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect()
}

fn format_sample(items: &[String]) -> String {
    if items.is_empty() {
        return "(none)".to_string();
    }
    if items.len() <= 5 {
        items.join(", ")
    } else {
        format!("{}, ...", items[..5].join(", "))
    }
}

fn format_symbol_mismatch(
    target_diff: &[String],
    cand_diff: &[String],
    cand_all: &BTreeSet<String>,
) -> String {
    let target_str = format_sample(target_diff);
    let cand_str = format_sample(cand_diff);
    let suggestion = if !cand_diff.is_empty() {
        format!(" (did you mean '{}'?)", format_sample(cand_diff))
    } else if !cand_all.is_empty() {
        let all: Vec<String> = cand_all.iter().cloned().collect();
        format!(" (did you mean '{}'?)", format_sample(&all))
    } else {
        String::new()
    };
    format!("had different symbol(s): '{target_str}' vs '{cand_str}'{suggestion}.")
}

fn check_fuzzy_match_symbols(target_text: &str, candidate_text: &str) -> Result<(), String> {
    let target_syms = extract_declared_symbols(target_text);
    let cand_syms = extract_declared_symbols(candidate_text);
    if target_syms != cand_syms {
        let target_only: Vec<String> = target_syms.difference(&cand_syms).cloned().collect();
        let cand_only: Vec<String> = cand_syms.difference(&target_syms).cloned().collect();
        return Err(format_symbol_mismatch(&target_only, &cand_only, &cand_syms));
    }

    let target_ids = extract_identifiers(target_text);
    let cand_ids = extract_identifiers(candidate_text);
    if target_ids != cand_ids {
        let target_only: Vec<String> = target_ids.difference(&cand_ids).cloned().collect();
        let cand_only: Vec<String> = cand_ids.difference(&target_ids).cloned().collect();
        return Err(format_symbol_mismatch(
            &target_only,
            &cand_only,
            &BTreeSet::new(),
        ));
    }

    Ok(())
}

struct QualifiedSymbol {
    span: SymbolSpan,
    scope: Vec<String>,
    sep: &'static str,
}

impl QualifiedSymbol {
    fn qualified_name(&self) -> String {
        if self.scope.is_empty() {
            self.span.name.clone()
        } else {
            format!(
                "{}{}{}",
                self.scope.join(self.sep),
                self.sep,
                self.span.name
            )
        }
    }

    fn matches_segments(&self, query_parts: &[&str]) -> bool {
        if query_parts.len() == 1 {
            return self.span.name == query_parts[0];
        }
        let mut full: Vec<&str> = self.scope.iter().map(String::as_str).collect();
        full.push(&self.span.name);
        full.len() >= query_parts.len() && full[full.len() - query_parts.len()..] == *query_parts
    }
}

fn flatten_symbols(
    symbols: &[SymbolSpan],
    scope: &mut Vec<String>,
    sep: &'static str,
    is_go: bool,
    out: &mut Vec<QualifiedSymbol>,
) {
    for sym in symbols {
        let mut entry_scope = scope.clone();
        if is_go && scope.is_empty() && sym.kind == "method" {
            if let Some(recv) = extract_go_receiver_type(&sym.signature) {
                entry_scope.push(recv);
            }
        }
        out.push(QualifiedSymbol {
            span: sym.clone(),
            scope: entry_scope,
            sep,
        });
        scope.push(sym.name.clone());
        flatten_symbols(&sym.children, scope, sep, is_go, out);
        scope.pop();
    }
}

fn extract_go_receiver_type(signature: &str) -> Option<String> {
    let after_func = signature.trim_start().strip_prefix("func")?.trim_start();
    let rest = after_func.strip_prefix('(')?;
    let end = rest.find(')')?;
    let recv = rest[..end].trim();
    let type_part = recv.split_whitespace().next_back()?;
    let cleaned = type_part
        .trim_start_matches('*')
        .split('[')
        .next()
        .unwrap_or("")
        .trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn split_symbol_query(query: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for chunk in query.trim().split("::") {
        for sub in chunk.split('.') {
            let trimmed = sub.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed);
            }
        }
    }
    parts
}

fn resolve_symbol_span(
    source: &str,
    target_path: &Path,
    symbol_name: &str,
) -> Result<Option<SymbolSpan>, String> {
    let query_parts = split_symbol_query(symbol_name);
    if query_parts.is_empty() {
        return Err("Symbol name cannot be empty.".to_string());
    }
    let symbols = extract_symbols(source, target_path)?;
    let ext = target_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let is_rs = ext.as_deref() == Some("rs");
    let is_go = ext.as_deref() == Some("go");
    let sep = if is_rs { "::" } else { "." };

    let mut flat = Vec::new();
    let mut scope = Vec::new();
    flatten_symbols(&symbols, &mut scope, sep, is_go, &mut flat);

    let all_matches: Vec<&QualifiedSymbol> = flat
        .iter()
        .filter(|s| s.matches_segments(&query_parts))
        .collect();
    // Prefer non-`impl` definitions when a type/struct shares the same name as its `impl` block.
    let non_impl: Vec<&QualifiedSymbol> = all_matches
        .iter()
        .copied()
        .filter(|s| s.span.kind != "impl")
        .collect();
    let matches = if non_impl.is_empty() {
        all_matches
    } else {
        non_impl
    };

    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].span.clone())),
        n => {
            let listed: Vec<String> = matches
                .iter()
                .map(|m| format!("{} (line {})", m.qualified_name(), m.span.start_line))
                .collect();
            let hint = if is_rs { "Type::method" } else { "Class.method" };
            Err(format!(
                "ambiguous symbol '{}' ({n} matches): {}. Pass '{hint}' to disambiguate.",
                symbol_name.trim(),
                listed.join(", ")
            ))
        }
    }
}

fn leading_whitespace(line: &str) -> &str {
    let end = line
        .find(|c: char| c != ' ' && c != '\t')
        .unwrap_or(line.len());
    &line[..end]
}

fn align_symbol_indentation(base_indent: &str, replacement: &str) -> String {
    if base_indent.is_empty() {
        return replacement.to_string();
    }
    let Some(first_non_empty) = replacement.lines().find(|l| !l.trim().is_empty()) else {
        return replacement.to_string();
    };
    let first_ws = leading_whitespace(first_non_empty);
    let prefix = if first_ws.is_empty() {
        base_indent
    } else if let Some(missing) = base_indent.strip_prefix(first_ws) {
        if missing.is_empty() {
            return replacement.to_string();
        }
        missing
    } else {
        return replacement.to_string();
    };

    replacement
        .lines()
        .map(|line| {
            if line.trim().is_empty() {
                String::new()
            } else {
                format!("{prefix}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn replace_content_three_stages_and_ambiguity() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let file = dir.path().join("demo.py");
        fs::write(
            &file,
            "def alpha():\n    x = 1\n    return x\n\ndef beta():\n    return x\n",
        )
        .unwrap();
        let undo = UndoHistory::new();

        // Ambiguous exact match reports line numbers
        let amb = replace_content(dir.path(), &file, "return x", "return x + 1", None, None, Some(&undo));
        assert!(!amb.changed);
        assert!(amb.message.contains("2 times"));
        assert!(amb.message.contains("3"));
        assert!(amb.message.contains("6"));

        // Exact with line bounds
        let ok = replace_content(dir.path(), &file, "return x", "return x + 1", Some(1), Some(4), Some(&undo));
        assert!(ok.changed, "{}", ok.message);

        // Whitespace-normalized match
        let norm = replace_content(dir.path(), &file, "def   beta():\n        return x", "def beta():\n    return 42", None, None, Some(&undo));
        assert!(norm.changed, "{}", norm.message);

        // Fuzzy match (>= 0.85)
        let fuzzy = replace_content(
            dir.path(),
            &file,
            "def alpha():\n    x = 1\n    return x + 2",
            "def alpha():\n    x = 10\n    return x + 10",
            None,
            None,
            Some(&undo),
        );
        assert!(fuzzy.changed, "{}", fuzzy.message);
        assert!(fuzzy.message.contains("fuzzy match"));

        // Syntax guardrail blocks invalid edit and preserves file
        let before = fs::read_to_string(&file).unwrap();
        let bad = replace_content(dir.path(), &file, "x = 10", "x = (", None, None, Some(&undo));
        assert!(!bad.changed);
        assert!(bad.blocked_by_syntax);
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
    }

    #[test]
    fn replace_symbol_polyglot() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let undo = UndoHistory::new();

        let py = dir.path().join("mod.py");
        fs::write(&py, "def greet(name):\n    return f'hi {name}'\n\ndef other():\n    return 1\n").unwrap();
        let r = replace_symbol(dir.path(), &py, "greet", "def greet(name):\n    return f'hello {name}'", Some(&undo));
        assert!(r.changed, "{}", r.message);
        assert!(fs::read_to_string(&py).unwrap().contains("hello"));

        let ts = dir.path().join("util.ts");
        fs::write(&ts, "export interface User {\n  id: string;\n}\n\nexport function age(): number {\n  return 1;\n}\n").unwrap();
        let r = replace_symbol(dir.path(), &ts, "User", "export interface User {\n  id: string;\n  name: string;\n}", Some(&undo));
        assert!(r.changed, "{}", r.message);
        assert!(fs::read_to_string(&ts).unwrap().contains("name: string;"));

        let rs = dir.path().join("lib.rs");
        fs::write(&rs, "pub struct Foo {\n    a: i32,\n}\n\nimpl Foo {\n    pub fn val(&self) -> i32 {\n        self.a\n    }\n}\n").unwrap();
        let r = replace_symbol(dir.path(), &rs, "val", "    pub fn val(&self) -> i32 {\n        self.a * 2\n    }", Some(&undo));
        assert!(r.changed, "{}", r.message);
        assert!(fs::read_to_string(&rs).unwrap().contains("self.a * 2"));

        let go = dir.path().join("main.go");
        fs::write(&go, "package main\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n").unwrap();
        let r = replace_symbol(dir.path(), &go, "Add", "func Add(a, b int) int {\n\treturn a + b + 1\n}", Some(&undo));
        assert!(r.changed, "{}", r.message);
        assert!(fs::read_to_string(&go).unwrap().contains("a + b + 1"));
    }

    #[test]
    fn undo_caps_at_twenty_snapshots() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("counter.txt");
        let undo = UndoHistory::new();
        for i in 0..25 {
            undo.record_snapshot(&file, &format!("v{i}"));
        }
        assert_eq!(undo.len_for_file(&file), MAX_UNDO_SNAPSHOTS);
        let latest = undo.undo_last_edit(dir.path(), Some(&file));
        assert!(latest.restored);
        assert_eq!(fs::read_to_string(&file).unwrap(), "v24");
    }

    #[test]
    fn write_file_and_replace_lines() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sub").join("hello.rs");
        let undo = UndoHistory::new();

        let bad = write_file(dir.path(), &file, "fn main( { }", Some(&undo));
        assert!(bad.blocked_by_syntax);
        assert!(!file.exists());

        let ok = write_file(dir.path(), &file, "fn main() {\n    println!(\"a\");\n}\n", Some(&undo));
        assert!(ok.changed, "{}", ok.message);

        let rl = replace_lines(dir.path(), &file, 2, 2, "    println!(\"b\");", Some(&undo));
        assert!(rl.changed, "{}", rl.message);
        assert!(fs::read_to_string(&file).unwrap().contains("\"b\""));

        // Undoing replace_lines restores original line; undoing write_file of brand-new file deletes it!
        let u1 = undo.undo_last_edit(dir.path(), Some(&file));
        assert!(u1.restored);
        assert!(fs::read_to_string(&file).unwrap().contains("\"a\""));
        let u2 = undo.undo_last_edit(dir.path(), Some(&file));
        assert!(u2.restored);
        assert!(!file.exists(), "undoing creation of a brand-new file must remove it");
    }

    #[test]
    fn fuzzy_match_refuses_different_symbols_and_identifiers() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();
        let file = dir.path().join("pricing.py");
        let original = concat!(
            "def price_other(amount: float) -> float:\n",
            "    tax = amount * 0.1\n",
            "    subtotal = amount + tax\n",
            "    discount = subtotal * 0.05\n",
            "    total = subtotal - discount\n",
            "    return round(total, 2)\n",
        );
        fs::write(&file, original).unwrap();

        let wrong_fn = original.replace("price_other", "price_gold");
        let res = replace_content(
            dir.path(),
            &file,
            &wrong_fn,
            &wrong_fn.replace("return round(total, 2)", "return 0.0"),
            None,
            None,
            None,
        );
        assert!(!res.changed, "{}", res.message);
        assert!(res.message.contains("no exact match found"), "{}", res.message);
        assert!(res.message.contains("price_gold"), "{}", res.message);
        assert!(res.message.contains("price_other"), "{}", res.message);
        assert_eq!(fs::read_to_string(&file).unwrap(), original);

        // Identifier mismatch without a declaration keyword is also refused.
        let cfg = dir.path().join("keys.json");
        let json_orig = "{\n  \"price_other_value\": 100,\n  \"currency\": \"USD\"\n}\n";
        fs::write(&cfg, json_orig).unwrap();
        let res_key = replace_content(
            dir.path(),
            &cfg,
            "{\n  \"price_gold_value\": 100,\n  \"currency\": \"USD\"\n}",
            "{\n  \"price_gold_value\": 200,\n  \"currency\": \"USD\"\n}",
            None,
            None,
            None,
        );
        assert!(!res_key.changed, "{}", res_key.message);
        assert!(res_key.message.contains("price_gold_value"), "{}", res_key.message);
        assert!(res_key.message.contains("price_other_value"), "{}", res_key.message);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), json_orig);
    }

    #[test]
    fn python_indentation_and_json_syntax_are_rejected_before_saving() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();

        // Direct in-process indentation checker cases.
        assert!(check_python_indentation("def f():\n    x = 1\n  y = 2\n").is_some());
        assert!(check_python_indentation("def f():\n    x = 1\n\ty = 2\n").is_some());
        assert!(check_python_indentation("def f():\n    x = 1\n        y = 2\n").is_some());
        assert!(check_python_indentation("def f():\nx = 1\n").is_some());
        assert!(check_python_indentation("def f():\n    # comment only\n").is_some());
        assert!(
            check_python_indentation(
                "def f(\n    a: int,\n) -> str:\n    \"\"\"multi\n  line\n\"\"\"\n    x = (\n        1 +\n  2\n    )\n    # stray comment\n  # unindented comment\n    return str(x + a)\n"
            )
            .is_none()
        );

        let py = dir.path().join("valid.py");
        let py_orig = "def compute(x):\n    a = x + 1\n    return a\n";
        fs::write(&py, py_orig).unwrap();
        let bad_py = "def compute(x):\n    a = x + 1\n  return a\n";

        let w = write_file(dir.path(), &py, bad_py, None);
        assert!(!w.changed && w.blocked_by_syntax, "{}", w.message);
        assert_eq!(fs::read_to_string(&py).unwrap(), py_orig);

        let new_py = dir.path().join("bad_new.py");
        let w2 = write_file(dir.path(), &new_py, bad_py, None);
        assert!(!w2.changed && w2.blocked_by_syntax, "{}", w2.message);
        assert!(!new_py.exists());

        let rc = replace_content(dir.path(), &py, "    return a", "  return a", None, None, None);
        assert!(!rc.changed && rc.blocked_by_syntax, "{}", rc.message);
        assert_eq!(fs::read_to_string(&py).unwrap(), py_orig);

        let rl = replace_lines(dir.path(), &py, 2, 3, "    a = x + 1\n  return a", None);
        assert!(!rl.changed && rl.blocked_by_syntax, "{}", rl.message);
        assert_eq!(fs::read_to_string(&py).unwrap(), py_orig);

        let rs = replace_symbol(dir.path(), &py, "compute", bad_py, None);
        assert!(!rs.changed && rs.blocked_by_syntax, "{}", rs.message);
        assert_eq!(fs::read_to_string(&py).unwrap(), py_orig);

        let json_file = dir.path().join("config.json");
        let json_orig = "{\n  \"ok\": true,\n  \"count\": 1\n}\n";
        fs::write(&json_file, json_orig).unwrap();

        let bad_j = write_file(dir.path(), &json_file, "{ \"ok\": true,", None);
        assert!(!bad_j.changed && bad_j.blocked_by_syntax, "{}", bad_j.message);
        assert!(bad_j.message.contains("line") && bad_j.message.contains("col"), "{}", bad_j.message);
        assert_eq!(fs::read_to_string(&json_file).unwrap(), json_orig);

        let bad_j_lines = replace_lines(dir.path(), &json_file, 2, 2, "  \"ok\": tru,", None);
        assert!(!bad_j_lines.changed && bad_j_lines.blocked_by_syntax, "{}", bad_j_lines.message);
        assert_eq!(fs::read_to_string(&json_file).unwrap(), json_orig);
    }

    #[test]
    fn replace_symbol_disambiguates_and_preserves_indentation() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempdir().unwrap();

        let py = dir.path().join("workers.py");
        let py_orig = concat!(
            "class Alpha:\n",
            "    def run(self):\n",
            "        return \"alpha\"\n",
            "\n",
            "class Beta:\n",
            "    def run(self):\n",
            "        return \"beta\"\n",
        );
        fs::write(&py, py_orig).unwrap();

        let amb = replace_symbol(dir.path(), &py, "run", "def run(self):\n    return \"x\"", None);
        assert!(!amb.changed, "{}", amb.message);
        assert!(amb.message.contains("ambiguous symbol 'run' (2 matches)"), "{}", amb.message);
        assert!(amb.message.contains("Alpha.run (line 2)"), "{}", amb.message);
        assert!(amb.message.contains("Beta.run (line 6)"), "{}", amb.message);
        assert!(amb.message.contains("Class.method"), "{}", amb.message);
        assert_eq!(fs::read_to_string(&py).unwrap(), py_orig);

        let ok = replace_symbol(
            dir.path(),
            &py,
            "Beta.run",
            "def run(self):\n    return \"beta_v2\"",
            None,
        );
        assert!(ok.changed, "{}", ok.message);
        let updated = fs::read_to_string(&py).unwrap();
        assert!(updated.contains("return \"alpha\""));
        assert!(updated.contains("    def run(self):\n        return \"beta_v2\""));

        // Rust qualified Type::method disambiguation.
        let rs = dir.path().join("svc.rs");
        let rs_orig = "struct A;\nimpl A {\n    fn run(&self) -> i32 {\n        1\n    }\n}\nstruct B;\nimpl B {\n    fn run(&self) -> i32 {\n        2\n    }\n}\n";
        fs::write(&rs, rs_orig).unwrap();
        let rs_amb = replace_symbol(dir.path(), &rs, "run", "fn run(&self) -> i32 {\n    9\n}", None);
        assert!(!rs_amb.changed && rs_amb.message.contains("A::run") && rs_amb.message.contains("B::run"), "{}", rs_amb.message);
        let rs_ok = replace_symbol(dir.path(), &rs, "B::run", "fn run(&self) -> i32 {\n    9\n}", None);
        assert!(rs_ok.changed, "{}", rs_ok.message);
        assert!(fs::read_to_string(&rs).unwrap().contains("    fn run(&self) -> i32 {\n        9\n    }"));

        // Go receiver-qualified method disambiguation with tab indentation.
        let go = dir.path().join("svc.go");
        let go_orig = "package main\n\ntype A struct{}\nfunc (a *A) Run() int {\n\treturn 1\n}\n\ntype B struct{}\nfunc (b *B) Run() int {\n\treturn 2\n}\n";
        fs::write(&go, go_orig).unwrap();
        let go_amb = replace_symbol(dir.path(), &go, "Run", "func (b *B) Run() int {\n\treturn 3\n}", None);
        assert!(!go_amb.changed && go_amb.message.contains("A.Run") && go_amb.message.contains("B.Run"), "{}", go_amb.message);
        let go_ok = replace_symbol(dir.path(), &go, "B.Run", "func (b *B) Run() int {\n\treturn 3\n}", None);
        assert!(go_ok.changed, "{}", go_ok.message);
        assert!(fs::read_to_string(&go).unwrap().contains("return 3"));

        // Tab-indented TypeScript class method preserves tab indentation.
        let ts = dir.path().join("svc.ts");
        let ts_orig = "class Svc {\n\trun(): number {\n\t\treturn 1;\n\t}\n}\n";
        fs::write(&ts, ts_orig).unwrap();
        let ts_ok = replace_symbol(dir.path(), &ts, "Svc.run", "run(): number {\n\treturn 2;\n}", None);
        assert!(ts_ok.changed, "{}", ts_ok.message);
        assert!(fs::read_to_string(&ts).unwrap().contains("\trun(): number {\n\t\treturn 2;\n\t}"));
    }

    #[test]
    fn undo_refuses_externally_modified_or_deleted_file_and_preserves_entry() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        fs::write(&file, "v1\n").unwrap();
        let undo = UndoHistory::new();

        let edited = replace_content(dir.path(), &file, "v1", "v2", None, None, Some(&undo));
        assert!(edited.changed);
        assert_eq!(undo.len_for_file(&file), 1);

        // Human edits file externally -> undo must refuse without touching disk or popping entry.
        fs::write(&file, "human edit\n").unwrap();
        let conflict = undo.undo_last_edit(dir.path(), Some(&file));
        assert!(!conflict.restored);
        assert!(conflict.blocked_by_conflict);
        assert!(conflict.message.contains("modified externally"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "human edit\n");
        assert_eq!(undo.len_for_file(&file), 1);

        // Also refused if deleted externally.
        fs::remove_file(&file).unwrap();
        let del_conflict = undo.undo_last_edit(dir.path(), None);
        assert!(!del_conflict.restored);
        assert!(del_conflict.blocked_by_conflict);
        assert_eq!(undo.len_for_file(&file), 1);

        // Once disk matches expected AI content again, undo succeeds and pops entry.
        fs::write(&file, "v2\n").unwrap();
        let ok = undo.undo_last_edit(dir.path(), Some(&file));
        assert!(ok.restored);
        assert!(!ok.blocked_by_conflict);
        assert_eq!(fs::read_to_string(&file).unwrap(), "v1\n");
        assert_eq!(undo.len_for_file(&file), 0);
    }

    #[test]
    fn undo_strictly_isolates_workspaces_and_skips_failed_writes() {
        let ws_a = tempdir().unwrap();
        let ws_b = tempdir().unwrap();
        let undo = UndoHistory::new();

        let file_a = ws_a.path().join("a.txt");
        let w = write_file(ws_a.path(), &file_a, "from a\n", Some(&undo));
        assert!(w.changed);
        assert_eq!(undo.total_snapshots(), 1);

        // Failed write_file (writing to a directory) must NOT record an undo snapshot.
        let subdir = ws_b.path().join("dir_target");
        fs::create_dir_all(&subdir).unwrap();
        let failed = write_file(ws_b.path(), &subdir, "cannot write to dir", Some(&undo));
        assert!(!failed.changed);
        assert_eq!(undo.total_snapshots(), 1);

        // In Workspace B, Workspace A's edit is invisible and never popped.
        let b_none = undo.undo_last_edit(ws_b.path(), None);
        assert!(!b_none.restored);
        assert!(!b_none.blocked_by_conflict);
        let b_targeted = undo.undo_last_edit(ws_b.path(), Some(&file_a));
        assert!(!b_targeted.restored);
        assert!(!b_targeted.blocked_by_conflict);
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "from a\n");
        assert_eq!(undo.total_snapshots(), 1);

        // Switching back to Workspace A still restores cleanly.
        let a_ok = undo.undo_last_edit(ws_a.path(), None);
        assert!(a_ok.restored);
        assert!(!file_a.exists());
        assert_eq!(undo.total_snapshots(), 0);
    }
}

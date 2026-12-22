//! Polyglot micro-editor with 3-stage matching, `tree-sitter` syntax guardrail,
//! optional Ruff feedback, and an in-memory 20-snapshot per-file undo cache.

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::ast_engine::{find_symbol_span, validate_syntax};

/// Maximum in-memory undo snapshots retained per file.
pub const MAX_UNDO_SNAPSHOTS: usize = 20;

/// Minimum fuzzy line-block similarity ratio for Stage 3 matching.
pub const FUZZY_MIN_RATIO: f64 = 0.85;

/// Result of an edit operation (`replace_content`, `replace_lines`, `replace_symbol`, `write_file`).
#[derive(Debug, Clone)]
pub struct EditOutcome {
    pub message: String,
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
    pub restored: bool,
    pub path: Option<PathBuf>,
    pub before_content: Option<String>,
    pub after_content: Option<String>,
}

#[derive(Debug, Default)]
struct UndoState {
    /// `Some(content)` stores prior file content; `None` marks a newly created file
    /// that should be deleted when undone.
    per_file: HashMap<PathBuf, VecDeque<Option<String>>>,
    global_log: Vec<PathBuf>,
}

/// Thread-safe in-memory undo cache retaining up to [`MAX_UNDO_SNAPSHOTS`] per file.
///
/// Designed to pair with `cc-storage`'s persistent shadow-git checkpoints: when
/// `undo_last_edit` reports `restored == false`, the host can fall back to
/// restoring the latest shadow-git checkpoint.
#[derive(Debug, Clone, Default)]
pub struct UndoHistory {
    inner: Arc<Mutex<UndoState>>,
}

impl UndoHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a snapshot of `target_path`'s content before modification.
    pub fn record_snapshot(&self, target_path: &Path, current_content: &str) {
        self.push_entry(target_path, Some(current_content.to_string()));
    }

    /// Record that `target_path` did not exist before `write_file` created it.
    pub fn record_new_file(&self, target_path: &Path) {
        self.push_entry(target_path, None);
    }

    fn push_entry(&self, target_path: &Path, entry_val: Option<String>) {
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        let key = target_path.to_path_buf();
        let entry = state.per_file.entry(key.clone()).or_default();
        if entry.len() >= MAX_UNDO_SNAPSHOTS {
            entry.pop_front();
        }
        entry.push_back(entry_val);
        state.global_log.push(key);
    }

    /// Pop the previous snapshot for a specific file without touching disk.
    /// Returns `Some(Some(content))` for modified files, `Some(None)` for newly created files.
    pub fn pop_file(&self, target_path: &Path) -> Option<Option<String>> {
        let mut state = self.inner.lock().ok()?;
        let content = state.per_file.get_mut(target_path)?.pop_back()?;
        if let Some(pos) = state.global_log.iter().rposition(|p| p == target_path) {
            state.global_log.remove(pos);
        }
        Some(content)
    }

    /// Pop the most recent edited file snapshot across the workspace without touching disk.
    pub fn pop_last(&self) -> Option<(PathBuf, Option<String>)> {
        let mut state = self.inner.lock().ok()?;
        while let Some(path) = state.global_log.pop() {
            if let Some(history) = state.per_file.get_mut(&path) {
                if let Some(content) = history.pop_back() {
                    return Some((path, content));
                }
            }
        }
        None
    }

    /// Revert the last edit made to `target_path` (or the most recent edit globally).
    /// Removes newly created files when the recorded prior state is `None`.
    pub fn undo_last_edit(
        &self,
        workspace_root: &Path,
        target_path: Option<&Path>,
    ) -> UndoResult {
        let popped = match target_path {
            Some(p) => self.pop_file(p).map(|c| (p.to_path_buf(), c)),
            None => self.pop_last(),
        };

        let Some((path, maybe_previous)) = popped else {
            let msg = match target_path {
                Some(p) => format!(
                    "No undo history available for '{}'.",
                    p.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                ),
                None => "No edit history available to undo.".to_string(),
            };
            return UndoResult {
                message: msg,
                restored: false,
                path: target_path.map(|p| p.to_path_buf()),
                before_content: None,
                after_content: None,
            };
        };

        let before = fs::read_to_string(&path).ok();
        let rel = display_path(workspace_root, &path);

        let Some(previous_content) = maybe_previous else {
            if path.is_file() {
                if let Err(err) = fs::remove_file(&path) {
                    return UndoResult {
                        message: format!("Error removing newly created file '{rel}': {err}"),
                        restored: false,
                        path: Some(path),
                        before_content: before,
                        after_content: None,
                    };
                }
            }
            return UndoResult {
                message: format!(
                    "Successfully reverted creation of '{rel}' (removed newly created file)."
                ),
                restored: true,
                path: Some(path),
                before_content: before,
                after_content: None,
            };
        };

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(err) = fs::write(&path, &previous_content) {
            return UndoResult {
                message: format!("Error during undo: {err}"),
                restored: false,
                path: Some(path),
                before_content: before,
                after_content: None,
            };
        }

        UndoResult {
            message: format!(
                "Successfully reverted '{rel}' to its state before the last edit ({} characters).",
                previous_content.chars().count()
            ),
            restored: true,
            path: Some(path),
            before_content: before,
            after_content: Some(previous_content),
        }
    }

    /// Number of retained snapshots for a specific file.
    pub fn len_for_file(&self, target_path: &Path) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|s| s.per_file.get(target_path).map(|v| v.len()))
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

/// Locate an executable in `PATH`, `~/.local/bin`, or `~/.cargo/bin` (no hardcoded usernames).
pub fn find_binary_in_path(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();

    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".cargo").join("bin"));
    }

    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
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
    if ruff_bin.is_absolute()
        && !["/usr", "/bin", "/sbin", "/lib", "/lib64"]
            .iter()
            .any(|sys| ruff_bin.starts_with(sys))
    {
        extra_ro_roots.push(ruff_bin.clone());
    }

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

    let span = match find_symbol_span(&original_text, target_path, symbol_name) {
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
    let new_text = splice_lines(
        &raw_lines,
        start_idx,
        end_idx,
        replacement_content,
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
    if let Some(syntax_err) = validate_syntax(content, target_path) {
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

    if let Some(u) = undo {
        if let Some(ref prev) = before {
            u.record_snapshot(target_path, prev);
        } else {
            u.record_new_file(target_path);
        }
    }

    if let Some(parent) = target_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return EditOutcome::err(
                format!("Error creating parent directories for '{disp}': {e}"),
                "write_file",
            );
        }
    }

    if let Err(e) = fs::write(target_path, content) {
        return EditOutcome::err(
            format!("Error writing '{disp}': {e}"),
            "write_file",
        );
    }

    let linter = get_linter_feedback(workspace_root, target_path);
    EditOutcome {
        message: format!(
            "Success: Wrote {} characters to {disp}.{linter}",
            content.chars().count()
        ),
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
    if let Some(syntax_err) = validate_syntax(new_text, target_path) {
        return EditOutcome::syntax_blocked(
            format!(
                "Blocked by Syntax Guardrail: The {operation_name} produced invalid syntax.\n{syntax_err}\nOriginal file was preserved unchanged. Please correct the code and retry."
            ),
            operation_name,
        );
    }

    if let Some(u) = undo {
        u.record_snapshot(target_path, original_text);
    }

    if let Err(e) = fs::write(target_path, new_text) {
        return EditOutcome::err(format!("Error saving file: {e}"), operation_name);
    }

    let linter = get_linter_feedback(workspace_root, target_path);
    let disp = display_path(workspace_root, target_path);
    EditOutcome {
        message: format!("Success: Applied {operation_name} to '{disp}'.{linter}"),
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
}

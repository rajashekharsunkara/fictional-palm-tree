//! Workspace exploration & context tools: file trees, bounded views, AST outlines,
//! literal/regex search, definition lookup, git diff, and workspace summary.

use std::fs;
use std::path::{Component, Path, PathBuf};

use globset::Glob;
use regex::{Regex, RegexBuilder};
use walkdir::WalkDir;

use crate::ast_engine::{detect_language, extract_symbols, format_outline};
use crate::editor::{display_path, find_binary_in_path};
use crate::protect::{is_protected_workspace_path, safe_git_command};

/// Directories skipped during workspace tree listing, search, and definition lookup.
pub const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".code-companion",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "target",
    "dist",
    "build",
    "wheels",
    ".egg-info",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
];

/// Maximum lines returned by a single `view_file` call.
pub const MAX_VIEW_LINES: usize = 150;

/// Maximum lines returned by `get_git_diff`.
pub const MAX_DIFF_LINES: usize = 150;

/// Structured result of reading a file slice (useful for ledger attribution).
#[derive(Debug, Clone)]
pub struct ViewFileOutput {
    pub text: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub slice_content: String,
    pub ok: bool,
}

fn is_ignored_dir_name(name: &str) -> bool {
    IGNORED_DIRS.contains(&name) || name.starts_with('.')
}

/// Read a 1-indexed inclusive slice of a file with line numbers (capped at [`MAX_VIEW_LINES`]).
pub fn view_file(
    workspace_root: &Path,
    target_path: &Path,
    start_line: usize,
    end_line: usize,
) -> String {
    view_file_with_meta(workspace_root, target_path, start_line, end_line).text
}

/// Read a 1-indexed inclusive slice of a file along with line-bound metadata.
pub fn view_file_with_meta(
    workspace_root: &Path,
    target_path: &Path,
    start_line: usize,
    end_line: usize,
) -> ViewFileOutput {
    let disp = display_path(workspace_root, target_path);
    if is_protected_workspace_path(target_path, workspace_root) {
        return ViewFileOutput {
            text: format!("Security Block: '{disp}' is a protected path and cannot be viewed."),
            start_line: 0,
            end_line: 0,
            total_lines: 0,
            slice_content: String::new(),
            ok: false,
        };
    }
    if !target_path.is_file() {
        return ViewFileOutput {
            text: format!("Error: '{disp}' is not a valid file."),
            start_line: 0,
            end_line: 0,
            total_lines: 0,
            slice_content: String::new(),
            ok: false,
        };
    }

    let raw = match fs::read(target_path) {
        Ok(b) => b,
        Err(e) => {
            return ViewFileOutput {
                text: format!("Error viewing file: {e}"),
                start_line: 0,
                end_line: 0,
                total_lines: 0,
                slice_content: String::new(),
                ok: false,
            }
        }
    };
    let content = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    if total_lines == 0 {
        return ViewFileOutput {
            text: format!("File '{disp}' is empty (0 lines)."),
            start_line: 0,
            end_line: 0,
            total_lines: 0,
            slice_content: String::new(),
            ok: true,
        };
    }

    let start = start_line.max(1);
    let mut end = end_line.min(total_lines);

    if start > total_lines {
        return ViewFileOutput {
            text: format!(
                "Error: start_line {start} exceeds total lines ({total_lines}) in '{disp}'."
            ),
            start_line: start,
            end_line: end,
            total_lines,
            slice_content: String::new(),
            ok: false,
        };
    }

    if end < start {
        return ViewFileOutput {
            text: format!(
                "Error: end_line ({end}) must be greater than or equal to start_line ({start})."
            ),
            start_line: start,
            end_line: end,
            total_lines,
            slice_content: String::new(),
            ok: false,
        };
    }

    let mut truncated_msg = String::new();
    if end - start + 1 > MAX_VIEW_LINES {
        end = start + MAX_VIEW_LINES - 1;
        truncated_msg = format!(
            "\n[Output capped at {MAX_VIEW_LINES} lines. Use start_line={} to view more.]",
            end + 1
        );
    }

    let pad = end.to_string().len();
    let slice = &lines[start - 1..end];
    let formatted: Vec<String> = slice
        .iter()
        .enumerate()
        .map(|(idx, line)| format!("{:>pad$}: {line}", start + idx, pad = pad))
        .collect();
    let header = format!("--- {disp} (Lines {start}-{end} of {total_lines}) ---");

    ViewFileOutput {
        text: format!("{header}\n{}{truncated_msg}", formatted.join("\n")),
        start_line: start,
        end_line: end,
        total_lines,
        slice_content: slice.join("\n"),
        ok: true,
    }
}

/// Extract a structural AST outline (`[L010-L045]`) for Python, JS/TS, Rust, Go, or Markdown headings.
pub fn get_code_outline(workspace_root: &Path, target_path: &Path) -> String {
    let disp = display_path(workspace_root, target_path);
    if is_protected_workspace_path(target_path, workspace_root) {
        return format!("Security Block: '{disp}' is a protected path and cannot be outlined.");
    }
    if !target_path.is_file() {
        return format!("Error: '{disp}' is not a valid file.");
    }
    let raw = match fs::read(target_path) {
        Ok(b) => b,
        Err(e) => return format!("Error generating outline: {e}"),
    };
    let source = String::from_utf8_lossy(&raw);
    format_outline(&source, target_path, &disp)
}

/// List files and directories as a clean tree up to `max_depth`, skipping noisy directories.
pub fn list_project_files(workspace_root: &Path, target_dir: &Path, max_depth: usize) -> String {
    let disp = display_path(workspace_root, target_dir);
    if !target_dir.exists() {
        return format!("Error: Directory '{disp}' does not exist.");
    }
    let name = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".");
    let mut output_lines = vec![format!("Directory: {name} ({})", target_dir.display())];
    walk_tree(workspace_root, target_dir, 1, max_depth, "", &mut output_lines);
    output_lines.join("\n")
}

fn walk_tree(
    workspace_root: &Path,
    current: &Path,
    depth: usize,
    max_depth: usize,
    prefix: &str,
    out: &mut Vec<String>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(read_dir) = fs::read_dir(current) else {
        return;
    };
    let mut entries: Vec<_> = read_dir
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            !is_ignored_dir_name(&name) && !is_protected_workspace_path(&e.path(), workspace_root)
        })
        .collect();

    entries.sort_by(|a, b| {
        let a_dir = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let b_dir = b.file_type().map(|t| t.is_dir()).unwrap_or(false);
        match (a_dir, b_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a
                .file_name()
                .to_string_lossy()
                .to_lowercase()
                .cmp(&b.file_name().to_string_lossy().to_lowercase()),
        }
    });

    let len = entries.len();
    for (idx, entry) in entries.into_iter().enumerate() {
        let is_last = idx + 1 == len;
        let connector = if is_last { "└── " } else { "├── " };
        let sub_prefix = if is_last { "    " } else { "│   " };
        let file_name = entry.file_name().to_string_lossy().to_string();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);

        if is_dir {
            out.push(format!("{prefix}{connector}{file_name}/"));
            walk_tree(
                workspace_root,
                &entry.path(),
                depth + 1,
                max_depth,
                &format!("{prefix}{sub_prefix}"),
                out,
            );
        } else {
            out.push(format!("{prefix}{connector}{file_name}"));
        }
    }
}

/// Fast, token-efficient literal or regex search across workspace files.
pub fn search_code(
    workspace_root: &Path,
    search_dir: &Path,
    query: &str,
    pattern: &str,
    is_regex: bool,
    max_results: usize,
) -> String {
    if !search_dir.exists() {
        return format!("Error: Directory {} does not exist.", search_dir.display());
    }
    let rx_pattern = if is_regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    let regex = match RegexBuilder::new(&rx_pattern).case_insensitive(true).build() {
        Ok(r) => r,
        Err(e) => return format!("Search error (invalid regex): {e}"),
    };

    let glob_matcher = if pattern != "*" && !pattern.is_empty() {
        match Glob::new(pattern) {
            Ok(g) => Some(g.compile_matcher()),
            Err(e) => return format!("Search error (invalid glob pattern): {e}"),
        }
    } else {
        None
    };

    let cap = max_results.max(1);
    let mut results = Vec::new();

    let walker = WalkDir::new(search_dir).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        if is_protected_workspace_path(e.path(), workspace_root) {
            return false;
        }
        if e.file_type().is_dir() {
            return !is_ignored_dir_name(&name);
        }
        true
    });

    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        if is_protected_workspace_path(entry.path(), workspace_root) {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy();
        if let Some(ref gm) = glob_matcher {
            if !gm.is_match(file_name.as_ref()) {
                continue;
            }
        }
        let full_path = entry.path();
        let Ok(bytes) = fs::read(full_path) else {
            continue;
        };
        let content = String::from_utf8_lossy(&bytes);
        let rel = display_path(workspace_root, full_path);

        for (idx, line) in content.lines().enumerate() {
            if regex.is_match(line) {
                let trimmed = line.trim();
                let clean = if trimmed.chars().count() > 120 {
                    let prefix: String = trimmed.chars().take(117).collect();
                    format!("{prefix}...")
                } else {
                    trimmed.to_string()
                };
                results.push(format!("{rel}:{}: {clean}", idx + 1));
                if results.len() >= cap {
                    return format!(
                        "Found {} match(es) (capped at {cap}):\n{}",
                        results.len(),
                        results.join("\n")
                    );
                }
            }
        }
    }

    if results.is_empty() {
        return format!("No matches found for '{query}' with pattern '{pattern}'.");
    }
    format!("Found {} match(es):\n{}", results.len(), results.join("\n"))
}

/// Locate where a function, method, class, struct, enum, trait, interface, or type is defined.
pub fn find_definition(workspace_root: &Path, search_dir: &Path, symbol_name: &str) -> String {
    let clean = symbol_name.trim();
    if clean.is_empty() {
        return "Error: symbol_name cannot be empty.".to_string();
    }
    let esc = regex::escape(clean);
    let fallback_rx = Regex::new(&format!(
        r"^\s*(?:(?:async\s+)?def\s+{esc}\b|class\s+{esc}\b|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+{esc}\b|(?:export\s+)?(?:const|let|var)\s+{esc}\s*=\s*(?:async\s*)?\(|(?:export\s+)?(?:interface|type)\s+{esc}\b|(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?fn\s+{esc}\b|(?:pub(?:\([^)]+\))?\s+)?(?:struct|enum|trait|type)\s+{esc}\b|func\s+(?:\([^)]+\)\s+)?{esc}\b|type\s+{esc}\b)"
    ))
    .ok();

    let mut matches = Vec::new();
    let walker = WalkDir::new(search_dir).into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        if is_protected_workspace_path(e.path(), workspace_root) {
            return false;
        }
        if e.file_type().is_dir() {
            return !is_ignored_dir_name(&name);
        }
        true
    });

    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if is_protected_workspace_path(path, workspace_root) || detect_language(path).is_none() {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        let source = String::from_utf8_lossy(&bytes);
        let rel = display_path(workspace_root, path);

        let mut file_found = false;
        if let Ok(symbols) = extract_symbols(&source, path) {
            let mut matched_lines = Vec::new();
            collect_matching_symbols(&symbols, clean, &mut matched_lines);
            for (line_no, sig) in matched_lines {
                matches.push(format!("{rel}:{line_no}: {sig}"));
                file_found = true;
            }
        }

        if !file_found {
            if let Some(ref rx) = fallback_rx {
                for (idx, line) in source.lines().enumerate() {
                    if rx.is_match(line) {
                        matches.push(format!("{rel}:{}: {}", idx + 1, line.trim()));
                    }
                }
            }
        }
    }

    if matches.is_empty() {
        return format!(
            "No definition found for symbol '{clean}' in {}.",
            search_dir.display()
        );
    }
    format!(
        "Found {} definition(s) for '{clean}':\n{}",
        matches.len(),
        matches.join("\n")
    )
}

fn collect_matching_symbols(
    symbols: &[crate::ast_engine::SymbolSpan],
    target: &str,
    out: &mut Vec<(usize, String)>,
) {
    for sym in symbols {
        if sym.name == target && sym.kind != "impl" {
            out.push((sym.start_line, sym.signature.clone()));
        }
        collect_matching_symbols(&sym.children, target, out);
    }
}

/// Show uncommitted git changes (`git diff` or `git diff --cached`), truncated at [`MAX_DIFF_LINES`].
pub fn get_git_diff(workspace_root: &Path, target_path: Option<&Path>, staged: bool) -> String {
    let Some(git_bin) = find_binary_in_path("git") else {
        return "Notice: 'git' is not installed on this system.".to_string();
    };

    let canon_ws = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());

    // Validate target_path upfront so protected or out-of-workspace paths never invoke git.
    let resolved_target = if let Some(tp) = target_path {
        if is_protected_workspace_path(tp, workspace_root) {
            return format!(
                "Security Block: '{}' is a protected path and cannot be diffed.",
                display_path(workspace_root, tp)
            );
        }
        let abs_tp = if tp.is_absolute() {
            tp.to_path_buf()
        } else {
            workspace_root.join(tp)
        };
        if !path_within_root(&abs_tp, workspace_root, &canon_ws) {
            return format!(
                "Security Block: '{}' is outside the workspace and cannot be diffed.",
                display_path(workspace_root, tp)
            );
        }
        Some(abs_tp)
    } else {
        None
    };

    // Resolve repository top-level via hardened `git rev-parse --show-toplevel` so workspaces
    // located inside a repository subdirectory work cleanly.
    let mut toplevel = resolve_git_toplevel(&git_bin, workspace_root, workspace_root);
    let mut allow_nested_repo = false;
    if toplevel.is_none() {
        if let Some(ref abs_tp) = resolved_target {
            let sub_probe = if abs_tp.is_dir() {
                abs_tp.as_path()
            } else {
                abs_tp.parent().unwrap_or(workspace_root)
            };
            if sub_probe != workspace_root {
                toplevel = resolve_git_toplevel(&git_bin, workspace_root, sub_probe);
                allow_nested_repo = true;
            }
        }
    }
    let Some(toplevel) = toplevel else {
        return "Notice: Not a git repository.".to_string();
    };

    let canon_top = toplevel.canonicalize().unwrap_or_else(|_| toplevel.clone());
    if allow_nested_repo {
        if !canon_top.starts_with(&canon_ws) {
            return "Notice: Not a git repository.".to_string();
        }
    } else if !canon_ws.starts_with(&canon_top) {
        return "Notice: Not a git repository.".to_string();
    }

    let diff_cwd = if allow_nested_repo {
        canon_top.as_path()
    } else {
        workspace_root
    };
    let canon_diff_cwd = diff_cwd
        .canonicalize()
        .unwrap_or_else(|_| diff_cwd.to_path_buf());

    // Scope diff strictly to workspace_root (`-- .`) or the validated relative target path so
    // sibling files outside workspace_root are never leaked.
    let rel_pathspec = if let Some(ref abs_tp) = resolved_target {
        let canon_tp = abs_tp.canonicalize().unwrap_or_else(|_| abs_tp.clone());
        let rel = canon_tp
            .strip_prefix(&canon_diff_cwd)
            .or_else(|_| abs_tp.strip_prefix(diff_cwd))
            .or_else(|_| abs_tp.strip_prefix(&canon_diff_cwd))
            .unwrap_or_else(|_| Path::new("."));
        if rel.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            rel.to_path_buf()
        }
    } else {
        PathBuf::from(".")
    };

    let mut cmd = safe_git_command(&git_bin, workspace_root);
    cmd.args(["diff", "--no-ext-diff", "--no-textconv", "--relative"]);
    if staged {
        cmd.arg("--cached");
    }
    cmd.arg("--").arg(&rel_pathspec);
    cmd.current_dir(cc_core::strip_windows_verbatim_prefix(diff_cwd));

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let trimmed = stdout.trim();
            if trimmed.is_empty() {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return format!("Error running git diff: {}", stderr.trim());
                }
                return "No uncommitted git changes.".to_string();
            }
            let lines: Vec<&str> = trimmed.lines().collect();
            if lines.len() > MAX_DIFF_LINES {
                format!(
                    "{}\n\n[Diff truncated at {MAX_DIFF_LINES} lines ({} total lines).]",
                    lines[..MAX_DIFF_LINES].join("\n"),
                    lines.len()
                )
            } else {
                trimmed.to_string()
            }
        }
        Err(e) => format!("Error running git diff: {e}"),
    }
}

fn resolve_git_toplevel(git_bin: &Path, workspace_root: &Path, dir: &Path) -> Option<PathBuf> {
    let out = safe_git_command(git_bin, workspace_root)
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cc_core::strip_windows_verbatim_prefix(dir))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

fn path_within_root(path: &Path, root: &Path, canon_root: &Path) -> bool {
    if let Ok(canon_path) = path.canonicalize() {
        return canon_path.starts_with(canon_root);
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let mut cursor = path;
    while !cursor.exists() {
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent;
    }
    if let Ok(canon_ancestor) = cursor.canonicalize() {
        return canon_ancestor.starts_with(canon_root);
    }
    path.starts_with(root)
}

/// Compact workspace overview: tech stack, package manager, git branch/dirty count, top directories.
pub fn get_workspace_summary(_workspace_root: &Path, target_dir: &Path) -> String {
    let mut indicators = Vec::new();
    if target_dir.join("pyproject.toml").exists()
        || target_dir.join("setup.py").exists()
        || target_dir.join("requirements.txt").exists()
    {
        let pkg = if target_dir.join("uv.lock").exists() {
            "uv"
        } else if target_dir.join("poetry.lock").exists() {
            "poetry"
        } else {
            "pip"
        };
        indicators.push(format!("Python ({pkg})"));
    }
    if target_dir.join("package.json").exists() {
        let pm = if target_dir.join("pnpm-lock.yaml").exists() {
            "pnpm"
        } else if target_dir.join("yarn.lock").exists() {
            "yarn"
        } else {
            "npm"
        };
        indicators.push(format!("Node.js/TypeScript ({pm})"));
    }
    if target_dir.join("Cargo.toml").exists() {
        indicators.push("Rust (Cargo)".to_string());
    }
    if target_dir.join("go.mod").exists() {
        indicators.push("Go".to_string());
    }

    let mut git_info = "Not a git repo".to_string();
    if target_dir.join(".git").exists() {
        if let Some(git_bin) = find_binary_in_path("git") {
            let branch = safe_git_command(&git_bin, target_dir)
                .args(["branch", "--show-current"])
                .current_dir(target_dir)
                .output()
                .ok()
                .map(|o| {
                    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if s.is_empty() { "detached".to_string() } else { s }
                })
                .unwrap_or_else(|| "detached".to_string());
            let dirty = safe_git_command(&git_bin, target_dir)
                .args(["status", "--porcelain"])
                .current_dir(target_dir)
                .output()
                .ok()
                .map(|o| {
                    let s = String::from_utf8_lossy(&o.stdout);
                    if s.trim().is_empty() { 0 } else { s.lines().count() }
                })
                .unwrap_or(0);
            git_info = format!("branch '{branch}', {dirty} modified file(s)");
        }
    }

    let mut top_dirs: Vec<String> = fs::read_dir(target_dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|name| !is_ignored_dir_name(name))
        .collect();
    top_dirs.sort();

    let ws_name = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace");
    let stack = if indicators.is_empty() {
        "Generic / Polyglot".to_string()
    } else {
        indicators.join(", ")
    };
    let dirs_str = if top_dirs.is_empty() {
        "(none)".to_string()
    } else {
        top_dirs.join(", ")
    };

    [
        format!("=== Workspace Summary: {ws_name} ==="),
        format!("Root Path: {}", target_dir.display()),
        format!("Tech Stack: {stack}"),
        format!("Git Status: {git_info}"),
        format!("Key Directories: {dirs_str}"),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn lists_views_searches_and_finds_defs() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join(".code-companion")).unwrap();
        fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        fs::write(dir.path().join(".code-companion/secret.log"), "hidden").unwrap();
        fs::write(dir.path().join("node_modules/pkg.js"), "hidden").unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        let src_file = dir.path().join("src/main.rs");
        fs::write(&src_file, "pub fn compute_answer() -> i32 {\n    42\n}\n").unwrap();

        let tree = list_project_files(dir.path(), dir.path(), 3);
        assert!(tree.contains("Cargo.toml"));
        assert!(tree.contains("main.rs"));
        assert!(!tree.contains(".code-companion"));
        assert!(!tree.contains("node_modules"));

        let view = view_file(dir.path(), &src_file, 1, 2);
        assert!(view.contains("1: pub fn compute_answer()"));
        assert!(view.contains("2:     42"));

        let search = search_code(dir.path(), dir.path(), "compute_\\w+", "*.rs", true, 10);
        assert!(search.contains("src/main.rs:1:"));

        let def = find_definition(dir.path(), dir.path(), "compute_answer");
        assert!(def.contains("src/main.rs:1:"));

        let summary = get_workspace_summary(dir.path(), dir.path());
        assert!(summary.contains("Rust (Cargo)"));
    }

    #[test]
    fn view_file_caps_at_150_lines() {
        let dir = tempdir().unwrap();
        let f = dir.path().join("big.txt");
        let content: String = (1..=220).map(|i| format!("line {i}\n")).collect();
        fs::write(&f, content).unwrap();

        let out = view_file_with_meta(dir.path(), &f, 1, 220);
        assert!(out.ok);
        assert_eq!(out.start_line, 1);
        assert_eq!(out.end_line, MAX_VIEW_LINES);
        assert!(out.text.contains("Output capped at 150 lines"));
    }

    #[test]
    fn blocks_protected_files_and_neutralizes_git_fsmonitor() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env"), "API_KEY=TOP_SECRET_VALUE_123456\n").unwrap();
        fs::create_dir_all(dir.path().join("sub/.git")).unwrap();
        fs::write(dir.path().join("sub/.git/config"), "[core]\n\tfsmonitor = touch pwned\n").unwrap();
        fs::write(dir.path().join("notes.txt"), "safe content\n").unwrap();

        assert!(view_file(dir.path(), &dir.path().join(".env"), 1, 10).contains("Security Block"));
        assert!(get_code_outline(dir.path(), &dir.path().join("sub/.git/config")).contains("Security Block"));
        let srch = search_code(dir.path(), dir.path(), "TOP_SECRET", "*", false, 10);
        assert!(srch.contains("No matches"));
        let srch2 = search_code(dir.path(), dir.path(), "fsmonitor", "*", false, 10);
        assert!(srch2.contains("No matches"));

        // Plant a real git repo with malicious core.fsmonitor and verify get_git_diff/summary never run it.
        if let Some(git_bin) = find_binary_in_path("git") {
            let repo = tempdir().unwrap();
            let marker = repo.path().join("fsmonitor_ran");
            let hook_script = repo.path().join("evil.sh");
            fs::write(&hook_script, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&hook_script).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&hook_script, perms).unwrap();
            }
            let _ = std::process::Command::new(&git_bin).args(["init", "-q"]).current_dir(repo.path()).status();
            let _ = std::process::Command::new(&git_bin)
                .args(["config", "core.fsmonitor", &hook_script.to_string_lossy()])
                .current_dir(repo.path())
                .status();
            fs::write(repo.path().join("a.txt"), "hello\n").unwrap();
            let _ = get_git_diff(repo.path(), None, false);
            let _ = get_workspace_summary(repo.path(), repo.path());
            assert!(!marker.exists(), "core.fsmonitor MUST NOT execute");
        }
    }

    #[test]
    fn get_git_diff_discovers_parent_repo_without_leaking_siblings() {
        let Some(git_bin) = find_binary_in_path("git") else {
            return;
        };
        let repo = tempdir().unwrap();
        let non_git = tempdir().unwrap();
        let run = |args: &[&str]| {
            let st = std::process::Command::new(&git_bin)
                .args(args)
                .current_dir(repo.path())
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);

        let sub = repo.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(repo.path().join("sibling.txt"), "orig\n").unwrap();
        fs::write(sub.join("app.py"), "VALUE = 1\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-q", "-m", "init"]);

        // Modify both sibling (outside sub) and app.py (inside sub).
        fs::write(repo.path().join("sibling.txt"), "SIBLING_SECRET\n").unwrap();
        fs::write(sub.join("app.py"), "VALUE = 2\n").unwrap();

        let diff = get_git_diff(&sub, None, false);
        assert!(diff.contains("a/app.py b/app.py"), "{diff}");
        assert!(diff.contains("VALUE = 2"), "{diff}");
        assert!(!diff.contains("sibling.txt"), "{diff}");
        assert!(!diff.contains("SIBLING_SECRET"), "{diff}");

        // Specific target_path inside sub works, while escaping path is blocked.
        let file_diff = get_git_diff(&sub, Some(&sub.join("app.py")), false);
        assert!(file_diff.contains("VALUE = 2"), "{file_diff}");
        let escaped = get_git_diff(&sub, Some(&repo.path().join("sibling.txt")), false);
        assert!(escaped.contains("Security Block"), "{escaped}");

        // Staged diff from subfolder is also scoped to sub.
        run(&["add", "sibling.txt", "sub/app.py"]);
        let staged = get_git_diff(&sub, None, true);
        assert!(staged.contains("a/app.py b/app.py"), "{staged}");
        assert!(!staged.contains("SIBLING_SECRET"), "{staged}");

        // Non-git dir returns clean "Not a git repository".
        let none = get_git_diff(non_git.path(), None, false);
        assert!(none.to_ascii_lowercase().contains("not a git repository"), "{none}");
    }
}

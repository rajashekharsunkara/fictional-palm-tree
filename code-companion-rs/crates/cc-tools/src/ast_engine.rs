//! Polyglot `tree-sitter` AST engine for syntax validation, symbol lookup, and outlines.

use std::path::Path;
use tree_sitter::{Language, Node, Parser, Tree};

/// Languages supported by the `tree-sitter` AST engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedLanguage {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Rust,
    Go,
}

/// Extracted AST symbol span (1-indexed inclusive line numbers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSpan {
    pub name: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
    pub children: Vec<SymbolSpan>,
}

/// Detect a supported programming language from a file path extension.
pub fn detect_language(path: &Path) -> Option<SupportedLanguage> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "py" | "pyi" => Some(SupportedLanguage::Python),
        "js" | "jsx" | "mjs" | "cjs" => Some(SupportedLanguage::JavaScript),
        "ts" | "mts" | "cts" => Some(SupportedLanguage::TypeScript),
        "tsx" => Some(SupportedLanguage::Tsx),
        "rs" => Some(SupportedLanguage::Rust),
        "go" => Some(SupportedLanguage::Go),
        _ => None,
    }
}

fn ts_language(lang: SupportedLanguage) -> Language {
    match lang {
        SupportedLanguage::Python => tree_sitter_python::LANGUAGE.into(),
        SupportedLanguage::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        SupportedLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        SupportedLanguage::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        SupportedLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        SupportedLanguage::Go => tree_sitter_go::LANGUAGE.into(),
    }
}

/// Parse source text into a `tree-sitter` tree for the given language.
pub fn parse_source(source: &str, lang: SupportedLanguage) -> Result<Tree, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&ts_language(lang))
        .map_err(|e| format!("Failed to load tree-sitter grammar for {lang:?}: {e}"))?;
    parser
        .parse(source, None)
        .ok_or_else(|| format!("tree-sitter failed to parse source as {lang:?}"))
}

/// Validate syntax for supported languages using `tree-sitter`.
///
/// Returns `None` if syntax is valid or if the file type has no grammar.
/// Returns `Some(description)` describing the first syntax error when invalid.
pub fn validate_syntax(code: &str, file_path: &Path) -> Option<String> {
    let lang = detect_language(file_path)?;
    let tree = match parse_source(code, lang) {
        Ok(t) => t,
        Err(msg) => return Some(msg),
    };
    let root = tree.root_node();
    if !root.has_error() {
        return None;
    }

    let err_node = find_first_error(root).unwrap_or(root);
    let pos = err_node.start_position();
    let line_num = pos.row + 1;
    let col_num = pos.column + 1;
    let problematic = code
        .lines()
        .nth(pos.row)
        .map(|l| l.trim())
        .unwrap_or("");
    let reason = if err_node.is_missing() {
        format!("Missing expected syntax token '{}'", err_node.kind())
    } else if err_node.is_error() {
        "Unexpected syntax token".to_string()
    } else {
        format!("Syntax error inside '{}'", err_node.kind())
    };
    Some(format!(
        "SyntaxError ({lang:?}) at line {line_num}, col {col_num}: {reason}\nProblematic code: {problematic}"
    ))
}

fn find_first_error(node: Node<'_>) -> Option<Node<'_>> {
    if node.is_missing() || node.is_error() {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_missing() {
            if let Some(found) = find_first_error(child) {
                return Some(found);
            }
        }
    }
    None
}

/// Extract top-level (and nested method) symbols for a supported file.
pub fn extract_symbols(source: &str, file_path: &Path) -> Result<Vec<SymbolSpan>, String> {
    let Some(lang) = detect_language(file_path) else {
        return Err(format!(
            "AST symbol extraction is not supported for '{}'.",
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("(no extension)")
        ));
    };
    let tree = parse_source(source, lang)?;
    let root = tree.root_node();
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    match lang {
        SupportedLanguage::Python => collect_python_symbols(root, bytes, &mut out, false),
        SupportedLanguage::JavaScript | SupportedLanguage::TypeScript | SupportedLanguage::Tsx => {
            collect_js_ts_symbols(root, bytes, &mut out, false)
        }
        SupportedLanguage::Rust => collect_rust_symbols(root, bytes, &mut out, false),
        SupportedLanguage::Go => collect_go_symbols(root, bytes, &mut out),
    }
    Ok(out)
}

/// Find the first symbol matching `symbol_name` (top-level or nested method/item).
pub fn find_symbol_span(
    source: &str,
    file_path: &Path,
    symbol_name: &str,
) -> Result<Option<SymbolSpan>, String> {
    let symbols = extract_symbols(source, file_path)?;
    Ok(find_in_symbols(&symbols, symbol_name))
}

fn find_in_symbols(symbols: &[SymbolSpan], name: &str) -> Option<SymbolSpan> {
    for sym in symbols {
        if sym.name == name {
            return Some(sym.clone());
        }
        if let Some(nested) = find_in_symbols(&sym.children, name) {
            return Some(nested);
        }
    }
    None
}

/// Format a compact structural outline with `[L010-L045]` line ranges.
pub fn format_outline(source: &str, file_path: &Path, display_path: &str) -> String {
    if let Some(ext) = file_path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if lower == "md" || lower == "markdown" {
            return outline_markdown(source, display_path);
        }
    }

    let Some(lang) = detect_language(file_path) else {
        let line_count = source.lines().count();
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_else(|| "(none)".to_string());
        let name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(display_path);
        return format!(
            "Outline for {name}: {line_count} lines (language-specific outline not supported for {ext})."
        );
    };

    let symbols = match extract_symbols(source, file_path) {
        Ok(s) => s,
        Err(err) => return format!("Error generating outline for '{display_path}': {err}"),
    };

    let tree_err_note = match parse_source(source, lang) {
        Ok(t) if t.root_node().has_error() => {
            if symbols.is_empty() {
                return format!(
                    "Syntax error in '{display_path}'. Cannot generate AST outline."
                );
            }
            Some(" (partial outline; file contains syntax errors)")
        }
        _ => None,
    };

    if symbols.is_empty() {
        return format!(
            "File '{display_path}' has no top-level classes, types, or functions."
        );
    }

    let mut lines = vec![format!(
        "=== AST Outline ({lang:?}) for {display_path}{} ===",
        tree_err_note.unwrap_or("")
    )];
    for sym in &symbols {
        lines.push(format!(
            "[L{:03}-L{:03}] {}",
            sym.start_line, sym.end_line, sym.signature
        ));
        for child in &sym.children {
            lines.push(format!(
                "    [L{:03}-L{:03}] {}",
                child.start_line, child.end_line, child.signature
            ));
        }
    }
    lines.join("\n")
}

fn outline_markdown(source: &str, display_path: &str) -> String {
    let mut headings = Vec::new();
    for (idx, line) in source.lines().enumerate() {
        if line.starts_with('#') {
            headings.push(format!("[L{:03}] {}", idx + 1, line.trim()));
        }
    }
    if headings.is_empty() {
        return format!("Markdown file '{display_path}' has no headings.");
    }
    format!(
        "=== Markdown Headings for {display_path} ===\n{}",
        headings.join("\n")
    )
}

fn node_text<'a>(node: Node<'_>, source: &'a [u8]) -> &'a str {
    node.utf8_text(source).unwrap_or("")
}

fn first_line_signature(node: Node<'_>, source: &[u8]) -> String {
    let text = node_text(node, source);
    let line = text.lines().next().unwrap_or("").trim();
    let cleaned = line.trim_end_matches('{').trim();
    if cleaned.chars().count() > 100 {
        let prefix: String = cleaned.chars().take(97).collect();
        format!("{prefix}...")
    } else {
        cleaned.to_string()
    }
}

fn line_span(node: Node<'_>) -> (usize, usize) {
    let start = node.start_position().row + 1;
    let end_pos = node.end_position();
    // Avoid counting trailing empty newline row when a node ends cleanly at col 0
    let end = if end_pos.column == 0 && end_pos.row > node.start_position().row {
        end_pos.row
    } else {
        end_pos.row + 1
    };
    (start, end.max(start))
}

fn collect_python_symbols(
    parent: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolSpan>,
    inside_class: bool,
) {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let (outer, inner) = if child.kind() == "decorated_definition" {
            let Some(def) = child.child_by_field_name("definition") else {
                continue;
            };
            (child, def)
        } else {
            (child, child)
        };

        match inner.kind() {
            "function_definition" => {
                let Some(name_node) = inner.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, source).to_string();
                let (start_line, end_line) = line_span(outer);
                let is_async = node_text(inner, source).trim_start().starts_with("async ");
                let params = inner
                    .child_by_field_name("parameters")
                    .map(|p| node_text(p, source))
                    .unwrap_or("()");
                let prefix = if is_async { "async def" } else { "def" };
                out.push(SymbolSpan {
                    name: name.clone(),
                    kind: if inside_class { "method" } else { "function" }.to_string(),
                    start_line,
                    end_line,
                    signature: format!("{prefix} {name}{params}"),
                    children: Vec::new(),
                });
            }
            "class_definition" => {
                let Some(name_node) = inner.child_by_field_name("name") else {
                    continue;
                };
                let name = node_text(name_node, source).to_string();
                let (start_line, end_line) = line_span(outer);
                let bases = inner
                    .child_by_field_name("superclasses")
                    .map(|b| node_text(b, source))
                    .unwrap_or("");
                let mut children = Vec::new();
                if let Some(body) = inner.child_by_field_name("body") {
                    collect_python_symbols(body, source, &mut children, true);
                }
                out.push(SymbolSpan {
                    name: name.clone(),
                    kind: "class".to_string(),
                    start_line,
                    end_line,
                    signature: format!("class {name}{bases}:"),
                    children,
                });
            }
            _ => {}
        }
    }
}

fn collect_js_ts_symbols(
    parent: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolSpan>,
    inside_class: bool,
) {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        let (outer, inner) = if child.kind() == "export_statement" {
            let Some(decl) = child.child_by_field_name("declaration") else {
                continue;
            };
            (child, decl)
        } else {
            (child, child)
        };

        match inner.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name_node) = inner.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(outer);
                    out.push(SymbolSpan {
                        name,
                        kind: "function".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(outer, source),
                        children: Vec::new(),
                    });
                }
            }
            "class_declaration" => {
                if let Some(name_node) = inner.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(outer);
                    let mut children = Vec::new();
                    if let Some(body) = inner.child_by_field_name("body") {
                        collect_js_ts_symbols(body, source, &mut children, true);
                    }
                    out.push(SymbolSpan {
                        name,
                        kind: "class".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(outer, source),
                        children,
                    });
                }
            }
            "method_definition" if inside_class => {
                if let Some(name_node) = inner.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(outer);
                    out.push(SymbolSpan {
                        name,
                        kind: "method".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(inner, source),
                        children: Vec::new(),
                    });
                }
            }
            "interface_declaration" => {
                if let Some(name_node) = inner.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(outer);
                    out.push(SymbolSpan {
                        name,
                        kind: "interface".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(outer, source),
                        children: Vec::new(),
                    });
                }
            }
            "type_alias_declaration" => {
                if let Some(name_node) = inner.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(outer);
                    out.push(SymbolSpan {
                        name,
                        kind: "type".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(outer, source),
                        children: Vec::new(),
                    });
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut dcur = inner.walk();
                for declarator in inner.named_children(&mut dcur) {
                    if declarator.kind() != "variable_declarator" {
                        continue;
                    }
                    let (Some(name_node), Some(val_node)) = (
                        declarator.child_by_field_name("name"),
                        declarator.child_by_field_name("value"),
                    ) else {
                        continue;
                    };
                    if matches!(
                        val_node.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    ) {
                        let name = node_text(name_node, source).to_string();
                        let (start_line, end_line) = line_span(outer);
                        out.push(SymbolSpan {
                            name,
                            kind: "function".to_string(),
                            start_line,
                            end_line,
                            signature: first_line_signature(outer, source),
                            children: Vec::new(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_rust_symbols(
    parent: Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolSpan>,
    inside_block: bool,
) {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "function_item" | "function_signature_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(child);
                    out.push(SymbolSpan {
                        name,
                        kind: if inside_block { "method" } else { "fn" }.to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(child, source),
                        children: Vec::new(),
                    });
                }
            }
            "struct_item" | "enum_item" | "trait_item" | "type_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let kind = child.kind().trim_end_matches("_item").to_string();
                    let (start_line, end_line) = line_span(child);
                    let mut children = Vec::new();
                    if child.kind() == "trait_item" {
                        if let Some(body) = child.child_by_field_name("body") {
                            collect_rust_symbols(body, source, &mut children, true);
                        }
                    }
                    out.push(SymbolSpan {
                        name,
                        kind,
                        start_line,
                        end_line,
                        signature: first_line_signature(child, source),
                        children,
                    });
                }
            }
            "impl_item" => {
                let type_name = child
                    .child_by_field_name("type")
                    .map(|t| {
                        let raw = node_text(t, source).trim();
                        raw.split('<').next().unwrap_or(raw).trim().to_string()
                    })
                    .unwrap_or_else(|| "impl".to_string());
                let (start_line, end_line) = line_span(child);
                let mut children = Vec::new();
                if let Some(body) = child.child_by_field_name("body") {
                    collect_rust_symbols(body, source, &mut children, true);
                }
                out.push(SymbolSpan {
                    name: type_name,
                    kind: "impl".to_string(),
                    start_line,
                    end_line,
                    signature: first_line_signature(child, source),
                    children,
                });
            }
            "mod_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    if let Some(body) = child.child_by_field_name("body") {
                        let name = node_text(name_node, source).to_string();
                        let (start_line, end_line) = line_span(child);
                        let mut children = Vec::new();
                        collect_rust_symbols(body, source, &mut children, false);
                        out.push(SymbolSpan {
                            name,
                            kind: "mod".to_string(),
                            start_line,
                            end_line,
                            signature: first_line_signature(child, source),
                            children,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_go_symbols(parent: Node<'_>, source: &[u8], out: &mut Vec<SymbolSpan>) {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(child);
                    out.push(SymbolSpan {
                        name,
                        kind: "func".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(child, source),
                        children: Vec::new(),
                    });
                }
            }
            "method_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(name_node, source).to_string();
                    let (start_line, end_line) = line_span(child);
                    out.push(SymbolSpan {
                        name,
                        kind: "method".to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(child, source),
                        children: Vec::new(),
                    });
                }
            }
            "type_declaration" => {
                let mut tcur = child.walk();
                let mut specs = Vec::new();
                for spec in child.named_children(&mut tcur) {
                    if spec.kind() == "type_spec" {
                        specs.push(spec);
                    }
                }
                let single_spec = specs.len() == 1;
                for spec in specs {
                    let Some(name_node) = spec.child_by_field_name("name") else {
                        continue;
                    };
                    let name = node_text(name_node, source).to_string();
                    let type_node = spec.child_by_field_name("type");
                    let kind = match type_node.map(|n| n.kind()) {
                        Some("struct_type") => "struct",
                        Some("interface_type") => "interface",
                        _ => "type",
                    };
                    let span_node = if single_spec { child } else { spec };
                    let (start_line, end_line) = line_span(span_node);
                    out.push(SymbolSpan {
                        name,
                        kind: kind.to_string(),
                        start_line,
                        end_line,
                        signature: first_line_signature(span_node, source),
                        children: Vec::new(),
                    });
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_python_rust_js_ts_go() {
        assert!(validate_syntax("def foo(x):\n    return x + 1\n", Path::new("a.py")).is_none());
        assert!(validate_syntax("def foo(x:\n    return x\n", Path::new("a.py")).is_some());

        assert!(validate_syntax("fn main() { let x = 1; }\n", Path::new("main.rs")).is_none());
        assert!(validate_syntax("fn main( { let x = ;\n", Path::new("main.rs")).is_some());

        assert!(validate_syntax("export const add = (a: number, b: number) => a + b;\n", Path::new("a.ts")).is_none());
        assert!(validate_syntax("export const add = (a: number => ;\n", Path::new("a.ts")).is_some());

        assert!(validate_syntax("package main\nfunc Hello() string { return \"hi\" }\n", Path::new("main.go")).is_none());
        assert!(validate_syntax("package main\nfunc Hello( { return }\n", Path::new("main.go")).is_some());
    }

    #[test]
    fn extracts_symbols_and_outlines() {
        let py = "@decorator\ndef greet(name):\n    return name\n\nclass Greeter:\n    def run(self):\n        return greet('x')\n";
        let syms = extract_symbols(py, Path::new("app.py")).unwrap();
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].name, "greet");
        assert_eq!(syms[0].start_line, 1);
        assert_eq!(syms[0].end_line, 3);
        assert_eq!(syms[1].name, "Greeter");
        assert_eq!(syms[1].children[0].name, "run");
        let outline = format_outline(py, Path::new("app.py"), "app.py");
        assert!(outline.contains("[L001-L003]"));
        assert!(outline.contains("[L005-L007]"));

        let rs = "pub struct Engine {\n    x: i32,\n}\n\nimpl Engine {\n    pub fn run(&self) -> i32 {\n        self.x\n    }\n}\n";
        let rs_syms = extract_symbols(rs, Path::new("lib.rs")).unwrap();
        assert_eq!(rs_syms[0].name, "Engine");
        assert_eq!(rs_syms[1].kind, "impl");
        assert_eq!(find_symbol_span(rs, Path::new("lib.rs"), "run").unwrap().unwrap().start_line, 6);

        let go = "package main\n\ntype Server struct {\n\tPort int\n}\n\nfunc (s *Server) Start() error {\n\treturn nil\n}\n";
        let go_syms = extract_symbols(go, Path::new("server.go")).unwrap();
        assert_eq!(go_syms[0].name, "Server");
        assert_eq!(go_syms[0].kind, "struct");
        assert_eq!(go_syms[1].name, "Start");
    }

    #[test]
    fn markdown_outline_extracts_headings() {
        let md = "# Title\n\nBody\n\n## Section\n";
        let out = format_outline(md, Path::new("README.md"), "README.md");
        assert!(out.contains("[L001] # Title"));
        assert!(out.contains("[L005] ## Section"));
    }

    #[test]
    fn multibyte_utf8_signature_straddling_byte_97_does_not_panic() {
        // Construct signatures where multi-byte UTF-8 characters (`日本語`, `🚀`, `→`)
        // straddle byte index 97 and total byte length exceeds 100.
        let prefix_len = 95;
        let rs_prefix = format!("pub fn f({}) /* ", "a".repeat(prefix_len - "pub fn f() /* ".len()));
        assert_eq!(rs_prefix.len(), 95);
        let rs_cjk = format!("{rs_prefix}日本語 */ {{}}\n");
        let rs_cjk_line = rs_cjk.lines().next().unwrap().trim_end_matches('{').trim();
        assert!(rs_cjk_line.len() > 100 && !rs_cjk_line.is_char_boundary(97));
        let rs_syms = extract_symbols(&rs_cjk, Path::new("utf8.rs")).unwrap();
        assert_eq!(rs_syms.len(), 1);
        assert!(rs_syms[0].signature.contains("日本"));
        assert!(rs_syms[0].signature.ends_with("..."));
        assert_eq!(rs_syms[0].signature.chars().count(), 100);
        let rs_outline = format_outline(&rs_cjk, Path::new("utf8.rs"), "utf8.rs");
        assert!(rs_outline.contains("pub fn f("));

        let ts_prefix = format!(
            "export function g({}) /* ",
            "b".repeat(prefix_len - "export function g() /* ".len())
        );
        assert_eq!(ts_prefix.len(), 95);
        let ts_emoji = format!("{ts_prefix}🚀→ */ {{ return 1; }}\n");
        let ts_line = ts_emoji.lines().next().unwrap();
        assert!(ts_line.len() > 100 && !ts_line.is_char_boundary(97));
        let ts_syms = extract_symbols(&ts_emoji, Path::new("utf8.ts")).unwrap();
        assert_eq!(ts_syms.len(), 1);
        assert!(ts_syms[0].signature.contains("🚀→"));
        assert!(ts_syms[0].signature.ends_with("..."));
        assert_eq!(ts_syms[0].signature.chars().count(), 100);
        let ts_outline = format_outline(&ts_emoji, Path::new("utf8.ts"), "utf8.ts");
        assert!(ts_outline.contains("export function g("));

        let py_prefix = format!(
            "def h(x=\"{}",
            "c".repeat(prefix_len - "def h(x=\"".len())
        );
        assert_eq!(py_prefix.len(), 95);
        let py_src = format!("{py_prefix}日本語🚀→\"):\n    return x\n");
        let py_syms = extract_symbols(&py_src, Path::new("utf8.py")).unwrap();
        assert_eq!(py_syms.len(), 1);
        assert!(py_syms[0].signature.contains("日本語🚀→"));
        let py_outline = format_outline(&py_src, Path::new("utf8.py"), "utf8.py");
        assert!(py_outline.contains("def h("));

        // Verify character-count truncation triggers cleanly when > 100 chars.
        let long_rs = format!("pub fn long_sig(x: &str) /* {}日本語→ */ {{}}\n", "z".repeat(85));
        let long_syms = extract_symbols(&long_rs, Path::new("long.rs")).unwrap();
        assert_eq!(long_syms.len(), 1);
        assert!(long_syms[0].signature.ends_with("..."));
        assert_eq!(long_syms[0].signature.chars().count(), 100);
    }
}

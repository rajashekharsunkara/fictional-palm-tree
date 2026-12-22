# Code Companion MCP

A high-efficiency, fault-detecting Model Context Protocol (MCP) server engineered for any modern AI assistant (**Gemini Web**, **Claude Web**, **Claude Desktop**, **VS Code**, **Cursor**, **Zed**, etc.).

Built with **FastMCP** and Python 3.14, this companion eliminates full-file rewrites, pinpoints errors autonomously, and reduces token consumption by up to **98%** using micro-edits, AST parsing, and sub-10ms diagnostics.

---

## Key Features

### 1. Token-Efficient Micro-Editing & Safety
* **`replace_content`**: Replaces targeted code chunks using a multi-stage matcher (Exact $\rightarrow$ Whitespace/Indentation Normalized $\rightarrow$ SequenceMatcher Fuzzy). Resilient to slight indentation or formatting discrepancies.
* **`replace_lines`**: Direct 1-indexed line-range replacement (`start_line` to `end_line`). Eliminates repeating unchanged code in LLM prompts.
* **`replace_symbol`**: AST-guided function or class replacement (`replace_symbol("auth.py", "verify_token", new_code)`). Zero line-number calculation needed.
* **`undo_last_edit`**: Automatic snapshot safety net. Instantly rolls back any file to its state before the last edit (retains last 20 snapshots per file).
* **Syntax Guardrails**: Automatically verifies Python syntax (`ast.parse`) before saving. If an edit introduces a syntax error, changes are rolled back and the exact syntax error is returned to the model for instant 1-hop self-correction.
* **Immediate Linter Feedback**: Automatically runs Ruff on modified files and appends warnings/errors directly into the edit response.

### 2. Autonomous Fault Detection ("Zero-Prompt Debugging")
* **`get_diagnostics`**: Runs **Ruff** in <10ms and returns pinpointed errors (file, row, column, rule code, message) along with 3-line source code snippets centered on the error.
* **`diagnose_test_failure`**: Runs `pytest` with concise failure extraction. Filters out noisy passing test logs and extracts only the failing test name, assertion error message, and offending lines of code.
* **`inspect_traceback`**: Parses raw Python stack traces, resolves the innermost workspace frame, and loads surrounding code context.

### 3. Lightweight Context & Polyglot Exploration
* **`find_definition`**: Pinpoints where functions, classes, interfaces, or types are defined across Python, JavaScript, TypeScript, Rust, and Go.
* **`get_workspace_summary`**: Detects tech stack, package managers, test frameworks, and git status in under 100 tokens.
* **`get_git_diff`**: Unified diff of uncommitted changes for self-verification.
* **`view_file`**: Reads slices of files with 1-indexed line numbers (`start_line` to `end_line`, capped at 150 lines per request).
* **`get_code_outline`**: Polyglot structural outline of classes, methods, and functions with line spans (`[L010-L045] def run()`) for Python, JS/TS, and Rust.
* **`search_code`**: Fast regex workspace grep excluding `.git`, `.venv`, `__pycache__`, `node_modules`, etc.
* **`list_project_files`**: Clean directory tree view.
* **`switch_workspace`**: Switch active project directory dynamically during a chat session without restarting the server.
* **`run_command`**: Unrestricted shell execution with pipes, package managers, and build tools.

---

## Connecting to Gemini Web / Claude Web

### 1. Start Server with HTTP Transport
```bash
uv run code-companion --transport http --port 8080
```

### 2. Open Public Tunnel (ngrok)
```bash
ngrok http 8080
```

### 3. Add to Gemini / Claude
In your browser:
* Add custom MCP server URL: `https://<your-ngrok-subdomain>.ngrok-free.app/mcp`
  *(or just `https://<your-ngrok-subdomain>.ngrok-free.app`)*

---

## Connecting to Local MCP Clients (Claude Desktop / VS Code / Cursor / Zed)

In your client's MCP configuration JSON:
```json
{
  "mcpServers": {
    "code-companion": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/home/rajashekharsunkara/mcp-servers/zed-companion",
        "code-companion",
        "--transport",
        "stdio"
      ],
      "env": {
        "WORKSPACE_ROOT": "/home/rajashekharsunkara/Documents/IndieWorkspace"
      }
    }
  }
}
```

---

## CLI Options

```bash
uv run code-companion --help
```

* `--transport {http,stdio,sse}`: Transport protocol (default: `stdio`).
* `--port 8080`: Port for HTTP transport.
* `--root /path/to/folder`: Set initial workspace folder (overrides `WORKSPACE_ROOT`).

---

## Running Tests

Run the 20-test automated verification suite:

```bash
uv run pytest tests/
```

import os
import tempfile
from pathlib import Path
import pytest

from code_companion.config import (
    set_workspace_root,
    get_workspace_root,
    resolve_safe_path
)
from code_companion.context import (
    view_file,
    get_code_outline,
    search_code,
    list_project_files
)
from code_companion.editor import (
    replace_content,
    replace_lines,
    replace_symbol,
    write_file,
    validate_syntax
)
from code_companion.diagnostics import (
    get_diagnostics,
    inspect_traceback
)


@pytest.fixture
def temp_workspace(tmp_path):
    old_root = get_workspace_root()
    set_workspace_root(tmp_path)
    yield tmp_path
    set_workspace_root(old_root)


def test_sandbox_security(temp_workspace):
    # Safe path inside workspace
    p = resolve_safe_path("src/app.py")
    assert p == temp_workspace / "src" / "app.py"

    # Traversal attack outside workspace
    with pytest.raises(PermissionError):
        resolve_safe_path("../../etc/passwd")


def test_view_file_with_line_numbers(temp_workspace):
    file_path = temp_workspace / "sample.py"
    file_path.write_text("line 1\nline 2\nline 3\nline 4\nline 5\n")

    result = view_file("sample.py", start_line=2, end_line=4)
    assert "2: line 2" in result
    assert "3: line 3" in result
    assert "4: line 4" in result
    assert "line 1" not in result
    assert "line 5" not in result


def test_get_code_outline(temp_workspace):
    file_path = temp_workspace / "calculator.py"
    file_path.write_text(
        "def add(a, b):\n"
        "    return a + b\n\n"
        "class Engine:\n"
        "    def run(self):\n"
        "        pass\n"
    )

    outline = get_code_outline("calculator.py")
    assert "def add(a, b)" in outline
    assert "class Engine:" in outline
    assert "def run(self)" in outline


def test_replace_content_exact(temp_workspace):
    file_path = temp_workspace / "greeter.py"
    file_path.write_text("def greet():\n    print('Hello World')\n")

    res = replace_content("greeter.py", "print('Hello World')", "print('Hello Zed')")
    assert "Success" in res
    assert "print('Hello Zed')" in file_path.read_text()


def test_replace_content_whitespace_normalized(temp_workspace):
    file_path = temp_workspace / "calc.py"
    # File has 4 spaces
    file_path.write_text("def calc():\n    x = 10\n    return x\n")

    # Target has irregular spacing but same normalized tokens
    target = "  x =   10\n  return x"
    replacement = "    x = 20\n    return x"

    res = replace_content("calc.py", target, replacement)
    assert "Success" in res
    assert "x = 20" in file_path.read_text()


def test_replace_lines(temp_workspace):
    file_path = temp_workspace / "lines.txt"
    file_path.write_text("A\nB\nC\nD\nE\n")

    res = replace_lines("lines.txt", start_line=2, end_line=4, replacement_content="MODIFIED_BC")
    assert "Success" in res
    content = file_path.read_text().splitlines()
    assert content == ["A", "MODIFIED_BC", "E"]


def test_replace_symbol(temp_workspace):
    file_path = temp_workspace / "service.py"
    file_path.write_text(
        "def helper():\n"
        "    return 1\n\n"
        "def target_func(x):\n"
        "    # Faulty implementation\n"
        "    return x - 1\n\n"
        "def after():\n"
        "    return 3\n"
    )

    new_func = "def target_func(x):\n    # Fixed\n    return x + 1"
    res = replace_symbol("service.py", "target_func", new_func)
    assert "Success" in res

    updated = file_path.read_text()
    assert "return x + 1" in updated
    assert "def helper():" in updated
    assert "def after():" in updated


def test_syntax_guardrail_rollback(temp_workspace):
    file_path = temp_workspace / "broken_test.py"
    original = "def ok():\n    return 42\n"
    file_path.write_text(original)

    # Intentionally introduce invalid Python syntax
    bad_edit = "def ok():\n    return 42 +*!?"
    res = replace_content("broken_test.py", "return 42", "return 42 +*!?")

    assert "Blocked by Syntax Guardrail" in res
    # Ensure original file was NOT modified
    assert file_path.read_text() == original


def test_search_code(temp_workspace):
    (temp_workspace / "src").mkdir(parents=True, exist_ok=True)
    (temp_workspace / "src" / "alpha.py").write_text("SPECIAL_TOKEN_XYZ = 12345\n")
    (temp_workspace / "src" / "beta.py").write_text("other = 1\n")

    res = search_code("SPECIAL_TOKEN_XYZ")
    assert "src/alpha.py:1: SPECIAL_TOKEN_XYZ = 12345" in res
    assert "beta.py" not in res


def test_diagnostics_undefined_name(temp_workspace):
    file_path = temp_workspace / "faulty.py"
    file_path.write_text("def broken():\n    return non_existent_variable_xyz\n")

    diag = get_diagnostics("faulty.py")
    assert "faulty.py" in diag
    assert "F821" in diag or "undefined" in diag.lower() or "non_existent_variable_xyz" in diag


def test_inspect_traceback(temp_workspace):
    target = temp_workspace / "buggy.py"
    target.write_text(
        "def step1():\n"
        "    step2()\n\n"
        "def step2():\n"
        "    raise ValueError('Boom')\n"
    )

    fake_traceback = (
        'Traceback (most recent call last):\n'
        '  File "/usr/lib/python3.14/runpy.py", line 198, in _run_module_as_main\n'
        f'  File "{target}", line 5, in step2\n'
        '    raise ValueError("Boom")\n'
        'ValueError: Boom'
    )

    diagnosis = inspect_traceback(fake_traceback)
    assert "Fault Pinpointed in Workspace" in diagnosis
    assert "buggy.py" in diagnosis
    assert "Line: 5" in diagnosis
    assert "Function: step2" in diagnosis


def test_replace_content_ambiguous(temp_workspace):
    file_path = temp_workspace / "duplicate.py"
    file_path.write_text("return None\n# comment\nreturn None\n")

    res = replace_content("duplicate.py", "return None", "return True")
    assert "Error: Target content appears 2 times" in res
    assert "lines: [1, 3]" in res


def test_replace_content_fuzzy(temp_workspace):
    file_path = temp_workspace / "fuzzy_sample.py"
    file_path.write_text(
        "def compute_total(price, quantity):\n"
        "    tax = 0.05\n"
        "    subtotal = price * quantity\n"
        "    return subtotal + (subtotal * tax)\n"
    )

    # Slight discrepancy in target comment/spacing
    target = (
        "    tax = 0.05\n"
        "    subtotal = price * quantity\n"
        "    return subtotal + (subtotal * tax)"
    )
    replacement = (
        "    tax = 0.08\n"
        "    subtotal = price * quantity\n"
        "    return subtotal + (subtotal * tax)"
    )

    res = replace_content("fuzzy_sample.py", target, replacement)
    assert "Success" in res
    assert "tax = 0.08" in file_path.read_text()


def test_view_file_edge_cases(temp_workspace):
    file_path = temp_workspace / "empty.txt"
    file_path.write_text("")
    assert "is empty" in view_file("empty.txt")

    non_existent = view_file("missing.txt")
    assert "Error" in non_existent


def test_switch_workspace_dynamically(tmp_path):
    from code_companion.server import switch_workspace, get_current_workspace

    new_dir = tmp_path / "project_b"
    new_dir.mkdir()
    (new_dir / "index.js").write_text("console.log('hi');")

    res = switch_workspace(str(new_dir))
    assert "successfully switched" in res
    assert str(new_dir) in res
    assert "index.js" in res

    curr = get_current_workspace()
    assert str(new_dir) in curr


def test_run_command_execution(temp_workspace):
    from code_companion.server import run_command

    res = run_command("echo 'Hello Terminal' | tr 'a-z' 'A-Z'")
    assert "HELLO TERMINAL" in res


def test_undo_last_edit(temp_workspace):
    from code_companion.server import undo_last_edit

    file_path = temp_workspace / "undo_test.py"
    initial = "def stable():\n    return 100\n"
    file_path.write_text(initial)

    # Edit 1
    replace_content("undo_test.py", "return 100", "return 200")
    assert "return 200" in file_path.read_text()

    # Undo
    undo_res = undo_last_edit("undo_test.py")
    assert "Successfully reverted" in undo_res
    assert file_path.read_text() == initial


def test_find_definition(temp_workspace):
    from code_companion.server import find_definition

    file_py = temp_workspace / "models.py"
    file_py.write_text("class UserAccount:\n    pass\n")

    file_js = temp_workspace / "api.js"
    file_js.write_text("function fetchUserData(id) {\n    return id;\n}\n")

    res_py = find_definition("UserAccount")
    assert "models.py:1: class UserAccount:" in res_py

    res_js = find_definition("fetchUserData")
    assert "api.js:1: function fetchUserData(id)" in res_js


def test_polyglot_outline(temp_workspace):
    file_ts = temp_workspace / "service.ts"
    file_ts.write_text(
        "export interface User {\n    id: string;\n}\n"
        "export async function getUser(id: string) {\n    return null;\n}\n"
    )

    outline = get_code_outline("service.ts")
    assert "interface User" in outline
    assert "function getUser" in outline


def test_workspace_summary(temp_workspace):
    from code_companion.server import get_workspace_summary

    (temp_workspace / "pyproject.toml").write_text("[project]\nname = 'test'\n")
    summary = get_workspace_summary()
    assert "Workspace Summary" in summary
    assert "Python" in summary


def test_absolute_path_and_switch_workspace(tmp_path):
    from code_companion.server import switch_workspace, view_file, run_command

    project_a = tmp_path / "project_a"
    project_b = tmp_path / "project_b"
    project_a.mkdir()
    project_b.mkdir()

    (project_a / "hello.py").write_text("print('hello A')\n")
    (project_b / "world.py").write_text("print('world B')\n")

    # Switch to project_a
    msg = switch_workspace(str(project_a))
    assert "Active workspace successfully switched to" in msg
    assert str(project_a) in msg

    # View relative file in project_a
    content_a = view_file("hello.py")
    assert "hello A" in content_a

    # View absolute file in project_b directly without error
    content_b = view_file(str(project_b / "world.py"))
    assert "world B" in content_b

    # Run command in project_b via custom cwd
    cmd_out = run_command("python3 world.py", cwd=str(project_b))
    assert "world B" in cmd_out






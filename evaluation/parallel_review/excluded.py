"""Localize a blank assertion after the full acceptance runs. Keep all original assertions."""

from pathlib import Path
import json
import os
import sys
import tempfile
import traceback

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "stage1_parallel/acceptance")
)
import run_acceptance as a  # noqa: E402

binary = Path(os.environ["STAGE1_BIN"])
check = "e2e_provider_selected_excluded_and_nested_git"
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    worker = int(os.environ["TRIAL_TEST_WORKERS"])
    fx = a.Fixture(binary, worker, base)
    [(name, _, run)] = [
        row
        for row in a.make_checks("full", a.probe_bwrap(), a.build_perm_shim(base))
        if row[0] == check
    ]
    try:
        run(fx)
    except AssertionError as exc:
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        print(
            json.dumps(
                dict(
                    check=name, workers=worker, line=frame.lineno, assertion=frame.line
                )
            )
        )
        sys.exit(1)
    finally:
        fx.cleanup()

"""Reproduce all three Round 52 acceptance findings read-only.

Writes outputs only to the requested --out JSON path (never modifies
evaluation/stage1_parallel/acceptance/ or any prior lab).

Findings reproduced:
  (a) Hardcoded classifications in acceptance/build_gaps.py:148-174
      (verified both by AST inspection and by running build_gaps.py in a
      private temp copy with empty/missing evidence directories).
  (b) Historical 40-entry SHA256SUMS mismatch on evidence/prior_claims_audit.json
      (recomputed in private temp storage, matches current file byte-for-byte;
      explains exact mtime delta vs SHA256SUMS seal).
  (c) Optionally (when --combined-bin is supplied) runs evaluation/parallel_review/excluded.py
      against the fresh Round 52 combined build at w=1 and w=4, recording the exact
      line/assertion stop.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HERE = Path(__file__).resolve().parent
ACC_DIR = HERE.parent
REPO_ROOT = HERE.parents[3]
PARALLEL_REVIEW_DIR = REPO_ROOT / "evaluation/parallel_review"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reproduce_hardcoded_build_gaps(scratch: Path) -> dict[str, Any]:
    bg_path = ACC_DIR / "build_gaps.py"
    src = bg_path.read_text(encoding="utf-8")
    tree = ast.parse(src)

    # 1. Static evidence: locate hardcoded string literal assignments for verdicts
    hardcoded_assignments: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and 148 <= node.lineno <= 210:
            if isinstance(node.value, ast.Constant) and node.value.value in ("pass", "fail", "unverified"):
                targets = [ast.unparse(t) for t in node.targets]
                hardcoded_assignments.append(
                    {"line": node.lineno, "targets": targets, "value": node.value.value}
                )
        elif isinstance(node, ast.Dict) and 190 <= node.lineno <= 210:
            for k, v in zip(node.keys, node.values):
                if (
                    isinstance(k, ast.Constant)
                    and k.value in (
                        "writers_candidate",
                        "confirmation_candidate",
                        "attribution_candidate",
                        "combined_candidate",
                    )
                    and isinstance(v, ast.Constant)
                    and v.value == "unverified"
                ):
                    hardcoded_assignments.append(
                        {"line": v.lineno, "targets": [k.value], "value": v.value}
                    )
    hardcoded_assignments.sort(key=lambda x: x["line"])

    # 2. Dynamic proof: run a private copy of build_gaps.py with ZERO evidence files
    #    (only requirements.json copied) and verify it STILL emits hardcoded "fail"!
    dyn_dir = scratch / "bg_empty_evidence"
    (dyn_dir / "evidence").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ACC_DIR / "requirements.json", dyn_dir / "requirements.json")
    shutil.copy2(ACC_DIR / "requirements.sha256", dyn_dir / "requirements.sha256")
    shutil.copy2(bg_path, dyn_dir / "build_gaps.py")
    p = subprocess.run(
        [sys.executable, "-B", str(dyn_dir / "build_gaps.py")],
        cwd=str(dyn_dir),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    emitted_hardcoded_fail_without_evidence: dict[str, str] = {}
    if p.returncode == 0 and (dyn_dir / "gaps.json").is_file():
        gaps = json.loads((dyn_dir / "gaps.json").read_text(encoding="utf-8"))
        for row in gaps["requirements"]:
            if row["release_1w"] == "fail" or row["privacy_candidate_1w"] == "fail":
                emitted_hardcoded_fail_without_evidence[row["requirement_id"]] = (
                    f"release_1w={row['release_1w']}, privacy_candidate_1w={row['privacy_candidate_1w']}"
                )
    return {
        "build_gaps_sha256": sha256_file(bg_path),
        "hardcoded_ast_assignments_count": len(hardcoded_assignments),
        "hardcoded_ast_assignments": hardcoded_assignments,
        "empty_evidence_run_rc": p.returncode,
        "emitted_fail_with_zero_evidence": emitted_hardcoded_fail_without_evidence,
        "reproduced": (
            len(hardcoded_assignments) >= 4
            and p.returncode == 0
            and set(emitted_hardcoded_fail_without_evidence.keys())
            == {"S1-CONC-01", "S1-ATTR-01", "S1-RECOV-01", "S1-CONF-01"}
        ),
    }


def reproduce_manifest_mismatch(scratch: Path) -> dict[str, Any]:
    manifest_path = ACC_DIR / "SHA256SUMS"
    rows = manifest_path.read_text(encoding="utf-8").splitlines()
    mismatches = []
    manifest_entry_for_audit = None
    for line in rows:
        digest, name = line.split(maxsplit=1)
        target = ACC_DIR / name
        actual = sha256_file(target) if target.is_file() else None
        if name == "evidence/prior_claims_audit.json":
            manifest_entry_for_audit = {"recorded_sha256": digest, "actual_sha256": actual}
        if actual != digest:
            mismatches.append({"file": name, "recorded_sha256": digest, "actual_sha256": actual})

    audit_path = ACC_DIR / "evidence/prior_claims_audit.json"
    # Recompute audit_prior_claims.py strictly into private scratch
    script = ACC_DIR / "audit_prior_claims.py"
    code = script.read_text(encoding="utf-8")
    old = 'out_path = HERE / "evidence/prior_claims_audit.json"'
    if code.count(old) != 1:
        raise ValueError("unexpected audit_prior_claims.py structure")
    code = code.replace(old, 'out_path = scratch / "audit.json"')
    ns: dict[str, Any] = {"__file__": str(script), "__name__": "repro_audit", "scratch": scratch}
    exec(compile(code, str(script), "exec"), ns)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = ns["main"]()
    recomputed_bytes = (scratch / "audit.json").read_bytes()
    recomputed_sha = hashlib.sha256(recomputed_bytes).hexdigest()
    current_bytes = audit_path.read_bytes()

    st_manifest = manifest_path.stat()
    st_audit = audit_path.stat()
    delta_s = round(st_audit.st_mtime - st_manifest.st_mtime, 3)

    # Check if historical digest exists anywhere in acceptance/ text files
    hist_digest = manifest_entry_for_audit["recorded_sha256"] if manifest_entry_for_audit else None
    hist_bytes_available = False
    for p in ACC_DIR.rglob("*"):
        if p.is_file() and p.name != "SHA256SUMS":
            try:
                if sha256_file(p) == hist_digest:
                    hist_bytes_available = True
            except OSError:
                pass

    return {
        "manifest_total_entries": len(rows),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "recomputed_audit_rc": rc,
        "recomputed_audit_sha256": recomputed_sha,
        "recomputed_matches_current_file": recomputed_bytes == current_bytes,
        "manifest_mtime_epoch": round(st_manifest.st_mtime, 3),
        "audit_file_mtime_epoch": round(st_audit.st_mtime, 3),
        "audit_minus_manifest_seconds": delta_s,
        "historical_digest_bytes_present_on_disk": hist_bytes_available,
        "explanation": (
            f"SHA256SUMS contains {len(rows)} entries; {len(rows) - len(mismatches)}/{len(rows)} match. "
            f"Only evidence/prior_claims_audit.json mismatches: manifest recorded {hist_digest}, "
            f"while the file on disk has SHA-256 {recomputed_sha} and mtime {delta_s:+.3f}s AFTER SHA256SUMS. "
            "Re-running audit_prior_claims.py into private storage reproduces the current file byte-for-byte. "
            "Thus prior_claims_audit.json was regenerated after SHA256SUMS was sealed (historical bytes unavailable on disk; "
            "original submission and manifest preserved unchanged)."
        ),
        "reproduced": (
            len(rows) == 40
            and len(mismatches) == 1
            and mismatches[0]["file"] == "evidence/prior_claims_audit.json"
            and recomputed_bytes == current_bytes
        ),
    }


def reproduce_excluded_assertion(combined_bin: Path, workers: int) -> dict[str, Any]:
    env = dict(os.environ)
    env["STAGE1_BIN"] = str(combined_bin)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    p = subprocess.run(
        [sys.executable, "-B", str(PARALLEL_REVIEW_DIR / "excluded.py")],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    parsed = None
    if p.stdout.strip().startswith("{"):
        parsed = json.loads(p.stdout.strip())
    return {
        "combined_binary_sha256": sha256_file(combined_bin),
        "workers": workers,
        "returncode": p.returncode,
        "parsed": parsed,
        "stderr_tail": p.stderr.strip().splitlines()[-5:],
        "reproduced": (
            p.returncode == 1
            and isinstance(parsed, dict)
            and parsed.get("check") == "e2e_provider_selected_excluded_and_nested_git"
            and parsed.get("line") == 839
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce Round 52 acceptance findings read-only")
    ap.add_argument("--out", required=True, help="Output JSON path")
    ap.add_argument("--combined-bin", help="Optional path to fresh Round 52 combined binary")
    ap.add_argument("--tmp-dir", default="/var/tmp")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="cc-acc54-r52-", dir=args.tmp_dir) as tmp:
        scratch = Path(tmp)
        report: dict[str, Any] = {
            "schema": 1,
            "problem_a_hardcoded_table": reproduce_hardcoded_build_gaps(scratch),
            "problem_b_manifest_mismatch": reproduce_manifest_mismatch(scratch),
        }
        if args.combined_bin:
            cbin = Path(args.combined_bin).resolve()
            report["problem_c_excluded_assertion"] = {
                "1w": reproduce_excluded_assertion(cbin, 1),
                "4w": reproduce_excluded_assertion(cbin, 4),
            }
        else:
            report["problem_c_excluded_assertion"] = {"status": "unverified", "reason": "--combined-bin not supplied"}

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    a_ok = report["problem_a_hardcoded_table"]["reproduced"]
    b_ok = report["problem_b_manifest_mismatch"]["reproduced"]
    c = report["problem_c_excluded_assertion"]
    c_str = (
        f"1w={c['1w']['reproduced']}(line={c['1w']['parsed'].get('line') if c['1w']['parsed'] else None}) "
        f"4w={c['4w']['reproduced']}(line={c['4w']['parsed'].get('line') if c['4w']['parsed'] else None})"
        if isinstance(c, dict) and "1w" in c
        else "unverified"
    )
    print(f"reproduce_r52: (a) hardcoded={a_ok}, (b) manifest_mismatch={b_ok}, (c) excluded_assertion={c_str}")
    return 0 if (a_ok and b_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())

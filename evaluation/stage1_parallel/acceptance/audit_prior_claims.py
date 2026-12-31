"""Read-only independent audit of prior claims and review findings.

Verifies hashes, locates exact discarded-permission-error sites in working
sources and provider_fixes.patch, confirms no replay isolation opt-out is used
in this acceptance runner, and checks Round 51 score.py exit code.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def grep_lines(path: Path, pattern: str) -> list[dict[str, object]]:
    rx = re.compile(pattern)
    hits: list[dict[str, object]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if rx.search(line):
            hits.append({"line": idx, "text": line.strip()})
    return hits


def main() -> int:
    release_bin = REPO_ROOT / "code-companion-rs/target/release/code-companion"
    release_sha = sha256_file(release_bin)
    expected_release = "0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4"

    # 1. Check discarded permission-setting errors in working Rust sources
    product_perm_discards = {}
    for rel in (
        "code-companion-rs/crates/cc-core/src/tokens.rs",
        "code-companion-rs/crates/cc-verify/src/hooks.rs",
        "code-companion-rs/crates/cc-storage/src/checkpoint.rs",
        "code-companion-rs/crates/cc-storage/src/ledger.rs",
        "code-companion-rs/crates/cc-storage/src/lib.rs",
    ):
        hits = grep_lines(REPO_ROOT / rel, r"let _ = (fs::set_permissions|set_owner_only_permissions)")
        if hits:
            product_perm_discards[rel] = hits

    # 2. Check REVIEW.md item 4: provider_fixes.patch set_owner_only discards errors
    pfix_patch = REPO_ROOT / "evaluation/provider_fixes/evidence/provider_fixes.patch"
    pfix_sha = sha256_file(pfix_patch)
    pfix_discard_hits = grep_lines(pfix_patch, r"(fn set_owner_only\(|let _ = fs::set_permissions|set_owner_only\()")

    # 3. Check REVIEW.md item 4: stop_evidence prototype concerns (read-only)
    stop_rs = REPO_ROOT / "evaluation/stop_evidence/evidence.rs"
    stop_shared_tmp = grep_lines(stop_rs, r"\.tmp") if stop_rs.is_file() else []

    # 4. Check REVIEW.md item 2: scripted_replay opt-out NOT used in acceptance runner
    acceptance_py = (HERE / "run_acceptance.py").read_text(encoding="utf-8")
    optout_refs = [
        {"line": idx, "text": ln.strip()}
        for idx, ln in enumerate(acceptance_py.splitlines(), start=1)
        if ("--unsafe-no-sandbox" in ln or "no-isolation" in ln or "omit_isolation" in ln)
    ]
    # Note: --unsafe-no-sandbox appears only in negative assertions proving --observe-task refuses it and docstrings.

    # 5. Re-run Round 51 score.py read-only (does not mutate Round 51 files)
    r51 = subprocess.run(
        [sys.executable, "-B", "score.py"],
        cwd=str(REPO_ROOT / "evaluation/unfinished_recovery"),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    # 6. Check prior patch compatibility evidence read-only
    compat_path = REPO_ROOT / "evaluation/reviewer_preview/evidence/patch-compatibility.json"
    compat_exists = compat_path.is_file()

    # 7. Check Round 42 / 49 / 51 source manifests exist and check release binary match
    fp_sources = REPO_ROOT / "evaluation/folder_providers/evidence/sources.sha256"
    fp_release_line = [ln for ln in fp_sources.read_text().splitlines() if "target/release/code-companion" in ln]
    fp_release_matches = any(expected_release in ln for ln in fp_release_line)

    # 8. Check our frozen requirements table still matches requirements.sha256
    req_chk = subprocess.run(
        ["sha256sum", "-c", "requirements.sha256"],
        cwd=str(HERE),
        capture_output=True,
        text=True,
        check=False,
    )

    report = {
        "release_binary_sha256": release_sha,
        "release_matches_round42_recorded": release_sha == expected_release,
        "folder_providers_manifest_matches_release": fp_release_matches,
        "frozen_requirements_check_rc": req_chk.returncode,
        "frozen_requirements_check_out": req_chk.stdout.strip(),
        "product_discarded_permission_errors": product_perm_discards,
        "provider_fixes_patch_sha256": pfix_sha,
        "provider_fixes_set_owner_only_hits": pfix_discard_hits,
        "stop_evidence_tmp_hits_count": len(stop_shared_tmp),
        "acceptance_runner_optout_references": optout_refs,
        "round51_score_returncode": r51.returncode,
        "round51_score_stdout": r51.stdout.strip().splitlines(),
        "round51_score_stderr": r51.stderr.strip().splitlines(),
        "prior_patch_compatibility_present": compat_exists,
        "sibling_candidates_status": {
            "writers_patch_exists": (REPO_ROOT / "evaluation/stage1_parallel/writers/evidence/candidate.patch").is_file(),
            "confirmation_patch_exists": (REPO_ROOT / "evaluation/stage1_parallel/confirmation/candidate.patch").is_file(),
            "attribution_patch_exists": (REPO_ROOT / "evaluation/stage1_parallel/attribution/candidate.patch").is_file(),
        },
    }
    out_path = HERE / "evidence/prior_claims_audit.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

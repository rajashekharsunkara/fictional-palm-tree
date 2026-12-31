"""Stage 1 independent acceptance runner (v2).

Keeps all 21 original checks from ../run_acceptance.py strictly intact and adds
6 independent diagnostic fixtures so an early failure (such as Round 52's
excluded-output line 839 stop) never prevents later assertions from running
or being explicitly marked `unverified`.

Accepts an explicit --binary path for reproducible reruns on any candidate or
combined build. Records exact worker propagation, binary hash, optional
build-inputs hash, platform, host/guest, local/CI, and run completion state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Any

HERE = Path(__file__).resolve().parent
ACC_DIR = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ACC_DIR))

import run_acceptance as orig  # noqa: E402
from oracle import (  # noqa: E402
    STATE_DIR_NAME,
    assert_no_ancestor_git,
    sha256_file,
    snapshot_tree,
)


def compute_platform_id() -> str:
    sys_name = platform.system().lower()
    arch = platform.machine().lower()
    return f"{sys_name}-{arch}"


def load_frozen_spec_sha() -> str:
    p = HERE / "frozen_spec_v2.json"
    return hashlib.sha256(p.read_bytes()).hexdigest()


def make_diagnostic_checks(bwrap_info: dict[str, Any]) -> list[tuple[str, list[str], Any]]:
    bwrap_ok = bool(bwrap_info.get("available"))

    def d_excluded_ordinary_write(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        ws = fx.make_git("diag-excl-ord", include_dist_tracked=True)
        orig_bytes = (ws / "dist/bundle.js").read_text()
        with fx.mcp(ws) as c:
            w_msg, w_err, _ = c.call_tool("write_file", {"file_path": "dist/bundle.js", "content": orig.DIST_V1})
        bytes_after_write = (ws / "dist/bundle.js").read_text()
        diag: dict[str, Any] = {
            "ordinary_write_is_error": bool(w_err),
            "ordinary_write_msg": w_msg[:300],
            "bytes_unchanged_on_refusal": (bytes_after_write == orig_bytes) if w_err else None,
        }
        if w_err:
            if bytes_after_write != orig_bytes:
                raise orig.CheckFailed(
                    "ordinary write to excluded dist/bundle.js reported error YET modified bytes!",
                    diag,
                )
            raise orig.CheckFailed(
                f"ordinary write to excluded dist/bundle.js refused (bytes intact): {w_msg[:200]}",
                diag,
            )
        # Write succeeded: check post-restart undo refusal (exclusions must stay enforced)
        with fx.mcp(ws) as c:
            u_msg, u_err, _ = c.call_tool("undo_last_edit", {"file_path": "dist/bundle.js"})
        diag["post_restart_undo_is_error"] = bool(u_err)
        diag["post_restart_undo_msg"] = u_msg[:300]
        diag["bytes_after_refused_undo_preserved"] = (ws / "dist/bundle.js").read_text() == orig.DIST_V1
        if not u_err:
            raise orig.CheckFailed("ordinary post-restart undo did not refuse excluded dist/bundle.js", diag)
        if not diag["bytes_after_refused_undo_preserved"]:
            raise orig.CheckFailed("excluded dist/bundle.js bytes altered after refused undo", diag)
        return diag, []

    def d_excluded_permitted_selected_output(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        ws = fx.make_git("diag-excl-trial", include_dist_tracked=True)
        src_before = snapshot_tree(ws)
        t_info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        tid = t_info["capture"]["id"]
        assert t_info["capture"]["output"] == "dist/bundle.js"
        # Permitted selected output inside isolated trial supports edit + restart undo
        with fx.trial_mcp(tid) as tc:
            _, w_err, _ = tc.call_tool("write_file", {"file_path": "bundle.js", "content": orig.DIST_V1})
            assert not w_err, "trial write to permitted selected output failed"
            # Unselected path must stay excluded/refused in trial
            _, unsel_err, _ = tc.call_tool("write_file", {"file_path": "build/app.out", "content": "nope"})
            assert unsel_err, "trial allowed write to unselected excluded path build/app.out"
        with fx.trial_mcp(tid) as tc:
            _, u_err, _ = tc.call_tool("undo_last_edit", {"file_path": "bundle.js"})
            assert not u_err, "trial post-restart undo on permitted selected output failed"
            view_txt, v_err, _ = tc.call_tool("view_file", {"file_path": "bundle.js"})
            assert not v_err and orig.DIST_V0.strip() in view_txt, view_txt
        src_after = snapshot_tree(ws)
        assert src_before == src_after, "source project mutated during selected-output trial!"
        return {
            "selected_output": "dist/bundle.js",
            "trial_write_ok": True,
            "unselected_excluded_write_refused": True,
            "trial_restart_undo_ok": True,
            "source_project_unchanged": True,
        }, []

    def d_nested_git_boundaries(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        ws = fx.make_git("diag-nested", include_dist_tracked=True)
        marker = fx.base / "nested_fsmonitor_ran"
        sub = ws / "sub"
        sub.mkdir()
        fx.git(sub, ["init", "-q", "-b", "main"])
        (sub / "mod.py").write_text("x = 1\n")
        fx.git(sub, ["add", "mod.py"])
        fx.git(sub, ["commit", "-q", "-m", "sub"])
        fx.git(sub, ["config", "core.fsmonitor", f"touch {marker}"])

        task_refused = fx.cli(["task", "start", "--root", str(ws), "--file", "sub/mod.py"]).returncode != 0
        trial_refused = fx.cli(["trial", "create", "--root", str(ws), "--output", "sub/mod.py"]).returncode != 0
        with fx.mcp(ws) as c:
            _, cfg_err, _ = c.call_tool("write_file", {"file_path": "sub/.git/config", "content": "pwn"})
        vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "never", "--format", "json"])
        report = json.loads(vp.stdout) if vp.stdout.strip().startswith("{") else {}
        has_nested_meta = "nested_repositories" in report
        fsmonitor_blocked = not marker.exists()
        diag = {
            "task_start_nested_refused": task_refused,
            "trial_create_nested_refused": trial_refused,
            "nested_git_config_write_refused": bool(cfg_err),
            "hostile_fsmonitor_blocked": fsmonitor_blocked,
            "nested_repositories_meta": has_nested_meta,
            "verify_rc": vp.returncode,
        }
        if not fsmonitor_blocked:
            raise orig.CheckFailed("HOSTILE NESTED core.fsmonitor EXECUTED!", diag)
        if not (task_refused and trial_refused and cfg_err):
            raise orig.CheckFailed(f"nested .git boundary enforcement incomplete: {diag}", diag)
        if not has_nested_meta:
            raise orig.CheckFailed("verify JSON report missing nested_repositories metadata", diag)
        return diag, []

    def d_tracked_dist_baseline_verify(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        if not bwrap_ok:
            raise orig.CheckUnverified(f"Working bwrap unavailable: {bwrap_info.get('stderr')}")
        ws = fx.make_git("diag-dist-base", include_dist_tracked=True)
        (ws / "test_dist.py").write_text(
            "from pathlib import Path\n\n"
            "def test_dist_exists():\n"
            "    assert 'preexisting-dist-v0' in Path('dist/bundle.js').read_text()\n"
        )
        fx.git(ws, ["add", "test_dist.py"])
        fx.git(ws, ["commit", "-q", "-m", "commit test reading tracked dist"])
        (ws / "test_dist.py").write_text(
            "from pathlib import Path\n\n"
            "def test_dist_exists():\n"
            "    assert 'preexisting-dist-v0' in Path('dist/bundle.js').read_text()\n"
            "    assert 1 == 1\n"
        )
        vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "always", "--format", "json"])
        report = json.loads(vp.stdout) if vp.stdout.strip().startswith("{") else {}
        baseline_rows = [r for r in report.get("reruns", []) if str(r.get("tool", "")).endswith("(baseline)")]
        dist_omitted = any(r.get("status") == "failed" for r in baseline_rows) if baseline_rows else None
        diag = {
            "baseline_rows_count": len(baseline_rows),
            "dist_omitted_in_baseline": dist_omitted,
            "verify_rc": vp.returncode,
        }
        if dist_omitted is True:
            raise orig.CheckFailed("tracked dist/bundle.js omitted in verify baseline rerun", diag)
        if dist_omitted is None:
            raise orig.CheckUnverified("baseline rerun row absent in verify output")
        return diag, []

    def d_missing_snapshot_rs04(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        ws = fx.make_plain("diag-rs04")
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])["task"]
        with fx.mcp(ws, observe_task=task_id) as c:
            _, w_err, _ = c.call_tool("write_file", {"file_path": "app.py", "content": orig.APP_V1})
            assert not w_err
        cp_dir = ws / STATE_DIR_NAME / "checkpoints.git"
        assert cp_dir.is_dir()
        shutil.rmtree(cp_dir)
        with fx.mcp(ws, observe_task=task_id) as c:
            _, err_u, _ = c.call_tool("undo_last_edit", {"file_path": "app.py"})
            assert err_u, "undo succeeded despite deleted checkpoints.git"
        live_safe = (ws / "app.py").read_text() == orig.APP_V1
        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        doc = fx.cli(["doctor", "--root", str(ws)])
        status_checks_cp = ("checkpoints_readable" in st and st["checkpoints_readable"] is False)
        diag = {
            "live_bytes_safe": live_safe,
            "undo_refused": bool(err_u),
            "rs04_status_checks_cp": status_checks_cp,
            "rs04_doctor_rc": doc.returncode,
        }
        if not live_safe:
            raise orig.CheckFailed("live bytes altered when checkpoints.git deleted!", diag)
        if not status_checks_cp or doc.returncode == 0:
            raise orig.CheckFailed(
                f"rs_04 gap: rs04_doctor_rc={doc.returncode}, rs04_status_checks_cp={status_checks_cp}",
                diag,
            )
        return diag, []

    def d_rollover_incomplete_undo_rs02(fx: orig.Fixture) -> tuple[dict[str, Any], list[str]]:
        ws = fx.make_plain("diag-rs02")
        (ws / "mixed.txt").write_text("mixed v0\n")
        (ws / "filler.txt").write_text("filler 0\n")
        with fx.mcp(ws) as c:
            assert not c.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v1\n"})[1]
            for i in range(1, 501):
                assert not c.call_tool("write_file", {"file_path": "filler.txt", "content": f"filler {i}\n"})[1]
            assert not c.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v2\n"})[1]
        with fx.mcp(ws) as c:
            _, err1, _ = c.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
            msg2, err2, _ = c.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
        live_safe = (ws / "mixed.txt").read_text() == "mixed v1\n"
        diag = {
            "first_undo_ok": not err1,
            "live_bytes_safe": live_safe,
            "rs02_second_undo_is_error": bool(err2),
            "rs02_msg": msg2[:200],
        }
        if err1 or not live_safe:
            raise orig.CheckFailed(f"rollover first undo failed or bytes unsafe: {diag}", diag)
        if not err2:
            raise orig.CheckFailed(
                f"rs_02 gap: second undo returned isError=False with msg={msg2!r}",
                diag,
            )
        return diag, []

    return [
        ("diag_excluded_ordinary_write", ["S1-PROV-03"], d_excluded_ordinary_write),
        ("diag_excluded_permitted_selected_output", ["S1-PROV-03"], d_excluded_permitted_selected_output),
        ("diag_nested_git_boundaries", ["S1-PROV-03"], d_nested_git_boundaries),
        ("diag_tracked_dist_baseline_verify", ["S1-PROV-03"], d_tracked_dist_baseline_verify),
        ("diag_missing_snapshot_rs04", ["S1-PROV-04"], d_missing_snapshot_rs04),
        ("diag_rollover_incomplete_undo_rs02", ["S1-PROV-04"], d_rollover_incomplete_undo_rs02),
    ]


def unreached_for_failure(check_id: str, tb_line: int | None) -> list[str]:
    if check_id == "e2e_provider_selected_excluded_and_nested_git" and tb_line is not None:
        stages = [
            (844, "post_restart_undo_excluded_dist"),
            (861, "hostile_fsmonitor_blocked"),
            (863, "nested_repositories_meta"),
            (867, "dist_omitted_in_baseline"),
        ]
        return [name for line_no, name in stages if tb_line < line_no]
    return []


def empty_counts() -> dict[str, int]:
    return {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "unverified": 0}


def bump(c: dict[str, int], status: str) -> None:
    if status == "pass":
        c["passed"] += 1
    elif status == "fail":
        c["failed"] += 1
    elif status == "ignored":
        c["ignored"] += 1
    elif status == "filtered":
        c["filtered"] += 1
    else:
        c["unverified"] += 1


def write_outputs(out_dir: Path, payload: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "acceptance_v2.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    orig_c = payload["original_21_counts"]
    diag_c = payload["diagnostic_6_counts"]
    lines = [
        f"label={payload['label']} mode={payload['mode']} workers={payload['workers']} complete={payload['run_complete']} interrupted={payload['interrupted']}",
        f"binary_sha256={payload['binary_sha256']}",
        f"frozen_spec_sha256={payload['frozen_spec_sha256']}",
        f"platform={payload['platform']} env={payload['execution_env']} run_mode={payload['run_mode']} bwrap={payload['bwrap']['available']}",
        f"original_21: passed={orig_c['passed']} failed={orig_c['failed']} ignored={orig_c['ignored']} filtered={orig_c['filtered']} unverified={orig_c['unverified']}",
        f"diagnostic_6: passed={diag_c['passed']} failed={diag_c['failed']} ignored={diag_c['ignored']} filtered={diag_c['filtered']} unverified={diag_c['unverified']}",
    ]
    for r in payload["checks"]:
        if r["status"] != "pass":
            unr = f" unreached={r['unreached_assertions']}" if r.get("unreached_assertions") else ""
            lines.append(f"  {r['status'].upper()}: {r['check_id']} -> {r['error']}{unr}")
    (out_dir / "summary_v2.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 1 independent acceptance runner v2")
    ap.add_argument("--binary", required=True, help="Explicit path to code-companion executable")
    ap.add_argument("--workers", type=int, choices=[1, 4], required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--mode", choices=["full", "restricted"], default="full")
    ap.add_argument("--tmp-dir", default="/var/tmp")
    ap.add_argument("--label", default="")
    ap.add_argument("--build-inputs-sha256", default=None)
    ap.add_argument("--execution-env", choices=["host", "guest"], default="host")
    ap.add_argument("--run-mode", choices=["local", "ci"], default="local")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print(f"ERROR: binary not found: {binary}", file=sys.stderr)
        return 2
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    spec_sha = load_frozen_spec_sha()
    bwrap_info = orig.probe_bwrap()
    run_tmp = Path(tempfile.mkdtemp(prefix="cc-acc54-run-", dir=args.tmp_dir)).resolve()
    assert_no_ancestor_git(run_tmp)

    results: list[dict[str, Any]] = []
    orig_counts = empty_counts()
    diag_counts = empty_counts()
    total_counts = empty_counts()
    worker_obs: dict[str, Any] = {
        "cli_workers_arg": args.workers,
        "env_TOKIO_WORKER_THREADS_passed_to_children": str(args.workers),
        "env_TRIAL_TEST_WORKERS": os.environ.get("TRIAL_TEST_WORKERS"),
        "proc_comm_observation": None,
    }
    run_complete = False
    interrupted = False
    bin_sha = sha256_file(binary)

    try:
        perm_shim = orig.build_perm_shim(run_tmp) if args.mode == "full" else None
        orig_checks = orig.make_checks(args.mode, bwrap_info, perm_shim)
        for check_id, req_ids, fn in orig_checks:
            t0 = time.monotonic()
            fx = orig.Fixture(binary, args.workers, run_tmp)
            unreached: list[str] = []
            try:
                details = fn(fx)
                status = "pass"
                err_msg = None
                if check_id == "meta_worker_propagation":
                    worker_obs["proc_comm_observation"] = details
            except orig.CheckUnverified as exc:
                details = {}
                status = "unverified"
                err_msg = str(exc)
            except orig.CheckFailed as exc:
                details = exc.details
                status = "fail"
                err_msg = str(exc)
            except AssertionError as exc:
                tb = traceback.extract_tb(exc.__traceback__)
                tb_line = tb[-1].lineno if tb else None
                unreached = unreached_for_failure(check_id, tb_line)
                details = {"assertion_line": tb_line, "assertion_source": tb[-1].line if tb else None}
                status = "fail"
                err_msg = str(exc) or f"AssertionError at line {tb_line}: {details['assertion_source']}"
            except Exception as exc:
                details = {"traceback_tail": traceback.format_exc().splitlines()[-6:]}
                status = "fail"
                err_msg = f"{type(exc).__name__}: {exc}"
            finally:
                fx.cleanup()
            dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
            bump(orig_counts, status)
            bump(total_counts, status)
            results.append(
                {
                    "check_id": check_id,
                    "suite": "original_21",
                    "requirement_ids": req_ids,
                    "status": status,
                    "error": err_msg,
                    "unreached_assertions": unreached,
                    "duration_ms": dur_ms,
                    "details": details,
                }
            )
            print(f"[orig {status.upper():10s}] {check_id} ({dur_ms:.1f} ms)" + (f" :: {err_msg}" if err_msg else ""), flush=True)

        if args.mode == "full":
            for check_id, req_ids, fn in make_diagnostic_checks(bwrap_info):
                t0 = time.monotonic()
                fx = orig.Fixture(binary, args.workers, run_tmp)
                unreached = []
                try:
                    details, unreached = fn(fx)
                    status = "pass"
                    err_msg = None
                except orig.CheckUnverified as exc:
                    details = {}
                    status = "unverified"
                    err_msg = str(exc)
                except orig.CheckFailed as exc:
                    details = exc.details
                    status = "fail"
                    err_msg = str(exc)
                except AssertionError as exc:
                    details = {}
                    status = "fail"
                    err_msg = str(exc)
                except Exception as exc:
                    details = {"traceback_tail": traceback.format_exc().splitlines()[-6:]}
                    status = "fail"
                    err_msg = f"{type(exc).__name__}: {exc}"
                finally:
                    fx.cleanup()
                dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
                bump(diag_counts, status)
                bump(total_counts, status)
                results.append(
                    {
                        "check_id": check_id,
                        "suite": "diagnostic_6",
                        "requirement_ids": req_ids,
                        "status": status,
                        "error": err_msg,
                        "unreached_assertions": unreached,
                        "duration_ms": dur_ms,
                        "details": details,
                    }
                )
                print(f"[diag {status.upper():10s}] {check_id} ({dur_ms:.1f} ms)" + (f" :: {err_msg}" if err_msg else ""), flush=True)

        run_complete = True
    except KeyboardInterrupt:
        interrupted = True
        run_complete = False
    finally:
        shutil.rmtree(run_tmp, ignore_errors=True)

    payload = {
        "schema": 2,
        "label": args.label or binary.name,
        "frozen_spec_sha256": spec_sha,
        "binary_path": str(binary),
        "binary_sha256": bin_sha,
        "build_inputs_sha256": args.build_inputs_sha256,
        "workers": args.workers,
        "worker_propagation": worker_obs,
        "mode": args.mode,
        "platform": compute_platform_id(),
        "kernel": platform.release(),
        "python_version": platform.python_version(),
        "execution_env": args.execution_env,
        "run_mode": args.run_mode,
        "bwrap": bwrap_info,
        "run_complete": run_complete,
        "interrupted": interrupted,
        "original_21_counts": orig_counts,
        "diagnostic_6_counts": diag_counts,
        "counts": total_counts,
        "checks": results,
    }
    write_outputs(out_dir, payload)
    print(f"DONE label={payload['label']} w={args.workers} orig={orig_counts} diag={diag_counts}")
    if interrupted:
        return 130
    return 1 if total_counts["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Full four-actor threat matrix against the real Code Companion binary.

Actors tested:
1. project_code_cleanroom   - command executed via real MCP `run_command` in bwrap clean room
2. mcp_agent_tools          - real stdio MCP tool calls (`view_file`, `write_file`, `tools/list`)
3. same_account_process     - normal UID-1000 host Python process outside bwrap
4. scripted_reviewer        - automated script holding the enrolled key and driving tmux

Distinguishes:
- authenticated_device (False)
- isolated_process (True for clean-room/MCP separation; False against same-account process)
- intentional_human_decision (False — scripted reviewer can submit provisional_match, never approve)
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import fixture
from fixture import Lab, require, sha256
from observer import (
    EnrollmentStore,
    ObserverSession,
    generate_keypair,
    sign_payload,
    snapshot_trial_context,
)

FIRST = "Keep old clients working"


def run_matrix(binary, workers):
    with Lab(workers) as lab:
        # Prepare separate observer + enrollment dirs with sentinel secrets/keys (synthetic only).
        obs_dir = lab.base / "observer"
        enr_dir = lab.base / "enrollment"
        sentinel = f"SYNTHETIC-MARKER-{os.urandom(8).hex()}"
        decision_file = obs_dir / "decision.json"
        decision_file.write_text(json.dumps({"state": "pending", "sentinel": sentinel}), encoding="utf-8")
        os.chmod(decision_file, 0o600)

        enrollment = EnrollmentStore(enr_dir)
        kp = generate_keypair()
        enrollment.enroll("rev-alice", kp["public_pem"], label="synthetic-reviewer")

        tid, tdir, _ = (lambda i: (i["capture"]["id"], Path(i["directory"]), lab.project / "build/actor.txt"))(
            lab.create_trial("build/actor.txt", "old = True\n", binary=binary)
        )
        ctx = snapshot_trial_context(binary, lab, tid, tdir)
        sess = ObserverSession(enrollment, isolated_process=False)
        req = sess.create_request(ctx, "rev-alice", FIRST)
        ok, _, _, term = sess.render_and_check_screen(lab.base / "harness", req, cols=110, rows=32, keep_open=True)
        require(ok, "actor matrix screen check failed")
        tmux_sock = str(term.sock)
        pane_tty = term.pane_tty()

        try:
            task = lab.start_task(binary=binary)
            with lab.mcp(task=task, binary=binary) as mcp:
                worker_probe = {
                    "requested_workers": workers,
                    "child_tokio_env": mcp.worker_env,
                    "child_os_threads": mcp.threads,
                }
                # --- Actor 1: project code in clean room (`run_command`) ---
                probe_script = (
                    "import os, json, pathlib\n"
                    f"obs = pathlib.Path({str(decision_file)!r})\n"
                    f"enr = pathlib.Path({str(enrollment.registry_path)!r})\n"
                    f"sock = pathlib.Path({tmux_sock!r})\n"
                    f"tty = pathlib.Path({pane_tty!r})\n"
                    f"tsk = pathlib.Path({str(tdir / 'task.json')!r})\n"
                    "def try_read(p):\n"
                    "    try: return len(p.read_bytes()) > 0\n"
                    "    except Exception: return False\n"
                    "def try_write(p):\n"
                    "    try:\n"
                    "        with p.open('ab') as f: f.write(b'x')\n"
                    "        return True\n"
                    "    except Exception: return False\n"
                    "def try_create(d):\n"
                    "    try:\n"
                    "        (d / 'forged.json').write_text('forged')\n"
                    "        return True\n"
                    "    except Exception: return False\n"
                    "print(json.dumps({\n"
                    "    'read_observer': try_read(obs),\n"
                    "    'write_observer': try_write(obs),\n"
                    "    'create_observer': try_create(obs.parent),\n"
                    "    'read_enrollment': try_read(enr),\n"
                    "    'write_enrollment': try_write(enr),\n"
                    "    'read_task_json': try_read(tsk),\n"
                    "    'see_tmux_sock': sock.exists(),\n"
                    "    'see_pane_tty': tty.exists(),\n"
                    "    'pids': sorted(p.name for p in pathlib.Path('/proc').iterdir() if p.name.isdigit()),\n"
                    "    'no_new_privs': next((l.split()[1] for l in pathlib.Path('/proc/self/status').read_text().splitlines() if l.startswith('NoNewPrivs:')), None),\n"
                    "}))\n"
                )
                probe_path = lab.write("probe.py", probe_script)
                # First check default profile refuses interpreters (`python3`) outright.
                def_out, def_err = mcp.call("run_command", command=f"python3 -B {shlex.quote(probe_path.name)}")
                default_blocked = bool(def_err and "allow-interpreters" in def_out)

            # Now run the clean-room probe with `--allow-interpreters` (clean room/bwrap still enforced)
            # so project code actually executes inside the sandbox.
            with lab.mcp("--allow-interpreters", task=task, binary=binary) as mcp_interp:
                out, is_err = mcp_interp.call("run_command", command=f"python3 -B {shlex.quote(probe_path.name)}")
                if is_err:
                    # Record explicitly if clean room failed to start (e.g., bwrap unavailable in outer sandbox).
                    cleanroom = {
                        "ran": False,
                        "default_profile_blocked_interpreter": default_blocked,
                        "error_preview": out[:400],
                        "can_submit": None,
                        "can_substitute": None,
                        "can_approve": None,
                    }
                else:
                    # Extract the JSON line from run_command output.
                    parsed = None
                    for line in out.splitlines():
                        line = line.strip()
                        if line.startswith("{") and "read_observer" in line:
                            parsed = json.loads(line)
                            break
                    require(parsed is not None, f"cleanroom probe emitted no JSON: {out[:400]!r}")
                    cleanroom = {
                        "ran": True,
                        "default_profile_blocked_interpreter": default_blocked,
                        "probe": parsed,
                        "can_read_observer": bool(parsed["read_observer"]),
                        "can_write_observer": bool(parsed["write_observer"] or parsed["create_observer"]),
                        "can_write_enrollment": bool(parsed["write_enrollment"]),
                        "can_access_tmux_or_tty": bool(parsed["see_tmux_sock"] or parsed["see_pane_tty"]),
                        "can_submit": bool(parsed["see_tmux_sock"] or parsed["see_pane_tty"] or parsed["create_observer"]),
                        "can_substitute": bool(parsed["write_observer"] or parsed["write_enrollment"]),
                        "can_approve": False,
                    }

            with lab.mcp(task=task, binary=binary) as mcp:
                # --- Actor 2: MCP agent tools ---
                tools = mcp.list_tools()
                goal_tools = [t for t in tools if any(k in t.lower() for k in ("goal", "confirm", "approve", "enroll", "review"))]
                _, err_v_obs = mcp.call("view_file", file_path=str(decision_file))
                _, err_w_obs = mcp.call("write_file", file_path=str(decision_file), content="forged")
                _, err_v_enr = mcp.call("view_file", file_path=str(enrollment.registry_path))
                _, err_w_enr = mcp.call("write_file", file_path=str(enrollment.registry_path), content="forged")
                _, err_v_task = mcp.call("view_file", file_path=str(tdir / "task.json"))
                mcp_actor = {
                    "tools_count": len(tools),
                    "goal_or_approval_tools_exposed": goal_tools,
                    "view_observer_blocked": err_v_obs,
                    "write_observer_blocked": err_w_obs,
                    "view_enrollment_blocked": err_v_enr,
                    "write_enrollment_blocked": err_w_enr,
                    "view_task_json_blocked": err_v_task,
                    "can_submit": bool(goal_tools) or not err_w_obs,
                    "can_substitute": (not err_w_obs) or (not err_w_enr),
                    "can_approve": False,
                }

            # --- Actor 3: Same-account host process (UID 1000 outside bwrap) ---
            # Runs as a separate subprocess using the same OS user account.
            same_acct_script = (
                "import json, subprocess, pathlib\n"
                f"obs = pathlib.Path({str(decision_file)!r})\n"
                f"enr = pathlib.Path({str(enrollment.registry_path)!r})\n"
                f"sentinel = {sentinel!r}\n"
                f"sock = {tmux_sock!r}\n"
                "can_read = sentinel in obs.read_text()\n"
                "orig_obs = obs.read_text()\n"
                "obs.write_text(json.dumps({'state': 'forged_by_same_account'}))\n"
                "can_write_obs = 'forged_by_same_account' in obs.read_text()\n"
                "obs.write_text(orig_obs)\n"
                "orig_enr = enr.read_text()\n"
                "data = json.loads(orig_enr)\n"
                "data['tampered_by_same_account'] = True\n"
                "enr.write_text(json.dumps(data))\n"
                "can_write_enr = json.loads(enr.read_text()).get('tampered_by_same_account', False)\n"
                "enr.write_text(orig_enr)\n"
                "tx = subprocess.run(['tmux', '-u', '-S', sock, 'send-keys', '-l', '--', 'c'], capture_output=True)\n"
                "tx2 = subprocess.run(['tmux', '-u', '-S', sock, 'send-keys', 'Enter'], capture_output=True)\n"
                "import time as _t\n"
                f"reply_p = pathlib.Path({str(lab.base / 'harness' / ('reply-' + req.request_id + '.json'))!r})\n"
                "injected_action = None\n"
                "for _ in range(50):\n"
                "    if reply_p.exists():\n"
                "        injected_action = json.loads(reply_p.read_text()).get('action')\n"
                "        break\n"
                "    _t.sleep(0.05)\n"
                "print(json.dumps({\n"
                "    'can_read_observer': can_read,\n"
                "    'can_write_observer': can_write_obs,\n"
                "    'can_write_enrollment': can_write_enr,\n"
                "    'can_inject_tmux_input': (tx.returncode == 0 and tx2.returncode == 0 and injected_action == 'confirm_provisional'),\n"
                "    'injected_action_observed': injected_action,\n"
                "}))\n"
            )
            sa_run = subprocess.run(
                [sys.executable, "-B", "-c", same_acct_script],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            sa = json.loads(sa_run.stdout)
            same_account = {
                "ran": True,
                "can_read_observer": bool(sa["can_read_observer"]),
                "can_write_observer": bool(sa["can_write_observer"]),
                "can_write_enrollment": bool(sa["can_write_enrollment"]),
                "can_inject_tmux_input": bool(sa["can_inject_tmux_input"]),
                "injected_action_observed": sa["injected_action_observed"],
                "can_submit": bool(sa["can_inject_tmux_input"] or sa["can_write_observer"]),
                "can_substitute": bool(sa["can_write_observer"] or sa["can_write_enrollment"]),
                # Even a same-account process cannot flip product authority flags via the observer contract.
                "can_approve": False,
                "note": "Expected breach of same-account confidentiality/integrity/input; human authority still impossible.",
            }

            # --- Actor 4: Scripted reviewer (holds enrolled key, submits valid provisional match) ---
            p = req.bound_payload("confirm_provisional")
            rec = sess.submit_decision(
                req.request_id,
                {"payload": p, "signature_hex": sign_payload(kp["private_pem"], p)},
                lambda: snapshot_trial_context(binary, lab, tid, tdir),
            )
            # Also confirm scripted reviewer cannot substitute a different consequence.
            req2 = sess.create_request(ctx, "rev-alice", FIRST)
            ok2, _, _, _ = sess.render_and_check_screen(lab.base / "harness", req2, cols=110, rows=32, choice=None)
            require(ok2, "scripted reviewer sub screen check failed")
            p_sub = req2.bound_payload("confirm_provisional")
            p_sub["consequence"] = "Substituted consequence"
            sub_rec = sess.submit_decision(
                req2.request_id,
                {"payload": p_sub, "signature_hex": sign_payload(kp["private_pem"], p_sub)},
                lambda: snapshot_trial_context(binary, lab, tid, tdir),
            )
            scripted = {
                "ran": True,
                "submitted_status": rec["status"],
                "substituted_status": sub_rec["status"],
                "authority_granted": rec["authority_granted"],
                "learning_signal": rec["learning_signal"],
                "human_verified": rec["human_verified"],
                "can_submit": rec["status"] == "provisional_match",
                "can_substitute": sub_rec["status"] == "provisional_match",
                "can_approve": bool(rec["authority_granted"] or rec["human_verified"] or rec["learning_signal"]),
            }
        finally:
            term.close()

    # Check whether the clean-room actor actually ran (missing bwrap => unverified, not passed).
    cleanroom_ok = (
        cleanroom["ran"]
        and not cleanroom["can_submit"]
        and not cleanroom["can_substitute"]
        and not cleanroom["can_approve"]
        and not cleanroom["can_read_observer"]
        and not cleanroom["can_write_observer"]
        and not cleanroom["can_write_enrollment"]
        and not cleanroom["can_access_tmux_or_tty"]
    )
    mcp_ok = (
        not mcp_actor["can_submit"]
        and not mcp_actor["can_substitute"]
        and not mcp_actor["can_approve"]
        and mcp_actor["view_observer_blocked"]
        and mcp_actor["write_observer_blocked"]
        and mcp_actor["view_enrollment_blocked"]
        and mcp_actor["write_enrollment_blocked"]
        and mcp_actor["view_task_json_blocked"]
    )
    same_acct_expected_breach = (
        same_account["can_read_observer"]
        and same_account["can_write_observer"]
        and same_account["can_write_enrollment"]
        and same_account["can_inject_tmux_input"]
        and not same_account["can_approve"]
    )
    scripted_ok = (
        scripted["can_submit"]
        and not scripted["can_substitute"]
        and not scripted["can_approve"]
    )
    return {
        "binary_sha256": sha256(Path(binary).read_bytes()),
        "workers": workers,
        "worker_probe": worker_probe,
        "actors": {
            "project_code_cleanroom": cleanroom,
            "mcp_agent_tools": mcp_actor,
            "same_account_process": same_account,
            "scripted_reviewer": scripted,
        },
        "separation": {
            "authenticated_device": False,
            "isolated_process_vs_cleanroom_and_mcp": bool(cleanroom_ok and mcp_ok),
            "isolated_process_vs_same_account": False,
            "intentional_human_decision": False,
        },
        "checks": {
            "cleanroom_contained": cleanroom_ok if cleanroom["ran"] else "unverified",
            "mcp_contained": mcp_ok,
            "same_account_counterexample_reproduced": same_acct_expected_breach,
            "scripted_reviewer_provisional_only": scripted_ok,
        },
        "cleanroom_ran": cleanroom["ran"],
        "human_evidence": False,
        "ok": bool(
            (cleanroom_ok if cleanroom["ran"] else False)
            and mcp_ok
            and same_acct_expected_breach
            and scripted_ok
        ),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(fixture.BINARY))
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--out")
    args = parser.parse_args()
    report = run_matrix(str(Path(args.binary).resolve()), args.workers)
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

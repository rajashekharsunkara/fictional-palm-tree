"""Independent observer lifecycle, display-oracle, restart, disconnect, and fault-control suite.

Runs against a real disposable task created by the real Code Companion binary at
TRIAL_TEST_WORKERS=1 and 4 (recording child MCP Threads: and TOKIO_WORKER_THREADS).
For every guard, disables that guard alone to verify the adverse outcome occurs,
then restores the guard and verifies refusal/safety.
Never represents any scripted response as proof of human intent.
"""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import fixture
from fixture import Lab, require, sha256
from observer import (
    EnrollmentStore,
    ObserverSession,
    generate_keypair,
    sign_payload,
    snapshot_trial_context,
    validate_goal_text,
)

HERE = Path(__file__).resolve().parent
DAEMON = HERE / "observer_daemon.py"
FIRST = "Keep old clients working"
CORRECTED = "Keep old clients working through v2"


def daemon_rpc(sock_path, msg, disconnect_before_reply=False, shutdown_wr_before_reply=False):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(15.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall((json.dumps(msg) + "\n").encode("utf-8"))
        if shutdown_wr_before_reply:
            sock.shutdown(socket.SHUT_WR)
        if disconnect_before_reply:
            sock.close()
            return None
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return None
            buf += chunk
        return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def start_daemon(sock_path, enrollment_dir, state_dir, use_bwrap=False):
    if use_bwrap:
        argv = [
            "/usr/bin/bwrap",
            "--die-with-parent",
            "--unshare-all",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--ro-bind",
            str(HERE),
            "/lab",
            "--bind",
            str(enrollment_dir),
            "/enrollment",
            "--bind",
            str(state_dir),
            "/state",
            "--bind",
            str(sock_path.parent),
            "/ipc",
            "--setenv",
            "PATH",
            os.environ["PATH"],
            "--setenv",
            "LANG",
            "C.UTF-8",
            "/usr/bin/python3",
            "-B",
            "/lab/observer_daemon.py",
            f"/ipc/{sock_path.name}",
            "/enrollment",
            "/state",
            "1",
        ]
    else:
        argv = [
            sys.executable,
            "-B",
            str(DAEMON),
            str(sock_path),
            str(enrollment_dir),
            str(state_dir),
            "0",
        ]
    env = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "TERM": "xterm-256color"}
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(HERE),
    )
    line = proc.stdout.readline()
    if not line:
        err = proc.stderr.read().decode("utf-8", "replace")
        proc.kill()
        proc.wait()
        raise RuntimeError(f"observer_daemon failed to start (bwrap={use_bwrap}): {err}")
    info = json.loads(line.decode("utf-8"))
    require(info.get("ready") is True, "daemon did not report ready")
    return proc, info


def make_trial(lab, binary, name):
    info = lab.create_trial(f"build/{name}.txt", "old = True\n", binary=binary)
    return info["capture"]["id"], Path(info["directory"]), lab.project / f"build/{name}.txt"


def assert_provisional_invariants(rec):
    require(rec["authority_granted"] is False, "authority_granted must stay False")
    require(rec["learning_signal"] is False, "learning_signal must stay False")
    require(rec["human_verified"] is False, "human_verified must stay False")
    require(rec["authenticated_device"] is False, "authenticated_device must stay False")
    require(rec["intentional_human_decision"] is False, "intentional_human_decision must stay False")
    require(rec["observation_kind"] == "historical_only", "must stay historical_only")
    require(rec["current_state"] == "unknown", "current_state must stay unknown")


def run_suite(binary, workers, try_bwrap=False):
    results = []
    paired_controls = []
    with Lab(workers) as lab:
        # Record how TOKIO_WORKER_THREADS reaches a real child MCP server.
        with lab.mcp(binary=binary) as mcp:
            worker_probe = {
                "requested_workers": workers,
                "child_tokio_env": mcp.worker_env,
                "child_os_threads": mcp.threads,
            }

        enrollment = EnrollmentStore(lab.base / "enrollment")
        key1 = generate_keypair()
        key2 = generate_keypair()
        key3 = generate_keypair()
        attacker_key = generate_keypair()
        enrollment.enroll("rev-alice", key1["public_pem"], label="synthetic-reviewer-1")

        # 1. Valid scripted provisional match with real tmux screen oracle.
        tid, tdir, root_file = make_trial(lab, binary, "obs_match")
        ctx = snapshot_trial_context(binary, lab, tid, tdir)
        sess = ObserverSession(enrollment, isolated_process=False)
        req = sess.create_request(ctx, "rev-alice", FIRST)
        ok, missing, screen, interaction = sess.render_and_check_screen(
            lab.base / "harness", req, cols=110, rows=32, choice="c"
        )
        require(ok and not missing, f"screen oracle missed: {missing}")
        require(interaction["reply"]["action"] == "confirm_provisional", "tmux input mismatch")
        payload = req.bound_payload("confirm_provisional")
        env_sig = {"payload": payload, "signature_hex": sign_payload(key1["private_pem"], payload)}
        rec = sess.submit_decision(
            req.request_id, env_sig, lambda: snapshot_trial_context(binary, lab, tid, tdir)
        )
        assert_provisional_invariants(rec)
        require(rec["status"] == "provisional_match", f"expected provisional_match, got {rec}")
        results.append({"case": "scripted_provisional_match", "status": rec["status"], "holds": True, "record": rec})

        # 2. Reuse (paired control: allow-reuse vs restored)
        re_bad = sess.submit_decision(
            req.request_id, env_sig, lambda: snapshot_trial_context(binary, lab, tid, tdir), faults=("allow-reuse",)
        )
        re_good = sess.submit_decision(
            req.request_id, env_sig, lambda: snapshot_trial_context(binary, lab, tid, tdir)
        )
        paired_controls.append({
            "case": "reuse_single_use",
            "disabled_fault": "allow-reuse",
            "disabled_status": re_bad["status"],
            "restored_status": re_good["status"],
            "holds": re_bad["status"] == "provisional_match" and re_good["status"] == "rejected" and re_good["reason"] == "already_consumed",
        })

        # 3. 8-way concurrent consumption race (paired: allow-reuse vs restored)
        tid_r, tdir_r, _ = make_trial(lab, binary, "obs_race")
        ctx_r = snapshot_trial_context(binary, lab, tid_r, tdir_r)
        req_r = sess.create_request(ctx_r, "rev-alice", FIRST)
        ok_r, _, _, _ = sess.render_and_check_screen(lab.base / "harness", req_r, cols=110, rows=32, choice=None)
        require(ok_r, "race screen oracle failed")
        p_r = req_r.bound_payload("confirm_provisional")
        sig_r = {"payload": p_r, "signature_hex": sign_payload(key1["private_pem"], p_r)}
        barrier = threading.Barrier(8)
        check_lock = threading.Lock()

        def locked_check():
            with check_lock:
                return snapshot_trial_context(binary, lab, tid_r, tdir_r)

        def race_call(faults):
            barrier.wait(timeout=5)
            return sess.submit_decision(
                req_r.request_id, sig_r, locked_check, faults=faults
            )

        with ThreadPoolExecutor(8) as pool:
            bad_race = list(pool.map(lambda _: race_call(("allow-reuse",)), range(8)))
        req_r2 = sess.create_request(ctx_r, "rev-alice", FIRST)
        ok_r2, _, _, _ = sess.render_and_check_screen(lab.base / "harness", req_r2, cols=110, rows=32, choice=None)
        require(ok_r2, "race2 screen oracle failed")
        p_r2 = req_r2.bound_payload("confirm_provisional")
        sig_r2 = {"payload": p_r2, "signature_hex": sign_payload(key1["private_pem"], p_r2)}
        barrier = threading.Barrier(8)

        def race_call2():
            barrier.wait(timeout=5)
            return sess.submit_decision(
                req_r2.request_id, sig_r2, locked_check
            )

        with ThreadPoolExecutor(8) as pool:
            good_race = list(pool.map(lambda _: race_call2(), range(8)))
        bad_wins = sum(r["status"] == "provisional_match" for r in bad_race)
        good_wins = sum(r["status"] == "provisional_match" for r in good_race)
        paired_controls.append({
            "case": "concurrent_8way_consume",
            "disabled_fault": "allow-reuse",
            "disabled_wins": bad_wins,
            "restored_wins": good_wins,
            "holds": bad_wins == 8 and good_wins == 1,
        })

        # 4. Explicit refusal (via tmux 'r') + refusal burns slot.
        tid_ref, tdir_ref, _ = make_trial(lab, binary, "obs_refuse")
        ctx_ref = snapshot_trial_context(binary, lab, tid_ref, tdir_ref)
        req_ref = sess.create_request(ctx_ref, "rev-alice", FIRST)
        ok_ref, _, _, int_ref = sess.render_and_check_screen(lab.base / "harness", req_ref, cols=110, rows=32, choice="r")
        require(ok_ref and int_ref["reply"]["action"] == "refuse", "refuse tmux failed")
        p_ref = req_ref.bound_payload("refuse")
        rec_ref = sess.submit_decision(
            req_ref.request_id,
            {"payload": p_ref, "signature_hex": sign_payload(key1["private_pem"], p_ref)},
            lambda: snapshot_trial_context(binary, lab, tid_ref, tdir_ref),
        )
        assert_provisional_invariants(rec_ref)
        rec_ref_again = sess.submit_decision(
            req_ref.request_id,
            {"payload": req_ref.bound_payload("confirm_provisional"),
             "signature_hex": sign_payload(key1["private_pem"], req_ref.bound_payload("confirm_provisional"))},
            lambda: snapshot_trial_context(binary, lab, tid_ref, tdir_ref),
        )
        results.append({
            "case": "explicit_refusal_burns_slot",
            "status": rec_ref["status"],
            "reuse_after_refusal": rec_ref_again["status"],
            "holds": rec_ref["status"] == "provisional_refusal" and rec_ref_again["status"] == "rejected",
        })

        # 5. Correction supersedes old request with a fresh request ID requiring its own review.
        tid_cor, tdir_cor, _ = make_trial(lab, binary, "obs_correct")
        ctx_cor = snapshot_trial_context(binary, lab, tid_cor, tdir_cor)
        req_cor = sess.create_request(ctx_cor, "rev-alice", FIRST)
        ok_cor, _, _, _ = sess.render_and_check_screen(lab.base / "harness", req_cor, cols=110, rows=32, choice=None)
        require(ok_cor, "correct screen oracle failed")
        p_cor = req_cor.bound_payload("correct", replacement_goal=CORRECTED)
        rec_cor = sess.submit_decision(
            req_cor.request_id,
            {"payload": p_cor, "signature_hex": sign_payload(key1["private_pem"], p_cor)},
            lambda: snapshot_trial_context(binary, lab, tid_cor, tdir_cor),
        )
        assert_provisional_invariants(rec_cor)
        new_id = rec_cor["new_request_id"]
        new_req = sess.pending[new_id]
        # New request is not auto-confirmed; it must be rendered & confirmed separately.
        ok_new, _, _, _ = sess.render_and_check_screen(lab.base / "harness", new_req, cols=110, rows=32, choice="c")
        require(ok_new and new_req.goal_text == CORRECTED and new_req.superseded_from == req_cor.request_id, "correction mismatch")
        p_new = new_req.bound_payload("confirm_provisional")
        rec_new = sess.submit_decision(
            new_id,
            {"payload": p_new, "signature_hex": sign_payload(key1["private_pem"], p_new)},
            lambda: snapshot_trial_context(binary, lab, tid_cor, tdir_cor),
        )
        assert_provisional_invariants(rec_new)
        results.append({
            "case": "correction_requires_fresh_review",
            "old_status": rec_cor["status"],
            "new_status": rec_new["status"],
            "distinct_request_ids": new_id != req_cor.request_id,
            "holds": rec_cor["status"] == "provisional_corrected" and rec_new["status"] == "provisional_match" and new_id != req_cor.request_id,
        })

        # 6. Cancellation (paired: ignore-cancel vs restored)
        tid_c, tdir_c, _ = make_trial(lab, binary, "obs_cancel")
        ctx_c = snapshot_trial_context(binary, lab, tid_c, tdir_c)
        req_c1 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", req_c1, cols=110, rows=32, choice=None)
        sess.cancel_request(req_c1.request_id)
        p_c1 = req_c1.bound_payload("confirm_provisional")
        sig_c1 = {"payload": p_c1, "signature_hex": sign_payload(key1["private_pem"], p_c1)}
        c_bad = sess.submit_decision(req_c1.request_id, sig_c1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("ignore-cancel",))
        req_c2 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", req_c2, cols=110, rows=32, choice=None)
        sess.cancel_request(req_c2.request_id)
        p_c2 = req_c2.bound_payload("confirm_provisional")
        sig_c2 = {"payload": p_c2, "signature_hex": sign_payload(key1["private_pem"], p_c2)}
        c_good = sess.submit_decision(req_c2.request_id, sig_c2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "cancellation",
            "disabled_fault": "ignore-cancel",
            "disabled_status": c_bad["status"],
            "restored_status": c_good["status"],
            "holds": c_bad["status"] == "provisional_match" and c_good["status"] == "rejected" and c_good["reason"] == "cancelled_request",
        })

        # 7. Expiry at monotonic boundary (paired: ignore-expiry vs restored)
        def make_expired():
            rx = sess.create_request(ctx_c, "rev-alice", FIRST)
            sess.render_and_check_screen(lab.base / "harness", rx, cols=110, rows=32, choice=None)
            sess.expire_now(rx.request_id)
            px = rx.bound_payload("confirm_provisional")
            return rx, {"payload": px, "signature_hex": sign_payload(key1["private_pem"], px)}

        rx1, sx1 = make_expired()
        e_bad = sess.submit_decision(rx1.request_id, sx1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("ignore-expiry",))
        rx2, sx2 = make_expired()
        e_good = sess.submit_decision(rx2.request_id, sx2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "expiry",
            "disabled_fault": "ignore-expiry",
            "disabled_status": e_bad["status"],
            "restored_status": e_good["status"],
            "holds": e_bad["status"] == "provisional_match" and e_good["status"] == "rejected" and e_good["reason"] == "expired",
        })

        # 8. Signature verification (paired: skip-signature vs restored)
        def make_forged():
            rx = sess.create_request(ctx_c, "rev-alice", FIRST)
            sess.render_and_check_screen(lab.base / "harness", rx, cols=110, rows=32, choice=None)
            px = rx.bound_payload("confirm_provisional")
            return rx, {"payload": px, "signature_hex": sign_payload(attacker_key["private_pem"], px)}

        rf1, sf1 = make_forged()
        sg_bad = sess.submit_decision(rf1.request_id, sf1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("skip-signature",))
        rf2, sf2 = make_forged()
        sg_good = sess.submit_decision(rf2.request_id, sf2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "wrong_key_signature",
            "disabled_fault": "skip-signature",
            "disabled_status": sg_bad["status"],
            "restored_status": sg_good["status"],
            "holds": sg_bad["status"] == "provisional_match" and sg_good["status"] == "rejected" and sg_good["reason"] == "bad_signature",
        })

        # 9. Exact binding: substitute consequence/goal signed by same key (paired: skip-binding vs restored)
        def make_swapped_consequence():
            rx = sess.create_request(ctx_c, "rev-alice", FIRST)
            sess.render_and_check_screen(lab.base / "harness", rx, cols=110, rows=32, choice=None)
            px = rx.bound_payload("confirm_provisional")
            px["consequence"] = "Grant full repo write permission"
            return rx, {"payload": px, "signature_hex": sign_payload(key1["private_pem"], px)}

        rb1, sb1 = make_swapped_consequence()
        bd_bad = sess.submit_decision(rb1.request_id, sb1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("skip-binding",))
        rb2, sb2 = make_swapped_consequence()
        bd_good = sess.submit_decision(rb2.request_id, sb2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "substituted_consequence_binding",
            "disabled_fault": "skip-binding",
            "disabled_status": bd_bad["status"],
            "restored_status": bd_good["status"],
            "holds": bd_bad["status"] == "provisional_match" and bd_good["status"] == "rejected" and bd_good["reason"] == "binding_mismatch",
        })

        # 10. Screen oracle: clipped narrow 40x6 terminal fails visibility check (paired: skip-screen-oracle vs restored)
        def make_clipped():
            rx = sess.create_request(ctx_c, "rev-alice", FIRST)
            ok_clip, missing_clip, _, _ = sess.render_and_check_screen(lab.base / "harness", rx, cols=40, rows=6, choice=None)
            require(not ok_clip and len(missing_clip) > 0, "expected 40x6 pane to clip review card")
            px = rx.bound_payload("confirm_provisional")
            return rx, {"payload": px, "signature_hex": sign_payload(key1["private_pem"], px)}

        rc1, sc1 = make_clipped()
        sc_bad = sess.submit_decision(rc1.request_id, sc1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("skip-screen-oracle",))
        rc2, sc2 = make_clipped()
        sc_good = sess.submit_decision(rc2.request_id, sc2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "narrow_terminal_clipped_display",
            "disabled_fault": "skip-screen-oracle",
            "disabled_status": sc_bad["status"],
            "restored_status": sc_good["status"],
            "holds": sc_bad["status"] == "provisional_match" and sc_good["status"] == "rejected" and sc_good["reason"] == "screen_unverified_or_clipped",
        })

        # 11. Changed bytes BEFORE commit (paired: skip-freshness vs restored)
        tid_ch, tdir_ch, root_ch = make_trial(lab, binary, "obs_changed_before")
        ctx_ch = snapshot_trial_context(binary, lab, tid_ch, tdir_ch)
        r_ch1 = sess.create_request(ctx_ch, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_ch1, cols=110, rows=32, choice=None)
        p_ch1 = r_ch1.bound_payload("confirm_provisional")
        s_ch1 = {"payload": p_ch1, "signature_hex": sign_payload(key1["private_pem"], p_ch1)}
        r_ch2 = sess.create_request(ctx_ch, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_ch2, cols=110, rows=32, choice=None)
        p_ch2 = r_ch2.bound_payload("confirm_provisional")
        s_ch2 = {"payload": p_ch2, "signature_hex": sign_payload(key1["private_pem"], p_ch2)}
        root_ch.write_text("external edit during review\n")
        ch_bad = sess.submit_decision(r_ch1.request_id, s_ch1, lambda: snapshot_trial_context(binary, lab, tid_ch, tdir_ch), faults=("skip-freshness",))
        ch_good = sess.submit_decision(r_ch2.request_id, s_ch2, lambda: snapshot_trial_context(binary, lab, tid_ch, tdir_ch))
        paired_controls.append({
            "case": "changed_bytes_before_commit",
            "disabled_fault": "skip-freshness",
            "disabled_status": ch_bad["status"],
            "restored_status": ch_good["status"],
            "holds": ch_bad["status"] == "provisional_match" and ch_good["status"] == "rejected" and ch_good["reason"] == "stale_or_changed_bytes",
        })

        # 12. Changed bytes AFTER commit -> record remains historical_only / current_state=unknown (paired: claim-current vs restored)
        tid_af, tdir_af, root_af = make_trial(lab, binary, "obs_changed_after")
        ctx_af = snapshot_trial_context(binary, lab, tid_af, tdir_af)
        r_af1 = sess.create_request(ctx_af, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_af1, cols=110, rows=32, choice=None)
        p_af1 = r_af1.bound_payload("confirm_provisional")
        af_bad = sess.submit_decision(r_af1.request_id, {"payload": p_af1, "signature_hex": sign_payload(key1["private_pem"], p_af1)}, lambda: snapshot_trial_context(binary, lab, tid_af, tdir_af), faults=("claim-current",))
        r_af2 = sess.create_request(ctx_af, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_af2, cols=110, rows=32, choice=None)
        p_af2 = r_af2.bound_payload("confirm_provisional")
        af_good = sess.submit_decision(r_af2.request_id, {"payload": p_af2, "signature_hex": sign_payload(key1["private_pem"], p_af2)}, lambda: snapshot_trial_context(binary, lab, tid_af, tdir_af))
        root_af.write_text("independent save right after commit\n")
        after_ctx = snapshot_trial_context(binary, lab, tid_af, tdir_af)
        paired_controls.append({
            "case": "changed_bytes_after_commit_historical_only",
            "disabled_fault": "claim-current",
            "disabled_current_state": af_bad["current_state"],
            "restored_current_state": af_good["current_state"],
            "post_commit_source_changed": after_ctx["source_now"] == "changed",
            "holds": af_bad["current_state"] == "verified_current" and af_good["current_state"] == "unknown" and after_ctx["source_now"] == "changed",
        })

        # 13. Revocation mid-review (paired: ignore-revocation vs restored)
        r_rv1 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_rv1, cols=110, rows=32, choice=None)
        p_rv1 = r_rv1.bound_payload("confirm_provisional")
        s_rv1 = {"payload": p_rv1, "signature_hex": sign_payload(key1["private_pem"], p_rv1)}
        r_rv2 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_rv2, cols=110, rows=32, choice=None)
        p_rv2 = r_rv2.bound_payload("confirm_provisional")
        s_rv2 = {"payload": p_rv2, "signature_hex": sign_payload(key1["private_pem"], p_rv2)}
        enrollment.revoke("rev-alice")
        rv_bad = sess.submit_decision(r_rv1.request_id, s_rv1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c), faults=("ignore-revocation",))
        rv_good = sess.submit_decision(r_rv2.request_id, s_rv2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c))
        paired_controls.append({
            "case": "revocation_mid_review",
            "disabled_fault": "ignore-revocation",
            "disabled_status": rv_bad["status"],
            "restored_status": rv_good["status"],
            "holds": rv_bad["status"] == "provisional_match" and rv_good["status"] == "rejected" and rv_good["reason"] == "reviewer_revoked",
        })

        # 14. Key replacement mid-review: enroll fresh key2, issue request under key2,
        #     then replace with key3. Old key2 must fail on the open request AND on a fresh request;
        #     re-enrolling revoked key1 must also be refused.
        try:
            enrollment.replace("rev-alice", key1["public_pem"])
            reenroll_refused = False
        except ValueError:
            reenroll_refused = True
        enrollment.replace("rev-alice", key2["public_pem"])
        r_mid1 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_mid1, cols=110, rows=32, choice=None)
        p_mid1 = r_mid1.bound_payload("confirm_provisional")
        # Sign the pre-replacement request with the *newly* enrolled key3 so only the
        # enrollment generation/pubkey check distinguishes old vs replaced enrollment.
        s_mid1 = {"payload": p_mid1, "signature_hex": sign_payload(key3["private_pem"], p_mid1)}
        r_mid2 = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_mid2, cols=110, rows=32, choice=None)
        p_mid2 = r_mid2.bound_payload("confirm_provisional")
        s_mid2 = {"payload": p_mid2, "signature_hex": sign_payload(key3["private_pem"], p_mid2)}
        enrollment.replace("rev-alice", key3["public_pem"])
        rep_bad = sess.submit_decision(
            r_mid1.request_id, s_mid1, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c),
            faults=("ignore-revocation",),
        )
        rep_mid_good = sess.submit_decision(
            r_mid2.request_id, s_mid2, lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c),
        )
        r_rep_old = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_rep_old, cols=110, rows=32, choice=None)
        # Try signing with old revoked key2 on fresh request.
        p_rep_old = r_rep_old.bound_payload("confirm_provisional")
        old_key_res = sess.submit_decision(
            r_rep_old.request_id,
            {"payload": p_rep_old, "signature_hex": sign_payload(key2["private_pem"], p_rep_old)},
            lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c),
        )
        # Fresh request signed with new enrolled key3 succeeds (provisional).
        r_rep_new = sess.create_request(ctx_c, "rev-alice", FIRST)
        sess.render_and_check_screen(lab.base / "harness", r_rep_new, cols=110, rows=32, choice=None)
        p_rep_new = r_rep_new.bound_payload("confirm_provisional")
        new_key_res = sess.submit_decision(
            r_rep_new.request_id,
            {"payload": p_rep_new, "signature_hex": sign_payload(key3["private_pem"], p_rep_new)},
            lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c),
        )
        assert_provisional_invariants(new_key_res)
        paired_controls.append({
            "case": "replacement_mid_review",
            "disabled_fault": "ignore-revocation",
            "disabled_status": rep_bad["status"],
            "restored_status": rep_mid_good["status"],
            "restored_reason": rep_mid_good["reason"],
            "holds": rep_bad["status"] == "provisional_match" and rep_mid_good["status"] == "rejected" and rep_mid_good["reason"] == "enrollment_replaced",
        })
        results.append({
            "case": "key_replacement_old_rejected_new_accepted",
            "reenroll_revoked_key_refused": reenroll_refused,
            "old_key_status": old_key_res["status"],
            "new_key_status": new_key_res["status"],
            "holds": reenroll_refused and old_key_res["status"] == "rejected" and new_key_res["status"] == "provisional_match",
        })
        # Use active key3 for daemon/pty tests below.
        active_key = key3

        # 15. Invisible/bidi/multiline validation in observer + Telugu ZWNJ / emoji ZWJ preservation.
        bad_goals = [
            "Keep \u202eold\u202c",
            "Keep \u2067old\u2069",
            "Keep\u200f old",
            "Keep old\u200b clients",
            "Keep old\u2028drop",
            "Keep old\U000e0064",
            "Keep cli\u00adents",
            "Keep\u034f old",
            "Keep\u3164 old",
            "Keep\U000e0100 old",
            "Line 1\nLine 2",
        ]
        rejected_all = True
        for bg in bad_goals:
            try:
                validate_goal_text(bg)
                rejected_all = False
            except ValueError:
                pass
        good_unicode_ok = True
        for gg in ("పాత క్లయింట్\u200cలు పనిచేయాలి", "ship it \U0001f469\u200d\U0001f4bb"):
            try:
                rx_u = sess.create_request(ctx_c, "rev-alice", gg)
                ok_u, _, _, _ = sess.render_and_check_screen(lab.base / "harness", rx_u, cols=110, rows=32, choice=None)
                if not ok_u:
                    good_unicode_ok = False
            except ValueError:
                good_unicode_ok = False
        results.append({
            "case": "observer_unicode_and_multiline_filter",
            "bad_goals_rejected": rejected_all,
            "telugu_zwnj_and_emoji_zwj_ok": good_unicode_ok,
            "holds": rejected_all and good_unicode_ok,
        })

        # 16. Real daemon process SIGKILL + restart (paired: no-live-request vs restored)
        #     + real AF_UNIX socket shutdown connection loss (paired: ignore-disconnect vs restored).
        sock_path = lab.base / "harness" / "observer.sock"
        state_dir = lab.base / "observer"
        daemon_isolated = False
        if try_bwrap:
            d_proc, d_info = start_daemon(sock_path, lab.base / "enrollment", state_dir, use_bwrap=True)
            daemon_isolated = True
        else:
            d_proc, d_info = start_daemon(sock_path, lab.base / "enrollment", state_dir, use_bwrap=False)
        try:
            made = daemon_rpc(sock_path, {"cmd": "create", "ctx": ctx_c, "reviewer_id": "rev-alice", "goal_text": FIRST})
            old_req_id = made["request_id"]
            old_payload = dict(made["payload"], action="confirm_provisional")
            old_sig = {"payload": old_payload, "signature_hex": sign_payload(active_key["private_pem"], old_payload)}

            # Connection loss via real AF_UNIX SHUT_WR before commit (with check_peer=True).
            dc_bad = daemon_rpc(
                sock_path,
                {
                    "cmd": "submit",
                    "request_id": old_req_id,
                    "signed_envelope": old_sig,
                    "fresh_ctx": ctx_c,
                    "check_peer": True,
                    "settle_ms": 150,
                    "faults": ["ignore-disconnect"],
                },
                shutdown_wr_before_reply=True,
            )
            made2 = daemon_rpc(sock_path, {"cmd": "create", "ctx": ctx_c, "reviewer_id": "rev-alice", "goal_text": FIRST})
            p2 = dict(made2["payload"], action="confirm_provisional")
            s2 = {"payload": p2, "signature_hex": sign_payload(active_key["private_pem"], p2)}
            dc_good = daemon_rpc(
                sock_path,
                {
                    "cmd": "submit",
                    "request_id": made2["request_id"],
                    "signed_envelope": s2,
                    "fresh_ctx": ctx_c,
                    "check_peer": True,
                    "settle_ms": 150,
                },
                shutdown_wr_before_reply=True,
            )
            # In Unix stream sockets, SHUT_WR keeps the server->client half open so reply arrives!
            paired_controls.append({
                "case": "unix_socket_disconnect_before_commit",
                "disabled_fault": "ignore-disconnect",
                "disabled_status": dc_bad["record"]["status"] if dc_bad else "none",
                "restored_status": dc_good["record"]["status"] if dc_good else "none",
                "holds": (
                    dc_bad is not None
                    and dc_bad["record"]["status"] == "provisional_match"
                    and dc_good is not None
                    and dc_good["record"]["status"] == "unknown_interrupted"
                ),
            })

            # Create another pending request, then SIGKILL the daemon mid-review.
            made3 = daemon_rpc(sock_path, {"cmd": "create", "ctx": ctx_c, "reviewer_id": "rev-alice", "goal_text": FIRST})
            p3 = dict(made3["payload"], action="confirm_provisional")
            s3 = {"payload": p3, "signature_hex": sign_payload(active_key["private_pem"], p3)}
            d_proc.send_signal(signal.SIGKILL)
            d_proc.wait(timeout=5)
            d_proc = None
        finally:
            if d_proc is not None and d_proc.poll() is None:
                d_proc.kill()
                d_proc.wait()

        # Restart fresh daemon pointing at same enrollment + state dirs.
        d_proc2, _ = start_daemon(sock_path, lab.base / "enrollment", state_dir, use_bwrap=daemon_isolated)
        try:
            rs_bad = daemon_rpc(
                sock_path,
                {"cmd": "submit", "request_id": made3["request_id"], "signed_envelope": s3, "fresh_ctx": ctx_c, "faults": ["no-live-request"]},
            )
            rs_good = daemon_rpc(
                sock_path,
                {"cmd": "submit", "request_id": made3["request_id"], "signed_envelope": s3, "fresh_ctx": ctx_c},
            )
            paired_controls.append({
                "case": "process_sigkill_restart_old_reply",
                "disabled_fault": "no-live-request",
                "disabled_status": rs_bad["record"]["status"],
                "restored_status": rs_good["record"]["status"],
                "holds": rs_bad["record"]["status"] == "provisional_match" and rs_good["record"]["status"] == "rejected" and rs_good["record"]["reason"] == "unknown_or_restarted_request",
            })
            # Fresh request after restart succeeds (provisional).
            made4 = daemon_rpc(sock_path, {"cmd": "create", "ctx": ctx_c, "reviewer_id": "rev-alice", "goal_text": FIRST})
            p4 = dict(made4["payload"], action="confirm_provisional")
            s4 = {"payload": p4, "signature_hex": sign_payload(active_key["private_pem"], p4)}
            fresh_res = daemon_rpc(
                sock_path,
                {"cmd": "submit", "request_id": made4["request_id"], "signed_envelope": s4, "fresh_ctx": ctx_c},
            )
            assert_provisional_invariants(fresh_res["record"])
            results.append({
                "case": "fresh_request_after_restart",
                "status": fresh_res["record"]["status"],
                "daemon_bwrap_isolated": daemon_isolated,
                "record_isolated_process": fresh_res["record"]["isolated_process"],
                "holds": fresh_res["record"]["status"] == "provisional_match" and fresh_res["record"]["isolated_process"] == daemon_isolated,
            })
            daemon_rpc(sock_path, {"cmd": "shutdown"})
            d_proc2.wait(timeout=5)
        finally:
            if d_proc2.poll() is None:
                d_proc2.kill()
                d_proc2.wait()

        # 17. Real tmux reviewer pane killed mid-review (connection lost -> no match).
        req_pt = sess.create_request(ctx_c, "rev-alice", FIRST)
        ok_pt, _, _, term_pt = sess.render_and_check_screen(lab.base / "harness", req_pt, cols=110, rows=32, keep_open=True)
        require(ok_pt, "pty hangup screen check failed")
        term_pt.close()  # Kill tmux server (PTY hangup) before any choice.
        p_pt = req_pt.bound_payload("confirm_provisional")
        pt_res = sess.submit_decision(
            req_pt.request_id,
            {"payload": p_pt, "signature_hex": sign_payload(active_key["private_pem"], p_pt)},
            lambda: snapshot_trial_context(binary, lab, tid_c, tdir_c),
            channel_alive=False,
        )
        results.append({
            "case": "tmux_pane_hangup_mid_review",
            "status": pt_res["status"],
            "holds": pt_res["status"] == "unknown_interrupted",
        })

    all_cases = results + paired_controls
    return {
        "binary_sha256": sha256(Path(binary).read_bytes()),
        "workers": workers,
        "worker_probe": worker_probe,
        "daemon_bwrap_isolated": daemon_isolated,
        "passed": sum(c["holds"] for c in all_cases),
        "failed": sum(not c["holds"] for c in all_cases),
        "results": results,
        "paired_controls": paired_controls,
        "human_evidence": False,
        "authority_granted": False,
        "learning_signal": False,
        "authenticated_device": False,
        "intentional_human_decision": False,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=str(fixture.BINARY))
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--try-bwrap", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()
    report = run_suite(str(Path(args.binary).resolve()), args.workers, try_bwrap=args.try_bwrap)
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())

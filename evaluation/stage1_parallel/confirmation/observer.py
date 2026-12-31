"""Lab-only independent observer prototype for one selected real Linux task.

NOT shipped product code. Separates trusted enrollment from in-memory request handling,
binds exact requested goal + visible consequences to root, task, revision, baseline,
snapshot, fresh request ID, and enrolled reviewer identity, renders through a real tmux
terminal emulator oracle, and marks every result provisional with zero authority,
zero learning signal, and human_verified=False.
"""

import base64
import json
import os
import subprocess
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from fixture import sha256
from term import Terminal

HERE = Path(__file__).resolve().parent
ED25519_HELPER = HERE / "ed25519_helper.cjs"
REVIEWER_PANE = HERE / "reviewer_pane.py"

# Same Unicode invisible/direction/filler/IVS filter as candidate goal.rs (keeps ZWNJ/ZWJ).
HIDDEN_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180E, 0x180E),
    (0x200B, 0x200B),
    (0x200E, 0x200F),
    (0x2028, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0x3164, 0x3164),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF9, 0xFFFB),
    (0xE0000, 0xE007F),
    (0xE0100, 0xE01EF),
)


def hides_text(ch):
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in HIDDEN_RANGES)


def validate_goal_text(text):
    if not isinstance(text, str):
        raise ValueError("goal must be text")
    raw = text.encode("utf-8")
    if not raw or len(raw) > 512:
        raise ValueError("goal length out of bounds")
    if not text.strip():
        raise ValueError("blank goal")
    if any(ch in ("\n", "\r") or unicodedata.category(ch) == "Cc" for ch in text):
        raise ValueError("control character or newline in goal")
    if any(hides_text(ch) for ch in text):
        raise ValueError("hidden or direction-changing character in goal")
    return text.strip()


def _node_crypto(request):
    proc = subprocess.run(
        ["/usr/bin/node", str(ED25519_HELPER)],
        input=json.dumps(request).encode("utf-8"),
        capture_output=True,
        timeout=15,
        check=True,
    )
    return json.loads(proc.stdout.decode("utf-8"))


def generate_keypair():
    return _node_crypto({"op": "keygen"})


def canonical_bytes(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_payload(private_pem, payload):
    data_b64 = base64.b64encode(canonical_bytes(payload)).decode("ascii")
    return _node_crypto({"op": "sign", "private_pem": private_pem, "data_b64": data_b64})["signature_hex"]


def verify_payload(public_pem, payload, signature_hex):
    if not isinstance(signature_hex, str) or not signature_hex:
        return False
    data_b64 = base64.b64encode(canonical_bytes(payload)).decode("ascii")
    return bool(
        _node_crypto(
            {
                "op": "verify",
                "public_pem": public_pem,
                "data_b64": data_b64,
                "signature_hex": signature_hex,
            }
        )["ok"]
    )


def _atomic_write_json(path, obj):
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        data = (json.dumps(obj, indent=1, sort_keys=True) + "\n").encode("utf-8")
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class EnrollmentStore:
    """Trusted reviewer enrollment store, kept separate from runtime request handling."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.registry_path = self.dir / "registry.json"

    def _load(self):
        if not self.registry_path.exists():
            return {"version": 1, "reviewers": {}}
        return json.loads(self.registry_path.read_text(encoding="utf-8"))

    def enroll(self, reviewer_id, public_pem, label="lab-reviewer"):
        data = self._load()
        prev = data["reviewers"].get(reviewer_id)
        if prev is not None:
            raise ValueError("reviewer already enrolled; use replace()")
        pub_sha = sha256(public_pem.encode("utf-8"))
        data["reviewers"][reviewer_id] = {
            "reviewer_id": reviewer_id,
            "generation": 1,
            "revoked": False,
            "public_pem": public_pem,
            "pub_sha256": pub_sha,
            "revoked_keys": [],
            "label": label,
        }
        _atomic_write_json(self.registry_path, data)
        return dict(data["reviewers"][reviewer_id])

    def revoke(self, reviewer_id):
        data = self._load()
        rec = data["reviewers"][reviewer_id]
        rec["revoked"] = True
        rec["generation"] += 1
        rec["revoked_keys"].append(rec["pub_sha256"])
        _atomic_write_json(self.registry_path, data)
        return dict(rec)

    def replace(self, reviewer_id, new_public_pem):
        data = self._load()
        rec = data["reviewers"][reviewer_id]
        new_sha = sha256(new_public_pem.encode("utf-8"))
        old_sha = rec["pub_sha256"]
        if new_sha in rec["revoked_keys"] or new_sha == old_sha:
            raise ValueError("cannot re-enroll a revoked or current key")
        if old_sha not in rec["revoked_keys"]:
            rec["revoked_keys"].append(old_sha)
        rec["public_pem"] = new_public_pem
        rec["pub_sha256"] = new_sha
        rec["revoked"] = False
        rec["generation"] += 1
        _atomic_write_json(self.registry_path, data)
        return dict(rec)

    def lookup(self, reviewer_id):
        data = self._load()
        rec = data["reviewers"].get(reviewer_id)
        if rec is None:
            raise KeyError("reviewer not enrolled")
        return dict(rec)


def snapshot_trial_context(binary, lab, trial_id, trial_dir):
    """Read real context from the Code Companion binary and trial state."""
    task_json = json.loads((Path(trial_dir) / "task.json").read_text(encoding="utf-8"))
    capture = json.loads((Path(trial_dir) / "capture.json").read_text(encoding="utf-8"))
    status = lab.cli("trial", "status", trial_id, "--root", lab.project, binary=binary)
    work_file = Path(trial_dir) / "work" / Path(capture["output"]).name
    orig_file = Path(trial_dir) / "original"
    root_file = lab.project / capture["output"]
    return {
        "root_key": task_json["task"]["source"]["workspace"],
        "task_id": capture["id"],
        "revision": task_json["task"]["revision"],
        "output_name": capture["output"],
        "baseline_sha256": sha256(orig_file.read_bytes()),
        "snapshot_sha256": sha256(work_file.read_bytes()),
        "root_file_sha256": sha256(root_file.read_bytes()) if root_file.exists() else None,
        "source_now": status["source_now"],
    }


def make_consequence(ctx):
    return (
        f"Record provisional note on {ctx['output_name']} (rev {ctx['revision']}); "
        f"no edit, no permission, no learning"
    )


@dataclass
class PendingRequest:
    request_id: str
    nonce: str
    root_key: str
    task_id: str
    revision: int
    output_name: str
    baseline_sha256: str
    snapshot_sha256: str
    reviewer_id: str
    enrollment_generation: int
    reviewer_pubkey_sha256: str
    goal_text: str
    consequence: str
    deadline_mono: float
    isolated_process: bool
    superseded_from: str = None
    consumed: bool = False
    cancelled: bool = False
    rendered_screen_verified: bool = False
    rendered_screen_sha256: str = None
    extra_meta: dict = field(default_factory=dict)

    def bound_payload(self, action, replacement_goal=None):
        payload = {
            "request_id": self.request_id,
            "nonce": self.nonce,
            "root_key": self.root_key,
            "task_id": self.task_id,
            "revision": self.revision,
            "output_name": self.output_name,
            "baseline_sha256": self.baseline_sha256,
            "snapshot_sha256": self.snapshot_sha256,
            "reviewer_id": self.reviewer_id,
            "enrollment_generation": self.enrollment_generation,
            "reviewer_pubkey_sha256": self.reviewer_pubkey_sha256,
            "goal_text": self.goal_text,
            "consequence": self.consequence,
            "action": action,
        }
        if replacement_goal is not None:
            payload["replacement_goal"] = replacement_goal
        return payload


def _base_record(status, req=None, reason=None, fault_mode=False, extra=None):
    # Never grant authority, never emit a learning signal, never claim human intent.
    rec = {
        "status": status,
        "reason": reason,
        "request_id": req.request_id if req else None,
        "task_id": req.task_id if req else None,
        "revision": req.revision if req else None,
        "root_key": req.root_key if req else None,
        "baseline_sha256": req.baseline_sha256 if req else None,
        "snapshot_sha256": req.snapshot_sha256 if req else None,
        "reviewer_id": req.reviewer_id if req else None,
        "enrollment_generation": req.enrollment_generation if req else None,
        "goal_sha256": sha256(req.goal_text.encode("utf-8")) if req else None,
        "rendered_screen_sha256": req.rendered_screen_sha256 if req else None,
        "authority_granted": False,
        "learning_signal": False,
        "human_verified": False,
        "authenticated_device": False,
        "isolated_process": bool(req.isolated_process) if req else False,
        "intentional_human_decision": False,
        "observation_kind": "historical_only",
        "current_state": "unknown",
        "fault_mode": bool(fault_mode),
    }
    if extra:
        rec.update(extra)
    return rec


def verify_screen_cells(screen, req):
    """Independent oracle check over visible cells captured by `tmux capture-pane -p`."""
    flat = screen.replace("\n", "")
    # Require every bound field, exact goal, exact consequence, and provisional banner visible.
    needed_exact = [
        "PROVISIONAL REVIEW",
        "NO AUTHORITY",
        "NO LEARNING",
        "HUMAN UNVERIFIED",
        req.request_id,
        req.task_id,
        req.root_key,
        req.output_name,
        req.baseline_sha256,
        req.snapshot_sha256,
        req.reviewer_id,
        f"gen {req.enrollment_generation}",
        req.reviewer_pubkey_sha256,
        req.goal_text,
        req.consequence,
    ]
    missing = [item for item in needed_exact if item not in flat]
    return len(missing) == 0, missing


class ObserverSession:
    """In-memory single-use request handler. Restart discards all pending requests."""

    def __init__(self, enrollment_store, isolated_process=False):
        self.enrollment = enrollment_store
        self.isolated_process = isolated_process
        self._lock = threading.Lock()
        self.pending = {}
        self.records = []

    def create_request(self, ctx, reviewer_id, goal_text, ttl_seconds=60.0, superseded_from=None):
        clean_goal = validate_goal_text(goal_text)
        if ctx["source_now"] != "same_selected_state":
            raise ValueError(f"source not fresh: {ctx['source_now']}")
        if ctx["root_file_sha256"] != ctx["baseline_sha256"]:
            raise ValueError("root file differs from baseline")
        enrolled = self.enrollment.lookup(reviewer_id)
        if enrolled["revoked"]:
            raise ValueError("reviewer is revoked")
        req = PendingRequest(
            request_id=str(uuid.uuid4()),
            nonce=os.urandom(16).hex(),
            root_key=ctx["root_key"],
            task_id=ctx["task_id"],
            revision=ctx["revision"],
            output_name=ctx["output_name"],
            baseline_sha256=ctx["baseline_sha256"],
            snapshot_sha256=ctx["snapshot_sha256"],
            reviewer_id=reviewer_id,
            enrollment_generation=enrolled["generation"],
            reviewer_pubkey_sha256=enrolled["pub_sha256"],
            goal_text=clean_goal,
            consequence=make_consequence(ctx),
            deadline_mono=time.monotonic() + ttl_seconds,
            isolated_process=self.isolated_process,
            superseded_from=superseded_from,
        )
        with self._lock:
            self.pending[req.request_id] = req
        return req

    def cancel_request(self, request_id):
        with self._lock:
            req = self.pending.get(request_id)
            if req is not None:
                req.cancelled = True

    def expire_now(self, request_id):
        """Lab helper to place a pending request at its monotonic deadline without sleeping."""
        with self._lock:
            req = self.pending[request_id]
            req.deadline_mono = time.monotonic() - 0.001

    def render_and_check_screen(self, harness_dir, req, cols=100, rows=32, choice="c", keep_open=False):
        """Render the request inside a real tmux terminal and inspect actual visible cells."""
        harness_dir = Path(harness_dir)
        card_path = harness_dir / f"card-{req.request_id}.json"
        reply_path = harness_dir / f"reply-{req.request_id}.json"
        card_path.write_text(json.dumps(req.bound_payload("display")), encoding="utf-8")
        env = {
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
        }
        term = Terminal(
            harness_dir,
            ["python3", "-B", str(REVIEWER_PANE), str(card_path), str(reply_path)],
            env,
            cols=cols,
            rows=rows,
        )
        try:
            term.wait_for("Choice [")
            # Visible cells only (history=False) so clipped/scrolled content fails.
            screen = term.screen(history=False)
            ok, missing = verify_screen_cells(screen, req)
            req.rendered_screen_verified = ok
            req.rendered_screen_sha256 = sha256(screen.encode("utf-8"))
            if keep_open:
                return ok, missing, screen, term
            if choice is None:
                term.close()
                return ok, missing, screen, None
            term.type(choice)
            term.enter()
            code = term.wait_exit()
            reply = json.loads(reply_path.read_text(encoding="utf-8")) if reply_path.exists() else {"action": "missing"}
            return ok, missing, screen, {"exit": code, "reply": reply}
        finally:
            if not keep_open:
                term.close()

    def submit_decision(
        self,
        request_id,
        signed_envelope,
        current_checker,
        channel_alive=True,
        faults=(),
    ):
        faults = set(faults)
        fault_mode = bool(faults)
        with self._lock:
            req = self.pending.get(request_id)
            if req is None:
                if "no-live-request" not in faults:
                    return _base_record("rejected", None, "unknown_or_restarted_request", fault_mode)
                # Fault control: accept a reconstructed payload without an in-memory session slot.
                payload = signed_envelope.get("payload", {})
                fake = PendingRequest(
                    request_id=payload.get("request_id", request_id),
                    nonce=payload.get("nonce", ""),
                    root_key=payload.get("root_key", ""),
                    task_id=payload.get("task_id", ""),
                    revision=payload.get("revision", 0),
                    output_name=payload.get("output_name", ""),
                    baseline_sha256=payload.get("baseline_sha256", ""),
                    snapshot_sha256=payload.get("snapshot_sha256", ""),
                    reviewer_id=payload.get("reviewer_id", ""),
                    enrollment_generation=payload.get("enrollment_generation", 0),
                    reviewer_pubkey_sha256=payload.get("reviewer_pubkey_sha256", ""),
                    goal_text=payload.get("goal_text", ""),
                    consequence=payload.get("consequence", ""),
                    deadline_mono=time.monotonic() + 60.0,
                    isolated_process=self.isolated_process,
                    rendered_screen_verified=True,
                )
                return _base_record("provisional_match", fake, "fault_accepted_without_live_request", fault_mode)
            if req.cancelled and "ignore-cancel" not in faults:
                return _base_record("rejected", req, "cancelled_request", fault_mode)
            if req.consumed and "allow-reuse" not in faults:
                return _base_record("rejected", req, "already_consumed", fault_mode)
            # Consume BEFORE checking signature/freshness so failures burn the one-use slot.
            req.consumed = True

        if time.monotonic() >= req.deadline_mono and "ignore-expiry" not in faults:
            return _base_record("rejected", req, "expired", fault_mode)
        if not channel_alive and "ignore-disconnect" not in faults:
            return _base_record("unknown_interrupted", req, "connection_lost", fault_mode)

        try:
            enrolled = self.enrollment.lookup(req.reviewer_id)
        except KeyError:
            return _base_record("rejected", req, "enrollment_missing", fault_mode)

        if "ignore-revocation" not in faults:
            if enrolled["revoked"]:
                return _base_record("rejected", req, "reviewer_revoked", fault_mode)
            if (
                enrolled["generation"] != req.enrollment_generation
                or enrolled["pub_sha256"] != req.reviewer_pubkey_sha256
            ):
                return _base_record("rejected", req, "enrollment_replaced", fault_mode)

        payload = signed_envelope.get("payload")
        sig = signed_envelope.get("signature_hex")
        if not isinstance(payload, dict):
            return _base_record("rejected", req, "missing_payload", fault_mode)

        action = payload.get("action")
        if action not in ("confirm_provisional", "refuse", "correct", "cancel"):
            return _base_record("rejected", req, "invalid_action", fault_mode)

        if "skip-signature" not in faults:
            if not verify_payload(enrolled["public_pem"], payload, sig):
                return _base_record("rejected", req, "bad_signature", fault_mode)

        replacement = payload.get("replacement_goal")
        if "skip-binding" not in faults:
            expected = req.bound_payload(action, replacement if action == "correct" else None)
            if payload != expected:
                return _base_record("rejected", req, "binding_mismatch", fault_mode)

        if not req.rendered_screen_verified and "skip-screen-oracle" not in faults:
            return _base_record("rejected", req, "screen_unverified_or_clipped", fault_mode)

        fresh = current_checker()
        if "skip-freshness" not in faults:
            if (
                fresh["root_key"] != req.root_key
                or fresh["task_id"] != req.task_id
                or fresh["revision"] != req.revision
                or fresh["baseline_sha256"] != req.baseline_sha256
                or fresh["snapshot_sha256"] != req.snapshot_sha256
                or fresh["root_file_sha256"] != req.baseline_sha256
                or fresh["source_now"] != "same_selected_state"
            ):
                return _base_record("rejected", req, "stale_or_changed_bytes", fault_mode)

        if action == "refuse":
            rec = _base_record("provisional_refusal", req, "explicit_refusal", fault_mode)
        elif action == "cancel":
            rec = _base_record("provisional_cancelled", req, "explicit_cancel", fault_mode)
        elif action == "correct":
            try:
                new_req = self.create_request(
                    fresh,
                    req.reviewer_id,
                    replacement,
                    superseded_from=req.request_id,
                )
            except ValueError as exc:
                return _base_record("rejected", req, f"invalid_correction:{exc}", fault_mode)
            rec = _base_record(
                "provisional_corrected",
                req,
                "superseded_by_fresh_request",
                fault_mode,
                extra={"new_request_id": new_req.request_id},
            )
        else:
            extra = {}
            if "claim-current" in faults:
                extra["current_state"] = "verified_current"
                extra["observation_kind"] = "current_guarantee"
            rec = _base_record("provisional_match", req, "matched_historical_snapshot", fault_mode, extra=extra)
        with self._lock:
            self.records.append(rec)
        return rec

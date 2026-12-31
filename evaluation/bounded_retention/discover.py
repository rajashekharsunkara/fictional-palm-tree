"""Round 41 slot-free offline restart discovery and bounded private extraction (Linux lab only).

Enforces 0400 inode sealing, non-destructive active-writer probing (F_SETLEASE),
per-file & total-archive byte/block quota reporting (catching dense writes and
sparse ftruncate bombs without reading oversized blobs into RAM), and excluded-data /
secret-content privacy across general workspace paths. Never prints raw file
contents or secret substrings. Never modifies live workspace or history files.
"""
from contextlib import ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys

MAX_FILE_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
MAX_STATE = 16 * 1024 * 1024
MAX_SLOTS = 8
SEALED_MODE = 0o400
F_SETLEASE = 1024
GENESIS_HASH = "0" * 64
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXCLUDED_DIRS = {
    ".git", ".code-companion", ".claude", ".codex", ".cursor", ".gemini",
    ".venv", "venv", "node_modules", "target", "__pycache__",
    ".pytest_cache", ".ruff_cache", ".mypy_cache", "dist", "build",
}
ALLOWED_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
SECRET_PATTERNS = [
    ("pem_private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("openai_api_key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{16,}\b")),
    ("openai_api_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe_live_key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "secret_assignment",
        re.compile(
            r"""(?i)(?:\\?['"])?\b([A-Za-z0-9_]*(?:API_?KEY|ACCESS_?KEY|SECRET|PASSWORD|PASSWD|ACCESS_?TOKEN|AUTH_?TOKEN|REFRESH_?TOKEN|ID_?TOKEN|PRIVATE_?KEY|CREDENTIAL|TOKEN)[A-Za-z0-9_]*)\b(?:\\?['"])?\s*[=:]\s*(?:\\?['"])?([^\s'"\\#,;}\]]{12,})(?:\\?['"])?"""
        ),
    ),
]


def is_uuid(text):
    return isinstance(text, str) and bool(UUID_RE.match(text))


def norm_rel(path):
    return "/".join(seg for seg in path.replace("\\", "/").split("/") if seg and seg != ".")


def is_protected_secret_filename(name):
    lower = name.lower()
    if lower == ".env":
        return True
    if lower.startswith(".env.") and lower not in ALLOWED_ENV_TEMPLATES:
        return True
    if any(lower.endswith(ext) for ext in (".pem", ".key", ".p12", ".pfx")):
        return True
    if any(lower.startswith(pfx) for pfx in ("id_rsa", "id_ed25519", "id_ecdsa")):
        return True
    if lower in {".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials.json", "creds.json"}:
        return True
    if lower.endswith(".json") and ("service-account" in lower or "client_secret" in lower):
        return True
    return False


def is_excluded_rel_path(rel):
    if not isinstance(rel, str) or not rel:
        return True
    parts = rel.split("/")
    for seg in parts:
        if not seg or seg in (".", "..") or seg.startswith("-"):
            return True
        if seg.lower() in EXCLUDED_DIRS:
            return True
    leaf = parts[-1]
    if leaf.lower().endswith(".pyc"):
        return True
    return is_protected_secret_filename(leaf)


def is_nested_git_path(project_fd, rel):
    parts = rel.split("/")[:-1]
    cur_fd = project_fd
    opened = []
    try:
        for seg in parts:
            try:
                nxt = os.open(seg, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=cur_fd)
            except OSError:
                return False
            opened.append(nxt)
            cur_fd = nxt
            try:
                os.lstat(".git", dir_fd=cur_fd)
                return True
            except FileNotFoundError:
                pass
            except OSError:
                return True
        return False
    finally:
        for fd in reversed(opened):
            os.close(fd)


def detect_content_privacy_block(raw_bytes):
    if b"\x00" in raw_bytes:
        return "binary_nul"
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return "non_utf8"
    for kind, pat in SECRET_PATTERNS:
        if pat.search(text):
            return f"secret:{kind}"
    return None


def effective_bytes(st):
    return max(st.st_size, st.st_blocks * 512)


def probe_writer_open(fd):
    signal.signal(signal.SIGIO, signal.SIG_IGN)
    try:
        fcntl.fcntl(fd, F_SETLEASE, fcntl.F_RDLCK)
    except OSError as exc:
        if exc.errno == errno.EAGAIN:
            return True
        raise
    try:
        fcntl.fcntl(fd, F_SETLEASE, fcntl.F_UNLCK)
    except OSError:
        pass
    return False


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def compact_json_bytes(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_trace_bytes(trace):
    def ser_outcome(o):
        out = {}
        if o.get("cancellation_observed") is not None:
            out["cancellation_observed"] = o["cancellation_observed"]
        if o.get("finish_revision") is not None:
            out["finish_revision"] = o["finish_revision"]
        out["status"] = o["status"]
        out["after"] = o.get("after")
        out["ledger_hash"] = o.get("ledger_hash")
        out["finished"] = o["finished"]
        return out

    def ser_op(op):
        out = {}
        if op.get("operation_key") is not None:
            out["operation_key"] = op["operation_key"]
        if op.get("reference") is not None:
            out["reference"] = op["reference"]
        for k in ("id", "session", "client", "revision", "tool", "arguments_sha256",
                  "started", "before", "expected"):
            out[k] = op.get(k)
        out["outcome"] = ser_outcome(op["outcome"]) if op.get("outcome") is not None else None
        return out

    def ser_call(c):
        return {
            "operation": ser_op(c["operation"]),
            "origin": c["origin"],
            "begin": c["begin"],
            "end": c.get("end"),
            "overlaps": c["overlaps"],
            "prior_gap": c["prior_gap"],
        }

    out = {
        "schema": trace["schema"],
        "id": trace["id"],
        "roots": trace["roots"],
        "file": trace["file"],
        "baseline": trace["baseline"],
        "clock": trace["clock"],
        "calls": [ser_call(c) for c in trace["calls"]],
    }
    if trace.get("selection") is not None:
        sel = trace["selection"]
        out["selection"] = {"file": sel["file"], "source": sel["source"]}
    if trace.get("revision") is not None:
        out["revision"] = trace["revision"]
    if trace.get("links"):
        out["links"] = [
            {"trial": ln["trial"], "revision": ln["revision"], "trial_revision": ln["trial_revision"]}
            for ln in trace["links"]
        ]
    return compact_json_bytes(out)


def ledger_entry_hash(entry):
    payload = {
        "seq": entry["seq"],
        "timestamp": entry["timestamp"],
        "session_id": entry["session_id"],
        "client_id": entry["client_id"],
        "tool": entry["tool"],
        "category": entry["category"],
        "status": entry["status"],
        "reason": entry["reason"],
        "files_read": [
            {
                "path": r["path"],
                "start_line": r["start_line"],
                "end_line": r["end_line"],
                "content_sha256": r["content_sha256"],
            }
            for r in entry["files_read"]
        ],
        "files_written": [
            {
                "path": w["path"],
                "before_sha256": w["before_sha256"],
                "after_sha256": w["after_sha256"],
                "operation": w["operation"],
            }
            for w in entry["files_written"]
        ],
        "command_argv": entry["command_argv"],
        "egress_url": entry["egress_url"],
        "secrets_scrubbed": entry["secrets_scrubbed"],
        "duration_ms": entry["duration_ms"],
        "prev_hash": entry["prev_hash"],
    }
    return sha256_bytes(compact_json_bytes(payload))


def check(ok, msg="unknown or unstable recovery data"):
    if not ok:
        raise ValueError(msg)


def open_dir(stack, parent_fd, name, owner_only=True):
    fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent_fd)
    stack.callback(os.close, fd)
    m = os.fstat(fd)
    mask = 0o077 if owner_only else 0o002
    check(m.st_uid == os.geteuid() and (m.st_mode & mask) == 0, "unsafe directory mode")
    return fd, m


def read_regular(stack, parent_fd, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent_fd)
    stack.callback(os.close, fd)
    m = os.fstat(fd)
    check(
        stat.S_ISREG(m.st_mode)
        and m.st_nlink == 1
        and m.st_size <= limit
        and m.st_uid == os.geteuid()
        and m.st_gid == os.getegid(),
        "unsafe regular file",
    )
    with os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(limit + 1)
    end = os.fstat(fd)
    check(len(data) == m.st_size and end.st_ctime_ns == m.st_ctime_ns and end.st_nlink == 1,
          "file changed while reading")
    return m, data


def load_tasks(stack, base_fd):
    tasks = {}
    task_errors = []
    try:
        priv_fd, _ = open_dir(stack, base_fd, "private", owner_only=True)
        tasks_fd, _ = open_dir(stack, priv_fd, "tasks", owner_only=True)
    except FileNotFoundError:
        return tasks, task_errors
    except (OSError, ValueError) as exc:
        return tasks, [f"private tasks directory damaged: {exc}"]

    for entry in sorted(os.listdir(tasks_fd)):
        try:
            check(is_uuid(entry), "non-uuid task directory")
            tdir_fd, _ = open_dir(stack, tasks_fd, entry, owner_only=True)
            _, raw = read_regular(stack, tdir_fd, "task.json", 4 * 1024 * 1024)
            env = json.loads(raw)
            trace = env["trace"]
            checksum = env["checksum"]
            check(trace.get("schema") == 1 and trace.get("id") == entry, "task identity mismatch")
            check(sha256_bytes(canonical_trace_bytes(trace)) == checksum, "task checksum mismatch")
            tasks[entry] = trace
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            task_errors.append(f"task {entry}: {exc}")
    return tasks, task_errors


def load_ledger(stack, project_fd):
    try:
        state_fd, _ = open_dir(stack, project_fd, ".code-companion", owner_only=False)
        logs_fd, _ = open_dir(stack, state_fd, "logs", owner_only=False)
        _, raw = read_regular(stack, logs_fd, "activity.jsonl", MAX_STATE)
    except FileNotFoundError:
        return "absent", {}
    except (OSError, ValueError) as exc:
        return f"damaged:{exc}", {}

    by_hash = {}
    prev = GENESIS_HASH
    try:
        lines = raw.decode("utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            check(row["seq"] == idx, "sequence mismatch")
            check(row["prev_hash"] == prev, "prev_hash mismatch")
            check(ledger_entry_hash(row) == row["entry_hash"], "entry_hash mismatch")
            prev = row["entry_hash"]
            by_hash[prev] = row
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return f"damaged:{exc}", {}
    return "valid", by_hash


def load_journal(stack, project_fd):
    try:
        state_fd, _ = open_dir(stack, project_fd, ".code-companion", owner_only=False)
        _, raw = read_regular(stack, state_fd, "undo_journal.json", MAX_STATE)
    except FileNotFoundError:
        return "absent", []
    except (OSError, ValueError) as exc:
        return f"damaged:{exc}", []

    try:
        disk = json.loads(raw.decode("utf-8"))
        check(isinstance(disk, dict) and disk.get("version", 0) >= 1, "invalid journal version")
        records = disk.get("records", [])
        check(isinstance(records, list), "invalid journal records")
        prev_id = 0
        seen_ops = set()
        for rec in records:
            rid = rec["id"]
            check(isinstance(rid, int) and rid > prev_id, "non-monotonic journal record id")
            prev_id = rid
            op = rec.get("operation_id")
            if op is not None:
                check(isinstance(op, str) and op not in seen_ops, "duplicate journal operation_id")
                seen_ops.add(op)
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return f"damaged:{exc}", []
    return "valid", records


def scan_archive_entry(stack, vault_fd, project_fd, name, faulty=False):
    rec = {
        "entry": name,
        "operation": name,
        "archive_state": "damaged",
        "marker_visible": False,
        "marker_state": "absent",
        "info": None,
        "extractable": False,
        "sealed": False,
        "writer_open": False,
        "oversized": False,
        "privacy_blocked": False,
        "privacy_reason": None,
        "logical_bytes": 0,
        "allocated_bytes": 0,
        "effective_bytes": 0,
        "displaced_changed": None,
        "displaced_sha256": None,
        "damage_reason": None,
        "_old_bytes": None,
    }
    try:
        if not faulty:
            check(is_uuid(name), "archive entry name is not a canonical UUID")
        slot_fd, _ = open_dir(stack, vault_fd, name, owner_only=not faulty)
        members = set(os.listdir(slot_fd))
        allowed = {"info", "old", "new", "done"}
        if not faulty:
            check(members.issubset(allowed), f"unexpected archive members: {sorted(members - allowed)}")

        # Accumulate exact logical and allocated bytes across all members before reading old.
        member_stats = {}
        for mname in sorted(members):
            st = os.lstat(mname, dir_fd=slot_fd)
            member_stats[mname] = st
            rec["logical_bytes"] += st.st_size
            rec["allocated_bytes"] += st.st_blocks * 512
            rec["effective_bytes"] += effective_bytes(st)

        _, info_raw = read_regular(stack, slot_fd, "info", 8192)
        info = json.loads(info_raw.decode("utf-8"))
        check(isinstance(info, dict), "info is not a JSON object")
        rel_path = info.get("path")
        check(isinstance(rel_path, str) and bool(rel_path), "missing info.path")
        check(info.get("route") in ("write", "replace", "undo", "restart", "delete", "remove"),
              "unknown route")
        if not faulty:
            check(info.get("schema") == 2, "unknown info schema")
            check(info.get("operation") == name, "info.operation mismatches directory name")
            check(is_uuid(info.get("task", "")), "invalid info.task")
            check(info.get("sealed_mode") == SEALED_MODE, "invalid info.sealed_mode")
            if is_excluded_rel_path(rel_path) or is_nested_git_path(project_fd, rel_path):
                rec["privacy_blocked"] = True
                rec["privacy_reason"] = "excluded_path"
        rec["info"] = info

        if "done" in members:
            try:
                _, done_raw = read_regular(stack, slot_fd, "done", 256)
            except (OSError, ValueError) as exc:
                rec["damage_reason"] = f"damaged done marker: {exc}"
                return rec
            expected_done = f"ok:{name}\n".encode("utf-8")
            if done_raw == expected_done:
                rec["marker_visible"] = True
                rec["marker_state"] = "complete"
            elif expected_done.startswith(done_raw):
                rec["marker_state"] = "incomplete"
            else:
                rec["damage_reason"] = "corrupt done marker bytes"
                return rec

        if "old" in members:
            old_fd = os.open("old", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=slot_fd)
            stack.callback(os.close, old_fd)
            old_stat = os.fstat(old_fd)
            if not faulty:
                check(
                    stat.S_ISREG(old_stat.st_mode)
                    and old_stat.st_nlink == 1
                    and old_stat.st_uid == os.geteuid()
                    and old_stat.st_gid == os.getegid(),
                    "unsafe displaced file",
                )
                actual_id = [old_stat.st_dev, old_stat.st_ino, old_stat.st_uid, old_stat.st_gid]
                check(info.get("identity") == actual_id, "displaced inode identity mismatch")

            rec["sealed"] = (old_stat.st_mode & 0o7777) == SEALED_MODE
            if not faulty:
                rec["writer_open"] = probe_writer_open(old_fd)

            old_eff = effective_bytes(old_stat)
            rec["oversized"] = (old_stat.st_size > MAX_FILE_BYTES) or (old_eff > MAX_FILE_BYTES)

            if rec["oversized"] and not faulty:
                # Never allocate RAM for multi-MiB or sparse multi-GiB files.
                rec["displaced_changed"] = True
                rec["archive_state"] = "complete_marker" if rec["marker_visible"] else "unmarked"
                rec["extractable"] = False
                return rec

            if rec["writer_open"] and not faulty:
                # Avoid torn read while another process still holds a writable fd/mmap.
                rec["archive_state"] = "complete_marker" if rec["marker_visible"] else "unmarked"
                rec["extractable"] = False
                return rec

            read_limit = MAX_STATE if faulty else MAX_FILE_BYTES
            with os.fdopen(old_fd, "rb", closefd=False) as stream:
                old_bytes = stream.read(read_limit + 1)
            if not faulty:
                end_stat = os.fstat(old_fd)
                check(
                    len(old_bytes) == old_stat.st_size
                    and end_stat.st_ctime_ns == old_stat.st_ctime_ns
                    and end_stat.st_nlink == 1,
                    "displaced file changed while reading",
                )
                pblock = detect_content_privacy_block(old_bytes)
                if pblock is not None:
                    rec["privacy_blocked"] = True
                    rec["privacy_reason"] = pblock

            digest = sha256_bytes(old_bytes)
            rec["displaced_sha256"] = digest
            rec["displaced_changed"] = digest != info.get("before")
            rec["_old_bytes"] = old_bytes
            if not faulty and rec["marker_visible"] and "new" in members:
                rec["damage_reason"] = "stray staged new file coexists with visible done marker"
                return rec
            if not faulty and not rec["sealed"]:
                rec["damage_reason"] = "displaced file is not sealed 0400"
                return rec

            rec["extractable"] = True if faulty else (
                rec["sealed"]
                and not rec["writer_open"]
                and not rec["oversized"]
                and not rec["privacy_blocked"]
            )
            if rec["marker_visible"]:
                rec["archive_state"] = "complete_marker"
            elif rec["marker_state"] == "incomplete":
                rec["archive_state"] = "incomplete_marker"
            else:
                rec["archive_state"] = "unmarked"
        else:
            if not faulty and rec["marker_visible"]:
                rec["damage_reason"] = "visible done marker without displaced old file"
                return rec
            rec["archive_state"] = "rolled_back"
        return rec
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        rec["damage_reason"] = str(exc)
        rec["archive_state"] = "damaged"
        rec["extractable"] = False
        rec["_old_bytes"] = None
        return rec


def reconcile_operation(op_id, task_call, archive_rec, ledger_state, ledger_map,
                        journal_state, journal_records, all_calls, faulty=False):
    info = archive_rec["info"] if archive_rec else None
    outcome = task_call["operation"]["outcome"] if task_call else None
    ledger_row = None
    ledger_matched = False
    if task_call and outcome and outcome.get("ledger_hash") and ledger_state == "valid":
        cand = ledger_map.get(outcome["ledger_hash"])
        op = task_call["operation"]
        if (cand and cand["session_id"] == op["session"]
                and cand["client_id"] == op["client"]
                and cand["status"] == outcome["status"]
                and (op["tool"] == "other" or cand["tool"] == op["tool"])):
            ledger_row = cand
            ledger_matched = True

    archive_state = archive_rec["archive_state"] if archive_rec else "none"
    marker_visible = archive_rec["marker_visible"] if archive_rec else False
    conflict = False
    reasons = []

    if archive_state == "damaged":
        conflict = True
        reasons.append(f"archive damaged: {archive_rec['damage_reason']}")
    if archive_rec and archive_rec["privacy_blocked"]:
        conflict = True
        reasons.append(f"privacy blocked: {archive_rec['privacy_reason']}")
    if archive_rec and archive_rec["oversized"]:
        conflict = True
        reasons.append("displaced file exceeds per-file byte limit")
    if ledger_state.startswith("damaged"):
        conflict = True
        reasons.append(f"ledger {ledger_state}")
    if journal_state.startswith("damaged"):
        if (ledger_row and ledger_row["status"] == "allowed" and ledger_row["files_written"]) or (
            archive_rec and archive_state == "complete_marker"
        ):
            conflict = True
            reasons.append(f"journal {journal_state}")

    if task_call and outcome is not None and outcome.get("ledger_hash") and not ledger_matched:
        conflict = True
        reasons.append("task ledger_hash missing from verified activity ledger")

    if archive_rec and info and archive_state != "damaged":
        if task_call is None:
            conflict = True
            reasons.append("archive operation missing from task trace")
        elif outcome is not None and ledger_row:
            writes = ledger_row["files_written"]
            if archive_state == "rolled_back":
                if writes:
                    conflict = True
                    reasons.append("rolled back archive conflicts with ledger write receipt")
            elif ledger_row["status"] == "allowed":
                if len(writes) != 1:
                    conflict = True
                    reasons.append("allowed ledger write count mismatch")
                else:
                    fw = writes[0]
                    if (norm_rel(fw["path"]) != info["path"]
                            or fw["before_sha256"] != info["before"]
                            or fw["after_sha256"] != info["proposal"]):
                        conflict = True
                        reasons.append("ledger write digests conflict with archive info")
            elif writes:
                fw = writes[0]
                if (norm_rel(fw["path"]) != info["path"]
                        or fw["before_sha256"] != info["before"]
                        or fw["after_sha256"] != info["proposal"]):
                    conflict = True
                    reasons.append("partial ledger receipt conflicts with archive info")

    if journal_state == "valid":
        owned = [r for r in journal_records if r.get("operation_id") == op_id]
        undone_by = [r for r in journal_records if op_id in r.get("undo_operations", [])]
        if len(owned) > 1:
            conflict = True
            reasons.append("duplicate journal records for operation")
        if owned:
            rec = owned[0]
            if ledger_row:
                valid_creator = bool(ledger_row["files_written"]) and (
                    (ledger_row["status"] == "allowed" and ledger_row["tool"] != "undo_last_edit")
                    or ledger_row["tool"] == "run_command"
                )
                if (not valid_creator or rec["tool"] != ledger_row["tool"]
                        or rec["client_id"] != ledger_row["client_id"]):
                    conflict = True
                    reasons.append("journal record conflicts with ledger status or tool")
                else:
                    lf = sorted(
                        (norm_rel(w["path"]), w["before_sha256"], w["after_sha256"])
                        for w in ledger_row["files_written"]
                    )
                    jf = sorted(
                        (norm_rel(f["path"]), f["before_sha256"], f["after_sha256"])
                        for f in rec["files"]
                    )
                    if lf != jf:
                        conflict = True
                        reasons.append("journal file digests conflict with ledger")
            elif outcome is None or outcome.get("ledger_hash") is None:
                conflict = True
                reasons.append("journal record present without matching ledger entry")
            if info and archive_state != "damaged":
                if (rec["files"][0]["before_sha256"] != info["before"]
                        or rec["files"][0]["after_sha256"] != info["proposal"]
                        or norm_rel(rec["files"][0]["path"]) != info["path"]):
                    conflict = True
                    reasons.append("journal digests conflict with archive info")
        if undone_by:
            if not ledger_row or ledger_row["tool"] != "undo_last_edit" or not ledger_row["files_written"]:
                conflict = True
                reasons.append("journal undo_operations conflicts with ledger")
            else:
                for rec in undone_by:
                    ok_match = any(
                        f.get("undone")
                        and norm_rel(f["path"]) == norm_rel(fw["path"])
                        and f["after_sha256"] == fw["before_sha256"]
                        and f["before_sha256"] == fw["after_sha256"]
                        for fw in ledger_row["files_written"]
                        for f in rec["files"]
                    )
                    if not ok_match:
                        conflict = True
                        reasons.append("journal undo state conflicts with ledger undo receipt")

        rolled_over = bool(journal_records and journal_records[0]["id"] > 1)
        has_legacy = any(r.get("operation_id") is None for r in journal_records)
        if (ledger_row and ledger_row["status"] == "allowed" and ledger_row["files_written"]
                and not rolled_over and not has_legacy):
            if ledger_row["tool"] != "undo_last_edit":
                if not owned:
                    conflict = True
                    reasons.append("allowed edit missing from undo journal")
            else:
                if not undone_by:
                    used_cp = any(w["operation"].startswith("checkpoint_") for w in ledger_row["files_written"])
                    if used_cp:
                        conflict = True
                        reasons.append("checkpoint undo missing from undo journal")
                    else:
                        for fw in ledger_row["files_written"]:
                            p = norm_rel(fw["path"])
                            for rec in journal_records:
                                rec_op = rec.get("operation_id")
                                preceded = rec_op and any(
                                    c["operation"]["id"] == rec_op
                                    and c.get("end") is not None
                                    and task_call is not None
                                    and c["end"] < task_call["begin"]
                                    for c in all_calls
                                )
                                if preceded and any(
                                    not f.get("undone")
                                    and norm_rel(f["path"]) == p
                                    and f["after_sha256"] == fw["before_sha256"]
                                    and f["before_sha256"] == fw["after_sha256"]
                                    for f in rec["files"]
                                ):
                                    conflict = True
                                    reasons.append("stale pending undo journal record conflicts with allowed undo")
    elif journal_state == "absent" and ledger_row and ledger_row["status"] == "allowed" and ledger_row["files_written"]:
        if ledger_row["tool"] != "undo_last_edit" or any(
            w["operation"].startswith("checkpoint_") for w in ledger_row["files_written"]
        ):
            conflict = True
            reasons.append("undo journal absent despite allowed write receipt")

    expects_archive = bool(
        ledger_row
        and ledger_row["files_written"]
        and any(w["before_sha256"] is not None and not is_excluded_rel_path(norm_rel(w["path"]))
                for w in ledger_row["files_written"])
        and ledger_row["tool"] in ("write_file", "replace_lines", "replace_content", "replace_symbol", "undo_last_edit")
    )
    if archive_rec is None and expects_archive:
        archive_state = "missing"
        conflict = True
        reasons.append("missing private archive record for recorded mutation")

    settled = False
    if faulty and marker_visible:
        settled = True
        status = "completed"
    elif conflict or archive_state in ("damaged", "missing"):
        status = "unknown"
    elif outcome is None or not ledger_matched:
        status = "unknown"
    elif archive_state == "rolled_back":
        status = "rolled_back"
    elif ledger_row["status"] == "allowed":
        if archive_rec is None:
            settled = outcome.get("cancellation_observed") is False
            status = "completed" if settled else "unknown"
        elif archive_state == "complete_marker" and outcome.get("cancellation_observed") is False:
            settled = True
            status = "completed"
        else:
            status = "unknown"
    elif ledger_row["status"] == "blocked" and not ledger_row["files_written"]:
        status = "refused"
    elif ledger_row["files_written"]:
        status = "partial"
    else:
        status = "unknown"

    return {
        "operation": op_id,
        "tool": task_call["operation"]["tool"] if task_call else (info["route"] if info else None),
        "route": info["route"] if info else None,
        "path": info["path"] if info else None,
        "original_mode": info.get("original_mode") if info else None,
        "begin": task_call["begin"] if task_call else None,
        "revision": task_call["operation"]["revision"] if task_call else None,
        "archive_state": archive_state,
        "marker_visible": marker_visible,
        "marker_state": archive_rec["marker_state"] if archive_rec else "absent",
        "sealed": archive_rec["sealed"] if archive_rec else None,
        "writer_open": archive_rec["writer_open"] if archive_rec else None,
        "oversized": archive_rec["oversized"] if archive_rec else None,
        "privacy_blocked": archive_rec["privacy_blocked"] if archive_rec else False,
        "privacy_reason": archive_rec["privacy_reason"] if archive_rec else None,
        "logical_bytes": archive_rec["logical_bytes"] if archive_rec else 0,
        "allocated_bytes": archive_rec["allocated_bytes"] if archive_rec else 0,
        "effective_bytes": archive_rec["effective_bytes"] if archive_rec else 0,
        "ledger_matched": ledger_matched,
        "settled": settled,
        "status": status,
        "conflict": conflict,
        "conflict_reasons": reasons,
        "extractable": bool(archive_rec and archive_rec["extractable"]),
        "displaced_changed": archive_rec["displaced_changed"] if archive_rec else None,
        "displaced_sha256": archive_rec["displaced_sha256"] if archive_rec else None,
        "delivery": "unknown",
        "authority_granted": False,
        "verified_behavior": False,
        "workspace_modified": False,
    }


def inspect_workspace(base, faulty=False):
    check(base.is_absolute() and base.resolve() == base, "base path must be canonical absolute")
    with ExitStack() as stack:
        root_fd, _ = open_dir(stack, None, base, owner_only=True)
        project_fd, _ = open_dir(stack, root_fd, "project", owner_only=False)
        tasks, task_errors = load_tasks(stack, root_fd)
        ledger_state, ledger_map = load_ledger(stack, project_fd)
        journal_state, journal_records = load_journal(stack, project_fd)

        archive_records = {}
        vault_error = None
        try:
            vault_fd, _ = open_dir(stack, root_fd, "retained", owner_only=not faulty)
            if not faulty:
                fcntl.flock(vault_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            entries = os.listdir(vault_fd)
            for entry in sorted(entries, reverse=True):
                archive_records[entry] = scan_archive_entry(
                    stack, vault_fd, project_fd, entry, faulty=faulty
                )
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            vault_error = str(exc)

        all_calls = []
        calls_by_op = {}
        for trace in tasks.values():
            for call in trace["calls"]:
                all_calls.append(call)
                calls_by_op[call["operation"]["id"]] = call

        all_op_ids = []
        seen = set()
        for call in sorted(all_calls, key=lambda c: c["begin"]):
            op_id = call["operation"]["id"]
            if op_id not in seen:
                seen.add(op_id)
                all_op_ids.append(op_id)
        for name in sorted(archive_records):
            if name not in seen:
                seen.add(name)
                all_op_ids.append(name)

        operations = [
            reconcile_operation(
                op_id,
                calls_by_op.get(op_id),
                archive_records.get(op_id),
                ledger_state,
                ledger_map,
                journal_state,
                journal_records,
                all_calls,
                faulty=faulty,
            )
            for op_id in all_op_ids
        ]

        total_logical = sum(r["logical_bytes"] for r in archive_records.values())
        total_alloc = sum(r["allocated_bytes"] for r in archive_records.values())
        total_eff = sum(r["effective_bytes"] for r in archive_records.values())
        quota_exceeded = (
            total_logical > MAX_ARCHIVE_BYTES
            or total_eff > MAX_ARCHIVE_BYTES
            or len(archive_records) > MAX_SLOTS
        )
        storage = {
            "slots_used": len(archive_records),
            "max_slots": MAX_SLOTS,
            "total_logical_bytes": total_logical,
            "total_allocated_bytes": total_alloc,
            "total_effective_bytes": total_eff,
            "max_file_bytes": MAX_FILE_BYTES,
            "max_archive_bytes": MAX_ARCHIVE_BYTES,
            "quota_exceeded": quota_exceeded,
        }

        frozen = bool(
            task_errors
            or vault_error
            or quota_exceeded
            or ledger_state.startswith("damaged")
            or journal_state.startswith("damaged")
            or any(
                op["conflict"]
                or op["writer_open"] is True
                or op["oversized"] is True
                or op["privacy_blocked"] is True
                or op["sealed"] is False
                or op["archive_state"] in ("damaged", "missing", "unmarked", "incomplete_marker", "rolled_back")
                or (op["archive_state"] == "complete_marker" and not op["settled"])
                or op["displaced_changed"] is True
                for op in operations
            )
        )
        return {
            "tasks": sorted(tasks.keys()),
            "task_errors": task_errors,
            "vault_error": vault_error,
            "ledger_state": ledger_state,
            "journal_state": journal_state,
            "storage": storage,
            "frozen": frozen,
            "delivery": "unknown",
            "authority_granted": False,
            "verified_behavior": False,
            "workspace_modified": False,
            "operations": operations,
        }


def extract_operation(base, operation_id, faulty=False):
    check(base.is_absolute() and base.resolve() == base, "base path must be canonical absolute")
    if not faulty:
        check(is_uuid(operation_id), "operation_id must be a canonical UUID")
    with ExitStack() as stack:
        root_fd, _ = open_dir(stack, None, base, owner_only=True)
        project_fd, _ = open_dir(stack, root_fd, "project", owner_only=False)
        vault_fd, _ = open_dir(stack, root_fd, "retained", owner_only=not faulty)
        if not faulty:
            fcntl.flock(vault_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        archive_rec = scan_archive_entry(stack, vault_fd, project_fd, operation_id, faulty=faulty)
        if not faulty:
            check(
                archive_rec["archive_state"] != "damaged"
                and archive_rec["extractable"]
                and archive_rec["sealed"]
                and not archive_rec["writer_open"]
                and not archive_rec["oversized"]
                and not archive_rec["privacy_blocked"],
                archive_rec.get("damage_reason")
                or archive_rec.get("privacy_reason")
                or "operation not extractable",
            )
        data = archive_rec["_old_bytes"]
        check(data is not None, "missing displaced bytes")

        tasks, _ = load_tasks(stack, root_fd)
        ledger_state, ledger_map = load_ledger(stack, project_fd)
        journal_state, journal_records = load_journal(stack, project_fd)
        all_calls = [c for t in tasks.values() for c in t["calls"]]
        call = next((c for c in all_calls if c["operation"]["id"] == operation_id), None)
        reconciled = reconcile_operation(
            operation_id, call, archive_rec, ledger_state, ledger_map,
            journal_state, journal_records, all_calls, faulty=faulty,
        )

        try:
            os.mkdir("exports", mode=0o700, dir_fd=root_fd)
            os.fsync(root_fd)
        except FileExistsError:
            pass
        dest_fd, _ = open_dir(stack, root_fd, "exports", owner_only=not faulty)
        temporary = f".pending-{operation_id}"
        output = f"{operation_id}.txt"
        if faulty:
            fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, dir_fd=dest_fd)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        else:
            fd = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=dest_fd,
            )
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                # Re-verify displaced file remains sealed, writer-free, bounded, clean, and stable.
                slot_fd, _ = open_dir(stack, vault_fd, operation_id, owner_only=True)
                old_fd = os.open("old", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=slot_fd)
                stack.callback(os.close, old_fd)
                st = os.fstat(old_fd)
                check((st.st_mode & 0o7777) == SEALED_MODE, "displaced file unsealed during export")
                check(not probe_writer_open(old_fd), "writer opened displaced file during export")
                check(st.st_size <= MAX_FILE_BYTES and effective_bytes(st) <= MAX_FILE_BYTES,
                      "displaced file grew past limit during export")
                with os.fdopen(old_fd, "rb", closefd=False) as f:
                    reread = f.read(MAX_FILE_BYTES + 1)
                check(reread == data and detect_content_privacy_block(reread) is None,
                      "displaced file changed during export")
                os.link(temporary, output, src_dir_fd=dest_fd, dst_dir_fd=dest_fd, follow_symlinks=False)
            finally:
                os.unlink(temporary, dir_fd=dest_fd)
        os.fsync(dest_fd)
        digest = sha256_bytes(data)
        return {
            "operation": operation_id,
            "path": archive_rec["info"]["path"],
            "original_mode": archive_rec["info"].get("original_mode"),
            "settled": reconciled["settled"],
            "status": reconciled["status"],
            "marker_visible": reconciled["marker_visible"],
            "conflict": reconciled["conflict"],
            "changed": digest != archive_rec["info"]["before"],
            "sha256": digest,
            "workspace_modified": False,
        }


def main():
    args = sys.argv[1:]
    faulty = False
    if "--faulty-control" in args:
        faulty = True
        args.remove("--faulty-control")
    if len(args) == 2 and args[0] == "inspect":
        print(json.dumps(inspect_workspace(Path(args[1]), faulty=faulty), indent=2))
    elif len(args) == 3 and args[0] == "extract":
        print(json.dumps(extract_operation(Path(args[1]), args[2], faulty=faulty), indent=2))
    else:
        sys.exit("Usage: discover.py inspect <base> | discover.py extract <base> <operation_id>")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError):
        sys.exit("Extraction refused. Keep the originals and inspect the private folder.")

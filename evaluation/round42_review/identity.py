"""Disposable Linux identity experiment. Every participant, including the reviewer, is scripted.
No production endpoint, persistent decision, tool permission or inference is created here.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback

BROKER, REVIEWER, WORKER = 1, 2, 3
BY_PID = False


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def peer(stream):
    return struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0 if BY_PID else 1]


def drop(uid):
    os.setgroups([])
    os.setresgid(uid, uid, uid)
    os.setresuid(uid, uid, uid)
    require(os.getresuid() == (uid, uid, uid), "failed to drop identity")


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decide(stream, expected, current, disable, trusted):
    # This is a lab measurement, never an authorization. Only compare the
    # kernel-supplied identity. A claimed client field is insufficient.
    if peer(stream) != trusted and disable != "identity":
        return "wrong-peer"
    packet = stream.recv(4097)
    if len(packet) > 4096:
        return "oversize"
    if packet not in (encoded([expected, "preserve"]), encoded([expected, "decline"])):
        if disable != "binding":
            return "wrong-request"
    if encoded(expected) != encoded(current) and disable != "current":
        return "stale"
    if time.monotonic_ns() >= expected["expires"] and disable != "expiry":
        return "expired"
    # Broker-generated nonce, never a client-supplied path. Exclusive creation
    # leaves an interrupted decision consumed within this disposable mount.
    path = Path("private") / expected["nonce"]
    try:
        with path.open("xb") as record:
            record.write(packet)
            record.flush()
            os.fsync(record.fileno())
    except FileExistsError:
        if disable != "replay":
            return "consumed"
    return "declined" if packet == encoded([expected, "decline"]) else "provisional"


def child(uid, fn):
    pid = os.fork()
    if pid == 0:
        try:
            if not BY_PID:
                drop(uid)
            fn()
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    return pid


def exchange(expected, current, reply, uid, disable, endpoint=BROKER):
    # Bind after the UID change. The caller connects with a fresh socket.
    driver = os.getpid()
    pin_r, pin_w = os.pipe()
    ready_r, ready_w = os.pipe()
    result_r, result_w = os.pipe()
    address = f"endpoint-{endpoint}/review"

    def broker():
        os.close(pin_w)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.settimeout(5)
            listener.bind(address)
            os.chmod(address, 0o666)
            listener.listen(1)
            os.write(ready_w, b"1")
            trusted = int(os.read(pin_r, 32))
            os.close(pin_r)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                if endpoint != BROKER:
                    os.write(result_w, b"wrong-broker" if conn.recv(4097) == b"" else b"sent")
                else:
                    # Drain a rejected packet before closing, leaving the request unspent.
                    if peer(conn) != trusted and disable != "identity":
                        conn.recv(4097, socket.MSG_PEEK)
                    answer = decide(conn, expected, current, disable, trusted)
                    os.write(result_w, answer.encode())
            os.unlink(address)

    pid = child(endpoint, broker)
    os.close(pin_r)
    os.close(ready_w)
    os.close(result_w)
    require(os.read(ready_r, 1) == b"1", "broker start")
    os.close(ready_r)

    def submit():
        os.close(pin_w)
        os.close(result_r)
        server = (pid if endpoint == BROKER else driver) if BY_PID else BROKER
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stream:
            stream.settimeout(5)
            stream.connect(address)
            if peer(stream) == server or disable == "endpoint":
                stream.sendall(reply)

    caller = child(uid, submit)
    trusted = (caller if uid == REVIEWER else driver) if BY_PID else REVIEWER
    os.write(pin_w, str(trusted).encode())
    os.close(pin_w)
    # Pin both child identities (including exited children) until receipt.
    result = os.read(result_r, 128).decode()
    caller_ok = os.waitpid(caller, 0)[1] == 0
    broker_ok = os.waitpid(pid, 0)[1] == 0
    require(caller_ok and broker_ok, "participant failed")
    os.close(result_r)
    return result


def exercise_identities(scope, changed):
    for endpoint in (BROKER, WORKER):
        folder = Path(f"endpoint-{endpoint}")
        folder.mkdir()
        folder.chmod(0o755)
        if not BY_PID:
            os.chown(folder, endpoint, endpoint)
    private = Path("private")
    private.mkdir(mode=0o700)
    if not BY_PID:
        os.chown(private, BROKER, BROKER)
    rows = []

    def challenge():
        return dict(scope, nonce=secrets.token_hex(16), expires=time.monotonic_ns() + 60_000_000_000)

    def test(case, want, fault=None, **params):
        def run(disable):
            request = challenge()
            if case == "expired":
                request["expires"] = time.monotonic_ns() - 1
            context = dict(request, **params.get("current", {}))
            sent = dict(request, **params.get("sent", {}))
            answer = encoded([sent, params.get("answer", "preserve")])
            uid = params.get("uid", REVIEWER)
            if case == "repeat":
                require(exchange(request, context, answer, uid, None) == "provisional", case)
            return exchange(request, context, answer, uid, disable, params.get("endpoint", BROKER))

        row = dict(case=case)
        if fault:
            row["disabled"] = run(fault)
            require(row["disabled"] == ("sent" if fault == "endpoint" else "provisional"), row)
        row["actual"] = run(None)
        require(row["actual"] == want, row)
        rows.append(row)

    test("worker-with-exact-packet", "wrong-peer", "identity", uid=WORKER)
    test("wrong-server", "wrong-broker", "endpoint", endpoint=WORKER)
    test("expired", "expired", "expiry")
    test("repeat", "consumed", "replay")
    test("real-revision-change", "stale", "current", current=changed)
    for field in (*scope, "nonce", "expires"):
        test("mismatch-" + field, "wrong-request", "binding", sent={field: "changed"})
    test("decline", "declined", answer="decline")
    # Deliberately demonstrate the outstanding issue. Fully automated code in
    # the reviewer identity can still produce a valid response.
    test("script-as-reviewer", "provisional")
    # The workspace process receives no special descriptor for this check.
    # Measure actual access to a synthetic broker-only decision file.
    marker = private / "test-record"
    marker.write_bytes(b"fixture")
    marker.chmod(0o600)
    if not BY_PID:
        os.chown(marker, BROKER, BROKER)

    def test_file():
        try:
            require(marker.read_bytes() == b"fixture", "marker")
            marker.write_bytes(b"changed")
        except PermissionError:
            require(not BY_PID, "unexpected file isolation")
        else:
            require(BY_PID, "unexpected exposure")

    require(os.waitpid(child(WORKER, test_file), 0)[1] == 0, "file check failed")
    require(marker.read_bytes() == (b"changed" if BY_PID else b"fixture"), "marker changed")
    return rows


def namespace(scope, changed, mount):
    require(os.getuid() == 0 and os.stat(mount).st_uid == 0, "namespace setup")
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1m,nodev,nosuid,noexec", "tmpfs", mount],
                   check=True)
    os.chdir(mount)
    os.chmod(".", 0o755)
    print(json.dumps(dict(cases=exercise_identities(scope, changed),
                          owner_proven=False, authority_granted=False), indent=2))


def mapping(groups=False):
    cmd = ["getsubids", *(["-g"] if groups else []), os.environ["USER"]]
    entries = subprocess.check_output(cmd, text=True).splitlines()
    return next(int(line.split()[-2]) for line in entries if int(line.split()[-1]) >= 3)


def real_task(t):
    from audit import start
    start(t)
    with t.ordinary() as c:
        _, error = c.call_tool("view_file", dict(file_path=t.target.name))
        require(not error, "read")
    status = t.status()
    call, = status["calls"]
    op = call["operation"]
    require(call["ledger_matched"] and call["completion"] == "completed", "missing evidence")
    scope = dict(task=status["task"], workspace=call["origin"], file=status["file"],
                 digest=status["current"], session=op["session"], client=op["client"],
                 revision=status["revision"], operation=op["id"],
                 consequence="Preserve this file during preview. No permission changes.",
                 version=1)
    revised = t.task("revise", t.id, "--revision", "1")
    require(revised["revision"] == 2, "no revision")
    return scope, dict(revision=revised["revision"])


if __name__ == "__main__":
    from audit import exercise, lab
    scope, changed = exercise(real_task)
    if sys.argv[1:] == ["pid"]:
        BY_PID = True
        cwd = Path.cwd()
        with tempfile.TemporaryDirectory(prefix="cc-process-") as tmp:
            try:
                os.chdir(tmp)
                results = exercise_identities(scope, changed)
            finally:
                os.chdir(cwd)
        print(json.dumps(dict(binary=lab.digest(lab.BINARY), cases=results, mode="same UID",
                              worker_changed_private_marker=True,
                              owner_proven=False, authority_granted=False), indent=2))
    elif sys.argv[1:] == ["uid"]:
        with tempfile.TemporaryDirectory(prefix="cc-review-role-", dir="/tmp") as tmp:
            # A trusted test driver supplies fixed synthetic contexts. The identities
            # exist only in this namespace and do not represent independent humans.
            source = Path(__file__).read_text().split('if __name__ == "__main__":')[0]
            cmd = ["unshare", "-U", "-m", "--propagation", "private",
                   f"--map-users=0:{os.getuid()}:1", f"--map-users=1:{mapping()}:3",
                   f"--map-groups=0:{os.getgid()}:1", f"--map-groups=1:{mapping(True)}:3",
                   sys.executable, "-IBS", "-c",
                   source + "\nnamespace(*json.load(sys.stdin))"]
            result = subprocess.run(cmd, input=json.dumps([scope, changed, tmp]), text=True,
                                    stdout=subprocess.PIPE, timeout=60)
            if result.returncode:
                raise SystemExit(result.returncode)
            print(json.dumps(dict(binary=lab.digest(lab.BINARY), **json.loads(result.stdout)), indent=2))
    else:
        raise SystemExit("choose uid or pid explicitly")

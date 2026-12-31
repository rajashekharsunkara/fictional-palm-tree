"""One disposable request. Public methods only receive values routed over private launcher pipes."""

import json
import time
from threading import Lock


class Refused(Exception):
    pass


def check(name, ok):
    if not ok:
        raise Refused(name)


def canon(value):
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    )


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def screen(request):
    q = request["scope"]
    return (
        f"Review {request['project']} / task {q['task']} / revision {q['revision']}\n"
        f"File {q['file']}\nRemove {request['before']}Insert {request['after']}{request['effect']}\n"
    )


class Preview:
    def __init__(self, reviewer, worker, scope, generation):
        self.reviewer = reviewer
        self.worker = worker
        self.baseline = canon(scope)
        self.generation = generation
        self.deadline = now() + 600_000_000_000
        self.lock = Lock()
        self.state = "empty"
        self.closed = False
        self.used = False

    def originate(self, channel, record):
        check("origin", channel is self.reviewer)
        check("once", self.state == "empty")
        check("baseline", canon(record["scope"]) == self.baseline)
        check(
            "fixture",
            record["project"] == "Demo"
            and record["before"] == "owner text\n"
            and record["after"] in ("proposal\n", "alternative\n")
            and record["effect"]
            == "Preview only. Leave the original untouched. No permissions.",
        )
        self.expected = canon(record)
        self.text = screen(record)
        self.state = "issued"

    def propose(self, channel, proposal):
        check("issued", self.state == "issued")
        self.state = "failed"
        check("worker", channel is self.worker)
        check("proposal", canon(proposal) == self.expected)
        self.state = "compared"

    def show(self, channel, text):
        check("compared", self.state == "compared")
        self.state = "failed"
        check("surface", channel is self.reviewer)
        check("wording", text == self.text)
        self.state = "shown"

    def cancel(self):
        with self.lock:
            self.closed = True

    def finish(self, channel, packet, current, live_generation, stored_generation):
        with self.lock:
            check("spent", not self.used)
            self.used = True
        check("shown", self.state == "shown")
        check("input", channel is self.reviewer)
        record, selection = packet
        check("answer", canon(record) == self.expected)
        check("explicit", selection in ("keep-preview", "decline"))
        snapshot = current()
        with self.lock:
            check("cancelled", not self.closed)
            check("current", canon(snapshot) == self.baseline)
            check("stored", stored_generation() == self.generation)
            check("pairing", live_generation() == self.generation)
            check("expired", now() < self.deadline)
            return "declined" if selection == "decline" else "unverified-preview"

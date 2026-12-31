"""One review, bound to its original channels. Historical output only."""

import secrets
import select
import time

from protocol import check

STEPS = (
    ("reviewer", "new"),
    ("broker", "bind"),
    ("worker", "write"),
    ("broker", "compare"),
    ("reviewer", "show"),
    ("broker", "render"),
    ("reviewer", "choose"),
    ("source", "sample"),
    ("broker", "finish"),
)


def time_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def disconnected(channels):
    poll = select.poll()
    for wire in channels.values():
        poll.register(wire, select.POLLRDHUP | select.POLLHUP | select.POLLERR)
    return bool(poll.poll(0))


class Request:
    def __init__(self, channels, pair):
        self.channels = dict(channels)
        self.id = secrets.token_hex(32)
        self.next = 0
        self.pair = pair
        self.expiry = time_ns() + 600_000_000_000
        self.terminal = False
        self.cancelled = False
        self.verdict = None

    def check_live(self):
        check("terminal", not self.terminal)
        check("lost", not disconnected(self.channels))
        check("cancelled", not self.cancelled)
        check("expired", time_ns() < self.expiry)

    def take(self, wire, packet):
        try:
            self.check_live()
            run, step, result = packet
            check("request", run == self.id)
            check("sequence", step == self.next and step < len(STEPS))
            role, operation = STEPS[self.next]
            check("channel", wire is self.channels[role])
            if operation == "write":
                check("delivery", result["delivery"] == "observed")
                result = result["proposal"]
            self.next += 1
            if operation == "finish":
                self.verdict = result
            return result
        except BaseException:
            self.terminal = True
            raise

    def publish(self, live, stored):
        try:
            self.check_live()
            check("pair", self.pair == live)
            check("record", self.pair == stored)
            check("verdict", self.verdict in ("unverified-preview", "declined"))
            return historical(self.verdict)
        finally:
            self.terminal = True


def historical(verdict):
    # No current-state claim is possible across an independent editor's next save.
    return {
        "result": verdict,
        "scope": "historical",
        "current": "unknown",
        "human": "unverified",
        "authority": False,
    }

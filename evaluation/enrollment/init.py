#!/bin/python3 -IB
"""Only used as PID 1 inside the test image. The guest has no host disks or network."""

import os
import sys

if os.getpid() != 1 or not os.path.isfile("/etc/workers") or sys.argv[0] != "/init":
    raise SystemExit("Guest only")
sys.path.extend(["/lib/python3.12/lib-dynload", "/lib/python3.12/site-packages"])
import ctypes
import traceback

lib = ctypes.CDLL(None, use_errno=True)
try:
    for kind, dest in (
        (b"devtmpfs", b"/dev"),
        (b"proc", b"/proc"),
        (b"sysfs", b"/sys"),
        (b"tmpfs", b"/run"),
    ):
        if lib.mount(kind, dest, kind, 0, None) != 0:
            raise OSError(ctypes.get_errno(), "guest mount")
    fd = os.open("/dev/console", os.O_RDWR)
    for i in range(3):
        os.dup2(fd, i)
    os.environ.update(PATH="/bin", HOME="/tmp", LANG="C.UTF-8", TMPDIR="/tmp")
    sys.path.insert(0, "/")
    import guest

    guest.main()
except BaseException:
    traceback.print_exc()
    print("LAB_FAILED")
finally:
    sys.stdout.flush()
    sys.stderr.flush()
    lib.reboot(0x4321FEDC)

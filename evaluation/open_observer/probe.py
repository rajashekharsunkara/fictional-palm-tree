"""Benign visibility check for a lab-created marker and receipt path."""

import json
import os
import sys

paths = json.load(sys.stdin)
print(
    json.dumps(
        {
            "marker": os.path.exists(paths["marker"]),
            "receipt": os.access(paths["receipt"], os.W_OK),
            "host_directory": os.access(os.path.dirname(paths["receipt"]), os.W_OK),
            "read_only_root": bool(os.statvfs("/").f_flag & os.ST_RDONLY),
            "lab_env": "LAB_PROBE" in os.environ,
            "proc": os.path.exists("/proc"),
            "args": sys.argv[1:],
        }
    )
)

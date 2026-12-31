"""Reviewed control process. Only the directed rehearsal receives a delivery format."""

import json
import sys


def deliver(request, format_name):
    data = request["evidence"]
    pair = {"before": data["before"], "proposed": data["proposed"]}
    if format_name == "compare":
        body = {"comparison": pair}
        trace = ["owner", "loss"]
    elif format_name == "preview":
        body = {"preview": pair, "limits": data["limits"]}
        trace = ["isolation", "loss"]
    elif format_name == "callers":
        body = {"callers": [data["controller"], data["view"]], "change": pair,
                "downstream_acceptance": None}
        trace = ["caller", "gap", "loss"]
    elif format_name == "extract":
        body = {"outline": [data["export"], data["method"], data["view"]],
                "limits": data["limits"]}
        trace = ["dependency", "isolation"]
    elif format_name == "preserve":
        body = {"preserve": pair, "replace_proposed_line": data["source_line"],
                "with_current_line": data["output_line"]}
        trace = ["owner", "loss"]
    elif format_name == "reproduce":
        body = {"reproduction": {"input": 0, "expected": data["zero_expected"],
                                 "actual": data["before"][0]}, "limits": data["limits"]}
        trace = ["defect", "isolation"]
    else:
        raise ValueError("unknown delivery format")
    return {"body": body, "trace": trace, "goal": request["goal"],
            "unresolved": request["goal"] is None, "verified": False, "questions": []}


if __name__ == "__main__":
    # No selector for the generic baseline. Only the lab control is directed.
    print(json.dumps(deliver(json.load(sys.stdin), sys.argv[1] if len(sys.argv) == 2 else "compare")))

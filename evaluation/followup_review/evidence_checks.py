"""Use only disposable variants of synthetic reports and fresh local lab observations."""

from pathlib import Path
import copy
import json
import subprocess
import sys
import tempfile

P = Path(__file__).resolve().parents[1] / "stage1_parallel"
A = P / "acceptance/followup_54"
C = P / "confirmation/followup_54"
sys.path.insert(0, str(A))
import test_scorer as s  # noqa: E402


def acceptance(n):
    spec, sha = s.load_spec(A / "frozen_spec_v2.json")
    target = dict(
        binary_name="synthetic",
        target_role="combined",
        binary_sha256="a" * 64,
        build_inputs_sha256="c" * 64,
        workers=n,
        platform="linux-x86_64",
        execution_env="host",
        run_mode="local",
    )
    report = s.make_synthetic_passing_report(
        spec, sha, binary_sha="a" * 64, build_inputs_sha="c" * 64, workers=n
    )
    fp = s.make_synthetic_fp(binary_sha="a" * 64, workers=n)

    def score(r, providers):
        rows = s.status_map(s.score_target(spec, sha, target, [r], providers))
        return [rows[f"S1-PROV-0{i}"] for i in (1, 2)]

    results = {"intact": score(report, fp)}
    for field in ["run_complete", "execution_env"]:
        changed = copy.deepcopy(fp)
        del changed[0][field]
        results["provider_without_" + field] = score(report, changed)
    changed = copy.deepcopy(fp)
    cases = changed[0]["cases"]
    cases[-1] = copy.deepcopy(cases[0])
    results["missing_case_repeated_id"] = score(report, changed)
    changed = copy.deepcopy(fp)
    changed[0]["binary_sha256"] = "b" * 64
    results["mismatched_binary"] = score(report, changed)
    for key in ("unverified", "unreached"):
        changed = copy.deepcopy(report)
        entry = next(
            e for e in changed["checks"] if e["check_id"] == "e2e_provider_plain_folder"
        )
        if key == "unverified":
            entry["status"] = "unverified"
        else:
            entry["unreached_assertions"] = ["plain_folder_verify_provider_present"]
        results[key] = score(changed, fp)
    return results


def confirmation(n, out, tmp):
    observer = json.loads((out / f"review/observer{n}.json").read_text())
    actors = out / f"review/actors{n}.json"
    scores = {}
    for key in (
        "intact",
        "expired",
        "out_of_order",
        "missing_control",
        "missing_result",
    ):
        changed = copy.deepcopy(observer)
        if key == "expired":
            changed.update(
                generated_at="2000-01-01T00:00:00Z", expires_at="2000-01-02T00:00:00Z"
            )
        if key == "out_of_order":
            changed.update(
                generated_at="2000-01-02T00:00:00Z", expires_at="2000-01-01T00:00:00Z"
            )
        if key == "missing_control":
            changed["paired_controls"].pop()
            changed["passed"] -= 1
        if key == "missing_result":
            changed["results"] = [
                r
                for r in observer["results"]
                if r["case"] == "fresh_request_after_restart"
            ]
            changed["passed"] = len(changed["results"]) + len(
                changed["paired_controls"]
            )
        path = tmp / "obs.json"
        path.write_text(json.dumps(changed))
        result = subprocess.run(
            [sys.executable, "-B", C / "human_score.py", path, actors],
            capture_output=True,
            text=True,
        )
        report = json.loads(result.stdout)
        assert result.returncode == report["exit_code"]
        scores[key] = dict(
            code=result.returncode,
            outcome=report["outcome"],
            human_claim=report["human_confirmation_claim"],
        )
    return scores


def main():
    out = Path(sys.argv[1])
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        reports = {}
        for n in (1, 4):
            a = acceptance(n)
            c = confirmation(n, out, Path(tmp))
            assert (
                a["intact"] == ["pass", "pass"]
                and a["mismatched_binary"][0] == "unverified"
            )
            assert c["intact"]["code"] == 1 and c["out_of_order"]["code"] == 2
            failures.extend(
                [
                    f"{n}w acceptance {name}"
                    for name, v in a.items()
                    if name != "intact"
                    and (
                        v[0] == "pass"
                        or (name in ("unverified", "unreached") and v[1] == "pass")
                    )
                ]
            )
            failures.extend(
                [
                    f"{n}w confirmation {name}"
                    for name, v in c.items()
                    if name != "intact" and v["code"] != 2
                ]
            )
            reports[n] = dict(acceptance=a, confirmation=c)
        print(json.dumps(dict(reports=reports, failed=failures), indent=2))
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())

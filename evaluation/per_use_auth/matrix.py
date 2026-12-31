"""Compile disposable faulty copies first. Run the same entire Java suite on each copy."""

import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PROOF = (HERE / "android/Proof.java").read_text()
CASES = {
    "hardware,": ("software",),
    "enforced,": ("software-enforcement",),
    "required,": ("no-auth",),
    "duration == -1 || duration == 0,": ("cached", "unknown-duration"),
    "requested == reported,": ("different-method",),
    "verified == 2 && denied == 3 && uncertain == 0,": (
        "incomplete",
        "missing-denial",
        "ambiguous-denial",
    ),
    "pending != null && returned == pending,": ("wrong-operation", "no-operation"),
    "actual == method,": ("wrong-callback",),
    "wording.equals(shown),": ("wrong-label",),
    "!used && current(),": ("late-callback", "cancelled-callback"),
}
MUTATIONS = [("check(" + expr, "check(true,", names) for expr, names in CASES.items()]
MUTATIONS.extend(
    [
        (
            "!Arrays.equals(message, received)",
            "false",
            ("changed-payload", "new-session"),
        ),
        ("!verifier.verify(signature)", "false", ("other-key",)),
        ("age >= 0 && age < LIFETIME_MS", "true", ("expired", "backwards")),
        (
            "if (used) return Result.REJECTED;",
            "",
            ("cancelled", "retry", "invalid-then-valid", "race"),
        ),
    ]
)


def compile_and_test():
    with tempfile.TemporaryDirectory() as raw:
        base = Path(raw)
        units = []
        names = []
        for i, (old, new, targets) in enumerate(MUTATIONS):
            if PROOF.count(old) != 1:
                raise ValueError(old)
            package = f"controls.c{i}"
            folder = base / package
            folder.mkdir()
            for file, src in (
                ("Proof.java", PROOF.replace(old, new)),
                ("Checks.java", (HERE / "Checks.java").read_text()),
            ):
                output = folder / file
                output.write_text(src.replace("org.codecompanion.authlab", package))
                units.append(output)
            names.append((package, targets))
        subprocess.run(
            [
                "java",
                "-m",
                "jdk.compiler/com.sun.tools.javac.Main",
                "-d",
                base,
                *units,
                HERE / "android/Proof.java",
                HERE / "Checks.java",
            ],
            check=True,
        )

        def run(package):
            lines = subprocess.check_output(
                ["java", "-cp", base, package + ".Checks"], text=True, timeout=20
            ).splitlines()
            result = dict(line.split() for line in lines)
            if len(result) != len(lines) or len(lines) != 28:
                raise ValueError("incomplete or duplicate cases")
            return result

        failed = {}
        for package, targets in names:
            result = run(package)
            for name in targets:
                expected = (
                    "8"
                    if name == "race"
                    else (
                        "accepted"
                        if name in sum(CASES.values(), ())
                        else "AUTHENTICATED_ONLY"
                    )
                )
                if result[name] != expected:
                    raise AssertionError((name, result[name]))
                failed[name] = result[name]
        rows = []
        for name, actual in run("org.codecompanion.authlab").items():
            want = {
                "accepted": "rejected",
                "AUTHENTICATED_ONLY": "REJECTED",
                "8": "1",
            }.get(failed.get(name), "AUTHENTICATED_ONLY")
            if actual != want:
                raise AssertionError((name, want, actual))
            rows.append(dict(case=name, disabled=failed.get(name), actual=actual))
        if len(failed) != 24:
            raise AssertionError("missing comparison")
        return dict(
            cases=rows,
            android_exercised=False,
            owner_proven=False,
            authority_granted=False,
        )


if __name__ == "__main__":
    print(json.dumps(compile_and_test(), indent=2))

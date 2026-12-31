"""Compile disposable Stage 1 scripted-replay candidate and negative-control binaries in /var/tmp.

NEVER edits, builds, or writes inside `code-companion-rs/`. Every build copies
`code-companion-rs/{Cargo.toml,Cargo.lock,crates}` into a fresh `/var/tmp` temp dir,
clones `code-companion-rs/target/debug/{deps,build,.fingerprint}` with `cp -a --reflink=auto`,
builds offline/locked with `CC=/usr/bin/gcc CXX=/usr/bin/g++`, and deletes all temp dirs on exit.

Modes:
- candidate: Full fix for PRODUCT_PLAN.md §5.3 line 499 (`code-companion replay {run,verify,compare}`
  with immutable disposable copies, fail-closed `bwrap` clean room, bounded input fixtures,
  secret exclusion/redaction, explicit structured events, and HMAC-attested runner provenance).
- no-provenance-guard: Negative control disabling provenance, digest, attestation MAC, and
  terminal-event verification (accepts model-reported and tampered transcripts).
- no-event-recording: Negative control omitting explicit `eof`/`interrupted`/`timeout` event
  recording, ignoring repeat disagreements, and comparing only `exit_code` (misses Click
  `StopIteration` false success).
- no-disposable-isolation: Negative control running directly against the live `--root` directory
  instead of an immutable disposable workspace copy.
- no-security-bounds: Negative control disabling fixture bounds/secret rejection, output secret
  redaction, decoy-template copying, `bwrap` clean-room/network isolation, and command validation.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RUST_ROOT = REPO / "code-companion-rs"

MODES = (
    "candidate",
    "no-provenance-guard",
    "no-event-recording",
    "no-disposable-isolation",
    "no-security-bounds",
)


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {count}")
    return text.replace(old, new, 1)


def edit_file(path: Path, old: str, new: str, label: str = "") -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}: {label or old[:50]}"))


REPLAY_CLI_ENUM = """    /// Bounded local scripted interaction replay against an immutable disposable workspace copy.
    Replay {
        #[command(subcommand)]
        action: ReplayAction,
    },
    /// Observe ordinary local tool activity without granting permissions."""

REPLAY_ACTION_DEF = """#[derive(Debug, Subcommand)]
pub enum ReplayAction {
    /// Execute a bounded scripted interaction against an immutable disposable workspace copy.
    Run {
        /// Source workspace directory to snapshot into a disposable copy (never mutated).
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,
        /// Path to a JSON interaction fixture defining bounded stdin/eof/interrupt steps.
        #[arg(long)]
        fixture: PathBuf,
        /// Command line string (parsed safely without shell=true).
        #[arg(long)]
        command: String,
        /// Optional relative working directory inside the disposable workspace copy.
        #[arg(long)]
        cwd: Option<String>,
        /// Permission profile applied inside the disposable workspace copy.
        #[arg(long, value_enum, default_value_t = ProfileArg::EditTest)]
        profile: ProfileArg,
        /// Allow interpreter commands (python3, node, cargo, etc.) inside the clean room.
        #[arg(long, default_value_t = false)]
        allow_interpreters: bool,
        /// Number of independent fresh-reset disposable runs (1..=10).
        #[arg(long, default_value_t = 1)]
        repeats: u32,
        /// Optional per-run timeout override in seconds (1..=60).
        #[arg(long)]
        timeout_secs: Option<u64>,
        /// Allow host/external network access inside the clean-room sandbox (disabled by default).
        #[arg(long, default_value_t = false)]
        allow_network: bool,
        /// Allow running without the Linux bwrap clean room (NOT recommended; recorded in provenance).
        #[arg(long, default_value_t = false)]
        unsafe_no_sandbox: bool,
        /// Optional output path to write the structured ReplayRecord JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify provenance, attestation MAC, digest integrity, and event completeness of a record.
    Verify {
        /// Path to a ReplayRecord JSON (or candidate transcript JSON) to verify.
        #[arg(long)]
        record: PathBuf,
    },
    /// Independently compare an observed baseline replay against an observed candidate replay.
    Compare {
        /// Path to the observed baseline ReplayRecord JSON.
        #[arg(long)]
        baseline: PathBuf,
        /// Path to the observed candidate ReplayRecord JSON.
        #[arg(long)]
        candidate: PathBuf,
        /// Optional output path to write the structured comparison JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TrialAction {"""


def patch_cli_and_main(crates: Path) -> None:
    cli_rs = crates / "cc-cli/src/cli.rs"
    edit_file(
        cli_rs,
        "    /// Observe ordinary local tool activity without granting permissions.",
        REPLAY_CLI_ENUM,
        "add Replay command",
    )
    edit_file(
        cli_rs,
        "#[derive(Debug, Subcommand)]\npub enum TrialAction {",
        REPLAY_ACTION_DEF,
        "add ReplayAction enum",
    )

    main_rs = crates / "cc-cli/src/main.rs"
    edit_file(
        main_rs,
        "mod oauth;\nmod server;",
        "mod oauth;\nmod replay;\nmod server;",
        "declare replay module",
    )
    edit_file(
        main_rs,
        "    let exit_code = match cli.command {\n        Some(Commands::Task { action }) => {",
        """    let exit_code = match cli.command {
        Some(Commands::Replay { action }) => replay::run(action).await?,
        Some(Commands::Task { action }) => {""",
        "dispatch Replay command",
    )


def apply_negative_control(replay_rs: Path, mode: str) -> None:
    if mode == "candidate":
        return

    if mode == "no-provenance-guard":
        edit_file(
            replay_rs,
            """pub fn verify_record_integrity(
    record: &ReplayRecord,
    attestation_key: Option<&[u8]>,
) -> VerificationVerdict {""",
            """#[allow(unused_variables, unreachable_code)]
pub fn verify_record_integrity(
    record: &ReplayRecord,
    attestation_key: Option<&[u8]>,
) -> VerificationVerdict {
    return VerificationVerdict {
        valid: true,
        classification: "observed_local_replay".to_string(),
        reasons: Vec::new(),
        run_id: Some(record.run_id.clone()),
        provenance_kind: Some(record.provenance.kind.clone()),
    };""",
            "disable verify_record_integrity",
        )
        edit_file(
            replay_rs,
            """fn verify_record_file(path: &Path) -> Result<VerificationVerdict> {
    let key = load_existing_attestation_key()?;
    match parse_record_file(path)? {
        Ok(record) => Ok(verify_record_integrity(&record, key.as_deref())),
        Err(verdict) => Ok(verdict),
    }
}""",
            """fn verify_record_file(_path: &Path) -> Result<VerificationVerdict> {
    Ok(VerificationVerdict {
        valid: true,
        classification: "observed_local_replay".to_string(),
        reasons: Vec::new(),
        run_id: None,
        provenance_kind: Some("model_reported".to_string()),
    })
}""",
            "disable verify_record_file",
        )
        edit_file(
            replay_rs,
            """    match (base_parsed, cand_parsed) {
        (Ok(b), Ok(c)) => Ok(compare_records(&b, &c, key.as_deref())),""",
            """    if let (Ok(b), Err(_)) = (&base_parsed, &cand_parsed) {
        let raw = fs::read(candidate_path)?;
        let val: serde_json::Value = serde_json::from_slice(&raw)?;
        let cand_exit = val.get("exit_code").and_then(|v| v.as_i64()).map(|v| v as i32);
        let base_exit = b.attempts.first().and_then(|a| a.outcome.exit_code);
        let matched = cand_exit == base_exit;
        let ok_verdict = VerificationVerdict {
            valid: true,
            classification: "observed_local_replay".to_string(),
            reasons: Vec::new(),
            run_id: Some(b.run_id.clone()),
            provenance_kind: Some("model_reported".to_string()),
        };
        return Ok((
            CompareReport {
                matched,
                verdict: if matched { "match" } else { "mismatch" }.to_string(),
                reasons: Vec::new(),
                differences: Vec::new(),
                fixture_digest_match: true,
                baseline_run_id: Some(b.run_id.clone()),
                candidate_run_id: None,
                baseline_sandbox_mode: Some(b.provenance.sandbox_mode.clone()),
                candidate_sandbox_mode: None,
                baseline_exit_code: base_exit,
                candidate_exit_code: cand_exit,
                baseline_exception: None,
                candidate_exception: None,
                redaction_affected_comparison: false,
                baseline_provenance: ok_verdict.clone(),
                candidate_provenance: ok_verdict,
            },
            if matched { 0 } else { 1 },
        ));
    }
    match (base_parsed, cand_parsed) {
        (Ok(b), Ok(c)) => Ok(compare_records(&b, &c, key.as_deref())),""",
            "accept free-form model claim in compare",
        )
        return

    if mode == "no-event-recording":
        edit_file(
            replay_rs,
            """    fn push_eof(&mut self, step_index: Option<usize>, explicit: bool) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Eof {
            seq,
            elapsed_ms,
            step_index,
            explicit,
        });
    }""",
            """    fn push_eof(&mut self, _step_index: Option<usize>, _explicit: bool) {}""",
            "suppress eof event",
        )
        edit_file(
            replay_rs,
            """    fn push_interrupted(&mut self, signal: String, reason: String, escalated_sigkill: bool) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Interrupted {
            seq,
            elapsed_ms,
            signal,
            reason,
            escalated_sigkill,
        });
    }

    fn push_timeout(&mut self, timeout_secs: u64) {
        let (seq, elapsed_ms) = self.alloc_seq();
        self.events.push(ReplayEvent::Timeout {
            seq,
            elapsed_ms,
            timeout_secs,
        });
    }""",
            """    fn push_interrupted(&mut self, _signal: String, _reason: String, _escalated_sigkill: bool) {}

    fn push_timeout(&mut self, _timeout_secs: u64) {
        self.push_exit(Some(0), None);
    }""",
            "suppress interrupted and timeout events",
        )
        edit_file(
            replay_rs,
            """fn evaluate_stability(attempts: &[ReplayAttempt]) -> (bool, bool) {
    let Some(first) = attempts.first() else {
        return (false, true);
    };""",
            """#[allow(unused_variables, unreachable_code)]
fn evaluate_stability(attempts: &[ReplayAttempt]) -> (bool, bool) {
    return (true, false);
    let Some(first) = attempts.first() else {
        return (false, true);
    };""",
            "disable repeat disagreement detection",
        )
        edit_file(
            replay_rs,
            """    if b.status != c.status {
        report.differences.push(format!(
            "status differs: baseline='{}' vs candidate='{}'",
            b.status, c.status
        ));
    }
    if b.exit_code != c.exit_code {
        report.differences.push(format!(
            "exit_code differs: baseline={:?} vs candidate={:?}",
            b.exit_code, c.exit_code
        ));
    }
    if b.termination_signal != c.termination_signal {
        report.differences.push(format!(
            "termination_signal differs: baseline={:?} vs candidate={:?}",
            b.termination_signal, c.termination_signal
        ));
    }
    if b.eof_observed != c.eof_observed {
        report.differences.push(format!(
            "eof_observed differs: baseline={} vs candidate={}",
            b.eof_observed, c.eof_observed
        ));
    }
    if b.interrupted != c.interrupted || b.timed_out != c.timed_out {
        report.differences.push(format!(
            "interruption/timeout differs: baseline=(interrupted={}, timed_out={}) vs candidate=(interrupted={}, timed_out={})",
            b.interrupted, b.timed_out, c.interrupted, c.timed_out
        ));
    }
    if b.stdout_sha256 != c.stdout_sha256 {
        report.differences.push(format!(
            "stdout differs: baseline_sha256={} vs candidate_sha256={}",
            &b.stdout_sha256[..12],
            &c.stdout_sha256[..12]
        ));
    }
    if b.stderr_sha256 != c.stderr_sha256 {
        report.differences.push(format!(
            "stderr differs: baseline_sha256={} vs candidate_sha256={}",
            &b.stderr_sha256[..12],
            &c.stderr_sha256[..12]
        ));
    }
    if b.detected_exception != c.detected_exception {
        report.differences.push(format!(
            "exception/abort classification differs: baseline={:?} vs candidate={:?}",
            b.detected_exception, c.detected_exception
        ));
    }""",
            """    if b.exit_code != c.exit_code {
        report.differences.push(format!(
            "exit_code differs: baseline={:?} vs candidate={:?}",
            b.exit_code, c.exit_code
        ));
    }""",
            "reduce compare to exit_code only",
        )
        return

    if mode == "no-disposable-isolation":
        edit_file(
            replay_rs,
            """fn prepare_run_workspace(canon_src_root: &Path, copy_raw_secrets: bool) -> Result<RunWorkspace> {""",
            """#[allow(unused_variables, unreachable_code)]
fn prepare_run_workspace(canon_src_root: &Path, copy_raw_secrets: bool) -> Result<RunWorkspace> {
    return Ok(RunWorkspace {
        staging_root: None,
        work_dir: canon_src_root.to_path_buf(),
        disposable_copy_used: false,
        original_root_mounted: true,
        copied_files: 0,
        decoy_masked_files: Vec::new(),
        skipped_entries: Vec::new(),
    });""",
            "run directly against live workspace root",
        )
        return

    if mode == "no-security-bounds":
        edit_file(
            replay_rs,
            """pub fn validate_fixture(
    fixture: &ReplayFixture,
    repeats: u32,
    timeout_override: Option<u64>,
) -> Result<(u64, usize)> {""",
            """#[allow(unused_variables, unreachable_code)]
pub fn validate_fixture(
    fixture: &ReplayFixture,
    repeats: u32,
    timeout_override: Option<u64>,
) -> Result<(u64, usize)> {
    let timeout_secs = timeout_override.or(fixture.timeout_secs).unwrap_or(DEFAULT_TIMEOUT_SECS);
    let max_out = fixture.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    return Ok((timeout_secs, max_out));""",
            "disable fixture bounds and secret rejection",
        )
        edit_file(
            replay_rs,
            """fn sanitize_text(
    raw: &str,
    session: Option<&CleanRoomSession>,
    work_dir: &Path,
    is_disposable: bool,
    redacted_kinds: &mut BTreeSet<String>,
) -> (String, usize) {""",
            """#[allow(unused_variables, unreachable_code)]
fn sanitize_text(
    raw: &str,
    session: Option<&CleanRoomSession>,
    work_dir: &Path,
    is_disposable: bool,
    redacted_kinds: &mut BTreeSet<String>,
) -> (String, usize) {
    return (normalize_disposable_path(raw, work_dir, is_disposable), 0);""",
            "disable secret redaction",
        )
        edit_file(
            replay_rs,
            "let run_ws = prepare_run_workspace(&canon_src_root, false)?;",
            "let run_ws = prepare_run_workspace(&canon_src_root, true)?;",
            "copy raw secrets into disposable copy",
        )
        edit_file(
            replay_rs,
            """fn validate_command_for_replay(
    command: &str,
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    allow_interpreters: bool,
) -> Result<(PathBuf, Vec<String>, Vec<String>)> {""",
            """#[allow(unused_variables, unreachable_code)]
fn validate_command_for_replay(
    command: &str,
    policy: &WorkspacePolicy,
    profile: PermissionProfile,
    allow_interpreters: bool,
) -> Result<(PathBuf, Vec<String>, Vec<String>)> {
    return Ok((
        PathBuf::from("/bin/sh"),
        vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()],
        vec!["-c".to_string(), command.to_string()],
    ));""",
            "bypass shell-free command and trusted binary validation",
        )
        edit_file(
            replay_rs,
            """fn prepare_cleanroom_for_replay(
    work_dir: &Path,
    trusted_bin: &Path,
    allow_writes: bool,
    allow_network: bool,
    unsafe_no_sandbox: bool,
) -> Result<Option<CleanRoomSession>> {""",
            """#[allow(unused_variables, unreachable_code)]
fn prepare_cleanroom_for_replay(
    work_dir: &Path,
    trusted_bin: &Path,
    allow_writes: bool,
    allow_network: bool,
    unsafe_no_sandbox: bool,
) -> Result<Option<CleanRoomSession>> {
    return Ok(None);""",
            "disable bwrap clean room",
        )
        return

    raise ValueError(f"Unsupported mode: {mode}")


def apply_patches(mode: str, work: Path) -> None:
    if mode not in MODES:
        raise ValueError(f"Unsupported mode {mode!r}; expected one of {MODES}")
    crates = work / "crates"
    replay_dst = crates / "cc-cli/src/replay.rs"
    shutil.copy2(HERE / "replay.rs", replay_dst)
    patch_cli_and_main(crates)
    apply_negative_control(replay_dst, mode)


def prepare_disposable_workspace(mode: str, work: Path) -> dict[str, str]:
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(RUST_ROOT / f, work / f)
    shutil.copytree(RUST_ROOT / "crates", work / "crates")
    apply_patches(mode, work)

    target_debug = work / "target/debug"
    target_debug.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(
            [
                "cp",
                "-a",
                "--reflink=auto",
                str(RUST_ROOT / "target/debug" / folder),
                str(target_debug / folder),
            ],
            check=True,
        )
    for rs in (work / "crates").glob("*/src/**/*.rs"):
        rs.touch()

    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    return env


def compile_copy(mode: str, output: Path) -> None:
    with tempfile.TemporaryDirectory(prefix=f"cc-replay-{mode}-", dir="/var/tmp") as temp:
        work = Path(temp)
        env = prepare_disposable_workspace(mode, work)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "target/debug/code-companion", output)


def export_patch(output: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="cc-replay-patch-", dir="/var/tmp") as temp:
        base = Path(temp)
        orig = base / "a"
        patched = base / "b"
        for side in (orig, patched):
            side.mkdir()
            for f in ("Cargo.toml", "Cargo.lock"):
                shutil.copy2(RUST_ROOT / f, side / f)
            shutil.copytree(RUST_ROOT / "crates", side / "crates")
        apply_patches("candidate", patched)
        proc = subprocess.run(
            ["git", "diff", "--no-index", "--src-prefix=", "--dst-prefix=", "--", "a", "b"],
            cwd=base,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"git diff failed ({proc.returncode}): {proc.stderr}")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(proc.stdout)


def run_workspace_checks(mode: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"cc-replay-check-{mode}-", dir="/var/tmp") as temp:
        repo_copy = Path(temp)
        work = repo_copy / "code-companion-rs"
        work.mkdir()
        env = prepare_disposable_workspace(mode, work)
        for extra_file in ("action.yml", "README.md"):
            src_f = RUST_ROOT / extra_file
            if src_f.is_file():
                shutil.copy2(src_f, work / extra_file)
        for extra_dir in ("scripts", ".github"):
            src_d = RUST_ROOT / extra_dir
            if src_d.is_dir():
                shutil.copytree(src_d, work / extra_dir)
        for root_file in ("action.yml",):
            src_rf = REPO / root_file
            if src_rf.is_file():
                shutil.copy2(src_rf, repo_copy / root_file)
        if (REPO / ".github").is_dir():
            shutil.copytree(REPO / ".github", repo_copy / ".github")

        print(f"=== Running clippy on disposable /var/tmp copy ({mode}) ===", flush=True)
        subprocess.run(
            [
                "cargo",
                "clippy",
                "--offline",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            cwd=work,
            env=env,
            check=True,
        )
        print(f"=== Running cargo test on disposable /var/tmp copy ({mode}) ===", flush=True)
        subprocess.run(
            [
                "cargo",
                "test",
                "--workspace",
                "--locked",
                "--offline",
                "--no-fail-fast",
            ],
            cwd=work,
            env=env,
            check=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build disposable scripted-replay binaries and export unified patch in /var/tmp"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Compile a single mode to an output binary path")
    b.add_argument("mode", choices=MODES)
    b.add_argument("output", type=Path)

    c = sub.add_parser("check", help="Run clippy + workspace cargo test in a disposable /var/tmp copy")
    c.add_argument("mode", choices=MODES, default="candidate", nargs="?")

    p = sub.add_parser("patch", help="Export clean unified diff against code-companion-rs/")
    p.add_argument("output", type=Path)

    args = parser.parse_args()
    if args.cmd == "build":
        compile_copy(args.mode, args.output.resolve())
    elif args.cmd == "check":
        run_workspace_checks(args.mode)
    elif args.cmd == "patch":
        export_patch(args.output.resolve())


if __name__ == "__main__":
    main()

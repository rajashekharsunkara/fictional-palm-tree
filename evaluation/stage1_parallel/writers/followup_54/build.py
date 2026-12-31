"""Deterministic disposable builder for Round 54 writers follow-up.

Builds strictly inside /var/tmp (or caller-supplied dir). Never edits checkout sources
or the original evaluation/stage1_parallel/writers/ directory.

Incremental patch (`candidate.patch`) applies cleanly on top of:
  evaluation/stage1_parallel/writers/evidence/candidate.patch
(and touches ONLY crates/cc-core/src/publish.rs — zero overlap with server.rs attribution).

Modes:
  followup-plain            Minimal incremental fix: default mode preserves existing inode
                            (guarded in-place) + O_CREAT|O_EXCL new files; observed mode
                            retains atomic RENAME_EXCHANGE + 0400 sealed archive.
  followup-probe            Same as followup-plain with deterministic pause/kill boundaries.
  exp-retain-both           Experimental: RENAME_EXCHANGE + bounded 0400 retention in BOTH modes.
  exp-inplace-both          Experimental: guarded in-place in BOTH modes for existing files
                            (RENAME_NOREPLACE retained archive for removals).
  exp-inplace-both-probe    Same as exp-inplace-both with pause/kill boundaries.
  ctrl-default-exchange-unlink  Adverse control: reverts DEFAULT_KEEP_INODE to RENAME_EXCHANGE+unlink.
  ctrl-default-no-precheck      Adverse control: disables DEFAULT_PRE_CHECK in publish_unobserved.
  ctrl-no-post-check        Original writers control (restored check on followup-plain base).
  ctrl-destructive-unlink   Original writers control.
  ctrl-unsealed             Original writers control.
  ctrl-unguarded-mode       Original writers control.
  ctrl-no-live-recheck      Original writers control.
  ctrl-unbounded            Original writers control.
  ctrl-leaky                Original writers control.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WRITERS = HERE.parent
REPO_ROOT = WRITERS.parents[2]
SRC_ROOT = REPO_ROOT / "code-companion-rs"

import importlib.util
_spec = importlib.util.spec_from_file_location("orig_writers_build", WRITERS / "build.py")
orig_build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(orig_build)

MODES = {
    "orig-writer-plain",
    "orig-writer-probe",
    "followup-plain",
    "followup-probe",
    "exp-retain-both",
    "exp-inplace-both",
    "exp-inplace-both-probe",
    "ctrl-default-exchange-unlink",
    "ctrl-default-no-precheck",
    "ctrl-no-post-check",
    "ctrl-destructive-unlink",
    "ctrl-unsealed",
    "ctrl-unguarded-mode",
    "ctrl-no-live-recheck",
    "ctrl-unbounded",
    "ctrl-leaky",
}

DEFAULT_INPLACE_FN = r'''    /// Clean non-observed publication path (used by unit tests and CLI/MCP without --observe-task).
    /// - New files: O_CREAT|O_EXCL via openat2(BENEATH|NO_SYMLINKS|NO_XDEV).
    /// - Existing regular single-link files: guarded inode-preserving in-place write
    ///   (avoids the Round 52 regression where RENAME_EXCHANGE + unlink left already-open
    ///   editor handles pointing at an unlinked inode with st_nlink == 0).
    ///   POSIX caveat: in-place writes have a TOCTOU window after the pre-write check
    ///   and are not crash-atomic against mid-write SIGKILL.
    fn publish_unobserved(
        root: &Path,
        path: &Path,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> io::Result<()> {
        let Ok(work_root) = open_dir_root(root) else {
            return match after {
                Some(bytes) => fs::write(path, bytes),
                None => fs::remove_file(path),
            };
        };
        let Ok((parent_fd, leaf, _)) = open_eligible_parent(&work_root, root, path, false) else {
            return match after {
                Some(bytes) => fs::write(path, bytes),
                None => fs::remove_file(path),
            };
        };

        let Some(expected) = before else {
            let bytes = after.ok_or(io::ErrorKind::InvalidData)?;
            let mut file = open_beneath(
                &parent_fd,
                &leaf,
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o600,
            )?;
            file.write_all(bytes)?;
            file.sync_all()?;
            return parent_fd.sync_all();
        };

        let Some(after_bytes) = after else {
            return match unlinkat_name(&parent_fd, &leaf) {
                Ok(()) => parent_fd.sync_all(),
                Err(e) => Err(e),
            };
        };

        /* DEFAULT_KEEP_INODE_START */
        let Ok(mut target) = open_beneath(&parent_fd, &leaf, libc::O_RDWR, 0) else {
            return fs::write(path, after_bytes);
        };
        let Ok(meta) = target.metadata() else {
            return fs::write(path, after_bytes);
        };
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != euid_raw()
            || meta.gid() != egid_raw()
            || meta.len() > MAX_FILE_BYTES
        {
            return fs::write(path, after_bytes);
        }
        let orig_stamp = inode_identity(&meta);
        boundary("default_before_write");
        /* DEFAULT_PRE_CHECK_START */
        let (cur_bytes, cur_meta) = read_stable_bytes(&target, MAX_FILE_BYTES)?;
        if inode_identity(&cur_meta) != orig_stamp || cur_bytes != expected {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Refused: file changed concurrently before in-place write",
            ));
        }
        /* DEFAULT_PRE_CHECK_END */
        boundary("default_toctou");
        std::io::Seek::seek(&mut target, std::io::SeekFrom::Start(0))?;
        let mid = after_bytes.len() / 2;
        if mid > 0 && mid < after_bytes.len() {
            target.write_all(&after_bytes[..mid])?;
            boundary("default_mid_write");
            target.write_all(&after_bytes[mid..])?;
        } else {
            target.write_all(after_bytes)?;
        }
        target.set_len(after_bytes.len() as u64)?;
        target.sync_all()?;
        parent_fd.sync_all()
        /* DEFAULT_KEEP_INODE_END */
    }'''

DEFAULT_EXCHANGE_UNLINK_BODY = r'''        let Ok(original) = open_beneath(&parent_fd, &leaf, libc::O_RDONLY, 0) else {
            return fs::write(path, after_bytes);
        };
        let Ok(meta) = original.metadata() else {
            return fs::write(path, after_bytes);
        };
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != euid_raw() || meta.gid() != egid_raw() || meta.len() > MAX_FILE_BYTES {
            return fs::write(path, after_bytes);
        }
        let permissions = meta.mode() & 0o7777;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        let stage_name = format!(".cc-stage-{}", hex::encode(nonce));
        let stage = prepare_file(&parent_fd, &stage_name, after_bytes, permissions)?;
        let stage_stamp = inode_identity(&stage.metadata()?);
        let orig_stamp = inode_identity(&meta);

        match renameat2_at(&parent_fd, &leaf, &parent_fd, &stage_name, RENAME_EXCHANGE) {
            Ok(()) => {
                let check = (|| -> io::Result<()> {
                    let moved = open_beneath(&parent_fd, &stage_name, libc::O_RDONLY, 0)?;
                    let (moved_bytes, moved_meta) = read_stable_bytes(&moved, MAX_FILE_BYTES)?;
                    if inode_identity(&moved_meta) != orig_stamp || moved_bytes != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "Refused: file changed concurrently before atomic exchange",
                        ));
                    }
                    Ok(())
                })();
                if let Err(err) = check {
                    let live_ok = open_beneath(&parent_fd, &leaf, libc::O_RDONLY, 0)
                        .and_then(|f| read_stable_bytes(&f, MAX_FILE_BYTES))
                        .is_ok_and(|(b, m)| inode_identity(&m) == stage_stamp && b == after_bytes);
                    if live_ok {
                        let _ = renameat2_at(&parent_fd, &leaf, &parent_fd, &stage_name, RENAME_EXCHANGE);
                    }
                    let _ = unlinkat_name(&parent_fd, &stage_name);
                    let _ = parent_fd.sync_all();
                    return Err(err);
                }
                let _ = unlinkat_name(&parent_fd, &stage_name);
                parent_fd.sync_all()
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) =>
            {
                let _ = unlinkat_name(&parent_fd, &stage_name);
                fs::write(path, after_bytes)
            }
            Err(e) => {
                let _ = unlinkat_name(&parent_fd, &stage_name);
                Err(e)
            }
        }'''

DEFAULT_RETAIN_BOTH_BODY = r'''        let Ok((_, store_base)) = resolve_store_base(root) else {
            return Err(io::Error::other("Refused: default retention store unavailable"));
        };
        let store_parent = private_directory(&store_base)?;
        let default_store = store_base.join("retained");
        match mkdirat_private(&store_parent, "retained", 0o700) {
            Ok(()) => store_parent.sync_all()?,
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => (),
            Err(e) => return Err(e),
        }
        let store = private_directory(&default_store)?;
        require(store.metadata()?.dev() == work_root.metadata()?.dev())?;
        try_flock_exclusive(&store)?;
        let mut count = 0usize;
        for entry in fs::read_dir(&default_store)? {
            let _ = entry?;
            count += 1;
        }
        if count >= SLOTS {
            return Err(io::Error::other(
                "Refused: default retained archive slot cap (8) exceeded",
            ));
        }
        let original = open_beneath(&parent_fd, &leaf, libc::O_RDONLY, 0)?;
        let (orig_bytes, stamp) = snapshot_live(&original)?;
        require(orig_bytes == expected)?;
        let permissions = stamp.mode() & 0o7777;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        let slot_name = format!(
            "{}-{}-{}-{}-{}",
            hex::encode(&nonce[0..4]),
            hex::encode(&nonce[4..6]),
            hex::encode(&nonce[6..8]),
            hex::encode(&nonce[8..10]),
            hex::encode(&nonce[10..16]),
        );
        mkdirat_private(&store, &slot_name, 0o700)?;
        let slot = open_dir_at(&store, &slot_name)?;
        let staged = prepare_file(&slot, "stage", after_bytes, permissions)?;
        let stage_stamp = inode_identity(&staged.metadata()?);
        let orig_stamp = inode_identity(&stamp);
        renameat2_at(&parent_fd, &leaf, &slot, "stage", RENAME_EXCHANGE)?;
        renameat2_at(&slot, "stage", &slot, "old", RENAME_NOREPLACE)?;
        let moved = open_beneath(&slot, "old", libc::O_RDONLY, 0)?;
        let (moved_bytes, moved_meta) = snapshot_live(&moved)?;
        if inode_identity(&moved_meta) != orig_stamp || moved_bytes != expected {
            rollback_exchange(
                &parent_fd,
                &leaf,
                &slot,
                "old",
                &original,
                &stamp,
                permissions,
                Some(&stage_stamp),
                after_bytes,
                false,
            );
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Refused: file changed concurrently before atomic exchange",
            ));
        }
        fchmod_mode(&moved, SEALED_MODE)?;
        prepare_file(&slot, "done", format!("ok:{slot_name}\n").as_bytes(), 0o600)?;
        parent_fd.sync_all()?;
        slot.sync_all()'''

OBSERVED_INPLACE_BLOCK = r'''        let mut sealed_by_us = false;
        let is_inplace = after.is_some();
        let (displaced_exists, exchanged_live) = if let Some(after_bytes) = after {
            // EXPERIMENTAL COMPARISON ONLY: in-place write preserving original inode.
            // Leaves a POSIX TOCTOU window after the pre-write check and is non-atomic on crash.
            let mut target = open_beneath(&parent_fd, leaf.as_str(), libc::O_RDWR, 0)?;
            // Save a backup copy of `before` (not the original inode) into slot/old.
            prepare_file(&slot, "old", expected, SEALED_MODE)?;
            sealed_by_us = true;
            let (cur_bytes, cur_meta) = snapshot_live(&target)?;
            require(inode_identity(&cur_meta) == inode_identity(&stamp) && cur_bytes == expected)?;
            boundary("default_toctou");
            std::io::Seek::seek(&mut target, std::io::SeekFrom::Start(0))?;
            let mid = after_bytes.len() / 2;
            if mid > 0 && mid < after_bytes.len() {
                target.write_all(&after_bytes[..mid])?;
                boundary("default_mid_write");
                target.write_all(&after_bytes[mid..])?;
            } else {
                target.write_all(after_bytes)?;
            }
            target.set_len(after_bytes.len() as u64)?;
            target.sync_all()?;
            let _ = is_inplace;
            (false, false)
        } else {
            /* NO_UNLINK_REMOVE_START */
            // Never unlink a potentially shared inode; displace privately without replacement.
            renameat2_at(&parent_fd, leaf.as_str(), &slot, "old", RENAME_NOREPLACE)?;
            (true, false)
            /* NO_UNLINK_REMOVE_END */
        };'''

PROBE_PAUSE_BODY = r'''
    if let Some(base) = std::env::var_os("TRIAL_PROBE") {
        let dir = std::path::Path::new(&base);
        if dir.join("armed").exists()
            && std::fs::read_to_string(dir.join("armed")).is_ok_and(|s| {
                let s = s.trim();
                s == _name
                    || (s.is_empty()
                        && !matches!(
                            _name,
                            "detached"
                                | "post_seal"
                                | "installed"
                                | "rollback"
                                | "pre_fchmod_restore"
                                | "marker"
                                | "dirsync"
                                | "default_toctou"
                                | "default_mid_write"
                        ))
            })
        {
            std::fs::write(dir.join("entered"), _name).unwrap();
            let start = std::time::Instant::now();
            while !dir.join("resume").exists() {
                assert!(start.elapsed().as_secs() < 15, "probe was not released");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }
'''


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    n = text.count(old)
    if n != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {n}")
    return text.replace(old, new)


def replace_region(text: str, start: str, end: str, replacement: str) -> str:
    s = text.index(start)
    e = text.index(end) + len(end)
    return text[:s] + replacement + text[e:]


def build_followup_publish(mode: str) -> str:
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode}")
    if mode == "orig-writer-plain":
        return orig_build.build_publish_source("candidate-plain")
    if mode == "orig-writer-probe":
        return orig_build.build_publish_source("candidate-probe")
    body = (WRITERS / "publish.rs").read_text()

    # Replace publish_unobserved with DEFAULT_INPLACE_FN
    start_marker = "    /// Clean non-observed publication path"
    end_marker = "    pub fn replace_or_remove("
    s = body.index(start_marker)
    e = body.index(end_marker)
    body = body[:s] + DEFAULT_INPLACE_FN + "\n\n" + body[e:]

    if mode != "followup-plain" and mode != "exp-retain-both" and mode != "exp-inplace-both":
        body = replace_once(body, "/* PAUSE */", PROBE_PAUSE_BODY, "PAUSE")

    if mode == "exp-retain-both":
        body = replace_region(
            body,
            "/* DEFAULT_KEEP_INODE_START */",
            "/* DEFAULT_KEEP_INODE_END */",
            DEFAULT_RETAIN_BOTH_BODY,
        )
    elif mode in ("exp-inplace-both", "exp-inplace-both-probe"):
        # Replace observed exchange branch with experimental in-place block.
        obs_start = "        let mut sealed_by_us = false;\n        let (displaced_exists, exchanged_live) = if let Some(after_bytes) = after {"
        obs_end = "            /* NO_UNLINK_REMOVE_END */\n        };"
        body = replace_region(body, obs_start, obs_end, OBSERVED_INPLACE_BLOCK)
        # Also skip RENAME_EXCHANGE `method` check for stage_stamp
        body = replace_once(
            body,
            '        let method = if is_exchange {\n            "rename_exchange"\n        } else {\n            "rename_noreplace"\n        };',
            '        let method = if is_exchange {\n            "inplace_backup"\n        } else {\n            "rename_noreplace"\n        };',
            "method",
        )
    elif mode == "ctrl-default-exchange-unlink":
        body = replace_region(
            body,
            "/* DEFAULT_KEEP_INODE_START */",
            "/* DEFAULT_KEEP_INODE_END */",
            DEFAULT_EXCHANGE_UNLINK_BODY,
        )
    elif mode == "ctrl-default-no-precheck":
        body = replace_region(
            body,
            "/* DEFAULT_PRE_CHECK_START */",
            "/* DEFAULT_PRE_CHECK_END */",
            "        // negative control: default pre-write check disabled",
        )
    elif mode in {
        "ctrl-no-post-check",
        "ctrl-destructive-unlink",
        "ctrl-unsealed",
        "ctrl-unguarded-mode",
        "ctrl-no-live-recheck",
        "ctrl-unbounded",
        "ctrl-leaky",
    }:
        # Apply the exact same guard removal as writers/build.py
        if mode == "ctrl-no-post-check":
            body = replace_region(
                body,
                "/* POST_CHECK_START */",
                "/* POST_CHECK_END */",
                "let _ = (&moved_bytes, &moved_meta); // negative control: post-swap check disabled",
            )
        elif mode == "ctrl-destructive-unlink":
            body = replace_region(
                body,
                "/* NO_UNLINK_REMOVE_START */",
                "/* NO_UNLINK_REMOVE_END */",
                "unlinkat_name(&parent_fd, leaf.as_str())?;\n            (false, false)",
            )
        elif mode == "ctrl-unsealed":
            body = replace_region(
                body,
                "/* SEAL_INODE_START */",
                "/* SEAL_INODE_END */",
                "let _ = &moved; // negative control: 0400 sealing disabled",
            )
            body = replace_region(
                body,
                "/* AUDIT_SEAL_START */",
                "/* AUDIT_SEAL_END */",
                "// negative control: seal audit disabled",
            )
        elif mode == "ctrl-unguarded-mode":
            body = replace_region(
                body,
                "/* GUARDED_MODE_START */",
                "/* GUARDED_MODE_END */",
                "// negative control: unconditional fchmod without sealed_by_us/identity/0400 recheck\n"
                "        let _ = (stamp, sealed_by_us);\n"
                "        boundary(\"pre_fchmod_restore\");\n"
                "        let _ = fchmod_mode(original, permissions);\n"
                "        let _ = original.sync_all();",
            )
        elif mode == "ctrl-no-live-recheck":
            body = replace_region(
                body,
                "/* LIVE_RECHECK_START */",
                "/* LIVE_RECHECK_END */",
                "let live_still_ours = true; // negative control: live-path recheck disabled",
            )
        elif mode == "ctrl-unbounded":
            body = replace_region(
                body,
                "/* AUDIT_WRITER_START */",
                "/* AUDIT_WRITER_END */",
                "// negative control: open-writer audit disabled",
            )
            body = replace_region(
                body,
                "/* AUDIT_QUOTA_START */",
                "/* AUDIT_QUOTA_END */",
                "// negative control: per-file quota audit disabled",
            )
            body = replace_region(
                body,
                "/* TOTAL_QUOTA_START */",
                "/* TOTAL_QUOTA_END */",
                "// negative control: total archive byte quota disabled",
            )
        elif mode == "ctrl-leaky":
            body = replace_region(
                body,
                "/* PRIVACY_FLAG_START */",
                "/* PRIVACY_FLAG_END */",
                "const ENFORCE_PRIVACY: bool = false;",
            )
    return body


def stage_clean_copy(dest: Path) -> None:
    shutil.copytree(
        SRC_ROOT,
        dest,
        ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
    )


def apply_orig_writer_patch(tree: Path) -> None:
    patch = (WRITERS / "evidence/candidate.patch").read_bytes()
    subprocess.run(
        ["git", "apply", "--whitespace=error", "-"],
        input=patch,
        cwd=tree,
        check=True,
    )


def write_incremental_patch(out_path: Path) -> None:
    orig_text = (WRITERS / "publish.rs").read_text()
    new_text = build_followup_publish("followup-plain")
    with tempfile.TemporaryDirectory(prefix="cc-w54-diff-", dir=os.environ.get("TMPDIR", "/var/tmp")) as tmp:
        a = Path(tmp) / "a/crates/cc-core/src/publish.rs"
        b = Path(tmp) / "b/crates/cc-core/src/publish.rs"
        a.parent.mkdir(parents=True)
        b.parent.mkdir(parents=True)
        a.write_text(orig_text)
        b.write_text(new_text)
        res = subprocess.run(
            [
                "diff",
                "-u",
                "--label",
                "a/crates/cc-core/src/publish.rs",
                "--label",
                "b/crates/cc-core/src/publish.rs",
                "a/crates/cc-core/src/publish.rs",
                "b/crates/cc-core/src/publish.rs",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        if res.returncode not in (0, 1):
            raise RuntimeError(res.stderr)
        header = (
            "diff --git a/crates/cc-core/src/publish.rs b/crates/cc-core/src/publish.rs\n"
            + res.stdout
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(header)
        print(f"wrote {out_path} ({len(header)} bytes)")


def cargo_env(target_dir: Path | None = None) -> dict:
    env = dict(
        os.environ,
        CC="/usr/bin/gcc",
        CXX="/usr/bin/g++",
        CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="/usr/bin/gcc",
        CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "2"),
    )
    if target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def build_binary(mode: str, out_bin: Path, target_dir: Path | None = None, tree_root: Path | None = None) -> None:
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode}")
    own_tree = tree_root is None
    if own_tree:
        tmp_obj = tempfile.TemporaryDirectory(prefix=f"cc-w54-b-{mode}-", dir=os.environ.get("TMPDIR", "/var/tmp"))
        tree = Path(tmp_obj.name) / "code-companion-rs"
        stage_clean_copy(tree)
        apply_orig_writer_patch(tree)
    else:
        tmp_obj = None
        tree = tree_root
    try:
        (tree / "crates/cc-core/src/publish.rs").write_text(build_followup_publish(mode))
        env = cargo_env(target_dir)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=tree,
            env=env,
            check=True,
        )
        built = (target_dir or (tree / "target")) / "debug/code-companion"
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built, out_bin)
        print(f"built {mode} -> {out_bin}")
    finally:
        if tmp_obj is not None:
            tmp_obj.cleanup()


def check_clean_copy(out_log: Path, seed_target: Path | None = None) -> None:
    """Apply writers/evidence/candidate.patch THEN followup_54/candidate.patch on a
    fresh second clean disposable copy, then run clippy and full workspace tests.
    """
    patch_path = HERE / "candidate.patch"
    if not patch_path.is_file():
        write_incremental_patch(patch_path)
    tmp_dir = Path(tempfile.mkdtemp(prefix="cc-w54-clean-", dir=os.environ.get("TMPDIR", "/var/tmp")))
    try:
        tree = tmp_dir / "code-companion-rs"
        stage_clean_copy(tree)
        apply_orig_writer_patch(tree)
        # round19_runtime resolves repo root as parent of CARGO_MANIFEST_DIR (tmp_dir/).
        if (REPO_ROOT / "action.yml").is_file() and not (tmp_dir / "action.yml").exists():
            shutil.copy2(REPO_ROOT / "action.yml", tmp_dir / "action.yml")
        if (REPO_ROOT / ".github").is_dir() and not (tmp_dir / ".github").exists():
            shutil.copytree(REPO_ROOT / ".github", tmp_dir / ".github")
        if (REPO_ROOT / "action.yml").is_file() and not (tree / "action.yml").exists():
            shutil.copy2(REPO_ROOT / "action.yml", tree / "action.yml")
        if seed_target is not None and seed_target.is_dir():
            subprocess.run(["cp", "-a", "--reflink=auto", str(seed_target), str(tree / "target")], check=True)
        inc_patch = patch_path.read_text()
        cfg_dir = tmp_dir / "config"
        cfg_dir.mkdir(mode=0o700)
        env = cargo_env()
        env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
        env["TMPDIR"] = str(tmp_dir)
        out_log.parent.mkdir(parents=True, exist_ok=True)
        parts = []
        r0 = subprocess.run(
            ["git", "apply", "--check", "--whitespace=error", "-"],
            input=inc_patch,
            cwd=tree,
            capture_output=True,
            text=True,
        )
        parts.append("=== git apply --check --whitespace=error followup_54/candidate.patch ===")
        parts.append(r0.stdout + r0.stderr + f"[exit={r0.returncode}]\n")
        if r0.returncode != 0:
            out_log.write_text("\n".join(parts))
            raise SystemExit(r0.returncode)
        subprocess.run(
            ["git", "apply", "--whitespace=error", "-"],
            input=inc_patch,
            cwd=tree,
            text=True,
            check=True,
        )
        r1 = subprocess.run(
            ["cargo", "clippy", "--workspace", "--all-targets", "--offline", "--locked", "--", "-D", "warnings"],
            cwd=tree,
            env=env,
            capture_output=True,
            text=True,
        )
        parts.append("=== cargo clippy --workspace --all-targets --offline --locked -- -D warnings ===")
        parts.append(r1.stdout + r1.stderr + f"[clippy exit={r1.returncode}]\n")
        r2 = subprocess.run(
            ["cargo", "test", "--workspace", "--offline", "--locked", "--no-fail-fast"],
            cwd=tree,
            env=env,
            capture_output=True,
            text=True,
        )
        parts.append("=== cargo test --workspace --offline --locked --no-fail-fast ===")
        parts.append(r2.stdout + r2.stderr + f"[test exit={r2.returncode}]\n")
        sanitized = "\n".join(parts).replace(str(Path.home()), "<HOME>").replace(str(tmp_dir), "<TMP>")
        out_log.write_text(sanitized)
        if r1.returncode != 0 or r2.returncode != 0:
            raise SystemExit(1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main():
    cmd = sys.argv[1]
    if cmd == "patch":
        write_incremental_patch(Path(sys.argv[2]))
    elif cmd == "publish-src":
        Path(sys.argv[3]).write_text(build_followup_publish(sys.argv[2]))
    elif cmd == "build":
        mode = sys.argv[2]
        out_bin = Path(sys.argv[3])
        target_dir = Path(sys.argv[4]) if len(sys.argv) > 4 else None
        tree_root = Path(sys.argv[5]) if len(sys.argv) > 5 else None
        build_binary(mode, out_bin, target_dir, tree_root)
    elif cmd == "check":
        seed = Path(sys.argv[3]) if len(sys.argv) > 3 else None
        check_clean_copy(Path(sys.argv[2]), seed_target=seed)
    else:
        raise SystemExit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()

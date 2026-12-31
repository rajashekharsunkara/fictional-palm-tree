"""Deterministic builder and patch generator for Stage 1 privacy-refusal candidate.

Touches ONLY two files relative to the Round 42 working tree (zero overlap with
writers/, confirmation/, or attribution/, zero Cargo.toml/Cargo.lock changes):
  1. crates/cc-core/src/tokens.rs
  2. crates/cc-verify/src/hooks.rs

Subcommands:
  diff <out_patch>                          Generate candidate.patch from working tree
  stage <patched|disabled_tokens|disabled_hooks> <dest_dir> [--tmp-dir /var/tmp]
                                            Prepare disposable Rust copy (apply + optional control)
  build <mode> <out_bin> [--tmp-dir /var/tmp] [--profile debug|release]
                                            Stage and compile cc-cli binary offline/locked
  build-controls <out_dir> [--tmp-dir /var/tmp]
                                            Build patched, disabled_tokens, and disabled_hooks
                                            binaries sharing one disposable target dir
  check <out_log> [--tmp-dir /var/tmp]      Second clean disposable copy: git apply --check,
                                            cargo clippy -D warnings, cargo test --workspace
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
RUST_ROOT = REPO_ROOT / "code-companion-rs"

TARGETS = [
    "crates/cc-core/src/tokens.rs",
    "crates/cc-verify/src/hooks.rs",
]


def _replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected 1 match for patch anchor, found {count}")
    return text.replace(old, new, 1)


def apply_tokens_fix(text: str) -> str:
    old = """    fs::create_dir_all(config_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700));
    }

    let json = serde_json::to_string_pretty(value)
        .map_err(|e| SecurityError::TokenError(format!("failed to serialize {filename}: {e}")))?;

    let tmp_name = format!(".{filename}.tmp.{}", random_hex(6)?);
    let tmp_path = config_dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(json.as_bytes())?;
    file.write_all(b"\\n")?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp_path, config_dir.join(filename))?;
    Ok(())"""

    new = """    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::symlink_metadata(config_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(SecurityError::TokenError(format!(
                        "refusing non-directory or symlink config path '{}'",
                        config_dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(config_dir)?;
            }
            Err(e) => return Err(e.into()),
        }
        fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            SecurityError::TokenError(format!(
                "failed to restrict config directory '{}' to 0700: {e}",
                config_dir.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(config_dir)?;
    }

    let json = serde_json::to_string_pretty(value)
        .map_err(|e| SecurityError::TokenError(format!("failed to serialize {filename}: {e}")))?;

    let tmp_name = format!(".{filename}.tmp.{}", random_hex(6)?);
    let tmp_path = config_dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    let write_res: Result<(), SecurityError> = (|| {
        file.write_all(json.as_bytes())?;
        file.write_all(b"\\n")?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                SecurityError::TokenError(format!(
                    "failed to restrict '{}' to 0600: {e}",
                    tmp_path.display()
                ))
            })?;
        }

        fs::rename(&tmp_path, config_dir.join(filename))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res"""
    out = _replace_once(text, old, new, "tokens.rs write_secure_json")

    test_block = """
#[cfg(test)]
mod privacy_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn write_secure_json_enforces_owner_only_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = tmp.path().join("cfg");
        write_secure_json(&cfg, "tokens.json", &serde_json::json!({"tokens": []}))
            .expect("write_secure_json should create private dir and file");
        assert_eq!(fs::symlink_metadata(&cfg).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(
            fs::symlink_metadata(cfg.join("tokens.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let sym = tmp.path().join("sym");
        std::os::unix::fs::symlink(&real_dir, &sym).unwrap();
        let err = write_secure_json(&sym, "tokens.json", &serde_json::json!({"tokens": []}))
            .expect_err("symlink config_dir must be refused");
        assert!(err.to_string().contains("symlink"), "unexpected error: {err}");
    }
}
"""
    return out + test_block


def apply_hooks_fix(text: str) -> str:
    old = """    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let encoded = hex_encode(&key);
    fs::write(&path, &encoded)?;
    set_owner_only_permissions(&path);
    Ok(key)
}"""
    new = """    let parent = path.parent().ok_or_else(|| {
        VerifyError::Hook(format!("Signing key path '{}' has no parent directory", path.display()))
    })?;
    ensure_owner_only_dir(parent)?;
    let mut key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let encoded = hex_encode(&key);
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(".hook_signing.key.tmp.{}", hex_encode(&suffix)));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res: Result<()> = (|| {
        use std::io::Write;
        file.write_all(encoded.as_bytes())?;
        file.sync_all()?;
        drop(file);
        set_owner_only_permissions(&tmp_path)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(key)
}"""
    out = _replace_once(text, old, new, "hooks.rs load_or_create_signing_key")

    old_perm = """#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {
    // Windows ACL hardening (e.g. `icacls` / user-only DACL) is required here; see doc comment.
}"""

    new_perm = """#[cfg(unix)]
fn ensure_owner_only_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(VerifyError::Hook(format!(
                    "Refusing non-directory or symlink config path '{}'",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        Err(e) => return Err(e.into()),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        VerifyError::Hook(format!(
            "Failed to restrict config directory '{}' to 0700: {e}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn ensure_owner_only_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VerifyError::Hook(format!(
            "Refusing non-regular or symlink signing key path '{}'",
            path.display()
        )));
    }
    let mut perms = meta.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms).map_err(|e| {
        VerifyError::Hook(format!(
            "Failed to restrict signing key '{}' to 0600: {e}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) -> Result<()> {
    // Windows ACL hardening (e.g. `icacls` / user-only DACL) is required here; see doc comment.
    Ok(())
}"""
    out = _replace_once(out, old_perm, new_perm, "hooks.rs set_owner_only_permissions")

    test_block = """
#[cfg(test)]
mod signing_key_privacy_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ensure_owner_only_dir_and_key_perms_fail_on_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = tmp.path().join("cfg");
        ensure_owner_only_dir(&cfg).expect("create owner-only dir");
        assert_eq!(fs::symlink_metadata(&cfg).unwrap().permissions().mode() & 0o777, 0o700);
        let key_path = cfg.join("hook_signing.key");
        fs::write(&key_path, "00").unwrap();
        set_owner_only_permissions(&key_path).expect("set 0600");
        assert_eq!(fs::symlink_metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);

        let real_dir = tmp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let sym = tmp.path().join("sym");
        std::os::unix::fs::symlink(&real_dir, &sym).unwrap();
        assert!(ensure_owner_only_dir(&sym).is_err(), "symlink config dir must be refused");
    }
}
"""
    return out + test_block


def generate_patch(out_patch: Path) -> None:
    chunks: list[str] = []
    for rel in TARGETS:
        orig_path = RUST_ROOT / rel
        orig_text = orig_path.read_text(encoding="utf-8")
        if rel.endswith("tokens.rs"):
            new_text = apply_tokens_fix(orig_text)
        else:
            new_text = apply_hooks_fix(orig_text)
        with tempfile.TemporaryDirectory(prefix="cc-a4-diff-", dir="/tmp") as td:
            a = Path(td) / "a"
            b = Path(td) / "b"
            a.write_text(orig_text, encoding="utf-8")
            b.write_text(new_text, encoding="utf-8")
            p = subprocess.run(
                ["diff", "-u", f"--label=a/{rel}", f"--label=b/{rel}", str(a), str(b)],
                capture_output=True,
                text=True,
                check=False,
            )
            if p.returncode != 1:
                raise RuntimeError(f"diff failed for {rel}: rc={p.returncode} err={p.stderr}")
            chunks.append(p.stdout)
    out_patch.write_text("".join(chunks), encoding="utf-8")


def copy_rust_workspace(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for item in ("Cargo.toml", "Cargo.lock", "action.yml"):
        src = RUST_ROOT / item
        if src.is_file():
            shutil.copy2(src, dest / item)
    shutil.copytree(RUST_ROOT / "crates", dest / "crates")
    smoke = RUST_ROOT / "scripts/e2e_smoke.py"
    if smoke.is_file():
        (dest / "scripts").mkdir(parents=True, exist_ok=True)
        shutil.copy2(smoke, dest / "scripts/e2e_smoke.py")
    nested_rel = RUST_ROOT / ".github/workflows/release.yml"
    if nested_rel.is_file():
        (dest / ".github/workflows").mkdir(parents=True, exist_ok=True)
        shutil.copy2(nested_rel, dest / ".github/workflows/release.yml")
    root_rel = REPO_ROOT / ".github/workflows/release.yml"
    if root_rel.is_file():
        (dest.parent / ".github/workflows").mkdir(parents=True, exist_ok=True)
        shutil.copy2(root_rel, dest.parent / ".github/workflows/release.yml")


def git_init_disposable(dest: Path) -> None:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(dest.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Disposable",
        "GIT_AUTHOR_EMAIL": "disposable@example.invalid",
        "GIT_COMMITTER_NAME": "Disposable",
        "GIT_COMMITTER_EMAIL": "disposable@example.invalid",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(dest), env=env, check=True)
    subprocess.run(["git", "add", "."], cwd=str(dest), env=env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "round42-baseline"], cwd=str(dest), env=env, check=True)


def apply_patch(dest: Path, patch_path: Path) -> None:
    subprocess.run(
        ["git", "apply", "--check", "--whitespace=error", str(patch_path)],
        cwd=str(dest),
        check=True,
    )
    subprocess.run(["git", "apply", "--whitespace=error", str(patch_path)], cwd=str(dest), check=True)


def disable_control(dest: Path, mode: str) -> None:
    if mode == "disabled_tokens":
        p = dest / "crates/cc-core/src/tokens.rs"
        txt = p.read_text(encoding="utf-8")
        old = """        fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            SecurityError::TokenError(format!(
                "failed to restrict config directory '{}' to 0700: {e}",
                config_dir.display()
            ))
        })?;"""
        new = "        let _ = fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700));"
        p.write_text(_replace_once(txt, old, new, "disable tokens guard"), encoding="utf-8")
    elif mode == "disabled_hooks":
        p = dest / "crates/cc-verify/src/hooks.rs"
        txt = p.read_text(encoding="utf-8")
        old_dir = """    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        VerifyError::Hook(format!(
            "Failed to restrict config directory '{}' to 0700: {e}",
            path.display()
        ))
    })"""
        new_dir = """    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())"""
        old_file = """    fs::set_permissions(path, perms).map_err(|e| {
        VerifyError::Hook(format!(
            "Failed to restrict signing key '{}' to 0600: {e}",
            path.display()
        ))
    })"""
        new_file = """    let _ = fs::set_permissions(path, perms);
    Ok(())"""
        txt = _replace_once(txt, old_dir, new_dir, "disable hooks dir guard")
        txt = _replace_once(txt, old_file, new_file, "disable hooks file guard")
        p.write_text(txt, encoding="utf-8")


def cargo_env(tmp_dir: str) -> dict[str, str]:
    env = dict(os.environ)
    env["CARGO_BUILD_JOBS"] = "2"
    env["TMPDIR"] = tmp_dir
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    return env


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("out_patch")

    p_stage = sub.add_parser("stage")
    p_stage.add_argument("mode", choices=["patched", "disabled_tokens", "disabled_hooks"])
    p_stage.add_argument("dest_dir")
    p_stage.add_argument("--patch", default=str(HERE / "candidate.patch"))

    p_build = sub.add_parser("build")
    p_build.add_argument("mode", choices=["patched", "disabled_tokens", "disabled_hooks"])
    p_build.add_argument("out_bin")
    p_build.add_argument("--tmp-dir", default="/var/tmp")
    p_build.add_argument("--profile", choices=["debug", "release"], default="debug")
    p_build.add_argument("--patch", default=str(HERE / "candidate.patch"))

    p_bc = sub.add_parser("build-controls")
    p_bc.add_argument("out_dir")
    p_bc.add_argument("--tmp-dir", default="/var/tmp")
    p_bc.add_argument("--profile", choices=["debug", "release"], default="debug")
    p_bc.add_argument("--patch", default=str(HERE / "candidate.patch"))

    p_check = sub.add_parser("check")
    p_check.add_argument("out_log")
    p_check.add_argument("--tmp-dir", default="/var/tmp")
    p_check.add_argument("--patch", default=str(HERE / "candidate.patch"))

    args = ap.parse_args()
    if args.cmd == "diff":
        out = Path(args.out_patch).resolve()
        generate_patch(out)
        print(f"{sha256_file(out)}  {out}")
        return 0

    if args.cmd == "stage":
        dest = Path(args.dest_dir).resolve()
        copy_rust_workspace(dest)
        git_init_disposable(dest)
        apply_patch(dest, Path(args.patch).resolve())
        disable_control(dest, args.mode)
        print(f"staged {args.mode} at {dest}")
        return 0

    if args.cmd == "build":
        td = Path(tempfile.mkdtemp(prefix=f"cc-a4-{args.mode}-", dir=args.tmp_dir)).resolve()
        try:
            ws = td / "code-companion-rs"
            copy_rust_workspace(ws)
            git_init_disposable(ws)
            apply_patch(ws, Path(args.patch).resolve())
            disable_control(ws, args.mode)
            cmd = ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"]
            if args.profile == "release":
                cmd.append("--release")
            subprocess.run(cmd, cwd=str(ws), env=cargo_env(args.tmp_dir), check=True)
            built = ws / "target" / args.profile / "code-companion"
            out_bin = Path(args.out_bin).resolve()
            out_bin.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(built, out_bin)
            out_bin.chmod(0o755)
            print(f"{sha256_file(out_bin)}  {out_bin}")
        finally:
            shutil.rmtree(td, ignore_errors=True)
        return 0

    if args.cmd == "build-controls":
        td = Path(tempfile.mkdtemp(prefix="cc-a4-controls-", dir=args.tmp_dir)).resolve()
        out_dir = Path(args.out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        env = cargo_env(args.tmp_dir)
        git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(td),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        try:
            ws = td / "code-companion-rs"
            copy_rust_workspace(ws)
            git_init_disposable(ws)
            apply_patch(ws, Path(args.patch).resolve())
            subprocess.run(["git", "add", "."], cwd=str(ws), env=git_env, check=True)
            subprocess.run(
                ["git", "-c", "user.name=Disposable", "-c", "user.email=d@e.invalid", "commit", "-q", "-m", "patched"],
                cwd=str(ws),
                env=git_env,
                check=True,
            )
            for mode in ("patched", "disabled_tokens", "disabled_hooks"):
                subprocess.run(["git", "checkout", "--", "."], cwd=str(ws), env=git_env, check=True)
                disable_control(ws, mode)
                cmd = ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"]
                if args.profile == "release":
                    cmd.append("--release")
                subprocess.run(cmd, cwd=str(ws), env=env, check=True)
                built = ws / "target" / args.profile / "code-companion"
                out_bin = out_dir / f"code-companion-{mode}"
                shutil.copy2(built, out_bin)
                out_bin.chmod(0o755)
                print(f"{mode}: {sha256_file(out_bin)}  {out_bin}", flush=True)
        finally:
            shutil.rmtree(td, ignore_errors=True)
        return 0

    if args.cmd == "check":
        td = Path(tempfile.mkdtemp(prefix="cc-a4-check-", dir=args.tmp_dir)).resolve()
        log_path = Path(args.out_log).resolve()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        env = cargo_env(args.tmp_dir)
        lines: list[str] = []
        rc_final = 0
        try:
            ws = td / "code-companion-rs"
            copy_rust_workspace(ws)
            git_init_disposable(ws)
            patch = Path(args.patch).resolve()
            for label, cmd in [
                ("git_apply_check", ["git", "apply", "--check", "--whitespace=error", str(patch)]),
                ("git_apply", ["git", "apply", "--whitespace=error", str(patch)]),
                ("cargo_clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--offline", "--locked", "--", "-D", "warnings"]),
                ("cargo_test", ["cargo", "test", "--workspace", "--offline", "--locked", "--no-fail-fast"]),
            ]:
                p = subprocess.run(cmd, cwd=str(ws), env=env, capture_output=True, text=True, check=False)
                lines.append(f"=== {label} rc={p.returncode} ===\n")
                if p.stdout:
                    lines.append(p.stdout)
                if p.stderr:
                    lines.append(p.stderr)
                if p.returncode != 0:
                    rc_final = p.returncode
                    if label in ("git_apply_check", "git_apply"):
                        break
        finally:
            shutil.rmtree(td, ignore_errors=True)
        log_path.write_text("".join(lines), encoding="utf-8")
        print(f"check finished rc={rc_final} log={log_path}")
        return rc_final

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

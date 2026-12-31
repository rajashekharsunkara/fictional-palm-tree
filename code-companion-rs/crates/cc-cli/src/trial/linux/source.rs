use super::*;
use std::process::{Command, Stdio};

pub(super) fn observe(root: &Path, output: &str, bytes: &[u8]) -> Result<Source> {
    let meta = root.metadata()?;
    let mut key = root.as_os_str().as_encoded_bytes().to_vec();
    key.extend(meta.dev().to_le_bytes());
    key.extend(meta.ino().to_le_bytes());
    let mut state = Source {
        workspace: sha256_hex(&key),
        git: "unavailable".into(),
        staged: None,
        unstaged: None,
        index_object: None,
        head_object: None,
    };
    let repo = root.join(".git");
    match fs::symlink_metadata(&repo) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            state.git = "no_root_git".into();
        }
        Ok(m) if m.is_dir() => {
            if let Ok((index, head, raw)) = selected(&repo, output, bytes) {
                state.git = if index.is_none() {
                    "not_indexed"
                } else {
                    "indexed"
                }
                .into();
                state.staged = Some(index != head);
                state.unstaged = index.as_ref().map(|entry| entry != &raw);
                state.index_object = index;
                state.head_object = head;
            }
        }
        _ => {}
    }
    Ok(state)
}

// A synthetic read-only repository. No source work tree, Git config, hooks,
// credentials, filters or network. Only direct SHA-1 repositories are supported.
// If this view cannot be built, the caller retains explicit unknown Git state.
fn selected(
    repo: &Path,
    output: &str,
    bytes: &[u8],
) -> Result<(Option<String>, Option<String>, String)> {
    let run = |args: &[&str], input: Option<&[u8]>| -> Result<String> {
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.env_clear().current_dir("/").args([
            "--kill-after=1s",
            "5s",
            "/usr/bin/bwrap",
            "--die-with-parent",
            "--unshare-all",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--dev",
            "/dev",
            "--dir",
            "/work",
            "--dir",
            "/repo",
            "--chdir",
            "/work",
        ]);
        for part in ["HEAD", "refs", "objects", "index", "packed-refs"] {
            let path = repo.join(part);
            if part == "packed-refs" && !path.try_exists()? {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if matches!(part, "objects" | "refs") {
                ensure!(meta.is_dir(), "Unsupported Git directory");
            } else {
                ensure!(meta.is_file() && meta.nlink() == 1, "Unsupported Git file");
            }
            cmd.arg("--ro-bind").arg(path).arg(format!("/repo/{part}"));
        }
        let mut child = cmd
            .args([
                "--remount-ro",
                "/",
                "/usr/bin/git",
                "--git-dir=/repo",
                "--work-tree=/work",
                "--no-optional-locks",
                "--no-replace-objects",
                "--literal-pathspecs",
                "-c",
                "protocol.allow=never",
                "-c",
                "core.fsmonitor=false",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .context("Missing pipe")?
            .write_all(input.unwrap_or_default());
        let mut output = Vec::new();
        let read = child
            .stdout
            .take()
            .context("Missing output")?
            .take(8193)
            .read_to_end(&mut output);
        let status = child.wait()?;
        sent?;
        read?;
        ensure!(
            status.success() && output.len() <= 8192,
            "Git view unavailable"
        );
        Ok(String::from_utf8(output)?)
    };
    let parse = |row: String, index: bool| -> Result<Option<String>> {
        if row.is_empty() {
            return Ok(None);
        }
        let fields = row
            .strip_suffix(&format!("\t{output}\0"))
            .context("Unexpected path")?
            .split(' ')
            .collect::<Vec<_>>();
        ensure!(
            fields.len() == 3 && matches!(fields[0], "100644" | "100755"),
            "Unsupported Git entry"
        );
        let oid = if index {
            ensure!(fields[2] == "0", "Unmerged index");
            fields[1]
        } else {
            ensure!(fields[1] == "blob", "Expected blob");
            fields[2]
        };
        ensure!(
            oid.len() == 40 && oid.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid object ID"
        );
        Ok(Some(format!("{} {oid}", fields[0])))
    };
    let index = parse(
        run(&["ls-files", "--stage", "-z", "--", output], None)?,
        true,
    )?;
    let head = parse(run(&["ls-tree", "-z", "HEAD", "--", output], None)?, false)?;
    let oid = run(&["hash-object", "--no-filters", "--stdin"], Some(bytes))?;
    let mode = if repo
        .parent()
        .context("Missing root")?
        .join(output)
        .symlink_metadata()?
        .mode()
        & 0o100
        != 0
    {
        "100755"
    } else {
        "100644"
    };
    Ok((index, head, format!("{mode} {}", oid.trim())))
}

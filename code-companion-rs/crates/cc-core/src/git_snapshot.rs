//! Per-command Git configuration for macOS Seatbelt. Git reads the generated config from a
//! private common directory while its index, refs and objects still belong to the real repo.

use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::{Builder, TempDir};

use crate::{contains_secret, READ_ONLY_GIT_SUBCOMMANDS};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const TEMP_BASE: &str = if cfg!(target_os = "macos") {
    "/private/tmp"
} else {
    "/tmp"
};
type Entries = Vec<(String, String)>;
type Result<T> = std::result::Result<T, &'static str>;

pub struct GitConfigSnapshot {
    _directory: TempDir,
    common: PathBuf,
    git_dir: PathBuf,
    work_tree: PathBuf,
}

impl GitConfigSnapshot {
    /// Prepare an isolated Git common dir, or leave ordinary Git discovery in effect outside a repo.
    pub fn for_command(
        argv: &[String],
        cwd: &Path,
        roots: &[&Path],
        home: Option<&Path>,
        xdg_config: Option<&Path>,
    ) -> Result<Option<Self>> {
        let Some((program, rest)) = argv.split_first() else {
            return Ok(None);
        };
        if Path::new(program).file_name() != Some(OsStr::new("git")) {
            return Ok(None);
        }
        let rest = if rest.first().is_some_and(|arg| arg == "--no-pager") {
            &rest[1..]
        } else {
            rest
        };
        let subcommand = rest.first().map_or("", String::as_str);
        if matches!(subcommand, "--version" | "version") {
            return Ok(None);
        }
        if !READ_ONLY_GIT_SUBCOMMANDS.contains(&subcommand)
            && !matches!(subcommand, "add" | "commit")
        {
            return Err("use the command working directory and a supported Git subcommand");
        }
        let Some(repo) = Repository::discover(cwd, roots)? else {
            return Ok(None);
        };

        if roots
            .iter()
            .any(|root| Path::new(TEMP_BASE).starts_with(root))
        {
            return Err("the Git config snapshot must be outside all workspace roots");
        }

        let local = parse_config(&repo.common.join("config"))
            .map_err(|_| "repository Git config is missing, unreadable, or malformed")?;
        let mut worktree_config = false;
        let mut settings = Vec::new();
        for (key, value) in local {
            if key == "extensions.worktreeconfig" {
                worktree_config = boolean(&value).ok_or("invalid Git worktree setting")?;
            } else {
                repo.add_setting(&mut settings, key, value)?;
            }
        }

        // Validate the per-worktree file even when the extension is disabled. Omit the
        // extension and fold active settings into the snapshot so Git never reopens that file.
        if let Some(entries) = optional_config(&repo.git_dir.join("config.worktree"))? {
            let mut worktree_settings = Vec::new();
            for (key, value) in entries {
                repo.add_setting(&mut worktree_settings, key, value)?;
            }
            if worktree_config {
                settings.extend(worktree_settings);
            }
        }

        if subcommand == "commit" {
            let identity = global_identity(&settings, home, xdg_config)?;
            settings.splice(..0, identity);
        }

        let directory = Builder::new()
            .prefix("cc-git-")
            .tempdir_in(TEMP_BASE)
            .map_err(|_| "cannot create private Git config snapshot")?;
        let common = directory
            .path()
            .canonicalize()
            .map_err(|_| "cannot resolve Git config snapshot")?;
        if !common.is_absolute() || roots.iter().any(|root| common.starts_with(root)) {
            return Err("the Git config snapshot must be outside all workspace roots");
        }
        write_config(&common.join("config"), &settings)
            .map_err(|_| "cannot write private Git config snapshot")?;

        // These names are Git's shared repository paths. Git creates logs in the real
        // Git directory on the first commit, so the logs link can start out dangling.
        for name in ["objects", "refs", "logs", "info", "packed-refs", "shallow"] {
            symlink(repo.common.join(name), common.join(name))
                .map_err(|_| "cannot route Git repository metadata")?;
        }
        Ok(Some(Self {
            _directory: directory,
            common,
            git_dir: repo.git_dir,
            work_tree: repo.work_tree,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.common
    }

    pub fn environment(&self) -> [(&'static str, &Path); 3] {
        [
            ("GIT_COMMON_DIR", &self.common),
            ("GIT_DIR", &self.git_dir),
            ("GIT_WORK_TREE", &self.work_tree),
        ]
    }
}

struct Repository {
    work_tree: PathBuf,
    git_dir: PathBuf,
    common: PathBuf,
}

impl Repository {
    fn discover(cwd: &Path, roots: &[&Path]) -> Result<Option<Self>> {
        let cwd = cwd
            .canonicalize()
            .map_err(|_| "cannot resolve the Git working directory")?;
        let mut ancestors = cwd
            .ancestors()
            .take_while(|dir| roots.iter().any(|root| dir.starts_with(root)));
        let marker = loop {
            let Some(dir) = ancestors.next() else {
                return Ok(None);
            };
            let path = dir.join(".git");
            match fs::symlink_metadata(&path) {
                Ok(metadata) => break (dir, path, metadata),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot inspect the repository .git entry"),
            }
        };

        let (work_tree, marker, metadata) = marker;
        let git_dir = if metadata.is_dir() {
            checked_directory(&marker, roots)?
        } else if metadata.is_file() {
            let contents =
                read_small_file(&marker).map_err(|_| "cannot read repository gitfile")?;
            let gitdir = std::str::from_utf8(&contents)
                .ok()
                .and_then(|text| text.trim_end_matches(['\r', '\n']).strip_prefix("gitdir: "))
                .ok_or("malformed repository gitfile")?;
            checked_directory(&work_tree.join(metadata_path(gitdir)?), roots)?
        } else {
            return Err("repository .git entry must be a directory or a regular gitfile");
        };

        let common = match read_small_file(&git_dir.join("commondir")) {
            Ok(bytes) => {
                let relative = std::str::from_utf8(&bytes)
                    .map_err(|_| "invalid Git common directory marker")?
                    .trim_end_matches(['\r', '\n']);
                checked_directory(&git_dir.join(metadata_path(relative)?), roots)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => git_dir.clone(),
            Err(_) => return Err("cannot read the Git common directory marker"),
        };
        if !protected_metadata_dir(&common)
            || (common != git_dir && git_dir.parent() != Some(common.join("worktrees").as_path()))
        {
            return Err(
                "Git metadata must use a standard .git, submodule, or linked worktree layout",
            );
        }

        Ok(Some(Self {
            work_tree: work_tree.to_path_buf(),
            git_dir,
            common,
        }))
    }

    fn add_setting(&self, entries: &mut Entries, key: String, value: String) -> Result<()> {
        if key == "core.worktree" {
            if token_like(&value) {
                return Err("Git config contains an invalid or potentially sensitive value");
            }
            let target = metadata_path(&value)?;
            if self.git_dir.join(target).canonicalize().ok().as_deref() != Some(&self.work_tree) {
                return Err("Git core.worktree does not match the selected working tree");
            }
            // Git receives the canonical working tree in its environment.
        } else {
            validate_setting(&key, &value)?;
            entries.push((key, value));
        }
        Ok(())
    }
}

fn metadata_path(value: &str) -> Result<&Path> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err("invalid Git metadata path");
    }
    Ok(Path::new(value))
}

fn checked_directory(path: &Path, roots: &[&Path]) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .map_err(|_| "cannot resolve Git metadata directory")?;
    if path.is_dir() && roots.iter().any(|root| path.starts_with(root)) {
        Ok(path)
    } else {
        Err("Git metadata directory is outside the allowed workspace roots")
    }
}

fn protected_metadata_dir(path: &Path) -> bool {
    path.file_name() == Some(OsStr::new(".git"))
        || path.ancestors().any(|parent| {
            parent.file_name() == Some(OsStr::new("modules"))
                && parent.parent().and_then(Path::file_name) == Some(OsStr::new(".git"))
        })
}

fn open_at(directory: &File, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
    let name = CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: The directory fd and NUL-terminated entry name outlive the call.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_small_file(path: &Path) -> io::Result<Vec<u8>> {
    let parent = path
        .parent()
        .filter(|path| path.is_absolute())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let no_links = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open("/")?;
    // Pin each directory while opening the next component. A concurrent rename cannot
    // redirect a checked config path through a symlink into another repository or home.
    for component in parent.components().skip(1) {
        let Component::Normal(entry) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        directory = open_at(
            &directory,
            entry,
            libc::O_RDONLY | libc::O_DIRECTORY | no_links,
        )?;
    }
    let file = open_at(
        &directory,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | no_links,
    )?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_CONFIG_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn parse_config(path: &Path) -> io::Result<Entries> {
    // Parse a bounded copy using Git's own grammar with includes explicitly disabled.
    // Stderr can quote untrusted config. Keep it private even when parsing fails.
    let bytes = read_small_file(path)?;
    let mut input = tempfile::tempfile_in(TEMP_BASE)?;
    input.write_all(&bytes)?;
    input.rewind()?;
    let output = Command::new("/usr/bin/git")
        .args(["config", "--no-includes", "--file", "-", "--null", "--list"])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::from(input))
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let output = std::str::from_utf8(&output.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(output
        .split_terminator('\0')
        .map(|entry| {
            let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
            (key.to_string(), value.to_string())
        })
        .collect())
}

fn optional_config(path: &Path) -> Result<Option<Entries>> {
    match parse_config(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("optional Git config is unreadable or malformed"),
    }
}

fn global_identity(
    local: &Entries,
    home: Option<&Path>,
    xdg_config: Option<&Path>,
) -> Result<Entries> {
    let missing = |key: &str| !local.iter().any(|(entry, _)| entry == key);
    let mut entries = Vec::new();
    if !missing("user.name") && !missing("user.email") {
        return Ok(entries);
    }

    // Same precedence as Git. No global config is mounted, and includes are ignored.
    let default_xdg = home.map(|home| home.join(".config"));
    let paths = [
        xdg_config
            .filter(|path| path.is_absolute())
            .or(default_xdg.as_deref())
            .map(|path| path.join("git/config")),
        home.map(|home| home.join(".gitconfig")),
    ];
    for path in paths.into_iter().flatten() {
        let parent = path.parent().expect("global config parent");
        let parent = match parent.canonicalize() {
            Ok(parent) => parent,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return Err("global Git config directory is unreadable"),
        };
        let path = parent.join(path.file_name().expect("global config filename"));
        if let Some(settings) = optional_config(&path)? {
            for (key, value) in settings {
                if matches!(key.as_str(), "user.name" | "user.email") && missing(&key) {
                    validate_setting(&key, &value)?;
                    entries.push((key, value));
                }
            }
        }
    }
    Ok(entries)
}

fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn token_like(value: &str) -> bool {
    !contains_secret(value).is_empty()
        || value
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
            .any(|part| {
                part.len() >= 24
                    && (part.bytes().all(|byte| byte.is_ascii_hexdigit())
                        || (part.bytes().any(|byte| byte.is_ascii_alphabetic())
                            && part.bytes().any(|byte| byte.is_ascii_digit())))
            })
}

fn validate_setting(key: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 2048
        || value.chars().any(char::is_control)
        || token_like(value)
    {
        return Err("Git config contains an invalid or potentially sensitive value");
    }
    let allowed = match key {
        "core.repositoryformatversion" => matches!(value, "0" | "1"),
        "core.bare" => boolean(value) == Some(false),
        "core.filemode"
        | "core.ignorecase"
        | "core.precomposeunicode"
        | "core.symlinks"
        | "core.protecthfs"
        | "core.protectntfs"
        | "core.quotepath"
        | "core.safecrlf" => boolean(value).is_some(),
        "core.autocrlf" => value == "input" || boolean(value).is_some(),
        "core.logallrefupdates" => value == "always" || boolean(value).is_some(),
        "core.eol" => matches!(value, "lf" | "crlf" | "native"),
        "user.name" => value.len() <= 128 && !value.contains(['<', '>']),
        "user.email" => {
            value.len() <= 254
                && value.split_once('@').is_some_and(|(local, domain)| {
                    ref_name(local)
                        && !domain.is_empty()
                        && domain
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                })
        }
        _ => {
            let Some((section, subsection, field)) = subsection_key(key) else {
                return Err("Git config contains a setting outside the safe allowlist");
            };
            let allowed_value = match (section, field) {
                ("remote", "url" | "pushurl") | ("submodule", "url") => safe_url(value),
                ("remote", "fetch") => value
                    .trim_start_matches('+')
                    .split_once(':')
                    .is_some_and(|(from, to)| fetch_ref(from) && fetch_ref(to)),
                ("branch", "remote") => ref_name(value),
                ("branch", "merge") => value.starts_with("refs/heads/") && ref_name(value),
                ("branch", "rebase") | ("submodule", "active") => boolean(value).is_some(),
                _ => return Err("Git config contains a setting outside the safe allowlist"),
            };
            if !ref_name(subsection) || token_like(subsection) {
                return Err("Git config contains an invalid or potentially sensitive subsection");
            }
            allowed_value
        }
    };
    if allowed {
        Ok(())
    } else {
        Err("Git config contains an unsafe or unsupported setting value")
    }
}

fn ref_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/' | b'+')
        })
}

fn fetch_ref(value: &str) -> bool {
    value.starts_with("refs/") && ref_name(value.strip_suffix('*').unwrap_or(value))
}

fn safe_url(value: &str) -> bool {
    // Parse only simple HTTP(S) repository URLs with no userinfo, query, fragment,
    // encoded characters, alternate protocols or scp-style usernames.
    if value.contains(['@', '?', '#', '%', '\\']) {
        return false;
    }
    url::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "https" | "http")
            && url.has_host()
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'/' | b'_' | b'-')
            })
    })
}

fn subsection_key(key: &str) -> Option<(&str, &str, &str)> {
    let (section, rest) = key.split_once('.')?;
    let (subsection, field) = rest.rsplit_once('.')?;
    Some((section, subsection, field))
}

fn write_config(path: &Path, entries: &Entries) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    for (key, value) in entries {
        let field = if let Some((section, subsection, field)) = subsection_key(key) {
            writeln!(file, "[{section} \"{subsection}\"]")?;
            field
        } else {
            let (section, field) = key.split_once('.').expect("validated Git config key");
            writeln!(file, "[{section}]")?;
            field
        };
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        writeln!(file, "\t{field} = \"{value}\"")?;
    }
    file.set_permissions(fs::Permissions::from_mode(0o400))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(cwd: &Path, args: &[&str]) -> String {
        let output = Command::new("/usr/bin/git")
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn command(cwd: &Path, args: &[&str], snapshot: &GitConfigSnapshot) -> String {
        let output = Command::new("/usr/bin/git")
            .current_dir(cwd)
            .args(args)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .envs(snapshot.environment())
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fixture() -> TempDir {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "-b", "main"]);
        repo
    }

    fn prepare(
        cwd: &Path,
        roots: &[&Path],
        subcommand: &str,
        home: Option<&Path>,
    ) -> Result<GitConfigSnapshot> {
        let argv = ["git".to_string(), subcommand.to_string()];
        GitConfigSnapshot::for_command(&argv, cwd, roots, home, None)
            .map(|snapshot| snapshot.expect("expected Git snapshot"))
    }

    #[test]
    fn snapshot_routes_first_commit_and_git_reads_with_global_identity() {
        let repo = fixture();
        let root = repo.path().canonicalize().unwrap();
        let home = tempfile::tempdir().unwrap();
        fs::write(
            home.path().join(".gitconfig"),
            "[user]\nname = Global Fixture\nemail = fixture@example.invalid\n[credential]\nhelper = fixture\n",
        )
        .unwrap();
        git(
            &root,
            &["remote", "add", "origin", "https://example.invalid/fixture"],
        );
        let config = root.join(".git/config");
        let before = fs::read(&config).unwrap();
        fs::write(root.join("message"), "first\n").unwrap();
        let snapshot = prepare(&root, &[&root], "commit", Some(home.path())).unwrap();
        let rendered = fs::read_to_string(snapshot.path().join("config")).unwrap();
        assert!(!rendered.contains("credential"));
        assert!(command(&root, &["status", "--short"], &snapshot).contains("?? message"));
        command(&root, &["add", "message"], &snapshot);
        assert!(command(&root, &["diff", "--cached"], &snapshot).contains("+first"));
        command(&root, &["commit", "-m", "first"], &snapshot);
        assert_eq!(
            git(&root, &["log", "-1", "--format=%an <%ae>"]).trim(),
            "Global Fixture <fixture@example.invalid>"
        );
        assert_eq!(
            command(&root, &["log", "-1", "--format=%s"], &snapshot).trim(),
            "first"
        );
        assert!(root.join(".git/logs/refs/heads/main").is_file());
        assert_eq!(fs::read(config).unwrap(), before);
    }

    #[test]
    fn snapshot_rechecks_every_repository_and_worktree_config() {
        let repo = fixture();
        let root = repo.path().canonicalize().unwrap();
        let config = root.join(".git/config");
        let good = fs::read_to_string(&config).unwrap();
        assert!(prepare(&root, &[&root], "status", None).is_ok());
        for unsafe_setting in [
            "[remote \"origin\"]\nurl = https://fixture:placeholder@example.invalid/repo",
            "[remote \"origin\"]\nurl = https://example.invalid/repo?access=placeholder",
            "[http]\nextraheader = Authorization: placeholder",
            "[credential]\nhelper = store",
            "[include]\npath = missing-file",
            "[includeIf \"gitdir:/fixture/\"]\npath = missing-file",
            "[user]\nname = synthetic0123456789tokenvalue",
            "[remote \"origin\"]\nurl = https://example.invalid/synthetic0123456789tokenvalue",
            "[core]\nhooksPath = fixture",
            "[core]\nfsmonitor = fixture",
            "[unknown]\nwhatever = fixture",
            "[broken",
        ] {
            fs::write(&config, format!("{good}\n{unsafe_setting}\n")).unwrap();
            let reason = prepare(&root, &[&root], "status", None)
                .err()
                .expect(unsafe_setting);
            assert!(!reason.contains("placeholder"), "{reason}");
            assert!(!reason.contains("synthetic"), "{reason}");
        }

        fs::write(&config, &good).unwrap();
        let snapshot = prepare(&root, &[&root], "status", None).unwrap();
        fs::write(&config, format!("{good}\n[credential]\nhelper = store\n")).unwrap();
        assert!(!fs::read_to_string(snapshot.path().join("config"))
            .unwrap()
            .contains("credential"));
        assert!(prepare(&root, &[&root], "status", None).is_err());
        fs::write(&config, &good).unwrap();
        fs::write(
            root.join(".git/config.worktree"),
            "[credential]\nhelper = store\n",
        )
        .unwrap();
        assert!(prepare(&root, &[&root], "status", None).is_err());

        fs::rename(&config, root.join("config-target")).unwrap();
        symlink(root.join("config-target"), &config).unwrap();
        assert!(prepare(&root, &[&root], "status", None).is_err());

        let alias = root.join("metadata-alias");
        symlink(&root, &alias).unwrap();
        let through_alias = alias.join("config-target");
        assert!(fs::read(&through_alias).is_ok());
        assert!(read_small_file(&through_alias).is_err());
    }

    #[test]
    fn snapshot_routes_linked_worktrees_and_submodules_in_allowed_roots() {
        let outer = tempfile::tempdir().unwrap();
        let workspace = outer.path().canonicalize().unwrap();
        let main_dir = fixture();
        let main = main_dir.path().canonicalize().unwrap();
        git(&main, &["config", "user.name", "Local Fixture"]);
        git(&main, &["config", "user.email", "fixture@example.invalid"]);
        git(&main, &["commit", "--allow-empty", "-m", "seed"]);
        git(&main, &["config", "extensions.worktreeConfig", "true"]);

        let linked = workspace.join("linked");
        git(
            &main,
            &["worktree", "add", "-b", "topic", linked.to_str().unwrap()],
        );
        git(
            &linked,
            &["config", "--worktree", "user.name", "Worktree Fixture"],
        );
        assert!(prepare(&linked, &[&workspace], "commit", None).is_err());
        let snapshot = prepare(&linked, &[&workspace, &main], "commit", None).unwrap();
        command(
            &linked,
            &["commit", "--allow-empty", "-m", "linked"],
            &snapshot,
        );
        assert_eq!(
            git(&linked, &["log", "-1", "--format=%an"]).trim(),
            "Worktree Fixture"
        );
        assert_eq!(git(&main, &["log", "-1", "--format=%s"]).trim(), "seed");
        git(
            &linked,
            &["config", "--worktree", "credential.helper", "store"],
        );
        assert!(prepare(&linked, &[&workspace, &main], "status", None).is_err());

        let superproject = workspace.join("superproject");
        fs::create_dir(&superproject).unwrap();
        git(&superproject, &["init", "-b", "main"]);
        git(
            &superproject,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                main.to_str().unwrap(),
                "deps/fixture",
            ],
        );
        let submodule = superproject.join("deps/fixture");
        git(
            &submodule,
            &[
                "remote",
                "set-url",
                "origin",
                "https://example.invalid/fixture",
            ],
        );
        let snapshot = prepare(&submodule, &[&workspace], "status", None).unwrap();
        assert!(command(&submodule, &["status", "--short"], &snapshot).is_empty());
        assert_eq!(
            command(&submodule, &["log", "-1", "--format=%s"], &snapshot).trim(),
            "seed"
        );
        git(&submodule, &["config", "http.extraheader", "fixture"]);
        assert!(prepare(&submodule, &[&workspace], "status", None).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_blocks_live_config_and_hooks_and_makes_snapshot_read_only() {
        use crate::{build_scrubbed_env, CleanRoomOptions, CleanRoomSession};

        let repo = fixture();
        let root = repo.path().canonicalize().unwrap();
        let snapshot = prepare(&root, &[&root], "status", None).unwrap();
        let snapshot_config = snapshot.path().join("config");
        let snapshot_before = fs::read(&snapshot_config).unwrap();
        fs::create_dir_all(root.join(".git/modules/fixture/hooks")).unwrap();
        fs::create_dir_all(root.join(".git/worktrees/fixture")).unwrap();

        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: root.clone(),
            extra_ro_roots: vec![snapshot.path().to_path_buf()],
            extra_rw_roots: vec![],
            allow_writes: true,
            allow_network: false,
        })
        .unwrap();
        let env = build_scrubbed_env(&root);
        let run = |program: &str, args: &[String]| {
            session
                .build_command(Path::new(program), args, &root, &env)
                .output()
                .unwrap()
        };
        let snapshot_args = [snapshot_config.to_string_lossy().into_owned()];
        let output = run("/bin/cat", &snapshot_args);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, snapshot_before);

        // All live files can be read and changed by the unsandboxed fixture. The same
        // operations must fail under the profile, including for nested Git metadata.
        for rel in [
            ".git/config",
            ".git/config.worktree",
            ".git/config.lock",
            ".git/modules/fixture/config",
            ".git/modules/fixture/hooks/pre-commit",
            ".git/worktrees/fixture/config.worktree",
        ] {
            let live = root.join(rel);
            fs::write(&live, "native-control").unwrap();
            let path = live.to_string_lossy().into_owned();
            let args = std::slice::from_ref(&path);
            let host_output = Command::new("/bin/cat").args(args).output().unwrap();
            assert!(host_output.status.success());
            assert_eq!(host_output.stdout, b"native-control");
            let output = run("/bin/cat", args);
            assert!(
                !output.status.success() && output.stdout.is_empty(),
                "{rel}: {output:?}"
            );

            let args = [
                "-c".to_string(),
                "printf mutated > \"$1\"".to_string(),
                "test".to_string(),
                path,
            ];
            let output = run("/bin/sh", &args);
            assert!(!output.status.success(), "{rel}: {output:?}");
            assert_eq!(fs::read(&live).unwrap(), b"native-control");
            assert!(Command::new("/bin/sh")
                .args(&args)
                .status()
                .unwrap()
                .success());
            assert_eq!(fs::read(&live).unwrap(), b"mutated");
        }

        // An unlink would replace the snapshot even though the file itself is 0400.
        let output = run("/bin/rm", &snapshot_args);
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(fs::read(&snapshot_config).unwrap(), snapshot_before);
        assert!(Command::new("/bin/rm")
            .args(snapshot_args)
            .status()
            .unwrap()
            .success());
    }
}

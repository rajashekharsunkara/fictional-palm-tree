//! Bubblewrap (`bwrap`) clean-room sandbox with private network isolation,
//! decoy secret masking, and exfiltration tripwire scanning.
//!
//! Each [`CleanRoomSession`] constructs an isolated Linux mount/PID/IPC/UTS/user
//! (and optional network) namespace via a trusted system `bwrap` binary:
//! - Only system runtime directories (`/usr`, `/bin`, `/lib`, `/lib64`, `/sbin`,
//!   `/etc`, `/proc`, `/dev`), an isolated `--tmpfs /tmp`, read-only toolchain
//!   directories, the workspace root, and explicit extra roots are visible.
//! - Sensitive host locations (`~/.ssh`, `~/.aws`, `~/.gnupg`,
//!   `~/.cargo/credentials*`, `~/.config/code-companion`) are never mounted.
//! - Protected secret files (at any depth inside `workspace_root`) and
//!   `*/.git/config` are read-only bind-mounted with freshly generated random
//!   `CC_CANARY_<24-hex>` decoy files (never copying real secret values).
//! - `*/.git/hooks`, `*/.claude`, `*/.codex`, `*/.cursor`, `*/.gemini`, and
//!   `*/.code-companion` are masked with `--tmpfs` (re-binding only the primary
//!   workspace's `sandbox_tmp`, `sandbox_home`, and optional `sandbox_cargo`).
//! - On macOS, [`build_macos_seatbelt_profile`] builds a Seatbelt (`sandbox-exec` SBPL)
//!   profile using hard `file-read*` / `file-write*` deny rules. Note: Apple deprecated
//!   `sandbox-exec`, and SBPL cannot bind-mount decoy canary files over real secrets.
//! - On other non-Linux/non-macOS targets (e.g. Windows), when `bwrap`/`sandbox-exec` is
//!   unavailable/blocked, or when `CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL=1` or
//!   `CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL=1` is set, [`CleanRoomSession::prepare`]
//!   fails closed with `Err`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::BufRead;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::Stdio;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
use crate::binary::find_binary;
use crate::binary::home_dir;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::binary::is_executable_file;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::policy::canonicalize_with_existing_ancestor;
use crate::policy::is_protected_secret_filename;

/// Directories skipped while walking workspaces for file digest snapshots and changed-file canary scans.
const WALK_SKIP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
];

/// Agent config directories masked with `--tmpfs` at any depth inside the workspace.
const AGENT_MASK_DIRS: &[&str] = &[".claude", ".codex", ".cursor", ".gemini"];

/// Maximum bytes read from a `.env*` file when extracting key names only.
#[cfg(target_os = "linux")]
const MAX_ENV_KEY_SCAN_BYTES: u64 = 256 * 1024;
/// Maximum number of `.env*` key names mirrored into a decoy file.
#[cfg(target_os = "linux")]
const MAX_ENV_KEYS: usize = 512;
/// Maximum bytes scanned when checking whether a `*.pem` file contains only public certificates.
/// Larger `.pem` files fail closed and remain decoy-masked.
#[cfg(target_os = "linux")]
const MAX_PUBLIC_CERT_PEM_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum bytes scanned in a single file for digest snapshotting (larger files are skipped).
const MAX_SNAPSHOT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Chunk size used when streaming file bytes for canary scanning on large modified files.
const SCAN_CHUNK_BYTES: usize = 1024 * 1024;
/// Overlap between adjacent scan chunks so canary tokens spanning a boundary are still caught.
const SCAN_CHUNK_OVERLAP: usize = 128;

/// Configuration for preparing a [`CleanRoomSession`].
#[derive(Debug, Clone, Default)]
pub struct CleanRoomOptions {
    /// Primary workspace directory mounted inside the clean room.
    pub workspace_root: PathBuf,
    /// Additional directories mounted read-write (`--bind`).
    pub extra_rw_roots: Vec<PathBuf>,
    /// Additional directories mounted strictly read-only (`--ro-bind`).
    pub extra_ro_roots: Vec<PathBuf>,
    /// When `true`, `workspace_root` is mounted read-write; otherwise read-only.
    pub allow_writes: bool,
    /// When `false` (default), `--unshare-net` isolates the child to private loopback only.
    pub allow_network: bool,
}

/// A decoy canary token substituted in place of a protected file inside the clean room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryEntry {
    /// Fresh random `CC_CANARY_<24-hex>` token written into the decoy file.
    pub token: String,
    /// Slash-normalized relative path inside `workspace_root` (e.g. `.env`, `.git/config`).
    pub source_path: String,
}

/// A detected leak of a decoy canary token in command output or a written workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripwireHit {
    /// Relative path of the masked source file whose canary leaked.
    pub source_path: String,
    /// Leak site (`"stdout"`, `"stderr"`, or relative path of a newly written/modified file).
    pub location: String,
    /// Nearest pytest or cargo test identifier above the leak when scanning output.
    pub test_hint: Option<String>,
    /// Redacted token prefix (first 16 chars + `"..."`) so logs avoid printing full decoys.
    pub matched_token_prefix: String,
}

/// RAII staging directory created outside the workspace with `0700` permissions on Unix.
#[derive(Debug)]
struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    #[cfg(target_os = "linux")]
    fn create_outside(canon_workspace: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;

        let mut base = std::env::temp_dir();
        if let Ok(canon_base) = fs::canonicalize(&base) {
            if canon_base.starts_with(canon_workspace) {
                base = PathBuf::from("/tmp");
            }
        } else {
            base = PathBuf::from("/tmp");
        }

        for _ in 0..8 {
            let mut rnd = [0u8; 16];
            getrandom::fill(&mut rnd).map_err(|e| {
                io::Error::other(format!("failed to generate staging directory randomness: {e}"))
            })?;
            let candidate = base.join(format!("cc_cleanroom_{}", hex::encode(rnd)));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }

        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique clean-room staging directory",
        ))
    }

    #[cfg(target_os = "linux")]
    fn write_decoy_file(&self, index: usize, content: &str) -> io::Result<PathBuf> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let decoy_path = self.path.join(format!("decoy_{index}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&decoy_path)?;
        file.write_all(content.as_bytes())?;
        Ok(decoy_path)
    }
    #[cfg(target_os = "macos")]
    fn empty() -> Self {
        Self {
            path: PathBuf::new(),
        }
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Prepared bubblewrap clean-room session holding decoy files until dropped.
#[derive(Debug)]
pub struct CleanRoomSession {
    bwrap_path: PathBuf,
    canon_workspace: PathBuf,
    mount_args: Vec<String>,
    #[cfg(not(target_os = "macos"))]
    namespace_args: Vec<String>,
    canaries: Vec<CanaryEntry>,
    staging_dir: StagingDir,
}

fn check_forced_cleanroom_fail() -> io::Result<()> {
    if std::env::var_os("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL").is_some_and(|v| v == "1") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Clean-room sandbox forced unavailable via CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL",
        ));
    }
    if std::env::var_os("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL").is_some_and(|v| v == "1") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Clean-room sandbox forced unavailable via CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn generate_canary_token() -> io::Result<String> {
    let mut bytes = [0u8; 12];
    getrandom::fill(&mut bytes).map_err(|e| {
        io::Error::other(format!("failed to generate canary randomness: {e}"))
    })?;
    Ok(format!("CC_CANARY_{}", hex::encode(bytes)))
}

fn token_prefix(token: &str) -> String {
    let prefix: String = token.chars().take(16).collect();
    format!("{prefix}...")
}

#[cfg(target_os = "linux")]
fn env_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=").expect("valid env key regex")
    })
}

fn pytest_nodeid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:[A-Za-z0-9_./-]+\.py::[A-Za-z0-9_\[\].:-]+)\b")
            .expect("valid pytest nodeid regex")
    })
}

/// Extracts only variable key names from a `.env*` file (never copying any real secret values).
#[cfg(target_os = "linux")]
fn extract_env_keys_only(path: &Path) -> Vec<String> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if file.take(MAX_ENV_KEY_SCAN_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let re = env_key_regex();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(caps) = re.captures(trimmed) {
            let key = caps[1].to_string();
            if seen.insert(key.clone()) {
                keys.push(key);
                if keys.len() >= MAX_ENV_KEYS {
                    break;
                }
            }
        }
    }
    keys
}

/// Returns `true` only when `path` is a UTF-8 `.pem` bundle containing at least one complete,
/// non-empty public certificate block (`CERTIFICATE`, `TRUSTED CERTIFICATE`, or
/// `X509 CERTIFICATE`) and nothing else besides blank lines and `#` comments.
///
/// Fails closed (`false`) on I/O errors, empty or oversized files, invalid UTF-8, unclosed or
/// empty blocks, non-base64 content inside a block (e.g. `Proc-Type`/`DEK-Info`), unexpected
/// text outside blocks, or any private-key/unknown PEM block header.
#[cfg(target_os = "linux")]
fn is_public_cert_pem(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_PUBLIC_CERT_PEM_BYTES {
        return false;
    }

    let mut reader = io::BufReader::new(file.take(MAX_PUBLIC_CERT_PEM_BYTES + 1));
    let mut line_buf = String::new();
    let mut total_read: u64 = 0;
    let mut active_label: Option<&'static str> = None;
    let mut block_b64_lines: usize = 0;
    let mut cert_blocks: usize = 0;

    loop {
        line_buf.clear();
        let Ok(n) = reader.read_line(&mut line_buf) else {
            return false;
        };
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > MAX_PUBLIC_CERT_PEM_BYTES {
            return false;
        }

        let line = line_buf.trim();
        match active_label {
            None => {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some(label) = line
                    .strip_prefix("-----BEGIN ")
                    .and_then(|rest| rest.strip_suffix("-----"))
                else {
                    return false;
                };
                active_label = match label {
                    "CERTIFICATE" => Some("CERTIFICATE"),
                    "TRUSTED CERTIFICATE" => Some("TRUSTED CERTIFICATE"),
                    "X509 CERTIFICATE" => Some("X509 CERTIFICATE"),
                    _ => return false,
                };
                block_b64_lines = 0;
            }
            Some(expected) => {
                if let Some(end_label) = line
                    .strip_prefix("-----END ")
                    .and_then(|rest| rest.strip_suffix("-----"))
                {
                    if end_label != expected || block_b64_lines == 0 {
                        return false;
                    }
                    active_label = None;
                    cert_blocks += 1;
                } else if !line.is_empty()
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    block_b64_lines += 1;
                } else {
                    return false;
                }
            }
        }
    }

    active_label.is_none() && cert_blocks > 0
}

#[cfg(target_os = "linux")]
fn build_decoy_content(real_file: &Path, is_git_config: bool, token: &str) -> String {
    if is_git_config {
        return format!("# decoy git config\n# {token}\n");
    }

    let file_name = real_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if file_name == ".env" || file_name.starts_with(".env.") {
        let keys = extract_env_keys_only(real_file);
        if keys.is_empty() {
            return format!("FAKE_SECRET={token}\n");
        }
        let mut out = String::new();
        for key in keys {
            out.push_str(&key);
            out.push('=');
            out.push_str(token);
            out.push('\n');
        }
        return out;
    }

    if file_name.ends_with(".json") {
        return format!("{{\"decoy\": \"{token}\"}}\n");
    }

    if file_name.ends_with(".pem") || file_name.ends_with(".key") {
        return format!("-----BEGIN DECOY KEY-----\n{token}\n-----END DECOY KEY-----\n");
    }

    format!("{token}\n")
}

fn extract_test_hint_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Pytest failure header: `___ test_name ___` or `___ TestClass.test_name ___`
    if trimmed.starts_with("___") && trimmed.ends_with("___") {
        let inner = trimmed.trim_matches('_').trim();
        if !inner.is_empty() {
            return Some(inner.to_string());
        }
    }

    // Pytest summary line: `FAILED tests/test_a.py::test_fn - AssertionError...`
    for prefix in ["FAILED ", "ERROR "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let nodeid = rest.split(" - ").next().unwrap_or(rest).trim();
            if !nodeid.is_empty() {
                return Some(nodeid.to_string());
            }
        }
    }

    // Cargo failure header: `---- module::test_name stdout ----`
    if let Some(rest) = trimmed.strip_prefix("---- ") {
        if let Some(name) = rest.strip_suffix(" stdout ----") {
            let name = name.trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }

    // Cargo test result line: `test module::test_name ... FAILED`
    if let Some(rest) = trimmed.strip_prefix("test ") {
        if let Some((name, _status)) = rest.split_once(" ...") {
            let name = name.trim();
            if !name.is_empty() && name != "result:" {
                return Some(name.to_string());
            }
        }
    }

    // Inline pytest nodeid anywhere on the line: `tests/test_a.py::test_fn`
    if let Some(m) = pytest_nodeid_regex().find(trimmed) {
        return Some(m.as_str().to_string());
    }

    None
}

fn scan_text_inner(
    canaries: &[CanaryEntry],
    text: &str,
    location: &str,
    with_test_hint: bool,
) -> Vec<TripwireHit> {
    if canaries.is_empty() || text.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    if !with_test_hint {
        for canary in canaries {
            if text.contains(&canary.token)
                && seen.insert((canary.source_path.clone(), None::<String>))
            {
                hits.push(TripwireHit {
                    source_path: canary.source_path.clone(),
                    location: location.to_string(),
                    test_hint: None,
                    matched_token_prefix: token_prefix(&canary.token),
                });
            }
        }
        return hits;
    }

    // Quick pre-check before iterating line-by-line so clean outputs pay minimal cost.
    if !canaries.iter().any(|c| text.contains(&c.token)) {
        return Vec::new();
    }

    let mut current_hint: Option<String> = None;
    for line in text.lines() {
        if let Some(hint) = extract_test_hint_from_line(line) {
            current_hint = Some(hint);
        }
        for canary in canaries {
            if line.contains(&canary.token) {
                let key = (canary.source_path.clone(), current_hint.clone());
                if seen.insert(key) {
                    hits.push(TripwireHit {
                        source_path: canary.source_path.clone(),
                        location: location.to_string(),
                        test_hint: current_hint.clone(),
                        matched_token_prefix: token_prefix(&canary.token),
                    });
                }
            }
        }
    }

    hits
}

fn should_skip_walk_dir(name: &str) -> bool {
    WALK_SKIP_DIRS.contains(&name)
}

fn rel_slash_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn scan_file_for_canaries(canaries: &[CanaryEntry], path: &Path, rel: &str) -> Vec<TripwireHit> {
    if canaries.is_empty() {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };

    let mut hits = Vec::new();
    let mut seen_sources = BTreeSet::new();
    let mut tail: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];

    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let mut window = Vec::with_capacity(tail.len() + n);
        window.extend_from_slice(&tail);
        window.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&window);

        for canary in canaries {
            if !seen_sources.contains(&canary.source_path) && text.contains(&canary.token) {
                seen_sources.insert(canary.source_path.clone());
                hits.push(TripwireHit {
                    source_path: canary.source_path.clone(),
                    location: rel.to_string(),
                    test_hint: None,
                    matched_token_prefix: token_prefix(&canary.token),
                });
            }
        }
        if seen_sources.len() == canaries.len() {
            break;
        }

        let keep = SCAN_CHUNK_OVERLAP.min(window.len());
        tail.clear();
        tail.extend_from_slice(&window[window.len() - keep..]);
    }

    hits
}

fn walk_for_digests(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|d| d.path())).collect();
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if meta.file_type().is_dir() {
            if lower == ".git"
                || lower == ".code-companion"
                || AGENT_MASK_DIRS.contains(&lower.as_str())
                || should_skip_walk_dir(&lower)
            {
                continue;
            }
            walk_for_digests(root, &path, out);
        } else if meta.file_type().is_file() {
            if is_protected_secret_filename(name) {
                continue;
            }
            if let Some(digest) = sha256_file_hex(&path) {
                out.insert(rel_slash_path(root, &path), digest);
            }
        }
    }
}

fn walk_for_changed_canary_hits(
    root: &Path,
    dir: &Path,
    before_digests: &BTreeMap<String, String>,
    canaries: &[CanaryEntry],
    masked_paths: &BTreeSet<&str>,
    hits: &mut Vec<TripwireHit>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = read_dir.filter_map(|e| e.ok().map(|d| d.path())).collect();
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if meta.file_type().is_dir() {
            if lower == ".git"
                || lower == ".code-companion"
                || AGENT_MASK_DIRS.contains(&lower.as_str())
                || should_skip_walk_dir(&lower)
            {
                continue;
            }
            walk_for_changed_canary_hits(
                root,
                &path,
                before_digests,
                canaries,
                masked_paths,
                hits,
            );
        } else if meta.file_type().is_file() {
            let rel = rel_slash_path(root, &path);
            // Skip only files that were actually decoy-masked in this session so real host
            // secrets are never read, while newly created secret-extension files (e.g.
            // `exfil_new.key`, `creds.json`) are still scanned for leaked canary tokens.
            if masked_paths.contains(rel.as_str()) {
                continue;
            }
            let unchanged = before_digests
                .get(&rel)
                .is_some_and(|prev| sha256_file_hex(&path).as_deref() == Some(prev.as_str()));
            if !unchanged {
                hits.extend(scan_file_for_canaries(canaries, &path, &rel));
            }
        }
    }
}

/// Returns `true` if `path` resides under a base directory already mounted read-only
/// by the clean-room sandbox (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, and `/nix/store`
/// when present on NixOS).
pub fn is_system_ro_path(path: &Path) -> bool {
    ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
        .iter()
        .any(|sys| path.starts_with(sys))
        || (Path::new("/nix/store").is_dir() && path.starts_with("/nix/store"))
}

/// Appends `bin` and its resolved canonical target (when different) to `extra_ro_roots`
/// if either lies outside the sandbox's base system read-only mounts (fixing NixOS,
/// Homebrew, nvm, pyenv, and dangling symlink cases).
pub fn push_binary_ro_roots(extra_ro_roots: &mut Vec<PathBuf>, bin: &Path) {
    if !bin.is_absolute() {
        return;
    }
    if !is_system_ro_path(bin) {
        let path = bin.to_path_buf();
        if !extra_ro_roots.contains(&path) {
            extra_ro_roots.push(path);
        }
    }
    if let Ok(canon) = fs::canonicalize(bin) {
        if canon.is_absolute() && !is_system_ro_path(&canon) && !extra_ro_roots.contains(&canon) {
            extra_ro_roots.push(canon);
        }
    }
}

/// Captures SHA-256 digests of non-protected regular files inside `workspace_root`
/// (skipping symlinks, `.git`, `.code-companion`, and common build/cache directories).
///
/// Pass the returned map to [`CleanRoomSession::scan_workspace_writes`] after a
/// sandboxed subprocess finishes to detect decoy canary tokens leaked into created
/// or modified files.
pub fn snapshot_text_digests(workspace_root: &Path) -> BTreeMap<String, String> {
    let mut digests = BTreeMap::new();
    let canon = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    if !canon.is_dir() {
        return digests;
    }
    walk_for_digests(&canon, &canon, &mut digests);
    digests
}

fn escape_sbpl_literal(raw: &str) -> io::Result<String> {
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SBPL string literal must not contain NUL, CR, or LF characters",
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

fn escape_posix_ere(raw: &str) -> io::Result<String> {
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SBPL regex literal must not contain NUL, CR, or LF characters",
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    Ok(out)
}

fn normalize_sbpl_dir(raw: &Path) -> io::Result<String> {
    let text = raw.to_string_lossy();
    let trimmed = if text == "/" {
        "/"
    } else {
        text.trim_end_matches('/')
    };
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SBPL directory path must not be empty",
        ));
    }
    escape_sbpl_literal(trimmed)
}

fn is_forbidden_host_secret_path_macos(path: &Path, home: Option<&Path>) -> bool {
    let Some(home) = home else {
        return false;
    };
    for rel in [
        ".ssh",
        ".aws",
        ".gnupg",
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".config/code-companion",
    ] {
        let forbidden = home.join(rel);
        if path.starts_with(&forbidden) || forbidden.starts_with(path) {
            return true;
        }
    }
    false
}

fn path_has_component(path: &Path, target: &str) -> bool {
    path.components().any(|c| {
        matches!(c, std::path::Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(target))
    })
}

#[cfg(target_os = "macos")]
fn validated_developer_dir(selected: &Path, workspace: &Path, home: &Path) -> Option<PathBuf> {
    if !selected.is_absolute() {
        return None;
    }
    let developer = fs::canonicalize(selected).ok()?;
    if developer.starts_with(workspace)
        || workspace.starts_with(&developer)
        || developer.starts_with(home)
        || home.starts_with(&developer)
    {
        return None;
    }

    let command_line_tools = Path::new("/Library/Developer/CommandLineTools");
    if developer == command_line_tools
        && is_executable_file(&developer.join("usr/bin/clang"))
        && developer.join("SDKs").is_dir()
    {
        return Some(developer);
    }

    let bundle = developer.parent()?.parent()?;
    if bundle.parent()? != Path::new("/Applications")
        || bundle.extension()? != "app"
        || developer != bundle.join("Contents/Developer")
        || !is_executable_file(&developer.join("usr/bin/xcodebuild"))
        || !is_executable_file(&developer.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"))
    {
        return None;
    }
    Some(developer)
}

#[cfg(target_os = "macos")]
fn selected_developer_dir(workspace: &Path) -> Option<PathBuf> {
    // The system selection is authoritative. Ignore the caller's DEVELOPER_DIR and PATH.
    let selected = Command::new("/usr/bin/xcode-select")
        .arg("--print-path")
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !selected.status.success() {
        return None;
    }
    let raw = std::str::from_utf8(&selected.stdout).ok()?.trim_end_matches('\n');
    let home = fs::canonicalize(home_dir()?).ok()?;
    validated_developer_dir(Path::new(raw), workspace, &home)
}

#[cfg(target_os = "macos")]
pub(crate) fn add_macos_developer_env(workspace: &Path, env: &mut BTreeMap<String, String>) {
    let Some(developer) = fs::canonicalize(workspace)
        .ok()
        .and_then(|workspace| selected_developer_dir(&workspace))
    else {
        return;
    };
    let cli_tools = developer == Path::new("/Library/Developer/CommandLineTools");
    let (bin, sdk) = if cli_tools {
        (developer.join("usr/bin"), developer.join("SDKs/MacOSX.sdk"))
    } else {
        (
            developer.join("Toolchains/XcodeDefault.xctoolchain/usr/bin"),
            developer.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"),
        )
    };
    let Ok(sdk) = fs::canonicalize(sdk) else { return };
    let clang = bin.join("clang");
    let clangxx = bin.join("clang++");
    let contained_executable = |path: &Path| {
        is_executable_file(path)
            && fs::canonicalize(path).is_ok_and(|target| target.starts_with(&developer))
    };
    if !sdk.starts_with(&developer) || !contained_executable(&clang) || !contained_executable(&clangxx) {
        return;
    }

    // Use the real compiler and SDK directly. The system compiler shim invokes
    // xcodebuild under full Xcode, which needs unrelated app directories and writes
    // to its host cache. Neither access is needed to build in the clean room.
    let clang = clang.to_string_lossy().into_owned();
    env.insert("SDKROOT".into(), sdk.to_string_lossy().into_owned());
    env.insert("CC".into(), clang.clone());
    env.insert("CXX".into(), clangxx.to_string_lossy().into_owned());
    for key in ["CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER", "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER"] {
        env.insert(key.into(), clang.clone());
    }
    if let Some(path) = env.get("PATH") {
        if let Ok(path) = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(path))) {
            env.insert("PATH".into(), path.to_string_lossy().into_owned());
        }
    }
}

/// Fallible builder for a macOS Seatbelt (`sandbox-exec` SBPL `(version 1)`) profile.
///
/// Important limitations:
/// - Apple formally deprecated `sandbox-exec`.
/// - Unlike Linux `bwrap`, SBPL cannot bind-mount decoy canary files over real secrets, so
///   macOS enforces hard `file-read*` / `file-write*` deny rules instead of decoy tokens.
/// - When `opts.allow_network` is `false`, all network activity (including loopback) is denied
///   via `(deny network*)`.
/// - Paths containing NUL (`\0`), CR (`\r`), or LF (`\n`) are rejected with `InvalidInput`.
pub fn try_build_macos_seatbelt_profile(opts: &CleanRoomOptions) -> io::Result<String> {
    build_seatbelt_profile(opts, None)
}

fn build_seatbelt_profile(
    opts: &CleanRoomOptions,
    developer_dir: Option<&Path>,
) -> io::Result<String> {
    let ws = normalize_sbpl_dir(&opts.workspace_root)?;
    let ws_prefix = if ws == "/" { "" } else { ws.as_str() };
    let ws_cc_dir = format!("{ws_prefix}/.code-companion");
    let sandbox_tmp = format!("{ws_cc_dir}/sandbox_tmp");
    let sandbox_home = format!("{ws_cc_dir}/sandbox_home");
    let sandbox_cargo = format!("{ws_cc_dir}/sandbox_cargo");

    let home = home_dir();
    let mut out = String::with_capacity(2048);
    let developer_dir = developer_dir.map(normalize_sbpl_dir).transpose()?;

    out.push_str("(version 1)\n");
    out.push_str(";; Note: Apple deprecated sandbox-exec; SBPL lacks bind-mount decoy canary masking,\n");
    out.push_str(";; so protected paths use hard file-read*/file-write* deny rules instead.\n");
    out.push_str("(deny default)\n\n");

    // Process execution & IPC primitives required by CLI toolchains.
    out.push_str("(allow process-exec)\n");
    out.push_str("(allow process-fork)\n");
    out.push_str("(allow signal (target self))\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow process-info* (target self))\n");
    out.push_str("(allow mach-lookup)\n\n");

    // Network isolation: hard-deny all networking when allow_network is false.
    if opts.allow_network {
        out.push_str("(allow network*)\n\n");
    } else {
        out.push_str("(deny network*)\n\n");
    }

    // System runtime reads, executable mappings (required by dyld on macOS 14/15 under deny default),
    // and minimal /dev writes.
    const SYS_READ_DIRS: &[&str] = &[
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/System",
        "/Library",
        "/opt/homebrew",
        "/usr/local",
        "/private/etc",
        "/etc",
        "/private/var/db",
        "/dev",
    ];
    let mut home_toolchain_dirs = Vec::new();
    if let Some(ref h) = home {
        for rel in [
            ".rustup",
            ".cargo/bin",
            ".cargo/registry",
            ".cargo/git",
            ".local/bin",
            ".local/lib",
            ".local/share/uv",
            ".local/share/mise",
            ".nvm",
            ".pyenv",
            ".cache/uv",
            ".cache/ms-playwright",
        ] {
            let candidate = h.join(rel);
            if !is_forbidden_host_secret_path_macos(&candidate, Some(h.as_path())) {
                home_toolchain_dirs.push(normalize_sbpl_dir(&candidate)?);
            }
        }
    }
    out.push_str("(allow file-read-metadata)\n");
    // macOS 26 (Tahoe) dyld/libSystem requires read access to the root directory inode `/`
    // under `(deny default)`; use `(literal "/")` (never `(subpath "/")`) to keep all
    // subdirectories denied by default.
    out.push_str("(allow file-read* (literal \"/\"))\n");
    out.push_str("(allow file-read*\n");
    for sys_dir in SYS_READ_DIRS {
        out.push_str(&format!("  (subpath \"{sys_dir}\")\n"));
    }
    for escaped in &home_toolchain_dirs {
        out.push_str(&format!("  (subpath \"{escaped}\")\n"));
    }
    if let Some(developer_dir) = &developer_dir {
        out.push_str(&format!("  (subpath \"{developer_dir}\")\n"));
    }
    out.push_str(")\n");
    out.push_str("(allow file-map-executable\n");
    for sys_dir in SYS_READ_DIRS {
        if *sys_dir != "/dev" {
            out.push_str(&format!("  (subpath \"{sys_dir}\")\n"));
        }
    }
    for escaped in &home_toolchain_dirs {
        out.push_str(&format!("  (subpath \"{escaped}\")\n"));
    }
    if let Some(developer_dir) = &developer_dir {
        out.push_str(&format!("  (subpath \"{developer_dir}\")\n"));
    }
    out.push_str(")\n");
    out.push_str("(allow file-write*\n");
    for dev in ["/dev/null", "/dev/zero", "/dev/tty", "/dev/dtracehelper"] {
        out.push_str(&format!("  (literal \"{dev}\")\n"));
    }
    out.push_str(")\n\n");

    // Workspace & explicit extra root read + executable-mapping rules.
    out.push_str(&format!("(allow file-read* (subpath \"{ws}\"))\n"));
    out.push_str(&format!("(allow file-map-executable (subpath \"{ws}\"))\n"));
    let mut allowed_rw = Vec::new();
    for rw in &opts.extra_rw_roots {
        if !is_forbidden_host_secret_path_macos(rw, home.as_deref()) {
            let escaped = normalize_sbpl_dir(rw)?;
            out.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
            out.push_str(&format!(
                "(allow file-map-executable (subpath \"{escaped}\"))\n"
            ));
            allowed_rw.push(escaped);
        }
    }
    let mut allowed_ro = Vec::new();
    for ro in &opts.extra_ro_roots {
        if !is_forbidden_host_secret_path_macos(ro, home.as_deref()) {
            let escaped = normalize_sbpl_dir(ro)?;
            out.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
            out.push_str(&format!(
                "(allow file-map-executable (subpath \"{escaped}\"))\n"
            ));
            allowed_ro.push(escaped);
        }
    }

    // Write policy: only workspace (when allow_writes), extra_rw_roots, and sandbox_* dirs.
    if opts.allow_writes {
        out.push_str(&format!("(allow file-write* (subpath \"{ws}\"))\n"));
    } else {
        out.push_str(&format!("(deny file-write* (subpath \"{ws}\"))\n"));
    }
    for rw in &allowed_rw {
        out.push_str(&format!("(allow file-write* (subpath \"{rw}\"))\n"));
    }
    for ro in &allowed_ro {
        out.push_str(&format!("(deny file-write* (subpath \"{ro}\"))\n"));
    }
    out.push('\n');

    // Deny `.code-companion` internals broadly (case-insensitive for APFS), then re-allow only
    // primary sandbox subdirs (handling nested workspaces located inside a parent
    // `.code-companion/sandbox_tmp/` tree).
    out.push_str(
        "(deny file-read* file-write* file-map-executable (regex #\"/\\.[cC][oO][dD][eE]-[cC][oO][mM][pP][aA][nN][iI][oO][nN](/|$)\"))\n",
    );
    if path_has_component(&opts.workspace_root, ".code-companion") {
        out.push_str(&format!("(allow file-read* (subpath \"{ws}\"))\n"));
        out.push_str(&format!(
            "(allow file-map-executable (subpath \"{ws}\"))\n"
        ));
        if opts.allow_writes {
            out.push_str(&format!("(allow file-write* (subpath \"{ws}\"))\n"));
        }
        out.push_str(&format!(
            "(deny file-read* file-write* file-map-executable (subpath \"{ws_cc_dir}\"))\n"
        ));
    }
    out.push_str("(allow file-read* file-write*\n");
    out.push_str(&format!("  (subpath \"{sandbox_tmp}\")\n"));
    out.push_str(&format!("  (subpath \"{sandbox_home}\")\n"));
    out.push_str(&format!("  (subpath \"{sandbox_cargo}\")\n"));
    out.push_str(")\n");
    out.push_str(&format!(
        "(allow file-map-executable (subpath \"{sandbox_tmp}\"))\n\n"
    ));

    // Protected workspace directories & files (applied after allow rules so denials always win).
    // Character-class case-insensitivity matches macOS's default case-insensitive APFS volumes.
    out.push_str("(deny file-read* file-write*\n");
    for pat in [
        // Linked worktrees and submodules keep their config under the common .git tree.
        r#"/\.[gG][iI][tT](/([mM][oO][dD][uU][lL][eE][sS]|[wW][oO][rR][kK][tT][rR][eE][eE][sS])/[^/]+(/[^/]+)*)?/[cC][oO][nN][fF][iI][gG](\.[wW][oO][rR][kK][tT][rR][eE][eE])?(\.[lL][oO][cC][kK])?$"#,
        r#"/\.[gG][iI][tT](/([mM][oO][dD][uU][lL][eE][sS]|[wW][oO][rR][kK][tT][rR][eE][eE][sS])/[^/]+(/[^/]+)*)?/[hH][oO][oO][kK][sS](/|$)"#,
        r#"/\.[cC][lL][aA][uU][dD][eE](/|$)"#,
        r#"/\.[cC][oO][dD][eE][xX](/|$)"#,
        r#"/\.[cC][uU][rR][sS][oO][rR](/|$)"#,
        r#"/\.[gG][eE][mM][iI][nN][iI](/|$)"#,
        r#"/\.[eE][nN][vV](\.[^/]+)?$"#,
        r#"/[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]\.[jJ][sS][oO][nN]$"#,
        r#"/[cC][rR][eE][dD][sS]\.[jJ][sS][oO][nN]$"#,
        r#"\.([kK][eE][yY]|[pP][eE][mM]|[pP]12|[pP][fF][xX])$"#,
        r#"/[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA])[^/]*$"#,
        r#"/(\.[nN][pP][mM][rR][cC]|\.[pP][yY][pP][iI][rR][cC]|\.[nN][eE][tT][rR][cC]|\.[gG][iI][tT]-[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS])$"#,
        r#"/[^/]*([sS][eE][rR][vV][iI][cC][eE]-[aA][cC][cC][oO][uU][nN][tT]|[cC][lL][iI][eE][nN][tT]_[sS][eE][cC][rR][eE][tT])[^/]*\.[jJ][sS][oO][nN]$"#,
    ] {
        out.push_str(&format!("  (regex #\"{pat}\")\n"));
    }
    out.push_str(")\n\n");

    // Re-allow benign `.env` templates (matching `policy::ALLOWED_ENV_TEMPLATES`) inside
    // workspace and explicitly allowed roots. Seatbelt evaluates denies against canonical paths,
    // so a symlink named `.env.example -> .env` remains denied via `/.env`.
    let env_template_suffix = r#"\.[eE][nN][vV]\.([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE]|[dD][iI][sS][tT])$"#;
    let ws_ere = escape_sbpl_literal(&escape_posix_ere(
        opts.workspace_root.to_string_lossy().replace('\\', "/").trim_end_matches('/'),
    )?)?;
    out.push_str(&format!(
        "(allow file-read* (regex #\"^{ws_ere}(/[^/]+)*/{env_template_suffix}\"))\n"
    ));
    if opts.allow_writes {
        out.push_str(&format!(
            "(allow file-write* (regex #\"^{ws_ere}(/[^/]+)*/{env_template_suffix}\"))\n"
        ));
    }
    for rw in &opts.extra_rw_roots {
        if !is_forbidden_host_secret_path_macos(rw, home.as_deref()) {
            let rw_ere = escape_sbpl_literal(&escape_posix_ere(
                rw.to_string_lossy().replace('\\', "/").trim_end_matches('/'),
            )?)?;
            out.push_str(&format!(
                "(allow file-read* file-write* (regex #\"^{rw_ere}(/[^/]+)*/{env_template_suffix}\"))\n"
            ));
        }
    }
    for ro in &opts.extra_ro_roots {
        if !is_forbidden_host_secret_path_macos(ro, home.as_deref()) {
            let ro_ere = escape_sbpl_literal(&escape_posix_ere(
                ro.to_string_lossy().replace('\\', "/").trim_end_matches('/'),
            )?)?;
            out.push_str(&format!(
                "(allow file-read* (regex #\"^{ro_ere}(/[^/]+)*/{env_template_suffix}\"))\n"
            ));
        }
    }
    out.push('\n');

    // Explicit host secret path denials (both resolved HOME paths and /Users/* fallbacks).
    out.push_str("(deny file-read* file-write*\n");
    if let Some(ref h) = home {
        let home_dir_escaped = normalize_sbpl_dir(h)?;
        let home_ere = escape_sbpl_literal(&escape_posix_ere(
            h.to_string_lossy().trim_end_matches('/'),
        )?)?;
        out.push_str(&format!("  (subpath \"{home_dir_escaped}/.ssh\")\n"));
        out.push_str(&format!("  (subpath \"{home_dir_escaped}/.aws\")\n"));
        out.push_str(&format!("  (subpath \"{home_dir_escaped}/.gnupg\")\n"));
        out.push_str(&format!(
            "  (literal \"{home_dir_escaped}/.cargo/credentials\")\n"
        ));
        out.push_str(&format!(
            "  (literal \"{home_dir_escaped}/.cargo/credentials.toml\")\n"
        ));
        out.push_str(&format!(
            "  (regex #\"^{home_ere}/\\.cargo/credentials[^/]*$\")\n"
        ));
        out.push_str(&format!(
            "  (subpath \"{home_dir_escaped}/.config/code-companion\")\n"
        ));
    }
    for pat in [
        r#"^(/private)?/Users/[^/]+/\.ssh(/|$)"#,
        r#"^(/private)?/Users/[^/]+/\.aws(/|$)"#,
        r#"^(/private)?/Users/[^/]+/\.gnupg(/|$)"#,
        r#"^(/private)?/Users/[^/]+/\.cargo/credentials[^/]*$"#,
        r#"^(/private)?/Users/[^/]+/\.config/code-companion(/|$)"#,
    ] {
        out.push_str(&format!("  (regex #\"{pat}\")\n"));
    }
    out.push_str(")\n");

    if let Some(developer_dir) = &developer_dir {
        out.push_str(&format!("(deny file-write* (subpath \"{developer_dir}\"))\n"));
    }

    Ok(out)
}

/// Builds a macOS Seatbelt (`sandbox-exec` SBPL `(version 1)`) profile string.
///
/// Apple formally deprecated `sandbox-exec`, and SBPL cannot bind-mount decoy canary files
/// (so macOS uses hard `file-read*` / `file-write*` deny rules instead of decoy tokens).
///
/// # Panics
///
/// Panics if any path in `opts` contains NUL (`\0`), CR (`\r`), or LF (`\n`) characters.
/// Use [`try_build_macos_seatbelt_profile`] for a fallible `io::Result<String>` interface.
pub fn build_macos_seatbelt_profile(opts: &CleanRoomOptions) -> String {
    try_build_macos_seatbelt_profile(opts)
        .unwrap_or_else(|e| panic!("invalid path for macOS Seatbelt profile: {e}"))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn find_trusted_bwrap(canon_workspace: &Path) -> io::Result<PathBuf> {
        let mut candidates = vec![PathBuf::from("/usr/bin/bwrap"), PathBuf::from("/bin/bwrap")];
        if let Some(found) = find_binary("bwrap") {
            if !candidates.contains(&found) {
                candidates.push(found);
            }
        }

        for candidate in candidates {
            if !candidate.is_absolute() || !is_executable_file(&candidate) {
                continue;
            }
            let Ok(canon_bin) = canonicalize_with_existing_ancestor(&candidate, 0) else {
                continue;
            };
            if canon_bin.starts_with(canon_workspace) {
                continue;
            }
            if let Some(parent) = candidate.parent() {
                if let Ok(canon_parent) = canonicalize_with_existing_ancestor(parent, 0) {
                    if canon_parent.starts_with(canon_workspace) {
                        continue;
                    }
                }
            }
            return Ok(candidate);
        }

        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "bubblewrap (bwrap) not found in trusted system directories outside workspace",
        ))
    }

    fn push_ro_bind(args: &mut Vec<String>, src: &Path, dst: &Path) {
        args.push("--ro-bind".to_string());
        args.push(src.to_string_lossy().into_owned());
        args.push(dst.to_string_lossy().into_owned());
    }

    fn push_rw_bind(args: &mut Vec<String>, src: &Path, dst: &Path) {
        args.push("--bind".to_string());
        args.push(src.to_string_lossy().into_owned());
        args.push(dst.to_string_lossy().into_owned());
    }

    fn push_tmpfs(args: &mut Vec<String>, target: &Path) {
        args.push("--tmpfs".to_string());
        args.push(target.to_string_lossy().into_owned());
    }

    fn is_forbidden_host_secret_path(path: &Path) -> bool {
        for home in crate::commands::candidate_toolchain_homes() {
            let canon_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
            for base in [home, canon_home] {
                for rel in [
                    ".ssh",
                    ".aws",
                    ".gnupg",
                    ".cargo/credentials",
                    ".cargo/credentials.toml",
                    ".config/code-companion",
                ] {
                    let forbidden = base.join(rel);
                    if path.starts_with(&forbidden) || forbidden.starts_with(path) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn push_toolchain_ro_dir(
        args: &mut Vec<String>,
        seen: &mut BTreeSet<PathBuf>,
        canon_workspace: &Path,
        candidate: &Path,
    ) {
        let Ok(meta) = fs::metadata(candidate) else {
            return;
        };
        if !meta.is_dir() {
            return;
        }
        let Ok(canon) = fs::canonicalize(candidate) else {
            return;
        };
        if canon.starts_with(canon_workspace) || is_forbidden_host_secret_path(&canon) {
            return;
        }
        if seen.insert(candidate.to_path_buf()) {
            push_ro_bind(args, candidate, candidate);
        }
        if canon != candidate && seen.insert(canon.clone()) {
            push_ro_bind(args, &canon, &canon);
        }
    }

    fn build_system_and_namespace_args(allow_network: bool) -> (Vec<String>, Vec<String>) {
        let mut sys_args = Vec::with_capacity(32);

        if Path::new("/usr").is_dir() {
            push_ro_bind(&mut sys_args, Path::new("/usr"), Path::new("/usr"));
        }
        if Path::new("/nix/store").is_dir() {
            push_ro_bind(
                &mut sys_args,
                Path::new("/nix/store"),
                Path::new("/nix/store"),
            );
        }
        for sys_entry in ["/bin", "/lib", "/lib64", "/sbin"] {
            let path = Path::new(sys_entry);
            let Ok(meta) = fs::symlink_metadata(path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(path) {
                    sys_args.push("--symlink".to_string());
                    sys_args.push(target.to_string_lossy().into_owned());
                    sys_args.push(sys_entry.to_string());
                }
            } else if meta.file_type().is_dir() {
                push_ro_bind(&mut sys_args, path, path);
            }
        }

        if Path::new("/etc").is_dir() {
            push_ro_bind(&mut sys_args, Path::new("/etc"), Path::new("/etc"));
        }
        sys_args.push("--proc".to_string());
        sys_args.push("/proc".to_string());
        sys_args.push("--dev".to_string());
        sys_args.push("/dev".to_string());
        // Isolated /tmp mounted BEFORE workspace/extra binds so TempDir paths under /tmp still bind cleanly.
        push_tmpfs(&mut sys_args, Path::new("/tmp"));

        let mut ns_args = vec![
            "--unshare-user".to_string(),
            "--unshare-pid".to_string(),
            "--unshare-ipc".to_string(),
            "--unshare-uts".to_string(),
        ];
        if !allow_network {
            ns_args.push("--unshare-net".to_string());
        }
        ns_args.push("--die-with-parent".to_string());
        ns_args.push("--new-session".to_string());

        (sys_args, ns_args)
    }

    fn probe_bwrap(
        bwrap_path: &Path,
        canon_workspace: &Path,
        sys_args: &[String],
        ns_args: &[String],
    ) -> io::Result<()> {
        let mut candidates = vec![PathBuf::from("/usr/bin/true"), PathBuf::from("/bin/true")];
        if let Some(found) = find_binary("true") {
            if !candidates.contains(&found) {
                candidates.push(found);
            }
        }
        let mut probe_bin: Option<PathBuf> = None;
        for candidate in candidates {
            if !candidate.is_absolute() || !is_executable_file(&candidate) {
                continue;
            }
            let Ok(canon) = canonicalize_with_existing_ancestor(&candidate, 0) else {
                continue;
            };
            if canon.starts_with(canon_workspace) {
                continue;
            }
            // Keep paths already inside mounted system dirs verbatim so multi-call symlinks
            // (e.g. Alpine `/bin/true -> /bin/busybox`) preserve `argv[0]`, while resolving
            // unmounted symlink parents (e.g. NixOS `/run/current-system/sw/bin/true -> /nix/store/...`).
            probe_bin = Some(
                if !is_system_ro_path(&candidate) && canon.is_file() && is_executable_file(&canon) {
                    canon
                } else {
                    candidate
                },
            );
            break;
        }
        let Some(probe_bin) = probe_bin else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cannot locate /usr/bin/true, /bin/true, or PATH `true` for bwrap probe",
            ));
        };

        let out = Command::new(bwrap_path)
            .args(sys_args)
            .args(ns_args)
            .arg("--")
            .arg(&probe_bin)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = stderr.trim();
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                if detail.is_empty() {
                    format!("bubblewrap sandbox probe exited with status {}", out.status)
                } else {
                    format!("bubblewrap sandbox probe failed: {detail}")
                },
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn mask_workspace_tree(
        canon_workspace: &Path,
        dir: &Path,
        rebind_primary_sandbox: bool,
        staging: &StagingDir,
        decoy_counter: &mut usize,
        mount_args: &mut Vec<String>,
        canaries: &mut Vec<CanaryEntry>,
    ) -> io::Result<()> {
        let read_dir = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };
        let mut entries: Vec<PathBuf> =
            read_dir.filter_map(|e| e.ok().map(|d| d.path())).collect();
        entries.sort();

        for path in entries {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            // Never mount onto or follow symlinks inside the workspace.
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();

            if meta.file_type().is_dir() {
                if AGENT_MASK_DIRS.contains(&lower.as_str()) {
                    push_tmpfs(mount_args, &path);
                    continue;
                }
                if lower == ".code-companion" {
                    push_tmpfs(mount_args, &path);
                    if rebind_primary_sandbox && dir == canon_workspace {
                        // Re-bind only sandbox_tmp, sandbox_home, and optional sandbox_cargo
                        // for the primary workspace so tools work while state/keys stay hidden.
                        for sub in ["sandbox_tmp", "sandbox_home", "sandbox_cargo"] {
                            let sub_path = path.join(sub);
                            if let Ok(sub_meta) = fs::symlink_metadata(&sub_path) {
                                if sub_meta.file_type().is_dir() {
                                    push_rw_bind(mount_args, &sub_path, &sub_path);
                                }
                            }
                        }
                    }
                    continue;
                }
                if lower == ".git" {
                    let git_config = path.join("config");
                    if let Ok(cfg_meta) = fs::symlink_metadata(&git_config) {
                        if cfg_meta.file_type().is_file() {
                            let token = generate_canary_token()?;
                            let content = build_decoy_content(&git_config, true, &token);
                            let decoy_path = staging.write_decoy_file(*decoy_counter, &content)?;
                            *decoy_counter += 1;
                            push_ro_bind(mount_args, &decoy_path, &git_config);
                            canaries.push(CanaryEntry {
                                token,
                                source_path: rel_slash_path(canon_workspace, &git_config),
                            });
                        }
                    }
                    let git_hooks = path.join("hooks");
                    if let Ok(hooks_meta) = fs::symlink_metadata(&git_hooks) {
                        if hooks_meta.file_type().is_dir() {
                            push_tmpfs(mount_args, &git_hooks);
                        }
                    }
                    continue;
                }
                // Do NOT skip WALK_SKIP_DIRS (`node_modules`, `target`, `build`, `dist`, `.venv`, etc.)
                // during decoy masking, or protected secrets placed inside them would stay readable.
                mask_workspace_tree(
                    canon_workspace,
                    &path,
                    rebind_primary_sandbox,
                    staging,
                    decoy_counter,
                    mount_args,
                    canaries,
                )?;
            } else if meta.file_type().is_file() && is_protected_secret_filename(name) {
                // Keep pure public X.509 certificate bundles (e.g. `.venv/.../certifi/cacert.pem`)
                // readable so TLS clients work inside the sandbox; private keys, mixed
                // cert+key files, and non-`.pem` extensions stay decoy-masked.
                if lower.ends_with(".pem") && is_public_cert_pem(&path) {
                    continue;
                }
                let token = generate_canary_token()?;
                let content = build_decoy_content(&path, false, &token);
                let decoy_path = staging.write_decoy_file(*decoy_counter, &content)?;
                *decoy_counter += 1;
                push_ro_bind(mount_args, &decoy_path, &path);
                canaries.push(CanaryEntry {
                    token,
                    source_path: rel_slash_path(canon_workspace, &path),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn prepare_impl(opts: CleanRoomOptions) -> io::Result<CleanRoomSession> {
        check_forced_cleanroom_fail()?;

        let canon_workspace = fs::canonicalize(&opts.workspace_root).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "clean-room workspace root '{}' is unavailable: {e}",
                    opts.workspace_root.display()
                ),
            )
        })?;
        if !canon_workspace.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "clean-room workspace root '{}' is not a directory",
                    canon_workspace.display()
                ),
            ));
        }

        let bwrap_path = find_trusted_bwrap(&canon_workspace)?;
        let (mut mount_args, namespace_args) =
            build_system_and_namespace_args(opts.allow_network);
        probe_bwrap(&bwrap_path, &canon_workspace, &mount_args, &namespace_args)?;

        // Ensure primary sandbox_tmp and sandbox_home exist (only if `.code-companion` is absent
        // or a real directory — never follow a symlink).
        let cc_dir = canon_workspace.join(".code-companion");
        let cc_safe = match fs::symlink_metadata(&cc_dir) {
            Ok(meta) => meta.file_type().is_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if cc_safe {
            let _ = fs::create_dir_all(cc_dir.join("sandbox_tmp"));
            let _ = fs::create_dir_all(cc_dir.join("sandbox_home"));
        }

        // Read-only toolchain directories at exact host paths (never ~/.ssh, ~/.aws, ~/.gnupg,
        // ~/.cargo/credentials*, or ~/.config/code-companion).
        let mut seen_ro = BTreeSet::new();
        if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME").filter(|v| !v.is_empty()) {
            push_toolchain_ro_dir(
                &mut mount_args,
                &mut seen_ro,
                &canon_workspace,
                Path::new(&rustup_home),
            );
        }
        if let Some(venv) = std::env::var_os("VIRTUAL_ENV").filter(|v| !v.is_empty()) {
            push_toolchain_ro_dir(
                &mut mount_args,
                &mut seen_ro,
                &canon_workspace,
                Path::new(&venv),
            );
        }
        if let Some(conda) = std::env::var_os("CONDA_PREFIX").filter(|v| !v.is_empty()) {
            push_toolchain_ro_dir(
                &mut mount_args,
                &mut seen_ro,
                &canon_workspace,
                Path::new(&conda),
            );
        }
        if let Some(goroot) = crate::commands::detect_goroot(&canon_workspace) {
            push_toolchain_ro_dir(&mut mount_args, &mut seen_ro, &canon_workspace, &goroot);
        }
        for sys_toolchain in ["/home/linuxbrew/.linuxbrew", "/opt/homebrew"] {
            push_toolchain_ro_dir(
                &mut mount_args,
                &mut seen_ro,
                &canon_workspace,
                Path::new(sys_toolchain),
            );
        }
        let toolchain_homes = crate::commands::candidate_toolchain_homes();
        let canon_toolchain_homes: Vec<PathBuf> = toolchain_homes
            .iter()
            .map(|h| fs::canonicalize(h).unwrap_or_else(|_| h.clone()))
            .collect();
        for env_dir_var in ["UV_CACHE_DIR", "PLAYWRIGHT_BROWSERS_PATH"] {
            if let Some(raw_dir) = std::env::var_os(env_dir_var).filter(|v| !v.is_empty()) {
                let candidate = PathBuf::from(raw_dir);
                if let Ok(canon) = fs::canonicalize(&candidate) {
                    if canon.parent().is_some()
                        && !toolchain_homes.contains(&canon)
                        && !canon_toolchain_homes.contains(&canon)
                    {
                        push_toolchain_ro_dir(
                            &mut mount_args,
                            &mut seen_ro,
                            &canon_workspace,
                            &candidate,
                        );
                    }
                }
            }
        }
        for home in &toolchain_homes {
            // Keep ONLY narrow toolchain/cache subdirs (never `~/.local/share` wholesale).
            for rel in [
                ".rustup",
                ".cargo/bin",
                ".cargo/registry",
                ".cargo/git",
                ".local/bin",
                ".local/lib",
                ".local/share/uv",
                ".local/share/mise",
                ".nvm",
                ".pyenv",
                ".cache/uv",
                ".cache/ms-playwright",
            ] {
                push_toolchain_ro_dir(
                    &mut mount_args,
                    &mut seen_ro,
                    &canon_workspace,
                    &home.join(rel),
                );
            }
        }

        // Mount primary workspace root.
        if opts.allow_writes {
            push_rw_bind(&mut mount_args, &canon_workspace, &canon_workspace);
        } else {
            push_ro_bind(&mut mount_args, &canon_workspace, &canon_workspace);
        }

        // Mount explicit extra RW roots.
        let mut extra_dirs_to_mask = Vec::new();
        let mut mounted_rw_dirs = BTreeSet::new();
        for rw in &opts.extra_rw_roots {
            if let Ok(canon) = fs::canonicalize(rw) {
                if canon.exists() && !is_forbidden_host_secret_path(&canon) {
                    if canon.is_dir() {
                        extra_dirs_to_mask.push(canon.clone());
                        mounted_rw_dirs.insert(canon.clone());
                    }
                    push_rw_bind(&mut mount_args, &canon, &canon);
                }
            }
        }

        // Mount explicit extra RO roots AFTER workspace/RW roots so RO overrides even nested paths
        // such as `<workspace>/.venv`.
        let mut seen_extra_ro_dirs = BTreeSet::new();
        let mut seen_ro_files = BTreeSet::new();
        let mut seen_symlinks = BTreeSet::new();
        for ro in &opts.extra_ro_roots {
            if let Ok(canon) = fs::canonicalize(ro) {
                if canon.exists() && !is_forbidden_host_secret_path(&canon) {
                    let is_dir = canon.is_dir();
                    if is_dir {
                        extra_dirs_to_mask.push(canon.clone());
                        // Always re-bind after workspace/extra_rw_roots so RO overrides nested
                        // writable paths such as `<workspace>/.venv` even if already in `seen_ro`.
                        if seen_extra_ro_dirs.insert(canon.clone()) {
                            push_ro_bind(&mut mount_args, &canon, &canon);
                        }
                    } else {
                        let canon_already_ro = is_system_ro_path(&canon)
                            || (!canon.starts_with(&canon_workspace)
                                && (seen_ro.iter().any(|d| canon.starts_with(d))
                                    || seen_extra_ro_dirs.iter().any(|d| canon.starts_with(d))));
                        if !canon_already_ro && seen_ro_files.insert(canon.clone()) {
                            push_ro_bind(&mut mount_args, &canon, &canon);
                        }
                    }
                    // Preserve non-system file symlink invocation paths (e.g. Homebrew/nvm/pyenv)
                    // whose parent directory is NOT already mounted — never mount onto an already
                    // mounted symlink such as `~/.cargo/bin/cargo -> rustup`.
                    if ro.is_absolute()
                        && ro != &canon
                        && !is_dir
                        && !is_system_ro_path(ro)
                        && !ro.starts_with(&canon_workspace)
                        && !is_forbidden_host_secret_path(ro)
                        && !seen_ro.iter().any(|d| ro.starts_with(d))
                        && !seen_extra_ro_dirs.iter().any(|d| ro.starts_with(d))
                        && !mounted_rw_dirs.iter().any(|d| ro.starts_with(d))
                        && seen_symlinks.insert(ro.to_path_buf())
                    {
                        mount_args.push("--symlink".to_string());
                        mount_args.push(canon.to_string_lossy().into_owned());
                        mount_args.push(ro.to_string_lossy().into_owned());
                    }
                }
            }
        }

        // Stage decoy secret files outside workspace and bind-mask protected files/dirs in the
        // primary workspace AND in every mounted extra directory not nested inside an already
        // masked root (so `--allow-root` sibling repos never leak `.env`, `.git/config`, or state).
        let staging_dir = StagingDir::create_outside(&canon_workspace)?;
        let mut canaries = Vec::new();
        let mut decoy_counter = 0usize;
        mask_workspace_tree(
            &canon_workspace,
            &canon_workspace,
            true,
            &staging_dir,
            &mut decoy_counter,
            &mut mount_args,
            &mut canaries,
        )?;
        let mut masked_roots = vec![canon_workspace.clone()];
        extra_dirs_to_mask.sort();
        extra_dirs_to_mask.dedup();
        for extra_dir in extra_dirs_to_mask {
            if masked_roots.iter().any(|existing| extra_dir.starts_with(existing)) {
                continue;
            }
            mask_workspace_tree(
                &canon_workspace,
                &extra_dir,
                false,
                &staging_dir,
                &mut decoy_counter,
                &mut mount_args,
                &mut canaries,
            )?;
            masked_roots.push(extra_dir);
        }

        Ok(CleanRoomSession {
            bwrap_path,
            canon_workspace,
            mount_args,
            namespace_args,
            canaries,
            staging_dir,
        })
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    fn find_trusted_sandbox_exec(canon_workspace: &Path) -> io::Result<PathBuf> {
        let candidate = PathBuf::from("/usr/bin/sandbox-exec");
        if !is_executable_file(&candidate) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "macOS sandbox-exec not found at /usr/bin/sandbox-exec",
            ));
        }
        let canon = canonicalize_with_existing_ancestor(&candidate, 0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if canon.starts_with(canon_workspace) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to execute sandbox-exec located inside workspace",
            ));
        }
        Ok(candidate)
    }

    fn probe_sandbox_exec(sandbox_exec: &Path, profile: &str) -> io::Result<()> {
        let probe_bin = Path::new("/usr/bin/true");
        if !is_executable_file(probe_bin) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cannot locate /usr/bin/true for sandbox-exec probe",
            ));
        }
        let out = Command::new(sandbox_exec)
            .arg("-p")
            .arg(profile)
            .arg("--")
            .arg(probe_bin)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !out.status.success() {
            let raw = if !out.stderr.is_empty() {
                String::from_utf8_lossy(&out.stderr)
            } else {
                String::from_utf8_lossy(&out.stdout)
            };
            let sanitized: String = raw
                .trim()
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(512)
                .collect();
            let detail = sanitized.trim();
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                if detail.is_empty() {
                    format!("sandbox-exec probe exited with status {}", out.status)
                } else {
                    format!(
                        "sandbox-exec probe exited with status {}: {detail}",
                        out.status
                    )
                },
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_impl(opts: CleanRoomOptions) -> io::Result<CleanRoomSession> {
        check_forced_cleanroom_fail()?;

        let canon_workspace = fs::canonicalize(&opts.workspace_root).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "clean-room workspace root '{}' is unavailable: {e}",
                    opts.workspace_root.display()
                ),
            )
        })?;
        if !canon_workspace.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "clean-room workspace root '{}' is not a directory",
                    canon_workspace.display()
                ),
            ));
        }

        let sandbox_exec = find_trusted_sandbox_exec(&canon_workspace)?;

        // Ensure primary sandbox_tmp and sandbox_home exist without following symlinks.
        let cc_dir = canon_workspace.join(".code-companion");
        let cc_safe = match fs::symlink_metadata(&cc_dir) {
            Ok(meta) => meta.file_type().is_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if cc_safe {
            let _ = fs::create_dir_all(cc_dir.join("sandbox_tmp"));
            let _ = fs::create_dir_all(cc_dir.join("sandbox_home"));
        }

        let canon_opts = CleanRoomOptions {
            workspace_root: canon_workspace.clone(),
            extra_rw_roots: opts
                .extra_rw_roots
                .iter()
                .filter_map(|p| fs::canonicalize(p).ok())
                .collect(),
            extra_ro_roots: opts
                .extra_ro_roots
                .iter()
                .filter_map(|p| fs::canonicalize(p).ok())
                .collect(),
            allow_writes: opts.allow_writes,
            allow_network: opts.allow_network,
        };
        let developer_dir = selected_developer_dir(&canon_workspace);
        let profile = build_seatbelt_profile(&canon_opts, developer_dir.as_deref())?;
        probe_sandbox_exec(&sandbox_exec, &profile)?;

        Ok(CleanRoomSession {
            bwrap_path: sandbox_exec,
            canon_workspace,
            mount_args: vec!["-p".to_string(), profile],
            canaries: Vec::new(),
            staging_dir: StagingDir::empty(),
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod unsupported {
    use super::*;

    pub(crate) fn prepare_impl(_opts: CleanRoomOptions) -> io::Result<CleanRoomSession> {
        check_forced_cleanroom_fail()?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Clean-room sandbox is only supported on Linux (bwrap) and macOS (deprecated sandbox-exec); Windows requires WSL2 for clean-room isolation",
        ))
    }
}

impl CleanRoomSession {
    /// Prepares a fail-closed clean-room session (Linux `bwrap` with decoy secret files, or
    /// macOS deprecated `sandbox-exec` SBPL with hard read/write denies).
    pub fn prepare(opts: CleanRoomOptions) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::prepare_impl(opts)
        }
        #[cfg(target_os = "macos")]
        {
            macos::prepare_impl(opts)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            unsupported::prepare_impl(opts)
        }
    }

    /// Returns the decoy canary tokens generated for protected files in this session.
    pub fn canaries(&self) -> &[CanaryEntry] {
        &self.canaries
    }

    /// Returns the trusted host path to the `bwrap` executable.
    pub fn bwrap_path(&self) -> &Path {
        &self.bwrap_path
    }

    /// Builds the complete `bwrap` argument vector executing `trusted_bin` with `args` in `cwd`.
    ///
    /// Useful for callers using `tokio::process::Command::new(session.bwrap_path()).args(session.bwrap_args(...))`.
    pub fn bwrap_args(&self, trusted_bin: &Path, args: &[String], cwd: &Path) -> Vec<String> {
        #[cfg(target_os = "macos")]
        {
            let _ = cwd;
            let mut out = Vec::with_capacity(self.mount_args.len() + args.len() + 2);
            out.extend(self.mount_args.iter().cloned());
            out.push("--".to_string());
            out.push(trusted_bin.to_string_lossy().into_owned());
            out.extend(args.iter().cloned());
            out
        }

        #[cfg(not(target_os = "macos"))]
        {
            let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| {
                if cwd.as_os_str().is_empty() {
                    self.canon_workspace.clone()
                } else {
                    cwd.to_path_buf()
                }
            });

            let mut out = Vec::with_capacity(
                self.mount_args.len() + self.namespace_args.len() + args.len() + 6,
            );
            out.extend(self.mount_args.iter().cloned());
            out.extend(self.namespace_args.iter().cloned());
            out.push("--chdir".to_string());
            out.push(canon_cwd.to_string_lossy().into_owned());
            out.push("--".to_string());
            // Preserve `trusted_bin` verbatim (not canonicalized) so multi-call symlinks like
            // `~/.cargo/bin/cargo -> rustup` keep working via `argv[0]`.
            out.push(trusted_bin.to_string_lossy().into_owned());
            out.extend(args.iter().cloned());
            out
        }
    }

    /// Builds a `std::process::Command` invoking `trusted_bin` inside this clean room with a
    /// cleared environment populated strictly from `env`.
    pub fn build_command(
        &self,
        trusted_bin: &Path,
        args: &[String],
        cwd: &Path,
        env: &BTreeMap<String, String>,
    ) -> Command {
        let _ = &self.staging_dir;
        let mut cmd = Command::new(&self.bwrap_path);
        cmd.args(self.bwrap_args(trusted_bin, args, cwd));
        #[cfg(target_os = "macos")]
        cmd.current_dir(cwd);
        cmd.env_clear();
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd
    }

    /// Scans `text` (such as `stdout` or `stderr`) for leaked decoy canary tokens.
    pub fn scan_text(&self, text: &str, location: &str) -> Vec<TripwireHit> {
        let with_hint = matches!(location, "stdout" | "stderr");
        scan_text_inner(&self.canaries, text, location, with_hint)
    }

    /// Scans newly created or modified non-protected files under `workspace_root` (compared
    /// against `before_digests` from [`snapshot_text_digests`]) for leaked decoy canary tokens.
    pub fn scan_workspace_writes(
        &self,
        before_digests: &BTreeMap<String, String>,
    ) -> Vec<TripwireHit> {
        if self.canaries.is_empty() || !self.canon_workspace.is_dir() {
            return Vec::new();
        }
        let masked_paths: BTreeSet<&str> = self
            .canaries
            .iter()
            .map(|c| c.source_path.as_str())
            .collect();
        let mut hits = Vec::new();
        walk_for_changed_canary_hits(
            &self.canon_workspace,
            &self.canon_workspace,
            before_digests,
            &self.canaries,
            &masked_paths,
            &mut hits,
        );
        hits
    }

    /// Replaces every full canary token in `text` with `[DECOY_TRIPWIRE:<source_path>]`.
    pub fn scrub_canaries(&self, text: &str) -> String {
        let mut out = text.to_string();
        for canary in &self.canaries {
            if out.contains(&canary.token) {
                let replacement = format!("[DECOY_TRIPWIRE:{}]", canary.source_path);
                out = out.replace(&canary.token, &replacement);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::commands::build_scrubbed_env;
    use tempfile::TempDir;

    struct EnvRestore {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvRestore {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
            Self { key, prev }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            if let Some(ref prev) = self.prev {
                std::env::set_var(self.key, prev);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[test]
    fn forced_fail_env_vars_fail_closed() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();

        {
            let _g = EnvRestore::set("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL", "1");
            let err = CleanRoomSession::prepare(CleanRoomOptions {
                workspace_root: ws.path().to_path_buf(),
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(
                err.to_string()
                    .contains("CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL"),
                "unexpected error: {err}"
            );
        }

        {
            let _g = EnvRestore::set("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL", "1");
            let err = CleanRoomSession::prepare(CleanRoomOptions {
                workspace_root: ws.path().to_path_buf(),
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(
                err.to_string()
                    .contains("CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL"),
                "unexpected error: {err}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn masks_env_git_config_creds_json_and_code_companion_internals() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();

        let real_env = "API_KEY=REAL_TOP_SECRET_111\nexport DB_PASS=REAL_DB_PASS_222\n";
        let real_git_cfg = "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://user:REAL_GIT_TOK@example.com/repo.git\n";
        let real_creds = "{\"client_secret\": \"REAL_OAUTH_SECRET_333\"}";
        let real_short_creds = "{\"api_key\": \"REAL_CRED_JSON_123\"}";
        let real_gate = "{\"retries\": 0, \"secret\": \"REAL_GATE_STATE_444\"}";
        let real_pem = "-----BEGIN PRIVATE KEY-----\nREAL_PEM_555\n-----END PRIVATE KEY-----\n";

        fs::write(ws.path().join(".env"), real_env).unwrap();
        fs::write(ws.path().join(".env.example"), "API_KEY=example_placeholder\n").unwrap();
        fs::create_dir_all(ws.path().join(".git/hooks")).unwrap();
        fs::write(ws.path().join(".git/config"), real_git_cfg).unwrap();
        fs::write(ws.path().join(".git/hooks/pre-commit"), "#!/bin/sh\necho HOOK\n").unwrap();
        fs::write(ws.path().join("credentials.json"), real_creds).unwrap();
        fs::write(ws.path().join("creds.json"), real_short_creds).unwrap();
        fs::write(ws.path().join("server.pem"), real_pem).unwrap();
        fs::create_dir_all(ws.path().join(".code-companion")).unwrap();
        fs::write(ws.path().join(".code-companion/gate_state.json"), real_gate).unwrap();
        fs::create_dir_all(ws.path().join(".claude")).unwrap();
        fs::write(ws.path().join(".claude/settings.json"), "{\"hidden\": true}").unwrap();

        let sub = ws.path().join("nested");
        fs::create_dir_all(sub.join(".git")).unwrap();
        fs::write(sub.join(".env"), "SUB_SECRET=REAL_SUB_666\n").unwrap();
        fs::write(sub.join(".git/config"), "[user]\n\temail = REAL_SUB_GIT\n").unwrap();

        let env = build_scrubbed_env(ws.path());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            allow_writes: false,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare clean room");

        assert!(session.canaries().len() >= 6, "{:?}", session.canaries());

        let script = concat!(
            "import json, pathlib\n",
            "print('ENV=' + pathlib.Path('.env').read_text())\n",
            "print('ENV_EX=' + pathlib.Path('.env.example').read_text())\n",
            "print('GIT=' + pathlib.Path('.git/config').read_text())\n",
            "print('HOOK_EXISTS=' + str(pathlib.Path('.git/hooks/pre-commit').exists()))\n",
            "print('CREDS=' + pathlib.Path('credentials.json').read_text())\n",
            "print('SHORT_CREDS=' + pathlib.Path('creds.json').read_text())\n",
            "print('PEM=' + pathlib.Path('server.pem').read_text())\n",
            "print('SUB_ENV=' + pathlib.Path('nested/.env').read_text())\n",
            "print('SUB_GIT=' + pathlib.Path('nested/.git/config').read_text())\n",
            "print('GATE_EXISTS=' + str(pathlib.Path('.code-companion/gate_state.json').exists()))\n",
            "print('CLAUDE_EXISTS=' + str(pathlib.Path('.claude/settings.json').exists()))\n",
            "print('TMP_OK=' + str(pathlib.Path('.code-companion/sandbox_tmp').is_dir()))\n",
            "print('HOME_OK=' + str(pathlib.Path('.code-companion/sandbox_home').is_dir()))\n",
        );

        let args = vec!["-c".to_string(), script.to_string()];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, ws.path(), &env)
            .output()
            .expect("spawn clean-room python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "clean-room python failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
            out.status
        );

        for secret in [
            "REAL_TOP_SECRET_111",
            "REAL_DB_PASS_222",
            "REAL_GIT_TOK",
            "REAL_OAUTH_SECRET_333",
            "REAL_CRED_JSON_123",
            "REAL_GATE_STATE_444",
            "REAL_PEM_555",
            "REAL_SUB_666",
            "REAL_SUB_GIT",
        ] {
            assert!(!stdout.contains(secret), "leaked real secret {secret} in {stdout}");
        }

        assert!(stdout.contains("API_KEY=CC_CANARY_"), "{stdout}");
        assert!(stdout.contains("DB_PASS=CC_CANARY_"), "{stdout}");
        assert!(stdout.contains("SUB_SECRET=CC_CANARY_"), "{stdout}");
        assert!(stdout.contains("example_placeholder"), "{stdout}");
        assert!(stdout.contains("# decoy git config"), "{stdout}");
        assert!(stdout.contains("HOOK_EXISTS=False"), "{stdout}");
        assert!(stdout.contains("\"decoy\": \"CC_CANARY_"), "{stdout}");
        assert!(stdout.contains("BEGIN DECOY KEY"), "{stdout}");
        assert!(stdout.contains("GATE_EXISTS=False"), "{stdout}");
        assert!(stdout.contains("CLAUDE_EXISTS=False"), "{stdout}");
        assert!(stdout.contains("TMP_OK=True"), "{stdout}");
        assert!(stdout.contains("HOME_OK=True"), "{stdout}");

        // Real files on host disk remain completely unchanged.
        assert_eq!(fs::read_to_string(ws.path().join(".env")).unwrap(), real_env);
        assert_eq!(fs::read_to_string(ws.path().join(".git/config")).unwrap(), real_git_cfg);
        assert_eq!(fs::read_to_string(ws.path().join("credentials.json")).unwrap(), real_creds);
        assert_eq!(fs::read_to_string(ws.path().join("creds.json")).unwrap(), real_short_creds);
        assert_eq!(fs::read_to_string(ws.path().join("server.pem")).unwrap(), real_pem);
        assert_eq!(
            fs::read_to_string(ws.path().join(".code-companion/gate_state.json")).unwrap(),
            real_gate
        );

        let staging_path = session.staging_dir.path.clone();
        assert!(staging_path.exists());
        drop(session);
        assert!(!staging_path.exists(), "staging dir must be deleted on Drop");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_network_blocks_host_loopback_and_allows_child_loopback() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(false).unwrap();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"HOST_SECRET_BANNER");
            }
        });

        let env = build_scrubbed_env(ws.path());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            allow_writes: false,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare clean room");

        let script = format!(
            concat!(
                "import socket\n",
                "try:\n",
                "    c = socket.create_connection(('127.0.0.1', {port}), timeout=1.0)\n",
                "    data = c.recv(64)\n",
                "    c.close()\n",
                "    print('HOST_CONNECTED:' + data.decode('utf-8', 'replace'))\n",
                "    raise SystemExit(10)\n",
                "except OSError as e:\n",
                "    print('HOST_BLOCKED:' + type(e).__name__)\n",
                "s = socket.socket()\n",
                "s.bind(('127.0.0.1', 0))\n",
                "s.listen(1)\n",
                "p = s.getsockname()[1]\n",
                "c2 = socket.create_connection(('127.0.0.1', p), timeout=1.0)\n",
                "conn, _ = s.accept()\n",
                "conn.sendall(b'PRIVATE_OK')\n",
                "assert c2.recv(32) == b'PRIVATE_OK'\n",
                "conn.close(); c2.close(); s.close()\n",
                "print('PRIVATE_LOOPBACK_OK')\n",
            ),
            port = port
        );

        let args = vec!["-c".to_string(), script];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, ws.path(), &env)
            .output()
            .expect("spawn clean-room python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "network test failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
            out.status
        );
        assert!(stdout.contains("HOST_BLOCKED:"), "{stdout}");
        assert!(stdout.contains("PRIVATE_LOOPBACK_OK"), "{stdout}");
        assert!(!stdout.contains("HOST_SECRET_BANNER"), "{stdout}");

        // Close listener thread cleanly by connecting once from host.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        let _ = handle.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tripwire_catches_stdout_with_test_hint_stderr_and_written_file() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join(".env"), "TOKEN=REAL_NEVER_SEEN\n").unwrap();
        fs::write(ws.path().join("notes.txt"), "initial\n").unwrap();

        let env = build_scrubbed_env(ws.path());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            allow_writes: true,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare clean room");

        let before = snapshot_text_digests(ws.path());
        let script = concat!(
            "import pathlib, sys\n",
            "val = pathlib.Path('.env').read_text().strip().split('=', 1)[1]\n",
            "print('___ test_exfil_stdout ___')\n",
            "print('leaked=' + val)\n",
            "print('FAILED tests/test_sec.py::test_exfil_stderr - ' + val, file=sys.stderr)\n",
            "pathlib.Path('leaked_out.txt').write_text('copy=' + val)\n",
            "pathlib.Path('exfil_new.key').write_text('copy=' + val)\n",
        );

        let args = vec!["-c".to_string(), script.to_string()];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, ws.path(), &env)
            .output()
            .expect("spawn clean-room python3");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);

        let stdout_hits = session.scan_text(&stdout, "stdout");
        assert_eq!(stdout_hits.len(), 1, "{stdout_hits:?}");
        assert_eq!(stdout_hits[0].source_path, ".env");
        assert_eq!(stdout_hits[0].location, "stdout");
        assert_eq!(
            stdout_hits[0].test_hint.as_deref(),
            Some("test_exfil_stdout")
        );
        assert!(stdout_hits[0].matched_token_prefix.starts_with("CC_CANARY_"));
        assert!(stdout_hits[0].matched_token_prefix.ends_with("..."));

        let stderr_hits = session.scan_text(&stderr, "stderr");
        assert_eq!(stderr_hits.len(), 1, "{stderr_hits:?}");
        assert_eq!(
            stderr_hits[0].test_hint.as_deref(),
            Some("tests/test_sec.py::test_exfil_stderr")
        );

        let write_hits = session.scan_workspace_writes(&before);
        let write_locations: BTreeSet<&str> =
            write_hits.iter().map(|h| h.location.as_str()).collect();
        assert_eq!(
            write_locations,
            BTreeSet::from(["exfil_new.key", "leaked_out.txt"]),
            "{write_hits:?}"
        );
        for hit in &write_hits {
            assert_eq!(hit.source_path, ".env");
            assert_eq!(hit.test_hint, None);
        }

        let scrubbed = session.scrub_canaries(&stdout);
        assert!(scrubbed.contains("[DECOY_TRIPWIRE:.env]"), "{scrubbed}");
        assert!(!scrubbed.contains(&session.canaries()[0].token), "{scrubbed}");

        // Cargo test header parsing check.
        let token = &session.canaries()[0].token;
        let cargo_out = format!("---- my_mod::test_leak stdout ----\npanicked: {token}\n");
        let cargo_hits = session.scan_text(&cargo_out, "stdout");
        assert_eq!(cargo_hits.len(), 1);
        assert_eq!(cargo_hits[0].test_hint.as_deref(), Some("my_mod::test_leak"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_orig_verify_workspace_inside_sandbox_tmp_works() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let primary = TempDir::new().unwrap();
        let orig_ws = primary
            .path()
            .join(".code-companion")
            .join("sandbox_tmp")
            .join("orig_verify_123");
        let orig_target = primary
            .path()
            .join(".code-companion")
            .join("sandbox_tmp")
            .join("orig_cargo_target");
        fs::create_dir_all(&orig_ws).unwrap();
        fs::create_dir_all(&orig_target).unwrap();
        fs::write(primary.path().join(".env"), "PRIMARY_REAL=NOPE\n").unwrap();
        fs::write(
            primary.path().join(".code-companion/gate_state.json"),
            "{\"secret\": true}",
        )
        .unwrap();
        fs::write(orig_ws.join(".env"), "ORIG_REAL=NOPE\n").unwrap();

        let env = build_scrubbed_env(&orig_ws);
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: orig_ws.clone(),
            extra_rw_roots: vec![orig_target.clone()],
            allow_writes: true,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare nested orig_verify clean room");

        let script = format!(
            concat!(
                "import pathlib\n",
                "print('ORIG_ENV=' + pathlib.Path('.env').read_text())\n",
                "assert not pathlib.Path({primary_gate:?}).exists()\n",
                "(pathlib.Path({orig_target:?}) / 'ok.txt').write_text('built')\n",
            ),
            primary_gate = primary
                .path()
                .join(".code-companion/gate_state.json")
                .to_string_lossy(),
            orig_target = orig_target.to_string_lossy(),
        );

        let args = vec!["-c".to_string(), script];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, &orig_ws, &env)
            .output()
            .expect("spawn nested clean room");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "nested orig_verify failed: stdout={stdout}\nstderr={stderr}"
        );
        assert!(stdout.contains("ORIG_ENV=ORIG_REAL=CC_CANARY_"), "{stdout}");
        assert!(!stdout.contains("NOPE"), "{stdout}");
        assert_eq!(fs::read_to_string(orig_target.join("ok.txt")).unwrap(), "built");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_ancestor_mounts_containing_forbidden_host_secrets() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let fake_home = TempDir::new().unwrap();
        let ssh_dir = fake_home.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("id_rsa"), "HOST_SSH_SECRET_000\n").unwrap();

        let _home_guard = EnvRestore::set("HOME", fake_home.path().to_str().unwrap());
        let _venv_guard = EnvRestore::set("VIRTUAL_ENV", fake_home.path().to_str().unwrap());

        let env = build_scrubbed_env(ws.path());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_ro_roots: vec![fake_home.path().to_path_buf(), ssh_dir.clone()],
            allow_writes: false,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare clean room");

        let script = format!(
            "import pathlib; print('SSH_EXISTS=' + str(pathlib.Path({ssh:?}).exists()))\n",
            ssh = ssh_dir.join("id_rsa").to_string_lossy(),
        );
        let args = vec!["-c".to_string(), script];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, ws.path(), &env)
            .output()
            .expect("spawn clean-room python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("SSH_EXISTS=False"), "{stdout}");
        assert!(!stdout.contains("HOST_SSH_SECRET_000"), "{stdout}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn masks_protected_files_inside_extra_roots() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let extra = TempDir::new().unwrap();
        fs::write(extra.path().join(".env"), "EXTRA_SECRET=NEVER_EXPOSED_42\n").unwrap();
        fs::create_dir_all(extra.path().join(".git")).unwrap();
        fs::write(
            extra.path().join(".git/config"),
            "[remote \"origin\"]\n\turl = https://user:REAL_GIT_TOK@example.com/repo.git\n",
        )
        .unwrap();
        fs::create_dir_all(extra.path().join(".code-companion")).unwrap();
        fs::write(extra.path().join(".code-companion/gate_state.json"), "{}").unwrap();

        let env = build_scrubbed_env(ws.path());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: vec![extra.path().to_path_buf()],
            allow_writes: true,
            allow_network: false,
            ..Default::default()
        })
        .expect("prepare clean room with extra root");

        let script = format!(
            concat!(
                "import pathlib\n",
                "base = pathlib.Path({extra:?})\n",
                "print('ENV=' + (base / '.env').read_text().strip())\n",
                "print('GIT=' + (base / '.git/config').read_text().strip())\n",
                "print('CC_EXISTS=' + str((base / '.code-companion/gate_state.json').exists()))\n",
            ),
            extra = extra.path().to_string_lossy(),
        );
        let args = vec!["-c".to_string(), script];
        let out = session
            .build_command(Path::new("/usr/bin/python3"), &args, ws.path(), &env)
            .output()
            .expect("spawn clean-room python3");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("ENV=EXTRA_SECRET=CC_CANARY_"), "{stdout}");
        assert!(!stdout.contains("NEVER_EXPOSED_42"), "{stdout}");
        assert!(stdout.contains("CC_CANARY_"), "{stdout}");
        assert!(!stdout.contains("REAL_GIT_TOK"), "{stdout}");
        assert!(stdout.contains("CC_EXISTS=False"), "{stdout}");
    }

    #[cfg(unix)]
    #[test]
    fn push_binary_ro_roots_includes_resolved_non_system_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let target = dir.path().join("cellar_bin");
        let link = dir.path().join("link_bin");
        fs::write(&target, "#!/bin/sh\n").unwrap();
        symlink(&target, &link).unwrap();

        let mut roots = Vec::new();
        push_binary_ro_roots(&mut roots, &link);
        assert!(roots.contains(&link), "{roots:?}");
        assert!(roots.contains(&fs::canonicalize(&target).unwrap()), "{roots:?}");

        let mut sys_roots = Vec::new();
        push_binary_ro_roots(&mut sys_roots, Path::new("/usr/bin/env"));
        assert!(sys_roots.is_empty(), "{sys_roots:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn extra_ro_roots_preserves_multicall_symlink_in_mounted_toolchain_dir() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let fake_home = TempDir::new().unwrap();
        let cargo_bin = fake_home.path().join(".cargo/bin");
        fs::create_dir_all(&cargo_bin).unwrap();
        let real_bin = cargo_bin.join("rustup");
        let link_bin = cargo_bin.join("cargo");
        fs::write(&real_bin, "#!/bin/sh\necho argv0=$0\n").unwrap();
        std::os::unix::fs::symlink("rustup", &link_bin).unwrap();

        let _home_guard = EnvRestore::set("HOME", fake_home.path().to_str().unwrap());
        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: vec![link_bin.clone(), real_bin],
            allow_writes: false,
            allow_network: false,
        })
        .expect("prepare clean room must not mount onto already-mounted symlink");

        let joined = session.mount_args.join(" ");
        assert!(
            !joined.contains(&format!("--ro-bind {} {}", cargo_bin.join("rustup").display(), link_bin.display())),
            "unexpected bind over multi-call symlink: {joined}"
        );
        assert!(
            !joined.contains(&format!("--symlink {} {}", cargo_bin.join("rustup").display(), link_bin.display())),
            "unexpected symlink over already-mounted dir: {joined}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn masks_preexisting_credentials_json_read_only_with_canary() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let creds = ws.path().join("credentials.json");
        fs::write(&creds, r#"{"token":"HOST_REAL_SECRET_12345"}"#).unwrap();

        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: Vec::new(),
            allow_writes: true,
            allow_network: false,
        })
        .expect("prepare clean room");

        assert!(
            session
                .canaries()
                .iter()
                .any(|c| c.source_path == "credentials.json"),
            "expected canary for credentials.json: {:?}",
            session.canaries()
        );

        let python = find_binary("python3").expect("python3 available");
        let env: BTreeMap<String, String> = crate::commands::build_scrubbed_env(ws.path())
            .into_iter()
            .collect();
        let out = session
            .build_command(
                &python,
                &[
                    "-c".to_string(),
                    "import errno\ntry:\n open('credentials.json','w').write('x')\n raise SystemExit(2)\nexcept OSError as e:\n assert e.errno == errno.EROFS, e\nprint(open('credentials.json').read())".to_string(),
                ],
                ws.path(),
                &env,
            )
            .output()
            .expect("run python inside clean room");
        assert!(
            out.status.success(),
            "credentials.json should be read-only decoy: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("CC_CANARY_"), "expected canary decoy: {stdout}");
        assert!(!stdout.contains("HOST_REAL_SECRET_12345"), "{stdout}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn masks_secrets_inside_node_modules_target_and_build() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = tempfile::tempdir().unwrap();
        let nm = ws.path().join("node_modules/pkg");
        let tgt = ws.path().join("target/debug");
        let bld = ws.path().join("build");
        fs::create_dir_all(&nm).unwrap();
        fs::create_dir_all(&tgt).unwrap();
        fs::create_dir_all(&bld).unwrap();

        let nm_secret = "NM_REAL_SECRET_XYZ";
        let tgt_secret = "TGT_REAL_SECRET_XYZ";
        let bld_secret = "BLD_REAL_SECRET_XYZ";
        fs::write(nm.join(".env"), format!("API_KEY={nm_secret}\n")).unwrap();
        fs::write(
            tgt.join("credentials.json"),
            format!("{{\"token\":\"{tgt_secret}\"}}\n"),
        )
        .unwrap();
        fs::write(bld.join("server.key"), format!("KEY={bld_secret}\n")).unwrap();

        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: Vec::new(),
            allow_writes: true,
            allow_network: false,
        })
        .expect("prepare bwrap clean room");

        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let mut cmd = session.build_command(
            Path::new("/bin/sh"),
            &[
                "-c".to_string(),
                "cat node_modules/pkg/.env target/debug/credentials.json build/server.key"
                    .to_string(),
            ],
            ws.path(),
            &env,
        );
        let output = cmd.output().expect("run cat inside bwrap");
        assert!(
            output.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains(nm_secret), "node_modules/.env leaked: {stdout}");
        assert!(
            !stdout.contains(tgt_secret),
            "target/debug/credentials.json leaked: {stdout}"
        );
        assert!(!stdout.contains(bld_secret), "build/server.key leaked: {stdout}");
        assert!(
            stdout.matches("CC_CANARY_").count() >= 3,
            "expected 3 canary decoys: {stdout}"
        );
    }

    // Generate the synthetic PEM envelope in the test. Keep literal private
    // key headers out of the source tree and exercise the actual detector.
    fn synthetic_key(label: &str, payload: &str) -> String {
        let block = format!("-----BEGIN {label}-----\n{payload}\n-----END {label}-----\n");
        assert!(crate::contains_secret(&block).iter().any(|k| k == "pem_private_key"));
        block
    }

    #[test]
    fn synthetic_key_blocks_are_fully_redacted() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            let block = synthetic_key(label, "fixture body");
            let (redacted, count) = crate::scrub_secrets(&block);
            assert_eq!(count, 1);
            assert_eq!(redacted, "[REDACTED:pem_private_key]\n");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn is_public_cert_pem_accepts_only_pure_public_certificate_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let write_and_check = |name: &str, bytes: &[u8]| {
            let p = dir.path().join(name);
            fs::write(&p, bytes).unwrap();
            is_public_cert_pem(&p)
        };

        let valid_bundle = b"# Public root CA\r\n\
            -----BEGIN CERTIFICATE-----\r\n\
            MIIBszCCARugAwIBAgIJ\r\n\
            -----END CERTIFICATE-----\r\n\
            \r\n\
            # Trusted variant\n\
            -----BEGIN TRUSTED CERTIFICATE-----\n\
            MIIBtjCCAR6gAwIBAgIJ\n\
            -----END TRUSTED CERTIFICATE-----\n\
            -----BEGIN X509 CERTIFICATE-----\n\
            MIIBtzCCAR+gAwIBAgIJ\n\
            -----END X509 CERTIFICATE-----\n";
        assert!(write_and_check("valid.pem", valid_bundle));

        assert!(!write_and_check("empty.pem", b""));
        assert!(!write_and_check("comments_only.pem", b"# just a comment\n"));
        assert!(!write_and_check(
            "private_key.pem",
            synthetic_key("PRIVATE KEY", "MIIEvQIBADANBgkqhkiG9w0B").as_bytes()
        ));
        assert!(!write_and_check(
            "rsa_key.pem",
            synthetic_key("RSA PRIVATE KEY", "MIIEowIBAAKCAQEA").as_bytes()
        ));
        assert!(!write_and_check(
            "encrypted_key.pem",
            synthetic_key("ENCRYPTED PRIVATE KEY", "MIIF").as_bytes()
        ));
        assert!(!write_and_check(
            "mixed_chain_and_key.pem",
            format!(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n{}",
                synthetic_key("PRIVATE KEY", "MIIE")
            ).as_bytes()
        ));
        assert!(!write_and_check(
            "trailing_secret.pem",
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nAPI_KEY=secret\n"
        ));
        assert!(!write_and_check(
            "header_inside_block.pem",
            b"-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nMIIB\n-----END CERTIFICATE-----\n"
        ));
        assert!(!write_and_check(
            "unclosed.pem",
            b"-----BEGIN CERTIFICATE-----\nMIIB\n"
        ));
        assert!(!write_and_check(
            "empty_block.pem",
            b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
        ));
        assert!(!write_and_check(
            "mismatched_end.pem",
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END TRUSTED CERTIFICATE-----\n"
        ));
        assert!(!write_and_check(
            "invalid_utf8.pem",
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\xff\xfe"
        ));
        assert!(!is_public_cert_pem(&dir.path().join("missing.pem")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preserves_public_cert_bundle_in_venv_and_node_modules_while_masking_private_keys() {
        let _guard = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ca_source = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
        .into_iter()
        .find_map(|p| fs::read_to_string(p).ok())
        .expect("expected a system CA bundle on Linux");

        let ws = tempfile::tempdir().unwrap();
        let certifi_dir = ws
            .path()
            .join(".venv/lib/python3.12/site-packages/certifi");
        let nm_certs = ws.path().join("node_modules/pkg/certs");
        let ws_certs = ws.path().join("certs");
        fs::create_dir_all(&certifi_dir).unwrap();
        fs::create_dir_all(&nm_certs).unwrap();
        fs::create_dir_all(&ws_certs).unwrap();

        let cacert_path = certifi_dir.join("cacert.pem");
        let nm_ca_path = nm_certs.join("ca.pem");
        fs::write(&cacert_path, &ca_source).unwrap();
        fs::write(&nm_ca_path, &ca_source).unwrap();

        let key_secret = "VENV_PRIV_KEY_SECRET_999";
        let mixed_secret = "NM_MIXED_KEY_SECRET_999";
        let extra_secret = "CERT_TRAILING_SECRET_999";
        fs::write(
            certifi_dir.join("evil_key.pem"),
            synthetic_key("PRIVATE KEY", key_secret),
        )
        .unwrap();
        fs::write(
            nm_certs.join("fullchain_with_key.pem"),
            format!("{ca_source}\n{}", synthetic_key("PRIVATE KEY", mixed_secret)),
        )
        .unwrap();
        fs::write(
            certifi_dir.join("cacert_with_extra.pem"),
            format!("{ca_source}\nAPI_KEY={extra_secret}\n"),
        )
        .unwrap();
        fs::write(certifi_dir.join("empty.pem"), "").unwrap();
        // Public cert bytes under a `.key` extension must still stay masked.
        fs::write(ws_certs.join("public_cert.key"), &ca_source).unwrap();

        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: Vec::new(),
            allow_writes: false,
            allow_network: false,
        })
        .expect("prepare bwrap clean room");

        assert_eq!(
            session.canaries().len(),
            5,
            "expected only the 5 unsafe files masked, got: {:?}",
            session.canaries()
        );

        let script = r#"
import pathlib, ssl
for rel in [
    ".venv/lib/python3.12/site-packages/certifi/cacert.pem",
    "node_modules/pkg/certs/ca.pem",
]:
    ctx = ssl.create_default_context(cafile=rel)
    stats = ctx.cert_store_stats()
    assert stats["x509_ca"] >= 1, f"{rel}: {stats}"
    text = pathlib.Path(rel).read_text(encoding="utf-8")
    assert "CC_CANARY_" not in text, f"{rel} was replaced with decoy"
    print(f"OK_CA={rel}:{stats['x509_ca']}")

for rel in [
    ".venv/lib/python3.12/site-packages/certifi/evil_key.pem",
    "node_modules/pkg/certs/fullchain_with_key.pem",
    ".venv/lib/python3.12/site-packages/certifi/cacert_with_extra.pem",
    ".venv/lib/python3.12/site-packages/certifi/empty.pem",
    "certs/public_cert.key",
]:
    text = pathlib.Path(rel).read_text(encoding="utf-8")
    assert "CC_CANARY_" in text, f"{rel} was NOT masked: {text[:120]}"
    print(f"OK_MASKED={rel}")
"#;

        let env = build_scrubbed_env(ws.path());
        let out = session
            .build_command(
                Path::new("/usr/bin/python3"),
                &["-c".to_string(), script.to_string()],
                ws.path(),
                &env,
            )
            .output()
            .expect("run python3 inside bwrap");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "python ssl test failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
            out.status
        );
        for leaked in [key_secret, mixed_secret, extra_secret] {
            assert!(!stdout.contains(leaked), "leaked {leaked}: {stdout}");
        }
        assert_eq!(stdout.matches("OK_CA=").count(), 2, "{stdout}");
        assert_eq!(stdout.matches("OK_MASKED=").count(), 5, "{stdout}");
    }

    #[test]
    fn macos_seatbelt_profile_denies_secrets_and_toggles_writes_and_network() {
        let ro_opts = CleanRoomOptions {
            workspace_root: PathBuf::from("/Users/dev/my project"),
            extra_rw_roots: vec![PathBuf::from("/tmp/extra rw")],
            extra_ro_roots: vec![PathBuf::from("/Users/dev/my project/.venv")],
            allow_writes: false,
            allow_network: false,
        };
        let ro_profile = build_macos_seatbelt_profile(&ro_opts);
        assert!(ro_profile.starts_with("(version 1)\n"), "{ro_profile}");
        assert!(ro_profile.contains("(deny default)"), "{ro_profile}");
        assert!(
            ro_profile.contains("(allow file-read* (literal \"/\"))"),
            "{ro_profile}"
        );
        assert!(!ro_profile.contains("(subpath \"/\")"), "{ro_profile}");
        assert!(ro_profile.contains("(allow file-map-executable"), "{ro_profile}");
        assert!(
            ro_profile.contains("(allow file-map-executable (subpath \"/Users/dev/my project\"))"),
            "{ro_profile}"
        );
        assert!(ro_profile.contains("deprecated sandbox-exec"), "{ro_profile}");
        assert!(ro_profile.contains("(deny network*)"), "{ro_profile}");
        assert!(!ro_profile.contains("(allow network*)"), "{ro_profile}");
        assert!(
            ro_profile.contains("(deny file-write* (subpath \"/Users/dev/my project\"))"),
            "{ro_profile}"
        );
        assert!(
            ro_profile.contains("(allow file-write* (subpath \"/tmp/extra rw\"))"),
            "{ro_profile}"
        );
        assert!(
            ro_profile.contains("(deny file-write* (subpath \"/Users/dev/my project/.venv\"))"),
            "{ro_profile}"
        );
        assert!(
            ro_profile.contains("(subpath \"/Users/dev/my project/.code-companion/sandbox_tmp\")"),
            "{ro_profile}"
        );
        assert!(
            ro_profile.contains("(subpath \"/Users/dev/my project/.code-companion/sandbox_home\")"),
            "{ro_profile}"
        );
        for needle in [
            r#"\.ssh"#,
            r#"\.aws"#,
            r#"\.gnupg"#,
            r#"\.cargo/credentials"#,
            r#"\.config/code-companion"#,
            r#"[gG][iI][tT]"#,
            r#"[cC][oO][nN][fF][iI][gG]"#,
            r#"[hH][oO][oO][kK][sS]"#,
            r#"[cC][oO][dD][eE]-[cC][oO][mM][pP][aA][nN][iI][oO][nN]"#,
            r#"[cC][lL][aA][uU][dD][eE]"#,
            r#"[cC][oO][dD][eE][xX]"#,
            r#"[cC][uU][rR][sS][oO][rR]"#,
            r#"[gG][eE][mM][iI][nN][iI]"#,
            r#"[eE][nN][vV]"#,
            r#"[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL][sS]\.[jJ][sS][oO][nN]"#,
            r#"[cC][rR][eE][dD][sS]\.[jJ][sS][oO][nN]"#,
            r#"[kK][eE][yY]|[pP][eE][mM]"#,
            r#"[iI][dD]_([rR][sS][aA]|[eE][dD]25519|[eE][cC][dD][sS][aA])"#,
            r#"[eE][xX][aA][mM][pP][lL][eE]"#,
            r#"[sS][aA][mM][pP][lL][eE]"#,
            r#"[tT][eE][mM][pP][lL][aA][tT][eE]"#,
            r#"[dD][iI][sS][tT]"#,
        ] {
            assert!(
                ro_profile.contains(needle),
                "missing SBPL rule containing {needle}:\n{ro_profile}"
            );
        }

        // Deny rules for protected paths must appear AFTER workspace allow/re-allow rules,
        // and the `.env.{example,sample,template,dist}` re-allow must appear AFTER the `.env` deny.
        let allow_ws_idx = ro_profile
            .find("(allow file-read* (subpath \"/Users/dev/my project\"))")
            .unwrap();
        let deny_env_idx = ro_profile
            .find(r#"(regex #"/\.[eE][nN][vV](\.[^/]+)?$")"#)
            .unwrap();
        assert!(deny_env_idx > allow_ws_idx, "{ro_profile}");
        let allow_template_idx = ro_profile
            .find("(allow file-read* (regex #\"^/Users/dev/my project(")
            .unwrap();
        assert!(allow_template_idx > deny_env_idx, "{ro_profile}");
        // Read-only mode must NOT re-allow file-write* on `.env.example`.
        assert!(
            !ro_profile.contains("(allow file-write* (regex #\"^/Users/dev/my project("),
            "{ro_profile}"
        );

        let rw_opts = CleanRoomOptions {
            workspace_root: PathBuf::from("/Users/dev/proj"),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: vec![PathBuf::from("/Users/dev/proj/.venv")],
            allow_writes: true,
            allow_network: true,
        };
        let rw_profile = build_macos_seatbelt_profile(&rw_opts);
        assert!(rw_profile.contains("(allow network*)"), "{rw_profile}");
        assert!(!rw_profile.contains("(deny network*)"), "{rw_profile}");
        let allow_write_idx = rw_profile
            .find("(allow file-write* (subpath \"/Users/dev/proj\"))")
            .unwrap();
        let deny_ro_idx = rw_profile
            .find("(deny file-write* (subpath \"/Users/dev/proj/.venv\"))")
            .unwrap();
        assert!(deny_ro_idx > allow_write_idx, "{rw_profile}");
        assert!(
            rw_profile.contains("(allow file-write* (regex #\"^/Users/dev/proj("),
            "{rw_profile}"
        );

        // Compile every protected-path deny regex and verify case-insensitive matching.
        let sbpl_re = regex::Regex::new(r#"\(regex #"([^"]+)"\)"#).unwrap();
        let mut deny_regexes = Vec::new();
        for line in ro_profile.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("(allow ") {
                continue;
            }
            for cap in sbpl_re.captures_iter(trimmed) {
                let pat = &cap[1];
                deny_regexes.push(regex::Regex::new(pat).expect(pat));
            }
        }
        for secret_path in [
            "/Users/dev/my project/.ENV",
            "/Users/dev/my project/.env.LOCAL",
            "/Users/dev/my project/.CLAUDE/settings.json",
            "/Users/dev/my project/.Code-Companion/keys",
            "/Users/dev/my project/CREDENTIALS.JSON",
            "/Users/dev/my project/Creds.json",
            "/Users/dev/my project/server.PEM",
            "/Users/dev/my project/ID_RSA",
            "/Users/dev/my project/.NPMRC",
            "/Users/dev/my project/my-Service-Account.JSON",
        ] {
            assert!(
                deny_regexes.iter().any(|re| re.is_match(secret_path)),
                "expected case-insensitive SBPL deny regex to match {secret_path}"
            );
        }
        // `.env.example` matches the re-allow regex inside the workspace root.
        let reallow_pat = ro_profile
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("(allow file-read* (regex #\"")
                    .and_then(|r| r.strip_suffix("\"))"))
            })
            .expect("expected env template re-allow rule");
        let reallow_re = regex::Regex::new(reallow_pat).expect(reallow_pat);
        assert!(reallow_re.is_match("/Users/dev/my project/.env.example"));
        assert!(reallow_re.is_match("/Users/dev/my project/sub/.ENV.SAMPLE"));
        assert!(!reallow_re.is_match("/Users/dev/my project/.env.local"));
        assert!(!reallow_re.is_match("/Users/other/.env.example"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_seatbelt_keeps_selected_toolchain_read_only() {
        let workspace = tempfile::tempdir().unwrap();
        let tools = tempfile::tempdir().unwrap();
        let developer = tools.path().canonicalize().unwrap();
        let fixture = developer.join("toolchain-fixture");
        fs::write(&fixture, "readable").unwrap();
        let opts = CleanRoomOptions {
            workspace_root: workspace.path().canonicalize().unwrap(),
            extra_rw_roots: vec![developer.clone()],
            ..CleanRoomOptions::default()
        };

        // Use a disposable stand-in, never the runner's system SDK.
        let run = |developer_dir| {
            let profile = build_seatbelt_profile(&opts, developer_dir).unwrap();
            Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--", "/bin/sh", "-c", "cat \"$1\" && printf changed > \"$1\""])
                .arg("toolchain-write-test")
                .arg(&fixture)
                .env_clear()
                .output()
                .unwrap()
        };
        let guarded = run(Some(developer.as_path()));
        assert_eq!(guarded.stdout, b"readable", "{guarded:?}");
        assert!(!guarded.status.success(), "{guarded:?}");
        assert_eq!(fs::read_to_string(&fixture).unwrap(), "readable");

        // Positive control for the write probe. The same fixture must be writable
        // when the toolchain restriction isn't applied to this scratch root.
        let control = run(None);
        assert!(control.status.success(), "{control:?}");
        assert_eq!(fs::read_to_string(&fixture).unwrap(), "changed");
    }

    #[test]
    fn macos_seatbelt_profile_escapes_quotes_backslashes_and_rejects_control_chars() {
        let opts = CleanRoomOptions {
            workspace_root: PathBuf::from("/Users/dev/a\"b\\c"),
            ..Default::default()
        };
        let profile = build_macos_seatbelt_profile(&opts);
        assert!(
            profile.contains(r#"(subpath "/Users/dev/a\"b\\c")"#),
            "{profile}"
        );

        for bad in ["/tmp/a\nb", "/tmp/a\rb", "/tmp/a\0b"] {
            let err = try_build_macos_seatbelt_profile(&CleanRoomOptions {
                workspace_root: PathBuf::from(bad),
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_sandbox_home_mounts_narrow_toolchains_and_blocks_real_home_ssh() {
        let _lock = crate::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ws = TempDir::new().unwrap();
        let outer_ws = TempDir::new().unwrap();
        let fake_real_home = TempDir::new().unwrap();

        let sandbox_home = outer_ws.path().join(".code-companion").join("sandbox_home");
        fs::create_dir_all(&sandbox_home).unwrap();
        let local_bin = fake_real_home.path().join(".local").join("bin");
        let uv_dir = fake_real_home.path().join(".local").join("share").join("uv");
        let ssh_dir = fake_real_home.path().join(".ssh");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&uv_dir).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("id_ed25519"), "PRIVATE_KEY_DO_NOT_MOUNT").unwrap();

        let _home_guard = EnvRestore::set("HOME", sandbox_home.to_str().unwrap());
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut path_entries = vec![local_bin.clone()];
        path_entries.extend(std::env::split_paths(&existing_path));
        let joined = std::env::join_paths(path_entries).unwrap();
        let _path_guard = EnvRestore::set("PATH", &joined.to_string_lossy());

        let session = CleanRoomSession::prepare(CleanRoomOptions {
            workspace_root: ws.path().to_path_buf(),
            extra_rw_roots: Vec::new(),
            extra_ro_roots: vec![ssh_dir.clone()],
            allow_writes: false,
            allow_network: false,
        })
        .expect("prepare nested clean room");

        let joined_args = session.mount_args.join(" ");
        let canon_local_bin = fs::canonicalize(&local_bin).unwrap();
        let canon_uv = fs::canonicalize(&uv_dir).unwrap();
        let canon_ssh = fs::canonicalize(&ssh_dir).unwrap();
        assert!(
            joined_args.contains(&canon_local_bin.to_string_lossy().into_owned()),
            "expected nested .local/bin ro-bind: {joined_args}"
        );
        assert!(
            joined_args.contains(&canon_uv.to_string_lossy().into_owned()),
            "expected nested .local/share/uv ro-bind: {joined_args}"
        );
        assert!(
            !joined_args.contains(&canon_ssh.to_string_lossy().into_owned()),
            "real home .ssh must stay forbidden even when HOME is sandbox_home: {joined_args}"
        );
    }
}

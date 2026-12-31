use std::path::PathBuf;

use cc_core::{PermissionProfile, ToolProfile};
use cc_verify::{AgentKind, ReportFormat, RunTestsMode};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransportArg {
    Stdio,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    #[value(name = "read-only")]
    ReadOnly,
    #[value(name = "edit")]
    Edit,
    #[value(name = "edit-test")]
    EditTest,
    #[value(name = "full")]
    Full,
}

impl From<ProfileArg> for PermissionProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::ReadOnly => PermissionProfile::ReadOnly,
            ProfileArg::Edit => PermissionProfile::Edit,
            ProfileArg::EditTest => PermissionProfile::EditTest,
            ProfileArg::Full => PermissionProfile::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ToolProfileArg {
    Minimal,
    Coding,
    Full,
}

impl From<ToolProfileArg> for ToolProfile {
    fn from(value: ToolProfileArg) -> Self {
        match value {
            ToolProfileArg::Minimal => ToolProfile::Minimal,
            ToolProfileArg::Coding => ToolProfile::Coding,
            ToolProfileArg::Full => ToolProfile::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormatArg {
    Text,
    Json,
    Markdown,
}

impl From<OutputFormatArg> for ReportFormat {
    fn from(value: OutputFormatArg) -> Self {
        match value {
            OutputFormatArg::Text => ReportFormat::Text,
            OutputFormatArg::Json => ReportFormat::Json,
            OutputFormatArg::Markdown => ReportFormat::Markdown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RunTestsModeArg {
    Auto,
    #[value(alias = "true")]
    Always,
    #[value(alias = "false")]
    Never,
}

impl From<RunTestsModeArg> for RunTestsMode {
    fn from(value: RunTestsModeArg) -> Self {
        match value {
            RunTestsModeArg::Auto => RunTestsMode::Auto,
            RunTestsModeArg::Always => RunTestsMode::Always,
            RunTestsModeArg::Never => RunTestsMode::Never,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookAgentArg {
    Claude,
    Codex,
}

impl From<HookAgentArg> for AgentKind {
    fn from(value: HookAgentArg) -> Self {
        match value {
            HookAgentArg::Claude => AgentKind::Claude,
            HookAgentArg::Codex => AgentKind::Codex,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceOsArg {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TunnelArg {
    None,
    Cloudflared,
    Ngrok,
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Explicitly associate this local stdio session with a task created by task start.
    #[arg(long)]
    pub observe_task: Option<String>,

    /// MCP transport protocol (stdio or http).
    #[arg(long, value_enum, default_value_t = TransportArg::Stdio)]
    pub transport: TransportArg,

    /// Host address for HTTP transport (defaults to loopback 127.0.0.1).
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,

    /// Port for HTTP transport.
    #[arg(long, default_value_t = 8080)]
    pub port: u16,

    /// Explicit public base URL for OAuth discovery metadata (defaults to local loopback address unless --trust-forwarded-headers is set).
    #[arg(long, env = "CODE_COMPANION_PUBLIC_URL")]
    pub public_url: Option<String>,

    /// Trust X-Forwarded-Proto and X-Forwarded-Host headers for OAuth discovery metadata (loopback binds only; supports rotating tunnels like cloudflared/ngrok).
    #[arg(
        long,
        default_value_t = false,
        env = "CODE_COMPANION_TRUST_FORWARDED_HEADERS"
    )]
    pub trust_forwarded_headers: bool,

    /// Disable OAuth 2.1 Dynamic Client Registration (`POST /oauth/register`, RFC 7591).
    #[arg(long, default_value_t = false)]
    pub no_dcr: bool,

    /// Additional allowed HTTP Origin for CORS and DNS-rebinding checks on `/mcp` (repeatable).
    #[arg(long = "allow-origin")]
    pub allow_origins: Vec<String>,

    /// Workspace root path (overrides WORKSPACE_ROOT environment variable).
    #[arg(long, env = "WORKSPACE_ROOT")]
    pub root: Option<PathBuf>,

    /// Permission profile controlling file edits and command execution.
    #[arg(long, value_enum, default_value_t = ProfileArg::EditTest)]
    pub profile: ProfileArg,

    /// Tool profile controlling which MCP tools are exposed to clients.
    #[arg(long, value_enum, default_value_t = ToolProfileArg::Full)]
    pub tool_profile: ToolProfileArg,

    /// Allow interpreter and package-manager commands (python, node, cargo, npm, mutating git, uv).
    #[arg(long, default_value_t = false)]
    pub allow_interpreters: bool,

    /// Additional allowed root directories outside the primary workspace root.
    #[arg(long = "allow-root")]
    pub allow_roots: Vec<PathBuf>,

    /// Enforce strict domain allowlisting on outbound web requests.
    #[arg(long, default_value_t = false)]
    pub strict_domains: bool,

    /// Allowed outbound domain (repeatable; used with --strict-domains).
    #[arg(long = "allow-domain")]
    pub allow_domains: Vec<String>,

    /// Allow localhost/loopback targets on web fetch tools (`fetch_web_page`, `custom_fetch_page`, etc.).
    #[arg(long, default_value_t = false)]
    pub allow_localhost: bool,

    /// Disable localhost/loopback dev-server access on `inspect_browser_page` (allowed by default).
    #[arg(long, default_value_t = false)]
    pub no_browser_localhost: bool,

    /// Allow inspect_browser_page to make third-party non-loopback network requests (blocked by default to prevent JS query-string exfiltration).
    #[arg(long, default_value_t = false)]
    pub allow_browser_external: bool,

    /// Allow unauthenticated HTTP requests (NOT recommended; for local debugging only).
    #[arg(long, default_value_t = false)]
    pub unsafe_no_auth: bool,

    /// Allow host/external network access inside the clean-room sandbox (disabled by default; private loopback still works).
    #[arg(long, default_value_t = false)]
    pub allow_network: bool,

    /// Allow running subprocesses without the Linux clean-room bubblewrap sandbox (NOT recommended).
    #[arg(long, default_value_t = false)]
    pub unsafe_no_sandbox: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "code-companion",
    version,
    about = "Hardened local-first AI governance, verification, and MCP server bridge."
)]
pub struct Cli {
    #[command(flatten)]
    pub serve: ServeArgs,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Observe ordinary local tool activity without granting permissions.
    Task {
        #[command(subcommand)]
        action: TaskAction,
    },
    /// Isolated single-output trials on Linux. No changes to the source project.
    Trial {
        #[command(subcommand)]
        action: TrialAction,
    },
    /// Run the MCP server (explicit alias for the default command).
    Serve(ServeArgs),

    /// Run self-diagnostics on toolchain, security config, and workspace state.
    Doctor {
        /// Workspace root path.
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,
    },

    /// Manage revocable Bearer tokens for HTTP MCP transport.
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Manage OAuth 2.1 clients (Client ID / Client Secret + PKCE) for MCP clients like Gemini.
    Oauth {
        #[command(subcommand)]
        action: OauthAction,
    },

    /// Manage persistent shadow-git checkpoints.
    Checkpoint {
        /// Workspace root path.
        #[arg(long, global = true, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        #[command(subcommand)]
        action: CheckpointAction,
    },

    /// Run modular verification checks on working tree or git diff.
    Verify {
        /// Workspace root path.
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Base git ref to diff against (e.g. origin/main).
        #[arg(long)]
        base: Option<String>,

        /// Optional PR description text to check claims against the actual diff.
        #[arg(long)]
        pr_body: Option<String>,

        /// Independently re-run project tests (pytest/ruff/cargo test) in the clean room (alias for --run-tests-mode always).
        #[arg(long, default_value_t = false)]
        run_tests: bool,

        /// Deep clean-room test/lint mode: auto, always (or true), or never (or false).
        #[arg(long, value_enum)]
        run_tests_mode: Option<RunTestsModeArg>,

        /// Relative Cargo.toml path when the Rust workspace is nested under --root.
        #[arg(long)]
        cargo_manifest_path: Option<PathBuf>,

        /// Timeout in seconds for each sandboxed test suite, including its build (default: 120).
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1800))]
        test_timeout_secs: Option<u64>,

        /// Allow host/external network access inside the clean-room sandbox (disabled by default; private loopback still works).
        #[arg(long, default_value_t = false)]
        allow_network: bool,

        /// Allowed directory/file prefix for scope-creep checks (repeatable).
        #[arg(long = "scope")]
        scope: Vec<String>,

        /// Output format (text, json, or markdown).
        #[arg(long, value_enum, default_value_t = OutputFormatArg::Text)]
        format: OutputFormatArg,

        /// Allow running tests/linters without the Linux clean-room bubblewrap sandbox (NOT recommended).
        #[arg(long, default_value_t = false)]
        unsafe_no_sandbox: bool,
    },
    /// Interactively approve intentional test-file changes (requires interactive TTY + 'yes').

    /// Install, uninstall, execute, or scan AI agent stop hooks.
    Hook {
        /// Workspace root path.
        #[arg(long, global = true, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Maximum stop-hook retries before allowing the agent to finish.
        #[arg(long, global = true, default_value_t = 3)]
        max_retries: u32,

        #[command(subcommand)]
        action: HookAction,
    },

    /// Render the standalone HTML activity and "what the AI saw" report.
    Report {
        /// Workspace root path.
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Exit with non-zero status if the ledger hash chain is TAMPERED.
        #[arg(long, default_value_t = false)]
        strict: bool,
    },

    /// Show cumulative local saves, safety blocks, stop-gate effort, and check-hit stats.
    Stats {
        /// Workspace root path.
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Output format (text, json, or markdown).
        #[arg(long, value_enum, default_value_t = OutputFormatArg::Text)]
        format: OutputFormatArg,
    },

    /// Generate an opt-in AGENTS.md handoff block with stack info, rules, and verified stats.
    Handoff {
        /// Workspace root path.
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Write the managed handoff block into AGENTS.md (or --out) instead of printing to stdout.
        #[arg(long, default_value_t = false)]
        write: bool,

        /// Output file path inside the workspace root (defaults to AGENTS.md when --write is set).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Print ready-to-install OS autostart service configs (never writes files or modifies services).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum TrialAction {
    /// Capture one selected non-sensitive text output into a new private copy.
    Create {
        #[arg(long)]
        root: PathBuf,
        /// Relative file under dist/ or build/.
        #[arg(long)]
        output: String,
        /// Require a one-use MCP operation key for every write and undo. Requires a compatible client.
        #[arg(long)]
        require_operation_key: bool,
    },
    /// Start or resume the restricted stdio MCP server for a private copy.
    Serve { id: String },
    /// Create a fresh trial from the saved baseline, keeping the old trial intact.
    Reset { id: String },
    /// Inspect observed activity. Optionally compare the selected original again.
    Status {
        id: String,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    /// Record a provisional note locally, or forget it. Never grants permission.
    Goal {
        id: String,
        #[arg(long, required_unless_present = "clear")]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with = "root")]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// Print an autostart service configuration to stdout without modifying system files.
    Print {
        /// Target operating system service format.
        #[arg(long, value_enum)]
        os: ServiceOsArg,

        /// Optional HTTPS tunnel helper service to include.
        #[arg(long, value_enum, default_value_t = TunnelArg::None)]
        tunnel: TunnelArg,

        /// Optional explicit public HTTPS base URL for OAuth discovery metadata.
        #[arg(long)]
        public_url: Option<String>,

        /// Workspace root path (overrides WORKSPACE_ROOT environment variable).
        #[arg(long, env = "WORKSPACE_ROOT")]
        root: Option<PathBuf>,

        /// Local loopback port for HTTP MCP transport.
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Create a new revocable API token.
    Create {
        /// Human-readable label for the token (e.g. client or project name).
        label: String,
    },
    /// List stored tokens (metadata only; plaintext is never stored).
    List,
    /// Revoke an existing token by ID.
    Revoke {
        /// Token ID to revoke.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum OauthAction {
    /// Register a new confidential OAuth 2.1 client (prints client_secret once).
    Create {
        /// Human-readable label for the OAuth client (e.g. gemini).
        label: String,
        /// Exact allowed callback redirect URI (repeatable; https:// or loopback http://).
        #[arg(long = "redirect-uri", required = true)]
        redirect_uris: Vec<String>,
        /// Allow clients that omit PKCE code_challenge (not recommended; confidential client_secret still required).
        #[arg(long, default_value_t = false)]
        allow_no_pkce: bool,
    },
    /// List registered OAuth 2.1 clients (metadata only; secrets are never stored).
    List,
    /// Revoke an OAuth 2.1 client and all access/refresh tokens issued to it.
    Revoke {
        /// OAuth client_id (`cco_...`) to revoke.
        client_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CheckpointAction {
    /// Create a new shadow-git checkpoint.
    Create {
        /// Optional human-readable label.
        label: Option<String>,
    },
    /// List recorded shadow-git checkpoints.
    List {
        /// Maximum number of checkpoints to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show the diff against a checkpoint (defaults to latest).
    Diff {
        /// Optional checkpoint ID or commit hash.
        id: Option<String>,
    },
    /// Restore the workspace to a checkpoint (defaults to latest).
    Restore {
        /// Optional checkpoint ID or commit hash.
        id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum HookAction {
    /// Install signed SessionStart and Stop hooks for Claude Code or Codex.
    Install {
        #[arg(long, value_enum)]
        agent: HookAgentArg,
    },
    /// Uninstall managed SessionStart and Stop hooks for Claude Code or Codex.
    Uninstall {
        #[arg(long, value_enum)]
        agent: HookAgentArg,
    },
    /// Record the pre-agent git baseline commit at the start of an agent session.
    SessionStart {
        /// Explicit session ID for isolating baselines across agent sessions.
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Execute the capped-retry stop gate.
    RunStop {
        /// Skip independent test re-runs during stop-gate evaluation.
        #[arg(long, default_value_t = false)]
        no_run_tests: bool,

        /// Explicit session ID for isolating retry budgets and baselines across agent sessions.
        #[arg(long)]
        session_id: Option<String>,

        /// Base git ref to diff against (overrides stored session/workspace baseline commit).
        #[arg(long)]
        base: Option<String>,

        /// Allow host/external network access inside the clean-room sandbox (disabled by default; private loopback still works).
        #[arg(long, default_value_t = false)]
        allow_network: bool,

        /// Allow running tests/linters without the Linux clean-room bubblewrap sandbox (NOT recommended).
        #[arg(long, default_value_t = false)]
        unsafe_no_sandbox: bool,
    },
    /// Interactively approve intentional test-file changes (requires interactive TTY + 'yes').
    ApproveTests {
        /// Base git ref to compute the approved test diff against (defaults to stored baseline or HEAD).
        #[arg(long)]
        base: Option<String>,
    },
    /// Scan agent config directories for unexpected or unsigned hooks.
    Scan,
}

#[derive(Debug, Subcommand)]
pub enum TaskAction {
    /// Start an observation for one existing, non-sensitive text file.
    Start {
        #[arg(long)]
        file: String,
        #[command(flatten)]
        scope: TaskRoots,
    },
    /// Mark a change in task context without resetting the baseline or granting access.
    Revise {
        id: String,
        #[arg(long)]
        revision: u64,
        #[command(flatten)]
        scope: TaskRoots,
    },
    /// Associate the selected starting state with an existing disposable trial.
    Link {
        id: String,
        #[arg(long)]
        trial: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        trial_revision: u64,
        #[command(flatten)]
        scope: TaskRoots,
    },
    /// Inspect recorded attempts and recheck the selected file and activity logs.
    Status {
        id: String,
        #[command(flatten)]
        scope: TaskRoots,
    },
}

#[derive(Debug, clap::Args)]
pub struct TaskRoots {
    #[arg(long)]
    pub root: PathBuf,
    /// Bind this task to the same extra roots the server will be given.
    #[arg(long = "allow-root")]
    pub allow_roots: Vec<PathBuf>,
}

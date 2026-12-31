mod cli;
mod commands;
mod http;
mod oauth;
mod server;
mod task;
mod tools;
mod trial;

use std::sync::Arc;

use cc_core::{normalize_origin, validate_public_url, OAuthClientManager, TokenManager};
use clap::Parser;
use rmcp::ServiceExt;

use crate::cli::{Cli, Commands, ServeArgs, TransportArg};
use crate::commands::{
    resolve_workspace_root, run_checkpoint, run_doctor, run_handoff, run_hook, run_oauth,
    run_report, run_service, run_stats, run_token, run_verify,
};
use crate::http::{run_http_server, ManagedTokenVerifier};
use crate::oauth::{is_loopback_bind_host, OAuthConfig, OAuthService};
use crate::server::{CodeCompanionServer, ServerRuntimeConfig};

async fn run_serve(args: ServeArgs) -> anyhow::Result<()> {
    let workspace_root = resolve_workspace_root(args.root)?;
    let cfg = ServerRuntimeConfig {
        workspace_root: workspace_root.clone(),
        profile: args.profile,
        tool_profile: args.tool_profile,
        allow_interpreters: args.allow_interpreters,
        allow_roots: args.allow_roots,
        strict_domains: args.strict_domains,
        allow_domains: args.allow_domains,
        allow_localhost: args.allow_localhost,
        browser_allow_localhost: !args.no_browser_localhost,
        browser_allow_external: args.allow_browser_external,
        bound_http_port: None,
        allow_network: args.allow_network,
        unsafe_no_sandbox: args.unsafe_no_sandbox,
    };

    let observer = if let Some(id) = args.observe_task {
        anyhow::ensure!(
            args.transport == TransportArg::Stdio && !cfg.unsafe_no_sandbox,
            "Task observation requires local stdio with sandboxing enabled"
        );
        Some(task::attach(&id, &cfg)?)
    } else {
        None
    };
    tracing::info!(
        root = %workspace_root.display(),
        transport = ?args.transport,
        profile = ?args.profile,
        tool_profile = ?args.tool_profile,
        "Starting Code Companion MCP server"
    );

    match args.transport {
        TransportArg::Stdio => {
            let mut server = CodeCompanionServer::new(cfg)?;
            server.observer = observer;
            let running = server.serve(rmcp::transport::stdio()).await?;
            running.waiting().await?;
        }
        TransportArg::Http => {
            if args.trust_forwarded_headers && !is_loopback_bind_host(&args.host) {
                anyhow::bail!(
                    "Refusing --trust-forwarded-headers on non-loopback bind host '{}': use --public-url when binding externally.",
                    args.host
                );
            }
            let token_mgr = TokenManager::new()?;
            let oauth_mgr = OAuthClientManager::new()?;
            let public_url = match args.public_url {
                Some(ref raw) => Some(validate_public_url(raw)?),
                None => None,
            };
            let allow_origins = args
                .allow_origins
                .iter()
                .map(|raw| normalize_origin(raw))
                .collect::<Result<Vec<_>, _>>()?;
            let enable_dcr = !args.no_dcr;
            let trust_forwarded_headers = args.trust_forwarded_headers;
            if args.unsafe_no_auth {
                tracing::warn!(
                    "--unsafe-no-auth is enabled; HTTP MCP endpoints accept unauthenticated requests!"
                );
            } else if !token_mgr.has_active_tokens()? {
                tracing::warn!(
                    "No active HTTP tokens found. Run `code-companion token create <label>` to authorize clients (and OAuth consent)."
                );
            }
            let oauth_service = Arc::new(OAuthService::new(
                token_mgr.clone(),
                oauth_mgr,
                OAuthConfig {
                    public_url: public_url.clone(),
                    local_host: args.host.clone(),
                    local_port: args.port,
                    enable_dcr,
                    trust_forwarded_headers,
                },
            ));
            run_http_server(
                cfg,
                Arc::new(ManagedTokenVerifier::new(token_mgr)),
                &args.host,
                args.port,
                args.unsafe_no_auth,
                Some(oauth_service),
                public_url,
                enable_dcr,
                trust_forwarded_headers,
                allow_origins,
            )
            .await?;
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // CRITICAL: write all logs exclusively to STDERR so stdio JSON-RPC on STDOUT is never corrupted.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    anyhow::ensure!(
        cli.serve.observe_task.is_none() || cli.command.is_none(),
        "Use --observe-task on the server invocation only"
    );
    let exit_code = match cli.command {
        Some(Commands::Task { action }) => {
            task::run(action)?;
            0
        }
        Some(Commands::Trial { action }) => {
            anyhow::ensure!(
                cli.serve.profile != cli::ProfileArg::ReadOnly
                    && cli.serve.tool_profile != cli::ToolProfileArg::Minimal
                    && cli.serve.transport == TransportArg::Stdio,
                "Trials require editable local stdio access"
            );
            trial::run(action).await?;
            0
        }
        None => {
            run_serve(cli.serve).await?;
            0
        }
        Some(Commands::Serve(args)) => {
            run_serve(args).await?;
            0
        }
        Some(Commands::Doctor { root }) => run_doctor(root)?,
        Some(Commands::Token { action }) => {
            run_token(action)?;
            0
        }
        Some(Commands::Oauth { action }) => {
            run_oauth(action)?;
            0
        }
        Some(Commands::Checkpoint { root, action }) => {
            run_checkpoint(root, action)?;
            0
        }
        Some(Commands::Verify {
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        }) => run_verify(
            root,
            base,
            pr_body,
            run_tests,
            run_tests_mode,
            cargo_manifest_path,
            test_timeout_secs,
            allow_network,
            scope,
            format,
            unsafe_no_sandbox,
        )?,
        Some(Commands::Hook {
            root,
            max_retries,
            action,
        }) => run_hook(root, max_retries, action)?,
        Some(Commands::Report { root, strict }) => run_report(root, strict)?,
        Some(Commands::Stats { root, format }) => {
            run_stats(root, format)?;
            0
        }
        Some(Commands::Handoff { root, write, out }) => {
            run_handoff(root, write, out)?;
            0
        }
        Some(Commands::Service { action }) => {
            run_service(action)?;
            0
        }
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

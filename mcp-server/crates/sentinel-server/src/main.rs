//! Sentinel MCP server entrypoint.
//!
//! Default: serve MCP over `stdio` or Streamable HTTP. The `ci` subcommand runs
//! a non-interactive passive assessment with severity-threshold exit codes.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::ServiceExt;
use sentinel_server::ci::{parse_format, parse_severity, run_ci, CiOptions};
use sentinel_server::{AppState, SentinelServer};
use sentinel_store::SessionStore;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Transport {
    Stdio,
    Http,
}

#[derive(Debug, Parser)]
#[command(
    name = "sentinel-server",
    version,
    about = "Scoped security-assessment MCP server for Sentinel"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a non-interactive CI assessment and exit 0/2 (1 on error).
    Ci(CiArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Transport to serve.
    #[arg(long, value_enum, default_value_t = Transport::Stdio)]
    transport: Transport,
    /// HTTP bind address (loopback by default).
    #[arg(long, default_value = "127.0.0.1:8787")]
    bind: SocketAddr,
    /// Session data directory.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Session id to resume or create.
    #[arg(long, default_value = "default")]
    session: String,
    /// Required to bind the HTTP transport to a non-loopback address.
    #[arg(long)]
    allow_remote_listen: bool,
    /// Bearer token for non-loopback HTTP (or `SENTINEL_HTTP_TOKEN`).
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Args)]
struct CiArgs {
    /// Path to `sentinel-ci.yaml`.
    #[arg(long)]
    config: PathBuf,
    /// Fail when a finding reaches this severity.
    #[arg(long, default_value = "high")]
    fail_on: String,
    /// Report format: sarif, json, markdown, or html.
    #[arg(long, default_value = "sarif")]
    format: String,
    /// Report output path (inside the workspace or session directory).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Override the session data directory.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Override the session id.
    #[arg(long)]
    session: Option<String>,
    /// Directory of custom YAML rule packs.
    #[arg(long)]
    rules_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();

    match cli.command {
        Some(Command::Ci(args)) => run_ci_command(args).await,
        None => {
            let data_dir = cli
                .serve
                .data_dir
                .clone()
                .or_else(|| std::env::var_os("SENTINEL_DATA_DIR").map(PathBuf::from))
                .unwrap_or_else(SessionStore::default_data_dir);
            let session = SessionStore::open(&data_dir, &cli.serve.session)?;
            let state = Arc::new(AppState::new(session));
            match cli.serve.transport {
                Transport::Stdio => serve_stdio(state).await?,
                Transport::Http => serve_http(state, &cli.serve).await?,
            }
            Ok(())
        }
    }
}

async fn run_ci_command(args: CiArgs) -> Result<(), Box<dyn std::error::Error>> {
    let fail_on = parse_severity(&args.fail_on)?;
    let format = parse_format(&args.format)?;
    let options = CiOptions {
        config_path: args.config,
        fail_on,
        format,
        out: args.out,
        data_dir: args.data_dir,
        session_id: args.session,
        rules_dir: args.rules_dir,
    };
    match run_ci(options).await {
        Ok(report) => {
            if let Some(path) = &report.report_path {
                eprintln!("sentinel: report written to {path}");
            } else {
                print!("{}", report.report);
            }
            for warning in &report.warnings {
                eprintln!("sentinel: warning: {warning}");
            }
            eprintln!(
                "sentinel: {} findings, {} at/above threshold, exit {}",
                report.findings, report.failing_findings, report.exit_code
            );
            std::process::exit(i32::from(report.exit_code));
        }
        Err(error) => {
            eprintln!("sentinel: CI failed: {error}");
            std::process::exit(i32::from(sentinel_server::ci::EXIT_ERROR));
        }
    }
}

async fn serve_stdio(state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!("serving MCP over stdio");
    let service = SentinelServer::new(state)
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}

async fn serve_http(
    state: Arc<AppState>,
    args: &ServeArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let auth_token = if args.bind.ip().is_loopback() {
        None
    } else {
        if !args.allow_remote_listen {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing non-loopback bind without --allow-remote-listen",
            )
            .into());
        }
        let token = args
            .auth_token
            .clone()
            .or_else(|| std::env::var("SENTINEL_HTTP_TOKEN").ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "non-loopback HTTP requires --auth-token or SENTINEL_HTTP_TOKEN",
                )
            })?;
        Some(token)
    };

    let config = StreamableHttpServerConfig::default();
    let service: StreamableHttpService<SentinelServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(SentinelServer::new(state.clone())),
            Arc::new(LocalSessionManager::default()),
            config,
        );
    let mut router = axum::Router::new().route_service("/mcp", service);
    if let Some(token) = auth_token {
        router = router.layer(axum::middleware::from_fn_with_state(token, require_bearer));
    }
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(
        "serving MCP over Streamable HTTP on http://{}/mcp",
        args.bind
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn require_bearer(
    axum::extract::State(token): axum::extract::State<String>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let provided = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let authorized =
        provided.is_some_and(|provided| constant_time_eq(provided.as_bytes(), token.as_bytes()));
    if authorized {
        next.run(request).await
    } else {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token",
        )
            .into_response()
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

//! `rustopnsmcp` — enterprise MCP server for OPNsense.

use anyhow::{Context as _, Result, bail};
use mecmcp_audit::AuditFileSink;
use mecmcp_runtime::cli::{Command, TokenAction};
use mecmcp_runtime::shutdown::GracefulShutdown;
use mecmcp_transport::serve_router;
use rmcp::ServiceExt;
use rustopnsmcp::cli::OpnsCli;
use rustopnsmcp::http_transport::build_http_router;
use rustopnsmcp::server::OpnsenseServer;
use rustopnsmcp_core::inventory::DeviceRegistry;
use rustopnsmcp_core::write_limit::WriteLimit;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Install a minimal audit subscriber for token operations.
///
/// Token commands are dispatched before the server's full `init_audit`, so
/// without a subscriber every token mutation is written to disk having left
/// no record. A pre-existing subscriber already installed is not an error
/// worth refusing a token operation over.
fn init_token_audit() {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::{EnvFilter, filter::filter_fn, fmt};

    let audit_layer = fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(filter_fn(|metadata| metadata.target() == "audit"));

    let general_layer = fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_filter(filter_fn(|metadata| metadata.target() != "audit"));

    let _ = tracing_subscriber::registry()
        .with(audit_layer)
        .with(general_layer)
        .try_init();
}

/// Install the server's audit subscriber: stderr, an optional audit-file
/// sink, and optional journald — configured from the shared `--audit-*`
/// flags, the same way every sibling mecmcp server wires them.
///
/// # Errors
///
/// Returns an error when `--audit-redact` does not parse, or when
/// `mecmcp_audit::init_tracing` could not open a configured audit file or
/// construct the journald layer. A server that starts anyway is a server
/// that runs with no audit trail while believing it has one.
fn init_audit(args: &mecmcp_runtime::cli::Cli) -> Result<Option<Arc<AuditFileSink>>> {
    if let Some(path) = args.audit_hmac_key_file.as_deref() {
        rustopnsmcp::startup::ensure_audit_hmac_key(path)
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    }
    let audit_config =
        rustopnsmcp::startup::audit_config(args).map_err(|refusal| anyhow::anyhow!("{refusal}"))?;

    match mecmcp_audit::init_tracing(&audit_config) {
        Ok(Some(sink)) => Ok(Some(Arc::new(sink))),
        Ok(None) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("initializing audit tracing: {e}")),
    }
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(run());
    // Not a plain drop: stdio's stdin read parks a blocking thread until
    // stdin closes, and a drop would wait for it after SIGTERM.
    runtime.shutdown_background();
    result
}

async fn run() -> Result<()> {
    // aws-lc-rs, not ring: every mecmcp server in this family standardizes on
    // this provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let parsed = mecmcp_runtime::cli::parse_with_provenance::<OpnsCli>(
        "rustopnsmcp",
        env!("CARGO_PKG_VERSION"),
    );
    let cli = parsed.cli;
    // Before any subcommand, so a misplaced `--write` stops all work.
    rustopnsmcp::startup::check_write_count(std::env::args_os(), cli.write.len())
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    let write_limit = rustopnsmcp::startup::write_limit(cli.common.command.as_ref(), &cli.write)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;

    if let Some(Command::State { action }) = cli.common.command {
        let resolved = rustopnsmcp::state_cmd::run(action)
            .await
            .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
        println!("{}", serde_json::to_string_pretty(&resolved)?);
        return Ok(());
    }

    if let Some(Command::Token { action }) = cli.common.command {
        // The HTTP path builds CallerCtx without device attributes, so a selector
        // token would match no device: refuse rather than mint a dead credential.
        if let TokenAction::Add {
            device_selector, ..
        } = &action
            && !device_selector.is_empty()
        {
            bail!(
                "--device-selector is not supported by this server yet; \
                 scope the token with --devices <name,...> instead"
            );
        }
        init_token_audit();
        let known_tools: Vec<&str> = rustopnsmcp_core::tools::TOOL_NAMES.to_vec();
        // The shared table has no grant column, and the call consumes the action.
        let listed = match &action {
            TokenAction::List { tokens_file } => Some(tokens_file.clone()),
            _ => None,
        };
        mecmcp_runtime::token_cmd::run_with_grant::<WriteLimit>(
            action,
            &[],
            &known_tools,
            write_limit,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        let Some(tokens_file) = listed else {
            return Ok(());
        };
        let store_file = mecmcp_auth::TokenStoreFile::<WriteLimit>::load(&tokens_file)?;
        let store = store_file.store();
        if !store.is_empty() {
            print!(
                "\nWRITE LIMITS\n{}",
                rustopnsmcp::startup::write_limit_lines(&store)
            );
        }
        return Ok(());
    }

    mecmcp_runtime::cli_validate::validate_or_exit(&cli.common);

    let audit_sink = init_audit(&cli.common)?;

    rustopnsmcp::startup::validate_commit_confirm_default_mins(cli.commit_confirm_default_mins)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;

    let direct_commit = mecmcp_audit::DirectCommitPolicy::new(cli.allow_direct_commit);
    direct_commit.log_startup("rustopnsmcp");

    cli.lab.warn_if_enabled("rustopnsmcp");
    if cli.state_file.is_none() {
        tracing::warn!(
            target: "audit",
            "no --state-file configured: change sets, approvals, and previews are kept \
             in memory only and are lost on restart"
        );
    }

    let approval_digest_key = rustopnsmcp::startup::approval_digest_key(&cli.common)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;

    // Built before the coordinator, which takes its recorder, and started
    // here, after the digest key, so a misconfiguration fails startup before
    // any egress to SSDF rather than after.
    let evidence = match rustopnsmcp::startup::evidence_config(&cli.common)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?
    {
        Some(config) => {
            tracing::info!(
                server_id = %config.server_id,
                run_id = %config.run_id,
                "SSDF evidence pipeline enabled"
            );
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let ssdf_transport = Arc::new(
                mecmcp_transport::evidence_transport::EvidenceHttpTransport::new(
                    cli.common.evidence.ca_file(),
                    Arc::clone(&provider),
                )
                .context("building the SSDF evidence transport")?,
            );
            let forward_transport = Arc::new(
                mecmcp_transport::evidence_transport::EvidenceHttpTransport::new(
                    cli.common.evidence.forward_ca_file(),
                    provider,
                )
                .context("building the audit-forward transport")?,
            );
            Some(
                mecmcp_audit::EvidenceService::start_with_transports(
                    config,
                    ssdf_transport,
                    forward_transport,
                )
                .context("starting the SSDF evidence pipeline")?,
            )
        }
        None => None,
    };

    let recorder = evidence
        .as_ref()
        .map(mecmcp_audit::EvidenceService::recorder);
    let coordinator = rustopnsmcp::changeset_state::build_coordinator_with(
        cli.state_file.as_deref(),
        std::time::Duration::from_secs(cli.approval_timeout_secs),
        cli.lab_mode(),
        approval_digest_key,
        recorder.clone(),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;

    let registry = Arc::new(DeviceRegistry::load(&cli.common.device_mapping)?);
    let feed_origins = rustopnsmcp_core::changeset::FeedOrigins::parse(&cli.feed_origins)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    let device_leases = rustopnsmcp::startup::device_leases(&cli.device_lease_dir)
        .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    // HTTP only: stdio has no tokens, and must start when the file is missing.
    let token_store = match (&cli.common.transport, cli.common.tokens_file.as_deref()) {
        (mecmcp_runtime::cli::Transport::StreamableHttp, Some(path)) => Some(Arc::new(
            mecmcp_auth::TokenStoreFile::<WriteLimit>::load(path)?,
        )),
        _ => None,
    };
    let device_work = TaskTracker::new();
    let options = rustopnsmcp::server::ServerOptions {
        token_store,
        device_leases: Some(device_leases),
        feed_origins,
        device_work: device_work.clone(),
        evidence: recorder,
        web_enabled_approver: cli.web_approver.web_enabled_approver,
        inventory_readonly: cli.inventory_readonly,
        direct_commit,
        confirm: rustopnsmcp::server::ConfirmOptions {
            default_mins: cli.commit_confirm_default_mins,
            state_file_configured: cli.state_file.is_some(),
            ..Default::default()
        },
    };
    let server = OpnsenseServer::new(Arc::clone(&registry), options, coordinator)?;
    // Before the resume, which can start a revert.
    let signal = GracefulShutdown::new()
        .context("installing the shutdown handlers")?
        .subscribe();
    let shutdown = CancellationToken::new();
    tokio::spawn({
        let (device_work, shutdown) = (device_work.clone(), shutdown.clone());
        async move {
            signal.await;
            device_work.close();
            shutdown.cancel();
        }
    });
    server.resume_after_restart().await;

    let served = match cli.common.transport {
        mecmcp_runtime::cli::Transport::Stdio => {
            install_sighup_reload(registry, server.clone(), audit_sink)?;
            serve_stdio(server, shutdown).await
        }
        mecmcp_runtime::cli::Transport::StreamableHttp => {
            serve_http(server, &cli, registry, audit_sink, shutdown).await
        }
    };

    // Serving has ended, for whatever reason: let a device write finish. No
    // timeout here: systemd's TimeoutStopSec is the bound.
    device_work.close();
    if !device_work.is_empty() {
        tracing::info!("waiting for a device change in progress before stopping");
    }
    device_work.wait().await;

    // Deliver what is still spooled. A failure is reported: the records stay
    // in the outbox for the next start, but an operator stopping the server
    // has no other signal that the trail is behind.
    if let Some(service) = evidence
        && let Err(error) = service.shutdown()
    {
        tracing::error!(%error, "the SSDF evidence pipeline did not flush cleanly");
    }

    served
}

/// Load TLS configuration for the listener and reload it on every SIGHUP.
///
/// # Errors
///
/// Returns an error when only one of cert or key is provided, or when the
/// certificate/key cannot be read, parsed, or paired.
fn load_listener_tls(args: &mecmcp_runtime::cli::Cli) -> Result<Option<Arc<rustls::ServerConfig>>> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(_), None) => bail!("--tls-cert provided without --tls-key"),
        (None, Some(_)) => bail!("--tls-key provided without --tls-cert"),
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => {
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let (tls, reloader) =
                mecmcp_transport::load_tls_reloadable(cert, key, None, Arc::new(provider))
                    .context("loading listener TLS")?;
            // Its own SIGHUP listener, so it runs whatever else is configured to reload.
            mecmcp_runtime::signals::install_hup_handler(move || match reloader.reload() {
                Ok(()) => tracing::info!("listener TLS certificate reloaded"),
                Err(error) => {
                    tracing::error!(%error, "listener TLS certificate reload failed; keeping the previous one");
                }
            })
            .context("installing the listener TLS reload handler")?;
            Ok(Some(tls))
        }
    }
}

/// One SIGHUP reload pass: reload the inventory, rebuild clients on success,
/// reload the token store, and reopen the audit file.
fn perform_sighup_reload(
    registry: &DeviceRegistry,
    server: &OpnsenseServer,
    audit_sink: Option<&AuditFileSink>,
) {
    let registry_reloaded = match registry.reload() {
        Ok(count) => {
            tracing::info!(target: "audit", devices = count, "device inventory reloaded");
            true
        }
        Err(error) => {
            tracing::warn!(
                target: "audit",
                %error,
                "device inventory reload failed; retaining previous snapshot"
            );
            false
        }
    };

    if registry_reloaded {
        match server.rebuild_clients() {
            Ok(count) => {
                tracing::info!(target: "audit", clients = count, "HTTP clients rebuilt from reloaded inventory");
            }
            Err(error) => {
                tracing::warn!(target: "audit", %error, "client rebuild failed; retaining previous clients");
            }
        }
    }

    if let Some(store) = server.token_store() {
        match store.reload() {
            Ok(()) => {
                let count = store.store().len();
                tracing::info!(target: "audit", tokens = count, "token store reloaded");
            }
            Err(error) => {
                tracing::error!(target: "audit", %error, "token store reload failed; retaining previous snapshot, so a revoked token still works");
            }
        }
    }

    if let Some(sink) = audit_sink {
        match sink.reopen() {
            Ok(()) => {
                tracing::info!(target: "audit", path = %sink.path().display(), "audit file reopened");
            }
            Err(error) => {
                tracing::warn!(target: "audit", %error, path = %sink.path().display(), "audit file reopen failed");
            }
        }
    }
}

fn install_sighup_reload(
    registry: Arc<DeviceRegistry>,
    server: OpnsenseServer,
    audit_sink: Option<Arc<AuditFileSink>>,
) -> std::io::Result<()> {
    mecmcp_runtime::signals::install_hup_handler(move || {
        perform_sighup_reload(&registry, &server, audit_sink.as_deref());
    })
}

async fn serve_stdio(handler: OpnsenseServer, shutdown: CancellationToken) -> Result<()> {
    tracing::info!("Starting MCP stdio service");
    let serving = async {
        let service = handler
            .serve((tokio::io::stdin(), tokio::io::stdout()))
            .await?;
        service.waiting().await?;
        anyhow::Ok(())
    };
    tokio::select! {
        served = serving => served,
        () = shutdown.cancelled() => Ok(()),
    }
}

async fn serve_http(
    handler: OpnsenseServer,
    cli: &OpnsCli,
    registry: Arc<DeviceRegistry>,
    audit_sink: Option<Arc<AuditFileSink>>,
    shutdown: CancellationToken,
) -> Result<()> {
    install_sighup_reload(registry, handler.clone(), audit_sink)?;

    let limits = cli.limits.to_limits_config();
    limits
        .validate()
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let router = build_http_router(
        handler,
        cli.common.allowed_host.clone(),
        cli.common.allowed_origin.clone(),
        limits,
        cli.enable_metrics,
        cli.common.allow_insecure_bind,
        shutdown,
    )?;

    let bind_addr = format!("{}:{}", cli.common.host, cli.common.port).parse()?;
    let tls_config = load_listener_tls(&cli.common).context("TLS configuration failed")?;
    let is_tls = tls_config.is_some();

    tracing::info!(
        target: "audit",
        "attempting to bind {} listener on {bind_addr}",
        if is_tls { "HTTPS" } else { "plain HTTP" }
    );

    serve_router(
        router,
        bind_addr,
        tls_config,
        std::time::Duration::from_secs(30),
    )
    .await
    .context("failed to serve HTTP router")?;

    tracing::info!(
        target: "audit",
        "{} listener on {bind_addr} shut down",
        if is_tls { "HTTPS" } else { "plain HTTP" }
    );

    Ok(())
}

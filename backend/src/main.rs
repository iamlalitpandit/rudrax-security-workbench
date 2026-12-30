//! RudraX Security Workbench — server entry point.
//!
//! Startup order matters and is deliberate:
//!   1. configuration from the environment (fail fast on anything invalid),
//!   2. data directories with restrictive permissions,
//!   3. the master key, loaded or created before anything is sealed,
//!   4. the database and its migrations,
//!   5. the one-time setup token, only while no account exists,
//!   6. the HTTP listener, bound to loopback so the reverse proxy is the only
//!      public edge.

mod apispec;
mod audit;
mod auth;
mod config;
mod crypto;
mod db;
mod error;
mod events;
mod httpsend;
mod ingest;
mod mfa;
mod models;
mod redact;
mod reports;
mod routes;
mod runner;
mod scope;
mod state;
mod static_assets;
mod tools;

use std::time::Duration;

use axum::Router;
use tracing::{error, info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use crate::config::Config;
use crate::state::AppState;

/// Embedded migrations: the binary carries its own schema, so deployment never
/// depends on a migrations directory being shipped alongside it.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Printed for `--help`. Deliberately short: configuration lives in the
/// environment, and the env file is where the per-setting documentation is.
const HELP: &str = "\
RudraX Security Workbench

Usage:
  rudrax                Run the service (configured through the environment)
  rudrax --version      Print the version and exit
  rudrax --help         Print this message and exit

Key environment variables (see deploy/rudrax.env.example for the full set):
  RUDRAX_BIND             Loopback address to listen on   [127.0.0.1:8765]
  RUDRAX_PUBLIC_BASE      Public origin for links and OTP  [required in prod]
  RUDRAX_DATA_DIR         Database, uploads, run output    [/var/lib/rudrax]
  RUDRAX_SECRETS_DIR      Master key and setup token       [/etc/rudrax/secrets]
  RUDRAX_SECURE_COOKIES   Mark cookies Secure              [true]
  RUDRAX_OAST_ENABLED     Allow out-of-band testing        [false]
  RUDRAX_LOG_LEVEL        tracing filter                   [rudrax=info]

On first start, with no account in the database, a one-time setup token is
printed here and written to RUDRAX_SECRETS_DIR/setup.token.
";

fn main() -> std::process::ExitCode {
    // Handled before anything else starts: an install or health script that
    // asks for the version must not end up booting a server and blocking.
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-V" | "--version" => {
                println!("rudrax {}", env!("CARGO_PKG_VERSION"));
                return std::process::ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                print!("{}", HELP);
                return std::process::ExitCode::SUCCESS;
            }
            other => {
                eprintln!(
                    "rudrax: unrecognised argument '{other}'\n\
                     This service is configured through the environment, not flags. \
                     Run `rudrax --help`."
                );
                return std::process::ExitCode::FAILURE;
            }
        }
    }

    // Two worker threads to match the 2 OCPU VM. The default would spawn one
    // per core anyway, but pinning it keeps behaviour identical if the binary
    // is ever moved to a larger host.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .thread_name("rudrax")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not start the async runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            error!("fatal: {e}");
            eprintln!("rudrax: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> anyhow::Result<()> {
    let cfg = Config::from_env();
    init_tracing(&cfg);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        arch = std::env::consts::ARCH,
        "starting RudraX Security Workbench"
    );

    // --- directories -------------------------------------------------------
    for dir in [
        cfg.data_dir.clone(),
        cfg.secrets_dir.clone(),
        cfg.uploads_dir(),
        cfg.runs_dir(),
        cfg.reports_dir(),
    ] {
        tokio::fs::create_dir_all(&dir).await?;
        harden_dir(&dir);
    }

    // --- master key --------------------------------------------------------
    // Created on first boot with 0600 permissions. Everything sealed in the
    // database is useless without it, so it lives outside the data directory
    // that backups copy by default.
    let sealer = crypto::Sealer::load_or_create(&cfg.master_key_path())?;

    // --- database ----------------------------------------------------------
    let pool = db::connect(&cfg.db_path()).await?;
    MIGRATOR.run(&pool).await?;
    info!(path = %cfg.db_path().display(), "database ready");

    let state = AppState::new(cfg, pool, sealer);

    // --- first-run setup token --------------------------------------------
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await?;
    if users == 0 {
        let token = issue_setup_token(&state).await?;
        warn!("no accounts exist yet — first-run setup is open");
        println!(
            "\n  RudraX first-run setup\n  \
             ----------------------\n  \
             Open {} and enter this one-time token:\n\n      {}\n\n  \
             It is also stored at {} (readable only by this service account)\n  \
             and is destroyed once the administrator account is created.\n",
            state.cfg.public_base,
            token,
            state.cfg.setup_token_path().display()
        );
    } else {
        // A leftover token from an earlier install must not stay on disk.
        let path = state.cfg.setup_token_path();
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            let _ = tokio::fs::remove_file(&path).await;
            warn!("removed a stale setup token; accounts already exist");
        }
    }

    // --- background maintenance -------------------------------------------
    spawn_maintenance(state.clone());

    // --- HTTP --------------------------------------------------------------
    let app = Router::new()
        .merge(routes::build(state.clone()))
        .fallback(static_assets::handler);

    if !static_assets::is_embedded() {
        warn!("this binary has no embedded frontend; the API works but the UI will not load");
    }

    let listener = tokio::net::TcpListener::bind(&state.cfg.bind).await.map_err(|e| {
        anyhow::anyhow!(
            "could not bind {}: {e}. Another process may already hold that port.",
            state.cfg.bind
        )
    })?;

    info!(
        bind = %state.cfg.bind,
        public = %state.cfg.public_base,
        frontend_embedded = static_assets::is_embedded(),
        "listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(state.clone()))
    .await?;

    info!("shutting down");
    // Let SQLite checkpoint the WAL so a restart does not replay a long journal.
    state.pool.close().await;
    Ok(())
}

fn init_tracing(cfg: &Config) {
    let filter = EnvFilter::try_from_env("RUDRAX_LOG")
        .unwrap_or_else(|_| EnvFilter::new(&cfg.log_level));

    let registry = tracing_subscriber::registry().with(filter);
    if cfg.log_json {
        registry
            .with(tracing_subscriber::fmt::layer().json().with_target(true))
            .init();
    } else {
        registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .compact(),
            )
            .init();
    }
}

/// Tighten permissions on a directory we own. Best-effort: a failure here is
/// logged rather than fatal, because an operator may be running the service
/// with a deliberately different umask or on a filesystem without modes.
fn harden_dir(dir: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
            warn!(path = %dir.display(), "could not restrict directory permissions: {e}");
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Write the one-time token that authorizes first-run administrator creation.
async fn issue_setup_token(state: &AppState) -> anyhow::Result<String> {
    let token = crypto::random_token(24);
    let path = state.cfg.setup_token_path();
    tokio::fs::write(&path, &token).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(token)
}

/// Periodic housekeeping. Everything here is bounded work on a fixed schedule:
/// no unbounded queues, no growing timers.
fn spawn_maintenance(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        tick.tick().await; // first tick is immediate; skip it

        loop {
            tick.tick().await;

            match auth::purge_expired(&state.pool).await {
                Ok(n) if n > 0 => info!(sessions = n, "purged expired sessions"),
                Err(e) => warn!("session purge failed: {e}"),
                _ => {}
            }
            match auth::purge_old_attempts(&state.pool).await {
                Ok(n) if n > 0 => info!(attempts = n, "purged old login attempts"),
                Err(e) => warn!("login attempt purge failed: {e}"),
                _ => {}
            }

            if let Err(e) = enforce_retention(&state).await {
                warn!("retention pass failed: {e}");
            }

            // Lets the UI show a live heartbeat and detect a dead socket.
            state.bus.publish(events::Event::Heartbeat {
                uptime_secs: state.uptime_secs(),
            });
        }
    });
}

/// Apply each project's retention policy to request history and run logs.
///
/// Findings are never deleted by retention: they are the record of the
/// engagement. Only raw captures and logs age out.
async fn enforce_retention(state: &AppState) -> anyhow::Result<()> {
    let projects: Vec<(i64, i64)> =
        sqlx::query_as("SELECT id, retention_days FROM projects WHERE retention_days > 0")
            .fetch_all(&state.pool)
            .await?;

    for (project_id, days) in projects {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(days.clamp(1, 3650));
        let cutoff = db::ts(cutoff);

        let removed = sqlx::query(
            "DELETE FROM http_entries WHERE project_id = ? AND created_at < ?
             AND id NOT IN (SELECT http_entry_id FROM findings
                            WHERE http_entry_id IS NOT NULL AND project_id = ?)",
        )
        .bind(project_id)
        .bind(&cutoff)
        .bind(project_id)
        .execute(&state.pool)
        .await?
        .rows_affected();

        if removed > 0 {
            info!(project_id, entries = removed, "retention removed request history");
        }

        // Run logs for completed runs past the window: the findings they
        // produced stay, the raw output does not.
        let stale: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, log_path FROM tool_runs
             WHERE project_id = ? AND finished_at IS NOT NULL AND finished_at < ?
               AND log_path IS NOT NULL AND log_path != ''",
        )
        .bind(project_id)
        .bind(&cutoff)
        .fetch_all(&state.pool)
        .await?;

        let runs_root = state.cfg.runs_dir();
        for (run_id, log_path) in stale {
            if std::path::Path::new(&log_path).starts_with(&runs_root) {
                let _ = tokio::fs::remove_file(&log_path).await;
            }
            sqlx::query("UPDATE tool_runs SET log_path = '' WHERE id = ?")
                .bind(run_id)
                .execute(&state.pool)
                .await?;
        }
    }

    Ok(())
}

/// Wait for SIGTERM (systemd) or Ctrl-C (foreground), then let axum drain.
async fn shutdown_signal(state: AppState) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                warn!("could not install SIGTERM handler: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received interrupt"),
        _ = terminate => info!("received SIGTERM"),
    }

    // Stop any container a managed run still owns, so shutting the service down
    // does not leave a scanner running against someone's infrastructure.
    match sqlx::query_as::<_, (i64,)>(
        "SELECT id FROM tool_runs WHERE status IN ('queued','running')",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) if !rows.is_empty() => {
            warn!(count = rows.len(), "stopping in-flight runs before shutdown");
            for (run_id,) in rows {
                tools::exec::stop_container(&state.cfg, &tools::exec::container_name_for(run_id))
                    .await;
                let _ = sqlx::query(
                    "UPDATE tool_runs SET status = 'cancelled', finished_at = ?,
                     error = 'the service shut down while this run was active' WHERE id = ?",
                )
                .bind(db::now())
                .bind(run_id)
                .execute(&state.pool)
                .await;
            }
        }
        Err(e) => warn!("could not check for in-flight runs: {e}"),
        _ => {}
    }
}

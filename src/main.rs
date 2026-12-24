//! qBitRead: a read-only dashboard for one qBittorrent instance.

mod auth;
mod config;
mod database;
mod log;
mod qbit;
mod security;
mod web;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::ops::Deref;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};

use crate::config::Config;
use crate::database::Db;
use crate::log::{error, info, warning};

/// State shared by every request.
#[derive(Clone)]
pub struct App(Arc<AppState>);

pub struct AppState {
    config: Config,
    db: Db,
    qbit: Arc<qbit::QBitClient>,
    tokens: security::Tokens,
    limiter: web::RateLimiter,
    sends: web::Sends,
    csp: axum::http::HeaderValue,
}

impl Deref for App {
    type Target = AppState;
    fn deref(&self) -> &AppState {
        &self.0
    }
}

fn main() -> ExitCode {
    // The image has no shell or curl, so the binary checks itself.
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return if healthy().unwrap_or(false) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(40) // bcrypt and SQLite run here
        .build();
    let result = match runtime {
        Ok(rt) => rt.block_on(run()),
        Err(e) => Err(format!("cannot start: {e}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    // As PID 1 in a container, a signal without a handler is ignored.
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;

    let config = Config::load()?;
    let qbit = qbit::QBitClient::new(&config.qbit_host, &config.qbit_username, &config.qbit_password)?;
    let db = Db::new(config.database_path.clone());
    db.init(config.refresh_rate).await?;
    database::bootstrap_admin(&db, &config.admin_username, &config.admin_password).await?;

    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen_addr))?;
    info!(
        "qBitRead started on {}; qBit target: {}",
        config.listen_addr, qbit.display_host
    );
    let client = qbit.clone();
    tokio::spawn(async move {
        if let Err(e) = client.login().await {
            warning!("Initial qBittorrent login failed (will retry on request): {e}");
        }
    });

    let app = App(Arc::new(AppState {
        db,
        qbit,
        tokens: security::Tokens::new(&config.secret_key, config.jwt_algorithm),
        limiter: web::RateLimiter::new(config.login_rate_limit),
        sends: web::Sends::default(),
        csp: web::csp(&config.qbit_browser_host),
        config,
    }));
    let shutdown = async move {
        futures_util::future::select(Box::pin(term.recv()), Box::pin(int.recv())).await;
    };
    web::serve(listener, web::router(app), shutdown).await;
    Ok(())
}

/// GET /login on this machine. 307 is a fresh install sending us to /setup.
fn healthy() -> std::io::Result<bool> {
    let addr = std::env::var("LISTEN_ADDR")
        .ok()
        .and_then(|a| a.trim().parse::<SocketAddr>().ok());
    let mut addr = addr.unwrap_or_else(|| (Ipv4Addr::LOCALHOST, 8000).into());
    if addr.ip().is_unspecified() {
        addr.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    Ok(matches!(&status, b"HTTP/1.1 200" | b"HTTP/1.1 307"))
}

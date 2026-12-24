//! The HTTP server: connections, request checks, response headers, sending
//! large bodies, pages and static files.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderName, IF_NONE_MATCH, LOCATION,
    REFERRER_POLICY, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS, X_XSS_PROTECTION,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use bytes::Bytes;
use futures_util::future::{Either, select};
use futures_util::stream;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use ipnet::{IpNet, Ipv6Net};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::time::Sleep;

use crate::auth::{self, ApiError, cookie, fail, session_user};
use crate::database::{User, has_users};
use crate::log::{info, warning};
use crate::security::constant_time_eq;
use crate::{App, qbit};

pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(index_page))
        .route("/login", get(login_page))
        .route("/setup", get(setup_page))
        .route("/admin", get(admin_page))
        .route("/favicon.ico", get(favicon))
        .route("/static/{*path}", get(static_file))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/setup", post(auth::setup))
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/users", get(auth::list_users).post(auth::create_user))
        .route("/api/auth/users/{id}", axum::routing::delete(auth::delete_user))
        .route("/api/auth/users/{id}/password", put(auth::change_password))
        .route("/api/auth/users/{id}/role", put(auth::change_role))
        .route(
            "/api/auth/settings/refresh-rate",
            get(auth::get_refresh_rate).put(auth::set_refresh_rate),
        )
        .route("/api/torrents", get(qbit::torrents))
        .route("/api/transfer", get(qbit::transfer))
        .route("/api/qbit/connection-info", get(qbit::connection_info))
        .route("/api/qbit/retry-login", post(qbit::retry_login))
        .route("/api/qbit/browser-auth-creds", get(qbit::browser_auth_creds))
        .fallback(async || fail(404, "Not Found"))
        .method_not_allowed_fallback(async || fail(405, "Method Not Allowed"))
        .layer(from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

// ── Checks and headers around every request ───────────────────────────────

const CSRF_EXEMPT: [&str; 3] = ["/api/auth/login", "/api/auth/logout", "/api/auth/setup"];
const MAX_BODY: usize = 64 * 1024;

/// Runs around every route, the 404 and 405 answers included.
async fn guard(State(app): State<App>, Extension(conn): Extension<Connection>, req: Request, next: Next) -> Response {
    // The same undecoded path the router matches on, so no spelling of a path
    // can reach a handler while dodging a check here.
    let path = req.uri().path().to_string();
    let target = req
        .uri()
        .path_and_query()
        .map_or("", |p| p.as_str())
        .replace('"', "%22");
    let request_line = format!("{} {target} {:?}", req.method(), req.version());

    let mut response = match check(&app, &conn, &path, &req) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    };

    let headers = response.headers_mut();
    let mut set = |name: HeaderName, value: &'static str| headers.insert(name, HeaderValue::from_static(value));
    set(X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(X_FRAME_OPTIONS, "DENY");
    set(X_XSS_PROTECTION, "0");
    set(REFERRER_POLICY, "strict-origin-when-cross-origin");
    set(
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()",
    );
    if app.config.secure_cookies {
        set(STRICT_TRANSPORT_SECURITY, "max-age=63072000; includeSubDomains");
    }
    // API responses are per-user: keep them out of shared caches, such as a
    // CDN "cache everything" rule in front of the app.
    if path.starts_with("/api/") {
        set(CACHE_CONTROL, "no-store");
    }
    headers.insert(CONTENT_SECURITY_POLICY, app.csp.clone());
    info!("{} - \"{request_line}\" {}", conn.peer, response.status().as_u16());
    response
}

/// The order matters: rate limit, then CSRF, then body size.
fn check(app: &App, conn: &Connection, path: &str, req: &Request) -> Result<(), ApiError> {
    if path == "/api/auth/login" && req.method() == Method::POST {
        app.limiter.check(client_bucket(
            conn.peer.ip(),
            req.headers(),
            &app.config.trusted_proxies,
        ))?;
    }

    // Double-submit cookie: a cross-site request carries the cookie, but its
    // sender cannot read it to copy it into the header.
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && path.starts_with("/api/") && !CSRF_EXEMPT.contains(&path) {
        let sent = cookie(req.headers(), "csrf_token");
        let header = req.headers().get("x-csrf-token").and_then(|v| v.to_str().ok());
        if !matches!((sent, header), (Some(a), Some(b)) if constant_time_eq(a, b)) {
            return Err(fail(403, "CSRF validation failed"));
        }
    }

    if let Some(length) = req.headers().get(CONTENT_LENGTH) {
        let length = length.to_str().ok().and_then(|v| v.parse::<usize>().ok());
        if length.is_none_or(|n| n > MAX_BODY) {
            return Err(too_large());
        }
    }
    Ok(())
}

fn too_large() -> ApiError {
    fail(413, "Request body too large")
}

/// Read a request body: at most MAX_BODY (a chunked one declares no length),
/// within 30 seconds.
pub async fn read_body(body: Body) -> Result<Bytes, ApiError> {
    match tokio::time::timeout(Duration::from_secs(30), Limited::new(body, MAX_BODY).collect()).await {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(e)) if e.is::<LengthLimitError>() => Err(too_large()),
        Ok(Err(_)) => Err(fail(400, "Could not read the request body")),
        Err(_) => Err(fail(408, "Request timed out")),
    }
}

/// The Content-Security-Policy. A usable QBIT_BROWSER_HOST is added for the
/// opt-in browser-auth form.
pub fn csp(browser_host: &str) -> HeaderValue {
    // 'unsafe-inline' for styles: the templates and JS use style attributes.
    // script-src 'self' also blocks scripts injected by a proxy, on purpose.
    let mut csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; \
                   connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
        .to_string();
    if let Some(origin) = csp_origin(browser_host) {
        csp += &format!(" {origin}; frame-src 'self' {origin}");
    } else if !browser_host.trim().is_empty() {
        warning!("QBIT_BROWSER_HOST is not a usable http(s) URL; left out of the Content-Security-Policy");
    }
    HeaderValue::try_from(csp).expect("the CSP is ASCII")
}

/// scheme://host[:port] and nothing else, so the value cannot add directives.
fn csp_origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value.trim()).ok()?;
    let host = url.host_str()?;
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-._~".contains(c);
    if !matches!(url.scheme(), "http" | "https") || host.is_empty() || !host.chars().all(allowed) {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    })
}

// ── Login rate limit ──────────────────────────────────────────────────────

/// Sliding window over the last minute, per client.
pub struct RateLimiter {
    limit: usize,
    hits: Mutex<HashMap<IpNet, Vec<Instant>>>,
}

impl RateLimiter {
    const WINDOW: Duration = Duration::from_secs(60);
    const MAX_TRACKED: usize = 10_000;

    pub fn new(limit: u32) -> Self {
        Self {
            limit: limit as usize,
            hits: Mutex::default(),
        }
    }

    fn check(&self, client: IpNet) -> Result<(), ApiError> {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() > Self::MAX_TRACKED {
            hits.retain(|_, v| v.last().is_some_and(|t| t.elapsed() < Self::WINDOW));
        }
        let mine = hits.entry(client).or_default();
        mine.retain(|t| t.elapsed() < Self::WINDOW);
        if mine.len() >= self.limit {
            return Err(fail(429, "Too many login attempts. Try again later."));
        }
        mine.push(Instant::now());
        Ok(())
    }
}

/// Who a login attempt counts against: an IPv4 address, or an IPv6 /64, which
/// one host typically controls whole.
///
/// X-Forwarded-For counts only when the direct peer is a trusted proxy.
/// Proxies append, so walk back from the right past our own proxies and stop at
/// the first hop they did not add. The left-most entry is whatever the client
/// sent. All header lines are read in order: some proxies add their own line
/// after the client's.
fn client_bucket(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpNet {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    let mut client = peer.to_canonical();
    if is_trusted(&client) {
        let lines: Vec<_> = headers
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.to_str().unwrap_or("?"))
            .collect();
        for hop in lines.join(",").rsplit(',') {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else { break };
            client = ip.to_canonical();
            if !is_trusted(&client) {
                break;
            }
        }
    }
    match client {
        IpAddr::V4(_) => IpNet::from(client),
        IpAddr::V6(ip) => IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::from(u128::from(ip) >> 64 << 64), 64)),
    }
}

// ── Sending /api/torrents ─────────────────────────────────────────────────

const CHUNK: usize = 64 * 1024;
const SEND_DEADLINE: Duration = Duration::from_secs(60);
const MAX_SENDS: usize = 4;

/// An account: its id alone is not enough, because SQLite gives a deleted
/// account's id to the next one created.
type Account = (i64, Option<String>);

/// Large sends in progress. A client that stops reading must not pin a torrent
/// list in memory: the body goes out in chunks, one account may have MAX_SENDS
/// of them under way (more get 429), and a send that is not finished after
/// SEND_DEADLINE has its connection closed.
#[derive(Clone, Default)]
pub struct Sends(Arc<Mutex<HashMap<Account, usize>>>);

/// Holds one of an account's slots until the body is sent or the connection
/// is gone.
struct Slot {
    sends: Sends,
    account: Account,
    _done: oneshot::Sender<()>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut active = self.sends.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = active.get_mut(&self.account) {
            *n -= 1;
            if *n == 0 {
                active.remove(&self.account);
            }
        }
    }
}

impl Sends {
    pub fn respond(&self, body: Bytes, user: &User, conn: Connection) -> Result<Response, ApiError> {
        let headers = [
            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (CONTENT_LENGTH, body.len().into()),
        ];
        // A body of one chunk pins no more than any other response does.
        if body.len() <= CHUNK {
            return Ok((headers, body).into_response());
        }
        let account = (user.id, user.created_at.clone());
        {
            let mut active = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let n = active.entry(account.clone()).or_default();
            if *n >= MAX_SENDS {
                return Err(fail(429, "Too many concurrent requests"));
            }
            *n += 1;
        }
        let (done, finished) = oneshot::channel::<()>();
        let slot = Slot {
            sends: self.clone(),
            account,
            _done: done,
        };
        let id = user.id;
        tokio::spawn(async move {
            if tokio::time::timeout(SEND_DEADLINE, finished).await.is_err() {
                warning!(
                    "/api/torrents client (account id {id}) did not read its response within 60s; connection closed"
                );
                conn.close.notify_one();
            }
        });
        let chunks = stream::unfold((body, slot), |(mut rest, slot)| async move {
            if rest.is_empty() {
                return None;
            }
            let chunk = rest.split_to(rest.len().min(CHUNK));
            Some((Ok::<_, io::Error>(chunk), (rest, slot)))
        });
        Ok((headers, Body::from_stream(chunks)).into_response())
    }
}

// ── Pages and static files, compiled into the binary ──────────────────────

struct Asset {
    path: &'static str,
    content_type: &'static str,
    body: &'static [u8],
}

macro_rules! assets {
    ($($path:literal => $type:literal),* $(,)?) => {
        &[$(Asset { path: $path, content_type: $type, body: include_bytes!(concat!("../", $path)) }),*]
    };
}

const ASSETS: &[Asset] = assets! {
    "templates/index.html" => "text/html; charset=utf-8",
    "templates/login.html" => "text/html; charset=utf-8",
    "templates/setup.html" => "text/html; charset=utf-8",
    "templates/admin.html" => "text/html; charset=utf-8",
    "static/css/style.css" => "text/css; charset=utf-8",
    "static/js/app.js" => "text/javascript; charset=utf-8",
    "static/js/auth.js" => "text/javascript; charset=utf-8",
    "static/js/setup.js" => "text/javascript; charset=utf-8",
    "static/js/admin.js" => "text/javascript; charset=utf-8",
    "static/favicon.svg" => "image/svg+xml",
    "static/favicon.ico" => "image/x-icon",
};

fn asset(path: &str, headers: &HeaderMap) -> Response {
    let Some(asset) = ASSETS.iter().find(|a| a.path == path) else {
        return fail(404, "Not Found").into_response();
    };
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, asset.body);
    let etag = format!("\"{}\"", crate::security::hex(&digest.as_ref()[..16]));
    // contains(): a list of tags, or one a CDN turned into a weak W/"...".
    let unchanged = headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains(&etag));
    let mut response = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(CONTENT_TYPE, asset.content_type)], asset.body).into_response()
    };
    if let Ok(etag) = HeaderValue::try_from(etag) {
        response.headers_mut().insert(ETAG, etag);
    }
    // Otherwise a browser or CDN may run old JS against new HTML after an update.
    if path.ends_with(".js") || path.ends_with(".css") {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache, must-revalidate"));
    }
    response
}

async fn static_file(Path(path): Path<String>, headers: HeaderMap) -> Response {
    asset(&format!("static/{path}"), &headers)
}

async fn favicon(headers: HeaderMap) -> Response {
    asset("static/favicon.ico", &headers)
}

fn redirect(to: &'static str) -> Response {
    (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, to)]).into_response()
}

async fn setup_page(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    let done = app.db.run(|db| has_users(db)).await?;
    Ok(if done {
        redirect("/login")
    } else {
        asset("templates/setup.html", &headers)
    })
}

async fn login_page(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    let ready = app.db.run(|db| has_users(db)).await?;
    Ok(if ready {
        asset("templates/login.html", &headers)
    } else {
        redirect("/setup")
    })
}

async fn admin_page(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    Ok(match session_user(&app, &headers).await? {
        None => redirect("/login"),
        Some(user) if !user.is_admin() => redirect("/"),
        Some(_) => asset("templates/admin.html", &headers),
    })
}

async fn index_page(State(app): State<App>, headers: HeaderMap) -> Result<Response, ApiError> {
    if !app.db.run(|db| has_users(db)).await? {
        return Ok(redirect("/setup"));
    }
    Ok(match session_user(&app, &headers).await? {
        None => redirect("/login"),
        Some(_) => asset("templates/index.html", &headers),
    })
}

// ── Connections ───────────────────────────────────────────────────────────

/// The connection a request came in on.
#[derive(Clone)]
pub struct Connection {
    /// The direct peer, never a forwarded address.
    pub peer: SocketAddr,
    /// Closes the connection, whatever it is doing.
    pub close: Arc<Notify>,
}

/// A socket that fails once a write has made no progress for SEND_DEADLINE.
/// hyper has no write timeout, so without this a client that stops reading
/// could hold a connection and its queued data forever.
struct StallGuard {
    io: TokioIo<TcpStream>,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl StallGuard {
    fn watch<T>(&mut self, cx: &mut Context<'_>, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(SEND_DEADLINE)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Read for StallGuard {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl Write for StallGuard {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.watch(cx, result)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.watch(cx, result)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Serve until `shutdown` resolves, then give open requests 5 seconds.
pub async fn serve(listener: TcpListener, router: Router, shutdown: impl Future<Output = ()>) {
    let graceful = GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let accept = std::pin::pin!(listener.accept());
        let (stream, peer) = match select(shutdown.as_mut(), accept).await {
            Either::Left(_) => break,
            Either::Right((Ok(accepted), _)) => accepted,
            Either::Right((Err(e), _)) => {
                // Out of file descriptors, or the client is already gone.
                warning!("Could not accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let close = Arc::new(Notify::new());
        let conn = Connection {
            peer,
            close: close.clone(),
        };
        let router = TowerToHyperService::new(router.clone());
        let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(conn.clone());
            hyper::service::Service::call(&router, req)
        });
        let served = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            // Slow or silent clients. Longer than the 60 seconds nginx keeps an
            // idle connection to us, so that it closes first.
            .header_read_timeout(Duration::from_secs(75))
            .max_buf_size(128 * 1024)
            .serve_connection(
                StallGuard {
                    io: TokioIo::new(stream),
                    stalled: None,
                },
                service,
            );
        let served = graceful.watch(served);
        tokio::spawn(async move {
            let closed = std::pin::pin!(close.notified());
            let _ = select(std::pin::pin!(served), closed).await;
        });
    }
    drop(listener);
    info!("Shutting down");
    let _ = tokio::time::timeout(Duration::from_secs(5), graceful.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_origins() {
        assert_eq!(
            csp_origin(" https://q.example:8443/x?y ").as_deref(),
            Some("https://q.example:8443")
        );
        assert_eq!(
            csp_origin("http://user:pw@q.example/").as_deref(),
            Some("http://q.example")
        );
        for bad in [
            "",
            "javascript:alert(1)",
            "q.example",
            "ftp://q",
            "http://[::1]:80",
            "http://a;b/",
            "http://*/",
        ] {
            assert_eq!(csp_origin(bad), None, "{bad}");
        }
    }

    #[test]
    fn buckets() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let bucket = |peer: &str, xff: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", HeaderValue::try_from(xff).unwrap());
            client_bucket(peer.parse().unwrap(), &h, &trusted).to_string()
        };
        assert_eq!(bucket("192.0.2.1", "1.1.1.1"), "192.0.2.1/32");
        assert_eq!(bucket("::ffff:10.0.0.1", "1.1.1.1"), "1.1.1.1/32");
        assert_eq!(bucket("10.0.0.1", "10.0.0.2"), "10.0.0.2/32");
        assert_eq!(bucket("10.0.0.1", "1.1.1.1, junk"), "10.0.0.1/32");
        assert_eq!(bucket("2001:db8:1:2:3::4", ""), "2001:db8:1:2::/64");
    }

    #[test]
    fn every_static_file_is_compiled_in() {
        fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if e.is_dir() {
                    walk(&e, out)
                } else {
                    out.push(e.to_str().unwrap().into())
                }
            }
        }
        let mut files = Vec::new();
        walk("static".as_ref(), &mut files);
        walk("templates".as_ref(), &mut files);
        files.sort();
        let mut listed: Vec<_> = ASSETS.iter().map(|a| a.path.to_string()).collect();
        listed.sort();
        assert_eq!(files, listed);
    }
}

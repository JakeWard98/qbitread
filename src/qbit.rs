//! The only code that talks to qBittorrent, and the /api endpoints it feeds.

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use reqwest::StatusCode;
use reqwest::header::{COOKIE, SET_COOKIE};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value, json};
use url::Url;

use crate::App;
use crate::auth::{Admin, ApiError, CurrentUser, fail};
use crate::log::{error, info, warning};
use crate::web::Connection;

const MAX_COOLDOWN: u64 = 300;
/// How long a ban is assumed to last, and how often to probe it.
const BAN_WINDOW: u64 = 900;
const BAN_PROBE_INTERVAL: u64 = 60;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Below the 2-second minimum refresh rate, so nobody sees stale data.
const CACHE_TTL: Duration = Duration::from_secs(1);
/// More than any real torrent list; stops a broken upstream eating all memory.
const MAX_RESPONSE: usize = 256 * 1024 * 1024;

// ── Data ──────────────────────────────────────────────────────────────────

/// A whole number. qBittorrent may send one as 5.0, and null means "none".
fn whole<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let n = Option::<Number>::deserialize(d)?;
    Ok(n.map_or(0, |n| n.as_i64().unwrap_or_else(|| n.as_f64().unwrap_or(0.0) as i64)))
}

fn zero_ratio() -> Option<f64> {
    Some(0.0)
}

/// The fields the dashboard gets. Anything else qBittorrent sends (paths,
/// magnet links with passkeys) is dropped here.
#[derive(Serialize, Deserialize)]
struct Torrent {
    #[serde(default)]
    hash: String,
    #[serde(default)]
    name: String,
    #[serde(default, deserialize_with = "whole")]
    size: i64,
    #[serde(default)]
    progress: f64,
    #[serde(default, deserialize_with = "whole")]
    dlspeed: i64,
    #[serde(default, deserialize_with = "whole")]
    upspeed: i64,
    #[serde(default, deserialize_with = "whole")]
    eta: i64,
    #[serde(default = "zero_ratio")]
    ratio: Option<f64>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    category: String,
    #[serde(default, deserialize_with = "whole")]
    num_seeds: i64,
    #[serde(default, deserialize_with = "whole")]
    num_leechs: i64,
    #[serde(default, deserialize_with = "whole")]
    added_on: i64,
}

#[derive(Serialize, Deserialize)]
struct Transfer {
    #[serde(default, deserialize_with = "whole")]
    dl_info_speed: i64,
    #[serde(default, deserialize_with = "whole")]
    up_info_speed: i64,
    #[serde(default, deserialize_with = "whole")]
    dl_info_data: i64,
    #[serde(default, deserialize_with = "whole")]
    up_info_data: i64,
}

/// /api/torrents bodies, ready to send. Every request shares these bytes.
#[derive(Clone)]
struct TorrentList {
    with_ratio: Bytes,
    without_ratio: Bytes,
}

impl TorrentList {
    fn parse(body: &[u8]) -> Result<Self, String> {
        let mut torrents: Vec<Torrent> = parse(body)?;
        let with_ratio = render(&torrents)?;
        // Ratio is a monitor/admin privilege: withhold it, not just hide the column.
        torrents.iter_mut().for_each(|t| t.ratio = None);
        Ok(Self {
            with_ratio,
            without_ratio: render(&torrents)?,
        })
    }
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    // Only the position: serde's message may quote the data.
    serde_json::from_slice(body).map_err(|e| {
        format!(
            "unexpected data from qBittorrent (line {}, column {})",
            e.line(),
            e.column()
        )
    })
}

fn render<T: Serialize>(data: &T) -> Result<Bytes, String> {
    serde_json::to_vec(data).map(Bytes::from).map_err(|e| e.to_string())
}

// ── Shared reads ──────────────────────────────────────────────────────────

/// Shares one upstream fetch between concurrent callers and reuses a good
/// result for CACHE_TTL. Without it, N parallel requests from a logged-in user
/// would mean N full torrent lists in memory at once. A stale entry is dropped
/// by a timer, so an idle app holds no torrent list. Errors are not cached.
struct SharedRead<T: Clone>(Mutex<SharedState<T>>);

struct SharedState<T: Clone> {
    fresh: Option<(Instant, T)>,
    in_flight: Option<Shared<BoxFuture<'static, Result<T, String>>>>,
}

impl<T: Clone + Send + Sync + 'static> SharedRead<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(SharedState {
            fresh: None,
            in_flight: None,
        })))
    }

    async fn get<F>(self: &Arc<Self>, fetch: impl FnOnce() -> F) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
    {
        let shared = {
            let mut state = lock(&self.0);
            if let Some((_, value)) = state.fresh.as_ref().filter(|(at, _)| at.elapsed() < CACHE_TTL) {
                return Ok(value.clone());
            }
            state
                .in_flight
                .get_or_insert_with(|| {
                    // Its own task: a caller that disconnects must not cancel
                    // the fetch the others are waiting on.
                    let task = tokio::spawn(self.clone().run(fetch()));
                    let this = self.clone();
                    async move {
                        task.await.unwrap_or_else(|_| {
                            lock(&this.0).in_flight = None;
                            Err("fetch failed".into())
                        })
                    }
                    .boxed()
                    .shared()
                })
                .clone()
        };
        shared.await
    }

    async fn run(self: Arc<Self>, fetch: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        let result = fetch.await;
        let mut state = lock(&self.0);
        state.in_flight = None;
        if let Ok(value) = &result {
            state.fresh = Some((Instant::now(), value.clone()));
            drop(state);
            tokio::spawn(async move {
                tokio::time::sleep(CACHE_TTL).await;
                let mut state = lock(&self.0);
                if state.fresh.as_ref().is_some_and(|(at, _)| at.elapsed() >= CACHE_TTL) {
                    state.fresh = None;
                }
            });
        }
        result
    }
}

/// Nothing panics while holding these locks, and the data stays valid anyway.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ── Client ────────────────────────────────────────────────────────────────

/// Login state and circuit breaker. Failed logins back off from 10 to 300
/// seconds, so that qbitread does not get itself banned. During a ban, login is
/// probed every 60 seconds.
#[derive(Default)]
struct Breaker {
    authenticated: bool,
    cooldown: u64,
    last_failure: Option<Instant>,
    banned_at: Option<Instant>,
    cookies: BTreeMap<String, String>,
}

impl Breaker {
    fn record_failure(&mut self, ban: bool) {
        self.last_failure = Some(Instant::now());
        if ban {
            let since = self.banned_at.get_or_insert_with(Instant::now).elapsed().as_secs();
            self.cooldown = BAN_PROBE_INTERVAL;
            warning!(
                "IP banned by qBittorrent. Next probe in {}s (ban detected {since}s ago).",
                self.cooldown
            );
        } else {
            self.banned_at = None;
            self.cooldown = if self.cooldown == 0 {
                10
            } else {
                (self.cooldown * 2).min(MAX_COOLDOWN)
            };
            warning!("Login failed. Next attempt in {}s.", self.cooldown);
        }
    }

    fn cooldown_remaining(&self) -> u64 {
        self.last_failure
            .map_or(0, |t| self.cooldown.saturating_sub(t.elapsed().as_secs()))
    }

    fn ban_remaining(&self) -> u64 {
        self.banned_at
            .map_or(0, |t| BAN_WINDOW.saturating_sub(t.elapsed().as_secs()))
    }
}

pub struct QBitClient {
    http: reqwest::Client,
    /// Without any user:password@ part, so no URL in an error can carry it.
    base: String,
    basic_auth: Option<(String, String)>,
    /// The target as it may appear in the log.
    pub display_host: String,
    username: String,
    password: String,
    breaker: Mutex<Breaker>,
    login_lock: tokio::sync::Mutex<()>,
    torrents: Arc<SharedRead<TorrentList>>,
    transfer: Arc<SharedRead<Bytes>>,
}

struct Target {
    base: String,
    basic_auth: Option<(String, String)>,
    display: String,
}

/// Split QBIT_HOST into a clean base URL and its user:password@ part. Anything
/// but an absolute http(s) URL with a host is refused. So is an "@" that the
/// parser did not read as the end of a user:password@ part: that is a password
/// with an unencoded / ? or #, and part of it would end up in the path.
fn parse_host(raw: &str) -> Option<Target> {
    let raw = raw.trim();
    let lower = raw.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))?;
    // The parser would skip extra slashes and drop tabs and newlines.
    if rest.starts_with(['/', '\\']) || raw.chars().any(char::is_control) {
        return None;
    }
    let mut url = Url::parse(raw).ok()?;
    url.host_str().filter(|h| !h.is_empty())?;
    let after_authority = [Some(url.path()), url.query(), url.fragment()]
        .into_iter()
        .flatten()
        .any(|p| p.contains('@'));
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    if after_authority || (raw.contains('@') && !has_userinfo) {
        return None;
    }
    let decode = |s: &str| {
        // Percent-decoding, without treating "+" as a space.
        let s = s.replace('+', "%2B");
        url::form_urlencoded::parse(s.as_bytes())
            .next()
            .map(|(k, _)| k.into_owned())
            .unwrap_or_default()
    };
    let basic_auth = has_userinfo.then(|| (decode(url.username()), decode(url.password().unwrap_or(""))));
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    let base = url.as_str().trim_end_matches('/').to_string();
    let display = if has_userinfo {
        base.replacen("://", "://***@", 1)
    } else {
        base.clone()
    };
    Some(Target {
        base,
        basic_auth,
        display,
    })
}

/// The error and its causes, without the request URL.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out = format!("{out}: {s}");
        source = s.source();
    }
    out
}

async fn read(mut r: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > max {
            return Err("response from qBittorrent is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A short error page as text.
async fn read_text(r: reqwest::Response) -> String {
    read(r, 64 * 1024)
        .await
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default()
}

const BANNED: &str = "IP banned by qBittorrent. Will probe every 60s until ban lifts.";

impl QBitClient {
    pub fn new(host: &str, username: &str, password: &str) -> Result<Arc<Self>, String> {
        let target = parse_host(host).ok_or(
            "QBIT_HOST must be an http:// or https:// URL with a host, e.g. http://qbit:8080 \
             (value not shown: it may contain a password). Percent-encode any / ? # @ in a user:password@ part.",
        )?;
        let http = reqwest::Client::builder()
            .connect_timeout(TIMEOUT)
            .read_timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(describe)?;
        Ok(Arc::new(Self {
            http,
            base: target.base,
            basic_auth: target.basic_auth,
            display_host: target.display,
            username: username.into(),
            password: password.into(),
            breaker: Mutex::default(),
            login_lock: tokio::sync::Mutex::new(()),
            torrents: SharedRead::new(),
            transfer: SharedRead::new(),
        }))
    }

    /// Send a request with our cookies, and keep the ones that come back.
    async fn send(&self, mut req: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
        if let Some((user, password)) = &self.basic_auth {
            req = req.basic_auth(user, Some(password));
        }
        let cookies: Vec<_> = lock(&self.breaker)
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if !cookies.is_empty() {
            req = req.header(COOKIE, cookies.join("; "));
        }
        let resp = req.send().await.map_err(describe)?;
        let mut breaker = lock(&self.breaker);
        for v in resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            if let Some((k, v)) = v.split(';').next().and_then(|pair| pair.split_once('=')) {
                breaker.cookies.insert(k.trim().into(), v.trim().into());
            }
        }
        drop(breaker);
        Ok(resp)
    }

    /// Log in, unless another task just did or the circuit breaker is open.
    pub async fn login(&self) -> Result<(), String> {
        let _one_at_a_time = self.login_lock.lock().await;
        {
            let mut b = lock(&self.breaker);
            if b.authenticated {
                return Ok(());
            }
            if b.banned_at.is_some() && b.ban_remaining() == 0 {
                info!("Ban window ({BAN_WINDOW}s) expired. Retrying login.");
                b.cooldown = 0;
                b.banned_at = None;
            }
            let wait = b.cooldown_remaining();
            if wait > 0 {
                return Err(format!(
                    "Login on cooldown ({wait}s remaining). Not contacting qBittorrent to avoid IP ban."
                ));
            }
        }
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("username", &self.username)
            .append_pair("password", &self.password)
            .finish();
        let req = self
            .http
            .post(format!("{}/api/v2/auth/login", self.base))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form);
        let resp = self.send(req).await.map_err(|e| {
            lock(&self.breaker).record_failure(false);
            format!("qBittorrent unreachable: {e}")
        })?;
        let status = resp.status();
        let text = read_text(resp).await;
        let mut b = lock(&self.breaker);
        if status == StatusCode::OK && text == "Ok." {
            b.authenticated = true;
            b.cooldown = 0;
            b.banned_at = None;
            info!("Authenticated with qBittorrent");
            return Ok(());
        }
        let banned = is_ban(status, &text);
        b.record_failure(banned);
        if banned {
            return Err(BANNED.into());
        }
        // Quoted and cut short: the text comes from another server.
        let text: String = text.chars().take(200).collect();
        Err(format!("qBittorrent login failed: HTTP {} {text:?}", status.as_u16()))
    }

    async fn fetch(&self, path: &str) -> Result<Vec<u8>, String> {
        if !lock(&self.breaker).authenticated {
            self.login().await?;
        }
        let get = || self.send(self.http.get(format!("{}{path}", self.base)));
        let mut resp = get().await?;
        if resp.status() == StatusCode::FORBIDDEN {
            let text = read_text(resp).await;
            if is_ban(StatusCode::FORBIDDEN, &text) {
                lock(&self.breaker).record_failure(true);
                return Err(BANNED.into());
            }
            // The session expired.
            lock(&self.breaker).authenticated = false;
            self.login().await?;
            resp = get().await?;
        }
        if !resp.status().is_success() {
            return Err(format!(
                "qBittorrent returned HTTP {} for {path}",
                resp.status().as_u16()
            ));
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !content_type.contains("application/json") {
            return Err(format!("Unexpected Content-Type from qBittorrent: {content_type:?}"));
        }
        read(resp, MAX_RESPONSE).await
    }

    async fn get_torrents(self: &Arc<Self>) -> Result<TorrentList, String> {
        let this = self.clone();
        self.torrents
            .get(|| async move { TorrentList::parse(&this.fetch("/api/v2/torrents/info").await?) })
            .await
    }

    async fn get_transfer(self: &Arc<Self>) -> Result<Bytes, String> {
        let this = self.clone();
        let fetch = || async move { render(&parse::<Transfer>(&this.fetch("/api/v2/transfer/info").await?)?) };
        self.transfer.get(fetch).await
    }

    async fn force_login(&self) -> Result<(), String> {
        *lock(&self.breaker) = Breaker::default();
        info!("Circuit breaker reset by admin");
        self.login().await
    }
}

fn is_ban(status: StatusCode, text: &str) -> bool {
    status == StatusCode::FORBIDDEN && text.to_lowercase().contains("banned")
}

// ── Handlers ──────────────────────────────────────────────────────────────

fn bad_gateway(what: &str, e: String) -> ApiError {
    error!("Failed to fetch {what}: {e}");
    fail(502, "Failed to communicate with qBittorrent")
}

pub async fn torrents(
    State(app): State<App>,
    Extension(conn): Extension<Connection>,
    CurrentUser(user): CurrentUser,
) -> Result<Response, ApiError> {
    let list = app.qbit.get_torrents().await.map_err(|e| bad_gateway("torrents", e))?;
    let body = if matches!(user.role.as_str(), "admin" | "monitor") {
        list.with_ratio
    } else {
        list.without_ratio
    };
    app.sends.respond(body, &user, conn)
}

pub async fn transfer(State(app): State<App>, _: CurrentUser) -> Result<Response, ApiError> {
    let body = app
        .qbit
        .get_transfer()
        .await
        .map_err(|e| bad_gateway("transfer info", e))?;
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

pub async fn connection_info(State(app): State<App>, _: Admin) -> Json<Value> {
    let b = lock(&app.qbit.breaker);
    Json(json!({
        "authenticated": b.authenticated,
        "ban_detected": b.banned_at.is_some(),
        "cooldown_remaining": b.cooldown_remaining(),
        "ban_seconds_remaining": b.ban_remaining(),
        "browser_host": app.config.qbit_browser_host,
        // The username is a credential: only the opt-in feature may show it.
        "qbit_username": if app.config.enable_browser_auth { app.config.qbit_username.as_str() } else { "" },
        "browser_auth_enabled": app.config.enable_browser_auth,
    }))
}

pub async fn retry_login(State(app): State<App>, Admin(user): Admin) -> Json<Value> {
    info!("Admin '{}' triggered manual retry login", user.username);
    match app.qbit.force_login().await {
        Ok(()) => Json(json!({"success": true, "message": "Successfully authenticated with qBittorrent"})),
        Err(e) => {
            error!("retry-login failed: {e}");
            Json(json!({
                "success": false,
                "message": "Failed to authenticate with qBittorrent. Check server logs for details.",
            }))
        }
    }
}

/// Off unless the operator sets ENABLE_BROWSER_AUTH=true: it is the one place
/// where qBittorrent credentials leave the server (for IP-ban recovery).
pub async fn browser_auth_creds(State(app): State<App>, _: Admin) -> Result<Json<Value>, ApiError> {
    if !app.config.enable_browser_auth {
        return Err(fail(404, "Not found"));
    }
    info!("Browser-auth credentials served to an admin session");
    Ok(Json(json!({
        "url": app.config.qbit_browser_host,
        "username": app.config.qbit_username,
        "password": app.config.qbit_password,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        let show = |s: &str| parse_host(s).map(|t| (t.base, t.display));
        let ok = |s: &str| Some((s.to_string(), s.to_string()));
        assert_eq!(show("http://qbit:8080"), ok("http://qbit:8080"));
        assert_eq!(show(" HTTPS://q.example/qbt/ "), ok("https://q.example/qbt"));
        assert_eq!(show("http://qbit:8080/#/"), ok("http://qbit:8080"));
        assert_eq!(show("http://[::1]:8080"), ok("http://[::1]:8080"));
        let t = parse_host("http://bob:p%40+%2Fw@qbit:8080/x/").unwrap();
        assert_eq!(
            (t.base.as_str(), t.display.as_str()),
            ("http://qbit:8080/x", "http://***@qbit:8080/x")
        );
        assert_eq!(t.basic_auth, Some(("bob".into(), "p@+/w".into())));
        for bad in [
            "",
            "qbit:8080",
            "user:pw@qbit:8080",
            "http:user:pw@qbit",
            "http://",
            "http:///x",
            "ftp://qbit",
            "http://user:/pw@qbit",
            "http://user:8/pw@qbit",
            "http://user:pw#x@qbit",
            "http://user:p?w@qbit",
            "http://a:b@c/d@qbit",
            "http://a:b@c?d@qbit",
            "http://bob\\pw@qbit",
            "http://@qbit",
            "http://q\nbit",
            "http://user:pw@",
        ] {
            assert!(parse_host(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn backoff() {
        let mut b = Breaker::default();
        let steps: Vec<_> = (0..7)
            .map(|_| {
                b.record_failure(false);
                b.cooldown
            })
            .collect();
        assert_eq!(steps, [10, 20, 40, 80, 160, 300, 300]);
        b.record_failure(true);
        assert_eq!((b.cooldown, b.ban_remaining()), (60, 900));
        b.banned_at = Instant::now().checked_sub(Duration::from_secs(100));
        b.record_failure(true);
        assert_eq!(b.ban_remaining(), 800, "a repeated ban does not restart the window");
        b.record_failure(false);
        assert!(b.banned_at.is_none());
    }

    #[test]
    fn odd_numbers() {
        let list =
            TorrentList::parse(br#"[{"size": 5.0, "eta": null, "ratio": null, "added_on": 99999999999999999999}]"#)
                .unwrap();
        let v: Value = serde_json::from_slice(&list.with_ratio).unwrap();
        assert_eq!(
            (&v[0]["size"], &v[0]["eta"], &v[0]["ratio"], &v[0]["added_on"]),
            (&json!(5), &json!(0), &json!(null), &json!(i64::MAX))
        );
        assert!(TorrentList::parse(b"{}").is_err());
        assert!(TorrentList::parse(br#"[{"size": "big"}]"#).is_err());
    }
}

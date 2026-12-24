//! Starts a real server process and a fake qBittorrent for the HTTP tests.
//!
//! The tests only see HTTP, log output and the data directory, so they can run
//! against any implementation. By default that is this crate's binary. To check
//! the original Python backend instead, set QBITREAD_TEST_CMD to its command
//! line, with {port} where the port goes (see README, "Development").

use std::collections::HashMap;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

pub const ADMIN_PW: &str = "Adm1n-Passw0rd!";
pub const QBIT_PW: &str = "qbit-s3cret-pw";

pub fn external_cmd() -> Option<String> {
    std::env::var("QBITREAD_TEST_CMD").ok()
}

/// A directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("qbitread-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    pub fn db(&self) -> PathBuf {
        self.0.join("data/qbitread.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── Fake qBittorrent ──────────────────────────────────────────────────────

#[derive(Default)]
pub struct QbitState {
    pub torrents: Value,
    pub logins: u32,
    pub list_fetches: u32,
    pub banned: bool,
    pub session: u32,
    pub delay_ms: u64,
    pub content_type: Option<&'static str>,
    pub last_authorization: Option<String>,
}

#[derive(Clone)]
pub struct Qbit {
    pub port: u16,
    pub state: Arc<Mutex<QbitState>>,
}

pub fn torrent(name: &str) -> Value {
    json!({"hash": "abc", "name": name, "size": 1234, "progress": 0.5, "dlspeed": 10, "upspeed": 20,
           "eta": 60, "ratio": 1.75, "state": "downloading", "category": "tv", "num_seeds": 3,
           "num_leechs": 4, "added_on": 1700000000, "save_path": "/secret/path", "magnet_uri": "magnet:?x"})
}

impl Qbit {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(QbitState {
            torrents: json!([torrent("Ubuntu <b>ISO</b> ü")]),
            ..Default::default()
        }));
        let app = Router::new()
            .route("/api/v2/auth/login", post(login))
            .route("/api/v2/torrents/info", get(torrents))
            .route("/api/v2/transfer/info", get(transfer))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { port, state }
    }
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

type S = State<Arc<Mutex<QbitState>>>;

async fn login(State(s): S, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    let mut s = s.lock().unwrap();
    s.logins += 1;
    s.last_authorization = headers.get("authorization").map(|v| v.to_str().unwrap().into());
    if s.banned {
        return (
            StatusCode::FORBIDDEN,
            "Your IP address has been banned after too many failed attempts",
        )
            .into_response();
    }
    if f["username"] != "admin" || f["password"] != QBIT_PW {
        return "Fails.".into_response();
    }
    s.session += 1;
    (
        [(header::SET_COOKIE, format!("SID=s{}; HttpOnly; path=/", s.session))],
        "Ok.",
    )
        .into_response()
}

fn authed(s: &QbitState, headers: &HeaderMap) -> bool {
    let cookie = headers.get("cookie").map(|v| v.to_str().unwrap()).unwrap_or("");
    cookie.split("; ").any(|c| c == format!("SID=s{}", s.session)) && s.session > 0
}

async fn torrents(State(s): S, headers: HeaderMap) -> Response {
    let delay = {
        let mut s = s.lock().unwrap();
        s.list_fetches += 1;
        s.delay_ms
    };
    tokio::time::sleep(Duration::from_millis(delay)).await;
    let s = s.lock().unwrap();
    if s.banned {
        return (StatusCode::FORBIDDEN, "banned").into_response();
    }
    if !authed(&s, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    (
        [(header::CONTENT_TYPE, s.content_type.unwrap_or("application/json"))],
        s.torrents.to_string(),
    )
        .into_response()
}

async fn transfer(State(s): S, headers: HeaderMap) -> Response {
    if !authed(&s.lock().unwrap(), &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    axum::Json(json!({"dl_info_speed": 1, "up_info_speed": 2, "dl_info_data": 3, "up_info_data": 4, "dht_nodes": 5}))
        .into_response()
}

// ── Server under test ─────────────────────────────────────────────────────

pub struct App {
    child: Child,
    pub port: u16,
    pub dir: Arc<TempDir>,
    log: Arc<Mutex<String>>,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn spawn(cmd: Option<&str>, port: u16, db: &Path, env: &[(&str, &str)]) -> (Child, Arc<Mutex<String>>) {
    let mut command = match cmd {
        Some(cmd) => {
            let cmd = cmd.replace("{port}", &port.to_string());
            let mut words = cmd.split_whitespace();
            let mut c = Command::new(words.next().unwrap());
            c.args(words);
            c
        }
        None => Command::new(env!("CARGO_BIN_EXE_qbitread")),
    };
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .env("LISTEN_ADDR", format!("127.0.0.1:{port}"))
        .env("DATABASE_PATH", db)
        .env("QBIT_PASSWORD", QBIT_PW)
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let log = Arc::new(Mutex::new(String::new()));
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(child.stdout.take().unwrap()),
        Box::new(child.stderr.take().unwrap()),
    ];
    for mut pipe in pipes {
        let log = log.clone();
        std::thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                log.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
    }
    (child, log)
}

/// Run the server expecting it to refuse to start; returns its output.
pub fn refuses_to_start(env: &[(&str, &str)]) -> String {
    let dir = TempDir::new();
    refuses_to_start_in(&dir, env)
}

pub fn refuses_to_start_in(dir: &TempDir, env: &[(&str, &str)]) -> String {
    let (mut child, log) = spawn(external_cmd().as_deref(), free_port(), &dir.db(), env);
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "exited 0 with {env:?}");
            std::thread::sleep(Duration::from_millis(100));
            return log.lock().unwrap().clone();
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("server started with {env:?}\n{}", log.lock().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl App {
    /// A server with an admin account, talking to `qbit`.
    pub async fn start(qbit: &Qbit, env: &[(&str, &str)]) -> Self {
        let url = qbit.url();
        let mut all = vec![
            ("QBIT_HOST", url.as_str()),
            ("ADMIN_PASSWORD", ADMIN_PW),
            ("LOGIN_RATE_LIMIT", "1000"),
        ];
        all.extend_from_slice(env);
        Self::start_in(Arc::new(TempDir::new()), &all).await
    }

    pub async fn start_in(dir: Arc<TempDir>, env: &[(&str, &str)]) -> Self {
        Self::start_cmd(external_cmd().as_deref(), dir, env).await
    }

    pub async fn start_cmd(cmd: Option<&str>, dir: Arc<TempDir>, env: &[(&str, &str)]) -> Self {
        let port = free_port();
        let (child, log) = spawn(cmd, port, &dir.db(), env);
        let mut app = Self { child, port, dir, log };
        let start = Instant::now();
        while tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            let exited = app.child.try_wait().unwrap();
            assert!(
                exited.is_none() && start.elapsed() < Duration::from_secs(30),
                "no server: {}",
                app.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        app
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn wait_exit(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let start = Instant::now();
        while start.elapsed() < within {
            if let Some(s) = self.child.try_wait().unwrap() {
                return Some(s);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    pub fn client(&self) -> Client {
        Client {
            http: http(),
            base: format!("http://127.0.0.1:{}", self.port),
            cookies: HashMap::new(),
        }
    }

    pub async fn login(&self, username: &str, password: &str) -> Client {
        let mut c = self.client();
        let r = c.login(username, password).await;
        assert_eq!(r.status, 200, "{}", r.text);
        c
    }

    pub async fn admin(&self) -> Client {
        self.login("admin", ADMIN_PW).await
    }
}

pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

// ── Browser-like client ───────────────────────────────────────────────────

#[derive(Clone)]
pub struct Client {
    pub http: reqwest::Client,
    pub base: String,
    pub cookies: HashMap<String, String>,
}

pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub text: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {:?}", self.text))
    }
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map(|v| v.to_str().unwrap()).unwrap_or("")
    }
    pub fn set_cookie(&self, name: &str) -> String {
        self.headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| v.starts_with(&format!("{name}=")))
            .unwrap_or("")
            .to_string()
    }
}

impl Client {
    pub fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        let mut r = self
            .http
            .request(method.parse().unwrap(), format!("{}{path}", self.base));
        if !self.cookies.is_empty() {
            let c: Vec<_> = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            r = r.header("cookie", c.join("; "));
        }
        if let Some(t) = self.cookies.get("csrf_token") {
            r = r.header("x-csrf-token", t);
        }
        r
    }

    pub async fn send(r: reqwest::RequestBuilder) -> Resp {
        let r = r.send().await.unwrap();
        Resp {
            status: r.status().as_u16(),
            headers: r.headers().clone(),
            text: r.text().await.unwrap(),
        }
    }

    pub async fn get(&self, path: &str) -> Resp {
        Self::send(self.request("GET", path)).await
    }

    pub async fn call(&self, method: &str, path: &str, body: Value) -> Resp {
        Self::send(self.request(method, path).json(&body)).await
    }

    pub fn store(&mut self, r: &Resp) {
        for v in r.headers.get_all("set-cookie") {
            let (k, v) = v.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
            self.cookies.insert(k.into(), v.trim_matches('"').into());
        }
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Resp {
        let r = self
            .call(
                "POST",
                "/api/auth/login",
                json!({"username": username, "password": password}),
            )
            .await;
        self.store(&r);
        r
    }
}

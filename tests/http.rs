//! Black-box tests of the HTTP behaviour. See tests/common/mod.rs.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD as B64;
use common::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PW: &str = "Us3r-Passw0rd!";

// ── Setup, login, sessions ────────────────────────────────────────────────

#[tokio::test]
async fn setup_wizard_and_page_redirects() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[("ADMIN_PASSWORD", "")]).await;
    let mut c = app.client();
    for path in ["/", "/login"] {
        let r = c.get(path).await;
        assert_eq!((r.status, r.header("location")), (307, "/setup"), "{path}");
    }
    let r = c.get("/setup").await;
    assert_eq!((r.status, r.header("content-type")), (200, "text/html; charset=utf-8"));

    for (user, pw) in [
        ("bad name", PW),
        ("", PW),
        ("root", "short"),
        ("root", "alllowercase1!"),
        ("root", "NoSpecial123"),
    ] {
        let r = c
            .call("POST", "/api/auth/setup", json!({"username": user, "password": pw}))
            .await;
        assert_eq!(r.status, 422, "{user:?} {pw:?}");
    }
    // role in the body is ignored: the first account is an admin
    let r = c
        .call(
            "POST",
            "/api/auth/setup",
            json!({"username": "root", "password": PW, "role": "user"}),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.text);
    let r = c
        .call("POST", "/api/auth/setup", json!({"username": "two", "password": PW}))
        .await;
    assert_eq!(
        (r.status, r.json()["detail"].as_str().unwrap()),
        (403, "Setup already completed")
    );

    assert_eq!(c.get("/setup").await.header("location"), "/login");
    assert_eq!(c.get("/").await.header("location"), "/login");
    assert_eq!(c.get("/admin").await.header("location"), "/login");
    assert_eq!(c.get("/login").await.status, 200);

    let r = c.login("root", PW).await;
    assert_eq!(
        r.json(),
        json!({"message": "OK", "is_admin": true, "role": "admin", "username": "root", "password_weak": false})
    );
    assert_eq!(c.get("/").await.status, 200);
    assert_eq!(c.get("/admin").await.status, 200);
}

#[tokio::test]
async fn concurrent_setup_creates_one_admin() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[("ADMIN_PASSWORD", "")]).await;
    let mut tasks = Vec::new();
    for i in 0..6 {
        let c = app.client();
        tasks.push(tokio::spawn(async move {
            c.call(
                "POST",
                "/api/auth/setup",
                json!({"username": format!("u{i}"), "password": PW}),
            )
            .await
            .status
        }));
    }
    let mut created = 0;
    for t in tasks {
        created += u32::from(t.await.unwrap() == 201);
    }
    assert_eq!(created, 1);
}

#[tokio::test]
async fn login_cookies() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let mut c = app.client();
    let r = c.login("admin", ADMIN_PW).await;
    let access = r.set_cookie("access_token");
    let csrf = r.set_cookie("csrf_token");
    for attr in ["HttpOnly", "Max-Age=43200", "Path=/", "SameSite=strict"] {
        assert!(access.contains(attr), "{access}");
    }
    assert!(!access.contains("Secure"));
    assert!(!csrf.contains("HttpOnly") && csrf.contains("SameSite=strict"), "{csrf}");
    assert_eq!(c.cookies["csrf_token"].len(), 64);
    assert!(!r.text.contains(&c.cookies["access_token"]));

    for (user, pw) in [("admin", "wrong"), ("nobody", ADMIN_PW), ("admin", &"x".repeat(100))] {
        let r = app
            .client()
            .call("POST", "/api/auth/login", json!({"username": user, "password": pw}))
            .await;
        assert_eq!(
            (r.status, r.json()["detail"].as_str().unwrap()),
            (401, "Invalid credentials")
        );
        assert_eq!(r.header("set-cookie"), "");
    }
    for body in [
        json!({}),
        json!({"username": "a"}),
        json!({"username": 1, "password": "x"}),
        json!([]),
        json!({"username": "a", "password": "x".repeat(129)}),
        json!({"username": "a".repeat(51), "password": "x"}),
    ] {
        assert_eq!(
            app.client().call("POST", "/api/auth/login", body.clone()).await.status,
            422,
            "{body}"
        );
    }
    // Body must be declared as JSON (a cross-site form cannot do that).
    let r = Client::send(
        app.client()
            .request("POST", "/api/auth/login")
            .header("content-type", "text/plain")
            .body(json!({"username": "admin", "password": ADMIN_PW}).to_string()),
    )
    .await;
    assert_eq!(r.status, 422);

    let app = App::start(&q, &[("SECURE_COOKIES", "true"), ("JWT_EXPIRY_MINUTES", "5")]).await;
    let r = app.client().login("admin", ADMIN_PW).await;
    for name in ["access_token", "csrf_token"] {
        let v = r.set_cookie(name);
        assert!(v.contains("Secure") && v.contains("Max-Age=300"), "{v}");
    }
    assert_eq!(
        r.header("strict-transport-security"),
        "max-age=63072000; includeSubDomains"
    );
}

#[tokio::test]
async fn logout_revokes_only_that_session() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let (a, b) = (app.admin().await, app.admin().await);
    let copied = a.clone();
    let r = Client::send(a.request("POST", "/api/auth/logout")).await;
    assert_eq!((r.status, r.json()), (200, json!({"message": "OK"})));
    assert!(r.set_cookie("access_token").contains("Max-Age=0"));
    assert!(r.set_cookie("csrf_token").contains("Max-Age=0"));
    let r = copied.get("/api/auth/me").await;
    assert_eq!(
        (r.status, r.json()["detail"].as_str().unwrap()),
        (401, "Invalid or expired token")
    );
    assert_eq!(copied.get("/").await.header("location"), "/login");
    assert_eq!(b.get("/api/auth/me").await.status, 200);
    // Without a session, logout still succeeds.
    assert_eq!(
        Client::send(app.client().request("POST", "/api/auth/logout"))
            .await
            .status,
        200
    );
}

fn sign(alg: &str, claims: Value, key: &str) -> String {
    let head = B64.encode(json!({"alg": alg, "typ": "JWT"}).to_string());
    let msg = format!("{head}.{}", B64.encode(claims.to_string()));
    let alg = match alg {
        "none" => return format!("{msg}."),
        "HS512" => aws_lc_rs::hmac::HMAC_SHA512,
        _ => aws_lc_rs::hmac::HMAC_SHA256,
    };
    let sig = aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(alg, key.as_bytes()), msg.as_bytes());
    format!("{msg}.{}", B64.encode(sig))
}

#[tokio::test]
async fn forged_tokens_are_rejected() {
    let q = Qbit::start().await;
    let key = "k".repeat(64);
    let app = App::start(&q, &[("SECRET_KEY", &key)]).await;
    let mut c = app.admin().await;
    let real = c.cookies["access_token"].clone();
    let claims: Value = serde_json::from_slice(&B64.decode(real.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 43200);
    let edit = |k: &str, v: Option<Value>| {
        let mut m = claims.clone();
        match v {
            Some(v) => m[k] = v,
            None => drop(m.as_object_mut().unwrap().remove(k)),
        }
        m
    };
    c.cookies
        .insert("access_token".into(), sign("HS256", claims.clone(), &key));
    assert_eq!(c.get("/api/auth/me").await.status, 200, "the helper signs valid tokens");

    let bad = [
        sign("none", claims.clone(), &key),
        sign("HS512", claims.clone(), &key),
        sign("HS256", claims.clone(), "wrong"),
        sign("HS256", edit("exp", None), &key),
        sign("HS256", edit("exp", Some(json!(1_700_000_000))), &key),
        sign("HS256", edit("exp", Some(json!("soon"))), &key),
        sign("HS256", edit("iat", Some(json!(4_000_000_000i64))), &key),
        sign("HS256", edit("jti", None), &key),
        sign("HS256", edit("jti", Some(json!(""))), &key),
        sign("HS256", edit("ver", None), &key),
        sign("HS256", edit("ver", Some(json!(""))), &key),
        sign("HS256", edit("sub", Some(json!("ghost"))), &key),
        sign("HS256", edit("sub", Some(json!(1))), &key),
        format!("{real}x"),
        real.rsplit_once('.').unwrap().0.to_string(),
        "garbage".into(),
        "..".into(),
    ];
    for t in bad {
        c.cookies.insert("access_token".into(), t.clone());
        assert_eq!(c.get("/api/auth/me").await.status, 401, "{t}");
        assert_eq!(c.get("/admin").await.header("location"), "/login", "{t}");
    }
}

// ── User administration ───────────────────────────────────────────────────

#[tokio::test]
async fn user_administration() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let mut admin = app.admin().await;

    let r = admin
        .call("POST", "/api/auth/users", json!({"username": "bob", "password": PW}))
        .await;
    assert_eq!(r.status, 201, "{}", r.text);
    let bob = r.json();
    assert_eq!(
        (bob["id"].as_i64(), bob["role"].as_str(), bob["is_admin"].as_bool()),
        (Some(2), Some("user"), Some(false))
    );
    let created = bob["created_at"].as_str().unwrap();
    assert!(
        created.len() == 27 && created.ends_with('Z') && &created[10..11] == "T",
        "{created}"
    );
    assert_eq!(bob.as_object().unwrap().len(), 6, "{bob}");

    let list = admin.get("/api/auth/users").await.json();
    assert_eq!(
        list.as_array()
            .unwrap()
            .iter()
            .map(|u| u["username"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["admin", "bob"]
    );
    assert_eq!(list[1], bob);

    let r = admin
        .call("POST", "/api/auth/users", json!({"username": "bob", "password": PW}))
        .await;
    assert_eq!(
        (r.status, r.json()["detail"].as_str().unwrap()),
        (409, "Username already exists")
    );
    for body in [
        json!({"username": "x", "password": PW, "role": "root"}),
        json!({"username": "x y", "password": PW}),
        json!({"username": "x", "password": "weak"}),
        json!({"username": "x", "password": format!("Aa1!{}", "é".repeat(35))}),
    ] {
        assert_eq!(
            admin.call("POST", "/api/auth/users", body.clone()).await.status,
            422,
            "{body}"
        );
    }

    // Non-admins cannot reach any of it.
    let b = app.login("bob", PW).await;
    assert_eq!(b.get("/api/auth/me").await.json(), bob);
    for (m, p, body) in [
        ("GET", "/api/auth/users", json!({})),
        ("POST", "/api/auth/users", json!({"username": "x", "password": PW})),
        ("PUT", "/api/auth/users/1/password", json!({"password": PW})),
        ("PUT", "/api/auth/users/2/role", json!({"role": "admin"})),
        ("DELETE", "/api/auth/users/1", json!({})),
        ("PUT", "/api/auth/settings/refresh-rate", json!({"refresh_rate": 9})),
        ("GET", "/api/qbit/connection-info", json!({})),
        ("POST", "/api/qbit/retry-login", json!({})),
        ("GET", "/api/qbit/browser-auth-creds", json!({})),
    ] {
        let r = b.call(m, p, body.clone()).await;
        assert_eq!(
            (r.status, r.json()["detail"].as_str().unwrap()),
            (403, "Admin access required"),
            "{m} {p}"
        );
        let mut anon = app.client();
        anon.cookies.insert("csrf_token".into(), "t".into());
        let r = anon.call(m, p, body).await;
        assert_eq!(
            (r.status, r.json()["detail"].as_str().unwrap()),
            (401, "Not authenticated"),
            "{m} {p}"
        );
    }
    assert_eq!(b.get("/admin").await.header("location"), "/");

    // Role
    let r = admin
        .call("PUT", "/api/auth/users/2/role", json!({"role": "monitor"}))
        .await;
    assert_eq!((r.status, r.json()), (200, json!({"message": "Role updated"})));
    assert_eq!(b.get("/api/auth/me").await.json()["role"], "monitor");
    assert_eq!(
        admin
            .call("PUT", "/api/auth/users/2/role", json!({"role": "x"}))
            .await
            .status,
        422
    );
    assert_eq!(
        admin
            .call("PUT", "/api/auth/users/1/role", json!({"role": "user"}))
            .await
            .status,
        400
    );
    assert_eq!(
        admin
            .call("PUT", "/api/auth/users/99/role", json!({"role": "user"}))
            .await
            .status,
        404
    );
    assert_eq!(
        admin
            .call("PUT", "/api/auth/users/abc/role", json!({"role": "user"}))
            .await
            .status,
        422
    );

    // A password change signs that account out everywhere...
    let new = "N3w-Passw0rd!";
    let r = admin
        .call("PUT", "/api/auth/users/2/password", json!({"password": new}))
        .await;
    assert_eq!((r.status, r.header("set-cookie")), (200, ""));
    assert_eq!(b.get("/api/auth/me").await.status, 401);
    assert_eq!(app.client().login("bob", PW).await.status, 401);
    let b = app.login("bob", new).await;
    assert_eq!(
        admin
            .call("PUT", "/api/auth/users/99/password", json!({"password": new}))
            .await
            .status,
        404
    );
    // ...except the session that changed its own.
    let other = app.admin().await;
    let r = admin
        .call("PUT", "/api/auth/users/1/password", json!({"password": new}))
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(admin.get("/api/auth/me").await.status, 401);
    admin.store(&r);
    assert_eq!(admin.get("/api/auth/me").await.status, 200);
    assert_eq!(other.get("/api/auth/me").await.status, 401);

    // Deleting an account kills its sessions, even if the name comes back.
    assert_eq!(admin.call("DELETE", "/api/auth/users/1", json!({})).await.status, 400);
    assert_eq!(admin.call("DELETE", "/api/auth/users/99", json!({})).await.status, 404);
    let r = admin.call("DELETE", "/api/auth/users/2", json!({})).await;
    assert_eq!((r.status, r.text.as_str()), (204, ""));
    assert_eq!(
        admin
            .call("POST", "/api/auth/users", json!({"username": "bob", "password": PW}))
            .await
            .status,
        201
    );
    assert_eq!(b.get("/api/auth/me").await.status, 401);
}

#[tokio::test]
async fn refresh_rate_setting() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[("REFRESH_RATE", "7")]).await;
    let c = app.admin().await;
    assert_eq!(
        c.get("/api/auth/settings/refresh-rate").await.json(),
        json!({"refresh_rate": 7})
    );
    let r = c
        .call("PUT", "/api/auth/settings/refresh-rate", json!({"refresh_rate": 30}))
        .await;
    assert_eq!((r.status, r.json()), (200, json!({"refresh_rate": 30})));
    for bad in [json!(1), json!(301), json!("fast"), json!(2.5), json!(null)] {
        assert_eq!(
            c.call("PUT", "/api/auth/settings/refresh-rate", json!({"refresh_rate": bad}))
                .await
                .status,
            422
        );
    }
    // The stored value wins over the env var after a restart.
    let dir = app.dir.clone();
    drop(app);
    let app = App::start_in(dir, &[("QBIT_HOST", &q.url()), ("REFRESH_RATE", "9")]).await;
    let c = app.admin().await;
    assert_eq!(
        c.get("/api/auth/settings/refresh-rate").await.json(),
        json!({"refresh_rate": 30})
    );
}

#[tokio::test]
async fn bootstrap_admin_only_on_an_empty_install() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let admin = app.admin().await;
    admin
        .call(
            "POST",
            "/api/auth/users",
            json!({"username": "boss", "password": PW, "role": "admin"}),
        )
        .await;
    let boss = app.login("boss", PW).await;
    assert_eq!(boss.call("DELETE", "/api/auth/users/1", json!({})).await.status, 204);
    let dir = app.dir.clone();
    drop(app);
    let app = App::start_in(dir, &[("QBIT_HOST", &q.url()), ("ADMIN_PASSWORD", ADMIN_PW)]).await;
    assert_eq!(app.client().login("admin", ADMIN_PW).await.status, 401);
}

// ── CSRF, limits, headers ─────────────────────────────────────────────────

#[tokio::test]
async fn csrf_is_enforced() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    let access = c.cookies["access_token"].clone();
    let csrf = c.cookies["csrf_token"].clone();
    let both = format!("access_token={access}; csrf_token={csrf}");
    let cases: [(&str, Option<&str>, u16); 5] = [
        (&both, None, 403),
        (&both, Some("wrong"), 403),
        (&both, Some("é"), 403),
        (&format!("access_token={access}"), Some(&csrf), 403),
        (&both, Some(&csrf), 200),
    ];
    for (cookie, token, want) in cases {
        let mut r = c
            .http
            .put(format!("{}/api/auth/settings/refresh-rate", c.base))
            .header("cookie", cookie)
            .json(&json!({"refresh_rate": 5}));
        if let Some(t) = token {
            r = r.header("x-csrf-token", t.as_bytes());
        }
        let r = Client::send(r).await;
        assert_eq!(r.status, want, "{token:?}");
        if want == 403 {
            assert_eq!(r.json()["detail"], "CSRF validation failed");
        }
    }
    // Encoded or doubled separators must not reach a handler without the check.
    for path in [
        "/%61pi/auth/settings/refresh-rate",
        "//api/auth/settings/refresh-rate",
        "/api/auth/./settings/refresh-rate",
    ] {
        let raw = format!(
            "PUT {path} HTTP/1.1\r\nHost: x\r\nCookie: access_token={access}\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{{\"refresh_rate\":44}}"
        );
        let out = raw_request(app.port, raw.as_bytes()).await;
        assert!(!out.starts_with("HTTP/1.1 200"), "{path}: {out}");
    }
    assert_eq!(c.get("/api/auth/settings/refresh-rate").await.json()["refresh_rate"], 5);
}

async fn raw_request(port: u16, req: &[u8]) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

async fn login_statuses(app: &App, headers: &[&[&str]]) -> Vec<u16> {
    let c = app.client();
    let mut out = Vec::new();
    for lines in headers {
        let mut r = c
            .request("POST", "/api/auth/login")
            .json(&json!({"username": "x", "password": "y"}));
        for l in *lines {
            r = r.header("x-forwarded-for", *l);
        }
        out.push(Client::send(r).await.status);
    }
    out
}

#[tokio::test]
async fn login_rate_limit() {
    let q = Qbit::start().await;
    // Untrusted peer: X-Forwarded-For is ignored, so every attempt shares a bucket.
    let app = App::start(&q, &[("LOGIN_RATE_LIMIT", "2")]).await;
    assert_eq!(
        login_statuses(&app, &[&["1.1.1.1"], &["2.2.2.2"], &["3.3.3.3"]]).await,
        [401, 401, 429]
    );
    let r = app.client().call("POST", "/api/auth/login", json!({})).await;
    assert_eq!(r.json()["detail"], "Too many login attempts. Try again later.");
    // Other endpoints are not limited.
    assert_eq!(app.client().get("/api/auth/me").await.status, 401);

    let app = App::start(
        &q,
        &[("LOGIN_RATE_LIMIT", "1"), ("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/8")],
    )
    .await;
    let got = login_statuses(
        &app,
        &[
            &["1.1.1.1"],
            &["1.1.1.1"],            // same client
            &["2.2.2.2"],            // another client
            &["9.9.9.9, 1.1.1.1"],   // spoofed left-most entry
            &["9.9.9.9", "1.1.1.1"], // the same, as two header lines
            &["1.1.1.1, 10.1.2.3"],  // our own second proxy is skipped
            &["2001:db8::1"],
            &["2001:db8::ffff"],  // one IPv6 /64
            &["2001:db8:0:1::1"], // another /64
            &["::ffff:1.1.1.1"],  // IPv4-mapped
            &["junk"],
            &["other junk"], // falls back to the peer
        ],
    )
    .await;
    assert_eq!(got, [401, 429, 401, 429, 429, 429, 401, 429, 401, 429, 401, 429]);
}

#[tokio::test]
async fn request_bodies_are_capped() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.client();
    let r = c
        .call(
            "POST",
            "/api/auth/login",
            json!({"username": "x".repeat(70_000), "password": "y"}),
        )
        .await;
    assert_eq!(
        (r.status, r.json()["detail"].as_str().unwrap()),
        (413, "Request body too large")
    );
    let mut raw = b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for _ in 0..3 {
        raw.extend_from_slice(b"8000\r\n");
        raw.extend(std::iter::repeat_n(b' ', 0x8000));
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"0\r\n\r\n");
    let out = raw_request(app.port, &raw).await;
    assert!(out.starts_with("HTTP/1.1 413"), "{out}");
    assert_eq!(c.get("/login").await.status, 200);
}

#[tokio::test]
async fn security_headers_and_caching() {
    let q = Qbit::start().await;
    let app = App::start(
        &q,
        &[("QBIT_BROWSER_HOST", "https://qbit.example.com:8443/x;script-src *")],
    )
    .await;
    let c = app.admin().await;
    for path in ["/", "/api/auth/me", "/api/nope", "/nope", "/static/js/app.js"] {
        let r = c.get(path).await;
        assert_eq!(r.header("x-content-type-options"), "nosniff", "{path}");
        assert_eq!(r.header("x-frame-options"), "DENY");
        assert_eq!(r.header("x-xss-protection"), "0");
        assert_eq!(r.header("referrer-policy"), "strict-origin-when-cross-origin");
        assert_eq!(
            r.header("permissions-policy"),
            "camera=(), microphone=(), geolocation=()"
        );
        assert_eq!(r.header("strict-transport-security"), "");
        assert_eq!(r.header("access-control-allow-origin"), "");
        assert_eq!(
            r.header("content-security-policy"),
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; \
             form-action 'self' https://qbit.example.com:8443; frame-src 'self' https://qbit.example.com:8443"
        );
        assert_eq!(
            r.header("cache-control") == "no-store",
            path.starts_with("/api/"),
            "{path}"
        );
    }
    let app = App::start(&q, &[("QBIT_BROWSER_HOST", "javascript:alert(1)")]).await;
    let r = app.client().get("/login").await;
    assert!(
        r.header("content-security-policy")
            .ends_with("object-src 'none'; form-action 'self'")
    );
}

#[tokio::test]
async fn static_files() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.client();
    for (path, ctype, cache) in [
        (
            "/static/js/app.js",
            "text/javascript; charset=utf-8",
            "no-cache, must-revalidate",
        ),
        (
            "/static/js/admin.js",
            "text/javascript; charset=utf-8",
            "no-cache, must-revalidate",
        ),
        (
            "/static/js/auth.js",
            "text/javascript; charset=utf-8",
            "no-cache, must-revalidate",
        ),
        (
            "/static/js/setup.js",
            "text/javascript; charset=utf-8",
            "no-cache, must-revalidate",
        ),
        (
            "/static/css/style.css",
            "text/css; charset=utf-8",
            "no-cache, must-revalidate",
        ),
        ("/static/favicon.svg", "image/svg+xml", ""),
        ("/favicon.ico", "image/x-icon", ""),
    ] {
        let r = c.get(path).await;
        assert_eq!(
            (r.status, r.header("content-type"), r.header("cache-control")),
            (200, ctype, cache),
            "{path}"
        );
        assert!(!r.text.is_empty());
        if path.starts_with("/static/") {
            let etag = r.header("etag").to_string();
            assert!(!etag.is_empty());
            let r = Client::send(c.request("GET", path).header("if-none-match", etag)).await;
            assert_eq!((r.status, r.text.as_str()), (304, ""), "{path}");
        }
    }
    for path in [
        "/static/../Cargo.toml",
        "/static/%2e%2e/Cargo.toml",
        "/static/..%2fCargo.toml",
        "/static/nope.js",
    ] {
        let out = raw_request(
            app.port,
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 404"), "{path}: {out}");
    }
    let r = c.get("/nope").await;
    assert_eq!((r.status, r.json()), (404, json!({"detail": "Not Found"})));
    assert_eq!(c.get("/docs").await.status, 404);
    assert_eq!(c.get("/openapi.json").await.status, 404);
    let r = Client::send(app.admin().await.request("DELETE", "/api/auth/me")).await;
    assert_eq!((r.status, r.json()), (405, json!({"detail": "Method Not Allowed"})));
}

// ── qBittorrent proxying ──────────────────────────────────────────────────

#[tokio::test]
async fn torrents_and_transfer() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let admin = app.admin().await;
    let r = admin.get("/api/torrents").await;
    assert_eq!(
        (r.status, r.header("content-type"), r.header("cache-control")),
        (200, "application/json", "no-store")
    );
    let full = json!({"hash": "abc", "name": "Ubuntu <b>ISO</b> ü", "size": 1234, "progress": 0.5, "dlspeed": 10,
        "upspeed": 20, "eta": 60, "ratio": 1.75, "state": "downloading", "category": "tv", "num_seeds": 3,
        "num_leechs": 4, "added_on": 1700000000});
    assert_eq!(r.json(), json!([full]), "no field beyond the documented ones");
    let r = admin.get("/api/transfer").await;
    assert_eq!(
        r.json(),
        json!({"dl_info_speed": 1, "up_info_speed": 2, "dl_info_data": 3, "up_info_data": 4})
    );

    // Ratio is for monitors and admins only, also while the shared copy is fresh.
    for (name, role, ratio) in [("mon", "monitor", json!(1.75)), ("usr", "user", json!(null))] {
        admin
            .call(
                "POST",
                "/api/auth/users",
                json!({"username": name, "password": PW, "role": role}),
            )
            .await;
        let c = app.login(name, PW).await;
        let (_, r) = tokio::join!(admin.get("/api/torrents"), c.get("/api/torrents"));
        assert_eq!(r.json()[0]["ratio"], ratio, "{role}");
        assert!(r.text.contains("\"ratio\""));
    }
    for p in ["/api/torrents", "/api/transfer"] {
        assert_eq!(app.client().get(p).await.status, 401);
    }
    // Missing fields fall back to defaults.
    q.state.lock().unwrap().torrents = json!([{"name": "x"}]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let t = admin.get("/api/torrents").await.json();
    assert_eq!(
        (&t[0]["size"], &t[0]["ratio"], &t[0]["hash"]),
        (&json!(0), &json!(0.0), &json!(""))
    );
}

#[tokio::test]
async fn concurrent_reads_share_one_fetch() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    q.state.lock().unwrap().delay_ms = 300;
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let c = c.clone();
            tokio::spawn(async move { c.get("/api/torrents").await.status })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
    }
    assert_eq!(q.state.lock().unwrap().list_fetches, 1);
    // A caller that gives up must not cancel the fetch for the others.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let quitter = c.clone();
    let t = tokio::spawn(async move { quitter.get("/api/torrents").await.status });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let waiter = c.clone();
    let w = tokio::spawn(async move { waiter.get("/api/torrents").await.status });
    tokio::time::sleep(Duration::from_millis(50)).await;
    t.abort();
    assert_eq!(w.await.unwrap(), 200);
    assert_eq!(q.state.lock().unwrap().list_fetches, 2);
}

#[tokio::test]
async fn expired_qbit_session_logs_in_again() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    assert_eq!(c.get("/api/torrents").await.status, 200);
    q.state.lock().unwrap().session += 1;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(c.get("/api/torrents").await.status, 200);
    assert_eq!(q.state.lock().unwrap().logins, 2);
}

#[tokio::test]
async fn circuit_breaker_and_ban() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[("QBIT_PASSWORD", "wrong-qbit-pw")]).await;
    let c = app.admin().await;
    for _ in 0..5 {
        let r = c.get("/api/torrents").await;
        assert_eq!(
            (r.status, r.json()["detail"].as_str().unwrap()),
            (502, "Failed to communicate with qBittorrent")
        );
    }
    assert_eq!(q.state.lock().unwrap().logins, 1, "the cooldown stops repeated logins");
    let s = c.get("/api/qbit/connection-info").await.json();
    assert_eq!(
        (&s["authenticated"], &s["ban_detected"], &s["ban_seconds_remaining"]),
        (&json!(false), &json!(false), &json!(0))
    );
    let cooldown = s["cooldown_remaining"].as_i64().unwrap();
    assert!((5..=10).contains(&cooldown), "{s}");
    assert_eq!(
        (&s["browser_host"], &s["qbit_username"], &s["browser_auth_enabled"]),
        (&json!(""), &json!(""), &json!(false))
    );
    assert_eq!(s.as_object().unwrap().len(), 7);

    q.state.lock().unwrap().banned = true;
    let r = Client::send(c.request("POST", "/api/qbit/retry-login")).await;
    assert_eq!((r.status, &r.json()["success"]), (200, &json!(false)));
    assert_eq!(q.state.lock().unwrap().logins, 2);
    let s = c.get("/api/qbit/connection-info").await.json();
    assert_eq!(s["ban_detected"], true);
    assert!((55..=60).contains(&s["cooldown_remaining"].as_i64().unwrap()), "{s}");
    assert!(
        (890..=900).contains(&s["ban_seconds_remaining"].as_i64().unwrap()),
        "{s}"
    );
    assert_eq!(c.get("/api/torrents").await.status, 502);
    assert_eq!(q.state.lock().unwrap().logins, 2);
    assert!(!app.log().contains("wrong-qbit-pw"));
}

#[tokio::test]
async fn retry_login_recovers() {
    let q = Qbit::start().await;
    q.state.lock().unwrap().banned = true;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    assert_eq!(c.get("/api/torrents").await.status, 502);
    q.state.lock().unwrap().banned = false;
    let r = Client::send(c.request("POST", "/api/qbit/retry-login")).await;
    assert_eq!(
        r.json(),
        json!({"success": true, "message": "Successfully authenticated with qBittorrent"})
    );
    assert_eq!(c.get("/api/torrents").await.status, 200);
    assert_eq!(c.get("/api/qbit/connection-info").await.json()["authenticated"], true);
}

#[tokio::test]
async fn unusable_upstream_responses_are_502() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    q.state.lock().unwrap().content_type = Some("text/html");
    assert_eq!(c.get("/api/torrents").await.status, 502);
    let app = App::start(&q, &[("QBIT_HOST", "http://127.0.0.1:1")]).await;
    let c = app.admin().await;
    assert_eq!(c.get("/api/torrents").await.status, 502);
    assert_eq!(c.get("/login").await.status, 200);
}

#[tokio::test]
async fn browser_auth_is_opt_in() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[("QBIT_BROWSER_HOST", "http://qb:1")]).await;
    let r = app.admin().await.get("/api/qbit/browser-auth-creds").await;
    assert_eq!((r.status, r.json()), (404, json!({"detail": "Not found"})));
    let app = App::start(
        &q,
        &[("QBIT_BROWSER_HOST", "http://qb:1"), ("ENABLE_BROWSER_AUTH", "true")],
    )
    .await;
    let c = app.admin().await;
    let r = c.get("/api/qbit/browser-auth-creds").await;
    assert_eq!(
        r.json(),
        json!({"url": "http://qb:1", "username": "admin", "password": QBIT_PW})
    );
    assert_eq!(r.header("cache-control"), "no-store");
    let s = c.get("/api/qbit/connection-info").await.json();
    assert_eq!(
        (&s["qbit_username"], &s["browser_host"], &s["browser_auth_enabled"]),
        (&json!("admin"), &json!("http://qb:1"), &json!(true))
    );
}

// ── Slow readers ──────────────────────────────────────────────────────────

async fn stalled_reader(app: &App, c: &Client) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", app.port)).await.unwrap();
    let req = format!(
        "GET /api/torrents HTTP/1.1\r\nHost: x\r\nCookie: access_token={}\r\n\r\n",
        c.cookies["access_token"]
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s
}

async fn big_list_app() -> (Qbit, App, Client) {
    let q = Qbit::start().await;
    // Far more than the kernel's socket buffers hold.
    q.state.lock().unwrap().torrents = Value::Array(
        (0..3000)
            .map(|i| torrent(&format!("{i}{}", "n".repeat(8000))))
            .collect(),
    );
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    (q, app, c)
}

#[tokio::test]
async fn slow_readers_are_capped_per_account() {
    let (_q, app, c) = big_list_app().await;
    let whole = c.get("/api/torrents").await;
    assert_eq!(whole.json().as_array().unwrap().len(), 3000);
    let mut stuck = Vec::new();
    for _ in 0..4 {
        stuck.push(stalled_reader(&app, &c).await);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let r = c.get("/api/torrents").await;
    assert_eq!(
        (r.status, r.json()["detail"].as_str().unwrap()),
        (429, "Too many concurrent requests")
    );
    // Other accounts and other endpoints are unaffected.
    c.call("POST", "/api/auth/users", json!({"username": "bob", "password": PW}))
        .await;
    let bob = app.login("bob", PW).await;
    assert_eq!(bob.get("/api/torrents").await.status, 200);
    // A deleted account's stuck sends must not count against its id's next owner.
    let mut bob_stuck = Vec::new();
    for _ in 0..4 {
        bob_stuck.push(stalled_reader(&app, &bob).await);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(bob.get("/api/torrents").await.status, 429);
    assert_eq!(c.call("DELETE", "/api/auth/users/2", json!({})).await.status, 204);
    let r = c
        .call("POST", "/api/auth/users", json!({"username": "eve", "password": PW}))
        .await;
    assert_eq!(r.json()["id"], 2, "SQLite reuses the id");
    assert_eq!(app.login("eve", PW).await.get("/api/torrents").await.status, 200);
    // Disconnecting frees the slots.
    drop(stuck);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.get("/api/torrents").await.status, 200);
}

/// Stronger than the Python backend, which could not close the connection: a
/// send unfinished after 60 seconds is cut off, which frees its slot.
#[tokio::test]
async fn slow_reader_is_disconnected_at_the_deadline() {
    if external_cmd().is_some() {
        return;
    }
    let (_q, app, c) = big_list_app().await;
    let mut stuck = Vec::new();
    for _ in 0..4 {
        stuck.push(stalled_reader(&app, &c).await);
    }
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert_eq!(c.get("/api/torrents").await.status, 429);
    // One of them trickles, which must not buy it more time.
    let mut buf = vec![0; 1000];
    stuck[0].read_exact(&mut buf).await.unwrap();
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(c.get("/api/torrents").await.status, 200);
    assert!(app.log().contains("did not read its response"));
    for mut s in stuck {
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut sink))
            .await
            .expect("closed");
        assert!(sink.len() < 20_000_000, "the body was cut short");
    }
}

// ── Startup, config, files ────────────────────────────────────────────────

#[test]
fn bad_config_stops_startup_without_leaking() {
    let secret = "hunter2";
    for host in [
        "",
        "qbit:8080",
        "user:hunter2@qbit:8080",
        "http:user:hunter2@qbit",
        "http://user:/hunter2@qbit",
        "http://user:8/hunter2@qbit",
        "http://user:hunter2#x@qbit",
        "ftp://user:hunter2@qbit",
        "http://",
        "http://user:hunter2@",
    ] {
        let log = refuses_to_start(&[("QBIT_HOST", host), ("ADMIN_PASSWORD", ADMIN_PW)]);
        assert!(!log.contains(secret), "{host}: {log}");
    }
    let base = ("QBIT_HOST", "http://127.0.0.1:1");
    for (k, v) in [
        ("TRUSTED_PROXIES", "10.0.0.1,proxy.local"),
        ("TRUSTED_PROXIES", "10.0.0.0/33"),
        ("JWT_ALGORITHM", "none"),
        ("JWT_ALGORITHM", "RS256"),
        ("JWT_EXPIRY_MINUTES", "hunter2"),
        ("SECURE_COOKIES", "hunter2"),
        ("SECRET_KEY", "change-me-hunter2"),
        ("ADMIN_PASSWORD", "CHANGE_ME_hunter2"),
    ] {
        let log = refuses_to_start(&[base, (k, v)]);
        assert!(!log.contains(secret), "{k}: {log}");
        assert!(!log.contains(QBIT_PW), "{k}: {log}");
    }
}

#[tokio::test]
async fn qbit_host_userinfo_is_sent_but_never_logged() {
    let q = Qbit::start().await;
    let host = format!(" http://proxy:hunt%2Fer2@127.0.0.1:{}/ ", q.port);
    let app = App::start(&q, &[("QBIT_HOST", &host)]).await;
    let c = app.admin().await;
    assert_eq!(c.get("/api/torrents").await.status, 200);
    let want = format!("Basic {}", base64::prelude::BASE64_STANDARD.encode("proxy:hunt/er2"));
    assert_eq!(
        q.state.lock().unwrap().last_authorization.as_deref(),
        Some(want.as_str())
    );
    q.state.lock().unwrap().banned = true;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    c.get("/api/torrents").await;
    let log = app.log();
    assert!(log.contains("***@127.0.0.1"), "{log}");
    for s in ["hunt", "proxy", QBIT_PW, ADMIN_PW, c.cookies["access_token"].as_str()] {
        assert!(!log.contains(s), "{s} in {log}");
    }
}

#[tokio::test]
async fn data_files_are_private() {
    let q = Qbit::start().await;
    let app = App::start(&q, &[]).await;
    let c = app.admin().await;
    let mode = |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let (db, key) = (app.dir.db(), app.dir.0.join("data/.secret_key"));
    assert_eq!(
        (mode(app.dir.0.join("data")), mode(db), mode(key.clone())),
        (0o700, 0o600, 0o600)
    );
    assert_eq!(std::fs::read_to_string(&key).unwrap().len(), 64);
    // Sessions survive a restart, and a loose key file is tightened.
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let dir = app.dir.clone();
    drop(app);
    let app = App::start_in(dir, &[("QBIT_HOST", &q.url())]).await;
    assert_eq!(mode(key), 0o600);
    let mut again = app.client();
    again.cookies = c.cookies;
    assert_eq!(again.get("/api/auth/me").await.status, 200);
}

/// bcrypt hash of PW written by the Python backend's bcrypt package.
const PY_HASH: &str = "$2b$12$pYIGrermzK.zWXAVu4URauc2t5wTF9kKNAOuUSarT4wRzf84x64QC";

#[tokio::test]
async fn legacy_databases_are_migrated() {
    let q = Qbit::start().await;
    let dir = Arc::new(TempDir::new());
    std::fs::create_dir(dir.0.join("data")).unwrap();
    let db = rusqlite::Connection::open(dir.db()).unwrap();
    db.execute_batch(&format!(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(50) NOT NULL UNIQUE,
           password VARCHAR(128) NOT NULL, is_admin BOOLEAN, created_at DATETIME);
         INSERT INTO users VALUES (1, 'old', '{PY_HASH}', 1, '2024-01-02 03:04:05.000006');
         INSERT INTO users VALUES (2, 'joe', '{PY_HASH}', 0, '2024-01-03T03:04:05+00:00');"
    ))
    .unwrap();
    drop(db);
    let app = App::start_in(dir.clone(), &[("QBIT_HOST", &q.url())]).await;
    let c = app.login("old", PW).await;
    let users = c.get("/api/auth/users").await.json();
    assert_eq!(
        (&users[0]["role"], &users[1]["role"]),
        (&json!("admin"), &json!("user"))
    );
    assert_eq!(
        (&users[0]["created_at"], &users[1]["created_at"]),
        (&json!("2024-01-02T03:04:05.000006"), &json!("2024-01-03T03:04:05Z"))
    );
    // Passwords of unknown strength count as weak until the next login.
    assert_eq!(
        (&users[0]["password_meets_policy"], &users[1]["password_meets_policy"]),
        (&json!(true), &json!(false))
    );
    drop(app);
    rusqlite::Connection::open(dir.db())
        .unwrap()
        .execute("UPDATE users SET role='manager' WHERE id=2", [])
        .unwrap();
    let app = App::start_in(dir, &[("QBIT_HOST", &q.url())]).await;
    assert_eq!(
        app.login("joe", PW).await.get("/api/auth/me").await.json()["role"],
        "monitor"
    );
}

#[test]
fn a_database_with_a_virtual_table_is_refused() {
    let dir = TempDir::new();
    std::fs::create_dir(dir.0.join("data")).unwrap();
    let db = rusqlite::Connection::open(dir.db()).unwrap();
    db.execute_batch(
        "PRAGMA writable_schema=ON;
         INSERT INTO sqlite_master VALUES ('table','evil','evil',0,'CREATE VIRTUAL TABLE evil USING fts5(x)');",
    )
    .unwrap();
    drop(db);
    let log = refuses_to_start_in(&dir, &[("QBIT_HOST", "http://127.0.0.1:1")]);
    assert!(log.contains("contains a virtual table"), "{log}");
}

#[tokio::test]
async fn sigterm_stops_the_server() {
    let q = Qbit::start().await;
    let mut app = App::start(&q, &[]).await;
    assert_eq!(app.client().get("/login").await.status, 200);
    std::process::Command::new("kill")
        .arg(app.pid().to_string())
        .status()
        .unwrap();
    assert!(app.wait_exit(Duration::from_secs(8)).is_some(), "still running");
}

/// Upgrade and rollback: with QBITREAD_TEST_CMD set to the Python backend,
/// data and sessions written by either one work in the other.
#[tokio::test]
async fn data_is_interchangeable_with_the_python_backend() {
    let Some(python) = external_cmd() else { return };
    let q = Qbit::start().await;
    let url = q.url();
    let env = [("QBIT_HOST", url.as_str()), ("ADMIN_PASSWORD", ADMIN_PW)];
    let dir = Arc::new(TempDir::new());
    let mut cookies = None;
    for (i, cmd) in [Some(python.as_str()), None, Some(python.as_str())]
        .into_iter()
        .enumerate()
    {
        let app = App::start_cmd(cmd, dir.clone(), &env).await;
        if let Some(c) = cookies.take() {
            let mut old = app.client();
            old.cookies = c;
            assert_eq!(
                old.get("/api/auth/me").await.status,
                200,
                "session from the previous backend"
            );
        }
        let c = app.admin().await;
        for j in 0..i {
            app.login(&format!("user{j}"), PW).await;
        }
        let r = c
            .call(
                "POST",
                "/api/auth/users",
                json!({"username": format!("user{i}"), "password": PW}),
            )
            .await;
        assert_eq!(r.status, 201);
        let users = c.get("/api/auth/users").await.json();
        assert_eq!(users.as_array().unwrap().len(), i + 2);
        cookies = Some(c.cookies);
    }
}

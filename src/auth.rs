//! /api/auth/*: login, setup wizard, sessions, user administration.

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::App;
use crate::database::{User, find_user, has_users, insert_user, now_iso};
use crate::log::error;
use crate::security::{
    BCRYPT_MAX_BYTES, DUMMY_HASH, constant_time_eq, hash_password, random_hex, unix_now, verify_password,
};

// ── Errors ────────────────────────────────────────────────────────────────

/// An error response: {"detail": "..."}.
pub struct ApiError(pub StatusCode, pub String);

pub fn fail(status: u16, detail: impl Into<String>) -> ApiError {
    ApiError(
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        detail.into(),
    )
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"detail": self.1}))).into_response()
    }
}

/// A `String` error is internal (the database): log it, tell the client nothing.
impl From<String> for ApiError {
    fn from(e: String) -> Self {
        error!("{e}");
        fail(500, "Internal Server Error")
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ── Sessions ──────────────────────────────────────────────────────────────

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
        .next_back()
}

/// The account a request's session cookie belongs to, if the session is valid:
/// signed by us, not expired, issued for the account's current token_version
/// and not revoked by logout. The API and the page routes both use this, so
/// they can never disagree. Do not add a second validation path.
pub async fn session_user(app: &App, headers: &HeaderMap) -> Result<Option<User>, String> {
    let Some(claims) = cookie(headers, "access_token").and_then(|t| app.tokens.verify(t)) else {
        return Ok(None);
    };
    app.db
        .run(move |db| {
            let Some(user) = find_user(db, &claims.sub)? else {
                return Ok(None);
            };
            if user.token_version.is_empty() || !constant_time_eq(&user.token_version, &claims.ver) {
                return Ok(None);
            }
            let revoked: bool = db.query_row(
                "SELECT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = ?)",
                [&claims.jti],
                |r| r.get(0),
            )?;
            Ok((!revoked).then_some(user))
        })
        .await
}

/// Extractor: any signed-in user.
pub struct CurrentUser(pub User);
/// Extractor: a signed-in admin.
pub struct Admin(pub User);

impl FromRequestParts<App> for CurrentUser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Self> {
        if cookie(&parts.headers, "access_token").is_none() {
            return Err(fail(401, "Not authenticated"));
        }
        let user = session_user(app, &parts.headers).await?;
        user.map(Self).ok_or_else(|| fail(401, "Invalid or expired token"))
    }
}

impl FromRequestParts<App> for Admin {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Self> {
        let CurrentUser(user) = CurrentUser::from_request_parts(parts, app).await?;
        if !user.is_admin() {
            return Err(fail(403, "Admin access required"));
        }
        Ok(Self(user))
    }
}

fn set_cookie(app: &App, name: &str, value: &str, http_only: bool) -> (axum::http::HeaderName, String) {
    let max_age = u64::from(app.config.jwt_expiry_minutes) * 60;
    let http_only = if http_only { "; HttpOnly" } else { "" };
    let secure = if app.config.secure_cookies { "; Secure" } else { "" };
    (
        SET_COOKIE,
        format!("{name}={value}{http_only}; Max-Age={max_age}; Path=/; SameSite=strict{secure}"),
    )
}

fn session_cookie(app: &App, user: &User, token_version: &str) -> (axum::http::HeaderName, String) {
    let token = app
        .tokens
        .issue(&user.username, &user.role, token_version, app.config.jwt_expiry_minutes);
    set_cookie(app, "access_token", &token, true)
}

// ── Request bodies ────────────────────────────────────────────────────────

/// A JSON body. It must be declared as JSON, which a cross-site HTML form
/// cannot do. Put it last in a handler, so authentication comes first.
pub struct Body<T>(pub T);

impl<T: DeserializeOwned> FromRequest<App> for Body<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, _: &App) -> ApiResult<Self> {
        let content_type = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if mime != "application/json" && !(mime.starts_with("application/") && mime.ends_with("+json")) {
            return Err(fail(422, "The request body must be JSON"));
        }
        let bytes = crate::web::read_body(req.into_body()).await?;
        // serde's message is left out: it can quote the input, passwords included.
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(|_| fail(422, "Invalid request body"))
    }
}

fn user_id(path: Result<Path<i64>, PathRejection>) -> ApiResult<i64> {
    path.map(|Path(id)| id).map_err(|_| fail(422, "Invalid user id"))
}

/// What is wrong with a new password, or None if it meets the policy.
pub fn password_policy_error(password: &str) -> Option<String> {
    let any = |f: fn(char) -> bool| password.chars().any(f);
    let rules = [
        (password.chars().count() >= 8, "at least 8 characters"),
        (password.len() <= BCRYPT_MAX_BYTES, "at most 72 bytes"),
        (any(|c| c.is_ascii_uppercase()), "at least 1 uppercase letter"),
        (any(|c| c.is_ascii_lowercase()), "at least 1 lowercase letter"),
        (any(char::is_numeric), "at least 1 number"),
        (any(|c| !c.is_ascii_alphanumeric()), "at least 1 special character"),
    ];
    let broken: Vec<_> = rules.iter().filter(|(ok, _)| !ok).map(|(_, rule)| *rule).collect();
    (!broken.is_empty()).then(|| format!("Password must contain: {}", broken.join(", ")))
}

fn check_new_password(password: &str) -> ApiResult<()> {
    password_policy_error(password).map_or(Ok(()), |e| Err(fail(422, e)))
}

fn check_new_username(name: &str) -> ApiResult<()> {
    let ok = (1..=50).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(fail(422, "Username must be 1 to 50 letters, digits or underscores"))
    }
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    User,
    Monitor,
    Admin,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Monitor => "monitor",
            Self::Admin => "admin",
        }
    }
}

#[derive(Deserialize)]
pub struct Credentials {
    username: String,
    password: String,
}
#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    #[serde(default)]
    role: Role,
}
#[derive(Deserialize)]
pub struct NewPassword {
    password: String,
}
#[derive(Deserialize)]
pub struct NewRole {
    role: Role,
}
#[derive(Deserialize)]
pub struct RefreshRate {
    refresh_rate: i64,
}

/// An account as the API shows it: never the hash or the token version.
fn user_json(user: &User) -> Value {
    // Stored with "+00:00", shown with "Z". Old rows have a space for the "T".
    let created = user
        .created_at
        .as_ref()
        .map(|c| c.replacen(' ', "T", 1).replace("+00:00", "Z"));
    json!({
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "created_at": created,
        "password_meets_policy": user.password_meets_policy,
        "is_admin": user.is_admin(),
    })
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn login(State(app): State<App>, Body(body): Body<Credentials>) -> ApiResult<Response> {
    if !(1..=50).contains(&body.username.chars().count()) || !(1..=128).contains(&body.password.chars().count()) {
        return Err(fail(422, "Invalid username or password length"));
    }
    let name = body.username;
    let user = app.db.run(move |db| find_user(db, &name)).await?;
    // Always run bcrypt, so timing does not reveal which usernames exist.
    let hash = user.as_ref().map_or(DUMMY_HASH, |u| &u.password).to_string();
    let valid = verify_password(body.password.clone(), hash).await;
    let Some(user) = user.filter(|_| valid) else {
        return Err(fail(401, "Invalid credentials"));
    };

    let meets_policy = password_policy_error(&body.password).is_none();
    if user.password_meets_policy != meets_policy {
        let id = user.id;
        app.db
            .run(move |db| {
                db.execute(
                    "UPDATE users SET password_meets_policy = ? WHERE id = ?",
                    params![meets_policy, id],
                )
            })
            .await?;
    }
    let body = json!({
        "message": "OK",
        "is_admin": user.is_admin(),
        "role": user.role,
        "username": user.username,
        "password_weak": !meets_policy,
    });
    let csrf = set_cookie(&app, "csrf_token", &random_hex(32), false);
    let mut response = Json(body).into_response();
    for (name, value) in [session_cookie(&app, &user, &user.token_version), csrf] {
        response.headers_mut().append(name, header_value(value)?);
    }
    Ok(response)
}

fn header_value(value: String) -> ApiResult<HeaderValue> {
    HeaderValue::try_from(value).map_err(|_| ApiError::from("invalid header value".to_string()))
}

pub async fn setup(State(app): State<App>, Body(body): Body<NewUser>) -> ApiResult<Response> {
    check_new_username(&body.username)?;
    check_new_password(&body.password)?;
    let done = || fail(403, "Setup already completed");
    if app.db.run(|db| has_users(db)).await? {
        return Err(done());
    }
    let hash = hash_password(body.password).await;
    // Insert only while the table is still empty, so concurrent requests
    // cannot each create an admin.
    let created = app
        .db
        .run(move |db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if has_users(&tx)? {
                return Ok(false);
            }
            insert_user(&tx, &body.username, &hash, "admin", true, &now_iso())?;
            tx.commit()?;
            Ok(true)
        })
        .await?;
    if !created {
        return Err(done());
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"message": "Admin account created. Please log in."})),
    )
        .into_response())
}

/// Revokes this session's token, so a copied cookie stops working now rather
/// than at expiry. The account's other sessions stay signed in.
pub async fn logout(State(app): State<App>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(claims) = cookie(&headers, "access_token").and_then(|t| app.tokens.verify(t)) {
        app.db
            .run(move |db| {
                // Each row is useless once its token would have expired anyway.
                db.execute("DELETE FROM revoked_tokens WHERE expires_at <= ?", [unix_now()])?;
                db.execute(
                    "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
                    params![claims.jti, claims.exp],
                )
            })
            .await?;
    }
    let mut response = Json(json!({"message": "OK"})).into_response();
    for name in ["access_token", "csrf_token"] {
        let expired = format!("{name}=\"\"; expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Path=/; SameSite=lax");
        response.headers_mut().append(SET_COOKIE, header_value(expired)?);
    }
    Ok(response)
}

pub async fn me(CurrentUser(user): CurrentUser) -> Json<Value> {
    Json(user_json(&user))
}

pub async fn list_users(State(app): State<App>, _: Admin) -> ApiResult<Json<Value>> {
    let users: Vec<User> = app
        .db
        .run(|db| {
            db.prepare("SELECT * FROM users ORDER BY created_at")?
                .query_map([], User::from_row)?
                .collect()
        })
        .await?;
    Ok(Json(users.iter().map(user_json).collect()))
}

pub async fn create_user(State(app): State<App>, _: Admin, Body(body): Body<NewUser>) -> ApiResult<Response> {
    check_new_username(&body.username)?;
    check_new_password(&body.password)?;
    let taken = || fail(409, "Username already exists");
    let name = body.username.clone();
    if app.db.run(move |db| find_user(db, &name)).await?.is_some() {
        return Err(taken());
    }
    let hash = hash_password(body.password).await;
    let user = app
        .db
        .run(move |db| {
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if find_user(&tx, &body.username)?.is_some() {
                return Ok(None); // created by another request meanwhile
            }
            insert_user(&tx, &body.username, &hash, body.role.as_str(), true, &now_iso())?;
            let user = find_user(&tx, &body.username)?;
            tx.commit()?;
            Ok(user)
        })
        .await?
        .ok_or_else(taken)?;
    Ok((StatusCode::CREATED, Json(user_json(&user))).into_response())
}

pub async fn change_password(
    State(app): State<App>,
    Admin(me): Admin,
    path: Result<Path<i64>, PathRejection>,
    Body(body): Body<NewPassword>,
) -> ApiResult<Response> {
    let id = user_id(path)?;
    check_new_password(&body.password)?;
    let hash = hash_password(body.password).await;
    // Rotating token_version signs the account out everywhere.
    let version = random_hex(16);
    let new_version = version.clone();
    let changed = app
        .db
        .run(move |db| {
            db.execute(
                "UPDATE users SET password = ?, password_meets_policy = 1, token_version = ? WHERE id = ?",
                params![hash, new_version, id],
            )
        })
        .await?;
    if changed == 0 {
        return Err(fail(404, "User not found"));
    }
    let mut response = Json(json!({"message": "Password updated"})).into_response();
    if id == me.id {
        let (name, value) = session_cookie(&app, &me, &version);
        response.headers_mut().append(name, header_value(value)?);
    }
    Ok(response)
}

pub async fn change_role(
    State(app): State<App>,
    Admin(me): Admin,
    path: Result<Path<i64>, PathRejection>,
    Body(body): Body<NewRole>,
) -> ApiResult<Json<Value>> {
    let id = user_id(path)?;
    if id == me.id {
        return Err(fail(400, "Cannot change your own role"));
    }
    let role = body.role.as_str();
    if app
        .db
        .run(move |db| db.execute("UPDATE users SET role = ? WHERE id = ?", params![role, id]))
        .await?
        == 0
    {
        return Err(fail(404, "User not found"));
    }
    Ok(Json(json!({"message": "Role updated"})))
}

pub async fn delete_user(
    State(app): State<App>,
    Admin(me): Admin,
    path: Result<Path<i64>, PathRejection>,
) -> ApiResult<StatusCode> {
    let id = user_id(path)?;
    if id == me.id {
        return Err(fail(400, "Cannot delete yourself"));
    }
    if app
        .db
        .run(move |db| db.execute("DELETE FROM users WHERE id = ?", [id]))
        .await?
        == 0
    {
        return Err(fail(404, "User not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_refresh_rate(State(app): State<App>, _: CurrentUser) -> ApiResult<Json<Value>> {
    let value: Option<String> = app
        .db
        .run(|db| {
            db.query_row("SELECT value FROM app_settings WHERE key = 'refresh_rate'", [], |r| {
                r.get(0)
            })
            .optional()
        })
        .await?;
    let rate = value.and_then(|v| v.parse::<i64>().ok()).unwrap_or(5);
    Ok(Json(json!({"refresh_rate": rate})))
}

pub async fn set_refresh_rate(
    State(app): State<App>,
    _: Admin,
    Body(body): Body<RefreshRate>,
) -> ApiResult<Json<Value>> {
    let rate = body.refresh_rate;
    if !(2..=300).contains(&rate) {
        return Err(fail(422, "The refresh rate must be between 2 and 300 seconds"));
    }
    app.db
        .run(move |db| {
            db.execute(
                "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('refresh_rate', ?)",
                [rate.to_string()],
            )
        })
        .await?;
    Ok(Json(json!({"refresh_rate": rate})))
}

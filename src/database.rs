//! SQLite access: a hardened connection per operation, schema and migrations.

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

use crate::config::create_data_dir;
use crate::log::{info, warning};
use crate::security::{random_hex, unix_now};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(128) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    created_at DATETIME,
    password_meets_policy BOOLEAN NOT NULL DEFAULT 1,
    token_version VARCHAR(64) NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS app_settings (
    key VARCHAR(50) PRIMARY KEY,
    value TEXT NOT NULL
);
-- Session tokens revoked by logout, kept only until they would have expired.
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti VARCHAR(64) PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
";

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password: String,
    pub role: String,
    pub created_at: Option<String>,
    pub password_meets_policy: bool,
    pub token_version: String,
}

impl User {
    pub fn from_row(row: &Row) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get("id")?,
            username: row.get("username")?,
            password: row.get("password")?,
            role: row.get("role")?,
            created_at: row.get("created_at")?,
            password_meets_policy: row.get("password_meets_policy")?,
            token_version: row.get("token_version")?,
        })
    }
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

pub fn find_user(db: &Connection, username: &str) -> rusqlite::Result<Option<User>> {
    db.query_row("SELECT * FROM users WHERE username = ?", [username], User::from_row)
        .optional()
}

pub fn has_users(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row("SELECT EXISTS (SELECT 1 FROM users)", [], |r| r.get(0))
}

// SQLite's FTS5 extension keeps having memory-safety bugs that can run code.
// This build leaves it out (.cargo/config.toml). As a second layer, no
// connection can create a virtual table, attach another file or rewrite the
// schema, and a file that already holds a virtual table is refused.
fn deny_virtual_tables(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::CreateVtable { .. }
        | AuthAction::DropVtable { .. }
        | AuthAction::Attach { .. }
        | AuthAction::Detach { .. } => Authorization::Deny,
        _ => Authorization::Allow,
    }
}

fn pragma_only(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Pragma { .. } => Authorization::Allow,
        _ => Authorization::Deny,
    }
}

/// The only place that opens a connection.
fn connect(path: &std::path::Path) -> Result<Connection, String> {
    let open = || -> rusqlite::Result<(Connection, bool)> {
        // No SQLITE_OPEN_URI: the path is a plain file name.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(path, flags)?;
        // DEFENSIVE blocks writable_schema and writes to raw pages.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        // table_list would connect a virtual table to count its columns, so
        // nothing but the pragma itself may run while it looks.
        conn.authorizer(Some(pragma_only))?;
        let tampered = {
            let mut stmt = conn.prepare("PRAGMA table_list")?;
            let mut rows = stmt.query([])?;
            let mut found = false;
            while let Some(row) = rows.next()? {
                found |= row.get_ref(2)?.as_str().is_ok_and(|t| t == "virtual");
            }
            found
        };
        conn.authorizer(Some(deny_virtual_tables))?;
        Ok((conn, tampered))
    };
    match open().map_err(|e| format!("database error: {e}"))? {
        (_, true) => {
            Err("the database contains a virtual table, which qbitread never creates; refusing to open it".into())
        }
        (conn, false) => Ok(conn),
    }
}

#[derive(Clone)]
pub struct Db(Arc<PathBuf>);

impl Db {
    pub fn new(path: PathBuf) -> Self {
        Self(Arc::new(path))
    }

    /// Run `f` with a connection on a blocking thread. SQLite calls block, so
    /// they never run on the event loop.
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, String> {
        let path = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = connect(&path)?;
            f(&mut conn).map_err(|e| format!("database error: {e}"))
        })
        .await
        .unwrap_or_else(|_| Err("database task panicked".into()))
    }

    pub async fn init(&self, refresh_rate: u32) -> Result<(), String> {
        create_data_dir(&self.0).map_err(|e| format!("cannot create the data directory: {e}"))?;
        // Create the file owner-only: it holds bcrypt hashes. SQLite gives its
        // journal the same mode. An existing file keeps the mode it has.
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&*self.0)
        {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(format!("cannot create {}: {e}", self.0.display()));
            }
            _ => {}
        }
        self.run(move |conn| {
            let tx = conn.transaction()?;
            migrate(&tx)?;
            tx.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('refresh_rate', ?)",
                [refresh_rate.to_string()],
            )?;
            tx.execute("DELETE FROM revoked_tokens WHERE expires_at <= ?", [unix_now()])?;
            tx.commit()
        })
        .await
    }
}

fn migrate(db: &Connection) -> rusqlite::Result<()> {
    let columns = || -> rusqlite::Result<Vec<String>> {
        db.prepare("PRAGMA table_info(users)")?
            .query_map([], |r| r.get(1))?
            .collect()
    };
    let has = |cols: &[String], name: &str| cols.iter().any(|c| c == name);

    let cols = columns()?;
    if !cols.is_empty() {
        if has(&cols, "is_admin") && !has(&cols, "role") {
            info!("Migrating users table: is_admin -> role");
            db.execute_batch(
                "CREATE TABLE users_new (
                   id INTEGER PRIMARY KEY,
                   username VARCHAR(50) NOT NULL UNIQUE,
                   password VARCHAR(128) NOT NULL,
                   role VARCHAR(20) NOT NULL DEFAULT 'user',
                   created_at DATETIME
                 );
                 INSERT INTO users_new (id, username, password, role, created_at)
                   SELECT id, username, password, CASE WHEN is_admin = 1 THEN 'admin' ELSE 'user' END, created_at FROM users;
                 DROP TABLE users;
                 ALTER TABLE users_new RENAME TO users;",
            )?;
        }
        if !has(&columns()?, "password_meets_policy") {
            info!("Adding password_meets_policy column to users table");
            db.execute_batch("ALTER TABLE users ADD COLUMN password_meets_policy BOOLEAN NOT NULL DEFAULT 0")?;
        }
        let n = db.execute("UPDATE users SET role='monitor' WHERE role='manager'", [])?;
        if n > 0 {
            info!("Migrated {n} user(s) from role 'manager' to 'monitor'");
        }
    }
    db.execute_batch(SCHEMA)?;
    if !has(&columns()?, "token_version") {
        info!("Adding token_version column to users table");
        db.execute_batch("ALTER TABLE users ADD COLUMN token_version VARCHAR(64) NOT NULL DEFAULT ''")?;
    }
    // An empty version never matches a token, so give those users a real one.
    let ids: Vec<i64> = db
        .prepare("SELECT id FROM users WHERE token_version = ''")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in ids {
        db.execute(
            "UPDATE users SET token_version = ? WHERE id = ?",
            params![random_hex(16), id],
        )?;
    }
    Ok(())
}

/// Create the ADMIN_USERNAME account, on a brand-new install only.
pub async fn bootstrap_admin(db: &Db, username: &str, password: &str) -> Result<(), String> {
    if password.is_empty() {
        info!("No ADMIN_PASSWORD set; the setup wizard is available on first visit");
        return Ok(());
    }
    let is_placeholder = password.to_uppercase().starts_with("CHANGE_ME");
    let policy = crate::auth::password_policy_error(password);
    if policy.is_some() {
        warning!(
            "ADMIN_PASSWORD does not meet password policy (8+ chars, uppercase, lowercase, digit, special). \
             Consider setting a stronger password."
        );
    }
    let name = username.to_string();
    let (admin, any) = db.run(move |c| Ok((find_user(c, &name)?, has_users(c)?))).await?;
    if let Some(admin) = admin {
        info!("Admin user '{username}' already exists");
        if is_placeholder && crate::security::verify_password(password.into(), admin.password).await {
            warning!(
                "Admin user '{username}' still uses the documented placeholder password. Change it in the admin panel now."
            );
        }
        return Ok(());
    }
    // Once any account exists, a missing ADMIN_USERNAME was deleted on purpose
    // (perhaps because the env password leaked). Do not bring it back.
    if any {
        warning!(
            "Admin user '{username}' does not exist but other users do; not re-creating it from ADMIN_PASSWORD. \
             Remove ADMIN_PASSWORD from the environment if the account was deleted on purpose."
        );
        return Ok(());
    }
    if is_placeholder {
        return Err(
            "ADMIN_PASSWORD is still the documented placeholder. Set a strong password, \
                    or remove ADMIN_PASSWORD to use the setup wizard."
                .into(),
        );
    }
    if password.len() > crate::security::BCRYPT_MAX_BYTES {
        return Err("ADMIN_PASSWORD is longer than 72 bytes, the most bcrypt can use".into());
    }
    let hash = crate::security::hash_password(password.into()).await;
    let name = username.to_string();
    db.run(move |c| insert_user(c, &name, &hash, "admin", policy.is_none(), &now_iso()))
        .await?;
    info!("Admin user '{username}' created");
    Ok(())
}

pub fn insert_user(
    db: &Connection,
    username: &str,
    hash: &str,
    role: &str,
    meets_policy: bool,
    now: &str,
) -> rusqlite::Result<i64> {
    db.execute(
        "INSERT INTO users (username, password, role, created_at, password_meets_policy, token_version) VALUES (?, ?, ?, ?, ?, ?)",
        params![username, hash, role, now, meets_policy, random_hex(16)],
    )?;
    Ok(db.last_insert_rowid())
}

/// Now, as "2026-12-24T10:00:00.123456+00:00": the format already in the
/// database, so rows keep sorting by it and the Python version can read them.
pub fn now_iso() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    iso(d.as_secs(), d.subsec_micros())
}

fn iso(secs: u64, micros: u32) -> String {
    let (days, s) = (secs / 86400, secs % 86400);
    // Days to civil date, counting years from March so leap days come last.
    // http://howardhinnant.github.io/date_algorithms.html#civil_from_days
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}+00:00",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("qbitread-unit-{}-{name}.db", std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn dates() {
        assert_eq!(iso(0, 0), "1970-01-01T00:00:00.000000+00:00");
        assert_eq!(iso(1_709_210_096, 7), "2024-02-29T12:34:56.000007+00:00");
        assert_eq!(iso(1_798_761_599, 0), "2026-12-31T23:59:59.000000+00:00");
        assert_eq!(iso(4_107_542_400, 0), "2100-03-01T00:00:00.000000+00:00");
    }

    #[test]
    fn sqlite_is_built_without_virtual_table_extensions() {
        let conn = Connection::open_in_memory().unwrap();
        let options: Vec<String> = conn
            .prepare("PRAGMA compile_options")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for bad in ["ENABLE_FTS", "ENABLE_RTREE", "ENABLE_DBSTAT", "ENABLE_LOAD_EXTENSION"] {
            assert!(
                !options.iter().any(|o| o.starts_with(bad)),
                "{bad}: see .cargo/config.toml ({options:?})"
            );
        }
        assert!(options.iter().any(|o| o == "OMIT_LOAD_EXTENSION"));
        let modules: Vec<String> = conn
            .prepare("PRAGMA module_list")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            !modules.iter().any(|m| m.starts_with("fts") || m.starts_with("rtree")),
            "{modules:?}"
        );
    }

    #[test]
    fn connections_are_hardened() {
        let path = temp_db("hardened");
        let conn = connect(&path).unwrap();
        conn.execute_batch("CREATE TABLE t (a); INSERT INTO t VALUES (1);")
            .unwrap();
        for sql in [
            "CREATE VIRTUAL TABLE v USING fts5(x)",
            "CREATE VIRTUAL TABLE v USING json_each",
            "ATTACH ':memory:' AS other",
            "PRAGMA writable_schema=ON; INSERT INTO sqlite_master VALUES ('table','v','v',0,'CREATE VIRTUAL TABLE v USING x')",
        ] {
            assert!(conn.execute_batch(sql).is_err(), "{sql}");
        }
        drop(conn);
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch(
            "PRAGMA writable_schema=ON;
             INSERT INTO sqlite_master VALUES ('table','v','v',0,'CREATE VIRTUAL TABLE v USING fts5(x)');",
        )
        .unwrap();
        drop(raw);
        assert!(connect(&path).unwrap_err().contains("contains a virtual table"));
        fs::remove_file(path).unwrap();
    }
}

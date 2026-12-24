//! Settings from environment variables, falling back to a .env file.
//!
//! An error here stops startup. It names the variable but never its value,
//! which could be a password that ended up in the wrong place.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ipnet::IpNet;

use crate::log::{info, warning};

pub struct Config {
    pub listen_addr: SocketAddr,
    pub qbit_host: String,
    pub qbit_username: String,
    pub qbit_password: String,
    pub qbit_browser_host: String,
    pub secret_key: String,
    pub jwt_algorithm: JwtAlgorithm,
    pub jwt_expiry_minutes: u32,
    pub database_path: PathBuf,
    pub admin_username: String,
    pub admin_password: String,
    pub refresh_rate: u32,
    pub login_rate_limit: u32,
    pub trusted_proxies: Vec<IpNet>,
    pub secure_cookies: bool,
    pub enable_browser_auth: bool,
}

/// HMAC only: SECRET_KEY is a shared secret, so an asymmetric algorithm (or
/// "none") must never be accepted.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum JwtAlgorithm {
    HS256,
    HS384,
    HS512,
}

/// Variable names are matched case-insensitively. The environment wins.
fn read_vars() -> HashMap<String, String> {
    let mut vars = fs::read_to_string(".env")
        .map(|s| parse_env_file(&s))
        .unwrap_or_default();
    for (k, v) in std::env::vars_os() {
        if let (Ok(k), Ok(v)) = (k.into_string(), v.into_string()) {
            vars.insert(k.to_uppercase(), v);
        }
    }
    vars
}

fn parse_env_file(text: &str) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let quoted = value.chars().next().filter(|c| matches!(c, '"' | '\'')).and_then(|q| {
            let rest = &value[1..];
            rest.find(q).map(|end| &rest[..end])
        });
        let value = quoted.unwrap_or_else(|| match value.find(" #") {
            Some(i) => value[..i].trim_end(),
            None if value.starts_with('#') => "",
            None => value,
        });
        vars.insert(key.trim().to_uppercase(), value.to_string());
    }
    vars
}

fn number(vars: &HashMap<String, String>, name: &str, default: u32, min: u32) -> Result<u32, String> {
    let Some(v) = vars.get(name) else { return Ok(default) };
    match v.trim().parse() {
        Ok(n) if n >= min => Ok(n),
        _ => Err(format!("{name} must be a whole number of at least {min}")),
    }
}

fn boolean(vars: &HashMap<String, String>, name: &str) -> Result<bool, String> {
    let Some(v) = vars.get(name) else { return Ok(false) };
    match v.trim().to_lowercase().as_str() {
        "true" | "1" | "yes" | "on" | "t" | "y" => Ok(true),
        "false" | "0" | "no" | "off" | "f" | "n" => Ok(false),
        _ => Err(format!("{name} must be true or false")),
    }
}

fn parse_network(entry: &str) -> Option<IpNet> {
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    let (ip, mask) = entry.split_once('/')?;
    let net = match mask.parse::<IpAddr>() {
        Ok(mask) => IpNet::with_netmask(ip.parse().ok()?, mask).ok()?, // 10.0.0.0/255.0.0.0
        Err(_) => entry.parse().ok()?,
    };
    Some(net.trunc())
}

/// A comma-separated list or a JSON array. One malformed entry fails the whole
/// list: skipping it would silently put every client in the proxy's bucket.
fn trusted_proxies(raw: &str) -> Result<Vec<IpNet>, String> {
    let raw = raw.trim();
    let entries: Vec<String> = if raw.starts_with('[') {
        serde_json::from_str(raw).map_err(|_| "TRUSTED_PROXIES is not a valid JSON array of strings")?
    } else {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let parse = |(i, e): (usize, &String)| {
        parse_network(e.trim()).ok_or_else(|| {
            format!(
                "TRUSTED_PROXIES entry {} is not an IP address or CIDR network (host names are not supported)",
                i + 1
            )
        })
    };
    entries.iter().enumerate().map(parse).collect()
}

impl Config {
    pub fn load() -> Result<Self, String> {
        Self::from_vars(&read_vars())
    }

    fn from_vars(vars: &HashMap<String, String>) -> Result<Self, String> {
        let text = |name: &str, default: &str| vars.get(name).map_or(default, String::as_str).to_string();
        let required = |name: &str| vars.get(name).cloned().ok_or(format!("{name} is required"));

        let database_path = PathBuf::from(text("DATABASE_PATH", "/app/data/qbitread.db"));
        let config = Self {
            listen_addr: text("LISTEN_ADDR", "0.0.0.0:8000")
                .trim()
                .parse()
                .map_err(|_| "LISTEN_ADDR must be an IP address and port, e.g. 0.0.0.0:8000")?,
            qbit_host: required("QBIT_HOST")?,
            qbit_username: text("QBIT_USERNAME", "admin"),
            qbit_password: required("QBIT_PASSWORD")?,
            qbit_browser_host: text("QBIT_BROWSER_HOST", ""),
            jwt_algorithm: match text("JWT_ALGORITHM", "HS256").as_str() {
                "HS256" => JwtAlgorithm::HS256,
                "HS384" => JwtAlgorithm::HS384,
                "HS512" => JwtAlgorithm::HS512,
                _ => return Err("JWT_ALGORITHM must be HS256, HS384 or HS512".into()),
            },
            jwt_expiry_minutes: number(vars, "JWT_EXPIRY_MINUTES", 720, 1)?,
            admin_username: text("ADMIN_USERNAME", "admin"),
            admin_password: text("ADMIN_PASSWORD", ""),
            refresh_rate: number(vars, "REFRESH_RATE", 5, 0)?,
            login_rate_limit: number(vars, "LOGIN_RATE_LIMIT", 5, 0)?,
            trusted_proxies: trusted_proxies(&text("TRUSTED_PROXIES", ""))?,
            secure_cookies: boolean(vars, "SECURE_COOKIES")?,
            enable_browser_auth: boolean(vars, "ENABLE_BROWSER_AUTH")?,
            // Last: it may write the key file, so everything else must be valid.
            secret_key: secret_key(text("SECRET_KEY", ""), &database_path)?,
            database_path,
        };
        if !config.secure_cookies {
            warning!(
                "SECURE_COOKIES is false: cookies will not have the Secure flag. \
                 Set SECURE_COOKIES=true in production behind HTTPS."
            );
        }
        Ok(config)
    }
}

fn secret_key(from_env: String, database_path: &Path) -> Result<String, String> {
    if !from_env.is_empty() {
        if from_env.to_lowercase().starts_with("change-me") {
            return Err(
                "SECRET_KEY is still the documented placeholder. Remove it to auto-generate one, \
                        or set it to the output of `openssl rand -hex 32`."
                    .into(),
            );
        }
        if from_env.len() < 32 {
            warning!(
                "SECRET_KEY is shorter than 32 bytes; JWTs signed with it can be brute-forced offline. \
                 Use a random 64-hex-character key."
            );
        }
        return Ok(from_env);
    }
    let dir = data_dir(database_path);
    let key_file = dir.join(".secret_key");
    // Fail rather than use a key that is lost on restart: that would sign
    // everyone out each time.
    load_or_create_key(dir, &key_file).map_err(|e| {
        format!(
            "Cannot persist SECRET_KEY to {}: {e}. Set SECRET_KEY in env or fix data volume permissions.",
            key_file.display()
        )
    })
}

fn data_dir(database_path: &Path) -> &Path {
    match database_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// 0700: the database holds bcrypt hashes and .secret_key the signing key.
pub fn create_data_dir(database_path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir(database_path))
}

fn load_or_create_key(dir: &Path, key_file: &Path) -> std::io::Result<String> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if key_file.exists() {
        restrict_mode(key_file);
        let key = fs::read_to_string(key_file)?.trim().to_string();
        if !key.is_empty() {
            info!("SECRET_KEY loaded from {}", key_file.display());
            return Ok(key);
        }
    }
    let key = crate::security::random_hex(32);
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(key_file)?;
    f.write_all(key.as_bytes())?;
    f.sync_all()?;
    info!("SECRET_KEY auto-generated and saved to {}", key_file.display());
    Ok(key)
}

/// Best effort: a file owned by someone else (a bind mount) only warns.
fn restrict_mode(path: &Path) {
    let result = fs::metadata(path).and_then(|m| {
        let mode = m.permissions().mode() & 0o777;
        if mode & !0o600 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            warning!("Tightened permissions on {} from {mode:o} to 600", path.display());
        }
        Ok(())
    });
    if let Err(e) = result {
        warning!("Could not restrict permissions on {}: {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file() {
        let v = parse_env_file(
            "# c\nA=1\nexport B = two # note\nC=\"x # y\" # z\nD='q=1'\nqbit_host=http://h#frag\nE=\nF= # only a comment\nbad line\n",
        );
        for (k, want) in [
            ("A", "1"),
            ("B", "two"),
            ("C", "x # y"),
            ("D", "q=1"),
            ("QBIT_HOST", "http://h#frag"),
            ("E", ""),
            ("F", ""),
        ] {
            assert_eq!(v[k], want, "{k}");
        }
        assert_eq!(v.len(), 7);
    }

    #[test]
    fn proxy_lists() {
        let nets = |s: &str| trusted_proxies(s).map(|v| v.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(nets("").unwrap(), Vec::<String>::new());
        assert_eq!(nets("127.0.0.1, 10.1.2.3/8,").unwrap(), ["127.0.0.1/32", "10.0.0.0/8"]);
        assert_eq!(
            nets(r#"["0:0:0:0:0:0:0:1", "10.0.0.0/255.0.0.0"]"#).unwrap(),
            ["::1/128", "10.0.0.0/8"]
        );
        for bad in ["host", "10.0.0.0/33", "10.0.0.1,,x", "[1]", "[", "10.0.0.0/", "1.2.3"] {
            assert!(nets(bad).is_err(), "{bad}");
        }
    }
}

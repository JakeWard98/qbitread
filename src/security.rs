//! Password hashing, session tokens (JWT) and random values.

use aws_lc_rs::hmac;
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::JwtAlgorithm;

/// Pinned so a library default cannot change the hashing cost.
const BCRYPT_COST: u32 = 12;
/// bcrypt only uses the first 72 bytes of a password.
pub const BCRYPT_MAX_BYTES: usize = 72;
/// Checked when the username does not exist, so that a login takes the same
/// time either way. The hash of a random string nobody kept, at cost 12.
pub const DUMMY_HASH: &str = "$2b$12$wb3TF3EM.jQpJZ7t6XQDe.zR7WN33KXtNZE6d20ToHrcmVLdFruwq";

fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0; N];
    // Without a random source nothing here can be secure, so stop.
    getrandom::fill(&mut buf).expect("the operating system has no random source");
    buf
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bytes` random bytes (at most 32) as hex.
pub fn random_hex(bytes: usize) -> String {
    hex(&random::<32>()[..bytes])
}

/// bcrypt takes a good part of a second, so it never runs on the event loop.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("password hashing panicked")
}

pub async fn hash_password(password: String) -> String {
    blocking(move || bcrypt::hash(password, BCRYPT_COST).expect("password length was checked")).await
}

pub async fn verify_password(password: String, hash: String) -> bool {
    blocking(move || {
        let bytes = password.as_bytes();
        bcrypt::verify(&bytes[..bytes.len().min(BCRYPT_MAX_BYTES)], &hash).unwrap_or(false)
    })
    .await
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    subtle::ConstantTimeEq::ct_eq(a.as_bytes(), b.as_bytes()).into()
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Claims {
    pub sub: String,
    pub role: String,
    /// The account's token_version, rotated by a password change.
    pub ver: String,
    /// Per-token ID, so logout can revoke this one session.
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

/// Signs and checks session tokens.
///
/// Written out rather than taken from a JWT library, because the job is one
/// HMAC with one algorithm fixed at startup. The general libraries bring RSA,
/// EC, JWK and PEM code with a steady stream of advisories that never apply
/// here. aws-lc does the cryptography, comparison included.
pub struct Tokens {
    key: hmac::Key,
    alg: &'static str,
}

impl Tokens {
    pub fn new(secret: &str, alg: JwtAlgorithm) -> Self {
        let (hmac_alg, alg) = match alg {
            JwtAlgorithm::HS256 => (hmac::HMAC_SHA256, "HS256"),
            JwtAlgorithm::HS384 => (hmac::HMAC_SHA384, "HS384"),
            JwtAlgorithm::HS512 => (hmac::HMAC_SHA512, "HS512"),
        };
        Self {
            key: hmac::Key::new(hmac_alg, secret.as_bytes()),
            alg,
        }
    }

    pub fn issue(&self, username: &str, role: &str, token_version: &str, minutes: u32) -> String {
        let iat = unix_now();
        self.sign(&Claims {
            sub: username.into(),
            role: role.into(),
            ver: token_version.into(),
            jti: B64.encode(random::<16>()),
            iat,
            exp: iat + i64::from(minutes) * 60,
        })
    }

    fn sign(&self, claims: &Claims) -> String {
        let header = json!({"alg": self.alg, "typ": "JWT"}).to_string();
        let claims = serde_json::to_string(claims).expect("claims serialise");
        let message = format!("{}.{}", B64.encode(header), B64.encode(claims));
        let signature = hmac::sign(&self.key, message.as_bytes());
        format!("{message}.{}", B64.encode(signature))
    }

    /// The claims of a token we signed that has not expired. Every claim is
    /// required: a token without `exp` would never expire, and one without
    /// `jti` could not be revoked.
    pub fn verify(&self, token: &str) -> Option<Claims> {
        #[derive(Deserialize)]
        struct Header {
            alg: String,
            crit: Option<serde_json::Value>,
        }
        let (message, signature) = token.rsplit_once('.')?;
        // The signature comes first: nothing unsigned gets parsed.
        hmac::verify(&self.key, message.as_bytes(), &B64.decode(signature).ok()?).ok()?;
        let (header, claims) = message.split_once('.')?;
        let header: Header = serde_json::from_slice(&B64.decode(header).ok()?).ok()?;
        if header.alg != self.alg || header.crit.is_some() {
            return None;
        }
        let claims: Claims = serde_json::from_slice(&B64.decode(claims).ok()?).ok()?;
        let now = unix_now();
        (claims.exp > now && claims.iat <= now && !claims.jti.is_empty()).then_some(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let key = "k".repeat(64);
        for alg in [JwtAlgorithm::HS256, JwtAlgorithm::HS384, JwtAlgorithm::HS512] {
            let t = Tokens::new(&key, alg);
            let token = t.issue("bob", "user", "v1", 5);
            let claims = t.verify(&token).unwrap();
            assert_eq!(
                (claims.sub.as_str(), claims.ver.as_str(), claims.exp - claims.iat),
                ("bob", "v1", 300)
            );
            // Any changed character breaks it.
            for i in 0..token.len() {
                let mut bad = token.clone().into_bytes();
                bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
                assert!(t.verify(std::str::from_utf8(&bad).unwrap()).is_none(), "byte {i}");
            }
            assert!(Tokens::new("other", alg).verify(&token).is_none());
            let expired = t.sign(&Claims {
                exp: unix_now(),
                ..claims
            });
            assert!(t.verify(&expired).is_none());
        }
        let token = Tokens::new(&key, JwtAlgorithm::HS512).issue("bob", "user", "v1", 5);
        assert!(Tokens::new(&key, JwtAlgorithm::HS256).verify(&token).is_none());
    }

    #[tokio::test]
    async fn hashes_from_the_python_backend_verify() {
        // Written by Python bcrypt 5.1.0, of 72 x's and of a non-ASCII password.
        let long = "$2b$12$smFRMyAN93.KcLIJHDPzKeOL8dSSlUq7MVkWcjyvT5pp9G0aqHQ02";
        assert!(verify_password("x".repeat(72), long.into()).await);
        assert!(
            verify_password("x".repeat(100), long.into()).await,
            "longer input is truncated"
        );
        assert!(!verify_password("x".repeat(71), long.into()).await);
        assert!(
            verify_password(
                "Pä55-wörd€".into(),
                "$2b$12$EWyKoeQR71jySJI21ycFP.52/oGtHHTvEoY0zU4h03iESnrSQ.JBG".into()
            )
            .await
        );
        assert!(!verify_password("x".into(), "not a hash".into()).await);
        assert!(!verify_password("x".into(), DUMMY_HASH.into()).await);
        assert!(DUMMY_HASH.starts_with("$2b$12$") && DUMMY_HASH.len() == 60);
        // 72 bytes, the longest the password policy allows.
        let own = hash_password("y".repeat(72)).await;
        assert!(own.starts_with("$2b$12$"), "Python can read it after a rollback");
        assert!(verify_password("y".repeat(72), own).await);
    }
}

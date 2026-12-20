use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, header};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "billow_session";
const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_ATTEMPTS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedServerConfig {
    pub secret: String,
    #[serde(default)]
    pub created_at: u64,
}

pub struct AuthState {
    pub auth_required: bool,
    pub secret: String,
    pub auto_generated: bool,
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthState {
    pub fn load_or_init(
        data_dir: &Path,
        cli_secret: Option<String>,
        no_auth: bool,
    ) -> Result<Self, String> {
        if no_auth {
            return Ok(Self {
                auth_required: false,
                secret: String::new(),
                auto_generated: false,
                failures: Mutex::new(HashMap::new()),
            });
        }

        if let Some(explicit) = cli_secret.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            return Ok(Self {
                auth_required: true,
                secret: explicit,
                auto_generated: false,
                failures: Mutex::new(HashMap::new()),
            });
        }

        let cfg_path = data_dir.join("server.json");
        if cfg_path.exists() {
            let raw = fs::read_to_string(&cfg_path)
                .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
            let parsed: PersistedServerConfig = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid {}: {e}", cfg_path.display()))?;
            let secret = parsed.secret.trim().to_string();
            if secret.is_empty() {
                return Err(format!("empty secret in {}", cfg_path.display()));
            }
            return Ok(Self {
                auth_required: true,
                secret,
                auto_generated: false,
                failures: Mutex::new(HashMap::new()),
            });
        }

        let generated = generate_secret();
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create data dir {}: {e}", data_dir.display()))?;
        let now = unix_secs();
        let body = serde_json::to_string_pretty(&PersistedServerConfig {
            secret: generated.clone(),
            created_at: now,
        })
        .map_err(|e| format!("failed to serialize server.json: {e}"))?;
        let mut file = tempfile::NamedTempFile::new_in(data_dir)
            .map_err(|e| format!("failed to create private server config: {e}"))?;
        file.write_all(body.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", cfg_path.display()))?;
        file.persist_noclobber(&cfg_path)
            .map_err(|e| format!("failed to save {}: {e}", cfg_path.display()))?;

        Ok(Self {
            auth_required: true,
            secret: generated,
            auto_generated: true,
            failures: Mutex::new(HashMap::new()),
        })
    }

    pub fn verify_secret(&self, candidate: &str) -> bool {
        if !self.auth_required {
            return true;
        }
        constant_time_eq(self.secret.as_bytes(), candidate.trim().as_bytes())
    }

    pub fn check_rate_limit(&self, ip: IpAddr) -> bool {
        let mut map = self
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let entry = map.entry(ip).or_default();
        while let Some(&front) = entry.front() {
            if now.duration_since(front) > RATE_LIMIT_WINDOW {
                entry.pop_front();
            } else {
                break;
            }
        }
        entry.len() < RATE_LIMIT_MAX_ATTEMPTS
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let mut map = self
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        let entry = map.entry(ip).or_default();
        entry.push_back(now);
        while entry.len() > RATE_LIMIT_MAX_ATTEMPTS * 2 {
            entry.pop_front();
        }
    }

    pub fn clear_failures(&self, ip: IpAddr) {
        let mut map = self
            .failures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&ip);
    }

    pub fn issue_session_token(&self) -> String {
        let exp = unix_secs().saturating_add(SESSION_TTL_SECS);
        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let payload = format!("{exp}.{}", hex::encode(nonce));
        let sig = sign_hmac(&self.secret, payload.as_bytes());
        format!("{payload}.{sig}")
    }

    pub fn verify_session_token(&self, token: &str) -> bool {
        if !self.auth_required {
            return true;
        }
        let mut parts = token.splitn(3, '.');
        let (Some(exp_str), Some(nonce_hex), Some(sig_hex)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(exp) = exp_str.parse::<u64>() else {
            return false;
        };
        if exp < unix_secs() {
            return false;
        }
        let payload = format!("{exp_str}.{nonce_hex}");
        let expected = sign_hmac(&self.secret, payload.as_bytes());
        constant_time_eq(expected.as_bytes(), sig_hex.as_bytes())
    }

    pub fn is_request_authenticated(&self, headers: &HeaderMap) -> bool {
        if !self.auth_required {
            return true;
        }
        // 1. Authorization: Bearer <secret>
        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
                if self.verify_secret(token) || self.verify_session_token(token.trim()) {
                    return true;
                }
            }
        }
        // 2. Session cookie
        if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for pair in cookie_hdr.split(';') {
                let pair = pair.trim();
                if let Some((name, val)) = pair.split_once('=') {
                    if name.trim() == SESSION_COOKIE_NAME && self.verify_session_token(val.trim()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn build_set_cookie_header(&self, token: &str) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}"
        )
    }

    pub fn build_clear_cookie_header() -> String {
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
    }
}

fn generate_secret() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|&b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sign_hmac(secret: &str, data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn generates_persists_and_verifies_secret_and_session_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthState::load_or_init(dir.path(), None, false).unwrap();
        assert!(auth.auth_required);
        assert!(auth.auto_generated);
        assert_eq!(auth.secret.len(), 24);
        assert!(auth.verify_secret(&auth.secret));
        assert!(!auth.verify_secret("wrong-secret"));

        // Reloading from disk keeps the same secret and marks auto_generated = false.
        let reloaded = AuthState::load_or_init(dir.path(), None, false).unwrap();
        assert_eq!(reloaded.secret, auth.secret);
        assert!(!reloaded.auto_generated);

        // Session tokens round-trip and break when secret rotates.
        let tok = auth.issue_session_token();
        assert!(auth.verify_session_token(&tok));
        let rotated = AuthState::load_or_init(dir.path(), Some("new-secret-123".into()), false).unwrap();
        assert!(!rotated.verify_session_token(&tok));
    }

    #[test]
    fn invalid_existing_config_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.json");
        fs::write(&path, "{").unwrap();
        assert!(AuthState::load_or_init(dir.path(), None, false).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "{");
    }

    #[test]
    fn rate_limits_repeated_login_failures_per_ip() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthState::load_or_init(dir.path(), Some("s3cr3t".into()), false).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        for _ in 0..RATE_LIMIT_MAX_ATTEMPTS {
            assert!(auth.check_rate_limit(ip));
            auth.record_failure(ip);
        }
        assert!(!auth.check_rate_limit(ip));
        auth.clear_failures(ip);
        assert!(auth.check_rate_limit(ip));
    }
}

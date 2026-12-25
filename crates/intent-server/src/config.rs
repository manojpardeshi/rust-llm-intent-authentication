//! Server configuration (TOML) and API key handling.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

use crate::Error;

/// Environment variable holding comma-separated API keys.
pub const API_KEYS_ENV: &str = "INTENT_API_KEYS";

/// Environment variable holding the Redis URL for
/// `verify_replay_store = "redis"`. It may contain a password, so it is not
/// part of the config file.
pub const REPLAY_REDIS_URL_ENV: &str = "INTENT_REPLAY_REDIS_URL";

/// Where `/v1/verify` records used token ids.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayBackend {
    /// In this process only. Right for a single instance.
    #[default]
    Memory,
    /// A shared Redis (URL in [`REPLAY_REDIS_URL_ENV`]), so tokens are
    /// single-use across every instance that points at it.
    Redis,
}

/// On-disk server configuration. API keys are deliberately not part of it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    pub key_path: PathBuf,
    pub policy_path: PathBuf,
    pub rules_path: PathBuf,
    #[serde(default = "default_issuer")]
    pub issuer: String,
    #[serde(default = "default_audience")]
    pub audience: String,
    /// Rule confidence at/above which the LLM fallback is skipped.
    #[serde(default)]
    pub threshold: Option<f32>,
    /// Enable the LLM fallback classifier.
    #[serde(default)]
    pub llm: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Allow starting without any API key. Dev only.
    #[serde(default)]
    pub allow_unauthenticated: bool,
    /// Public JWKS files (`{"keys":[...]}`) of rotated-out signing keys. Their
    /// keys stay valid for `/v1/verify` and are published in the JWKS, but
    /// are never used for signing. Reloadable.
    #[serde(default)]
    pub retired_keys_paths: Vec<PathBuf>,
    /// Watch `policy_path` and `rules_path` and reload on change.
    #[serde(default)]
    pub watch: bool,
    /// Per-client rate limit for /v1/evaluate and /v1/verify. Absent =
    /// [`RateLimitConfig::default`]; `rate_limit = false` turns it off (`None`).
    #[serde(
        default = "default_rate_limit",
        deserialize_with = "deserialize_rate_limit"
    )]
    pub rate_limit: Option<RateLimitConfig>,
    /// Subject patterns each API key may request, keyed by the hex SHA-256
    /// of the key (so no secret lives in this file). A key listed here gets
    /// 403 for any other `subject`.
    #[serde(default)]
    pub subject_bindings: BTreeMap<String, Vec<String>>,
    /// Reject `/v1/evaluate` from keys that have no entry in
    /// `subject_bindings` (403). When false, unbound keys may request any
    /// subject. Absent = on whenever authentication is; see
    /// [`subject_binding_required`](Self::subject_binding_required).
    #[serde(default)]
    pub require_subject_binding: Option<bool>,
    /// Make `/v1/verify` single-use: the first successful verification of a
    /// token consumes its `jti`, later ones get 401 `replayed`. On by
    /// default; `false` makes the endpoint stateless.
    #[serde(default = "default_true")]
    pub verify_single_use: bool,
    /// Where used token ids are recorded: `memory` (default, per process) or
    /// `redis` (shared; URL in [`REPLAY_REDIS_URL_ENV`]).
    #[serde(default)]
    pub verify_replay_store: ReplayBackend,
    /// Maximum unexpired token ids remembered by the `memory` store. When
    /// full, verification fails closed with 503.
    #[serde(default = "default_replay_capacity")]
    pub verify_replay_capacity: usize,
    /// Key prefix for the `redis` store, so several deployments can share a
    /// Redis. Default `intent:jti:`.
    #[serde(default)]
    pub verify_replay_key_prefix: Option<String>,
    /// PEM file of the CA(s) that signed the `redis` store's certificate,
    /// for a `rediss://` server with a private CA. Trusted instead of the
    /// public CAs. Read at startup.
    #[serde(default)]
    pub verify_replay_ca_cert: Option<PathBuf>,
    /// Require an API key for `/metrics`. Off by default: metrics are meant
    /// for a private network or a scraper on the same host.
    #[serde(default)]
    pub metrics_require_auth: bool,
}

fn default_true() -> bool {
    true
}

fn default_replay_capacity() -> usize {
    100_000
}

/// Token-bucket rate limit: `burst` requests at once, refilled at
/// `per_second`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub per_second: u32,
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_second: 20,
            burst: 40,
        }
    }
}

fn default_rate_limit() -> Option<RateLimitConfig> {
    Some(RateLimitConfig::default())
}

/// Accepts a `[rate_limit]` table, or a boolean: `false` disables the limit
/// and `true` selects the default.
fn deserialize_rate_limit<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<RateLimitConfig>, D::Error> {
    #[derive(Deserialize)]
    #[serde(
        untagged,
        expecting = "rate_limit must be false or a table with per_second and burst"
    )]
    enum Setting {
        Enabled(bool),
        Limits(RateLimitConfig),
    }
    Ok(match Setting::deserialize(d)? {
        Setting::Enabled(on) => on.then(RateLimitConfig::default),
        Setting::Limits(limits) => Some(limits),
    })
}

impl RateLimitConfig {
    pub fn validate(&self) -> Result<(), Error> {
        if self.per_second == 0 || self.burst == 0 {
            return Err(Error::Config(
                "rate_limit.per_second and rate_limit.burst must be greater than 0".into(),
            ));
        }
        Ok(())
    }
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_issuer() -> String {
    "intent-server".into()
}

fn default_audience() -> String {
    "tool-gateway".into()
}

fn default_max_body_bytes() -> usize {
    256 * 1024
}

impl ServerConfig {
    pub fn from_toml_str(s: &str) -> Result<Self, Error> {
        let config: Self = toml::from_str(s).map_err(|e| Error::Config(e.to_string()))?;
        if let Some(rl) = &config.rate_limit {
            rl.validate()?;
        }
        Ok(config)
    }

    pub fn from_path(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("reading {}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    /// Whether keys without a subject binding are refused. Defaults to true.
    pub fn subject_binding_required(&self) -> bool {
        self.require_subject_binding.unwrap_or(true)
    }

    /// Optional protections that are off in this config, one message each.
    /// Logged at startup. `api_keys` must already carry its bindings.
    pub fn security_warnings(&self, api_keys: &ApiKeys) -> Vec<String> {
        let mut out = Vec::new();
        // Without keys there is nothing to bind; that case has its own warning.
        let unbound = api_keys.unbound_count();
        if unbound > 0 && !self.subject_binding_required() {
            out.push(format!(
                "{unbound} API key(s) have no subject_bindings entry and may request tokens \
                 for any subject; bind them and remove require_subject_binding = false"
            ));
        }
        if self.rate_limit.is_none() {
            out.push(if self.verify_single_use {
                "rate_limit is off; one client can fill the replay store and make /v1/verify \
                 return 503 until tokens expire"
                    .into()
            } else {
                "rate_limit is off; /v1/evaluate and /v1/verify accept unlimited requests".into()
            });
        }
        if !self.verify_single_use {
            out.push(
                "verify_single_use is off; /v1/verify accepts the same token until it expires \
                 (fine if every gateway keeps its own replay store)"
                    .into(),
            );
        }
        if !self.metrics_require_auth && !self.bind.ip().is_loopback() {
            out.push(format!(
                "/metrics is served without authentication on {}; set metrics_require_auth = true \
                 unless the network is private",
                self.bind
            ));
        }
        out
    }
}

/// SHA-256 digests of the accepted API keys, plus optional per-key subject
/// bindings.
#[derive(Debug, Clone, Default)]
pub struct ApiKeys {
    digests: Vec<[u8; 32]>,
    bindings: HashMap<[u8; 32], Vec<String>>,
    require_binding: bool,
}

impl ApiKeys {
    /// Parses a comma-separated key list; blank entries are ignored.
    pub fn from_csv(csv: &str) -> Self {
        Self::from_keys(csv.split(',').map(str::trim).filter(|k| !k.is_empty()))
    }

    pub fn from_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            digests: keys.into_iter().map(digest).collect(),
            ..Self::default()
        }
    }

    /// Binds keys (by hex SHA-256 digest) to the subject patterns they may
    /// request. Every digest must belong to a configured key, so a typo
    /// fails loudly instead of leaving a key unbound.
    pub fn with_subject_bindings(
        mut self,
        bindings: &BTreeMap<String, Vec<String>>,
        require_binding: bool,
    ) -> Result<Self, Error> {
        for (hex, patterns) in bindings {
            let d = parse_hex_digest(hex).ok_or_else(|| {
                Error::Config(format!(
                    "subject_bindings: {hex:?} is not a 64-character hex SHA-256 digest"
                ))
            })?;
            if !self.digests.contains(&d) {
                return Err(Error::Config(format!(
                    "subject_bindings: {hex} does not match any key in {API_KEYS_ENV}"
                )));
            }
            if patterns.is_empty() {
                return Err(Error::Config(format!(
                    "subject_bindings: {hex} must list at least one subject pattern"
                )));
            }
            self.bindings.insert(d, patterns.clone());
        }
        self.require_binding = require_binding;
        Ok(self)
    }

    /// Reads [`API_KEYS_ENV`]; unset means no keys.
    pub fn from_env() -> Self {
        std::env::var(API_KEYS_ENV)
            .map(|v| Self::from_csv(&v))
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }

    /// Constant-time check of a presented key against every stored digest.
    pub fn check(&self, presented: &str) -> bool {
        self.authenticate(presented).is_some()
    }

    /// Like [`check`](Self::check), returning the key's digest on success.
    pub fn authenticate(&self, presented: &str) -> Option<[u8; 32]> {
        let d = digest(presented);
        let mut ok = subtle::Choice::from(0);
        for stored in &self.digests {
            ok |= stored.ct_eq(&d);
        }
        bool::from(ok).then_some(d)
    }

    /// Whether keys are configured but none could pass `/v1/evaluate`.
    pub(crate) fn none_may_evaluate(&self) -> bool {
        self.require_binding && !self.is_empty() && self.bindings.is_empty()
    }

    /// Number of keys without a subject binding.
    fn unbound_count(&self) -> usize {
        self.digests
            .iter()
            .filter(|d| !self.bindings.contains_key(*d))
            .count()
    }

    /// Whether the key with this digest may request `subject`.
    pub fn subject_allowed(&self, key: &[u8; 32], subject: &str) -> bool {
        match self.bindings.get(key) {
            Some(patterns) => patterns.iter().any(|p| intent_core::glob_match(p, subject)),
            None => !self.require_binding,
        }
    }
}

fn parse_hex_digest(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        out[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

/// Hex SHA-256 of an API key, as used for the keys of `subject_bindings`.
pub fn api_key_digest(key: &str) -> String {
    digest(key).iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn digest(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_parse_and_check() {
        let keys = ApiKeys::from_csv(" a ,b,, ");
        assert!(keys.check("a") && keys.check("b"));
        assert!(!keys.check("c") && !keys.check(""));
        assert!(ApiKeys::from_csv("").is_empty());
    }

    #[test]
    fn subject_bindings() {
        let hex = api_key_digest;
        let mut map = BTreeMap::new();
        map.insert(hex("svc"), vec!["svc-*".to_string()]);
        let keys = ApiKeys::from_csv("svc,other")
            .with_subject_bindings(&map, false)
            .unwrap();
        let svc = keys.authenticate("svc").unwrap();
        let other = keys.authenticate("other").unwrap();
        assert!(keys.subject_allowed(&svc, "svc-billing"));
        assert!(!keys.subject_allowed(&svc, "user-42"));
        assert!(keys.subject_allowed(&other, "anyone"));

        let strict = ApiKeys::from_csv("svc,other")
            .with_subject_bindings(&map, true)
            .unwrap();
        assert!(!strict.subject_allowed(&other, "anyone"));

        // Typos and unknown keys fail loudly.
        let mut bad = BTreeMap::new();
        bad.insert("zz".to_string(), vec!["*".to_string()]);
        assert!(
            ApiKeys::from_csv("svc")
                .with_subject_bindings(&bad, false)
                .is_err()
        );
        let mut unknown = BTreeMap::new();
        unknown.insert(hex("nope"), vec!["*".to_string()]);
        assert!(
            ApiKeys::from_csv("svc")
                .with_subject_bindings(&unknown, false)
                .is_err()
        );
        let mut empty = BTreeMap::new();
        empty.insert(hex("svc"), vec![]);
        assert!(
            ApiKeys::from_csv("svc")
                .with_subject_bindings(&empty, false)
                .is_err()
        );
    }

    #[test]
    fn rejects_unknown_fields_such_as_api_keys() {
        let toml = "key_path='k'\npolicy_path='p'\nrules_path='r'\napi_keys=['x']";
        assert!(ServerConfig::from_toml_str(toml).is_err());
    }

    #[test]
    fn defaults_apply() {
        let c =
            ServerConfig::from_toml_str("key_path='k'\npolicy_path='p'\nrules_path='r'").unwrap();
        assert_eq!(c.bind.to_string(), "127.0.0.1:8080");
        assert_eq!(c.max_body_bytes, 256 * 1024);
        assert!(!c.llm && !c.allow_unauthenticated && !c.watch);
        assert!(c.retired_keys_paths.is_empty());
        assert_eq!(c.rate_limit, Some(RateLimitConfig::default()));
        assert!(c.subject_binding_required());
        assert!(c.verify_single_use);
        assert_eq!(c.verify_replay_store, ReplayBackend::Memory);
    }

    const MINIMAL: &str = "key_path='k'\npolicy_path='p'\nrules_path='r'\n";

    fn warnings(extra: &str, keys: &str) -> Vec<String> {
        let c = ServerConfig::from_toml_str(&format!("{MINIMAL}{extra}")).unwrap();
        let keys = ApiKeys::from_csv(keys)
            .with_subject_bindings(&c.subject_bindings, c.subject_binding_required())
            .unwrap();
        c.security_warnings(&keys)
    }

    fn assert_warns(got: &[String], expected: &[&str]) {
        assert_eq!(got.len(), expected.len(), "{got:?}");
        for (g, e) in got.iter().zip(expected) {
            assert!(g.contains(e), "{g:?} should mention {e:?}");
        }
    }

    #[test]
    fn security_warnings_name_each_missing_protection() {
        let off = "require_subject_binding=false\nrate_limit=false\nverify_single_use=false\n";
        // Every protection is on by default.
        assert_warns(&warnings("", "a,b"), &[]);
        assert_warns(
            &warnings(off, "a,b"),
            &[
                "2 API key(s)",
                "rate_limit is off",
                "verify_single_use is off",
            ],
        );
        // No keys: the unauthenticated warning covers it.
        assert_warns(
            &warnings(off, ""),
            &["rate_limit is off", "verify_single_use is off"],
        );
        assert_warns(
            &warnings(
                "bind='0.0.0.0:8080'\nrate_limit=false\nverify_single_use=true",
                "",
            ),
            &["fill the replay store", "/metrics"],
        );
    }

    #[test]
    fn security_warnings_count_only_unbound_keys() {
        let hex = api_key_digest("a");
        let rest = format!(
            "verify_single_use=true\n[rate_limit]\nper_second=1\nburst=1\n\
             [subject_bindings]\n{hex:?}=['user-*']"
        );
        let lax = format!("require_subject_binding=false\n{rest}");
        assert_warns(&warnings(&lax, "a,b"), &["1 API key(s)"]);
        assert_warns(&warnings(&lax, "a"), &[]);
        assert_warns(&warnings(&rest, "a,b"), &[]);
    }

    #[test]
    fn rate_limit_is_validated() {
        let base = "key_path='k'\npolicy_path='p'\nrules_path='r'\n";
        let ok =
            ServerConfig::from_toml_str(&format!("{base}[rate_limit]\nper_second=5\nburst=10"))
                .unwrap();
        assert_eq!(ok.rate_limit.unwrap().burst, 10);
        let set = |v: &str| {
            ServerConfig::from_toml_str(&format!("{base}rate_limit={v}")).map(|c| c.rate_limit)
        };
        assert_eq!(set("false").unwrap(), None);
        assert_eq!(set("true").unwrap(), Some(RateLimitConfig::default()));
        assert!(set("'off'").is_err());
        for bad in [
            "per_second=0\nburst=1",
            "per_second=1\nburst=0",
            "per_second=1",
            "per_second=1\nburst=1\ntypo=1",
        ] {
            assert!(
                ServerConfig::from_toml_str(&format!("{base}[rate_limit]\n{bad}")).is_err(),
                "{bad}"
            );
        }
    }
}

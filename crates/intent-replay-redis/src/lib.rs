//! A [`ReplayStore`] in Redis (or a Redis-compatible server such as Valkey),
//! so several intent-server or gateway instances can share one record of used
//! token ids and a token is single-use across all of them.
//!
//! Each `jti` becomes one key, written with `SET key 1 NX EX ttl`: atomic, so
//! of any number of concurrent attempts exactly one succeeds, and expiring
//! on its own once the token can no longer verify (`exp` plus the verifier's
//! leeway, see [`retention_secs`]). Redis needs no cleanup job, and memory is
//! bounded by live tokens.
//!
//! Every failure (unreachable server, timeout, auth error, a server that is
//! out of memory or read-only) is reported as [`ReplayError::Backend`], which
//! callers treat as "fail closed" (the token is refused).
//!
//! Eviction is silent, though: an evicted entry would let its token be
//! replayed. Use a Redis with an eviction policy of `noeviction`. `volatile-*`
//! policies are not safe either, because every entry has a TTL.
//!
//! ```no_run
//! # async fn demo() -> Result<(), intent_token::ReplayError> {
//! use std::sync::Arc;
//! use intent_replay_redis::{RedisReplayOptions, RedisReplayStore};
//!
//! let store = RedisReplayStore::connect("redis://127.0.0.1/", RedisReplayOptions::default()).await?;
//! // verifier.with_replay_store(Arc::new(store))
//! # let _ = Arc::new(store);
//! # Ok(()) }
//! ```

use std::time::Duration;

use intent_token::{ReplayError, ReplayStore, async_trait, retention_secs};
use redis::aio::ConnectionManager;
use tokio::sync::OnceCell;

/// Tuning for [`RedisReplayStore`].
#[derive(Debug, Clone)]
pub struct RedisReplayOptions {
    /// Prepended to every `jti` to form the key. Lets several deployments
    /// share one Redis. Default `intent:jti:`.
    pub key_prefix: String,
    /// Upper bound for one `SET`, including waiting for a reconnect. Past it
    /// the token is refused. Default 500 ms.
    pub op_timeout: Duration,
    /// Upper bound for establishing the first connection. Default 3 s.
    pub connect_timeout: Duration,
}

impl Default for RedisReplayOptions {
    fn default() -> Self {
        Self {
            key_prefix: "intent:jti:".into(),
            op_timeout: Duration::from_millis(500),
            connect_timeout: Duration::from_secs(3),
        }
    }
}

/// Redis-backed [`ReplayStore`]. Cheap to share behind an `Arc`; one
/// multiplexed connection is used for all calls and is re-established
/// automatically after a failure.
pub struct RedisReplayStore {
    client: redis::Client,
    conn: OnceCell<ConnectionManager>,
    opts: RedisReplayOptions,
}

impl std::fmt::Debug for RedisReplayStore {
    // The URL may carry a password, so it is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisReplayStore")
            .field("key_prefix", &self.opts.key_prefix)
            .field("connected", &self.conn.initialized())
            .finish_non_exhaustive()
    }
}

impl RedisReplayStore {
    /// Parses `url` (`redis://`, or `rediss://` for TLS; credentials go in
    /// the URL) without connecting. The first [`check_and_insert`] connects.
    /// TLS servers need a certificate from a public CA; for a private one use
    /// [`with_root_cert`](Self::with_root_cert).
    ///
    /// [`check_and_insert`]: ReplayStore::check_and_insert
    pub fn new(url: &str, opts: RedisReplayOptions) -> Result<Self, ReplayError> {
        let client = redis::Client::open(url)
            .map_err(|e| ReplayError::Backend(format!("invalid redis url: {}", describe(&e))))?;
        Ok(Self::from_client(client, opts))
    }

    /// Like [`new`](Self::new), for a `rediss://` server whose certificate
    /// comes from a private CA. `ca_pem` holds one or more PEM certificates,
    /// which are trusted instead of the public CAs. The host name is still
    /// checked. Does not connect; call [`ping`](Self::ping) to check the
    /// server at startup.
    pub fn with_root_cert(
        url: &str,
        opts: RedisReplayOptions,
        ca_pem: &[u8],
    ) -> Result<Self, ReplayError> {
        // redis accepts a PEM with no certificates and then trusts nothing.
        let marker = b"-----BEGIN CERTIFICATE-----";
        if !ca_pem.windows(marker.len()).any(|w| w == marker) {
            return Err(ReplayError::Backend(
                "redis CA certificate: no certificate in PEM".into(),
            ));
        }
        let certs = redis::TlsCertificates {
            client_tls: None,
            root_cert: Some(ca_pem.to_vec()),
        };
        let client = redis::Client::build_with_tls(url, certs).map_err(|e| {
            ReplayError::Backend(format!(
                "invalid redis url (rediss:// required) or CA certificate: {}",
                describe(&e)
            ))
        })?;
        Ok(Self::from_client(client, opts))
    }

    fn from_client(client: redis::Client, opts: RedisReplayOptions) -> Self {
        Self {
            client,
            conn: OnceCell::new(),
            opts,
        }
    }

    /// Like [`new`](Self::new), then connects and checks the server with
    /// `PING`, so a misconfiguration fails at startup rather than on the
    /// first token.
    pub async fn connect(url: &str, opts: RedisReplayOptions) -> Result<Self, ReplayError> {
        let store = Self::new(url, opts)?;
        store.ping().await?;
        Ok(store)
    }

    /// Sends `PING` and waits for the reply.
    pub async fn ping(&self) -> Result<(), ReplayError> {
        let mut conn = self.connection().await?;
        let reply: String = self
            .bounded(redis::cmd("PING").query_async(&mut conn))
            .await?;
        if reply == "PONG" {
            Ok(())
        } else {
            Err(ReplayError::Backend(format!(
                "unexpected PING reply {reply:?}"
            )))
        }
    }

    async fn connection(&self) -> Result<ConnectionManager, ReplayError> {
        self.conn
            .get_or_try_init(|| async {
                match tokio::time::timeout(
                    self.opts.connect_timeout,
                    self.client.get_connection_manager(),
                )
                .await
                {
                    Ok(Ok(c)) => Ok(c),
                    Ok(Err(e)) => Err(ReplayError::Backend(format!(
                        "connecting to redis: {}",
                        describe(&e)
                    ))),
                    Err(_) => Err(ReplayError::Backend("connecting to redis timed out".into())),
                }
            })
            .await
            .cloned()
    }

    async fn bounded<T>(
        &self,
        fut: impl Future<Output = redis::RedisResult<T>>,
    ) -> Result<T, ReplayError> {
        match tokio::time::timeout(self.opts.op_timeout, fut).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(ReplayError::Backend(describe(&e))),
            Err(_) => Err(ReplayError::Backend("redis operation timed out".into())),
        }
    }

    fn key(&self, jti: &str) -> String {
        format!("{}{jti}", self.opts.key_prefix)
    }
}

#[async_trait]
impl ReplayStore for RedisReplayStore {
    async fn check_and_insert(&self, jti: &str, exp: i64) -> Result<(), ReplayError> {
        let ttl = retention_secs(exp, unix_now());
        let mut conn = self.connection().await?;
        // Reply is OK when the key was set, nil when it already existed.
        let reply: Option<String> = self
            .bounded(
                redis::cmd("SET")
                    .arg(self.key(jti))
                    .arg(1)
                    .arg("NX")
                    .arg("EX")
                    .arg(ttl)
                    .query_async(&mut conn),
            )
            .await
            .inspect_err(|e| {
                tracing::warn!(target: "intent::replay", error = %e, "redis replay store failed");
            })?;
        match reply.as_deref() {
            Some("OK") => Ok(()),
            None => Err(ReplayError::Replayed),
            Some(other) => Err(ReplayError::Backend(format!(
                "unexpected SET reply {other:?}"
            ))),
        }
    }
    async fn health(&self) -> Result<(), ReplayError> {
        self.ping().await
    }
}

/// A redis error without anything that could carry credentials: its kind
/// and, for server replies, the error code (e.g. `NOAUTH`, `READONLY`).
fn describe(e: &redis::RedisError) -> String {
    match e.code() {
        Some(code) => format!("{:?} ({code})", e.kind()),
        None => format!("{:?}", e.kind()),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_urls_without_echoing_them() {
        let err = RedisReplayStore::new("http://user:hunter2@host/", Default::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid redis url"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn debug_hides_url() {
        let s =
            RedisReplayStore::new("redis://user:hunter2@127.0.0.1/", Default::default()).unwrap();
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.contains("intent:jti:"), "{dbg}");
    }

    #[test]
    fn tls_urls_parse() {
        RedisReplayStore::new("rediss://example.com:6380/0", Default::default()).unwrap();
    }

    #[test]
    fn root_cert_rejects_bad_input_without_echoing_the_url() {
        let bad_pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for (url, pem) in [
            ("rediss://u:hunter2@localhost/", &b""[..]),
            ("rediss://u:hunter2@localhost/", b"not a pem"),
            ("rediss://u:hunter2@localhost/", bad_pem),
            ("redis://u:hunter2@localhost/", bad_pem),
        ] {
            let err = RedisReplayStore::with_root_cert(url, Default::default(), pem)
                .unwrap_err()
                .to_string();
            assert!(err.contains("CA certificate"), "{err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[tokio::test]
    async fn unreachable_server_fails_closed_quickly() {
        // Port 1 on loopback refuses connections.
        let s = RedisReplayStore::new(
            "redis://127.0.0.1:1/",
            RedisReplayOptions {
                connect_timeout: Duration::from_millis(500),
                ..Default::default()
            },
        )
        .unwrap();
        let started = std::time::Instant::now();
        let err = s.check_and_insert("j", unix_now() + 60).await.unwrap_err();
        assert!(matches!(err, ReplayError::Backend(_)), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

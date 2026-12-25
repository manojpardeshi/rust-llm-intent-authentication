//! Integration tests against a real Redis over TLS, with certificate checks
//! on. Skipped unless both variables are set (CI does this):
//!
//!   INTENT_TEST_REDIS_TLS_URL      rediss://localhost:6380/
//!   INTENT_TEST_REDIS_TLS_CA_CERT  path to the PEM CA that signed its cert
//!
//! The server certificate must be valid for `localhost` only, as made by
//! `gen-tls-certs.sh` in this directory.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use intent_replay_redis::{RedisReplayOptions, RedisReplayStore};
use intent_token::{ReplayError, ReplayStore};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The TLS url and CA PEM, or None (after saying so) to skip the test.
fn tls_env() -> Option<(String, Vec<u8>)> {
    let vars = (
        env("INTENT_TEST_REDIS_TLS_URL"),
        env("INTENT_TEST_REDIS_TLS_CA_CERT"),
    );
    let (Some(url), Some(ca)) = vars else {
        eprintln!("INTENT_TEST_REDIS_TLS_URL or _CA_CERT not set; skipping");
        return None;
    };
    Some((url, std::fs::read(ca).expect("CA certificate readable")))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn opts(name: &str) -> RedisReplayOptions {
    RedisReplayOptions {
        key_prefix: format!("intent-test:{}:tls-{name}:{}:", std::process::id(), now()),
        connect_timeout: Duration::from_secs(5),
        ..Default::default()
    }
}

/// The server is up and usable with the right CA and host name, so a refusal
/// in the negative tests can only come from the certificate check.
async fn assert_server_works(url: &str, ca: &[u8]) {
    RedisReplayStore::with_root_cert(url, opts("control"), ca)
        .unwrap()
        .ping()
        .await
        .expect("TLS redis reachable with the right CA");
}

#[tokio::test]
async fn single_use_over_tls() {
    let Some((url, ca)) = tls_env() else { return };
    let opts = opts("basic");
    let one = RedisReplayStore::with_root_cert(&url, opts.clone(), &ca).unwrap();
    let two = RedisReplayStore::with_root_cert(&url, opts, &ca).unwrap();
    let exp = now() + 60;
    assert_eq!(one.check_and_insert("a", exp).await, Ok(()));
    assert_eq!(
        two.check_and_insert("a", exp).await,
        Err(ReplayError::Replayed)
    );
}

#[tokio::test]
async fn untrusted_ca_is_refused() {
    let Some((url, ca)) = tls_env() else { return };
    assert_server_works(&url, &ca).await;
    // `new` trusts public CAs only, and the test CA is not one.
    let s = RedisReplayStore::new(&url, opts("untrusted")).unwrap();
    let err = s.check_and_insert("a", now() + 60).await.unwrap_err();
    assert!(matches!(err, ReplayError::Backend(_)), "{err:?}");
}

#[tokio::test]
async fn wrong_host_name_is_refused() {
    let Some((url, ca)) = tls_env() else { return };
    assert_server_works(&url, &ca).await;
    // Same server and trusted CA, but the certificate does not cover the IP.
    let by_ip = url.replace("localhost", "127.0.0.1");
    assert_ne!(by_ip, url, "the test url must use localhost");
    let s = RedisReplayStore::with_root_cert(&by_ip, opts("host"), &ca).unwrap();
    let err = s.check_and_insert("a", now() + 60).await.unwrap_err();
    assert!(matches!(err, ReplayError::Backend(_)), "{err:?}");
}

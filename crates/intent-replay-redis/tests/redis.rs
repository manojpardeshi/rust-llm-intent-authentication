//! Integration tests against a real Redis. Skipped unless
//! `INTENT_TEST_REDIS_URL` is set (CI runs a Redis service container):
//!
//!   INTENT_TEST_REDIS_URL=redis://127.0.0.1:6379/ cargo test -p intent-replay-redis

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use intent_replay_redis::{RedisReplayOptions, RedisReplayStore};
use intent_token::{ReplayError, ReplayStore};

fn url() -> Option<String> {
    std::env::var("INTENT_TEST_REDIS_URL")
        .ok()
        .filter(|u| !u.is_empty())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A store with a key prefix unique to this test run, so tests never collide.
async fn store(name: &str) -> Option<RedisReplayStore> {
    let url = url()?;
    let opts = RedisReplayOptions {
        key_prefix: format!("intent-test:{}:{name}:{}:", std::process::id(), now()),
        ..Default::default()
    };
    Some(
        RedisReplayStore::connect(&url, opts)
            .await
            .expect("redis reachable"),
    )
}

macro_rules! require_redis {
    ($e:expr) => {
        match $e {
            Some(s) => s,
            None => {
                eprintln!("INTENT_TEST_REDIS_URL not set; skipping");
                return;
            }
        }
    };
}

#[tokio::test]
async fn first_use_ok_then_replayed() {
    let s = require_redis!(store("basic").await);
    let exp = now() + 60;
    assert_eq!(s.check_and_insert("a", exp).await, Ok(()));
    assert_eq!(
        s.check_and_insert("a", exp).await,
        Err(ReplayError::Replayed)
    );
    assert_eq!(s.check_and_insert("b", exp).await, Ok(()));
}

#[tokio::test]
async fn instances_sharing_a_prefix_share_state() {
    let url = require_redis!(url());
    let opts = RedisReplayOptions {
        key_prefix: format!("intent-test:{}:shared:{}:", std::process::id(), now()),
        ..Default::default()
    };
    let one = RedisReplayStore::connect(&url, opts.clone()).await.unwrap();
    let two = RedisReplayStore::connect(&url, opts).await.unwrap();
    let exp = now() + 60;
    assert_eq!(one.check_and_insert("t", exp).await, Ok(()));
    // A second server/gateway instance sees the token as used.
    assert_eq!(
        two.check_and_insert("t", exp).await,
        Err(ReplayError::Replayed)
    );
}

#[tokio::test]
async fn different_prefixes_are_isolated() {
    let a = require_redis!(store("iso-a").await);
    let b = require_redis!(store("iso-b").await);
    let exp = now() + 60;
    assert_eq!(a.check_and_insert("x", exp).await, Ok(()));
    assert_eq!(b.check_and_insert("x", exp).await, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_same_jti_exactly_one_ok() {
    let s = Arc::new(require_redis!(store("race").await));
    let exp = now() + 60;
    let tasks: Vec<_> = (0..64)
        .map(|_| {
            let s = s.clone();
            tokio::spawn(async move { s.check_and_insert("same", exp).await })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(e) => assert_eq!(e, ReplayError::Replayed),
        }
    }
    assert_eq!(ok, 1);
}

#[tokio::test]
async fn entry_expires_after_exp_plus_leeway() {
    let url = require_redis!(url());
    let prefix = format!("intent-test:{}:ttl:{}:", std::process::id(), now());
    let s = RedisReplayStore::connect(
        &url,
        RedisReplayOptions {
            key_prefix: prefix.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let exp = now() + 30;
    s.check_and_insert("k", exp).await.unwrap();

    // The key carries a TTL covering exp + leeway (and not much more).
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let ttl: i64 = redis::cmd("TTL")
        .arg(format!("{prefix}k"))
        .query_async(&mut conn)
        .await
        .unwrap();
    let expected = 30 + intent_token::LEEWAY_SECS as i64;
    assert!((expected - 3..=expected).contains(&ttl), "ttl {ttl}");

    // An already-expired token still gets a short positive TTL (never a
    // permanent key, never an error).
    s.check_and_insert("old", now() - 3600).await.unwrap();
    let ttl: i64 = redis::cmd("TTL")
        .arg(format!("{prefix}old"))
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!((0..=1).contains(&ttl), "ttl {ttl}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Gone after its TTL, so the slot is free again.
    assert_eq!(s.check_and_insert("old", now() - 3600).await, Ok(()));
}

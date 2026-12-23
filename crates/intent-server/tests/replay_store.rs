//! Replay-store selection, and single-use tokens shared across instances
//! through Redis. The Redis test is skipped unless `INTENT_TEST_REDIS_URL`
//! is set.

use std::path::PathBuf;

use intent_server::{ApiKeys, AppState, ReplayBackend, ServerConfig};
use intent_token::KeyPair;

const KEY: &str = "test-key-123";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Env {
    _dir: tempdir::Dir,
    config: ServerConfig,
}

mod tempdir {
    pub struct Dir(pub std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

fn env(extra: &str) -> Env {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "intent-replay-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("signing.key.json");
    KeyPair::generate().unwrap().save(&key_path).unwrap();
    let config = ServerConfig::from_toml_str(&format!(
        "key_path = {:?}\npolicy_path = {:?}\nrules_path = {:?}\nrequire_subject_binding = false\n{extra}",
        key_path,
        root().join("config/policy.example.toml"),
        root().join("config/rules.example.toml"),
    ))
    .unwrap();
    Env {
        _dir: tempdir::Dir(dir),
        config,
    }
}

#[test]
fn backend_parses_and_defaults_to_memory() {
    assert_eq!(env("").config.verify_replay_store, ReplayBackend::Memory);
    let e = env("verify_replay_store = \"redis\"\nverify_replay_key_prefix = \"app:\"");
    assert_eq!(e.config.verify_replay_store, ReplayBackend::Redis);
    assert_eq!(e.config.verify_replay_key_prefix.as_deref(), Some("app:"));
    let bad = "key_path='k'\npolicy_path='p'\nrules_path='r'\nverify_replay_store='memcached'";
    assert!(ServerConfig::from_toml_str(bad).is_err());
}

#[test]
fn redis_backend_without_url_fails_at_startup() {
    // CI never sets this variable (tests use INTENT_TEST_REDIS_URL).
    assert!(std::env::var(intent_server::REPLAY_REDIS_URL_ENV).is_err());
    let e = env("verify_single_use = true\nverify_replay_store = \"redis\"");
    let err = AppState::from_config(&e.config, ApiKeys::from_csv(KEY), None)
        .err()
        .expect("must fail")
        .to_string();
    // Without the feature the build says so instead of asking for the URL.
    let expected = if cfg!(feature = "redis") {
        intent_server::REPLAY_REDIS_URL_ENV
    } else {
        "without the redis feature"
    };
    assert!(err.contains(expected), "{err}");
}

#[tokio::test]
async fn memory_store_health_check_passes() {
    let e = env("verify_single_use = true");
    let state = AppState::from_config(&e.config, ApiKeys::from_csv(KEY), None).unwrap();
    state.check_replay_store().await.unwrap();
}

#[cfg(feature = "redis")]
mod redis_shared {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt as _;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use super::*;

    async fn call(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Two server instances (same signing key and config) pointing at one Redis:
    /// a token verified on the first is rejected as replayed on the second.
    #[tokio::test]
    async fn redis_store_makes_tokens_single_use_across_instances() {
        use std::sync::Arc;

        use intent_replay_redis::{RedisReplayOptions, RedisReplayStore};
        use intent_server::router;

        let Some(url) = std::env::var("INTENT_TEST_REDIS_URL")
            .ok()
            .filter(|u| !u.is_empty())
        else {
            eprintln!("INTENT_TEST_REDIS_URL not set; skipping");
            return;
        };
        let e = env("");
        let prefix = format!(
            "intent-test:{}:server:{}:",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let instance = || async {
            let store = RedisReplayStore::connect(
                &url,
                RedisReplayOptions {
                    key_prefix: prefix.clone(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let state = AppState::from_config(&e.config, ApiKeys::from_csv(KEY), None)
                .unwrap()
                .with_replay_store(Arc::new(store));
            state.check_replay_store().await.unwrap();
            router(state)
        };
        let a = instance().await;
        let b = instance().await;

        let request: Value = serde_json::from_str(
            &std::fs::read_to_string(root().join("examples/request.json")).unwrap(),
        )
        .unwrap();
        let (s, ev) = call(&a, "/v1/evaluate", request.clone()).await;
        assert_eq!(s, StatusCode::OK, "{ev}");
        let verify = json!({"token": ev["token"]["token"], "tool_calls": request["tool_calls"]});

        let (s, _) = call(&a, "/v1/verify", verify.clone()).await;
        assert_eq!(s, StatusCode::OK);
        let (s, body) = call(&b, "/v1/verify", verify.clone()).await;
        assert_eq!(
            (s, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("replayed"))
        );
        let (s, _) = call(&a, "/v1/verify", verify).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
}

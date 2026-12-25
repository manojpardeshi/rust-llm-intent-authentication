//! `verify_replay_ca_cert`, tested by running the real binary: the Redis URL
//! comes from the environment, which tests in one process cannot each set.
//! The test that needs a TLS Redis is skipped unless
//! `INTENT_TEST_REDIS_TLS_URL` and `INTENT_TEST_REDIS_TLS_CA_CERT` are set
//! (see `intent-replay-redis/tests/redis_tls.rs`).
#![cfg(feature = "redis")]

use std::io::Read as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use intent_token::KeyPair;

/// Kills the server when a test ends, including by panic.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// Starts intent-server with the Redis store. `Ok` once it accepts
/// connections, `Err(stderr)` if it exits first.
fn start(dir: &Path, redis_url: &str, ca_cert: Option<&Path>) -> Result<Server, String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let key_path = dir.join("signing.key.json");
    if !key_path.exists() {
        KeyPair::generate().unwrap().save(&key_path).unwrap();
    }
    let addr: SocketAddr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let ca = ca_cert.map_or(String::new(), |p| format!("verify_replay_ca_cert = {p:?}"));
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            "bind = \"{addr}\"\nkey_path = {key_path:?}\npolicy_path = {:?}\nrules_path = {:?}\n\
             require_subject_binding = false\nverify_replay_store = \"redis\"\n{ca}\n",
            root.join("config/policy.example.toml"),
            root.join("config/rules.example.toml"),
        ),
    )
    .unwrap();
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_intent-server"))
            .arg("--config")
            .arg(&config)
            .env("INTENT_API_KEYS", "test-key-123")
            .env(intent_server::REPLAY_REDIS_URL_ENV, redis_url)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            assert!(!status.success(), "server exited cleanly");
            let mut err = String::new();
            let mut stderr = server.0.stderr.take().unwrap();
            stderr.read_to_string(&mut err).unwrap();
            return Err(err);
        }
        if TcpStream::connect(addr).is_ok() {
            return Ok(server);
        }
        assert!(
            Instant::now() < deadline,
            "server neither started nor exited"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn unusable_ca_cert_fails_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.pem");
    let not_pem = dir.path().join("not.pem");
    std::fs::write(&not_pem, "not a certificate").unwrap();
    for ca in [&missing, &not_pem] {
        let err = start(dir.path(), "rediss://u:hunter2@localhost:1/", Some(ca))
            .err()
            .expect("must fail");
        assert!(err.contains("verify_replay_ca_cert"), "{err}");
        assert!(err.contains(&ca.display().to_string()), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }
}

#[test]
fn server_starts_only_with_the_right_ca() {
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(url), Some(ca)) = (
        var("INTENT_TEST_REDIS_TLS_URL"),
        var("INTENT_TEST_REDIS_TLS_CA_CERT"),
    ) else {
        eprintln!("INTENT_TEST_REDIS_TLS_URL or _CA_CERT not set; skipping");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    // The startup check PINGs Redis, so accepting connections means TLS worked.
    if let Err(e) = start(dir.path(), &url, Some(Path::new(&ca))) {
        panic!("server must start with the CA: {e}");
    }
    let err = start(dir.path(), &url, None).err().expect("must fail");
    assert!(err.contains("connecting to redis"), "{err}");
    // A CA for an unencrypted URL is a mistake, not something to ignore.
    let plain = url.replacen("rediss://", "redis://", 1);
    let err = start(dir.path(), &plain, Some(Path::new(&ca)))
        .err()
        .expect("must fail");
    assert!(err.contains("rediss:// required"), "{err}");
}

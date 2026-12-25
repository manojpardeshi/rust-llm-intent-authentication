//! Load test for `/v1/evaluate` and `/v1/verify`, over real HTTP on loopback.
//!
//!   cargo run --release -p intent-server --example load
//!   cargo run --release -p intent-server --example load -- --requests 50000 --concurrency 64
//!
//! Runs once per way of recording used tokens: none (`verify_single_use =
//! false`), `memory`, and `redis` when `INTENT_REPLAY_REDIS_URL` is set. Each
//! run gets tokens from `/v1/evaluate`, verifies each once, then verifies each
//! again. Every response status is checked (the second pass must be 401 with a
//! store), so it also tests correctness under load: any surprise exits
//! non-zero. There are no speed thresholds.
//!
//! The rate limit is off and the LLM fallback is not used. Client and server
//! share this machine's CPUs, so a server on its own hardware will do better.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use clap::Parser;
use intent_server::{ApiKeys, AppState, Metrics, REPLAY_REDIS_URL_ENV, ServerConfig, router};
use intent_token::KeyPair;
use reqwest::StatusCode;
use serde_json::{Value, json};

const KEY: &str = "load-test-key";

#[derive(Parser)]
struct Args {
    /// Requests per phase.
    #[arg(long, default_value_t = 20_000)]
    requests: usize,
    /// Requests in flight at once.
    #[arg(long, default_value_t = 32)]
    concurrency: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        args.requests > 0 && args.concurrency > 0,
        "--requests and --concurrency must be greater than 0"
    );
    // Format the audit log as the server does, but do not write it anywhere.
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_writer(std::io::sink)
        .init();

    println!(
        "{} requests per phase, {} at once, {} CPUs shared by client and server\n",
        args.requests,
        args.concurrency,
        std::thread::available_parallelism()?
    );
    println!("| replay store | phase | requests/s | p50 ms | p95 ms | p99 ms | max ms |");
    println!("|---|---|--:|--:|--:|--:|--:|");
    run("none", "verify_single_use = false", &args).await?;
    // Room for every token, whatever --requests is.
    let capacity = format!("verify_replay_capacity = {}", args.requests + 1);
    run("memory", &capacity, &args).await?;
    if std::env::var(REPLAY_REDIS_URL_ENV).is_ok() {
        let redis = format!(
            "verify_replay_store = \"redis\"\nverify_replay_key_prefix = \"intent-load:{}:\"",
            std::process::id()
        );
        run("redis", &redis, &args).await?;
    } else {
        println!("\nredis: skipped, {REPLAY_REDIS_URL_ENV} is not set");
    }
    Ok(())
}

async fn run(store: &str, extra: &str, args: &Args) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let base = serve(dir.path().join("signing.key.json"), extra).await?;
    let request: Arc<Value> = Arc::new(serde_json::from_str(include_str!(
        "../../../examples/request.json"
    ))?);

    let evaluate = format!("{base}/v1/evaluate");
    let bodies = vec![request.clone(); args.requests];
    let replies = phase(store, "evaluate", &evaluate, bodies, StatusCode::OK, args).await?;

    let verify = format!("{base}/v1/verify");
    let bodies = replies
        .iter()
        .map(|r| {
            let token = r["token"]["token"].as_str().context("no token issued")?;
            Ok(Arc::new(
                json!({"token": token, "tool_calls": request["tool_calls"]}),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    phase(
        store,
        "verify",
        &verify,
        bodies.clone(),
        StatusCode::OK,
        args,
    )
    .await?;
    let second = if store == "none" {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    phase(store, "verify again", &verify, bodies, second, args).await?;
    Ok(())
}

/// Starts a server on a free loopback port and returns its base URL.
async fn serve(key_path: PathBuf, extra: &str) -> Result<String> {
    KeyPair::generate()?.save(&key_path)?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config = ServerConfig::from_toml_str(&format!(
        "key_path = {key_path:?}\npolicy_path = {:?}\nrules_path = {:?}\n\
         require_subject_binding = false\nrate_limit = false\n{extra}",
        root.join("config/policy.example.toml"),
        root.join("config/rules.example.toml"),
    ))?;
    let state = AppState::from_config(&config, ApiKeys::from_csv(KEY), Some(Metrics::new()))?;
    state.check_replay_store().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(format!("http://{addr}"))
}

/// Sends every body once from `concurrency` workers, prints one table row, and
/// returns the replies. Fails on any status other than `expected`.
async fn phase(
    store: &str,
    name: &str,
    url: &str,
    bodies: Vec<Arc<Value>>,
    expected: StatusCode,
    args: &Args,
) -> Result<Vec<Value>> {
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(args.concurrency)
        .timeout(Duration::from_secs(30))
        .build()?;
    let total = bodies.len();
    let bodies = Arc::new(bodies);
    let next = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let workers: Vec<_> = (0..args.concurrency)
        .map(|_| {
            let (client, bodies, next) = (client.clone(), bodies.clone(), next.clone());
            let url = url.to_owned();
            tokio::spawn(async move {
                let mut done = Vec::new();
                while let Some(body) = bodies.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let sent = Instant::now();
                    let res = client
                        .post(&url)
                        .bearer_auth(KEY)
                        .json(&**body)
                        .send()
                        .await?;
                    let status = res.status();
                    let bytes = res.bytes().await?;
                    let took = sent.elapsed();
                    ensure!(
                        status == expected,
                        "expected {expected}, got {status}: {}",
                        // Successful replies hold tokens, so never print those.
                        if status.is_success() {
                            "(body hidden)".into()
                        } else {
                            String::from_utf8_lossy(&bytes)
                        }
                    );
                    done.push((took, serde_json::from_slice::<Value>(&bytes)?));
                }
                Ok(done)
            })
        })
        .collect();
    let mut done = Vec::with_capacity(total);
    for worker in workers {
        done.extend(
            worker
                .await?
                .with_context(|| format!("store {store}, phase {name}"))?,
        );
    }
    let elapsed = started.elapsed();
    ensure!(done.len() == total, "lost replies in phase {name}");

    let (mut times, replies): (Vec<Duration>, Vec<Value>) = done.into_iter().unzip();
    times.sort_unstable();
    let ms = |p: f64| times[((total - 1) as f64 * p) as usize].as_secs_f64() * 1e3;
    println!(
        "| {store} | {name} | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} |",
        total as f64 / elapsed.as_secs_f64(),
        ms(0.50),
        ms(0.95),
        ms(0.99),
        ms(1.0),
    );
    Ok(replies)
}

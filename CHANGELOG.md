# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). All crates in the workspace share
one version. Before 1.0, a minor release may contain breaking changes.

## [0.2.0] - 2026-12-25

Redis over TLS with a private CA. Server config files from 0.1.0 work
unchanged.

### Breaking

- `intent-server`: the `ServerConfig` struct has a new public field,
  `verify_replay_ca_cert`. Rust code that builds it as a struct literal must
  add the field (`None` keeps the old behaviour).

### Added

- `intent-server`: `verify_replay_ca_cert`, a PEM file of the private CA(s) to
  trust for a `rediss://` replay store, instead of the public CAs. An unusable
  file, or a URL that is not `rediss://`, stops the server at startup.
- `intent-replay-redis`: `RedisReplayStore::with_root_cert`, the same for Rust
  gateways.

### Tested

- CI now runs the Redis replay store and the server against a TLS-only Redis,
  including that an untrusted CA and a wrong host name are refused. This
  removes the TLS limitation listed under 0.1.0.

## [0.1.0] - 2026-12-25

First release.

### Breaking for anyone tracking `main`

There is no earlier release to upgrade from. If you built from `main` before
this one, check these:

- **`/v1/verify` accepts each token once.** Verifying the same token again
  returns 401 `replayed`. Set `verify_single_use = false` to opt out.
- **The `ReplayStore` trait is async.** Custom stores need
  `#[async_trait]` on the impl and `async fn check_and_insert`. `async_trait`
  is re-exported by `intent-token` and `intent-verifier`.
- **API keys must be bound to subjects.** A key with no entry in
  `[subject_bindings]` gets 403 from `/v1/evaluate`. Set
  `require_subject_binding = false` to opt out.
- **Requests are rate limited** to 20/s with a burst of 40 per API key. Tune
  `[rate_limit]`, or set `rate_limit = false` to opt out.
- **Intent categories are written in snake_case** (`read_data`) in API
  responses, tokens, metrics and audit logs. The PascalCase names are still
  accepted as input. `IntentCategory` is `#[non_exhaustive]`, so a `match` on
  it needs a wildcard arm.

### Added

- `intent-core`: request, intent and decision types; per-call evaluation, where
  the strictest decision in a batch wins; and the request digest (SHA-256 of
  RFC 8785 canonical JSON).
- `intent-classify`: rule-based classifier with prompt-injection patterns, and
  an optional Claude fallback (feature `llm`) that can only make a result
  stricter.
- `intent-policy`: TOML policies with allow, deny and step-up rules. The default
  is deny, and `malicious` intents are always denied.
- `intent-token`: Ed25519 keys, short-lived JWTs bound to the exact tool calls,
  JWKS, and an in-memory replay store.
- `intent-verifier`: verification for tool gateways, with a static or remote
  JWKS, an axum/tower `IntentLayer`, and optional replay protection.
- `intent-replay-redis`: a Redis/Valkey replay store, so tokens are single-use
  across several server and gateway instances.
- `intent-server`: HTTP service with evaluate, verify, JWKS, health and metrics
  endpoints, API keys, subject bindings, rate limiting, key rotation, hot
  reload and audit logging.
- `intent-cli`: the `intent` command (`keygen`, `jwks`, `evaluate`, `verify`,
  `lint`).
- A Dockerfile for `intent-server`, and example development and production
  configs.

### Known limitations

- `rediss://` (TLS) connections to Redis are not covered by a test against a
  real TLS server.
- Automated tests of the LLM classifier use a mocked API.
- `/metrics` is unauthenticated unless `metrics_require_auth = true`.

[0.2.0]: https://github.com/manojpardeshi/rust-llm-intent-authentication/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/manojpardeshi/rust-llm-intent-authentication/releases/tag/v0.1.0

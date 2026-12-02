# AGENTS.md

Required workflow and conventions for coding agents in this repo.

## User Overrides

These are default conventions. A direct, explicit user instruction may change
or waive them within the scope the user authorizes. Report any temporary
exceptions that remain so they can be resolved before release.

## Toolchain (REQUIRED)

`flake.lock` owns the Rust version. Run commands inside `nix develop` (or the
direnv shell); without direnv use `nix develop --command <cmd>`.

## Purpose and Audience

This is a **public SDK** that SendSafely and its customers may adopt. Favor
stable, documented, conservative APIs. Every public item has rustdoc; every
fallible public function has an `# Errors` section with `*` bullets.

## Architecture Boundaries (REQUIRED)

| Crate | May depend on | Must not |
|---|---|---|
| `sendsafely_models` | serde | do I/O, hold secrets beyond `ServerSecret` |
| `sendsafely_crypto` | models, RustCrypto, `pgp` | do I/O, log key material |
| `sendsafely_protocol` | models, crypto | do I/O, pick a runtime |
| `sendsafely_transport` | protocol | contain SendSafely business logic |
| `sendsafely_client` | all of the above | spawn tasks or assume a runtime |
| `sendsafely` | re-exports only | add logic |

- Wire quirks belong in `sendsafely_protocol`, encoded once per endpoint.
- The client never spawns tasks; concurrency uses `futures` combinators so any executor can drive it.
- No UI, profile, or keychain code here. That lives in `sendsafely-tui`.

## Secrets (REQUIRED)

- Keycodes, server secrets, API secrets, passwords, private keys: wrap in zeroizing types with redacted `Debug`/`Display`; never `Serialize`.
- Never log or include secrets in error messages. Presigned URL queries are secrets.
- The keycode never goes to the server except through the explicit `notify_recipients` opt-in.
- `#![forbid(unsafe_code)]` in every crate.

## Code Conventions (REQUIRED)

Every crate root starts with:

```rust
#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]
```

- Every crate has a `fail-on-warnings` feature propagated to internal dependencies (`dep?/fail-on-warnings` for optional ones).
- No crate-level allows; item-level `#[allow]` needs a comment explaining why.
- `BTreeMap`/`BTreeSet`, never `HashMap`/`HashSet`.
- `thiserror` in libraries; `anyhow` only in the CLI binary.
- `#[must_use]` on constructors, getters, builders (not on `Result`/`Option` returns).
- No wildcard imports except `use super::*` in tests.
- Response models are lenient (defaults, numeric strings, `Unknown` enum fallbacks).

## Dependencies (REQUIRED)

- All dependencies live in root `[workspace.dependencies]` with full `x.y.z` versions and `default-features = false`; manifests use `workspace = true`.
- RustCrypto crates stay on the generation `pgp` uses so each primitive resolves once.
- switchy comes from MoosicBox git master until it is consumed from crates.io; switching to crates.io versions is a prerequisite for publishing.

## Required Checks

Run all of these for any code change and report results:

1. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
2. `cargo nextest run --no-fail-fast --all-features`
3. `cargo test --doc --all-features`
4. `cargo fmt --all -- --check`
5. `taplo fmt --check`
6. `cargo machete --with-metadata`
7. `bash scripts/check-workspace-dependencies.sh`
8. `cargo deny check`

Report as `command - PASS/FAIL`.

## Testing

- Crypto: known vectors cross-checked with independent implementations (Python `hashlib`/`hmac`, GnuPG fixtures in `packages/crypto/tests/fixtures`).
- Flows: `packages/client/tests/flow.rs` runs real crypto against an in-memory fake server built on `MockTransport`.
- Live tests are `#[ignore]` and require `SENDSAFELY_LIVE=1` plus credentials in `.env`. Never commit `.env`.

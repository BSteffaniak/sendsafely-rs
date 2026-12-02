# sendsafely-rs

End-to-end encrypted file transfer with [SendSafely](https://www.sendsafely.com), in safe Rust.

- **Full API surface**: packages, recipients with SMS verification, encrypted messages, files (S3 and proxy paths), workspaces and directories, trusted-device keycode sync, contact groups, Dropzone, organization search, API-key generation with 2FA, and OAuth.
- **End-to-end encryption**: OpenPGP (AES-256, SEIPD/MDC) performed locally. The server never sees plaintext or the keycode, and the output is interoperable with the official Java, JavaScript, and Python SDKs.
- **Runtime-agnostic**: Tokio + reqwest by default, the switchy native executor for bmux frontends, or any HTTP stack via one small trait.
- **Robust transfers**: concurrent segments, retries with backoff, automatic S3 → proxy fallback, atomic file writes, and typed progress events.
- **Careful with secrets**: `#![forbid(unsafe_code)]`, zeroized and redacted keycodes, secrets, and keys.

## Install

```toml
[dependencies]
sendsafely = "0.1"
```

| Feature | Transport |
|---|---|
| `reqwest` (default) | Tokio + reqwest with rustls |
| `reqwest-native-tls` | Tokio + reqwest with platform TLS |
| `switchy` | switchy native HTTP on the switchy executor |
| `testing` | in-memory `MockTransport` |

## Usage

```rust
use sendsafely::{Client, DownloadOptions, FileSink, SecureLink, SendRequest};

# async fn demo() -> sendsafely::Result<()> {
let client = Client::builder("https://acme.sendsafely.com")
    .api_key("API_KEY", "API_SECRET")
    .build_reqwest()?;

// Send
let outcome = client
    .send(
        SendRequest::new()
            .file("report.pdf")?
            .recipient("cfo@example.com")
            .sms("cfo@example.com", "+1 555 0100", "US")
            .message("Numbers attached.")
            .life(7),
    )
    .await?;
println!("{}", outcome.link.expose_url());

// Receive
let package = client.open_link(&SecureLink::parse("https://…#keyCode=…")?).await?;
for file in &package.package().files {
    let mut sink = FileSink::in_directory(".", &file.file_name)?;
    client.download_file(&package, &file.file_id, &mut sink, &DownloadOptions::default()).await?;
}
# Ok(())
# }
```

Synchronous programs can use `sendsafely_blocking::BlockingClient`.

### Browser sign-in (OAuth 2.1)

`sendsafely::oauth` implements SendSafely's OAuth flow for native apps:
discovery, PKCE, a loopback redirect listener (feature `oauth-loopback`),
code exchange, and revocation. `OAuthSession` plugs into the client and
refreshes access tokens on its own, persisting rotated refresh tokens through
a callback. No client registration is needed: the default `client_id` is the
metadata document in [`docs/oauth/ssafe.json`](docs/oauth/ssafe.json).

Trusted-device operations are *attempted* under OAuth. If the server refuses
them, they return `Error::UnsupportedWithOAuth` so apps can fall back to an
API key, and `finalize` still succeeds because the link carries the keycode.
OAuth must be enabled for the organization (`ALLOW_OAUTH_AS`).

### Reference CLI

```sh
cargo install --path packages/cli

export SENDSAFELY_HOST=https://acme.sendsafely.com
export SENDSAFELY_API_KEY=… SENDSAFELY_API_SECRET=…

sendsafely whoami
sendsafely send report.pdf -r cfo@example.com -m "Numbers attached" --life 7
sendsafely receive 'https://acme.sendsafely.com/receive/?…#keyCode=…' -o downloads/
sendsafely ls --received
```

For profiles, OS-keychain credentials, and a full-screen TUI, see
[sendsafely-tui](https://github.com/BSteffaniak/sendsafely-tui) (`ssafe`).

## Crates

| Crate | Purpose |
|---|---|
| `sendsafely` | Facade: the only crate most users need |
| `sendsafely_client` | High-level async client, transfer engine, workflows |
| `sendsafely_protocol` | Sans-IO endpoint definitions, request signing, response decoding |
| `sendsafely_crypto` | Keycodes, checksums, OpenPGP segments, device keys, secure links |
| `sendsafely_transport` | `Transport` trait plus reqwest, switchy, and mock implementations |
| `sendsafely_models` | Lenient serde wire models |
| `sendsafely_blocking` | Synchronous facade |
| `sendsafely_cli` | Reference CLI (`sendsafely`) |

## Development

```sh
direnv allow   # or: nix develop
cargo nextest run --no-fail-fast --all-features
```

Live tests against a real account are opt-in: put `SENDSAFELY_HOST`,
`SENDSAFELY_API_KEY`, and `SENDSAFELY_API_SECRET` in a gitignored `.env`,
then run `SENDSAFELY_LIVE=1 cargo nextest run --run-ignored all`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

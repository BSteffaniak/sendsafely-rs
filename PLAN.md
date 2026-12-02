# SendSafely for Rust — Plan

Two repositories:

| Repo | Purpose | License | Depends on |
|---|---|---|---|
| `sendsafely-rs` (this repo) | General-purpose, safe-Rust SendSafely SDK covering the full API surface, publishable to crates.io, usable by SendSafely and its customers | MIT OR Apache-2.0 | switchy (git master to start, crates.io later) + crates.io deps. No bmux — a library has no UI |
| `../sendsafely-tui` | `ssafe` CLI + full-screen TUI built on bmux's TUI kit and runtime | MPL-2.0 | `sendsafely` + bmux + switchy, as git `branch = "master"` deps to start |

**Dependency sources.** To start, both repos use git `branch = "master"` references
for bmux and switchy, and sendsafely-tui references sendsafely-rs the same way.
`Cargo.lock` pins the exact revisions, and CI needs no sibling checkouts.

```toml
switchy_http = { git = "https://github.com/MoosicBox/MoosicBox", branch = "master", default-features = false }
bmux_tui     = { git = "https://github.com/BSteffaniak/bmux", branch = "master", default-features = false }
sendsafely   = { git = "https://github.com/BSteffaniak/sendsafely-rs", branch = "master", default-features = false }
```

Each repo also has a `[patch."https://github.com/MoosicBox/MoosicBox"]` block, so that
bmux's switchy and our switchy resolve to one copy (the bclean pattern). Once bmux and
switchy are on crates.io, switch to version requirements. That switch is a prerequisite
for publishing `sendsafely` to crates.io, because crates.io rejects git dependencies.

Protocol reference: the official Java SDK (`SendSafely/Java-Client-API`, wrapped by
`BSteffaniak/sendsafely-java`), cross-checked against the official Python and JS SDKs.
The JS/Python SDKs are newer on uploads (S3 presigned URLs).

---

## Part 1 — `sendsafely-rs` (SDK)

### 1.1 Design principles

- **Safe Rust only.** `#![forbid(unsafe_code)]` in every crate. Pure-Rust crypto
  (RustCrypto + rpgp). No OpenSSL or Nettle requirement.
- **Runtime-agnostic.** Core logic is sans-IO. HTTP and sleeping go through traits.
  Tokio users get `reqwest` by default; the TUI uses `switchy_http` on bmux's native
  executor.
- **Secrets are radioactive.** Keycodes, server secrets, API secrets, private keys and
  passphrases live in `Secret<T>` (zeroize on drop, redacted `Debug`, no `Serialize`).
  They never appear in logs, errors or `Display`.
- **Typed, lenient wire models.** Strong newtypes for IDs. Response enums carry an
  `Unknown(String)` fallback so new server values never break deserialization. Raw date
  strings are kept next to parsed values.
- **Bounded memory.** Files are processed one segment at a time (2.5 MiB on S3,
  10 MiB on proxy), so transports never need streaming bodies. Peak memory is about
  `concurrency × segment_size × 2`.
- **Observable and cancellable.** Transfers report typed progress events, cancel when
  the future is dropped or a `CancellationToken` fires, and retry with backoff.

### 1.2 Workspace layout

These follow the conventions from the sibling repos: `packages/<kebab>` holds a crate
named `sendsafely_<snake>`, `_models` crates are leaves, and every dependency is
`workspace = true`.

```
sendsafely-rs/
├── Cargo.toml                 # workspace, [workspace.package], [workspace.dependencies]
├── AGENTS.md  README.md  LICENSE-MIT  LICENSE-APACHE  PLAN.md
├── flake.nix  .envrc  rustfmt.toml  taplo.toml  deny.toml  clippy.toml  worktree.config.toml
├── scripts/check-workspace-dependencies.sh
├── .github/workflows/{ci.yml,release.yml}
├── fixtures/                  # interop vectors (see 1.8)
├── tools/gen-fixtures/        # python script using the official SDK to produce vectors (not a crate)
└── packages/
    ├── sendsafely/            # `sendsafely` — public facade: re-exports + feature wiring
    ├── models/                # `sendsafely_models` — DTOs, IDs, enums, states (serde only)
    ├── crypto/                # `sendsafely_crypto` — keycode, checksum, OpenPGP, keypairs, links
    ├── protocol/              # `sendsafely_protocol` — sans-IO endpoints, request signing, response decoding
    ├── transport/             # `sendsafely_transport` — HttpTransport + Sleep traits; reqwest / switchy / mock impls
    ├── client/                # `sendsafely_client` — high-level async Client, transfer engine, keycode sync
    ├── blocking/              # `sendsafely_blocking` — sync facade (feature-gated, phase 6)
    └── cli/                   # `sendsafely_cli` + bin `sendsafely` — minimal reference CLI
```

The facade crate `sendsafely` is the only one customers add:

```toml
sendsafely = "0.1"                                      # reqwest + rustls by default
sendsafely = { version = "0.1", default-features = false, features = ["switchy"] }
```

Features: `reqwest` (default), `rustls` (default) / `native-tls`, `switchy`, `blocking`,
`testing` (exposes `MockTransport` and fixtures helpers).

### 1.3 Crate responsibilities

**`sendsafely_models`** (no I/O)
- IDs: `PackageId`, `PackageCode`, `FileId`, `DirectoryId`, `RecipientId`, `PublicKeyId`,
  `ContactGroupId`, `UserId`.
- `ApiResponse` enum: `Success`, `Fail`, `LimitExceeded`, `PackageNeedsApproval`,
  `PasswordRequired`, `TwoFaRequired`, …, plus `Unknown(String)`.
- `PackageState` (all 11 values, -4…6), with helpers `is_active()`, `is_expired()`,
  `is_deleted()`, `is_temp()`.
- `Package`, `PackageSummary`, `Recipient`, `PhoneNumber`, `CountryCode`, `FileInfo`,
  `Directory`, `ContactGroup`, `UserInfo`, `EnterpriseInfo`, `ActivityLogEntry`,
  `PublicKeyInfo`, `Confirmation`, `Pagination`.
- Request bodies are `pub(crate)` in protocol; models only holds types users see.

**`sendsafely_crypto`** (sans-IO, `rand_core` injectable for deterministic tests)
- `Keycode::generate()`: 32 random bytes as URL-safe base64 without padding (43 chars).
- `checksum(keycode, package_code)`: PBKDF2-HMAC-SHA256, 1024 iterations, 32 bytes,
  lowercase hex.
- `passphrase(server_secret, keycode)`: string concatenation, wrapped in `Secret<String>`.
- `encrypt_segment(plaintext, passphrase, filename) -> Vec<u8>`:
  - SKESK v4 using iterated+salted S2K, SHA-256, count byte 0x60, AES-256.
  - SEIPD v1 with MDC, no compression, Literal Data `'b'`.
  - Matches the JS/Python SDKs.
- `decrypt_segment(ciphertext, passphrase)` accepts:
  - a leading marker packet
  - a compressed-data packet
  - any S2K hash (Java uses SHA-1)
  - MDC must be present and must verify, otherwise the segment is rejected
- Messages: `encrypt_message` (filename `_CONSOLE`, base64 of the binary packet) and
  `decrypt_message`.
- Trusted device:
  - `generate_device_keypair()` creates an RSA-2048 sign/certify primary key, an RSA-2048
    encrypt subkey, uid `no-reply@sendsafely.com`, and preference subpackets.
  - Armored public and private keys.
- `encrypt_keycode_to(public_key_armored)` and `decrypt_keycode(private_key, armored)`:
  PKESK + SEIPD with MDC, AES-256, `_CONSOLE` literal.
- `SecureLink`:
  - `build(base_link, keycode)` appends `#keyCode=`.
  - `parse(&str)` reads `packageCode` from the query and accepts both `#keyCode=` and
    `#keycode=`.
  - `find_all(text)` extracts every link from free text.
- Crates: `pgp` (rpgp), `pbkdf2`, `hmac`, `sha2`, `base64`, `hex`, `rand`, `zeroize`,
  `subtle`.

**`sendsafely_protocol`** (sans-IO)
- `trait Endpoint { type Response; const METHOD; fn path(&self) -> String; fn body(&self) -> Option<String>; fn base(&self) -> ApiBase /* Api | DropZone | AuthApi */ }`.
- One struct per operation (≈70 endpoints, see 1.5).
- `Signer::sign(api_key, api_secret, path, timestamp, body)`:
  - HMAC-SHA256 over `api_key + path + timestamp + body`, lowercase hex.
  - The timestamp is `yyyy-MM-ddTHH:mm:ss+0000`.
- `Credentials` enum: `ApiKey { key, secret }`, `DropZone { id }` (unsigned),
  `None` (generate-key flow), `Bearer { token }` (OAuth: `Authorization: Bearer`, no ss-* signature headers; 401 maps to `Error::OAuthTokenInvalid`).
- `decode<R>(status, content_type, bytes) -> Result<R, ApiError>`:
  - Handles the `{response, message, ...}` envelope.
  - Payload-in-`message` responses decode through typed adapters.
  - Non-JSON bodies become a structured `ApiError::UnexpectedBody`.
- Known quirks are encoded here:
  - Trailing slashes exactly as signed.
  - Java's GET-with-body sent as **POST** (rename directory, activity log, get recipient
    with phone).
  - `filePart` serialized as a string.
  - `fileSize` arrives as a string or a number depending on the endpoint.

**`sendsafely_transport`**
```rust
pub trait HttpTransport: Send + Sync {
    fn send(&self, req: HttpRequest) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}
pub trait Sleep: Send + Sync { fn sleep(&self, d: Duration) -> impl Future<Output = ()> + Send; }
pub trait Clock: Send + Sync { fn now_utc(&self) -> UtcTimestamp; }   // injectable for signing tests
```
- `ReqwestTransport` (feature `reqwest`) with a Tokio sleep.
- `SwitchyTransport` (feature `switchy`): `switchy_http` native client and `switchy_async`
  time.
- `MockTransport` (feature `testing`): scripted request expectations, header and signature
  assertions, canned responses, fault injection (timeouts, 5xx, S3 failures).
- Header `ss-sdk-version: sendsafely-rust/<ver>`, plus an optional user-set
  `ss-client-version` (the TUI sends `sendsafely-tui/<ver>`).

**`sendsafely_client`**
- `Client<T: HttpTransport, S: Sleep>`, built with
  `Client::builder(host).api_key(k, s).transport(t).build()`.
- Grouped sub-APIs keep the surface discoverable:
  - `client.user()`, `client.enterprise()`, `client.packages()`
  - `client.package(id).recipients()`, `.files()`, `.message()`, `.directories()`
  - `client.contact_groups()`, `client.dropzone()`, `client.keys()`, `client.auth()`
- `PackageHandle` holds `{ info, keycode: Secret<Keycode> }`, so callers can't lose the
  keycode between create and finalize.
- Transfer engine (`transfer/`):
  - `UploadPlan` and `DownloadPlan` decide segment sizes and the S3/proxy choice.
  - Workers encrypt or decrypt and send segments with bounded concurrency (default 3,
    configurable).
  - On S3 failure, retry with `forceProxy` automatically.
  - Retries use exponential backoff with jitter on 408/429/5xx and transport errors.
  - URL batches are refilled 25 at a time.
  - Sources and sinks are traits: `UploadSource` (file path, `AsyncRead`-ish via the
    `Sleep`-agnostic `SegmentReader`, or in-memory bytes) and `DownloadSink` (file with
    atomic temp+rename, or bytes). Directory zipping is not the SDK's job; frontends do it.
  - Progress is a `TransferEvent` stream through a `ProgressSink` callback:
    `Planned{parts, bytes}`, `FileIdAssigned`, `SegmentStarted`, `SegmentDone{bytes}`,
    `Retrying{attempt, reason}`, `FellBackToProxy`, `Completed`, `Failed`.
- Workflows:
  - `send()`: one call does create, upload, add recipients, add message, keycode sync and
    finalize. Builder form: `client.send().file(p).recipient(e).message(m).life(7).await`.
  - `receive(link)`: parses the link, fetches info and downloads all files.
  - `keycode_for(package_id, device_key)`: trusted-device keycode recovery, used by the
    self-drop "pop" flow.
- Errors: `sendsafely::Error` (thiserror) with variants `Api { response, message }`,
  `Transport`, `Crypto`, `Decode`, `Cancelled`, `NeedsApproval`, `PasswordRequired`,
  `TwoFactorRequired { token }`, `InvalidLink`, `OAuthTokenInvalid`, `UnsupportedWithOAuth`.
  - Each is `#[non_exhaustive]`, and every public fallible fn has `# Errors` docs.

**`sendsafely_cli`** (reference CLI, binary `sendsafely`)
- Thin and dependency-light (clap, plain line progress). It shows customers how to use the
  SDK and works as a smoke-test harness.
- Commands: `whoami`, `send`, `receive <link>`, `ls [--sent|--received|--archived]`,
  `info`, `archive`, `keys gen|list|revoke`, `generate-api-key`.
- Credentials come from env vars (`SENDSAFELY_HOST`, `SENDSAFELY_API_KEY`,
  `SENDSAFELY_API_SECRET`) or flags only. Profiles and keychain support belong to
  sendsafely-tui.

### 1.4 Conventions (from the sibling repos) and deliberate deviations

Adopted:
- Edition 2024, `resolver = "3"`.
- Lint header on every crate root:
  ```rust
  #![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
  #![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
  #![allow(clippy::multiple_crate_versions)]
  ```
  plus `#![forbid(unsafe_code)]`.
- A `fail-on-warnings` feature propagated through every crate.
- Collections: `BTreeMap`/`BTreeSet` only.
- `#[must_use]` on constructors, getters and builders, and `# Errors` docs with `*`
  bullets.
- Errors: thiserror in libraries, anyhow only in the CLI binary.
- Serde: enums `SCREAMING_SNAKE_CASE` where the wire uses it (wire casing always wins).
- No wildcard imports outside tests.
- Full `x.y.z` workspace dependency versions with `default-features = false`.
- Formatting and tooling: taplo `reorder_keys`, and a flake.nix dev shell (rust-overlay
  stable, cargo-nextest, cargo-deny, BSteffaniak/cargo-machete, taplo).
- AGENTS.md with the required-commands block:
  - clippy `-D warnings`
  - nextest
  - `cargo test --doc`
  - fmt check
  - taplo check
  - machete
  - the workspace-deps script
  - cargo-deny

Deviations, because this is a public library:
- License is MIT OR Apache-2.0.
- Declares `rust-version` (MSRV) and tests it in CI.
- Aims for crates.io-only dependencies. It starts on switchy git master, and moving to the published crates is a gate for the first crates.io release. CI never needs sibling checkouts.
- Each crate gets `[package.metadata.docs.rs]` with `all-features = true`.
- A semver check (`cargo-semver-checks`) runs in CI from 0.1 onward.
- Internal crates are published too (required by the facade), but documented as
  implementation details. Users depend only on `sendsafely`.

### 1.5 API coverage checklist (full surface)

| Area | Operations |
|---|---|
| Config/Auth | verify credentials, verify version, generate API key (+ 2FA SMS step), OAuth bearer tokens (keycode/trusted-device operations return `Error::UnsupportedWithOAuth`, as in the JS SDK) |
| User/Enterprise | user info, enterprise info, recipient history |
| Packages | create (normal / workspace, `packageUserEmail`), info (by id or code), list active / received / archived (paginated), organization search, update life, update label, delete/archive, delete temp, finalize (checksum, password, undisclosed, allowReplyAll; needs-approval handling), notify recipients, activity log |
| Recipients | add one, add many, get, update phone/SMS (country code enum), update role, remove |
| Files | create file id, upload (S3 presigned + proxy multipart), upload-complete, download (S3 presigned + proxy), file info, file history, delete, move |
| Directories (workspaces) | create, get, rename, delete, move, download from directory |
| Messages | add encrypted message, get + decrypt |
| Trusted devices | generate keypair, add public key, revoke, list package / recipient public keys, upload/get encrypted keycode, automatic keycode sync at finalize, workspace create, add-recipient |
| Contact groups | list user / org groups, create, delete, add/remove user, add/remove group on package |
| Dropzone | list / add / remove dropzone recipients (signed); anonymous dropzone upload (`/drop-zone/v2.0`, unsigned) |
| Links | build, parse, extract from text, refuse temp/deleted packages |

### 1.6 Phases

1. **Scaffold.**
   - Workspace, lints, flake, deny, taplo, CI (ubuntu + macOS + MSRV), AGENTS.md, README
     skeleton, licenses.
2. **Crypto + models, proven against reality.**
   - Keycode, checksum, segment encrypt/decrypt, message crypto, link parsing.
   - Interop fixtures produced by the official Python SDK and by Java (SHA-1 S2K).
   - **Spike:** one hand-written end-to-end send/receive against a real account, done
     early, to validate rpgp output against the server before building on it.
3. **Protocol + transport.**
   - Signer with fixed vectors, `Endpoint` trait, envelope decoding.
   - `ReqwestTransport` and `MockTransport`.
4. **Client core.**
   - User, packages, recipients, messages, finalize, links, trusted-device keycode sync,
     `send()`/`receive()` workflows.
5. **Transfer engine.**
   - S3 presigned path, proxy path, automatic fallback, concurrency, retries,
     cancellation, progress events, atomic file sinks.
6. **Rest of the surface.**
   - Workspaces and directories, contact groups, dropzone (signed and anonymous), org
     search, activity log, API-key generation with 2FA, recipient history, enterprise info.
7. **Second runtime + polish.**
   - `SwitchyTransport`, blocking facade, reference CLI, examples, rustdoc for every
     public item, live test suite.
   - Publish `0.1.0` once switchy is on crates.io and the git dependencies are swapped
     for version requirements.

### 1.7 Testing strategy

- **Unit:** crypto vectors, signer vectors, link parsing (property tests with `proptest`),
  envelope decoding of every captured response shape, and `PackageState` and enum
  leniency.
- **Interop:** decrypt segments and messages produced by the official Python, Java and JS
  SDKs. Have the official Python SDK decrypt our output (one-off script in `tools/`, with
  outputs checked into `fixtures/`).
- **Flows:** `MockTransport` scripts for full send/receive, including fault injection
  (S3 403 → proxy fallback, 429 backoff, partial URL batches, cancellation mid-segment).
  Assertions cover the exact paths, bodies and signatures sent.
- **Live (opt-in):** gated on `SENDSAFELY_LIVE=1` and the API env vars, marked
  `#[ignore]`. They create, upload, finalize, download, verify and delete packages, and
  run nightly in CI with repository secrets.

---

## Part 2 — `../sendsafely-tui` (CLI + TUI)

### 2.1 Workspace layout

Crates are named `sendsafely_tui_<snake>`, with a thin binary crate as in model-watch, trowser and
bdata.

```
sendsafely-tui/
├── Cargo.toml        # bmux_*, switchy_*, sendsafely: git branch = "master" (crates.io later)
│                     # optional dev scripts patch to local ../bmux, ../MoosicBox, ../sendsafely-rs
├── scripts/{bmux-dev.sh,sendsafely-dev.sh,check-workspace-dependencies.sh}
└── packages/
    ├── ssafe/            # bin crate `ssafe` — main() { sendsafely_tui_cli::run() } → ExitCode
    ├── cli/              # `sendsafely_tui_cli` — clap, dispatch, inline progress, --json output
    ├── config/           # `sendsafely_tui_config` — profiles via bmux_config_composition
    │   └── models/       # `sendsafely_tui_config_models`
    ├── secrets/          # `sendsafely_tui_secrets` — SecretStore trait: keyring + sshenv_vault backends
    ├── engine/           # `sendsafely_tui_engine` — app services shared by CLI and TUI
    ├── theme/            # `sendsafely_tui_theme` — palettes → ComponentTheme, semantic styles
    └── tui/              # `sendsafely_tui_tui` — App state machine, screens, render, program loop
```

**`sendsafely_tui_config`**
- `~/.config/sendsafely/config.toml`, with kebab-case keys.
- Profiles: name, host, email, secret-store backend, default life, default recipients
  (e.g. self), theme, concurrency, download dir.
- Env overrides: `SENDSAFELY_PROFILE`, `SENDSAFELY_CONFIG`, `SENDSAFELY_CONFIG_DIR`.

**`sendsafely_tui_secrets`**
- `SecretStore` trait with `get/set/delete(profile, SecretKind)`.
  `SecretKind` covers `ApiKey`, `ApiSecret` and `DevicePrivateKey`.
- Backends:
  - `keyring` (macOS Keychain, Secret Service, Windows Credential Manager)
  - `sshenv_vault` (age/ssh-key encrypted)
  - `env` (read-only, for CI)
- Chosen per profile.

**`sendsafely_tui_engine`**
- Owns the `sendsafely::Client<SwitchyTransport>` for the active profile and runs on
  switchy's native executor, the same one bmux uses.
- Services:
  - Package list cache with background refresh.
  - A transfer queue (many concurrent uploads and downloads, each with progress, cancel
    and retry).
  - Compose drafts persisted locally (no secrets).
  - Self-drop helpers (`pop`).
  - Directory zipping before upload.
  - Clipboard (OSC 52 via `bmux_clipboard`).
- Emits `EngineEvent`s over a channel; the CLI and TUI both consume it. The TUI never
  awaits network work directly.

**`sendsafely_tui_cli`** (binary `ssafe`)
- `ssafe` with no arguments opens the TUI.
- Subcommands:
  - `send [FILES/DIRS]... -r EMAIL... -m MSG|--message-file F --life N --sms EMAIL=+1...`
  - `pop`, `ls [--sent|--received|--archived] [--json]`, `get <id|link>`,
    `read <id|link>`, `archive <id>`, `link <id>`
  - `login` (API key, or email/password with 2FA), `keygen`
  - `profile list|add|use|rm`, `workspace …`, `contacts …`
- Partial-ID matching is done properly (prefix match on unique IDs, `@N` = Nth most
  recent), fixing the Java bugs.
- Progress renders through `bmux_tui::inline_output`: colored multi-bar transfers in the
  normal scrollback, no alt screen. `--json` emits NDJSON events, `--quiet` emits only the
  link.

### 2.2 TUI design

Goals: polished and colorful but calm, discoverable for newcomers, fast for power users.

**Shell layout (≥120 columns)**
```
╭─ ◆ SendSafely ─────────────────────── work · acme.sendsafely.com ── ● synced 12s ─╮
│  Inbox 3   Sent 48   Drafts 2   Workspaces   Contacts   Archive   ⇅ Transfers 2     │
├──────────────────────────────────────────┬─────────────────────────────────────────┤
│ ● Q3 financials       jane@acme   2h  3▣ │ Q3 financials            ACTIVE   ▣ 3   │
│ ○ Contract redlines   bob@corp    1d  1▣ │ From jane@acme.com · expires in 5 days  │
│ ○ (secure message)    ops@acme    3d  ✉  │ ▰▰▰▰▰▰▰▰▱▱▱▱  life 9/14 days            │
│   …                                      │ Recipients  [me ✓ viewed] [cfo ◷]       │
│                                          │ Files                                   │
│                                          │   report.pdf      4.2 MB   ⤓            │
│                                          │   numbers.xlsx    880 KB   ⤓            │
│                                          │ Message  ▸ "Numbers attached, please…"  │
├──────────────────────────────────────────┴─────────────────────────────────────────┤
│ ⤒ report.pdf  ▰▰▰▰▰▰▰▱▱▱ 68%  4.1 MB/s ⁘▁▂▅▇▆   ⤓ deck.key ▰▰▱▱▱▱ 22%            │
│ ↑↓ move  ⏎ open  n new  d download  a archive  / filter  ^K commands  ? help        │
╰────────────────────────────────────────────────────────────────────────────────────╯
```

- The details pane docks right at ≥ 110 columns and becomes a full-screen drill-in on
  narrow terminals (bmux `Breakpoints`/`Responsive`).
- Mouse is fully supported (click, wheel, drag panel dividers via `panel-group`) and the
  keyboard is complete.

**Screens and flows**
1. **Onboarding wizard** (`stepper`):
   1. Host
   2. Auth: API key, or email/password → 2FA code
   3. Trusted device: generate a keypair and register it
   4. Secret store: Keychain or sshenv vault
   5. Theme preview
2. **Inbox / Sent / Archive:**
   - `table` with sortable columns, colored state `badge`s, unread dots, a file-count
     glyph, relative times.
   - `/` fuzzy filter; `virtual-list`/`uniform-list` for large histories.
3. **Package detail:**
   - Recipients with confirmation status, phone numbers and approval state.
   - File list with per-file download.
   - Decrypted message in a `text-view`.
   - Life progress bar and activity log (`disclosure`).
4. **Compose wizard** (stepper: Files → Recipients → Message → Options → Review):
   - **Files:** built-in file browser (`tree-view` + `std::fs`, multi-select, size totals,
     hidden-file toggle). Paste or drop paths with bracketed paste. Directories are
     auto-zipped, shown as a chip.
   - **Recipients:** `completion` drawing on contact groups, recipient history and self.
     Each recipient is a colored chip. Per-recipient SMS number with a country
     `select-dropdown`.
   - **Message:** multi-line `text-input` with a character count.
   - **Options:** life (days), undisclosed recipients, allow reply-all, password.
   - **Review & Send:** summary `card`, then live progress, then a success screen showing
     the secure link with copy (OSC 52) and an optional QR code drawn in braille on
     `canvas`.
5. **Transfers:**
   - One row per transfer: `progress-bar`, throughput `sparkline`, ETA, segment map
     (S3/proxy, retries).
   - Cancel, retry, open containing folder.
6. **Workspaces:**
   - Directory `tree-view` with file table, upload into a folder, rename/move/delete,
     member roles, activity log.
7. **Contacts:** user and org contact groups, membership editing, dropzone recipients.
8. **Command palette** (`Ctrl-K`, `picker-frame` + `text-input` + list):
   - Fuzzy access to every action, profile switching, theme switching, "open link…".
9. **Help** (`?`): grouped keymap generated from the same keymap table that drives the
   `key-hint-bar`, so the two never drift apart.
10. **Paste-a-link anywhere:** pasting a SendSafely secure link while the app has focus
    opens that package.

**Feedback:** `toast-stack` for success/warning/error, `spinner`s for in-flight requests,
and `empty-state`s with a call to action, e.g. "No packages yet — press n to send one".

**Theme system (`sendsafely_tui_theme`)**
- Built on `ComponentTheme::derive(ComponentThemeSeed{…})`. OKLab mixing keeps text at
  ≥4.5:1 contrast and muted text at 3:1. Focus is never signalled by color alone.
- Built-in themes:
  - **Vault** (default; deep navy with a SendSafely-blue → teal accent gradient)
  - **Midnight**
  - **Aurora** (purple → cyan)
  - **Paper** (light)
  - **Terminal** (inherits the terminal palette)
  - Users can define custom seeds in config.
- Semantic roles beyond the component theme: package states (active = green,
  expiring soon = amber, expired = muted, needs approval = violet), transfer direction
  (upload = accent, download = info), and encryption-status glyphs.
- Chrome: rounded borders; the focused pane gets a gradient border (`Border::gradient`);
  the header wordmark uses `gradient_line`; ANSI-256/16 fallback via `bmux_color::ansi`.

**Architecture** (the bdata/bclean pattern on the current bmux runtime)
- `App` implements `bmux_tui_runtime::Program`.
- Engine work runs as `Command::replace/start_if_idle` (keyed, so stale results are
  dropped). Transfer progress arrives as a `Subscription` with `send_latest` coalescing.
  A keyed timer drives refresh and the relative-time tick.
- Run under `switchy_async` native (`#[switchy_async::main(flavor = "current_thread")]`),
  never Tokio. bclean's Tokio `block_on` pattern is stale against current bmux.
- Focus and pointer routing go through `InteractionRouter`. Modals use focus scopes.
  Secrets are entered via `TextInputPolicy::secret_field()` /
  `TerminalInput::start_private`.
- `render.rs` is pure, taking `&mut App` and `PaintCx`. A headless `render_to_text`
  supports snapshot tests.
- bmux crates used:
  - `bmux_tui` (`terminal-io`)
  - `bmux_tui_runtime` (`default-features = false`, `terminal-io`, `testing` in dev)
  - `bmux_tui_components` features: table, uniform-list, virtual-list, tree-view,
    tab-bar, pane, panel-group, modal-frame, dialog, picker-frame, toast-stack,
    progress-bar, spinner, sparkline, badge, stepper, card, labeled-details, empty-state,
    text-input, text-input-box, form, form-field, checkbox, select-dropdown, completion,
    button, action-row, key-hint-bar, status-bar, breadcrumbs, disclosure, text-view,
    canvas, scroll-view
  - `bmux_keyboard`, `bmux_color`, `bmux_clipboard`, `bmux_config_composition`
  - Avoided: `bmux_markdown` (pulls in wasmtime), `bmux_keybind`, `bmux_appearance`.

**Upstream rule:** missing generic pieces (file picker, help overlay, command palette,
chip input, QR rendering) get built upstream in bmux `tui-components` when they're
generic, not hacked locally. Never commit in upstream repos without asking.

### 2.3 Testing

- `ProgramHarness` (manual clock) drives scripted flows: onboarding, compose → send with
  a fake engine, transfer cancel, palette.
- Frames are snapshotted with insta (`FrameView::text()`) at 80×24, 120×40 and 200×60.
- Style assertions (`style_at`) catch theme regressions, plus a contrast check over every
  built-in theme.
- The engine is tested against `sendsafely`'s `MockTransport`, and the secret store
  against an in-memory backend.

### 2.4 Phases

1. Scaffold: git-master dependencies for bmux, switchy and sendsafely, plus the switchy
   `[patch]` unification block; flake; CI. CI needs no sibling checkouts.
2. Config, profiles and secret stores (keyring + sshenv vault). `ssafe login`,
   `ssafe profile`.
3. Engine and CLI subcommands with inline progress and `--json`, including the self-drop
   `send`/`pop`. This is the first usable milestone.
4. TUI shell: theme system, header/tabs/status, Inbox/Sent/Archive, package detail,
   help, toasts.
5. Compose wizard, file browser, transfers view, onboarding wizard, link paste.
6. Workspaces, contacts and dropzone, command palette, QR, theme picker, responsive
   polish.
7. Distribution: release workflow (macOS/Linux/Windows archives via `cross`, like
   sshenv), then Homebrew tap or npm wrapper later.

---

## Risks and open items

| Risk | Mitigation |
|---|---|
| rpgp output not accepted by the server or the web UI | Phase-2 live spike plus Python-SDK interop before building further |
| Parallel S3 part uploads not officially supported | Default concurrency of 3, verified live; fall back to 1 if the server rejects out-of-order parts |
| Server date formats undocumented | Lenient parsing; keep raw strings |
| Endpoint drift across SDK versions (trailing slashes, `fileId` vs `message`) | Encode per-endpoint in `protocol`; capture real responses as fixtures |

Decisions:
- Frontend binary: `ssafe`. Crate prefix: `sendsafely_tui_*`.
- OAuth bearer auth is in SDK v1.
- Live tests: the user provides `SENDSAFELY_HOST`, `SENDSAFELY_API_KEY` and
  `SENDSAFELY_API_SECRET` through env or a gitignored `.env` (loaded with
  `dotenv_if_exists` in `.envrc`). Tests are `#[ignore]` and gated on `SENDSAFELY_LIVE=1`.
  Nightly CI uses repository secrets.

---

## Implementation status (2026-12-02)

**sendsafely-rs:** every crate in 1.2 is implemented, covering the full API surface
in 1.5. 67 tests pass: crypto vectors cross-checked with Python and GnuPG,
end-to-end send and receive against an in-memory fake server, and proptest link
round trips. Clippy (pedantic + nursery), fmt, taplo, machete, the dependency
policy, and cargo-deny are clean.

Deviations from the plan:
- The client exposes flat methods (`client.add_recipient(..)`) instead of grouped
  sub-API handles, which keeps lifetimes simple for UI callers.
- cargo-deny ignores three advisories that come in transitively through `pgp`
  0.21, with written justifications. Revisit when bumping `pgp`.
- The live suite (`packages/client/tests/live.rs`) is written but has **not been
  run yet**, because it needs real credentials. Run it before relying on S3
  multi-part ordering, proxy fallback, and date formats.

**sendsafely-tui:** all crates in 2.1 are implemented. The `ssafe` binary is
smoke-tested in a real pseudo-terminal (renders, takes input, restores the
terminal).

Deviations from the plan:
- Config uses `toml` + `dirs` directly instead of `bmux_config_composition`.
- The TUI draws its own panels, gradient progress bars, sparklines, and inputs on
  bmux `PaintCx`, and uses bmux `UniformList` plus the runtime, terminal I/O, and
  clipboard. This gives tighter visual control than the stock components.
- `sendsafely` is a path dependency on `../sendsafely-rs` until that repo is
  pushed.
- Not yet in the TUI, though the SDK supports them: workspace directory browsing
  (the Workspaces tab lists workspaces only), contact-group and Dropzone
  management screens, the QR code, and the onboarding wizard's password/2FA path
  (the CLI's `ssafe login --password` covers it).

### Update: OAuth browser sign-in

- SendSafely publishes OAuth 2.1 metadata at `https://oauth.sendsafely.com`:
  authorization code + PKCE (S256), rotating refresh tokens, revocation,
  resource indicators, and Client ID Metadata Documents (no client
  registration needed). The official JS SDK marks bearer auth as "not
  available for use yet", and each organization must enable `ALLOW_OAUTH_AS`.
- Added the `sendsafely_oauth` crate and a self-refreshing `OAuthSession` in
  the client. The default client ID is `docs/oauth/ssafe.json`, which needs
  GitHub Pages enabled for this repo.
- There is no public way to mint an API key from an OAuth token. Trusted-device
  operations are attempted under OAuth (the JS SDK blocks them client-side; the
  server's stance is unverified). When they are refused, ssafe mints a key via
  password + 2FA as a one-time step.
- The real fix is server-side: a device scope (or OAuth-eligible
  `/public-key/` and `/link/` endpoints) on SendSafely's server.

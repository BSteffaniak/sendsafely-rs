#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! `sendsafely`: a small reference CLI for the SendSafely Rust SDK.
//!
//! Credentials come from flags or the environment
//! (`SENDSAFELY_HOST`, `SENDSAFELY_API_KEY`, `SENDSAFELY_API_SECRET`).
//! For profiles, keychain storage, and a full TUI, see `ssafe`
//! (sendsafely-tui).

use std::io::{self, BufRead as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use clap::{Args, Parser, Subcommand};
use sendsafely::{
    Client, DeviceKeyPair, DownloadOptions, FileSink, FinalizeOptions, GenerateKeyOutcome,
    PackageListKind, ReqwestClient, SecureLink, SendEvent, SendRequest, TransferEvent, UploadMode,
};

#[derive(Debug, Parser)]
#[command(
    name = "sendsafely",
    version,
    about = "Send and receive files with SendSafely"
)]
struct Cli {
    #[command(flatten)]
    auth: Auth,
    /// Increase log verbosity (-v, -vv).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct Auth {
    /// SendSafely host, e.g. `https://acme.sendsafely.com`.
    #[arg(
        long,
        env = "SENDSAFELY_HOST",
        global = true,
        default_value = "https://app.sendsafely.com"
    )]
    host: String,
    /// API key.
    #[arg(
        long,
        env = "SENDSAFELY_API_KEY",
        global = true,
        hide_env_values = true
    )]
    api_key: Option<String>,
    /// API secret.
    #[arg(
        long,
        env = "SENDSAFELY_API_SECRET",
        global = true,
        hide_env_values = true
    )]
    api_secret: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the authenticated account.
    Whoami,
    /// Send files and/or a message.
    Send(SendArgs),
    /// Download a package from its secure link.
    Receive {
        /// The secure link (quote it: it contains `#`).
        link: String,
        /// Output directory.
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
    /// List packages.
    Ls {
        /// Received packages instead of sent.
        #[arg(long, conflicts_with = "archived")]
        received: bool,
        /// Archived packages.
        #[arg(long)]
        archived: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show package details.
    Info {
        /// Package ID or package code.
        package: String,
    },
    /// Archive (delete) a package.
    Archive {
        /// Package ID.
        package: String,
    },
    /// Trusted-device keys.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Generate an API key from your email and password
    /// (password read from `SENDSAFELY_PASSWORD` or stdin).
    GenerateApiKey {
        /// Account email.
        #[arg(long)]
        email: String,
        /// Description for the key.
        #[arg(long, default_value = "sendsafely-rust CLI")]
        description: String,
    },
}

#[derive(Debug, Args)]
struct SendArgs {
    /// Files to send.
    files: Vec<PathBuf>,
    /// Recipient email (repeatable).
    #[arg(short, long = "recipient", required = true)]
    recipients: Vec<String>,
    /// Secure message.
    #[arg(short, long, conflicts_with = "message_file")]
    message: Option<String>,
    /// Read the secure message from a file.
    #[arg(long)]
    message_file: Option<PathBuf>,
    /// Package lifetime in days.
    #[arg(long)]
    life: Option<u32>,
    /// Require SMS verification: EMAIL=PHONE (repeatable; prefix + for international).
    #[arg(long, value_name = "EMAIL=PHONE")]
    sms: Vec<String>,
    /// Have SendSafely email recipients the link (sends the keycode to the server).
    #[arg(long)]
    notify: bool,
    /// Upload through the SendSafely proxy instead of S3.
    #[arg(long)]
    proxy: bool,
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Generate and register a trusted-device key; writes the private key to a file.
    Generate {
        /// Description shown in SendSafely.
        #[arg(long, default_value = "sendsafely-rust CLI")]
        description: String,
        /// Where to write the armored private key (mode 0600).
        #[arg(long)]
        out: PathBuf,
    },
    /// Revoke a trusted-device key.
    Revoke {
        /// Public key ID.
        id: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };
    let _ = pretty_env_logger::formatted_builder()
        .parse_filters(&std::env::var("RUST_LOG").unwrap_or_else(|_| level.to_owned()))
        .try_init();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn client(auth: &Auth, host_override: Option<String>, proxy: bool) -> Result<ReqwestClient> {
    let (Some(key), Some(secret)) = (&auth.api_key, &auth.api_secret) else {
        bail!("API credentials required: set SENDSAFELY_API_KEY and SENDSAFELY_API_SECRET");
    };
    Ok(
        Client::builder(host_override.unwrap_or_else(|| auth.host.clone()))
            .api_key(key, secret)
            .configure(|c| {
                c.client_version =
                    Some(concat!("sendsafely-cli/", env!("CARGO_PKG_VERSION")).to_owned());
                if proxy {
                    c.upload_mode = UploadMode::Proxy;
                }
            })
            .build_reqwest()?,
    )
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Whoami => {
            let c = client(&cli.auth, None, false)?;
            let user = c.user_info().await?;
            println!("{} <{}>", user.display_name(), user.email);
            println!("host: {}", c.host());
        }
        Command::Send(args) => send(&cli.auth, args).await?,
        Command::Receive { link, output } => {
            let link = SecureLink::parse(&link).context("invalid secure link")?;
            let c = client(&cli.auth, Some(link.host()), false)?;
            let package = c.open_link(&link).await?;
            std::fs::create_dir_all(&output)?;
            for file in &package.package().files {
                let mut sink = FileSink::in_directory(&output, &file.file_name)?;
                let name = file.file_name.clone();
                let options = DownloadOptions {
                    progress: Some(Arc::new(move |e: &TransferEvent| progress_line(&name, e))),
                    ..DownloadOptions::default()
                };
                c.download_file(&package, &file.file_id, &mut sink, &options)
                    .await?;
                eprintln!();
                println!("{}", sink.destination().display());
            }
            if let Some(message) = c.read_message(&package).await? {
                println!("\n--- message ---\n{message}");
            }
        }
        Command::Ls {
            received,
            archived,
            json,
        } => {
            let kind = if received {
                PackageListKind::Received
            } else if archived {
                PackageListKind::Archived
            } else {
                PackageListKind::Sent
            };
            let packages = client(&cli.auth, None, false)?.all_packages(kind).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&packages)?);
            } else {
                for p in packages {
                    let who = if p.package_sender.is_empty() {
                        p.recipients.join(", ")
                    } else {
                        p.package_sender.clone()
                    };
                    println!(
                        "{:<12} {:<18} {:<30} {}",
                        p.package_id,
                        p.effective_state().label(),
                        truncate(&who, 30),
                        truncate(&p.file_names().join(", "), 60)
                    );
                }
            }
        }
        Command::Info { package } => {
            let info = client(&cli.auth, None, false)?
                .package_info(&package)
                .await?;
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Command::Archive { package } => {
            client(&cli.auth, None, false)?
                .delete_package(&package.as_str().into())
                .await?;
            println!("archived {package}");
        }
        Command::Keys(KeysCommand::Generate { description, out }) => {
            let c = client(&cli.auth, None, false)?;
            eprintln!("generating RSA-2048 key pair…");
            let keypair = tokio::task::spawn_blocking(DeviceKeyPair::generate).await??;
            write_private(&out, keypair.expose_private_armored())?;
            let device = c.register_existing_device(keypair, &description).await?;
            println!(
                "registered key {} (private key: {})",
                device.info.id,
                out.display()
            );
        }
        Command::Keys(KeysCommand::Revoke { id }) => {
            client(&cli.auth, None, false)?
                .revoke_device(&id.as_str().into())
                .await?;
            println!("revoked {id}");
        }
        Command::GenerateApiKey { email, description } => {
            generate_api_key(&cli.auth.host, &email, &description).await?;
        }
    }
    Ok(())
}

async fn generate_api_key(host: &str, email: &str, description: &str) -> Result<()> {
    let c = Client::builder(host).build_reqwest()?;
    let password = read_secret("Password: ", "SENDSAFELY_PASSWORD")?;
    let generated = match c.generate_api_key(email, &password, description).await? {
        GenerateKeyOutcome::Generated(k) => k,
        GenerateKeyOutcome::TwoFactorRequired { validation_token } => {
            let code = read_secret("SMS code: ", "SENDSAFELY_SMS_CODE")?;
            match c
                .complete_two_factor(&validation_token, &code, description)
                .await?
            {
                GenerateKeyOutcome::Generated(k) => k,
                GenerateKeyOutcome::TwoFactorRequired { .. } => {
                    bail!("two-factor verification failed")
                }
            }
        }
    };
    println!("SENDSAFELY_API_KEY={}", generated.api_key);
    println!("SENDSAFELY_API_SECRET={}", generated.api_secret.as_str());
    Ok(())
}

async fn send(auth: &Auth, args: SendArgs) -> Result<()> {
    let c = client(auth, None, args.proxy)?;
    let mut request = SendRequest::new();
    let names: Vec<String> = args
        .files
        .iter()
        .map(|p| {
            p.file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
        })
        .collect();
    for path in &args.files {
        request = request
            .file(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
    }
    for email in args.recipients {
        request = request.recipient(email);
    }
    if let Some(message) = args.message {
        request = request.message(message);
    } else if let Some(path) = args.message_file {
        request = request.message(std::fs::read_to_string(path)?);
    }
    if let Some(life) = args.life {
        request = request.life(life);
    }
    for spec in args.sms {
        let (email, phone) = spec
            .split_once('=')
            .with_context(|| format!("--sms expects EMAIL=PHONE, got {spec:?}"))?;
        request = request.sms(email, phone, "US");
    }
    request.finalize = FinalizeOptions {
        notify_recipients: args.notify,
        ..FinalizeOptions::default()
    };
    request = request.on_progress(move |event| match event {
        SendEvent::File { index, event } => {
            progress_line(names.get(*index).map_or("file", String::as_str), event);
            if matches!(event, TransferEvent::Completed { .. }) {
                eprintln!();
            }
        }
        SendEvent::Finalizing => eprintln!("finalizing…"),
        _ => {}
    });
    let outcome = c.send(request).await?;
    if outcome.needs_approval {
        eprintln!(
            "package awaits approval by: {}",
            outcome.approvers.join(", ")
        );
    }
    println!("{}", outcome.link.expose_url());
    Ok(())
}

fn progress_line(name: &str, event: &TransferEvent) {
    if let TransferEvent::Progress {
        bytes_done,
        total_bytes,
        ..
    } = event
    {
        let pct = if *total_bytes == 0 {
            100
        } else {
            bytes_done.saturating_mul(100) / total_bytes
        };
        eprint!("\r{name}: {pct:>3}% ({bytes_done}/{total_bytes} bytes)");
        let _ = io::stderr().flush();
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn read_secret(prompt: &str, env: &str) -> Result<String> {
    if let Ok(value) = std::env::var(env) {
        return Ok(value);
    }
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    Ok(())
}

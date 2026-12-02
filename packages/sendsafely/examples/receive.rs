//! Download every file in a package from its secure link.
//!
//! ```sh
//! cargo run -p sendsafely --example receive -- 'https://acme.sendsafely.com/receive/?...#keyCode=...'
//! ```

use std::env;

use sendsafely::{Client, DownloadOptions, FileSink, SecureLink};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let link = SecureLink::parse(&env::args().nth(1).ok_or("usage: receive <link>")?)?;
    let client = Client::builder(link.host())
        .api_key(
            env::var("SENDSAFELY_API_KEY")?,
            env::var("SENDSAFELY_API_SECRET")?,
        )
        .build_reqwest()?;

    let package = client.open_link(&link).await?;
    for file in &package.package().files {
        let mut sink = FileSink::in_directory(".", &file.file_name)?;
        let bytes = client
            .download_file(
                &package,
                &file.file_id,
                &mut sink,
                &DownloadOptions::default(),
            )
            .await?;
        println!("{} ({bytes} bytes)", sink.destination().display());
    }
    if let Some(message) = client.read_message(&package).await? {
        println!("\n{message}");
    }
    Ok(())
}

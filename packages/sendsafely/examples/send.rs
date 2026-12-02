//! Send files securely.
//!
//! ```sh
//! export SENDSAFELY_HOST=https://acme.sendsafely.com
//! export SENDSAFELY_API_KEY=... SENDSAFELY_API_SECRET=...
//! cargo run -p sendsafely --example send -- recipient@example.com file1.pdf file2.zip
//! ```

use std::env;

use sendsafely::{Client, SendEvent, SendRequest, TransferEvent};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let recipient = args.next().ok_or("usage: send <recipient> <file>...")?;
    let client = Client::builder(env::var("SENDSAFELY_HOST")?)
        .api_key(
            env::var("SENDSAFELY_API_KEY")?,
            env::var("SENDSAFELY_API_SECRET")?,
        )
        .build_reqwest()?;

    let mut request = SendRequest::new()
        .recipient(recipient)
        .on_progress(|event| {
            if let SendEvent::File {
                index,
                event:
                    TransferEvent::Progress {
                        bytes_done,
                        total_bytes,
                        ..
                    },
            } = event
            {
                eprintln!("file {index}: {bytes_done}/{total_bytes} bytes");
            }
        });
    for path in args {
        request = request.file(path)?;
    }

    let outcome = client.send(request).await?;
    println!("{}", outcome.link.expose_url());
    Ok(())
}

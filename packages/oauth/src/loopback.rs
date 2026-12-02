//! A loopback redirect listener for native apps (RFC 8252 §7.3).
//!
//! Binds `127.0.0.1` on an OS-chosen port, waits for the browser's single
//! redirect request, answers with a small "you can close this tab" page,
//! and returns the query parameters. Blocking std I/O keeps this
//! runtime-agnostic; run it on a blocking thread.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use crate::{OAuthError, RedirectParams};

/// The callback path.
pub const CALLBACK_PATH: &str = "/callback";

/// A bound loopback listener.
#[derive(Debug)]
pub struct LoopbackListener {
    listener: TcpListener,
    port: u16,
}

impl LoopbackListener {
    /// Bind `127.0.0.1:0` (any free port).
    ///
    /// # Errors
    ///
    /// * [`OAuthError::Io`] if no port can be bound
    pub fn bind() -> Result<Self, OAuthError> {
        Self::bind_port(0)
    }

    /// Bind a specific port (0 = any).
    ///
    /// # Errors
    ///
    /// * [`OAuthError::Io`] if the port cannot be bound
    pub fn bind_port(port: u16) -> Result<Self, OAuthError> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        Ok(Self { listener, port })
    }

    /// The redirect URI to register in the authorization request.
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{CALLBACK_PATH}", self.port)
    }

    /// Wait for the redirect (ignoring stray requests such as favicons).
    ///
    /// # Errors
    ///
    /// * [`OAuthError::Timeout`] if the browser never returns
    /// * [`OAuthError::Io`] on socket errors
    pub fn wait(self, timeout: Duration) -> Result<RedirectParams, OAuthError> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(params) = handle(stream)? {
                        return Ok(params);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(OAuthError::Timeout);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn handle(stream: TcpStream) -> Result<Option<RedirectParams>, OAuthError> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    reader.read_line(&mut first)?;
    // Drain headers.
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        line.clear();
    }
    let target = first.split_whitespace().nth(1).unwrap_or("/");
    let mut stream = stream;
    if !target.starts_with(CALLBACK_PATH) {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return Ok(None);
    }
    let params = RedirectParams::parse(target.split_once('?').map_or("", |(_, q)| q));
    let (title, body) = if params.error.is_some() {
        (
            "Sign-in cancelled",
            "You can close this tab and return to your terminal.",
        )
    } else {
        (
            "Signed in to SendSafely",
            "You can close this tab and return to your terminal.",
        )
    };
    let html = page(title, body);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(response.as_bytes());
    Ok(Some(params))
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=utf-8><title>{title}</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#0b1220;color:#e2e8f0;display:grid;\
         place-items:center;height:100vh;margin:0}}main{{text-align:center}}h1{{font-weight:600;\
         background:linear-gradient(90deg,#3b82f6,#2dd4bf);-webkit-background-clip:text;color:transparent}}\
         p{{color:#8b98b0}}</style></head><body><main><h1>◆ {title}</h1><p>{body}</p></main></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn receives_redirect_and_ignores_favicon() {
        let listener = LoopbackListener::bind().unwrap();
        let uri = listener.redirect_uri();
        let port: u16 = uri
            .split(':')
            .nth(2)
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let browser = std::thread::spawn(move || {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(b"GET /callback?code=C&state=S HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            r
        });
        let params = listener.wait(Duration::from_secs(5)).unwrap();
        assert_eq!(params.code.as_deref(), Some("C"));
        assert_eq!(params.state.as_deref(), Some("S"));
        assert!(browser.join().unwrap().contains("Signed in to SendSafely"));
    }

    #[test]
    fn times_out() {
        let listener = LoopbackListener::bind().unwrap();
        assert!(matches!(
            listener.wait(Duration::from_millis(100)),
            Err(OAuthError::Timeout)
        ));
    }
}

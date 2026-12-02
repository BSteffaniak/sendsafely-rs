//! Download sinks.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Where decrypted plaintext is written, in order.
pub trait DownloadSink: Send {
    /// Append decrypted bytes.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if writing fails
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Called once after the last segment.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if finalizing fails
    fn finish(&mut self) -> io::Result<()>;

    /// Called if the transfer fails or is abandoned.
    fn abort(&mut self) {}
}

/// Collects plaintext in memory.
#[derive(Debug, Default, Clone)]
pub struct VecSink {
    data: Vec<u8>,
}

impl VecSink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The collected bytes.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }

    /// The collected bytes so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }
}

impl DownloadSink for VecSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes to a temporary file next to the destination and atomically
/// renames it into place on success. Partial downloads never appear under
/// the final name.
#[derive(Debug)]
pub struct FileSink {
    destination: PathBuf,
    temp: PathBuf,
    file: Option<File>,
    done: bool,
}

impl FileSink {
    /// Create a sink for `destination`.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if the temporary file cannot be created
    pub fn create(destination: impl AsRef<Path>) -> io::Result<Self> {
        let destination = destination.as_ref().to_path_buf();
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let file_name = destination
            .file_name()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "destination has no file name")
            })?
            .to_string_lossy()
            .into_owned();
        let temp = parent.join(format!(".{file_name}.sendsafely-partial"));
        let file = File::create(&temp)?;
        Ok(Self {
            destination,
            temp,
            file: Some(file),
            done: false,
        })
    }

    /// Create a sink in `directory` for a server-supplied file name, which is
    /// sanitized (path separators and reserved characters replaced) and made
    /// unique (`name (1).ext`) if a file already exists.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if the temporary file cannot be created
    pub fn in_directory(directory: impl AsRef<Path>, file_name: &str) -> io::Result<Self> {
        Self::create(unique_path(
            directory.as_ref(),
            &sanitize_file_name(file_name),
        ))
    }

    /// The final destination path.
    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }
}

impl DownloadSink for FileSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("sink already finished"))?
            .write_all(bytes)
    }

    fn finish(&mut self) -> io::Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush()?;
            file.sync_all()?;
        }
        fs::rename(&self.temp, &self.destination)?;
        self.done = true;
        Ok(())
    }

    fn abort(&mut self) {
        self.file = None;
        let _ = fs::remove_file(&self.temp);
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        if !self.done {
            self.abort();
        }
    }
}

/// Make a server-supplied file name safe for the local file system.
#[must_use]
pub fn sanitize_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "download".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn unique_path(directory: &Path, name: &str) -> PathBuf {
    let candidate = directory.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    (1..10_000)
        .map(|n| directory.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_sink_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        {
            let mut sink = FileSink::create(&dest).unwrap();
            sink.write(b"partial").unwrap();
            assert!(!dest.exists());
            // dropped without finish: temp removed
        }
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let mut sink = FileSink::create(&dest).unwrap();
        sink.write(b"hello").unwrap();
        sink.finish().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello");
    }

    #[test]
    fn sanitize_and_unique() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize_file_name("a:b?.txt"), "a_b_.txt");
        assert_eq!(sanitize_file_name("..."), "download");
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("r.pdf"), b"x").unwrap();
        let sink = FileSink::in_directory(dir.path(), "r.pdf").unwrap();
        assert_eq!(sink.destination(), dir.path().join("r (1).pdf"));
    }
}

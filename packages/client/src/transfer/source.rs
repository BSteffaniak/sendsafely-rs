//! Upload sources.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// Plaintext to upload, readable at arbitrary offsets.
pub trait UploadSource: Send + Sync {
    /// The file name reported to SendSafely.
    fn name(&self) -> &str;

    /// Total size in bytes.
    fn len(&self) -> u64;

    /// Whether the source is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read exactly `len` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if the read fails or the source is shorter than expected
    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>>;
}

/// A file on disk.
#[derive(Debug)]
pub struct FileSource {
    name: String,
    len: u64,
    file: Mutex<File>,
}

impl FileSource {
    /// Open a file; its name is the path's file name.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if the file cannot be opened or is not a regular file
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        Self::open_named(path, name)
    }

    /// Open a file and report it under a different name.
    ///
    /// # Errors
    ///
    /// * [`io::Error`] if the file cannot be opened or is not a regular file
    pub fn open_named(path: impl AsRef<Path>, name: impl Into<String>) -> io::Result<Self> {
        let file = File::open(path.as_ref())?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Ok(Self {
            name: name.into(),
            len: meta.len(),
            file: Mutex::new(file),
        })
    }
}

impl UploadSource for FileSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        drop(file);
        Ok(buf)
    }
}

/// In-memory bytes.
#[derive(Debug, Clone)]
pub struct BytesSource {
    name: String,
    data: Vec<u8>,
}

impl BytesSource {
    /// Wrap bytes under a file name.
    #[must_use]
    pub fn new(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
        }
    }
}

impl UploadSource for BytesSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset too large"))?;
        let end = start
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "read past end"))?;
        Ok(self.data[start..end].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn file_source_reads_ranges() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"0123456789").unwrap();
        let src = FileSource::open_named(tmp.path(), "digits.txt").unwrap();
        assert_eq!(src.len(), 10);
        assert_eq!(src.name(), "digits.txt");
        assert_eq!(src.read_at(3, 4).unwrap(), b"3456");
        assert!(src.read_at(8, 4).is_err());
    }

    #[test]
    fn bytes_source_bounds() {
        let src = BytesSource::new("b", b"abc".to_vec());
        assert_eq!(src.read_at(1, 2).unwrap(), b"bc");
        assert!(src.read_at(2, 2).is_err());
    }
}

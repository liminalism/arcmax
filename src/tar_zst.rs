use std::io;
use std::path::Path;

use crate::error::Result;

#[cfg(feature = "tar-zst")]
struct OwnedZstdReader<R: io::Read> {
    session: mzstd::DecoderSessionOwned,
    source: R,
    buf: Vec<u8>,
    cursor: usize,
    filled: usize,
    eof: bool,
    pending_error: Option<io::Error>,
    failed: bool,
}

#[cfg(feature = "tar-zst")]
impl<R: io::Read> OwnedZstdReader<R> {
    fn new(source: R) -> Self {
        Self {
            session: mzstd::Decompressor::default().into_session(),
            source,
            buf: vec![0u8; 8192],
            cursor: 0,
            filled: 0,
            eof: false,
            pending_error: None,
            failed: false,
        }
    }
}

#[cfg(feature = "tar-zst")]
impl<R: io::Read> io::Read for OwnedZstdReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        use mzstd::{DecodeError, DecodeOperation, DecoderStatus};

        if output.is_empty() {
            return Ok(0);
        }
        if let Some(err) = self.pending_error.take() {
            return Err(err);
        }
        if self.failed {
            return Err(DecodeError::InvalidState.into());
        }

        loop {
            let op = if self.eof {
                DecodeOperation::Finish
            } else {
                DecodeOperation::Process
            };
            match self
                .session
                .process(&self.buf[self.cursor..self.filled], output, op)
            {
                Ok(progress) => {
                    self.cursor += progress.consumed;
                    if progress.produced != 0 || progress.status == DecoderStatus::Finished {
                        return Ok(progress.produced);
                    }
                }
                Err(failure) => {
                    self.cursor += failure.consumed;
                    self.failed = true;
                    let error = io::Error::from(failure.error);
                    if failure.produced == 0 {
                        return Err(error);
                    }
                    self.pending_error = Some(error);
                    return Ok(failure.produced);
                }
            }

            loop {
                match self.source.read(&mut self.buf) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                    Ok(n) => {
                        self.cursor = 0;
                        self.filled = n;
                        self.eof = n == 0;
                        break;
                    }
                }
            }
        }
    }
}

/// Compress a directory tree into a streaming tar.zst file.
///
/// Files are stored with paths relative to `dir` (i.e. `./filename`).
pub fn archive_dir_tar_zst(dir: &Path, output: &Path, level: i32) -> Result<()> {
    #[cfg(feature = "tar-zst")]
    {
        use mzstd::{Compressor, EncoderConfig, Level, StreamConfig};
        use std::fs;

        let clamped = level.clamp(Level::MIN.get(), Level::MAX.get());
        let lvl = Level::try_from(clamped).unwrap_or_default();
        let mut compressor =
            Compressor::new(EncoderConfig::default().with_level(lvl)).map_err(|e| {
                crate::error::ArcError::Codec {
                    codec: "zstd",
                    message: format!("encoder init failed: {e}"),
                }
            })?;

        let f = fs::File::create(output)?;
        let enc = compressor.writer(f, StreamConfig::default());
        let mut ar = tar::Builder::new(enc);
        ar.append_dir_all(".", dir)?;
        ar.finish()?;
        let enc = ar.into_inner()?;
        enc.finish().map_err(mzstd::io::FinishError::into_error)?;
        Ok(())
    }

    #[cfg(not(feature = "tar-zst"))]
    {
        let _ = (dir, output, level);
        Err(crate::error::ArcError::UnsupportedCodec(
            "tar-zst requires the 'tar-zst' feature".into(),
        ))
    }
}

/// Decompress and unpack a tar.zst archive into a directory.
pub fn extract_tar_zst(archive: &Path, output_dir: &Path) -> Result<()> {
    #[cfg(feature = "tar-zst")]
    {
        use std::fs;

        let f = fs::File::open(archive)?;
        let mut decoder = mzstd::Decompressor::default();
        let dec = decoder.reader(f);
        let mut ar = tar::Archive::new(dec);
        ar.unpack(output_dir)?;
        Ok(())
    }

    #[cfg(not(feature = "tar-zst"))]
    {
        let _ = (archive, output_dir);
        Err(crate::error::ArcError::UnsupportedCodec(
            "tar-zst requires the 'tar-zst' feature".into(),
        ))
    }
}

/// Open a tar.zst archive for streaming entry-by-entry reads.
///
/// Returns a boxed `Read` over the decompressed stream. Wrap with
/// `tar::Archive::new(reader)` to iterate entries.
pub fn open_zst_reader(archive: &Path) -> Result<Box<dyn io::Read>> {
    #[cfg(feature = "tar-zst")]
    {
        use std::fs;

        let f = fs::File::open(archive)?;
        Ok(Box::new(OwnedZstdReader::new(f)))
    }

    #[cfg(not(feature = "tar-zst"))]
    {
        let _ = archive;
        Err(crate::error::ArcError::UnsupportedCodec(
            "tar-zst requires the 'tar-zst' feature".into(),
        ))
    }
}

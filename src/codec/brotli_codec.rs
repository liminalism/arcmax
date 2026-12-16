//! Brotli codec — pure-Rust `brotli` crate.
//!
//! Brotli frames are self-describing (no external size header needed). We use
//! the stream API with bounded 64 KiB buffers.

use std::io::{Read, Write};
#[cfg(feature = "brotli")]
use std::io;

use crate::codec::brotli::BrotliOptions;
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

const STREAM_BUF_SIZE: usize = 64 * 1024;

pub struct BrotliCodec {
    #[cfg_attr(not(feature = "brotli"), allow(dead_code))]
    options: BrotliOptions,
}

impl BrotliCodec {
    pub fn new(options: BrotliOptions) -> Self {
        Self { options }
    }
}

#[cfg(feature = "brotli")]
struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    bytes: u64,
}

#[cfg(feature = "brotli")]
impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

#[cfg(feature = "brotli")]
struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    bytes: u64,
}

#[cfg(feature = "brotli")]
impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(feature = "brotli")]
fn read_chunk(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

impl Codec for BrotliCodec {
    fn name(&self) -> &'static str {
        "brotli"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "brotli")]
        {
            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            {
                let mut writer = brotli::CompressorWriter::new(
                    &mut cw,
                    STREAM_BUF_SIZE,
                    self.options.quality,
                    self.options.lgwin,
                );
                let mut buf = vec![0u8; STREAM_BUF_SIZE];
                loop {
                    let n = read_chunk(&mut cr, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                        codec: "brotli",
                        message: format!("encode failed: {e}"),
                    })?;
                }
                writer.flush().map_err(|e| ArcError::Codec {
                    codec: "brotli",
                    message: format!("encode flush failed: {e}"),
                })?;
            }

            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }

        #[cfg(not(feature = "brotli"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "brotli requires the 'brotli' feature".into(),
            ))
        }
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "brotli")]
        {
            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            let mut reader = brotli::Decompressor::new(&mut cr, STREAM_BUF_SIZE);
            let mut buf = vec![0u8; STREAM_BUF_SIZE];
            loop {
                let n = read_chunk(&mut reader, &mut buf).map_err(|e| ArcError::Codec {
                    codec: "brotli",
                    message: format!("decode failed: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                cw.write_all(&buf[..n])?;
            }

            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }

        #[cfg(not(feature = "brotli"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "brotli requires the 'brotli' feature".into(),
            ))
        }
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            read_bytes: STREAM_BUF_SIZE as u64,
            write_bytes: STREAM_BUF_SIZE as u64,
            working_bytes: 256 * 1024,
        }
    }
}

#[cfg(all(test, feature = "brotli"))]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn brotli_streams_multi_chunk_roundtrip() {
        let data: Vec<u8> = b"Brotli streaming test line 0123456789\n"
            .iter()
            .copied()
            .cycle()
            .take(150 * 1024)
            .collect();
        let mut enc = BrotliCodec::new(BrotliOptions::default());
        let mut compressed = Vec::new();
        let rep = enc.compress(&mut Cursor::new(&data), &mut compressed).unwrap();
        assert_eq!(rep.bytes_in, data.len() as u64);
        assert_eq!(rep.bytes_out, compressed.len() as u64);

        let mut decoded = Vec::new();
        let drep = enc.decompress(&mut Cursor::new(&compressed), &mut decoded).unwrap();
        assert_eq!(drep.bytes_out, data.len() as u64);
        assert_eq!(decoded, data);
    }
}

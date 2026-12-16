//! Snappy codec — pure-Rust `snap` crate.
//!
//! We use Snappy's **frame** format (`.sz`) so streams are self-describing
//! across block boundaries, streaming via bounded 64 KiB buffers.

use std::io::{Read, Write};
#[cfg(feature = "snappy")]
use std::io;

use crate::codec::snappy::SnappyOptions;
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

const STREAM_BUF_SIZE: usize = 64 * 1024;

pub struct SnappyCodec {
    _options: SnappyOptions,
}

impl SnappyCodec {
    pub fn new(options: SnappyOptions) -> Self {
        Self { _options: options }
    }
}

#[cfg(feature = "snappy")]
struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    bytes: u64,
}

#[cfg(feature = "snappy")]
impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

#[cfg(feature = "snappy")]
struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    bytes: u64,
}

#[cfg(feature = "snappy")]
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

#[cfg(feature = "snappy")]
fn read_chunk(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

impl Codec for SnappyCodec {
    fn name(&self) -> &'static str {
        "snappy"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "snappy")]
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
                let mut writer = snap::write::FrameEncoder::new(&mut cw);
                let mut buf = vec![0u8; STREAM_BUF_SIZE];
                loop {
                    let n = read_chunk(&mut cr, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                        codec: "snappy",
                        message: format!("encode failed: {e}"),
                    })?;
                }
                writer.into_inner().map_err(|e| ArcError::Codec {
                    codec: "snappy",
                    message: format!("encode flush failed: {e}"),
                })?;
            }

            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }

        #[cfg(not(feature = "snappy"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "snappy requires the 'snappy' feature".into(),
            ))
        }
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "snappy")]
        {
            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            let mut reader = snap::read::FrameDecoder::new(&mut cr);
            let mut buf = vec![0u8; STREAM_BUF_SIZE];
            loop {
                let n = read_chunk(&mut reader, &mut buf).map_err(|e| ArcError::Codec {
                    codec: "snappy",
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

        #[cfg(not(feature = "snappy"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "snappy requires the 'snappy' feature".into(),
            ))
        }
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            read_bytes: STREAM_BUF_SIZE as u64,
            write_bytes: STREAM_BUF_SIZE as u64,
            working_bytes: 64 * 1024,
        }
    }
}

#[cfg(all(test, feature = "snappy"))]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn snappy_streams_multi_chunk_roundtrip() {
        let data: Vec<u8> = b"Snappy streaming test line ABCDEF\n"
            .iter()
            .copied()
            .cycle()
            .take(150 * 1024)
            .collect();
        let mut enc = SnappyCodec::new(SnappyOptions);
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

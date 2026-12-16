use std::io::{Read, Write};

use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::codec::zstd::ZstdOptions;
use crate::error::{ArcError, Result};

/// Zstd codec backed by the pure-Rust `mzstd` crate.
///
/// Zstd frames are self-describing (magic `0xFD2FB528`); no size-prepend header
/// is needed. Levels `-131072..=22` are supported (default level 3).
pub struct ZstdCodec {
    #[cfg_attr(not(feature = "zstd"), allow(dead_code))]
    options: ZstdOptions,
}

impl ZstdCodec {
    pub fn new(options: ZstdOptions) -> Self {
        Self { options }
    }
}

#[cfg(any(feature = "zstd", feature = "zstd-decode"))]
struct CountingReader<R> {
    inner: R,
    bytes: u64,
}

#[cfg(any(feature = "zstd", feature = "zstd-decode"))]
impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

#[cfg(any(feature = "zstd", feature = "zstd-decode"))]
struct CountingWriter<W> {
    inner: W,
    bytes: u64,
}

#[cfg(any(feature = "zstd", feature = "zstd-decode"))]
impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Codec for ZstdCodec {
    fn name(&self) -> &'static str {
        "zstd"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "zstd")]
        {
            use mzstd::{Compressor, EncoderConfig, Level, StreamConfig};

            let clamped = self
                .options
                .level
                .clamp(Level::MIN.get(), Level::MAX.get());
            let level = Level::try_from(clamped).unwrap_or_default();
            let config = EncoderConfig::default().with_level(level);
            let mut encoder = Compressor::new(config).map_err(|e| ArcError::Codec {
                codec: "zstd",
                message: format!("encoder init failed: {e}"),
            })?;

            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            {
                let mut writer = encoder.writer(&mut cw, StreamConfig::default());
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = cr.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                        codec: "zstd",
                        message: format!("encode failed: {e}"),
                    })?;
                }
                writer.finish().map_err(|e| ArcError::Codec {
                    codec: "zstd",
                    message: format!("encode finish failed: {}", e.into_error()),
                })?;
            }

            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }

        #[cfg(not(feature = "zstd"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "zstd compression requires the 'zstd' feature".into(),
            ))
        }
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "zstd-decode")]
        {
            use mzstd::Decompressor;

            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            let mut decoder = Decompressor::default();
            let mut reader = decoder.reader(&mut cr);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf).map_err(|e| ArcError::Codec {
                    codec: "zstd",
                    message: format!("decode failed: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                cw.write_all(&buf[..n])?;
            }
            if !reader.is_finished() {
                return Err(ArcError::Codec {
                    codec: "zstd",
                    message: "decode failed: truncated zstd stream".into(),
                });
            }

            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }

        #[cfg(not(feature = "zstd-decode"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "zstd decompression requires the 'zstd-decode' or 'zstd' feature".into(),
            ))
        }
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage::default()
    }

    fn capabilities(&self) -> crate::codec::traits::CodecCapabilities {
        let lvl = self.options.level;
        let (comp, ratio, mem) = if lvl <= 3 {
            (400, 28u8, 32u32)
        } else if lvl <= 9 {
            (80, 24, 64)
        } else {
            (15, 20, 128)
        };
        crate::codec::traits::CodecCapabilities {
            compress_speed_mb_per_sec: comp,
            decompress_speed_mb_per_sec: 1_000,
            typical_ratio_pct: ratio,
            min_useful_bytes: 256,
            peak_memory_mib: mem,
            parallelizable: true,
        }
    }
}

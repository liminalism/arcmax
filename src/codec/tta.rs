//! Codec wrapper for FreeArc's True Audio (`tta`) lossless audio compressor.

use std::io::{Read, Write};

use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

pub use crate::formats::freearc::tta::{
    compress_tta_native, decompress_tta_native, decompress_tta_native_stream, TtaOptions,
};

struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    count: u64,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    count: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `Codec` trait implementation for FreeArc's `tta` lossless audio codec.
pub struct TtaCodec {
    options: TtaOptions,
}

impl TtaCodec {
    pub fn new(options: TtaOptions) -> Self {
        Self { options }
    }

    pub fn options(&self) -> TtaOptions {
        self.options
    }
}

impl Codec for TtaCodec {
    fn name(&self) -> &'static str {
        "tta"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            count: 0,
        };
        let mut cw = CountingWriter {
            inner: output,
            count: 0,
        };
        compress_tta_native(&mut cr, &mut cw, &self.options).map_err(|e| ArcError::Codec {
            codec: "tta",
            message: e.to_string(),
        })?;
        Ok(CodecReport {
            bytes_in: cr.count,
            bytes_out: cw.count,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            count: 0,
        };
        let mut cw = CountingWriter {
            inner: output,
            count: 0,
        };
        decompress_tta_native_stream(&mut cr, &mut cw).map_err(|e| ArcError::Codec {
            codec: "tta",
            message: e.to_string(),
        })?;
        Ok(CodecReport {
            bytes_in: cr.count,
            bytes_out: cw.count,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let working_bytes = match direction {
            Direction::Compress => 2 * 1024 * 1024,
            Direction::Decompress => 1024 * 1024,
        };
        MemoryUsage {
            working_bytes,
            ..MemoryUsage::default()
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 80,
            decompress_speed_mb_per_sec: 120,
            typical_ratio_pct: 55,
            min_useful_bytes: 512,
            peak_memory_mib: 6,
            parallelizable: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tta_codec_roundtrips_mono_16bit_pcm() {
        let mut pcm = Vec::new();
        for i in 0..1024i16 {
            pcm.extend_from_slice(&(i.wrapping_mul(19)).to_le_bytes());
        }
        let mut codec = TtaCodec::new(TtaOptions {
            num_chan: 1,
            word_size: 16,
            ..Default::default()
        });
        let mut enc = Vec::new();
        let rep = codec.compress(&mut &pcm[..], &mut enc).unwrap();
        assert_eq!(rep.bytes_in, pcm.len() as u64);

        let mut dec = Vec::new();
        let dec_rep = codec.decompress(&mut &enc[..], &mut dec).unwrap();
        assert_eq!(dec_rep.bytes_out, pcm.len() as u64);
        assert_eq!(dec, pcm);
    }
}

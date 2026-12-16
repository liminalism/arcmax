use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use lzma_rust2::{CountingWriter, LZMA2Options, LZMA2Reader, LZMA2Writer, LZMAReader, LZMAWriter};

use crate::codec::framing;
use crate::codec::lzma::LzmaOptions;
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

const STREAM_BUF_SIZE: usize = 64 * 1024;
const SPILL_INLINE_LIMIT: usize = 1024 * 1024;

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

struct SpillBuffer {
    inline: Vec<u8>,
    file: Option<(PathBuf, BufWriter<File>)>,
}

impl SpillBuffer {
    fn new() -> Self {
        Self {
            inline: Vec::new(),
            file: None,
        }
    }

    fn spill_to_file(&mut self) -> io::Result<()> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("arcmax_lzma_{pid}_{seq}.tmp"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => {
                    let mut w = BufWriter::with_capacity(STREAM_BUF_SIZE, f);
                    w.write_all(&self.inline)?;
                    self.inline.clear();
                    self.inline.shrink_to_fit();
                    self.file = Some((path, w));
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate temp spill file",
        ))
    }

    fn copy_to(&mut self, output: &mut dyn Write) -> io::Result<u64> {
        if let Some((_, ref mut w)) = self.file {
            w.flush()?;
            let f = w.get_mut();
            f.seek(SeekFrom::Start(0))?;
            let mut total = 0u64;
            let mut buf = vec![0u8; STREAM_BUF_SIZE];
            loop {
                let n = read_chunk(f, &mut buf)?;
                if n == 0 {
                    break;
                }
                output.write_all(&buf[..n])?;
                total += n as u64;
            }
            Ok(total)
        } else {
            output.write_all(&self.inline)?;
            Ok(self.inline.len() as u64)
        }
    }
}

impl Write for SpillBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some((_, ref mut f)) = self.file {
            return f.write(buf);
        }
        if self.inline.len() + buf.len() > SPILL_INLINE_LIMIT {
            self.spill_to_file()?;
            if let Some((_, ref mut f)) = self.file {
                return f.write(buf);
            }
        }
        self.inline.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((_, ref mut f)) = self.file {
            f.flush()?;
        }
        Ok(())
    }
}

impl Drop for SpillBuffer {
    fn drop(&mut self) {
        if let Some((path, _)) = self.file.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    bytes: u64,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

fn read_chunk(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Native LZMA/LZMA2 codec backed by `lzma-rust2`.
///
/// Framing matches `LzmaFfiCodec`: an 8-byte LE uncompressed-size header
/// precedes the raw LZMA/LZMA2 stream so the decoder knows how much to allocate.
///
/// When `options.lzma2 == true`, produces raw LZMA2 chunks (no XZ container).
/// When `options.lzma2 == false`, produces a raw LZMA1 stream with an end marker.
pub struct LzmaCodec {
    options: LzmaOptions,
}

impl LzmaCodec {
    pub fn new(options: LzmaOptions) -> Self {
        Self { options }
    }

    fn lzma2_opts(&self) -> LZMA2Options {
        let preset = self.options.level.unwrap_or(5) as u32;
        let mut opts = LZMA2Options::with_preset(preset.min(9));
        opts.dict_size = self.options.dict_size;
        opts.lc = self.options.lc;
        opts.lp = self.options.lp;
        opts.pb = self.options.pb;
        if let Some(nice_len) = self.options.nice_len {
            opts.nice_len = nice_len.clamp(LZMA2Options::NICE_LEN_MIN, LZMA2Options::NICE_LEN_MAX);
        }
        opts
    }
}

impl Codec for LzmaCodec {
    fn name(&self) -> &'static str {
        if self.options.lzma2 {
            "lzma2"
        } else {
            "lzma"
        }
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut spill = SpillBuffer::new();
        let opts = self.lzma2_opts();
        let mut bytes_in = 0u64;
        let mut buf = vec![0u8; STREAM_BUF_SIZE];

        if self.options.lzma2 {
            let cw = CountingWriter::new(&mut spill);
            let mut writer = LZMA2Writer::new(cw, &opts);
            loop {
                let n = read_chunk(input, &mut buf)?;
                if n == 0 {
                    break;
                }
                bytes_in += n as u64;
                writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                    codec: "lzma2",
                    message: format!("encode failed: {e}"),
                })?;
            }
            writer.finish().map_err(|e| ArcError::Codec {
                codec: "lzma2",
                message: format!("encode finish failed: {e}"),
            })?;
        } else {
            let cw = CountingWriter::new(&mut spill);
            let mut writer =
                LZMAWriter::new_no_header(cw, &opts, true).map_err(|e| ArcError::Codec {
                    codec: "lzma",
                    message: format!("encoder init failed: {e}"),
                })?;
            loop {
                let n = read_chunk(input, &mut buf)?;
                if n == 0 {
                    break;
                }
                bytes_in += n as u64;
                writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                    codec: "lzma",
                    message: format!("encode failed: {e}"),
                })?;
            }
            writer.finish().map_err(|e| ArcError::Codec {
                codec: "lzma",
                message: format!("encode finish failed: {e}"),
            })?;
        }

        framing::write_size_header(bytes_in as usize, output)?;
        let comp_len = spill.copy_to(output)?;

        Ok(CodecReport {
            bytes_in,
            bytes_out: framing::SIZE_HEADER_LEN as u64 + comp_len,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let expected_len = framing::read_size_header(input)?;
        let mut cr = CountingReader {
            inner: input,
            bytes: framing::SIZE_HEADER_LEN as u64,
        };
        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        let mut bytes_out = 0u64;

        if self.options.lzma2 {
            let mut reader = LZMA2Reader::new(&mut cr, self.options.dict_size, None);
            loop {
                let n = read_chunk(&mut reader, &mut buf).map_err(|e| ArcError::Codec {
                    codec: "lzma2",
                    message: format!("decode failed: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                output.write_all(&buf[..n])?;
                bytes_out += n as u64;
            }
        } else {
            let reader = LZMAReader::new(
                &mut cr,
                expected_len as u64,
                self.options.lc,
                self.options.lp,
                self.options.pb,
                self.options.dict_size,
                None,
            )
            .map_err(|e| ArcError::Codec {
                codec: "lzma",
                message: format!("decoder init failed: {e}"),
            })?;
            let mut limited = reader.take(expected_len as u64);
            loop {
                let n = read_chunk(&mut limited, &mut buf).map_err(|e| ArcError::Codec {
                    codec: "lzma",
                    message: format!("decode failed: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                output.write_all(&buf[..n])?;
                bytes_out += n as u64;
            }
        }

        Ok(CodecReport {
            bytes_in: cr.bytes,
            bytes_out,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: self.options.dict_size as u64 * 2,
            ..MemoryUsage::default()
        }
    }

    fn capabilities(&self) -> crate::codec::traits::CodecCapabilities {
        let lvl = self.options.level.unwrap_or(5);
        let dict_mib = (self.options.dict_size / (1024 * 1024)).max(4) as u32;
        let (comp, ratio) = if lvl <= 5 { (15u32, 22u8) } else { (5, 18) };
        crate::codec::traits::CodecCapabilities {
            compress_speed_mb_per_sec: comp,
            decompress_speed_mb_per_sec: 100,
            typical_ratio_pct: ratio,
            min_useful_bytes: 4096,
            peak_memory_mib: dict_mib * 3,
            parallelizable: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lzma_and_lzma2_stream_and_spill_roundtrip() {
        // Incompressible 1.1 MiB payload forces compressed output > SPILL_INLINE_LIMIT (1 MiB)
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut data = vec![0u8; 1100 * 1024];
        for b in &mut data {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 24) as u8;
        }

        for lzma2 in [false, true] {
            let mut opts = LzmaOptions::default();
            opts.lzma2 = lzma2;
            opts.dict_size = 64 * 1024;
            opts.level = Some(1);
            let mut codec = LzmaCodec::new(opts);

            let mut compressed = Vec::new();
            let rep = codec
                .compress(&mut Cursor::new(&data), &mut compressed)
                .unwrap();
            assert_eq!(rep.bytes_in, data.len() as u64);
            assert!(compressed.len() > SPILL_INLINE_LIMIT);

            let mut decoded = Vec::new();
            let drep = codec
                .decompress(&mut Cursor::new(&compressed), &mut decoded)
                .unwrap();
            assert_eq!(drep.bytes_out, data.len() as u64);
            assert_eq!(decoded, data);
        }
    }
}

//! XZ container format codec.
//!
//! Produces standards-compliant `.xz` files using a single-block stream with
//! LZMA2 compression and CRC32 integrity check, streaming via bounded 64 KiB
//! buffers (with RAII temp spill above 1 MiB on compression).

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use lzma_rust2::{CountingWriter, LZMA2Options, LZMA2Reader, LZMA2Writer};

use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::codec::xz::XzOptions;
use crate::error::{ArcError, Result};

const STREAM_BUF_SIZE: usize = 64 * 1024;
const SPILL_INLINE_LIMIT: usize = 1024 * 1024;

static XZ_SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

// ── Format constants ──────────────────────────────────────────────────────────

/// XZ stream header magic: `\xfd7zXZ\x00`
const STREAM_HEADER_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
/// XZ stream footer magic: `YZ`
const STREAM_FOOTER_MAGIC: [u8; 2] = [0x59, 0x5A];
/// Stream flags: CRC32 block check.
const CHECK_CRC32: u16 = 0x0001;
/// LZMA2 filter identifier.
const FILTER_LZMA2: u64 = 0x21;

// ── Bounded SpillBuffer ───────────────────────────────────────────────────────

struct SpillBuffer {
    inline: Vec<u8>,
    file: Option<(PathBuf, BufWriter<File>)>,
    written: u64,
}

impl SpillBuffer {
    fn new() -> Self {
        Self {
            inline: Vec::new(),
            file: None,
            written: 0,
        }
    }

    fn spill_to_file(&mut self) -> io::Result<()> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = XZ_SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("arcmax_xz_{pid}_{seq}.tmp"));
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
            let n = f.write(buf)?;
            self.written += n as u64;
            return Ok(n);
        }
        if self.inline.len() + buf.len() > SPILL_INLINE_LIMIT {
            self.spill_to_file()?;
            if let Some((_, ref mut f)) = self.file {
                let n = f.write(buf)?;
                self.written += n as u64;
                return Ok(n);
            }
        }
        self.inline.extend_from_slice(buf);
        self.written += buf.len() as u64;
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

// ── VLI helpers ───────────────────────────────────────────────────────────────

fn write_vli(buf: &mut Vec<u8>, mut n: u64) {
    loop {
        let byte = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn read_vli(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 63 {
            return None;
        }
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
}

// ── CRC32 helper ──────────────────────────────────────────────────────────────

fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

// ── LZMA2 dict-size encoding ──────────────────────────────────────────────────

fn dict_size_to_prop(dict_size: u32) -> u8 {
    if dict_size >= u32::MAX {
        return 40;
    }
    for d in 0u8..40 {
        let sz = (2u32 | (d as u32 & 1)) << (d as u32 / 2 + 11);
        if sz >= dict_size {
            return d;
        }
    }
    40
}

fn prop_to_dict_size(prop: u8) -> u32 {
    if prop == 40 {
        u32::MAX
    } else {
        (2u32 | (prop as u32 & 1)) << (prop as u32 / 2 + 11)
    }
}

// ── XzCodec ───────────────────────────────────────────────────────────────────

pub struct XzCodec {
    options: XzOptions,
}

impl XzCodec {
    pub fn new(options: XzOptions) -> Self {
        Self { options }
    }

    fn lzma2_opts(&self) -> LZMA2Options {
        let preset = self.options.level.unwrap_or(6).min(9) as u32;
        let mut opts = LZMA2Options::with_preset(preset);
        if self.options.dict_size > 0 {
            opts.dict_size = self.options.dict_size;
        }
        opts
    }
}

impl Codec for XzCodec {
    fn name(&self) -> &'static str {
        "xz"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let opts = self.lzma2_opts();
        let dict_size = opts.dict_size;

        let mut spill = SpillBuffer::new();
        let mut hasher = crc32fast::Hasher::new();
        let mut uncompressed_len = 0u64;
        let mut buf = vec![0u8; STREAM_BUF_SIZE];

        {
            let cw = CountingWriter::new(&mut spill);
            let mut writer = LZMA2Writer::new(cw, &opts);
            loop {
                let n = read_chunk(input, &mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                uncompressed_len += n as u64;
                writer.write_all(&buf[..n]).map_err(|e| ArcError::Codec {
                    codec: "xz",
                    message: format!("LZMA2 encode failed: {e}"),
                })?;
            }
            writer.finish().map_err(|e| ArcError::Codec {
                codec: "xz",
                message: format!("LZMA2 finish failed: {e}"),
            })?;
        }
        let compressed_len = spill.written;
        let block_check = hasher.finalize();

        // ── Stream Header (12 bytes) ──────────────────────────────────────────
        let stream_flags: u16 = CHECK_CRC32;
        let flags_bytes = stream_flags.to_le_bytes();
        let header_crc = crc32(&flags_bytes);
        output.write_all(&STREAM_HEADER_MAGIC)?;
        output.write_all(&flags_bytes)?;
        output.write_all(&header_crc.to_le_bytes())?;

        // ── Block Header ─────────────────────────────────────────────────────
        let block_flags: u8 = 0b1100_0000;
        let dict_prop = dict_size_to_prop(dict_size);

        let mut inner = Vec::new();
        inner.push(block_flags);
        write_vli(&mut inner, compressed_len);
        write_vli(&mut inner, uncompressed_len);
        write_vli(&mut inner, FILTER_LZMA2);
        write_vli(&mut inner, 1u64);
        inner.push(dict_prop);

        let without_crc = 1 + inner.len();
        let padding = (4 - ((without_crc + 4) % 4)) % 4;
        let total_header_size = without_crc + padding + 4;
        debug_assert_eq!(total_header_size % 4, 0);

        let header_size_byte = (total_header_size / 4 - 1) as u8;

        let mut header_for_crc = Vec::with_capacity(total_header_size - 4);
        header_for_crc.push(header_size_byte);
        header_for_crc.extend_from_slice(&inner);
        header_for_crc.extend(std::iter::repeat(0u8).take(padding));

        let block_header_crc = crc32(&header_for_crc);
        output.write_all(&header_for_crc)?;
        output.write_all(&block_header_crc.to_le_bytes())?;

        // ── Compressed Data ───────────────────────────────────────────────────
        spill.copy_to(output)?;

        // ── Block Padding (align compressed data to 4 bytes) ─────────────────
        let data_padding = (4 - (compressed_len as usize % 4)) % 4;
        let zeros = [0u8; 3];
        output.write_all(&zeros[..data_padding])?;

        // ── Block Check (CRC32 of uncompressed data) ──────────────────────────
        output.write_all(&block_check.to_le_bytes())?;

        // ── Index ─────────────────────────────────────────────────────────────
        let unpadded_size = total_header_size as u64 + compressed_len;

        let mut index_body = Vec::new();
        index_body.push(0x00u8);
        write_vli(&mut index_body, 1);
        write_vli(&mut index_body, unpadded_size);
        write_vli(&mut index_body, uncompressed_len);

        let index_padding = (4 - (index_body.len() % 4)) % 4;
        index_body.extend(std::iter::repeat(0u8).take(index_padding));

        let index_crc = crc32(&index_body);
        let index_total = index_body.len() as u64 + 4;

        output.write_all(&index_body)?;
        output.write_all(&index_crc.to_le_bytes())?;

        // ── Stream Footer (12 bytes) ──────────────────────────────────────────
        let backward_size = (index_total / 4 - 1) as u32;
        let mut footer_data = Vec::with_capacity(8);
        footer_data.extend_from_slice(&backward_size.to_le_bytes());
        footer_data.extend_from_slice(&stream_flags.to_le_bytes());
        let footer_crc = crc32(&footer_data);

        output.write_all(&footer_crc.to_le_bytes())?;
        output.write_all(&backward_size.to_le_bytes())?;
        output.write_all(&stream_flags.to_le_bytes())?;
        output.write_all(&STREAM_FOOTER_MAGIC)?;

        let bytes_out = 12
            + total_header_size as u64
            + compressed_len
            + data_padding as u64
            + 4
            + index_total
            + 12;

        Ok(CodecReport {
            bytes_in: uncompressed_len,
            bytes_out,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            bytes: 0,
        };

        // ── Stream Header ─────────────────────────────────────────────────────
        let mut shdr = [0u8; 12];
        cr.read_exact(&mut shdr)
            .map_err(|_| bad("stream header truncated"))?;
        if shdr[..6] != STREAM_HEADER_MAGIC {
            return Err(bad("bad stream header magic"));
        }
        let stream_flags = u16::from_le_bytes([shdr[6], shdr[7]]);
        let expected_hcrc = u32::from_le_bytes(shdr[8..12].try_into().unwrap());
        if crc32(&shdr[6..8]) != expected_hcrc {
            return Err(bad("stream header CRC32 mismatch"));
        }
        let check_type = stream_flags & 0x0F;

        // ── Block Header ─────────────────────────────────────────────────────
        let mut hsz = [0u8; 1];
        cr.read_exact(&mut hsz)
            .map_err(|_| bad("missing block header"))?;
        let header_size_byte = hsz[0] as usize;
        if header_size_byte == 0 {
            output.write_all(&[])?;
            return Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: 0,
            });
        }

        let total_header_size = (header_size_byte + 1) * 4;
        let mut bhdr = vec![0u8; total_header_size];
        bhdr[0] = hsz[0];
        cr.read_exact(&mut bhdr[1..])
            .map_err(|_| bad("block header truncated"))?;

        let crc_pos = total_header_size - 4;
        let expected_bcrc = u32::from_le_bytes(bhdr[crc_pos..crc_pos + 4].try_into().unwrap());
        if crc32(&bhdr[..crc_pos]) != expected_bcrc {
            return Err(bad("block header CRC32 mismatch"));
        }

        let mut hpos = 1usize;
        let block_flags = bhdr[hpos];
        hpos += 1;

        let has_compressed_size = (block_flags >> 6) & 1 == 1;
        let has_uncompressed_size = (block_flags >> 7) & 1 == 1;

        let compressed_size = if has_compressed_size {
            read_vli(&bhdr, &mut hpos)
                .ok_or_else(|| bad("VLI decode error (compressed size)"))?
        } else {
            return Err(bad(
                "block without Compressed Size field is not supported; use xz tool default",
            ));
        };

        let _uncompressed_size = if has_uncompressed_size {
            read_vli(&bhdr, &mut hpos)
                .ok_or_else(|| bad("VLI decode error (uncompressed size)"))?
        } else {
            0
        };

        let _filter_id = read_vli(&bhdr, &mut hpos).unwrap_or(0);
        let prop_size = read_vli(&bhdr, &mut hpos).unwrap_or(0) as usize;
        let dict_prop = if prop_size > 0 && hpos < crc_pos {
            bhdr[hpos]
        } else {
            22
        };
        let dict_size = prop_to_dict_size(dict_prop.min(40));

        // ── Compressed Data (streamed bounded by compressed_size) ────────────
        let mut buf = vec![0u8; STREAM_BUF_SIZE];
        let mut hasher = crc32fast::Hasher::new();
        let mut bytes_out = 0u64;

        {
            let mut limited = (&mut cr).take(compressed_size);
            let mut reader = LZMA2Reader::new(&mut limited, dict_size, None);
            loop {
                let n = read_chunk(&mut reader, &mut buf).map_err(|e| ArcError::Codec {
                    codec: "xz",
                    message: format!("LZMA2 decode failed: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                output.write_all(&buf[..n])?;
                bytes_out += n as u64;
            }
            // Drain any unconsumed trailing bytes of the compressed payload
            while limited.limit() > 0 {
                let n = read_chunk(&mut limited, &mut buf)?;
                if n == 0 {
                    return Err(bad("compressed data truncated"));
                }
            }
        }

        // ── Block Check ───────────────────────────────────────────────────────
        if check_type == 1 {
            let data_padding = (4 - (compressed_size as usize % 4)) % 4;
            if data_padding > 0 {
                let mut pad = [0u8; 3];
                let _ = cr.read_exact(&mut pad[..data_padding]);
            }
            let mut check_buf = [0u8; 4];
            if cr.read_exact(&mut check_buf).is_ok() {
                let file_check = u32::from_le_bytes(check_buf);
                if hasher.finalize() != file_check {
                    return Err(bad("block CRC32 mismatch — data corrupt"));
                }
            }
        }

        // Drain any remaining Index / Stream Footer bytes cleanly.
        while read_chunk(&mut cr, &mut buf)? > 0 {}

        Ok(CodecReport {
            bytes_in: cr.bytes,
            bytes_out,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        let dict = self.options.dict_size.max(4096) as u64;
        MemoryUsage {
            working_bytes: dict * 2,
            ..MemoryUsage::default()
        }
    }
}

fn bad(msg: &'static str) -> ArcError {
    ArcError::Codec {
        codec: "xz",
        message: msg.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn xz_streams_and_spills_roundtrip() {
        let mut state = 0xCAFE_BABE_DEAD_BEEFu64;
        let mut data = vec![0u8; 1100 * 1024];
        for b in &mut data {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 24) as u8;
        }

        let mut codec = XzCodec::new(XzOptions {
            level: Some(1),
            dict_size: 64 * 1024,
        });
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

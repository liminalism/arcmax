//! Constant-memory streaming decompression pipeline for large FreeArc solid blocks
//! (e.g. multi-GB `rep:512mb+exe+delta+lzma:64mb+aes-256/ctr` blocks).

use crate::core::crypto::{derive_cipher_params, CipherAlgorithm};
use crate::formats::arcmax::ExtractProgress;
use crate::formats::freearc::reader::{
    delta_undiff_table, delta_unreorder_table, is_4x4_own_option, lzp_decode_block,
    parse_freearc_lzma2_params, parse_freearc_lzma_params, parse_freearc_lzp_params,
    parse_freearc_ppmd_params, sanitize_relative_path, FreeArcReader,
};
use crate::formats::freearc::utils::CodecSpec;
use anyhow::{anyhow, bail, Context, Result};
use cfb_mode::BufDecryptor;
use crypto_common::generic_array::GenericArray;
use ctr::cipher::{InnerIvInit, KeyInit, KeyIvInit, StreamCipher};
use ctr::CtrCore;
use lzma_rust2::{LZMA2Reader, LZMAReader};
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Safety cap for framed chunk/block headers (`4x4`, `lz4`, `grzip`, `dict`, `lzp`, `delta`, `tta`).
const MAX_STREAM_BLOCK_BYTES: usize = 256 * 1024 * 1024;

/// One file slice inside a solid FreeArc block, ordered by `offset_in_block`.
#[derive(Debug, Clone)]
pub struct BlockFileSlice {
    pub path: String,
    pub offset_in_block: u64,
    pub size: u64,
    pub crc: u32,
}

/// Destination mode for [`FileSplitterSink`].
pub enum SplitTarget {
    /// Stream each file directly to disk under `dest_dir` while checking CRC-32.
    ExtractToDir(PathBuf),
    /// Verify CRC-32 of every file in-flight without writing to disk.
    VerifyOnly,
}

/// Streaming sink that receives decompressed bytes of a solid FreeArc block,
/// splits them across the block's files, verifies CRC-32 per file, and writes
/// directly to disk (or discards in verify mode).
pub struct FileSplitterSink<F>
where
    F: FnMut(ExtractProgress),
{
    files: Vec<BlockFileSlice>,
    next_file_idx: usize,
    block_offset: u64,
    current_writer: Option<BufWriter<File>>,
    current_hasher: crc32fast::Hasher,
    current_written: u64,
    target: SplitTarget,
    // Progress tracking across the whole archive
    global_file_index: usize,
    total_files: usize,
    total_bytes_done: u64,
    total_bytes: u64,
    block_id: u32,
    total_blocks: u32,
    on_progress: F,
}

impl<F> FileSplitterSink<F>
where
    F: FnMut(ExtractProgress),
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mut files: Vec<BlockFileSlice>,
        target: SplitTarget,
        global_file_index: usize,
        total_files: usize,
        total_bytes_done: u64,
        total_bytes: u64,
        block_id: u32,
        total_blocks: u32,
        on_progress: F,
    ) -> Self {
        files.sort_by_key(|f| f.offset_in_block);
        Self {
            files,
            next_file_idx: 0,
            block_offset: 0,
            current_writer: None,
            current_hasher: crc32fast::Hasher::new(),
            current_written: 0,
            target,
            global_file_index,
            total_files,
            total_bytes_done,
            total_bytes,
            block_id,
            total_blocks,
            on_progress,
        }
    }

    pub fn stats(&self) -> (usize, u64) {
        (self.global_file_index, self.total_bytes_done)
    }

    pub fn total_written_bytes(&self) -> u64 {
        self.block_offset
    }

    fn open_current_file(&mut self) -> Result<()> {
        let entry = &self.files[self.next_file_idx];
        self.current_hasher = crc32fast::Hasher::new();
        self.current_written = 0;

        if let SplitTarget::ExtractToDir(ref dest_dir) = self.target {
            let safe_rel = sanitize_relative_path(&entry.path)?;
            let full_path = dest_dir.join(safe_rel);
            if let Some(parent) = full_path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            let f = File::create(&full_path)
                .with_context(|| format!("creating {}", full_path.display()))?;
            self.current_writer = Some(BufWriter::with_capacity(256 * 1024, f));
        }
        Ok(())
    }

    fn finish_current_file(&mut self) -> Result<()> {
        if let Some(mut w) = self.current_writer.take() {
            w.flush()?;
        }
        let entry = &self.files[self.next_file_idx];
        let actual_crc =
            std::mem::replace(&mut self.current_hasher, crc32fast::Hasher::new()).finalize();
        if entry.crc != 0 && actual_crc != entry.crc {
            bail!(
                "CRC-32 mismatch for '{}': expected {:#010x}, got {:#010x}",
                entry.path,
                entry.crc,
                actual_crc
            );
        }

        self.total_bytes_done += entry.size;
        (self.on_progress)(ExtractProgress {
            file_index: self.global_file_index,
            total_files: self.total_files,
            path: entry.path.clone(),
            file_bytes: entry.size,
            total_bytes_done: self.total_bytes_done,
            total_bytes: self.total_bytes,
            block_id: self.block_id,
            total_blocks: self.total_blocks,
        });

        self.global_file_index += 1;
        self.next_file_idx += 1;
        self.current_written = 0;
        Ok(())
    }

    /// Ensure all files in this block (including any trailing zero-byte files)
    /// were completely written and verified.
    pub fn finish(&mut self) -> Result<()> {
        while self.next_file_idx < self.files.len() {
            let entry = &self.files[self.next_file_idx];
            if entry.size == 0 && entry.offset_in_block <= self.block_offset {
                self.open_current_file()?;
                self.finish_current_file()?;
            } else {
                bail!(
                    "Solid block #{} ended early at {} bytes (file '{}' needs {}..{})",
                    self.block_id,
                    self.block_offset,
                    entry.path,
                    entry.offset_in_block,
                    entry.offset_in_block + entry.size
                );
            }
        }
        Ok(())
    }

    fn write_inner(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            if self.next_file_idx >= self.files.len() {
                self.block_offset += buf.len() as u64;
                break;
            }

            let file_start = self.files[self.next_file_idx].offset_in_block;
            let file_size = self.files[self.next_file_idx].size;

            // Handle any gap before the next file.
            if self.block_offset < file_start {
                let skip = (file_start - self.block_offset).min(buf.len() as u64) as usize;
                self.block_offset += skip as u64;
                buf = &buf[skip..];
                continue;
            }

            // Open file if we just entered it.
            if self.current_written == 0 && self.current_writer.is_none() {
                self.open_current_file()?;
            }

            if file_size == 0 {
                self.finish_current_file()?;
                continue;
            }

            let remaining_in_file = file_size - self.current_written;
            let take = remaining_in_file.min(buf.len() as u64) as usize;
            let chunk = &buf[..take];

            self.current_hasher.update(chunk);
            if let Some(ref mut w) = self.current_writer {
                w.write_all(chunk)?;
            }

            self.current_written += take as u64;
            self.block_offset += take as u64;
            buf = &buf[take..];

            if self.current_written == file_size {
                self.finish_current_file()?;
            }
        }

        // Flush any zero-byte files sitting exactly at current offset.
        while self.next_file_idx < self.files.len() {
            let entry = &self.files[self.next_file_idx];
            if entry.size == 0 && entry.offset_in_block <= self.block_offset {
                self.open_current_file()?;
                self.finish_current_file()?;
            } else {
                break;
            }
        }

        Ok(())
    }
}

impl<F> Write for FileSplitterSink<F>
where
    F: FnMut(ExtractProgress),
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_inner(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:#}")))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(ref mut w) = self.current_writer {
            w.flush()?;
        }
        Ok(())
    }
}

// ============================================================================
// Streaming decryptor Read adapter (CTR + CFB across AES, Blowfish, Twofish, Serpent)
// ============================================================================

enum StreamCipherState {
    Aes128Ctr(Box<ctr::Ctr128LE<aes::Aes128>>),
    Aes192Ctr(Box<ctr::Ctr128LE<aes::Aes192>>),
    Aes256Ctr(Box<ctr::Ctr128LE<aes::Aes256>>),
    Aes128Cfb(Box<BufDecryptor<aes::Aes128>>),
    Aes192Cfb(Box<BufDecryptor<aes::Aes192>>),
    Aes256Cfb(Box<BufDecryptor<aes::Aes256>>),
    BlowfishCtr(Box<ctr::Ctr64LE<blowfish::Blowfish>>),
    BlowfishCfb(Box<BufDecryptor<blowfish::Blowfish>>),
    TwofishCtr(Box<ctr::Ctr128LE<twofish::Twofish>>),
    TwofishCfb(Box<BufDecryptor<twofish::Twofish>>),
    SerpentCtr(Box<ctr::Ctr128LE<serpent::Serpent>>),
    SerpentCfb(Box<BufDecryptor<serpent::Serpent>>),
}

impl StreamCipherState {
    fn from_spec(spec_str: &str, password: &str) -> Result<Self> {
        let params = derive_cipher_params(spec_str, password)?;
        let cfb = params.mode.eq_ignore_ascii_case("cfb");
        match params.algorithm {
            CipherAlgorithm::AES => {
                if params.iv.len() != 16 {
                    bail!("AES requires 16-byte IV, got {}", params.iv.len());
                }
                let iv = GenericArray::from_slice(&params.iv);
                match (params.key.len(), cfb) {
                    (16, false) => Ok(Self::Aes128Ctr(Box::new(ctr::Ctr128LE::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (24, false) => Ok(Self::Aes192Ctr(Box::new(ctr::Ctr128LE::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (32, false) => Ok(Self::Aes256Ctr(Box::new(ctr::Ctr128LE::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (16, true) => Ok(Self::Aes128Cfb(Box::new(BufDecryptor::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (24, true) => Ok(Self::Aes192Cfb(Box::new(BufDecryptor::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (32, true) => Ok(Self::Aes256Cfb(Box::new(BufDecryptor::new(
                        GenericArray::from_slice(&params.key),
                        iv,
                    )))),
                    (k, _) => bail!("Unsupported AES key size: {k} bytes"),
                }
            }
            CipherAlgorithm::Blowfish => {
                if params.iv.len() < 8 {
                    bail!("Blowfish requires 8-byte IV, got {}", params.iv.len());
                }
                let key = GenericArray::from_slice(&params.key);
                let iv = GenericArray::from_slice(&params.iv[..8]);
                if cfb {
                    Ok(Self::BlowfishCfb(Box::new(BufDecryptor::new(key, iv))))
                } else {
                    Ok(Self::BlowfishCtr(Box::new(ctr::Ctr64LE::new(key, iv))))
                }
            }
            CipherAlgorithm::Twofish => {
                if params.iv.len() != 16 {
                    bail!("Twofish requires 16-byte IV, got {}", params.iv.len());
                }
                if !matches!(params.key.len(), 16 | 24 | 32) {
                    bail!("Unsupported Twofish key size: {} bytes", params.key.len());
                }
                let block_cipher = twofish::Twofish::new_from_slice(&params.key)
                    .map_err(|e| anyhow!("Invalid Twofish key: {:?}", e))?;
                let iv = GenericArray::from_slice(&params.iv);
                if cfb {
                    Ok(Self::TwofishCfb(Box::new(BufDecryptor::inner_iv_init(
                        block_cipher,
                        iv,
                    ))))
                } else {
                    Ok(Self::TwofishCtr(Box::new(ctr::Ctr128LE::from_core(
                        CtrCore::inner_iv_init(block_cipher, iv),
                    ))))
                }
            }
            CipherAlgorithm::Serpent => {
                if params.iv.len() != 16 {
                    bail!("Serpent requires 16-byte IV, got {}", params.iv.len());
                }
                if !matches!(params.key.len(), 16 | 24 | 32) {
                    bail!("Unsupported Serpent key size: {} bytes", params.key.len());
                }
                let block_cipher = serpent::Serpent::new_from_slice(&params.key)
                    .map_err(|e| anyhow!("Invalid Serpent key: {:?}", e))?;
                let iv = GenericArray::from_slice(&params.iv);
                if cfb {
                    Ok(Self::SerpentCfb(Box::new(BufDecryptor::inner_iv_init(
                        block_cipher,
                        iv,
                    ))))
                } else {
                    Ok(Self::SerpentCtr(Box::new(ctr::Ctr128LE::from_core(
                        CtrCore::inner_iv_init(block_cipher, iv),
                    ))))
                }
            }
            other => bail!("Streaming decryption not implemented for cipher {:?}", other),
        }
    }

    fn apply_in_place(&mut self, buf: &mut [u8]) {
        match self {
            Self::Aes128Ctr(c) => c.apply_keystream(buf),
            Self::Aes192Ctr(c) => c.apply_keystream(buf),
            Self::Aes256Ctr(c) => c.apply_keystream(buf),
            Self::BlowfishCtr(c) => c.apply_keystream(buf),
            Self::TwofishCtr(c) => c.apply_keystream(buf),
            Self::SerpentCtr(c) => c.apply_keystream(buf),
            Self::Aes128Cfb(c) => c.decrypt(buf),
            Self::Aes192Cfb(c) => c.decrypt(buf),
            Self::Aes256Cfb(c) => c.decrypt(buf),
            Self::BlowfishCfb(c) => c.decrypt(buf),
            Self::TwofishCfb(c) => c.decrypt(buf),
            Self::SerpentCfb(c) => c.decrypt(buf),
        }
    }
}

struct StreamDecryptReader<R: Read> {
    inner: R,
    cipher: StreamCipherState,
}

impl<R: Read> Read for StreamDecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.cipher.apply_in_place(&mut buf[..n]);
        }
        Ok(n)
    }
}

// ============================================================================
// RAII temp spool file (for multi-stage push decoders like tor+rep if needed)
// ============================================================================

static TEMP_SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempSpoolFile {
    path: PathBuf,
    file: File,
}

impl TempSpoolFile {
    fn create() -> io::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = TEMP_SPOOL_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("arcmax_stream_{pid}_{seq}.tmp"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp spool file",
        ))
    }

    fn rewind(&mut self) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        Ok(())
    }
}

impl Read for TempSpoolFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for TempSpoolFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for TempSpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ============================================================================
// Streaming FreeArc Delta Read adapter (block-by-block, ~8 MiB RAM)
// ============================================================================

struct DeltaStreamReader<R: Read> {
    inner: R,
    buf: Vec<u8>,
    pos: usize,
    reorder_buf: Vec<u8>,
    eof: bool,
}

impl<R: Read> DeltaStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            reorder_buf: Vec::new(),
            eof: false,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut hdr = [0u8; 8];
        // Read first byte to detect clean EOF between delta blocks.
        match self.inner.read(&mut hdr[..1])? {
            0 => {
                self.eof = true;
                self.buf.clear();
                self.pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut hdr[1..8])?;

        let data_size = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let table_size = i32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if data_size < 0
            || table_size < 0
            || (table_size as usize) % 4 != 0
            || (data_size as usize) > MAX_STREAM_BLOCK_BYTES
            || (table_size as usize) > 16 * 1024 * 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid FreeArc delta header: data_size={data_size}, table_size={table_size}"),
            ));
        }

        let data_size = data_size as usize;
        let table_size = table_size as usize;
        let mut tskip = vec![0u8; table_size];
        let mut ttype = vec![0u8; table_size];
        let mut trows = vec![0u8; table_size];
        self.inner.read_exact(&mut tskip)?;
        self.inner.read_exact(&mut ttype)?;
        self.inner.read_exact(&mut trows)?;

        self.buf.resize(data_size, 0);
        self.inner.read_exact(&mut self.buf)?;

        let num_tables = table_size / 4;
        let mut cursor = 0usize;
        for idx in 0..num_tables {
            let off = idx * 4;
            let skip = i32::from_le_bytes(tskip[off..off + 4].try_into().unwrap()) as usize;
            let t = u32::from_le_bytes(ttype[off..off + 4].try_into().unwrap());
            let rows = i32::from_le_bytes(trows[off..off + 4].try_into().unwrap()) as usize;

            let mut do_diff = [false; 32];
            let mut immutable = [false; 32];
            let mut n = 0usize;
            let mut tmp = t;
            while tmp > 1 && n < 32 {
                immutable[n] = (tmp & 1) != 0;
                do_diff[n] = !immutable[n];
                tmp >>= 1;
                n += 1;
            }

            cursor = cursor.checked_add(skip).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "FreeArc delta cursor overflow")
            })?;
            let table_bytes = n.checked_mul(rows).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "FreeArc delta table overflow")
            })?;
            if cursor + table_bytes > self.buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FreeArc delta table exceeds block bounds",
                ));
            }

            let slice = &mut self.buf[cursor..cursor + table_bytes];
            delta_unreorder_table(n, slice, rows, &immutable[..n], &mut self.reorder_buf);
            delta_undiff_table(n, slice, rows, &do_diff[..n]);
            cursor += table_bytes;
        }

        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for DeltaStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.refill()?;
        }
        let avail = self.buf.len() - self.pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming FreeArc BCJ x86 (`exe`) Read adapter (exact Bra86.c + C_BCJ.cpp)
// ============================================================================

const BCJ_MASK_TO_ALLOWED: [u8; 8] = [1, 1, 1, 0, 1, 0, 0, 0];
const BCJ_MASK_TO_BIT: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

#[inline]
fn test_86_ms_byte(b: u8) -> bool {
    b == 0 || b == 0xFF
}

fn bra86_decode_chunk(data: &mut [u8], ip: u32, state: &mut u32) -> usize {
    let size = data.len();
    if size < 5 {
        return 0;
    }
    let mut prev_mask = *state & 0x7;
    let ip = ip.wrapping_add(5);
    let mut buffer_pos = 0usize;
    let mut prev_pos_t = usize::MAX;

    loop {
        let limit = size - 4;
        while buffer_pos < limit && (data[buffer_pos] & 0xFE) != 0xE8 {
            buffer_pos += 1;
        }
        if buffer_pos >= limit {
            break;
        }
        prev_pos_t = buffer_pos.wrapping_sub(prev_pos_t);
        if prev_pos_t > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (prev_pos_t - 1)) & 0x7;
            if prev_mask != 0 {
                let b = data[buffer_pos + 4 - BCJ_MASK_TO_BIT[prev_mask as usize] as usize];
                if BCJ_MASK_TO_ALLOWED[prev_mask as usize] == 0 || test_86_ms_byte(b) {
                    prev_pos_t = buffer_pos;
                    prev_mask = ((prev_mask << 1) & 0x7) | 1;
                    buffer_pos += 1;
                    continue;
                }
            }
        }
        prev_pos_t = buffer_pos;

        if test_86_ms_byte(data[buffer_pos + 4]) {
            let mut src = u32::from_le_bytes([
                data[buffer_pos + 1],
                data[buffer_pos + 2],
                data[buffer_pos + 3],
                data[buffer_pos + 4],
            ]);
            let mut dest;
            loop {
                dest = src.wrapping_sub(ip.wrapping_add(buffer_pos as u32));
                if prev_mask == 0 {
                    break;
                }
                let index = BCJ_MASK_TO_BIT[prev_mask as usize] as u32 * 8;
                let b = (dest >> (24 - index)) as u8;
                if !test_86_ms_byte(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - index)) - 1);
            }
            data[buffer_pos + 4] = !(((dest >> 24) as u8 & 1).wrapping_sub(1));
            data[buffer_pos + 3] = (dest >> 16) as u8;
            data[buffer_pos + 2] = (dest >> 8) as u8;
            data[buffer_pos + 1] = dest as u8;
            buffer_pos += 5;
        } else {
            prev_mask = ((prev_mask << 1) & 0x7) | 1;
            buffer_pos += 1;
        }
    }

    prev_pos_t = buffer_pos.wrapping_sub(prev_pos_t);
    *state = if prev_pos_t > 3 {
        0
    } else {
        (prev_mask << (prev_pos_t - 1)) & 0x7
    };
    buffer_pos
}

struct BcjX86StreamReader<R: Read> {
    inner: R,
    buf: Vec<u8>,
    rem_len: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    out_len: usize,
    ip: u32,
    state: u32,
    eof: bool,
}

impl<R: Read> BcjX86StreamReader<R> {
    fn new(inner: R) -> Self {
        const CHUNK: usize = 256 * 1024;
        Self {
            inner,
            buf: vec![0u8; CHUNK],
            rem_len: 0,
            out_buf: vec![0u8; CHUNK],
            out_pos: 0,
            out_len: 0,
            ip: 0,
            state: 0,
            eof: false,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut total = self.rem_len;
        while total < self.buf.len() {
            let n = self.inner.read(&mut self.buf[total..])?;
            if n == 0 {
                self.eof = true;
                break;
            }
            total += n;
        }
        if total == 0 {
            self.out_pos = 0;
            self.out_len = 0;
            return Ok(());
        }

        let processed = if total <= 5 {
            if self.eof {
                total
            } else {
                0
            }
        } else {
            bra86_decode_chunk(&mut self.buf[..total], self.ip, &mut self.state)
        };

        let emit = if self.eof { total } else { processed };
        self.ip = self.ip.wrapping_add(processed as u32);
        self.out_buf[..emit].copy_from_slice(&self.buf[..emit]);
        self.out_pos = 0;
        self.out_len = emit;

        let new_rem = total - emit;
        if new_rem > 0 {
            self.buf.copy_within(emit..total, 0);
        }
        self.rem_len = new_rem;
        Ok(())
    }
}

impl<R: Read> Read for BcjX86StreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.out_pos >= self.out_len {
            if self.eof && self.rem_len == 0 {
                return Ok(0);
            }
            self.refill()?;
        }
        let take = (self.out_len - self.out_pos).min(out.len());
        out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming GRZip Read adapter (block-by-block, <= 8 MiB per block)
// ============================================================================

struct GrzipStreamReader<R: Read> {
    inner: R,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R: Read> GrzipStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            out_buf: Vec::new(),
            out_pos: 0,
            eof: false,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        let mut hdr = [0u8; 28];
        match self.inner.read(&mut hdr[..1])? {
            0 => {
                self.eof = true;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut hdr[1..28])?;

        let orig_size = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let body_size = i32::from_le_bytes(hdr[16..20].try_into().unwrap());
        if orig_size < 0
            || body_size < 0
            || (orig_size as usize) > MAX_STREAM_BLOCK_BYTES
            || (body_size as usize) > MAX_STREAM_BLOCK_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid GRZip block header: orig={orig_size}, body={body_size}"),
            ));
        }

        let body_len = body_size as usize;
        let mut block = Vec::with_capacity(28 + body_len);
        block.extend_from_slice(&hdr);
        block.resize(28 + body_len, 0);
        self.inner.read_exact(&mut block[28..])?;

        self.out_buf = crate::codec::grzip_native::decompress_stream(&block)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("GRZip decode failed: {e}")))?;
        self.out_pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for GrzipStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.out_pos >= self.out_buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.refill()?;
        }
        let take = (self.out_buf.len() - self.out_pos).min(out.len());
        out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming Dict Read adapter (block-by-block)
// ============================================================================

struct DictStreamReader<R: Read> {
    inner: R,
    raw_remaining: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R: Read> DictStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            raw_remaining: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            eof: false,
        }
    }

    fn next_block(&mut self) -> io::Result<()> {
        let mut len_buf = [0u8; 4];
        match self.inner.read(&mut len_buf[..1])? {
            0 => {
                self.eof = true;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut len_buf[1..])?;
        let in_size = i32::from_le_bytes(len_buf);
        if in_size < 0 {
            let raw_len = in_size.unsigned_abs() as usize;
            if raw_len > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Dict raw block size {raw_len} exceeds 256 MiB cap"),
                ));
            }
            self.raw_remaining = raw_len;
            self.out_buf.clear();
            self.out_pos = 0;
        } else {
            let comp_len = in_size as usize;
            if comp_len > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Dict compressed block size {comp_len} exceeds 256 MiB cap"),
                ));
            }
            let mut framed = Vec::with_capacity(4 + comp_len);
            framed.extend_from_slice(&len_buf);
            framed.resize(4 + comp_len, 0);
            self.inner.read_exact(&mut framed[4..])?;

            self.out_buf.clear();
            crate::codec::dict::decode::dict_decompress(&mut Cursor::new(&framed), &mut self.out_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Dict decode failed: {e}")))?;
            self.out_pos = 0;
        }
        Ok(())
    }
}

impl<R: Read> Read for DictStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.raw_remaining > 0 {
                let take = self.raw_remaining.min(out.len());
                let n = self.inner.read(&mut out[..take])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Dict raw block truncated",
                    ));
                }
                self.raw_remaining -= n;
                return Ok(n);
            }
            if self.out_pos < self.out_buf.len() {
                let take = (self.out_buf.len() - self.out_pos).min(out.len());
                out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
                self.out_pos += take;
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            self.next_block()?;
        }
    }
}

// ============================================================================
// Streaming LZP Read adapter (block-by-block)
// ============================================================================

struct LzpStreamReader<R: Read> {
    inner: R,
    block_size: usize,
    min_match_len: usize,
    hash_size: usize,
    barrier: usize,
    smallest_len: usize,
    raw_remaining: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R: Read> LzpStreamReader<R> {
    fn new(inner: R, params: &[String]) -> Result<Self> {
        let (block_size, min_match_len, hash_size, barrier, smallest_len) =
            parse_freearc_lzp_params(params)?;
        Ok(Self {
            inner,
            block_size,
            min_match_len,
            hash_size,
            barrier,
            smallest_len,
            raw_remaining: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            eof: false,
        })
    }

    fn next_block(&mut self) -> io::Result<()> {
        let mut len_buf = [0u8; 4];
        match self.inner.read(&mut len_buf[..1])? {
            0 => {
                self.eof = true;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut len_buf[1..])?;
        let in_size = i32::from_le_bytes(len_buf);
        if in_size < 0 {
            let raw_len = in_size.unsigned_abs() as usize;
            if raw_len > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("LZP raw block size {raw_len} exceeds 256 MiB cap"),
                ));
            }
            self.raw_remaining = raw_len;
            self.out_buf.clear();
            self.out_pos = 0;
        } else {
            let comp_len = in_size as usize;
            if comp_len > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("LZP compressed block size {comp_len} exceeds 256 MiB cap"),
                ));
            }
            let mut block = vec![0u8; comp_len];
            self.inner.read_exact(&mut block)?;
            self.out_buf = lzp_decode_block(
                &block,
                self.block_size,
                self.min_match_len,
                self.hash_size,
                self.barrier,
                self.smallest_len,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LZP decode failed: {e}")))?;
            self.out_pos = 0;
        }
        Ok(())
    }
}

impl<R: Read> Read for LzpStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.raw_remaining > 0 {
                let take = self.raw_remaining.min(out.len());
                let n = self.inner.read(&mut out[..take])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "LZP raw block truncated",
                    ));
                }
                self.raw_remaining -= n;
                return Ok(n);
            }
            if self.out_pos < self.out_buf.len() {
                let take = (self.out_buf.len() - self.out_pos).min(out.len());
                out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
                self.out_pos += take;
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            self.next_block()?;
        }
    }
}

// ============================================================================
// Streaming MM Read adapter (header + sample-aligned 64 KiB chunks)
// ============================================================================

fn mm_round_down(value: usize, factor: usize) -> usize {
    if factor <= 1 {
        value
    } else {
        value - (value % factor)
    }
}

fn mm_round_up(value: usize, factor: usize) -> usize {
    if value != 0 && factor > 1 {
        mm_round_down(value - 1, factor) + factor
    } else {
        value
    }
}

struct MmStreamReader<R: Read> {
    inner: R,
    initialized: bool,
    passthrough: bool,
    eof: bool,
    header_remaining: usize,
    align_pending: usize,
    reorder: u8,
    num_chan: usize,
    byte_size: usize,
    sample_size: usize,
    chunk_cap: usize,
    base: Vec<u32>,
    scratch: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> MmStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            initialized: false,
            passthrough: false,
            eof: false,
            header_remaining: 0,
            align_pending: 0,
            reorder: 0,
            num_chan: 0,
            byte_size: 0,
            sample_size: 0,
            chunk_cap: 64 * 1024,
            base: Vec::new(),
            scratch: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    fn init_header(&mut self) -> io::Result<()> {
        self.initialized = true;
        let mut first = [0u8; 1];
        if self.inner.read(&mut first)? == 0 {
            self.eof = true;
            return Ok(());
        }
        let flags = first[0];
        if flags == 0 {
            self.passthrough = true;
            return Ok(());
        }
        if flags & !3 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported MM reorder flags: {flags:#x}"),
            ));
        }
        self.reorder = flags >> 1;

        let mut hdr = [0u8; 6];
        self.inner.read_exact(&mut hdr)?;
        let num_chan = hdr[0] as usize;
        let word_size = hdr[1] as usize;
        let offset = u32::from_le_bytes(hdr[2..6].try_into().unwrap()) as usize;
        let byte_size = (word_size + 7) / 8;
        let sample_size = num_chan
            .checked_mul(byte_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "MM sample size overflow"))?;
        if !(1..=4).contains(&byte_size) || sample_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported MM sample layout: chan={num_chan}, word_size={word_size}"),
            ));
        }

        self.num_chan = num_chan;
        self.byte_size = byte_size;
        self.sample_size = sample_size;
        self.header_remaining = offset;
        self.align_pending = mm_round_up(7 + offset, sample_size) - (7 + offset);
        self.chunk_cap = if sample_size > 1 {
            mm_round_down(64 * 1024, sample_size).max(sample_size)
        } else {
            64 * 1024
        };
        self.base = vec![0u32; num_chan];
        Ok(())
    }

    fn refill_chunk(&mut self) -> io::Result<()> {
        if self.align_pending > 0 {
            let mut pad = vec![0u8; self.align_pending];
            self.inner.read_exact(&mut pad)?;
            self.align_pending = 0;
        }

        self.out_buf.resize(self.chunk_cap, 0);
        let mut total = 0usize;
        while total < self.chunk_cap {
            let n = self.inner.read(&mut self.out_buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        if total == 0 {
            self.out_buf.clear();
            self.out_pos = 0;
            self.eof = true;
            return Ok(());
        }
        self.out_buf.truncate(total);

        if self.reorder == 1 && self.sample_size > 1 && total >= self.sample_size {
            let rows = total / self.sample_size;
            let full = rows * self.sample_size;
            self.scratch.resize(total, 0);
            for i in 0..self.sample_size {
                for j in 0..rows {
                    self.scratch[i + j * self.sample_size] = self.out_buf[i * rows + j];
                }
            }
            self.scratch[full..].copy_from_slice(&self.out_buf[full..]);
            self.out_buf.copy_from_slice(&self.scratch);
        }

        let full = mm_round_down(total, self.sample_size);
        let slice = &mut self.out_buf[..full];
        match self.byte_size {
            1 => {
                for sample in slice.chunks_exact_mut(self.num_chan) {
                    for i in 0..self.num_chan {
                        let val = (self.base[i] as u8).wrapping_add(sample[i]);
                        self.base[i] = val as u32;
                        sample[i] = val;
                    }
                }
            }
            2 => {
                let stride = self.num_chan * 2;
                for sample in slice.chunks_exact_mut(stride) {
                    for i in 0..self.num_chan {
                        let off = i * 2;
                        let d = u16::from_le_bytes([sample[off], sample[off + 1]]);
                        let val = (self.base[i] as u16).wrapping_add(d);
                        self.base[i] = val as u32;
                        sample[off..off + 2].copy_from_slice(&val.to_le_bytes());
                    }
                }
            }
            3 => {
                let stride = self.num_chan * 3;
                for sample in slice.chunks_exact_mut(stride) {
                    for i in 0..self.num_chan {
                        let off = i * 3;
                        let d = (sample[off] as u32)
                            | ((sample[off + 1] as u32) << 8)
                            | ((sample[off + 2] as u32) << 16);
                        let val = self.base[i].wrapping_add(d) & 0x00FF_FFFF;
                        self.base[i] = val;
                        sample[off..off + 3].copy_from_slice(&val.to_le_bytes()[..3]);
                    }
                }
            }
            4 => {
                let stride = self.num_chan * 4;
                for sample in slice.chunks_exact_mut(stride) {
                    for i in 0..self.num_chan {
                        let off = i * 4;
                        let d = u32::from_le_bytes(sample[off..off + 4].try_into().unwrap());
                        let val = self.base[i].wrapping_add(d);
                        self.base[i] = val;
                        sample[off..off + 4].copy_from_slice(&val.to_le_bytes());
                    }
                }
            }
            _ => unreachable!(),
        }

        self.out_pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for MmStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.initialized {
            self.init_header()?;
        }
        if self.eof {
            return Ok(0);
        }
        if self.passthrough {
            return self.inner.read(out);
        }
        if self.header_remaining > 0 {
            let take = self.header_remaining.min(out.len());
            let n = self.inner.read(&mut out[..take])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "MM original header truncated",
                ));
            }
            self.header_remaining -= n;
            return Ok(n);
        }
        while self.out_pos >= self.out_buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.refill_chunk()?;
        }
        let take = (self.out_buf.len() - self.out_pos).min(out.len());
        out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming TTA Read adapter (header + frame-by-frame)
// ============================================================================

struct TtaStreamReader<R: Read> {
    inner: R,
    initialized: bool,
    passthrough: bool,
    eof: bool,
    header: [u8; 4],
    raw_data: usize,
    sample_stride: usize,
    buf_chans: usize,
    header_remaining: usize,
    stored_remaining: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> TtaStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            initialized: false,
            passthrough: false,
            eof: false,
            header: [0u8; 4],
            raw_data: 0,
            sample_stride: 0,
            buf_chans: 0,
            header_remaining: 0,
            stored_remaining: 0,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    fn init_header(&mut self) -> io::Result<()> {
        self.initialized = true;
        self.inner.read_exact(&mut self.header)?;
        let level = self.header[0] as usize;
        let is_float = (self.header[1] % 2) as usize;
        let raw_data = (self.header[1] / 2) as usize;
        let num_chan = self.header[2] as usize;
        let word_size = self.header[3] as usize;
        let byte_size = (word_size + 7) / 8;

        if level > 3
            || raw_data > 1
            || (is_float != 0 && byte_size != 4)
            || (is_float == 0 && byte_size >= 4)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Unsupported TTA header: level={level}, is_float={is_float}, raw={raw_data}, chan={num_chan}, bits={word_size}"
                ),
            ));
        }

        if level == 0 {
            self.passthrough = true;
            return Ok(());
        }
        if num_chan == 0 || byte_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid TTA layout: chan={num_chan}, word_size={word_size}"),
            ));
        }

        let mut off_buf = [0u8; 4];
        self.inner.read_exact(&mut off_buf)?;
        let offset = u32::from_le_bytes(off_buf) as usize;

        self.raw_data = raw_data;
        self.sample_stride = num_chan * byte_size;
        self.buf_chans = num_chan << is_float;
        self.header_remaining = offset;
        Ok(())
    }

    fn refill_frame(&mut self) -> io::Result<()> {
        let mut size_buf = [0u8; 4];
        match self.inner.read(&mut size_buf[..1])? {
            0 => {
                self.eof = true;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut size_buf[1..])?;
        let bytes_read = u32::from_le_bytes(size_buf) as usize;
        if bytes_read > MAX_STREAM_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TTA block uncompressed size {bytes_read} exceeds 256 MiB cap"),
            ));
        }

        let frame_len = bytes_read / self.sample_stride;
        let rest_len = bytes_read % self.sample_stride;

        let mut framed = Vec::new();
        framed.extend_from_slice(&self.header);
        framed.extend_from_slice(&0u32.to_le_bytes()); // offset = 0 (already emitted)
        framed.extend_from_slice(&size_buf);

        if self.raw_data == 0 {
            let mut bas_buf = [0u8; 4];
            self.inner.read_exact(&mut bas_buf)?;
            let bit_array_size = u32::from_le_bytes(bas_buf) as usize;
            if bit_array_size > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TTA bit array size {bit_array_size} exceeds 256 MiB cap"),
                ));
            }
            if bit_array_size == 0 {
                self.stored_remaining = bytes_read;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            framed.extend_from_slice(&bas_buf);
            let cur = framed.len();
            framed.resize(cur + bit_array_size + rest_len, 0);
            self.inner.read_exact(&mut framed[cur..])?;
        } else {
            let raw_payload = frame_len
                .checked_mul(self.buf_chans)
                .and_then(|v| v.checked_mul(4))
                .and_then(|v| v.checked_add(rest_len))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TTA frame overflow"))?;
            if raw_payload > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TTA raw frame exceeds 256 MiB cap",
                ));
            }
            let cur = framed.len();
            framed.resize(cur + raw_payload, 0);
            self.inner.read_exact(&mut framed[cur..])?;
        }

        self.out_buf.clear();
        crate::formats::freearc::tta::decompress_tta_native_stream(
            &mut Cursor::new(&framed),
            &mut self.out_buf,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TTA decode failed: {e}")))?;
        self.out_pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for TtaStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if !self.initialized {
            self.init_header()?;
        }
        if self.eof {
            return Ok(0);
        }
        if self.passthrough {
            return self.inner.read(out);
        }
        if self.header_remaining > 0 {
            let take = self.header_remaining.min(out.len());
            let n = self.inner.read(&mut out[..take])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TTA header truncated",
                ));
            }
            self.header_remaining -= n;
            return Ok(n);
        }
        loop {
            if self.stored_remaining > 0 {
                let take = self.stored_remaining.min(out.len());
                let n = self.inner.read(&mut out[..take])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TTA stored frame truncated",
                    ));
                }
                self.stored_remaining -= n;
                return Ok(n);
            }
            if self.out_pos < self.out_buf.len() {
                let take = (self.out_buf.len() - self.out_pos).min(out.len());
                out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
                self.out_pos += take;
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            self.refill_frame()?;
        }
    }
}

// ============================================================================
// Streaming 4x4 Read adapter (chunk-by-chunk, capping in_size/out_size <= 256 MiB)
// ============================================================================

struct Blocked4x4StreamReader<R: Read> {
    inner: R,
    inner_method: String,
    password: Option<String>,
    version_checked: bool,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R: Read> Blocked4x4StreamReader<R> {
    fn new(inner: R, params: &[String], password: Option<&str>) -> Result<Self> {
        let inner_start = params
            .iter()
            .position(|p| !is_4x4_own_option(p))
            .ok_or_else(|| anyhow!("4x4 method missing inner compressor specification"))?;
        let inner_method = params[inner_start..].join(":");
        Ok(Self {
            inner,
            inner_method,
            password: password.map(|s| s.to_string()),
            version_checked: false,
            out_buf: Vec::new(),
            out_pos: 0,
            eof: false,
        })
    }

    fn refill_chunk(&mut self) -> io::Result<()> {
        if !self.version_checked {
            let mut ver = [0u8; 4];
            self.inner.read_exact(&mut ver)?;
            let v = u32::from_le_bytes(ver);
            if v != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsupported 4x4 stream version: {v}"),
                ));
            }
            self.version_checked = true;
        }

        let mut hdr = [0u8; 8];
        match self.inner.read(&mut hdr[..1])? {
            0 => {
                self.eof = true;
                self.out_buf.clear();
                self.out_pos = 0;
                return Ok(());
            }
            _ => {}
        }
        self.inner.read_exact(&mut hdr[1..8])?;

        let out_size = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let in_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;

        if in_size > MAX_STREAM_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("4x4 chunk input size {in_size} exceeds 256 MiB cap"),
            ));
        }
        if out_size > MAX_STREAM_BLOCK_BYTES as i32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("4x4 chunk output size {out_size} exceeds 256 MiB cap"),
            ));
        }

        let mut payload = vec![0u8; in_size];
        self.inner.read_exact(&mut payload)?;

        if out_size == -1 {
            self.out_buf = payload;
        } else if out_size < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid negative 4x4 chunk output size: {out_size}"),
            ));
        } else {
            self.out_buf = FreeArcReader::<Cursor<Vec<u8>>>::decompress_data(
                &self.inner_method,
                &payload,
                out_size as usize,
                self.password.as_deref(),
            )
            .map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("4x4 chunk decode failed: {e}"))
            })?;
        }
        self.out_pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for Blocked4x4StreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.out_pos >= self.out_buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.refill_chunk()?;
        }
        let take = (self.out_buf.len() - self.out_pos).min(out.len());
        out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming Zstd Read adapter (`mzstd::DecoderSessionOwned`, bounded 64 KiB)
// ============================================================================

#[cfg(feature = "zstd-decode")]
struct ZstdStreamReader<R: Read> {
    inner: R,
    session: mzstd::DecoderSessionOwned,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    in_eof: bool,
}

#[cfg(feature = "zstd-decode")]
impl<R: Read> ZstdStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            session: mzstd::Decompressor::default().into_session(),
            in_buf: vec![0u8; 64 * 1024],
            in_pos: 0,
            in_len: 0,
            in_eof: false,
        }
    }
}

#[cfg(feature = "zstd-decode")]
impl<R: Read> Read for ZstdStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.in_pos == self.in_len && !self.in_eof {
                self.in_pos = 0;
                self.in_len = self.inner.read(&mut self.in_buf)?;
                if self.in_len == 0 {
                    self.in_eof = true;
                }
            }

            let op = if self.in_eof {
                mzstd::DecodeOperation::Finish
            } else {
                mzstd::DecodeOperation::Process
            };
            let input_slice = &self.in_buf[self.in_pos..self.in_len];
            let progress = self
                .session
                .process(input_slice, out, op)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Zstd decode failed: {e}")))?;
            self.in_pos += progress.consumed;

            if progress.produced > 0 {
                return Ok(progress.produced);
            }
            if self.in_eof && self.in_pos == self.in_len {
                if !self.session.is_finished() && progress.status != mzstd::DecoderStatus::Finished {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated zstd stream",
                    ));
                }
                return Ok(0);
            }
        }
    }
}

// ============================================================================
// Streaming LZ4 Read adapter (caps size prefix <= 256 MiB)
// ============================================================================

#[cfg(feature = "lz4")]
struct Lz4StreamReader<R: Read> {
    inner: R,
    out_buf: Vec<u8>,
    out_pos: usize,
    decoded: bool,
}

#[cfg(feature = "lz4")]
impl<R: Read> Lz4StreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            out_buf: Vec::new(),
            out_pos: 0,
            decoded: false,
        }
    }

    fn decode_once(&mut self) -> io::Result<()> {
        self.decoded = true;
        let mut hdr = [0u8; 4];
        match self.inner.read(&mut hdr[..1])? {
            0 => return Ok(()),
            _ => {}
        }
        self.inner.read_exact(&mut hdr[1..4])?;
        let uncomp_size = u32::from_le_bytes(hdr) as usize;
        if uncomp_size > MAX_STREAM_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("LZ4 uncompressed size prefix {uncomp_size} exceeds 256 MiB cap"),
            ));
        }

        let mut compressed = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = self.inner.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if compressed.len() + n > MAX_STREAM_BLOCK_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LZ4 compressed payload exceeds 256 MiB cap",
                ));
            }
            compressed.extend_from_slice(&chunk[..n]);
        }

        self.out_buf = lz4_flex::block::decompress(&compressed, uncomp_size).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("LZ4 decode failed: {e}"))
        })?;
        self.out_pos = 0;
        Ok(())
    }
}

#[cfg(feature = "lz4")]
impl<R: Read> Read for Lz4StreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.decoded {
            self.decode_once()?;
        }
        if self.out_pos >= self.out_buf.len() {
            return Ok(0);
        }
        let take = (self.out_buf.len() - self.out_pos).min(out.len());
        out[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

// ============================================================================
// Streaming XZ Read adapter (constant-memory LZMA2 + CRC32 verification)
// ============================================================================

struct SharedTakeReader<R: Read> {
    inner: Rc<RefCell<R>>,
    remaining: u64,
}

impl<R: Read> Read for SharedTakeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_take = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.borrow_mut().read(&mut buf[..max_take])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

struct XzStreamReader<R: Read> {
    inner: Rc<RefCell<R>>,
    lzma2: Option<LZMA2Reader<SharedTakeReader<R>>>,
    check_type: u16,
    compressed_size: u64,
    hasher: crc32fast::Hasher,
    initialized: bool,
    eof: bool,
}

impl<R: Read> XzStreamReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: Rc::new(RefCell::new(inner)),
            lzma2: None,
            check_type: 0,
            compressed_size: 0,
            hasher: crc32fast::Hasher::new(),
            initialized: false,
            eof: false,
        }
    }

    fn read_vli_slice(data: &[u8], pos: &mut usize) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if *pos >= data.len() || shift > 63 {
                return None;
            }
            let b = data[*pos];
            *pos += 1;
            result |= ((b & 0x7F) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Some(result);
            }
        }
    }

    fn init(&mut self) -> io::Result<()> {
        self.initialized = true;
        let mut shdr = [0u8; 12];
        self.inner.borrow_mut().read_exact(&mut shdr)?;
        if shdr[..6] != [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XZ bad stream header magic",
            ));
        }
        let expected_hcrc = u32::from_le_bytes(shdr[8..12].try_into().unwrap());
        if crc32fast::hash(&shdr[6..8]) != expected_hcrc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XZ stream header CRC32 mismatch",
            ));
        }
        let stream_flags = u16::from_le_bytes([shdr[6], shdr[7]]);
        self.check_type = stream_flags & 0x0F;

        let mut hsz = [0u8; 1];
        self.inner.borrow_mut().read_exact(&mut hsz)?;
        if hsz[0] == 0 {
            self.eof = true;
            return Ok(());
        }
        let total_header_size = (hsz[0] as usize + 1) * 4;
        let mut bhdr = vec![0u8; total_header_size];
        bhdr[0] = hsz[0];
        self.inner.borrow_mut().read_exact(&mut bhdr[1..])?;

        let crc_pos = total_header_size - 4;
        let expected_bcrc = u32::from_le_bytes(bhdr[crc_pos..crc_pos + 4].try_into().unwrap());
        if crc32fast::hash(&bhdr[..crc_pos]) != expected_bcrc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XZ block header CRC32 mismatch",
            ));
        }

        let mut hpos = 1usize;
        let block_flags = bhdr[hpos];
        hpos += 1;
        let has_compressed_size = (block_flags >> 6) & 1 == 1;
        let has_uncompressed_size = (block_flags >> 7) & 1 == 1;
        if !has_compressed_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XZ block without Compressed Size field is not supported",
            ));
        }
        let compressed_size = Self::read_vli_slice(&bhdr, &mut hpos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "XZ compressed size VLI error")
        })?;
        if has_uncompressed_size {
            let _ = Self::read_vli_slice(&bhdr, &mut hpos).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "XZ uncompressed size VLI error")
            })?;
        }
        let _filter_id = Self::read_vli_slice(&bhdr, &mut hpos).unwrap_or(0);
        let prop_size = Self::read_vli_slice(&bhdr, &mut hpos).unwrap_or(0) as usize;
        let dict_prop = if prop_size > 0 && hpos < crc_pos {
            bhdr[hpos]
        } else {
            22
        };
        let prop = dict_prop.min(40);
        let dict_size = if prop == 40 {
            u32::MAX
        } else {
            (2u32 | (prop as u32 & 1)) << (prop as u32 / 2 + 11)
        };

        self.compressed_size = compressed_size;
        let take_reader = SharedTakeReader {
            inner: Rc::clone(&self.inner),
            remaining: compressed_size,
        };
        self.lzma2 = Some(LZMA2Reader::new(take_reader, dict_size, None));
        Ok(())
    }

    fn verify_trailer(&mut self) -> io::Result<()> {
        if self.check_type == 1 {
            let data_padding = (4 - (self.compressed_size as usize % 4)) % 4;
            let mut pad = [0u8; 3];
            if data_padding > 0 {
                self.inner.borrow_mut().read_exact(&mut pad[..data_padding])?;
            }
            let mut check_buf = [0u8; 4];
            if self.inner.borrow_mut().read_exact(&mut check_buf).is_ok() {
                let expected = u32::from_le_bytes(check_buf);
                let actual = std::mem::replace(&mut self.hasher, crc32fast::Hasher::new()).finalize();
                if actual != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XZ block CRC32 mismatch — data corrupt",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for XzStreamReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.initialized {
            self.init()?;
        }
        if self.eof {
            return Ok(0);
        }
        let Some(ref mut dec) = self.lzma2 else {
            return Ok(0);
        };
        let n = dec.read(out)?;
        if n > 0 {
            self.hasher.update(&out[..n]);
            return Ok(n);
        }
        self.eof = true;
        self.lzma2 = None;
        self.verify_trailer()?;
        Ok(0)
    }
}

// ============================================================================
// Pipeline eligibility & execution
// ============================================================================

/// Returns true if the entire FreeArc codec + encryption chain can execute
/// purely in streaming mode (zero multi-GB intermediate buffers).
///
/// Honest architectural exceptions (`can_stream_pipeline == false`):
/// - `dispack`: unchunked 19-substream block format (`[len0..len18][s0]..[s18]`).
/// - `srep`: `INDEX_LZ` / `IO_LZ` requires `Read + Seek` input and `Read + Write + Seek` output.
pub fn can_stream_pipeline(compressors: &[CodecSpec], encryption: &[CodecSpec]) -> bool {
    for enc in encryption {
        let lower = enc.name.to_ascii_lowercase();
        let (cipher_part, mode_part) = match lower.split_once('/') {
            Some((c, m)) => (c, m),
            None => (lower.as_str(), "ctr"),
        };
        let mode_ok = mode_part == "ctr" || mode_part == "cfb";
        let cipher_ok = cipher_part.starts_with("aes")
            || cipher_part.starts_with("blowfish")
            || cipher_part.starts_with("twofish")
            || cipher_part.starts_with("serpent");
        if !mode_ok || !cipher_ok {
            return false;
        }
    }

    for c in compressors {
        match c.name.as_str() {
            "" | "store" | "storing" | "lzma" | "lzma2" | "delta" | "exe" | "bcj"
            | "bcj_x86" | "rep" | "ppmd" | "tor" | "tornado" | "grzip" | "dict" | "mm"
            | "tta" | "lzp" | "4x4" | "xz" => {}
            "zstd" | "zst" => {
                #[cfg(not(feature = "zstd-decode"))]
                return false;
            }
            "lz4" => {
                #[cfg(not(feature = "lz4"))]
                return false;
            }
            "brotli" | "br" => {
                #[cfg(not(feature = "brotli"))]
                return false;
            }
            "snappy" | "snap" => {
                #[cfg(not(feature = "snappy"))]
                return false;
            }
            "deflate" | "zlib" => {
                #[cfg(not(feature = "deflate"))]
                return false;
            }
            _ => return false,
        }
    }
    true
}

fn wrap_read_stage<'a>(
    reader: Box<dyn Read + 'a>,
    spec: &CodecSpec,
    password: Option<&str>,
) -> Result<Box<dyn Read + 'a>> {
    match spec.name.as_str() {
        "" | "store" | "storing" => Ok(reader),
        "lzma" => {
            let (dict_size, lc, lp, pb) = parse_freearc_lzma_params(&spec.params);
            let lzma_reader = LZMAReader::new(reader, u64::MAX, lc, lp, pb, dict_size, None)
                .map_err(|e| anyhow!("Streaming LZMA init failed: {e}"))?;
            Ok(Box::new(lzma_reader))
        }
        "lzma2" => {
            let dict_size = parse_freearc_lzma2_params(&spec.params);
            Ok(Box::new(LZMA2Reader::new(reader, dict_size, None)))
        }
        "ppmd" => {
            let (order, mem_u32, mr_method) = parse_freearc_ppmd_params(&spec.params);
            let restore_method = crate::codec::ppmd::PpmdRestoreMethod::try_from(mr_method)
                .map_err(|e| anyhow!("Invalid PPMd restore method: {e}"))?;
            let opts = crate::codec::ppmd::PpmdOptions {
                order,
                memory_size: (mem_u32 as usize).min(crate::codec::ppmd::PpmdOptions::MAX_MEMORY_SIZE),
                variant: crate::codec::ppmd::PpmdVariant::I,
                restore_method,
            };
            let dec = crate::codec::ppmd::i::PpmdIDecoder::new(reader, opts)
                .map_err(|e| anyhow!("Streaming PPMd init failed: {e}"))?;
            Ok(Box::new(dec))
        }
        "delta" => Ok(Box::new(DeltaStreamReader::new(reader))),
        "exe" | "bcj" | "bcj_x86" => Ok(Box::new(BcjX86StreamReader::new(reader))),
        "grzip" => Ok(Box::new(GrzipStreamReader::new(reader))),
        "dict" => Ok(Box::new(DictStreamReader::new(reader))),
        "mm" => Ok(Box::new(MmStreamReader::new(reader))),
        "tta" => Ok(Box::new(TtaStreamReader::new(reader))),
        "lzp" => Ok(Box::new(LzpStreamReader::new(reader, &spec.params)?)),
        "4x4" => Ok(Box::new(Blocked4x4StreamReader::new(
            reader,
            &spec.params,
            password,
        )?)),
        "xz" => Ok(Box::new(XzStreamReader::new(reader))),
        "zstd" | "zst" => {
            #[cfg(feature = "zstd-decode")]
            {
                Ok(Box::new(ZstdStreamReader::new(reader)))
            }
            #[cfg(not(feature = "zstd-decode"))]
            {
                let _ = reader;
                bail!("Zstd streaming requires the 'zstd-decode' or 'zstd' feature")
            }
        }
        "lz4" => {
            #[cfg(feature = "lz4")]
            {
                Ok(Box::new(Lz4StreamReader::new(reader)))
            }
            #[cfg(not(feature = "lz4"))]
            {
                let _ = reader;
                bail!("LZ4 streaming requires the 'lz4' feature")
            }
        }
        "brotli" | "br" => {
            #[cfg(feature = "brotli")]
            {
                Ok(Box::new(brotli::Decompressor::new(reader, 4096)))
            }
            #[cfg(not(feature = "brotli"))]
            {
                let _ = reader;
                bail!("Brotli streaming requires the 'brotli' feature")
            }
        }
        "snappy" | "snap" => {
            #[cfg(feature = "snappy")]
            {
                Ok(Box::new(snap::read::FrameDecoder::new(reader)))
            }
            #[cfg(not(feature = "snappy"))]
            {
                let _ = reader;
                bail!("Snappy streaming requires the 'snappy' feature")
            }
        }
        "deflate" => {
            #[cfg(feature = "deflate")]
            {
                Ok(Box::new(flate2::read::DeflateDecoder::new(reader)))
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = reader;
                bail!("Deflate streaming requires the 'deflate' feature")
            }
        }
        "zlib" => {
            #[cfg(feature = "deflate")]
            {
                Ok(Box::new(flate2::read::ZlibDecoder::new(reader)))
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = reader;
                bail!("Zlib streaming requires the 'deflate' feature")
            }
        }
        other => bail!("Unexpected non-Read-streaming codec in pipeline: {other}"),
    }
}

fn is_push_only_codec(name: &str) -> bool {
    matches!(name, "rep" | "tor" | "tornado")
}

/// Stream a solid block directly from `source` (already positioned and bounded
/// to `compressed_size`) through decryptors and decompressors into `sink`.
pub fn stream_block_to_sink<'a, R, W>(
    source: R,
    compressors: &[CodecSpec],
    encryption: &[CodecSpec],
    password: Option<&str>,
    sink: &mut W,
) -> Result<()>
where
    R: Read + 'a,
    W: Write,
{
    let mut reader: Box<dyn Read + 'a> = Box::new(io::BufReader::with_capacity(256 * 1024, source));

    // 1. Wrap streaming decryptors (reverse order for cascaded ciphers).
    if !encryption.is_empty() {
        let pwd = password.ok_or_else(|| {
            anyhow!("Archive block is encrypted — supply a password with --password / -p")
        })?;
        for spec in encryption.iter().rev() {
            let enc_str = if spec.params.is_empty() {
                spec.name.clone()
            } else {
                format!("{}:{}", spec.name, spec.params.join(":"))
            };
            let cipher = StreamCipherState::from_spec(&enc_str, pwd)?;
            reader = Box::new(StreamDecryptReader {
                inner: reader,
                cipher,
            });
        }
    }

    // 2. Decode stages in reverse order of encoding (`compressors.len()-1` down to `0`).
    // Push-only codecs (`rep`, `tor`/`tornado`) take `(Read, Write)`:
    // - If at stage index 0 (the final stage), pump directly into `sink`.
    // - If at stage index > 0 (followed by further inner stages), decode into a
    //   constant-RAM RAII temp spool file and continue wrapping inner stages as `Read`.
    let mut idx = compressors.len();
    while idx > 0 {
        idx -= 1;
        let spec = &compressors[idx];
        if is_push_only_codec(spec.name.as_str()) {
            if idx == 0 {
                match spec.name.as_str() {
                    "rep" => {
                        crate::codec::rep::decode::rep_decompress(&mut *reader, sink)
                            .map_err(|e| anyhow!("Streaming REP decode failed: {e}"))?;
                    }
                    "tor" | "tornado" => {
                        crate::codec::tornado::decode::decompress(&mut reader, sink)
                            .map_err(|e| anyhow!("Streaming Tornado decode failed: {e}"))?;
                    }
                    _ => unreachable!(),
                }
                sink.flush()?;
                return Ok(());
            } else {
                let mut spool = TempSpoolFile::create()?;
                {
                    let mut bw = BufWriter::with_capacity(256 * 1024, &mut spool);
                    match spec.name.as_str() {
                        "rep" => {
                            crate::codec::rep::decode::rep_decompress(&mut *reader, &mut bw)
                                .map_err(|e| anyhow!("Streaming REP decode failed: {e}"))?;
                        }
                        "tor" | "tornado" => {
                            crate::codec::tornado::decode::decompress(&mut reader, &mut bw)
                                .map_err(|e| anyhow!("Streaming Tornado decode failed: {e}"))?;
                        }
                        _ => unreachable!(),
                    }
                    bw.flush()?;
                }
                spool.rewind()?;
                reader = Box::new(io::BufReader::with_capacity(256 * 1024, spool));
            }
        } else {
            reader = wrap_read_stage(reader, spec, password)?;
        }
    }

    // 3. Pump final Read stage directly into sink.
    let mut copy_buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut copy_buf)?;
        if n == 0 {
            break;
        }
        sink.write_all(&copy_buf[..n])?;
    }
    sink.flush()?;
    Ok(())
}

/// Helper to create a directory safely inside `dest_dir`.
pub fn create_safe_dir(dest_dir: &Path, archive_path: &str) -> Result<()> {
    let safe_rel = sanitize_relative_path(archive_path)?;
    let full = dest_dir.join(safe_rel);
    std::fs::create_dir_all(&full).with_context(|| format!("creating {}", full.display()))
}

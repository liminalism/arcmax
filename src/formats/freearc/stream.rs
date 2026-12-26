use crate::codec::filters::freearc_delta::FreeArcDeltaReader;
use crate::core::crypto::{derive_cipher_params, CipherAlgorithm};
use crate::formats::arcmax::ExtractProgress;
use crate::formats::freearc::reader::{
    blocked_reader,    parse_freearc_lzma2_params, parse_freearc_lzma_params,
    parse_freearc_ppmd_params, sanitize_relative_path,
};
use crate::formats::freearc::utils::CodecSpec;
use anyhow::{anyhow, bail, Context, Result};
use cfb_mode::BufDecryptor;
use crypto_common::generic_array::GenericArray;
use ctr::cipher::{InnerIvInit, KeyInit, KeyIvInit, StreamCipher};
use ctr::CtrCore;
use lzma_rust2::{Lzma2Reader, LzmaReader};
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_STREAM_BLOCK_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct BlockFileSlice {
    pub path: String,
    pub offset_in_block: u64,
    pub size: u64,
    pub crc: u32,
}

pub enum SplitTarget {
    ExtractToDir(PathBuf),
    VerifyOnly,
}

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

            if self.block_offset < file_start {
                let skip = (file_start - self.block_offset).min(buf.len() as u64) as usize;
                self.block_offset += skip as u64;
                buf = &buf[skip..];
                continue;
            }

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
    lzma2: Option<Lzma2Reader<SharedTakeReader<R>>>,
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
        self.lzma2 = Some(Lzma2Reader::new(take_reader, dict_size, None));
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
            let lzma_reader = LzmaReader::new(reader, u64::MAX, lc, lp, pb, dict_size, None)
                .map_err(|e| anyhow!("Streaming LZMA init failed: {e}"))?;
            Ok(Box::new(lzma_reader))
        }
        "lzma2" => {
            let dict_size = parse_freearc_lzma2_params(&spec.params);
            Ok(Box::new(Lzma2Reader::new(reader, dict_size, None)))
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
        "delta" => Ok(Box::new(FreeArcDeltaReader::new(reader))),
        "exe" | "bcj" | "bcj_x86" => Ok(Box::new(BcjX86StreamReader::new(reader))),
        "grzip" => Ok(Box::new(crate::codec::GrzipReader::new(reader))),
        "dict" => Ok(Box::new(DictStreamReader::new(reader))),
        "mm" => Ok(Box::new(crate::codec::mm::MmReader::new(reader))),
        "tta" => Ok(Box::new(crate::codec::tta::TtaReader::new(reader))),
        "lzp" => {
            let params = crate::codec::LzpParams::parse(&spec.params)?;
            Ok(Box::new(crate::codec::LzpReader::new(reader, params)))
        }
        "4x4" => Ok(Box::new(blocked_reader(reader, &spec.params, password)?)),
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

pub fn create_safe_dir(dest_dir: &Path, archive_path: &str) -> Result<()> {
    let safe_rel = sanitize_relative_path(archive_path)?;
    let full = dest_dir.join(safe_rel);
    std::fs::create_dir_all(&full).with_context(|| format!("creating {}", full.display()))
}

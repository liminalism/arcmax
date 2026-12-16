//! FreeArc `4x4` parallel blocked codec (`Method::Blocked`).
//!
//! Splits the input stream into `block_size`-byte chunks, runs the inner
//! `Method` pipeline across chunks in parallel with `rayon`, and frames the
//! output using the exact FreeArc `4x4` wire format:
//!
//! ```text
//! [version: u32 LE = 0]
//! ([out_size: i32 LE][in_size: u32 LE][payload: in_size bytes])*
//! ```
//!
//! When `out_size == -1`, the chunk payload is stored uncompressed (used when
//! `min_compress_ratio` triggers or compression expands an unencrypted chunk).
//! If the inner `Method` contains `Method::Encryption`, per-chunk IVs are
//! derived via `chunk_iv[..8] ^= (chunk_idx as u64).to_le_bytes()` so parallel
//! chunks never reuse the same CTR/CFB keystream.

use std::io::{self, Read, Write};

use rand::RngCore;
use rayon::prelude::*;

use crate::codec::encrypt::EncryptionCodec;
use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};
use crate::method::ast::{BlockedOptions, Method};
use crate::method::planner::{self, PipelineContext};

/// FreeArc `4x4` stream version.
const FORMAT_VERSION: u32 = 0;

/// Default block size if `BlockedOptions::block_size == 0` (16 MiB).
const DEFAULT_BLOCK_SIZE: usize = 16 * 1024 * 1024;

/// Maximum permitted chunk size on encode/decode (256 MiB) to prevent OOM on corrupt headers.
const MAX_CHUNK_SIZE: usize = 256 * 1024 * 1024;

/// Maximum buffered payload bytes per parallel batch.
const MAX_BATCH_BYTES: usize = 64 * 1024 * 1024;

/// Codec implementing FreeArc's `4x4` parallel blocked wrapper (`Method::Blocked`).
pub struct BlockedCodec {
    options: BlockedOptions,
    context: PipelineContext,
}

impl BlockedCodec {
    /// Construct a `BlockedCodec` from `BlockedOptions` and `PipelineContext`.
    pub fn new(options: BlockedOptions, context: PipelineContext) -> Self {
        Self { options, context }
    }

    /// Borrow the underlying `BlockedOptions` (including any populated salt/IV).
    pub fn options(&self) -> &BlockedOptions {
        &self.options
    }

    fn effective_block_size(&self) -> Result<usize> {
        let bs = if self.options.block_size == 0 {
            DEFAULT_BLOCK_SIZE
        } else {
            self.options.block_size
        };
        if bs > MAX_CHUNK_SIZE {
            return Err(ArcError::Codec {
                codec: "4x4",
                message: format!(
                    "block_size {} exceeds maximum allowed chunk size {}",
                    bs, MAX_CHUNK_SIZE
                ),
            });
        }
        Ok(bs)
    }

    fn batch_chunk_limit(&self) -> usize {
        if self.options.threads > 0 {
            self.options.threads.clamp(1, 64) * 2
        } else {
            rayon::current_num_threads().clamp(1, 64) * 2
        }
    }

    fn ensure_encryption_params(&mut self) -> Result<bool> {
        let has_enc = method_contains_encryption(&self.options.inner);
        if has_enc {
            if self.context.password.is_none() {
                return Err(ArcError::PasswordRequired);
            }
            populate_encryption_salt_and_iv(&mut self.options.inner);
        }
        Ok(has_enc)
    }
}

fn method_contains_encryption(method: &Method) -> bool {
    match method {
        Method::Encryption(_) => true,
        Method::Pipeline(stages) => stages.iter().any(method_contains_encryption),
        Method::Blocked(opts) => method_contains_encryption(&opts.inner),
        _ => false,
    }
}

fn populate_encryption_salt_and_iv(method: &mut Method) {
    match method {
        Method::Encryption(opts) => {
            if opts.salt.is_empty() {
                let mut salt = vec![0u8; 32];
                rand::rng().fill_bytes(&mut salt);
                opts.salt = salt;
            }
            if opts.iv.is_empty() {
                let mut iv = vec![0u8; opts.cipher.iv_len()];
                rand::rng().fill_bytes(&mut iv);
                opts.iv = iv;
            }
        }
        Method::Pipeline(stages) => {
            for stage in stages {
                populate_encryption_salt_and_iv(stage);
            }
        }
        Method::Blocked(opts) => {
            populate_encryption_salt_and_iv(&mut opts.inner);
        }
        _ => {}
    }
}

fn derive_method_for_chunk(method: &Method, chunk_idx: u64) -> Method {
    match method {
        Method::Encryption(opts) => {
            let mut cloned = opts.clone();
            cloned.iv = EncryptionCodec::derive_chunk_iv(&opts.iv, chunk_idx);
            Method::Encryption(cloned)
        }
        Method::Pipeline(stages) => Method::Pipeline(
            stages
                .iter()
                .map(|s| derive_method_for_chunk(s, chunk_idx))
                .collect(),
        ),
        Method::Blocked(opts) => {
            let mut cloned = opts.clone();
            cloned.inner = Box::new(derive_method_for_chunk(&opts.inner, chunk_idx));
            Method::Blocked(cloned)
        }
        other => other.clone(),
    }
}

fn order0_entropy_pct(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut compressed_bytes = 0.0;
    for &c in &counts {
        if c > 0 {
            let cf = c as f64;
            compressed_bytes += cf * (len / cf).log2() / 8.0;
        }
    }
    (compressed_bytes / len) * 100.0
}

fn build_optional_pool(threads: usize) -> Result<Option<rayon::ThreadPool>> {
    if threads > 0 && threads < rayon::current_num_threads() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|e| ArcError::Codec {
                codec: "4x4",
                message: format!("failed to build rayon thread pool: {e}"),
            })?;
        Ok(Some(pool))
    } else {
        Ok(None)
    }
}

fn run_in_optional_pool<T, F>(
    pool: Option<&rayon::ThreadPool>,
    item_count: usize,
    op: F,
) -> Result<Vec<T>>
where
    T: Send,
    F: FnOnce() -> Result<Vec<T>> + Send,
{
    if let Some(p) = pool {
        if item_count > 1 {
            return p.install(op);
        }
    }
    op()
}

fn compress_single_chunk(
    chunk_idx: u64,
    chunk: &[u8],
    inner: &Method,
    context: &PipelineContext,
    has_encryption: bool,
    min_compress_ratio: Option<u8>,
) -> Result<(i32, Vec<u8>)> {
    if !has_encryption {
        if let Some(max_ratio) = min_compress_ratio {
            if chunk.len() >= 1024 && order0_entropy_pct(chunk) >= max_ratio as f64 {
                return Ok((-1, chunk.to_vec()));
            }
        }
    }

    let chunk_method = if has_encryption {
        derive_method_for_chunk(inner, chunk_idx)
    } else {
        inner.clone()
    };

    let mut stages = planner::plan_with_context(&chunk_method, context);
    let buf = match stages.as_mut_slice() {
        [] => chunk.to_vec(),
        [first, rest @ ..] => {
            let mut cur = first.compress(chunk)?;
            for stage in rest.iter_mut() {
                cur = stage.compress(&cur)?;
            }
            cur
        }
    };

    if !has_encryption {
        if let Some(max_ratio) = min_compress_ratio {
            if buf.len().saturating_mul(100) >= chunk.len().saturating_mul(max_ratio as usize) {
                return Ok((-1, chunk.to_vec()));
            }
        } else if buf.len() > chunk.len() {
            return Ok((-1, chunk.to_vec()));
        }
    }

    let out_size = i32::try_from(chunk.len()).map_err(|_| ArcError::Codec {
        codec: "4x4",
        message: format!("chunk length {} exceeds i32::MAX", chunk.len()),
    })?;
    Ok((out_size, buf))
}

fn decompress_single_chunk(
    chunk_idx: u64,
    out_size: i32,
    payload: Vec<u8>,
    inner: &Method,
    context: &PipelineContext,
    has_encryption: bool,
) -> Result<Vec<u8>> {
    if out_size == -1 {
        return Ok(payload);
    }

    let expected_len = usize::try_from(out_size).map_err(|_| ArcError::Codec {
        codec: "4x4",
        message: format!("invalid chunk out_size: {out_size}"),
    })?;

    let chunk_method = if has_encryption {
        derive_method_for_chunk(inner, chunk_idx)
    } else {
        inner.clone()
    };

    let mut stages = planner::plan_with_context(&chunk_method, context);
    let mut buf = payload;
    for stage in stages.iter_mut().rev() {
        buf = stage.decompress(&buf)?;
    }

    if buf.len() != expected_len {
        return Err(ArcError::Codec {
            codec: "4x4",
            message: format!(
                "chunk {chunk_idx} decoded length mismatch: expected {expected_len}, got {}",
                buf.len()
            ),
        });
    }

    Ok(buf)
}

fn read_chunk_lazy(input: &mut dyn Read, max_len: usize) -> io::Result<Vec<u8>> {
    const INITIAL_STEP: usize = 64 * 1024;
    let mut buf = vec![0u8; max_len.min(INITIAL_STEP)];
    let mut total = 0usize;
    while total < max_len {
        if total == buf.len() {
            let next_len = (buf.len().saturating_mul(2)).min(max_len);
            buf.resize(next_len, 0);
        }
        let target_end = buf.len().min(max_len);
        match input.read(&mut buf[total..target_end]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(total);
    Ok(buf)
}

fn read_exact_or_eof(input: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match input.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

impl Codec for BlockedCodec {
    fn name(&self) -> &'static str {
        "4x4"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let block_size = self.effective_block_size()?;
        let has_encryption = self.ensure_encryption_params()?;
        let batch_limit = self.batch_chunk_limit();
        let pool = build_optional_pool(self.options.threads)?;

        // Write FreeArc 4x4 version header (= 0).
        output.write_all(&FORMAT_VERSION.to_le_bytes())?;

        let mut bytes_in = 0u64;
        let mut bytes_out = 4u64;
        let mut chunk_idx = 0u64;
        let mut eof = false;

        while !eof {
            let mut batch: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut batch_bytes = 0usize;

            while batch.len() < batch_limit && batch_bytes < MAX_BATCH_BYTES {
                let chunk = read_chunk_lazy(input, block_size)?;
                let n = chunk.len();
                if n == 0 {
                    eof = true;
                    break;
                }
                bytes_in += n as u64;
                batch_bytes += n;
                batch.push((chunk_idx, chunk));
                chunk_idx += 1;
                if n < block_size {
                    eof = true;
                    break;
                }
            }

            if batch.is_empty() {
                break;
            }

            let inner = &self.options.inner;
            let context = &self.context;
            let min_ratio = self.options.min_compress_ratio;
            let item_count = batch.len();

            let encoded_chunks = run_in_optional_pool(pool.as_ref(), item_count, || {
                batch
                    .into_par_iter()
                    .map(|(idx, data)| {
                        compress_single_chunk(
                            idx,
                            &data,
                            inner,
                            context,
                            has_encryption,
                            min_ratio,
                        )
                    })
                    .collect::<Result<Vec<_>>>()
            })?;

            for (out_size, payload) in encoded_chunks {
                let in_size = u32::try_from(payload.len()).map_err(|_| ArcError::Codec {
                    codec: "4x4",
                    message: format!("compressed chunk length {} exceeds u32::MAX", payload.len()),
                })?;
                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&out_size.to_le_bytes());
                hdr[4..8].copy_from_slice(&in_size.to_le_bytes());
                output.write_all(&hdr)?;
                output.write_all(&payload)?;
                bytes_out += 8 + payload.len() as u64;
            }
        }

        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let has_encryption = method_contains_encryption(&self.options.inner);
        if has_encryption && self.context.password.is_none() {
            return Err(ArcError::PasswordRequired);
        }

        let mut ver_buf = [0u8; 4];
        input.read_exact(&mut ver_buf)?;
        let version = u32::from_le_bytes(ver_buf);
        if version != FORMAT_VERSION {
            return Err(ArcError::Codec {
                codec: "4x4",
                message: format!("unsupported 4x4 stream version: {version}"),
            });
        }

        let batch_limit = self.batch_chunk_limit();
        let pool = build_optional_pool(self.options.threads)?;
        let mut bytes_in = 4u64;
        let mut bytes_out = 0u64;
        let mut chunk_idx = 0u64;
        let mut eof = false;

        while !eof {
            let mut batch: Vec<(u64, i32, Vec<u8>)> = Vec::new();
            let mut batch_bytes = 0usize;

            while batch.len() < batch_limit && batch_bytes < MAX_BATCH_BYTES {
                let mut hdr = [0u8; 8];
                let n = read_exact_or_eof(input, &mut hdr)?;
                if n == 0 {
                    eof = true;
                    break;
                }
                if n < 8 {
                    return Err(ArcError::Codec {
                        codec: "4x4",
                        message: "truncated 4x4 chunk header".to_string(),
                    });
                }

                let out_size = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let in_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;

                if in_size > MAX_CHUNK_SIZE {
                    return Err(ArcError::Codec {
                        codec: "4x4",
                        message: format!(
                            "chunk {chunk_idx} compressed size {in_size} exceeds safe limit {MAX_CHUNK_SIZE}"
                        ),
                    });
                }
                if out_size != -1 && (out_size < 0 || (out_size as usize) > MAX_CHUNK_SIZE) {
                    return Err(ArcError::Codec {
                        codec: "4x4",
                        message: format!(
                            "chunk {chunk_idx} uncompressed size {out_size} is out of bounds (max {MAX_CHUNK_SIZE})"
                        ),
                    });
                }

                let mut payload = vec![0u8; in_size];
                input.read_exact(&mut payload)?;

                bytes_in += 8 + in_size as u64;
                batch_bytes += in_size;
                batch.push((chunk_idx, out_size, payload));
                chunk_idx += 1;
            }

            if batch.is_empty() {
                break;
            }

            let inner = &self.options.inner;
            let context = &self.context;
            let item_count = batch.len();

            let decoded_chunks = run_in_optional_pool(pool.as_ref(), item_count, || {
                batch
                    .into_par_iter()
                    .map(|(idx, out_size, payload)| {
                        decompress_single_chunk(idx, out_size, payload, inner, context, has_encryption)
                    })
                    .collect::<Result<Vec<_>>>()
            })?;

            for decoded in decoded_chunks {
                output.write_all(&decoded)?;
                bytes_out += decoded.len() as u64;
            }
        }

        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let bs = if self.options.block_size == 0 {
            DEFAULT_BLOCK_SIZE
        } else {
            self.options.block_size
        };
        let workers = if self.options.threads > 0 {
            self.options.threads
        } else {
            rayon::current_num_threads()
        }
        .max(1);

        let working = (bs as u64).saturating_mul(workers as u64);
        match direction {
            Direction::Compress | Direction::Decompress => MemoryUsage {
                read_bytes: bs as u64,
                write_bytes: bs as u64,
                working_bytes: working,
            },
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        let mut caps = self.options.inner.capabilities();
        caps.parallelizable = true;
        caps
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::codec::lzma::LzmaOptions;
    use crate::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions};

    #[test]
    fn blocked_roundtrip_lzma_multi_chunk_threads() {
        let payload: Vec<u8> = (0..150_000)
            .map(|i| b"FreeArc 4x4 parallel block test data. "[i % 38])
            .collect();

        for threads in [0usize, 1, 4] {
            let opts = BlockedOptions {
                inner: Box::new(Method::Lzma(LzmaOptions::default())),
                block_size: 32 * 1024,
                threads,
                min_compress_ratio: None,
            };
            let mut enc = BlockedCodec::new(opts.clone(), PipelineContext::default());
            let mut compressed = Vec::new();
            let rep = enc
                .compress(&mut Cursor::new(&payload), &mut compressed)
                .unwrap();
            assert_eq!(rep.bytes_in, payload.len() as u64);
            assert_eq!(&compressed[0..4], &0u32.to_le_bytes());

            let mut dec = BlockedCodec::new(opts, PipelineContext::default());
            let mut decompressed = Vec::new();
            dec.decompress(&mut Cursor::new(&compressed), &mut decompressed)
                .unwrap();
            assert_eq!(decompressed, payload, "threads={threads} failed");
        }
    }

    #[test]
    fn blocked_min_compress_ratio_stores_incompressible_chunk_raw() {
        // High-entropy pseudo-random bytes (>95% order-0 entropy)
        let mut data = Vec::with_capacity(4096);
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state >> 24) as u8);
        }

        let opts = BlockedOptions {
            inner: Box::new(Method::Lzma(LzmaOptions::default())),
            block_size: 2048,
            threads: 2,
            min_compress_ratio: Some(90),
        };
        let mut enc = BlockedCodec::new(opts.clone(), PipelineContext::default());
        let mut compressed = Vec::new();
        enc.compress(&mut Cursor::new(&data), &mut compressed)
            .unwrap();

        // Version 0 + chunk 0 header out_size == -1
        assert_eq!(&compressed[0..4], &0u32.to_le_bytes());
        assert_eq!(
            i32::from_le_bytes(compressed[4..8].try_into().unwrap()),
            -1
        );

        let mut dec = BlockedCodec::new(opts, PipelineContext::default());
        let mut out = Vec::new();
        dec.decompress(&mut Cursor::new(&compressed), &mut out)
            .unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn blocked_empty_input_produces_version_header_only() {
        let opts = BlockedOptions {
            inner: Box::new(Method::Store),
            block_size: 4096,
            threads: 2,
            min_compress_ratio: None,
        };
        let mut enc = BlockedCodec::new(opts.clone(), PipelineContext::default());
        let mut compressed = Vec::new();
        let rep = enc.compress(&mut Cursor::new(b""), &mut compressed).unwrap();
        assert_eq!(compressed, 0u32.to_le_bytes());
        assert_eq!(rep.bytes_in, 0);
        assert_eq!(rep.bytes_out, 4);

        let mut dec = BlockedCodec::new(opts, PipelineContext::default());
        let mut out = Vec::new();
        dec.decompress(&mut Cursor::new(&compressed), &mut out)
            .unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn blocked_with_encryption_derives_distinct_per_chunk_ivs() {
        // Two identical 1024-byte chunks: if IVs were reused, ciphertexts would be identical!
        let chunk = [0x5Au8; 1024];
        let mut payload = Vec::new();
        payload.extend_from_slice(&chunk);
        payload.extend_from_slice(&chunk);

        let enc_opts = EncryptionOptions {
            cipher: CipherAlgorithm::Twofish256,
            mode: CipherMode::Ctr,
            kdf: crate::crypto::KdfAlgorithm::Pbkdf2,
            iterations: 10,
            salt: vec![0x11; 32],
            iv: vec![0x22; 16],
            ..EncryptionOptions::default()
        };
        let opts = BlockedOptions {
            inner: Box::new(Method::Encryption(enc_opts)),
            block_size: 1024,
            threads: 2,
            min_compress_ratio: Some(50), // must NOT bypass encryption
        };
        let ctx = PipelineContext {
            password: Some(b"secret".to_vec()),
        };

        let mut enc = BlockedCodec::new(opts.clone(), ctx.clone());
        let mut compressed = Vec::new();
        enc.compress(&mut Cursor::new(&payload), &mut compressed)
            .unwrap();

        // Parse the two 1024-byte chunk payloads and ensure they differ
        let out0 = i32::from_le_bytes(compressed[4..8].try_into().unwrap());
        let in0 = u32::from_le_bytes(compressed[8..12].try_into().unwrap()) as usize;
        assert_eq!(out0, 1024);
        assert_eq!(in0, 1024);
        let c0 = &compressed[12..12 + in0];

        let off1 = 12 + in0;
        let out1 = i32::from_le_bytes(compressed[off1..off1 + 4].try_into().unwrap());
        let in1 = u32::from_le_bytes(compressed[off1 + 4..off1 + 8].try_into().unwrap()) as usize;
        assert_eq!(out1, 1024);
        assert_eq!(in1, 1024);
        let c1 = &compressed[off1 + 8..off1 + 8 + in1];
        assert_ne!(c0, c1, "parallel chunks must not reuse the same keystream");

        let mut dec = BlockedCodec::new(opts, ctx);
        let mut out = Vec::new();
        dec.decompress(&mut Cursor::new(&compressed), &mut out)
            .unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn blocked_rejects_oversized_and_corrupt_chunk_headers() {
        let opts = BlockedOptions {
            inner: Box::new(Method::Store),
            block_size: 4096,
            threads: 1,
            min_compress_ratio: None,
        };
        let mut dec = BlockedCodec::new(opts, PipelineContext::default());
        let mut out = Vec::new();

        // Bad version
        let mut bad_ver = Vec::new();
        bad_ver.extend_from_slice(&1u32.to_le_bytes());
        assert!(dec.decompress(&mut Cursor::new(&bad_ver), &mut out).is_err());

        // Oversized in_size (> 256 MiB)
        let mut oversized_in = Vec::new();
        oversized_in.extend_from_slice(&0u32.to_le_bytes());
        oversized_in.extend_from_slice(&(-1i32).to_le_bytes());
        oversized_in.extend_from_slice(&(257u32 * 1024 * 1024).to_le_bytes());
        assert!(dec
            .decompress(&mut Cursor::new(&oversized_in), &mut out)
            .is_err());

        // Oversized out_size (> 256 MiB)
        let mut oversized_out = Vec::new();
        oversized_out.extend_from_slice(&0u32.to_le_bytes());
        oversized_out.extend_from_slice(&((257 * 1024 * 1024) as i32).to_le_bytes());
        oversized_out.extend_from_slice(&4u32.to_le_bytes());
        assert!(dec
            .decompress(&mut Cursor::new(&oversized_out), &mut out)
            .is_err());

        // Truncated chunk header
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&0u32.to_le_bytes());
        trunc.extend_from_slice(&[1, 2, 3]);
        assert!(dec.decompress(&mut Cursor::new(&trunc), &mut out).is_err());
    }
}

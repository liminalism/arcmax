use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::path::Path;
use std::str::FromStr;

use rand::RngCore;

use crate::codec::EncryptionCodec;
use crate::error::{ArcError, Result};
use crate::method::planner::{self, PipelineContext};
use crate::method::Method;

const FRAME_MAGIC: &[u8; 4] = b"AMFB";
const FRAME_VERSION: u8 = 2;
const MIN_CHUNK_SIZE: usize = 8 * 1024 * 1024;
const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;

fn history_size(method: &Method) -> usize {
    match method {
        Method::Lzma(o) => o.dict_size as usize,
        Method::Zstd(o) if o.level >= 20 => 128 << 20,
        Method::Zstd(o) if o.level >= 10 => 8 << 20,
        Method::Brotli(o) => 1 << o.lgwin.min(30),
        Method::Ppmd(o) => o.memory_size,
        Method::Bwt(o) => o.block_size,
        Method::Pipeline(stages) => stages.iter().map(history_size).max().unwrap_or(0),
        _ => 0,
    }
}

pub(crate) fn chunk_size_for(method: &Method, limit: usize) -> usize {
    history_size(method)
        .saturating_mul(4)
        .clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        .min(limit)
}

#[derive(Debug, Clone)]
pub struct CodecPipeline {
    method: Method,
    context: PipelineContext,
    block_size: usize,
}

impl CodecPipeline {
    pub fn new(method: Method) -> Self {
        Self {
            block_size: chunk_size_for(&method, usize::MAX),
            method,
            context: PipelineContext::default(),
        }
    }

    pub fn with_password(method: Method, password: Vec<u8>) -> Self {
        Self {
            block_size: chunk_size_for(&method, usize::MAX),
            method,
            context: PipelineContext {
                password: Some(password),
            },
        }
    }

    pub fn with_block_size(mut self, block_size: usize) -> Self {
        self.block_size = block_size;
        self
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    pub fn compress_path<W: Write>(&mut self, path: &Path, output: W) -> Result<()> {
        #[cfg(feature = "mmap")]
        if let Ok(bytes) = mmap_file(path) {
            return self.compress(bytes.as_ref(), output);
        }
        let file = std::fs::File::open(path).map_err(ArcError::Io)?;
        self.compress(file, output)
    }

    pub fn compress<R: Read, W: Write>(&mut self, mut input: R, mut output: W) -> Result<()> {
        if self.block_size == 0 {
            return Err(ArcError::InvalidMethod(
                "block size must be greater than zero".to_string(),
            ));
        }
        if self.block_size > u32::MAX as usize {
            return Err(ArcError::InvalidMethod(format!(
                "block size exceeds frame limit: {}",
                self.block_size
            )));
        }

        let mut effective_method = self.method.clone();
        let has_encryption = method_contains_encryption(&effective_method);
        if has_encryption {
            let password = self
                .context
                .password
                .as_deref()
                .ok_or(ArcError::PasswordRequired)?;
            populate_encryption_params(&mut effective_method, password)?;
        }

        output.write_all(FRAME_MAGIC)?;
        output.write_all(&[FRAME_VERSION])?;
        output.write_all(&(self.block_size as u32).to_le_bytes())?;
        write_method_header(&effective_method, &mut output)?;

        if let Some((whole_method, chunk_method)) = split_srep(&effective_method) {
            let mut all_input = Vec::new();
            input.read_to_end(&mut all_input)?;

            let mut whole_stages = planner::plan_with_context(&whole_method, &self.context);
            let mut buf = all_input;
            for stage in &mut whole_stages {
                buf = stage.compress(&buf)?;
            }

            let chunk_has_enc = method_contains_encryption(&chunk_method);
            let mut reusable_stages = if chunk_has_enc {
                Vec::new()
            } else {
                plan_chunk_stages(&chunk_method, &self.context)
            };

            for (chunk_idx, chunk) in buf.chunks(self.block_size).enumerate() {
                let compressed = if chunk_has_enc {
                    let derived = derive_method_for_chunk(&chunk_method, chunk_idx as u64);
                    let mut stages = plan_chunk_stages(&derived, &self.context);
                    compress_chunk(chunk, &mut stages)?
                } else {
                    compress_chunk(chunk, &mut reusable_stages)?
                };
                write_block(compressed.as_ref(), &mut output)?;
            }
        } else {
            let mut chunk_buf = Vec::new();
            let mut reusable_stages = if has_encryption {
                Vec::new()
            } else {
                plan_chunk_stages(&effective_method, &self.context)
            };
            let mut chunk_idx = 0u64;

            loop {
                let n = read_chunk_lazy(&mut input, &mut chunk_buf, self.block_size)?;
                if n == 0 {
                    break;
                }
                let compressed = if has_encryption {
                    let derived = derive_method_for_chunk(&effective_method, chunk_idx);
                    let mut stages = plan_chunk_stages(&derived, &self.context);
                    compress_chunk(&chunk_buf[..n], &mut stages)?
                } else {
                    compress_chunk(&chunk_buf[..n], &mut reusable_stages)?
                };
                write_block(compressed.as_ref(), &mut output)?;
                chunk_idx += 1;
                if n < self.block_size {
                    break;
                }
            }
        }

        output.write_all(&0u32.to_le_bytes())?;
        Ok(())
    }

    pub fn decompress<R: Read, W: Write>(&mut self, mut input: R, mut output: W) -> Result<()> {
        let mut magic = [0u8; 4];
        input.read_exact(&mut magic)?;
        if &magic != FRAME_MAGIC {
            return Err(ArcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid frame magic: expected {:02x?}, got {:02x?}",
                    FRAME_MAGIC, magic
                ),
            )));
        }
        let mut ver = [0u8; 1];
        input.read_exact(&mut ver)?;
        if ver[0] != FRAME_VERSION {
            return Err(ArcError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported frame version {}", ver[0]),
            )));
        }
        let mut hint = [0u8; 4];
        input.read_exact(&mut hint)?;

        let method = read_method_header(&mut input)?;
        let has_encryption = method_contains_encryption(&method);
        if has_encryption {
            let password = self
                .context
                .password
                .as_deref()
                .ok_or(ArcError::PasswordRequired)?;
            verify_encryption_params(&method, password)?;
        }

        if let Some((whole_method, chunk_method)) = split_srep(&method) {
            let chunk_has_enc = method_contains_encryption(&chunk_method);
            let mut reusable_stages = if chunk_has_enc {
                Vec::new()
            } else {
                planner::plan_with_context(&chunk_method, &self.context)
            };
            let mut srep_buf = Vec::new();
            let mut block_buf = Vec::new();
            let mut chunk_idx = 0u64;

            while read_block_into(&mut input, &mut block_buf)? {
                let plain = if chunk_has_enc {
                    let derived = derive_method_for_chunk(&chunk_method, chunk_idx);
                    let mut stages = planner::plan_with_context(&derived, &self.context);
                    decompress_chunk(&block_buf, &mut stages)?
                } else {
                    decompress_chunk(&block_buf, &mut reusable_stages)?
                };
                srep_buf.extend_from_slice(&plain);
                chunk_idx += 1;
            }
            drop(block_buf);

            let mut whole_stages = planner::plan_with_context(&whole_method, &self.context);
            let mut result = srep_buf;
            for stage in whole_stages.iter_mut().rev() {
                result = stage.decompress(&result)?;
            }
            output.write_all(&result)?;
        } else {
            let mut reusable_stages = if has_encryption {
                Vec::new()
            } else {
                planner::plan_with_context(&method, &self.context)
            };
            let mut block_buf = Vec::new();
            let mut chunk_idx = 0u64;
            while read_block_into(&mut input, &mut block_buf)? {
                let plain = if has_encryption {
                    let derived = derive_method_for_chunk(&method, chunk_idx);
                    let mut stages = planner::plan_with_context(&derived, &self.context);
                    decompress_chunk(&block_buf, &mut stages)?
                } else {
                    decompress_chunk(&block_buf, &mut reusable_stages)?
                };
                output.write_all(&plain)?;
                chunk_idx += 1;
            }
        }

        Ok(())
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

fn populate_encryption_params(method: &mut Method, password: &[u8]) -> Result<()> {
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
            if opts.verification_code.is_empty() {
                let key = crate::crypto::derive_key(
                    opts.kdf,
                    password,
                    &opts.salt,
                    opts.iterations,
                    opts.cipher.key_len(),
                )?;
                opts.verification_code = blake3::hash(&key).as_bytes()[..8].to_vec();
            }
            Ok(())
        }
        Method::Pipeline(stages) => {
            for stage in stages {
                populate_encryption_params(stage, password)?;
            }
            Ok(())
        }
        Method::Blocked(opts) => populate_encryption_params(&mut opts.inner, password),
        _ => Ok(()),
    }
}

fn verify_encryption_params(method: &Method, password: &[u8]) -> Result<()> {
    match method {
        Method::Encryption(opts) => {
            if opts.salt.is_empty() || opts.iv.is_empty() {
                return Err(ArcError::InvalidMethod(
                    "encrypted frame is missing salt or IV metadata".to_string(),
                ));
            }
            if !opts.verification_code.is_empty() {
                if opts.verification_code.len() > 32 {
                    return Err(ArcError::CryptoVerificationFailed);
                }
                let key = crate::crypto::derive_key(
                    opts.kdf,
                    password,
                    &opts.salt,
                    opts.iterations,
                    opts.cipher.key_len(),
                )?;
                let digest = blake3::hash(&key);
                if digest.as_bytes()[..opts.verification_code.len()]
                    != opts.verification_code[..]
                {
                    return Err(ArcError::CryptoVerificationFailed);
                }
            }
            Ok(())
        }
        Method::Pipeline(stages) => {
            for stage in stages {
                verify_encryption_params(stage, password)?;
            }
            Ok(())
        }
        Method::Blocked(opts) => verify_encryption_params(&opts.inner, password),
        _ => Ok(()),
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
            let mixed = if chunk_idx == 0 {
                0
            } else {
                chunk_idx.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            };
            let mut cloned = opts.clone();
            cloned.inner = Box::new(derive_method_for_chunk(&opts.inner, mixed));
            Method::Blocked(cloned)
        }
        other => other.clone(),
    }
}

fn read_chunk_lazy<R: Read>(
    input: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    const INITIAL_STEP: usize = 64 * 1024;
    if buf.is_empty() {
        buf.resize(max_len.min(INITIAL_STEP), 0);
    }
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
    Ok(total)
}

fn compress_chunk<'a>(chunk: &'a [u8], stages: &mut [planner::Stage]) -> Result<Cow<'a, [u8]>> {
    match stages {
        [] => Ok(Cow::Borrowed(chunk)),
        [first, rest @ ..] => {
            let mut buf = first.compress(chunk)?;
            for stage in rest.iter_mut() {
                buf = stage.compress(&buf)?;
            }
            Ok(Cow::Owned(buf))
        }
    }
}

fn plan_chunk_stages(method: &Method, context: &PipelineContext) -> Vec<planner::Stage> {
    if matches!(method, Method::Store) {
        Vec::new()
    } else {
        planner::plan_with_context(method, context)
    }
}

fn decompress_chunk<'a>(block: &'a [u8], stages: &mut [planner::Stage]) -> Result<Cow<'a, [u8]>> {
    match stages {
        [] => Ok(Cow::Borrowed(block)),
        [rest @ .., last] => {
            let mut buf = last.decompress(block)?;
            for stage in rest.iter_mut().rev() {
                buf = stage.decompress(&buf)?;
            }
            Ok(Cow::Owned(buf))
        }
    }
}

const MAX_FRAME_BLOCK_SIZE: usize = 256 * 1024 * 1024;

fn write_block<W: Write>(data: &[u8], output: &mut W) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| {
        ArcError::InvalidMethod(format!(
            "compressed block length {} exceeds u32 frame limit",
            data.len()
        ))
    })?;
    output.write_all(&len.to_le_bytes())?;
    output.write_all(data)?;
    Ok(())
}

fn read_block_into<R: Read>(input: &mut R, buf: &mut Vec<u8>) -> Result<bool> {
    let mut len_bytes = [0u8; 4];
    input.read_exact(&mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 {
        buf.clear();
        return Ok(false);
    }
    if len > MAX_FRAME_BLOCK_SIZE {
        return Err(ArcError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "frame block length {len} exceeds maximum allowed {MAX_FRAME_BLOCK_SIZE}"
            ),
        )));
    }
    buf.resize(len, 0);
    input.read_exact(buf)?;
    Ok(true)
}

#[cfg(test)]
fn read_block<R: Read>(input: &mut R) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    if read_block_into(input, &mut buf)? {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

fn write_method_header<W: Write>(method: &Method, output: &mut W) -> Result<()> {
    let method = method.to_string();
    let len = u16::try_from(method.len()).map_err(|_| {
        ArcError::InvalidMethod(format!(
            "method string exceeds frame limit: {} bytes",
            method.len()
        ))
    })?;
    output.write_all(&len.to_le_bytes())?;
    output.write_all(method.as_bytes())?;
    Ok(())
}

fn read_method_header<R: Read>(input: &mut R) -> Result<Method> {
    let mut len_bytes = [0u8; 2];
    input.read_exact(&mut len_bytes)?;
    let len = u16::from_le_bytes(len_bytes) as usize;
    let mut method_bytes = vec![0u8; len];
    input.read_exact(&mut method_bytes)?;
    let method = std::str::from_utf8(&method_bytes)
        .map_err(|_| ArcError::InvalidMethod("frame method is not valid UTF-8".to_string()))?;
    Method::from_str(method)
}

fn is_whole_stream(method: &Method) -> bool {
    matches!(
        method,
        Method::Srep(_) | Method::Amxf(_) | Method::Glb(_) | Method::Fot(_) | Method::Jxl(_)
    )
}

fn split_srep(method: &Method) -> Option<(Method, Method)> {
    match method {
        whole if is_whole_stream(whole) => {
            Some((method.clone(), Method::Store))
        }
        Method::Pipeline(stages) => {
            let split_pos = stages
                .iter()
                .rposition(is_whole_stream)?;

            let whole: Vec<Method> = stages[..=split_pos].to_vec();
            let whole_method = if whole.len() == 1 {
                whole.into_iter().next().unwrap()
            } else {
                Method::Pipeline(whole)
            };

            let rest: Vec<Method> = stages[split_pos + 1..].to_vec();
            let chunk_method = if rest.is_empty() {
                Method::Store
            } else if rest.len() == 1 {
                rest.into_iter().next().unwrap()
            } else {
                Method::Pipeline(rest)
            };

            Some((whole_method, chunk_method))
        }
        _ => None,
    }
}

#[cfg(feature = "mmap")]
fn mmap_file(path: &Path) -> std::io::Result<memmap2::Mmap> {
    let file = std::fs::File::open(path)?;
    // SAFETY: the file is read-only and we do not modify the mapping.
    unsafe { memmap2::MmapOptions::new().map(&file) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_reach_across_the_whole_dictionary() {
        let mut state = 1u64;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let mut data = noise.clone();
        data.resize(11 << 20, 0);
        data.extend_from_slice(&noise);
        let mut packed = Vec::new();
        CodecPipeline::new(Method::from_str("lzma2:1:d16m").unwrap())
            .compress(&data[..], &mut packed)
            .unwrap();
        assert!(packed.len() < noise.len() * 5 / 4, "{}", packed.len());
    }

    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingReader {
        remaining: usize,
        chunk_read: usize,
        calls: Arc<AtomicUsize>,
        byte: u8,
    }

    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = buf.len().min(self.chunk_read).min(self.remaining);
            buf[..n].fill(self.byte);
            self.remaining -= n;
            Ok(n)
        }
    }

    #[test]
    fn compress_streams_in_block_size_chunks_without_full_read_to_end() {
        let calls = Arc::new(AtomicUsize::new(0));
        let reader = CountingReader {
            remaining: 50_000,
            chunk_read: 1000,
            calls: Arc::clone(&calls),
            byte: 0xAB,
        };
        let mut frame = Vec::new();
        let mut pipeline = CodecPipeline::new(Method::Store).with_block_size(16_384);
        pipeline.compress(reader, &mut frame).unwrap();
        assert!(calls.load(Ordering::Relaxed) >= 50);

        let mut out = Vec::new();
        let mut dec = CodecPipeline::new(Method::Store);
        dec.decompress(Cursor::new(&frame), &mut out).unwrap();
        assert_eq!(out.len(), 50_000);
        assert!(out.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn read_block_rejects_oversized_corrupt_length() {
        let mut corrupt = Vec::new();
        corrupt.extend_from_slice(&((MAX_FRAME_BLOCK_SIZE as u32) + 1).to_le_bytes());
        let err = read_block(&mut Cursor::new(&corrupt)).unwrap_err();
        assert!(matches!(err, ArcError::Io(_)), "got {err:?}");
    }
}

use crate::codec::filters::{
    compress_freearc_delta_stream, AmxfFilter, AmxfMode, AmxfOptions, BcjArm64Filter,
    BcjArm64Options, BcjX86Filter, BcjX86Options, DispackFilter, DispackOptions, Filter,
    GlbFilter, GlbImageMode, GlbNormalMode, GlbOptions, DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
};
use crate::codec::traits::Codec;
use crate::codec::{
    DictOptions, GrzipOptions, MmOptions, RepOptions, TtaOptions, XzCodec, XzOptions,
};
use crate::core::crypto::{CascadedDecryptor, EncryptionGenerator, EncryptionInfo};
use crate::error::{ArcError, Result as ArcResult};
use crate::formats::freearc::block::BlockDescriptor;
use crate::formats::freearc::constants::BlockType;
use crate::formats::freearc::directory::{DataBlockInfo, DirectoryBlock, FileInfo};
use crate::formats::freearc::footer::FooterBlock;
use crate::formats::freearc::reader::{
    is_4x4_own_option, is_encryption_codec, parse_freearc_lzma2_params,
    parse_freearc_lzma_params, parse_freearc_lzp_params, parse_freearc_mem,
    parse_freearc_ppmd_params, read_padded_freearc_shard_into, serialize_freearc_rec_trailer,
    FreeArcRecoveryLayout, FREEARC_REC_HEADER_SIZE,
};
use crate::formats::freearc::utils::{parse_codec_chain, CodecSpec};
use crate::formats::recovery::ReedSolomon;
use crate::formats::volume::VolumeWriter;
use anyhow::{anyhow, bail, Result};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Standard 8-byte FreeArc 0.67 Header block payload (`ArC\x01\x00\x00\x06\x06`).
const HEADER_PAYLOAD: [u8; 8] = [0x41, 0x72, 0x43, 0x01, 0x00, 0x00, 0x06, 0x06];

/// Default solid block auto-flush threshold (16 MiB).
const SOLID_BLOCK_THRESHOLD: usize = 16 * 1024 * 1024;

/// Maximum permitted `4x4` chunk size (256 MiB).
const MAX_4X4_BLOCK_SIZE: usize = 256 * 1024 * 1024;

#[derive(Clone)]
pub struct ArchiveOptions {
    pub compression: String, // e.g. "lzma", "ppmd", "rep+exe+delta+lzma"
    pub compression_level: i32,
    pub encryption: Option<String>, // e.g. "aes-256", "twofish-256/cfb"
    pub password: Option<String>,
}

impl fmt::Debug for ArchiveOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveOptions")
            .field("compression", &self.compression)
            .field("compression_level", &self.compression_level)
            .field("encryption", &self.encryption)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub struct FreeArcWriter<W: Write + Seek> {
    writer: W,
    options: ArchiveOptions,

    // State
    initial_offset: u64,
    initial_header_bytes: Vec<u8>,
    header_desc: Option<BlockDescriptor>,
    files: Vec<FileInfo>,
    data_blocks: Vec<DataBlockInfo>,
    directories: Vec<String>,
    dir_map: HashMap<String, usize>,

    current_offset: u64,

    // Pending data for solid block
    pending_data: Vec<u8>,
    pending_files: Vec<FileInfo>, // Files & directories in current pending block
    block_threshold: usize,
    memory_limit: Option<usize>,
    cancel_token: Option<Arc<AtomicBool>>,

    // Recovery record state (0 = disabled, 1..=100 = enabled)
    recovery_percent: u8,
    recovery_spool: Option<ProtectedSpool>,
    recovery_invalid: bool,
}

impl<W: Write + Seek> FreeArcWriter<W> {
    pub fn new(writer: W, options: ArchiveOptions) -> ArcResult<Self> {
        Self::new_inner(writer, options).map_err(ArcError::from_anyhow)
    }

    fn new_inner(mut writer: W, options: ArchiveOptions) -> Result<Self> {
        let start_offset = writer.stream_position()?;

        // Official FreeArc 0.67 layout starts at offset 0 with the 8-byte Header
        // payload immediately followed by its 23-byte local BlockDescriptor.
        let mut initial_header_bytes = Vec::new();
        let header_desc = if start_offset == 0 {
            initial_header_bytes.extend_from_slice(&HEADER_PAYLOAD);
            let desc = BlockDescriptor {
                block_type: BlockType::Header,
                compressor: "storing".to_string(),
                orig_size: HEADER_PAYLOAD.len() as u64,
                comp_size: HEADER_PAYLOAD.len() as u64,
                crc: crc32fast::hash(&HEADER_PAYLOAD),
                pos: Some(0),
            };
            desc.write(&mut initial_header_bytes)?;
            writer.write_all(&initial_header_bytes)?;
            Some(desc)
        } else {
            None
        };

        let current_offset = writer.stream_position()?;

        let mut dir_map = HashMap::new();
        dir_map.insert(String::new(), 0);

        Ok(FreeArcWriter {
            writer,
            options,
            initial_offset: start_offset,
            initial_header_bytes,
            header_desc,
            files: Vec::new(),
            data_blocks: Vec::new(),
            directories: vec![String::new()], // Root dir
            dir_map,
            current_offset,
            pending_data: Vec::new(),
            pending_files: Vec::new(),
            block_threshold: SOLID_BLOCK_THRESHOLD,
            memory_limit: None,
            cancel_token: None,
            recovery_percent: 0,
            recovery_spool: None,
            recovery_invalid: false,
        })
    }

    /// Override the solid-block auto-flush threshold (default 16 MiB).
    ///
    /// Setting `0` is rejected with [`ArcError::InvalidMethod`] when writing or finalizing.
    pub fn with_block_threshold(mut self, bytes: usize) -> Self {
        self.block_threshold = bytes;
        self
    }

    /// Validated variant of [`Self::with_block_threshold`] that rejects zero immediately.
    pub fn try_with_block_threshold(mut self, bytes: usize) -> ArcResult<Self> {
        if bytes == 0 {
            return Err(ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            ));
        }
        self.block_threshold = bytes;
        Ok(self)
    }

    /// Set a soft memory budget (in bytes) to bound solid block accumulation.
    pub fn with_memory_limit(mut self, bytes: usize) -> Self {
        self.memory_limit = Some(bytes);
        self
    }

    /// Validated variant of [`Self::with_memory_limit`] that rejects zero budgets.
    pub fn try_with_memory_limit(mut self, bytes: usize) -> ArcResult<Self> {
        if bytes == 0 {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        self.memory_limit = Some(bytes);
        Ok(self)
    }

    /// Attach a cooperative cancellation flag checked between files and blocks.
    pub fn with_cancel_token(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel_token = Some(cancel);
        self
    }

    fn validate_limits(&self) -> Result<()> {
        if self.block_threshold == 0 {
            return Err(anyhow!(ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            )));
        }
        if self.memory_limit == Some(0) {
            return Err(anyhow!(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            )));
        }
        if let Some(ref flag) = self.cancel_token {
            if flag.load(Ordering::Relaxed) {
                return Err(anyhow!(ArcError::Cancelled));
            }
        }
        Ok(())
    }

    fn effective_block_threshold(&self) -> usize {
        if let Some(mem) = self.memory_limit {
            let cap = (mem / 2).max(64 * 1024).min(mem.max(1));
            self.block_threshold.min(cap).max(1)
        } else {
            self.block_threshold
        }
    }

    /// Enable Reed-Solomon recovery records (`BlockType::Recovery`) with `pct`%
    /// parity overhead (e.g. `5..=20`). Passing `0` disables recovery records.
    ///
    /// Must be called before any solid data block is flushed.
    pub fn with_recovery_percent(mut self, pct: u8) -> Self {
        let clamped = pct.min(100);
        self.recovery_percent = clamped;
        if clamped == 0 {
            self.recovery_spool = None;
            self.recovery_invalid = false;
        } else if self.initial_offset != 0 || !self.data_blocks.is_empty() {
            self.recovery_spool = None;
            self.recovery_invalid = true;
        } else if self.recovery_spool.is_none() {
            let mut spool = ProtectedSpool::new();
            if spool.write_all(&self.initial_header_bytes).is_err() {
                self.recovery_invalid = true;
            } else {
                self.recovery_spool = Some(spool);
                self.recovery_invalid = false;
            }
        }
        self
    }

    fn intern_dir(&mut self, dir_part: &str) -> usize {
        if let Some(&idx) = self.dir_map.get(dir_part) {
            idx
        } else {
            let idx = self.directories.len();
            let owned = dir_part.to_string();
            self.directories.push(owned.clone());
            self.dir_map.insert(owned, idx);
            idx
        }
    }

    pub fn add_file(&mut self, path: &str, data: &[u8]) -> ArcResult<()> {
        self.add_file_with_time(path, data, 0)
    }

    pub fn add_file_with_time(&mut self, path: &str, data: &[u8], mtime_unix: u32) -> ArcResult<()> {
        self.add_file_with_time_inner(path, data, mtime_unix)
            .map_err(ArcError::from_anyhow)
    }

    fn add_file_with_time_inner(&mut self, path: &str, data: &[u8], mtime_unix: u32) -> Result<()> {
        self.validate_limits()?;
        let effective_threshold = self.effective_block_threshold();
        if !self.pending_data.is_empty()
            && self.pending_data.len().saturating_add(data.len()) > effective_threshold
        {
            self.flush_block_inner()?;
        }

        #[cfg(feature = "glb-encode")]
        let canonical_owned: Option<Vec<u8>> = if let Some(glb_opts) =
            compression_glb_reorder_opts(&self.options.compression)
        {
            if data.len() >= 20 && &data[..8] == b"glTF\x02\x00\x00\x00" {
                Some(crate::codec::filters::glb::canonicalize_glb_with_opts(
                    data, &glb_opts,
                ))
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(feature = "glb-encode")]
        let data: &[u8] = canonical_owned.as_deref().unwrap_or(data);

        let normalized = path.replace('\\', "/");
        let normalized = normalized.trim_start_matches('/');
        if normalized.is_empty() {
            bail!("Archive file path cannot be empty");
        }
        let (dir_part, base_name) = match normalized.rsplit_once('/') {
            Some((d, f)) => (d, f),
            None => ("", normalized),
        };
        let dir_index = self.intern_dir(dir_part);

        let file_info = FileInfo {
            name: base_name.to_string(),
            dir_index,
            size: data.len() as u64,
            time: mtime_unix,
            is_dir: false,
            crc: crc32fast::hash(data),
            data_block_index: None,
            offset_in_block: self.pending_data.len() as u64,
        };

        self.pending_data.extend_from_slice(data);
        self.pending_files.push(file_info);

        if self.pending_data.len() >= effective_threshold {
            self.flush_block_inner()?;
        }

        Ok(())
    }

    pub fn add_dir(&mut self, path: &str, mtime_unix: u32) -> ArcResult<()> {
        self.add_dir_inner(path, mtime_unix)
            .map_err(ArcError::from_anyhow)
    }

    fn add_dir_inner(&mut self, path: &str, mtime_unix: u32) -> Result<()> {
        let normalized = path.replace('\\', "/");
        let normalized = normalized.trim_matches('/');
        if normalized.is_empty() {
            return Ok(());
        }
        let (dir_part, base_name) = match normalized.rsplit_once('/') {
            Some((d, f)) => (d, f),
            None => ("", normalized),
        };
        let dir_index = self.intern_dir(dir_part);

        self.pending_files.push(FileInfo {
            name: base_name.to_string(),
            dir_index,
            size: 0,
            time: mtime_unix,
            is_dir: true,
            crc: 0,
            data_block_index: None,
            offset_in_block: self.pending_data.len() as u64,
        });

        Ok(())
    }

    pub fn add_path(&mut self, disk_path: &Path, archive_path: &str) -> ArcResult<()> {
        self.add_path_inner(disk_path, archive_path)
            .map_err(ArcError::from_anyhow)
    }

    /// Stream a file from any [`Read`] source into the FreeArc archive.
    ///
    /// Large files exceeding the effective block threshold are streamed directly
    /// to disk without buffering the entire file in RAM when the configured
    /// codec supports single-stage streaming (`store`, `lzma`, `lzma2`, `zstd`,
    /// `deflate`, `zlib`, `delta`).
    pub fn add_reader<R: Read>(
        &mut self,
        archive_path: &str,
        reader: &mut R,
        size_hint: Option<u64>,
        mtime_unix: u32,
    ) -> ArcResult<()> {
        self.add_reader_inner(archive_path, reader, size_hint, mtime_unix)
            .map_err(ArcError::from_anyhow)
    }

    fn add_path_inner(&mut self, disk_path: &Path, archive_path: &str) -> Result<()> {
        self.validate_limits()?;
        let meta = std::fs::metadata(disk_path)?;
        let mtime_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);

        if meta.is_dir() {
            self.add_dir_inner(archive_path, mtime_unix)
        } else {
            let mut file = File::open(disk_path)?;
            self.add_reader_inner(archive_path, &mut file, Some(meta.len()), mtime_unix)
        }
    }

    fn add_reader_inner<R: Read>(
        &mut self,
        archive_path: &str,
        reader: &mut R,
        size_hint: Option<u64>,
        mtime_unix: u32,
    ) -> Result<()> {
        self.validate_limits()?;
        let normalized = archive_path.replace('\\', "/");
        let normalized = normalized.trim_start_matches('/');
        if normalized.is_empty() {
            bail!("Archive file path cannot be empty");
        }
        let (dir_part, base_name) = match normalized.rsplit_once('/') {
            Some((d, f)) => (d, f),
            None => ("", normalized),
        };
        let dir_index = self.intern_dir(dir_part);
        let effective_threshold = self.effective_block_threshold();

        // Direct streaming path for large unencrypted files with streaming-capable codecs.
        if size_hint.is_some_and(|sz| sz > effective_threshold as u64)
            && self.options.encryption.is_none()
            && self.can_stream_single_stage()
        {
            self.flush_block_inner()?;
            return self.stream_large_single_file(base_name, dir_index, reader, mtime_unix);
        }

        if !self.pending_data.is_empty()
            && size_hint.is_some_and(|sz| {
                (self.pending_data.len() as u64).saturating_add(sz) > effective_threshold as u64
            })
        {
            self.flush_block_inner()?;
        }

        let offset_in_block = self.pending_data.len() as u64;
        if let Some(sz) = size_hint {
            let file_len_hint = (sz as usize).min(effective_threshold);
            self.pending_data.reserve(file_len_hint);
        }

        let mut hasher = crc32fast::Hasher::new();
        let mut written = 0u64;
        let mut chunk = [0u8; 64 * 1024];
        loop {
            self.validate_limits()?;
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
            self.pending_data.extend_from_slice(&chunk[..n]);
            written += n as u64;
        }

        self.pending_files.push(FileInfo {
            name: base_name.to_string(),
            dir_index,
            size: written,
            time: mtime_unix,
            is_dir: false,
            crc: hasher.finalize(),
            data_block_index: None,
            offset_in_block,
        });

        if self.pending_data.len() >= effective_threshold {
            self.flush_block_inner()?;
        }

        Ok(())
    }

    fn can_stream_single_stage(&self) -> bool {
        let specs = parse_codec_chain(&self.options.compression);
        if specs.is_empty() {
            return true;
        }
        if specs.len() != 1 {
            return false;
        }
        matches!(
            specs[0].name.as_str(),
            "" | "store" | "storing" | "0" | "lzma" | "lzma2" | "zstd" | "zst" | "deflate" | "zlib" | "delta"
        )
    }

    fn stream_large_single_file<R: Read>(
        &mut self,
        base_name: &str,
        dir_index: usize,
        reader: &mut R,
        mtime_unix: u32,
    ) -> Result<()> {
        let specs = parse_codec_chain(&self.options.compression);
        let offset = self.current_offset;

        let mut crc_reader = FreeArcCrcReader {
            inner: reader,
            hasher: crc32fast::Hasher::new(),
            bytes_read: 0,
            cancel: self.cancel_token.clone(),
        };
        let mut sink = FreeArcTeeWriter {
            writer: &mut self.writer,
            spool: self.recovery_spool.as_mut(),
            bytes_written: 0,
        };

        let method_string = if specs.is_empty()
            || matches!(specs[0].name.as_str(), "" | "store" | "storing" | "0")
        {
            io::copy(&mut crc_reader, &mut sink)?;
            "storing".to_string()
        } else {
            let spec = &specs[0];
            match spec.name.as_str() {
                "lzma" => stream_freearc_lzma(&mut crc_reader, &mut sink, &spec.params, self.options.compression_level)?,
                "lzma2" => stream_freearc_lzma2(&mut crc_reader, &mut sink, &spec.params, self.options.compression_level)?,
                "delta" => {
                    compress_freearc_delta_stream(
                        &mut crc_reader,
                        &mut sink,
                        DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
                    )
                    .map_err(|e| anyhow!("FreeArc delta stream encode failed: {e}"))?;
                    "delta".to_string()
                }
                "zstd" | "zst" => {
                    #[cfg(feature = "zstd")]
                    {
                        let level = spec
                            .params
                            .first()
                            .and_then(|p| p.parse::<i32>().ok())
                            .unwrap_or(self.options.compression_level.clamp(1, 19));
                        let mut codec =
                            crate::codec::ZstdCodec::new(crate::codec::ZstdOptions { level });
                        codec
                            .compress(&mut crc_reader, &mut sink)
                            .map_err(|e| anyhow!("Zstd stream encode failed: {e}"))?;
                        "zstd".to_string()
                    }
                    #[cfg(not(feature = "zstd"))]
                    {
                        bail!("Zstd compression requires the 'zstd' feature")
                    }
                }
                "deflate" => {
                    #[cfg(feature = "deflate")]
                    {
                        let lvl = spec
                            .params
                            .first()
                            .and_then(|p| p.parse::<u32>().ok())
                            .unwrap_or_else(|| self.options.compression_level.clamp(0, 9) as u32);
                        let mut enc = flate2::write::DeflateEncoder::new(
                            &mut sink,
                            flate2::Compression::new(lvl),
                        );
                        io::copy(&mut crc_reader, &mut enc)?;
                        enc.finish()?;
                        "deflate".to_string()
                    }
                    #[cfg(not(feature = "deflate"))]
                    {
                        bail!("Deflate compression requires the 'deflate' feature")
                    }
                }
                "zlib" => {
                    #[cfg(feature = "deflate")]
                    {
                        let lvl = spec
                            .params
                            .first()
                            .and_then(|p| p.parse::<u32>().ok())
                            .unwrap_or_else(|| self.options.compression_level.clamp(0, 9) as u32);
                        let mut enc = flate2::write::ZlibEncoder::new(
                            &mut sink,
                            flate2::Compression::new(lvl),
                        );
                        io::copy(&mut crc_reader, &mut enc)?;
                        enc.finish()?;
                        "zlib".to_string()
                    }
                    #[cfg(not(feature = "deflate"))]
                    {
                        bail!("Zlib compression requires the 'deflate' feature")
                    }
                }
                other => bail!("Unsupported streaming FreeArc stage: '{other}'"),
            }
        };

        let original_size = crc_reader.bytes_read;
        let file_crc = crc_reader.hasher.finalize();
        let compressed_size = sink.bytes_written;
        self.current_offset += compressed_size;

        let block_idx = self.data_blocks.len();
        self.data_blocks.push(DataBlockInfo {
            compressor: method_string,
            original_size,
            compressed_size,
            offset,
            abs_pos: Some(offset),
            num_files: 1,
        });

        self.files.push(FileInfo {
            name: base_name.to_string(),
            dir_index,
            size: original_size,
            time: mtime_unix,
            is_dir: false,
            crc: file_crc,
            data_block_index: Some(block_idx),
            offset_in_block: 0,
        });

        Ok(())
    }

    pub fn flush_block(&mut self) -> ArcResult<()> {
        self.flush_block_inner().map_err(ArcError::from_anyhow)
    }

    fn flush_block_inner(&mut self) -> Result<()> {
        if self.pending_data.is_empty() {
            return Ok(());
        }

        let pending_data = std::mem::take(&mut self.pending_data);
        let original_size = pending_data.len() as u64;

        let (compressed_data, method_string) = self.compress_and_encrypt_owned(pending_data)?;

        let compressed_size = compressed_data.len() as u64;
        let offset = self.current_offset;

        self.writer.write_all(&compressed_data)?;
        if let Some(ref mut spool) = self.recovery_spool {
            spool.write_all(&compressed_data)?;
        }
        self.current_offset += compressed_size;

        let block_idx = self.data_blocks.len();
        self.data_blocks.push(DataBlockInfo {
            compressor: method_string,
            original_size,
            compressed_size,
            offset, // Absolute for now, converted to relative in finish()
            abs_pos: Some(offset),
            num_files: self.pending_files.len() as u32,
        });

        for mut file in self.pending_files.drain(..) {
            file.data_block_index = if file.is_dir { None } else { Some(block_idx) };
            self.files.push(file);
        }

        Ok(())
    }

    fn flush_empty_files_block(&mut self) -> Result<()> {
        if self.pending_files.is_empty() {
            return Ok(());
        }
        let offset = self.current_offset;
        let block_idx = self.data_blocks.len();
        self.data_blocks.push(DataBlockInfo {
            compressor: "storing".to_string(),
            original_size: 0,
            compressed_size: 0,
            offset,
            abs_pos: Some(offset),
            num_files: self.pending_files.len() as u32,
        });
        for mut file in self.pending_files.drain(..) {
            file.data_block_index = if file.is_dir { None } else { Some(block_idx) };
            self.files.push(file);
        }
        Ok(())
    }

    fn collect_pipeline(&self) -> Result<(Vec<CodecSpec>, Vec<CodecSpec>)> {
        let raw = self.options.compression.trim();
        let chain = if raw.is_empty() {
            Vec::new()
        } else {
            parse_codec_chain(raw)
        };

        let first_enc = chain
            .iter()
            .position(|spec| is_encryption_codec(&spec.name))
            .unwrap_or(chain.len());
        let (compressors, inline_enc) = chain.split_at(first_enc);

        for spec in inline_enc {
            if !is_encryption_codec(&spec.name) {
                bail!(
                    "Unsupported compressor stage '{}' after encryption in '{}'",
                    spec.name,
                    self.options.compression
                );
            }
        }

        let mut encryption = inline_enc.to_vec();
        if let Some(enc_str) = &self.options.encryption {
            let trimmed = enc_str.trim();
            if !trimmed.is_empty() {
                encryption.extend(parse_codec_chain(trimmed));
            }
        }

        Ok((compressors.to_vec(), encryption))
    }

    fn compress_and_encrypt_owned(&self, data: Vec<u8>) -> Result<(Vec<u8>, String)> {
        let (compressors, encryption) = self.collect_pipeline()?;
        let (mut processed, mut method_stages) =
            compress_freearc_pipeline_owned(&compressors, data, self.options.compression_level)?;

        if !encryption.is_empty() {
            let pwd = self
                .options
                .password
                .as_deref()
                .ok_or_else(|| anyhow!("Encryption requested but no password was provided"))?;
            for enc_spec in &encryption {
                let (enc_method, encrypted) = apply_encryption_stage(enc_spec, &processed, pwd)?;
                processed = encrypted;
                method_stages.push(enc_method);
            }
        }

        if method_stages.is_empty() {
            method_stages.push("storing".to_string());
        }
        Ok((processed, method_stages.join("+")))
    }

    fn compress_control_block(&self, data: &[u8]) -> Result<(Vec<u8>, String)> {
        let (compressors, encryption) = self.collect_pipeline()?;
        let is_store = compressors.is_empty()
            || compressors
                .iter()
                .all(|c| matches!(c.name.as_str(), "" | "store" | "storing" | "0"));

        let control_spec = if is_store {
            vec![CodecSpec {
                name: "storing".to_string(),
                params: Vec::new(),
            }]
        } else {
            vec![CodecSpec {
                name: "lzma".to_string(),
                params: vec!["1mb".to_string()],
            }]
        };

        let (mut processed, mut method_stages) =
            compress_freearc_pipeline(&control_spec, data, self.options.compression_level)?;

        if !encryption.is_empty() {
            let pwd = self
                .options
                .password
                .as_deref()
                .ok_or_else(|| anyhow!("Encryption requested but no password was provided"))?;
            for enc_spec in &encryption {
                let (enc_method, encrypted) = apply_encryption_stage(enc_spec, &processed, pwd)?;
                processed = encrypted;
                method_stages.push(enc_method);
            }
        }

        Ok((processed, method_stages.join("+")))
    }

    pub fn finish(self) -> ArcResult<W> {
        self.finish_inner().map_err(ArcError::from_anyhow)
    }

    fn finish_inner(mut self) -> Result<W> {
        self.validate_limits()?;
        self.flush_block_inner()?;
        self.flush_empty_files_block()?;

        let dir_start_pos = self.current_offset;

        // Convert absolute offsets to relative: offset = dir_start_pos - block_pos
        for block in &mut self.data_blocks {
            block.offset = dir_start_pos
                .checked_sub(block.offset)
                .ok_or_else(|| anyhow!("Block position is after directory position"))?;
        }

        let data_blocks = std::mem::take(&mut self.data_blocks);
        let directories = std::mem::take(&mut self.directories);
        let files = std::mem::take(&mut self.files);

        let dir_block = DirectoryBlock {
            data_blocks,
            directories,
            files,
        };

        // Serialize Directory
        let mut dir_content = Vec::new();
        dir_block.write(&mut dir_content)?;

        let dir_orig_size = dir_content.len() as u64;
        let dir_orig_crc = crc32fast::hash(&dir_content);

        // Compress Directory (always LZMA or storing + configured encryption)
        let (dir_compressed, dir_method) = self.compress_control_block(&dir_content)?;
        let dir_comp_size = dir_compressed.len() as u64;

        self.writer.write_all(&dir_compressed)?;
        if let Some(ref mut spool) = self.recovery_spool {
            spool.write_all(&dir_compressed)?;
        }

        // Write Directory local BlockDescriptor immediately before RecoveryBlock/FooterBlock
        let dir_desc_pos = self.writer.stream_position()?;
        let dir_desc = BlockDescriptor {
            block_type: BlockType::Directory,
            compressor: dir_method,
            orig_size: dir_orig_size,
            comp_size: dir_comp_size,
            crc: dir_orig_crc,
            pos: Some(dir_start_pos),
        };
        dir_desc.write(&mut self.writer)?;
        if let Some(ref mut spool) = self.recovery_spool {
            dir_desc.write(spool)?;
        }
        self.current_offset = self.writer.stream_position()?;

        let mut control_blocks = Vec::with_capacity(3);
        if let Some(header_desc) = self.header_desc.take() {
            control_blocks.push(header_desc);
        }
        control_blocks.push(dir_desc);

        // Optional Reed-Solomon BlockType::Recovery (`type = 5`) protecting `[0..recovery_start]`.
        let mut footer_recovery = String::new();
        if self.recovery_percent > 0 {
            if self.recovery_invalid || self.initial_offset != 0 {
                bail!("FreeArc recovery records require starting at offset 0 and calling with_recovery_percent before flushing data blocks");
            }
            let spool = self.recovery_spool.take().ok_or_else(|| {
                anyhow!("FreeArc recovery spool missing despite recovery_percent > 0")
            })?;
            let recovery_start = self.current_offset;
            let has_header_desc = !control_blocks.is_empty();
            let control_encrypted = !self.collect_pipeline()?.1.is_empty();
            let mut prot_reader = spool.into_reader()?;
            let (rec_len, rec_crc) = write_freearc_recovery(
                &mut prot_reader,
                recovery_start,
                dir_start_pos,
                dir_desc_pos,
                has_header_desc,
                control_encrypted,
                self.recovery_percent,
                &mut self.writer,
            )?;
            let recovery_desc = BlockDescriptor {
                block_type: BlockType::Recovery,
                compressor: "storing".to_string(),
                orig_size: rec_len,
                comp_size: rec_len,
                crc: rec_crc,
                pos: Some(recovery_start),
            };
            recovery_desc.write(&mut self.writer)?;
            self.current_offset = self.writer.stream_position()?;
            control_blocks.push(recovery_desc);
            footer_recovery = format!("arcmax-rs:{}", self.recovery_percent);
        }

        // Prepare Footer with relative offsets from `footer_start_pos`.
        // `control_blocks` order matches FreeArc 0.67: [header_desc, dir_desc (, recovery_desc)].
        let footer_start_pos = self.current_offset;
        let footer = FooterBlock {
            control_blocks,
            locked: false,
            comment: String::new(),
            recovery: footer_recovery,
            sfx_size: None,
        };

        let mut footer_content = Vec::new();
        footer.write(&mut footer_content, footer_start_pos)?;

        let footer_orig_size = footer_content.len() as u64;
        let footer_orig_crc = crc32fast::hash(&footer_content);

        let (footer_compressed, footer_method) = self.compress_control_block(&footer_content)?;
        let footer_comp_size = footer_compressed.len() as u64;

        self.writer.write_all(&footer_compressed)?;

        let footer_desc = BlockDescriptor {
            block_type: BlockType::Footer,
            compressor: footer_method,
            orig_size: footer_orig_size,
            comp_size: footer_comp_size,
            crc: footer_orig_crc,
            pos: Some(footer_start_pos),
        };

        footer_desc.write(&mut self.writer)?;
        Ok(self.writer)
    }
}

impl FreeArcWriter<VolumeWriter> {
    /// Create a multi-volume FreeArc archive writer splitting output into
    /// numbered volumes (`.001`, `.002`, ...) of at most `volume_size` bytes each.
    pub fn create_volumes(
        base_path: &Path,
        volume_size: u64,
        options: ArchiveOptions,
    ) -> ArcResult<Self> {
        let writer = VolumeWriter::new(base_path, volume_size)?;
        Self::new(writer, options)
    }
}

#[allow(clippy::too_many_arguments)]
fn write_freearc_recovery<R: Read + Seek, W: Write>(
    protected_reader: &mut R,
    protected_len: u64,
    dir_start_pos: u64,
    dir_desc_pos: u64,
    has_header_desc: bool,
    control_encrypted: bool,
    recovery_percent: u8,
    out: &mut W,
) -> Result<(u64, u32)> {
    let layout = FreeArcRecoveryLayout::compute(
        protected_len,
        dir_start_pos,
        dir_desc_pos,
        has_header_desc,
        control_encrypted,
        recovery_percent,
    )?;
    let hdr = &layout.header;
    let shard_size = hdr.shard_size as usize;
    let k = hdr.data_shards as usize;
    let m = hdr.parity_shards as usize;
    let num_stripes = hdr.num_stripes as usize;
    let total_data_shards = hdr.total_data_shards as usize;
    let crc_table_bytes = hdr.crc_table_bytes_len();

    let mut rec_spool = ProtectedSpool::new();
    rec_spool.write_all(&hdr.serialize())?;
    let crc_table_pos = FREEARC_REC_HEADER_SIZE as u64;
    rec_spool.write_all(&vec![0u8; crc_table_bytes + 4])?;

    let rs = ReedSolomon::new(k, m).map_err(|e| anyhow!("{e}"))?;
    let mut data_crcs = vec![0u32; total_data_shards];
    let mut parity_crcs = vec![0u32; num_stripes * m];
    let mut data_bufs = vec![vec![0u8; shard_size]; k];
    let mut parity_bufs = vec![vec![0u8; shard_size]; m];

    for st in 0..num_stripes {
        for j in 0..k {
            let global_idx = j * num_stripes + st;
            if global_idx < total_data_shards {
                read_padded_freearc_shard_into(
                    protected_reader,
                    global_idx,
                    protected_len,
                    &mut data_bufs[j],
                )?;
                data_crcs[global_idx] = crc32fast::hash(&data_bufs[j]);
            } else {
                data_bufs[j].fill(0);
            }
        }

        let data_refs: Vec<&[u8]> = data_bufs.iter().map(|b| b.as_slice()).collect();
        let mut parity_refs: Vec<&mut [u8]> =
            parity_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
        rs.encode_parity(&data_refs, &mut parity_refs)
            .map_err(|e| anyhow!("{e}"))?;

        for p in 0..m {
            parity_crcs[st * m + p] = crc32fast::hash(&parity_bufs[p]);
            rec_spool.write_all(&parity_bufs[p])?;
        }
    }

    let payload_len = hdr.total_payload_len();
    rec_spool.write_all(&serialize_freearc_rec_trailer(protected_len, payload_len))?;

    let mut crc_raw = Vec::with_capacity(crc_table_bytes + 4);
    for c in data_crcs.iter().chain(parity_crcs.iter()) {
        crc_raw.extend_from_slice(&c.to_le_bytes());
    }
    let table_crc = crc32fast::hash(&crc_raw);
    crc_raw.extend_from_slice(&table_crc.to_le_bytes());
    rec_spool.patch_at(crc_table_pos, &crc_raw)?;

    let mut reader = rec_spool.into_reader()?;
    let mut hasher = crc32fast::Hasher::new();
    let mut written = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        written += n as u64;
    }

    Ok((written, hasher.finalize()))
}

const SPOOL_MEM_LIMIT: usize = 16 * 1024 * 1024;
static SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

enum SpoolBackend {
    Memory(Vec<u8>),
    File { file: File, path: PathBuf },
    Empty,
}

struct ProtectedSpool {
    backend: SpoolBackend,
}

impl ProtectedSpool {
    fn new() -> Self {
        Self {
            backend: SpoolBackend::Memory(Vec::new()),
        }
    }

    fn spill_to_file(mem: &[u8]) -> io::Result<(File, PathBuf)> {
        let id = SPOOL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arcmax_freearc_rec_spool_{}_{}.tmp",
            std::process::id(),
            id
        ));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        file.write_all(mem)?;
        Ok((file, path))
    }

    fn patch_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        match &mut self.backend {
            SpoolBackend::Memory(vec) => {
                let start = offset as usize;
                let end = start + data.len();
                if end > vec.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "patch beyond spool length",
                    ));
                }
                vec[start..end].copy_from_slice(data);
                Ok(())
            }
            SpoolBackend::File { file, .. } => {
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(data)?;
                file.seek(SeekFrom::End(0))?;
                Ok(())
            }
            SpoolBackend::Empty => Err(io::Error::other("spool consumed")),
        }
    }

    fn into_reader(mut self) -> io::Result<SpoolReader> {
        let backend = std::mem::replace(&mut self.backend, SpoolBackend::Empty);
        match backend {
            SpoolBackend::Memory(vec) => Ok(SpoolReader::Memory(Cursor::new(vec))),
            SpoolBackend::File { mut file, path } => {
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(SpoolReader::File { file, path })
            }
            SpoolBackend::Empty => Err(io::Error::other("spool already consumed")),
        }
    }
}

impl Drop for ProtectedSpool {
    fn drop(&mut self) {
        if let SpoolBackend::File { path, .. } = &self.backend {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Write for ProtectedSpool {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let spilled = match &mut self.backend {
            SpoolBackend::Memory(vec) => {
                if vec.len() + buf.len() <= SPOOL_MEM_LIMIT {
                    vec.extend_from_slice(buf);
                    return Ok(buf.len());
                }
                Some(Self::spill_to_file(vec)?)
            }
            SpoolBackend::File { file, .. } => {
                return file.write(buf);
            }
            SpoolBackend::Empty => return Err(io::Error::other("spool already consumed")),
        };
        if let Some((mut file, path)) = spilled {
            let n = file.write(buf)?;
            self.backend = SpoolBackend::File { file, path };
            return Ok(n);
        }
        unreachable!()
    }

    fn flush(&mut self) -> io::Result<()> {
        if let SpoolBackend::File { file, .. } = &mut self.backend {
            file.flush()?;
        }
        Ok(())
    }
}

enum SpoolReader {
    Memory(Cursor<Vec<u8>>),
    File { file: File, path: PathBuf },
}

impl Read for SpoolReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Memory(c) => c.read(buf),
            Self::File { file, .. } => file.read(buf),
        }
    }
}

impl Seek for SpoolReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Memory(c) => c.seek(pos),
            Self::File { file, .. } => file.seek(pos),
        }
    }
}

impl Drop for SpoolReader {
    fn drop(&mut self) {
        if let Self::File { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn format_freearc_size(bytes: u64) -> String {
    if bytes > 0 && (bytes & ((1 << 30) - 1)) == 0 {
        format!("{}gb", bytes >> 30)
    } else if bytes > 0 && (bytes & ((1 << 20) - 1)) == 0 {
        format!("{}mb", bytes >> 20)
    } else if bytes > 0 && (bytes & ((1 << 10) - 1)) == 0 {
        format!("{}kb", bytes >> 10)
    } else {
        format!("{bytes}b")
    }
}

fn compress_freearc_pipeline_owned(
    specs: &[CodecSpec],
    mut processed: Vec<u8>,
    default_level: i32,
) -> Result<(Vec<u8>, Vec<String>)> {
    if specs.is_empty() {
        return Ok((processed, vec!["storing".to_string()]));
    }

    let mut canonical = Vec::with_capacity(specs.len());
    for spec in specs {
        if matches!(spec.name.as_str(), "" | "store" | "storing" | "0") {
            canonical.push("storing".to_string());
            continue;
        }
        let (next_data, stage_str) = compress_freearc_stage(spec, &processed, default_level)?;
        processed = next_data;
        canonical.push(stage_str);
    }

    Ok((processed, canonical))
}

fn compress_freearc_pipeline(
    specs: &[CodecSpec],
    data: &[u8],
    default_level: i32,
) -> Result<(Vec<u8>, Vec<String>)> {
    if specs.is_empty() {
        return Ok((data.to_vec(), vec!["storing".to_string()]));
    }

    let mut canonical = Vec::with_capacity(specs.len());
    let mut processed: Option<Vec<u8>> = None;

    for spec in specs {
        if matches!(spec.name.as_str(), "" | "store" | "storing" | "0") {
            canonical.push("storing".to_string());
            continue;
        }
        let input_slice = processed.as_deref().unwrap_or(data);
        let (next_data, stage_str) = compress_freearc_stage(spec, input_slice, default_level)?;
        processed = Some(next_data);
        canonical.push(stage_str);
    }

    Ok((processed.unwrap_or_else(|| data.to_vec()), canonical))
}

fn compress_freearc_stage(
    spec: &CodecSpec,
    data: &[u8],
    default_level: i32,
) -> Result<(Vec<u8>, String)> {
    match spec.name.as_str() {
        "" | "store" | "storing" | "0" => Ok((data.to_vec(), "storing".to_string())),
        "lzma" => compress_freearc_lzma_stage(data, &spec.params, default_level),
        "lzma2" => compress_freearc_lzma2_stage(data, &spec.params, default_level),
        "ppmd" => compress_freearc_ppmd_stage(data, &spec.params),
        "tor" | "tornado" => compress_freearc_tornado_stage(data, &spec.params, default_level),
        "grzip" => compress_freearc_grzip_stage(data, &spec.params),
        "rep" => compress_freearc_rep_stage(data, &spec.params),
        "dict" => compress_freearc_dict_stage(data, &spec.params),
        "srep" => compress_freearc_srep_stage(data, &spec.params),
        "lzp" => compress_freearc_lzp_stage(data, &spec.params),
        "exe" | "bcj" | "bcj_x86" | "bcj-x86" | "x86" => {
            let mut filter = BcjX86Filter::new(BcjX86Options);
            let mut out = Vec::with_capacity(data.len());
            filter
                .encode(data, &mut out)
                .map_err(|e| anyhow!("BCJ/EXE encode failed: {e}"))?;
            Ok((out, "exe".to_string()))
        }
        "dispack" | "dispack070" => compress_freearc_dispack_stage(data, &spec.params),
        "arm64" | "aarch64" | "bcj_arm64" => {
            let mut filter = BcjArm64Filter::new(BcjArm64Options::default());
            let mut out = Vec::with_capacity(data.len());
            filter
                .encode(data, &mut out)
                .map_err(|e| anyhow!("ARM64 BCJ encode failed: {e}"))?;
            Ok((out, "arm64".to_string()))
        }
        "glb" | "gltf" => compress_freearc_glb_stage(data, &spec.params),
        "amxf" => {
            let mode = spec
                .params
                .first()
                .and_then(|p| AmxfMode::parse(p))
                .unwrap_or(AmxfMode::Auto);
            let mut filter = AmxfFilter::new(AmxfOptions::with_mode(mode));
            let mut out = Vec::with_capacity(data.len());
            filter
                .encode(data, &mut out)
                .map_err(|e| anyhow!("AMXF encode failed: {e}"))?;
            Ok((out, format!("amxf:{mode}")))
        }
        "mm" => compress_freearc_mm_stage(data, &spec.params),
        "tta" => compress_freearc_tta_stage(data, &spec.params),
        "delta" => {
            let mut out = Vec::with_capacity(data.len() + 64);
            compress_freearc_delta_stream(
                &mut Cursor::new(data),
                &mut out,
                DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
            )
            .map_err(|e| anyhow!("FreeArc delta encode failed: {e}"))?;
            Ok((out, "delta".to_string()))
        }
        "4x4" => compress_freearc_4x4_stage(data, &spec.params, default_level),
        "zstd" | "zst" => {
            #[cfg(feature = "zstd")]
            {
                let level = spec
                    .params
                    .first()
                    .and_then(|p| p.parse::<i32>().ok())
                    .unwrap_or(default_level.clamp(1, 19));
                let mut codec = crate::codec::ZstdCodec::new(crate::codec::ZstdOptions { level });
                let mut out = Vec::new();
                codec
                    .compress(&mut Cursor::new(data), &mut out)
                    .map_err(|e| anyhow!("Zstd encode failed: {e}"))?;
                Ok((out, "zstd".to_string()))
            }
            #[cfg(not(feature = "zstd"))]
            {
                let _ = (data, default_level);
                bail!("Zstd compression requires the 'zstd' feature")
            }
        }
        "lz4" => {
            #[cfg(feature = "lz4")]
            {
                let mut codec = crate::codec::Lz4Codec::new(crate::codec::Lz4Options::default());
                let mut out = Vec::new();
                codec
                    .compress(&mut Cursor::new(data), &mut out)
                    .map_err(|e| anyhow!("LZ4 encode failed: {e}"))?;
                Ok((out, "lz4".to_string()))
            }
            #[cfg(not(feature = "lz4"))]
            {
                let _ = data;
                bail!("LZ4 compression requires the 'lz4' feature")
            }
        }
        "brotli" | "br" => {
            #[cfg(feature = "brotli")]
            {
                let mut opts = crate::codec::BrotliOptions::default();
                let mut saw_quality = false;
                for p in &spec.params {
                    if let Some(v) = p.strip_prefix('q') {
                        if let Ok(q) = v.parse::<u32>() {
                            opts.quality = q.min(11);
                            saw_quality = true;
                        }
                    } else if let Some(v) = p.strip_prefix('w') {
                        if let Ok(w) = v.parse::<u32>() {
                            opts.lgwin = w.clamp(10, 24);
                        }
                    } else if let Ok(q) = p.parse::<u32>() {
                        opts.quality = q.min(11);
                        saw_quality = true;
                    }
                }
                if !saw_quality {
                    opts.quality = default_level.clamp(0, 11) as u32;
                }
                let mut codec = crate::codec::BrotliCodec::new(opts);
                let mut out = Vec::new();
                codec
                    .compress(&mut Cursor::new(data), &mut out)
                    .map_err(|e| anyhow!("Brotli encode failed: {e}"))?;
                Ok((out, "brotli".to_string()))
            }
            #[cfg(not(feature = "brotli"))]
            {
                let _ = data;
                bail!("Brotli compression requires the 'brotli' feature")
            }
        }
        "snappy" | "snap" => {
            #[cfg(feature = "snappy")]
            {
                let mut codec = crate::codec::SnappyCodec::new(crate::codec::SnappyOptions);
                let mut out = Vec::new();
                codec
                    .compress(&mut Cursor::new(data), &mut out)
                    .map_err(|e| anyhow!("Snappy encode failed: {e}"))?;
                Ok((out, "snappy".to_string()))
            }
            #[cfg(not(feature = "snappy"))]
            {
                let _ = data;
                bail!("Snappy compression requires the 'snappy' feature")
            }
        }
        "deflate" => {
            #[cfg(feature = "deflate")]
            {
                let lvl = spec
                    .params
                    .first()
                    .and_then(|p| p.parse::<u32>().ok())
                    .unwrap_or_else(|| default_level.clamp(0, 9) as u32);
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(lvl));
                enc.write_all(data)?;
                let out = enc.finish()?;
                Ok((out, "deflate".to_string()))
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = (data, default_level);
                bail!("Deflate compression requires the 'deflate' feature")
            }
        }
        "zlib" => {
            #[cfg(feature = "deflate")]
            {
                let lvl = spec
                    .params
                    .first()
                    .and_then(|p| p.parse::<u32>().ok())
                    .unwrap_or_else(|| default_level.clamp(0, 9) as u32);
                let mut enc =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(lvl));
                enc.write_all(data)?;
                let out = enc.finish()?;
                Ok((out, "zlib".to_string()))
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = (data, default_level);
                bail!("Zlib compression requires the 'deflate' feature")
            }
        }
        "xz" => {
            let mut opts = XzOptions::default();
            let mut saw_level = false;
            for p in &spec.params {
                if let Some(v) = p.strip_prefix('d') {
                    if let Some(sz) = parse_freearc_mem(v) {
                        opts.dict_size = sz.clamp(4096, 1536 * 1024 * 1024) as u32;
                    }
                } else if let Ok(lvl) = p.parse::<u8>() {
                    opts.level = Some(lvl.min(9));
                    saw_level = true;
                }
            }
            if !saw_level {
                opts.level = Some(default_level.clamp(0, 9) as u8);
            }
            let mut codec = XzCodec::new(opts);
            let mut out = Vec::new();
            codec
                .compress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("XZ encode failed: {e}"))?;
            Ok((out, "xz".to_string()))
        }
        other => bail!("Unsupported FreeArc compressor: '{other}'"),
    }
}

fn compress_freearc_lzma_stage(
    data: &[u8],
    params: &[String],
    default_level: i32,
) -> Result<(Vec<u8>, String)> {
    use lzma_rust2::{CountingWriter, LZMA2Options, LZMAWriter};

    let has_explicit_dict = params.iter().any(|p| {
        let low = p.trim_start_matches('*').to_ascii_lowercase();
        parse_freearc_mem(&low).is_some()
            || low.strip_prefix('d').and_then(parse_freearc_mem).is_some()
    });
    let (parsed_dict, lc, lp, pb) = parse_freearc_lzma_params(params);
    let dict_size = if has_explicit_dict {
        parsed_dict
    } else {
        32 * 1024 * 1024
    };

    let mut preset = default_level.clamp(1, 9) as u32;
    let mut nice_len_override: Option<u32> = None;
    for raw in params {
        let p = raw.trim_start_matches('*').to_ascii_lowercase();
        if p == "fast" {
            preset = 1;
        } else if p == "normal" {
            preset = 5;
        } else if p == "max" {
            preset = 7;
        } else if p == "ultra" {
            preset = 9;
        } else if let Some(v) = p.strip_prefix("fb").or_else(|| p.strip_prefix("nice")) {
            if let Ok(n) = v.parse::<u32>() {
                nice_len_override = Some(n);
            }
        } else if let Some(v) = p.strip_prefix('l') {
            if !v.starts_with('c') && !v.starts_with('p') {
                if let Ok(n) = v.parse::<u32>() {
                    preset = n.clamp(1, 9);
                }
            }
        }
    }

    let mut opts = LZMA2Options::with_preset(preset);
    opts.dict_size = dict_size;
    opts.lc = lc;
    opts.lp = lp;
    opts.pb = pb;
    if let Some(fb) = nice_len_override {
        opts.nice_len = fb.clamp(LZMA2Options::NICE_LEN_MIN, LZMA2Options::NICE_LEN_MAX);
    }

    let mut out = Vec::new();
    let cw = CountingWriter::new(&mut out);
    let mut writer = LZMAWriter::new_no_header(cw, &opts, true)
        .map_err(|e| anyhow!("LZMA encoder init failed: {e}"))?;
    writer.write_all(data)?;
    writer.finish()?;

    let mut method = format!(
        "lzma:{}:normal:bt4:{}",
        format_freearc_size(opts.dict_size as u64),
        opts.nice_len
    );
    if opts.lc != 3 {
        method.push_str(&format!(":lc{}", opts.lc));
    }
    if opts.lp != 0 {
        method.push_str(&format!(":lp{}", opts.lp));
    }
    if opts.pb != 2 {
        method.push_str(&format!(":pb{}", opts.pb));
    }

    Ok((out, method))
}

fn compress_freearc_lzma2_stage(
    data: &[u8],
    params: &[String],
    default_level: i32,
) -> Result<(Vec<u8>, String)> {
    use lzma_rust2::{CountingWriter, LZMA2Options, LZMA2Writer};

    let has_explicit_dict = params.iter().any(|p| {
        let low = p.trim_start_matches('*').to_ascii_lowercase();
        parse_freearc_mem(&low).is_some()
            || low.strip_prefix('d').and_then(parse_freearc_mem).is_some()
    });
    let dict_size = if has_explicit_dict {
        parse_freearc_lzma2_params(params)
    } else {
        32 * 1024 * 1024
    };
    let preset = default_level.clamp(1, 9) as u32;
    let mut opts = LZMA2Options::with_preset(preset);
    opts.dict_size = dict_size;

    let mut out = Vec::new();
    let cw = CountingWriter::new(&mut out);
    let mut writer = LZMA2Writer::new(cw, &opts);
    writer.write_all(data)?;
    writer.finish()?;

    Ok((
        out,
        format!("lzma2:{}", format_freearc_size(opts.dict_size as u64)),
    ))
}

struct FreeArcCrcReader<R: Read> {
    inner: R,
    hasher: crc32fast::Hasher,
    bytes_read: u64,
    cancel: Option<Arc<AtomicBool>>,
}

impl<R: Read> Read for FreeArcCrcReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(ref flag) = self.cancel {
            if flag.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "operation cancelled",
                ));
            }
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

struct FreeArcTeeWriter<'a, W: Write> {
    writer: &'a mut W,
    spool: Option<&'a mut ProtectedSpool>,
    bytes_written: u64,
}

impl<'a, W: Write> Write for FreeArcTeeWriter<'a, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write_all(buf)?;
        if let Some(ref mut spool) = self.spool {
            spool.write_all(buf)?;
        }
        self.bytes_written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()?;
        if let Some(ref mut spool) = self.spool {
            spool.flush()?;
        }
        Ok(())
    }
}

fn stream_freearc_lzma<R: Read, W: Write>(
    reader: &mut R,
    sink: &mut W,
    params: &[String],
    default_level: i32,
) -> Result<String> {
    use lzma_rust2::{CountingWriter, LZMA2Options, LZMAWriter};

    let has_explicit_dict = params.iter().any(|p| {
        let low = p.trim_start_matches('*').to_ascii_lowercase();
        parse_freearc_mem(&low).is_some()
            || low.strip_prefix('d').and_then(parse_freearc_mem).is_some()
    });
    let (parsed_dict, lc, lp, pb) = parse_freearc_lzma_params(params);
    let dict_size = if has_explicit_dict {
        parsed_dict
    } else {
        32 * 1024 * 1024
    };

    let mut preset = default_level.clamp(1, 9) as u32;
    let mut nice_len_override: Option<u32> = None;
    for raw in params {
        let p = raw.trim_start_matches('*').to_ascii_lowercase();
        if p == "fast" {
            preset = 1;
        } else if p == "normal" {
            preset = 5;
        } else if p == "max" {
            preset = 7;
        } else if p == "ultra" {
            preset = 9;
        } else if let Some(v) = p.strip_prefix("fb").or_else(|| p.strip_prefix("nice")) {
            if let Ok(n) = v.parse::<u32>() {
                nice_len_override = Some(n);
            }
        } else if let Some(v) = p.strip_prefix('l') {
            if !v.starts_with('c') && !v.starts_with('p') {
                if let Ok(n) = v.parse::<u32>() {
                    preset = n.clamp(1, 9);
                }
            }
        }
    }

    let mut opts = LZMA2Options::with_preset(preset);
    opts.dict_size = dict_size;
    opts.lc = lc;
    opts.lp = lp;
    opts.pb = pb;
    if let Some(fb) = nice_len_override {
        opts.nice_len = fb.clamp(LZMA2Options::NICE_LEN_MIN, LZMA2Options::NICE_LEN_MAX);
    }

    let cw = CountingWriter::new(sink);
    let mut writer = LZMAWriter::new_no_header(cw, &opts, true)
        .map_err(|e| anyhow!("LZMA stream encoder init failed: {e}"))?;
    io::copy(reader, &mut writer)?;
    writer.finish()?;

    let mut method = format!(
        "lzma:{}:normal:bt4:{}",
        format_freearc_size(opts.dict_size as u64),
        opts.nice_len
    );
    if opts.lc != 3 {
        method.push_str(&format!(":lc{}", opts.lc));
    }
    if opts.lp != 0 {
        method.push_str(&format!(":lp{}", opts.lp));
    }
    if opts.pb != 2 {
        method.push_str(&format!(":pb{}", opts.pb));
    }
    Ok(method)
}

fn stream_freearc_lzma2<R: Read, W: Write>(
    reader: &mut R,
    sink: &mut W,
    params: &[String],
    default_level: i32,
) -> Result<String> {
    use lzma_rust2::{CountingWriter, LZMA2Options, LZMA2Writer};

    let has_explicit_dict = params.iter().any(|p| {
        let low = p.trim_start_matches('*').to_ascii_lowercase();
        parse_freearc_mem(&low).is_some()
            || low.strip_prefix('d').and_then(parse_freearc_mem).is_some()
    });
    let dict_size = if has_explicit_dict {
        parse_freearc_lzma2_params(params)
    } else {
        32 * 1024 * 1024
    };
    let preset = default_level.clamp(1, 9) as u32;
    let mut opts = LZMA2Options::with_preset(preset);
    opts.dict_size = dict_size;

    let cw = CountingWriter::new(sink);
    let mut writer = LZMA2Writer::new(cw, &opts);
    io::copy(reader, &mut writer)?;
    writer.finish()?;

    Ok(format!("lzma2:{}", format_freearc_size(opts.dict_size as u64)))
}

fn compress_freearc_ppmd_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let (order, mem_u32, mr_method) = parse_freearc_ppmd_params(params);
    let mut out = Vec::new();
    crate::formats::freearc::ppmd_i::compress_ppmd_i_stream(
        &mut Cursor::new(data),
        &mut out,
        order,
        mem_u32,
        mr_method,
    )?;
    let mem_str = format_freearc_size(mem_u32 as u64);
    let method = if mr_method == 0 {
        format!("ppmd:{order}:{mem_str}")
    } else {
        format!("ppmd:{order}:{mem_str}:r{mr_method}")
    };
    Ok((out, method))
}

fn compress_freearc_tornado_stage(
    data: &[u8],
    params: &[String],
    default_level: i32,
) -> Result<(Vec<u8>, String)> {
    let level = params
        .first()
        .and_then(|p| p.parse::<u8>().ok())
        .unwrap_or_else(|| default_level.clamp(0, 16) as u8);
    let opts = crate::codec::tornado::TornadoOptions::preset(level)
        .map_err(|e| anyhow!("Invalid Tornado preset {level}: {e}"))?;
    let mut out = Vec::new();
    crate::codec::tornado::encode::compress_slice(data, &mut out, &opts)
        .map_err(|e| anyhow!("Tornado encode failed: {e}"))?;
    Ok((out, format!("tor:{level}")))
}

fn compress_freearc_grzip_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mode = params
        .first()
        .and_then(|p| p.strip_prefix('m').unwrap_or(p).parse::<i32>().ok())
        .unwrap_or(0);
    let out = crate::codec::grzip_native::compress_stream(data, GrzipOptions { mode })
        .map_err(|e| anyhow!("GRZip encode failed: {e}"))?;
    Ok((out, "grzip".to_string()))
}

fn compress_freearc_rep_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mut opts = RepOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("mem").or_else(|| lower.strip_prefix('b')) {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                opts.block_size = sz.max(4096) as usize;
            }
        } else if let Some(v) = lower.strip_prefix('l').or_else(|| lower.strip_prefix('m')) {
            if let Ok(n) = v.parse::<i32>() {
                opts.min_match_len = n;
            }
        } else if let Some(v) = lower.strip_prefix('c') {
            if let Ok(n) = v.parse::<usize>() {
                opts.chunk_size = n;
            }
        } else if let Some(v) = lower.strip_prefix('h') {
            if let Ok(n) = v.parse::<u32>() {
                opts.hash_size_log = n;
            }
        } else if let Some(v) = lower.strip_prefix('d') {
            if let Ok(n) = v.parse::<i32>() {
                opts.barrier = n;
            }
        } else if let Some(v) = lower.strip_prefix('s') {
            if let Ok(n) = v.parse::<i32>() {
                opts.smallest_len = n;
            }
        } else if let Some(v) = lower.strip_prefix('a') {
            if let Ok(n) = v.parse::<i32>() {
                opts.amplifier = n;
            }
        } else if lower == "f" {
            opts.amplifier = 99;
        } else if let Ok(n) = lower.parse::<i32>() {
            opts.min_match_len = n;
        } else if let Some(sz) = parse_freearc_mem(&lower) {
            opts.block_size = sz.max(4096) as usize;
        }
    }

    let mut out = Vec::new();
    crate::codec::rep::encode::rep_compress(&mut Cursor::new(data), &mut out, &opts)
        .map_err(|e| anyhow!("REP encode failed: {e}"))?;
    Ok((
        out,
        format!("rep:{}", format_freearc_size(opts.block_size as u64)),
    ))
}

fn compress_freearc_dict_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mut opts = DictOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "p" {
            opts.min_large_cnt = 8192;
            opts.min_medium_cnt = 400;
            opts.min_small_cnt = 100;
            opts.min_ratio = 4;
        } else if lower == "f" {
            opts.min_large_cnt = 2048;
            opts.min_medium_cnt = 100;
            opts.min_small_cnt = 50;
            opts.min_ratio = 0;
        } else if let Some(v) = lower.strip_prefix('b') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                opts.block_size = sz.max(4096) as usize;
            }
        } else if let Some(v) = lower.strip_prefix('c') {
            if let Ok(n) = v.parse::<i32>() {
                opts.min_weak_chars = n;
            }
        } else if let Some(sz) = parse_freearc_mem(&lower) {
            opts.block_size = sz.max(4096) as usize;
        }
    }

    let mut out = Vec::new();
    crate::codec::dict::encode::dict_compress(&mut Cursor::new(data), &mut out, &opts)
        .map_err(|e| anyhow!("Dict encode failed: {e}"))?;
    Ok((
        out,
        format!("dict:{}", format_freearc_size(opts.block_size as u64)),
    ))
}

fn compress_freearc_srep_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    use crate::srep::config::{Acceleration, Method as SrepMethod, SrepConfig};

    let mut config = SrepConfig::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix('m') {
            config.method = match v {
                "0" => SrepMethod::M0,
                "1" => SrepMethod::M1,
                "2" => SrepMethod::M2,
                "3" => SrepMethod::M3,
                "4" => SrepMethod::M4,
                "5" => SrepMethod::M5,
                _ => bail!("Invalid SREP method: {param}"),
            };
        } else if let Some(v) = lower.strip_prefix('b') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                config.block_size = sz.max(4096) as usize;
            }
        } else if let Some(v) = lower.strip_prefix('l') {
            if let Ok(n) = v.parse::<usize>() {
                config.min_match = n;
            }
        } else if let Some(v) = lower.strip_prefix('a') {
            if let Ok(n) = v.parse::<u8>() {
                config.acceleration = Acceleration(n);
            }
        }
    }

    let mut out = Cursor::new(Vec::new());
    crate::srep::compress(Cursor::new(data), &mut out, config)
        .map_err(|e| anyhow!("SREP encode failed: {e}"))?;
    Ok((out.into_inner(), "srep".to_string()))
}

fn detect_dispack_exe(buf: &[u8]) -> bool {
    if buf.len() < 6 {
        return false;
    }
    let mut e8 = 0usize;
    let mut exe = 0usize;
    let mut obj = 0usize;
    for i in 0..buf.len() - 5 {
        if buf[i] == 0xE8 {
            e8 += 1;
            if buf[i + 4] == 0xFF && buf[i + 5] != 0xFF {
                exe += 1;
            }
            if buf[i + 4] == 0 && buf[i + 5] != 0 {
                obj += 1;
            }
        }
    }
    let len = buf.len() as f64;
    e8 > 0
        && (e8 as f64) / len >= 0.002
        && ((exe + obj) as f64) / (e8 as f64) >= 0.20
        && (exe as f64) / (e8 as f64) >= 0.01
}

/// Native port of FreeArc's `C_DisPack.cpp` chunked executable filter.
fn compress_freearc_dispack_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    const TAG_DATA: u32 = 0xC71B_3AE1;
    const TAG_EXE: u32 = 0xC71B_3AE2;
    const CHUNK_SIZE: usize = 16 * 1024;

    let mut block_size: usize = 8 * 1024 * 1024;
    for raw_param in params {
        let p = raw_param.to_ascii_lowercase();
        if p == "x" {
            continue;
        }
        if let Some(v) = p.strip_prefix('b') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                block_size = (sz as usize).max(64 * 1024);
            }
        } else if let Some(sz) = parse_freearc_mem(&p) {
            block_size = (sz as usize).max(64 * 1024);
        }
    }

    let mut out = Vec::new();
    if data.is_empty() {
        return Ok((out, "dispack".to_string()));
    }

    let mut base_address: u32 = 1u32 << 30;
    let mut pos = 0usize;
    let mut first_time = true;

    while pos < data.len() {
        let exe_start = pos;
        let mut exe_len = 0usize;
        let mut tail_slice: &[u8] = &[];

        loop {
            let avail = data.len() - pos;
            if avail == 0 {
                break;
            }
            let chunk_len = avail.min(CHUNK_SIZE);
            let chunk = &data[pos..pos + chunk_len];
            pos += chunk_len;
            if !detect_dispack_exe(chunk) {
                tail_slice = chunk;
                break;
            }
            exe_len += chunk_len;
            if exe_len > block_size - CHUNK_SIZE {
                break;
            }
        }

        if exe_len + tail_slice.len() == 0 {
            break;
        }
        if first_time {
            out.extend_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
            first_time = false;
        }

        if exe_len > 0 {
            let mut filter = DispackFilter::new(DispackOptions {
                origin: base_address,
                ..DispackOptions::default()
            });
            let mut filtered = Vec::new();
            filter
                .encode(&data[exe_start..exe_start + exe_len], &mut filtered)
                .map_err(|e| anyhow!("DisPack encode failed: {e}"))?;
            out.extend_from_slice(&TAG_EXE.to_le_bytes());
            out.extend_from_slice(&(exe_len as u32).to_le_bytes());
            out.extend_from_slice(&(filtered.len() as u32).to_le_bytes());
            out.extend_from_slice(&filtered);
        }

        if !tail_slice.is_empty() {
            let tail_len = tail_slice.len();
            let first4 = if tail_len >= 4 {
                u32::from_le_bytes(tail_slice[0..4].try_into().unwrap())
            } else {
                0
            };
            if tail_len != CHUNK_SIZE || (first4 ^ TAG_DATA) < 0x10 {
                out.extend_from_slice(&TAG_DATA.to_le_bytes());
                out.extend_from_slice(&(tail_len as u32).to_le_bytes());
            }
            out.extend_from_slice(tail_slice);
        }

        base_address = base_address.wrapping_add((exe_len + tail_slice.len()) as u32);
        if base_address >= (3u32 << 30) {
            base_address -= 2u32 << 30;
        }
    }

    Ok((out, "dispack".to_string()))
}

#[cfg(feature = "glb-encode")]
fn compression_glb_reorder_opts(compression: &str) -> Option<GlbOptions> {
    use crate::codec::filters::glb::GlbImageMode;
    for spec in parse_codec_chain(compression) {
        if matches!(spec.name.as_str(), "glb" | "gltf") {
            let mut opts = GlbOptions::default();
            for p in &spec.params {
                match p.to_ascii_lowercase().as_str() {
                    "reorder" | "r" | "canon" => opts.reorder = true,
                    "img=raw" | "noimg" | "noimage" => opts.image_mode = GlbImageMode::Raw,
                    "img=lossless" => opts.image_mode = GlbImageMode::Lossless,
                    _ => {}
                }
            }
            if opts.reorder {
                return Some(opts);
            }
        }
    }
    None
}

fn compress_freearc_glb_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mut opts = GlbOptions::default();
    let mut canonical = String::from("glb");
    for param in params {
        match param.to_ascii_lowercase().as_str() {
            "reorder" | "r" | "canon" => opts.reorder = true,
            "exact" | "lossless" => opts.reorder = false,
            "fast" | "f" => opts.fast = true,
            "max" => opts.fast = false,
            "nrm=auto" | "normal=auto" => opts.normal_mode = GlbNormalMode::Auto,
            "nrm=off" | "normal=off" | "nonrm" => opts.normal_mode = GlbNormalMode::Off,
            "img=lossless" | "img=auto" => opts.image_mode = GlbImageMode::Lossless,
            "img=raw" | "noimg" => opts.image_mode = GlbImageMode::Raw,
            other => bail!("unknown glb parameter: {other}"),
        }
    }
    if opts.reorder {
        canonical.push_str(":reorder");
    }
    if opts.fast {
        canonical.push_str(":fast");
    }
    if opts.normal_mode == GlbNormalMode::Off {
        canonical.push_str(":nrm=off");
    }
    if opts.image_mode == GlbImageMode::Raw {
        canonical.push_str(":img=raw");
    }
    let mut filter = GlbFilter::new(opts);
    let mut out = Vec::with_capacity(data.len());
    filter
        .encode(data, &mut out)
        .map_err(|e| anyhow!("GLB encode failed: {e}"))?;
    Ok((out, canonical))
}

fn compress_freearc_mm_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mut opts = MmOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "d" || lower == "d1" {
            opts.skip_header = true;
        } else if lower == "d0" {
            opts.skip_header = false;
        } else if lower == "f" || lower == "f1" {
            opts.is_float = true;
        } else if lower == "f0" {
            opts.is_float = false;
        } else if lower == "r" {
            opts.reorder = 1;
        } else if let Some(v) = lower.strip_prefix('r') {
            if let Ok(n) = v.parse::<u8>() {
                opts.reorder = n;
            }
        } else if let Some(v) = lower.strip_prefix('c') {
            if let Ok(n) = v.parse::<u8>() {
                opts.num_chan = n;
            }
        } else if let Some(v) = lower.strip_prefix('w') {
            if let Ok(n) = v.parse::<u8>() {
                opts.word_size = n;
            }
        } else if let Some(v) = lower.strip_prefix('o') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                opts.offset = sz as u32;
            }
        } else if let Some(v) = lower.strip_prefix('m') {
            if let Ok(n) = v.parse::<u8>() {
                opts.mode = n;
            }
        }
    }

    let mut out = Vec::new();
    crate::codec::mm::compress_mm_native(&mut Cursor::new(data), &mut out, &opts)
        .map_err(|e| anyhow!("MM encode failed: {e}"))?;
    Ok((out, "mm".to_string()))
}

fn compress_freearc_tta_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let mut opts = TtaOptions::default();
    for param in params {
        let lower = param.to_ascii_lowercase();
        if lower == "d" || lower == "d1" {
            opts.skip_header = true;
        } else if lower == "d0" {
            opts.skip_header = false;
        } else if lower == "f" || lower == "f1" {
            opts.is_float = true;
        } else if lower == "f0" {
            opts.is_float = false;
        } else if lower == "r" {
            opts.raw_data = 1;
        } else if let Some(v) = lower.strip_prefix('r') {
            if let Ok(n) = v.parse::<u8>() {
                opts.raw_data = n.min(1);
            }
        } else if let Some(v) = lower.strip_prefix('c') {
            if let Ok(n) = v.parse::<u8>() {
                opts.num_chan = n;
            }
        } else if let Some(v) = lower.strip_prefix('w') {
            if let Ok(n) = v.parse::<u8>() {
                opts.word_size = n;
            }
        } else if let Some(v) = lower.strip_prefix('o') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                opts.offset = sz as u32;
            }
        } else if let Some(v) = lower.strip_prefix('m') {
            if let Ok(n) = v.parse::<u8>() {
                opts.level = n.min(3);
            }
        }
    }

    let mut out = Vec::new();
    crate::formats::freearc::tta::compress_tta_native(&mut Cursor::new(data), &mut out, &opts)
        .map_err(|e| anyhow!("TTA encode failed: {e}"))?;
    Ok((out, "tta".to_string()))
}

/// Native FreeArc `C_LZP.cpp` block encoder (compatible with `decompress_lzp_native`
/// and official `Arc.exe`).
fn lzp_encode_freearc_block(
    input: &[u8],
    min_len: usize,
    hash_size: usize,
    barrier: usize,
    smallest_len: usize,
) -> Option<Vec<u8>> {
    const LZP_MATCH_FLAG: u8 = 0xB5;

    if input.len() < 12 || min_len == 0 || smallest_len == 0 {
        return None;
    }

    let hash_mask = hash_size - 1;
    let mut htable = vec![5u32; hash_size];
    let mut fwd = Vec::with_capacity(input.len());
    fwd.extend_from_slice(&input[..12]);
    let mut tail: Vec<u8> = Vec::with_capacity(input.len() / 16 + 16);

    #[inline(always)]
    fn lzp_c(buf: &[u8], idx: usize) -> u32 {
        u32::from_le_bytes([buf[idx - 4], buf[idx - 3], buf[idx - 2], buf[idx - 1]])
    }
    let lzp_h = |c: u32, buf: &[u8], idx: usize| -> usize {
        let prev = lzp_c(buf, idx - 1);
        (c.wrapping_add(5u32.wrapping_mul(c.rotate_right(17)))
            .wrapping_add(3u32.wrapping_mul(prev)) as usize)
            & hash_mask
    };

    let mut pos = 12usize;
    let mut n = 1usize;
    let mut n1 = 1usize;

    while pos < input.len() {
        if fwd.len() + tail.len() >= input.len() {
            return None;
        }
        let i_ctx = lzp_c(input, pos);
        let k = lzp_h(i_ctx, input, pos);
        let p = htable[k] as usize;
        n -= 1;
        if n == 0 {
            htable[k] = pos as u32;
            n = n1;
        }

        let b = input[pos];
        if i_ctx != lzp_c(input, p) {
            fwd.push(b);
            pos += 1;
            continue;
        }

        let base_ml = if pos - p > barrier {
            smallest_len
        } else {
            min_len
        };
        let max_avail = input.len() - pos;
        let mut match_len = 0usize;
        while match_len + 8 <= max_avail {
            let a = u64::from_le_bytes(input[p + match_len..p + match_len + 8].try_into().unwrap());
            let b64 = u64::from_le_bytes(
                input[pos + match_len..pos + match_len + 8]
                    .try_into()
                    .unwrap(),
            );
            let diff = a ^ b64;
            if diff != 0 {
                match_len += diff.trailing_zeros() as usize >> 3;
                break;
            }
            match_len += 8;
        }
        if match_len < max_avail && input[p + match_len] == input[pos + match_len] {
            while match_len < max_avail && input[p + match_len] == input[pos + match_len] {
                match_len += 1;
            }
        }

        if match_len < base_ml {
            fwd.push(b);
            if b == LZP_MATCH_FLAG {
                tail.push(255);
            }
            pos += 1;
            continue;
        }

        fwd.push(LZP_MATCH_FLAG);
        htable[k] = pos as u32;
        if pos - p > (n1 + 1) * hash_size && n1 < 7 {
            n1 += 1;
        }

        let mut rem = match_len - base_ml.saturating_sub(1);
        while rem > 254 {
            tail.push(0);
            rem -= 254;
        }
        tail.push(rem as u8);

        let mut update_countdown = 2 * n1 + 2;
        for _ in 0..match_len {
            update_countdown -= 1;
            if update_countdown == 0 {
                update_countdown = 2 * n1 + 1;
                let h = lzp_h(lzp_c(input, pos), input, pos);
                htable[h] = pos as u32;
            }
            pos += 1;
        }
    }

    if fwd.len() + tail.len() >= input.len() {
        return None;
    }
    tail.reverse();
    fwd.extend_from_slice(&tail);
    Some(fwd)
}

fn compress_freearc_lzp_stage(data: &[u8], params: &[String]) -> Result<(Vec<u8>, String)> {
    let (block_size, min_match_len, hash_size, barrier, smallest_len) =
        parse_freearc_lzp_params(params)?;
    let block_size = block_size.max(64).min(MAX_4X4_BLOCK_SIZE);
    let hash_log = hash_size.trailing_zeros();

    let mut out = Vec::new();
    for chunk in data.chunks(block_size) {
        if let Some(encoded) =
            lzp_encode_freearc_block(chunk, min_match_len, hash_size, barrier, smallest_len)
        {
            out.extend_from_slice(&(encoded.len() as i32).to_le_bytes());
            out.extend_from_slice(&encoded);
        } else {
            out.extend_from_slice(&(-(chunk.len() as i32)).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }

    Ok((
        out,
        format!(
            "lzp:{}:{}:h{}",
            format_freearc_size(block_size as u64),
            min_match_len,
            hash_log
        ),
    ))
}

fn compress_freearc_4x4_stage(
    data: &[u8],
    params: &[String],
    default_level: i32,
) -> Result<(Vec<u8>, String)> {
    let mut block_size: usize = 16 * 1024 * 1024;
    let mut min_ratio: Option<f64> = None;

    let inner_start = params
        .iter()
        .position(|p| !is_4x4_own_option(p))
        .unwrap_or(params.len());

    for opt in &params[..inner_start] {
        let p = opt.to_ascii_lowercase();
        if let Some(rest) = p.strip_prefix('b') {
            if let Some(sz) = parse_freearc_mem(rest).or_else(|| rest.parse::<u64>().ok()) {
                block_size = (sz as usize).clamp(4096, MAX_4X4_BLOCK_SIZE);
            }
        } else if let Some(rest) = p.strip_prefix('r') {
            if let Ok(r) = rest.parse::<f64>() {
                min_ratio = Some(r);
            }
        }
    }

    let inner_spec = if inner_start < params.len() {
        CodecSpec {
            name: params[inner_start].to_ascii_lowercase(),
            params: params[inner_start + 1..].to_vec(),
        }
    } else {
        CodecSpec {
            name: "lzma".to_string(),
            params: Vec::new(),
        }
    };

    let chunks: Vec<&[u8]> = if data.is_empty() {
        Vec::new()
    } else {
        data.chunks(block_size).collect()
    };

    let results: Result<Vec<(i32, Vec<u8>, String)>> = chunks
        .par_iter()
        .map(|chunk| {
            let (comp, inner_str) = compress_freearc_stage(&inner_spec, chunk, default_level)?;
            let ratio_ok = match min_ratio {
                Some(pct) => (comp.len() as f64) * 100.0 <= (chunk.len() as f64) * pct,
                None => comp.len() < chunk.len(),
            };
            if ratio_ok {
                Ok((chunk.len() as i32, comp, inner_str))
            } else {
                Ok((-1i32, chunk.to_vec(), inner_str))
            }
        })
        .collect();

    let encoded_chunks = results?;
    let canonical_inner = if let Some((_, _, first_method)) = encoded_chunks.first() {
        first_method.clone()
    } else {
        let (_, empty_method) = compress_freearc_stage(&inner_spec, &[], default_level)?;
        empty_method
    };

    let total_out_len: usize = 4 + encoded_chunks
        .iter()
        .map(|(_, payload, _)| 8 + payload.len())
        .sum::<usize>();
    let mut out = Vec::with_capacity(total_out_len);
    out.extend_from_slice(&0u32.to_le_bytes()); // version = 0
    for (out_size, payload, _) in encoded_chunks {
        out.extend_from_slice(&out_size.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
    }

    Ok((out, format!("4x4:{canonical_inner}")))
}

fn apply_encryption_stage(
    spec: &CodecSpec,
    data: &[u8],
    password: &str,
) -> Result<(String, Vec<u8>)> {
    let lower_name = spec.name.to_ascii_lowercase();
    let (cipher_part, mode_part) = match lower_name.split_once('/') {
        Some((c, m)) => (c, Some(m)),
        None => (lower_name.as_str(), None),
    };

    let mut generator = match cipher_part {
        "blowfish" | "blowfish-448" => EncryptionGenerator::blowfish_448(),
        "aes" | "aes-256" => EncryptionGenerator::aes_256(),
        "aes-192" => EncryptionGenerator::aes_192(),
        "aes-128" => EncryptionGenerator::aes_128(),
        "twofish" | "twofish-256" => EncryptionGenerator::twofish_256(),
        "twofish-192" => EncryptionGenerator::twofish_192(),
        "twofish-128" => EncryptionGenerator::twofish_128(),
        "serpent" | "serpent-256" => EncryptionGenerator::serpent_256(),
        "serpent-192" => EncryptionGenerator::serpent_192(),
        "serpent-128" => EncryptionGenerator::serpent_128(),
        _ => bail!(
            "Unsupported encryption cipher '{}' (expected aes/blowfish/twofish/serpent)",
            spec.name
        ),
    };

    if let Some(mode) = mode_part {
        generator = generator.with_mode(mode)?;
    }

    let mut fixed_flag = false;
    for param in &spec.params {
        let p = param.to_ascii_lowercase();
        if let Some(v) = p.strip_prefix('n') {
            generator.iterations = v
                .parse::<u32>()
                .map_err(|_| anyhow!("Invalid encryption iterations parameter: {param}"))?;
        } else if p == "f" || p == "c" {
            fixed_flag = true;
        } else if p.starts_with('r') {
            // `:r0` is standard rounds.
        } else if p == "ctr" || p == "cfb" {
            generator = generator.with_mode(&p)?;
        } else {
            bail!("Unsupported encryption parameter '{}' in '{}'", param, spec.name);
        }
    }

    let (gen_method, gen_encryptor) = generator.generate(password)?;
    if fixed_flag {
        let encrypted = gen_encryptor.encrypt(data)?;
        return Ok((gen_method, encrypted));
    }

    // Reformat to official FreeArc 0.666/0.67 wire order (`:nITER:r0:iIV:sSALT:cCHECK`)
    // without `:f` so both `FreeArcReader` and `FreeArc/bin/Arc.exe` (0.666) accept it.
    let parts: Vec<&str> = gen_method.split(':').collect();
    let compat_method = format!(
        "{}:{}:r0:{}:{}:{}",
        parts[0], parts[1], parts[4], parts[2], parts[3]
    );
    let enc_info = EncryptionInfo::from_method_string(&compat_method, None)?;
    let encryptor = CascadedDecryptor::new(&enc_info, password)?;
    let encrypted = encryptor.encrypt(data)?;
    Ok((compat_method, encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::freearc::reader::FreeArcReader;
    use crate::formats::freearc::stream::{can_stream_pipeline, stream_block_to_sink};
    use crate::formats::freearc::utils::parse_codec_chain;
    use std::collections::BTreeMap;

    fn sample_text_data() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..400u32 {
            v.extend_from_slice(b"FreeArc writer compatibility test line ");
            v.extend_from_slice(&i.to_le_bytes());
            v.extend_from_slice(b" alpha beta gamma delta epsilon zeta!\n");
        }
        v
    }

    fn sample_wav_data() -> Vec<u8> {
        let mut samples = Vec::new();
        for i in 0..1000 {
            let l = ((i as f64 * 0.08).sin() * 14000.0) as i16;
            let r = ((i as f64 * 0.08).cos() * 14000.0) as i16;
            samples.extend_from_slice(&l.to_le_bytes());
            samples.extend_from_slice(&r.to_le_bytes());
        }
        let data_size = samples.len() as u32;
        let mut wav = Vec::with_capacity(44 + samples.len());
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_size).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&44100u32.to_le_bytes());
        wav.extend_from_slice(&(44100u32 * 4).to_le_bytes());
        wav.extend_from_slice(&4u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_size.to_le_bytes());
        wav.extend_from_slice(&samples);
        wav
    }

    fn roundtrip_archive(
        compression: &str,
        encryption: Option<&str>,
        password: Option<&str>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut writer = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            ArchiveOptions {
                compression: compression.to_string(),
                compression_level: 5,
                encryption: encryption.map(|s| s.to_string()),
                password: password.map(|s| s.to_string()),
            },
        )
        .unwrap();
        writer.add_file_with_time("sub/payload.bin", payload, 1_700_000_123).unwrap();
        writer.add_dir("empty_dir", 1_700_000_456).unwrap();
        let bytes = writer.finish().unwrap().into_inner();

        // Check Header block at offset 0 (8-byte payload + 23-byte local descriptor)
        assert_eq!(&bytes[..8], &HEADER_PAYLOAD);

        let reader = FreeArcReader::new(Cursor::new(bytes.clone()), password.map(|s| s.to_string()))
            .unwrap_or_else(|e| panic!("open failed for {compression}/{encryption:?}: {e:#}"));
        assert_eq!(reader.footer.control_blocks.len(), 2);
        assert_eq!(
            reader.footer.control_blocks[0].block_type,
            BlockType::Header
        );
        assert_eq!(reader.footer.control_blocks[0].pos, Some(0));
        assert_eq!(
            reader.footer.control_blocks[1].block_type,
            BlockType::Directory
        );

        let mut extracted = BTreeMap::new();
        let mut saw_dir = false;
        reader
            .extract_all_with_callback(|p, is_dir, data| {
                if is_dir {
                    saw_dir = true;
                    assert_eq!(p.path, "empty_dir");
                } else {
                    extracted.insert(p.path, data);
                }
                Ok(())
            })
            .unwrap_or_else(|e| panic!("extract_all failed for {compression}/{encryption:?}: {e:#}"));
        assert!(saw_dir);
        assert_eq!(extracted["sub/payload.bin"], payload);

        // Also test process_all_streaming (which exercises streaming pipeline for supported codecs!)
        let (count, verified_bytes) = reader
            .verify_all()
            .unwrap_or_else(|e| panic!("verify_all failed for {compression}/{encryption:?}: {e:#}"));
        assert_eq!(count, 1);
        assert_eq!(verified_bytes, payload.len() as u64);

        bytes
    }

    #[test]
    fn writer_roundtrips_all_core_freearc_pipelines_and_streaming() {
        let text = sample_text_data();
        let wav = sample_wav_data();

        for method in [
            "storing",
            "lzma:1mb",
            "lzma2:1mb",
            "ppmd:6:4mb",
            "ppmd:6:4mb:r1",
            "ppmd:6:4mb:r2",
            "tor:3",
            "grzip",
            "rep:1mb",
            "dict:1mb",
            "srep:m3",
            "lzp:b64kb:16:h12",
            "exe",
            "dispack",
            "delta",
            "4x4:b4kb:lzma:1mb",
            "4x4:b4kb:tor:3",
            "rep:1mb+exe+delta+lzma:1mb",
            "xz",
        ] {
            roundtrip_archive(method, None, None, &text);
        }

        roundtrip_archive("mm", None, None, &wav);
        roundtrip_archive("tta", None, None, &wav);

        // Verify encryption (CTR & CFB across AES, Blowfish, Twofish, Serpent)
        for enc in [
            "aes-256/ctr",
            "aes-256/cfb",
            "blowfish/ctr",
            "blowfish/cfb",
            "twofish-256/ctr",
            "twofish-256/cfb",
            "serpent-256/ctr",
            "serpent-256/cfb",
        ] {
            roundtrip_archive("lzma:1mb", Some(enc), Some("hunter2"), &text);
        }
        // Inline encryption in compression string
        roundtrip_archive("tor:3+twofish-256/cfb:f", None, Some("secret"), &text);
    }

    #[cfg(all(
        feature = "zstd",
        feature = "lz4",
        feature = "brotli",
        feature = "snappy",
        feature = "deflate"
    ))]
    #[test]
    fn writer_roundtrips_optional_feature_codecs_and_streaming() {
        let text = sample_text_data();
        for method in ["zstd", "lz4", "brotli", "snappy", "deflate", "zlib"] {
            let chain = parse_codec_chain(method);
            assert!(can_stream_pipeline(&chain, &[]), "{method} should stream");
            roundtrip_archive(method, None, None, &text);
        }
    }

    #[test]
    fn writer_handles_dir_only_zero_byte_and_add_path() {
        // Dir-only archive
        let mut w = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            ArchiveOptions {
                compression: "lzma:1mb".to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_dir("alpha", 1_700_000_001).unwrap();
        w.add_dir("alpha/beta", 1_700_000_002).unwrap();
        let bytes = w.finish().unwrap().into_inner();
        let r = FreeArcReader::new(Cursor::new(bytes), None).unwrap();
        assert_eq!(r.directory.files.len(), 2);
        assert!(r.directory.files.iter().all(|f| f.is_dir));
        assert_eq!(r.directory.files[0].time, 1_700_000_001);
        assert_eq!(r.directory.files[1].time, 1_700_000_002);

        // Zero-byte file only archive
        let mut w0 = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            ArchiveOptions {
                compression: "lzma:1mb".to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w0.add_file_with_time("empty.txt", &[], 1_700_000_777).unwrap();
        let b0 = w0.finish().unwrap().into_inner();
        let r0 = FreeArcReader::new(Cursor::new(b0), None).unwrap();
        assert_eq!(r0.directory.files.len(), 1);
        assert_eq!(r0.directory.files[0].time, 1_700_000_777);
        assert_eq!(r0.extract_file(0).unwrap(), b"");

        // add_path from disk
        let temp_root = std::env::temp_dir().join(format!("arcmax_add_path_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_root);
        std::fs::create_dir_all(temp_root.join("nested")).unwrap();
        let disk_file = temp_root.join("nested/hello.txt");
        std::fs::write(&disk_file, b"hello from disk").unwrap();

        let mut wp = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            ArchiveOptions {
                compression: "storing".to_string(),
                compression_level: 0,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        wp.add_path(&temp_root.join("nested"), "nested").unwrap();
        wp.add_path(&disk_file, "nested/hello.txt").unwrap();
        let bp = wp.finish().unwrap().into_inner();
        let _ = std::fs::remove_dir_all(&temp_root);

        let rp = FreeArcReader::new(Cursor::new(bp), None).unwrap();
        assert_eq!(rp.directory.files.len(), 2);
        assert!(rp.directory.files[0].is_dir);
        assert_ne!(rp.directory.files[1].time, 0);
        assert_eq!(rp.extract_file(1).unwrap(), b"hello from disk");
    }

    #[test]
    fn stream_block_to_sink_handles_multi_stage_push_pipelines_and_non_streamable_exceptions() {
        // dispack and srep must remain non-streamable in can_stream_pipeline
        assert!(!can_stream_pipeline(&parse_codec_chain("dispack"), &[]));
        assert!(!can_stream_pipeline(&parse_codec_chain("srep"), &[]));
        assert!(!can_stream_pipeline(
            &parse_codec_chain("srep+lzma"),
            &[]
        ));

        // Multi-stage pipeline with push decoder at idx > 0 (delta+tor and rep+tor)
        let text = sample_text_data();
        for method in ["delta+tor:3", "rep:1mb+tor:3"] {
            let chain = parse_codec_chain(method);
            assert!(can_stream_pipeline(&chain, &[]), "{method} should stream");
            roundtrip_archive(method, None, None, &text);
        }

        // Verify direct stream_block_to_sink rejects oversized 4x4 / lz4 headers cleanly
        let mut bad_4x4 = Vec::new();
        bad_4x4.extend_from_slice(&0u32.to_le_bytes());
        bad_4x4.extend_from_slice(&(300 * 1024 * 1024i32).to_le_bytes());
        bad_4x4.extend_from_slice(&4u32.to_le_bytes());
        let mut out = Vec::new();
        let chain_4x4 = parse_codec_chain("4x4:lzma");
        assert!(stream_block_to_sink(Cursor::new(bad_4x4), &chain_4x4, &[], None, &mut out).is_err());
    }

    #[test]
    fn official_freearc_exe_verifies_and_extracts_writer_archives() {
        let arc_exe = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("FreeArc")
            .join("bin")
            .join("Arc.exe");
        if !arc_exe.exists() {
            return;
        }

        let work_dir =
            std::env::temp_dir().join(format!("arcmax_writer_arc_exe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work_dir);
        std::fs::create_dir_all(&work_dir).unwrap();

        let text = sample_text_data();
        let wav = sample_wav_data();
        // Synthetic x86 CALL-heavy payload (>= 16 KiB + trailing tail) to exercise both TAG_EXE and TAG_DATA
        let mut x86_exe = Vec::with_capacity(20 * 1024);
        for i in 0..4000u32 {
            // E8 <rel32 with high byte 0xFF> (backward call) + NOPs
            x86_exe.push(0xE8);
            x86_exe.extend_from_slice(&((-(i as i32 * 4 + 16)) as u32).to_le_bytes());
            x86_exe.push(0x90);
        }
        x86_exe.extend_from_slice(b"trailing non-exe tail bytes");

        let cases: Vec<(&str, &[u8], Option<&str>, Option<&str>)> = vec![
            ("storing", &text, None, None),
            ("lzma:1mb", &text, None, None),
            ("ppmd:6:4mb", &text, None, None),
            ("ppmd:6:4mb:r1", &text, None, None),
            ("ppmd:6:4mb:r2", &text, None, None),
            ("tor:3", &text, None, None),
            ("grzip", &text, None, None),
            ("mm", &wav, None, None),
            ("tta", &wav, None, None),
            ("delta", &text, None, None),
            ("dispack", &text, None, None),
            ("dispack", &x86_exe, None, None),
            ("4x4:b4kb:lzma:1mb", &text, None, None),
            ("rep:1mb+exe+delta+lzma:1mb", &text, None, None),
            ("dict:1mb+lzma:1mb", &text, None, None),
            ("lzp:b64kb:16:h12+lzma:1mb", &text, None, None),
            ("lzma:1mb", &text, Some("aes-256/ctr"), Some("secret")),
            ("lzma:1mb", &text, Some("blowfish/cfb"), Some("secret")),
            ("lzma:1mb", &text, Some("twofish-256/cfb"), Some("secret")),
            ("lzma:1mb", &text, Some("serpent-256/ctr"), Some("secret")),
        ];

        for (idx, (method, payload, enc, pwd)) in cases.iter().enumerate() {
            let arc_path = work_dir.join(format!("case_{idx}.arc"));
            let out_dir = work_dir.join(format!("out_{idx}"));
            std::fs::create_dir_all(&out_dir).unwrap();

            let file = std::fs::File::create(&arc_path).unwrap();
            let mut writer = FreeArcWriter::new(
                file,
                ArchiveOptions {
                    compression: (*method).to_string(),
                    compression_level: 5,
                    encryption: enc.map(|s| s.to_string()),
                    password: pwd.map(|s| s.to_string()),
                },
            )
            .unwrap();
            writer.add_dir("dir_a", 1_700_000_100).unwrap();
            writer
                .add_file_with_time("dir_a/payload.bin", payload, 1_700_000_200)
                .unwrap();
            let mut f = writer.finish().unwrap();
            f.flush().unwrap();

            let mut t_cmd = std::process::Command::new(&arc_exe);
            t_cmd.arg("t").arg("-y");
            if let Some(p) = pwd {
                t_cmd.arg(format!("-p{p}"));
            }
            t_cmd.arg(&arc_path);
            t_cmd.stdout(std::process::Stdio::piped());
            t_cmd.stderr(std::process::Stdio::piped());
            let mut t_child = t_cmd.spawn().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if let Some(_status) = t_child.try_wait().unwrap() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = t_child.kill();
                    let _ = t_child.wait();
                    panic!("Arc.exe t timed out after 5s for {method} ({enc:?})");
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            let t_out = t_child.wait_with_output().unwrap();
            assert!(
                t_out.status.success(),
                "Arc.exe t failed for {method} ({enc:?}):\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&t_out.stdout),
                String::from_utf8_lossy(&t_out.stderr)
            );

            let mut x_cmd = std::process::Command::new(&arc_exe);
            x_cmd.arg("x").arg("-y");
            if let Some(p) = pwd {
                x_cmd.arg(format!("-p{p}"));
            }
            x_cmd.arg(&arc_path).arg(format!("-dp{}", out_dir.display()));
            x_cmd.stdout(std::process::Stdio::piped());
            x_cmd.stderr(std::process::Stdio::piped());
            let mut x_child = x_cmd.spawn().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if let Some(_status) = x_child.try_wait().unwrap() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = x_child.kill();
                    let _ = x_child.wait();
                    panic!("Arc.exe x timed out after 5s for {method} ({enc:?})");
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            let x_out = x_child.wait_with_output().unwrap();
            assert!(
                x_out.status.success(),
                "Arc.exe x failed for {method} ({enc:?}):\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&x_out.stdout),
                String::from_utf8_lossy(&x_out.stderr)
            );

            assert!(out_dir.join("dir_a").is_dir());
            let extracted = std::fs::read(out_dir.join("dir_a/payload.bin")).unwrap();
            assert_eq!(
                extracted, *payload,
                "Arc.exe extracted bytes mismatch for {method} ({enc:?})"
            );

            // Verify Arc.exe l sees timestamp (2023-11-14/15) on the first case
            if idx == 0 {
                let mut l_cmd = std::process::Command::new(&arc_exe);
                l_cmd.arg("l").arg("-y").arg(&arc_path);
                let l_out = l_cmd.output().unwrap();
                let l_str = String::from_utf8_lossy(&l_out.stdout);
                assert!(
                    l_str.contains("2023-11-"),
                    "Arc.exe l did not show expected 2023-11-* timestamp:\n{l_str}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn freearc_multi_volume_roundtrip_with_any_archive_reader_and_freearc_reader() {
        use crate::archive::{AnyArchiveReader, ArchiveFormat};
        use crate::formats::volume::VolumeReader;

        let root = std::env::temp_dir().join(format!(
            "arcmax_freearc_multivol_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let base = root.join("freearc_split.arc");
        let mut rng = 0x1234_5678u32;
        let file1: Vec<u8> = (0..12_000)
            .map(|_| {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (rng >> 24) as u8
            })
            .collect();
        let file2 = b"Multi-volume FreeArc nested file payload! ".repeat(200);

        let paths = {
            let mut w = FreeArcWriter::create_volumes(
                &base,
                4096,
                ArchiveOptions {
                    compression: "lzma:1mb".to_string(),
                    compression_level: 5,
                    encryption: None,
                    password: None,
                },
            )
            .unwrap();
            w.add_dir("sub", 1_700_000_010).unwrap();
            w.add_file_with_time("alpha.bin", &file1, 1_700_000_020)
                .unwrap();
            w.add_file_with_time("sub/beta.txt", &file2, 1_700_000_030)
                .unwrap();
            let vol = w.finish().unwrap();
            vol.finish_volumes().unwrap()
        };

        assert!(paths.len() >= 3, "expected >= 3 volumes, got {}", paths.len());
        assert!(paths[0].ends_with("freearc_split.arc.001"));
        assert!(paths[1].ends_with("freearc_split.arc.002"));
        assert!(paths[2].ends_with("freearc_split.arc.003"));

        // 1. Open directly via FreeArcReader(VolumeReader::open(...))
        let vr = VolumeReader::open(&paths[0]).unwrap();
        let direct_reader = FreeArcReader::new(vr, None).unwrap();
        assert_eq!(direct_reader.directory.files.len(), 3);
        let (verified_count, _) = direct_reader.verify_all().unwrap();
        assert_eq!(verified_count, 2);

        // 2. Open via AnyArchiveReader::open_volumes
        let mut unified = AnyArchiveReader::open_volumes(&paths[0], None).unwrap();
        assert_eq!(unified.format(), ArchiveFormat::FreeArc);
        let out_dir = root.join("extracted");
        assert_eq!(unified.extract_to_dir(&out_dir, |_| {}).unwrap(), 2);
        assert!(out_dir.join("sub").is_dir());
        assert_eq!(std::fs::read(out_dir.join("alpha.bin")).unwrap(), file1);
        assert_eq!(std::fs::read(out_dir.join("sub/beta.txt")).unwrap(), file2);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn freearc_recovery_record_repairs_data_directory_and_damaged_footer() {
        let root = std::env::temp_dir().join(format!(
            "arcmax_freearc_recovery_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let arc_path = root.join("protected.arc");
        let file1: Vec<u8> = (0..70_000)
            .map(|i| ((i * 31 + (i >> 7) * 17 + 5) & 0xFF) as u8)
            .collect();
        let file2 = b"Second protected FreeArc payload line!\n".repeat(300);

        let (dir_start, recovery_start) = {
            let f = File::create(&arc_path).unwrap();
            let mut w = FreeArcWriter::new(
                f,
                ArchiveOptions {
                    compression: "storing".to_string(),
                    compression_level: 0,
                    encryption: None,
                    password: None,
                },
            )
            .unwrap()
            .with_recovery_percent(10);
            w.add_dir("docs", 1_700_000_100).unwrap();
            w.add_file_with_time("payload.bin", &file1, 1_700_000_200)
                .unwrap();
            w.add_file_with_time("docs/notes.txt", &file2, 1_700_000_300)
                .unwrap();
            let mut f = w.finish().unwrap();
            f.flush().unwrap();

            let reader = FreeArcReader::new(File::open(&arc_path).unwrap(), None).unwrap();
            assert!(!reader.footer.recovery.is_empty());
            let dir_cb = reader
                .footer
                .control_blocks
                .iter()
                .find(|b| b.block_type == BlockType::Directory)
                .unwrap();
            let rec_cb = reader
                .footer
                .control_blocks
                .iter()
                .find(|b| b.block_type == BlockType::Recovery)
                .unwrap();
            assert_eq!(rec_cb.compressor, "storing");
            (dir_cb.pos.unwrap(), rec_cb.pos.unwrap())
        };

        let original_bytes = std::fs::read(&arc_path).unwrap();

        // Phase 1: Corrupt a 512-byte sector in data + bytes in Directory area.
        {
            let mut bytes = original_bytes.clone();
            for b in &mut bytes[4096..4096 + 512] {
                *b ^= 0xA5;
            }
            bytes[dir_start as usize + 4] ^= 0xFF;
            bytes[recovery_start as usize - 3] ^= 0x55;
            std::fs::write(&arc_path, &bytes).unwrap();
        }

        // Verify FreeArcReader fails before repair.
        assert!(FreeArcReader::new(File::open(&arc_path).unwrap(), None)
            .and_then(|r| r.verify_all())
            .is_err());

        let report1 = FreeArcReader::repair_file(&arc_path).unwrap();
        assert!(report1.corrupted_shards >= 2);
        assert_eq!(report1.repaired_shards, report1.corrupted_shards);
        assert!(!report1.footer_repaired);
        assert_eq!(std::fs::read(&arc_path).unwrap(), original_bytes);

        // Phase 2: Corrupt Header signature at offset 0 + Data sector + wipe FooterBlock & Footer descriptor at EOF!
        {
            let mut bytes = original_bytes.clone();
            bytes[0..4].copy_from_slice(b"BAD!");
            for b in &mut bytes[16384..16384 + 512] {
                *b ^= 0x3C;
            }
            let eof_wipe_start = bytes.len() - 48;
            for b in &mut bytes[eof_wipe_start..] {
                *b = 0;
            }
            std::fs::write(&arc_path, &bytes).unwrap();
        }

        assert!(FreeArcReader::new(File::open(&arc_path).unwrap(), None).is_err());

        let report2 = crate::archive::repair_archive(&arc_path).unwrap();
        assert!(report2.corrupted_shards >= 2);
        assert_eq!(report2.repaired_shards, report2.corrupted_shards);
        assert!(report2.footer_repaired);

        // Confirm repaired archive opens and extracts exact original files!
        let mut extracted = std::collections::BTreeMap::new();
        let reader = FreeArcReader::new(File::open(&arc_path).unwrap(), None).unwrap();
        reader
            .extract_all_with_callback(|p, is_dir, data| {
                if !is_dir {
                    extracted.insert(p.path, data);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(extracted["payload.bin"], file1);
        assert_eq!(extracted["docs/notes.txt"], file2);

        let _ = std::fs::remove_dir_all(&root);
    }
}

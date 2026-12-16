use crate::codec::filters::{
    AmxfFilter, AmxfOptions, BcjArm64Filter, BcjArm64Options, BcjX86Filter, BcjX86Options,
    DispackFilter, DispackOptions, Filter, GlbFilter, GlbOptions,
};
use crate::codec::traits::Codec;
use crate::codec::{XzCodec, XzOptions};
use crate::core::crypto::{CascadedDecryptor, EncryptionInfo};
use crate::error::{ArcError, Result as ArcResult};
use crate::formats::arcmax::ExtractProgress;
use crate::formats::freearc::block::BlockDescriptor;
use crate::formats::freearc::constants::{BlockType, ARC_SIGNATURE};
use crate::formats::freearc::directory::{DataBlockInfo, DirectoryBlock, FileInfo};
use crate::formats::freearc::footer::FooterBlock;
use crate::formats::freearc::stream::{
    can_stream_pipeline, create_safe_dir, stream_block_to_sink, BlockFileSlice, FileSplitterSink,
    SplitTarget,
};
use crate::formats::freearc::utils::{parse_codec_chain, CodecSpec};
use crate::formats::recovery::{ReedSolomon, RecoveryReport};
use anyhow::{anyhow, bail, Context, Result};
use lzma_rust2::{LZMA2Reader, LZMAReader};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

/// Scan window from the end of a FreeArc file when locating the footer
/// descriptor. FreeArc's default is 4 KiB; scanning 64 KiB also accommodates
/// archives with long comments or trailing recovery descriptors.
const FOOTER_SCAN_MAX: u64 = 65536;

pub struct FreeArcReader<R: Read + Seek> {
    reader: Mutex<R>,
    pub footer: FooterBlock,
    pub directory: DirectoryBlock,
    password: Option<String>,
}

impl<R: Read + Seek> FreeArcReader<R> {
    /// Quickly probe whether `reader` appears to be a FreeArc archive (`ArC\x01`).
    pub fn probe(reader: &mut R) -> bool {
        let Ok(file_size) = reader.seek(SeekFrom::End(0)) else {
            return false;
        };
        if file_size < 16 {
            return false;
        }
        // Check for a valid Footer BlockDescriptor near EOF.
        let found_footer = Self::find_footer_descriptor(reader, file_size).is_ok();
        let _ = reader.seek(SeekFrom::Start(0));
        found_footer
    }

    pub fn new(reader: R, password: Option<String>) -> ArcResult<Self> {
        Self::new_inner(reader, password).map_err(ArcError::from_anyhow)
    }

    fn new_inner(mut reader: R, password: Option<String>) -> Result<Self> {
        let file_size = reader.seek(SeekFrom::End(0))?;

        // 1. Find Footer Descriptor (and set its payload position immediately before it).
        let (footer_desc, _footer_desc_pos) = Self::find_footer_descriptor(&mut reader, file_size)?;

        // 2. Read and decompress Footer Block.
        let footer_block =
            Self::read_control_block(&mut reader, &footer_desc, password.as_deref())
                .context("reading FreeArc footer block")?;

        // 3. Parse Footer.
        // In real FreeArc, control block relative offsets inside the footer are
        // relative to the START of the footer block (`footer_block_pos`), NOT
        // `footer_desc_pos`.
        let footer_block_pos = footer_desc
            .pos
            .ok_or_else(|| anyhow!("Footer block position missing"))?;
        let mut cursor = Cursor::new(footer_block);
        let footer = FooterBlock::read(&mut cursor, footer_block_pos)?;

        // 4. Read and merge all Directory Blocks listed in the Footer.
        let dir_descs: Vec<BlockDescriptor> = footer
            .control_blocks
            .iter()
            .filter(|b| b.block_type == BlockType::Directory)
            .cloned()
            .collect();

        if dir_descs.is_empty() {
            bail!("Directory block not found in FreeArc footer");
        }

        let mut merged = DirectoryBlock {
            data_blocks: Vec::new(),
            directories: Vec::new(),
            files: Vec::new(),
        };

        for dir_desc in &dir_descs {
            let dir_pos = dir_desc
                .pos
                .ok_or_else(|| anyhow!("Directory block position missing"))?;
            let dir_block_data =
                Self::read_control_block(&mut reader, dir_desc, password.as_deref())
                    .context("reading FreeArc directory block")?;
            let mut dir_cursor = Cursor::new(dir_block_data);
            let dir_block = DirectoryBlock::read(&mut dir_cursor, dir_pos)?;

            let block_base = merged.data_blocks.len();
            let dir_base = merged.directories.len();

            merged.data_blocks.extend(dir_block.data_blocks);
            merged.directories.extend(dir_block.directories);
            for mut file in dir_block.files {
                file.dir_index += dir_base;
                if let Some(bi) = file.data_block_index.as_mut() {
                    *bi += block_base;
                }
                merged.files.push(file);
            }
        }

        Ok(FreeArcReader {
            reader: Mutex::new(reader),
            footer,
            directory: merged,
            password,
        })
    }

    /// Return the normalized full archive path for a file entry.
    pub fn file_path(&self, file: &FileInfo) -> String {
        file.full_path(&self.directory.directories)
    }

    fn find_footer_descriptor(reader: &mut R, file_size: u64) -> Result<(BlockDescriptor, u64)> {
        let scan_size = std::cmp::min(file_size, FOOTER_SCAN_MAX);
        reader.seek(SeekFrom::End(-(scan_size as i64)))?;

        let mut buffer = vec![0u8; scan_size as usize];
        reader.read_exact(&mut buffer)?;

        // Search backwards for signature + valid Footer BlockDescriptor (with valid CRC).
        for i in (0..buffer.len().saturating_sub(4)).rev() {
            if buffer[i..i + 4] == ARC_SIGNATURE {
                let pos = (file_size - scan_size) + i as u64;

                reader.seek(SeekFrom::Start(pos))?;
                if let Ok(mut desc) = BlockDescriptor::read(reader) {
                    if desc.block_type == BlockType::Footer {
                        if let Some(payload_pos) = pos.checked_sub(desc.comp_size) {
                            desc.pos = Some(payload_pos);
                            return Ok((desc, pos));
                        }
                    }
                }
            }
        }

        Err(anyhow!("Could not find valid FreeArc footer descriptor"))
    }

    fn read_control_block(
        reader: &mut R,
        desc: &BlockDescriptor,
        password: Option<&str>,
    ) -> Result<Vec<u8>> {
        let pos = desc.pos.ok_or_else(|| anyhow!("Block position missing"))?;

        reader.seek(SeekFrom::Start(pos))?;
        let mut compressed_data = vec![0u8; desc.comp_size as usize];
        reader.read_exact(&mut compressed_data)?;

        let decompressed = Self::decompress_data(
            &desc.compressor,
            &compressed_data,
            desc.orig_size as usize,
            password,
        )?;

        if desc.crc != 0 {
            let actual_crc = crc32fast::hash(&decompressed);
            if actual_crc != desc.crc {
                bail!(
                    "Control block CRC mismatch: expected {:#010x}, got {:#010x}",
                    desc.crc,
                    actual_crc
                );
            }
        }

        Ok(decompressed)
    }

    /// Decompress a single FreeArc data/control block using the full codec chain.
    pub fn decompress_data(
        method: &str,
        data: &[u8],
        orig_size: usize,
        password: Option<&str>,
    ) -> ArcResult<Vec<u8>> {
        Self::decompress_data_inner(method, data, orig_size, password)
            .map_err(ArcError::from_anyhow)
    }

    fn decompress_data_inner(
        method: &str,
        data: &[u8],
        orig_size: usize,
        password: Option<&str>,
    ) -> Result<Vec<u8>> {
        let chain = parse_codec_chain(method);
        let first_encryption = chain
            .iter()
            .position(|spec| is_encryption_codec(&spec.name))
            .unwrap_or(chain.len());
        let (compressors, encryption) = chain.split_at(first_encryption);

        // 1. Decrypt if needed (in reverse order for cascaded ciphers, each with
        // its own salt/code/iv parameters).
        let mut processed_data = data.to_vec();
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
                let enc_info = EncryptionInfo::from_method_string(&enc_str, None)?;
                let decryptor = CascadedDecryptor::new(&enc_info, pwd)?;
                processed_data = decryptor.decrypt(&processed_data)?;
            }
        }

        // 2. Decompress stages in reverse order of encoding.
        // Only the final stage (index 0 in `compressors`) is guaranteed to
        // output `orig_size` bytes; earlier stages may expand/contract.
        for (rev_idx, codec) in compressors.iter().rev().enumerate() {
            let is_final_stage = rev_idx + 1 == compressors.len();
            let stage_expected = if is_final_stage {
                Some(orig_size)
            } else {
                None
            };
            processed_data = decompress_stage(codec, &processed_data, stage_expected, password)?;
        }

        if orig_size > 0 && processed_data.len() != orig_size {
            Err(anyhow!(
                "decompressed {} bytes but block expected {} (method: {})",
                processed_data.len(),
                orig_size,
                method
            ))
        } else {
            Ok(processed_data)
        }
    }

    fn resolve_block_pos(&self, block_info: &DataBlockInfo) -> Result<u64> {
        if let Some(pos) = block_info.abs_pos {
            return Ok(pos);
        }
        let dir_desc = self
            .footer
            .control_blocks
            .iter()
            .find(|b| b.block_type == BlockType::Directory)
            .ok_or_else(|| anyhow!("Directory block descriptor missing"))?;
        let dir_pos = dir_desc
            .pos
            .ok_or_else(|| anyhow!("Directory position missing"))?;
        dir_pos
            .checked_sub(block_info.offset)
            .ok_or_else(|| anyhow!("Invalid block offset calculation"))
    }

    fn read_and_decompress_block(&self, block_idx: usize) -> Result<Vec<u8>> {
        let block_info = self
            .directory
            .data_blocks
            .get(block_idx)
            .ok_or_else(|| anyhow!("Invalid data block index: {block_idx}"))?;

        if block_info.original_size == 0 && block_info.compressed_size == 0 {
            return Ok(Vec::new());
        }

        let block_pos = self.resolve_block_pos(block_info)?;

        let compressed_data = {
            let mut reader = self.reader.lock().unwrap();
            reader.seek(SeekFrom::Start(block_pos))?;
            let mut buf = vec![0u8; block_info.compressed_size as usize];
            reader.read_exact(&mut buf)?;
            buf
        };

        Self::decompress_data(
            &block_info.compressor,
            &compressed_data,
            block_info.original_size as usize,
            self.password.as_deref(),
        )
        .with_context(|| {
            format!(
                "decompressing solid block #{block_idx} (method '{}')",
                block_info.compressor
            )
        })
    }

    pub fn extract_file(&self, file_index: usize) -> ArcResult<Vec<u8>> {
        self.extract_file_inner(file_index)
            .map_err(ArcError::from_anyhow)
    }

    fn extract_file_inner(&self, file_index: usize) -> Result<Vec<u8>> {
        let file_info = self
            .directory
            .files
            .get(file_index)
            .ok_or_else(|| anyhow!("Invalid file index"))?;

        if file_info.is_dir || file_info.size == 0 {
            return Ok(Vec::new());
        }

        let block_idx = file_info
            .data_block_index
            .ok_or_else(|| anyhow!("File has no data block"))?;

        let decompressed = self.read_and_decompress_block(block_idx)?;

        let start = file_info.offset_in_block as usize;
        let end = start + file_info.size as usize;

        if end > decompressed.len() {
            return Err(anyhow!("File data outside of decompressed block bounds"));
        }

        let slice = decompressed[start..end].to_vec();
        if file_info.crc != 0 {
            let actual = crc32fast::hash(&slice);
            if actual != file_info.crc {
                bail!(
                    "CRC-32 mismatch for '{}': expected {:#010x}, got {:#010x}",
                    self.file_path(file_info),
                    file_info.crc,
                    actual
                );
            }
        }

        Ok(slice)
    }

    /// Extract every file in the archive, decompressing each solid block only
    /// ONCE (instead of once per file) and invoking `on_file` for each file.
    pub fn extract_all_with_callback<F>(&self, mut on_file: F) -> ArcResult<()>
    where
        F: FnMut(ExtractProgress, bool, Vec<u8>) -> ArcResult<()>,
    {
        self.extract_all_with_callback_inner(|p, is_dir, data| {
            on_file(p, is_dir, data).map_err(anyhow::Error::from)
        })
        .map_err(ArcError::from_anyhow)
    }

    fn extract_all_with_callback_inner<F>(&self, mut on_file: F) -> Result<()>
    where
        F: FnMut(ExtractProgress, bool, Vec<u8>) -> Result<()>,
    {
        let total_files = self.directory.files.len();
        let total_bytes: u64 = self
            .directory
            .files
            .iter()
            .filter(|f| !f.is_dir)
            .map(|f| f.size)
            .sum();
        let total_blocks = self.directory.data_blocks.len() as u32;

        // Group file indices by solid block so each block is decompressed once.
        let mut dirs: Vec<usize> = Vec::new();
        let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut empty_files: Vec<usize> = Vec::new();

        for (i, file) in self.directory.files.iter().enumerate() {
            if file.is_dir {
                dirs.push(i);
            } else if file.size == 0 {
                empty_files.push(i);
            } else if let Some(bidx) = file.data_block_index {
                by_block.entry(bidx).or_default().push(i);
            } else {
                empty_files.push(i);
            }
        }

        let mut file_index = 0usize;
        let mut bytes_done = 0u64;

        // Emit directories first.
        for idx in dirs {
            let file = &self.directory.files[idx];
            let path = self.file_path(file);
            let progress = ExtractProgress {
                file_index,
                total_files,
                path,
                file_bytes: 0,
                total_bytes_done: bytes_done,
                total_bytes,
                block_id: 0,
                total_blocks,
            };
            on_file(progress, true, Vec::new())?;
            file_index += 1;
        }

        // Emit zero-byte files.
        for idx in empty_files {
            let file = &self.directory.files[idx];
            let path = self.file_path(file);
            let progress = ExtractProgress {
                file_index,
                total_files,
                path,
                file_bytes: 0,
                total_bytes_done: bytes_done,
                total_bytes,
                block_id: 0,
                total_blocks,
            };
            on_file(progress, false, Vec::new())?;
            file_index += 1;
        }

        // Process each solid block once.
        for (block_idx, file_indices) in by_block {
            let decompressed = self.read_and_decompress_block(block_idx)?;
            for idx in file_indices {
                let file = &self.directory.files[idx];
                let path = self.file_path(file);
                let start = file.offset_in_block as usize;
                let end = start + file.size as usize;
                if end > decompressed.len() {
                    bail!(
                        "File '{path}' extent ({start}..{end}) exceeds decompressed block size ({})",
                        decompressed.len()
                    );
                }
                let data = decompressed[start..end].to_vec();
                if file.crc != 0 {
                    let actual = crc32fast::hash(&data);
                    if actual != file.crc {
                        bail!(
                            "CRC-32 mismatch for '{path}': expected {:#010x}, got {:#010x}",
                            file.crc,
                            actual
                        );
                    }
                }
                bytes_done += file.size;
                let progress = ExtractProgress {
                    file_index,
                    total_files,
                    path,
                    file_bytes: file.size,
                    total_bytes_done: bytes_done,
                    total_bytes,
                    block_id: block_idx as u32,
                    total_blocks,
                };
                on_file(progress, false, data)?;
                file_index += 1;
            }
        }

        Ok(())
    }

    /// Stream-extract every file directly to `dest_dir` (or verify-only when
    /// `dest_dir` is `None`), decompressing each solid block once and using
    /// constant-memory streaming pipelines for large blocks (like multi-GB
    /// `rep+exe+delta+lzma+aes` solid blocks).
    pub fn process_all_streaming<F>(
        &self,
        dest_dir: Option<&Path>,
        on_progress: F,
    ) -> ArcResult<(usize, u64)>
    where
        F: FnMut(ExtractProgress),
    {
        self.process_all_streaming_inner(dest_dir, on_progress)
            .map_err(ArcError::from_anyhow)
    }

    fn process_all_streaming_inner<F>(
        &self,
        dest_dir: Option<&Path>,
        mut on_progress: F,
    ) -> Result<(usize, u64)>
    where
        F: FnMut(ExtractProgress),
    {
        let total_files = self.directory.files.len();
        let total_bytes: u64 = self
            .directory
            .files
            .iter()
            .filter(|f| !f.is_dir)
            .map(|f| f.size)
            .sum();
        let total_blocks = self.directory.data_blocks.len() as u32;

        let mut dirs: Vec<usize> = Vec::new();
        let mut by_block: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut empty_files: Vec<usize> = Vec::new();

        for (i, file) in self.directory.files.iter().enumerate() {
            if file.is_dir {
                dirs.push(i);
            } else if file.size == 0 {
                empty_files.push(i);
            } else if let Some(bidx) = file.data_block_index {
                by_block.entry(bidx).or_default().push(i);
            } else {
                empty_files.push(i);
            }
        }

        let mut file_index = 0usize;
        let mut bytes_done = 0u64;
        let mut files_processed = 0usize;

        // 1. Directories.
        for idx in dirs {
            let file = &self.directory.files[idx];
            let path = self.file_path(file);
            if let Some(dir) = dest_dir {
                create_safe_dir(dir, &path)?;
            }
            on_progress(ExtractProgress {
                file_index,
                total_files,
                path,
                file_bytes: 0,
                total_bytes_done: bytes_done,
                total_bytes,
                block_id: 0,
                total_blocks,
            });
            file_index += 1;
        }

        // 2. Zero-byte files.
        for idx in empty_files {
            let file = &self.directory.files[idx];
            let path = self.file_path(file);
            if let Some(dir) = dest_dir {
                let safe_rel = sanitize_relative_path(&path)?;
                let full_path = dir.join(safe_rel);
                if let Some(parent) = full_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&full_path, &[])?;
            }
            files_processed += 1;
            on_progress(ExtractProgress {
                file_index,
                total_files,
                path,
                file_bytes: 0,
                total_bytes_done: bytes_done,
                total_bytes,
                block_id: 0,
                total_blocks,
            });
            file_index += 1;
        }

        // 3. Solid blocks — stream when supported, else whole-block decode into sink.
        for (block_idx, file_indices) in by_block {
            let block_info = self
                .directory
                .data_blocks
                .get(block_idx)
                .ok_or_else(|| anyhow!("Invalid data block index: {block_idx}"))?;

            let slices: Vec<BlockFileSlice> = file_indices
                .iter()
                .map(|&idx| {
                    let f = &self.directory.files[idx];
                    BlockFileSlice {
                        path: self.file_path(f),
                        offset_in_block: f.offset_in_block,
                        size: f.size,
                        crc: f.crc,
                    }
                })
                .collect();
            let block_file_count = slices.len();

            let target = match dest_dir {
                Some(d) => SplitTarget::ExtractToDir(d.to_path_buf()),
                None => SplitTarget::VerifyOnly,
            };

            let mut sink = FileSplitterSink::new(
                slices,
                target,
                file_index,
                total_files,
                bytes_done,
                total_bytes,
                block_idx as u32,
                total_blocks,
                &mut on_progress,
            );

            let chain = parse_codec_chain(&block_info.compressor);
            let first_encryption = chain
                .iter()
                .position(|spec| is_encryption_codec(&spec.name))
                .unwrap_or(chain.len());
            let (compressors, encryption) = chain.split_at(first_encryption);

            if can_stream_pipeline(compressors, encryption) {
                let block_pos = self.resolve_block_pos(block_info)?;
                let mut reader_guard = self.reader.lock().unwrap();
                reader_guard.seek(SeekFrom::Start(block_pos))?;
                let bounded = (&mut *reader_guard).take(block_info.compressed_size);
                stream_block_to_sink(
                    bounded,
                    compressors,
                    encryption,
                    self.password.as_deref(),
                    &mut sink,
                )
                .with_context(|| {
                    format!(
                        "streaming solid block #{block_idx} (method '{}')",
                        block_info.compressor
                    )
                })?;
                if block_info.original_size > 0
                    && sink.total_written_bytes() != block_info.original_size
                {
                    bail!(
                        "Solid block #{block_idx} decompressed {} bytes, expected {}",
                        sink.total_written_bytes(),
                        block_info.original_size
                    );
                }
            } else {
                let decompressed = self.read_and_decompress_block(block_idx)?;
                sink.write_all(&decompressed)?;
                sink.flush()?;
            }

            sink.finish()?;
            let (new_idx, new_bytes) = sink.stats();
            file_index = new_idx;
            bytes_done = new_bytes;
            files_processed += block_file_count;
        }

        Ok((files_processed, bytes_done))
    }

    /// Verify every solid block and file CRC-32 without writing to disk.
    pub fn verify_all(&self) -> ArcResult<(usize, u64)> {
        self.process_all_streaming(None, |_| {})
    }
}

impl FreeArcReader<std::fs::File> {
    /// Locate the `BlockType::Recovery` (`FRCR`) recovery block (via
    /// `FooterBlock` or EOF backward scan if `FooterBlock` is damaged), verify
    /// per-shard CRC-32s, repair corrupted data, header, directory, or
    /// descriptor bytes in place using Reed-Solomon reconstruction, and
    /// re-verify the repaired archive.
    pub fn repair_file(path: &Path) -> ArcResult<RecoveryReport> {
        Self::repair_file_inner(path).map_err(ArcError::from_anyhow)
    }

    fn repair_file_inner(path: &Path) -> Result<RecoveryReport> {
        let (report, hdr) = {
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("opening '{}' for FreeArc repair", path.display()))?;
            let (report, hdr, new_eof) = repair_freearc_stream(&mut file)?;
            if let Some(target_len) = new_eof {
                let cur_len = file.seek(SeekFrom::End(0))?;
                if target_len < cur_len {
                    file.set_len(target_len)?;
                }
            }
            file.flush()?;
            (report, hdr)
        };

        // Re-verify the repaired archive from scratch.
        let mut check_file = std::fs::File::open(path)?;
        if hdr.control_encrypted() {
            if !FreeArcReader::probe(&mut check_file) {
                bail!("Repaired encrypted FreeArc archive failed footer descriptor probe");
            }
        } else {
            let reader = FreeArcReader::new(check_file, None)
                .context("re-opening repaired FreeArc archive")?;
            reader
                .verify_all()
                .context("verifying repaired FreeArc archive")?;
        }

        Ok(report)
    }
}

// ---------------------------------------------------------------------------
// FreeArc Recovery Record (`BlockType::Recovery`) format & RS repair
// ---------------------------------------------------------------------------

pub(crate) const FREEARC_REC_MAGIC: &[u8; 4] = b"FRCR";
pub(crate) const FREEARC_REC_TRAILER_MAGIC: &[u8; 4] = b"FRCT";
pub(crate) const FREEARC_REC_VERSION: u8 = 1;
pub(crate) const FREEARC_REC_HEADER_SIZE: usize = 56;
pub(crate) const FREEARC_REC_TRAILER_SIZE: usize = 24;
pub(crate) const FREEARC_REC_FLAG_HAS_HEADER: u16 = 0b0001;
pub(crate) const FREEARC_REC_FLAG_CONTROL_ENCRYPTED: u16 = 0b0010;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FreeArcRecoveryHeader {
    pub version: u8,
    pub recovery_percent: u8,
    pub flags: u16,
    pub protected_len: u64,
    pub dir_start_pos: u64,
    pub dir_desc_pos: u64,
    pub shard_size: u32,
    pub data_shards: u32,
    pub parity_shards: u32,
    pub num_stripes: u32,
    pub total_data_shards: u32,
}

impl FreeArcRecoveryHeader {
    pub(crate) fn serialize(&self) -> [u8; FREEARC_REC_HEADER_SIZE] {
        let mut buf = [0u8; FREEARC_REC_HEADER_SIZE];
        buf[0..4].copy_from_slice(FREEARC_REC_MAGIC);
        buf[4] = self.version;
        buf[5] = self.recovery_percent;
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.protected_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.dir_start_pos.to_le_bytes());
        buf[24..32].copy_from_slice(&self.dir_desc_pos.to_le_bytes());
        buf[32..36].copy_from_slice(&self.shard_size.to_le_bytes());
        buf[36..40].copy_from_slice(&self.data_shards.to_le_bytes());
        buf[40..44].copy_from_slice(&self.parity_shards.to_le_bytes());
        buf[44..48].copy_from_slice(&self.num_stripes.to_le_bytes());
        buf[48..52].copy_from_slice(&self.total_data_shards.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..52]);
        buf[52..56].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub(crate) fn deserialize(buf: &[u8; FREEARC_REC_HEADER_SIZE]) -> Result<Self> {
        if &buf[0..4] != FREEARC_REC_MAGIC {
            bail!("Invalid FreeArc recovery header magic");
        }
        let expected_crc = u32::from_le_bytes(buf[52..56].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..52]);
        if actual_crc != expected_crc {
            bail!(
                "FreeArc recovery header CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            );
        }
        let version = buf[4];
        if version != FREEARC_REC_VERSION {
            bail!("Unsupported FreeArc recovery version: {version}");
        }
        let recovery_percent = buf[5];
        let flags = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        let protected_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let dir_start_pos = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let dir_desc_pos = u64::from_le_bytes(buf[24..32].try_into().unwrap());
        let shard_size = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        let data_shards = u32::from_le_bytes(buf[36..40].try_into().unwrap());
        let parity_shards = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        let num_stripes = u32::from_le_bytes(buf[44..48].try_into().unwrap());
        let total_data_shards = u32::from_le_bytes(buf[48..52].try_into().unwrap());

        if shard_size == 0
            || data_shards == 0
            || parity_shards == 0
            || num_stripes == 0
            || total_data_shards == 0
            || (data_shards as usize) + (parity_shards as usize) > 255
            || dir_start_pos > dir_desc_pos
            || dir_desc_pos >= protected_len
        {
            bail!("Invalid FreeArc recovery layout geometry");
        }

        let max_data_shards = protected_len.div_ceil(shard_size as u64);
        let stripe_capacity = (num_stripes as u64).checked_mul(data_shards as u64);
        if (total_data_shards as u64) > max_data_shards
            || stripe_capacity.is_none_or(|cap| (total_data_shards as u64) > cap)
        {
            bail!("Invalid FreeArc recovery shard count");
        }

        let hdr = Self {
            version,
            recovery_percent,
            flags,
            protected_len,
            dir_start_pos,
            dir_desc_pos,
            shard_size,
            data_shards,
            parity_shards,
            num_stripes,
            total_data_shards,
        };
        if hdr
            .checked_crc_table_bytes_len()
            .and_then(|len| len.checked_add(4))
            .is_none()
            || hdr.checked_total_payload_len().is_none()
            || hdr.checked_trailer_offset(protected_len).is_none()
        {
            bail!("FreeArc recovery layout geometry overflow");
        }
        Ok(hdr)
    }

    pub(crate) fn has_header_desc(&self) -> bool {
        (self.flags & FREEARC_REC_FLAG_HAS_HEADER) != 0
    }

    pub(crate) fn control_encrypted(&self) -> bool {
        (self.flags & FREEARC_REC_FLAG_CONTROL_ENCRYPTED) != 0
    }

    pub(crate) fn checked_total_parity_shards(&self) -> Option<usize> {
        (self.num_stripes as usize).checked_mul(self.parity_shards as usize)
    }

    pub(crate) fn checked_crc_table_bytes_len(&self) -> Option<usize> {
        let total_parity = self.checked_total_parity_shards()?;
        (self.total_data_shards as usize)
            .checked_add(total_parity)?
            .checked_mul(4)
    }

    pub(crate) fn crc_table_bytes_len(&self) -> usize {
        self.checked_crc_table_bytes_len()
            .expect("FreeArc recovery CRC table size overflow")
    }

    pub(crate) fn checked_parity_offset(&self, recovery_start: u64) -> Option<u64> {
        let crc_len = self.checked_crc_table_bytes_len()? as u64;
        recovery_start
            .checked_add(FREEARC_REC_HEADER_SIZE as u64)?
            .checked_add(crc_len)?
            .checked_add(4)
    }

    pub(crate) fn parity_bytes_len(&self) -> Option<u64> {
        let total_parity = u64::try_from(self.checked_total_parity_shards()?).ok()?;
        total_parity.checked_mul(self.shard_size as u64)
    }

    pub(crate) fn checked_trailer_offset(&self, recovery_start: u64) -> Option<u64> {
        self.checked_parity_offset(recovery_start)?
            .checked_add(self.parity_bytes_len()?)
    }

    pub(crate) fn checked_total_payload_len(&self) -> Option<u64> {
        let crc_len = self.checked_crc_table_bytes_len()? as u64;
        (FREEARC_REC_HEADER_SIZE as u64)
            .checked_add(crc_len)?
            .checked_add(4)?
            .checked_add(self.parity_bytes_len()?)?
            .checked_add(FREEARC_REC_TRAILER_SIZE as u64)
    }

    pub(crate) fn total_payload_len(&self) -> u64 {
        self.checked_total_payload_len()
            .expect("FreeArc recovery payload length overflow")
    }
}

pub(crate) struct FreeArcRecoveryLayout {
    pub header: FreeArcRecoveryHeader,
}

impl FreeArcRecoveryLayout {
    pub(crate) fn compute(
        protected_len: u64,
        dir_start_pos: u64,
        dir_desc_pos: u64,
        has_header_desc: bool,
        control_encrypted: bool,
        recovery_percent: u8,
    ) -> Result<Self> {
        let pct = recovery_percent.clamp(1, 100);
        let max_k = ((254usize * 100) / (100 + pct as usize)).clamp(1, 223);
        let shard_size: usize = if protected_len <= 64 * 1024 {
            let target_k = max_k.min(32).max(1);
            ((protected_len as usize + target_k - 1) / target_k).max(1)
        } else {
            let mut s = 4096usize;
            while (protected_len + s as u64 - 1) / s as u64 > 65536 {
                s *= 2;
            }
            s
        };
        let total_data_shards =
            (((protected_len + shard_size as u64 - 1) / shard_size as u64) as usize).max(1);
        let num_stripes = (total_data_shards + max_k - 1) / max_k;
        let data_shards = (total_data_shards + num_stripes - 1) / num_stripes;
        let parity_shards = ((data_shards * pct as usize + 99) / 100).max(1);

        let shard_size_u32 =
            u32::try_from(shard_size).map_err(|_| anyhow!("Recovery shard size overflow"))?;
        let total_data_shards_u32 = u32::try_from(total_data_shards)
            .map_err(|_| anyhow!("Recovery shard count overflow"))?;

        let mut flags = 0u16;
        if has_header_desc {
            flags |= FREEARC_REC_FLAG_HAS_HEADER;
        }
        if control_encrypted {
            flags |= FREEARC_REC_FLAG_CONTROL_ENCRYPTED;
        }

        Ok(Self {
            header: FreeArcRecoveryHeader {
                version: FREEARC_REC_VERSION,
                recovery_percent: pct,
                flags,
                protected_len,
                dir_start_pos,
                dir_desc_pos,
                shard_size: shard_size_u32,
                data_shards: data_shards as u32,
                parity_shards: parity_shards as u32,
                num_stripes: num_stripes as u32,
                total_data_shards: total_data_shards_u32,
            },
        })
    }
}

pub(crate) fn serialize_freearc_rec_trailer(
    recovery_start: u64,
    payload_len: u64,
) -> [u8; FREEARC_REC_TRAILER_SIZE] {
    let mut buf = [0u8; FREEARC_REC_TRAILER_SIZE];
    buf[0..4].copy_from_slice(FREEARC_REC_TRAILER_MAGIC);
    buf[4..12].copy_from_slice(&recovery_start.to_le_bytes());
    buf[12..20].copy_from_slice(&payload_len.to_le_bytes());
    let crc = crc32fast::hash(&buf[0..20]);
    buf[20..24].copy_from_slice(&crc.to_le_bytes());
    buf
}

pub(crate) fn parse_freearc_rec_trailer(buf: &[u8; FREEARC_REC_TRAILER_SIZE]) -> Option<(u64, u64)> {
    if &buf[0..4] != FREEARC_REC_TRAILER_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(buf[20..24].try_into().unwrap());
    if crc32fast::hash(&buf[0..20]) != expected_crc {
        return None;
    }
    let recovery_start = u64::from_le_bytes(buf[4..12].try_into().unwrap());
    let payload_len = u64::from_le_bytes(buf[12..20].try_into().unwrap());
    Some((recovery_start, payload_len))
}

pub(crate) fn read_padded_freearc_shard_into<R: Read + Seek>(
    stream: &mut R,
    global_shard_idx: usize,
    protected_len: u64,
    buf: &mut [u8],
) -> Result<()> {
    let shard_size = buf.len();
    let start = (global_shard_idx as u64)
        .checked_mul(shard_size as u64)
        .ok_or_else(|| anyhow!("FreeArc recovery shard offset overflow"))?;
    if let Some(rem) = protected_len.checked_sub(start) {
        if rem > 0 {
            let avail = rem.min(shard_size as u64) as usize;
            stream.seek(SeekFrom::Start(start))?;
            stream.read_exact(&mut buf[..avail])?;
            if avail < shard_size {
                buf[avail..].fill(0);
            }
            return Ok(());
        }
    }
    buf.fill(0);
    Ok(())
}

pub(crate) fn read_padded_freearc_shard<R: Read + Seek>(
    stream: &mut R,
    global_shard_idx: usize,
    shard_size: usize,
    protected_len: u64,
) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; shard_size];
    read_padded_freearc_shard_into(stream, global_shard_idx, protected_len, &mut buf)?;
    Ok(buf)
}

fn is_encrypted_method(method: &str) -> bool {
    parse_codec_chain(method)
        .iter()
        .any(|spec| is_encryption_codec(&spec.name))
}

fn try_read_freearc_recovery_header<S: Read + Seek>(
    stream: &mut S,
    recovery_start: u64,
    expected_payload_len: Option<u64>,
    file_len: u64,
) -> Option<FreeArcRecoveryHeader> {
    if recovery_start.checked_add(FREEARC_REC_HEADER_SIZE as u64)? > file_len {
        return None;
    }
    stream.seek(SeekFrom::Start(recovery_start)).ok()?;
    let mut buf = [0u8; FREEARC_REC_HEADER_SIZE];
    stream.read_exact(&mut buf).ok()?;
    let hdr = FreeArcRecoveryHeader::deserialize(&buf).ok()?;
    if hdr.protected_len != recovery_start {
        return None;
    }
    let payload_len = hdr.checked_total_payload_len()?;
    if let Some(exp) = expected_payload_len {
        if payload_len != exp {
            return None;
        }
    }
    if recovery_start.checked_add(payload_len)? > file_len {
        return None;
    }
    Some(hdr)
}

fn locate_freearc_recovery<S: Read + Seek>(
    stream: &mut S,
    file_len: u64,
) -> Result<(u64, FreeArcRecoveryHeader)> {
    // 1. Fast path via Footer BlockDescriptor -> FooterBlock -> BlockType::Recovery.
    if let Ok((footer_desc, _)) = FreeArcReader::<S>::find_footer_descriptor(stream, file_len) {
        if !is_encrypted_method(&footer_desc.compressor) {
            if let Ok(footer_bytes) =
                FreeArcReader::<S>::read_control_block(stream, &footer_desc, None)
            {
                if let Some(footer_pos) = footer_desc.pos {
                    if let Ok(footer) =
                        FooterBlock::read(&mut Cursor::new(footer_bytes), footer_pos)
                    {
                        for cb in &footer.control_blocks {
                            if cb.block_type == BlockType::Recovery {
                                if let Some(rec_start) = cb.pos {
                                    if let Some(hdr) = try_read_freearc_recovery_header(
                                        stream,
                                        rec_start,
                                        Some(cb.comp_size),
                                        file_len,
                                    ) {
                                        return Ok((rec_start, hdr));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Backward scan from EOF for FRCT trailer, BlockType::Recovery descriptor, or FRCR header.
    const SCAN_CHUNK: usize = 64 * 1024;
    let mut end = file_len;
    while end >= FREEARC_REC_TRAILER_SIZE as u64 {
        let start = end.saturating_sub(SCAN_CHUNK as u64);
        let read_len = (end - start) as usize;
        stream.seek(SeekFrom::Start(start))?;
        let mut window = vec![0u8; read_len];
        stream.read_exact(&mut window)?;

        // 2a. Checksummed FRCT trailer.
        if window.len() >= FREEARC_REC_TRAILER_SIZE {
            for rel in (0..=window.len() - FREEARC_REC_TRAILER_SIZE).rev() {
                if &window[rel..rel + 4] == FREEARC_REC_TRAILER_MAGIC {
                    let t_buf: &[u8; FREEARC_REC_TRAILER_SIZE] = window
                        [rel..rel + FREEARC_REC_TRAILER_SIZE]
                        .try_into()
                        .unwrap();
                    if let Some((rec_start, payload_len)) = parse_freearc_rec_trailer(t_buf) {
                        if let Some(hdr) = try_read_freearc_recovery_header(
                            stream,
                            rec_start,
                            Some(payload_len),
                            file_len,
                        ) {
                            return Ok((rec_start, hdr));
                        }
                    }
                }
            }
        }

        // 2b. BlockType::Recovery BlockDescriptor.
        if window.len() >= 16 {
            for rel in (0..=window.len() - 4).rev() {
                if window[rel..rel + 4] == ARC_SIGNATURE {
                    let pos = start + rel as u64;
                    if stream.seek(SeekFrom::Start(pos)).is_ok() {
                        if let Ok(desc) = BlockDescriptor::read(stream) {
                            if desc.block_type == BlockType::Recovery {
                                if let Some(rec_start) = pos.checked_sub(desc.comp_size) {
                                    if let Some(hdr) = try_read_freearc_recovery_header(
                                        stream,
                                        rec_start,
                                        Some(desc.comp_size),
                                        file_len,
                                    ) {
                                        return Ok((rec_start, hdr));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2c. Direct FRCR header scan.
        if window.len() >= FREEARC_REC_HEADER_SIZE {
            for rel in (0..=window.len() - FREEARC_REC_HEADER_SIZE).rev() {
                if &window[rel..rel + 4] == FREEARC_REC_MAGIC {
                    let candidate = start + rel as u64;
                    if let Some(hdr) =
                        try_read_freearc_recovery_header(stream, candidate, None, file_len)
                    {
                        return Ok((candidate, hdr));
                    }
                }
            }
        }

        if start == 0 {
            break;
        }
        end = start + FREEARC_REC_HEADER_SIZE as u64;
    }

    bail!("No valid FreeArc recovery record (BlockType::Recovery) found in archive")
}

pub(crate) fn repair_freearc_stream<S: Read + Write + Seek>(
    stream: &mut S,
) -> Result<(RecoveryReport, FreeArcRecoveryHeader, Option<u64>)> {
    let file_len = stream.seek(SeekFrom::End(0))?;
    let (recovery_start, hdr) = locate_freearc_recovery(stream, file_len)?;

    let shard_size = hdr.shard_size as usize;
    let k = hdr.data_shards as usize;
    let m = hdr.parity_shards as usize;
    let num_stripes = hdr.num_stripes as usize;
    let total_data_shards = hdr.total_data_shards as usize;
    if shard_size == 0
        || (hdr.total_data_shards as u64) > hdr.protected_len.div_ceil(hdr.shard_size as u64)
        || (num_stripes as u64)
            .checked_mul(k as u64)
            .is_none_or(|cap| (hdr.total_data_shards as u64) > cap)
    {
        bail!("Invalid FreeArc recovery shard count");
    }
    let total_parity_shards = hdr
        .checked_total_parity_shards()
        .ok_or_else(|| anyhow!("FreeArc recovery parity shard count overflow"))?;

    // 1. Read & verify per-shard CRC-32 table.
    let crc_table_pos = recovery_start
        .checked_add(FREEARC_REC_HEADER_SIZE as u64)
        .ok_or_else(|| anyhow!("FreeArc recovery CRC table offset overflow"))?;
    let crc_table_bytes_len = hdr
        .checked_crc_table_bytes_len()
        .ok_or_else(|| anyhow!("FreeArc recovery CRC table size overflow"))?;
    let crc_raw_len = crc_table_bytes_len
        .checked_add(4)
        .ok_or_else(|| anyhow!("FreeArc recovery CRC table size overflow"))?;
    stream.seek(SeekFrom::Start(crc_table_pos))?;
    let mut crc_raw = vec![0u8; crc_raw_len];
    stream.read_exact(&mut crc_raw)?;

    let expected_table_crc = u32::from_le_bytes(
        crc_raw[crc_table_bytes_len..crc_table_bytes_len + 4]
            .try_into()
            .unwrap(),
    );
    let actual_table_crc = crc32fast::hash(&crc_raw[..crc_table_bytes_len]);
    if actual_table_crc != expected_table_crc {
        bail!(
            "FreeArc recovery CRC table mismatch: expected {expected_table_crc:#010x}, got {actual_table_crc:#010x}"
        );
    }

    let mut data_crcs = Vec::with_capacity(total_data_shards);
    for i in 0..total_data_shards {
        let off = i * 4;
        data_crcs.push(u32::from_le_bytes(crc_raw[off..off + 4].try_into().unwrap()));
    }
    let mut parity_crcs = Vec::with_capacity(total_parity_shards);
    for i in 0..total_parity_shards {
        let off = (total_data_shards + i) * 4;
        parity_crcs.push(u32::from_le_bytes(crc_raw[off..off + 4].try_into().unwrap()));
    }

    // 2. Verify and reconstruct every RS stripe over [0 .. recovery_start].
    let rs = ReedSolomon::new(k, m).map_err(|e| anyhow!("{e}"))?;
    let parity_base = hdr
        .checked_parity_offset(recovery_start)
        .ok_or_else(|| anyhow!("FreeArc recovery parity offset overflow"))?;
    let mut report = RecoveryReport::default();

    for st in 0..num_stripes {
        let mut stripe_shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m);
        let mut damaged_data = Vec::new();
        let mut damaged_parity = Vec::new();

        for j in 0..k {
            let global_idx = j * num_stripes + st;
            if global_idx < total_data_shards {
                report.shards_checked += 1;
                let buf = read_padded_freearc_shard(
                    stream,
                    global_idx,
                    shard_size,
                    hdr.protected_len,
                )?;
                if crc32fast::hash(&buf) == data_crcs[global_idx] {
                    stripe_shards.push(Some(buf));
                } else {
                    report.corrupted_shards += 1;
                    damaged_data.push((j, global_idx));
                    stripe_shards.push(None);
                }
            } else {
                stripe_shards.push(Some(vec![0u8; shard_size]));
            }
        }

        for p in 0..m {
            report.shards_checked += 1;
            let p_idx = st * m + p;
            let p_off = parity_base
                .checked_add(
                    (p_idx as u64)
                        .checked_mul(shard_size as u64)
                        .ok_or_else(|| anyhow!("FreeArc recovery parity offset overflow"))?,
                )
                .ok_or_else(|| anyhow!("FreeArc recovery parity offset overflow"))?;
            let mut buf = vec![0u8; shard_size];
            stream.seek(SeekFrom::Start(p_off))?;
            stream.read_exact(&mut buf)?;
            if crc32fast::hash(&buf) == parity_crcs[p_idx] {
                stripe_shards.push(Some(buf));
            } else {
                report.corrupted_shards += 1;
                damaged_parity.push((p, p_idx, p_off));
                stripe_shards.push(None);
            }
        }

        if damaged_data.is_empty() && damaged_parity.is_empty() {
            continue;
        }

        rs.reconstruct(&mut stripe_shards)
            .map_err(|e| anyhow!("{e}"))?;

        for (j, global_idx) in damaged_data {
            let repaired = stripe_shards[j].as_deref().unwrap();
            let start = (global_idx as u64)
                .checked_mul(shard_size as u64)
                .ok_or_else(|| anyhow!("FreeArc recovery shard offset overflow"))?;
            let rem = hdr
                .protected_len
                .checked_sub(start)
                .ok_or_else(|| anyhow!("FreeArc recovery shard offset exceeds protected_len"))?;
            let write_len = rem.min(shard_size as u64) as usize;
            stream.seek(SeekFrom::Start(start))?;
            stream.write_all(&repaired[..write_len])?;
            report.repaired_shards += 1;
            report.bytes_repaired += write_len as u64;
        }

        for (p, _p_idx, p_off) in damaged_parity {
            let repaired = stripe_shards[k + p].as_deref().unwrap();
            stream.seek(SeekFrom::Start(p_off))?;
            stream.write_all(repaired)?;
            report.repaired_shards += 1;
            report.bytes_repaired += shard_size as u64;
        }
    }

    // 3. Verify/repair the FRCT backup trailer and Recovery BlockDescriptor.
    let payload_len = hdr
        .checked_total_payload_len()
        .ok_or_else(|| anyhow!("FreeArc recovery payload length overflow"))?;
    let expected_trailer = serialize_freearc_rec_trailer(recovery_start, payload_len);
    let trailer_pos = hdr
        .checked_trailer_offset(recovery_start)
        .ok_or_else(|| anyhow!("FreeArc recovery trailer offset overflow"))?;
    let mut actual_trailer = [0u8; FREEARC_REC_TRAILER_SIZE];
    stream.seek(SeekFrom::Start(trailer_pos))?;
    stream.read_exact(&mut actual_trailer)?;
    if actual_trailer != expected_trailer {
        stream.seek(SeekFrom::Start(trailer_pos))?;
        stream.write_all(&expected_trailer)?;
        report.bytes_repaired += FREEARC_REC_TRAILER_SIZE as u64;
    }

    // Hash the verified/repaired recovery payload in chunks.
    stream.seek(SeekFrom::Start(recovery_start))?;
    let mut payload_hasher = crc32fast::Hasher::new();
    let mut rem = payload_len;
    let mut chunk = [0u8; 65536];
    while rem > 0 {
        let to_read = (rem as usize).min(chunk.len());
        stream.read_exact(&mut chunk[..to_read])?;
        payload_hasher.update(&chunk[..to_read]);
        rem -= to_read as u64;
    }
    let recovery_crc = payload_hasher.finalize();

    let rec_desc = BlockDescriptor {
        block_type: BlockType::Recovery,
        compressor: "storing".to_string(),
        orig_size: payload_len,
        comp_size: payload_len,
        crc: recovery_crc,
        pos: Some(recovery_start),
    };
    let mut expected_rec_desc_bytes = Vec::new();
    rec_desc.write(&mut expected_rec_desc_bytes)?;

    let recovery_desc_pos = recovery_start
        .checked_add(payload_len)
        .ok_or_else(|| anyhow!("FreeArc recovery descriptor offset overflow"))?;
    let rec_desc_intact = if recovery_desc_pos
        .checked_add(expected_rec_desc_bytes.len() as u64)
        .is_some_and(|end| end <= file_len)
    {
        let mut actual_rec_desc_bytes = vec![0u8; expected_rec_desc_bytes.len()];
        stream.seek(SeekFrom::Start(recovery_desc_pos))?;
        stream.read_exact(&mut actual_rec_desc_bytes)?;
        actual_rec_desc_bytes == expected_rec_desc_bytes
    } else {
        false
    };
    if !rec_desc_intact {
        stream.seek(SeekFrom::Start(recovery_desc_pos))?;
        stream.write_all(&expected_rec_desc_bytes)?;
        report.bytes_repaired += expected_rec_desc_bytes.len() as u64;
    }

    // 4. Verify/reconstruct FooterBlock + Footer BlockDescriptor if damaged.
    let footer_start_pos = recovery_desc_pos + expected_rec_desc_bytes.len() as u64;
    let cur_file_len = stream.seek(SeekFrom::End(0))?;
    let mut footer_intact = false;
    if let Ok((footer_desc, _)) = FreeArcReader::<S>::find_footer_descriptor(stream, cur_file_len) {
        if footer_desc.pos == Some(footer_start_pos) {
            if is_encrypted_method(&footer_desc.compressor) {
                footer_intact = true;
            } else if let Ok(footer_bytes) =
                FreeArcReader::<S>::read_control_block(stream, &footer_desc, None)
            {
                if let Ok(footer) =
                    FooterBlock::read(&mut Cursor::new(footer_bytes), footer_start_pos)
                {
                    let has_dir = footer
                        .control_blocks
                        .iter()
                        .any(|b| b.block_type == BlockType::Directory);
                    let has_rec = footer
                        .control_blocks
                        .iter()
                        .any(|b| b.block_type == BlockType::Recovery);
                    if has_dir && has_rec {
                        footer_intact = true;
                    }
                }
            }
        }
    }

    let mut new_eof = None;
    if !footer_intact {
        if hdr.control_encrypted() {
            bail!(
                "FreeArc FooterBlock is corrupted on an encrypted archive and cannot be reconstructed without password"
            );
        }

        let mut control_blocks = Vec::with_capacity(3);
        if hdr.has_header_desc() {
            stream.seek(SeekFrom::Start(8))?;
            let mut header_desc = BlockDescriptor::read(stream)
                .context("reading repaired Header descriptor for Footer reconstruction")?;
            header_desc.pos = Some(0);
            control_blocks.push(header_desc);
        }

        stream.seek(SeekFrom::Start(hdr.dir_desc_pos))?;
        let mut dir_desc = BlockDescriptor::read(stream)
            .context("reading repaired Directory descriptor for Footer reconstruction")?;
        dir_desc.pos = Some(hdr.dir_start_pos);
        control_blocks.push(dir_desc);
        control_blocks.push(rec_desc);

        let footer = FooterBlock {
            control_blocks,
            locked: false,
            comment: String::new(),
            recovery: format!("arcmax-rs:{}", hdr.recovery_percent),
            sfx_size: None,
        };
        let mut footer_content = Vec::new();
        footer.write(&mut footer_content, footer_start_pos)?;
        let footer_crc = crc32fast::hash(&footer_content);
        let footer_desc = BlockDescriptor {
            block_type: BlockType::Footer,
            compressor: "storing".to_string(),
            orig_size: footer_content.len() as u64,
            comp_size: footer_content.len() as u64,
            crc: footer_crc,
            pos: Some(footer_start_pos),
        };
        let mut footer_desc_bytes = Vec::new();
        footer_desc.write(&mut footer_desc_bytes)?;

        stream.seek(SeekFrom::Start(footer_start_pos))?;
        stream.write_all(&footer_content)?;
        stream.write_all(&footer_desc_bytes)?;
        report.footer_repaired = true;
        report.bytes_repaired += (footer_content.len() + footer_desc_bytes.len()) as u64;
        new_eof = Some(footer_start_pos + footer_content.len() as u64 + footer_desc_bytes.len() as u64);
    }

    stream.flush()?;
    Ok((report, hdr, new_eof))
}

pub(crate) fn is_encryption_codec(name: &str) -> bool {
    name.starts_with("aes")
        || name.starts_with("blowfish")
        || name.starts_with("serpent")
        || name.starts_with("twofish")
        || name == "encryption"
}

fn decompress_stage(
    codec: &CodecSpec,
    data: &[u8],
    expected_size: Option<usize>,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    match codec.name.as_str() {
        "" | "store" | "storing" => Ok(data.to_vec()),
        "lzma" => decompress_freearc_lzma(data, &codec.params, expected_size),
        "lzma2" => decompress_freearc_lzma2(data, &codec.params, expected_size),
        "ppmd" => decompress_freearc_ppmd(data, &codec.params, expected_size),
        "tor" | "tornado" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            crate::codec::tornado::decode::decompress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("Tornado decode failed: {e}"))?;
            Ok(out)
        }
        "grzip" => crate::codec::grzip_native::decompress_stream(data)
            .map_err(|e| anyhow!("GRZip decode failed: {e}")),
        "rep" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            crate::codec::rep::decode::rep_decompress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("REP decode failed: {e}"))?;
            Ok(out)
        }
        "dict" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            crate::codec::dict::decode::dict_decompress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("Dict decode failed: {e}"))?;
            Ok(out)
        }
        "srep" => {
            let mut out = Cursor::new(Vec::with_capacity(expected_size.unwrap_or(data.len() * 2)));
            crate::srep::decompress(Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("SREP decode failed: {e}"))?;
            Ok(out.into_inner())
        }
        "mm" => decompress_mm_native(data, expected_size.unwrap_or(data.len())),
        "tta" => crate::formats::freearc::tta::decompress_tta_native(data, expected_size),
        "delta" => decompress_delta_native(data),
        "lzp" => decompress_lzp_native(data, &codec.params),
        "exe" | "bcj" | "bcj_x86" => {
            let mut filter = BcjX86Filter::new(BcjX86Options);
            let mut out = Vec::with_capacity(data.len());
            filter
                .decode(data, &mut out)
                .map_err(|e| anyhow!("BCJ/EXE decode failed: {e}"))?;
            Ok(out)
        }
        "dispack" | "dispack070" => decompress_dispack_native(data, &codec.params, expected_size),
        "arm64" | "aarch64" | "bcj_arm64" => {
            let mut filter = BcjArm64Filter::new(BcjArm64Options::default());
            let mut out = Vec::with_capacity(data.len());
            filter
                .decode(data, &mut out)
                .map_err(|e| anyhow!("ARM64 BCJ decode failed: {e}"))?;
            Ok(out)
        }
        "glb" | "gltf" => {
            let mut filter = GlbFilter::new(GlbOptions::default());
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            filter
                .decode(data, &mut out)
                .map_err(|e| anyhow!("GLB decode failed: {e}"))?;
            Ok(out)
        }
        "amxf" => {
            let mut filter = AmxfFilter::new(AmxfOptions::default());
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            filter
                .decode(data, &mut out)
                .map_err(|e| anyhow!("AMXF decode failed: {e}"))?;
            Ok(out)
        }
        "4x4" => decompress_4x4_native(data, &codec.params, password),
        "zstd" => {
            #[cfg(feature = "zstd-decode")]
            {
                mzstd::Decompressor::default()
                    .decompress(data)
                    .map_err(|e| anyhow!("Zstd decode failed: {e}"))
            }
            #[cfg(not(feature = "zstd-decode"))]
            {
                let _ = data;
                bail!("Zstd decompression requires the 'zstd-decode' or 'zstd' feature")
            }
        }
        "lz4" => {
            #[cfg(feature = "lz4")]
            {
                let mut c = crate::codec::Lz4Codec::new(crate::codec::Lz4Options::default());
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
                c.decompress(&mut Cursor::new(data), &mut out)
                    .map_err(|e| anyhow!("LZ4 decode failed: {e}"))?;
                Ok(out)
            }
            #[cfg(not(feature = "lz4"))]
            {
                let _ = data;
                bail!("LZ4 decompression requires the 'lz4' feature")
            }
        }
        "brotli" => {
            #[cfg(feature = "brotli")]
            {
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
                let mut dec = brotli::Decompressor::new(Cursor::new(data), 4096);
                dec.read_to_end(&mut out)
                    .map_err(|e| anyhow!("Brotli decode failed: {e}"))?;
                Ok(out)
            }
            #[cfg(not(feature = "brotli"))]
            {
                let _ = data;
                bail!("Brotli decompression requires the 'brotli' feature")
            }
        }
        "snappy" => {
            #[cfg(feature = "snappy")]
            {
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
                let mut dec = snap::read::FrameDecoder::new(Cursor::new(data));
                dec.read_to_end(&mut out)
                    .map_err(|e| anyhow!("Snappy decode failed: {e}"))?;
                Ok(out)
            }
            #[cfg(not(feature = "snappy"))]
            {
                let _ = data;
                bail!("Snappy decompression requires the 'snappy' feature")
            }
        }
        "deflate" => {
            #[cfg(feature = "deflate")]
            {
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
                let mut dec = flate2::read::DeflateDecoder::new(Cursor::new(data));
                dec.read_to_end(&mut out)
                    .map_err(|e| anyhow!("Deflate decode failed: {e}"))?;
                Ok(out)
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = data;
                bail!("Deflate decompression requires the 'deflate' feature")
            }
        }
        "zlib" => {
            #[cfg(feature = "deflate")]
            {
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
                let mut dec = flate2::read::ZlibDecoder::new(Cursor::new(data));
                dec.read_to_end(&mut out)
                    .map_err(|e| anyhow!("Zlib decode failed: {e}"))?;
                Ok(out)
            }
            #[cfg(not(feature = "deflate"))]
            {
                let _ = data;
                bail!("Zlib decompression requires the 'deflate' feature")
            }
        }
        "xz" => {
            let mut c = XzCodec::new(XzOptions::default());
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            c.decompress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("XZ decode failed: {e}"))?;
            Ok(out)
        }
        other => Err(anyhow!("Unsupported FreeArc compressor: '{other}'")),
    }
}

/// Parse FreeArc memory size strings like `64m`, `16mb`, `512k`, `256kb`, `1g`, `4096b`.
pub(crate) fn parse_freearc_mem(s: &str) -> Option<u64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix("gb").or_else(|| s.strip_suffix('g')) {
        return num.parse::<u64>().ok().map(|v| v << 30);
    }
    if let Some(num) = s.strip_suffix("mb").or_else(|| s.strip_suffix('m')) {
        return num.parse::<u64>().ok().map(|v| v << 20);
    }
    if let Some(num) = s.strip_suffix("kb").or_else(|| s.strip_suffix('k')) {
        return num.parse::<u64>().ok().map(|v| v << 10);
    }
    if let Some(num) = s.strip_suffix('b') {
        return num.parse::<u64>().ok();
    }
    None
}

pub(crate) fn parse_freearc_lzma_params(params: &[String]) -> (u32, u32, u32, u32) {
    // FreeArc defaults (from C_LZMA.cpp LZMA_METHOD constructor).
    let mut dict_size: u32 = 64 * 1024 * 1024;
    let mut lc: u32 = 3;
    let mut lp: u32 = 0;
    let mut pb: u32 = 2;

    for raw_param in params {
        let param = raw_param.trim_start_matches('*').to_ascii_lowercase();
        if let Some(v) = param.strip_prefix("lc") {
            if let Ok(n) = v.parse::<u32>() {
                lc = n;
            }
        } else if let Some(v) = param.strip_prefix("lp") {
            if let Ok(n) = v.parse::<u32>() {
                lp = n;
            }
        } else if let Some(v) = param.strip_prefix("pb") {
            if let Ok(n) = v.parse::<u32>() {
                pb = n;
            }
        } else if let Some(v) = param.strip_prefix('d') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                dict_size = sz.clamp(4096, 1536 * 1024 * 1024) as u32;
            }
        } else if let Some(sz) = parse_freearc_mem(&param) {
            dict_size = sz.clamp(4096, 1536 * 1024 * 1024) as u32;
        }
    }

    (dict_size, lc, lp, pb)
}

/// Decode a raw FreeArc LZMA1 stream (no 5-byte props header; parameters come
/// from the FreeArc method string and FreeArc always writes the LZMA EOS marker).
fn decompress_freearc_lzma(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    let (dict_size, lc, lp, pb) = parse_freearc_lzma_params(params);

    // FreeArc's LZMA encoder always sets writeEndMark = 1, so decoding with
    // u64::MAX works both for final blocks and for intermediate pipeline stages
    // whose exact output size is not known upfront.
    let try_decode = |uncomp_limit: u64| -> Result<Vec<u8>> {
        let mut reader = LZMAReader::new(
            Cursor::new(data),
            uncomp_limit,
            lc,
            lp,
            pb,
            dict_size,
            None,
        )
        .map_err(|e| anyhow!("LZMA decoder init failed: {e}"))?;
        let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
        reader
            .read_to_end(&mut out)
            .map_err(|e| anyhow!("LZMA decode failed: {e}"))?;
        Ok(out)
    };

    match try_decode(u64::MAX) {
        Ok(out) => Ok(out),
        Err(eos_err) => {
            // Fallback: if the stream had no EOS marker and we know expected_size,
            // retry with explicit uncompressed size.
            if let Some(exp) = expected_size {
                if let Ok(out) = try_decode(exp as u64) {
                    return Ok(out);
                }
            }
            Err(eos_err)
        }
    }
}

pub(crate) fn parse_freearc_lzma2_params(params: &[String]) -> u32 {
    let mut dict_size: u32 = 64 * 1024 * 1024;
    for raw_param in params {
        let param = raw_param.trim_start_matches('*').to_ascii_lowercase();
        if let Some(v) = param.strip_prefix('d') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                dict_size = sz.clamp(4096, 1536 * 1024 * 1024) as u32;
            }
        } else if let Some(sz) = parse_freearc_mem(&param) {
            dict_size = sz.clamp(4096, 1536 * 1024 * 1024) as u32;
        }
    }
    dict_size
}

fn decompress_freearc_lzma2(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    let dict_size = parse_freearc_lzma2_params(params);
    let mut reader = LZMA2Reader::new(Cursor::new(data), dict_size, None);
    let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
    reader
        .read_to_end(&mut out)
        .map_err(|e| anyhow!("LZMA2 decode failed: {e}"))?;
    Ok(out)
}

/// Parse FreeArc PPMd Variant I.1 parameters:
/// `ppmd:<order>:<mem>[:r<0|1|2>]`, defaults order=10, mem=48m, mr_method=0.
pub(crate) fn parse_freearc_ppmd_params(params: &[String]) -> (u8, u32, u8) {
    let mut order: u8 = 10;
    let mut memory_size: u64 = 48 * 1024 * 1024;
    let mut mr_method: u8 = 0;

    for raw_param in params {
        let mut p = raw_param.to_ascii_lowercase();
        if p.starts_with("mem") {
            p = format!("m{}", &p[3..]);
        }
        if p == "r" {
            mr_method = 1;
        } else if let Some(v) = p.strip_prefix('r') {
            if let Ok(n) = v.parse::<u8>() {
                mr_method = n;
            }
        } else if let Some(v) = p.strip_prefix('o') {
            if let Ok(n) = v.parse::<u8>() {
                order = n;
            }
        } else if let Some(v) = p.strip_prefix('m') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                memory_size = sz;
            }
        } else if p.starts_with('c') {
            // chunk hint
        } else if let Ok(n) = p.parse::<u8>() {
            order = n;
        } else if let Some(sz) = parse_freearc_mem(&p) {
            memory_size = sz;
        }
    }

    let mem_u32 = memory_size.clamp(2048, u32::MAX as u64 - 36) as u32;
    (order, mem_u32, mr_method)
}

/// Decode a raw FreeArc PPMd Variant I.1 stream (parameters from method string:
/// `ppmd:<order>:<mem>[:r<0|1|2>]`, defaults order=10, mem=48m, mr_method=0).
fn decompress_freearc_ppmd(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    let (order, mem_u32, mr_method) = parse_freearc_ppmd_params(params);
    let mut reader = Cursor::new(data);
    let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 4));
    crate::formats::freearc::ppmd_i::decompress_ppmd_i_stream(
        &mut reader,
        &mut out,
        order,
        mem_u32,
        mr_method,
    )?;
    Ok(out)
}

const MAX_4X4_CHUNK_BYTES: usize = 256 * 1024 * 1024;

/// Native port of FreeArc's `4x4` multithreaded chunked wrapper (`C_4x4.cpp`).
///
/// Format:
///   - `version: u32 LE` (must be `0`)
///   - Repeated chunks until EOF:
///       - `out_size: i32 LE` (`-1` means raw stored chunk)
///       - `in_size: u32 LE`
///       - `payload: [u8; in_size]`
///
/// Parameter syntax in FreeArc: `4x4[:b<mem>][:t<n>][:i<n>][:c<n>][:r<n>]:<inner_method>`
fn decompress_4x4_native(
    data: &[u8],
    params: &[String],
    password: Option<&str>,
) -> Result<Vec<u8>> {
    if data.len() < 4 {
        bail!("4x4 stream is truncated (missing version header)");
    }
    let version = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if version != 0 {
        bail!("Unsupported 4x4 stream version: {version}");
    }

    // Split leading 4x4 options (b..., t..., i..., c..., r...) from the inner method.
    let inner_start = params
        .iter()
        .position(|p| !is_4x4_own_option(p))
        .ok_or_else(|| anyhow!("4x4 method missing inner compressor specification"))?;
    let inner_method = params[inner_start..].join(":");

    // Parse chunk headers into a Vec so chunks can be decompressed in parallel.
    let mut chunks: Vec<(i32, &[u8])> = Vec::new();
    let mut pos = 4usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            bail!("4x4 chunk header truncated at offset {pos}");
        }
        let out_size = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let in_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if in_size > MAX_4X4_CHUNK_BYTES {
            bail!("4x4 chunk input size {in_size} exceeds 256 MiB safety cap");
        }
        if out_size > MAX_4X4_CHUNK_BYTES as i32 {
            bail!("4x4 chunk output size {out_size} exceeds 256 MiB safety cap");
        }
        pos += 8;
        if pos + in_size > data.len() {
            bail!("4x4 chunk payload truncated at offset {pos} (need {in_size} bytes)");
        }
        chunks.push((out_size, &data[pos..pos + in_size]));
        pos += in_size;
    }

    let decoded_chunks: Result<Vec<Vec<u8>>> = chunks
        .par_iter()
        .map(|&(out_size, payload)| {
            if out_size == -1 {
                Ok(payload.to_vec())
            } else if out_size < 0 {
                bail!("Invalid negative 4x4 chunk output size: {out_size}");
            } else {
                FreeArcReader::<Cursor<Vec<u8>>>::decompress_data_inner(
                    &inner_method,
                    payload,
                    out_size as usize,
                    password,
                )
            }
        })
        .collect();

    let decoded_chunks = decoded_chunks?;
    let total_len: usize = decoded_chunks.iter().map(|c| c.len()).sum();
    let mut output = Vec::with_capacity(total_len);
    for chunk in decoded_chunks {
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

pub(crate) fn is_4x4_own_option(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    if p.len() < 2 {
        return false;
    }
    let first = p.as_bytes()[0];
    let rest = &p[1..];
    match first {
        b'b' => parse_freearc_mem(rest).is_some() || rest.parse::<u64>().is_ok(),
        b't' | b'i' | b'c' | b'r' => rest.parse::<f64>().is_ok(),
        _ => false,
    }
}

/// Native port of FreeArc's table-detecting `delta_decompress` (`Delta.cpp`).
fn decompress_delta_native(data: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut output = Vec::with_capacity(data.len());
    let mut reorder_buf: Vec<u8> = Vec::new();

    while pos < data.len() {
        if pos + 8 > data.len() {
            bail!("FreeArc delta block header truncated at offset {pos}");
        }
        let data_size = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let table_size = i32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
        pos += 8;

        if data_size < 0 || table_size < 0 || (table_size as usize) % 4 != 0 {
            bail!("Invalid FreeArc delta header: data_size={data_size}, table_size={table_size}");
        }
        let data_size = data_size as usize;
        let table_size = table_size as usize;
        let needed = table_size
            .checked_mul(3)
            .and_then(|v| v.checked_add(data_size))
            .ok_or_else(|| anyhow!("FreeArc delta block size overflow"))?;
        if pos + needed > data.len() {
            bail!("FreeArc delta block payload truncated");
        }

        let tskip = &data[pos..pos + table_size];
        pos += table_size;
        let ttype = &data[pos..pos + table_size];
        pos += table_size;
        let trows = &data[pos..pos + table_size];
        pos += table_size;

        let mut block = data[pos..pos + data_size].to_vec();
        pos += data_size;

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

            cursor = cursor
                .checked_add(skip)
                .ok_or_else(|| anyhow!("FreeArc delta table cursor overflow"))?;
            let table_bytes = n
                .checked_mul(rows)
                .ok_or_else(|| anyhow!("FreeArc delta table size overflow"))?;
            if cursor + table_bytes > block.len() {
                bail!("FreeArc delta table exceeds block bounds");
            }

            let slice = &mut block[cursor..cursor + table_bytes];
            delta_unreorder_table(n, slice, rows, &immutable[..n], &mut reorder_buf);
            delta_undiff_table(n, slice, rows, &do_diff[..n]);
            cursor += table_bytes;
        }

        output.extend_from_slice(&block);
    }

    Ok(output)
}

pub(crate) fn delta_unreorder_table(
    n: usize,
    table: &mut [u8],
    rows: usize,
    immutable: &[bool],
    temp: &mut Vec<u8>,
) {
    let imm_columns: usize = immutable.iter().filter(|&&b| b).count();
    if imm_columns == 0 || imm_columns == n {
        return;
    }
    temp.clear();
    temp.extend_from_slice(table);
    let mut dst = 0usize;
    let mut q = 0usize;
    let mut q1 = imm_columns * rows;
    for _ in 0..rows {
        for &is_imm in immutable {
            if is_imm {
                table[dst] = temp[q];
                q += 1;
            } else {
                table[dst] = temp[q1];
                q1 += 1;
            }
            dst += 1;
        }
    }
}

pub(crate) fn delta_undiff_table(n: usize, table: &mut [u8], rows: usize, do_diff: &[bool]) {
    if n == 0 || rows <= 1 {
        return;
    }
    for row in 1..rows {
        let base = row * n;
        let prev = (row - 1) * n;
        let mut carry = 0u16;
        for col in 0..n {
            if do_diff[col] {
                let sum = table[base + col] as u16 + table[prev + col] as u16 + carry;
                table[base + col] = sum as u8;
                carry = sum >> 8;
            } else {
                carry = 0;
            }
        }
    }
}

pub(crate) fn parse_freearc_lzp_params(
    params: &[String],
) -> Result<(usize, usize, usize, usize, usize)> {
    // FreeArc defaults from C_LZP.cpp LZP_METHOD constructor.
    let mut block_size: usize = 8 * 1024 * 1024;
    let mut min_match_len: usize = 64;
    let mut hash_size_log: u32 = 18;
    let mut barrier: usize = i32::MAX as usize;
    let mut smallest_len: usize = 32;

    for raw_param in params {
        let p = raw_param.to_ascii_lowercase();
        if let Some(v) = p.strip_prefix('b') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                block_size = sz as usize;
            }
        } else if let Some(v) = p.strip_prefix('l') {
            if let Ok(n) = v.parse::<usize>() {
                min_match_len = n;
            }
        } else if let Some(v) = p.strip_prefix('h') {
            if let Ok(n) = v.parse::<u32>() {
                hash_size_log = n;
            }
        } else if let Some(v) = p.strip_prefix('d') {
            if let Some(sz) = parse_freearc_mem(v).or_else(|| v.parse::<u64>().ok()) {
                barrier = sz as usize;
            }
        } else if let Some(v) = p.strip_prefix('s') {
            if let Ok(n) = v.parse::<usize>() {
                smallest_len = n;
            }
        } else if p.ends_with('%') {
            // min compression ratio hint (encoder-only)
        } else if let Ok(n) = p.parse::<usize>() {
            min_match_len = n;
        } else if let Some(sz) = parse_freearc_mem(&p) {
            block_size = sz as usize;
        }
    }

    let hash_size = 1usize
        .checked_shl(hash_size_log.min(28))
        .ok_or_else(|| anyhow!("LZP hash_size_log out of range: {hash_size_log}"))?;

    Ok((block_size, min_match_len, hash_size, barrier, smallest_len))
}

/// Native port of FreeArc's `lzp_decompress` (`C_LZP.cpp`).
fn decompress_lzp_native(data: &[u8], params: &[String]) -> Result<Vec<u8>> {
    const MAX_LZP_BLOCK_BYTES: usize = 256 * 1024 * 1024;
    let (block_size, min_match_len, hash_size, barrier, smallest_len) =
        parse_freearc_lzp_params(params)?;

    let mut pos = 0usize;
    let mut output = Vec::with_capacity(data.len());

    while pos < data.len() {
        if pos + 4 > data.len() {
            bail!("FreeArc LZP block header truncated");
        }
        let in_size = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if in_size < 0 {
            let raw_len = in_size.unsigned_abs() as usize;
            if raw_len > MAX_LZP_BLOCK_BYTES {
                bail!("FreeArc LZP stored block size {raw_len} exceeds 256 MiB limit");
            }
            let end = pos
                .checked_add(raw_len)
                .ok_or_else(|| anyhow!("FreeArc LZP stored block length overflow"))?;
            if end > data.len() {
                bail!("FreeArc LZP stored block truncated");
            }
            output.extend_from_slice(&data[pos..end]);
            pos = end;
        } else {
            let comp_len = in_size as usize;
            if comp_len > MAX_LZP_BLOCK_BYTES {
                bail!("FreeArc LZP compressed block size {comp_len} exceeds 256 MiB limit");
            }
            let end = pos
                .checked_add(comp_len)
                .ok_or_else(|| anyhow!("FreeArc LZP compressed block length overflow"))?;
            if end > data.len() {
                bail!("FreeArc LZP compressed block truncated");
            }
            let block = &data[pos..end];
            pos = end;
            let decoded = lzp_decode_block(
                block,
                block_size,
                min_match_len,
                hash_size,
                barrier,
                smallest_len,
            )?;
            output.extend_from_slice(&decoded);
        }
    }

    Ok(output)
}

pub(crate) fn lzp_decode_block(
    input: &[u8],
    block_size: usize,
    min_len: usize,
    hash_size: usize,
    barrier: usize,
    smallest_len: usize,
) -> Result<Vec<u8>> {
    const LZP_MATCH_FLAG: u8 = 0xB5;

    if input.len() < 12 {
        return Ok(input.to_vec());
    }

    let hash_mask = hash_size - 1;
    let mut htable = vec![5usize; hash_size];
    let mut out = Vec::with_capacity(block_size.min(input.len() * 4).max(16));
    out.extend_from_slice(&input[..12]);

    let lzp_c = |buf: &[u8], idx: usize| -> u32 {
        u32::from_le_bytes([buf[idx - 4], buf[idx - 3], buf[idx - 2], buf[idx - 1]])
    };
    let lzp_h = |c: u32, buf: &[u8], idx: usize| -> usize {
        let prev = lzp_c(buf, idx - 1);
        (c.wrapping_add(5u32.wrapping_mul(c.rotate_right(17)))
            .wrapping_add(3u32.wrapping_mul(prev)) as usize)
            & hash_mask
    };

    let mut in_pos = 12usize;
    let mut in_end = input.len();
    let mut n = 1usize;
    let mut n1 = 1usize;
    let mut i_ctx = lzp_c(&out, out.len());
    let mut k = lzp_h(i_ctx, &out, out.len());

    while in_pos < in_end {
        let b = input[in_pos];
        in_pos += 1;

        if b != LZP_MATCH_FLAG {
            n -= 1;
            if n == 0 {
                htable[k] = out.len();
                n = n1;
            }
            out.push(b);
        } else {
            let p = htable[k];
            n -= 1;
            if n == 0 {
                htable[k] = out.len();
                n = n1;
            }
            if i_ctx != lzp_c(&out, p) || {
                if in_end <= in_pos {
                    bail!("FreeArc LZP stream underflow");
                }
                in_end -= 1;
                input[in_end] == 255
            } {
                out.push(b);
            } else {
                htable[k] = out.len();
                if out.len() - p > (n1 + 1) * hash_size && n1 < 7 {
                    n1 += 1;
                }
                let base_ml = if out.len() - p > barrier {
                    smallest_len
                } else {
                    min_len
                };
                let mut match_len = base_ml.saturating_sub(1);
                let mut tail_byte = input[in_end];
                while tail_byte == 0 {
                    match_len += 254;
                    if in_end <= in_pos {
                        bail!("FreeArc LZP match length underflow");
                    }
                    in_end -= 1;
                    tail_byte = input[in_end];
                }
                match_len += tail_byte as usize;

                let mut update_countdown = 2 * n1 + 2;
                let mut src = p;
                for _ in 0..match_len {
                    update_countdown -= 1;
                    if update_countdown == 0 {
                        update_countdown = 2 * n1 + 1;
                        let h = lzp_h(lzp_c(&out, out.len()), &out, out.len());
                        htable[h] = out.len();
                    }
                    let copied = out[src];
                    out.push(copied);
                    src += 1;
                }
            }
        }

        i_ctx = lzp_c(&out, out.len());
        k = lzp_h(i_ctx, &out, out.len());
    }

    Ok(out)
}

/// Native port of FreeArc's `C_DisPack.cpp` chunked executable filter.
///
/// Format:
/// - `[chunk_size: u32 LE]` (written once at start of non-empty stream)
/// - Repeated chunks:
///   - `tag == 0xC71B3AE1` (`TAG_DATA`): `[len: u32 LE][raw bytes; len]`
///   - `tag == 0xC71B3AE2` (`TAG_EXE`): `[out_size: u32 LE][in_size: u32 LE][dis_filter payload; in_size]`
///   - Any other 32-bit word (`(tag ^ TAG_DATA) >= 0x10`): untagged `chunk_size`-byte raw chunk
///     whose first 4 bytes are `tag.to_le_bytes()`.
///
/// Falls back to raw unframed `DispackFilter` if `data` is not `C_DisPack`-framed.
fn decompress_dispack_native(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    const TAG_DATA: u32 = 0xC71B_3AE1;
    const TAG_EXE: u32 = 0xC71B_3AE2;

    if data.is_empty() {
        return Ok(Vec::new());
    }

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

    let try_framed = || -> Result<Vec<u8>> {
        if data.len() < 4 {
            bail!("DisPack stream truncated (missing chunk_size header)");
        }
        let chunk_size = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        if chunk_size == 0 || chunk_size > block_size {
            bail!("DisPack chunk_size {chunk_size} out of bounds (block_size={block_size})");
        }
        let in_buffer_limit = block_size + block_size / 4 + 1024;
        let mut base_address: u32 = 1u32 << 30;
        let mut pos = 4usize;
        let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len()));

        while pos < data.len() {
            if pos + 4 > data.len() {
                bail!("DisPack chunk tag truncated at offset {pos}");
            }
            let tag = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let is_tag = (tag ^ TAG_DATA) < 0x10;

            if !is_tag || tag == TAG_DATA {
                let len = if tag == TAG_DATA {
                    if pos + 4 > data.len() {
                        bail!("DisPack TAG_DATA length truncated at offset {pos}");
                    }
                    let l = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                    pos += 4;
                    l
                } else {
                    out.extend_from_slice(&tag.to_le_bytes());
                    chunk_size.checked_sub(4).ok_or_else(|| {
                        anyhow!("DisPack untagged chunk_size {chunk_size} < 4")
                    })?
                };
                if pos + len > data.len() {
                    bail!("DisPack raw chunk truncated at offset {pos} (need {len} bytes)");
                }
                out.extend_from_slice(&data[pos..pos + len]);
                pos += len;
                let total_len = if tag == TAG_DATA { len } else { chunk_size };
                base_address = base_address.wrapping_add(total_len as u32);
            } else if tag == TAG_EXE {
                if pos + 8 > data.len() {
                    bail!("DisPack TAG_EXE header truncated at offset {pos}");
                }
                let out_size = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                let in_size = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if out_size > block_size || in_size > in_buffer_limit {
                    bail!("DisPack TAG_EXE sizes exceed limits: out={out_size}, in={in_size}");
                }
                if pos + in_size > data.len() {
                    bail!("DisPack TAG_EXE payload truncated at offset {pos} (need {in_size} bytes)");
                }
                let mut filter = DispackFilter::new(DispackOptions {
                    origin: base_address,
                    ..DispackOptions::default()
                });
                let start = out.len();
                filter
                    .decode(&data[pos..pos + in_size], &mut out)
                    .map_err(|e| anyhow!("DisPack decode failed: {e}"))?;
                if out.len() - start != out_size {
                    bail!(
                        "DisPack TAG_EXE decoded {} bytes, expected {out_size}",
                        out.len() - start
                    );
                }
                pos += in_size;
                base_address = base_address.wrapping_add(out_size as u32);
            } else {
                bail!("DisPack unknown tag {tag:#010x} at offset {}", pos - 4);
            }

            if base_address >= (3u32 << 30) {
                base_address -= 2u32 << 30;
            }
        }

        Ok(out)
    };

    match try_framed() {
        Ok(out) => Ok(out),
        Err(framed_err) => {
            // Fallback for raw unframed 19-stream DispackFilter payloads.
            if data.len() >= 76 {
                let mut filter = DispackFilter::new(DispackOptions::default());
                let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len()));
                if filter.decode(data, &mut out).is_ok()
                    && expected_size.map_or(true, |exp| out.len() == exp)
                {
                    return Ok(out);
                }
            }
            Err(framed_err)
        }
    }
}

fn decompress_mm_native(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(anyhow!("MM stream is empty"));
    }
    let mut out = Vec::with_capacity(orig_size);
    crate::codec::mm::decompress_mm_native(&mut Cursor::new(data), &mut out)
        .map_err(|e| anyhow!("MM decode failed: {e}"))?;
    Ok(out)
}

/// Sanitize an archive entry path to prevent directory traversal (`..` / rooted paths).
pub(crate) fn sanitize_relative_path(raw: &str) -> Result<std::path::PathBuf> {
    use std::path::{Component, PathBuf};

    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Refusing unsafe archive path: '{raw}'");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("Empty archive path: '{raw}'");
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::freearc::writer::{ArchiveOptions, FreeArcWriter};

    fn stored_grzip_block(data: &[u8]) -> Vec<u8> {
        let mut block = Vec::with_capacity(28 + data.len());
        block.extend_from_slice(&(data.len() as i32).to_le_bytes());
        block.extend_from_slice(&(-1i32).to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&(data.len() as i32).to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(data);
        block
    }

    #[test]
    fn mm_native_undiffs_interleaved_samples() {
        let mut encoded = vec![1, 2, 8];
        encoded.extend_from_slice(&4u32.to_le_bytes());
        encoded.extend_from_slice(b"RIFF");
        encoded.push(0); // alignment to 2-byte sample size
        encoded.extend_from_slice(&[10, 20, 3, 5, 255, 5]);

        let decoded = decompress_mm_native(&encoded, 10).unwrap();
        assert_eq!(decoded, b"RIFF\x0a\x14\x0d\x19\x0c\x1e");
    }

    #[test]
    fn freearc_data_block_decodes_mm_plus_grzip() {
        let mut mm_encoded = vec![1, 2, 8];
        encoded_mm_helper(&mut mm_encoded);
        let grzip_stream = stored_grzip_block(&mm_encoded);
        let decoded =
            FreeArcReader::<Cursor<Vec<u8>>>::decompress_data("mm+grzip", &grzip_stream, 10, None)
                .unwrap();

        assert_eq!(decoded, b"RIFF\x0a\x14\x0d\x19\x0c\x1e");
    }

    fn encoded_mm_helper(mm_encoded: &mut Vec<u8>) {
        mm_encoded.extend_from_slice(&4u32.to_le_bytes());
        mm_encoded.extend_from_slice(b"RIFF");
        mm_encoded.push(0);
        mm_encoded.extend_from_slice(&[10, 20, 3, 5, 255, 5]);
    }

    #[test]
    fn freearc_roundtrip_lzma_with_subdirectories() {
        let buf = Cursor::new(Vec::new());
        let mut writer = FreeArcWriter::new(
            buf,
            ArchiveOptions {
                compression: "lzma".to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();

        let payload_a = b"Hello FreeArc LZMA world! ".repeat(200);
        let payload_b = b"Nested subdirectory file payload 0123456789 ".repeat(150);

        writer.add_file("readme.txt", &payload_a).unwrap();
        writer.add_file("docs/sub/notes.txt", &payload_b).unwrap();
        let cursor = writer.finish().unwrap();
        let arc_bytes = cursor.into_inner();

        assert!(FreeArcReader::probe(&mut Cursor::new(&arc_bytes)));

        let reader = FreeArcReader::new(Cursor::new(arc_bytes), None).unwrap();
        assert_eq!(reader.directory.files.len(), 2);
        assert_eq!(reader.file_path(&reader.directory.files[0]), "readme.txt");
        assert_eq!(
            reader.file_path(&reader.directory.files[1]),
            "docs/sub/notes.txt"
        );

        let mut extracted = BTreeMap::new();
        reader
            .extract_all_with_callback(|progress, is_dir, data| {
                assert!(!is_dir);
                extracted.insert(progress.path, data);
                Ok(())
            })
            .unwrap();

        assert_eq!(extracted["readme.txt"], payload_a);
        assert_eq!(extracted["docs/sub/notes.txt"], payload_b);
    }

    #[test]
    fn freearc_4x4_decodes_stored_and_lzma_chunks() {
        use lzma_rust2::{CountingWriter, LZMA2Options, LZMAWriter};

        let chunk1 = b"First 4x4 chunk repeated text ".repeat(100);
        let chunk2 = b"Second 4x4 raw stored chunk!";

        let mut lzma_chunk1 = Vec::new();
        {
            let opts = LZMA2Options::with_preset(3);
            let mut w =
                LZMAWriter::new_no_header(CountingWriter::new(&mut lzma_chunk1), &opts, true)
                    .unwrap();
            std::io::Write::write_all(&mut w, &chunk1).unwrap();
            w.finish().unwrap();
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&0u32.to_le_bytes()); // version 0
        // Chunk 1: LZMA compressed
        stream.extend_from_slice(&(chunk1.len() as i32).to_le_bytes());
        stream.extend_from_slice(&(lzma_chunk1.len() as u32).to_le_bytes());
        stream.extend_from_slice(&lzma_chunk1);
        // Chunk 2: stored (-1)
        stream.extend_from_slice(&(-1i32).to_le_bytes());
        stream.extend_from_slice(&(chunk2.len() as u32).to_le_bytes());
        stream.extend_from_slice(chunk2);

        let expected_total = chunk1.len() + chunk2.len();
        let decoded = FreeArcReader::<Cursor<Vec<u8>>>::decompress_data(
            "4x4:b8m:lzma:16m:normal",
            &stream,
            expected_total,
            None,
        )
        .unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&chunk1);
        expected.extend_from_slice(chunk2);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn freearc_lzp_rejects_i32_min_and_oversized_blocks_without_panic() {
        let mut min_block = Vec::new();
        min_block.extend_from_slice(&i32::MIN.to_le_bytes());
        min_block.extend_from_slice(&[0u8; 16]);
        let err_min = decompress_lzp_native(&min_block, &[]).unwrap_err();
        assert!(err_min.to_string().contains("256 MiB"));

        let mut huge_pos = Vec::new();
        huge_pos.extend_from_slice(&(256i32 * 1024 * 1024 + 1).to_le_bytes());
        huge_pos.extend_from_slice(&[0u8; 16]);
        let err_pos = decompress_lzp_native(&huge_pos, &[]).unwrap_err();
        assert!(err_pos.to_string().contains("256 MiB"));
    }

    #[test]
    fn freearc_recovery_header_checks_overflow_and_shard_count() {
        let overflow = FreeArcRecoveryHeader {
            version: FREEARC_REC_VERSION,
            recovery_percent: 10,
            flags: 0,
            protected_len: 4096,
            dir_start_pos: 1024,
            dir_desc_pos: 2048,
            shard_size: u32::MAX,
            data_shards: 10,
            parity_shards: u32::MAX,
            num_stripes: u32::MAX,
            total_data_shards: 1,
        };
        assert!(overflow.parity_bytes_len().is_none());
        assert!(overflow.checked_total_payload_len().is_none());

        let too_many_shards = FreeArcRecoveryHeader {
            version: FREEARC_REC_VERSION,
            recovery_percent: 10,
            flags: 0,
            protected_len: 4096,
            dir_start_pos: 1024,
            dir_desc_pos: 2048,
            shard_size: 1024,
            data_shards: 8,
            parity_shards: 2,
            num_stripes: 1,
            total_data_shards: 5, // ceil(4096 / 1024) == 4
        };
        let raw = too_many_shards.serialize();
        assert!(FreeArcRecoveryHeader::deserialize(&raw).is_err());

        // Also test repair_freearc_stream rejects a stream whose recovery header has
        // total_data_shards > ceil(protected_len / shard_size) via FRCT trailer fallback.
        let mut stream_buf = vec![0u8; 4096];
        stream_buf.extend_from_slice(&raw);
        let crc_len = too_many_shards.crc_table_bytes_len();
        stream_buf.extend_from_slice(&vec![0u8; crc_len + 4]);
        let parity_len = too_many_shards.parity_bytes_len().unwrap() as usize;
        stream_buf.extend_from_slice(&vec![0u8; parity_len]);
        let payload_len = too_many_shards.checked_total_payload_len().unwrap();
        stream_buf.extend_from_slice(&serialize_freearc_rec_trailer(4096, payload_len));
        let mut cursor = Cursor::new(stream_buf);
        assert!(repair_freearc_stream(&mut cursor).is_err());
    }
}

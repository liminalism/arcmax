use crate::codec::filters::{BcjX86Filter, BcjX86Options, DispackFilter, DispackOptions, Filter};
use crate::codec::traits::Codec;
use crate::codec::{Lz4Codec, Lz4Options, XzCodec, XzOptions};
use crate::core::archive::{ArchiveReader, FileEntry};
use crate::core::crypto::{CascadedDecryptor, EncryptionInfo};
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

    pub fn new(mut reader: R, password: Option<String>) -> Result<Self> {
        let file_size = reader.seek(SeekFrom::End(0))?;

        // 1. Find Footer Descriptor (and set its payload position immediately before it).
        let (footer_desc, footer_desc_pos) = Self::find_footer_descriptor(&mut reader, file_size)?;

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
            processed_data = decompress_stage(codec, &processed_data, stage_expected)?;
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

    pub fn extract_file(&self, file_index: usize) -> Result<Vec<u8>> {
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
    pub fn extract_all_with_callback<F>(&self, mut on_file: F) -> Result<()>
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
    pub fn process_all_streaming<F>(&self, dest_dir: Option<&Path>, mut on_progress: F) -> Result<(usize, u64)>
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
    pub fn verify_all(&self) -> Result<(usize, u64)> {
        self.process_all_streaming(None, |_| {})
    }
}

fn is_encryption_codec(name: &str) -> bool {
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
        "dispack" => {
            let mut filter = DispackFilter::new(DispackOptions::default());
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len()));
            filter
                .decode(data, &mut out)
                .map_err(|e| anyhow!("DisPack decode failed: {e}"))?;
            Ok(out)
        }
        "4x4" => decompress_4x4_native(data, &codec.params),
        "zstd" => zstd::stream::decode_all(Cursor::new(data))
            .map_err(|e| anyhow!("Zstd decode failed: {e}")),
        "lz4" => {
            let mut c = Lz4Codec::new(Lz4Options::default());
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            c.decompress(&mut Cursor::new(data), &mut out)
                .map_err(|e| anyhow!("LZ4 decode failed: {e}"))?;
            Ok(out)
        }
        "brotli" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            let mut dec = brotli::Decompressor::new(Cursor::new(data), 4096);
            dec.read_to_end(&mut out)
                .map_err(|e| anyhow!("Brotli decode failed: {e}"))?;
            Ok(out)
        }
        "snappy" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            let mut dec = snap::read::FrameDecoder::new(Cursor::new(data));
            dec.read_to_end(&mut out)
                .map_err(|e| anyhow!("Snappy decode failed: {e}"))?;
            Ok(out)
        }
        "deflate" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            let mut dec = flate2::read::DeflateDecoder::new(Cursor::new(data));
            dec.read_to_end(&mut out)
                .map_err(|e| anyhow!("Deflate decode failed: {e}"))?;
            Ok(out)
        }
        "zlib" => {
            let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
            let mut dec = flate2::read::ZlibDecoder::new(Cursor::new(data));
            dec.read_to_end(&mut out)
                .map_err(|e| anyhow!("Zlib decode failed: {e}"))?;
            Ok(out)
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
fn parse_freearc_mem(s: &str) -> Option<u64> {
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
            #[cfg(feature = "ffi-codecs")]
            if let Some(exp) = expected_size {
                if let Ok(out) = crate::codecs::lzma2::decompress_lzma_default(data, exp) {
                    return Ok(out);
                }
            }
            Err(eos_err)
        }
    }
}

fn decompress_freearc_lzma2(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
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
    let mut reader = LZMA2Reader::new(Cursor::new(data), dict_size, None);
    let mut out = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
    reader
        .read_to_end(&mut out)
        .map_err(|e| anyhow!("LZMA2 decode failed: {e}"))?;
    Ok(out)
}

/// Decode a raw FreeArc PPMd Variant I.1 stream (parameters from method string:
/// `ppmd:<order>:<mem>[:r<0|1|2>]`, defaults order=10, mem=48m, mr_method=0).
fn decompress_freearc_ppmd(
    data: &[u8],
    params: &[String],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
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

    let mem_u32 = memory_size.clamp(2048, u32::MAX as u64 - 32) as u32;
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
fn decompress_4x4_native(data: &[u8], params: &[String]) -> Result<Vec<u8>> {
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
                FreeArcReader::<Cursor<Vec<u8>>>::decompress_data(
                    &inner_method,
                    payload,
                    out_size as usize,
                    None,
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

fn is_4x4_own_option(param: &str) -> bool {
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

/// Native port of FreeArc's `lzp_decompress` (`C_LZP.cpp`).
fn decompress_lzp_native(data: &[u8], params: &[String]) -> Result<Vec<u8>> {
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

    let mut pos = 0usize;
    let mut output = Vec::with_capacity(data.len());

    while pos < data.len() {
        if pos + 4 > data.len() {
            bail!("FreeArc LZP block header truncated");
        }
        let in_size = i32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if in_size < 0 {
            let raw_len = (-in_size) as usize;
            if pos + raw_len > data.len() {
                bail!("FreeArc LZP stored block truncated");
            }
            output.extend_from_slice(&data[pos..pos + raw_len]);
            pos += raw_len;
        } else {
            let comp_len = in_size as usize;
            if pos + comp_len > data.len() {
                bail!("FreeArc LZP compressed block truncated");
            }
            let block = &data[pos..pos + comp_len];
            pos += comp_len;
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

fn lzp_decode_block(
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

fn decompress_mm_native(data: &[u8], orig_size: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(anyhow!("MM stream is empty"));
    }

    let flags = data[0];
    if flags == 0 {
        return Ok(data[1..].to_vec());
    }

    if flags & !1 != 0 {
        return Err(anyhow!("Unsupported MM reorder flags: {flags:#x}"));
    }
    if data.len() < 7 {
        return Err(anyhow!("MM stream header is truncated"));
    }

    let num_chan = data[1] as usize;
    let word_size = data[2] as usize;
    let offset = u32::from_le_bytes(data[3..7].try_into().unwrap()) as usize;
    let byte_size = (word_size + 7) / 8;
    let sample_size = num_chan
        .checked_mul(byte_size)
        .ok_or_else(|| anyhow!("MM sample size overflows"))?;
    if !(1..=4).contains(&byte_size) || sample_size == 0 {
        return Err(anyhow!(
            "Unsupported MM sample layout: channels={num_chan}, word_size={word_size}"
        ));
    }

    let mut pos = 7usize;
    if pos + offset > data.len() {
        return Err(anyhow!("MM original header exceeds stream size"));
    }

    let mut output = Vec::with_capacity(orig_size);
    output.extend_from_slice(&data[pos..pos + offset]);
    pos += offset;

    let align = round_up(7 + offset, sample_size) - (7 + offset);
    if pos + align > data.len() {
        return Err(anyhow!("MM alignment padding exceeds stream size"));
    }
    pos += align;

    let mut base = vec![0u32; num_chan];
    let chunk_size = if sample_size > 1 {
        round_down(256 * 1024, sample_size)
    } else {
        256 * 1024
    };

    while pos < data.len() {
        let len = (data.len() - pos).min(chunk_size);
        let full_len = round_down(len, sample_size);
        if full_len == 0 {
            output.extend_from_slice(&data[pos..]);
            break;
        }

        let chunk = &data[pos..pos + full_len];
        match byte_size {
            1 => undiff1(chunk, num_chan, &mut base, &mut output),
            2 => undiff2(chunk, num_chan, &mut base, &mut output),
            3 => undiff3(chunk, num_chan, &mut base, &mut output),
            4 => undiff4(chunk, num_chan, &mut base, &mut output),
            _ => unreachable!(),
        }
        pos += full_len;

        if full_len < len {
            output.extend_from_slice(&data[pos..pos + (len - full_len)]);
            pos += len - full_len;
        }
    }

    Ok(output)
}

fn undiff1(input: &[u8], num_chan: usize, base: &mut [u32], output: &mut Vec<u8>) {
    for sample in input.chunks_exact(num_chan) {
        for i in 0..num_chan {
            let value = (base[i] as u8).wrapping_add(sample[i]);
            base[i] = value as u32;
            output.push(value);
        }
    }
}

fn undiff2(input: &[u8], num_chan: usize, base: &mut [u32], output: &mut Vec<u8>) {
    for sample in input.chunks_exact(num_chan * 2) {
        for i in 0..num_chan {
            let off = i * 2;
            let delta = u16::from_le_bytes(sample[off..off + 2].try_into().unwrap());
            let value = (base[i] as u16).wrapping_add(delta);
            base[i] = value as u32;
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn undiff3(input: &[u8], num_chan: usize, base: &mut [u32], output: &mut Vec<u8>) {
    for sample in input.chunks_exact(num_chan * 3) {
        for i in 0..num_chan {
            let off = i * 3;
            let delta = read_u24_le(&sample[off..off + 3]);
            let value = base[i].wrapping_add(delta) & 0x00ff_ffff;
            base[i] = value;
            output.extend_from_slice(&value.to_le_bytes()[..3]);
        }
    }
}

fn undiff4(input: &[u8], num_chan: usize, base: &mut [u32], output: &mut Vec<u8>) {
    for sample in input.chunks_exact(num_chan * 4) {
        for i in 0..num_chan {
            let off = i * 4;
            let delta = u32::from_le_bytes(sample[off..off + 4].try_into().unwrap());
            let value = base[i].wrapping_add(delta);
            base[i] = value;
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn read_u24_le(bytes: &[u8]) -> u32 {
    bytes[0] as u32 | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16)
}

fn round_down(value: usize, factor: usize) -> usize {
    if factor <= 1 {
        value
    } else {
        value - (value % factor)
    }
}

fn round_up(value: usize, factor: usize) -> usize {
    if value != 0 && factor > 1 {
        round_down(value - 1, factor) + factor
    } else {
        value
    }
}

impl<R: Read + Seek> ArchiveReader for FreeArcReader<R> {
    fn list(&mut self) -> Result<Vec<FileEntry>> {
        let mut entries = Vec::with_capacity(self.directory.files.len());

        for file in &self.directory.files {
            entries.push(FileEntry {
                name: self.file_path(file),
                size: file.size,
                compressed_size: 0,
                mtime: Some(file.time as u64),
                is_dir: file.is_dir,
            });
        }

        Ok(entries)
    }

    fn extract(&mut self, entry: &FileEntry, writer: &mut dyn std::io::Write) -> Result<()> {
        let index = self
            .directory
            .files
            .iter()
            .position(|f| self.file_path(f) == entry.name)
            .ok_or_else(|| anyhow!("File not found: {}", entry.name))?;

        let data = self.extract_file(index)?;
        writer.write_all(&data)?;

        Ok(())
    }

    fn extract_all(&mut self, output_dir: &Path) -> Result<()> {
        self.extract_all_with_callback(|progress, is_dir, data| {
            let safe_rel = sanitize_relative_path(&progress.path)?;
            let path = output_dir.join(safe_rel);
            if is_dir {
                std::fs::create_dir_all(&path)?;
            } else {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &data)?;
            }
            Ok(())
        })
    }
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

        let mut reader = FreeArcReader::new(Cursor::new(arc_bytes), None).unwrap();
        let entries = reader.list().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "readme.txt");
        assert_eq!(entries[1].name, "docs/sub/notes.txt");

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
}

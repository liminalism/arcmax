use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::str::FromStr;

use crate::error::{ArcError, Result};
use crate::formats::arcmax::index::CentralDirectory;
use crate::formats::arcmax::wire::{
    BlockHeader, FileEntry, Footer, Locator, FOOTER_SIZE, LOCATOR_SIZE, STREAM_MAGIC,
};
use crate::formats::recovery::{repair_arcmax_archive, repair_arcmax_stream, RecoveryReport};
use crate::method::{CodecPipeline, Method};

/// Progress event emitted by [`ArchiveReader::extract_all`] for each file.
#[derive(Debug, Clone)]
pub struct ExtractProgress {
    /// 0-based index of the file just extracted.
    pub file_index: usize,
    /// Total number of files in the archive.
    pub total_files: usize,
    /// Archive path of the file just extracted.
    pub path: String,
    /// Uncompressed size of the file just extracted.
    pub file_bytes: u64,
    /// Total uncompressed bytes yielded so far (including this file).
    pub total_bytes_done: u64,
    /// Total uncompressed bytes in all files.
    pub total_bytes: u64,
    /// 0-based block id that contained this file.
    pub block_id: u32,
    /// Total number of blocks in the archive.
    pub total_blocks: u32,
}

/// Reads an ArcMax archive from any `Read + Seek` source.
pub struct ArchiveReader<R: Read + Seek> {
    source: R,
    footer: Footer,
    entries: Vec<FileEntry>,
    /// Byte offsets of each block header in the source stream (block_id → offset).
    block_offsets: Vec<u64>,
    /// One-slot block cache: (block_id, decompressed_data).
    ///
    /// Avoids re-decompressing the same solid block when multiple consecutive
    /// calls to `extract()` target files in the same block.
    block_cache: Option<(u32, Vec<u8>)>,
    /// Optional password for decrypting encrypted solid blocks.
    password: Option<Vec<u8>>,
}

impl<R: Read + Seek> ArchiveReader<R> {
    /// Open an archive.
    ///
    /// This reads the locator (last 16 bytes), the footer, and the central
    /// directory. Block data is not read until [`extract`] is called.
    pub fn open(source: R) -> Result<Self> {
        Self::open_with_password(source, None)
    }

    /// Open an archive with an optional password for encrypted blocks.
    pub fn open_with_password(mut source: R, password: Option<Vec<u8>>) -> Result<Self> {
        // Verify stream magic.
        let mut magic = [0u8; 8];
        source.read_exact(&mut magic)?;
        if &magic != STREAM_MAGIC {
            return Err(ArcError::InvalidArchive("bad stream magic"));
        }

        // Seek to the locator at the very end.
        source.seek(SeekFrom::End(-(LOCATOR_SIZE as i64)))?;
        let mut loc_buf = [0u8; LOCATOR_SIZE];
        source.read_exact(&mut loc_buf)?;
        let locator = Locator::deserialize(&loc_buf)?;

        // Read the footer.
        source.seek(SeekFrom::Start(locator.footer_offset))?;
        let mut footer_buf = [0u8; FOOTER_SIZE];
        source.read_exact(&mut footer_buf)?;
        let footer = Footer::deserialize(&footer_buf)?;

        // Read and deserialize the central directory.
        source.seek(SeekFrom::Start(footer.cd_offset))?;
        let cd_len = footer.cd_size as usize;
        let mut cd_bytes = vec![0u8; cd_len];
        source.read_exact(&mut cd_bytes)?;

        // Verify central directory checksum.
        let actual_hash = blake3::hash(&cd_bytes);
        if actual_hash.as_bytes()[..16] != footer.cd_checksum {
            return Err(ArcError::ChecksumMismatch {
                expected: u32::from_le_bytes(footer.cd_checksum[..4].try_into().unwrap()),
                actual: u32::from_le_bytes(actual_hash.as_bytes()[..4].try_into().unwrap()),
            });
        }

        let cd = CentralDirectory::deserialize(&cd_bytes)?;
        let entries: Vec<FileEntry> = cd.entries().to_vec();

        // Build block-offset index: O(1) direct table read when FLAG_BLOCK_OFFSETS
        // is set, or backward-compatible linear block-header scan for older archives.
        let table_bytes_expected = (footer.num_blocks as u64).saturating_mul(8);
        let table_start = footer.cd_offset.saturating_add(footer.cd_size as u64);
        let block_offsets = if (footer.flags & crate::formats::arcmax::wire::FLAG_BLOCK_OFFSETS)
            != 0
            && table_start.saturating_add(table_bytes_expected) <= locator.footer_offset
        {
            source.seek(SeekFrom::Start(table_start))?;
            let mut raw_table = vec![0u8; table_bytes_expected as usize];
            source.read_exact(&mut raw_table)?;
            let mut offs = Vec::with_capacity(footer.num_blocks as usize);
            for chunk in raw_table.chunks_exact(8) {
                offs.push(u64::from_le_bytes(chunk.try_into().unwrap()));
            }
            offs
        } else {
            build_block_offsets(&mut source, footer.num_blocks, &entries)?
        };

        Ok(Self {
            source,
            footer,
            entries,
            block_offsets,
            block_cache: None,
            password,
        })
    }

    /// Whether the archive footer indicates encrypted blocks.
    pub fn is_encrypted(&self) -> bool {
        (self.footer.flags & crate::formats::arcmax::wire::FLAG_ENCRYPTED) != 0
    }

    /// List all file entries in the archive.
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    /// Extract a single file by path, decompressing only the block it lives in.
    ///
    /// Returns `Err` if the path is not found or if BLAKE3 integrity fails.
    pub fn extract(&mut self, path: &str) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.path == path)
            .ok_or_else(|| ArcError::InvalidArchive("path not found in archive"))?
            .clone();

        let block_data = self.decompress_block(entry.block_id)?;

        let start = entry.offset_in_block as usize;
        let end = start + entry.size_in_block as usize;
        if end > block_data.len() {
            return Err(ArcError::InvalidArchive("file extent exceeds block size"));
        }
        let file_bytes = block_data[start..end].to_vec();

        // Verify BLAKE3 integrity.
        let actual_hash = blake3::hash(&file_bytes);
        if actual_hash.as_bytes() != &entry.blake3_hash {
            return Err(ArcError::ChecksumMismatch {
                expected: u32::from_le_bytes(entry.blake3_hash[..4].try_into().unwrap()),
                actual: u32::from_le_bytes(actual_hash.as_bytes()[..4].try_into().unwrap()),
            });
        }

        Ok(file_bytes)
    }

    /// Return the footer (archive metadata).
    pub fn footer(&self) -> &Footer {
        &self.footer
    }

    // --- internal -----------------------------------------------------------

    fn decompress_block(&mut self, block_id: u32) -> Result<&[u8]> {
        // Populate cache on miss, then return a zero-copy borrow of the cached block.
        let cache_hit = matches!(self.block_cache, Some((cached_id, _)) if cached_id == block_id);
        if !cache_hit {
            let offset = *self
                .block_offsets
                .get(block_id as usize)
                .ok_or(ArcError::InvalidArchive("block_id out of range"))?;

            self.source.seek(SeekFrom::Start(offset))?;
            let header = BlockHeader::deserialize(&mut self.source)?;

            let mut compressed = vec![0u8; header.compressed_sz as usize];
            self.source.read_exact(&mut compressed)?;

            // Verify block CRC32.
            let actual_crc = crc32fast::hash(&compressed);
            if actual_crc != header.block_checksum {
                return Err(ArcError::ChecksumMismatch {
                    expected: header.block_checksum,
                    actual: actual_crc,
                });
            }

            let method = Method::from_str(&header.method)
                .map_err(|e| ArcError::InvalidMethod(format!("bad method in block header: {}", e)))?;
            let mut pipeline = match &self.password {
                Some(pw) => CodecPipeline::with_password(method, pw.clone()),
                None => CodecPipeline::new(method),
            };
            let mut decompressed = Vec::new();
            pipeline.decompress(&compressed[..], &mut decompressed)?;

            self.block_cache = Some((block_id, decompressed));
        }

        Ok(self.block_cache.as_ref().unwrap().1.as_slice())
    }

    /// Extract all files, calling `on_file` for each one.
    ///
    /// Unlike calling [`extract`] in a loop, this decompresses each solid block
    /// exactly once regardless of how many files it contains.  Entries are
    /// processed in block order (block 0, then 1, …), which is also their
    /// insertion order.
    ///
    /// `on_file` receives an [`ExtractProgress`] and the file data.  Return an
    /// error from `on_file` to abort early.
    ///
    /// The closure may return any error type `E` as long as `E: From<ArcError>`,
    /// so callers using `anyhow` can use `?` with `with_context()` naturally.
    pub fn extract_all<E, F>(&mut self, mut on_file: F) -> std::result::Result<(), E>
    where
        E: From<ArcError>,
        F: FnMut(ExtractProgress, Vec<u8>) -> std::result::Result<(), E>,
    {
        // Pre-compute totals for progress reporting.
        let total_files = self.entries.len();
        let total_bytes: u64 = self.entries.iter().map(|e| e.original_size).sum();
        let total_blocks = self.footer.num_blocks;

        // Sort entries by (block_id, offset_in_block) so each block is
        // decompressed exactly once in a single sequential pass.
        let mut order: Vec<usize> = (0..total_files).collect();
        order.sort_by_key(|&i| (self.entries[i].block_id, self.entries[i].offset_in_block));

        let mut bytes_done: u64 = 0;

        for (seq_index, &entry_index) in order.iter().enumerate() {
            let entry = self.entries[entry_index].clone();

            let block_data = self.decompress_block(entry.block_id)?;

            let start = entry.offset_in_block as usize;
            let end = start + entry.size_in_block as usize;
            if end > block_data.len() {
                return Err(ArcError::InvalidArchive("file extent exceeds block size").into());
            }
            let file_bytes = block_data[start..end].to_vec();

            // Verify BLAKE3 integrity.
            let actual_hash = blake3::hash(&file_bytes);
            if actual_hash.as_bytes() != &entry.blake3_hash {
                return Err(ArcError::ChecksumMismatch {
                    expected: u32::from_le_bytes(entry.blake3_hash[..4].try_into().unwrap()),
                    actual: u32::from_le_bytes(actual_hash.as_bytes()[..4].try_into().unwrap()),
                }
                .into());
            }

            bytes_done += entry.original_size;

            on_file(
                ExtractProgress {
                    file_index: seq_index,
                    total_files,
                    path: entry.path,
                    file_bytes: entry.original_size,
                    total_bytes_done: bytes_done,
                    total_bytes,
                    block_id: entry.block_id,
                    total_blocks,
                },
                file_bytes,
            )?;
        }

        Ok(())
    }
}

impl<R: Read + Write + Seek> ArchiveReader<R> {
    /// Verify and repair this archive stream in place using its Reed-Solomon
    /// `AMXR` recovery record, then reload metadata if repairs were performed.
    pub fn verify_and_repair(&mut self) -> Result<RecoveryReport> {
        let report = repair_arcmax_stream(&mut self.source)?;
        if report.repaired_shards > 0 || report.locator_repaired || report.footer_repaired {
            self.source.seek(SeekFrom::Start(0))?;
            // Reload footer, entries, and block offsets from the repaired stream.
            self.source.seek(SeekFrom::End(-(LOCATOR_SIZE as i64)))?;
            let mut loc_buf = [0u8; LOCATOR_SIZE];
            self.source.read_exact(&mut loc_buf)?;
            let locator = Locator::deserialize(&loc_buf)?;

            self.source.seek(SeekFrom::Start(locator.footer_offset))?;
            let mut footer_buf = [0u8; FOOTER_SIZE];
            self.source.read_exact(&mut footer_buf)?;
            let footer = Footer::deserialize(&footer_buf)?;

            self.source.seek(SeekFrom::Start(footer.cd_offset))?;
            let mut cd_bytes = vec![0u8; footer.cd_size as usize];
            self.source.read_exact(&mut cd_bytes)?;
            let cd = CentralDirectory::deserialize(&cd_bytes)?;
            let entries = cd.entries().to_vec();
            let block_offsets = build_block_offsets(&mut self.source, footer.num_blocks, &entries)?;

            self.footer = footer;
            self.entries = entries;
            self.block_offsets = block_offsets;
            self.block_cache = None;
        }
        Ok(report)
    }
}

impl ArchiveReader<std::fs::File> {
    /// Locate the `AMXR` recovery record (via `Footer` or EOF backward scan),
    /// verify per-shard CRC-32s, and repair corrupted data blocks, central
    /// directory, `Footer`, and `Locator` in place.
    pub fn repair_archive(path: &Path) -> Result<RecoveryReport> {
        repair_arcmax_archive(path)
    }
}

/// Scan block headers in sequence to build a `block_id → file offset` table.
///
/// Block headers are written consecutively starting right after the stream
/// magic (at offset 8). Each header is followed by `compressed_sz` bytes of
/// payload. We scan until we have found all `num_blocks` blocks or run out of
/// data before reaching `cd_offset`.
fn build_block_offsets<R: Read + Seek>(
    source: &mut R,
    num_blocks: u32,
    entries: &[FileEntry],
) -> Result<Vec<u64>> {
    if num_blocks == 0 {
        return Ok(Vec::new());
    }

    // Determine the upper bound: the smallest `offset_in_block` plus its
    // `block_id` entry's block start. We simply scan from offset 8 (after
    // stream magic) and collect in order.
    source.seek(SeekFrom::Start(STREAM_MAGIC.len() as u64))?;

    let mut offsets = Vec::with_capacity(num_blocks as usize);

    for _ in 0..num_blocks {
        let here = source.stream_position()?;
        offsets.push(here);

        let header = BlockHeader::deserialize(source)?;
        // Skip over the compressed payload.
        source.seek(SeekFrom::Current(header.compressed_sz as i64))?;
    }

    let _ = entries; // entries are not needed for offset scan
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::arcmax::writer::ArchiveWriter;
    use crate::formats::volume::VolumeReader;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arcmax_rec_reader_test_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn recovery_repairs_data_cd_footer_and_locator_in_place() {
        let root = temp_dir("repair_all");
        let arc_path = root.join("protected.arc");

        let file_a = b"ArcMax Reed-Solomon recovery payload A! ".repeat(500);
        let file_b = b"Second file inside solid block B. ".repeat(400);

        {
            let f = std::fs::File::create(&arc_path).unwrap();
            let mut w = ArchiveWriter::new(f)
                .unwrap()
                .with_method(Method::Store)
                .with_recovery_percent(20);
            w.add_file("a.txt", &file_a).unwrap();
            w.add_file("b.bin", &file_b).unwrap();
            w.finish().unwrap();
        }

        // Read Locator & Footer positions, then corrupt data block, central directory, Footer, AND Locator!
        let mut raw = std::fs::read(&arc_path).unwrap();
        let file_len = raw.len();
        let loc = Locator::deserialize(&raw[file_len - LOCATOR_SIZE..].try_into().unwrap()).unwrap();
        let footer_off = loc.footer_offset as usize;
        let footer =
            Footer::deserialize(&raw[footer_off..footer_off + FOOTER_SIZE].try_into().unwrap())
                .unwrap();
        let cd_off = footer.cd_offset as usize;

        // 1. Corrupt bytes inside the data block payload (after STREAM_MAGIC + BlockHeader)
        for b in &mut raw[80..180] {
            *b ^= 0xFF;
        }
        // 2. Corrupt bytes inside the Central Directory
        raw[cd_off + 2] ^= 0xA5;
        // 3. Corrupt Footer bytes
        raw[footer_off + 2] ^= 0x5A;
        raw[footer_off + 12] ^= 0x3C;
        // 4. Wipe Locator completely!
        for b in &mut raw[file_len - LOCATOR_SIZE..] {
            *b = 0x00;
        }
        std::fs::write(&arc_path, &raw).unwrap();

        // Opening must fail before repair
        assert!(ArchiveReader::open(std::fs::File::open(&arc_path).unwrap()).is_err());

        // Repair in place via EOF backward scan
        let report = ArchiveReader::repair_archive(&arc_path).unwrap();
        assert!(report.shards_checked > 0);
        assert!(report.corrupted_shards >= 2);
        assert_eq!(report.repaired_shards, report.corrupted_shards);
        assert!(report.footer_repaired);
        assert!(report.locator_repaired);
        assert!(report.bytes_repaired > 0);

        // Now archive opens and extracts identically!
        let mut reader = ArchiveReader::open(std::fs::File::open(&arc_path).unwrap()).unwrap();
        assert_eq!(reader.extract("a.txt").unwrap(), file_a);
        assert_eq!(reader.extract("b.bin").unwrap(), file_b);

        // Corrupt a data byte while ArchiveReader<File> is open and repair via verify_and_repair()
        let mut rw_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&arc_path)
            .unwrap();
        let mut rw_reader = ArchiveReader::open(rw_file.try_clone().unwrap()).unwrap();
        rw_file.seek(SeekFrom::Start(100)).unwrap();
        rw_file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        rw_file.flush().unwrap();

        let report2 = rw_reader.verify_and_repair().unwrap();
        assert_eq!(report2.corrupted_shards, 1);
        assert_eq!(report2.repaired_shards, 1);
        assert!(!report2.locator_repaired);
        assert!(!report2.footer_repaired);
        assert_eq!(rw_reader.extract("a.txt").unwrap(), file_a);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn arcmax_multi_volume_roundtrip() {
        let root = temp_dir("multivol");
        let base = root.join("split.arc");

        let payload_a = b"Multi-volume ArcMax test block alpha ".repeat(300);
        let payload_b = b"Multi-volume ArcMax test block beta! ".repeat(250);

        let paths = {
            let mut w = ArchiveWriter::create_volumes(&base, 4096)
                .unwrap()
                .with_method(Method::Store);
            w.add_file("alpha.txt", &payload_a).unwrap();
            w.add_file("sub/beta.txt", &payload_b).unwrap();
            let vw = w.finish().unwrap();
            vw.finish_volumes().unwrap()
        };

        assert!(paths.len() >= 3, "expected >=3 volumes, got {}", paths.len());
        let vr = VolumeReader::open(&paths[0]).unwrap();
        let mut reader = ArchiveReader::open(vr).unwrap();
        assert_eq!(reader.extract("alpha.txt").unwrap(), payload_a);
        assert_eq!(reader.extract("sub/beta.txt").unwrap(), payload_b);

        let _ = std::fs::remove_dir_all(&root);
    }
}

use std::io::{Read, Seek, SeekFrom};

use anyhow::{anyhow, Result};

pub use crate::formats::arcmax::{
    ArchiveReader, ArchiveWriter, ExtractProgress, FileEntry, Footer, Locator, WriteProgress,
};
pub use crate::formats::freearc::reader::FreeArcReader;
pub use crate::formats::freearc::writer::{ArchiveOptions as FreeArcOptions, FreeArcWriter};
pub use crate::formats::sea_arc::{crc16_arc, SeaArcEntry, SeaArcReader};

/// Detected `.arc` container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Custom ArcMax container (`ARCMAX\x01\x00`).
    ArcMax,
    /// Standard FreeArc container (`ArC\x01`).
    FreeArc,
    /// Classic SEA ARC / PKARC container (`0x1A` + method 1..=9).
    SeaArc,
}

impl ArchiveFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            ArchiveFormat::ArcMax => "ArcMax (.arc)",
            ArchiveFormat::FreeArc => "FreeArc (.arc)",
            ArchiveFormat::SeaArc => "SEA ARC (.arc)",
        }
    }
}

/// Summary metadata for a single file entry across any supported `.arc` format.
#[derive(Debug, Clone)]
pub struct UnifiedEntry {
    pub path: String,
    pub original_size: u64,
    pub is_dir: bool,
    pub method: String,
}

/// Unified reader that auto-detects ArcMax, FreeArc, and Classic SEA ARC archives.
pub enum AnyArchiveReader<R: Read + Seek> {
    ArcMax(ArchiveReader<R>),
    FreeArc(FreeArcReader<R>),
    SeaArc(SeaArcReader<R>),
}

impl<R: Read + Seek> AnyArchiveReader<R> {
    /// Auto-detect the archive format and open the archive.
    pub fn open(mut source: R, password: Option<String>) -> Result<Self> {
        let mut magic = [0u8; 8];
        source.seek(SeekFrom::Start(0))?;
        let n = source.read(&mut magic)?;
        source.seek(SeekFrom::Start(0))?;

        // 1. ArcMax container (`ARCMAX\x01\x00`).
        if n == 8 && &magic == crate::formats::arcmax::wire::STREAM_MAGIC {
            let reader = ArchiveReader::open(source)?;
            return Ok(Self::ArcMax(reader));
        }

        // 2. FreeArc container (`ArC\x01` footer descriptor near EOF).
        if FreeArcReader::probe(&mut source) {
            source.seek(SeekFrom::Start(0))?;
            let reader = FreeArcReader::new(source, password)?;
            return Ok(Self::FreeArc(reader));
        }

        // 3. Classic SEA ARC / PKARC (`0x1A` + valid header).
        if SeaArcReader::probe(&mut source) {
            source.seek(SeekFrom::Start(0))?;
            let reader = SeaArcReader::open(source)?;
            return Ok(Self::SeaArc(reader));
        }

        Err(anyhow!(
            "Unrecognized archive format (not ArcMax, FreeArc, or Classic SEA ARC)"
        ))
    }

    pub fn format(&self) -> ArchiveFormat {
        match self {
            Self::ArcMax(_) => ArchiveFormat::ArcMax,
            Self::FreeArc(_) => ArchiveFormat::FreeArc,
            Self::SeaArc(_) => ArchiveFormat::SeaArc,
        }
    }

    pub fn entries(&self) -> Vec<UnifiedEntry> {
        match self {
            Self::ArcMax(r) => r
                .entries()
                .iter()
                .map(|e| UnifiedEntry {
                    path: e.path.clone(),
                    original_size: e.original_size,
                    is_dir: false,
                    method: format!("block #{}", e.block_id),
                })
                .collect(),
            Self::FreeArc(r) => r
                .directory
                .files
                .iter()
                .map(|f| {
                    let method = f
                        .data_block_index
                        .and_then(|bi| r.directory.data_blocks.get(bi))
                        .map(|b| b.compressor.clone())
                        .unwrap_or_else(|| if f.is_dir { "dir".into() } else { "stored".into() });
                    UnifiedEntry {
                        path: r.file_path(f),
                        original_size: f.size,
                        is_dir: f.is_dir,
                        method,
                    }
                })
                .collect(),
            Self::SeaArc(r) => r
                .entries()
                .iter()
                .map(|e| UnifiedEntry {
                    path: e.name.clone(),
                    original_size: e.original_size as u64,
                    is_dir: false,
                    method: e.method_name().to_string(),
                })
                .collect(),
        }
    }

    pub fn block_count(&self) -> usize {
        match self {
            Self::ArcMax(r) => r.footer().num_blocks as usize,
            Self::FreeArc(r) => r.directory.data_blocks.len(),
            Self::SeaArc(r) => r.entries().len(),
        }
    }

    /// Extract every entry, invoking `on_entry(progress, is_dir, bytes)` for each.
    pub fn extract_all<F>(&mut self, mut on_entry: F) -> Result<()>
    where
        F: FnMut(ExtractProgress, bool, Vec<u8>) -> Result<()>,
    {
        match self {
            Self::ArcMax(r) => r.extract_all(|progress, data| on_entry(progress, false, data)),
            Self::FreeArc(r) => r.extract_all_with_callback(on_entry),
            Self::SeaArc(r) => {
                r.extract_all_with_callback(|progress, data| on_entry(progress, false, data))
            }
        }
    }

    /// Stream-extract every entry directly to `dest_dir`, invoking `on_progress`
    /// as each file finishes. Uses constant-memory streaming pipelines for large
    /// FreeArc solid blocks.
    pub fn extract_to_dir<F>(&mut self, dest_dir: &std::path::Path, mut on_progress: F) -> Result<usize>
    where
        F: FnMut(ExtractProgress),
    {
        match self {
            Self::FreeArc(r) => {
                let (count, _) = r.process_all_streaming(Some(dest_dir), on_progress)?;
                Ok(count)
            }
            Self::ArcMax(_) | Self::SeaArc(_) => {
                let mut count = 0usize;
                self.extract_all(|progress, is_dir, data| {
                    let safe_rel = sanitize_entry_path(&progress.path)?;
                    let dest = dest_dir.join(safe_rel);
                    if is_dir {
                        std::fs::create_dir_all(&dest)?;
                    } else {
                        if let Some(parent) = dest.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::write(&dest, &data)?;
                        count += 1;
                    }
                    on_progress(progress);
                    Ok(())
                })?;
                Ok(count)
            }
        }
    }

    /// Verify integrity of every block/file without writing to disk, invoking
    /// `on_progress` as each file finishes. Uses constant-memory streaming
    /// pipelines for large FreeArc solid blocks.
    pub fn verify_with_progress<F>(&mut self, mut on_progress: F) -> Result<(usize, u64)>
    where
        F: FnMut(ExtractProgress),
    {
        match self {
            Self::FreeArc(r) => r.process_all_streaming(None, on_progress),
            Self::ArcMax(r) => {
                let mut count = 0usize;
                let mut bytes = 0u64;
                r.extract_all(|p, _| -> Result<()> {
                    count += 1;
                    bytes += p.file_bytes;
                    on_progress(p);
                    Ok(())
                })?;
                Ok((count, bytes))
            }
            Self::SeaArc(r) => {
                let mut count = 0usize;
                let mut bytes = 0u64;
                r.extract_all_with_callback(|p, _| {
                    count += 1;
                    bytes += p.file_bytes;
                    on_progress(p);
                    Ok(())
                })?;
                Ok((count, bytes))
            }
        }
    }

    /// Verify integrity of every block/file without writing to disk.
    /// Returns `(file_count, total_uncompressed_bytes)`.
    pub fn verify_all(&mut self) -> Result<(usize, u64)> {
        self.verify_with_progress(|_| {})
    }
}

/// Sanitize a relative archive entry path to prevent directory traversal.
pub fn sanitize_entry_path(raw: &str) -> Result<std::path::PathBuf> {
    crate::formats::freearc::reader::sanitize_relative_path(raw)
}

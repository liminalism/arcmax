use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{ArcError, Result};

pub use crate::formats::arcmax::{
    ArchiveReader, ArchiveReader as ArcMaxReader, ArchiveWriter, ArchiveWriter as ArcMaxWriter,
    ExtractProgress, FileEntry, Footer, Locator, WriteProgress,
};
pub use crate::formats::freearc::reader::FreeArcReader;
pub use crate::formats::freearc::writer::{ArchiveOptions as FreeArcOptions, FreeArcWriter};
pub use crate::formats::sea_arc::{crc16_arc, SeaArcEntry, SeaArcReader};
pub use crate::formats::{
    build_sfx, extract_sfx_entries, probe_sfx, read_sfx_config, read_sfx_config_file,
    resolve_sfx_dir, run_post_extract, OverwriteDecision, RecoveryReport, SfxConfig, SfxLayout,
    SfxOverwriteMode, SfxReport, SfxSliceReader, VolumeReader, VolumeWriter,
};

/// Verify and repair an ArcMax (`AMXR`) or FreeArc (`BlockType::Recovery`)
/// archive file in place using its Reed-Solomon recovery record.
pub fn repair_archive(path: &Path) -> Result<RecoveryReport> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 8];
    let n = file.read(&mut magic)?;
    if n == 8 && &magic == crate::formats::arcmax::wire::STREAM_MAGIC {
        return crate::formats::recovery::repair_arcmax_archive(path);
    }
    file.seek(SeekFrom::Start(0))?;
    if (n >= 4 && &magic[..4] == crate::formats::freearc::constants::ARC_SIGNATURE)
        || FreeArcReader::probe(&mut file)
    {
        return FreeArcReader::repair_file(path);
    }
    drop(file);

    // If both header and EOF footer probes fail (e.g. both offset 0 and EOF
    // were damaged), try locating an AMXR or FreeArc recovery record via
    // backward scan.
    match crate::formats::recovery::repair_arcmax_archive(path) {
        Ok(report) => Ok(report),
        Err(arcmax_err) => FreeArcReader::repair_file(path).map_err(|freearc_err| {
            ArcError::Archive(format!(
                "Failed to repair archive as ArcMax ({arcmax_err}) or FreeArc ({freearc_err})"
            ))
        }),
    }
}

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

/// Underlying seekable reader opened by [`AnyArchiveReader::open_file`].
pub enum ArchiveSource {
    File(std::fs::File),
    Volumes(VolumeReader),
    SfxSlice(SfxSliceReader<std::fs::File>),
}

impl Read for ArchiveSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(f) => f.read(buf),
            Self::Volumes(v) => v.read(buf),
            Self::SfxSlice(s) => s.read(buf),
        }
    }
}

impl Seek for ArchiveSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::File(f) => f.seek(pos),
            Self::Volumes(v) => v.seek(pos),
            Self::SfxSlice(s) => s.seek(pos),
        }
    }
}

/// Unified reader that auto-detects ArcMax, FreeArc, and Classic SEA ARC archives.
pub enum AnyArchiveReader<R: Read + Seek> {
    ArcMax(ArchiveReader<R>),
    FreeArc(FreeArcReader<R>),
    SeaArc(SeaArcReader<R>),
}

impl AnyArchiveReader<VolumeReader> {
    /// Open a multi-volume archive starting at `first_volume` (e.g. `archive.arc.001`).
    pub fn open_volumes(first_volume: &Path, password: Option<&str>) -> Result<Self> {
        let reader = VolumeReader::open(first_volume)?;
        Self::open(reader, password.map(str::to_string))
    }
}

impl AnyArchiveReader<ArchiveSource> {
    /// Open an archive path, automatically detecting `.001` / `.part001.<ext>`
    /// multi-volume splits in addition to single-file archives.
    pub fn open_file(path: &Path, password: Option<&str>) -> Result<Self> {
        let source = if let Some(first_vol) = VolumeReader::resolve_first_volume(path) {
            ArchiveSource::Volumes(VolumeReader::open(&first_vol)?)
        } else {
            let mut file = std::fs::File::open(path)?;
            if let Some(layout) = crate::formats::sfx::probe_sfx(&mut file) {
                ArchiveSource::SfxSlice(SfxSliceReader::new(
                    file,
                    layout.archive_offset,
                    layout.archive_len,
                )?)
            } else {
                ArchiveSource::File(file)
            }
        };
        Self::open(source, password.map(str::to_string))
    }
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

        Err(ArcError::InvalidArchive(
            "unrecognized archive format (not ArcMax, FreeArc, or Classic SEA ARC)",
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
    crate::formats::freearc::reader::sanitize_relative_path(raw).map_err(ArcError::from_anyhow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Method;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arcmax_archive_mod_test_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn any_archive_reader_opens_multi_volume_and_auto_detects_dot_001() {
        let root = temp_dir("open_vols");
        let base = root.join("bundle.arc");
        let file1 = b"First volume file payload! ".repeat(250);
        let file2 = b"Second volume file payload! ".repeat(250);

        let paths = {
            let mut w = ArchiveWriter::create_volumes(&base, 4096)
                .unwrap()
                .with_method(Method::Store)
                .with_recovery_percent(10);
            w.add_file("one.txt", &file1).unwrap();
            w.add_file("two.txt", &file2).unwrap();
            w.finish().unwrap().finish_volumes().unwrap()
        };
        assert!(paths.len() >= 3);

        // Open explicitly via open_volumes
        let mut r1 = AnyArchiveReader::open_volumes(&paths[0], None).unwrap();
        assert_eq!(r1.format(), ArchiveFormat::ArcMax);
        assert_eq!(r1.entries().len(), 2);
        assert_eq!(r1.verify_all().unwrap().0, 2);

        // Open via open_file with .001 path
        let mut r2 = AnyArchiveReader::open_file(&paths[0], None).unwrap();
        let out_dir = root.join("extracted");
        assert_eq!(r2.extract_to_dir(&out_dir, |_| {}).unwrap(), 2);
        assert_eq!(std::fs::read(out_dir.join("one.txt")).unwrap(), file1);
        assert_eq!(std::fs::read(out_dir.join("two.txt")).unwrap(), file2);

        // Open via open_file with base path (`bundle.arc` auto-resolves `bundle.arc.001`)
        let mut r3 = AnyArchiveReader::open_file(&base, None).unwrap();
        assert_eq!(r3.verify_all().unwrap().0, 2);

        let _ = std::fs::remove_dir_all(&root);
    }
}

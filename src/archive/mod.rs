use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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
            let reader =
                ArchiveReader::open_with_password(source, password.map(String::into_bytes))?;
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

    /// Return high-level summary metadata about this archive (format, entry
    /// counts, total uncompressed bytes, encryption status, and methods).
    pub fn info(&self) -> ArchiveInfo {
        let entries = self.entries();
        let total_uncompressed_bytes: u64 = entries.iter().map(|e| e.original_size).sum();
        let encrypted = match self {
            Self::ArcMax(r) => r.is_encrypted(),
            Self::FreeArc(r) => {
                let block_enc = r.directory.data_blocks.iter().any(|b| {
                    crate::formats::freearc::utils::parse_codec_chain(&b.compressor)
                        .iter()
                        .any(|s| crate::formats::freearc::reader::is_encryption_codec(&s.name))
                });
                let ctrl_enc = r.footer.control_blocks.iter().any(|b| {
                    crate::formats::freearc::utils::parse_codec_chain(&b.compressor)
                        .iter()
                        .any(|s| crate::formats::freearc::reader::is_encryption_codec(&s.name))
                });
                block_enc || ctrl_enc
            }
            Self::SeaArc(_) => false,
        };

        let mut methods_set = BTreeSet::new();
        match self {
            Self::ArcMax(_) => {
                for e in &entries {
                    methods_set.insert(e.method.clone());
                }
            }
            Self::FreeArc(r) => {
                for b in &r.directory.data_blocks {
                    methods_set.insert(b.compressor.clone());
                }
            }
            Self::SeaArc(r) => {
                for e in r.entries() {
                    methods_set.insert(e.method_name().to_string());
                }
            }
        }

        ArchiveInfo {
            format: self.format(),
            entry_count: entries.len(),
            total_uncompressed_bytes,
            block_count: self.block_count(),
            encrypted,
            methods: methods_set.into_iter().collect(),
        }
    }

    /// Extract a single file entry by normalized archive path into memory,
    /// decompressing only the solid block / entry that contains it.
    pub fn extract_entry(&mut self, path: &str) -> Result<Vec<u8>> {
        let target = path.replace('\\', "/");
        let target = target.trim_start_matches('/');
        match self {
            Self::ArcMax(r) => {
                let exact = r
                    .entries()
                    .iter()
                    .find(|e| e.path.replace('\\', "/").trim_start_matches('/') == target)
                    .map(|e| e.path.clone())
                    .ok_or_else(|| ArcError::EntryNotFound(target.to_string()))?;
                r.extract(&exact)
            }
            Self::FreeArc(r) => {
                let idx = r
                    .directory
                    .files
                    .iter()
                    .position(|f| {
                        !f.is_dir && r.file_path(f).replace('\\', "/").trim_start_matches('/') == target
                    })
                    .ok_or_else(|| ArcError::EntryNotFound(target.to_string()))?;
                r.extract_file(idx)
            }
            Self::SeaArc(r) => {
                let idx = r
                    .entries()
                    .iter()
                    .position(|e| e.name.replace('\\', "/").trim_start_matches('/') == target)
                    .ok_or_else(|| ArcError::EntryNotFound(target.to_string()))?;
                r.extract_entry(idx)
            }
        }
    }

    /// Extract entries to `dest_dir` enforcing [`ExtractionLimits`] (entry count,
    /// per-entry and total byte caps, include/exclude globs, overwrite policy,
    /// and cooperative cancellation).
    pub fn extract_to_dir_with_limits<F>(
        &mut self,
        dest_dir: &Path,
        limits: &ExtractionLimits,
        mut on_progress: F,
    ) -> Result<usize>
    where
        F: FnMut(ExtractProgress),
    {
        // Pre-flight entry count and declared size validation for untrusted archives.
        let entries = self.entries();
        let mut selected_count = 0usize;
        let mut declared_total = 0u64;
        for e in &entries {
            if !limits.matches_path(&e.path) {
                continue;
            }
            if !e.is_dir {
                selected_count += 1;
                if let Some(max_entries) = limits.max_entries {
                    if selected_count > max_entries {
                        return Err(ArcError::LimitExceeded(format!(
                            "archive entry count exceeds limit of {max_entries}"
                        )));
                    }
                }
                if let Some(max_entry) = limits.max_entry_bytes {
                    if e.original_size > max_entry {
                        return Err(ArcError::LimitExceeded(format!(
                            "entry '{}' size {} exceeds per-entry limit of {max_entry} bytes",
                            e.path, e.original_size
                        )));
                    }
                }
                declared_total = declared_total.saturating_add(e.original_size);
                if let Some(max_total) = limits.max_total_bytes {
                    if declared_total > max_total {
                        return Err(ArcError::LimitExceeded(format!(
                            "archive total uncompressed size exceeds limit of {max_total} bytes"
                        )));
                    }
                }
            }
        }

        let mut written_files = 0usize;
        let mut written_bytes = 0u64;

        self.extract_all(|progress, is_dir, data| {
            if let Some(ref cancel) = limits.cancel {
                if cancel.load(Ordering::Relaxed) {
                    return Err(ArcError::Cancelled);
                }
            }
            if !limits.matches_path(&progress.path) {
                return Ok(());
            }
            let safe_rel = sanitize_entry_path(&progress.path)?;
            let dest = dest_dir.join(safe_rel);
            if is_dir {
                std::fs::create_dir_all(&dest)?;
                on_progress(progress);
                return Ok(());
            }

            if let Some(max_entry) = limits.max_entry_bytes {
                if data.len() as u64 > max_entry {
                    return Err(ArcError::LimitExceeded(format!(
                        "entry '{}' extracted size {} exceeds limit of {max_entry} bytes",
                        progress.path,
                        data.len()
                    )));
                }
            }
            written_bytes = written_bytes.saturating_add(data.len() as u64);
            if let Some(max_total) = limits.max_total_bytes {
                if written_bytes > max_total {
                    return Err(ArcError::LimitExceeded(format!(
                        "total extracted bytes {written_bytes} exceeds limit of {max_total} bytes"
                    )));
                }
            }
            if let Some(max_entries) = limits.max_entries {
                if written_files + 1 > max_entries {
                    return Err(ArcError::LimitExceeded(format!(
                        "extracted file count exceeds limit of {max_entries}"
                    )));
                }
            }

            if dest.exists() {
                match limits.overwrite {
                    OverwritePolicy::Overwrite => {}
                    OverwritePolicy::Skip => {
                        on_progress(progress);
                        return Ok(());
                    }
                    OverwritePolicy::Error => {
                        return Err(ArcError::Io(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("destination already exists: {}", dest.display()),
                        )));
                    }
                }
            }

            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dest, &data)?;
            written_files += 1;
            on_progress(progress);
            Ok(())
        })?;

        Ok(written_files)
    }
}

/// High-level summary metadata returned by [`probe_archive`] or [`AnyArchiveReader::info`].
#[derive(Debug, Clone)]
pub struct ArchiveInfo {
    pub format: ArchiveFormat,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub block_count: usize,
    pub encrypted: bool,
    pub methods: Vec<String>,
}

/// Probe any seekable stream to inspect format, entries, encryption, and methods
/// without extracting file payloads.
pub fn probe_archive<R: Read + Seek>(source: R, password: Option<&str>) -> Result<ArchiveInfo> {
    let reader = AnyArchiveReader::open(source, password.map(str::to_string))?;
    Ok(reader.info())
}

/// Probe an archive file on disk (including `.001` volumes and SFX executables).
pub fn probe_archive_file(path: &Path, password: Option<&str>) -> Result<ArchiveInfo> {
    let reader = AnyArchiveReader::open_file(path, password)?;
    Ok(reader.info())
}

/// Policy for handling existing destination files during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverwritePolicy {
    /// Overwrite existing files (default).
    #[default]
    Overwrite,
    /// Keep existing files untouched and skip overwriting.
    Skip,
    /// Return an `AlreadyExists` I/O error if a destination file already exists.
    Error,
}

impl OverwritePolicy {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "always" | "overwrite" | "force" => Ok(Self::Overwrite),
            "skip" | "never" => Ok(Self::Skip),
            "error" | "fail" => Ok(Self::Error),
            other => Err(ArcError::InvalidMethod(format!(
                "unknown overwrite policy '{other}' (expected overwrite|skip|error)"
            ))),
        }
    }
}

/// Safety caps, glob filters, overwrite behavior, and cancellation for extraction.
#[derive(Debug, Clone, Default)]
pub struct ExtractionLimits {
    /// Maximum number of files permitted to be extracted.
    pub max_entries: Option<usize>,
    /// Maximum uncompressed bytes permitted for any single file.
    pub max_entry_bytes: Option<u64>,
    /// Maximum cumulative uncompressed bytes permitted across the extraction.
    pub max_total_bytes: Option<u64>,
    /// Overwrite behavior when a target path already exists.
    pub overwrite: OverwritePolicy,
    /// Optional include glob patterns (if non-empty, only matching paths are extracted).
    pub include: Vec<String>,
    /// Optional exclude glob patterns (matching paths are skipped).
    pub exclude: Vec<String>,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ExtractionLimits {
    pub fn matches_path(&self, raw_path: &str) -> bool {
        let normalized = raw_path.replace('\\', "/");
        let path = normalized.trim_start_matches('/');
        if !self.include.is_empty() && !self.include.iter().any(|pat| glob_match(pat, path)) {
            return false;
        }
        if self.exclude.iter().any(|pat| glob_match(pat, path)) {
            return false;
        }
        true
    }
}

/// Lightweight glob matcher supporting `*` (within segment), `**` (across `/`),
/// and `?` (single char).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat = pattern.replace('\\', "/");
    let text = path.replace('\\', "/");

    // Convenience: patterns without '/' like "*.png" match either the full path
    // or the basename (just like tar/zip/rg CLI globs).
    if !pat.contains('/') {
        let basename = text.rsplit('/').next().unwrap_or(&text);
        if glob_match_inner(pat.as_bytes(), basename.as_bytes()) {
            return true;
        }
    }
    glob_match_inner(pat.as_bytes(), text.as_bytes())
}

fn glob_match_inner(pat: &[u8], text: &[u8]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    // Handle "**/" or trailing "**"
    if pat.starts_with(b"**") {
        let rest = if pat.len() >= 3 && pat[2] == b'/' {
            &pat[3..]
        } else {
            &pat[2..]
        };
        if glob_match_inner(rest, text) {
            return true;
        }
        for i in 0..text.len() {
            if glob_match_inner(rest, &text[i + 1..]) {
                return true;
            }
        }
        return false;
    }
    match pat[0] {
        b'*' => {
            if glob_match_inner(&pat[1..], text) {
                return true;
            }
            if !text.is_empty() && text[0] != b'/' {
                return glob_match_inner(pat, &text[1..]);
            }
            false
        }
        b'?' => !text.is_empty() && text[0] != b'/' && glob_match_inner(&pat[1..], &text[1..]),
        ch => !text.is_empty() && text[0] == ch && glob_match_inner(&pat[1..], &text[1..]),
    }
}

/// High-level compression presets that choose sensible codec pipelines without
/// requiring users to memorize raw method strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// No compression (store raw bytes).
    Store,
    /// Prioritize maximum compression throughput and minimal latency.
    Fast,
    /// Good ratio with fast compression and decompression (recommended default).
    Balanced,
    /// High compression ratio using stronger settings.
    Max,
    /// Maximum compression ratio for archival storage.
    Ultra,
}

impl Preset {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "store" | "none" | "0" => Ok(Self::Store),
            "fast" | "1" => Ok(Self::Fast),
            "balanced" | "normal" | "default" | "5" => Ok(Self::Balanced),
            "max" | "high" | "7" => Ok(Self::Max),
            "ultra" | "9" => Ok(Self::Ultra),
            other => Err(ArcError::InvalidMethod(format!(
                "unknown preset '{other}' (expected store|fast|balanced|max|ultra)"
            ))),
        }
    }

    /// Resolve this preset into a concrete ArcMax [`crate::Method`].
    pub fn arcmax_method(self) -> crate::Method {
        use crate::codec::lzma::LzmaOptions;
        use crate::Method;
        match self {
            Self::Store => Method::Store,
            Self::Fast => {
                #[cfg(feature = "lz4")]
                {
                    Method::Lz4(crate::codec::lz4::Lz4Options::default())
                }
                #[cfg(all(not(feature = "lz4"), feature = "zstd"))]
                {
                    Method::Zstd(crate::codec::zstd::ZstdOptions { level: 1 })
                }
                #[cfg(all(not(feature = "lz4"), not(feature = "zstd")))]
                {
                    Method::Tornado(
                        crate::codec::tornado::TornadoOptions::preset(1).unwrap_or_default(),
                    )
                }
            }
            Self::Balanced => {
                #[cfg(feature = "zstd")]
                {
                    Method::Zstd(crate::codec::zstd::ZstdOptions { level: 6 })
                }
                #[cfg(not(feature = "zstd"))]
                {
                    Method::Lzma(LzmaOptions {
                        level: Some(5),
                        dict_size: 16 * 1024 * 1024,
                        ..LzmaOptions::default()
                    })
                }
            }
            Self::Max => {
                #[cfg(feature = "zstd")]
                {
                    Method::Zstd(crate::codec::zstd::ZstdOptions { level: 19 })
                }
                #[cfg(not(feature = "zstd"))]
                {
                    Method::Lzma(LzmaOptions {
                        level: Some(7),
                        dict_size: 32 * 1024 * 1024,
                        ..LzmaOptions::default()
                    })
                }
            }
            Self::Ultra => Method::Lzma(LzmaOptions {
                level: Some(9),
                dict_size: 64 * 1024 * 1024,
                ..LzmaOptions::default()
            }),
        }
    }

    /// Resolve this preset into a FreeArc `(method_string, compression_level)` pair.
    pub fn freearc_spec(self) -> (&'static str, i32) {
        match self {
            Self::Store => ("storing", 0),
            Self::Fast => ("tor:3", 3),
            Self::Balanced => ("rep:16m+exe+delta+lzma:16m", 5),
            Self::Max => ("rep:32m+exe+delta+lzma:32m", 7),
            Self::Ultra => ("rep:64m+exe+delta+lzma:64m", 9),
        }
    }
}

enum BuilderInput {
    File {
        disk_path: PathBuf,
        archive_path: String,
        type_group: u8,
    },
    Dir {
        archive_path: String,
        mtime_unix: u32,
    },
    Bytes {
        archive_path: String,
        data: Vec<u8>,
        type_group: u8,
    },
}

/// High-level ergonomic builder for creating ArcMax or FreeArc archives with
/// presets, bounded memory, parallelism, encryption, and file-type grouping.
pub struct ArchiveBuilder {
    format: ArchiveFormat,
    preset: Option<Preset>,
    method: Option<crate::Method>,
    freearc_compression: Option<String>,
    freearc_level: i32,
    encryption: Option<String>,
    password: Option<String>,
    block_size: usize,
    memory_limit: Option<usize>,
    threads: usize,
    recovery_percent: u8,
    dedup: bool,
    group_by_type: bool,
    cancel: Option<Arc<AtomicBool>>,
    inputs: Vec<BuilderInput>,
}

impl fmt::Debug for ArchiveBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveBuilder")
            .field("format", &self.format)
            .field("preset", &self.preset)
            .field("method", &self.method)
            .field("encryption", &self.encryption)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("block_size", &self.block_size)
            .field("memory_limit", &self.memory_limit)
            .field("threads", &self.threads)
            .field("recovery_percent", &self.recovery_percent)
            .field("dedup", &self.dedup)
            .field("group_by_type", &self.group_by_type)
            .field("input_count", &self.inputs.len())
            .finish()
    }
}

impl Default for ArchiveBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveBuilder {
    pub fn new() -> Self {
        Self {
            format: ArchiveFormat::ArcMax,
            preset: Some(Preset::Balanced),
            method: None,
            freearc_compression: None,
            freearc_level: 5,
            encryption: None,
            password: None,
            block_size: crate::formats::arcmax::writer::DEFAULT_BLOCK_THRESHOLD,
            memory_limit: None,
            threads: 1,
            recovery_percent: 0,
            dedup: false,
            group_by_type: false,
            cancel: None,
            inputs: Vec::new(),
        }
    }

    pub fn format(mut self, format: ArchiveFormat) -> Self {
        self.format = format;
        self
    }

    pub fn preset(mut self, preset: Preset) -> Self {
        self.preset = Some(preset);
        self.method = None;
        self.freearc_compression = None;
        self
    }

    pub fn method(mut self, method: crate::Method) -> Self {
        self.method = Some(method);
        self.preset = None;
        self
    }

    pub fn freearc_method(mut self, spec: impl Into<String>, level: i32) -> Self {
        self.freearc_compression = Some(spec.into());
        self.freearc_level = level;
        self.preset = None;
        self
    }

    pub fn block_size(mut self, bytes: usize) -> Self {
        self.block_size = bytes;
        self
    }

    pub fn memory_limit(mut self, bytes: usize) -> Self {
        self.memory_limit = Some(bytes);
        self
    }

    pub fn threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    pub fn encryption(mut self, cipher: impl Into<String>) -> Self {
        self.encryption = Some(cipher.into());
        self
    }

    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn recovery_percent(mut self, pct: u8) -> Self {
        self.recovery_percent = pct.min(100);
        self
    }

    pub fn dedup(mut self, enabled: bool) -> Self {
        self.dedup = enabled;
        self
    }

    /// Sort collected files by detected [`crate::filetype::FileTypeHint`] before
    /// packing so homogeneous files share solid blocks.
    pub fn group_by_type(mut self, enabled: bool) -> Self {
        self.group_by_type = enabled;
        self
    }

    pub fn cancel_token(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Add an in-memory file payload under `archive_path`.
    pub fn add_bytes(mut self, archive_path: impl Into<String>, data: Vec<u8>) -> Self {
        let archive_path = archive_path.into();
        let hint = crate::filetype::detect(&archive_path, &data[..data.len().min(64)]);
        self.inputs.push(BuilderInput::Bytes {
            archive_path,
            data,
            type_group: hint as u8,
        });
        self
    }

    /// Recursively collect a file or directory from disk in a single filesystem pass.
    pub fn add_path(mut self, path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let meta = std::fs::metadata(path)?;
        if meta.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ArcError::Archive(format!("non-UTF-8 path: {}", path.display())))?
                .to_string();
            let hint = crate::filetype::detect(&name, &[]);
            self.inputs.push(BuilderInput::File {
                disk_path: path.to_path_buf(),
                archive_path: name,
                type_group: hint as u8,
            });
            return Ok(self);
        }

        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ArcError::Archive(format!("non-UTF-8 directory: {}", path.display())))?
            .to_string();
        collect_dir_recursive(path, path, &base_name, &mut self.inputs)?;
        Ok(self)
    }

    /// Build and write the archive to `output_path`.
    pub fn finish(mut self, output_path: impl AsRef<Path>) -> Result<()> {
        if self.block_size == 0 {
            return Err(ArcError::InvalidMethod(
                "block size must be greater than zero".to_string(),
            ));
        }
        if self.memory_limit == Some(0) {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        if self.format == ArchiveFormat::SeaArc {
            return Err(ArcError::Archive(
                "creating Classic SEA ARC archives is not yet supported".to_string(),
            ));
        }

        if self.group_by_type {
            fn sort_key(item: &BuilderInput) -> (u8, u8, &str) {
                match item {
                    BuilderInput::Dir { archive_path, .. } => (0u8, 0u8, archive_path.as_str()),
                    BuilderInput::File {
                        type_group,
                        archive_path,
                        ..
                    } => (1u8, *type_group, archive_path.as_str()),
                    BuilderInput::Bytes {
                        type_group,
                        archive_path,
                        ..
                    } => (1u8, *type_group, archive_path.as_str()),
                }
            }
            self.inputs.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
        }

        let out_path = output_path.as_ref();
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = std::fs::File::create(out_path)?;

        match self.format {
            ArchiveFormat::ArcMax => {
                let mut method = self
                    .method
                    .or_else(|| self.preset.map(Preset::arcmax_method))
                    .unwrap_or_else(|| Preset::Balanced.arcmax_method());

                let enc_spec = self.encryption.or_else(|| {
                    if self.password.is_some() {
                        Some("aes-256".to_string())
                    } else {
                        None
                    }
                });
                if let Some(ref cipher) = enc_spec {
                    let enc_method: crate::Method = cipher.parse()?;
                    method = match method {
                        crate::Method::Pipeline(mut stages) => {
                            stages.push(enc_method);
                            crate::Method::Pipeline(stages)
                        }
                        other => crate::Method::Pipeline(vec![other, enc_method]),
                    };
                }

                let mut writer = ArchiveWriter::new(file)?
                    .with_method(method)
                    .try_with_block_threshold(self.block_size)?
                    .with_threads(self.threads)
                    .with_recovery_percent(self.recovery_percent);
                if let Some(mem) = self.memory_limit {
                    writer = writer.try_with_memory_limit(mem)?;
                }
                if let Some(pw) = self.password {
                    writer = writer.with_password(pw.into_bytes());
                }
                if self.dedup {
                    writer = writer.with_dedup();
                }
                if let Some(cancel) = self.cancel {
                    writer = writer.with_cancel_token(cancel);
                }

                for item in self.inputs {
                    match item {
                        BuilderInput::Dir { .. } => {}
                        BuilderInput::File {
                            disk_path,
                            archive_path,
                            ..
                        } => writer.add_path(&disk_path, &archive_path)?,
                        BuilderInput::Bytes {
                            archive_path, data, ..
                        } => writer.add_file(&archive_path, &data)?,
                    }
                }
                writer.finish()?;
                Ok(())
            }
            ArchiveFormat::FreeArc => {
                let (compression, level) = if let Some(spec) = self.freearc_compression {
                    (spec, self.freearc_level)
                } else {
                    let (s, l) = self.preset.unwrap_or(Preset::Balanced).freearc_spec();
                    (s.to_string(), l)
                };
                let encryption = self.encryption.or_else(|| {
                    if self.password.is_some() {
                        Some("aes-256".to_string())
                    } else {
                        None
                    }
                });
                let mut writer = FreeArcWriter::new(
                    file,
                    FreeArcOptions {
                        compression,
                        compression_level: level,
                        encryption,
                        password: self.password,
                    },
                )?
                .try_with_block_threshold(self.block_size)?
                .with_recovery_percent(self.recovery_percent);
                if let Some(mem) = self.memory_limit {
                    writer = writer.try_with_memory_limit(mem)?;
                }
                if let Some(cancel) = self.cancel {
                    writer = writer.with_cancel_token(cancel);
                }

                for item in self.inputs {
                    match item {
                        BuilderInput::Dir {
                            archive_path,
                            mtime_unix,
                        } => writer.add_dir(&archive_path, mtime_unix)?,
                        BuilderInput::File {
                            disk_path,
                            archive_path,
                            ..
                        } => writer.add_path(&disk_path, &archive_path)?,
                        BuilderInput::Bytes {
                            archive_path, data, ..
                        } => writer.add_file(&archive_path, &data)?,
                    }
                }
                writer.finish()?;
                Ok(())
            }
            ArchiveFormat::SeaArc => unreachable!(),
        }
    }
}

fn collect_dir_recursive(
    root: &Path,
    current: &Path,
    base_name: &str,
    out: &mut Vec<BuilderInput>,
) -> Result<()> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(current)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = entry.metadata()?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| ArcError::Archive(e.to_string()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| ArcError::Archive(format!("non-UTF-8 path: {}", rel.display())))?;
        let arc_path = format!("{base_name}/{}", rel_str.replace('\\', "/"));

        if meta.is_dir() {
            let mtime_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
                .unwrap_or(0);
            out.push(BuilderInput::Dir {
                archive_path: arc_path,
                mtime_unix,
            });
            collect_dir_recursive(root, &path, base_name, out)?;
        } else if meta.is_file() {
            let hint = crate::filetype::detect(&arc_path, &[]);
            out.push(BuilderInput::File {
                disk_path: path,
                archive_path: arc_path,
                type_group: hint as u8,
            });
        }
    }
    Ok(())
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

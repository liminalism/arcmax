//! Multi-volume split archive I/O (`VolumeWriter` and `VolumeReader`).
//!
//! Supports numbered split volumes such as `archive.arc.001`, `archive.arc.002`, ...
//! and `archive.part001.arc`, `archive.part002.arc`, ... while presenting a single
//! contiguous `Write + Seek` or `Read + Seek` stream to archive writers and readers.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::{ArcError, Result};

/// Minimum permitted volume size (4 KiB).
pub const MIN_VOLUME_SIZE: u64 = 4096;

#[derive(Debug, Clone)]
enum VolumeNaming {
    /// `<base>.001`, `<base>.002`, ... (width >= 3)
    DotNumber { base: PathBuf, width: usize },
    /// `<dir>/<stem>.part001.<ext>`, ...
    PartNumber {
        dir: PathBuf,
        stem_with_part: String,
        ext_with_dot: String,
        width: usize,
    },
}

impl VolumeNaming {
    fn from_writer_base(base_path: &Path) -> Self {
        if let Some(parsed) = parse_first_volume_naming(base_path) {
            return parsed;
        }
        Self::DotNumber {
            base: base_path.to_path_buf(),
            width: 3,
        }
    }

    fn path_for_index(&self, zero_based_idx: usize) -> PathBuf {
        let num = zero_based_idx + 1;
        match self {
            Self::DotNumber { base, width } => {
                PathBuf::from(format!("{}.{:0width$}", base.display(), num, width = *width))
            }
            Self::PartNumber {
                dir,
                stem_with_part,
                ext_with_dot,
                width,
            } => {
                let name = format!(
                    "{stem_with_part}{num:0width$}{ext_with_dot}",
                    width = *width
                );
                if dir.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    dir.join(name)
                }
            }
        }
    }
}

fn parse_first_volume_naming(path: &Path) -> Option<VolumeNaming> {
    let file_name = path.file_name()?.to_str()?;
    let dir = path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();

    // Pattern 1: `<base>.001` (any 3+ digits all representing 1, e.g. `001`, `0001`).
    if let Some((stem, ext)) = file_name.rsplit_once('.') {
        if ext.len() >= 3 && ext.bytes().all(|b| b.is_ascii_digit()) && ext.parse::<u64>().ok() == Some(1) {
            let base = if dir.as_os_str().is_empty() {
                PathBuf::from(stem)
            } else {
                dir.join(stem)
            };
            return Some(VolumeNaming::DotNumber {
                base,
                width: ext.len(),
            });
        }
    }

    // Pattern 2: `<stem>.part001.<ext>` (case-insensitive `part`).
    let lower = file_name.to_ascii_lowercase();
    if let Some(part_pos) = lower.rfind(".part") {
        let after_part = &file_name[part_pos + 5..];
        if let Some(dot_rel) = after_part.find('.') {
            let digits = &after_part[..dot_rel];
            let ext_with_dot = &after_part[dot_rel..];
            if digits.len() >= 3
                && digits.bytes().all(|b| b.is_ascii_digit())
                && digits.parse::<u64>().ok() == Some(1)
            {
                let stem_with_part = file_name[..part_pos + 5].to_string();
                return Some(VolumeNaming::PartNumber {
                    dir,
                    stem_with_part,
                    ext_with_dot: ext_with_dot.to_string(),
                    width: digits.len(),
                });
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// VolumeWriter
// ---------------------------------------------------------------------------

/// A `Write + Seek` sink that transparently spans fixed-size split volume files
/// (e.g. `archive.arc.001`, `archive.arc.002`, ...).
pub struct VolumeWriter {
    naming: VolumeNaming,
    volume_size: u64,
    pos: u64,
    total_len: u64,
    initialized_vols: usize,
    active: Option<(usize, File, u64)>,
}

impl VolumeWriter {
    /// Minimum permitted volume size (`4096` bytes).
    pub const MIN_VOLUME_SIZE: u64 = MIN_VOLUME_SIZE;

    /// Create a multi-volume writer starting at volume 1 (`<base_path>.001`
    /// unless `base_path` already uses `.001` or `.part001.<ext>`).
    pub fn new(base_path: impl AsRef<Path>, volume_size: u64) -> Result<Self> {
        if volume_size < MIN_VOLUME_SIZE {
            return Err(ArcError::InvalidMethod(format!(
                "volume size {volume_size} is below minimum {MIN_VOLUME_SIZE} bytes"
            )));
        }

        let naming = VolumeNaming::from_writer_base(base_path.as_ref());
        let mut writer = Self {
            naming,
            volume_size,
            pos: 0,
            total_len: 0,
            initialized_vols: 0,
            active: None,
        };
        // Create volume 1 immediately so even an empty archive produces `.001`.
        writer.ensure_volume_initialized(0)?;
        Ok(writer)
    }

    /// Configured maximum size per volume in bytes.
    pub fn volume_size(&self) -> u64 {
        self.volume_size
    }

    /// Total logical bytes written across all volumes.
    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Number of volumes created so far.
    pub fn volume_count(&self) -> usize {
        self.initialized_vols.max(1)
    }

    /// Paths of all volume files created so far, in order.
    pub fn volume_paths(&self) -> Vec<PathBuf> {
        (0..self.volume_count())
            .map(|idx| self.naming.path_for_index(idx))
            .collect()
    }

    /// Flush the active volume handle and return all created volume paths.
    pub fn finish_volumes(mut self) -> io::Result<Vec<PathBuf>> {
        self.flush()?;
        Ok(self.volume_paths())
    }

    fn ensure_volume_initialized(&mut self, target_idx: usize) -> io::Result<()> {
        while self.initialized_vols <= target_idx {
            let idx = self.initialized_vols;
            if idx > 0 {
                // Ensure the previous volume is padded to full `volume_size` before moving on.
                let prev_path = self.naming.path_for_index(idx - 1);
                let prev_len = std::fs::metadata(&prev_path)?.len();
                if prev_len < self.volume_size {
                    let prev_file = OpenOptions::new().write(true).open(&prev_path)?;
                    prev_file.set_len(self.volume_size)?;
                }
            }
            let path = self.naming.path_for_index(idx);
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&path)?;
            self.active = Some((idx, file, 0));
            self.initialized_vols += 1;
        }
        Ok(())
    }

    fn active_file_at(&mut self, vol_idx: usize, local_off: u64) -> io::Result<&mut File> {
        self.ensure_volume_initialized(vol_idx)?;
        let need_open = match &self.active {
            Some((cur_idx, _, _)) => *cur_idx != vol_idx,
            None => true,
        };
        if need_open {
            if let Some((_, mut old, _)) = self.active.take() {
                old.flush()?;
            }
            let path = self.naming.path_for_index(vol_idx);
            let file = OpenOptions::new().read(true).write(true).open(&path)?;
            self.active = Some((vol_idx, file, 0));
        }

        let (_, ref mut file, ref mut cur_off) = self.active.as_mut().unwrap();
        if *cur_off != local_off {
            file.seek(SeekFrom::Start(local_off))?;
            *cur_off = local_off;
        }
        Ok(file)
    }
}

impl Write for VolumeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let vol_idx = (self.pos / self.volume_size) as usize;
        let local_off = self.pos % self.volume_size;
        let space = (self.volume_size - local_off) as usize;
        let to_write = buf.len().min(space);

        let file = self.active_file_at(vol_idx, local_off)?;
        let written = file.write(&buf[..to_write])?;
        if let Some((_, _, ref mut cur_off)) = self.active {
            *cur_off += written as u64;
        }
        self.pos += written as u64;
        if self.pos > self.total_len {
            self.total_len = self.pos;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((_, ref mut file, _)) = self.active {
            file.flush()?;
        }
        Ok(())
    }
}

impl Seek for VolumeWriter {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos: i64 = match pos {
            SeekFrom::Start(offset) => i64::try_from(offset)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
            SeekFrom::Current(delta) => (self.pos as i64)
                .checked_add(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
            SeekFrom::End(delta) => (self.total_len as i64)
                .checked_add(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of multi-volume stream",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

// ---------------------------------------------------------------------------
// VolumeReader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct VolumeExtent {
    path: PathBuf,
    start: u64,
    end: u64,
}

/// A `Read + Seek` source spanning consecutive split archive volumes
/// (`archive.arc.001`, `archive.arc.002`, ... or `archive.part001.arc`, ...).
pub struct VolumeReader {
    volumes: Vec<VolumeExtent>,
    total_len: u64,
    pos: u64,
    active: Option<(usize, File, u64)>,
}

impl VolumeReader {
    /// Returns `true` if `path` looks like the first volume of a split set
    /// (`.001` or `.part001.<ext>`).
    pub fn is_volume_path(path: &Path) -> bool {
        parse_first_volume_naming(path).is_some()
    }

    /// Resolve a path to the first volume of a multi-volume set if applicable:
    /// - If `path` matches `.001` / `.part001.<ext>` and exists, returns `Some(path)`.
    /// - If `path` does not exist, checks `<path>.001` and returns it if it exists.
    pub fn resolve_first_volume(path: &Path) -> Option<PathBuf> {
        if Self::is_volume_path(path) && path.exists() {
            return Some(path.to_path_buf());
        }
        if !path.exists() {
            let candidate = PathBuf::from(format!("{}.001", path.display()));
            if candidate.exists() {
                return Some(candidate);
            }
        }
        None
    }

    /// Open a multi-volume split archive starting at `first_volume`.
    pub fn open(first_volume: impl AsRef<Path>) -> Result<Self> {
        let first = first_volume.as_ref();
        if !first.exists() {
            return Err(ArcError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("first volume not found: {}", first.display()),
            )));
        }
        let naming = parse_first_volume_naming(first).ok_or(ArcError::InvalidArchive(
            "first volume must end with .001 or .part001.<ext>",
        ))?;

        let mut volumes = Vec::new();
        let mut cursor = 0u64;
        let mut idx = 0usize;
        loop {
            let vol_path = naming.path_for_index(idx);
            if !vol_path.exists() {
                break;
            }
            let len = std::fs::metadata(&vol_path)?.len();
            volumes.push(VolumeExtent {
                path: vol_path,
                start: cursor,
                end: cursor + len,
            });
            cursor += len;
            idx += 1;
        }

        if volumes.is_empty() {
            return Err(ArcError::InvalidArchive("no volume files found"));
        }

        Ok(Self {
            volumes,
            total_len: cursor,
            pos: 0,
            active: None,
        })
    }

    /// Ordered paths of all discovered volume files.
    pub fn volume_paths(&self) -> Vec<&Path> {
        self.volumes.iter().map(|v| v.path.as_path()).collect()
    }

    /// Number of discovered volume files.
    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    /// Total byte length across all volumes.
    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    fn locate_volume(&self, pos: u64) -> Option<usize> {
        if pos >= self.total_len {
            return None;
        }
        let idx = self.volumes.partition_point(|v| v.end <= pos);
        if idx < self.volumes.len() && pos >= self.volumes[idx].start && pos < self.volumes[idx].end
        {
            Some(idx)
        } else {
            None
        }
    }
}

impl Read for VolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }

        let Some(vol_idx) = self.locate_volume(self.pos) else {
            return Ok(0);
        };
        let extent = &self.volumes[vol_idx];
        let local_off = self.pos - extent.start;
        let avail = (extent.end - self.pos) as usize;
        let to_read = buf.len().min(avail);

        let need_open = match &self.active {
            Some((cur_idx, _, _)) => *cur_idx != vol_idx,
            None => true,
        };
        if need_open {
            let file = File::open(&extent.path)?;
            self.active = Some((vol_idx, file, 0));
        }

        let (_, ref mut file, ref mut cur_off) = self.active.as_mut().unwrap();
        if *cur_off != local_off {
            file.seek(SeekFrom::Start(local_off))?;
            *cur_off = local_off;
        }

        let n = file.read(&mut buf[..to_read])?;
        *cur_off += n as u64;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for VolumeReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos: i64 = match pos {
            SeekFrom::Start(offset) => i64::try_from(offset)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
            SeekFrom::Current(delta) => (self.pos as i64)
                .checked_add(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
            SeekFrom::End(delta) => (self.total_len as i64)
                .checked_add(delta)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of multi-volume stream",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arcmax_volume_test_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn volume_writer_and_reader_roundtrip_with_seeks() {
        let root = temp_dir("rw_seek");
        let base = root.join("split.arc");

        // Write 11,000 bytes across 4096-byte volumes (.001, .002, .003)
        let mut data: Vec<u8> = (0..11_000).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let paths = {
            let mut vw = VolumeWriter::new(&base, 4096).unwrap();
            vw.write_all(&data).unwrap();

            // Seek across volume boundary (from vol 2 back into vol 0..1 boundary) and patch
            vw.seek(SeekFrom::Start(4090)).unwrap();
            let patch = [0xAAu8; 16];
            vw.write_all(&patch).unwrap();
            data[4090..4106].copy_from_slice(&patch);

            vw.seek(SeekFrom::End(0)).unwrap();
            assert_eq!(vw.stream_position().unwrap(), 11_000);
            vw.finish_volumes().unwrap()
        };

        assert_eq!(paths.len(), 3);
        assert!(paths[0].ends_with("split.arc.001"));
        assert!(paths[1].ends_with("split.arc.002"));
        assert!(paths[2].ends_with("split.arc.003"));
        assert_eq!(std::fs::metadata(&paths[0]).unwrap().len(), 4096);
        assert_eq!(std::fs::metadata(&paths[1]).unwrap().len(), 4096);
        assert_eq!(std::fs::metadata(&paths[2]).unwrap().len(), 11_000 - 8192);

        let mut vr = VolumeReader::open(&paths[0]).unwrap();
        assert_eq!(vr.volume_count(), 3);
        assert_eq!(vr.total_len(), 11_000);

        let mut read_back = Vec::new();
        vr.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, data);

        // Seek into middle of volume 2 and read across boundary
        vr.seek(SeekFrom::Start(4090)).unwrap();
        let mut cross = [0u8; 32];
        vr.read_exact(&mut cross).unwrap();
        assert_eq!(&cross[..], &data[4090..4122]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn volume_reader_supports_part001_naming_and_rejects_small_volume_size() {
        let root = temp_dir("part001");
        assert!(VolumeWriter::new(root.join("too_small.arc"), 1024).is_err());

        let first = root.join("backup.part001.arc");
        {
            let mut vw = VolumeWriter::new(&first, 4096).unwrap();
            vw.write_all(&vec![0x5Au8; 9000]).unwrap();
            let paths = vw.finish_volumes().unwrap();
            assert_eq!(paths.len(), 3);
            assert!(paths[0].ends_with("backup.part001.arc"));
            assert!(paths[1].ends_with("backup.part002.arc"));
            assert!(paths[2].ends_with("backup.part003.arc"));
        }

        let mut vr = VolumeReader::open(&first).unwrap();
        assert_eq!(vr.volume_count(), 3);
        let mut out = Vec::new();
        vr.read_to_end(&mut out).unwrap();
        assert_eq!(out, vec![0x5Au8; 9000]);

        let _ = std::fs::remove_dir_all(&root);
    }
}

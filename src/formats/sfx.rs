//! Self-Extractor (SFX) wire format (`AMXS` v1 & `AMX2` v2), versioned TLV
//! configuration block, packaging, and safe runtime extraction helpers.
//!
//! ## Wire Layout
//!
//! ### `AMX2` (v2 — ArcMax & FreeArc, with optional TLV `SfxConfig`)
//! ```text
//! [sfx_stub executable]
//! [archive payload: ArcMax (`ARCMAX\x01\x00`) or FreeArc (`ArC\x01`)]
//! [SfxConfig TLV block (optional, 0 bytes when default/empty)]
//! [AMX2 Trailer (32 bytes)]:
//!   archive_offset: u64 LE
//!   archive_len:    u64 LE
//!   config_offset:  u64 LE   (0 if no config block)
//!   config_len:     u32 LE   (0 if no config block)
//!   magic:          b"AMX2"  (last 4 bytes of file)
//! ```
//!
//! ### `AMXS` (v1 — backward-compatible 20-byte trailer)
//! ```text
//! [sfx_stub][ArcMax archive][archive_offset: u64 LE][archive_len: u64 LE][b"AMXS"]
//! ```

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::archive::{sanitize_entry_path, AnyArchiveReader, ArchiveFormat, ExtractProgress};
use crate::error::{ArcError, Result};
use crate::formats::arcmax::wire::STREAM_MAGIC;
use crate::formats::freearc::constants::ARC_SIGNATURE;

/// 4-byte magic at `EOF - 4` for v1 ArcMax SFX trailer.
pub const SFX_V1_MAGIC: &[u8; 4] = b"AMXS";
/// Fixed size of the v1 SFX trailer.
pub const SFX_V1_TRAILER_SIZE: usize = 20;

/// 4-byte magic at `EOF - 4` for v2 SFX trailer (supports both ArcMax & FreeArc + `SfxConfig`).
pub const SFX_V2_MAGIC: &[u8; 4] = b"AMX2";
/// Fixed size of the v2 SFX trailer: `8 + 8 + 8 + 4 + 4 = 32`.
pub const SFX_V2_TRAILER_SIZE: usize = 32;

/// 4-byte magic at start of the binary TLV `SfxConfig` block.
pub const SFX_CONFIG_MAGIC: &[u8; 4] = b"ASFX";
pub const SFX_CONFIG_VERSION: u8 = 1;

/// Maximum permitted SFX Config TLV block size (16 MiB, allowing embedded icons & license text).
pub const MAX_SFX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

// TLV tags inside `SfxConfig`
const TAG_END: u16 = 0x0000;
const TAG_DEFAULT_DIR: u16 = 0x0001;
const TAG_OVERWRITE: u16 = 0x0002;
const TAG_FLAGS: u16 = 0x0003;
const TAG_TITLE: u16 = 0x0004;
const TAG_BANNER: u16 = 0x0005;
const TAG_LICENSE: u16 = 0x0006;
const TAG_ICON: u16 = 0x0007;
const TAG_RUN_CMD: u16 = 0x0008;
const TAG_RUN_ARG: u16 = 0x0009;

// Bitflags for TAG_FLAGS
const FLAG_SILENT: u32 = 1 << 0;
const FLAG_AUTO_CLOSE: u32 = 1 << 1;
const FLAG_RUN_WAIT: u32 = 1 << 2;
const FLAG_DELETE_TEMP: u32 = 1 << 3;

/// Overwrite policy enforced during SFX extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SfxOverwriteMode {
    #[default]
    Prompt = 0,
    Always = 1,
    Skip = 2,
    Newer = 3,
}

impl SfxOverwriteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Always => "always",
            Self::Skip => "skip",
            Self::Newer => "newer",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "prompt" | "ask" => Ok(Self::Prompt),
            "always" | "yes" | "force" => Ok(Self::Always),
            "skip" | "never" | "no" => Ok(Self::Skip),
            "newer" | "update" => Ok(Self::Newer),
            other => Err(ArcError::InvalidMethod(format!(
                "invalid overwrite mode '{other}' (expected prompt|always|skip|newer)"
            ))),
        }
    }

    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Prompt),
            1 => Ok(Self::Always),
            2 => Ok(Self::Skip),
            3 => Ok(Self::Newer),
            _ => Err(ArcError::InvalidArchive("invalid SFX overwrite mode")),
        }
    }
}

/// Settable configuration baked into the `AMX2` SFX Config TLV block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SfxConfig {
    /// Default extraction directory template (supports `{cwd}`, `{exe_dir}`, `{temp}`, `{desktop}`).
    pub default_dir: Option<String>,
    /// File overwrite behavior (`prompt`, `always`, `skip`, `newer`).
    pub overwrite: SfxOverwriteMode,
    /// Unattended extraction without interactive prompts.
    pub silent: bool,
    /// Automatically close the GUI window when extraction finishes.
    pub auto_close: bool,
    /// Window / banner title.
    pub title: Option<String>,
    /// Introductory message or banner shown before extraction.
    pub banner: Option<String>,
    /// Optional license text requiring user acceptance before extraction.
    pub license: Option<String>,
    /// Optional raw `.ico` or `.png` icon bytes for GUI branding.
    pub icon_bytes: Vec<u8>,
    /// Optional executable or script to launch after verified extraction.
    pub run_cmd: Option<String>,
    /// Arguments passed to `run_cmd`.
    pub run_args: Vec<String>,
    /// Wait for `run_cmd` to exit before returning/closing.
    pub run_wait: bool,
    /// Extract into a temporary directory, run `run_cmd`, and clean up afterward.
    pub delete_temp: bool,
}

impl SfxConfig {
    /// Returns `true` when all fields are at their default empty state.
    pub fn is_empty(&self) -> bool {
        self.default_dir.is_none()
            && self.overwrite == SfxOverwriteMode::Prompt
            && !self.silent
            && !self.auto_close
            && self.title.is_none()
            && self.banner.is_none()
            && self.license.is_none()
            && self.icon_bytes.is_empty()
            && self.run_cmd.is_none()
            && self.run_args.is_empty()
            && !self.run_wait
            && !self.delete_temp
    }

    /// Serialize into deterministic `ASFX` TLV binary format.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SFX_CONFIG_MAGIC);
        out.push(SFX_CONFIG_VERSION);

        if let Some(dir) = &self.default_dir {
            push_tlv(&mut out, TAG_DEFAULT_DIR, dir.as_bytes());
        }
        if self.overwrite != SfxOverwriteMode::Prompt {
            push_tlv(&mut out, TAG_OVERWRITE, &[self.overwrite as u8]);
        }
        let mut flags = 0u32;
        if self.silent {
            flags |= FLAG_SILENT;
        }
        if self.auto_close {
            flags |= FLAG_AUTO_CLOSE;
        }
        if self.run_wait {
            flags |= FLAG_RUN_WAIT;
        }
        if self.delete_temp {
            flags |= FLAG_DELETE_TEMP;
        }
        if flags != 0 {
            push_tlv(&mut out, TAG_FLAGS, &flags.to_le_bytes());
        }
        if let Some(t) = &self.title {
            push_tlv(&mut out, TAG_TITLE, t.as_bytes());
        }
        if let Some(b) = &self.banner {
            push_tlv(&mut out, TAG_BANNER, b.as_bytes());
        }
        if let Some(lic) = &self.license {
            push_tlv(&mut out, TAG_LICENSE, lic.as_bytes());
        }
        if !self.icon_bytes.is_empty() {
            push_tlv(&mut out, TAG_ICON, &self.icon_bytes);
        }
        if let Some(cmd) = &self.run_cmd {
            push_tlv(&mut out, TAG_RUN_CMD, cmd.as_bytes());
        }
        for arg in &self.run_args {
            push_tlv(&mut out, TAG_RUN_ARG, arg.as_bytes());
        }

        // Terminator tag
        out.extend_from_slice(&TAG_END.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    /// Deserialize from `ASFX` TLV binary bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 5 || &bytes[0..4] != SFX_CONFIG_MAGIC {
            return Err(ArcError::InvalidArchive("bad SFX config magic"));
        }
        if bytes[4] != SFX_CONFIG_VERSION {
            return Err(ArcError::InvalidArchive("unsupported SFX config version"));
        }
        let mut cfg = SfxConfig::default();
        let mut pos = 5usize;
        while pos + 6 <= bytes.len() {
            let tag = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let len = u32::from_le_bytes(bytes[pos + 2..pos + 6].try_into().unwrap()) as usize;
            pos += 6;
            if tag == TAG_END {
                break;
            }
            let end = pos
                .checked_add(len)
                .ok_or(ArcError::InvalidArchive("SFX config TLV overflow"))?;
            if end > bytes.len() {
                return Err(ArcError::InvalidArchive("truncated SFX config TLV"));
            }
            let val = &bytes[pos..end];
            pos = end;

            match tag {
                TAG_DEFAULT_DIR => cfg.default_dir = Some(utf8_field(val)?),
                TAG_OVERWRITE if val.len() == 1 => {
                    cfg.overwrite = SfxOverwriteMode::from_u8(val[0])?;
                }
                TAG_FLAGS if val.len() == 4 => {
                    let f = u32::from_le_bytes(val.try_into().unwrap());
                    cfg.silent = (f & FLAG_SILENT) != 0;
                    cfg.auto_close = (f & FLAG_AUTO_CLOSE) != 0;
                    cfg.run_wait = (f & FLAG_RUN_WAIT) != 0;
                    cfg.delete_temp = (f & FLAG_DELETE_TEMP) != 0;
                }
                TAG_TITLE => cfg.title = Some(utf8_field(val)?),
                TAG_BANNER => cfg.banner = Some(utf8_field(val)?),
                TAG_LICENSE => cfg.license = Some(utf8_field(val)?),
                TAG_ICON => cfg.icon_bytes = val.to_vec(),
                TAG_RUN_CMD => cfg.run_cmd = Some(utf8_field(val)?),
                TAG_RUN_ARG => cfg.run_args.push(utf8_field(val)?),
                _ => {
                    // Forward-compatible: ignore unknown tags
                }
            }
        }
        Ok(cfg)
    }

    /// Human-readable summary printed by `archive.exe --info`.
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        if let Some(t) = &self.title {
            out.push_str(&format!("Title:        {t}\n"));
        }
        if let Some(b) = &self.banner {
            out.push_str(&format!("Banner:       {b}\n"));
        }
        out.push_str(&format!(
            "Default dir:  {}\n",
            self.default_dir.as_deref().unwrap_or("<exe stem>")
        ));
        out.push_str(&format!("Overwrite:    {}\n", self.overwrite.as_str()));
        out.push_str(&format!("Silent:       {}\n", self.silent));
        out.push_str(&format!("Auto-close:   {}\n", self.auto_close));
        if self.license.is_some() {
            out.push_str("License:      present (acceptance required)\n");
        }
        if !self.icon_bytes.is_empty() {
            out.push_str(&format!("Icon:         {} bytes embedded\n", self.icon_bytes.len()));
        }
        if let Some(cmd) = &self.run_cmd {
            let args_s = if self.run_args.is_empty() {
                String::new()
            } else {
                format!(" {}", self.run_args.join(" "))
            };
            out.push_str(&format!(
                "Post-run:     {cmd}{args_s} (wait={}, delete_temp={})\n",
                self.run_wait, self.delete_temp
            ));
        }
        out
    }
}

fn push_tlv(out: &mut Vec<u8>, tag: u16, val: &[u8]) {
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
}

fn utf8_field(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| ArcError::InvalidArchive("non-UTF-8 string in SFX config"))
}

/// Byte offsets discovered by [`probe_sfx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfxLayout {
    pub archive_offset: u64,
    pub archive_len: u64,
    pub config_offset: u64,
    pub config_len: u32,
    pub format: ArchiveFormat,
}

/// Summary produced when wrapping an archive into a self-extractor executable.
#[derive(Debug, Clone)]
pub struct SfxReport {
    pub format: ArchiveFormat,
    pub stub_bytes: u64,
    pub archive_bytes: u64,
    pub config_bytes: u64,
    pub trailer_bytes: u64,
    pub total_bytes: u64,
}

/// Probe whether `source` ends with an `AMX2` (v2) or `AMXS` (v1) SFX trailer.
/// Always restores stream position to `0`.
pub fn probe_sfx<R: Read + Seek>(source: &mut R) -> Option<SfxLayout> {
    let file_len = source.seek(SeekFrom::End(0)).ok()?;

    // Try v2 (`AMX2`, 32 bytes) first
    if file_len >= (SFX_V2_TRAILER_SIZE + 8) as u64 {
        if source
            .seek(SeekFrom::End(-(SFX_V2_TRAILER_SIZE as i64)))
            .is_ok()
        {
            let mut tr = [0u8; SFX_V2_TRAILER_SIZE];
            if source.read_exact(&mut tr).is_ok() && &tr[28..32] == SFX_V2_MAGIC {
                let archive_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap());
                let archive_len = u64::from_le_bytes(tr[8..16].try_into().unwrap());
                let config_offset = u64::from_le_bytes(tr[16..24].try_into().unwrap());
                let config_len = u32::from_le_bytes(tr[24..28].try_into().unwrap());

                let archive_end = archive_offset.checked_add(archive_len)?;
                let trailer_start = file_len.checked_sub(SFX_V2_TRAILER_SIZE as u64)?;
                let valid_cfg = if config_len == 0 {
                    config_offset == 0 && archive_end == trailer_start
                } else {
                    (config_len as usize) <= MAX_SFX_CONFIG_BYTES
                        && config_offset == archive_end
                        && config_offset.checked_add(config_len as u64) == Some(trailer_start)
                };

                if valid_cfg && archive_len >= 8 {
                    if let Some(format) = probe_payload_format(source, archive_offset) {
                        let _ = source.seek(SeekFrom::Start(0));
                        return Some(SfxLayout {
                            archive_offset,
                            archive_len,
                            config_offset,
                            config_len,
                            format,
                        });
                    }
                }
            }
        }
    }

    // Fallback: try v1 (`AMXS`, 20 bytes — ArcMax only)
    if file_len >= (SFX_V1_TRAILER_SIZE + STREAM_MAGIC.len()) as u64 {
        if source
            .seek(SeekFrom::End(-(SFX_V1_TRAILER_SIZE as i64)))
            .is_ok()
        {
            let mut tr = [0u8; SFX_V1_TRAILER_SIZE];
            if source.read_exact(&mut tr).is_ok() && &tr[16..20] == SFX_V1_MAGIC {
                let archive_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap());
                let archive_len = u64::from_le_bytes(tr[8..16].try_into().unwrap());
                let expected_end = archive_offset
                    .checked_add(archive_len)
                    .and_then(|v| v.checked_add(SFX_V1_TRAILER_SIZE as u64));
                if expected_end == Some(file_len) && archive_len >= STREAM_MAGIC.len() as u64 {
                    if let Some(format) = probe_payload_format(source, archive_offset) {
                        let _ = source.seek(SeekFrom::Start(0));
                        return Some(SfxLayout {
                            archive_offset,
                            archive_len,
                            config_offset: 0,
                            config_len: 0,
                            format,
                        });
                    }
                }
            }
        }
    }

    let _ = source.seek(SeekFrom::Start(0));
    None
}

fn probe_payload_format<R: Read + Seek>(source: &mut R, offset: u64) -> Option<ArchiveFormat> {
    source.seek(SeekFrom::Start(offset)).ok()?;
    let mut magic = [0u8; 8];
    source.read_exact(&mut magic).ok()?;
    if &magic == STREAM_MAGIC {
        Some(ArchiveFormat::ArcMax)
    } else if &magic[..4] == ARC_SIGNATURE {
        Some(ArchiveFormat::FreeArc)
    } else {
        None
    }
}

/// Read the embedded [`SfxConfig`] from an SFX file (returns `Ok(None)` if none present).
pub fn read_sfx_config<R: Read + Seek>(source: &mut R) -> Result<Option<SfxConfig>> {
    let Some(layout) = probe_sfx(source) else {
        return Ok(None);
    };
    if layout.config_len == 0 {
        return Ok(None);
    }
    source.seek(SeekFrom::Start(layout.config_offset))?;
    let mut buf = vec![0u8; layout.config_len as usize];
    source.read_exact(&mut buf)?;
    let _ = source.seek(SeekFrom::Start(0));
    Ok(Some(SfxConfig::deserialize(&buf)?))
}

/// Read [`SfxConfig`] from an SFX executable on disk.
pub fn read_sfx_config_file(path: &Path) -> Result<Option<SfxConfig>> {
    let mut f = File::open(path)?;
    read_sfx_config(&mut f)
}

/// A bounded `Read + Seek` view over `[start..start + len]` inside an outer stream.
pub struct SfxSliceReader<R> {
    inner: R,
    start: u64,
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> SfxSliceReader<R> {
    pub fn new(mut inner: R, start: u64, len: u64) -> io::Result<Self> {
        inner.seek(SeekFrom::Start(start))?;
        Ok(Self {
            inner,
            start,
            len,
            pos: 0,
        })
    }
}

impl<R: Read + Seek> Read for SfxSliceReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let remaining = (self.len - self.pos) as usize;
        let to_read = buf.len().min(remaining);
        let n = self.inner.read(&mut buf[..to_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SfxSliceReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos: i128 = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(delta) => (self.len as i128) + (delta as i128),
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start of SFX archive payload",
            ));
        }
        let target = new_pos as u64;
        self.inner.seek(SeekFrom::Start(self.start + target))?;
        self.pos = target;
        Ok(self.pos)
    }
}

/// Package an existing `.arc` file (`ArcMax` or `FreeArc`) together with an SFX
/// stub executable and an [`SfxConfig`] block into a standalone self-extractor.
pub fn build_sfx(
    stub_path: &Path,
    archive_path: &Path,
    output_path: &Path,
    config: &SfxConfig,
) -> Result<SfxReport> {
    let format = {
        let reader = AnyArchiveReader::open_file(archive_path, None)?;
        reader.format()
    };

    if format == ArchiveFormat::SeaArc {
        return Err(ArcError::Archive(
            "SFX packaging supports ArcMax and FreeArc archives (not legacy SEA ARC)".into(),
        ));
    }

    let mut stub_file = File::open(stub_path)?;
    let stub_bytes = stub_file.metadata()?.len();
    if stub_bytes == 0 {
        return Err(ArcError::Archive(format!(
            "SFX stub '{}' is empty",
            stub_path.display()
        )));
    }

    let mut archive_file = File::open(archive_path)?;
    let archive_bytes = archive_file.metadata()?.len();
    if archive_bytes == 0 {
        return Err(ArcError::Archive(format!(
            "Archive '{}' is empty",
            archive_path.display()
        )));
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let mut out_file = File::create(output_path)?;
    io::copy(&mut stub_file, &mut out_file)?;
    io::copy(&mut archive_file, &mut out_file)?;

    let cfg_bytes = if config.is_empty() {
        Vec::new()
    } else {
        let bytes = config.serialize();
        if bytes.len() > MAX_SFX_CONFIG_BYTES {
            return Err(ArcError::Archive(
                "SFX config block exceeds 16 MiB limit".into(),
            ));
        }
        bytes
    };

    let config_offset = if cfg_bytes.is_empty() {
        0u64
    } else {
        out_file.write_all(&cfg_bytes)?;
        stub_bytes + archive_bytes
    };
    let config_len = cfg_bytes.len() as u32;

    // Write 32-byte AMX2 trailer
    out_file.write_all(&stub_bytes.to_le_bytes())?;
    out_file.write_all(&archive_bytes.to_le_bytes())?;
    out_file.write_all(&config_offset.to_le_bytes())?;
    out_file.write_all(&config_len.to_le_bytes())?;
    out_file.write_all(SFX_V2_MAGIC)?;
    out_file.flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = out_file.metadata()?.permissions();
        perms.set_mode(perms.mode() | 0o111);
        std::fs::set_permissions(output_path, perms)?;
    }

    let config_bytes = cfg_bytes.len() as u64;
    let trailer_bytes = SFX_V2_TRAILER_SIZE as u64;
    Ok(SfxReport {
        format,
        stub_bytes,
        archive_bytes,
        config_bytes,
        trailer_bytes,
        total_bytes: stub_bytes + archive_bytes + config_bytes + trailer_bytes,
    })
}

/// Resolve an SFX destination directory template containing tokens `{cwd}`,
/// `{exe_dir}`, `{temp}`, or `{desktop}`.
pub fn resolve_sfx_dir(template: Option<&str>, exe_path: &Path, delete_temp: bool) -> PathBuf {
    if delete_temp && template.is_none() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let stem = exe_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("arcmax_sfx");
        return std::env::temp_dir().join(format!("{stem}_{stamp}"));
    }

    let Some(raw) = template else {
        let stem = exe_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("extracted");
        return PathBuf::from(stem);
    };

    let cwd = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .to_string_lossy()
        .into_owned();
    let exe_dir = exe_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_string_lossy()
        .into_owned();
    let temp = std::env::temp_dir().to_string_lossy().into_owned();
    let desktop = user_desktop_dir().to_string_lossy().into_owned();

    let expanded = raw
        .replace("{cwd}", &cwd)
        .replace("{exe_dir}", &exe_dir)
        .replace("{temp}", &temp)
        .replace("{desktop}", &desktop);

    PathBuf::from(expanded)
}

fn user_desktop_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join("Desktop");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join("Desktop");
    }
    PathBuf::from(".")
}

/// Decision returned by a prompt callback when [`SfxOverwriteMode::Prompt`] encounters
/// an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwriteDecision {
    Overwrite,
    OverwriteAll,
    Skip,
    SkipAll,
    Abort,
}

/// Extract all entries from `reader` into `dest_dir` while enforcing zip-slip
/// path sanitization and `overwrite` policy.
///
/// Note: BLAKE3 (ArcMax) or CRC-32 (FreeArc) integrity is verified by `reader.extract_all`
/// as each entry is decoded; any mismatch returns an error before extraction succeeds.
pub fn extract_sfx_entries<R, P, C>(
    reader: &mut AnyArchiveReader<R>,
    dest_dir: &Path,
    mut overwrite: SfxOverwriteMode,
    mut prompt_overwrite: P,
    mut on_progress: C,
) -> Result<usize>
where
    R: Read + Seek,
    P: FnMut(&Path) -> OverwriteDecision,
    C: FnMut(ExtractProgress),
{
    std::fs::create_dir_all(dest_dir)?;
    let mut written = 0usize;

    reader.extract_all(|progress, is_dir, data| {
        let rel = sanitize_entry_path(&progress.path)?;
        let target = dest_dir.join(rel);
        if is_dir {
            std::fs::create_dir_all(&target)?;
            on_progress(progress);
            return Ok(());
        }
        if target.exists() {
            match overwrite {
                SfxOverwriteMode::Always => {}
                SfxOverwriteMode::Skip => {
                    on_progress(progress);
                    return Ok(());
                }
                SfxOverwriteMode::Newer => {
                    // Without archive mtime comparison on all formats, overwrite only if sizes differ
                    if let Ok(meta) = std::fs::metadata(&target) {
                        if meta.len() == data.len() as u64 {
                            on_progress(progress);
                            return Ok(());
                        }
                    }
                }
                SfxOverwriteMode::Prompt => match prompt_overwrite(&target) {
                    OverwriteDecision::Overwrite => {}
                    OverwriteDecision::OverwriteAll => overwrite = SfxOverwriteMode::Always,
                    OverwriteDecision::Skip => {
                        on_progress(progress);
                        return Ok(());
                    }
                    OverwriteDecision::SkipAll => {
                        overwrite = SfxOverwriteMode::Skip;
                        on_progress(progress);
                        return Ok(());
                    }
                    OverwriteDecision::Abort => {
                        return Err(ArcError::Archive("extraction cancelled by user".into()));
                    }
                },
            }
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &data)?;
        written += 1;
        on_progress(progress);
        Ok(())
    })?;

    Ok(written)
}

/// Launch the configured post-extract command from `work_dir`.
///
/// If `cmd` resolves to a file inside `work_dir` (relative path), it is executed
/// directly via its canonical path inside `work_dir`.
pub fn run_post_extract(cmd: &str, args: &[String], work_dir: &Path, wait: bool) -> Result<Option<i32>> {
    let candidate = work_dir.join(cmd);
    let program = if candidate.is_file() {
        candidate
    } else {
        PathBuf::from(cmd)
    };
    let mut child = Command::new(&program)
        .args(args)
        .current_dir(work_dir)
        .spawn()
        .map_err(|e| {
            ArcError::Archive(format!(
                "failed to launch post-extract command '{}': {e}",
                program.display()
            ))
        })?;
    if wait {
        let status = child.wait()?;
        Ok(status.code())
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{ArchiveWriter, FreeArcOptions, FreeArcWriter};
    use crate::method::Method;
    use std::io::Cursor;

    #[test]
    fn sfx_config_tlv_roundtrips_all_fields() {
        let cfg = SfxConfig {
            default_dir: Some("{temp}/myapp".into()),
            overwrite: SfxOverwriteMode::Newer,
            silent: true,
            auto_close: true,
            title: Some("MyApp Installer".into()),
            banner: Some("Welcome to MyApp 2.0".into()),
            license: Some("MIT License text...".into()),
            icon_bytes: vec![0x89, 0x50, 0x4E, 0x47, 1, 2, 3],
            run_cmd: Some("setup.exe".into()),
            run_args: vec!["--quiet".into(), "--dir=.".into()],
            run_wait: true,
            delete_temp: true,
        };
        let encoded = cfg.serialize();
        let decoded = SfxConfig::deserialize(&encoded).unwrap();
        assert_eq!(decoded, cfg);
        assert!(decoded.format_summary().contains("MyApp Installer"));
        assert!(decoded.format_summary().contains("setup.exe --quiet --dir=."));
    }

    #[test]
    fn build_and_open_sfx_works_for_both_arcmax_and_freearc_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "arcmax_sfx_unit_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let stub = dir.join("fake_stub.exe");
        std::fs::write(&stub, b"MZFAKE_STUB_HEADER_BYTES_0123456789").unwrap();

        let cfg = SfxConfig {
            title: Some("Unit SFX".into()),
            default_dir: Some("{cwd}/out".into()),
            overwrite: SfxOverwriteMode::Always,
            run_cmd: Some("hello.txt".into()),
            ..SfxConfig::default()
        };

        // 1. ArcMax SFX
        let amx_arc = dir.join("test_amx.arc");
        {
            let mut w = ArchiveWriter::new(File::create(&amx_arc).unwrap())
                .unwrap()
                .with_method(Method::Store);
            w.add_file("hello.txt", b"Hello from ArcMax SFX!").unwrap();
            w.finish().unwrap();
        }
        let amx_sfx = dir.join("test_amx.exe");
        let rep = build_sfx(&stub, &amx_arc, &amx_sfx, &cfg).unwrap();
        assert_eq!(rep.format, ArchiveFormat::ArcMax);
        assert!(rep.config_bytes > 0);

        let read_cfg = read_sfx_config_file(&amx_sfx).unwrap().unwrap();
        assert_eq!(read_cfg, cfg);
        let mut reader = AnyArchiveReader::open_file(&amx_sfx, None).unwrap();
        assert_eq!(reader.format(), ArchiveFormat::ArcMax);
        let out_dir = dir.join("out_amx");
        let n = extract_sfx_entries(
            &mut reader,
            &out_dir,
            SfxOverwriteMode::Always,
            |_| OverwriteDecision::Abort,
            |_| {},
        )
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            std::fs::read(out_dir.join("hello.txt")).unwrap(),
            b"Hello from ArcMax SFX!"
        );

        // 2. FreeArc SFX
        let fa_arc = dir.join("test_fa.arc");
        {
            let mut w = FreeArcWriter::new(
                File::create(&fa_arc).unwrap(),
                FreeArcOptions {
                    compression: "storing".into(),
                    compression_level: 0,
                    encryption: None,
                    password: None,
                },
            )
            .unwrap();
            w.add_file("hello.txt", b"Hello from FreeArc SFX!").unwrap();
            w.finish().unwrap();
        }
        let fa_sfx = dir.join("test_fa.exe");
        let rep2 = build_sfx(&stub, &fa_arc, &fa_sfx, &cfg).unwrap();
        assert_eq!(rep2.format, ArchiveFormat::FreeArc);
        let mut reader2 = AnyArchiveReader::open_file(&fa_sfx, None).unwrap();
        assert_eq!(reader2.format(), ArchiveFormat::FreeArc);
        let out_dir2 = dir.join("out_fa");
        extract_sfx_entries(
            &mut reader2,
            &out_dir2,
            SfxOverwriteMode::Always,
            |_| OverwriteDecision::Abort,
            |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out_dir2.join("hello.txt")).unwrap(),
            b"Hello from FreeArc SFX!"
        );

        // 3. Backward-compatible v1 AMXS probe
        let mut v1 = b"MZSTUB".to_vec();
        let off = v1.len() as u64;
        let amx_bytes = std::fs::read(&amx_arc).unwrap();
        v1.extend_from_slice(&amx_bytes);
        v1.extend_from_slice(&off.to_le_bytes());
        v1.extend_from_slice(&(amx_bytes.len() as u64).to_le_bytes());
        v1.extend_from_slice(SFX_V1_MAGIC);
        let mut cur = Cursor::new(v1);
        let layout = probe_sfx(&mut cur).unwrap();
        assert_eq!(layout.archive_offset, off);
        assert_eq!(layout.archive_len, amx_bytes.len() as u64);
        assert_eq!(layout.config_len, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

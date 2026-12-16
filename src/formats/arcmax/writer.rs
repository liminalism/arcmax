use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{ArcError, Result};
use crate::filetype::SuggestionConfig;
use crate::formats::arcmax::index::CentralDirectory;
use crate::formats::arcmax::wire::{
    BlockHeader, FileEntry, Footer, Locator, FLAG_BLOCK_OFFSETS, FLAG_ENCRYPTED, FLAG_RECOVERY,
    FOOTER_SIZE, STREAM_MAGIC,
};
use crate::formats::recovery::write_arcmax_recovery;
use crate::formats::volume::VolumeWriter;
use crate::method::{CodecPipeline, Method};

/// Default solid-block size threshold: 64 MiB.
pub const DEFAULT_BLOCK_THRESHOLD: usize = 64 * 1024 * 1024;

/// Progress event emitted after each solid block is compressed and written.
#[derive(Debug, Clone)]
pub struct WriteProgress {
    /// 0-based index of the block just written.
    pub block_id: u32,
    /// Number of files packed into this block.
    pub files_in_block: usize,
    /// Uncompressed size of this block in bytes.
    pub block_uncompressed_bytes: u64,
    /// Compressed size of this block in bytes (as written to disk).
    pub block_compressed_bytes: u64,
    /// Total uncompressed bytes flushed so far (including this block).
    pub total_uncompressed_bytes: u64,
    /// Compression ratio for this block (compressed / uncompressed).
    pub block_ratio: f64,
}

/// Writes an ArcMax archive to any `Write + Seek` sink.
///
/// Call [`add_file`] for each file, then [`finish`] to flush and write the
/// central directory, footer, and locator.
pub struct ArchiveWriter<W: Write + Seek> {
    output: W,
    block_threshold: usize,
    default_method: Method,
    /// Accumulated uncompressed data for the current solid block.
    block_buf: Vec<u8>,
    /// Per-file slices within `block_buf`.
    pending: Vec<PendingEntry>,
    block_id: u32,
    cd: CentralDirectory,
    /// Whether content-addressed dedup is enabled.
    dedup: bool,
    /// Cross-block dedup: hash → (block_id, offset_in_block, size) for files in flushed blocks.
    seen_hashes: HashMap<[u8; 32], (u32, u64, u64)>,
    /// Within-block dedup: hash → (offset_in_block_buf, len) for files in the current pending block.
    block_hashes: HashMap<[u8; 32], (usize, usize)>,
    /// Total uncompressed bytes flushed across all blocks so far.
    total_uncompressed: u64,
    /// Optional callback invoked after each block is compressed and written.
    progress_fn: Option<Box<dyn FnMut(WriteProgress) + Send + 'static>>,
    /// Reed-Solomon recovery parity percentage (0 = disabled, 1..=100 = enabled).
    recovery_percent: u8,
    /// Bounded spool of the RS-protected span `[0 .. footer_offset + FOOTER_SIZE]`.
    recovery_spool: Option<ProtectedSpool>,
    /// Optional password used when encrypting blocks (e.g. `Method::Encryption`).
    password: Option<Vec<u8>>,
    /// True once any flushed block used an encryption stage.
    encrypted_any_block: bool,
    /// Optional peak memory budget in bytes (bounds solid block size & parallel queue depth).
    memory_limit: Option<usize>,
    /// Number of worker threads for independent block compression (1 = sequential).
    threads: usize,
    /// Optional cooperative cancellation flag.
    cancel_token: Option<Arc<AtomicBool>>,
    /// Reusable compressed output buffer in sequential mode.
    compressed_buf: Vec<u8>,
    /// Dedicated thread pool for parallel block compression (created lazily when threads > 1).
    pool: Option<Arc<rayon::ThreadPool>>,
    /// Ordered FIFO queue of in-flight parallel block compression jobs.
    in_flight: VecDeque<mpsc::Receiver<Result<CompletedBlock>>>,
    /// Recorded byte offset of each written block header (for O(1) seekable open).
    block_offsets: Vec<u64>,
}

struct CompletedBlock {
    block_id: u32,
    method_str: String,
    uncompressed_len: u64,
    compressed: Vec<u8>,
    block_checksum: u32,
    encrypted: bool,
    entries: Vec<FileEntry>,
}

struct PendingEntry {
    path: String,
    offset: usize,
    len: usize,
    mtime_secs: i64,
    mtime_nanos: u32,
    permissions: u32,
}

impl<W: Write + Seek> ArchiveWriter<W> {
    /// Create a new archive writer. Writes the stream magic immediately.
    pub fn new(mut output: W) -> Result<Self> {
        output.write_all(STREAM_MAGIC)?;
        Ok(Self {
            output,
            block_threshold: DEFAULT_BLOCK_THRESHOLD,
            default_method: Method::Store,
            block_buf: Vec::new(),
            pending: Vec::new(),
            block_id: 0,
            cd: CentralDirectory::new(),
            dedup: false,
            seen_hashes: HashMap::new(),
            block_hashes: HashMap::new(),
            total_uncompressed: 0,
            progress_fn: None,
            recovery_percent: 0,
            recovery_spool: None,
            password: None,
            encrypted_any_block: false,
            memory_limit: None,
            threads: 1,
            cancel_token: None,
            compressed_buf: Vec::new(),
            pool: None,
            in_flight: VecDeque::new(),
            block_offsets: Vec::new(),
        })
    }

    /// Enable Reed-Solomon recovery records with `pct`% parity overhead (e.g. `5..=20`).
    ///
    /// Must be called before adding files. Passing `0` disables recovery records.
    pub fn with_recovery_percent(mut self, pct: u8) -> Self {
        let clamped = pct.min(100);
        self.recovery_percent = clamped;
        if clamped > 0 && self.recovery_spool.is_none() && self.block_id == 0 {
            let mut spool = ProtectedSpool::new();
            let _ = spool.write_all(STREAM_MAGIC);
            self.recovery_spool = Some(spool);
        }
        self
    }

    /// Register a callback invoked after each solid block is compressed and written.
    ///
    /// The callback receives a [`WriteProgress`] describing the block that was
    /// just flushed. Use this to drive a progress bar or log compression ratios.
    pub fn with_progress<F: FnMut(WriteProgress) + Send + 'static>(mut self, f: F) -> Self {
        self.progress_fn = Some(Box::new(f));
        self
    }

    /// Override the solid-block size threshold (default 64 MiB).
    ///
    /// Note: setting `0` will be rejected with [`crate::error::ArcError::InvalidMethod`]
    /// when writing files or finalizing the archive. Use [`Self::try_with_block_threshold`]
    /// to validate eagerly.
    pub fn with_block_threshold(mut self, bytes: usize) -> Self {
        self.block_threshold = bytes;
        self
    }

    /// Validated variant of [`Self::with_block_threshold`] that rejects zero block sizes immediately.
    pub fn try_with_block_threshold(mut self, bytes: usize) -> Result<Self> {
        if bytes == 0 {
            return Err(crate::error::ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            ));
        }
        self.block_threshold = bytes;
        Ok(self)
    }

    /// Override the default compression method for blocks.
    pub fn with_method(mut self, method: Method) -> Self {
        self.default_method = method;
        self
    }

    /// Supply a password for encrypted methods (e.g. `zstd:3+aes-256`).
    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set a soft peak memory budget (in bytes) used to bound solid block sizing
    /// and the number of in-flight parallel compression blocks.
    pub fn with_memory_limit(mut self, bytes: usize) -> Self {
        self.memory_limit = Some(bytes);
        self
    }

    /// Validated variant of [`Self::with_memory_limit`] that rejects zero budgets.
    pub fn try_with_memory_limit(mut self, bytes: usize) -> Result<Self> {
        if bytes == 0 {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        self.memory_limit = Some(bytes);
        Ok(self)
    }

    /// Set the number of worker threads for independent block compression.
    ///
    /// Pass `0` to auto-detect available CPU parallelism, or `1` for sequential
    /// compression (default). Output remains strictly deterministic and ordered.
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = if threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        } else {
            threads
        };
        self
    }

    /// Attach a cooperative cancellation flag checked between files and blocks.
    pub fn with_cancel_token(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel_token = Some(cancel);
        self
    }

    fn check_cancelled(&self) -> Result<()> {
        if let Some(ref flag) = self.cancel_token {
            if flag.load(Ordering::Relaxed) {
                return Err(ArcError::Cancelled);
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

    fn max_in_flight(&self) -> usize {
        if self.threads <= 1 || self.dedup {
            return 1;
        }
        if let Some(mem) = self.memory_limit {
            let per_block = self.effective_block_threshold().saturating_mul(2).max(1);
            (mem / per_block).clamp(1, self.threads)
        } else {
            self.threads
        }
    }

    /// Enable content-addressed file-level deduplication.
    ///
    /// When enabled, adding a file whose BLAKE3 hash matches a previously
    /// added file stores only a reference — no duplicate bytes are written to
    /// any block.  Dedup is across blocks as well as within a single block.
    pub fn with_dedup(mut self) -> Self {
        self.dedup = true;
        self
    }

    /// Add a file to the archive.
    ///
    /// The data is accumulated in an internal buffer. When the buffer exceeds
    /// the block threshold, the block is automatically flushed.
    pub fn add_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.add_file_with_meta(path, data, 0, 0, 0)
    }

    /// Add a file with metadata (mtime and Unix permissions).
    pub fn add_file_with_meta(
        &mut self,
        path: &str,
        data: &[u8],
        mtime_secs: i64,
        mtime_nanos: u32,
        permissions: u32,
    ) -> Result<()> {
        if self.block_threshold == 0 {
            return Err(ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            ));
        }
        if self.memory_limit == Some(0) {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        self.check_cancelled()?;

        #[cfg(feature = "glb-encode")]
        let canonical_owned: Option<Vec<u8>> = if let Some(glb_opts) =
            method_glb_reorder_opts(&self.default_method)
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

        let effective_threshold = self.effective_block_threshold();
        if !self.pending.is_empty()
            && !self.block_buf.is_empty()
            && self.block_buf.len().saturating_add(data.len()) > effective_threshold
        {
            self.flush_block()?;
        }

        if self.dedup {
            let hash = *blake3::hash(data).as_bytes();

            // Cross-block hit: identical content was written in a previous block.
            if let Some(&(block_id, offset_in_block, size_in_block)) = self.seen_hashes.get(&hash) {
                self.cd.push(FileEntry {
                    path: path.to_string(),
                    original_size: data.len() as u64,
                    mtime_secs,
                    mtime_nanos,
                    permissions,
                    blake3_hash: hash,
                    block_id,
                    offset_in_block,
                    size_in_block,
                });
                return Ok(());
            }

            // Within-block hit: identical content is already in the current block buffer.
            if let Some(&(existing_offset, existing_len)) = self.block_hashes.get(&hash) {
                self.pending.push(PendingEntry {
                    path: path.to_string(),
                    offset: existing_offset,
                    len: existing_len,
                    mtime_secs,
                    mtime_nanos,
                    permissions,
                });
                // No new data; no size change; no threshold check needed.
                return Ok(());
            }

            // First occurrence: record before extending the buffer.
            self.block_hashes
                .insert(hash, (self.block_buf.len(), data.len()));
        }

        let offset = self.block_buf.len();
        self.block_buf.extend_from_slice(data);
        self.pending.push(PendingEntry {
            path: path.to_string(),
            offset,
            len: data.len(),
            mtime_secs,
            mtime_nanos,
            permissions,
        });

        if self.block_buf.len() >= effective_threshold {
            self.flush_block()?;
        }
        Ok(())
    }

    /// Add a file from disk by streaming it directly (avoids loading multi-GB files into RAM).
    pub fn add_path(&mut self, disk_path: &Path, archive_path: &str) -> Result<()> {
        let meta = std::fs::metadata(disk_path)?;
        let size_hint = Some(meta.len());
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((0, 0));
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let permissions = 0u32;

        let mut file = File::open(disk_path)?;
        self.add_reader(
            archive_path,
            &mut file,
            size_hint,
            mtime_secs,
            mtime_nanos,
            permissions,
        )
    }

    /// Stream a file from any [`Read`] source into the archive with bounded memory.
    ///
    /// Files smaller than the effective solid-block threshold are packed into the
    /// current solid block buffer; files larger than the threshold are streamed
    /// directly into their own block using a bounded spool without holding the
    /// uncompressed file in RAM.
    pub fn add_reader<R: Read>(
        &mut self,
        path: &str,
        reader: &mut R,
        size_hint: Option<u64>,
        mtime_secs: i64,
        mtime_nanos: u32,
        permissions: u32,
    ) -> Result<()> {
        if self.block_threshold == 0 {
            return Err(ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            ));
        }
        if self.memory_limit == Some(0) {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        self.check_cancelled()?;

        let effective_threshold = self.effective_block_threshold();
        #[cfg(feature = "glb-encode")]
        let needs_glb_canon = method_has_glb_reorder(&self.default_method);
        #[cfg(not(feature = "glb-encode"))]
        let needs_glb_canon = false;

        // Large single file: stream directly into a dedicated block without buffering
        // the full uncompressed payload in RAM.
        let stream_direct = !self.dedup
            && !needs_glb_canon
            && size_hint.is_some_and(|sz| sz > effective_threshold as u64);

        if stream_direct {
            return self.stream_large_file_block(
                path,
                reader,
                size_hint,
                mtime_secs,
                mtime_nanos,
                permissions,
            );
        }

        // Flush existing solid block before adding a file that would exceed the budget.
        if !self.pending.is_empty()
            && !self.block_buf.is_empty()
            && size_hint.is_some_and(|sz| {
                (self.block_buf.len() as u64).saturating_add(sz) > effective_threshold as u64
            })
        {
            self.flush_block()?;
        }

        // Fast path when dedup/GLB canonicalization are inactive: read chunks directly
        // into `self.block_buf` without allocating an extra per-file Vec.
        if !self.dedup && !needs_glb_canon {
            let offset = self.block_buf.len();
            if let Some(sz) = size_hint {
                let reserve = (sz as usize).min(effective_threshold);
                self.block_buf.reserve(reserve);
            }
            let mut chunk = [0u8; 64 * 1024];
            let mut total_read = 0usize;
            loop {
                self.check_cancelled()?;
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                self.block_buf.extend_from_slice(&chunk[..n]);
                total_read += n;

                // Unknown-size stream that grew past threshold: if this is the only
                // pending file in the block, continue streaming directly to avoid OOM!
                if size_hint.is_none()
                    && self.pending.is_empty()
                    && total_read > effective_threshold
                {
                    let buffered = std::mem::take(&mut self.block_buf);
                    let mut chained = Cursor::new(buffered).chain(reader);
                    return self.stream_large_file_block(
                        path,
                        &mut chained,
                        None,
                        mtime_secs,
                        mtime_nanos,
                        permissions,
                    );
                }
            }
            self.pending.push(PendingEntry {
                path: path.to_string(),
                offset,
                len: total_read,
                mtime_secs,
                mtime_nanos,
                permissions,
            });
            if self.block_buf.len() >= effective_threshold {
                self.flush_block()?;
            }
            return Ok(());
        }

        // Dedup or GLB canonicalization needs the full file slice first.
        let mut buf = Vec::with_capacity(
            size_hint
                .map(|s| (s as usize).min(effective_threshold))
                .unwrap_or(0),
        );
        reader.read_to_end(&mut buf)?;
        self.add_file_with_meta(path, &buf, mtime_secs, mtime_nanos, permissions)
    }

    fn stream_large_file_block<R: Read>(
        &mut self,
        path: &str,
        reader: &mut R,
        size_hint: Option<u64>,
        mtime_secs: i64,
        mtime_nanos: u32,
        permissions: u32,
    ) -> Result<()> {
        // Flush any buffered solid block and drain parallel workers to preserve strict block order.
        self.flush_block()?;
        self.drain_all_in_flight()?;

        // Read an initial sample (up to 64 KiB) for Auto filetype & compressibility probing.
        let mut sample = Vec::with_capacity(64 * 1024);
        let mut tmp = [0u8; 16 * 1024];
        while sample.len() < 64 * 1024 {
            let want = (64 * 1024 - sample.len()).min(tmp.len());
            let n = reader.read(&mut tmp[..want])?;
            if n == 0 {
                break;
            }
            sample.extend_from_slice(&tmp[..n]);
        }

        let input_size_for_hint = size_hint.unwrap_or(sample.len() as u64);
        let method = resolve_method_for_sample(
            &self.default_method,
            path,
            &sample,
            input_size_for_hint,
        );
        let encrypted_block = method_contains_encryption(&method);
        if encrypted_block && self.password.is_none() {
            return Err(ArcError::PasswordRequired);
        }

        let block_id = self.block_id;
        self.block_id += 1;
        let method_str = format!("{}", MethodDisplay(&method));

        let pipeline_chunk = self.effective_block_threshold().min(8 * 1024 * 1024).max(64 * 1024);
        let mut pipeline = match &self.password {
            Some(pw) => CodecPipeline::with_password(method, pw.clone()),
            None => CodecPipeline::new(method),
        }
        .with_block_size(pipeline_chunk);

        let chained = Cursor::new(sample).chain(reader);
        let mut hash_reader = Blake3CountingReader {
            inner: chained,
            hasher: blake3::Hasher::new(),
            bytes_read: 0,
            cancel: self.cancel_token.clone(),
        };
        let mut crc_spool = CrcSpoolWriter {
            spool: ProtectedSpool::new(),
            hasher: crc32fast::Hasher::new(),
            bytes_written: 0,
        };
        pipeline.compress(&mut hash_reader, &mut crc_spool)?;

        let uncompressed_len = hash_reader.bytes_read;
        let blake3_hash = *hash_reader.hasher.finalize().as_bytes();
        let compressed_len = crc_spool.bytes_written;
        let block_checksum = crc_spool.hasher.finalize();

        if encrypted_block {
            self.encrypted_any_block = true;
        }

        let block_header = BlockHeader {
            block_id,
            method: method_str,
            uncompressed_sz: uncompressed_len,
            compressed_sz: compressed_len,
            block_checksum,
        };
        let block_offset = self.output.stream_position()?;
        self.block_offsets.push(block_offset);
        block_header.serialize(&mut self.output)?;
        if let Some(ref mut rec_spool) = self.recovery_spool {
            block_header.serialize(rec_spool)?;
        }

        // Copy compressed bytes from the bounded spool in 64 KiB chunks.
        let mut spool_reader = crc_spool.spool.into_reader()?;
        let mut copy_buf = [0u8; 64 * 1024];
        loop {
            self.check_cancelled()?;
            let n = spool_reader.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            self.output.write_all(&copy_buf[..n])?;
            if let Some(ref mut rec_spool) = self.recovery_spool {
                rec_spool.write_all(&copy_buf[..n])?;
            }
        }

        self.total_uncompressed += uncompressed_len;
        if let Some(ref mut cb) = self.progress_fn {
            cb(WriteProgress {
                block_id,
                files_in_block: 1,
                block_uncompressed_bytes: uncompressed_len,
                block_compressed_bytes: compressed_len,
                total_uncompressed_bytes: self.total_uncompressed,
                block_ratio: compressed_len as f64 / uncompressed_len.max(1) as f64,
            });
        }

        self.cd.push(FileEntry {
            path: path.to_string(),
            original_size: uncompressed_len,
            mtime_secs,
            mtime_nanos,
            permissions,
            blake3_hash,
            block_id,
            offset_in_block: 0,
            size_in_block: uncompressed_len,
        });

        Ok(())
    }

    /// Resolve the concrete method for a block.
    ///
    /// Recursively resolves `Method::Auto` (including inside pipelines like
    /// `auto+aes-256`) using filetype detection, compressibility sampling,
    /// and early filter rejection.
    fn resolve_method(&self, block_buf: &[u8], pending: &[PendingEntry]) -> Method {
        let first_path = pending.first().map(|pe| pe.path.as_str()).unwrap_or("");
        resolve_method_for_sample(
            &self.default_method,
            first_path,
            block_buf,
            block_buf.len() as u64,
        )
    }

    fn write_completed_block(&mut self, done: CompletedBlock) -> Result<()> {
        if done.encrypted {
            self.encrypted_any_block = true;
        }
        let block_header = BlockHeader {
            block_id: done.block_id,
            method: done.method_str,
            uncompressed_sz: done.uncompressed_len,
            compressed_sz: done.compressed.len() as u64,
            block_checksum: done.block_checksum,
        };
        let block_offset = self.output.stream_position()?;
        self.block_offsets.push(block_offset);
        block_header.serialize(&mut self.output)?;
        self.output.write_all(&done.compressed)?;
        if let Some(ref mut spool) = self.recovery_spool {
            block_header.serialize(spool)?;
            spool.write_all(&done.compressed)?;
        }

        let compressed_len = done.compressed.len() as u64;
        self.total_uncompressed += done.uncompressed_len;
        if let Some(ref mut cb) = self.progress_fn {
            cb(WriteProgress {
                block_id: done.block_id,
                files_in_block: done.entries.len(),
                block_uncompressed_bytes: done.uncompressed_len,
                block_compressed_bytes: compressed_len,
                total_uncompressed_bytes: self.total_uncompressed,
                block_ratio: compressed_len as f64 / done.uncompressed_len.max(1) as f64,
            });
        }

        for entry in done.entries {
            if self.dedup {
                self.seen_hashes.entry(entry.blake3_hash).or_insert((
                    entry.block_id,
                    entry.offset_in_block,
                    entry.size_in_block,
                ));
            }
            self.cd.push(entry);
        }
        Ok(())
    }

    fn drain_one_in_flight(&mut self) -> Result<()> {
        if let Some(rx) = self.in_flight.pop_front() {
            let completed = rx
                .recv()
                .map_err(|_| ArcError::Archive("parallel block worker exited unexpectedly".into()))??;
            self.write_completed_block(completed)?;
        }
        Ok(())
    }

    fn drain_all_in_flight(&mut self) -> Result<()> {
        while !self.in_flight.is_empty() {
            self.drain_one_in_flight()?;
        }
        Ok(())
    }

    /// Flush the current solid block (if non-empty) to the output.
    ///
    /// Compresses with the configured method, writes a block header, the
    /// compressed bytes, and records all pending file entries in the central
    /// directory.
    pub fn flush_block(&mut self) -> Result<()> {
        if self.block_buf.is_empty() && self.pending.is_empty() {
            return Ok(());
        }
        self.check_cancelled()?;

        let block_id = self.block_id;
        self.block_id += 1;

        let max_in_flight = self.max_in_flight();

        // Parallel independent block path (strictly ordered FIFO drain, bounded memory).
        if max_in_flight > 1 {
            let uncompressed = std::mem::take(&mut self.block_buf);
            let pending = std::mem::take(&mut self.pending);
            let method = self.resolve_method(&uncompressed, &pending);
            let encrypted_block = method_contains_encryption(&method);
            if encrypted_block && self.password.is_none() {
                return Err(ArcError::PasswordRequired);
            }
            let password = self.password.clone();
            let pipeline_chunk = self
                .effective_block_threshold()
                .min(8 * 1024 * 1024)
                .max(64 * 1024);

            let pool = match &self.pool {
                Some(p) => Arc::clone(p),
                None => {
                    let built = Arc::new(
                        rayon::ThreadPoolBuilder::new()
                            .num_threads(self.threads)
                            .build()
                            .map_err(|e| ArcError::Archive(format!("thread pool init failed: {e}")))?,
                    );
                    self.pool = Some(Arc::clone(&built));
                    built
                }
            };

            let (tx, rx) = mpsc::sync_channel::<Result<CompletedBlock>>(1);
            pool.spawn(move || {
                let res = compress_block_job(
                    block_id,
                    &uncompressed,
                    pending,
                    method,
                    password,
                    encrypted_block,
                    pipeline_chunk,
                );
                let _ = tx.send(res);
            });
            self.in_flight.push_back(rx);

            while self.in_flight.len() >= max_in_flight {
                self.drain_one_in_flight()?;
            }
            return Ok(());
        }

        // Sequential path with reusable `block_buf` and `compressed_buf`.
        let pending = std::mem::take(&mut self.pending);
        let method = self.resolve_method(&self.block_buf, &pending);
        let encrypted_block = method_contains_encryption(&method);
        if encrypted_block && self.password.is_none() {
            return Err(ArcError::PasswordRequired);
        }
        let method_str = format!("{}", MethodDisplay(&method));
        let pipeline_chunk = self
            .effective_block_threshold()
            .min(8 * 1024 * 1024)
            .max(64 * 1024);
        let mut pipeline = match &self.password {
            Some(pw) => CodecPipeline::with_password(method, pw.clone()),
            None => CodecPipeline::new(method),
        }
        .with_block_size(pipeline_chunk);

        self.compressed_buf.clear();
        pipeline.compress(&self.block_buf[..], &mut self.compressed_buf)?;
        if encrypted_block {
            self.encrypted_any_block = true;
        }

        let block_checksum = crc32fast::hash(&self.compressed_buf);
        let uncompressed_len = self.block_buf.len() as u64;
        let compressed_len = self.compressed_buf.len() as u64;

        let block_header = BlockHeader {
            block_id,
            method: method_str,
            uncompressed_sz: uncompressed_len,
            compressed_sz: compressed_len,
            block_checksum,
        };

        let block_offset = self.output.stream_position()?;
        self.block_offsets.push(block_offset);
        block_header.serialize(&mut self.output)?;
        self.output.write_all(&self.compressed_buf)?;
        if let Some(ref mut spool) = self.recovery_spool {
            block_header.serialize(spool)?;
            spool.write_all(&self.compressed_buf)?;
        }

        self.total_uncompressed += uncompressed_len;
        if let Some(ref mut cb) = self.progress_fn {
            cb(WriteProgress {
                block_id,
                files_in_block: pending.len(),
                block_uncompressed_bytes: uncompressed_len,
                block_compressed_bytes: compressed_len,
                total_uncompressed_bytes: self.total_uncompressed,
                block_ratio: compressed_len as f64 / uncompressed_len.max(1) as f64,
            });
        }

        // Register every file that lived in this block.
        for pe in pending {
            let hash_bytes = blake3::hash(&self.block_buf[pe.offset..pe.offset + pe.len]);
            let mut blake3_hash = [0u8; 32];
            blake3_hash.copy_from_slice(hash_bytes.as_bytes());

            let entry = FileEntry {
                path: pe.path,
                original_size: pe.len as u64,
                mtime_secs: pe.mtime_secs,
                mtime_nanos: pe.mtime_nanos,
                permissions: pe.permissions,
                blake3_hash,
                block_id,
                offset_in_block: pe.offset as u64,
                size_in_block: pe.len as u64,
            };

            if self.dedup {
                self.seen_hashes.entry(blake3_hash).or_insert((
                    block_id,
                    pe.offset as u64,
                    pe.len as u64,
                ));
            }

            self.cd.push(entry);
        }

        if self.dedup {
            self.block_hashes.clear();
        }

        // Reuse `block_buf` and `compressed_buf` allocations, trimming oversized spikes.
        let retain_cap = self.effective_block_threshold().min(64 * 1024 * 1024);
        self.block_buf.clear();
        if self.block_buf.capacity() > retain_cap.saturating_mul(2) {
            self.block_buf.shrink_to(retain_cap);
        }
        self.compressed_buf.clear();
        if self.compressed_buf.capacity() > retain_cap.saturating_mul(2) {
            self.compressed_buf.shrink_to(retain_cap);
        }

        Ok(())
    }

    /// Flush all remaining data, write the central directory, footer, and
    /// locator. Consumes the writer.
    pub fn finish(mut self) -> Result<W> {
        if self.block_threshold == 0 {
            return Err(ArcError::InvalidMethod(
                "block threshold must be greater than zero".to_string(),
            ));
        }
        if self.memory_limit == Some(0) {
            return Err(ArcError::InvalidMethod(
                "memory limit must be greater than zero".to_string(),
            ));
        }
        self.flush_block()?;
        self.drain_all_in_flight()?;

        let num_blocks = self.block_id;
        let num_entries = self.cd.len() as u32;

        // Central directory.
        let cd_bytes = self.cd.serialize()?;
        let cd_checksum_hash = blake3::hash(&cd_bytes);
        let mut cd_checksum = [0u8; 16];
        cd_checksum.copy_from_slice(&cd_checksum_hash.as_bytes()[..16]);

        let cd_offset = self.output.stream_position()?;
        self.output.write_all(&cd_bytes)?;
        if let Some(ref mut spool) = self.recovery_spool {
            spool.write_all(&cd_bytes)?;
        }

        // Write O(1) seekable block-offset table immediately after central directory.
        let mut offset_table = Vec::with_capacity(self.block_offsets.len() * 8);
        for &off in &self.block_offsets {
            offset_table.extend_from_slice(&off.to_le_bytes());
        }
        self.output.write_all(&offset_table)?;
        if let Some(ref mut spool) = self.recovery_spool {
            spool.write_all(&offset_table)?;
        }

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut flags = FLAG_BLOCK_OFFSETS;
        if self.recovery_percent > 0 && self.recovery_spool.is_some() {
            flags |= FLAG_RECOVERY;
        }
        if self.encrypted_any_block {
            flags |= FLAG_ENCRYPTED;
        }

        // Footer.
        let footer_offset = self.output.stream_position()?;
        let footer = Footer {
            version: 1,
            flags,
            num_blocks,
            num_entries,
            cd_offset,
            cd_size: cd_bytes.len() as u32,
            cd_compressed: 0,
            cd_checksum,
            created_at,
        };
        let footer_bytes = footer.to_bytes();
        self.output.write_all(&footer_bytes)?;
        if let Some(ref mut spool) = self.recovery_spool {
            spool.write_all(&footer_bytes)?;
        }

        if self.recovery_percent > 0 {
            if let Some(spool) = self.recovery_spool.take() {
                let protected_len = self.output.stream_position()?;
                let mut reader = spool.into_reader()?;
                write_arcmax_recovery(
                    &mut reader,
                    protected_len,
                    footer_offset,
                    self.recovery_percent,
                    &mut self.output,
                )?;
            }
        }

        // Locator.
        let locator = Locator {
            footer_offset,
            footer_size: FOOTER_SIZE as u32,
        };
        locator.serialize(&mut self.output)?;

        Ok(self.output)
    }
}

impl ArchiveWriter<VolumeWriter> {
    /// Create a multi-volume ArcMax archive writer splitting output into
    /// numbered volumes (`.001`, `.002`, ...) of at most `volume_size` bytes each.
    pub fn create_volumes(base_path: &Path, volume_size: u64) -> Result<Self> {
        let writer = VolumeWriter::new(base_path, volume_size)?;
        Self::new(writer)
    }
}

// ---------------------------------------------------------------------------
// Bounded spool for RS-protected span (RAM up to 16 MiB, then temp file)
// ---------------------------------------------------------------------------

const SPOOL_MEM_LIMIT: usize = 16 * 1024 * 1024;
static SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

enum SpoolBackend {
    Memory(Vec<u8>),
    File { file: File, path: PathBuf },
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
            "arcmax_rec_spool_{}_{}.tmp",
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

    fn into_reader(mut self) -> io::Result<SpoolReader> {
        let backend = std::mem::replace(&mut self.backend, SpoolBackend::Memory(Vec::new()));
        match backend {
            SpoolBackend::Memory(buf) => Ok(SpoolReader::Memory(Cursor::new(buf))),
            SpoolBackend::File { mut file, path } => {
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(SpoolReader::File { file, path })
            }
        }
    }
}

impl Write for ProtectedSpool {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.backend {
            SpoolBackend::Memory(vec) => {
                if vec.len() + buf.len() <= SPOOL_MEM_LIMIT {
                    vec.extend_from_slice(buf);
                    Ok(buf.len())
                } else {
                    let (mut file, path) = Self::spill_to_file(vec)?;
                    file.write_all(buf)?;
                    self.backend = SpoolBackend::File { file, path };
                    Ok(buf.len())
                }
            }
            SpoolBackend::File { file, .. } => file.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.backend {
            SpoolBackend::Memory(_) => Ok(()),
            SpoolBackend::File { file, .. } => file.flush(),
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

enum SpoolReader {
    Memory(Cursor<Vec<u8>>),
    File { file: File, path: PathBuf },
}

impl Read for SpoolReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            SpoolReader::Memory(c) => c.read(buf),
            SpoolReader::File { file, .. } => file.read(buf),
        }
    }
}

impl Seek for SpoolReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            SpoolReader::Memory(c) => c.seek(pos),
            SpoolReader::File { file, .. } => file.seek(pos),
        }
    }
}

impl Drop for SpoolReader {
    fn drop(&mut self) {
        if let SpoolReader::File { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

// We need `Display` for Method to produce the method string. Rather than
// duplicating logic, use the existing `fmt::Display` impl.
struct MethodDisplay<'a>(&'a Method);

impl<'a> fmt::Display for MethodDisplay<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.0, f)
    }
}

#[cfg(feature = "glb-encode")]
fn method_glb_reorder_opts(method: &Method) -> Option<crate::codec::filters::glb::GlbOptions> {
    match method {
        Method::Glb(opts) if opts.reorder => Some(*opts),
        Method::Pipeline(stages) => stages.iter().find_map(method_glb_reorder_opts),
        Method::Blocked(b) => method_glb_reorder_opts(&b.inner),
        _ => None,
    }
}

#[cfg(feature = "glb-encode")]
fn method_has_glb_reorder(method: &Method) -> bool {
    method_glb_reorder_opts(method).is_some()
}

fn method_contains_encryption(method: &Method) -> bool {
    match method {
        Method::Encryption(_) => true,
        Method::Pipeline(stages) => stages.iter().any(method_contains_encryption),
        Method::Blocked(b) => method_contains_encryption(&b.inner),
        _ => false,
    }
}

fn resolve_method_for_sample(
    configured: &Method,
    first_path: &str,
    sample: &[u8],
    input_size: u64,
) -> Method {
    match configured {
        Method::Auto => {
            if sample.is_empty() && first_path.is_empty() {
                Method::Store
            } else {
                let cfg = SuggestionConfig::default().with_input_size(input_size);
                crate::auto::select_for_block(first_path, sample, &cfg)
            }
        }
        Method::Pipeline(stages) if stages.iter().any(|s| matches!(s, Method::Auto)) => {
            let mut flattened = Vec::with_capacity(stages.len());
            for stage in stages {
                let resolved = resolve_method_for_sample(stage, first_path, sample, input_size);
                match resolved {
                    Method::Pipeline(inner) => flattened.extend(inner),
                    other => flattened.push(other),
                }
            }
            match flattened.len() {
                0 => Method::Store,
                1 => flattened.pop().unwrap(),
                _ => Method::Pipeline(flattened),
            }
        }
        other => other.clone(),
    }
}

fn compress_block_job(
    block_id: u32,
    uncompressed: &[u8],
    pending: Vec<PendingEntry>,
    method: Method,
    password: Option<Vec<u8>>,
    encrypted: bool,
    pipeline_chunk: usize,
) -> Result<CompletedBlock> {
    let method_str = format!("{}", MethodDisplay(&method));
    let mut pipeline = match password {
        Some(pw) => CodecPipeline::with_password(method, pw),
        None => CodecPipeline::new(method),
    }
    .with_block_size(pipeline_chunk);

    let mut compressed = Vec::new();
    pipeline.compress(uncompressed, &mut compressed)?;
    let block_checksum = crc32fast::hash(&compressed);

    let mut entries = Vec::with_capacity(pending.len());
    for pe in pending {
        let hash_bytes = blake3::hash(&uncompressed[pe.offset..pe.offset + pe.len]);
        let mut blake3_hash = [0u8; 32];
        blake3_hash.copy_from_slice(hash_bytes.as_bytes());
        entries.push(FileEntry {
            path: pe.path,
            original_size: pe.len as u64,
            mtime_secs: pe.mtime_secs,
            mtime_nanos: pe.mtime_nanos,
            permissions: pe.permissions,
            blake3_hash,
            block_id,
            offset_in_block: pe.offset as u64,
            size_in_block: pe.len as u64,
        });
    }

    Ok(CompletedBlock {
        block_id,
        method_str,
        uncompressed_len: uncompressed.len() as u64,
        compressed,
        block_checksum,
        encrypted,
        entries,
    })
}

struct Blake3CountingReader<R: Read> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
    cancel: Option<Arc<AtomicBool>>,
}

impl<R: Read> Read for Blake3CountingReader<R> {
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

struct CrcSpoolWriter {
    spool: ProtectedSpool,
    hasher: crc32fast::Hasher,
    bytes_written: u64,
}

impl Write for CrcSpoolWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.spool.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_written += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.spool.flush()
    }
}

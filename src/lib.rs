//! Pure Rust FreeArc, classic SEA ARC, and ArcMax archive library and CLI.
//!
//! `arcmax` provides 100% pure-Rust, MIT-licensed archive reading, verification,
//! repair, and creation with zero C/C++ FFI dependencies.
//!
//! # Cargo Features
//!
//! - `cli` *(default)*: `arcmax` CLI binary (`walkdir`, `filters-encode`, `glb`).
//! - `glb` *(default)* / `glb-encode` / `glb-decode`: GLB/glTF 2.0 mesh prefilter
//!   (split so decode-only stubs can omit encoder tables).
//! - `filters-encode` *(default)*: encoding paths for specialized AMXF/domain prefilters
//!   (decoders are always available).
//! - `sfx-stub`: minimal decode-only self-extractor binary (`glb-decode`, `zstd-decode`, `argon2`).
//! - `zstd` *(default)* / `zstd-decode`: pure-Rust Zstandard via `mzstd` (full vs decode-only).
//! - `lz4`, `brotli`, `snappy`, `deflate`, `ooxml`, `tar-zst`, `mmap`, `argon2` *(all default)*:
//!   optional modern codecs, container filters, mmap reads, and Argon2id key derivation.
//! - `unstable-tagged-offsets`: experimental PPMd-H allocator optimization.
//!
//! Minimum Supported Rust Version (MSRV): **1.89**.

pub mod api;
pub mod archive;
pub mod auto;
pub mod codec;
pub(crate) mod core;
pub mod crypto;
pub mod error;
pub mod filetype;
pub(crate) mod formats;
pub(crate) mod io;
pub mod method;
pub mod srep;
pub mod tar_zst;
pub(crate) mod util;

pub use api::{
    compress, compress_stream, compress_with, decompress, decompress_stream, decompress_with,
    CompressionOptions, DecompressionOptions,
};
pub use archive::{
    build_sfx, glob_match, probe_archive, probe_archive_file, read_sfx_config_file,
    repair_archive, AnyArchiveReader, ArcMaxReader, ArcMaxWriter, ArchiveBuilder, ArchiveFormat,
    ArchiveInfo, ExtractionLimits, FreeArcOptions, FreeArcReader, FreeArcWriter, OverwritePolicy,
    Preset, RecoveryReport, SfxConfig, SfxOverwriteMode, SfxReport, UnifiedEntry,
};
pub use error::{ArcError, Result};
pub use method::{CodecPipeline, Method};

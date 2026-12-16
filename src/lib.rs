//! FreeArc Rust port.
//!
//! The public API is organized around typed methods, codec traits, and
//! archive/pipeline modules in 100% pure Rust.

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
    build_sfx, read_sfx_config_file, repair_archive, AnyArchiveReader, ArcMaxReader, ArcMaxWriter,
    ArchiveFormat, FreeArcOptions, FreeArcReader, FreeArcWriter, RecoveryReport, SfxConfig,
    SfxOverwriteMode, SfxReport, UnifiedEntry,
};
pub use error::{ArcError, Result};
pub use method::{CodecPipeline, Method};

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

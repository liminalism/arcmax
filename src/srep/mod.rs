//! Pure Rust port of SREP — huge-dictionary LZ77 preprocessor.

pub mod compress;
pub mod config;
pub mod decompress;
pub mod error;
pub mod format;
pub mod hash;
pub mod matchers;
pub mod types;

pub use compress::{compress, CompressionReport};
pub use config::{
    Acceleration, HashKind, LargePageMode, Method, OutputMode, PerfCounters, SrepConfig,
};
pub use decompress::{decompress, DecompressionReport};
pub use error::SrepError;
pub use types::{ChunkId, Offset, Stat, NOT_FOUND};

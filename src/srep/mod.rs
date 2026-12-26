pub mod config;
mod decode;
mod digest;
mod encode;
mod search;
pub(crate) mod spool;

use std::io;
use thiserror::Error;

pub use config::{Acceleration, HashKind, LargePageMode, Method, OutputMode, SrepConfig};
pub use decode::decompress;
pub use encode::compress;

#[derive(Debug, Error)]
pub enum SrepError {
    #[error("SREP I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid SREP stream: {0}")]
    Format(&'static str),
    #[error("unsupported SREP option: {0}")]
    Unsupported(&'static str),
    #[error("cannot allocate {bytes} bytes for {component}")]
    Allocation { component: &'static str, bytes: u64 },
    #[error("SREP overflow: {0}")]
    Overflow(&'static str),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CompressionReport {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub blocks_written: u64,
    pub matches_written: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DecompressionReport {
    pub bytes_out: u64,
    pub blocks_decoded: u64,
}

type Result<T> = std::result::Result<T, SrepError>;

const MAGIC: u32 = 0x26351817;
const NAME: u32 = 0x50455253;
const FOOTER: u32 = 24;
const RECORD: u32 = 16;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Run {
    dest: u64,
    src: u64,
    len: u32,
}

impl Run {
    fn end(self) -> u64 {
        self.dest + u64::from(self.len)
    }
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(SrepError::Overflow("position"))
}

fn allocation<T>(component: &'static str, count: usize) -> SrepError {
    SrepError::Allocation {
        component,
        bytes: (count as u64).saturating_mul(size_of::<T>() as u64),
    }
}

fn reserve<T>(items: &mut Vec<T>, more: usize, component: &'static str) -> Result<()> {
    items
        .try_reserve(more)
        .map_err(|_| allocation::<T>(component, items.len().saturating_add(more)))
}

use std::io::{self, Read, Write};

use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

pub mod decode;
pub mod encode;

const BLOCK: usize = 8 << 20;
const PIECE: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepOptions {
    pub block_size: usize,
    pub min_compression: i32,
    pub chunk_size: usize,
    pub min_match_len: i32,
    pub barrier: i32,
    pub smallest_len: i32,
    pub hash_size_log: u32,
    pub amplifier: i32,
}

impl Default for RepOptions {
    fn default() -> Self {
        Self {
            block_size: 64 << 20,
            min_compression: 100,
            chunk_size: 0,
            min_match_len: 512,
            barrier: i32::MAX,
            smallest_len: 512,
            hash_size_log: 0,
            amplifier: 1,
        }
    }
}

pub struct RepCodec {
    options: RepOptions,
}

impl RepCodec {
    pub fn new(options: RepOptions) -> Self {
        Self { options }
    }
}

impl Codec for RepCodec {
    fn name(&self) -> &'static str {
        "rep"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        encode::compress(input, output, &self.options)
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        decode::decompress(input, output)
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        match direction {
            Direction::Compress => encode::memory(&self.options),
            Direction::Decompress => MemoryUsage {
                read_bytes: (BLOCK + 8) as u64,
                write_bytes: PIECE as u64,
                working_bytes: self.options.block_size as u64,
            },
        }
    }
}

fn invalid(message: &str) -> ArcError {
    ArcError::Codec {
        codec: "rep",
        message: message.into(),
    }
}

fn read_block(reader: &mut dyn Read, bytes: &mut Vec<u8>, limit: usize) -> Result<()> {
    bytes.clear();
    let mut filled = 0;
    while filled < limit {
        let end = if filled < bytes.len() {
            bytes.len()
        } else {
            limit.min(filled.saturating_add(PIECE))
        };
        if end > bytes.capacity() {
            let target = limit.min(end.max(bytes.capacity().saturating_mul(2)));
            bytes
                .try_reserve_exact(target - filled)
                .map_err(|_| invalid("block too large"))?;
        }
        bytes.resize(end, 0);
        match reader.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bytes.truncate(filled);
    Ok(())
}

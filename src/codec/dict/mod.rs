use std::io::{self, Read, Write};

use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

pub mod decode;
pub mod encode;
mod phrases;

const MAX_PLAIN: usize = 256 << 20;
const CHUNK: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictOptions {
    pub block_size: usize,
    pub min_compression: i32,
    pub min_weak_chars: i32,
    pub min_large_cnt: i32,
    pub min_medium_cnt: i32,
    pub min_small_cnt: i32,
    pub min_ratio: i32,
}

impl Default for DictOptions {
    fn default() -> Self {
        Self {
            block_size: 64 << 20,
            min_compression: 100,
            min_weak_chars: 20,
            min_large_cnt: 2048,
            min_medium_cnt: 100,
            min_small_cnt: 50,
            min_ratio: 4,
        }
    }
}

pub struct DictCodec {
    options: DictOptions,
}

impl DictCodec {
    pub fn new(options: DictOptions) -> Self {
        Self { options }
    }
}

impl Codec for DictCodec {
    fn name(&self) -> &'static str {
        "dict"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        encode::compress(input, output, &self.options)
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        decode::decompress(input, output)
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let size = self.options.block_size.min(MAX_PLAIN);
        match direction {
            Direction::Compress => encode::memory(size),
            Direction::Decompress => MemoryUsage {
                read_bytes: size as u64,
                write_bytes: CHUNK as u64,
                working_bytes: (size + (256 * 256) * (255 + 8) + 8192) as u64,
            },
        }
    }
}

fn invalid(message: &str) -> ArcError {
    ArcError::Codec {
        codec: "dict",
        message: message.into(),
    }
}

fn read_block(reader: &mut dyn Read, bytes: &mut Vec<u8>, limit: usize) -> Result<()> {
    bytes.clear();
    while bytes.len() < limit {
        let from = bytes.len();
        let end = limit.min(from.saturating_add(CHUNK));
        if bytes.capacity() < end {
            let target = limit.min(end.max(bytes.capacity().saturating_mul(2)));
            bytes
                .try_reserve_exact(target - from)
                .map_err(|_| invalid("block too large"))?;
        }
        bytes.resize(end, 0);
        let n = fill(reader, &mut bytes[from..])?;
        if n < end - from {
            bytes.truncate(from + n);
            break;
        }
    }
    Ok(())
}

fn fill(reader: &mut dyn Read, out: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < out.len() {
        match reader.read(&mut out[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

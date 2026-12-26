pub mod decode;
mod emit;
pub mod encode;
mod finder;
mod format;
mod history;
mod model;
mod parse;
mod tables;

use std::io::{Read, Write};

use crate::codec::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

pub use format::{EncodingMethod, EntropyKind, TornadoHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserKind {
    Greedy,
    Lazy,
    Optimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchFinderKind {
    NonCaching,
    Caching { min_len: usize, cycled: bool },
    BinaryTree { min_len: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash3Mode {
    Disabled,
    Hash2,
    Hash3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TornadoOptions {
    pub level: Option<u8>,
    pub entropy: EntropyKind,
    pub parser: ParserKind,
    pub buffer_size: usize,
    pub hash_size: usize,
    pub hash_row_width: usize,
    pub match_finder: MatchFinderKind,
    pub update_step: usize,
    pub fast_bytes: usize,
    pub find_tables: bool,
    pub aux_hash_size: usize,
    pub aux_hash_row_width: usize,
    pub hash3_mode: Hash3Mode,
}

impl Default for TornadoOptions {
    fn default() -> Self {
        Self::preset(5).unwrap()
    }
}

impl TornadoOptions {
    pub fn store() -> Self {
        Self::preset(0).unwrap()
    }

    pub fn preset(level: u8) -> Result<Self> {
        let entropy = match level {
            0 => EntropyKind::Store,
            1 => EntropyKind::Byte,
            2 => EntropyKind::Bit,
            3..=4 => EntropyKind::Huffman,
            5..=16 => EntropyKind::Arithmetic,
            _ => return Err(ArcError::InvalidMethod(format!("tornado:{level}"))),
        };
        let parser = match level {
            0..=3 => ParserKind::Greedy,
            4..=7 => ParserKind::Lazy,
            _ => ParserKind::Optimal,
        };
        let match_finder = match level {
            0..=2 => MatchFinderKind::NonCaching,
            3..=4 => MatchFinderKind::Caching {
                min_len: 4,
                cycled: false,
            },
            5..=11 => MatchFinderKind::Caching {
                min_len: 5,
                cycled: level >= 7,
            },
            12 => MatchFinderKind::BinaryTree { min_len: 5 },
            13 | 15 => MatchFinderKind::BinaryTree { min_len: 4 },
            _ => MatchFinderKind::BinaryTree { min_len: 3 },
        };
        let hash3_mode = match level {
            0..=2 => Hash3Mode::Disabled,
            3..=7 => Hash3Mode::Hash3,
            _ => Hash3Mode::Hash2,
        };
        let i = level as usize;
        Ok(Self {
            level: Some(level),
            entropy,
            parser,
            match_finder,
            hash3_mode,
            buffer_size: [1, 2, 4, 4, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 32, 32, 32][i] << 20,
            hash_size: [0, 1, 2, 4, 8, 8, 8, 16, 16, 16, 16, 16, 8, 8, 8, 8, 8][i] << 19,
            hash_row_width: [1, 1, 1, 2, 2, 2, 8, 48, 8, 12, 20, 32, 16, 24, 32, 48, 80][i],
            update_step: 1,
            fast_bytes: [
                32, 32, 32, 32, 32, 32, 32, 32, 32, 36, 40, 48, 48, 64, 80, 96, 128,
            ][i],
            find_tables: level >= 3,
            aux_hash_size: 1 << 20,
            aux_hash_row_width: [1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 2, 3, 3, 4, 4, 4, 4][i],
        })
    }
}

pub struct TornadoCodec {
    options: TornadoOptions,
    history_bytes: Option<u64>,
}

impl TornadoCodec {
    pub fn new(options: TornadoOptions) -> Self {
        Self {
            options,
            history_bytes: None,
        }
    }
}

struct CountRead<'a> {
    reader: &'a mut dyn Read,
    bytes: u64,
}

impl Read for CountRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

impl Codec for TornadoCodec {
    fn name(&self) -> &'static str {
        "tornado"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        encode::compress(input, output, &self.options)
    }

    fn decompress(
        &mut self,
        input: &mut dyn Read,
        mut output: &mut dyn Write,
    ) -> Result<CodecReport> {
        let mut source = CountRead {
            reader: input,
            bytes: 0,
        };
        let (bytes_out, capacity) = decode::decode_stream(&mut source, &mut output)?;
        self.history_bytes = Some(capacity as u64);
        Ok(CodecReport {
            bytes_in: source.bytes,
            bytes_out,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        match direction {
            Direction::Compress => encode::memory_usage(&self.options),
            Direction::Decompress => MemoryUsage {
                working_bytes: self
                    .history_bytes
                    .unwrap_or(self.options.buffer_size.max(65536) as u64)
                    .saturating_add(131072),
                ..MemoryUsage::default()
            },
        }
    }
}

#[cfg(test)]
mod tests;

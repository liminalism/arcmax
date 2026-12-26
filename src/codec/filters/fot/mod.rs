//! fot.deflate is an MIT licensed project asset built from aggregate byte-pair counts.
//! Training sources: the first 80,000,000 bytes of Matt Mahoney's enwik8 (English
//! Wikipedia contributors, GFDL) and up to 100,000 bytes per public crates.io package
//! (respective upstream licences; package list in tests/fot/crates.txt).

use super::Filter;
use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};
use std::{
    fmt,
    io::{Read, Write},
};

#[cfg(feature = "fot-decode")]
mod decode;
#[cfg(feature = "fot-encode")]
mod encode;
#[cfg(feature = "fot-decode")]
mod fold;
#[cfg(feature = "fot-encode")]
mod trie;
#[cfg(feature = "fot-decode")]
mod wire;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FotMode {
    #[default]
    Viterbi,
    Greedy,
    CaseOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FotOptions {
    pub mode: FotMode,
    pub case_fold: bool,
    pub adaptive: bool,
}
impl Default for FotOptions {
    fn default() -> Self {
        Self {
            mode: FotMode::Viterbi,
            case_fold: true,
            adaptive: true,
        }
    }
}
impl FotOptions {
    pub(crate) fn parse(params: &[&str]) -> Result<Self> {
        let mut opts = Self::default();
        let mut mode = None;
        for param in params {
            let next = match param.to_ascii_lowercase().as_str() {
                "fast" | "greedy" => FotMode::Greedy,
                "case" => FotMode::CaseOnly,
                "viterbi" => FotMode::Viterbi,
                "nocase" => {
                    opts.case_fold = false;
                    continue;
                }
                "k0" => {
                    opts.adaptive = false;
                    continue;
                }
                _ => {
                    return Err(ArcError::InvalidMethod(format!(
                        "unknown fot parameter: {param}"
                    )))
                }
            };
            if mode.replace(next).is_some() {
                return Err(ArcError::InvalidMethod("multiple fot modes".into()));
            }
        }
        opts.mode = mode.unwrap_or_default();
        Ok(opts)
    }
    pub(crate) fn capabilities(self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: match self.mode {
                FotMode::Viterbi => 12,
                FotMode::Greedy => 35,
                FotMode::CaseOnly => 200,
            },
            decompress_speed_mb_per_sec: 120,
            typical_ratio_pct: if self.mode == FotMode::CaseOnly {
                100
            } else {
                55
            },
            min_useful_bytes: 1024,
            peak_memory_mib: 16,
            parallelizable: false,
        }
    }
}

impl fmt::Display for FotOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.mode {
            FotMode::Viterbi => "fot",
            FotMode::Greedy => "fot:fast",
            FotMode::CaseOnly => "fot:case",
        })?;
        if !self.case_fold {
            f.write_str(":nocase")?;
        }
        if !self.adaptive {
            f.write_str(":k0")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FotFilter {
    opts: FotOptions,
}
impl FotFilter {
    pub fn new(opts: FotOptions) -> Self {
        Self { opts }
    }
    pub fn options(&self) -> FotOptions {
        self.opts
    }
}
impl Filter for FotFilter {
    fn name(&self) -> &'static str {
        "fot"
    }
    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        #[cfg(feature = "fot-encode")]
        {
            encode::encode(input, self.opts, output)
        }
        #[cfg(not(feature = "fot-encode"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "fot encoding requires the 'fot-encode' feature".into(),
            ))
        }
    }
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        #[cfg(feature = "fot-decode")]
        {
            decode::decode(input, output)
        }
        #[cfg(not(feature = "fot-decode"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "fot decoding requires the 'fot-decode' feature".into(),
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FotCodec {
    filter: FotFilter,
}
impl FotCodec {
    pub fn new(opts: FotOptions) -> Self {
        Self {
            filter: FotFilter::new(opts),
        }
    }
    pub fn options(&self) -> FotOptions {
        self.filter.options()
    }
    fn run(
        &mut self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        direction: Direction,
    ) -> Result<CodecReport> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let mut out = Vec::new();
        match direction {
            Direction::Compress => self.filter.encode(&buf, &mut out)?,
            Direction::Decompress => self.filter.decode(&buf, &mut out)?,
        }
        output.write_all(&out)?;
        Ok(CodecReport {
            bytes_in: buf.len() as u64,
            bytes_out: out.len() as u64,
        })
    }
}
impl Codec for FotCodec {
    fn name(&self) -> &'static str {
        "fot"
    }
    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.run(input, output, Direction::Compress)
    }
    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.run(input, output, Direction::Decompress)
    }
    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: if direction == Direction::Compress {
                16 << 20
            } else {
                1 << 20
            },
            ..MemoryUsage::default()
        }
    }
    fn capabilities(&self) -> CodecCapabilities {
        self.options().capabilities()
    }
}

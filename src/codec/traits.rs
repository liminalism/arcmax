use std::io::{Read, Write};

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Compress,
    Decompress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryUsage {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub working_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CodecReport {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecCapabilities {
    pub compress_speed_mb_per_sec: u32,
    pub decompress_speed_mb_per_sec: u32,
    pub typical_ratio_pct: u8,
    pub min_useful_bytes: u32,
    pub peak_memory_mib: u32,
    pub parallelizable: bool,
}

impl Default for CodecCapabilities {
    fn default() -> Self {
        Self {
            compress_speed_mb_per_sec: 0,
            decompress_speed_mb_per_sec: 0,
            typical_ratio_pct: 50,
            min_useful_bytes: 0,
            peak_memory_mib: 0,
            parallelizable: false,
        }
    }
}

impl CodecCapabilities {
    pub fn summary(&self) -> String {
        format!(
            "comp {}MB/s  decomp {}MB/s  ratio ~{}%  min {}B  peak {}MiB  parallel={}",
            self.compress_speed_mb_per_sec,
            self.decompress_speed_mb_per_sec,
            self.typical_ratio_pct,
            self.min_useful_bytes,
            self.peak_memory_mib,
            self.parallelizable,
        )
    }

    pub fn compose(self, next: CodecCapabilities) -> CodecCapabilities {
        let ratio =
            (self.typical_ratio_pct as u32).saturating_mul(next.typical_ratio_pct as u32) / 100;
        CodecCapabilities {
            compress_speed_mb_per_sec: nonzero_min(
                self.compress_speed_mb_per_sec,
                next.compress_speed_mb_per_sec,
            ),
            decompress_speed_mb_per_sec: nonzero_min(
                self.decompress_speed_mb_per_sec,
                next.decompress_speed_mb_per_sec,
            ),
            typical_ratio_pct: ratio.min(100) as u8,
            min_useful_bytes: self.min_useful_bytes.max(next.min_useful_bytes),
            peak_memory_mib: self.peak_memory_mib.saturating_add(next.peak_memory_mib),
            parallelizable: self.parallelizable && next.parallelizable,
        }
    }
}

fn nonzero_min(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, b) => b,
        (a, 0) => a,
        (a, b) => a.min(b),
    }
}

pub trait Codec {
    fn name(&self) -> &'static str;

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport>;

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport>;

    fn memory_usage(&self, direction: Direction) -> MemoryUsage;

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities::default()
    }
}

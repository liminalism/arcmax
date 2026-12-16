//! Custom pure-Rust `.glb` (glTF 2.0 binary) pre-compression filter module.
//!
//! Designed for both **ArcMax** and **FreeArc** custom `.arc` archives and
//! minimal standalone self-extractors (`arcmax-sfx`):
//!
//! - **100% bit-exact lossless by default** (`GlbOptions::default()`): preserves
//!   GLB headers, JSON chunk bytes/padding, IEEE-754 float bit patterns
//!   (`-0.0`, NaN payloads, subnormals), original vertex/index ordering, gaps,
//!   and embedded PNG/JPEG streams so BLAKE3 and CRC-32 checks always pass.
//! - **Optional semantic-lossless vertex canonicalization** (`glb:reorder`):
//!   omits the vertex permutation stream (~1.8–2.0 MB saved per scrambled
//!   high-poly Tripo mesh) while producing valid, identical-geometry glTF 2.0
//!   files with improved GPU vertex-cache locality.
//! - **Split decoder/encoder**: the `glb-decode` feature compiles only the
//!   compact pure-Rust decoder (~400 LOC, zero JSON parser, zero external deps)
//!   for small self-extractor binaries.

#[cfg(feature = "glb-encode")]
pub mod encode;
#[cfg(feature = "glb-encode")]
pub mod parse_glb;

pub mod decode;
pub mod jpeg_lossless;
pub mod png_lossless;
pub mod wire;

use std::io::{Read, Write};

use crate::codec::filters::Filter;
use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::Result;

#[cfg(feature = "glb-encode")]
pub use encode::{canonicalize_glb, canonicalize_glb_with_opts};
pub use wire::{GlbImageMode, GlbNormalMode, GlbOptions};

/// Pre-compression filter for `.glb` (glTF 2.0) files and solid blocks
/// containing `.glb` files.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlbFilter {
    opts: GlbOptions,
}

impl GlbFilter {
    pub fn new(opts: GlbOptions) -> Self {
        Self { opts }
    }

    pub fn options(&self) -> GlbOptions {
        self.opts
    }
}

impl Filter for GlbFilter {
    fn name(&self) -> &'static str {
        "glb"
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        #[cfg(feature = "glb-encode")]
        {
            encode::encode_stream(input, self.opts, output)
        }
        #[cfg(not(feature = "glb-encode"))]
        {
            let _ = (input, output);
            Err(crate::error::ArcError::UnsupportedCodec(
                "glb encoding requires the 'glb-encode' feature".into(),
            ))
        }
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        decode::decode_stream(input, output)
    }
}

/// [`Codec`] wrapper around [`GlbFilter`] for stream-based pipeline execution.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlbCodec {
    filter: GlbFilter,
}

impl GlbCodec {
    pub fn new(opts: GlbOptions) -> Self {
        Self {
            filter: GlbFilter::new(opts),
        }
    }

    pub fn options(&self) -> GlbOptions {
        self.filter.options()
    }
}

impl Codec for GlbCodec {
    fn name(&self) -> &'static str {
        "glb"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let buf = wire::read_all_bytes(input)?;
        let bytes_in = buf.len() as u64;
        let mut out = Vec::with_capacity(buf.len());
        self.filter.encode(&buf, &mut out)?;
        let bytes_out = out.len() as u64;
        output.write_all(&out)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let buf = wire::read_all_bytes(input)?;
        let bytes_in = buf.len() as u64;
        let mut out = Vec::with_capacity(buf.len());
        self.filter.decode(&buf, &mut out)?;
        let bytes_out = out.len() as u64;
        output.write_all(&out)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            read_bytes: 0,
            write_bytes: 0,
            working_bytes: 64 * 1024 * 1024,
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 80,
            decompress_speed_mb_per_sec: 300,
            typical_ratio_pct: 75,
            min_useful_bytes: 4096,
            peak_memory_mib: 64,
            parallelizable: false,
        }
    }
}

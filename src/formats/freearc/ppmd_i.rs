//! Pure-Rust FreeArc PPMd Variant I rev. 1 stream compression & decompression.

use anyhow::{anyhow, Result};
use std::io::{Read, Write};

use crate::codec::ppmd::i::{PpmdIDecoder, PpmdIEncoder};
use crate::codec::ppmd::{PpmdOptions, PpmdRestoreMethod, PpmdVariant};

/// Compress a stream using FreeArc PPMd Variant I rev. 1 from `reader` into `writer`.
#[allow(dead_code)]
pub fn compress_ppmd_i_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    order: u8,
    mem_bytes: u32,
    mr_method: u8,
) -> Result<()> {
    let restore_method = PpmdRestoreMethod::try_from(mr_method).map_err(|e| anyhow!("{e}"))?;
    let options = PpmdOptions {
        order,
        memory_size: (mem_bytes as usize).min(PpmdOptions::MAX_MEMORY_SIZE),
        variant: PpmdVariant::I,
        restore_method,
    };
    let mut encoder = PpmdIEncoder::new(writer, options).map_err(|e| anyhow!("{e}"))?;
    std::io::copy(reader, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

/// Decompress a FreeArc PPMd Variant I rev. 1 stream from `reader` into `writer`.
pub fn decompress_ppmd_i_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    order: u8,
    mem_bytes: u32,
    mr_method: u8,
) -> Result<()> {
    let restore_method = PpmdRestoreMethod::try_from(mr_method).map_err(|e| anyhow!("{e}"))?;
    let options = PpmdOptions {
        order,
        memory_size: (mem_bytes as usize).min(PpmdOptions::MAX_MEMORY_SIZE),
        variant: PpmdVariant::I,
        restore_method,
    };
    let mut decoder = PpmdIDecoder::new(reader, options).map_err(|e| anyhow!("{e}"))?;
    std::io::copy(&mut decoder, writer)?;
    Ok(())
}

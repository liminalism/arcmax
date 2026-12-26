//! Given a block's stat stream, literal payload, and a back-reference source
//! for bytes that fall in previously-decoded blocks, reconstruct the original
//! block bytes. This mirrors the `decompress()` function in srep.cpp lines
//! 1290–1336.

use std::io::{Read, Seek, SeekFrom};

use crate::srep::error::SrepError;
use crate::srep::format::stat::StatCodec;
use crate::srep::types::{Offset, Stat};

pub fn decode_block<R: Read + Seek>(
    block_start: Offset,
    out: &mut [u8],
    literals: &[u8],
    stats: &[Stat],
    codec: StatCodec,
    back_src: &mut R,
) -> Result<(), SrepError> {
    let mut stat_slice: &[Stat] = stats;
    let mut out_pos: usize = 0;
    let mut lit_pos: usize = 0;

    while stat_slice.len() >= codec.stats_per_match() {
        let em = codec
            .decode(&mut stat_slice)
            .ok_or(SrepError::Format("stat stream truncated mid-match"))?;

        let block_pos = block_start
            .checked_add(out_pos as u64)
            .ok_or(SrepError::Overflow("block position"))?;
        let lz = codec.resolve(em, block_pos)?;

        let lit_len = em.literal_len as usize;
        let match_len = lz.len as usize;

        if lit_len > literals.len().saturating_sub(lit_pos) {
            return Err(SrepError::Format("literal bytes overflow input buffer"));
        }
        if lit_len + match_len > out.len().saturating_sub(out_pos) {
            return Err(SrepError::Format("match overflows output buffer"));
        }
        if lz.src >= lz.dest {
            return Err(SrepError::Format("match src >= dest"));
        }

        out[out_pos..out_pos + lit_len].copy_from_slice(&literals[lit_pos..lit_pos + lit_len]);
        lit_pos += lit_len;
        out_pos += lit_len;

        let mut src = lz.src;
        let mut remaining = match_len;

        if src < block_start {
            let avail = (block_start - src) as usize;
            let bytes = avail.min(remaining);
            back_src.seek(SeekFrom::Start(src))?;
            back_src.read_exact(&mut out[out_pos..out_pos + bytes])?;
            out_pos += bytes;
            src += bytes as u64;
            remaining -= bytes;
        }

        if remaining > 0 {
            let src_idx = (src - block_start) as usize;
            if src_idx + remaining > out.len() {
                return Err(SrepError::Format("in-block match exceeds buffer"));
            }
            for i in 0..remaining {
                out[out_pos + i] = out[src_idx + i];
            }
            out_pos += remaining;
        }
    }

    let tail_in = literals.len() - lit_pos;
    let tail_out = out.len() - out_pos;
    if tail_in != tail_out {
        return Err(SrepError::Format("block size mismatch at tail"));
    }
    out[out_pos..].copy_from_slice(&literals[lit_pos..]);

    Ok(())
}

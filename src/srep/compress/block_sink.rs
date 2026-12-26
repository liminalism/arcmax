use byteorder::{WriteBytesExt, LE};
use std::io::Write;

use crate::srep::error::SrepError;
use crate::srep::format::{BlockHeader, StatCodec};
use crate::srep::types::{Offset, Stat};

pub struct MatchSink<'b> {
    block: &'b [u8],
    codec: StatCodec,
    pub stats: Vec<Stat>,
    pub literals: Vec<u8>,
    last_match_end: usize,
}

impl<'b> MatchSink<'b> {
    pub fn new(block: &'b [u8], codec: StatCodec) -> Self {
        MatchSink {
            block,
            codec,
            stats: Vec::new(),
            literals: Vec::new(),
            last_match_end: 0,
        }
    }

    pub fn round_matches(&self) -> bool {
        self.codec.round_matches
    }

    pub fn flush_literals_through(&mut self, end: usize) {
        if end > self.last_match_end {
            self.literals
                .extend_from_slice(&self.block[self.last_match_end..end]);
            self.last_match_end = end;
        }
    }

    pub fn record_match(
        &mut self,
        dest_in_block: usize,
        src: Offset,
        len: u32,
        block_start: u64,
    ) -> Result<(), SrepError> {
        let lits_start = self.last_match_end;
        self.flush_literals_through(dest_in_block);
        let lit_len = (dest_in_block - lits_start) as u32;
        let dest = block_start + dest_in_block as u64;
        let offset = dest.saturating_sub(src);
        self.codec.encode(&mut self.stats, lit_len, offset, len)?;
        self.last_match_end = dest_in_block + len as usize;
        Ok(())
    }

    pub fn finish(mut self) -> (Vec<Stat>, Vec<u8>) {
        let end = self.block.len();
        self.flush_literals_through(end);
        (self.stats, self.literals)
    }
}

pub fn write_io_lz_block<W: Write>(
    w: &mut W,
    stats: &[Stat],
    literals: &[u8],
    original_len: u32,
    digest: &[u8],
) -> Result<(), SrepError> {
    let stat_bytes = (stats.len() * size_of::<u32>()) as u32;
    BlockHeader {
        literal_bytes: literals.len() as u32,
        original_len,
        stat_size: stat_bytes,
    }
    .write(w, digest)?;

    for &s in stats {
        w.write_u32::<LE>(s).map_err(SrepError::Io)?;
    }
    w.write_all(literals).map_err(SrepError::Io)?;
    Ok(())
}

pub fn write_index_lz_block<W: Write>(
    w: &mut W,
    literals: &[u8],
    original_len: u32,
    digest: &[u8],
) -> Result<(), SrepError> {
    BlockHeader {
        literal_bytes: literals.len() as u32,
        original_len,
        stat_size: 0,
    }
    .write(w, digest)?;
    w.write_all(literals).map_err(SrepError::Io)?;
    Ok(())
}

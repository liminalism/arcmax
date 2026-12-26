use crate::srep::error::SrepError;
use crate::srep::types::{Offset, Stat};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzMatch {
    pub src: Offset,
    pub dest: Offset,
    pub len: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct EncodedMatch {
    pub literal_len: u32,
    pub offset: u64,
    pub len: u32,
}

/// The STAT format (from ENCODE_LZ_MATCH / DECODE_LZ_MATCH macros in srep.cpp):
#[derive(Debug, Clone, Copy)]
pub struct StatCodec {
    pub round_matches: bool,
    pub chunk_len: u32,
}

impl StatCodec {
    pub fn stats_per_match(self) -> usize {
        if self.round_matches {
            3
        } else {
            4
        }
    }

    pub fn encode(
        self,
        stats: &mut Vec<Stat>,
        lit_len: u32,
        offset: u64,
        len: u32,
    ) -> Result<(), SrepError> {
        let l = self.chunk_len as u64;
        let l1 = if self.round_matches { l } else { 1u64 };
        if self.round_matches && (offset % l1 != 0 || (len as u64) % l1 != 0) {
            return Err(SrepError::Format("rounded match not aligned to chunk_len"));
        }

        let stored_offset = offset
            .checked_div(l1)
            .ok_or(SrepError::Overflow("stat offset division"))?;

        let stored_len = (len as u64)
            .checked_sub(l)
            .ok_or(SrepError::Format("match shorter than chunk_len (BASE_LEN)"))?
            .checked_div(l1)
            .ok_or(SrepError::Overflow("stat length division"))?;

        stats.push(lit_len);
        stats.push(stored_offset as u32);
        if !self.round_matches {
            stats.push((stored_offset >> 32) as u32);
        }
        stats.push(stored_len as u32);
        Ok(())
    }

    pub fn decode(self, stats: &mut &[Stat]) -> Option<EncodedMatch> {
        let needed = self.stats_per_match();
        if stats.len() < needed {
            return None;
        }

        let l = self.chunk_len as u64;
        let l1 = if self.round_matches { l } else { 1u64 };

        let lit_len = stats[0];
        let mut stored_offset = stats[1] as u64;
        let stored_len;

        if self.round_matches {
            stored_len = stats[2] as u64;
            *stats = &stats[3..];
        } else {
            stored_offset |= (stats[2] as u64) << 32;
            stored_len = stats[3] as u64;
            *stats = &stats[4..];
        }

        let offset = stored_offset * l1;
        let len = (stored_len * l1 + l) as u32;

        Some(EncodedMatch {
            literal_len: lit_len,
            offset,
            len,
        })
    }

    pub fn resolve(self, em: EncodedMatch, block_pos: Offset) -> Result<LzMatch, SrepError> {
        let l1 = if self.round_matches {
            self.chunk_len as u64
        } else {
            1u64
        };

        let dest = block_pos
            .checked_add(em.literal_len as u64)
            .ok_or(SrepError::Overflow("dest position"))?;

        let dest_rounded = (dest / l1) * l1;
        let src = dest_rounded
            .checked_sub(em.offset)
            .ok_or(SrepError::Format("match src underflows 0"))?;

        Ok(LzMatch {
            src,
            dest,
            len: em.len,
        })
    }
}

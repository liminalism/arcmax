//! Ports `HashTable` from srep.cpp (lines 776–1084). Key design points:

use crate::srep::error::SrepError;
use crate::srep::types::ChunkId;

const MAX_HASH_CHAIN: usize = 12;

fn roundup_pow2(n: u64) -> u64 {
    if n <= 1 {
        1
    } else {
        n.next_power_of_two()
    }
}

fn floor_log2(n: u64) -> u32 {
    debug_assert!(n >= 1);
    63 - n.leading_zeros()
}

fn min_hash_size(n: u64) -> u64 {
    (n / 4 + 1) * 5
}

#[inline]
fn next_slot(h: u64) -> u64 {
    h.wrapping_mul(123_456_791)
        .wrapping_add(h >> 16)
        .wrapping_add(462_782_923)
}

#[derive(Debug, Clone, Copy)]
pub struct TableLayout {
    pub chunknum_mask: u32,
    pub hash_mask: u32,
    pub hashsize: usize,
    pub hashsize1: u64,
    pub hash_shift: u32,
}

impl TableLayout {
    pub fn new(total_chunks: u64) -> Result<Self, SrepError> {
        if total_chunks > u32::MAX as u64 - 2 {
            return Err(SrepError::Overflow("total_chunks exceeds ChunkId range"));
        }
        let chunknum_mask = roundup_pow2(total_chunks + 2) as u32 - 1;
        let hash_mask = !chunknum_mask;
        let hs = roundup_pow2(min_hash_size(total_chunks));
        if hs > usize::MAX as u64 {
            return Err(SrepError::Overflow("hashsize exceeds usize"));
        }
        let hashsize = hs as usize;
        let hashsize1 = hs - 1;
        let hash_shift = if hashsize == 1 {
            64
        } else {
            64 - floor_log2(hs)
        };
        Ok(TableLayout {
            chunknum_mask,
            hash_mask,
            hashsize,
            hashsize1,
            hash_shift,
        })
    }

    #[inline]
    pub fn slot_value(&self, index_hash: u64, chunk: ChunkId) -> u32 {
        (index_hash as u32 & self.hash_mask) | chunk.wrapping_add(1)
    }

    #[inline]
    pub fn hash_bits(&self, value: u32) -> u32 {
        value & self.hash_mask
    }

    #[inline]
    pub fn chunk_id(&self, value: u32) -> ChunkId {
        (value & self.chunknum_mask).wrapping_sub(1)
    }

    #[inline]
    pub fn hash_index(&self, h: u64) -> usize {
        (h & self.hashsize1) as usize
    }
}

pub struct FixedChunkTable {
    layout: TableLayout,
    chunkarr: Vec<u32>,
    hasharr: Vec<u32>,
    digest_len: usize,
    digestarr: Vec<u8>,
}

impl FixedChunkTable {
    pub fn new(total_chunks: u64, digest_len: usize) -> Result<Self, SrepError> {
        let layout = TableLayout::new(total_chunks)?;
        let cap = total_chunks as usize + 2;
        Ok(FixedChunkTable {
            chunkarr: vec![0u32; layout.hashsize],
            hasharr: vec![0u32; cap],
            digest_len,
            digestarr: if digest_len > 0 {
                vec![0u8; cap * digest_len]
            } else {
                vec![]
            },
            layout,
        })
    }

    pub fn store_digest(&mut self, chunk_id: ChunkId, digest: &[u8]) {
        debug_assert_eq!(digest.len(), self.digest_len);
        debug_assert!(chunk_id as usize + 1 < self.hasharr.len());
        let start = chunk_id as usize * self.digest_len;
        self.digestarr[start..start + self.digest_len].copy_from_slice(digest);
    }

    fn digest_slice(&self, chunk_id: ChunkId) -> &[u8] {
        let start = chunk_id as usize * self.digest_len;
        &self.digestarr[start..start + self.digest_len]
    }

    pub fn digest_for_chunk(&self, chunk_id: ChunkId) -> Option<&[u8]> {
        if self.digest_len == 0 {
            return None;
        }
        let start = chunk_id as usize * self.digest_len;
        let end = start + self.digest_len;
        if end <= self.digestarr.len() {
            Some(&self.digestarr[start..end])
        } else {
            None
        }
    }

    pub fn add_hash(&mut self, chunk_id: ChunkId, hash2: u64) -> Option<ChunkId> {
        let index_hash: u64 = hash2;
        let stored_hash: u32 = (hash2 >> 32) as u32;

        self.hasharr[chunk_id as usize] = stored_hash;

        let layout = self.layout;
        let target_fp = layout.hash_bits(layout.slot_value(index_hash, 0));

        let mut h = index_hash;
        let mut limit = MAX_HASH_CHAIN;
        let mut found: Option<ChunkId> = None;

        loop {
            let slot_idx = layout.hash_index(h);
            let value = self.chunkarr[slot_idx];

            if value == 0 {
                break;
            }
            limit -= 1;
            if limit == 0 {
                break;
            }

            if layout.hash_bits(value) == target_fp {
                let old_id = layout.chunk_id(value);
                if self.hasharr[old_id as usize] == stored_hash {
                    if self.digest_len == 0
                        || self.digest_slice(old_id) == self.digest_slice(chunk_id)
                    {
                        found = Some(old_id);
                        break;
                    }
                }
            }

            h = h.wrapping_add(1);
            if (limit & 3) == 0 {
                h = next_slot(h);
            }
        }

        let slot_idx = layout.hash_index(h);
        self.chunkarr[slot_idx] = layout.slot_value(index_hash, chunk_id);

        found
    }

    pub fn find_match(&self, hash2: u64, cur_digest: Option<&[u8]>) -> Option<ChunkId> {
        let index_hash: u64 = hash2;
        let stored_hash: u32 = (hash2 >> 32) as u32;
        let layout = self.layout;
        let target_fp = layout.hash_bits(layout.slot_value(index_hash, 0));

        let mut h = index_hash;
        let mut limit = MAX_HASH_CHAIN;

        loop {
            let slot_idx = layout.hash_index(h);
            let value = self.chunkarr[slot_idx];

            if value == 0 {
                return None;
            }
            limit -= 1;
            if limit == 0 {
                return None;
            }

            if layout.hash_bits(value) == target_fp {
                let old_id = layout.chunk_id(value);
                if self.hasharr[old_id as usize] == stored_hash {
                    match cur_digest {
                        None => return Some(old_id),
                        Some(dig) if self.digest_slice(old_id) == dig => return Some(old_id),
                        _ => {}
                    }
                }
            }

            h = h.wrapping_add(1);
            if (limit & 3) == 0 {
                h = next_slot(h);
            }
        }
    }

    #[inline]
    pub fn prefetch(&self, hash2: u64) {
        let slot_idx = self.layout.hash_index(hash2);
        let _ = self.chunkarr.get(slot_idx);
    }

    pub fn layout(&self) -> TableLayout {
        self.layout
    }
}

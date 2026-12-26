//! Ports `SliceHash` from srep.cpp (lines 681–773). Purpose: before doing an
//! expensive byte-level match extension, verify that the slices *around* the
//! candidate match position have consistent 4-bit hashes — if they don't, the
//! match cannot extend to `min_match` bytes and we skip it (~90% false-positive
//! elimination in `-m5` mode).

const BITS: usize = 4;
const ONES: u32 = (1 << BITS) - 1;
const SLICES_PER_ENTRY: usize = u32::BITS as usize / BITS;

fn slice_hash4(data: &[u8]) -> u32 {
    let mut h: u32 = 111_222_341;
    for &b in data {
        h = h.wrapping_mul(123_456_791).wrapping_add(b as u32);
    }
    (h.wrapping_mul(123_456_791)) >> (u32::BITS as usize - BITS)
}

pub struct SliceHash {
    entries: Vec<u32>,
    slice_size: usize,
    check_slices: usize,
    chunk_len: usize,
}

impl SliceHash {
    pub fn new(total_chunks: u64, chunk_len: usize, min_match: usize, io_accelerator: i32) -> Self {
        debug_assert!(chunk_len >= SLICES_PER_ENTRY, "chunk_len must be >= 8");
        debug_assert_eq!(
            chunk_len % SLICES_PER_ENTRY,
            0,
            "chunk_len must be divisible by 8"
        );

        let slice_size = chunk_len / SLICES_PER_ENTRY;
        let raw_check_slices = if min_match > chunk_len {
            ((min_match - chunk_len) / slice_size) as i32 - io_accelerator
        } else {
            0
        };

        let effective_check = raw_check_slices.max(0) as usize;
        let entries = if effective_check == 0 || io_accelerator < 0 {
            vec![]
        } else {
            vec![0u32; total_chunks as usize]
        };

        SliceHash {
            entries,
            slice_size,
            check_slices: effective_check,
            chunk_len,
        }
    }

    pub fn is_disabled(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn prepare_buffer(&mut self, block_offset: u64, block: &[u8]) {
        if self.entries.is_empty() {
            return;
        }

        let start_chunk = (block_offset / self.chunk_len as u64) as usize;
        let n_chunks = block.len() / self.chunk_len;
        let end_chunk = (start_chunk + n_chunks).min(self.entries.len());
        if start_chunk >= end_chunk {
            return;
        }

        let chunk_len = self.chunk_len;
        let slice_size = self.slice_size;

        use rayon::prelude::*;
        self.entries[start_chunk..end_chunk]
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, slot)| {
                let pos = i * chunk_len;
                let mut entry: u32 = 0;
                for j in 0..SLICES_PER_ENTRY {
                    let sl = &block[pos + j * slice_size..pos + (j + 1) * slice_size];
                    entry |= slice_hash4(sl) << (j * BITS);
                }
                *slot = entry;
            });
    }

    pub fn check(&self, chunk_id: u32, block: &[u8], pos_in_block: usize) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let block_size = block.len();
        let l = self.chunk_len;

        if pos_in_block < l || block_size.saturating_sub(pos_in_block) < 2 * l {
            return true;
        }

        let fwd_id = chunk_id as usize + 1;
        if chunk_id == 0 {
            return true;
        }
        let bwd_id = chunk_id as usize - 1;

        let fwd_entry = if fwd_id < self.entries.len() {
            self.entries[fwd_id]
        } else {
            return true;
        };
        let fwd_base = pos_in_block + l;
        let mut j = 0usize;
        loop {
            if j == self.check_slices {
                return true;
            }
            let slice_start = fwd_base + j * self.slice_size;
            let slice_end = slice_start + self.slice_size;
            if slice_end > block.len() {
                return true;
            }
            let expected = (fwd_entry >> (j * BITS)) & ONES;
            if slice_hash4(&block[slice_start..slice_end]) != expected {
                break;
            }
            j += 1;
        }

        let bwd_entry = if bwd_id < self.entries.len() {
            self.entries[bwd_id]
        } else {
            return true;
        };
        let mut k = 0usize;
        loop {
            if j + k == self.check_slices {
                return true;
            }
            let slice_idx_in_entry = SLICES_PER_ENTRY - (k + 1);
            let slice_end = pos_in_block.saturating_sub(k * self.slice_size);
            let slice_start = slice_end.saturating_sub(self.slice_size);
            if slice_start == slice_end {
                return true;
            }
            let expected = (bwd_entry >> (slice_idx_in_entry * BITS)) & ONES;
            if slice_hash4(&block[slice_start..slice_end]) != expected {
                break;
            }
            k += 1;
        }

        false
    }
}

//! GF(2^8) Reed-Solomon recovery records and in-place ArcMax archive repair.
//!
//! Uses a systematic Cauchy Reed-Solomon code over GF(2^8) with primitive
//! polynomial `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`) and generator `0x02`,
//! supporting up to `n <= 255` shards per codeword and interleaved striping
//! across codewords for arbitrarily large archives.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::OnceLock;

use rayon::prelude::*;

use crate::error::{ArcError, Result};
pub use crate::formats::arcmax::wire::RECOVERY_MAGIC;
use crate::formats::arcmax::wire::{
    Footer, Locator, FLAG_RECOVERY, FOOTER_SIZE, LOCATOR_SIZE,
};

pub const RECOVERY_VERSION: u8 = 1;
pub const RECOVERY_HEADER_SIZE: usize = 48;
pub const RECOVERY_TRAILER_SIZE: usize = 16;

const GF_POLY: u16 = 0x11D;

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic tables (primitive polynomial 0x11D, generator 0x02)
// ---------------------------------------------------------------------------

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: Box<[[u8; 256]; 256]>,
    lo_tbl: Box<[[u8; 16]; 256]>,
    hi_tbl: Box<[[u8; 16]; 256]>,
}

fn gf_tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= GF_POLY;
            }
        }
        exp[510] = exp[0];
        exp[511] = exp[1];

        let mut mul = Box::new([[0u8; 256]; 256]);
        let mut lo_tbl = Box::new([[0u8; 16]; 256]);
        let mut hi_tbl = Box::new([[0u8; 16]; 256]);
        for a in 1..=255usize {
            for b in 1..=255usize {
                mul[a][b] = exp[log[a] as usize + log[b] as usize];
            }
            for nib in 0..16usize {
                lo_tbl[a][nib] = mul[a][nib];
                hi_tbl[a][nib] = mul[a][nib << 4];
            }
        }

        GfTables {
            exp,
            log,
            mul,
            lo_tbl,
            hi_tbl,
        }
    })
}

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        let t = gf_tables();
        t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
    }
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "cannot invert zero in GF(2^8)");
    let t = gf_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn gf_mul_slice_xor_avx2(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    use std::arch::x86_64::*;
    let len = dst.len().min(src.len());
    let lo_v = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr() as *const __m128i));
    let hi_v = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr() as *const __m128i));
    let mask = _mm256_set1_epi8(0x0F);

    let mut i = 0usize;
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    while i + 32 <= len {
        let s = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        let d = _mm256_loadu_si256(d_ptr.add(i) as *const __m256i);
        let s_lo = _mm256_and_si256(s, mask);
        let s_hi = _mm256_and_si256(_mm256_srli_epi16(s, 4), mask);
        let p_lo = _mm256_shuffle_epi8(lo_v, s_lo);
        let p_hi = _mm256_shuffle_epi8(hi_v, s_hi);
        let res = _mm256_xor_si256(d, _mm256_xor_si256(p_lo, p_hi));
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, res);
        i += 32;
    }
    if i < len {
        let lo_128 = _mm_loadu_si128(lo.as_ptr() as *const __m128i);
        let hi_128 = _mm_loadu_si128(hi.as_ptr() as *const __m128i);
        let mask_128 = _mm_set1_epi8(0x0F);
        while i + 16 <= len {
            let s = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
            let d = _mm_loadu_si128(d_ptr.add(i) as *const __m128i);
            let s_lo = _mm_and_si128(s, mask_128);
            let s_hi = _mm_and_si128(_mm_srli_epi16(s, 4), mask_128);
            let p_lo = _mm_shuffle_epi8(lo_128, s_lo);
            let p_hi = _mm_shuffle_epi8(hi_128, s_hi);
            let res = _mm_xor_si128(d, _mm_xor_si128(p_lo, p_hi));
            _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, res);
            i += 16;
        }
    }
    while i < len {
        let s = *s_ptr.add(i);
        *d_ptr.add(i) ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
        i += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn gf_mul_slice_xor_ssse3(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    use std::arch::x86_64::*;
    let len = dst.len().min(src.len());
    let lo_128 = _mm_loadu_si128(lo.as_ptr() as *const __m128i);
    let hi_128 = _mm_loadu_si128(hi.as_ptr() as *const __m128i);
    let mask_128 = _mm_set1_epi8(0x0F);

    let mut i = 0usize;
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    while i + 16 <= len {
        let s = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
        let d = _mm_loadu_si128(d_ptr.add(i) as *const __m128i);
        let s_lo = _mm_and_si128(s, mask_128);
        let s_hi = _mm_and_si128(_mm_srli_epi16(s, 4), mask_128);
        let p_lo = _mm_shuffle_epi8(lo_128, s_lo);
        let p_hi = _mm_shuffle_epi8(hi_128, s_hi);
        let res = _mm_xor_si128(d, _mm_xor_si128(p_lo, p_hi));
        _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, res);
        i += 16;
    }
    while i < len {
        let s = *s_ptr.add(i);
        *d_ptr.add(i) ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
        i += 1;
    }
}

#[inline]
fn xor_slices_in_place(dst: &mut [u8], src: &[u8]) {
    let len = dst.len().min(src.len());
    let mut i = 0usize;
    while i + 8 <= len {
        let a = u64::from_ne_bytes(dst[i..i + 8].try_into().unwrap());
        let b = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap());
        dst[i..i + 8].copy_from_slice(&(a ^ b).to_ne_bytes());
        i += 8;
    }
    while i < len {
        dst[i] ^= src[i];
        i += 1;
    }
}

#[inline]
fn gf_mul_slice_xor(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_slices_in_place(dst, src);
        return;
    }
    let tables = gf_tables();
    #[cfg(target_arch = "x86_64")]
    {
        if dst.len() >= 16 {
            let lo = &tables.lo_tbl[coeff as usize];
            let hi = &tables.hi_tbl[coeff as usize];
            if is_x86_feature_detected!("avx2") {
                unsafe { gf_mul_slice_xor_avx2(dst, src, lo, hi) };
                return;
            }
            if is_x86_feature_detected!("ssse3") {
                unsafe { gf_mul_slice_xor_ssse3(dst, src, lo, hi) };
                return;
            }
        }
    }
    let row = &tables.mul[coeff as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= row[s as usize];
    }
}

// ---------------------------------------------------------------------------
// Systematic Cauchy Reed-Solomon codec over GF(2^8)
// ---------------------------------------------------------------------------

/// Systematic Reed-Solomon erasure/corruption-repair codec over GF(2^8).
#[derive(Debug, Clone)]
pub struct ReedSolomon {
    data_shards: usize,
    parity_shards: usize,
    /// `parity_shards` rows, each of length `data_shards`.
    /// Cauchy matrix `P[i][j] = 1 / ((k + i) ^ j)` guarantees every square
    /// submatrix of `[I_k; P]` is invertible over GF(2^8) for `k + m <= 255`.
    parity_rows: Vec<Vec<u8>>,
}

impl ReedSolomon {
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        if data_shards == 0 || parity_shards == 0 {
            return Err(ArcError::InvalidMethod(
                "Reed-Solomon requires at least 1 data shard and 1 parity shard".to_string(),
            ));
        }
        if data_shards + parity_shards > 255 {
            return Err(ArcError::InvalidMethod(format!(
                "Reed-Solomon total shards ({} + {}) exceeds GF(2^8) limit 255",
                data_shards, parity_shards
            )));
        }

        let mut parity_rows = Vec::with_capacity(parity_shards);
        for i in 0..parity_shards {
            let x = (data_shards + i) as u8;
            let mut row = Vec::with_capacity(data_shards);
            for j in 0..data_shards {
                let y = j as u8;
                row.push(gf_inv(x ^ y));
            }
            parity_rows.push(row);
        }

        Ok(Self {
            data_shards,
            parity_shards,
            parity_rows,
        })
    }

    #[allow(dead_code)]
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    #[allow(dead_code)]
    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Encode `parity` shards from `data` shards. All slices must share one length.
    pub fn encode_parity(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) -> Result<()> {
        if data.len() != self.data_shards || parity.len() != self.parity_shards {
            return Err(ArcError::InvalidArchive("shard count mismatch for RS encode"));
        }
        let shard_len = data[0].len();
        if data.iter().any(|s| s.len() != shard_len)
            || parity.iter().any(|s| s.len() != shard_len)
        {
            return Err(ArcError::InvalidArchive("shard length mismatch for RS encode"));
        }

        // Ensure GF tables are initialized once before spawning parallel tasks.
        let _ = gf_tables();
        let work_bytes = shard_len.saturating_mul(self.data_shards);
        if self.parity_shards > 1 && work_bytes >= 32 * 1024 {
            parity
                .par_iter_mut()
                .enumerate()
                .for_each(|(i, p_shard)| {
                    p_shard.fill(0);
                    let row = &self.parity_rows[i];
                    for (j, d_shard) in data.iter().enumerate() {
                        gf_mul_slice_xor(p_shard, d_shard, row[j]);
                    }
                });
        } else {
            for (i, p_shard) in parity.iter_mut().enumerate() {
                p_shard.fill(0);
                let row = &self.parity_rows[i];
                for (j, d_shard) in data.iter().enumerate() {
                    gf_mul_slice_xor(p_shard, d_shard, row[j]);
                }
            }
        }
        Ok(())
    }

    /// Reconstruct any `None` shards in `shards` (length `data_shards + parity_shards`)
    /// using at least `data_shards` surviving `Some` shards.
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>]) -> Result<()> {
        if shards.len() != self.total_shards() {
            return Err(ArcError::InvalidArchive(
                "shard count mismatch for RS reconstruct",
            ));
        }

        let mut present_indices = Vec::with_capacity(self.data_shards);
        let mut shard_len: Option<usize> = None;
        for (idx, shard) in shards.iter().enumerate() {
            if let Some(buf) = shard {
                match shard_len {
                    None => shard_len = Some(buf.len()),
                    Some(expected) if buf.len() != expected => {
                        return Err(ArcError::InvalidArchive(
                            "shard length mismatch for RS reconstruct",
                        ));
                    }
                    _ => {}
                }
                present_indices.push(idx);
            }
        }

        let Some(shard_len) = shard_len else {
            return Err(ArcError::InvalidArchive("no surviving shards for RS repair"));
        };
        if present_indices.len() < self.data_shards {
            return Err(ArcError::InvalidArchive(
                "too many corrupted shards for Reed-Solomon recovery",
            ));
        }

        // Fast path: all data shards are already present.
        let missing_data: Vec<usize> = (0..self.data_shards)
            .filter(|&j| shards[j].is_none())
            .collect();

        if !missing_data.is_empty() {
            // Take the first `data_shards` surviving shards (preferring data shards, which come first).
            let chosen = &present_indices[..self.data_shards];
            let mut submatrix = vec![vec![0u8; self.data_shards]; self.data_shards];
            for (r, &shard_idx) in chosen.iter().enumerate() {
                if shard_idx < self.data_shards {
                    submatrix[r][shard_idx] = 1;
                } else {
                    submatrix[r].copy_from_slice(&self.parity_rows[shard_idx - self.data_shards]);
                }
            }

            let inv = invert_gf_matrix(&mut submatrix)?;

            // Collect immutable references to chosen surviving shard buffers.
            let sources: Vec<&[u8]> = chosen
                .iter()
                .map(|&idx| shards[idx].as_deref().unwrap())
                .collect();

            let recovered: Vec<(usize, Vec<u8>)> =
                if missing_data.len() > 1 && shard_len.saturating_mul(self.data_shards) >= 32 * 1024
                {
                    missing_data
                        .par_iter()
                        .map(|&target_idx| {
                            let mut out = vec![0u8; shard_len];
                            for (c, &src) in sources.iter().enumerate() {
                                gf_mul_slice_xor(&mut out, src, inv[target_idx][c]);
                            }
                            (target_idx, out)
                        })
                        .collect()
                } else {
                    missing_data
                        .iter()
                        .map(|&target_idx| {
                            let mut out = vec![0u8; shard_len];
                            for (c, &src) in sources.iter().enumerate() {
                                gf_mul_slice_xor(&mut out, src, inv[target_idx][c]);
                            }
                            (target_idx, out)
                        })
                        .collect()
                };
            for (idx, buf) in recovered {
                shards[idx] = Some(buf);
            }
        }

        // Recompute any missing parity shards from the now-complete data shards.
        let missing_parity: Vec<usize> = (0..self.parity_shards)
            .filter(|&p| shards[self.data_shards + p].is_none())
            .collect();
        if !missing_parity.is_empty() {
            let mut new_parity = Vec::with_capacity(missing_parity.len());
            for p in missing_parity {
                let mut out = vec![0u8; shard_len];
                let row = &self.parity_rows[p];
                for (j, coeff) in row.iter().enumerate() {
                    let src = shards[j].as_deref().unwrap();
                    gf_mul_slice_xor(&mut out, src, *coeff);
                }
                new_parity.push((self.data_shards + p, out));
            }
            for (idx, buf) in new_parity {
                shards[idx] = Some(buf);
            }
        }

        Ok(())
    }
}

fn invert_gf_matrix(mat: &mut [Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    let n = mat.len();
    let mut inv = vec![vec![0u8; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..n {
        let mut pivot = None;
        for (r, row) in mat.iter().enumerate().skip(col) {
            if row[col] != 0 {
                pivot = Some(r);
                break;
            }
        }
        let pivot = pivot.ok_or(ArcError::InvalidArchive(
            "singular Reed-Solomon decoding matrix",
        ))?;
        if pivot != col {
            mat.swap(col, pivot);
            inv.swap(col, pivot);
        }

        let diag = mat[col][col];
        if diag != 1 {
            let scale = gf_inv(diag);
            for v in &mut mat[col][col..] {
                *v = gf_mul(*v, scale);
            }
            for v in &mut inv[col] {
                *v = gf_mul(*v, scale);
            }
        }

        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0 {
                continue;
            }
            for c in col..n {
                mat[r][c] ^= gf_mul(factor, mat[col][c]);
            }
            for c in 0..n {
                inv[r][c] ^= gf_mul(factor, inv[col][c]);
            }
        }
    }

    Ok(inv)
}

// ---------------------------------------------------------------------------
// ArcMax Recovery Record (`AMXR`) + Repair
// ---------------------------------------------------------------------------

/// Summary of an archive verification and repair pass.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryReport {
    pub shards_checked: usize,
    pub corrupted_shards: usize,
    pub repaired_shards: usize,
    pub bytes_repaired: u64,
    pub locator_repaired: bool,
    pub footer_repaired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveryHeader {
    version: u8,
    recovery_percent: u8,
    flags: u16,
    protected_len: u64,
    footer_offset: u64,
    shard_size: u32,
    data_shards: u32,
    parity_shards: u32,
    num_stripes: u32,
    total_data_shards: u32,
}

impl RecoveryHeader {
    fn serialize(&self) -> [u8; RECOVERY_HEADER_SIZE] {
        let mut buf = [0u8; RECOVERY_HEADER_SIZE];
        buf[0..4].copy_from_slice(RECOVERY_MAGIC);
        buf[4] = self.version;
        buf[5] = self.recovery_percent;
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.protected_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.footer_offset.to_le_bytes());
        buf[24..28].copy_from_slice(&self.shard_size.to_le_bytes());
        buf[28..32].copy_from_slice(&self.data_shards.to_le_bytes());
        buf[32..36].copy_from_slice(&self.parity_shards.to_le_bytes());
        buf[36..40].copy_from_slice(&self.num_stripes.to_le_bytes());
        buf[40..44].copy_from_slice(&self.total_data_shards.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..44]);
        buf[44..48].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn deserialize(buf: &[u8; RECOVERY_HEADER_SIZE]) -> Result<Self> {
        if &buf[0..4] != RECOVERY_MAGIC {
            return Err(ArcError::InvalidArchive("bad recovery header magic"));
        }
        let expected_crc = u32::from_le_bytes(buf[44..48].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..44]);
        if actual_crc != expected_crc {
            return Err(ArcError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let version = buf[4];
        if version != RECOVERY_VERSION {
            return Err(ArcError::InvalidArchive("unsupported recovery version"));
        }
        let recovery_percent = buf[5];
        let flags = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        let protected_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let footer_offset = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let shard_size = u32::from_le_bytes(buf[24..28].try_into().unwrap());
        let data_shards = u32::from_le_bytes(buf[28..32].try_into().unwrap());
        let parity_shards = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        let num_stripes = u32::from_le_bytes(buf[36..40].try_into().unwrap());
        let total_data_shards = u32::from_le_bytes(buf[40..44].try_into().unwrap());

        if shard_size == 0
            || data_shards == 0
            || parity_shards == 0
            || num_stripes == 0
            || total_data_shards == 0
            || protected_len == 0
            || (data_shards as usize) + (parity_shards as usize) > 255
        {
            return Err(ArcError::InvalidArchive("invalid recovery layout geometry"));
        }

        let max_data_shards = protected_len.div_ceil(shard_size as u64);
        if (total_data_shards as u64) > max_data_shards {
            return Err(ArcError::InvalidArchive(
                "recovery total_data_shards exceeds protected span",
            ));
        }

        let hdr = Self {
            version,
            recovery_percent,
            flags,
            protected_len,
            footer_offset,
            shard_size,
            data_shards,
            parity_shards,
            num_stripes,
            total_data_shards,
        };

        if hdr.checked_total_parity_shards().is_none()
            || hdr.checked_crc_table_bytes_len().is_none()
            || hdr.parity_bytes_len().is_none()
            || hdr.checked_total_record_len().is_none()
        {
            return Err(ArcError::InvalidArchive("recovery record size overflow"));
        }

        Ok(hdr)
    }

    fn checked_total_parity_shards(&self) -> Option<usize> {
        (self.num_stripes as usize).checked_mul(self.parity_shards as usize)
    }

    fn total_parity_shards(&self) -> usize {
        self.checked_total_parity_shards().unwrap_or(usize::MAX)
    }

    fn checked_crc_table_bytes_len(&self) -> Option<usize> {
        let total_shards = (self.total_data_shards as usize)
            .checked_add(self.checked_total_parity_shards()?)?;
        total_shards.checked_mul(4)
    }

    fn crc_table_bytes_len(&self) -> usize {
        self.checked_crc_table_bytes_len().unwrap_or(usize::MAX)
    }

    fn parity_offset(&self, amxr_offset: u64) -> Option<u64> {
        amxr_offset
            .checked_add(RECOVERY_HEADER_SIZE as u64)?
            .checked_add(self.checked_crc_table_bytes_len()? as u64)?
            .checked_add(4)
    }

    fn parity_bytes_len(&self) -> Option<u64> {
        (self.checked_total_parity_shards()? as u64).checked_mul(self.shard_size as u64)
    }

    fn trailer_offset(&self, amxr_offset: u64) -> Option<u64> {
        self.parity_offset(amxr_offset)?
            .checked_add(self.parity_bytes_len()?)
    }

    fn checked_total_record_len(&self) -> Option<u64> {
        (RECOVERY_HEADER_SIZE as u64)
            .checked_add(self.checked_crc_table_bytes_len()? as u64)?
            .checked_add(4)?
            .checked_add(self.parity_bytes_len()?)?
            .checked_add(RECOVERY_TRAILER_SIZE as u64)
    }

    fn total_record_len(&self) -> u64 {
        self.checked_total_record_len().unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone)]
struct RecoveryLayout {
    header: RecoveryHeader,
}

impl RecoveryLayout {
    fn compute(protected_len: u64, footer_offset: u64, recovery_percent: u8) -> Result<Self> {
        let pct = recovery_percent.clamp(1, 100);
        // Reserve room for ceil rounding of parity shards so k + m <= 255 always holds.
        let max_k = ((254usize * 100) / (100 + pct as usize)).clamp(1, 223);
        let shard_size: usize = if protected_len <= 64 * 1024 {
            ((protected_len as usize + 15) / 16).max(1)
        } else {
            let mut s = 4096usize;
            while (protected_len + s as u64 - 1) / s as u64 > 65536 {
                s *= 2;
            }
            s
        };
        let total_data_shards = (((protected_len + shard_size as u64 - 1) / shard_size as u64)
            as usize)
            .max(1);
        let num_stripes = (total_data_shards + max_k - 1) / max_k;
        let data_shards = (total_data_shards + num_stripes - 1) / num_stripes;
        let parity_shards = ((data_shards * pct as usize + 99) / 100).max(1);

        let shard_size_u32 = u32::try_from(shard_size)
            .map_err(|_| ArcError::InvalidArchive("recovery shard size overflow"))?;
        let total_data_shards_u32 = u32::try_from(total_data_shards)
            .map_err(|_| ArcError::InvalidArchive("recovery shard count overflow"))?;

        Ok(Self {
            header: RecoveryHeader {
                version: RECOVERY_VERSION,
                recovery_percent: pct,
                flags: 0,
                protected_len,
                footer_offset,
                shard_size: shard_size_u32,
                data_shards: data_shards as u32,
                parity_shards: parity_shards as u32,
                num_stripes: num_stripes as u32,
                total_data_shards: total_data_shards_u32,
            },
        })
    }
}

fn serialize_trailer(amxr_offset: u64) -> [u8; RECOVERY_TRAILER_SIZE] {
    let mut buf = [0u8; RECOVERY_TRAILER_SIZE];
    buf[0..4].copy_from_slice(RECOVERY_MAGIC);
    buf[4..12].copy_from_slice(&amxr_offset.to_le_bytes());
    let crc = crc32fast::hash(&buf[0..12]);
    buf[12..16].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn parse_trailer(buf: &[u8; RECOVERY_TRAILER_SIZE]) -> Option<u64> {
    if &buf[0..4] != RECOVERY_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    if crc32fast::hash(&buf[0..12]) != expected_crc {
        return None;
    }
    Some(u64::from_le_bytes(buf[4..12].try_into().unwrap()))
}

fn read_padded_data_shard_into<R: Read + Seek>(
    stream: &mut R,
    global_shard_idx: usize,
    protected_len: u64,
    buf: &mut [u8],
) -> Result<()> {
    let shard_size = buf.len();
    let start = global_shard_idx as u64 * shard_size as u64;
    if start < protected_len {
        let avail = ((protected_len - start) as usize).min(shard_size);
        stream.seek(SeekFrom::Start(start))?;
        stream.read_exact(&mut buf[..avail])?;
        if avail < shard_size {
            buf[avail..].fill(0);
        }
    } else {
        buf.fill(0);
    }
    Ok(())
}

fn read_padded_data_shard<R: Read + Seek>(
    stream: &mut R,
    global_shard_idx: usize,
    shard_size: usize,
    protected_len: u64,
) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; shard_size];
    read_padded_data_shard_into(stream, global_shard_idx, protected_len, &mut buf)?;
    Ok(buf)
}

/// Write an `AMXR` recovery record (plus its 16-byte backup trailer) for the
/// protected span `[0 .. protected_len]` at the current position of `out`.
pub(crate) fn write_arcmax_recovery<R: Read + Seek, W: Write + Seek>(
    protected_reader: &mut R,
    protected_len: u64,
    footer_offset: u64,
    recovery_percent: u8,
    out: &mut W,
) -> Result<()> {
    let layout = RecoveryLayout::compute(protected_len, footer_offset, recovery_percent)?;
    let hdr = &layout.header;
    let shard_size = hdr.shard_size as usize;
    let k = hdr.data_shards as usize;
    let m = hdr.parity_shards as usize;
    let num_stripes = hdr.num_stripes as usize;
    let total_data_shards = hdr.total_data_shards as usize;

    let amxr_offset = out.stream_position()?;
    out.write_all(&hdr.serialize())?;

    let crc_table_pos = out.stream_position()?;
    let crc_table_bytes = hdr.crc_table_bytes_len();
    out.write_all(&vec![0u8; crc_table_bytes + 4])?;

    let rs = ReedSolomon::new(k, m)?;
    let mut data_crcs = vec![0u32; total_data_shards];
    let mut parity_crcs = vec![0u32; num_stripes * m];

    let mut data_bufs = vec![vec![0u8; shard_size]; k];
    let mut parity_bufs = vec![vec![0u8; shard_size]; m];

    for st in 0..num_stripes {
        for j in 0..k {
            let global_idx = j * num_stripes + st;
            if global_idx < total_data_shards {
                read_padded_data_shard_into(
                    protected_reader,
                    global_idx,
                    protected_len,
                    &mut data_bufs[j],
                )?;
                data_crcs[global_idx] = crc32fast::hash(&data_bufs[j]);
            } else {
                data_bufs[j].fill(0);
            }
        }

        let data_refs: Vec<&[u8]> = data_bufs.iter().map(|b| b.as_slice()).collect();
        let mut parity_refs: Vec<&mut [u8]> =
            parity_bufs.iter_mut().map(|b| b.as_mut_slice()).collect();
        rs.encode_parity(&data_refs, &mut parity_refs)?;

        for p in 0..m {
            parity_crcs[st * m + p] = crc32fast::hash(&parity_bufs[p]);
            out.write_all(&parity_bufs[p])?;
        }
    }

    let trailer_pos = out.stream_position()?;

    // Serialize CRC table + table CRC and patch in place.
    let mut crc_raw = Vec::with_capacity(crc_table_bytes + 4);
    for c in data_crcs.iter().chain(parity_crcs.iter()) {
        crc_raw.extend_from_slice(&c.to_le_bytes());
    }
    let table_crc = crc32fast::hash(&crc_raw);
    crc_raw.extend_from_slice(&table_crc.to_le_bytes());

    out.seek(SeekFrom::Start(crc_table_pos))?;
    out.write_all(&crc_raw)?;
    out.seek(SeekFrom::Start(trailer_pos))?;

    out.write_all(&serialize_trailer(amxr_offset))?;
    Ok(())
}

fn try_read_recovery_header<S: Read + Seek>(
    stream: &mut S,
    amxr_offset: u64,
    file_len: u64,
) -> Option<RecoveryHeader> {
    if amxr_offset + RECOVERY_HEADER_SIZE as u64 > file_len {
        return None;
    }
    stream.seek(SeekFrom::Start(amxr_offset)).ok()?;
    let mut buf = [0u8; RECOVERY_HEADER_SIZE];
    stream.read_exact(&mut buf).ok()?;
    let hdr = RecoveryHeader::deserialize(&buf).ok()?;
    if hdr.protected_len != amxr_offset {
        return None;
    }
    if hdr.footer_offset + FOOTER_SIZE as u64 != hdr.protected_len {
        return None;
    }
    // Ensure parity payload + trailer fit inside the file (Locator may be truncated/damaged).
    let trailer_off = hdr.trailer_offset(amxr_offset)?;
    let min_end = trailer_off.checked_add(RECOVERY_TRAILER_SIZE as u64)?;
    if min_end > file_len {
        return None;
    }
    Some(hdr)
}

fn locate_recovery_header<S: Read + Seek>(
    stream: &mut S,
    file_len: u64,
) -> Result<(u64, RecoveryHeader)> {
    // 1. Fast path via Locator -> Footer -> AMXR.
    if file_len >= LOCATOR_SIZE as u64 {
        stream.seek(SeekFrom::End(-(LOCATOR_SIZE as i64)))?;
        let mut loc_buf = [0u8; LOCATOR_SIZE];
        if stream.read_exact(&mut loc_buf).is_ok() {
            if let Ok(loc) = Locator::deserialize(&loc_buf) {
                if loc.footer_offset + FOOTER_SIZE as u64 <= file_len {
                    stream.seek(SeekFrom::Start(loc.footer_offset))?;
                    let mut f_buf = [0u8; FOOTER_SIZE];
                    if stream.read_exact(&mut f_buf).is_ok() {
                        if let Ok(footer) = Footer::deserialize(&f_buf) {
                            if (footer.flags & FLAG_RECOVERY) != 0 {
                                let amxr_offset = loc.footer_offset + FOOTER_SIZE as u64;
                                if let Some(hdr) =
                                    try_read_recovery_header(stream, amxr_offset, file_len)
                                {
                                    return Ok((amxr_offset, hdr));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Normal trailer path immediately before Locator (EOF - 32).
    if file_len >= (LOCATOR_SIZE + RECOVERY_TRAILER_SIZE) as u64 {
        let pos = file_len - (LOCATOR_SIZE + RECOVERY_TRAILER_SIZE) as u64;
        stream.seek(SeekFrom::Start(pos))?;
        let mut t_buf = [0u8; RECOVERY_TRAILER_SIZE];
        if stream.read_exact(&mut t_buf).is_ok() {
            if let Some(amxr_offset) = parse_trailer(&t_buf) {
                if let Some(hdr) = try_read_recovery_header(stream, amxr_offset, file_len) {
                    return Ok((amxr_offset, hdr));
                }
            }
        }
    }

    // 3. Backward scan from EOF for checksummed 16-byte AMXR backup trailer or 48-byte AMXR header.
    const SCAN_CHUNK: usize = 64 * 1024;
    let mut end = file_len;
    while end >= RECOVERY_TRAILER_SIZE as u64 {
        let start = end.saturating_sub(SCAN_CHUNK as u64);
        let read_len = (end - start) as usize;
        stream.seek(SeekFrom::Start(start))?;
        let mut window = vec![0u8; read_len];
        stream.read_exact(&mut window)?;

        if window.len() >= RECOVERY_TRAILER_SIZE {
            for rel in (0..=window.len() - RECOVERY_TRAILER_SIZE).rev() {
                if &window[rel..rel + 4] == RECOVERY_MAGIC {
                    let t_buf: &[u8; RECOVERY_TRAILER_SIZE] =
                        window[rel..rel + RECOVERY_TRAILER_SIZE].try_into().unwrap();
                    if let Some(amxr_offset) = parse_trailer(t_buf) {
                        if let Some(hdr) = try_read_recovery_header(stream, amxr_offset, file_len) {
                            return Ok((amxr_offset, hdr));
                        }
                    }
                }
            }
        }

        if window.len() >= RECOVERY_HEADER_SIZE {
            for rel in (0..=window.len() - RECOVERY_HEADER_SIZE).rev() {
                if &window[rel..rel + 4] == RECOVERY_MAGIC {
                    let candidate = start + rel as u64;
                    if let Some(hdr) = try_read_recovery_header(stream, candidate, file_len) {
                        return Ok((candidate, hdr));
                    }
                }
            }
        }

        if start == 0 {
            break;
        }
        // Overlap by RECOVERY_HEADER_SIZE so magic/header split across chunks isn't missed.
        end = start + RECOVERY_HEADER_SIZE as u64;
    }

    Err(ArcError::InvalidArchive(
        "no valid AMXR recovery record found in archive",
    ))
}

/// Verify and repair an ArcMax archive file in place using its Reed-Solomon
/// `AMXR` recovery record.
pub fn repair_arcmax_archive(path: &Path) -> Result<RecoveryReport> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    repair_arcmax_stream(&mut file)
}

/// Verify and repair an ArcMax stream (`Read + Write + Seek`) in place using
/// its Reed-Solomon `AMXR` recovery record.
pub fn repair_arcmax_stream<S: Read + Write + Seek>(stream: &mut S) -> Result<RecoveryReport> {
    let file_len = stream.seek(SeekFrom::End(0))?;
    let (amxr_offset, hdr) = locate_recovery_header(stream, file_len)?;

    let shard_size = hdr.shard_size as usize;
    let k = hdr.data_shards as usize;
    let m = hdr.parity_shards as usize;
    let num_stripes = hdr.num_stripes as usize;
    let total_data_shards = hdr.total_data_shards as usize;
    let total_parity_shards = hdr.total_parity_shards();

    let max_data_shards = hdr.protected_len.div_ceil(hdr.shard_size as u64);
    if (total_data_shards as u64) > max_data_shards {
        return Err(ArcError::InvalidArchive(
            "recovery total_data_shards exceeds protected span",
        ));
    }

    // Read & verify the per-shard CRC-32 table.
    let crc_table_pos = amxr_offset
        .checked_add(RECOVERY_HEADER_SIZE as u64)
        .ok_or(ArcError::InvalidArchive("recovery CRC table offset overflow"))?;
    let crc_table_bytes_len = hdr.crc_table_bytes_len();
    stream.seek(SeekFrom::Start(crc_table_pos))?;
    let mut crc_raw = vec![0u8; crc_table_bytes_len + 4];
    stream.read_exact(&mut crc_raw)?;

    let expected_table_crc = u32::from_le_bytes(
        crc_raw[crc_table_bytes_len..crc_table_bytes_len + 4]
            .try_into()
            .unwrap(),
    );
    let actual_table_crc = crc32fast::hash(&crc_raw[..crc_table_bytes_len]);
    if actual_table_crc != expected_table_crc {
        return Err(ArcError::ChecksumMismatch {
            expected: expected_table_crc,
            actual: actual_table_crc,
        });
    }

    let mut data_crcs = Vec::with_capacity(total_data_shards);
    for i in 0..total_data_shards {
        let off = i * 4;
        data_crcs.push(u32::from_le_bytes(crc_raw[off..off + 4].try_into().unwrap()));
    }
    let mut parity_crcs = Vec::with_capacity(total_parity_shards);
    for i in 0..total_parity_shards {
        let off = (total_data_shards + i) * 4;
        parity_crcs.push(u32::from_le_bytes(crc_raw[off..off + 4].try_into().unwrap()));
    }

    // Snapshot current Footer bytes before repair to detect whether Footer actually changed.
    let mut old_footer_bytes = [0u8; FOOTER_SIZE];
    stream.seek(SeekFrom::Start(hdr.footer_offset))?;
    stream.read_exact(&mut old_footer_bytes)?;

    let rs = ReedSolomon::new(k, m)?;
    let parity_base = hdr
        .parity_offset(amxr_offset)
        .ok_or(ArcError::InvalidArchive("recovery parity offset overflow"))?;
    let mut report = RecoveryReport::default();

    for st in 0..num_stripes {
        let mut stripe_shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m);
        let mut damaged_data = Vec::new();
        let mut damaged_parity = Vec::new();

        for j in 0..k {
            let global_idx = j * num_stripes + st;
            if global_idx < total_data_shards {
                report.shards_checked += 1;
                let buf = read_padded_data_shard(
                    stream,
                    global_idx,
                    shard_size,
                    hdr.protected_len,
                )?;
                if crc32fast::hash(&buf) == data_crcs[global_idx] {
                    stripe_shards.push(Some(buf));
                } else {
                    report.corrupted_shards += 1;
                    damaged_data.push((j, global_idx));
                    stripe_shards.push(None);
                }
            } else {
                // Implicit zero-padded shard beyond total_data_shards.
                stripe_shards.push(Some(vec![0u8; shard_size]));
            }
        }

        for p in 0..m {
            report.shards_checked += 1;
            let p_idx = st * m + p;
            let p_off = parity_base
                .checked_add((p_idx as u64).checked_mul(shard_size as u64).ok_or(
                    ArcError::InvalidArchive("recovery parity shard offset overflow"),
                )?)
                .ok_or(ArcError::InvalidArchive("recovery parity shard offset overflow"))?;
            let mut buf = vec![0u8; shard_size];
            stream.seek(SeekFrom::Start(p_off))?;
            stream.read_exact(&mut buf)?;
            if crc32fast::hash(&buf) == parity_crcs[p_idx] {
                stripe_shards.push(Some(buf));
            } else {
                report.corrupted_shards += 1;
                damaged_parity.push((p, p_idx, p_off));
                stripe_shards.push(None);
            }
        }

        if damaged_data.is_empty() && damaged_parity.is_empty() {
            continue;
        }

        rs.reconstruct(&mut stripe_shards)?;

        for (j, global_idx) in damaged_data {
            let repaired = stripe_shards[j].as_deref().unwrap();
            let start = (global_idx as u64)
                .checked_mul(shard_size as u64)
                .ok_or(ArcError::InvalidArchive("recovery data shard offset overflow"))?;
            let remaining = hdr.protected_len.checked_sub(start).ok_or(
                ArcError::InvalidArchive("recovery data shard offset exceeds protected span"),
            )?;
            let write_len = remaining.min(shard_size as u64) as usize;
            stream.seek(SeekFrom::Start(start))?;
            stream.write_all(&repaired[..write_len])?;
            report.repaired_shards += 1;
            report.bytes_repaired += write_len as u64;
        }

        for (p, _p_idx, p_off) in damaged_parity {
            let repaired = stripe_shards[k + p].as_deref().unwrap();
            stream.seek(SeekFrom::Start(p_off))?;
            stream.write_all(repaired)?;
            report.repaired_shards += 1;
            report.bytes_repaired += shard_size as u64;
        }
    }

    // Check if Footer bytes were repaired.
    let mut new_footer_bytes = [0u8; FOOTER_SIZE];
    stream.seek(SeekFrom::Start(hdr.footer_offset))?;
    stream.read_exact(&mut new_footer_bytes)?;
    if new_footer_bytes != old_footer_bytes {
        report.footer_repaired = true;
    }

    // Verify and deterministically reconstruct the 16-byte Locator after AMXR trailer.
    let locator_offset = amxr_offset + hdr.total_record_len();
    let expected_loc = Locator {
        footer_offset: hdr.footer_offset,
        footer_size: FOOTER_SIZE as u32,
    };
    let mut expected_loc_bytes = Vec::with_capacity(LOCATOR_SIZE);
    expected_loc.serialize(&mut expected_loc_bytes)?;

    let mut actual_loc_bytes = [0u8; LOCATOR_SIZE];
    let loc_intact = if locator_offset + LOCATOR_SIZE as u64 <= file_len {
        stream.seek(SeekFrom::Start(locator_offset))?;
        stream.read_exact(&mut actual_loc_bytes)?;
        actual_loc_bytes == expected_loc_bytes.as_slice()
    } else {
        false
    };

    if !loc_intact {
        stream.seek(SeekFrom::Start(locator_offset))?;
        stream.write_all(&expected_loc_bytes)?;
        report.locator_repaired = true;
        report.bytes_repaired += LOCATOR_SIZE as u64;
    }

    stream.flush()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_tables_and_arithmetic_valid() {
        let t = gf_tables();
        // Primitive element 0x02 generates all 255 non-zero elements.
        let mut seen = [false; 256];
        for i in 0..255 {
            let v = t.exp[i];
            assert_ne!(v, 0);
            assert!(!seen[v as usize], "duplicate GF element {v} at {i}");
            seen[v as usize] = true;
            assert_eq!(gf_mul(v, gf_inv(v)), 1);
        }
        assert!(seen[1..].iter().all(|&s| s));
    }

    #[test]
    fn rs_encode_and_reconstruct_up_to_m_erasures() {
        let k = 12usize;
        let m = 4usize;
        let shard_size = 512usize;
        let rs = ReedSolomon::new(k, m).unwrap();

        let data: Vec<Vec<u8>> = (0..k)
            .map(|i| {
                (0..shard_size)
                    .map(|j| ((i * 37 + j * 13 + 7) & 0xFF) as u8)
                    .collect()
            })
            .collect();
        let data_refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();

        let mut parity = vec![vec![0u8; shard_size]; m];
        let mut parity_refs: Vec<&mut [u8]> =
            parity.iter_mut().map(|v| v.as_mut_slice()).collect();
        rs.encode_parity(&data_refs, &mut parity_refs).unwrap();

        // Erase 3 data shards + 1 parity shard (= m = 4 total erasures)
        let mut shards: Vec<Option<Vec<u8>>> = data
            .iter()
            .cloned()
            .chain(parity.iter().cloned())
            .map(Some)
            .collect();
        shards[0] = None;
        shards[5] = None;
        shards[11] = None;
        shards[k + 2] = None;

        rs.reconstruct(&mut shards).unwrap();
        for i in 0..k {
            assert_eq!(shards[i].as_deref().unwrap(), data[i].as_slice());
        }
        for p in 0..m {
            assert_eq!(shards[k + p].as_deref().unwrap(), parity[p].as_slice());
        }

        // Erase 5 shards (> m): must fail cleanly
        shards[1] = None;
        shards[2] = None;
        shards[3] = None;
        shards[4] = None;
        shards[k] = None;
        assert!(rs.reconstruct(&mut shards).is_err());
    }

    #[test]
    fn multi_stripe_interleaved_recovery_repairs_contiguous_burst() {
        use std::io::Cursor;

        // 1.1 MiB -> >260 4 KiB shards -> forces multiple interleaved RS stripes (n <= 255 each).
        let protected_len = 1_100_000u64;
        let footer_offset = protected_len - FOOTER_SIZE as u64;
        let mut protected = vec![0u8; protected_len as usize];
        for (idx, b) in protected.iter_mut().enumerate() {
            *b = ((idx * 17 + (idx >> 8) * 13) & 0xFF) as u8;
        }
        let footer = Footer {
            version: 1,
            flags: FLAG_RECOVERY,
            num_blocks: 1,
            num_entries: 1,
            cd_offset: footer_offset - 64,
            cd_size: 64,
            cd_compressed: 0,
            cd_checksum: [0x11; 16],
            created_at: 1_700_000_000,
        };
        protected[footer_offset as usize..].copy_from_slice(&footer.to_bytes());

        let mut archive = protected.clone();
        let mut rec_stream = Cursor::new(Vec::new());
        let mut prot_reader = Cursor::new(&protected);
        write_arcmax_recovery(&mut prot_reader, protected_len, footer_offset, 10, &mut rec_stream)
            .unwrap();
        archive.extend_from_slice(&rec_stream.into_inner());
        let locator = Locator {
            footer_offset,
            footer_size: FOOTER_SIZE as u32,
        };
        locator.serialize(&mut archive).unwrap();

        // Corrupt a contiguous 32 KiB burst (8 consecutive 4 KiB shards!) + wipe Locator
        for b in &mut archive[4096..4096 + 32_768] {
            *b ^= 0xA5;
        }
        let tail = archive.len() - LOCATOR_SIZE;
        for b in &mut archive[tail..] {
            *b = 0;
        }

        let mut rw = Cursor::new(archive);
        let report = repair_arcmax_stream(&mut rw).unwrap();
        assert!(report.corrupted_shards >= 8);
        assert_eq!(report.repaired_shards, report.corrupted_shards);
        assert!(report.locator_repaired);

        let repaired = rw.into_inner();
        assert_eq!(&repaired[..protected_len as usize], protected.as_slice());
    }

    #[test]
    fn recovery_header_rejects_excessive_shard_count_and_overflow() {
        let bad_count = RecoveryHeader {
            version: RECOVERY_VERSION,
            recovery_percent: 10,
            flags: 0,
            protected_len: 1024,
            footer_offset: 960,
            shard_size: 512,
            data_shards: 4,
            parity_shards: 1,
            num_stripes: 1,
            total_data_shards: 3, // ceil(1024 / 512) == 2 < 3
        };
        let bytes = bad_count.serialize();
        assert!(RecoveryHeader::deserialize(&bytes).is_err());

        let overflow = RecoveryHeader {
            version: RECOVERY_VERSION,
            recovery_percent: 10,
            flags: 0,
            protected_len: u64::MAX,
            footer_offset: u64::MAX - 64,
            shard_size: u32::MAX,
            data_shards: 200,
            parity_shards: 55,
            num_stripes: u32::MAX,
            total_data_shards: u32::MAX,
        };
        assert!(overflow.parity_bytes_len().is_none());
        let overflow_bytes = overflow.serialize();
        assert!(RecoveryHeader::deserialize(&overflow_bytes).is_err());
    }
}

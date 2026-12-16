// Native Rust GRZip compressor and decompressor.
//
// Ports GRZip_CompressBlock / GRZip_DecompressBlock and all sub-functions from:
//   freearc_cpp_lib/Compression/GRZip/{C_GRZip.cpp,BWT.c,ST4.c,
//   MTF_Ari.c,WFC_Ari.c,Rec_Flt.c}

use std::io::{Read, Write};

use rayon::prelude::*;

use crate::codec::framing;
use crate::codec::grzip::GrzipOptions;
use crate::codec::lzp_codec::{lzp_decode, lzp_encode};
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

// ---------------------------------------------------------------------------
// Constants (from libGRZip.h)
// ---------------------------------------------------------------------------

const GRZ_MAX_BLOCK_SIZE: usize = 8 * 1024 * 1024 - 512;
const MAX_DECOMPRESS_BLOCK_SIZE: usize = 64 * 1024 * 1024;
const GRZ_DISABLE_DELTA_FLT: i32 = 0x1;
const GRZ_COMPRESSION_ST4: i32 = 0x2;
const GRZ_COMPRESSION_MTF: i32 = 0x4;
const GRZ_BWT_SORTING_FAST: i32 = 0x8;
const STRONG_BWT_FLAG: i32 = 0x40000000;
const ST_INDIRECT: u32 = 0x800000;

const MODEL_MAX_FREQ: u32 = 1 << 11; // 2048
const LOG2_MAX: usize = 24; // GRZ_Log2MaxBlockSize=23, +1

// From WFC_MTF.h
const WFCMTF_RANK2GRNUM: [u8; 256] = [
    0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
];

const WFCMTF_RANK2GRPOS: [u8; 256] = [
    0, 0, 0, 0, 1, 0, 1, 2, 3, 0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 0,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74,
    75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98,
    99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117,
    118, 119, 120, 121, 122, 123, 124, 125, 126,
];

const WFCMTF_RANK2MASK: [u8; 256] = [
    0, 0, 0, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64,
    64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64,
    64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64,
    64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64,
    64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64,
    64, 64, 64, 64, 64, 64, 64, 64, 64,
];

const WFCMTF_GRNUM2GRBEGIN: [u32; 7] = [3, 5, 9, 17, 33, 65, 129];

#[rustfmt::skip]
const WFCMTF_LOG2RLESIZE: [u32; LOG2_MAX] = [
    1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768,
    65536, 131072, 262144, 524288, 1048576, 2097152, 4194304, 8388608,
];

// ---------------------------------------------------------------------------
// LZP mode helpers (from libGRZip.h macros)
// ---------------------------------------------------------------------------

#[inline(always)]
fn lzp_enabled(mode: i32) -> bool {
    mode / 256 != 0
}

#[inline(always)]
fn get_lzp_min_match_len(mode: i32) -> usize {
    ((mode / 65536) % 32767) as usize
}

#[inline(always)]
fn get_lzp_hash_size_log(mode: i32) -> u8 {
    ((mode / 256) % 256) as u8
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

#[cold]
fn err_corrupt(msg: &'static str) -> ArcError {
    ArcError::Codec {
        codec: "grzip",
        message: msg.into(),
    }
}

// ---------------------------------------------------------------------------
// Record filter decode (Rec_Flt.c: GRZip_Rec_Decode)
// ---------------------------------------------------------------------------

fn rec_decode(input: &[u8], size: usize, mode: i32) -> Result<Vec<u8>> {
    if input.len() < size {
        return Err(err_corrupt("rec_decode input shorter than expected size"));
    }
    if !(1..=4).contains(&mode) {
        return Err(err_corrupt("invalid record filter mode"));
    }
    let mut out = vec![0u8; size];

    if mode == 3 {
        // 2-byte delta decode
        let num_records = size >> 1;
        let mut pred: u16 = 0;
        for r in 0..num_records {
            let hi = input[r];
            let lo = input[r + num_records];
            let mut delta = ((hi as u16) << 8) | (lo as u16);
            if delta & 1 != 0 {
                delta = !(delta >> 1);
            } else {
                delta >>= 1;
            }
            let code = delta.wrapping_add(pred);
            pred = code;
            let bytes = code.to_le_bytes();
            out[2 * r] = bytes[0];
            out[2 * r + 1] = bytes[1];
        }
        // copy tail beyond even boundary
        for i in (2 * num_records)..size {
            out[i] = input[i];
        }
    } else if mode == 4 {
        // 4-byte delta decode
        let num_records = size >> 2;
        let p1 = num_records;
        let p2 = 2 * num_records;
        let p3 = 3 * num_records;
        let mut pred: u32 = 0;
        for r in 0..num_records {
            let b0c = input[r];
            let b1c = input[r + p1];
            let b2c = input[r + p2];
            let b3c = input[r + p3];
            let mut delta = b0c as u32;
            delta = (delta << 8) | b3c as u32;
            delta = (delta << 8) | b2c as u32;
            delta = (delta << 8) | b1c as u32;
            if delta & 1 != 0 {
                delta = !(delta >> 1);
            } else {
                delta >>= 1;
            }
            let code = delta.wrapping_add(pred);
            pred = code;
            let bytes = code.to_le_bytes();
            out[4 * r] = bytes[0];
            out[4 * r + 1] = bytes[1];
            out[4 * r + 2] = bytes[2];
            out[4 * r + 3] = bytes[3];
        }
        for i in (4 * num_records)..size {
            out[i] = input[i];
        }
    } else if mode == 1 {
        // de-interleave 2 channels
        let mut in_pos = 0;
        let mut i = 0;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 2;
        }
        let mut i = 1;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 2;
        }
    } else if mode == 2 {
        // de-interleave 4 channels
        let mut in_pos = 0;
        let mut i = 0;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 4;
        }
        let mut i = 1;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 4;
        }
        let mut i = 2;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 4;
        }
        let mut i = 3;
        while i < size {
            out[i] = input[in_pos];
            in_pos += 1;
            i += 4;
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// BWT inverse (BWT.c: GRZip_FastBWT_Decode / GRZip_StrongBWT_Decode)
// ---------------------------------------------------------------------------

fn bwt_fast_decode(data: &mut [u8], fbp: usize) -> Result<()> {
    let size = data.len();
    if size == 0 {
        return Ok(());
    }
    if fbp >= size {
        return Err(err_corrupt("BWT fast fbp out of bounds"));
    }
    let mut count = [0u32; 256];
    let mut t: Vec<u32> = vec![0u32; size];

    for i in 0..size {
        let c = data[i] as usize;
        t[i] = ((count[c]) << 8) | (c as u32);
        count[c] += 1;
    }

    // prefix sum (0-based)
    let mut sum: u32 = 0;
    for i in 0..256 {
        let cnt = count[i];
        count[i] = sum;
        sum += cnt;
    }

    let mut cursor = fbp;
    for i in (0..size).rev() {
        if cursor >= size {
            return Err(err_corrupt("BWT fast cursor out of bounds"));
        }
        let u = t[cursor];
        let c = (u & 0xFF) as usize;
        cursor = ((u >> 8) + count[c]) as usize;
        data[i] = c as u8;
    }

    Ok(())
}

fn bwt_strong_decode(data: &mut [u8], fbp: usize) -> Result<()> {
    let size = data.len();
    if fbp > size {
        return Err(err_corrupt("BWT strong fbp out of bounds"));
    }
    // T has size+1 entries; T[fbp] is left zero (the virtual slot).
    let mut count = [0u32; 256];
    let mut t: Vec<u32> = vec![0u32; size + 1];

    for i in 0..fbp {
        let c = data[i] as usize;
        t[i] = (count[c] << 8) | (c as u32);
        count[c] += 1;
    }
    for i in fbp..size {
        let c = data[i] as usize;
        t[i + 1] = (count[c] << 8) | (c as u32);
        count[c] += 1;
    }

    // prefix sum (1-based, so Sum starts at 1)
    let mut sum: u32 = 1;
    for i in 0..256 {
        let cnt = count[i];
        count[i] = sum;
        sum += cnt;
    }

    // cursor starts at 0 (not at fbp)
    let mut cursor: usize = 0;
    for i in (0..size).rev() {
        if cursor >= t.len() {
            return Err(err_corrupt("BWT strong cursor out of bounds"));
        }
        let u = t[cursor];
        let c = (u & 0xFF) as usize;
        cursor = ((u >> 8) + count[c]) as usize;
        data[i] = c as u8;
    }

    Ok(())
}

fn bwt_decode(data: &mut [u8], fbp: i32) -> Result<()> {
    if fbp < 0 {
        return Err(err_corrupt("negative BWT fbp"));
    }
    if fbp & STRONG_BWT_FLAG == 0 {
        bwt_fast_decode(data, fbp as usize)
    } else {
        bwt_strong_decode(data, (fbp & !STRONG_BWT_FLAG) as usize)
    }
}

// ---------------------------------------------------------------------------
// ST4 inverse (ST4.c: GRZip_ST4_Decode)
// ---------------------------------------------------------------------------

fn st4_decode(data: &mut [u8], fbp: usize) -> Result<()> {
    let size = data.len();
    if size == 0 {
        return Ok(());
    }
    if fbp >= size {
        return Err(err_corrupt("ST4 fbp out of bounds"));
    }

    let mut context2 = vec![0i32; 65536];
    let flag_size = (size + 8) >> 3;
    let mut flag = vec![0u8; flag_size];
    let mut table: Vec<u32> = vec![0u32; size + 1];

    // T[c] = start index for char c; initially count then prefix sum
    let mut t = [0i32; 256];
    let mut s = [0i32; 256];
    let mut last_seen = [-1i32; 256];

    for i in 0..size {
        t[data[i] as usize] += 1;
    }

    // Build prefix sums and simultaneously count context2 pairs
    let mut j: usize = 0;
    let mut sum: i32 = 0;
    for i in 0..256usize {
        let cnt = t[i];
        t[i] = sum;
        sum += cnt;
        // for positions j..j+cnt, context2[(data[j]<<8)|i]++
        for k in j..(j + cnt as usize) {
            let pair = ((data[k] as usize) << 8) | i;
            context2[pair] += 1;
        }
        j += cnt as usize;
    }
    s.copy_from_slice(&t);

    // Build flag bits: mark positions that start a new context block
    last_seen.fill(0xFF_u8 as i8 as i32); // -1 as i32
    j = 0;
    sum = 0;
    let mut i2: usize = 0;
    while i2 < 65536 {
        let c_start = sum;
        let cnt = context2[i2];
        sum += cnt;
        for k in (j as i32)..(j as i32 + cnt) {
            let c = data[k as usize] as usize;
            let tc = t[c];
            if last_seen[c] != c_start {
                last_seen[c] = c_start;
                // ST_SetBit(T[c])
                let bit = tc as usize;
                flag[bit >> 3] |= 1 << (bit & 7);
            }
            t[c] += 1;
        }
        j += cnt as usize;
        i2 += 1;
    }

    last_seen.fill(0);

    // Build Table entries: direct or indirect pointers
    let mut c_start: usize = 0;
    for i in 0..size {
        let c = data[i] as usize;
        // ST_GetBit(i)
        if flag[i >> 3] & (1 << (i & 7)) != 0 {
            c_start = i;
        }
        if last_seen[c] <= c_start as i32 {
            table[i] = (s[c] as u32) | ((c as u32) << 24);
            last_seen[c] = i as i32 + 1;
        } else {
            table[i] = ((last_seen[c] as u32 - 1) | ST_INDIRECT) | ((c as u32) << 24);
        }
        s[c] += 1;
    }
    table[size] = ST_INDIRECT;

    // Walk the chain to reconstruct
    let mut j = fbp;
    let mut sum_val = table[fbp];
    for slot in data.iter_mut() {
        if sum_val & ST_INDIRECT != 0 {
            let idx = (sum_val & (ST_INDIRECT - 1)) as usize;
            if idx >= table.len() {
                return Err(err_corrupt("ST4 indirect index out of bounds"));
            }
            table[idx] = table[idx].wrapping_add(1);
            j = ((table[idx] - 1) & (ST_INDIRECT - 1)) as usize;
        } else {
            table[j] = table[j].wrapping_add(1);
            j = (sum_val & (ST_INDIRECT - 1)) as usize;
        }
        if j >= table.len() {
            return Err(err_corrupt("ST4 table index out of bounds"));
        }
        sum_val = table[j];
        *slot = (sum_val >> 24) as u8;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Range coder
// ---------------------------------------------------------------------------

struct AriDecoder<'a> {
    input: &'a [u8],
    pos: usize,
    code: u32,
    range: u32,
}

impl<'a> AriDecoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        let mut s = AriDecoder {
            input,
            pos: 0,
            code: 0,
            range: u32::MAX,
        };
        // Read 5 bytes: byte0..3 shift left, byte4 stays
        s.code |= s.read_byte() as u32;
        s.code <<= 8;
        s.code |= s.read_byte() as u32;
        s.code <<= 8;
        s.code |= s.read_byte() as u32;
        s.code <<= 8;
        s.code |= s.read_byte() as u32;
        s.code <<= 8;
        s.code |= s.read_byte() as u32;
        s
    }

    #[inline(always)]
    fn read_byte(&mut self) -> u8 {
        if self.pos < self.input.len() {
            let b = self.input[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    // ARI_GetFreq: modifies range (range /= tot), returns code/range.
    #[inline(always)]
    fn get_freq(&mut self, tot: u32) -> Result<u32> {
        if tot == 0 || self.range < tot {
            return Err(err_corrupt("arithmetic range underflow"));
        }
        self.range /= tot;
        Ok(self.code / self.range)
    }

    // ARI_Decode: consumes a symbol (range already modified by get_freq).
    #[inline(always)]
    fn decode(&mut self, freq: u32, cum: u32) -> Result<()> {
        if freq == 0 {
            return Err(err_corrupt("arithmetic zero symbol frequency"));
        }
        let offset = cum
            .checked_mul(self.range)
            .ok_or_else(|| err_corrupt("arithmetic cum overflow"))?;
        self.code = self
            .code
            .checked_sub(offset)
            .ok_or_else(|| err_corrupt("arithmetic code underflow"))?;
        self.range = self
            .range
            .checked_mul(freq)
            .ok_or_else(|| err_corrupt("arithmetic range overflow"))?;
        while self.range < (1u32 << 24) {
            self.code = (self.code << 8) | self.read_byte() as u32;
            self.range <<= 8;
        }
        Ok(())
    }

    // Decode bit 0 (freq0 = given, cum=0).
    #[inline(always)]
    fn decode0(&mut self, freq0: u32) -> Result<()> {
        self.decode(freq0, 0)
    }

    // Decode bit 1 (freq0 = given threshold, so freq1 = MaxFreq-freq0, cum=freq0).
    #[inline(always)]
    fn decode1(&mut self, freq0: u32) -> Result<()> {
        if freq0 >= MODEL_MAX_FREQ {
            return Err(err_corrupt("arithmetic probability threshold overflow"));
        }
        self.decode(MODEL_MAX_FREQ - freq0, freq0)
    }
}

// ---------------------------------------------------------------------------
// Shared model state for MTF/WFC decoders
// ---------------------------------------------------------------------------

struct Models {
    l0_0: [u32; 5],
    l0_1: Vec<[u32; 5]>, // [256][5]
    l0_2: Vec<[u32; 5]>, // [1024][5]
    l1_0: [u32; 8],
    l1_1: [[u32; 8]; 8],
    l2_0: [[u32; 128]; 8],
    log2rle_0: Vec<[u32; LOG2_MAX]>, // [64][24]
    log2rle_1: Vec<[u32; LOG2_MAX]>, // [256][24]
    log2rle_2: [[u32; LOG2_MAX]; LOG2_MAX],
    ctx_rle: usize,
    ctx_l0: usize,
    ctx_l1: usize,
}

impl Models {
    fn new() -> Box<Self> {
        let half = MODEL_MAX_FREQ >> 1;
        Box::new(Models {
            l0_0: [1, 1, 1, 1, 4],
            l0_1: vec![[0u32; 5]; 256],
            l0_2: vec![[0u32; 5]; 1024],
            l1_0: [half; 8],
            l1_1: [[half; 8]; 8],
            l2_0: [[half; 128]; 8],
            log2rle_0: vec![[half; LOG2_MAX]; 64],
            log2rle_1: vec![[half; LOG2_MAX]; 256],
            log2rle_2: [[half; LOG2_MAX]; LOG2_MAX],
            ctx_rle: 0,
            ctx_l0: 0,
            ctx_l1: 0,
        })
    }

    #[inline(always)]
    fn update_l0(&mut self, v_row: usize, u_row: usize) {
        if self.l0_0[4] > 58 {
            self.l0_0[0] = (self.l0_0[0] + 1) >> 1;
            self.l0_0[1] = (self.l0_0[1] + 1) >> 1;
            self.l0_0[2] = (self.l0_0[2] + 1) >> 1;
            self.l0_0[3] = (self.l0_0[3] + 1) >> 1;
            self.l0_0[4] = self.l0_0[0] + self.l0_0[1] + self.l0_0[2] + self.l0_0[3];
        }
        let v = &mut self.l0_1[v_row];
        if v[4] > 62 {
            v[0] >>= 1;
            v[1] >>= 1;
            v[2] >>= 1;
            v[3] >>= 1;
            v[4] = v[0] + v[1] + v[2] + v[3];
        }
        let u = &mut self.l0_2[u_row];
        if u[4] > 204 {
            u[0] >>= 1;
            u[1] >>= 1;
            u[2] >>= 1;
            u[3] >>= 1;
            u[4] = u[0] + u[1] + u[2] + u[3];
        }
    }
}

// ---------------------------------------------------------------------------
// The shared decode loop body (used by both MTF and WFC)
//
// `resolve_and_update(actual_rank, raw_wfcmtf_rank) -> char` does both the
// list lookup AND the list update in one call, letting callers hold exclusive
// access to their list state via a single closure.
// ---------------------------------------------------------------------------

fn ari_decode_inner<F>(input: &[u8], max_output: usize, mut resolve_and_update: F) -> Result<Vec<u8>>
where
    F: FnMut(usize, u32) -> u8, // (actual_rank, wfcmtf_rank) -> char
{
    let mut ari = AriDecoder::new(input);
    let mut m = Models::new();

    let mut output: Vec<u8> = Vec::with_capacity(max_output.min(65536));
    let mut pred_char: usize = 0;

    loop {
        let v_row = pred_char;
        let u_row = 4 * m.ctx_l0 + (m.ctx_rle & 3);

        let tot = m.l0_0[4] + m.l0_1[v_row][4] + m.l0_2[u_row][4];
        let frq = ari.get_freq(tot)?;

        // Find which L0 bucket
        let mut cum: u32 = 0;
        let mut rank: usize = 0;
        while rank < 4 {
            let f = m.l0_0[rank] + m.l0_1[v_row][rank] + m.l0_2[u_row][rank];
            if frq < cum + f {
                break;
            }
            cum += f;
            rank += 1;
        }
        if rank >= 4 {
            return Err(err_corrupt("corrupt L0 bucket in arithmetic stream"));
        }

        let sym_freq = m.l0_0[rank] + m.l0_1[v_row][rank] + m.l0_2[u_row][rank];
        ari.decode(sym_freq, cum)?;

        m.l0_0[rank] += 2;
        m.l0_1[v_row][rank] += 2;
        m.l0_2[u_row][rank] += 2;
        m.l0_0[4] += 2;
        m.l0_1[v_row][4] += 2;
        m.l0_2[u_row][4] += 2;
        m.update_l0(v_row, u_row);

        // rank == 3 means "higher group" (extended encoding)
        let mut wfcmtf_rank: u32 = rank as u32;

        if rank == 3 {
            // Decode L1 (group number) and L2 (group position)
            let mut gr_num: usize = 0;
            let ctx_l1 = m.ctx_l1;
            {
                let v1 = &mut m.l1_0;
                let u1 = &mut m.l1_1[ctx_l1];
                // Use raw indexing to avoid simultaneous borrows
                while gr_num != 6 {
                    let thresh = (v1[gr_num] + u1[gr_num]) >> 1;
                    let f = ari.get_freq(MODEL_MAX_FREQ)?;
                    if f < thresh {
                        ari.decode0(thresh)?;
                        v1[gr_num] += (MODEL_MAX_FREQ - v1[gr_num]) >> 4;
                        u1[gr_num] += (MODEL_MAX_FREQ - u1[gr_num]) >> 6;
                        break;
                    }
                    ari.decode1(thresh)?;
                    v1[gr_num] -= v1[gr_num] >> 4;
                    u1[gr_num] -= u1[gr_num] >> 6;
                    gr_num += 1;
                }
            }
            m.ctx_l1 = gr_num;

            // L2: binary tree decode within group
            let mut gr_pos: u32 = 0;
            let mut ctx_l2: usize = 1;
            for _ in 0..=gr_num {
                let thresh = m.l2_0[gr_num][ctx_l2];
                let f = ari.get_freq(MODEL_MAX_FREQ)?;
                if f < thresh {
                    ari.decode0(thresh)?;
                    m.l2_0[gr_num][ctx_l2] += (MODEL_MAX_FREQ - m.l2_0[gr_num][ctx_l2]) >> 7;
                    ctx_l2 <<= 1;
                    gr_pos <<= 1;
                } else {
                    ari.decode1(thresh)?;
                    m.l2_0[gr_num][ctx_l2] -= m.l2_0[gr_num][ctx_l2] >> 7;
                    ctx_l2 = (ctx_l2 << 1) | 1;
                    gr_pos = (gr_pos << 1) | 1;
                }
            }

            // Check end-of-stream sentinel: GrNum==6, GrPos==127
            if gr_num == 6 && gr_pos == 127 {
                break;
            }

            wfcmtf_rank = WFCMTF_GRNUM2GRBEGIN[gr_num] + gr_pos;
        }

        let actual_rank = ((wfcmtf_rank + 1) & 0xFF) as usize;
        let char_val = resolve_and_update(actual_rank, wfcmtf_rank);

        let rank_clamped = wfcmtf_rank.min(3) as usize;
        m.ctx_l0 = ((m.ctx_l0 << 2) | rank_clamped) & 0xFF;

        // Decode Log2RLE run length
        let log2rle_0_row = m.ctx_rle + 16 * rank_clamped;
        let log2rle_1_row = char_val as usize;

        let mut log2_run_size: usize = 0;
        loop {
            let thresh = (m.log2rle_0[log2rle_0_row][log2_run_size]
                + m.log2rle_1[log2rle_1_row][log2_run_size])
                >> 1;
            let f = ari.get_freq(MODEL_MAX_FREQ)?;
            if f < thresh {
                ari.decode0(thresh)?;
                m.log2rle_0[log2rle_0_row][log2_run_size] +=
                    (MODEL_MAX_FREQ - m.log2rle_0[log2rle_0_row][log2_run_size]) >> 6;
                m.log2rle_1[log2rle_1_row][log2_run_size] +=
                    (MODEL_MAX_FREQ - m.log2rle_1[log2rle_1_row][log2_run_size]) >> 3;
                break;
            }
            ari.decode1(thresh)?;
            m.log2rle_0[log2rle_0_row][log2_run_size] -=
                m.log2rle_0[log2rle_0_row][log2_run_size] >> 6;
            m.log2rle_1[log2rle_1_row][log2_run_size] -=
                m.log2rle_1[log2rle_1_row][log2_run_size] >> 3;
            log2_run_size += 1;
            if log2_run_size >= LOG2_MAX {
                return Err(err_corrupt("log2rle overflow"));
            }
        }

        if log2_run_size < 2 {
            m.ctx_rle = (m.ctx_rle << 1) & 0xF;
        } else {
            m.ctx_rle = ((m.ctx_rle << 1) | 1) & 0xF;
        }

        // Decode the mantissa bits of the run
        let mut run_size: u32 = 0;
        for k in 0..log2_run_size {
            let thresh = m.log2rle_2[log2_run_size][k];
            let f = ari.get_freq(MODEL_MAX_FREQ)?;
            if f < thresh {
                ari.decode0(thresh)?;
                m.log2rle_2[log2_run_size][k] +=
                    (MODEL_MAX_FREQ - m.log2rle_2[log2_run_size][k]) >> 6;
                run_size <<= 1;
            } else {
                ari.decode1(thresh)?;
                m.log2rle_2[log2_run_size][k] -= m.log2rle_2[log2_run_size][k] >> 6;
                run_size = (run_size << 1) | 1;
            }
        }
        run_size += WFCMTF_LOG2RLESIZE[log2_run_size];

        if output
            .len()
            .checked_add(run_size as usize)
            .is_none_or(|n| n > max_output)
        {
            return Err(err_corrupt("arithmetic stream exceeds block size"));
        }
        output.resize(output.len() + run_size as usize, char_val);

        pred_char = char_val as usize;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// MTF + Arithmetic decoder (MTF_Ari.c: GRZip_MTF_Ari_Decode)
// ---------------------------------------------------------------------------

fn mtf_ari_decode(input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    let mut mtf_list: [u8; 256] = core::array::from_fn(|i| i as u8);

    ari_decode_inner(input, max_output, |actual_rank, _wfcmtf_rank| {
        let c = mtf_list[actual_rank];
        if actual_rank > 0 {
            mtf_list.copy_within(0..actual_rank, 1);
            mtf_list[0] = c;
        }
        c
    })
}

// ---------------------------------------------------------------------------
// WFC + Arithmetic decoder (WFC_Ari.c: GRZip_WFC_Ari_Decode)
// ---------------------------------------------------------------------------

const WFC_VALS: [i64; 13] = [
    131072, 114688, 7272, 4240, 2364, 1263, 649, 320, 153, 70, 31, 14, 8,
];
const WFC_POSES: [usize; 12] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048];

fn wfc_ari_decode(input: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut wfc_list: [u16; 257] = core::array::from_fn(|i| i as u16);
    let mut char2index: [u16; 257] = core::array::from_fn(|i| i as u16);
    let mut char_weight: [i32; 257] = [0i32; 257];
    char_weight[256] = -1; // sentinel

    // WFC_POSES max offset is 2048 — a 2 KiB stack ring buffer replaces an 8 MiB heap Vec.
    let mut wfc_ring = [0u8; 2048];
    let mut wfc_buf_pos: usize = 0;

    ari_decode_inner(input, size, |actual_rank, _wfcmtf_rank| {
        let c = wfc_list[actual_rank] as usize;
        let char_val = c as u8;

        // Update_Weight0(c): add WFC_Val0=131072, move to front
        char_weight[c] += WFC_VALS[0] as i32;
        let j = char2index[c] as usize;
        for k in (1..=j).rev() {
            let prev = wfc_list[k - 1];
            wfc_list[k] = prev;
            char2index[prev as usize] = k as u16;
        }
        wfc_list[0] = c as u16;
        char2index[c] = 0;

        // Weight decay for previous occurrences in history ring buffer
        for (idx, &pos) in WFC_POSES.iter().enumerate() {
            if wfc_buf_pos >= pos {
                let prev_c = wfc_ring[(wfc_buf_pos - pos) & 2047] as usize;
                let w = WFC_VALS[idx + 1] as i32;
                let new_w = char_weight[prev_c] - w;
                char_weight[prev_c] = new_w;
                if prev_c != c {
                    let mut j2 = char2index[prev_c] as usize;
                    let mut list_ptr = j2 + 1;
                    while list_ptr < 257 && char_weight[wfc_list[list_ptr] as usize] > new_w {
                        let moved = wfc_list[list_ptr];
                        wfc_list[list_ptr - 1] = moved;
                        char2index[moved as usize] = j2 as u16;
                        j2 += 1;
                        list_ptr += 1;
                    }
                    wfc_list[j2] = prev_c as u16;
                    char2index[prev_c] = j2 as u16;
                }
            }
        }

        wfc_ring[wfc_buf_pos & 2047] = char_val;
        wfc_buf_pos += 1;
        char_val
    })
}

// ---------------------------------------------------------------------------
// Main block decompressor (C_GRZip.cpp: GRZip_DecompressBlock)
// ---------------------------------------------------------------------------

pub(crate) fn decompress_block(input: &[u8]) -> Result<Vec<u8>> {
    decompress_block_depth(input, 0)
}

fn decompress_block_depth(input: &[u8], depth: u8) -> Result<Vec<u8>> {
    if depth > 4 {
        return Err(err_corrupt("nested record filter depth exceeded"));
    }
    if input.len() < 28 {
        return Err(err_corrupt("block too short"));
    }

    let read_i32 =
        |off: usize| -> i32 { i32::from_le_bytes(input[off..off + 4].try_into().unwrap()) };

    let original_size = read_i32(0);
    let mode = read_i32(4);
    let lzp_size_or_mode = read_i32(8);
    let fbp = read_i32(12);
    let body_size = read_i32(16);
    let reserved1 = read_i32(20);
    let reserved2 = read_i32(24);

    if reserved1 != 0 || reserved2 != 0 {
        return Err(err_corrupt("header integrity check failed"));
    }
    if original_size < 0 || (original_size as usize) > MAX_DECOMPRESS_BLOCK_SIZE {
        return Err(err_corrupt("invalid original_size"));
    }
    if body_size < 0
        || (body_size as usize)
            .checked_add(28)
            .is_none_or(|n| n > input.len())
    {
        return Err(err_corrupt("body_size exceeds input"));
    }

    // --- Stored / LZP-only block (mode == -1) ---
    if mode == -1 {
        let lzp_mode = lzp_size_or_mode;
        let body = &input[28..28 + body_size as usize];
        if lzp_mode == 0 {
            return Ok(body.to_vec());
        }
        let min_match = get_lzp_min_match_len(lzp_mode);
        let hash_size_log = get_lzp_hash_size_log(lzp_mode);
        if min_match < 4 || !(1..=26).contains(&hash_size_log) {
            return Err(err_corrupt("invalid LZP parameters in stored block"));
        }
        let decoded = lzp_decode(body, original_size as usize, min_match, hash_size_log)?;
        return Ok(decoded);
    }

    // --- Delta sub-blocks (mode == -2) ---
    if mode == -2 {
        let rec_mode = lzp_size_or_mode;
        if !(1..=4).contains(&rec_mode) {
            return Err(err_corrupt("invalid record filter mode"));
        }
        let size = original_size as usize;

        // Decompress sub-blocks into a flat buffer
        let mut buf: Vec<u8> = Vec::with_capacity(size.min(65536));
        let mut pos = 28usize;
        let num_parts = if rec_mode & 1 != 0 { 2 } else { 4 };
        for _ in 0..num_parts {
            if pos + 28 > input.len() {
                return Err(err_corrupt("sub-block header out of bounds"));
            }
            let sub_body_size = i32::from_le_bytes(input[pos + 16..pos + 20].try_into().unwrap());
            if sub_body_size < 0 {
                return Err(err_corrupt("negative sub-block body_size"));
            }
            let sub_total = (sub_body_size as usize)
                .checked_add(28)
                .ok_or_else(|| err_corrupt("sub-block size overflow"))?;
            if pos
                .checked_add(sub_total)
                .is_none_or(|end| end > input.len())
            {
                return Err(err_corrupt("sub-block body out of bounds"));
            }
            let sub_result = decompress_block_depth(&input[pos..pos + sub_total], depth + 1)?;
            buf.extend_from_slice(&sub_result);
            pos += sub_total;
        }

        return rec_decode(&buf, size, rec_mode);
    }

    // --- Normal block ---
    if lzp_size_or_mode < 0 || (lzp_size_or_mode as usize) > MAX_DECOMPRESS_BLOCK_SIZE {
        return Err(err_corrupt("invalid lzp_size"));
    }
    let lzp_size = lzp_size_or_mode as usize;
    let expected_lzp_size = (lzp_size + 7) & !7;
    let body = &input[28..28 + body_size as usize];

    // Step 1: Entropy decode (MTF/WFC + arithmetic coding)
    let mut decoded: Vec<u8> = if mode & GRZ_COMPRESSION_MTF != 0 {
        mtf_ari_decode(body, expected_lzp_size)?
    } else {
        wfc_ari_decode(body, expected_lzp_size)?
    };

    // Verify entropy output size (should match lzp_size, rounded up to 8)
    if decoded.len() < lzp_size {
        return Err(err_corrupt("entropy decode produced too few bytes"));
    }
    decoded.truncate(expected_lzp_size);

    // Step 2: Inverse sort (BWT or ST4)
    if mode & GRZ_COMPRESSION_ST4 != 0 {
        if fbp < 0 {
            return Err(err_corrupt("negative ST4 fbp"));
        }
        st4_decode(&mut decoded, fbp as usize)?;
    } else {
        bwt_decode(&mut decoded, fbp)?;
    }

    // Truncate back to lzp_size after inverse sort
    decoded.truncate(lzp_size);

    // Step 3: Optional LZP decode
    if lzp_enabled(mode) {
        let min_match = get_lzp_min_match_len(mode);
        let hash_size_log = get_lzp_hash_size_log(mode);
        if min_match < 4 || !(1..=26).contains(&hash_size_log) {
            return Err(err_corrupt("invalid LZP parameters"));
        }
        let out = lzp_decode(&decoded, original_size as usize, min_match, hash_size_log)?;
        Ok(out)
    } else {
        decoded.truncate(original_size as usize);
        Ok(decoded)
    }
}

/// Decode a FreeArc GRZip byte stream.
///
/// FreeArc stores GRZip data as a concatenation of raw GRZip blocks. Each
/// block carries its own 28-byte header whose `body_size` field determines
/// how many following bytes belong to that block.
pub fn decompress_stream(input: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut output = Vec::new();

    while pos < input.len() {
        if input.len() - pos < 28 {
            return Err(err_corrupt("trailing partial block header"));
        }

        let body_size = i32::from_le_bytes(input[pos + 16..pos + 20].try_into().unwrap());
        if body_size < 0 {
            return Err(err_corrupt("negative body_size"));
        }

        let total = 28usize
            .checked_add(body_size as usize)
            .ok_or_else(|| err_corrupt("block size overflow"))?;
        if pos + total > input.len() {
            return Err(err_corrupt("block body out of bounds"));
        }

        let block = decompress_block(&input[pos..pos + total])?;
        output.extend_from_slice(&block);
        pos += total;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// Record filter encode (Rec_Flt.c: GRZip_Rec_Test / GRZip_Rec_Encode)
// ---------------------------------------------------------------------------

fn rec_test(input: &[u8]) -> i32 {
    let size = input.len();
    if size == 0 {
        return 0;
    }

    let mut freq0 = [0i32; 256];
    let mut freq2 = [[0i32; 256]; 2];
    let mut freq4 = [[0i32; 256]; 4];

    for (idx, &b) in input.iter().enumerate() {
        let c = b as usize;
        freq0[c] += 1;
        freq2[idx & 1][c] += 1;
        freq4[idx & 3][c] += 1;
    }

    let size_f = size as f64;
    let mut min_entropy = 0.0f64;
    for &freq in &freq0 {
        if freq > 0 {
            min_entropy -= (freq as f64) * ((freq as f64) / size_f).log10();
        }
    }
    min_entropy *= 0.93;

    let mut min = 0i32;
    let mut entropy = 0.0f64;
    for row in &freq2 {
        for &freq in row {
            if freq > 0 {
                entropy -= (freq as f64) * ((2.0 * freq as f64) / size_f).log10();
            }
        }
    }
    if entropy < min_entropy {
        min_entropy = 0.95 * entropy;
        min = 1;
    }

    entropy = 0.0;
    for row in &freq4 {
        for &freq in row {
            if freq > 0 {
                entropy -= (freq as f64) * ((4.0 * freq as f64) / size_f).log10();
            }
        }
    }
    if entropy < min_entropy {
        min = 2;
    }

    if min == 1 {
        let num_records = size >> 1;
        let mut sum: i64 = 0;
        let mut sum_delta: i64 = 0;
        let mut min_code: u16 = u16::MAX;
        let mut pred: u16 = 0;
        for chunk in input[..num_records * 2].chunks_exact(2) {
            let code = u16::from_le_bytes([chunk[0], chunk[1]]);
            if code < min_code {
                min_code = code;
            }
            sum += code as i64;
            let mut delta = code.wrapping_sub(pred);
            pred = code;
            if delta & 0x8000 != 0 {
                delta = (!delta << 1) | 1;
            } else {
                delta <<= 1;
            }
            sum_delta += delta as i64;
        }
        if sum - (min_code as i64) * (num_records as i64) > sum_delta + (sum_delta >> 4) {
            min = 3;
        }
    } else if min == 2 {
        let num_records = size >> 2;
        let mut sum: i64 = 0;
        let mut sum_delta: i64 = 0;
        let mut min_code: u32 = u32::MAX;
        let mut pred: u32 = 0;
        for chunk in input[..num_records * 4].chunks_exact(4) {
            let code = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            if code < min_code {
                min_code = code;
            }
            sum += code as i64;
            let mut delta = code.wrapping_sub(pred);
            pred = code;
            if delta & 0x8000_0000 != 0 {
                delta = (!delta << 1) | 1;
            } else {
                delta <<= 1;
            }
            sum_delta += delta as i64;
        }
        if sum - (min_code as i64) * (num_records as i64) > sum_delta + (sum_delta >> 4) {
            min = 4;
        }
    }

    min
}

fn rec_encode(input: &[u8], mode: i32) -> Vec<u8> {
    let size = input.len();
    let mut out = vec![0u8; size];

    match mode {
        3 => {
            let num_records = size >> 1;
            let mut pred: u16 = 0;
            for r in 0..num_records {
                let code = u16::from_le_bytes([input[2 * r], input[2 * r + 1]]);
                let mut delta = code.wrapping_sub(pred);
                pred = code;
                if delta & 0x8000 != 0 {
                    delta = (!delta << 1) | 1;
                } else {
                    delta <<= 1;
                }
                out[r] = (delta >> 8) as u8;
                out[r + num_records] = (delta & 0xFF) as u8;
            }
            for i in (2 * num_records)..size {
                out[i] = input[i];
            }
        }
        4 => {
            let num_records = size >> 2;
            let p1 = num_records;
            let p2 = 2 * num_records;
            let p3 = 3 * num_records;
            let mut pred: u32 = 0;
            for r in 0..num_records {
                let code = u32::from_le_bytes([
                    input[4 * r],
                    input[4 * r + 1],
                    input[4 * r + 2],
                    input[4 * r + 3],
                ]);
                let mut delta = code.wrapping_sub(pred);
                pred = code;
                if delta & 0x8000_0000 != 0 {
                    delta = (!delta << 1) | 1;
                } else {
                    delta <<= 1;
                }
                out[r + p1] = (delta & 0xFF) as u8;
                delta >>= 8;
                out[r + p2] = (delta & 0xFF) as u8;
                delta >>= 8;
                out[r + p3] = (delta & 0xFF) as u8;
                out[r] = (delta >> 8) as u8;
            }
            for i in (4 * num_records)..size {
                out[i] = input[i];
            }
        }
        1 => {
            let mut pos = 0usize;
            for i in (0..size).step_by(2) {
                out[pos] = input[i];
                pos += 1;
            }
            for i in (1..size).step_by(2) {
                out[pos] = input[i];
                pos += 1;
            }
        }
        2 => {
            let mut pos = 0usize;
            for start in 0..4 {
                for i in (start..size).step_by(4) {
                    out[pos] = input[i];
                    pos += 1;
                }
            }
        }
        _ => out.copy_from_slice(input),
    }

    out
}

// ---------------------------------------------------------------------------
// ST4 forward transform (ST4.c: GRZip_ST4_Encode)
// ---------------------------------------------------------------------------

fn st4_encode(data: &mut [u8]) -> i32 {
    let size = data.len();
    let mut counter = vec![0i32; 65536];
    let mut context = vec![0u32; size];

    let mut w: u32 = (data[size - 1] as u32) << 8;
    for &b in data.iter() {
        w = (w >> 8) | ((b as u32) << 8);
        counter[w as usize] += 1;
    }

    let mut sum = 0i32;
    for c in counter.iter_mut() {
        let cnt = *c;
        *c = sum;
        sum += cnt;
    }

    let w_fbp = ((data[size - 4] as usize) << 8) | (data[size - 5] as usize);
    let mut fbp = if w_fbp == 0xFFFF {
        (size - 1) as i32
    } else {
        counter[w_fbp + 1] - 1
    };

    let mut w32: u32 = ((data[size - 1] as u32) << 24)
        | ((data[size - 2] as u32) << 16)
        | ((data[size - 3] as u32) << 8)
        | (data[size - 4] as u32);

    for &c in data.iter() {
        let idx = (w32 & 0xFFFF) as usize;
        let pos = counter[idx] as usize;
        counter[idx] += 1;
        context[pos] = (w32 & 0xFFFF_0000) | (c as u32);
        w32 = (w32 >> 8) | ((c as u32) << 24);
    }

    let fbp_u = fbp as usize;
    for i in (fbp_u..size).rev() {
        let ctx_hi = (context[i] >> 16) as usize;
        counter[ctx_hi] -= 1;
        data[counter[ctx_hi] as usize] = (context[i] & 0xFF) as u8;
    }
    fbp = counter[(context[fbp_u] >> 16) as usize];
    for i in (0..fbp_u).rev() {
        let ctx_hi = (context[i] >> 16) as usize;
        counter[ctx_hi] -= 1;
        data[counter[ctx_hi] as usize] = (context[i] & 0xFF) as u8;
    }

    fbp
}

// ---------------------------------------------------------------------------
// Safe Rust in-place i32 SA-IS BWT forward transform (compatible with StrongBWT_Decode)
// ---------------------------------------------------------------------------

trait SaisSymbol: Copy + Eq + Ord {
    fn idx(self) -> usize;
}

impl SaisSymbol for u8 {
    #[inline(always)]
    fn idx(self) -> usize {
        self as usize
    }
}

impl SaisSymbol for i32 {
    #[inline(always)]
    fn idx(self) -> usize {
        self as usize
    }
}

fn fill_buckets_i32(counts: &[i32], bkt: &mut [i32], end: bool) {
    let mut sum = 0i32;
    if end {
        for (&c, b) in counts.iter().zip(bkt.iter_mut()) {
            sum += c;
            *b = sum;
        }
    } else {
        for (&c, b) in counts.iter().zip(bkt.iter_mut()) {
            *b = sum;
            sum += c;
        }
    }
}

#[inline(always)]
fn place_l_entry<S: SaisSymbol>(t: &[S], sa: &mut [i32], bkt: &mut [i32], j: usize) {
    let c1 = t[j];
    let val = if j > 0 && t[j - 1] < c1 {
        !(j as i32)
    } else {
        j as i32
    };
    let idx = c1.idx();
    sa[bkt[idx] as usize] = val;
    bkt[idx] += 1;
}

#[inline(always)]
fn place_s_entry<S: SaisSymbol>(t: &[S], sa: &mut [i32], bkt: &mut [i32], j: usize) {
    let c1 = t[j];
    let val = if j > 0 && t[j - 1] > c1 {
        !(j as i32)
    } else {
        j as i32
    };
    let idx = c1.idx();
    bkt[idx] -= 1;
    sa[bkt[idx] as usize] = val;
}

fn sais_slice<S: SaisSymbol>(t: &[S], sa: &mut [i32], k: usize, scratch: &mut Vec<i32>) {
    let n = t.len();
    match n {
        0 => return,
        1 => {
            sa[0] = 0;
            return;
        }
        2 => {
            let first_smaller = t[0] < t[1];
            sa[0] = i32::from(!first_smaller);
            sa[1] = i32::from(first_smaller);
            return;
        }
        _ => {}
    }

    // Stage 1: count symbols, scatter LMS suffixes, induce LMS order without TypeBits.
    sa[..n].fill(0);
    if scratch.len() < k * 2 {
        scratch.resize(k * 2, 0);
    }
    let (counts, bkt) = scratch[..k * 2].split_at_mut(k);
    counts.fill(0);
    for &c in t {
        counts[c.idx()] += 1;
    }

    fill_buckets_i32(counts, bkt, true);
    let mut is_s = false;
    for i in (0..n - 1).rev() {
        let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
        if is_s && !next_is_s {
            let p = i + 1;
            let c = t[p].idx();
            bkt[c] -= 1;
            sa[bkt[c] as usize] = p as i32;
        }
        is_s = next_is_s;
    }

    fill_buckets_i32(counts, bkt, false);
    place_l_entry(t, sa, bkt, n - 1);
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[i] = 0;
            let j = (v - 1) as usize;
            if j > 0 {
                place_l_entry(t, sa, bkt, j);
            }
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..n).rev() {
        let v = sa[i];
        if v > 0 {
            sa[i] = 0;
            let j = (v - 1) as usize;
            if j > 0 {
                place_s_entry(t, sa, bkt, j);
            }
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    let mut m = 0usize;
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[m] = v;
            m += 1;
        }
    }

    // Stage 2: name LMS substrings and recursively sort in-place into sa[0..m].
    if m > 1 {
        sa[m..n].fill(0);
        let mut is_s = false;
        let mut last_lms = n;
        for i in (0..n - 1).rev() {
            let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
            if is_s && !next_is_s {
                let p = i + 1;
                let lms_len = if last_lms == n { n - p } else { last_lms - p + 1 };
                sa[m + (p >> 1)] = lms_len as i32;
                last_lms = p;
            }
            is_s = next_is_s;
        }

        let mut name = 0i32;
        let mut prev_pos = n;
        let mut prev_len = 0usize;
        for i in 0..m {
            let pos = sa[i] as usize;
            let len = sa[m + (pos >> 1)] as usize;
            let same = prev_pos != n
                && prev_len == len
                && prev_pos + prev_len != n
                && pos + len != n
                && t[prev_pos..prev_pos + prev_len] == t[pos..pos + len];
            if !same {
                name += 1;
                prev_pos = pos;
                prev_len = len;
            }
            sa[m + (pos >> 1)] = name;
        }

        let mut dst = n;
        for i in (m..n).rev() {
            let v = sa[i];
            if v > 0 {
                dst -= 1;
                sa[dst] = v - 1;
            }
        }
        debug_assert_eq!(dst, n - m);

        let name_count = name as usize;
        if name_count < m {
            let (sa1, s1) = sa[..n].split_at_mut(n - m);
            sais_slice(s1, &mut sa1[..m], name_count, scratch);
        } else {
            let s1_base = n - m;
            for i in 0..m {
                let rank = sa[s1_base + i] as usize;
                sa[rank] = i as i32;
            }
        }

        let mut dst = n;
        let mut is_s = false;
        for i in (0..n - 1).rev() {
            let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
            if is_s && !next_is_s {
                dst -= 1;
                sa[dst] = (i + 1) as i32;
            }
            is_s = next_is_s;
        }
        let lms_base = n - m;
        for i in 0..m {
            let idx = sa[i] as usize;
            sa[i] = sa[lms_base + idx];
        }
    }

    // Stage 3: scatter sorted LMS suffixes and induce final suffix array.
    sa[m..n].fill(0);
    if scratch.len() < k * 2 {
        scratch.resize(k * 2, 0);
    }
    let (counts, bkt) = scratch[..k * 2].split_at_mut(k);
    counts.fill(0);
    for &c in t {
        counts[c.idx()] += 1;
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..m).rev() {
        let p = sa[i];
        sa[i] = 0;
        let c = t[p as usize].idx();
        bkt[c] -= 1;
        sa[bkt[c] as usize] = p;
    }

    fill_buckets_i32(counts, bkt, false);
    place_l_entry(t, sa, bkt, n - 1);
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[i] = !v;
            place_l_entry(t, sa, bkt, (v - 1) as usize);
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..n).rev() {
        let v = sa[i];
        if v > 0 {
            place_s_entry(t, sa, bkt, (v - 1) as usize);
        } else if v < 0 {
            sa[i] = !v;
        }
    }
}

/// Non-destructive StrongBWT forward transform into a fresh output buffer
/// (avoids cloning `src` and preserves `src` for entropy-fallback paths).
fn bwt_strong_encode_to_vec(src: &[u8]) -> (Vec<u8>, i32) {
    let n = src.len();
    if n == 0 {
        return (Vec::new(), STRONG_BWT_FLAG);
    }
    let mut sa = vec![0i32; n];
    let mut scratch = vec![0i32; 512];
    sais_slice(src, &mut sa, 256, &mut scratch);

    let mut out = vec![0u8; n];
    // Virtual sentinel at index n is always first in SA, emitting src[n - 1].
    out[0] = src[n - 1];
    let mut out_idx = 1usize;
    let mut fbp = 0usize;
    for &pos in &sa {
        if pos == 0 {
            fbp = out_idx;
        } else {
            out[out_idx] = src[(pos - 1) as usize];
            out_idx += 1;
        }
    }
    (out, (fbp as i32) | STRONG_BWT_FLAG)
}

#[cfg(test)]
fn bwt_strong_encode(data: &mut [u8]) -> i32 {
    let (out, fbp) = bwt_strong_encode_to_vec(data);
    data.copy_from_slice(&out);
    fbp
}

// ---------------------------------------------------------------------------
// Range encoder & MTF/WFC entropy encoders (MTF_Ari.c / WFC_Ari.c)
// ---------------------------------------------------------------------------

struct AriEncoder {
    output: Vec<u8>,
    low: u64,
    ff_num: u32,
    cache: u32,
    range: u32,
}

impl AriEncoder {
    fn new(capacity: usize) -> Self {
        Self {
            output: Vec::with_capacity(capacity),
            low: 0,
            ff_num: 0,
            cache: 0,
            range: u32::MAX,
        }
    }

    #[inline(always)]
    fn shift_low(&mut self) {
        if (self.low ^ 0xFF00_0000) > 0x00FF_FFFF {
            let carry = (self.low >> 32) as u32;
            self.output.push(self.cache.wrapping_add(carry) as u8);
            let c = 0xFFu32.wrapping_add(carry) as u8;
            while self.ff_num > 0 {
                self.output.push(c);
                self.ff_num -= 1;
            }
            self.cache = (self.low as u32) >> 24;
        } else {
            self.ff_num += 1;
        }
        self.low = ((self.low as u32) << 8) as u64;
    }

    #[inline(always)]
    fn encode(&mut self, freq: u32, cum_freq: u32, tot_freq: u32) {
        self.range /= tot_freq;
        self.low += (cum_freq as u64) * (self.range as u64);
        self.range *= freq;
        while self.range < (1u32 << 24) {
            self.shift_low();
            self.range <<= 8;
        }
    }

    #[inline(always)]
    fn encode0(&mut self, freq0: u32) {
        self.range >>= 11;
        self.range *= freq0;
        while self.range < (1u32 << 24) {
            self.shift_low();
            self.range <<= 8;
        }
    }

    #[inline(always)]
    fn encode1(&mut self, freq0: u32) {
        self.range >>= 11;
        self.low += (freq0 as u64) * (self.range as u64);
        self.range *= MODEL_MAX_FREQ - freq0;
        while self.range < (1u32 << 24) {
            self.shift_low();
            self.range <<= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.range >>= 1;
        self.low += self.range as u64;
        for _ in 0..5 {
            self.shift_low();
        }
        self.output
    }
}

fn ari_encode_inner<F>(input: &[u8], mut find_and_update: F) -> Option<Vec<u8>>
where
    F: FnMut(u8) -> u32,
{
    let size = input.len();
    let max_out = size.saturating_sub(24);
    let mut ari = AriEncoder::new((size / 2).min(1024 * 1024) + 256);
    let mut m = Models::new();

    let mut pos = 0usize;
    let mut char_val: u8 = 0;

    while pos < size {
        if ari.output.len() >= max_out {
            return None;
        }

        let pred_char = char_val as usize;
        char_val = input[pos];
        pos += 1;

        let mut run_size: u32 = 1;
        while pos < size && input[pos] == char_val {
            run_size += 1;
            pos += 1;
        }

        let mut wfcmtf_rank = find_and_update(char_val);
        wfcmtf_rank = (wfcmtf_rank.wrapping_sub(1)) & 0xFF;

        let v_row = pred_char;
        let u_row = 4 * m.ctx_l0 + (m.ctx_rle & 3);
        let tot = m.l0_0[4] + m.l0_1[v_row][4] + m.l0_2[u_row][4];

        if wfcmtf_rank < 3 {
            let r = wfcmtf_rank as usize;
            let mut cum = 0u32;
            for tmp in 0..r {
                cum += m.l0_0[tmp] + m.l0_1[v_row][tmp] + m.l0_2[u_row][tmp];
            }
            let sym_freq = m.l0_0[r] + m.l0_1[v_row][r] + m.l0_2[u_row][r];
            ari.encode(sym_freq, cum, tot);

            m.l0_0[r] += 2;
            m.l0_1[v_row][r] += 2;
            m.l0_2[u_row][r] += 2;
            m.l0_0[4] += 2;
            m.l0_1[v_row][4] += 2;
            m.l0_2[u_row][4] += 2;
            m.update_l0(v_row, u_row);
        } else {
            let sym_freq = m.l0_0[3] + m.l0_1[v_row][3] + m.l0_2[u_row][3];
            let cum = tot - sym_freq;
            ari.encode(sym_freq, cum, tot);

            m.l0_0[3] += 2;
            m.l0_1[v_row][3] += 2;
            m.l0_2[u_row][3] += 2;
            m.l0_0[4] += 2;
            m.l0_1[v_row][4] += 2;
            m.l0_2[u_row][4] += 2;
            m.update_l0(v_row, u_row);

            let r_idx = wfcmtf_rank as usize;
            let gr_num = WFCMTF_RANK2GRNUM[r_idx] as usize;
            let gr_pos = WFCMTF_RANK2GRPOS[r_idx] as u32;
            let mut mask = WFCMTF_RANK2MASK[r_idx] as u32;

            let ctx_l1 = m.ctx_l1;
            {
                let v1 = &mut m.l1_0;
                let u1 = &mut m.l1_1[ctx_l1];
                for k in 0..gr_num {
                    let thresh = (v1[k] + u1[k]) >> 1;
                    ari.encode1(thresh);
                    v1[k] -= v1[k] >> 4;
                    u1[k] -= u1[k] >> 6;
                }
                if gr_num != 6 {
                    let thresh = (v1[gr_num] + u1[gr_num]) >> 1;
                    ari.encode0(thresh);
                    v1[gr_num] += (MODEL_MAX_FREQ - v1[gr_num]) >> 4;
                    u1[gr_num] += (MODEL_MAX_FREQ - u1[gr_num]) >> 6;
                }
            }
            m.ctx_l1 = gr_num;

            let mut ctx_l2 = 1usize;
            for _ in 0..=gr_num {
                let thresh = m.l2_0[gr_num][ctx_l2];
                if (gr_pos & mask) != 0 {
                    ari.encode1(thresh);
                    m.l2_0[gr_num][ctx_l2] -= m.l2_0[gr_num][ctx_l2] >> 7;
                    ctx_l2 = (ctx_l2 << 1) | 1;
                } else {
                    ari.encode0(thresh);
                    m.l2_0[gr_num][ctx_l2] += (MODEL_MAX_FREQ - m.l2_0[gr_num][ctx_l2]) >> 7;
                    ctx_l2 <<= 1;
                }
                mask >>= 1;
            }
        }

        let rank_clamped = wfcmtf_rank.min(3) as usize;
        m.ctx_l0 = ((m.ctx_l0 << 2) | rank_clamped) & 0xFF;

        let mut tmp = run_size;
        let (log2_run_size, mut mask) = if tmp == 1 {
            (0usize, 0u32)
        } else {
            let mut l = 1usize;
            let mut mk = 1u32;
            loop {
                tmp >>= 1;
                if tmp == 1 {
                    break;
                }
                l += 1;
                mk <<= 1;
            }
            (l, mk)
        };

        let log2rle_0_row = m.ctx_rle + 16 * rank_clamped;
        let log2rle_1_row = char_val as usize;
        for k in 0..log2_run_size {
            let thresh = (m.log2rle_0[log2rle_0_row][k] + m.log2rle_1[log2rle_1_row][k]) >> 1;
            ari.encode1(thresh);
            m.log2rle_0[log2rle_0_row][k] -= m.log2rle_0[log2rle_0_row][k] >> 6;
            m.log2rle_1[log2rle_1_row][k] -= m.log2rle_1[log2rle_1_row][k] >> 3;
        }
        {
            let thresh = (m.log2rle_0[log2rle_0_row][log2_run_size]
                + m.log2rle_1[log2rle_1_row][log2_run_size])
                >> 1;
            ari.encode0(thresh);
            m.log2rle_0[log2rle_0_row][log2_run_size] +=
                (MODEL_MAX_FREQ - m.log2rle_0[log2rle_0_row][log2_run_size]) >> 6;
            m.log2rle_1[log2rle_1_row][log2_run_size] +=
                (MODEL_MAX_FREQ - m.log2rle_1[log2rle_1_row][log2_run_size]) >> 3;
        }

        if log2_run_size < 2 {
            m.ctx_rle = (m.ctx_rle << 1) & 0xF;
        } else {
            m.ctx_rle = ((m.ctx_rle << 1) | 1) & 0xF;
        }

        for k in 0..log2_run_size {
            let thresh = m.log2rle_2[log2_run_size][k];
            if (run_size & mask) != 0 {
                ari.encode1(thresh);
                m.log2rle_2[log2_run_size][k] -= m.log2rle_2[log2_run_size][k] >> 6;
            } else {
                ari.encode0(thresh);
                m.log2rle_2[log2_run_size][k] +=
                    (MODEL_MAX_FREQ - m.log2rle_2[log2_run_size][k]) >> 6;
            }
            mask >>= 1;
        }
    }

    // Encode end-of-stream sentinel: rank=3, GrNum=6, GrPos=127
    let v_row = char_val as usize;
    let u_row = 4 * m.ctx_l0 + (m.ctx_rle & 3);
    let tot = m.l0_0[4] + m.l0_1[v_row][4] + m.l0_2[u_row][4];
    let sym_freq = m.l0_0[3] + m.l0_1[v_row][3] + m.l0_2[u_row][3];
    ari.encode(sym_freq, tot - sym_freq, tot);

    m.l0_0[3] += 2;
    m.l0_1[v_row][3] += 2;
    m.l0_2[u_row][3] += 2;
    m.l0_0[4] += 2;
    m.l0_1[v_row][4] += 2;
    m.l0_2[u_row][4] += 2;
    m.update_l0(v_row, u_row);

    let ctx_l1 = m.ctx_l1;
    for k in 0..6 {
        let thresh = (m.l1_0[k] + m.l1_1[ctx_l1][k]) >> 1;
        ari.encode1(thresh);
        m.l1_0[k] -= m.l1_0[k] >> 4;
        m.l1_1[ctx_l1][k] -= m.l1_1[ctx_l1][k] >> 6;
    }

    let mut ctx_l2 = 1usize;
    for _ in 0..=6 {
        let thresh = m.l2_0[6][ctx_l2];
        ari.encode1(thresh);
        m.l2_0[6][ctx_l2] -= m.l2_0[6][ctx_l2] >> 7;
        ctx_l2 = (ctx_l2 << 1) | 1;
    }

    let out = ari.finish();
    if out.len() >= size {
        None
    } else {
        Some(out)
    }
}

fn mtf_ari_encode(input: &[u8]) -> Option<Vec<u8>> {
    let mut mtf_list: [u8; 256] = core::array::from_fn(|i| i as u8);
    ari_encode_inner(input, |char_val| {
        let mut rank = 0usize;
        while mtf_list[rank] != char_val {
            rank += 1;
        }
        if rank > 0 {
            mtf_list.copy_within(0..rank, 1);
            mtf_list[0] = char_val;
        }
        rank as u32
    })
}

fn wfc_ari_encode(input: &[u8]) -> Option<Vec<u8>> {
    let mut wfc_list: [u16; 257] = core::array::from_fn(|i| i as u16);
    let mut char2index: [u16; 257] = core::array::from_fn(|i| i as u16);
    let mut char_weight: [i32; 257] = [0i32; 257];
    char_weight[256] = -1;

    // WFC_POSES max offset is 2048 — a 2 KiB stack ring buffer replaces an 8 MiB heap Vec.
    let mut wfc_ring = [0u8; 2048];
    let mut wfc_buf_pos: usize = 0;

    ari_encode_inner(input, |char_val| {
        let c = char_val as usize;
        let rank = char2index[c] as u32;

        // Update_Weight0(c)
        char_weight[c] += WFC_VALS[0] as i32;
        let j = char2index[c] as usize;
        for k in (1..=j).rev() {
            let prev = wfc_list[k - 1];
            wfc_list[k] = prev;
            char2index[prev as usize] = k as u16;
        }
        wfc_list[0] = c as u16;
        char2index[c] = 0;

        for (idx, &pos) in WFC_POSES.iter().enumerate() {
            if wfc_buf_pos >= pos {
                let prev_c = wfc_ring[(wfc_buf_pos - pos) & 2047] as usize;
                let w = WFC_VALS[idx + 1] as i32;
                let new_w = char_weight[prev_c] - w;
                char_weight[prev_c] = new_w;
                if prev_c != c {
                    let mut j2 = char2index[prev_c] as usize;
                    let mut list_ptr = j2 + 1;
                    while list_ptr < 257 && char_weight[wfc_list[list_ptr] as usize] > new_w {
                        let moved = wfc_list[list_ptr];
                        wfc_list[list_ptr - 1] = moved;
                        char2index[moved as usize] = j2 as u16;
                        j2 += 1;
                        list_ptr += 1;
                    }
                    wfc_list[j2] = prev_c as u16;
                    char2index[prev_c] = j2 as u16;
                }
            }
        }

        wfc_ring[wfc_buf_pos & 2047] = char_val;
        wfc_buf_pos += 1;
        rank
    })
}

// ---------------------------------------------------------------------------
// Main block & stream compressor (C_GRZip.cpp: GRZip_CompressBlock)
// ---------------------------------------------------------------------------

fn make_header(
    orig_size: i32,
    mode: i32,
    lzp_size_or_mode: i32,
    fbp: i32,
    body_size: i32,
) -> [u8; 28] {
    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&orig_size.to_le_bytes());
    hdr[4..8].copy_from_slice(&mode.to_le_bytes());
    hdr[8..12].copy_from_slice(&lzp_size_or_mode.to_le_bytes());
    hdr[12..16].copy_from_slice(&fbp.to_le_bytes());
    hdr[16..20].copy_from_slice(&body_size.to_le_bytes());
    // reserved1 = 0, reserved2 = 0
    hdr
}

fn store_block(orig_size: i32, body: &[u8], lzp_mode: i32) -> Vec<u8> {
    let disable_all_but_lzp = (lzp_mode / 256) * 256;
    let hdr = make_header(orig_size, -1, disable_all_but_lzp, 0, body.len() as i32);
    let mut out = Vec::with_capacity(28 + body.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(body);
    out
}

pub(crate) fn compress_block(input: &[u8], mut mode: i32) -> Vec<u8> {
    let size = input.len();
    let orig_size = size as i32;

    if size < 32 || size > GRZ_MAX_BLOCK_SIZE {
        return store_block(orig_size, input, 0);
    }

    if size < 1024 {
        mode |= GRZ_COMPRESSION_ST4;
    }

    if size > 1024 && (mode & GRZ_DISABLE_DELTA_FLT) == 0 {
        let rec_mode = rec_test(input);
        if rec_mode != 0 {
            let buf = rec_encode(input, rec_mode);
            let sub_mode = mode | GRZ_DISABLE_DELTA_FLT;
            let slices: Vec<&[u8]> = if (rec_mode & 1) == 1 {
                let part = size >> 1;
                vec![&buf[..part], &buf[part..]]
            } else {
                let part = size >> 2;
                vec![
                    &buf[..part],
                    &buf[part..2 * part],
                    &buf[2 * part..3 * part],
                    &buf[3 * part..],
                ]
            };
            let encoded_parts: Vec<Vec<u8>> = if size >= 32 * 1024 {
                slices
                    .par_iter()
                    .map(|s| compress_block(s, sub_mode))
                    .collect()
            } else {
                slices
                    .iter()
                    .map(|s| compress_block(s, sub_mode))
                    .collect()
            };
            let total_sub: usize = encoded_parts.iter().map(|p| p.len()).sum();
            if total_sub < size {
                let hdr = make_header(orig_size, -2, rec_mode, 0, total_sub as i32);
                let mut out = Vec::with_capacity(28 + total_sub);
                out.extend_from_slice(&hdr);
                for part in encoded_parts {
                    out.extend_from_slice(&part);
                }
                return out;
            }
            return store_block(orig_size, input, 0);
        }
    }

    let mut lzp_buf: Vec<u8>;
    let mut lzp_applied = false;
    if lzp_enabled(mode) {
        let min_match = get_lzp_min_match_len(mode).max(4);
        let hash_log = get_lzp_hash_size_log(mode).clamp(1, 24);
        match lzp_encode(input, min_match, hash_log) {
            Ok(encoded) if encoded.len() < size => {
                lzp_buf = encoded;
                lzp_applied = true;
            }
            _ => {
                mode &= 0xFF; // Disable_LZP(Mode)
                lzp_buf = input.to_vec();
            }
        }
    } else {
        lzp_buf = input.to_vec();
    }

    let lzp_size = lzp_buf.len();
    let padded_size = (lzp_size + 7) & !7;
    lzp_buf.resize(padded_size, 0);

    let (transformed, fbp) = if (mode & GRZ_COMPRESSION_ST4) != 0 {
        let fbp = st4_encode(&mut lzp_buf);
        (lzp_buf, fbp)
    } else {
        mode &= !GRZ_BWT_SORTING_FAST;
        let (bwt_buf, fbp) = bwt_strong_encode_to_vec(&lzp_buf);
        // If entropy encoding fails and LZP was applied, lzp_buf is still intact
        // so we avoid re-running lzp_encode on fallback.
        let body = if (mode & GRZ_COMPRESSION_MTF) != 0 {
            mtf_ari_encode(&bwt_buf)
        } else {
            wfc_ari_encode(&bwt_buf)
        };
        drop(bwt_buf);
        return match body {
            Some(encoded) => {
                let hdr = make_header(
                    orig_size,
                    mode,
                    lzp_size as i32,
                    fbp,
                    encoded.len() as i32,
                );
                let mut out = Vec::with_capacity(28 + encoded.len());
                out.extend_from_slice(&hdr);
                out.extend_from_slice(&encoded);
                out
            }
            None => {
                if lzp_applied {
                    store_block(orig_size, &lzp_buf[..lzp_size], mode)
                } else {
                    store_block(orig_size, input, 0)
                }
            }
        };
    };

    let body = if (mode & GRZ_COMPRESSION_MTF) != 0 {
        mtf_ari_encode(&transformed)
    } else {
        wfc_ari_encode(&transformed)
    };

    match body {
        Some(encoded) => {
            let hdr = make_header(
                orig_size,
                mode,
                lzp_size as i32,
                fbp,
                encoded.len() as i32,
            );
            let mut out = Vec::with_capacity(28 + encoded.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&encoded);
            out
        }
        None => {
            if lzp_applied {
                let min_match = get_lzp_min_match_len(mode).max(4);
                let hash_log = get_lzp_hash_size_log(mode).clamp(1, 24);
                if let Ok(re_lzp) = lzp_encode(input, min_match, hash_log) {
                    if re_lzp.len() < size {
                        return store_block(orig_size, &re_lzp, mode);
                    }
                }
            }
            store_block(orig_size, input, 0)
        }
    }
}

/// Encode `input` into a raw FreeArc GRZip stream (concatenated 28-byte-header blocks).
pub fn compress_stream(input: &[u8], options: GrzipOptions) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input.len() <= GRZ_MAX_BLOCK_SIZE {
        return Ok(compress_block(input, options.mode));
    }
    let blocks: Vec<Vec<u8>> = input
        .par_chunks(GRZ_MAX_BLOCK_SIZE)
        .map(|chunk| compress_block(chunk, options.mode))
        .collect();
    let total: usize = blocks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for block in blocks {
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// Chunked streaming GRZip encoder writing raw FreeArc GRZip blocks to `output`.
pub fn compress_reader<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    options: GrzipOptions,
) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut filled = 0usize;
        while filled < GRZ_MAX_BLOCK_SIZE {
            if filled == buf.len() {
                let next_len = (buf.len() * 2).min(GRZ_MAX_BLOCK_SIZE);
                buf.resize(next_len, 0);
            }
            let target_end = buf.len().min(GRZ_MAX_BLOCK_SIZE);
            let n = input.read(&mut buf[filled..target_end])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let block = compress_block(&buf[..filled], options.mode);
        output.write_all(&block)?;
        if filled < GRZ_MAX_BLOCK_SIZE {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GrzipCodec — implements Codec trait with native compression & decompression
// ---------------------------------------------------------------------------

pub struct GrzipCodec {
    options: GrzipOptions,
}

impl GrzipCodec {
    pub fn new(options: GrzipOptions) -> Self {
        Self { options }
    }
}

impl Codec for GrzipCodec {
    fn name(&self) -> &'static str {
        "grzip"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut source = Vec::new();
        input.read_to_end(&mut source)?;
        let bytes_in = source.len() as u64;
        let compressed = compress_stream(&source, self.options)?;
        framing::write_size_header(source.len(), output)?;
        output.write_all(&compressed)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out: (framing::SIZE_HEADER_LEN + compressed.len()) as u64,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let expected_len = framing::read_size_header(input)?;
        let mut compressed = Vec::new();
        input.read_to_end(&mut compressed)?;
        let bytes_in = (framing::SIZE_HEADER_LEN + compressed.len()) as u64;

        let decompressed = decompress_stream(&compressed).map_err(|e| ArcError::Codec {
            codec: "grzip",
            message: e.to_string(),
        })?;

        if decompressed.len() != expected_len {
            return Err(ArcError::Codec {
                codec: "grzip",
                message: format!(
                    "decompressed {} bytes but header expected {}",
                    decompressed.len(),
                    expected_len
                ),
            });
        }

        output.write_all(&decompressed)?;

        Ok(CodecReport {
            bytes_in,
            bytes_out: decompressed.len() as u64,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: 8 * 1024 * 1024 * 5,
            ..MemoryUsage::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_block(data: &[u8]) -> Vec<u8> {
        let mut block = Vec::with_capacity(28 + data.len());
        block.extend_from_slice(&(data.len() as i32).to_le_bytes());
        block.extend_from_slice(&(-1i32).to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&(data.len() as i32).to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(&0i32.to_le_bytes());
        block.extend_from_slice(data);
        block
    }

    #[test]
    fn raw_stream_decodes_concatenated_stored_blocks() {
        let mut stream = stored_block(b"hello ");
        stream.extend_from_slice(&stored_block(b"world"));

        let decoded = decompress_stream(&stream).unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn compress_roundtrips_empty_and_small() {
        for data in [&b""[..], &b"a"[..], &b"short text under 32 bytes"[..]] {
            let compressed = compress_stream(data, GrzipOptions { mode: 0 }).unwrap();
            let decoded = decompress_stream(&compressed).unwrap();
            assert_eq!(decoded.as_slice(), data);
        }
    }

    #[test]
    fn compress_roundtrips_st4_and_bwt_all_entropy_modes() {
        // 512 bytes (< 1024 -> forces ST4), and 4096 bytes (uses BWT unless ST4 requested)
        let small: Vec<u8> = b"The quick brown fox jumps over the lazy dog. \n"
            .iter()
            .copied()
            .cycle()
            .take(512)
            .collect();
        let medium: Vec<u8> = b"alpha beta gamma delta epsilon zeta eta theta iota kappa\n"
            .iter()
            .copied()
            .cycle()
            .take(4096)
            .collect();

        let modes = [
            0,                                      // BWT + WFC
            GRZ_COMPRESSION_MTF,                    // BWT + MTF
            GRZ_COMPRESSION_ST4,                    // ST4 + WFC
            GRZ_COMPRESSION_ST4 | GRZ_COMPRESSION_MTF, // ST4 + MTF
            (16 << 16) | (12 << 8) | GRZ_DISABLE_DELTA_FLT, // LZP + BWT + WFC
            (16 << 16) | (12 << 8) | GRZ_COMPRESSION_MTF | GRZ_DISABLE_DELTA_FLT, // LZP + BWT + MTF
        ];

        for &mode in &modes {
            for data in [&small, &medium] {
                let compressed = compress_stream(data, GrzipOptions { mode }).unwrap();
                let decoded = decompress_stream(&compressed).unwrap();
                assert_eq!(&decoded, data, "failed for mode={mode:#x}, len={}", data.len());
            }
        }
    }

    #[test]
    fn compress_roundtrips_rec_flt_modes_with_odd_tails() {
        // Mode 3 (16-bit delta ramp) with odd tail byte
        let mut ramp16 = Vec::new();
        for i in 0..1024u16 {
            ramp16.extend_from_slice(&i.wrapping_mul(37).to_le_bytes());
        }
        ramp16.push(0xAB);
        let c16 = compress_stream(&ramp16, GrzipOptions { mode: 0 }).unwrap();
        assert_eq!(decompress_stream(&c16).unwrap(), ramp16);

        // Mode 4 (32-bit delta ramp) with 3 tail bytes
        let mut ramp32 = Vec::new();
        for i in 0..512u32 {
            ramp32.extend_from_slice(&i.wrapping_mul(12345).to_le_bytes());
        }
        ramp32.extend_from_slice(&[0x11, 0x22, 0x33]);
        let c32 = compress_stream(&ramp32, GrzipOptions { mode: 0 }).unwrap();
        assert_eq!(decompress_stream(&c32).unwrap(), ramp32);
    }

    #[test]
    fn compress_incompressible_falls_back_cleanly() {
        // Deterministic PRNG data
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut data = vec![0u8; 4096];
        for b in &mut data {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 24) as u8;
        }
        let compressed = compress_stream(&data, GrzipOptions { mode: 0 }).unwrap();
        assert_eq!(decompress_stream(&compressed).unwrap(), data);
    }

    #[test]
    fn codec_and_streaming_reader_roundtrip() {
        let data: Vec<u8> = (0..8192).map(|i| ((i * 7) ^ (i >> 3)) as u8).collect();

        let mut codec = GrzipCodec::new(GrzipOptions::default());
        let mut encoded = Vec::new();
        let rep = codec.compress(&mut &data[..], &mut encoded).unwrap();
        assert_eq!(rep.bytes_in, data.len() as u64);

        let mut decoded = Vec::new();
        let dec_rep = codec.decompress(&mut &encoded[..], &mut decoded).unwrap();
        assert_eq!(dec_rep.bytes_out, data.len() as u64);
        assert_eq!(decoded, data);

        let mut raw_stream = Vec::new();
        compress_reader(&data[..], &mut raw_stream, GrzipOptions::default()).unwrap();
        assert_eq!(decompress_stream(&raw_stream).unwrap(), data);
    }

    #[test]
    fn corrupt_headers_and_streams_return_err_without_panic_or_oom() {
        // 1. Negative / oversized original_size
        let neg_orig = make_header(-1, 0, 16, 0, 0);
        assert!(decompress_block(&neg_orig).is_err());

        let huge_orig = make_header(128 * 1024 * 1024, 0, 16, 0, 0);
        assert!(decompress_block(&huge_orig).is_err());

        // 2. Negative / oversized lzp_size in normal block
        let neg_lzp = make_header(64, 0, -5, 0, 0);
        assert!(decompress_block(&neg_lzp).is_err());

        let huge_lzp = make_header(64, 0, 128 * 1024 * 1024, 0, 0);
        assert!(decompress_block(&huge_lzp).is_err());

        // 3. Corrupt hash_size_log (> 26) in LZP stored block
        let bad_lzp_mode = (16 << 16) | (40 << 8);
        let mut bad_lzp_stored = make_header(64, -1, bad_lzp_mode, 0, 8).to_vec();
        bad_lzp_stored.extend_from_slice(&[0u8; 8]);
        assert!(decompress_block(&bad_lzp_stored).is_err());

        // 4. Short sub-blocks in mode == -2 (rec_decode bounds)
        let mut short_rec = make_header(100, -2, 3, 0, 64).to_vec();
        short_rec.extend_from_slice(&stored_block(b"1234"));
        short_rec.extend_from_slice(&stored_block(b"5678"));
        let bad_rec_len = (short_rec.len() - 28) as i32;
        short_rec[16..20].copy_from_slice(&bad_rec_len.to_le_bytes());
        assert!(decompress_block(&short_rec).is_err());

        // 5. Out-of-bounds fbp for BWT fast, BWT strong, and ST4
        let mut buf = vec![b'a'; 16];
        assert!(bwt_decode(&mut buf, 16).is_err());
        assert!(bwt_decode(&mut buf, -1).is_err());
        assert!(bwt_decode(&mut buf, 17 | STRONG_BWT_FLAG).is_err());
        assert!(st4_decode(&mut buf, 16).is_err());

        // 6. Corrupt arithmetic stream (all 0xFF bytes)
        let sample = b"hello world hello world hello world hello world!".to_vec();
        let mut valid = compress_stream(&sample, GrzipOptions { mode: GRZ_COMPRESSION_MTF }).unwrap();
        for b in &mut valid[28..] {
            *b = 0xFF;
        }
        assert!(decompress_stream(&valid).is_err());
    }

    #[test]
    fn sais_bwt_roundtrips_edge_cases_and_matches_naive() {
        fn naive_bwt_strong(src: &[u8]) -> (Vec<u8>, i32) {
            let n = src.len();
            let mut order: Vec<usize> = (0..=n).collect();
            order.sort_by(|&a, &b| src[a..].cmp(&src[b..]));
            let mut out = Vec::with_capacity(n);
            let mut fbp = 0usize;
            for pos in order {
                if pos == 0 {
                    fbp = out.len();
                } else {
                    out.push(src[pos - 1]);
                }
            }
            (out, (fbp as i32) | STRONG_BWT_FLAG)
        }

        let check = |src: &[u8]| {
            let expected = naive_bwt_strong(src);
            let actual = bwt_strong_encode_to_vec(src);
            assert_eq!(actual, expected, "BWT mismatch for len={}", src.len());
            if !src.is_empty() {
                let mut dec = actual.0;
                bwt_decode(&mut dec, actual.1).unwrap();
                assert_eq!(dec, src);
            }
        };

        let mut st = 0x1234_5678u32;
        for len in 0..=33 {
            let mut v = Vec::with_capacity(len);
            for _ in 0..len {
                st ^= st << 13;
                st ^= st >> 17;
                st ^= st << 5;
                v.push(st as u8);
            }
            check(&v);
        }

        for &len in &[1usize, 2, 7, 64, 513] {
            check(&vec![b'z'; len]);
            check(&vec![0u8; len]);
        }
        let all_bytes: Vec<u8> = (0..=255u8).collect();
        check(&all_bytes);

        let mut a = vec![b'a'];
        let mut b = vec![b'a', b'b'];
        while b.len() < 1500 {
            let mut next = b.clone();
            next.extend_from_slice(&a);
            a = b;
            b = next;
        }
        check(&b);

        let tm: Vec<u8> = (0..1024usize)
            .map(|i| if i.count_ones() % 2 == 0 { b'0' } else { b'1' })
            .collect();
        check(&tm);
    }

    #[test]
    fn multi_block_parallel_compress_matches_sequential_bit_for_bit() {
        let len = GRZ_MAX_BLOCK_SIZE + 4096;
        let mut data = vec![0u8; len];
        for (i, slot) in data.iter_mut().enumerate() {
            *slot = ((i * 31 + (i >> 8) * 17) & 0xFF) as u8;
        }
        let opts = GrzipOptions::default();
        let par_stream = compress_stream(&data, opts).unwrap();

        let mut seq_stream = Vec::new();
        for chunk in data.chunks(GRZ_MAX_BLOCK_SIZE) {
            seq_stream.extend_from_slice(&compress_block(chunk, opts.mode));
        }
        assert_eq!(par_stream, seq_stream);
        assert_eq!(decompress_stream(&par_stream).unwrap(), data);
    }

    #[test]
    #[ignore]
    fn bench_grzip() {
        let make_text = |len: usize| -> Vec<u8> {
            let pattern = b"The Nong-Zhang-Chan SA-IS algorithm constructs suffix arrays in linear time O(n) via induced sorting. ";
            let mut out = Vec::with_capacity(len);
            let mut state = 0x9E37_79B9u32;
            while out.len() < len {
                out.extend_from_slice(pattern);
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                out.push(b'a' + (state % 26) as u8);
            }
            out.truncate(len);
            out
        };

        for &sz in &[1024 * 1024usize, 8 * 1024 * 1024] {
            let mut buf = make_text(sz);
            let t0 = std::time::Instant::now();
            let _fbp = bwt_strong_encode(&mut buf);
            let dt = t0.elapsed();
            eprintln!(
                "bwt_strong_encode {:2} MiB: {:8.2} ms ({:6.1} MiB/s)",
                sz / (1024 * 1024),
                dt.as_secs_f64() * 1000.0,
                (sz as f64 / 1_048_576.0) / dt.as_secs_f64(),
            );
        }

        let multi = make_text(16 * 1024 * 1024);
        let t0 = std::time::Instant::now();
        let compressed = compress_stream(&multi, GrzipOptions::default()).unwrap();
        let dt = t0.elapsed();
        eprintln!(
            "compress_stream   16 MiB: {:8.2} ms ({:6.1} MiB/s, ratio={:.2}%)",
            dt.as_secs_f64() * 1000.0,
            16.0 / dt.as_secs_f64(),
            compressed.len() as f64 * 100.0 / multi.len() as f64,
        );
        assert_eq!(decompress_stream(&compressed).unwrap(), multi);
    }
}

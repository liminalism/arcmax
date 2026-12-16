//! Native Rust port of FreeArc's True Audio (`tta`) lossless audio compressor
//! and decompressor (`freearc_cpp_lib/Compression/MM/{tta.cpp, filters.cpp, entropy.cpp, mmdet.cpp}`).

use anyhow::{bail, Result};
use std::io::{Cursor, Read, Write};

const BIT_MASK32: [u32; 33] = [
    0x0000_0000, 0x0000_0001, 0x0000_0003, 0x0000_0007, 0x0000_000f, 0x0000_001f, 0x0000_003f,
    0x0000_007f, 0x0000_00ff, 0x0000_01ff, 0x0000_03ff, 0x0000_07ff, 0x0000_0fff, 0x0000_1fff,
    0x0000_3fff, 0x0000_7fff, 0x0000_ffff, 0x0001_ffff, 0x0003_ffff, 0x0007_ffff, 0x000f_ffff,
    0x001f_ffff, 0x003f_ffff, 0x007f_ffff, 0x00ff_ffff, 0x01ff_ffff, 0x03ff_ffff, 0x07ff_ffff,
    0x0fff_ffff, 0x1fff_ffff, 0x3fff_ffff, 0x7fff_ffff, 0xffff_ffff,
];

const BIT_SHIFT: [u32; 40] = [
    0x0000_0001, 0x0000_0002, 0x0000_0004, 0x0000_0008, 0x0000_0010, 0x0000_0020, 0x0000_0040,
    0x0000_0080, 0x0000_0100, 0x0000_0200, 0x0000_0400, 0x0000_0800, 0x0000_1000, 0x0000_2000,
    0x0000_4000, 0x0000_8000, 0x0001_0000, 0x0002_0000, 0x0004_0000, 0x0008_0000, 0x0010_0000,
    0x0020_0000, 0x0040_0000, 0x0080_0000, 0x0100_0000, 0x0200_0000, 0x0400_0000, 0x0800_0000,
    0x1000_0000, 0x2000_0000, 0x4000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000,
    0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000,
];

const FLT_SET: [[[[usize; 3]; 4]; 3]; 3] = [
    [
        [[8, 10, 0], [8, 9, 0], [8, 10, 0], [8, 12, 1]],
        [[8, 10, 0], [8, 11, 0], [8, 10, 0], [16, 12, 1]],
        [[8, 10, 0], [8, 11, 0], [8, 10, 0], [32, 12, 1]],
    ],
    [
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[16, 10, 1], [16, 9, 1], [16, 10, 1], [0, 0, 0]],
        [[32, 11, 1], [32, 11, 1], [32, 11, 1], [0, 0, 0]],
    ],
    [
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[0, 0, 0], [16, 9, 1], [16, 10, 1], [0, 0, 0]],
    ],
];

#[allow(dead_code)]
const FRAME_SIZE: usize = 1 << 18;
#[allow(dead_code)]
const TTA_CHANNELS: [u8; 2] = [1, 2];
#[allow(dead_code)]
const TTA_BITVALUES: [u8; 2] = [8, 16];

/// Options for FreeArc True Audio (`tta`) compression.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtaOptions {
    pub level: u8,
    pub skip_header: bool,
    pub is_float: bool,
    pub num_chan: u8,
    pub word_size: u8,
    pub offset: u32,
    pub raw_data: u8,
}

impl Default for TtaOptions {
    fn default() -> Self {
        Self {
            level: 3,
            skip_header: false,
            is_float: false,
            num_chan: 0,
            word_size: 0,
            offset: 0,
            raw_data: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared MM / TTA WAV header + entropy autodetection (`mmdet.cpp`)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub(crate) fn autodetect_wav_header(buf: &[u8]) -> Option<(bool, u8, u8, u32)> {
    const RIFF_SIGN: u32 = 0x4646_4952;
    const WAVE_SIGN: u32 = 0x4556_4157;
    const FMT_SIGN: u32 = 0x2074_6D66;
    const DATA_SIGN: u32 = 0x6174_6164;
    const WAVE_FORMAT_PCM: u16 = 1;
    const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
    const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

    if buf.len() < 36 {
        return None;
    }
    let chunk_id = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let chunk_size = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let format = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    let subchunk1_id = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    let subchunk1_size = u32::from_le_bytes(buf[16..20].try_into().unwrap());
    let audio_format = u16::from_le_bytes(buf[20..22].try_into().unwrap());
    let num_channels = u16::from_le_bytes(buf[22..24].try_into().unwrap());
    let bits_per_sample = u16::from_le_bytes(buf[34..36].try_into().unwrap());

    if chunk_id != RIFF_SIGN
        || format != WAVE_SIGN
        || subchunk1_id != FMT_SIGN
        || subchunk1_size > chunk_size
        || num_channels == 0
        || num_channels > 255
        || bits_per_sample == 0
        || bits_per_sample > 32
    {
        return None;
    }

    let is_float = match audio_format {
        WAVE_FORMAT_IEEE_FLOAT => true,
        WAVE_FORMAT_PCM | WAVE_FORMAT_EXTENSIBLE => false,
        _ => return None,
    };

    let mut pos = 36usize;
    if subchunk1_size > 16 {
        let extra = (subchunk1_size - 16) as usize;
        if pos.checked_add(extra).map_or(true, |end| end >= buf.len()) {
            return None;
        }
        pos += extra;
    }

    loop {
        if pos + 8 > buf.len() {
            return None;
        }
        let id = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        if id == DATA_SIGN {
            break;
        }
        pos = pos.checked_add(sz)?;
        if pos >= buf.len() {
            return None;
        }
    }

    Some((is_float, num_channels as u8, bits_per_sample as u8, pos as u32))
}

#[allow(dead_code)]
struct EntropyModel {
    channels: usize,
    bitwidth: usize,
    offset: usize,
    xbits: u64,
    stats: Vec<[u32; 1024]>,
    result: i64,
}

#[allow(dead_code)]
impl EntropyModel {
    fn new(channels: usize, bitwidth: usize, offset: usize) -> Self {
        Self {
            channels,
            bitwidth,
            offset,
            xbits: (channels * 128 * bitwidth) as u64,
            stats: vec![[0u32; 1024]; channels],
            result: i64::MAX,
        }
    }

    #[inline(always)]
    fn ucount(&mut self, channel: usize, x: u32) {
        if x < (1 << 8) {
            self.stats[channel][x as usize] += 1;
        } else if x < (1 << 16) {
            self.stats[channel][256 + (x >> 8) as usize] += 1;
            self.xbits += 8;
        } else if x < (1 << 24) {
            self.stats[channel][512 + (x >> 16) as usize] += 1;
            self.xbits += 16;
        } else {
            self.stats[channel][768 + (x >> 24) as usize] += 1;
            self.xbits += 24;
        }
    }

    #[inline(always)]
    fn scount(&mut self, channel: usize, x: i64) {
        let u = if x >= 0 {
            (x as u64).wrapping_mul(2) as u32
        } else {
            ((-x) as u64).wrapping_mul(2).wrapping_sub(1) as u32
        };
        self.ucount(channel, u);
    }

    fn calc_results(&mut self) -> i64 {
        let mut bits = 0.0f64;
        for ch in 0..self.channels {
            let total: u64 = self.stats[ch].iter().map(|&v| v as u64).sum();
            if total == 0 {
                continue;
            }
            let total_f = total as f64;
            for &cnt in &self.stats[ch] {
                if cnt > 0 {
                    let c_f = cnt as f64;
                    bits += c_f * (total_f / c_f).log2();
                }
            }
        }
        self.result = (bits / 8.0 + (self.xbits as f64) / 8.0) as i64;
        self.result
    }

    fn run_order0(buf: &[u8]) -> i64 {
        let mut m = Self::new(1, 8, 0);
        for &b in buf {
            m.ucount(0, b as u32);
        }
        m.calc_results()
    }

    fn diff_run(buf: &[u8], channels: usize, bitwidth: usize, offset: usize) -> Self {
        let mut m = Self::new(channels, bitwidth, offset);
        let slice = if offset < buf.len() { &buf[offset..] } else { &[] };
        match bitwidth {
            8 => {
                let stride = channels;
                let mut pos = 0usize;
                while pos + stride * 2 <= slice.len() {
                    for i in 0..channels {
                        m.ucount(i, slice[pos + stride + i].wrapping_sub(slice[pos + i]) as u32);
                    }
                    pos += stride;
                }
            }
            16 => {
                let stride = channels * 2;
                let mut pos = 0usize;
                while pos + stride * 2 <= slice.len() {
                    for i in 0..channels {
                        let a = i16::from_le_bytes([slice[pos + i * 2], slice[pos + i * 2 + 1]]) as i64;
                        let b = i16::from_le_bytes([
                            slice[pos + stride + i * 2],
                            slice[pos + stride + i * 2 + 1],
                        ]) as i64;
                        m.scount(i, b - a);
                    }
                    pos += stride;
                }
            }
            24 => {
                let stride = channels * 3;
                let mut pos = 0usize;
                while pos + stride * 2 <= slice.len() {
                    for i in 0..channels {
                        let a = (slice[pos + i * 3] as u32)
                            | ((slice[pos + i * 3 + 1] as u32) << 8)
                            | ((slice[pos + i * 3 + 2] as u32) << 16);
                        let b = (slice[pos + stride + i * 3] as u32)
                            | ((slice[pos + stride + i * 3 + 1] as u32) << 8)
                            | ((slice[pos + stride + i * 3 + 2] as u32) << 16);
                        m.scount(i, b as i64 - a as i64);
                    }
                    pos += stride;
                }
            }
            32 => {
                let stride = channels * 4;
                let mut pos = 0usize;
                while pos + stride * 2 <= slice.len() {
                    for i in 0..channels {
                        let off0 = pos + i * 4;
                        let off1 = pos + stride + i * 4;
                        let a = i32::from_le_bytes(slice[off0..off0 + 4].try_into().unwrap()) as i64;
                        let b = i32::from_le_bytes(slice[off1..off1 + 4].try_into().unwrap()) as i64;
                        m.scount(i, b - a);
                    }
                    pos += stride;
                }
            }
            _ => {}
        }
        m.calc_results();
        m
    }
}

#[allow(dead_code)]
pub(crate) fn autodetect_by_entropy(
    buf: &[u8],
    channels: &[u8],
    bitvalues: &[u8],
    min_entropy: f64,
) -> Option<(bool, u8, u8, u32)> {
    if buf.len() < 500 {
        return None;
    }

    let model0_result = EntropyModel::run_order0(buf) as f64;
    if model0_result < (buf.len() as f64) * min_entropy {
        return None;
    }

    let mut best: Option<EntropyModel> = None;

    for &n in channels {
        if n == 0 {
            break;
        }
        for &bits in bitvalues {
            if bits == 0 {
                break;
            }
            let max_off = (bits as usize) / 8;
            for offset in 0..max_off {
                let model = EntropyModel::diff_run(buf, n as usize, bits as usize, offset);
                let replace = match &best {
                    None => true,
                    Some(b) => {
                        let mr = model.result as f64;
                        let br = b.result as f64;
                        (model.result < b.result && model.bitwidth >= b.bitwidth)
                            || (model.bitwidth > b.bitwidth
                                && mr < br * 1.05
                                && mr < model0_result * 0.95)
                            || (mr < br * 0.95)
                    }
                };
                if replace {
                    best = Some(model);
                }
            }
        }
    }

    let best = best?;
    if (best.result as f64) < model0_result * 0.95 {
        Some((
            false,
            best.channels as u8,
            best.bitwidth as u8,
            best.offset as u32,
        ))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Bitstream Reader & Writer (`entropy.cpp`)
// ---------------------------------------------------------------------------

struct BitReader {
    words: Vec<u32>,
    bits: usize,
}

impl BitReader {
    fn new(bytes: &[u8]) -> Self {
        let word_count = (bytes.len() + 3) / 4 + 2;
        let mut words = vec![0u32; word_count];
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            words[i] = u32::from_le_bytes(b);
        }
        Self { words, bits: 0 }
    }

    #[inline]
    fn get_binary(&mut self, bits: u32) -> u32 {
        let fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let pos = self.bits >> 5;
        if pos >= self.words.len() {
            return 0;
        }
        let val = if bits <= rbit {
            (self.words[pos] >> fbit) & BIT_MASK32[bits as usize]
        } else {
            let lo = (self.words[pos] >> fbit) & BIT_MASK32[rbit as usize];
            let hi = (self.words.get(pos + 1).copied().unwrap_or(0)
                & BIT_MASK32[(bits - rbit) as usize])
                << rbit;
            lo | hi
        };
        self.bits += bits as usize;
        val
    }

    #[inline]
    fn get_unary(&mut self) -> u32 {
        let mut fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let mut pos = self.bits >> 5;
        if pos >= self.words.len() {
            return 0;
        }
        let mut value: u32 = 0;
        if (self.words[pos] >> fbit) == BIT_MASK32[rbit as usize] {
            value += rbit;
            fbit = 0;
            pos += 1;
            while pos < self.words.len() && self.words[pos] == BIT_MASK32[32] {
                value += 32;
                pos += 1;
            }
        }
        let w = self.words.get(pos).copied().unwrap_or(0);
        let mut mask = 1u32 << fbit;
        while (w & mask) != 0 {
            value += 1;
            mask <<= 1;
            if mask == 0 {
                break;
            }
        }
        self.bits += (value + 1) as usize;
        value
    }
}

#[allow(dead_code)]
struct BitWriter {
    words: Vec<u32>,
    bits: usize,
    abort_bytes: usize,
    overflow: bool,
}

#[allow(dead_code)]
impl BitWriter {
    fn new(abort_bytes: usize) -> Self {
        Self {
            words: vec![0u32; (abort_bytes / 4) + 16],
            bits: 0,
            abort_bytes,
            overflow: false,
        }
    }

    #[inline]
    fn put_binary(&mut self, value: u32, bits: u32) {
        if self.overflow || bits == 0 {
            return;
        }
        if ((self.bits + bits as usize) >> 3) >= self.abort_bytes {
            self.overflow = true;
            return;
        }
        let fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let pos = self.bits >> 5;
        if self.words.len() <= pos + 1 {
            self.words.resize(pos + 2, 0);
        }
        let v = value & BIT_MASK32[bits as usize];
        self.words[pos] &= BIT_MASK32[fbit as usize];
        self.words[pos] |= v << fbit;
        if bits > rbit {
            self.words[pos + 1] = v >> rbit;
        }
        self.bits += bits as usize;
    }

    #[inline]
    fn put_unary(&mut self, value: u32) {
        if self.overflow {
            return;
        }
        if ((self.bits + value as usize + 1) >> 3) >= self.abort_bytes {
            self.overflow = true;
            return;
        }
        let fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let pos = self.bits >> 5;
        let needed = pos + (value as usize / 32) + 3;
        if self.words.len() <= needed {
            self.words.resize(needed + 1, 0);
        }
        self.words[pos] &= BIT_MASK32[fbit as usize];
        if value < rbit {
            self.words[pos] |= BIT_MASK32[value as usize] << fbit;
        } else {
            let mut unary = value;
            self.words[pos] |= BIT_MASK32[rbit as usize] << fbit;
            unary -= rbit;
            let mut idx = pos + 1;
            while unary > 32 {
                self.words[idx] = BIT_MASK32[32];
                idx += 1;
                unary -= 32;
            }
            if unary > 0 {
                self.words[idx] = BIT_MASK32[unary as usize];
            }
        }
        self.bits += (value as usize) + 1;
    }

    fn byte_len(&self) -> usize {
        (self.bits >> 3) + usize::from((self.bits & 7) != 0)
    }

    fn into_bytes(self) -> Vec<u8> {
        let len = self.byte_len();
        let mut out = Vec::with_capacity(len);
        for &w in &self.words {
            if out.len() >= len {
                break;
            }
            let take = (len - out.len()).min(4);
            out.extend_from_slice(&w.to_le_bytes()[..take]);
        }
        out
    }
}

#[allow(dead_code)]
fn encode_frame(bw: &mut BitWriter, data: &[i32]) {
    let mut k0: usize = 10;
    let mut k1: usize = 10;
    let mut sum0: u32 = BIT_SHIFT[4 + k0];
    let mut sum1: u32 = BIT_SHIFT[4 + k1];

    for &sample in data {
        if bw.overflow {
            return;
        }
        let mut value: u32 = if sample > 0 {
            ((sample as u32) << 1).wrapping_sub(1)
        } else {
            (sample.wrapping_neg() as u32) << 1
        };

        let mut k = k0;

        sum0 = sum0.wrapping_add(value).wrapping_sub(sum0 >> 4);
        if k0 > 0 && sum0 < BIT_SHIFT[4 + k0] {
            k0 -= 1;
        } else if k0 + 5 < BIT_SHIFT.len() && sum0 > BIT_SHIFT[4 + k0 + 1] {
            k0 += 1;
        }

        let unary = if value >= BIT_SHIFT[k] {
            value -= BIT_SHIFT[k];
            k = k1;

            sum1 = sum1.wrapping_add(value).wrapping_sub(sum1 >> 4);
            if k1 > 0 && sum1 < BIT_SHIFT[4 + k1] {
                k1 -= 1;
            } else if k1 + 5 < BIT_SHIFT.len() && sum1 > BIT_SHIFT[4 + k1 + 1] {
                k1 += 1;
            }

            1 + (value >> k)
        } else {
            0
        };

        if unary >= 50 {
            bw.put_unary(50);
            bw.put_binary(unary, 32);
        } else {
            bw.put_unary(unary);
        }
        if k > 0 {
            let binary = value & BIT_MASK32[k];
            bw.put_binary(binary, k as u32);
        }
    }
}

fn decode_frame(br: &mut BitReader, out: &mut [i32]) {
    let mut k0: usize = 10;
    let mut k1: usize = 10;
    let mut sum0: u32 = BIT_SHIFT[4 + k0];
    let mut sum1: u32 = BIT_SHIFT[4 + k1];

    for slot in out.iter_mut() {
        let mut unary = br.get_unary();
        if unary == 50 {
            unary = br.get_binary(32);
        }

        let (depth, k) = if unary == 0 {
            (0usize, k0)
        } else {
            unary -= 1;
            (1usize, k1)
        };

        let mut value: u32 = if k > 0 {
            let binary = br.get_binary(k as u32);
            (unary << k).wrapping_add(binary)
        } else {
            unary
        };

        if depth == 1 {
            sum1 = sum1.wrapping_add(value).wrapping_sub(sum1 >> 4);
            if k1 > 0 && sum1 < BIT_SHIFT[4 + k1] {
                k1 -= 1;
            } else if k1 + 5 < BIT_SHIFT.len() && sum1 > BIT_SHIFT[4 + k1 + 1] {
                k1 += 1;
            }
            value = value.wrapping_add(BIT_SHIFT[k0]);
        }

        sum0 = sum0.wrapping_add(value).wrapping_sub(sum0 >> 4);
        if k0 > 0 && sum0 < BIT_SHIFT[4 + k0] {
            k0 -= 1;
        } else if k0 + 5 < BIT_SHIFT.len() && sum0 > BIT_SHIFT[4 + k0 + 1] {
            k0 += 1;
        }

        let signed = if (value & 1) != 0 {
            ((value.wrapping_add(1)) >> 1) as i32
        } else {
            -((value >> 1) as i32)
        };
        *slot = signed;
    }
}

// ---------------------------------------------------------------------------
// 3-Stage Adaptive LMS Filter (`filters.cpp`)
// ---------------------------------------------------------------------------

const BUF_SIZE: usize = 256;

struct FilterState {
    order: usize,
    mode: usize,
    shift: u32,
    round: i32,
    qm: [i32; 32],
    dx: [i32; BUF_SIZE],
    dl: [i32; BUF_SIZE],
    px: usize,
    pl: usize,
}

impl FilterState {
    fn new(cfg: [usize; 3]) -> Self {
        let order = cfg[0];
        let shift = cfg[1] as u32;
        let mode = cfg[2];
        Self {
            order,
            mode,
            shift,
            round: if shift > 0 { 1i32 << (shift - 1) } else { 0 },
            qm: [0; 32],
            dx: [0; BUF_SIZE],
            dl: [0; BUF_SIZE],
            px: 0,
            pl: 0,
        }
    }

    #[allow(dead_code)]
    #[inline]
    fn compress_sample(&mut self, sample: &mut i32) {
        let inp = *sample;
        let mut sum: i32 = self.round;
        for i in 0..self.order {
            sum = sum.wrapping_add(self.dl[self.pl + i].wrapping_mul(self.qm[i]));
        }
        let out = inp.wrapping_sub(sum >> self.shift);

        let pa = self.pl + self.order;
        self.dl[pa] = inp;

        if self.mode == 0 {
            let pb = pa - 1;
            self.dl[pb] = self.dl[pa].wrapping_sub(self.dl[pb]);
            self.dl[pb - 1] = self.dl[pa - 1].wrapping_sub(self.dl[pb - 1]);
            self.dl[pb - 2] = self.dl[pa - 2].wrapping_sub(self.dl[pb - 2]);
        }

        if out < 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_add(self.dx[self.px + i]);
            }
        } else if out > 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_sub(self.dx[self.px + i]);
            }
        }

        let pxa = self.px + self.order;
        let plb = self.pl + self.order;
        self.dx[pxa] = ((self.dl[plb] >> 28) & 8) - 4;
        self.dx[pxa - 1] = ((self.dl[plb - 1] >> 29) & 4) - 2;
        self.dx[pxa - 2] = ((self.dl[plb - 2] >> 29) & 4) - 2;
        self.dx[pxa - 3] = ((self.dl[plb - 3] >> 30) & 2) - 1;

        if self.px + self.order == BUF_SIZE - 1 {
            self.dx.copy_within(self.px + 1..self.px + 1 + self.order, 0);
            self.px = 0;
        } else {
            self.px += 1;
        }

        if self.pl + self.order == BUF_SIZE - 1 {
            self.dl.copy_within(self.pl + 1..self.pl + 1 + self.order, 0);
            self.pl = 0;
        } else {
            self.pl += 1;
        }

        *sample = out;
    }

    #[inline]
    fn decompress_sample(&mut self, sample: &mut i32) {
        let inp = *sample;
        let mut sum: i32 = self.round;
        for i in 0..self.order {
            sum = sum.wrapping_add(self.dl[self.pl + i].wrapping_mul(self.qm[i]));
        }
        let out = inp.wrapping_add(sum >> self.shift);

        let pa = self.pl + self.order;
        self.dl[pa] = out;

        if self.mode == 0 {
            let pb = pa - 1;
            self.dl[pb] = self.dl[pa].wrapping_sub(self.dl[pb]);
            self.dl[pb - 1] = self.dl[pa - 1].wrapping_sub(self.dl[pb - 1]);
            self.dl[pb - 2] = self.dl[pa - 2].wrapping_sub(self.dl[pb - 2]);
        }

        if inp < 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_add(self.dx[self.px + i]);
            }
        } else if inp > 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_sub(self.dx[self.px + i]);
            }
        }

        let pxa = self.px + self.order;
        let plb = self.pl + self.order;
        self.dx[pxa] = ((self.dl[plb] >> 28) & 8) - 4;
        self.dx[pxa - 1] = ((self.dl[plb - 1] >> 29) & 4) - 2;
        self.dx[pxa - 2] = ((self.dl[plb - 2] >> 29) & 4) - 2;
        self.dx[pxa - 3] = ((self.dl[plb - 3] >> 30) & 2) - 1;

        if self.px + self.order == BUF_SIZE - 1 {
            self.dx.copy_within(self.px + 1..self.px + 1 + self.order, 0);
            self.px = 0;
        } else {
            self.px += 1;
        }

        if self.pl + self.order == BUF_SIZE - 1 {
            self.dl.copy_within(self.pl + 1..self.pl + 1 + self.order, 0);
            self.pl = 0;
        } else {
            self.pl += 1;
        }

        *sample = out;
    }
}

#[inline]
fn predictor1(x: i32, k: u32) -> i32 {
    let u = (x as i64) as u64;
    (((u << k).wrapping_sub(u)) >> k) as i32
}

#[allow(dead_code)]
fn filters_compress(data: &mut [i32], level: usize, byte_size: usize) {
    let mut fst1 = FilterState::new(FLT_SET[0][level - 1][byte_size - 1]);
    let mut fst2 = FilterState::new(FLT_SET[1][level - 1][byte_size - 1]);
    let mut fst3 = FilterState::new(FLT_SET[2][level - 1][byte_size - 1]);

    let mut last: i32 = 0;
    for p in data.iter_mut() {
        let tmp = *p;
        match byte_size {
            1 => *p = p.wrapping_sub(predictor1(last, 4)),
            2 => *p = p.wrapping_sub(predictor1(last, 5)),
            3 => *p = p.wrapping_sub(predictor1(last, 5)),
            4 => *p = p.wrapping_sub(last),
            _ => {}
        }
        last = tmp;

        if fst1.order != 0 {
            fst1.compress_sample(p);
        }
        if fst2.order != 0 {
            fst2.compress_sample(p);
        }
        if fst3.order != 0 {
            fst3.compress_sample(p);
        }
    }
}

fn filters_decompress(data: &mut [i32], level: usize, byte_size: usize) {
    let mut fst1 = FilterState::new(FLT_SET[0][level - 1][byte_size - 1]);
    let mut fst2 = FilterState::new(FLT_SET[1][level - 1][byte_size - 1]);
    let mut fst3 = FilterState::new(FLT_SET[2][level - 1][byte_size - 1]);

    let mut last: i32 = 0;
    for p in data.iter_mut() {
        if fst3.order != 0 {
            fst3.decompress_sample(p);
        }
        if fst2.order != 0 {
            fst2.decompress_sample(p);
        }
        if fst1.order != 0 {
            fst1.decompress_sample(p);
        }

        match byte_size {
            1 => *p = p.wrapping_add(predictor1(last, 4)),
            2 => *p = p.wrapping_add(predictor1(last, 5)),
            3 => *p = p.wrapping_add(predictor1(last, 5)),
            4 => *p = p.wrapping_add(last),
            _ => {}
        }
        last = *p;
    }
}

// ---------------------------------------------------------------------------
// Channel decorrelation (`tta.cpp`)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
fn split_int(data: &[i32], frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    for i in 0..frame_len {
        for j in 0..num_chan {
            buffer[j][i] = data[i * num_chan + j];
        }
    }
    if num_chan > 1 {
        let n = num_chan - 1;
        for i in 0..frame_len {
            for j in 0..n {
                buffer[j][i] = buffer[j + 1][i].wrapping_sub(buffer[j][i]);
            }
            buffer[n][i] = buffer[n][i].wrapping_sub(buffer[n - 1][i] / 2);
        }
    }
}

fn combine_int(frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    if num_chan > 1 {
        let n = num_chan - 1;
        for i in 0..frame_len {
            buffer[n][i] = buffer[n][i].wrapping_add(buffer[n - 1][i] / 2);
            for j in (1..=n).rev() {
                buffer[j - 1][i] = buffer[j][i].wrapping_sub(buffer[j - 1][i]);
            }
        }
    }
}

#[allow(dead_code)]
fn split_float(data: &[i32], frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    for i in 0..frame_len {
        for j in 0..num_chan {
            let t = data[i * num_chan + j] as u32;
            let negative: i32 = if (t & 0x8000_0000) != 0 { -1 } else { 1 };
            let data_hi = ((t & 0x7FFF_0000) >> 16) as i32;
            let data_lo = (t & 0x0000_FFFF) as u16;
            buffer[j][i] = data_hi.wrapping_sub(0x3F80);
            buffer[j + num_chan][i] = ((data_lo.reverse_bits() as i32) + 1) * negative;
        }
    }
}

fn combine_float(frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    for i in 0..frame_len {
        for j in 0..num_chan {
            let lo_signed = buffer[j + num_chan][i];
            let negative = (lo_signed as u32) & 0x8000_0000;
            let data_hi = (buffer[j][i] as u32).wrapping_add(0x3F80);
            let data_lo = (lo_signed.wrapping_abs() as u32).wrapping_sub(1) as u16;
            let swap16 = data_lo.reverse_bits() as u32;
            buffer[j][i] = ((data_hi << 16) | swap16 | negative) as i32;
        }
    }
}

// ---------------------------------------------------------------------------
// I/O helpers
// ---------------------------------------------------------------------------

fn read_up_to<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_exact_or_eof<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let n = read_up_to(r, buf)?;
    if n == 0 {
        return Ok(false);
    }
    if n < buf.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated TTA stream",
        ));
    }
    Ok(true)
}

#[allow(dead_code)]
struct PrefixedReader<'a, R: ?Sized> {
    prefix: &'a [u8],
    pos: usize,
    inner: &'a mut R,
}

impl<'a, R: Read + ?Sized> Read for PrefixedReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(take);
        }
        self.inner.read(buf)
    }
}

// ---------------------------------------------------------------------------
// Streaming Compressor & Decompressor
// ---------------------------------------------------------------------------

#[allow(dead_code)]
/// Compress a raw stream into FreeArc `tta` wire format.
pub fn compress_tta_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &TtaOptions,
) -> Result<()> {
    let level = opts.level.min(3);
    if opts.raw_data > 1 {
        bail!("Unsupported TTA raw_data mode: {}", opts.raw_data);
    }
    let raw_data = opts.raw_data;

    let mut prevbuf = Vec::new();
    let (is_float, num_chan, word_size, mut offset) = if level == 0 {
        (false, 0u8, 0u8, 0u32)
    } else if opts.is_float || opts.num_chan != 0 || opts.word_size != 0 {
        let ch = if opts.num_chan == 0 { 1 } else { opts.num_chan };
        let ws = if opts.word_size == 0 {
            if opts.is_float { 32 } else { 8 }
        } else {
            opts.word_size
        };
        (opts.is_float, ch, ws, opts.offset)
    } else {
        prevbuf.resize(1024 * 1024, 0);
        let read_n = read_up_to(input, &mut prevbuf)?;
        prevbuf.truncate(read_n);
        if read_n == 0 {
            output.write_all(&0u32.to_le_bytes())?;
            return Ok(());
        }
        if !opts.skip_header {
            if let Some(det) = autodetect_wav_header(&prevbuf) {
                det
            } else if let Some(det) =
                autodetect_by_entropy(&prevbuf, &TTA_CHANNELS, &TTA_BITVALUES, 0.50)
            {
                det
            } else {
                (false, 0, 0, 0)
            }
        } else if let Some(det) =
            autodetect_by_entropy(&prevbuf, &TTA_CHANNELS, &TTA_BITVALUES, 0.50)
        {
            det
        } else {
            (false, 0, 0, 0)
        }
    };

    let byte_size = (word_size as usize + 7) / 8;
    let unsupported = level == 0
        || num_chan == 0
        || byte_size == 0
        || (is_float && byte_size != 4)
        || (!is_float && byte_size >= 4);

    if unsupported {
        output.write_all(&0u32.to_le_bytes())?;
        if !prevbuf.is_empty() {
            output.write_all(&prevbuf)?;
        }
        std::io::copy(input, output)?;
        return Ok(());
    }

    let is_float_u8 = u8::from(is_float);
    let header = [level, raw_data * 2 + is_float_u8, num_chan, word_size];
    output.write_all(&header)?;

    let mut header_bytes = Vec::new();
    let body_start_in_prev = if prevbuf.is_empty() && offset > 0 {
        header_bytes.resize(offset as usize, 0);
        let n = read_up_to(input, &mut header_bytes)?;
        header_bytes.truncate(n);
        offset = n as u32;
        0usize
    } else {
        let clamped = (offset as usize).min(prevbuf.len());
        offset = clamped as u32;
        header_bytes.extend_from_slice(&prevbuf[..clamped]);
        clamped
    };

    output.write_all(&offset.to_le_bytes())?;
    if !header_bytes.is_empty() {
        output.write_all(&header_bytes)?;
    }

    let num_chan_usize = num_chan as usize;
    let sample_stride = num_chan_usize * byte_size;
    let frame_bytes_cap = FRAME_SIZE * sample_stride;

    let mut frame_buf = vec![0u8; frame_bytes_cap];
    let mut reader = PrefixedReader {
        prefix: &prevbuf[body_start_in_prev..],
        pos: 0,
        inner: input,
    };

    let mut data_i32 = vec![0i32; FRAME_SIZE * num_chan_usize];
    let buf_chans = num_chan_usize << usize::from(is_float);
    let mut buffer = vec![vec![0i32; FRAME_SIZE]; buf_chans];

    loop {
        let bytes_read = read_up_to(&mut reader, &mut frame_buf)?;
        if bytes_read == 0 {
            break;
        }

        let frame_len = bytes_read / sample_stride;
        let rest_len = bytes_read % sample_stride;

        output.write_all(&(bytes_read as u32).to_le_bytes())?;

        if frame_len == 0 {
            if raw_data == 0 {
                output.write_all(&0u32.to_le_bytes())?;
            }
            output.write_all(&frame_buf[..bytes_read])?;
            continue;
        }

        let elems = frame_len * num_chan_usize;
        match byte_size {
            1 => {
                for i in 0..elems {
                    data_i32[i] = (frame_buf[i] as i32) - 0x80;
                }
            }
            2 => {
                for i in 0..elems {
                    let off = i * 2;
                    data_i32[i] =
                        i16::from_le_bytes([frame_buf[off], frame_buf[off + 1]]) as i32;
                }
            }
            3 => {
                for i in 0..elems {
                    let off = i * 3;
                    let raw = (frame_buf[off] as u32)
                        | ((frame_buf[off + 1] as u32) << 8)
                        | ((frame_buf[off + 2] as u32) << 16);
                    data_i32[i] = ((raw as i32) << 8) >> 8;
                }
            }
            4 => {
                for i in 0..elems {
                    let off = i * 4;
                    data_i32[i] =
                        i32::from_le_bytes(frame_buf[off..off + 4].try_into().unwrap());
                }
            }
            _ => unreachable!(),
        }

        if is_float {
            split_float(&data_i32[..elems], frame_len, num_chan_usize, &mut buffer);
        } else {
            split_int(&data_i32[..elems], frame_len, num_chan_usize, &mut buffer);
        }

        if raw_data != 0 {
            for ch in 0..buf_chans {
                filters_compress(&mut buffer[ch][..frame_len], level as usize, byte_size);
                for &val in &buffer[ch][..frame_len] {
                    output.write_all(&val.to_le_bytes())?;
                }
            }
            if rest_len > 0 {
                output.write_all(&frame_buf[frame_len * sample_stride..bytes_read])?;
            }
        } else {
            let mut bw = BitWriter::new(bytes_read);
            for ch in 0..buf_chans {
                filters_compress(&mut buffer[ch][..frame_len], level as usize, byte_size);
                if !bw.overflow {
                    encode_frame(&mut bw, &buffer[ch][..frame_len]);
                }
            }
            let bit_array_size = if bw.overflow { usize::MAX } else { bw.byte_len() };
            if bit_array_size >= bytes_read {
                output.write_all(&0u32.to_le_bytes())?;
                output.write_all(&frame_buf[..bytes_read])?;
            } else {
                output.write_all(&(bit_array_size as u32).to_le_bytes())?;
                let bit_bytes = bw.into_bytes();
                output.write_all(&bit_bytes)?;
                if rest_len > 0 {
                    output.write_all(&frame_buf[frame_len * sample_stride..bytes_read])?;
                }
            }
        }
    }

    Ok(())
}

/// Streaming FreeArc `tta` decompressor.
pub fn decompress_tta_native_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> Result<()> {
    let mut header = [0u8; 4];
    if !read_exact_or_eof(input, &mut header)? {
        bail!("TTA stream truncated (missing 4-byte header)");
    }

    let level = header[0] as usize;
    let is_float = (header[1] % 2) as usize;
    let raw_data = (header[1] / 2) as usize;
    let num_chan = header[2] as usize;
    let word_size = header[3] as usize;
    let byte_size = (word_size + 7) / 8;

    if level > 3
        || raw_data > 1
        || (is_float != 0 && byte_size != 4)
        || (is_float == 0 && byte_size >= 4)
    {
        bail!(
            "Unsupported TTA header: level={level}, is_float={is_float}, raw={raw_data}, chan={num_chan}, bits={word_size}"
        );
    }

    if level == 0 {
        std::io::copy(input, output)?;
        return Ok(());
    }

    if num_chan == 0 || byte_size == 0 {
        bail!("Invalid TTA channel/word layout: chan={num_chan}, word_size={word_size}");
    }

    let mut off_buf = [0u8; 4];
    if !read_exact_or_eof(input, &mut off_buf)? {
        bail!("TTA stream truncated (missing offset)");
    }
    let offset = u32::from_le_bytes(off_buf) as usize;
    if offset > 0 {
        let mut hdr_data = vec![0u8; offset.min(65536)];
        let mut remaining = offset;
        while remaining > 0 {
            let chunk = remaining.min(hdr_data.len());
            input.read_exact(&mut hdr_data[..chunk])?;
            output.write_all(&hdr_data[..chunk])?;
            remaining -= chunk;
        }
    }

    let sample_stride = num_chan * byte_size;
    let buf_chans = num_chan << is_float;
    let max_frame_bytes = FRAME_SIZE
        .checked_mul(sample_stride)
        .unwrap_or(usize::MAX)
        .min(64 * 1024 * 1024);
    const MAX_TTA_BIT_ARRAY_SIZE: usize = 64 * 1024 * 1024;
    let mut size_buf = [0u8; 4];

    while read_exact_or_eof(input, &mut size_buf)? {
        let bytes_read = u32::from_le_bytes(size_buf) as usize;
        if bytes_read > max_frame_bytes {
            bail!("Invalid TTA block uncompressed size: {bytes_read} (max {max_frame_bytes})");
        }
        let frame_len = bytes_read / sample_stride;
        if frame_len > FRAME_SIZE {
            bail!("Invalid TTA frame sample count: {frame_len}");
        }
        let rest_len = bytes_read % sample_stride;

        let mut bit_reader = if raw_data == 0 {
            let mut bas_buf = [0u8; 4];
            if !read_exact_or_eof(input, &mut bas_buf)? {
                bail!("TTA compressed block size truncated");
            }
            let bit_array_size = u32::from_le_bytes(bas_buf) as usize;
            if bit_array_size > MAX_TTA_BIT_ARRAY_SIZE {
                bail!("Invalid TTA bit array size: {bit_array_size}");
            }
            if bit_array_size == 0 {
                let mut stored = vec![0u8; bytes_read.min(65536)];
                let mut rem = bytes_read;
                while rem > 0 {
                    let chunk = rem.min(stored.len());
                    input.read_exact(&mut stored[..chunk])?;
                    output.write_all(&stored[..chunk])?;
                    rem -= chunk;
                }
                continue;
            }
            let mut payload = vec![0u8; bit_array_size];
            input.read_exact(&mut payload)?;
            Some(BitReader::new(&payload))
        } else {
            None
        };

        let mut buffer = vec![vec![0i32; frame_len]; buf_chans];
        for ch in 0..buf_chans {
            if raw_data != 0 {
                let mut raw_buf = [0u8; 4];
                for s in 0..frame_len {
                    input.read_exact(&mut raw_buf)?;
                    buffer[ch][s] = i32::from_le_bytes(raw_buf);
                }
            } else {
                decode_frame(bit_reader.as_mut().unwrap(), &mut buffer[ch]);
            }
            filters_decompress(&mut buffer[ch], level, byte_size);
        }

        if is_float != 0 {
            combine_float(frame_len, num_chan, &mut buffer);
        } else {
            combine_int(frame_len, num_chan, &mut buffer);
        }

        let mut out_chunk = Vec::with_capacity(frame_len * sample_stride + rest_len);
        match byte_size {
            1 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        out_chunk.push((buffer[ch][s].wrapping_add(0x80)) as u8);
                    }
                }
            }
            2 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        out_chunk.extend_from_slice(&(buffer[ch][s] as i16).to_le_bytes());
                    }
                }
            }
            3 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        let b = buffer[ch][s].to_le_bytes();
                        out_chunk.extend_from_slice(&b[..3]);
                    }
                }
            }
            4 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        out_chunk.extend_from_slice(&buffer[ch][s].to_le_bytes());
                    }
                }
            }
            _ => unreachable!(),
        }

        if rest_len > 0 {
            let off = out_chunk.len();
            out_chunk.resize(off + rest_len, 0);
            input.read_exact(&mut out_chunk[off..])?;
        }
        output.write_all(&out_chunk)?;
    }

    Ok(())
}

/// Decompress a FreeArc `tta` block stream from an in-memory slice.
pub fn decompress_tta_native(data: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    let cap = expected_size
        .unwrap_or_else(|| data.len().saturating_mul(2))
        .min(64 * 1024 * 1024);
    let mut output = Vec::with_capacity(cap);
    let mut cursor = Cursor::new(data);
    decompress_tta_native_stream(&mut cursor, &mut output)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_wav(num_chan: u16, bits: u16, is_float: bool, samples: &[u8]) -> Vec<u8> {
        let fmt: u16 = if is_float { 3 } else { 1 };
        let block_align = num_chan * (bits / 8);
        let byte_rate = 44100u32 * block_align as u32;
        let data_size = samples.len() as u32;
        let chunk_size = 36 + data_size;

        let mut wav = Vec::with_capacity(44 + samples.len());
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&chunk_size.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&fmt.to_le_bytes());
        wav.extend_from_slice(&num_chan.to_le_bytes());
        wav.extend_from_slice(&44100u32.to_le_bytes());
        wav.extend_from_slice(&byte_rate.to_le_bytes());
        wav.extend_from_slice(&block_align.to_le_bytes());
        wav.extend_from_slice(&bits.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_size.to_le_bytes());
        wav.extend_from_slice(samples);
        wav
    }

    #[test]
    fn tta_roundtrips_pcm_8_16_24_and_wav_autodetect() {
        // 16-bit stereo sine-like wave inside WAV
        let mut pcm16 = Vec::new();
        for i in 0..2000 {
            let l = ((i as f64 * 0.05).sin() * 12000.0) as i16;
            let r = ((i as f64 * 0.05).cos() * 12000.0) as i16;
            pcm16.extend_from_slice(&l.to_le_bytes());
            pcm16.extend_from_slice(&r.to_le_bytes());
        }
        // Add trailing partial sample to test rest_len
        pcm16.push(0x42);

        let wav = make_wav(2, 16, false, &pcm16);
        for level in 1..=3 {
            let mut compressed = Vec::new();
            compress_tta_native(
                &mut Cursor::new(&wav),
                &mut compressed,
                &TtaOptions {
                    level,
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(compressed.len() < wav.len());
            let decoded = decompress_tta_native(&compressed, Some(wav.len())).unwrap();
            assert_eq!(decoded, wav);
        }

        // 8-bit mono explicit
        let pcm8: Vec<u8> = (0..1500).map(|i| (128 + ((i * 3) % 40) - 20) as u8).collect();
        let mut c8 = Vec::new();
        compress_tta_native(
            &mut Cursor::new(&pcm8),
            &mut c8,
            &TtaOptions {
                num_chan: 1,
                word_size: 8,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(decompress_tta_native(&c8, Some(pcm8.len())).unwrap(), pcm8);

        // 24-bit stereo explicit
        let mut pcm24 = Vec::new();
        for i in 0..1000i32 {
            let v1 = (i * 512) & 0x00FF_FFFF;
            let v2 = ((1000 - i) * 512) & 0x00FF_FFFF;
            pcm24.extend_from_slice(&v1.to_le_bytes()[..3]);
            pcm24.extend_from_slice(&v2.to_le_bytes()[..3]);
        }
        let mut c24 = Vec::new();
        compress_tta_native(
            &mut Cursor::new(&pcm24),
            &mut c24,
            &TtaOptions {
                num_chan: 2,
                word_size: 24,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(decompress_tta_native(&c24, Some(pcm24.len())).unwrap(), pcm24);
    }

    #[test]
    fn tta_roundtrips_float_wav_and_raw_mode_and_stored() {
        let mut flt = Vec::new();
        for i in 0..1000 {
            let l = ((i as f32) * 0.02).sin();
            let r = ((i as f32) * 0.02).cos();
            flt.extend_from_slice(&l.to_le_bytes());
            flt.extend_from_slice(&r.to_le_bytes());
        }
        // Include special IEEE754 patterns: +0.0, -0.0, 1.0, -1.25
        flt.extend_from_slice(&0.0f32.to_le_bytes());
        flt.extend_from_slice(&(-0.0f32).to_le_bytes());
        flt.extend_from_slice(&1.0f32.to_le_bytes());
        flt.extend_from_slice(&(-1.25f32).to_le_bytes());

        let wav = make_wav(2, 32, true, &flt);
        let mut compressed = Vec::new();
        compress_tta_native(&mut Cursor::new(&wav), &mut compressed, &TtaOptions::default())
            .unwrap();
        assert!(compressed.len() < wav.len());
        assert_eq!(decompress_tta_native(&compressed, Some(wav.len())).unwrap(), wav);

        // raw_data = 1
        let mut raw_comp = Vec::new();
        compress_tta_native(
            &mut Cursor::new(&wav),
            &mut raw_comp,
            &TtaOptions {
                raw_data: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(decompress_tta_native(&raw_comp, Some(wav.len())).unwrap(), wav);

        // Incompressible random data -> stored fallback
        let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut noise = vec![0u8; 2048];
        for b in &mut noise {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 24) as u8;
        }
        let mut c_noise = Vec::new();
        compress_tta_native(
            &mut Cursor::new(&noise),
            &mut c_noise,
            &TtaOptions::default(),
        )
        .unwrap();
        assert_eq!(decompress_tta_native(&c_noise, Some(noise.len())).unwrap(), noise);

        // Empty input
        let mut c_empty = Vec::new();
        compress_tta_native(&mut Cursor::new(&[]), &mut c_empty, &TtaOptions::default()).unwrap();
        assert_eq!(decompress_tta_native(&c_empty, Some(0)).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn corrupt_tta_frame_headers_return_err_without_oom() {
        // 4-byte header: level=3, int, 2 chan, 16-bit; offset=0; bogus huge bytes_read
        let mut bad_bytes_read = vec![3, 0, 2, 16];
        bad_bytes_read.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
        bad_bytes_read.extend_from_slice(&(100u32 * 1024 * 1024).to_le_bytes()); // > max_frame_bytes
        bad_bytes_read.extend_from_slice(&0u32.to_le_bytes());
        assert!(decompress_tta_native(&bad_bytes_read, None).is_err());

        // Valid bytes_read, bogus huge bit_array_size (256 MiB)
        let mut bad_bit_array = vec![3, 0, 2, 16];
        bad_bit_array.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
        bad_bit_array.extend_from_slice(&1024u32.to_le_bytes()); // bytes_read = 1024
        bad_bit_array.extend_from_slice(&(256u32 * 1024 * 1024).to_le_bytes()); // bit_array_size = 256 MiB
        assert!(decompress_tta_native(&bad_bit_array, None).is_err());
    }
}

use std::io::{Read, Write};

use crate::codec::tornado::decode::{IMPOSSIBLE_DIST, IMPOSSIBLE_LEN};
use crate::codec::tornado::huffman::{
    CODES, DC_BASE, DC_EXTRA, LC2_BASE, LC2_EXTRA, LEN_CODES, REPCHAR, REPDIST_CODES,
};
use crate::error::{ArcError, Result};

const RANGE_BITS: u32 = 14;
const RANGE: u32 = 1 << RANGE_BITS;
const INDEXES: usize = 2048;

/// Shindler's range coder decoder (mirrors `TRangeDecoder` in `EntropyCoder.cpp`).
struct TRangeDecoder<R: Read> {
    reader: R,
    range: u32,
    buffer: u32,
}

impl<R: Read> TRangeDecoder<R> {
    fn new(mut reader: R) -> Result<Self> {
        let mut buffer = 0u32;
        for _ in 0..5 {
            buffer = buffer.wrapping_shl(8) | read_byte(&mut reader)? as u32;
        }
        Ok(Self {
            reader,
            range: 0xFFFF_FFFF,
            buffer,
        })
    }

    fn get_count(&mut self, bits: u32) -> Result<u32> {
        self.range >>= bits;
        if self.range == 0 {
            return Err(ArcError::Codec {
                codec: "tornado",
                message: "range coder: range underflow".to_string(),
            });
        }
        let count = self.buffer / self.range;
        if count >= (1 << bits) {
            return Err(ArcError::Codec {
                codec: "tornado",
                message: format!("range coder data error: count {count} >= 1<<{bits}"),
            });
        }
        Ok(count)
    }

    fn update(&mut self, cum: u32, cnt: u32) -> Result<()> {
        self.buffer = self.buffer.wrapping_sub(cum.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(cnt);
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.buffer = self.buffer.wrapping_shl(8) | read_byte(&mut self.reader)? as u32;
        }
        Ok(())
    }
}

fn read_byte<R: Read>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|e| ArcError::Codec {
        codec: "tornado",
        message: e.to_string(),
    })?;
    Ok(b[0])
}

/// Semi-adaptive frequency counter (mirrors `TCounter<Decoder>` in
/// `EntropyCoder.cpp`).
struct TCounter {
    n: usize,
    remainder: u32,
    cnt: Vec<u32>,
    cum: Vec<u32>,
    livecnt: Vec<u32>,
    index: Vec<usize>,
}

impl TCounter {
    fn new(n: usize) -> Self {
        let base = RANGE / n as u32;
        let extra = (RANGE % n as u32) as usize;
        let mut c = Self {
            n,
            remainder: 0,
            cnt: vec![0u32; n],
            cum: vec![0u32; n],
            livecnt: (0..n)
                .map(|s| base + if s < extra { 1 } else { 0 })
                .collect(),
            index: vec![0usize; INDEXES],
        };
        c.rescale();
        c
    }

    fn inc(&mut self, s: usize) {
        self.livecnt[s] += 1;
        self.remainder -= 1;
        if self.remainder == 0 {
            self.rescale();
        }
    }

    fn rescale(&mut self) {
        let mut total = 0u32;
        self.remainder = RANGE;
        let mut ind = 0usize;
        let step = RANGE / INDEXES as u32;
        for s in 0..self.n {
            self.cnt[s] = self.livecnt[s];
            self.cum[s] = total;
            total += self.cnt[s];

            let lc = self.livecnt[s];
            self.livecnt[s] -= if lc > 1 && lc < 6 { 1 } else { lc / 6 };
            self.remainder -= self.livecnt[s];

            while ind < INDEXES && self.cum[s] + self.cnt[s] - 1 >= step * ind as u32 {
                self.index[ind] = s;
                ind += 1;
            }
        }
    }

    fn decode(&self, count: u32) -> usize {
        let step = RANGE / INDEXES as u32;
        let mut s = self.index[(count / step) as usize];
        while self.cum[s] + self.cnt[s] - 1 < count {
            s += 1;
        }
        s
    }
}

/// Semi-adaptive arithmetic coder decoder (mirrors `ArithDecoder<EOB_CODE>` in
/// `EntropyCoder.cpp`).
pub struct ArithDecoder<R: Read> {
    rd: TRangeDecoder<R>,
    c: TCounter,
}

impl<R: Read> ArithDecoder<R> {
    pub fn new(reader: R) -> Result<Self> {
        let n = crate::codec::tornado::huffman::CODES;
        Ok(Self {
            rd: TRangeDecoder::new(reader)?,
            c: TCounter::new(n),
        })
    }

    pub fn decode(&mut self) -> Result<u32> {
        let count = self.rd.get_count(RANGE_BITS)?;
        let x = self.c.decode(count);
        self.rd.update(self.c.cum[x], self.c.cnt[x])?;
        self.c.inc(x);
        Ok(x as u32)
    }

    pub fn getbits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n <= 24 {
            let x = self.rd.get_count(n)?;
            self.rd.update(x, 1)?;
            Ok(x)
        } else {
            let x1 = self.rd.get_count(15)?;
            self.rd.update(x1, 1)?;
            let x2 = self.rd.get_count(n - 15)?;
            self.rd.update(x2, 1)?;
            Ok((x2 << 15) | x1)
        }
    }
}

/// `LZ77_Decoder<ArithDecoder<EOB_CODE>>` (mirrors `LZ77_Decoder` in
/// `LZ77_Coder.cpp` with `ArithDecoder` as the entropy backend).
pub struct Lz77ArithDecoder<R: Read> {
    dec: ArithDecoder<R>,
    prevdists: [u32; 128],
    prevdist_pos: usize,
    x: u32,
}

impl<R: Read> Lz77ArithDecoder<R> {
    pub fn new(reader: R) -> Result<Self> {
        Ok(Self {
            dec: ArithDecoder::new(reader)?,
            prevdists: [0u32; 128],
            prevdist_pos: REPDIST_CODES,
            x: 0,
        })
    }

    pub fn is_literal(&mut self) -> Result<bool> {
        self.x = self.dec.decode()?;
        Ok(self.x < 256)
    }

    pub fn getchar(&self) -> u8 {
        self.x as u8
    }

    pub fn getlen(&mut self, minlen: u32) -> Result<u32> {
        if self.x as usize == REPCHAR {
            return Ok(1);
        }
        let lcode = (self.x - 256) as usize % LEN_CODES;
        let lbits = LC2_EXTRA[lcode];
        let lbase = LC2_BASE[lcode];
        let extra = self.dec.getbits(lbits)?;
        let len = lbase + extra;
        let decoded = if len > 100 {
            if len <= 104 {
                len - 100 + IMPOSSIBLE_LEN
            } else {
                len - 4 + minlen
            }
        } else {
            len + minlen
        };
        Ok(decoded)
    }

    pub fn getdist(&mut self) -> Result<u32> {
        if self.x as usize == REPCHAR {
            return Ok(self.prevdist_last());
        }
        let dcode_raw = (self.x - 256) as usize / LEN_CODES;
        if dcode_raw < REPDIST_CODES {
            let n = dcode_raw + 1;
            let dist = self.prevdist_nth(n);
            self.prevdist_promote(n);
            return Ok(dist);
        }
        let dcode = dcode_raw - REPDIST_CODES;
        let dbits = DC_EXTRA[dcode];
        let dbase = DC_BASE[dcode];
        let extra = self.dec.getbits(dbits)?;
        let dist = dbase + extra + 1;
        self.prevdist_push(dist);
        Ok(dist)
    }

    fn prevdist_last(&self) -> u32 {
        self.prevdists[self.prevdist_pos - 1]
    }

    fn prevdist_nth(&self, n: usize) -> u32 {
        self.prevdists[self.prevdist_pos - n]
    }

    fn prevdist_promote(&mut self, n: usize) {
        let idx = self.prevdist_pos - n;
        let dist = self.prevdists[idx];
        for i in idx..self.prevdist_pos - 1 {
            self.prevdists[i] = self.prevdists[i + 1];
        }
        self.prevdists[self.prevdist_pos - 1] = dist;
    }

    fn prevdist_push(&mut self, dist: u32) {
        if self.prevdist_pos == self.prevdists.len() {
            let keep = REPDIST_CODES - 1;
            let src = self.prevdist_pos - keep;
            for i in 0..keep {
                self.prevdists[i] = self.prevdists[src + i];
            }
            self.prevdist_pos = keep;
        }
        self.prevdists[self.prevdist_pos] = dist;
        self.prevdist_pos += 1;
    }
}

fn write_byte<W: Write>(w: &mut W, b: u8) -> Result<()> {
    w.write_all(&[b]).map_err(|e| ArcError::Codec {
        codec: "tornado",
        message: e.to_string(),
    })
}

/// Shindler's range coder encoder (mirrors `TRangeCoder` in `EntropyCoder.cpp`).
pub(super) struct TRangeEncoder<W: Write> {
    writer: W,
    low: u64,
    range: u32,
    buffer: u32,
    help: u32,
}

impl<W: Write> TRangeEncoder<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            low: 0,
            range: 0xFFFF_FFFF,
            buffer: 0,
            help: 0,
        }
    }

    fn shift_low(&mut self) -> Result<()> {
        let low32 = self.low as u32;
        if (low32 ^ 0xFF00_0000) >= (1 << 24) {
            let carry = (self.low >> 32) as u32;
            write_byte(&mut self.writer, (self.buffer.wrapping_add(carry)) as u8)?;
            let fill = carry.wrapping_add(255) as u8;
            for _ in 0..self.help {
                write_byte(&mut self.writer, fill)?;
            }
            self.help = 0;
            self.buffer = low32 >> 24;
        } else {
            self.help += 1;
        }
        self.low = low32.wrapping_shl(8) as u64;
        Ok(())
    }

    pub fn encode(&mut self, cum: u32, cnt: u32, bits: u32) -> Result<()> {
        self.range >>= bits;
        self.low += (cum as u64) * (self.range as u64);
        self.range = self.range.wrapping_mul(cnt);
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.shift_low()?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        for _ in 0..5 {
            self.shift_low()?;
        }
        Ok(self.writer)
    }
}

struct TCounterEncoder {
    n: usize,
    remainder: u32,
    cnt: Vec<u32>,
    cum: Vec<u32>,
    livecnt: Vec<u32>,
}

impl TCounterEncoder {
    fn new(n: usize) -> Self {
        let base = RANGE / n as u32;
        let extra = (RANGE % n as u32) as usize;
        let mut c = Self {
            n,
            remainder: 0,
            cnt: vec![0u32; n],
            cum: vec![0u32; n],
            livecnt: (0..n)
                .map(|s| base + if s < extra { 1 } else { 0 })
                .collect(),
        };
        c.rescale();
        c
    }

    fn rescale(&mut self) {
        let mut total = 0u32;
        self.remainder = RANGE;
        for s in 0..self.n {
            self.cnt[s] = self.livecnt[s];
            self.cum[s] = total;
            total += self.cnt[s];
            let lc = self.livecnt[s];
            self.livecnt[s] -= if lc > 1 && lc < 6 { 1 } else { lc / 6 };
            self.remainder -= self.livecnt[s];
        }
    }

    fn inc(&mut self, s: usize) {
        self.livecnt[s] += 1;
        self.remainder -= 1;
        if self.remainder == 0 {
            self.rescale();
        }
    }
}

pub(super) struct ArithEncoder<W: Write> {
    enc: TRangeEncoder<W>,
    c: TCounterEncoder,
}

impl<W: Write> ArithEncoder<W> {
    pub fn new(writer: W, n: usize) -> Self {
        Self {
            enc: TRangeEncoder::new(writer),
            c: TCounterEncoder::new(n),
        }
    }

    pub fn encode_symbol(&mut self, x: usize) -> Result<()> {
        self.enc.encode(self.c.cum[x], self.c.cnt[x], RANGE_BITS)?;
        self.c.inc(x);
        Ok(())
    }

    pub fn putbits(&mut self, n: u32, val: u32) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if n <= 24 {
            let masked = val & ((1u32 << n).wrapping_sub(1));
            self.enc.encode(masked, 1, n)
        } else {
            let lo = val & 0x7FFF;
            self.enc.encode(lo, 1, 15)?;
            let hi_bits = n - 15;
            let hi_mask = (1u32 << hi_bits).wrapping_sub(1);
            let hi = (val >> 15) & hi_mask;
            self.enc.encode(hi, 1, hi_bits)
        }
    }

    pub fn finish(self) -> Result<W> {
        self.enc.finish()
    }
}

fn arith_vle_code(value: u32, base: &[u32], extra: &[u32]) -> Option<(usize, u32)> {
    for (c, (&b, &bits)) in base.iter().zip(extra.iter()).enumerate() {
        let span = if bits >= 32 {
            u32::MAX
        } else {
            (1u32 << bits).wrapping_sub(1)
        };
        if value >= b && value <= b.saturating_add(span) {
            return Some((c, value - b));
        }
    }
    None
}

/// Mirrors `LZ77_Coder<ArithCoder<CODES>>` from `LZ77_Coder.cpp`.
/// Supports REPCHAR and repdist optimisations: matches at recently-used
/// distances use compact repdist codes; same-byte literals at the previous
/// distance use the single REPCHAR symbol.
pub struct Lz77ArithEncoder<W: Write> {
    enc: ArithEncoder<W>,
    prevdists: [u32; 128],
    prevdist_pos: usize,
}

impl<W: Write> Lz77ArithEncoder<W> {
    pub fn new(writer: W) -> Self {
        Self {
            enc: ArithEncoder::new(writer, CODES),
            prevdists: [0u32; 128],
            prevdist_pos: REPDIST_CODES,
        }
    }

    pub fn prevdist_last(&self) -> u32 {
        self.prevdists[self.prevdist_pos - 1]
    }

    fn prevdist_nth(&self, n: usize) -> u32 {
        self.prevdists[self.prevdist_pos - n]
    }

    fn prevdist_push(&mut self, dist: u32) {
        if self.prevdist_pos == self.prevdists.len() {
            let keep = REPDIST_CODES - 1;
            let src = self.prevdist_pos - keep;
            for i in 0..keep {
                self.prevdists[i] = self.prevdists[src + i];
            }
            self.prevdist_pos = keep;
        }
        self.prevdists[self.prevdist_pos] = dist;
        self.prevdist_pos += 1;
    }

    fn prevdist_promote(&mut self, n: usize) {
        let idx = self.prevdist_pos - n;
        let dist = self.prevdists[idx];
        for i in idx..self.prevdist_pos - 1 {
            self.prevdists[i] = self.prevdists[i + 1];
        }
        self.prevdists[self.prevdist_pos - 1] = dist;
    }

    fn find_repdist(&self, dist: u32) -> Option<usize> {
        for n in 1..=REPDIST_CODES {
            if self.prevdist_nth(n) == dist {
                return Some(n);
            }
        }
        None
    }

    pub fn encode_repchar(&mut self) -> Result<()> {
        self.enc.encode_symbol(REPCHAR)
    }

    pub fn encode_literal(&mut self, b: u8) -> Result<()> {
        self.enc.encode_symbol(b as usize)
    }

    pub fn encode_match(&mut self, len: usize, dist: usize, minlen: u32) -> Result<()> {
        let mut raw_len = (len as u32).wrapping_sub(minlen);
        if raw_len > 100 && raw_len <= IMPOSSIBLE_LEN {
            raw_len = raw_len.wrapping_add(4);
        }

        let (lcode, len_extra) =
            arith_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("arith encoder: length {len} exceeds LC2 range"),
            })?;

        if let Some(n) = self.find_repdist(dist as u32) {
            let symbol = 256 + (n - 1) * LEN_CODES + lcode;
            self.enc.encode_symbol(symbol)?;
            self.enc.putbits(LC2_EXTRA[lcode], len_extra)?;
            self.prevdist_promote(n);
        } else {
            let dist_0 = dist as u32 - 1;
            let (dcode, dist_extra) =
                arith_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                    codec: "tornado",
                    message: format!("arith encoder: distance {dist} exceeds DC range"),
                })?;
            let dcode_raw = dcode + REPDIST_CODES;
            let symbol = 256 + dcode_raw * LEN_CODES + lcode;
            self.enc.encode_symbol(symbol)?;
            self.enc.putbits(LC2_EXTRA[lcode], len_extra)?;
            self.enc.putbits(DC_EXTRA[dcode], dist_extra)?;
            self.prevdist_push(dist as u32);
        }
        Ok(())
    }

    pub fn encode_eof(&mut self, minlen: u32) -> Result<()> {
        self.encode_match_raw(IMPOSSIBLE_LEN, IMPOSSIBLE_DIST, minlen)
    }

    fn encode_match_raw(&mut self, len: u32, dist: u32, minlen: u32) -> Result<()> {
        let mut raw_len = len.wrapping_sub(minlen);
        if raw_len > 100 && raw_len <= IMPOSSIBLE_LEN {
            raw_len = raw_len.wrapping_add(4);
        }
        let dist_0 = dist - 1;
        let (lcode, len_extra) =
            arith_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("arith encoder: eof/raw length out of range"),
            })?;
        let (dcode, dist_extra) =
            arith_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("arith encoder: eof/raw distance out of range"),
            })?;
        let dcode_full = dcode + REPDIST_CODES;
        let symbol = 256 + dcode_full * LEN_CODES + lcode;
        self.enc.encode_symbol(symbol)?;
        self.enc.putbits(LC2_EXTRA[lcode], len_extra)?;
        self.enc.putbits(DC_EXTRA[dcode], dist_extra)?;
        Ok(())
    }

    pub fn encode_table(&mut self, type_n: usize, items: usize) -> Result<()> {
        let raw_len = 100 + type_n as u32;
        let dist_0 = items as u32 - 1;

        let (lcode, len_extra) =
            arith_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("arith encoder: table type {type_n} out of LC2 range"),
            })?;
        let (dcode, dist_extra) =
            arith_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("arith encoder: table items {items} out of DC range"),
            })?;

        let dcode_raw = dcode + REPDIST_CODES;
        let symbol = 256 + dcode_raw * LEN_CODES + lcode;
        self.enc.encode_symbol(symbol)?;
        self.enc.putbits(LC2_EXTRA[lcode], len_extra)?;
        self.enc.putbits(DC_EXTRA[dcode], dist_extra)?;
        Ok(())
    }

    pub fn finish(self) -> Result<W> {
        self.enc.finish()
    }
}

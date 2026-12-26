use std::io::{Read, Write};

use crate::error::{ArcError, Result};

// ── Constants mirroring LZ77_Coder.cpp / EntropyCoder.cpp ─────────────────────

pub const LEN_CODES: usize = 16;
pub const DIST_CODES: usize = 36;
pub const REPDIST_CODES: usize = 4;
pub const EOB_CODE: usize = 256 + LEN_CODES * DIST_CODES;
pub const REPCHAR: usize = EOB_CODE + 1;
pub const CODES: usize = EOB_CODE + 10;

pub const LC2_EXTRA: [u32; LEN_CODES] = [0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 8, 30];
pub const LC2_BASE: [u32; LEN_CODES] = [0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 15, 19, 27, 35, 51, 307];

pub const DC_EXTRA: [u32; 32] = [
    4, 4, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 17,
    18, 19, 21, 23, 30,
];
pub const DC_BASE: [u32; 32] = [
    0, 16, 32, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131_072, 196_608, 327_680, 589_824, 1_114_112,
    3_211_264, 11_599_872,
];

const MAXHUF: usize = 2048;
const FAST_BITS: u32 = 11;
const HUFBLOCK: usize = 5000;
const HUFBLOCK_INIT: usize = HUFBLOCK / 4;

/// A semi-adaptive Huffman tree (mirrors `HuffmanTree` in `EntropyCoder.cpp`).
pub struct HuffmanTree {
    n: usize,
    pub counter: Vec<u32>,
    pub bits: Vec<u8>,
    pub codes: Vec<u32>,
    pub maxbits: u32,
    maxbits_so_far: u32,
    fast_index: Vec<i32>,
    index: Vec<u16>,
}

impl HuffmanTree {
    pub fn new(n: usize) -> Self {
        assert!(n <= MAXHUF, "HuffmanTree: n={n} exceeds MAXHUF={MAXHUF}");
        let mut tree = Self {
            n,
            counter: vec![1; n],
            bits: vec![0; n],
            codes: vec![0; n],
            maxbits: 0,
            maxbits_so_far: 0,
            fast_index: vec![0; 1 << FAST_BITS],
            index: Vec::new(),
        };
        tree.build_tree(0);
        tree
    }

    pub fn inc(&mut self, s: usize) {
        self.counter[s] += 1;
    }

    #[inline]
    pub fn decode(&self, code: u32) -> u32 {
        let fast = self.fast_index[(code & ((1 << FAST_BITS) - 1)) as usize];
        if fast >= 0 {
            fast as u32
        } else {
            self.index[code as usize] as u32
        }
    }

    /// This mirrors `HuffmanTree::build_tree(rescale_mode)` in `EntropyCoder.cpp`.
    pub fn build_tree(&mut self, rescale_mode: u32) {
        let n = self.n;

        let mut sorted: Vec<u32> = (0..n as u32).collect();
        sorted.sort_by(|&a, &b| {
            let ca = self.counter[a as usize];
            let cb = self.counter[b as usize];
            ca.cmp(&cb).then(a.cmp(&b))
        });
        let b = n;

        let buf_size = 2 * MAXHUF + 8;
        let mut buf_cnt = vec![u32::MAX; buf_size];
        let mut buf_left = vec![0u16; buf_size];
        let mut buf_right = vec![0u16; buf_size];
        let mut buf_bits = vec![0u8; buf_size];
        let mut buf_code = vec![0u32; buf_size];

        for (i, &sym) in sorted.iter().enumerate() {
            buf_cnt[i] = self.counter[sym as usize];
            buf_left[i] = sym as u16;
        }

        let mut p1 = 0usize;
        let mut p2 = b + 2;
        let mut p3 = b + 2;

        if b <= 1 {
            if b == 1 {
                buf_bits[0] = 0;
                buf_code[0] = 0;
                self.maxbits = 0;
            }
        } else {
            while !(p1 == b && p3 - p2 == 1) {
                let (lchild, rchild, new_cnt) = if buf_cnt[p1 + 1] < buf_cnt[p2] {
                    let c = buf_cnt[p1].saturating_add(buf_cnt[p1 + 1]);
                    let l = p1;
                    let r = p1 + 1;
                    p1 += 2;
                    (l, r, c)
                } else if buf_cnt[p1] > buf_cnt[p2 + 1] {
                    let c = buf_cnt[p2].saturating_add(buf_cnt[p2 + 1]);
                    let l = p2;
                    let r = p2 + 1;
                    p2 += 2;
                    (l, r, c)
                } else {
                    let c = buf_cnt[p1].saturating_add(buf_cnt[p2]);
                    let l = p1;
                    let r = p2;
                    p1 += 1;
                    p2 += 1;
                    (l, r, c)
                };
                buf_cnt[p3] = new_cnt;
                buf_left[p3] = lchild as u16;
                buf_right[p3] = rchild as u16;
                p3 += 1;
            }

            let root = p2;
            buf_bits[root] = 0;
            buf_code[root] = 0;
            for i in (b + 2..=root).rev() {
                let l = buf_left[i] as usize;
                let r = buf_right[i] as usize;
                let parent_bits = buf_bits[i];
                let parent_code = buf_code[i];
                buf_bits[l] = parent_bits + 1;
                buf_code[l] = parent_code;
                buf_bits[r] = parent_bits + 1;
                buf_code[r] = parent_code | (1 << parent_bits);
            }

            self.maxbits = buf_bits[0] as u32;
        }

        if self.maxbits > self.maxbits_so_far {
            self.maxbits_so_far = self.maxbits;
            self.index.resize(1 << self.maxbits, 0);
        }

        for i in 0..b {
            let s = buf_left[i] as usize;
            let sbits = buf_bits[i] as u32;
            let scode = buf_code[i];
            self.bits[s] = sbits as u8;
            self.codes[s] = scode;

            if sbits <= FAST_BITS {
                let fill = 1u32 << (FAST_BITS - sbits);
                for j in 0..fill {
                    self.fast_index[(scode + (j << sbits)) as usize] = s as i32;
                }
            } else {
                self.fast_index[(scode & ((1 << FAST_BITS) - 1)) as usize] = -1;
                let fill = 1u32 << (self.maxbits - sbits);
                for j in 0..fill {
                    self.index[(scode + (j << sbits)) as usize] = s as u16;
                }
            }
        }

        let factor: u32 = match rescale_mode {
            0 => 2,
            1 => 3,
            2 => 4,
            3 => 6,
            4 => 8,
            5 => 10,
            6 => 12,
            _ => 16,
        };
        for s in 0..n {
            let c = self.counter[s];
            self.counter[s] = if c > 1 && c < factor {
                c - 1
            } else {
                c - c / factor
            };
        }
    }
}

/// Semi-adaptive Huffman decoder (mirrors `HuffmanDecoder<EOB_CODE>` from
/// `EntropyCoder.cpp`).
pub struct HuffmanDecoder<R: Read> {
    pub tree: HuffmanTree,
    pub reader: BitDecoder<R>,
}

impl<R: Read> HuffmanDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            tree: HuffmanTree::new(CODES),
            reader: BitDecoder::new(reader),
        }
    }

    /// Matches `HuffmanDecoder<EOB>::decode()` in `EntropyCoder.cpp`: the decoder
    /// never rebuilds on a symbol counter; it rebuilds exclusively when it decodes
    /// an explicit `EOB_CODE` token followed by a 3-bit `rescale_mode`.
    pub fn decode_sym(&mut self) -> Result<u32> {
        loop {
            let bits = self.reader.needbits(self.tree.maxbits)?;
            let x = self.tree.decode(bits);
            self.reader.dump(self.tree.bits[x as usize] as u32);

            if x as usize == EOB_CODE {
                let rm = self.reader.getbits(3)?;
                self.tree.build_tree(rm);
                continue;
            }

            self.tree.inc(x as usize);
            return Ok(x);
        }
    }

    pub fn getbits(&mut self, n: u32) -> Result<u32> {
        self.reader.getbits(n)
    }
}

/// LSB-first bit stream decoder (mirrors `InputBitStream` in `EntropyCoder.cpp`).
pub struct BitDecoder<R: Read> {
    pub reader: R,
    bitbuf: u64,
    bitcount: u32,
    eof_pads: u32,
}

impl<R: Read> BitDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            bitbuf: 0,
            bitcount: 0,
            eof_pads: 0,
        }
    }

    fn refill(&mut self) -> Result<()> {
        let mut b = [0u8; 4];
        let mut read = 0usize;
        while read < b.len() {
            match self.reader.read(&mut b[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(e) => {
                    return Err(ArcError::Codec {
                        codec: "tornado",
                        message: e.to_string(),
                    });
                }
            }
        }
        if read == 0 {
            self.eof_pads += 1;
            if self.eof_pads > 4 {
                return Err(ArcError::Codec {
                    codec: "tornado",
                    message: "unexpected end of bitstream".to_string(),
                });
            }
        }
        self.bitbuf |= (u32::from_le_bytes(b) as u64) << self.bitcount;
        self.bitcount += 32;
        Ok(())
    }

    pub fn getbits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bitcount <= 32 {
            self.refill()?;
        }
        let val = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.bitbuf >>= n;
        self.bitcount -= n;
        Ok(val)
    }

    pub fn dump(&mut self, n: u32) {
        self.bitbuf >>= n;
        self.bitcount = self.bitcount.saturating_sub(n);
    }

    pub fn needbits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bitcount <= 32 {
            self.refill()?;
        }
        Ok((self.bitbuf & ((1u64 << n) - 1)) as u32)
    }
}

/// Matches `LZ77_Decoder<HuffmanDecoder<EOB_CODE>>` in `LZ77_Coder.cpp`.
pub struct Lz77HuffDecoder<R: Read> {
    pub dec: HuffmanDecoder<R>,
    prevdists: [u32; 128],
    prevdist_pos: usize,
    x: u32,
}

impl<R: Read> Lz77HuffDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            dec: HuffmanDecoder::new(reader),
            prevdists: [0u32; 128],
            prevdist_pos: REPDIST_CODES,
            x: 0,
        }
    }

    pub fn is_literal(&mut self) -> Result<bool> {
        self.x = self.dec.decode_sym()?;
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
                len - 100 + super::decode::IMPOSSIBLE_LEN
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

        let dcode_raw = ((self.x - 256) as usize) / LEN_CODES;

        if dcode_raw < REPDIST_CODES {
            let n = dcode_raw + 1;
            let dist = self.prevdist_nth(n);
            self.prevdist_promote(n);
            return Ok(dist);
        }

        let dcode = dcode_raw - REPDIST_CODES;
        if dcode >= DC_EXTRA.len() {
            return Err(ArcError::Codec {
                codec: "tornado",
                message: format!(
                    "invalid Huffman match symbol {} (dcode {} >= {})",
                    self.x,
                    dcode,
                    DC_EXTRA.len()
                ),
            });
        }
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

use crate::codec::tornado::decode::{IMPOSSIBLE_DIST, IMPOSSIBLE_LEN};

struct HuffBitWriter<W: Write> {
    writer: W,
    bitbuf: u64,
    bitcount: u32,
}

impl<W: Write> HuffBitWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            bitbuf: 0,
            bitcount: 0,
        }
    }

    fn write_bits(&mut self, bits: u32, value: u32) -> Result<()> {
        if bits == 0 {
            return Ok(());
        }
        let mask = if bits == 32 {
            u32::MAX
        } else {
            (1u32 << bits) - 1
        };
        self.bitbuf |= ((value & mask) as u64) << self.bitcount;
        self.bitcount += bits;
        while self.bitcount >= 32 {
            let word = (self.bitbuf as u32).to_le_bytes();
            self.writer.write_all(&word).map_err(huff_io_err)?;
            self.bitbuf >>= 32;
            self.bitcount -= 32;
        }
        Ok(())
    }

    fn flush(mut self) -> Result<W> {
        if self.bitcount > 0 {
            let word = (self.bitbuf as u32).to_le_bytes();
            self.writer.write_all(&word).map_err(huff_io_err)?;
        }
        self.writer.write_all(&[0u8; 8]).map_err(huff_io_err)?;
        Ok(self.writer)
    }
}

fn huff_io_err(e: std::io::Error) -> ArcError {
    ArcError::Codec {
        codec: "tornado",
        message: e.to_string(),
    }
}

fn huff_vle_code(value: u32, base: &[u32], extra: &[u32]) -> Option<(usize, u32)> {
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

/// Mirrors `LZ77_Coder<HuffmanDecoder<EOB_CODE>>` from `LZ77_Coder.cpp`.
pub struct Lz77HuffEncoder<W: Write> {
    tree: HuffmanTree,
    writer: HuffBitWriter<W>,
    remainder: usize,
    prevdists: [u32; 128],
    prevdist_pos: usize,
}

impl<W: Write> Lz77HuffEncoder<W> {
    pub fn new(writer: W) -> Self {
        Self {
            tree: HuffmanTree::new(CODES),
            writer: HuffBitWriter::new(writer),
            remainder: HUFBLOCK_INIT,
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
        self.emit_sym(REPCHAR)
    }

    fn emit_sym(&mut self, sym: usize) -> Result<()> {
        self.remainder -= 1;
        if self.remainder == 0 {
            let rescale_mode = 3u32;
            let eob_bits = self.tree.bits[EOB_CODE] as u32;
            let eob_code = self.tree.codes[EOB_CODE];
            self.writer.write_bits(eob_bits, eob_code)?;
            self.writer.write_bits(3, rescale_mode)?;
            self.tree.build_tree(rescale_mode);
            self.remainder = HUFBLOCK;
        }

        self.tree.inc(sym);
        let bits = self.tree.bits[sym] as u32;
        let code = self.tree.codes[sym];
        self.writer.write_bits(bits, code)?;
        Ok(())
    }

    pub fn encode_literal(&mut self, b: u8) -> Result<()> {
        self.emit_sym(b as usize)
    }

    pub fn encode_match(&mut self, len: usize, dist: usize, minlen: u32) -> Result<()> {
        let mut raw_len = (len as u32).wrapping_sub(minlen);
        if raw_len > 100 && raw_len <= IMPOSSIBLE_LEN {
            raw_len = raw_len.wrapping_add(4);
        }

        let (lcode, len_extra) =
            huff_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("huff encoder: length {len} out of range"),
            })?;

        if let Some(n) = self.find_repdist(dist as u32) {
            let symbol = 256 + (n - 1) * LEN_CODES + lcode;
            self.emit_sym(symbol)?;
            self.writer.write_bits(LC2_EXTRA[lcode], len_extra)?;
            self.prevdist_promote(n);
        } else {
            let dist_0 = dist as u32 - 1;
            let (dcode, dist_extra) =
                huff_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                    codec: "tornado",
                    message: format!("huff encoder: distance {dist} out of range"),
                })?;
            let dcode_full = dcode + REPDIST_CODES;
            let symbol = 256 + dcode_full * LEN_CODES + lcode;
            self.emit_sym(symbol)?;
            self.writer.write_bits(LC2_EXTRA[lcode], len_extra)?;
            self.writer.write_bits(DC_EXTRA[dcode], dist_extra)?;
            self.prevdist_push(dist as u32);
        }
        Ok(())
    }

    pub fn encode_eof(&mut self, minlen: u32) -> Result<()> {
        self.encode_match_raw(IMPOSSIBLE_LEN, IMPOSSIBLE_DIST, minlen)
    }

    pub fn encode_table(&mut self, type_n: usize, items: usize) -> Result<()> {
        let raw_len = 100 + type_n as u32;
        let dist_0 = items as u32 - 1;

        let (lcode, len_extra) =
            huff_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("huff encoder: table type {type_n} out of LC2 range"),
            })?;
        let (dcode, dist_extra) =
            huff_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("huff encoder: table items {items} out of DC range"),
            })?;

        let dcode_full = dcode + REPDIST_CODES;
        let symbol = 256 + dcode_full * LEN_CODES + lcode;
        self.emit_sym(symbol)?;
        self.writer.write_bits(LC2_EXTRA[lcode], len_extra)?;
        self.writer.write_bits(DC_EXTRA[dcode], dist_extra)?;
        self.prevdist_push(items as u32);
        Ok(())
    }

    fn encode_match_raw(&mut self, len: u32, dist: u32, minlen: u32) -> Result<()> {
        let mut raw_len = len.wrapping_sub(minlen);
        if raw_len > 100 && raw_len <= IMPOSSIBLE_LEN {
            raw_len = raw_len.wrapping_add(4);
        }
        let dist_0 = dist - 1;
        let (lcode, len_extra) =
            huff_vle_code(raw_len, &LC2_BASE, &LC2_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("huff encoder: eof/raw length out of range"),
            })?;
        let (dcode, dist_extra) =
            huff_vle_code(dist_0, &DC_BASE, &DC_EXTRA).ok_or_else(|| ArcError::Codec {
                codec: "tornado",
                message: format!("huff encoder: eof/raw distance out of range"),
            })?;
        let dcode_full = dcode + REPDIST_CODES;
        let symbol = 256 + dcode_full * LEN_CODES + lcode;
        self.emit_sym(symbol)?;
        self.writer.write_bits(LC2_EXTRA[lcode], len_extra)?;
        self.writer.write_bits(DC_EXTRA[dcode], dist_extra)?;
        Ok(())
    }

    pub fn finish(self) -> Result<W> {
        self.writer.flush()
    }
}

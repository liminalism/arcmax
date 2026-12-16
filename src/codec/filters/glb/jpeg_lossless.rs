//! Pure-Rust, 100% bit-exact baseline JPEG (`SOF0`) Huffman <-> DCT band-plane transcoder.
//!
//! Baseline JPEGs interleave static Huffman-coded DC/AC symbols with unaligned
//! sign/magnitude extra bits, which prevents LZMA2/Zstd from exploiting strong
//! cross-block correlations across DCT frequency bands.
//!
//! This module strips the static Huffman layer into byte-aligned per-component
//! DC symbol streams, per-zigzag-position AC `(run, size)` planes, and an
//! isolated extra-bits tail, while recording exact restart/EOF padding bits.
//! On decode, the JPEG's own `DHT` tables are replayed to reconstruct the
//! **bit-for-bit identical** original JPEG bytes.
//!
//! Progressive (`SOF2`), arithmetic, multi-scan, or non-standard JPEGs return
//! `None` on encode and fall back cleanly to raw `REGION_IMAGE`.

use crate::codec::filters::glb::wire::{glb_err, read_slice, read_u8, read_varint, write_varint};
use crate::error::Result;

const JLO_MAGIC: &[u8; 4] = b"JLO1";

#[derive(Clone)]
struct HuffDecodeTable {
    /// Fast 16-bit lookup: `min_code[len]`, `max_code[len]`, `val_ptr[len]` (len 1..=16)
    min_code: [i32; 17],
    max_code: [i32; 17],
    val_ptr: [usize; 17],
    values: Vec<u8>,
}

#[derive(Clone)]
struct HuffEncodeTable {
    codes: [u16; 256],
    lens: [u8; 256],
}

impl HuffDecodeTable {
    fn from_dht(counts: &[u8; 16], values: &[u8]) -> Option<(Self, HuffEncodeTable)> {
        let mut min_code = [0i32; 17];
        let mut max_code = [-1i32; 17];
        let mut val_ptr = [0usize; 17];
        let mut enc_codes = [0u16; 256];
        let mut enc_lens = [0u8; 256];

        let mut code: u32 = 0;
        let mut idx = 0usize;
        for len in 1..=16usize {
            let count = counts[len - 1] as usize;
            if idx + count > values.len() {
                return None;
            }
            if count > 0 {
                val_ptr[len] = idx;
                min_code[len] = code as i32;
                for _ in 0..count {
                    if code >= (1u32 << len) {
                        return None;
                    }
                    let sym = values[idx];
                    enc_codes[sym as usize] = code as u16;
                    enc_lens[sym as usize] = len as u8;
                    code += 1;
                    idx += 1;
                }
                max_code[len] = (code as i32) - 1;
            }
            code <<= 1;
        }

        Some((
            Self {
                min_code,
                max_code,
                val_ptr,
                values: values.to_vec(),
            },
            HuffEncodeTable {
                codes: enc_codes,
                lens: enc_lens,
            },
        ))
    }
}

#[derive(Clone, Copy)]
struct FrameComp {
    id: u8,
    h_samp: u8,
    v_samp: u8,
}

#[derive(Clone, Copy)]
struct ScanComp {
    comp_idx: usize,
    dc_tab: usize,
    ac_tab: usize,
}

struct ParsedHeaders {
    width: u16,
    height: u16,
    comps: Vec<FrameComp>,
    scan_comps: Vec<ScanComp>,
    restart_interval: u16,
    dc_dec: [Option<HuffDecodeTable>; 4],
    ac_dec: [Option<HuffDecodeTable>; 4],
    dc_enc: [Option<HuffEncodeTable>; 4],
    ac_enc: [Option<HuffEncodeTable>; 4],
    scan_data_start: usize,
}

fn parse_baseline_headers(raw: &[u8]) -> Option<ParsedHeaders> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    let mut width = 0u16;
    let mut height = 0u16;
    let mut comps: Vec<FrameComp> = Vec::new();
    let mut saw_sof0 = false;
    let mut restart_interval = 0u16;
    let mut dc_dec: [Option<HuffDecodeTable>; 4] = [None, None, None, None];
    let mut ac_dec: [Option<HuffDecodeTable>; 4] = [None, None, None, None];
    let mut dc_enc: [Option<HuffEncodeTable>; 4] = [None, None, None, None];
    let mut ac_enc: [Option<HuffEncodeTable>; 4] = [None, None, None, None];

    while pos + 2 <= raw.len() {
        if raw[pos] != 0xFF {
            return None;
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            return None;
        }
        let marker = raw[pos];
        pos += 1;

        // Standalone markers with no payload
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            if marker == 0xD9 {
                return None; // EOI before SOS
            }
            continue;
        }

        if pos + 2 > raw.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw.len() {
            return None;
        }
        let seg = &raw[pos + 2..pos + seg_len];
        pos += seg_len;

        match marker {
            // Baseline DCT (SOF0) only
            0xC0 => {
                if saw_sof0 || seg.len() < 6 {
                    return None;
                }
                let precision = seg[0];
                if precision != 8 {
                    return None;
                }
                height = u16::from_be_bytes([seg[1], seg[2]]);
                width = u16::from_be_bytes([seg[3], seg[4]]);
                let ncomp = seg[5] as usize;
                if width == 0 || height == 0 || (ncomp != 1 && ncomp != 3) || seg.len() != 6 + ncomp * 3 {
                    return None;
                }
                for c in 0..ncomp {
                    let id = seg[6 + c * 3];
                    let hv = seg[6 + c * 3 + 1];
                    let h_samp = hv >> 4;
                    let v_samp = hv & 0x0F;
                    if !(1..=4).contains(&h_samp) || !(1..=4).contains(&v_samp) {
                        return None;
                    }
                    comps.push(FrameComp { id, h_samp, v_samp });
                }
                saw_sof0 = true;
            }
            // Reject progressive, arithmetic, lossless, hierarchical SOF markers
            0xC1..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return None,
            // Define Huffman Table (DHT)
            0xC4 => {
                let mut p = 0usize;
                while p < seg.len() {
                    if p + 17 > seg.len() {
                        return None;
                    }
                    let tc_th = seg[p];
                    let tc = tc_th >> 4;
                    let th = (tc_th & 0x0F) as usize;
                    if tc > 1 || th >= 4 {
                        return None;
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[p + 1..p + 17]);
                    let total: usize = counts.iter().map(|&x| x as usize).sum();
                    if p + 17 + total > seg.len() {
                        return None;
                    }
                    let vals = &seg[p + 17..p + 17 + total];
                    let (dt, et) = HuffDecodeTable::from_dht(&counts, vals)?;
                    if tc == 0 {
                        dc_dec[th] = Some(dt);
                        dc_enc[th] = Some(et);
                    } else {
                        ac_dec[th] = Some(dt);
                        ac_enc[th] = Some(et);
                    }
                    p += 17 + total;
                }
            }
            // Define Restart Interval (DRI)
            0xDD => {
                if seg.len() != 2 {
                    return None;
                }
                restart_interval = u16::from_be_bytes([seg[0], seg[1]]);
            }
            // Start of Scan (SOS)
            0xDA => {
                if !saw_sof0 || seg.len() < 4 {
                    return None;
                }
                let ns = seg[0] as usize;
                if ns != comps.len() || seg.len() != 1 + ns * 2 + 3 {
                    return None;
                }
                let ss = seg[1 + ns * 2];
                let se = seg[1 + ns * 2 + 1];
                let ahal = seg[1 + ns * 2 + 2];
                if ss != 0 || se != 63 || ahal != 0 {
                    return None;
                }
                let mut scan_comps = Vec::with_capacity(ns);
                for i in 0..ns {
                    let cid = seg[1 + i * 2];
                    let td_ta = seg[1 + i * 2 + 1];
                    let dc_tab = (td_ta >> 4) as usize;
                    let ac_tab = (td_ta & 0x0F) as usize;
                    if dc_tab >= 4 || ac_tab >= 4 {
                        return None;
                    }
                    let comp_idx = comps.iter().position(|c| c.id == cid)?;
                    if dc_dec[dc_tab].is_none() || ac_dec[ac_tab].is_none() {
                        return None;
                    }
                    scan_comps.push(ScanComp {
                        comp_idx,
                        dc_tab,
                        ac_tab,
                    });
                }
                return Some(ParsedHeaders {
                    width,
                    height,
                    comps,
                    scan_comps,
                    restart_interval,
                    dc_dec,
                    ac_dec,
                    dc_enc,
                    ac_enc,
                    scan_data_start: pos,
                });
            }
            _ => {}
        }
    }

    None
}

struct JpegBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bits_left: u8,
}

impl<'a> JpegBitReader<'a> {
    fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            pos: start,
            bit_buf: 0,
            bits_left: 0,
        }
    }

    #[inline]
    fn fill(&mut self) -> Option<()> {
        while self.bits_left <= 24 {
            if self.pos >= self.data.len() {
                break;
            }
            let b = self.data[self.pos];
            if b == 0xFF {
                if self.pos + 1 < self.data.len() && self.data[self.pos + 1] == 0x00 {
                    self.pos += 2;
                    self.bit_buf = (self.bit_buf << 8) | 0xFF;
                    self.bits_left += 8;
                } else {
                    // Stop before any real marker (RST or EOI)
                    break;
                }
            } else {
                self.pos += 1;
                self.bit_buf = (self.bit_buf << 8) | (b as u32);
                self.bits_left += 8;
            }
        }
        Some(())
    }

    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        if self.bits_left == 0 {
            self.fill()?;
            if self.bits_left == 0 {
                return None;
            }
        }
        self.bits_left -= 1;
        Some((self.bit_buf >> self.bits_left) & 1)
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Option<u16> {
        if n == 0 {
            return Some(0);
        }
        if self.bits_left < n {
            self.fill()?;
            if self.bits_left < n {
                return None;
            }
        }
        self.bits_left -= n;
        let mask = (1u32 << n) - 1;
        Some(((self.bit_buf >> self.bits_left) & mask) as u16)
    }

    #[inline]
    fn decode_huff(&mut self, table: &HuffDecodeTable) -> Option<u8> {
        let mut code: i32 = 0;
        for len in 1..=16usize {
            let bit = self.read_bit()? as i32;
            code = (code << 1) | bit;
            if code <= table.max_code[len] {
                let idx = table.val_ptr[len] + (code - table.min_code[len]) as usize;
                return table.values.get(idx).copied();
            }
        }
        None
    }

    /// Consume any remaining buffered bits (< 8) at byte alignment and return
    /// `(pad_bit_count, pad_bits_value)` for bit-exact reconstruction.
    fn consume_pad_bits(&mut self) -> Option<(u8, u8)> {
        if self.bits_left >= 8 {
            // Rewind whole bytes that were pre-fetched past the scan boundary!
            let extra_bytes = (self.bits_left / 8) as usize;
            let mut rewound = 0usize;
            while rewound < extra_bytes {
                if self.pos >= 2
                    && self.data[self.pos - 1] == 0x00
                    && self.data[self.pos - 2] == 0xFF
                {
                    self.pos -= 2;
                } else if self.pos >= 1 {
                    self.pos -= 1;
                } else {
                    return None;
                }
                rewound += 1;
            }
            self.bits_left %= 8;
        }
        let count = self.bits_left;
        let val = if count > 0 {
            let mask = (1u32 << count) - 1;
            ((self.bit_buf >> (self.bits_left - count)) & mask) as u8
        } else {
            0
        };
        self.bit_buf = 0;
        self.bits_left = 0;
        Some((count, val))
    }

    /// Expect and consume a restart marker `0xFF 0xD0..=0xD7` (with optional `0xFF` fill bytes).
    /// Returns the number of `0xFF` prefix bytes so even non-standard multi-FF padding is exact.
    fn consume_rst_marker(&mut self, expected_rst: u8) -> Option<u8> {
        let mut ff_count = 0u8;
        while self.pos < self.data.len() && self.data[self.pos] == 0xFF {
            self.pos += 1;
            ff_count = ff_count.checked_add(1)?;
        }
        if ff_count == 0 || self.pos >= self.data.len() {
            return None;
        }
        if self.data[self.pos] != (0xD0 + (expected_rst & 7)) {
            return None;
        }
        self.pos += 1;
        Some(ff_count)
    }
}

struct JpegBitWriter<'a> {
    out: &'a mut Vec<u8>,
    bit_buf: u32,
    bits_in_buf: u8,
}

impl<'a> JpegBitWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u16, n: u8) {
        if n == 0 {
            return;
        }
        self.bit_buf = (self.bit_buf << n) | ((val as u32) & ((1u32 << n) - 1));
        self.bits_in_buf += n;
        while self.bits_in_buf >= 8 {
            self.bits_in_buf -= 8;
            let byte = ((self.bit_buf >> self.bits_in_buf) & 0xFF) as u8;
            self.out.push(byte);
            if byte == 0xFF {
                self.out.push(0x00);
            }
        }
    }

    #[inline]
    fn flush_with_pad(&mut self, pad_count: u8, pad_val: u8) -> Result<()> {
        if self.bits_in_buf == 0 {
            if pad_count != 0 {
                return Err(glb_err("JPEG lossless pad count mismatch on aligned boundary"));
            }
            return Ok(());
        }
        let needed = 8 - self.bits_in_buf;
        if pad_count != needed {
            return Err(glb_err(format!(
                "JPEG lossless pad count mismatch: expected {needed}, got {pad_count}"
            )));
        }
        self.write_bits(pad_val as u16, pad_count);
        Ok(())
    }
}

struct RawBitWriter {
    bytes: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl RawBitWriter {
    fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap),
            cur: 0,
            bits: 0,
        }
    }

    #[inline]
    fn push(&mut self, val: u16, n: u8) {
        for i in (0..n).rev() {
            self.cur = (self.cur << 1) | (((val >> i) & 1) as u8);
            self.bits += 1;
            if self.bits == 8 {
                self.bytes.push(self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.cur <<= 8 - self.bits;
            self.bytes.push(self.cur);
        }
        self.bytes
    }
}

struct RawBitReader<'a> {
    bytes: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> RawBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    #[inline]
    fn read(&mut self, n: u8) -> Result<u16> {
        let mut out = 0u16;
        for _ in 0..n {
            if self.byte_pos >= self.bytes.len() {
                return Err(glb_err("unexpected EOF in JPEG extra-bits stream"));
            }
            let b = (self.bytes[self.byte_pos] >> (7 - self.bit_pos)) & 1;
            out = (out << 1) | (b as u16);
            self.bit_pos += 1;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(out)
    }
}

/// Attempt to transcode a baseline JPEG into a **100% bit-exact** DCT-plane payload
/// optimized for downstream LZMA2/Zstd compression.
///
/// Returns `None` if the input is not a supported baseline single-scan JPEG or
/// fails the built-in bit-exact round-trip verification.
pub fn encode_jpeg_lossless(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 512 {
        return None;
    }
    let hdr = parse_baseline_headers(raw)?;

    let max_h = hdr.comps.iter().map(|c| c.h_samp as usize).max()?;
    let max_v = hdr.comps.iter().map(|c| c.v_samp as usize).max()?;
    let mcu_cols = (hdr.width as usize).div_ceil(max_h * 8);
    let mcu_rows = (hdr.height as usize).div_ceil(max_v * 8);
    let total_mcus = mcu_cols.checked_mul(mcu_rows)?;
    if total_mcus == 0 || total_mcus > 16_000_000 {
        return None;
    }

    let ncomp = hdr.scan_comps.len();
    let mut dc_planes: Vec<Vec<u8>> = (0..ncomp)
        .map(|_| Vec::with_capacity(total_mcus))
        .collect();
    // 63 AC band planes indexed by coefficient position `k - 1` (0..63), separated by component.
    let mut ac_planes: Vec<Vec<u8>> = (0..(ncomp * 63))
        .map(|_| Vec::new())
        .collect();
    let mut dc_extra = RawBitWriter::new(raw.len() / 6);
    let mut ac_extra = RawBitWriter::new(raw.len() / 2);
    // Restart pad & FF-count metadata: (pad_count << 4 | pad_val, ff_count)
    let mut rst_meta: Vec<u8> = Vec::new();

    let mut br = JpegBitReader::new(raw, hdr.scan_data_start);
    let mut rst_idx = 0u8;

    for mcu in 0..total_mcus {
        if hdr.restart_interval > 0 && mcu > 0 && (mcu % hdr.restart_interval as usize) == 0 {
            let (pc, pv) = br.consume_pad_bits()?;
            let ff_cnt = br.consume_rst_marker(rst_idx)?;
            rst_meta.push((pc << 4) | (pv & 0x0F));
            rst_meta.push(ff_cnt);
            rst_idx = (rst_idx + 1) & 7;
        }

        for (ci, sc) in hdr.scan_comps.iter().enumerate() {
            let fc = hdr.comps[sc.comp_idx];
            let blocks_in_mcu = (fc.h_samp as usize) * (fc.v_samp as usize);
            let dc_tbl = hdr.dc_dec[sc.dc_tab].as_ref()?;
            let ac_tbl = hdr.ac_dec[sc.ac_tab].as_ref()?;
            let ac_base = ci * 63;

            for _ in 0..blocks_in_mcu {
                let dc_sym = br.decode_huff(dc_tbl)?;
                if dc_sym > 15 {
                    return None;
                }
                dc_planes[ci].push(dc_sym);
                if dc_sym > 0 {
                    let bits = br.read_bits(dc_sym)?;
                    dc_extra.push(bits, dc_sym);
                }

                let mut k = 1usize;
                while k < 64 {
                    let rs = br.decode_huff(ac_tbl)?;
                    ac_planes[ac_base + (k - 1)].push(rs);
                    if rs == 0x00 {
                        // EOB
                        break;
                    }
                    let run = (rs >> 4) as usize;
                    let size = rs & 0x0F;
                    if size == 0 {
                        if rs != 0xF0 {
                            return None;
                        }
                        k += 16;
                        if k > 64 {
                            return None;
                        }
                    } else {
                        k += run;
                        if k >= 64 {
                            return None;
                        }
                        let bits = br.read_bits(size)?;
                        ac_extra.push(bits, size);
                        k += 1;
                    }
                }
            }
        }
    }

    let (eof_pad_count, eof_pad_val) = br.consume_pad_bits()?;
    let scan_end = br.pos;
    if scan_end > raw.len() {
        return None;
    }

    let prefix = &raw[..hdr.scan_data_start];
    let suffix = &raw[scan_end..];
    let dc_extra_bytes = dc_extra.finish();
    let ac_extra_bytes = ac_extra.finish();

    let mut payload = Vec::with_capacity(raw.len());
    payload.extend_from_slice(JLO_MAGIC);
    write_varint(&mut payload, raw.len() as u64);
    write_varint(&mut payload, prefix.len() as u64);
    payload.extend_from_slice(prefix);
    write_varint(&mut payload, suffix.len() as u64);
    payload.extend_from_slice(suffix);
    payload.push((eof_pad_count << 4) | (eof_pad_val & 0x0F));
    write_varint(&mut payload, rst_meta.len() as u64);
    payload.extend_from_slice(&rst_meta);

    // DC symbol planes (1 per component)
    for plane in &dc_planes {
        write_varint(&mut payload, plane.len() as u64);
        payload.extend_from_slice(plane);
    }
    // AC symbol planes grouped by frequency band across components
    for plane in &ac_planes {
        write_varint(&mut payload, plane.len() as u64);
        payload.extend_from_slice(plane);
    }
    // High-entropy extra-bits streams at the tail
    write_varint(&mut payload, dc_extra_bytes.len() as u64);
    payload.extend_from_slice(&dc_extra_bytes);
    write_varint(&mut payload, ac_extra_bytes.len() as u64);
    payload.extend_from_slice(&ac_extra_bytes);

    // Self-verify bit-exactness before committing to REGION_JPEG_LOSSLESS!
    let mut check = Vec::with_capacity(raw.len());
    if decode_jpeg_lossless(&payload, &mut check).is_err() || check != raw {
        return None;
    }

    Some(payload)
}

/// Reconstruct the **bit-for-bit identical** original baseline JPEG from a
/// `JLO1` payload produced by [`encode_jpeg_lossless`].
pub fn decode_jpeg_lossless(payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut pos = 0usize;
    let magic = read_slice(payload, &mut pos, 4)?;
    if magic != JLO_MAGIC {
        return Err(glb_err("bad JLO1 lossless JPEG magic"));
    }
    let orig_len = read_varint(payload, &mut pos)? as usize;
    let prefix_len = read_varint(payload, &mut pos)? as usize;
    let prefix = read_slice(payload, &mut pos, prefix_len)?;
    let suffix_len = read_varint(payload, &mut pos)? as usize;
    let suffix = read_slice(payload, &mut pos, suffix_len)?;
    let eof_pad = read_u8(payload, &mut pos)?;
    let eof_pad_count = eof_pad >> 4;
    let eof_pad_val = eof_pad & 0x0F;
    let rst_len = read_varint(payload, &mut pos)? as usize;
    let rst_meta = read_slice(payload, &mut pos, rst_len)?;

    let hdr = parse_baseline_headers(prefix)
        .ok_or_else(|| glb_err("failed to re-parse JPEG headers in JLO1 payload"))?;

    let ncomp = hdr.scan_comps.len();
    let mut dc_planes: Vec<&[u8]> = Vec::with_capacity(ncomp);
    for _ in 0..ncomp {
        let len = read_varint(payload, &mut pos)? as usize;
        dc_planes.push(read_slice(payload, &mut pos, len)?);
    }
    let mut ac_planes: Vec<&[u8]> = Vec::with_capacity(ncomp * 63);
    for _ in 0..(ncomp * 63) {
        let len = read_varint(payload, &mut pos)? as usize;
        ac_planes.push(read_slice(payload, &mut pos, len)?);
    }
    let dc_extra_len = read_varint(payload, &mut pos)? as usize;
    let dc_extra_bytes = read_slice(payload, &mut pos, dc_extra_len)?;
    let ac_extra_len = read_varint(payload, &mut pos)? as usize;
    let ac_extra_bytes = read_slice(payload, &mut pos, ac_extra_len)?;

    let max_h = hdr.comps.iter().map(|c| c.h_samp as usize).max().unwrap_or(1);
    let max_v = hdr.comps.iter().map(|c| c.v_samp as usize).max().unwrap_or(1);
    let mcu_cols = (hdr.width as usize).div_ceil(max_h * 8);
    let mcu_rows = (hdr.height as usize).div_ceil(max_v * 8);
    let total_mcus = mcu_cols * mcu_rows;

    let mut dc_pos = vec![0usize; ncomp];
    let mut ac_pos = vec![0usize; ncomp * 63];
    let mut dc_ex = RawBitReader::new(dc_extra_bytes);
    let mut ac_ex = RawBitReader::new(ac_extra_bytes);
    let mut rst_cursor = 0usize;
    let mut rst_idx = 0u8;

    out.reserve(orig_len);
    out.extend_from_slice(prefix);

    let mut bw = JpegBitWriter::new(out);

    for mcu in 0..total_mcus {
        if hdr.restart_interval > 0 && mcu > 0 && (mcu % hdr.restart_interval as usize) == 0 {
            if rst_cursor + 2 > rst_meta.len() {
                return Err(glb_err("truncated JPEG restart metadata"));
            }
            let pad_byte = rst_meta[rst_cursor];
            let ff_cnt = rst_meta[rst_cursor + 1];
            rst_cursor += 2;
            bw.flush_with_pad(pad_byte >> 4, pad_byte & 0x0F)?;
            for _ in 0..ff_cnt {
                bw.out.push(0xFF);
            }
            bw.out.push(0xD0 + (rst_idx & 7));
            rst_idx = (rst_idx + 1) & 7;
        }

        for (ci, sc) in hdr.scan_comps.iter().enumerate() {
            let fc = hdr.comps[sc.comp_idx];
            let blocks_in_mcu = (fc.h_samp as usize) * (fc.v_samp as usize);
            let dc_tbl = hdr.dc_enc[sc.dc_tab]
                .as_ref()
                .ok_or_else(|| glb_err("missing DC encode table"))?;
            let ac_tbl = hdr.ac_enc[sc.ac_tab]
                .as_ref()
                .ok_or_else(|| glb_err("missing AC encode table"))?;
            let ac_base = ci * 63;

            for _ in 0..blocks_in_mcu {
                if dc_pos[ci] >= dc_planes[ci].len() {
                    return Err(glb_err("truncated JPEG DC plane"));
                }
                let dc_sym = dc_planes[ci][dc_pos[ci]];
                dc_pos[ci] += 1;
                let code = dc_tbl.codes[dc_sym as usize];
                let len = dc_tbl.lens[dc_sym as usize];
                if len == 0 {
                    return Err(glb_err("invalid DC Huffman symbol"));
                }
                bw.write_bits(code, len);
                if dc_sym > 0 {
                    let bits = dc_ex.read(dc_sym)?;
                    bw.write_bits(bits, dc_sym);
                }

                let mut k = 1usize;
                while k < 64 {
                    let p_idx = ac_base + (k - 1);
                    if ac_pos[p_idx] >= ac_planes[p_idx].len() {
                        return Err(glb_err("truncated JPEG AC plane"));
                    }
                    let rs = ac_planes[p_idx][ac_pos[p_idx]];
                    ac_pos[p_idx] += 1;
                    let code = ac_tbl.codes[rs as usize];
                    let len = ac_tbl.lens[rs as usize];
                    if len == 0 {
                        return Err(glb_err("invalid AC Huffman symbol"));
                    }
                    bw.write_bits(code, len);
                    if rs == 0x00 {
                        break;
                    }
                    let run = (rs >> 4) as usize;
                    let size = rs & 0x0F;
                    if size == 0 {
                        k += 16;
                    } else {
                        k += run;
                        let bits = ac_ex.read(size)?;
                        bw.write_bits(bits, size);
                        k += 1;
                    }
                }
            }
        }
    }

    bw.flush_with_pad(eof_pad_count, eof_pad_val)?;
    out.extend_from_slice(suffix);
    Ok(())
}

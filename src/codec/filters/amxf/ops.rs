//! The 7 pure-Rust AMXF transform primitives (forward + exact inverse).
//!
//! This module compiles under `filters-decode` with **zero** format parsers,
//! keeping standalone decoders and SFX stubs minimal.

use std::collections::HashMap;

use crate::codec::filters::{BcjArm64Filter, BcjX86Filter, BcjX86Options, Filter};
use crate::error::{ArcError, Result};

use super::wire::OpId;

// ---------------------------------------------------------------------------
// 1. FloatPlane (BF16 / FP16 / FP32 / FP64 / generic N-byte byte-shuffle)
// ---------------------------------------------------------------------------

/// Mode for [`OpId::FloatPlane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FloatPlaneKind {
    /// Generic N-byte transpose (byte `b` of all elements grouped together).
    ByteShuffle = 0,
    /// IEEE-754 BF16 (2 bytes LE): exponent-rotated ZipNN-style bit-plane split:
    /// rotates sign bit into LSB so `[exp8]` sits in byte 0 and `[mant7 | sign]`
    /// sits in byte 1, then transposes the two planes.
    Bf16BitPlane = 1,
    /// IEEE-754 FP16 (2 bytes LE): groups `[high byte: sign+exp5+m2]` and `[low byte: m8]`,
    /// with sign bit rotated next to mantissa for tighter exponent clustering.
    Fp16BitPlane = 2,
    /// IEEE-754 FP32 (4 bytes LE): rotates sign bit to LSB so `[exp8]` is a pure
    /// 8-bit plane, followed by the 3 mantissa+sign planes (4 transposed planes).
    Fp32BitPlane = 3,
    /// IEEE-754 FP64 (8 bytes LE): rotates sign bit to LSB so exponent bits stay
    /// contiguous, then transposes all 8 byte planes.
    Fp64BitPlane = 4,
}

impl FloatPlaneKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::ByteShuffle),
            1 => Ok(Self::Bf16BitPlane),
            2 => Ok(Self::Fp16BitPlane),
            3 => Ok(Self::Fp32BitPlane),
            4 => Ok(Self::Fp64BitPlane),
            _ => Err(ArcError::InvalidArchive("unknown FloatPlane kind")),
        }
    }

    pub fn fixed_elem_size(self) -> Option<usize> {
        match self {
            Self::ByteShuffle => None,
            Self::Bf16BitPlane | Self::Fp16BitPlane => Some(2),
            Self::Fp32BitPlane => Some(4),
            Self::Fp64BitPlane => Some(8),
        }
    }
}

/// Params encoding for `FloatPlane`: `[kind: u8][elem_size: u8]` (2 bytes).
pub fn encode_float_plane(
    input: &[u8],
    kind: FloatPlaneKind,
    elem_size: usize,
    canonical: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let eb = kind.fixed_elem_size().unwrap_or(elem_size);
    if eb == 0 || eb > 64 {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: format!("FloatPlane elem_size {eb} out of range 1..=64"),
        });
    }
    let count = input.len() / eb;
    let body_len = count * eb;
    let tail = &input[body_len..];
    let mut out = vec![0u8; input.len()];

    match kind {
        FloatPlaneKind::ByteShuffle => {
            for b in 0..eb {
                let plane = &mut out[b * count..(b + 1) * count];
                for i in 0..count {
                    plane[i] = input[i * eb + b];
                }
            }
        }
        FloatPlaneKind::Bf16BitPlane => {
            let (p_exp, rest) = out[..body_len].split_at_mut(count);
            for i in 0..count {
                let mut bits = u16::from_le_bytes([input[i * 2], input[i * 2 + 1]]);
                if canonical && bits == 0x8000 {
                    bits = 0x0000;
                }
                // BF16: [sign:1][exp:8][mant:7] -> rotate left by 1 => [exp:8][mant:7][sign:1]
                let rot = bits.rotate_left(1);
                p_exp[i] = (rot >> 8) as u8;
                rest[i] = rot as u8;
            }
        }
        FloatPlaneKind::Fp16BitPlane => {
            let (p_hi, p_lo) = out[..body_len].split_at_mut(count);
            for i in 0..count {
                let mut bits = u16::from_le_bytes([input[i * 2], input[i * 2 + 1]]);
                if canonical && bits == 0x8000 {
                    bits = 0x0000;
                }
                // FP16: [sign:1][exp:5][mant:10] -> rotate left by 1 => [exp:5][mant_hi:3] | [mant_lo:7][sign:1]
                let rot = bits.rotate_left(1);
                p_hi[i] = (rot >> 8) as u8;
                p_lo[i] = rot as u8;
            }
        }
        FloatPlaneKind::Fp32BitPlane => {
            let (p0, rest) = out[..body_len].split_at_mut(count);
            let (p1, rest) = rest.split_at_mut(count);
            let (p2, p3) = rest.split_at_mut(count);
            for i in 0..count {
                let mut bits = u32::from_le_bytes([
                    input[i * 4],
                    input[i * 4 + 1],
                    input[i * 4 + 2],
                    input[i * 4 + 3],
                ]);
                if canonical && bits == 0x8000_0000 {
                    bits = 0x0000_0000;
                }
                // FP32: [sign:1][exp:8][mant:23] -> rotate left by 1 => [exp:8] in top byte!
                let rot = bits.rotate_left(1);
                p0[i] = (rot >> 24) as u8;
                p1[i] = (rot >> 16) as u8;
                p2[i] = (rot >> 8) as u8;
                p3[i] = rot as u8;
            }
        }
        FloatPlaneKind::Fp64BitPlane => {
            let planes: [&mut [u8]; 8] = {
                let (a, r) = out[..body_len].split_at_mut(count);
                let (b, r) = r.split_at_mut(count);
                let (c, r) = r.split_at_mut(count);
                let (d, r) = r.split_at_mut(count);
                let (e, r) = r.split_at_mut(count);
                let (f, r) = r.split_at_mut(count);
                let (g, h) = r.split_at_mut(count);
                [a, b, c, d, e, f, g, h]
            };
            for i in 0..count {
                let mut bits = u64::from_le_bytes(input[i * 8..i * 8 + 8].try_into().unwrap());
                if canonical && bits == 0x8000_0000_0000_0000 {
                    bits = 0;
                }
                let rot = bits.rotate_left(1);
                for b in 0..8 {
                    planes[b][i] = (rot >> (56 - b * 8)) as u8;
                }
            }
        }
    }

    if !tail.is_empty() {
        out[body_len..].copy_from_slice(tail);
    }

    Ok((vec![kind as u8, eb as u8], out))
}

pub fn decode_float_plane(params: &[u8], payload: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if params.len() != 2 || payload.len() != raw_len {
        return Err(ArcError::InvalidArchive("invalid FloatPlane segment"));
    }
    let kind = FloatPlaneKind::from_u8(params[0])?;
    let eb = params[1] as usize;
    if eb == 0 || eb > 64 {
        return Err(ArcError::InvalidArchive("invalid FloatPlane elem_size"));
    }
    if let Some(fixed) = kind.fixed_elem_size() {
        if fixed != eb {
            return Err(ArcError::InvalidArchive("mismatched FloatPlane elem_size"));
        }
    }
    let count = raw_len / eb;
    let body_len = count * eb;
    let start = out.len();
    out.resize(start + raw_len, 0);
    let dst = &mut out[start..start + raw_len];

    match kind {
        FloatPlaneKind::ByteShuffle => {
            for b in 0..eb {
                let plane = &payload[b * count..(b + 1) * count];
                for i in 0..count {
                    dst[i * eb + b] = plane[i];
                }
            }
        }
        FloatPlaneKind::Bf16BitPlane | FloatPlaneKind::Fp16BitPlane => {
            let p_hi = &payload[0..count];
            let p_lo = &payload[count..2 * count];
            for i in 0..count {
                let rot = ((p_hi[i] as u16) << 8) | (p_lo[i] as u16);
                let orig = rot.rotate_right(1).to_le_bytes();
                dst[i * 2] = orig[0];
                dst[i * 2 + 1] = orig[1];
            }
        }
        FloatPlaneKind::Fp32BitPlane => {
            let p0 = &payload[0..count];
            let p1 = &payload[count..2 * count];
            let p2 = &payload[2 * count..3 * count];
            let p3 = &payload[3 * count..4 * count];
            for i in 0..count {
                let rot = ((p0[i] as u32) << 24)
                    | ((p1[i] as u32) << 16)
                    | ((p2[i] as u32) << 8)
                    | (p3[i] as u32);
                let orig = rot.rotate_right(1).to_le_bytes();
                dst[i * 4..i * 4 + 4].copy_from_slice(&orig);
            }
        }
        FloatPlaneKind::Fp64BitPlane => {
            for i in 0..count {
                let mut rot = 0u64;
                for b in 0..8 {
                    rot |= (payload[b * count + i] as u64) << (56 - b * 8);
                }
                let orig = rot.rotate_right(1).to_le_bytes();
                dst[i * 8..i * 8 + 8].copy_from_slice(&orig);
            }
        }
    }

    if body_len < raw_len {
        dst[body_len..].copy_from_slice(&payload[body_len..]);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. BlockSplit (fixed-stride field de-interleaver: GGUF K-quants & GPU BC1-BC7)
// ---------------------------------------------------------------------------

/// Sub-transform applied to an individual field stream produced by `BlockSplit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FieldMode {
    Raw = 0,
    /// Byte-wise delta between consecutive blocks for this field.
    Delta8 = 1,
    /// 16-bit LE delta between consecutive blocks (e.g. BC1/BC3/BC5 endpoints, GGUF fp16 scales).
    Delta16 = 2,
    /// Byte-shuffle within this field stream (elem_size = field width).
    Shuffle = 3,
}

impl FieldMode {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Delta8),
            2 => Ok(Self::Delta16),
            3 => Ok(Self::Shuffle),
            _ => Err(ArcError::InvalidArchive("unknown BlockSplit field mode")),
        }
    }
}

/// One field inside a fixed-size block (`offset..offset+len` must tile `0..block_size`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockField {
    pub len: u16,
    pub mode: FieldMode,
}

/// Params layout for `BlockSplit`:
/// `[block_size: u16 LE][num_fields: u8] + num_fields * ([len: u16 LE][mode: u8])`
pub fn encode_block_split(
    input: &[u8],
    block_size: u16,
    fields: &[BlockField],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let bs = block_size as usize;
    if bs == 0 || fields.is_empty() || fields.len() > 64 {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: "invalid BlockSplit geometry".into(),
        });
    }
    let sum: usize = fields.iter().map(|f| f.len as usize).sum();
    if sum != bs {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: format!("BlockSplit field lengths sum to {sum}, expected {bs}"),
        });
    }

    let mut params = Vec::with_capacity(3 + fields.len() * 3);
    params.extend_from_slice(&block_size.to_le_bytes());
    params.push(fields.len() as u8);
    for f in fields {
        params.extend_from_slice(&f.len.to_le_bytes());
        params.push(f.mode as u8);
    }

    let count = input.len() / bs;
    let body_len = count * bs;
    let mut out = Vec::with_capacity(input.len());

    let mut field_off = 0usize;
    for f in fields {
        let flen = f.len as usize;
        let stream_start = out.len();
        out.resize(stream_start + count * flen, 0);
        let stream = &mut out[stream_start..];

        match f.mode {
            FieldMode::Raw => {
                for i in 0..count {
                    let src = &input[i * bs + field_off..i * bs + field_off + flen];
                    stream[i * flen..(i + 1) * flen].copy_from_slice(src);
                }
            }
            FieldMode::Delta8 => {
                for i in 0..count {
                    let src = &input[i * bs + field_off..i * bs + field_off + flen];
                    let dst = &mut stream[i * flen..(i + 1) * flen];
                    if i == 0 {
                        dst.copy_from_slice(src);
                    } else {
                        let prev = &input[(i - 1) * bs + field_off..(i - 1) * bs + field_off + flen];
                        for k in 0..flen {
                            dst[k] = src[k].wrapping_sub(prev[k]);
                        }
                    }
                }
            }
            FieldMode::Delta16 => {
                let pairs = flen / 2;
                for i in 0..count {
                    let src = &input[i * bs + field_off..i * bs + field_off + flen];
                    let dst = &mut stream[i * flen..(i + 1) * flen];
                    if i == 0 {
                        dst.copy_from_slice(src);
                    } else {
                        let prev = &input[(i - 1) * bs + field_off..(i - 1) * bs + field_off + flen];
                        for p in 0..pairs {
                            let c = u16::from_le_bytes([src[p * 2], src[p * 2 + 1]]);
                            let pr = u16::from_le_bytes([prev[p * 2], prev[p * 2 + 1]]);
                            let d = c.wrapping_sub(pr).to_le_bytes();
                            dst[p * 2] = d[0];
                            dst[p * 2 + 1] = d[1];
                        }
                        if flen % 2 == 1 {
                            dst[flen - 1] = src[flen - 1].wrapping_sub(prev[flen - 1]);
                        }
                    }
                }
            }
            FieldMode::Shuffle => {
                for b in 0..flen {
                    for i in 0..count {
                        stream[b * count + i] = input[i * bs + field_off + b];
                    }
                }
            }
        }
        field_off += flen;
    }

    // Copy any trailing partial block verbatim
    out.extend_from_slice(&input[body_len..]);
    Ok((params, out))
}

pub fn decode_block_split(params: &[u8], payload: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if params.len() < 3 || payload.len() != raw_len {
        return Err(ArcError::InvalidArchive("invalid BlockSplit segment"));
    }
    let bs = u16::from_le_bytes([params[0], params[1]]) as usize;
    let num_fields = params[2] as usize;
    if bs == 0 || num_fields == 0 || params.len() != 3 + num_fields * 3 {
        return Err(ArcError::InvalidArchive("invalid BlockSplit header"));
    }
    let mut fields = Vec::with_capacity(num_fields);
    let mut sum = 0usize;
    for k in 0..num_fields {
        let off = 3 + k * 3;
        let len = u16::from_le_bytes([params[off], params[off + 1]]);
        let mode = FieldMode::from_u8(params[off + 2])?;
        sum = sum.saturating_add(len as usize);
        fields.push(BlockField { len, mode });
    }
    if sum != bs {
        return Err(ArcError::InvalidArchive("BlockSplit field sum mismatch"));
    }

    let count = raw_len / bs;
    let body_len = count * bs;
    let start = out.len();
    out.resize(start + raw_len, 0);
    let dst = &mut out[start..start + raw_len];

    let mut payload_pos = 0usize;
    let mut field_off = 0usize;
    for f in &fields {
        let flen = f.len as usize;
        let stream = &payload[payload_pos..payload_pos + count * flen];
        payload_pos += count * flen;

        match f.mode {
            FieldMode::Raw => {
                for i in 0..count {
                    let s = &stream[i * flen..(i + 1) * flen];
                    dst[i * bs + field_off..i * bs + field_off + flen].copy_from_slice(s);
                }
            }
            FieldMode::Delta8 => {
                for i in 0..count {
                    let s = &stream[i * flen..(i + 1) * flen];
                    if i == 0 {
                        dst[field_off..field_off + flen].copy_from_slice(s);
                    } else {
                        let prev_base = (i - 1) * bs + field_off;
                        let cur_base = i * bs + field_off;
                        for k in 0..flen {
                            dst[cur_base + k] = dst[prev_base + k].wrapping_add(s[k]);
                        }
                    }
                }
            }
            FieldMode::Delta16 => {
                let pairs = flen / 2;
                for i in 0..count {
                    let s = &stream[i * flen..(i + 1) * flen];
                    if i == 0 {
                        dst[field_off..field_off + flen].copy_from_slice(s);
                    } else {
                        let prev_base = (i - 1) * bs + field_off;
                        let cur_base = i * bs + field_off;
                        for p in 0..pairs {
                            let pr = u16::from_le_bytes([
                                dst[prev_base + p * 2],
                                dst[prev_base + p * 2 + 1],
                            ]);
                            let d = u16::from_le_bytes([s[p * 2], s[p * 2 + 1]]);
                            let v = pr.wrapping_add(d).to_le_bytes();
                            dst[cur_base + p * 2] = v[0];
                            dst[cur_base + p * 2 + 1] = v[1];
                        }
                        if flen % 2 == 1 {
                            dst[cur_base + flen - 1] =
                                dst[prev_base + flen - 1].wrapping_add(s[flen - 1]);
                        }
                    }
                }
            }
            FieldMode::Shuffle => {
                for b in 0..flen {
                    for i in 0..count {
                        dst[i * bs + field_off + b] = stream[b * count + i];
                    }
                }
            }
        }
        field_off += flen;
    }

    if body_len < raw_len {
        dst[body_len..].copy_from_slice(&payload[payload_pos..]);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3 & 4. BcjX86 and BcjArm64
// ---------------------------------------------------------------------------

pub fn encode_bcj_x86(input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut f = BcjX86Filter::new(BcjX86Options);
    let mut out = Vec::with_capacity(input.len());
    f.encode(input, &mut out)?;
    Ok((Vec::new(), out))
}

pub fn decode_bcj_x86(payload: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if payload.len() != raw_len {
        return Err(ArcError::InvalidArchive("BcjX86 length mismatch"));
    }
    let mut f = BcjX86Filter::new(BcjX86Options);
    f.decode(payload, out)
}

pub fn encode_bcj_arm64(input: &[u8], start_offset: u32) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut out = input.to_vec();
    BcjArm64Filter::transform_in_place(&mut out, start_offset, true);
    Ok((start_offset.to_le_bytes().to_vec(), out))
}

pub fn decode_bcj_arm64(params: &[u8], payload: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if params.len() != 4 || payload.len() != raw_len {
        return Err(ArcError::InvalidArchive("invalid BcjArm64 segment"));
    }
    let start_offset = u32::from_le_bytes(params.try_into().unwrap());
    let base = out.len();
    out.extend_from_slice(payload);
    BcjArm64Filter::transform_in_place(&mut out[base..], start_offset, false);
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. PageMap (zero-page bitmap + identical-page dedup + page permutation!)
// ---------------------------------------------------------------------------
//
// Params layout:
//   [page_size: u32 LE]
//   [num_pages: u32 LE]
//   [unique_pages: u32 LE]
//   [tail_len: u32 LE]
//   [page_table: num_pages * u32 LE]
//     where entry == 0           => all-zero page (NOT stored in payload!)
//           entry == 1..=U       => copy unique page `(entry - 1)` from payload!
//
// Look how unifying this is:
//   - For VM/RAM images: all-zero 4 KiB pages become `0` (4 bytes instead of 4096!);
//     identical pages share one `unique_page` slot!
//   - For MSF/PDB files: unique pages are stored in **contiguous logical stream
//     order** in `payload`, and `page_table[phys_page] = logical_slot + 1`!
//     So the downstream compressor sees linearized contiguous PDB streams, and
//     decoding reconstructs the exact original physical MSF layout in O(N)!

/// Encode a `PageMap` segment with automatic zero-page removal and identical-page dedup.
///
/// If `order` is `Some(&[u32])`, unique non-zero pages are emitted in the given
/// physical page order first (e.g., MSF/PDB logical stream order!), followed by
/// any remaining unreferenced non-zero pages.
pub fn encode_page_map(
    input: &[u8],
    page_size: u32,
    order: Option<&[u32]>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let ps = page_size as usize;
    if ps < 64 || ps > 1024 * 1024 {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: format!("PageMap page_size {ps} out of range"),
        });
    }
    let num_pages = input.len() / ps;
    let tail_len = input.len() - num_pages * ps;

    let mut page_table = vec![0u32; num_pages];
    // Hash -> list of (unique_idx, physical_page_idx) to verify exact equality without collisions.
    let mut dedup: HashMap<[u8; 16], Vec<(u32, usize)>> = HashMap::new();
    let mut payload = Vec::new();
    let mut unique_count: u32 = 0;

    let mut visited = vec![false; num_pages];

    let mut visit_page = |p: usize| {
        if p >= num_pages || visited[p] {
            return;
        }
        visited[p] = true;
        let slice = &input[p * ps..(p + 1) * ps];
        if is_all_zero(slice) {
            page_table[p] = 0;
            return;
        }
        let h = blake3::hash(slice);
        let key: [u8; 16] = h.as_bytes()[..16].try_into().unwrap();
        if let Some(candidates) = dedup.get(&key) {
            for &(uid, orig_p) in candidates {
                if &input[orig_p * ps..(orig_p + 1) * ps] == slice {
                    page_table[p] = uid + 1;
                    return;
                }
            }
        }
        let uid = unique_count;
        unique_count += 1;
        payload.extend_from_slice(slice);
        dedup.entry(key).or_default().push((uid, p));
        page_table[p] = uid + 1;
    };

    if let Some(ord) = order {
        for &p in ord {
            visit_page(p as usize);
        }
    }
    for p in 0..num_pages {
        visit_page(p);
    }

    // Append unaligned tail verbatim
    payload.extend_from_slice(&input[num_pages * ps..]);

    let mut params = Vec::with_capacity(16 + num_pages * 4);
    params.extend_from_slice(&page_size.to_le_bytes());
    params.extend_from_slice(&(num_pages as u32).to_le_bytes());
    params.extend_from_slice(&unique_count.to_le_bytes());
    params.extend_from_slice(&(tail_len as u32).to_le_bytes());
    for entry in page_table {
        params.extend_from_slice(&entry.to_le_bytes());
    }

    Ok((params, payload))
}

pub fn decode_page_map(params: &[u8], payload: &[u8], raw_len: usize, out: &mut Vec<u8>) -> Result<()> {
    if params.len() < 16 {
        return Err(ArcError::InvalidArchive("truncated PageMap header"));
    }
    let ps = u32::from_le_bytes(params[0..4].try_into().unwrap()) as usize;
    let num_pages = u32::from_le_bytes(params[4..8].try_into().unwrap()) as usize;
    let unique_count = u32::from_le_bytes(params[8..12].try_into().unwrap()) as usize;
    let tail_len = u32::from_le_bytes(params[12..16].try_into().unwrap()) as usize;

    if ps == 0 || params.len() != 16 + num_pages.saturating_mul(4) {
        return Err(ArcError::InvalidArchive("invalid PageMap table length"));
    }
    let expected_raw = num_pages
        .checked_mul(ps)
        .and_then(|v| v.checked_add(tail_len))
        .ok_or(ArcError::InvalidArchive("PageMap raw size overflow"))?;
    let expected_payload = unique_count
        .checked_mul(ps)
        .and_then(|v| v.checked_add(tail_len))
        .ok_or(ArcError::InvalidArchive("PageMap payload size overflow"))?;
    if expected_raw != raw_len || expected_payload != payload.len() {
        return Err(ArcError::InvalidArchive("PageMap size mismatch"));
    }

    let start = out.len();
    out.resize(start + raw_len, 0);
    let dst = &mut out[start..start + raw_len];

    for p in 0..num_pages {
        let entry = u32::from_le_bytes(params[16 + p * 4..20 + p * 4].try_into().unwrap()) as usize;
        if entry == 0 {
            // Already zeroed by resize
            continue;
        }
        let uid = entry - 1;
        if uid >= unique_count {
            return Err(ArcError::InvalidArchive("PageMap page index out of bounds"));
        }
        let src = &payload[uid * ps..(uid + 1) * ps];
        dst[p * ps..(p + 1) * ps].copy_from_slice(src);
    }

    if tail_len > 0 {
        dst[num_pages * ps..].copy_from_slice(&payload[unique_count * ps..]);
    }
    Ok(())
}

#[inline]
fn is_all_zero(slice: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { slice.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

// ---------------------------------------------------------------------------
// 6. ColumnarDelta (fixed-stride record transposition + per-column predictor)
// ---------------------------------------------------------------------------

/// Per-column predictor mode inside [`OpId::ColumnarDelta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ColPred {
    Raw = 0,
    /// Byte-wise delta between consecutive records.
    Delta8 = 1,
    /// Byte-wise XOR between consecutive records.
    Xor8 = 2,
    /// 32-bit LE delta (for 4-byte columns: timestamps, IDs, prices, offsets).
    Delta32 = 3,
    /// 64-bit LE delta (for 8-byte columns: nanosecond timestamps, pointers, i64 prices).
    Delta64 = 4,
}

impl ColPred {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Delta8),
            2 => Ok(Self::Xor8),
            3 => Ok(Self::Delta32),
            4 => Ok(Self::Delta64),
            _ => Err(ArcError::InvalidArchive("unknown ColumnarDelta predictor")),
        }
    }
}

/// Column definition inside a fixed-stride record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnSpec {
    pub width: u8,
    pub pred: ColPred,
}

/// Params layout: `[stride: u16 LE][num_cols: u8] + num_cols * ([width: u8][pred: u8])`
pub fn encode_columnar_delta(
    input: &[u8],
    stride: u16,
    cols: &[ColumnSpec],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let st = stride as usize;
    if st == 0 || cols.is_empty() || cols.len() > 255 {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: "invalid ColumnarDelta geometry".into(),
        });
    }
    let sum: usize = cols.iter().map(|c| c.width as usize).sum();
    if sum != st {
        return Err(ArcError::Codec {
            codec: "amxf",
            message: format!("ColumnarDelta widths sum to {sum}, expected {st}"),
        });
    }

    let mut params = Vec::with_capacity(3 + cols.len() * 2);
    params.extend_from_slice(&stride.to_le_bytes());
    params.push(cols.len() as u8);
    for c in cols {
        params.push(c.width);
        params.push(c.pred as u8);
    }

    let count = input.len() / st;
    let body_len = count * st;
    let mut out = Vec::with_capacity(input.len());

    let mut col_off = 0usize;
    for c in cols {
        let w = c.width as usize;
        let base = out.len();
        out.resize(base + count * w, 0);
        let stream = &mut out[base..];

        match c.pred {
            ColPred::Raw => {
                for b in 0..w {
                    for i in 0..count {
                        stream[b * count + i] = input[i * st + col_off + b];
                    }
                }
            }
            ColPred::Delta8 => {
                for b in 0..w {
                    let mut prev = 0u8;
                    for i in 0..count {
                        let v = input[i * st + col_off + b];
                        stream[b * count + i] = v.wrapping_sub(prev);
                        prev = v;
                    }
                }
            }
            ColPred::Xor8 => {
                for b in 0..w {
                    let mut prev = 0u8;
                    for i in 0..count {
                        let v = input[i * st + col_off + b];
                        stream[b * count + i] = v ^ prev;
                        prev = v;
                    }
                }
            }
            ColPred::Delta32 => {
                if w != 4 {
                    return Err(ArcError::Codec {
                        codec: "amxf",
                        message: "Delta32 requires column width 4".into(),
                    });
                }
                let mut prev = 0u32;
                for i in 0..count {
                    let v = u32::from_le_bytes(
                        input[i * st + col_off..i * st + col_off + 4]
                            .try_into()
                            .unwrap(),
                    );
                    let d = v.wrapping_sub(prev).to_le_bytes();
                    prev = v;
                    for b in 0..4 {
                        stream[b * count + i] = d[b];
                    }
                }
            }
            ColPred::Delta64 => {
                if w != 8 {
                    return Err(ArcError::Codec {
                        codec: "amxf",
                        message: "Delta64 requires column width 8".into(),
                    });
                }
                let mut prev = 0u64;
                for i in 0..count {
                    let v = u64::from_le_bytes(
                        input[i * st + col_off..i * st + col_off + 8]
                            .try_into()
                            .unwrap(),
                    );
                    let d = v.wrapping_sub(prev).to_le_bytes();
                    prev = v;
                    for b in 0..8 {
                        stream[b * count + i] = d[b];
                    }
                }
            }
        }
        col_off += w;
    }

    out.extend_from_slice(&input[body_len..]);
    Ok((params, out))
}

pub fn decode_columnar_delta(
    params: &[u8],
    payload: &[u8],
    raw_len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if params.len() < 3 || payload.len() != raw_len {
        return Err(ArcError::InvalidArchive("invalid ColumnarDelta segment"));
    }
    let st = u16::from_le_bytes([params[0], params[1]]) as usize;
    let num_cols = params[2] as usize;
    if st == 0 || num_cols == 0 || params.len() != 3 + num_cols * 2 {
        return Err(ArcError::InvalidArchive("invalid ColumnarDelta header"));
    }
    let mut cols = Vec::with_capacity(num_cols);
    let mut sum = 0usize;
    for k in 0..num_cols {
        let width = params[3 + k * 2];
        let pred = ColPred::from_u8(params[4 + k * 2])?;
        if width == 0 {
            return Err(ArcError::InvalidArchive("zero-width column in ColumnarDelta"));
        }
        sum += width as usize;
        cols.push(ColumnSpec { width, pred });
    }
    if sum != st {
        return Err(ArcError::InvalidArchive("ColumnarDelta width sum mismatch"));
    }

    let count = raw_len / st;
    let body_len = count * st;
    let start = out.len();
    out.resize(start + raw_len, 0);
    let dst = &mut out[start..start + raw_len];

    let mut payload_pos = 0usize;
    let mut col_off = 0usize;
    for c in &cols {
        let w = c.width as usize;
        let stream = &payload[payload_pos..payload_pos + count * w];
        payload_pos += count * w;

        match c.pred {
            ColPred::Raw => {
                for b in 0..w {
                    for i in 0..count {
                        dst[i * st + col_off + b] = stream[b * count + i];
                    }
                }
            }
            ColPred::Delta8 => {
                for b in 0..w {
                    let mut acc = 0u8;
                    for i in 0..count {
                        acc = acc.wrapping_add(stream[b * count + i]);
                        dst[i * st + col_off + b] = acc;
                    }
                }
            }
            ColPred::Xor8 => {
                for b in 0..w {
                    let mut acc = 0u8;
                    for i in 0..count {
                        acc ^= stream[b * count + i];
                        dst[i * st + col_off + b] = acc;
                    }
                }
            }
            ColPred::Delta32 => {
                if w != 4 {
                    return Err(ArcError::InvalidArchive("Delta32 column width != 4"));
                }
                let mut acc = 0u32;
                for i in 0..count {
                    let d = u32::from_le_bytes([
                        stream[i],
                        stream[count + i],
                        stream[2 * count + i],
                        stream[3 * count + i],
                    ]);
                    acc = acc.wrapping_add(d);
                    dst[i * st + col_off..i * st + col_off + 4].copy_from_slice(&acc.to_le_bytes());
                }
            }
            ColPred::Delta64 => {
                if w != 8 {
                    return Err(ArcError::InvalidArchive("Delta64 column width != 8"));
                }
                let mut acc = 0u64;
                for i in 0..count {
                    let mut bytes = [0u8; 8];
                    for b in 0..8 {
                        bytes[b] = stream[b * count + i];
                    }
                    acc = acc.wrapping_add(u64::from_le_bytes(bytes));
                    dst[i * st + col_off..i * st + col_off + 8].copy_from_slice(&acc.to_le_bytes());
                }
            }
        }
        col_off += w;
    }

    if body_len < raw_len {
        dst[body_len..].copy_from_slice(&payload[payload_pos..]);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Unified inverse dispatch
// ---------------------------------------------------------------------------

/// Replay a single AMXF segment op, appending `raw_len` reconstructed bytes to `out`.
pub fn decode_op(
    op: OpId,
    params: &[u8],
    payload: &[u8],
    raw_len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    match op {
        OpId::Raw => {
            if payload.len() != raw_len {
                return Err(ArcError::InvalidArchive("AMXF Raw length mismatch"));
            }
            out.extend_from_slice(payload);
            Ok(())
        }
        OpId::FloatPlane => decode_float_plane(params, payload, raw_len, out),
        OpId::BlockSplit => decode_block_split(params, payload, raw_len, out),
        OpId::BcjX86 => decode_bcj_x86(payload, raw_len, out),
        OpId::BcjArm64 => decode_bcj_arm64(params, payload, raw_len, out),
        OpId::PageMap => decode_page_map(params, payload, raw_len, out),
        OpId::ColumnarDelta => decode_columnar_delta(params, payload, raw_len, out),
    }
}

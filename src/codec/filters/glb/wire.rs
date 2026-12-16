//! Wire format constants, options, bit-exact IEEE-754 helpers, byte-plane
//! packing, deterministic normal math, and fast open-addressing edge map
//! shared by both the GLB encoder and decoder.

use std::io::Read;

use crate::error::{ArcError, Result};

// ── Stream & Region Tags ──────────────────────────────────────────────────────

pub const GLBF_MAGIC: &[u8; 4] = b"GLBF";
pub const GLBF_VERSION_V1: u8 = 1;
pub const GLBF_VERSION: u8 = 2;

pub const TAG_EOF: u8 = 0x00;
pub const TAG_RAW: u8 = 0x01;
pub const TAG_GLB: u8 = 0x02;

pub const REGION_RAW: u8 = 0;
pub const REGION_PRIM: u8 = 1;
pub const REGION_STANDALONE: u8 = 2;
pub const REGION_IMAGE: u8 = 3;
pub const REGION_JPEG_LOSSLESS: u8 = 4;
pub const REGION_PNG_LOSSLESS: u8 = 5;

pub const IDX_FIFO16: u8 = 0;
pub const IDX_FIFO64: u8 = 1;

pub const PERM_IDENTITY: u8 = 0;
pub const PERM_DELTA_PLANES: u8 = 1;
pub const PERM_REORDER: u8 = 2;

pub const ATTR_RAW: u8 = 0;
pub const ATTR_DELTA_PLANES: u8 = 1;
pub const ATTR_PARALLELOGRAM: u8 = 2;
pub const ATTR_FACE_NORMAL: u8 = 3;
pub const ATTR_DICT_PALETTE: u8 = 4;

pub const NORMAL_SUB_AREA: u8 = 0;
pub const NORMAL_SUB_ANGLE: u8 = 1;
pub const NORMAL_SUB_UNIT: u8 = 2;

pub const COMP_I8: u16 = 5120;
pub const COMP_U8: u16 = 5121;
pub const COMP_I16: u16 = 5122;
pub const COMP_U16: u16 = 5123;
pub const COMP_U32: u16 = 5125;
pub const COMP_F32: u16 = 5126;

// Hard safety caps against malformed / adversarial inputs in SFX stubs.
pub const MAX_GLB_ORIG_LEN: usize = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MAX_BIN_LEN: usize = 2 * 1024 * 1024 * 1024;
pub const MAX_VERTICES: usize = 64_000_000;
pub const MAX_INDICES: usize = 256_000_000;
pub const MAX_REGIONS: usize = 1_000_000;
pub const MAX_ATTRS_PER_PRIM: usize = 64;

// ── Options ───────────────────────────────────────────────────────────────────

/// Normal prediction policy for the GLB filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GlbNormalMode {
    /// Automatically probe area/angle/unit face-normal prediction against
    /// raw/palette/delta and pick the lowest-entropy transform per primitive.
    #[default]
    Auto,
    /// Disable face-normal prediction (faster encode, still uses parallelogram/delta/palette).
    Off,
}

/// Embedded image handling policy for the lossless GLB filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GlbImageMode {
    /// Automatically apply bit-exact JPEG DCT entropy transcoding (and pixel-exact
    /// canonical PNG unwrapping when `reorder` is enabled).
    #[default]
    Lossless,
    /// Pass embedded PNG/JPEG blobs through verbatim (faster, GLBF v1 behavior).
    Raw,
}

/// Configuration for [`crate::codec::filters::glb::GlbFilter`] / [`crate::codec::filters::glb::GlbCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlbOptions {
    /// When `false` (default), output is **100% bit-exact lossless** (every byte
    /// of the original `.glb` is restored identically, passing BLAKE3/CRC-32).
    ///
    /// When `true` (`glb:reorder`), triangle-indexed primitives are canonicalized
    /// into triangle-discovery vertex order, eliminating the vertex permutation
    /// stream (~1.8–2.0 MB saved per scrambled 750K-vertex mesh) and enabling
    /// pixel-exact canonical PNG unwrapping while keeping 100% valid,
    /// identical-geometry glTF 2.0 files.
    pub reorder: bool,
    /// Face-normal prediction policy.
    pub normal_mode: GlbNormalMode,
    /// Embedded image transform policy (`Lossless` by default).
    pub image_mode: GlbImageMode,
    /// Fast mode: skips palette/angle/image probes for maximum encode throughput.
    pub fast: bool,
}

impl Default for GlbOptions {
    fn default() -> Self {
        Self {
            reorder: false,
            normal_mode: GlbNormalMode::Auto,
            image_mode: GlbImageMode::Lossless,
            fast: false,
        }
    }
}

// ── Bijective IEEE-754 <-> Ordered u32 & ZigZag ───────────────────────────────

/// Bijectively map any IEEE-754 `f32` bit pattern to a monotonically ordered `u32`.
///
/// Preserves all `2^32` bit patterns identically (including `-0.0`, `+0.0`,
/// subnormals, `±Inf`, and every NaN payload).
#[inline]
pub fn f32_to_ord(bits: u32) -> u32 {
    let mask = ((bits as i32) >> 31) as u32;
    bits ^ (mask | 0x8000_0000)
}

/// Exact inverse of [`f32_to_ord`].
#[inline]
pub fn ord_to_f32(ord: u32) -> u32 {
    let mask = (ord >> 31).wrapping_sub(1) | 0x8000_0000;
    ord ^ mask
}

#[inline]
pub fn zigzag_encode_i32(d: i32) -> u32 {
    ((d << 1) ^ (d >> 31)) as u32
}

#[inline]
pub fn zigzag_decode_i32(z: u32) -> i32 {
    ((z >> 1) as i32) ^ -((z & 1) as i32)
}

#[inline]
pub fn zigzag_encode_i16(d: i16) -> u16 {
    ((d << 1) ^ (d >> 15)) as u16
}

#[inline]
pub fn zigzag_decode_i16(z: u16) -> i16 {
    ((z >> 1) as i16) ^ -((z & 1) as i16)
}

#[inline]
pub fn zigzag_encode_i8(d: i8) -> u8 {
    ((d << 1) ^ (d >> 7)) as u8
}

#[inline]
pub fn zigzag_decode_i8(z: u8) -> i8 {
    ((z >> 1) as i8) ^ -((z & 1) as i8)
}

/// Sanitize a predicted `f32` so non-finite results deterministically fall back
/// to `0.0f32` on both encoder and decoder.
#[inline]
pub fn pred_f32_ord(v: f32) -> u32 {
    if v.is_finite() {
        f32_to_ord(v.to_bits())
    } else {
        f32_to_ord(0.0f32.to_bits())
    }
}

// ── Varint I/O (LEB128 u64) ───────────────────────────────────────────────────

#[inline]
pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
pub fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= input.len() {
            return Err(glb_err("unexpected EOF reading varint"));
        }
        let b = input[*pos];
        *pos += 1;
        if shift >= 64 || (shift == 63 && b > 1) {
            return Err(glb_err("varint overflow"));
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

#[inline]
pub fn read_u8(input: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= input.len() {
        return Err(glb_err("unexpected EOF reading u8"));
    }
    let b = input[*pos];
    *pos += 1;
    Ok(b)
}

#[inline]
pub fn read_u32_le(input: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > input.len() {
        return Err(glb_err("unexpected EOF reading u32"));
    }
    let v = u32::from_le_bytes(input[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

#[inline]
pub fn read_slice<'a>(input: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| glb_err("slice length overflow"))?;
    if end > input.len() {
        return Err(glb_err(format!(
            "unexpected EOF reading {len} bytes at offset {}",
            *pos
        )));
    }
    let s = &input[*pos..end];
    *pos = end;
    Ok(s)
}

pub fn glb_err(msg: impl Into<String>) -> ArcError {
    ArcError::Codec {
        codec: "glb",
        message: msg.into(),
    }
}

pub fn component_size(comp_type: u16) -> Option<usize> {
    match comp_type {
        COMP_I8 | COMP_U8 => Some(1),
        COMP_I16 | COMP_U16 => Some(2),
        COMP_U32 | COMP_F32 => Some(4),
        _ => None,
    }
}

// ── Byte-Plane Transpose / Untranspose ────────────────────────────────────────

/// Pack `vals` into `nbytes` (1..=4) byte planes ordered MSB-first (`p_{n-1}..p_0`).
pub fn pack_u32_planes(vals: &[u32], nbytes: usize, out: &mut Vec<u8>) {
    debug_assert!((1..=4).contains(&nbytes));
    let n = vals.len();
    out.reserve(n * nbytes);
    for b in (0..nbytes).rev() {
        let shift = b * 8;
        for &v in vals {
            out.push((v >> shift) as u8);
        }
    }
}

/// Unpack `nbytes` (1..=4) MSB-first byte planes into `count` `u32` values.
pub fn unpack_u32_planes(
    input: &[u8],
    pos: &mut usize,
    count: usize,
    nbytes: usize,
    out: &mut Vec<u32>,
) -> Result<()> {
    if !(1..=4).contains(&nbytes) {
        return Err(glb_err(format!("invalid plane byte width {nbytes}")));
    }
    let total = count
        .checked_mul(nbytes)
        .ok_or_else(|| glb_err("plane size overflow"))?;
    let bytes = read_slice(input, pos, total)?;
    out.clear();
    out.resize(count, 0);
    for plane_idx in 0..nbytes {
        let shift = (nbytes - 1 - plane_idx) * 8;
        let plane = &bytes[plane_idx * count..(plane_idx + 1) * count];
        for (dst, &b) in out.iter_mut().zip(plane.iter()) {
            *dst |= (b as u32) << shift;
        }
    }
    Ok(())
}

/// Pack `count` elements of `elem_bytes` width into `elem_bytes` byte planes
/// (byte `elem_bytes - 1` down to `0`).
pub fn pack_byte_planes(raw: &[u8], elem_bytes: usize, out: &mut Vec<u8>) {
    let n = raw.len() / elem_bytes;
    out.reserve(n * elem_bytes);
    for b in (0..elem_bytes).rev() {
        let mut idx = b;
        for _ in 0..n {
            out.push(raw[idx]);
            idx += elem_bytes;
        }
    }
}

/// Unpack `elem_bytes` byte planes (stored `elem_bytes - 1` down to `0`) into `out`.
pub fn unpack_byte_planes(
    input: &[u8],
    pos: &mut usize,
    count: usize,
    elem_bytes: usize,
    out: &mut [u8],
) -> Result<()> {
    let total = count
        .checked_mul(elem_bytes)
        .ok_or_else(|| glb_err("byte plane size overflow"))?;
    if out.len() < total {
        return Err(glb_err("output buffer too small for byte planes"));
    }
    let bytes = read_slice(input, pos, total)?;
    for plane_idx in 0..elem_bytes {
        let b = elem_bytes - 1 - plane_idx;
        let plane = &bytes[plane_idx * count..(plane_idx + 1) * count];
        let mut idx = b;
        for &val in plane {
            out[idx] = val;
            idx += elem_bytes;
        }
    }
    Ok(())
}

// ── Deterministic Cross-Platform Face-Normal Predictor ────────────────────────

/// Pure-Rust deterministic `acos(x)` polynomial using only IEEE-754 `+ - * / sqrt`.
/// Guarantees bit-identical output across Windows/Linux/macOS and x86/ARM.
#[inline]
pub fn acos_deterministic(x: f64) -> f64 {
    let xc = if x < -1.0 {
        -1.0
    } else if x > 1.0 {
        1.0
    } else {
        x
    };
    let neg = xc < 0.0;
    let a = if neg { -xc } else { xc };
    let mut r = -0.018_729_3_f64;
    r = r * a + 0.074_261_0_f64;
    r = r * a - 0.212_114_4_f64;
    r = r * a + 1.570_728_8_f64;
    r *= (1.0_f64 - a).sqrt();
    if neg {
        std::f64::consts::PI - r
    } else {
        r
    }
}

/// Compute vertex normals in canonical vertex order from decoded canonical
/// `POSITION` (`f32` bit patterns `[x, y, z]`) and canonical triangle indices.
///
/// Uses strict IEEE-754 `f64` arithmetic (no FMA contraction) so encoder and
/// decoder produce identical `f32` bit patterns on every CPU/OS.
pub fn compute_face_normals(
    pos_canon: &[[u32; 3]],
    canon_idxs: &[u32],
    submode: u8,
) -> Vec<[u32; 3]> {
    let nverts = pos_canon.len();
    let mut acc = vec![[0.0_f64; 3]; nverts];
    let ntris = canon_idxs.len() / 3;

    for t in 0..ntris {
        let a = canon_idxs[t * 3] as usize;
        let b = canon_idxs[t * 3 + 1] as usize;
        let c = canon_idxs[t * 3 + 2] as usize;
        if a >= nverts || b >= nverts || c >= nverts {
            continue;
        }
        let pa = [
            f32::from_bits(pos_canon[a][0]) as f64,
            f32::from_bits(pos_canon[a][1]) as f64,
            f32::from_bits(pos_canon[a][2]) as f64,
        ];
        let pb = [
            f32::from_bits(pos_canon[b][0]) as f64,
            f32::from_bits(pos_canon[b][1]) as f64,
            f32::from_bits(pos_canon[b][2]) as f64,
        ];
        let pc = [
            f32::from_bits(pos_canon[c][0]) as f64,
            f32::from_bits(pos_canon[c][1]) as f64,
            f32::from_bits(pos_canon[c][2]) as f64,
        ];

        let ux = pb[0] - pa[0];
        let uy = pb[1] - pa[1];
        let uz = pb[2] - pa[2];
        let vx = pc[0] - pa[0];
        let vy = pc[1] - pa[1];
        let vz = pc[2] - pa[2];

        let mut fx = uy * vz - uz * vy;
        let mut fy = uz * vx - ux * vz;
        let mut fz = ux * vy - uy * vx;

        match submode {
            NORMAL_SUB_AREA => {
                acc[a][0] += fx;
                acc[a][1] += fy;
                acc[a][2] += fz;
                acc[b][0] += fx;
                acc[b][1] += fy;
                acc[b][2] += fz;
                acc[c][0] += fx;
                acc[c][1] += fy;
                acc[c][2] += fz;
            }
            NORMAL_SUB_UNIT => {
                let len = (fx * fx + fy * fy + fz * fz).sqrt();
                if len > 0.0 {
                    fx /= len;
                    fy /= len;
                    fz /= len;
                }
                acc[a][0] += fx;
                acc[a][1] += fy;
                acc[a][2] += fz;
                acc[b][0] += fx;
                acc[b][1] += fy;
                acc[b][2] += fz;
                acc[c][0] += fx;
                acc[c][1] += fy;
                acc[c][2] += fz;
            }
            NORMAL_SUB_ANGLE => {
                let len = (fx * fx + fy * fy + fz * fz).sqrt();
                if len > 0.0 {
                    fx /= len;
                    fy /= len;
                    fz /= len;
                }
                let bcx = pc[0] - pb[0];
                let bcy = pc[1] - pb[1];
                let bcz = pc[2] - pb[2];
                let lab = (ux * ux + uy * uy + uz * uz).sqrt();
                let lac = (vx * vx + vy * vy + vz * vz).sqrt();
                let lbc = (bcx * bcx + bcy * bcy + bcz * bcz).sqrt();
                let wa = if lab > 0.0 && lac > 0.0 {
                    acos_deterministic((ux * vx + uy * vy + uz * vz) / (lab * lac))
                } else {
                    0.0
                };
                let wb = if lab > 0.0 && lbc > 0.0 {
                    acos_deterministic((-ux * bcx - uy * bcy - uz * bcz) / (lab * lbc))
                } else {
                    0.0
                };
                let wc = (std::f64::consts::PI - wa - wb).max(0.0);
                acc[a][0] += fx * wa;
                acc[a][1] += fy * wa;
                acc[a][2] += fz * wa;
                acc[b][0] += fx * wb;
                acc[b][1] += fy * wb;
                acc[b][2] += fz * wb;
                acc[c][0] += fx * wc;
                acc[c][1] += fy * wc;
                acc[c][2] += fz * wc;
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(nverts);
    let default_n = [0.0f32.to_bits(), 0.0f32.to_bits(), 1.0f32.to_bits()];
    for v in &acc {
        let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
        if len > 0.0 && len.is_finite() {
            let nx = (v[0] / len) as f32;
            let ny = (v[1] / len) as f32;
            let nz = (v[2] / len) as f32;
            out.push([nx.to_bits(), ny.to_bits(), nz.to_bits()]);
        } else {
            out.push(default_n);
        }
    }
    out
}

// ── Fast Deterministic Open-Addressing Directed-Edge Map ──────────────────────

/// Maps directed half-edge `(a, b) -> opposite vertex c` in O(1) with zero
/// `RandomState` overhead and deterministic overwrite semantics.
pub struct EdgeOppMap {
    keys: Vec<u64>,
    vals: Vec<u32>,
    mask: usize,
    len: usize,
}

impl EdgeOppMap {
    const EMPTY: u64 = u64::MAX;

    pub fn with_capacity(expected_entries: usize) -> Self {
        let cap = (expected_entries.saturating_mul(2))
            .next_power_of_two()
            .max(16);
        Self {
            keys: vec![Self::EMPTY; cap],
            vals: vec![0; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn make_key(a: u32, b: u32) -> u64 {
        ((a as u64) << 32) | (b as u64)
    }

    #[inline]
    fn hash(k: u64) -> usize {
        let h = k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((h >> 32) ^ h) as usize
    }

    #[inline]
    pub fn get(&self, a: u32, b: u32) -> Option<u32> {
        let k = Self::make_key(a, b);
        if k == Self::EMPTY {
            return None;
        }
        let mut slot = Self::hash(k) & self.mask;
        loop {
            let cur = self.keys[slot];
            if cur == k {
                return Some(self.vals[slot]);
            }
            if cur == Self::EMPTY {
                return None;
            }
            slot = (slot + 1) & self.mask;
        }
    }

    #[inline]
    pub fn insert(&mut self, a: u32, b: u32, opp: u32) {
        let k = Self::make_key(a, b);
        if k == Self::EMPTY {
            return;
        }
        if (self.len + 1) * 10 >= self.keys.len() * 7 {
            self.grow();
        }
        let mut slot = Self::hash(k) & self.mask;
        loop {
            let cur = self.keys[slot];
            if cur == Self::EMPTY {
                self.keys[slot] = k;
                self.vals[slot] = opp;
                self.len += 1;
                return;
            }
            if cur == k {
                self.vals[slot] = opp;
                return;
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn grow(&mut self) {
        let new_cap = self.keys.len() * 2;
        let new_mask = new_cap - 1;
        let mut new_keys = vec![Self::EMPTY; new_cap];
        let mut new_vals = vec![0u32; new_cap];
        for i in 0..self.keys.len() {
            let k = self.keys[i];
            if k != Self::EMPTY {
                let mut slot = Self::hash(k) & new_mask;
                while new_keys[slot] != Self::EMPTY {
                    slot = (slot + 1) & new_mask;
                }
                new_keys[slot] = k;
                new_vals[slot] = self.vals[i];
            }
        }
        self.keys = new_keys;
        self.vals = new_vals;
        self.mask = new_mask;
    }
}

/// Compute parallelogram prediction plan `(pred_kind, a, b, c)` for each
/// canonical vertex `v in 0..nref` by traversing `canon_idxs` in triangle order.
///
/// Wait: since parallelogram uses the *exact* same rule on both encoder and
/// decoder, storing a lightweight helper that produces the per-vertex
/// predictor triplet `(a, b, c)` (using `u32::MAX` sentinel for missing refs)
/// lets us run the exact same topology walk once per primitive and reuse it
/// across `POSITION`, `TEXCOORD_*`, `TANGENT`, `COLOR_*`!
pub struct ParallelogramStep {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

pub fn build_parallelogram_plan(canon_idxs: &[u32], nref: usize) -> Vec<ParallelogramStep> {
    let mut plan = Vec::with_capacity(nref);
    plan.resize_with(nref, || ParallelogramStep {
        a: u32::MAX,
        b: u32::MAX,
        c: u32::MAX,
    });
    let mut seen = vec![false; nref];
    let ntris = canon_idxs.len() / 3;
    let mut edge_opp = EdgeOppMap::with_capacity(ntris.saturating_mul(3).min(4_000_000));

    for t in 0..ntris {
        let i0 = canon_idxs[t * 3];
        let i1 = canon_idxs[t * 3 + 1];
        let i2 = canon_idxs[t * 3 + 2];
        let corners = [(i0, i1, i2), (i1, i2, i0), (i2, i0, i1)];
        for (v, a, b) in corners {
            let vu = v as usize;
            if vu < nref && !seen[vu] {
                seen[vu] = true;
                let a_seen = (a as usize) < nref && seen[a as usize];
                let b_seen = (b as usize) < nref && seen[b as usize];
                if a_seen && b_seen {
                    if let Some(c) = edge_opp.get(b, a) {
                        plan[vu] = ParallelogramStep { a, b, c };
                    } else {
                        plan[vu] = ParallelogramStep {
                            a,
                            b: u32::MAX,
                            c: u32::MAX,
                        };
                    }
                } else if a_seen {
                    plan[vu] = ParallelogramStep {
                        a,
                        b: u32::MAX,
                        c: u32::MAX,
                    };
                } else if b_seen {
                    plan[vu] = ParallelogramStep {
                        a: b,
                        b: u32::MAX,
                        c: u32::MAX,
                    };
                } else if vu > 0 {
                    plan[vu] = ParallelogramStep {
                        a: (vu - 1) as u32,
                        b: u32::MAX,
                        c: u32::MAX,
                    };
                }
            }
        }
        edge_opp.insert(i0, i1, i2);
        edge_opp.insert(i1, i2, i0);
        edge_opp.insert(i2, i0, i1);
    }

    plan
}

/// Helper to read all bytes from a `Read` source safely.
pub fn read_all_bytes(r: &mut dyn Read) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)?;
    Ok(buf)
}

//! Pure-Rust GLB filter decoder.
//!
//! Intentionally compact (~380 LOC), zero-dependency, and requires no JSON
//! parser — compiled into both the full `arcmax` library and the minimal
//! `arcmax-sfx` self-extractor stub.

use crate::codec::filters::glb::jpeg_lossless::decode_jpeg_lossless;
use crate::codec::filters::glb::png_lossless::decode_png_lossless;
use crate::codec::filters::glb::wire::*;
use crate::error::Result;

const GLB_MAGIC: &[u8; 4] = b"glTF";
const CHUNK_JSON: &[u8; 4] = b"JSON";
const CHUNK_BIN: &[u8; 4] = b"BIN\0";

struct PrimAttrDesc {
    bin_offset: usize,
    bin_len: usize,
    comp_type: u16,
    num_comps: usize,
    mode: u8,
    submode: u8,
    order_canon: bool,
    is_position: bool,
}

struct PrimDesc {
    idx_bin_offset: usize,
    idx_bin_len: usize,
    idx_is_u32: bool,
    idx_mode: u8,
    idx_count: usize,
    nverts: usize,
    nref: usize,
    perm_mode: u8,
    perm_bytes: usize,
    attrs: Vec<PrimAttrDesc>,
}

struct StandaloneDesc {
    bin_offset: usize,
    bin_len: usize,
    comp_type: u16,
    elem_bytes: usize,
    mode: u8,
}

struct RawDesc {
    bin_offset: usize,
    bin_len: usize,
}

struct TranscodedImgDesc {
    bin_offset: usize,
    bin_len: usize,
    payload_len: usize,
}

/// Decode a `GLBF`-framed stream back into the exact original bytes (or
/// canonicalized `.glb` bytes when encoded with `glb:reorder`).
pub fn decode_stream(input: &[u8], output: &mut Vec<u8>) -> Result<()> {
    let mut pos = 0usize;
    let magic = read_slice(input, &mut pos, 4)?;
    if magic != GLBF_MAGIC {
        return Err(glb_err(format!("bad GLBF magic: {magic:02x?}")));
    }
    let ver = read_u8(input, &mut pos)?;
    if ver != GLBF_VERSION_V1 && ver != GLBF_VERSION {
        return Err(glb_err(format!("unsupported GLBF version {ver}")));
    }
    let _flags = read_u8(input, &mut pos)?;

    loop {
        let tag = read_u8(input, &mut pos)?;
        match tag {
            TAG_EOF => break,
            TAG_RAW => {
                let len = read_varint(input, &mut pos)? as usize;
                let bytes = read_slice(input, &mut pos, len)?;
                output.extend_from_slice(bytes);
            }
            TAG_GLB => {
                let orig_len = read_varint(input, &mut pos)? as usize;
                if orig_len > MAX_GLB_ORIG_LEN {
                    return Err(glb_err(format!("GLB orig_len {orig_len} exceeds cap")));
                }
                let payload_len = read_varint(input, &mut pos)? as usize;
                let payload = read_slice(input, &mut pos, payload_len)?;
                decode_one_glb(ver, payload, orig_len, output)?;
            }
            other => {
                return Err(glb_err(format!("unknown GLBF record tag 0x{other:02x}")));
            }
        }
    }

    Ok(())
}

fn decode_one_glb(
    ver: u8,
    payload: &[u8],
    expected_orig_len: usize,
    output: &mut Vec<u8>,
) -> Result<()> {
    let mut pos = 0usize;

    // 1. Container shell
    let glb_version = read_u32_le(payload, &mut pos)?;
    let json_len = read_varint(payload, &mut pos)? as usize;
    let json_bytes = read_slice(payload, &mut pos, json_len)?;
    let has_bin = read_u8(payload, &mut pos)? != 0;
    let bin_chunk_len = if has_bin {
        let l = read_varint(payload, &mut pos)? as usize;
        if l > MAX_BIN_LEN {
            return Err(glb_err(format!("GLB bin_chunk_len {l} exceeds cap")));
        }
        l
    } else {
        0
    };
    let extra_len = read_varint(payload, &mut pos)? as usize;
    let extra_chunks = read_slice(payload, &mut pos, extra_len)?;

    // 2. Region descriptors
    let num_regions = read_varint(payload, &mut pos)? as usize;
    if num_regions > MAX_REGIONS {
        return Err(glb_err(format!("region count {num_regions} exceeds cap")));
    }

    let mut prims = Vec::new();
    let mut standalones = Vec::new();
    let mut raws = Vec::new();
    let mut jpegs = Vec::new();
    let mut pngs = Vec::new();
    let mut images = Vec::new();

    for _ in 0..num_regions {
        let kind = read_u8(payload, &mut pos)?;
        match kind {
            REGION_RAW => {
                let bin_offset = read_varint(payload, &mut pos)? as usize;
                let bin_len = read_varint(payload, &mut pos)? as usize;
                check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                raws.push(RawDesc { bin_offset, bin_len });
            }
            REGION_IMAGE => {
                let bin_offset = read_varint(payload, &mut pos)? as usize;
                let bin_len = read_varint(payload, &mut pos)? as usize;
                check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                images.push(RawDesc { bin_offset, bin_len });
            }
            REGION_JPEG_LOSSLESS => {
                let bin_offset = read_varint(payload, &mut pos)? as usize;
                let bin_len = read_varint(payload, &mut pos)? as usize;
                let payload_len = read_varint(payload, &mut pos)? as usize;
                check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                jpegs.push(TranscodedImgDesc {
                    bin_offset,
                    bin_len,
                    payload_len,
                });
            }
            REGION_PNG_LOSSLESS => {
                let bin_offset = read_varint(payload, &mut pos)? as usize;
                let bin_len = read_varint(payload, &mut pos)? as usize;
                let payload_len = read_varint(payload, &mut pos)? as usize;
                check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                pngs.push(TranscodedImgDesc {
                    bin_offset,
                    bin_len,
                    payload_len,
                });
            }
            REGION_STANDALONE => {
                let bin_offset = read_varint(payload, &mut pos)? as usize;
                let bin_len = read_varint(payload, &mut pos)? as usize;
                check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                let comp_type = read_varint(payload, &mut pos)? as u16;
                let elem_bytes = read_varint(payload, &mut pos)? as usize;
                let mode = read_u8(payload, &mut pos)?;
                if elem_bytes == 0 || bin_len % elem_bytes != 0 {
                    return Err(glb_err("invalid standalone region stride"));
                }
                standalones.push(StandaloneDesc {
                    bin_offset,
                    bin_len,
                    comp_type,
                    elem_bytes,
                    mode,
                });
            }
            REGION_PRIM => {
                let idx_bin_offset = read_varint(payload, &mut pos)? as usize;
                let idx_is_u32 = read_u8(payload, &mut pos)? != 0;
                let idx_mode = if ver >= GLBF_VERSION {
                    read_u8(payload, &mut pos)?
                } else {
                    IDX_FIFO16
                };
                let idx_count = read_varint(payload, &mut pos)? as usize;
                if idx_count > MAX_INDICES || idx_count % 3 != 0 {
                    return Err(glb_err(format!("invalid index count {idx_count}")));
                }
                let idx_bin_len = idx_count
                    .checked_mul(if idx_is_u32 { 4 } else { 2 })
                    .ok_or_else(|| glb_err("index byte length overflow"))?;
                check_bounds(idx_bin_offset, idx_bin_len, bin_chunk_len)?;

                let nverts = read_varint(payload, &mut pos)? as usize;
                let nref = read_varint(payload, &mut pos)? as usize;
                if nverts > MAX_VERTICES || nref > nverts {
                    return Err(glb_err("invalid primitive vertex counts"));
                }
                let perm_mode = read_u8(payload, &mut pos)?;
                let perm_bytes = if perm_mode == PERM_DELTA_PLANES {
                    read_u8(payload, &mut pos)? as usize
                } else {
                    0
                };
                let nattrs = read_varint(payload, &mut pos)? as usize;
                if nattrs > MAX_ATTRS_PER_PRIM {
                    return Err(glb_err("too many attributes in primitive"));
                }
                let mut attrs = Vec::with_capacity(nattrs);
                for _ in 0..nattrs {
                    let bin_offset = read_varint(payload, &mut pos)? as usize;
                    let comp_type = read_varint(payload, &mut pos)? as u16;
                    let num_comps = read_u8(payload, &mut pos)? as usize;
                    let mode = read_u8(payload, &mut pos)?;
                    let submode = read_u8(payload, &mut pos)?;
                    let flags = read_u8(payload, &mut pos)?;
                    let order_canon = (flags & 1) != 0;
                    let is_position = (flags & 2) != 0;
                    let cs = component_size(comp_type)
                        .ok_or_else(|| glb_err(format!("unsupported comp_type {comp_type}")))?;
                    let elem_bytes = cs
                        .checked_mul(num_comps)
                        .ok_or_else(|| glb_err("attribute element size overflow"))?;
                    let bin_len = nverts
                        .checked_mul(elem_bytes)
                        .ok_or_else(|| glb_err("attribute byte length overflow"))?;
                    check_bounds(bin_offset, bin_len, bin_chunk_len)?;
                    attrs.push(PrimAttrDesc {
                        bin_offset,
                        bin_len,
                        comp_type,
                        num_comps,
                        mode,
                        submode,
                        order_canon,
                        is_position,
                    });
                }
                prims.push(PrimDesc {
                    idx_bin_offset,
                    idx_bin_len,
                    idx_is_u32,
                    idx_mode,
                    idx_count,
                    nverts,
                    nref,
                    perm_mode,
                    perm_bytes,
                    attrs,
                });
            }
            other => return Err(glb_err(format!("unknown region kind {other}"))),
        }
    }

    let mut bin_buf = vec![0u8; bin_chunk_len];

    // Section A: Decode canonical indices for all primitives.
    let mut prim_canon_idxs: Vec<Vec<u32>> = Vec::with_capacity(prims.len());
    for prim in &prims {
        let codes_len = read_varint(payload, &mut pos)? as usize;
        let codes = read_slice(payload, &mut pos, codes_len)?;
        let vdata_len = read_varint(payload, &mut pos)? as usize;
        let vdata = read_slice(payload, &mut pos, vdata_len)?;
        let canon = match prim.idx_mode {
            IDX_FIFO16 => decode_indices_fifo(codes, vdata, prim.idx_count, prim.nref)?,
            IDX_FIFO64 => decode_indices_fifo64(codes, vdata, prim.idx_count, prim.nref)?,
            other => return Err(glb_err(format!("unknown index mode {other}"))),
        };
        prim_canon_idxs.push(canon);
    }

    // Section B: Decode vertex permutations for all primitives.
    let mut prim_perms: Vec<Option<Vec<u32>>> = Vec::with_capacity(prims.len());
    for prim in &prims {
        match prim.perm_mode {
            PERM_IDENTITY | PERM_REORDER => prim_perms.push(None),
            PERM_DELTA_PLANES => {
                let mut zz = Vec::with_capacity(prim.nverts);
                unpack_u32_planes(payload, &mut pos, prim.nverts, prim.perm_bytes, &mut zz)?;
                let mut perm = Vec::with_capacity(prim.nverts);
                let mut prev = 0i32;
                for z in zz {
                    let v = prev.wrapping_add(zigzag_decode_i32(z));
                    if v < 0 || (v as usize) >= prim.nverts {
                        return Err(glb_err("permutation target out of bounds"));
                    }
                    perm.push(v as u32);
                    prev = v;
                }
                prim_perms.push(Some(perm));
            }
            other => return Err(glb_err(format!("unknown perm mode {other}"))),
        }
    }

    // Write decoded indices into bin_buf (scattering via perm if present).
    for (p_idx, prim) in prims.iter().enumerate() {
        let canon = &prim_canon_idxs[p_idx];
        let perm = prim_perms[p_idx].as_deref();
        let dst = &mut bin_buf[prim.idx_bin_offset..prim.idx_bin_offset + prim.idx_bin_len];
        if prim.idx_is_u32 {
            for (k, &ci) in canon.iter().enumerate() {
                let out_v = match perm {
                    Some(p) => p[ci as usize],
                    None => ci,
                };
                dst[k * 4..k * 4 + 4].copy_from_slice(&out_v.to_le_bytes());
            }
        } else {
            for (k, &ci) in canon.iter().enumerate() {
                let out_v = match perm {
                    Some(p) => p[ci as usize],
                    None => ci,
                };
                if out_v > u16::MAX as u32 {
                    return Err(glb_err("u16 index out of range after perm"));
                }
                dst[k * 2..k * 2 + 2].copy_from_slice(&(out_v as u16).to_le_bytes());
            }
        }
    }

    // Section C: Decode primitive attributes.
    for (p_idx, prim) in prims.iter().enumerate() {
        let canon_idxs = &prim_canon_idxs[p_idx];
        let perm = prim_perms[p_idx].as_deref();
        let needs_para = prim.attrs.iter().any(|a| a.mode == ATTR_PARALLELOGRAM);
        let para_plan = if needs_para {
            Some(build_parallelogram_plan(canon_idxs, prim.nref))
        } else {
            None
        };

        let mut pos_canon: Option<Vec<[u32; 3]>> = None;

        for attr in &prim.attrs {
            let cs = component_size(attr.comp_type).unwrap();
            let elem_bytes = cs * attr.num_comps;
            let mut decoded = vec![0u8; attr.bin_len];

            match attr.mode {
                ATTR_RAW => {
                    let raw = read_slice(payload, &mut pos, attr.bin_len)?;
                    decoded.copy_from_slice(raw);
                }
                ATTR_DELTA_PLANES => {
                    decode_delta_planes(
                        payload,
                        &mut pos,
                        prim.nverts,
                        attr.comp_type,
                        attr.num_comps,
                        &mut decoded,
                    )?;
                }
                ATTR_PARALLELOGRAM => {
                    if attr.comp_type != COMP_F32 {
                        return Err(glb_err("parallelogram requires f32"));
                    }
                    let plan = para_plan.as_ref().unwrap();
                    decode_parallelogram_f32(
                        payload,
                        &mut pos,
                        prim.nverts,
                        attr.num_comps,
                        plan,
                        &mut decoded,
                    )?;
                }
                ATTR_FACE_NORMAL => {
                    if attr.comp_type != COMP_F32 || attr.num_comps != 3 {
                        return Err(glb_err("face_normal requires VEC3:f32"));
                    }
                    let pos_c = pos_canon
                        .as_ref()
                        .ok_or_else(|| glb_err("face_normal requires decoded POSITION"))?;
                    let preds = compute_face_normals(pos_c, canon_idxs, attr.submode);
                    decode_face_normal_f32(payload, &mut pos, &preds, &mut decoded)?;
                }
                ATTR_DICT_PALETTE => {
                    decode_dict_palette(
                        payload,
                        &mut pos,
                        prim.nverts,
                        elem_bytes,
                        attr.submode,
                        &mut decoded,
                    )?;
                }
                other => return Err(glb_err(format!("unknown attr mode {other}"))),
            }

            // Capture canonical POSITION if needed by a subsequent FACE_NORMAL attribute.
            if attr.is_position && attr.comp_type == COMP_F32 && attr.num_comps == 3 {
                let mut pc = Vec::with_capacity(prim.nverts);
                if attr.order_canon {
                    for v in 0..prim.nverts {
                        let o = v * 12;
                        pc.push([
                            u32::from_le_bytes(decoded[o..o + 4].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 4..o + 8].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                } else if let Some(p) = perm {
                    for &orig_v in p {
                        let o = (orig_v as usize) * 12;
                        pc.push([
                            u32::from_le_bytes(decoded[o..o + 4].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 4..o + 8].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                } else {
                    for v in 0..prim.nverts {
                        let o = v * 12;
                        pc.push([
                            u32::from_le_bytes(decoded[o..o + 4].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 4..o + 8].try_into().unwrap()),
                            u32::from_le_bytes(decoded[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                }
                pos_canon = Some(pc);
            }

            // Scatter into bin_buf.
            let dst = &mut bin_buf[attr.bin_offset..attr.bin_offset + attr.bin_len];
            if attr.order_canon {
                if let Some(p) = perm {
                    for (c_idx, &orig_v) in p.iter().enumerate() {
                        let s = c_idx * elem_bytes;
                        let d = (orig_v as usize) * elem_bytes;
                        dst[d..d + elem_bytes].copy_from_slice(&decoded[s..s + elem_bytes]);
                    }
                } else {
                    dst.copy_from_slice(&decoded);
                }
            } else {
                dst.copy_from_slice(&decoded);
            }
        }
    }

    // Section D: Standalone structured BVs.
    for sa in &standalones {
        let dst = &mut bin_buf[sa.bin_offset..sa.bin_offset + sa.bin_len];
        let count = sa.bin_len / sa.elem_bytes;
        match sa.mode {
            ATTR_RAW => {
                let raw = read_slice(payload, &mut pos, sa.bin_len)?;
                dst.copy_from_slice(raw);
            }
            ATTR_DELTA_PLANES => {
                let cs = component_size(sa.comp_type).unwrap_or(1);
                if sa.elem_bytes % cs == 0 {
                    let num_comps = sa.elem_bytes / cs;
                    decode_delta_planes(payload, &mut pos, count, sa.comp_type, num_comps, dst)?;
                } else {
                    unpack_byte_planes(payload, &mut pos, count, sa.elem_bytes, dst)?;
                }
            }
            other => return Err(glb_err(format!("unknown standalone mode {other}"))),
        }
    }

    // Section E: Raw gaps / unclaimed spans.
    for r in &raws {
        let raw = read_slice(payload, &mut pos, r.bin_len)?;
        bin_buf[r.bin_offset..r.bin_offset + r.bin_len].copy_from_slice(raw);
    }

    // Section F1: Transcoded lossless JPEG & PNG payloads.
    for jp in &jpegs {
        let jlo = read_slice(payload, &mut pos, jp.payload_len)?;
        let mut restored = Vec::with_capacity(jp.bin_len);
        decode_jpeg_lossless(jlo, &mut restored)?;
        if restored.len() != jp.bin_len {
            return Err(glb_err(format!(
                "decoded lossless JPEG length {} != expected {}",
                restored.len(),
                jp.bin_len
            )));
        }
        bin_buf[jp.bin_offset..jp.bin_offset + jp.bin_len].copy_from_slice(&restored);
    }
    for pn in &pngs {
        let plo = read_slice(payload, &mut pos, pn.payload_len)?;
        let mut restored = Vec::with_capacity(pn.bin_len);
        decode_png_lossless(plo, &mut restored)?;
        if restored.len() != pn.bin_len {
            return Err(glb_err(format!(
                "decoded lossless PNG length {} != expected {}",
                restored.len(),
                pn.bin_len
            )));
        }
        bin_buf[pn.bin_offset..pn.bin_offset + pn.bin_len].copy_from_slice(&restored);
    }

    // Section F2: Untouched image blobs (placed last).
    for im in &images {
        let raw = read_slice(payload, &mut pos, im.bin_len)?;
        bin_buf[im.bin_offset..im.bin_offset + im.bin_len].copy_from_slice(raw);
    }

    if pos != payload.len() {
        return Err(glb_err(format!(
            "trailing bytes in GLB payload: consumed {pos} of {}",
            payload.len()
        )));
    }

    // Reconstruct exact GLB container.
    let total_len = 12
        + 8
        + json_bytes.len()
        + if has_bin { 8 + bin_buf.len() } else { 0 }
        + extra_chunks.len();
    if total_len != expected_orig_len {
        return Err(glb_err(format!(
            "reconstructed GLB length {total_len} != expected {expected_orig_len}"
        )));
    }

    output.reserve(total_len);
    output.extend_from_slice(GLB_MAGIC);
    output.extend_from_slice(&glb_version.to_le_bytes());
    output.extend_from_slice(&(total_len as u32).to_le_bytes());

    output.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    output.extend_from_slice(CHUNK_JSON);
    output.extend_from_slice(json_bytes);

    if has_bin {
        output.extend_from_slice(&(bin_buf.len() as u32).to_le_bytes());
        output.extend_from_slice(CHUNK_BIN);
        output.extend_from_slice(&bin_buf);
    }

    output.extend_from_slice(extra_chunks);
    Ok(())
}

fn check_bounds(offset: usize, len: usize, limit: usize) -> Result<()> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| glb_err("region offset overflow"))?;
    if end > limit {
        return Err(glb_err(format!(
            "region [{offset}..{end}] exceeds BIN length {limit}"
        )));
    }
    Ok(())
}

// ── Index FIFO Decoder ────────────────────────────────────────────────────────

fn decode_indices_fifo(
    codes: &[u8],
    vdata: &[u8],
    idx_count: usize,
    nref: usize,
) -> Result<Vec<u32>> {
    let ntris = idx_count / 3;
    let mut out = Vec::with_capacity(idx_count);
    let mut cpos = 0usize;
    let mut vpos = 0usize;

    let mut hwm: u32 = 0;
    let mut ef_a = [0u32; 16];
    let mut ef_b = [0u32; 16];
    let mut ef_pos: usize = 0;
    let mut vf = [0u32; 16];
    let mut vf_pos: usize = 0;

    let mut decode_v = |vc: u8, vf: &[u32; 16], vf_pos: usize, hwm: &mut u32| -> Result<u32> {
        let v = if vc == 0 {
            let cur = *hwm;
            *hwm = cur.wrapping_add(1);
            cur
        } else if vc <= 16 {
            vf[vf_pos.wrapping_sub(vc as usize) & 15]
        } else if vc == 17 {
            let u = read_varint(vdata, &mut vpos)?;
            let val = if (u & 1) == 0 {
                let d = (u >> 1) as u32;
                hwm.checked_sub(d)
                    .ok_or_else(|| glb_err("index delta underflow"))?
            } else {
                let d = (u >> 1) as u32;
                let v = hwm.wrapping_add(d);
                *hwm = v.wrapping_add(1);
                v
            };
            val
        } else {
            return Err(glb_err(format!("invalid vertex code {vc}")));
        };
        if (v as usize) >= nref {
            return Err(glb_err(format!("decoded index {v} >= nref {nref}")));
        }
        Ok(v)
    };

    for _ in 0..ntris {
        let tag = read_u8(codes, &mut cpos)?;
        let (a, b, c) = if (tag & 0x80) != 0 {
            let k = (tag & 0x0F) as usize;
            let rot = (tag >> 4) & 0x03;
            let e_idx = ef_pos.wrapping_sub(1 + k) & 15;
            let ea = ef_a[e_idx];
            let eb = ef_b[e_idx];
            let vc = read_u8(codes, &mut cpos)?;
            let third = decode_v(vc, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 15;
            match rot {
                0 => (eb, ea, third),
                1 => (third, eb, ea),
                2 => (ea, third, eb),
                _ => return Err(glb_err(format!("invalid edge rot {rot}"))),
            }
        } else {
            let c0 = read_u8(codes, &mut cpos)?;
            let v0 = decode_v(c0, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v0;
            vf_pos = (vf_pos + 1) & 15;

            let c1 = read_u8(codes, &mut cpos)?;
            let v1 = decode_v(c1, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v1;
            vf_pos = (vf_pos + 1) & 15;

            let c2 = read_u8(codes, &mut cpos)?;
            let v2 = decode_v(c2, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v2;
            vf_pos = (vf_pos + 1) & 15;

            (v0, v1, v2)
        };

        out.push(a);
        out.push(b);
        out.push(c);

        ef_a[ef_pos] = a;
        ef_b[ef_pos] = b;
        ef_pos = (ef_pos + 1) & 15;
        ef_a[ef_pos] = b;
        ef_b[ef_pos] = c;
        ef_pos = (ef_pos + 1) & 15;
        ef_a[ef_pos] = c;
        ef_b[ef_pos] = a;
        ef_pos = (ef_pos + 1) & 15;
    }

    if cpos != codes.len() || vpos != vdata.len() {
        return Err(glb_err("index stream trailing bytes"));
    }
    Ok(out)
}

fn decode_indices_fifo64(
    codes: &[u8],
    vdata: &[u8],
    idx_count: usize,
    nref: usize,
) -> Result<Vec<u32>> {
    let ntris = idx_count / 3;
    let mut out = Vec::with_capacity(idx_count);
    let mut cpos = 0usize;
    let mut vpos = 0usize;

    let mut hwm: u32 = 0;
    let mut ef_a = [0u32; 64];
    let mut ef_b = [0u32; 64];
    let mut ef_pos: usize = 0;
    let mut vf = [0u32; 64];
    let mut vf_pos: usize = 0;

    let mut decode_v = |vc: u8, vf: &[u32; 64], vf_pos: usize, hwm: &mut u32| -> Result<u32> {
        let v = if vc == 0 {
            let cur = *hwm;
            *hwm = cur.wrapping_add(1);
            cur
        } else if vc <= 64 {
            vf[vf_pos.wrapping_sub(vc as usize) & 63]
        } else if vc == 65 {
            let u = read_varint(vdata, &mut vpos)?;
            if (u & 1) == 0 {
                let d = (u >> 1) as u32;
                hwm.checked_sub(d)
                    .ok_or_else(|| glb_err("index delta underflow"))?
            } else {
                let d = (u >> 1) as u32;
                let v = hwm.wrapping_add(d);
                *hwm = v.wrapping_add(1);
                v
            }
        } else {
            return Err(glb_err(format!("invalid fifo64 vertex code {vc}")));
        };
        if (v as usize) >= nref {
            return Err(glb_err(format!("decoded index {v} >= nref {nref}")));
        }
        Ok(v)
    };

    for _ in 0..ntris {
        let tag = read_u8(codes, &mut cpos)?;
        let (a, b, c) = if tag < 0xC0 {
            let rot = tag >> 6;
            let k = (tag & 0x3F) as usize;
            let e_idx = ef_pos.wrapping_sub(1 + k) & 63;
            let ea = ef_a[e_idx];
            let eb = ef_b[e_idx];
            let third = hwm;
            hwm = hwm.wrapping_add(1);
            if (third as usize) >= nref {
                return Err(glb_err(format!("decoded index {third} >= nref {nref}")));
            }
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 63;
            match rot {
                0 => (eb, ea, third),
                1 => (third, eb, ea),
                _ => (ea, third, eb),
            }
        } else if tag == 0xFE {
            let ebyte = read_u8(codes, &mut cpos)?;
            let rot = ebyte >> 6;
            let k = (ebyte & 0x3F) as usize;
            let e_idx = ef_pos.wrapping_sub(1 + k) & 63;
            let ea = ef_a[e_idx];
            let eb = ef_b[e_idx];
            let vc = read_u8(codes, &mut cpos)?;
            let third = decode_v(vc, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 63;
            match rot {
                0 => (eb, ea, third),
                1 => (third, eb, ea),
                2 => (ea, third, eb),
                _ => return Err(glb_err(format!("invalid fifo64 edge rot {rot}"))),
            }
        } else if tag == 0xFF {
            let c0 = read_u8(codes, &mut cpos)?;
            let v0 = decode_v(c0, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v0;
            vf_pos = (vf_pos + 1) & 63;

            let c1 = read_u8(codes, &mut cpos)?;
            let v1 = decode_v(c1, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v1;
            vf_pos = (vf_pos + 1) & 63;

            let c2 = read_u8(codes, &mut cpos)?;
            let v2 = decode_v(c2, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = v2;
            vf_pos = (vf_pos + 1) & 63;

            (v0, v1, v2)
        } else {
            return Err(glb_err(format!("invalid fifo64 triangle tag 0x{tag:02x}")));
        };

        out.push(a);
        out.push(b);
        out.push(c);

        ef_a[ef_pos] = a;
        ef_b[ef_pos] = b;
        ef_pos = (ef_pos + 1) & 63;
        ef_a[ef_pos] = b;
        ef_b[ef_pos] = c;
        ef_pos = (ef_pos + 1) & 63;
        ef_a[ef_pos] = c;
        ef_b[ef_pos] = a;
        ef_pos = (ef_pos + 1) & 63;
    }

    if cpos != codes.len() || vpos != vdata.len() {
        return Err(glb_err("fifo64 index stream trailing bytes"));
    }
    Ok(out)
}

// ── Attribute Decoders ────────────────────────────────────────────────────────

fn decode_delta_planes(
    payload: &[u8],
    pos: &mut usize,
    count: usize,
    comp_type: u16,
    num_comps: usize,
    out: &mut [u8],
) -> Result<()> {
    let cs = component_size(comp_type)
        .ok_or_else(|| glb_err(format!("unsupported comp_type {comp_type}")))?;
    let elem_bytes = cs * num_comps;

    match comp_type {
        COMP_F32 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                unpack_u32_planes(payload, pos, count, 4, &mut zz)?;
                let mut prev_ord = f32_to_ord(0.0f32.to_bits());
                for (i, &z) in zz.iter().enumerate() {
                    let ord = prev_ord.wrapping_add(zigzag_decode_i32(z) as u32);
                    let bits = ord_to_f32(ord);
                    let off = i * elem_bytes + c * 4;
                    out[off..off + 4].copy_from_slice(&bits.to_le_bytes());
                    prev_ord = ord;
                }
            }
        }
        COMP_U32 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                unpack_u32_planes(payload, pos, count, 4, &mut zz)?;
                let mut prev = 0u32;
                for (i, &z) in zz.iter().enumerate() {
                    let v = prev.wrapping_add(zigzag_decode_i32(z) as u32);
                    let off = i * elem_bytes + c * 4;
                    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
                    prev = v;
                }
            }
        }
        COMP_U16 | COMP_I16 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                unpack_u32_planes(payload, pos, count, 2, &mut zz)?;
                let mut prev = 0u16;
                for (i, &z) in zz.iter().enumerate() {
                    let v = prev.wrapping_add(zigzag_decode_i16(z as u16) as u16);
                    let off = i * elem_bytes + c * 2;
                    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
                    prev = v;
                }
            }
        }
        COMP_U8 | COMP_I8 => {
            for c in 0..num_comps {
                let plane = read_slice(payload, pos, count)?;
                let mut prev = 0u8;
                for (i, &z) in plane.iter().enumerate() {
                    let v = prev.wrapping_add(zigzag_decode_i8(z) as u8);
                    out[i * elem_bytes + c] = v;
                    prev = v;
                }
            }
        }
        _ => return Err(glb_err(format!("unsupported delta comp_type {comp_type}"))),
    }

    Ok(())
}

fn decode_parallelogram_f32(
    payload: &[u8],
    pos: &mut usize,
    nverts: usize,
    num_comps: usize,
    plan: &[ParallelogramStep],
    out: &mut [u8],
) -> Result<()> {
    let elem_bytes = num_comps * 4;
    let mut zz = Vec::with_capacity(nverts);
    let mut recon_bits = vec![0u32; nverts];

    for c in 0..num_comps {
        unpack_u32_planes(payload, pos, nverts, 4, &mut zz)?;
        for v in 0..nverts {
            let pred_ord = if v < plan.len() {
                let st = &plan[v];
                let a = st.a as usize;
                let b = st.b as usize;
                let cc = st.c as usize;
                if a < v && b < v && cc < v {
                    let pf = (f32::from_bits(recon_bits[a]) + f32::from_bits(recon_bits[b]))
                        - f32::from_bits(recon_bits[cc]);
                    pred_f32_ord(pf)
                } else if a < v {
                    f32_to_ord(recon_bits[a])
                } else {
                    f32_to_ord(0.0f32.to_bits())
                }
            } else if v > 0 {
                f32_to_ord(recon_bits[v - 1])
            } else {
                f32_to_ord(0.0f32.to_bits())
            };

            let ord = pred_ord.wrapping_add(zigzag_decode_i32(zz[v]) as u32);
            let bits = ord_to_f32(ord);
            recon_bits[v] = bits;
            let off = v * elem_bytes + c * 4;
            out[off..off + 4].copy_from_slice(&bits.to_le_bytes());
        }
    }
    Ok(())
}

fn decode_face_normal_f32(
    payload: &[u8],
    pos: &mut usize,
    preds: &[[u32; 3]],
    out: &mut [u8],
) -> Result<()> {
    let nverts = preds.len();
    let mut zz = Vec::with_capacity(nverts);
    for c in 0..3 {
        unpack_u32_planes(payload, pos, nverts, 4, &mut zz)?;
        for v in 0..nverts {
            let pred_ord = f32_to_ord(preds[v][c]);
            let ord = pred_ord.wrapping_add(zigzag_decode_i32(zz[v]) as u32);
            let bits = ord_to_f32(ord);
            let off = v * 12 + c * 4;
            out[off..off + 4].copy_from_slice(&bits.to_le_bytes());
        }
    }
    Ok(())
}

fn decode_dict_palette(
    payload: &[u8],
    pos: &mut usize,
    nverts: usize,
    elem_bytes: usize,
    idx_bytes: u8,
    out: &mut [u8],
) -> Result<()> {
    let pal_len = read_varint(payload, pos)? as usize;
    if pal_len == 0 || pal_len > nverts {
        return Err(glb_err(format!("invalid palette size {pal_len}")));
    }
    let pal_byte_len = pal_len
        .checked_mul(elem_bytes)
        .ok_or_else(|| glb_err("palette byte size overflow"))?;
    let pal_bytes = read_slice(payload, pos, pal_byte_len)?;

    let mut zz = Vec::with_capacity(nverts);
    unpack_u32_planes(payload, pos, nverts, idx_bytes as usize, &mut zz)?;
    let mut prev = 0i32;
    for (v, &z) in zz.iter().enumerate() {
        let idx = prev.wrapping_add(zigzag_decode_i32(z));
        if idx < 0 || (idx as usize) >= pal_len {
            return Err(glb_err("palette index out of bounds"));
        }
        let s = (idx as usize) * elem_bytes;
        let d = v * elem_bytes;
        out[d..d + elem_bytes].copy_from_slice(&pal_bytes[s..s + elem_bytes]);
        prev = idx;
    }
    Ok(())
}

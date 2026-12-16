//! Pure-Rust GLB filter encoder (scanner, canonical index coder, adaptive
//! attribute predictors, and optional in-place `glb:reorder` canonicalizer).

use std::collections::HashMap;

use crate::codec::filters::glb::jpeg_lossless::encode_jpeg_lossless;
use crate::codec::filters::glb::parse_glb::{parse_glb, AccType, ParsedGlb, GLB_MAGIC};
#[cfg(feature = "deflate")]
use crate::codec::filters::glb::png_lossless::{canonicalize_png_exact_len, encode_png_lossless};
use crate::codec::filters::glb::wire::*;
use crate::error::Result;

const MIN_BIN_BYTES_TO_TRANSFORM: usize = 256;
const SAMPLE_VERTS: usize = 16_384;

/// Encode an arbitrary byte stream (single `.glb`, solid block of multiple `.glb`s,
/// or mixed content) into a self-describing `GLBF` stream.
pub fn encode_stream(input: &[u8], opts: GlbOptions, output: &mut Vec<u8>) -> Result<()> {
    output.extend_from_slice(GLBF_MAGIC);
    output.push(GLBF_VERSION);
    output.push(0u8); // flags

    let mut pos = 0usize;
    let mut raw_start = 0usize;

    while pos + 20 <= input.len() {
        if &input[pos..pos + 4] == GLB_MAGIC
            && u32::from_le_bytes(input[pos + 4..pos + 8].try_into().unwrap()) == 2
        {
            if let Some(glb) = parse_glb(&input[pos..]) {
                if let Some(payload) = encode_one_glb(&glb, opts)? {
                    flush_raw(&input[raw_start..pos], output);
                    output.push(TAG_GLB);
                    write_varint(output, glb.total_len as u64);
                    write_varint(output, payload.len() as u64);
                    output.extend_from_slice(&payload);
                    pos += glb.total_len;
                    raw_start = pos;
                    continue;
                }
            }
        }
        pos += 1;
    }

    flush_raw(&input[raw_start..], output);
    output.push(TAG_EOF);
    Ok(())
}

/// Reorder a `.glb` file's uniquely-owned triangle primitives into canonical
/// discovery vertex order in-place (exact same vertex permutation omitted by
/// `GlbOptions { reorder: true }`).
///
/// The returned `.glb` has identical byte length, identical JSON chunk, and
/// identical geometry/normals/UVs per triangle, while allowing `glb` encoding
/// to achieve `PERM_IDENTITY` (0 bytes for vertex permutations) and pass
/// BLAKE3/CRC-32 integrity checks cleanly inside `.arc` archives.
///
/// Non-GLB inputs or GLBs without reorderable primitives are returned unchanged.
pub fn canonicalize_glb(input: &[u8]) -> Vec<u8> {
    canonicalize_glb_with_opts(input, &GlbOptions::default())
}

/// Canonicalize a `.glb` honoring [`GlbOptions::image_mode`]: when
/// `GlbImageMode::Raw` is set, embedded PNG bytes are left completely untouched.
pub fn canonicalize_glb_with_opts(input: &[u8], opts: &GlbOptions) -> Vec<u8> {
    let Some(glb) = parse_glb(input) else {
        return input.to_vec();
    };
    if glb.total_len != input.len() || has_unsupported_mesh_ext(&glb) {
        return input.to_vec();
    }
    let Some(bin) = glb.bin_bytes else {
        return input.to_vec();
    };
    if bin.len() < MIN_BIN_BYTES_TO_TRANSFORM {
        return input.to_vec();
    }

    let mut out = input.to_vec();
    let bin_start = 20 + glb.json_bytes.len() + 8;
    let bin_mut = &mut out[bin_start..bin_start + bin.len()];

    let bv_ref_counts = count_bv_refs(&glb);
    let mut claimed: Vec<(usize, usize)> = Vec::new();

    for mesh in &glb.meta.meshes {
        for prim in &mesh.primitives {
            let Some(plan) = inspect_primitive(&glb, bin, prim, &bv_ref_counts, &mut claimed)
            else {
                continue;
            };
            if !plan.all_prim_attrs_claimed {
                continue;
            }
            let (canon_idxs, full_perm, is_identity, _nref) =
                build_canonical_order(&plan.raw_indices, plan.nverts);
            if is_identity {
                continue;
            }

            // Rewrite index buffer with canonical indices.
            let idx_dst = &mut bin_mut[plan.idx_offset..plan.idx_offset + plan.idx_len];
            if plan.idx_is_u32 {
                for (k, &ci) in canon_idxs.iter().enumerate() {
                    idx_dst[k * 4..k * 4 + 4].copy_from_slice(&ci.to_le_bytes());
                }
            } else {
                for (k, &ci) in canon_idxs.iter().enumerate() {
                    idx_dst[k * 2..k * 2 + 2].copy_from_slice(&(ci as u16).to_le_bytes());
                }
            }

            // Rewrite every attribute buffer into canonical vertex order.
            for attr in &plan.attrs {
                let src = &bin[attr.bin_offset..attr.bin_offset + attr.bin_len];
                let dst = &mut bin_mut[attr.bin_offset..attr.bin_offset + attr.bin_len];
                let eb = attr.elem_bytes;
                for (c_idx, &orig_v) in full_perm.iter().enumerate() {
                    let s = (orig_v as usize) * eb;
                    let d = c_idx * eb;
                    dst[d..d + eb].copy_from_slice(&src[s..s + eb]);
                }
            }
        }
    }

    // Also canonicalize embedded PNGs in-place (exact byte length via `aMXp`
    // ancillary chunk) so `glb:reorder` archives match BLAKE3/CRC-32 verbatim
    // when `REGION_PNG_LOSSLESS` unwraps PNG scanlines.
    #[cfg(feature = "deflate")]
    if opts.image_mode != GlbImageMode::Raw {
        for im in &glb.meta.images {
            if let Some(bvi) = im.buffer_view {
                if let Some(bv) = glb.meta.buffer_views.get(bvi) {
                    let end = bv.byte_offset.saturating_add(bv.byte_length);
                    if bv.buffer == 0 && bv.byte_length > 33 && end <= bin.len() {
                        let raw_img = &bin[bv.byte_offset..end];
                        if raw_img.starts_with(b"\x89PNG\r\n\x1a\n") {
                            if let Some(canon_png) = canonicalize_png_exact_len(raw_img) {
                                if canon_png.len() == bv.byte_length {
                                    bin_mut[bv.byte_offset..end].copy_from_slice(&canon_png);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = opts;
    out
}

fn flush_raw(slice: &[u8], output: &mut Vec<u8>) {
    if !slice.is_empty() {
        output.push(TAG_RAW);
        write_varint(output, slice.len() as u64);
        output.extend_from_slice(slice);
    }
}

fn has_unsupported_mesh_ext(glb: &ParsedGlb<'_>) -> bool {
    glb.meta.extensions_used.iter().any(|e| {
        e == "KHR_draco_mesh_compression" || e == "EXT_meshopt_compression"
    })
}

fn count_bv_refs(glb: &ParsedGlb<'_>) -> Vec<usize> {
    let mut counts = vec![0usize; glb.meta.buffer_views.len()];
    for acc in &glb.meta.accessors {
        if let Some(bvi) = acc.buffer_view {
            if bvi < counts.len() {
                counts[bvi] += 1;
            }
        }
    }
    for im in &glb.meta.images {
        if let Some(bvi) = im.buffer_view {
            if bvi < counts.len() {
                counts[bvi] += 1;
            }
        }
    }
    counts
}

// ── Disjoint Interval Claimer ─────────────────────────────────────────────────

fn can_claim(claimed: &[(usize, usize)], start: usize, end: usize, limit: usize) -> bool {
    if start >= end || end > limit {
        return false;
    }
    for &(s, e) in claimed {
        if start < e && end > s {
            return false;
        }
    }
    true
}

fn claim_interval(claimed: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    claimed.push((start, end));
    claimed.sort_unstable();
}

// ── Primitive Inspection & Planning ───────────────────────────────────────────

struct InspectedAttr {
    bin_offset: usize,
    bin_len: usize,
    comp_type: u16,
    num_comps: usize,
    elem_bytes: usize,
    is_position: bool,
    is_normal: bool,
}

struct InspectedPrim {
    idx_offset: usize,
    idx_len: usize,
    idx_is_u32: bool,
    raw_indices: Vec<u32>,
    nverts: usize,
    attrs: Vec<InspectedAttr>,
    all_prim_attrs_claimed: bool,
}

fn inspect_primitive(
    glb: &ParsedGlb<'_>,
    bin: &[u8],
    prim: &crate::codec::filters::glb::parse_glb::Primitive,
    bv_ref_counts: &[usize],
    claimed: &mut Vec<(usize, usize)>,
) -> Option<InspectedPrim> {
    // Only triangle lists (mode 4) with explicit index buffers.
    if prim.mode != 4 {
        return None;
    }
    let idx_acc_id = prim.indices?;
    let idx_acc = glb.meta.accessors.get(idx_acc_id)?;
    if idx_acc.has_sparse
        || idx_acc.acc_type != Some(AccType::Scalar)
        || idx_acc.count < 3
        || idx_acc.count % 3 != 0
        || idx_acc.count > MAX_INDICES
    {
        return None;
    }
    let idx_is_u32 = match idx_acc.component_type {
        COMP_U32 => true,
        COMP_U16 => false,
        _ => return None,
    };
    let idx_elem = if idx_is_u32 { 4 } else { 2 };
    let ibv_id = idx_acc.buffer_view?;
    let ibv = glb.meta.buffer_views.get(ibv_id)?;
    if ibv.buffer != 0 {
        return None;
    }
    if let Some(st) = ibv.byte_stride {
        if st != idx_elem {
            return None;
        }
    }
    let idx_offset = ibv.byte_offset.checked_add(idx_acc.byte_offset)?;
    let idx_len = idx_acc.count.checked_mul(idx_elem)?;
    if !can_claim(claimed, idx_offset, idx_offset + idx_len, bin.len()) {
        return None;
    }

    // Require a valid POSITION attribute to establish nverts.
    let pos_acc_id = prim
        .attributes
        .iter()
        .find(|(k, _)| k == "POSITION")
        .map(|(_, id)| *id)?;
    let pos_acc = glb.meta.accessors.get(pos_acc_id)?;
    let nverts = pos_acc.count;
    if nverts == 0 || nverts > MAX_VERTICES {
        return None;
    }

    // Read & bounds-check all indices against nverts.
    let idx_slice = &bin[idx_offset..idx_offset + idx_len];
    let mut raw_indices = Vec::with_capacity(idx_acc.count);
    if idx_is_u32 {
        for chunk in idx_slice.chunks_exact(4) {
            let v = u32::from_le_bytes(chunk.try_into().unwrap());
            if (v as usize) >= nverts {
                return None;
            }
            raw_indices.push(v);
        }
    } else {
        for chunk in idx_slice.chunks_exact(2) {
            let v = u16::from_le_bytes(chunk.try_into().unwrap()) as u32;
            if (v as usize) >= nverts {
                return None;
            }
            raw_indices.push(v);
        }
    }

    // Tentatively collect uniquely-owned tight attributes of this primitive.
    let mut staged_claims = vec![(idx_offset, idx_offset + idx_len)];
    let mut attrs = Vec::new();
    let mut all_prim_attrs_claimed = true;

    // Order: POSITION first, NORMAL second, then remaining attributes.
    let mut ordered_attrs: Vec<&(String, usize)> = prim.attributes.iter().collect();
    ordered_attrs.sort_by_key(|(k, _)| match k.as_str() {
        "POSITION" => 0u8,
        "NORMAL" => 1u8,
        _ => 2u8,
    });

    for (sem, acc_id) in ordered_attrs {
        let Some(acc) = glb.meta.accessors.get(*acc_id) else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let Some(bvi) = acc.buffer_view else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let Some(bv) = glb.meta.buffer_views.get(bvi) else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let Some(acc_type) = acc.acc_type else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let Some(cs) = component_size(acc.component_type) else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let num_comps = acc_type.num_components();
        let elem_bytes = cs * num_comps;
        if acc.has_sparse
            || acc.count != nverts
            || bv.buffer != 0
            || bv_ref_counts.get(bvi).copied().unwrap_or(0) != 1
            || bv.byte_stride.is_some_and(|st| st != elem_bytes)
        {
            all_prim_attrs_claimed = false;
            continue;
        }
        let Some(off) = bv.byte_offset.checked_add(acc.byte_offset) else {
            all_prim_attrs_claimed = false;
            continue;
        };
        let Some(len) = nverts.checked_mul(elem_bytes) else {
            all_prim_attrs_claimed = false;
            continue;
        };
        if !can_claim(claimed, off, off + len, bin.len())
            || !can_claim(&staged_claims, off, off + len, bin.len())
        {
            all_prim_attrs_claimed = false;
            continue;
        }
        staged_claims.push((off, off + len));
        attrs.push(InspectedAttr {
            bin_offset: off,
            bin_len: len,
            comp_type: acc.component_type,
            num_comps,
            elem_bytes,
            is_position: sem == "POSITION",
            is_normal: sem == "NORMAL",
        });
    }

    if attrs.len() > MAX_ATTRS_PER_PRIM {
        return None;
    }

    // Commit all claimed intervals.
    for (s, e) in staged_claims {
        claim_interval(claimed, s, e);
    }

    Some(InspectedPrim {
        idx_offset,
        idx_len,
        idx_is_u32,
        raw_indices,
        nverts,
        attrs,
        all_prim_attrs_claimed,
    })
}

fn build_canonical_order(raw_indices: &[u32], nverts: usize) -> (Vec<u32>, Vec<u32>, bool, usize) {
    let mut orig_to_canon = vec![u32::MAX; nverts];
    let mut full_perm = Vec::with_capacity(nverts);
    let mut canon_idxs = Vec::with_capacity(raw_indices.len());

    for &orig in raw_indices {
        let ou = orig as usize;
        let cid = if orig_to_canon[ou] == u32::MAX {
            let id = full_perm.len() as u32;
            orig_to_canon[ou] = id;
            full_perm.push(orig);
            id
        } else {
            orig_to_canon[ou]
        };
        canon_idxs.push(cid);
    }
    let nref = full_perm.len();

    // Append any unreferenced vertices so full_perm is always a full bijection 0..nverts.
    if nref < nverts {
        for v in 0..nverts {
            if orig_to_canon[v] == u32::MAX {
                full_perm.push(v as u32);
            }
        }
    }

    let is_identity = full_perm.iter().enumerate().all(|(i, &o)| i == o as usize);
    (canon_idxs, full_perm, is_identity, nref)
}

// ── Single-GLB Encoder ────────────────────────────────────────────────────────

struct EncodedPrimAttr {
    bin_offset: usize,
    comp_type: u16,
    num_comps: usize,
    mode: u8,
    submode: u8,
    order_canon: bool,
    is_position: bool,
    data: Vec<u8>,
}

struct EncodedPrim {
    idx_offset: usize,
    idx_is_u32: bool,
    idx_mode: u8,
    idx_count: usize,
    nverts: usize,
    nref: usize,
    perm_mode: u8,
    perm_bytes: usize,
    codes: Vec<u8>,
    vdata: Vec<u8>,
    perm_data: Vec<u8>,
    attrs: Vec<EncodedPrimAttr>,
}

struct EncodedStandalone {
    bin_offset: usize,
    bin_len: usize,
    comp_type: u16,
    elem_bytes: usize,
    mode: u8,
    data: Vec<u8>,
}

fn encode_one_glb(glb: &ParsedGlb<'_>, opts: GlbOptions) -> Result<Option<Vec<u8>>> {
    if has_unsupported_mesh_ext(glb) {
        return Ok(None);
    }
    let Some(bin) = glb.bin_bytes else {
        return Ok(None);
    };
    if bin.len() < MIN_BIN_BYTES_TO_TRANSFORM {
        return Ok(None);
    }

    let bv_ref_counts = count_bv_refs(glb);
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    let mut encoded_prims: Vec<EncodedPrim> = Vec::new();

    // 1. Claim & encode triangle mesh primitives.
    for mesh in &glb.meta.meshes {
        for prim in &mesh.primitives {
            let Some(ip) = inspect_primitive(glb, bin, prim, &bv_ref_counts, &mut claimed) else {
                continue;
            };
            let ep = encode_primitive(&ip, bin, opts);
            encoded_prims.push(ep);
        }
    }

    // 2. Claim embedded image bufferViews -> transcode baseline JPEGs (bit-exact)
    //    and canonical PNGs (pixel-exact in reorder mode) when image_mode == Lossless.
    let mut image_regions: Vec<(usize, usize)> = Vec::new();
    let mut jpeg_regions: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut png_regions: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let try_img_transcode = opts.image_mode == GlbImageMode::Lossless && !opts.fast;

    for im in &glb.meta.images {
        if let Some(bvi) = im.buffer_view {
            if let Some(bv) = glb.meta.buffer_views.get(bvi) {
                if bv.buffer == 0
                    && bv.byte_length > 0
                    && can_claim(
                        &claimed,
                        bv.byte_offset,
                        bv.byte_offset.saturating_add(bv.byte_length),
                        bin.len(),
                    )
                {
                    claim_interval(&mut claimed, bv.byte_offset, bv.byte_offset + bv.byte_length);
                    let raw_img = &bin[bv.byte_offset..bv.byte_offset + bv.byte_length];
                    if try_img_transcode && raw_img.starts_with(&[0xFF, 0xD8, 0xFF]) {
                        if let Some(jlo) = encode_jpeg_lossless(raw_img) {
                            jpeg_regions.push((bv.byte_offset, bv.byte_length, jlo));
                            continue;
                        }
                    }
                    #[cfg(feature = "deflate")]
                    if try_img_transcode && opts.reorder && raw_img.starts_with(b"\x89PNG\r\n\x1a\n")
                    {
                        if let Some(plo) = encode_png_lossless(raw_img) {
                            png_regions.push((bv.byte_offset, bv.byte_length, plo));
                            continue;
                        }
                    }
                    image_regions.push((bv.byte_offset, bv.byte_length));
                }
            }
        }
    }

    // 3. Claim remaining unclaimed structured accessors (animations, skins, interleaved BVs).
    let mut standalones: Vec<EncodedStandalone> = Vec::new();
    for acc in &glb.meta.accessors {
        let Some(bvi) = acc.buffer_view else { continue };
        let Some(bv) = glb.meta.buffer_views.get(bvi) else {
            continue;
        };
        if acc.has_sparse || bv.buffer != 0 || acc.count < 32 {
            continue;
        }
        let Some(cs) = component_size(acc.component_type) else {
            continue;
        };
        let Some(acc_type) = acc.acc_type else {
            continue;
        };
        let tight_eb = cs * acc_type.num_components();
        let elem_bytes = bv.byte_stride.unwrap_or(tight_eb);
        if elem_bytes == 0 {
            continue;
        }
        let (off, len) = if bv.byte_stride.is_some() {
            (bv.byte_offset, bv.byte_length)
        } else {
            let Some(o) = bv.byte_offset.checked_add(acc.byte_offset) else {
                continue;
            };
            let Some(l) = acc.count.checked_mul(elem_bytes) else {
                continue;
            };
            (o, l)
        };
        if len < 256 || len % elem_bytes != 0 || !can_claim(&claimed, off, off + len, bin.len()) {
            continue;
        }
        let raw = &bin[off..off + len];
        let count = len / elem_bytes;
        let mut delta_buf = Vec::new();
        if elem_bytes % cs == 0 && bv.byte_stride.is_none() {
            encode_delta_planes(raw, count, acc.component_type, acc_type.num_components(), &mut delta_buf);
        } else {
            pack_byte_planes(raw, elem_bytes, &mut delta_buf);
        }
        let raw_score = estimate_sample_score(raw, elem_bytes, false);
        let delta_score = estimate_sample_score(&delta_buf, elem_bytes, true);
        if delta_score * 100 < raw_score * 95 {
            claim_interval(&mut claimed, off, off + len);
            standalones.push(EncodedStandalone {
                bin_offset: off,
                bin_len: len,
                comp_type: if bv.byte_stride.is_none() {
                    acc.component_type
                } else {
                    COMP_U8
                },
                elem_bytes,
                mode: ATTR_DELTA_PLANES,
                data: delta_buf,
            });
        }
    }

    // If nothing in this GLB benefited from structured transforms, pass through as TAG_RAW.
    if encoded_prims.is_empty()
        && standalones.is_empty()
        && jpeg_regions.is_empty()
        && png_regions.is_empty()
    {
        return Ok(None);
    }

    // 4. Collect all unclaimed gaps in [0..bin.len()] as REGION_RAW so BIN is an exact partition.
    let mut raw_gaps: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for &(s, e) in &claimed {
        if s > cursor {
            raw_gaps.push((cursor, s - cursor));
        }
        cursor = cursor.max(e);
    }
    if cursor < bin.len() {
        raw_gaps.push((cursor, bin.len() - cursor));
    }

    // 5. Serialize GlbPayload (GLBF v2).
    let total_regions = encoded_prims.len()
        + standalones.len()
        + raw_gaps.len()
        + jpeg_regions.len()
        + png_regions.len()
        + image_regions.len();
    let mut out = Vec::with_capacity(bin.len() / 2 + glb.json_bytes.len() + 256);

    // Shell
    out.extend_from_slice(&glb.version.to_le_bytes());
    write_varint(&mut out, glb.json_bytes.len() as u64);
    out.extend_from_slice(glb.json_bytes);
    out.push(1u8); // has_bin
    write_varint(&mut out, bin.len() as u64);
    write_varint(&mut out, glb.extra_chunks.len() as u64);
    out.extend_from_slice(glb.extra_chunks);

    // Region table
    write_varint(&mut out, total_regions as u64);
    for ep in &encoded_prims {
        out.push(REGION_PRIM);
        write_varint(&mut out, ep.idx_offset as u64);
        out.push(if ep.idx_is_u32 { 1 } else { 0 });
        out.push(ep.idx_mode);
        write_varint(&mut out, ep.idx_count as u64);
        write_varint(&mut out, ep.nverts as u64);
        write_varint(&mut out, ep.nref as u64);
        out.push(ep.perm_mode);
        if ep.perm_mode == PERM_DELTA_PLANES {
            out.push(ep.perm_bytes as u8);
        }
        write_varint(&mut out, ep.attrs.len() as u64);
        for a in &ep.attrs {
            write_varint(&mut out, a.bin_offset as u64);
            write_varint(&mut out, a.comp_type as u64);
            out.push(a.num_comps as u8);
            out.push(a.mode);
            out.push(a.submode);
            let flags = (if a.order_canon { 1 } else { 0 }) | (if a.is_position { 2 } else { 0 });
            out.push(flags);
        }
    }
    for sa in &standalones {
        out.push(REGION_STANDALONE);
        write_varint(&mut out, sa.bin_offset as u64);
        write_varint(&mut out, sa.bin_len as u64);
        write_varint(&mut out, sa.comp_type as u64);
        write_varint(&mut out, sa.elem_bytes as u64);
        out.push(sa.mode);
    }
    for &(off, len) in &raw_gaps {
        out.push(REGION_RAW);
        write_varint(&mut out, off as u64);
        write_varint(&mut out, len as u64);
    }
    for (off, len, payload) in &jpeg_regions {
        out.push(REGION_JPEG_LOSSLESS);
        write_varint(&mut out, *off as u64);
        write_varint(&mut out, *len as u64);
        write_varint(&mut out, payload.len() as u64);
    }
    for (off, len, payload) in &png_regions {
        out.push(REGION_PNG_LOSSLESS);
        write_varint(&mut out, *off as u64);
        write_varint(&mut out, *len as u64);
        write_varint(&mut out, payload.len() as u64);
    }
    for &(off, len) in &image_regions {
        out.push(REGION_IMAGE);
        write_varint(&mut out, off as u64);
        write_varint(&mut out, len as u64);
    }

    // Section A: Canonical index streams
    for ep in &encoded_prims {
        write_varint(&mut out, ep.codes.len() as u64);
        out.extend_from_slice(&ep.codes);
        write_varint(&mut out, ep.vdata.len() as u64);
        out.extend_from_slice(&ep.vdata);
    }

    // Section B: Vertex permutations
    for ep in &encoded_prims {
        out.extend_from_slice(&ep.perm_data);
    }

    // Section C: Primitive attributes
    for ep in &encoded_prims {
        for a in &ep.attrs {
            out.extend_from_slice(&a.data);
        }
    }

    // Section D: Standalone BVs
    for sa in &standalones {
        out.extend_from_slice(&sa.data);
    }

    // Section E: Raw gaps
    for &(off, len) in &raw_gaps {
        out.extend_from_slice(&bin[off..off + len]);
    }

    // Section F1: Transcoded lossless JPEG & PNG payloads (compressible)
    for (_, _, payload) in &jpeg_regions {
        out.extend_from_slice(payload);
    }
    for (_, _, payload) in &png_regions {
        out.extend_from_slice(payload);
    }

    // Section F2: Untouched embedded image blobs (incompressible tail)
    for &(off, len) in &image_regions {
        out.extend_from_slice(&bin[off..off + len]);
    }

    Ok(Some(out))
}

// ── Primitive Encoder ─────────────────────────────────────────────────────────

fn encode_primitive(ip: &InspectedPrim, bin: &[u8], opts: GlbOptions) -> EncodedPrim {
    let (canon_idxs, full_perm, is_identity, nref) =
        build_canonical_order(&ip.raw_indices, ip.nverts);

    let (idx_mode, codes, vdata) = {
        let (c64, v64) = encode_indices_fifo64(&canon_idxs);
        if opts.fast {
            (IDX_FIFO64, c64, v64)
        } else {
            let (c16, v16) = encode_indices_fifo(&canon_idxs);
            if c64.len() + v64.len() <= c16.len() + v16.len() {
                (IDX_FIFO64, c64, v64)
            } else {
                (IDX_FIFO16, c16, v16)
            }
        }
    };

    let use_reorder = opts.reorder && ip.all_prim_attrs_claimed;
    let (perm_mode, perm_bytes, perm_data) = if use_reorder {
        (PERM_REORDER, 0, Vec::new())
    } else if is_identity {
        (PERM_IDENTITY, 0, Vec::new())
    } else {
        let pb = if ip.nverts < (1 << 23) { 3 } else { 4 };
        let mut deltas = Vec::with_capacity(ip.nverts);
        let mut prev = 0i32;
        for &v in &full_perm {
            let d = (v as i32).wrapping_sub(prev);
            deltas.push(zigzag_encode_i32(d));
            prev = v as i32;
        }
        let mut pd = Vec::with_capacity(ip.nverts * pb);
        pack_u32_planes(&deltas, pb, &mut pd);
        (PERM_DELTA_PLANES, pb, pd)
    };

    let has_f32_vec_attr = ip
        .attrs
        .iter()
        .any(|a| a.comp_type == COMP_F32 && (2..=4).contains(&a.num_comps));
    let para_plan = if has_f32_vec_attr && nref >= 16 {
        Some(build_parallelogram_plan(&canon_idxs, nref))
    } else {
        None
    };

    let mut pos_canon: Option<Vec<[u32; 3]>> = None;
    let mut encoded_attrs = Vec::with_capacity(ip.attrs.len());

    for attr in &ip.attrs {
        let raw_orig = &bin[attr.bin_offset..attr.bin_offset + attr.bin_len];
        // Gather canonical vertex order buffer.
        let canon_buf: Vec<u8> = if is_identity {
            raw_orig.to_vec()
        } else {
            let mut b = vec![0u8; attr.bin_len];
            let eb = attr.elem_bytes;
            for (c_idx, &orig_v) in full_perm.iter().enumerate() {
                let s = (orig_v as usize) * eb;
                let d = c_idx * eb;
                b[d..d + eb].copy_from_slice(&raw_orig[s..s + eb]);
            }
            b
        };

        if attr.is_position && attr.comp_type == COMP_F32 && attr.num_comps == 3 {
            let mut pc = Vec::with_capacity(ip.nverts);
            for v in 0..ip.nverts {
                let o = v * 12;
                pc.push([
                    u32::from_le_bytes(canon_buf[o..o + 4].try_into().unwrap()),
                    u32::from_le_bytes(canon_buf[o + 4..o + 8].try_into().unwrap()),
                    u32::from_le_bytes(canon_buf[o + 8..o + 12].try_into().unwrap()),
                ]);
            }
            pos_canon = Some(pc);
        }

        let chosen = select_and_encode_attr(
            attr,
            raw_orig,
            &canon_buf,
            ip.nverts,
            &canon_idxs,
            para_plan.as_deref(),
            pos_canon.as_deref(),
            use_reorder,
            opts,
        );
        encoded_attrs.push(chosen);
    }

    EncodedPrim {
        idx_offset: ip.idx_offset,
        idx_is_u32: ip.idx_is_u32,
        idx_mode,
        idx_count: ip.raw_indices.len(),
        nverts: ip.nverts,
        nref,
        perm_mode,
        perm_bytes,
        codes,
        vdata,
        perm_data,
        attrs: encoded_attrs,
    }
}

#[allow(clippy::too_many_arguments)]
fn select_and_encode_attr(
    attr: &InspectedAttr,
    raw_orig: &[u8],
    canon_buf: &[u8],
    nverts: usize,
    canon_idxs: &[u32],
    para_plan: Option<&[ParallelogramStep]>,
    pos_canon: Option<&[[u32; 3]]>,
    use_reorder: bool,
    opts: GlbOptions,
) -> EncodedPrimAttr {
    let sample_n = nverts.min(SAMPLE_VERTS);
    let eb = attr.elem_bytes;
    let raw_baseline = if use_reorder { canon_buf } else { raw_orig };

    // Estimate both local (sample) and global (whole-mesh stride) tuple uniqueness
    // so duplicate-heavy attributes (e.g., flat/quantized normals or hard-edge positions)
    // accurately reflect LZMA's multi-megabyte dictionary matches.
    let sample_unique = if eb >= 4 && sample_n >= 64 {
        count_unique_tuples(&raw_baseline[..sample_n * eb], eb)
    } else {
        sample_n
    };
    let global_unique_ratio = if eb >= 4 && nverts > sample_n {
        estimate_global_unique_ratio(raw_baseline, nverts, eb)
    } else {
        (sample_unique as f64) / (sample_n.max(1) as f64)
    };
    let sample_unique_ratio = (sample_unique as f64) / (sample_n.max(1) as f64);

    // Baseline score: RAW passthrough (adjusted for whole-mesh duplicate matches).
    let mut best_mode = ATTR_RAW;
    let mut best_submode = 0u8;
    let mut best_order_canon = use_reorder;
    let raw_sample_score = estimate_lz_entropy(&raw_baseline[..sample_n * eb]);
    let mut best_score = if global_unique_ratio < 0.70 && sample_unique_ratio > 0.01 {
        let scale = (global_unique_ratio / sample_unique_ratio).clamp(0.30, 1.0);
        ((raw_sample_score as f64) * scale) as usize
    } else {
        raw_sample_score
    };

    // Also test RAW in canonical order if not already canonical.
    if !use_reorder && canon_buf.as_ptr() != raw_orig.as_ptr() {
        let sc = estimate_lz_entropy(&canon_buf[..sample_n * eb]);
        let adj = if global_unique_ratio < 0.70 && sample_unique_ratio > 0.01 {
            let scale = (global_unique_ratio / sample_unique_ratio).clamp(0.30, 1.0);
            ((sc as f64) * scale) as usize
        } else {
            sc
        };
        if adj + (adj / 50) < best_score {
            best_score = adj;
            best_mode = ATTR_RAW;
            best_submode = 0;
            best_order_canon = true;
        }
    }

    // Candidate 1: DELTA_PLANES (canonical order).
    {
        let mut tmp = Vec::with_capacity(sample_n * eb);
        encode_delta_planes(
            &canon_buf[..sample_n * eb],
            sample_n,
            attr.comp_type,
            attr.num_comps,
            &mut tmp,
        );
        let sc = estimate_lz_entropy(&tmp);
        if sc * 100 < best_score * 97 {
            best_score = sc;
            best_mode = ATTR_DELTA_PLANES;
            best_submode = 0;
            best_order_canon = true;
        }
    }

    // Candidate 2: PARALLELOGRAM (f32 VEC2/VEC3/VEC4 in canonical order).
    if attr.comp_type == COMP_F32 && (2..=4).contains(&attr.num_comps) {
        if let Some(plan) = para_plan {
            let mut tmp = Vec::with_capacity(sample_n * eb);
            encode_parallelogram_f32(
                &canon_buf[..sample_n * eb],
                sample_n,
                attr.num_comps,
                plan,
                &mut tmp,
            );
            let sc = estimate_lz_entropy(&tmp);
            if sc * 100 < best_score * 97 {
                best_score = sc;
                best_mode = ATTR_PARALLELOGRAM;
                best_submode = 0;
                best_order_canon = true;
            }
        }
    }

    // Candidate 3: FACE_NORMAL (only for NORMAL:VEC3:f32 when POSITION is available).
    let mut cached_face_preds: Option<(u8, Vec<[u32; 3]>)> = None;
    if attr.is_normal
        && attr.comp_type == COMP_F32
        && attr.num_comps == 3
        && opts.normal_mode == GlbNormalMode::Auto
    {
        if let Some(pc) = pos_canon {
            let submodes: &[u8] = if opts.fast {
                &[NORMAL_SUB_AREA]
            } else {
                &[NORMAL_SUB_AREA, NORMAL_SUB_ANGLE]
            };
            for &sm in submodes {
                let preds = compute_face_normals(pc, canon_idxs, sm);
                let med_zz = median_normal_zz_error(&canon_buf[..sample_n * 12], &preds[..sample_n]);
                // Reject noisy face-normal predictions (e.g., flat/quantized normals)
                // that would destroy exact tuple repeats with floating-point rounding noise.
                if med_zz > 16_384 {
                    continue;
                }
                let mut tmp = Vec::with_capacity(sample_n * 12);
                encode_face_normal_f32(&canon_buf[..sample_n * 12], &preds[..sample_n], &mut tmp);
                let sc = estimate_lz_entropy(&tmp);
                if sc * 100 < best_score * 97 {
                    best_score = sc;
                    best_mode = ATTR_FACE_NORMAL;
                    best_submode = sm;
                    best_order_canon = true;
                    cached_face_preds = Some((sm, preds));
                    if med_zz <= 32 {
                        break; // Already near-exact (<=16 ULP median); skip AngleWeighted probe.
                    }
                }
            }
        }
    }

    // Candidate 4: DICT_PALETTE (when global mesh has high exact tuple duplication).
    if !opts.fast && eb >= 8 && sample_n >= 256 && global_unique_ratio < 0.55 {
        let mut tmp = Vec::new();
        let idx_b = encode_dict_palette(&canon_buf[..sample_n * eb], sample_n, eb, &mut tmp);
        let sc = estimate_lz_entropy(&tmp);
        if sc * 100 < best_score * 95 {
            best_score = sc;
            best_mode = ATTR_DICT_PALETTE;
            best_submode = idx_b;
            best_order_canon = true;
        }
    }
    let _ = best_score;

    // Materialize the winning mode across all `nverts`.
    let mut data = Vec::new();
    let mut final_submode = best_submode;
    match best_mode {
        ATTR_RAW => {
            if best_order_canon {
                data.extend_from_slice(canon_buf);
            } else {
                data.extend_from_slice(raw_orig);
            }
        }
        ATTR_DELTA_PLANES => {
            encode_delta_planes(canon_buf, nverts, attr.comp_type, attr.num_comps, &mut data);
        }
        ATTR_PARALLELOGRAM => {
            encode_parallelogram_f32(
                canon_buf,
                nverts,
                attr.num_comps,
                para_plan.unwrap(),
                &mut data,
            );
        }
        ATTR_FACE_NORMAL => {
            let preds = match cached_face_preds {
                Some((sm, p)) if sm == best_submode => p,
                _ => compute_face_normals(pos_canon.unwrap(), canon_idxs, best_submode),
            };
            encode_face_normal_f32(canon_buf, &preds, &mut data);
        }
        ATTR_DICT_PALETTE => {
            final_submode = encode_dict_palette(canon_buf, nverts, eb, &mut data);
        }
        _ => unreachable!(),
    }

    EncodedPrimAttr {
        bin_offset: attr.bin_offset,
        comp_type: attr.comp_type,
        num_comps: attr.num_comps,
        mode: best_mode,
        submode: final_submode,
        order_canon: best_order_canon,
        is_position: attr.is_position,
        data,
    }
}

// ── Index FIFO Encoder ────────────────────────────────────────────────────────

fn encode_indices_fifo(canon_idxs: &[u32]) -> (Vec<u8>, Vec<u8>) {
    let ntris = canon_idxs.len() / 3;
    let mut codes = Vec::with_capacity(ntris * 2);
    let mut vdata = Vec::with_capacity(ntris / 2);

    let mut hwm: u32 = 0;
    let mut ef_a = [u32::MAX; 16];
    let mut ef_b = [u32::MAX; 16];
    let mut ef_pos: usize = 0;
    let mut vf = [u32::MAX; 16];
    let mut vf_pos: usize = 0;

    let encode_v = |v: u32, vf: &[u32; 16], vf_pos: usize, hwm: &mut u32, vdata: &mut Vec<u8>| -> u8 {
        if v == *hwm {
            *hwm = v.wrapping_add(1);
            return 0;
        }
        for k in 0..16usize {
            if vf[vf_pos.wrapping_sub(1 + k) & 15] == v {
                return (1 + k) as u8;
            }
        }
        if v < *hwm {
            let d = (*hwm - v) as u64;
            write_varint(vdata, d << 1);
        } else {
            let d = (v - *hwm) as u64;
            write_varint(vdata, (d << 1) | 1);
            *hwm = v.wrapping_add(1);
        }
        17
    };

    for t in 0..ntris {
        let a = canon_idxs[t * 3];
        let b = canon_idxs[t * 3 + 1];
        let c = canon_idxs[t * 3 + 2];

        let mut matched: Option<(usize, u8)> = None;
        for k in 0..16usize {
            let e_idx = ef_pos.wrapping_sub(1 + k) & 15;
            let ea = ef_a[e_idx];
            let eb = ef_b[e_idx];
            if ea == b && eb == a {
                matched = Some((k, 0));
                break;
            }
            if ea == c && eb == b {
                matched = Some((k, 1));
                break;
            }
            if ea == a && eb == c {
                matched = Some((k, 2));
                break;
            }
        }

        if let Some((k, rot)) = matched {
            let third = match rot {
                0 => c,
                1 => a,
                _ => b,
            };
            let vc = encode_v(third, &vf, vf_pos, &mut hwm, &mut vdata);
            codes.push(0x80 | (rot << 4) | (k as u8));
            codes.push(vc);
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 15;
        } else {
            codes.push(0x00);
            for v in [a, b, c] {
                let vc = encode_v(v, &vf, vf_pos, &mut hwm, &mut vdata);
                codes.push(vc);
                vf[vf_pos] = v;
                vf_pos = (vf_pos + 1) & 15;
            }
        }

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

    (codes, vdata)
}

/// Upgraded GLBF v2 index coder: 64-entry edge FIFO + 64-entry vertex FIFO with
/// 1-byte fast-path opcodes whenever an edge matches and the third vertex is `hwm`.
fn encode_indices_fifo64(canon_idxs: &[u32]) -> (Vec<u8>, Vec<u8>) {
    let ntris = canon_idxs.len() / 3;
    let mut codes = Vec::with_capacity(ntris + ntris / 2);
    let mut vdata = Vec::with_capacity(ntris / 2);

    let mut hwm: u32 = 0;
    let mut ef_a = [u32::MAX; 64];
    let mut ef_b = [u32::MAX; 64];
    let mut ef_pos: usize = 0;
    let mut vf = [u32::MAX; 64];
    let mut vf_pos: usize = 0;

    let encode_v = |v: u32, vf: &[u32; 64], vf_pos: usize, hwm: &mut u32, vdata: &mut Vec<u8>| -> u8 {
        if v == *hwm {
            *hwm = v.wrapping_add(1);
            return 0;
        }
        for k in 0..64usize {
            if vf[vf_pos.wrapping_sub(1 + k) & 63] == v {
                return (1 + k) as u8;
            }
        }
        if v < *hwm {
            let d = (*hwm - v) as u64;
            write_varint(vdata, d << 1);
        } else {
            let d = (v - *hwm) as u64;
            write_varint(vdata, (d << 1) | 1);
            *hwm = v.wrapping_add(1);
        }
        65
    };

    for t in 0..ntris {
        let a = canon_idxs[t * 3];
        let b = canon_idxs[t * 3 + 1];
        let c = canon_idxs[t * 3 + 2];

        let mut matched: Option<(usize, u8)> = None;
        for k in 0..64usize {
            let e_idx = ef_pos.wrapping_sub(1 + k) & 63;
            let ea = ef_a[e_idx];
            let eb = ef_b[e_idx];
            if ea == b && eb == a {
                matched = Some((k, 0));
                break;
            }
            if ea == c && eb == b {
                matched = Some((k, 1));
                break;
            }
            if ea == a && eb == c {
                matched = Some((k, 2));
                break;
            }
        }

        if let Some((k, rot)) = matched {
            let third = match rot {
                0 => c,
                1 => a,
                _ => b,
            };
            if third == hwm {
                hwm = hwm.wrapping_add(1);
                // Single-byte fast path: rot in 0..=2, k in 0..=63 -> 0x00..=0xBF!
                codes.push((rot << 6) | (k as u8));
            } else {
                let vc = encode_v(third, &vf, vf_pos, &mut hwm, &mut vdata);
                codes.push(0xFE);
                codes.push((rot << 6) | (k as u8));
                codes.push(vc);
            }
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 63;
        } else {
            codes.push(0xFF);
            for v in [a, b, c] {
                let vc = encode_v(v, &vf, vf_pos, &mut hwm, &mut vdata);
                codes.push(vc);
                vf[vf_pos] = v;
                vf_pos = (vf_pos + 1) & 63;
            }
        }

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

    (codes, vdata)
}

// ── Attribute Encoders ────────────────────────────────────────────────────────

fn encode_delta_planes(
    src: &[u8],
    count: usize,
    comp_type: u16,
    num_comps: usize,
    out: &mut Vec<u8>,
) {
    let cs = component_size(comp_type).unwrap();
    let elem_bytes = cs * num_comps;
    match comp_type {
        COMP_F32 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                zz.clear();
                let mut prev_ord = f32_to_ord(0.0f32.to_bits());
                for i in 0..count {
                    let off = i * elem_bytes + c * 4;
                    let bits = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
                    let ord = f32_to_ord(bits);
                    let d = ord.wrapping_sub(prev_ord) as i32;
                    zz.push(zigzag_encode_i32(d));
                    prev_ord = ord;
                }
                pack_u32_planes(&zz, 4, out);
            }
        }
        COMP_U32 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                zz.clear();
                let mut prev = 0u32;
                for i in 0..count {
                    let off = i * elem_bytes + c * 4;
                    let v = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
                    let d = v.wrapping_sub(prev) as i32;
                    zz.push(zigzag_encode_i32(d));
                    prev = v;
                }
                pack_u32_planes(&zz, 4, out);
            }
        }
        COMP_U16 | COMP_I16 => {
            let mut zz = Vec::with_capacity(count);
            for c in 0..num_comps {
                zz.clear();
                let mut prev = 0u16;
                for i in 0..count {
                    let off = i * elem_bytes + c * 2;
                    let v = u16::from_le_bytes(src[off..off + 2].try_into().unwrap());
                    let d = v.wrapping_sub(prev) as i16;
                    zz.push(zigzag_encode_i16(d) as u32);
                    prev = v;
                }
                pack_u32_planes(&zz, 2, out);
            }
        }
        COMP_U8 | COMP_I8 => {
            out.reserve(count * num_comps);
            for c in 0..num_comps {
                let mut prev = 0u8;
                for i in 0..count {
                    let v = src[i * elem_bytes + c];
                    let d = v.wrapping_sub(prev) as i8;
                    out.push(zigzag_encode_i8(d));
                    prev = v;
                }
            }
        }
        _ => out.extend_from_slice(src),
    }
}

fn encode_parallelogram_f32(
    src: &[u8],
    nverts: usize,
    num_comps: usize,
    plan: &[ParallelogramStep],
    out: &mut Vec<u8>,
) {
    let elem_bytes = num_comps * 4;
    let mut vals = vec![0u32; nverts];
    let mut zz = Vec::with_capacity(nverts);

    for c in 0..num_comps {
        for v in 0..nverts {
            let off = v * elem_bytes + c * 4;
            vals[v] = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
        }
        zz.clear();
        for v in 0..nverts {
            let pred_ord = if v < plan.len() {
                let st = &plan[v];
                let a = st.a as usize;
                let b = st.b as usize;
                let cc = st.c as usize;
                if a < v && b < v && cc < v {
                    let pf = (f32::from_bits(vals[a]) + f32::from_bits(vals[b]))
                        - f32::from_bits(vals[cc]);
                    pred_f32_ord(pf)
                } else if a < v {
                    f32_to_ord(vals[a])
                } else {
                    f32_to_ord(0.0f32.to_bits())
                }
            } else if v > 0 {
                f32_to_ord(vals[v - 1])
            } else {
                f32_to_ord(0.0f32.to_bits())
            };
            let actual_ord = f32_to_ord(vals[v]);
            let d = actual_ord.wrapping_sub(pred_ord) as i32;
            zz.push(zigzag_encode_i32(d));
        }
        pack_u32_planes(&zz, 4, out);
    }
}

fn encode_face_normal_f32(src: &[u8], preds: &[[u32; 3]], out: &mut Vec<u8>) {
    let nverts = preds.len();
    let mut zz = Vec::with_capacity(nverts);
    for c in 0..3 {
        zz.clear();
        for v in 0..nverts {
            let off = v * 12 + c * 4;
            let bits = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
            let d = f32_to_ord(bits).wrapping_sub(f32_to_ord(preds[v][c])) as i32;
            zz.push(zigzag_encode_i32(d));
        }
        pack_u32_planes(&zz, 4, out);
    }
}

fn count_unique_tuples(src: &[u8], elem_bytes: usize) -> usize {
    let mut seen: HashMap<&[u8], ()> = HashMap::new();
    for chunk in src.chunks_exact(elem_bytes) {
        seen.entry(chunk).or_insert(());
    }
    seen.len()
}

fn estimate_global_unique_ratio(src: &[u8], nverts: usize, elem_bytes: usize) -> f64 {
    let target = 32_768usize.min(nverts);
    let step = (nverts / target).max(1);
    let mut seen: HashMap<&[u8], ()> = HashMap::with_capacity(target / 2);
    let mut sampled = 0usize;
    let mut i = 0usize;
    while i < nverts {
        let off = i * elem_bytes;
        seen.entry(&src[off..off + elem_bytes]).or_insert(());
        sampled += 1;
        i += step;
    }
    (seen.len() as f64) / (sampled.max(1) as f64)
}

fn median_normal_zz_error(src: &[u8], preds: &[[u32; 3]]) -> u32 {
    let n = preds.len().min(4096);
    if n == 0 {
        return u32::MAX;
    }
    let mut errs = Vec::with_capacity(n * 3);
    for v in 0..n {
        for c in 0..3 {
            let off = v * 12 + c * 4;
            let bits = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
            let d = f32_to_ord(bits).wrapping_sub(f32_to_ord(preds[v][c])) as i32;
            errs.push(zigzag_encode_i32(d));
        }
    }
    let mid = errs.len() / 2;
    *errs.select_nth_unstable(mid).1
}

fn encode_dict_palette(src: &[u8], nverts: usize, elem_bytes: usize, out: &mut Vec<u8>) -> u8 {
    let mut map: HashMap<&[u8], u32> = HashMap::new();
    let mut pal: Vec<&[u8]> = Vec::new();
    let mut idxs: Vec<u32> = Vec::with_capacity(nverts);

    for chunk in src.chunks_exact(elem_bytes) {
        if let Some(&id) = map.get(chunk) {
            idxs.push(id);
        } else {
            let id = pal.len() as u32;
            map.insert(chunk, id);
            pal.push(chunk);
            idxs.push(id);
        }
    }

    let pal_len = pal.len();
    let idx_bytes: u8 = if pal_len < (1 << 7) {
        1
    } else if pal_len < (1 << 15) {
        2
    } else if pal_len < (1 << 23) {
        3
    } else {
        4
    };

    write_varint(out, pal_len as u64);
    for t in &pal {
        out.extend_from_slice(t);
    }

    let mut zz = Vec::with_capacity(nverts);
    let mut prev = 0i32;
    for &id in &idxs {
        let d = (id as i32).wrapping_sub(prev);
        zz.push(zigzag_encode_i32(d));
        prev = id as i32;
    }
    pack_u32_planes(&zz, idx_bytes as usize, out);
    idx_bytes
}

// ── Fast Zero-Dep LZ + Order-0 Entropy Estimator ──────────────────────────────

/// Fast (~0.5 ms on 192 KB) combined LZ77-match + order-0 Shannon entropy
/// estimator used to select the best per-attribute predictor mode without
/// running the full downstream compressor.
fn estimate_lz_entropy(data: &[u8]) -> usize {
    if data.is_empty() {
        return 0;
    }
    const HASH_BITS: usize = 15;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut table = vec![u32::MAX; HASH_SIZE];
    let mut lit_counts = [0u32; 256];
    let mut total_lits = 0u64;
    let mut match_bits = 0u64;

    let n = data.len();
    let mut i = 0usize;
    while i + 4 <= n {
        let key = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        let h = ((key.wrapping_mul(2654435761)) >> (32 - HASH_BITS)) as usize;
        let prev = table[h];
        table[h] = i as u32;

        if prev != u32::MAX {
            let p = prev as usize;
            if data[p..p + 4] == data[i..i + 4] {
                let mut mlen = 4usize;
                let max_m = (n - i).min(258);
                while mlen < max_m && data[p + mlen] == data[i + mlen] {
                    mlen += 1;
                }
                match_bits += 14;
                i += mlen;
                continue;
            }
        }
        lit_counts[data[i] as usize] += 1;
        total_lits += 1;
        i += 1;
    }
    while i < n {
        lit_counts[data[i] as usize] += 1;
        total_lits += 1;
        i += 1;
    }

    let mut lit_bits = 0.0_f64;
    if total_lits > 0 {
        let inv_t = 1.0_f64 / (total_lits as f64);
        for &c in &lit_counts {
            if c > 0 {
                let cf = c as f64;
                lit_bits -= cf * (cf * inv_t).log2();
            }
        }
    }
    ((lit_bits + match_bits as f64) / 8.0) as usize
}

fn estimate_sample_score(data: &[u8], _elem_bytes: usize, _is_planes: bool) -> usize {
    let cap = data.len().min(65536);
    estimate_lz_entropy(&data[..cap])
}

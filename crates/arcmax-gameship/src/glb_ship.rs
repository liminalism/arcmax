//! Lossy Game-Ship `.glb` cooker and compact `GLBS` quantized wire codec.
//!
//! Supports two standard glTF 2.0 `.glb` outputs:
//! 1. **Clean-grid `f32` `.glb`** (`emit_khr_quantization = false`): universal
//!    glTF 2.0 compatible with every viewer/engine; inside `GLBS` archives only
//!    the quantized integer residuals are stored (4x–8x smaller than raw LZMA2!).
//! 2. **`KHR_mesh_quantization` `.glb`** (`emit_khr_quantization = true`): emits
//!    compact `u16`/`i16`/`i8` quantized buffers directly into the `.glb` with
//!    `KHR_mesh_quantization` declared and node scale/translation transforms baked.

use arcmax::codec::filters::glb::jpeg_lossless::{decode_jpeg_lossless, encode_jpeg_lossless};
use arcmax::codec::filters::glb::parse_glb::{parse_glb, AccType, ParsedGlb};
use arcmax::codec::filters::glb::png_lossless::{decode_png_lossless, encode_png_lossless};
use arcmax::codec::filters::glb::wire::{
    build_parallelogram_plan, component_size, glb_err, pack_u32_planes, read_slice, read_u32_le,
    read_u8, read_varint, unpack_u32_planes, write_varint, zigzag_decode_i32, zigzag_encode_i32,
    COMP_F32, COMP_U16, COMP_U32,
};
use arcmax::error::{ArcError, Result};
use arcmax::{CodecPipeline, Method};

use crate::quant::{
    dequantize_aabb_vec2, dequantize_aabb_vec3, measure_mesh_error, oct_decode_normal,
    oct_encode_normal, quantize_aabb_vec2, quantize_aabb_vec3, recompute_vertex_normals,
    GlbShipNormalMode, GlbShipOptions, MeshErrorMetrics,
};
use crate::tex::cook_embedded_texture;
use crate::vcache::{canonical_vertex_order, compute_acmr, optimize_vertex_cache_tipsify};

const GLBS_MAGIC: &[u8; 4] = b"GLBS";
const GLBS_VERSION: u8 = 1;

const IMG_RAW: u8 = 0;
const IMG_JPEG_LOSSLESS: u8 = 1;
const IMG_PNG_LOSSLESS: u8 = 2;

/// Summary report returned by [`cook_glb`] and [`pack_glb_ship`].
#[derive(Debug, Clone)]
pub struct CookedGlbReport {
    /// Cooked glTF 2.0 `.glb` bytes (either clean-grid `f32` or `KHR_mesh_quantization`).
    pub glb_bytes: Vec<u8>,
    /// Compact quantized `GLBS` pre-compression stream (feed to Zstd/LZMA2).
    pub glbs_bytes: Vec<u8>,
    /// Average Cache Miss Ratio (LRU-32) before Tipsify optimization.
    pub acmr_before: f64,
    /// Average Cache Miss Ratio (LRU-32) after Tipsify optimization.
    pub acmr_after: f64,
    /// Quantitative geometric distortion metrics across primary mesh primitive.
    pub metrics: MeshErrorMetrics,
}

struct ExtractedPrim {
    idx_offset: usize,
    idx_len: usize,
    idx_is_u32: bool,
    indices: Vec<u32>,
    nverts: usize,
    pos_offset: usize,
    pos_f32: Vec<[f32; 3]>,
    nrm_offset: Option<usize>,
    nrm_f32: Option<Vec<[f32; 3]>>,
    uv_offset: Option<usize>,
    uv_f32: Option<Vec<[f32; 2]>>,
    other_attrs: Vec<(usize, usize, usize)>, // (bin_offset, bin_len, elem_bytes)
}

/// Cook a raw `.glb` file using `opts`, returning BOTH the valid cooked `.glb`
/// AND the compact `GLBS` quantized wire stream ready for LZMA2/Zstd compression.
pub fn cook_glb(raw_glb: &[u8], opts: GlbShipOptions) -> Result<CookedGlbReport> {
    opts.validate()?;
    let glb = parse_glb(raw_glb)
        .ok_or_else(|| ArcError::InvalidArchive("input is not a valid GLB 2.0 file"))?;
    let bin = glb
        .bin_bytes
        .ok_or_else(|| ArcError::InvalidArchive("GLB has no BIN chunk"))?;

    let mut out_glb = raw_glb.to_vec();
    let bin_start = 20 + glb.json_bytes.len() + 8;
    let bin_mut = &mut out_glb[bin_start..bin_start + bin.len()];

    let mut claimed: Vec<(usize, usize)> = Vec::new();
    let prims = extract_primitives(&glb, bin, &mut claimed);

    // Optional texture cooking (when max_texture_dim or texture_quality is set).
    // For clean-grid mode without resizing, we preserve original bufferViews; when
    // resizing/re-encoding produces a smaller image, we pad PNGs or rebuild a compact GLB.
    let mut cooked_images: Vec<(usize, usize, Vec<u8>, &'static str)> = Vec::new();
    let mut image_spans: Vec<(usize, usize)> = Vec::new();
    for im in &glb.meta.images {
        if let Some(bvi) = im.buffer_view {
            if let Some(bv) = glb.meta.buffer_views.get(bvi) {
                let end = bv.byte_offset.saturating_add(bv.byte_length);
                if bv.buffer == 0 && bv.byte_length > 0 && end <= bin.len() {
                    if !overlaps(&claimed, bv.byte_offset, end) {
                        claimed.push((bv.byte_offset, end));
                        image_spans.push((bv.byte_offset, bv.byte_length));
                        let raw_img = &bin[bv.byte_offset..end];
                        let is_png = raw_img.starts_with(b"\x89PNG\r\n\x1a\n");
                        if opts.max_texture_dim.is_some() || opts.texture_quality.is_some() {
                            if let Some((cooked, mime)) = cook_embedded_texture(
                                raw_img,
                                opts.max_texture_dim,
                                opts.texture_quality,
                                is_png,
                            ) {
                                cooked_images.push((bv.byte_offset, bv.byte_length, cooked, mime));
                            }
                        }
                    }
                }
            }
        }
    }

    // Build GLBS quantized wire payload AND write cooked clean-grid buffers into `out_glb`.
    let mut glbs = Vec::with_capacity(bin.len() / 4 + glb.json_bytes.len() + 256);
    glbs.extend_from_slice(GLBS_MAGIC);
    glbs.push(GLBS_VERSION);
    glbs.push(opts.pos_bits);
    glbs.push(opts.uv_bits);
    glbs.push(opts.normal_mode.wire_id());
    let glbs_flags: u8 = if opts.emit_khr_quantization { 0x01 } else { 0x00 };
    glbs.push(glbs_flags);

    // Shell metadata
    glbs.extend_from_slice(&glb.version.to_le_bytes());
    write_varint(&mut glbs, glb.json_bytes.len() as u64);
    glbs.extend_from_slice(glb.json_bytes);
    write_varint(&mut glbs, bin.len() as u64);
    write_varint(&mut glbs, glb.extra_chunks.len() as u64);
    glbs.extend_from_slice(glb.extra_chunks);

    let mut acmr_before = 0.0f64;
    let mut acmr_after = 0.0f64;
    let mut first_metrics = MeshErrorMetrics::default();
    let mut recorded_metrics = false;

    write_varint(&mut glbs, prims.len() as u64);

    let mut cooked_prims: Vec<KhrCookedPrim> = Vec::with_capacity(prims.len());

    for pr in &prims {
        let b_acmr = compute_acmr(&pr.indices, 32);
        let opt_indices = if opts.optimize_vertex_cache {
            optimize_vertex_cache_tipsify(&pr.indices, pr.nverts, 32)
        } else {
            pr.indices.clone()
        };
        let a_acmr = compute_acmr(&opt_indices, 32);
        if !recorded_metrics {
            acmr_before = b_acmr;
            acmr_after = a_acmr;
        }

        let (canon_idxs, perm) = canonical_vertex_order(&opt_indices, pr.nverts);
        let nverts = pr.nverts;

        // Reorder attributes into canonical order.
        let pos_orig_canon: Vec<[f32; 3]> = perm.iter().map(|&v| pr.pos_f32[v as usize]).collect();
        let nrm_orig_canon: Option<Vec<[f32; 3]>> = pr
            .nrm_f32
            .as_ref()
            .map(|n| perm.iter().map(|&v| n[v as usize]).collect());
        let uv_orig_canon: Option<Vec<[f32; 2]>> = pr
            .uv_f32
            .as_ref()
            .map(|u| perm.iter().map(|&v| u[v as usize]).collect());

        // Quantize POSITION + integer parallelogram prediction.
        let (pos_min, pos_span, pos_q) = quantize_aabb_vec3(&pos_orig_canon, opts.pos_bits);
        let pos_deq = dequantize_aabb_vec3(pos_min, pos_span, opts.pos_bits, &pos_q);

        // Quantize / Recompute NORMAL.
        let (nrm_deq, nrm_payload) = match (&nrm_orig_canon, opts.normal_mode) {
            (Some(orig_n), GlbShipNormalMode::Oct8) => {
                let q: Vec<[i16; 2]> = orig_n.iter().map(|&n| oct_encode_normal(n, 8)).collect();
                let deq: Vec<[f32; 3]> = q.iter().map(|&v| oct_decode_normal(v, 8)).collect();
                let mut p = Vec::with_capacity(nverts * 2);
                encode_oct_planes(&q, 1, &mut p);
                (Some(deq), p)
            }
            (Some(orig_n), GlbShipNormalMode::Oct10) => {
                let q: Vec<[i16; 2]> = orig_n.iter().map(|&n| oct_encode_normal(n, 10)).collect();
                let deq: Vec<[f32; 3]> = q.iter().map(|&v| oct_decode_normal(v, 10)).collect();
                let mut p = Vec::with_capacity(nverts * 4);
                encode_oct_planes(&q, 2, &mut p);
                (Some(deq), p)
            }
            (Some(orig_n), GlbShipNormalMode::Oct16) => {
                let q: Vec<[i16; 2]> = orig_n.iter().map(|&n| oct_encode_normal(n, 16)).collect();
                let deq: Vec<[f32; 3]> = q.iter().map(|&v| oct_decode_normal(v, 16)).collect();
                let mut p = Vec::with_capacity(nverts * 4);
                encode_oct_planes(&q, 2, &mut p);
                (Some(deq), p)
            }
            (Some(_), GlbShipNormalMode::RecomputeArea) => {
                let deq = recompute_vertex_normals(&pos_deq, &canon_idxs, false);
                (Some(deq), Vec::new()) // 0 bytes stored!
            }
            (Some(_), GlbShipNormalMode::RecomputeAngle) => {
                let deq = recompute_vertex_normals(&pos_deq, &canon_idxs, true);
                (Some(deq), Vec::new()) // 0 bytes stored!
            }
            (Some(orig_n), GlbShipNormalMode::KeepExact) => {
                let mut raw = Vec::with_capacity(nverts * 12);
                for n in orig_n {
                    for c in 0..3 {
                        raw.extend_from_slice(&n[c].to_le_bytes());
                    }
                }
                (Some(orig_n.clone()), raw)
            }
            (None, _) => (None, Vec::new()),
        };

        // Quantize TEXCOORD_0.
        let (uv_min, uv_span, uv_deq, uv_payload) = if let Some(ref orig_uv) = uv_orig_canon {
            let (umin, uspan, uq) = quantize_aabb_vec2(orig_uv, opts.uv_bits);
            let deq = dequantize_aabb_vec2(umin, uspan, opts.uv_bits, &uq);
            let para = build_parallelogram_plan(&canon_idxs, nverts);
            let mut p = Vec::with_capacity(nverts * 4);
            encode_u16_vec2_para(&uq, &para, &mut p);
            (umin, uspan, Some(deq), p)
        } else {
            ([0.0; 2], [1.0; 2], None, Vec::new())
        };

        if !recorded_metrics {
            first_metrics = measure_mesh_error(
                &pos_orig_canon,
                &pos_deq,
                nrm_orig_canon.as_deref(),
                nrm_deq.as_deref(),
                uv_orig_canon.as_deref(),
                uv_deq.as_deref(),
            );
            recorded_metrics = true;
        }

        // Write cooked clean-grid buffers into `out_glb`.
        let idx_dst = &mut bin_mut[pr.idx_offset..pr.idx_offset + pr.idx_len];
        if pr.idx_is_u32 {
            for (k, &ci) in canon_idxs.iter().enumerate() {
                idx_dst[k * 4..k * 4 + 4].copy_from_slice(&ci.to_le_bytes());
            }
        } else {
            for (k, &ci) in canon_idxs.iter().enumerate() {
                idx_dst[k * 2..k * 2 + 2].copy_from_slice(&(ci as u16).to_le_bytes());
            }
        }
        let pos_dst = &mut bin_mut[pr.pos_offset..pr.pos_offset + nverts * 12];
        for (i, p) in pos_deq.iter().enumerate() {
            for c in 0..3 {
                pos_dst[i * 12 + c * 4..i * 12 + c * 4 + 4].copy_from_slice(&p[c].to_le_bytes());
            }
        }
        if let (Some(noff), Some(ref ndeq)) = (pr.nrm_offset, &nrm_deq) {
            let n_dst = &mut bin_mut[noff..noff + nverts * 12];
            for (i, n) in ndeq.iter().enumerate() {
                for c in 0..3 {
                    n_dst[i * 12 + c * 4..i * 12 + c * 4 + 4].copy_from_slice(&n[c].to_le_bytes());
                }
            }
        }
        if let (Some(uoff), Some(ref udeq)) = (pr.uv_offset, &uv_deq) {
            let u_dst = &mut bin_mut[uoff..uoff + nverts * 8];
            for (i, u) in udeq.iter().enumerate() {
                for c in 0..2 {
                    u_dst[i * 8 + c * 4..i * 8 + c * 4 + 4].copy_from_slice(&u[c].to_le_bytes());
                }
            }
        }
        // Reorder any additional primitive attributes (e.g. TANGENT, COLOR_0, JOINTS_0, WEIGHTS_0)
        let mut other_payloads = Vec::with_capacity(pr.other_attrs.len());
        for &(off, len, eb) in &pr.other_attrs {
            let src = &bin[off..off + len];
            let mut reordered = vec![0u8; len];
            for (new_i, &old_v) in perm.iter().enumerate() {
                let s = (old_v as usize) * eb;
                let d = new_i * eb;
                reordered[d..d + eb].copy_from_slice(&src[s..s + eb]);
            }
            bin_mut[off..off + len].copy_from_slice(&reordered);
            other_payloads.push((off, reordered));
        }

        // Write primitive record into GLBS stream.
        write_varint(&mut glbs, pr.idx_offset as u64);
        glbs.push(if pr.idx_is_u32 { 1 } else { 0 });
        write_varint(&mut glbs, canon_idxs.len() as u64);
        write_varint(&mut glbs, nverts as u64);

        let (idx_codes, idx_vdata) = encode_indices_compact(&canon_idxs);
        write_varint(&mut glbs, idx_codes.len() as u64);
        glbs.extend_from_slice(&idx_codes);
        write_varint(&mut glbs, idx_vdata.len() as u64);
        glbs.extend_from_slice(&idx_vdata);

        // POSITION quantized parallelogram stream
        write_varint(&mut glbs, pr.pos_offset as u64);
        for c in 0..3 {
            glbs.extend_from_slice(&pos_min[c].to_le_bytes());
            glbs.extend_from_slice(&pos_span[c].to_le_bytes());
        }
        let para = build_parallelogram_plan(&canon_idxs, nverts);
        let mut pos_payload = Vec::with_capacity(nverts * 6);
        encode_u16_vec3_para(&pos_q, &para, &mut pos_payload);
        write_varint(&mut glbs, pos_payload.len() as u64);
        glbs.extend_from_slice(&pos_payload);

        // NORMAL quantized stream
        if let Some(noff) = pr.nrm_offset {
            glbs.push(1);
            write_varint(&mut glbs, noff as u64);
            write_varint(&mut glbs, nrm_payload.len() as u64);
            glbs.extend_from_slice(&nrm_payload);
        } else {
            glbs.push(0);
        }

        // TEXCOORD_0 quantized stream
        if let Some(uoff) = pr.uv_offset {
            glbs.push(1);
            write_varint(&mut glbs, uoff as u64);
            for c in 0..2 {
                glbs.extend_from_slice(&uv_min[c].to_le_bytes());
                glbs.extend_from_slice(&uv_span[c].to_le_bytes());
            }
            write_varint(&mut glbs, uv_payload.len() as u64);
            glbs.extend_from_slice(&uv_payload);
        } else {
            glbs.push(0);
        }

        // Other reordered primitive attributes
        write_varint(&mut glbs, other_payloads.len() as u64);
        for (off, data) in other_payloads {
            write_varint(&mut glbs, off as u64);
            write_varint(&mut glbs, data.len() as u64);
            glbs.extend_from_slice(&data);
        }

        cooked_prims.push(KhrCookedPrim {
            indices: canon_idxs,
            idx_is_u32: pr.idx_is_u32,
            pos_min,
            pos_span,
            pos_q,
            nrm_f32: nrm_deq,
            uv_f32: uv_deq,
        });
    }

    // Raw unclaimed BIN gaps.
    claimed.sort_unstable();
    let mut gaps: Vec<(usize, usize)> = Vec::new();
    let mut cur = 0usize;
    for &(s, e) in &claimed {
        if s > cur {
            gaps.push((cur, s - cur));
        }
        cur = cur.max(e);
    }
    if cur < bin.len() {
        gaps.push((cur, bin.len() - cur));
    }
    write_varint(&mut glbs, gaps.len() as u64);
    for &(off, len) in &gaps {
        write_varint(&mut glbs, off as u64);
        write_varint(&mut glbs, len as u64);
        glbs.extend_from_slice(&bin[off..off + len]);
    }

    // Embedded images (with lossless JPEG DCT transcode / PNG YCoCg-R unwrap or cooked textures).
    write_varint(&mut glbs, image_spans.len() as u64);
    for &(off, len) in &image_spans {
        let cooked_override = cooked_images
            .iter()
            .find(|(co, _, _, _)| *co == off)
            .map(|(_, _, bytes, _)| bytes.as_slice());

        // If cooked texture fits inside original span (or when emitting fresh KHR GLB),
        // store cooked bytes; otherwise encode original image losslessly via JLO1/PLO1.
        let raw_img = &bin[off..off + len];
        let src_img = match cooked_override {
            Some(c) if c.len() <= len => {
                // Write cooked bytes into clean-grid out_glb bufferView (zero-padded tail)
                bin_mut[off..off + c.len()].copy_from_slice(c);
                for b in &mut bin_mut[off + c.len()..off + len] {
                    *b = 0;
                }
                c
            }
            _ => raw_img,
        };

        write_varint(&mut glbs, off as u64);
        write_varint(&mut glbs, len as u64);
        write_varint(&mut glbs, src_img.len() as u64);

        if src_img.starts_with(&[0xFF, 0xD8, 0xFF]) {
            if let Some(jlo) = encode_jpeg_lossless(src_img) {
                glbs.push(IMG_JPEG_LOSSLESS);
                write_varint(&mut glbs, jlo.len() as u64);
                glbs.extend_from_slice(&jlo);
                continue;
            }
        }
        if src_img.starts_with(b"\x89PNG\r\n\x1a\n") {
            if let Some(plo) = encode_png_lossless(src_img) {
                glbs.push(IMG_PNG_LOSSLESS);
                write_varint(&mut glbs, plo.len() as u64);
                glbs.extend_from_slice(&plo);
                continue;
            }
        }
        glbs.push(IMG_RAW);
        glbs.extend_from_slice(src_img);
    }

    // Optional `KHR_mesh_quantization` GLB emission (compact unpacked `.glb` with u16/i8 buffers!).
    let final_glb = if opts.emit_khr_quantization && !cooked_prims.is_empty() {
        build_khr_quantized_glb(&cooked_prims, &image_spans, &cooked_images, bin, opts.pos_bits)
    } else {
        out_glb
    };

    Ok(CookedGlbReport {
        glb_bytes: final_glb,
        glbs_bytes: glbs,
        acmr_before,
        acmr_after,
        metrics: first_metrics,
    })
}

/// Decode a `GLBS` v1 quantized wire stream back to its exact cooked glTF 2.0 `.glb` bytes.
pub fn decode_glbs(input: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let magic = read_slice(input, &mut pos, 4)?;
    if magic != GLBS_MAGIC {
        return Err(glb_err("bad GLBS magic"));
    }
    let ver = read_u8(input, &mut pos)?;
    if ver != GLBS_VERSION {
        return Err(glb_err(format!("unsupported GLBS version {ver}")));
    }
    let pos_bits = read_u8(input, &mut pos)?;
    let uv_bits = read_u8(input, &mut pos)?;
    let normal_mode = GlbShipNormalMode::from_wire_id(read_u8(input, &mut pos)?)?;
    let glbs_flags = read_u8(input, &mut pos)?;
    let emit_khr = (glbs_flags & 0x01) != 0;

    let glb_ver = read_u32_le(input, &mut pos)?;
    let json_len = read_varint(input, &mut pos)? as usize;
    let json_bytes = read_slice(input, &mut pos, json_len)?;
    let bin_len = read_varint(input, &mut pos)? as usize;
    let extra_len = read_varint(input, &mut pos)? as usize;
    let extra_chunks = read_slice(input, &mut pos, extra_len)?;

    let mut bin_buf = vec![0u8; bin_len];
    let num_prims = read_varint(input, &mut pos)? as usize;
    let mut khr_prims: Vec<KhrCookedPrim> = if emit_khr {
        Vec::with_capacity(num_prims)
    } else {
        Vec::new()
    };

    for _ in 0..num_prims {
        let idx_offset = read_varint(input, &mut pos)? as usize;
        let idx_is_u32 = read_u8(input, &mut pos)? != 0;
        let idx_count = read_varint(input, &mut pos)? as usize;
        let nverts = read_varint(input, &mut pos)? as usize;

        let codes_len = read_varint(input, &mut pos)? as usize;
        let codes = read_slice(input, &mut pos, codes_len)?;
        let vdata_len = read_varint(input, &mut pos)? as usize;
        let vdata = read_slice(input, &mut pos, vdata_len)?;
        let canon_idxs = decode_indices_compact(codes, vdata, idx_count, nverts)?;

        let idx_eb = if idx_is_u32 { 4 } else { 2 };
        let idx_dst = &mut bin_buf[idx_offset..idx_offset + idx_count * idx_eb];
        if idx_is_u32 {
            for (k, &v) in canon_idxs.iter().enumerate() {
                idx_dst[k * 4..k * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        } else {
            for (k, &v) in canon_idxs.iter().enumerate() {
                idx_dst[k * 2..k * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes());
            }
        }

        // POSITION
        let pos_offset = read_varint(input, &mut pos)? as usize;
        let mut pos_min = [0.0f32; 3];
        let mut pos_span = [1.0f32; 3];
        for c in 0..3 {
            pos_min[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
            pos_span[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
        }
        let pos_plen = read_varint(input, &mut pos)? as usize;
        let pos_payload = read_slice(input, &mut pos, pos_plen)?;
        let para = build_parallelogram_plan(&canon_idxs, nverts);
        let pos_q = decode_u16_vec3_para(pos_payload, nverts, &para)?;
        let pos_deq = dequantize_aabb_vec3(pos_min, pos_span, pos_bits, &pos_q);
        let pos_dst = &mut bin_buf[pos_offset..pos_offset + nverts * 12];
        for (i, p) in pos_deq.iter().enumerate() {
            for c in 0..3 {
                pos_dst[i * 12 + c * 4..i * 12 + c * 4 + 4].copy_from_slice(&p[c].to_le_bytes());
            }
        }

        // NORMAL
        let has_nrm = read_u8(input, &mut pos)? != 0;
        let mut decoded_nrm: Option<Vec<[f32; 3]>> = None;
        if has_nrm {
            let noff = read_varint(input, &mut pos)? as usize;
            let nlen = read_varint(input, &mut pos)? as usize;
            let npayload = read_slice(input, &mut pos, nlen)?;
            let nrm_deq = match normal_mode {
                GlbShipNormalMode::Oct8 => {
                    let q = decode_oct_planes(npayload, nverts, 1)?;
                    q.iter().map(|&v| oct_decode_normal(v, 8)).collect::<Vec<_>>()
                }
                GlbShipNormalMode::Oct10 => {
                    let q = decode_oct_planes(npayload, nverts, 2)?;
                    q.iter().map(|&v| oct_decode_normal(v, 10)).collect::<Vec<_>>()
                }
                GlbShipNormalMode::Oct16 => {
                    let q = decode_oct_planes(npayload, nverts, 2)?;
                    q.iter().map(|&v| oct_decode_normal(v, 16)).collect::<Vec<_>>()
                }
                GlbShipNormalMode::RecomputeArea => {
                    recompute_vertex_normals(&pos_deq, &canon_idxs, false)
                }
                GlbShipNormalMode::RecomputeAngle => {
                    recompute_vertex_normals(&pos_deq, &canon_idxs, true)
                }
                GlbShipNormalMode::KeepExact => {
                    let mut out = Vec::with_capacity(nverts);
                    for i in 0..nverts {
                        let o = i * 12;
                        out.push([
                            f32::from_le_bytes(npayload[o..o + 4].try_into().unwrap()),
                            f32::from_le_bytes(npayload[o + 4..o + 8].try_into().unwrap()),
                            f32::from_le_bytes(npayload[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                    out
                }
            };
            let n_dst = &mut bin_buf[noff..noff + nverts * 12];
            for (i, n) in nrm_deq.iter().enumerate() {
                for c in 0..3 {
                    n_dst[i * 12 + c * 4..i * 12 + c * 4 + 4].copy_from_slice(&n[c].to_le_bytes());
                }
            }
            if emit_khr {
                decoded_nrm = Some(nrm_deq);
            }
        }

        // TEXCOORD_0
        let has_uv = read_u8(input, &mut pos)? != 0;
        let mut decoded_uv: Option<Vec<[f32; 2]>> = None;
        if has_uv {
            let uoff = read_varint(input, &mut pos)? as usize;
            let mut uv_min = [0.0f32; 2];
            let mut uv_span = [1.0f32; 2];
            for c in 0..2 {
                uv_min[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
                uv_span[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
            }
            let ulen = read_varint(input, &mut pos)? as usize;
            let upayload = read_slice(input, &mut pos, ulen)?;
            let uv_q = decode_u16_vec2_para(upayload, nverts, &para)?;
            let uv_deq = dequantize_aabb_vec2(uv_min, uv_span, uv_bits, &uv_q);
            let u_dst = &mut bin_buf[uoff..uoff + nverts * 8];
            for (i, u) in uv_deq.iter().enumerate() {
                for c in 0..2 {
                    u_dst[i * 8 + c * 4..i * 8 + c * 4 + 4].copy_from_slice(&u[c].to_le_bytes());
                }
            }
            if emit_khr {
                decoded_uv = Some(uv_deq);
            }
        }

        if emit_khr {
            khr_prims.push(KhrCookedPrim {
                indices: canon_idxs,
                idx_is_u32,
                pos_min,
                pos_span,
                pos_q,
                nrm_f32: decoded_nrm,
                uv_f32: decoded_uv,
            });
        }

        let n_other = read_varint(input, &mut pos)? as usize;
        for _ in 0..n_other {
            let off = read_varint(input, &mut pos)? as usize;
            let len = read_varint(input, &mut pos)? as usize;
            let data = read_slice(input, &mut pos, len)?;
            bin_buf[off..off + len].copy_from_slice(data);
        }
    }

    // Raw gaps
    let n_gaps = read_varint(input, &mut pos)? as usize;
    for _ in 0..n_gaps {
        let off = read_varint(input, &mut pos)? as usize;
        let len = read_varint(input, &mut pos)? as usize;
        let data = read_slice(input, &mut pos, len)?;
        bin_buf[off..off + len].copy_from_slice(data);
    }

    // Images
    let n_imgs = read_varint(input, &mut pos)? as usize;
    let mut khr_img_spans: Vec<(usize, usize)> = Vec::new();
    let mut khr_cooked_imgs: Vec<(usize, usize, Vec<u8>, &'static str)> = Vec::new();
    for _ in 0..n_imgs {
        let off = read_varint(input, &mut pos)? as usize;
        let span_len = read_varint(input, &mut pos)? as usize;
        let img_len = read_varint(input, &mut pos)? as usize;
        let mode = read_u8(input, &mut pos)?;
        let img_bytes: Vec<u8> = match mode {
            IMG_RAW => {
                let data = read_slice(input, &mut pos, img_len)?;
                bin_buf[off..off + img_len].copy_from_slice(data);
                if emit_khr { data.to_vec() } else { Vec::new() }
            }
            IMG_JPEG_LOSSLESS => {
                let plen = read_varint(input, &mut pos)? as usize;
                let jlo = read_slice(input, &mut pos, plen)?;
                let mut restored = Vec::with_capacity(img_len);
                decode_jpeg_lossless(jlo, &mut restored)?;
                bin_buf[off..off + restored.len()].copy_from_slice(&restored);
                if emit_khr { restored } else { Vec::new() }
            }
            IMG_PNG_LOSSLESS => {
                let plen = read_varint(input, &mut pos)? as usize;
                let plo = read_slice(input, &mut pos, plen)?;
                let mut restored = Vec::with_capacity(img_len);
                decode_png_lossless(plo, &mut restored)?;
                bin_buf[off..off + restored.len()].copy_from_slice(&restored);
                if emit_khr { restored } else { Vec::new() }
            }
            other => return Err(glb_err(format!("unknown GLBS image mode {other}"))),
        };
        if emit_khr {
            let mime = if img_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                "image/png"
            } else {
                "image/jpeg"
            };
            khr_img_spans.push((off, span_len));
            khr_cooked_imgs.push((off, span_len, img_bytes, mime));
        }
    }

    if emit_khr && !khr_prims.is_empty() {
        return Ok(build_khr_quantized_glb(
            &khr_prims,
            &khr_img_spans,
            &khr_cooked_imgs,
            &bin_buf,
            pos_bits,
        ));
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin_buf.len() + extra_chunks.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"glTF");
    out.extend_from_slice(&glb_ver.to_le_bytes());
    out.extend_from_slice(&(total_len as u32).to_le_bytes());
    out.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(b"JSON");
    out.extend_from_slice(json_bytes);
    out.extend_from_slice(&(bin_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(b"BIN\0");
    out.extend_from_slice(&bin_buf);
    out.extend_from_slice(extra_chunks);
    Ok(out)
}

/// Compress a `.glb` via `cook_glb` + `GLBS` + any ArcMax backend [`Method`] (e.g. `lzma2:9:d64m` or `zstd:22`).
pub fn compress_glb_ship(
    raw_glb: &[u8],
    opts: GlbShipOptions,
    backend: Method,
) -> Result<(Vec<u8>, CookedGlbReport)> {
    let report = cook_glb(raw_glb, opts)?;
    let mut pipeline = CodecPipeline::new(backend).with_block_size(128 * 1024 * 1024);
    let mut compressed = Vec::with_capacity(report.glbs_bytes.len() / 2);
    pipeline.compress(report.glbs_bytes.as_slice(), &mut compressed)?;
    Ok((compressed, report))
}

/// Decompress a `compress_glb_ship` stream back into its cooked `.glb` bytes.
pub fn decompress_glb_ship(compressed: &[u8]) -> Result<Vec<u8>> {
    let mut pipeline = CodecPipeline::new(Method::Store);
    let mut glbs = Vec::new();
    pipeline.decompress(compressed, &mut glbs)?;
    decode_glbs(&glbs)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn overlaps(claimed: &[(usize, usize)], s: usize, e: usize) -> bool {
    claimed.iter().any(|&(cs, ce)| s < ce && e > cs)
}

fn extract_primitives(
    glb: &ParsedGlb<'_>,
    bin: &[u8],
    claimed: &mut Vec<(usize, usize)>,
) -> Vec<ExtractedPrim> {
    let mut out = Vec::new();
    for mesh in &glb.meta.meshes {
        for prim in &mesh.primitives {
            if prim.mode != 4 {
                continue;
            }
            let Some(idx_ai) = prim.indices else { continue };
            let Some(idx_acc) = glb.meta.accessors.get(idx_ai) else { continue };
            let idx_is_u32 = match idx_acc.component_type {
                COMP_U32 => true,
                COMP_U16 => false,
                _ => continue,
            };
            let idx_eb = if idx_is_u32 { 4 } else { 2 };
            let Some(ibvi) = idx_acc.buffer_view else { continue };
            let Some(ibv) = glb.meta.buffer_views.get(ibvi) else { continue };
            if ibv.buffer != 0 || ibv.byte_stride.is_some_and(|s| s != idx_eb) {
                continue;
            }
            let idx_offset = ibv.byte_offset + idx_acc.byte_offset;
            let idx_len = idx_acc.count * idx_eb;
            if idx_len == 0 || idx_offset + idx_len > bin.len() || overlaps(claimed, idx_offset, idx_offset + idx_len) {
                continue;
            }

            let Some(&(_, pos_ai)) = prim.attributes.iter().find(|(k, _)| k == "POSITION") else {
                continue;
            };
            let Some(pos_acc) = glb.meta.accessors.get(pos_ai) else { continue };
            if pos_acc.component_type != COMP_F32 || pos_acc.acc_type != Some(AccType::Vec3) {
                continue;
            }
            let Some(pbvi) = pos_acc.buffer_view else { continue };
            let Some(pbv) = glb.meta.buffer_views.get(pbvi) else { continue };
            if pbv.buffer != 0 || pbv.byte_stride.is_some_and(|s| s != 12) {
                continue;
            }
            let nverts = pos_acc.count;
            let pos_offset = pbv.byte_offset + pos_acc.byte_offset;
            let pos_len = nverts * 12;
            if nverts == 0 || pos_offset + pos_len > bin.len() || overlaps(claimed, pos_offset, pos_offset + pos_len) {
                continue;
            }

            let mut local_claims = vec![(idx_offset, idx_offset + idx_len), (pos_offset, pos_offset + pos_len)];

            // Read indices
            let mut indices = Vec::with_capacity(idx_acc.count);
            if idx_is_u32 {
                for k in 0..idx_acc.count {
                    let o = idx_offset + k * 4;
                    indices.push(u32::from_le_bytes(bin[o..o + 4].try_into().unwrap()));
                }
            } else {
                for k in 0..idx_acc.count {
                    let o = idx_offset + k * 2;
                    indices.push(u16::from_le_bytes(bin[o..o + 2].try_into().unwrap()) as u32);
                }
            }

            // Read positions
            let mut pos_f32 = Vec::with_capacity(nverts);
            for i in 0..nverts {
                let o = pos_offset + i * 12;
                pos_f32.push([
                    f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                    f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                    f32::from_le_bytes(bin[o + 8..o + 12].try_into().unwrap()),
                ]);
            }

            let mut nrm_offset = None;
            let mut nrm_f32 = None;
            let mut uv_offset = None;
            let mut uv_f32 = None;
            let mut other_attrs = Vec::new();
            let mut ok = true;

            for (name, ai) in &prim.attributes {
                if name == "POSITION" {
                    continue;
                }
                let Some(acc) = glb.meta.accessors.get(*ai) else { ok = false; break; };
                let Some(bvi) = acc.buffer_view else { ok = false; break; };
                let Some(bv) = glb.meta.buffer_views.get(bvi) else { ok = false; break; };
                let Some(cs) = component_size(acc.component_type) else { ok = false; break; };
                let Some(at) = acc.acc_type else { ok = false; break; };
                let eb = cs * at.num_components();
                if bv.buffer != 0 || bv.byte_stride.is_some_and(|s| s != eb) || acc.count != nverts {
                    ok = false;
                    break;
                }
                let off = bv.byte_offset + acc.byte_offset;
                let len = nverts * eb;
                if off + len > bin.len()
                    || overlaps(claimed, off, off + len)
                    || overlaps(&local_claims, off, off + len)
                {
                    ok = false;
                    break;
                }
                local_claims.push((off, off + len));

                if name == "NORMAL" && acc.component_type == COMP_F32 && at == AccType::Vec3 {
                    let mut v = Vec::with_capacity(nverts);
                    for i in 0..nverts {
                        let o = off + i * 12;
                        v.push([
                            f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                    nrm_offset = Some(off);
                    nrm_f32 = Some(v);
                } else if name == "TEXCOORD_0"
                    && acc.component_type == COMP_F32
                    && at == AccType::Vec2
                {
                    let mut v = Vec::with_capacity(nverts);
                    for i in 0..nverts {
                        let o = off + i * 8;
                        v.push([
                            f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                        ]);
                    }
                    uv_offset = Some(off);
                    uv_f32 = Some(v);
                } else {
                    other_attrs.push((off, len, eb));
                }
            }

            if !ok {
                continue;
            }
            claimed.extend_from_slice(&local_claims);
            out.push(ExtractedPrim {
                idx_offset,
                idx_len,
                idx_is_u32,
                indices,
                nverts,
                pos_offset,
                pos_f32,
                nrm_offset,
                nrm_f32,
                uv_offset,
                uv_f32,
                other_attrs,
            });
        }
    }
    out
}

fn encode_u16_vec3_para(
    q: &[[u16; 3]],
    para: &[arcmax::codec::filters::glb::wire::ParallelogramStep],
    out: &mut Vec<u8>,
) {
    let n = q.len();
    let mut zz = Vec::with_capacity(n);
    for c in 0..3 {
        zz.clear();
        for i in 0..n {
            let pred: i32 = if i < para.len()
                && para[i].c != u32::MAX
                && (para[i].a as usize) < i
                && (para[i].b as usize) < i
                && (para[i].c as usize) < i
            {
                q[para[i].a as usize][c] as i32 + q[para[i].b as usize][c] as i32
                    - q[para[i].c as usize][c] as i32
            } else if i < para.len()
                && para[i].a != u32::MAX
                && (para[i].a as usize) < i
            {
                q[para[i].a as usize][c] as i32
            } else if i > 0 {
                q[i - 1][c] as i32
            } else {
                0
            };
            let d = q[i][c].wrapping_sub(pred as u16) as i16;
            zz.push(zigzag_encode_i32(d as i32));
        }
        pack_u32_planes(&zz, 2, out);
    }
}

fn decode_u16_vec3_para(
    payload: &[u8],
    n: usize,
    para: &[arcmax::codec::filters::glb::wire::ParallelogramStep],
) -> Result<Vec<[u16; 3]>> {
    let mut pos = 0usize;
    let mut out = vec![[0u16; 3]; n];
    let mut zz = Vec::with_capacity(n);
    for c in 0..3 {
        unpack_u32_planes(payload, &mut pos, n, 2, &mut zz)?;
        for i in 0..n {
            let pred: i32 = if i < para.len()
                && para[i].c != u32::MAX
                && (para[i].a as usize) < i
                && (para[i].b as usize) < i
                && (para[i].c as usize) < i
            {
                out[para[i].a as usize][c] as i32 + out[para[i].b as usize][c] as i32
                    - out[para[i].c as usize][c] as i32
            } else if i < para.len()
                && para[i].a != u32::MAX
                && (para[i].a as usize) < i
            {
                out[para[i].a as usize][c] as i32
            } else if i > 0 {
                out[i - 1][c] as i32
            } else {
                0
            };
            out[i][c] = (pred as u16).wrapping_add(zigzag_decode_i32(zz[i]) as i16 as u16);
        }
    }
    Ok(out)
}

fn encode_u16_vec2_para(
    q: &[[u16; 2]],
    para: &[arcmax::codec::filters::glb::wire::ParallelogramStep],
    out: &mut Vec<u8>,
) {
    let n = q.len();
    let mut zz = Vec::with_capacity(n);
    for c in 0..2 {
        zz.clear();
        for i in 0..n {
            let pred: i32 = if i < para.len()
                && para[i].c != u32::MAX
                && (para[i].a as usize) < i
                && (para[i].b as usize) < i
                && (para[i].c as usize) < i
            {
                q[para[i].a as usize][c] as i32 + q[para[i].b as usize][c] as i32
                    - q[para[i].c as usize][c] as i32
            } else if i < para.len()
                && para[i].a != u32::MAX
                && (para[i].a as usize) < i
            {
                q[para[i].a as usize][c] as i32
            } else if i > 0 {
                q[i - 1][c] as i32
            } else {
                0
            };
            let d = q[i][c].wrapping_sub(pred as u16) as i16;
            zz.push(zigzag_encode_i32(d as i32));
        }
        pack_u32_planes(&zz, 2, out);
    }
}

fn decode_u16_vec2_para(
    payload: &[u8],
    n: usize,
    para: &[arcmax::codec::filters::glb::wire::ParallelogramStep],
) -> Result<Vec<[u16; 2]>> {
    let mut pos = 0usize;
    let mut out = vec![[0u16; 2]; n];
    let mut zz = Vec::with_capacity(n);
    for c in 0..2 {
        unpack_u32_planes(payload, &mut pos, n, 2, &mut zz)?;
        for i in 0..n {
            let pred: i32 = if i < para.len()
                && para[i].c != u32::MAX
                && (para[i].a as usize) < i
                && (para[i].b as usize) < i
                && (para[i].c as usize) < i
            {
                out[para[i].a as usize][c] as i32 + out[para[i].b as usize][c] as i32
                    - out[para[i].c as usize][c] as i32
            } else if i < para.len()
                && para[i].a != u32::MAX
                && (para[i].a as usize) < i
            {
                out[para[i].a as usize][c] as i32
            } else if i > 0 {
                out[i - 1][c] as i32
            } else {
                0
            };
            out[i][c] = (pred as u16).wrapping_add(zigzag_decode_i32(zz[i]) as i16 as u16);
        }
    }
    Ok(out)
}

fn encode_oct_planes(q: &[[i16; 2]], nbytes: usize, out: &mut Vec<u8>) {
    let n = q.len();
    let mut zz = Vec::with_capacity(n);
    for c in 0..2 {
        zz.clear();
        let mut prev = 0i16;
        for v in q {
            let d: i32 = if nbytes == 1 {
                (v[c] as i8).wrapping_sub(prev as i8) as i32
            } else {
                v[c].wrapping_sub(prev) as i32
            };
            zz.push(zigzag_encode_i32(d));
            prev = v[c];
        }
        pack_u32_planes(&zz, nbytes, out);
    }
}

fn decode_oct_planes(payload: &[u8], n: usize, nbytes: usize) -> Result<Vec<[i16; 2]>> {
    let mut pos = 0usize;
    let mut out = vec![[0i16; 2]; n];
    let mut zz = Vec::with_capacity(n);
    for c in 0..2 {
        unpack_u32_planes(payload, &mut pos, n, nbytes, &mut zz)?;
        let mut prev = 0i16;
        for i in 0..n {
            let v: i16 = if nbytes == 1 {
                (prev as i8).wrapping_add(zigzag_decode_i32(zz[i]) as i8) as i16
            } else {
                prev.wrapping_add(zigzag_decode_i32(zz[i]) as i16)
            };
            out[i][c] = v;
            prev = v;
        }
    }
    Ok(out)
}

/// Compact FIFO-64 index encoder (identical wire design to GLBF v2 `IDX_FIFO64`).
pub(crate) fn encode_indices_compact(canon_idxs: &[u32]) -> (Vec<u8>, Vec<u8>) {
    let ntris = canon_idxs.len() / 3;
    let mut codes = Vec::with_capacity(ntris + ntris / 2);
    let mut vdata = Vec::with_capacity(ntris / 2);

    let mut hwm: u32 = 0;
    let mut ef_a = [u32::MAX; 64];
    let mut ef_b = [u32::MAX; 64];
    let mut ef_pos = 0usize;
    let mut vf = [u32::MAX; 64];
    let mut vf_pos = 0usize;

    let enc_v = |v: u32, vf: &[u32; 64], vf_pos: usize, hwm: &mut u32, vdata: &mut Vec<u8>| -> u8 {
        if v == *hwm {
            *hwm = v.wrapping_add(1);
            return 0;
        }
        for k in 0..64 {
            if vf[vf_pos.wrapping_sub(1 + k) & 63] == v {
                return (1 + k) as u8;
            }
        }
        if v < *hwm {
            write_varint(vdata, ((*hwm - v) as u64) << 1);
        } else {
            write_varint(vdata, (((v - *hwm) as u64) << 1) | 1);
            *hwm = v.wrapping_add(1);
        }
        65
    };

    for t in 0..ntris {
        let a = canon_idxs[t * 3];
        let b = canon_idxs[t * 3 + 1];
        let c = canon_idxs[t * 3 + 2];
        let mut matched = None;
        for k in 0..64 {
            let idx = ef_pos.wrapping_sub(1 + k) & 63;
            let (ea, eb) = (ef_a[idx], ef_b[idx]);
            if ea == b && eb == a {
                matched = Some((k, 0u8));
                break;
            }
            if ea == c && eb == b {
                matched = Some((k, 1u8));
                break;
            }
            if ea == a && eb == c {
                matched = Some((k, 2u8));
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
                codes.push((rot << 6) | (k as u8));
            } else {
                let vc = enc_v(third, &vf, vf_pos, &mut hwm, &mut vdata);
                codes.push(0xFE);
                codes.push((rot << 6) | (k as u8));
                codes.push(vc);
            }
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 63;
        } else {
            codes.push(0xFF);
            for v in [a, b, c] {
                let vc = enc_v(v, &vf, vf_pos, &mut hwm, &mut vdata);
                codes.push(vc);
                vf[vf_pos] = v;
                vf_pos = (vf_pos + 1) & 63;
            }
        }
        for (x, y) in [(a, b), (b, c), (c, a)] {
            ef_a[ef_pos] = x;
            ef_b[ef_pos] = y;
            ef_pos = (ef_pos + 1) & 63;
        }
    }
    (codes, vdata)
}

pub(crate) fn decode_indices_compact(
    codes: &[u8],
    vdata: &[u8],
    idx_count: usize,
    nverts: usize,
) -> Result<Vec<u32>> {
    let ntris = idx_count / 3;
    let mut out = Vec::with_capacity(idx_count);
    let mut cpos = 0usize;
    let mut vpos = 0usize;
    let mut hwm = 0u32;
    let mut ef_a = [0u32; 64];
    let mut ef_b = [0u32; 64];
    let mut ef_pos = 0usize;
    let mut vf = [0u32; 64];
    let mut vf_pos = 0usize;

    let mut dec_v = |vc: u8, vf: &[u32; 64], vf_pos: usize, hwm: &mut u32| -> Result<u32> {
        let v = if vc == 0 {
            let cur = *hwm;
            *hwm = cur.wrapping_add(1);
            cur
        } else if vc <= 64 {
            vf[vf_pos.wrapping_sub(vc as usize) & 63]
        } else if vc == 65 {
            let u = read_varint(vdata, &mut vpos)?;
            if (u & 1) == 0 {
                hwm.checked_sub((u >> 1) as u32)
                    .ok_or_else(|| glb_err("index delta underflow"))?
            } else {
                let v = hwm.wrapping_add((u >> 1) as u32);
                *hwm = v.wrapping_add(1);
                v
            }
        } else {
            return Err(glb_err(format!("invalid compact vertex code {vc}")));
        };
        if (v as usize) >= nverts {
            return Err(glb_err("decoded index out of bounds"));
        }
        Ok(v)
    };

    for _ in 0..ntris {
        let tag = read_u8(codes, &mut cpos)?;
        let (a, b, c) = if tag < 0xC0 {
            let rot = tag >> 6;
            let k = (tag & 0x3F) as usize;
            let idx = ef_pos.wrapping_sub(1 + k) & 63;
            let (ea, eb) = (ef_a[idx], ef_b[idx]);
            let third = hwm;
            hwm = hwm.wrapping_add(1);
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
            let idx = ef_pos.wrapping_sub(1 + k) & 63;
            let (ea, eb) = (ef_a[idx], ef_b[idx]);
            let vc = read_u8(codes, &mut cpos)?;
            let third = dec_v(vc, &vf, vf_pos, &mut hwm)?;
            vf[vf_pos] = third;
            vf_pos = (vf_pos + 1) & 63;
            match rot {
                0 => (eb, ea, third),
                1 => (third, eb, ea),
                _ => (ea, third, eb),
            }
        } else {
            let mut tri = [0u32; 3];
            for slot in &mut tri {
                let vc = read_u8(codes, &mut cpos)?;
                let v = dec_v(vc, &vf, vf_pos, &mut hwm)?;
                vf[vf_pos] = v;
                vf_pos = (vf_pos + 1) & 63;
                *slot = v;
            }
            (tri[0], tri[1], tri[2])
        };
        out.extend_from_slice(&[a, b, c]);
        for (x, y) in [(a, b), (b, c), (c, a)] {
            ef_a[ef_pos] = x;
            ef_b[ef_pos] = y;
            ef_pos = (ef_pos + 1) & 63;
        }
    }
    Ok(out)
}

/// Emit a compact glTF 2.0 `.glb` using `KHR_mesh_quantization` (`u16` positions
/// with node translation/scale, `i8` normalized normals, `u16` normalized UVs).
fn build_khr_quantized_glb<T>(
    prims: &[T],
    image_spans: &[(usize, usize)],
    cooked_images: &[(usize, usize, Vec<u8>, &'static str)],
    orig_bin: &[u8],
    pos_bits: u8,
) -> Vec<u8>
where
    T: KhrPrimView,
{
    let mut bin = Vec::new();
    let mut bvs = Vec::new();
    let mut accs = Vec::new();
    let mut nodes = Vec::new();
    let mut meshes = Vec::new();
    let mut images_json = Vec::new();

    let pad4 = |buf: &mut Vec<u8>| {
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    };

    let scale_denom = ((1u32 << pos_bits) - 1) as f32;

    for (pi, pr) in prims.iter().enumerate() {
        pad4(&mut bin);
        let idx_off = bin.len();
        let idx_comp = if pr.idx_is_u32() {
            for &v in pr.indices() {
                bin.extend_from_slice(&v.to_le_bytes());
            }
            5125u16
        } else {
            for &v in pr.indices() {
                bin.extend_from_slice(&(v as u16).to_le_bytes());
            }
            5123u16
        };
        let idx_len = bin.len() - idx_off;
        let idx_bv = bvs.len();
        bvs.push(format!("{{\"buffer\":0,\"byteOffset\":{idx_off},\"byteLength\":{idx_len}}}"));
        let idx_acc = accs.len();
        accs.push(format!(
            "{{\"bufferView\":{idx_bv},\"componentType\":{idx_comp},\"count\":{},\"type\":\"SCALAR\"}}",
            pr.indices().len()
        ));

        // POSITION: UNSIGNED_SHORT (5123), 4-byte padded stride=8 (vec3 u16 + 2B pad per spec)
        pad4(&mut bin);
        let pos_off = bin.len();
        let mut pmin = [u16::MAX; 3];
        let mut pmax = [0u16; 3];
        for &q in pr.pos_q() {
            for c in 0..3 {
                pmin[c] = pmin[c].min(q[c]);
                pmax[c] = pmax[c].max(q[c]);
                bin.extend_from_slice(&q[c].to_le_bytes());
            }
            bin.extend_from_slice(&0u16.to_le_bytes()); // 4-byte element alignment per glTF spec
        }
        let pos_len = bin.len() - pos_off;
        let pos_bv = bvs.len();
        bvs.push(format!(
            "{{\"buffer\":0,\"byteOffset\":{pos_off},\"byteLength\":{pos_len},\"byteStride\":8}}"
        ));
        let pos_acc = accs.len();
        accs.push(format!(
            "{{\"bufferView\":{pos_bv},\"componentType\":5123,\"count\":{},\"type\":\"VEC3\",\"min\":[{},{},{}],\"max\":[{},{},{}]}}",
            pr.pos_q().len(),
            pmin[0], pmin[1], pmin[2],
            pmax[0], pmax[1], pmax[2],
        ));

        let mut attr_fields = vec![format!("\"POSITION\":{pos_acc}")];

        // NORMAL: BYTE (5120) normalized, stride=4
        if let Some(nrms) = pr.nrm_f32() {
            pad4(&mut bin);
            let n_off = bin.len();
            for &n in nrms {
                let x = (n[0] * 127.0).round().clamp(-127.0, 127.0) as i8;
                let y = (n[1] * 127.0).round().clamp(-127.0, 127.0) as i8;
                let z = (n[2] * 127.0).round().clamp(-127.0, 127.0) as i8;
                bin.extend_from_slice(&[x as u8, y as u8, z as u8, 0]);
            }
            let n_len = bin.len() - n_off;
            let n_bv = bvs.len();
            bvs.push(format!(
                "{{\"buffer\":0,\"byteOffset\":{n_off},\"byteLength\":{n_len},\"byteStride\":4}}"
            ));
            let n_acc = accs.len();
            accs.push(format!(
                "{{\"bufferView\":{n_bv},\"componentType\":5120,\"normalized\":true,\"count\":{},\"type\":\"VEC3\"}}",
                nrms.len()
            ));
            attr_fields.push(format!("\"NORMAL\":{n_acc}"));
        }

        // TEXCOORD_0: UNSIGNED_SHORT (5123) normalized (or f32 if UVs outside [0,1])
        if let Some(uvs) = pr.uv_f32() {
            let in_unit = uvs
                .iter()
                .all(|u| u[0] >= 0.0 && u[0] <= 1.0 && u[1] >= 0.0 && u[1] <= 1.0);
            pad4(&mut bin);
            let u_off = bin.len();
            if in_unit {
                for &u in uvs {
                    let qu = (u[0] * 65535.0).round().clamp(0.0, 65535.0) as u16;
                    let qv = (u[1] * 65535.0).round().clamp(0.0, 65535.0) as u16;
                    bin.extend_from_slice(&qu.to_le_bytes());
                    bin.extend_from_slice(&qv.to_le_bytes());
                }
                let u_len = bin.len() - u_off;
                let u_bv = bvs.len();
                bvs.push(format!(
                    "{{\"buffer\":0,\"byteOffset\":{u_off},\"byteLength\":{u_len}}}"
                ));
                let u_acc = accs.len();
                accs.push(format!(
                    "{{\"bufferView\":{u_bv},\"componentType\":5123,\"normalized\":true,\"count\":{},\"type\":\"VEC2\"}}",
                    uvs.len()
                ));
                attr_fields.push(format!("\"TEXCOORD_0\":{u_acc}"));
            } else {
                for &u in uvs {
                    bin.extend_from_slice(&u[0].to_le_bytes());
                    bin.extend_from_slice(&u[1].to_le_bytes());
                }
                let u_len = bin.len() - u_off;
                let u_bv = bvs.len();
                bvs.push(format!(
                    "{{\"buffer\":0,\"byteOffset\":{u_off},\"byteLength\":{u_len}}}"
                ));
                let u_acc = accs.len();
                accs.push(format!(
                    "{{\"bufferView\":{u_bv},\"componentType\":5126,\"count\":{},\"type\":\"VEC2\"}}",
                    uvs.len()
                ));
                attr_fields.push(format!("\"TEXCOORD_0\":{u_acc}"));
            }
        }

        meshes.push(format!(
            "{{\"primitives\":[{{\"attributes\":{{{}}},\"indices\":{idx_acc}}}]}}",
            attr_fields.join(",")
        ));
        let pm = pr.pos_min();
        let ps = pr.pos_span();
        nodes.push(format!(
            "{{\"mesh\":{pi},\"translation\":[{},{},{}],\"scale\":[{},{},{}]}}",
            pm[0],
            pm[1],
            pm[2],
            ps[0] / scale_denom,
            ps[1] / scale_denom,
            ps[2] / scale_denom,
        ));
    }

    for &(off, len) in image_spans {
        pad4(&mut bin);
        let ioff = bin.len();
        let (bytes, mime) = match cooked_images.iter().find(|(co, _, _, _)| *co == off) {
            Some((_, _, c, m)) => (c.as_slice(), *m),
            None => {
                let raw = &orig_bin[off..off + len];
                let m = if raw.starts_with(b"\x89PNG") {
                    "image/png"
                } else {
                    "image/jpeg"
                };
                (raw, m)
            }
        };
        bin.extend_from_slice(bytes);
        let ibv = bvs.len();
        bvs.push(format!(
            "{{\"buffer\":0,\"byteOffset\":{ioff},\"byteLength\":{}}}",
            bytes.len()
        ));
        images_json.push(format!("{{\"bufferView\":{ibv},\"mimeType\":\"{mime}\"}}"));
    }
    pad4(&mut bin);

    let node_indices: Vec<String> = (0..nodes.len()).map(|i| i.to_string()).collect();
    let img_section = if images_json.is_empty() {
        String::new()
    } else {
        format!(",\"images\":[{}]", images_json.join(","))
    };
    let mut json = format!(
        "{{\"asset\":{{\"version\":\"2.0\",\"generator\":\"arcmax-gameship\"}},\"extensionsUsed\":[\"KHR_mesh_quantization\"],\"extensionsRequired\":[\"KHR_mesh_quantization\"],\"scene\":0,\"scenes\":[{{\"nodes\":[{}]}}],\"nodes\":[{}],\"meshes\":[{}],\"accessors\":[{}],\"bufferViews\":[{}],\"buffers\":[{{\"byteLength\":{}}}]{}}}",
        node_indices.join(","),
        nodes.join(","),
        meshes.join(","),
        accs.join(","),
        bvs.join(","),
        bin.len(),
        img_section,
    )
    .into_bytes();
    while json.len() % 4 != 0 {
        json.push(b' ');
    }

    let total_len = 12 + 8 + json.len() + 8 + bin.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"glTF");
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(total_len as u32).to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(b"JSON");
    out.extend_from_slice(&json);
    out.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    out.extend_from_slice(b"BIN\0");
    out.extend_from_slice(&bin);
    out
}

trait KhrPrimView {
    fn indices(&self) -> &[u32];
    fn idx_is_u32(&self) -> bool;
    fn pos_min(&self) -> [f32; 3];
    fn pos_span(&self) -> [f32; 3];
    fn pos_q(&self) -> &[[u16; 3]];
    fn nrm_f32(&self) -> Option<&[[f32; 3]]>;
    fn uv_f32(&self) -> Option<&[[f32; 2]]>;
}

// Implement KhrPrimView for the local struct inside cook_glb via a small module-level struct.
struct KhrCookedPrim {
    indices: Vec<u32>,
    idx_is_u32: bool,
    pos_min: [f32; 3],
    pos_span: [f32; 3],
    pos_q: Vec<[u16; 3]>,
    nrm_f32: Option<Vec<[f32; 3]>>,
    uv_f32: Option<Vec<[f32; 2]>>,
}

impl KhrPrimView for KhrCookedPrim {
    fn indices(&self) -> &[u32] {
        &self.indices
    }
    fn idx_is_u32(&self) -> bool {
        self.idx_is_u32
    }
    fn pos_min(&self) -> [f32; 3] {
        self.pos_min
    }
    fn pos_span(&self) -> [f32; 3] {
        self.pos_span
    }
    fn pos_q(&self) -> &[[u16; 3]] {
        &self.pos_q
    }
    fn nrm_f32(&self) -> Option<&[[f32; 3]]> {
        self.nrm_f32.as_deref()
    }
    fn uv_f32(&self) -> Option<&[[f32; 2]]> {
        self.uv_f32.as_deref()
    }
}

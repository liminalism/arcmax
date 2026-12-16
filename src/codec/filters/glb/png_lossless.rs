//! Pure-Rust, 100% pixel-exact PNG unwrapper (`IDAT` deflate unwrap + SubGreen/MED
//! spatial prediction -> canonical `flate2` re-encode) for `glb:reorder` and game-ship.
//!
//! Uses only `flate2` (`zlib-rs`, behind the `deflate` feature) and `crc32fast`.
//! Preserves all ancillary PNG chunks (`gAMA`, `sRGB`, `cHRM`, `pHYs`, `tEXt`, etc.)
//! and restores 100% identical RGBA/RGB/Gray pixel values.

use crate::codec::filters::glb::wire::glb_err;
#[cfg(feature = "deflate")]
use crate::codec::filters::glb::wire::{read_slice, read_u8, read_varint, write_varint};
use crate::error::Result;

#[cfg(feature = "deflate")]
const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
#[cfg(feature = "deflate")]
const PLO_MAGIC: &[u8; 4] = b"PLO1";

#[cfg(feature = "deflate")]
const MODE_SCANLINES: u8 = 0;
#[cfg(feature = "deflate")]
const MODE_SUBGREEN_MED: u8 = 1;

/// Parsed raw PNG pixel image plus preserved non-IDAT chunks.
#[derive(Debug, Clone)]
pub struct DecodedPng {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub bpp: usize,
    /// Raw unfiltered pixel bytes (`width * height * bpp`).
    pub pixels: Vec<u8>,
    /// Raw PNG chunks before `IDAT` (including `IHDR`), stored as `(chunk_type, chunk_data)`.
    pub pre_chunks: Vec<([u8; 4], Vec<u8>)>,
    /// Raw PNG chunks after `IDAT` (excluding `IEND`).
    pub post_chunks: Vec<([u8; 4], Vec<u8>)>,
}

/// Decode a standard 8-bit non-interlaced PNG (Gray/RGB/GrayA/RGBA) into raw pixels.
#[cfg(feature = "deflate")]
pub fn decode_png_pixels(raw: &[u8]) -> Option<DecodedPng> {
    use std::io::Read;

    if raw.len() < 33 || &raw[..8] != PNG_SIG {
        return None;
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut pre_chunks = Vec::new();
    let mut post_chunks = Vec::new();
    let mut idat_buf = Vec::new();

    while pos + 12 <= raw.len() {
        let len = u32::from_be_bytes(raw[pos..pos + 4].try_into().ok()?) as usize;
        let ctype: [u8; 4] = raw[pos + 4..pos + 8].try_into().ok()?;
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > raw.len() {
            return None;
        }
        let cdata = &raw[data_start..data_end];
        pos = data_end + 4;

        match &ctype {
            b"IHDR" => {
                if len != 13 || saw_ihdr {
                    return None;
                }
                width = u32::from_be_bytes(cdata[0..4].try_into().ok()?);
                height = u32::from_be_bytes(cdata[4..8].try_into().ok()?);
                bit_depth = cdata[8];
                color_type = cdata[9];
                let comp = cdata[10];
                let filt = cdata[11];
                let interlace = cdata[12];
                if width == 0
                    || height == 0
                    || bit_depth != 8
                    || comp != 0
                    || filt != 0
                    || interlace != 0
                {
                    return None;
                }
                if !matches!(color_type, 0 | 2 | 4 | 6) {
                    return None;
                }
                saw_ihdr = true;
                pre_chunks.push((ctype, cdata.to_vec()));
            }
            b"IDAT" => {
                saw_idat = true;
                idat_buf.extend_from_slice(cdata);
            }
            b"IEND" => break,
            _ => {
                if !saw_idat {
                    pre_chunks.push((ctype, cdata.to_vec()));
                } else {
                    post_chunks.push((ctype, cdata.to_vec()));
                }
            }
        }
    }

    if !saw_ihdr || !saw_idat {
        return None;
    }

    let bpp = match color_type {
        0 => 1usize,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let stride = (width as usize).checked_mul(bpp)?;
    let expected_scan = (height as usize).checked_mul(stride.checked_add(1)?)?;
    if expected_scan > 256 * 1024 * 1024 {
        return None;
    }

    let mut scanlines = Vec::with_capacity(expected_scan);
    let mut dec = flate2::read::ZlibDecoder::new(idat_buf.as_slice());
    dec.read_to_end(&mut scanlines).ok()?;
    if scanlines.len() != expected_scan {
        return None;
    }

    let pixels = unfilter_png_scanlines(&scanlines, width as usize, height as usize, bpp)?;
    Some(DecodedPng {
        width,
        height,
        bit_depth,
        color_type,
        bpp,
        pixels,
        pre_chunks,
        post_chunks,
    })
}

/// Encode raw pixels + preserved chunks into a deterministic, valid PNG file.
#[cfg(feature = "deflate")]
pub fn encode_canonical_png(img: &DecodedPng) -> Result<Vec<u8>> {
    encode_canonical_png_padded(img, None)
}

/// Encode raw pixels + preserved chunks into a deterministic, valid PNG file,
/// optionally padding with a zero-filled RFC 2083 ancillary chunk (`aMXp`) before
/// `IEND` so the total byte length equals `target_len` verbatim.
///
/// Returns `Ok(None)` if `target_len` cannot be matched without exceeding it (or
/// if the gap is `1..=11` bytes, which is smaller than a 12-byte chunk header+CRC).
#[cfg(feature = "deflate")]
pub fn encode_canonical_png_exact_len(img: &DecodedPng, target_len: usize) -> Result<Option<Vec<u8>>> {
    let base = encode_canonical_png_padded(img, None)?;
    if base.len() == target_len {
        return Ok(Some(base));
    }
    if base.len() + 12 <= target_len {
        let pad_payload_len = target_len - base.len() - 12;
        return Ok(Some(encode_canonical_png_padded(img, Some(pad_payload_len))?));
    }
    Ok(None)
}

#[cfg(feature = "deflate")]
fn encode_canonical_png_padded(img: &DecodedPng, pad_payload_len: Option<usize>) -> Result<Vec<u8>> {
    use std::io::Write;

    let w = img.width as usize;
    let h = img.height as usize;
    let stride = w * img.bpp;
    if img.pixels.len() != h * stride {
        return Err(glb_err("PNG pixel buffer length mismatch"));
    }

    let filtered = filter_png_scanlines(&img.pixels, w, h, img.bpp);
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    enc.write_all(&filtered)?;
    let idat = enc.finish()?;

    let extra = pad_payload_len.map_or(0, |n| n + 12);
    let mut out = Vec::with_capacity(idat.len() + 256 + extra);
    out.extend_from_slice(PNG_SIG);
    for (ct, cd) in &img.pre_chunks {
        if ct == b"aMXp" {
            continue;
        }
        write_png_chunk(&mut out, ct, cd);
    }
    write_png_chunk(&mut out, b"IDAT", &idat);
    for (ct, cd) in &img.post_chunks {
        if ct == b"aMXp" {
            continue;
        }
        write_png_chunk(&mut out, ct, cd);
    }
    if let Some(pad_len) = pad_payload_len {
        let zeros = vec![0u8; pad_len];
        write_png_chunk(&mut out, b"aMXp", &zeros);
    }
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// Canonicalize a PNG into its deterministic `flate2` re-encoded form (pixel-identical)
/// preserving exact byte length via `aMXp` ancillary padding.
/// Returns `None` if unsupported or if canonical length exceeds original length.
#[cfg(feature = "deflate")]
pub fn canonicalize_png_exact_len(raw: &[u8]) -> Option<Vec<u8>> {
    let img = decode_png_pixels(raw)?;
    encode_canonical_png_exact_len(&img, raw.len()).ok()?
}

/// Unwrap a PNG into a compact `PLO1` payload (`SubGreen + MED` planes or raw filtered
/// scanlines) for superior downstream LZMA2/Zstd compression, guaranteed to decode
/// back to exact length `raw.len()`.
#[cfg(feature = "deflate")]
pub fn encode_png_lossless(raw: &[u8]) -> Option<Vec<u8>> {
    let img = decode_png_pixels(raw)?;
    // Verify canonical re-encode fits within `raw.len()` with exact length preservation.
    let canonical = encode_canonical_png_exact_len(&img, raw.len()).ok()??;
    if canonical.len() != raw.len() {
        return None;
    }

    let w = img.width as usize;
    let h = img.height as usize;

    // Candidate 0: standard PNG filtered scanlines (fast, works for any color_type)
    let scan_cand = filter_png_scanlines(&img.pixels, w, h, img.bpp);

    // Candidate 1: SubGreen + MED predictor planes (only for RGB/RGBA)
    let (mode, body) = if img.bpp == 3 || img.bpp == 4 {
        let med_cand = encode_subgreen_med(&img.pixels, w, h, img.bpp);
        if quick_byte_entropy_score(&med_cand) < quick_byte_entropy_score(&scan_cand) {
            (MODE_SUBGREEN_MED, med_cand)
        } else {
            (MODE_SCANLINES, scan_cand)
        }
    } else {
        (MODE_SCANLINES, scan_cand)
    };

    let mut out = Vec::with_capacity(body.len() + 256);
    out.extend_from_slice(PLO_MAGIC);
    write_varint(&mut out, raw.len() as u64);
    write_varint(&mut out, img.width as u64);
    write_varint(&mut out, img.height as u64);
    out.push(img.bit_depth);
    out.push(img.color_type);
    out.push(mode);

    let filtered_pre: Vec<_> = img
        .pre_chunks
        .iter()
        .filter(|(ct, _)| ct != b"aMXp")
        .collect();
    write_varint(&mut out, filtered_pre.len() as u64);
    for (ct, cd) in filtered_pre {
        out.extend_from_slice(ct);
        write_varint(&mut out, cd.len() as u64);
        out.extend_from_slice(cd);
    }
    let filtered_post: Vec<_> = img
        .post_chunks
        .iter()
        .filter(|(ct, _)| ct != b"aMXp")
        .collect();
    write_varint(&mut out, filtered_post.len() as u64);
    for (ct, cd) in filtered_post {
        out.extend_from_slice(ct);
        write_varint(&mut out, cd.len() as u64);
        out.extend_from_slice(cd);
    }

    write_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    Some(out)
}

/// Reconstruct a deterministic, 100% pixel-identical PNG from a `PLO1` payload.
pub fn decode_png_lossless(payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    #[cfg(not(feature = "deflate"))]
    {
        let _ = (payload, out);
        return Err(glb_err(
            "decoding PLO1 lossless PNG region requires the 'deflate' feature",
        ));
    }

    #[cfg(feature = "deflate")]
    {
        let mut pos = 0usize;
        let magic = read_slice(payload, &mut pos, 4)?;
        if magic != PLO_MAGIC {
            return Err(glb_err("bad PLO1 lossless PNG magic"));
        }
        let target_len = read_varint(payload, &mut pos)? as usize;
        let width = read_varint(payload, &mut pos)? as u32;
        let height = read_varint(payload, &mut pos)? as u32;
        let bit_depth = read_u8(payload, &mut pos)?;
        let color_type = read_u8(payload, &mut pos)?;
        let mode = read_u8(payload, &mut pos)?;
        let bpp = match color_type {
            0 => 1usize,
            2 => 3,
            4 => 2,
            6 => 4,
            _ => return Err(glb_err(format!("invalid PNG color_type {color_type}"))),
        };

        let n_pre = read_varint(payload, &mut pos)? as usize;
        let mut pre_chunks = Vec::with_capacity(n_pre);
        for _ in 0..n_pre {
            let ct: [u8; 4] = read_slice(payload, &mut pos, 4)?.try_into().unwrap();
            let clen = read_varint(payload, &mut pos)? as usize;
            let cd = read_slice(payload, &mut pos, clen)?.to_vec();
            pre_chunks.push((ct, cd));
        }
        let n_post = read_varint(payload, &mut pos)? as usize;
        let mut post_chunks = Vec::with_capacity(n_post);
        for _ in 0..n_post {
            let ct: [u8; 4] = read_slice(payload, &mut pos, 4)?.try_into().unwrap();
            let clen = read_varint(payload, &mut pos)? as usize;
            let cd = read_slice(payload, &mut pos, clen)?.to_vec();
            post_chunks.push((ct, cd));
        }

        let body_len = read_varint(payload, &mut pos)? as usize;
        let body = read_slice(payload, &mut pos, body_len)?;

        let pixels = match mode {
            MODE_SCANLINES => {
                unfilter_png_scanlines(body, width as usize, height as usize, bpp)
                    .ok_or_else(|| glb_err("invalid PNG scanlines in PLO1"))?
            }
            MODE_SUBGREEN_MED => {
                decode_subgreen_med(body, width as usize, height as usize, bpp)?
            }
            other => return Err(glb_err(format!("unknown PLO1 mode {other}"))),
        };

        let img = DecodedPng {
            width,
            height,
            bit_depth,
            color_type,
            bpp,
            pixels,
            pre_chunks,
            post_chunks,
        };
        let png = encode_canonical_png_exact_len(&img, target_len)?
            .ok_or_else(|| glb_err("PLO1 canonical PNG exceeded target byte length"))?;
        out.extend_from_slice(&png);
        Ok(())
    }
}

#[cfg(feature = "deflate")]
fn write_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut h = crc32fast::Hasher::new();
    h.update(ctype);
    h.update(data);
    out.extend_from_slice(&h.finalize().to_be_bytes());
}

#[cfg(feature = "deflate")]
#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

#[cfg(feature = "deflate")]
fn unfilter_png_scanlines(scan: &[u8], w: usize, h: usize, bpp: usize) -> Option<Vec<u8>> {
    let stride = w.checked_mul(bpp)?;
    let row_len = stride.checked_add(1)?;
    if scan.len() != h.checked_mul(row_len)? {
        return None;
    }
    let mut pixels = vec![0u8; h * stride];
    for y in 0..h {
        let ftype = scan[y * row_len];
        let src = &scan[y * row_len + 1..y * row_len + 1 + stride];
        let row_start = y * stride;
        for x in 0..stride {
            let a = if x >= bpp { pixels[row_start + x - bpp] } else { 0 };
            let b = if y > 0 { pixels[row_start - stride + x] } else { 0 };
            let c = if y > 0 && x >= bpp {
                pixels[row_start - stride + x - bpp]
            } else {
                0
            };
            let pred = match ftype {
                0 => 0,
                1 => a,
                2 => b,
                3 => (((a as u16) + (b as u16)) >> 1) as u8,
                4 => paeth_predictor(a, b, c),
                _ => return None,
            };
            pixels[row_start + x] = src[x].wrapping_add(pred);
        }
    }
    Some(pixels)
}

#[cfg(feature = "deflate")]
fn filter_png_scanlines(pixels: &[u8], w: usize, h: usize, bpp: usize) -> Vec<u8> {
    let stride = w * bpp;
    let mut out = Vec::with_capacity(h * (stride + 1));
    let mut cand = vec![0u8; stride];
    let mut best_row = vec![0u8; stride];

    for y in 0..h {
        let row = &pixels[y * stride..(y + 1) * stride];
        let prev = if y > 0 {
            Some(&pixels[(y - 1) * stride..y * stride])
        } else {
            None
        };

        let mut best_ftype = 0u8;
        let mut best_score = u64::MAX;

        for ftype in 0..=4u8 {
            let mut score = 0u64;
            for x in 0..stride {
                let a = if x >= bpp { row[x - bpp] } else { 0 };
                let b = prev.map_or(0, |p| p[x]);
                let c = if x >= bpp {
                    prev.map_or(0, |p| p[x - bpp])
                } else {
                    0
                };
                let pred = match ftype {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => (((a as u16) + (b as u16)) >> 1) as u8,
                    _ => paeth_predictor(a, b, c),
                };
                let v = row[x].wrapping_sub(pred);
                cand[x] = v;
                score += (v as i8).unsigned_abs() as u64;
            }
            if score < best_score {
                best_score = score;
                best_ftype = ftype;
                best_row.copy_from_slice(&cand);
            }
        }
        out.push(best_ftype);
        out.extend_from_slice(&best_row);
    }
    out
}

#[cfg(feature = "deflate")]
#[inline]
fn med_predict(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let min_ab = a.min(b);
    let max_ab = a.max(b);
    if c >= max_ab {
        min_ab as u8
    } else if c <= min_ab {
        max_ab as u8
    } else {
        (a + b - c).clamp(0, 255) as u8
    }
}

/// Reversible SubGreen (`G`, `R-G`, `B-G`, `[A]`) + JPEG-LS MED spatial predictor
/// stored as separate channel planes.
#[cfg(feature = "deflate")]
fn encode_subgreen_med(pixels: &[u8], w: usize, h: usize, bpp: usize) -> Vec<u8> {
    let npix = w * h;
    let mut planes = vec![vec![0u8; npix]; bpp];
    for i in 0..npix {
        let r = pixels[i * bpp];
        let g = pixels[i * bpp + 1];
        let b = pixels[i * bpp + 2];
        planes[0][i] = g;
        planes[1][i] = r.wrapping_sub(g);
        planes[2][i] = b.wrapping_sub(g);
        if bpp == 4 {
            planes[3][i] = pixels[i * bpp + 3];
        }
    }

    let mut out = Vec::with_capacity(npix * bpp);
    for plane in &planes {
        for y in 0..h {
            let row = y * w;
            for x in 0..w {
                let a = if x > 0 { plane[row + x - 1] } else { 0 };
                let b = if y > 0 { plane[row - w + x] } else { 0 };
                let c = if x > 0 && y > 0 {
                    plane[row - w + x - 1]
                } else {
                    0
                };
                out.push(plane[row + x].wrapping_sub(med_predict(a, b, c)));
            }
        }
    }
    out
}

#[cfg(feature = "deflate")]
fn decode_subgreen_med(body: &[u8], w: usize, h: usize, bpp: usize) -> Result<Vec<u8>> {
    let npix = w
        .checked_mul(h)
        .ok_or_else(|| glb_err("PNG dimensions overflow"))?;
    if body.len() != npix * bpp {
        return Err(glb_err("PLO1 SubGreen/MED body length mismatch"));
    }

    let mut planes = vec![vec![0u8; npix]; bpp];
    for ch in 0..bpp {
        let src = &body[ch * npix..(ch + 1) * npix];
        let dst = &mut planes[ch];
        for y in 0..h {
            let row = y * w;
            for x in 0..w {
                let a = if x > 0 { dst[row + x - 1] } else { 0 };
                let b = if y > 0 { dst[row - w + x] } else { 0 };
                let c = if x > 0 && y > 0 {
                    dst[row - w + x - 1]
                } else {
                    0
                };
                dst[row + x] = src[row + x].wrapping_add(med_predict(a, b, c));
            }
        }
    }

    let mut pixels = vec![0u8; npix * bpp];
    for i in 0..npix {
        let g = planes[0][i];
        let dr = planes[1][i];
        let db = planes[2][i];
        pixels[i * bpp] = dr.wrapping_add(g);
        pixels[i * bpp + 1] = g;
        pixels[i * bpp + 2] = db.wrapping_add(g);
        if bpp == 4 {
            pixels[i * bpp + 3] = planes[3][i];
        }
    }
    Ok(pixels)
}

#[cfg(feature = "deflate")]
fn quick_byte_entropy_score(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let step = (data.len() / 65536).max(1);
    let mut counts = [0u64; 256];
    let mut n = 0u64;
    let mut i = 0usize;
    while i < data.len() {
        counts[data[i] as usize] += 1;
        n += 1;
        i += step;
    }
    let nf = n as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / nf;
            h -= p * p.log2();
        }
    }
    h * (data.len() as f64)
}

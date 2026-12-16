//! Pure-Rust game-ship texture pipeline:
//! - Area-box / bilinear downscaling (`:maxtex=2048|1024`)
//! - Baseline JPEG spatial decoder & lossy 4:2:0 FDCT encoder (zero C/FFI)
//! - Canonical PNG downscaling via `arcmax::codec::filters::glb::png_lossless`
//! - GPU-native BC1 (DXT1 RGB, 4 bpp) & BC5 (RGTC2 normal maps, 8 bpp) block encoders

use arcmax::codec::filters::glb::png_lossless::{decode_png_pixels, encode_canonical_png};

/// Decoded raw RGB/RGBA raster image.
#[derive(Debug, Clone)]
pub struct RasterImage {
    pub width: u32,
    pub height: u32,
    /// Bytes per pixel (3 = RGB8, 4 = RGBA8, 1 = Gray8).
    pub bpp: usize,
    pub pixels: Vec<u8>,
}

/// Downscale an interleaved `u8` image (`bpp` in `1..=4`) so `max(w, h) <= max_dim`
/// using an area-averaging box filter (high quality, zero ringing).
pub fn downscale_pixels(
    pixels: &[u8],
    w: u32,
    h: u32,
    bpp: usize,
    max_dim: u32,
) -> (Vec<u8>, u32, u32) {
    if w <= max_dim && h <= max_dim {
        return (pixels.to_vec(), w, h);
    }
    let scale = (max_dim as f64) / (w.max(h) as f64);
    let nw = ((w as f64 * scale).round() as u32).max(1);
    let nh = ((h as f64 * scale).round() as u32).max(1);

    let mut out = vec![0u8; (nw as usize) * (nh as usize) * bpp];
    let sx = (w as f64) / (nw as f64);
    let sy = (h as f64) / (nh as f64);

    for ny in 0..nh as usize {
        let y0 = ((ny as f64) * sy).floor() as usize;
        let y1 = ((((ny + 1) as f64) * sy).ceil() as usize).min(h as usize).max(y0 + 1);
        for nx in 0..nw as usize {
            let x0 = ((nx as f64) * sx).floor() as usize;
            let x1 = ((((nx + 1) as f64) * sx).ceil() as usize).min(w as usize).max(x0 + 1);
            let count = ((x1 - x0) * (y1 - y0)) as u32;
            let mut sums = [0u32; 4];
            for y in y0..y1 {
                let row = y * (w as usize) * bpp;
                for x in x0..x1 {
                    let off = row + x * bpp;
                    for c in 0..bpp {
                        sums[c] += pixels[off + c] as u32;
                    }
                }
            }
            let dst = (ny * (nw as usize) + nx) * bpp;
            for c in 0..bpp {
                out[dst + c] = ((sums[c] + count / 2) / count) as u8;
            }
        }
    }
    (out, nw, nh)
}

/// Decode either a PNG or baseline JPEG into an RGB8/RGBA8 [`RasterImage`].
pub fn decode_image_any(raw: &[u8]) -> Option<RasterImage> {
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        let png = decode_png_pixels(raw)?;
        return Some(RasterImage {
            width: png.width,
            height: png.height,
            bpp: png.bpp,
            pixels: png.pixels,
        });
    }
    if raw.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return decode_baseline_jpeg(raw);
    }
    None
}

/// Cook an embedded PNG or JPEG texture according to `max_dim` and optional lossy `jpeg_quality`.
///
/// Returns `Some((cooked_bytes, mime_type))` if transformed, or `None` if left untouched.
pub fn cook_embedded_texture(
    raw: &[u8],
    max_dim: Option<u32>,
    jpeg_quality: Option<u8>,
    is_normal_or_data_png: bool,
) -> Option<(Vec<u8>, &'static str)> {
    let is_png = raw.starts_with(b"\x89PNG\r\n\x1a\n");
    let is_jpg = raw.starts_with(&[0xFF, 0xD8, 0xFF]);
    if !is_png && !is_jpg {
        return None;
    }

    if is_png {
        let mut png = decode_png_pixels(raw)?;
        let mut changed = false;
        if let Some(md) = max_dim {
            if png.width > md || png.height > md {
                let (scaled, nw, nh) = downscale_pixels(&png.pixels, png.width, png.height, png.bpp, md);
                png.pixels = scaled;
                png.width = nw;
                png.height = nh;
                // Update IHDR width/height in pre_chunks
                for (ct, cd) in &mut png.pre_chunks {
                    if ct == b"IHDR" && cd.len() == 13 {
                        cd[0..4].copy_from_slice(&nw.to_be_bytes());
                        cd[4..8].copy_from_slice(&nh.to_be_bytes());
                    }
                }
                changed = true;
            }
        }
        // Only convert RGB8 non-normal PNGs to JPEG if explicitly requested via texture_quality
        if !is_normal_or_data_png && png.bpp == 3 {
            if let Some(q) = jpeg_quality {
                let jpg = encode_baseline_jpeg_rgb(&png.pixels, png.width, png.height, 3, q);
                if jpg.len() < raw.len() {
                    return Some((jpg, "image/jpeg"));
                }
            }
        }
        if changed {
            let reenc = encode_canonical_png(&png).ok()?;
            return Some((reenc, "image/png"));
        }
        return None;
    }

    // JPEG path
    if max_dim.is_some() || jpeg_quality.is_some() {
        let mut img = decode_baseline_jpeg(raw)?;
        let mut needs_reencode = jpeg_quality.is_some();
        if let Some(md) = max_dim {
            if img.width > md || img.height > md {
                let (scaled, nw, nh) = downscale_pixels(&img.pixels, img.width, img.height, img.bpp, md);
                img.pixels = scaled;
                img.width = nw;
                img.height = nh;
                needs_reencode = true;
            }
        }
        if needs_reencode {
            let q = jpeg_quality.unwrap_or(88);
            let reenc = encode_baseline_jpeg_rgb(&img.pixels, img.width, img.height, img.bpp, q);
            if reenc.len() < raw.len() || max_dim.is_some() {
                return Some((reenc, "image/jpeg"));
            }
        }
    }

    None
}

// ============================================================================
// GPU-Native BC1 (DXT1 RGB, 4 bpp) & BC5 (RGTC2 Normals, 8 bpp) Block Encoders
// ============================================================================

#[inline]
fn rgb8_to_rgb565(r: u8, g: u8, b: u8) -> u16 {
    (((r as u16) >> 3) << 11) | (((g as u16) >> 2) << 5) | ((b as u16) >> 3)
}

#[inline]
fn rgb565_to_rgb8(c: u16) -> [u8; 3] {
    let r5 = ((c >> 11) & 0x1F) as u8;
    let g6 = ((c >> 5) & 0x3F) as u8;
    let b5 = (c & 0x1F) as u8;
    [
        (r5 << 3) | (r5 >> 2),
        (g6 << 2) | (g6 >> 4),
        (b5 << 3) | (b5 >> 2),
    ]
}

/// Encode an RGB8/RGBA8 image into GPU-native BC1 (DXT1, opaque 4-color mode,
/// 8 bytes per 4×4 block = 4 bits/pixel).
pub fn encode_bc1(pixels: &[u8], w: u32, h: u32, bpp: usize) -> Vec<u8> {
    let bw = (w as usize).div_ceil(4);
    let bh = (h as usize).div_ceil(4);
    let mut out = Vec::with_capacity(bw * bh * 8);

    for by in 0..bh {
        for bx in 0..bw {
            let mut block = [[0u8; 3]; 16];
            let mut min_c = [255u8; 3];
            let mut max_c = [0u8; 3];
            for py in 0..4 {
                let y = (by * 4 + py).min((h as usize).saturating_sub(1));
                for px in 0..4 {
                    let x = (bx * 4 + px).min((w as usize).saturating_sub(1));
                    let off = (y * (w as usize) + x) * bpp;
                    let rgb = if bpp >= 3 {
                        [pixels[off], pixels[off + 1], pixels[off + 2]]
                    } else {
                        [pixels[off], pixels[off], pixels[off]]
                    };
                    block[py * 4 + px] = rgb;
                    for c in 0..3 {
                        min_c[c] = min_c[c].min(rgb[c]);
                        max_c[c] = max_c[c].max(rgb[c]);
                    }
                }
            }

            // Slight inset bounding box (1/16) reduces endpoint overshoot on smooth gradients.
            for c in 0..3 {
                let inset = (max_c[c] - min_c[c]) >> 4;
                min_c[c] = min_c[c].saturating_add(inset);
                max_c[c] = max_c[c].saturating_sub(inset);
            }

            let mut c0 = rgb8_to_rgb565(max_c[0], max_c[1], max_c[2]);
            let mut c1 = rgb8_to_rgb565(min_c[0], min_c[1], min_c[2]);
            if c0 < c1 {
                std::mem::swap(&mut c0, &mut c1);
            }
            if c0 == c1 {
                out.extend_from_slice(&c0.to_le_bytes());
                out.extend_from_slice(&c1.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                continue;
            }

            let p0 = rgb565_to_rgb8(c0);
            let p1 = rgb565_to_rgb8(c1);
            let pal = [
                p0,
                p1,
                [
                    ((2 * p0[0] as u16 + p1[0] as u16 + 1) / 3) as u8,
                    ((2 * p0[1] as u16 + p1[1] as u16 + 1) / 3) as u8,
                    ((2 * p0[2] as u16 + p1[2] as u16 + 1) / 3) as u8,
                ],
                [
                    ((p0[0] as u16 + 2 * p1[0] as u16 + 1) / 3) as u8,
                    ((p0[1] as u16 + 2 * p1[1] as u16 + 1) / 3) as u8,
                    ((p0[2] as u16 + 2 * p1[2] as u16 + 1) / 3) as u8,
                ],
            ];

            let mut bits = 0u32;
            for (i, &px) in block.iter().enumerate() {
                let mut best_idx = 0u32;
                let mut best_err = u32::MAX;
                for (pi, &pc) in pal.iter().enumerate() {
                    let dr = px[0] as i32 - pc[0] as i32;
                    let dg = px[1] as i32 - pc[1] as i32;
                    let db = px[2] as i32 - pc[2] as i32;
                    let err = (dr * dr + dg * dg + db * db) as u32;
                    if err < best_err {
                        best_err = err;
                        best_idx = pi as u32;
                    }
                }
                bits |= best_idx << (i * 2);
            }

            out.extend_from_slice(&c0.to_le_bytes());
            out.extend_from_slice(&c1.to_le_bytes());
            out.extend_from_slice(&bits.to_le_bytes());
        }
    }
    out
}

/// Decode BC1 blocks back to RGB8 (useful for verification and software fallback).
pub fn decode_bc1_rgb(bc1: &[u8], w: u32, h: u32) -> Vec<u8> {
    let bw = (w as usize).div_ceil(4);
    let bh = (h as usize).div_ceil(4);
    let mut out = vec![0u8; (w as usize) * (h as usize) * 3];

    for by in 0..bh {
        for bx in 0..bw {
            let boff = (by * bw + bx) * 8;
            if boff + 8 > bc1.len() {
                break;
            }
            let c0 = u16::from_le_bytes([bc1[boff], bc1[boff + 1]]);
            let c1 = u16::from_le_bytes([bc1[boff + 2], bc1[boff + 3]]);
            let bits = u32::from_le_bytes(bc1[boff + 4..boff + 8].try_into().unwrap());
            let p0 = rgb565_to_rgb8(c0);
            let p1 = rgb565_to_rgb8(c1);
            let pal = if c0 > c1 {
                [
                    p0,
                    p1,
                    [
                        ((2 * p0[0] as u16 + p1[0] as u16 + 1) / 3) as u8,
                        ((2 * p0[1] as u16 + p1[1] as u16 + 1) / 3) as u8,
                        ((2 * p0[2] as u16 + p1[2] as u16 + 1) / 3) as u8,
                    ],
                    [
                        ((p0[0] as u16 + 2 * p1[0] as u16 + 1) / 3) as u8,
                        ((p0[1] as u16 + 2 * p1[1] as u16 + 1) / 3) as u8,
                        ((p0[2] as u16 + 2 * p1[2] as u16 + 1) / 3) as u8,
                    ],
                ]
            } else {
                [
                    p0,
                    p1,
                    [
                        ((p0[0] as u16 + p1[0] as u16) / 2) as u8,
                        ((p0[1] as u16 + p1[1] as u16) / 2) as u8,
                        ((p0[2] as u16 + p1[2] as u16) / 2) as u8,
                    ],
                    [0, 0, 0],
                ]
            };

            for py in 0..4 {
                let y = by * 4 + py;
                if y >= h as usize {
                    continue;
                }
                for px in 0..4 {
                    let x = bx * 4 + px;
                    if x >= w as usize {
                        continue;
                    }
                    let idx = ((bits >> ((py * 4 + px) * 2)) & 3) as usize;
                    let dst = (y * (w as usize) + x) * 3;
                    out[dst..dst + 3].copy_from_slice(&pal[idx]);
                }
            }
        }
    }
    out
}

fn encode_bc4_channel_block(vals: &[u8; 16], out: &mut Vec<u8>) {
    let mut lo = 255u8;
    let mut hi = 0u8;
    for &v in vals {
        lo = lo.min(v);
        hi = hi.max(v);
    }
    if lo == hi {
        out.push(hi);
        out.push(lo);
        out.extend_from_slice(&[0u8; 6]);
        return;
    }
    // 8-value linear ramp mode: a0 > a1
    let a0 = hi;
    let a1 = lo;
    let mut pal = [0u8; 8];
    pal[0] = a0;
    pal[1] = a1;
    for i in 1..=6u16 {
        pal[i as usize + 1] = (((7 - i) * a0 as u16 + i * a1 as u16 + 3) / 7) as u8;
    }
    let mut bits = 0u64;
    for (idx, &v) in vals.iter().enumerate() {
        let mut best_i = 0u64;
        let mut best_d = u32::MAX;
        for (pi, &pv) in pal.iter().enumerate() {
            let d = (v as i32 - pv as i32).unsigned_abs();
            if d < best_d {
                best_d = d;
                best_i = pi as u64;
            }
        }
        bits |= best_i << (idx * 3);
    }
    out.push(a0);
    out.push(a1);
    out.extend_from_slice(&bits.to_le_bytes()[..6]);
}

/// Encode two channels (R & G — ideal for tangent-space normal maps where Z = sqrt(1 - x² - y²))
/// into GPU-native BC5 (RGTC2, 16 bytes per 4×4 block = 8 bits/pixel).
pub fn encode_bc5_rg(pixels: &[u8], w: u32, h: u32, bpp: usize) -> Vec<u8> {
    let bw = (w as usize).div_ceil(4);
    let bh = (h as usize).div_ceil(4);
    let mut out = Vec::with_capacity(bw * bh * 16);

    for by in 0..bh {
        for bx in 0..bw {
            let mut r_blk = [0u8; 16];
            let mut g_blk = [0u8; 16];
            for py in 0..4 {
                let y = (by * 4 + py).min((h as usize).saturating_sub(1));
                for px in 0..4 {
                    let x = (bx * 4 + px).min((w as usize).saturating_sub(1));
                    let off = (y * (w as usize) + x) * bpp;
                    r_blk[py * 4 + px] = pixels[off];
                    g_blk[py * 4 + px] = if bpp >= 2 { pixels[off + 1] } else { pixels[off] };
                }
            }
            encode_bc4_channel_block(&r_blk, &mut out);
            encode_bc4_channel_block(&g_blk, &mut out);
        }
    }
    out
}

// ============================================================================
// Pure-Rust Baseline JPEG Decoder & Lossy 4:2:0 FDCT Encoder
// ============================================================================

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27,
    20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58,
    59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const STD_LUMA_QT: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69,
    56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104,
    113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

const STD_CHROMA_QT: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99,
    99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const STD_DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const STD_DC_LUMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const STD_DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const STD_DC_CHROMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

const STD_AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
const STD_AC_LUMA_VALS: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
    0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
    0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
    0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
    0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
    0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
    0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
    0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
    0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
    0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
    0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
];

const STD_AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
const STD_AC_CHROMA_VALS: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
    0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
    0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
    0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
    0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
    0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
    0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
    0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
    0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
    0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
];

fn scale_qt(base: &[u8; 64], quality: u8) -> [u8; 64] {
    let q = quality.clamp(1, 100) as i32;
    let s = if q < 50 { 5000 / q } else { 200 - 2 * q };
    let mut out = [1u8; 64];
    for i in 0..64 {
        let v = ((base[i] as i32) * s + 50) / 100;
        out[i] = v.clamp(1, 255) as u8;
    }
    out
}

fn build_huff_enc(bits: &[u8; 16], vals: &[u8]) -> ([u16; 256], [u8; 256]) {
    let mut codes = [0u16; 256];
    let mut lens = [0u8; 256];
    let mut code = 0u32;
    let mut idx = 0usize;
    for len in 1..=16usize {
        for _ in 0..bits[len - 1] {
            let sym = vals[idx] as usize;
            codes[sym] = code as u16;
            lens[sym] = len as u8;
            code += 1;
            idx += 1;
        }
        code <<= 1;
    }
    (codes, lens)
}

#[inline]
fn cos_table() -> [[f32; 8]; 8] {
    let mut t = [[0.0f32; 8]; 8];
    for u in 0..8 {
        let alpha = if u == 0 {
            (1.0f32 / 8.0).sqrt()
        } else {
            (2.0f32 / 8.0).sqrt()
        };
        for x in 0..8 {
            t[u][x] = alpha * ((2 * x + 1) as f32 * (u as f32) * std::f32::consts::PI / 16.0).cos();
        }
    }
    t
}

fn fdct_8x8(input: &[f32; 64], ct: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0.0f32; 64];
    for y in 0..8 {
        for u in 0..8 {
            let mut s = 0.0f32;
            for x in 0..8 {
                s += input[y * 8 + x] * ct[u][x];
            }
            tmp[y * 8 + u] = s;
        }
    }
    let mut out = [0.0f32; 64];
    for u in 0..8 {
        for v in 0..8 {
            let mut s = 0.0f32;
            for y in 0..8 {
                s += tmp[y * 8 + u] * ct[v][y];
            }
            out[v * 8 + u] = s;
        }
    }
    out
}

fn idct_8x8(coeffs: &[f32; 64], ct: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0.0f32; 64];
    for y in 0..8 {
        for x in 0..8 {
            let mut s = 0.0f32;
            for u in 0..8 {
                s += coeffs[y * 8 + u] * ct[u][x];
            }
            tmp[y * 8 + x] = s;
        }
    }
    let mut out = [0.0f32; 64];
    for x in 0..8 {
        for y in 0..8 {
            let mut s = 0.0f32;
            for v in 0..8 {
                s += tmp[v * 8 + x] * ct[v][y];
            }
            out[y * 8 + x] = s;
        }
    }
    out
}

struct JpgBw<'a> {
    out: &'a mut Vec<u8>,
    buf: u32,
    nbits: u8,
}

impl<'a> JpgBw<'a> {
    #[inline]
    fn put(&mut self, val: u16, n: u8) {
        if n == 0 {
            return;
        }
        self.buf = (self.buf << n) | ((val as u32) & ((1u32 << n) - 1));
        self.nbits += n;
        while self.nbits >= 8 {
            self.nbits -= 8;
            let b = ((self.buf >> self.nbits) & 0xFF) as u8;
            self.out.push(b);
            if b == 0xFF {
                self.out.push(0x00);
            }
        }
    }

    fn flush(&mut self) {
        if self.nbits > 0 {
            let pad = 8 - self.nbits;
            self.put((1u16 << pad) - 1, pad);
        }
    }
}

#[inline]
fn val_category(v: i32) -> (u8, u16) {
    if v == 0 {
        return (0, 0);
    }
    let abs = v.unsigned_abs();
    let cat = (32 - abs.leading_zeros()) as u8;
    let bits = if v > 0 {
        v as u16
    } else {
        (v + ((1i32 << cat) - 1)) as u16
    };
    (cat, bits)
}

fn encode_dct_block(
    bw: &mut JpgBw<'_>,
    block: &[f32; 64],
    ct: &[[f32; 8]; 8],
    qt: &[u8; 64],
    dc_prev: &mut i32,
    dc_enc: &([u16; 256], [u8; 256]),
    ac_enc: &([u16; 256], [u8; 256]),
) {
    let dct = fdct_8x8(block, ct);
    let mut zz = [0i32; 64];
    for i in 0..64 {
        let q = qt[ZIGZAG[i]] as f32;
        zz[i] = (dct[ZIGZAG[i]] / q).round() as i32;
    }

    let diff = zz[0] - *dc_prev;
    *dc_prev = zz[0];
    let (cat, bits) = val_category(diff);
    let cat = cat.min(11);
    bw.put(dc_enc.0[cat as usize], dc_enc.1[cat as usize]);
    if cat > 0 {
        bw.put(bits, cat);
    }

    let mut run = 0u8;
    for k in 1..64 {
        let v = zz[k];
        if v == 0 {
            run += 1;
        } else {
            while run >= 16 {
                bw.put(ac_enc.0[0xF0], ac_enc.1[0xF0]);
                run -= 16;
            }
            let (acat, abits) = val_category(v);
            let acat = acat.min(10);
            let sym = ((run << 4) | acat) as usize;
            bw.put(ac_enc.0[sym], ac_enc.1[sym]);
            bw.put(abits, acat);
            run = 0;
        }
    }
    if run > 0 {
        bw.put(ac_enc.0[0x00], ac_enc.1[0x00]);
    }
}

/// Encode an RGB8/RGBA8/Gray8 image into a standard baseline 4:2:0 JPEG (`SOF0`).
pub fn encode_baseline_jpeg_rgb(
    pixels: &[u8],
    w: u32,
    h: u32,
    bpp: usize,
    quality: u8,
) -> Vec<u8> {
    let ct = cos_table();
    let qt_y = scale_qt(&STD_LUMA_QT, quality);
    let qt_c = scale_qt(&STD_CHROMA_QT, quality);
    let dc_y = build_huff_enc(&STD_DC_LUMA_BITS, &STD_DC_LUMA_VALS);
    let dc_c = build_huff_enc(&STD_DC_CHROMA_BITS, &STD_DC_CHROMA_VALS);
    let ac_y = build_huff_enc(&STD_AC_LUMA_BITS, &STD_AC_LUMA_VALS);
    let ac_c = build_huff_enc(&STD_AC_CHROMA_BITS, &STD_AC_CHROMA_VALS);

    let mut out = Vec::with_capacity((w as usize * h as usize) / 4 + 1024);
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // DQT (Y=0, C=1) in zigzag order
    for (id, qt) in [(0u8, &qt_y), (1u8, &qt_c)] {
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 67, id]);
        for i in 0..64 {
            out.push(qt[ZIGZAG[i]]);
        }
    }
    // SOF0 (4:2:0 YCbCr)
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 17, 8]);
    out.extend_from_slice(&(h as u16).to_be_bytes());
    out.extend_from_slice(&(w as u16).to_be_bytes());
    out.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);

    // DHT
    let write_dht = |out: &mut Vec<u8>, id: u8, bits: &[u8; 16], vals: &[u8]| {
        let len = (2 + 1 + 16 + vals.len()) as u16;
        out.extend_from_slice(&[0xFF, 0xC4]);
        out.extend_from_slice(&len.to_be_bytes());
        out.push(id);
        out.extend_from_slice(bits);
        out.extend_from_slice(vals);
    };
    write_dht(&mut out, 0x00, &STD_DC_LUMA_BITS, &STD_DC_LUMA_VALS);
    write_dht(&mut out, 0x01, &STD_DC_CHROMA_BITS, &STD_DC_CHROMA_VALS);
    write_dht(&mut out, 0x10, &STD_AC_LUMA_BITS, &STD_AC_LUMA_VALS);
    write_dht(&mut out, 0x11, &STD_AC_CHROMA_BITS, &STD_AC_CHROMA_VALS);

    // SOS
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 12, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);

    let mut bw = JpgBw {
        out: &mut out,
        buf: 0,
        nbits: 0,
    };
    let mut dc_prev = [0i32; 3];
    let wi = w as usize;
    let hi = h as usize;

    let sample_rgb = |x: usize, y: usize| -> (f32, f32, f32) {
        let cx = x.min(wi.saturating_sub(1));
        let cy = y.min(hi.saturating_sub(1));
        let o = (cy * wi + cx) * bpp;
        if bpp >= 3 {
            (pixels[o] as f32, pixels[o + 1] as f32, pixels[o + 2] as f32)
        } else {
            let v = pixels[o] as f32;
            (v, v, v)
        }
    };

    for mcu_y in (0..hi).step_by(16) {
        for mcu_x in (0..wi).step_by(16) {
            let mut y_blks = [[0.0f32; 64]; 4];
            let mut cb_blk = [0.0f32; 64];
            let mut cr_blk = [0.0f32; 64];

            for dy in 0..16 {
                for dx in 0..16 {
                    let (r, g, b) = sample_rgb(mcu_x + dx, mcu_y + dy);
                    let yv = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                    let cb = -0.168736 * r - 0.331264 * g + 0.5 * b;
                    let cr = 0.5 * r - 0.418688 * g - 0.081312 * b;
                    let bi = (dy / 8) * 2 + (dx / 8);
                    y_blks[bi][(dy % 8) * 8 + (dx % 8)] = yv;
                    let ci = (dy / 2) * 8 + (dx / 2);
                    cb_blk[ci] += cb * 0.25;
                    cr_blk[ci] += cr * 0.25;
                }
            }

            for blk in &y_blks {
                encode_dct_block(&mut bw, blk, &ct, &qt_y, &mut dc_prev[0], &dc_y, &ac_y);
            }
            encode_dct_block(&mut bw, &cb_blk, &ct, &qt_c, &mut dc_prev[1], &dc_c, &ac_c);
            encode_dct_block(&mut bw, &cr_blk, &ct, &qt_c, &mut dc_prev[2], &dc_c, &ac_c);
        }
    }

    bw.flush();
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Pure-Rust baseline (`SOF0`) JPEG spatial decoder returning an RGB8 [`RasterImage`].
pub fn decode_baseline_jpeg(raw: &[u8]) -> Option<RasterImage> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut qts: [Option<[u16; 64]>; 4] = [None, None, None, None];
    let mut dc_huff: [Option<DecHuff>; 4] = [None, None, None, None];
    let mut ac_huff: [Option<DecHuff>; 4] = [None, None, None, None];
    let mut comps: Vec<(u8, usize, usize, usize)> = Vec::new();
    let mut scan_comps: Vec<(usize, usize, usize)> = Vec::new();
    let mut restart_interval = 0usize;
    let mut scan_start = 0usize;

    struct DecHuff {
        min_code: [i32; 17],
        max_code: [i32; 17],
        val_ptr: [usize; 17],
        vals: Vec<u8>,
    }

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
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            if marker == 0xD9 {
                return None;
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
            0xDB => {
                let mut p = 0usize;
                while p < seg.len() {
                    let pq_tq = seg[p];
                    let pq = pq_tq >> 4;
                    let tq = (pq_tq & 0x0F) as usize;
                    p += 1;
                    if tq >= 4 {
                        return None;
                    }
                    let mut qt = [0u16; 64];
                    if pq == 0 {
                        if p + 64 > seg.len() {
                            return None;
                        }
                        for i in 0..64 {
                            qt[ZIGZAG[i]] = seg[p + i] as u16;
                        }
                        p += 64;
                    } else if pq == 1 {
                        if p + 128 > seg.len() {
                            return None;
                        }
                        for i in 0..64 {
                            qt[ZIGZAG[i]] = u16::from_be_bytes([seg[p + i * 2], seg[p + i * 2 + 1]]);
                        }
                        p += 128;
                    } else {
                        return None;
                    }
                    qts[tq] = Some(qt);
                }
            }
            0xC0 => {
                if seg.len() < 6 || seg[0] != 8 {
                    return None;
                }
                height = u16::from_be_bytes([seg[1], seg[2]]) as usize;
                width = u16::from_be_bytes([seg[3], seg[4]]) as usize;
                let n = seg[5] as usize;
                if width == 0 || height == 0 || (n != 1 && n != 3) || seg.len() != 6 + n * 3 {
                    return None;
                }
                for c in 0..n {
                    let id = seg[6 + c * 3];
                    let hv = seg[6 + c * 3 + 1];
                    let qid = seg[6 + c * 3 + 2] as usize;
                    comps.push((id, (hv >> 4) as usize, (hv & 0x0F) as usize, qid));
                }
            }
            0xC1..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return None,
            0xC4 => {
                let mut p = 0usize;
                while p < seg.len() {
                    if p + 17 > seg.len() {
                        return None;
                    }
                    let tc = seg[p] >> 4;
                    let th = (seg[p] & 0x0F) as usize;
                    if tc > 1 || th >= 4 {
                        return None;
                    }
                    let counts = &seg[p + 1..p + 17];
                    let total: usize = counts.iter().map(|&c| c as usize).sum();
                    if p + 17 + total > seg.len() {
                        return None;
                    }
                    let vals = seg[p + 17..p + 17 + total].to_vec();
                    let mut min_code = [0i32; 17];
                    let mut max_code = [-1i32; 17];
                    let mut val_ptr = [0usize; 17];
                    let mut code = 0i32;
                    let mut idx = 0usize;
                    for len in 1..=16usize {
                        let cnt = counts[len - 1] as usize;
                        if cnt > 0 {
                            val_ptr[len] = idx;
                            min_code[len] = code;
                            code += cnt as i32;
                            idx += cnt;
                            max_code[len] = code - 1;
                        }
                        code <<= 1;
                    }
                    let htbl = DecHuff {
                        min_code,
                        max_code,
                        val_ptr,
                        vals,
                    };
                    if tc == 0 {
                        dc_huff[th] = Some(htbl);
                    } else {
                        ac_huff[th] = Some(htbl);
                    }
                    p += 17 + total;
                }
            }
            0xDD => {
                if seg.len() == 2 {
                    restart_interval = u16::from_be_bytes([seg[0], seg[1]]) as usize;
                }
            }
            0xDA => {
                let ns = seg[0] as usize;
                if ns != comps.len() || seg.len() != 1 + ns * 2 + 3 {
                    return None;
                }
                for i in 0..ns {
                    let cid = seg[1 + i * 2];
                    let td = (seg[1 + i * 2 + 1] >> 4) as usize;
                    let ta = (seg[1 + i * 2 + 1] & 0x0F) as usize;
                    let ci = comps.iter().position(|c| c.0 == cid)?;
                    scan_comps.push((ci, td, ta));
                }
                scan_start = pos;
                break;
            }
            _ => {}
        }
    }

    if width == 0 || height == 0 || scan_start == 0 {
        return None;
    }

    let max_h = comps.iter().map(|c| c.1).max()?;
    let max_v = comps.iter().map(|c| c.2).max()?;
    let mcu_cols = width.div_ceil(max_h * 8);
    let mcu_rows = height.div_ceil(max_v * 8);
    let ct = cos_table();

    let mut pos = scan_start;
    let mut bit_buf = 0u32;
    let mut bits_left = 0u8;

    let fill = |pos: &mut usize, bit_buf: &mut u32, bits_left: &mut u8| {
        while *bits_left <= 24 && *pos < raw.len() {
            let b = raw[*pos];
            if b == 0xFF {
                if *pos + 1 < raw.len() && raw[*pos + 1] == 0x00 {
                    *pos += 2;
                    *bit_buf = (*bit_buf << 8) | 0xFF;
                    *bits_left += 8;
                } else {
                    break;
                }
            } else {
                *pos += 1;
                *bit_buf = (*bit_buf << 8) | (b as u32);
                *bits_left += 8;
            }
        }
    };

    let read_bits = |n: u8, pos: &mut usize, bit_buf: &mut u32, bits_left: &mut u8| -> Option<u16> {
        if n == 0 {
            return Some(0);
        }
        if *bits_left < n {
            fill(pos, bit_buf, bits_left);
            if *bits_left < n {
                return None;
            }
        }
        *bits_left -= n;
        Some(((*bit_buf >> *bits_left) & ((1u32 << n) - 1)) as u16)
    };

    let dec_huff =
        |tbl: &DecHuff, pos: &mut usize, bit_buf: &mut u32, bits_left: &mut u8| -> Option<u8> {
            let mut code = 0i32;
            for len in 1..=16usize {
                let b = read_bits(1, pos, bit_buf, bits_left)? as i32;
                code = (code << 1) | b;
                if code <= tbl.max_code[len] {
                    let idx = tbl.val_ptr[len] + (code - tbl.min_code[len]) as usize;
                    return tbl.vals.get(idx).copied();
                }
            }
            None
        };

    let extend = |bits: u16, n: u8| -> i32 {
        if n == 0 {
            0
        } else {
            let thresh = 1i32 << (n - 1);
            let v = bits as i32;
            if v < thresh {
                v - ((1i32 << n) - 1)
            } else {
                v
            }
        }
    };

    let mut pixels = vec![0u8; width * height * 3];
    let mut dc_prev = [0i32; 3];
    let mut mcu_idx = 0usize;

    for my in 0..mcu_rows {
        for mx in 0..mcu_cols {
            if restart_interval > 0 && mcu_idx > 0 && mcu_idx % restart_interval == 0 {
                // Rewind buffered whole bytes & skip RST marker
                let extra = (bits_left / 8) as usize;
                for _ in 0..extra {
                    if pos >= 2 && raw[pos - 1] == 0x00 && raw[pos - 2] == 0xFF {
                        pos -= 2;
                    } else {
                        pos = pos.saturating_sub(1);
                    }
                }
                bit_buf = 0;
                bits_left = 0;
                while pos < raw.len() && raw[pos] == 0xFF {
                    pos += 1;
                }
                if pos < raw.len() && (0xD0..=0xD7).contains(&raw[pos]) {
                    pos += 1;
                }
                dc_prev = [0; 3];
            }
            mcu_idx += 1;

            let mut comp_planes: Vec<Vec<f32>> = vec![Vec::new(); comps.len()];
            for &(ci, td, ta) in &scan_comps {
                let (_, hs, vs, qid) = comps[ci];
                let qt = qts[qid].as_ref()?;
                let dth = dc_huff[td].as_ref()?;
                let ath = ac_huff[ta].as_ref()?;
                let mut plane = vec![0.0f32; hs * 8 * vs * 8];

                for bv in 0..vs {
                    for bh in 0..hs {
                        let dc_cat = dec_huff(dth, &mut pos, &mut bit_buf, &mut bits_left)?;
                        let dc_bits = read_bits(dc_cat, &mut pos, &mut bit_buf, &mut bits_left)?;
                        dc_prev[ci] += extend(dc_bits, dc_cat);

                        let mut coeffs = [0.0f32; 64];
                        coeffs[0] = (dc_prev[ci] as f32) * (qt[0] as f32);

                        let mut k = 1usize;
                        while k < 64 {
                            let rs = dec_huff(ath, &mut pos, &mut bit_buf, &mut bits_left)?;
                            if rs == 0 {
                                break;
                            }
                            let run = (rs >> 4) as usize;
                            let size = rs & 0x0F;
                            if size == 0 {
                                k += 16;
                            } else {
                                k += run;
                                if k >= 64 {
                                    return None;
                                }
                                let ab = read_bits(size, &mut pos, &mut bit_buf, &mut bits_left)?;
                                let z = ZIGZAG[k];
                                coeffs[z] = (extend(ab, size) as f32) * (qt[z] as f32);
                                k += 1;
                            }
                        }

                        let spatial = idct_8x8(&coeffs, &ct);
                        for py in 0..8 {
                            for px in 0..8 {
                                plane[(bv * 8 + py) * (hs * 8) + (bh * 8 + px)] =
                                    spatial[py * 8 + px] + 128.0;
                            }
                        }
                    }
                }
                comp_planes[ci] = plane;
            }

            let mcu_w = max_h * 8;
            let mcu_h = max_v * 8;
            for py in 0..mcu_h {
                let y = my * mcu_h + py;
                if y >= height {
                    continue;
                }
                for px in 0..mcu_w {
                    let x = mx * mcu_w + px;
                    if x >= width {
                        continue;
                    }
                    let sample_c = |ci: usize| -> f32 {
                        let (_, hs, vs, _) = comps[ci];
                        let sx = (px * hs) / max_h;
                        let sy = (py * vs) / max_v;
                        comp_planes[ci][sy * (hs * 8) + sx]
                    };
                    let (r, g, b) = if comps.len() == 1 {
                        let yv = sample_c(0);
                        (yv, yv, yv)
                    } else {
                        let yv = sample_c(0);
                        let cb = sample_c(1) - 128.0;
                        let cr = sample_c(2) - 128.0;
                        (
                            yv + 1.402 * cr,
                            yv - 0.344136 * cb - 0.714136 * cr,
                            yv + 1.772 * cb,
                        )
                    };
                    let dst = (y * width + x) * 3;
                    pixels[dst] = r.round().clamp(0.0, 255.0) as u8;
                    pixels[dst + 1] = g.round().clamp(0.0, 255.0) as u8;
                    pixels[dst + 2] = b.round().clamp(0.0, 255.0) as u8;
                }
            }
        }
    }

    Some(RasterImage {
        width: width as u32,
        height: height as u32,
        bpp: 3,
        pixels,
    })
}

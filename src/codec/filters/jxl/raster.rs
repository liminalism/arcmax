use jpxl::{Decoder, Encoder};

use super::jxl_err;
use super::scan::Raster;
use crate::error::Result;

pub(super) fn encode_raster(raw: &[u8], raster: &Raster, effort: u8) -> Option<Vec<u8>> {
    let samples = to_samples(raw, raster)?;
    let encoder = Encoder::new()
        .lossless()
        .with_container(false)
        .with_lossless_effort(effort)
        .ok()?;
    let (w, h) = (raster.width, raster.height);
    let encoded = match samples {
        Samples::Narrow(s) => match raster.channels {
            1 => encoder.encode_gray8(w, h, &s),
            3 => encoder.encode_rgb8(w, h, &s),
            _ => encoder.encode_rgba8(w, h, &s),
        },
        Samples::Wide(s) => match raster.channels {
            1 => encoder.encode_gray16(w, h, 16, &s),
            3 => encoder.encode_rgb16(w, h, 16, &s),
            _ => encoder.encode_rgba16(w, h, 16, &s),
        },
    };
    encoded.ok()
}

enum Samples {
    Narrow(Vec<u8>),
    Wide(Vec<u16>),
}

fn to_samples(raw: &[u8], raster: &Raster) -> Option<Samples> {
    let row_len = raster.row_len();
    let mut packed = Vec::with_capacity(row_len * raster.height as usize);
    for row in raw.chunks_exact(row_len + usize::from(raster.row_padding)) {
        let (pixels, padding) = row.split_at(row_len);
        if padding.iter().any(|&b| b != 0) {
            return None;
        }
        packed.extend_from_slice(pixels);
    }
    if raster.bytes_per_sample == 2 {
        let read = |b: &[u8]| match raster.big_endian {
            true => u16::from_be_bytes([b[0], b[1]]),
            false => u16::from_le_bytes([b[0], b[1]]),
        };
        return Some(Samples::Wide(packed.chunks_exact(2).map(read).collect()));
    }
    if raster.blue_first {
        swap_red_blue(&mut packed, raster);
    }
    Some(Samples::Narrow(packed))
}

fn swap_red_blue(packed: &mut [u8], raster: &Raster) {
    for pixel in packed.chunks_exact_mut(usize::from(raster.channels)) {
        pixel.swap(0, 2);
    }
}

pub(super) fn decode_raster(jxl: &[u8], raster: &Raster) -> Result<Vec<u8>> {
    let limits = jpxl::Limits {
        max_pixels: u64::from(raster.width) * u64::from(raster.height),
        ..jpxl::Limits::default()
    };
    let image = Decoder::new()
        .with_limits(limits)
        .decode(jxl)
        .map_err(|e| jxl_err(format!("image decode failed: {e}")))?;
    let count = raster.width as usize * raster.height as usize;
    let shape_matches = image.width == raster.width
        && image.height == raster.height
        && image.planes.len() == usize::from(raster.channels)
        && image.planes.iter().all(|p| p.samples.len() == count);
    if !shape_matches {
        return Err(jxl_err("decoded image has an unexpected shape"));
    }

    let mut planes: Vec<&[i32]> = image.planes.iter().map(|p| &p.samples[..]).collect();
    if raster.blue_first {
        planes.swap(0, 2);
    }
    let width = raster.width as usize;
    let mut out = Vec::with_capacity(raster.byte_len());
    for y in 0..raster.height as usize {
        for at in y * width..(y + 1) * width {
            for plane in &planes {
                match (raster.bytes_per_sample, raster.big_endian) {
                    (1, _) => out.push(plane[at] as u8),
                    (_, true) => out.extend_from_slice(&(plane[at] as u16).to_be_bytes()),
                    (_, false) => out.extend_from_slice(&(plane[at] as u16).to_le_bytes()),
                }
            }
        }
        out.resize(out.len() + usize::from(raster.row_padding), 0);
    }
    Ok(out)
}

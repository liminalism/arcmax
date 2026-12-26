use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use rayon::prelude::*;

use super::png::{decode_png, encode_png};
use super::raster::{decode_raster, encode_raster};
use super::scan::{find_images, Found, Kind, Raster};
use super::wire::{put_u32, take, take_u32};
use super::{jxl_err, JxlOptions};
use crate::codec::lzma::LzmaOptions;
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::codec::LzmaCodec;
use crate::error::{ArcError, Result};

const MAGIC: &[u8; 5] = b"AJXL\x01";
const TAG_JPEG: u8 = 1;
const TAG_PNG: u8 = 2;
const TAG_RASTER: u8 = 3;
const FLAG_BIG_ENDIAN: u8 = 1;
const FLAG_BLUE_FIRST: u8 = 2;
const MIN_IMAGE_LEN: usize = 512;

#[derive(Debug, Clone, Copy, Default)]
pub struct JxlCodec {
    options: JxlOptions,
}

struct Packed {
    found: Found,
    payload: Vec<u8>,
}

impl JxlCodec {
    pub fn new(options: JxlOptions) -> Self {
        Self { options }
    }

    fn pack(&self, data: &[u8], found: Found) -> Option<Packed> {
        let raw = &data[found.range.clone()];
        if raw.len() < MIN_IMAGE_LEN {
            return None;
        }
        let attempt = || {
            let effort = self.options.effort;
            let payload = match &found.kind {
                Kind::Jpeg => jpxl::recompress_jpeg(raw).ok()?,
                Kind::Png => encode_png(raw, effort)?,
                Kind::Raster(raster) => encode_raster(raw, raster, effort)?,
            };
            let budget = match found.kind {
                Kind::Raster(_) => lzma_len(raw)?,
                _ => raw.len(),
            };
            let exact = payload.len() < budget
                && unpack(&found.kind, &payload, raw.len()).is_ok_and(|back| back == raw);
            exact.then_some(payload)
        };
        let payload = catch_unwind(AssertUnwindSafe(attempt)).ok().flatten()?;
        Some(Packed { found, payload })
    }
}

fn lzma_len(raw: &[u8]) -> Option<usize> {
    let mut out = Vec::new();
    let options = LzmaOptions {
        level: Some(4),
        dict_size: 8 << 20,
        ..LzmaOptions::default()
    };
    LzmaCodec::new(options).compress(&mut &raw[..], &mut out).ok()?;
    Some(out.len())
}

fn unpack(kind: &Kind, payload: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    let raw = match kind {
        Kind::Jpeg => jpxl::reconstruct_jpeg(payload)
            .map_err(|e| jxl_err(format!("jpeg reconstruction failed: {e}")))?,
        Kind::Png => decode_png(payload, raw_len)?,
        Kind::Raster(raster) => decode_raster(payload, raster)?,
    };
    if raw.len() != raw_len {
        return Err(jxl_err("restored image has the wrong length"));
    }
    Ok(raw)
}

fn put_kind(out: &mut Vec<u8>, kind: &Kind) {
    let raster = match kind {
        Kind::Jpeg => return out.push(TAG_JPEG),
        Kind::Png => return out.push(TAG_PNG),
        Kind::Raster(raster) => raster,
    };
    out.push(TAG_RASTER);
    put_u32(out, raster.width);
    put_u32(out, raster.height);
    let flags = (u8::from(raster.big_endian) * FLAG_BIG_ENDIAN)
        | (u8::from(raster.blue_first) * FLAG_BLUE_FIRST);
    out.extend_from_slice(&[
        raster.channels,
        raster.bytes_per_sample,
        flags,
        raster.row_padding,
    ]);
}

fn take_kind(input: &mut &[u8]) -> Result<Kind> {
    match take(input, 1)?[0] {
        TAG_JPEG => return Ok(Kind::Jpeg),
        TAG_PNG => return Ok(Kind::Png),
        TAG_RASTER => {}
        _ => return Err(jxl_err("unknown image kind")),
    }
    let (width, height) = (take_u32(input)?, take_u32(input)?);
    let shape = take(input, 4)?;
    let raster = Raster {
        width,
        height,
        channels: shape[0],
        bytes_per_sample: shape[1],
        big_endian: shape[2] & FLAG_BIG_ENDIAN != 0,
        blue_first: shape[2] & FLAG_BLUE_FIRST != 0,
        row_padding: shape[3],
    };
    if !raster.is_supported() {
        return Err(jxl_err("unsupported raster layout"));
    }
    Ok(Kind::Raster(raster))
}

struct Entry<'a> {
    before: &'a [u8],
    kind: Kind,
    raw_len: usize,
    payload: &'a [u8],
}

impl Codec for JxlCodec {
    fn name(&self) -> &'static str {
        "jxl"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        if data.len() > u32::MAX as usize {
            return Err(jxl_err("input exceeds 4 GiB; use a smaller block size"));
        }
        let images: Vec<Packed> = find_images(&data)
            .into_par_iter()
            .filter_map(|found| self.pack(&data, found))
            .collect();

        let mut out = MAGIC.to_vec();
        put_u32(&mut out, images.len() as u32);
        let mut plain = Vec::new();
        let mut at = 0;
        for image in &images {
            let range = &image.found.range;
            put_u32(&mut out, (range.start - at) as u32);
            put_u32(&mut out, range.len() as u32);
            put_u32(&mut out, image.payload.len() as u32);
            put_kind(&mut out, &image.found.kind);
            plain.extend_from_slice(&data[at..range.start]);
            at = range.end;
        }
        plain.extend_from_slice(&data[at..]);
        for image in &images {
            out.extend_from_slice(&image.payload);
        }
        out.extend_from_slice(&plain);
        output.write_all(&out)?;
        Ok(CodecReport {
            bytes_in: data.len() as u64,
            bytes_out: out.len() as u64,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut packed = Vec::new();
        input.read_to_end(&mut packed)?;
        let mut rest = &packed[..];
        if take(&mut rest, MAGIC.len())? != MAGIC {
            return Err(jxl_err("not a version 1 jxl filter stream"));
        }
        let count = take_u32(&mut rest)? as usize;
        let mut table = Vec::new();
        for _ in 0..count {
            let before = take_u32(&mut rest)? as usize;
            let raw_len = take_u32(&mut rest)? as usize;
            let payload_len = take_u32(&mut rest)? as usize;
            table.push((before, raw_len, payload_len, take_kind(&mut rest)?));
        }
        let mut payloads = Vec::with_capacity(table.len());
        for (_, _, payload_len, _) in &table {
            payloads.push(take(&mut rest, *payload_len)?);
        }
        let mut entries = Vec::with_capacity(table.len());
        for ((before, raw_len, _, kind), payload) in table.into_iter().zip(payloads) {
            entries.push(Entry {
                before: take(&mut rest, before)?,
                kind,
                raw_len,
                payload,
            });
        }

        let mut bytes_out = 0;
        for batch in entries.chunks(rayon::current_num_threads().max(1)) {
            let images = batch
                .par_iter()
                .map(|e| restore(&e.kind, e.payload, e.raw_len))
                .collect::<Result<Vec<_>>>()?;
            for (entry, image) in batch.iter().zip(images) {
                output.write_all(entry.before)?;
                output.write_all(&image)?;
                bytes_out += (entry.before.len() + image.len()) as u64;
            }
        }
        output.write_all(rest)?;
        Ok(CodecReport {
            bytes_in: packed.len() as u64,
            bytes_out: bytes_out + rest.len() as u64,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage::default()
    }
}

fn restore(kind: &Kind, payload: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    catch_unwind(AssertUnwindSafe(|| unpack(kind, payload, raw_len)))
        .unwrap_or_else(|_| Err(ArcError::InvalidArchive("jxl image payload is corrupt")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        JxlCodec::new(JxlOptions { effort: 1 })
            .compress(&mut &data[..], &mut out)
            .unwrap();
        out
    }

    fn unpack_all(packed: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        JxlCodec::default().decompress(&mut &packed[..], &mut out)?;
        Ok(out)
    }

    fn photo_like(w: usize, h: usize, channels: usize) -> Vec<u8> {
        let mut state = 5u32;
        let mut out = Vec::with_capacity(w * h * channels);
        for y in 0..h {
            for x in 0..w {
                for c in 0..channels {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let base = 60.0 + 50.0 * ((x + c * 9) as f64 / 17.0).sin();
                    let slope = 40.0 * (y as f64 / 23.0).cos();
                    out.push((base + slope + 40.0) as u8 + (state >> 30) as u8);
                }
            }
        }
        out
    }

    fn bmp(w: usize, h: usize, pixels: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 54];
        b[..2].copy_from_slice(b"BM");
        b[10] = 54;
        b[14] = 40;
        b[18..22].copy_from_slice(&(w as u32).to_le_bytes());
        b[22..26].copy_from_slice(&(h as u32).to_le_bytes());
        b[26] = 1;
        b[28] = 24;
        for row in pixels.chunks_exact(w * 3) {
            b.extend_from_slice(row);
            b.resize(b.len() + w % 4, 0);
        }
        b
    }

    fn tiff(w: u16, h: u16, bits: u16, big: bool, pixels: &[u8]) -> Vec<u8> {
        let u2 = |v: u16| if big { v.to_be_bytes() } else { v.to_le_bytes() };
        let u4 = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut t = if big { b"MM\0*".to_vec() } else { b"II*\0".to_vec() };
        t.extend_from_slice(&u4(8 + pixels.len() as u32));
        t.extend_from_slice(pixels);
        let tags = [
            (256u16, u32::from(w)),
            (257, u32::from(h)),
            (258, u32::from(bits)),
            (259, 1),
            (262, 1),
            (273, 8),
            (277, 1),
            (279, pixels.len() as u32),
        ];
        t.extend_from_slice(&u2(tags.len() as u16));
        for (tag, value) in tags {
            t.extend_from_slice(&u2(tag));
            t.extend_from_slice(&u2(4));
            t.extend_from_slice(&u4(1));
            t.extend_from_slice(&u4(value));
        }
        t.extend_from_slice(&[0; 4]);
        t
    }

    fn png(w: usize, h: usize, channels: usize, pixels: &[u8], level: u32) -> Vec<u8> {
        let mut scan = Vec::new();
        for (y, row) in pixels.chunks_exact(w * channels).enumerate() {
            let filter = (y % 5) as u8;
            scan.push(filter);
            for x in 0..row.len() {
                let at = y * w * channels + x;
                let a = if x >= channels { pixels[at - channels] } else { 0 };
                let b = if y > 0 { pixels[at - w * channels] } else { 0 };
                let c = match x >= channels && y > 0 {
                    true => pixels[at - w * channels - channels],
                    false => 0,
                };
                let guess = match filter {
                    0 => 0,
                    1 => a,
                    2 => b,
                    3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                    _ => {
                        let p = i32::from(a) + i32::from(b) - i32::from(c);
                        let near = |v: u8| (p - i32::from(v)).abs();
                        *[a, b, c].iter().min_by_key(|&&v| near(v)).unwrap()
                    }
                };
                scan.push(row[x].wrapping_sub(guess));
            }
        }
        let mut z =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(level));
        z.write_all(&scan).unwrap();
        let z = z.finish().unwrap();

        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = |kind: &[u8; 4], body: &[u8]| {
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(body);
            let mut crc = crc32fast::Hasher::new();
            crc.update(kind);
            crc.update(body);
            out.extend_from_slice(&crc.finalize().to_be_bytes());
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&(w as u32).to_be_bytes());
        ihdr.extend_from_slice(&(h as u32).to_be_bytes());
        ihdr.extend_from_slice(&[8, if channels == 3 { 2 } else { 6 }, 0, 0, 0]);
        chunk(b"IHDR", &ihdr);
        chunk(b"tEXt", b"Comment\0hello");
        for part in z.chunks(8192) {
            chunk(b"IDAT", part);
        }
        chunk(b"IEND", b"");
        out
    }

    #[test]
    fn solid_block_of_mixed_images_is_smaller_and_exact() {
        let rgb = photo_like(123, 90, 3);
        let gray16: Vec<u8> = photo_like(120, 100, 1)
            .iter()
            .flat_map(|&v| (u16::from(v) * 37).to_le_bytes())
            .collect();
        let gray16_be: Vec<u8> = gray16.chunks(2).flat_map(|p| [p[1], p[0]]).collect();
        let images = [
            png(123, 90, 3, &rgb, 6),
            png(80, 90, 4, &photo_like(80, 90, 4), 9),
            bmp(123, 90, &rgb),
            tiff(120, 100, 16, false, &gray16),
            tiff(120, 100, 16, true, &gray16_be),
        ];
        let mut block = b"leading text ".to_vec();
        for image in &images {
            let packed = pack(image);
            assert!(packed.len() < image.len() * 9 / 10, "{}/{}", packed.len(), image.len());
            assert!(unpack_all(&packed).unwrap() == *image);
            block.extend_from_slice(image);
            block.extend_from_slice(b" separator ");
        }
        assert!(unpack_all(&pack(&block)).unwrap() == block);
    }

    #[test]
    fn data_without_images_passes_through() {
        for data in [&b""[..], b"BM", b"\xFF\xD8\xFF\xE0 not a jpeg", b"P6\n1 1\n255\nabc"] {
            assert_eq!(unpack_all(&pack(data)).unwrap(), data);
        }
    }

    #[test]
    fn corrupt_streams_never_panic() {
        let packed = pack(&png(40, 40, 3, &photo_like(40, 40, 3), 6));
        for cut in (0..packed.len()).step_by(41) {
            let _ = unpack_all(&packed[..cut]);
        }
        for at in (0..packed.len()).step_by(29) {
            let mut bad = packed.clone();
            bad[at] ^= 0x55;
            let _ = unpack_all(&bad);
        }
    }
}

use preflate_rs::{preflate_whole_deflate_stream, recreate_whole_deflate_stream, PreflateConfig};

use super::raster::{decode_raster, encode_raster};
use super::scan::Raster;
use super::wire::{put_bytes, put_u32, take_bytes, take_u32};
use super::jxl_err;
use crate::error::Result;

const MAX_SCANLINES: usize = 512 << 20;

struct Parsed<'a> {
    head: &'a [u8],
    idat_sizes: Vec<u32>,
    zlib: Vec<u8>,
    tail: &'a [u8],
    raster: Raster,
}

fn parse(png: &[u8]) -> Option<Parsed<'_>> {
    let ihdr = png.get(16..29)?;
    let word = |at: usize| u32::from_be_bytes([ihdr[at], ihdr[at + 1], ihdr[at + 2], ihdr[at + 3]]);
    let raster = Raster {
        width: word(0),
        height: word(4),
        channels: match ihdr[9] {
            0 => 1,
            2 => 3,
            6 => 4,
            _ => return None,
        },
        bytes_per_sample: match ihdr[8] {
            8 => 1,
            16 => 2,
            _ => return None,
        },
        big_endian: true,
        blue_first: false,
        row_padding: 0,
    };
    let interlaced = ihdr[12] != 0;
    if interlaced || !raster.is_supported() || raster.byte_len() > MAX_SCANLINES {
        return None;
    }

    let mut at = 8;
    let mut first = None;
    let mut idat_sizes = Vec::new();
    let mut zlib = Vec::new();
    loop {
        let len = u32::from_be_bytes(*png.get(at..)?.first_chunk()?);
        let kind = png.get(at + 4..at + 8)?;
        if kind == b"IDAT" {
            first.get_or_insert(at);
            let body = png.get(at + 8..at + 8 + len as usize)?;
            let stored = png.get(at + 8 + body.len()..)?.first_chunk()?;
            if *stored != chunk_crc(body) {
                return None;
            }
            idat_sizes.push(len);
            zlib.extend_from_slice(body);
        } else if first.is_some() {
            break;
        }
        at += 12 + len as usize;
    }
    Some(Parsed {
        head: &png[..first?],
        idat_sizes,
        zlib,
        tail: &png[at..],
        raster,
    })
}

fn chunk_crc(body: &[u8]) -> [u8; 4] {
    let mut crc = crc32fast::Hasher::new();
    crc.update(b"IDAT");
    crc.update(body);
    crc.finalize().to_be_bytes()
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ia, ib, ic) = (i16::from(a), i16::from(b), i16::from(c));
    let p = ia + ib - ic;
    let (pa, pb, pc) = ((p - ia).abs(), (p - ib).abs(), (p - ic).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn predict(filter: u8, a: u8, b: u8, c: u8) -> u8 {
    match filter {
        1 => a,
        2 => b,
        3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
        4 => paeth(a, b, c),
        _ => 0,
    }
}

fn neighbours(done: &[u8], row: usize, x: usize, row_len: usize, bpp: usize) -> (u8, u8, u8) {
    let at = row * row_len + x;
    let left = x >= bpp;
    let up = row > 0;
    (
        if left { done[at - bpp] } else { 0 },
        if up { done[at - row_len] } else { 0 },
        if left && up { done[at - row_len - bpp] } else { 0 },
    )
}

fn unfilter(scanlines: &[u8], raster: &Raster) -> Option<(Vec<u8>, Vec<u8>)> {
    let row_len = raster.row_len();
    let bpp = usize::from(raster.channels * raster.bytes_per_sample);
    let mut filters = Vec::with_capacity(raster.height as usize);
    let mut pixels = Vec::with_capacity(raster.byte_len());
    for (row, line) in scanlines.chunks_exact(row_len + 1).enumerate() {
        let filter = line[0];
        if filter > 4 {
            return None;
        }
        filters.push(filter);
        for (x, &v) in line[1..].iter().enumerate() {
            let (a, b, c) = neighbours(&pixels, row, x, row_len, bpp);
            pixels.push(v.wrapping_add(predict(filter, a, b, c)));
        }
    }
    Some((filters, pixels))
}

fn refilter(filters: &[u8], pixels: &[u8], raster: &Raster) -> Vec<u8> {
    let row_len = raster.row_len();
    let bpp = usize::from(raster.channels * raster.bytes_per_sample);
    let mut out = Vec::with_capacity(pixels.len() + filters.len());
    for (row, (&filter, line)) in filters.iter().zip(pixels.chunks_exact(row_len)).enumerate() {
        out.push(filter);
        out.extend(line.iter().enumerate().map(|(x, &v)| {
            let (a, b, c) = neighbours(pixels, row, x, row_len, bpp);
            v.wrapping_sub(predict(filter, a, b, c))
        }));
    }
    out
}

fn adler32(data: &[u8]) -> [u8; 4] {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &v in chunk {
            a += u32::from(v);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16 | a).to_be_bytes()
}

pub(super) fn encode_png(png: &[u8], effort: u8) -> Option<Vec<u8>> {
    let parsed = parse(png)?;
    let (zlib_header, deflate) = parsed.zlib.split_at_checked(2)?;
    let config = PreflateConfig {
        plain_text_limit: MAX_SCANLINES + (1 << 20),
        verify_compression: false,
        ..PreflateConfig::default()
    };
    let (chunk, plain) = preflate_whole_deflate_stream(deflate, &config).ok()?;
    let scanlines = plain.text();
    let expected = parsed.raster.byte_len() + parsed.raster.height as usize;
    if scanlines.len() != expected || deflate[chunk.compressed_size..] != adler32(scanlines) {
        return None;
    }
    let (filters, pixels) = unfilter(scanlines, &parsed.raster)?;
    let image = encode_raster(&pixels, &parsed.raster, effort)?;

    let mut out = Vec::with_capacity(image.len() + chunk.corrections.len() + 256);
    put_bytes(&mut out, parsed.head);
    put_bytes(&mut out, parsed.tail);
    put_bytes(&mut out, zlib_header);
    put_u32(&mut out, parsed.idat_sizes.len() as u32);
    for size in parsed.idat_sizes {
        put_u32(&mut out, size);
    }
    put_bytes(&mut out, &filters);
    put_bytes(&mut out, &chunk.corrections);
    put_bytes(&mut out, &image);
    Some(out)
}

pub(super) fn decode_png(mut payload: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    let input = &mut payload;
    let head = take_bytes(input)?;
    let tail = take_bytes(input)?;
    let zlib_header = take_bytes(input)?;
    let count = take_u32(input)? as usize;
    if count > input.len() / 4 {
        return Err(jxl_err("too many image chunks"));
    }
    let idat_sizes = (0..count).map(|_| take_u32(input)).collect::<Result<Vec<_>>>()?;
    let filters = take_bytes(input)?;
    let corrections = take_bytes(input)?;
    let image = take_bytes(input)?;

    let ihdr = head
        .get(16..29)
        .ok_or_else(|| jxl_err("png header too short"))?;
    let raster = Raster {
        width: u32::from_be_bytes([ihdr[0], ihdr[1], ihdr[2], ihdr[3]]),
        height: u32::from_be_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]),
        channels: match ihdr[9] {
            0 => 1,
            2 => 3,
            _ => 4,
        },
        bytes_per_sample: if ihdr[8] == 16 { 2 } else { 1 },
        big_endian: true,
        blue_first: false,
        row_padding: 0,
    };
    if !raster.is_supported()
        || raster.byte_len() > MAX_SCANLINES
        || filters.len() != raster.height as usize
        || filters.iter().any(|&f| f > 4)
    {
        return Err(jxl_err("inconsistent png geometry"));
    }

    let pixels = decode_raster(image, &raster)?;
    let scanlines = refilter(filters, &pixels, &raster);
    let deflate = recreate_whole_deflate_stream(&scanlines, corrections)
        .map_err(|e| jxl_err(format!("deflate reconstruction failed: {e}")))?;
    let mut zlib = zlib_header.to_vec();
    zlib.extend_from_slice(&deflate);
    zlib.extend_from_slice(&adler32(&scanlines));

    let mut out = Vec::with_capacity(raw_len.min(zlib.len() + head.len() + tail.len() + 1024));
    out.extend_from_slice(head);
    let mut rest = &zlib[..];
    for size in idat_sizes {
        let (body, next) = rest
            .split_at_checked(size as usize)
            .ok_or_else(|| jxl_err("image chunks exceed the deflate stream"))?;
        rest = next;
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(b"IDAT");
        out.extend_from_slice(body);
        out.extend_from_slice(&chunk_crc(body));
    }
    out.extend_from_slice(tail);
    Ok(out)
}

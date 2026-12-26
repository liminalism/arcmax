use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Raster {
    pub width: u32,
    pub height: u32,
    pub channels: u8,
    pub bytes_per_sample: u8,
    pub big_endian: bool,
    pub blue_first: bool,
    pub row_padding: u8,
}

const MAX_PIXELS: u64 = 1 << 28;

impl Raster {
    pub fn is_supported(&self) -> bool {
        let pixels = u64::from(self.width) * u64::from(self.height);
        (1..=MAX_PIXELS).contains(&pixels)
            && matches!(self.channels, 1 | 3 | 4)
            && matches!(self.bytes_per_sample, 1 | 2)
            && self.row_padding < 4
            && !(self.blue_first && self.channels == 1)
    }

    pub fn row_len(&self) -> usize {
        self.width as usize * usize::from(self.channels) * usize::from(self.bytes_per_sample)
    }

    pub fn byte_len(&self) -> usize {
        (self.row_len() + usize::from(self.row_padding)) * self.height as usize
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Jpeg,
    Png,
    Raster(Raster),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Found {
    pub range: Range<usize>,
    pub kind: Kind,
}

pub(super) fn find_images(data: &[u8]) -> Vec<Found> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 4 <= data.len() {
        let Some(image) = image_at(data, at) else {
            at += 1;
            continue;
        };
        at = image.range.end;
        found.push(image);
    }
    found
}

fn image_at(data: &[u8], at: usize) -> Option<Found> {
    let rest = &data[at..];
    let (range, kind) = match rest[..4] {
        [0xFF, 0xD8, 0xFF, _] => (0..jpeg_len(rest)?, Kind::Jpeg),
        [0x89, b'P', b'N', b'G'] => (0..png_len(rest)?, Kind::Png),
        [b'B', b'M', ..] => raster(bmp(rest)?),
        [b'P', b'5' | b'6', b'\n' | b' ' | b'\r', _] => raster(pnm(rest)?),
        [b'I', b'I', 42, 0] | [b'M', b'M', 0, 42] => raster(tiff(rest)?),
        _ => return None,
    };
    rest.get(range.clone())?;
    Some(Found {
        range: at + range.start..at + range.end,
        kind,
    })
}

fn raster((start, raster): (usize, Raster)) -> (Range<usize>, Kind) {
    (start..start + raster.byte_len(), Kind::Raster(raster))
}

fn jpeg_len(data: &[u8]) -> Option<usize> {
    let mut at = 2;
    let mut frame_seen = false;
    loop {
        if *data.get(at)? != 0xFF {
            return None;
        }
        let marker = *data.get(at + 1)?;
        match marker {
            0xFF => {
                at += 1;
                continue;
            }
            0xD9 => return frame_seen.then_some(at + 2),
            0x01 | 0xD0..=0xD7 => {
                at += 2;
                continue;
            }
            0x00 | 0xD8 => return None,
            _ => {}
        }
        frame_seen |= matches!(marker, 0xC0..=0xC2);
        let len = u16::from_be_bytes([*data.get(at + 2)?, *data.get(at + 3)?]);
        at += 2 + usize::from(len).max(2);
        if marker == 0xDA {
            at = entropy_end(data, at)?;
        }
    }
}

fn entropy_end(data: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    loop {
        at += data.get(at..)?.iter().position(|&b| b == 0xFF)?;
        if !matches!(data.get(at + 1)?, 0x00 | 0xD0..=0xD7) {
            return Some(at);
        }
        at += 2;
    }
}

fn png_len(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut at = 8;
    loop {
        let len = be32(data, at)? as usize;
        let kind = data.get(at + 4..at + 8)?;
        at = at.checked_add(len)?.checked_add(12)?;
        if at > data.len() {
            return None;
        }
        if kind == b"IEND" {
            return Some(at);
        }
    }
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)?.first_chunk().map(|b| u32::from_be_bytes(*b))
}

fn le32(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..)?.first_chunk().map(|b| u32::from_le_bytes(*b))
}

fn bmp(data: &[u8]) -> Option<(usize, Raster)> {
    let start = le32(data, 10)? as usize;
    let header = le32(data, 14)?;
    let width = le32(data, 18)?;
    let height = (le32(data, 22)? as i32).unsigned_abs();
    let planes_and_depth = le32(data, 26)?;
    let compression = le32(data, 30)?;
    let channels = match planes_and_depth {
        0x0018_0001 => 3,
        0x0020_0001 => 4,
        _ => return None,
    };
    if !(40..=124).contains(&header) || start < 54 || compression != 0 {
        return None;
    }
    let raster = Raster {
        width,
        height,
        channels,
        bytes_per_sample: 1,
        big_endian: false,
        blue_first: true,
        row_padding: if channels == 3 { (width % 4) as u8 } else { 0 },
    };
    raster.is_supported().then_some((start, raster))
}

fn pnm(data: &[u8]) -> Option<(usize, Raster)> {
    let head = &data[..data.len().min(256)];
    let mut at = 2;
    let mut numbers = [0u32; 3];
    for number in &mut numbers {
        while head.get(at)?.is_ascii_whitespace() || head[at] == b'#' {
            if head[at] == b'#' {
                at += head[at..].iter().position(|&b| b == b'\n')?;
            }
            at += 1;
        }
        let digits = head[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        *number = std::str::from_utf8(&head[at..at + digits]).ok()?.parse().ok()?;
        at += digits;
    }
    if !head.get(at)?.is_ascii_whitespace() {
        return None;
    }
    let raster = Raster {
        width: numbers[0],
        height: numbers[1],
        channels: if data[1] == b'5' { 1 } else { 3 },
        bytes_per_sample: match numbers[2] {
            255 => 1,
            65_535 => 2,
            _ => return None,
        },
        big_endian: true,
        blue_first: false,
        row_padding: 0,
    };
    raster.is_supported().then_some((at + 1, raster))
}

struct Tiff<'a> {
    data: &'a [u8],
    big_endian: bool,
}

impl Tiff<'_> {
    fn u16(&self, at: usize) -> Option<u32> {
        let b = *self.data.get(at..)?.first_chunk()?;
        let v = if self.big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        };
        Some(u32::from(v))
    }

    fn u32(&self, at: usize) -> Option<u32> {
        if self.big_endian {
            be32(self.data, at)
        } else {
            le32(self.data, at)
        }
    }

    fn values(&self, entry: usize) -> Option<Vec<u32>> {
        let kind = self.u16(entry + 2)?;
        let count = self.u32(entry + 4)? as usize;
        let size = match kind {
            3 => 2,
            4 => 4,
            _ => return None,
        };
        if count > 1 << 20 {
            return None;
        }
        let base = if count * size <= 4 {
            entry + 8
        } else {
            self.u32(entry + 8)? as usize
        };
        (0..count)
            .map(|i| match kind {
                3 => self.u16(base + i * size),
                _ => self.u32(base + i * size),
            })
            .collect()
    }
}

fn tiff(data: &[u8]) -> Option<(usize, Raster)> {
    let t = Tiff {
        data,
        big_endian: data[0] == b'M',
    };
    let ifd = t.u32(4)? as usize;
    let entries = t.u16(ifd)? as usize;

    let (mut width, mut height) = (0, 0);
    let mut bits = vec![1];
    let (mut compression, mut photometric, mut samples, mut planar) = (1, u32::MAX, 1, 1);
    let (mut offsets, mut counts) = (Vec::new(), Vec::new());
    for i in 0..entries {
        let entry = ifd + 2 + i * 12;
        let slot = match t.u16(entry)? {
            256 => &mut width,
            257 => &mut height,
            259 => &mut compression,
            262 => &mut photometric,
            277 => &mut samples,
            284 => &mut planar,
            258 => {
                bits = t.values(entry)?;
                continue;
            }
            273 => {
                offsets = t.values(entry)?;
                continue;
            }
            279 => {
                counts = t.values(entry)?;
                continue;
            }
            _ => continue,
        };
        *slot = *t.values(entry)?.first()?;
    }

    let depth = *bits.first()?;
    let raster = Raster {
        width,
        height,
        channels: u8::try_from(samples).ok()?,
        bytes_per_sample: match depth {
            8 => 1,
            16 => 2,
            _ => return None,
        },
        big_endian: t.big_endian,
        blue_first: false,
        row_padding: 0,
    };
    let contiguous = offsets.len() == counts.len()
        && offsets
            .windows(2)
            .zip(&counts)
            .all(|(w, &len)| w[0].checked_add(len) == Some(w[1]));
    let stored: u64 = counts.iter().map(|&c| u64::from(c)).sum();
    let usable = compression == 1
        && (planar == 1 || samples == 1)
        && photometric <= 2
        && bits.iter().all(|&b| b == depth)
        && contiguous
        && raster.is_supported()
        && stored == raster.byte_len() as u64;
    usable.then_some((*offsets.first()? as usize, raster))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_like() -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE1, 0, 6, 0xFF, 0xD9, b'I', b'I'];
        j.extend_from_slice(&[0xFF, 0xC0, 0, 4, 1, 2, 0xFF, 0xDA, 0, 3, 0]);
        j.extend_from_slice(&[1, 2, 0xFF, 0x00, 3, 0xFF, 0xD0, 4, 0xFF, 0xD9]);
        j
    }

    #[test]
    fn jpeg_extent_skips_markers_inside_segments() {
        let jpeg = jpeg_like();
        let mut data = b"head".to_vec();
        data.extend_from_slice(&jpeg);
        data.extend_from_slice(b"tail");
        let found = find_images(&data);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].range, 4..4 + jpeg.len());
        assert_eq!(found[0].kind, Kind::Jpeg);
    }

    #[test]
    fn truncated_images_are_ignored() {
        let jpeg = jpeg_like();
        for cut in 0..jpeg.len() {
            assert!(find_images(&jpeg[..cut]).is_empty());
        }
    }

    #[test]
    fn bmp_rows_are_padded_to_four_bytes() {
        let mut b = vec![0u8; 54 + 2 * 12];
        b[..2].copy_from_slice(b"BM");
        b[10] = 54;
        b[14] = 40;
        b[18] = 3;
        b[22] = 2;
        b[26] = 1;
        b[28] = 24;
        let found = find_images(&b);
        assert_eq!(found[0].range, 54..78);
    }

    #[test]
    fn pnm_header_with_comment() {
        let mut p = b"P6\n# made by hand\n2 2\n255\n".to_vec();
        let start = p.len();
        p.extend_from_slice(&[7; 12]);
        assert_eq!(find_images(&p)[0].range, start..start + 12);
    }
}

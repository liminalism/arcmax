use std::io::{self, Read};

pub(crate) const HEADER_LIMIT: usize = 1 << 20;
const FAST_SAMPLE: usize = 4096;
const FULL_SAMPLE: usize = 16384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PcmLayout {
    pub is_float: bool,
    pub channels: u8,
    pub bits: u8,
    pub offset: u32,
}

impl PcmLayout {
    pub(crate) fn specified(channels: u8, bits: u8, is_float: bool, offset: u32) -> Option<Self> {
        if channels == 0 && bits == 0 && !is_float {
            return None;
        }
        Some(Self {
            is_float,
            channels: channels.max(1),
            bits: match (bits, is_float) {
                (0, true) => 32,
                (0, false) => 8,
                _ => bits,
            },
            offset,
        })
    }

    pub(crate) fn width(self) -> usize {
        self.bits.div_ceil(8) as usize
    }

    pub(crate) fn stride(self) -> usize {
        self.channels as usize * self.width()
    }
}

fn wav_format(fmt: &[u8]) -> Option<PcmLayout> {
    if fmt.len() < 16 {
        return None;
    }
    let mut tag = u16::from_le_bytes(fmt[..2].try_into().ok()?);
    if tag == 0xfffe {
        let extension = u16::from_le_bytes(fmt.get(16..18)?.try_into().ok()?) as usize;
        if extension < 22 || extension + 18 > fmt.len() {
            return None;
        }
        if fmt.get(26..40)? != [0, 0, 0, 0, 16, 0, 128, 0, 0, 170, 0, 56, 155, 113] {
            return None;
        }
        tag = u16::from_le_bytes(fmt[24..26].try_into().ok()?);
    }
    let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
    let bits = u16::from_le_bytes([fmt[14], fmt[15]]);
    if !matches!(tag, 1 | 3) || !(1..=255).contains(&channels) || !(1..=32).contains(&bits) {
        return None;
    }
    Some(PcmLayout {
        is_float: tag == 3,
        channels: channels as u8,
        bits: bits as u8,
        offset: 0,
    })
}

pub(crate) fn from_wav_header(prefix: &[u8]) -> Option<PcmLayout> {
    let prefix = &prefix[..prefix.len().min(HEADER_LIMIT)];
    if prefix.get(..4)? != b"RIFF" || prefix.get(8..12)? != b"WAVE" {
        return None;
    }
    let riff_end = 8 + u32::from_le_bytes(prefix[4..8].try_into().ok()?) as u64;
    let mut pos = 12usize;
    let mut layout: Option<PcmLayout> = None;
    loop {
        let chunk = prefix.get(pos..pos + 8)?;
        pos += 8;
        let size = u32::from_le_bytes(chunk[4..8].try_into().ok()?) as usize;
        if pos as u64 + size as u64 > riff_end {
            return None;
        }
        match &chunk[..4] {
            b"data" => {
                return Some(PcmLayout {
                    offset: pos as u32,
                    ..layout?
                })
            }
            b"fmt " if layout.is_none() => {
                layout = Some(wav_format(prefix.get(pos..pos.checked_add(size)?)?)?)
            }
            b"fmt " => return None,
            _ => {}
        }
        pos = pos.checked_add(size)?.checked_add(size & 1)?;
        if pos > prefix.len() {
            return None;
        }
    }
}

fn entropy(counts: &[u32; 256], n: usize) -> f64 {
    let n = n as f64;
    counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let p = count as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn difference_score<const B: usize>(sample: &[u8], stride: usize) -> f64 {
    let mut counts = [0u32; 256];
    let mut magnitude = 0u64;
    let (past, _) = sample.as_chunks::<B>();
    let (next, _) = sample[stride..].as_chunks::<B>();
    for (a, b) in past.iter().zip(next) {
        let mut x = [0; 4];
        let mut y = [0; 4];
        x[..B].copy_from_slice(a);
        y[..B].copy_from_slice(b);
        let diff = u32::from_le_bytes(y).wrapping_sub(u32::from_le_bytes(x));
        let scaled = (diff << (8 * (4 - B))) as i32;
        magnitude += u64::from(scaled.unsigned_abs());
        for &byte in &diff.to_le_bytes()[..B] {
            counts[byte as usize] += 1;
        }
    }
    let mean_fraction = magnitude as f64 / ((1u64 << 32) as f64 * next.len() as f64);
    entropy(&counts, next.len() * B) + mean_fraction
}

pub(crate) fn from_statistics(
    sample: &[u8],
    candidates: &[(u8, u8)],
    min_order0_ratio: f64,
) -> Option<PcmLayout> {
    let sample = &sample[..sample.len().min(HEADER_LIMIT)];
    if sample.len() < 256 {
        return None;
    }
    let mut counts = [0; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let original = entropy(&counts, sample.len());
    if original < 8.0 * min_order0_ratio {
        return None;
    }

    let mut best = original - 0.35;
    let mut result = None;
    for &(channels, bits) in candidates {
        let width = bits.div_ceil(8) as usize;
        let stride = width * channels as usize;
        if channels == 0 || stride + width >= sample.len() {
            continue;
        }
        for offset in 0..width {
            let bytes = &sample[offset..];
            let score = match width {
                1 => difference_score::<1>(bytes, stride),
                2 => difference_score::<2>(bytes, stride),
                3 => difference_score::<3>(bytes, stride),
                4 => difference_score::<4>(bytes, stride),
                _ => break,
            };
            let score = score + 0.01 * (width - 1) as f64;
            if score < best {
                best = score;
                result = Some(PcmLayout {
                    is_float: false,
                    channels,
                    bits,
                    offset: offset as u32,
                });
            }
        }
    }
    result
}

pub(crate) fn probe<R: Read + ?Sized>(
    input: &mut R,
    specified: Option<PcmLayout>,
    skip_header: bool,
    fast: bool,
    max_bits: u8,
) -> io::Result<(Vec<u8>, Option<PcmLayout>)> {
    let mut bytes = Vec::new();
    if let Some(mut layout) = specified {
        input
            .take(u64::from(layout.offset.max(1)))
            .read_to_end(&mut bytes)?;
        layout.offset = layout.offset.min(bytes.len() as u32);
        return Ok((bytes, Some(layout)));
    }

    input.take(FAST_SAMPLE as u64).read_to_end(&mut bytes)?;
    if !skip_header && bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
        let layout = from_wav_header(&bytes);
        if layout.is_some() {
            return Ok((bytes, layout));
        }
        input
            .take((HEADER_LIMIT - bytes.len()) as u64)
            .read_to_end(&mut bytes)?;
        if let Some(layout) = from_wav_header(&bytes) {
            return Ok((bytes, Some(layout)));
        }
    }
    let limit = if fast { FAST_SAMPLE } else { FULL_SAMPLE };
    if bytes.len() < limit {
        input
            .take((limit - bytes.len()) as u64)
            .read_to_end(&mut bytes)?;
    }
    let candidates: Vec<_> = (8..=max_bits)
        .step_by(8)
        .flat_map(|bits| (1..=4).map(move |channels| (channels, bits)))
        .collect();
    let layout = from_statistics(&bytes[..limit.min(bytes.len())], &candidates, 0.60);
    Ok((bytes, layout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_wave_chunks() {
        let wave = include_bytes!("../../tests/fixtures/mm/wav16x6.in");
        for n in 0..68 {
            assert_eq!(from_wav_header(&wave[..n]), None);
        }
        let layout = from_wav_header(&wave[..68]).unwrap();
        assert_eq!((layout.channels, layout.bits, layout.offset), (6, 16, 68));
        let mut header = wave[..68].to_vec();
        header[44] = 3;
        assert!(from_wav_header(&header).unwrap().is_float);
        for (at, value) in [
            (0, 0),
            (4, 0),
            (8, 0),
            (16, 15),
            (22, 0),
            (23, 1),
            (34, 0),
            (34, 33),
            (36, 0),
            (44, 9),
            (59, 0),
        ] {
            let mut invalid = header.clone();
            invalid[at] = value;
            assert_eq!(from_wav_header(&invalid), None, "{at}");
        }
        for at in [16, 64] {
            let mut invalid = header.clone();
            invalid[at..at + 4].fill(255);
            assert_eq!(from_wav_header(&invalid), None);
        }
    }

    #[test]
    fn padded_unknown_chunks_and_header_limit() {
        let wave = include_bytes!("../../tests/fixtures/mm/wav16s.in");
        for size in [1, HEADER_LIMIT - 52, HEADER_LIMIT - 51] {
            let mut bytes = wave[..36].to_vec();
            bytes.extend_from_slice(b"JUNK");
            bytes.extend_from_slice(&(size as u32).to_le_bytes());
            bytes.resize(44 + size.next_multiple_of(2), 0);
            bytes.extend_from_slice(&wave[36..]);
            let len = (bytes.len() - 8) as u32;
            bytes[4..8].copy_from_slice(&len.to_le_bytes());
            let offset = 52 + size.next_multiple_of(2);
            assert_eq!(
                from_wav_header(&bytes).map(|l| l.offset as usize),
                (offset <= HEADER_LIMIT).then_some(offset)
            );
            bytes[40..44].fill(255);
            assert_eq!(from_wav_header(&bytes), None);
        }
    }
}

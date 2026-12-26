use std::collections::VecDeque;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};

use crate::codec::traits::{CodecReport, MemoryUsage};
use crate::error::Result;

use super::{invalid, read_block, RepOptions, BLOCK, PIECE};

const READ_AHEAD: usize = 8192;

pub fn rep_compress(
    input: &mut dyn Read,
    output: &mut dyn Write,
    opts: &RepOptions,
) -> Result<u64> {
    Ok(compress(input, output, opts)?.bytes_out)
}

pub(super) fn compress(
    input: &mut dyn Read,
    output: &mut dyn Write,
    opts: &RepOptions,
) -> Result<CodecReport> {
    if !(1..=i32::MAX as usize).contains(&opts.block_size) {
        return Err(invalid("invalid window"));
    }
    let mut input = BufReader::with_capacity(READ_AHEAD, input);
    let mut current = Vec::new();
    read_block(&mut input, &mut current, BLOCK)?;
    let final_block = current.len() < BLOCK || input.fill_buf()?.is_empty();
    let window = if final_block {
        opts.block_size.min(
            (current.len() + current.len() / 50)
                .max(1)
                .next_multiple_of(1024),
        )
    } else {
        opts.block_size
    };
    let mut report = CodecReport {
        bytes_in: 0,
        bytes_out: 8,
    };
    let mut output = BufWriter::with_capacity(PIECE, output);
    output.write_all(&(window as u32).to_le_bytes())?;
    let mut index = Index::new(window, opts);
    let mut previous = VecDeque::new();
    let mut matches = Vec::new();
    while !current.is_empty() {
        let tape = Tape {
            current: &current,
            previous: &previous,
        };
        index.search(&tape, report.bytes_in as u32, &mut matches);
        report.bytes_in += current.len() as u64;
        report.bytes_out += write_block(&current, &matches, &mut output)?;
        if final_block || current.len() < BLOCK {
            break;
        }
        previous.push_front(current);
        current = if previous.len() > window.div_ceil(BLOCK) {
            previous.pop_back().unwrap()
        } else {
            Vec::new()
        };
        read_block(&mut input, &mut current, BLOCK)?;
    }
    output.write_all(&0u32.to_le_bytes())?;
    output.into_inner().map_err(|e| e.into_error())?;
    Ok(report)
}

struct Match {
    literals: u32,
    length: u32,
    distance: u32,
}

fn write_block<W: Write>(data: &[u8], matches: &[Match], output: &mut W) -> Result<u64> {
    let saved: usize = matches.iter().map(|m| m.length as usize).sum();
    let size = 8 + matches.len() * 12 + data.len() - saved;
    output.write_all(&(size as u32).to_le_bytes())?;
    output.write_all(&(matches.len() as u32).to_le_bytes())?;
    for m in matches {
        output.write_all(&m.length.to_le_bytes())?;
    }
    for m in matches {
        output.write_all(&m.distance.to_le_bytes())?;
    }
    let mut last = saved;
    for m in matches {
        output.write_all(&m.literals.to_le_bytes())?;
        last += m.literals as usize;
    }
    output.write_all(&((data.len() - last) as u32).to_le_bytes())?;
    let mut at = 0;
    for m in matches {
        let end = at + m.literals as usize;
        output.write_all(&data[at..end])?;
        at = end + m.length as usize;
    }
    output.write_all(&data[at..])?;
    Ok(size as u64 + 4)
}

struct Tape<'a> {
    current: &'a [u8],
    previous: &'a VecDeque<Vec<u8>>,
}

impl Tape<'_> {
    fn ahead(&self, at: usize, distance: usize) -> &[u8] {
        if at >= distance {
            return &self.current[at - distance..];
        }
        let back = distance - at - 1;
        &self.previous[back / BLOCK][BLOCK - 1 - back % BLOCK..]
    }

    fn behind(&self, end: usize, distance: usize) -> &[u8] {
        if end > distance {
            return &self.current[..end - distance];
        }
        let back = distance - end;
        &self.previous[back / BLOCK][..BLOCK - back % BLOCK]
    }

    fn extend(&self, anchor: usize, start: usize, distance: usize) -> (usize, usize) {
        let start = start.max(distance.saturating_sub(self.previous.len() * BLOCK));
        let mut end = anchor;
        while end < self.current.len() {
            let source = self.ahead(end, distance);
            let n = common(&self.current[end..], source);
            end += n;
            if n < source.len() {
                break;
            }
        }
        let mut begin = anchor;
        while begin > start && end > anchor {
            let source = self.behind(begin, distance);
            let n = common_suffix(&self.current[start..begin], source);
            begin -= n;
            if n < source.len() {
                break;
            }
        }
        (begin, end)
    }
}

fn common(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut pos = 0;
    while pos + 8 <= n {
        let diff = load(&a[pos..]) ^ load(&b[pos..]);
        if diff != 0 {
            return pos + (diff.trailing_zeros() / 8) as usize;
        }
        pos += 8;
    }
    while pos < n && a[pos] == b[pos] {
        pos += 1;
    }
    pos
}

fn common_suffix(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut pos = 0;
    while pos + 8 <= n {
        let diff = load(&a[a.len() - pos - 8..]) ^ load(&b[b.len() - pos - 8..]);
        if diff != 0 {
            return pos + (diff.leading_zeros() / 8) as usize;
        }
        pos += 8;
    }
    while pos < n && a[a.len() - pos - 1] == b[b.len() - pos - 1] {
        pos += 1;
    }
    pos
}

fn load(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[..8].try_into().unwrap())
}

struct Sampling {
    minimum: usize,
    distant: usize,
    barrier: usize,
    stride: usize,
    probe: usize,
    width: usize,
}

impl Sampling {
    fn new(opts: &RepOptions, window: usize) -> Self {
        let minimum = opts.min_match_len.max(1) as usize;
        let barrier = opts.barrier.max(1) as usize;
        let distant = if barrier <= window {
            minimum.min(opts.smallest_len.max(1) as usize)
        } else {
            minimum
        };
        let stride = match distant {
            1..=3 => 1,
            4..=7 => 2,
            8..=15 => 4,
            16..=54 => 8,
            55..=94 => 16,
            95..=254 => 32,
            _ => 64,
        };
        let width = stride;
        let probes = ((distant + 1 - width) / stride).max(1);
        let probe = ((probes - 1) | 1).min(63);
        Self {
            minimum,
            distant,
            barrier,
            stride,
            probe,
            width,
        }
    }

    fn buckets(&self, window: usize) -> usize {
        window
            .div_ceil(self.stride)
            .saturating_mul(2)
            .min(BLOCK / 8)
    }
}

pub(super) fn memory(opts: &RepOptions) -> MemoryUsage {
    let window = opts.block_size.clamp(1, i32::MAX as usize);
    let sampling = Sampling::new(opts, window);
    let history = window.next_multiple_of(BLOCK);
    let matches = BLOCK.div_ceil(sampling.distant).next_power_of_two() * size_of::<Match>();
    MemoryUsage {
        read_bytes: (BLOCK + READ_AHEAD) as u64,
        write_bytes: PIECE as u64,
        working_bytes: (history + sampling.buckets(window) * 8 + matches) as u64,
    }
}

struct Index {
    slots: Vec<[u32; 2]>,
    window: usize,
    sampling: Sampling,
    distance_mask: u32,
    position_mask: u32,
}

impl Index {
    fn new(window: usize, opts: &RepOptions) -> Self {
        let sampling = Sampling::new(opts, window);
        let distance_mask = (window.next_power_of_two() - 1) as u32;
        let position_mask = distance_mask & !((sampling.stride - 1) as u32);
        Self {
            slots: vec![[0; 2]; sampling.buckets(window)],
            window,
            sampling,
            distance_mask,
            position_mask,
        }
    }

    #[inline(always)]
    fn key(&self, bytes: &[u8]) -> (usize, u32) {
        let word = match self.sampling.width {
            n if n > 8 => load(bytes) ^ load(&bytes[n - 8..]).rotate_left(17),
            8 => load(bytes),
            4 => u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64,
            2 => u16::from_le_bytes(bytes[..2].try_into().unwrap()) as u64,
            _ => bytes[0] as u64,
        };
        let hash = (word ^ (word >> 27)).wrapping_mul(0x9e3779b185ebca87);
        let bucket = ((hash >> 32) * self.slots.len() as u64) >> 32;
        (
            bucket as usize,
            (hash ^ (hash >> 32)) as u32 & !self.position_mask,
        )
    }

    #[inline(always)]
    fn insert(&mut self, bytes: &[u8], absolute: u32) {
        let (bucket, tag) = self.key(bytes);
        let pair = &mut self.slots[bucket];
        pair[1] = pair[0];
        pair[0] = (absolute & self.position_mask) | tag;
    }

    #[inline(always)]
    fn best(&self, tape: &Tape, base: u32, anchor: usize, start: usize) -> Option<Match> {
        let (bucket, tag) = self.key(&tape.current[anchor..]);
        let mut best = None;
        let mut best_end = anchor;
        for entry in self.slots[bucket] {
            if entry & !self.position_mask != tag {
                continue;
            }
            let absolute = base.wrapping_add(anchor as u32);
            let delta = absolute
                .wrapping_sub(entry & self.position_mask)
                .wrapping_sub(1);
            let distance = (delta & self.distance_mask) as usize + 1;
            if distance > self.window || distance > anchor + tape.previous.len() * BLOCK {
                continue;
            }
            let limit = if distance >= self.sampling.barrier {
                self.sampling.distant
            } else {
                self.sampling.minimum
            };
            if tape.current.len() - start < limit {
                continue;
            }
            let (begin, end) = tape.extend(anchor, start, distance);
            if end - begin < limit || end <= best_end {
                continue;
            }
            best_end = end;
            best = Some(Match {
                literals: (begin - start) as u32,
                length: (end - begin) as u32,
                distance: distance as u32,
            });
            if end == tape.current.len() && begin == start {
                break;
            }
        }
        best
    }

    fn search(&mut self, tape: &Tape, base: u32, matches: &mut Vec<Match>) {
        matches.clear();
        let mut next = 0;
        let mut probe = 0;
        let mut start = 0;
        let limit = (tape.current.len() + 1).saturating_sub(self.sampling.width);
        while probe < limit {
            while next < probe {
                self.insert(&tape.current[next..], base.wrapping_add(next as u32));
                next += self.sampling.stride;
            }
            if let Some(found) = self.best(tape, base, probe, start) {
                start += (found.literals + found.length) as usize;
                probe = start;
                matches.push(found);
            } else {
                probe += self.sampling.probe;
            }
        }
        while next < limit && tape.current.len() == BLOCK {
            self.insert(&tape.current[next..], base.wrapping_add(next as u32));
            next += self.sampling.stride;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_rollover_keeps_a_full_window() {
        let data: Vec<_> = (0..1024).map(|i| (i * 71 % 251) as u8).collect();
        let opts = RepOptions {
            min_match_len: 32,
            ..Default::default()
        };
        let mut index = Index::new(251, &opts);
        let mut matches = Vec::new();
        let tape = Tape {
            current: &data,
            previous: &VecDeque::new(),
        };
        index.search(&tape, u32::MAX - 127, &mut matches);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].distance, 251);
        assert_eq!(matches[0].length, 773);
    }

    #[test]
    fn tiny_windows_and_short_keys() {
        for w in [1, 2, 3, 7, 16, 31, 47, 190] {
            for len in [1, 2, 4, 7, 8, 16, 32, 64, 512] {
                check_round_trip(w, len);
            }
        }
    }

    fn check_round_trip(w: usize, len: i32) {
        let opts = RepOptions {
            block_size: w,
            min_match_len: len,
            ..Default::default()
        };
        let bytes: Vec<_> = (0..10000).map(|i| ((i % w) ^ (i / 600)) as u8).collect();
        let mut packed = Vec::new();
        rep_compress(&mut bytes.as_slice(), &mut packed, &opts).unwrap();
        let mut plain = Vec::new();
        super::super::decode::rep_decompress(&mut packed.as_slice(), &mut plain).unwrap();
        assert_eq!(plain, bytes);
    }
}

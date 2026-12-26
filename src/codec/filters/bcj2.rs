use std::io::{Read, Write};

use rayon::prelude::*;

use crate::codec::bitcoder::{BitCoder, Decoder, Encoder};
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::codec::LzmaOptions;
use crate::error::{ArcError, Result};
use crate::method::planner;
use crate::method::Method;

const MAGIC: &[u8; 4] = b"BJ2A";
const MODE_RAW: u8 = 0;
const MODE_X86: u8 = 1;
const MODE_X64: u8 = 2;
const HEADER_LEN: usize = 13;
const MAX_RAW_LEN: u64 = 1 << 30;

const CALLS: usize = 0;
const JUMPS: usize = 1;
const DATA: usize = 2;

fn bcj2_err(message: impl Into<String>) -> ArcError {
    ArcError::Codec {
        codec: "bcj2",
        message: message.into(),
    }
}

struct Site {
    stream: usize,
    context: usize,
    trailing: u32,
}

const CONTEXT_JMP: usize = 256;
const CONTEXT_JCC: usize = 257;
const CONTEXT_OPCODE: usize = 512;
const CONTEXT_OPCODE_0F: usize = 768;
const CONTEXTS: usize = 1024;

const fn byte_set(ranges: &[(u8, u8)]) -> [bool; 256] {
    let mut set = [false; 256];
    let mut i = 0;
    while i < ranges.len() {
        let mut b = ranges[i].0 as usize;
        while b <= ranges[i].1 as usize {
            set[b] = true;
            b += 1;
        }
        i += 1;
    }
    set
}

static OPCODES: [bool; 256] = byte_set(&[
    (0x01, 0x01),
    (0x03, 0x03),
    (0x0B, 0x0B),
    (0x23, 0x23),
    (0x2B, 0x2B),
    (0x33, 0x33),
    (0x38, 0x3B),
    (0x63, 0x63),
    (0x80, 0x81),
    (0x83, 0x85),
    (0x88, 0x8B),
    (0x8D, 0x8D),
    (0xC6, 0xC7),
    (0xF6, 0xF7),
    (0xFF, 0xFF),
]);

static OPCODES_0F: [bool; 256] = byte_set(&[
    (0x10, 0x11),
    (0x28, 0x29),
    (0x2E, 0x2F),
    (0x51, 0x51),
    (0x54, 0x5F),
    (0x6E, 0x6F),
    (0x7E, 0x7F),
    (0xAF, 0xAF),
    (0xB6, 0xB7),
    (0xBE, 0xBF),
    (0xC6, 0xC6),
    (0xD6, 0xD6),
]);

static TRIGGERS: [bool; 256] = {
    let mut set = byte_set(&[(0x80, 0x8F), (0xE8, 0xE9)]);
    let mut reg = 0;
    while reg < 8 {
        set[reg << 3 | 5] = true;
        reg += 1;
    }
    set
};

#[inline(always)]
fn classify(p2: u8, p1: u8, b: u8, rip: bool) -> Option<Site> {
    if !TRIGGERS[usize::from(b)] {
        return None;
    }
    let site = |stream, context, trailing| {
        Some(Site {
            stream,
            context,
            trailing,
        })
    };
    if b == 0xE8 {
        return site(CALLS, usize::from(p1), 0);
    }
    if b == 0xE9 {
        return site(JUMPS, CONTEXT_JMP, 0);
    }
    if p1 == 0x0F && b & 0xF0 == 0x80 {
        return site(JUMPS, CONTEXT_JCC, 0);
    }
    if !rip || b & 0xC7 != 0x05 {
        return None;
    }
    let opcode = usize::from(p1);
    if p2 == 0x0F {
        return OPCODES_0F[opcode]
            .then(|| site(DATA, CONTEXT_OPCODE_0F + opcode, 0))
            .flatten();
    }
    if !OPCODES[opcode] {
        return None;
    }
    let context = CONTEXT_OPCODE + opcode;
    match (p1, b) {
        (0xFF, 0x15 | 0x25) => site(CALLS, context, 0),
        (0xFF, 0x1D | 0x2D | 0x3D) => None,
        (0x80 | 0x83 | 0xC6, _) | (0xF6, 0x05) => site(DATA, context, 1),
        (0x81 | 0xC7, _) | (0xF7, 0x05) => site(DATA, context, 4),
        _ => site(DATA, context, 0),
    }
}

struct Decisions<C> {
    coder: C,
    probabilities: [u16; CONTEXTS],
}

impl<C: BitCoder> Decisions<C> {
    fn new(coder: C) -> Self {
        Self {
            coder,
            probabilities: [1 << 15; CONTEXTS],
        }
    }

    #[inline(always)]
    fn code(&mut self, context: usize, converted: bool) -> bool {
        let p = &mut self.probabilities[context];
        let bit = self.coder.code(u32::from(converted), u32::from(*p));
        if bit == 1 {
            *p += (u16::MAX - *p) >> 5;
        } else {
            *p -= *p >> 5;
        }
        bit == 1
    }
}

struct Streams {
    decisions: Vec<u8>,
    main: Vec<u8>,
    targets: [Vec<u8>; 3],
}

fn split(raw: &[u8], rip: bool) -> Streams {
    let n = raw.len();
    let target_limit = n as i64 + n as i64 / 4;
    let mut decisions = Decisions::new(Encoder::with_capacity(n / 512 + 16));
    let mut main = Vec::with_capacity(n);
    let mut targets = [Vec::new(), Vec::new(), Vec::new()];
    let (mut p2, mut p1) = (0u8, 0u8);
    let mut at = 0;
    while at < n {
        let b = raw[at];
        main.push(b);
        at += 1;
        let site = classify(p2, p1, b, rip);
        (p2, p1) = (p1, b);
        let (Some(site), Some(&disp)) = (site, raw[at..].first_chunk::<4>()) else {
            continue;
        };
        let displacement = i64::from(i32::from_le_bytes(disp));
        let target = displacement + at as i64 + 4 + i64::from(site.trailing);
        let reach = if site.context == CONTEXT_JCC {
            1 << 20
        } else {
            1 << 26
        };
        let plausible = (0..target_limit).contains(&target) && displacement.abs() < reach;
        if !decisions.code(site.context, plausible) {
            continue;
        }
        targets[site.stream].extend_from_slice(&(target as u32).to_be_bytes());
        (p2, p1) = (disp[2], disp[3]);
        at += 4;
    }
    Streams {
        decisions: decisions.coder.finish(),
        main,
        targets,
    }
}

fn join(streams: &Streams, raw_len: usize, rip: bool) -> Result<Vec<u8>> {
    let mut decisions = Decisions::new(Decoder::new(&streams.decisions));
    let mut targets = streams.targets.each_ref().map(|t| t.chunks_exact(4));
    let mut out = Vec::with_capacity(raw_len);
    let (mut p2, mut p1) = (0u8, 0u8);
    for &b in &streams.main {
        out.push(b);
        let site = classify(p2, p1, b, rip);
        (p2, p1) = (p1, b);
        let Some(site) = site.filter(|_| out.len() + 4 <= raw_len) else {
            continue;
        };
        if !decisions.code(site.context, false) {
            continue;
        }
        let target = targets[site.stream]
            .next()
            .ok_or_else(|| bcj2_err("target stream exhausted"))?;
        let target = u32::from_be_bytes([target[0], target[1], target[2], target[3]]);
        let next = out.len() as u32 + 4 + site.trailing;
        let disp = target.wrapping_sub(next).to_le_bytes();
        out.extend_from_slice(&disp);
        (p2, p1) = (disp[2], disp[3]);
    }
    if out.len() != raw_len {
        return Err(bcj2_err("streams do not add up to the original length"));
    }
    Ok(out)
}

fn is_32_bit(raw: &[u8]) -> bool {
    let (mut narrow, mut wide) = (0u32, 0u32);
    let mut tally = |machine: &[u8], i386: u16, amd64: u16| {
        let machine = u16::from_le_bytes([machine[0], machine[1]]);
        narrow += u32::from(machine == i386);
        wide += u32::from(machine == amd64);
    };
    for w in raw.windows(20) {
        match w[0] {
            b'P' if w.starts_with(b"PE\0\0") => tally(&w[4..6], 0x014C, 0x8664),
            0x7F if w.starts_with(b"\x7FELF") => tally(&w[18..20], 3, 62),
            _ => {}
        }
    }
    narrow > wide
}

pub fn supports_backend(method: &Method) -> bool {
    matches!(
        method,
        Method::Lzma(_) | Method::Zstd(_) | Method::Brotli(_)
    )
}

pub struct Bcj2Codec {
    backend: Option<Method>,
}

impl Bcj2Codec {
    pub fn new(backend: Option<Method>) -> Self {
        debug_assert!(backend.as_ref().is_none_or(supports_backend));
        Self { backend }
    }

    fn target_backend(&self, len: usize) -> (Option<Method>, bool) {
        match &self.backend {
            Some(Method::Lzma(o)) => {
                let dict = len.next_power_of_two().clamp(1 << 16, 1 << 30) as u32;
                let tuned = LzmaOptions {
                    lc: 0,
                    lp: 2,
                    pb: 2,
                    dict_size: o.dict_size.min(dict),
                    ..*o
                };
                (Some(Method::Lzma(tuned)), false)
            }
            other => (other.clone(), true),
        }
    }

    fn pack(&self, index: usize, stream: &[u8]) -> Result<Vec<u8>> {
        if index == 0 {
            return run_backend(&self.backend, stream, Direction::Compress, usize::MAX);
        }
        let (backend, planar) = self.target_backend(stream.len());
        if planar {
            return run_backend(&backend, &to_planes(stream), Direction::Compress, usize::MAX);
        }
        run_backend(&backend, stream, Direction::Compress, usize::MAX)
    }

    fn unpack(&self, index: usize, stored: &[u8], len: usize) -> Result<Vec<u8>> {
        let (backend, planar) = match index {
            0 => (self.backend.clone(), false),
            _ => self.target_backend(len),
        };
        let stream = run_backend(&backend, stored, Direction::Decompress, len)?;
        if stream.len() != len {
            return Err(bcj2_err("stream has the wrong length"));
        }
        Ok(if planar { from_planes(&stream) } else { stream })
    }
}

fn to_planes(words: &[u8]) -> Vec<u8> {
    (0..4)
        .flat_map(|plane| words.iter().skip(plane).step_by(4).copied())
        .collect()
}

fn from_planes(planes: &[u8]) -> Vec<u8> {
    let count = planes.len() / 4;
    (0..count)
        .flat_map(|i| (0..4).map(move |plane| planes[plane * count + i]))
        .collect()
}

struct BoundedVec {
    data: Vec<u8>,
    limit: usize,
}

impl Write for BoundedVec {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit - self.data.len() {
            return Err(std::io::Error::other("bcj2: stream longer than declared"));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn run_backend(
    backend: &Option<Method>,
    mut input: &[u8],
    direction: Direction,
    limit: usize,
) -> Result<Vec<u8>> {
    let Some(method) = backend else {
        return Ok(input.to_vec());
    };
    let mut stages = planner::plan(method);
    let [planner::Stage::Codec(codec)] = stages.as_mut_slice() else {
        return Err(bcj2_err(format!("backend {method} is not available")));
    };
    let mut out = BoundedVec {
        data: Vec::new(),
        limit,
    };
    match direction {
        Direction::Compress => codec.compress(&mut input, &mut out)?,
        Direction::Decompress => codec.decompress(&mut input, &mut out)?,
    };
    Ok(out.data)
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = input
        .split_at_checked(len)
        .ok_or_else(|| bcj2_err("truncated stream"))?;
    *input = tail;
    Ok(head)
}

impl Codec for Bcj2Codec {
    fn name(&self) -> &'static str {
        "bcj2"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut raw = Vec::new();
        input.read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_RAW_LEN {
            return Err(bcj2_err("input exceeds 1 GiB; use a smaller block size"));
        }

        let rip = !is_32_bit(&raw);
        let streams = split(&raw, rip);
        let converted: usize = streams.targets.iter().map(|t| t.len() / 4).sum();
        let mut out = Vec::from(&MAGIC[..]);
        if converted < raw.len() / 2048 {
            out.push(MODE_RAW);
            out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
            out.extend(run_backend(&self.backend, &raw, Direction::Compress, usize::MAX)?);
        } else {
            out.push(if rip { MODE_X64 } else { MODE_X86 });
            out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
            let [calls, jumps, data] = &streams.targets;
            let stored = [&streams.main, calls, jumps, data]
                .into_par_iter()
                .enumerate()
                .map(|(i, stream)| self.pack(i, stream))
                .collect::<Result<Vec<_>>>()?;
            for target in &streams.targets {
                out.extend_from_slice(&(target.len() as u32 / 4).to_le_bytes());
            }
            out.extend_from_slice(&(streams.decisions.len() as u32).to_le_bytes());
            for s in &stored {
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            }
            out.extend_from_slice(&streams.decisions);
            for s in &stored {
                out.extend_from_slice(s);
            }
        }
        output.write_all(&out)?;
        Ok(CodecReport {
            bytes_in: raw.len() as u64,
            bytes_out: out.len() as u64,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut packed = Vec::new();
        input.read_to_end(&mut packed)?;
        let mut rest = &packed[..];
        let header = take(&mut rest, HEADER_LEN)?;
        if header[..4] != MAGIC[..] {
            return Err(bcj2_err("bad magic"));
        }
        let raw_len = u64::from_le_bytes(header[5..13].try_into().expect("eight bytes"));
        if raw_len > MAX_RAW_LEN {
            return Err(bcj2_err("block exceeds the size limit"));
        }
        let raw_len = raw_len as usize;

        let raw = match header[4] {
            MODE_RAW => run_backend(&self.backend, rest, Direction::Decompress, raw_len)?,
            mode @ (MODE_X86 | MODE_X64) => self.decode_split(rest, raw_len, mode == MODE_X64)?,
            _ => return Err(bcj2_err("unknown mode")),
        };
        if raw.len() != raw_len {
            return Err(bcj2_err("wrong decoded length"));
        }
        output.write_all(&raw)?;
        Ok(CodecReport {
            bytes_in: packed.len() as u64,
            bytes_out: raw.len() as u64,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage::default()
    }
}

impl Bcj2Codec {
    fn decode_split(&self, mut rest: &[u8], raw_len: usize, rip: bool) -> Result<Vec<u8>> {
        let mut fields = [0usize; 8];
        for (field, bytes) in fields.iter_mut().zip(take(&mut rest, 32)?.chunks_exact(4)) {
            *field = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        }
        let [calls, jumps, data, decisions_len, stored @ ..] = fields;
        let target_bytes = (calls as u64 + jumps as u64 + data as u64) * 4;
        let main_len = (raw_len as u64)
            .checked_sub(target_bytes)
            .ok_or_else(|| bcj2_err("more targets than output"))? as usize;
        let lengths = [main_len, calls * 4, jumps * 4, data * 4];

        let decisions = take(&mut rest, decisions_len)?.to_vec();
        let mut jobs = Vec::with_capacity(4);
        for (stored_len, len) in stored.into_iter().zip(lengths) {
            jobs.push((take(&mut rest, stored_len)?, len));
        }
        let mut unpacked = jobs
            .into_par_iter()
            .enumerate()
            .map(|(i, (stored, len))| self.unpack(i, stored, len))
            .collect::<Result<Vec<_>>>()?
            .into_iter();
        let mut next = || unpacked.next().unwrap_or_default();
        let streams = Streams {
            decisions,
            main: next(),
            targets: [next(), next(), next()],
        };
        join(&streams, raw_len, rip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn backends() -> Vec<Option<Method>> {
        let mut all = vec![None, Some(Method::from_str("lzma2:1:d1m").unwrap())];
        if cfg!(feature = "zstd") {
            all.push(Some(Method::from_str("zstd:3").unwrap()));
        }
        all
    }

    fn pack(backend: &Option<Method>, raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Bcj2Codec::new(backend.clone())
            .compress(&mut &raw[..], &mut out)
            .unwrap();
        out
    }

    fn unpack(backend: &Option<Method>, packed: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        Bcj2Codec::new(backend.clone()).decompress(&mut &packed[..], &mut out)?;
        Ok(out)
    }

    fn dense_sites(n: usize, seed: u32) -> Vec<u8> {
        const ALPHABET: [u8; 16] = [
            0xE8, 0xE9, 0x0F, 0x85, 0x48, 0x8D, 0x05, 0xFF, 0x15, 0x25, 0xC7, 0x00, 0x00, 0x00,
            0x01, 0xF7,
        ];
        let mut state = seed;
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                ALPHABET[(state >> 28) as usize]
            })
            .collect()
    }

    #[test]
    fn roundtrips_adversarial_bytes() {
        for backend in backends() {
            for n in [0, 1, 4, 5, 6, 9, 100, 20_000] {
                for seed in 0..8 {
                    let raw = dense_sites(n, seed);
                    assert!(unpack(&backend, &pack(&backend, &raw)).unwrap() == raw);
                }
            }
        }
    }

    #[test]
    fn repeated_targets_become_repeated_words() {
        let mut raw = vec![0x90u8; 64];
        for _ in 0..2000 {
            raw.push(0xE8);
            let next = raw.len() as i32 + 4;
            raw.extend_from_slice(&(16 - next).to_le_bytes());
            raw.extend_from_slice(&[0x48, 0x8D, 0x05]);
            let next = raw.len() as i32 + 4;
            raw.extend_from_slice(&(32 - next).to_le_bytes());
        }
        let streams = split(&raw, true);
        assert_eq!(streams.targets[CALLS], 16u32.to_be_bytes().repeat(2000));
        assert_eq!(streams.targets[DATA], 32u32.to_be_bytes().repeat(2000));
        assert!(split(&raw, false).targets[DATA].is_empty());
    }

    #[test]
    fn bitness_comes_from_the_headers() {
        let mut raw = vec![0u8; 256];
        raw[128..134].copy_from_slice(b"PE\0\0\x4C\x01");
        assert!(is_32_bit(&raw));
        raw[132..134].copy_from_slice(&[0x64, 0x86]);
        assert!(!is_32_bit(&raw));
    }

    #[test]
    fn corrupt_streams_never_panic() {
        for backend in backends() {
            let raw = dense_sites(4000, 3);
            let packed = pack(&backend, &raw);
            for cut in (0..packed.len()).step_by(37) {
                assert!(unpack(&backend, &packed[..cut]).is_err());
            }
            for at in 0..packed.len().min(300) {
                let mut bad = packed.clone();
                bad[at] ^= 0x41;
                if let Ok(out) = unpack(&backend, &bad) {
                    assert_eq!(out.len(), raw.len());
                }
            }
        }
    }
}

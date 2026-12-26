mod model;
pub(crate) mod sais;
pub(crate) mod transform;

use std::io::{Read, Write};

use rayon::prelude::*;

use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

const MAGIC: &[u8; 4] = b"ABWT";
const VERSION: u8 = 1;
const MODE_RAW: u8 = 0;
const MODE_BWT: u8 = 1;
const SEGMENT_SIZE: usize = 4 << 20;

pub const MIN_BLOCK_SIZE: usize = 64 << 10;
pub const MAX_BLOCK_SIZE: usize = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BwtOptions {
    pub block_size: usize,
}

impl Default for BwtOptions {
    fn default() -> Self {
        Self {
            block_size: 32 << 20,
        }
    }
}

pub(crate) fn bwt_err(message: impl Into<String>) -> ArcError {
    ArcError::Codec {
        codec: "bwt",
        message: message.into(),
    }
}

fn segment_size(raw_len: usize) -> usize {
    raw_len.div_ceil((raw_len / SEGMENT_SIZE).max(1)).max(1)
}

fn segment_count(raw_len: usize) -> usize {
    raw_len.div_ceil(segment_size(raw_len))
}

fn compress_block(raw: &[u8]) -> Vec<u8> {
    let t = transform::forward(raw);
    let segments: Vec<Vec<u8>> = t
        .last_column
        .par_chunks(segment_size(raw.len()))
        .map(model::encode)
        .collect();

    let mut payload = Vec::with_capacity(segments.iter().map(Vec::len).sum::<usize>() + 512);
    payload.extend_from_slice(&t.primary.to_le_bytes());
    for row in &t.checkpoints {
        payload.extend_from_slice(&row.to_le_bytes());
    }
    for segment in &segments {
        payload.extend_from_slice(&(segment.len() as u32).to_le_bytes());
    }
    for segment in &segments {
        payload.extend_from_slice(segment);
    }
    payload
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = input
        .split_at_checked(len)
        .ok_or_else(|| bwt_err("truncated block payload"))?;
    *input = tail;
    Ok(head)
}

fn take_u32s(input: &mut &[u8], count: usize) -> Result<Vec<u32>> {
    let bytes = take(input, count * 4)?;
    Ok(bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect())
}

fn decompress_block(mut payload: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    if raw_len / model::MAX_EXPANSION > payload.len() {
        return Err(bwt_err("block claims more output than its payload can hold"));
    }
    let input = &mut payload;
    let rows = take_u32s(input, transform::cursor_count(raw_len))?;
    let lengths = take_u32s(input, segment_count(raw_len))?;
    let segments = lengths
        .iter()
        .map(|&len| take(input, len as usize))
        .collect::<Result<Vec<_>>>()?;

    let mut last_column = vec![0u8; raw_len];
    last_column
        .par_chunks_mut(segment_size(raw_len))
        .zip(segments)
        .for_each(|(out, segment)| model::decode(segment, out));
    transform::inverse(&last_column, rows[0], &rows[1..])
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BwtCodec {
    options: BwtOptions,
}

impl BwtCodec {
    pub fn new(options: BwtOptions) -> Self {
        Self { options }
    }
}

fn read_u32(input: &mut dyn Read) -> Result<u32> {
    let mut b = [0u8; 4];
    input.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_up_to(input: &mut dyn Read, len: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    input.take(len as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

impl Codec for BwtCodec {
    fn name(&self) -> &'static str {
        "bwt"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let block_size = self
            .options
            .block_size
            .clamp(MIN_BLOCK_SIZE, MAX_BLOCK_SIZE);
        output.write_all(MAGIC)?;
        output.write_all(&[VERSION])?;
        let mut report = CodecReport {
            bytes_in: 0,
            bytes_out: 5 + 4,
        };
        loop {
            let raw = read_up_to(input, block_size)?;
            if raw.is_empty() {
                break;
            }
            let packed = compress_block(&raw);
            let (mode, payload) = if packed.len() < raw.len() {
                (MODE_BWT, &packed)
            } else {
                (MODE_RAW, &raw)
            };
            output.write_all(&(raw.len() as u32).to_le_bytes())?;
            output.write_all(&crc32fast::hash(&raw).to_le_bytes())?;
            output.write_all(&(payload.len() as u32).to_le_bytes())?;
            output.write_all(&[mode])?;
            output.write_all(payload)?;
            report.bytes_in += raw.len() as u64;
            report.bytes_out += 13 + payload.len() as u64;
        }
        output.write_all(&0u32.to_le_bytes())?;
        Ok(report)
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut head = [0u8; 5];
        input.read_exact(&mut head)?;
        if head[..4] != MAGIC[..] || head[4] != VERSION {
            return Err(bwt_err("not a version 1 bwt stream"));
        }
        let mut report = CodecReport {
            bytes_in: 5 + 4,
            bytes_out: 0,
        };
        loop {
            let raw_len = read_u32(input)? as usize;
            if raw_len == 0 {
                return Ok(report);
            }
            if raw_len > MAX_BLOCK_SIZE {
                return Err(bwt_err("block exceeds the size limit"));
            }
            let expected = read_u32(input)?;
            let comp_len = read_u32(input)? as usize;
            let mut mode = [0u8; 1];
            input.read_exact(&mut mode)?;
            if comp_len > raw_len {
                return Err(bwt_err("block payload larger than its content"));
            }
            let payload = read_up_to(input, comp_len)?;
            if payload.len() != comp_len {
                return Err(bwt_err("truncated block payload"));
            }
            let raw = match mode[0] {
                MODE_RAW if comp_len == raw_len => payload,
                MODE_BWT => decompress_block(&payload, raw_len)?,
                _ => return Err(bwt_err("unknown block mode")),
            };
            let actual = crc32fast::hash(&raw);
            if actual != expected {
                return Err(ArcError::ChecksumMismatch { expected, actual });
            }
            output.write_all(&raw)?;
            report.bytes_in += 13 + comp_len as u64;
            report.bytes_out += raw_len as u64;
        }
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: self.options.block_size as u64 * 5,
            ..MemoryUsage::default()
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 8,
            decompress_speed_mb_per_sec: 10,
            typical_ratio_pct: 18,
            min_useful_bytes: 4096,
            peak_memory_mib: (self.options.block_size * 5 / (1 << 20)) as u32,
            parallelizable: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(data: &[u8], block_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        BwtCodec::new(BwtOptions { block_size })
            .compress(&mut &data[..], &mut out)
            .unwrap();
        out
    }

    fn unpack(packed: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        BwtCodec::default().decompress(&mut &packed[..], &mut out)?;
        Ok(out)
    }

    fn noise(n: usize) -> Vec<u8> {
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 40) as u8
            })
            .collect()
    }

    #[test]
    fn roundtrips_edge_sizes_and_content() {
        let text = include_str!("mod.rs").repeat(30).into_bytes();
        let all: Vec<u8> = (0..=255).collect();
        for data in [&b""[..], b"a", b"ab", &[0; 100_000], &all, &text, &noise(200_000)] {
            for block in [MIN_BLOCK_SIZE, 32 << 20] {
                assert!(unpack(&pack(data, block)).unwrap() == data);
            }
        }
    }

    #[test]
    fn multi_segment_block_roundtrips() {
        let mut data = noise(9 << 20);
        data.iter_mut().for_each(|b| *b &= 0x0F);
        assert_eq!(segment_count(data.len()), 2);
        let packed = pack(&data, 32 << 20);
        assert!(packed.len() < data.len() * 52 / 100);
        assert!(unpack(&packed).unwrap() == data);
    }

    #[test]
    fn incompressible_data_is_stored() {
        let data = noise(100_000);
        assert_eq!(pack(&data, 32 << 20).len(), data.len() + 5 + 13 + 4);
    }

    #[test]
    fn corruption_is_always_an_error() {
        let data = include_bytes!("mod.rs");
        let packed = pack(data, 32 << 20);
        for cut in 0..packed.len().min(400) {
            assert!(unpack(&packed[..cut]).is_err());
        }
        for at in (0..packed.len() - 4).step_by(7) {
            let mut bad = packed.clone();
            bad[at] ^= 0x10;
            if let Ok(out) = unpack(&bad) {
                assert!(out == data, "silent corruption at {at}");
            }
        }
    }

    #[test]
    fn huge_claims_do_not_allocate() {
        let mut bad = Vec::from(&b"ABWT\x01"[..]);
        bad.extend_from_slice(&(MAX_BLOCK_SIZE as u32).to_le_bytes());
        bad.extend_from_slice(&[0; 4]);
        bad.extend_from_slice(&8u32.to_le_bytes());
        bad.push(MODE_BWT);
        bad.extend_from_slice(&[0; 8]);
        assert!(unpack(&bad).is_err());
    }
}

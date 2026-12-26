use super::lzp::{copy_match, error, match_length, LzpOptions, Positions};
use super::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::Result;
use std::io::{Read, Write};

const ESC: u8 = 0xf2;
const MASK: u8 = 0x0c;
const MORE: u8 = 255 ^ MASK;

struct Predictor {
    table: Positions<usize>,
    mask: usize,
}

impl Predictor {
    fn new(bits: u8, size: usize) -> Result<Self> {
        if bits > 28 {
            return Err(error("hash bits exceed 28"));
        }
        Ok(Self {
            table: Positions::new(bits, size),
            mask: (1 << bits) - 1,
        })
    }

    #[inline]
    fn replace(&mut self, word: u32, pos: usize) -> usize {
        let key = ((word >> 15) ^ word ^ (word >> 3)) as usize & self.mask;
        std::mem::replace(self.table.slot(key), pos)
    }
}

#[inline]
fn context(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[bytes.len() - 4..].try_into().unwrap())
}

pub fn lzp_encode(input: &[u8], min_match: usize, hash_size_log: u8) -> Result<Vec<u8>> {
    let mut predictor = Predictor::new(hash_size_log, input.len())?;
    if input.len() <= 4 {
        return Ok(input.to_vec());
    }
    let mut coded = Vec::with_capacity(input.len());
    coded.extend_from_slice(&input[..4]);
    let mut pos = 4;
    while pos < input.len() {
        let source = predictor.replace(context(&input[..pos]), pos);
        let byte = input[pos];
        if source == 0 {
            coded.push(byte);
            pos += 1;
            continue;
        }
        let len = match_length(input, pos, source, min_match.max(1));
        if len == 0 {
            coded.push(byte);
            if byte == ESC {
                coded.push(MASK);
            }
            pos += 1;
            continue;
        }
        coded.push(ESC);
        let count = len - min_match + 1;
        coded.extend(std::iter::repeat_n(MORE, count / 255));
        coded.push((count % 255) as u8 ^ MASK);
        pos += len;
    }
    Ok(coded)
}

fn read_count(tokens: &mut std::slice::Iter<'_, u8>) -> Result<usize> {
    let mut count = 0usize;
    for &b in tokens {
        count = count
            .checked_add((b ^ MASK) as usize)
            .ok_or_else(|| error("count overflow"))?;
        if b != MORE {
            return Ok(count);
        }
    }
    Err(error("truncated count"))
}

pub fn lzp_decode(
    input: &[u8],
    expected_len: usize,
    min_match: usize,
    hash_size_log: u8,
) -> Result<Vec<u8>> {
    let mut predictor = Predictor::new(hash_size_log, input.len())?;
    let start = input.len().min(4);
    if start > expected_len {
        return Err(error("prefix exceeds output limit"));
    }
    let mut output = Vec::with_capacity(input.len().min(expected_len));
    output.extend_from_slice(&input[..start]);
    let mut word = if start == 4 { context(&output) } else { 0 };
    let mut tokens = input[start..].iter();
    while let Some(&byte) = tokens.next() {
        let pos = output.len();
        let source = predictor.replace(word, pos);
        if byte == ESC && source != 0 {
            let count = read_count(&mut tokens)?;
            if count > 0 {
                let len = (count - 1)
                    .checked_add(min_match)
                    .ok_or_else(|| error("match length overflow"))?;
                if len != 0 {
                    copy_match(&mut output, source, len, expected_len)?;
                    word = context(&output);
                }
                continue;
            }
        }
        if pos == expected_len {
            return Err(error("literal exceeds output limit"));
        }
        output.push(byte);
        word = (word << 8) | u32::from(byte);
    }
    if output.len() != expected_len {
        return Err(error("wrong uncompressed length"));
    }
    Ok(output)
}

pub struct LzpCodec {
    options: LzpOptions,
    buffers: [usize; 2],
}

impl LzpCodec {
    pub fn new(options: LzpOptions) -> Self {
        Self {
            options,
            buffers: [0; 2],
        }
    }

    fn report(&mut self, raw: &Vec<u8>, coded: &Vec<u8>, direction: Direction) -> CodecReport {
        self.buffers = [raw.capacity(), coded.capacity()];
        let plain = raw.len() as u64;
        let framed = coded.len() as u64 + 8;
        let (bytes_in, bytes_out) = match direction {
            Direction::Compress => (plain, framed),
            Direction::Decompress => (framed, plain),
        };
        CodecReport {
            bytes_in,
            bytes_out,
        }
    }
}

impl Codec for LzpCodec {
    fn name(&self) -> &'static str {
        "lzp"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.options.validate()?;
        let mut raw = Vec::new();
        input.read_to_end(&mut raw)?;
        let coded = lzp_encode(&raw, self.options.min_match, self.options.hash_size_log)?;
        output.write_all(&(raw.len() as u64).to_le_bytes())?;
        output.write_all(&coded)?;
        Ok(self.report(&raw, &coded, Direction::Compress))
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.options.validate()?;
        let mut header = [0; 8];
        input.read_exact(&mut header)?;
        let expected =
            usize::try_from(u64::from_le_bytes(header)).map_err(|_| error("length overflow"))?;
        let mut coded = Vec::new();
        input.read_to_end(&mut coded)?;
        let raw = lzp_decode(
            &coded,
            expected,
            self.options.min_match,
            self.options.hash_size_log,
        )?;
        output.write_all(&raw)?;
        Ok(self.report(&raw, &coded, Direction::Decompress))
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let [raw, coded] = self.buffers;
        let (read, write) = match direction {
            Direction::Compress => (raw, coded),
            Direction::Decompress => (coded, raw),
        };
        MemoryUsage {
            read_bytes: read as u64,
            write_bytes: write as u64,
            working_bytes: (size_of::<usize>() as u64) << self.options.hash_size_log.min(28),
        }
    }
}

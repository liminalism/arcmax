mod block;
mod entropy;
mod filter;
mod range;
mod ranking;
mod transform;

pub use super::grzip::GrzipParams;
use super::grzip::{validate, GrzipOptions};
use super::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};
use block::{Block, HEADER, LIMIT};
use rayon::prelude::*;
use std::io::{self, Read, Write};

fn error(message: &str) -> ArcError {
    ArcError::Codec {
        codec: "grzip",
        message: message.into(),
    }
}

pub fn compress_blocks(input: &[u8], params: &GrzipParams) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    encode_blocks(input, &mut output, *params)?;
    Ok(output)
}

pub fn compress_stream(input: &[u8], options: GrzipOptions) -> Result<Vec<u8>> {
    compress_blocks(
        input,
        &GrzipParams {
            block_size: LIMIT,
            mode: options.mode,
        },
    )
}

pub fn compress_reader<R: Read, W: Write>(
    input: R,
    output: W,
    options: GrzipOptions,
) -> Result<()> {
    encode_blocks(
        input,
        output,
        GrzipParams {
            block_size: LIMIT,
            mode: options.mode,
        },
    )?;
    Ok(())
}

fn encode_blocks(mut input: impl Read, mut output: impl Write, params: GrzipParams) -> Result<u64> {
    validate(params.mode)?;
    let size = params.block_size.min(LIMIT);
    if size == 0 {
        return Err(ArcError::InvalidMethod("zero grzip block size".into()));
    }
    let batch = size as u64 * rayon::current_num_threads() as u64;
    let mut total = 0;
    let mut raw = Vec::new();
    loop {
        raw.clear();
        input.by_ref().take(batch).read_to_end(&mut raw)?;
        let blocks = raw
            .par_chunks(size)
            .map(|data| block::encode(data, params.mode))
            .collect::<Result<Vec<_>>>()?;
        for coded in blocks {
            output.write_all(&coded)?;
        }
        total += raw.len() as u64;
        if (raw.len() as u64) < batch {
            break;
        }
    }
    Ok(total)
}

pub fn decompress_stream(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut parts = Vec::new();
    while !input.is_empty() {
        let block = Block::parse(input, LIMIT)?;
        let (body, rest) = input[HEADER..]
            .split_at_checked(block.len)
            .ok_or_else(|| error("truncated block"))?;
        parts.push((block, body));
        input = rest;
    }
    let mut decoded = Vec::new();
    for batch in parts.chunks(rayon::current_num_threads()) {
        let blocks = batch
            .par_iter()
            .map(|(block, body)| block.decode(body, 0))
            .collect::<Result<Vec<_>>>()?;
        for data in blocks {
            decoded.extend_from_slice(&data);
        }
    }
    Ok(decoded)
}

pub struct GrzipReader<R> {
    inner: R,
    block: io::Cursor<Vec<u8>>,
    bytes_in: u64,
    remaining: Option<u64>,
}

impl<R: Read> GrzipReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            block: io::Cursor::default(),
            bytes_in: 0,
            remaining: None,
        }
    }

    fn next_block(&mut self) -> Result<bool> {
        let mut header = [0; HEADER];
        loop {
            match self.inner.read(&mut header[..1]) {
                Ok(0) if self.remaining.unwrap_or(0) != 0 => {
                    return Err(error("short native stream"))
                }
                Ok(0) => return Ok(false),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        self.inner.read_exact(&mut header[1..])?;
        let limit = self.remaining.unwrap_or(u64::MAX).min(LIMIT as u64) as usize;
        let block = Block::parse(&header, limit)?;
        self.block = io::Cursor::default();
        let mut body = Vec::new();
        self.inner
            .by_ref()
            .take(block.len as u64)
            .read_to_end(&mut body)?;
        let data = block.decode(&body, 0)?;
        self.bytes_in += (HEADER + body.len()) as u64;
        if let Some(left) = &mut self.remaining {
            *left -= block.raw as u64;
        }
        self.block = io::Cursor::new(data);
        Ok(true)
    }
}

impl<R: Read> Read for GrzipReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.block.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        let loaded = self.next_block().map_err(|e| match e {
            ArcError::Io(io) => io,
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        })?;
        if !loaded {
            return Ok(0);
        }
        self.block.read(buf)
    }
}

pub struct GrzipCodec {
    options: GrzipOptions,
    buffered: u64,
}

impl GrzipCodec {
    pub fn new(options: GrzipOptions) -> Self {
        Self {
            options,
            buffered: 0,
        }
    }
}

impl Codec for GrzipCodec {
    fn name(&self) -> &'static str {
        "grzip"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut blocks = Vec::new();
        let params = GrzipParams {
            block_size: LIMIT,
            mode: self.options.mode,
        };
        let bytes_in = encode_blocks(input, &mut blocks, params)?;
        self.buffered = blocks.capacity() as u64;
        output.write_all(&bytes_in.to_le_bytes())?;
        output.write_all(&blocks)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out: 8 + blocks.len() as u64,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        validate(self.options.mode)?;
        let mut header = [0; 8];
        input.read_exact(&mut header)?;
        let mut reader = GrzipReader::new(input);
        reader.remaining = Some(u64::from_le_bytes(header));
        let bytes_out = io::copy(&mut reader, output)?;
        Ok(CodecReport {
            bytes_in: reader.bytes_in + 8,
            bytes_out,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let n = LIMIT as u64;
        let (bits, output) = match direction {
            Direction::Compress => (
                ((self.options.mode >> 8) as u8).min(24),
                self.buffered.max(n + HEADER as u64),
            ),
            Direction::Decompress => (26, n),
        };
        let table = (size_of::<usize>() as u64) << bits;
        MemoryUsage {
            read_bytes: n,
            write_bytes: output,
            working_bytes: (12 * n).max(table + 2 * n) + (1 << 20),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transformed_fixtures() {
        for path in [
            "arcexe.allbytes.m1.grz",
            "arcexe.allbytes.m2nolzp.grz",
            "arcexe.allbytes.m3nolzp.grz",
            "native.allbytes.mode6.grz",
        ] {
            let bytes = std::fs::read(format!("tests/fixtures/grzip/{path}")).unwrap();
            let data = &bytes[usize::from(path.starts_with("native")) * 8..];
            let mode = data[4];
            let row = u32::from_le_bytes(data[12..16].try_into().unwrap());
            let expected = include_bytes!("../../tests/fixtures/grzip/allbytes.in");
            let body = &data[28..];
            let mtf = mode & 4 != 0;
            let column = if mtf {
                entropy::decode::<true>(body, expected.len())
            } else {
                entropy::decode::<false>(body, expected.len())
            }
            .unwrap_or_else(|e| panic!("{path} {e}"));
            let encoded = if mtf {
                entropy::encode::<true>(&column)
            } else {
                entropy::encode::<false>(&column)
            }
            .unwrap();
            assert!(encoded == body, "{path}");
            assert!(
                transform::inverse(&column, row, mode & 2 != 0).unwrap() == expected[..],
                "{path}"
            );
        }
    }
}

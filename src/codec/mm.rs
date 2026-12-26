use std::io::{self, Read, Write};

use super::pcm_detect::{probe, PcmLayout, HEADER_LIMIT};
use super::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

const CHUNK: usize = 65536;
const MAX_FRAME: usize = 255 * 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmOptions {
    pub mode: u8,
    pub skip_header: bool,
    pub is_float: bool,
    pub num_chan: u8,
    pub word_size: u8,
    pub offset: u32,
    pub reorder: u8,
}

impl Default for MmOptions {
    fn default() -> Self {
        Self {
            mode: 9,
            skip_header: false,
            is_float: false,
            num_chan: 0,
            word_size: 0,
            offset: 0,
            reorder: 0,
        }
    }
}

impl MmOptions {
    fn layout(&self) -> Option<PcmLayout> {
        PcmLayout::specified(self.num_chan, self.word_size, self.is_float, self.offset)
    }
}

pub struct MmCodec(MmOptions);

impl MmCodec {
    pub fn new(options: MmOptions) -> Self {
        Self(options)
    }

    pub fn options(&self) -> MmOptions {
        self.0
    }
}

fn codec_error(error: io::Error) -> ArcError {
    ArcError::Codec {
        codec: "mm",
        message: error.to_string(),
    }
}

impl Codec for MmCodec {
    fn name(&self) -> &'static str {
        "mm"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        encode(input, output, &self.0)
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        decode(input, output).map_err(codec_error)
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let (prefix, reorder) = match direction {
            Direction::Compress => (
                self.0
                    .layout()
                    .map_or(HEADER_LIMIT as u64, |l| u64::from(l.offset.max(1))),
                self.0.reorder == 1,
            ),
            Direction::Decompress => (0, true),
        };
        MemoryUsage {
            read_bytes: prefix.next_power_of_two().max(8) + CHUNK as u64,
            write_bytes: 8192,
            working_bytes: (MAX_FRAME + if reorder { CHUNK } else { 0 }) as u64,
        }
    }
}

fn padding(layout: PcmLayout) -> usize {
    let start = 7 + u64::from(layout.offset);
    (start.next_multiple_of(layout.stride() as u64) - start) as usize
}

fn update_sample<const B: usize, const ENCODE: bool>(sample: &mut [u8], previous: &mut [u8]) {
    let mut a = [0; 4];
    let mut b = [0; 4];
    a[..B].copy_from_slice(sample);
    b[..B].copy_from_slice(previous);
    let x = u32::from_le_bytes(a);
    let y = u32::from_le_bytes(b);
    let result = if ENCODE {
        x.wrapping_sub(y)
    } else {
        x.wrapping_add(y)
    };
    let next = if ENCODE { x } else { result };
    previous.copy_from_slice(&next.to_le_bytes()[..B]);
    sample.copy_from_slice(&result.to_le_bytes()[..B]);
}

#[inline(always)]
fn update_frames<const B: usize, const ENCODE: bool>(bytes: &mut [u8], history: &mut [u8]) {
    for frame in bytes.chunks_exact_mut(history.len()) {
        for (sample, previous) in frame
            .as_chunks_mut::<B>()
            .0
            .iter_mut()
            .zip(history.as_chunks_mut::<B>().0)
        {
            update_sample::<B, ENCODE>(sample, previous);
        }
    }
}

fn fixed_frames<const B: usize, const F: usize, const ENCODE: bool>(
    bytes: &mut [u8],
    history: &mut [u8],
) {
    let mut frame = [0; F];
    frame.copy_from_slice(history);
    update_frames::<B, ENCODE>(bytes, &mut frame);
    history.copy_from_slice(&frame);
}

fn differences<const ENCODE: bool>(bytes: &mut [u8], history: &mut [u8], width: usize) {
    match (width, history.len()) {
        (1, 1) => fixed_frames::<1, 1, ENCODE>(bytes, history),
        (1, 2) => fixed_frames::<1, 2, ENCODE>(bytes, history),
        (1, 3) => fixed_frames::<1, 3, ENCODE>(bytes, history),
        (2, 2) => fixed_frames::<2, 2, ENCODE>(bytes, history),
        (2, 4) => fixed_frames::<2, 4, ENCODE>(bytes, history),
        (3, 3) => fixed_frames::<3, 3, ENCODE>(bytes, history),
        (3, 6) => fixed_frames::<3, 6, ENCODE>(bytes, history),
        (3, 9) => fixed_frames::<3, 9, ENCODE>(bytes, history),
        (4, 4) => fixed_frames::<4, 4, ENCODE>(bytes, history),
        (4, 8) => fixed_frames::<4, 8, ENCODE>(bytes, history),
        (1, _) => update_frames::<1, ENCODE>(bytes, history),
        (2, _) => update_frames::<2, ENCODE>(bytes, history),
        (3, _) => update_frames::<3, ENCODE>(bytes, history),
        (4, _) => update_frames::<4, ENCODE>(bytes, history),
        _ => {}
    }
}

struct Filter {
    width: usize,
    history: Vec<u8>,
    transpose: Option<Vec<u8>>,
}

impl Filter {
    fn new(layout: PcmLayout, reorder: bool) -> Self {
        Self {
            width: layout.width(),
            history: vec![0; layout.stride()],
            transpose: (reorder && layout.stride() > 1).then(Vec::new),
        }
    }

    fn fill(&self, input: impl Read, bytes: &mut Vec<u8>) -> io::Result<usize> {
        let limit = CHUNK - CHUNK % self.history.len();
        bytes.clear();
        input.take(limit as u64).read_to_end(bytes)
    }

    fn reorder<const ENCODE: bool>(&mut self, data: &mut [u8]) {
        let Some(columns) = &mut self.transpose else {
            return;
        };
        let stride = self.history.len();
        let rows = data.len() / stride;
        if rows < 2 {
            return;
        }
        let data = &mut data[..rows * stride];
        columns.resize(data.len(), 0);
        if !ENCODE {
            columns.copy_from_slice(data);
        }
        for (i, column) in columns.chunks_exact_mut(rows).enumerate() {
            for (cell, byte) in column.iter_mut().zip(data[i..].iter_mut().step_by(stride)) {
                if ENCODE {
                    *cell = *byte;
                } else {
                    *byte = *cell;
                }
            }
        }
        if ENCODE {
            data.copy_from_slice(columns);
        }
    }

    fn transform<const ENCODE: bool>(&mut self, bytes: &mut [u8]) {
        if !ENCODE {
            self.reorder::<false>(bytes);
        }
        differences::<ENCODE>(bytes, &mut self.history, self.width);
        if ENCODE {
            self.reorder::<true>(bytes);
        }
    }
}

fn encode<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &MmOptions,
) -> Result<CodecReport> {
    if opts.reorder > 1 {
        return Err(ArcError::InvalidMethod(format!("mm:r{}", opts.reorder)));
    }
    encode_stream(input, output, opts).map_err(codec_error)
}

fn encode_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &MmOptions,
) -> io::Result<CodecReport> {
    let (probe, layout) = probe(input, opts.layout(), opts.skip_header, opts.mode <= 2, 32)?;
    if probe.is_empty() {
        return Ok(CodecReport::default());
    }
    let Some(layout) = layout else {
        output.write_all(&[0])?;
        output.write_all(&probe)?;
        let bytes_in = probe.len() as u64 + io::copy(input, output)?;
        return Ok(CodecReport {
            bytes_in,
            bytes_out: bytes_in + 1,
        });
    };
    let offset = layout.offset as usize;
    let pad = padding(layout);
    output.write_all(&[1 + 2 * opts.reorder, layout.channels, layout.bits])?;
    output.write_all(&layout.offset.to_le_bytes())?;
    output.write_all(&probe[..offset])?;
    output.write_all(&[0; MAX_FRAME][..pad])?;

    let mut rest = probe[offset..].chain(input);
    let mut filter = Filter::new(layout, opts.reorder == 1);
    let mut chunk = Vec::new();
    let mut bytes_in = offset as u64;
    while filter.fill(&mut rest, &mut chunk)? != 0 {
        filter.transform::<true>(&mut chunk);
        output.write_all(&chunk)?;
        bytes_in += chunk.len() as u64;
    }
    Ok(CodecReport {
        bytes_in,
        bytes_out: bytes_in + 7 + pad as u64,
    })
}

pub fn compress_mm_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &MmOptions,
) -> Result<()> {
    encode(input, output, opts).map(|_| ())
}

enum Mode {
    Header,
    Stored,
    Filtered {
        prefix: usize,
        pad: usize,
        filter: Filter,
    },
    End,
}

pub(crate) struct MmReader<R: Read> {
    inner: R,
    mode: Mode,
    chunk: Vec<u8>,
    pos: usize,
}

impl<R: Read> MmReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            mode: Mode::Header,
            chunk: Vec::new(),
            pos: 0,
        }
    }

    fn header(&mut self) -> io::Result<Mode> {
        let mut flags = [0];
        if self.inner.read(&mut flags)? == 0 {
            return Ok(Mode::End);
        }
        let reorder = match flags[0] {
            0 => return Ok(Mode::Stored),
            1 | 5 => false,
            3 => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mm flags",
                ))
            }
        };
        let mut fields = [0; 6];
        self.inner.read_exact(&mut fields)?;
        let [channels, bits, a, b, c, d] = fields;
        if channels == 0 || bits == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero mm frame size",
            ));
        }
        let layout = PcmLayout {
            is_float: false,
            channels,
            bits,
            offset: u32::from_le_bytes([a, b, c, d]),
        };
        Ok(Mode::Filtered {
            prefix: layout.offset as usize,
            pad: padding(layout),
            filter: Filter::new(layout, reorder),
        })
    }
}

impl<R: Read> Read for MmReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if matches!(self.mode, Mode::Header) {
            self.mode = self.header()?;
        }
        let (prefix, pad, filter) = match &mut self.mode {
            Mode::Header | Mode::End => return Ok(0),
            Mode::Stored => return self.inner.read(buf),
            Mode::Filtered {
                prefix,
                pad,
                filter,
            } => (prefix, pad, filter),
        };
        if *prefix > 0 {
            let n = buf.len().min(*prefix);
            self.inner.read_exact(&mut buf[..n])?;
            *prefix -= n;
            return Ok(n);
        }
        if *pad != 0 {
            self.chunk.resize(*pad, 0);
            self.inner.read_exact(&mut self.chunk)?;
            self.chunk.clear();
            *pad = 0;
        }
        if self.pos == self.chunk.len() {
            match filter.fill(&mut self.inner, &mut self.chunk) {
                Ok(0) => {
                    self.mode = Mode::End;
                    return Ok(0);
                }
                Ok(_) => filter.transform::<false>(&mut self.chunk),
                Err(error) => {
                    self.mode = Mode::End;
                    return Err(error);
                }
            }
            self.pos = 0;
        }
        let n = buf.len().min(self.chunk.len() - self.pos);
        buf[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn decode<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> io::Result<CodecReport> {
    let mut source = input.take(u64::MAX);
    let bytes_out = io::copy(&mut MmReader::new(&mut source), output)?;
    Ok(CodecReport {
        bytes_in: u64::MAX - source.limit(),
        bytes_out,
    })
}

pub fn decompress_mm_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> Result<()> {
    decode(input, output).map(|_| ()).map_err(codec_error)
}

#[cfg(test)]
#[path = "../../tests/fixtures/mm/vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_one_byte_at_a_time() {
        vectors::good_vectors(|name, encoded, original| {
            let mut reader = MmReader::new(vectors::Bytewise(encoded));
            assert_eq!(reader.read(&mut []).unwrap(), 0);
            let mut byte = [0];
            for &expected in original {
                assert_eq!(reader.read(&mut byte).unwrap(), 1, "{name}");
                assert_eq!(byte[0], expected, "{name}");
            }
            assert_eq!(reader.read(&mut byte).unwrap(), 0, "{name}");
            assert_eq!(reader.read(&mut byte).unwrap(), 0, "{name}");
        });
    }
}

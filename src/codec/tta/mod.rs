mod decode;
mod encode;
mod predict;
mod rice;
mod samples;

use std::io::{self, Read, Write};

use super::pcm_detect::{PcmLayout, HEADER_LIMIT};
use super::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

pub(crate) use decode::TtaReader;

const SAMPLES: usize = 1 << 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtaOptions {
    pub level: u8,
    pub skip_header: bool,
    pub is_float: bool,
    pub num_chan: u8,
    pub word_size: u8,
    pub offset: u32,
    pub raw_data: u8,
}

impl Default for TtaOptions {
    fn default() -> Self {
        Self {
            level: 3,
            skip_header: false,
            is_float: false,
            num_chan: 0,
            word_size: 0,
            offset: 0,
            raw_data: 0,
        }
    }
}

impl TtaOptions {
    fn layout(&self) -> Option<PcmLayout> {
        PcmLayout::specified(self.num_chan, self.word_size, self.is_float, self.offset)
    }
}

#[derive(Clone, Copy)]
struct Format {
    layout: PcmLayout,
    level: u8,
    raw: bool,
}

impl Format {
    fn supports(layout: PcmLayout) -> bool {
        layout.channels != 0
            && matches!(
                (layout.is_float, layout.width()),
                (false, 1..=3) | (true, 4)
            )
    }

    fn planes(self) -> usize {
        self.layout.channels as usize * if self.layout.is_float { 2 } else { 1 }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub struct TtaCodec(TtaOptions);

impl TtaCodec {
    pub fn new(options: TtaOptions) -> Self {
        Self(options)
    }

    pub fn options(&self) -> TtaOptions {
        self.0
    }
}

fn codec_error(error: io::Error) -> ArcError {
    ArcError::Codec {
        codec: "tta",
        message: error.to_string(),
    }
}

impl Codec for TtaCodec {
    fn name(&self) -> &'static str {
        "tta"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        encode::stream(input, output, &self.0).map_err(codec_error)
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        decode_stream(input, output).map_err(codec_error)
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let max_frame = (SAMPLES * 255 * 4).next_power_of_two() as u64;
        if direction == Direction::Decompress {
            return MemoryUsage {
                read_bytes: max_frame,
                write_bytes: 8192,
                working_bytes: 2 * max_frame + 8192,
            };
        }
        let layout = self.0.layout();
        if self.0.level == 0 || layout.is_some_and(|l| !Format::supports(l)) {
            return MemoryUsage {
                read_bytes: 8192,
                ..MemoryUsage::default()
            };
        }
        let prefix = layout.map_or(HEADER_LIMIT as u64, |l| u64::from(l.offset.max(1)));
        let frame = layout.map_or(max_frame, |l| {
            (SAMPLES * l.stride()).next_power_of_two() as u64
        });
        MemoryUsage {
            read_bytes: prefix.next_power_of_two() + frame,
            write_bytes: if self.0.raw_data == 1 { 8192 } else { frame },
            working_bytes: (SAMPLES * 4) as u64,
        }
    }
}

pub fn compress_tta_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &TtaOptions,
) -> anyhow::Result<()> {
    encode::stream(input, output, opts)?;
    Ok(())
}

fn decode_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> io::Result<CodecReport> {
    let mut source = input.take(u64::MAX);
    let bytes_out = io::copy(&mut TtaReader::new(&mut source), output)?;
    Ok(CodecReport {
        bytes_in: u64::MAX - source.limit(),
        bytes_out,
    })
}

pub fn decompress_tta_native_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> anyhow::Result<()> {
    decode_stream(input, output)?;
    Ok(())
}

pub fn decompress_tta_native(
    mut data: &[u8],
    expected_size: Option<usize>,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_size.unwrap_or(0).min(data.len()).min(32768));
    decompress_tta_native_stream(&mut data, &mut out)?;
    Ok(out)
}

#[cfg(test)]
#[path = "../../../tests/fixtures/tta/vectors.rs"]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_one_byte_at_a_time() {
        vectors::good_vectors(|name, packed, original| {
            let mut reader = TtaReader::new(vectors::Bytewise(packed));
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

    #[test]
    fn oversized_stored_frames_are_streamed_up_to_sample_limit() {
        let mut header = vec![3, 0, 255, 16, 0, 0, 0, 0];
        header.extend_from_slice(&70_000_000u32.to_le_bytes());
        header.extend_from_slice(&[0; 4]);
        let mut reader = TtaReader::new(header.as_slice().chain(io::repeat(42)));
        let mut chunk = [0; 4096];
        reader.read_exact(&mut chunk).unwrap();
        assert_eq!(chunk, [42; 4096]);
        assert_eq!(
            io::copy(&mut reader.take(70_000_000 - 4096), &mut io::sink()).unwrap(),
            70_000_000 - 4096
        );
    }
}

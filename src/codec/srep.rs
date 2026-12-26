use std::io::{self, Cursor, Read, Seek, Write};

use super::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::Result;
use crate::srep::{
    self,
    spool::{Spool, LIMIT},
    SrepConfig,
};

#[derive(Clone, Debug, Default)]
pub struct SrepCodec {
    config: SrepConfig,
}

impl SrepCodec {
    pub fn new(config: SrepConfig) -> Self {
        Self { config }
    }

    pub fn options(&self) -> &SrepConfig {
        &self.config
    }
}

fn stage(input: &mut dyn Read) -> Result<(Spool, u64)> {
    let mut spool = Spool::new();
    let len = io::copy(input, &mut spool)?;
    spool.rewind()?;
    Ok((spool, len))
}

impl Codec for SrepCodec {
    fn name(&self) -> &'static str {
        "srep"
    }

    fn compress(
        &mut self,
        input: &mut dyn Read,
        mut output: &mut dyn Write,
    ) -> Result<CodecReport> {
        let (source, bytes_in) = stage(input)?;
        let mut coded = Spool::new();
        let report = srep::compress(source, &mut coded, self.config.clone())?;
        let bytes_out = coded.copy_to(&mut output)?;
        debug_assert_eq!(bytes_out, report.bytes_out);
        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn decompress(
        &mut self,
        input: &mut dyn Read,
        mut output: &mut dyn Write,
    ) -> Result<CodecReport> {
        let (source, bytes_in) = stage(input)?;
        let mut decoded = Spool::new();
        srep::decompress(source, &mut decoded)?;
        let bytes_out = decoded.copy_to(&mut output)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let working_bytes = match direction {
            Direction::Compress => self.config.encoder_memory(),
            Direction::Decompress => (self.config.block_size as u64)
                .max(8 << 20)
                .saturating_mul(6)
                .saturating_add(LIMIT),
        };
        MemoryUsage {
            read_bytes: LIMIT,
            write_bytes: LIMIT,
            working_bytes,
        }
    }
}

pub(crate) fn decode_freearc(input: &[u8], mut output: impl Write) -> Result<CodecReport> {
    let bytes_out = match input {
        [0, data @ ..] => {
            output.write_all(data)?;
            data.len() as u64
        }
        _ => {
            let body = input.strip_prefix(&[1]).unwrap_or(input);
            let mut decoded = Spool::new();
            srep::decompress(Cursor::new(body), &mut decoded)?;
            decoded.copy_to(&mut output)?
        }
    };
    Ok(CodecReport {
        bytes_in: input.len() as u64,
        bytes_out,
    })
}

pub(crate) fn write_freearc(plain: &[u8], coded: &[u8], mut output: impl Write) -> Result<u64> {
    let smaller = !coded.is_empty() && coded.len() < plain.len();
    let data = if smaller { coded } else { plain };
    output.write_all(&[u8::from(smaller)])?;
    output.write_all(data)?;
    Ok(1 + data.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_method_prefix() {
        let raw = include_bytes!("../../tests/fixtures/srep/arcexe/aligned.srep.raw");
        let plain = include_bytes!("../../tests/fixtures/srep/aligned.in");
        let mut prefixed = Vec::new();
        assert_eq!(
            write_freearc(plain, &raw[1..], &mut prefixed).unwrap(),
            raw.len() as u64
        );
        assert_eq!(prefixed, raw.as_slice());
        for stream in [raw.as_slice(), &raw[1..]] {
            let mut data = Vec::new();
            let report = decode_freearc(stream, &mut data).unwrap();
            assert_eq!(data, plain.as_slice());
            assert_eq!(report.bytes_in, stream.len() as u64);
            assert_eq!(report.bytes_out, plain.len() as u64);
        }
        for plain in [b"".as_slice(), b"test", b"\x17\x18"] {
            let mut stored = Vec::new();
            write_freearc(plain, plain, &mut stored).unwrap();
            assert_eq!(stored[0], 0);
            let mut out = Vec::new();
            decode_freearc(&stored, &mut out).unwrap();
            assert_eq!(out, plain);
        }
        assert!(decode_freearc(&[1], io::sink()).is_err());
        assert!(decode_freearc(&[], io::sink()).is_err());
        let mut stored = Vec::new();
        write_freearc(b"plain", &[], &mut stored).unwrap();
        assert_eq!(stored, b"\0plain");
    }

    #[test]
    #[ignore]
    fn all_prefixed_vectors() {
        let path = std::path::PathBuf::from(std::env::var_os("ARCMAX_SREP_VECTORS").unwrap());
        let mut count = 0;
        for item in std::fs::read_dir(path.join("arcexe")).unwrap() {
            let file = item.unwrap().path();
            if file.extension().unwrap() != "raw" {
                continue;
            }
            let name = file
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .split('.')
                .next()
                .unwrap();
            let mut data = Vec::new();
            decode_freearc(&std::fs::read(&file).unwrap(), &mut data).unwrap();
            assert_eq!(
                data,
                std::fs::read(path.join(format!("{name}.in"))).unwrap()
            );
            count += 1;
        }
        assert_ne!(count, 0);
    }
}

use std::io::{Read, Write};

use crate::codec::tornado::decode;
use crate::codec::tornado::encode;
use crate::codec::tornado::options::TornadoOptions;
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::Result;

/// Native Rust Tornado codec.
///
/// All three parsers (Greedy, Lazy, Optimal) and all five entropy coders
/// (Store, Byte, Bit, Huffman, Arithmetic) are implemented natively.
/// Decompression handles the full Tornado wire format including REPCHAR,
/// repdist codes, and numeric-table preprocessing commands.
pub struct TornadoCodec {
    options: TornadoOptions,
}

impl TornadoCodec {
    pub fn new(options: TornadoOptions) -> Self {
        Self { options }
    }
}

impl Codec for TornadoCodec {
    fn name(&self) -> &'static str {
        "tornado"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let bytes_out = encode::compress(input, output, &self.options)?;
        Ok(CodecReport {
            bytes_in: 0,
            bytes_out,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut input_ref = input;
        let mut output_ref = output;
        decode::decompress(&mut input_ref, &mut output_ref)?;
        Ok(CodecReport {
            bytes_in: 0,
            bytes_out: 0,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: self.options.buffer_size as u64 * 2,
            ..MemoryUsage::default()
        }
    }
}

#[cfg(test)]
mod roundtrip_tests {
    use crate::codec::tornado::{decode, encode, TornadoOptions};
    use std::io::Cursor;

    fn roundtrip(input: &[u8], opts: &TornadoOptions) {
        let level = opts.level.unwrap_or(0);
        let mut encoded = Vec::new();
        encode::compress(&mut Cursor::new(input), &mut encoded, opts)
            .unwrap_or_else(|e| panic!("encode failed at level {level}: {e}"));
        let mut decoded = Vec::new();
        decode::decompress(&mut Cursor::new(&encoded), &mut decoded)
            .unwrap_or_else(|e| panic!("decode failed at level {level}: {e}"));
        assert_eq!(decoded, input, "roundtrip mismatch at level {level}");
    }

    fn corpus() -> Vec<u8> {
        let mut data = Vec::new();
        for i in 0..512u32 {
            data.extend_from_slice(b"tornado roundtrip verification block ");
            data.extend_from_slice(&(i % 17).to_le_bytes());
            data.extend_from_slice(b" abcdefghijklmnopqrstuvwxyz abcdefghijklmnopqrstuvwxyz ");
            if i % 5 == 0 {
                data.extend_from_slice(b"repeat-distance-repeat-distance-repeat-distance");
            }
        }
        data
    }

    #[test]
    fn all_levels_roundtrip() {
        let input = corpus();
        // Levels 1-12 are safe with the hash_size-in-bytes fix applied to
        // CachingMatchFinder and CycledCachingMatchFinder.  Levels 13-16 use
        // very large windows (512 MB+) and are left to the benchmark suite.
        for level in 1u8..=12 {
            let opts = TornadoOptions::preset(level).unwrap();
            roundtrip(&input, &opts);
        }
    }

    #[test]
    fn repchar_corpus_roundtrip() {
        // Data with many runs where the same byte repeats at a recent distance,
        // exercising the REPCHAR path in the Huffman and arithmetic encoders.
        let mut data = Vec::new();
        for _ in 0..64 {
            data.extend_from_slice(b"aaaaaaaaaaaaaaaaaaaaaa");
            data.extend_from_slice(b"bbbbbbbbbbbbbbbbbbbbbb");
            data.extend_from_slice(b"abababababababababab");
            data.extend_from_slice(b"xyzxyzxyzxyzxyzxyz");
        }
        for level in [3u8, 4, 5] {
            let opts = TornadoOptions::preset(level).unwrap();
            roundtrip(&data, &opts);
        }
    }
}

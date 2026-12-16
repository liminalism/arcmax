use std::io::{Read, Write};

use ppmd_rust::{Ppmd7Decoder, Ppmd7Encoder, Ppmd8Decoder, Ppmd8Encoder, RestoreMethod};

use crate::codec::framing;
use crate::codec::ppmd::g::{PpmdGDecoder, PpmdGEncoder};
use crate::codec::ppmd::h::{PpmdHDecoder, PpmdHEncoder};
use crate::codec::ppmd::i::{PpmdIDecoder, PpmdIEncoder};
use crate::codec::ppmd::j::{PpmdJDecoder, PpmdJEncoder};
use crate::codec::ppmd::rar3::{Rar3PpmdDecoder, Rar3PpmdEncoder};
use crate::codec::ppmd::{
    pack_zip_method98_header, unpack_zip_method98_header, PpmdOptions, PpmdRestoreMethod,
    PpmdVariant,
};
use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

/// PPMd codec supporting all pure-Rust variants:
/// - `I`: FreeArc PPMd Variant I rev. 1 (orders `2..=128`, `r0`/`r1`/`r2`)
/// - `H`: Shkarin PPMdH / 7z PPMd7a with Subbotin carryless range coder (orders `2..=64`)
/// - `Seven`: 7-Zip PPMd7 (orders `2..=64`, 7-Zip carry range coder)
/// - `Eight`: ZIP method 98 / PPMd8 (orders `2..=16`, `r0`/`r1`)
/// - `J`: Shkarin PPMd Variant J rev. 1 (orders `2..=128`, `r0`/`r1`/`r2`)
/// - `Rar3`: RAR3 PPMd Variant H-derived model (orders `2..=64`)
/// - `G`: Shkarin PPMd Variant G (orders `2..=128`, `r0`/`r1`)
///
/// Uses size-prepend framing: 8-byte LE uncompressed-size header precedes the
/// entropy-coded stream so the decoder knows how much to read.
pub struct PpmdCodec {
    options: PpmdOptions,
}

impl PpmdCodec {
    pub fn new(options: PpmdOptions) -> Self {
        Self { options }
    }

    /// Pack `PpmdOptions` into the 2-byte little-endian ZIP method 98 header.
    pub fn pack_zip_method98_header(options: &PpmdOptions) -> Result<[u8; 2]> {
        pack_zip_method98_header(options)
    }

    /// Unpack a 2-byte little-endian ZIP method 98 header into `PpmdOptions`.
    pub fn unpack_zip_method98_header(bytes: [u8; 2]) -> Result<PpmdOptions> {
        unpack_zip_method98_header(bytes)
    }
}

fn to_ppmd8_restore(method: PpmdRestoreMethod) -> Result<RestoreMethod> {
    match method {
        PpmdRestoreMethod::Restart => Ok(RestoreMethod::Restart),
        PpmdRestoreMethod::CutOff => Ok(RestoreMethod::CutOff),
        PpmdRestoreMethod::Freeze => Err(ArcError::InvalidMethod(
            "PPMd8 does not support Freeze (r2) restoration method".to_string(),
        )),
    }
}

struct CountingWriter<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    written: u64,
}

impl<'a, W: Write + ?Sized> CountingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self { inner, written: 0 }
    }
}

impl<W: Write + ?Sized> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct CountingReader<'a, R: Read + ?Sized> {
    inner: &'a mut R,
    read: u64,
}

impl<'a, R: Read + ?Sized> CountingReader<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self { inner, read: 0 }
    }
}

impl<R: Read + ?Sized> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

fn decode_exact_chunked<D: Read>(
    decoder: &mut D,
    expected_len: usize,
    output: &mut dyn Write,
) -> Result<()> {
    let mut remaining = expected_len;
    let mut buf = [0u8; 64 * 1024];
    while remaining != 0 {
        let n = remaining.min(buf.len());
        decoder
            .read_exact(&mut buf[..n])
            .map_err(|e| ArcError::Codec {
                codec: "ppmd",
                message: format!("decode failed: {e}"),
            })?;
        output.write_all(&buf[..n])?;
        remaining -= n;
    }
    Ok(())
}

impl Codec for PpmdCodec {
    fn name(&self) -> &'static str {
        "ppmd"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.options.validate()?;

        let mut compressed = Vec::new();
        let (bytes_in, bytes_written) = match self.options.variant {
            PpmdVariant::I => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = PpmdIEncoder::new(&mut counted, self.options)?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish().map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::H => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = PpmdHEncoder::new(&mut counted, self.options)?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(false).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::Seven => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = Ppmd7Encoder::new(
                    &mut counted,
                    self.options.order as u32,
                    self.options.memory_size as u32,
                )
                .map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("encoder init failed: {e:?}"),
                })?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(false).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::Eight => {
                let restore = to_ppmd8_restore(self.options.restore_method)?;
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = Ppmd8Encoder::new(
                    &mut counted,
                    self.options.order as u32,
                    self.options.memory_size as u32,
                    restore,
                )
                .map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("encoder init failed: {e:?}"),
                })?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(false).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::J => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = PpmdJEncoder::new(&mut counted, self.options)?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(true).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::Rar3 => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = Rar3PpmdEncoder::new(&mut counted, self.options)?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(true).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
            PpmdVariant::G => {
                let mut counted = CountingWriter::new(&mut compressed);
                let mut encoder = PpmdGEncoder::new(&mut counted, self.options)?;
                let bytes_in =
                    std::io::copy(input, &mut encoder).map_err(|e| ArcError::Codec {
                        codec: "ppmd",
                        message: format!("encode failed: {e}"),
                    })?;
                encoder.finish(true).map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("finish failed: {e}"),
                })?;
                (bytes_in, counted.written)
            }
        };

        framing::write_size_header(bytes_in as usize, output)?;
        output.write_all(&compressed)?;
        Ok(CodecReport {
            bytes_in,
            bytes_out: framing::SIZE_HEADER_LEN as u64 + bytes_written,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        self.options.validate()?;
        let expected_len = framing::read_size_header(input)?;
        let mut counted = CountingReader::new(input);

        match self.options.variant {
            PpmdVariant::I => {
                let mut decoder = PpmdIDecoder::new(&mut counted, self.options)?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::H => {
                let mut decoder = PpmdHDecoder::new(&mut counted, self.options)?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::Seven => {
                let mut decoder = Ppmd7Decoder::new(
                    &mut counted,
                    self.options.order as u32,
                    self.options.memory_size as u32,
                )
                .map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("decoder init failed: {e:?}"),
                })?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::Eight => {
                let restore = to_ppmd8_restore(self.options.restore_method)?;
                let mut decoder = Ppmd8Decoder::new(
                    &mut counted,
                    self.options.order as u32,
                    self.options.memory_size as u32,
                    restore,
                )
                .map_err(|e| ArcError::Codec {
                    codec: "ppmd",
                    message: format!("decoder init failed: {e:?}"),
                })?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::J => {
                let mut decoder = PpmdJDecoder::new(&mut counted, self.options)?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::Rar3 => {
                let mut decoder = Rar3PpmdDecoder::new(&mut counted, self.options)?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
            PpmdVariant::G => {
                let mut decoder = PpmdGDecoder::new(&mut counted, self.options)?;
                decode_exact_chunked(&mut decoder, expected_len, output)?;
            }
        }

        Ok(CodecReport {
            bytes_in: framing::SIZE_HEADER_LEN as u64 + counted.read,
            bytes_out: expected_len as u64,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: self.options.memory_size as u64,
            ..MemoryUsage::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn codec_roundtrip(input: &[u8], options: PpmdOptions) {
        let mut codec = PpmdCodec::new(options);
        let mut compressed = Vec::new();
        let rep_c = codec
            .compress(&mut Cursor::new(input), &mut compressed)
            .unwrap();
        assert_eq!(rep_c.bytes_in, input.len() as u64);

        let mut decompressed = Vec::new();
        let rep_d = codec
            .decompress(&mut Cursor::new(&compressed), &mut decompressed)
            .unwrap();
        assert_eq!(rep_d.bytes_out, input.len() as u64);
        assert_eq!(decompressed, input);
    }

    #[test]
    fn ppmd_i_orders_and_restore_modes_roundtrip() {
        let sample = b"The quick brown fox jumps over the lazy dog. PPMd Variant I rev.1 test! "
            .repeat(128);
        for order in [2u8, 6, 16, 32, 64, 128] {
            for restore_method in [
                PpmdRestoreMethod::Restart,
                PpmdRestoreMethod::CutOff,
                PpmdRestoreMethod::Freeze,
            ] {
                let opts = PpmdOptions {
                    order,
                    memory_size: 256 * 1024,
                    variant: PpmdVariant::I,
                    restore_method,
                };
                codec_roundtrip(&sample, opts);
            }
        }
    }

    #[test]
    fn ppmd_i_memory_exhaustion_r0_r1_r2() {
        // Use small 4 KiB sub-allocator with diverse data to exercise r0/r1/r2 restoration.
        let mut data = Vec::with_capacity(16 * 1024);
        for i in 0..16384u32 {
            data.push(((i.wrapping_mul(2654435761) >> 16) ^ i) as u8);
        }
        for restore_method in [
            PpmdRestoreMethod::Restart,
            PpmdRestoreMethod::CutOff,
            PpmdRestoreMethod::Freeze,
        ] {
            let opts = PpmdOptions {
                order: 8,
                memory_size: 4096,
                variant: PpmdVariant::I,
                restore_method,
            };
            codec_roundtrip(&data, opts);
        }
    }

    #[test]
    fn ppmd_i_empty_and_single_byte() {
        let opts = PpmdOptions::default();
        codec_roundtrip(b"", opts);
        codec_roundtrip(b"A", opts);
    }

    #[test]
    fn ppmd_seven_high_orders() {
        let sample = b"PPMd7 7-Zip variant high-order verification payload. ".repeat(120);
        for order in [2u8, 6, 16, 32, 64] {
            codec_roundtrip(&sample, PpmdOptions::new(order, 1 << 20, PpmdVariant::Seven));
        }
    }

    #[test]
    fn ppmd_h_high_orders() {
        let sample = b"PPMdH carryless range coder verification payload. ".repeat(120);
        for order in [2u8, 6, 16, 32, 64] {
            codec_roundtrip(&sample, PpmdOptions::new(order, 1 << 20, PpmdVariant::H));
        }
    }

    #[test]
    fn ppmd_eight_and_zip_method98_header() {
        let sample = b"ZIP method 98 PPMd8 test payload with repeated tokens. ".repeat(100);
        for restore_method in [PpmdRestoreMethod::Restart, PpmdRestoreMethod::CutOff] {
            let opts = PpmdOptions {
                order: 8,
                memory_size: 4 * 1024 * 1024,
                variant: PpmdVariant::Eight,
                restore_method,
            };
            let hdr = PpmdCodec::pack_zip_method98_header(&opts).unwrap();
            let unpacked = PpmdCodec::unpack_zip_method98_header(hdr).unwrap();
            assert_eq!(unpacked, opts);
            codec_roundtrip(&sample, unpacked);
        }
        // Order 17 or Freeze must fail validation / ZIP header packing.
        assert!(PpmdOptions::new(17, 4 * 1024 * 1024, PpmdVariant::Eight)
            .validate()
            .is_err());
        assert!(PpmdCodec::pack_zip_method98_header(&PpmdOptions {
            order: 8,
            memory_size: 4 * 1024 * 1024,
            variant: PpmdVariant::Eight,
            restore_method: PpmdRestoreMethod::Freeze,
        })
        .is_err());
    }

    #[test]
    fn ppmd_j_orders_and_restore_modes() {
        let sample = b"PPMd Variant J rev.1 full order range test payload! ".repeat(120);
        for order in [2u8, 6, 16, 32, 64, 128] {
            for restore_method in [
                PpmdRestoreMethod::Restart,
                PpmdRestoreMethod::CutOff,
                PpmdRestoreMethod::Freeze,
            ] {
                let opts = PpmdOptions {
                    order,
                    memory_size: 256 * 1024,
                    variant: PpmdVariant::J,
                    restore_method,
                };
                codec_roundtrip(&sample, opts);
            }
        }
    }

    #[test]
    fn ppmd_g_orders_and_restore_modes() {
        let sample = b"PPMd Variant G order range and cutoff test payload! ".repeat(120);
        for order in [2u8, 6, 16, 32, 64, 128] {
            for restore_method in [PpmdRestoreMethod::Restart, PpmdRestoreMethod::CutOff] {
                let opts = PpmdOptions {
                    order,
                    memory_size: 256 * 1024,
                    variant: PpmdVariant::G,
                    restore_method,
                };
                codec_roundtrip(&sample, opts);
            }
        }
        assert!(PpmdOptions {
            order: 6,
            memory_size: 256 * 1024,
            variant: PpmdVariant::G,
            restore_method: PpmdRestoreMethod::Freeze,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn ppmd_rar3_orders() {
        let sample = b"RAR3 PPMd Variant H-derived model roundtrip payload! ".repeat(120);
        for order in [2u8, 6, 16, 32, 64] {
            codec_roundtrip(
                &sample,
                PpmdOptions::new(order, 256 * 1024, PpmdVariant::Rar3),
            );
        }
    }

    #[test]
    fn freearc_ppmd_i_stream_and_arc_exe_parity() {
        use crate::formats::freearc::ppmd_i::{compress_ppmd_i_stream, decompress_ppmd_i_stream};

        let sample =
            b"FreeArc 0.67 PPMd Variant I.1 golden stream parity verification!\n".repeat(80);
        for (order, mr) in [(6u8, 0u8), (6, 1), (6, 2), (16, 0), (32, 1), (128, 2)] {
            let mut compressed = Vec::new();
            compress_ppmd_i_stream(
                &mut Cursor::new(&sample),
                &mut compressed,
                order,
                1024 * 1024,
                mr,
            )
            .unwrap();
            let mut decoded = Vec::new();
            decompress_ppmd_i_stream(
                &mut Cursor::new(&compressed),
                &mut decoded,
                order,
                1024 * 1024,
                mr,
            )
            .unwrap();
            assert_eq!(decoded, sample);
        }

        // If official FreeArc Arc.exe is present in repo, verify bit-exact golden stream parity!
        let arc_exe = std::path::Path::new("D:\\projects\\arcmax\\FreeArc\\bin\\Arc.exe");
        if arc_exe.exists() {
            let tmp_dir = std::env::temp_dir().join(format!(
                "arcmax_ppmd_i_parity_{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();
            let in_path = tmp_dir.join("sample.bin");
            std::fs::write(&in_path, &sample).unwrap();

            for (order, mr) in [(6u8, 0u8), (6, 1), (6, 2), (10, 0), (32, 0)] {
                let arc_path = tmp_dir.join(format!("test_o{order}_r{mr}.arc"));
                let method = format!("-mppmd:o{order}:1m:r{mr}");
                let status = std::process::Command::new(arc_exe)
                    .args(["a", "-y", &method])
                    .arg(&arc_path)
                    .arg(&in_path)
                    .output()
                    .unwrap();
                assert!(
                    status.status.success(),
                    "Arc.exe failed: {}",
                    String::from_utf8_lossy(&status.stderr)
                );

                // Extract raw PPMd I.1 compressed block from the Arc archive (starts at offset 31
                // right after the 8-byte Header block + 23-byte Header descriptor) and verify
                // bit-exact parity with compress_ppmd_i_stream + FreeArcReader extraction!
                let arc_bytes = std::fs::read(&arc_path).unwrap();
                let mut rust_compressed = Vec::new();
                compress_ppmd_i_stream(
                    &mut Cursor::new(&sample),
                    &mut rust_compressed,
                    order,
                    1024 * 1024,
                    mr,
                )
                .unwrap();
                assert!(
                    arc_bytes.len() >= 31 + rust_compressed.len(),
                    "Arc.exe archive unexpectedly short"
                );
                let raw_arc_ppmd_stream = &arc_bytes[31..31 + rust_compressed.len()];
                assert_eq!(
                    rust_compressed, raw_arc_ppmd_stream,
                    "bit-exact mismatch with Arc.exe for order={order} r{mr}"
                );

                let mut rust_decoded = Vec::new();
                decompress_ppmd_i_stream(
                    &mut Cursor::new(raw_arc_ppmd_stream),
                    &mut rust_decoded,
                    order,
                    1024 * 1024,
                    mr,
                )
                .unwrap();
                assert_eq!(rust_decoded, sample);

                // Also verify FreeArcReader reads and extracts the Arc.exe archive cleanly.
                let file = std::fs::File::open(&arc_path).unwrap();
                let reader =
                    crate::formats::freearc::reader::FreeArcReader::new(file, None).unwrap();
                let extracted = reader.extract_file(0).unwrap();
                assert_eq!(extracted, sample);
            }

            // Stress bit-exact parity with Arc.exe under memory exhaustion (r0/r1/r2)
            let mut diverse = Vec::with_capacity(96 * 1024);
            for i in 0..(96 * 1024u32) {
                diverse.push(((i.wrapping_mul(2654435761) >> 16) ^ (i >> 3)) as u8);
            }
            let diverse_path = tmp_dir.join("diverse.bin");
            std::fs::write(&diverse_path, &diverse).unwrap();
            for mr in [0u8, 1, 2] {
                let arc_path = tmp_dir.join(format!("diverse_r{mr}.arc"));
                let method = format!("-mppmd:o8:64k:r{mr}");
                let status = std::process::Command::new(arc_exe)
                    .args(["a", "-y", &method])
                    .arg(&arc_path)
                    .arg(&diverse_path)
                    .output()
                    .unwrap();
                assert!(status.status.success());

                let arc_bytes = std::fs::read(&arc_path).unwrap();
                let mut rust_compressed = Vec::new();
                compress_ppmd_i_stream(
                    &mut Cursor::new(&diverse),
                    &mut rust_compressed,
                    8,
                    64 * 1024,
                    mr,
                )
                .unwrap();
                let raw_arc_ppmd_stream = &arc_bytes[31..31 + rust_compressed.len()];
                assert_eq!(
                    rust_compressed, raw_arc_ppmd_stream,
                    "bit-exact mismatch with Arc.exe under memory exhaustion r{mr}"
                );

                let file = std::fs::File::open(&arc_path).unwrap();
                let reader =
                    crate::formats::freearc::reader::FreeArcReader::new(file, None).unwrap();
                assert_eq!(reader.extract_file(0).unwrap(), diverse);
            }

            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }
}

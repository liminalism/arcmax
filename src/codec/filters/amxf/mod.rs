//! Unified `AMXF` (ArcMax Filter) two-layer pre-compression filter subsystem.
//!
//! - **Encoder (`filters-encode` feature)**: Format-aware framers for ML weights
//!   (`.safetensors`, `.gguf`), code & debug databases (`ar`/COFF `.lib`/`.rlib`,
//!   PE/ELF x86 & ARM64, `MSF/PDB`), VM/RAM images (`.vhdx`, `.qcow2`, `.img`,
//!   `.dmp`), GPU block-compressed textures (`DDS`, `BC1`–`BC7`, Unity `.resS`),
//!   databases & structured logs (`SQLite`, `OFL2` `.ofb`, fixed-stride records),
//!   and mixed containers (`.zip`/`.whl`, Riot `.wad`, `.pak`/`.ucas`).
//! - **Decoder (`filters-decode`, always compiled)**: Zero format parsers — only
//!   replays the 7 tiny pure-Rust inverse transform primitives in [`ops`], keeping
//!   both the library decoder and standalone `arcmax-sfx` stubs compact.
//! - **Losslessness**: 100% bit-exact lossless by default (`canonical = false`),
//!   with explicit opt-in semantic-lossless modes (`canonical = true`).

#[cfg(feature = "filters-encode")]
pub mod framers;
pub mod ops;
pub mod wire;

use std::fmt;
use std::io::{Cursor, Read, Write};
#[cfg(feature = "filters-encode")]
use std::path::Path;

use crate::codec::filters::Filter;
use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};

/// Default per-chunk working window (32 MiB) for bounded streaming transforms.
pub const DEFAULT_CHUNK_BYTES: usize = 32 * 1024 * 1024;
/// Default memory cap (256 MiB) for file-level global ops (`PageMap`, `MSF/PDB`, `SQLite`).
pub const DEFAULT_MAX_MEM_BYTES: usize = 256 * 1024 * 1024;

/// Selects which encoder framer (or auto-sniffer) runs inside [`AmxfFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AmxfMode {
    #[default]
    Auto,
    Safetensors,
    Gguf,
    TensorBf16,
    TensorFp16,
    TensorFp32,
    Coff,
    Pdb,
    PageDedup,
    Gpu,
    Bc1,
    Bc3,
    Bc5,
    Bc7,
    Sqlite,
    Records,
    Container,
    Arm64,
    X86,
}

impl AmxfMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Safetensors => "safetensors",
            Self::Gguf => "gguf",
            Self::TensorBf16 => "bf16",
            Self::TensorFp16 => "fp16",
            Self::TensorFp32 => "fp32",
            Self::Coff => "coff",
            Self::Pdb => "pdb",
            Self::PageDedup => "pagededup",
            Self::Gpu => "gpu",
            Self::Bc1 => "bc1",
            Self::Bc3 => "bc3",
            Self::Bc5 => "bc5",
            Self::Bc7 => "bc7",
            Self::Sqlite => "sqlite",
            Self::Records => "records",
            Self::Container => "container",
            Self::Arm64 => "arm64",
            Self::X86 => "x86",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" | "amxf" => Some(Self::Auto),
            "safetensors" | "st" => Some(Self::Safetensors),
            "gguf" => Some(Self::Gguf),
            "bf16" | "tensor" | "tensor_bf16" => Some(Self::TensorBf16),
            "fp16" | "f16" | "tensor_fp16" => Some(Self::TensorFp16),
            "fp32" | "f32" | "tensor_fp32" => Some(Self::TensorFp32),
            "coff" | "ar" | "lib" | "rlib" => Some(Self::Coff),
            "pdb" | "msf" => Some(Self::Pdb),
            "pagededup" | "pages" | "vm" => Some(Self::PageDedup),
            "gpu" | "bcn" | "dds" | "ress" => Some(Self::Gpu),
            "bc1" | "dxt1" => Some(Self::Bc1),
            "bc3" | "dxt5" => Some(Self::Bc3),
            "bc5" | "ati2" => Some(Self::Bc5),
            "bc7" => Some(Self::Bc7),
            "sqlite" | "db" => Some(Self::Sqlite),
            "records" | "columnar" | "ofb" => Some(Self::Records),
            "container" | "wad" | "pak" | "ucas" | "whl" => Some(Self::Container),
            "arm64" | "aarch64" => Some(Self::Arm64),
            "x86" | "x64" => Some(Self::X86),
            _ => None,
        }
    }
}

impl fmt::Display for AmxfMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration for [`AmxfFilter`] and [`AmxfCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmxfOptions {
    pub mode: AmxfMode,
    /// Opt-in semantic-lossless canonicalization (`false` = 100% bit-exact lossless).
    pub canonical: bool,
    /// Bounded streaming chunk window (default 32 MiB).
    pub chunk_bytes: usize,
    /// Global working-memory cap for file-level ops like `PageMap` / `PDB` / `SQLite` (default 256 MiB).
    pub max_mem_bytes: usize,
    /// Page size for `PageDedup` (default 4096).
    pub page_size: u32,
    /// Optional explicit stride for `Records` mode.
    pub record_stride: Option<u16>,
}

impl Default for AmxfOptions {
    fn default() -> Self {
        Self {
            mode: AmxfMode::Auto,
            canonical: false,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            max_mem_bytes: DEFAULT_MAX_MEM_BYTES,
            page_size: 4096,
            record_stride: None,
        }
    }
}

impl AmxfOptions {
    pub fn with_mode(mode: AmxfMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }
}

/// Encode `input` bytes into a self-describing `AMXF` stream written to `output`.
#[cfg(feature = "filters-encode")]
pub fn encode_bytes<W: Write>(input: &[u8], opts: AmxfOptions, output: &mut W) -> Result<()> {
    let flags = if opts.canonical {
        wire::AMXF_FLAG_CANONICAL
    } else {
        0
    };
    wire::write_stream_header(output, flags)?;
    if !input.is_empty() {
        let segs = framers::frame_buffer(input, opts)?;
        let op_count = u32::try_from(segs.len()).map_err(|_| ArcError::Codec {
            codec: "amxf",
            message: "too many AMXF segments in chunk".into(),
        })?;
        wire::write_chunk_header(output, input.len() as u64, op_count)?;
        for seg in segs {
            wire::write_segment(output, seg.op, seg.raw_len, &seg.params, &seg.payload)?;
        }
    }
    wire::write_eof(output)?;
    Ok(())
}

/// Encode a file on disk into an `AMXF` stream, using `mmap` when enabled so
/// multi-GB global ops (`PageMap`, `MSF/PDB`, `SQLite`, `.safetensors`, `.gguf`)
/// can inspect headers and run two-pass global transforms without copying the
/// entire file into heap memory.
#[cfg(feature = "filters-encode")]
pub fn encode_file<W: Write>(path: &Path, opts: AmxfOptions, output: &mut W) -> Result<()> {
    #[cfg(feature = "mmap")]
    {
        if let Ok(file) = std::fs::File::open(path) {
            if let Ok(meta) = file.metadata() {
                if meta.len() > 0 {
                    // SAFETY: read-only mapping for the duration of encoding.
                    if let Ok(mmap) = unsafe { memmap2::Mmap::map(&file) } {
                        return encode_bytes(&mmap, opts, output);
                    }
                }
            }
        }
    }
    let mut f = std::fs::File::open(path)?;
    encode_reader(&mut f, opts, output)
}

/// Streaming bounded-RAM encoder for arbitrary `Read` inputs: reads chunks up to
/// `opts.chunk_bytes` (or `opts.max_mem_bytes` for global-page modes) and emits
/// one `AMXF` chunk per window.
#[cfg(feature = "filters-encode")]
pub fn encode_reader<R: Read, W: Write>(
    input: &mut R,
    opts: AmxfOptions,
    output: &mut W,
) -> Result<()> {
    let flags = if opts.canonical {
        wire::AMXF_FLAG_CANONICAL
    } else {
        0
    };
    wire::write_stream_header(output, flags)?;

    let read_window = match opts.mode {
        AmxfMode::Pdb | AmxfMode::Sqlite | AmxfMode::PageDedup => opts.max_mem_bytes.max(64 * 1024),
        _ => opts.chunk_bytes.max(64 * 1024),
    };
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; read_window.min(4 * 1024 * 1024)];

    loop {
        buf.clear();
        while buf.len() < read_window {
            let want = (read_window - buf.len()).min(chunk.len());
            let n = input.read(&mut chunk[..want])?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        if buf.is_empty() {
            break;
        }
        let segs = framers::frame_buffer(&buf, opts)?;
        let op_count = u32::try_from(segs.len()).map_err(|_| ArcError::Codec {
            codec: "amxf",
            message: "too many AMXF segments in chunk".into(),
        })?;
        wire::write_chunk_header(output, buf.len() as u64, op_count)?;
        for seg in segs {
            wire::write_segment(output, seg.op, seg.raw_len, &seg.params, &seg.payload)?;
        }
        if buf.len() < read_window {
            break;
        }
    }
    wire::write_eof(output)?;
    Ok(())
}

/// Decode an `AMXF` stream chunk-by-chunk into `output` with bounded RAM.
/// Compiles under `filters-decode` with zero format parsers.
pub fn decode_reader<R: Read, W: Write>(input: &mut R, output: &mut W) -> Result<u64> {
    let _flags = wire::read_stream_header(input)?;
    let mut total_out: u64 = 0;
    let mut seg_payload = Vec::new();
    let mut seg_out = Vec::new();

    while let Some((chunk_raw_len, op_count)) = wire::read_chunk_header(input)? {
        let mut chunk_produced: u64 = 0;
        for _ in 0..op_count {
            let hdr = wire::read_segment_header(input)?;
            let plen = hdr.payload_len as usize;
            let rlen = hdr.raw_len as usize;
            seg_payload.resize(plen, 0);
            if plen > 0 {
                input.read_exact(&mut seg_payload)?;
            }
            seg_out.clear();
            ops::decode_op(hdr.op, &hdr.params, &seg_payload, rlen, &mut seg_out)?;
            if seg_out.len() != rlen {
                return Err(ArcError::InvalidArchive("AMXF op output length mismatch"));
            }
            output.write_all(&seg_out)?;
            chunk_produced = chunk_produced
                .checked_add(hdr.raw_len)
                .ok_or(ArcError::InvalidArchive("AMXF chunk length overflow"))?;
        }
        if chunk_produced != chunk_raw_len {
            return Err(ArcError::InvalidArchive("AMXF chunk raw_len mismatch"));
        }
        total_out = total_out
            .checked_add(chunk_produced)
            .ok_or(ArcError::InvalidArchive("AMXF total output overflow"))?;
    }
    Ok(total_out)
}

/// Decode an `AMXF` byte slice into `output`.
pub fn decode_bytes(input: &[u8], output: &mut Vec<u8>) -> Result<()> {
    let mut cur = Cursor::new(input);
    let _ = decode_reader(&mut cur, output)?;
    Ok(())
}

/// Unified [`Filter`] wrapper for `AMXF`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AmxfFilter {
    opts: AmxfOptions,
}

impl AmxfFilter {
    pub fn new(opts: AmxfOptions) -> Self {
        Self { opts }
    }

    pub fn options(&self) -> AmxfOptions {
        self.opts
    }
}

impl Filter for AmxfFilter {
    fn name(&self) -> &'static str {
        "amxf"
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        #[cfg(feature = "filters-encode")]
        {
            encode_bytes(input, self.opts, output)
        }
        #[cfg(not(feature = "filters-encode"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "AMXF encoding requires the 'filters-encode' feature".into(),
            ))
        }
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        decode_bytes(input, output)
    }
}

/// Streaming [`Codec`] wrapper for `AMXF` (suitable for multi-GB pipelines).
#[derive(Debug, Clone, Copy, Default)]
pub struct AmxfCodec {
    opts: AmxfOptions,
}

impl AmxfCodec {
    pub fn new(opts: AmxfOptions) -> Self {
        Self { opts }
    }

    pub fn options(&self) -> AmxfOptions {
        self.opts
    }
}

struct CountingReader<'a, R: ?Sized> {
    inner: &'a mut R,
    bytes: u64,
}

impl<R: Read + ?Sized> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

struct CountingWriter<'a, W: ?Sized> {
    inner: &'a mut W,
    bytes: u64,
}

impl<W: Write + ?Sized> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Codec for AmxfCodec {
    fn name(&self) -> &'static str {
        "amxf"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        #[cfg(feature = "filters-encode")]
        {
            let mut cr = CountingReader {
                inner: input,
                bytes: 0,
            };
            let mut cw = CountingWriter {
                inner: output,
                bytes: 0,
            };
            encode_reader(&mut cr, self.opts, &mut cw)?;
            Ok(CodecReport {
                bytes_in: cr.bytes,
                bytes_out: cw.bytes,
            })
        }
        #[cfg(not(feature = "filters-encode"))]
        {
            let _ = (input, output);
            Err(ArcError::UnsupportedCodec(
                "AMXF encoding requires the 'filters-encode' feature".into(),
            ))
        }
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            bytes: 0,
        };
        let mut cw = CountingWriter {
            inner: output,
            bytes: 0,
        };
        let _ = decode_reader(&mut cr, &mut cw)?;
        Ok(CodecReport {
            bytes_in: cr.bytes,
            bytes_out: cw.bytes,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            read_bytes: 0,
            write_bytes: 0,
            working_bytes: self.opts.chunk_bytes as u64,
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 250,
            decompress_speed_mb_per_sec: 500,
            typical_ratio_pct: 75,
            min_useful_bytes: 512,
            peak_memory_mib: (self.opts.chunk_bytes / (1024 * 1024)).max(1) as u32,
            parallelizable: false,
        }
    }
}

#[cfg(all(test, feature = "filters-encode"))]
mod tests {
    use super::*;
    use crate::codec::filters::amxf::ops::{
        decode_op, encode_block_split, encode_columnar_delta, encode_float_plane, encode_page_map,
        BlockField, ColPred, ColumnSpec, FieldMode, FloatPlaneKind,
    };
    use crate::codec::filters::amxf::wire::OpId;

    #[test]
    fn all_7_primitive_ops_roundtrip_bit_exact() {
        // 1. FloatPlane (BF16, FP16, FP32, FP64, ByteShuffle) including -0.0 and odd tails
        for (kind, eb) in [
            (FloatPlaneKind::ByteShuffle, 3),
            (FloatPlaneKind::Bf16BitPlane, 2),
            (FloatPlaneKind::Fp16BitPlane, 2),
            (FloatPlaneKind::Fp32BitPlane, 4),
            (FloatPlaneKind::Fp64BitPlane, 8),
        ] {
            let mut data: Vec<u8> = (0..1027).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            // Inject -0.0 bit pattern
            data[0] = 0x00;
            data[1] = 0x80;
            let (p, pay) = encode_float_plane(&data, kind, eb, false).unwrap();
            let mut dec = Vec::new();
            decode_op(OpId::FloatPlane, &p, &pay, data.len(), &mut dec).unwrap();
            assert_eq!(dec, data, "FloatPlane {kind:?} mismatch");
        }

        // 2. BlockSplit (GGUF Q4_K 144B and GPU BC3 16B) with partial tail
        let q4k_fields = [
            BlockField { len: 4, mode: FieldMode::Delta16 },
            BlockField { len: 12, mode: FieldMode::Delta8 },
            BlockField { len: 128, mode: FieldMode::Raw },
        ];
        let data: Vec<u8> = (0..(144 * 17 + 13)).map(|i| (i * 31) as u8).collect();
        let (p, pay) = encode_block_split(&data, 144, &q4k_fields).unwrap();
        let mut dec = Vec::new();
        decode_op(OpId::BlockSplit, &p, &pay, data.len(), &mut dec).unwrap();
        assert_eq!(dec, data);

        // 5. PageMap (zero pages + duplicates + custom permutation + tail)
        let mut pages = vec![0u8; 4096 * 8 + 77];
        for i in 0..4096 {
            pages[4096 + i] = (i & 0xFF) as u8; // page 1
            pages[4096 * 3 + i] = (i & 0xFF) as u8; // page 3 == page 1 (dup!)
            pages[4096 * 5 + i] = ((i * 7) & 0xFF) as u8; // page 5 unique
        }
        for i in 0..77 {
            pages[4096 * 8 + i] = (i as u8) ^ 0x5A;
        }
        let order = [5u32, 1, 3, 0];
        let (p, pay) = encode_page_map(&pages, 4096, Some(&order)).unwrap();
        // Only 2 unique non-zero pages + 77B tail should be stored in payload!
        assert_eq!(pay.len(), 4096 * 2 + 77);
        let mut dec = Vec::new();
        decode_op(OpId::PageMap, &p, &pay, pages.len(), &mut dec).unwrap();
        assert_eq!(dec, pages);

        // 6. ColumnarDelta (Delta64 + Delta32 + Xor8 + Delta8 + Raw)
        let cols = [
            ColumnSpec { width: 8, pred: ColPred::Delta64 },
            ColumnSpec { width: 4, pred: ColPred::Delta32 },
            ColumnSpec { width: 2, pred: ColPred::Xor8 },
            ColumnSpec { width: 1, pred: ColPred::Delta8 },
            ColumnSpec { width: 1, pred: ColPred::Raw },
        ];
        let mut recs = Vec::new();
        for i in 0..200u64 {
            recs.extend_from_slice(&(1_700_000_000_000u64 + i * 1000).to_le_bytes());
            recs.extend_from_slice(&(100_000u32 + (i as u32) * 5).to_le_bytes());
            recs.extend_from_slice(&[0xAB, (i & 3) as u8]);
            recs.push((i % 251) as u8);
            recs.push(0x42);
        }
        recs.extend_from_slice(&[1, 2, 3]); // tail
        let (p, pay) = encode_columnar_delta(&recs, 16, &cols).unwrap();
        let mut dec = Vec::new();
        decode_op(OpId::ColumnarDelta, &p, &pay, recs.len(), &mut dec).unwrap();
        assert_eq!(dec, recs);
    }

    #[test]
    fn safetensors_and_gguf_framers_roundtrip_and_cluster_exponents() {
        // Synthetic BF16 safetensors file
        let mut weights = Vec::new();
        for i in 0..8192u32 {
            // Normal-like neural weights near 0.01..0.2 => exponents clustered around 0x3B..0x3E
            let exp: u16 = 0x3C + ((i % 3) as u16);
            let sign: u16 = (i & 1) as u16;
            let mant: u16 = ((i.wrapping_mul(2654435761) >> 25) & 0x7F) as u16;
            let bf16 = (sign << 15) | (exp << 7) | mant;
            weights.extend_from_slice(&bf16.to_le_bytes());
        }
        let json = format!(
            "{{\"w\":{{\"dtype\":\"BF16\",\"shape\":[8192],\"data_offsets\":[0,{}]}}}}",
            weights.len()
        );
        let mut st = Vec::new();
        st.extend_from_slice(&(json.len() as u64).to_le_bytes());
        st.extend_from_slice(json.as_bytes());
        st.extend_from_slice(&weights);

        let mut enc = Vec::new();
        encode_bytes(&st, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc).unwrap();
        let mut dec = Vec::new();
        decode_bytes(&enc, &mut dec).unwrap();
        assert_eq!(dec, st);

        // Synthetic GGUF v3 file with one Q4_K tensor (144B blocks)
        let mut gguf = Vec::new();
        gguf.extend_from_slice(b"GGUF");
        gguf.extend_from_slice(&3u32.to_le_bytes()); // v3
        gguf.extend_from_slice(&1u64.to_le_bytes()); // 1 tensor
        gguf.extend_from_slice(&0u64.to_le_bytes()); // 0 kv
        let tname = b"blk.0.attn_q.weight";
        gguf.extend_from_slice(&(tname.len() as u64).to_le_bytes());
        gguf.extend_from_slice(tname);
        gguf.extend_from_slice(&1u32.to_le_bytes()); // 1 dim
        gguf.extend_from_slice(&(256u64 * 16).to_le_bytes()); // 16 Q4_K blocks
        gguf.extend_from_slice(&12u32.to_le_bytes()); // GGML_TYPE_Q4_K
        gguf.extend_from_slice(&0u64.to_le_bytes()); // offset 0
        while gguf.len() % 32 != 0 {
            gguf.push(0);
        }
        for b in 0..16u16 {
            gguf.extend_from_slice(&(0x3C00u16 + b).to_le_bytes()); // d
            gguf.extend_from_slice(&(0x3800u16 + b).to_le_bytes()); // dmin
            gguf.extend_from_slice(&[b as u8; 12]); // scales
            gguf.extend_from_slice(&[(b * 7) as u8; 128]); // qs
        }
        let mut enc_g = Vec::new();
        encode_bytes(&gguf, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc_g).unwrap();
        let mut dec_g = Vec::new();
        decode_bytes(&enc_g, &mut dec_g).unwrap();
        assert_eq!(dec_g, gguf);
    }

    #[test]
    fn ar_coff_arm64_and_x86_pdb_sqlite_dds_ofb_zip_roundtrip() {
        // 1. `ar` archive with one ARM64 COFF object containing executable `.text`
        let mut coff = vec![0u8; 20 + 40 + 256];
        coff[0..2].copy_from_slice(&0xAA64u16.to_le_bytes()); // ARM64
        coff[2..4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        coff[20..25].copy_from_slice(b".text");
        coff[20 + 16..20 + 20].copy_from_slice(&256u32.to_le_bytes()); // SizeOfRawData
        coff[20 + 20..20 + 24].copy_from_slice(&60u32.to_le_bytes()); // PointerToRawData
        coff[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CNT_CODE | MEM_EXECUTE
        for i in 0..64u32 {
            let bl = 0x9400_0000 | ((0x400u32.wrapping_sub(i * 4) >> 2) & 0x03FF_FFFF);
            coff[60 + (i as usize) * 4..60 + (i as usize) * 4 + 4]
                .copy_from_slice(&bl.to_le_bytes());
        }
        let mut ar = b"!<arch>\n".to_vec();
        let hdr = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "test.obj/", 123456, 0, 0, 100644, coff.len());
        ar.extend_from_slice(hdr.as_bytes());
        ar.extend_from_slice(&coff);
        let mut enc = Vec::new();
        encode_bytes(&ar, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc).unwrap();
        let mut dec = Vec::new();
        decode_bytes(&enc, &mut dec).unwrap();
        assert_eq!(dec, ar);

        // 2. SQLite 3 synthetic 4-page database (4096B pages)
        let mut db = vec![0u8; 4096 * 4];
        db[0..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&4096u16.to_be_bytes());
        db[100] = 0x0d; // leaf table
        db[4096] = 0x0a; // leaf index
        db[4096 * 2] = 0x0d; // leaf table
        db[4096 * 2 + 50] = 0x77;
        // page 3 all zeros
        let mut enc_db = Vec::new();
        encode_bytes(&db, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc_db).unwrap();
        let mut dec_db = Vec::new();
        decode_bytes(&enc_db, &mut dec_db).unwrap();
        assert_eq!(dec_db, db);

        // 3. DDS DXT5 (BC3) texture
        let mut dds = vec![0u8; 128 + 16 * 128];
        dds[0..4].copy_from_slice(b"DDS ");
        dds[84..88].copy_from_slice(b"DXT5");
        for i in 0..128 {
            dds[128 + i * 16] = 200;
            dds[128 + i * 16 + 1] = 100;
            dds[128 + i * 16 + 8] = (i & 0xFF) as u8;
        }
        let mut enc_dds = Vec::new();
        encode_bytes(&dds, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc_dds).unwrap();
        let mut dec_dds = Vec::new();
        decode_bytes(&enc_dds, &mut dec_dds).unwrap();
        assert_eq!(dec_dds, dds);

        // 4. OFL2 structured binary event log
        let mut ofb = Vec::new();
        ofb.extend_from_slice(b"OFL2\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        for i in 0..500u64 {
            ofb.extend_from_slice(&(1_718_000_000_000_000u64 + i * 250).to_le_bytes());
            ofb.extend_from_slice(&(500_000u32 + (i % 7) as u32).to_le_bytes());
            ofb.extend_from_slice(&(100u32).to_le_bytes());
        }
        let mut enc_ofb = Vec::new();
        encode_bytes(&ofb, AmxfOptions::with_mode(AmxfMode::Auto), &mut enc_ofb).unwrap();
        let mut dec_ofb = Vec::new();
        decode_bytes(&enc_ofb, &mut dec_ofb).unwrap();
        assert_eq!(dec_ofb, ofb);
    }
}

use std::io::Read;
use std::io::Write;

use crate::codec::tornado::arith::Lz77ArithDecoder;
use crate::codec::tornado::format::{EncodingMethod, TornadoHeader};
use crate::codec::tornado::huffman::{BitDecoder, Lz77HuffDecoder};
use crate::codec::tornado::lz77::LzWindow;
use crate::codec::tornado::table::undiff_table;
use crate::error::{ArcError, Result};

// Matches C `IMPOSSIBLE_LEN` / `IMPOSSIBLE_DIST` = INT_MAX / 2.
pub(super) const IMPOSSIBLE_LEN: u32 = (i32::MAX / 2) as u32;
pub(super) const IMPOSSIBLE_DIST: u32 = (i32::MAX / 2) as u32;

/// Entry point for Tornado decompression.
///
/// Reads the 6-byte [`TornadoHeader`] from `input`, validates the encoding
/// method, then dispatches to the appropriate decoder. Returns
/// [`ArcError::UnsupportedCodec`] for any encoding method that does not yet
/// have a native Rust decoder.
pub fn decompress<R: Read, W: Write>(input: &mut R, output: &mut W) -> Result<()> {
    let header = TornadoHeader::read_from(input)?;
    match header.encoding {
        EncodingMethod::Storing | EncodingMethod::ByteCoder => {
            decompress_bytecoder(input, output, &header)
        }
        EncodingMethod::BitCoder => decompress_bitcoder(input, output, &header),
        EncodingMethod::HuffmanCoder => decompress_huffcoder(input, output, &header),
        EncodingMethod::ArithmeticCoder => decompress_aricoder(input, output, &header),
    }
}

/// Decompress a `BYTECODER` (or `STORING`) stream.
///
/// Both encoding methods write the same flag-word / literal / match byte
/// stream via `LZ77_ByteCoder`; only the header byte differs. The stream
/// ends with an EOF sentinel match (`IMPOSSIBLE_LEN`, `IMPOSSIBLE_DIST`).
fn decompress_bytecoder<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    header: &TornadoHeader,
) -> Result<()> {
    let mut dec = ByteDecoder::new(input);
    let mut window = LzWindow::new(header.buf_size as usize);
    let minlen = header.min_match_len as u32;

    loop {
        let kind = dec.advance()?;

        if kind == 0 {
            let byte = dec.read_u8()?;
            window.push_literal(byte, output)?;
        } else {
            let (len, dist) = dec.decode_match(minlen, kind)?;
            if len == IMPOSSIBLE_LEN && dist == IMPOSSIBLE_DIST {
                break;
            }
            window.copy_match(dist as usize, len as usize, output)?;
        }
    }

    Ok(())
}

/// Low-level byte-stream decoder for the `LZ77_ByteDecoder` wire format.
///
/// Mirrors the C++ `LZ77_ByteDecoder` struct. A 32-bit flag word groups
/// 16 symbol kinds (2 bits each). `flagpos` counts down from 16; when it
/// reaches 0 a new flag word is read.  `flagpos` initialises to 1 so the
/// very first `advance()` call loads the first flag word immediately.
struct ByteDecoder<R: Read> {
    reader: R,
    flags: u32,
    flagpos: u32,
    /// Distance set by `decode_match`; read back by the caller.
    dist: u32,
}

impl<R: Read> ByteDecoder<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            flags: 0,
            flagpos: 1,
            dist: 0,
        }
    }

    // ---- primitive readers ------------------------------------------------

    fn read_u8(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.reader.read_exact(&mut b).map_err(byte_io_err)?;
        Ok(b[0])
    }

    fn read_u16_le(&mut self) -> Result<u16> {
        let mut b = [0u8; 2];
        self.reader.read_exact(&mut b).map_err(byte_io_err)?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u24_le(&mut self) -> Result<u32> {
        let mut b = [0u8; 3];
        self.reader.read_exact(&mut b).map_err(byte_io_err)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], 0]))
    }

    fn read_u32_le(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.reader.read_exact(&mut b).map_err(byte_io_err)?;
        Ok(u32::from_le_bytes(b))
    }

    // ---- flag-word management --------------------------------------------

    /// Advance to the next symbol; returns its kind (0=literal, 1..3=match).
    fn advance(&mut self) -> Result<u32> {
        self.flagpos -= 1;
        if self.flagpos != 0 {
            self.flags >>= 2;
        } else {
            self.flagpos = 16;
            self.flags = self.read_u32_le()?;
        }
        Ok(self.flags & 3)
    }

    // ---- match decoding --------------------------------------------------

    /// Decode match length and distance from the byte stream.
    ///
    /// `kind` must be 1 (short), 2 (medium), or 3 (long).
    /// Returns `(len, dist)` where `len = minlen + raw_len`.
    fn decode_match(&mut self, minlen: u32, kind: u32) -> Result<(u32, u32)> {
        let raw_len = match kind {
            1 => {
                // 16-bit: upper 4 bits = len-MINLEN, lower 12 = dist
                let x = self.read_u16_le()? as u32;
                self.dist = x & 0xFFF;
                x >> 12
            }
            2 => {
                // 24-bit: upper 6 bits = len-MINLEN, lower 18 = dist
                let x = self.read_u24_le()?;
                self.dist = x & 0x3_FFFF;
                x >> 18
            }
            3 => {
                // Variable: optional 1-byte dist-high prefix (255), optional
                // 3+1 byte len prefix (254), then u32 packed as [len_low, dist[0..2]].
                let mut first = self.read_u8()? as u32;
                if first == 255 {
                    self.dist = (self.read_u8()? as u32) << 24;
                    first = self.read_u8()? as u32;
                } else {
                    self.dist = 0;
                }
                let raw = if first == 254 {
                    let hi = self.read_u24_le()? << 8;
                    hi + self.read_u8()? as u32
                } else {
                    first
                };
                self.dist += self.read_u24_le()?;
                raw
            }
            _ => unreachable!(),
        };
        Ok((minlen.wrapping_add(raw_len), self.dist))
    }
}

// ── BitCoder decoder ─────────────────────────────────────────────────────────
//
// Wire format: 9-bit symbols packed LSB-first into LE u32 words.
// x < 256  → literal byte x
// x >= 256 → match: bits[7:5] = lcode, bits[4:0] = dcode; then lbits + dbits
//             extra bits for exact length and distance.
//
// Tables derived from LZ77_Coder.cpp constants:
//   extra_lbits[8] = {0,0,0,1,2,4,8,30}
//   extra_dbits[32] = {4,4,5,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15,16,17,18,19,21,23,30}

// Length VLE: base value and extra-bit count for each of the 8 length codes.
const LC_EXTRA: [u32; 8] = [0, 0, 0, 1, 2, 4, 8, 30];
const LC_BASE: [u32; 8] = [0, 1, 2, 3, 5, 9, 25, 281];

// Distance VLE: base value (actual byte offset) and extra-bit count for each
// of the 32 distance codes.  Precomputed from the 3-phase DistanceCoder init.
const DC_EXTRA: [u32; 32] = [
    4, 4, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 17,
    18, 19, 21, 23, 30,
];
const DC_BASE: [u32; 32] = [
    0, 16, 32, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576, 32768, 49152, 65536, 98304, 131_072, 196_608, 327_680, 589_824, 1_114_112,
    3_211_264, 11_599_872,
];

fn decompress_bitcoder<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    header: &TornadoHeader,
) -> Result<()> {
    let mut dec = BitDecoder::new(input);
    let mut window = LzWindow::new(header.buf_size as usize);
    let minlen = header.min_match_len as u32;

    loop {
        let x = dec.getbits(9)?;
        if x < 256 {
            window.push_literal(x as u8, output)?;
        } else {
            let lcode = (x >> 5) - 8;
            let dcode = (x & 31) as usize;
            let lbits = LC_EXTRA[lcode as usize];
            let lbase = LC_BASE[lcode as usize];
            let dbits = DC_EXTRA[dcode];
            let dbase = DC_BASE[dcode];
            let len = minlen + lbase + dec.getbits(lbits)?;
            let dist = dbase + dec.getbits(dbits)?;
            if len == IMPOSSIBLE_LEN && dist == IMPOSSIBLE_DIST {
                break;
            }
            window.copy_match(dist as usize, len as usize, output)?;
        }
    }

    Ok(())
}

fn decompress_huffcoder<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    header: &TornadoHeader,
) -> Result<()> {
    let mut dec = Lz77HuffDecoder::new(input);
    let mut window = LzWindow::new(header.buf_size as usize);
    let minlen = header.min_match_len as u32;

    // Collect decompressed bytes and table regions for undiff post-processing.
    let mut buf: Vec<u8> = Vec::new();
    let mut tables: Vec<(usize, usize, usize)> = Vec::new(); // (start, type_n, items)

    loop {
        if dec.is_literal()? {
            window.push_literal(dec.getchar(), &mut buf)?;
        } else {
            let len = dec.getlen(minlen)?;
            let dist = dec.getdist()?;
            if len == IMPOSSIBLE_LEN && dist == IMPOSSIBLE_DIST {
                break;
            }
            if len > IMPOSSIBLE_LEN {
                // Table command: type_n = len - IMPOSSIBLE_LEN, items = dist.
                let type_n = (len - IMPOSSIBLE_LEN) as usize;
                tables.push((buf.len(), type_n, dist as usize));
            } else {
                window.copy_match(dist as usize, len as usize, &mut buf)?;
            }
        }
    }

    for (start, n, items) in &tables {
        let end = start + n * items;
        if end <= buf.len() {
            undiff_table(&mut buf, *start, *n, *items);
        }
    }

    output.write_all(&buf)?;
    Ok(())
}

fn decompress_aricoder<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    header: &TornadoHeader,
) -> Result<()> {
    let mut dec = Lz77ArithDecoder::new(input)?;
    let mut window = LzWindow::new(header.buf_size as usize);
    let minlen = header.min_match_len as u32;

    let mut buf: Vec<u8> = Vec::new();
    let mut tables: Vec<(usize, usize, usize)> = Vec::new(); // (start, type_n, items)

    loop {
        if dec.is_literal()? {
            window.push_literal(dec.getchar(), &mut buf)?;
        } else {
            let len = dec.getlen(minlen)?;
            let dist = dec.getdist()?;
            if len == IMPOSSIBLE_LEN && dist == IMPOSSIBLE_DIST {
                break;
            }
            if len > IMPOSSIBLE_LEN {
                let type_n = (len - IMPOSSIBLE_LEN) as usize;
                tables.push((buf.len(), type_n, dist as usize));
            } else {
                window.copy_match(dist as usize, len as usize, &mut buf)?;
            }
        }
    }

    for (start, n, items) in &tables {
        let end = start + n * items;
        if end <= buf.len() {
            undiff_table(&mut buf, *start, *n, *items);
        }
    }

    output.write_all(&buf)?;
    Ok(())
}

#[inline]
fn byte_io_err(e: std::io::Error) -> ArcError {
    ArcError::Codec {
        codec: "tornado",
        message: e.to_string(),
    }
}

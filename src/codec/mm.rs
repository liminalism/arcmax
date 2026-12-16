//! Native Rust port of FreeArc's Multimedia (`mm`) delta preprocessor
//! (`freearc_cpp_lib/Compression/MM/{C_MM.cpp, mm.cpp, mmdet.cpp}`).

use std::io::{Read, Write};

use crate::codec::traits::{Codec, CodecCapabilities, CodecReport, Direction, MemoryUsage};
use crate::error::{ArcError, Result};
use crate::formats::freearc::tta::{autodetect_by_entropy, autodetect_wav_header};

const DETECT_BUF_SIZE: usize = 1024 * 1024;
const CHUNK_SIZE: usize = 64 * 1024;

const MM_CHANNELS: [u8; 4] = [1, 2, 3, 4];
const MM_BITVALUES: [u8; 4] = [8, 16, 24, 32];
const MM_FAST_CHANNELS: [u8; 2] = [1, 3];
const MM_FAST_BITVALUES: [u8; 2] = [8, 16];

/// Options for FreeArc Multimedia (`mm`) preprocessing.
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

#[inline]
fn round_down(value: usize, factor: usize) -> usize {
    if factor <= 1 {
        value
    } else {
        value - (value % factor)
    }
}

#[inline]
fn round_up(value: usize, factor: usize) -> usize {
    if value != 0 && factor > 1 {
        round_down(value - 1, factor) + factor
    } else {
        value
    }
}

#[inline]
fn read_u24_le(bytes: &[u8]) -> u32 {
    (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16)
}

fn read_up_to<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn diff1(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let full = round_down(buf.len(), num_chan);
    for sample in buf[..full].chunks_exact_mut(num_chan) {
        for i in 0..num_chan {
            let x = sample[i];
            sample[i] = x.wrapping_sub(base[i] as u8);
            base[i] = x as u32;
        }
    }
}

fn diff2(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 2;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 2;
            let x = u16::from_le_bytes([sample[off], sample[off + 1]]);
            let d = x.wrapping_sub(base[i] as u16);
            base[i] = x as u32;
            sample[off..off + 2].copy_from_slice(&d.to_le_bytes());
        }
    }
}

fn diff3(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 3;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 3;
            let x = read_u24_le(&sample[off..off + 3]);
            let d = x.wrapping_sub(base[i]) & 0x00FF_FFFF;
            base[i] = x;
            sample[off..off + 3].copy_from_slice(&d.to_le_bytes()[..3]);
        }
    }
}

fn diff4(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 4;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 4;
            let x = u32::from_le_bytes(sample[off..off + 4].try_into().unwrap());
            let d = x.wrapping_sub(base[i]);
            base[i] = x;
            sample[off..off + 4].copy_from_slice(&d.to_le_bytes());
        }
    }
}

fn undiff1(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let full = round_down(buf.len(), num_chan);
    for sample in buf[..full].chunks_exact_mut(num_chan) {
        for i in 0..num_chan {
            let val = (base[i] as u8).wrapping_add(sample[i]);
            base[i] = val as u32;
            sample[i] = val;
        }
    }
}

fn undiff2(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 2;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 2;
            let d = u16::from_le_bytes([sample[off], sample[off + 1]]);
            let val = (base[i] as u16).wrapping_add(d);
            base[i] = val as u32;
            sample[off..off + 2].copy_from_slice(&val.to_le_bytes());
        }
    }
}

fn undiff3(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 3;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 3;
            let d = read_u24_le(&sample[off..off + 3]);
            let val = base[i].wrapping_add(d) & 0x00FF_FFFF;
            base[i] = val;
            sample[off..off + 3].copy_from_slice(&val.to_le_bytes()[..3]);
        }
    }
}

fn undiff4(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let stride = num_chan * 4;
    let full = round_down(buf.len(), stride);
    for sample in buf[..full].chunks_exact_mut(stride) {
        for i in 0..num_chan {
            let off = i * 4;
            let d = u32::from_le_bytes(sample[off..off + 4].try_into().unwrap());
            let val = base[i].wrapping_add(d);
            base[i] = val;
            sample[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
    }
}

fn reorder_bytes(buf: &mut [u8], sample_size: usize, scratch: &mut Vec<u8>) {
    if sample_size <= 1 || buf.len() < sample_size {
        return;
    }
    let rows = buf.len() / sample_size;
    let full = rows * sample_size;
    scratch.resize(buf.len(), 0);
    for i in 0..sample_size {
        for j in 0..rows {
            scratch[i * rows + j] = buf[i + j * sample_size];
        }
    }
    scratch[full..].copy_from_slice(&buf[full..]);
    buf.copy_from_slice(scratch);
}

fn unreorder_bytes(buf: &mut [u8], sample_size: usize, scratch: &mut Vec<u8>) {
    if sample_size <= 1 || buf.len() < sample_size {
        return;
    }
    let rows = buf.len() / sample_size;
    let full = rows * sample_size;
    scratch.resize(buf.len(), 0);
    for i in 0..sample_size {
        for j in 0..rows {
            scratch[i + j * sample_size] = buf[i * rows + j];
        }
    }
    scratch[full..].copy_from_slice(&buf[full..]);
    buf.copy_from_slice(scratch);
}

/// Compress `input` into a FreeArc `mm` stream.
pub fn compress_mm_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &MmOptions,
) -> Result<()> {
    let mut detect_buf = vec![0u8; DETECT_BUF_SIZE];
    let bytes = read_up_to(input, &mut detect_buf)?;
    if bytes == 0 {
        return Ok(());
    }
    detect_buf.truncate(bytes);

    let check_bytes = bytes.min(if opts.mode <= 2 {
        64 * 1024
    } else {
        (bytes / 2).max(64 * 1024)
    });
    let check_start = (bytes - check_bytes) / 2;
    let check_slice = &detect_buf[check_start..check_start + check_bytes];
    let use_channels: &[u8] = if opts.mode <= 2 {
        &MM_FAST_CHANNELS
    } else {
        &MM_CHANNELS
    };
    let use_bitvalues: &[u8] = if opts.mode <= 2 {
        &MM_FAST_BITVALUES
    } else {
        &MM_BITVALUES
    };

    let (_is_float, num_chan, word_size, mut offset) =
        if opts.is_float || opts.num_chan != 0 || opts.word_size != 0 {
            let ch = if opts.num_chan == 0 { 1 } else { opts.num_chan };
            let ws = if opts.word_size == 0 {
                if opts.is_float { 32 } else { 8 }
            } else {
                opts.word_size
            };
            (opts.is_float, ch, ws, opts.offset)
        } else if !opts.skip_header {
            if let Some(det) = autodetect_wav_header(&detect_buf) {
                det
            } else if let Some(det) =
                autodetect_by_entropy(check_slice, use_channels, use_bitvalues, 0.80)
            {
                det
            } else {
                (false, 0, 0, 0)
            }
        } else if let Some(det) =
            autodetect_by_entropy(check_slice, use_channels, use_bitvalues, 0.80)
        {
            det
        } else {
            (false, 0, 0, 0)
        };

    if (offset as usize) > bytes {
        offset = bytes as u32;
    }

    let byte_size = (word_size as usize + 7) / 8;
    let num_chan_usize = num_chan as usize;
    let sample_size = num_chan_usize * byte_size;

    if sample_size == 0 || byte_size > 4 || opts.reorder > 2 {
        output.write_all(&[0u8])?;
        output.write_all(&detect_buf)?;
        std::io::copy(input, output)?;
        return Ok(());
    }

    let offset_usize = offset as usize;
    let flags = 1u8 + opts.reorder * 2;
    output.write_all(&[flags, num_chan, word_size])?;
    output.write_all(&offset.to_le_bytes())?;
    output.write_all(&detect_buf[..offset_usize])?;

    let align = round_up(7 + offset_usize, sample_size) - (7 + offset_usize);
    if align > 0 {
        let zeros = vec![0u8; align];
        output.write_all(&zeros)?;
    }

    let mut base = vec![0u32; num_chan_usize];
    let mut scratch = Vec::new();
    let chunk_cap = if sample_size > 1 {
        round_down(CHUNK_SIZE, sample_size).max(sample_size)
    } else {
        CHUNK_SIZE
    };

    let mut work = Vec::with_capacity(chunk_cap);
    work.extend_from_slice(&detect_buf[offset_usize..]);

    let mut eof = false;
    loop {
        while !eof && work.len() < chunk_cap {
            let old_len = work.len();
            work.resize(chunk_cap, 0);
            let n = read_up_to(input, &mut work[old_len..])?;
            work.truncate(old_len + n);
            if old_len + n < chunk_cap {
                eof = true;
            }
        }

        if work.is_empty() {
            break;
        }

        let proc_len = if !eof {
            round_down(work.len().min(chunk_cap), sample_size)
        } else {
            work.len().min(chunk_cap)
        };

        if proc_len == 0 {
            break;
        }

        {
            let slice = &mut work[..proc_len];
            match byte_size {
                1 => diff1(slice, num_chan_usize, &mut base),
                2 => diff2(slice, num_chan_usize, &mut base),
                3 => diff3(slice, num_chan_usize, &mut base),
                4 => diff4(slice, num_chan_usize, &mut base),
                _ => unreachable!(),
            }
            if opts.reorder == 1 {
                reorder_bytes(slice, sample_size, &mut scratch);
            }
            output.write_all(slice)?;
        }

        work.drain(..proc_len);
    }

    Ok(())
}

/// Decompress a FreeArc `mm` stream.
pub fn decompress_mm_native<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = read_up_to(input, &mut first)?;
    if n == 0 {
        return Ok(());
    }
    let flags = first[0];
    if flags == 0 {
        std::io::copy(input, output)?;
        return Ok(());
    }

    if flags & !3 != 0 {
        return Err(ArcError::Codec {
            codec: "mm",
            message: format!("unsupported MM reorder flags: {flags:#x}"),
        });
    }
    let reorder = flags >> 1;

    let mut hdr_rest = [0u8; 6];
    input.read_exact(&mut hdr_rest).map_err(|_| ArcError::Codec {
        codec: "mm",
        message: "MM stream header truncated".into(),
    })?;

    let num_chan = hdr_rest[0] as usize;
    let word_size = hdr_rest[1] as usize;
    let offset = u32::from_le_bytes(hdr_rest[2..6].try_into().unwrap()) as usize;

    let byte_size = (word_size + 7) / 8;
    let sample_size = num_chan
        .checked_mul(byte_size)
        .ok_or_else(|| ArcError::Codec {
            codec: "mm",
            message: "MM sample size overflow".into(),
        })?;
    if !(1..=4).contains(&byte_size) || sample_size == 0 {
        return Err(ArcError::Codec {
            codec: "mm",
            message: format!("unsupported MM sample layout: chan={num_chan}, word_size={word_size}"),
        });
    }

    if offset > 0 {
        let mut hdr_buf = vec![0u8; offset.min(65536)];
        let mut rem = offset;
        while rem > 0 {
            let chunk = rem.min(hdr_buf.len());
            input.read_exact(&mut hdr_buf[..chunk]).map_err(|_| ArcError::Codec {
                codec: "mm",
                message: "MM original header truncated".into(),
            })?;
            output.write_all(&hdr_buf[..chunk])?;
            rem -= chunk;
        }
    }

    let align = round_up(7 + offset, sample_size) - (7 + offset);
    if align > 0 {
        let mut align_buf = vec![0u8; align];
        input.read_exact(&mut align_buf).map_err(|_| ArcError::Codec {
            codec: "mm",
            message: "MM alignment padding truncated".into(),
        })?;
    }

    let chunk_cap = if sample_size > 1 {
        round_down(CHUNK_SIZE, sample_size).max(sample_size)
    } else {
        CHUNK_SIZE
    };
    let mut buf = vec![0u8; chunk_cap];
    let mut base = vec![0u32; num_chan];
    let mut scratch = Vec::new();

    loop {
        let bytes = read_up_to(input, &mut buf)?;
        if bytes == 0 {
            break;
        }
        let slice = &mut buf[..bytes];
        if reorder == 1 {
            unreorder_bytes(slice, sample_size, &mut scratch);
        }
        match byte_size {
            1 => undiff1(slice, num_chan, &mut base),
            2 => undiff2(slice, num_chan, &mut base),
            3 => undiff3(slice, num_chan, &mut base),
            4 => undiff4(slice, num_chan, &mut base),
            _ => unreachable!(),
        }
        output.write_all(slice)?;
    }

    Ok(())
}

struct CountingReader<'a> {
    inner: &'a mut dyn Read,
    count: u64,
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    count: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `Codec` trait wrapper around FreeArc's `mm` multimedia delta preprocessor.
pub struct MmCodec {
    options: MmOptions,
}

impl MmCodec {
    pub fn new(options: MmOptions) -> Self {
        Self { options }
    }

    pub fn options(&self) -> MmOptions {
        self.options
    }
}

impl Codec for MmCodec {
    fn name(&self) -> &'static str {
        "mm"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            count: 0,
        };
        let mut cw = CountingWriter {
            inner: output,
            count: 0,
        };
        compress_mm_native(&mut cr, &mut cw, &self.options)?;
        Ok(CodecReport {
            bytes_in: cr.count,
            bytes_out: cw.count,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut cr = CountingReader {
            inner: input,
            count: 0,
        };
        let mut cw = CountingWriter {
            inner: output,
            count: 0,
        };
        decompress_mm_native(&mut cr, &mut cw)?;
        Ok(CodecReport {
            bytes_in: cr.count,
            bytes_out: cw.count,
        })
    }

    fn memory_usage(&self, direction: Direction) -> MemoryUsage {
        let working_bytes = match direction {
            Direction::Compress => 2 * 1024 * 1024,
            Direction::Decompress => 1024 * 1024,
        };
        MemoryUsage {
            working_bytes,
            ..MemoryUsage::default()
        }
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            compress_speed_mb_per_sec: 400,
            decompress_speed_mb_per_sec: 600,
            typical_ratio_pct: 100,
            min_useful_bytes: 512,
            peak_memory_mib: 2,
            parallelizable: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_wav_16bit_stereo(samples: &[(i16, i16)]) -> Vec<u8> {
        let data_size = (samples.len() * 4) as u32;
        let mut wav = Vec::with_capacity(44 + data_size as usize);
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_size).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&44100u32.to_le_bytes());
        wav.extend_from_slice(&(44100u32 * 4).to_le_bytes());
        wav.extend_from_slice(&4u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_size.to_le_bytes());
        for &(l, r) in samples {
            wav.extend_from_slice(&l.to_le_bytes());
            wav.extend_from_slice(&r.to_le_bytes());
        }
        wav
    }

    #[test]
    fn mm_roundtrips_wav_and_explicit_bitwidths() {
        let samples: Vec<(i16, i16)> = (0..1000)
            .map(|i| {
                (
                    ((i as f64 * 0.1).sin() * 10000.0) as i16,
                    ((i as f64 * 0.1).cos() * 10000.0) as i16,
                )
            })
            .collect();
        let wav = make_wav_16bit_stereo(&samples);

        let mut enc = Vec::new();
        compress_mm_native(&mut Cursor::new(&wav), &mut enc, &MmOptions::default()).unwrap();
        assert_eq!(enc[0], 1);
        assert_eq!(enc[1], 2);
        assert_eq!(enc[2], 16);

        let mut dec = Vec::new();
        decompress_mm_native(&mut Cursor::new(&enc), &mut dec).unwrap();
        assert_eq!(dec, wav);

        // 24-bit 3-channel with reorder=1 and trailing bytes
        let mut raw24 = Vec::new();
        for i in 0..500u32 {
            for ch in 0..3u32 {
                let v = (i * 128 + ch * 17) & 0x00FF_FFFF;
                raw24.extend_from_slice(&v.to_le_bytes()[..3]);
            }
        }
        raw24.extend_from_slice(&[0xAA, 0xBB]);
        let mut enc24 = Vec::new();
        compress_mm_native(
            &mut Cursor::new(&raw24),
            &mut enc24,
            &MmOptions {
                num_chan: 3,
                word_size: 24,
                reorder: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let mut dec24 = Vec::new();
        decompress_mm_native(&mut Cursor::new(&enc24), &mut dec24).unwrap();
        assert_eq!(dec24, raw24);
    }

    #[test]
    fn mm_codec_roundtrips_stored_and_entropy_autodetect() {
        let text = b"Hello world, this is plain ASCII text that should fall back to stored mode.";
        let mut codec = MmCodec::new(MmOptions::default());
        let mut enc = Vec::new();
        codec.compress(&mut &text[..], &mut enc).unwrap();
        assert_eq!(enc[0], 0);
        let mut dec = Vec::new();
        codec.decompress(&mut &enc[..], &mut dec).unwrap();
        assert_eq!(dec, text);

        // Headerless 8-bit 1-channel smooth ramp (>= 500 bytes)
        let ramp: Vec<u8> = (0..4096).map(|i| ((i / 2) & 0xFF) as u8).collect();
        let mut enc_r = Vec::new();
        codec.compress(&mut &ramp[..], &mut enc_r).unwrap();
        let mut dec_r = Vec::new();
        codec.decompress(&mut &enc_r[..], &mut dec_r).unwrap();
        assert_eq!(dec_r, ramp);
    }
}

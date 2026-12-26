use std::io::{self, Read, Write};

use super::super::pcm_detect::probe;
use super::{invalid, predict, rice, samples, CodecReport, Format, TtaOptions, SAMPLES};

fn write_residuals<W: Write + ?Sized>(output: &mut W, plane: &[i32]) -> io::Result<()> {
    let mut buffer = [0; 8192];
    for chunk in plane.chunks(buffer.len() / 4) {
        for (dst, x) in buffer.as_chunks_mut::<4>().0.iter_mut().zip(chunk) {
            *dst = x.to_le_bytes();
        }
        output.write_all(&buffer[..4 * chunk.len()])?;
    }
    Ok(())
}

fn frame<W: Write + ?Sized>(output: &mut W, bytes: &[u8], format: Format) -> io::Result<usize> {
    let n = bytes.len();
    let stride = format.layout.stride();
    let samples = n / stride;
    let tail = &bytes[samples * stride..];
    output.write_all(&(n as u32).to_le_bytes())?;
    let mut plane = vec![0; samples];
    let mut pack = rice::Pack::default();
    for index in 0..format.planes() {
        samples::extract(bytes, format.layout, index, &mut plane);
        predict::transform::<true>(&mut plane, format.layout.width(), format.level);
        if format.raw {
            write_residuals(output, &plane)?;
        } else if !pack.plane(&plane, n)? {
            return stored_frame(output, bytes);
        }
    }
    if format.raw {
        output.write_all(tail)?;
        return Ok(4 + samples * 4 * format.planes() + tail.len());
    }
    let packed = pack.finish();
    if packed.is_empty() || packed.len() >= n {
        return stored_frame(output, bytes);
    }
    output.write_all(&(packed.len() as u32).to_le_bytes())?;
    output.write_all(&packed)?;
    output.write_all(tail)?;
    Ok(8 + packed.len() + tail.len())
}

fn stored_frame<W: Write + ?Sized>(output: &mut W, bytes: &[u8]) -> io::Result<usize> {
    output.write_all(&0u32.to_le_bytes())?;
    output.write_all(bytes)?;
    Ok(8 + bytes.len())
}

fn store<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    prefix: &[u8],
) -> io::Result<CodecReport> {
    output.write_all(&[0; 4])?;
    output.write_all(prefix)?;
    let bytes_in = prefix.len() as u64 + io::copy(input, output)?;
    Ok(CodecReport {
        bytes_in,
        bytes_out: bytes_in + 4,
    })
}

pub(super) fn stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    opts: &TtaOptions,
) -> io::Result<CodecReport> {
    if opts.raw_data > 1 {
        return Err(invalid("invalid tta raw option"));
    }
    let specified = opts.layout();
    if opts.level == 0 || specified.is_some_and(|l| !Format::supports(l)) {
        return store(input, output, &[]);
    }
    let (prefix, layout) = probe(input, specified, opts.skip_header, false, 24)?;
    let Some(layout) = layout.filter(|&layout| Format::supports(layout)) else {
        return store(input, output, &prefix);
    };
    let format = Format {
        layout,
        raw: opts.raw_data == 1,
        level: opts.level.min(3),
    };
    let flags = (opts.raw_data << 1) | u8::from(layout.is_float);
    let offset = layout.offset as usize;
    output.write_all(&[format.level, flags, layout.channels, layout.bits])?;
    output.write_all(&layout.offset.to_le_bytes())?;
    output.write_all(&prefix[..offset])?;

    let mut rest = prefix[offset..].chain(input);
    let mut report = CodecReport {
        bytes_in: offset as u64,
        bytes_out: offset as u64 + 8,
    };
    let limit = (SAMPLES * layout.stride()) as u64;
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        let n = rest.by_ref().take(limit).read_to_end(&mut bytes)?;
        if n == 0 {
            return Ok(report);
        }
        report.bytes_in += n as u64;
        report.bytes_out += frame(output, &bytes, format)? as u64;
    }
}

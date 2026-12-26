use std::borrow::Cow;
use std::io::{Read, Write};

use crate::codec::{CodecReport, MemoryUsage};
use crate::error::Result;

use super::emit::{Adaptive, Arithmetic, Bits, Bytes, Huffman, Output, Tokens};
use super::finder::{buckets, common, hash, word};
use super::format::{Recent, END};
use super::parse::Parser;
use super::tables;
use super::{EntropyKind, Hash3Mode, MatchFinderKind, ParserKind, TornadoHeader, TornadoOptions};

pub(super) fn block_size(opts: &TornadoOptions) -> usize {
    opts.buffer_size.clamp(1 << 20, END - 1)
}

pub(super) fn memory_usage(opts: &TornadoOptions) -> MemoryUsage {
    let size = block_size(opts);
    let tables =
        opts.find_tables && matches!(opts.entropy, EntropyKind::Arithmetic | EntropyKind::Huffman);
    let search = if opts.entropy == EntropyKind::Store {
        0
    } else {
        super::finder::memory_usage(opts, size)
    };
    let filters = if tables { size as u64 * 2 } else { 0 };
    let planning = if opts.parser == ParserKind::Optimal {
        896 << 10
    } else {
        0
    };
    MemoryUsage {
        read_bytes: size as u64,
        write_bytes: 65536,
        working_bytes: search + filters + planning + 131072,
    }
}

fn read_block(input: &mut dyn Read, data: &mut Vec<u8>, size: usize) -> Result<()> {
    data.clear();
    let mut chunk = [0u8; 65536];
    while data.len() < size {
        let len = chunk.len().min(size - data.len());
        let n = match input.read(&mut chunk[..len]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if data.capacity() - data.len() < n {
            let target = (data.capacity() * 2).max(data.len() + n).min(size);
            data.reserve_exact(target - data.len());
        }
        data.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

pub(super) fn compress(
    input: &mut dyn Read,
    output: &mut dyn Write,
    opts: &TornadoOptions,
) -> Result<CodecReport> {
    let size = block_size(opts);
    let mut block = Vec::new();
    read_block(input, &mut block, size)?;
    let header = header(opts, block.len());
    let mut bytes_in = 0;
    let bytes_out = encode(header, output, |writer| {
        let mut recent = Recent::default();
        while !block.is_empty() {
            encode_block(writer, &block, opts, header, &mut recent)?;
            bytes_in += block.len() as u64;
            if block.len() < size {
                break;
            }
            read_block(input, &mut block, size)?;
        }
        Ok(())
    })?;
    Ok(CodecReport {
        bytes_in,
        bytes_out,
    })
}

pub fn compress_slice(data: &[u8], output: &mut dyn Write, opts: &TornadoOptions) -> Result<u64> {
    let header = header(opts, data.len());
    encode(header, output, |writer| {
        let mut recent = Recent::default();
        for block in data.chunks(block_size(opts)) {
            encode_block(writer, block, opts, header, &mut recent)?;
        }
        Ok(())
    })
}

fn header(opts: &TornadoOptions, size: usize) -> TornadoHeader {
    let min_len = match opts.entropy {
        EntropyKind::Store | EntropyKind::Byte | EntropyKind::Bit => 4,
        EntropyKind::Huffman | EntropyKind::Arithmetic => match opts.hash3_mode {
            Hash3Mode::Hash2 => 2,
            Hash3Mode::Hash3 => 3,
            Hash3Mode::Disabled => 4,
        },
    };
    TornadoHeader {
        method: opts.entropy,
        min_len,
        window: size.min(opts.buffer_size).clamp(65536, END - 1) as u32,
    }
}

fn encode(
    header: TornadoHeader,
    output: &mut dyn Write,
    mut run: impl FnMut(&mut dyn Tokens) -> Result<()>,
) -> Result<u64> {
    header.write(output)?;
    let min = header.min_len as usize;
    let mut out = Output::new(output);
    match header.method {
        EntropyKind::Store | EntropyKind::Byte => {
            let mut writer = Bytes::new(&mut out, min);
            run(&mut writer)?;
            writer.finish()?;
        }
        EntropyKind::Bit => {
            let mut writer = Bits::new(&mut out, min);
            run(&mut writer)?;
            writer.finish()?;
        }
        EntropyKind::Huffman => {
            let mut writer = Adaptive {
                coder: Huffman::new(Bits::new(&mut out, min)),
                min,
            };
            run(&mut writer)?;
            writer.finish()?;
        }
        EntropyKind::Arithmetic => {
            let mut writer = Adaptive {
                coder: Arithmetic::new(&mut out),
                min,
            };
            run(&mut writer)?;
            writer.finish()?;
        }
    }
    Ok(out.flush()? + 6)
}

fn encode_block(
    writer: &mut dyn Tokens,
    data: &[u8],
    opts: &TornadoOptions,
    header: TornadoHeader,
    recent: &mut Recent,
) -> Result<()> {
    let window = header.window as usize;
    if opts.entropy == EntropyKind::Store {
        for &b in data {
            writer.literal(b)?;
        }
        return Ok(());
    }
    let adaptive = matches!(opts.entropy, EntropyKind::Arithmetic | EntropyKind::Huffman);
    if !adaptive
        && opts.match_finder == MatchFinderKind::NonCaching
        && opts.parser == ParserKind::Greedy
    {
        return direct(writer, data, opts, window);
    }
    let (coded, tables) = if adaptive && opts.find_tables {
        tables::filter(data, window)
    } else {
        (Cow::Borrowed(data), Vec::new())
    };
    let mut parser = Parser::new(
        &coded,
        opts,
        header.min_len as usize,
        window,
        !tables.is_empty(),
    );
    let mut start = 0;
    for table in tables {
        parser.range(writer, recent, start, table.start)?;
        writer.table(table.width, table.count, recent)?;
        start = table.start;
    }
    parser.range(writer, recent, start, coded.len())
}

fn direct(
    writer: &mut dyn Tokens,
    data: &[u8],
    opts: &TornadoOptions,
    window: usize,
) -> Result<()> {
    let entries = buckets(opts.hash_size, data.len(), 1);
    let mut last = vec![0u32; entries];
    let shift = 32 - entries.ilog2();
    let mut p = 0;
    let mut recent = Recent::default();
    while p + 4 <= data.len() {
        let v = word(data, p);
        let key = hash(v, shift);
        let q = std::mem::replace(&mut last[key], p as u32) as usize;
        if q == p || p - q > window || word(data, q) != v {
            writer.literal(data[p])?;
            p += 1;
            continue;
        }
        let len = common(data, p, q, 4, data.len() - p);
        writer.copy(len, (p - q) as u32, &mut recent)?;
        let end = p + len;
        for i in (p + 1..end.min(data.len() - 3)).step_by(opts.update_step.max(1)) {
            last[hash(word(data, i), shift)] = i as u32;
        }
        p = end;
    }
    for &b in &data[p..] {
        writer.literal(b)?;
    }
    Ok(())
}

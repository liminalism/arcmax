use std::io::{self, Read, Write};

use crate::error::{ArcError, Result};
use super::{
    decode, encode, parse_method, BlockedOptions, BlockedReader,
};
use lzma_rust2::{LzmaOptions, LzmaReader, LzmaWriter};

struct Fragments<'a>(&'a [u8], usize);

impl Read for Fragments<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.1 += 1;
        if self.1.is_multiple_of(17) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let len = buf.len().min(1 + self.1 % 29);
        self.0.read(&mut buf[..len])
    }
}

fn both_readers(
    input: &[u8],
    plain: &[u8],
    options: &BlockedOptions,
    unpack: impl Fn(&str, &[u8], usize, &mut dyn Write) -> Result<()> + Sync,
) {
    let mut opts = options.clone();
    opts.threads = 1;
    let mut out = Vec::new();
    decode(&mut &input[..], &mut out, &opts, &unpack).unwrap();
    assert!(out == plain);
    opts.threads = 3;
    let mut reader = BlockedReader::new(Fragments(input, 0), &opts, unpack);
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    for block in plain.chunks(113) {
        let mut buf = [0; 113];
        reader.read_exact(&mut buf[..block.len()]).unwrap();
        assert_eq!(&buf[..block.len()], block);
    }
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
}

fn lzma_pack(_: &str, data: &[u8], output: &mut dyn Write) -> Result<()> {
    let mut options = LzmaOptions::with_preset(5);
    options.dict_size = 1 << 20;
    let mut writer = LzmaWriter::new_no_header(output, &options, true)?;
    writer.write_all(data)?;
    writer.finish()?;
    Ok(())
}

fn lzma_unpack(inner: &str, data: &[u8], raw: usize, output: &mut dyn Write) -> Result<()> {
    let dictionary = if inner.starts_with("lzma:100kb") {
        100 << 10
    } else {
        1 << 20
    };
    let mut reader = LzmaReader::new_with_props(data, raw as u64, 0x5d, dictionary, None)?;
    io::copy(&mut reader, output)?;
    Ok(())
}

#[test]
fn lzma_round_trip() {
    let data = b"fn test() { assert_eq!(1 + 1, 2) }\n".repeat(3000);
    let mut packed = Vec::new();
    let options = parse_method("4x4:t2:b32kb:lzma:1mb").unwrap();
    let name = encode(
        &mut data.as_slice(),
        &mut packed,
        &options,
        1 << 20,
        lzma_pack,
    )
    .unwrap();
    assert_eq!(name, "4x4:b32kb:lzma:1mb");
    assert!(packed.len() < data.len() / 4);
    both_readers(&packed, &data, &parse_method(&name).unwrap(), lzma_unpack);
}

fn tor_boundaries(data: &[u8], raw: &[u8], method: &str, chunk: usize, sizes: &[i32]) {
    let options = parse_method(method).unwrap();
    let mut offset = 4;
    let mut compressed = Vec::new();
    assert_eq!(raw.chunks(chunk).len(), sizes.len());
    for (&size, expected) in sizes.iter().zip(raw.chunks(chunk)) {
        let n = size.unsigned_abs() as usize;
        let payload = &data[offset + 8..offset + 8 + n];
        if size < 0 {
            assert!(payload == expected);
        } else {
            compressed.push((payload, expected));
        }
        offset += 8 + n;
    }
    assert_eq!(offset, data.len());
    both_readers(data, raw, &options, |inner, payload, n, dst| {
        assert_eq!(inner, options.inner);
        let (_, expected) = compressed
            .iter()
            .find(|(blob, _)| *blob == payload)
            .ok_or(ArcError::InvalidArchive("unexpected tor payload"))?;
        assert_eq!(n, expected.len());
        dst.write_all(expected)?;
        Ok(())
    });
}

#[test]
fn arcexe_expanded_one_byte_chunk() {
    tor_boundaries(
        include_bytes!("../../../../tests/fixtures/4x4/arcexe.one.4x4"),
        include_bytes!("../../../../tests/fixtures/4x4/one.in"),
        "4x4:tor:1kb:h4kb",
        1024,
        &[20],
    );
}

fn pack_run(_: &str, input: &[u8], output: &mut dyn Write) -> Result<()> {
    if input.iter().all(|b| *b == input[0]) {
        output.write_all(&input[..1])?;
    } else {
        output.write_all(input)?;
        output.write_all(b"larger")?;
    }
    Ok(())
}

fn unpack_run(_: &str, input: &[u8], raw: usize, output: &mut dyn Write) -> Result<()> {
    assert_eq!(input.len(), 1);
    output.write_all(&vec![input[0]; raw])?;
    Ok(())
}

fn runs(source: &[u8], workers: usize) -> Vec<u8> {
    let options = parse_method(&format!("4x4:{workers}:i2:r100:1kb:run")).unwrap();
    let mut packed = Vec::new();
    let name = encode(
        &mut Fragments(source, 0),
        &mut packed,
        &options,
        0,
        pack_run,
    )
    .unwrap();
    assert_eq!(name, "4x4:b1kb:run");
    packed
}

#[test]
fn edge_lengths_stored_and_parallel_order() {
    let noise: Vec<u8> = (0..=255).cycle().take(1024).collect();
    let repeated = vec![0x31; 1024];
    let large: Vec<u8> = (0..16).flat_map(|b| vec![b; 1024]).collect();
    let options = parse_method("4x4:b1kb:run").unwrap();
    for n in [0, 1, 1023, 1024, 1025, 2047, 2048, 2049, large.len()] {
        let bytes = &large[..n];
        let packed = runs(bytes, 1);
        assert_eq!(packed, runs(bytes, 2));
        assert_eq!(packed, runs(bytes, 6));
        both_readers(&packed, bytes, &options, unpack_run);
        if n == 0 {
            assert_eq!(packed, [0; 4]);
        }
    }
    for (first, last) in [(&noise, &repeated), (&repeated, &noise), (&noise, &noise)] {
        let source = [&first[..], &last[..]].concat();
        let packed = runs(&source, 2);
        let mut records = &packed[4..];
        for raw in [first, last] {
            let stored = raw == &noise;
            let expected: i32 = if stored { -1 } else { 1024 };
            let size: u32 = if stored { 1024 } else { 1 };
            assert_eq!(records[..4], expected.to_le_bytes());
            assert_eq!(records[4..8], size.to_le_bytes());
            records = &records[8 + size as usize..];
        }
        assert!(records.is_empty());
        both_readers(&packed, &source, &options, unpack_run);
    }
}

#[test]
fn every_inner_name_reaches_both_callbacks_unchanged() {
    for method in [
        "tor:3:1mb",
        "lzma:1mb",
        "grzip",
        "ppmd",
        "delta",
        "mm",
        "tta",
        "lzp",
        "exe",
        "rep",
        "dict",
    ] {
        let options = parse_method(&format!("4x4:t1:i2:r100:{method}")).unwrap();
        let mut packed = Vec::new();
        let source = [b'a'; 1030];
        let stored = encode(
            &mut source.as_slice(),
            &mut packed,
            &options,
            1024,
            |inner, data, out| {
                assert_eq!(inner, method);
                pack_run(inner, data, out)
            },
        )
        .unwrap();
        assert_eq!(stored, format!("4x4:b1kb:{method}"));
        both_readers(
            &packed,
            &source,
            &parse_method(&stored).unwrap(),
            |inner, data, n, out| {
                assert_eq!(inner, method);
                unpack_run(inner, data, n, out)
            },
        );
    }
}

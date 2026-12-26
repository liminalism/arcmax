use std::io::{self, Read, Write};

use super::filters::dispack::{dis_filter, dis_unfilter_exact, DispackOptions, HEADER};
use crate::error::{ArcError, Result};

const RAW: u32 = 0xc71b_3ae1;
const CODE: u32 = 0xc71b_3ae2;
const PIECE: usize = 16 << 10;
const START: u32 = 1 << 30;
const DEFAULT: usize = 64 << 20;
const DEFAULT_070: usize = 8 << 20;
const MIN_BLOCK: usize = 64 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DispackMethod {
    pub block_size: usize,
    newer: bool,
}

impl DispackMethod {
    pub fn archive_name(self) -> String {
        let (name, default) = if self.newer {
            ("dispack070", DEFAULT_070)
        } else {
            ("dispack", DEFAULT)
        };
        match self.block_size {
            n if n == default => name.to_owned(),
            n if n.is_multiple_of(1 << 20) => format!("{name}:{}mb", n >> 20),
            n if n.is_multiple_of(1024) => format!("{name}:{}kb", n >> 10),
            n => format!("{name}:{n}b"),
        }
    }
}

fn parse_size(value: &str) -> Option<usize> {
    let value = value.strip_prefix('b').unwrap_or(value);
    let n = value.bytes().take_while(u8::is_ascii_digit).count();
    let scale = match &value[n..] {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        _ => return None,
    };
    let bytes = value[..n].parse::<u32>().ok()?.checked_mul(scale)?;
    Some((bytes as usize).max(MIN_BLOCK))
}

pub(crate) fn parse_method(method: &str) -> Result<DispackMethod> {
    let invalid = || ArcError::InvalidMethod(method.to_owned());
    let lower = method.to_ascii_lowercase();
    let mut fields = lower.split(':');
    let newer = match fields.next() {
        Some("dispack") => false,
        Some("dispack070") => true,
        _ => return Err(invalid()),
    };
    let mut block_size = None;
    for field in fields {
        if field
            .strip_prefix('x')
            .is_some_and(|arg| arg.bytes().all(|c| c.is_ascii_digit()))
        {
            continue;
        }
        if block_size.is_some() {
            return Err(invalid());
        }
        block_size = Some(parse_size(field).ok_or_else(invalid)?);
    }
    Ok(DispackMethod {
        newer,
        block_size: block_size.unwrap_or(if newer { DEFAULT_070 } else { DEFAULT }),
    })
}

fn tagged(word: u32) -> bool {
    word ^ RAW < 16
}

fn advance(address: u32, count: usize) -> u32 {
    START + ((address - START).wrapping_add(count as u32) & 0x7fff_ffff)
}

fn max_encoded(block: usize) -> usize {
    block
        .saturating_add(block / 4)
        .saturating_add(1024)
        .min(u32::MAX as usize)
}

fn read_chunk(input: &mut dyn Read, bytes: &mut [u8]) -> io::Result<usize> {
    let mut used = 0;
    while used < bytes.len() {
        match input.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(used)
}

fn read_word(input: &mut dyn Read) -> Result<Option<u32>> {
    let mut bytes = [0; 4];
    match read_chunk(input, &mut bytes)? {
        0 => Ok(None),
        4 => Ok(Some(u32::from_le_bytes(bytes))),
        _ => Err(ArcError::InvalidArchive("partial dispack header")),
    }
}

fn length(input: &mut dyn Read) -> Result<usize> {
    read_word(input)?
        .map(|n| n as usize)
        .ok_or(ArcError::InvalidArchive("missing dispack length"))
}

pub(crate) struct DispackReader<R> {
    input: R,
    block: usize,
    piece: usize,
    address: u32,
    encoded: Vec<u8>,
    decoded: Vec<u8>,
    position: usize,
    raw_left: usize,
}

impl<R: Read> DispackReader<R> {
    pub fn new(input: R, block: usize) -> Self {
        Self {
            input,
            block,
            piece: 0,
            address: START,
            encoded: Vec::new(),
            decoded: Vec::new(),
            position: 0,
            raw_left: 0,
        }
    }

    fn tag(&mut self) -> Result<Option<u32>> {
        if self.piece != 0 {
            return read_word(&mut self.input);
        }
        let Some(piece) = read_word(&mut self.input)? else {
            return Ok(None);
        };
        if !(4..=self.block).contains(&(piece as usize)) {
            return Err(ArcError::InvalidArchive("invalid dispack piece size"));
        }
        self.piece = piece as usize;
        let tag = read_word(&mut self.input)?
            .ok_or(ArcError::InvalidArchive("missing dispack record"))?;
        Ok(Some(tag))
    }

    fn read_code(&mut self) -> Result<usize> {
        let size = length(&mut self.input)?;
        let packed = length(&mut self.input)?;
        if size > self.block || !(HEADER..=max_encoded(self.block)).contains(&packed) {
            return Err(ArcError::InvalidArchive("invalid dispack record size"));
        }
        self.encoded.clear();
        let mut payload = self.input.by_ref().take(packed as u64);
        if payload.read_to_end(&mut self.encoded)? != packed {
            return Err(ArcError::InvalidArchive("truncated dispack code"));
        }
        dis_unfilter_exact(&self.encoded, &mut self.decoded, self.address, size)?;
        Ok(size)
    }

    fn next_record(&mut self) -> Result<Option<usize>> {
        let Some(tag) = self.tag()? else {
            return Ok(None);
        };
        self.decoded.clear();
        self.position = 0;
        self.raw_left = 0;
        let size = match tag {
            CODE => self.read_code()?,
            RAW => {
                self.raw_left = length(&mut self.input)?;
                self.raw_left
            }
            t if tagged(t) => return Err(ArcError::InvalidArchive("unknown dispack tag")),
            _ => {
                self.decoded.extend_from_slice(&tag.to_le_bytes());
                self.raw_left = self.piece - 4;
                self.piece
            }
        };
        self.address = advance(self.address, size);
        Ok(Some(size))
    }

    fn transfer(mut self, output: &mut dyn Write, mut expected: Option<usize>) -> Result<()> {
        let mismatch = || ArcError::InvalidArchive("unexpected dispack output size");
        while let Some(size) = self.next_record()? {
            if let Some(left) = &mut expected {
                *left = left.checked_sub(size).ok_or_else(mismatch)?;
            }
            output.write_all(&self.decoded)?;
            if self.raw_left == 0 {
                continue;
            }
            let mut raw = self.input.by_ref().take(self.raw_left as u64);
            if io::copy(&mut raw, output)? != self.raw_left as u64 {
                return Err(ArcError::InvalidArchive("truncated dispack data"));
            }
        }
        if expected.is_some_and(|left| left != 0) {
            return Err(mismatch());
        }
        Ok(())
    }
}

impl<R: Read> Read for DispackReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        while self.position == self.decoded.len() && self.raw_left == 0 {
            match self.next_record() {
                Ok(None) => return Ok(0),
                Ok(Some(_)) => {}
                Err(ArcError::Io(e)) => return Err(e),
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
        if self.position < self.decoded.len() {
            let n = self.decoded[self.position..].as_ref().read(bytes)?;
            self.position += n;
            return Ok(n);
        }
        let n = bytes.len().min(self.raw_left);
        let count = self.input.read(&mut bytes[..n])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated dispack data",
            ));
        }
        self.raw_left -= count;
        Ok(count)
    }
}

pub(crate) fn decode(input: &mut dyn Read, output: &mut dyn Write, block: usize) -> Result<()> {
    DispackReader::new(input, block).transfer(output, None)
}

pub(crate) fn decode_with_size(
    input: &[u8],
    output: &mut Vec<u8>,
    block: usize,
    expected: usize,
) -> Result<()> {
    let start = output.len();
    let framed = DispackReader::new(input, block).transfer(output, Some(expected));
    if framed.is_ok() {
        return Ok(());
    }
    output.truncate(start);
    if input.len() >= HEADER {
        let origin = DispackOptions::default().origin;
        if dis_unfilter_exact(input, output, origin, expected).is_ok() {
            return Ok(());
        }
    }
    framed
}

fn likely_x86(bytes: &[u8]) -> bool {
    if bytes.len() < 256 {
        return false;
    }
    let mut branches = 0;
    let mut near = 0;
    let mut repeated = 0;
    let mut targets = [0u32; 256];
    let mut rex = 0;
    let mut alignment = [0; 4];
    for (pos, window) in bytes.windows(5).enumerate() {
        if (window[0] & 0xf8) == 0x48
            && matches!(window[1], 0x81 | 0x83 | 0x85 | 0x89 | 0x8b | 0x8d | 0xc7)
        {
            rex += 1;
        }
        if !matches!(window[0], 0xe8 | 0xe9) {
            continue;
        }
        branches += 1;
        let offset = i32::from_le_bytes(window[1..].try_into().unwrap());
        if offset.unsigned_abs() > 1 << 24 || offset == 0 {
            continue;
        }
        near += 1;
        alignment[pos & 3] += 1;
        let target = offset.wrapping_add(pos as i32 + 5) as u32;
        let slot = &mut targets[(target.wrapping_mul(0x9e37_79b9) >> 24) as usize];
        repeated += usize::from(*slot == target);
        *slot = target;
    }
    near + repeated >= (bytes.len() / 1024).max(6)
        && near * 8 >= branches
        && alignment.into_iter().max().unwrap() * 8 < near * 7
        && (rex * 1024 < bytes.len() || rex * 6 < near)
}

fn write_raw(output: &mut dyn Write, raw: &[u8]) -> Result<()> {
    if raw.len() != PIECE || tagged(u32::from_le_bytes(raw[..4].try_into().unwrap())) {
        output.write_all(&RAW.to_le_bytes())?;
        output.write_all(&(raw.len() as u32).to_le_bytes())?;
    }
    output.write_all(raw)?;
    Ok(())
}

fn flush_code(
    output: &mut dyn Write,
    code: &mut Vec<u8>,
    address: u32,
    block: usize,
) -> Result<u32> {
    if code.is_empty() {
        return Ok(address);
    }
    let encoded = dis_filter(code, address);
    if encoded.len() <= max_encoded(block) {
        output.write_all(&CODE.to_le_bytes())?;
        output.write_all(&(code.len() as u32).to_le_bytes())?;
        output.write_all(&(encoded.len() as u32).to_le_bytes())?;
        output.write_all(&encoded)?;
    } else {
        for piece in code.chunks(PIECE) {
            write_raw(output, piece)?;
        }
    }
    let next = advance(address, code.len());
    code.clear();
    Ok(next)
}

pub(crate) fn encode(input: &mut dyn Read, output: &mut dyn Write, block: usize) -> Result<()> {
    if !(PIECE..=u32::MAX as usize).contains(&block) {
        return Err(ArcError::InvalidMethod("dispack block size".into()));
    }
    let mut piece = [0; PIECE];
    let mut code = Vec::new();
    let mut address = START;
    let mut first = true;
    loop {
        let len = read_chunk(input, &mut piece)?;
        if len == 0 {
            break;
        }
        if first {
            output.write_all(&(PIECE as u32).to_le_bytes())?;
            first = false;
        }
        let raw = &piece[..len];
        let filter = likely_x86(raw);
        if !filter || len > block - code.len() {
            address = flush_code(output, &mut code, address, block)?;
        }
        if filter {
            code.extend_from_slice(raw);
        } else {
            write_raw(output, raw)?;
            address = advance(address, len);
        }
        if len < PIECE {
            break;
        }
    }
    flush_code(output, &mut code, address, block)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const CODE_INPUT: &[u8] = include_bytes!("../../tests/fixtures/dispack/code.head.in");
    const CODE_STREAM: &[u8] = include_bytes!("../../tests/fixtures/dispack/arcexe.head.dispack");
    const TAIL_INPUT: &[u8] = include_bytes!("../../tests/fixtures/dispack/codetail.in");
    const TAIL_STREAM: &[u8] = include_bytes!("../../tests/fixtures/dispack/arcexe.tail.dispack");

    fn encoded(mut input: &[u8], block: usize) -> Vec<u8> {
        let mut result = Vec::new();
        encode(&mut input, &mut result, block).unwrap();
        result
    }

    fn decoded(mut data: &[u8], block: usize) -> Result<Vec<u8>> {
        let mut result = Vec::new();
        decode(&mut data, &mut result, block)?;
        Ok(result)
    }

    fn verify(data: &[u8], expected: &[u8]) {
        let actual = decoded(data, DEFAULT).unwrap();
        let mut reader = DispackReader::new(data, DEFAULT);
        let mut streaming = Vec::new();
        let mut buffer = [0; 53];
        loop {
            let n = reader.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            streaming.extend_from_slice(&buffer[..n]);
        }
        assert!(streaming == expected);
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual.iter().zip(expected).position(|(a, b)| a != b), None);
        let packed = encoded(expected, DEFAULT);
        eprintln!(
            "dispack {} => {}, Arc.exe {}",
            expected.len(),
            packed.len(),
            data.len()
        );
        assert!(data == packed);
        assert_eq!(decoded(&packed, DEFAULT).unwrap(), expected);
    }

    #[test]
    fn arc_vectors() {
        verify(CODE_STREAM, CODE_INPUT);
        verify(TAIL_STREAM, TAIL_INPUT);
        verify(
            include_bytes!("../../tests/fixtures/dispack/arcexe.one.dispack"),
            include_bytes!("../../tests/fixtures/dispack/one.in"),
        );
    }

    #[test]
    fn legacy_fallback_requires_exact_length() {
        let flat = include_bytes!("../../tests/fixtures/dispack/arcmax.flat.unframed");
        let input = include_bytes!("../../tests/fixtures/dispack/flat.in");
        let mut output = vec![17];
        for expected in [input.len() - 1, input.len() + 1] {
            assert!(decode_with_size(flat, &mut output, DEFAULT, expected).is_err());
            assert_eq!(output, [17]);
        }
        decode_with_size(flat, &mut output, DEFAULT, input.len()).unwrap();
        assert_eq!(&output[1..], input);
        decode_with_size(CODE_STREAM, &mut output, DEFAULT, CODE_INPUT.len()).unwrap();
        assert_eq!(&output[1 + input.len()..], CODE_INPUT);
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn methods_and_archive_names() {
        for (name, size) in [
            ("dispack", DEFAULT),
            ("dispack070:x", DEFAULT_070),
            ("dispack:16mb", 16 << 20),
            ("dispack:b2m:x1", 2 << 20),
            ("DISPACK070:X:B1GiB", 1 << 30),
            ("dispack:17k", MIN_BLOCK),
            ("dispack:100001", 100001),
        ] {
            let method = parse_method(name).unwrap();
            assert_eq!(method.block_size, size);
            assert_eq!(parse_method(&method.archive_name()).unwrap(), method);
        }
        assert_eq!(
            parse_method("dispack:b16m").unwrap().archive_name(),
            "dispack:16mb"
        );
        for bad in [
            "pack",
            "dispack:",
            "dispack:-1",
            "dispack:b",
            "dispack:4g",
            "dispack:1m:2m",
            "dispack:z",
        ] {
            assert!(parse_method(bad).is_err());
        }
    }

    #[test]
    fn raw_and_tag_collisions() {
        for n in 0..=100 {
            let raw = &CODE_INPUT[..n];
            let stream = encoded(raw, DEFAULT);
            assert_eq!(stream.len(), if n == 0 { 0 } else { n + 12 });
            assert_eq!(decoded(&stream, DEFAULT).unwrap(), raw);
        }
        for mask in 0..16 {
            let mut raw = vec![0x80; PIECE * 2];
            raw[PIECE..PIECE + 4].copy_from_slice(&(RAW ^ mask).to_le_bytes());
            let stream = encoded(&raw, DEFAULT);
            assert_eq!(stream.len(), raw.len() + 12);
            assert_eq!(decoded(&stream, DEFAULT).unwrap(), raw);
        }
        for pattern in [
            &b"sample text. "[..],
            &[
                0x48, 0x8b, 0x05, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 8, 0xe8, 0xf0, 0xff, 0xff, 0xff,
            ],
            &[0x00, 0x80, 0xbd, 0xe8, 1, 0, 0, 0],
            &[0xff, 0xff, 0, 0xe8, 0, 0, 0, 0],
        ] {
            let raw: Vec<u8> = pattern.iter().copied().cycle().take(PIECE).collect();
            assert_eq!(encoded(&raw, DEFAULT).len(), PIECE + 4);
        }
    }

    #[test]
    fn address_wrap() {
        let start = 3 * START - 4;
        let data = [0xe8, 1, 2, 3, 4, 0xe9, 5, 6, 7, 8];
        let code = dis_filter(&data, START);
        let mut stream = words(&[4, 0, CODE, data.len() as u32, code.len() as u32]);
        stream.extend_from_slice(&code);
        let mut out = Vec::new();
        let mut reader = DispackReader::new(stream.as_slice(), DEFAULT);
        reader.address = start;
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, [&[0; 4][..], &data].concat());
        assert_eq!(advance(start, 5), START + 1);
    }

    #[test]
    fn corrupt_headers_and_short_reads() {
        for header in [
            &[3, 0][..],
            &[DEFAULT as u32 + 1, 0],
            &[4, RAW, 1],
            &[5, 0],
            &[4, CODE, 0, 75],
            &[4, CODE, DEFAULT as u32 + 1, 76],
            &[4, CODE, 0, max_encoded(DEFAULT) as u32 + 1],
            &[4, RAW, u32::MAX],
            &[4, CODE, DEFAULT as u32, max_encoded(DEFAULT) as u32],
        ] {
            assert!(decoded(&words(header), DEFAULT).is_err());
        }
        for tag in (RAW & !15)..=(RAW | 15) {
            assert!(decoded(&words(&[4, tag]), DEFAULT).is_err());
        }
        for n in (1..=100).chain([TAIL_STREAM.len() / 2, TAIL_STREAM.len() - 1]) {
            assert!(decoded(&TAIL_STREAM[..n], DEFAULT).is_err());
        }
        for bit in 0..32 {
            let mut bad = TAIL_STREAM.to_vec();
            bad[8 + bit / 8] ^= 1 << (bit % 8);
            assert!(decoded(&bad, DEFAULT).is_err());
            bad = TAIL_STREAM.to_vec();
            bad[12 + bit / 8] ^= 1 << (bit % 8);
            assert!(decoded(&bad, DEFAULT).is_err());
        }
    }

    #[test]
    fn fragmented_io_and_stream_errors() {
        struct Short<'a>(&'a [u8], usize);

        impl Read for Short<'_> {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                self.1 += 1;
                if self.1.is_multiple_of(11) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let n = dst.len().min(7);
                self.0.read(&mut dst[..n])
            }
        }

        let mut input = CODE_INPUT.to_vec();
        input.extend_from_slice(&[0x77; PIECE]);
        input.extend_from_slice(&RAW.to_le_bytes());
        input.extend_from_slice(&[0; PIECE - 4]);
        input.extend_from_slice(TAIL_INPUT);
        let mut stream = Vec::new();
        encode(&mut Short(&input, 0), &mut stream, DEFAULT).unwrap();
        assert_eq!(stream, encoded(&input, DEFAULT));
        let mut reader = DispackReader::new(Short(&stream, 0), DEFAULT);
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut output = Vec::new();
        reader.read_to_end(&mut output).unwrap();
        assert_eq!(output, input);
        for size in [
            CODE_STREAM.len() - 1,
            CODE_STREAM.len() + 5,
            CODE_STREAM.len() + PIECE + 12,
            stream.len() - 1,
        ] {
            let mut reader = DispackReader::new(&stream[..size], DEFAULT);
            assert!(io::copy(&mut reader, &mut io::sink()).is_err());
        }
    }

    #[test]
    fn full_default_block() {
        let tables = DEFAULT / 1024;
        let count = DEFAULT / 4;
        let size = HEADER + tables * 2 + count;
        let mut data = words(&[
            PIECE as u32,
            CODE,
            DEFAULT as u32,
            size as u32,
            (2 * tables) as u32,
            0,
            count as u32,
        ]);
        data.resize(16 + HEADER, 0);
        data.extend_from_slice(&[0xce, 255].repeat(tables));
        let mut input = data.as_slice().chain(io::repeat(1).take(count as u64));
        decode(
            &mut input,
            &mut io::sink(),
            parse_method("dispack").unwrap().block_size,
        )
        .unwrap();
    }

    #[test]
    fn large_record() {
        let input = CODE_INPUT.repeat(300);
        let start = Instant::now();
        let packed = encoded(&input, DEFAULT);
        let encode_time = start.elapsed();
        let start = Instant::now();
        let restored = decoded(&packed, DEFAULT).unwrap();
        eprintln!(
            "dispack {} => {}, encode {encode_time:?}, decode {:?}",
            input.len(),
            packed.len(),
            start.elapsed()
        );
        assert_eq!(&packed[4..8], &CODE.to_le_bytes());
        assert_eq!(&packed[8..12], &(input.len() as u32).to_le_bytes());
        assert_eq!(restored, input);
        assert!(decoded(&packed, DEFAULT_070).is_err());
        let split = encoded(&input[..200_000], MIN_BLOCK);
        assert_eq!(&split[8..12], &(MIN_BLOCK as u32).to_le_bytes());
        assert_eq!(decoded(&split, MIN_BLOCK).unwrap(), input[..200_000]);
    }
}

use std::io::{self, Read, Write};

use arcmax::codec::rep::{decode::rep_decompress, encode::rep_compress, RepCodec, RepOptions};
use arcmax::codec::traits::{Codec, CodecReport};
use arcmax::error::ArcError;

fn random(n: usize) -> Vec<u8> {
    let mut x = 0x857ca58c_u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn options(block_size: usize, min_match_len: i32) -> RepOptions {
    RepOptions {
        block_size,
        min_match_len,
        ..Default::default()
    }
}

fn encode(mut bytes: &[u8], options: &RepOptions) -> Vec<u8> {
    let mut packed = Vec::new();
    let written = rep_compress(&mut bytes, &mut packed, options).unwrap();
    assert!(bytes.is_empty());
    assert_eq!(written, packed.len() as u64);
    packed
}

fn decode(mut bytes: &[u8]) -> Vec<u8> {
    let mut unpacked = Vec::new();
    let written = rep_decompress(&mut bytes, &mut unpacked).unwrap();
    assert!(bytes.is_empty());
    assert_eq!(written, unpacked.len() as u64);
    unpacked
}

fn round_trip(bytes: &[u8], options: &RepOptions) -> Vec<u8> {
    let packed = encode(bytes, options);
    assert_eq!(decode(&packed), bytes);
    packed
}

fn int(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap())
}

fn words(fields: &[u32]) -> Vec<u8> {
    fields.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn single_byte_fixtures() {
    let one = include_bytes!("fixtures/rep/one.in");
    assert_eq!(decode(include_bytes!("fixtures/rep/arcexe.one.rep")), one);
    assert_eq!(decode(include_bytes!("fixtures/rep/arcmax.one.rep")), one);
}

#[test]
fn basic_and_incompressible() {
    let opts = RepOptions::default();
    for data in [vec![], vec![42], random(10_000), random(2_000_000)] {
        let packed = round_trip(&data, &opts);
        assert!(int(&packed, 0) as usize <= data.len() + data.len() / 50 + 1024);
        assert_eq!(
            packed.len(),
            if data.is_empty() { 8 } else { 20 + data.len() }
        );
        assert_eq!(&packed[packed.len() - 4..], &[0; 4]);
    }
    assert!(round_trip(&vec![0; 1_100_000], &opts).len() < 64);
}

#[test]
fn full_window_at_unaligned_positions() {
    for w in [4096, 5003, 65536] {
        for d in [w - 1, w, w + 1] {
            let mut data = random(d + 113);
            data.extend_from_within(113..113 + 1024);
            let stream = round_trip(&data, &options(w, 32));
            if d > w {
                assert_eq!(int(&stream, 2), 0);
            } else {
                assert_eq!(int(&stream, 2), 1);
                assert_eq!(int(&stream, 3), 1024);
                assert_eq!(int(&stream, 4), d as u32);
            }
        }
    }
}

#[test]
fn distance_threshold_and_minimum_are_inclusive() {
    let opts = RepOptions {
        barrier: 2048,
        smallest_len: 32,
        ..options(8192, 512)
    };
    for (d, n, count) in [(2047, 511, 0), (2047, 512, 1), (2048, 32, 1), (4096, 31, 0)] {
        let mut data = random(d);
        data.extend_from_within(..n);
        let packed = round_trip(&data, &opts);
        assert_eq!(int(&packed, 2), count);
    }
}

#[test]
fn previous_full_block_remains_addressable_after_new_literals() {
    let window = (8 << 20) + 257;
    let mut data = random(window + 17);
    data.extend_from_within(17..17 + 65536);
    let stream = round_trip(&data, &options(window, 512));
    let second = &stream[8 + int(&stream, 1) as usize..];
    assert_eq!(int(second, 1), 1);
    assert_eq!(int(second, 2), 65536);
    assert_eq!(int(second, 3), window as u32);
    assert_eq!(int(second, 4), 274);
}

#[test]
fn many_wraps_and_cross_block_copies() {
    let pattern = random(8191);
    let mut data = pattern.repeat(2200);
    data.extend_from_slice(&pattern[..299]);
    let stream = round_trip(&data, &options(8191, 64));
    assert!(stream.len() < 8450);
    let mut pos = 4;
    let mut blocks = 0;
    while int(&stream[pos..], 0) > 0 {
        let size = int(&stream[pos..], 0) as usize;
        assert_eq!(int(&stream[pos..], 1), 1);
        assert_eq!(int(&stream[pos..], 3), 8191);
        pos += size + 4;
        blocks += 1;
    }
    assert_eq!(blocks, 3);
}

#[test]
fn block_larger_than_history_and_wrapping_overlap() {
    let mut stream = words(&[5, 8, 0, 0, 15, 0, 7]);
    stream.extend_from_slice(b"1234567");
    stream.extend(words(&[32, 2, 11, 10, 5, 4, 0, 0, 0, 0]));
    assert_eq!(decode(&stream), b"1234567345673456735673567356");
    let mut huge = words(&[u32::MAX, 21, 1, 10, 1, 1, 0]);
    huge.push(7);
    assert_eq!(decode(&huge), [7; 11]);
}

fn sample() -> Vec<u8> {
    let mut data = words(&[2, 23, 1, 6, 2, 2, 1]);
    data.extend(b"abc");
    data.extend([0; 4]);
    data
}

fn assert_invalid(data: &[u8]) {
    let result = rep_decompress(&mut &*data, &mut io::sink());
    assert!(
        matches!(result, Err(ArcError::Codec { codec: "rep", .. })),
        "{result:?}"
    );
}

#[test]
fn truncation_and_end_marker() {
    let data = sample();
    assert_eq!(decode(&data), b"ababababc");
    for n in 0..data.len() {
        if [0, 4, data.len() - 4].contains(&n) {
            assert!(decode(&data[..n]).len() <= 9);
        } else {
            assert_invalid(&data[..n]);
        }
    }
    let mut joined = [data.as_slice(), b"next"].concat();
    let mut tail = &joined[..];
    let mut codec = RepCodec::new(RepOptions::default());
    let report = codec.decompress(&mut tail, &mut io::sink()).unwrap();
    assert_eq!(
        report,
        CodecReport {
            bytes_in: data.len() as u64,
            bytes_out: 9
        }
    );
    assert_eq!(tail, b"next");
    joined.truncate(4);
    assert!(decode(&joined).is_empty());
}

#[test]
fn malformed_counts_sums_distances_and_signed_fields() {
    for (field, value) in [
        (0, 1),
        (1, 22),
        (1, 24),
        (1, u32::MAX),
        (2, 0),
        (2, u32::MAX),
        (2, i32::MAX as u32),
        (3, u32::MAX),
        (3, 0),
        (4, 0),
        (4, 3),
        (4, u32::MAX),
        (5, 1),
        (5, u32::MAX),
        (6, u32::MAX),
        (6, 2),
        (6, i32::MAX as u32),
    ] {
        let mut data = sample();
        data[4 * field..4 * field + 4].copy_from_slice(&value.to_le_bytes());
        assert_invalid(&data);
    }
    let mut early = sample();
    early[..4].copy_from_slice(&100u32.to_le_bytes());
    early[16..20].copy_from_slice(&3u32.to_le_bytes());
    assert_invalid(&early);
    for field in 0..7 {
        for bit in 0..32 {
            let mut data = sample();
            data[field * 4 + bit / 8] ^= 1 << (bit % 8);
            let _ = rep_decompress(&mut data.as_slice(), &mut Bounded(1024));
        }
    }
}

struct Bounded(usize);

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert!(buf.len() <= 65536);
        self.0 = self
            .0
            .checked_sub(buf.len())
            .ok_or_else(|| io::Error::other("stop"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn enormous_match_stops_at_io_error() {
    let mut data = sample();
    data[12..16].copy_from_slice(&i32::MAX.to_le_bytes());
    let mut sink = Bounded(131074);
    assert!(matches!(
        rep_decompress(&mut data.as_slice(), &mut sink),
        Err(ArcError::Io(_))
    ));
    assert_eq!(sink.0, 0);
}

struct Bytewise<'a>(&'a [u8]);

impl Read for Bytewise<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = bytes.len().min(1);
        self.0.read(&mut bytes[..n])
    }
}

#[test]
fn reports_short_io_and_invalid_options() {
    let plain = random(9801);
    let mut packed = Vec::new();
    let mut codec = RepCodec::new(RepOptions::default());
    assert_eq!(codec.name(), "rep");
    let report = codec.compress(&mut Bytewise(&plain), &mut packed).unwrap();
    assert_eq!(
        report,
        CodecReport {
            bytes_in: plain.len() as u64,
            bytes_out: packed.len() as u64
        }
    );
    let mut decoded = Vec::new();
    let report = codec
        .decompress(&mut Bytewise(&packed), &mut decoded)
        .unwrap();
    assert_eq!(
        report,
        CodecReport {
            bytes_in: packed.len() as u64,
            bytes_out: plain.len() as u64
        }
    );
    assert_eq!(decoded, plain);
    for w in [0, i32::MAX as usize + 1] {
        assert!(matches!(
            rep_compress(&mut &[][..], &mut Vec::new(), &options(w, 512)),
            Err(ArcError::Codec { codec: "rep", .. })
        ));
    }
}

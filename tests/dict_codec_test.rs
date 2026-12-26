use std::io::{self, Read, Write};

use arcmax::codec::dict::{decode::dict_decompress, encode::dict_compress, DictCodec, DictOptions};
use arcmax::codec::traits::{Codec, CodecReport};
use arcmax::error::ArcError;

fn low() -> DictOptions {
    DictOptions {
        min_weak_chars: 10,
        min_large_cnt: 60,
        min_medium_cnt: 20,
        min_small_cnt: 8,
        ..Default::default()
    }
}

fn packed(data: &[u8], opts: &DictOptions) -> Vec<u8> {
    let mut stream = Vec::new();
    let mut input = data;
    let size = dict_compress(&mut input, &mut stream, opts).unwrap();
    assert!(input.is_empty());
    assert_eq!(size as usize, stream.len());
    stream
}

fn plain(mut stream: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let size = dict_decompress(&mut stream, &mut data).unwrap();
    assert!(stream.is_empty());
    assert_eq!(size as usize, data.len());
    data
}

fn round_trip(data: &[u8], opts: &DictOptions) -> Vec<u8> {
    let stream = packed(data, opts);
    assert_eq!(plain(&stream), data);
    stream
}

fn size(stream: &[u8]) -> i32 {
    i32::from_le_bytes(stream[..4].try_into().unwrap())
}

fn frame(data: &[u8]) -> Vec<u8> {
    let mut stream = (data.len() as i32).to_le_bytes().to_vec();
    stream.extend_from_slice(data);
    stream
}

fn invalid(stream: &[u8]) {
    let r = dict_decompress(&mut &*stream, &mut io::sink());
    assert!(
        matches!(r, Err(ArcError::Codec { codec: "dict", .. })),
        "{r:?}"
    );
}

#[test]
fn single_byte_fixtures() {
    let one = include_bytes!("fixtures/dict/one.in");
    assert_eq!(plain(include_bytes!("fixtures/dict/arcexe.one.dict")), one);
    assert_eq!(plain(include_bytes!("fixtures/dict/arcmax.one.dict")), one);
}

#[test]
fn empty_one_binary_and_every_byte() {
    let opts = DictOptions::default();
    assert!(round_trip(&[], &opts).is_empty());
    assert_eq!(size(&round_trip(b"x", &opts)), -1);
    let bytes: Vec<_> = (0..=255).collect();
    assert_eq!(size(&round_trip(&bytes, &opts)), -256);
    round_trip(&bytes.repeat(200), &opts);
    let mut seed = 0x5f03b2a7u32;
    let random: Vec<_> = (0..95000)
        .map(|_| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        })
        .collect();
    assert_eq!(size(&round_trip(&random, &opts)), -95000);
}

#[test]
fn forced_blocks_store_threshold_and_zero_option() {
    let mut opts = DictOptions {
        min_compression: 0,
        ..Default::default()
    };
    let stream = round_trip(b"hi", &opts);
    assert_eq!(size(&stream), 260);
    opts.min_compression = -1;
    assert_eq!(packed(b"hi", &opts), stream);
    opts.min_compression = 13000;
    assert_eq!(size(&round_trip(b"hi", &opts)), -2);
    opts.min_compression = 13001;
    assert_eq!(packed(b"hi", &opts), stream);
    opts.block_size = 0;
    assert!(matches!(
        dict_compress(&mut &[][..], &mut Vec::new(), &opts),
        Err(ArcError::Codec { codec: "dict", .. })
    ));
}

#[test]
fn every_raw_code_is_escaped() {
    let mut data: Vec<_> = (0..=255).collect();
    data.extend(b" example example words example   ".repeat(300));
    let stream = round_trip(&data, &low());
    assert!(size(&stream) > 0);
    let kinds = &stream[4..260];
    assert!(kinds.iter().any(|&n| n > 1));
    assert!(!kinds.contains(&1));
    let end = 260 + kinds.iter().map(|&n| n as usize).sum::<usize>();
    let esc = stream[end + 1];
    let body = &stream[end + 2..];
    assert!(body.windows(2).any(|w| w == [esc, esc]));
    assert!(body
        .windows(2)
        .any(|w| w[0] == esc && kinds[w[1] as usize] != 0));
}

fn diverse_text() -> Vec<u8> {
    let mut data = Vec::new();
    for i in 0..790u32 {
        let mut state = (i + 1).wrapping_mul(2654435761);
        for _ in 0..10 {
            data.push(b'a' + (state % 26) as u8);
            state /= 26;
        }
        data.push(b' ');
    }
    data.repeat(55)
}

#[test]
fn encoder_uses_both_widths_and_is_deterministic() {
    let data = diverse_text();
    let opts = low();
    let stream = round_trip(&data, &opts);
    assert_eq!(stream, packed(&data, &opts));
    assert!(size(&stream) > 0);
    let kinds = &stream[4..260];
    assert!(kinds.iter().any(|&n| (2..=254).contains(&n)));
    assert!(!kinds.contains(&255));
    assert!(kinds.iter().filter(|&&b| b == 1).count() >= 2);
    assert_eq!(stream[260], 0);
}

#[test]
fn multilingual_and_split_words_decode_as_individual_frames() {
    let data = "ёжик café 東京 สวัสดี 🌕 écriture文字 punctuation!? ".repeat(600);
    let opts = DictOptions {
        block_size: 4001,
        ..low()
    };
    let stream = round_trip(data.as_bytes(), &opts);
    let mut rest = stream.as_slice();
    for part in data.as_bytes().chunks(opts.block_size) {
        let (frame, next) = rest.split_at(4 + size(rest).unsigned_abs() as usize);
        assert_eq!(plain(frame), part);
        rest = next;
    }
    assert!(rest.is_empty());
}

fn crossing(esc: u8) -> Vec<u8> {
    let mut block = vec![0; 256 + 512];
    block[2] = 1;
    block[3] = 2;
    block[5] = 1;
    block[512] = 255;
    block[513] = 2;
    block.extend(b"ab|");
    block.extend([b'|'; 255]);
    block.extend(b"car|t|ke|");
    block.extend([b'|'; 254]);
    block.push(esc);
    block.extend([5, 0, 5, 1, 5, 2, esc, 42]);
    block
}

#[test]
fn keeps_cross_leads_empty_codes_and_escape_overrides() {
    for esc in [2, 3, 7] {
        let mut block = crossing(esc);
        assert_eq!(plain(&frame(&block)), b"cartcake*");
        if esc != 3 {
            block.push(3);
            assert_eq!(plain(&frame(&block)), b"cartcake*ab");
        }
    }
    let mut full = vec![0; 256];
    full[0] = 255;
    full.extend([77; 255]);
    full.extend([46, 1, 0]);
    assert_eq!(plain(&frame(&full)), [77; 255]);
}

#[test]
fn malformed_tables_and_block_lengths() {
    for value in [0, i32::MIN, i32::MAX, -(256 << 20) - 1] {
        invalid(&value.to_le_bytes());
    }
    let mut first = crossing(7);
    first[256] = 1;
    invalid(&frame(&first));
    let mut missing = crossing(7);
    missing.truncate(missing.len() - 10);
    invalid(&frame(&missing));
    for b in [2, 5, 7] {
        let mut trailing = crossing(7);
        trailing.push(b);
        invalid(&frame(&trailing));
    }
    for n in 1..258 {
        invalid(&frame(&vec![0; n]));
    }
    let mut no_keeps = vec![0; 256];
    no_keeps[37] = 1;
    invalid(&frame(&no_keeps));
}

#[test]
fn every_truncation_and_bit_flips() {
    let data = frame(&crossing(3));
    for end in 1..data.len() {
        invalid(&data[..end]);
    }
    for i in 0..data.len() * 8 {
        let mut changed = data.clone();
        changed[i / 8] ^= 1 << (i % 8);
        let _ = dict_decompress(&mut changed.as_slice(), &mut io::sink());
    }
    let stored = packed(b"stored", &DictOptions::default());
    for end in 1..stored.len() {
        invalid(&stored[..end]);
    }
}

struct Pieces(usize);

impl Write for Pieces {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        assert!(bytes.len() <= 65536);
        self.0 += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn long_string_bomb_and_exact_limit() {
    let mut block = vec![0; 512];
    block[1] = 1;
    block.push(0);
    block.extend(vec![42; 1 << 20]);
    block.extend([0; 256]);
    block.push(2);
    block.extend([1, 0].repeat(256));
    let mut out = Pieces(0);
    assert_eq!(
        dict_decompress(&mut frame(&block).as_slice(), &mut out).unwrap(),
        256 << 20
    );
    assert_eq!(out.0, 256 << 20);
    block.extend([1, 0]);
    invalid(&frame(&block));
}

struct Slow<'a>(&'a [u8]);

impl Read for Slow<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(3);
        self.0.read(&mut out[..n])
    }
}

#[test]
fn io_errors_keep_their_kind() {
    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    impl Write for Failed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let opts = DictOptions::default();
    let input = packed(b"bytes", &opts);
    for result in [
        dict_decompress(&mut Failed, &mut io::sink()),
        dict_compress(&mut Failed, &mut io::sink(), &opts),
    ] {
        assert!(matches!(result,Err(ArcError::Io(e)) if e.kind()==io::ErrorKind::PermissionDenied));
    }
    for result in [
        dict_decompress(&mut input.as_slice(), &mut Failed),
        dict_compress(&mut input.as_slice(), &mut Failed, &opts),
    ] {
        assert!(matches!(result,Err(ArcError::Io(e)) if e.kind()==io::ErrorKind::BrokenPipe));
    }
}

#[test]
fn reports_count_all_framing() {
    let mut codec = DictCodec::new(DictOptions {
        block_size: 5000,
        ..low()
    });
    assert_eq!(codec.name(), "dict");
    let data = b"words punctuation; words punctuation, more words".repeat(240);
    let mut stream = Vec::new();
    let report = codec.compress(&mut Slow(&data), &mut stream).unwrap();
    assert_eq!(
        report,
        CodecReport {
            bytes_in: data.len() as u64,
            bytes_out: stream.len() as u64
        }
    );
    let mut sink = Vec::new();
    let report = codec.decompress(&mut Slow(&stream), &mut sink).unwrap();
    assert_eq!(
        report,
        CodecReport {
            bytes_in: stream.len() as u64,
            bytes_out: data.len() as u64
        }
    );
    assert_eq!(sink, data);
}

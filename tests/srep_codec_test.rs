use arcmax::codec::{
    srep::SrepCodec,
    traits::{Codec, Direction},
};
use arcmax::srep::{compress, decompress, HashKind, Method, OutputMode, SrepConfig};
use std::fs;
use std::io::{Cursor, Seek};
use std::path::Path;

const METHODS: [Method; 6] = [
    Method::M0,
    Method::M1,
    Method::M2,
    Method::M3,
    Method::M4,
    Method::M5,
];
const MODES: [OutputMode; 3] = [OutputMode::IoLz, OutputMode::FutureLz, OutputMode::IndexLz];
const HASHES: [HashKind; 6] = [
    HashKind::None,
    HashKind::Md5,
    HashKind::Sha1,
    HashKind::Sha512,
    HashKind::Vmac,
    HashKind::SipHash,
];

fn decode(bytes: &[u8]) -> Result<Vec<u8>, arcmax::srep::SrepError> {
    let mut output = Cursor::new(Vec::new());
    let report = decompress(Cursor::new(bytes), &mut output)?;
    assert_eq!(report.bytes_out, output.position());
    Ok(output.into_inner())
}

fn vectors(root: &Path) -> usize {
    let mut count = 0;
    for producer in ["original", "arcmax", "arcmax-badbase"] {
        for item in fs::read_dir(root.join(producer)).unwrap() {
            let file = item.unwrap().path();
            if file.extension().unwrap() != "srep" {
                continue;
            }
            let name = file
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .split('.')
                .next()
                .unwrap();
            let expected = fs::read(root.join(format!("{name}.in"))).unwrap();
            let actual =
                decode(&fs::read(&file).unwrap()).unwrap_or_else(|e| panic!("{file:?}: {e}"));
            assert!(expected == actual, "{file:?}");
            count += 1;
        }
    }
    count
}

#[test]
fn field_samples() {
    assert_eq!(vectors(Path::new("tests/fixtures/srep")), 11);
}

#[test]
#[ignore]
fn all_vectors() {
    let root = std::env::var_os("ARCMAX_SREP_VECTORS").unwrap();
    let count = vectors(Path::new(&root));
    eprintln!("{count} streams decoded");
    assert!(count >= 152);
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 417u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn roundtrip(data: &[u8], config: SrepConfig) -> Vec<u8> {
    let mut coded = Cursor::new(Vec::new());
    let report = compress(Cursor::new(data), &mut coded, config.clone()).unwrap();
    let n = data.len().div_ceil(config.block_size) as u64;
    assert_eq!(report.blocks_written, n);
    assert_eq!(report.bytes_in, data.len() as u64);
    assert_eq!(report.bytes_out, coded.position());
    let version = match config.output_mode {
        OutputMode::IoLz => 2,
        OutputMode::FutureLz => 3,
        OutputMode::IndexLz => 4,
    };
    assert_eq!(coded.get_ref()[8], version);
    coded.rewind().unwrap();
    let mut plain = Cursor::new(Vec::new());
    let decoded = decompress(&mut coded, &mut plain).unwrap_or_else(|e| panic!("{config:?}: {e}"));
    assert_eq!(decoded.blocks_decoded, n);
    assert_eq!(decoded.bytes_out, report.bytes_in);
    assert_eq!(coded.position(), report.bytes_out);
    assert!(plain.get_ref() == data, "{config:?}");
    coded.into_inner()
}

fn cases() -> Vec<Vec<u8>> {
    let base = noise(4096);
    let mut crooked = base.clone();
    crooked.extend_from_slice(b"!");
    crooked.extend_from_slice(&base[91..]);
    vec![
        vec![],
        vec![17],
        noise(7022),
        vec![0; 12000],
        b"short period".repeat(1100),
        base.repeat(3),
        crooked,
    ]
}

#[test]
fn method_layout_digest_matrix() {
    let corpus = cases();
    for method in METHODS {
        for output_mode in MODES {
            for hash in HASHES {
                check_corpus(
                    &corpus,
                    SrepConfig {
                        method,
                        output_mode,
                        hash,
                        block_size: 4096,
                        ..Default::default()
                    },
                );
            }
        }
    }
}

fn check_corpus(corpus: &[Vec<u8>], config: SrepConfig) {
    for data in corpus {
        let coded = roundtrip(data, config.clone());
        if data.len() >= 8000 {
            assert!(coded.len() < data.len() - 1024, "{config:?} {}", data.len());
        }
    }
}

#[test]
fn option_extremes() {
    let mut data = noise(5000);
    data.extend_from_within(49..4472);
    for method in METHODS {
        for min_match in [1, 16, 32, 64, 511, 513, 1000, 4096] {
            for block_size in [0, 1, 1000, 4096, 16384] {
                check_sizes(
                    &data,
                    SrepConfig {
                        method,
                        min_match,
                        block_size,
                        ..Default::default()
                    },
                );
            }
        }
    }
}

fn check_sizes(data: &[u8], config: SrepConfig) {
    if config.block_size == 0 {
        assert!(compress(Cursor::new(data), Cursor::new(Vec::new()), config).is_err());
        return;
    }
    roundtrip(data, config);
}

#[test]
fn polynomial_collision() {
    let x: Vec<u8> = (0u32..512)
        .map(|i| if i.count_ones() % 2 == 0 { b'A' } else { b'I' })
        .collect();
    let y: Vec<u8> = x.iter().map(|b| b ^ 8).collect();
    let polynomial = |s: &[u8]| {
        s.iter()
            .fold(0u64, |h, &b| h.wrapping_mul(153191).wrapping_add(b as u64))
    };
    assert_eq!(polynomial(&x), polynomial(&y));
    let mut data = noise(12288);
    data[..512].copy_from_slice(&x);
    data[4096..4608].copy_from_slice(&y);
    data[8192..8704].copy_from_slice(&x);
    for method in METHODS {
        roundtrip(
            &data,
            SrepConfig {
                method,
                block_size: 4096,
                hash: HashKind::None,
                ..Default::default()
            },
        );
    }
}

fn word(bytes: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap())
}

#[test]
fn split_source_and_destination() {
    let mut data = noise(16384);
    data.copy_within(1985..6985, 8692);
    for output_mode in MODES {
        let coded = roundtrip(
            &data,
            SrepConfig {
                output_mode,
                block_size: 2048,
                min_match: 128,
                hash: HashKind::SipHash,
                ..Default::default()
            },
        );
        assert!(coded.len() < 12000);
        check_split(&coded, output_mode);
    }
}

fn check_split(coded: &[u8], mode: OutputMode) {
    let offset = match mode {
        OutputMode::IoLz => {
            assert_eq!(word(coded, 40), 0);
            return;
        }
        OutputMode::FutureLz => {
            assert_eq!(word(coded, 40), 16);
            52
        }
        OutputMode::IndexLz => {
            let sizes = coded.len() - 24 - 8 * 4;
            assert_eq!(word(coded, sizes), 16);
            assert_eq!(word(coded, 40), 0);
            sizes - word(coded, coded.len() - 24) as usize
        }
    };
    assert_eq!(word(coded, offset), 1985);
    assert_eq!(word(coded, offset + 4), 8692 - 1985);
    assert_eq!(word(coded, offset + 12).wrapping_add(128), 63);
}

#[test]
fn defaults_and_window() {
    let data = noise(5435).repeat(2);
    let plain = roundtrip(&data, SrepConfig::default());
    assert_eq!(plain, roundtrip(&data, SrepConfig::default()));
    assert_eq!(&plain[8..12], &[2, 1, 0, 0]);
    let seeded = SrepConfig {
        hash: HashKind::SipHash,
        ..Default::default()
    };
    let a = roundtrip(&data, seeded.clone());
    let b = roundtrip(&data, seeded);
    assert_eq!(&a[8..12], &[2, 5, 16, 248]);
    assert_eq!(word(&a, 12), 512);
    assert_ne!(&a[16..32], &b[16..32]);
    assert_eq!(&a[a.len() - 20..], &[0; 20]);
    assert!(a.len() < 6000);
    let small = roundtrip(
        &data,
        SrepConfig {
            method: Method::M0,
            dict_size: 2048,
            ..Default::default()
        },
    );
    assert!(small.len() > data.len());
}

#[test]
fn nonzero_origins_and_marker() {
    let mut source = Cursor::new(noise(2738).repeat(4));
    source.set_position(29);
    let mut coded = Cursor::new(vec![9; 12]);
    coded.set_position(12);
    let report = compress(
        &mut source,
        &mut coded,
        SrepConfig {
            block_size: 4096,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.bytes_in, source.position() - 29);
    assert_ne!(report.matches_written, 0);
    assert_eq!(report.bytes_out, coded.position() - 12);
    coded.get_mut().extend_from_slice(b"trailing");
    coded.set_position(12);
    let mut output = Cursor::new(vec![4; 25]);
    output.set_position(25);
    let report2 = decompress(&mut coded, &mut output).unwrap();
    assert_eq!(report2.bytes_out, report.bytes_in);
    assert_eq!(coded.position(), 12 + report.bytes_out);
    assert_eq!(&output.get_ref()[..25], &[4; 25]);
    assert_eq!(&output.get_ref()[25..], &source.get_ref()[29..]);
}

#[test]
fn plain_reader_writer_and_counts() {
    let mut codec = SrepCodec::new(SrepConfig {
        block_size: 1 << 20,
        output_mode: OutputMode::IndexLz,
        ..Default::default()
    });
    assert_eq!(codec.name(), "srep");
    assert_eq!(codec.options().block_size, 1 << 20);
    for direction in [Direction::Compress, Direction::Decompress] {
        let memory = codec.memory_usage(direction);
        assert!(memory.working_bytes >= 1 << 20 && memory.read_bytes > 0 && memory.write_bytes > 0);
    }
    for data in [vec![], vec![33; 5120], noise(2_320_531).repeat(2)] {
        let mut coded = Vec::new();
        let a = codec.compress(&mut data.as_slice(), &mut coded).unwrap();
        assert_eq!(a.bytes_in, data.len() as u64);
        assert_eq!(a.bytes_out, coded.len() as u64);
        let mut plain = Vec::new();
        let b = codec.decompress(&mut coded.as_slice(), &mut plain).unwrap();
        assert_eq!(b.bytes_in, a.bytes_out);
        assert_eq!(b.bytes_out, a.bytes_in);
        assert!(data == plain);
    }
}

#[test]
fn overlap_beyond_one_mebibyte() {
    let data = b"012345678".repeat(530_000);
    let coded = roundtrip(&data, SrepConfig::default());
    assert!(coded.len() < 1024);
}

fn words(out: &mut Vec<u8>, values: &[u32]) {
    for x in values {
        out.extend_from_slice(&x.to_le_bytes());
    }
}

fn header(version: u8, base: u32) -> Vec<u8> {
    let mut out = Vec::new();
    words(&mut out, &[0x26351817, 0x50455253]);
    out.extend_from_slice(&[version, 1, 0, 240]);
    words(&mut out, &[base]);
    out
}

fn rounded() -> Vec<u8> {
    let mut out = header(1, 4);
    words(&mut out, &[6, 14, 12, 5, 1, 1]);
    out.extend_from_slice(b"abcde!");
    out
}

fn corruptions(stream: &mut [u8], valid: &[usize]) {
    for n in 0..stream.len() {
        assert_eq!(
            decode(&stream[..n]).is_ok(),
            valid.contains(&n),
            "version {} cut {n}",
            stream[8]
        );
    }
    let mut rejected = 0;
    for pos in 0..stream.len() {
        for bit in 0..8 {
            stream[pos] ^= 1 << bit;
            match decode(stream) {
                Ok(data) => assert!(data.len() < 65_536),
                Err(_) => rejected += 1,
            }
            stream[pos] ^= 1 << bit;
        }
    }
    assert!(rejected > stream.len() * 3);
}

#[test]
fn truncations_and_single_bit_flips() {
    let mut v1 = rounded();
    assert_eq!(decode(&v1).unwrap(), b"abcdeabcdeabc!");
    corruptions(&mut v1, &[16]);
    for output_mode in MODES {
        let mut stream = roundtrip(
            &b"abcde".repeat(300),
            SrepConfig {
                output_mode,
                hash: HashKind::SipHash,
                ..Default::default()
            },
        );
        let boundaries = [32, stream.len() - 20];
        let valid = if output_mode == OutputMode::IndexLz {
            &[][..]
        } else {
            &boundaries[..]
        };
        corruptions(&mut stream, valid);
    }
}

fn footer(out: &mut Vec<u8>, total: u64, tail: u32) {
    out.extend_from_slice(&total.to_le_bytes());
    words(out, &[tail, 1, !0x50455253, !0x26351817]);
}

#[test]
fn impossible_extents_and_records() {
    assert!(decode(&header(1, 0)).is_err());
    assert!(decode(&header(4, 512)).is_err());
    for version in [1, 2, 3, 4] {
        reject_sizes(version);
    }
    for (total, tail) in [
        (u64::MAX, 24),
        (16, u32::MAX),
        (0, 23),
        (0, 28),
        (1, 24),
        (1 << 32, 24),
    ] {
        let mut v4 = header(4, 512);
        footer(&mut v4, total, tail);
        assert!(decode(&v4).is_err());
    }
    for record in [
        [0, 1, 16, 0, 0, 0, 0],
        [0, 1, 16, 1, 1, 0, 0],
        [1, 1, 16, 1, u32::MAX, u32::MAX, 0],
        [1, 1, 16, 0, 1, 0, u32::MAX],
        [1, 1, 16, 0, 1, 0, 0],
        [1, 1, 16, 0, 1, 0, u32::MAX - 1],
        [1, 1, 16, 0, u32::MAX, u32::MAX, 0],
    ] {
        let mut v3 = header(3, 1);
        words(&mut v3, &record);
        v3.push(b'z');
        assert!(decode(&v3).is_err());
    }
    let mut overlap = header(3, 2);
    words(&mut overlap, &[4, 8, 32, 0, 3, 0, 0, 1, 3, 0, 0]);
    overlap.extend_from_slice(b"abcd");
    assert!(decode(&overlap).is_err());
    let mut invalid = header(4, 64);
    words(&mut invalid, &[1, 1, 0]);
    invalid.push(0);
    words(&mut invalid, &[16]);
    footer(&mut invalid, 0, 28);
    assert!(decode(&invalid).is_err());
}

fn reject_sizes(version: u8) {
    for sizes in [
        [0, u32::MAX, 0],
        [1, u32::MAX, 0],
        [u32::MAX, u32::MAX, 0],
        [0, 1, u32::MAX],
        [1, 1, 1],
        [2, 1, 0],
    ] {
        let mut stream = header(version, 1);
        words(&mut stream, &sizes);
        stream.extend_from_slice(&[1, 1]);
        if version == 4 {
            words(&mut stream, &[0]);
            footer(&mut stream, 0, 28);
        }
        assert!(decode(&stream).is_err());
    }
}

#[test]
fn wrong_base_recovery_is_stream_wide() {
    let mut v2 = header(2, 64);
    words(&mut v2, &[1, 513, 16, 1, 1, 0, 0]);
    v2.push(88);
    assert_eq!(decode(&v2).unwrap(), vec![88; 513]);
    words(&mut v2, &[1, 65, 16, 1, 1, 0, 0]);
    v2.push(90);
    assert!(decode(&v2).is_err());
}

#[test]
fn digest_fallback_is_transactional() {
    use sha2::{Digest, Sha512};
    let mut stream = header(4, 3);
    stream[9] = 3;
    stream[11] = 48;
    let first = b"prefix";
    let second = b"abcdcdcefghi";
    words(&mut stream, &[6, 6, 0]);
    stream.extend_from_slice(&Sha512::digest(first));
    stream.extend_from_slice(first);
    words(&mut stream, &[9, 12, 0]);
    stream.extend_from_slice(&Sha512::digest(second));
    stream.extend_from_slice(b"abcdefghi");
    words(&mut stream, &[4, 2, 0, 0, 0, 16]);
    footer(&mut stream, 16, 32);
    assert_eq!(decode(&stream).unwrap(), b"prefixabcdcdcefghi");
    stream[16 + 12 + 64 + first.len() + 12] ^= 1;
    let mut output = Cursor::new(Vec::new());
    assert!(decompress(Cursor::new(stream), &mut output).is_err());
    assert!(output.into_inner().is_empty());
}

#[test]
fn digest_exceptions() {
    let mut md5 = header(2, 16);
    md5[9] = 0;
    md5[11] = 244;
    words(&mut md5, &[3, 3, 0]);
    md5.extend_from_slice(b"\x90\x01\x50\x98abc");
    assert_eq!(decode(&md5).unwrap(), b"abc");
    md5[30] ^= 1;
    assert!(decode(&md5).is_err());
    md5[9] = 99;
    assert_eq!(decode(&md5).unwrap(), b"abc");
    md5[9] = 5;
    assert!(decode(&md5).is_err());
    md5[9] = 0;
    md5[10] = 1;
    md5.insert(16, 0);
    assert_eq!(decode(&md5).unwrap(), b"abc");
    md5.remove(16);
    md5[10] = 0;
    md5[11] = 1;
    md5.splice(28..28, [0; 13]);
    assert_eq!(decode(&md5).unwrap(), b"abc");
}

#[test]
fn far_matches_survive_dictionary_turnover() {
    let mut data = noise(1_048_576);
    data.extend_from_within(2137..133209);
    for method in [Method::M3, Method::M4, Method::M5] {
        let coded = roundtrip(
            &data,
            SrepConfig {
                method,
                dict_size: 8192,
                block_size: 262144,
                ..Default::default()
            },
        );
        assert!(coded.len() < 1_049_000, "{method:?} {}", coded.len());
    }
}

#[test]
fn mixed_blocks_and_nonstandard_hints() {
    let mut data = noise(42_573);
    data.copy_within(881..5850, 11_507);
    data.copy_within(3..18_222, 20_531);
    data[800..1207].fill(0);
    for (i, n) in noise(90).into_iter().enumerate() {
        let config = SrepConfig {
            method: METHODS[i % 6],
            block_size: 31 + (n as usize * 29),
            hash: HASHES[(i / 6) % 6],
            output_mode: MODES[(i / 6) % 3],
            min_match: [1, 18, 37, 125, 420, 777, 1537][i % 7],
            chunk_len: [0, 9, 117, usize::MAX][i % 4],
            dict_size: [0, 1, 1111, 8192, usize::MAX][i % 5],
            threads: 0,
            use_mmap: true,
            ..Default::default()
        };
        roundtrip(&data, config);
    }
}

#[test]
fn oversized_options_fail_without_allocating() {
    if usize::BITS <= 32 {
        return;
    }
    for (block_size, min_match) in [(usize::MAX, 512), (1024, usize::MAX)] {
        let cfg = SrepConfig {
            block_size,
            min_match,
            ..Default::default()
        };
        assert!(compress(Cursor::new(b"small"), Cursor::new(Vec::new()), cfg).is_err());
    }
}

#[test]
fn corrupted_digest_and_ambiguous_layout() {
    for hash in [HashKind::Sha512, HashKind::SipHash] {
        let mut coded = roundtrip(
            &noise(4096),
            SrepConfig {
                hash,
                output_mode: OutputMode::IndexLz,
                ..Default::default()
            },
        );
        let digest = 28 + coded[10] as usize;
        coded[digest] ^= 1;
        let mut target = Cursor::new(Vec::new());
        assert!(decompress(Cursor::new(coded), &mut target).is_err());
        assert!(target.into_inner().is_empty());
    }
}

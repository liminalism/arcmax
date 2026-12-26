use arcmax::codec::tornado::decode::decompress;
use std::path::Path;

fn verify_files(folder: &Path, inputs: &Path) {
    let mut count = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let file = entry.unwrap().path();
        if file.extension().is_none_or(|s| s != "tor") {
            continue;
        }
        let name = file.file_name().unwrap().to_str().unwrap();
        let set = name
            .trim_start_matches("arcexe.")
            .split('.')
            .next()
            .unwrap();
        let source = std::fs::read(inputs.join(format!("{set}.in"))).unwrap();
        let encoded = std::fs::read(&file).unwrap();
        let mut out = Vec::new();
        decompress(&mut encoded.as_slice(), &mut out)
            .unwrap_or_else(|e| panic!("{name} after {} bytes: {e}", out.len()));
        let mismatch = out.iter().zip(&source).position(|(a, b)| a != b);
        assert_eq!(mismatch, None, "{name}");
        assert_eq!(out.len(), source.len(), "{name}");
        count += 1;
    }
    assert!(count > 0);
    println!("Verified {count} streams in {}", folder.display());
}

#[test]
fn small_vectors() {
    let dir = Path::new("tests/fixtures/tornado");
    verify_files(dir, dir);
}

#[test]
#[ignore]
fn large_vectors() {
    let folder = std::env::var_os("ARCMAX_TORNADO_BENCH").unwrap();
    let root = Path::new(&folder);
    verify_files(&root.join("arcexe"), root);
    verify_files(&root.join("arcmax"), root);
}

use arcmax::codec::tornado::{
    encode::compress_slice, EntropyKind, Hash3Mode, MatchFinderKind, ParserKind, TornadoCodec,
    TornadoHeader, TornadoOptions,
};
use arcmax::codec::{Codec, Direction};
use arcmax::ArcError;

fn noise(n: usize) -> Vec<u8> {
    let mut state = 0x37f9201bu32;
    (0..n)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn integers(width: usize, n: usize) -> Vec<u8> {
    let mut value = 0xfffffee1u32;
    let mut data = Vec::new();
    for b in noise(n) {
        value = value.wrapping_add(3 + u32::from(b % 9));
        data.extend_from_slice(&value.to_le_bytes()[..width]);
    }
    data
}

fn pack(data: &[u8], options: &TornadoOptions) -> Vec<u8> {
    let mut bytes = Vec::new();
    let size = compress_slice(data, &mut bytes, options).unwrap();
    assert_eq!(size, bytes.len() as u64);
    let header = TornadoHeader::read(&mut bytes.as_slice()).unwrap();
    assert_eq!(header.method, options.entropy);
    assert_eq!(
        header.window as usize,
        options.buffer_size.min(data.len()).max(65536)
    );
    if matches!(options.entropy, EntropyKind::Bit | EntropyKind::Huffman) {
        assert_eq!((bytes.len() - 6) % 4, 0);
        assert!(bytes.ends_with(&[0; 8]));
    }
    bytes
}

fn check(data: &[u8], options: &TornadoOptions) -> usize {
    let bytes = pack(data, options);
    let mut out = Vec::new();
    let mut stream = bytes.as_slice();
    decompress(&mut stream, &mut out).unwrap_or_else(|e| panic!("{options:?}: {e}"));
    assert_eq!(data.len(), out.len(), "{options:?}");
    assert_eq!(
        data.iter().zip(&out).position(|(a, b)| a != b),
        None,
        "{options:?}"
    );
    assert!(stream.is_empty() || stream == [0; 8]);
    bytes.len()
}

#[test]
fn presets_and_roundtrips() {
    assert_eq!(
        TornadoOptions::default(),
        TornadoOptions::preset(5).unwrap()
    );
    assert_eq!(TornadoOptions::store(), TornadoOptions::preset(0).unwrap());
    assert!(matches!(
        TornadoOptions::preset(17),
        Err(ArcError::InvalidMethod(_))
    ));
    let random = noise(35_000);
    let text = b"to everything there is a season and a time for every purpose".repeat(417);
    let runs = [vec![0; 130001], vec![255; 4107], vec![7; 8]].concat();
    let mixed = [
        integers(1, 1200),
        integers(3, 1800),
        integers(4, 2500),
        integers(2, 2200),
    ]
    .concat();
    for level in 0..=16 {
        let options = TornadoOptions::preset(level).unwrap();
        let expected = match level {
            0 => EntropyKind::Store,
            1 => EntropyKind::Byte,
            2 => EntropyKind::Bit,
            3..=4 => EntropyKind::Huffman,
            _ => EntropyKind::Arithmetic,
        };
        assert_eq!(options.entropy, expected);
        for data in [&[][..], &[172], &random, &text, &runs, &mixed] {
            check(data, &options);
        }
    }
}

#[test]
fn table_boundaries_inside_repetitions_and_at_the_end() {
    let prefix = noise(257);
    let series = integers(4, 4096);
    let mut before = prefix.clone();
    before.extend_from_slice(&series[..4]);
    for pair in series.as_chunks::<4>().0.windows(2).take(24) {
        let delta = u32::from_le_bytes(pair[1]).wrapping_sub(u32::from_le_bytes(pair[0]));
        before.extend_from_slice(&delta.to_le_bytes());
    }
    let collision = [
        before,
        noise(17),
        prefix,
        series.clone(),
        integers(2, 701),
        series.clone(),
    ]
    .concat();
    for level in 0..=16 {
        let mut opts = TornadoOptions::preset(level).unwrap();
        opts.buffer_size = 65536;
        check(&collision, &opts);
        let filtered = check(&series, &opts);
        opts.find_tables = false;
        let plain = check(&series, &opts);
        if level >= 3 {
            assert!(filtered < plain, "level {level}, {filtered} versus {plain}");
        } else {
            assert_eq!(filtered, plain);
        }
    }
}

#[test]
fn custom_finders_parsers_and_update_strides() {
    let mut data = noise(777);
    for i in 0..80 {
        data.extend_from_within(i..i + 173);
        data.push(i as u8);
    }
    for (i, parser) in [ParserKind::Greedy, ParserKind::Lazy, ParserKind::Optimal]
        .into_iter()
        .enumerate()
    {
        for min_len in 2..=7 {
            let mut options = TornadoOptions::preset(9).unwrap();
            options.level = None;
            options.parser = parser;
            options.hash3_mode = [Hash3Mode::Disabled, Hash3Mode::Hash2, Hash3Mode::Hash3][i];
            options.hash_size = 16384;
            options.aux_hash_size = 2048;
            options.update_step = 3;
            options.hash_row_width = 9;
            options.fast_bytes = 18;
            for kind in [
                MatchFinderKind::NonCaching,
                MatchFinderKind::Caching {
                    min_len,
                    cycled: true,
                },
                MatchFinderKind::BinaryTree { min_len },
            ] {
                options.match_finder = kind;
                check(&data, &options);
            }
        }
    }
}

#[test]
fn reports_and_stream_boundaries() {
    let mut data = integers(3, 500);
    data.extend(noise(5000));
    for level in 0..=5 {
        let opts = TornadoOptions::preset(level).unwrap();
        let mut codec = TornadoCodec::new(opts.clone());
        assert!(codec.memory_usage(Direction::Compress).working_bytes > 0);
        let mut bytes = Vec::new();
        let report = codec.compress(&mut data.as_slice(), &mut bytes).unwrap();
        assert_eq!(report.bytes_in, data.len() as u64);
        assert_eq!(report.bytes_out, bytes.len() as u64);
        assert_eq!(bytes, pack(&data, &opts));
        let padding = if (2..=4).contains(&level) { 8 } else { 0 };
        bytes.extend_from_slice(b"next stream");
        let mut reader = bytes.as_slice();
        let mut out = Vec::new();
        let report = codec.decompress(&mut reader, &mut out).unwrap();
        assert_eq!(report.bytes_in as usize, bytes.len() - reader.len());
        assert_eq!(report.bytes_out as usize, data.len());
        assert_eq!(reader.len(), padding + 11);
        assert_eq!(out, data);
        assert!(codec.memory_usage(Direction::Decompress).working_bytes <= 262144);
    }
}

#[test]
fn more_than_one_input_block_and_history_wraps() {
    let mut data = integers(3, 370_000);
    data.extend_from_within(1_000_000..1_080_000);
    let mut opts = TornadoOptions::preset(11).unwrap();
    opts.buffer_size = 65539;
    let mut codec = TornadoCodec::new(opts);
    let mut stream = Vec::new();
    let encoded = codec.compress(&mut data.as_slice(), &mut stream).unwrap();
    assert_eq!(encoded.bytes_in as usize, data.len());
    let mut out = Vec::new();
    let decoded = codec.decompress(&mut stream.as_slice(), &mut out).unwrap();
    assert_eq!(decoded.bytes_in, encoded.bytes_out);
    assert_eq!(out.iter().zip(&data).position(|(a, b)| a != b), None);
    assert_eq!(out.len(), data.len());
}

#[test]
fn truncated_and_flipped_streams() {
    let data = [noise(59), b"the same phrase the same phrase".repeat(3)].concat();
    let mut bounded = [0; 4096];
    for level in [0, 1, 2, 3, 5, 16] {
        let mut bytes = pack(&data, &TornadoOptions::preset(level).unwrap());
        for n in 0..bytes.len() {
            let mut target = &mut bounded[..];
            let result = decompress(&mut &bytes[..n], &mut target);
            if result.is_ok() {
                let used = 4096 - target.len();
                assert_eq!(&bounded[..used], data, "{n} bytes at level {level}");
            }
        }
        for i in 0..bytes.len() * 8 {
            bytes[i / 8] ^= 1 << (i % 8);
            let _ = decompress(&mut bytes.as_slice(), &mut bounded.as_mut_slice());
            bytes[i / 8] ^= 1 << (i % 8);
        }
    }
}

#[test]
fn malformed_headers_controls_and_intervals() {
    for input in [
        &[5, 2, 1, 0, 0, 0][..],
        &[1, 5, 1, 0, 0, 0],
        &[4, 1, 1, 0, 0, 0],
        &[2, 8, 1, 0, 0, 0],
        &[0, 4, 0, 0, 0, 0],
        &[1, 4, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0],
        &[1, 4, 1, 0, 0, 0, 4, 0, 0, 0, 65, 0, 0],
        &[4, 2, 255, 255, 255, 255, 0, 255, 255, 255, 255],
    ] {
        assert!(decompress(&mut &input[..], &mut std::io::sink()).is_err());
    }
    let mut stream = pack(b"tiny", &TornadoOptions::default());
    stream[2..6].fill(255);
    let mut out = Vec::new();
    decompress(&mut stream.as_slice(), &mut out).unwrap();
    assert_eq!(out, b"tiny");
}

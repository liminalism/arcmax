use arcmax::codec::traits::{Codec, Direction};
use arcmax::codec::tta::{
    compress_tta_native, decompress_tta_native, decompress_tta_native_stream,
};
use arcmax::codec::{TtaCodec, TtaOptions};
use arcmax::codec::tta as archive;
use std::time::Instant;

#[path = "fixtures/tta/vectors.rs"]
mod vectors;

use vectors::{checksum, original, Bytewise};

fn encode(mut bytes: &[u8], opts: TtaOptions) -> Vec<u8> {
    let mut output = Vec::new();
    compress_tta_native(&mut bytes, &mut output, &opts).unwrap();
    output
}

fn roundtrip(src: &[u8], opts: TtaOptions) -> Vec<u8> {
    let encoded = encode(src, opts);
    let decoded = decompress_tta_native(&encoded, Some(usize::MAX)).unwrap();
    assert_eq!(decoded, src, "{opts:?}");
    encoded
}

fn options(level: u8, num_chan: u8, word_size: u8, raw_data: u8) -> TtaOptions {
    TtaOptions {
        level,
        num_chan,
        word_size,
        raw_data,
        is_float: word_size > 24,
        ..Default::default()
    }
}

#[test]
fn matches_reference_streams() {
    vectors::good_vectors(|name, packed, original| {
        let decoded = decompress_tta_native(packed, None).unwrap();
        assert_eq!(decoded, original, "{name}");
        let mut out = Vec::new();
        decompress_tta_native_stream(&mut Bytewise(packed), &mut out).unwrap();
        assert_eq!(out, original, "{name}");
        if !name.contains('.') && name.starts_with("wav")
            || matches!(
                name,
                "rgb.m3" | "pcm24loud.m3" | "pcm16s_odd" | "noise" | "one" | "text"
            )
        {
            let auto = encode(original, TtaOptions::default());
            assert_eq!(auto.len(), packed.len(), "{name}");
            assert_eq!(auto, packed, "{name}");
        }
    });
}

#[test]
fn three_frames() {
    let input: Vec<u8> = (0..700001u64)
        .map(|i| {
            let x = i as f64;
            let noise = ((i * 2654435761) >> 13) & 3;
            (128.0 + 60.0 * (x * 0.01).sin() * (x * 0.0007).sin() + noise as f64) as u8
        })
        .collect();
    assert_eq!(checksum(&input), 0x21338f0c);
    for (level, size, crc) in [
        (1, 240482, 0xc639a886),
        (2, 211624, 0x7973d77b),
        (3, 192506, 0xe10a6386),
    ] {
        let opts = options(level, 1, 8, 0);
        let packed = roundtrip(&input, opts);
        assert_eq!(packed.len(), size);
        assert_eq!(checksum(&packed), crc);
        let mut bytewise = Vec::new();
        compress_tta_native(&mut Bytewise(&input), &mut bytewise, &opts).unwrap();
        assert_eq!(bytewise, packed);
    }
}

#[test]
fn options_and_unsupported_layouts() {
    assert!(decompress_tta_native(&[], Some(usize::MAX))
        .unwrap()
        .is_empty());
    let defaults = TtaOptions::default();
    let bytes = b"tiny";
    for opts in [
        options(0, 1, 8, 0),
        TtaOptions {
            is_float: false,
            ..options(3, 1, 32, 0)
        },
        TtaOptions {
            is_float: true,
            ..options(1, 2, 24, 1)
        },
    ] {
        let packed = roundtrip(bytes, opts);
        assert_eq!(packed[..4], [0; 4]);
    }
    assert!(compress_tta_native(&mut &bytes[..], &mut Vec::new(), &options(0, 1, 8, 2)).is_err());
    let packed = roundtrip(
        bytes,
        TtaOptions {
            is_float: true,
            ..defaults
        },
    );
    assert_eq!(packed[..4], [3, 1, 1, 32]);
    let packed = roundtrip(
        bytes,
        TtaOptions {
            num_chan: 2,
            level: 255,
            ..defaults
        },
    );
    assert_eq!(packed[..4], [3, 0, 2, 8]);
    let packed = roundtrip(
        bytes,
        TtaOptions {
            word_size: 12,
            offset: u32::MAX,
            ..defaults
        },
    );
    assert_eq!(packed[..8], [3, 0, 1, 12, 4, 0, 0, 0]);
    assert_eq!(packed.len(), 12);
    let packed = roundtrip(
        &original("wav16s"),
        TtaOptions {
            skip_header: true,
            ..defaults
        },
    );
    assert_eq!(packed[..8], [3, 0, 2, 16, 0, 0, 0, 0]);
}

fn noise(n: usize, mut state: u32) -> Vec<u8> {
    (0..n)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 8) as u8
        })
        .collect()
}

fn lengths(level: u8, channels: u8, bits: u8) {
    let stride = channels as usize * bits.div_ceil(8) as usize;
    let input = noise(39 * stride + 3, 0xcb654432);
    for raw in 0..=1 {
        let opts = options(level, channels, bits, raw);
        for n in [0, stride - 1, stride, stride + 1, input.len()] {
            roundtrip(&input[..n], opts);
        }
        roundtrip(&vec![0; stride * 80 + 1], opts);
    }
}

#[test]
fn channel_and_sample_boundaries() {
    for level in 1..=3 {
        for bits in [8, 16, 24, 32] {
            for channels in [1, 2, 3, 6, 255] {
                lengths(level, channels, bits);
            }
        }
    }
    for bits in [1, 9, 17, 25] {
        lengths(3, 2, bits);
    }
}

#[test]
fn full_scale_and_float_patterns() {
    let patterns = [
        0u32,
        0x80000000,
        1,
        0x807fffff,
        0x80800000,
        0x7f800000,
        0xff800000,
        0x7fc12345,
        0xff800001,
        u32::MAX,
    ];
    let floats: Vec<_> = patterns.iter().flat_map(|t| t.to_le_bytes()).collect();
    let square24 = [0, 0, 128, 255, 255, 127].repeat(4000);
    let square16 = [0, 128, 255, 127].repeat(4000);
    for level in 1..=3 {
        for raw in 0..=1 {
            roundtrip(&square24, options(level, 1, 24, raw));
            roundtrip(&square16, options(level, 1, 16, raw));
            roundtrip(&floats.repeat(400), options(level, 2, 32, raw));
            roundtrip(&original("floatspecial"), options(level, 2, 32, raw));
        }
    }
}

#[test]
fn around_frame_limit() {
    let bytes = (1 << 18) * 4;
    let input = vec![0; bytes + 5];
    for raw in 0..=1 {
        let opts = options(1, 2, 16, raw);
        for n in [bytes - 1, bytes, bytes + 1, bytes + 5] {
            let packed = roundtrip(&input[..n], opts);
            let declared = u32::from_le_bytes(packed[8..12].try_into().unwrap());
            assert_eq!(declared as usize, n.min(bytes));
        }
    }
}

#[test]
fn tails_inside_stream() {
    for raw in 0..=1 {
        let opts = options(2, 2, 16, raw);
        let mut input = Vec::new();
        let mut stream = encode(&[], opts);
        for bytes in [&[0; 521][..], &[5, 7, 9], &noise(401, 91), &[0; 1002]] {
            input.extend_from_slice(bytes);
            stream.extend_from_slice(&encode(bytes, opts)[8..]);
        }
        assert_eq!(decompress_tta_native(&stream, None).unwrap(), input);
    }
}

#[test]
fn malformed_vectors() {
    for name in [
        "frame_huge",
        "offset_huge",
        "packed_huge",
        "packed_too_small",
        "panic_k",
        "trunc_frame_len",
        "trunc_header",
        "trunc_offset",
        "trunc_packed",
        "trunc_packed_len",
        "trunc_prefix",
    ] {
        let bytes = std::fs::read(format!("tests/fixtures/tta/bad.{name}.tta")).unwrap();
        assert!(
            decompress_tta_native(&bytes, Some(usize::MAX)).is_err(),
            "{name}"
        );
    }
    let valid = std::fs::read("tests/fixtures/tta/arcexe.wav16s.tta").unwrap();
    for (at, value) in [(0, 4), (1, 4), (1, 1), (2, 0), (3, 0), (3, 32)] {
        let mut bad = valid.clone();
        bad[at] = value;
        assert!(decompress_tta_native(&bad, None).is_err());
    }
    let odd = std::fs::read("tests/fixtures/tta/arcexe.pcm16s_odd.tta").unwrap();
    assert!(decompress_tta_native(&odd[..odd.len() - 1], None).is_err());
}

fn check_corruption(bytes: &[u8]) {
    if let Ok(result) = decompress_tta_native(bytes, Some(usize::MAX)) {
        assert!(result.len() <= bytes.len() * 32);
    }
}

#[test]
fn truncations_flips_and_random_payloads() {
    for raw in 0..=1 {
        let opts = TtaOptions {
            offset: 4,
            ..options(3, 2, 16, raw)
        };
        let good = encode(&[0; 205], opts);
        for n in 0..good.len() {
            let result = decompress_tta_native(&good[..n], None);
            assert_eq!(result.is_ok(), matches!(n, 0 | 12), "{raw} at {n}");
        }
        for i in 0..good.len() * 8 {
            let mut bad = good.clone();
            bad[i / 8] ^= 1 << (i % 8);
            check_corruption(&bad);
        }
        for seed in 1..=400 {
            let mut random = good[..12].to_vec();
            random.extend_from_slice(&noise(seed, seed as u32));
            check_corruption(&random);
            let mut random = good[..if raw == 1 { 16 } else { 20 }].to_vec();
            random.extend_from_slice(&noise(seed, seed as u32));
            check_corruption(&random);
        }
    }
}

#[test]
fn codec_and_archive_exports() {
    let bytes = original("wav16s_list");
    for opts in [
        archive::TtaOptions::default(),
        options(1, 2, 24, 1),
        options(0, 0, 0, 0),
    ] {
        let mut codec = TtaCodec::new(opts);
        assert_eq!(codec.name(), "tta");
        assert_eq!(codec.options(), opts);
        assert!(codec.memory_usage(Direction::Compress).read_bytes > 0);
        assert!(codec.memory_usage(Direction::Decompress).working_bytes > 0);
        let mut packed = Vec::new();
        let mut out = Vec::new();
        let f = codec.compress(&mut &bytes[..], &mut packed).unwrap();
        let r = codec.decompress(&mut &packed[..], &mut out).unwrap();
        assert_eq!(out, bytes);
        assert_eq!(
            (f.bytes_in, f.bytes_out),
            (bytes.len() as u64, packed.len() as u64)
        );
        assert_eq!((r.bytes_out, r.bytes_in), (f.bytes_in, f.bytes_out));
        assert_eq!(
            archive::decompress_tta_native(&packed, None).unwrap(),
            bytes
        );
    }
}

#[test]
#[ignore]
fn throughput() {
    let source = original("wav16s")[44..].repeat(113);
    for level in 1..=3 {
        let opts = options(level, 2, 16, 0);
        let mut encoded = Vec::with_capacity(source.len());
        let mut output = Vec::with_capacity(source.len());
        let repeats = 4;
        let mib = repeats as f64 * source.len() as f64 / 1048576.0;
        let start = Instant::now();
        for _ in 0..repeats {
            encoded.clear();
            archive::compress_tta_native(&mut &source[..], &mut encoded, &opts).unwrap();
        }
        let enc = mib / start.elapsed().as_secs_f64();
        let start = Instant::now();
        for _ in 0..repeats {
            output.clear();
            archive::decompress_tta_native_stream(&mut &encoded[..], &mut output).unwrap();
        }
        let dec = mib / start.elapsed().as_secs_f64();
        assert_eq!(output, source);
        eprintln!("TTA m{level} encode {enc:.1}, decode {dec:.1} MiB/s");
    }
}

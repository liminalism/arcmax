use arcmax::codec::mm::{compress_mm_native, decompress_mm_native};
use arcmax::codec::traits::{Codec, Direction};
use arcmax::codec::{MmCodec, MmOptions};
use arcmax::error::ArcError;
use std::time::Instant;

#[path = "fixtures/mm/vectors.rs"]
mod vectors;

use vectors::{fixture, Bytewise};

fn encode(mut src: &[u8], opts: &MmOptions) -> Vec<u8> {
    let mut out = Vec::new();
    compress_mm_native(&mut src, &mut out, opts).unwrap();
    out
}

fn decode(mut src: &[u8]) -> Result<Vec<u8>, ArcError> {
    let mut out = Vec::new();
    decompress_mm_native(&mut src, &mut out)?;
    Ok(out)
}

#[test]
fn matches_reference_streams() {
    vectors::good_vectors(|name, encoded, original| {
        assert_eq!(decode(encoded).unwrap(), original, "{name}");
        let mut out = Vec::new();
        decompress_mm_native(&mut Bytewise(encoded), &mut out).unwrap();
        assert_eq!(out, original, "{name}");
        if name.matches('.').count() == 2 || name.contains(".s.") {
            let options = MmOptions {
                skip_header: name.contains(".s."),
                ..Default::default()
            };
            let auto = encode(original, &options);
            assert_eq!(auto.get(..7), encoded.get(..7), "{name}");
            assert_eq!(auto, encoded, "{name}");
        }
    });
}

#[test]
fn detection_and_explicit_defaults() {
    let defaults = MmOptions::default();
    for mode in [0, 1, 2, 3, 9] {
        let options = MmOptions { mode, ..defaults };
        assert_eq!(&encode(&fixture("rgb.in"), &options)[..3], &[1, 3, 8]);
        assert_eq!(
            &encode(&fixture("pcm16s_odd.in"), &options)[..4],
            &[1, 2, 16, 1]
        );
        assert_eq!(
            &encode(&fixture("wav32m.in")[44..], &options)[..4],
            &[1, 1, 32, 0]
        );
        assert_eq!(
            &encode(&fixture("wav16s.in"), &options)[..4],
            &[1, 2, 16, 44]
        );
    }
    assert_eq!(
        &encode(
            b"a",
            &MmOptions {
                is_float: true,
                ..defaults
            }
        )[..3],
        &[1, 1, 32]
    );
    assert_eq!(
        &encode(
            b"a",
            &MmOptions {
                num_chan: 4,
                ..defaults
            }
        )[..3],
        &[1, 4, 8]
    );
    assert!(matches!(
        compress_mm_native(
            &mut &b"x"[..],
            &mut Vec::new(),
            &MmOptions {
                reorder: 2,
                ..defaults
            }
        ),
        Err(ArcError::InvalidMethod(_))
    ));
}

fn data(n: usize) -> Vec<u8> {
    let mut seed = 153u32;
    (0..n)
        .map(|_| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        })
        .collect()
}

fn roundtrip(src: &[u8], opts: MmOptions) {
    let encoded = encode(src, &opts);
    assert_eq!(decode(&encoded).unwrap(), src);
    if src.is_empty() {
        assert!(encoded.is_empty());
        return;
    }
    assert_eq!(
        &encoded[3..7],
        &opts.offset.min(src.len() as u32).to_le_bytes()
    );
    if src.len() < 65536 || (opts.num_chan == 3 && opts.reorder == 1) {
        let mut short = Vec::new();
        compress_mm_native(&mut Bytewise(src), &mut short, &opts).unwrap();
        assert_eq!(short, encoded);
    }
}

fn frame_boundaries(num_chan: u8, word_size: u8, reorder: u8) {
    let frame = num_chan as usize * word_size.div_ceil(8) as usize;
    let opts = MmOptions {
        num_chan,
        word_size,
        reorder,
        offset: 3,
        ..Default::default()
    };
    let bytes = data(3 + 5 * frame + 1);
    for n in [0, 1, 3, 2 + frame, 3 + frame, 4 + frame, bytes.len()] {
        roundtrip(&bytes[..n], opts);
    }
    roundtrip(
        &bytes,
        MmOptions {
            offset: u32::MAX,
            ..opts
        },
    );
}

#[test]
fn whole_partial_and_multiple_chunks() {
    for channels in [1, 2, 3, 6, 255] {
        for bits in [1, 12, 23, 32, 40, 41, 255] {
            frame_boundaries(channels, bits, 0);
            frame_boundaries(channels, bits, 1);
        }
    }
    let bytes = data((1 << 20) + 123);
    for (num_chan, word_size) in [(2, 16), (3, 24), (255, 32), (6, 40)] {
        for reorder in [0, 1] {
            roundtrip(
                &bytes,
                MmOptions {
                    num_chan,
                    word_size,
                    reorder,
                    offset: 2,
                    ..Default::default()
                },
            );
        }
    }
}

#[test]
fn malformed_and_truncated() {
    for name in [
        "trunc_header",
        "trunc_prefix",
        "trunc_padding",
        "offset_huge",
    ] {
        assert!(matches!(
            decode(&fixture(&format!("bad.{name}.mm"))),
            Err(ArcError::Codec { codec: "mm", .. })
        ));
    }
    let valid = fixture("arcexe.wav24s.mm");
    for (at, value) in [(0, 7), (0, 8), (0, 9), (1, 0), (2, 0)] {
        let mut invalid = valid.clone();
        invalid[at] = value;
        assert!(decode(&invalid).is_err());
    }
    let bytes = encode(
        &data(127),
        &MmOptions {
            num_chan: 2,
            word_size: 24,
            offset: 20,
            ..Default::default()
        },
    );
    for n in 0..bytes.len() {
        let result = decode(&bytes[..n]);
        if (1..30).contains(&n) {
            assert!(result.is_err(), "{n}");
        } else {
            assert_eq!(result.unwrap().len(), n.saturating_sub(10));
        }
    }
    for i in 0..56 {
        let mut mutated = bytes.clone();
        mutated[i / 8] ^= 1 << (i % 8);
        if let Ok(out) = decode(&mutated) {
            assert!(out.len() <= bytes.len());
        }
    }
}

#[test]
fn codec_accounting() {
    let src = fixture("wav16s_list.in");
    let mut codec = MmCodec::new(MmOptions::default());
    assert_eq!(codec.name(), "mm");
    assert_eq!(codec.options(), MmOptions::default());
    assert!(codec.memory_usage(Direction::Compress).read_bytes >= 1 << 20);
    assert!(codec.memory_usage(Direction::Decompress).working_bytes >= 65536);
    let mut encoded = Vec::new();
    let mut out = Vec::new();
    let forward = codec.compress(&mut &src[..], &mut encoded).unwrap();
    let reverse = codec.decompress(&mut &encoded[..], &mut out).unwrap();
    assert_eq!(src, out);
    assert_eq!(
        (forward.bytes_in, forward.bytes_out),
        (src.len() as u64, encoded.len() as u64)
    );
    assert_eq!(
        (reverse.bytes_out, reverse.bytes_in),
        (forward.bytes_in, forward.bytes_out)
    );
}

#[test]
#[ignore]
fn throughput() {
    let source = fixture("wav16s.in")[44..].repeat(81);
    for (num_chan, word_size) in [(2, 16), (3, 24)] {
        let options = MmOptions {
            num_chan,
            word_size,
            ..Default::default()
        };
        let mut encoded = Vec::with_capacity(source.len() + 32);
        let mut recovered = Vec::with_capacity(source.len());
        let repeats = 64;
        let mib = repeats as f64 * source.len() as f64 / 1048576.0;
        let start = Instant::now();
        for _ in 0..repeats {
            encoded.clear();
            compress_mm_native(&mut &source[..], &mut encoded, &options).unwrap();
        }
        let enc = mib / start.elapsed().as_secs_f64();
        let start = Instant::now();
        for _ in 0..repeats {
            recovered.clear();
            decompress_mm_native(&mut &encoded[..], &mut recovered).unwrap();
        }
        let dec = mib / start.elapsed().as_secs_f64();
        assert_eq!(recovered, source);
        eprintln!("MM {num_chan}x{word_size} encode {enc:.0}, decode {dec:.0} MiB/s");
    }
}

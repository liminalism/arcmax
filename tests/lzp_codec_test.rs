use arcmax::codec::{
    lzp_codec::{lzp_decode, lzp_encode},
    lzp_freearc::{compress, decode_block, decompress, LzpParams, LzpReader},
    traits::Codec,
    LzpCodec, LzpOptions,
};
use std::{fs, io::Read, path::Path};

fn args(s: &str) -> Vec<String> {
    s.split(':').skip(1).map(String::from).collect()
}

fn native_roundtrip(raw: &[u8], options: LzpOptions) -> Vec<u8> {
    let mut codec = LzpCodec::new(options);
    let mut coded = Vec::new();
    let report = codec.compress(&mut &raw[..], &mut coded).unwrap();
    assert_eq!(report.bytes_out, coded.len() as u64);
    assert_eq!(report.bytes_in, raw.len() as u64);
    let mut out = Vec::new();
    let decoded = codec.decompress(&mut &coded[..], &mut out).unwrap();
    assert_eq!(decoded.bytes_in, report.bytes_out);
    assert_eq!(decoded.bytes_out, report.bytes_in);
    assert_eq!(out, raw);
    coded
}

fn vectors(root: &Path) {
    let manifest = fs::read_to_string(root.join("MANIFEST.tsv")).unwrap();
    for row in manifest.lines().skip(1) {
        let columns: Vec<_> = row.split('\t').collect();
        let file = columns[0];
        let raw = fs::read(root.join(columns[1])).unwrap();
        let coded = fs::read(root.join(file)).unwrap();
        let params = args(columns[2]);
        let mut out = Vec::new();
        if file.starts_with("native.") {
            let opts = LzpOptions::parse(&params).unwrap();
            LzpCodec::new(opts)
                .decompress(&mut &coded[..], &mut out)
                .unwrap_or_else(|e| panic!("{file} {e}"));
            assert!(native_roundtrip(&raw, opts) == coded, "{file}");
        } else {
            let p = LzpParams::parse(&params).unwrap();
            out = decompress(&coded, &p).unwrap_or_else(|e| panic!("{file} {e}"));
            let encoded = compress(&raw, &p).unwrap();
            assert!(decompress(&encoded, &p).unwrap() == raw, "{file}");
        }
        assert!(out == raw, "{file}");
    }
}

#[test]
fn compatibility() {
    vectors(Path::new("tests/fixtures/lzp"));
}

#[test]
fn parameters() {
    let p = LzpParams::parse(&args("lzp:B2M:75%:S4:d16K:H0:L3")).unwrap();
    assert_eq!(p.method_string(), "lzp:2mb:75%:3:h0:d16kb:s4");
    assert_eq!(LzpParams::parse(&args(&p.method_string())).unwrap(), p);
    assert_eq!(LzpParams::default().method_string(), "lzp:8mb:64:h18");
    for s in [
        "h29",
        "h-1",
        "s0",
        "0",
        "l0",
        "b0b",
        "b257m",
        "d1t",
        "%",
        "h",
        "z",
        "é",
        "18446744073709551615g",
    ] {
        assert!(LzpParams::parse(&[s.into()]).is_err(), "{s}");
    }
    for s in ["h29", "m0", "0", "h-1", "m", "h"] {
        assert!(LzpOptions::parse(&[s.into()]).is_err());
    }
    assert_eq!(LzpOptions::default().method_string(), "lzp:m32:h18");
    assert!(lzp_decode(&[], 0, 1, 29).is_err());
    assert!(lzp_encode(&[], 1, 255).is_err());
}

#[test]
fn short_noisy_and_special_bytes() {
    let data = include_bytes!("fixtures/lzp/random.in");
    let mut sets = (0..=64).map(|n| data[..n].to_vec()).collect::<Vec<_>>();
    sets.extend([
        data.to_vec(),
        b"this is an example of repeating text ".repeat(4096),
    ]);
    sets.extend([0xb5, 0xf2, 0xf3, 0x0c, 0xff].map(|b| vec![b; 100_000]));
    for raw in sets {
        native_roundtrip(&raw, LzpOptions::default());
        for (min_len, hash_bits) in [(1, 0), (2, 1), (3, 8), (4, 12), (32, 28)] {
            let p = LzpParams {
                min_len,
                hash_bits,
                block_size: 4096,
                ..Default::default()
            };
            let coded = compress(&raw, &p).unwrap();
            if (1..32).contains(&raw.len()) {
                assert_eq!(coded[..4], (-(raw.len() as i32)).to_le_bytes());
            }
            assert_eq!(decompress(&coded, &p).unwrap(), raw);
        }
    }
}

#[test]
fn native_counts_and_escapes() {
    for (count, tail) in [
        (254, vec![242]),
        (255, vec![243, 12]),
        (256, vec![243, 13]),
        (510, vec![243, 243, 12]),
    ] {
        let data = vec![42; 5 + count + 7];
        let body = lzp_encode(&data, 8, 0).unwrap();
        assert_eq!(body[5], 242);
        assert_eq!(body[6..], tail);
        assert_eq!(lzp_decode(&body, data.len(), 8, 0).unwrap(), data);
    }
    let raw = [1, 2, 3, 4, 242, 242];
    let coded = lzp_encode(&raw, 8, 0).unwrap();
    assert_eq!(coded, [1, 2, 3, 4, 242, 242, 12]);
    assert_eq!(lzp_decode(&coded, 6, 8, 0).unwrap(), raw);
    assert_eq!(
        lzp_decode(&[1, 2, 3, 4, 5, 242, 13, 242, 13], 5, 0, 0).unwrap(),
        [1, 2, 3, 4, 5]
    );
    assert!(lzp_decode(&[1, 2, 3, 4, 5, 242, 13, 242, 14], 6, 0, 0).is_err());
    let body = lzp_encode(&[0; 32], 0, 28).unwrap();
    assert_eq!(lzp_decode(&body, 32, 0, 28).unwrap(), [0; 32]);
}

#[test]
fn freearc_escape_requires_equal_context() {
    let p = LzpParams::default();
    for equal in [true, false] {
        let mut raw = vec![42; 12];
        if !equal {
            raw[1] = 41;
        }
        raw.push(0xb5);
        raw.extend([99; 500]);
        let encoded = compress(&raw, &p).unwrap();
        assert_eq!(encoded[16], 0xb5);
        assert_eq!(encoded.last() == Some(&255), equal);
        assert_eq!(decompress(&encoded, &p).unwrap(), raw);
    }
}

#[test]
fn freearc_length_digits_and_barrier() {
    for (extra, tail) in [
        (0, vec![1]),
        (253, vec![254]),
        (254, vec![1, 0]),
        (507, vec![254, 0]),
        (508, vec![1, 0, 0]),
    ] {
        for (barrier, base) in [(6, 32), (7, 64)] {
            let p = LzpParams {
                barrier,
                ..Default::default()
            };
            let raw = vec![9; 12 + base + extra];
            let coded = compress(&raw, &p).unwrap();
            assert_eq!(coded[16], 0xb5);
            assert_eq!(coded[17..], tail);
            assert_eq!(decompress(&coded, &p).unwrap(), raw);
        }
    }
    let p = LzpParams {
        min_ratio_percent: 5,
        ..Default::default()
    };
    assert_eq!(compress(&[1; 100], &p).unwrap().len(), 104);
}

#[test]
fn streaming_passes_stored_bytes_directly() {
    let p = LzpParams {
        block_size: 64,
        ..Default::default()
    };
    let mut raw = include_bytes!("fixtures/lzp/random.in")[..64].to_vec();
    raw.extend([0; 128]);
    raw.extend([1; 12]);
    let coded = compress(&raw, &p).unwrap();
    let mut input = coded.as_slice();
    let mut byte = [0];
    LzpReader::new(&mut input, p).read_exact(&mut byte).unwrap();
    assert_eq!(input.len(), coded.len() - 5);
    let reader = LzpReader::new(&coded[..], p);
    let mut result = Vec::new();
    let mut reader = std::io::BufReader::with_capacity(3, reader);
    while reader.read(&mut byte).unwrap() > 0 {
        result.push(byte[0]);
    }
    assert_eq!(result, raw);
}

#[test]
fn malformed() {
    let p = LzpParams {
        block_size: 128,
        hash_bits: 4,
        ..Default::default()
    };
    for n in [0, i32::MIN, -129, (256 << 20) + 1, i32::MAX] {
        assert!(decompress(&n.to_le_bytes(), &p).is_err());
    }
    for tail in [&[0xb5][..], &[0xb5, 0], &[0xb5, 254], &[0xb5, 255, 0]] {
        assert!(decode_block(&[&[1; 12][..], tail].concat(), &p).is_err());
    }
    for tail in [&[242][..], &[242, 243], &[242, 243, 13]] {
        assert!(lzp_decode(&[&[1; 5][..], tail].concat(), 10, 1, 0).is_err());
    }
    assert!(lzp_decode(&[1; 4], 3, 1, 0).is_err());
    assert!(lzp_decode(&[1; 4], 5, 1, 0).is_err());
    let mut bomb = vec![0; 5];
    bomb.push(0xf2);
    bomb.extend(std::iter::repeat_n(0xf3, 200000));
    bomb.push(12);
    assert!(lzp_decode(&bomb, 100, 32, 0).is_err());
    assert!(lzp_decode(&[1, 2, 3, 4, 5, 242, 14], 100, usize::MAX, 0).is_err());
    let mut codec = LzpCodec::new(LzpOptions {
        min_match: 4,
        hash_size_log: 4,
    });
    assert!(codec
        .decompress(&mut &u64::MAX.to_le_bytes()[..], &mut Vec::new())
        .is_err());
    let raw = [0xb5, 0xf2, 0xff, 1, 2, 3, 4, 5].repeat(16);
    let mut native = Vec::new();
    codec.compress(&mut &raw[..], &mut native).unwrap();
    for (free, mut stream) in [(true, compress(&raw, &p).unwrap()), (false, native)] {
        let mut decode = |bytes: &[u8]| {
            if free {
                return decompress(bytes, &p);
            }
            let mut result = Vec::new();
            codec.decompress(&mut &bytes[..], &mut result)?;
            Ok(result)
        };
        for n in 0..stream.len() {
            assert!(decode(&stream[..n]).is_err() || free && n == 0);
            for bit in 0..8 {
                stream[n] ^= 1 << bit;
                if let Ok(out) = decode(&stream) {
                    assert!(out.len() <= if free { 128 } else { 65536 });
                }
                stream[n] ^= 1 << bit;
            }
        }
    }
}

use arcmax::codec::{
    grzip_native::{
        compress_blocks, compress_reader, compress_stream, decompress_stream, GrzipReader,
    },
    traits::Codec,
    GrzipCodec, GrzipOptions, GrzipParams,
};
use std::{fs, io::Read, path::Path};

fn args(method: &str) -> Vec<String> {
    method.split(':').skip(1).map(String::from).collect()
}

fn native(raw: &[u8], options: GrzipOptions) -> Vec<u8> {
    let mut codec = GrzipCodec::new(options);
    let mut bytes = Vec::new();
    let mut input = raw;
    let report = codec.compress(&mut input, &mut bytes).unwrap();
    assert_eq!(report.bytes_in, raw.len() as u64);
    assert_eq!(report.bytes_out, bytes.len() as u64);
    let mut output = Vec::new();
    let decoded = codec.decompress(&mut &bytes[..], &mut output).unwrap();
    assert_eq!(decoded.bytes_in, report.bytes_out);
    assert_eq!(decoded.bytes_out, report.bytes_in);
    assert!(output == raw);
    bytes
}

fn vectors(root: &Path) {
    let manifest = fs::read_to_string(root.join("MANIFEST.tsv")).unwrap();
    let mut count = 0;
    for row in manifest.lines().skip(1) {
        let columns: Vec<_> = row.split('\t').collect();
        let file = columns[0];
        let encoded = fs::read(root.join(file)).unwrap();
        let raw = fs::read(root.join(columns[1])).unwrap();
        let params = args(columns[2]);
        let decoded = if file.starts_with("native.") {
            let options = GrzipOptions::parse(&params).unwrap();
            let mut out = Vec::new();
            GrzipCodec::new(options)
                .decompress(&mut &encoded[..], &mut out)
                .unwrap_or_else(|e| panic!("{file}: {e}"));
            assert!(native(&raw, options) == encoded, "{file}");
            out
        } else {
            let p = GrzipParams::parse(&params).unwrap();
            let new = compress_blocks(&raw, &p).unwrap();
            assert!(decompress_stream(&new).unwrap() == raw, "{file}");
            decompress_stream(&encoded).unwrap_or_else(|e| panic!("{file}: {e}"))
        };
        assert!(decoded == raw, "{file}");
        count += 1;
    }
    assert!(count > 0);
}

#[test]
fn compatibility() {
    vectors(Path::new("tests/fixtures/grzip"));
}

fn field(data: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

#[test]
fn filter_sizes() {
    let cases = [
        ("rec16", 898, 896, 3),
        ("rec32", 5391, 5374, 4),
        ("planes2", 3537, 3537, 1),
        ("planes4", 4887, 4891, 2),
    ];
    for (name, arc, old, filter) in cases {
        let data = fs::read(format!("tests/fixtures/grzip/{name}.in")).unwrap();
        let params = GrzipParams::parse(&["d".into()]).unwrap();
        let free = compress_blocks(&data, &params).unwrap();
        let blocks = compress_stream(&data, GrzipOptions::default()).unwrap();
        for (stream, reference) in [(free, arc), (blocks, old)] {
            assert!(decompress_stream(&stream).unwrap() == data);
            assert_eq!(field(&stream, 4), -2);
            assert_eq!(field(&stream, 8), filter);
            assert!(
                stream.len().abs_diff(reference) * 100 <= reference,
                "{name} {} vs {reference}",
                stream.len()
            );
        }
    }
}

#[test]
fn free_and_native_parameters() {
    let (params, method) =
        GrzipParams::parse_with_method(&args("grzip:i3:m2:d:h8:a:s:16kb:t4:l0")).unwrap();
    assert_eq!(method, "grzip:16kb:m2:l0:h8:s:a:d:t4:i3");
    assert_eq!(GrzipParams::parse(&args(&method)).unwrap(), params);
    assert_eq!(
        GrzipParams::parse_with_method(&args("grzip:a:p"))
            .unwrap()
            .1,
        "grzip:8mb:m1:l:d"
    );
    assert_eq!(
        GrzipParams::default().method_string(),
        "grzip:8mb:m1:l32:h15"
    );
    for (m, flags) in [(1, 0), (2, 4), (3, 2), (4, 6)] {
        let p = GrzipParams::parse(&args(&format!("grzip:m{m}:b4K:s:a:l1:h26:d:t4:i3"))).unwrap();
        assert_eq!(p.mode, flags | (1 << 16) | (26 << 8));
        assert_eq!(p.block_size, 4096);
        assert_eq!(GrzipParams::parse(&args(&p.method_string())).unwrap(), p);
        let p = GrzipParams::parse(&args(&format!("grzip:2mb:m{m}:l"))).unwrap();
        assert_eq!(p.mode, flags | 9);
        assert_eq!(p.method_string(), format!("grzip:2mb:m{m}:l"));
    }
    assert_eq!(
        GrzipParams::parse(&args("grzip:p"))
            .unwrap()
            .method_string(),
        "grzip:8mb:m1:l:d"
    );
    assert_eq!(
        GrzipParams::parse(&args("grzip:d:s:64:h0")).unwrap().mode,
        64 << 16
    );
    assert_eq!(
        GrzipParams::parse(&args("grzip:l0:h0")).unwrap().mode,
        (32767 << 16) | 9
    );
    for s in [
        "m0", "m5", "m-1", "b0k", "h27", "l32768", "i", "t-1", "l-1", "zz", "",
    ] {
        assert!(GrzipParams::parse(&[s.into()]).is_err(), "{s}");
    }
    for mode in [-1, 16, 240, 27 << 8] {
        assert!(compress_stream(&[1; 256], GrzipOptions { mode }).is_err());
        assert!(GrzipOptions::parse(&[mode.to_string()]).is_err());
    }
    assert_eq!(
        GrzipOptions::parse(&["6".into()]).unwrap().method_string(),
        "grzip:6"
    );
    assert_eq!(GrzipOptions::parse(&[]).unwrap().mode, 0);
    assert!(GrzipOptions::parse(&args("grzip:m1:l")).is_err());
}

#[test]
fn all_combinations() {
    let noise = include_bytes!("fixtures/grzip/random.in");
    let mut sets: Vec<_> = [0, 1, 7, 8, 31, 32, 33, 1023, 1024, 1025]
        .into_iter()
        .map(|n| noise[..n].to_vec())
        .collect();
    sets.extend([
        vec![0; 1025],
        (0..=255).collect::<Vec<_>>().repeat(8),
        b"ababc".repeat(500),
        b"These words are for a compression test. ".repeat(64),
        noise[..4096].to_vec(),
    ]);
    for n in 0..4 {
        sets.push(
            (0..2048 + n)
                .map(|i| ((i / 4) >> (8 * (i % 4))) as u8)
                .collect(),
        );
    }
    for mode in [0, 2, 4, 6] {
        for pred in [0, (32 << 16) | (15 << 8)] {
            let options = GrzipOptions { mode: mode | pred };
            for data in &sets {
                let wire = native(data, options);
                if !data.is_empty() {
                    assert!(wire.len() <= data.len() + 8 + 28);
                    if data.len() < 32 {
                        assert_eq!(field(&wire, 12), -1);
                    }
                }
            }
        }
    }
}

#[test]
fn lzp_extremes_and_header_agreement() {
    let input = b"nontrivial sample stream ".repeat(5000);
    for min in [0, 1, 2, 3, 32, 32767] {
        for bits in [0, 1, 12, 26] {
            let mode = (min << 16) | (bits << 8) | 1;
            let encoded = compress_stream(&input, GrzipOptions { mode }).unwrap();
            assert!(decompress_stream(&encoded).unwrap() == input);
            let word = if field(&encoded, 4) == -1 {
                field(&encoded, 8)
            } else {
                field(&encoded, 4)
            };
            if bits == 26 {
                assert_eq!((word >> 8) & 255, 24);
                assert_eq!(word >> 16, min);
            }
        }
    }
}

#[test]
fn block_readers_and_boundaries() {
    let params = GrzipParams::parse(&args("grzip:1kb:m3:l")).unwrap();
    let input = b"123456789".repeat(1000);
    let encoded = compress_blocks(&input, &params).unwrap();
    let mut rest = encoded.as_slice();
    for chunk in input.chunks(1024) {
        assert_eq!(field(rest, 0) as usize, chunk.len());
        let size = 28 + field(rest, 16) as usize;
        assert!(size <= 28 + chunk.len());
        rest = &rest[size..];
    }
    assert!(rest.is_empty());
    let mut reader = GrzipReader::new(&encoded[..]);
    let mut data = Vec::new();
    let mut part = [0; 7];
    loop {
        let n = reader.read(&mut part).unwrap();
        if n == 0 {
            break;
        }
        data.extend_from_slice(&part[..n]);
    }
    assert_eq!(data, input);
    let mut written = Vec::new();
    let options = GrzipOptions {
        mode: (32 << 16) | (15 << 8) | 7,
    };
    let limit = (8 << 20) - 512;
    let mut source = std::io::repeat(1).take(limit + 31);
    compress_reader(&mut source, &mut written, options).unwrap();
    assert_eq!(field(&written, 0) as u64, limit);
    let second = 28 + field(&written, 16) as usize;
    assert_eq!(field(&written, second), 31);
    assert_eq!(field(&written, second + 4), -1);
    assert_eq!(
        decompress_stream(&written).unwrap(),
        vec![1; limit as usize + 31]
    );
}

fn block(raw: i32, mode: i32, aux: i32, data: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    for n in [raw, mode, aux, 0, data.len() as i32, 0, 0] {
        result.extend_from_slice(&n.to_le_bytes());
    }
    result.extend_from_slice(data);
    result
}

fn replace(data: &mut [u8], offset: usize, value: i32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn invalid_headers_and_counts() {
    let valid = compress_stream(&[0; 128], GrzipOptions { mode: 1 }).unwrap();
    assert_eq!(field(&valid, 4), 1);
    for (offset, n) in [
        (0, -1),
        (0, 0),
        (0, 127),
        (0, (8 << 20) - 511),
        (4, -3),
        (4, 27 << 8),
        (8, -1),
        (8, 129),
        (12, -1),
        (12, 128),
        (12, 1 << 30),
        (12, (1 << 30) + 129),
        (16, 0),
        (16, 1000000),
        (20, 1),
        (24, -1),
    ] {
        let mut broken = valid.clone();
        replace(&mut broken, offset, n);
        assert!(decompress_stream(&broken).is_err(), "{offset} {n}");
    }
    let mut wrong = valid.clone();
    replace(&mut wrong, 4, 3);
    replace(&mut wrong, 12, 128);
    assert!(decompress_stream(&wrong).is_err());
    let mut stream = native(&[1; 128], GrzipOptions { mode: 4 });
    for n in [0, 127, 129, u64::MAX] {
        stream[..8].copy_from_slice(&n.to_le_bytes());
        assert!(GrzipCodec::new(GrzipOptions::default())
            .decompress(&mut &stream[..], &mut Vec::new())
            .is_err());
    }
    for data in [
        block(9, -1, 0, &[0; 8]),
        block(9, -1, -1, &[0; 8]),
        block(9, -1, 1, &[0; 8]),
        block(1, -2, 0, &[0; 56]),
        block(1, -2, 5, &[0; 56]),
        block(5, -2, 1, &[0; 5]),
    ] {
        assert!(decompress_stream(&data).is_err());
    }
    let mut bomb = vec![0; 5];
    bomb.push(0xf2);
    bomb.extend([0xf3; 80]);
    bomb.push(0x0c);
    assert!(decompress_stream(&block(100, -1, 32 << 16, &bomb)).is_err());
    let mut sparse = block(5, -1, 26 << 8, &[1; 5]);
    assert_eq!(decompress_stream(&sparse).unwrap(), [1; 5]);
    replace(&mut sparse, 8, 27 << 8);
    assert!(decompress_stream(&sparse).is_err());
}

#[test]
fn nested_limits() {
    let leaf = block(1, -1, 0, &[1]);
    let pair = [leaf.clone(), leaf.clone()].concat();
    assert_eq!(decompress_stream(&block(2, -2, 1, &pair)).unwrap(), [1; 2]);
    assert!(decompress_stream(&block(1, -2, 1, &pair)).is_err());
    assert!(decompress_stream(&block(3, -2, 1, &pair)).is_err());
    assert!(decompress_stream(&block(2, -2, 1, &pair[..pair.len() - 1])).is_err());
    assert!(decompress_stream(&block(2, -2, 1, &[pair, vec![0]].concat())).is_err());
    let mut deep = leaf.clone();
    for raw in 2..=12 {
        deep.extend_from_slice(&leaf);
        deep = block(raw, -2, 1, &deep);
    }
    assert!(decompress_stream(&deep).is_err());
}

#[test]
fn truncations_and_mutations() {
    let raw = b"a run of bytes that will repeat ".repeat(6);
    for mode in [1, 3, 5, 7, 32 << 16 | 1] {
        let mut wire = compress_stream(&raw, GrzipOptions { mode }).unwrap();
        for i in 1..wire.len() {
            assert!(decompress_stream(&wire[..i]).is_err());
            if i > 28 {
                let mut shortened = wire[..i].to_vec();
                replace(&mut shortened, 16, i as i32 - 28);
                assert!(decompress_stream(&shortened).is_err());
            }
        }
        for i in 0..wire.len() {
            for bit in 0..8 {
                wire[i] ^= 1 << bit;
                if let Ok(out) = decompress_stream(&wire) {
                    assert!(out.len() <= ((8 << 20) - 512));
                }
                wire[i] ^= 1 << bit;
            }
        }
    }
}

#[test]
fn parallel_and_streaming_paths_agree_across_blocks() {
    let data: Vec<u8> = (0..700_000u32)
        .flat_map(|i| (i.wrapping_mul(i) >> 7).to_le_bytes())
        .collect();
    let params = GrzipParams {
        block_size: 50_000,
        mode: 7,
    };
    let coded = compress_blocks(&data, &params).unwrap();
    let mut joined = Vec::new();
    for chunk in data.chunks(params.block_size) {
        joined.extend(compress_blocks(chunk, &params).unwrap());
    }
    assert!(coded == joined);
    assert!(decompress_stream(&coded).unwrap() == data);
    let mut streamed = Vec::new();
    GrzipReader::new(&coded[..])
        .read_to_end(&mut streamed)
        .unwrap();
    assert!(streamed == data);
    assert!(decompress_stream(&coded[..coded.len() - 1]).is_err());
}

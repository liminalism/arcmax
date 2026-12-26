use arcmax::{
    codec::{Filter, FotFilter, FotMode, FotOptions},
    method::Method,
};

fn options(text: &str) -> FotOptions {
    let Method::Fot(opts) = text.parse().unwrap() else {
        panic!("not fot")
    };
    opts
}

#[test]
fn canonical_method() {
    for (input, canonical) in [
        ("fot:viterbi", "fot"),
        ("fot:Greedy", "fot:fast"),
        ("fot:k0:nocase:fast", "fot:fast:nocase:k0"),
        ("fot:nocase", "fot:nocase"),
        ("fot:k0", "fot:k0"),
        ("fot:case", "fot:case"),
    ] {
        let opts = options(input);
        let text = Method::Fot(opts).to_string();
        assert_eq!(text, canonical);
        assert_eq!(options(&text), opts);
    }
    assert_eq!(options("fot"), FotOptions::default());
    assert_eq!(options("fot:fast").mode, FotMode::Greedy);
    assert_eq!(options("fot:case").mode, FotMode::CaseOnly);
    assert!(!options("fot:k0").adaptive);
    assert!(!options("fot:nocase").case_fold);
    for invalid in ["fot:case:fast", "fot:k12", "fot:other"] {
        assert!(invalid.parse::<Method>().is_err());
    }
}

#[cfg(not(feature = "fot-encode"))]
#[test]
fn missing_features() {
    let mut filter = FotFilter::default();
    let err = filter.encode(b"text", &mut Vec::new()).unwrap_err();
    assert!(err.to_string().contains("fot-encode"));
    #[cfg(not(feature = "fot-decode"))]
    assert!(filter
        .decode(b"", &mut Vec::new())
        .unwrap_err()
        .to_string()
        .contains("fot-decode"));
}

#[cfg(feature = "fot-decode")]
#[test]
fn frozen_v1_vectors() {
    for (stream, plain) in [
        (
            &b"FOTF\x01\x01\x0e\0\0\0\0\0\0\0\0\x7f\x80\0\xfe\xff"[..],
            &b"fromimplvailed"[..],
        ),
        (
            b"FOTF\x01\x05\x04\0\0\0\0\0\0\0\x01\x7f\x80\0\0\x7f",
            b"Impl",
        ),
        (
            b"FOTF\x01\x06\x06\0\0\0\0\0\0\0\x1d\x02 hi\x1c a\x1b\x1c",
            b" HI A\x1c",
        ),
    ] {
        let mut out = vec![42];
        FotFilter::default().decode(stream, &mut out).unwrap();
        assert_eq!(out[0], 42);
        assert_eq!(&out[1..], plain);
    }
}

#[cfg(feature = "fot-decode")]
#[test]
fn every_long_rank_is_bounded() {
    let mut stream = b"FOTF\x01\x01\x18\0\0\0\0\0\0\0\0\0\0".to_vec();
    let mut out = Vec::new();
    for code in 0x8000u16..=0xffff {
        out.clear();
        stream[15..].copy_from_slice(&code.to_be_bytes());
        let result = FotFilter::default().decode(&stream, &mut out);
        if code >= 0xff00 {
            assert!(result.is_err() && out.is_empty());
            continue;
        }
        assert!((1..=24).contains(&out.len()));
        assert_eq!(result.is_ok(), out.len() == 24);
    }
}

#[cfg(feature = "fot-decode")]
#[test]
fn malformed_headers_and_escapes() {
    for payload in [
        &[0x1b][..],
        &[0x1b, 0],
        &[0x1c],
        &[0x1c, 32],
        &[0x1d, 128],
        &[0x1d, 1, 97],
        &[0x1d, 2, 97, 65],
        &[0x1d, 127, 32, 97],
    ] {
        let mut stream = b"FOTF\x01\x06\x04\0\0\0\0\0\0\0".to_vec();
        stream.extend(payload);
        assert!(FotFilter::default()
            .decode(&stream, &mut Vec::new())
            .is_err());
    }
    for payload in [
        &[0, 128][..],
        &[129],
        &[1, 128, 128, 0],
        &[1, 1, 255, 255],
        &[1, 1, 0, 0],
        &[2, 1, 128, 0, 1, 129, 0],
        &[2, 1, 128, 0, 2, 128, 0],
    ] {
        let mut stream = b"FOTF\x01\x01\0\0\0\0\0\0\0\0".to_vec();
        stream.extend(payload);
        assert!(FotFilter::default()
            .decode(&stream, &mut Vec::new())
            .is_err());
    }
    for len in [1u64 << 31, u64::MAX] {
        let mut stream = b"FOTF\x01\x05".to_vec();
        stream.extend(len.to_le_bytes());
        stream.extend([0, 127]);
        let mut out = Vec::new();
        assert!(FotFilter::default().decode(&stream, &mut out).is_err());
        assert!(out.capacity() <= 32);
    }
}

#[cfg(feature = "fot-encode")]
mod encoding {
    use super::*;
    use arcmax::method::CodecPipeline;

    fn roundtrip(method: &str, data: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        FotFilter::new(options(method))
            .encode(data, &mut encoded)
            .unwrap();
        let mut decoded = Vec::new();
        FotFilter::default().decode(&encoded, &mut decoded).unwrap();
        assert!(data == decoded, "{method}, {} bytes", data.len());
        encoded
    }

    #[test]
    fn arbitrary_bytes() {
        use rand::{rngs::StdRng, RngCore, SeedableRng};
        let mut binary = vec![0; 131073];
        StdRng::seed_from_u64(123).fill_bytes(&mut binary);
        let mut mixed = b"The quick brown fox jumps over the lazy dog.\r\n".repeat(4000);
        mixed.extend(0..=255);
        mixed.extend_from_slice(b"\xff\x80\xed\xa0\x80\x1b\x1c\x1d");
        for data in [
            vec![],
            vec![b'Q'],
            vec![0],
            vec![255],
            (0..=255).collect(),
            binary,
            mixed,
            b"abc\r\nCamelCase HTTPServer ID42 \x1b\x1c\x1d\r\n\xff\xc0".repeat(42),
            "漢字 かな 한글 العربية 🦀🙂 MixedCase\r\n"
                .as_bytes()
                .repeat(100),
            format!(
                "camelCase{}Run {} {}",
                "A".repeat(512),
                "Z".repeat(127),
                "V".repeat(128)
            )
            .into_bytes(),
            vec![b'x'; 65536 * 3 + 1],
        ] {
            for method in [
                "fot",
                "fot:fast",
                "fot:case",
                "fot:k0",
                "fot:nocase",
                "fot:fast:nocase:k0",
            ] {
                roundtrip(method, &data);
            }
        }
    }

    #[test]
    fn exercise_modes() {
        let input = b"The implementation of the function in the application.\n".repeat(1000);
        let packed = roundtrip("fot", &input);
        assert_eq!(packed[5], 5);
        assert!(packed[14] > 0);
        assert_eq!(roundtrip("fot:k0", &input)[14], 0);
        assert_eq!(roundtrip("fot:nocase", &input)[5], 1);
        assert_eq!(roundtrip("fot:fast", &input)[5], 5);
        assert_eq!(roundtrip("fot", &[0; 256])[5], 0);
        let case = roundtrip("fot:case", b" Hello HTTP xY\x1d");
        assert_eq!(case[5], 6);
        assert_eq!(&case[14..], b"\x1c hello\x1d\x04 http x\x1cy\x1b\x1d");
    }

    fn bounded(stream: &[u8]) -> bool {
        let mut out = Vec::new();
        let ok = FotFilter::default().decode(stream, &mut out).is_ok();
        assert!(out.len() <= 24 * stream.len());
        assert!(out.capacity() <= 48 * stream.len() + 8);
        ok
    }

    #[test]
    fn every_cut_and_single_bit_flip() {
        let text = b"The implementation is in the application.\r\n".repeat(26);
        for stream in [
            roundtrip("fot", &text),
            roundtrip("fot:case", b" ONE capWord\x1c"),
            roundtrip("fot", &[0, 1, 2, 3]),
        ] {
            for end in 0..stream.len() {
                assert!(!bounded(&stream[..end]));
            }
            let mut bad = stream.clone();
            for bit in 0..8 * bad.len() {
                bad[bit / 8] ^= 1 << (bit % 8);
                bounded(&bad);
                bad[bit / 8] ^= 1 << (bit % 8);
            }
        }
    }

    #[test]
    fn framed_across_chunks() {
        let data = b"The quick brown fox jumped.\r\n".repeat(4000);
        for method in [
            "fot:fast",
            "fot:nocase:k0+lzma2:d1m",
            "fot:case+ppmd:o6:mem4m",
        ] {
            let mut stream = Vec::new();
            CodecPipeline::new(method.parse().unwrap())
                .with_block_size(16384)
                .compress(&data[..], &mut stream)
                .unwrap();
            let mut out = Vec::new();
            CodecPipeline::new(Method::Store)
                .decompress(&stream[..], &mut out)
                .unwrap();
            assert!(out == data);
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn archive_roundtrips() {
        use arcmax::archive::{
            ArchiveReader, ArchiveWriter, FreeArcOptions, FreeArcReader, FreeArcWriter,
        };
        use std::io::Cursor;
        let bytes = b"Source code and text: FileNameHTTP.\r\n".repeat(4096);
        let method = "fot:fast:k0+zstd:3";
        let mut buf = Cursor::new(Vec::new());
        let mut writer = ArchiveWriter::new(&mut buf)
            .unwrap()
            .with_method(method.parse().unwrap());
        writer.add_file("sample.txt", &bytes).unwrap();
        writer.finish().unwrap();
        buf.set_position(0);
        let mut reader = ArchiveReader::open(&mut buf).unwrap();
        assert!(reader.extract("sample.txt").unwrap() == bytes);

        let mut buf = Cursor::new(Vec::new());
        let mut writer = FreeArcWriter::new(
            &mut buf,
            FreeArcOptions {
                compression: method.into(),
                compression_level: 3,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        writer.add_file("sample.txt", &bytes).unwrap();
        writer.finish().unwrap();
        buf.set_position(0);
        let reader = FreeArcReader::new(&mut buf, None).unwrap();
        let mut out = Vec::new();
        reader
            .extract_all_with_callback(|_, dir, data| {
                if !dir {
                    out = data;
                }
                Ok(())
            })
            .unwrap();
        assert!(out == bytes);
    }
}

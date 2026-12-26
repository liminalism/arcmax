use std::str::FromStr;

use arcmax::codec::ppmd::{PpmdOptions, PpmdRestoreMethod, PpmdVariant};
use arcmax::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions, KdfAlgorithm};
use arcmax::method::{planner, CodecPipeline, Method};
use arcmax::srep::{HashKind, OutputMode, SrepConfig};
use arcmax::{compress_with, decompress, CompressionOptions};

#[test]
fn method_parser_accepts_common_free_arc_names() {
    for method in [
        "storing",
        "tornado:5",
        "rep",
        "srep",
        "dict",
        "lzp:m32:h18",
        "grzip:0",
        "lzma",
        "lzma2",
        "lz4",
        "ppmd:o6:mem16m",
        "delta:4",
        "exe",
        "bcj_x86",
        "dispack",
        "4x4:b16m:t2:storing",
        "zstd:3",
    ] {
        Method::from_str(method).unwrap_or_else(|err| panic!("{method}: {err}"));
    }
}

#[test]
fn ppmd_parser_accepts_freearc_bare_order_and_memory() {
    let method = Method::from_str("ppmd:6:16m").unwrap();
    assert_eq!(
        method,
        Method::Ppmd(PpmdOptions {
            order: 6,
            memory_size: 16 * 1024 * 1024,
            variant: PpmdVariant::I,
            restore_method: PpmdRestoreMethod::Restart,
        })
    );
}

#[test]
fn ppmd_parser_rejects_invalid_order() {
    assert!(Method::from_str("ppmd:o1:mem16m").is_err());
    assert!(Method::from_str("ppmd:o129:mem16m").is_err());
    assert!(Method::from_str("ppmd8:o17:mem16m").is_err());
}

#[test]
fn ppmd_parser_routes_all_variants_and_roundtrips() {
    let cases = [
        ("ppmd:o6:mem16m", PpmdVariant::I, 6, PpmdRestoreMethod::Restart),
        ("ppmdi:o12:mem4m:r1", PpmdVariant::I, 12, PpmdRestoreMethod::CutOff),
        ("ppmdi1:o8:m2m:r2", PpmdVariant::I, 8, PpmdRestoreMethod::Freeze),
        ("ppmdh:o32:mem16m", PpmdVariant::H, 32, PpmdRestoreMethod::Restart),
        ("ppmd7a:o16:mem8m:r", PpmdVariant::H, 16, PpmdRestoreMethod::CutOff),
        ("ppmd7:o32:mem16m", PpmdVariant::Seven, 32, PpmdRestoreMethod::Restart),
        ("ppmd8:o8:mem16m", PpmdVariant::Eight, 8, PpmdRestoreMethod::Restart),
        ("ppmd8:o8:mem4m:r1", PpmdVariant::Eight, 8, PpmdRestoreMethod::CutOff),
        ("ppmdj:o10:mem16m:r2", PpmdVariant::J, 10, PpmdRestoreMethod::Freeze),
        ("rar3ppmd:o12:mem4m", PpmdVariant::Rar3, 12, PpmdRestoreMethod::Restart),
        ("ppmdrar3:o6:mem1m", PpmdVariant::Rar3, 6, PpmdRestoreMethod::Restart),
        ("ppmd-rar3:o6:mem1m", PpmdVariant::Rar3, 6, PpmdRestoreMethod::Restart),
        ("ppmdg:o12:mem4m:c32m:r1", PpmdVariant::G, 12, PpmdRestoreMethod::CutOff),
    ];

    for (spec, expected_variant, expected_order, expected_restore) in cases {
        let parsed = Method::from_str(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        match &parsed {
            Method::Ppmd(opts) => {
                assert_eq!(opts.variant, expected_variant, "{spec}");
                assert_eq!(opts.order, expected_order, "{spec}");
                assert_eq!(opts.restore_method, expected_restore, "{spec}");
            }
            other => panic!("expected Ppmd for {spec}, got {other:?}"),
        }
        let formatted = parsed.to_string();
        let reparsed = Method::from_str(&formatted).unwrap_or_else(|e| panic!("{formatted}: {e}"));
        assert_eq!(reparsed, parsed, "roundtrip failed for {spec} -> {formatted}");
    }
}

#[test]
fn store_pipeline_roundtrip() {
    let input = b"FreeArc store pipeline test payload";
    let mut pipeline = CodecPipeline::new(Method::Store);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn ppmd_pipeline_roundtrip() {
    let input = b"FreeArc native PPMd-H pipeline payload ".repeat(1024);
    let method = Method::from_str("ppmd:o6:mem16m").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
    assert!(
        compressed.len() < input.len(),
        "expected PPMd-H to compress repetitive text"
    );
}

#[test]
fn public_api_roundtrip_is_self_describing() {
    let input = b"Public API self describing frame payload ".repeat(256);
    let method = Method::from_str("ppmd:o6:mem16m").unwrap();

    let compressed =
        compress_with(&input, CompressionOptions::default().with_method(method)).unwrap();
    let decoded = decompress(&compressed).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn pipeline_v2_decompress_uses_embedded_method() {
    let input = b"Embedded method should override construction method ".repeat(256);
    let method = Method::from_str("ppmd:o6:mem16m").unwrap();
    let mut encoder = CodecPipeline::new(method);
    let mut compressed = Vec::new();
    encoder.compress(&input[..], &mut compressed).unwrap();

    let mut decoder = CodecPipeline::new(Method::Store);
    let mut decoded = Vec::new();
    decoder.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn srep_pipeline_roundtrip() {
    let input = b"FreeArc SREP pipeline payload ".repeat(512);
    let cfg = SrepConfig {
        output_mode: OutputMode::IoLz,
        hash: HashKind::None,
        block_size: 4096,
        ..SrepConfig::default()
    };

    let mut pipeline = CodecPipeline::new(Method::Srep(cfg));
    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn rep_pipeline_roundtrip() {
    let input = b"FreeArc REP pipeline payload ".repeat(512);
    let method = Method::from_str("rep:b64k:m32:s32").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn rep_lz4_pipeline_roundtrip() {
    let input = b"FreeArc REP plus LZ4 pipeline payload ".repeat(512);
    let method = Method::from_str("rep:b64k:m32:s32+lz4").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn dict_pipeline_roundtrip() {
    let input = b"FreeArc Dict pipeline repeated words repeated words ".repeat(512);
    let method = Method::from_str("dict:b64k").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn dict_lz4_pipeline_roundtrip() {
    let input = b"FreeArc Dict plus LZ4 pipeline repeated words repeated words ".repeat(512);
    let method = Method::from_str("dict:b64k+lz4").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn delta_store_pipeline_roundtrip() {
    let input = b"FreeArc delta pipeline payload".repeat(256);
    let method = Method::from_str("delta:2+storing").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut compressed = Vec::new();
    pipeline.compress(&input[..], &mut compressed).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&compressed[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn bcj_delta_store_pipeline_roundtrip() {
    let input = [
        0x90, 0xE8, 0x40, 0x00, 0x00, 0x00, 0xE9, 0x10, 0x00, 0x00, 0x00,
    ]
    .repeat(256);
    let method = Method::from_str("exe+delta:1+storing").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut encoded = Vec::new();
    pipeline.compress(&input[..], &mut encoded).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&encoded[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn delta_lz4_pipeline_roundtrip() {
    let input = b"FreeArc delta plus native LZ4 payload ".repeat(256);
    let method = Method::from_str("delta:1+lz4").unwrap();
    let mut pipeline = CodecPipeline::new(method);

    let mut encoded = Vec::new();
    pipeline.compress(&input[..], &mut encoded).unwrap();

    let mut decoded = Vec::new();
    pipeline.decompress(&encoded[..], &mut decoded).unwrap();

    assert_eq!(decoded, input);
}

#[test]
fn mm_and_tta_parse_plan_and_roundtrip() {
    let mm = Method::from_str("mm:m5:d:f:c2:w16:o44:r1").unwrap();
    assert_eq!(Method::from_str(&mm.to_string()).unwrap(), mm);
    assert!(planner::plan(&mm).iter().all(|s| s.is_supported()));

    for (short, long) in [
        ("mm:d3:2*16", "mm:m3:c2:w16"),
        ("mm:1*32f:s", "mm:c1:w32:f:s"),
        ("tta:m1:2*24:o44", "tta:1:c2:w24:o44"),
    ] {
        assert_eq!(Method::from_str(short).unwrap(), Method::from_str(long).unwrap());
    }
    for bad in ["mm:x", "mm:300*8", "mm:r2", "tta:m4", "tta:c"] {
        assert!(Method::from_str(bad).is_err(), "{bad}");
    }

    let mm_default = Method::from_str("mm").unwrap();
    let ramp: Vec<u8> = (0..4096).map(|i| ((i / 2) & 0xFF) as u8).collect();
    let mut mm_pipe = CodecPipeline::new(mm_default);
    let mut mm_enc = Vec::new();
    mm_pipe.compress(&ramp[..], &mut mm_enc).unwrap();
    let mut mm_dec = Vec::new();
    mm_pipe.decompress(&mm_enc[..], &mut mm_dec).unwrap();
    assert_eq!(mm_dec, ramp);

    let tta = Method::from_str("tta:m2:c1:w16").unwrap();
    assert_eq!(Method::from_str(&tta.to_string()).unwrap(), tta);
    assert!(planner::plan(&tta).iter().all(|s| s.is_supported()));

    let mut pcm = Vec::new();
    for i in 0..1024i16 {
        pcm.extend_from_slice(&(i.wrapping_mul(17)).to_le_bytes());
    }
    let mut tta_pipe = CodecPipeline::new(Method::from_str("tta:c1:w16").unwrap());
    let mut tta_enc = Vec::new();
    tta_pipe.compress(&pcm[..], &mut tta_enc).unwrap();
    let mut tta_dec = Vec::new();
    tta_pipe.decompress(&tta_enc[..], &mut tta_dec).unwrap();
    assert_eq!(tta_dec, pcm);
}

#[test]
fn blocked_4x4_plans_and_roundtrips() {
    let method = Method::from_str("4x4:lzma").unwrap();
    let stages = planner::plan(&method);
    assert_eq!(stages.len(), 1);
    assert!(stages[0].is_supported());

    let blocked = Method::from_str("4x4:b4k:t2:ppmd:o6:mem256k").unwrap();
    assert_eq!(Method::from_str(&blocked.to_string()).unwrap(), blocked);

    let payload = b"FreeArc 4x4 parallel blocked routing test payload! ".repeat(400);
    let mut pipe = CodecPipeline::new(blocked);
    let mut enc = Vec::new();
    pipe.compress(&payload[..], &mut enc).unwrap();
    let mut dec = Vec::new();
    pipe.decompress(&enc[..], &mut dec).unwrap();
    assert_eq!(dec, payload);
}

#[test]
fn encryption_parser_and_display_roundtrip_all_ciphers_and_metadata() {
    let cipher_specs = [
        ("aes-128/ctr", CipherAlgorithm::Aes128, CipherMode::Ctr),
        ("aes-192/cfb", CipherAlgorithm::Aes192, CipherMode::Cfb),
        ("aes-256/ctr", CipherAlgorithm::Aes256, CipherMode::Ctr),
        ("blowfish-448/cfb", CipherAlgorithm::Blowfish448, CipherMode::Cfb),
        ("twofish/ctr", CipherAlgorithm::Twofish256, CipherMode::Ctr),
        ("twofish-128/cfb", CipherAlgorithm::Twofish128, CipherMode::Cfb),
        ("twofish-192/ctr", CipherAlgorithm::Twofish192, CipherMode::Ctr),
        ("twofish-256/cfb", CipherAlgorithm::Twofish256, CipherMode::Cfb),
        ("serpent/ctr", CipherAlgorithm::Serpent256, CipherMode::Ctr),
        ("serpent-128/ctr", CipherAlgorithm::Serpent128, CipherMode::Ctr),
        ("serpent-192/cfb", CipherAlgorithm::Serpent192, CipherMode::Cfb),
        ("serpent-256/cfb", CipherAlgorithm::Serpent256, CipherMode::Cfb),
    ];

    for (spec, expected_cipher, expected_mode) in cipher_specs {
        let full = format!("{spec}:kdf=argon2id:n4:r7:s01020304:i0a0b0c0d:cdeadbeef:f");
        let parsed = Method::from_str(&full).unwrap();
        match &parsed {
            Method::Encryption(opts) => {
                assert_eq!(opts.cipher, expected_cipher);
                assert_eq!(opts.mode, expected_mode);
                assert_eq!(opts.kdf, KdfAlgorithm::Argon2id);
                assert_eq!(opts.iterations, 4);
                assert_eq!(opts.rounds, 7);
                assert_eq!(opts.salt, vec![1, 2, 3, 4]);
                assert_eq!(opts.iv, vec![0x0a, 0x0b, 0x0c, 0x0d]);
                assert_eq!(opts.verification_code, vec![0xde, 0xad, 0xbe, 0xef]);
                assert!(opts.fixed_hex);
            }
            other => panic!("expected Encryption for {full}, got {other:?}"),
        }
        let serialized = parsed.to_string();
        let reparsed = Method::from_str(&serialized).unwrap();
        assert_eq!(reparsed, parsed);
    }

    let full_opts = EncryptionOptions {
        cipher: CipherAlgorithm::Twofish192,
        mode: CipherMode::Cfb,
        kdf: KdfAlgorithm::Pbkdf2,
        iterations: 2000,
        rounds: 16,
        salt: vec![0x11, 0x22, 0x33],
        iv: vec![0xaa, 0xbb, 0xcc, 0xdd],
        verification_code: vec![0x55, 0x66],
        fixed_hex: true,
    };
    let m = Method::Encryption(full_opts.clone());
    let s = m.to_string();
    assert_eq!(Method::from_str(&s).unwrap(), Method::Encryption(full_opts));
}

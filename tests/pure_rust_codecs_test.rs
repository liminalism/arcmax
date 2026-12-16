use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use arcmax::archive::{
    repair_archive, AnyArchiveReader, ArchiveFormat, ArchiveWriter, FreeArcOptions, FreeArcReader,
    FreeArcWriter,
};
use arcmax::codec::filters::{compress_freearc_delta_stream, decompress_freearc_delta_stream};
use arcmax::codec::ppmd::{PpmdOptions, PpmdRestoreMethod, PpmdVariant};
use arcmax::codec::{
    Codec, EncryptionCodec, GrzipCodec, GrzipOptions, MmCodec, MmOptions, PpmdCodec, TtaCodec,
    TtaOptions,
};
use arcmax::crypto::{CipherAlgorithm, CipherMode, EncryptionOptions};
use arcmax::method::ast::BlockedOptions;
use arcmax::method::{planner, CodecPipeline, Method};
use arcmax::{
    compress_stream, compress_with, decompress_stream, decompress_with, ArcError,
    CompressionOptions, DecompressionOptions,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arcmax_pure_rust_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_text(repeats: usize) -> Vec<u8> {
    b"Pure-Rust PPMd and FreeArc codec suite test sentence 0123456789 ABCDEF! \n".repeat(repeats)
}

fn sample_wav() -> Vec<u8> {
    let frames = 2000usize;
    let data_bytes = (frames * 4) as u32;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&44100u32.to_le_bytes());
    wav.extend_from_slice(&(44100u32 * 4).to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..frames {
        let l = ((i as f64 * 0.07).sin() * 14000.0) as i16;
        let r = ((i as f64 * 0.07).cos() * 14000.0) as i16;
        wav.extend_from_slice(&l.to_le_bytes());
        wav.extend_from_slice(&r.to_le_bytes());
    }
    wav
}

fn sample_table(rows: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows * 16);
    for r in 0..rows {
        out.extend_from_slice(&((r as u32) * 7 + 1000).to_le_bytes());
        out.extend_from_slice(&((r as u32) * 13 + 50000).to_le_bytes());
        out.extend_from_slice(&(((r as i32) % 64) * 256 - 4096).to_le_bytes());
        out.extend_from_slice(&(0x1000_0000u32 + (r as u32) * 4).to_le_bytes());
    }
    out
}

fn codec_roundtrip<C: Codec>(encoder: &mut C, decoder: &mut C, input: &[u8], label: &str) -> Vec<u8> {
    let mut compressed = Vec::new();
    encoder
        .compress(&mut Cursor::new(input), &mut compressed)
        .unwrap_or_else(|e| panic!("{label} compress failed: {e}"));

    let mut decoded = Vec::new();
    decoder
        .decompress(&mut Cursor::new(&compressed), &mut decoded)
        .unwrap_or_else(|e| panic!("{label} decompress failed: {e}"));

    assert_eq!(decoded, input, "{label} roundtrip byte mismatch");
    compressed
}

#[test]
fn ppmd_i1_orders_2_through_128_and_restore_modes_roundtrip() {
    let payload = sample_text(180);

    for order in [2u8, 6, 16, 32, 64, 128] {
        for (restore, tag) in [
            (PpmdRestoreMethod::Restart, "r0"),
            (PpmdRestoreMethod::CutOff, "r1"),
            (PpmdRestoreMethod::Freeze, "r2"),
        ] {
            // Direct PpmdCodec roundtrip with 512 KiB sub-allocator
            let opts = PpmdOptions {
                order,
                memory_size: 512 * 1024,
                variant: PpmdVariant::I,
                restore_method: restore,
            };
            let compressed = codec_roundtrip(
                &mut PpmdCodec::new(opts),
                &mut PpmdCodec::new(opts),
                &payload,
                &format!("PpmdVariant::I order={order} {tag}"),
            );
            assert!(
                compressed.len() < payload.len(),
                "PPMd I.1 order={order} {tag} failed to compress"
            );

            // Via Method::from_str + CodecPipeline
            let spec = format!("ppmd:o{order}:mem512k:{tag}");
            let method = Method::from_str(&spec).unwrap();
            let mut pipe = CodecPipeline::new(method);
            let mut enc = Vec::new();
            pipe.compress(&payload[..], &mut enc).unwrap();
            let mut dec = Vec::new();
            CodecPipeline::new(Method::Store)
                .decompress(&enc[..], &mut dec)
                .unwrap();
            assert_eq!(dec, payload, "pipeline failed for {spec}");
        }
    }

    // Small-memory stress test to force model exhaustion & restoration across r0/r1/r2
    let mut noisy_text = sample_text(300);
    for (idx, b) in noisy_text.iter_mut().enumerate() {
        *b = b.wrapping_add(((idx * 17) & 0x0F) as u8);
    }
    for restore in [
        PpmdRestoreMethod::Restart,
        PpmdRestoreMethod::CutOff,
        PpmdRestoreMethod::Freeze,
    ] {
        let opts = PpmdOptions {
            order: 16,
            memory_size: 32 * 1024,
            variant: PpmdVariant::I,
            restore_method: restore,
        };
        codec_roundtrip(
            &mut PpmdCodec::new(opts),
            &mut PpmdCodec::new(opts),
            &noisy_text,
            &format!("PPMd I.1 exhaustion {restore:?}"),
        );
    }
}

#[test]
fn ppmd_all_variants_7_h_8_j_rar3_g_and_zip98_roundtrip() {
    let payload = sample_text(220);

    let specs = [
        ("ppmd7:o2:mem4m", PpmdVariant::Seven, 2),
        ("ppmd7:o16:mem8m", PpmdVariant::Seven, 16),
        ("ppmd7:o32:mem16m", PpmdVariant::Seven, 32),
        ("ppmdh:o16:mem16m", PpmdVariant::H, 16),
        ("ppmd7a:o32:mem16m", PpmdVariant::H, 32),
        ("ppmd8:o8:mem4m:r0", PpmdVariant::Eight, 8),
        ("ppmd8:o16:mem4m:r1", PpmdVariant::Eight, 16),
        ("ppmdj:o10:mem4m:r0", PpmdVariant::J, 10),
        ("ppmdj:o32:mem4m:r1", PpmdVariant::J, 32),
        ("ppmdj:o64:mem4m:r2", PpmdVariant::J, 64),
        ("rar3ppmd:o12:mem4m", PpmdVariant::Rar3, 12),
        ("ppmdrar3:o32:mem4m", PpmdVariant::Rar3, 32),
        ("ppmdg:o12:mem4m:r0", PpmdVariant::G, 12),
        ("ppmdg:o32:mem4m:r1", PpmdVariant::G, 32),
    ];

    for (spec, expected_variant, expected_order) in specs {
        let method = Method::from_str(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        match &method {
            Method::Ppmd(opts) => {
                assert_eq!(opts.variant, expected_variant, "{spec}");
                assert_eq!(opts.order, expected_order, "{spec}");
            }
            other => panic!("expected Ppmd for {spec}, got {other:?}"),
        }

        let mut pipe = CodecPipeline::new(method.clone());
        let mut enc = Vec::new();
        pipe.compress(&payload[..], &mut enc).unwrap();
        let mut dec = Vec::new();
        pipe.decompress(&enc[..], &mut dec).unwrap();
        assert_eq!(dec, payload, "roundtrip failed for {spec}");
        assert!(enc.len() < payload.len(), "{spec} did not compress");
    }

    // ZIP method 98 2-byte header pack/unpack roundtrip
    for (order, mem_mib, restore) in [
        (2u8, 1usize, PpmdRestoreMethod::Restart),
        (8, 16, PpmdRestoreMethod::CutOff),
        (16, 256, PpmdRestoreMethod::Restart),
    ] {
        let opts = PpmdOptions {
            order,
            memory_size: mem_mib * 1024 * 1024,
            variant: PpmdVariant::Eight,
            restore_method: restore,
        };
        let hdr = PpmdCodec::pack_zip_method98_header(&opts).unwrap();
        let unpacked = PpmdCodec::unpack_zip_method98_header(hdr).unwrap();
        assert_eq!(unpacked, opts);

        let compressed = codec_roundtrip(
            &mut PpmdCodec::new(opts),
            &mut PpmdCodec::new(unpacked),
            &payload,
            "ZIP method-98 PPMd8",
        );
        assert!(compressed.len() < payload.len());
    }
}

#[test]
fn symmetric_pure_rust_grzip_mm_tta_table_delta_and_4x4_roundtrip() {
    let text = sample_text(200);
    let wav = sample_wav();
    let table = sample_table(1000);

    // 1. GRZip
    let grz = codec_roundtrip(
        &mut GrzipCodec::new(GrzipOptions::default()),
        &mut GrzipCodec::new(GrzipOptions::default()),
        &text,
        "GrzipCodec",
    );
    assert!(grz.len() < text.len());

    // 2. MM (multimedia filter)
    codec_roundtrip(
        &mut MmCodec::new(MmOptions::default()),
        &mut MmCodec::new(MmOptions::default()),
        &wav,
        "MmCodec",
    );

    // 3. TTA (True Audio lossless)
    let tta_comp = codec_roundtrip(
        &mut TtaCodec::new(TtaOptions::default()),
        &mut TtaCodec::new(TtaOptions::default()),
        &wav,
        "TtaCodec",
    );
    assert!(tta_comp.len() < wav.len());

    // 4. FreeArc table-detecting delta stream
    let mut delta_enc = Vec::new();
    compress_freearc_delta_stream(&mut Cursor::new(&table), &mut delta_enc, 64 * 1024).unwrap();
    let mut delta_dec = Vec::new();
    decompress_freearc_delta_stream(&mut Cursor::new(&delta_enc), &mut delta_dec).unwrap();
    assert_eq!(delta_dec, table);

    // 5. 4x4 (Method::Blocked) via Method::from_str + planner::plan + CodecPipeline
    for spec in [
        "4x4:b4k:t2:lzma",
        "4x4:b4k:t2:tor:3",
        "4x4:b4k:t2:ppmd:o6:mem256k",
    ] {
        let method = Method::from_str(spec).unwrap();
        let stages = planner::plan(&method);
        assert_eq!(stages.len(), 1, "{spec}");
        assert!(stages[0].is_supported(), "{spec} should be planned as supported");

        let mut pipe = CodecPipeline::new(method);
        let mut enc = Vec::new();
        pipe.compress(&text[..], &mut enc).unwrap();
        let mut dec = Vec::new();
        CodecPipeline::new(Method::Store)
            .decompress(&enc[..], &mut dec)
            .unwrap();
        assert_eq!(dec, text, "{spec} roundtrip mismatch");
    }
}

#[test]
fn twofish_serpent_and_encrypted_self_describing_api_roundtrips() {
    let block = vec![0x5Au8; 4096];
    let mut payload = Vec::with_capacity(10_000);
    payload.extend_from_slice(&block);
    payload.extend_from_slice(&block);
    payload.extend_from_slice(b"trailing-bytes-after-two-identical-4k-blocks");

    // 1. Direct EncryptionCodec roundtrips for Twofish & Serpent (128/192/256, CTR & CFB)
    for cipher in [
        CipherAlgorithm::Twofish128,
        CipherAlgorithm::Twofish192,
        CipherAlgorithm::Twofish256,
        CipherAlgorithm::Serpent128,
        CipherAlgorithm::Serpent192,
        CipherAlgorithm::Serpent256,
    ] {
        for mode in [CipherMode::Ctr, CipherMode::Cfb] {
            let opts = EncryptionOptions {
                cipher,
                mode,
                iterations: 10,
                ..EncryptionOptions::legacy_freearc()
            };
            let mut enc = EncryptionCodec::new(opts, b"pw-direct".to_vec());
            let mut ct = Vec::new();
            enc.compress(&mut Cursor::new(&payload), &mut ct).unwrap();
            assert_ne!(ct, payload);

            let mut dec = EncryptionCodec::new(enc.options().clone(), b"pw-direct".to_vec());
            let mut pt = Vec::new();
            dec.decompress(&mut Cursor::new(&ct), &mut pt).unwrap();
            assert_eq!(pt, payload, "{cipher:?}/{mode:?}");
        }
    }

    // 2. Self-describing src/api.rs (`compress_with` / `decompress_with` & `compress_stream` / `decompress_stream`)
    for (cipher, mode) in [
        (CipherAlgorithm::Aes256, CipherMode::Ctr),
        (CipherAlgorithm::Blowfish448, CipherMode::Cfb),
        (CipherAlgorithm::Twofish256, CipherMode::Ctr),
        (CipherAlgorithm::Twofish256, CipherMode::Cfb),
        (CipherAlgorithm::Serpent256, CipherMode::Ctr),
        (CipherAlgorithm::Serpent256, CipherMode::Cfb),
    ] {
        let enc = EncryptionOptions {
            cipher,
            mode,
            iterations: 10,
            ..EncryptionOptions::legacy_freearc()
        };
        let frame = compress_with(
            &payload,
            CompressionOptions::default()
                .with_method(Method::Encryption(enc))
                .with_password(b"api-secret".to_vec())
                .with_block_size(4096),
        )
        .unwrap();

        // Adjacent identical 4 KiB chunks must have distinct ciphertext (unique per-chunk IVs)
        let method_len = u16::from_le_bytes(frame[9..11].try_into().unwrap()) as usize;
        let p0 = 11 + method_len;
        let l0 = u32::from_le_bytes(frame[p0..p0 + 4].try_into().unwrap()) as usize;
        let c0 = &frame[p0 + 4..p0 + 4 + l0];
        let p1 = p0 + 4 + l0;
        let l1 = u32::from_le_bytes(frame[p1..p1 + 4].try_into().unwrap()) as usize;
        let c1 = &frame[p1 + 4..p1 + 4 + l1];
        assert_eq!(l0, 4096);
        assert_eq!(l1, 4096);
        assert_ne!(c0, c1, "IV reuse detected for {cipher:?}/{mode:?}");

        let recovered = decompress_with(
            &frame,
            DecompressionOptions::default().with_password(b"api-secret".to_vec()),
        )
        .unwrap();
        assert_eq!(recovered, payload);

        // Stream variants
        let mut stream_out = Vec::new();
        decompress_stream(
            Cursor::new(&frame),
            &mut stream_out,
            DecompressionOptions::default().with_password(b"api-secret".to_vec()),
        )
        .unwrap();
        assert_eq!(stream_out, payload);
    }

    // 3. Pipeline & 4x4 blocked encrypted streaming API + error checks
    let enc_opts = EncryptionOptions {
        cipher: CipherAlgorithm::Serpent256,
        mode: CipherMode::Cfb,
        iterations: 10,
        ..EncryptionOptions::legacy_freearc()
    };
    let blocked_enc = Method::Blocked(BlockedOptions {
        inner: Box::new(Method::Encryption(enc_opts.clone())),
        block_size: 2048,
        threads: 2,
        min_compress_ratio: None,
    });
    let mut streamed_frame = Vec::new();
    compress_stream(
        Cursor::new(&payload),
        &mut streamed_frame,
        CompressionOptions::default()
            .with_method(blocked_enc)
            .with_password(b"stream-pw".to_vec())
            .with_block_size(4096),
    )
    .unwrap();

    let mut plain = Vec::new();
    decompress_stream(
        Cursor::new(&streamed_frame),
        &mut plain,
        DecompressionOptions::default().with_password(b"stream-pw".to_vec()),
    )
    .unwrap();
    assert_eq!(plain, payload);

    // Missing password on compress
    let err = compress_with(
        b"data",
        CompressionOptions::default().with_method(Method::Encryption(enc_opts)),
    )
    .unwrap_err();
    assert!(matches!(err, ArcError::PasswordRequired), "{err:?}");

    // Missing password on decompress
    let err = decompress_with(&streamed_frame, DecompressionOptions::default()).unwrap_err();
    assert!(matches!(err, ArcError::PasswordRequired), "{err:?}");

    // Wrong password on decompress
    let err = decompress_with(
        &streamed_frame,
        DecompressionOptions::default().with_password(b"wrong-pw".to_vec()),
    )
    .unwrap_err();
    assert!(
        matches!(err, ArcError::CryptoVerificationFailed),
        "{err:?}"
    );
}

#[test]
fn constant_memory_streaming_extracts_multi_block_freearc_archives() {
    let text = sample_text(160);
    let text2 = b"Second solid block payload for streaming multi-block verification! ".repeat(140);
    let wav = sample_wav();
    let table = sample_table(800);
    let work = temp_dir("stream_codecs");

    #[allow(unused_mut)]
    let mut methods: Vec<(&str, &[u8], Option<&str>, Option<&str>)> = vec![
        ("storing", &text, None, None),
        ("lzma:1mb", &text, None, None),
        ("lzma2:1mb", &text, None, None),
        ("ppmd:6:1mb", &text, None, None),
        ("tor:3", &text, None, None),
        ("grzip", &text, None, None),
        ("rep:1mb", &text, None, None),
        ("dict:1mb", &text, None, None),
        ("delta", &table, None, None),
        ("exe", &text, None, None),
        ("mm", &wav, None, None),
        ("tta", &wav, None, None),
        ("lzp:b64kb:16:h12", &text, None, None),
        ("4x4:b4kb:lzma:1mb", &text, None, None),
        ("rep:1mb+exe+delta+lzma:1mb", &text, None, None),
        ("xz", &text, None, None),
        ("lzma:1mb", &text, Some("aes-256/ctr"), Some("pw")),
        ("lzma:1mb", &text, Some("blowfish/cfb"), Some("pw")),
        ("lzma:1mb", &text, Some("twofish-256/cfb"), Some("pw")),
        ("lzma:1mb", &text, Some("serpent-256/ctr"), Some("pw")),
    ];

    #[cfg(feature = "zstd")]
    methods.push(("zstd", &text, None, None));
    #[cfg(feature = "lz4")]
    methods.push(("lz4", &text, None, None));
    #[cfg(feature = "brotli")]
    methods.push(("brotli", &text, None, None));
    #[cfg(feature = "snappy")]
    methods.push(("snappy", &text, None, None));
    #[cfg(feature = "deflate")]
    methods.extend_from_slice(&[("deflate", &text, None, None), ("zlib", &text, None, None)]);

    for (idx, (method, payload, enc, pwd)) in methods.iter().enumerate() {
        let mut writer = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            FreeArcOptions {
                compression: (*method).to_string(),
                compression_level: 5,
                encryption: enc.map(str::to_string),
                password: pwd.map(str::to_string),
            },
        )
        .unwrap();
        writer.add_dir("dir1", 1_700_000_100).unwrap();
        writer
            .add_file_with_time("dir1/one.bin", payload, 1_700_000_101)
            .unwrap();
        writer.flush_block().unwrap();
        writer
            .add_file_with_time("two.bin", &text2, 1_700_000_102)
            .unwrap();
        let arc_bytes = writer.finish().unwrap().into_inner();

        let reader = FreeArcReader::new(Cursor::new(arc_bytes), pwd.map(str::to_string)).unwrap();
        assert_eq!(reader.directory.data_blocks.len(), 2, "{method}");

        let out_dir = work.join(format!("m_{idx}"));
        fs::create_dir_all(&out_dir).unwrap();
        let mut progress_events = 0usize;
        let (count, bytes) = reader
            .process_all_streaming(Some(&out_dir), |_| {
                progress_events += 1;
            })
            .unwrap_or_else(|e| panic!("streaming failed for {method}/{enc:?}: {e:#}"));
        assert_eq!(count, 2, "{method}");
        assert_eq!(bytes, (payload.len() + text2.len()) as u64, "{method}");
        assert!(progress_events >= 3, "{method} should report dir + 2 files");
        assert!(out_dir.join("dir1").is_dir());
        assert_eq!(fs::read(out_dir.join("dir1/one.bin")).unwrap(), *payload);
        assert_eq!(fs::read(out_dir.join("two.bin")).unwrap(), text2);
    }

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn recovery_records_repair_arcmax_and_freearc_after_multi_sector_corruption() {
    let work = temp_dir("recovery");
    let mut state = 0x9E37_79B9u32;
    let file_a: Vec<u8> = (0..45_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    let file_b = sample_text(180);

    // 1. ArcMax (`AMXR`) recovery with corrupted data block + Footer + wiped Locator
    let amx_path = work.join("protected_amx.arc");
    {
        let f = File::create(&amx_path).unwrap();
        let mut w = ArchiveWriter::new(f)
            .unwrap()
            .with_method(Method::Store)
            .with_recovery_percent(15);
        w.add_file("a.bin", &file_a).unwrap();
        w.flush_block().unwrap();
        w.add_file("sub/b.txt", &file_b).unwrap();
        let mut f = w.finish().unwrap();
        f.flush().unwrap();
    }
    let orig_amx = fs::read(&amx_path).unwrap();
    let mut damaged_amx = orig_amx.clone();

    // Corrupt a 1024-byte span in data region + corrupt Footer bytes + wipe 16-byte Locator
    for b in &mut damaged_amx[2048..3072] {
        *b ^= 0xFF;
    }
    // Corrupt inside the protected Footer region (just before AMXR magic; locate AMXR first)
    let amxr_pos = damaged_amx
        .windows(4)
        .position(|w| w == b"AMXR")
        .expect("AMXR recovery record missing");
    assert!(amxr_pos >= 64);
    for b in &mut damaged_amx[amxr_pos - 48..amxr_pos - 16] {
        *b ^= 0x5A;
    }
    let tail = damaged_amx.len() - 16;
    for b in &mut damaged_amx[tail..] {
        *b = 0;
    }
    fs::write(&amx_path, &damaged_amx).unwrap();

    // Archive cannot be opened before repair
    assert!(AnyArchiveReader::open_file(&amx_path, None).is_err());

    let amx_report = repair_archive(&amx_path).unwrap();
    assert!(amx_report.repaired_shards >= 1);
    assert!(amx_report.footer_repaired);
    assert!(amx_report.locator_repaired);
    assert_eq!(fs::read(&amx_path).unwrap(), orig_amx);

    let mut amx_reader = AnyArchiveReader::open_file(&amx_path, None).unwrap();
    assert_eq!(amx_reader.format(), ArchiveFormat::ArcMax);
    let out_amx = work.join("out_amx");
    assert_eq!(amx_reader.extract_to_dir(&out_amx, |_| {}).unwrap(), 2);
    assert_eq!(fs::read(out_amx.join("a.bin")).unwrap(), file_a);
    assert_eq!(fs::read(out_amx.join("sub/b.txt")).unwrap(), file_b);

    // 2. FreeArc (`BlockType::Recovery`) with corrupted data + damaged FooterBlock
    let fa_path = work.join("protected_freearc.arc");
    {
        let f = File::create(&fa_path).unwrap();
        let mut w = FreeArcWriter::new(
            f,
            FreeArcOptions {
                compression: "lzma:1mb".to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap()
        .with_recovery_percent(15);
        w.add_dir("sub", 1_700_000_111).unwrap();
        w.add_file_with_time("a.bin", &file_a, 1_700_000_222).unwrap();
        w.add_file_with_time("sub/b.txt", &file_b, 1_700_000_333)
            .unwrap();
        let mut f = w.finish().unwrap();
        f.flush().unwrap();
    }
    let orig_fa = fs::read(&fa_path).unwrap();
    let mut damaged_fa = orig_fa.clone();
    // Corrupt 512 bytes in data region AND damage the trailing FooterBlock / Footer descriptor
    for b in &mut damaged_fa[512..1024] {
        *b ^= 0xA5;
    }
    let fa_len = damaged_fa.len();
    for b in &mut damaged_fa[fa_len - 20..fa_len - 4] {
        *b ^= 0xFF;
    }
    fs::write(&fa_path, &damaged_fa).unwrap();

    assert!(FreeArcReader::new(File::open(&fa_path).unwrap(), None).is_err());

    let fa_report = repair_archive(&fa_path).unwrap();
    assert!(fa_report.repaired_shards >= 1);
    assert!(fa_report.footer_repaired);
    // Protected region [0..recovery_start] (data + directory) must match bit-for-bit
    let repaired_fa = fs::read(&fa_path).unwrap();
    assert!(repaired_fa.len() > 2048);
    assert_eq!(&repaired_fa[..1024], &orig_fa[..1024]);

    let fa_reader = FreeArcReader::new(File::open(&fa_path).unwrap(), None).unwrap();
    assert_eq!(fa_reader.verify_all().unwrap().0, 2);
    assert_eq!(fa_reader.extract_file(1).unwrap(), file_a);
    assert_eq!(fa_reader.extract_file(2).unwrap(), file_b);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn multi_volume_arcmax_and_freearc_create_and_extract_dot_001_002_003() {
    let work = temp_dir("multi_volume");
    let part1: Vec<u8> = (0..10_000).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let part2 = sample_text(120);

    // 1. ArcMax multi-volume (.001 / .002 / .003)
    let amx_base = work.join("amx_vol.arc");
    let amx_vols = {
        let mut w = ArchiveWriter::create_volumes(&amx_base, 4096)
            .unwrap()
            .with_method(Method::Store);
        w.add_file("one.bin", &part1).unwrap();
        w.add_file("nested/two.txt", &part2).unwrap();
        w.finish().unwrap().finish_volumes().unwrap()
    };
    assert!(
        amx_vols.len() >= 3,
        "expected >= 3 ArcMax volumes, got {}",
        amx_vols.len()
    );
    assert!(amx_vols[0].ends_with("amx_vol.arc.001"));
    assert!(amx_vols[1].ends_with("amx_vol.arc.002"));
    assert!(amx_vols[2].ends_with("amx_vol.arc.003"));

    let mut r_amx_vol = AnyArchiveReader::open_volumes(&amx_vols[0], None).unwrap();
    assert_eq!(r_amx_vol.format(), ArchiveFormat::ArcMax);
    let out_amx = work.join("out_amx");
    assert_eq!(r_amx_vol.extract_to_dir(&out_amx, |_| {}).unwrap(), 2);
    assert_eq!(fs::read(out_amx.join("one.bin")).unwrap(), part1);
    assert_eq!(fs::read(out_amx.join("nested/two.txt")).unwrap(), part2);

    let mut r_amx_auto = AnyArchiveReader::open_file(&amx_base, None).unwrap();
    assert_eq!(r_amx_auto.verify_all().unwrap().0, 2);

    // 2. FreeArc multi-volume (.001 / .002 / .003)
    let fa_base = work.join("fa_vol.arc");
    let fa_vols = {
        let mut w = FreeArcWriter::create_volumes(
            &fa_base,
            4096,
            FreeArcOptions {
                compression: "storing".to_string(),
                compression_level: 0,
                encryption: Some("twofish-256/ctr".to_string()),
                password: Some("vol-secret".to_string()),
            },
        )
        .unwrap();
        w.add_dir("nested", 1_700_000_500).unwrap();
        w.add_file_with_time("one.bin", &part1, 1_700_000_501).unwrap();
        w.add_file_with_time("nested/two.txt", &part2, 1_700_000_502)
            .unwrap();
        w.finish().unwrap().finish_volumes().unwrap()
    };
    assert!(
        fa_vols.len() >= 3,
        "expected >= 3 FreeArc volumes, got {}",
        fa_vols.len()
    );
    assert!(fa_vols[0].ends_with("fa_vol.arc.001"));
    assert!(fa_vols[1].ends_with("fa_vol.arc.002"));
    assert!(fa_vols[2].ends_with("fa_vol.arc.003"));

    let mut r_fa_vol = AnyArchiveReader::open_volumes(&fa_vols[0], Some("vol-secret")).unwrap();
    assert_eq!(r_fa_vol.format(), ArchiveFormat::FreeArc);
    let out_fa = work.join("out_fa");
    assert_eq!(r_fa_vol.extract_to_dir(&out_fa, |_| {}).unwrap(), 2);
    assert!(out_fa.join("nested").is_dir());
    assert_eq!(fs::read(out_fa.join("one.bin")).unwrap(), part1);
    assert_eq!(fs::read(out_fa.join("nested/two.txt")).unwrap(), part2);

    let mut r_fa_auto = AnyArchiveReader::open_file(&fa_base, Some("vol-secret")).unwrap();
    assert_eq!(r_fa_auto.verify_all().unwrap().0, 2);

    let _ = fs::remove_dir_all(&work);
}

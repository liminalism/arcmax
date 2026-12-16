//! Comprehensive regression tests for release readiness (v0.2.0+), streaming
//! bounded-memory creation, parallel blocks, ArcMax encryption, presets,
//! extraction limits, and CLI usability.

use std::io::Cursor;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use arcmax::archive::{
    glob_match, probe_archive, AnyArchiveReader, ArchiveBuilder, ArchiveFormat, ArchiveWriter,
    ExtractionLimits, FreeArcOptions, FreeArcWriter, OverwritePolicy, Preset,
};
use arcmax::codec::EncryptionCodec;
use arcmax::crypto::{
    CipherAlgorithm, CipherMode, EncryptionOptions, KdfAlgorithm,
    DEFAULT_ARGON2_ITERATIONS, DEFAULT_PBKDF2_ITERATIONS, LEGACY_FREEARC_PBKDF2_ITERATIONS,
};
use arcmax::method::planner::PipelineContext;
use arcmax::{
    compress_with, ArcError, CodecPipeline, CompressionOptions, DecompressionOptions, Method,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arcmax_release_test_{name}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(feature = "cli")]
fn arcmax_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_arcmax"))
}

// ============================================================================
// 1. Block size validation (--block 0 / library guards)
// ============================================================================

#[test]
fn library_rejects_zero_block_size_and_memory_limit() {
    let err = compress_with(b"hello", CompressionOptions::default().with_block_size(0)).unwrap_err();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");

    let err = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .try_with_block_threshold(0)
        .err()
        .unwrap();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");

    let mut w = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .with_block_threshold(0);
    let err = w.add_file("a.txt", b"data").unwrap_err();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");

    let err = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .try_with_memory_limit(0)
        .err()
        .unwrap();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");

    let err = FreeArcWriter::new(
        Cursor::new(Vec::new()),
        FreeArcOptions {
            compression: "storing".into(),
            compression_level: 0,
            encryption: None,
            password: None,
        },
    )
    .unwrap()
    .try_with_block_threshold(0)
    .err()
    .unwrap();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");

    let err: ArcError = "4x4:b0:lzma".parse::<Method>().unwrap_err();
    assert!(matches!(err, ArcError::InvalidMethod(_)), "got {err:?}");
}

#[cfg(feature = "cli")]
#[test]
fn cli_rejects_zero_block_size_without_panicking() {
    let root = temp_dir("cli_block_zero");
    let src = root.join("input.txt");
    std::fs::write(&src, b"hello world").unwrap();
    let out = root.join("out.arc");

    let output = Command::new(arcmax_bin())
        .args([
            "create",
            out.to_str().unwrap(),
            src.to_str().unwrap(),
            "--block",
            "0",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success(), "CLI must reject --block 0");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("greater than zero") && !stderr.contains("panicked"),
        "expected clean error, got: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

// ============================================================================
// 2. Redacted Debug implementations for password-bearing structs
// ============================================================================

#[test]
fn debug_redacts_passwords_everywhere() {
    let secret = "SuperSecretPassphrase_98765";

    let c_opts = CompressionOptions::default().with_password(secret.as_bytes().to_vec());
    let dbg_c = format!("{c_opts:?}");
    assert!(!dbg_c.contains(secret), "CompressionOptions leaked password: {dbg_c}");
    assert!(dbg_c.contains("<redacted>"));

    let d_opts = DecompressionOptions::default().with_password(secret.as_bytes().to_vec());
    let dbg_d = format!("{d_opts:?}");
    assert!(!dbg_d.contains(secret), "DecompressionOptions leaked password: {dbg_d}");
    assert!(dbg_d.contains("<redacted>"));

    let ctx = PipelineContext {
        password: Some(secret.as_bytes().to_vec()),
    };
    let dbg_ctx = format!("{ctx:?}");
    assert!(!dbg_ctx.contains(secret), "PipelineContext leaked password: {dbg_ctx}");
    assert!(dbg_ctx.contains("<redacted>"));

    let pipe = CodecPipeline::with_password(Method::Store, secret.as_bytes().to_vec());
    let dbg_pipe = format!("{pipe:?}");
    assert!(!dbg_pipe.contains(secret), "CodecPipeline leaked password: {dbg_pipe}");
    assert!(dbg_pipe.contains("<redacted>"));

    let fa_opts = FreeArcOptions {
        compression: "lzma".into(),
        compression_level: 5,
        encryption: Some("aes-256".into()),
        password: Some(secret.to_string()),
    };
    let dbg_fa = format!("{fa_opts:?}");
    assert!(!dbg_fa.contains(secret), "FreeArcOptions leaked password: {dbg_fa}");
    assert!(dbg_fa.contains("<redacted>"));

    let codec = EncryptionCodec::new(EncryptionOptions::legacy_freearc(), secret.as_bytes().to_vec());
    let dbg_codec = format!("{codec:?}");
    assert!(!dbg_codec.contains(secret), "EncryptionCodec leaked password: {dbg_codec}");
    assert!(dbg_codec.contains("<redacted>"));

    let builder = ArchiveBuilder::new().password(secret);
    let dbg_builder = format!("{builder:?}");
    assert!(!dbg_builder.contains(secret), "ArchiveBuilder leaked password: {dbg_builder}");
    assert!(dbg_builder.contains("<redacted>"));
}

// ============================================================================
// 3. Stronger default KDF & legacy compatibility
// ============================================================================

#[test]
fn encryption_defaults_are_strong_and_legacy_parses_compatibly() {
    let def = EncryptionOptions::default();
    #[cfg(feature = "argon2")]
    {
        assert_eq!(def.kdf, KdfAlgorithm::Argon2id);
        assert_eq!(def.iterations, DEFAULT_ARGON2_ITERATIONS);
    }
    #[cfg(not(feature = "argon2"))]
    {
        assert_eq!(def.kdf, KdfAlgorithm::Pbkdf2);
        assert_eq!(def.iterations, DEFAULT_PBKDF2_ITERATIONS);
    }

    let legacy = EncryptionOptions::legacy_freearc();
    assert_eq!(legacy.kdf, KdfAlgorithm::Pbkdf2);
    assert_eq!(legacy.iterations, LEGACY_FREEARC_PBKDF2_ITERATIONS);

    // Legacy serialized method string without kdf/n keeps PBKDF2/1000
    let parsed_legacy: Method = "aes-256/ctr:s01020304:i05060708".parse().unwrap();
    match parsed_legacy {
        Method::Encryption(opts) => {
            assert_eq!(opts.kdf, KdfAlgorithm::Pbkdf2);
            assert_eq!(opts.iterations, LEGACY_FREEARC_PBKDF2_ITERATIONS);
        }
        other => panic!("expected Encryption, got {other:?}"),
    }

    // Explicit pbkdf2 without n gets strong default iterations
    let parsed_pbkdf2: Method = "aes-256/ctr:kdf=pbkdf2".parse().unwrap();
    match parsed_pbkdf2 {
        Method::Encryption(opts) => {
            assert_eq!(opts.kdf, KdfAlgorithm::Pbkdf2);
            assert_eq!(opts.iterations, DEFAULT_PBKDF2_ITERATIONS);
        }
        other => panic!("expected Encryption, got {other:?}"),
    }
}

// ============================================================================
// 4. ArcMax encrypted archive round-trip (Option A)
// ============================================================================

#[test]
fn arcmax_encrypted_archive_roundtrip_and_password_errors() {
    let payload = b"Confidential ArcMax encrypted payload! ".repeat(200);
    let enc = EncryptionOptions {
        cipher: CipherAlgorithm::Aes256,
        mode: CipherMode::Ctr,
        kdf: KdfAlgorithm::Pbkdf2,
        iterations: 100, // fast for unit test
        ..EncryptionOptions::default()
    };
    let method = Method::Pipeline(vec![Method::Store, Method::Encryption(enc)]);

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .with_method(method)
        .with_password(b"correct-horse".to_vec());
    writer.add_file("secret.txt", &payload).unwrap();
    let archive_bytes = writer.finish().unwrap().into_inner();

    // Probe reports encrypted == true
    let info = probe_archive(Cursor::new(&archive_bytes), None).unwrap();
    assert_eq!(info.format, ArchiveFormat::ArcMax);
    assert!(info.encrypted);
    assert_eq!(info.entry_count, 1);

    // Extracting without password fails with PasswordRequired
    let mut r_no_pw = AnyArchiveReader::open(Cursor::new(&archive_bytes), None).unwrap();
    let err = r_no_pw.extract_entry("secret.txt").unwrap_err();
    assert!(matches!(err, ArcError::PasswordRequired), "got {err:?}");

    // Extracting with wrong password fails with CryptoVerificationFailed
    let mut r_bad = AnyArchiveReader::open(
        Cursor::new(&archive_bytes),
        Some("wrong-pass".to_string()),
    )
    .unwrap();
    let err = r_bad.extract_entry("secret.txt").unwrap_err();
    assert!(
        matches!(err, ArcError::CryptoVerificationFailed),
        "got {err:?}"
    );

    // Extracting with right password succeeds byte-for-byte
    let mut r_ok = AnyArchiveReader::open(
        Cursor::new(&archive_bytes),
        Some("correct-horse".to_string()),
    )
    .unwrap();
    let recovered = r_ok.extract_entry("secret.txt").unwrap();
    assert_eq!(recovered, payload);
}

// ============================================================================
// 5. Streaming large files, bounded memory, parallel blocks & cancellation
// ============================================================================

#[test]
fn streaming_large_file_and_parallel_blocks_roundtrip() {
    // 1. ArcMax streaming large file (> block_threshold) + multiple small solid blocks with threads=4
    let large_payload: Vec<u8> = (0..(300 * 1024))
        .map(|i| ((i * 31 + (i >> 8)) & 0xFF) as u8)
        .collect();
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .with_method(Method::Store)
        .try_with_block_threshold(64 * 1024)
        .unwrap()
        .try_with_memory_limit(512 * 1024)
        .unwrap()
        .with_threads(4);

    for idx in 0..8 {
        let data = format!("block-file-{idx}-payload-").repeat(1200).into_bytes();
        writer.add_file(&format!("small/f{idx}.txt"), &data).unwrap();
    }
    let mut cursor = Cursor::new(&large_payload);
    writer
        .add_reader("big/streamed.bin", &mut cursor, Some(large_payload.len() as u64), 0, 0, 0)
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();

    let mut reader = AnyArchiveReader::open(Cursor::new(&bytes), None).unwrap();
    assert!(reader.block_count() >= 3);
    assert_eq!(reader.extract_entry("big/streamed.bin").unwrap(), large_payload);
    assert_eq!(
        reader.extract_entry("small/f5.txt").unwrap(),
        format!("block-file-5-payload-").repeat(1200).into_bytes()
    );

    // 2. FreeArc streaming large file (> block_threshold) directly to sink
    let mut fa_writer = FreeArcWriter::new(
        Cursor::new(Vec::new()),
        FreeArcOptions {
            compression: "lzma:d1m".into(),
            compression_level: 1,
            encryption: None,
            password: None,
        },
    )
    .unwrap()
    .try_with_block_threshold(64 * 1024)
    .unwrap();
    let mut cursor2 = Cursor::new(&large_payload);
    fa_writer
        .add_reader("streamed/large.bin", &mut cursor2, Some(large_payload.len() as u64), 0)
        .unwrap();
    fa_writer.add_file("tiny.txt", b"hello freearc").unwrap();
    let fa_bytes = fa_writer.finish().unwrap().into_inner();

    let mut fa_reader = AnyArchiveReader::open(Cursor::new(&fa_bytes), None).unwrap();
    assert_eq!(fa_reader.extract_entry("streamed/large.bin").unwrap(), large_payload);
    assert_eq!(fa_reader.extract_entry("tiny.txt").unwrap(), b"hello freearc");
}

#[test]
fn cancellation_aborts_archive_creation() {
    let cancel = Arc::new(AtomicBool::new(true));
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new()))
        .unwrap()
        .with_cancel_token(cancel);
    let err = writer.add_file("a.txt", b"payload").unwrap_err();
    assert!(matches!(err, ArcError::Cancelled), "got {err:?}");
}

// ============================================================================
// 6. ArchiveBuilder, Presets, ExtractionLimits & glob matching
// ============================================================================

#[test]
fn archive_builder_presets_and_extraction_limits() {
    assert!(glob_match("*.png", "assets/icons/logo.png"));
    assert!(glob_match("cache/**", "cache/a/b/c.tmp"));
    assert!(!glob_match("*.png", "assets/icons/logo.jpg"));

    let root = temp_dir("builder_limits");
    let arc_path = root.join("bundle.arc");

    ArchiveBuilder::new()
        .format(ArchiveFormat::ArcMax)
        .preset(Preset::Fast)
        .threads(2)
        .memory_limit(16 * 1024 * 1024)
        .group_by_type(true)
        .add_bytes("docs/readme.txt", b"hello docs ".repeat(50))
        .add_bytes("assets/logo.png", vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A])
        .add_bytes("cache/temp.dat", vec![1, 2, 3, 4])
        .finish(&arc_path)
        .unwrap();

    // Test max_total_bytes limit enforcement
    let out_fail = root.join("out_fail");
    let mut r = AnyArchiveReader::open_file(&arc_path, None).unwrap();
    let err = r
        .extract_to_dir_with_limits(
            &out_fail,
            &ExtractionLimits {
                max_total_bytes: Some(10),
                ..ExtractionLimits::default()
            },
            |_| {},
        )
        .unwrap_err();
    assert!(matches!(err, ArcError::LimitExceeded(_)), "got {err:?}");

    // Test include/exclude globs & OverwritePolicy::Error
    let out_ok = root.join("out_ok");
    let mut r = AnyArchiveReader::open_file(&arc_path, None).unwrap();
    let n = r
        .extract_to_dir_with_limits(
            &out_ok,
            &ExtractionLimits {
                include: vec!["*.txt".into(), "*.png".into()],
                exclude: vec!["cache/**".into()],
                overwrite: OverwritePolicy::Error,
                ..ExtractionLimits::default()
            },
            |_| {},
        )
        .unwrap();
    assert_eq!(n, 2);
    assert!(out_ok.join("docs/readme.txt").exists());
    assert!(out_ok.join("assets/logo.png").exists());
    assert!(!out_ok.join("cache/temp.dat").exists());

    // Re-extracting with OverwritePolicy::Error fails with AlreadyExists
    let mut r2 = AnyArchiveReader::open_file(&arc_path, None).unwrap();
    let err = r2
        .extract_to_dir_with_limits(
            &out_ok,
            &ExtractionLimits {
                include: vec!["*.txt".into()],
                overwrite: OverwritePolicy::Error,
                ..ExtractionLimits::default()
            },
            |_| {},
        )
        .unwrap_err();
    assert!(matches!(err, ArcError::Io(_)), "got {err:?}");

    let _ = std::fs::remove_dir_all(&root);
}

// ============================================================================
// 7. CLI regression tests: --level, --preset, --json, info, codecs, crypto stdin
// ============================================================================

#[cfg(feature = "cli")]
#[test]
fn cli_level_validation_json_info_codecs_and_encrypted_stdin() {
    let root = temp_dir("cli_features");
    let src = root.join("data");
    std::fs::create_dir_all(src.join("cache")).unwrap();
    std::fs::write(src.join("keep.txt"), b"keep me please ".repeat(100)).unwrap();
    std::fs::write(src.join("cache/skip.tmp"), b"skip this cache").unwrap();

    // 1. --level rejected for unsupported codecs (store, lz4) and conflicting inline level
    let bad_arc = root.join("bad.arc");
    for args in [
        vec!["create", bad_arc.to_str().unwrap(), src.to_str().unwrap(), "--method", "store", "--level", "5"],
        vec!["create", bad_arc.to_str().unwrap(), src.to_str().unwrap(), "--method", "lz4", "--level", "5"],
        vec!["create", bad_arc.to_str().unwrap(), src.to_str().unwrap(), "--method", "zstd:3", "--level", "9"],
    ] {
        let out = Command::new(arcmax_bin()).args(&args).output().unwrap();
        assert!(!out.status.success(), "expected failure for args {args:?}");
    }

    // 2. --level applied cleanly for lzma
    let lzma_arc = root.join("lzma_l1.arc");
    let st = Command::new(arcmax_bin())
        .args([
            "create",
            lzma_arc.to_str().unwrap(),
            src.to_str().unwrap(),
            "--method",
            "lzma",
            "--level",
            "1",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // 3. --dry-run does not create output file
    let dry_arc = root.join("dry.arc");
    let dry_out = Command::new(arcmax_bin())
        .args([
            "create",
            dry_arc.to_str().unwrap(),
            src.to_str().unwrap(),
            "--preset",
            "balanced",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    assert!(!dry_arc.exists());
    assert!(String::from_utf8_lossy(&dry_out.stdout).contains("[dry-run]"));

    // 4. Encrypted ArcMax via --password-stdin + info --json + list --json + verify --json
    let enc_arc = root.join("enc.arc");
    let mut child = Command::new(arcmax_bin())
        .args([
            "create",
            enc_arc.to_str().unwrap(),
            src.to_str().unwrap(),
            "--preset",
            "fast",
            "-e",
            "aes-256:kdf=pbkdf2:n100",
            "--password-stdin",
            "--threads",
            "2",
            "--memory-limit",
            "32M",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(b"stdin-pw-42\n").unwrap();
    }
    let enc_res = child.wait_with_output().unwrap();
    assert!(
        enc_res.status.success(),
        "encrypted create failed: {}",
        String::from_utf8_lossy(&enc_res.stderr)
    );

    let info_out = Command::new(arcmax_bin())
        .args(["info", enc_arc.to_str().unwrap(), "--json"])
        .env("ARCMAX_PASSWORD", "stdin-pw-42")
        .output()
        .unwrap();
    assert!(info_out.status.success());
    let info_s = String::from_utf8_lossy(&info_out.stdout);
    assert!(info_s.contains("\"encrypted\": true"), "info json: {info_s}");

    let list_out = Command::new(arcmax_bin())
        .args(["list", enc_arc.to_str().unwrap(), "--json"])
        .env("ARCMAX_PASSWORD", "stdin-pw-42")
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_s = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_s.contains("\"entries\": ["), "list json: {list_s}");

    let verify_out = Command::new(arcmax_bin())
        .args(["verify", enc_arc.to_str().unwrap(), "--json"])
        .env("ARCMAX_PASSWORD", "stdin-pw-42")
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let verify_s = String::from_utf8_lossy(&verify_out.stdout);
    assert!(verify_s.contains("\"ok\": true"), "verify json: {verify_s}");

    // 5. Selective extract with --include / --exclude
    let extract_dir = root.join("filtered_out");
    let ext_out = Command::new(arcmax_bin())
        .args([
            "extract",
            enc_arc.to_str().unwrap(),
            "-o",
            extract_dir.to_str().unwrap(),
            "--include",
            "*.txt",
            "--exclude",
            "**/cache/**",
        ])
        .env("ARCMAX_PASSWORD", "stdin-pw-42")
        .output()
        .unwrap();
    assert!(
        ext_out.status.success(),
        "filtered extract failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    assert!(extract_dir.join("data/keep.txt").exists());
    assert!(!extract_dir.join("data/cache/skip.tmp").exists());

    // 6. codecs --json
    let codecs_out = Command::new(arcmax_bin())
        .args(["codecs", "--json"])
        .output()
        .unwrap();
    assert!(codecs_out.status.success());
    let codecs_s = String::from_utf8_lossy(&codecs_out.stdout);
    assert!(codecs_s.contains("\"codecs\": ["), "codecs json: {codecs_s}");

    let _ = std::fs::remove_dir_all(&root);
}

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arcmax::archive::{FreeArcOptions, FreeArcReader, FreeArcWriter};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arcmax_interop_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("freearc")
}

fn arc_exe_path() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("FreeArc")
        .join("bin")
        .join("Arc.exe");
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn run_arc_exe_with_timeout(arc_exe: &Path, args: &[&str], timeout: Duration) -> std::process::Output {
    let mut cmd = Command::new(arc_exe);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn Arc.exe");
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("Arc.exe timed out after {:?} for args {:?}", timeout, args);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct GoldenCase<'a> {
    archive: &'a str,
    password: Option<&'a str>,
    expect_dirs: bool,
    expected_files: &'a [(&'a str, &'a str)],
}

#[test]
fn golden_freearc_fixtures_verify_and_extract_buffered_and_streaming() {
    let fx = fixtures_dir();
    let in_dir = fx.join("input");

    let text_bytes = fs::read(in_dir.join("text.txt")).unwrap();
    let nested_bytes = fs::read(in_dir.join("sub/nested.txt")).unwrap();
    let table_bytes = fs::read(in_dir.join("table.bin")).unwrap();
    let x86_bytes = fs::read(in_dir.join("x86.bin")).unwrap();
    let wav_bytes = fs::read(in_dir.join("sample.wav")).unwrap();
    let rep_bytes = fs::read(in_dir.join("rep_data.bin")).unwrap();

    let lookup_payload = |key: &str| -> &[u8] {
        match key {
            "text.txt" => &text_bytes,
            "sub/nested.txt" => &nested_bytes,
            "table.bin" => &table_bytes,
            "x86.bin" => &x86_bytes,
            "sample.wav" => &wav_bytes,
            "rep_data.bin" => &rep_bytes,
            other => panic!("unknown fixture key {other}"),
        }
    };

    let stage_files: &[(&str, &str)] = &[("text.txt", "text.txt"), ("sub/nested.txt", "sub/nested.txt")];

    // Note: `Arc.exe` 0.666 routes `-msrep` to external `srep.exe` in `arc.ini` (not bundled
    // in `FreeArc/bin/`), so `srep` in FreeArc containers is tested via `FreeArcWriter` ->
    // `FreeArcReader` in `freearc_writer_srep_roundtrip` below.
    let cases = [
        GoldenCase { archive: "ppmd_r0.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "ppmd_r1.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "ppmd_r2.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "tor3.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "grzip.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "dict.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "lzp.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "4x4_lzma.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "4x4_tor.arc", password: None, expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "rep.arc", password: None, expect_dirs: false, expected_files: &[("rep_data.bin", "rep_data.bin")] },
        GoldenCase { archive: "delta.arc", password: None, expect_dirs: false, expected_files: &[("table.bin", "table.bin")] },
        GoldenCase { archive: "delta_lzma.arc", password: None, expect_dirs: false, expected_files: &[("table.bin", "table.bin")] },
        GoldenCase { archive: "exe.arc", password: None, expect_dirs: false, expected_files: &[("x86.bin", "x86.bin")] },
        GoldenCase { archive: "dispack.arc", password: None, expect_dirs: false, expected_files: &[("x86.bin", "x86.bin")] },
        GoldenCase { archive: "mm.arc", password: None, expect_dirs: false, expected_files: &[("sample.wav", "sample.wav")] },
        GoldenCase { archive: "tta.arc", password: None, expect_dirs: false, expected_files: &[("sample.wav", "sample.wav")] },
        GoldenCase { archive: "enc_aes_ctr.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_aes_cfb.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_blowfish_ctr.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_blowfish_cfb.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_twofish_ctr.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_twofish_cfb.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_serpent_ctr.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_serpent_cfb.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
        GoldenCase { archive: "enc_headers_aes.arc", password: Some("secret"), expect_dirs: true, expected_files: stage_files },
    ];

    let work_dir = temp_dir("golden");
    let mut failures: Vec<String> = Vec::new();

    for case in &cases {
        let arc_path = fx.join(case.archive);
        let file = File::open(&arc_path)
            .unwrap_or_else(|e| panic!("failed to open {}: {e}", arc_path.display()));
        let reader = match FreeArcReader::new(file, case.password.map(str::to_string)) {
            Ok(r) => r,
            Err(e) => {
                failures.push(format!("{}: FreeArcReader::new failed: {e:#}", case.archive));
                continue;
            }
        };

        // Verify Header block & Directory block in Footer control_blocks
        assert!(
            reader.footer.control_blocks.len() >= 2,
            "{}: expected Header + Directory control blocks",
            case.archive
        );
        assert_eq!(
            format!("{:?}", reader.footer.control_blocks[0].block_type),
            "Header",
            "{}: first control block must be Header",
            case.archive
        );
        assert_eq!(
            reader.footer.control_blocks[0].pos,
            Some(0),
            "{}: Header block must start at offset 0",
            case.archive
        );

        // Verify non-zero timestamps on all entries and `is_dir` entries when expected
        let mut saw_dir_entry = false;
        for f in &reader.directory.files {
            assert_ne!(
                f.time, 0,
                "{}: entry '{}' should have non-zero timestamp",
                case.archive,
                reader.file_path(f)
            );
            if f.is_dir {
                saw_dir_entry = true;
            }
        }
        if case.expect_dirs {
            assert!(
                saw_dir_entry,
                "{}: expected at least one is_dir directory entry",
                case.archive
            );
        }

        // 1. Buffered extraction path
        let mut buffered: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut buffered_dirs: Vec<String> = Vec::new();
        if let Err(e) = reader.extract_all_with_callback(|progress, is_dir, data| {
            if is_dir {
                buffered_dirs.push(progress.path);
            } else {
                buffered.insert(progress.path, data);
            }
            Ok(())
        }) {
            failures.push(format!("{}: buffered extract failed: {e:#}", case.archive));
            continue;
        }

        if case.expect_dirs {
            assert!(
                buffered_dirs.iter().any(|d| d == "empty_dir"),
                "{}: missing empty_dir in {:?}",
                case.archive,
                buffered_dirs
            );
            assert!(
                buffered_dirs.iter().any(|d| d == "sub"),
                "{}: missing sub in {:?}",
                case.archive,
                buffered_dirs
            );
        }
        for (arc_name, key) in case.expected_files {
            let got = buffered.get(*arc_name).unwrap_or_else(|| {
                panic!(
                    "{}: missing extracted file '{}' in {:?}",
                    case.archive,
                    arc_name,
                    buffered.keys().collect::<Vec<_>>()
                )
            });
            assert_eq!(
                got.as_slice(),
                lookup_payload(key),
                "{}: buffered byte mismatch for '{}'",
                case.archive,
                arc_name
            );
        }

        // 2. Streaming verification + streaming extraction path
        if let Err(e) = reader.verify_all() {
            failures.push(format!("{}: verify_all failed: {e:#}", case.archive));
            continue;
        }

        let out_dir = work_dir.join(case.archive.trim_end_matches(".arc"));
        fs::create_dir_all(&out_dir).unwrap();
        let (stream_count, stream_bytes) = match reader.process_all_streaming(Some(&out_dir), |_| {}) {
            Ok(v) => v,
            Err(e) => {
                failures.push(format!("{}: process_all_streaming failed: {e:#}", case.archive));
                continue;
            }
        };
        let expected_total_bytes: u64 = case
            .expected_files
            .iter()
            .map(|(_, key)| lookup_payload(key).len() as u64)
            .sum();
        assert_eq!(stream_count, case.expected_files.len(), "{}", case.archive);
        assert_eq!(stream_bytes, expected_total_bytes, "{}", case.archive);

        if case.expect_dirs {
            assert!(
                out_dir.join("empty_dir").is_dir(),
                "{}: streaming did not create empty_dir",
                case.archive
            );
            assert!(
                out_dir.join("sub").is_dir(),
                "{}: streaming did not create sub",
                case.archive
            );
        }
        for (arc_name, key) in case.expected_files {
            let disk_bytes = fs::read(out_dir.join(arc_name)).unwrap();
            assert_eq!(
                disk_bytes.as_slice(),
                lookup_payload(key),
                "{}: streaming byte mismatch for '{}'",
                case.archive,
                arc_name
            );
        }
    }
    assert!(failures.is_empty(), "Golden fixture failures:\n{}", failures.join("\n"));

    // Encrypted golden archives must reject wrong or missing passwords
    for enc_arc in [
        "enc_aes_ctr.arc",
        "enc_twofish_cfb.arc",
        "enc_serpent_ctr.arc",
        "enc_headers_aes.arc",
    ] {
        let p = fx.join(enc_arc);
        if enc_arc == "enc_headers_aes.arc" {
            assert!(FreeArcReader::new(File::open(&p).unwrap(), None).is_err());
            assert!(FreeArcReader::new(File::open(&p).unwrap(), Some("wrong".into())).is_err());
        } else {
            let r_no_pw = FreeArcReader::new(File::open(&p).unwrap(), None).unwrap();
            assert!(r_no_pw.verify_all().is_err());
            let r_bad_pw = FreeArcReader::new(File::open(&p).unwrap(), Some("wrong".into())).unwrap();
            assert!(r_bad_pw.verify_all().is_err());
        }
    }

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn freearc_writer_srep_and_fixed_flag_encryption_roundtrip() {
    let fx = fixtures_dir().join("input");
    let srep_bytes = fs::read(fx.join("srep_data.bin")).unwrap();
    let text_bytes = fs::read(fx.join("text.txt")).unwrap();

    // SREP + SREP+LZMA via FreeArcWriter -> FreeArcReader
    for method in ["srep", "srep+lzma:1mb"] {
        let mut w = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            FreeArcOptions {
                compression: method.to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_dir("srep_dir", 1_718_454_600).unwrap();
        w.add_file_with_time("srep_dir/srep_data.bin", &srep_bytes, 1_718_454_600)
            .unwrap();
        let arc_bytes = w.finish().unwrap().into_inner();

        let r = FreeArcReader::new(Cursor::new(arc_bytes), None).unwrap();
        assert_eq!(r.extract_file(1).unwrap(), srep_bytes);
        let (cnt, bytes) = r.verify_all().unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(bytes, srep_bytes.len() as u64);
    }

    // `:f` (UTF-8 password encoding) across all 4 ciphers & both CTR/CFB modes
    for enc in [
        "aes-256/ctr:f",
        "aes-256/cfb:f",
        "blowfish/ctr:f",
        "blowfish/cfb:f",
        "twofish-256/ctr:f",
        "twofish-256/cfb:f",
        "serpent-256/ctr:f",
        "serpent-256/cfb:f",
    ] {
        let mut w = FreeArcWriter::new(
            Cursor::new(Vec::new()),
            FreeArcOptions {
                compression: "lzma:1mb".to_string(),
                compression_level: 5,
                encryption: Some(enc.to_string()),
                password: Some("pässwörd-utf8".to_string()),
            },
        )
        .unwrap();
        w.add_file_with_time("text.txt", &text_bytes, 1_718_454_600)
            .unwrap();
        let arc_bytes = w.finish().unwrap().into_inner();

        let r = FreeArcReader::new(
            Cursor::new(arc_bytes.clone()),
            Some("pässwörd-utf8".to_string()),
        )
        .unwrap_or_else(|e| panic!("{enc} open failed: {e:#}"));
        assert_eq!(r.extract_file(0).unwrap(), text_bytes, "{enc} buffered");
        assert_eq!(
            r.verify_all().unwrap(),
            (1, text_bytes.len() as u64),
            "{enc} streaming"
        );

        assert!(
            FreeArcReader::new(Cursor::new(arc_bytes.clone()), Some("wrong".to_string())).is_err(),
            "{enc} should reject wrong pw"
        );
        assert!(
            FreeArcReader::new(Cursor::new(arc_bytes), None).is_err(),
            "{enc} should reject missing pw"
        );
    }
}

#[test]
fn freearc_writer_archives_verified_and_extracted_by_official_arc_exe() {
    let Some(arc_exe) = arc_exe_path() else {
        return;
    };

    let fx = fixtures_dir().join("input");
    let text = fs::read(fx.join("text.txt")).unwrap();
    let nested = fs::read(fx.join("sub/nested.txt")).unwrap();
    let wav = fs::read(fx.join("sample.wav")).unwrap();
    let table = fs::read(fx.join("table.bin")).unwrap();

    let work_dir = temp_dir("arc_exe_interop");

    let cases: Vec<(&str, &[u8], Option<&str>, Option<&str>)> = vec![
        ("storing", &text, None, None),
        ("lzma:1mb", &text, None, None),
        ("ppmd:6:4mb", &text, None, None),
        ("ppmd:6:4mb:r1", &text, None, None),
        ("ppmd:6:4mb:r2", &text, None, None),
        ("tor:3", &text, None, None),
        ("grzip", &text, None, None),
        ("mm", &wav, None, None),
        ("tta", &wav, None, None),
        ("delta", &table, None, None),
        ("delta+lzma:1mb", &table, None, None),
        ("4x4:b4kb:lzma:1mb", &text, None, None),
        ("rep:1mb+exe+delta+lzma:1mb", &text, None, None),
        ("dict:1mb+lzma:1mb", &text, None, None),
        ("lzp:b64kb:16:h12+lzma:1mb", &text, None, None),
        ("lzma:1mb", &text, Some("aes-256/ctr"), Some("secret")),
        ("lzma:1mb", &text, Some("aes-256/cfb"), Some("secret")),
        ("lzma:1mb", &text, Some("blowfish/ctr"), Some("secret")),
        ("lzma:1mb", &text, Some("blowfish/cfb"), Some("secret")),
        ("lzma:1mb", &text, Some("twofish-256/ctr"), Some("secret")),
        ("lzma:1mb", &text, Some("twofish-256/cfb"), Some("secret")),
        ("lzma:1mb", &text, Some("serpent-256/ctr"), Some("secret")),
        ("lzma:1mb", &text, Some("serpent-256/cfb"), Some("secret")),
    ];

    let timeout = Duration::from_secs(10);

    for (idx, (method, payload, enc, pwd)) in cases.iter().enumerate() {
        let arc_path = work_dir.join(format!("writer_{idx}.arc"));
        let out_dir = work_dir.join(format!("out_{idx}"));
        fs::create_dir_all(&out_dir).unwrap();

        let f = File::create(&arc_path).unwrap();
        let mut writer = FreeArcWriter::new(
            f,
            FreeArcOptions {
                compression: (*method).to_string(),
                compression_level: 5,
                encryption: enc.map(str::to_string),
                password: pwd.map(str::to_string),
            },
        )
        .unwrap();
        writer.add_dir("empty_dir", 1_718_454_600).unwrap();
        writer.add_dir("sub", 1_718_454_600).unwrap();
        writer
            .add_file_with_time("payload.bin", payload, 1_718_454_600)
            .unwrap();
        writer
            .add_file_with_time("sub/nested.txt", &nested, 1_718_454_600)
            .unwrap();
        let mut handle = writer.finish().unwrap();
        handle.flush().unwrap();
        drop(handle);

        let arc_str = arc_path.to_str().unwrap();
        let pw_arg = pwd.map(|p| format!("-p{p}"));

        // `Arc.exe t`
        let mut t_args = vec!["t", "-y"];
        if let Some(ref pa) = pw_arg {
            t_args.push(pa);
        }
        t_args.push(arc_str);
        let t_out = run_arc_exe_with_timeout(&arc_exe, &t_args, timeout);
        assert!(
            t_out.status.success(),
            "Arc.exe t failed for {method} ({enc:?}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&t_out.stdout),
            String::from_utf8_lossy(&t_out.stderr)
        );

        // `Arc.exe x`
        let dp_arg = format!("-dp{}", out_dir.display());
        let mut x_args = vec!["x", "-y"];
        if let Some(ref pa) = pw_arg {
            x_args.push(pa);
        }
        x_args.push(arc_str);
        x_args.push(&dp_arg);
        let x_out = run_arc_exe_with_timeout(&arc_exe, &x_args, timeout);
        assert!(
            x_out.status.success(),
            "Arc.exe x failed for {method} ({enc:?}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&x_out.stdout),
            String::from_utf8_lossy(&x_out.stderr)
        );

        assert!(
            out_dir.join("empty_dir").is_dir(),
            "Arc.exe x did not create empty_dir for {method}"
        );
        assert!(
            out_dir.join("sub").is_dir(),
            "Arc.exe x did not create sub for {method}"
        );
        assert_eq!(
            fs::read(out_dir.join("payload.bin")).unwrap(),
            *payload,
            "Arc.exe x payload mismatch for {method} ({enc:?})"
        );
        assert_eq!(
            fs::read(out_dir.join("sub/nested.txt")).unwrap(),
            nested,
            "Arc.exe x nested mismatch for {method} ({enc:?})"
        );

        // Check `Arc.exe l` reports expected 2024-06-15 timestamp on sample case
        if idx == 0 {
            let l_out = run_arc_exe_with_timeout(&arc_exe, &["l", "-y", arc_str], timeout);
            assert!(l_out.status.success());
            let l_str = String::from_utf8_lossy(&l_out.stdout);
            assert!(
                l_str.contains("2024-06-15"),
                "Arc.exe l missing expected timestamp:\n{l_str}"
            );
        }
    }

    let _ = fs::remove_dir_all(&work_dir);
}

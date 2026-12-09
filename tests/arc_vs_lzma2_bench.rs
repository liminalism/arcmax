//! Comprehensive ARC specialty codecs vs LZMA2 / 7-Zip Ultra benchmark.
//!
//! Answers: "Where (if anywhere) do ARC's specialized codecs beat LZMA2-Ultra
//! in compression ratio, encode speed, or decode speed?"
//!
//! Run in release mode (with `--features bsc` to include libbsc BWT+QLFC):
//! ```powershell
//! cargo test --release --features bsc --test arc_vs_lzma2_bench -- --ignored --nocapture
//! ```
//!
//! Optional: benchmark any custom file or folder directly:
//! ```powershell
//! $env:ARCMAX_BENCH_PATH="C:\path\to\file_or_folder"
//! cargo test --release --features bsc --test arc_vs_lzma2_bench custom_path -- --ignored --nocapture
//! ```

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use arcmax::codec::dict::DictOptions;
use arcmax::codec::filters::{
    BcjX86Options, DeltaOptions, DispackOptions, FloatPrecision, FloatXorOptions, LpcOptions,
};
use arcmax::codec::lzma::LzmaOptions;
use arcmax::codec::lzp::LzpOptions;
use arcmax::codec::ppmd::{PpmdOptions, PpmdVariant};
use arcmax::codec::rep::RepOptions;
use arcmax::codec::tornado::TornadoOptions;
use arcmax::codec::zstd::ZstdOptions;
use arcmax::method::pipeline::CodecPipeline;
use arcmax::method::Method;
use arcmax::srep::{HashKind, OutputMode, SrepConfig};
use walkdir::WalkDir;

#[cfg(feature = "bsc")]
use arcmax::codec::BscOptions;

const MIB: f64 = 1024.0 * 1024.0;

struct BenchRow {
    label: String,
    compressed: usize,
    encode: Duration,
    decode: Duration,
    ok: bool,
    err: Option<String>,
}

fn lzma2_preset(level: u8, dict_mib: u32, nice_len: Option<u32>) -> Method {
    Method::Lzma(LzmaOptions {
        dict_size: dict_mib * 1024 * 1024,
        lc: 3,
        lp: 0,
        pb: 2,
        level: Some(level),
        nice_len,
        lzma2: true,
    })
}

fn lzma2_ultra(dict_mib: u32) -> Method {
    lzma2_preset(9, dict_mib, Some(273))
}

fn lzma2_default(dict_mib: u32) -> Method {
    lzma2_preset(5, dict_mib, None)
}

fn ppmd_h(order: u8, mem_mib: usize) -> Method {
    Method::Ppmd(PpmdOptions {
        order,
        memory_size: mem_mib * 1024 * 1024,
        variant: PpmdVariant::H,
    })
}

fn srep_default() -> Method {
    Method::Srep(SrepConfig {
        output_mode: OutputMode::IoLz,
        hash: HashKind::None,
        block_size: 8 * 1024 * 1024,
        ..SrepConfig::default()
    })
}

fn srep_cdc() -> Method {
    Method::Srep(SrepConfig {
        method: arcmax::srep::Method::M1,
        output_mode: OutputMode::IoLz,
        hash: HashKind::None,
        min_match: 512,
        block_size: 8 * 1024 * 1024,
        ..SrepConfig::default()
    })
}

fn rep_big(block_mib: usize) -> Method {
    Method::Rep(RepOptions {
        block_size: block_mib * 1024 * 1024,
        min_match_len: 512,
        ..RepOptions::default()
    })
}

#[cfg(feature = "bsc")]
fn bsc_default() -> Method {
    Method::Bsc(BscOptions::default())
}

fn run_method(label: &str, method: Method, data: &[u8]) -> BenchRow {
    let mut enc = CodecPipeline::new(method.clone());
    let mut compressed = Vec::new();
    let t0 = Instant::now();
    if let Err(e) = enc.compress(&mut Cursor::new(data), &mut compressed) {
        return BenchRow {
            label: label.to_string(),
            compressed: 0,
            encode: t0.elapsed(),
            decode: Duration::ZERO,
            ok: false,
            err: Some(format!("encode: {e}")),
        };
    }
    let encode = t0.elapsed();

    let mut dec = CodecPipeline::new(method);
    let mut restored = Vec::with_capacity(data.len());
    let t1 = Instant::now();
    if let Err(e) = dec.decompress(&mut Cursor::new(&compressed), &mut restored) {
        return BenchRow {
            label: label.to_string(),
            compressed: compressed.len(),
            encode,
            decode: t1.elapsed(),
            ok: false,
            err: Some(format!("decode: {e}")),
        };
    }
    let decode = t1.elapsed();

    let ok = restored == data;
    BenchRow {
        label: label.to_string(),
        compressed: compressed.len(),
        encode,
        decode,
        ok,
        err: if ok {
            None
        } else {
            Some(format!(
                "roundtrip mismatch (got {} vs expected {})",
                restored.len(),
                data.len()
            ))
        },
    }
}

/// Optionally benchmark real `7z.exe` CLI (LZMA2 Ultra `-mx=9`) if available on PATH.
fn run_7z_ultra(data: &[u8], tag: &str) -> Option<BenchRow> {
    let tmp = std::env::temp_dir().join(format!("arcmax_bench_7z_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).ok()?;
    let in_path = tmp.join("input.bin");
    let arc_path = tmp.join("out.7z");
    let out_dir = tmp.join("ext");
    fs::write(&in_path, data).ok()?;

    let t0 = Instant::now();
    let enc = Command::new("7z")
        .args([
            "a",
            "-t7z",
            "-mx=9",
            "-m0=lzma2",
            "-mmt=on",
            "-y",
            arc_path.to_str()?,
            in_path.to_str()?,
        ])
        .output()
        .ok()?;
    let encode = t0.elapsed();
    if !enc.status.success() {
        let _ = fs::remove_dir_all(&tmp);
        return None;
    }

    let compressed = fs::metadata(&arc_path).ok()?.len() as usize;

    let t1 = Instant::now();
    let dec = Command::new("7z")
        .args([
            "x",
            "-y",
            arc_path.to_str()?,
            &format!("-o{}", out_dir.display()),
        ])
        .output()
        .ok()?;
    let decode = t1.elapsed();

    let ok = dec.status.success()
        && fs::read(out_dir.join("input.bin"))
            .map(|b| b == data)
            .unwrap_or(false);

    let _ = fs::remove_dir_all(&tmp);
    Some(BenchRow {
        label: "7z -mx=9 (LZMA2 Ultra, MT)".to_string(),
        compressed,
        encode,
        decode,
        ok,
        err: if ok { None } else { Some("7z verify failed".into()) },
    })
}

fn print_table(title: &str, data: &[u8], rows: &[BenchRow]) {
    let orig = data.len();
    let baseline = rows
        .iter()
        .find(|r| r.ok && r.label.starts_with("lzma2-ultra"))
        .map(|r| r.compressed)
        .unwrap_or(orig);

    println!();
    println!("==========================================================================================");
    println!(
        "  {title}  â€”  {:.2} MiB ({} bytes)",
        orig as f64 / MIB,
        orig
    );
    println!("==========================================================================================");
    println!(
        "{:<30} {:>11} {:>8} {:>10} {:>10} {:>10}  {}",
        "Method", "Compressed", "Ratio", "vs LZMA2-9", "Enc MiB/s", "Dec MiB/s", "Status"
    );
    println!("{}", "-".repeat(90));

    for r in rows {
        if !r.ok {
            println!(
                "{:<30} {:>11} {:>8} {:>10} {:>10} {:>10}  ERR: {}",
                r.label,
                "-",
                "-",
                "-",
                "-",
                "-",
                r.err.as_deref().unwrap_or("failed")
            );
            continue;
        }
        let ratio = r.compressed as f64 / orig as f64 * 100.0;
        let delta_pct = (r.compressed as f64 - baseline as f64) / baseline as f64 * 100.0;
        let delta_str = if r.compressed == baseline && r.label.starts_with("lzma2-ultra") {
            "baseline".to_string()
        } else {
            format!("{delta_pct:+.1}%")
        };
        let enc_mbs = (orig as f64 / MIB) / r.encode.as_secs_f64().max(1e-6);
        let dec_mbs = (orig as f64 / MIB) / r.decode.as_secs_f64().max(1e-6);
        println!(
            "{:<30} {:>11} {:>7.2}% {:>10} {:>10.1} {:>10.1}  OK",
            r.label, r.compressed, ratio, delta_str, enc_mbs, dec_mbs
        );
    }
}

fn collect_files(roots: &[&str], exts: &[&str], max_bytes: usize) -> Vec<u8> {
    let mut paths: Vec<PathBuf> = Vec::new();
    for root in roots {
        let p = Path::new(root);
        if !p.exists() {
            continue;
        }
        for entry in WalkDir::new(p).sort_by_file_name().into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            if !exts.is_empty() {
                let ok_ext = entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
                    .unwrap_or(false);
                if !ok_ext {
                    continue;
                }
            }
            paths.push(entry.into_path());
        }
    }
    let mut out = Vec::new();
    for p in paths {
        if let Ok(bytes) = fs::read(&p) {
            if out.len() + bytes.len() > max_bytes && !out.is_empty() {
                break;
            }
            out.extend_from_slice(&bytes);
        }
    }
    out
}

/// Realistic 16-bit stereo 44.1 kHz PCM audio (harmonics + slow vibrato + envelope + subtle dither).
fn synth_realistic_pcm_wav(bytes: usize) -> Vec<u8> {
    let frames = bytes / 4;
    let mut out = Vec::with_capacity(frames * 4);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_noise = || -> f64 {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let v = ((rng >> 33) as i32) as f64 / (i32::MAX as f64);
        v * 24.0 // subtle ~12-bit noise floor
    };
    for i in 0..frames {
        let t = i as f64 / 44100.0;
        let env = 0.5 + 0.45 * (t * 1.7).sin() * (t * 0.31).cos();
        let base_freq = 220.0 + 4.5 * (t * 5.2).sin();
        let l = env
            * (11000.0 * (2.0 * std::f64::consts::PI * base_freq * t).sin()
                + 5200.0 * (2.0 * std::f64::consts::PI * base_freq * 2.0 * t + 0.3).sin()
                + 2400.0 * (2.0 * std::f64::consts::PI * base_freq * 3.0 * t + 1.1).sin()
                + 1100.0 * (2.0 * std::f64::consts::PI * 330.0 * t).sin())
            + next_noise();
        let r = env
            * (10500.0 * (2.0 * std::f64::consts::PI * base_freq * t + 0.08).sin()
                + 4900.0 * (2.0 * std::f64::consts::PI * base_freq * 2.0 * t + 0.5).sin()
                + 2600.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()
                + 950.0 * (2.0 * std::f64::consts::PI * 554.37 * t).sin())
            + next_noise();
        let ls = (l.clamp(-32767.0, 32767.0)) as i16;
        let rs = (r.clamp(-32767.0, 32767.0)) as i16;
        out.extend_from_slice(&ls.to_le_bytes());
        out.extend_from_slice(&rs.to_le_bytes());
    }
    out
}

/// Realistic smooth 32-bit IEEE-754 scientific/sensor time series (4 channels x f32).
fn synth_scientific_floats(bytes: usize) -> Vec<u8> {
    let rows = bytes / 16;
    let mut out = Vec::with_capacity(rows * 16);
    let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
    let mut jitter = || -> f32 {
        rng = rng.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
        ((rng >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.002
    };
    for i in 0..rows {
        let t = i as f32 * 0.001;
        let c0: f32 = 293.15 + 4.2 * (t * 0.7).sin() + jitter();
        let c1: f32 = 1013.25 + 12.5 * (t * 0.13).cos() + jitter();
        let c2: f32 = 9.80665 + 0.15 * (t * 2.3).sin() * (t * 0.4).cos() + jitter();
        let c3: f32 = 0.0042 * t + 1.1 * (t * 0.25).sin() + jitter();
        out.extend_from_slice(&c0.to_le_bytes());
        out.extend_from_slice(&c1.to_le_bytes());
        out.extend_from_slice(&c2.to_le_bytes());
        out.extend_from_slice(&c3.to_le_bytes());
    }
    out
}

/// Deterministic high-entropy incompressible filler (simulates compressed media in a backup).
fn synth_incompressible(bytes: usize) -> Vec<u8> {
    let mut out = vec![0u8; bytes];
    let mut s: u64 = 0x1234_5678_9ABC_DEF0;
    for chunk in out.chunks_exact_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        chunk.copy_from_slice(&s.to_le_bytes());
    }
    out
}

#[test]
#[ignore = "comprehensive ARC vs LZMA2 benchmark; run with --release --features bsc -- --ignored --nocapture"]
fn arc_specialty_vs_lzma2_matrix() {
    // ------------------------------------------------------------------------
    // 1. English Prose / Markdown Docs (~1.84 MiB)
    // ------------------------------------------------------------------------
    let prose = collect_files(
        &[r"D:\projects\openarc\misc\llm-doc", r"D:\projects\AKR"],
        &["md"],
        4 * 1024 * 1024,
    );
    if !prose.is_empty() {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &prose),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &prose),
            run_method("zstd:3 (fast)", Method::Zstd(ZstdOptions { level: 3 }), &prose),
            run_method("zstd:19 (max)", Method::Zstd(ZstdOptions { level: 19 }), &prose),
            run_method("tornado:5 (ARC fast)", Method::Tornado(TornadoOptions::preset(5).unwrap()), &prose),
            run_method("ppmd:o6:32M (ARC text)", ppmd_h(6, 32), &prose),
            run_method("ppmd:o12:64M (ARC text max)", ppmd_h(12, 64), &prose),
            run_method(
                "dict+ppmd:o12:64M",
                Method::Pipeline(vec![Method::Dict(DictOptions::default()), ppmd_h(12, 64)]),
                &prose,
            ),
            run_method(
                "dict+lzp+ppmd:o12:64M",
                Method::Pipeline(vec![
                    Method::Dict(DictOptions::default()),
                    Method::Lzp(LzpOptions::default()),
                    ppmd_h(12, 64),
                ]),
                &prose,
            ),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method("bsc (BWT+LZP+QLFC)", bsc_default(), &prose));
        if let Some(r) = run_7z_ultra(&prose, "prose") {
            rows.push(r);
        }
        print_table("1. English Prose / Markdown Docs (real .md)", &prose, &rows);
    }

    // ------------------------------------------------------------------------
    // 2. Source Code Corpus: Rust + C/C++ (~3.48 MiB)
    // ------------------------------------------------------------------------
    let code = collect_files(
        &[r"D:\projects\arcmax\src", r"D:\projects\arcmax\freearc_cpp_lib"],
        &["rs", "cpp", "c", "h", "hpp"],
        6 * 1024 * 1024,
    );
    if !code.is_empty() {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &code),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &code),
            run_method("zstd:19 (max)", Method::Zstd(ZstdOptions { level: 19 }), &code),
            run_method("tornado:5 (ARC fast)", Method::Tornado(TornadoOptions::preset(5).unwrap()), &code),
            run_method("ppmd:o8:64M (ARC text)", ppmd_h(8, 64), &code),
            run_method("ppmd:o12:64M (ARC text max)", ppmd_h(12, 64), &code),
            run_method(
                "dict+ppmd:o12:64M",
                Method::Pipeline(vec![Method::Dict(DictOptions::default()), ppmd_h(12, 64)]),
                &code,
            ),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method("bsc (BWT+LZP+QLFC)", bsc_default(), &code));
        if let Some(r) = run_7z_ultra(&code, "code") {
            rows.push(r);
        }
        print_table("2. Source Code Corpus (real .rs/.cpp/.c/.h)", &code, &rows);
    }

    // ------------------------------------------------------------------------
    // 3. Compiled x86-64 Windows Executables (~14.06 MiB)
    // ------------------------------------------------------------------------
    let mut exe_data = Vec::new();
    for p in [
        r"D:\projects\arcmax\target\release\arcmax.exe",
        r"D:\projects\openarc\openarc.exe",
    ] {
        if let Ok(b) = fs::read(p) {
            exe_data.extend_from_slice(&b);
        }
    }
    if !exe_data.is_empty() {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &exe_data),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &exe_data),
            run_method("zstd:3 (fast)", Method::Zstd(ZstdOptions { level: 3 }), &exe_data),
            run_method("zstd:19 (max)", Method::Zstd(ZstdOptions { level: 19 }), &exe_data),
            run_method("tornado:5 (ARC fast)", Method::Tornado(TornadoOptions::preset(5).unwrap()), &exe_data),
            run_method(
                "exe(BCJ)+lzma2-ultra",
                Method::Pipeline(vec![Method::BcjX86(BcjX86Options), lzma2_ultra(64)]),
                &exe_data,
            ),
            run_method(
                "dispack+lzma2-ultra",
                Method::Pipeline(vec![
                    Method::Dispack(DispackOptions::default()),
                    lzma2_ultra(64),
                ]),
                &exe_data,
            ),
            run_method("ppmd:o8:64M", ppmd_h(8, 64), &exe_data),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method("bsc (BWT+LZP+QLFC)", bsc_default(), &exe_data));
        if let Some(r) = run_7z_ultra(&exe_data, "exe") {
            rows.push(r);
        }
        print_table("3. Real Windows x86-64 Executables (arcmax.exe + openarc.exe)", &exe_data, &rows);
    }

    // ------------------------------------------------------------------------
    // 4. Structured SQLite Databases (~4.6 MiB real .sqlite files)
    // ------------------------------------------------------------------------
    let sqlite = collect_files(
        &[
            r"D:\projects\AKR\.akr\cache",
            r"D:\projects\bailiwick\.akr\cache",
            r"D:\projects\color-print-project\.akr\cache",
            r"D:\projects\android-gallery\JPXL-Gallery\.akr\cache",
        ],
        &["sqlite"],
        6 * 1024 * 1024,
    );
    if !sqlite.is_empty() {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &sqlite),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &sqlite),
            run_method("zstd:19 (max)", Method::Zstd(ZstdOptions { level: 19 }), &sqlite),
            run_method("ppmd:o10:64M", ppmd_h(10, 64), &sqlite),
            run_method(
                "delta:4+lzma2-ultra",
                Method::Pipeline(vec![Method::Delta(DeltaOptions { stride: 4 }), lzma2_ultra(64)]),
                &sqlite,
            ),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method("bsc (BWT+LZP+QLFC)", bsc_default(), &sqlite));
        if let Some(r) = run_7z_ultra(&sqlite, "sqlite") {
            rows.push(r);
        }
        print_table("4. Structured SQLite Databases (real .sqlite)", &sqlite, &rows);
    }

    // ------------------------------------------------------------------------
    // 5. Long-Range Backup Deduplication (>64 MiB separation â€” beyond LZMA2 dict)
    //    [14 MiB EXE + 3.5 MiB code] + [64 MiB incompressible media] + [modified copy]
    // ------------------------------------------------------------------------
    if !exe_data.is_empty() && !code.is_empty() {
        let mut v1 = Vec::new();
        v1.extend_from_slice(&exe_data);
        v1.extend_from_slice(&code);
        let mut v2 = v1.clone();
        // Simulate an unaligned versioned backup: insert 37 bytes at the start and
        // mutate ~10% of v2 in contiguous 64 KiB regions, leaving 90% unchanged
        // >64 MiB away from v1.
        v2.splice(0..0, vec![0xAAu8; 37]);
        let mut pos = 37usize;
        while pos < v2.len() {
            let end = (pos + 65536).min(v2.len());
            for b in &mut v2[pos..end] {
                *b = b.wrapping_add(1);
            }
            pos += 65536 * 10;
        }
        let media_gap = synth_incompressible(64 * 1024 * 1024);
        let mut backup = Vec::with_capacity(v1.len() + media_gap.len() + v2.len());
        backup.extend_from_slice(&v1);
        backup.extend_from_slice(&media_gap);
        backup.extend_from_slice(&v2);

        let rows = vec![
            run_method("lzma2-ultra (L9, 32M dict)", lzma2_ultra(32), &backup),
            run_method(
                "srep:m1(CDC)+lzma2-ultra(32M)",
                Method::Pipeline(vec![srep_cdc(), lzma2_ultra(32)]),
                &backup,
            ),
            run_method(
                "srep:m3+lzma2-ultra(32M)",
                Method::Pipeline(vec![srep_default(), lzma2_ultra(32)]),
                &backup,
            ),
            run_method(
                "rep:128M+lzma2-ultra(32M)",
                Method::Pipeline(vec![rep_big(128), lzma2_ultra(32)]),
                &backup,
            ),
            run_method("zstd:3 (fast)", Method::Zstd(ZstdOptions { level: 3 }), &backup),
        ];
        print_table(
            "5. Long-Range Backup (>64 MiB gap, 37-byte shift, 90% unchanged)",
            &backup,
            &rows,
        );
    }

    // ------------------------------------------------------------------------
    // 6A. Uncompressed 16-bit Stereo PCM Audio (4 MiB)
    // ------------------------------------------------------------------------
    let pcm = synth_realistic_pcm_wav(4 * 1024 * 1024);
    {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &pcm),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &pcm),
            run_method("zstd:19 (max)", Method::Zstd(ZstdOptions { level: 19 }), &pcm),
            run_method(
                "delta:2+lzma2-ultra",
                Method::Pipeline(vec![Method::Delta(DeltaOptions { stride: 2 }), lzma2_ultra(64)]),
                &pcm,
            ),
            run_method(
                "delta:4+lzma2-ultra",
                Method::Pipeline(vec![Method::Delta(DeltaOptions { stride: 4 }), lzma2_ultra(64)]),
                &pcm,
            ),
            run_method(
                "lpc(audio)+lzma2-ultra",
                Method::Pipeline(vec![Method::Lpc(LpcOptions::default()), lzma2_ultra(64)]),
                &pcm,
            ),
            run_method(
                "lpc(audio)+ppmd:o6:32M",
                Method::Pipeline(vec![Method::Lpc(LpcOptions::default()), ppmd_h(6, 32)]),
                &pcm,
            ),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method(
            "lpc(audio)+bsc",
            Method::Pipeline(vec![Method::Lpc(LpcOptions::default()), bsc_default()]),
            &pcm,
        ));
        if let Some(r) = run_7z_ultra(&pcm, "pcm") {
            rows.push(r);
        }
        print_table("6A. Uncompressed 16-bit Stereo PCM Audio (4 MiB WAV payload)", &pcm, &rows);
    }

    // ------------------------------------------------------------------------
    // 6B. Structured 32-bit IEEE-754 Scientific Float Table (4 MiB)
    // ------------------------------------------------------------------------
    let floats = synth_scientific_floats(4 * 1024 * 1024);
    {
        let mut rows = vec![
            run_method("lzma2-default (L5, 32M)", lzma2_default(32), &floats),
            run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &floats),
            run_method(
                "delta:16+lzma2-ultra",
                Method::Pipeline(vec![Method::Delta(DeltaOptions { stride: 16 }), lzma2_ultra(64)]),
                &floats,
            ),
            run_method(
                "float_xor+lzma2-ultra",
                Method::Pipeline(vec![
                    Method::FloatXor(FloatXorOptions {
                        precision: FloatPrecision::F32,
                        stride: 4,
                    }),
                    lzma2_ultra(64),
                ]),
                &floats,
            ),
        ];
        #[cfg(feature = "bsc")]
        rows.push(run_method(
            "float_xor+bsc",
            Method::Pipeline(vec![
                Method::FloatXor(FloatXorOptions {
                    precision: FloatPrecision::F32,
                    stride: 4,
                }),
                bsc_default(),
            ]),
            &floats,
        ));
        if let Some(r) = run_7z_ultra(&floats, "floats") {
            rows.push(r);
        }
        print_table("6B. 32-bit IEEE-754 Multi-Channel Float Table (4 MiB)", &floats, &rows);
    }

    // ------------------------------------------------------------------------
    // 7. Already-Compressed Media Control (JPEG + PNG + Zstd blob)
    // ------------------------------------------------------------------------
    let mut media = Vec::new();
    for p in [
        r"D:\projects\openarc\screen.jpg",
        r"D:\projects\openarc\misc\artifacts\screenshot.png",
    ] {
        if let Ok(b) = fs::read(p) {
            media.extend_from_slice(&b);
        }
    }
    media.extend_from_slice(&synth_incompressible(2 * 1024 * 1024));
    {
        let rows = vec![
            run_method("lzma2-ultra (L9, 32M)", lzma2_ultra(32), &media),
            run_method("zstd:3 (fast)", Method::Zstd(ZstdOptions { level: 3 }), &media),
            run_method("tornado:5 (ARC fast)", Method::Tornado(TornadoOptions::preset(5).unwrap()), &media),
            run_method("ppmd:o6:32M", ppmd_h(6, 32), &media),
        ];
        print_table("7. Already-Compressed Media Control (JPEG + PNG + compressed data)", &media, &rows);
    }
}

#[test]
#[ignore = "benchmark any custom file or folder via ARCMAX_BENCH_PATH"]
fn custom_path() {
    let raw = std::env::var("ARCMAX_BENCH_PATH")
        .expect("Set ARCMAX_BENCH_PATH to a file or directory to benchmark");
    let path = Path::new(&raw);
    let data = if path.is_file() {
        fs::read(path).expect("reading ARCMAX_BENCH_PATH")
    } else {
        collect_files(&[&raw], &[], 64 * 1024 * 1024)
    };
    assert!(!data.is_empty(), "No data found at {raw}");

    let mut rows = vec![
        run_method("lzma2-default (L5, 32M)", lzma2_default(32), &data),
        run_method("lzma2-ultra (L9, 64M, fb273)", lzma2_ultra(64), &data),
        run_method("zstd:3", Method::Zstd(ZstdOptions { level: 3 }), &data),
        run_method("zstd:19", Method::Zstd(ZstdOptions { level: 19 }), &data),
        run_method("tornado:5", Method::Tornado(TornadoOptions::preset(5).unwrap()), &data),
        run_method("ppmd:o10:64M", ppmd_h(10, 64), &data),
        run_method(
            "exe(BCJ)+lzma2-ultra",
            Method::Pipeline(vec![Method::BcjX86(BcjX86Options), lzma2_ultra(64)]),
            &data,
        ),
        run_method(
            "srep:m1(CDC)+lzma2-ultra",
            Method::Pipeline(vec![srep_cdc(), lzma2_ultra(64)]),
            &data,
        ),
    ];
    #[cfg(feature = "bsc")]
    rows.push(run_method("bsc (BWT+LZP+QLFC)", bsc_default(), &data));
    if let Some(r) = run_7z_ultra(&data, "custom") {
        rows.push(r);
    }
    print_table(&format!("Custom Path: {raw}"), &data, &rows);
}

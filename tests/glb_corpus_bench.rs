//! Real-corpus benchmark & bit-exact round-trip verifier for the `.glb` filter
//! across the 17 reference `.glb` files (871.25 MB).
//!
//! Run in release mode:
//! ```powershell
//! cargo test --release --test glb_corpus_bench -- --ignored --nocapture
//! ```

#![cfg(feature = "glb")]

use std::io::Cursor;
use std::path::Path;
use std::str::FromStr;
use std::time::Instant;

use arcmax::codec::filters::glb::canonicalize_glb;
use arcmax::{CodecPipeline, Method};

const REFERENCE_GLBS: &[&str] = &[
    r"D:\projects\nofurthercontact\model\old\ee217051-0b2e-4b60-9bdf-a5bfcb3ffe38.glb",
    r"D:\projects\nofurthercontact\model\old\interstellar colony ship 3d model.glb",
    r"D:\projects\nofurthercontact\model\old\interstellar colony ship 3d model2.glb",
    r"D:\projects\nofurthercontact\model\old\colony-ship.glb",
    r"D:\projects\nofurthercontact\model\spacecraft-shuttle.glb",
    r"D:\projects\nofurthercontact\model\old\a sleek Manta fusion-electric spacecraf… #2.glb",
    r"D:\projects\SYS\SYSEngine\assets\models\shared\characters\human\tripo3d-oct2026\household servant male 3d model.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\raw_woolpacks.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\oak_bark_mound.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\bundled_reed_stooks.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave1-20261205\tripo_pilot_raw\town_chaperon_hood.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\town_straw_hat.glb",
    r"D:\projects\nofurthercontact\model\colony-ship.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave1-20261205\tripo_pilot_raw\forge_leather_bellows.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\moored_river_skiff.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\forge_bellows_horiz.glb",
    r"D:\projects\SYS\.agent\scratch\town-wave2-20261205\tripo_raw\town_female_burgess_surcote.glb",
];

fn run_pipeline(method_str: &str, data: &[u8]) -> (Vec<u8>, f64, Vec<u8>, f64) {
    let method = Method::from_str(method_str).unwrap();
    let t0 = Instant::now();
    let mut comp = Vec::with_capacity(data.len() / 2);
    CodecPipeline::new(method)
        .with_block_size(128 * 1024 * 1024)
        .compress(Cursor::new(data), &mut comp)
        .unwrap();
    let enc_s = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let mut decomp = Vec::with_capacity(data.len());
    CodecPipeline::new(Method::Store)
        .decompress(Cursor::new(&comp), &mut decomp)
        .unwrap();
    let dec_s = t1.elapsed().as_secs_f64();

    (comp, enc_s, decomp, dec_s)
}

#[test]
#[ignore]
fn benchmark_all_17_reference_glbs() {
    let mut tot_raw = 0u64;
    let mut tot_zstd = 0u64;
    let mut tot_glb_zstd = 0u64;
    let mut tot_glbr_zstd = 0u64;
    let mut tot_lzma = 0u64;
    let mut tot_glb_lzma = 0u64;
    let mut tot_glbr_lzma = 0u64;
    let mut tot_glb_zstd_enc = 0.0f64;
    let mut tot_glb_zstd_dec = 0.0f64;
    let mut tot_glb_lzma_dec = 0.0f64;
    let mut tested = 0usize;

    println!(
        "{:<42} {:>7} | {:>7} {:>7} {:>7} | {:>7} {:>7} {:>7}",
        "File", "RawMB", "Zstd3", "Glb+Z3", "Reo+Z3", "Lzma2", "Glb+L2", "Reo+L2"
    );
    println!("{}", "-".repeat(106));

    for &path_str in REFERENCE_GLBS {
        let p = Path::new(path_str);
        if !p.exists() {
            println!("SKIP (missing): {path_str}");
            continue;
        }
        tested += 1;
        let raw = std::fs::read(p).unwrap();
        let raw_hash = blake3::hash(&raw);
        let canon = canonicalize_glb(&raw);
        let canon_hash = blake3::hash(&canon);
        let raw_mb = raw.len() as f64 / 1_000_000.0;

        let (c_z3, _, d_z3, _) = run_pipeline("zstd:3", &raw);
        assert_eq!(blake3::hash(&d_z3), raw_hash);

        let (c_gz3, e_gz3, d_gz3, dec_gz3) = run_pipeline("glb+zstd:3", &raw);
        assert_eq!(
            blake3::hash(&d_gz3),
            raw_hash,
            "BIT-EXACT MISMATCH on glb+zstd:3 for {path_str}"
        );

        let (c_rz3, _, d_rz3, _) = run_pipeline("glb:reorder+zstd:3", &raw);
        assert_eq!(
            blake3::hash(&d_rz3),
            canon_hash,
            "CANONICAL MISMATCH on glb:reorder+zstd:3 for {path_str}"
        );

        let (c_l5, e_l5, d_l5, _) = run_pipeline("lzma:2:d16m", &raw);
        assert_eq!(blake3::hash(&d_l5), raw_hash);

        let (c_gl5, e_gl5, d_gl5, dec_gl5) = run_pipeline("glb+lzma:2:d16m", &raw);
        assert_eq!(
            blake3::hash(&d_gl5),
            raw_hash,
            "BIT-EXACT MISMATCH on glb+lzma:2 for {path_str}"
        );

        let (c_rl5, e_rl5, d_rl5, _) = run_pipeline("glb:reorder+lzma:2:d16m", &raw);
        assert_eq!(
            blake3::hash(&d_rl5),
            canon_hash,
            "CANONICAL MISMATCH on glb:reorder+lzma:2 for {path_str}"
        );
        let _ = (e_l5, e_gl5, e_rl5);

        tot_raw += raw.len() as u64;
        tot_zstd += c_z3.len() as u64;
        tot_glb_zstd += c_gz3.len() as u64;
        tot_glbr_zstd += c_rz3.len() as u64;
        tot_lzma += c_l5.len() as u64;
        tot_glb_lzma += c_gl5.len() as u64;
        tot_glbr_lzma += c_rl5.len() as u64;
        tot_glb_zstd_enc += e_gz3;
        tot_glb_zstd_dec += dec_gz3;
        tot_glb_lzma_dec += dec_gl5;

        let fname = p.file_name().unwrap().to_string_lossy();
        let short: String = fname.chars().take(42).collect();
        println!(
            "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>7.2} {:>7.2} {:>7.2}  (gz3={:.1}s l2={:.1}/{:.1}/{:.1}s)",
            short,
            raw_mb,
            c_z3.len() as f64 / 1e6,
            c_gz3.len() as f64 / 1e6,
            c_rz3.len() as f64 / 1e6,
            c_l5.len() as f64 / 1e6,
            c_gl5.len() as f64 / 1e6,
            c_rl5.len() as f64 / 1e6,
            e_gz3,
            e_l5,
            e_gl5,
            e_rl5,
        );
    }

    assert!(tested > 0, "no reference GLBs found");
    println!("{}", "-".repeat(106));
    let mb = |b: u64| b as f64 / 1e6;
    println!(
        "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>7.2} {:>7.2} {:>7.2}",
        format!("TOTAL ({tested} files)"),
        mb(tot_raw),
        mb(tot_zstd),
        mb(tot_glb_zstd),
        mb(tot_glbr_zstd),
        mb(tot_lzma),
        mb(tot_glb_lzma),
        mb(tot_glbr_lzma),
    );
    println!(
        "Zstd:3  savings: glb={:.1}% ({:.2} MB), glb:reorder={:.1}% ({:.2} MB) | enc {:.1} MB/s, dec {:.1} MB/s",
        100.0 * (1.0 - tot_glb_zstd as f64 / tot_zstd as f64),
        mb(tot_zstd.saturating_sub(tot_glb_zstd)),
        100.0 * (1.0 - tot_glbr_zstd as f64 / tot_zstd as f64),
        mb(tot_zstd.saturating_sub(tot_glbr_zstd)),
        mb(tot_raw) / tot_glb_zstd_enc.max(1e-6),
        mb(tot_raw) / tot_glb_zstd_dec.max(1e-6),
    );
    println!(
        "LZMA:2  savings: glb={:.1}% ({:.2} MB), glb:reorder={:.1}% ({:.2} MB) | dec {:.1} MB/s",
        100.0 * (1.0 - tot_glb_lzma as f64 / tot_lzma as f64),
        mb(tot_lzma.saturating_sub(tot_glb_lzma)),
        100.0 * (1.0 - tot_glbr_lzma as f64 / tot_lzma as f64),
        mb(tot_lzma.saturating_sub(tot_glbr_lzma)),
        mb(tot_raw) / tot_glb_lzma_dec.max(1e-6),
    );
}

#[test]
#[ignore]
fn benchmark_sfx_end_to_end_real_glb() {
    use arcmax::archive::{build_sfx, ArchiveWriter, FreeArcOptions, FreeArcWriter, SfxConfig};
    use std::path::PathBuf;
    use std::process::Command;

    let sample = Path::new(
        r"D:\projects\SYS\SYSEngine\assets\models\shared\characters\human\tripo3d-oct2026\household servant male 3d model.glb",
    );
    if !sample.exists() {
        println!("SKIP: sample GLB not found");
        return;
    }
    let stub = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(if cfg!(windows) {
        "target/sfx/arcmax-sfx.exe"
    } else {
        "target/sfx/arcmax-sfx"
    });
    assert!(stub.is_file(), "build arcmax-sfx first: {}", stub.display());

    let raw = std::fs::read(sample).unwrap();
    let raw_hash = blake3::hash(&raw);
    let root = std::env::temp_dir().join(format!("arcmax_real_glb_sfx_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // 1. ArcMax SFX (`glb+zstd:3`)
    let amx_arc = root.join("servant_amx.arc");
    {
        let f = std::fs::File::create(&amx_arc).unwrap();
        let mut w = ArchiveWriter::new(f)
            .unwrap()
            .with_method(Method::from_str("glb+zstd:3").unwrap())
            .with_block_threshold(128 * 1024 * 1024);
        w.add_file("servant.glb", &raw).unwrap();
        w.finish().unwrap();
    }
    let amx_sfx = root.join("servant_amx.exe");
    let rep_amx = build_sfx(&stub, &amx_arc, &amx_sfx, &SfxConfig::default()).unwrap();
    let amx_out = root.join("out_amx");
    let t0 = Instant::now();
    let st = Command::new(&amx_sfx).arg("-o").arg(&amx_out).status().unwrap();
    assert!(st.success());
    let amx_dt = t0.elapsed().as_secs_f64();
    let extracted_amx = std::fs::read(amx_out.join("servant.glb")).unwrap();
    assert_eq!(blake3::hash(&extracted_amx), raw_hash);

    // 2. FreeArc SFX (`glb+lzma`)
    let fa_arc = root.join("servant_fa.arc");
    {
        let f = std::fs::File::create(&fa_arc).unwrap();
        let mut w = FreeArcWriter::new(
            f,
            FreeArcOptions {
                compression: "glb+lzma:d16m".to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("servant.glb", &raw).unwrap();
        w.finish().unwrap();
    }
    let fa_sfx = root.join("servant_fa.exe");
    let rep_fa = build_sfx(&stub, &fa_arc, &fa_sfx, &SfxConfig::default()).unwrap();
    let fa_out = root.join("out_fa");
    let t1 = Instant::now();
    let st = Command::new(&fa_sfx).arg("-o").arg(&fa_out).status().unwrap();
    assert!(st.success());
    let fa_dt = t1.elapsed().as_secs_f64();
    let extracted_fa = std::fs::read(fa_out.join("servant.glb")).unwrap();
    assert_eq!(blake3::hash(&extracted_fa), raw_hash);

    println!(
        "Real 49.38 MB GLB SFX verified bit-exact (BLAKE3 match):\n  \
         Stub size: {:.1} KB\n  \
         ArcMax glb+zstd:3 SFX: {:.2} MB (extracted in {:.2}s = {:.1} MB/s)\n  \
         FreeArc glb+lzma  SFX: {:.2} MB (extracted in {:.2}s = {:.1} MB/s)",
        rep_amx.stub_bytes as f64 / 1024.0,
        rep_amx.total_bytes as f64 / 1e6,
        amx_dt,
        raw.len() as f64 / 1e6 / amx_dt.max(1e-6),
        rep_fa.total_bytes as f64 / 1e6,
        fa_dt,
        raw.len() as f64 / 1e6 / fa_dt.max(1e-6),
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
#[ignore]
fn benchmark_all_17_zstd_and_4_lzma() {
    use std::io::Write;
    let mut tot_raw = 0u64;
    let mut tot_z3 = 0u64;
    let mut tot_gz3 = 0u64;
    let mut tot_rz3 = 0u64;
    let mut tot_enc_s = 0.0f64;
    let mut tot_dec_s = 0.0f64;
    let mut tested = 0usize;

    println!(
        "{:<42} {:>7} | {:>7} {:>7} {:>7} | {:>6} {:>6}",
        "File (all 17 reference GLBs)", "RawMB", "Zstd3", "Glb+Z3", "Reo+Z3", "EncS", "DecS"
    );
    println!("{}", "-".repeat(94));
    let _ = std::io::stdout().flush();

    for &path_str in REFERENCE_GLBS {
        let p = Path::new(path_str);
        if !p.exists() {
            continue;
        }
        tested += 1;
        let raw = std::fs::read(p).unwrap();
        let raw_hash = blake3::hash(&raw);
        let canon = canonicalize_glb(&raw);
        let canon_hash = blake3::hash(&canon);

        let (c_z3, _, d_z3, _) = run_pipeline("zstd:3", &raw);
        assert_eq!(blake3::hash(&d_z3), raw_hash);

        let (c_gz3, e_gz3, d_gz3, dec_gz3) = run_pipeline("glb+zstd:3", &raw);
        assert_eq!(blake3::hash(&d_gz3), raw_hash, "BIT-EXACT MISMATCH on {path_str}");

        let (c_rz3, _, d_rz3, _) = run_pipeline("glb:reorder+zstd:3", &raw);
        assert_eq!(blake3::hash(&d_rz3), canon_hash, "CANON MISMATCH on {path_str}");

        tot_raw += raw.len() as u64;
        tot_z3 += c_z3.len() as u64;
        tot_gz3 += c_gz3.len() as u64;
        tot_rz3 += c_rz3.len() as u64;
        tot_enc_s += e_gz3;
        tot_dec_s += dec_gz3;

        let short: String = p.file_name().unwrap().to_string_lossy().chars().take(42).collect();
        println!(
            "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>6.2} {:>6.2}",
            short,
            raw.len() as f64 / 1e6,
            c_z3.len() as f64 / 1e6,
            c_gz3.len() as f64 / 1e6,
            c_rz3.len() as f64 / 1e6,
            e_gz3,
            dec_gz3,
        );
        let _ = std::io::stdout().flush();
    }

    let mb = |b: u64| b as f64 / 1e6;
    println!("{}", "-".repeat(94));
    println!(
        "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>6.1} {:>6.1}",
        format!("TOTAL ({tested} files)"),
        mb(tot_raw),
        mb(tot_z3),
        mb(tot_gz3),
        mb(tot_rz3),
        tot_enc_s,
        tot_dec_s,
    );
    println!(
        "17-GLB Zstd:3 savings: glb={:.1}% (-{:.2} MB), glb:reorder={:.1}% (-{:.2} MB) | enc {:.1} MB/s, dec {:.1} MB/s\n",
        100.0 * (1.0 - tot_gz3 as f64 / tot_z3 as f64),
        mb(tot_z3.saturating_sub(tot_gz3)),
        100.0 * (1.0 - tot_rz3 as f64 / tot_z3 as f64),
        mb(tot_z3.saturating_sub(tot_rz3)),
        mb(tot_raw) / tot_enc_s.max(1e-6),
        mb(tot_raw) / tot_dec_s.max(1e-6),
    );
}

#[test]
#[ignore]
fn benchmark_4_rep_lzma5() {
    use arcmax::archive::{FreeArcOptions, FreeArcReader, FreeArcWriter};
    use std::io::Write;
    let mb = |b: u64| b as f64 / 1e6;

    let run_freearc = |comp: &str, data: &[u8]| -> (usize, f64, Vec<u8>, f64) {
        let t0 = Instant::now();
        let mut buf = Cursor::new(Vec::with_capacity(data.len() / 2));
        let mut w = FreeArcWriter::new(
            &mut buf,
            FreeArcOptions {
                compression: comp.to_string(),
                compression_level: 5,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("model.glb", data).unwrap();
        w.finish().unwrap();
        let enc_s = t0.elapsed().as_secs_f64();
        let arc_bytes = buf.into_inner();
        let arc_len = arc_bytes.len();

        let t1 = Instant::now();
        let r = FreeArcReader::new(Cursor::new(arc_bytes), None).unwrap();
        let mut out = Vec::new();
        r.extract_all_with_callback(|_, is_dir, bytes| {
            if !is_dir {
                out = bytes;
            }
            Ok(())
        })
        .unwrap();
        let dec_s = t1.elapsed().as_secs_f64();
        (arc_len, enc_s, out, dec_s)
    };

    // Benchmark real FreeArc LZMA:5:d16m (BT4) on 4 representative files
    let rep_indices = [0usize, 12, 6, 14];
    println!(
        "{:<42} {:>7} | {:>7} {:>7} {:>7} | {:>7} {:>7} | {:>5} {:>5}",
        "FreeArc LZMA:5:d16m (BT4)", "RawMB", "Lzma5", "Glb+L5", "Reo+L5", "Save%", "ReoSv%", "EncS", "DecS"
    );
    println!("{}", "-".repeat(108));
    let _ = std::io::stdout().flush();

    let mut r_raw = 0u64;
    let mut r_l = 0u64;
    let mut r_gl = 0u64;
    let mut r_rl = 0u64;
    for idx in rep_indices {
        let p = Path::new(REFERENCE_GLBS[idx]);
        if !p.exists() {
            continue;
        }
        let raw = std::fs::read(p).unwrap();
        let raw_hash = blake3::hash(&raw);
        let canon_hash = blake3::hash(&canonicalize_glb(&raw));

        let (c_l, _, d_l, _) = run_freearc("lzma:d16m", &raw);
        assert_eq!(blake3::hash(&d_l), raw_hash);
        let (c_gl, e_gl, d_gl, dec_gl) = run_freearc("glb+lzma:d16m", &raw);
        assert_eq!(blake3::hash(&d_gl), raw_hash);
        let (c_rl, _, d_rl, _) = run_freearc("glb:reorder+lzma:d16m", &raw);
        assert_eq!(blake3::hash(&d_rl), canon_hash);

        r_raw += raw.len() as u64;
        r_l += c_l as u64;
        r_gl += c_gl as u64;
        r_rl += c_rl as u64;

        let short: String = p.file_name().unwrap().to_string_lossy().chars().take(42).collect();
        println!(
            "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>6.1}% {:>6.1}% | {:>5.1} {:>5.1}",
            short,
            raw.len() as f64 / 1e6,
            c_l as f64 / 1e6,
            c_gl as f64 / 1e6,
            c_rl as f64 / 1e6,
            100.0 * (1.0 - c_gl as f64 / c_l as f64),
            100.0 * (1.0 - c_rl as f64 / c_l as f64),
            e_gl,
            dec_gl,
        );
        let _ = std::io::stdout().flush();
    }
    println!("{}", "-".repeat(108));
    println!(
        "{:<42} {:>7.2} | {:>7.2} {:>7.2} {:>7.2} | {:>6.1}% {:>6.1}%",
        "4-FILE FREEARC LZMA:5 TOTAL",
        mb(r_raw),
        mb(r_l),
        mb(r_gl),
        mb(r_rl),
        100.0 * (1.0 - r_gl as f64 / r_l as f64),
        100.0 * (1.0 - r_rl as f64 / r_l as f64),
    );
}

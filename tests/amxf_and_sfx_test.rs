//! Integration tests for the unified `AMXF` filter specification and `AMX2` SFX workflow.
#![cfg(feature = "filters-encode")]

use std::io::Cursor;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arcmax::archive::{AnyArchiveReader, ArchiveWriter};
use arcmax::method::{CodecPipeline, Method};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "arcmax_amxf_sfx_{name}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pipeline_compress(method: &str, data: &[u8]) -> Vec<u8> {
    let m: Method = method.parse().expect("parse method");
    let mut p = CodecPipeline::new(m);
    let mut out = Vec::new();
    p.compress(Cursor::new(data), &mut out).expect("compress");
    out
}

fn pipeline_decompress(method: &str, compressed: &[u8]) -> Vec<u8> {
    let m: Method = method.parse().expect("parse method");
    let mut p = CodecPipeline::new(m);
    let mut out = Vec::new();
    p.decompress(Cursor::new(compressed), &mut out)
        .expect("decompress");
    out
}

#[test]
fn amxf_bf16_safetensors_beats_raw_lzma_and_roundtrips_bit_exact() {
    // Realistic Gaussian-like BF16 neural weights (exponent concentrated around 0x3B..0x3E, high-entropy mantissa)
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut weights = Vec::with_capacity(256 * 1024);
    for i in 0..131_072usize {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let sign = ((rng & 1) as u16) << 15;
        let exp_offset = match (rng >> 1) & 15 {
            0..=6 => 0u16,
            7..=11 => 1u16,
            12..=14 => 2u16,
            _ => 3u16,
        };
        let exp = (0x3Bu16 + exp_offset) << 7;
        let mant = ((rng >> 8) as u16) & 0x7F;
        let v = if i == 42 { 0x8000 } else { sign | exp | mant };
        weights.extend_from_slice(&v.to_le_bytes());
    }
    let json = format!(
        "{{\"layer0.weight\":{{\"dtype\":\"BF16\",\"shape\":[512,256],\"data_offsets\":[0,{}]}}}}",
        weights.len()
    );
    let mut st = Vec::new();
    st.extend_from_slice(&(json.len() as u64).to_le_bytes());
    st.extend_from_slice(json.as_bytes());
    st.extend_from_slice(&weights);

    let raw_lzma = pipeline_compress("lzma:5", &st);
    let filtered_lzma = pipeline_compress("safetensors+lzma:5", &st);
    let decoded = pipeline_decompress("safetensors+lzma:5", &filtered_lzma);

    assert_eq!(decoded, st, "safetensors bit-exact roundtrip failed");
    assert!(
        filtered_lzma.len() < raw_lzma.len(),
        "expected safetensors+lzma ({}) < raw lzma ({})",
        filtered_lzma.len(),
        raw_lzma.len()
    );
}

#[test]
fn amxf_all_dsl_aliases_roundtrip_inside_arcmax_archive() {
    let dir = temp_dir("dsl_archive");

    // 1. Sparse VM image (4 KiB pages with zeros & duplicates)
    let mut vm = vec![0u8; 4096 * 32];
    for i in 0..4096 {
        vm[4096 * 2 + i] = (i & 0xFF) as u8;
        vm[4096 * 10 + i] = (i & 0xFF) as u8;
        vm[4096 * 19 + i] = ((i * 3) & 0xFF) as u8;
    }

    // 2. ARM64 code buffer
    let mut arm = Vec::with_capacity(4096);
    for i in 0..1024u32 {
        let bl = 0x9400_0000 | ((0x2000u32.wrapping_sub(i * 4) >> 2) & 0x03FF_FFFF);
        arm.extend_from_slice(&bl.to_le_bytes());
    }

    // 3. Structured 16-byte OFL2 event log
    let mut ofb = b"OFL2\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    for i in 0..1000u64 {
        ofb.extend_from_slice(&(1_718_000_000_000_000u64 + i * 500).to_le_bytes());
        ofb.extend_from_slice(&(42_000u32 + (i % 5) as u32).to_le_bytes());
        ofb.extend_from_slice(&100u32.to_le_bytes());
    }

    // Test Method::Auto archive routing + explicit pipelines
    let arc_path = dir.join("mixed_auto.arc");
    {
        let f = std::fs::File::create(&arc_path).unwrap();
        let mut w = ArchiveWriter::new(f).unwrap().with_method(Method::Auto);
        w.add_file("disk.vhdx", &vm).unwrap();
        w.add_file("session.ofb", &ofb).unwrap();
        w.finish().unwrap();
    }
    let mut reader = AnyArchiveReader::open_file(&arc_path, None).unwrap();
    let out_dir = dir.join("out");
    reader.extract_to_dir(&out_dir, |_| {}).unwrap();
    assert_eq!(std::fs::read(out_dir.join("disk.vhdx")).unwrap(), vm);
    assert_eq!(std::fs::read(out_dir.join("session.ofb")).unwrap(), ofb);

    // Explicit ARM64 BCJ + LZMA & PageDedup + LZMA pipelines
    let arm_c = pipeline_compress("arm64+lzma:1", &arm);
    assert_eq!(pipeline_decompress("arm64+lzma:1", &arm_c), arm);
    let vm_c = pipeline_compress("pagededup+lzma:1", &vm);
    assert_eq!(pipeline_decompress("pagededup+lzma:1", &vm_c), vm);
    assert!(vm_c.len() < 4096, "pagededup+lzma should collapse sparse VM pages well below 4 KiB");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "cli", feature = "sfx-stub"))]
#[test]
fn end_to_end_cli_creates_and_executes_real_sfx_executable() {
    use std::process::Command;

    let arcmax_bin = env!("CARGO_BIN_EXE_arcmax");
    let stub_bin = env!("CARGO_BIN_EXE_arcmax-sfx");

    let dir = temp_dir("e2e_sfx");
    let payload_dir = dir.join("payload");
    std::fs::create_dir_all(&payload_dir).unwrap();
    let sample_data = b"ArcMax SFX end-to-end verified payload!\n".repeat(256);
    std::fs::write(payload_dir.join("hello.txt"), &sample_data).unwrap();
    let lic_path = dir.join("LICENSE.txt");
    std::fs::write(&lic_path, "MIT License - Test").unwrap();

    let sfx_exe = dir.join(if cfg!(windows) {
        "bundle.exe"
    } else {
        "bundle.sfx"
    });

    // 1. Create SFX directly via `arcmax create --sfx` with settable options
    let status = Command::new(arcmax_bin)
        .args([
            "create",
            sfx_exe.to_str().unwrap(),
            payload_dir.to_str().unwrap(),
            "--method",
            "amxf+lzma:1",
            "--sfx",
            "--stub",
            stub_bin,
            "--sfx-title",
            "ArcMax Test Package",
            "--sfx-banner",
            "Self-extracting test bundle",
            "--sfx-license",
            lic_path.to_str().unwrap(),
            "--sfx-overwrite",
            "always",
            "--sfx-dir",
            "{cwd}/unpacked_default",
        ])
        .status()
        .expect("run arcmax create --sfx");
    assert!(status.success(), "arcmax create --sfx failed");
    assert!(sfx_exe.is_file());

    // 2. Run generated SFX with `--info`
    let info_out = Command::new(&sfx_exe)
        .arg("--info")
        .output()
        .expect("run sfx --info");
    assert!(info_out.status.success());
    let info_txt = String::from_utf8_lossy(&info_out.stdout);
    assert!(info_txt.contains("ArcMax Test Package"), "info: {info_txt}");
    assert!(info_txt.contains("Self-extracting test bundle"), "info: {info_txt}");
    assert!(info_txt.contains("License:      present"), "info: {info_txt}");

    // 3. Run generated SFX with `--verify`
    let ver_out = Command::new(&sfx_exe)
        .arg("--verify")
        .output()
        .expect("run sfx --verify");
    assert!(ver_out.status.success(), "sfx --verify failed");

    // 4. Execute generated SFX in `--silent` mode to extract into custom dir
    let dest = dir.join("extracted");
    let ext_out = Command::new(&sfx_exe)
        .args(["--silent", "-o", dest.to_str().unwrap()])
        .output()
        .expect("run sfx extract");
    assert!(
        ext_out.status.success(),
        "sfx extract failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    assert_eq!(
        std::fs::read(dest.join("payload").join("hello.txt")).unwrap(),
        sample_data
    );

    let _ = std::fs::remove_dir_all(&dir);
}

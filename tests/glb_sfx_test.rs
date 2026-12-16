//! End-to-end tests for ArcMax (`AMXS` trailer) and FreeArc (EOF-relative)
//! self-extracting executables carrying `glb`-filtered payloads.

#![cfg(feature = "glb")]

use std::path::PathBuf;
use std::process::Command;

use arcmax::archive::{
    build_sfx, AnyArchiveReader, ArchiveFormat, ArchiveWriter, FreeArcOptions, FreeArcWriter,
    SfxConfig,
};
use arcmax::codec::filters::glb::canonicalize_glb;
use arcmax::Method;
use std::str::FromStr;

fn make_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("arcmax_sfx_test_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal valid scrambled GLB 2.0 mesh for SFX round-trip tests.
fn make_test_glb(grid: usize) -> Vec<u8> {
    let nverts = grid * grid;
    let mut tris = Vec::new();
    for y in 0..(grid - 1) {
        for x in 0..(grid - 1) {
            let i0 = (y * grid + x) as u32;
            let i1 = i0 + 1;
            let i2 = i0 + grid as u32;
            let i3 = i2 + 1;
            tris.extend_from_slice(&[i0, i1, i2, i1, i3, i2]);
        }
    }

    // Simple bijective scramble
    let perm: Vec<usize> = (0..nverts).map(|i| (i * 17 + 3) % nverts).collect();
    let mut pos = vec![[0f32; 3]; nverts];
    let mut nrm = vec![[0f32; 3]; nverts];
    for y in 0..grid {
        for x in 0..grid {
            let old = y * grid + x;
            let new = perm[old];
            pos[new] = [x as f32 * 0.1, y as f32 * 0.1, ((x + y) as f32 * 0.2).sin()];
            nrm[new] = [0.0, 0.0, 1.0];
        }
    }
    let idxs: Vec<u32> = tris.iter().map(|&v| perm[v as usize] as u32).collect();

    let mut bin = Vec::new();
    let idx_off = bin.len();
    for &v in &idxs {
        bin.extend_from_slice(&v.to_le_bytes());
    }
    let idx_len = bin.len() - idx_off;

    let pos_off = bin.len();
    for p in &pos {
        for &c in p {
            bin.extend_from_slice(&c.to_le_bytes());
        }
    }
    let pos_len = bin.len() - pos_off;

    let nrm_off = bin.len();
    for n in &nrm {
        for &c in n {
            bin.extend_from_slice(&c.to_le_bytes());
        }
    }
    let nrm_len = bin.len() - nrm_off;
    while bin.len() % 4 != 0 {
        bin.push(0);
    }

    let mut json = format!(
        concat!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"byteLength\":{}}}],",
            "\"bufferViews\":[",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}}",
            "],\"accessors\":[",
            "{{\"bufferView\":0,\"componentType\":5125,\"count\":{},\"type\":\"SCALAR\"}},",
            "{{\"bufferView\":1,\"componentType\":5126,\"count\":{},\"type\":\"VEC3\"}},",
            "{{\"bufferView\":2,\"componentType\":5126,\"count\":{},\"type\":\"VEC3\"}}",
            "],\"meshes\":[{{\"primitives\":[{{\"indices\":0,\"mode\":4,",
            "\"attributes\":{{\"POSITION\":1,\"NORMAL\":2}}}}]}}]}}"
        ),
        bin.len(),
        idx_off,
        idx_len,
        pos_off,
        pos_len,
        nrm_off,
        nrm_len,
        idxs.len(),
        nverts,
        nverts
    )
    .into_bytes();
    while json.len() % 4 != 0 {
        json.push(b' ');
    }

    let total = 12 + 8 + json.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total as u32).to_le_bytes());
    glb.extend_from_slice(&(json.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"JSON");
    glb.extend_from_slice(&json);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"BIN\0");
    glb.extend_from_slice(&bin);
    glb
}

fn find_built_sfx_stub() -> Option<PathBuf> {
    let stub_name = if cfg!(windows) {
        "arcmax-sfx.exe"
    } else {
        "arcmax-sfx"
    };
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for sub in ["target/sfx", "target/release", "target/debug"] {
        let p = manifest.join(sub).join(stub_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[test]
fn sfx_arcmax_and_freearc_glb_roundtrip_and_exec() {
    let root = make_temp_dir("both_formats");
    let glb = make_test_glb(25);
    let glb_canon = canonicalize_glb(&glb);
    let sidecar = b"{\"asset\":\"colony-ship\"}".to_vec();

    let (stub_path, can_exec) = match find_built_sfx_stub() {
        Some(p) => (p, true),
        None => {
            // Fall back to a synthetic stub blob so the format/reader test always runs
            // even before `cargo build --profile sfx --bin arcmax-sfx`.
            let fake = root.join("fake_stub.bin");
            std::fs::write(&fake, b"MZ_FAKE_STUB_HEADER_PADDING_BYTES_0123456789").unwrap();
            (fake, false)
        }
    };

    // 1. ArcMax archive (`glb+zstd:3` + 10% Reed-Solomon recovery) -> SFX
    let amx_arc = root.join("models_amx.arc");
    {
        let f = std::fs::File::create(&amx_arc).unwrap();
        let mut w = ArchiveWriter::new(f)
            .unwrap()
            .with_method(Method::from_str("glb+zstd:3").unwrap())
            .with_recovery_percent(10);
        w.add_file("ships/colony.glb", &glb).unwrap();
        w.add_file("ships/meta.json", &sidecar).unwrap();
        w.finish().unwrap();
    }
    let amx_sfx = root.join("models_amx.exe");
    let rep_amx = build_sfx(&stub_path, &amx_arc, &amx_sfx, &SfxConfig::default()).unwrap();
    assert_eq!(rep_amx.format, ArchiveFormat::ArcMax);
    assert_eq!(rep_amx.trailer_bytes, 32);

    // AnyArchiveReader must auto-detect and verify ArcMax SFX!
    {
        let mut r = AnyArchiveReader::open_file(&amx_sfx, None).unwrap();
        assert_eq!(r.format(), ArchiveFormat::ArcMax);
        let (cnt, _) = r.verify_all().unwrap();
        assert_eq!(cnt, 2);
        let out_dir = root.join("amx_lib_out");
        r.extract_to_dir(&out_dir, |_| {}).unwrap();
        assert_eq!(std::fs::read(out_dir.join("ships/colony.glb")).unwrap(), glb);
        assert_eq!(std::fs::read(out_dir.join("ships/meta.json")).unwrap(), sidecar);
    }

    // 2. FreeArc archive (`glb:reorder+lzma`) -> SFX (native EOF-relative, 0 trailer bytes!)
    let fa_arc = root.join("models_fa.arc");
    {
        let f = std::fs::File::create(&fa_arc).unwrap();
        let mut w = FreeArcWriter::new(
            f,
            FreeArcOptions {
                compression: "glb:reorder+lzma".to_string(),
                compression_level: 3,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("ships/colony.glb", &glb).unwrap();
        w.add_file("ships/meta.json", &sidecar).unwrap();
        w.finish().unwrap();
    }
    let fa_sfx = root.join("models_fa.exe");
    let rep_fa = build_sfx(&stub_path, &fa_arc, &fa_sfx, &SfxConfig::default()).unwrap();
    assert_eq!(rep_fa.format, ArchiveFormat::FreeArc);
    assert_eq!(rep_fa.trailer_bytes, 32);

    {
        let mut r = AnyArchiveReader::open_file(&fa_sfx, None).unwrap();
        assert_eq!(r.format(), ArchiveFormat::FreeArc);
        let (cnt, _) = r.verify_all().unwrap();
        assert_eq!(cnt, 2);
        let out_dir = root.join("fa_lib_out");
        r.extract_to_dir(&out_dir, |_| {}).unwrap();
        assert_eq!(
            std::fs::read(out_dir.join("ships/colony.glb")).unwrap(),
            glb_canon
        );
        assert_eq!(std::fs::read(out_dir.join("ships/meta.json")).unwrap(), sidecar);
    }

    // 3. If real `arcmax-sfx` stub was built, execute BOTH self-extractors directly!
    if can_exec {
        for (sfx_exe, expected_glb, tag) in [
            (&amx_sfx, &glb, "amx_exec_out"),
            (&fa_sfx, &glb_canon, "fa_exec_out"),
        ] {
            let st_list = Command::new(sfx_exe).arg("--list").status().unwrap();
            assert!(st_list.success(), "{tag} --list failed");

            let st_ver = Command::new(sfx_exe).arg("--verify").status().unwrap();
            assert!(st_ver.success(), "{tag} --verify failed");

            let out_dir = root.join(tag);
            let st_ext = Command::new(sfx_exe)
                .arg("-o")
                .arg(&out_dir)
                .status()
                .unwrap();
            assert!(st_ext.success(), "{tag} extract failed");

            assert_eq!(
                std::fs::read(out_dir.join("ships/colony.glb")).unwrap(),
                *expected_glb,
                "{tag} extracted GLB mismatch"
            );
            assert_eq!(
                std::fs::read(out_dir.join("ships/meta.json")).unwrap(),
                sidecar
            );
        }
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "cli")]
#[test]
fn cli_create_sfx_and_subcommand_sfx_work_end_to_end() {
    let Some(stub_path) = find_built_sfx_stub() else {
        // Only run CLI SFX subprocess test when arcmax-sfx stub is built.
        return;
    };
    let arcmax_exe = PathBuf::from(env!("CARGO_BIN_EXE_arcmax"));
    let root = make_temp_dir("cli_sfx_e2e");
    let glb_path = root.join("mesh.glb");
    let glb = make_test_glb(20);
    std::fs::write(&glb_path, &glb).unwrap();

    // 1. One-step `arcmax create out.exe mesh.glb --method glb+zstd:3 --sfx --stub ...`
    let amx_exe = root.join("one_step.exe");
    let st = Command::new(&arcmax_exe)
        .args([
            "create",
            amx_exe.to_str().unwrap(),
            glb_path.to_str().unwrap(),
            "--method",
            "glb+zstd:3",
            "--sfx",
            "--stub",
            stub_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "arcmax create --sfx failed");

    let out1 = root.join("out1");
    let st = Command::new(&amx_exe)
        .args(["-o", out1.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "running one_step.exe failed");
    assert_eq!(std::fs::read(out1.join("mesh.glb")).unwrap(), glb);

    // 2. Two-step FreeArc: `arcmax create fa.arc mesh.glb --format freearc --method glb+lzma` + `arcmax sfx`
    let fa_arc = root.join("fa.arc");
    let st = Command::new(&arcmax_exe)
        .args([
            "create",
            fa_arc.to_str().unwrap(),
            glb_path.to_str().unwrap(),
            "--format",
            "freearc",
            "--method",
            "glb+lzma",
            "--level",
            "3",
        ])
        .status()
        .unwrap();
    assert!(st.success(), "arcmax create --format freearc failed");

    let fa_exe = root.join("two_step.exe");
    let st = Command::new(&arcmax_exe)
        .args([
            "sfx",
            fa_arc.to_str().unwrap(),
            fa_exe.to_str().unwrap(),
            "--stub",
            stub_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success(), "arcmax sfx failed");

    let out2 = root.join("out2");
    let st = Command::new(&fa_exe)
        .args(["-o", out2.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success(), "running two_step.exe failed");
    assert_eq!(std::fs::read(out2.join("mesh.glb")).unwrap(), glb);

    let _ = std::fs::remove_dir_all(&root);
}

use std::path::PathBuf;

use arcmax::codec::filters::glb::png_lossless::{decode_png_pixels, encode_canonical_png, DecodedPng};
use arcmax_gameship::tex::{decode_baseline_jpeg, encode_baseline_jpeg_rgb};
use arcmax_gameship::{
    compress_glb_ship, compute_acmr, cook_glb, cook_glb_to_amxg, decode_bc1_rgb,
    decompress_glb_ship, downscale_pixels, encode_bc1, encode_bc5_rg,
    optimize_vertex_cache_tipsify, split_into_u16_meshlets, AmxgAsset, AmxgPackage,
    AmxgTextureFormat, GlbShipNormalMode, GlbShipOptions, GlbShipPreset, PackageBuildOptions,
};

fn make_test_png(w: u32, h: u32, seed: u8) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            pixels.push(((x * 3 + seed as u32) & 0xFF) as u8);
            pixels.push(((y * 5 + seed as u32) & 0xFF) as u8);
            pixels.push((((x ^ y) * 2 + seed as u32) & 0xFF) as u8);
        }
    }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let dec = DecodedPng {
        width: w,
        height: h,
        bit_depth: 8,
        color_type: 2,
        bpp: 3,
        pixels,
        pre_chunks: vec![(*b"IHDR", ihdr)],
        post_chunks: Vec::new(),
    };
    encode_canonical_png(&dec).unwrap()
}

fn make_test_jpeg(w: u32, h: u32, seed: u8) -> Vec<u8> {
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            rgb.push(((x * 2 + seed as u32) & 0xFF) as u8);
            rgb.push(((y * 2 + 40) & 0xFF) as u8);
            rgb.push((((x + y) + seed as u32) & 0xFF) as u8);
        }
    }
    encode_baseline_jpeg_rgb(&rgb, w, h, 3, 85)
}

fn build_synthetic_glb(grid: usize, tex_w: u32, tex_seed: u8) -> Vec<u8> {
    let nverts = grid * grid;
    let mut pos = Vec::with_capacity(nverts);
    let mut uv = Vec::with_capacity(nverts);
    for y in 0..grid {
        for x in 0..grid {
            let fx = (x as f32) * 0.05 - 1.0;
            let fy = (y as f32) * 0.05 - 1.0;
            let fz = ((x as f32) * 0.15).sin() * 0.15 + ((y as f32) * 0.12).cos() * 0.15;
            pos.push([fx, fy, fz]);
            uv.push([x as f32 / grid as f32, y as f32 / grid as f32]);
        }
    }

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

    // Exact area-weighted normals.
    let mut acc = vec![[0.0f64; 3]; nverts];
    for tri in tris.chunks_exact(3) {
        let (a, b, c) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
        let u = [
            (pos[b][0] - pos[a][0]) as f64,
            (pos[b][1] - pos[a][1]) as f64,
            (pos[b][2] - pos[a][2]) as f64,
        ];
        let v = [
            (pos[c][0] - pos[a][0]) as f64,
            (pos[c][1] - pos[a][1]) as f64,
            (pos[c][2] - pos[a][2]) as f64,
        ];
        let n = [
            u[1] * v[2] - u[2] * v[1],
            u[2] * v[0] - u[0] * v[2],
            u[0] * v[1] - u[1] * v[0],
        ];
        for idx in [a, b, c] {
            acc[idx][0] += n[0];
            acc[idx][1] += n[1];
            acc[idx][2] += n[2];
        }
    }
    let mut nrm = Vec::with_capacity(nverts);
    for a in acc {
        let l = (a[0] * a[0] + a[1] * a[1] + a[2] * a[2]).sqrt();
        if l > 0.0 {
            nrm.push([(a[0] / l) as f32, (a[1] / l) as f32, (a[2] / l) as f32]);
        } else {
            nrm.push([0.0, 0.0, 1.0]);
        }
    }

    let mut idx_bytes = Vec::with_capacity(tris.len() * 4);
    for &i in &tris {
        idx_bytes.extend_from_slice(&i.to_le_bytes());
    }
    let mut pos_bytes = Vec::with_capacity(nverts * 12);
    for p in &pos {
        for c in p {
            pos_bytes.extend_from_slice(&c.to_le_bytes());
        }
    }
    let mut nrm_bytes = Vec::with_capacity(nverts * 12);
    for n in &nrm {
        for c in n {
            nrm_bytes.extend_from_slice(&c.to_le_bytes());
        }
    }
    let mut uv_bytes = Vec::with_capacity(nverts * 8);
    for t in &uv {
        for c in t {
            uv_bytes.extend_from_slice(&c.to_le_bytes());
        }
    }

    let png = make_test_png(tex_w, tex_w, tex_seed);
    let jpg = make_test_jpeg(tex_w, tex_w, tex_seed.wrapping_add(13));

    let mut bin = Vec::new();
    let mut add_bv = |data: &[u8]| -> (usize, usize) {
        while bin.len() % 4 != 0 {
            bin.push(0);
        }
        let off = bin.len();
        bin.extend_from_slice(data);
        (off, data.len())
    };
    let (io, il) = add_bv(&idx_bytes);
    let (po, pl) = add_bv(&pos_bytes);
    let (no, nl) = add_bv(&nrm_bytes);
    let (uo, ul) = add_bv(&uv_bytes);
    let (go, gl) = add_bv(&png);
    let (jo, jl) = add_bv(&jpg);
    while bin.len() % 4 != 0 {
        bin.push(0);
    }

    let json = format!(
        r#"{{"asset":{{"version":"2.0"}},"buffers":[{{"byteLength":{}}}],"bufferViews":[{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}}],"accessors":[{{"bufferView":0,"componentType":5125,"count":{},"type":"SCALAR"}},{{"bufferView":1,"componentType":5126,"count":{},"type":"VEC3"}},{{"bufferView":2,"componentType":5126,"count":{},"type":"VEC3"}},{{"bufferView":3,"componentType":5126,"count":{},"type":"VEC2"}}],"images":[{{"bufferView":4,"mimeType":"image/png"}},{{"bufferView":5,"mimeType":"image/jpeg"}}],"meshes":[{{"primitives":[{{"attributes":{{"POSITION":1,"NORMAL":2,"TEXCOORD_0":3}},"indices":0}}]}}]}}"#,
        bin.len(),
        io,
        il,
        po,
        pl,
        no,
        nl,
        uo,
        ul,
        go,
        gl,
        jo,
        jl,
        tris.len(),
        nverts,
        nverts,
        nverts
    );
    let mut json_bytes = json.into_bytes();
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(b' ');
    }
    let total = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F534Au32.to_le_bytes());
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E4942u32.to_le_bytes());
    glb.extend_from_slice(&bin);
    glb
}

#[test]
fn tipsify_improves_acmr_and_splits_over_65k_verts() {
    // 260 x 260 grid = 67,600 vertices (> u16::MAX = 65,535)
    let g = 260usize;
    let nverts = g * g;
    let mut tris = Vec::with_capacity((g - 1) * (g - 1) * 6);
    for y in 0..(g - 1) {
        for x in 0..(g - 1) {
            let i0 = (y * g + x) as u32;
            let i1 = i0 + 1;
            let i2 = i0 + g as u32;
            let i3 = i2 + 1;
            tris.extend_from_slice(&[i0, i1, i2, i1, i3, i2]);
        }
    }

    // Scramble triangle order to make ACMR terrible before Tipsify.
    let ntris = tris.len() / 3;
    let mut scrambled = Vec::with_capacity(tris.len());
    let mut idx = 0usize;
    for _ in 0..ntris {
        scrambled.extend_from_slice(&tris[idx * 3..idx * 3 + 3]);
        idx = (idx + 7919) % ntris;
    }
    let acmr_before = compute_acmr(&scrambled, 32);
    let opt = optimize_vertex_cache_tipsify(&scrambled, nverts, 32);
    let acmr_after = compute_acmr(&opt, 32);
    assert_eq!(opt.len(), scrambled.len());
    assert!(
        acmr_after < acmr_before * 0.6,
        "Tipsify should strongly improve ACMR: before={acmr_before:.3}, after={acmr_after:.3}"
    );

    // Split into <= 65,535-vertex u16 meshlets.
    let meshlets = split_into_u16_meshlets(&opt, u16::MAX as usize);
    assert!(meshlets.len() >= 2, "67,600 verts must split into >= 2 meshlets");
    let mut total_tris = 0usize;
    for m in &meshlets {
        assert!(m.local_to_global.len() <= u16::MAX as usize);
        assert_eq!(m.indices.len() % 3, 0);
        for &li in &m.indices {
            assert!((li as usize) < m.local_to_global.len());
        }
        total_tris += m.indices.len() / 3;
    }
    assert_eq!(total_tris, ntris);
}

#[test]
fn cook_glb_presets_khr_quant_and_glbs_roundtrip() {
    let raw = build_synthetic_glb(32, 64, 7);

    let configs = [
        ("high", GlbShipPreset::High.options()),
        ("balanced", GlbShipPreset::Balanced.options()),
        ("compact", GlbShipPreset::Compact.options()),
        (
            "recompute-area",
            GlbShipOptions {
                normal_mode: GlbShipNormalMode::RecomputeArea,
                ..GlbShipPreset::Balanced.options()
            },
        ),
        (
            "recompute-angle",
            GlbShipOptions {
                normal_mode: GlbShipNormalMode::RecomputeAngle,
                ..GlbShipPreset::Balanced.options()
            },
        ),
        (
            "khr-quant",
            GlbShipOptions {
                emit_khr_quantization: true,
                ..GlbShipPreset::Balanced.options()
            },
        ),
    ];

    for (name, opts) in configs {
        let report = cook_glb(&raw, opts).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&report.glb_bytes[..8], b"glTF\x02\x00\x00\x00", "{name}");
        assert!(
            report.metrics.pos_max_rel < 1e-3,
            "{name}: pos_max_rel={}",
            report.metrics.pos_max_rel
        );
        assert!(
            report.metrics.uv_max_err < 1e-3,
            "{name}: uv_max_err={}",
            report.metrics.uv_max_err
        );
        assert!(
            report.metrics.normal_mean_deg < 2.0,
            "{name}: normal_mean_deg={}",
            report.metrics.normal_mean_deg
        );

        if opts.emit_khr_quantization {
            let json_len =
                u32::from_le_bytes(report.glb_bytes[12..16].try_into().unwrap()) as usize;
            let json = std::str::from_utf8(&report.glb_bytes[20..20 + json_len]).unwrap();
            assert!(
                json.contains("KHR_mesh_quantization"),
                "KHR_mesh_quantization extension missing from cooked GLB JSON"
            );
        }

        // Verify GLBS -> Zstd -> decompress_glb_ship is byte-exact to cooked GLB!
        let method = "zstd:3".parse().unwrap();
        let (packed, packed_rep) = compress_glb_ship(&raw, opts, method).unwrap();
        let unpacked = decompress_glb_ship(&packed).unwrap();
        assert_eq!(
            unpacked, packed_rep.glb_bytes,
            "{name}: GLBS archive round-trip must match cooked GLB byte-for-byte"
        );
        assert!(
            packed.len() < raw.len(),
            "{name}: packed size {} should be smaller than raw {}",
            packed.len(),
            raw.len()
        );
    }
}

#[test]
fn texture_downscale_jpeg_and_bcn_encoders() {
    let w = 64u32;
    let h = 64u32;
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            rgb.push(((x * 4) & 0xFF) as u8);
            rgb.push(((y * 4) & 0xFF) as u8);
            rgb.push(128);
        }
    }

    // Area-box downscale 64x64 -> 32x32.
    let (small, sw, sh) = downscale_pixels(&rgb, w, h, 3, 32);
    assert_eq!((sw, sh), (32, 32));
    assert_eq!(small.len(), (32 * 32 * 3) as usize);

    // Pure-Rust baseline JPEG encode -> decode round-trip.
    let jpg = encode_baseline_jpeg_rgb(&rgb, w, h, 3, 85);
    assert_eq!(&jpg[..2], &[0xFF, 0xD8]);
    let dec = decode_baseline_jpeg(&jpg).expect("decode baseline JPEG");
    assert_eq!((dec.width, dec.height, dec.bpp), (w, h, 3));
    let mean_diff: f64 = rgb
        .iter()
        .zip(dec.pixels.iter())
        .map(|(&a, &b)| (a as i32 - b as i32).abs() as f64)
        .sum::<f64>()
        / rgb.len() as f64;
    assert!(mean_diff < 12.0, "JPEG mean pixel error too high: {mean_diff}");

    // BC1 (4 bpp): 64x64 = 16x16 blocks * 8 bytes = 2048 bytes.
    let bc1 = encode_bc1(&rgb, w, h, 3);
    assert_eq!(bc1.len(), (w as usize / 4) * (h as usize / 4) * 8);
    let bc1_dec = decode_bc1_rgb(&bc1, w, h);
    assert_eq!(bc1_dec.len(), rgb.len());
    let bc1_diff: f64 = rgb
        .iter()
        .zip(bc1_dec.iter())
        .map(|(&a, &b)| (a as i32 - b as i32).abs() as f64)
        .sum::<f64>()
        / rgb.len() as f64;
    assert!(bc1_diff < 8.0, "BC1 mean RGB error too high: {bc1_diff}");

    // BC5 (8 bpp): 64x64 = 16x16 blocks * 16 bytes = 4096 bytes.
    let bc5 = encode_bc5_rg(&rgb, w, h, 3);
    assert_eq!(bc5.len(), (w as usize / 4) * (h as usize / 4) * 16);
}

#[test]
fn amxg_asset_and_package_dedup_o1_load() {
    // Build two models that share identical textures (same seed) and different grids.
    let glb_a = build_synthetic_glb(20, 128, 42);
    let glb_b = build_synthetic_glb(24, 128, 42);

    // Test standalone AMXG serialization round-trip with BCn textures enabled.
    let mut ship_bcn = GlbShipPreset::Balanced.options();
    ship_bcn.encode_bcn_textures = true;
    ship_bcn.max_texture_dim = Some(64);
    let (asset, textures) = cook_glb_to_amxg(&glb_a, ship_bcn).unwrap();
    assert_eq!(asset.meshlets.len(), 1);
    assert_eq!(textures.len(), 2);
    assert_eq!(textures[0].tex_ref.format, AmxgTextureFormat::Bc5);
    assert_eq!(textures[1].tex_ref.format, AmxgTextureFormat::Bc1);
    assert_eq!((textures[0].tex_ref.width, textures[0].tex_ref.height), (64, 64));

    let wire = asset.to_bytes();
    let rt = AmxgAsset::from_bytes(&wire).unwrap();
    assert_eq!(rt.meshlets.len(), asset.meshlets.len());
    assert_eq!(rt.meshlets[0].indices, asset.meshlets[0].indices);
    assert_eq!(rt.meshlets[0].positions_q, asset.meshlets[0].positions_q);
    assert_eq!(rt.meshlets[0].normals_oct, asset.meshlets[0].normals_oct);
    assert_eq!(rt.meshlets[0].uvs_q, asset.meshlets[0].uvs_q);

    // Build an AmxgPackage from both GLBs on disk and verify texture deduplication!
    let tmp = std::env::temp_dir().join(format!(
        "arcmax_gameship_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let path_a = tmp.join("a.glb");
    let path_b = tmp.join("b.glb");
    let out_arc = tmp.join("game.arc");
    std::fs::write(&path_a, &glb_a).unwrap();
    std::fs::write(&path_b, &glb_b).unwrap();

    let mut pkg_opts = PackageBuildOptions::default();
    pkg_opts.ship = ship_bcn;
    pkg_opts.method = "zstd:3".parse().unwrap();
    pkg_opts.block_size = 64 * 1024;
    let rep = AmxgPackage::build(
        &out_arc,
        &[PathBuf::from(&path_a), PathBuf::from(&path_b)],
        pkg_opts,
    )
    .unwrap();
    assert_eq!(rep.mesh_count, 2);
    assert_eq!(
        rep.unique_texture_count, 2,
        "2 models sharing the same 2 textures must deduplicate to 2 unique textures"
    );

    // Open in O(1) and load meshes + textures directly.
    let mut pkg = AmxgPackage::open(&out_arc).unwrap();
    assert_eq!(pkg.list_meshes().len(), 2);
    assert_eq!(pkg.list_textures().len(), 2);
    let loaded_a = pkg.load_mesh("meshes/a.amxg").unwrap();
    assert_eq!(loaded_a.meshlets.len(), 1);
    let tex0 = pkg.load_texture(&loaded_a.textures[0]).unwrap();
    assert_eq!(tex0.format, AmxgTextureFormat::Bc5);
    assert_eq!((tex0.width, tex0.height), (64, 64));
    assert!(!tex0.data.is_empty());

    // Also test non-BCn texture downscaling (PNG/JPEG).
    let mut ship_tex = GlbShipPreset::Balanced.options();
    ship_tex.max_texture_dim = Some(64);
    ship_tex.texture_quality = Some(82);
    let (_asset2, textures2) = cook_glb_to_amxg(&glb_a, ship_tex).unwrap();
    assert_eq!(textures2[0].tex_ref.format, AmxgTextureFormat::Png);
    assert_eq!(textures2[1].tex_ref.format, AmxgTextureFormat::Jpeg);
    assert_eq!((textures2[0].tex_ref.width, textures2[0].tex_ref.height), (64, 64));
    // Verify the downscaled PNG inside AMXT is valid PNG.
    let amxt_png = arcmax_gameship::amxg::deserialize_amxt(&textures2[0].serialized_amxt).unwrap();
    let dec_png = decode_png_pixels(&amxt_png.data).unwrap();
    assert_eq!((dec_png.width, dec_png.height), (64, 64));

    let _ = std::fs::remove_dir_all(&tmp);
}

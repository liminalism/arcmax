#![cfg(feature = "glb")]

use std::io::Cursor;
use std::str::FromStr;

use arcmax::archive::{ArchiveReader, ArchiveWriter, FreeArcOptions, FreeArcReader, FreeArcWriter};
use arcmax::codec::filters::glb::{canonicalize_glb, GlbFilter, GlbNormalMode, GlbOptions};
use arcmax::codec::filters::Filter;
use arcmax::filetype::{detect, suggest_pipeline, FileTypeHint, SuggestionConfig};
use arcmax::{CodecPipeline, Method};

/// Build a synthetic, valid GLB 2.0 mesh with:
/// - Grid of `(grid x grid)` vertices, optionally scrambled by a deterministic permutation
/// - Optional unreferenced trailing vertices
/// - Optional special IEEE-754 bit patterns (-0.0, NaN payload, subnormal)
/// - Exact area-weighted vertex normals (or quantized duplicate normals)
/// - `TEXCOORD_0`, `JOINTS_0` (VEC4:u16), `WEIGHTS_0` (VEC4:f32)
/// - Non-zero alignment gap bytes between bufferViews
/// - Embedded PNG & JPEG image bufferViews
fn build_synthetic_glb(
    grid: usize,
    scramble: bool,
    flat_normals: bool,
    inject_special_floats: bool,
    extra_unref: usize,
    use_u16_idx: bool,
) -> Vec<u8> {
    let base_verts = grid * grid;
    let nverts = base_verts + extra_unref;

    // Build grid positions & UVs in row-major order.
    let mut pos_orig = Vec::with_capacity(nverts);
    let mut uv_orig = Vec::with_capacity(nverts);
    for y in 0..grid {
        for x in 0..grid {
            let fx = (x as f32) * 0.05 - 0.5;
            let fy = (y as f32) * 0.05 - 0.5;
            let fz = ((x as f32) * 0.2).sin() * 0.1 + ((y as f32) * 0.15).cos() * 0.1;
            pos_orig.push([fx.to_bits(), fy.to_bits(), fz.to_bits()]);
            uv_orig.push([
                ((x as f32) / (grid as f32)).to_bits(),
                ((y as f32) / (grid as f32)).to_bits(),
            ]);
        }
    }
    for k in 0..extra_unref {
        pos_orig.push([
            (10.0 + k as f32).to_bits(),
            (-0.0f32).to_bits(),
            0.5f32.to_bits(),
        ]);
        uv_orig.push([0.25f32.to_bits(), 0.75f32.to_bits()]);
    }

    // Build triangles over grid.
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

    // Compute exact area-weighted normals (or duplicate flat normals).
    let mut nrm_orig = vec![[0u32; 3]; nverts];
    if flat_normals {
        let palette = [
            [0.0f32.to_bits(), 0.0f32.to_bits(), 1.0f32.to_bits()],
            [0.0f32.to_bits(), 1.0f32.to_bits(), 0.0f32.to_bits()],
            [1.0f32.to_bits(), 0.0f32.to_bits(), 0.0f32.to_bits()],
            [0.57735026f32.to_bits(), 0.57735026f32.to_bits(), 0.57735026f32.to_bits()],
        ];
        for (i, slot) in nrm_orig.iter_mut().enumerate() {
            *slot = palette[(i / 4) % palette.len()];
        }
    } else {
        let mut acc = vec![[0.0f64; 3]; nverts];
        for tri in tris.chunks_exact(3) {
            let (a, b, c) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
            let pa = pos_orig[a].map(|u| f32::from_bits(u) as f64);
            let pb = pos_orig[b].map(|u| f32::from_bits(u) as f64);
            let pc = pos_orig[c].map(|u| f32::from_bits(u) as f64);
            let u = [pb[0] - pa[0], pb[1] - pa[1], pb[2] - pa[2]];
            let v = [pc[0] - pa[0], pc[1] - pa[1], pc[2] - pa[2]];
            let f = [
                u[1] * v[2] - u[2] * v[1],
                u[2] * v[0] - u[0] * v[2],
                u[0] * v[1] - u[1] * v[0],
            ];
            for idx in [a, b, c] {
                acc[idx][0] += f[0];
                acc[idx][1] += f[1];
                acc[idx][2] += f[2];
            }
        }
        for i in 0..nverts {
            let l = (acc[i][0] * acc[i][0] + acc[i][1] * acc[i][1] + acc[i][2] * acc[i][2]).sqrt();
            if l > 0.0 {
                nrm_orig[i] = [
                    ((acc[i][0] / l) as f32).to_bits(),
                    ((acc[i][1] / l) as f32).to_bits(),
                    ((acc[i][2] / l) as f32).to_bits(),
                ];
            } else {
                nrm_orig[i] = [0.0f32.to_bits(), 0.0f32.to_bits(), 1.0f32.to_bits()];
            }
        }
    }

    if inject_special_floats && nverts > 5 {
        pos_orig[0][0] = 0x8000_0000; // -0.0
        pos_orig[1][1] = 0x0000_0001; // smallest positive subnormal
        pos_orig[2][2] = 0x7FC0_1234; // custom quiet NaN payload
        pos_orig[3][0] = 0xFFC0_4321; // negative quiet NaN payload
    }

    // Optional deterministic vertex scramble (simulating Tripo hash-table order).
    let mut perm: Vec<usize> = (0..nverts).collect();
    if scramble {
        // Simple bijective stride coprime to nverts (find smallest odd coprime > nverts/3).
        let mut step = (nverts / 3) | 1;
        fn gcd(mut a: usize, mut b: usize) -> usize {
            while b != 0 {
                let t = b;
                b = a % b;
                a = t;
            }
            a
        }
        while gcd(step, nverts) != 1 {
            step += 2;
        }
        for i in 0..nverts {
            perm[i] = (i * step + 7) % nverts;
        }
    }

    let mut pos_final = vec![[0u32; 3]; nverts];
    let mut nrm_final = vec![[0u32; 3]; nverts];
    let mut uv_final = vec![[0u32; 2]; nverts];
    for old_i in 0..nverts {
        let new_i = perm[old_i];
        pos_final[new_i] = pos_orig[old_i];
        nrm_final[new_i] = nrm_orig[old_i];
        uv_final[new_i] = uv_orig[old_i];
    }
    let idx_final: Vec<u32> = tris.iter().map(|&v| perm[v as usize] as u32).collect();

    // Pack BIN chunk with explicit non-zero gap bytes between bufferViews!
    let mut bin = Vec::new();
    let push_gap = |bin: &mut Vec<u8>, marker: u8| {
        bin.extend_from_slice(&[marker, marker.wrapping_add(1), marker.wrapping_add(2), 0xAB]);
    };

    // BV 0: Indices
    let idx_off = bin.len();
    if use_u16_idx {
        for &v in &idx_final {
            bin.extend_from_slice(&(v as u16).to_le_bytes());
        }
    } else {
        for &v in &idx_final {
            bin.extend_from_slice(&v.to_le_bytes());
        }
    }
    let idx_len = bin.len() - idx_off;
    push_gap(&mut bin, 0x11);

    // BV 1: POSITION
    let pos_off = bin.len();
    for p in &pos_final {
        for &u in p {
            bin.extend_from_slice(&u.to_le_bytes());
        }
    }
    let pos_len = bin.len() - pos_off;
    push_gap(&mut bin, 0x22);

    // BV 2: NORMAL
    let nrm_off = bin.len();
    for n in &nrm_final {
        for &u in n {
            bin.extend_from_slice(&u.to_le_bytes());
        }
    }
    let nrm_len = bin.len() - nrm_off;
    push_gap(&mut bin, 0x33);

    // BV 3: TEXCOORD_0
    let uv_off = bin.len();
    for uv in &uv_final {
        for &u in uv {
            bin.extend_from_slice(&u.to_le_bytes());
        }
    }
    let uv_len = bin.len() - uv_off;

    // BV 4: JOINTS_0 (VEC4:u16)
    let jnt_off = bin.len();
    for v in 0..nverts {
        let base = (v % 16) as u16;
        for c in 0..4u16 {
            bin.extend_from_slice(&(base + c).to_le_bytes());
        }
    }
    let jnt_len = bin.len() - jnt_off;

    // BV 5: Embedded fake JPEG blob
    let img_off = bin.len();
    let mut fake_jpg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    for i in 0..4092u32 {
        fake_jpg.push(((i.wrapping_mul(2654435761) >> 24) & 0xFF) as u8);
    }
    bin.extend_from_slice(&fake_jpg);
    let img_len = bin.len() - img_off;

    // Pad BIN to 4-byte boundary with non-zero bytes to verify exact padding preservation!
    while bin.len() % 4 != 0 {
        bin.push(0x55);
    }

    let idx_comp = if use_u16_idx { 5123 } else { 5125 };
    let mut json = format!(
        concat!(
            "{{\"asset\":{{\"version\":\"2.0\",\"generator\":\"arcmax-test\"}},",
            "\"buffers\":[{{\"byteLength\":{}}}],",
            "\"bufferViews\":[",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}},",
            "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}}",
            "],",
            "\"accessors\":[",
            "{{\"bufferView\":0,\"componentType\":{},\"count\":{},\"type\":\"SCALAR\"}},",
            "{{\"bufferView\":1,\"componentType\":5126,\"count\":{},\"type\":\"VEC3\"}},",
            "{{\"bufferView\":2,\"componentType\":5126,\"count\":{},\"type\":\"VEC3\"}},",
            "{{\"bufferView\":3,\"componentType\":5126,\"count\":{},\"type\":\"VEC2\"}},",
            "{{\"bufferView\":4,\"componentType\":5123,\"count\":{},\"type\":\"VEC4\"}}",
            "],",
            "\"meshes\":[{{\"primitives\":[{{\"indices\":0,\"mode\":4,",
            "\"attributes\":{{\"POSITION\":1,\"NORMAL\":2,\"TEXCOORD_0\":3,\"JOINTS_0\":4}}}}]}}],",
            "\"images\":[{{\"bufferView\":5,\"mimeType\":\"image/jpeg\"}}]}}"
        ),
        bin.len(),
        idx_off,
        idx_len,
        pos_off,
        pos_len,
        nrm_off,
        nrm_len,
        uv_off,
        uv_len,
        jnt_off,
        jnt_len,
        img_off,
        img_len,
        idx_comp,
        idx_final.len(),
        nverts,
        nverts,
        nverts,
        nverts,
    )
    .into_bytes();
    while json.len() % 4 != 0 {
        json.push(b' ');
    }

    let total_len = 12 + 8 + json.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"JSON");
    glb.extend_from_slice(&json);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(b"BIN\0");
    glb.extend_from_slice(&bin);
    glb
}

#[test]
fn glb_bit_exact_roundtrip_scrambled_special_floats_and_unref() {
    let glb = build_synthetic_glb(40, true, false, true, 5, false);

    for opts in [
        GlbOptions::default(),
        GlbOptions {
            fast: true,
            ..GlbOptions::default()
        },
        GlbOptions {
            normal_mode: GlbNormalMode::Off,
            ..GlbOptions::default()
        },
    ] {
        let mut filter = GlbFilter::new(opts);
        let mut enc = Vec::new();
        filter.encode(&glb, &mut enc).unwrap();

        let mut dec = Vec::new();
        filter.decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, glb, "bit-exact mismatch for opts={opts:?}");
    }
}

#[test]
fn glb_bit_exact_roundtrip_u16_flat_normals_palette() {
    let glb = build_synthetic_glb(32, false, true, false, 0, true);
    let mut filter = GlbFilter::new(GlbOptions::default());
    let mut enc = Vec::new();
    filter.encode(&glb, &mut enc).unwrap();
    let mut dec = Vec::new();
    filter.decode(&enc, &mut dec).unwrap();
    assert_eq!(dec, glb);
}

#[test]
fn glb_reorder_matches_canonicalize_and_shrinks_stream() {
    let glb = build_synthetic_glb(45, true, false, false, 3, false);
    let canonical = canonicalize_glb(&glb);
    assert_eq!(canonical.len(), glb.len());
    assert_ne!(canonical, glb, "scrambled GLB should change when canonicalized");

    let mut exact_f = GlbFilter::new(GlbOptions::default());
    let mut enc_exact = Vec::new();
    exact_f.encode(&glb, &mut enc_exact).unwrap();

    let mut reorder_f = GlbFilter::new(GlbOptions {
        reorder: true,
        ..GlbOptions::default()
    });
    let mut enc_reorder = Vec::new();
    reorder_f.encode(&glb, &mut enc_reorder).unwrap();

    assert!(
        enc_reorder.len() < enc_exact.len(),
        "reorder stream ({}) should be smaller than exact stream ({})",
        enc_reorder.len(),
        enc_exact.len()
    );

    let mut dec = Vec::new();
    reorder_f.decode(&enc_reorder, &mut dec).unwrap();
    assert_eq!(dec, canonical, "glb:reorder decode must match canonicalize_glb()");
}

#[test]
fn mixed_solid_stream_pipeline_glb_zstd_and_lzma() {
    let glb1 = build_synthetic_glb(30, true, false, true, 2, false);
    let glb2 = build_synthetic_glb(24, false, true, false, 0, true);
    let mut solid = Vec::new();
    solid.extend_from_slice(b"LEADING NON-GLB METADATA\n");
    solid.extend_from_slice(&glb1);
    solid.extend_from_slice(b"glTF\x02\x00\x00\x00SHORT_FAKE_HEADER");
    solid.extend_from_slice(&glb2);
    solid.extend_from_slice(b"TRAILING BYTES");

    for method_str in ["glb+zstd:3", "glb+lzma:d1m", "glb:fast+lzma:d1m"] {
        let method = Method::from_str(method_str).unwrap();
        let mut comp = Vec::new();
        CodecPipeline::new(method.clone())
            .compress(Cursor::new(&solid), &mut comp)
            .unwrap();

        let mut decomp = Vec::new();
        CodecPipeline::new(Method::Store)
            .decompress(Cursor::new(&comp), &mut decomp)
            .unwrap();
        assert_eq!(decomp, solid, "roundtrip failed for {method_str}");
    }
}

#[test]
fn arcmax_and_freearc_archives_exact_and_reorder_roundtrip() {
    let glb = build_synthetic_glb(36, true, false, false, 2, false);
    let canon = canonicalize_glb(&glb);
    let txt = b"hello sidecar metadata json".to_vec();

    // 1. ArcMax exact (`glb+zstd:3`)
    {
        let mut buf = Cursor::new(Vec::new());
        let mut w = ArchiveWriter::new(&mut buf)
            .unwrap()
            .with_method(Method::from_str("glb+zstd:3").unwrap());
        w.add_file("model.glb", &glb).unwrap();
        w.add_file("meta.json", &txt).unwrap();
        w.finish().unwrap();

        buf.set_position(0);
        let mut r = ArchiveReader::open(&mut buf).unwrap();
        assert_eq!(r.extract("model.glb").unwrap(), glb);
        assert_eq!(r.extract("meta.json").unwrap(), txt);
    }

    // 2. ArcMax reorder (`glb:reorder+zstd:3`) — BLAKE3 verified!
    {
        let mut buf = Cursor::new(Vec::new());
        let mut w = ArchiveWriter::new(&mut buf)
            .unwrap()
            .with_method(Method::from_str("glb:reorder+zstd:3").unwrap());
        w.add_file("model.glb", &glb).unwrap();
        w.add_file("meta.json", &txt).unwrap();
        w.finish().unwrap();

        buf.set_position(0);
        let mut r = ArchiveReader::open(&mut buf).unwrap();
        assert_eq!(r.extract("model.glb").unwrap(), canon);
        assert_eq!(r.extract("meta.json").unwrap(), txt);
    }

    // 3. FreeArc exact (`glb+lzma`)
    {
        let mut buf = Cursor::new(Vec::new());
        let mut w = FreeArcWriter::new(
            &mut buf,
            FreeArcOptions {
                compression: "glb+lzma".to_string(),
                compression_level: 3,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("model.glb", &glb).unwrap();
        w.add_file("meta.json", &txt).unwrap();
        w.finish().unwrap();

        buf.set_position(0);
        let r = FreeArcReader::new(&mut buf, None).unwrap();
        let mut extracted = std::collections::HashMap::new();
        r.extract_all_with_callback(|p, is_dir, data| {
            if !is_dir {
                extracted.insert(p.path, data);
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(extracted.get("model.glb").unwrap(), &glb);
        assert_eq!(extracted.get("meta.json").unwrap(), &txt);
    }

    // 4. FreeArc reorder (`glb:reorder+zstd`) — CRC-32 verified!
    {
        let mut buf = Cursor::new(Vec::new());
        let mut w = FreeArcWriter::new(
            &mut buf,
            FreeArcOptions {
                compression: "glb:reorder+zstd".to_string(),
                compression_level: 3,
                encryption: None,
                password: None,
            },
        )
        .unwrap();
        w.add_file("model.glb", &glb).unwrap();
        w.finish().unwrap();

        buf.set_position(0);
        let r = FreeArcReader::new(&mut buf, None).unwrap();
        let mut extracted = Vec::new();
        r.extract_all_with_callback(|_p, is_dir, data| {
            if !is_dir {
                extracted = data;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(extracted, canon);
    }
}

#[test]
fn filetype_and_method_parser_support_glb() {
    assert_eq!(detect("ship.glb", &[]), FileTypeHint::GlbModel);
    assert_eq!(
        detect("extensionless", b"glTF\x02\x00\x00\x00\x20\x00\x00\x00"),
        FileTypeHint::GlbModel
    );
    let suggested = suggest_pipeline(FileTypeHint::GlbModel, &SuggestionConfig::default());
    assert!(suggested.to_string().starts_with("glb+"));

    for s in ["glb", "glb:reorder", "glb:fast", "glb:reorder:fast:nrm=off"] {
        let m = Method::from_str(s).unwrap();
        assert_eq!(m.to_string(), s);
    }
}

#[test]
fn corrupt_glbf_stream_rejected_cleanly() {
    let mut f = GlbFilter::new(GlbOptions::default());
    let mut out = Vec::new();
    assert!(f.decode(b"BAD!", &mut out).is_err());
    // Valid magic + version + flags + TAG_GLB with absurd orig_len
    let mut crafted = b"GLBF\x01\x00\x02".to_vec();
    crafted.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x7F]); // huge varint
    assert!(f.decode(&crafted, &mut out).is_err());
}

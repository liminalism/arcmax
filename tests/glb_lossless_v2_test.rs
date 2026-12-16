#![cfg(feature = "glb")]

use std::io::Cursor;

use arcmax::archive::{ArchiveReader, ArchiveWriter, FreeArcOptions, FreeArcReader, FreeArcWriter};
use arcmax::codec::filters::glb::jpeg_lossless::{decode_jpeg_lossless, encode_jpeg_lossless};
use arcmax::codec::filters::glb::png_lossless::{
    canonicalize_png_exact_len, decode_png_lossless, decode_png_pixels, encode_canonical_png,
    encode_png_lossless,
};
use arcmax::codec::filters::glb::{GlbFilter, GlbOptions};
use arcmax::codec::filters::Filter;
use arcmax::Method;

/// Generate a valid 16×16 grayscale baseline (`SOF0`) JPEG with standard DHT
/// tables, multiple 8×8 blocks, non-zero DC and AC coefficients, and byte-stuffing
/// (`0xFF 0x00`) coverage so the bit-exact JPEG DCT transcoder is thoroughly tested.
fn make_valid_baseline_jpeg() -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);

    // APP0 JFIF header
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);

    // DQT (table 0, 8-bit)
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    for i in 0..64u8 {
        out.push(8 + (i % 16));
    }

    // SOF0: 8-bit precision, 128x128, 1 component (Y, 1x1 sampling, Q=0) -> 256 MCUs (> 512 bytes)
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x80, 0x00, 0x80, 0x01, 0x01, 0x11, 0x00,
    ]);

    // DHT DC table 0:
    // len 1: sym 0 (code 0)
    // len 2: sym 1 (code 10)
    // len 3: sym 2 (code 110), sym 3 (code 111)
    let mut dc_counts = [0u8; 16];
    dc_counts[0] = 1;
    dc_counts[1] = 1;
    dc_counts[2] = 2;
    let dc_vals = [0u8, 1, 2, 3];
    let dc_len = 2 + 1 + 16 + dc_vals.len();
    out.extend_from_slice(&[0xFF, 0xC4, (dc_len >> 8) as u8, dc_len as u8, 0x00]);
    out.extend_from_slice(&dc_counts);
    out.extend_from_slice(&dc_vals);

    // DHT AC table 0:
    // len 1: sym 0x00 EOB (code 0)
    // len 2: sym 0x01 (run 0, size 1 -> code 10)
    // len 3: sym 0x02 (run 0, size 2 -> code 110), sym 0x11 (run 1, size 1 -> code 111)
    let mut ac_counts = [0u8; 16];
    ac_counts[0] = 1;
    ac_counts[1] = 1;
    ac_counts[2] = 2;
    let ac_vals = [0x00u8, 0x01, 0x02, 0x11];
    let ac_len = 2 + 1 + 16 + ac_vals.len();
    out.extend_from_slice(&[0xFF, 0xC4, (ac_len >> 8) as u8, ac_len as u8, 0x10]);
    out.extend_from_slice(&ac_counts);
    out.extend_from_slice(&ac_vals);

    // SOS: 1 component (id=1, DC=0, AC=0), Ss=0, Se=63, Ah/Al=0
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);

    // Encode 16 blocks (4x4 MCUs for 32x32) with varied DC/AC symbols, including
    // runs of 1-bits that trigger 0xFF 0x00 byte stuffing.
    struct BitWriter<'a> {
        out: &'a mut Vec<u8>,
        cur: u8,
        bits: u8,
    }
    impl<'a> BitWriter<'a> {
        fn put(&mut self, val: u32, len: u8) {
            for i in (0..len).rev() {
                self.cur = (self.cur << 1) | (((val >> i) & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.out.push(self.cur);
                    if self.cur == 0xFF {
                        self.out.push(0x00);
                    }
                    self.cur = 0;
                    self.bits = 0;
                }
            }
        }
        fn finish(mut self) {
            if self.bits > 0 {
                let pad = 8 - self.bits;
                self.put((1u32 << pad) - 1, pad);
            }
        }
    }

    let mut bw = BitWriter {
        out: &mut out,
        cur: 0,
        bits: 0,
    };
    for blk in 0..256u32 {
        match blk % 4 {
            0 => {
                // DC sym 3 (code 111, 3 bits) + extra bits 111 (triggers 0xFF easily)
                bw.put(0b111, 3);
                bw.put(0b111, 3);
                // AC sym 0x11 (code 111, 3 bits) + extra 1
                bw.put(0b111, 3);
                bw.put(1, 1);
                // AC sym 0x02 (code 110, 3 bits) + extra 10
                bw.put(0b110, 3);
                bw.put(0b10, 2);
                // EOB (code 0, 1 bit)
                bw.put(0, 1);
            }
            1 => {
                // DC sym 2 (code 110) + extra 01
                bw.put(0b110, 3);
                bw.put(0b01, 2);
                // AC sym 0x01 (code 10) + extra 0
                bw.put(0b10, 2);
                bw.put(0, 1);
                // EOB
                bw.put(0, 1);
            }
            2 => {
                // DC sym 1 (code 10) + extra 1
                bw.put(0b10, 2);
                bw.put(1, 1);
                // EOB
                bw.put(0, 1);
            }
            _ => {
                // DC sym 0 (code 0)
                bw.put(0, 1);
                // AC sym 0x11 + extra 1, AC sym 0x11 + extra 1, EOB
                bw.put(0b111, 3);
                bw.put(1, 1);
                bw.put(0b111, 3);
                bw.put(1, 1);
                bw.put(0, 1);
            }
        }
    }
    bw.finish();

    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Generate a valid 64×64 RGB PNG with smooth gradients + a custom ancillary `tEXt` chunk.
fn make_valid_png() -> Vec<u8> {
    let w = 64u32;
    let h = 64u32;
    let mut pixels = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            let r = ((x * 4) & 0xFF) as u8;
            let g = ((y * 4) & 0xFF) as u8;
            let b = (((x + y) * 2) & 0xFF) as u8;
            pixels.extend_from_slice(&[r, g, b]);
        }
    }
    // Encode with flate2 compression level 1 (non-optimal) so canonicalize_png_exact_len
    // has slack to shrink and pad with `aMXp`.
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let push_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let mut h = crc32fast::Hasher::new();
        h.update(ctype);
        h.update(data);
        out.extend_from_slice(&h.finalize().to_be_bytes());
    };

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    push_chunk(&mut raw, b"IHDR", &ihdr);
    push_chunk(&mut raw, b"tEXt", b"Software\0arcmax-test-padding-bytes-0123456789");

    // Raw unfiltered scanlines stored with zlib level 0 (uncompressed) so canonical PNG
    // is guaranteed much smaller and exercises the `aMXp` exact-length padding path.
    let mut scanlines = Vec::with_capacity((h as usize) * (1 + (w as usize) * 3));
    for y in 0..(h as usize) {
        scanlines.push(0u8);
        let row = &pixels[y * (w as usize) * 3..(y + 1) * (w as usize) * 3];
        scanlines.extend_from_slice(row);
    }
    use std::io::Write;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    z.write_all(&scanlines).unwrap();
    let idat = z.finish().unwrap();
    push_chunk(&mut raw, b"IDAT", &idat);
    push_chunk(&mut raw, b"IEND", &[]);
    raw
}

/// Build a synthetic valid GLB 2.0 containing a mesh + embedded JPEG + embedded PNG.
fn build_glb_with_media(grid: usize) -> Vec<u8> {
    let nverts = grid * grid;
    let mut pos_bytes = Vec::with_capacity(nverts * 12);
    let mut nrm_bytes = Vec::with_capacity(nverts * 12);
    let mut uv_bytes = Vec::with_capacity(nverts * 8);
    for y in 0..grid {
        for x in 0..grid {
            let fx = x as f32 * 0.1;
            let fy = y as f32 * 0.1;
            let fz = ((x * y) as f32 * 0.01).sin() * 0.05;
            pos_bytes.extend_from_slice(&fx.to_le_bytes());
            pos_bytes.extend_from_slice(&fy.to_le_bytes());
            pos_bytes.extend_from_slice(&fz.to_le_bytes());
            nrm_bytes.extend_from_slice(&0.0f32.to_le_bytes());
            nrm_bytes.extend_from_slice(&0.0f32.to_le_bytes());
            nrm_bytes.extend_from_slice(&1.0f32.to_le_bytes());
            uv_bytes.extend_from_slice(&(x as f32 / grid as f32).to_le_bytes());
            uv_bytes.extend_from_slice(&(y as f32 / grid as f32).to_le_bytes());
        }
    }

    let mut idx_bytes = Vec::new();
    let mut nidxs = 0usize;
    for y in 0..(grid - 1) {
        for x in 0..(grid - 1) {
            let i0 = (y * grid + x) as u16;
            let i1 = i0 + 1;
            let i2 = i0 + grid as u16;
            let i3 = i2 + 1;
            for v in [i0, i1, i2, i1, i3, i2] {
                idx_bytes.extend_from_slice(&v.to_le_bytes());
                nidxs += 1;
            }
        }
    }

    let jpeg = make_valid_baseline_jpeg();
    let png = make_valid_png();

    let mut bin = Vec::new();
    let mut append_bv = |data: &[u8]| -> (usize, usize) {
        while bin.len() % 4 != 0 {
            bin.push(0);
        }
        let off = bin.len();
        bin.extend_from_slice(data);
        (off, data.len())
    };
    let (idx_off, idx_len) = append_bv(&idx_bytes);
    let (pos_off, pos_len) = append_bv(&pos_bytes);
    let (nrm_off, nrm_len) = append_bv(&nrm_bytes);
    let (uv_off, uv_len) = append_bv(&uv_bytes);
    let (jpg_off, jpg_len) = append_bv(&jpeg);
    let (png_off, png_len) = append_bv(&png);
    while bin.len() % 4 != 0 {
        bin.push(0);
    }

    let json_str = format!(
        r#"{{"asset":{{"version":"2.0"}},"buffers":[{{"byteLength":{}}}],"bufferViews":[{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}},{{"buffer":0,"byteOffset":{},"byteLength":{}}}],"accessors":[{{"bufferView":0,"componentType":5123,"count":{},"type":"SCALAR"}},{{"bufferView":1,"componentType":5126,"count":{},"type":"VEC3"}},{{"bufferView":2,"componentType":5126,"count":{},"type":"VEC3"}},{{"bufferView":3,"componentType":5126,"count":{},"type":"VEC2"}}],"images":[{{"bufferView":4,"mimeType":"image/jpeg"}},{{"bufferView":5,"mimeType":"image/png"}}],"meshes":[{{"primitives":[{{"attributes":{{"POSITION":1,"NORMAL":2,"TEXCOORD_0":3}},"indices":0}}]}}]}}"#,
        bin.len(),
        idx_off,
        idx_len,
        pos_off,
        pos_len,
        nrm_off,
        nrm_len,
        uv_off,
        uv_len,
        jpg_off,
        jpg_len,
        png_off,
        png_len,
        nidxs,
        nverts,
        nverts,
        nverts
    );
    let mut json_bytes = json_str.into_bytes();
    while json_bytes.len() % 4 != 0 {
        json_bytes.push(b' ');
    }

    let total_len = 12 + 8 + json_bytes.len() + 8 + bin.len();
    let mut glb = Vec::with_capacity(total_len);
    glb.extend_from_slice(b"glTF");
    glb.extend_from_slice(&2u32.to_le_bytes());
    glb.extend_from_slice(&(total_len as u32).to_le_bytes());
    glb.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x4E4F534Au32.to_le_bytes());
    glb.extend_from_slice(&json_bytes);
    glb.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    glb.extend_from_slice(&0x004E4942u32.to_le_bytes());
    glb.extend_from_slice(&bin);
    glb
}

#[test]
fn jpeg_lossless_bit_exact_roundtrip_and_fallback() {
    let jpeg = make_valid_baseline_jpeg();
    let encoded = encode_jpeg_lossless(&jpeg).expect("valid baseline SOF0 JPEG should transcode");
    assert!(encoded.starts_with(b"JLO1"));
    let mut decoded = Vec::new();
    decode_jpeg_lossless(&encoded, &mut decoded).expect("decode JLO1");
    assert_eq!(
        decoded, jpeg,
        "JPEG DCT transcoder must be 100% bit-exact"
    );

    // Non-JPEG or progressive SOF2 should gracefully return None (fallback).
    assert!(encode_jpeg_lossless(b"not a jpeg").is_none());
    let mut fake_prog = jpeg.clone();
    if let Some(p) = fake_prog.windows(2).position(|w| w == [0xFF, 0xC0]) {
        fake_prog[p + 1] = 0xC2; // SOF2 progressive
    }
    assert!(encode_jpeg_lossless(&fake_prog).is_none());
}

#[test]
fn png_lossless_pixel_exact_and_exact_len_roundtrip() {
    let png = make_valid_png();
    let orig_dec = decode_png_pixels(&png).expect("decode synthetic PNG");

    let canon = canonicalize_png_exact_len(&png).expect("canonicalize_png_exact_len");
    assert_eq!(
        canon.len(),
        png.len(),
        "canonicalized PNG must preserve exact byte length via aMXp padding"
    );
    let canon_dec = decode_png_pixels(&canon).expect("decode canonicalized PNG");
    assert_eq!(canon_dec.pixels, orig_dec.pixels, "pixels must match verbatim");

    let plo = encode_png_lossless(&png).expect("encode PLO1");
    assert!(plo.starts_with(b"PLO1"));
    let mut restored = Vec::new();
    decode_png_lossless(&plo, &mut restored).expect("decode PLO1");
    assert_eq!(
        restored, canon,
        "decoded PLO1 must match canonicalize_png_exact_len byte-for-byte"
    );

    // Also verify standalone encode_canonical_png round-trips cleanly.
    let re = encode_canonical_png(&orig_dec).unwrap();
    let re_dec = decode_png_pixels(&re).unwrap();
    assert_eq!(re_dec.pixels, orig_dec.pixels);
}

#[test]
fn glbf_v2_bit_exact_and_reorder_archive_roundtrips() {
    let glb = build_glb_with_media(24);

    // 1. Default lossless GLBF v2 (bit-exact JPEG transcoder, raw PNG, IDX_FIFO64 probed)
    let mut filter = GlbFilter::new(GlbOptions::default());
    let mut encoded = Vec::new();
    filter.encode(&glb, &mut encoded).unwrap();
    assert_eq!(&encoded[..4], b"GLBF");
    assert_eq!(encoded[4], 2, "new streams should emit GLBF v2");
    let mut decoded = Vec::new();
    filter.decode(&encoded, &mut decoded).unwrap();
    assert_eq!(decoded, glb, "default GLBF v2 must be 100% bit-exact");

    // 2. Method parser for :img=lossless and :img=raw
    let m_lossless: Method = "glb:img=lossless+zstd:3".parse().unwrap();
    let m_raw: Method = "glb:reorder:img=raw+zstd:3".parse().unwrap();
    let m_reorder: Method = "glb:reorder+zstd:3".parse().unwrap();

    // 3. ArcMax archive round-trips (BLAKE3 verified) for all three modes
    for (label, method, expect_exact_bytes) in [
        ("glb:img=lossless", m_lossless, true),
        ("glb:reorder", m_reorder, false),
        ("glb:reorder:img=raw", m_raw, false),
    ] {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = ArchiveWriter::new(&mut buf)
                .unwrap()
                .with_method(method);
            w.add_file("model.glb", &glb).unwrap();
            w.finish().unwrap();
        }
        buf.set_position(0);
        let mut r = ArchiveReader::open(&mut buf).unwrap();
        let out = r.extract("model.glb").unwrap();
        assert_eq!(out.len(), glb.len(), "{label}: length mismatch");
        if expect_exact_bytes {
            assert_eq!(out, glb, "{label}: expected bit-exact output");
        } else {
            assert_eq!(&out[..8], b"glTF\x02\x00\x00\x00");
        }
    }

    // 4. FreeArc archive round-trip with glb:reorder+zstd and glb:reorder:img=raw+zstd
    for comp in ["glb+zstd:3", "glb:reorder+zstd:3", "glb:reorder:img=raw+zstd:3"] {
        let mut buf = Cursor::new(Vec::new());
        {
            let opts = FreeArcOptions {
                compression: comp.to_string(),
                compression_level: 3,
                encryption: None,
                password: None,
            };
            let mut w = FreeArcWriter::new(&mut buf, opts).unwrap();
            w.add_file("asset.glb", &glb).unwrap();
            w.finish().unwrap();
        }
        buf.set_position(0);
        let r = FreeArcReader::new(&mut buf, None).unwrap();
        let mut out = Vec::new();
        r.extract_all_with_callback(|_p, is_dir, data| {
            if !is_dir {
                out = data;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(out.len(), glb.len(), "FreeArc {comp}: length mismatch");
        if comp == "glb+zstd:3" {
            assert_eq!(out, glb);
        }
    }
}

#[test]
fn arcmax_seekable_block_offsets_o1_and_legacy_fallback() {
    // Write a multi-block ArcMax archive (4 distinct blocks via small block threshold).
    let mut raw_arc = Cursor::new(Vec::new());
    {
        let mut w = ArchiveWriter::new(&mut raw_arc)
            .unwrap()
            .with_method("zstd:1".parse().unwrap())
            .try_with_block_threshold(1024)
            .unwrap();
        for i in 0..5u32 {
            let payload: Vec<u8> = (0..2048).map(|k| ((k + i as usize * 17) & 0xFF) as u8).collect();
            w.add_file(&format!("item_{i}.bin"), &payload).unwrap();
        }
        w.finish().unwrap();
    }
    let arc_bytes = raw_arc.into_inner();

    // Verify FLAG_BLOCK_OFFSETS bit (bit 2 = 0x04) is set in the ArcMax Footer.
    let loc_start = arc_bytes.len() - 16;
    assert_eq!(&arc_bytes[loc_start..loc_start + 4], b"AMXL");
    let footer_offset =
        u64::from_le_bytes(arc_bytes[loc_start + 4..loc_start + 12].try_into().unwrap()) as usize;
    let flags = arc_bytes[footer_offset + 1];
    assert_ne!(flags & 0b0000_0100, 0, "FLAG_BLOCK_OFFSETS must be set");

    // Open with O(1) block offset table and verify random extraction of last item.
    {
        let mut r = ArchiveReader::open(Cursor::new(arc_bytes.clone())).unwrap();
        assert_eq!(r.entries().len(), 5);
        let out4 = r.extract("item_4.bin").unwrap();
        let expected4: Vec<u8> = (0..2048).map(|k| ((k + 4 * 17) & 0xFF) as u8).collect();
        assert_eq!(out4, expected4);
    }

    // Simulate a legacy ArcMax archive without FLAG_BLOCK_OFFSETS (clear bit 2 in Footer;
    // reader falls back to sequential block header scan).
    let mut legacy_bytes = arc_bytes.clone();
    legacy_bytes[footer_offset + 1] = flags & !0b0000_0100;
    {
        let mut r = ArchiveReader::open(Cursor::new(legacy_bytes)).unwrap();
        assert_eq!(r.entries().len(), 5);
        let out0 = r.extract("item_0.bin").unwrap();
        let expected0: Vec<u8> = (0..2048).map(|k| (k & 0xFF) as u8).collect();
        assert_eq!(out0, expected0);
        let out4 = r.extract("item_4.bin").unwrap();
        let expected4: Vec<u8> = (0..2048).map(|k| ((k + 4 * 17) & 0xFF) as u8).collect();
        assert_eq!(out4, expected4);
    }
}

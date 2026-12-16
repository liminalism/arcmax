//! Zero-JSON GPU-ready binary game asset format (`AMXG` v1) and seekable
//! `AmxgPackage` container built on top of ArcMax `.arc` archives.
//!
//! Designed for direct consumption by a custom Rust game engine:
//! - **Zero JSON parsing on load**: fixed binary headers + meshlet arrays.
//! - **64K-vertex `u16` meshlets**: every sub-mesh uses 2-byte `u16` GPU indices.
//! - **12–14 B/vertex GPU buffers**: quantized `[u16; 3]` positions + octahedral
//!   `[i8; 2]` / `[i16; 2]` normals + `[u16; 2]` UVs ready for direct upload.
//! - **Cross-asset deduplicated textures**: stored as standalone entries
//!   (`textures/<blake3>.tex`) in PNG, JPEG, BC1 (4 bpp), or BC5 (8 bpp) format.
//! - **O(1) seekable random access**: opens in <1 ms via ArcMax's `FLAG_BLOCK_OFFSETS`
//!   table and loads individual meshes/textures in milliseconds without unpacking.

use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use arcmax::archive::{ArcMaxReader, ArchiveWriter};
use arcmax::codec::filters::glb::parse_glb::{parse_glb, AccType};
use arcmax::codec::filters::glb::wire::{
    build_parallelogram_plan, glb_err, pack_u32_planes, read_slice, read_u32_le, read_u8,
    read_varint, unpack_u32_planes, write_varint, zigzag_decode_i32, zigzag_encode_i32, COMP_F32,
    COMP_U16, COMP_U32,
};
use arcmax::error::{ArcError, Result};
use arcmax::Method;

use crate::glb_ship::{decode_indices_compact, encode_indices_compact};
use crate::quant::{
    dequantize_aabb_vec2, dequantize_aabb_vec3, oct_decode_normal, oct_encode_normal,
    quantize_aabb_vec2, quantize_aabb_vec3, recompute_vertex_normals, GlbShipNormalMode,
    GlbShipOptions,
};
use crate::tex::{cook_embedded_texture, decode_image_any, encode_bc1, encode_bc5_rg};
use crate::vcache::{optimize_vertex_cache_tipsify, split_into_u16_meshlets};

pub const AMXG_MAGIC: &[u8; 6] = b"AMXG\x01\x00";
pub const AMXT_MAGIC: &[u8; 6] = b"AMXT\x01\x00";

/// Encoded pixel/block format of a texture inside an [`AmxgPackage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmxgTextureFormat {
    Png = 0,
    Jpeg = 1,
    /// GPU-native BC1 / DXT1 RGB (8 bytes per 4×4 block = 4 bpp).
    Bc1 = 2,
    /// GPU-native BC5 / RGTC2 two-channel normal map (16 bytes per 4×4 block = 8 bpp).
    Bc5 = 3,
}

impl AmxgTextureFormat {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Png),
            1 => Ok(Self::Jpeg),
            2 => Ok(Self::Bc1),
            3 => Ok(Self::Bc5),
            _ => Err(ArcError::InvalidArchive("unknown AMXG texture format")),
        }
    }
}

/// Reference from an [`AmxgAsset`] to a deduplicated texture entry in the `.arc` package.
#[derive(Debug, Clone)]
pub struct AmxgTextureRef {
    pub index: u32,
    pub format: AmxgTextureFormat,
    pub width: u32,
    pub height: u32,
    pub blake3_hash: [u8; 32],
    /// Archive entry path inside the `.arc` package (e.g. `"textures/<hex>.amxt"`).
    pub archive_path: String,
}

/// Decoded standalone texture payload loaded from an [`AmxgPackage`].
#[derive(Debug, Clone)]
pub struct AmxgTexture {
    pub format: AmxgTextureFormat,
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// A GPU-ready quantized sub-mesh (`<= 65,535` vertices, `u16` indices).
#[derive(Debug, Clone)]
pub struct AmxgMeshlet {
    pub aabb_min: [f32; 3],
    pub aabb_span: [f32; 3],
    pub uv_min: [f32; 2],
    pub uv_span: [f32; 2],
    pub pos_bits: u8,
    pub uv_bits: u8,
    pub normal_mode: GlbShipNormalMode,
    /// Local `u16` triangle indices (2 bytes/index, GPU-ready).
    pub indices: Vec<u16>,
    /// Quantized `[u16; 3]` positions relative to `aabb_min`/`aabb_span` (6 bytes/vertex).
    pub positions_q: Vec<[u16; 3]>,
    /// Optional octahedral quantized normals (`[i16; 2]` holding 8/10/16-bit signed values).
    /// Empty when `normal_mode` is `RecomputeArea` / `RecomputeAngle` or mesh had no normals.
    pub normals_oct: Vec<[i16; 2]>,
    /// Optional quantized `[u16; 2]` UVs relative to `uv_min`/`uv_span` (4 bytes/vertex).
    pub uvs_q: Vec<[u16; 2]>,
}

impl AmxgMeshlet {
    /// Dequantize positions to `[f32; 3]` (or upload `positions_q` directly to a vertex shader).
    pub fn unpack_positions_f32(&self) -> Vec<[f32; 3]> {
        dequantize_aabb_vec3(self.aabb_min, self.aabb_span, self.pos_bits, &self.positions_q)
    }

    /// Unpack or recompute vertex normals to normalized `[f32; 3]`.
    pub fn unpack_normals_f32(&self) -> Vec<[f32; 3]> {
        match self.normal_mode {
            GlbShipNormalMode::Oct8 => self
                .normals_oct
                .iter()
                .map(|&q| oct_decode_normal(q, 8))
                .collect(),
            GlbShipNormalMode::Oct10 => self
                .normals_oct
                .iter()
                .map(|&q| oct_decode_normal(q, 10))
                .collect(),
            GlbShipNormalMode::Oct16 => self
                .normals_oct
                .iter()
                .map(|&q| oct_decode_normal(q, 16))
                .collect(),
            GlbShipNormalMode::RecomputeArea => {
                let pos = self.unpack_positions_f32();
                let idx_u32: Vec<u32> = self.indices.iter().map(|&v| v as u32).collect();
                recompute_vertex_normals(&pos, &idx_u32, false)
            }
            GlbShipNormalMode::RecomputeAngle => {
                let pos = self.unpack_positions_f32();
                let idx_u32: Vec<u32> = self.indices.iter().map(|&v| v as u32).collect();
                recompute_vertex_normals(&pos, &idx_u32, true)
            }
            GlbShipNormalMode::KeepExact => self
                .normals_oct
                .iter()
                .map(|&q| oct_decode_normal(q, 16))
                .collect(),
        }
    }

    /// Dequantize UVs to `[f32; 2]`.
    pub fn unpack_uvs_f32(&self) -> Vec<[f32; 2]> {
        dequantize_aabb_vec2(self.uv_min, self.uv_span, self.uv_bits, &self.uvs_q)
    }

    /// Total GPU VRAM footprint (bytes) of this meshlet's quantized VBO + `u16` IBO.
    pub fn gpu_vram_bytes(&self) -> usize {
        let idx_b = self.indices.len() * 2;
        let pos_b = self.positions_q.len() * 6;
        let nrm_b = match self.normal_mode {
            GlbShipNormalMode::Oct8 => self.normals_oct.len() * 2,
            GlbShipNormalMode::Oct10 | GlbShipNormalMode::Oct16 | GlbShipNormalMode::KeepExact => {
                self.normals_oct.len() * 4
            }
            GlbShipNormalMode::RecomputeArea | GlbShipNormalMode::RecomputeAngle => 0,
        };
        let uv_b = self.uvs_q.len() * 4;
        idx_b + pos_b + nrm_b + uv_b
    }
}

/// Complete zero-JSON cooked 3D asset ready for direct GPU upload.
#[derive(Debug, Clone)]
pub struct AmxgAsset {
    pub meshlets: Vec<AmxgMeshlet>,
    pub textures: Vec<AmxgTextureRef>,
}

impl AmxgAsset {
    /// Total GPU VRAM footprint across all meshlets in this asset.
    pub fn total_mesh_vram_bytes(&self) -> usize {
        self.meshlets.iter().map(AmxgMeshlet::gpu_vram_bytes).sum()
    }

    /// Serialize this cooked asset into its compact delta/parallelogram-predicted `AMXG` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_mesh_vram_bytes() / 2 + 128);
        out.extend_from_slice(AMXG_MAGIC);
        write_varint(&mut out, self.meshlets.len() as u64);
        write_varint(&mut out, self.textures.len() as u64);

        for t in &self.textures {
            write_varint(&mut out, t.index as u64);
            out.push(t.format as u8);
            write_varint(&mut out, t.width as u64);
            write_varint(&mut out, t.height as u64);
            out.extend_from_slice(&t.blake3_hash);
            let pb = t.archive_path.as_bytes();
            write_varint(&mut out, pb.len() as u64);
            out.extend_from_slice(pb);
        }

        for m in &self.meshlets {
            let nverts = m.positions_q.len();
            write_varint(&mut out, nverts as u64);
            write_varint(&mut out, m.indices.len() as u64);
            out.push(m.pos_bits);
            out.push(m.uv_bits);
            out.push(m.normal_mode.wire_id());
            let flags = (if !m.normals_oct.is_empty() { 1 } else { 0 })
                | (if !m.uvs_q.is_empty() { 2 } else { 0 });
            out.push(flags);

            for c in 0..3 {
                out.extend_from_slice(&m.aabb_min[c].to_le_bytes());
                out.extend_from_slice(&m.aabb_span[c].to_le_bytes());
            }
            for c in 0..2 {
                out.extend_from_slice(&m.uv_min[c].to_le_bytes());
                out.extend_from_slice(&m.uv_span[c].to_le_bytes());
            }

            let idxs_u32: Vec<u32> = m.indices.iter().map(|&v| v as u32).collect();
            let (codes, vdata) = encode_indices_compact(&idxs_u32);
            write_varint(&mut out, codes.len() as u64);
            out.extend_from_slice(&codes);
            write_varint(&mut out, vdata.len() as u64);
            out.extend_from_slice(&vdata);

            // Parallelogram-predicted quantized positions (2 byte planes per axis).
            let para = build_parallelogram_plan(&idxs_u32, nverts);
            let mut zz = Vec::with_capacity(nverts);
            for c in 0..3 {
                zz.clear();
                for i in 0..nverts {
                    let pred = if i < para.len()
                        && para[i].c != u32::MAX
                        && (para[i].a as usize) < i
                        && (para[i].b as usize) < i
                        && (para[i].c as usize) < i
                    {
                        m.positions_q[para[i].a as usize][c] as i32
                            + m.positions_q[para[i].b as usize][c] as i32
                            - m.positions_q[para[i].c as usize][c] as i32
                    } else if i < para.len()
                        && para[i].a != u32::MAX
                        && (para[i].a as usize) < i
                    {
                        m.positions_q[para[i].a as usize][c] as i32
                    } else if i > 0 {
                        m.positions_q[i - 1][c] as i32
                    } else {
                        0
                    };
                    let d = m.positions_q[i][c].wrapping_sub(pred as u16) as i16;
                    zz.push(zigzag_encode_i32(d as i32));
                }
                pack_u32_planes(&zz, 2, &mut out);
            }

            // Octahedral normals (delta-coded byte planes).
            if !m.normals_oct.is_empty() {
                let nb = if m.normal_mode == GlbShipNormalMode::Oct8 { 1 } else { 2 };
                for c in 0..2 {
                    zz.clear();
                    let mut prev = 0i16;
                    for n in &m.normals_oct {
                        let d: i32 = if nb == 1 {
                            (n[c] as i8).wrapping_sub(prev as i8) as i32
                        } else {
                            n[c].wrapping_sub(prev) as i32
                        };
                        zz.push(zigzag_encode_i32(d));
                        prev = n[c];
                    }
                    pack_u32_planes(&zz, nb, &mut out);
                }
            }

            // Parallelogram-predicted quantized UVs.
            if !m.uvs_q.is_empty() {
                for c in 0..2 {
                    zz.clear();
                    for i in 0..nverts {
                        let pred = if i < para.len()
                            && para[i].c != u32::MAX
                            && (para[i].a as usize) < i
                            && (para[i].b as usize) < i
                            && (para[i].c as usize) < i
                        {
                            m.uvs_q[para[i].a as usize][c] as i32
                                + m.uvs_q[para[i].b as usize][c] as i32
                                - m.uvs_q[para[i].c as usize][c] as i32
                        } else if i < para.len()
                            && para[i].a != u32::MAX
                            && (para[i].a as usize) < i
                        {
                            m.uvs_q[para[i].a as usize][c] as i32
                        } else if i > 0 {
                            m.uvs_q[i - 1][c] as i32
                        } else {
                            0
                        };
                        let d = m.uvs_q[i][c].wrapping_sub(pred as u16) as i16;
                        zz.push(zigzag_encode_i32(d as i32));
                    }
                    pack_u32_planes(&zz, 2, &mut out);
                }
            }
        }

        out
    }

    /// Deserialize an [`AmxgAsset`] directly from memory with zero JSON parsing.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let magic = read_slice(input, &mut pos, 6)?;
        if magic != AMXG_MAGIC {
            return Err(glb_err("bad AMXG magic"));
        }
        let n_meshlets = read_varint(input, &mut pos)? as usize;
        let n_tex = read_varint(input, &mut pos)? as usize;

        let mut textures = Vec::with_capacity(n_tex);
        for _ in 0..n_tex {
            let index = read_varint(input, &mut pos)? as u32;
            let format = AmxgTextureFormat::from_u8(read_u8(input, &mut pos)?)?;
            let width = read_varint(input, &mut pos)? as u32;
            let height = read_varint(input, &mut pos)? as u32;
            let hash_slice = read_slice(input, &mut pos, 32)?;
            let mut blake3_hash = [0u8; 32];
            blake3_hash.copy_from_slice(hash_slice);
            let plen = read_varint(input, &mut pos)? as usize;
            let pbytes = read_slice(input, &mut pos, plen)?;
            let archive_path = String::from_utf8(pbytes.to_vec())
                .map_err(|_| ArcError::InvalidArchive("non-UTF-8 AMXG texture path"))?;
            textures.push(AmxgTextureRef {
                index,
                format,
                width,
                height,
                blake3_hash,
                archive_path,
            });
        }

        let mut meshlets = Vec::with_capacity(n_meshlets);
        for _ in 0..n_meshlets {
            let nverts = read_varint(input, &mut pos)? as usize;
            let nidxs = read_varint(input, &mut pos)? as usize;
            let pos_bits = read_u8(input, &mut pos)?;
            let uv_bits = read_u8(input, &mut pos)?;
            let normal_mode = GlbShipNormalMode::from_wire_id(read_u8(input, &mut pos)?)?;
            let flags = read_u8(input, &mut pos)?;
            let has_nrm = (flags & 1) != 0;
            let has_uv = (flags & 2) != 0;

            let mut aabb_min = [0.0f32; 3];
            let mut aabb_span = [1.0f32; 3];
            for c in 0..3 {
                aabb_min[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
                aabb_span[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
            }
            let mut uv_min = [0.0f32; 2];
            let mut uv_span = [1.0f32; 2];
            for c in 0..2 {
                uv_min[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
                uv_span[c] = f32::from_bits(read_u32_le(input, &mut pos)?);
            }

            let clen = read_varint(input, &mut pos)? as usize;
            let codes = read_slice(input, &mut pos, clen)?;
            let vlen = read_varint(input, &mut pos)? as usize;
            let vdata = read_slice(input, &mut pos, vlen)?;
            let idxs_u32 = decode_indices_compact(codes, vdata, nidxs, nverts)?;
            let indices: Vec<u16> = idxs_u32.iter().map(|&v| v as u16).collect();

            let para = build_parallelogram_plan(&idxs_u32, nverts);
            let mut positions_q = vec![[0u16; 3]; nverts];
            let mut zz = Vec::with_capacity(nverts);
            for c in 0..3 {
                unpack_u32_planes(input, &mut pos, nverts, 2, &mut zz)?;
                for i in 0..nverts {
                    let pred = if i < para.len()
                        && para[i].c != u32::MAX
                        && (para[i].a as usize) < i
                        && (para[i].b as usize) < i
                        && (para[i].c as usize) < i
                    {
                        positions_q[para[i].a as usize][c] as i32
                            + positions_q[para[i].b as usize][c] as i32
                            - positions_q[para[i].c as usize][c] as i32
                    } else if i < para.len()
                        && para[i].a != u32::MAX
                        && (para[i].a as usize) < i
                    {
                        positions_q[para[i].a as usize][c] as i32
                    } else if i > 0 {
                        positions_q[i - 1][c] as i32
                    } else {
                        0
                    };
                    positions_q[i][c] =
                        (pred as u16).wrapping_add(zigzag_decode_i32(zz[i]) as i16 as u16);
                }
            }

            let mut normals_oct = Vec::new();
            if has_nrm {
                normals_oct.resize(nverts, [0i16; 2]);
                let nb = if normal_mode == GlbShipNormalMode::Oct8 { 1 } else { 2 };
                for c in 0..2 {
                    unpack_u32_planes(input, &mut pos, nverts, nb, &mut zz)?;
                    let mut prev = 0i16;
                    for i in 0..nverts {
                        let v: i16 = if nb == 1 {
                            (prev as i8).wrapping_add(zigzag_decode_i32(zz[i]) as i8) as i16
                        } else {
                            prev.wrapping_add(zigzag_decode_i32(zz[i]) as i16)
                        };
                        normals_oct[i][c] = v;
                        prev = v;
                    }
                }
            }

            let mut uvs_q = Vec::new();
            if has_uv {
                uvs_q.resize(nverts, [0u16; 2]);
                for c in 0..2 {
                    unpack_u32_planes(input, &mut pos, nverts, 2, &mut zz)?;
                    for i in 0..nverts {
                        let pred = if i < para.len()
                            && para[i].c != u32::MAX
                            && (para[i].a as usize) < i
                            && (para[i].b as usize) < i
                            && (para[i].c as usize) < i
                        {
                            uvs_q[para[i].a as usize][c] as i32
                                + uvs_q[para[i].b as usize][c] as i32
                                - uvs_q[para[i].c as usize][c] as i32
                        } else if i < para.len()
                            && para[i].a != u32::MAX
                            && (para[i].a as usize) < i
                        {
                            uvs_q[para[i].a as usize][c] as i32
                        } else if i > 0 {
                            uvs_q[i - 1][c] as i32
                        } else {
                            0
                        };
                        uvs_q[i][c] =
                            (pred as u16).wrapping_add(zigzag_decode_i32(zz[i]) as i16 as u16);
                    }
                }
            }

            meshlets.push(AmxgMeshlet {
                aabb_min,
                aabb_span,
                uv_min,
                uv_span,
                pos_bits,
                uv_bits,
                normal_mode,
                indices,
                positions_q,
                normals_oct,
                uvs_q,
            });
        }

        Ok(Self { meshlets, textures })
    }
}

/// Extracted deduplicatable texture ready to be stored inside an [`AmxgPackage`].
#[derive(Debug, Clone)]
pub struct ExtractedAmxgTexture {
    pub tex_ref: AmxgTextureRef,
    pub serialized_amxt: Vec<u8>,
}

fn serialize_amxt(fmt: AmxgTextureFormat, width: u32, height: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 24);
    out.extend_from_slice(AMXT_MAGIC);
    out.push(fmt as u8);
    write_varint(&mut out, width as u64);
    write_varint(&mut out, height as u64);
    write_varint(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out
}

pub fn deserialize_amxt(bytes: &[u8]) -> Result<AmxgTexture> {
    let mut pos = 0usize;
    let magic = read_slice(bytes, &mut pos, 6)?;
    if magic != AMXT_MAGIC {
        return Err(glb_err("bad AMXT texture magic"));
    }
    let format = AmxgTextureFormat::from_u8(read_u8(bytes, &mut pos)?)?;
    let width = read_varint(bytes, &mut pos)? as u32;
    let height = read_varint(bytes, &mut pos)? as u32;
    let dlen = read_varint(bytes, &mut pos)? as usize;
    let data = read_slice(bytes, &mut pos, dlen)?.to_vec();
    Ok(AmxgTexture {
        format,
        width,
        height,
        data,
    })
}

/// Cook a raw `.glb` file into a zero-JSON GPU-ready [`AmxgAsset`] + standalone textures.
pub fn cook_glb_to_amxg(
    raw_glb: &[u8],
    opts: GlbShipOptions,
) -> Result<(AmxgAsset, Vec<ExtractedAmxgTexture>)> {
    opts.validate()?;
    let glb = parse_glb(raw_glb)
        .ok_or_else(|| ArcError::InvalidArchive("input is not a valid GLB 2.0 file"))?;
    let bin = glb
        .bin_bytes
        .ok_or_else(|| ArcError::InvalidArchive("GLB has no BIN chunk"))?;

    let mut meshlets = Vec::new();
    for mesh in &glb.meta.meshes {
        for prim in &mesh.primitives {
            if prim.mode != 4 {
                continue;
            }
            let Some(idx_ai) = prim.indices else { continue };
            let Some(idx_acc) = glb.meta.accessors.get(idx_ai) else { continue };
            let idx_is_u32 = match idx_acc.component_type {
                COMP_U32 => true,
                COMP_U16 => false,
                _ => continue,
            };
            let Some(ibvi) = idx_acc.buffer_view else { continue };
            let Some(ibv) = glb.meta.buffer_views.get(ibvi) else { continue };
            let idx_off = ibv.byte_offset + idx_acc.byte_offset;
            let idx_eb = if idx_is_u32 { 4 } else { 2 };
            if idx_off + idx_acc.count * idx_eb > bin.len() {
                continue;
            }
            let mut indices = Vec::with_capacity(idx_acc.count);
            for k in 0..idx_acc.count {
                let o = idx_off + k * idx_eb;
                let v = if idx_is_u32 {
                    u32::from_le_bytes(bin[o..o + 4].try_into().unwrap())
                } else {
                    u16::from_le_bytes(bin[o..o + 2].try_into().unwrap()) as u32
                };
                indices.push(v);
            }

            let Some(&(_, pos_ai)) = prim.attributes.iter().find(|(k, _)| k == "POSITION") else {
                continue;
            };
            let Some(pos_acc) = glb.meta.accessors.get(pos_ai) else { continue };
            if pos_acc.component_type != COMP_F32 || pos_acc.acc_type != Some(AccType::Vec3) {
                continue;
            }
            let Some(pbvi) = pos_acc.buffer_view else { continue };
            let Some(pbv) = glb.meta.buffer_views.get(pbvi) else { continue };
            let nverts = pos_acc.count;
            let pos_off = pbv.byte_offset + pos_acc.byte_offset;
            if pos_off + nverts * 12 > bin.len() {
                continue;
            }
            let mut pos_all = Vec::with_capacity(nverts);
            for i in 0..nverts {
                let o = pos_off + i * 12;
                pos_all.push([
                    f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                    f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                    f32::from_le_bytes(bin[o + 8..o + 12].try_into().unwrap()),
                ]);
            }

            let nrm_all: Option<Vec<[f32; 3]>> = prim
                .attributes
                .iter()
                .find(|(k, _)| k == "NORMAL")
                .and_then(|(_, ai)| glb.meta.accessors.get(*ai))
                .and_then(|acc| {
                    if acc.component_type != COMP_F32 || acc.acc_type != Some(AccType::Vec3) || acc.count != nverts {
                        return None;
                    }
                    let bv = glb.meta.buffer_views.get(acc.buffer_view?)?;
                    let off = bv.byte_offset + acc.byte_offset;
                    if off + nverts * 12 > bin.len() {
                        return None;
                    }
                    let mut v = Vec::with_capacity(nverts);
                    for i in 0..nverts {
                        let o = off + i * 12;
                        v.push([
                            f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 8..o + 12].try_into().unwrap()),
                        ]);
                    }
                    Some(v)
                });

            let uv_all: Option<Vec<[f32; 2]>> = prim
                .attributes
                .iter()
                .find(|(k, _)| k == "TEXCOORD_0")
                .and_then(|(_, ai)| glb.meta.accessors.get(*ai))
                .and_then(|acc| {
                    if acc.component_type != COMP_F32 || acc.acc_type != Some(AccType::Vec2) || acc.count != nverts {
                        return None;
                    }
                    let bv = glb.meta.buffer_views.get(acc.buffer_view?)?;
                    let off = bv.byte_offset + acc.byte_offset;
                    if off + nverts * 8 > bin.len() {
                        return None;
                    }
                    let mut v = Vec::with_capacity(nverts);
                    for i in 0..nverts {
                        let o = off + i * 8;
                        v.push([
                            f32::from_le_bytes(bin[o..o + 4].try_into().unwrap()),
                            f32::from_le_bytes(bin[o + 4..o + 8].try_into().unwrap()),
                        ]);
                    }
                    Some(v)
                });

            let opt_idxs = if opts.optimize_vertex_cache {
                optimize_vertex_cache_tipsify(&indices, nverts, 32)
            } else {
                indices
            };

            // Split into <= 65,535-vertex GPU meshlets with u16 indices.
            let splits = split_into_u16_meshlets(&opt_idxs, u16::MAX as usize);
            for sp in splits {
                let m_pos: Vec<[f32; 3]> = sp
                    .local_to_global
                    .iter()
                    .map(|&g| pos_all[g as usize])
                    .collect();
                let (aabb_min, aabb_span, positions_q) = quantize_aabb_vec3(&m_pos, opts.pos_bits);

                let normals_oct = match (&nrm_all, opts.normal_mode) {
                    (Some(nrms), GlbShipNormalMode::Oct8) => sp
                        .local_to_global
                        .iter()
                        .map(|&g| oct_encode_normal(nrms[g as usize], 8))
                        .collect(),
                    (Some(nrms), GlbShipNormalMode::Oct10) => sp
                        .local_to_global
                        .iter()
                        .map(|&g| oct_encode_normal(nrms[g as usize], 10))
                        .collect(),
                    (Some(nrms), GlbShipNormalMode::Oct16 | GlbShipNormalMode::KeepExact) => sp
                        .local_to_global
                        .iter()
                        .map(|&g| oct_encode_normal(nrms[g as usize], 16))
                        .collect(),
                    _ => Vec::new(),
                };

                let (uv_min, uv_span, uvs_q) = if let Some(ref uvs) = uv_all {
                    let m_uv: Vec<[f32; 2]> = sp
                        .local_to_global
                        .iter()
                        .map(|&g| uvs[g as usize])
                        .collect();
                    quantize_aabb_vec2(&m_uv, opts.uv_bits)
                } else {
                    ([0.0; 2], [1.0; 2], Vec::new())
                };

                meshlets.push(AmxgMeshlet {
                    aabb_min,
                    aabb_span,
                    uv_min,
                    uv_span,
                    pos_bits: opts.pos_bits,
                    uv_bits: opts.uv_bits,
                    normal_mode: opts.normal_mode,
                    indices: sp.indices,
                    positions_q,
                    normals_oct,
                    uvs_q,
                });
            }
        }
    }

    // Extract & optionally cook/BCn-encode textures as deduplicatable standalone entries.
    let mut tex_refs = Vec::new();
    let mut extracted_tex = Vec::new();
    for (ti, im) in glb.meta.images.iter().enumerate() {
        let Some(bvi) = im.buffer_view else { continue };
        let Some(bv) = glb.meta.buffer_views.get(bvi) else { continue };
        let end = bv.byte_offset.saturating_add(bv.byte_length);
        if bv.buffer != 0 || bv.byte_length == 0 || end > bin.len() {
            continue;
        }
        let raw_img = &bin[bv.byte_offset..end];
        let is_png = raw_img.starts_with(b"\x89PNG\r\n\x1a\n");

        let (fmt, width, height, payload_bytes) = if opts.encode_bcn_textures {
            if let Some(mut raster) = decode_image_any(raw_img) {
                if let Some(md) = opts.max_texture_dim {
                    if raster.width > md || raster.height > md {
                        let (p, nw, nh) =
                            crate::tex::downscale_pixels(&raster.pixels, raster.width, raster.height, raster.bpp, md);
                        raster.pixels = p;
                        raster.width = nw;
                        raster.height = nh;
                    }
                }
                if is_png {
                    // Normal / data map -> BC5 (8 bpp, 2-channel)
                    let bc5 = encode_bc5_rg(&raster.pixels, raster.width, raster.height, raster.bpp);
                    (AmxgTextureFormat::Bc5, raster.width, raster.height, bc5)
                } else {
                    // Albedo / color map -> BC1 (4 bpp)
                    let bc1 = encode_bc1(&raster.pixels, raster.width, raster.height, raster.bpp);
                    (AmxgTextureFormat::Bc1, raster.width, raster.height, bc1)
                }
            } else {
                let fmt = if is_png {
                    AmxgTextureFormat::Png
                } else {
                    AmxgTextureFormat::Jpeg
                };
                (fmt, 0, 0, raw_img.to_vec())
            }
        } else {
            let cooked = if opts.max_texture_dim.is_some() || opts.texture_quality.is_some() {
                cook_embedded_texture(raw_img, opts.max_texture_dim, opts.texture_quality, is_png)
            } else {
                None
            };
            let (bytes, fmt) = match cooked {
                Some((b, "image/png")) => (b, AmxgTextureFormat::Png),
                Some((b, _)) => (b, AmxgTextureFormat::Jpeg),
                None => (
                    raw_img.to_vec(),
                    if is_png {
                        AmxgTextureFormat::Png
                    } else {
                        AmxgTextureFormat::Jpeg
                    },
                ),
            };
            let (w, h) = decode_image_any(&bytes)
                .map(|r| (r.width, r.height))
                .unwrap_or((0, 0));
            (fmt, w, h, bytes)
        };

        let amxt = serialize_amxt(fmt, width, height, &payload_bytes);
        let hash = *blake3::hash(&amxt).as_bytes();
        let hex: String = hash[..12].iter().map(|b| format!("{b:02x}")).collect();
        let archive_path = format!("textures/{hex}.amxt");
        let tref = AmxgTextureRef {
            index: ti as u32,
            format: fmt,
            width,
            height,
            blake3_hash: hash,
            archive_path,
        };
        tex_refs.push(tref.clone());
        extracted_tex.push(ExtractedAmxgTexture {
            tex_ref: tref,
            serialized_amxt: amxt,
        });
    }

    Ok((
        AmxgAsset {
            meshlets,
            textures: tex_refs,
        },
        extracted_tex,
    ))
}

/// Options for building a seekable [`AmxgPackage`] `.arc` game archive.
#[derive(Debug, Clone)]
pub struct PackageBuildOptions {
    pub ship: GlbShipOptions,
    /// Compression method for mesh & texture blocks (e.g. `zstd:19`, `lzma2:9:d64m`).
    pub method: Method,
    /// Solid block size threshold (smaller blocks like `1 MiB` give faster random streaming).
    pub block_size: usize,
    /// Parallel worker threads (`0` = auto).
    pub threads: usize,
    /// Enable cross-asset BLAKE3 deduplication.
    pub dedup: bool,
}

impl Default for PackageBuildOptions {
    fn default() -> Self {
        Self {
            ship: GlbShipOptions::default(),
            method: "zstd:19".parse().unwrap_or(Method::Store),
            block_size: 2 * 1024 * 1024,
            threads: 0,
            dedup: true,
        }
    }
}

/// Statistics returned after building an [`AmxgPackage`].
#[derive(Debug, Clone)]
pub struct PackageBuildReport {
    pub mesh_count: usize,
    pub unique_texture_count: usize,
    pub raw_input_bytes: u64,
    pub package_bytes: u64,
    pub total_gpu_vram_bytes: u64,
}

/// O(1) seekable game-asset package backed by an ArcMax `.arc` file.
pub struct AmxgPackage {
    reader: ArcMaxReader<BufReader<File>>,
}

impl AmxgPackage {
    /// Cook one or more `.glb` files/directories into a seekable, deduplicated
    /// ArcMax `.arc` game package.
    pub fn build(
        out_arc: &Path,
        inputs: &[PathBuf],
        opts: PackageBuildOptions,
    ) -> Result<PackageBuildReport> {
        let mut glb_files: Vec<(PathBuf, String)> = Vec::new();
        for inp in inputs {
            if inp.is_file() {
                let stem = inp
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("mesh");
                glb_files.push((inp.clone(), format!("meshes/{stem}.amxg")));
            } else {
                let base = inp.file_name().and_then(|s| s.to_str()).unwrap_or("assets");
                for entry in walkdir::WalkDir::new(inp).sort_by_file_name() {
                    let entry = entry.map_err(|e| ArcError::Archive(e.to_string()))?;
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let is_glb = entry
                        .path()
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("glb"));
                    if !is_glb {
                        continue;
                    }
                    let rel = entry.path().strip_prefix(inp).unwrap();
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    let stem_path = rel_s.strip_suffix(".glb").unwrap_or(&rel_s);
                    glb_files.push((
                        entry.path().to_path_buf(),
                        format!("meshes/{base}/{stem_path}.amxg"),
                    ));
                }
            }
        }

        if let Some(parent) = out_arc.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = File::create(out_arc)?;
        let mut writer = ArchiveWriter::new(file)?
            .with_method(opts.method)
            .try_with_block_threshold(opts.block_size)?
            .with_threads(opts.threads);
        if opts.dedup {
            writer = writer.with_dedup();
        }

        let mut seen_tex: HashSet<String> = HashSet::new();
        let mut raw_input_bytes = 0u64;
        let mut total_gpu_vram_bytes = 0u64;

        for (disk_path, mesh_arc_path) in &glb_files {
            let raw = std::fs::read(disk_path)?;
            raw_input_bytes += raw.len() as u64;
            let (asset, textures) = cook_glb_to_amxg(&raw, opts.ship)?;
            total_gpu_vram_bytes += asset.total_mesh_vram_bytes() as u64;
            let asset_bytes = asset.to_bytes();
            writer.add_file(mesh_arc_path, &asset_bytes)?;

            for tex in textures {
                if seen_tex.insert(tex.tex_ref.archive_path.clone()) {
                    writer.add_file(&tex.tex_ref.archive_path, &tex.serialized_amxt)?;
                }
            }
        }

        writer.finish()?;
        let package_bytes = std::fs::metadata(out_arc)?.len();

        Ok(PackageBuildReport {
            mesh_count: glb_files.len(),
            unique_texture_count: seen_tex.len(),
            raw_input_bytes,
            package_bytes,
            total_gpu_vram_bytes,
        })
    }

    /// Open a cooked `AMXG` `.arc` package in O(1) time (via `FLAG_BLOCK_OFFSETS`).
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let reader = ArcMaxReader::open(BufReader::new(file))?;
        Ok(Self { reader })
    }

    /// List all cooked `.amxg` mesh entry paths in this package.
    pub fn list_meshes(&self) -> Vec<&str> {
        self.reader
            .entries()
            .iter()
            .filter(|e| e.path.ends_with(".amxg"))
            .map(|e| e.path.as_str())
            .collect()
    }

    /// List all deduplicated `.amxt` texture entry paths in this package.
    pub fn list_textures(&self) -> Vec<&str> {
        self.reader
            .entries()
            .iter()
            .filter(|e| e.path.ends_with(".amxt"))
            .map(|e| e.path.as_str())
            .collect()
    }

    /// Load and decode a single cooked mesh by entry path (decompresses only its block).
    pub fn load_mesh(&mut self, path: &str) -> Result<AmxgAsset> {
        let bytes = self.reader.extract(path)?;
        AmxgAsset::from_bytes(&bytes)
    }

    /// Load a single standalone texture by [`AmxgTextureRef`] (or path).
    pub fn load_texture(&mut self, tex_ref: &AmxgTextureRef) -> Result<AmxgTexture> {
        let bytes = self.reader.extract(&tex_ref.archive_path)?;
        deserialize_amxt(&bytes)
    }
}

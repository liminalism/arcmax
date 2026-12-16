//! Geometry quantization (AABB 10–16-bit positions & UVs, Cigolle/Meyer
//! octahedral normals, area/angle face-normal recomputation) and geometric
//! error measurement.

use arcmax::error::{ArcError, Result};

/// High-level fidelity presets for game-ship cooking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlbShipPreset {
    /// 16-bit POS, 10-bit octahedral NORMAL, 14-bit UV, pixel-lossless textures.
    High,
    /// 14-bit POS, 8-bit octahedral NORMAL, 12-bit UV, pixel-lossless textures.
    Balanced,
    /// 12-bit POS, 8-bit octahedral NORMAL, 12-bit UV, 2048px max texture cap.
    Compact,
}

impl GlbShipPreset {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" | "ultra" => Ok(Self::High),
            "balanced" | "normal" | "default" => Ok(Self::Balanced),
            "compact" | "small" | "ship" => Ok(Self::Compact),
            other => Err(ArcError::InvalidMethod(format!(
                "unknown game-ship preset '{other}' (expected high|balanced|compact)"
            ))),
        }
    }

    pub fn options(self) -> GlbShipOptions {
        match self {
            Self::High => GlbShipOptions {
                pos_bits: 16,
                uv_bits: 14,
                normal_mode: GlbShipNormalMode::Oct10,
                optimize_vertex_cache: true,
                emit_khr_quantization: false,
                max_texture_dim: None,
                texture_quality: None,
                encode_bcn_textures: false,
            },
            Self::Balanced => GlbShipOptions {
                pos_bits: 14,
                uv_bits: 12,
                normal_mode: GlbShipNormalMode::Oct8,
                optimize_vertex_cache: true,
                emit_khr_quantization: false,
                max_texture_dim: None,
                texture_quality: None,
                encode_bcn_textures: false,
            },
            Self::Compact => GlbShipOptions {
                pos_bits: 12,
                uv_bits: 12,
                normal_mode: GlbShipNormalMode::Oct8,
                optimize_vertex_cache: true,
                emit_khr_quantization: false,
                max_texture_dim: Some(2048),
                texture_quality: Some(85),
                encode_bcn_textures: false,
            },
        }
    }
}

/// Normal encoding strategy in game-ship mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlbShipNormalMode {
    /// 16-bit per-axis octahedral projection (4 bytes/vertex, <0.01° error).
    Oct16,
    /// 10-bit per-axis octahedral projection (~0.15° max error, 2–3 bytes/vertex).
    Oct10,
    /// 8-bit per-axis octahedral projection (2 bytes/vertex, ~0.7° max error).
    Oct8,
    /// Omit normals completely (0 bytes!) and reconstruct area-weighted smooth normals on load.
    RecomputeArea,
    /// Omit normals completely (0 bytes!) and reconstruct angle-weighted smooth normals on load.
    RecomputeAngle,
    /// Preserve full f32 normals unmodified.
    KeepExact,
}

impl GlbShipNormalMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "oct16" | "16" => Ok(Self::Oct16),
            "oct10" | "10" => Ok(Self::Oct10),
            "oct8" | "8" => Ok(Self::Oct8),
            "recompute" | "area" | "recompute-area" => Ok(Self::RecomputeArea),
            "angle" | "recompute-angle" => Ok(Self::RecomputeAngle),
            "exact" | "keep" => Ok(Self::KeepExact),
            other => Err(ArcError::InvalidMethod(format!(
                "unknown normal mode '{other}' (expected oct16|oct10|oct8|recompute|angle|exact)"
            ))),
        }
    }

    pub fn wire_id(self) -> u8 {
        match self {
            Self::Oct16 => 0,
            Self::Oct10 => 1,
            Self::Oct8 => 2,
            Self::RecomputeArea => 3,
            Self::RecomputeAngle => 4,
            Self::KeepExact => 5,
        }
    }

    pub fn from_wire_id(id: u8) -> Result<Self> {
        match id {
            0 => Ok(Self::Oct16),
            1 => Ok(Self::Oct10),
            2 => Ok(Self::Oct8),
            3 => Ok(Self::RecomputeArea),
            4 => Ok(Self::RecomputeAngle),
            5 => Ok(Self::KeepExact),
            _ => Err(ArcError::InvalidArchive("unknown AMXG normal mode")),
        }
    }
}

/// Configuration for lossy game-ship `.glb` / `AMXG` cooking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlbShipOptions {
    /// Position quantization bit depth (`10..=16`). Default: `14`.
    pub pos_bits: u8,
    /// UV quantization bit depth (`10..=16`). Default: `12`.
    pub uv_bits: u8,
    /// Normal encoding strategy. Default: `Oct8`.
    pub normal_mode: GlbShipNormalMode,
    /// Run Tipsify GPU vertex-cache optimization before canonical vertex ordering.
    pub optimize_vertex_cache: bool,
    /// When producing `.glb` files: `false` emits clean-grid `f32` (universal glTF 2.0),
    /// `true` emits `KHR_mesh_quantization` `u16`/`i16`/`i8` buffers + node transform.
    pub emit_khr_quantization: bool,
    /// Optional maximum texture width/height (e.g. `Some(2048)` downscales 4K -> 2K).
    pub max_texture_dim: Option<u32>,
    /// Optional lossy JPEG re-encoding quality (`50..=98`). `None` keeps pixel-lossless textures.
    pub texture_quality: Option<u8>,
    /// When cooking `AMXG` packages: encode embedded textures to GPU-native BC1 (albedo) / BC5 (normals).
    pub encode_bcn_textures: bool,
}

impl Default for GlbShipOptions {
    fn default() -> Self {
        GlbShipPreset::Balanced.options()
    }
}

impl GlbShipOptions {
    pub fn validate(&self) -> Result<()> {
        if !(10..=16).contains(&self.pos_bits) {
            return Err(ArcError::InvalidMethod(format!(
                "pos_bits must be 10..=16, got {}",
                self.pos_bits
            )));
        }
        if !(10..=16).contains(&self.uv_bits) {
            return Err(ArcError::InvalidMethod(format!(
                "uv_bits must be 10..=16, got {}",
                self.uv_bits
            )));
        }
        if let Some(dim) = self.max_texture_dim {
            if dim < 64 {
                return Err(ArcError::InvalidMethod(format!(
                    "max_texture_dim must be >= 64, got {dim}"
                )));
            }
        }
        if let Some(q) = self.texture_quality {
            if !(50..=98).contains(&q) {
                return Err(ArcError::InvalidMethod(format!(
                    "texture_quality must be 50..=98, got {q}"
                )));
            }
        }
        Ok(())
    }
}

/// Quantize `VEC3` positions relative to their axis-aligned bounding box into `bits`-bit unsigned ints.
pub fn quantize_aabb_vec3(positions: &[[f32; 3]], bits: u8) -> ([f32; 3], [f32; 3], Vec<[u16; 3]>) {
    if positions.is_empty() {
        return ([0.0; 3], [1.0; 3], Vec::new());
    }
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for p in positions {
        for c in 0..3 {
            if p[c].is_finite() {
                min[c] = min[c].min(p[c]);
                max[c] = max[c].max(p[c]);
            }
        }
    }
    for c in 0..3 {
        if !min[c].is_finite() {
            min[c] = 0.0;
            max[c] = 1.0;
        }
    }
    let span = [
        (max[0] - min[0]).max(1e-12),
        (max[1] - min[1]).max(1e-12),
        (max[2] - min[2]).max(1e-12),
    ];
    let max_q = ((1u32 << bits) - 1) as f32;
    let mut out = Vec::with_capacity(positions.len());
    for p in positions {
        let mut q = [0u16; 3];
        for c in 0..3 {
            let norm = ((p[c] - min[c]) / span[c]).clamp(0.0, 1.0);
            q[c] = (norm * max_q).round() as u16;
        }
        out.push(q);
    }
    (min, span, out)
}

/// Deterministically dequantize AABB-quantized `VEC3` positions back to `f32`.
pub fn dequantize_aabb_vec3(min: [f32; 3], span: [f32; 3], bits: u8, q: &[[u16; 3]]) -> Vec<[f32; 3]> {
    let inv = 1.0f32 / (((1u32 << bits) - 1) as f32);
    q.iter()
        .map(|v| {
            [
                min[0] + (v[0] as f32 * inv) * span[0],
                min[1] + (v[1] as f32 * inv) * span[1],
                min[2] + (v[2] as f32 * inv) * span[2],
            ]
        })
        .collect()
}

/// Quantize `VEC2` UVs relative to their 2D bounding box into `bits`-bit unsigned ints.
pub fn quantize_aabb_vec2(uvs: &[[f32; 2]], bits: u8) -> ([f32; 2], [f32; 2], Vec<[u16; 2]>) {
    if uvs.is_empty() {
        return ([0.0; 2], [1.0; 2], Vec::new());
    }
    let mut min = [f32::INFINITY; 2];
    let mut max = [f32::NEG_INFINITY; 2];
    for p in uvs {
        for c in 0..2 {
            if p[c].is_finite() {
                min[c] = min[c].min(p[c]);
                max[c] = max[c].max(p[c]);
            }
        }
    }
    for c in 0..2 {
        if !min[c].is_finite() {
            min[c] = 0.0;
            max[c] = 1.0;
        }
    }
    let span = [
        (max[0] - min[0]).max(1e-12),
        (max[1] - min[1]).max(1e-12),
    ];
    let max_q = ((1u32 << bits) - 1) as f32;
    let mut out = Vec::with_capacity(uvs.len());
    for p in uvs {
        let mut q = [0u16; 2];
        for c in 0..2 {
            let norm = ((p[c] - min[c]) / span[c]).clamp(0.0, 1.0);
            q[c] = (norm * max_q).round() as u16;
        }
        out.push(q);
    }
    (min, span, out)
}

/// Deterministically dequantize AABB-quantized `VEC2` UVs back to `f32`.
pub fn dequantize_aabb_vec2(min: [f32; 2], span: [f32; 2], bits: u8, q: &[[u16; 2]]) -> Vec<[f32; 2]> {
    let inv = 1.0f32 / (((1u32 << bits) - 1) as f32);
    q.iter()
        .map(|v| {
            [
                min[0] + (v[0] as f32 * inv) * span[0],
                min[1] + (v[1] as f32 * inv) * span[1],
            ]
        })
        .collect()
}

/// Encode a unit 3D normal into signed octahedral `[-scale..=scale]^2` coordinates
/// (`bits` in `8..=16`, where `scale = (1 << (bits - 1)) - 1`).
#[inline]
pub fn oct_encode_normal(n: [f32; 3], bits: u8) -> [i16; 2] {
    let l1 = n[0].abs() + n[1].abs() + n[2].abs();
    let (mut ox, mut oy, oz) = if l1 > 1e-12 {
        (n[0] / l1, n[1] / l1, n[2] / l1)
    } else {
        (0.0, 0.0, 1.0)
    };
    if oz < 0.0 {
        let sx = if ox >= 0.0 { 1.0 } else { -1.0 };
        let sy = if oy >= 0.0 { 1.0 } else { -1.0 };
        let nx = (1.0 - oy.abs()) * sx;
        let ny = (1.0 - ox.abs()) * sy;
        ox = nx;
        oy = ny;
    }
    let scale = ((1i32 << (bits - 1)) - 1) as f32;
    let qx = (ox * scale).round().clamp(-scale, scale) as i16;
    let qy = (oy * scale).round().clamp(-scale, scale) as i16;
    [qx, qy]
}

/// Decode signed octahedral coordinates back to a normalized 3D vector.
#[inline]
pub fn oct_decode_normal(q: [i16; 2], bits: u8) -> [f32; 3] {
    let inv = 1.0f32 / (((1i32 << (bits - 1)) - 1) as f32);
    let mut x = (q[0] as f32 * inv).clamp(-1.0, 1.0);
    let mut y = (q[1] as f32 * inv).clamp(-1.0, 1.0);
    let z = 1.0 - x.abs() - y.abs();
    if z < 0.0 {
        let sx = if x >= 0.0 { 1.0 } else { -1.0 };
        let sy = if y >= 0.0 { 1.0 } else { -1.0 };
        let nx = (1.0 - y.abs()) * sx;
        let ny = (1.0 - x.abs()) * sy;
        x = nx;
        y = ny;
    }
    let len = (x * x + y * y + z * z).sqrt();
    if len > 1e-12 {
        [x / len, y / len, z / len]
    } else {
        [0.0, 0.0, 1.0]
    }
}

/// Recompute smooth vertex normals from positions and triangle indices.
pub fn recompute_vertex_normals(
    positions: &[[f32; 3]],
    indices: &[u32],
    angle_weighted: bool,
) -> Vec<[f32; 3]> {
    let nverts = positions.len();
    let mut acc = vec![[0.0f64; 3]; nverts];

    for tri in indices.chunks_exact(3) {
        let (ia, ib, ic) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
        if ia >= nverts || ib >= nverts || ic >= nverts {
            continue;
        }
        let pa = positions[ia];
        let pb = positions[ib];
        let pc = positions[ic];

        let ab = [
            (pb[0] - pa[0]) as f64,
            (pb[1] - pa[1]) as f64,
            (pb[2] - pa[2]) as f64,
        ];
        let ac = [
            (pc[0] - pa[0]) as f64,
            (pc[1] - pa[1]) as f64,
            (pc[2] - pa[2]) as f64,
        ];
        let fnrm = [
            ab[1] * ac[2] - ab[2] * ac[1],
            ab[2] * ac[0] - ab[0] * ac[2],
            ab[0] * ac[1] - ab[1] * ac[0],
        ];

        if !angle_weighted {
            for &vi in &[ia, ib, ic] {
                acc[vi][0] += fnrm[0];
                acc[vi][1] += fnrm[1];
                acc[vi][2] += fnrm[2];
            }
        } else {
            let flen = (fnrm[0] * fnrm[0] + fnrm[1] * fnrm[1] + fnrm[2] * fnrm[2]).sqrt();
            if flen <= 1e-18 {
                continue;
            }
            let un = [fnrm[0] / flen, fnrm[1] / flen, fnrm[2] / flen];
            let pts = [
                [pa[0] as f64, pa[1] as f64, pa[2] as f64],
                [pb[0] as f64, pb[1] as f64, pb[2] as f64],
                [pc[0] as f64, pc[1] as f64, pc[2] as f64],
            ];
            let idxs = [ia, ib, ic];
            for k in 0..3 {
                let p0 = pts[k];
                let p1 = pts[(k + 1) % 3];
                let p2 = pts[(k + 2) % 3];
                let e1 = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
                let e2 = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
                let l1 = (e1[0] * e1[0] + e1[1] * e1[1] + e1[2] * e1[2]).sqrt();
                let l2 = (e2[0] * e2[0] + e2[1] * e2[1] + e2[2] * e2[2]).sqrt();
                let angle = if l1 > 1e-15 && l2 > 1e-15 {
                    let dot = (e1[0] * e2[0] + e1[1] * e2[1] + e1[2] * e2[2]) / (l1 * l2);
                    dot.clamp(-1.0, 1.0).acos()
                } else {
                    0.0
                };
                acc[idxs[k]][0] += un[0] * angle;
                acc[idxs[k]][1] += un[1] * angle;
                acc[idxs[k]][2] += un[2] * angle;
            }
        }
    }

    acc.into_iter()
        .map(|v| {
            let l = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
            if l > 1e-15 {
                [(v[0] / l) as f32, (v[1] / l) as f32, (v[2] / l) as f32]
            } else {
                [0.0, 0.0, 1.0]
            }
        })
        .collect()
}

/// Quantitative geometric distortion metrics comparing cooked vs. original meshes.
#[derive(Debug, Clone, Copy, Default)]
pub struct MeshErrorMetrics {
    /// Max Euclidean vertex position error divided by mesh AABB diagonal.
    pub pos_max_rel: f64,
    /// Root-mean-square position error divided by mesh AABB diagonal.
    pub pos_rmse_rel: f64,
    /// Mean angular error of normals in degrees.
    pub normal_mean_deg: f64,
    /// Max angular error of normals in degrees.
    pub normal_max_deg: f64,
    /// Max UV coordinate error (in normalized `[0,1]` UV space).
    pub uv_max_err: f64,
}

pub fn measure_mesh_error(
    orig_pos: &[[f32; 3]],
    cooked_pos: &[[f32; 3]],
    orig_nrm: Option<&[[f32; 3]]>,
    cooked_nrm: Option<&[[f32; 3]]>,
    orig_uv: Option<&[[f32; 2]]>,
    cooked_uv: Option<&[[f32; 2]]>,
) -> MeshErrorMetrics {
    let mut min = [f64::INFINITY; 3];
    let mut max = [f64::NEG_INFINITY; 3];
    for p in orig_pos {
        for c in 0..3 {
            min[c] = min[c].min(p[c] as f64);
            max[c] = max[c].max(p[c] as f64);
        }
    }
    let diag = ((max[0] - min[0]).powi(2) + (max[1] - min[1]).powi(2) + (max[2] - min[2]).powi(2))
        .sqrt()
        .max(1e-12);

    let mut pos_max = 0.0f64;
    let mut pos_sq_sum = 0.0f64;
    let n = orig_pos.len().min(cooked_pos.len());
    for i in 0..n {
        let dx = orig_pos[i][0] as f64 - cooked_pos[i][0] as f64;
        let dy = orig_pos[i][1] as f64 - cooked_pos[i][1] as f64;
        let dz = orig_pos[i][2] as f64 - cooked_pos[i][2] as f64;
        let d2 = dx * dx + dy * dy + dz * dz;
        pos_sq_sum += d2;
        pos_max = pos_max.max(d2.sqrt());
    }

    let mut nrm_sum_deg = 0.0f64;
    let mut nrm_max_deg = 0.0f64;
    let mut nrm_cnt = 0usize;
    if let (Some(on), Some(cn)) = (orig_nrm, cooked_nrm) {
        let m = on.len().min(cn.len());
        for i in 0..m {
            let dot = (on[i][0] as f64 * cn[i][0] as f64
                + on[i][1] as f64 * cn[i][1] as f64
                + on[i][2] as f64 * cn[i][2] as f64)
                .clamp(-1.0, 1.0);
            let deg = dot.acos().to_degrees();
            nrm_sum_deg += deg;
            nrm_max_deg = nrm_max_deg.max(deg);
            nrm_cnt += 1;
        }
    }

    let mut uv_max = 0.0f64;
    if let (Some(ou), Some(cu)) = (orig_uv, cooked_uv) {
        let m = ou.len().min(cu.len());
        for i in 0..m {
            let du = (ou[i][0] as f64 - cu[i][0] as f64).abs();
            let dv = (ou[i][1] as f64 - cu[i][1] as f64).abs();
            uv_max = uv_max.max(du.max(dv));
        }
    }

    MeshErrorMetrics {
        pos_max_rel: pos_max / diag,
        pos_rmse_rel: if n > 0 {
            (pos_sq_sum / n as f64).sqrt() / diag
        } else {
            0.0
        },
        normal_mean_deg: if nrm_cnt > 0 {
            nrm_sum_deg / nrm_cnt as f64
        } else {
            0.0
        },
        normal_max_deg: nrm_max_deg,
        uv_max_err: uv_max,
    }
}

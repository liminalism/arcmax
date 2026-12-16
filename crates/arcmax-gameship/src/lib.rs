//! `arcmax-gameship` — non-default lossy game-ship GLB cooker, texture optimizer,
//! and zero-JSON GPU-ready `AMXG` package builder & runtime loader for Rust engines.
//!
//! Keeps the core `arcmax` crate 100% lossless while providing:
//! - **Drop-in game-ship `.glb` cooking** ([`cook_glb`], [`compress_glb_ship`],
//!   [`decompress_glb_ship`]): Tipsify GPU vertex-cache optimization, 10–16-bit
//!   AABB position/UV quantization, octahedral or zero-byte recomputed normals,
//!   optional `KHR_mesh_quantization` output, and optional texture downscaling/re-encoding.
//! - **Zero-JSON GPU-ready `AMXG` asset packages** ([`AmxgAsset`], [`AmxgPackage`],
//!   [`cook_glb_to_amxg`]): 64K-vertex `u16` meshlets, 12–14 B/vertex GPU buffers,
//!   deduplicated standalone textures (PNG/JPEG/BC1/BC5), and O(1) seekable loading
//!   directly from ArcMax `.arc` packages.

pub mod amxg;
pub mod glb_ship;
pub mod quant;
pub mod tex;
pub mod vcache;

pub use amxg::{
    cook_glb_to_amxg, AmxgAsset, AmxgMeshlet, AmxgPackage, AmxgTexture, AmxgTextureFormat,
    AmxgTextureRef, ExtractedAmxgTexture, PackageBuildOptions, PackageBuildReport,
};
pub use glb_ship::{compress_glb_ship, cook_glb, decode_glbs, decompress_glb_ship, CookedGlbReport};
pub use quant::{
    GlbShipNormalMode, GlbShipOptions, GlbShipPreset, MeshErrorMetrics,
};
pub use tex::{decode_bc1_rgb, downscale_pixels, encode_bc1, encode_bc5_rg, RasterImage};
pub use vcache::{
    canonical_vertex_order, compute_acmr, optimize_vertex_cache_tipsify, split_into_u16_meshlets,
    U16Meshlet,
};

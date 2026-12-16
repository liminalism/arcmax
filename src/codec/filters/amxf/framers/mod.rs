//! Format-aware `AMXF` encoder framers across all 6 file families.
//!
//! Only compiled when the `filters-encode` feature is enabled; decoders and SFX
//! stubs never pull in any format parsing code.

pub mod code;
pub mod containers;
pub mod gpu;
pub mod pages;
pub mod records;
pub mod tensors;

use crate::codec::filters::amxf::ops::{encode_bcj_arm64, encode_bcj_x86, FloatPlaneKind};
use crate::codec::filters::amxf::wire::OpId;
use crate::codec::filters::amxf::{AmxfMode, AmxfOptions};
use crate::error::Result;

/// One encoded segment produced by a format framer, ready to serialize into an `AMXF` chunk.
#[derive(Debug, Clone)]
pub struct SegmentOut {
    pub op: OpId,
    pub raw_len: u64,
    pub params: Vec<u8>,
    pub payload: Vec<u8>,
}

impl SegmentOut {
    pub fn raw(slice: &[u8]) -> Self {
        Self {
            op: OpId::Raw,
            raw_len: slice.len() as u64,
            params: Vec::new(),
            payload: slice.to_vec(),
        }
    }
}

/// Dispatch an input buffer through the requested [`AmxfMode`].
pub fn frame_buffer(data: &[u8], opts: AmxfOptions) -> Result<Vec<SegmentOut>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let chunk_limit = opts.chunk_bytes.max(64 * 1024);
    let window_bytes = opts.max_mem_bytes.max(chunk_limit);

    match opts.mode {
        AmxfMode::Auto => frame_auto_inner(data, opts.canonical, chunk_limit, window_bytes, 0),
        AmxfMode::Safetensors => tensors::frame_safetensors(data, opts.canonical, chunk_limit),
        AmxfMode::Gguf => tensors::frame_gguf(data, opts.canonical, chunk_limit),
        AmxfMode::TensorBf16 => {
            tensors::frame_raw_tensor(data, FloatPlaneKind::Bf16BitPlane, 2, opts.canonical, chunk_limit)
        }
        AmxfMode::TensorFp16 => {
            tensors::frame_raw_tensor(data, FloatPlaneKind::Fp16BitPlane, 2, opts.canonical, chunk_limit)
        }
        AmxfMode::TensorFp32 => {
            tensors::frame_raw_tensor(data, FloatPlaneKind::Fp32BitPlane, 4, opts.canonical, chunk_limit)
        }
        AmxfMode::Coff => code::frame_ar_coff(data, opts.canonical),
        AmxfMode::Pdb => code::frame_pdb(data, opts.canonical),
        AmxfMode::PageDedup => pages::frame_pages(data, opts.page_size, window_bytes),
        AmxfMode::Gpu => gpu::frame_gpu_blob(data, None, chunk_limit),
        AmxfMode::Bc1 => gpu::frame_gpu_blob(data, Some(gpu::BcFormat::Bc1), chunk_limit),
        AmxfMode::Bc3 => gpu::frame_gpu_blob(data, Some(gpu::BcFormat::Bc3), chunk_limit),
        AmxfMode::Bc5 => gpu::frame_gpu_blob(data, Some(gpu::BcFormat::Bc5), chunk_limit),
        AmxfMode::Bc7 => gpu::frame_gpu_blob(data, Some(gpu::BcFormat::Bc7), chunk_limit),
        AmxfMode::Sqlite => records::frame_sqlite(data, opts.canonical, window_bytes),
        AmxfMode::Records => records::frame_records(data, opts.record_stride, chunk_limit),
        AmxfMode::Container => {
            containers::frame_container(data, opts.canonical, chunk_limit, window_bytes)
        }
        AmxfMode::Arm64 => {
            let (params, payload) = encode_bcj_arm64(data, 0)?;
            Ok(vec![SegmentOut {
                op: OpId::BcjArm64,
                raw_len: data.len() as u64,
                params,
                payload,
            }])
        }
        AmxfMode::X86 => {
            let (params, payload) = encode_bcj_x86(data)?;
            Ok(vec![SegmentOut {
                op: OpId::BcjX86,
                raw_len: data.len() as u64,
                params,
                payload,
            }])
        }
    }
}

/// Content-sniffing auto-dispatcher (with recursion depth cap for nested containers).
pub(crate) fn frame_auto_inner(
    data: &[u8],
    canonical: bool,
    chunk_limit: usize,
    window_bytes: usize,
    depth: u8,
) -> Result<Vec<SegmentOut>> {
    if tensors::looks_like_gguf(data) {
        return tensors::frame_gguf(data, canonical, chunk_limit);
    }
    if tensors::looks_like_safetensors(data) {
        return tensors::frame_safetensors(data, canonical, chunk_limit);
    }
    if code::looks_like_pdb(data) {
        return code::frame_pdb(data, canonical);
    }
    if code::looks_like_ar(data) {
        return code::frame_ar_coff(data, canonical);
    }
    if code::looks_like_pe(data) || code::looks_like_elf(data) {
        return code::frame_single_executable(data);
    }
    if records::looks_like_sqlite(data) {
        return records::frame_sqlite(data, canonical, window_bytes);
    }
    if pages::looks_like_vm_or_dump(data) {
        return pages::frame_pages(data, 4096, window_bytes);
    }
    if gpu::looks_like_dds(data) {
        return gpu::frame_gpu_blob(data, None, chunk_limit);
    }
    if depth == 0 && (containers::looks_like_zip(data) || containers::looks_like_riot_wad(data)) {
        return containers::frame_container(data, canonical, chunk_limit, window_bytes);
    }
    if records::looks_like_ofl2(data) {
        return records::frame_records(data, None, chunk_limit);
    }
    // Try fixed-stride record detection only if it clearly improves entropy
    let rec_segs = records::frame_records(data, None, chunk_limit)?;
    if rec_segs.iter().any(|s| s.op != OpId::Raw) {
        return Ok(rec_segs);
    }
    Ok(vec![SegmentOut::raw(data)])
}

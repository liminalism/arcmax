//! GPU Block-Compressed Texture (DDS / KTX / BC1-BC7) and Unity `.resS`/`.assets` framer.

use crate::codec::filters::amxf::ops::{encode_block_split, encode_page_map, BlockField, FieldMode};
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::SegmentOut;

pub fn looks_like_dds(data: &[u8]) -> bool {
    data.len() >= 128 && &data[0..4] == b"DDS "
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcFormat {
    Bc1, // 8B:  [4: RGB565 endpoints][4: 2-bit indices]
    Bc2, // 16B: [8: alpha][4: RGB565 endpoints][4: indices]
    Bc3, // 16B: [2: alpha endpoints][6: alpha indices][4: color endpoints][4: color indices]
    Bc4, // 8B:  [2: endpoints][6: indices]
    Bc5, // 16B: [2: ep0][6: idx0][2: ep1][6: idx1]
    Bc7, // 16B: byte-shuffled 16B blocks
}

fn bc_fields(fmt: BcFormat) -> (u16, &'static [BlockField]) {
    const BC1: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 4, mode: FieldMode::Raw },
    ];
    const BC2: &[BlockField] = &[
        BlockField { len: 8, mode: FieldMode::Raw },
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 4, mode: FieldMode::Raw },
    ];
    const BC3: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta8 },
        BlockField { len: 6, mode: FieldMode::Raw },
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 4, mode: FieldMode::Raw },
    ];
    const BC4: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta8 },
        BlockField { len: 6, mode: FieldMode::Raw },
    ];
    const BC5: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta8 },
        BlockField { len: 6, mode: FieldMode::Raw },
        BlockField { len: 2, mode: FieldMode::Delta8 },
        BlockField { len: 6, mode: FieldMode::Raw },
    ];
    const BC7: &[BlockField] = &[BlockField { len: 16, mode: FieldMode::Shuffle }];

    match fmt {
        BcFormat::Bc1 => (8, BC1),
        BcFormat::Bc2 => (16, BC2),
        BcFormat::Bc3 => (16, BC3),
        BcFormat::Bc4 => (8, BC4),
        BcFormat::Bc5 => (16, BC5),
        BcFormat::Bc7 => (16, BC7),
    }
}

fn parse_dds_bc_format(data: &[u8]) -> Option<(usize, BcFormat)> {
    if !looks_like_dds(data) {
        return None;
    }
    let fourcc = &data[84..88];
    match fourcc {
        b"DXT1" => Some((128, BcFormat::Bc1)),
        b"DXT3" => Some((128, BcFormat::Bc2)),
        b"DXT5" => Some((128, BcFormat::Bc3)),
        b"ATI1" | b"BC4U" | b"BC4S" => Some((128, BcFormat::Bc4)),
        b"ATI2" | b"BC5U" | b"BC5S" => Some((128, BcFormat::Bc5)),
        b"DX10" if data.len() >= 148 => {
            let dxgi = u32::from_le_bytes(data[128..132].try_into().unwrap());
            let fmt = match dxgi {
                70..=72 => BcFormat::Bc1,
                73..=75 => BcFormat::Bc2,
                76..=78 => BcFormat::Bc3,
                79..=81 => BcFormat::Bc4,
                82..=84 => BcFormat::Bc5,
                94..=99 => BcFormat::Bc7,
                _ => return None,
            };
            Some((148, fmt))
        }
        _ => None,
    }
}

/// Frame a DDS texture or raw BCn / Unity `.resS` blob into `BlockSplit` + `PageMap` segments.
pub fn frame_gpu_blob(
    data: &[u8],
    explicit_fmt: Option<BcFormat>,
    chunk_limit: usize,
) -> Result<Vec<SegmentOut>> {
    if let Some((hdr_len, fmt)) = parse_dds_bc_format(data) {
        let mut segs = vec![SegmentOut::raw(&data[..hdr_len])];
        emit_bc_stream(&data[hdr_len..], fmt, chunk_limit, &mut segs)?;
        return Ok(segs);
    }

    if let Some(fmt) = explicit_fmt {
        let mut segs = Vec::new();
        emit_bc_stream(data, fmt, chunk_limit, &mut segs)?;
        return Ok(segs);
    }

    // Unity `.resS` / headerless GPU blob heuristic:
    // Walk in 64 KiB windows:
    // - Mostly-zero / repeated 4 KiB pages -> PageMap
    // - Strong BC1 (8B) or BC3/BC5 (16B) endpoint correlation -> BlockSplit
    // - Otherwise -> Raw
    let win_size = 64 * 1024usize;
    let mut segs = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + win_size).min(data.len());
        let win = &data[off..end];
        if win.len() >= 4096 && zero_page_ratio(win, 4096) >= 0.25 {
            let (params, payload) = encode_page_map(win, 4096, None)?;
            segs.push(SegmentOut {
                op: OpId::PageMap,
                raw_len: win.len() as u64,
                params,
                payload,
            });
        } else if let Some(fmt) = sniff_bcn_window(win) {
            emit_bc_stream(win, fmt, chunk_limit, &mut segs)?;
        } else {
            segs.push(SegmentOut::raw(win));
        }
        off = end;
    }
    Ok(segs)
}

fn emit_bc_stream(
    slice: &[u8],
    fmt: BcFormat,
    chunk_limit: usize,
    segs: &mut Vec<SegmentOut>,
) -> Result<()> {
    let (bs, fields) = bc_fields(fmt);
    let bs_u = bs as usize;
    let step = (chunk_limit / bs_u).max(1) * bs_u;
    let mut off = 0usize;
    while off < slice.len() {
        let end = (off + step).min(slice.len());
        let sub = &slice[off..end];
        let (params, payload) = encode_block_split(sub, bs, fields)?;
        segs.push(SegmentOut {
            op: OpId::BlockSplit,
            raw_len: sub.len() as u64,
            params,
            payload,
        });
        off = end;
    }
    Ok(())
}

fn zero_page_ratio(win: &[u8], page_size: usize) -> f32 {
    let pages = win.len() / page_size;
    if pages == 0 {
        return 0.0;
    }
    let zeros = (0..pages)
        .filter(|&p| win[p * page_size..(p + 1) * page_size].iter().all(|&b| b == 0))
        .count();
    zeros as f32 / pages as f32
}

/// Fast heuristic to detect whether a 64 KiB headerless GPU window looks like BC1 (8B) or
/// BC3/BC5 (16B): compares consecutive endpoint delta smoothness against random baseline.
fn sniff_bcn_window(win: &[u8]) -> Option<BcFormat> {
    if win.len() < 4096 {
        return None;
    }
    let sample = &win[..4096];

    // Check BC1 (8-byte blocks): bytes 0..4 are two u16 RGB565 endpoints; bytes 4..8 are indices.
    let mut bc1_ep_diff = 0u64;
    let mut bc1_idx_diff = 0u64;
    let n8 = sample.len() / 8;
    for i in 1..n8 {
        let a = &sample[(i - 1) * 8..i * 8];
        let b = &sample[i * 8..(i + 1) * 8];
        for k in 0..4 {
            bc1_ep_diff += (b[k].wrapping_sub(a[k]) as i8).unsigned_abs() as u64;
        }
        for k in 4..8 {
            bc1_idx_diff += (b[k].wrapping_sub(a[k]) as i8).unsigned_abs() as u64;
        }
    }
    // Check BC3 (16-byte blocks): bytes 0..2 alpha endpoints + 8..12 color endpoints vs 2..8 & 12..16 indices.
    let mut bc3_ep_diff = 0u64;
    let mut bc3_idx_diff = 0u64;
    let n16 = sample.len() / 16;
    for i in 1..n16 {
        let a = &sample[(i - 1) * 16..i * 16];
        let b = &sample[i * 16..(i + 1) * 16];
        for &k in &[0usize, 1, 8, 9, 10, 11] {
            bc3_ep_diff += (b[k].wrapping_sub(a[k]) as i8).unsigned_abs() as u64;
        }
        for &k in &[2usize, 3, 4, 5, 6, 7, 12, 13, 14, 15] {
            bc3_idx_diff += (b[k].wrapping_sub(a[k]) as i8).unsigned_abs() as u64;
        }
    }

    let bc1_ep_avg = bc1_ep_diff as f64 / ((n8 - 1) * 4) as f64;
    let bc1_idx_avg = bc1_idx_diff as f64 / ((n8 - 1) * 4) as f64;
    let bc3_ep_avg = bc3_ep_diff as f64 / ((n16 - 1) * 6) as f64;
    let bc3_idx_avg = bc3_idx_diff as f64 / ((n16 - 1) * 10) as f64;

    // Require clear endpoint smoothness AND contrast against index stream
    if bc3_ep_avg < 24.0 && bc3_ep_avg * 1.4 < bc3_idx_avg {
        Some(BcFormat::Bc3)
    } else if bc1_ep_avg < 24.0 && bc1_ep_avg * 1.4 < bc1_idx_avg {
        Some(BcFormat::Bc1)
    } else {
        None
    }
}

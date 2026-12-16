//! Mixed container pass-through framers:
//! - `.zip` / `.whl`: passes compressed entries through as `Raw`, routes stored (method 0)
//!   entries recursively through `Auto` content framing (e.g. uncompressed DLLs/models).
//! - Riot `.wad` / `.wad.client` (`RW\x03`): passes gzip/zstd entries through as `Raw`,
//!   routes uncompressed (`type == 0`) entries recursively through `Auto`.
//! - Generic mixed blobs (`.pak` / `.ucas`): routes low-entropy/zero-page windows through
//!   `PageMap` and passes high-entropy compressed chunks through as `Raw`.

use crate::codec::filters::amxf::ops::encode_page_map;
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::{frame_auto_inner, SegmentOut};

pub fn looks_like_zip(data: &[u8]) -> bool {
    data.len() >= 30 && &data[0..4] == b"PK\x03\x04"
}

pub fn looks_like_riot_wad(data: &[u8]) -> bool {
    data.len() >= 272 && &data[0..2] == b"RW" && data[2] == 3
}

/// Frame a mixed container by leaving already-compressed entries `Raw` and applying
/// recursive `Auto` framing only to uncompressed entries.
pub fn frame_container(
    data: &[u8],
    canonical: bool,
    chunk_limit: usize,
    window_bytes: usize,
) -> Result<Vec<SegmentOut>> {
    if looks_like_zip(data) {
        return frame_zip_stored_entries(data, canonical, chunk_limit, window_bytes);
    }
    if looks_like_riot_wad(data) {
        return frame_riot_wad_uncompressed(data, canonical, chunk_limit, window_bytes);
    }
    // Generic mixed game pack (.pak / .ucas): keep high-entropy compressed windows Raw,
    // deduplicate sparse/zero-page uncompressed windows with PageMap.
    frame_entropy_gated_pack(data)
}

fn frame_zip_stored_entries(
    data: &[u8],
    canonical: bool,
    chunk_limit: usize,
    window_bytes: usize,
) -> Result<Vec<SegmentOut>> {
    let mut segs = Vec::new();
    let mut raw_start = 0usize;
    let mut pos = 0usize;

    while pos + 30 <= data.len() && &data[pos..pos + 4] == b"PK\x03\x04" {
        let flags = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
        let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_size = u32::from_le_bytes(data[pos + 18..pos + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;

        // Data descriptor (bit 3) or ZIP64 sentinel: stop local walk safely
        if (flags & 0x0008) != 0 || comp_size == u32::MAX as usize {
            break;
        }
        let body_start = match pos
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
        {
            Some(v) if v <= data.len() => v,
            _ => break,
        };
        let body_end = match body_start.checked_add(comp_size) {
            Some(v) if v <= data.len() => v,
            _ => break,
        };

        if method == 0 && comp_size >= 4096 {
            let sub = &data[body_start..body_end];
            let sub_segs = frame_auto_inner(sub, canonical, chunk_limit, window_bytes, 1)?;
            let transformed = sub_segs.iter().any(|s| s.op != OpId::Raw);
            if transformed {
                if body_start > raw_start {
                    segs.push(SegmentOut::raw(&data[raw_start..body_start]));
                }
                segs.extend(sub_segs);
                raw_start = body_end;
            }
        }
        pos = body_end;
    }

    if raw_start < data.len() {
        segs.push(SegmentOut::raw(&data[raw_start..]));
    }
    Ok(segs)
}

fn frame_riot_wad_uncompressed(
    data: &[u8],
    canonical: bool,
    chunk_limit: usize,
    window_bytes: usize,
) -> Result<Vec<SegmentOut>> {
    // Riot WAD v3.0..3.4 header:
    //   0..2:   "RW"
    //   2:      major (3)
    //   3:      minor (0..=4)
    //   4..260: ECDSA signature (256B)
    //   260..268: checksum (8B)
    //   268..272: entry_count (u32 LE)
    //   272..:  entries (32 bytes each: hash:u64, offset:u32, comp_size:u32, uncomp_size:u32,
    //           type:u8, is_dup:u8, pad:u16, sha256_prefix:u64)
    let entry_count = u32::from_le_bytes(data[268..272].try_into().unwrap()) as usize;
    if entry_count == 0 || entry_count > 500_000 || 272 + entry_count * 32 > data.len() {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    let mut raw_ranges = Vec::new();
    for i in 0..entry_count {
        let off = 272 + i * 32;
        let data_off = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap()) as usize;
        let comp_size = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
        let entry_type = data[off + 20] & 0x0F;
        // Type 0 = uncompressed payload
        if entry_type == 0 && comp_size >= 4096 {
            if let Some(end) = data_off.checked_add(comp_size) {
                if end <= data.len() && data_off >= 272 + entry_count * 32 {
                    raw_ranges.push((data_off, end));
                }
            }
        }
    }
    if raw_ranges.is_empty() {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    raw_ranges.sort_by_key(|r| r.0);

    let mut segs = Vec::new();
    let mut cur = 0usize;
    for (start, end) in raw_ranges {
        if start < cur {
            continue; // skip duplicate/overlapping WAD entries
        }
        let sub = &data[start..end];
        let sub_segs = frame_auto_inner(sub, canonical, chunk_limit, window_bytes, 1)?;
        if sub_segs.iter().any(|s| s.op != OpId::Raw) {
            if start > cur {
                segs.push(SegmentOut::raw(&data[cur..start]));
            }
            segs.extend(sub_segs);
            cur = end;
        }
    }
    if cur < data.len() {
        segs.push(SegmentOut::raw(&data[cur..]));
    }
    Ok(segs)
}

fn frame_entropy_gated_pack(data: &[u8]) -> Result<Vec<SegmentOut>> {
    let win = 64 * 1024usize;
    let mut segs = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + win).min(data.len());
        let slice = &data[off..end];
        if slice.len() >= 16384 && shannon_entropy(&slice[..4096]) < 6.5 {
            let (params, payload) = encode_page_map(slice, 4096, None)?;
            segs.push(SegmentOut {
                op: OpId::PageMap,
                raw_len: slice.len() as u64,
                params,
                payload,
            });
        } else {
            segs.push(SegmentOut::raw(slice));
        }
        off = end;
    }
    Ok(segs)
}

fn shannon_entropy(s: &[u8]) -> f64 {
    let mut hist = [0u32; 256];
    for &b in s {
        hist[b as usize] += 1;
    }
    let n = s.len() as f64;
    let mut ent = 0.0f64;
    for &c in &hist {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    ent
}

//! Database (`SQLite 3`, `.bdb`) and structured binary log (`OFL2` `.ofb`, fixed-stride records) framers.

use crate::codec::filters::amxf::ops::{
    encode_columnar_delta, encode_page_map, ColPred, ColumnSpec,
};
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::SegmentOut;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub fn looks_like_sqlite(data: &[u8]) -> bool {
    data.len() >= 100 && &data[0..16] == SQLITE_MAGIC
}

pub fn looks_like_ofl2(data: &[u8]) -> bool {
    data.len() >= 32 && &data[0..4] == b"OFL2"
}

/// Frame a SQLite 3 database file:
/// Parses the 100-byte header for exact `page_size`, groups pages by B-tree
/// page type (`0x0d` leaf table, `0x05` interior table, `0x0a` leaf index,
/// `0x02` interior index, overflow/other) in `PageMap` order so homogeneous
/// page structures sit adjacently for downstream LZMA/Zstd, and strips zero /
/// duplicate pages. When `canonical = true`, unallocated freelist trunk/leaf
/// pages are zeroed.
pub fn frame_sqlite(data: &[u8], canonical: bool, window_bytes: usize) -> Result<Vec<SegmentOut>> {
    if !looks_like_sqlite(data) {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    let raw_ps = u16::from_be_bytes([data[16], data[17]]);
    let page_size: u32 = if raw_ps == 1 { 65536 } else { raw_ps as u32 };
    let ps = page_size as usize;
    if !ps.is_power_of_two() || ps < 512 || ps > 65536 {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    let total_pages = data.len() / ps;
    if total_pages < 2 {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    // If the DB fits within `window_bytes`, reorder across the entire file!
    // Otherwise process in `window_bytes` super-windows.
    let step_pages = (window_bytes / ps).max(16);
    let mut segs = Vec::new();
    let mut start_page = 0usize;

    // Collect freelist pages only for whole-file canonical mode
    let mut free_pages = if canonical && total_pages <= step_pages {
        collect_sqlite_freelist(data, ps)
    } else {
        Vec::new()
    };
    free_pages.sort_unstable();

    while start_page < total_pages {
        let end_page = (start_page + step_pages).min(total_pages);
        let byte_start = start_page * ps;
        let byte_end = if end_page == total_pages {
            data.len()
        } else {
            end_page * ps
        };
        let slice = &data[byte_start..byte_end];
        let local_pages = end_page - start_page;

        // Bucket pages by SQLite B-tree page type byte
        let mut leaf_tbl = Vec::new();
        let mut int_tbl = Vec::new();
        let mut leaf_idx = Vec::new();
        let mut int_idx = Vec::new();
        let mut other = Vec::new();

        for lp in 0..local_pages {
            let p_off = lp * ps;
            let hdr_off = if start_page == 0 && lp == 0 { 100 } else { 0 };
            let ptype = slice[p_off + hdr_off];
            match ptype {
                0x0d => leaf_tbl.push(lp as u32),
                0x05 => int_tbl.push(lp as u32),
                0x0a => leaf_idx.push(lp as u32),
                0x02 => int_idx.push(lp as u32),
                _ => other.push(lp as u32),
            }
        }
        let mut order = Vec::with_capacity(local_pages);
        order.extend_from_slice(&leaf_tbl);
        order.extend_from_slice(&int_tbl);
        order.extend_from_slice(&leaf_idx);
        order.extend_from_slice(&int_idx);
        order.extend_from_slice(&other);

        let (params, payload) = if canonical && !free_pages.is_empty() && start_page == 0 {
            let mut owned = slice.to_vec();
            for &fp in &free_pages {
                if fp >= 1 && fp <= local_pages {
                    let p0 = (fp - 1) * ps;
                    owned[p0..p0 + ps].fill(0);
                }
            }
            encode_page_map(&owned, page_size, Some(&order))?
        } else {
            encode_page_map(slice, page_size, Some(&order))?
        };

        segs.push(SegmentOut {
            op: OpId::PageMap,
            raw_len: slice.len() as u64,
            params,
            payload,
        });
        start_page = end_page;
    }

    Ok(segs)
}

fn collect_sqlite_freelist(data: &[u8], ps: usize) -> Vec<usize> {
    let total_pages = data.len() / ps;
    let mut trunk = u32::from_be_bytes(data[32..36].try_into().unwrap()) as usize;
    let mut free = Vec::new();
    let mut visited = 0usize;
    while trunk >= 1 && trunk <= total_pages && visited < total_pages {
        visited += 1;
        let off = (trunk - 1) * ps;
        let next_trunk = u32::from_be_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        let leaf_count = u32::from_be_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
        let max_leaves = (ps - 8) / 4;
        for i in 0..leaf_count.min(max_leaves) {
            let leaf = u32::from_be_bytes(data[off + 8 + i * 4..off + 12 + i * 4].try_into().unwrap())
                as usize;
            if leaf >= 1 && leaf <= total_pages {
                free.push(leaf);
            }
        }
        trunk = next_trunk;
    }
    free
}

/// Auto-detect fixed-stride binary record structure (such as `OFL2` `.ofb` market
/// event logs or tabular binary dumps) and emit `ColumnarDelta` when it measurably
/// improves byte-level entropy over raw data.
pub fn frame_records(
    data: &[u8],
    explicit_stride: Option<u16>,
    chunk_limit: usize,
) -> Result<Vec<SegmentOut>> {
    if data.len() < 256 {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    // If OFL2 header is present, keep the 16-byte header raw and scan the body
    let header_len = if looks_like_ofl2(data) { 16 } else { 0 };
    let body = &data[header_len..];

    let chosen = if let Some(st) = explicit_stride {
        Some((st, choose_columns(body, st as usize)))
    } else {
        detect_best_stride(body)
    };

    let Some((stride, cols)) = chosen else {
        return Ok(vec![SegmentOut::raw(data)]);
    };

    let mut segs = Vec::new();
    if header_len > 0 {
        segs.push(SegmentOut::raw(&data[..header_len]));
    }
    let st = stride as usize;
    let step = (chunk_limit / st).max(1) * st;
    let mut off = 0usize;
    while off < body.len() {
        let end = (off + step).min(body.len());
        let sub = &body[off..end];
        let (params, payload) = encode_columnar_delta(sub, stride, &cols)?;
        segs.push(SegmentOut {
            op: OpId::ColumnarDelta,
            raw_len: sub.len() as u64,
            params,
            payload,
        });
        off = end;
    }
    Ok(segs)
}

fn detect_best_stride(body: &[u8]) -> Option<(u16, Vec<ColumnSpec>)> {
    let sample = &body[..body.len().min(65536)];
    if sample.len() < 512 {
        return None;
    }
    let base_score = raw_diff_score(sample);
    let candidates = [8usize, 12, 16, 20, 24, 32, 40, 48, 56, 64];

    let mut best: Option<(f64, u16, Vec<ColumnSpec>)> = None;
    for &st in &candidates {
        let count = sample.len() / st;
        if count < 16 {
            continue;
        }
        let cols = choose_columns(sample, st);
        if let Ok((_, enc)) = encode_columnar_delta(sample, st as u16, &cols) {
            let score = zero_and_small_score(&enc);
            // Must beat raw baseline by at least 15%
            if score < base_score * 0.85 {
                if best.as_ref().map_or(true, |b| score < b.0) {
                    best = Some((score, st as u16, cols));
                }
            }
        }
    }
    best.map(|(_, st, cols)| (st, cols))
}

fn choose_columns(sample: &[u8], stride: usize) -> Vec<ColumnSpec> {
    let count = (sample.len() / stride).min(512);
    let mut cols = Vec::new();
    let mut off = 0usize;
    while off < stride {
        let rem = stride - off;
        if rem >= 8 && off % 8 == 0 {
            let pred = best_pred_for_col(sample, stride, count, off, 8);
            cols.push(ColumnSpec { width: 8, pred });
            off += 8;
        } else if rem >= 4 && off % 4 == 0 {
            let pred = best_pred_for_col(sample, stride, count, off, 4);
            cols.push(ColumnSpec { width: 4, pred });
            off += 4;
        } else {
            let w = rem.min(4);
            let pred = best_pred_for_col(sample, stride, count, off, w);
            cols.push(ColumnSpec {
                width: w as u8,
                pred,
            });
            off += w;
        }
    }
    cols
}

fn best_pred_for_col(sample: &[u8], stride: usize, count: usize, col_off: usize, w: usize) -> ColPred {
    let mut raw_cost = 0u64;
    let mut d8_cost = 0u64;
    let mut xor_cost = 0u64;
    for b in 0..w {
        let mut prev = 0u8;
        for i in 0..count {
            let v = sample[i * stride + col_off + b];
            raw_cost += (v != 0) as u64 + (v as i8).unsigned_abs() as u64;
            let d = v.wrapping_sub(prev);
            d8_cost += (d != 0) as u64 + (d as i8).unsigned_abs() as u64;
            let x = v ^ prev;
            xor_cost += (x != 0) as u64 + (x.count_ones() as u64 * 16);
            prev = v;
        }
    }
    let mut best = (raw_cost, ColPred::Raw);
    if d8_cost < best.0 {
        best = (d8_cost, ColPred::Delta8);
    }
    if xor_cost < best.0 {
        best = (xor_cost, ColPred::Xor8);
    }
    if w == 4 {
        let mut d32_cost = 0u64;
        let mut prev = 0u32;
        for i in 0..count {
            let v = u32::from_le_bytes(
                sample[i * stride + col_off..i * stride + col_off + 4]
                    .try_into()
                    .unwrap(),
            );
            let d = v.wrapping_sub(prev).to_le_bytes();
            prev = v;
            for &db in &d {
                d32_cost += (db != 0) as u64 + (db as i8).unsigned_abs() as u64;
            }
        }
        if d32_cost < best.0 {
            best = (d32_cost, ColPred::Delta32);
        }
    } else if w == 8 {
        let mut d64_cost = 0u64;
        let mut prev = 0u64;
        for i in 0..count {
            let v = u64::from_le_bytes(
                sample[i * stride + col_off..i * stride + col_off + 8]
                    .try_into()
                    .unwrap(),
            );
            let d = v.wrapping_sub(prev).to_le_bytes();
            prev = v;
            for &db in &d {
                d64_cost += (db != 0) as u64 + (db as i8).unsigned_abs() as u64;
            }
        }
        if d64_cost < best.0 {
            best = (d64_cost, ColPred::Delta64);
        }
    }
    best.1
}

fn raw_diff_score(s: &[u8]) -> f64 {
    zero_and_small_score(s)
}

/// First-order Shannon entropy estimate (bits/byte) for quick stride selection.
fn zero_and_small_score(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 8.0;
    }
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

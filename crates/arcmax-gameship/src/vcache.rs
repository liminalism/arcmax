//! GPU post-transform vertex-cache optimizer (Tipsify), canonical vertex-fetch
//! ordering, and 64K-vertex `u16` meshlet splitting.

use std::collections::HashMap;

/// Compute the Average Cache Miss Ratio (ACMR) for an indexed triangle list
/// using an LRU post-transform vertex cache of `cache_size` entries.
pub fn compute_acmr(indices: &[u32], cache_size: usize) -> f64 {
    let ntris = indices.len() / 3;
    if ntris == 0 || cache_size == 0 {
        return 0.0;
    }
    let mut cache = vec![u32::MAX; cache_size];
    let mut cursor = 0usize;
    let mut misses = 0usize;
    for &v in indices {
        if !cache.contains(&v) {
            misses += 1;
            cache[cursor] = v;
            cursor = (cursor + 1) % cache_size;
        }
    }
    misses as f64 / ntris as f64
}

/// Reorder triangle indices using the linear-time Tipsify algorithm (Sander et al. 2007)
/// for a FIFO/LRU GPU vertex cache of `cache_size` entries (typically 16 or 32).
///
/// Improves both GPU shading throughput (lower ACMR) and downstream index +
/// parallelogram compression ratio.
pub fn optimize_vertex_cache_tipsify(
    indices: &[u32],
    num_verts: usize,
    cache_size: usize,
) -> Vec<u32> {
    let ntris = indices.len() / 3;
    if ntris <= 2 || num_verts == 0 || cache_size < 3 {
        return indices.to_vec();
    }

    // Build vertex -> adjacent triangle CSR adjacency list.
    let mut live_tri_count = vec![0u32; num_verts];
    for &v in indices {
        if (v as usize) < num_verts {
            live_tri_count[v as usize] += 1;
        }
    }
    let mut offsets = vec![0usize; num_verts + 1];
    for v in 0..num_verts {
        offsets[v + 1] = offsets[v] + live_tri_count[v] as usize;
    }
    let mut adj = vec![0u32; offsets[num_verts]];
    let mut fill = offsets[..num_verts].to_vec();
    for t in 0..ntris {
        for j in 0..3 {
            let v = indices[t * 3 + j] as usize;
            if v < num_verts {
                adj[fill[v]] = t as u32;
                fill[v] += 1;
            }
        }
    }

    let mut emitted = vec![false; ntris];
    let mut cache_time = vec![0u32; num_verts];
    let mut dead_end_stack: Vec<u32> = Vec::with_capacity(256);
    let mut out = Vec::with_capacity(indices.len());

    let mut time: u32 = (cache_size as u32) + 1;
    let mut scan_cursor = 0usize;
    let mut cur_vert: Option<usize> = (0..num_verts).find(|&v| live_tri_count[v] > 0);

    let mut one_ring: Vec<usize> = Vec::with_capacity(64);

    while let Some(f) = cur_vert {
        one_ring.clear();
        let start = offsets[f];
        let end = offsets[f + 1];
        for &t_u32 in &adj[start..end] {
            let t = t_u32 as usize;
            if emitted[t] {
                continue;
            }
            emitted[t] = true;
            let a = indices[t * 3];
            let b = indices[t * 3 + 1];
            let c = indices[t * 3 + 2];
            out.push(a);
            out.push(b);
            out.push(c);

            for &v_u32 in &[a, b, c] {
                let v = v_u32 as usize;
                if v >= num_verts {
                    continue;
                }
                one_ring.push(v);
                dead_end_stack.push(v_u32);
                if time.saturating_sub(cache_time[v]) > cache_size as u32 {
                    cache_time[v] = time;
                    time = time.wrapping_add(1);
                }
                live_tri_count[v] = live_tri_count[v].saturating_sub(1);
            }
        }

        // Pick the best next fanning vertex from the 1-ring neighborhood.
        let mut best_vert: Option<usize> = None;
        let mut best_prio: i64 = -1;
        for &v in &one_ring {
            let live = live_tri_count[v];
            if live == 0 {
                continue;
            }
            let mut prio: i64 = 0;
            if time.saturating_sub(cache_time[v]) + 2 * live <= cache_size as u32 {
                prio = (time.saturating_sub(cache_time[v])) as i64;
            }
            if prio > best_prio {
                best_prio = prio;
                best_vert = Some(v);
            }
        }

        cur_vert = best_vert.or_else(|| {
            while let Some(v_u32) = dead_end_stack.pop() {
                let v = v_u32 as usize;
                if v < num_verts && live_tri_count[v] > 0 {
                    return Some(v);
                }
            }
            while scan_cursor < num_verts {
                let v = scan_cursor;
                scan_cursor += 1;
                if live_tri_count[v] > 0 {
                    return Some(v);
                }
            }
            None
        });
    }

    // Append any degenerate/unvisited triangles safely.
    if out.len() < indices.len() {
        for t in 0..ntris {
            if !emitted[t] {
                out.push(indices[t * 3]);
                out.push(indices[t * 3 + 1]);
                out.push(indices[t * 3 + 2]);
            }
        }
    }

    out
}

/// Build canonical first-visit vertex order from triangle indices.
///
/// Returns `(remapped_indices, new_to_old_perm)` where `new_to_old_perm[new_v] = old_v`.
pub fn canonical_vertex_order(indices: &[u32], num_verts: usize) -> (Vec<u32>, Vec<u32>) {
    let mut old_to_new = vec![u32::MAX; num_verts];
    let mut perm = Vec::with_capacity(num_verts);
    let mut remapped = Vec::with_capacity(indices.len());
    let mut next_id = 0u32;

    for &old_v in indices {
        let ov = old_v as usize;
        if ov >= num_verts {
            remapped.push(old_v);
            continue;
        }
        let mapped = if old_to_new[ov] == u32::MAX {
            let id = next_id;
            next_id += 1;
            old_to_new[ov] = id;
            perm.push(old_v);
            id
        } else {
            old_to_new[ov]
        };
        remapped.push(mapped);
    }

    for old_v in 0..num_verts {
        if old_to_new[old_v] == u32::MAX {
            perm.push(old_v as u32);
        }
    }

    (remapped, perm)
}

/// A localized GPU sub-mesh / meshlet guaranteed to fit within `u16` indices.
#[derive(Debug, Clone)]
pub struct U16Meshlet {
    /// Local `u16` triangle indices (`0..local_to_global.len()`).
    pub indices: Vec<u16>,
    /// Mapping from local vertex index `0..N` to original global vertex index.
    pub local_to_global: Vec<u32>,
}

/// Split an optimized triangle index buffer into localized meshlets whose
/// vertex counts never exceed `max_verts` (clamped to `<= 65535`), enabling
/// 2-byte `u16` GPU index buffers even for multi-million-triangle meshes.
pub fn split_into_u16_meshlets(indices: &[u32], max_verts: usize) -> Vec<U16Meshlet> {
    let cap = max_verts.clamp(3, u16::MAX as usize);
    let ntris = indices.len() / 3;
    if ntris == 0 {
        return Vec::new();
    }

    let mut meshlets = Vec::new();
    let mut cur_indices: Vec<u16> = Vec::new();
    let mut cur_verts: Vec<u32> = Vec::new();
    let mut cur_map: HashMap<u32, u16> = HashMap::new();

    for t in 0..ntris {
        let tri = [indices[t * 3], indices[t * 3 + 1], indices[t * 3 + 2]];
        let mut needed = 0usize;
        for (i, &v) in tri.iter().enumerate() {
            if !cur_map.contains_key(&v) && !tri[..i].contains(&v) {
                needed += 1;
            }
        }
        if cur_verts.len() + needed > cap && !cur_indices.is_empty() {
            meshlets.push(U16Meshlet {
                indices: std::mem::take(&mut cur_indices),
                local_to_global: std::mem::take(&mut cur_verts),
            });
            cur_map.clear();
        }

        for &v in &tri {
            let local = match cur_map.get(&v) {
                Some(&id) => id,
                None => {
                    let id = cur_verts.len() as u16;
                    cur_verts.push(v);
                    cur_map.insert(v, id);
                    id
                }
            };
            cur_indices.push(local);
        }
    }

    if !cur_indices.is_empty() {
        meshlets.push(U16Meshlet {
            indices: cur_indices,
            local_to_global: cur_verts,
        });
    }

    meshlets
}

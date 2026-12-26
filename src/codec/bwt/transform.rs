use rayon::prelude::*;

use super::bwt_err;
use crate::codec::grzip_native::sais_slice;
use crate::error::Result;

const LANES: usize = 8;
const PACKED_LIMIT: usize = 1 << 24;

pub fn cursor_count(n: usize) -> usize {
    match n {
        0..=4095 => 1,
        4096..=1_048_575 => LANES,
        _ => LANES * 8,
    }
}

fn stride(n: usize) -> usize {
    n.div_ceil(cursor_count(n)).max(1)
}

pub struct Transformed {
    pub last_column: Vec<u8>,
    pub primary: u32,
    pub checkpoints: Vec<u32>,
}

pub fn forward(src: &[u8]) -> Transformed {
    let n = src.len();
    let mut sa = vec![0i32; n];
    sais_slice(src, &mut sa, 256, &mut vec![0i32; 512]);

    let stride = stride(n);
    let mut checkpoints = vec![0u32; cursor_count(n) - 1];
    let mut last_column = Vec::with_capacity(n);
    last_column.push(src[n - 1]);
    let mut primary = 0;
    for (i, &pos) in sa.iter().enumerate() {
        let pos = pos as usize;
        let row = i as u32 + 1;
        if pos == 0 {
            primary = row;
            continue;
        }
        last_column.push(src[pos - 1]);
        if pos.is_multiple_of(stride) {
            checkpoints[pos / stride - 1] = row;
        }
    }
    Transformed {
        last_column,
        primary,
        checkpoints,
    }
}

enum Links<'a> {
    Packed(Vec<u32>),
    Split(Vec<u32>, &'a [u8]),
}

pub fn inverse(last_column: &[u8], primary: u32, checkpoints: &[u32]) -> Result<Vec<u8>> {
    let n = last_column.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    if checkpoints.len() + 1 != cursor_count(n) {
        return Err(bwt_err("wrong checkpoint count"));
    }
    if primary == 0 || primary as usize > n {
        return Err(bwt_err("primary row out of range"));
    }
    if checkpoints.iter().any(|&row| row as usize > n) {
        return Err(bwt_err("checkpoint row out of range"));
    }

    let row_to_index = |row: u32| (row - u32::from(row > primary)).min(n as u32 - 1);

    let mut next_row = [0u32; 256];
    for &b in last_column {
        next_row[b as usize] += 1;
    }
    let mut row = 1;
    for slot in &mut next_row {
        row += std::mem::replace(slot, row);
    }
    let mut link = |b: u8| {
        let slot = &mut next_row[b as usize];
        let index = row_to_index(*slot);
        *slot += 1;
        index
    };
    let links = if n <= PACKED_LIMIT {
        Links::Packed(
            last_column
                .iter()
                .map(|&b| link(b) << 8 | u32::from(b))
                .collect(),
        )
    } else {
        Links::Split(last_column.iter().map(|&b| link(b)).collect(), last_column)
    };

    let mut starts: Vec<u32> = checkpoints.iter().map(|&row| row_to_index(row)).collect();
    starts.push(row_to_index(0));

    let stride = stride(n);
    let mut out = vec![0u8; n];
    out.par_chunks_mut(stride * LANES)
        .zip(starts.par_chunks(LANES))
        .for_each(|(group, cursors)| match &links {
            Links::Packed(links) => walk(group, stride, cursors, |i| {
                let v = links[i as usize];
                (v >> 8, v as u8)
            }),
            Links::Split(links, bytes) => walk(group, stride, cursors, |i| {
                (links[i as usize], bytes[i as usize])
            }),
        });
    Ok(out)
}

#[inline(always)]
fn walk(group: &mut [u8], stride: usize, cursors: &[u32], step: impl Fn(u32) -> (u32, u8)) {
    let full = group.len() == stride * LANES;
    let Some(cursors) = <&[u32; LANES]>::try_from(cursors).ok().filter(|_| full) else {
        for (slice, &start) in group.chunks_mut(stride).zip(cursors) {
            let mut cursor = start;
            for out in slice.iter_mut().rev() {
                (cursor, *out) = step(cursor);
            }
        }
        return;
    };
    let mut cursors = *cursors;
    let mut slices = group.chunks_exact_mut(stride);
    let mut lanes: [&mut [u8]; LANES] = std::array::from_fn(|_| slices.next().unwrap_or_default());
    for at in (0..stride).rev() {
        for (lane, cursor) in lanes.iter_mut().zip(&mut cursors) {
            (*cursor, lane[at]) = step(*cursor);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let t = forward(data);
        assert_eq!(t.last_column.len(), data.len());
        assert!(inverse(&t.last_column, t.primary, &t.checkpoints).unwrap() == data);
    }

    #[test]
    fn roundtrips_across_cursor_boundaries() {
        let mut state = 7u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 29) as u8
                })
                .collect()
        };
        for n in [1, 2, 3, 4095, 4096, 4097, 4103, 70_001, 1_048_575, 1_048_577] {
            roundtrip(&noise(n));
            roundtrip(&vec![b'a'; n]);
        }
    }

    #[test]
    fn unpacked_links_roundtrip() {
        let data: Vec<u8> = (0..PACKED_LIMIT as u32 + 99)
            .map(|i| (i.wrapping_mul(i) >> 13) as u8 & 0x1F)
            .collect();
        roundtrip(&data);
    }

    #[test]
    fn hostile_metadata_never_panics() {
        let t = forward(&b"the quick brown fox ".repeat(400));
        assert!(inverse(&t.last_column, 0, &t.checkpoints).is_err());
        assert!(inverse(&t.last_column, u32::MAX, &t.checkpoints).is_err());
        assert!(inverse(&t.last_column, 1, &[]).is_err());
        let _ = inverse(&t.last_column, 1, &[8000; LANES - 1]);
    }
}

use super::error;
use crate::codec::bwt::transform;
use crate::error::Result;

const MARKER: u32 = 1 << 30;

pub(super) fn forward(data: &[u8], st4: bool) -> (Vec<u8>, u32) {
    if st4 {
        return sort_four(data);
    }
    let result = transform::forward(data);
    (result.last_column, result.primary | MARKER)
}

pub(super) fn check_index(index: u32, n: usize, st4: bool) -> Result<()> {
    let valid = if !st4 && index & MARKER != 0 {
        (1..=n).contains(&((index ^ MARKER) as usize))
    } else {
        (index as usize) < n
    };
    if !valid {
        return Err(error("invalid transform row"));
    }
    Ok(())
}

pub(super) fn inverse(data: &[u8], index: u32, st4: bool) -> Result<Vec<u8>> {
    check_index(index, data.len(), st4)?;
    if st4 {
        return unsort_four(data, index as usize);
    }
    let marker = index & MARKER != 0;
    let primary = index & !MARKER;
    let mut starts = offsets(data, u32::from(marker));
    let n = data.len() as u32;
    let mut links = Vec::with_capacity(data.len());
    for &byte in data {
        let dest = &mut starts[byte as usize];
        let mut next = *dest;
        *dest += 1;
        if marker && next >= primary {
            next = if next == primary { n } else { next - 1 };
        }
        links.push((next << 8) | u32::from(byte));
    }
    let mut output = vec![0; data.len()];
    let mut row = if marker { 0 } else { primary };
    for byte in output.iter_mut().rev() {
        let &link = links
            .get(row as usize)
            .ok_or_else(|| error("early end of BWT chain"))?;
        *byte = link as u8;
        row = link >> 8;
    }
    let end = if marker { n } else { primary };
    if row != end {
        return Err(error("broken BWT chain"));
    }
    Ok(output)
}

fn cumulative(counts: &mut [u32], mut offset: u32) {
    for count in counts {
        offset += std::mem::replace(count, offset);
    }
}

fn offsets(data: &[u8], base: u32) -> [u32; 256] {
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    cumulative(&mut counts, base);
    counts
}

fn contexts(data: &[u8]) -> impl Iterator<Item = (u32, u8)> + '_ {
    let mut key = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
    data.iter().map(move |&b| {
        let pair = (key, b);
        key = (key >> 8) | ((b as u32) << 24);
        pair
    })
}

fn sort_four(data: &[u8]) -> (Vec<u8>, u32) {
    if data.len() < 1024 {
        let mut rows: Vec<_> = contexts(data).enumerate().collect();
        rows.sort_by_key(|&(_, (key, _))| key);
        let primary = rows.iter().position(|&(i, _)| i + 1 == data.len()).unwrap();
        return (
            rows.into_iter().map(|(_, (_, b))| b).collect(),
            primary as u32,
        );
    }
    let mut low = vec![0u32; 65536];
    let mut high = vec![0u32; 65536];
    for (key, _) in contexts(data) {
        low[key as u16 as usize] += 1;
        high[(key >> 16) as usize] += 1;
    }
    cumulative(&mut low, 0);
    cumulative(&mut high, 0);
    let mut ordered = vec![0u32; data.len()];
    for (i, (key, byte)) in contexts(data).enumerate() {
        let dest = &mut low[key as u16 as usize];
        let last = u32::from(i + 1 == data.len());
        ordered[*dest as usize] = (key & 0xffff0000) | last << 8 | byte as u32;
        *dest += 1;
    }
    let mut output = vec![0; data.len()];
    let mut primary = 0;
    for item in ordered {
        let dest = &mut high[(item >> 16) as usize];
        if item & 256 != 0 {
            primary = *dest;
        }
        output[*dest as usize] = item as u8;
        *dest += 1;
    }
    (output, primary)
}

fn prefix_boundaries(data: &[u8], starts: &[u32; 256]) -> Vec<u8> {
    let mut boundary = vec![0; data.len() + 1];
    for &offset in starts {
        boundary[offset as usize] = 1;
    }
    for depth in [2, 3] {
        let mut next = *starts;
        let mut previous = [usize::MAX; 256];
        let mut prefix = 0;
        for (row, &byte) in data.iter().enumerate() {
            if boundary[row] != 0 && boundary[row] < depth {
                prefix = row;
            }
            let c = byte as usize;
            if previous[c] != prefix {
                previous[c] = prefix;
                let start = &mut boundary[next[c] as usize];
                if *start == 0 {
                    *start = depth;
                }
            }
            next[c] += 1;
        }
    }
    boundary
}

fn unsort_four(data: &[u8], index: usize) -> Result<Vec<u8>> {
    let mut next = offsets(data, 0);
    let boundary = prefix_boundaries(data, &next);
    let mut prefix = 0;
    let mut previous = [usize::MAX; 256];
    let mut group = [0u32; 256];
    let mut cursors = Vec::new();
    let mut links = Vec::with_capacity(data.len());
    for (row, &byte) in data.iter().enumerate() {
        if boundary[row] != 0 {
            prefix = row;
        }
        let c = byte as usize;
        if previous[c] != prefix {
            previous[c] = prefix;
            group[c] = cursors.len() as u32;
            cursors.push(next[c]);
        }
        next[c] += 1;
        links.push(group[c] << 8 | byte as u32);
    }
    let mut link = links[index];
    let mut row = index;
    let mut result = Vec::with_capacity(data.len());
    for _ in 0..data.len() {
        let cursor = &mut cursors[(link >> 8) as usize];
        row = *cursor as usize;
        link = *links
            .get(row)
            .ok_or_else(|| error("invalid ST4 successor"))?;
        *cursor += 1;
        result.push(link as u8);
    }
    if row != index {
        return Err(error("broken ST4 chain"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(data: &[u8]) {
        let n = data.len();
        let mut rows: Vec<_> = (0..n).collect();
        rows.sort_by_key(|&i| std::array::from_fn::<_, 4, _>(|j| data[(i + n - j - 1) % n]));
        let column: Vec<_> = rows.iter().map(|&i| data[i]).collect();
        let primary = rows.iter().position(|&i| i == n - 1).unwrap() as u32;
        assert_eq!(forward(data, true), (column.clone(), primary));
        assert_eq!(inverse(&column, primary, true).unwrap(), data);
        for marker in [false, true] {
            let mut order: Vec<_> = (0..n + usize::from(marker)).collect();
            let doubled = data.repeat(2);
            if marker {
                order.sort_by_key(|&i| &data[i..]);
            } else {
                order.sort_by_key(|&i| &doubled[i..i + n]);
            }
            let idx = order.iter().position(|&i| i == 0).unwrap() as u32;
            let column: Vec<_> = order
                .into_iter()
                .filter(|&i| !marker || i != 0)
                .map(|i| data[(i + n - 1) % n])
                .collect();
            let index = if marker { idx | MARKER } else { idx };
            if marker {
                assert_eq!(forward(data, false), (column.clone(), index));
            }
            assert_eq!(inverse(&column, index, false).unwrap(), data);
        }
    }

    #[test]
    fn naive_transforms() {
        verify(&[0; 64]);
        verify(&b"abcdabcx".repeat(40));
        let mut state = 1u32;
        for n in [8, 16, 24, 128, 256, 1024, 8192] {
            for mask in [1, 7, 255] {
                let data: Vec<_> = (0..n)
                    .map(|_| {
                        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                        (state >> 24) as u8 & mask
                    })
                    .collect();
                verify(&data);
            }
        }
    }
}

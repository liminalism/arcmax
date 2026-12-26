pub(crate) trait SaisSymbol: Copy + Eq + Ord {
    fn idx(self) -> usize;
}

impl SaisSymbol for u8 {
    #[inline(always)]
    fn idx(self) -> usize {
        self as usize
    }
}

impl SaisSymbol for i32 {
    #[inline(always)]
    fn idx(self) -> usize {
        self as usize
    }
}

fn fill_buckets_i32(counts: &[i32], bkt: &mut [i32], end: bool) {
    let mut sum = 0i32;
    if end {
        for (&c, b) in counts.iter().zip(bkt.iter_mut()) {
            sum += c;
            *b = sum;
        }
    } else {
        for (&c, b) in counts.iter().zip(bkt.iter_mut()) {
            *b = sum;
            sum += c;
        }
    }
}

#[inline(always)]
fn place_l_entry<S: SaisSymbol>(t: &[S], sa: &mut [i32], bkt: &mut [i32], j: usize) {
    let c1 = t[j];
    let val = if j > 0 && t[j - 1] < c1 {
        !(j as i32)
    } else {
        j as i32
    };
    let idx = c1.idx();
    sa[bkt[idx] as usize] = val;
    bkt[idx] += 1;
}

#[inline(always)]
fn place_s_entry<S: SaisSymbol>(t: &[S], sa: &mut [i32], bkt: &mut [i32], j: usize) {
    let c1 = t[j];
    let val = if j > 0 && t[j - 1] > c1 {
        !(j as i32)
    } else {
        j as i32
    };
    let idx = c1.idx();
    bkt[idx] -= 1;
    sa[bkt[idx] as usize] = val;
}

pub(crate) fn sais_slice<S: SaisSymbol>(t: &[S], sa: &mut [i32], k: usize, scratch: &mut Vec<i32>) {
    let n = t.len();
    match n {
        0 => return,
        1 => {
            sa[0] = 0;
            return;
        }
        2 => {
            let first_smaller = t[0] < t[1];
            sa[0] = i32::from(!first_smaller);
            sa[1] = i32::from(first_smaller);
            return;
        }
        _ => {}
    }

    sa[..n].fill(0);
    if scratch.len() < k * 2 {
        scratch.resize(k * 2, 0);
    }
    let (counts, bkt) = scratch[..k * 2].split_at_mut(k);
    counts.fill(0);
    for &c in t {
        counts[c.idx()] += 1;
    }

    fill_buckets_i32(counts, bkt, true);
    let mut is_s = false;
    for i in (0..n - 1).rev() {
        let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
        if is_s && !next_is_s {
            let p = i + 1;
            let c = t[p].idx();
            bkt[c] -= 1;
            sa[bkt[c] as usize] = p as i32;
        }
        is_s = next_is_s;
    }

    fill_buckets_i32(counts, bkt, false);
    place_l_entry(t, sa, bkt, n - 1);
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[i] = 0;
            let j = (v - 1) as usize;
            if j > 0 {
                place_l_entry(t, sa, bkt, j);
            }
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..n).rev() {
        let v = sa[i];
        if v > 0 {
            sa[i] = 0;
            let j = (v - 1) as usize;
            if j > 0 {
                place_s_entry(t, sa, bkt, j);
            }
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    let mut m = 0usize;
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[m] = v;
            m += 1;
        }
    }

    if m > 1 {
        sa[m..n].fill(0);
        let mut is_s = false;
        let mut last_lms = n;
        for i in (0..n - 1).rev() {
            let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
            if is_s && !next_is_s {
                let p = i + 1;
                let lms_len = if last_lms == n { n - p } else { last_lms - p + 1 };
                sa[m + (p >> 1)] = lms_len as i32;
                last_lms = p;
            }
            is_s = next_is_s;
        }

        let mut name = 0i32;
        let mut prev_pos = n;
        let mut prev_len = 0usize;
        for i in 0..m {
            let pos = sa[i] as usize;
            let len = sa[m + (pos >> 1)] as usize;
            let same = prev_pos != n
                && prev_len == len
                && prev_pos + prev_len != n
                && pos + len != n
                && t[prev_pos..prev_pos + prev_len] == t[pos..pos + len];
            if !same {
                name += 1;
                prev_pos = pos;
                prev_len = len;
            }
            sa[m + (pos >> 1)] = name;
        }

        let mut dst = n;
        for i in (m..n).rev() {
            let v = sa[i];
            if v > 0 {
                dst -= 1;
                sa[dst] = v - 1;
            }
        }
        debug_assert_eq!(dst, n - m);

        let name_count = name as usize;
        if name_count < m {
            let (sa1, s1) = sa[..n].split_at_mut(n - m);
            sais_slice(s1, &mut sa1[..m], name_count, scratch);
        } else {
            let s1_base = n - m;
            for i in 0..m {
                let rank = sa[s1_base + i] as usize;
                sa[rank] = i as i32;
            }
        }

        let mut dst = n;
        let mut is_s = false;
        for i in (0..n - 1).rev() {
            let next_is_s = t[i] < t[i + 1] || (t[i] == t[i + 1] && is_s);
            if is_s && !next_is_s {
                dst -= 1;
                sa[dst] = (i + 1) as i32;
            }
            is_s = next_is_s;
        }
        let lms_base = n - m;
        for i in 0..m {
            let idx = sa[i] as usize;
            sa[i] = sa[lms_base + idx];
        }
    }

    sa[m..n].fill(0);
    if scratch.len() < k * 2 {
        scratch.resize(k * 2, 0);
    }
    let (counts, bkt) = scratch[..k * 2].split_at_mut(k);
    counts.fill(0);
    for &c in t {
        counts[c.idx()] += 1;
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..m).rev() {
        let p = sa[i];
        sa[i] = 0;
        let c = t[p as usize].idx();
        bkt[c] -= 1;
        sa[bkt[c] as usize] = p;
    }

    fill_buckets_i32(counts, bkt, false);
    place_l_entry(t, sa, bkt, n - 1);
    for i in 0..n {
        let v = sa[i];
        if v > 0 {
            sa[i] = !v;
            place_l_entry(t, sa, bkt, (v - 1) as usize);
        } else if v < 0 {
            sa[i] = !v;
        }
    }

    fill_buckets_i32(counts, bkt, true);
    for i in (0..n).rev() {
        let v = sa[i];
        if v > 0 {
            place_s_entry(t, sa, bkt, (v - 1) as usize);
        } else if v < 0 {
            sa[i] = !v;
        }
    }
}

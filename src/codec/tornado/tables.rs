use std::borrow::Cow;

#[derive(Debug, Copy, Clone)]
pub(super) struct Table {
    pub start: usize,
    pub width: u8,
    pub count: u32,
}

fn item(data: &[u8], pos: usize, w: usize) -> u32 {
    let mut bytes = [0u8; 4];
    bytes[..w].copy_from_slice(&data[pos..pos + w]);
    u32::from_le_bytes(bytes)
}

fn step(data: &[u8], pos: usize, w: usize) -> i32 {
    let delta = item(data, pos + w, w).wrapping_sub(item(data, pos, w));
    let shift = 32 - 8 * w;
    ((delta << shift) as i32) >> shift
}

const SAMPLE: usize = 48;

struct Pattern {
    start: usize,
    width: usize,
    low: i32,
    high: i32,
    savings: i32,
}

fn estimate(data: &[u8], start: usize, w: usize) -> Option<Pattern> {
    let bound = [0, 40, 4096, 65536, 2097152][w];
    let mut low = i32::MAX;
    let mut high = i32::MIN;
    let mut changes = 0;
    for i in 0..SAMPLE - 1 {
        let d = step(data, start + i * w, w);
        if d.unsigned_abs() > bound {
            return None;
        }
        low = low.min(d);
        high = high.max(d);
        changes += usize::from(d != 0);
    }
    if changes < SAMPLE / 2 || high - low > [0, 32, 768, 8192, 131072][w] {
        return None;
    }
    let mut raw = [0u8; 256];
    let mut coded = [0u8; 256];
    let mut score = 0;
    for i in 0..SAMPLE - 1 {
        let pos = start + i * w;
        let d = step(data, pos, w).to_le_bytes();
        for (&a, &b) in data[pos..pos + w].iter().zip(&d) {
            raw[a as usize] += 1;
            coded[b as usize] += 1;
            score += coded[b as usize].ilog2() as i32 - raw[a as usize].ilog2() as i32;
        }
    }
    if score < 56 {
        return None;
    }
    let margin = ((high - low) / 3).max(1);
    Some(Pattern {
        start,
        width: w,
        low: low - margin,
        high: high + margin,
        savings: score * 12 / w as i32
            - (low.unsigned_abs().max(high.unsigned_abs()) + 1).ilog2() as i32 * 32
            - (high - low + 1).ilog2() as i32 * 64,
    })
}

fn detect(data: &[u8], p: usize) -> Option<Pattern> {
    let mut best = None;
    for w in 1..=4 {
        let end = (p + w).min((data.len() + 1).saturating_sub(SAMPLE * w));
        for start in p..end {
            let Some(proposal) = estimate(data, start, w) else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|pattern: &Pattern| pattern.savings < proposal.savings)
            {
                best = Some(proposal);
            }
        }
    }
    best
}

fn locate(data: &[u8], window: usize) -> Vec<Table> {
    let mut tables = Vec::new();
    let mut p = 0;
    let mut floor = 0;
    while p + SAMPLE <= data.len() {
        let Some(pattern) = detect(data, p) else {
            p += 48;
            continue;
        };
        let w = pattern.width;
        let fits = |pos| (pattern.low..=pattern.high).contains(&step(data, pos, w));
        let mut start = pattern.start;
        while start >= floor + w && fits(start - w) {
            start -= w;
        }
        let mut end = pattern.start + SAMPLE * w;
        while end + w <= data.len() && fits(end - w) {
            end += w;
        }
        let limit = (window / w).max(SAMPLE);
        while end - start >= w * SAMPLE {
            let count = ((end - start) / w).min(limit);
            tables.push(Table {
                start,
                width: w as u8,
                count: count as u32,
            });
            start += count * w;
        }
        floor = end;
        p = end;
    }
    tables
}

pub(super) fn filter(data: &[u8], window: usize) -> (Cow<'_, [u8]>, Vec<Table>) {
    let tables = locate(data, window);
    if tables.is_empty() {
        return (Cow::Borrowed(data), tables);
    }
    let mut coded = data.to_vec();
    for t in &tables {
        let w = t.width as usize;
        for i in 1..t.count as usize {
            let pos = t.start + i * w;
            let d = step(data, pos - w, w).to_le_bytes();
            coded[pos..pos + w].copy_from_slice(&d[..w]);
        }
    }
    (Cow::Owned(coded), tables)
}

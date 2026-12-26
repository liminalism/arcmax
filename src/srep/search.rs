use std::io::{Read, Seek, SeekFrom};

use super::{allocation, reserve, Method, OutputMode, Result, Run, SrepConfig};

const PAGE: usize = 64 << 10;
const MIB: usize = 1 << 20;

#[derive(Clone, Copy, Default)]
struct Entry {
    tag: u64,
    position: u64,
}

type Bucket = [Entry; 4];

impl SrepConfig {
    fn budget(&self) -> usize {
        if self.dict_size != 0 {
            return self.dict_size;
        }
        match self.method {
            Method::M0 | Method::M3 => 64 * MIB,
            Method::M1 => 8 * MIB,
            Method::M2 => 16 * MIB,
            Method::M4 => 128 * MIB,
            Method::M5 => 256 * MIB,
        }
    }

    pub fn encoder_memory(&self) -> u64 {
        self.workspace(
            self.block_size as u64,
            self.budget().max(size_of::<Bucket>()),
        )
    }

    pub fn encoder_memory_for(&self, input_bytes: u64) -> u64 {
        let (buckets, _) = Strategy::new(self).dictionary(self, input_bytes);
        self.workspace(input_bytes, buckets * size_of::<Bucket>())
    }

    fn workspace(&self, input_bytes: u64, dictionary: usize) -> u64 {
        let block = (self.block_size as u64).min(input_bytes);
        let minimum = self.min_match.max(17) as u64;
        let entry = size_of::<Run>() as u64;
        let current = (block / minimum).saturating_mul(2 * entry);
        let plan = match self.output_mode {
            OutputMode::IoLz => 0,
            OutputMode::IndexLz | OutputMode::FutureLz => {
                let matches = input_bytes / minimum;
                let blocks = input_bytes.div_ceil(block.max(1));
                matches
                    .saturating_mul(6 * entry)
                    .saturating_add(blocks.saturating_mul(96))
            }
        };
        block
            .saturating_add(dictionary as u64)
            .saturating_add(current)
            .saturating_add(plan)
            .saturating_add((PAGE + 16384) as u64)
    }
}

struct Strategy {
    step: usize,
    chunked: bool,
    min: usize,
    reach: u64,
    probes: usize,
}

impl Strategy {
    fn new(config: &SrepConfig) -> Self {
        let min = config.min_match.max(17);
        let chunk = config.chunk_len.clamp(64, 65536).min(min.max(64));
        let (step, chunked, probes) = match config.method {
            Method::M0 => ((min / 4).min(config.budget()), false, 2),
            Method::M1 => (chunk / 2, true, 1),
            Method::M2 => (chunk / 4, true, 2),
            Method::M3 => (min / 4, false, 2),
            Method::M4 => (min / 8, false, 3),
            Method::M5 => (min / 10, false, 4),
        };
        let reach = if config.method == Method::M0 {
            config.budget() as u64
        } else {
            u64::MAX
        };
        Self {
            step: if chunked { step } else { step.clamp(1, 256) },
            chunked,
            min,
            reach,
            probes,
        }
    }

    fn dictionary(&self, config: &SrepConfig, size: u64) -> (usize, bool) {
        if config.block_size < self.min || size < self.min as u64 {
            return (1, false);
        }
        let factor = if self.chunked { 1 } else { 2 };
        let slots = size.min(self.reach) / self.step as u64;
        let desired = (slots / 4) * factor;
        let cap = config.budget() / size_of::<Bucket>();
        let count = desired.min(cap as u64).max(1) as usize;
        (
            count,
            config.method != Method::M0 && slots > count as u64 * 4,
        )
    }

    fn boundary(&self, data: &[u8]) -> usize {
        let first = (self.step / 3).max(16);
        let limit = data.len().min(self.step * 4);
        if limit <= first {
            return limit;
        }
        let threshold = u32::MAX / (self.step - first).max(1) as u32;
        for (i, bytes) in data[first - 4..limit].windows(4).enumerate() {
            if rank(bytes) <= threshold {
                return first + i;
            }
        }
        limit
    }

    fn whole(&self, data: &[u8], len: usize, first: usize) -> usize {
        if len < first {
            return 0;
        }
        let mut n = first;
        while n < len {
            let next = n + self.boundary(&data[n..]);
            if next > len {
                break;
            }
            n = next;
        }
        n
    }
}

#[inline]
fn rank(bytes: &[u8]) -> u32 {
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    (word ^ 0x526713ef).wrapping_mul(0x9e3779b1)
}

fn anchor(data: &[u8], n: usize) -> usize {
    let mut best = u32::MAX;
    for (i, bytes) in data[..n + 3].windows(4).enumerate() {
        best = best.min((rank(bytes) & 0xffffff00) | i as u32);
    }
    (best & 255) as usize
}

#[inline]
fn tag(bytes: &[u8]) -> u64 {
    let mut h = (bytes.len() as u64).wrapping_mul(0x517cc1b727220a95);
    for word in bytes.as_chunks::<8>().0 {
        let x = u64::from_le_bytes(*word);
        h = (h.rotate_left(23) ^ x).wrapping_mul(0x9e3779b97f4a7c15);
    }
    (h ^ (h >> 29)).wrapping_mul(0xd6e8feb86659fd93) | 1
}

#[derive(Default)]
struct Cache {
    base: u64,
    bytes: Vec<u8>,
}

struct Block<'a, R> {
    input: &'a mut R,
    origin: u64,
    start: u64,
    data: &'a [u8],
    cache: &'a mut Cache,
}

impl<R: Read + Seek> Block<'_, R> {
    fn load(&mut self, at: u64, backward: bool) -> Result<()> {
        let cache = &mut self.cache;
        if at >= cache.base && at - cache.base < cache.bytes.len() as u64 {
            return Ok(());
        }
        let sequential = at == cache.base + cache.bytes.len() as u64;
        let (lookback, span) = match (backward, sequential) {
            (true, _) => (PAGE - 1, PAGE),
            (false, true) => (0, PAGE),
            (false, false) => (1024, 4096),
        };
        cache.base = at.saturating_sub(lookback as u64);
        let len = (self.start - cache.base).min(span as u64) as usize;
        let extra = len.saturating_sub(cache.bytes.len());
        reserve(&mut cache.bytes, extra, "source window")?;
        cache.bytes.resize(len, 0);
        self.input.seek(SeekFrom::Start(self.origin + cache.base))?;
        self.input.read_exact(&mut cache.bytes)?;
        Ok(())
    }

    fn forward(&mut self, mut src: u64, dest: usize) -> Result<usize> {
        let mut n = 0;
        while src < self.start && dest + n < self.data.len() {
            self.load(src, false)?;
            let previous = &self.cache.bytes[(src - self.cache.base) as usize..];
            let same = common(previous, &self.data[dest + n..]);
            n += same;
            if same < previous.len() {
                return Ok(n);
            }
            src += same as u64;
        }
        if dest + n < self.data.len() {
            n += common(
                &self.data[(src - self.start) as usize..],
                &self.data[dest + n..],
            );
        }
        Ok(n)
    }

    fn backward(&mut self, mut src: u64, dest: usize, floor: usize) -> Result<usize> {
        let mut n = 0;
        while src > 0 && n < dest - floor {
            let previous = if src > self.start {
                &self.data[..(src - self.start) as usize]
            } else {
                self.load(src - 1, true)?;
                &self.cache.bytes[..(src - self.cache.base) as usize]
            };
            let same = suffix(previous, &self.data[floor..dest - n]);
            n += same;
            if same < previous.len() {
                break;
            }
            src -= same as u64;
        }
        Ok(n)
    }

    fn verify(
        &mut self,
        src: u64,
        dest: usize,
        floor: usize,
        chunk: usize,
        plan: &Strategy,
    ) -> Result<Option<Run>> {
        let mut right = self.forward(src, dest)?;
        if right < 8 {
            return Ok(None);
        }
        let left = if plan.chunked {
            if right < plan.min {
                return Ok(None);
            }
            right = plan.whole(&self.data[dest..], right, chunk);
            0
        } else {
            self.backward(src, dest, floor)?
        };
        if left + right < plan.min {
            return Ok(None);
        }
        Ok(Some(Run {
            src: src - left as u64,
            dest: self.start + (dest - left) as u64,
            len: (left + right) as u32,
        }))
    }
}

fn common(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut i = 0;
    while i + 64 <= n && a[i..i + 64] == b[i..i + 64] {
        i += 64;
    }
    while i < n && a[i] == b[i] {
        i += 1;
    }
    i
}

fn suffix(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut i = 0;
    while i + 32 <= n && a[a.len() - i - 32..a.len() - i] == b[b.len() - i - 32..b.len() - i] {
        i += 32;
    }
    while i < n && a[a.len() - i - 1] == b[b.len() - i - 1] {
        i += 1;
    }
    i
}

pub(super) struct Search {
    table: Vec<Bucket>,
    sample_history: bool,
    plan: Strategy,
    cache: Cache,
}

impl Search {
    pub fn new(config: &SrepConfig, size: u64) -> Result<Self> {
        let plan = Strategy::new(config);
        let (count, sample_history) = plan.dictionary(config, size);
        let mut table = Vec::new();
        table
            .try_reserve_exact(count)
            .map_err(|_| allocation::<Bucket>("match dictionary", count))?;
        table.resize(count, Bucket::default());
        Ok(Self {
            table,
            sample_history,
            plan,
            cache: Cache::default(),
        })
    }

    pub fn find<R: Read + Seek>(
        &mut self,
        input: &mut R,
        origin: u64,
        start: u64,
        data: &[u8],
        runs: &mut Vec<Run>,
    ) -> Result<()> {
        let plan = &self.plan;
        let mut block = Block {
            input,
            origin,
            start,
            data,
            cache: &mut self.cache,
        };
        let width = (plan.min / 8).clamp(16, 64);
        let mut cursor = 0;
        let mut floor = 0;
        while cursor + width <= data.len() && data.len() - floor >= plan.min {
            let (point, step) = if plan.chunked {
                (cursor, plan.boundary(&data[cursor..]))
            } else {
                let step = plan.step.min(data.len() - cursor - width + 1);
                (cursor + anchor(&data[cursor..], step), step)
            };
            let key_len = if plan.chunked { width.min(step) } else { width };
            let key = tag(&data[point..point + key_len]);
            let index = ((key as u128 * self.table.len() as u128) >> 64) as usize;
            let bucket = &mut self.table[index];
            let candidates = *bucket;
            let position = start + point as u64;
            bucket.rotate_right(1);
            bucket[0] = Entry { tag: key, position };
            if self.sample_history && candidates[3].tag as u32 > candidates[2].tag as u32 {
                bucket[3] = candidates[3];
            }
            cursor += step;
            let Some(found) = best_match(&mut block, plan, &candidates, key, point, step, floor)?
            else {
                continue;
            };
            reserve(runs, 1, "match list")?;
            runs.push(found);
            floor = (found.end() - start) as usize;
            cursor = cursor.max(floor);
        }
        Ok(())
    }
}

fn best_match<R: Read + Seek>(
    block: &mut Block<R>,
    plan: &Strategy,
    candidates: &Bucket,
    key: u64,
    point: usize,
    step: usize,
    floor: usize,
) -> Result<Option<Run>> {
    let mut best = None;
    let mut attempts = 0;
    for entry in candidates {
        if entry.tag != key || block.start + point as u64 - entry.position > plan.reach {
            continue;
        }
        attempts += 1;
        if let Some(run) = block.verify(entry.position, point, floor, step, plan)? {
            if best.is_none_or(|prev: Run| run.len > prev.len) {
                best = Some(run);
            }
        }
        if attempts == plan.probes {
            break;
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_scales_and_respects_budget() {
        for method in [
            Method::M0,
            Method::M1,
            Method::M2,
            Method::M3,
            Method::M4,
            Method::M5,
        ] {
            let config = SrepConfig {
                method,
                ..Default::default()
            };
            let small = Search::new(&config, 10_000).unwrap();
            assert!(std::mem::size_of_val(small.table.as_slice()) < 10_000);
            assert!(config.encoder_memory_for(10_000) < 128 * 1024);
            let capped = SrepConfig {
                dict_size: 4096,
                ..config
            };
            let large = Search::new(&capped, u64::MAX).unwrap();
            assert!(std::mem::size_of_val(large.table.as_slice()) <= 4096);
            assert!(capped.encoder_memory_for(u64::MAX) <= capped.encoder_memory());
        }
    }
}

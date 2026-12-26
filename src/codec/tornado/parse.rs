use super::emit::Tokens;
use super::finder::{common, Finder, Hit, Hits};
use super::format::{Recent, DIST, LENGTH, REPEAT, SYMBOLS};
use super::{EntropyKind, ParserKind, TornadoOptions};
use crate::error::Result;

pub(super) struct Parser<'a> {
    data: &'a [u8],
    finder: Finder,
    min: usize,
    adaptive: bool,
    stop: usize,
    kind: ParserKind,
    hits: Hits,
    alternatives: bool,
    span: usize,
    paths: Vec<Path>,
    trace: Vec<Hit>,
}

fn score(len: usize, d: u32, reused: bool) -> i32 {
    let extra = if reused { 0 } else { d.ilog2() as i32 + 4 };
    (len.min(1000000) as i32 - 1) * 6 - extra
}

impl<'a> Parser<'a> {
    pub fn new(
        data: &'a [u8],
        options: &TornadoOptions,
        min: usize,
        window: usize,
        filtered: bool,
    ) -> Self {
        Self {
            data,
            finder: Finder::new(options, data.len(), window),
            min,
            adaptive: matches!(
                options.entropy,
                EntropyKind::Huffman | EntropyKind::Arithmetic
            ),
            stop: options.fast_bytes.clamp(8, 1024),
            kind: options.parser,
            alternatives: options.hash_row_width >= 48,
            span: match (options.hash_row_width >= 48, filtered) {
                (true, true) => 2048,
                (true, false) => 8192,
                (false, _) => 4096,
            },
            hits: Hits::new(),
            paths: Vec::new(),
            trace: Vec::new(),
        }
    }

    pub fn range(
        &mut self,
        writer: &mut dyn Tokens,
        recent: &mut Recent,
        start: usize,
        end: usize,
    ) -> Result<()> {
        match self.kind {
            ParserKind::Greedy => self.scan(writer, recent, start, end, false),
            ParserKind::Lazy => self.scan(writer, recent, start, end, true),
            ParserKind::Optimal if self.alternatives => self.plan::<2>(writer, recent, start, end),
            ParserKind::Optimal => self.plan::<1>(writer, recent, start, end),
        }
    }

    #[inline]
    fn best(&mut self, p: usize, end: usize, recent: Recent) -> (i32, Hit) {
        self.finder.probe(self.data, p, end, &mut self.hits, true);
        let mut best = Hit {
            len: 1,
            distance: 0,
        };
        let mut gain = -1;
        for &hit in self.hits.list() {
            let value = score(hit.len, hit.distance, false);
            if hit.len >= self.min && value > gain {
                best = hit;
                gain = value;
            }
        }
        if !self.adaptive {
            return (gain, best);
        }
        for &d in &recent.0 {
            if d == 0 || d as usize > p || self.data[p] != self.data[p - d as usize] {
                continue;
            }
            let len = common(self.data, p, p - d as usize, 1, end - p);
            let value = score(len, d, true);
            if len >= self.min && value > gain {
                best = Hit { len, distance: d };
                gain = value;
            }
        }
        (gain, best)
    }

    fn scan(
        &mut self,
        writer: &mut dyn Tokens,
        recent: &mut Recent,
        mut p: usize,
        end: usize,
        lazy: bool,
    ) -> Result<()> {
        let mut saved = None;
        while p < end {
            let (value, hit) = saved.take().unwrap_or_else(|| self.best(p, end, *recent));
            if hit.distance == 0 {
                writer.literal(self.data[p])?;
                p += 1;
                continue;
            }
            let look = lazy && hit.len < self.stop && p + 1 < end;
            if look {
                let next = self.best(p + 1, end, *recent);
                if next.0 > value + 2 {
                    writer.literal(self.data[p])?;
                    saved = Some(next);
                    p += 1;
                    continue;
                }
            }
            writer.copy(hit.len, hit.distance, recent)?;
            self.finder.skip(
                self.data,
                p + 1 + usize::from(look),
                p + hit.len,
                &mut self.hits,
            );
            p += hit.len;
        }
        Ok(())
    }

    fn plan<const N: usize>(
        &mut self,
        writer: &mut dyn Tokens,
        recent: &mut Recent,
        mut start: usize,
        end: usize,
    ) -> Result<()> {
        let mut prices = [0u16; SYMBOLS];
        while start < end {
            writer.prices(&mut prices);
            let size = (end - start).min(self.span);
            self.paths.clear();
            self.paths.resize((size + 1) * N, Path::default());
            self.paths[0].cost = 0;
            self.paths[0].recent = *recent;
            let (steps, tail) = self.explore::<N>(start, end, &prices);
            self.backtrack::<N>(steps);
            for hit in self.trace.iter().rev().chain(tail.as_ref()) {
                if hit.distance == 0 {
                    writer.literal(self.data[start])?;
                } else {
                    writer.copy(hit.len, hit.distance, recent)?;
                }
                start += hit.len;
            }
        }
        Ok(())
    }

    fn backtrack<const N: usize>(&mut self, mut index: usize) {
        self.trace.clear();
        while index >= N {
            let path = self.paths[index];
            self.trace.push(path.hit);
            index = (index / N - path.hit.len) * N + path.origin as usize;
        }
    }

    fn explore<const N: usize>(
        &mut self,
        start: usize,
        end: usize,
        prices: &[u16; SYMBOLS],
    ) -> (usize, Option<Hit>) {
        let size = self.paths.len() / N - 1;
        let mut i = 0;
        while i < size {
            let p = start + i;
            self.finder.probe(self.data, p, end, &mut self.hits, true);
            let Some(choice) = self.expand::<N>(i, p, end, prices) else {
                i += 1;
                continue;
            };
            let len = choice.hit.len;
            self.finder.skip(self.data, p + 1, p + len, &mut self.hits);
            if i + len > size {
                return (i * N + choice.origin as usize, Some(choice.hit));
            }
            i += len;
            self.paths[i * N] = choice;
        }
        (size * N, None)
    }

    #[inline]
    fn expand<const N: usize>(
        &mut self,
        i: usize,
        p: usize,
        end: usize,
        prices: &[u16; SYMBOLS],
    ) -> Option<Path> {
        for origin in 0..N {
            let from = self.paths[i * N + origin];
            if from.cost == u32::MAX {
                break;
            }
            let mut moves = Moves::<N> {
                data: self.data,
                p,
                end,
                min: self.min,
                prices,
                origin: origin as u8,
                from,
                dest: &mut self.paths[i * N..],
                long: Path::default(),
                stop: self.stop,
                adaptive: self.adaptive,
            };
            moves.try_literal();
            if self.adaptive {
                moves.try_recent();
            }
            moves.try_hits(self.hits.list());
            if moves.long.hit.len >= self.stop {
                return Some(moves.long);
            }
        }
        None
    }
}

#[derive(Clone, Copy)]
struct Path {
    hit: Hit,
    origin: u8,
    cost: u32,
    recent: Recent,
}

impl Default for Path {
    fn default() -> Self {
        Self {
            hit: Hit::default(),
            origin: 0,
            cost: u32::MAX,
            recent: Recent::default(),
        }
    }
}

const LENGTH_SLOTS: [u8; 1024] = {
    let mut slots = [0; 1024];
    let mut i = 0;
    let mut slot = 0;
    while i < slots.len() {
        let value = i + if i > 100 { 4 } else { 0 };
        while slot < 15 && LENGTH.base[slot + 1] <= value as u32 {
            slot += 1;
        }
        slots[i] = slot as u8;
        i += 1;
    }
    slots
};

struct Moves<'a, const N: usize> {
    adaptive: bool,
    origin: u8,
    data: &'a [u8],
    p: usize,
    end: usize,
    min: usize,
    prices: &'a [u16; SYMBOLS],
    from: Path,
    dest: &'a mut [Path],
    long: Path,
    stop: usize,
}

impl<const N: usize> Moves<'_, N> {
    #[inline]
    fn offer(&mut self, len: usize, distance: u32, price: u32, recent: Recent) {
        let cost = self.from.cost + price;
        let index = len * N;
        let path = Path {
            hit: Hit { len, distance },
            cost,
            recent,
            origin: self.origin,
        };
        if N == 1 {
            if cost < self.dest[index].cost {
                self.dest[index] = path;
            }
            return;
        }
        let best = self.dest[index];
        if cost < best.cost {
            if recent.0[0] != best.recent.0[0] {
                self.dest[index + 1] = best;
            }
            self.dest[index] = path;
        } else if cost < self.dest[index + 1].cost && recent.0[0] != best.recent.0[0] {
            self.dest[index + 1] = path;
        }
    }

    #[inline]
    fn try_literal(&mut self) {
        self.offer(
            1,
            0,
            self.prices[self.data[self.p] as usize] as u32,
            self.from.recent,
        );
    }

    #[inline]
    fn try_recent(&mut self) {
        for (i, d) in self.from.recent.0.into_iter().enumerate() {
            if d == 0 || d as usize > self.p || self.data[self.p] != self.data[self.p - d as usize]
            {
                continue;
            }
            if i == 0 {
                self.offer(1, d, self.prices[REPEAT] as u32, self.from.recent);
            }
            let len = common(self.data, self.p, self.p - d as usize, 1, self.end - self.p);
            if len < self.min || self.from.recent.0[..i].contains(&d) {
                continue;
            }
            let mut next = self.from.recent;
            next.select(i);
            self.series(Hit { len, distance: d }, self.min, i, next);
        }
    }

    #[inline]
    fn try_hits(&mut self, hits: &[Hit]) {
        let mut first = self.min;
        for &hit in hits {
            if hit.len < first || self.from.recent.0.contains(&hit.distance) {
                continue;
            }
            let mut next = self.from.recent;
            if self.adaptive {
                next.push(hit.distance);
            }
            self.series(hit, first, DIST.slot(hit.distance - 1) + 4, next);
            first = hit.len + 1;
        }
    }

    #[inline]
    fn series(&mut self, hit: Hit, first: usize, index: usize, next: Recent) {
        if hit.len >= self.stop {
            if hit.len > self.long.hit.len {
                self.long = Path {
                    hit,
                    recent: next,
                    origin: self.origin,
                    cost: self.from.cost,
                };
            }
            return;
        }
        let extra = if index >= 4 {
            DIST.bits[index - 4] as u32 * 64
        } else {
            0
        };
        for len in first..=hit.len.min(self.dest.len() / N - 1) {
            let delta = len - self.min;
            let slot = LENGTH_SLOTS[delta] as usize;
            let price =
                self.prices[256 + 16 * index + slot] as u32 + 64 * LENGTH.bits[slot] as u32 + extra;
            self.offer(len, hit.distance, price, next);
        }
    }
}

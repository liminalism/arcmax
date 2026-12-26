use super::{Hash3Mode, MatchFinderKind, TornadoOptions};

#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Hit {
    pub len: usize,
    pub distance: u32,
}

pub(super) struct Hits {
    entries: [Hit; 64],
    count: usize,
    longest: usize,
}

impl Hits {
    pub fn new() -> Self {
        Self {
            entries: [Hit::default(); 64],
            count: 0,
            longest: 0,
        }
    }

    #[inline]
    fn record(&mut self, len: usize, d: usize) {
        if len <= self.longest {
            return;
        }
        self.longest = len;
        self.entries[self.count.min(63)] = Hit {
            len,
            distance: d as u32,
        };
        self.count = (self.count + 1).min(64);
    }

    pub fn list(&self) -> &[Hit] {
        &self.entries[..self.count]
    }
}

#[inline]
pub(super) fn word(data: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(data[i..i + 4].try_into().unwrap())
}

#[inline]
fn wide(data: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(data[i..i + 8].try_into().unwrap())
}

#[inline]
pub(super) fn common(data: &[u8], p: usize, q: usize, mut len: usize, limit: usize) -> usize {
    while len + 8 <= limit {
        let diff = wide(data, p + len) ^ wide(data, q + len);
        if diff != 0 {
            return len + (diff.trailing_zeros() as usize >> 3);
        }
        len += 8;
    }
    while len < limit && data[p + len] == data[q + len] {
        len += 1;
    }
    len
}

#[inline]
pub(super) fn hash(key: u32, shift: u32) -> usize {
    (key.wrapping_mul(0x9e3779b1) >> shift) as usize
}

pub(super) fn buckets(bytes: usize, n: usize, width: usize) -> usize {
    let wanted = (bytes / 4 / width).min(n.saturating_mul(2) / width).max(2);
    1 << wanted.ilog2()
}

fn row_bytes(budget: usize, n: usize, width: usize, cycled: bool) -> u64 {
    buckets(budget, n, width) as u64 * (4 * width as u64 + u64::from(cycled && width > 1))
}

pub(super) fn memory_usage(options: &TornadoOptions, n: usize) -> u64 {
    let width = options.hash_row_width.clamp(1, 255);
    let main = match options.match_finder {
        MatchFinderKind::NonCaching => row_bytes(options.hash_size, n, 1, false),
        MatchFinderKind::Caching { cycled, .. } => row_bytes(options.hash_size, n, width, cycled),
        MatchFinderKind::BinaryTree { .. } => {
            row_bytes(options.hash_size, n, 1, false) + 8 * n as u64
        }
    };
    let bytes = options.aux_hash_size;
    let aux = row_bytes(
        bytes.min(1 << 26),
        n,
        options.aux_hash_row_width.clamp(1, 32),
        false,
    );
    main + match options.hash3_mode {
        Hash3Mode::Disabled => 0,
        Hash3Mode::Hash3 => aux,
        Hash3Mode::Hash2 => aux + 4 * buckets(bytes, n, 1).min(65536) as u64,
    }
}

struct Rows {
    entries: Vec<u32>,
    next: Vec<u8>,
    width: usize,
    shift: u32,
}

impl Rows {
    fn new(bytes: usize, n: usize, width: usize, cycled: bool) -> Self {
        let count = buckets(bytes, n, width);
        Self {
            entries: vec![0; count * width],
            next: if cycled && width > 1 {
                vec![0; count]
            } else {
                Vec::new()
            },
            width,
            shift: 32 - count.ilog2(),
        }
    }

    #[inline]
    fn add(&mut self, key: u32, p: usize) {
        let index = hash(key, self.shift);
        let start = index * self.width;
        if self.width == 1 {
            self.entries[start] = p as u32 + 1;
            return;
        }
        if self.next.is_empty() {
            self.entries
                .copy_within(start..start + self.width - 1, start + 1);
            self.entries[start] = p as u32 + 1;
            return;
        }
        let i = self.next[index];
        let dest = if i == 0 {
            self.width - 1
        } else {
            i as usize - 1
        };
        self.next[index] = dest as u8;
        self.entries[start + dest] = p as u32 + 1;
    }

    #[inline]
    fn visit(&self, key: u32, probe: &Probe<'_>, hits: &mut Hits, min: usize) {
        let index = hash(key, self.shift);
        let start = index * self.width;
        let row = &self.entries[start..start + self.width];
        let split = if self.next.is_empty() {
            0
        } else {
            self.next[index] as usize
        };
        for &v in row[split..].iter().chain(&row[..split]) {
            if v <= probe.floor as u32 || hits.longest >= probe.stop {
                break;
            }
            let q = v as usize - 1;
            if probe.data[q + hits.longest] != probe.data[probe.p + hits.longest] {
                continue;
            }
            let len = common(probe.data, probe.p, q, 0, probe.limit);
            if len >= min {
                hits.record(len, probe.p - q);
            }
        }
    }
}

struct Forest {
    roots: Rows,
    links: Vec<[u32; 2]>,
    budget: usize,
    prefix: usize,
}

struct Probe<'a> {
    data: &'a [u8],
    p: usize,
    floor: usize,
    limit: usize,
    stop: usize,
}

impl Forest {
    fn insert(
        &mut self,
        key: u32,
        probe: &Probe<'_>,
        hits: &mut Hits,
        minimum: usize,
        search: bool,
    ) {
        let p = probe.p;
        let bucket = hash(key, self.roots.shift);
        let mut candidate = self.roots.entries[bucket];
        self.roots.entries[bucket] = p as u32 + 1;
        let size = self.links.len();
        let root = p % size;
        let mut tails = [(root, 0), (root, 1)];
        let mut shared = [0, 0];
        let cap = self.prefix.min(probe.data.len() - p);
        for _ in 0..self.budget {
            if candidate <= probe.floor as u32 {
                break;
            }
            let q = candidate as usize - 1;
            let len = common(probe.data, p, q, shared[0].min(shared[1]), cap);
            let children = self.links[q % size];
            if search && len.min(probe.limit) >= minimum && len.min(probe.limit) > hits.longest {
                hits.record(
                    if len == cap && len < probe.limit {
                        common(probe.data, p, q, len, probe.limit)
                    } else {
                        len.min(probe.limit)
                    },
                    p - q,
                );
            }
            if len == cap {
                self.close(tails, children);
                return;
            }
            let side = usize::from(probe.data[q + len] > probe.data[p + len]);
            let (parent, edge) = tails[side];
            self.links[parent][edge] = candidate;
            tails[side] = (q % size, side ^ 1);
            shared[side] = len;
            candidate = children[side ^ 1];
        }
        self.close(tails, [0, 0]);
    }

    fn close(&mut self, tails: [(usize, usize); 2], children: [u32; 2]) {
        for ((node, edge), child) in tails.into_iter().zip(children) {
            self.links[node][edge] = child;
        }
    }
}

enum Index {
    Flat(Rows),
    Sorted(Forest),
}

pub(super) struct Finder {
    main: Index,
    pairs: Vec<u32>,
    triples: Option<Rows>,
    minimum: usize,
    window: usize,
    stop: usize,
    step: usize,
}

impl Finder {
    pub fn new(options: &TornadoOptions, n: usize, window: usize) -> Self {
        let depth = options.hash_row_width.clamp(1, 255);
        let bytes = options.hash_size;
        let (minimum, main) = match options.match_finder {
            MatchFinderKind::NonCaching => (4, Index::Flat(Rows::new(bytes, n, 1, false))),
            MatchFinderKind::Caching { min_len, cycled } => {
                (min_len, Index::Flat(Rows::new(bytes, n, depth, cycled)))
            }
            MatchFinderKind::BinaryTree { min_len } => (
                min_len,
                Index::Sorted(Forest {
                    roots: Rows::new(bytes, n, 1, false),
                    links: vec![[0; 2]; n.min(window + 1)],
                    budget: depth,
                    prefix: options.fast_bytes.clamp(8, 1024),
                }),
            ),
        };
        let triples = (options.hash3_mode != Hash3Mode::Disabled).then(|| {
            Rows::new(
                options.aux_hash_size.min(1 << 26),
                n,
                options.aux_hash_row_width.clamp(1, 32),
                false,
            )
        });
        let pairs = if options.hash3_mode == Hash3Mode::Hash2 {
            vec![0; buckets(options.aux_hash_size, n, 1).min(65536)]
        } else {
            Vec::new()
        };
        Self {
            main,
            pairs,
            triples,
            minimum: minimum.clamp(2, 7),
            window,
            stop: options.fast_bytes.clamp(8, 1024),
            step: options.update_step.max(1),
        }
    }

    pub fn skip(&mut self, data: &[u8], start: usize, end: usize, hits: &mut Hits) {
        for p in (start..end).step_by(self.step) {
            self.probe(data, p, data.len(), hits, false);
        }
    }

    #[inline]
    pub fn probe(&mut self, data: &[u8], p: usize, end: usize, hits: &mut Hits, search: bool) {
        hits.count = 0;
        hits.longest = 0;
        if p + 8 > data.len() {
            return;
        }
        let limit = end - p;
        let probe = Probe {
            data,
            p,
            floor: p.saturating_sub(self.window),
            limit,
            stop: self.stop.min(limit),
        };
        let first = word(data, p);
        if !self.pairs.is_empty() {
            let i = first as usize & (self.pairs.len() - 1);
            let v = self.pairs[i];
            self.pairs[i] = p as u32 + 1;
            if search
                && limit >= 2
                && v > probe.floor as u32
                && word(data, v as usize - 1) as u16 == first as u16
            {
                hits.record(2, p + 1 - v as usize);
            }
        }
        if let Some(triples) = &mut self.triples {
            let key = first & 0xffffff;
            if search && limit >= 3 {
                triples.visit(key, &probe, hits, 3);
            }
            triples.add(key, p);
        }
        let key = match self.minimum {
            2 => first & 65535,
            3 => first & 0xffffff,
            4 => first,
            n => {
                first
                    ^ ((wide(data, p) >> 32) as u32 & ((1 << ((n - 4) * 8)) - 1))
                        .wrapping_mul(0xb5436b35)
            }
        };
        match &mut self.main {
            Index::Flat(rows) => {
                if search && limit >= self.minimum {
                    rows.visit(key, &probe, hits, self.minimum);
                }
                rows.add(key, p);
            }
            Index::Sorted(tree) => tree.insert(key, &probe, hits, self.minimum, search),
        }
    }
}

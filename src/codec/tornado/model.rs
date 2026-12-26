use super::format::SYMBOLS;

fn age(c: u64, f: u64) -> u64 {
    c - (c / f).max(u64::from(c > 1))
}

pub(super) const TOTAL: usize = 1 << 14;

pub(super) struct Frequencies {
    pub starts: [u16; SYMBOLS + 1],
    live: [u16; SYMBOLS],
    remaining: u16,
}

impl Frequencies {
    pub fn new() -> Self {
        let mut model = Self {
            starts: [0; SYMBOLS + 1],
            live: std::array::from_fn(|i| {
                (TOTAL / SYMBOLS + usize::from(i < TOTAL % SYMBOLS)) as u16
            }),
            remaining: 0,
        };
        model.refresh();
        model
    }

    #[inline]
    pub fn interval(&self, symbol: usize) -> (u32, u32) {
        let lo = self.starts[symbol];
        (lo as u32, (self.starts[symbol + 1] - lo) as u32)
    }

    #[inline]
    pub fn observe(&mut self, symbol: usize) -> bool {
        self.live[symbol] += 1;
        self.remaining -= 1;
        if self.remaining != 0 {
            return false;
        }
        self.refresh();
        true
    }

    #[inline(never)]
    fn refresh(&mut self) {
        let mut total = 0;
        for (end, live) in self.starts[1..].iter_mut().zip(&mut self.live) {
            total += *live;
            *end = total;
            let next = age(*live as u64, 6) as u16;
            self.remaining += *live - next;
            *live = next;
        }
        debug_assert_eq!(total as usize, TOTAL);
    }
}

pub(super) const ROOT: usize = SYMBOLS * 2 - 2;
pub(super) type Tree = [[u16; 2]; SYMBOLS - 1];

pub(super) struct Counts(pub [u64; SYMBOLS]);

impl Counts {
    pub fn new() -> Self {
        Self([1; SYMBOLS])
    }

    pub fn build(&mut self, mode: usize) -> Tree {
        let mut order: [usize; SYMBOLS + 2] = std::array::from_fn(|i| i.min(SYMBOLS));
        order[..SYMBOLS].sort_unstable_by_key(|&i| (self.0[i], i));
        let mut weights = [u64::MAX; ROOT + 2];
        weights[..SYMBOLS].copy_from_slice(&self.0);
        order[SYMBOLS..].fill(ROOT + 1);
        let mut leaf = 0;
        let mut branch = SYMBOLS;
        let mut children = [[0u16; 2]; SYMBOLS - 1];
        for (i, pair) in children.iter_mut().enumerate() {
            let a = order[leaf];
            let b = order[leaf + 1];
            let (left, right) = if weights[b] < weights[branch] {
                leaf += 2;
                (a, b)
            } else if weights[a] > weights[branch + 1] {
                branch += 2;
                (branch - 2, branch - 1)
            } else {
                leaf += 1;
                branch += 1;
                (a, branch - 1)
            };
            weights[SYMBOLS + i] = weights[left] + weights[right];
            *pair = [left as u16, right as u16];
        }
        let factor = [2, 3, 4, 6, 8, 10, 12, 16][mode];
        for c in &mut self.0 {
            *c = age(*c, factor);
        }
        children
    }
}

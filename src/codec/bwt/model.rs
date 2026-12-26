use std::sync::OnceLock;

use crate::codec::bitcoder::{BitCoder, Decoder, Encoder};

const INPUTS: usize = 5;
const FLAG_RATE: [u32; INPUTS] = [5, 5, 5, 5, 5];
const TREE_RATE: [u32; INPUTS] = [4, 3, 4, 6, 2];
const MIX_RATE: u32 = 13;
const WEIGHT_LIMIT: i32 = 1 << 19;
const APM_RATE: u32 = 6;
const PAIR_HASH_BITS: u32 = 18;
const KNOTS: usize = 33;

struct Tables {
    squash: [u16; 4096],
    stretch: [i16; 4096],
    step: [i32; 256],
    apm: [u16; KNOTS],
}

fn exp_exact(x: f64) -> f64 {
    let small = x / 256.0;
    let mut term = 1.0;
    let mut sum = 1.0;
    for k in 1..12 {
        term *= small / f64::from(k);
        sum += term;
    }
    for _ in 0..8 {
        sum *= sum;
    }
    sum
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let squash: [u16; 4096] = std::array::from_fn(|i| {
            let logit = (i as f64 - 2048.0) / 256.0;
            (65536.0 / (1.0 + exp_exact(-logit))).clamp(16.0, 65520.0) as u16
        });
        let mut at = 0;
        let stretch = std::array::from_fn(|p| {
            let target = (p as u32) << 4 | 8;
            while at < 4095 && u32::from(squash[at]) < target {
                at += 1;
            }
            (at as i32 - 2048).clamp(-2047, 2047) as i16
        });
        Tables {
            stretch,
            step: std::array::from_fn(|n| 327_680 / (10 * n as i32 + 16)),
            apm: std::array::from_fn(|k| squash[(k * 128).min(4095)]),
            squash,
        }
    })
}

#[derive(Clone, Copy)]
struct Counter {
    p: u16,
    seen: u16,
}

impl Counter {
    #[inline(always)]
    fn update(&mut self, tables: &Tables, target: i32, rate: u32) {
        let step = tables.step[usize::from(self.seen & 0xFF)].max(32_768 >> rate);
        self.seen += u16::from(self.seen < 255);
        let p = i32::from(self.p);
        self.p = (p + ((((target - p) >> 1) * step) >> 14)).clamp(16, 65_519) as u16;
    }
}

struct Mixer {
    counters: Vec<Counter>,
    weights: Vec<[i32; INPUTS]>,
    apm: Vec<[u16; KNOTS]>,
    rates: [u32; INPUTS],
}

impl Mixer {
    fn new(counters: usize, weight_sets: usize, apms: usize, rates: [u32; INPUTS]) -> Self {
        Self {
            counters: vec![Counter { p: 1 << 15, seen: 0 }; counters],
            weights: vec![[21_500; INPUTS]; weight_sets],
            apm: vec![tables().apm; apms],
            rates,
        }
    }

    #[inline(always)]
    fn code(
        &mut self,
        coder: &mut impl BitCoder,
        t: &Tables,
        slots: [usize; INPUTS],
        weight_set: usize,
        apm: usize,
        bit: u32,
    ) -> u32 {
        let weights = &mut self.weights[weight_set];
        let mut logits = [0i32; INPUTS];
        let mut dot = 0i32;
        for k in 0..INPUTS {
            logits[k] = i32::from(t.stretch[usize::from(self.counters[slots[k]].p >> 4)]);
            dot += (logits[k] * weights[k]) >> 4;
        }
        let x = ((dot >> 12).clamp(-2047, 2047) + 2048) as usize;
        let mixed = t.squash[x];

        let (knot, frac) = (x >> 7, (x & 127) as u32);
        let curve = &mut self.apm[apm];
        let refined =
            (u32::from(curve[knot]) * (128 - frac) + u32::from(curve[knot + 1]) * frac) >> 7;
        let bit = coder.code(bit, ((u32::from(mixed) + refined) >> 1).clamp(32, 65_503));

        let target = if bit == 1 { 65_535 } else { 0 };
        let err = (target - i32::from(mixed)) >> 4;
        for k in 0..INPUTS {
            let delta = (logits[k] * err + (1 << (MIX_RATE - 1))) >> MIX_RATE;
            weights[k] = (weights[k] + delta).clamp(-WEIGHT_LIMIT, WEIGHT_LIMIT);
            self.counters[slots[k]].update(t, target, self.rates[k]);
        }
        let near = &mut curve[knot + usize::from(frac >= 64)];
        *near = (i32::from(*near) + ((target - i32::from(*near)) >> APM_RATE)) as u16;
        bit
    }
}

struct Model {
    tables: &'static Tables,
    flags: Mixer,
    tree: Mixer,
    c1: usize,
    c2: usize,
    run: u32,
    prev_run: usize,
    last_run: [u8; 256],
    flag_history: usize,
}

const FLAG_BANK: usize = 1 << 16;
const TREE_C1: usize = 256;
const TREE_C2: usize = TREE_C1 + (1 << 16);
const TREE_PAIR: usize = TREE_C2 + (1 << 16);
const TREE_FAST: usize = TREE_PAIR + (1 << PAIR_HASH_BITS);

fn run_bucket(run: u32) -> usize {
    match run {
        0..=5 => run as usize,
        6..=7 => 6,
        8..=10 => 7,
        11..=14 => 8,
        15..=20 => 9,
        21..=30 => 10,
        31..=50 => 11,
        51..=90 => 12,
        91..=180 => 13,
        181..=500 => 14,
        _ => 15,
    }
}

impl Model {
    fn new() -> Self {
        Self {
            tables: tables(),
            flags: Mixer::new(5 * FLAG_BANK, 128, 4096, FLAG_RATE),
            tree: Mixer::new(TREE_FAST + 256, 4 * 256, 4 * 256, TREE_RATE),
            c1: 0,
            c2: 0,
            run: 0,
            prev_run: 0,
            last_run: [0; 256],
            flag_history: 0,
        }
    }

    #[inline(always)]
    fn code(&mut self, coder: &mut impl BitCoder, byte: u8) -> u8 {
        let (c1, c2) = (self.c1, self.c2);
        let bucket = run_bucket(self.run);
        let history = self.flag_history & 0xFF;
        let pair = ((c1 << 8 | c2) as u32).wrapping_mul(0x9E37_79B1);

        let slots = [
            c1 << 4 | bucket,
            FLAG_BANK + (bucket << 8 | history),
            2 * FLAG_BANK + ((pair >> 16) as usize & 0xFFF8 | bucket.min(7)),
            3 * FLAG_BANK
                + (self.prev_run << 8 | bucket << 4 | usize::from(self.last_run[c1])),
            4 * FLAG_BANK + (c2 << 8 | c1),
        ];
        let weight_set = bucket << 3 | (history.count_ones() as usize).min(7);
        let same = u32::from(usize::from(byte) == c1);
        let same = self
            .flags
            .code(coder, self.tables, slots, weight_set, c1 << 4 | bucket, same);
        self.flag_history = self.flag_history << 1 | same as usize;
        if same == 1 {
            self.run = self.run.saturating_add(1);
            return c1 as u8;
        }

        let run_class = match self.run {
            0 => 0,
            1 => 1,
            2..=6 => 2,
            _ => 3,
        };
        let pair_row = TREE_PAIR + ((pair >> (32 - PAIR_HASH_BITS)) as usize & !0xFF);
        let mut node = 1usize;
        for shift in (0..8).rev() {
            let slots = [
                node,
                TREE_C1 + (c1 << 8 | node),
                TREE_C2 + (c2 << 8 | node),
                pair_row + node,
                TREE_FAST + node,
            ];
            let set = run_class << 8 | node;
            let bit = u32::from(byte >> shift & 1);
            let bit = self.tree.code(coder, self.tables, slots, set, set, bit);
            node = node << 1 | bit as usize;
        }

        self.last_run[c1] = bucket as u8;
        self.prev_run = bucket;
        self.c2 = c1;
        self.c1 = node & 0xFF;
        self.run = 0;
        self.c1 as u8
    }
}

pub const MAX_EXPANSION: usize = 16_384;

pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut model = Model::new();
    let mut coder = Encoder::with_capacity(data.len() / 3 + 16);
    for &b in data {
        model.code(&mut coder, b);
    }
    coder.finish()
}

pub fn decode(payload: &[u8], out: &mut [u8]) {
    let mut model = Model::new();
    let mut coder = Decoder::new(payload);
    for slot in out {
        *slot = model.code(&mut coder, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_pinned() {
        let t = tables();
        let mut h = crc32fast::Hasher::new();
        t.squash.iter().for_each(|v| h.update(&v.to_le_bytes()));
        t.stretch.iter().for_each(|v| h.update(&v.to_le_bytes()));
        t.step.iter().for_each(|v| h.update(&v.to_le_bytes()));
        assert_eq!(h.finalize(), 2_987_737_608);
    }

    #[test]
    fn long_runs_stay_under_the_expansion_bound() {
        let data = vec![0u8; 8 << 20];
        let coded = encode(&data);
        assert!(data.len() / coded.len() < MAX_EXPANSION, "{}", coded.len());
        let mut back = vec![1u8; data.len()];
        decode(&coded, &mut back);
        assert!(back == data);
    }
}

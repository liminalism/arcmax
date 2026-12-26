use super::error;
use super::range::{Coder, Decoder, Encoder};
use super::ranking::Ranking;
use crate::error::Result;

const END: usize = 256;
const HALF: u16 = 1024;
const MAX_LOG: usize = 22;

#[derive(Clone, Copy)]
struct Counts([u32; 4]);

impl Counts {
    #[inline]
    fn update(&mut self, class: usize, limit: u32, round: u32) {
        self.0[class] += 2;
        if self.0.iter().sum::<u32>() > limit {
            for count in &mut self.0 {
                *count = (*count + round) >> 1;
            }
        }
    }
}

struct Model {
    prev: usize,
    ranks: usize,
    lengths: usize,
    group: usize,
    global: Counts,
    by_symbol: [Counts; 256],
    by_history: [Counts; 1024],
    unary: [u16; 6],
    by_group: [[u16; 6]; 7],
    suffix: [[u16; 128]; 7],
    length_class: [[u16; MAX_LOG + 1]; 64],
    length_symbol: [[u16; MAX_LOG + 1]; 256],
    low: [[u16; MAX_LOG]; MAX_LOG + 1],
}

#[inline]
fn update(p: &mut u16, bit: u32, rate: u32) {
    if bit == 0 {
        *p += (2048 - *p) >> rate;
    } else {
        *p -= *p >> rate;
    }
}

#[inline]
fn decision(coder: &mut impl Coder, p: &mut u16, rate: u32, value: u32) -> Result<u32> {
    let bit = coder.bit(u32::from(*p), value)?;
    update(p, bit, rate);
    Ok(bit)
}

#[inline]
fn mixed(
    coder: &mut impl Coder,
    a: &mut u16,
    b: &mut u16,
    rates: (u32, u32),
    value: bool,
) -> Result<bool> {
    let bit = coder.bit(u32::from(*a + *b) >> 1, u32::from(value))?;
    update(a, bit, rates.0);
    update(b, bit, rates.1);
    Ok(bit != 0)
}

impl Model {
    fn new() -> Self {
        Self {
            prev: 0,
            ranks: 0,
            lengths: 0,
            group: 0,
            global: Counts([1; 4]),
            by_symbol: [Counts([0; 4]); 256],
            by_history: [Counts([0; 4]); 1024],
            unary: [HALF; 6],
            by_group: [[HALF; 6]; 7],
            suffix: [[HALF; 128]; 7],
            length_class: [[HALF; MAX_LOG + 1]; 64],
            length_symbol: [[HALF; MAX_LOG + 1]; 256],
            low: [[HALF; MAX_LOG]; MAX_LOG + 1],
        }
    }

    #[inline]
    fn rank(&mut self, coder: &mut impl Coder, value: usize) -> Result<usize> {
        let s = &mut self.by_symbol[self.prev];
        let h = &mut self.by_history[self.ranks * 4 + (self.lengths & 3)];
        let weights = std::array::from_fn(|i| self.global.0[i] + s.0[i] + h.0[i]);
        let class = coder.class(weights, value.min(3))?;
        self.global.update(class, 58, 1);
        s.update(class, 62, 0);
        h.update(class, 204, 0);
        self.ranks = (self.ranks << 2 | class) & 255;
        if class < 3 {
            return Ok(class);
        }

        let mut g = 0;
        while g < 6
            && mixed(
                coder,
                &mut self.unary[g],
                &mut self.by_group[self.group][g],
                (4, 6),
                value > (1 << (g + 2)),
            )?
        {
            g += 1;
        }
        self.group = g;
        let mut node = 1;
        for shift in (0..=g).rev() {
            let bit = (value.wrapping_sub(1) >> shift) & 1;
            let actual = decision(coder, &mut self.suffix[g][node], 7, bit as u32)?;
            node = node * 2 + actual as usize;
        }
        Ok(node + 1)
    }

    #[inline]
    fn length(&mut self, coder: &mut impl Coder, symbol: u8, value: usize) -> Result<usize> {
        self.prev = symbol as usize;
        let context = self.lengths * 4 + (self.ranks & 3);
        let a = &mut self.length_class[context];
        let b = &mut self.length_symbol[self.prev];
        let mut k = 0;
        while mixed(coder, &mut a[k], &mut b[k], (6, 3), value >= 2 << k)? {
            k += 1;
            if k > MAX_LOG {
                return Err(error("run exponent exceeds 22"));
            }
        }
        self.lengths = ((self.lengths << 1) | usize::from(k >= 2)) & 15;
        let mut length = 1;
        for j in 0..k {
            let bit = (value >> (k - j - 1)) & 1;
            let actual = decision(coder, &mut self.low[k][j], 6, bit as u32)?;
            length = length * 2 + actual as usize;
        }
        Ok(length)
    }
}

pub(super) fn encode<const MTF: bool>(column: &[u8]) -> Result<Vec<u8>> {
    let mut model = Model::new();
    let mut ranking = Ranking::<MTF>::new();
    let mut coder = Encoder::new();
    let mut pos = 0;
    while pos < column.len() {
        let symbol = column[pos];
        let start = pos;
        pos += 1;
        while pos < column.len() && column[pos] == symbol {
            pos += 1;
        }
        let rank = ranking.rank(symbol);
        model.rank(&mut coder, rank as usize)?;
        ranking.use_rank(rank);
        model.length(&mut coder, symbol, pos - start)?;
    }
    model.rank(&mut coder, END)?;
    Ok(coder.finish())
}

pub(super) fn decode<const MTF: bool>(body: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut coder = Decoder::new(body)?;
    let mut model = Model::new();
    let mut ranking = Ranking::<MTF>::new();
    let mut column = Vec::new();
    loop {
        let rank = model.rank(&mut coder, 0)?;
        if rank == END {
            break;
        }
        if column.len() == size || rank == 255 && !column.is_empty() {
            return Err(error("invalid run rank or extra run"));
        }
        let symbol = ranking.use_rank(rank as u8);
        let length = model.length(&mut coder, symbol, 0)?;
        if length > size - column.len() {
            return Err(error("run exceeds transform size"));
        }
        column.resize(column.len() + length, symbol);
    }
    if column.len() != size {
        return Err(error("short transform"));
    }
    coder.finish()?;
    Ok(column)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_exponent_and_maximum_run() {
        let mut writer = Encoder::new();
        let mut model = Model::new();
        let lengths = (1..=MAX_LOG)
            .flat_map(|k| [(1 << k) - 1, 1 << k])
            .chain([super::super::block::LIMIT]);
        for n in lengths.clone() {
            model.length(&mut writer, 0, n).unwrap();
        }
        let body = writer.finish();
        let mut reader = Decoder::new(&body).unwrap();
        let mut model = Model::new();
        for n in lengths {
            assert_eq!(model.length(&mut reader, 0, 0).unwrap(), n);
        }
        reader.finish().unwrap();
    }

    #[test]
    fn run_boundaries() {
        let mut data = Vec::new();
        for k in 1..=16 {
            data.extend(std::iter::repeat_n(0, (1 << k) - 1));
            data.extend(std::iter::repeat_n(1, 1 << k));
        }
        data.extend([123, 124, 124]);
        for coded in [
            encode::<true>(&data).unwrap(),
            encode::<false>(&data).unwrap(),
        ] {
            assert_eq!(coded.first(), Some(&0));
        }
        assert_eq!(
            decode::<true>(&encode::<true>(&data).unwrap(), data.len()).unwrap(),
            data
        );
        assert_eq!(
            decode::<false>(&encode::<false>(&data).unwrap(), data.len()).unwrap(),
            data
        );
    }
}

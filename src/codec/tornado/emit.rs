use std::io::Write;

use crate::error::Result;

use super::format::{Recent, Slots, DIST, END, FIXED, LENGTH, REBUILD, REPEAT, SYMBOLS};
use super::model::{Counts, Frequencies, ROOT};

pub(super) struct Output<'a> {
    writer: &'a mut dyn Write,
    buffer: Vec<u8>,
    written: u64,
}

impl<'a> Output<'a> {
    pub fn new(writer: &'a mut dyn Write) -> Self {
        Self {
            writer,
            buffer: Vec::with_capacity(65536),
            written: 0,
        }
    }

    #[inline]
    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if self.buffer.len() + bytes.len() > self.buffer.capacity() {
            self.flush()?;
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    #[inline(never)]
    pub fn flush(&mut self) -> Result<u64> {
        self.writer.write_all(&self.buffer)?;
        self.written += self.buffer.len() as u64;
        self.buffer.clear();
        Ok(self.written)
    }
}

pub(super) trait Tokens {
    fn literal(&mut self, b: u8) -> Result<()>;
    fn copy(&mut self, len: usize, d: u32, recent: &mut Recent) -> Result<()>;
    fn table(&mut self, _width: u8, _count: u32, _recent: &mut Recent) -> Result<()> {
        unreachable!()
    }
    fn prices(&self, prices: &mut [u16; SYMBOLS]) {
        prices.fill(9 * 64);
    }
    fn finish(self) -> Result<()>;
}

pub(super) struct Bytes<'a, 'b> {
    output: &'a mut Output<'b>,
    data: [u8; 164],
    kinds: u32,
    used: usize,
    shift: u8,
    min: usize,
}

impl<'a, 'b> Bytes<'a, 'b> {
    pub fn new(output: &'a mut Output<'b>, min: usize) -> Self {
        Self {
            output,
            data: [0; 164],
            kinds: 0,
            used: 4,
            shift: 0,
            min,
        }
    }

    fn group(&mut self) -> Result<()> {
        self.data[..4].copy_from_slice(&self.kinds.to_le_bytes());
        self.output.bytes(&self.data[..self.used])?;
        self.used = 4;
        self.shift = 0;
        self.kinds = 0;
        Ok(())
    }

    #[inline]
    fn token(&mut self, kind: u32) -> Result<()> {
        self.kinds |= kind << self.shift;
        self.shift += 2;
        if self.shift == 32 {
            self.group()?;
        }
        Ok(())
    }

    #[inline]
    fn put<const N: usize>(&mut self, v: u32) {
        self.data[self.used..self.used + N].copy_from_slice(&v.to_le_bytes()[..N]);
        self.used += N;
    }
}

impl Tokens for Bytes<'_, '_> {
    #[inline]
    fn literal(&mut self, b: u8) -> Result<()> {
        self.put::<1>(b as u32);
        self.token(0)
    }

    #[inline]
    fn copy(&mut self, len: usize, d: u32, _: &mut Recent) -> Result<()> {
        let l = (len - self.min) as u32;
        if d < 4096 && l < 16 {
            self.put::<2>(d | (l << 12));
            return self.token(1);
        }
        if d < 262144 && l < 64 {
            self.put::<3>(d | (l << 18));
            return self.token(2);
        }
        if d >= (1 << 24) {
            self.put::<1>(255);
            self.put::<1>(d >> 24);
        }
        if l >= 254 {
            self.put::<1>(254);
            self.put::<3>(l >> 8);
        }
        self.put::<1>(l);
        self.put::<3>(d);
        self.token(3)
    }

    fn finish(mut self) -> Result<()> {
        self.copy(END, END as u32, &mut Recent::default())?;
        if self.shift != 0 {
            self.group()?;
        }
        Ok(())
    }
}

pub(super) struct Bits<'a, 'b> {
    output: &'a mut Output<'b>,
    value: u64,
    used: u8,
    min: usize,
}

impl<'a, 'b> Bits<'a, 'b> {
    pub fn new(output: &'a mut Output<'b>, min: usize) -> Self {
        Self {
            output,
            value: 0,
            used: 0,
            min,
        }
    }

    #[inline]
    fn put(&mut self, v: u32, n: u8) -> Result<()> {
        self.value |= (v as u64) << self.used;
        self.used += n;
        if self.used >= 32 {
            self.output.bytes(&(self.value as u32).to_le_bytes())?;
            self.value >>= 32;
            self.used -= 32;
        }
        Ok(())
    }

    fn pad(self) -> Result<()> {
        if self.used > 0 {
            self.output.bytes(&(self.value as u32).to_le_bytes())?;
        }
        self.output.bytes(&[0; 8])
    }
}

impl Tokens for Bits<'_, '_> {
    #[inline]
    fn literal(&mut self, b: u8) -> Result<()> {
        self.put(b as u32, 9)
    }

    #[inline]
    fn copy(&mut self, len: usize, d: u32, _: &mut Recent) -> Result<()> {
        let v = (len - self.min) as u32;
        let i = FIXED.slot(v);
        let j = DIST.slot(d);
        self.put((256 + 32 * i + j) as u32, 9)?;
        self.put(v - FIXED.base[i], FIXED.bits[i])?;
        self.put(d - DIST.base[j], DIST.bits[j])
    }

    fn finish(mut self) -> Result<()> {
        self.copy(END, END as u32, &mut Recent::default())?;
        self.pad()
    }
}

pub(super) trait Entropy {
    fn symbol(&mut self, s: usize) -> Result<()>;
    fn raw(&mut self, v: u32, n: u8) -> Result<()>;
    fn prices(&self, prices: &mut [u16; SYMBOLS]);
    fn finish(self) -> Result<()>;

    #[inline]
    fn extra<const N: usize>(&mut self, slots: &Slots<N>, slot: usize, v: u32) -> Result<()> {
        self.raw(v - slots.base[slot], slots.bits[slot])
    }
}

pub(super) struct Adaptive<E> {
    pub coder: E,
    pub min: usize,
}

impl<E: Entropy> Adaptive<E> {
    #[inline]
    fn explicit(&mut self, v: u32, d: u32, recent: &mut Recent) -> Result<()> {
        let i = LENGTH.slot(v);
        let j = DIST.slot(d - 1);
        recent.push(d);
        self.coder.symbol(320 + 16 * j + i)?;
        self.coder.extra(&LENGTH, i, v)?;
        self.coder.extra(&DIST, j, d - 1)
    }
}

impl<E: Entropy> Tokens for Adaptive<E> {
    #[inline]
    fn literal(&mut self, b: u8) -> Result<()> {
        self.coder.symbol(b as usize)
    }

    #[inline]
    fn copy(&mut self, len: usize, d: u32, recent: &mut Recent) -> Result<()> {
        if len == 1 {
            debug_assert_eq!(recent.0[0], d);
            return self.coder.symbol(REPEAT);
        }
        let delta = (len - self.min) as u32;
        let v = delta + if delta > 100 { 4 } else { 0 };
        let Some(index) = recent.0.iter().position(|&r| r == d) else {
            return self.explicit(v, d, recent);
        };
        recent.select(index);
        let slot = LENGTH.slot(v);
        self.coder.symbol(256 + index * 16 + slot)?;
        self.coder.extra(&LENGTH, slot, v)
    }

    fn table(&mut self, width: u8, count: u32, recent: &mut Recent) -> Result<()> {
        self.explicit(100 + width as u32, count, recent)
    }

    fn prices(&self, prices: &mut [u16; SYMBOLS]) {
        self.coder.prices(prices)
    }

    fn finish(mut self) -> Result<()> {
        self.explicit(
            (END - self.min + 4) as u32,
            END as u32,
            &mut Recent::default(),
        )?;
        self.coder.finish()
    }
}

pub(super) struct Huffman<'a, 'b> {
    bits: Bits<'a, 'b>,
    counts: Counts,
    codes: [(u32, u8); SYMBOLS],
    left: usize,
    period: usize,
}

impl<'a, 'b> Huffman<'a, 'b> {
    pub fn new(bits: Bits<'a, 'b>) -> Self {
        let mut model = Self {
            bits,
            counts: Counts::new(),
            codes: [(0, 0); SYMBOLS],
            left: 256,
            period: 256,
        };
        model.rebuild(0);
        model
    }

    #[inline(never)]
    fn rebuild(&mut self, mode: usize) {
        let tree = self.counts.build(mode);
        let mut paths = [(0u32, 0u8); ROOT + 1];
        for (id, pair) in tree.iter().enumerate().rev() {
            let (code, depth) = paths[id + SYMBOLS];
            paths[pair[0] as usize] = (code, depth + 1);
            paths[pair[1] as usize] = (code | (1 << depth), depth + 1);
        }
        self.codes.copy_from_slice(&paths[..SYMBOLS]);
    }

    #[inline(never)]
    fn update(&mut self) -> Result<()> {
        let (v, n) = self.codes[REBUILD];
        self.bits.put(v, n)?;
        let mode = 1;
        self.bits.put(mode, 3)?;
        self.rebuild(mode as usize);
        self.period = (self.period * 2).min(8192);
        self.left = self.period;
        Ok(())
    }
}

impl Entropy for Huffman<'_, '_> {
    #[inline]
    fn symbol(&mut self, s: usize) -> Result<()> {
        if self.left == 0 {
            self.update()?;
        }
        self.left -= 1;
        self.counts.0[s] += 1;
        let (v, n) = self.codes[s];
        self.bits.put(v, n)
    }

    #[inline]
    fn raw(&mut self, v: u32, n: u8) -> Result<()> {
        self.bits.put(v, n)
    }

    fn prices(&self, prices: &mut [u16; SYMBOLS]) {
        for (p, &(_, bits)) in prices.iter_mut().zip(&self.codes) {
            *p = bits as u16 * 64;
        }
    }

    fn finish(self) -> Result<()> {
        self.bits.pad()
    }
}

pub(super) struct Arithmetic<'a, 'b> {
    output: &'a mut Output<'b>,
    low: u64,
    range: u32,
    held: u8,
    followers: usize,
    model: Frequencies,
}

impl<'a, 'b> Arithmetic<'a, 'b> {
    pub fn new(output: &'a mut Output<'b>) -> Self {
        Self {
            output,
            low: 0,
            range: u32::MAX,
            held: 0,
            followers: 0,
            model: Frequencies::new(),
        }
    }

    #[inline]
    fn shift(&mut self) -> Result<()> {
        let head = (self.low >> 24) as u32;
        self.low = ((self.low as u32) << 8) as u64;
        if head == 255 {
            self.followers += 1;
            return Ok(());
        }
        let carry = (head >> 8) as u8;
        self.output.bytes(&[self.held.wrapping_add(carry)])?;
        while self.followers > 0 {
            self.output.bytes(&[255u8.wrapping_add(carry)])?;
            self.followers -= 1;
        }
        self.held = head as u8;
        Ok(())
    }

    #[inline]
    fn interval(&mut self, start: u32, size: u32, bits: u8) -> Result<()> {
        let unit = self.range >> bits;
        self.low += (unit * start) as u64;
        self.range = unit * size;
        while self.range < 1 << 24 {
            self.range <<= 8;
            self.shift()?;
        }
        Ok(())
    }
}

impl Entropy for Arithmetic<'_, '_> {
    #[inline]
    fn symbol(&mut self, s: usize) -> Result<()> {
        let (start, size) = self.model.interval(s);
        self.model.observe(s);
        self.interval(start, size, 14)
    }

    #[inline]
    fn raw(&mut self, v: u32, n: u8) -> Result<()> {
        match n {
            0 => Ok(()),
            1..=24 => self.interval(v, 1, n),
            _ => {
                self.interval(v & 32767, 1, 15)?;
                self.interval(v >> 15, 1, n - 15)
            }
        }
    }

    fn prices(&self, prices: &mut [u16; SYMBOLS]) {
        for (i, p) in prices.iter_mut().enumerate() {
            let (_, freq) = self.model.interval(i);
            *p = ((14.0 - (freq as f32).log2()) * 64.0) as u16;
        }
    }

    fn finish(mut self) -> Result<()> {
        for _ in 0..5 {
            self.shift()?;
        }
        Ok(())
    }
}

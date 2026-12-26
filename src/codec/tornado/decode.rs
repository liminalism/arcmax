use std::io::{Error, ErrorKind, Read, Write};

use crate::error::{ArcError, Result};

use super::format::{Recent, Slots, DIST, END, FIXED, LENGTH, REBUILD, REPEAT, SYMBOLS};
use super::history::History;
use super::model::{Counts, Frequencies, Tree, ROOT, TOTAL};
use super::{EntropyKind, TornadoHeader};

pub fn decompress<R: Read, W: Write>(input: &mut R, output: &mut W) -> Result<()> {
    decode_stream(input, output).map(|_| ())
}

pub(super) fn decode_stream(
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(u64, usize)> {
    let header = TornadoHeader::read(input)?;
    let mut history = History::new(output, header.window);
    let min = header.min_len as usize;
    match header.method {
        EntropyKind::Store | EntropyKind::Byte => byte_stream(input, &mut history, min)?,
        EntropyKind::Bit => fixed_stream(input, &mut history, min)?,
        EntropyKind::Huffman => adaptive_stream(Huffman::new(input), &mut history, min)?,
        EntropyKind::Arithmetic => adaptive_stream(Arithmetic::new(input)?, &mut history, min)?,
    }
    history.finish()
}

#[inline]
fn little<const N: usize>(input: &mut impl Read) -> Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes[..N])?;
    Ok(u32::from_le_bytes(bytes))
}

fn extended(input: &mut impl Read) -> Result<(u32, u32)> {
    let mut first = little::<1>(input)?;
    let mut high = 0;
    if first == 255 {
        high = little::<1>(input)? << 24;
        first = little::<1>(input)?;
    }
    let length = if first == 254 {
        (little::<3>(input)? << 8) | little::<1>(input)?
    } else {
        first
    };
    Ok((length, high | little::<3>(input)?))
}

fn byte_stream(input: &mut impl Read, out: &mut History<impl Write>, min: usize) -> Result<()> {
    loop {
        let mut kinds = little::<4>(input)?;
        for _ in 0..16 {
            let kind = kinds & 3;
            kinds >>= 2;
            let (l, d) = match kind {
                0 => {
                    out.literal(little::<1>(input)? as u8)?;
                    continue;
                }
                1 => {
                    let v = little::<2>(input)?;
                    (v >> 12, v & 4095)
                }
                2 => {
                    let v = little::<3>(input)?;
                    (v >> 18, v & 262143)
                }
                _ => extended(input)?,
            };
            if l > (END - min) as u32 {
                return Err(ArcError::InvalidArchive("oversized Tornado length"));
            }
            if d as usize == END && l as usize == END - min {
                return Ok(());
            }
            out.copy(d as usize, min + l as usize)?;
        }
    }
}

fn truncated() -> ArcError {
    Error::from(ErrorKind::UnexpectedEof).into()
}

struct Bits<R> {
    input: R,
    bits: u64,
    available: u8,
    padding: u8,
}

impl<R: Read> Bits<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            bits: 0,
            available: 0,
            padding: 0,
        }
    }

    #[inline]
    fn refill(&mut self) -> Result<()> {
        if self.padding != 0 {
            return Err(truncated());
        }
        let mut word = [0; 4];
        let mut count = 0;
        while count < word.len() {
            match self.input.read(&mut word[count..]) {
                Ok(0) => break,
                Ok(n) => count += n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        self.padding = 32 - 8 * count as u8;
        self.bits |= u64::from(u32::from_le_bytes(word)) << self.available;
        self.available += 32;
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        if self.available < self.padding {
            return Err(truncated());
        }
        Ok(())
    }

    #[inline]
    fn take(&mut self, n: u8) -> Result<u32> {
        if self.available < n {
            self.refill()?;
        }
        let v = self.bits as u32 & ((1 << n) - 1);
        self.drop_bits(n);
        Ok(v)
    }

    #[inline]
    fn drop_bits(&mut self, n: u8) {
        self.bits >>= n;
        self.available -= n;
    }
}

fn fixed_stream(input: &mut impl Read, out: &mut History<impl Write>, min: usize) -> Result<()> {
    let mut bits = Bits::new(input);
    loop {
        let v = bits.take(9)?;
        if v < 256 {
            out.literal(v as u8)?;
            continue;
        }
        let l = (v as usize >> 5) - 8;
        let d = v as usize & 31;
        let len = min + (FIXED.base[l] + bits.take(FIXED.bits[l])?) as usize;
        let distance = (DIST.base[d] + bits.take(DIST.bits[d])?) as usize;
        if len == END && distance == END {
            return bits.finish();
        }
        out.copy(distance, len)?;
    }
}

trait Symbols {
    fn symbol(&mut self) -> Result<usize>;
    fn raw(&mut self, bits: u8) -> Result<u32>;

    fn finish(&self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn value<const N: usize>(&mut self, slots: &Slots<N>, i: usize) -> Result<u32> {
        Ok(slots.base[i] + self.raw(slots.bits[i])?)
    }
}

fn adaptive_stream(
    mut source: impl Symbols,
    out: &mut History<impl Write>,
    min: usize,
) -> Result<()> {
    let mut recent = Recent::default();
    loop {
        let s = source.symbol()?;
        if s < 256 {
            out.literal(s as u8)?;
            continue;
        }
        if s == REPEAT {
            out.copy(recent.0[0] as usize, 1)?;
            continue;
        }
        if s >= REBUILD {
            return Err(ArcError::InvalidArchive("reserved Tornado symbol"));
        }
        let v = source.value(&LENGTH, s & 15)? as usize;
        let index = (s - 256) >> 4;
        let d = if index < 4 {
            recent.select(index)
        } else {
            let d = 1 + source.value(&DIST, index - 4)?;
            recent.push(d);
            d
        };
        if (101..=104).contains(&v) {
            out.table(v - 100, d)?;
            continue;
        }
        let len = min + v - if v > 104 { 4 } else { 0 };
        if len == END && d as usize == END {
            return source.finish();
        }
        out.copy(d as usize, len)?;
    }
}

const PREFIX: usize = 10;
const ENTRIES: usize = 1 << PREFIX;

struct Huffman<R> {
    bits: Bits<R>,
    counts: Counts,
    tree: Tree,
    lookup: [(u16, u8); ENTRIES],
}

impl<R: Read> Huffman<R> {
    fn new(input: R) -> Self {
        let mut model = Self {
            bits: Bits::new(input),
            counts: Counts::new(),
            tree: [[0; 2]; SYMBOLS - 1],
            lookup: [(0, 0); ENTRIES],
        };
        model.rebuild(0);
        model
    }

    #[inline(never)]
    fn rebuild(&mut self, mode: usize) {
        self.tree = self.counts.build(mode);
        for (prefix, entry) in self.lookup.iter_mut().enumerate() {
            let mut node = ROOT;
            let mut depth = 0;
            while node >= SYMBOLS && depth < PREFIX {
                node = self.tree[node - SYMBOLS][(prefix >> depth) & 1] as usize;
                depth += 1;
            }
            *entry = (node as u16, depth as u8);
        }
    }

    #[inline]
    fn next(&mut self) -> Result<usize> {
        let (mut node, mut n) = self.lookup[self.bits.bits as usize & (ENTRIES - 1)];
        if n > self.bits.available {
            self.bits.refill()?;
            (node, n) = self.lookup[self.bits.bits as usize & (ENTRIES - 1)];
        }
        self.bits.drop_bits(n);
        self.walk(node as usize)
    }

    #[inline]
    fn walk(&mut self, mut node: usize) -> Result<usize> {
        while node >= SYMBOLS {
            node = self.tree[node - SYMBOLS][self.bits.take(1)? as usize] as usize;
        }
        Ok(node)
    }
}

impl<R: Read> Symbols for Huffman<R> {
    #[inline]
    fn symbol(&mut self) -> Result<usize> {
        loop {
            let s = self.next()?;
            if s != REBUILD {
                self.counts.0[s] += 1;
                return Ok(s);
            }
            let mode = self.bits.take(3)?;
            self.rebuild(mode as usize);
        }
    }

    #[inline]
    fn raw(&mut self, bits: u8) -> Result<u32> {
        self.bits.take(bits)
    }

    fn finish(&self) -> Result<()> {
        self.bits.finish()
    }
}

struct Arithmetic<R> {
    input: R,
    code: u32,
    range: u32,
    frequencies: Frequencies,
    lookup: [u16; TOTAL],
}

impl<R: Read> Arithmetic<R> {
    fn new(mut input: R) -> Result<Self> {
        let mut bytes = [0; 5];
        input.read_exact(&mut bytes)?;
        let mut model = Self {
            input,
            code: u32::from_be_bytes(bytes[1..].try_into().unwrap()),
            range: u32::MAX,
            frequencies: Frequencies::new(),
            lookup: [0; TOTAL],
        };
        model.index();
        Ok(model)
    }

    #[inline(never)]
    fn index(&mut self) {
        for (s, pair) in self.frequencies.starts.windows(2).enumerate() {
            self.lookup[pair[0] as usize..pair[1] as usize].fill(s as u16);
        }
    }

    #[inline]
    fn scale(&mut self, bits: u8) -> Result<u32> {
        self.range >>= bits;
        let k = self.code / self.range;
        if k >= 1 << bits {
            return Err(ArcError::InvalidArchive(
                "invalid Tornado arithmetic interval",
            ));
        }
        Ok(k)
    }

    #[inline]
    fn advance(&mut self, start: u32, size: u32) -> Result<()> {
        self.code -= start * self.range;
        self.range *= size;
        while self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8) | little::<1>(&mut self.input)?;
        }
        Ok(())
    }

    #[inline]
    fn uniform(&mut self, bits: u8) -> Result<u32> {
        let k = self.scale(bits)?;
        self.advance(k, 1)?;
        Ok(k)
    }
}

impl<R: Read> Symbols for Arithmetic<R> {
    #[inline]
    fn symbol(&mut self) -> Result<usize> {
        let k = self.scale(14)?;
        let s = self.lookup[k as usize] as usize;
        let (start, size) = self.frequencies.interval(s);
        self.advance(start, size)?;
        if self.frequencies.observe(s) {
            self.index();
        }
        Ok(s)
    }

    #[inline]
    fn raw(&mut self, bits: u8) -> Result<u32> {
        match bits {
            0 => Ok(0),
            1..=24 => self.uniform(bits),
            _ => Ok(self.uniform(15)? | (self.uniform(bits - 15)? << 15)),
        }
    }
}

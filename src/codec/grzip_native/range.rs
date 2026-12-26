use super::error;
use crate::error::Result;

const FLOOR: u32 = 1 << 24;

pub(super) trait Coder {
    fn class(&mut self, counts: [u32; 4], value: usize) -> Result<usize>;
    fn bit(&mut self, probability: u32, value: u32) -> Result<u32>;
}

pub(super) struct Encoder {
    low: u64,
    width: u32,
    held: u8,
    pending: usize,
    bytes: Vec<u8>,
}

impl Encoder {
    pub(super) fn new() -> Self {
        Self {
            low: 0,
            width: u32::MAX,
            held: 0,
            pending: 0,
            bytes: Vec::new(),
        }
    }

    #[inline]
    fn shift(&mut self) {
        let carry = (self.low >> 32) as u8;
        let word = self.low as u32;
        let high = (word >> 24) as u8;
        if carry == 0 && high == 255 {
            self.pending += 1;
        } else {
            self.bytes.push(self.held.wrapping_add(carry));
            if self.pending != 0 {
                self.bytes
                    .extend(std::iter::repeat_n(255u8.wrapping_add(carry), self.pending));
                self.pending = 0;
            }
            self.held = high;
        }
        self.low = (word << 8) as u64;
    }

    #[inline]
    fn select(&mut self, start: u32, width: u32) {
        self.low += start as u64;
        self.width = width;
        while self.width < FLOOR {
            self.width <<= 8;
            self.shift();
        }
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        self.low += u64::from(self.width >> 1);
        for _ in 0..5 {
            self.shift();
        }
        self.bytes
    }
}

impl Coder for Encoder {
    #[inline]
    fn class(&mut self, counts: [u32; 4], value: usize) -> Result<usize> {
        let unit = self.width / counts.iter().sum::<u32>();
        let start: u32 = counts[..value].iter().sum();
        self.select(start * unit, counts[value] * unit);
        Ok(value)
    }

    #[inline]
    fn bit(&mut self, probability: u32, value: u32) -> Result<u32> {
        let unit = self.width >> 11;
        let split = unit * probability;
        if value == 0 {
            self.select(0, split);
        } else {
            self.select(split, (unit << 11) - split);
        }
        Ok(value)
    }
}

pub(super) struct Decoder<'a> {
    code: u32,
    width: u32,
    bytes: std::slice::Iter<'a, u8>,
}

impl<'a> Decoder<'a> {
    pub(super) fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 5 || data[0] != 0 {
            return Err(error("invalid range prefix"));
        }
        Ok(Self {
            code: u32::from_be_bytes(data[1..5].try_into().unwrap()),
            width: u32::MAX,
            bytes: data[5..].iter(),
        })
    }

    #[inline]
    fn select(&mut self, start: u32, width: u32) -> Result<()> {
        self.code -= start;
        self.width = width;
        while self.width < FLOOR {
            let &byte = self
                .bytes
                .next()
                .ok_or_else(|| error("truncated range stream"))?;
            self.code = (self.code << 8) | u32::from(byte);
            self.width <<= 8;
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        if self.bytes.len() != 0 {
            return Err(error("trailing range bytes"));
        }
        Ok(())
    }
}

impl Coder for Decoder<'_> {
    #[inline]
    fn class(&mut self, counts: [u32; 4], _: usize) -> Result<usize> {
        let unit = self.width / counts.iter().sum::<u32>();
        let mut start = 0;
        for (value, count) in counts.into_iter().enumerate() {
            let width = unit * count;
            if self.code < start + width {
                self.select(start, width)?;
                return Ok(value);
            }
            start += width;
        }
        Err(error("class outside range"))
    }

    #[inline]
    fn bit(&mut self, probability: u32, _: u32) -> Result<u32> {
        let unit = self.width >> 11;
        let total = unit << 11;
        if self.code >= total {
            return Err(error("bit outside range"));
        }
        let split = unit * probability;
        if self.code < split {
            self.select(0, split)?;
            Ok(0)
        } else {
            self.select(split, total - split)?;
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_across_pending_bytes() {
        let mut writer = Encoder::new();
        writer.held = 42;
        writer.low = 0xffff1234;
        writer.shift();
        writer.shift();
        assert_eq!(writer.pending, 2);
        writer.low += 1 << 32;
        writer.shift();
        assert_eq!(writer.bytes, [43, 0, 0]);
        assert_eq!(writer.held, 0x12);
    }
}

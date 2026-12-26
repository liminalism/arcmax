use std::io;

use super::invalid;

struct Parameter {
    average: u64,
    width: u32,
}

impl Parameter {
    fn new() -> Self {
        Self {
            average: 1 << 14,
            width: 10,
        }
    }

    #[inline]
    fn update(&mut self, value: u32) -> io::Result<()> {
        self.average = self.average + u64::from(value) - (self.average >> 4);
        let lower = 16u64 << self.width;
        if self.width != 0 && self.average < lower {
            self.width -= 1;
        } else if self.average > 2 * lower {
            if self.width == 26 {
                return Err(invalid("Rice width exceeds 26"));
            }
            self.width += 1;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Pack {
    bytes: Vec<u8>,
    word: u64,
    used: u32,
}

impl Pack {
    #[inline]
    fn push(&mut self, field: u64, width: u32) {
        self.word |= field << self.used;
        self.used += width;
        if self.used >= 32 {
            self.bytes
                .extend_from_slice(&(self.word as u32).to_le_bytes());
            self.word >>= 32;
            self.used -= 32;
        }
    }

    fn long_code(&mut self, unary: u32, low: u64, width: u32) {
        let run = unary.min(50);
        if run >= 32 {
            self.push(u32::MAX.into(), 32);
        }
        self.push((1u64 << (run % 32)) - 1, run % 32 + 1);
        if unary >= 50 {
            self.push(unary.into(), 32);
        }
        self.push(low, width);
    }

    pub(super) fn plane(&mut self, values: &[i32], limit: usize) -> io::Result<bool> {
        let mut first = Parameter::new();
        let mut second = Parameter::new();
        for &residual in values {
            let v = residual.unsigned_abs() * 2 - u32::from(residual > 0);
            let threshold = 1 << first.width;
            if v < threshold {
                self.push(u64::from(v) << 1, first.width + 1);
            } else {
                let y = v - threshold;
                let k = second.width;
                let unary = 1 + (y >> k);
                let low = u64::from(y & ((1 << k) - 1));
                if unary + k < 32 {
                    self.push((((low << 1) | 1) << unary) - 1, unary + 1 + k);
                } else {
                    self.long_code(unary, low, k);
                }
                second.update(y)?;
            }
            first.update(v)?;
            if self.bytes.len() >= limit {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn finish(mut self) -> Vec<u8> {
        let count = self.used.div_ceil(8) as usize;
        self.bytes
            .extend_from_slice(&self.word.to_le_bytes()[..count]);
        self.bytes
    }
}

pub(super) struct Unpack<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> Unpack<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    #[inline]
    fn window(&self) -> u64 {
        let start = self.bit / 8;
        let rest = self.bytes.get(start..).unwrap_or_default();
        let word = match rest.first_chunk::<8>() {
            Some(word) => *word,
            None => {
                let mut tail = [0; 8];
                tail[..rest.len()].copy_from_slice(rest);
                tail
            }
        };
        u64::from_le_bytes(word) >> (self.bit % 8)
    }

    #[inline]
    fn upper(&mut self, word: u64, second: &mut Parameter, threshold: u32) -> io::Result<u32> {
        let run = word.trailing_ones();
        if run > 50 {
            return Err(invalid("Rice unary exceeds 50"));
        }
        self.bit += run as usize + 1;
        let mut unary = run;
        if run == 50 {
            unary = self.window() as u32;
            self.bit += 32;
            if unary < 50 {
                return Err(invalid("invalid Rice escape"));
            }
        }
        let k = second.width;
        let field = if run + 1 + k <= 57 && run != 50 {
            word >> (run + 1)
        } else {
            self.window()
        };
        self.bit += k as usize;
        let y = (u64::from(unary - 1) << k) | (field & ((1 << k) - 1));
        let v = y + u64::from(threshold);
        if v >= 1 << 31 {
            return Err(invalid("Rice residual out of range"));
        }
        second.update(y as u32)?;
        Ok(v as u32)
    }

    pub(super) fn plane(&mut self, values: &mut [i32]) -> io::Result<()> {
        let mut first = Parameter::new();
        let mut second = Parameter::new();
        for residual in values {
            let word = self.window();
            let threshold = 1 << first.width;
            let v = if word & 1 == 0 {
                self.bit += first.width as usize + 1;
                (word as u32 >> 1) & (threshold - 1)
            } else {
                self.upper(word, &mut second, threshold)?
            };
            if self.bit > self.bytes.len() * 8 {
                return Err(invalid("short Rice code"));
            }
            first.update(v)?;
            *residual = if v & 1 == 0 {
                -(v as i32 >> 1)
            } else {
                (v as i32 >> 1) + 1
            };
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<()> {
        if self.bit.div_ceil(8) != self.bytes.len() || self.window() != 0 {
            return Err(invalid("invalid Rice padding"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn escape(unary: u32) -> Vec<u8> {
        let mut pack = Pack::default();
        pack.push(u32::MAX.into(), 32);
        pack.push((1 << 18) - 1, 19);
        pack.push(unary.into(), 32);
        pack.push(0, 10);
        pack.finish()
    }

    #[test]
    fn escapes_and_limits() {
        let mut value = [0];
        Unpack::new(&escape(50)).plane(&mut value).unwrap();
        assert_eq!(value, [-25600]);
        let mut pack = Pack::default();
        assert!(pack.plane(&value, 100).unwrap());
        assert_eq!(pack.finish(), escape(50));
        for malformed in [
            escape(49),
            escape(1 << 21),
            escape(u32::MAX),
            vec![255; 16],
            vec![1],
            vec![0],
        ] {
            assert!(Unpack::new(&malformed).plane(&mut value).is_err());
        }
        let mut parameter = Parameter {
            average: 1 << 31,
            width: 26,
        };
        assert!(parameter.update(1 << 27).is_ok());
        assert!(parameter.update((1 << 27) + 1).is_err());
    }

    #[test]
    fn crosses_every_unary_length_and_word_boundary() {
        for u in 1..=64 {
            let values = [-(u * 512), -1, 1, 0, -12345678, 4567890];
            let mut packed = Pack::default();
            assert!(packed.plane(&values, 1024).unwrap());
            let code = packed.finish();
            let mut input = Unpack::new(&code);
            let mut actual = [0; 6];
            input.plane(&mut actual).unwrap();
            input.finish().unwrap();
            assert_eq!(values, actual);
        }
    }
}

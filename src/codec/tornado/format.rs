use std::io::{Read, Write};

use crate::error::{ArcError, Result};

pub(super) const END: usize = (1 << 30) - 1;
pub(super) const SYMBOLS: usize = 842;
pub(super) const REBUILD: usize = 832;
pub(super) const REPEAT: usize = 833;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EntropyKind {
    Store,
    Byte,
    Bit,
    Huffman,
    Arithmetic,
}

pub type EncodingMethod = EntropyKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TornadoHeader {
    pub method: EncodingMethod,
    pub min_len: u8,
    pub window: u32,
}

impl TornadoHeader {
    pub fn read(input: &mut impl Read) -> Result<Self> {
        let mut bytes = [0; 6];
        input.read_exact(&mut bytes)?;
        let method = match bytes[0] {
            0 => EntropyKind::Store,
            1 => EntropyKind::Byte,
            2 => EntropyKind::Bit,
            3 => EntropyKind::Huffman,
            4 => EntropyKind::Arithmetic,
            _ => return Err(ArcError::InvalidArchive("invalid Tornado method")),
        };
        let window = u32::from_le_bytes(bytes[2..].try_into().unwrap());
        let max = match method {
            EntropyKind::Store | EntropyKind::Byte => 4,
            EntropyKind::Bit | EntropyKind::Huffman | EntropyKind::Arithmetic => 7,
        };
        if !(2..=max).contains(&bytes[1]) || window == 0 {
            return Err(ArcError::InvalidArchive("invalid Tornado header"));
        }
        Ok(Self {
            method,
            min_len: bytes[1],
            window,
        })
    }

    pub fn write(&self, output: &mut dyn Write) -> Result<()> {
        output.write_all(&[self.method as u8, self.min_len])?;
        output.write_all(&self.window.to_le_bytes())?;
        Ok(())
    }
}

pub(super) struct Slots<const N: usize> {
    pub bits: [u8; N],
    pub base: [u32; N],
}

impl<const N: usize> Slots<N> {
    const fn new(bits: [u8; N]) -> Self {
        let mut base = [0; N];
        let mut i = 1;
        while i < N {
            base[i] = base[i - 1] + (1 << bits[i - 1]);
            i += 1;
        }
        Self { bits, base }
    }

    #[inline]
    pub fn slot(&self, value: u32) -> usize {
        self.base.partition_point(|&b| b <= value) - 1
    }
}

pub(super) const DIST: Slots<32> = Slots::new([
    4, 4, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 17,
    18, 19, 21, 23, 30,
]);
pub(super) const FIXED: Slots<8> = Slots::new([0, 0, 0, 1, 2, 4, 8, 30]);
pub(super) const LENGTH: Slots<16> = Slots::new([0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 8, 30]);

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct Recent(pub [u32; 4]);

impl Recent {
    #[inline]
    pub fn push(&mut self, distance: u32) {
        self.0 = [distance, self.0[0], self.0[1], self.0[2]];
    }

    #[inline]
    pub fn select(&mut self, index: usize) -> u32 {
        let d = self.0[index];
        match index {
            0 => (),
            1 => self.0.swap(0, 1),
            2 => self.0 = [d, self.0[0], self.0[1], self.0[3]],
            _ => self.push(d),
        }
        d
    }
}

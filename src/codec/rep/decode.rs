use std::io::{self, Read, Write};

use crate::codec::traits::CodecReport;
use crate::error::Result;

use super::{invalid, read_block, PIECE};

pub fn rep_decompress(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    Ok(decompress(input, output)?.bytes_out)
}

pub(super) fn decompress(input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
    let Some(window) = word(input)? else {
        return Ok(CodecReport::default());
    };
    let mut history = History {
        bytes: Vec::new(),
        next: 0,
        window: window as usize,
    };
    let mut report = CodecReport {
        bytes_in: 4,
        bytes_out: 0,
    };
    let mut block = Vec::new();
    let mut copy = vec![0; PIECE];
    while let Some(size) = word(input)? {
        report.bytes_in += 4;
        if size == 0 {
            break;
        }
        read_block(input, &mut block, size as usize)?;
        if block.len() != size as usize {
            return Err(invalid("truncated block"));
        }
        let tables = Tables::parse(&block)?;
        report.bytes_in += u64::from(size);
        report.bytes_out = tables.validate(report.bytes_out, window)?;
        tables.expand(&mut history, &mut copy, output)?;
    }
    Ok(report)
}

fn word(reader: &mut dyn Read) -> Result<Option<u32>> {
    let mut field = [0; 4];
    let mut used = 0;
    while used < 4 {
        match reader.read(&mut field[used..]) {
            Ok(0) if used == 0 => return Ok(None),
            Ok(0) => return Err(invalid("truncated integer")),
            Ok(n) => used += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Some(u32::from_le_bytes(field)))
}

struct Tables<'a> {
    lengths: &'a [[u8; 4]],
    distances: &'a [[u8; 4]],
    runs: &'a [[u8; 4]],
    literals: &'a [u8],
}

impl<'a> Tables<'a> {
    fn parse(block: &'a [u8]) -> Result<Self> {
        let (fields, _) = block.as_chunks::<4>();
        let (&first, fields) = fields
            .split_first()
            .ok_or_else(|| invalid("missing match count"))?;
        let n = u32::from_le_bytes(first) as usize;
        if n > fields.len().saturating_sub(1) / 3 || fields.is_empty() {
            return Err(invalid("invalid match count"));
        }
        let (lengths, fields) = fields.split_at(n);
        let (distances, fields) = fields.split_at(n);
        Ok(Self {
            lengths,
            distances,
            runs: &fields[..=n],
            literals: &block[8 + 12 * n..],
        })
    }

    fn validate(&self, mut produced: u64, window: u32) -> Result<u64> {
        let mut left = self.literals.len();
        for (i, &run) in self.runs.iter().enumerate() {
            let literal = usize::try_from(i32::from_le_bytes(run))
                .map_err(|_| invalid("negative literal length"))?;
            left = left
                .checked_sub(literal)
                .ok_or_else(|| invalid("invalid literal length"))?;
            produced = produced
                .checked_add(literal as u64)
                .ok_or_else(|| invalid("output too long"))?;
            if i == self.lengths.len() {
                break;
            }
            let distance = i32::from_le_bytes(self.distances[i]);
            if distance <= 0 || distance as u32 > window || distance as u64 > produced {
                return Err(invalid("invalid match distance"));
            }
            let length = i32::from_le_bytes(self.lengths[i]);
            if length <= 0 {
                return Err(invalid("invalid match length"));
            }
            produced = produced
                .checked_add(length as u64)
                .ok_or_else(|| invalid("output too long"))?;
        }
        if left != 0 {
            return Err(invalid("incorrect block size"));
        }
        Ok(produced)
    }

    fn expand(&self, history: &mut History, copy: &mut [u8], output: &mut dyn Write) -> Result<()> {
        let mut literals = self.literals;
        for (i, &run) in self.runs.iter().enumerate() {
            let (bytes, rest) = literals.split_at(u32::from_le_bytes(run) as usize);
            literals = rest;
            history.emit(bytes, output)?;
            if i < self.lengths.len() {
                let length = u32::from_le_bytes(self.lengths[i]) as usize;
                let distance = u32::from_le_bytes(self.distances[i]) as usize;
                history.repeat(length, distance, copy, output)?;
            }
        }
        Ok(())
    }
}

struct History {
    bytes: Vec<u8>,
    next: usize,
    window: usize,
}

impl History {
    fn emit(&mut self, bytes: &[u8], output: &mut dyn Write) -> Result<()> {
        output.write_all(bytes)?;
        let bytes = &bytes[bytes.len().saturating_sub(self.window)..];
        let mut fresh = bytes;
        if self.bytes.len() < self.window {
            let n = (self.window - self.bytes.len()).min(bytes.len());
            let needed = self.bytes.len() + n;
            if needed > self.bytes.capacity() {
                let target = self
                    .window
                    .min(needed.max(self.bytes.capacity().saturating_mul(2)));
                self.bytes
                    .try_reserve_exact(target - self.bytes.len())
                    .map_err(|_| invalid("history too large"))?;
            }
            self.bytes.extend_from_slice(&bytes[..n]);
            fresh = &bytes[n..];
        }
        if !fresh.is_empty() {
            let first = fresh.len().min(self.window - self.next);
            self.bytes[self.next..self.next + first].copy_from_slice(&fresh[..first]);
            self.bytes[..fresh.len() - first].copy_from_slice(&fresh[first..]);
            self.next = (self.next + fresh.len()) % self.window;
        }
        Ok(())
    }

    fn repeat(
        &mut self,
        mut count: usize,
        distance: usize,
        copy: &mut [u8],
        output: &mut dyn Write,
    ) -> Result<()> {
        while count != 0 {
            let n = copy.len().min(count);
            let start = if distance <= self.next {
                self.next - distance
            } else {
                self.bytes.len() - (distance - self.next)
            };
            let mut used = n.min(distance);
            let first = used.min(self.bytes.len() - start);
            copy[..first].copy_from_slice(&self.bytes[start..start + first]);
            copy[first..used].copy_from_slice(&self.bytes[..used - first]);
            while used < n {
                let take = used.min(n - used);
                copy.copy_within(..take, used);
                used += take;
            }
            self.emit(&copy[..n], output)?;
            count -= n;
        }
        Ok(())
    }
}

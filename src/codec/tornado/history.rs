use std::io::Write;

use crate::error::{ArcError, Result};

pub(super) const BATCH: usize = 65536;
const MAX_TABLES: usize = 64;

struct Delta {
    remaining: u64,
    width: usize,
    lane: usize,
    previous: [u8; 4],
    carry: u16,
}

impl Delta {
    fn restore(&mut self, bytes: &mut [u8]) {
        let n = self.remaining.min(bytes.len() as u64) as usize;
        self.remaining -= n as u64;
        for b in &mut bytes[..n] {
            let sum = *b as u16 + self.previous[self.lane] as u16 + self.carry;
            *b = sum as u8;
            self.previous[self.lane] = *b;
            self.carry = sum >> 8;
            self.lane += 1;
            if self.lane == self.width {
                self.lane = 0;
                self.carry = 0;
            }
        }
    }
}

pub(super) struct History<'a, W> {
    out: &'a mut W,
    data: Vec<u8>,
    window: usize,
    pending: usize,
    pos: usize,
    flushed: u64,
    tables: Vec<Delta>,
}

impl<'a, W: Write> History<'a, W> {
    pub fn new(out: &'a mut W, window: u32) -> Self {
        Self {
            out,
            window: window as usize,
            data: Vec::new(),
            pending: 0,
            pos: 0,
            flushed: 0,
            tables: Vec::new(),
        }
    }

    pub fn table(&mut self, width: usize, count: u32) -> Result<()> {
        self.flush()?;
        if self.tables.len() >= MAX_TABLES || count == 0 {
            return Err(ArcError::InvalidArchive(
                "invalid or excessive Tornado tables",
            ));
        }
        self.tables.push(Delta {
            remaining: width as u64 * count as u64,
            width,
            lane: 0,
            previous: [0; 4],
            carry: 0,
        });
        Ok(())
    }

    #[inline(never)]
    fn flush(&mut self) -> Result<()> {
        let bytes = &self.data[self.pending..self.pos];
        if self.tables.is_empty() {
            self.out.write_all(bytes)?;
        } else {
            restore_tables(&mut self.tables, bytes, self.out)?;
        }
        self.flushed += bytes.len() as u64;
        self.pending = self.pos;
        Ok(())
    }

    pub fn finish(mut self) -> Result<(u64, usize)> {
        self.flush()?;
        if !self.tables.is_empty() {
            return Err(ArcError::InvalidArchive("unfinished Tornado table"));
        }
        Ok((self.flushed, self.data.capacity()))
    }

    #[inline(never)]
    fn refill(&mut self) -> Result<()> {
        self.flush()?;
        if self.pos == self.window.max(BATCH) {
            self.pos = 0;
            self.pending = 0;
            return Ok(());
        }
        if self.pos == self.data.len() {
            let size = self
                .pos
                .saturating_mul(2)
                .clamp(BATCH, self.window.max(BATCH));
            self.data
                .try_reserve_exact(size - self.pos)
                .map_err(|_| ArcError::InvalidArchive("Tornado history too large"))?;
            self.data.resize(size, 0);
        }
        Ok(())
    }

    #[inline]
    pub fn literal(&mut self, b: u8) -> Result<()> {
        if self.pos == self.data.len() || self.pos - self.pending >= BATCH {
            self.refill()?;
        }
        self.data[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    #[inline]
    pub fn copy(&mut self, distance: usize, len: usize) -> Result<()> {
        if distance == 0 || distance > self.window {
            return Err(ArcError::InvalidArchive("invalid Tornado distance"));
        }
        if distance <= self.pos
            && len <= distance
            && len <= self.data.len() - self.pos
            && self.pos - self.pending < BATCH
            && len <= BATCH
        {
            let source = self.pos - distance;
            self.data.copy_within(source..source + len, self.pos);
            self.pos += len;
            return Ok(());
        }
        self.copy_split(distance, len)
    }

    fn copy_split(&mut self, distance: usize, mut len: usize) -> Result<()> {
        if distance as u64 > self.flushed + (self.pos - self.pending) as u64 {
            return Err(ArcError::InvalidArchive("Tornado reference before start"));
        }
        while len != 0 {
            if self.pos == self.data.len() || self.pos - self.pending >= BATCH {
                self.refill()?;
            }
            let n = len.min(self.data.len() - self.pos).min(BATCH);
            let count = if self.pos < distance {
                let source = self.window.max(BATCH) - (distance - self.pos);
                let part = n.min(self.window - source);
                self.data.copy_within(source..source + part, self.pos);
                part
            } else {
                self.expand(distance, n);
                n
            };
            self.pos += count;
            len -= count;
        }
        Ok(())
    }

    fn expand(&mut self, distance: usize, len: usize) {
        let pos = self.pos;
        if distance == 1 {
            let value = self.data[pos - 1];
            self.data[pos..pos + len].fill(value);
            return;
        }
        let mut n = distance.min(len);
        self.data
            .copy_within(pos - distance..pos - distance + n, pos);
        while n < len {
            let extra = n.min(len - n);
            self.data.copy_within(pos..pos + extra, pos + n);
            n += extra;
        }
    }
}

#[inline(never)]
fn restore_tables(tables: &mut Vec<Delta>, bytes: &[u8], out: &mut impl Write) -> Result<()> {
    let mut buffer = [0u8; 8192];
    for part in bytes.chunks(buffer.len()) {
        let dst = &mut buffer[..part.len()];
        dst.copy_from_slice(part);
        for table in tables.iter_mut() {
            table.restore(dst);
        }
        tables.retain(|t| t.remaining != 0);
        out.write_all(dst)?;
    }
    Ok(())
}

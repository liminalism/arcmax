use super::lzp::{bits, copy_match, decimal, error, invalid, match_length, Positions};
use crate::error::Result;
use std::io::{self, Read};

const MAX_BLOCK: usize = 256 << 20;
const ESC: u8 = 0xb5;
const PREFIX: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzpParams {
    pub block_size: usize,
    pub min_len: usize,
    pub hash_bits: u8,
    pub barrier: usize,
    pub small_len: usize,
    pub min_ratio_percent: usize,
}

impl Default for LzpParams {
    fn default() -> Self {
        Self {
            block_size: 8 << 20,
            min_len: 64,
            hash_bits: 18,
            barrier: i32::MAX as usize,
            small_len: 32,
            min_ratio_percent: 100,
        }
    }
}

pub(super) fn size(value: &str) -> Result<usize> {
    let end = value.bytes().take_while(u8::is_ascii_digit).count();
    let scale = match &value[end..] {
        "b" | "" => 1,
        "kb" | "k" => 1 << 10,
        "mb" | "m" => 1 << 20,
        "gb" | "g" => 1 << 30,
        _ => return Err(invalid(value)),
    };
    decimal(&value[..end])?
        .checked_mul(scale)
        .ok_or_else(|| invalid(value))
}

pub(super) fn format_size(value: usize) -> String {
    for (shift, unit) in [(30, "gb"), (20, "mb"), (10, "kb")] {
        if value != 0 && value.is_multiple_of(1 << shift) {
            return format!("{}{unit}", value >> shift);
        }
    }
    format!("{value}b")
}

impl LzpParams {
    pub fn parse(params: &[String]) -> Result<Self> {
        let mut p = Self::default();
        for token in params {
            let arg = token.to_ascii_lowercase();
            if let Some(n) = arg.strip_prefix('h') {
                p.hash_bits = bits(n)?;
            } else if let Some(n) = arg.strip_prefix('s') {
                p.small_len = decimal(n)?;
            } else if let Some(n) = arg.strip_prefix('d') {
                p.barrier = size(n)?;
            } else if let Some(n) = arg.strip_prefix('b') {
                p.block_size = size(n)?;
            } else if let Some(n) = arg.strip_prefix('l') {
                p.min_len = decimal(n)?;
            } else if let Some(n) = arg.strip_suffix('%') {
                p.min_ratio_percent = decimal(n)?;
            } else if arg.bytes().all(|b| b.is_ascii_digit()) {
                p.min_len = decimal(&arg)?;
            } else {
                p.block_size = size(&arg)?;
            }
        }
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<()> {
        if !(1..=MAX_BLOCK).contains(&self.block_size)
            || self.hash_bits > 28
            || self.min_len == 0
            || self.small_len == 0
        {
            return Err(invalid(&self.method_string()));
        }
        Ok(())
    }

    pub fn method_string(&self) -> String {
        let defaults = Self::default();
        let mut s = format!("lzp:{}", format_size(self.block_size));
        if self.min_ratio_percent != defaults.min_ratio_percent {
            s.push_str(&format!(":{}%", self.min_ratio_percent));
        }
        s.push_str(&format!(":{}:h{}", self.min_len, self.hash_bits));
        if self.barrier != defaults.barrier {
            s.push_str(&format!(":d{}", format_size(self.barrier)));
        }
        if self.small_len != defaults.small_len {
            s.push_str(&format!(":s{}", self.small_len));
        }
        s
    }

    #[inline]
    fn base(&self, distance: usize) -> usize {
        if distance > self.barrier {
            self.small_len
        } else {
            self.min_len
        }
    }
}

#[inline]
fn word(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(data[pos - 4..pos].try_into().unwrap())
}

struct History {
    entries: Positions<u32>,
    mask: usize,
    step: usize,
    countdown: usize,
}

struct Prediction {
    slot: usize,
    source: usize,
}

impl History {
    fn new(bits: u8, bytes: usize) -> Self {
        Self {
            entries: Positions::new(bits, bytes),
            mask: (1 << bits) - 1,
            step: 1,
            countdown: 1,
        }
    }

    #[inline]
    fn key(&self, data: &[u8], pos: usize) -> usize {
        self.hash(word(data, pos), word(data, pos - 1))
    }

    #[inline]
    fn hash(&self, x: u32, previous: u32) -> usize {
        let hash = x
            .wrapping_add(x.rotate_right(17).wrapping_mul(5))
            .wrapping_add(previous.wrapping_mul(3));
        hash as usize & self.mask
    }

    #[inline]
    fn predict(&mut self, slot: usize, pos: usize) -> Prediction {
        let entry = self.entries.slot(slot);
        let source = *entry as usize + 5;
        self.countdown -= 1;
        if self.countdown == 0 {
            *entry = (pos - 5) as u32;
            self.countdown = self.step;
        }
        Prediction { slot, source }
    }

    #[inline]
    fn record(&mut self, data: &[u8], pos: usize, prediction: Prediction, len: usize) {
        *self.entries.slot(prediction.slot) = (pos - 5) as u32;
        if self.step < 7
            && (pos - prediction.source) as u64 > (self.step + 1) as u64 * (self.mask + 1) as u64
        {
            self.step += 1;
        }
        let stride = self.step * 2 + 1;
        let mut index = pos + stride;
        while index < pos + len {
            *self.entries.slot(self.key(data, index)) = (index - 5) as u32;
            index += stride;
        }
    }
}

fn encode_block(raw: &[u8], params: &LzpParams) -> Option<Vec<u8>> {
    if raw.len() < 32 {
        return None;
    }
    let limit =
        (raw.len() as u64 * params.min_ratio_percent.min(100) as u64).div_ceil(100) as usize;
    let mut history = History::new(params.hash_bits, raw.len());
    let mut front = Vec::with_capacity(raw.len());
    front.extend_from_slice(&raw[..PREFIX]);
    let mut back = Vec::new();
    let mut pos = PREFIX;
    while pos < raw.len() {
        let prediction = history.predict(history.key(raw, pos), pos);
        let source = prediction.source;
        if word(raw, pos) != word(raw, source) {
            front.push(raw[pos]);
            pos += 1;
            continue;
        }
        let base = params.base(pos - source);
        let len = match_length(raw, pos, source, base);
        if len == 0 {
            if raw[pos] == ESC {
                back.push(255);
            }
            front.push(raw[pos]);
            pos += 1;
            continue;
        }
        front.push(ESC);
        back.extend(std::iter::repeat_n(0, (len - base) / 254));
        back.push(((len - base) % 254 + 1) as u8);
        history.record(raw, pos, prediction, len);
        pos += len;
    }
    if front.len() + back.len() >= limit {
        return None;
    }
    front.extend(back.into_iter().rev());
    Some(front)
}

pub fn compress(input: &[u8], params: &LzpParams) -> Result<Vec<u8>> {
    params.validate()?;
    let mut stream = Vec::new();
    for raw in input.chunks(params.block_size) {
        if let Some(coded) = encode_block(raw, params) {
            stream.extend_from_slice(&(coded.len() as i32).to_le_bytes());
            stream.extend_from_slice(&coded);
        } else {
            stream.extend_from_slice(&(-(raw.len() as i32)).to_le_bytes());
            stream.extend_from_slice(raw);
        }
    }
    Ok(stream)
}

fn read_length(tokens: &mut std::slice::Iter<'_, u8>, base: usize) -> Result<Option<usize>> {
    let mut len = base - 1;
    loop {
        let &byte = tokens.next_back().ok_or_else(|| error("missing length"))?;
        match byte {
            255 if len == base - 1 => return Ok(None),
            255 => return Err(error("invalid length terminator")),
            0 => {
                len = len
                    .checked_add(254)
                    .ok_or_else(|| error("length overflow"))?
            }
            _ => {
                return len
                    .checked_add(byte as usize)
                    .map(Some)
                    .ok_or_else(|| error("length overflow"))
            }
        }
    }
}

pub fn decode_block(input: &[u8], params: &LzpParams) -> Result<Vec<u8>> {
    params.validate()?;
    if input.len() <= PREFIX || input.len() > MAX_BLOCK || params.block_size <= PREFIX {
        return Err(error("invalid coded block size"));
    }
    let mut history = History::new(params.hash_bits, input.len());
    let mut out = Vec::with_capacity(input.len().min(params.block_size));
    out.extend_from_slice(&input[..PREFIX]);
    let mut tokens = input[PREFIX..].iter();
    let mut x = word(input, PREFIX);
    let mut previous = word(input, PREFIX - 1);
    while let Some(&byte) = tokens.next() {
        let pos = out.len();
        if pos == params.block_size {
            return Err(error("block exceeds output limit"));
        }
        let prediction = history.predict(history.hash(x, previous), pos);
        let source = prediction.source;
        let length = if byte == ESC && x == word(&out, source) {
            read_length(&mut tokens, params.base(pos - source))?
        } else {
            None
        };
        let Some(len) = length else {
            out.push(byte);
            previous = x;
            x = (x >> 8) | (u32::from(byte) << 24);
            continue;
        };
        copy_match(&mut out, source, len, params.block_size)?;
        history.record(&out, pos, prediction, len);
        previous = word(&out, out.len() - 1);
        x = word(&out, out.len());
    }
    Ok(out)
}

pub fn decompress(input: &[u8], params: &LzpParams) -> Result<Vec<u8>> {
    params.validate()?;
    let mut result = Vec::new();
    LzpReader::new(input, *params).read_to_end(&mut result)?;
    Ok(result)
}

pub struct LzpReader<R> {
    inner: R,
    params: LzpParams,
    remaining: usize,
    decoded: io::Cursor<Vec<u8>>,
}

impl<R: Read> LzpReader<R> {
    pub fn new(inner: R, params: impl std::borrow::Borrow<LzpParams>) -> Self {
        Self {
            inner,
            params: *params.borrow(),
            remaining: 0,
            decoded: io::Cursor::default(),
        }
    }

    fn next_block(&mut self) -> io::Result<bool> {
        let mut header = [0; 4];
        loop {
            match self.inner.read(&mut header[..1]) {
                Ok(0) => return Ok(false),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.inner.read_exact(&mut header[1..])?;
        let field = i32::from_le_bytes(header);
        let len = field.unsigned_abs() as usize;
        if field == 0 || len > MAX_BLOCK || (field < 0 && len > self.params.block_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lzp block size",
            ));
        }
        self.decoded = io::Cursor::default();
        if field < 0 {
            self.remaining = len;
            return Ok(true);
        }
        let mut data = Vec::new();
        self.inner
            .by_ref()
            .take(len as u64)
            .read_to_end(&mut data)?;
        if data.len() != len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let decoded = decode_block(&data, &self.params)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.decoded = io::Cursor::new(decoded);
        Ok(true)
    }
}

impl<R: Read> Read for LzpReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.params
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if self.remaining == 0 {
            let n = self.decoded.read(buf)?;
            if n != 0 || !self.next_block()? {
                return Ok(n);
            }
        }
        if self.remaining == 0 {
            return self.decoded.read(buf);
        }
        let count = self.remaining.min(buf.len());
        let n = self.inner.read(&mut buf[..count])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distant_repeats_raise_step_and_use_new_stride() {
        let mut history = History::new(10, 9000);
        let mut bytes = vec![0; 9000];
        for (i, b) in bytes[..32].iter_mut().enumerate() {
            *b = i as u8 + 10;
        }
        let mut cursor = PREFIX;
        for multiple in 2..=8 {
            let pos = 5 + 1024 * multiple + 1;
            bytes.copy_within(1..21, pos - 4);
            bytes[pos - 5] = multiple as u8;
            while cursor < pos {
                history.predict(history.key(&bytes, cursor), cursor);
                cursor += 1;
            }
            let slot = history.key(&bytes, pos);
            let prediction = history.predict(slot, pos);
            assert_eq!(prediction.source, 5);
            assert_eq!(word(&bytes, prediction.source), word(&bytes, pos));
            let countdown = history.countdown;
            let expected = multiple.min(7);
            let last = pos + 2 * expected + 1;
            cursor = last + 1;
            assert_eq!(bytes[5..5 + cursor - pos], bytes[pos..cursor]);
            history.record(&bytes, pos, prediction, cursor - pos);
            assert_eq!(history.step, expected);
            assert_eq!(history.countdown, countdown);
            assert_eq!(
                *history.entries.slot(history.key(&bytes, last)),
                (last - 5) as u32
            );
        }
    }
}

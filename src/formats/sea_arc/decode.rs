use super::{SeaArcEntry, DLE};
use anyhow::{bail, ensure, Context, Result};
use std::io::{BufRead, BufReader, Read};

pub(super) fn decompress_method(reader: &mut impl Read, entry: &SeaArcEntry) -> Result<Vec<u8>> {
    if matches!(entry.method, 1 | 2) {
        ensure!(
            entry.original_size == entry.compressed_size,
            "Size mismatch: expected {} bytes, stored {} bytes",
            entry.original_size,
            entry.compressed_size
        );
    }
    let length = entry.compressed_size as usize;
    if length == 0 {
        return Ok(Vec::new());
    }
    let mut input = BufReader::new(reader.take(entry.compressed_size.into()));
    let mut output = Output {
        bytes: Vec::new(),
        limit: entry.original_size as usize,
        packed: matches!(entry.method, 3 | 4 | 6..=8),
        escaped: false,
    };
    match entry.method {
        1..=3 => {
            while !input.fill_buf()?.is_empty() {
                let chunk = input.buffer();
                output.write(chunk)?;
                input.consume(chunk.len());
            }
            ensure!(input.get_ref().limit() == 0, "Truncated SEA ARC data");
        }
        4 => decode_squeezed(input, &mut output)?,
        5..=7 => {
            let hash = if entry.method == 7 {
                SlotHash::B
            } else {
                SlotHash::A
            };
            decode_static(input, length, hash, &mut output)?;
        }
        8 => {
            let mut width = [0];
            input.read_exact(&mut width)?;
            let maximum = width[0];
            ensure!(
                (9..=13).contains(&maximum),
                "Invalid SEA ARC method 8 max_bits: {maximum}"
            );
            decode_dynamic(input, length - 1, maximum, &mut output)?;
        }
        9 => decode_dynamic(input, length, 13, &mut output)?,
        other => bail!("Unsupported SEA ARC compression method: {other}"),
    }
    ensure!(!output.escaped, "Trailing SEA ARC run marker");
    Ok(output.bytes)
}

struct Output {
    bytes: Vec<u8>,
    limit: usize,
    packed: bool,
    escaped: bool,
}

impl Output {
    fn reserve(&mut self, count: usize) -> Result<()> {
        ensure!(
            count <= self.limit - self.bytes.len(),
            "SEA ARC output exceeds original size"
        );
        self.bytes.try_reserve(count)?;
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        if !self.packed {
            self.reserve(bytes.len())?;
            self.bytes.extend_from_slice(bytes);
            return Ok(());
        }
        for &byte in bytes {
            self.symbol(byte)?;
        }
        Ok(())
    }

    fn symbol(&mut self, byte: u8) -> Result<()> {
        if self.escaped {
            self.escaped = false;
            if byte == 0 {
                return self.literal(DLE);
            }
            let extra = byte as usize - 1;
            let value = self.bytes.last().copied().unwrap_or(0);
            self.reserve(extra)?;
            self.bytes.resize(self.bytes.len() + extra, value);
            return Ok(());
        }
        if self.packed && byte == DLE {
            self.escaped = true;
            return Ok(());
        }
        self.literal(byte)
    }

    fn literal(&mut self, byte: u8) -> Result<()> {
        self.reserve(1)?;
        self.bytes.push(byte);
        Ok(())
    }
}

fn validate_node(nodes: &[[i16; 2]], index: usize, state: &mut [u8]) -> Result<()> {
    ensure!(index < nodes.len(), "Invalid SEA ARC Huffman node {index}");
    match state[index] {
        1 => bail!("Cycle in SEA ARC Huffman tree"),
        2 => return Ok(()),
        _ => {}
    }
    state[index] = 1;
    for child in nodes[index] {
        ensure!(child >= -257, "Invalid SEA ARC Huffman symbol");
        if child >= 0 {
            validate_node(nodes, child as usize, state)?;
        }
    }
    state[index] = 2;
    Ok(())
}

fn decode_squeezed(mut input: impl BufRead, output: &mut Output) -> Result<()> {
    let mut count = [0; 2];
    input.read_exact(&mut count)?;
    let count = u16::from_le_bytes(count) as usize;
    ensure!(count <= 256, "Too many SEA ARC Huffman nodes");
    if count == 0 {
        return Ok(());
    }
    let mut tree = [[0; 2]; 256];
    let nodes = &mut tree[..count];
    for node in nodes.iter_mut() {
        let mut pair = [0; 4];
        input.read_exact(&mut pair)?;
        *node = [
            i16::from_le_bytes([pair[0], pair[1]]),
            i16::from_le_bytes([pair[2], pair[3]]),
        ];
    }
    let mut state = [0; 256];
    for index in 0..count {
        validate_node(nodes, index, &mut state)?;
    }

    let mut node = 0;
    for byte in input.bytes() {
        let mut bits = byte?;
        for _ in 0..8 {
            let child = nodes[node][(bits & 1) as usize];
            bits >>= 1;
            if child >= 0 {
                node = child as usize;
                continue;
            }
            if child == -257 {
                return Ok(());
            }
            output.symbol(!child as u8)?;
            node = 0;
        }
    }
    Ok(())
}

const LITERAL: u16 = u16::MAX;
const VACANT: u16 = u16::MAX - 1;
const MAX_CODES: usize = 1 << 13;

#[derive(Clone, Copy)]
struct Phrase {
    prefix: u16,
    last: u8,
}

impl Phrase {
    fn literal(last: u8) -> Self {
        Self {
            prefix: LITERAL,
            last,
        }
    }
}

struct Lzw {
    phrases: Vec<Phrase>,
    previous: Option<u16>,
    word: [u8; MAX_CODES],
}

impl Lzw {
    fn new(phrases: Vec<Phrase>) -> Self {
        Self {
            phrases,
            previous: None,
            word: [0; MAX_CODES],
        }
    }

    fn expand(&mut self, code: u16, forward: bool, output: &mut Output) -> Result<Option<Phrase>> {
        let mut current = if forward {
            self.previous.context("Invalid first SEA ARC LZW code")?
        } else {
            code
        };
        let mut start = self.word.len();
        while current != LITERAL {
            let phrase = self.phrases[current as usize];
            start -= 1;
            self.word[start] = phrase.last;
            current = phrase.prefix;
        }
        let first = self.word[start];
        output.write(&self.word[start..])?;
        if forward {
            output.symbol(first)?;
        }
        Ok(self.previous.replace(code).map(|prefix| Phrase {
            prefix,
            last: first,
        }))
    }
}

const SLOTS: usize = 1 << 12;

#[derive(Clone, Copy)]
enum SlotHash {
    A,
    B,
}

impl SlotHash {
    fn home(self, phrase: Phrase) -> usize {
        let k = u32::from(phrase.prefix.wrapping_add(u16::from(phrase.last)));
        let hash = match self {
            Self::A => (k | 2048).pow(2) >> 6,
            Self::B => k * 15073,
        };
        hash as usize % SLOTS
    }
}

struct StaticTable {
    hash: SlotHash,
    lzw: Lzw,
    successor: [u16; SLOTS],
    used: usize,
}

impl StaticTable {
    fn new(hash: SlotHash) -> Self {
        let empty = Phrase {
            prefix: VACANT,
            last: 0,
        };
        let mut table = Self {
            hash,
            lzw: Lzw::new(vec![empty; SLOTS]),
            successor: [VACANT; SLOTS],
            used: 0,
        };
        for byte in 0..=u8::MAX {
            table.insert(Phrase::literal(byte));
        }
        table
    }

    fn vacant(&self, slot: usize) -> bool {
        self.lzw.phrases[slot].prefix == VACANT
    }

    fn insert(&mut self, phrase: Phrase) -> usize {
        let mut slot = self.hash.home(phrase);
        if !self.vacant(slot) {
            let mut tail = slot;
            while self.successor[tail] != VACANT {
                tail = self.successor[tail] as usize;
            }
            slot = (tail + 101) % SLOTS;
            while !self.vacant(slot) {
                slot = (slot + 1) % SLOTS;
            }
            self.successor[tail] = slot as u16;
        }
        self.lzw.phrases[slot] = phrase;
        self.used += 1;
        slot
    }

    fn accept(&mut self, code: u16, output: &mut Output) -> Result<()> {
        let forward = self.vacant(code as usize);
        let addition = self.lzw.expand(code, forward, output)?;
        if let Some(phrase) = addition.filter(|_| self.used < SLOTS) {
            let slot = self.insert(phrase);
            ensure!(
                !forward || slot == code as usize,
                "Invalid SEA ARC static forward code {code}"
            );
        }
        Ok(())
    }
}

fn decode_static(
    mut input: impl Read,
    length: usize,
    hash: SlotHash,
    output: &mut Output,
) -> Result<()> {
    ensure!(length % 3 != 1, "Truncated SEA ARC 12-bit code");
    let mut table = StaticTable::new(hash);
    let mut pair = [0; 3];
    for _ in 0..length / 3 {
        input.read_exact(&mut pair)?;
        table.accept(u16::from_be_bytes([pair[0], pair[1]]) >> 4, output)?;
        table.accept(u16::from_be_bytes([pair[1] & 15, pair[2]]), output)?;
    }
    if length % 3 == 2 {
        let mut odd = [0; 2];
        input.read_exact(&mut odd)?;
        table.accept(u16::from_be_bytes(odd) >> 4, output)?;
    }
    Ok(())
}

const CLEAR: u16 = 256;
const FIRST_FREE: usize = 257;

fn decode_dynamic(
    mut input: impl Read,
    mut length: usize,
    maximum: u8,
    output: &mut Output,
) -> Result<()> {
    let capacity = 1usize << maximum;
    let mut phrases = Vec::with_capacity(capacity);
    phrases.extend((0..=u8::MAX).map(Phrase::literal));
    phrases.push(Phrase::literal(0));
    let mut lzw = Lzw::new(phrases);
    let mut width = 9;
    while length > 0 {
        let mut group = [0; 16];
        let size = length.min(width);
        ensure!(size > 1, "Truncated SEA ARC dynamic code");
        input.read_exact(&mut group[..size])?;
        length -= size;
        let mut bits = u128::from_le_bytes(group);
        for _ in 0..size * 8 / width {
            let code = (bits as u16) & ((1 << width) - 1);
            bits >>= width;
            if code == CLEAR {
                lzw.phrases.truncate(FIRST_FREE);
                lzw.previous = None;
                width = 9;
                break;
            }
            let next = lzw.phrases.len();
            ensure!(code as usize <= next, "Invalid SEA ARC dynamic code {code}");
            let addition = lzw.expand(code, code as usize == next, output)?;
            if let Some(phrase) = addition.filter(|_| next < capacity) {
                lzw.phrases.push(phrase);
            }
            if lzw.phrases.len() == 1 << width && width < maximum as usize {
                width += 1;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_slots(hash: SlotHash, literals: [usize; 7], pairs: [usize; 3]) {
        let mut table = StaticTable::new(hash);
        let mut codes = [0; 256];
        for (slot, phrase) in table.lzw.phrases.iter().enumerate() {
            if phrase.prefix == LITERAL {
                codes[phrase.last as usize] = slot;
            }
        }
        assert_eq!([0, 1, 2, 32, 65, 97, 255].map(|i| codes[i]), literals);
        let slots = [b"AB", b"AC", b"BA"].map(|pair| {
            table.insert(Phrase {
                prefix: codes[pair[0] as usize] as u16,
                last: pair[1],
            })
        });
        assert_eq!(slots, pairs);
    }

    #[test]
    fn static_slot_numbers() {
        check_slots(
            SlotHash::A,
            [2048, 0, 64, 1999, 165, 2192, 880],
            [3430, 3502, 887],
        );
        check_slots(
            SlotHash::B,
            [1311, 0, 2785, 319, 2112, 1120, 2878],
            [3650, 2339, 3362],
        );
    }
}

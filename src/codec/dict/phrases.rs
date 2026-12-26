use super::DictOptions;

#[derive(Clone, Copy)]
pub(super) struct Phrase<'a> {
    pub text: &'a [u8],
    pub count: u32,
}

#[derive(Clone, Copy)]
struct Run {
    at: u32,
    length: u8,
    count: u32,
}

impl Run {
    fn text(self, input: &[u8]) -> &[u8] {
        let at = self.at as usize;
        &input[at..at + self.length as usize]
    }
}

const WORD_SLOTS: usize = 1 << 19;
const PAIRS: usize = 1 << 16;

fn word_slots(n: usize) -> usize {
    (n / 4).next_power_of_two().clamp(256, WORD_SLOTS)
}

pub(super) fn memory(n: usize) -> usize {
    let words = word_slots(n);
    words * (size_of::<u32>() + size_of::<Run>())
        + PAIRS * size_of::<Pair>()
        + (words / 2 + PAIRS) * size_of::<Phrase>()
}

struct Counts<'a> {
    data: &'a [u8],
    slots: Vec<u32>,
    items: Vec<Run>,
}

impl<'a> Counts<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            slots: vec![0; word_slots(data.len())],
            items: Vec::new(),
        }
    }

    fn add(&mut self, at: usize, length: usize) {
        let text = &self.data[at..at + length];
        let mask = self.slots.len() - 1;
        let mut slot = hash(text) & mask;
        while self.slots[slot] != 0 {
            let item = &mut self.items[self.slots[slot] as usize - 1];
            if item.text(self.data) == text {
                item.count += 1;
                return;
            }
            slot = (slot + 1) & mask;
        }
        if self.items.len() < self.slots.len() / 2 {
            self.items.push(Run {
                at: at as u32,
                length: length as u8,
                count: 1,
            });
            self.slots[slot] = self.items.len() as u32;
        }
    }
}

fn hash(text: &[u8]) -> usize {
    let (chunks, end) = text.as_chunks::<8>();
    let mut value = text.len() as u64;
    for &chunk in chunks {
        value = (value ^ u64::from_le_bytes(chunk)).wrapping_mul(0xd6e8feb86659fd93);
        value ^= value >> 32;
    }
    for &b in end {
        value = value.wrapping_mul(257) ^ u64::from(b);
    }
    (value.wrapping_mul(0x9e3779b185ebca87) >> 32) as usize
}

#[derive(Clone, Copy, Default)]
struct Pair {
    at: u32,
    count: u32,
    whole: u32,
}

fn candidates<'a>(data: &'a [u8], words: &[Run], opts: &DictOptions) -> Vec<Phrase<'a>> {
    let mut phrases = Vec::new();
    let large = opts.min_large_cnt.max(2) as u32;
    let medium = opts.min_medium_cnt.max(2) as u32;
    let small = opts.min_small_cnt.max(2) as u32;
    if words.is_empty() || data.len() < large.min(medium).min(small) as usize {
        return phrases;
    }
    let mut pairs = vec![Pair::default(); PAIRS];
    for &word in words {
        let text = word.text(data);
        for (offset, pair) in text.windows(2).enumerate() {
            let i = u16::from_le_bytes([pair[0], pair[1]]) as usize;
            pairs[i].count += word.count;
            pairs[i].at = word.at + offset as u32;
            if text.len() == 2 {
                pairs[i].whole = word.count;
            }
        }
        let threshold = if text.len() == 3 { medium } else { small };
        if text.len() > 2 && word.count >= threshold {
            phrases.push(Phrase {
                text,
                count: word.count,
            });
        }
    }
    for pair in pairs {
        if pair.count >= large || pair.whole >= medium {
            let at = pair.at as usize;
            phrases.push(Phrase {
                text: &data[at..at + 2],
                count: pair.count,
            });
        }
    }
    phrases
}

const fn class(b: u8) -> u8 {
    match b {
        b'a'..=b'z' | b'A'..=b'Z' => 0,
        b'0'..=b'9' => 1,
        b' ' | b'\t' | b'\n' | b'\r' => 2,
        128..=255 => 3,
        _ => 4,
    }
}

const CLASSES: [u8; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = class(i as u8);
        i += 1;
    }
    table
};

pub(super) struct Census<'a> {
    pub bytes: [u32; 256],
    pub phrases: Vec<Phrase<'a>>,
    words: Vec<Run>,
    data: &'a [u8],
}

impl<'a> Census<'a> {
    pub fn collect(data: &'a [u8], opts: &DictOptions) -> Self {
        let mut bytes = [0; 256];
        let mut words = Counts::new(data);
        let mut start = 0;
        for (i, &byte) in data.iter().enumerate() {
            bytes[byte as usize] += 1;
            if CLASSES[byte as usize] != CLASSES[data[start] as usize] || i - start == 128 {
                if i - start > 1 {
                    words.add(start, i - start);
                }
                start = i;
            }
        }
        if data.len() - start > 1 {
            words.add(start, data.len() - start);
        }
        let phrases = candidates(data, &words.items, opts);
        Self {
            bytes,
            phrases,
            words: words.items,
            data,
        }
    }

    pub fn words(&self) -> impl Iterator<Item = (&'a [u8], u32)> + '_ {
        self.words.iter().map(|w| (w.text(self.data), w.count))
    }
}

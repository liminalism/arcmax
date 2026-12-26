use std::cmp::Reverse;
use std::io::{Read, Write};

use crate::codec::traits::{CodecReport, MemoryUsage};
use crate::error::Result;

use super::phrases::{self, Census, Phrase};
use super::{invalid, read_block, DictOptions, MAX_PLAIN};

const HEADS: usize = 65536;
const MAX_CODES: usize = 255 * 256;
const NONE: u16 = u16::MAX;

pub fn dict_compress(
    input: &mut dyn Read,
    output: &mut dyn Write,
    opts: &DictOptions,
) -> Result<u64> {
    Ok(compress(input, output, opts)?.bytes_out)
}

pub(super) fn compress(
    input: &mut dyn Read,
    output: &mut dyn Write,
    opts: &DictOptions,
) -> Result<CodecReport> {
    if opts.block_size == 0 {
        return Err(invalid("zero block size"));
    }
    let limit = opts.block_size.min(MAX_PLAIN);
    let mut data = Vec::new();
    let mut report = CodecReport::default();
    loop {
        read_block(input, &mut data, limit)?;
        if data.is_empty() {
            break;
        }
        let coded = encode(&data, opts);
        let (field, bytes) = match &coded {
            Some(coded) => (coded.len() as i32, coded.as_slice()),
            None => (-(data.len() as i32), data.as_slice()),
        };
        output.write_all(&field.to_le_bytes())?;
        output.write_all(bytes)?;
        report.bytes_in += data.len() as u64;
        report.bytes_out += 4 + bytes.len() as u64;
        if data.len() < limit {
            break;
        }
    }
    Ok(report)
}

pub(super) fn memory(size: usize) -> MemoryUsage {
    let codes = MAX_CODES.min(size);
    let working = phrases::memory(size) + HEADS * 2 + codes * (size_of::<Phrase>() * 2 + 16);
    MemoryUsage {
        read_bytes: size as u64,
        write_bytes: (size * 2 + codes * 130 + 770) as u64,
        working_bytes: working as u64,
    }
}

fn encode(data: &[u8], opts: &DictOptions) -> Option<Vec<u8>> {
    let budget = if opts.min_compression <= 0 {
        u64::MAX
    } else {
        data.len() as u64 * opts.min_compression as u64
    };
    if budget <= 25800 {
        return None;
    }
    let mut census = Census::collect(data, opts);
    let mut symbols: Vec<u8> = (0..=255).collect();
    symbols.sort_unstable_by_key(|&b| (census.bytes[b as usize], Reverse(b)));
    let mut phrases = reprice(&mut census, opts);
    let singles = assign(&mut phrases, &census.bytes, &symbols, opts);
    if phrases.is_empty() && budget <= 100 * (data.len() as u64 + 258) {
        return None;
    }
    let book = Dictionary::build(&phrases, singles, &symbols);
    let coded = book.substitute(data, &census.bytes);
    (coded.len() as u64 * 100 < budget).then_some(coded)
}

fn value(p: &Phrase, width: usize, ratio: i32) -> i64 {
    let gain = (p.text.len() - width) as i64 * i64::from(p.count);
    gain - p.text.len() as i64 * (1 + i64::from(ratio.max(0)))
}

fn reprice<'a>(census: &mut Census<'a>, opts: &DictOptions) -> Vec<Phrase<'a>> {
    let mut phrases = std::mem::take(&mut census.phrases);
    if phrases.is_empty() {
        return phrases;
    }
    if phrases.len() > MAX_CODES {
        phrases.select_nth_unstable_by_key(MAX_CODES, |p| {
            (Reverse(value(p, 1, opts.min_ratio)), p.text)
        });
        phrases.truncate(MAX_CODES);
    }
    let lookup = Lookup::new(&phrases);
    let mut used = vec![0; phrases.len()];
    for (mut word, weight) in census.words() {
        while word.len() >= 2 {
            if let Some(i) = lookup.find(word, &phrases) {
                used[i] += weight;
                word = &word[phrases[i].text.len()..];
            } else {
                word = &word[1..];
            }
        }
    }
    for (p, count) in phrases.iter_mut().zip(used) {
        p.count = count;
    }
    phrases
}

fn assign(
    phrases: &mut Vec<Phrase>,
    histogram: &[u32; 256],
    symbols: &[u8],
    opts: &DictOptions,
) -> usize {
    let ratio = opts.min_ratio;
    let price = |i: usize| {
        i64::from(histogram[symbols[i] as usize]) * (20 + i64::from(opts.min_weak_chars.max(0)))
            / 20
    };
    let rank = |p: &Phrase| {
        let benefit = value(p, 1, ratio);
        benefit.min(i64::from(p.count) * 2)
    };
    phrases.sort_unstable_by_key(|p| (Reverse(rank(p)), p.text));
    let mut singles = 0;
    while singles < phrases.len().min(254) && rank(&phrases[singles]) > price(singles + 1) {
        singles += 1;
    }
    let separator = symbols[1];
    let pairs = &mut phrases[singles..];
    pairs.sort_unstable_by_key(|p| (Reverse(value(p, 2, ratio)), p.text));
    let mut count = singles;
    for i in singles..phrases.len() {
        if value(&phrases[i], 2, ratio) <= 0 {
            break;
        }
        if !phrases[i].text.contains(&separator) {
            phrases.swap(i, count);
            count += 1;
        }
    }
    phrases.truncate(count);
    let mut accepted = 0;
    for (j, group) in phrases[singles..].chunks(256).enumerate() {
        if j >= 255 {
            break;
        }
        let slot = (singles + j + 1).min(255);
        let savings: i64 = group.iter().map(|p| value(p, 2, ratio)).sum();
        if savings <= 512 + price(slot) {
            break;
        }
        accepted += group.len();
    }
    phrases.truncate(singles + accepted);
    let keep = singles.min(255 - accepted.div_ceil(256));
    phrases.drain(keep..singles);
    phrases[..keep].sort_unstable_by_key(|p| p.text);
    phrases[keep..].sort_unstable_by_key(|p| p.text);
    keep
}

struct Lookup {
    heads: Vec<u16>,
    next: Vec<u16>,
}

fn prefix(text: &[u8]) -> usize {
    u16::from_le_bytes([text[0], text[1]]) as usize
}

impl Lookup {
    fn new(phrases: &[Phrase]) -> Self {
        let mut lookup = Self {
            heads: vec![NONE; if phrases.is_empty() { 0 } else { HEADS }],
            next: vec![NONE; phrases.len()],
        };
        let mut order: Vec<_> = (0..phrases.len()).collect();
        order.sort_unstable_by_key(|&i| phrases[i].text.len());
        for i in order {
            let key = prefix(phrases[i].text);
            lookup.next[i] = lookup.heads[key];
            lookup.heads[key] = i as u16;
        }
        lookup
    }

    fn find(&self, bytes: &[u8], phrases: &[Phrase]) -> Option<usize> {
        if bytes.len() < 2 || self.heads.is_empty() {
            return None;
        }
        let mut i = self.heads[prefix(bytes)];
        while i != NONE {
            if bytes.starts_with(phrases[i as usize].text) {
                return Some(i as usize);
            }
            i = self.next[i as usize];
        }
        None
    }
}

struct Dictionary<'a> {
    kinds: [u8; 256],
    escape: u8,
    header: Vec<u8>,
    phrases: &'a [Phrase<'a>],
    codes: Vec<[u8; 2]>,
    lookup: Lookup,
}

impl<'a> Dictionary<'a> {
    fn build(phrases: &'a [Phrase<'a>], singles: usize, symbols: &[u8]) -> Self {
        let escape = symbols[0];
        let separator = symbols[1];
        let pairs = &phrases[singles..];
        let leads = pairs.len().div_ceil(256);
        let mut kinds = [0u8; 256];
        let mut codes = Vec::with_capacity(phrases.len());
        for (p, &b) in phrases[..singles].iter().zip(&symbols[1..]) {
            kinds[b as usize] = p.text.len() as u8;
            codes.push([b, 0]);
        }
        let mut lead_bytes = symbols[1 + singles..1 + singles + leads].to_vec();
        lead_bytes.sort_unstable();
        for &b in &lead_bytes {
            kinds[b as usize] = 1;
        }
        let mut header = kinds.to_vec();
        header.resize(256 + leads * 256, 0);
        let mut order: Vec<_> = (0..singles).collect();
        order.sort_unstable_by_key(|&i| codes[i][0]);
        for i in order {
            header.extend_from_slice(phrases[i].text);
        }
        header.push(separator);
        let mut last: &[u8] = &[];
        for (i, p) in pairs.iter().enumerate() {
            let keep = p.text.iter().zip(last).take_while(|(a, b)| a == b).count();
            header[256 + i] = keep as u8;
            header.extend_from_slice(&p.text[keep..]);
            header.push(separator);
            last = p.text;
            codes.push([lead_bytes[i / 256], i as u8]);
        }
        header.resize(header.len() + leads * 256 - pairs.len(), separator);
        header.push(escape);
        Self {
            kinds,
            escape,
            header,
            phrases,
            codes,
            lookup: Lookup::new(phrases),
        }
    }

    fn substitute(mut self, mut data: &[u8], counts: &[u32; 256]) -> Vec<u8> {
        let mut escaped = counts[self.escape as usize] as usize;
        for (&kind, &n) in self.kinds.iter().zip(counts) {
            if kind != 0 {
                escaped += n as usize;
            }
        }
        self.header.reserve_exact(data.len() + escaped);
        while !data.is_empty() {
            if let Some(i) = self.lookup.find(data, self.phrases) {
                let [b, c] = self.codes[i];
                self.header.push(b);
                if self.kinds[b as usize] == 1 {
                    self.header.push(c);
                }
                data = &data[self.phrases[i].text.len()..];
            } else {
                let b = data[0];
                if b == self.escape || self.kinds[b as usize] != 0 {
                    self.header.push(self.escape);
                }
                self.header.push(b);
                data = &data[1..];
            }
        }
        self.header
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_thresholds_apply_before_selection() {
        let data = b"bay bat bar bad hi hi cat cat stem stem";
        let opts = DictOptions {
            min_large_cnt: 4,
            min_medium_cnt: 2,
            min_small_cnt: 2,
            ..Default::default()
        };
        let census = Census::collect(data, &opts);
        let contains = |text: &[u8]| census.phrases.iter().any(|p| p.text == text);
        assert!(contains(b"ba"));
        assert!(!contains(b"at"));
        assert!(contains(b"hi"));
        assert!(contains(b"cat"));
        assert!(contains(b"stem"));
        let stricter = DictOptions {
            min_large_cnt: 5,
            min_medium_cnt: 3,
            min_small_cnt: 3,
            ..opts
        };
        assert!(Census::collect(data, &stricter).phrases.is_empty());
    }

    #[test]
    fn gain_and_escape_cost_can_veto_takeovers() {
        let symbols: Vec<_> = (0..=255).collect();
        let decide = |min_weak_chars, min_ratio| {
            let opts = DictOptions {
                min_weak_chars,
                min_ratio,
                ..Default::default()
            };
            let mut choices = vec![Phrase {
                text: b"hi",
                count: 40,
            }];
            assign(&mut choices, &[19; 256], &symbols, &opts)
        };
        assert_eq!(decide(0, 0), 1);
        assert_eq!(decide(20, 0), 0);
        assert_eq!(decide(0, 10), 0);
    }

    #[test]
    fn full_lexicographic_pair_tables_and_unused_entries() {
        let entries: Vec<_> = (0..270u16).map(|i| format!("item{i:03}")).collect();
        let phrases: Vec<_> = entries
            .iter()
            .map(|s| Phrase {
                text: s.as_bytes(),
                count: 100,
            })
            .collect();
        let symbols: Vec<u8> = (0..=255).rev().collect();
        let book = Dictionary::build(&phrases, 0, &symbols);
        assert_eq!(book.header[256], 0);
        assert_eq!(book.header[512], 6);
        assert_eq!(book.codes[255], [253, 255]);
        assert_eq!(book.codes[256], [254, 0]);
        let end = book.header.len() - 1;
        assert_eq!(book.header[end], 255);
        assert!(book.header[end - (512 - 270)..end]
            .iter()
            .all(|&b| b == 254));
    }
}

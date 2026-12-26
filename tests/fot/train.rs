use super::corpus;
#[path = "../../src/codec/filters/fot/fold.rs"]
mod fold;
use std::{cmp::Reverse, collections::HashMap, io::Write};

const SIZE: usize = 32640;
fn class(b: u8) -> u8 {
    match b {
        b'a'..=b'z' | 128..=255 => 0,
        b'0'..=b'9' => 1,
        b' ' => 2,
        fold::ESC..=fold::RUN => 3,
        _ => 4,
    }
}

fn count(raw: &[u8], counts: &mut HashMap<Vec<u8>, u32>) {
    let folded = fold::fold(raw);
    let mut data = &folded[..];
    while !data.is_empty() {
        let start = usize::from(data.len() > 1 && data[0] == b' ');
        let kind = class(data[start]);
        let mut n = start + 1;
        while n < data.len() && n < 24 && class(data[n]) == kind {
            n += 1;
        }
        let key = &data[..n];
        if let Some(c) = counts.get_mut(key) {
            *c += 1;
        } else {
            counts.insert(key.to_vec(), 1);
        }
        data = &data[n..];
    }
}

type Pair = (u16, u16);
fn merge(ids: &mut Vec<u16>, merges: &HashMap<Pair, u16>) {
    let mut end = 0;
    let mut i = 0;
    while i < ids.len() {
        let id = ids[i];
        i += 1;
        if let Some(&next) = ids.get(i).and_then(|&right| merges.get(&(id, right))) {
            ids[end] = next;
            i += 1;
        } else {
            ids[end] = id;
        }
        end += 1;
    }
    ids.truncate(end);
}

#[test]
#[ignore = "requires public training corpora and writes a candidate vocabulary"]
fn generate() {
    let mut counts = HashMap::new();
    count(&corpus::wiki(true), &mut counts);
    count(&corpus::crates(true), &mut counts);
    let mut words: Vec<(Vec<u16>, u32)> = counts
        .into_iter()
        .filter(|(_, n)| *n >= 3)
        .map(|(w, n)| (w.into_iter().map(u16::from).collect(), n))
        .collect();
    let mut vocab: Vec<_> = (0..=255u8).map(|b| vec![b]).collect();
    let mut known: HashMap<_, _> = vocab.iter().cloned().zip(0u16..).collect();
    let mut freq = vec![0u32; SIZE];
    while vocab.len() < SIZE {
        let mut pairs = HashMap::new();
        words.retain(|(w, n)| {
            if w.len() == 1 {
                freq[w[0] as usize] += n;
                return false;
            }
            for p in w.windows(2) {
                *pairs.entry((p[0], p[1])).or_insert(0u32) += n;
            }
            true
        });
        let mut top: Vec<_> = pairs.into_iter().filter(|&(_, n)| n >= 3).collect();
        let batch = (vocab.len() / 8).min(SIZE - vocab.len()).min(top.len());
        assert!(batch > 0);
        let order = |&(p, n): &(Pair, u32)| (Reverse(n), p);
        top.select_nth_unstable_by_key(batch - 1, order);
        top.truncate(batch);
        top.sort_unstable_by_key(order);
        let mut merges = HashMap::new();
        for ((a, b), _) in top {
            let mut bytes = vocab[a as usize].clone();
            bytes.extend_from_slice(&vocab[b as usize]);
            let id = *known.entry(bytes.clone()).or_insert_with(|| {
                vocab.push(bytes);
                (vocab.len() - 1) as u16
            });
            merges.insert((a, b), id);
        }
        for (w, _) in &mut words {
            merge(w, &merges);
        }
    }
    for (w, n) in words {
        for id in w {
            freq[id as usize] += n;
        }
    }
    let mut ranked: Vec<_> = vocab.into_iter().zip(freq).collect();
    ranked.sort_by_key(|(_, n)| Reverse(*n));
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    for (word, _) in ranked {
        encoder.write_all(&[word.len() as u8]).unwrap();
        encoder.write_all(&word).unwrap();
    }
    let asset = encoder.finish().unwrap();
    assert!(asset.len() <= 250 * 1024);
    println!("{} bytes, BLAKE3 {}", asset.len(), blake3::hash(&asset));
    std::fs::create_dir_all(".agent/scratch").unwrap();
    std::fs::write(".agent/scratch/fot.deflate", asset).unwrap();
}

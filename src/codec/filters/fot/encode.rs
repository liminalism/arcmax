use super::{
    fold::fold,
    trie::{matches, trie, Node},
    wire::*,
    FotMode, FotOptions,
};
use crate::error::{ArcError, Result};
use std::cmp::Reverse;

const WINDOW: usize = 65536;

#[derive(Clone, Copy, Default)]
struct Step {
    cost: u32,
    id: u16,
    len: u8,
}

fn viterbi(mut data: &[u8], nodes: &[Node], mut emit: impl FnMut(u16)) {
    let mut path = vec![Step::default(); WINDOW.min(data.len()) + 1];
    while !data.is_empty() {
        let end = if data.len() <= WINDOW {
            data.len()
        } else {
            let tail = &data[WINDOW - 1024..WINDOW];
            tail.iter()
                .rposition(|&b| b == b'\n' || b == b' ')
                .map_or(WINDOW, |i| WINDOW - 1024 + i)
        };
        let window = &data[..end];
        path[end].cost = 0;
        for i in (0..end).rev() {
            let mut best = Step {
                cost: u32::MAX,
                ..Step::default()
            };
            matches(nodes, &window[i..], |len, node| {
                let cost = path[i + len].cost + node.cost as u32;
                if cost < best.cost {
                    best = Step {
                        cost,
                        id: node.id,
                        len: len as u8,
                    };
                }
            });
            path[i] = best;
        }
        let mut i = 0;
        while i < end {
            emit(path[i].id);
            i += path[i].len as usize;
        }
        data = &data[end..];
    }
}

fn tokenize(mut data: &[u8], mode: FotMode, mut emit: impl FnMut(u16)) {
    let nodes = trie();
    if mode == FotMode::Viterbi {
        return viterbi(data, nodes, emit);
    }
    while !data.is_empty() {
        let mut best = (0, 0);
        matches(nodes, data, |len, node| best = (len, node.id));
        emit(best.1);
        data = &data[best.0..];
    }
}

fn write_rank(rank: u16, out: &mut Vec<u8>) {
    if rank < SHORT as u16 {
        out.push(rank as u8);
    } else {
        out.extend_from_slice(&(rank + BIAS).to_be_bytes());
    }
}

fn tokens(bytes: &[u8], opts: FotOptions, out: &mut Vec<u8>) {
    let count_at = out.len();
    out.push(0);
    if !opts.adaptive || bytes.len() < 1024 {
        return tokenize(bytes, opts.mode, |id| write_rank(id, out));
    }
    let mut freq = vec![0u64; SIZE];
    let mut ids = Vec::with_capacity(bytes.len() / 2);
    tokenize(bytes, opts.mode, |id| {
        freq[id as usize] += 1;
        ids.push(id);
    });
    let mut ranks: Vec<_> = (0..SIZE as u16).collect();
    let (short, long) = ranks.split_at_mut(SHORT);
    short.sort_unstable_by_key(|&id| (freq[id as usize], id));
    let order = |&id: &u16| (Reverse(freq[id as usize]), id);
    long.select_nth_unstable_by_key(SHORT, order);
    long[..SHORT].sort_unstable_by_key(order);
    let mut map: Vec<_> = (0..SIZE as u16).collect();
    for (&low, &high) in short.iter().zip(long.iter()) {
        if freq[high as usize] <= freq[low as usize] + 3 {
            break;
        }
        out[count_at] += 1;
        out.push(low as u8);
        out.extend_from_slice(&high.to_le_bytes());
        map.swap(low as usize, high as usize);
    }
    for id in ids {
        write_rank(map[id as usize], out);
    }
}

pub(super) fn encode(input: &[u8], opts: FotOptions, out: &mut Vec<u8>) -> Result<()> {
    if input.len() as u64 > MAX_INPUT {
        return Err(ArcError::LimitExceeded("FOT input exceeds 2 GiB".into()));
    }
    out.extend_from_slice(MAGIC);
    let flag = out.len();
    out.push(RAW);
    out.extend_from_slice(&(input.len() as u64).to_le_bytes());
    let start = out.len();
    let sample = &input[..input.len().min(4096)];
    if sample.iter().filter(|&&b| b == 0).count() > sample.len() / 100
        || opts.mode == FotMode::CaseOnly && !opts.case_fold
    {
        out.extend_from_slice(input);
        return Ok(());
    }
    let folded = opts.case_fold.then(|| fold(input));
    let bytes = folded.as_deref().unwrap_or(input);
    if opts.mode == FotMode::CaseOnly {
        out[flag] = CASE;
        out.extend_from_slice(bytes);
        return Ok(());
    }
    tokens(bytes, opts, out);
    if out.len() - start >= input.len() {
        out.truncate(start);
        out.extend_from_slice(input);
        return Ok(());
    }
    out[flag] = if opts.case_fold {
        FOLDED_TOKENS
    } else {
        TOKENS
    };
    Ok(())
}

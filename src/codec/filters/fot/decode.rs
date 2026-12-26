use super::{
    fold::{CAP, ESC, RUN},
    wire::*,
};
use crate::error::Result;

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk::<N>().ok_or(INVALID)?;
    *input = rest;
    Ok(*bytes)
}

fn swaps(input: &mut &[u8]) -> Result<Vec<u16>> {
    let [count] = take(input)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count as usize > SHORT || input.len() < count as usize * 3 {
        return Err(INVALID);
    }
    let mut map: Vec<_> = (0..SIZE as u16).collect();
    for _ in 0..count {
        let [short, a, b] = take(input)?;
        let i = short as usize;
        let j = u16::from_le_bytes([a, b]) as usize;
        if i >= SHORT || !(SHORT..SIZE).contains(&j) || map[i] as usize != i || map[j] as usize != j
        {
            return Err(INVALID);
        }
        map.swap(i, j);
    }
    Ok(map)
}

fn expand(mut input: &[u8], out: &mut Vec<u8>, limit: u64) -> Result<()> {
    let map = swaps(&mut input)?;
    let vocab = vocab();
    let start = out.len();
    out.try_reserve(input.len().saturating_mul(2))
        .map_err(|_| INVALID)?;
    while let Some((&lead, rest)) = input.split_first() {
        input = rest;
        let rank = if lead < 128 {
            lead as usize
        } else {
            let [tail] = take(&mut input)?;
            (u16::from_be_bytes([lead, tail]) - BIAS) as usize
        };
        if rank >= SIZE {
            return Err(INVALID);
        }
        let id = if map.is_empty() {
            rank
        } else {
            map[rank] as usize
        };
        let word = vocab.word(id);
        if (out.len() - start) as u64 + word.len() as u64 > limit {
            return Err(INVALID);
        }
        if out.capacity() - out.len() < word.len() {
            out.try_reserve(word.len()).map_err(|_| INVALID)?;
        }
        out.extend_from_slice(word);
    }
    Ok(())
}

fn unfold(bytes: &mut [u8]) -> Result<usize> {
    let mut read = 0;
    let mut write = 0;
    while read < bytes.len() {
        let b = bytes[read];
        read += 1;
        if !(ESC..=RUN).contains(&b) {
            bytes[write] = b;
            write += 1;
            continue;
        }
        if b == ESC {
            let &quoted = bytes.get(read).ok_or(INVALID)?;
            if !(ESC..=RUN).contains(&quoted) {
                return Err(INVALID);
            }
            bytes[write] = quoted;
            read += 1;
            write += 1;
            continue;
        }
        let n = if b == CAP {
            1
        } else {
            let &n = bytes.get(read).ok_or(INVALID)?;
            if !(2..=127).contains(&n) {
                return Err(INVALID);
            }
            read += 1;
            n as usize
        };
        if bytes.get(read) == Some(&b' ') {
            bytes[write] = b' ';
            write += 1;
            read += 1;
        }
        if n > bytes.len() - read {
            return Err(INVALID);
        }
        for _ in 0..n {
            let c = bytes[read];
            if !c.is_ascii_lowercase() {
                return Err(INVALID);
            }
            bytes[write] = c.to_ascii_uppercase();
            write += 1;
            read += 1;
        }
    }
    Ok(write)
}

pub(super) fn decode(mut input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let magic = take(&mut input)?;
    let [mode] = take(&mut input)?;
    let len = u64::from_le_bytes(take(&mut input)?);
    if &magic != MAGIC || len > MAX_INPUT {
        return Err(INVALID);
    }
    let start = out.len();
    let limit = if matches!(mode, CASE | FOLDED_TOKENS) {
        2 * len
    } else {
        len
    };
    match mode {
        RAW | CASE if input.len() as u64 <= limit => {
            out.try_reserve(input.len()).map_err(|_| INVALID)?;
            out.extend_from_slice(input);
        }
        TOKENS | FOLDED_TOKENS => expand(input, out, limit)?,
        _ => return Err(INVALID),
    }
    if matches!(mode, CASE | FOLDED_TOKENS) {
        let written = unfold(&mut out[start..])?;
        out.truncate(start + written);
    }
    if (out.len() - start) as u64 != len {
        return Err(INVALID);
    }
    Ok(())
}

use crate::error::{ArcError, Result};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzpOptions {
    pub min_match: usize,
    pub hash_size_log: u8,
}

impl Default for LzpOptions {
    fn default() -> Self {
        Self {
            min_match: 32,
            hash_size_log: 18,
        }
    }
}

impl LzpOptions {
    pub fn parse(params: &[String]) -> Result<Self> {
        let mut options = Self::default();
        for param in params {
            let p = param.to_ascii_lowercase();
            if let Some(n) = p.strip_prefix('m') {
                options.min_match = decimal(n)?;
            } else if let Some(n) = p.strip_prefix('h') {
                options.hash_size_log = bits(n)?;
            } else {
                return Err(invalid(param));
            }
        }
        options.validate()?;
        Ok(options)
    }

    pub fn method_string(&self) -> String {
        format!("lzp:m{}:h{}", self.min_match, self.hash_size_log)
    }

    pub(super) fn validate(&self) -> Result<()> {
        if self.min_match == 0 || self.hash_size_log > 28 {
            return Err(invalid(&self.method_string()));
        }
        Ok(())
    }
}

pub(super) fn invalid(param: &str) -> ArcError {
    ArcError::InvalidMethod(format!("invalid lzp parameter: {param}"))
}

pub(super) fn decimal(value: &str) -> Result<usize> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(value));
    }
    value.parse().map_err(|_| invalid(value))
}

pub(super) fn bits(value: &str) -> Result<u8> {
    match decimal(value)? {
        n @ 0..=28 => Ok(n as u8),
        _ => Err(invalid(value)),
    }
}

pub(super) fn error(message: &str) -> ArcError {
    ArcError::Codec {
        codec: "lzp",
        message: message.into(),
    }
}

pub(super) enum Positions<P> {
    Dense(Vec<P>),
    Sparse(HashMap<usize, P>),
}

impl<P: Copy + Default> Positions<P> {
    pub(super) fn new(bits: u8, bytes: usize) -> Self {
        let size = 1usize << bits;
        if size > 4096 && size > bytes.saturating_mul(8) {
            Self::Sparse(HashMap::new())
        } else {
            Self::Dense(vec![P::default(); size])
        }
    }

    #[inline]
    pub(super) fn slot(&mut self, key: usize) -> &mut P {
        match self {
            Self::Dense(values) => &mut values[key],
            Self::Sparse(values) => values.entry(key).or_default(),
        }
    }
}

#[inline]
pub(super) fn match_length(data: &[u8], pos: usize, source: usize, minimum: usize) -> usize {
    let target = &data[pos..];
    let prior = &data[source..];
    if target.len() < minimum
        || prior[0] != target[0]
        || prior[minimum - 1] != target[minimum - 1]
        || prior[..minimum] != target[..minimum]
    {
        return 0;
    }
    let mut length = minimum;
    while length + 8 <= target.len() {
        let a = u64::from_le_bytes(prior[length..length + 8].try_into().unwrap());
        let b = u64::from_le_bytes(target[length..length + 8].try_into().unwrap());
        if a != b {
            return length + (a ^ b).trailing_zeros() as usize / 8;
        }
        length += 8;
    }
    while length < target.len() && target[length] == prior[length] {
        length += 1;
    }
    length
}

#[inline]
pub(super) fn copy_match(
    output: &mut Vec<u8>,
    source: usize,
    mut length: usize,
    limit: usize,
) -> Result<()> {
    if source >= output.len() || length > limit - output.len() {
        return Err(error("invalid match or output limit exceeded"));
    }
    output
        .try_reserve(length)
        .map_err(|_| error("match too large"))?;
    while length > 0 {
        let chunk = length.min(output.len() - source);
        output.extend_from_within(source..source + chunk);
        length -= chunk;
    }
    Ok(())
}

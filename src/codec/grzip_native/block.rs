use super::filter::{self, Filter};
use super::{entropy, error, transform};
use crate::codec::grzip::{MTF, NO_FILTER, ST4};
use crate::codec::lzp_codec::{lzp_decode, lzp_encode};
use crate::error::Result;

pub(super) const LIMIT: usize = (8 << 20) - 512;
pub(super) const HEADER: usize = 28;
const MAX_DEPTH: usize = 3;

#[derive(Clone, Copy)]
struct Prediction {
    min: usize,
    bits: u8,
}

impl Prediction {
    fn from_mode(mode: i32) -> Result<Option<Self>> {
        let bits = (mode >> 8) as u8;
        if mode < 0 || bits > 26 {
            return Err(error("invalid LZP mode"));
        }
        if mode >> 8 == 0 {
            return Ok(None);
        }
        Ok(Some(Self {
            min: (mode >> 16) as usize % 32767,
            bits,
        }))
    }

    fn expand(self, body: &[u8], size: usize) -> Result<Vec<u8>> {
        lzp_decode(body, size, self.min, self.bits)
    }
}

enum Payload {
    Plain,
    Predicted(Prediction),
    Records(Filter),
    Transformed {
        prediction: Option<Prediction>,
        mtf: bool,
        st4: bool,
        index: u32,
        size: usize,
    },
}

pub(super) struct Block {
    pub(super) raw: usize,
    pub(super) len: usize,
    payload: Payload,
}

impl Block {
    pub(super) fn parse(header: &[u8], limit: usize) -> Result<Self> {
        let fields = header
            .first_chunk::<HEADER>()
            .ok_or_else(|| error("truncated block header"))?;
        let [raw, mode, aux, index, len, reserved1, reserved2] = std::array::from_fn(|i| {
            i32::from_le_bytes(fields[i * 4..i * 4 + 4].try_into().unwrap())
        });
        if reserved1 != 0 || reserved2 != 0 {
            return Err(error("nonzero reserved field"));
        }
        let raw = raw as usize;
        let len = len as usize;
        if !(1..=limit.min(LIMIT)).contains(&raw) || !(1..=LIMIT).contains(&len) {
            return Err(error("invalid block size"));
        }
        let payload = match mode {
            -2 => Payload::Records(Filter::parse(aux)?),
            -1 if aux == 0 && raw == len => Payload::Plain,
            -1 => Payload::Predicted(
                Prediction::from_mode(aux)?.ok_or_else(|| error("invalid stored block"))?,
            ),
            0.. => {
                let prediction = Prediction::from_mode(mode)?;
                let size = aux as usize;
                if !(1..=raw).contains(&size) || prediction.is_none() && raw != size {
                    return Err(error("invalid transform size"));
                }
                let st4 = mode & ST4 != 0;
                transform::check_index(index as u32, size.next_multiple_of(8), st4)?;
                Payload::Transformed {
                    prediction,
                    mtf: mode & MTF != 0,
                    st4,
                    index: index as u32,
                    size,
                }
            }
            _ => return Err(error("unknown block mode")),
        };
        Ok(Self { raw, len, payload })
    }

    pub(super) fn decode(&self, body: &[u8], depth: usize) -> Result<Vec<u8>> {
        if body.len() != self.len {
            return Err(error("wrong body size"));
        }
        let decoded = match self.payload {
            Payload::Plain => body.to_vec(),
            Payload::Predicted(p) => p.expand(body, self.raw)?,
            Payload::Records(filter) => self.records(body, filter, depth)?,
            Payload::Transformed {
                prediction,
                mtf,
                st4,
                index,
                size,
            } => {
                let padded = size.next_multiple_of(8);
                let column = if mtf {
                    entropy::decode::<true>(body, padded)?
                } else {
                    entropy::decode::<false>(body, padded)?
                };
                let mut data = transform::inverse(&column, index, st4)?;
                if data[size..].iter().any(|&b| b != 0) {
                    return Err(error("nonzero padding"));
                }
                data.truncate(size);
                match prediction {
                    Some(p) => p.expand(&data, self.raw)?,
                    None => data,
                }
            }
        };
        if decoded.len() != self.raw {
            return Err(error("decoded block length mismatch"));
        }
        Ok(decoded)
    }

    fn records(&self, mut body: &[u8], filter: Filter, depth: usize) -> Result<Vec<u8>> {
        if depth >= MAX_DEPTH {
            return Err(error("record nesting limit"));
        }
        let mut planes = Vec::new();
        for _ in 0..filter.count() {
            let part = Self::parse(body, self.raw - planes.len())?;
            let (payload, rest) = body[HEADER..]
                .split_at_checked(part.len)
                .ok_or_else(|| error("truncated record part"))?;
            planes.extend_from_slice(&part.decode(payload, depth + 1)?);
            body = rest;
        }
        if !body.is_empty() || planes.len() != self.raw {
            return Err(error("record size mismatch"));
        }
        Ok(filter.undo(&planes))
    }
}

fn framed(raw: usize, mode: i32, aux: i32, index: u32, data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(HEADER + data.len());
    for value in [raw as i32, mode, aux, index as i32, data.len() as i32, 0, 0] {
        output.extend_from_slice(&value.to_le_bytes());
    }
    output.extend_from_slice(data);
    output
}

fn simple(raw: &[u8], mut mode: i32) -> Result<Vec<u8>> {
    if raw.len() < 32 {
        return Ok(framed(raw.len(), -1, 0, 0, raw));
    }
    let prediction = Prediction::from_mode(mode)?;
    let mut data = if let Some(p) = prediction {
        lzp_encode(raw, p.min, p.bits)?
    } else {
        Vec::new()
    };
    if data.is_empty() || data.len() >= raw.len() {
        mode &= 255;
        data.clear();
        data.extend_from_slice(raw);
    }
    let size = data.len();
    data.resize(size.next_multiple_of(8), 0);
    let (column, index) = transform::forward(&data, mode & ST4 != 0);
    let body = if mode & MTF != 0 {
        entropy::encode::<true>(&column)?
    } else {
        entropy::encode::<false>(&column)?
    };
    if body.len() >= size {
        Ok(framed(raw.len(), -1, mode & !255, 0, &data[..size]))
    } else {
        Ok(framed(raw.len(), mode, size as i32, index, &body))
    }
}

pub(super) fn encode(raw: &[u8], mode: i32) -> Result<Vec<u8>> {
    let mode = if (mode >> 8) as u8 > 24 {
        (mode & !0xff00) | (24 << 8)
    } else {
        mode
    };
    if mode & NO_FILTER != 0 {
        return simple(raw, mode);
    }
    let Some(filter) = filter::choose(raw) else {
        return simple(raw, mode);
    };
    let planes = filter.apply(raw);
    let mut body = Vec::new();
    for part in filter.parts(&planes) {
        body.extend_from_slice(&simple(part, mode | NO_FILTER)?);
        if body.len() >= raw.len() {
            return simple(raw, mode);
        }
    }
    Ok(framed(raw.len(), -2, filter as i32, 0, &body))
}

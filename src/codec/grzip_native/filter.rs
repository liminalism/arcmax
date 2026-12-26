use super::error;
use crate::error::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum Filter {
    Pairs = 1,
    Quads = 2,
    Delta16 = 3,
    Delta32 = 4,
}

impl Filter {
    pub(super) fn parse(id: i32) -> Result<Self> {
        match id {
            1 => Ok(Self::Pairs),
            2 => Ok(Self::Quads),
            3 => Ok(Self::Delta16),
            4 => Ok(Self::Delta32),
            _ => Err(error("unknown record filter")),
        }
    }

    pub(super) fn count(self) -> usize {
        match self {
            Self::Pairs | Self::Delta16 => 2,
            Self::Quads | Self::Delta32 => 4,
        }
    }

    pub(super) fn parts(self, input: &[u8]) -> impl Iterator<Item = &[u8]> {
        let n = self.count();
        let step = input.len() / n;
        (0..n).map(move |i| {
            let end = if i + 1 == n {
                input.len()
            } else {
                (i + 1) * step
            };
            &input[i * step..end]
        })
    }

    pub(super) fn apply(self, data: &[u8]) -> Vec<u8> {
        let width = self.count();
        let n = data.len() / width;
        let mut planes = Vec::with_capacity(data.len());
        match self {
            Self::Pairs | Self::Quads => {
                for i in 0..width {
                    planes.extend(data.iter().skip(i).step_by(width).copied());
                }
            }
            Self::Delta16 | Self::Delta32 => {
                planes.resize(n * width, 0);
                let mut last = 0u32;
                for (i, bytes) in data.chunks_exact(width).enumerate() {
                    let value = if width == 2 {
                        u16::from_le_bytes(bytes.try_into().unwrap()) as u32
                    } else {
                        u32::from_le_bytes(bytes.try_into().unwrap())
                    };
                    let delta = value.wrapping_sub(last);
                    let sign = (delta >> (width * 8 - 1)) & 1;
                    let z = (delta << 1) ^ 0u32.wrapping_sub(sign);
                    planes[i] = (z >> (8 * (width - 1))) as u8;
                    planes[n + i] = z as u8;
                    if width == 4 {
                        planes[2 * n + i] = (z >> 8) as u8;
                        planes[3 * n + i] = (z >> 16) as u8;
                    }
                    last = value;
                }
                planes.extend_from_slice(&data[n * width..]);
            }
        }
        planes
    }

    pub(super) fn undo(self, planes: &[u8]) -> Vec<u8> {
        let width = self.count();
        let n = planes.len() / width;
        let mut data = Vec::with_capacity(planes.len());
        match self {
            Self::Pairs | Self::Quads => {
                data.resize(planes.len(), 0);
                let mut values = planes.iter();
                for i in 0..width {
                    for byte in data.iter_mut().skip(i).step_by(width) {
                        *byte = *values.next().unwrap();
                    }
                }
            }
            Self::Delta16 | Self::Delta32 => {
                let mut last = 0u32;
                for i in 0..n {
                    let z = if width == 2 {
                        u16::from_be_bytes([planes[i], planes[n + i]]) as u32
                    } else {
                        u32::from_le_bytes([
                            planes[n + i],
                            planes[2 * n + i],
                            planes[3 * n + i],
                            planes[i],
                        ])
                    };
                    let delta = (z >> 1) ^ 0u32.wrapping_sub(z & 1);
                    last = last.wrapping_add(delta);
                    data.extend_from_slice(&last.to_le_bytes()[..width]);
                }
                data.extend_from_slice(&planes[n * width..]);
            }
        }
        data
    }
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &byte in bytes {
        counts[byte as usize] += 1;
    }
    let log = (bytes.len() as f64).log2();
    counts
        .into_iter()
        .filter(|&n| n > 0)
        .map(|n| n as f64 * (log - (n as f64).log2()))
        .sum()
}

pub(super) fn choose(data: &[u8]) -> Option<Filter> {
    if data.len() < 256 {
        return None;
    }
    let sample = &data[..data.len().min(16384)];
    let mut best = entropy(sample) - sample.len() as f64 * 0.15;
    let mut choice = None;
    for filter in [
        Filter::Pairs,
        Filter::Quads,
        Filter::Delta16,
        Filter::Delta32,
    ] {
        let planes = filter.apply(sample);
        let cost = filter.parts(&planes).map(entropy).sum::<f64>() + 224.0 * filter.count() as f64;
        if cost < best {
            best = cost;
            choice = Some(filter);
        }
    }
    choice
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uneven_planes_and_wrapping_deltas() {
        for filter in [
            Filter::Pairs,
            Filter::Quads,
            Filter::Delta16,
            Filter::Delta32,
        ] {
            for n in 0..=1027 {
                let data: Vec<_> = (0..n).map(|i| (i * 71 + i * i) as u8).collect();
                assert_eq!(filter.undo(&filter.apply(&data)), data);
            }
        }
    }
}

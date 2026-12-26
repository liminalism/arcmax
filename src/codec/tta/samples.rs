use super::PcmLayout;

fn integer<const B: usize>(bytes: &[u8]) -> i32 {
    match B {
        1 => i32::from(bytes[0]) - 128,
        2 => i16::from_le_bytes([bytes[0], bytes[1]]).into(),
        3 => i32::from_le_bytes([0, bytes[0], bytes[1], bytes[2]]) >> 8,
        _ => unreachable!(),
    }
}

fn integer_plane<const B: usize>(frame: &[u8], channels: usize, index: usize, plane: &mut [i32]) {
    let pos = index * B;
    for (row, x) in frame.chunks_exact(channels * B).zip(plane) {
        let current = integer::<B>(&row[pos..]);
        *x = if index + 1 < channels {
            integer::<B>(&row[pos + B..]) - current
        } else if index != 0 {
            current - (current - integer::<B>(&row[pos - B..])) / 2
        } else {
            current
        };
    }
}

fn float_plane(frame: &[u8], channels: usize, index: usize, plane: &mut [i32]) {
    let pos = (index % channels) * 4;
    for (row, x) in frame.chunks_exact(4 * channels).zip(plane) {
        let [a, b, c, d] = *row[pos..].first_chunk::<4>().unwrap();
        let high = u16::from_le_bytes([c, d]);
        *x = if index < channels {
            i32::from(high & 0x7fff) - 0x3f80
        } else {
            let magnitude = i32::from(u16::from_le_bytes([a, b]).reverse_bits()) + 1;
            if high & 0x8000 == 0 {
                magnitude
            } else {
                -magnitude
            }
        };
    }
}

pub(super) fn extract(frame: &[u8], layout: PcmLayout, index: usize, plane: &mut [i32]) {
    let channels = layout.channels as usize;
    match (layout.width(), channels) {
        (1, _) => integer_plane::<1>(frame, channels, index, plane),
        (2, 2) => integer_plane::<2>(frame, 2, index, plane),
        (2, _) => integer_plane::<2>(frame, channels, index, plane),
        (3, _) => integer_plane::<3>(frame, channels, index, plane),
        (4, _) => float_plane(frame, channels, index, plane),
        _ => unreachable!(),
    }
}

fn unmix(planes: &mut [i32], samples: usize) {
    if planes.len() == samples {
        return;
    }
    let (differences, last) = planes.split_at_mut(planes.len() - samples);
    for (x, &delta) in last
        .iter_mut()
        .zip(&differences[differences.len() - samples..])
    {
        *x = x.wrapping_add(delta / 2);
    }
    let mut right = last;
    for left in differences.rchunks_exact_mut(samples) {
        for (x, &y) in left.iter_mut().zip(right.iter()) {
            *x = y.wrapping_sub(*x);
        }
        right = left;
    }
}

fn integer_bytes<const B: usize>(planes: &[i32], samples: usize, bytes: &mut [u8]) {
    let stride = bytes.len() / samples;
    for (channel, plane) in planes.chunks_exact(samples).enumerate() {
        let pos = channel * B;
        for (dst, &x) in bytes.chunks_exact_mut(stride).zip(plane) {
            let x = if B == 1 { x.wrapping_add(128) } else { x };
            dst[pos..pos + B].copy_from_slice(&x.to_le_bytes()[..B]);
        }
    }
}

fn float_bytes(planes: &[i32], samples: usize, bytes: &mut [u8]) {
    let (high, low) = planes.split_at(planes.len() / 2);
    let stride = bytes.len() / samples;
    for (channel, upper) in high.chunks_exact(samples).enumerate() {
        let lower = &low[channel * samples..];
        let pos = channel * 4;
        for ((dst, &x), &m) in bytes.chunks_exact_mut(stride).zip(upper).zip(lower) {
            let sign = (m as u32) & 0x8000_0000;
            let exponent = ((x as u32).wrapping_add(0x3f80) & 0x7fff) << 16;
            let fraction = (m.unsigned_abs().wrapping_sub(1) as u16).reverse_bits();
            let bits = sign | exponent | u32::from(fraction);
            dst[pos..pos + 4].copy_from_slice(&bits.to_le_bytes());
        }
    }
}

pub(super) fn interleave(planes: &mut [i32], layout: PcmLayout, samples: usize) -> Vec<u8> {
    if samples == 0 {
        return Vec::new();
    }
    let mut bytes = vec![0; samples * layout.stride()];
    if layout.is_float {
        float_bytes(planes, samples, &mut bytes);
        return bytes;
    }
    unmix(planes, samples);
    match layout.width() {
        1 => integer_bytes::<1>(planes, samples, &mut bytes),
        2 => integer_bytes::<2>(planes, samples, &mut bytes),
        3 => integer_bytes::<3>(planes, samples, &mut bytes),
        _ => unreachable!(),
    }
    bytes
}

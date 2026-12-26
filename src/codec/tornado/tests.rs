use super::decode::decompress;
use super::emit::{Adaptive, Arithmetic, Bits, Bytes, Entropy, Huffman, Output, Tokens};
use super::format::{Recent, DIST, FIXED, LENGTH, REBUILD, REPEAT, SYMBOLS};
use super::{tables, EntropyKind, TornadoHeader};

fn stream(method: EntropyKind, window: u32, mut emit: impl FnMut(&mut dyn Tokens)) -> Vec<u8> {
    let mut bytes = Vec::new();
    TornadoHeader {
        method,
        min_len: 2,
        window,
    }
    .write(&mut bytes)
    .unwrap();
    let mut output = Output::new(&mut bytes);
    fn write(mut writer: impl Tokens, emit: &mut impl FnMut(&mut dyn Tokens)) {
        emit(&mut writer);
        writer.finish().unwrap();
    }
    match method {
        EntropyKind::Byte | EntropyKind::Store => write(Bytes::new(&mut output, 2), &mut emit),
        EntropyKind::Bit => write(Bits::new(&mut output, 2), &mut emit),
        EntropyKind::Huffman => write(
            Adaptive {
                coder: Huffman::new(Bits::new(&mut output, 2)),
                min: 2,
            },
            &mut emit,
        ),
        EntropyKind::Arithmetic => write(
            Adaptive {
                coder: Arithmetic::new(&mut output),
                min: 2,
            },
            &mut emit,
        ),
    }
    output.flush().unwrap();
    bytes
}

fn decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    decompress(&mut &bytes[..], &mut out).unwrap();
    out
}

#[test]
fn arithmetic_carry_through_delayed_bytes() {
    let mut encoded = Vec::new();
    let mut output = Output::new(&mut encoded);
    let mut coder = Arithmetic::new(&mut output);
    let mut reference = vec![0u8];
    let mut low = 0u32;
    let mut range = u32::MAX;
    let mut state = 0u32;
    let mut propagated = false;
    for i in 0..65536 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let bits = if i < 10000 {
            (1 + i % 24) as u8
        } else {
            (1 + i % 30) as u8
        };
        let value = state >> (32 - bits);
        coder.raw(value, bits).unwrap();
        let first = if bits > 24 { 15 } else { bits };
        for (n, v) in [
            (first, value & ((1 << first) - 1)),
            (bits - first, value >> first),
        ] {
            range >>= n;
            let (sum, carry) = low.overflowing_add(v * range);
            low = sum;
            if carry {
                propagated |= reference.last() == Some(&255);
                increment(&mut reference);
            }
            while range < 1 << 24 {
                reference.push((low >> 24) as u8);
                low <<= 8;
                range <<= 8;
            }
        }
    }
    coder.finish().unwrap();
    output.flush().unwrap();
    reference.extend_from_slice(&low.to_be_bytes());
    assert!(propagated);
    assert_eq!(encoded.len(), reference.len());
    assert_eq!(
        encoded.iter().zip(&reference).position(|(a, b)| a != b),
        None
    );
}

fn increment(bytes: &mut [u8]) {
    for byte in bytes.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
    panic!()
}

#[test]
fn distance_and_length_transitions() {
    for method in [
        EntropyKind::Byte,
        EntropyKind::Bit,
        EntropyKind::Huffman,
        EntropyKind::Arithmetic,
    ] {
        let mut expected = Vec::new();
        let bytes = stream(method, 65537, |writer| {
            let mut recent = Recent::default();
            for i in 0..65537 {
                let byte = (i * 31 + i / 256) as u8;
                writer.literal(byte).unwrap();
                expected.push(byte);
            }
            for (i, len) in [
                2, 3, 9, 17, 18, 65, 66, 101, 102, 103, 104, 105, 106, 107, 255, 256, 257, 258,
                1024, 170001,
            ]
            .into_iter()
            .enumerate()
            {
                let d = [65537, 4095, 4096, 65536, 3, 1][i % 6];
                writer.copy(len, d, &mut recent).unwrap();
                for _ in 0..len {
                    expected.push(expected[expected.len() - d as usize]);
                }
            }
        });
        assert_eq!(decode(&bytes), expected);
        let mut invalid = bytes;
        invalid[2..6].copy_from_slice(&65536u32.to_le_bytes());
        assert!(decompress(&mut invalid.as_slice(), &mut std::io::sink()).is_err());
    }
}

#[test]
fn high_distance_byte_and_second_escape() {
    let mut bytes = stream(EntropyKind::Byte, 1 << 24, |writer| {
        let mut recent = Recent::default();
        writer.literal(37).unwrap();
        writer.copy((1 << 24) - 1, 1, &mut recent).unwrap();
        writer.copy(257, 1 << 24, &mut recent).unwrap();
    });
    let pos = bytes
        .windows(7)
        .position(|w| w == [255, 1, 254, 0, 0, 0, 255])
        .unwrap();
    bytes.drain(pos + 2..pos + 6);
    let out = decode(&bytes);
    assert_eq!(out.len(), (1 << 24) + 257);
    assert!(out.iter().all(|&b| b == 37));
}

fn restore(data: &mut [u8], width: usize) {
    let mut sum = 0u32;
    for chunk in data.chunks_exact_mut(width) {
        let mut value = [0; 4];
        value[..width].copy_from_slice(chunk);
        sum = sum.wrapping_add(u32::from_le_bytes(value));
        chunk.copy_from_slice(&sum.to_le_bytes()[..width]);
    }
}

#[test]
fn overlapping_tables_preserve_coded_history_and_recent_order() {
    for method in [EntropyKind::Huffman, EntropyKind::Arithmetic] {
        let mut expected = Vec::new();
        let bytes = stream(method, 65536, |writer| {
            let mut recent = Recent::default();
            writer.table(3, 30001, &mut recent).unwrap();
            for i in 0..13 {
                let b = (i * 137) as u8;
                writer.literal(b).unwrap();
                expected.push(b);
            }
            writer.table(4, 25001, &mut recent).unwrap();
            writer.table(2, 25001, &mut recent).unwrap();
            writer.table(1, 11, &mut recent).unwrap();
            assert_eq!(recent.0, [11, 25001, 25001, 30001]);
            for (len, d) in [
                (1, 11),
                (80001, 11),
                (8000, 30001),
                (1, 30001),
                (12000, 25001),
                (90000, 11),
            ] {
                writer.copy(len, d, &mut recent).unwrap();
                for _ in 0..len {
                    expected.push(expected[expected.len() - d as usize]);
                }
            }
        });
        restore(&mut expected[..90003], 3);
        restore(&mut expected[13..13 + 100004], 4);
        restore(&mut expected[13..13 + 50002], 2);
        restore(&mut expected[13..24], 1);
        let actual = decode(&bytes);
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual.iter().zip(&expected).position(|(a, b)| a != b), None);
    }
}

#[test]
fn adjacent_numeric_tables() {
    let mut data = Vec::new();
    let mut ranges = Vec::new();
    for (w, step) in [(2, 73u32), (4, 12345), (3, 192), (1, 7)] {
        let start = data.len();
        for i in 0..137 {
            data.extend_from_slice(&(step * i).to_le_bytes()[..w]);
        }
        ranges.push((start, w as u8, 137));
    }
    let (mut filtered, detected) = tables::filter(&data, 65536);
    let mut actual = Vec::new();
    for t in detected {
        actual.push((t.start, t.width, t.count));
        restore(
            &mut filtered.to_mut()[t.start..t.start + t.count as usize * t.width as usize],
            t.width as usize,
        );
    }
    assert_eq!(&filtered[..], data);
    assert_eq!(actual, ranges);
}

#[test]
fn table_abuse_and_reserved_symbols() {
    for method in [EntropyKind::Huffman, EntropyKind::Arithmetic] {
        for n in [1, 65] {
            let bytes = stream(method, 65536, |writer| {
                let mut recent = Recent::default();
                for _ in 0..n {
                    writer.table(4, 10, &mut recent).unwrap();
                }
                if n > 1 {
                    for _ in 0..40 {
                        writer.literal(0).unwrap();
                    }
                }
            });
            assert!(decompress(&mut bytes.as_slice(), &mut std::io::sink()).is_err());
        }
    }
    for s in (REBUILD..SYMBOLS).chain([256, 272, 288, 304]) {
        let mut bytes = vec![4, 2, 0, 0, 1, 0];
        let mut output = Output::new(&mut bytes);
        let mut coder = Arithmetic::new(&mut output);
        coder.symbol(s).unwrap();
        coder.finish().unwrap();
        output.flush().unwrap();
        assert!(decompress(&mut bytes.as_slice(), &mut std::io::sink()).is_err());
    }
    for s in [REPEAT, 834, 841, 304] {
        let mut bytes = vec![3, 2, 0, 0, 1, 0];
        let mut output = Output::new(&mut bytes);
        let mut coder = Huffman::new(Bits::new(&mut output, 2));
        coder.symbol(s).unwrap();
        coder.finish().unwrap();
        output.flush().unwrap();
        assert!(decompress(&mut bytes.as_slice(), &mut std::io::sink()).is_err());
    }
}

#[test]
fn slot_endpoints() {
    fn verify<const N: usize>(slots: &super::format::Slots<N>) {
        for i in 0..N {
            let start = slots.base[i];
            let end = start + (1 << slots.bits[i]) - 1;
            assert_eq!(slots.slot(start), i);
            assert_eq!(slots.slot(end), i);
        }
    }
    verify(&DIST);
    verify(&LENGTH);
    verify(&FIXED);
}

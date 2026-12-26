use arcmax::codec::filters::{
    compress_freearc_delta_stream as encode, decompress_freearc_delta_stream as decode,
    DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
};
use arcmax::error::ArcError;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/delta/{name}.in")))
        .unwrap()
}

fn roundtrip(input: &[u8], block_size: usize) -> Vec<u8> {
    let mut encoded = Vec::new();
    encode(&mut &input[..], &mut encoded, block_size).unwrap();
    let mut output = Vec::new();
    decode(&mut &encoded[..], &mut output).unwrap();
    assert!(input == output, "round trip, block size {block_size}");
    encoded
}

fn number(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}

#[derive(Debug)]
struct Table {
    start: usize,
    width: usize,
    rows: usize,
}

fn tables(mut stream: &[u8], len: usize, block_size: usize) -> Vec<Table> {
    let mut offset = 0;
    let mut result = Vec::new();
    while !stream.is_empty() {
        let data_len = number(stream, 0);
        let meta = number(stream, 4);
        assert_ne!(data_len, 0);
        assert_eq!(data_len, (len - offset).min(block_size));
        assert_eq!(meta % 4, 0);
        let mut end = offset;
        for i in (8..8 + meta).step_by(4) {
            let start = end + number(stream, i);
            let tag = number(stream, i + meta) as u32;
            let width = (31 - tag.leading_zeros()) as usize;
            let rows = number(stream, i + meta * 2);
            assert!((1..=30).contains(&width));
            assert!(rows >= 2);
            assert_ne!(tag, (2 << width) - 1);
            end = start + rows * width;
            assert!(end <= offset + data_len);
            result.push(Table { start, width, rows });
        }
        stream = &stream[8 + 3 * meta + data_len..];
        offset += data_len;
    }
    assert_eq!(offset, len);
    result
}

#[test]
fn all_inputs_at_five_block_sizes_and_default() {
    assert_eq!(DEFAULT_FREEARC_DELTA_BLOCK_SIZE, 8 * 1024 * 1024);
    let positive = [
        "u8", "u16", "u32", "u32down", "u64", "rec12", "rec14", "widths", "adjacent",
    ];
    for name in positive
        .into_iter()
        .chain(["one", "text", "noise", "zeros", "empty"])
    {
        let data = fixture(name);
        for size in [1, 7, 64, 4096, DEFAULT_FREEARC_DELTA_BLOCK_SIZE] {
            let encoded = roundtrip(&data, size);
            let found = tables(&encoded, data.len(), size);
            if !positive.contains(&name) {
                assert!(found.is_empty(), "unexpected tables in {name}");
            }
            if size == DEFAULT_FREEARC_DELTA_BLOCK_SIZE {
                assert_eq!(!found.is_empty(), positive.contains(&name), "{name}");
                assert!(encoded == roundtrip(&data, 0));
            }
        }
    }
}

fn default_tables(input: &[u8]) -> Vec<Table> {
    tables(
        &roundtrip(input, 0),
        input.len(),
        DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
    )
}

#[test]
fn touching_tables_and_all_widths() {
    let found = default_tables(&fixture("widths"));
    assert!(found.iter().map(|t| t.width).eq(1..=30), "{found:?}");
    let adjacent = fixture("adjacent");
    let found = default_tables(&adjacent);
    assert!(
        found.iter().map(|t| t.width).eq([2, 4, 4, 3, 8, 6, 2, 4]),
        "{found:?}"
    );
    let mut end = 0;
    for table in found {
        assert_eq!(table.start, end);
        end += table.rows * table.width;
    }
    assert_eq!(end, adjacent.len());
}

#[test]
fn records_at_each_alignment() {
    let noise = fixture("noise");
    for w in 1..=30 {
        let mut records = Vec::new();
        for i in 0..192u32 {
            let mut row = [0xa5; 30];
            let len = w.min(4);
            let value = if w % 2 == 0 { 100_000 - i * 13 } else { i * 17 };
            row[..len].copy_from_slice(&value.to_le_bytes()[..len]);
            records.extend_from_slice(&row[..w]);
        }
        for offset in 128..256 {
            let mut data = noise[..offset].to_vec();
            data.extend_from_slice(&records);
            data.extend_from_slice(&noise[..100]);
            let found = default_tables(&data);
            assert!(
                found.iter().any(|t| t.width == w && t.rows >= 160),
                "width {w}, offset {offset}, {found:?}"
            );
        }
    }
}

#[test]
fn leave_unstructured_data_alone() {
    let mut state = 11u32;
    let random: Vec<_> = (0..1024 * 1024)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        })
        .collect();
    assert!(default_tables(&random).is_empty());
    let small: Vec<u8> = random.iter().map(|b| b & 15).collect();
    assert!(default_tables(&small).is_empty());
    let wide: Vec<u8> = random.iter().flat_map(|b| [b'a' + b % 26, 0]).collect();
    assert!(default_tables(&wide).is_empty());
    assert!(default_tables(&[0xe7; 8192]).is_empty());
    let mut runs = Vec::new();
    for byte in 0..=255 {
        runs.extend(std::iter::repeat_n(byte, 4096));
    }
    assert!(default_tables(&runs).is_empty());
    let text = "A column of values, déjà vu.\n".repeat(36000);
    assert!(default_tables(text.as_bytes()).is_empty());
}

struct ShortInput<'a> {
    bytes: &'a [u8],
    interrupt: bool,
}

impl Read for ShortInput<'_> {
    fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = target.len().min(1);
        self.bytes.read(&mut target[..n])
    }
}

#[test]
fn short_reads_do_not_split_blocks() {
    let data = fixture("rec12");
    let mut input = ShortInput {
        bytes: &data,
        interrupt: false,
    };
    let mut encoded = Vec::new();
    encode(
        &mut input as &mut dyn Read,
        &mut encoded as &mut dyn Write,
        4096,
    )
    .unwrap();
    assert_eq!(encoded, roundtrip(&data, 4096));
    let mut encoded = ShortInput {
        bytes: &encoded,
        interrupt: false,
    };
    let mut out = Vec::new();
    decode(&mut encoded as &mut dyn Read, &mut out as &mut dyn Write).unwrap();
    assert_eq!(data, out);
}

#[test]
fn wire_example_with_kept_bytes_and_separate_borrows() {
    let mut encoded: Vec<_> = [8u32, 4, 0, 0b10101, 2]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    encoded.extend([b'A', b'B', b'A', b'B', 5, 9, 2, 255]);
    let mut out = Vec::new();
    decode(&mut &encoded[..], &mut out).unwrap();
    assert_eq!(out, [b'A', 5, b'B', 9, b'A', 7, b'B', 8]);
}

struct Fails;

impl Read for Fails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("input failed"))
    }
}

impl Write for Fails {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("output failed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn io_errors_have_the_delta_codec_name() {
    let encoded = roundtrip(b"sample", 0);
    for result in [
        encode(&mut Fails, &mut Vec::new(), 0),
        encode(&mut &b"a"[..], &mut Fails, 0),
        decode(&mut Fails, &mut Vec::new()),
        decode(&mut &encoded[..], &mut Fails),
    ] {
        assert!(
            matches!(result, Err(ArcError::Codec { codec: "delta", message }) if message.ends_with("failed"))
        );
    }
}

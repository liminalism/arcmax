use std::io::{self, Read, Write};

use crate::error::{ArcError, Result};

pub const DEFAULT_FREEARC_DELTA_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const DATA_LIMIT: usize = 256 * 1024 * 1024;
const META_LIMIT: usize = 64 * 1024 * 1024;

fn codec_error(error: io::Error) -> ArcError {
    ArcError::Codec {
        codec: "delta",
        message: error.to_string(),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_some<R: Read + ?Sized>(input: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn read_up_to<R: Read + ?Sized>(
    input: &mut R,
    bytes: &mut Vec<u8>,
    limit: usize,
) -> io::Result<()> {
    bytes.clear();
    let mut buf = [0; 8192];
    while bytes.len() < limit {
        let count = (limit - bytes.len()).min(buf.len());
        let n = read_some(input, &mut buf[..count])?;
        if n == 0 {
            break;
        }
        let needed = bytes.len() + n;
        if needed > bytes.capacity() {
            let capacity = needed.max(bytes.capacity() * 4).min(limit);
            bytes
                .try_reserve_exact(capacity - bytes.len())
                .map_err(io::Error::other)?;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

fn read_section<R: Read>(input: &mut R, bytes: &mut Vec<u8>, size: usize) -> io::Result<()> {
    read_up_to(input, bytes, size)?;
    if bytes.len() != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated delta block",
        ));
    }
    Ok(())
}

fn width(tag: u32) -> usize {
    31u32.saturating_sub(tag.leading_zeros()) as usize
}

fn reorder<const INVERSE: bool>(table: &mut [u8], width: usize, kept: u32) {
    let source = table.to_vec();
    let mut cursors = [0, table.len() / width * kept.count_ones() as usize];
    for row in (0..table.len()).step_by(width) {
        for col in 0..width {
            let index = &mut cursors[usize::from(kept & (1 << col) == 0)];
            if INVERSE {
                table[row + col] = source[*index];
            } else {
                table[*index] = source[row + col];
            }
            *index += 1;
        }
    }
}

fn difference<const INVERSE: bool>(table: &mut [u8], width: usize, kept: u32) {
    macro_rules! integer_rows {
        ($int:ty) => {{
            let mut previous: $int = 0;
            for bytes in table.as_chunks_mut::<{ size_of::<$int>() }>().0 {
                let value = <$int>::from_le_bytes(*bytes);
                if INVERSE {
                    previous = previous.wrapping_add(value);
                    *bytes = previous.to_le_bytes();
                } else {
                    *bytes = value.wrapping_sub(previous).to_le_bytes();
                    previous = value;
                }
            }
            return;
        }};
    }
    match (kept, width) {
        (0, 1) => integer_rows!(u8),
        (0, 2) => integer_rows!(u16),
        (0, 4) => integer_rows!(u32),
        (0, 8) => integer_rows!(u64),
        _ => {}
    }

    let mut previous = [0u8; 31];
    for row in table.chunks_exact_mut(width) {
        let mut carry = 0i16;
        for (col, byte) in row.iter_mut().enumerate() {
            if kept & (1 << col) != 0 {
                carry = 0;
                continue;
            }
            let before = i16::from(previous[col]);
            let value = i16::from(*byte) + carry + if INVERSE { before } else { -before };
            previous[col] = if INVERSE { value as u8 } else { *byte };
            *byte = value as u8;
            carry = value >> 8;
        }
    }
}

fn split_integer<const INVERSE: bool, const WIDTH: usize, const LOW: usize>(table: &mut [u8]) {
    let mut copy = table.to_vec();
    let (packed, rows) = if INVERSE {
        (copy.as_mut_slice(), table)
    } else {
        (table, copy.as_mut_slice())
    };
    let split = rows.len() / WIDTH * (WIDTH - LOW);
    let (high, low) = packed.split_at_mut(split);
    if INVERSE {
        difference::<true>(low, LOW, 0);
    }
    let parts = high
        .chunks_exact_mut(WIDTH - LOW)
        .zip(low.as_chunks_mut::<LOW>().0);
    for (row, (hi, lo)) in rows.as_chunks_mut::<WIDTH>().0.iter_mut().zip(parts) {
        if INVERSE {
            row[..LOW].copy_from_slice(lo);
            row[LOW..].copy_from_slice(hi);
        } else {
            lo.copy_from_slice(&row[..LOW]);
            hi.copy_from_slice(&row[LOW..]);
        }
    }
    if !INVERSE {
        difference::<false>(low, LOW, 0);
    }
}

fn transform<const INVERSE: bool>(table: &mut [u8], tag: u32) {
    let width = width(tag);
    let mask = (1 << width) - 1;
    let kept = tag & mask;
    if table.is_empty() || kept == mask {
        return;
    }
    match (width, kept) {
        (2, 0b10) => return split_integer::<INVERSE, 2, 1>(table),
        (4, 0b1100) => return split_integer::<INVERSE, 4, 2>(table),
        (4, 0b1110) => return split_integer::<INVERSE, 4, 1>(table),
        (8, 0b11111100) => return split_integer::<INVERSE, 8, 2>(table),
        (8, 0b11110000) => return split_integer::<INVERSE, 8, 4>(table),
        _ => {}
    }
    if INVERSE && kept != 0 {
        reorder::<true>(table, width, kept);
    }
    difference::<INVERSE>(table, width, kept);
    if !INVERSE && kept != 0 {
        reorder::<false>(table, width, kept);
    }
}

fn restore(data: &mut [u8], metadata: &[u8]) -> io::Result<()> {
    let words = metadata.as_chunks::<4>().0;
    let count = words.len() / 3;
    let (skips, rest) = words.split_at(count);
    let (tags, rows) = rest.split_at(count);
    let mut end = 0u64;
    for i in 0..count {
        let skip = u32::from_le_bytes(skips[i]);
        let tag = u32::from_le_bytes(tags[i]);
        let rows = u32::from_le_bytes(rows[i]);
        if (skip | rows) > i32::MAX as u32 {
            return Err(invalid("negative delta skip or row count"));
        }
        let start = end
            .checked_add(u64::from(skip))
            .ok_or_else(|| invalid("delta offset overflow"))?;
        end = u64::from(rows)
            .checked_mul(width(tag) as u64)
            .and_then(|len| start.checked_add(len))
            .filter(|&end| end <= data.len() as u64)
            .ok_or_else(|| invalid("delta table extends past block"))?;
        transform::<true>(&mut data[start as usize..end as usize], tag);
    }
    Ok(())
}

pub(crate) struct FreeArcDeltaReader<R: Read> {
    inner: R,
    metadata: Vec<u8>,
    data: Vec<u8>,
    remaining: usize,
}

impl<R: Read> FreeArcDeltaReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            metadata: Vec::new(),
            data: Vec::new(),
            remaining: 0,
        }
    }

    fn next_block(&mut self) -> io::Result<bool> {
        let mut header = [0; 8];
        let n = read_some(&mut self.inner, &mut header)?;
        if n == 0 {
            return Ok(false);
        }
        self.inner.read_exact(&mut header[n..])?;
        let words = header.as_chunks::<4>().0;
        let length = u32::from_le_bytes(words[0]) as usize;
        let meta = u32::from_le_bytes(words[1]) as usize;
        if length > DATA_LIMIT {
            return Err(invalid("delta data length exceeds 256 MiB limit"));
        }
        if meta > META_LIMIT {
            return Err(invalid("delta metadata array exceeds 64 MiB limit"));
        }
        if !meta.is_multiple_of(4) {
            return Err(invalid("delta metadata length is not a multiple of four"));
        }
        let descriptors = (meta as u64)
            .checked_mul(3)
            .ok_or_else(|| invalid("delta metadata overflow"))?;
        read_section(&mut self.inner, &mut self.metadata, descriptors as usize)?;
        read_section(&mut self.inner, &mut self.data, length)?;
        restore(&mut self.data, &self.metadata)?;
        Ok(true)
    }
}

impl<R: Read> Read for FreeArcDeltaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.remaining == 0 {
            if !self.next_block()? {
                return Ok(0);
            }
            self.remaining = self.data.len();
        }
        let start = self.data.len() - self.remaining;
        let n = self.remaining.min(buf.len());
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        self.remaining -= n;
        Ok(n)
    }
}

pub fn decompress_freearc_delta_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> Result<()> {
    let mut reader = FreeArcDeltaReader::new(input);
    while reader.next_block().map_err(codec_error)? {
        output.write_all(&reader.data).map_err(codec_error)?;
    }
    Ok(())
}

const MAX_WIDTH: usize = 30;
const SAMPLE: usize = 32;
const PROBE: usize = SAMPLE + MAX_WIDTH * 2;
const MIN_WIDTH_SCORE: u8 = 24;
const WIDTH_SCORE_MARGIN: u8 = 6;
const MAX_STEP_RANGE: i16 = 144;

fn candidate(bytes: &[u8; PROBE]) -> Option<usize> {
    if bytes.iter().all(|&b| b == bytes[0])
        || bytes
            .iter()
            .all(|&b| matches!(b, b' '..=b'~' | b'\t'..=b'\r'))
    {
        return None;
    }

    let mut best = None;
    let mut best_score = MIN_WIDTH_SCORE;
    for w in 1..=MAX_WIDTH {
        let mut score = 0u8;
        let mut equal = 0u8;
        for i in 0..SAMPLE {
            let left = bytes[i + w].wrapping_sub(bytes[i]);
            let right = bytes[i + w * 2].wrapping_sub(bytes[i + w]);
            let change = left.wrapping_sub(right);
            equal += u8::from(left == 0);
            score += u8::from(change.wrapping_add(1) < 3);
        }
        score = 2 * score + equal;
        if equal < SAMPLE as u8 && score > best_score {
            best = Some(w);
            best_score = score + WIDTH_SCORE_MARGIN;
        }
    }
    best
}

#[derive(Clone, Copy, Default)]
struct Column {
    low: u8,
    span: u8,
    kept: bool,
}

impl Column {
    fn accepts(self, previous: u8, current: u8) -> bool {
        current.wrapping_sub(previous).wrapping_sub(self.low) <= self.span
    }
}

fn profile(sample: &[u8], columns: &mut [Column]) -> bool {
    let w = columns.len();
    let steps = sample.len() / w - 1;
    let mut moving = false;
    let mut steady = 0;
    for (col, column) in columns.iter_mut().enumerate() {
        let base = sample[col + w].wrapping_sub(sample[col]);
        let (mut low, mut high) = (0i16, 0i16);
        let (mut smallest, mut largest) = (sample[col], sample[col]);
        let mut changes = 0;
        for i in (col + w..sample.len()).step_by(w) {
            let step = sample[i].wrapping_sub(sample[i - w]);
            let offset = i16::from(step.wrapping_sub(base) as i8);
            low = low.min(offset);
            high = high.max(offset);
            smallest = smallest.min(sample[i]);
            largest = largest.max(sample[i]);
            changes += usize::from(step != 0);
        }
        let range = high - low;
        let progresses = changes * 4 >= steps * 3 || (w == 1 && range <= 2 && changes * 4 >= steps);
        let active =
            progresses && range <= MAX_STEP_RANGE && range * 4 < i16::from(largest - smallest) * 3;
        moving |= active;
        steady += usize::from(range <= 2 || (active && w <= 4));
        let margin = if active && range == 0 {
            0
        } else {
            1 + range / 2
        };
        column.low = base.wrapping_add((low - margin) as u8);
        column.span = (range + margin * 2).min(255) as u8;
        column.kept = !active && (changes * 3 < steps || range > MAX_STEP_RANGE);
    }
    moving && (steady * 8 >= w * 7 || (w > 4 && steady + 1 == w))
}

struct Table {
    skip: u32,
    tag: u32,
    rows: u32,
}

fn boundaries(data: &[u8], anchor: usize, sample_len: usize, columns: &[Column]) -> (usize, usize) {
    let w = columns.len();
    let mut start = anchor;
    let mut phase = 0;
    while start > 0 && anchor - start < PROBE + sample_len {
        let prev = if phase == 0 { w - 1 } else { phase - 1 };
        if !columns[prev].accepts(data[start - 1], data[start - 1 + w]) {
            break;
        }
        phase = prev;
        start -= 1;
    }
    let mut end = anchor + sample_len;
    let mut col = 0;
    while end < data.len() && columns[col].accepts(data[end - w], data[end]) {
        end += 1;
        col += 1;
        if col == w {
            col = 0;
        }
    }
    (start, end)
}

fn find_table(data: &[u8], anchor: usize, w: usize) -> Option<Table> {
    let rows = (128 / w).clamp(16, 64).min((data.len() - anchor) / w);
    if rows < 12 {
        return None;
    }
    let sample_len = rows * w;
    let mut columns = [Column::default(); MAX_WIDTH];
    let columns = &mut columns[..w];
    if !profile(&data[anchor..anchor + sample_len], columns) {
        return None;
    }
    let (start, end) = boundaries(data, anchor, sample_len, columns);
    let phase = (w - (anchor - start) % w) % w;
    columns.rotate_left(phase);
    let mut tag = 1 << w;
    for (col, column) in columns.iter().enumerate() {
        tag |= u32::from(column.kept) << col;
    }
    Some(Table {
        skip: start as u32,
        tag,
        rows: ((end - start) / w) as u32,
    })
}

fn filter(mut data: &mut [u8], tables: &mut Vec<Table>) {
    tables.clear();
    let mut anchor = 0;
    while let Some(probe) = data[anchor..].first_chunk::<PROBE>() {
        let table = candidate(probe).and_then(|w| find_table(data, anchor, w));
        let Some(table) = table else {
            anchor += PROBE;
            continue;
        };
        let start = table.skip as usize;
        let end = start + table.rows as usize * width(table.tag);
        transform::<false>(&mut data[start..end], table.tag);
        tables.push(table);
        data = &mut data[end..];
        anchor = 0;
    }
}

fn write_block<W: Write + ?Sized>(output: &mut W, data: &[u8], tables: &[Table]) -> io::Result<()> {
    output.write_all(&(data.len() as u32).to_le_bytes())?;
    output.write_all(&((tables.len() * 4) as u32).to_le_bytes())?;
    for table in tables {
        output.write_all(&table.skip.to_le_bytes())?;
    }
    for table in tables {
        output.write_all(&table.tag.to_le_bytes())?;
    }
    for table in tables {
        output.write_all(&table.rows.to_le_bytes())?;
    }
    output.write_all(data)
}

pub fn compress_freearc_delta_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    block_size: usize,
) -> Result<()> {
    let limit = match block_size {
        0 => DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
        n if n <= DATA_LIMIT => n,
        _ => {
            return Err(codec_error(invalid(
                "delta block size exceeds 256 MiB limit",
            )))
        }
    };
    let mut data = Vec::new();
    let mut tables = Vec::new();
    loop {
        read_up_to(input, &mut data, limit).map_err(codec_error)?;
        if data.is_empty() {
            return Ok(());
        }
        filter(&mut data, &mut tables);
        write_block(output, &data, &tables).map_err(codec_error)?;
        if data.len() < limit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::fs;
    use std::path::Path;

    #[derive(Clone)]
    struct OneByte<'a>(&'a [u8]);

    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }

    fn check_vector<R: Read + Clone>(input: R, expected: Option<&[u8]>, name: &str) {
        let mut pushed = Vec::new();
        let mut pulled = Vec::new();
        let result = decompress_freearc_delta_stream(&mut input.clone(), &mut pushed);
        let read = FreeArcDeltaReader::new(input).read_to_end(&mut pulled);
        match expected {
            Some(bytes) => {
                result.unwrap();
                read.unwrap();
                assert!(pushed == bytes, "stream function on {name}");
                assert!(pulled == bytes, "stream reader on {name}");
            }
            None => {
                assert!(
                    matches!(result, Err(ArcError::Codec { codec: "delta", .. })),
                    "{name}"
                );
                assert!(read.is_err(), "{name}");
            }
        }
    }

    #[test]
    fn reference_streams_with_normal_and_bytewise_input() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/delta");
        let mut counts = [0; 2];
        for entry in fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if !name.ends_with(".delta.gz") {
                continue;
            }
            let mut encoded = Vec::new();
            GzDecoder::new(fs::File::open(&path).unwrap())
                .read_to_end(&mut encoded)
                .unwrap();
            let bad = name.starts_with("bad.");
            counts[usize::from(bad)] += 1;
            let expected = (!bad).then(|| {
                let set = name.split('.').nth(1).unwrap();
                fs::read(root.join(format!("{set}.in"))).unwrap()
            });
            check_vector(encoded.as_slice(), expected.as_deref(), name);
            check_vector(OneByte(&encoded), expected.as_deref(), name);
        }
        assert_eq!(counts, [37, 11]);
        check_vector(&[][..], Some(&[]), "empty");
        check_vector(OneByte(&[]), Some(&[]), "empty");
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn pull_only_loads_one_block_and_skips_empty_blocks() {
        let mut stream = words(&[3, 0]);
        stream.extend(b"abc");
        stream.extend(words(&[0, 4, 0, 0, i32::MAX as u32, 1, 0]));
        stream.push(42);
        stream.push(1);
        let mut reader = FreeArcDeltaReader::new(stream.as_slice());
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert_eq!(reader.inner.len(), stream.len());
        let mut out = [0; 32];
        assert_eq!(reader.read(&mut out[..1]).unwrap(), 1);
        assert_eq!(reader.inner.len(), stream.len() - 11);
        assert_eq!(reader.read(&mut out[1..]).unwrap(), 2);
        assert_eq!(&out[..3], b"abc");
        assert_eq!(reader.read(&mut out).unwrap(), 1);
        assert_eq!(out[0], 42);
        assert_eq!(
            reader.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn zero_sized_tables_advance_skips_without_iterating_rows() {
        let mut encoded = words(&[
            6,
            16,
            1,
            1,
            1,
            0,
            0,
            1,
            1 << 31,
            2,
            i32::MAX as u32,
            900,
            0,
            3,
        ]);
        encoded.extend([11, 22, 33, 250, 8, 1]);
        check_vector(
            OneByte(&encoded),
            Some(&[11, 22, 33, 250, 2, 3]),
            "empty tables",
        );
        for (skip, tag, rows) in [(1, 0, 1), (0, 0, 1 << 31), (0, 1 << 31, i32::MAX as u32)] {
            let bad = words(&[0, 4, skip, tag, rows]);
            check_vector(&bad[..], None, "out of bounds");
        }
    }

    #[test]
    fn caps_and_short_claims_do_not_reserve_payloads() {
        for (data, meta) in [
            (DATA_LIMIT, 0),
            (0, META_LIMIT),
            (DATA_LIMIT + 1, 0),
            (0, META_LIMIT + 4),
        ] {
            let encoded = words(&[data as u32, meta as u32]);
            let mut reader = FreeArcDeltaReader::new(encoded.as_slice());
            let error = reader.read(&mut [0]).unwrap_err();
            if data > DATA_LIMIT || meta > META_LIMIT {
                assert!(error.to_string().contains("MiB"));
            } else {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
            assert_eq!(reader.data.capacity(), 0);
            assert_eq!(reader.metadata.capacity(), 0);
        }
    }

    #[test]
    fn short_inputs_only_grow_in_proportion_to_bytes_read() {
        let input = [3; 10 * 1024];
        let mut data = Vec::new();
        read_up_to(
            &mut OneByte(&input),
            &mut data,
            DEFAULT_FREEARC_DELTA_BLOCK_SIZE,
        )
        .unwrap();
        assert_eq!(data.len(), input.len());
        assert!(data.capacity() <= 2 * input.len());
    }

    fn corrupt(stream: &[u8], expected: &[u8]) {
        let mut reader = FreeArcDeltaReader::new(stream);
        let mut output = Vec::new();
        let result = reader.read_to_end(&mut output);
        assert!(result.is_err() || output != expected);
        assert!(reader.data.capacity() < 1024);
        assert!(reader.metadata.capacity() < 1024);
        output.clear();
        let result = decompress_freearc_delta_stream(&mut &stream[..], &mut output);
        assert!(result.is_err() || output != expected);
    }

    #[test]
    fn truncations_and_descriptor_bit_flips() {
        let mut encoded = words(&[79, 8, 0, 0, 0b10101, 0b100010, 11, 7]);
        let header_len = encoded.len();
        encoded.extend((0..79).map(|n| (n * 53 + 17) as u8));
        let mut expected = Vec::new();
        decompress_freearc_delta_stream(&mut &encoded[..], &mut expected).unwrap();
        for len in 0..encoded.len() {
            corrupt(&encoded[..len], &expected);
        }
        for bit in 0..header_len * 8 {
            let mut changed = encoded.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            corrupt(&changed, &expected);
        }
    }

    fn naive_inverse(filtered: &[u8], w: usize, tag: u32) -> Vec<u8> {
        if w == 0 {
            return Vec::new();
        }
        let kept = |i: usize| tag & (1 << (i % w)) != 0;
        let mut values = vec![0; filtered.len()];
        let mut bytes = filtered.iter().copied();
        for part in [true, false] {
            for (i, value) in values.iter_mut().enumerate() {
                if kept(i) == part {
                    *value = bytes.next().unwrap();
                }
            }
        }
        for i in w..values.len() {
            if kept(i) {
                continue;
            }
            let mut add = values[i - w];
            let mut pos = i;
            while pos / w == i / w && !kept(pos) && add != 0 {
                let (value, overflow) = values[pos].overflowing_add(add);
                values[pos] = value;
                add = u8::from(overflow);
                pos += 1;
            }
        }
        values
    }

    #[test]
    fn every_width_against_independent_column_addition() {
        let mut seed = 0x2cac_b9a8u32;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for w in 0..=31 {
            let top = 1u32 << w;
            for n in 0..120 {
                let bits = match n {
                    0 | 1 => 0,
                    2 => u32::MAX,
                    3 => 0x1010_1010,
                    4 => 0xaaaa_aaaa,
                    5 => top >> 1,
                    6 => top >> 2 | top >> 1,
                    7 => !1,
                    8 => !3,
                    9 => !15,
                    _ => random(),
                };
                let tag = top | (bits & (top - 1));
                let rows = 1 + random() as usize % 48;
                let bytes: Vec<_> = if n % 2 == 0 {
                    (0..rows * w).map(|_| random() as u8).collect()
                } else {
                    vec![255; rows * w]
                };
                let expected = naive_inverse(&bytes, w, tag);
                let mut table = bytes.clone();
                transform::<true>(&mut table, tag);
                assert_eq!(table, expected, "type {tag:#x}");
                transform::<false>(&mut table, tag);
                assert_eq!(table, bytes, "type {tag:#x}");
            }
        }
    }
}

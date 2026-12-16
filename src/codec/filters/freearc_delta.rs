//! Native Rust port of Bulat Ziganshin's FreeArc table-detecting `delta`
//! preprocessor (`freearc_cpp_lib/Compression/Delta/Delta.cpp`).

use std::io::{Read, Write};

use crate::error::{ArcError, Result};

/// Default block size for FreeArc table-detecting `delta` (8 MiB).
pub const DEFAULT_FREEARC_DELTA_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const MAX_DELTA_BLOCK_BYTES: usize = 256 * 1024 * 1024;
const MAX_DELTA_TABLE_BYTES: usize = 64 * 1024 * 1024;

const MAX_ELEMENT_SIZE: usize = 30;
const SMALL_ELEMENT_SIZE: usize = 4;
const FAST_CYCLES: usize = 4;
const LINE: usize = 32;
const DELTA: i32 = 8;

#[inline]
fn encode_type(n: usize, immutable: &[bool]) -> u32 {
    let mut t = 1u32 << n;
    for (i, &imm) in immutable.iter().take(n).enumerate() {
        if imm {
            t |= 1u32 << i;
        }
    }
    t
}

#[inline]
fn decode_type(mut t: u32, do_diff: &mut [bool; 32], immutable: &mut [bool; 32]) -> usize {
    let mut n = 0usize;
    while t > 1 && n < 32 {
        immutable[n] = (t & 1) != 0;
        do_diff[n] = !immutable[n];
        t >>= 1;
        n += 1;
    }
    n
}

fn diff_table(n: usize, table: &mut [u8], rows: usize, do_diff: &[bool]) {
    if n == 0 || rows <= 1 {
        return;
    }
    let all_diff = do_diff.iter().take(n).all(|&d| d);
    if all_diff {
        match n {
            2 => {
                for row in (1..rows).rev() {
                    let cur = row * 2;
                    let prev = cur - 2;
                    let c = u16::from_le_bytes([table[cur], table[cur + 1]]);
                    let p = u16::from_le_bytes([table[prev], table[prev + 1]]);
                    table[cur..cur + 2].copy_from_slice(&c.wrapping_sub(p).to_le_bytes());
                }
                return;
            }
            4 => {
                for row in (1..rows).rev() {
                    let cur = row * 4;
                    let prev = cur - 4;
                    let c = u32::from_le_bytes(table[cur..cur + 4].try_into().unwrap());
                    let p = u32::from_le_bytes(table[prev..prev + 4].try_into().unwrap());
                    table[cur..cur + 4].copy_from_slice(&c.wrapping_sub(p).to_le_bytes());
                }
                return;
            }
            8 => {
                for row in (1..rows).rev() {
                    let cur = row * 8;
                    let prev = cur - 8;
                    let c = u64::from_le_bytes(table[cur..cur + 8].try_into().unwrap());
                    let p = u64::from_le_bytes(table[prev..prev + 8].try_into().unwrap());
                    table[cur..cur + 8].copy_from_slice(&c.wrapping_sub(p).to_le_bytes());
                }
                return;
            }
            _ => {}
        }
    }
    for row in (1..rows).rev() {
        let cur = row * n;
        let prev = cur - n;
        let mut carry = 0u16;
        for col in 0..n {
            if do_diff[col] {
                let sub = table[prev + col] as u16 + carry;
                let new_carry = u16::from((table[cur + col] as u16) < sub);
                table[cur + col] = table[cur + col].wrapping_sub(sub as u8);
                carry = new_carry;
            } else {
                carry = 0;
            }
        }
    }
}

fn undiff_table(n: usize, table: &mut [u8], rows: usize, do_diff: &[bool]) {
    if n == 0 || rows <= 1 {
        return;
    }
    let all_diff = do_diff.iter().take(n).all(|&d| d);
    if all_diff {
        match n {
            2 => {
                let mut acc = u16::from_le_bytes([table[0], table[1]]);
                for row in 1..rows {
                    let cur = row * 2;
                    let d = u16::from_le_bytes([table[cur], table[cur + 1]]);
                    acc = acc.wrapping_add(d);
                    table[cur..cur + 2].copy_from_slice(&acc.to_le_bytes());
                }
                return;
            }
            4 => {
                let mut acc = u32::from_le_bytes(table[0..4].try_into().unwrap());
                for row in 1..rows {
                    let cur = row * 4;
                    let d = u32::from_le_bytes(table[cur..cur + 4].try_into().unwrap());
                    acc = acc.wrapping_add(d);
                    table[cur..cur + 4].copy_from_slice(&acc.to_le_bytes());
                }
                return;
            }
            8 => {
                let mut acc = u64::from_le_bytes(table[0..8].try_into().unwrap());
                for row in 1..rows {
                    let cur = row * 8;
                    let d = u64::from_le_bytes(table[cur..cur + 8].try_into().unwrap());
                    acc = acc.wrapping_add(d);
                    table[cur..cur + 8].copy_from_slice(&acc.to_le_bytes());
                }
                return;
            }
            _ => {}
        }
    }
    for row in 1..rows {
        let cur = row * n;
        let prev = cur - n;
        let mut carry = 0u16;
        for col in 0..n {
            if do_diff[col] {
                let sum = table[cur + col] as u16 + table[prev + col] as u16 + carry;
                table[cur + col] = sum as u8;
                carry = sum >> 8;
            } else {
                carry = 0;
            }
        }
    }
}

fn reorder_table(
    n: usize,
    table: &mut [u8],
    rows: usize,
    immutable: &[bool],
    temp: &mut Vec<u8>,
) {
    let imm_columns: usize = immutable.iter().take(n).filter(|&&b| b).count();
    if imm_columns == 0 || imm_columns == n {
        return;
    }
    temp.clear();
    temp.extend_from_slice(table);
    let mut dst = 0usize;
    for row in 0..rows {
        let base = row * n;
        for col in 0..n {
            if immutable[col] {
                table[dst] = temp[base + col];
                dst += 1;
            }
        }
    }
    for row in 0..rows {
        let base = row * n;
        for col in 0..n {
            if !immutable[col] {
                table[dst] = temp[base + col];
                dst += 1;
            }
        }
    }
}

fn unreorder_table(
    n: usize,
    table: &mut [u8],
    rows: usize,
    immutable: &[bool],
    temp: &mut Vec<u8>,
) {
    let imm_columns: usize = immutable.iter().take(n).filter(|&&b| b).count();
    if imm_columns == 0 || imm_columns == n {
        return;
    }
    temp.clear();
    temp.extend_from_slice(table);
    let mut dst = 0usize;
    let mut q = 0usize;
    let mut q1 = imm_columns * rows;
    for _ in 0..rows {
        for &is_imm in immutable.iter().take(n) {
            if is_imm {
                table[dst] = temp[q];
                q += 1;
            } else {
                table[dst] = temp[q1];
                q1 += 1;
            }
            dst += 1;
        }
    }
}

fn analyze_table(n: usize, table: &[u8], rows: usize, do_diff: &mut [bool], immutable: &mut [bool]) {
    if n == 2 || n == 4 || n == 8 {
        immutable[..n].fill(false);
        do_diff[..n].fill(true);
        return;
    }
    // Single sequential row-major scan (cache-friendly vs column-major striding).
    let mut neq = [0usize; MAX_ELEMENT_SIZE];
    for i in 0..rows.saturating_sub(1) {
        let cur = &table[i * n..(i + 1) * n];
        let next = &table[(i + 1) * n..(i + 2) * n];
        for k in 0..n {
            neq[k] += usize::from(next[k] != cur[k]);
        }
    }
    for k in 0..n {
        immutable[k] = neq[k] * 4 < rows;
        do_diff[k] = !immutable[k];
    }
}

#[inline(always)]
fn read_i16_le(buf: &[u8], off: usize) -> i32 {
    i16::from_le_bytes([buf[off], buf[off + 1]]) as i32
}

fn search_for_table_boundary(
    step: isize,
    start: usize,
    bufstart: usize,
    bufend: usize,
    buf: &[u8],
) -> (usize, i32) {
    let start_i = start as isize;
    let next_i = start_i + step;
    if start < bufstart
        || start + 2 > bufend
        || next_i < bufstart as isize
        || (next_i as usize) + 2 > bufend
    {
        return (start, 0);
    }

    let mut dir: i32 = if read_i16_le(buf, next_i as usize) - read_i16_le(buf, start) < 0 {
        -1
    } else {
        1
    };
    let mut len = 0i32;
    let mut omit = 0isize;
    let mut useless = 0i32;
    let mut out_useless = 0i32;
    let mut bad = 0i32;
    let mut lastpoint = start;
    let mut first_time = true;

    let mut t = next_i;
    while t >= bufstart as isize
        && (t as usize) + 2 <= bufend
        && (t + step) >= bufstart as isize
        && ((t + step) as usize) + 2 <= bufend
        && (t - step) >= bufstart as isize
        && ((t - step) as usize) + 2 <= bufend
    {
        let tu = t as usize;
        let prev_u = (t - step) as usize;
        let item = read_i16_le(buf, tu);
        let diff = item - read_i16_le(buf, prev_u);
        let abs_diff = diff.unsigned_abs();
        let abs_item = item.unsigned_abs();
        let cmp_item = if abs_item > 4095 {
            abs_item / 6
        } else {
            abs_item / 3
        };

        if diff == 0 {
            useless += 1;
        } else if dir * diff > 0 {
            if abs_diff < cmp_item {
                len += 1;
                omit = 0;
            } else {
                useless += 1;
                omit += 1;
            }
        } else {
            if len >= 4 || first_time {
                bad = 0;
                let lp = t - step * omit;
                if lp >= bufstart as isize && (lp as usize) <= bufend {
                    lastpoint = lp as usize;
                }
                out_useless = useless;
                first_time = false;
            } else {
                bad += 1;
                if bad >= 2 {
                    break;
                }
            }
            dir = if read_i16_le(buf, (t + step) as usize) - item < 0 {
                -1
            } else {
                1
            };
            len = 0;
            omit = 0;
            if dir * diff > 0 {
                t -= step;
            }
        }
        t += step;
    }

    (lastpoint, out_useless)
}

fn slow_check_for_data_table(
    n: usize,
    p: usize,
    bufstart: usize,
    bufend: usize,
    buf: &mut [u8],
    reorder_buf: &mut Vec<u8>,
) -> Option<(u32, usize, usize)> {
    let (table_start, _) = search_for_table_boundary(-(n as isize), p, bufstart, bufend, buf);
    let (table_end, useless) = search_for_table_boundary(n as isize, table_start, bufstart, bufend, buf);
    if table_end <= table_start {
        return None;
    }

    let rows = (table_end - table_start) / n;
    let table_end = table_start + rows * n;
    let useful = (rows as i32) - useless;
    let skip_bits = ((table_start - bufstart).max(1) as f64).log2();

    if (useful as f64) * (n as f64).sqrt() > 30.0 + 4.0 * skip_bits {
        let mut do_diff = [false; MAX_ELEMENT_SIZE];
        let mut immutable = [false; MAX_ELEMENT_SIZE];
        let slice = &mut buf[table_start..table_end];
        analyze_table(n, slice, rows, &mut do_diff, &mut immutable);
        diff_table(n, slice, rows, &do_diff[..n]);
        reorder_table(n, slice, rows, &immutable[..n], reorder_buf);
        let type_word = encode_type(n, &immutable[..n]);
        Some((type_word, table_start, table_end))
    } else {
        None
    }
}

#[inline(always)]
fn fast_check(buf: &[u8], n: usize, p: usize) -> bool {
    let d = DELTA as u32;
    let d01 = (buf[p + 1] as i32 - buf[p + n + 1] as i32 + DELTA) as u32;
    if d01 > 2 * d {
        return false;
    }
    let d12 = (buf[p + n + 1] as i32 - buf[p + 2 * n + 1] as i32 + DELTA) as u32;
    if d12 > 2 * d {
        return false;
    }
    let d23 = (buf[p + 2 * n + 1] as i32 - buf[p + 3 * n + 1] as i32 + DELTA) as u32;
    if d23 > 2 * d {
        return false;
    }
    let w0 = read_i16_le(buf, p);
    let w1 = read_i16_le(buf, p + n);
    let w2 = read_i16_le(buf, p + 2 * n);
    let w3 = read_i16_le(buf, p + 3 * n);
    w0 + w1 != w2 + w3
}

fn delta_process(
    buf: &mut [u8],
    tskip: &mut Vec<i32>,
    ttype: &mut Vec<u32>,
    trows: &mut Vec<i32>,
    reorder_buf: &mut Vec<u8>,
) {
    let size = buf.len();
    if size <= MAX_ELEMENT_SIZE + LINE {
        return;
    }
    let mut last_table_end = 0usize;
    let mut hash = [-1isize; 256];
    let mut count = [0u8; 256];
    let mut count1 = [0u8; 256];
    let mut cycle = 0usize;

    let mut ptr = MAX_ELEMENT_SIZE;
    while ptr + LINE < size {
        if buf[ptr..ptr + 4] != buf[ptr + 3..ptr + 7] {
            let lim = if cycle == 0 {
                MAX_ELEMENT_SIZE
            } else {
                SMALL_ELEMENT_SIZE
            };
            for i in 0..lim {
                count1[i + 1] = count[i + 1];
                count[i + 1] = 0;
            }
            for p in ptr..ptr + LINE {
                let idx = (buf[p] >> 4) as usize;
                let n = (p as isize - hash[idx]) as usize;
                hash[idx] = p as isize;
                let slot = &mut count[n & 255];
                *slot = slot.wrapping_add(1);
            }
            cycle = (cycle + 1) % FAST_CYCLES;

            let mut jumped = false;
            for i in 0..lim {
                let threshold = if i >= SMALL_ELEMENT_SIZE { 24u16 } else { 12u16 };
                if (count[i + 1] as u16) + (count1[i + 1] as u16) >= threshold {
                    let n = i + 1;
                    let base_p = if i >= SMALL_ELEMENT_SIZE {
                        ptr.saturating_sub((FAST_CYCLES - 1) * LINE)
                    } else {
                        ptr
                    };
                    for j in 0..n {
                        let p = base_p + j;
                        if p >= last_table_end
                            && p + 3 * n + 2 <= size
                            && fast_check(buf, n, p)
                        {
                            if let Some((type_word, table_start, table_end)) =
                                slow_check_for_data_table(
                                    n,
                                    p,
                                    last_table_end,
                                    size,
                                    buf,
                                    reorder_buf,
                                )
                            {
                                tskip.push((table_start - last_table_end) as i32);
                                ttype.push(type_word);
                                trows.push(((table_end - table_start) / n) as i32);
                                last_table_end = table_end;
                                ptr = last_table_end;
                                cycle = 0;
                                jumped = true;
                                break;
                            }
                        }
                    }
                    if jumped {
                        break;
                    }
                }
            }
            if jumped {
                continue;
            }
        }
        ptr += LINE;
    }
}

fn read_up_to<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = r.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_exact_or_eof<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let n = read_up_to(r, buf)?;
    if n == 0 {
        return Ok(false);
    }
    if n < buf.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated FreeArc delta stream",
        ));
    }
    Ok(true)
}

fn read_lazy_up_to<R: Read + ?Sized>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<usize> {
    const INITIAL_STEP: usize = 64 * 1024;
    if buf.is_empty() {
        buf.resize(max_len.min(INITIAL_STEP), 0);
    }
    let mut total = 0usize;
    while total < max_len {
        if total == buf.len() {
            let next_len = (buf.len().saturating_mul(2)).min(max_len);
            buf.resize(next_len, 0);
        }
        let target_end = buf.len().min(max_len);
        let n = r.read(&mut buf[total..target_end])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// Compress `input` using FreeArc's table-detecting `delta` filter.
///
/// If `block_size == 0`, defaults to `DEFAULT_FREEARC_DELTA_BLOCK_SIZE` (8 MiB).
pub fn compress_freearc_delta_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    block_size: usize,
) -> Result<()> {
    let bs = if block_size == 0 {
        DEFAULT_FREEARC_DELTA_BLOCK_SIZE
    } else {
        block_size
    };
    let mut buf = Vec::new();
    let mut tskip = Vec::new();
    let mut ttype = Vec::new();
    let mut trows = Vec::new();
    let mut reorder_buf = Vec::new();
    let mut meta_out = Vec::new();

    loop {
        let n = read_lazy_up_to(input, &mut buf, bs)?;
        if n == 0 {
            break;
        }
        tskip.clear();
        ttype.clear();
        trows.clear();

        delta_process(&mut buf[..n], &mut tskip, &mut ttype, &mut trows, &mut reorder_buf);

        let table_size = (ttype.len() * 4) as i32;
        meta_out.clear();
        meta_out.reserve(8 + ttype.len() * 12);
        meta_out.extend_from_slice(&(n as i32).to_le_bytes());
        meta_out.extend_from_slice(&table_size.to_le_bytes());
        for &v in &tskip {
            meta_out.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &ttype {
            meta_out.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &trows {
            meta_out.extend_from_slice(&v.to_le_bytes());
        }
        output.write_all(&meta_out)?;
        output.write_all(&buf[..n])?;
        if n < bs {
            break;
        }
    }

    Ok(())
}

/// Decompress a FreeArc table-detecting `delta` stream.
pub fn decompress_freearc_delta_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> Result<()> {
    let mut hdr = [0u8; 8];
    let mut reorder_buf = Vec::new();
    let mut meta = Vec::new();
    let mut block = Vec::new();

    while read_exact_or_eof(input, &mut hdr)? {
        let data_size_i = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let table_size_i = i32::from_le_bytes(hdr[4..8].try_into().unwrap());
        if data_size_i < 0 || table_size_i < 0 || (table_size_i as usize) % 4 != 0 {
            return Err(ArcError::Codec {
                codec: "delta",
                message: format!(
                    "invalid FreeArc delta header: data_size={data_size_i}, table_size={table_size_i}"
                ),
            });
        }
        let data_size = data_size_i as usize;
        let table_size = table_size_i as usize;
        if data_size > MAX_DELTA_BLOCK_BYTES || table_size > MAX_DELTA_TABLE_BYTES {
            return Err(ArcError::Codec {
                codec: "delta",
                message: format!(
                    "FreeArc delta block exceeds safety limits: data_size={data_size}, table_size={table_size}"
                ),
            });
        }
        let meta_bytes = table_size.checked_mul(3).ok_or_else(|| ArcError::Codec {
            codec: "delta",
            message: "FreeArc delta table header size overflow".into(),
        })?;
        let num_tables = table_size / 4;

        meta.resize(meta_bytes, 0);
        input.read_exact(&mut meta)?;
        let (tskip_bytes, rest) = meta.split_at(table_size);
        let (ttype_bytes, trows_bytes) = rest.split_at(table_size);

        block.resize(data_size, 0);
        input.read_exact(&mut block)?;

        let mut cursor = 0usize;
        for idx in 0..num_tables {
            let off = idx * 4;
            let skip = i32::from_le_bytes(tskip_bytes[off..off + 4].try_into().unwrap());
            let t = u32::from_le_bytes(ttype_bytes[off..off + 4].try_into().unwrap());
            let rows_i = i32::from_le_bytes(trows_bytes[off..off + 4].try_into().unwrap());
            if skip < 0 || rows_i < 0 {
                return Err(ArcError::Codec {
                    codec: "delta",
                    message: format!("invalid FreeArc delta descriptor: skip={skip}, rows={rows_i}"),
                });
            }
            let rows = rows_i as usize;

            let mut do_diff = [false; 32];
            let mut immutable = [false; 32];
            let n = decode_type(t, &mut do_diff, &mut immutable);

            cursor = cursor
                .checked_add(skip as usize)
                .ok_or_else(|| ArcError::Codec {
                    codec: "delta",
                    message: "FreeArc delta table cursor overflow".into(),
                })?;
            let table_bytes = n.checked_mul(rows).ok_or_else(|| ArcError::Codec {
                codec: "delta",
                message: "FreeArc delta table size overflow".into(),
            })?;
            let end = cursor.checked_add(table_bytes).ok_or_else(|| ArcError::Codec {
                codec: "delta",
                message: "FreeArc delta table offset overflow".into(),
            })?;
            if end > block.len() {
                return Err(ArcError::Codec {
                    codec: "delta",
                    message: "FreeArc delta table exceeds block bounds".into(),
                });
            }

            let slice = &mut block[cursor..end];
            unreorder_table(n, slice, rows, &immutable[..n], &mut reorder_buf);
            undiff_table(n, slice, rows, &do_diff[..n]);
            cursor = end;
        }

        output.write_all(&block)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrips_empty_and_plain_text_no_tables() {
        let mut enc_empty = Vec::new();
        compress_freearc_delta_stream(&mut Cursor::new(&[]), &mut enc_empty, 0).unwrap();
        assert!(enc_empty.is_empty());
        let mut dec_empty = Vec::new();
        decompress_freearc_delta_stream(&mut Cursor::new(&enc_empty), &mut dec_empty).unwrap();
        assert!(dec_empty.is_empty());

        let text = b"Just some plain text without structured binary tables at all.";
        let mut enc = Vec::new();
        compress_freearc_delta_stream(&mut Cursor::new(text), &mut enc, 1024).unwrap();
        let mut dec = Vec::new();
        decompress_freearc_delta_stream(&mut Cursor::new(&enc), &mut dec).unwrap();
        assert_eq!(dec, text);
    }

    #[test]
    fn detects_and_roundtrips_binary_tables_with_immutable_columns() {
        // Build a synthetic binary file containing:
        // 1) A 4-byte monotonic table (like pointer/offset table)
        // 2) Random padding
        // 3) A 12-byte table with immutable columns + monotonic uint32/uint16 columns
        let mut data = Vec::new();
        data.extend_from_slice(b"HEADER_PADDING_0123456789ABCDEF_");

        for i in 0..400u32 {
            data.extend_from_slice(&(1000 + i * 16).to_le_bytes());
        }

        data.extend_from_slice(&[0x55; 128]);

        for i in 0..500u32 {
            // 12-byte records: [const 0xAA, const 0xBB, u32 ramp, u16 ramp, const 0xCC, const 0xDD, u16 ramp2]
            data.push(0xAA);
            data.push(0xBB);
            data.extend_from_slice(&(10_000 + i * 24).to_le_bytes());
            data.extend_from_slice(&((500 + i * 3) as u16).to_le_bytes());
            data.push(0xCC);
            data.push(0xDD);
            data.extend_from_slice(&((2000 + i * 5) as u16).to_le_bytes());
        }

        data.extend_from_slice(b"TAIL_BYTES");

        let mut enc = Vec::new();
        compress_freearc_delta_stream(&mut Cursor::new(&data), &mut enc, 4096).unwrap();
        // Verify at least one table was actually detected across the blocks!
        let first_table_size = i32::from_le_bytes(enc[4..8].try_into().unwrap());
        assert!(first_table_size > 0, "expected at least one detected table");

        let mut dec = Vec::new();
        decompress_freearc_delta_stream(&mut Cursor::new(&enc), &mut dec).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn roundtrips_multi_column_widths_1_through_30() {
        for n in [1usize, 2, 3, 4, 6, 8, 12, 16, 24, 30] {
            let mut data = vec![0x11u8; 64];
            for r in 0..300i32 {
                let start = data.len();
                data.resize(start + n, 0);
                // Put an immutable column at 0 if n >= 5, and a monotonic i16 at end
                if n >= 5 {
                    data[start] = 0x7F;
                }
                let val = (1000 + r * 7) as i16;
                if n >= 2 {
                    let b = val.to_le_bytes();
                    data[start + n - 2] = b[0];
                    data[start + n - 1] = b[1];
                } else {
                    data[start] = (r & 0x7F) as u8;
                }
            }
            let mut enc = Vec::new();
            compress_freearc_delta_stream(&mut Cursor::new(&data), &mut enc, 1024 * 1024).unwrap();
            let mut dec = Vec::new();
            decompress_freearc_delta_stream(&mut Cursor::new(&enc), &mut dec).unwrap();
            assert_eq!(dec, data, "failed for element size N={n}");
        }
    }

    #[test]
    fn corrupt_headers_return_err_without_panic_or_oom() {
        // Huge data_size (512 MiB)
        let mut huge_data = Vec::new();
        huge_data.extend_from_slice(&(512i32 * 1024 * 1024).to_le_bytes());
        huge_data.extend_from_slice(&0i32.to_le_bytes());
        assert!(decompress_freearc_delta_stream(&mut Cursor::new(&huge_data), &mut Vec::new()).is_err());

        // Huge table_size (128 MiB)
        let mut huge_table = Vec::new();
        huge_table.extend_from_slice(&16i32.to_le_bytes());
        huge_table.extend_from_slice(&(128i32 * 1024 * 1024).to_le_bytes());
        assert!(decompress_freearc_delta_stream(&mut Cursor::new(&huge_table), &mut Vec::new()).is_err());

        // Table rows * n overflows or exceeds block bounds
        let mut bad_rows = Vec::new();
        bad_rows.extend_from_slice(&16i32.to_le_bytes()); // data_size = 16
        bad_rows.extend_from_slice(&4i32.to_le_bytes());  // table_size = 4 (1 table)
        bad_rows.extend_from_slice(&8i32.to_le_bytes());  // skip = 8
        bad_rows.extend_from_slice(&(1u32 << 4).to_le_bytes()); // N = 4
        bad_rows.extend_from_slice(&(i32::MAX).to_le_bytes()); // rows overflows/exceeds
        bad_rows.extend_from_slice(&[0u8; 16]);
        assert!(decompress_freearc_delta_stream(&mut Cursor::new(&bad_rows), &mut Vec::new()).is_err());
    }
}

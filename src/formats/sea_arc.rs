//! Classic SEA ARC (`.arc`) reader — pure Rust, zero external dependencies.
//!
//! Supports all standard System Enhancement Associates (SEA) ARC and PKARC
//! compression methods:
//! - Method 1: Unpacked (old 25-byte header, no separate original size)
//! - Method 2: Unpacked (stored verbatim)
//! - Method 3: Packed (RLE90)
//! - Method 4: Squeezed (static Huffman + RLE90)
//! - Method 5: Crunched (old 12-bit static LZW, no RLE90)
//! - Method 6: Crunched (old 12-bit static LZW + RLE90)
//! - Method 7: Crunched (faster-hash 12-bit static LZW + RLE90)
//! - Method 8: Crunched (dynamic 9..12-bit LZW with clear code + RLE90)
//! - Method 9: Squashed (PKARC dynamic 9..13-bit LZW with clear code, no RLE90)
//! - Informational subheaders (methods 20..=29) are skipped cleanly.

use crate::error::{ArcError, Result as ArcResult};
use crate::formats::arcmax::ExtractProgress;
use anyhow::{anyhow, bail, Result};
use std::io::{Read, Seek, SeekFrom};

const ARC_MARKER: u8 = 0x1A;
const DLE: u8 = 0x90;

#[derive(Debug, Clone)]
pub struct SeaArcEntry {
    pub name: String,
    pub method: u8,
    pub compressed_size: u32,
    pub original_size: u32,
    pub dos_date: u16,
    pub dos_time: u16,
    pub crc16: u16,
    pub data_offset: u64,
}

impl SeaArcEntry {
    pub fn method_name(&self) -> &'static str {
        match self.method {
            1 => "stored (old)",
            2 => "stored",
            3 => "packed (RLE90)",
            4 => "squeezed (Huffman+RLE90)",
            5 => "crunched (LZW-12)",
            6 => "crunched (LZW-12+RLE90)",
            7 => "crunched (LZW-12v2+RLE90)",
            8 => "crunched (dyn-LZW+RLE90)",
            9 => "squashed (dyn-LZW13)",
            _ => "unknown",
        }
    }
}

pub struct SeaArcReader<R: Read + Seek> {
    reader: R,
    entries: Vec<SeaArcEntry>,
}

impl<R: Read + Seek> SeaArcReader<R> {
    /// Quickly probe whether `reader` looks like a classic SEA ARC file.
    pub fn probe(reader: &mut R) -> bool {
        let Ok(file_size) = reader.seek(SeekFrom::End(0)) else {
            return false;
        };
        if file_size < 27 {
            return false;
        }
        if reader.seek(SeekFrom::Start(0)).is_err() {
            return false;
        }
        let mut hdr = [0u8; 29];
        let to_read = (file_size as usize).min(29);
        if reader.read_exact(&mut hdr[..to_read]).is_err() {
            let _ = reader.seek(SeekFrom::Start(0));
            return false;
        }
        let _ = reader.seek(SeekFrom::Start(0));

        if hdr[0] != ARC_MARKER {
            return false;
        }
        let method = hdr[1] & 0x7F;
        if !matches!(method, 1..=9 | 20..=29) {
            return false;
        }
        // Validate filename is non-empty printable ASCII (before NUL terminator).
        let name_bytes = &hdr[2..15];
        let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(13);
        if method <= 9 {
            if name_len == 0 {
                return false;
            }
            if !name_bytes[..name_len]
                .iter()
                .all(|&b| (0x20..=0x7E).contains(&b))
            {
                return false;
            }
        }
        let comp_size = u32::from_le_bytes([hdr[15], hdr[16], hdr[17], hdr[18]]) as u64;
        let hdr_len: u64 = if method == 1 { 25 } else { 29 };
        hdr_len.saturating_add(comp_size) <= file_size
    }

    pub fn open(reader: R) -> ArcResult<Self> {
        Self::open_inner(reader).map_err(ArcError::from_anyhow)
    }

    fn open_inner(mut reader: R) -> Result<Self> {
        let file_size = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;

        let mut entries = Vec::new();
        let mut current_subdir = String::new();

        loop {
            let pos = reader.stream_position()?;
            if pos >= file_size {
                break;
            }
            let mut prefix = [0u8; 2];
            if reader.read_exact(&mut prefix).is_err() {
                break;
            }
            if prefix[0] != ARC_MARKER {
                if entries.is_empty() {
                    bail!(
                        "Not a SEA ARC archive (expected 0x1A marker at offset {pos}, got {:#04x})",
                        prefix[0]
                    );
                }
                // Trailing padding after valid archive entries.
                break;
            }

            let method = prefix[1] & 0x7F;
            if method == 0 {
                // End-of-archive marker.
                break;
            }

            // Read rest of header: 23 bytes for method 1 (old), 27 bytes for method >= 2.
            let mut name_buf = [0u8; 13];
            reader.read_exact(&mut name_buf)?;
            let name_len = name_buf.iter().position(|&b| b == 0).unwrap_or(13);
            let raw_name = String::from_utf8_lossy(&name_buf[..name_len]).to_string();

            let mut fixed = [0u8; 10];
            reader.read_exact(&mut fixed)?;
            let compressed_size = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
            let dos_date = u16::from_le_bytes([fixed[4], fixed[5]]);
            let dos_time = u16::from_le_bytes([fixed[6], fixed[7]]);
            let crc16 = u16::from_le_bytes([fixed[8], fixed[9]]);

            let original_size = if method == 1 {
                compressed_size
            } else {
                let mut orig_buf = [0u8; 4];
                reader.read_exact(&mut orig_buf)?;
                u32::from_le_bytes(orig_buf)
            };

            let data_offset = reader.stream_position()?;
            let next_offset = data_offset
                .checked_add(compressed_size as u64)
                .ok_or_else(|| anyhow!("SEA ARC entry offset overflow"))?;
            if next_offset > file_size {
                bail!(
                    "SEA ARC entry '{raw_name}' truncated (needs {compressed_size} bytes at offset {data_offset}, file size {file_size})"
                );
            }

            // Methods 20..=29 are ARC 6/7 informational or subdirectory markers.
            match method {
                20 | 21 | 22 => {
                    // Archive/file/OS informational subheaders: skip payload.
                }
                30 => {
                    // Subdirectory entry marker in ARC 7 (push subdir).
                    let clean = raw_name.trim_matches(['/', '\\']);
                    if !clean.is_empty() {
                        if current_subdir.is_empty() {
                            current_subdir = clean.to_string();
                        } else {
                            current_subdir = format!("{current_subdir}/{clean}");
                        }
                    }
                }
                31 => {
                    // End of subdirectory in ARC 7 (pop subdir).
                    if let Some((parent, _)) = current_subdir.rsplit_once('/') {
                        current_subdir = parent.to_string();
                    } else {
                        current_subdir.clear();
                    }
                }
                1..=9 => {
                    let full_name = if current_subdir.is_empty() {
                        raw_name
                    } else {
                        format!("{current_subdir}/{raw_name}")
                    };
                    entries.push(SeaArcEntry {
                        name: full_name,
                        method,
                        compressed_size,
                        original_size,
                        dos_date,
                        dos_time,
                        crc16,
                        data_offset,
                    });
                }
                other => {
                    // Skip unrecognized extension record if within bounds.
                    if other < 20 {
                        bail!("Unsupported SEA ARC compression method: {other}");
                    }
                }
            }

            reader.seek(SeekFrom::Start(next_offset))?;
        }

        if entries.is_empty() {
            bail!("SEA ARC archive contains no files");
        }

        Ok(Self { reader, entries })
    }

    pub fn entries(&self) -> &[SeaArcEntry] {
        &self.entries
    }

    pub fn extract_entry(&mut self, index: usize) -> ArcResult<Vec<u8>> {
        self.extract_entry_inner(index)
            .map_err(ArcError::from_anyhow)
    }

    fn extract_entry_inner(&mut self, index: usize) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| anyhow!("SEA ARC entry index out of range: {index}"))?
            .clone();

        self.reader.seek(SeekFrom::Start(entry.data_offset))?;
        let mut comp = vec![0u8; entry.compressed_size as usize];
        self.reader.read_exact(&mut comp)?;

        let decoded = decompress_method(entry.method, &comp, entry.original_size as usize)?;

        let actual_crc = crc16_arc(&decoded);
        if actual_crc != entry.crc16 {
            bail!(
                "CRC-16 mismatch for '{}': expected {:#06x}, got {:#06x}",
                entry.name,
                entry.crc16,
                actual_crc
            );
        }

        if decoded.len() != entry.original_size as usize {
            bail!(
                "Size mismatch for '{}': expected {} bytes, decoded {} bytes",
                entry.name,
                entry.original_size,
                decoded.len()
            );
        }

        Ok(decoded)
    }

    pub fn extract_all_with_callback<F>(&mut self, mut on_file: F) -> ArcResult<()>
    where
        F: FnMut(ExtractProgress, Vec<u8>) -> ArcResult<()>,
    {
        let total_files = self.entries.len();
        let total_bytes: u64 = self.entries.iter().map(|e| e.original_size as u64).sum();
        let mut bytes_done = 0u64;

        for i in 0..total_files {
            let path = self.entries[i].name.clone();
            let file_bytes = self.entries[i].original_size as u64;
            let data = self.extract_entry(i)?;
            bytes_done += file_bytes;
            let progress = ExtractProgress {
                file_index: i,
                total_files,
                path,
                file_bytes,
                total_bytes_done: bytes_done,
                total_bytes,
                block_id: i as u32,
                total_blocks: total_files as u32,
            };
            on_file(progress, data)?;
        }

        Ok(())
    }

    pub fn verify_all(&mut self) -> ArcResult<(usize, u64)> {
        let mut count = 0usize;
        let mut bytes = 0u64;
        self.extract_all_with_callback(|progress, _data| {
            count += 1;
            bytes += progress.file_bytes;
            Ok(())
        })?;
        Ok((count, bytes))
    }
}

/// Standard CRC-16/ARC (IBM polynomial 0xA001 reflected, init 0x0000).
pub fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn decompress_method(method: u8, data: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    match method {
        1 | 2 => Ok(data.to_vec()),
        3 => decode_rle90(data, expected_len),
        4 => {
            let unsqueezed = decode_squeezed(data)?;
            decode_rle90(&unsqueezed, expected_len)
        }
        5 => decode_lzw_static(data, false, expected_len),
        6 => {
            let raw = decode_lzw_static(data, false, expected_len)?;
            decode_rle90(&raw, expected_len)
        }
        7 => {
            let raw = decode_lzw_static(data, true, expected_len)?;
            decode_rle90(&raw, expected_len)
        }
        8 => {
            if data.is_empty() {
                return Ok(Vec::new());
            }
            let max_bits = data[0];
            if !(9..=13).contains(&max_bits) {
                bail!("Invalid SEA ARC method 8 max_bits: {max_bits}");
            }
            let raw = decode_lzw_dynamic(&data[1..], max_bits, expected_len)?;
            decode_rle90(&raw, expected_len)
        }
        9 => decode_lzw_dynamic(data, 13, expected_len),
        other => bail!("Unsupported SEA ARC compression method: {other}"),
    }
}

/// RLE90 unpacker (`0x90 0x00` -> literal `0x90`, `0x90 N` -> repeat previous byte `N - 1` times).
fn decode_rle90(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len);
    let mut last_byte: u8 = 0;
    let mut i = 0usize;

    while i < input.len() {
        let b = input[i];
        i += 1;
        if b == DLE {
            if i >= input.len() {
                bail!("Truncated RLE90 escape sequence");
            }
            let count = input[i];
            i += 1;
            if count == 0 {
                out.push(DLE);
                last_byte = DLE;
            } else {
                let repeat = (count as usize).saturating_sub(1);
                out.resize(out.len() + repeat, last_byte);
            }
        } else {
            out.push(b);
            last_byte = b;
        }
    }

    Ok(out)
}

/// Method 4: Classic CP/M SQ / SEA ARC Huffman decoder (LSB-first bitstream, SPEOF=256).
fn decode_squeezed(input: &[u8]) -> Result<Vec<u8>> {
    const SPEOF: i16 = 256;

    if input.len() < 2 {
        bail!("Squeezed stream truncated (missing node count)");
    }
    let num_nodes = u16::from_le_bytes([input[0], input[1]]) as usize;
    if num_nodes > 257 {
        bail!("Invalid squeezed Huffman node count: {num_nodes}");
    }
    let tree_bytes = 2 + num_nodes * 4;
    if input.len() < tree_bytes {
        bail!("Squeezed Huffman tree truncated");
    }

    let mut nodes = Vec::with_capacity(num_nodes);
    for i in 0..num_nodes {
        let off = 2 + i * 4;
        let left = i16::from_le_bytes([input[off], input[off + 1]]);
        let right = i16::from_le_bytes([input[off + 2], input[off + 3]]);
        nodes.push((left, right));
    }

    let mut out = Vec::new();
    if num_nodes == 0 {
        return Ok(out);
    }

    let mut byte_pos = tree_bytes;
    let mut bit_buf: u8 = 0;
    let mut bits_left: u8 = 0;

    loop {
        let mut idx: i16 = 0;
        while idx >= 0 {
            let u = idx as usize;
            if u >= nodes.len() {
                bail!("Squeezed Huffman node index out of range: {idx}");
            }
            if bits_left == 0 {
                if byte_pos >= input.len() {
                    return Ok(out);
                }
                bit_buf = input[byte_pos];
                byte_pos += 1;
                bits_left = 8;
            }
            let bit = bit_buf & 1;
            bit_buf >>= 1;
            bits_left -= 1;

            idx = if bit == 0 { nodes[u].0 } else { nodes[u].1 };
        }

        let sym = -(idx + 1);
        if sym == SPEOF {
            break;
        }
        if !(0..=255).contains(&sym) {
            bail!("Invalid squeezed Huffman symbol: {sym}");
        }
        out.push(sym as u8);
    }

    Ok(out)
}

/// Methods 5, 6, 7: Static 12-bit hash-table LZW (MSB-first 12-bit codes, 4096-entry table).
fn decode_lzw_static(input: &[u8], new_hash: bool, expected_len: usize) -> Result<Vec<u8>> {
    const TAB_SIZE: usize = 4096;
    const NO_PRED: u16 = 0xFFFF;

    let mut used = vec![false; TAB_SIZE];
    let mut pred = vec![NO_PRED; TAB_SIZE];
    let mut follower = vec![0u8; TAB_SIZE];
    let mut entry_count: usize = 0;

    let hash_slot = |p: u16, f: u8| -> usize {
        if new_hash {
            (((p as u32 + f as u32) * 15073) & 0x0FFF) as usize
        } else {
            let local = ((((p as u32 + f as u32) | 0x0800) * 15073) & 0xFFFF) as u32;
            ((local >> 4) & 0x0FFF) as usize
        }
    };

    let insert = |used: &mut [bool],
                  pred: &mut [u16],
                  follower: &mut [u8],
                  entry_count: &mut usize,
                  p: u16,
                  f: u8| {
        if *entry_count >= TAB_SIZE {
            return;
        }
        let mut slot = hash_slot(p, f);
        if used[slot] {
            let mut probe = 1usize;
            loop {
                slot = (slot + probe) & 0x0FFF;
                if !used[slot] {
                    break;
                }
                probe += 1;
                if probe > TAB_SIZE {
                    return;
                }
            }
        }
        used[slot] = true;
        pred[slot] = p;
        follower[slot] = f;
        *entry_count += 1;
    };

    // Pre-populate single-byte strings 0..=255.
    for b in 0..=255u8 {
        insert(&mut used, &mut pred, &mut follower, &mut entry_count, NO_PRED, b);
    }

    // MSB-first 12-bit code reader (2 codes per 3 bytes).
    let mut pos = 0usize;
    let mut have_half = false;
    let mut half_byte: u8 = 0;
    let mut next_code = || -> Option<u16> {
        if !have_half {
            if pos + 2 > input.len() {
                return None;
            }
            let b0 = input[pos] as u16;
            let b1 = input[pos + 1] as u16;
            pos += 2;
            half_byte = (b1 & 0x0F) as u8;
            have_half = true;
            Some((b0 << 4) | (b1 >> 4))
        } else {
            if pos >= input.len() {
                return None;
            }
            let b2 = input[pos] as u16;
            pos += 1;
            have_half = false;
            Some(((half_byte as u16) << 8) | b2)
        }
    };

    let mut out = Vec::with_capacity(expected_len);
    let mut stack = Vec::with_capacity(TAB_SIZE);

    let Some(first_code) = next_code() else {
        return Ok(out);
    };
    let mut old_code = first_code;
    if !used[old_code as usize] {
        bail!("Invalid initial static LZW code: {old_code}");
    }
    let mut fin_char = follower[old_code as usize];
    out.push(fin_char);

    while let Some(code) = next_code() {
        let mut cur = code;
        stack.clear();

        if !used[cur as usize] {
            stack.push(fin_char);
            cur = old_code;
        }

        let mut steps = 0usize;
        while pred[cur as usize] != NO_PRED {
            stack.push(follower[cur as usize]);
            cur = pred[cur as usize];
            steps += 1;
            if steps > TAB_SIZE {
                bail!("Static LZW cycle detected");
            }
        }
        fin_char = follower[cur as usize];
        stack.push(fin_char);

        while let Some(b) = stack.pop() {
            out.push(b);
        }

        insert(
            &mut used,
            &mut pred,
            &mut follower,
            &mut entry_count,
            old_code,
            fin_char,
        );
        old_code = code;
    }

    Ok(out)
}

/// Methods 8 and 9: Dynamic variable-width LSB-first LZW (Unix `compress` / `arclzw.c`).
///
/// Uses `n_bits`-byte input buffering (8 codes per chunk) so bit-width transitions
/// and `CLEAR` (256) codes align identically to SEA ARC / PKARC.
fn decode_lzw_dynamic(input: &[u8], max_bits: u8, expected_len: usize) -> Result<Vec<u8>> {
    const INIT_BITS: u8 = 9;
    const CLEAR: u16 = 256;
    const FIRST: u16 = 257;

    let max_max_code: usize = 1usize << max_bits;
    let mut prefix = vec![0u16; max_max_code];
    let mut suffix = vec![0u8; max_max_code];
    for i in 0..256u16 {
        suffix[i as usize] = i as u8;
    }

    let mut n_bits: u8 = INIT_BITS;
    let mut max_code: u16 = (1u16 << n_bits) - 1;
    let mut free_ent: u16 = FIRST;
    let mut clear_flg = false;

    // Chunked LSB-first bit reader matching Unix compress / arclzw.c `getcode()`.
    let mut in_pos = 0usize;
    let mut chunk_buf = [0u8; 16];
    let mut chunk_bits_total = 0usize;
    let mut bit_offset = 0usize;

    let read_code = |in_pos: &mut usize,
                     chunk_buf: &mut [u8; 16],
                     chunk_bits_total: &mut usize,
                     bit_offset: &mut usize,
                     n_bits: &mut u8,
                     max_code: &mut u16,
                     free_ent: u16,
                     clear_flg: &mut bool|
     -> Option<u16> {
        if *clear_flg || *bit_offset >= *chunk_bits_total || free_ent > *max_code {
            if free_ent > *max_code {
                *n_bits += 1;
                *max_code = if *n_bits == max_bits {
                    max_max_code as u16
                } else {
                    (1u16 << *n_bits) - 1
                };
            }
            if *clear_flg {
                *n_bits = INIT_BITS;
                *max_code = (1u16 << *n_bits) - 1;
                *clear_flg = false;
            }
            let to_read = (*n_bits as usize).min(input.len().saturating_sub(*in_pos));
            if to_read == 0 {
                return None;
            }
            chunk_buf[..to_read].copy_from_slice(&input[*in_pos..*in_pos + to_read]);
            *in_pos += to_read;
            *bit_offset = 0;
            // Exact number of complete n_bits codes present in this chunk.
            *chunk_bits_total = (to_read * 8) - (*n_bits as usize - 1);
            if *chunk_bits_total == 0 {
                return None;
            }
        }

        let byte_idx = *bit_offset >> 3;
        let bit_shift = *bit_offset & 7;
        let b0 = chunk_buf[byte_idx] as u32;
        let b1 = chunk_buf.get(byte_idx + 1).copied().unwrap_or(0) as u32;
        let b2 = chunk_buf.get(byte_idx + 2).copied().unwrap_or(0) as u32;
        let raw = (b0 | (b1 << 8) | (b2 << 16)) >> bit_shift;
        let code = (raw & ((1u32 << *n_bits) - 1)) as u16;
        *bit_offset += *n_bits as usize;
        Some(code)
    };

    let mut out = Vec::with_capacity(expected_len);
    let mut stack = Vec::with_capacity(max_max_code);

    let Some(first) = read_code(
        &mut in_pos,
        &mut chunk_buf,
        &mut chunk_bits_total,
        &mut bit_offset,
        &mut n_bits,
        &mut max_code,
        free_ent,
        &mut clear_flg,
    ) else {
        return Ok(out);
    };

    let mut old_code = first;
    let mut fin_char = (first & 0xFF) as u8;
    out.push(fin_char);

    while let Some(code) = read_code(
        &mut in_pos,
        &mut chunk_buf,
        &mut chunk_bits_total,
        &mut bit_offset,
        &mut n_bits,
        &mut max_code,
        free_ent,
        &mut clear_flg,
    ) {
        if code == CLEAR {
            free_ent = FIRST - 1;
            clear_flg = true;
            let Some(next) = read_code(
                &mut in_pos,
                &mut chunk_buf,
                &mut chunk_bits_total,
                &mut bit_offset,
                &mut n_bits,
                &mut max_code,
                free_ent,
                &mut clear_flg,
            ) else {
                break;
            };
            old_code = next;
            fin_char = (next & 0xFF) as u8;
            out.push(fin_char);
            free_ent = FIRST;
            continue;
        }

        let in_code = code;
        let mut cur = code;
        stack.clear();

        if cur >= free_ent {
            if cur > free_ent {
                bail!("Invalid dynamic LZW code {cur} (table size {free_ent})");
            }
            stack.push(fin_char);
            cur = old_code;
        }

        let mut steps = 0usize;
        while cur >= 256 {
            stack.push(suffix[cur as usize]);
            cur = prefix[cur as usize];
            steps += 1;
            if steps > max_max_code {
                bail!("Dynamic LZW cycle detected");
            }
        }

        fin_char = suffix[cur as usize];
        stack.push(fin_char);
        while let Some(b) = stack.pop() {
            out.push(b);
        }

        if (free_ent as usize) < max_max_code {
            prefix[free_ent as usize] = old_code;
            suffix[free_ent as usize] = fin_char;
            free_ent += 1;
        }

        old_code = in_code;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_sea_entry(name: &str, method: u8, payload: &[u8], orig: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(ARC_MARKER);
        out.push(method);
        let mut name_buf = [0u8; 13];
        let bytes = name.as_bytes();
        name_buf[..bytes.len().min(12)].copy_from_slice(&bytes[..bytes.len().min(12)]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&crc16_arc(orig).to_le_bytes());
        if method >= 2 {
            out.extend_from_slice(&(orig.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    fn finish_sea_archive(mut data: Vec<u8>) -> Vec<u8> {
        data.push(ARC_MARKER);
        data.push(0); // end of archive
        data
    }

    #[test]
    fn sea_arc_stored_and_rle90_roundtrip() {
        let orig1 = b"Hello SEA ARC stored file!".to_vec();
        // RLE90 encoded: 'A', DLE, 5 (4 more 'A's = 5 total), DLE, 0 (literal 0x90), 'Z'
        let orig2 = b"AAAAA\x90Z".to_vec();
        let packed2 = vec![b'A', DLE, 5, DLE, 0, b'Z'];

        let mut arc = Vec::new();
        arc.extend_from_slice(&build_sea_entry("HELLO.TXT", 2, &orig1, &orig1));
        arc.extend_from_slice(&build_sea_entry("PACKED.BIN", 3, &packed2, &orig2));
        let arc = finish_sea_archive(arc);

        assert!(SeaArcReader::probe(&mut Cursor::new(&arc)));
        let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
        assert_eq!(reader.entries().len(), 2);
        assert_eq!(reader.extract_entry(0).unwrap(), orig1);
        assert_eq!(reader.extract_entry(1).unwrap(), orig2);
    }

    #[test]
    fn sea_arc_squashed_method9_decodes_lzw() {
        // Encode "ABABAB" as 9-bit LSB-first LZW codes:
        // 'A' (65), 'B' (66), 257 ("AB"), 257 ("AB")
        let codes: [u16; 4] = [65, 66, 257, 257];
        let mut bits: u64 = 0;
        let mut bit_len = 0u32;
        let mut payload = Vec::new();
        for &c in &codes {
            bits |= (c as u64) << bit_len;
            bit_len += 9;
            while bit_len >= 8 {
                payload.push((bits & 0xFF) as u8);
                bits >>= 8;
                bit_len -= 8;
            }
        }
        if bit_len > 0 {
            payload.push((bits & 0xFF) as u8);
        }

        let orig = b"ABABAB";
        let arc = finish_sea_archive(build_sea_entry("SQUASH.TXT", 9, &payload, orig));

        let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
        assert_eq!(reader.extract_entry(0).unwrap(), orig);
    }

    #[test]
    fn sea_arc_crunched_method8_decodes_lzw_plus_rle90() {
        // Pre-RLE90: "AAAAA" -> [b'A', DLE, 5]
        let codes: [u16; 3] = [b'A' as u16, DLE as u16, 5];
        let mut bits: u64 = 0;
        let mut bit_len = 0u32;
        let mut payload = vec![12u8]; // max_bits = 12
        for &c in &codes {
            bits |= (c as u64) << bit_len;
            bit_len += 9;
            while bit_len >= 8 {
                payload.push((bits & 0xFF) as u8);
                bits >>= 8;
                bit_len -= 8;
            }
        }
        if bit_len > 0 {
            payload.push((bits & 0xFF) as u8);
        }

        let orig = b"AAAAA";
        let arc = finish_sea_archive(build_sea_entry("CRUNCH.TXT", 8, &payload, orig));

        let mut reader = SeaArcReader::open(Cursor::new(arc)).unwrap();
        assert_eq!(reader.extract_entry(0).unwrap(), orig);
    }
}

mod decode;

use crate::error::{ArcError, Result as ArcResult};
use crate::formats::arcmax::ExtractProgress;
use anyhow::{anyhow, bail, ensure, Result};
use std::io::{Read, Seek, SeekFrom};

const ARC_MARKER: u8 = 0x1A;
const DLE: u8 = 0x90;
const MAX_DEPTH: usize = 32;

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

    fn decode_and_check(&self, reader: &mut impl Read) -> Result<Vec<u8>> {
        let bytes = decode::decompress_method(reader, self)?;
        ensure!(
            bytes.len() == self.original_size as usize,
            "Size mismatch: expected {} bytes, decoded {} bytes",
            self.original_size,
            bytes.len()
        );
        let crc = crc16_arc(&bytes);
        ensure!(
            crc == self.crc16,
            "CRC-16 mismatch: expected {:#06x}, got {crc:#06x}",
            self.crc16
        );
        Ok(bytes)
    }
}

pub struct SeaArcReader<R: Read + Seek> {
    reader: R,
    entries: Vec<SeaArcEntry>,
}

enum Header {
    End,
    EndDirectory,
    Member(SeaArcEntry),
}

fn read_header(reader: &mut impl Read, pos: u64, end: u64) -> Result<Header> {
    ensure!(end - pos >= 2, "Truncated SEA ARC marker at offset {pos}");
    let mut prefix = [0; 2];
    reader.read_exact(&mut prefix)?;
    ensure!(
        prefix[0] == ARC_MARKER,
        "Expected SEA ARC marker at offset {pos}"
    );
    let method = prefix[1] & 0x7f;
    match method {
        0 => return Ok(Header::End),
        31 => return Ok(Header::EndDirectory),
        _ => {}
    }

    let spark = prefix[1] & 0x80 != 0;
    let base_len = if method == 1 { 25 } else { 29 };
    let header_len = base_len + if spark { 12 } else { 0 };
    ensure!(
        header_len <= end - pos,
        "Truncated SEA ARC header at offset {pos}"
    );
    let data_offset = pos + header_len;
    let mut name = [0; 13];
    let mut fields = [0; 26];
    reader.read_exact(&mut name)?;
    reader.read_exact(&mut fields[..header_len as usize - 15])?;
    let name_len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    ensure!(
        name_len <= 12 || matches!(method, 20..=29),
        "Unterminated SEA ARC name at offset {pos}"
    );
    let name = String::from_utf8_lossy(&name[..name_len]).into_owned();
    let compressed_size = u32::from_le_bytes([fields[0], fields[1], fields[2], fields[3]]);
    ensure!(
        u64::from(compressed_size) <= end - data_offset,
        "SEA ARC entry '{name}' truncated at offset {data_offset}"
    );
    let original_size = if method == 1 {
        compressed_size
    } else {
        u32::from_le_bytes([fields[10], fields[11], fields[12], fields[13]])
    };

    Ok(Header::Member(SeaArcEntry {
        name,
        method,
        compressed_size,
        original_size,
        dos_date: u16::from_le_bytes([fields[4], fields[5]]),
        dos_time: u16::from_le_bytes([fields[6], fields[7]]),
        crc16: u16::from_le_bytes([fields[8], fields[9]]),
        data_offset,
    }))
}

impl<R: Read + Seek> SeaArcReader<R> {
    pub fn probe(reader: &mut R) -> bool {
        let Ok(end) = reader.seek(SeekFrom::End(0)) else {
            return false;
        };
        if reader.seek(SeekFrom::Start(0)).is_err() {
            return false;
        }
        let first = read_header(reader, 0, end);
        let _ = reader.seek(SeekFrom::Start(0));
        let Ok(Header::Member(entry)) = first else {
            return false;
        };
        matches!(entry.method, 20..=29)
            || (!entry.name.is_empty() && entry.name.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    }

    pub fn open(reader: R) -> ArcResult<Self> {
        Self::open_inner(reader).map_err(ArcError::from_anyhow)
    }

    fn open_inner(mut reader: R) -> Result<Self> {
        let end = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        let mut archive = Self {
            reader,
            entries: Vec::new(),
        };
        archive.read_directory(0, end, "", 0)?;
        ensure!(
            !archive.entries.is_empty(),
            "SEA ARC archive contains no files"
        );
        Ok(archive)
    }

    fn read_directory(&mut self, mut pos: u64, end: u64, path: &str, depth: usize) -> Result<()> {
        ensure!(
            depth <= MAX_DEPTH,
            "SEA ARC directory nesting exceeds {MAX_DEPTH}"
        );
        let mut after_directory = false;
        while pos < end {
            let mut entry = match read_header(&mut self.reader, pos, end)? {
                Header::End => break,
                Header::EndDirectory if after_directory => {
                    after_directory = false;
                    pos += 2;
                    continue;
                }
                Header::EndDirectory if depth > 0 => break,
                Header::EndDirectory => bail!("Unexpected SEA ARC directory end at offset {pos}"),
                Header::Member(entry) => entry,
            };
            pos = entry.data_offset + u64::from(entry.compressed_size);
            after_directory = entry.method == 30;
            match entry.method {
                20..=29 => {}
                30 => {
                    let folder = entry.name.trim_matches(['/', '\\']);
                    ensure!(!folder.is_empty(), "Empty SEA ARC directory name");
                    let nested = format!("{path}{folder}/");
                    self.read_directory(entry.data_offset, pos, &nested, depth + 1)?;
                }
                _ => {
                    entry.name.insert_str(0, path);
                    self.entries.push(entry);
                }
            }
            self.reader.seek(SeekFrom::Start(pos))?;
        }
        Ok(())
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
            .ok_or_else(|| anyhow!("SEA ARC entry index out of range: {index}"))?;
        ensure!(
            matches!(entry.method, 1..=9),
            "Unsupported SEA ARC compression method: {}",
            entry.method
        );
        self.reader.seek(SeekFrom::Start(entry.data_offset))?;
        entry.decode_and_check(&mut self.reader).map_err(|err| {
            anyhow!(
                "SEA ARC entry '{}' may be damaged or password-protected: {err:#}",
                entry.name
            )
        })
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

const CRC_TABLE: [u16; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u16;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xa001
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub fn crc16_arc(data: &[u8]) -> u16 {
    data.iter().fold(0u16, |crc, &byte| {
        (crc >> 8) ^ CRC_TABLE[(crc as u8 ^ byte) as usize]
    })
}

#[cfg(test)]
mod tests;

//! Executable, static library (`ar`/COFF `.lib`/`.rlib`/`.a`), and debug database (`MSF/PDB`) framers.

use crate::codec::filters::amxf::ops::{encode_bcj_arm64, encode_bcj_x86, encode_page_map};
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::SegmentOut;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const MSF7_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

pub fn looks_like_ar(data: &[u8]) -> bool {
    data.len() >= 8 && &data[0..8] == AR_MAGIC
}

pub fn looks_like_pdb(data: &[u8]) -> bool {
    data.len() >= 56 && &data[0..32] == MSF7_MAGIC
}

pub fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
    pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0"
}

pub fn looks_like_elf(data: &[u8]) -> bool {
    data.len() >= 64 && &data[0..4] == b"\x7fELF"
}

/// Frame an `ar` archive (`.lib`, `.rlib`, `.a`): walks 60-byte member headers and
/// routes COFF `.text`/code sections inside each object member to `BcjX86` or `BcjArm64`,
/// leaving `.rdata`, symbol tables, and LLVM bitcode untouched as `Raw`.
pub fn frame_ar_coff(data: &[u8], canonical: bool) -> Result<Vec<SegmentOut>> {
    if !looks_like_ar(data) {
        return frame_single_executable(data);
    }

    let mut segs = Vec::new();
    let mut raw_start = 0usize;
    let mut pos = 8usize;

    while pos + 60 <= data.len() {
        let hdr = &data[pos..pos + 60];
        if hdr[58] != b'`' || hdr[59] != b'\n' {
            break;
        }
        let size_str = match std::str::from_utf8(&hdr[48..58]) {
            Ok(s) => s.trim(),
            Err(_) => break,
        };
        let member_size: usize = match size_str.parse() {
            Ok(v) => v,
            Err(_) => break,
        };
        let body_start = pos + 60;
        let body_end = match body_start.checked_add(member_size) {
            Some(e) if e <= data.len() => e,
            _ => break,
        };

        // Optional semantic-lossless normalization of `ar` timestamp/uid/gid header fields
        if canonical {
            if pos > raw_start {
                segs.push(SegmentOut::raw(&data[raw_start..pos]));
            }
            let mut norm_hdr = hdr.to_vec();
            // Bytes 16..28 = mtime, 28..34 = uid, 34..40 = gid
            norm_hdr[16..40].fill(b' ');
            norm_hdr[16] = b'0';
            norm_hdr[28] = b'0';
            norm_hdr[34] = b'0';
            segs.push(SegmentOut {
                op: OpId::Raw,
                raw_len: 60,
                params: Vec::new(),
                payload: norm_hdr,
            });
            raw_start = body_start;
        }

        // Check if member is a COFF object file (x86 / x86_64 / ARM64)
        let member = &data[body_start..body_end];
        let code_ranges = detect_coff_code_sections(member);
        if !code_ranges.is_empty() {
            for (arch, rel_start, rel_end) in code_ranges {
                let abs_start = body_start + rel_start;
                let abs_end = body_start + rel_end;
                if abs_start > raw_start {
                    segs.push(SegmentOut::raw(&data[raw_start..abs_start]));
                }
                emit_code_bcj(&data[abs_start..abs_end], arch, &mut segs)?;
                raw_start = abs_end;
            }
        }

        // Next member is 2-byte aligned
        pos = body_end + (body_end & 1);
    }

    if raw_start < data.len() {
        segs.push(SegmentOut::raw(&data[raw_start..]));
    }
    Ok(segs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeArch {
    X86,
    Arm64,
}

fn emit_code_bcj(slice: &[u8], arch: CodeArch, segs: &mut Vec<SegmentOut>) -> Result<()> {
    let (op, params, payload) = match arch {
        CodeArch::X86 => {
            let (p, b) = encode_bcj_x86(slice)?;
            (OpId::BcjX86, p, b)
        }
        CodeArch::Arm64 => {
            let (p, b) = encode_bcj_arm64(slice, 0)?;
            (OpId::BcjArm64, p, b)
        }
    };
    segs.push(SegmentOut {
        op,
        raw_len: slice.len() as u64,
        params,
        payload,
    });
    Ok(())
}

/// Inspect a raw COFF object slice and return sorted `(arch, start, end)` ranges for
/// executable code sections (`IMAGE_SCN_CNT_CODE` / `IMAGE_SCN_MEM_EXECUTE`).
fn detect_coff_code_sections(obj: &[u8]) -> Vec<(CodeArch, usize, usize)> {
    if obj.len() < 20 {
        return Vec::new();
    }
    let machine = u16::from_le_bytes([obj[0], obj[1]]);
    let arch = match machine {
        0x014c | 0x8664 => CodeArch::X86,
        0xAA64 => CodeArch::Arm64,
        _ => return Vec::new(),
    };
    let num_sections = u16::from_le_bytes([obj[2], obj[3]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([obj[16], obj[17]]) as usize;
    let sec_table = 20 + opt_hdr_size;
    if num_sections == 0 || num_sections > 4096 || sec_table + num_sections * 40 > obj.len() {
        return Vec::new();
    }

    let mut ranges = Vec::new();
    for s in 0..num_sections {
        let off = sec_table + s * 40;
        let size_raw = u32::from_le_bytes(obj[off + 16..off + 20].try_into().unwrap()) as usize;
        let ptr_raw = u32::from_le_bytes(obj[off + 20..off + 24].try_into().unwrap()) as usize;
        let chars = u32::from_le_bytes(obj[off + 36..off + 40].try_into().unwrap());
        let is_code = (chars & 0x0000_0020) != 0 || (chars & 0x2000_0000) != 0;
        if is_code && size_raw >= 64 {
            if let Some(end) = ptr_raw.checked_add(size_raw) {
                if end <= obj.len() {
                    ranges.push((arch, ptr_raw, end));
                }
            }
        }
    }
    ranges.sort_by_key(|r| r.1);
    // Drop overlaps defensively
    let mut clean = Vec::with_capacity(ranges.len());
    let mut last_end = 0usize;
    for r in ranges {
        if r.1 >= last_end {
            last_end = r.2;
            clean.push(r);
        }
    }
    clean
}

/// Frame a standalone PE (`MZ`+`PE\0\0`) or ELF executable by routing its code sections
/// to `BcjX86` or `BcjArm64`.
pub fn frame_single_executable(data: &[u8]) -> Result<Vec<SegmentOut>> {
    if looks_like_pe(data) {
        let pe_off = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
        let coff = &data[pe_off + 4..];
        let ranges = detect_coff_code_sections(coff);
        if !ranges.is_empty() {
            // Note: in PE files, PointerToRawData is relative to start of file, not COFF header!
            let mut segs = Vec::new();
            let mut cur = 0usize;
            for (arch, start, end) in ranges {
                if end <= data.len() && start >= cur {
                    if start > cur {
                        segs.push(SegmentOut::raw(&data[cur..start]));
                    }
                    emit_code_bcj(&data[start..end], arch, &mut segs)?;
                    cur = end;
                }
            }
            if cur < data.len() {
                segs.push(SegmentOut::raw(&data[cur..]));
            }
            return Ok(segs);
        }
    }
    if looks_like_elf(data) {
        let class = data[4]; // 1 = 32-bit, 2 = 64-bit
        let endian = data[5]; // 1 = LE
        if endian == 1 && class == 2 {
            let e_machine = u16::from_le_bytes([data[18], data[19]]);
            let arch = match e_machine {
                3 | 62 => Some(CodeArch::X86),
                183 => Some(CodeArch::Arm64),
                _ => None,
            };
            if let Some(arch) = arch {
                let shoff = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
                let shentsize = u16::from_le_bytes([data[58], data[59]]) as usize;
                let shnum = u16::from_le_bytes([data[60], data[62 - 1]]) as usize;
                if shentsize >= 64 && shnum > 0 && shnum <= 4096 {
                    let mut ranges = Vec::new();
                    for s in 0..shnum {
                        let off = match shoff.checked_add(s * shentsize) {
                            Some(o) if o + 64 <= data.len() => o,
                            _ => break,
                        };
                        let sh_flags = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
                        let sh_offset = u64::from_le_bytes(data[off + 24..off + 32].try_into().unwrap()) as usize;
                        let sh_size = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap()) as usize;
                        // SHF_EXECINSTR = 0x4
                        if (sh_flags & 0x4) != 0 && sh_size >= 64 {
                            if let Some(end) = sh_offset.checked_add(sh_size) {
                                if end <= data.len() {
                                    ranges.push((sh_offset, end));
                                }
                            }
                        }
                    }
                    ranges.sort_by_key(|r| r.0);
                    if !ranges.is_empty() {
                        let mut segs = Vec::new();
                        let mut cur = 0usize;
                        for (start, end) in ranges {
                            if start >= cur {
                                if start > cur {
                                    segs.push(SegmentOut::raw(&data[cur..start]));
                                }
                                emit_code_bcj(&data[start..end], arch, &mut segs)?;
                                cur = end;
                            }
                        }
                        if cur < data.len() {
                            segs.push(SegmentOut::raw(&data[cur..]));
                        }
                        return Ok(segs);
                    }
                }
            }
        }
    }
    Ok(vec![SegmentOut::raw(data)])
}

/// Frame a Microsoft MSF 7.00 `.pdb` file by parsing its superblock & stream
/// directory and emitting a `PageMap` whose unique payload pages are ordered
/// contiguously by logical PDB stream (linearizing fragmented 4 KiB pages +
/// removing zero/duplicate pages).
pub fn frame_pdb(data: &[u8], canonical: bool) -> Result<Vec<SegmentOut>> {
    if !looks_like_pdb(data) {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    let block_size = u32::from_le_bytes(data[32..36].try_into().unwrap());
    let num_blocks = u32::from_le_bytes(data[40..44].try_into().unwrap()) as usize;
    let num_dir_bytes = u32::from_le_bytes(data[44..48].try_into().unwrap()) as usize;
    let block_map_addr = u32::from_le_bytes(data[52..56].try_into().unwrap()) as usize;

    let bs = block_size as usize;
    if !bs.is_power_of_two() || bs < 512 || bs > 65536 {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    if num_blocks == 0 || (num_blocks * bs) > data.len() || block_map_addr >= num_blocks {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    // Reconstruct the stream directory bytes via the block_map page
    let num_dir_blocks = num_dir_bytes.div_ceil(bs);
    let map_off = block_map_addr * bs;
    if map_off + num_dir_blocks * 4 > data.len() {
        return Ok(vec![SegmentOut::raw(data)]);
    }

    let mut dir_bytes = Vec::with_capacity(num_dir_blocks * bs);
    let mut order: Vec<u32> = Vec::with_capacity(num_blocks);
    order.push(0); // superblock
    order.push(block_map_addr as u32);

    for i in 0..num_dir_blocks {
        let blk = u32::from_le_bytes(
            data[map_off + i * 4..map_off + i * 4 + 4]
                .try_into()
                .unwrap(),
        );
        if (blk as usize) >= num_blocks {
            return Ok(vec![SegmentOut::raw(data)]);
        }
        order.push(blk);
        let b_off = (blk as usize) * bs;
        dir_bytes.extend_from_slice(&data[b_off..b_off + bs]);
    }
    dir_bytes.truncate(num_dir_bytes);

    // Parse stream directory: [num_streams: u32][stream_sizes: num_streams * u32][page_indices...]
    if dir_bytes.len() >= 4 {
        let num_streams = u32::from_le_bytes(dir_bytes[0..4].try_into().unwrap()) as usize;
        let sizes_end = 4usize.saturating_add(num_streams.saturating_mul(4));
        if num_streams <= 100_000 && sizes_end <= dir_bytes.len() {
            let mut cursor = sizes_end;
            for s in 0..num_streams {
                let sz = u32::from_le_bytes(dir_bytes[4 + s * 4..8 + s * 4].try_into().unwrap());
                if sz == 0 || sz == u32::MAX {
                    continue;
                }
                let spages = (sz as usize).div_ceil(bs);
                for _ in 0..spages {
                    if cursor + 4 > dir_bytes.len() {
                        break;
                    }
                    let p = u32::from_le_bytes(dir_bytes[cursor..cursor + 4].try_into().unwrap());
                    cursor += 4;
                    if (p as usize) < num_blocks {
                        order.push(p);
                    }
                }
            }
        }
    }

    // If canonical mode is enabled, zero unreferenced free pages (preserving FPM pages 1 & 2)
    let (params, payload) = if canonical {
        let mut referenced = vec![false; num_blocks];
        referenced[0] = true;
        if num_blocks > 1 {
            referenced[1] = true;
        }
        if num_blocks > 2 {
            referenced[2] = true;
        }
        for &p in &order {
            if (p as usize) < num_blocks {
                referenced[p as usize] = true;
            }
        }
        let mut owned = data.to_vec();
        for (p, &used) in referenced.iter().enumerate() {
            if !used {
                owned[p * bs..(p + 1) * bs].fill(0);
            }
        }
        encode_page_map(&owned, block_size, Some(&order))?
    } else {
        encode_page_map(data, block_size, Some(&order))?
    };

    Ok(vec![SegmentOut {
        op: OpId::PageMap,
        raw_len: data.len() as u64,
        params,
        payload,
    }])
}

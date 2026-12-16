//! VM disk image, RAM snapshot, and kernel dump (`PageMap`) framer.

use crate::codec::filters::amxf::ops::encode_page_map;
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::SegmentOut;

pub fn looks_like_vm_or_dump(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    // VHDX ("vhdxfile"), QCOW2 ("QFI\xfb"), Windows Crash Dump ("PAGEDUMP" / "PAGEDU64" / "MDMP")
    &data[0..8] == b"vhdxfile"
        || &data[0..4] == b"QFI\xfb"
        || &data[0..8] == b"PAGEDUMP"
        || &data[0..8] == b"PAGEDU64"
        || &data[0..4] == b"MDMP"
}

/// Frame a VM image, raw disk image, RAM snapshot, or crash dump using 4 KiB
/// `PageMap` zero-page elimination and identical-page deduplication in windows
/// up to `window_bytes`.
pub fn frame_pages(data: &[u8], page_size: u32, window_bytes: usize) -> Result<Vec<SegmentOut>> {
    let ps = page_size as usize;
    let step = (window_bytes / ps).max(1) * ps;
    let mut segs = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + step).min(data.len());
        let slice = &data[off..end];
        if slice.len() >= ps * 4 {
            let (params, payload) = encode_page_map(slice, page_size, None)?;
            segs.push(SegmentOut {
                op: OpId::PageMap,
                raw_len: slice.len() as u64,
                params,
                payload,
            });
        } else {
            segs.push(SegmentOut::raw(slice));
        }
        off = end;
    }
    Ok(segs)
}

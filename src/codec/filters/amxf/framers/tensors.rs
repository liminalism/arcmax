//! ML Tensor framers: `.safetensors` (BF16/FP16/FP32/FP64) and `.gguf` (v2/v3 floats & K-quants).

use crate::codec::filters::amxf::ops::{
    encode_block_split, encode_float_plane, BlockField, FieldMode, FloatPlaneKind,
};
use crate::codec::filters::amxf::wire::OpId;
use crate::error::Result;

use super::SegmentOut;

/// Return `true` if `data` starts with a plausible `.safetensors` header:
/// `[header_len: u64 LE][b'{...']`.
pub fn looks_like_safetensors(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    let hlen = u64::from_le_bytes(data[0..8].try_into().unwrap());
    if hlen < 2 || hlen > 64 * 1024 * 1024 || 8 + (hlen as usize) > data.len() {
        return false;
    }
    data[8] == b'{'
}

/// Return `true` if `data` starts with `GGUF` magic (version 2 or 3).
pub fn looks_like_gguf(data: &[u8]) -> bool {
    if data.len() < 24 || &data[0..4] != b"GGUF" {
        return false;
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    ver == 2 || ver == 3
}

#[derive(Debug, Clone, Copy)]
struct TensorSpan {
    start: usize,
    end: usize,
    kind: TensorKind,
}

#[derive(Debug, Clone, Copy)]
enum TensorKind {
    Float(FloatPlaneKind, usize),
    GgmlQuant(u32),
}

/// Frame a `.safetensors` buffer into `AMXF` segments (header as `Raw`, tensors as `FloatPlane`).
pub fn frame_safetensors(
    data: &[u8],
    canonical: bool,
    chunk_limit: usize,
) -> Result<Vec<SegmentOut>> {
    if !looks_like_safetensors(data) {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    let hlen = u64::from_le_bytes(data[0..8].try_into().unwrap()) as usize;
    let data_base = 8 + hlen;
    let json = match std::str::from_utf8(&data[8..data_base]) {
        Ok(s) => s,
        Err(_) => return Ok(vec![SegmentOut::raw(data)]),
    };

    let mut spans = parse_safetensors_json(json, data.len() - data_base);
    if spans.is_empty() {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    spans.sort_by_key(|s| s.start);

    let mut segs = Vec::new();
    segs.push(SegmentOut::raw(&data[..data_base]));

    let mut cursor = 0usize;
    let body = &data[data_base..];
    for sp in spans {
        if sp.start < cursor || sp.end > body.len() || sp.start >= sp.end {
            continue;
        }
        if sp.start > cursor {
            segs.push(SegmentOut::raw(&body[cursor..sp.start]));
        }
        emit_tensor_span(&body[sp.start..sp.end], sp.kind, canonical, chunk_limit, &mut segs)?;
        cursor = sp.end;
    }
    if cursor < body.len() {
        segs.push(SegmentOut::raw(&body[cursor..]));
    }
    Ok(segs)
}

/// Lightweight zero-dependency scanner for safetensors JSON header.
/// Extracts every object containing `"dtype"` and `"data_offsets": [start, end]`.
fn parse_safetensors_json(json: &str, body_len: usize) -> Vec<TensorSpan> {
    let bytes = json.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        // Find `"dtype"` key
        if let Some(pos) = find_subslice(&bytes[i..], b"\"dtype\"") {
            let entry_start = i + pos;
            // Scan forward to closing `}` of this tensor entry
            let mut depth = 0i32;
            let mut end_obj = entry_start;
            let mut in_str = false;
            let mut esc = false;
            let mut k = entry_start;
            while k < bytes.len() {
                let b = bytes[k];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' => {
                            if depth == 0 {
                                end_obj = k;
                                break;
                            }
                            depth -= 1;
                        }
                        b']' => depth -= 1,
                        _ => {}
                    }
                }
                k += 1;
            }
            if end_obj > entry_start {
                let obj = &json[entry_start..end_obj];
                if let (Some(dtype), Some((s, e))) = (extract_json_str(obj, "\"dtype\""), extract_offsets(obj)) {
                    if s < e && e <= body_len {
                        if let Some(kind) = dtype_to_kind(dtype) {
                            out.push(TensorSpan {
                                start: s,
                                end: e,
                                kind,
                            });
                        }
                    }
                }
                i = end_obj + 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_json_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let idx = obj.find(key)? + key.len();
    let rest = obj[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_offsets(obj: &str) -> Option<(usize, usize)> {
    let idx = obj.find("\"data_offsets\"")? + "\"data_offsets\"".len();
    let rest = obj[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('[')?;
    let end = rest.find(']')?;
    let inside = &rest[..end];
    let mut parts = inside.split(',');
    let a = parts.next()?.trim().parse::<usize>().ok()?;
    let b = parts.next()?.trim().parse::<usize>().ok()?;
    Some((a, b))
}

fn dtype_to_kind(dtype: &str) -> Option<TensorKind> {
    match dtype {
        "BF16" => Some(TensorKind::Float(FloatPlaneKind::Bf16BitPlane, 2)),
        "F16" => Some(TensorKind::Float(FloatPlaneKind::Fp16BitPlane, 2)),
        "F32" => Some(TensorKind::Float(FloatPlaneKind::Fp32BitPlane, 4)),
        "F64" => Some(TensorKind::Float(FloatPlaneKind::Fp64BitPlane, 8)),
        "I16" | "U16" => Some(TensorKind::Float(FloatPlaneKind::ByteShuffle, 2)),
        "I32" | "U32" => Some(TensorKind::Float(FloatPlaneKind::ByteShuffle, 4)),
        "I64" | "U64" => Some(TensorKind::Float(FloatPlaneKind::ByteShuffle, 8)),
        _ => None,
    }
}

/// Frame a `.gguf` v2/v3 file into `AMXF` segments (header `Raw`, float tensors `FloatPlane`,
/// quantized tensors `BlockSplit`).
pub fn frame_gguf(data: &[u8], canonical: bool, chunk_limit: usize) -> Result<Vec<SegmentOut>> {
    if !looks_like_gguf(data) {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    let Some((data_base, mut spans)) = parse_gguf_header(data) else {
        return Ok(vec![SegmentOut::raw(data)]);
    };
    if data_base >= data.len() || spans.is_empty() {
        return Ok(vec![SegmentOut::raw(data)]);
    }
    spans.sort_by_key(|s| s.start);

    let mut segs = Vec::new();
    segs.push(SegmentOut::raw(&data[..data_base]));

    let body = &data[data_base..];
    let mut cursor = 0usize;
    for sp in spans {
        if sp.start < cursor || sp.end > body.len() || sp.start >= sp.end {
            continue;
        }
        if sp.start > cursor {
            segs.push(SegmentOut::raw(&body[cursor..sp.start]));
        }
        emit_tensor_span(&body[sp.start..sp.end], sp.kind, canonical, chunk_limit, &mut segs)?;
        cursor = sp.end;
    }
    if cursor < body.len() {
        segs.push(SegmentOut::raw(&body[cursor..]));
    }
    Ok(segs)
}

struct BufCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BufCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn read_u32(&mut self) -> Option<u32> {
        let s = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn read_u64(&mut self) -> Option<u64> {
        let s = self.data.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn read_str(&mut self) -> Option<&'a str> {
        let len = usize::try_from(self.read_u64()?).ok()?;
        let s = self.data.get(self.pos..self.pos + len)?;
        self.pos += len;
        std::str::from_utf8(s).ok()
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        let next = self.pos.checked_add(n)?;
        if next > self.data.len() {
            return None;
        }
        self.pos = next;
        Some(())
    }
    fn skip_gguf_value(&mut self, vtype: u32, depth: usize) -> Option<()> {
        if depth > 8 {
            return None;
        }
        match vtype {
            0 | 1 | 7 => self.skip(1),       // U8, I8, BOOL
            2 | 3 => self.skip(2),           // U16, I16
            4 | 5 | 6 => self.skip(4),       // U32, I32, F32
            8 => {
                let len = usize::try_from(self.read_u64()?).ok()?;
                self.skip(len)
            }
            9 => {
                let elem_type = self.read_u32()?;
                let count = usize::try_from(self.read_u64()?).ok()?;
                if count > 10_000_000 {
                    return None;
                }
                for _ in 0..count {
                    self.skip_gguf_value(elem_type, depth + 1)?;
                }
                Some(())
            }
            10 | 11 | 12 => self.skip(8), // U64, I64, F64
            _ => None,
        }
    }
}

fn ggml_type_geometry(gtype: u32) -> Option<(usize, usize)> {
    // Returns (elements_per_block, bytes_per_block)
    match gtype {
        0 => Some((1, 4)),      // F32
        1 => Some((1, 2)),      // F16
        2 => Some((32, 18)),    // Q4_0
        3 => Some((32, 20)),    // Q4_1
        6 => Some((32, 22)),    // Q5_0
        7 => Some((32, 24)),    // Q5_1
        8 => Some((32, 34)),    // Q8_0
        9 => Some((32, 36)),    // Q8_1
        10 => Some((256, 84)),  // Q2_K
        11 => Some((256, 110)), // Q3_K
        12 => Some((256, 144)), // Q4_K
        13 => Some((256, 176)), // Q5_K
        14 => Some((256, 210)), // Q6_K
        15 => Some((256, 292)), // Q8_K
        30 => Some((1, 2)),     // BF16
        _ => None,
    }
}

fn ggml_type_to_kind(gtype: u32) -> Option<TensorKind> {
    match gtype {
        0 => Some(TensorKind::Float(FloatPlaneKind::Fp32BitPlane, 4)),
        1 => Some(TensorKind::Float(FloatPlaneKind::Fp16BitPlane, 2)),
        30 => Some(TensorKind::Float(FloatPlaneKind::Bf16BitPlane, 2)),
        2 | 3 | 6 | 7 | 8 | 10 | 11 | 12 | 13 | 14 | 15 => Some(TensorKind::GgmlQuant(gtype)),
        _ => None,
    }
}

fn ggml_quant_fields(gtype: u32) -> Option<(u16, &'static [BlockField])> {
    const Q4_0: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta16 },
        BlockField { len: 16, mode: FieldMode::Raw },
    ];
    const Q4_1: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 16, mode: FieldMode::Raw },
    ];
    const Q5_0: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta16 },
        BlockField { len: 4, mode: FieldMode::Raw },
        BlockField { len: 16, mode: FieldMode::Raw },
    ];
    const Q5_1: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 4, mode: FieldMode::Raw },
        BlockField { len: 16, mode: FieldMode::Raw },
    ];
    const Q8_0: &[BlockField] = &[
        BlockField { len: 2, mode: FieldMode::Delta16 },
        BlockField { len: 32, mode: FieldMode::Raw },
    ];
    const Q2_K: &[BlockField] = &[
        BlockField { len: 16, mode: FieldMode::Delta8 },
        BlockField { len: 64, mode: FieldMode::Raw },
        BlockField { len: 4, mode: FieldMode::Delta16 },
    ];
    const Q3_K: &[BlockField] = &[
        BlockField { len: 32, mode: FieldMode::Raw },
        BlockField { len: 64, mode: FieldMode::Raw },
        BlockField { len: 12, mode: FieldMode::Delta8 },
        BlockField { len: 2, mode: FieldMode::Delta16 },
    ];
    const Q4_K: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 12, mode: FieldMode::Delta8 },
        BlockField { len: 128, mode: FieldMode::Raw },
    ];
    const Q5_K: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Delta16 },
        BlockField { len: 12, mode: FieldMode::Delta8 },
        BlockField { len: 32, mode: FieldMode::Raw },
        BlockField { len: 128, mode: FieldMode::Raw },
    ];
    const Q6_K: &[BlockField] = &[
        BlockField { len: 128, mode: FieldMode::Raw },
        BlockField { len: 64, mode: FieldMode::Raw },
        BlockField { len: 16, mode: FieldMode::Delta8 },
        BlockField { len: 2, mode: FieldMode::Delta16 },
    ];
    const Q8_K: &[BlockField] = &[
        BlockField { len: 4, mode: FieldMode::Shuffle },
        BlockField { len: 256, mode: FieldMode::Raw },
        BlockField { len: 32, mode: FieldMode::Delta16 },
    ];

    match gtype {
        2 => Some((18, Q4_0)),
        3 => Some((20, Q4_1)),
        6 => Some((22, Q5_0)),
        7 => Some((24, Q5_1)),
        8 => Some((34, Q8_0)),
        10 => Some((84, Q2_K)),
        11 => Some((110, Q3_K)),
        12 => Some((144, Q4_K)),
        13 => Some((176, Q5_K)),
        14 => Some((210, Q6_K)),
        15 => Some((292, Q8_K)),
        _ => None,
    }
}

fn parse_gguf_header(data: &[u8]) -> Option<(usize, Vec<TensorSpan>)> {
    let mut cur = BufCursor::new(data);
    cur.skip(4)?; // "GGUF"
    let version = cur.read_u32()?;
    if version != 2 && version != 3 {
        return None;
    }
    let n_tensors = usize::try_from(cur.read_u64()?).ok()?;
    let n_kv = usize::try_from(cur.read_u64()?).ok()?;
    if n_tensors > 200_000 || n_kv > 200_000 {
        return None;
    }

    let mut alignment: usize = 32;
    for _ in 0..n_kv {
        let key = cur.read_str()?;
        let vtype = cur.read_u32()?;
        if key == "general.alignment" && vtype == 4 {
            let a = cur.read_u32()? as usize;
            if a.is_power_of_two() && a <= 4096 {
                alignment = a;
            }
        } else {
            cur.skip_gguf_value(vtype, 0)?;
        }
    }

    let mut raw_tensors = Vec::with_capacity(n_tensors);
    for _ in 0..n_tensors {
        let _name = cur.read_str()?;
        let n_dims = cur.read_u32()? as usize;
        if n_dims > 8 {
            return None;
        }
        let mut n_elems: u64 = 1;
        for _ in 0..n_dims {
            let d = cur.read_u64()?;
            n_elems = n_elems.checked_mul(d)?;
        }
        let gtype = cur.read_u32()?;
        let offset = usize::try_from(cur.read_u64()?).ok()?;
        raw_tensors.push((offset, n_elems, gtype));
    }

    let rem = cur.pos % alignment;
    let data_base = if rem == 0 {
        cur.pos
    } else {
        cur.pos.checked_add(alignment - rem)?
    };
    let body_len = data.len().checked_sub(data_base)?;

    let mut spans = Vec::new();
    for (offset, n_elems, gtype) in raw_tensors {
        if let (Some((epb, bpb)), Some(kind)) = (ggml_type_geometry(gtype), ggml_type_to_kind(gtype)) {
            let n_blocks = (n_elems as usize).div_ceil(epb);
            let byte_len = n_blocks.checked_mul(bpb)?;
            let end = offset.checked_add(byte_len)?;
            if end <= body_len && byte_len >= 64 {
                spans.push(TensorSpan {
                    start: offset,
                    end,
                    kind,
                });
            }
        }
    }
    Some((data_base, spans))
}

fn emit_tensor_span(
    slice: &[u8],
    kind: TensorKind,
    canonical: bool,
    chunk_limit: usize,
    out: &mut Vec<SegmentOut>,
) -> Result<()> {
    match kind {
        TensorKind::Float(fp_kind, eb) => {
            let step = (chunk_limit / eb).max(1) * eb;
            let mut off = 0usize;
            while off < slice.len() {
                let end = (off + step).min(slice.len());
                let sub = &slice[off..end];
                let (params, payload) = encode_float_plane(sub, fp_kind, eb, canonical)?;
                out.push(SegmentOut {
                    op: OpId::FloatPlane,
                    raw_len: sub.len() as u64,
                    params,
                    payload,
                });
                off = end;
            }
        }
        TensorKind::GgmlQuant(gtype) => {
            if let Some((bs, fields)) = ggml_quant_fields(gtype) {
                let bs_u = bs as usize;
                let step = (chunk_limit / bs_u).max(1) * bs_u;
                let mut off = 0usize;
                while off < slice.len() {
                    let end = (off + step).min(slice.len());
                    let sub = &slice[off..end];
                    let (params, payload) = encode_block_split(sub, bs, fields)?;
                    out.push(SegmentOut {
                        op: OpId::BlockSplit,
                        raw_len: sub.len() as u64,
                        params,
                        payload,
                    });
                    off = end;
                }
            } else {
                out.push(SegmentOut::raw(slice));
            }
        }
    }
    Ok(())
}

/// Frame a raw untyped float tensor stream (explicit `tensor` mode).
pub fn frame_raw_tensor(
    data: &[u8],
    kind: FloatPlaneKind,
    elem_size: usize,
    canonical: bool,
    chunk_limit: usize,
) -> Result<Vec<SegmentOut>> {
    let mut segs = Vec::new();
    emit_tensor_span(data, TensorKind::Float(kind, elem_size), canonical, chunk_limit, &mut segs)?;
    Ok(segs)
}

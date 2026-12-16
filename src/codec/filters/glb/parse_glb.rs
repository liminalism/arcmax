//! Minimal zero-dependency GLB 2.0 container + glTF JSON metadata parser.
//!
//! Only compiled when encoding (`glb-encode`). The decoder never parses JSON —
//! all region offsets and attribute descriptors are carried in the compact
//! binary region table inside `GlbPayload`.

use crate::codec::filters::glb::wire::component_size;

pub const GLB_MAGIC: &[u8; 4] = b"glTF";
pub const CHUNK_JSON: &[u8; 4] = b"JSON";
pub const CHUNK_BIN: &[u8; 4] = b"BIN\0";

#[derive(Debug, Clone)]
pub struct ParsedGlb<'a> {
    pub version: u32,
    pub total_len: usize,
    pub json_bytes: &'a [u8],
    pub bin_bytes: Option<&'a [u8]>,
    pub extra_chunks: &'a [u8],
    pub meta: GltfMeta,
}

#[derive(Debug, Clone, Default)]
pub struct GltfMeta {
    pub extensions_used: Vec<String>,
    pub buffer_views: Vec<BufferView>,
    pub accessors: Vec<Accessor>,
    pub meshes: Vec<Mesh>,
    pub images: Vec<Image>,
}

#[derive(Debug, Clone, Default)]
pub struct BufferView {
    pub buffer: usize,
    pub byte_offset: usize,
    pub byte_length: usize,
    pub byte_stride: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccType {
    Scalar,
    Vec2,
    Vec3,
    Vec4,
    Mat2,
    Mat3,
    Mat4,
}

impl AccType {
    pub fn num_components(self) -> usize {
        match self {
            AccType::Scalar => 1,
            AccType::Vec2 => 2,
            AccType::Vec3 => 3,
            AccType::Vec4 | AccType::Mat2 => 4,
            AccType::Mat3 => 9,
            AccType::Mat4 => 16,
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "SCALAR" => Some(AccType::Scalar),
            "VEC2" => Some(AccType::Vec2),
            "VEC3" => Some(AccType::Vec3),
            "VEC4" => Some(AccType::Vec4),
            "MAT2" => Some(AccType::Mat2),
            "MAT3" => Some(AccType::Mat3),
            "MAT4" => Some(AccType::Mat4),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Accessor {
    pub buffer_view: Option<usize>,
    pub byte_offset: usize,
    pub component_type: u16,
    pub count: usize,
    pub acc_type: Option<AccType>,
    pub has_sparse: bool,
}

impl Accessor {
    pub fn elem_size(&self) -> Option<usize> {
        let cs = component_size(self.component_type)?;
        let nc = self.acc_type?.num_components();
        cs.checked_mul(nc)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Mesh {
    pub primitives: Vec<Primitive>,
}

#[derive(Debug, Clone)]
pub struct Primitive {
    pub indices: Option<usize>,
    pub mode: u32,
    pub attributes: Vec<(String, usize)>,
}

impl Default for Primitive {
    fn default() -> Self {
        Self {
            indices: None,
            mode: 4, // TRIANGLES default per glTF 2.0 spec
            attributes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Image {
    pub buffer_view: Option<usize>,
}

/// Probe and parse a GLB 2.0 container starting at `data[0..]`.
/// Returns `None` if `data` does not start with a valid, complete GLB 2.0 file.
pub fn parse_glb(data: &[u8]) -> Option<ParsedGlb<'_>> {
    if data.len() < 20 {
        return None;
    }
    if &data[0..4] != GLB_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(data[4..8].try_into().ok()?);
    if version != 2 {
        return None;
    }
    let total_len = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
    if total_len < 20 || total_len > data.len() {
        return None;
    }

    // Chunk 0 must be JSON.
    let json_len = u32::from_le_bytes(data[12..16].try_into().ok()?) as usize;
    if &data[16..20] != CHUNK_JSON {
        return None;
    }
    let json_end = 20usize.checked_add(json_len)?;
    if json_end > total_len {
        return None;
    }
    let json_bytes = &data[20..json_end];

    let mut pos = json_end;
    let mut bin_bytes = None;
    if pos < total_len {
        if pos + 8 > total_len {
            return None;
        }
        let clen = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let ctype = &data[pos + 4..pos + 8];
        let cend = pos.checked_add(8)?.checked_add(clen)?;
        if cend > total_len {
            return None;
        }
        if ctype == CHUNK_BIN {
            bin_bytes = Some(&data[pos + 8..cend]);
            pos = cend;
        }
    }

    // Validate any trailing extra chunks fit cleanly inside total_len.
    let extra_start = pos;
    while pos < total_len {
        if pos + 8 > total_len {
            return None;
        }
        let clen = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        let cend = pos.checked_add(8)?.checked_add(clen)?;
        if cend > total_len {
            return None;
        }
        pos = cend;
    }
    let extra_chunks = &data[extra_start..total_len];

    let json_str = std::str::from_utf8(json_bytes).ok()?;
    let meta = parse_gltf_json(json_str)?;

    Some(ParsedGlb {
        version,
        total_len,
        json_bytes,
        bin_bytes,
        extra_chunks,
        meta,
    })
}

// ── Minimal Recursive-Descent glTF JSON Scanner ───────────────────────────────

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> Option<()> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&ch) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return None;
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return None;
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
                            self.pos += 4;
                            let cp = u32::from_str_radix(hex, 16).ok()?;
                            if let Some(c) = char::from_u32(cp) {
                                out.push(c);
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    // Copy UTF-8 span directly for ASCII & multibyte characters.
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    let seg = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                    out.push_str(seg);
                }
            }
        }
        None
    }

    fn parse_u64(&mut self) -> Option<u64> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<u64>().ok()
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 64 {
            return None;
        }
        match self.peek()? {
            b'"' => {
                let _ = self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    let _ = self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Some(())
                } else {
                    None
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => {
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                let d0 = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos == d0 {
                    return None;
                }
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                        self.pos += 1;
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                Some(())
            }
            _ => None,
        }
    }

    fn parse_object<F: FnMut(&mut Self, &str) -> Option<()>>(&mut self, mut on_field: F) -> Option<()> {
        self.expect(b'{')?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(());
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            on_field(self, &key)?;
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn parse_array<F: FnMut(&mut Self) -> Option<()>>(&mut self, mut on_elem: F) -> Option<()> {
        self.expect(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(());
        }
        loop {
            on_elem(self)?;
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

fn parse_gltf_json(s: &str) -> Option<GltfMeta> {
    let mut p = JsonParser::new(s);
    let mut meta = GltfMeta::default();

    p.parse_object(|p, key| match key {
        "extensionsUsed" => p.parse_array(|p| {
            meta.extensions_used.push(p.parse_string()?);
            Some(())
        }),
        "bufferViews" => p.parse_array(|p| {
            let mut bv = BufferView::default();
            p.parse_object(|p, k| match k {
                "buffer" => {
                    bv.buffer = p.parse_u64()? as usize;
                    Some(())
                }
                "byteOffset" => {
                    bv.byte_offset = p.parse_u64()? as usize;
                    Some(())
                }
                "byteLength" => {
                    bv.byte_length = p.parse_u64()? as usize;
                    Some(())
                }
                "byteStride" => {
                    bv.byte_stride = Some(p.parse_u64()? as usize);
                    Some(())
                }
                _ => p.skip_value(1),
            })?;
            meta.buffer_views.push(bv);
            Some(())
        }),
        "accessors" => p.parse_array(|p| {
            let mut acc = Accessor {
                buffer_view: None,
                byte_offset: 0,
                component_type: 0,
                count: 0,
                acc_type: None,
                has_sparse: false,
            };
            p.parse_object(|p, k| match k {
                "bufferView" => {
                    acc.buffer_view = Some(p.parse_u64()? as usize);
                    Some(())
                }
                "byteOffset" => {
                    acc.byte_offset = p.parse_u64()? as usize;
                    Some(())
                }
                "componentType" => {
                    acc.component_type = p.parse_u64()? as u16;
                    Some(())
                }
                "count" => {
                    acc.count = p.parse_u64()? as usize;
                    Some(())
                }
                "type" => {
                    let t = p.parse_string()?;
                    acc.acc_type = AccType::from_str(&t);
                    Some(())
                }
                "sparse" => {
                    acc.has_sparse = true;
                    p.skip_value(1)
                }
                _ => p.skip_value(1),
            })?;
            meta.accessors.push(acc);
            Some(())
        }),
        "meshes" => p.parse_array(|p| {
            let mut mesh = Mesh::default();
            p.parse_object(|p, k| match k {
                "primitives" => p.parse_array(|p| {
                    let mut prim = Primitive::default();
                    p.parse_object(|p, pk| match pk {
                        "indices" => {
                            prim.indices = Some(p.parse_u64()? as usize);
                            Some(())
                        }
                        "mode" => {
                            prim.mode = p.parse_u64()? as u32;
                            Some(())
                        }
                        "attributes" => p.parse_object(|p, ak| {
                            let idx = p.parse_u64()? as usize;
                            prim.attributes.push((ak.to_string(), idx));
                            Some(())
                        }),
                        _ => p.skip_value(1),
                    })?;
                    mesh.primitives.push(prim);
                    Some(())
                }),
                _ => p.skip_value(1),
            })?;
            meta.meshes.push(mesh);
            Some(())
        }),
        "images" => p.parse_array(|p| {
            let mut img = Image::default();
            p.parse_object(|p, k| match k {
                "bufferView" => {
                    img.buffer_view = Some(p.parse_u64()? as usize);
                    Some(())
                }
                _ => p.skip_value(1),
            })?;
            meta.images.push(img);
            Some(())
        }),
        _ => p.skip_value(1),
    })?;

    Some(meta)
}

use std::collections::HashMap;

use crate::codec::filters::{
    AmxfMode, AmxfOptions, DeltaOptions, GlbOptions, RawBayerOptions,
};
use crate::codec::lz4::Lz4Options;
use crate::codec::lzma::LzmaOptions;
use crate::codec::ppmd::PpmdOptions;
use crate::codec::zstd::ZstdOptions;
use crate::method::Method;
use crate::srep::SrepConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileTypeHint {
    Executable,

    Text,

    RawImage,

    CompressedImage,

    AudioPcm,

    CompressedMedia,

    Database,

    Archive,

    ArcmaxArchive,

    VmImage,

    ColumnarData,

    TarBundle,

    MlWeights,

    CodeArchive,

    DebugSymbols,

    GpuAsset,

    BinaryLog,

    MixedContainer,

    GlbModel,

    Binary,

    Unknown,
}

impl FileTypeHint {
    pub fn is_already_compressed(self) -> bool {
        matches!(
            self,
            FileTypeHint::CompressedImage
                | FileTypeHint::CompressedMedia
                | FileTypeHint::Archive
                | FileTypeHint::ArcmaxArchive
        )
    }

    pub fn benefits_from_srep(self) -> bool {
        matches!(
            self,
            FileTypeHint::VmImage
                | FileTypeHint::ColumnarData
                | FileTypeHint::TarBundle
                | FileTypeHint::Binary
        )
    }
}

pub fn detect_by_extension(filename: &str) -> FileTypeHint {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    match ext.as_str() {
        "exe" | "dll" | "sys" | "ocx" | "com" | "scr" | "so" | "dylib" | "o" | "obj" | "pyd"
        | "efi" => FileTypeHint::Executable,

        "txt" | "log" | "csv" | "tsv" | "xml" | "json" | "yaml" | "yml" | "toml" | "ini"
        | "cfg" | "conf" | "html" | "htm" | "xhtml" | "css" | "md" | "rst" | "tex" | "bib"
        | "rs" | "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" | "hxx" | "cs" | "java" | "kt"
        | "swift" | "py" | "rb" | "go" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "php" | "lua"
        | "pl" | "pm" | "r" | "sql" | "sh" | "bash" | "zsh" | "fish" | "bat" | "ps1" | "psm1"
        | "psd1" | "nix" | "svelte" | "vue" | "sass" | "scss" | "less" | "diff" | "patch"
        | "srt" | "vtt" | "ass" | "sub" => FileTypeHint::Text,

        "dng" | "cr2" | "cr3" | "nef" | "arw" | "orf" | "rw2" | "raf" | "3fr" | "pef" | "srw"
        | "x3f" | "iiq" | "mef" | "nrw" | "rwl" | "cap" | "erf" => FileTypeHint::RawImage,

        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "heif" | "avif" | "jxl" | "jp2"
        | "j2k" => FileTypeHint::CompressedImage,

        "bmp" | "tif" | "tiff" | "tga" | "ppm" | "pgm" | "pbm" | "pnm" => FileTypeHint::Binary,

        "wav" | "aiff" | "aif" | "aifc" | "pcm" | "caf" | "w64" => FileTypeHint::AudioPcm,

        "mp3" | "ogg" | "opus" | "flac" | "m4a" | "aac" | "wma" | "ape" | "mka" | "mp4" | "mkv"
        | "avi" | "mov" | "webm" | "wmv" | "flv" | "m2ts" | "mts" | "mxf" | "vob" | "ogv"
        | "3gp" | "3g2" => FileTypeHint::CompressedMedia,

        "db" | "sqlite" | "sqlite3" | "mdb" | "accdb" | "dbf" | "frm" | "ibd" => {
            FileTypeHint::Database
        }

        "amx" => FileTypeHint::ArcmaxArchive,

        "zip" | "jar" | "war" | "ear" | "apk" | "ipa" | "gz" | "tgz" | "bz2" | "tbz2" | "xz"
        | "txz" | "lzma" | "zst" | "zstd" | "lz" | "lz4" | "lzh" | "lha" | "7z" | "rar" | "arc"
        | "arj" | "cab" | "br" | "snappy" => FileTypeHint::Archive,

        "vhd" | "vhdx" | "vmdk" | "qcow" | "qcow2" | "vdi" | "img" | "raw" | "ima" | "iso"
        | "dmg" | "wim" | "esd" => FileTypeHint::VmImage,

        "parquet" | "arrow" | "feather" | "orc" | "avro" => FileTypeHint::ColumnarData,

        "safetensors" | "gguf" => FileTypeHint::MlWeights,

        "lib" | "rlib" | "a" => FileTypeHint::CodeArchive,
        "pdb" => FileTypeHint::DebugSymbols,

        "dds" | "ktx" | "ktx2" | "ress" | "assets" => FileTypeHint::GpuAsset,

        "ofb" | "bdb" | "dmp" => FileTypeHint::BinaryLog,

        "wad" | "client" | "ucas" | "pak" | "whl" => FileTypeHint::MixedContainer,

        "glb" => FileTypeHint::GlbModel,

        "tar" | "cpio" | "ar" | "deb" | "rpm" | "pkg" | "ipk" => FileTypeHint::TarBundle,

        _ => FileTypeHint::Unknown,
    }
}

pub fn detect_by_magic(header: &[u8]) -> FileTypeHint {
    if header.len() < 4 {
        return FileTypeHint::Unknown;
    }

    if header.len() >= 8 {
        if &header[..8] == b"glTF\x02\x00\x00\x00" {
            return FileTypeHint::GlbModel;
        }
        if &header[..8] == b"ARCMAX\x01\x00" {
            return FileTypeHint::ArcmaxArchive;
        }
        if &header[..8] == b"\x89PNG\r\n\x1a\n" {
            return FileTypeHint::CompressedImage;
        }
        if &header[..6] == b"7z\xbc\xaf\x27\x1c" {
            return FileTypeHint::Archive;
        }
        if &header[..6] == b"\xfd7zXZ\x00" {
            return FileTypeHint::Archive;
        }
        if &header[..8] == b"vhdxfile" {
            return FileTypeHint::VmImage;
        }
        if &header[..8] == b"!<arch>\n" {
            return FileTypeHint::CodeArchive;
        }
        if &header[..8] == b"PAGEDUMP" || &header[..8] == b"PAGEDU64" {
            return FileTypeHint::BinaryLog;
        }
        if header.len() >= 32 && &header[..32] == b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" {
            return FileTypeHint::DebugSymbols;
        }
        if header.len() >= 9 {
            let hlen = u64::from_le_bytes(header[..8].try_into().unwrap());
            if (2..=64 * 1024 * 1024).contains(&hlen) && header[8] == b'{' {
                return FileTypeHint::MlWeights;
            }
        }
        if &header[..6] == b"ARROW1" {
            return FileTypeHint::ColumnarData;
        }
    }

    if header.len() >= 5 {
        if &header[..4] == b"QFI\xfb" {
            return FileTypeHint::VmImage;
        }
    }

    if header.len() >= 4 {
        if &header[..4] == b"KDMV" {
            return FileTypeHint::VmImage;
        }
        if &header[..4] == b"PAR1" {
            return FileTypeHint::ColumnarData;
        }
        if &header[..4] == b"GGUF" {
            return FileTypeHint::MlWeights;
        }
        if &header[..4] == b"DDS " {
            return FileTypeHint::GpuAsset;
        }
        if &header[..4] == b"OFL2" || &header[..4] == b"MDMP" {
            return FileTypeHint::BinaryLog;
        }
        if &header[..2] == b"RW" && header[2] == 3 {
            return FileTypeHint::MixedContainer;
        }
    }

    if header.len() >= 12 && &header[..4] == b"RIFF" {
        let sub = &header[8..12];
        if sub == b"WAVE" {
            return FileTypeHint::AudioPcm;
        }
        if sub == b"WEBP" {
            return FileTypeHint::CompressedImage;
        }
        if sub == b"AVI " {
            return FileTypeHint::CompressedMedia;
        }
    }

    match header[..4] {
        [0x4D, 0x5A, _, _] => FileTypeHint::Executable,
        [0x7F, b'E', b'L', b'F'] => FileTypeHint::Executable,
        [0xFF, 0xD8, 0xFF, _] => FileTypeHint::CompressedImage,
        [b'G', b'I', b'F', b'8'] => FileTypeHint::CompressedImage,
        [b'S', b'Q', b'L', b'i'] => FileTypeHint::Database,
        [0x50, 0x4B, 0x03, 0x04] | [0x50, 0x4B, 0x05, 0x06] | [0x50, 0x4B, 0x07, 0x08] => {
            FileTypeHint::Archive
        }
        [0x1F, 0x8B, _, _] => FileTypeHint::Archive,
        [b'B', b'Z', b'h', _] => FileTypeHint::Archive,
        [b'R', b'a', b'r', b'!'] => FileTypeHint::Archive,
        [0x28, 0xB5, 0x2F, 0xFD] => FileTypeHint::Archive,
        [0x04, 0x22, 0x4D, 0x18] => FileTypeHint::Archive,
        [b'%', b'P', b'D', b'F'] => FileTypeHint::Binary,
        [0xFF, b, _, _] if b & 0xE0 == 0xE0 => FileTypeHint::CompressedMedia,
        [b'O', b'g', b'g', b'S'] => FileTypeHint::CompressedMedia,
        [b'f', b'L', b'a', b'C'] => FileTypeHint::CompressedMedia,
        _ if header.len() >= 8 && &header[4..8] == b"ftyp" => FileTypeHint::CompressedMedia,
        _ => FileTypeHint::Unknown,
    }
}

pub fn detect(filename: &str, header: &[u8]) -> FileTypeHint {
    let ext_hint = detect_by_extension(filename);
    if ext_hint != FileTypeHint::Unknown {
        ext_hint
    } else {
        detect_by_magic(header)
    }
}

#[derive(Debug, Clone)]
pub enum TextCodec {
    Ppmd(PpmdOptions),
    Default,
}

impl Default for TextCodec {
    fn default() -> Self {
        TextCodec::Ppmd(PpmdOptions::default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionTarget {
    Speed,
    #[default]
    Balanced,
    Ratio,
}

impl CompressionTarget {
    pub fn default_codec(self) -> Method {
        match self {
            CompressionTarget::Speed => Method::Lz4(Lz4Options::default()),
            CompressionTarget::Balanced => Method::Zstd(ZstdOptions { level: 3 }),
            CompressionTarget::Ratio => Method::Lzma(LzmaOptions {
                level: Some(9),
                ..LzmaOptions::default()
            }),
        }
    }

    pub fn text_codec(self) -> TextCodec {
        match self {
            CompressionTarget::Speed => TextCodec::Default,
            CompressionTarget::Balanced => TextCodec::Ppmd(PpmdOptions {
                order: 4,
                ..PpmdOptions::default()
            }),
            CompressionTarget::Ratio => TextCodec::Ppmd(PpmdOptions::default()),
        }
    }
}

pub const DEFAULT_SREP_THRESHOLD: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SuggestionConfig {
    pub default_codec: Method,

    pub text_codec: TextCodec,

    pub input_size_hint: Option<u64>,

    pub srep_threshold: u64,

    pub srep: Option<SrepConfig>,

    pub bundle_sample: Option<Vec<u8>>,
}

impl Default for SuggestionConfig {
    fn default() -> Self {
        Self {
            default_codec: Method::Lzma(LzmaOptions::default()),
            text_codec: TextCodec::Ppmd(PpmdOptions::default()),
            input_size_hint: None,
            srep_threshold: DEFAULT_SREP_THRESHOLD,
            srep: None,
            bundle_sample: None,
        }
    }
}

impl SuggestionConfig {
    pub fn with_ppmd_text() -> Self {
        Self {
            text_codec: TextCodec::Ppmd(PpmdOptions::default()),
            ..Self::default()
        }
    }

    pub fn with_default_codec(mut self, codec: Method) -> Self {
        self.default_codec = codec;
        self
    }

    pub fn with_input_size(mut self, bytes: u64) -> Self {
        self.input_size_hint = Some(bytes);
        self
    }

    pub fn with_target(mut self, target: CompressionTarget) -> Self {
        self.default_codec = target.default_codec();
        self.text_codec = target.text_codec();
        self
    }

    pub fn with_bundle_sample(mut self, data: &[u8]) -> Self {
        self.bundle_sample = Some(data.to_vec());
        self
    }

    fn should_use_srep(&self, hint: FileTypeHint) -> bool {
        hint.benefits_from_srep()
            && self
                .input_size_hint
                .is_some_and(|n| n >= self.srep_threshold)
    }

    fn srep_stage(&self) -> Method {
        Method::Srep(self.srep.clone().unwrap_or_default())
    }
}

pub fn suggest_pipeline(hint: FileTypeHint, cfg: &SuggestionConfig) -> Method {
    let with_srep = |chain: Vec<Method>| -> Method {
        if cfg.should_use_srep(hint) {
            let mut full = Vec::with_capacity(chain.len() + 1);
            full.push(cfg.srep_stage());
            full.extend(chain);
            Method::Pipeline(full)
        } else if chain.len() == 1 {
            chain.into_iter().next().unwrap()
        } else {
            Method::Pipeline(chain)
        }
    };

    match hint {
        FileTypeHint::CompressedImage
        | FileTypeHint::CompressedMedia
        | FileTypeHint::Archive
        | FileTypeHint::ArcmaxArchive => Method::Store,

        FileTypeHint::Executable => {
            let mut chain = Vec::with_capacity(3);
            if cfg.input_size_hint.is_some_and(|n| n >= cfg.srep_threshold) {
                chain.push(cfg.srep_stage());
            }
            chain.push(Method::Bcj2);
            chain.push(cfg.default_codec.clone());
            Method::Pipeline(chain)
        }

        FileTypeHint::RawImage => Method::Pipeline(vec![
            Method::RawBayer(RawBayerOptions::default()),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::AudioPcm => Method::Pipeline(vec![
            Method::Delta(DeltaOptions { stride: 2 }),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::Text => match &cfg.text_codec {
            TextCodec::Ppmd(opts) => Method::Ppmd(*opts),
            TextCodec::Default => cfg.default_codec.clone(),
        },

        FileTypeHint::VmImage => with_srep(vec![Method::Lzma(LzmaOptions {
            dict_size: 64 * 1024 * 1024,
            ..LzmaOptions::default()
        })]),

        FileTypeHint::ColumnarData => with_srep(vec![cfg.default_codec.clone()]),

        FileTypeHint::TarBundle => {
            if let Some(sample) = &cfg.bundle_sample {
                let inner = sniff_tar_inner(sample);
                let inner_cfg = SuggestionConfig {
                    bundle_sample: None,
                    ..cfg.clone()
                };
                suggest_pipeline(inner, &inner_cfg)
            } else {
                with_srep(vec![cfg.default_codec.clone()])
            }
        }

        FileTypeHint::MlWeights => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Auto)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::CodeArchive => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Coff)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::DebugSymbols => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Pdb)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::GpuAsset => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Gpu)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::BinaryLog => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Auto)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::MixedContainer => Method::Pipeline(vec![
            Method::Amxf(AmxfOptions::with_mode(AmxfMode::Container)),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::GlbModel => Method::Pipeline(vec![
            Method::Glb(GlbOptions::default()),
            cfg.default_codec.clone(),
        ]),

        FileTypeHint::Binary => with_srep(vec![cfg.default_codec.clone()]),

        FileTypeHint::Database | FileTypeHint::Unknown => cfg.default_codec.clone(),
    }
}

pub fn sniff_tar_inner(data: &[u8]) -> FileTypeHint {
    const BLOCK: usize = 512;
    const MAX_ENTRIES: usize = 32;

    let mut pos = 0;
    let mut votes: HashMap<FileTypeHint, u32> = HashMap::new();
    let mut entries_seen = 0;

    while pos + BLOCK <= data.len() && entries_seen < MAX_ENTRIES {
        let block = &data[pos..pos + BLOCK];

        if block.iter().all(|&b| b == 0) {
            break;
        }

        let name_end = block[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&block[..name_end]).unwrap_or("");

        let size_field = &block[124..136];
        let size_end = size_field
            .iter()
            .position(|&b| b == 0 || b == b' ')
            .unwrap_or(12);
        let file_size = usize::from_str_radix(
            std::str::from_utf8(&size_field[..size_end])
                .unwrap_or("0")
                .trim(),
            8,
        )
        .unwrap_or(0);

        let type_flag = block[156];

        let data_blocks = (file_size + BLOCK - 1) / BLOCK;

        match type_flag {
            b'0' | 0 => {
                if !name.is_empty() {
                    let hint = detect_by_extension(name);
                    if hint != FileTypeHint::Unknown {
                        *votes.entry(hint).or_insert(0) += 1;
                    }
                    entries_seen += 1;
                }
            }
            b'5' => {
            }
            _ => {
            }
        }

        pos += BLOCK + data_blocks * BLOCK;
    }

    if votes.is_empty() {
        return FileTypeHint::TarBundle;
    }

    votes
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(hint, _)| hint)
        .unwrap_or(FileTypeHint::TarBundle)
}
